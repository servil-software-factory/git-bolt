//! Commit-chain inspection, session caching, and submodule verification.

use super::cache::DigestCache;
use super::hash::{
    checked_add_cov, compute_commit_digest_with_deps, compute_tree_digest_with_coverage, scan_tree_gitlink_coverage, staged_lookup, walk_checked_out_gitlinks,
};
use super::parse::{ChainError, ChainErrorKind, CommitClassOid, parse_commit_detailed, parse_commit_oid};
use super::{GitlinkOidMap, StagedDigests};
use crate::cache::{Fact, HookCache, PackDeps, merge_pack_deps};
use crate::canonical::{B3Digest, ContextKeys, build_canonical_commit, hash_with_context_key};
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind, ObjectFormat, Oid, StoreError};
use crate::hex::to_hex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

/// Structured commitment outcome for the target commit (`SPEC.md §3.1`, `#12`).
/// Object-read / I/O failures are returned separately via [`StoreError`] so callers
/// always know when verification was incomplete due to missing or unreadable objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitmentStatus {
    /// Target commit carries valid `git-bolt-blake3-v1` (`blake3`) headers verified cleanly.
    Verified,
    /// Target commit carries no `bolt-*` headers of any algorithm (plain commit).
    Absent,
    /// Target commit carries `bolt-tree blake3 <tree_sha1> ...` whose `<tree_sha1>`
    /// differs from the commit's `tree` (for example, amended while hooks were inactive).
    Stale,
    /// Target commit carries only unrecognized `bolt-*` algorithm token(s) and no
    /// supported `blake3` commitment.
    Unsupported { algorithms: Vec<String> },
    /// Target commit or a reachable commit carries malformed/incomplete `bolt-*` headers.
    Malformed { message: String },
    /// Recomputed tree, parent, or expected commit BLAKE3 digest failed to match.
    DigestMismatch { message: String },
}

impl CommitmentStatus {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Absent => "absent",
            Self::Stale => "stale",
            Self::Unsupported { .. } => "unsupported",
            Self::Malformed { .. } => "malformed",
            Self::DigestMismatch { .. } => "digest_mismatch",
        }
    }

    /// Return the error message for hard verification failures (`Malformed` or `DigestMismatch`),
    /// or `None` for non-failure statuses (`Verified`, `Absent`, `Stale`, `Unsupported`).
    pub fn failure_message(&self) -> Option<&str> {
        match self {
            Self::Malformed { message } | Self::DigestMismatch { message } => Some(message),
            Self::Verified | Self::Absent | Self::Stale | Self::Unsupported { .. } => None,
        }
    }

    /// Return `true` iff this status represents a hard failure (`Malformed` or `DigestMismatch`).
    pub fn is_failure(&self) -> bool {
        self.failure_message().is_some()
    }
}

/// Ancestry verification boundary reached from the target commit (`SPEC.md §3.2`, `#13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AncestryCoverage {
    /// Every reachable ancestor path terminated at a root commit (zero parents).
    CompleteToRoots,
    /// Verification stopped at one or more `.git/shallow` graft commits (sorted unique OIDs).
    ShallowBoundary { grafts: Vec<Oid> },
}

/// Submodule gitlink (`mode 160000`) coverage for the target commit's tree (`SPEC.md §3.2`, `#13`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubmoduleCoverage {
    /// Legacy gitlink entries without a BLAKE3 binding (`0x01 || sha1[20]` on SHA-1 repos,
    /// `0x03 || sha256[32]` on SHA-256 repos; field name preserved for 1.x Rust API compatibility).
    pub legacy_sha1_gitlinks: usize,
    /// Gitlink entries encoded with `0x02 || sub_b3` via superproject `bolt-gitlink` header
    /// without independently verifying the submodule's own raw objects.
    pub asserted_blake3_gitlinks: usize,
    /// Submodules whose own raw objects were independently verified locally against `sub_b3`.
    pub verified_submodules: usize,
}

impl SubmoduleCoverage {
    /// Format-neutral count of legacy gitlink entries without a BLAKE3 binding.
    pub fn legacy_gitlinks(&self) -> usize {
        self.legacy_sha1_gitlinks
    }
}

/// Format-aware ancestry verification boundary (`Sha1` or `Sha256`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AncestryCoverageOid {
    CompleteToRoots,
    ShallowBoundary { grafts: Vec<GitOid> },
}

/// Format-aware verification report (`Sha1` or `Sha256`) — no bogus placeholder OIDs.
#[derive(Clone, Debug)]
pub struct VerifyReportOid {
    pub commit_oid: GitOid,
    pub digest: Option<B3Digest>,
    pub status: CommitmentStatus,
    pub unknown_companion_algorithms: Vec<String>,
    pub ancestry: AncestryCoverageOid,
    pub submodules: SubmoduleCoverage,
    pub carrying_commits: usize,
    pub plain_commits: usize,
    pub tip_carries_lines: bool,
    pub shallow_boundary_hit: bool,
}

fn require_verified_fields(commit_oid: GitOid, status: &CommitmentStatus, digest: Option<B3Digest>) -> Result<B3Digest, String> {
    let hex = commit_oid.to_hex();
    let why = match status {
        CommitmentStatus::Verified => {
            return digest.ok_or_else(|| "commit verified without computed digest (call with need_tip_digest = true)".to_string());
        }
        CommitmentStatus::Absent => format!("commit {hex} has no BLAKE3 commitment"),
        CommitmentStatus::Stale => format!("commit {hex} has stale BLAKE3 headers"),
        CommitmentStatus::Unsupported { algorithms } => format!("commit {hex} carries only unsupported bolt algorithm(s): {}", algorithms.join(", ")),
        CommitmentStatus::Malformed { message } => format!("verification of {hex} encountered malformed data: {message}"),
        CommitmentStatus::DigestMismatch { message } => format!("commit {hex} failed BLAKE3 digest verification: {message}"),
    };
    Err(format!("{why} (status: {})", status.kind_name()))
}

impl VerifyReportOid {
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        require_verified_fields(self.commit_oid, &self.status, self.digest)
    }
}

#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub commit_oid: Oid,
    pub digest: Option<B3Digest>,
    pub status: CommitmentStatus,
    /// Sorted unique unrecognized `bolt-*` algorithm tokens present alongside the target commit's
    /// headers (reported separately from `status`, `#12`).
    pub unknown_companion_algorithms: Vec<String>,
    pub ancestry: AncestryCoverage,
    pub submodules: SubmoduleCoverage,
    pub carrying_commits: usize,
    pub plain_commits: usize,
    pub tip_carries_lines: bool,
    pub shallow_boundary_hit: bool,
}

impl TryFrom<VerifyReportOid> for VerifyReport {
    type Error = String;

    fn try_from(r: VerifyReportOid) -> Result<Self, Self::Error> {
        let commit_oid = r.commit_oid.as_sha1()?;
        let ancestry = match r.ancestry {
            AncestryCoverageOid::CompleteToRoots => AncestryCoverage::CompleteToRoots,
            AncestryCoverageOid::ShallowBoundary { grafts } => {
                let sha1_grafts = grafts.into_iter().map(GitOid::as_sha1).collect::<Result<Vec<_>, _>>()?;
                AncestryCoverage::ShallowBoundary { grafts: sha1_grafts }
            }
        };
        Ok(Self {
            commit_oid,
            digest: r.digest,
            status: r.status,
            unknown_companion_algorithms: r.unknown_companion_algorithms,
            ancestry,
            submodules: r.submodules,
            carrying_commits: r.carrying_commits,
            plain_commits: r.plain_commits,
            tip_carries_lines: r.tip_carries_lines,
            shallow_boundary_hit: r.shallow_boundary_hit,
        })
    }
}

impl From<&VerifyReport> for VerifyReportOid {
    fn from(r: &VerifyReport) -> Self {
        let ancestry = match &r.ancestry {
            AncestryCoverage::CompleteToRoots => AncestryCoverageOid::CompleteToRoots,
            AncestryCoverage::ShallowBoundary { grafts } => AncestryCoverageOid::ShallowBoundary { grafts: grafts.iter().copied().map(GitOid::Sha1).collect() },
        };
        Self {
            commit_oid: GitOid::Sha1(r.commit_oid),
            digest: r.digest,
            status: r.status.clone(),
            unknown_companion_algorithms: r.unknown_companion_algorithms.clone(),
            ancestry,
            submodules: r.submodules,
            carrying_commits: r.carrying_commits,
            plain_commits: r.plain_commits,
            tip_carries_lines: r.tip_carries_lines,
            shallow_boundary_hit: r.shallow_boundary_hit,
        }
    }
}

impl VerifyReport {
    /// Require that the target commit has a cleanly verified `git-bolt-blake3-v1` commitment,
    /// returning its verified 32-byte `b3_commit` digest or a descriptive rejection explaining
    /// the exact [`CommitmentStatus`] without re-running verification (`#12`).
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        require_verified_fields(GitOid::Sha1(self.commit_oid), &self.status, self.digest)
    }
}

#[derive(Clone, Debug)]
pub(super) struct VerifiedCommitInfo {
    pub(super) status: CommitmentStatus,
    unknown_companion_algorithms: Vec<String>,
    reachable_grafts: BTreeSet<GitOid>,
    pub(super) tip_submodules: SubmoduleCoverage,
    pub(super) pack_deps: Option<PackDeps>,
    pub(super) can_cache_verified: bool,
}

impl VerifiedCommitInfo {
    pub(super) fn fact(&self, digest: B3Digest) -> Option<Fact> {
        if !self.reachable_grafts.is_empty()
            || !self.unknown_companion_algorithms.is_empty()
            || self.tip_submodules.asserted_blake3_gitlinks != 0
            || self.tip_submodules.verified_submodules != 0
        {
            return None;
        }
        let n = self.tip_submodules.legacy_sha1_gitlinks;
        match self.status {
            CommitmentStatus::Absent => Some(Fact::Plain(digest, n)),
            CommitmentStatus::Verified => Some(Fact::Carrying(digest, n)),
            _ => None,
        }
    }

    pub(super) fn complete(legacy_gl: usize, deps: Option<PackDeps>, carrying: bool) -> Self {
        Self {
            status: if carrying { CommitmentStatus::Verified } else { CommitmentStatus::Absent },
            unknown_companion_algorithms: Vec::new(),
            reachable_grafts: BTreeSet::new(),
            tip_submodules: SubmoduleCoverage { legacy_sha1_gitlinks: legacy_gl, asserted_blake3_gitlinks: 0, verified_submodules: 0 },
            pack_deps: deps,
            can_cache_verified: false,
        }
    }

    fn to_tip_report(&self, tip: GitOid, carrying_commits: usize, plain_commits: usize) -> VerifyReportOid {
        let shallow_boundary_hit = !self.reachable_grafts.is_empty();
        let ancestry = if shallow_boundary_hit {
            AncestryCoverageOid::ShallowBoundary { grafts: self.reachable_grafts.iter().copied().collect() }
        } else {
            AncestryCoverageOid::CompleteToRoots
        };
        VerifyReportOid {
            commit_oid: tip,
            digest: None,
            status: self.status.clone(),
            unknown_companion_algorithms: self.unknown_companion_algorithms.clone(),
            ancestry,
            submodules: self.tip_submodules,
            carrying_commits,
            plain_commits,
            tip_carries_lines: self.status == CommitmentStatus::Verified,
            shallow_boundary_hit,
        }
    }
}

enum RepoBinding {
    Unbound { open_disk: bool },
    Bound { common_dir: PathBuf, format: ObjectFormat, shallow: HashSet<GitOid> },
}

/// Reusable multi-ref verification state bound to a single `allow_shallow` mode.
/// Sharing one `VerifySession` across refs (e.g., `fsck`, `coverage`, `verify_ref_batch`)
/// turns `O(refs * commits)` verification into `O(refs + unique_commits)` while preserving
/// exact per-tip ancestry and submodule coverage on cache hits and regardless of tip order (`#13`).
pub struct VerifySession {
    cache: DigestCache,
    allow_shallow: bool,
    binding: RepoBinding,
}

impl VerifySession {
    pub fn new(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, binding: RepoBinding::Unbound { open_disk: false } }
    }

    /// Create a verification session lazily backed by the pack/loose-bound local disk cache
    /// (`<common_dir>/bolt-cache`). Used strictly by hook paths (`verify_ref_batch`), never
    /// by `fsck` or `check`. The disk cache is opened only if a ref update actually requires
    /// chain inspection. A local branch pointing to a plain commit still needs
    /// inspection; deletes, symbolic updates and unchanged targets do not.
    pub(crate) fn new_with_disk_cache(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, binding: RepoBinding::Unbound { open_disk: true } }
    }

    /// Private to the hook. A cached cut may discharge a graph dependency,
    /// never a pin, tag-name, or missing-header policy decision.
    pub(crate) fn notebook(repo: &GitRepo, reuse: bool) -> Self {
        let mut session = Self::new(true);
        if crate::cache::enabled() {
            session.cache = DigestCache::for_hook(HookCache::open(repo, reuse));
            session.bind_repo(repo);
        }
        session
    }

    /// Always parse the anchored target and its gitlink map. The complete
    /// Notebook walk can share tree work with its chain verification.
    pub(crate) fn anchored_tree(&mut self, repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid) -> Result<B3Digest, ChainError> {
        if self.cache.fused() && !repo.has_shallow_grafts() {
            let memo = self.memo_for(repo);
            super::hash::compute_commit_tree_cached(repo, ctx, oid, memo)
        } else {
            super::hash::compute_commit_tree_digest_oid(repo, ctx, oid)
        }
    }

    pub(crate) fn memo_for(&mut self, repo: &GitRepo) -> &mut DigestCache {
        self.bind_repo(repo);
        &mut self.cache
    }

    pub(crate) fn take_hook_cache(&mut self) -> Option<HookCache> {
        self.cache.take_hook_cache()
    }

    pub(crate) fn fresh_facts(&self) -> impl Iterator<Item = (GitOid, Fact)> + '_ {
        self.cache.facts()
    }

    pub(crate) fn into_cache(self) -> DigestCache {
        self.cache
    }

    pub(crate) fn iter_session_digests(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        self.cache.iter_computed_digests()
    }

    /// Bind the session to `repo`'s `(common_dir, object_format, effective_shallow_oids)` snapshot;
    /// lazily attaches the disk cache on first bind when configured, and invalidates cached state
    /// if a caller reuses the session across a different repository or mutated shallow grafts.
    fn bind_repo(&mut self, repo: &GitRepo) {
        let shallow = repo.effective_shallow_oids();
        match &self.binding {
            RepoBinding::Bound { common_dir, format, shallow: prev } if common_dir == &repo.common_dir && *format == repo.object_format && prev == &shallow => {
                return;
            }
            RepoBinding::Bound { .. } => self.cache = DigestCache::memory_only(),
            RepoBinding::Unbound { open_disk: true } => {
                self.cache.attach_disk(&repo.common_dir, repo.object_format);
                self.cache.seed_verified_from_disk(repo);
            }
            RepoBinding::Unbound { open_disk: false } => {}
        }
        self.binding = RepoBinding::Bound { common_dir: repo.common_dir.clone(), format: repo.object_format, shallow };
    }

    /// Atomically persist validated entries accumulated during a successful verification run.
    pub(crate) fn persist_cache(&mut self) {
        self.cache.persist();
    }

    /// Count distinct carrying commits whose BLAKE3 headers passed verification in this session.
    pub fn verified_carrying_commits(&self) -> usize {
        self.cache.verified_count()
    }
}

fn chain_err_to_status(e: ChainError) -> Result<CommitmentStatus, StoreError> {
    match e.kind {
        ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary => Err(StoreError::missing_msg(e.message)),
        ChainErrorKind::StoreFailure => Err(StoreError::failed(e.message)),
        ChainErrorKind::Malformed => Ok(CommitmentStatus::Malformed { message: e.message }),
        ChainErrorKind::Mismatch | ChainErrorKind::NotACommit => Ok(CommitmentStatus::DigestMismatch { message: e.message }),
    }
}

#[derive(Default)]
struct WalkScratch {
    verified: HashMap<GitOid, VerifiedCommitInfo>,
    digests: StagedDigests,
    carrying_commits: usize,
    plain_commits: usize,
    tip_unknown: Vec<String>,
}

impl WalkScratch {
    fn get_verified<'a>(&'a self, cache: &'a DigestCache, oid: &GitOid) -> Option<&'a VerifiedCommitInfo> {
        cache.get_verified(oid).or_else(|| self.verified.get(oid))
    }

    fn is_verified(&self, cache: &DigestCache, oid: &GitOid) -> bool {
        cache.is_verified(oid) || self.verified.contains_key(oid)
    }

    fn fail_report(&self, tip: GitOid, status: CommitmentStatus, unknown: Vec<String>) -> VerifyReportOid {
        VerifyReportOid {
            commit_oid: tip,
            digest: None,
            status,
            unknown_companion_algorithms: unknown,
            ancestry: AncestryCoverageOid::CompleteToRoots,
            submodules: SubmoduleCoverage::default(),
            carrying_commits: self.carrying_commits,
            plain_commits: self.plain_commits,
            tip_carries_lines: false,
            shallow_boundary_hit: false,
        }
    }
}

fn finalize_tip_report(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    cache: &mut DigestCache,
    allow_shallow: bool,
    mut report: VerifyReportOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    scratch: &mut WalkScratch,
) -> Result<VerifyReportOid, StoreError> {
    let tip = report.commit_oid;
    let tip_digest = if let Some((d, _)) = staged_lookup(&scratch.digests, cache, &tip) {
        Some(d)
    } else if need_tip_digest || expected_digest.is_some() {
        match compute_commit_digest_with_deps(repo, ctx, &tip, cache, &mut scratch.digests) {
            Ok((d, _)) => Some(d),
            Err(e) => {
                if allow_shallow && expected_digest.is_none() && e.kind == ChainErrorKind::ShallowBoundary {
                    None
                } else {
                    return Ok(scratch.fail_report(tip, chain_err_to_status(e)?, report.unknown_companion_algorithms));
                }
            }
        }
    } else {
        None
    };

    let (status, tip_carries_lines) = match (expected_digest, tip_digest.as_ref()) {
        (Some(exp), Some(actual)) if actual != exp => (
            CommitmentStatus::DigestMismatch {
                message: format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", tip.to_hex(), to_hex(exp), to_hex(actual)),
            },
            false,
        ),
        _ => {
            let carries = report.status == CommitmentStatus::Verified;
            (report.status, carries)
        }
    };

    report.digest = tip_digest;
    report.status = status;
    report.tip_carries_lines = tip_carries_lines;
    Ok(report)
}

fn inspect_tip(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    cache: &mut DigestCache,
    allow_shallow: bool,
) -> Result<VerifyReportOid, StoreError> {
    let mut scratch = WalkScratch::default();
    cache.load_cut(tip);

    let report = if let Some(info) = cache.get_verified(tip) {
        let (carrying, plain) = if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) };
        scratch.carrying_commits = carrying;
        scratch.plain_commits = plain;
        info.to_tip_report(*tip, carrying, plain)
    } else {
        match walk_unverified_chain(repo, ctx, tip, cache, allow_shallow, &mut scratch) {
            Ok(()) => scratch.get_verified(cache, tip).ok_or_else(|| StoreError::failed("missing tip after verification"))?.to_tip_report(
                *tip,
                scratch.carrying_commits,
                scratch.plain_commits,
            ),
            Err(e) => {
                let unknown = std::mem::take(&mut scratch.tip_unknown);
                return Ok(scratch.fail_report(*tip, chain_err_to_status(e)?, unknown));
            }
        }
    };

    let report = finalize_tip_report(repo, ctx, cache, allow_shallow, report, expected_digest, need_tip_digest, &mut scratch)?;

    // Commit verified state into `cache` (and pack-only carrying commits into the disk
    // cache buffer) ONLY if the final report passed header and pin verification cleanly.
    if !report.status.is_failure() {
        cache.commit_walk(scratch.digests, scratch.verified);
    }

    Ok(report)
}

pub(super) fn verify_tip(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    cache: &mut DigestCache,
    allow_shallow: bool,
) -> Result<VerifyReportOid, ChainError> {
    let rep = inspect_tip(repo, ctx, tip, expected_digest, need_tip_digest, cache, allow_shallow).map_err(ChainError::store)?;
    match &rep.status {
        CommitmentStatus::Malformed { message } => Err(ChainError::malformed(message.clone())),
        CommitmentStatus::DigestMismatch { message } => Err(ChainError::mismatch(message.clone())),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale | CommitmentStatus::Unsupported { .. } => Ok(rep),
    }
}

/// Format-aware inspection of `tip` and its reachable carrying chain (`Sha1` or `Sha256`).
pub fn inspect_commit_chain_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReportOid, StoreError> {
    let mut session = VerifySession::new(allow_shallow);
    inspect_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Inspect `tip` (SHA-1 1.x compatibility API; fails closed on SHA-256 repositories).
pub fn inspect_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, StoreError> {
    repo.require_sha1("inspect_commit_chain").map_err(StoreError::failed)?;
    let rep = inspect_commit_chain_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, allow_shallow, need_tip_digest)?;
    VerifyReport::try_from(rep).map_err(StoreError::failed)
}

/// Format-aware inspection of `tip` using a shared [`VerifySession`] (`Sha1` or `Sha256`).
pub fn inspect_commit_chain_in_session_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, StoreError> {
    session.bind_repo(repo);
    inspect_tip(repo, ctx, tip, expected_digest, need_tip_digest, &mut session.cache, session.allow_shallow)
}

/// Inspect `tip` using a shared [`VerifySession`] (SHA-1 1.x compatibility API; fails closed on SHA-256).
pub fn inspect_commit_chain_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReport, StoreError> {
    repo.require_sha1("inspect_commit_chain_in_session").map_err(StoreError::failed)?;
    let rep = inspect_commit_chain_in_session_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, need_tip_digest, session)?;
    VerifyReport::try_from(rep).map_err(StoreError::failed)
}

fn header_mismatch(what: impl std::fmt::Display, oid: &GitOid, expected: &B3Digest, computed: &B3Digest) -> ChainError {
    ChainError::mismatch(format!(
        "{what} mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
        oid.to_hex(),
        to_hex(expected),
        to_hex(computed)
    ))
}

fn check_parent(idx: usize, oid: &GitOid, actual_p: B3Digest, exp_p: &B3Digest) -> Result<(), ChainError> {
    if actual_p != *exp_p {
        return Err(header_mismatch(format_args!("bolt-parent #{idx}"), oid, exp_p, &actual_p));
    }
    Ok(())
}

// Bound the extra commit-body storage of the fused walk, not just each
// individual object. Beyond that budget, re-read a body on the way up and
// confirm it is the same one whose tree and parents we used on the way down.
enum Body {
    Retained(Vec<u8>),
    Reload(B3Digest),
}

impl Body {
    const CONTEXT: &'static str = "git-bolt pending commit v1";

    fn save(raw: Vec<u8>, room: &mut usize) -> Self {
        if let Some(left) = room.checked_sub(raw.capacity()) {
            *room = left;
            Self::Retained(raw)
        } else {
            Self::Reload(hash_with_context_key(Self::CONTEXT, &raw))
        }
    }

    fn read(self, repo: &mut GitRepo, oid: &GitOid, room: &mut usize) -> Result<Vec<u8>, ChainError> {
        match self {
            Self::Retained(raw) => {
                *room += raw.capacity();
                Ok(raw)
            }
            Self::Reload(expected) => {
                let (kind, raw) = repo.read_object_oid(oid).map_err(ChainError::store)?;
                if kind != ObjKind::Commit || hash_with_context_key(Self::CONTEXT, &raw) != expected {
                    return Err(ChainError::store_failure(format!("commit {} changed during verification", oid.to_hex())));
                }
                Ok(raw)
            }
        }
    }
}

// A complete Notebook walk needs the digest of every parent. Defer these
// operations to the existing post-order visit instead of starting a second
// DFS. The reference walk (including all shallow handling) remains available.
enum Finish {
    Parents(Vec<B3Digest>),
    Plain { tree: B3Digest, body: Body },
}

impl Finish {
    fn apply(
        self,
        oid: GitOid,
        parents: &[GitOid],
        ctx: &ContextKeys,
        cache: &DigestCache,
        staged: &mut StagedDigests,
        repo: &mut GitRepo,
        room: &mut usize,
    ) -> Result<(), ChainError> {
        let digest =
            |p: &GitOid| staged.get(p).map(|v| v.0).or_else(|| cache.get_commit_oid(p)).ok_or_else(|| ChainError::mismatch("missing computed parent digest"));
        match self {
            Self::Plain { tree, body } => {
                let raw = body.read(repo, &oid, room)?;
                let parent_digests = parents.iter().map(digest).collect::<Result<Vec<_>, _>>()?;
                let canon = build_canonical_commit(&tree, &parent_digests, &raw);
                staged.insert(oid, (ctx.hash_commit(&canon), None));
            }
            Self::Parents(expected) => {
                // The header parser has already checked the exact parent count.
                for (idx, (p, exp)) in parents.iter().zip(&expected).enumerate() {
                    check_parent(idx, &oid, digest(p)?, exp)?;
                }
            }
        }
        Ok(())
    }
}

fn walk_unverified_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    cache: &mut DigestCache,
    allow_shallow: bool,
    scratch: &mut WalkScratch,
) -> Result<(), ChainError> {
    struct Pending {
        info: VerifiedCommitInfo,
        parents: Vec<GitOid>,
        is_graft: bool,
        finish: Option<Finish>,
    }

    let repo_has_shallow = repo.has_shallow_grafts();
    let fused = cache.fused() && !repo_has_shallow;
    let mut room = MAX_METADATA_OBJECT_BYTES;
    let mut stack: Vec<(GitOid, Option<Pending>)> = vec![(*tip, None)];
    let mut active: HashSet<GitOid> = HashSet::new();

    while let Some((oid, pending_opt)) = stack.pop() {
        if let Some(mut pending) = pending_opt {
            active.remove(&oid);
            if let Some(finish) = pending.finish {
                finish.apply(oid, &pending.parents, ctx, cache, &mut scratch.digests, repo, &mut room)?;
            }
            let mut pack_deps = pending.info.pack_deps.take();
            if pending.is_graft {
                pending.info.reachable_grafts.insert(oid);
            } else {
                for p in &pending.parents {
                    if let Some(pinfo) = scratch.get_verified(cache, p) {
                        pending.info.reachable_grafts.extend(pinfo.reachable_grafts.iter().copied());
                        pack_deps = merge_pack_deps(pack_deps, pinfo.pack_deps.as_ref());
                    } else {
                        pack_deps = None;
                    }
                }
            }
            pending.info.pack_deps = if repo_has_shallow || !pending.info.reachable_grafts.is_empty() { None } else { pack_deps };
            scratch.verified.insert(oid, pending.info);
            continue;
        }

        if scratch.is_verified(cache, &oid) {
            continue;
        }
        cache.load_cut(&oid);
        if cache.is_verified(&oid) {
            continue;
        }
        if !active.insert(oid) {
            return Err(ChainError::mismatch(format!("commit graph cycle at {}", oid.to_hex())));
        }

        let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
        if kind != ObjKind::Commit {
            return Err(ChainError::malformed(format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str())));
        }

        let parsed = match parse_commit_detailed(raw, repo.object_format) {
            Ok(p) => {
                if oid == *tip {
                    scratch.tip_unknown = p.unknown_algorithms.clone();
                }
                p
            }
            Err((e, unknowns)) => {
                if oid == *tip {
                    scratch.tip_unknown = unknowns;
                }
                return Err(e);
            }
        };
        let is_graft = allow_shallow && repo.is_shallow_graft(&oid);

        let mut finish = None;

        let info = match parsed.class {
            CommitClassOid::Carrying { expected_tree, expected_parents, gitlinks } => {
                scratch.carrying_commits += 1;
                let (actual_tree, tip_submodules, tree_deps) = compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, &gitlinks, cache)?;
                if actual_tree != expected_tree {
                    return Err(header_mismatch("bolt-tree", &oid, &expected_tree, &actual_tree));
                }
                let canon = build_canonical_commit(&expected_tree, &expected_parents, &parsed.raw);
                let commit_own_deps = cache.object_pack_deps(&oid);
                scratch.digests.insert(oid, (ctx.hash_commit(&canon), commit_own_deps.clone()));
                let mut agg_deps = merge_pack_deps(commit_own_deps, tree_deps.as_ref());
                if fused {
                    finish = Some(Finish::Parents(expected_parents));
                } else if !is_graft {
                    for (idx, (p_oid, exp_p)) in parsed.parents.iter().zip(expected_parents.iter()).enumerate() {
                        let (actual_p, p_digest_deps) = match compute_commit_digest_with_deps(repo, ctx, p_oid, cache, &mut scratch.digests) {
                            Ok(d) => d,
                            Err(e) if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary => {
                                agg_deps = None;
                                continue;
                            }
                            Err(e) => return Err(e),
                        };
                        check_parent(idx, &oid, actual_p, exp_p)?;
                        agg_deps = merge_pack_deps(agg_deps, p_digest_deps.as_ref());
                    }
                }
                let can_cache_verified = !repo_has_shallow && gitlinks.is_empty() && parsed.unknown_algorithms.is_empty() && !is_graft;
                VerifiedCommitInfo {
                    status: CommitmentStatus::Verified,
                    unknown_companion_algorithms: parsed.unknown_algorithms,
                    reachable_grafts: BTreeSet::new(),
                    tip_submodules,
                    pack_deps: agg_deps,
                    can_cache_verified,
                }
            }
            other => {
                scratch.plain_commits += 1;
                let (status, unknown_companion_algorithms, pack_deps) = match other {
                    CommitClassOid::Plain => (CommitmentStatus::Absent, Vec::new(), cache.object_pack_deps(&oid)),
                    CommitClassOid::Stale => (CommitmentStatus::Stale, parsed.unknown_algorithms, None),
                    CommitClassOid::Unsupported => (CommitmentStatus::Unsupported { algorithms: parsed.unknown_algorithms }, Vec::new(), None),
                    CommitClassOid::Carrying { .. } => unreachable!(),
                };
                let tip_submodules = if fused {
                    let (tree, coverage, _) = compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, &GitlinkOidMap::new(), cache)?;
                    finish = Some(Finish::Plain { tree, body: Body::save(parsed.raw, &mut room) });
                    coverage
                } else {
                    scan_tree_gitlink_coverage(repo, &parsed.tree, cache)?
                };
                VerifiedCommitInfo {
                    status,
                    unknown_companion_algorithms,
                    reachable_grafts: BTreeSet::new(),
                    tip_submodules,
                    pack_deps,
                    can_cache_verified: false,
                }
            }
        };

        let pending_idx = stack.len();
        stack.push((oid, None));
        if !is_graft {
            for &p_oid in parsed.parents.iter().rev() {
                if !scratch.is_verified(cache, &p_oid) {
                    stack.push((p_oid, None));
                }
            }
        }
        stack[pending_idx].1 = Some(Pending { info, parents: parsed.parents, is_graft, finish });
    }

    Ok(())
}

fn verify_submodules_for_commit(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    commit_oid: &GitOid,
    mut cov: SubmoduleCoverage,
    allow_shallow: bool,
) -> Result<SubmoduleCoverage, ChainError> {
    let total_asserted = checked_add_cov(cov.asserted_blake3_gitlinks, cov.verified_submodules)?;
    if total_asserted == 0 {
        return Ok(cov);
    }
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::malformed("expected commit for submodule verification"));
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    let CommitClassOid::Carrying { gitlinks, .. } = parsed.class else {
        return Ok(cov);
    };
    if gitlinks.is_empty() {
        return Ok(cov);
    }

    let mut verified_now = 0usize;
    let mut scan_cache = DigestCache::memory_only();
    walk_checked_out_gitlinks(repo, &parsed.tree, &mut scan_cache, |gitlink_oid, child_path, open_sub| {
        if let Some(&expected_sub_b3) = gitlinks.get(&gitlink_oid)
            && let Some(mut sub_repo) = open_sub().map_err(ChainError::store_failure)?
        {
            if sub_repo.object_format != gitlink_oid.format() {
                return Err(ChainError::mismatch(format!(
                    "checked-out submodule at {} uses object format {}, expected {} for asserted gitlink {}",
                    child_path.display(),
                    sub_repo.object_format.as_str(),
                    gitlink_oid.format().as_str(),
                    gitlink_oid.to_hex()
                )));
            }
            let _ = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_sub_b3), allow_shallow, true)?;
            verified_now = checked_add_cov(verified_now, 1)?;
        }
        Ok(())
    })?;
    let capped = verified_now.min(total_asserted);
    cov.verified_submodules = capped;
    cov.asserted_blake3_gitlinks = total_asserted - capped;
    Ok(cov)
}

/// Independently verify locally checked-out submodule repositories referenced by `bolt-gitlink`
/// headers on `report.commit_oid` (`Sha1` or `Sha256`).
pub fn verify_checked_out_submodules_oid_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReportOid,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    report.submodules = verify_submodules_for_commit(repo, ctx, &report.commit_oid, report.submodules, allow_shallow)?;
    Ok(())
}

/// Independently verify locally checked-out submodule repositories (SHA-1 1.x compatibility API).
pub fn verify_checked_out_submodules(repo: &mut GitRepo, ctx: &ContextKeys, report: &mut VerifyReport) -> Result<(), ChainError> {
    verify_checked_out_submodules_with_options(repo, ctx, report, true)
}

/// Independently verify locally checked-out submodule repositories with explicit `allow_shallow` (SHA-1 1.x compatibility API).
pub fn verify_checked_out_submodules_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReport,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    repo.require_sha1_with("verify_checked_out_submodules", "verify_checked_out_submodules_oid_with_options").map_err(ChainError::malformed)?;
    report.submodules = verify_submodules_for_commit(repo, ctx, &GitOid::Sha1(report.commit_oid), report.submodules, allow_shallow)?;
    Ok(())
}

/// Format-aware verification of every reachable carrying commit's BLAKE3 chain (`Sha1` or `Sha256`).
pub fn verify_commit_chain_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReportOid, ChainError> {
    let mut session = VerifySession::new(allow_shallow);
    verify_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Verify every reachable carrying commit's BLAKE3 tree and parent chain (SHA-1 1.x compatibility API; fails closed on SHA-256).
pub fn verify_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, ChainError> {
    repo.require_sha1("verify_commit_chain").map_err(ChainError::malformed)?;
    let rep = verify_commit_chain_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, allow_shallow, need_tip_digest)?;
    VerifyReport::try_from(rep).map_err(ChainError::malformed)
}

/// Format-aware verification of `tip` using a shared [`VerifySession`] (`Sha1` or `Sha256`).
pub fn verify_commit_chain_in_session_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, ChainError> {
    session.bind_repo(repo);
    verify_tip(repo, ctx, tip, expected_digest, need_tip_digest, &mut session.cache, session.allow_shallow)
}

/// Verify `tip` using a shared [`VerifySession`] (SHA-1 1.x compatibility API; fails closed on SHA-256).
pub fn verify_commit_chain_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReport, ChainError> {
    repo.require_sha1("verify_commit_chain_in_session").map_err(ChainError::malformed)?;
    let rep = verify_commit_chain_in_session_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, need_tip_digest, session)?;
    VerifyReport::try_from(rep).map_err(ChainError::malformed)
}
