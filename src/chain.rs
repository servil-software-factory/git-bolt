//! `bolt-tree` / `bolt-parent` / `bolt-gitlink` header codec and BLAKE3 commit-chain verifier.
//!
//! Computes and checks 256-bit BLAKE3 digests over the canonical SHA-1-free object model in
//! [`crate::canonical`]. Explicit audit commands (`fsck`, `check`, `id`, `coverage`) run strictly
//! memory-only; hook paths (`post-commit`, `reference-transaction`) may back `DigestCache` with
//! the internal pack/loose-bound local cache (`crate::cache`).

use crate::cache::{DiskCache, PackDeps, merge_pack_deps, pack_deps_for_object};
use crate::canonical::{
    B3Digest, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, HEADER_ALGO_TOKEN, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD,
    build_canonical_commit, encode_canonical_tree, git_tree_name_cmp, has_gpgsig_header, split_header_body, validate_tree_entry_name,
};
use crate::git::{
    GitOid, GitRepo, GitTreeEntry, ObjKind, ObjectFormat, Oid, StoreError, StoreErrorKind, parse_commit_tree_and_parents_oid, parse_git_tree_oid,
    parse_tag_target_oid,
};
use crate::hex::{decode_lower_hex, to_hex};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::vec::IntoIter;

pub const HEADER_TREE_PREFIX: &[u8] = b"bolt-tree ";
pub const HEADER_PARENT_PREFIX: &[u8] = b"bolt-parent ";
pub const HEADER_GITLINK_PREFIX: &[u8] = b"bolt-gitlink ";

/// Map from submodule SHA-1 commit ID to its canonical 32-byte BLAKE3 commit ID (1.x compatibility API).
pub type GitlinkMap = BTreeMap<Oid, B3Digest>;

/// Format-aware map from submodule Git commit ID (SHA-1 or SHA-256) to its canonical BLAKE3 commit ID.
pub type GitlinkOidMap = BTreeMap<GitOid, B3Digest>;

fn gitlinks_to_oid_map(gl: &GitlinkMap) -> GitlinkOidMap {
    gl.iter().map(|(&k, &v)| (GitOid::Sha1(k), v)).collect()
}

fn gitlinks_to_sha1_map(gl: &GitlinkOidMap) -> Result<GitlinkMap, String> {
    gl.iter().map(|(&k, &v)| Ok((k.as_sha1()?, v))).collect()
}

#[derive(Clone, Debug)]
struct PlainTreeMemo {
    digest: Option<B3Digest>,
    height: usize,
    legacy_gitlinks: usize,
    deps: Option<PackDeps>,
}

#[derive(Clone, Debug, Default)]
struct CommitMemo {
    digest: Option<B3Digest>,
    digest_deps: Option<PackDeps>,
    verified: Option<VerifiedCommitInfo>,
}

/// Digest & verification memoization scoped to one operation, optionally backed by the internal
/// pack/loose-bound local disk cache for hook paths. Audit commands always construct `memory_only()`.
pub struct DigestCache {
    blobs: HashMap<GitOid, (B3Digest, Option<PackDeps>)>,
    trees_plain: HashMap<GitOid, PlainTreeMemo>,
    commits: HashMap<GitOid, CommitMemo>,
    disk: Option<DiskCache>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self { blobs: HashMap::new(), trees_plain: HashMap::new(), commits: HashMap::new(), disk: None }
    }

    /// Open a pack/loose-bound disk cache under `common_dir`, falling back silently to
    /// memory-only if disabled (`GIT_BOLT_NO_CACHE=1`) or the object store cannot be indexed.
    pub(crate) fn open_disk(common_dir: &Path, format: ObjectFormat) -> Self {
        let mut c = Self::memory_only();
        c.disk = DiskCache::open(common_dir, format);
        c
    }

    /// Atomically persist validated entries accumulated during a successful hook run.
    pub(crate) fn persist(&mut self) {
        if let Some(disk) = self.disk.as_mut() {
            disk.persist();
        }
    }

    pub fn get_blob_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(&(d, _)) = self.blobs.get(oid) {
            return Some(d);
        }
        self.disk.as_ref()?.get_blob(oid).map(|(d, _)| d)
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_blob_oid(&GitOid::Sha1(*oid))
    }

    fn get_blob_with_deps(&mut self, oid: &GitOid) -> Option<(B3Digest, Option<PackDeps>)> {
        if let Some(entry) = self.blobs.get(oid) {
            return Some(entry.clone());
        }
        let entry = self.disk.as_ref()?.get_blob(oid)?;
        self.blobs.insert(*oid, entry.clone());
        Some(entry)
    }

    pub fn get_tree_plain_oid(&self, oid: &GitOid) -> Option<(B3Digest, usize)> {
        if let Some(m) = self.trees_plain.get(oid)
            && let Some(d) = m.digest
        {
            return Some((d, m.height));
        }
        self.disk.as_ref()?.get_tree_plain(oid).map(|(d, h, _, _)| (d, h))
    }

    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize)> {
        self.get_tree_plain_oid(&GitOid::Sha1(*oid))
    }

    fn get_plain_tree_memo(&mut self, oid: &GitOid) -> Option<PlainTreeMemo> {
        if let Some(m) = self.trees_plain.get(oid) {
            if m.digest.is_some() {
                return Some(m.clone());
            }
            if let Some((d, h, legacy, deps)) = self.disk.as_ref().and_then(|disk| disk.get_tree_plain(oid)) {
                let upgraded = PlainTreeMemo { digest: Some(d), height: h, legacy_gitlinks: legacy, deps: Some(deps) };
                self.trees_plain.insert(*oid, upgraded.clone());
                return Some(upgraded);
            }
            return Some(m.clone());
        }
        let (d, h, legacy, deps) = self.disk.as_ref()?.get_tree_plain(oid)?;
        let memo = PlainTreeMemo { digest: Some(d), height: h, legacy_gitlinks: legacy, deps: Some(deps) };
        self.trees_plain.insert(*oid, memo.clone());
        Some(memo)
    }

    fn get_plain_tree_gitlinks(&self, oid: &GitOid) -> Option<(usize, usize)> {
        if let Some(m) = self.trees_plain.get(oid) {
            return Some((m.legacy_gitlinks, m.height));
        }
        self.disk.as_ref()?.get_tree_plain(oid).map(|(_, h, legacy, _)| (legacy, h))
    }

    pub fn get_commit_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        self.commits.get(oid)?.digest
    }

    pub fn get_commit(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_commit_oid(&GitOid::Sha1(*oid))
    }

    fn get_commit_with_deps(&self, oid: &GitOid) -> Option<(B3Digest, Option<PackDeps>)> {
        let m = self.commits.get(oid)?;
        Some((m.digest?, m.digest_deps.clone()))
    }

    fn get_verified(&self, oid: &GitOid) -> Option<&VerifiedCommitInfo> {
        self.commits.get(oid)?.verified.as_ref()
    }

    fn is_verified(&self, oid: &GitOid) -> bool {
        self.get_verified(oid).is_some()
    }

    fn put_blob(&mut self, oid: GitOid, dig: B3Digest) -> Option<PackDeps> {
        let deps = self.disk.as_mut().and_then(|disk| disk.put_blob(oid, dig));
        self.blobs.insert(oid, (dig, deps.clone()));
        deps
    }

    fn put_tree_plain(&mut self, oid: GitOid, memo: PlainTreeMemo) {
        if let Some(dig) = memo.digest {
            if let Some(disk) = self.disk.as_mut() {
                disk.put_tree_plain(oid, memo.deps.as_ref(), dig, memo.height, memo.legacy_gitlinks);
            }
            self.trees_plain.insert(oid, memo);
        } else if self.trees_plain.get(&oid).is_none_or(|m| m.digest.is_none()) {
            self.trees_plain.insert(oid, memo);
        }
    }

    fn put_commit_digest(&mut self, oid: GitOid, dig: B3Digest, deps: Option<PackDeps>) {
        let entry = self.commits.entry(oid).or_default();
        entry.digest = Some(dig);
        entry.digest_deps = deps;
    }

    fn put_verified(&mut self, oid: GitOid, info: VerifiedCommitInfo) {
        self.commits.entry(oid).or_default().verified = Some(info);
    }
}

/// Format-aware commit classification (`Sha1` or `Sha256`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitClassOid {
    Carrying { expected_tree: B3Digest, expected_parents: Vec<B3Digest>, gitlinks: GitlinkOidMap },
    Plain,
    Stale,
    Unsupported,
}

/// Format-aware parsed Git commit (`Sha1` or `Sha256`).
#[derive(Clone, Debug)]
pub struct ParsedCommitOid {
    pub raw: Vec<u8>,
    pub tree: GitOid,
    pub parents: Vec<GitOid>,
    pub class: CommitClassOid,
    pub unknown_algorithms: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitClass {
    Carrying {
        expected_tree: B3Digest,
        expected_parents: Vec<B3Digest>,
        gitlinks: GitlinkMap,
    },
    Plain,
    Stale,
    /// Commit carries only unrecognized `bolt-*` algorithm token(s) and no supported `blake3` headers.
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub raw: Vec<u8>,
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub class: CommitClass,
    /// Sorted unique unrecognized `bolt-*` algorithm tokens found in this commit's headers.
    pub unknown_algorithms: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    Mismatch,
    Malformed,
    Incomplete,
    ShallowBoundary,
    NotACommit,
    StoreFailure,
}

#[derive(Clone, Debug)]
pub struct ChainError {
    pub kind: ChainErrorKind,
    pub message: String,
}

impl ChainError {
    pub fn mismatch(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Mismatch, message: msg.into() }
    }
    pub fn malformed(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Malformed, message: msg.into() }
    }
    pub fn incomplete(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Incomplete, message: msg.into() }
    }
    pub fn shallow_boundary(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::ShallowBoundary, message: msg.into() }
    }
    pub fn not_a_commit(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::NotACommit, message: msg.into() }
    }
    pub fn store(e: StoreError) -> Self {
        match e.kind {
            StoreErrorKind::Missing => Self::incomplete(e.message),
            StoreErrorKind::Failed => Self { kind: ChainErrorKind::StoreFailure, message: e.message },
        }
    }
}

fn record_err(slot: &mut Option<ChainError>, err: ChainError) {
    if slot.is_none() {
        *slot = Some(err);
    }
}

fn validate_unknown_algo_token(rest: &[u8], header_name: &str, unknown: &mut BTreeSet<String>) -> Result<(), ChainError> {
    let token = rest.split(|&b| b == b' ').next().unwrap_or(b"");
    if token.is_empty() || !token.iter().all(|&b| b.is_ascii_graphic()) {
        return Err(ChainError::malformed(format!("malformed {header_name} algorithm token")));
    }
    let tok_str = std::str::from_utf8(token).map_err(|_| ChainError::malformed(format!("non-ASCII {header_name} algorithm token")))?;
    unknown.insert(tok_str.to_owned());
    Ok(())
}

fn strip_blake3_token(rest: &[u8]) -> Option<&[u8]> {
    rest.strip_prefix(HEADER_ALGO_TOKEN.as_bytes())?.strip_prefix(b" ")
}

#[derive(Default)]
struct BoltHeaderState {
    tree_claim: Option<(GitOid, B3Digest)>,
    parent_claims: Vec<B3Digest>,
    gitlinks: GitlinkOidMap,
    unknown_algos: BTreeSet<String>,
    saw_any_tree: bool,
    saw_any_non_tree: bool,
}

fn parse_bolt_header_line(line: &[u8], fmt: ObjectFormat, st: &mut BoltHeaderState) -> Result<(), ChainError> {
    if let Some(rest) = line.strip_prefix(HEADER_TREE_PREFIX) {
        st.saw_any_tree = true;
        if let Some(args) = strip_blake3_token(rest) {
            let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed("non-UTF-8 bolt-tree header"))?;
            let mut it = s.split(' ');
            let (Some(tree_hex), Some(dig_hex), None) = (it.next(), it.next(), it.next()) else {
                return Err(ChainError::malformed(format!("malformed bolt-tree blake3 header: {s:?}")));
            };
            if st.tree_claim.is_some() {
                return Err(ChainError::malformed("duplicate bolt-tree blake3 headers"));
            }
            let claim_tree = GitOid::from_hex(tree_hex, fmt).map_err(|e| ChainError::malformed(format!("bad bolt-tree id: {e}")))?;
            let claim_dig = decode_lower_hex::<32>(dig_hex).map_err(|e| ChainError::malformed(format!("bad bolt-tree digest: {e}")))?;
            st.tree_claim = Some((claim_tree, claim_dig));
        } else if rest == HEADER_ALGO_TOKEN.as_bytes() {
            return Err(ChainError::malformed("malformed bolt-tree blake3 header: missing arguments"));
        } else {
            validate_unknown_algo_token(rest, "bolt-tree", &mut st.unknown_algos)?;
        }
    } else if let Some(rest) = line.strip_prefix(HEADER_PARENT_PREFIX) {
        st.saw_any_non_tree = true;
        if let Some(args) = strip_blake3_token(rest) {
            let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed("non-UTF-8 bolt-parent header"))?;
            if s.contains(' ') {
                return Err(ChainError::malformed(format!("malformed bolt-parent blake3 header: {s:?}")));
            }
            st.parent_claims.push(decode_lower_hex::<32>(s).map_err(|e| ChainError::malformed(format!("bad bolt-parent digest: {e}")))?);
        } else if rest == HEADER_ALGO_TOKEN.as_bytes() {
            return Err(ChainError::malformed("malformed bolt-parent blake3 header: missing digest"));
        } else {
            validate_unknown_algo_token(rest, "bolt-parent", &mut st.unknown_algos)?;
        }
    } else if let Some(rest) = line.strip_prefix(HEADER_GITLINK_PREFIX) {
        st.saw_any_non_tree = true;
        if let Some(args) = strip_blake3_token(rest) {
            let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed("non-UTF-8 bolt-gitlink header"))?;
            let mut it = s.split(' ');
            let (Some(sub_hex), Some(b3_hex), None) = (it.next(), it.next(), it.next()) else {
                return Err(ChainError::malformed(format!("malformed bolt-gitlink blake3 header: {s:?}")));
            };
            let sub_oid = GitOid::from_hex(sub_hex, fmt).map_err(|e| ChainError::malformed(format!("bad bolt-gitlink oid: {e}")))?;
            let sub_b3 = decode_lower_hex::<32>(b3_hex).map_err(|e| ChainError::malformed(format!("bad bolt-gitlink digest: {e}")))?;
            if let Some(prev) = st.gitlinks.insert(sub_oid, sub_b3)
                && prev != sub_b3
            {
                return Err(ChainError::malformed("conflicting duplicate bolt-gitlink headers"));
            }
        } else if rest == HEADER_ALGO_TOKEN.as_bytes() {
            return Err(ChainError::malformed("malformed bolt-gitlink blake3 header: missing arguments"));
        } else {
            validate_unknown_algo_token(rest, "bolt-gitlink", &mut st.unknown_algos)?;
        }
    }
    Ok(())
}

/// Parse a raw commit's `tree`, `parent`, and `bolt-*` headers for `fmt`; on failure, still
/// finishes collecting any valid unknown companion algorithm tokens alongside the first [`ChainError`].
fn parse_commit_detailed(raw: Vec<u8>, fmt: ObjectFormat) -> Result<ParsedCommitOid, (ChainError, Vec<String>)> {
    let mut first_err: Option<ChainError> = None;
    let tree_parents = match parse_commit_tree_and_parents_oid(&raw, fmt) {
        Ok(tp) => Some(tp),
        Err(e) => {
            first_err = Some(ChainError::malformed(e));
            None
        }
    };
    let (header_bytes, _) = split_header_body(&raw);
    let mut st = BoltHeaderState::default();

    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            continue;
        }
        if let Err(e) = parse_bolt_header_line(line, fmt, &mut st) {
            record_err(&mut first_err, e);
        }
    }

    let unknown_algorithms: Vec<String> = st.unknown_algos.into_iter().collect();
    if let Some(err) = first_err {
        return Err((err, unknown_algorithms));
    }
    if st.saw_any_non_tree && !st.saw_any_tree {
        return Err((ChainError::malformed("bolt-parent/bolt-gitlink header(s) without bolt-tree header"), unknown_algorithms));
    }
    let (tree, parents) = tree_parents.expect("valid tree/parents when first_err is None");

    let class = match st.tree_claim {
        None if st.parent_claims.is_empty() && st.gitlinks.is_empty() => {
            if unknown_algorithms.is_empty() {
                CommitClassOid::Plain
            } else {
                CommitClassOid::Unsupported
            }
        }
        None => return Err((ChainError::malformed("bolt-parent/bolt-gitlink blake3 header(s) without bolt-tree header"), unknown_algorithms)),
        Some((claim_tree, claim_dig)) => {
            if st.parent_claims.len() != parents.len() {
                return Err((
                    ChainError::malformed(format!("bolt-parent count ({}) does not match commit parent count ({})", st.parent_claims.len(), parents.len())),
                    unknown_algorithms,
                ));
            }
            if claim_tree != tree {
                CommitClassOid::Stale
            } else {
                CommitClassOid::Carrying { expected_tree: claim_dig, expected_parents: st.parent_claims, gitlinks: st.gitlinks }
            }
        }
    };

    Ok(ParsedCommitOid { raw, tree, parents, class, unknown_algorithms })
}

/// Format-aware commit header parser (`ObjectFormat::Sha1` or `ObjectFormat::Sha256`).
pub fn parse_commit_oid(raw: Vec<u8>, fmt: ObjectFormat) -> Result<ParsedCommitOid, ChainError> {
    parse_commit_detailed(raw, fmt).map_err(|(e, _)| e)
}

/// Parse a raw SHA-1 commit object's `tree`, `parent`, `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers (1.x compatibility API).
pub fn parse_commit(raw: Vec<u8>) -> Result<ParsedCommit, ChainError> {
    let p = parse_commit_oid(raw, ObjectFormat::Sha1)?;
    let tree = p.tree.as_sha1().map_err(ChainError::malformed)?;
    let parents = p.parents.into_iter().map(|o| o.as_sha1().map_err(ChainError::malformed)).collect::<Result<Vec<_>, _>>()?;
    let class = match p.class {
        CommitClassOid::Carrying { expected_tree, expected_parents, gitlinks } => {
            let gl = gitlinks_to_sha1_map(&gitlinks).map_err(ChainError::malformed)?;
            CommitClass::Carrying { expected_tree, expected_parents, gitlinks: gl }
        }
        CommitClassOid::Plain => CommitClass::Plain,
        CommitClassOid::Stale => CommitClass::Stale,
        CommitClassOid::Unsupported => CommitClass::Unsupported,
    };
    Ok(ParsedCommit { raw: p.raw, tree, parents, class, unknown_algorithms: p.unknown_algorithms })
}

/// Stream a blob from `git cat-file --batch-command` into single-threaded BLAKE3 (`CTX_FILE`).
pub fn hash_blob_streaming_oid(repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    hash_blob_streaming_with_deps(repo, ctx, oid, cache).map(|(d, _)| d)
}

/// Stream a SHA-1 blob into single-threaded BLAKE3 (`CTX_FILE`) (1.x compatibility API).
pub fn hash_blob_streaming(repo: &mut GitRepo, ctx: &ContextKeys, oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    hash_blob_streaming_oid(repo, ctx, &GitOid::Sha1(*oid), cache)
}

fn hash_blob_streaming_with_deps(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    oid: &GitOid,
    cache: &mut DigestCache,
) -> Result<(B3Digest, Option<PackDeps>), ChainError> {
    if let Some(hit) = cache.get_blob_with_deps(oid) {
        return Ok(hit);
    }
    let dig = repo.stream_object_oid(
        oid,
        ObjKind::Blob,
        ChainError::store,
        |kind| ChainError::mismatch(format!("expected blob for {}, got {}", oid.to_hex(), kind.as_str())),
        |size, reader| {
            let mut buf = [0u8; SMALL_BLOB_THRESHOLD];
            if size <= u64::try_from(SMALL_BLOB_THRESHOLD).unwrap() {
                let len = usize::try_from(size).unwrap();
                reader.read_exact(&mut buf[..len]).map_err(|e| ChainError::store(StoreError::failed(format!("blob read: {e}"))))?;
                Ok(*TreeHasher::new(Mode::DeriveKeyWith(&ctx.file)).on_this_core().hash(&buf[..len]).as_bytes())
            } else {
                let mut hasher = convenience::Hasher::new(Mode::DeriveKeyWith(&ctx.file), None);
                let mut remaining = size;
                while remaining > 0 {
                    let want = usize::try_from(remaining.min(u64::try_from(SMALL_BLOB_THRESHOLD).unwrap())).unwrap();
                    reader.read_exact(&mut buf[..want]).map_err(|e| ChainError::store(StoreError::failed(format!("blob stream read: {e}"))))?;
                    hasher.update(&buf[..want]);
                    remaining -= u64::try_from(want).unwrap();
                }
                Ok(*hasher.finalize().as_bytes())
            }
        },
    )?;
    let deps = cache.put_blob(*oid, dig);
    Ok((dig, deps))
}

const MAX_CHECKOUT_SCAN_NODES: usize = 100_000;

fn path_in_allowed_roots(path: &Path, canon_child: &Path, canon_modules: Option<&Path>) -> bool {
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    canon.starts_with(canon_child) || canon_modules.is_some_and(|m| canon.starts_with(m))
}

/// Open a checked-out submodule at `child_path` ONLY when `child_path` is a non-symlink directory
/// inside `canon_work_tree`, any `.git` gitdir pointer stays within the allowed containment roots
/// before opening, and BOTH resolved `git_dir` and `common_dir` sit inside `canon_child` or
/// `<super_common_dir>/modules/` (Audit round-3 A14 & round-4 hardening).
fn open_contained_submodule(canon_work_tree: &Path, canon_modules: Option<&Path>, child_path: &Path) -> Result<Option<GitRepo>, String> {
    let Ok(child_meta) = std::fs::symlink_metadata(child_path) else {
        return Ok(None);
    };
    if !child_meta.file_type().is_dir() {
        return Ok(None);
    }
    let Ok(canon_child) = std::fs::canonicalize(child_path) else {
        return Ok(None);
    };
    if !canon_child.starts_with(canon_work_tree) {
        return Ok(None);
    }
    let dot_git = child_path.join(".git");
    let Ok(dg_meta) = std::fs::symlink_metadata(&dot_git) else {
        return Ok(None);
    };
    if dg_meta.file_type().is_symlink() {
        return Ok(None);
    }
    if dg_meta.file_type().is_file() {
        let Ok(raw) = std::fs::read_to_string(&dot_git) else {
            return Ok(None);
        };
        let Some(rest) = raw.lines().next().and_then(|l| l.strip_prefix("gitdir:")) else {
            return Ok(None);
        };
        let target_raw = Path::new(rest.trim());
        let resolved = if target_raw.is_absolute() { target_raw.to_path_buf() } else { canon_child.join(target_raw) };
        if !path_in_allowed_roots(&resolved, &canon_child, canon_modules) {
            return Ok(None);
        }
    } else if !dg_meta.file_type().is_dir() {
        return Ok(None);
    }
    let sub_repo = GitRepo::open(Some(&canon_child))?;
    if path_in_allowed_roots(&sub_repo.git_dir, &canon_child, canon_modules) && path_in_allowed_roots(&sub_repo.common_dir, &canon_child, canon_modules) {
        Ok(Some(sub_repo))
    } else {
        Ok(None)
    }
}

/// Walk `root_tree` and invoke `visit(gitlink_oid, &canon_work_tree, canon_modules, &child_path)`
/// for every gitlink entry whose real, symlink-free working-tree checkout contains a `.git` entry.
/// Skips nonexistent or symlinked working-tree directories before descending and caps total
/// visited nodes so shared-subtree DAGs cannot cause exponential path expansion.
/// Memoized object-only check for whether `tree_oid` or any of its subtrees contains at
/// least one `160000` gitlink entry. Lets `walk_checked_out_gitlinks` skip gitlink-free
/// subtrees in O(tree objects) without touching disk or consuming the checkout scan budget.
fn tree_has_gitlink(repo: &mut GitRepo, root_oid: &GitOid, cache: Option<&DigestCache>, memo: &mut HashMap<GitOid, bool>) -> Result<bool, ChainError> {
    if let Some(&has) = memo.get(root_oid) {
        return Ok(has);
    }
    if let Some(c) = cache
        && let Some((gl, _)) = c.get_plain_tree_gitlinks(root_oid)
    {
        let has = gl > 0;
        memo.insert(*root_oid, has);
        return Ok(has);
    }
    struct Frame {
        oid: GitOid,
        children: IntoIter<GitOid>,
        has: bool,
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut active: HashSet<GitOid> = HashSet::new();
    let push_tree = |repo: &mut GitRepo,
                     oid: GitOid,
                     stack: &mut Vec<Frame>,
                     active: &mut HashSet<GitOid>,
                     memo: &mut HashMap<GitOid, bool>|
     -> Result<Option<bool>, ChainError> {
        if let Some(&h) = memo.get(&oid) {
            return Ok(Some(h));
        }
        if let Some(c) = cache
            && let Some((gl, _)) = c.get_plain_tree_gitlinks(&oid)
        {
            let h = gl > 0;
            memo.insert(oid, h);
            return Ok(Some(h));
        }
        if stack.len() >= MAX_TREE_DEPTH || !active.insert(oid) {
            return Err(ChainError::mismatch("git tree cycle or excessive depth"));
        }
        let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
        if kind != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while scanning gitlinks"));
        }
        let mut subtrees = Vec::new();
        let mut has = false;
        for e in parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)? {
            if e.is_gitlink {
                has = true;
            } else if e.is_dir {
                subtrees.push(e.oid);
            }
        }
        if has {
            active.remove(&oid);
            memo.insert(oid, true);
            return Ok(Some(true));
        }
        stack.push(Frame { oid, children: subtrees.into_iter(), has: false });
        Ok(None)
    };
    if let Some(h) = push_tree(repo, *root_oid, &mut stack, &mut active, memo)? {
        return Ok(h);
    }
    while let Some(top) = stack.last_mut() {
        if top.has {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            memo.insert(done.oid, true);
            if let Some(parent) = stack.last_mut() {
                parent.has = true;
            }
            continue;
        }
        if let Some(child) = top.children.next() {
            if let Some(true) = push_tree(repo, child, &mut stack, &mut active, memo)?
                && let Some(parent) = stack.last_mut()
            {
                parent.has = true;
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            memo.insert(done.oid, done.has);
            if done.has
                && let Some(parent) = stack.last_mut()
            {
                parent.has = true;
            }
        }
    }
    Ok(memo.get(root_oid).copied().unwrap_or(false))
}

fn walk_checked_out_gitlinks<F>(repo: &mut GitRepo, root_tree: &GitOid, cache: Option<&DigestCache>, mut visit: F) -> Result<(), ChainError>
where
    F: FnMut(GitOid, &Path, Option<&Path>, &Path) -> Result<(), ChainError>,
{
    let Some(work_tree) = repo.work_tree() else {
        return Ok(());
    };
    let Ok(canon_wt) = std::fs::canonicalize(&work_tree) else {
        return Ok(());
    };
    let mut has_gl_memo: HashMap<GitOid, bool> = HashMap::new();
    if !tree_has_gitlink(repo, root_tree, cache, &mut has_gl_memo)? {
        return Ok(());
    }
    let canon_modules = std::fs::canonicalize(repo.common_dir.join("modules")).ok();
    let mut stack: Vec<(GitOid, PathBuf, usize)> = vec![(*root_tree, canon_wt.clone(), 0)];
    let mut seen: HashSet<(GitOid, PathBuf)> = HashSet::new();
    let mut visited_nodes = 0usize;
    while let Some((tree_oid, dir_path, depth)) = stack.pop() {
        if depth >= MAX_TREE_DEPTH || !seen.insert((tree_oid, dir_path.clone())) {
            continue;
        }
        if !tree_has_gitlink(repo, &tree_oid, cache, &mut has_gl_memo)? {
            continue;
        }
        visited_nodes += 1;
        if visited_nodes > MAX_CHECKOUT_SCAN_NODES {
            return Err(ChainError::malformed("checked-out submodule scan exceeded node budget"));
        }
        let (kind, raw) = repo.read_object_oid(&tree_oid).map_err(ChainError::store)?;
        if kind != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while scanning gitlinks"));
        }
        for e in parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)? {
            let Ok(name_str) = std::str::from_utf8(&e.name) else {
                continue;
            };
            let child_path = dir_path.join(name_str);
            if e.is_dir {
                if tree_has_gitlink(repo, &e.oid, cache, &mut has_gl_memo)? && std::fs::symlink_metadata(&child_path).is_ok_and(|m| m.file_type().is_dir()) {
                    stack.push((e.oid, child_path, depth + 1));
                }
            } else if e.is_gitlink && std::fs::symlink_metadata(child_path.join(".git")).is_ok() {
                visit(e.oid, &canon_wt, canon_modules.as_deref(), &child_path)?;
            }
        }
    }
    Ok(())
}

/// Resolve any locally checked-out submodule gitlinks inside `root_tree` into a `GitlinkOidMap`.
/// Verifies each submodule commit chain before recording its BLAKE3 digest so forged submodule
/// headers are never copied into `bolt-gitlink`.
pub fn resolve_local_gitlinks_oid(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &GitOid) -> Result<GitlinkOidMap, ChainError> {
    let empty = DigestCache::memory_only();
    resolve_local_gitlinks_cached(repo, ctx, root_tree, &empty)
}

/// Resolve locally checked-out SHA-1 submodule gitlinks (1.x compatibility API).
pub fn resolve_local_gitlinks(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &Oid) -> Result<GitlinkMap, ChainError> {
    let gl = resolve_local_gitlinks_oid(repo, ctx, &GitOid::Sha1(*root_tree))?;
    gitlinks_to_sha1_map(&gl).map_err(ChainError::malformed)
}

fn resolve_local_gitlinks_cached(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &GitOid, cache: &DigestCache) -> Result<GitlinkOidMap, ChainError> {
    let mut out = BTreeMap::new();
    walk_checked_out_gitlinks(repo, root_tree, Some(cache), |gitlink_oid, canon_wt, canon_modules, child_path| {
        if !out.contains_key(&gitlink_oid)
            && let Ok(Some(mut sub_repo)) = open_contained_submodule(canon_wt, canon_modules, child_path)
            && sub_repo.object_format == gitlink_oid.format()
            && let Ok(rep) = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, true, true)
            && let Some(sub_b3) = rep.digest
        {
            out.insert(gitlink_oid, sub_b3);
        }
        Ok(())
    })?;
    Ok(out)
}

/// Compute the canonical BLAKE3 directory digest (`CTX_DIR`, `SPEC.md §2.2`) of `root_oid`.
pub fn compute_tree_digest_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    gitlinks: &GitlinkOidMap,
    cache: &mut DigestCache,
) -> Result<B3Digest, ChainError> {
    compute_tree_digest_with_coverage(repo, ctx, root_oid, gitlinks, cache).map(|(dig, _, _)| dig)
}

/// Compute the canonical BLAKE3 directory digest for a SHA-1 tree (1.x compatibility API).
pub fn compute_tree_digest(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &Oid,
    gitlinks: &GitlinkMap,
    cache: &mut DigestCache,
) -> Result<B3Digest, ChainError> {
    let gl = gitlinks_to_oid_map(gitlinks);
    compute_tree_digest_oid(repo, ctx, &GitOid::Sha1(*root_oid), &gl, cache)
}

fn compute_tree_digest_with_coverage(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    gitlinks: &GitlinkOidMap,
    cache: &mut DigestCache,
) -> Result<(B3Digest, SubmoduleCoverage, Option<PackDeps>), ChainError> {
    let (dig_opt, cov, deps) = walk_tree(repo, Some(ctx), root_oid, gitlinks, cache)?;
    Ok((dig_opt.expect("digest walk always produces a digest"), cov, deps))
}

fn validate_raw_tree_entries(entries: &[GitTreeEntry]) -> Result<(), String> {
    let mut seen_names: HashSet<&[u8]> = HashSet::with_capacity(entries.len());
    for (idx, e) in entries.iter().enumerate() {
        validate_tree_entry_name(&e.name)?;
        if !seen_names.insert(e.name.as_slice()) {
            return Err(format!("duplicate tree entry {:?}", String::from_utf8_lossy(&e.name)));
        }
        if idx > 0 {
            let prev = &entries[idx - 1];
            if git_tree_name_cmp(&prev.name, prev.is_dir, &e.name, e.is_dir) != Ordering::Less {
                return Err(format!("unsorted tree entries: {:?} >= {:?}", String::from_utf8_lossy(&prev.name), String::from_utf8_lossy(&e.name)));
            }
        }
    }
    Ok(())
}

fn checked_add_cov(a: usize, b: usize) -> Result<usize, ChainError> {
    a.checked_add(b).ok_or_else(|| ChainError::malformed("submodule coverage count overflow"))
}

/// Unified iterative post-order tree walker for both full canonical BLAKE3 tree hashing
/// (`ctx: Some(...)`) and count-only legacy gitlink scans on plain/stale/unsupported commits
/// (`ctx: None`, zero blob I/O or hashing).
fn walk_tree(
    repo: &mut GitRepo,
    ctx: Option<&ContextKeys>,
    root_oid: &GitOid,
    gitlinks: &GitlinkOidMap,
    cache: &mut DigestCache,
) -> Result<(Option<B3Digest>, SubmoduleCoverage, Option<PackDeps>), ChainError> {
    let need_digest = ctx.is_some();
    let use_plain_cache = gitlinks.is_empty();
    if use_plain_cache
        && let Some(m) = cache.get_plain_tree_memo(root_oid)
        && (!need_digest || m.digest.is_some())
    {
        return Ok((m.digest, SubmoduleCoverage { legacy_sha1_gitlinks: m.legacy_gitlinks, asserted_blake3_gitlinks: 0, verified_submodules: 0 }, m.deps));
    }

    struct Frame {
        oid: GitOid,
        entries: IntoIter<GitTreeEntry>,
        canon: Vec<CanonicalTreeEntry>,
        max_child_height: usize,
        legacy_gl: usize,
        asserted_gl: usize,
        deps: Option<PackDeps>,
    }

    let (kind, raw) = repo.read_object_oid(root_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected tree for {}, got {}", root_oid.to_hex(), kind.as_str())));
    }
    let entries = parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)?;
    if need_digest {
        validate_raw_tree_entries(&entries).map_err(ChainError::mismatch)?;
    }
    let root_deps = if need_digest && use_plain_cache { pack_deps_for_object(cache.disk.as_ref(), root_oid) } else { None };
    let mut stack =
        vec![Frame { oid: *root_oid, entries: entries.into_iter(), canon: Vec::new(), max_child_height: 0, legacy_gl: 0, asserted_gl: 0, deps: root_deps }];
    let mut active = HashSet::new();
    active.insert(*root_oid);
    let mut local_trees: HashMap<GitOid, (Option<B3Digest>, usize, usize, usize)> = HashMap::new();
    let mut matched_gitlinks: HashSet<GitOid> = HashSet::new();

    loop {
        let cur_depth = stack.len();
        let top = stack.last_mut().unwrap();
        if let Some(e) = top.entries.next() {
            if e.is_gitlink {
                let target = match gitlinks.get(&e.oid) {
                    Some(&b3) => {
                        top.asserted_gl = checked_add_cov(top.asserted_gl, 1)?;
                        matched_gitlinks.insert(e.oid);
                        GitlinkTarget::Blake3(b3)
                    }
                    None => {
                        top.legacy_gl = checked_add_cov(top.legacy_gl, 1)?;
                        match e.oid {
                            GitOid::Sha1(b) => GitlinkTarget::LegacySha1(b),
                            GitOid::Sha256(b) => GitlinkTarget::LegacySha256(b),
                        }
                    }
                };
                if need_digest {
                    top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Gitlink(target) });
                }
            } else if e.is_dir {
                let cached = if use_plain_cache {
                    cache.get_plain_tree_memo(&e.oid).filter(|m| !need_digest || m.digest.is_some()).map(|m| (m.digest, m.height, m.legacy_gitlinks, 0, m.deps))
                } else {
                    local_trees.get(&e.oid).map(|&(d, h, l, a)| (d, h, l, a, None))
                };
                if let Some((dig_opt, child_h, child_legacy, child_asserted, child_deps)) = cached {
                    if cur_depth + child_h > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.max_child_height = top.max_child_height.max(child_h);
                    top.legacy_gl = checked_add_cov(top.legacy_gl, child_legacy)?;
                    top.asserted_gl = checked_add_cov(top.asserted_gl, child_asserted)?;
                    if need_digest && let Some(d) = dig_opt {
                        top.deps = merge_pack_deps(top.deps.take(), child_deps.as_ref());
                        top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree(d) });
                    }
                } else {
                    if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    let (ck, craw) = repo.read_object_oid(&e.oid).map_err(ChainError::store)?;
                    if ck != ObjKind::Tree {
                        return Err(ChainError::mismatch(format!("expected subtree for {}, got {}", e.oid.to_hex(), ck.as_str())));
                    }
                    let centries = parse_git_tree_oid(&craw, repo.object_format).map_err(ChainError::mismatch)?;
                    if need_digest {
                        validate_raw_tree_entries(&centries).map_err(ChainError::mismatch)?;
                    }
                    let cdeps = if need_digest && use_plain_cache { pack_deps_for_object(cache.disk.as_ref(), &e.oid) } else { None };
                    if need_digest {
                        top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree([0u8; 32]) });
                    }
                    stack.push(Frame {
                        oid: e.oid,
                        entries: centries.into_iter(),
                        canon: Vec::new(),
                        max_child_height: 0,
                        legacy_gl: 0,
                        asserted_gl: 0,
                        deps: cdeps,
                    });
                }
            } else if let Some(ctx) = ctx {
                let (d, bdeps) = hash_blob_streaming_with_deps(repo, ctx, &e.oid, cache)?;
                top.deps = merge_pack_deps(top.deps.take(), bdeps.as_ref());
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Blob(d) });
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let dig_opt = match ctx {
                Some(ctx) => {
                    let encoded = encode_canonical_tree(&done.canon).map_err(ChainError::mismatch)?;
                    Some(ctx.hash_dir(&encoded))
                }
                None => None,
            };
            let height = done.max_child_height + 1;
            if use_plain_cache {
                cache.put_tree_plain(
                    done.oid,
                    PlainTreeMemo { digest: dig_opt, height, legacy_gitlinks: done.legacy_gl, deps: dig_opt.and_then(|_| done.deps.clone()) },
                );
            } else {
                local_trees.insert(done.oid, (dig_opt, height, done.legacy_gl, done.asserted_gl));
            }
            if let Some(parent) = stack.last_mut() {
                parent.max_child_height = parent.max_child_height.max(height);
                parent.legacy_gl = checked_add_cov(parent.legacy_gl, done.legacy_gl)?;
                parent.asserted_gl = checked_add_cov(parent.asserted_gl, done.asserted_gl)?;
                if let Some(dig) = dig_opt {
                    parent.deps = merge_pack_deps(parent.deps.take(), done.deps.as_ref());
                    parent.canon.last_mut().unwrap().target = CanonicalTreeTarget::Tree(dig);
                }
            } else {
                // Audit C4: Reject any `bolt-gitlink` header that matches no gitlink entry in the
                // commit's tree so unmatched headers cannot be attached as malleable no-ops.
                if need_digest && matched_gitlinks.len() != gitlinks.len() {
                    return Err(ChainError::malformed("unmatched bolt-gitlink header(s) not present in commit tree"));
                }
                return Ok((
                    dig_opt,
                    SubmoduleCoverage { legacy_sha1_gitlinks: done.legacy_gl, asserted_blake3_gitlinks: done.asserted_gl, verified_submodules: 0 },
                    done.deps,
                ));
            }
        }
    }
}

/// Compute the canonical hash-algorithm-free BLAKE3 commit ID (`CTX_COMMIT`, `SPEC.md §2.3`).
pub fn compute_commit_digest_oid(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    compute_commit_digest_with_deps(repo, ctx, root_oid, cache, None).map(|(d, _)| d)
}

/// Compute the canonical BLAKE3 commit ID for a SHA-1 commit (1.x compatibility API).
pub fn compute_commit_digest(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    compute_commit_digest_oid(repo, ctx, &GitOid::Sha1(*root_oid), cache)
}

fn compute_commit_digest_with_deps(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    cache: &mut DigestCache,
    mut staged: Option<&mut HashMap<GitOid, (B3Digest, Option<PackDeps>)>>,
) -> Result<(B3Digest, Option<PackDeps>), ChainError> {
    if let Some(hit) = staged.as_deref().and_then(|m| m.get(root_oid).cloned()).or_else(|| cache.get_commit_with_deps(root_oid)) {
        return Ok(hit);
    }

    let mut stack: Vec<(GitOid, Option<ParsedCommitOid>)> = vec![(*root_oid, None)];
    let mut active: HashSet<GitOid> = HashSet::new();
    let mut shallow_blocked: HashSet<GitOid> = HashSet::new();
    let mut first_shallow_graft: Option<GitOid> = None;

    while let Some((oid, parsed_opt)) = stack.pop() {
        let parsed = match parsed_opt {
            Some(p) => p,
            None => {
                if shallow_blocked.contains(&oid) || staged.as_deref().is_some_and(|m| m.contains_key(&oid)) || cache.get_commit_oid(&oid).is_some() {
                    continue;
                }
                if !active.insert(oid) {
                    return Err(ChainError::mismatch(format!("commit graph cycle at {}", oid.to_hex())));
                }
                let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
                if kind != ObjKind::Commit {
                    return Err(ChainError::mismatch(format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str())));
                }
                let p = parse_commit_oid(raw, repo.object_format)?;
                if let CommitClassOid::Carrying { ref expected_tree, ref expected_parents, .. } = p.class {
                    active.remove(&oid);
                    let canon = build_canonical_commit(expected_tree, expected_parents, &p.raw);
                    let cdeps = pack_deps_for_object(cache.disk.as_ref(), &oid);
                    let dig = ctx.hash_commit(&canon);
                    if let Some(m) = staged.as_deref_mut() {
                        m.insert(oid, (dig, cdeps));
                    } else {
                        cache.put_commit_digest(oid, dig, cdeps);
                    }
                    continue;
                }
                // Audit I1 + RC-2: Always verify this plain commit's tree/blobs BEFORE checking
                // shallow truncation, and if it IS a `.git/shallow` graft, mark it shallow-blocked
                // instead of early-returning so every sibling merge arm above declared grafts is
                // still fully verified (never masking a missing blob on another arm!).
                let empty_gl = GitlinkOidMap::new();
                let _ = compute_tree_digest_with_coverage(repo, ctx, &p.tree, &empty_gl, cache)?;
                if repo.shallow_oids.contains(&oid) && !p.parents.is_empty() {
                    active.remove(&oid);
                    shallow_blocked.insert(oid);
                    if first_shallow_graft.is_none() {
                        first_shallow_graft = Some(oid);
                    }
                    continue;
                }
                let missing_parents: Vec<GitOid> = p
                    .parents
                    .iter()
                    .copied()
                    .filter(|pid| {
                        !shallow_blocked.contains(pid) && staged.as_deref().is_none_or(|m| !m.contains_key(pid)) && cache.get_commit_oid(pid).is_none()
                    })
                    .collect();
                if !missing_parents.is_empty() {
                    stack.push((oid, Some(p)));
                    for pid in missing_parents.into_iter().rev() {
                        stack.push((pid, None));
                    }
                    continue;
                }
                p
            }
        };
        active.remove(&oid);
        if parsed.parents.iter().any(|pid| shallow_blocked.contains(pid)) {
            shallow_blocked.insert(oid);
            continue;
        }
        let empty_gl = GitlinkOidMap::new();
        let (tree_dig, _, tree_deps) = compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, &empty_gl, cache)?;
        let mut deps = merge_pack_deps(pack_deps_for_object(cache.disk.as_ref(), &oid), tree_deps.as_ref());
        let mut parent_digs = Vec::with_capacity(parsed.parents.len());
        for pid in &parsed.parents {
            let (pd, pdeps) = staged
                .as_deref()
                .and_then(|m| m.get(pid).cloned())
                .or_else(|| cache.get_commit_with_deps(pid))
                .ok_or_else(|| ChainError::mismatch("missing computed parent digest"))?;
            deps = merge_pack_deps(deps, pdeps.as_ref());
            parent_digs.push(pd);
        }
        let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
        let dig = ctx.hash_commit(&canon);
        if let Some(m) = staged.as_deref_mut() {
            m.insert(oid, (dig, deps));
        } else {
            cache.put_commit_digest(oid, dig, deps);
        }
    }

    if let Some(graft) = first_shallow_graft {
        return Err(ChainError::shallow_boundary(format!("plain ancestor {} is a .git/shallow graft", graft.to_hex())));
    }

    staged
        .as_deref()
        .and_then(|m| m.get(root_oid).cloned())
        .or_else(|| cache.get_commit_with_deps(root_oid))
        .ok_or_else(|| ChainError::mismatch("failed to compute commit digest"))
}

/// Peel up to 64 annotated tag layers to a commit, checking declared target types and rejecting cycles.
pub fn peel_to_commit_oid(repo: &mut GitRepo, start: &GitOid) -> Result<GitOid, ChainError> {
    let mut cur = *start;
    let mut seen = HashSet::new();
    let mut expected_kind: Option<ObjKind> = None;
    for _ in 0..=64 {
        if !seen.insert(cur) {
            return Err(ChainError::mismatch("tag cycle"));
        }
        let (kind, _) = repo.object_info_oid(&cur).map_err(ChainError::store)?;
        if let Some(exp) = expected_kind
            && kind != exp
        {
            return Err(ChainError::mismatch(format!("tag target type mismatch: declared {}, actual {}", exp.as_str(), kind.as_str())));
        }
        match kind {
            ObjKind::Commit => return Ok(cur),
            ObjKind::Tag => {
                let (_, raw) = repo.read_object_oid(&cur).map_err(ChainError::store)?;
                let (next, decl_kind) = parse_tag_target_oid(&raw, repo.object_format).map_err(ChainError::mismatch)?;
                cur = next;
                expected_kind = Some(decl_kind);
            }
            other => return Err(ChainError::not_a_commit(format!("expected commit or tag, got {}", other.as_str()))),
        }
    }
    Err(ChainError::mismatch("tag chain exceeds depth 64"))
}

/// Peel up to 64 annotated tag layers to a SHA-1 commit (1.x compatibility API).
pub fn peel_to_commit(repo: &mut GitRepo, start: &Oid) -> Result<Oid, ChainError> {
    peel_to_commit_oid(repo, &GitOid::Sha1(*start))?.as_sha1().map_err(ChainError::malformed)
}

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
    /// Gitlink entries encoded with legacy `0x01 || sha1[20]` (partial coverage — no BLAKE3 binding).
    pub legacy_sha1_gitlinks: usize,
    /// Gitlink entries encoded with `0x02 || sub_b3` via superproject `bolt-gitlink` header
    /// without independently verifying the submodule's own raw objects.
    pub asserted_blake3_gitlinks: usize,
    /// Submodules whose own raw objects were independently verified locally against `sub_b3`.
    pub verified_submodules: usize,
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

impl VerifyReportOid {
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        let hex = self.commit_oid.to_hex();
        match &self.status {
            CommitmentStatus::Verified => self.digest.ok_or_else(|| "commit verified without computed digest (call with need_tip_digest = true)".to_string()),
            CommitmentStatus::Absent => Err(format!("commit {hex} has no BLAKE3 commitment (status: absent)")),
            CommitmentStatus::Stale => Err(format!("commit {hex} has stale BLAKE3 headers (status: stale)")),
            CommitmentStatus::Unsupported { algorithms } => {
                Err(format!("commit {hex} carries only unsupported bolt algorithm(s): {} (status: unsupported)", algorithms.join(", ")))
            }
            CommitmentStatus::Malformed { message } => Err(format!("commit {hex} has malformed bolt headers: {message} (status: malformed)")),
            CommitmentStatus::DigestMismatch { message } => Err(format!("commit {hex} failed BLAKE3 digest verification: {message} (status: digest_mismatch)")),
        }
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
        VerifyReportOid::from(self).require_verified()
    }
}

#[derive(Clone, Debug)]
struct VerifiedCommitInfo {
    status: CommitmentStatus,
    unknown_companion_algorithms: Vec<String>,
    reachable_grafts: BTreeSet<GitOid>,
    tip_submodules: SubmoduleCoverage,
    pack_deps: Option<PackDeps>,
    can_cache_verified: bool,
}

/// Reusable multi-ref verification state bound to a single `allow_shallow` mode.
/// Sharing one `VerifySession` across refs (e.g., `fsck`, `coverage`, `verify_ref_batch`)
/// turns `O(refs * commits)` verification into `O(refs + unique_commits)` while preserving
/// exact per-tip ancestry and submodule coverage on cache hits and regardless of tip order (`#13`).
pub struct VerifySession {
    cache: DigestCache,
    allow_shallow: bool,
    has_shallow: bool,
    pending_disk_dir: Option<(PathBuf, ObjectFormat)>,
    bound_repo: Option<(PathBuf, ObjectFormat, HashSet<GitOid>)>,
}

impl VerifySession {
    pub fn new(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, has_shallow: false, pending_disk_dir: None, bound_repo: None }
    }

    /// Create a verification session lazily backed by the pack/loose-bound local disk cache
    /// (`<common_dir>/bolt-cache`). Used strictly by hook paths (`verify_ref_batch`), never
    /// by `fsck` or `check`. The disk cache is opened only if a ref update actually requires
    /// chain inspection (skipping all cache/index I/O on deletes, symbolic updates, and
    /// fast-skipped plain local commits).
    pub(crate) fn new_with_disk_cache(allow_shallow: bool, common_dir: &Path, format: ObjectFormat, has_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, has_shallow, pending_disk_dir: Some((common_dir.to_path_buf(), format)), bound_repo: None }
    }

    /// Bind the session to `repo`'s `(common_dir, object_format, shallow_oids)` snapshot; if a
    /// caller reuses the same `VerifySession` across a different repository or after mutating
    /// `repo.shallow`, invalidate cached state so memos from one object store can never answer for another.
    fn ensure_repo_binding(&mut self, repo: &GitRepo) {
        let same = self.bound_repo.as_ref().is_some_and(|(dir, fmt, sh)| dir == &repo.common_dir && *fmt == repo.object_format && sh == &repo.shallow_oids);
        if !same {
            if self.bound_repo.is_some() {
                self.cache = DigestCache::memory_only();
                self.pending_disk_dir = None;
                self.has_shallow = !repo.shallow_oids.is_empty();
            }
            self.bound_repo = Some((repo.common_dir.clone(), repo.object_format, repo.shallow_oids.clone()));
        }
    }

    fn ensure_disk_cache_loaded(&mut self, repo_has_shallow: bool) {
        let Some((common_dir, format)) = self.pending_disk_dir.take() else {
            return;
        };
        let has_shallow = self.has_shallow || repo_has_shallow;
        self.has_shallow = has_shallow;
        let Some(disk) = DiskCache::open(&common_dir, format) else {
            return;
        };
        if !has_shallow {
            for (oid, dig, legacy_gl, deps) in disk.verified_commits(has_shallow) {
                self.cache.put_commit_digest(oid, dig, Some(deps.clone()));
                self.cache.put_verified(
                    oid,
                    VerifiedCommitInfo {
                        status: CommitmentStatus::Verified,
                        unknown_companion_algorithms: Vec::new(),
                        reachable_grafts: BTreeSet::new(),
                        tip_submodules: SubmoduleCoverage { legacy_sha1_gitlinks: legacy_gl, asserted_blake3_gitlinks: 0, verified_submodules: 0 },
                        pack_deps: Some(deps),
                        can_cache_verified: false,
                    },
                );
            }
        }
        self.cache.disk = Some(disk);
    }

    /// Atomically persist validated entries accumulated during a successful verification run.
    pub(crate) fn persist_cache(&mut self) {
        self.cache.persist();
    }

    /// Count distinct carrying commits whose BLAKE3 headers passed verification in this session.
    pub fn verified_carrying_commits(&self) -> usize {
        self.cache.commits.values().filter(|m| m.verified.as_ref().is_some_and(|info| info.status == CommitmentStatus::Verified)).count()
    }
}

fn ancestry_from_grafts(grafts: &BTreeSet<GitOid>) -> AncestryCoverageOid {
    if grafts.is_empty() { AncestryCoverageOid::CompleteToRoots } else { AncestryCoverageOid::ShallowBoundary { grafts: grafts.iter().copied().collect() } }
}

/// Detect whether walking plain (non-carrying) ancestors from `start_oid`
/// terminates strictly at `.git/shallow` graft(s) whose parent object(s) are
/// missing from the shallow object store (M6: mixed Maya-on-Sam shallow clones).
/// Returns `Ok(grafts)` (non-empty) ONLY when every missing object encountered
/// is a parent of a recorded `.git/shallow` graft commit; if any non-graft
/// object is missing, returns `Err(StoreError)` so corrupt stores still fail closed.
fn plain_shallow_grafts(repo: &mut GitRepo, start_oid: &GitOid) -> Result<Vec<GitOid>, StoreError> {
    if repo.shallow_oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut grafts = BTreeSet::new();
    let mut stack = vec![*start_oid];
    let mut seen = HashSet::new();
    while let Some(oid) = stack.pop() {
        if !seen.insert(oid) {
            continue;
        }
        let (kind, raw) = repo.read_object_oid(&oid)?;
        if kind != ObjKind::Commit {
            continue;
        }
        let Ok(parsed) = parse_commit_oid(raw, repo.object_format) else {
            continue;
        };
        if matches!(parsed.class, CommitClassOid::Carrying { .. }) {
            continue;
        }
        if repo.shallow_oids.contains(&oid) {
            grafts.insert(oid);
            continue;
        }
        for p in parsed.parents {
            stack.push(p);
        }
    }
    Ok(grafts.into_iter().collect())
}

fn chain_err_to_status(e: ChainError) -> Result<CommitmentStatus, StoreError> {
    match e.kind {
        ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary => Err(StoreError { kind: StoreErrorKind::Missing, message: e.message }),
        ChainErrorKind::StoreFailure => Err(StoreError { kind: StoreErrorKind::Failed, message: e.message }),
        ChainErrorKind::Malformed => Ok(CommitmentStatus::Malformed { message: e.message }),
        _ => Ok(CommitmentStatus::DigestMismatch { message: e.message }),
    }
}

fn make_fail_report(tip: GitOid, status: CommitmentStatus, unknown: Vec<String>, counts: (usize, usize)) -> VerifyReportOid {
    VerifyReportOid {
        commit_oid: tip,
        digest: None,
        status,
        unknown_companion_algorithms: unknown,
        ancestry: AncestryCoverageOid::CompleteToRoots,
        submodules: SubmoduleCoverage::default(),
        carrying_commits: counts.0,
        plain_commits: counts.1,
        tip_carries_lines: false,
        shallow_boundary_hit: false,
    }
}

impl VerifySession {
    #[allow(clippy::too_many_arguments)]
    fn finalize_tip_report(
        &mut self,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        tip: &GitOid,
        info: VerifiedCommitInfo,
        expected_digest: Option<&B3Digest>,
        need_tip_digest: bool,
        counts: (usize, usize),
        staged_digests: Option<&mut HashMap<GitOid, (B3Digest, Option<PackDeps>)>>,
    ) -> Result<VerifyReportOid, StoreError> {
        let tip_digest = if let Some(d) = staged_digests.as_deref().and_then(|m| m.get(tip).map(|(d, _)| *d)).or_else(|| self.cache.get_commit_oid(tip)) {
            Some(d)
        } else if need_tip_digest || expected_digest.is_some() {
            match compute_commit_digest_with_deps(repo, ctx, tip, &mut self.cache, staged_digests) {
                Ok((d, _)) => Some(d),
                Err(e) => {
                    if self.allow_shallow
                        && expected_digest.is_none()
                        && e.kind == ChainErrorKind::ShallowBoundary
                        && !plain_shallow_grafts(repo, tip)?.is_empty()
                    {
                        None
                    } else {
                        return Ok(make_fail_report(*tip, chain_err_to_status(e)?, info.unknown_companion_algorithms, counts));
                    }
                }
            }
        } else {
            None
        };

        let ancestry = ancestry_from_grafts(&info.reachable_grafts);
        let shallow_boundary_hit = !info.reachable_grafts.is_empty();
        let (status, tip_carries_lines) = match (expected_digest, tip_digest.as_ref()) {
            (Some(exp), Some(actual)) if actual != exp => (
                CommitmentStatus::DigestMismatch {
                    message: format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", tip.to_hex(), to_hex(exp), to_hex(actual)),
                },
                false,
            ),
            _ => {
                let carries = info.status == CommitmentStatus::Verified;
                (info.status, carries)
            }
        };

        Ok(VerifyReportOid {
            commit_oid: *tip,
            digest: tip_digest,
            status,
            unknown_companion_algorithms: info.unknown_companion_algorithms,
            ancestry,
            submodules: info.tip_submodules,
            carrying_commits: counts.0,
            plain_commits: counts.1,
            tip_carries_lines,
            shallow_boundary_hit,
        })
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
    if repo.object_format != ObjectFormat::Sha1 {
        return Err(StoreError::failed("inspect_commit_chain requires a sha1 repository; use inspect_commit_chain_oid for sha256"));
    }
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
    session.ensure_repo_binding(repo);
    session.ensure_disk_cache_loaded(!repo.shallow_oids.is_empty());
    let allow_shallow = session.allow_shallow;

    if let Some(info) = session.cache.get_verified(tip).cloned() {
        let counts = if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) };
        let mut staged_digests: HashMap<GitOid, (B3Digest, Option<PackDeps>)> = HashMap::new();
        let rep = session.finalize_tip_report(repo, ctx, tip, info, expected_digest, need_tip_digest, counts, Some(&mut staged_digests))?;
        if !matches!(rep.status, CommitmentStatus::Malformed { .. } | CommitmentStatus::DigestMismatch { .. }) {
            for (oid, (dig, deps)) in staged_digests {
                session.cache.put_commit_digest(oid, dig, deps);
            }
        }
        return Ok(rep);
    }

    let mut carrying_commits = 0usize;
    let mut plain_commits = 0usize;
    let repo_has_shallow = session.has_shallow || !repo.shallow_oids.is_empty();

    // Iterative post-order DFS over unverified commits so every commit records its exact
    // own `reachable_grafts` and `tip_submodules`, while merging into `session.cache`
    // ONLY if the entire walk passes cleanly.
    struct Pending {
        info: VerifiedCommitInfo,
        parents: Vec<GitOid>,
        is_graft: bool,
    }

    let mut stack: Vec<(GitOid, Option<Pending>)> = vec![(*tip, None)];
    let mut active: HashSet<GitOid> = HashSet::new();
    let mut local_verified: HashMap<GitOid, VerifiedCommitInfo> = HashMap::new();
    let mut local_commit_digests: HashMap<GitOid, (B3Digest, Option<PackDeps>)> = HashMap::new();
    let mut tip_unknown_cache: Vec<String> = Vec::new();

    macro_rules! fail {
        ($status:expr) => {
            return Ok(make_fail_report(*tip, $status, tip_unknown_cache, (carrying_commits, plain_commits)))
        };
    }

    while let Some((oid, pending_opt)) = stack.pop() {
        if let Some(mut pending) = pending_opt {
            active.remove(&oid);
            let mut pack_deps = if pending.is_graft || repo_has_shallow { None } else { pending.info.pack_deps.take() };
            if pending.is_graft {
                pending.info.reachable_grafts.insert(oid);
            } else {
                for p in &pending.parents {
                    if let Some(pinfo) = session.cache.get_verified(p).or_else(|| local_verified.get(p)) {
                        pending.info.reachable_grafts.extend(pinfo.reachable_grafts.iter().copied());
                        pack_deps = merge_pack_deps(pack_deps, pinfo.pack_deps.as_ref());
                    } else {
                        pack_deps = None;
                    }
                }
            }
            if !pending.info.reachable_grafts.is_empty() {
                pack_deps = None;
            }
            pending.info.pack_deps = pack_deps;
            local_verified.insert(oid, pending.info);
            continue;
        }

        if session.cache.is_verified(&oid) || local_verified.contains_key(&oid) {
            continue;
        }
        if !active.insert(oid) {
            fail!(CommitmentStatus::DigestMismatch { message: format!("commit graph cycle at {}", oid.to_hex()) });
        }

        let (kind, raw) = repo.read_object_oid(&oid)?;
        if kind != ObjKind::Commit {
            fail!(CommitmentStatus::Malformed { message: format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str()) });
        }

        let parsed = match parse_commit_detailed(raw, repo.object_format) {
            Ok(p) => {
                if oid == *tip {
                    tip_unknown_cache = p.unknown_algorithms.clone();
                }
                p
            }
            Err((e, unknowns)) => {
                if oid == *tip {
                    tip_unknown_cache = unknowns;
                }
                fail!(chain_err_to_status(e)?);
            }
        };
        let is_graft = allow_shallow && repo.shallow_oids.contains(&oid);
        let mut reachable_grafts: BTreeSet<GitOid> = BTreeSet::new();

        let (status, unknown_companion_algorithms, tip_submodules, pack_deps, can_cache_verified) = match &parsed.class {
            CommitClassOid::Carrying { expected_tree, expected_parents, gitlinks } => {
                carrying_commits += 1;
                let (actual_tree, sub_cov, tree_deps) = match compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, gitlinks, &mut session.cache) {
                    Ok(v) => v,
                    Err(e) => fail!(chain_err_to_status(e)?),
                };
                if actual_tree != *expected_tree {
                    let msg = format!(
                        "bolt-tree mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                        oid.to_hex(),
                        to_hex(expected_tree),
                        to_hex(&actual_tree)
                    );
                    fail!(CommitmentStatus::DigestMismatch { message: msg });
                }
                let canon = build_canonical_commit(expected_tree, expected_parents, &parsed.raw);
                let commit_own_deps = pack_deps_for_object(session.cache.disk.as_ref(), &oid);
                local_commit_digests.insert(oid, (ctx.hash_commit(&canon), commit_own_deps.clone()));
                let mut agg_deps = merge_pack_deps(commit_own_deps, tree_deps.as_ref());
                if !is_graft {
                    for (idx, (p_oid, exp_p)) in parsed.parents.iter().zip(expected_parents.iter()).enumerate() {
                        let (actual_p, p_digest_deps) =
                            match compute_commit_digest_with_deps(repo, ctx, p_oid, &mut session.cache, Some(&mut local_commit_digests)) {
                                Ok(d) => d,
                                Err(e) => {
                                    // Audit I1: Only skip `bolt-parent` comparison when `compute_commit_digest`
                                    // hit an explicit `.git/shallow` graft boundary (after verifying all trees
                                    // and blobs above it). Never swallow `ChainErrorKind::Incomplete` (missing
                                    // blob/tree/object).
                                    if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary {
                                        let grafts = plain_shallow_grafts(repo, p_oid)?;
                                        if !grafts.is_empty() {
                                            reachable_grafts.extend(grafts);
                                            agg_deps = None;
                                            continue;
                                        }
                                    }
                                    fail!(chain_err_to_status(e)?);
                                }
                            };
                        if actual_p != *exp_p {
                            let msg = format!(
                                "bolt-parent #{idx} mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                                oid.to_hex(),
                                to_hex(exp_p),
                                to_hex(&actual_p)
                            );
                            fail!(CommitmentStatus::DigestMismatch { message: msg });
                        }
                        agg_deps = merge_pack_deps(agg_deps, p_digest_deps.as_ref());
                    }
                } else {
                    agg_deps = None;
                }
                let cacheable = !repo_has_shallow && gitlinks.is_empty() && parsed.unknown_algorithms.is_empty() && !is_graft;
                (CommitmentStatus::Verified, parsed.unknown_algorithms.clone(), sub_cov, agg_deps, cacheable)
            }
            CommitClassOid::Plain | CommitClassOid::Stale | CommitClassOid::Unsupported => {
                plain_commits += 1;
                let empty_gl = GitlinkOidMap::new();
                let (_, sub_cov, _) = match walk_tree(repo, None, &parsed.tree, &empty_gl, &mut session.cache) {
                    Ok(v) => v,
                    Err(e) => fail!(chain_err_to_status(e)?),
                };
                match parsed.class {
                    CommitClassOid::Plain => {
                        let pdeps = if repo_has_shallow { None } else { pack_deps_for_object(session.cache.disk.as_ref(), &oid) };
                        (CommitmentStatus::Absent, Vec::new(), sub_cov, pdeps, false)
                    }
                    CommitClassOid::Stale => (CommitmentStatus::Stale, parsed.unknown_algorithms.clone(), sub_cov, None, false),
                    CommitClassOid::Unsupported => {
                        (CommitmentStatus::Unsupported { algorithms: parsed.unknown_algorithms.clone() }, Vec::new(), sub_cov, None, false)
                    }
                    CommitClassOid::Carrying { .. } => unreachable!(),
                }
            }
        };

        let parents_to_visit = parsed.parents.clone();
        stack.push((
            oid,
            Some(Pending {
                info: VerifiedCommitInfo { status, unknown_companion_algorithms, reachable_grafts, tip_submodules, pack_deps, can_cache_verified },
                parents: parsed.parents,
                is_graft,
            }),
        ));
        if !is_graft {
            for p_oid in parents_to_visit.into_iter().rev() {
                if !session.cache.is_verified(&p_oid) && !local_verified.contains_key(&p_oid) {
                    stack.push((p_oid, None));
                }
            }
        }
    }

    let tip_info = local_verified.get(tip).cloned().expect("tip must be verified after clean post-order DFS");
    let report = session.finalize_tip_report(
        repo,
        ctx,
        tip,
        tip_info,
        expected_digest,
        need_tip_digest,
        (carrying_commits, plain_commits),
        Some(&mut local_commit_digests),
    )?;

    // Commit verified state into `session.cache` (and pack-only carrying commits into the disk
    // cache buffer) ONLY if the final report passed header and pin verification cleanly.
    if !matches!(report.status, CommitmentStatus::Malformed { .. } | CommitmentStatus::DigestMismatch { .. }) {
        for (oid, (dig, deps)) in local_commit_digests {
            session.cache.put_commit_digest(oid, dig, deps);
        }
        for (oid, info) in local_verified {
            if !repo_has_shallow
                && info.can_cache_verified
                && info.status == CommitmentStatus::Verified
                && let Some(ref deps) = info.pack_deps
                && let Some(dig) = session.cache.get_commit_oid(&oid)
                && let Some(disk) = session.cache.disk.as_mut()
            {
                disk.put_verified_commit(oid, repo_has_shallow, Some(deps), dig, info.tip_submodules.legacy_sha1_gitlinks);
            }
            session.cache.put_verified(oid, info);
        }
    }

    Ok(report)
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
    if repo.object_format != ObjectFormat::Sha1 {
        return Err(StoreError::failed("inspect_commit_chain_in_session requires a sha1 repository; use inspect_commit_chain_in_session_oid for sha256"));
    }
    let rep = inspect_commit_chain_in_session_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, need_tip_digest, session)?;
    VerifyReport::try_from(rep).map_err(StoreError::failed)
}

/// Independently verify locally checked-out submodule repositories referenced by `bolt-gitlink`
/// headers on `report.commit_oid` (`Sha1` or `Sha256`).
pub fn verify_checked_out_submodules_oid_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReportOid,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    let total_asserted = checked_add_cov(report.submodules.asserted_blake3_gitlinks, report.submodules.verified_submodules)?;
    if total_asserted == 0 {
        return Ok(());
    }
    let (kind, raw) = repo.read_object_oid(&report.commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::malformed("expected commit for submodule verification"));
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    let CommitClassOid::Carrying { gitlinks, .. } = parsed.class else {
        return Ok(());
    };
    if gitlinks.is_empty() {
        return Ok(());
    }

    let mut verified_now = 0usize;
    walk_checked_out_gitlinks(repo, &parsed.tree, None, |gitlink_oid, canon_wt, canon_modules, child_path| {
        if let Some(&expected_sub_b3) = gitlinks.get(&gitlink_oid)
            && let Some(mut sub_repo) = open_contained_submodule(canon_wt, canon_modules, child_path).map_err(|m| ChainError::store(StoreError::failed(m)))?
            && sub_repo.object_format == gitlink_oid.format()
        {
            let _ = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_sub_b3), allow_shallow, true)?;
            verified_now = checked_add_cov(verified_now, 1)?;
        }
        Ok(())
    })?;
    let capped = verified_now.min(total_asserted);
    report.submodules.verified_submodules = capped;
    report.submodules.asserted_blake3_gitlinks = total_asserted - capped;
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
    if repo.object_format != ObjectFormat::Sha1 {
        return Err(ChainError::malformed("verify_checked_out_submodules requires a sha1 repository; use verify_checked_out_submodules_oid_with_options"));
    }
    let mut rep_oid = VerifyReportOid::from(&*report);
    verify_checked_out_submodules_oid_with_options(repo, ctx, &mut rep_oid, allow_shallow)?;
    report.submodules = rep_oid.submodules;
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
    if repo.object_format != ObjectFormat::Sha1 {
        return Err(ChainError::malformed("verify_commit_chain requires a sha1 repository; use verify_commit_chain_oid for sha256"));
    }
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
    let rep = inspect_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, session).map_err(ChainError::store)?;
    match &rep.status {
        CommitmentStatus::Malformed { message } => Err(ChainError::malformed(message.clone())),
        CommitmentStatus::DigestMismatch { message } => Err(ChainError::mismatch(message.clone())),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale | CommitmentStatus::Unsupported { .. } => Ok(rep),
    }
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
    if repo.object_format != ObjectFormat::Sha1 {
        return Err(ChainError::malformed("verify_commit_chain_in_session requires a sha1 repository; use verify_commit_chain_in_session_oid for sha256"));
    }
    let rep = verify_commit_chain_in_session_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, need_tip_digest, session)?;
    VerifyReport::try_from(rep).map_err(ChainError::malformed)
}

/// Insert `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers immediately after the
/// `committer` header block (including any space-prefixed continuation lines), preserving
/// any unrelated headers intact (`Sha1` or `Sha256`).
pub fn insert_bolt_headers_oid(raw_commit: &[u8], tree_oid: &GitOid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkOidMap) -> Vec<u8> {
    let (header_bytes, body_opt) = split_header_body(raw_commit);

    let lines: Vec<&[u8]> = header_bytes.split(|&b| b == b'\n').collect();
    let mut new_lines: Vec<Vec<u8>> = Vec::with_capacity(lines.len() + 1 + parent_digs.len() + gitlinks.len());
    let mut inserted = false;
    let mut skipping_cont = false;
    let mut after_committer = false;

    for line in &lines {
        if line.starts_with(b" ") {
            if skipping_cont {
                continue;
            }
            new_lines.push(line.to_vec());
            continue;
        }
        if after_committer && !inserted {
            append_bolt_header_lines(&mut new_lines, tree_oid, tree_dig, parent_digs, gitlinks);
            inserted = true;
            after_committer = false;
        }
        if line.starts_with(HEADER_TREE_PREFIX) || line.starts_with(HEADER_PARENT_PREFIX) || line.starts_with(HEADER_GITLINK_PREFIX) {
            skipping_cont = true;
            continue;
        }
        skipping_cont = false;
        new_lines.push(line.to_vec());
        if line.starts_with(b"committer ") && !inserted {
            after_committer = true;
        }
    }
    if !inserted {
        // When a body-less header block ends with a single trailing LF (and lacks `committer`),
        // `split('\n')` leaves a trailing empty element; insert headers BEFORE it so we do not
        // emit `\n\n` and push the `bolt-*` lines into the commit body.
        let trailing_empty = body_opt.is_none() && new_lines.last().is_some_and(|l| l.is_empty());
        if trailing_empty {
            new_lines.pop();
        }
        append_bolt_header_lines(&mut new_lines, tree_oid, tree_dig, parent_digs, gitlinks);
        if trailing_empty {
            new_lines.push(Vec::new());
        }
    }

    let mut out = Vec::with_capacity(raw_commit.len() + 184 + 108 * (parent_digs.len() + gitlinks.len()));
    for (idx, l) in new_lines.iter().enumerate() {
        if idx > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(l);
    }
    if let Some(body) = body_opt {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(body);
    }
    out
}

/// Insert `bolt-*` headers for a SHA-1 commit (1.x compatibility API).
pub fn insert_bolt_headers(raw_commit: &[u8], tree_oid: &Oid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkMap) -> Vec<u8> {
    let gl = gitlinks_to_oid_map(gitlinks);
    insert_bolt_headers_oid(raw_commit, &GitOid::Sha1(*tree_oid), tree_dig, parent_digs, &gl)
}

fn append_bolt_header_lines(dst: &mut Vec<Vec<u8>>, tree_oid: &GitOid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkOidMap) {
    dst.push(format!("bolt-tree blake3 {} {}", tree_oid.to_hex(), to_hex(tree_dig)).into_bytes());
    for pd in parent_digs {
        dst.push(format!("bolt-parent blake3 {}", to_hex(pd)).into_bytes());
    }
    for (sub_oid, sub_b3) in gitlinks {
        dst.push(format!("bolt-gitlink blake3 {} {}", sub_oid.to_hex(), to_hex(sub_b3)).into_bytes());
    }
}

/// Outcome of stamping a commit during hook execution.
pub(crate) enum StampOutcome {
    /// Already carrying or non-commit object; left untouched silently.
    Unchanged,
    /// Signed commit skipped because `bolt.resign = false`.
    SkippedSigned,
    /// Signed commit left untouched because re-signing failed (caller warns on stderr).
    ResignFailed(String),
    /// Rewritten carrying commit written to the object store (caller runs `update-ref`).
    Stamped { new_oid: GitOid, b3_commit: B3Digest, resigned: bool },
}

/// Add `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers to commit `oid` if missing or stale (`Sha1` or `Sha256`).
pub fn add_blake3_headers_to_commit_oid(repo: &mut GitRepo, oid: &GitOid) -> Result<GitOid, String> {
    let mut cache = DigestCache::open_disk(&repo.common_dir, repo.object_format);
    let outcome = stamp_commit_in_cache(repo, oid, &mut cache, false)?;
    match outcome {
        StampOutcome::Stamped { new_oid, .. } => {
            cache.persist();
            Ok(new_oid)
        }
        StampOutcome::Unchanged | StampOutcome::SkippedSigned | StampOutcome::ResignFailed(_) => Ok(*oid),
    }
}

/// Add `bolt-*` headers to a SHA-1 commit (1.x compatibility API).
pub fn add_blake3_headers_to_commit(repo: &mut GitRepo, oid: &Oid) -> Result<Oid, String> {
    add_blake3_headers_to_commit_oid(repo, &GitOid::Sha1(*oid))?.as_sha1()
}

/// Stamp commit `oid` with `bolt-*` headers using `cache` (without persisting it yet so hook
/// callers can commit the cache to disk strictly after `git update-ref` succeeds).
/// When `resign_signed` is `true` and the commit carries a signature (`gpgsig` for SHA-1,
/// `gpgsig-sha256` for SHA-256), strips it, inserts `bolt-*` headers, and re-signs using Git's
/// configured signing backend so the signature covers the BLAKE3 headers too; on any re-signing
/// error, returns `ResignFailed` without touching the original commit.
pub(crate) fn stamp_commit_in_cache(repo: &mut GitRepo, oid: &GitOid, cache: &mut DigestCache, resign_signed: bool) -> Result<StampOutcome, String> {
    let fmt = repo.object_format;
    let (kind, raw) = repo.read_object_oid(oid).map_err(|e| e.message)?;
    if kind != ObjKind::Commit {
        return Ok(StampOutcome::Unchanged);
    }
    let parsed = parse_commit_oid(raw, fmt).map_err(|e| e.message)?;
    if matches!(parsed.class, CommitClassOid::Carrying { .. }) {
        return Ok(StampOutcome::Unchanged);
    }

    let stripped_sig = if has_gpgsig_header(&parsed.raw) {
        if !resign_signed {
            return Ok(StampOutcome::SkippedSigned);
        }
        match crate::sign::extract_and_strip_gpgsig(&parsed.raw, fmt) {
            Ok(Some(s)) => Some(s),
            Ok(None) => None,
            Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
        }
    } else {
        None
    };

    let ctx = ContextKeys::new();
    let gitlinks = resolve_local_gitlinks_cached(repo, &ctx, &parsed.tree, cache).map_err(|e| e.message)?;
    let tree_dig = compute_tree_digest_oid(repo, &ctx, &parsed.tree, &gitlinks, cache).map_err(|e| e.message)?;
    let mut parent_digs = Vec::with_capacity(parsed.parents.len());
    for p in &parsed.parents {
        parent_digs.push(compute_commit_digest_oid(repo, &ctx, p, cache).map_err(|e| e.message)?);
    }

    let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
    let b3_commit = ctx.hash_commit(&canon);

    let unsigned_base = stripped_sig.as_ref().map_or(parsed.raw.as_slice(), |s| s.unsigned_raw.as_slice());
    let carrying_unsigned = insert_bolt_headers_oid(unsigned_base, &parsed.tree, &tree_dig, &parent_digs, &gitlinks);
    let (final_bytes, resigned) = match stripped_sig {
        Some(stripped) => {
            let armor = match crate::sign::resign_payload(repo, &stripped, &carrying_unsigned) {
                Ok(a) => a,
                Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
            };
            let signed_carrying = match crate::sign::attach_gpgsig_header(&carrying_unsigned, &armor, fmt) {
                Ok(b) => b,
                Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
            };
            // Self-check before writing to object store: must parse as Carrying + signed!
            let check = parse_commit_oid(signed_carrying, fmt).map_err(|e| e.message)?;
            if !matches!(check.class, CommitClassOid::Carrying { .. }) || !has_gpgsig_header(&check.raw) {
                return Ok(StampOutcome::ResignFailed("re-signed commit failed self-check".into()));
            }
            (check.raw, true)
        }
        None => (carrying_unsigned, false),
    };

    let new_oid = repo.hash_object_write_oid(ObjKind::Commit, &final_bytes)?;
    Ok(StampOutcome::Stamped { new_oid, b3_commit, resigned })
}
