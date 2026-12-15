//! Canonical BLAKE3 blob, tree, submodule gitlink, and commit digest computation.

use super::cache::{DigestCache, PlainTreeMemo};
use super::parse::{ChainError, ChainErrorKind, CommitClassOid, ParsedCommitOid, parse_commit_oid};
use super::verify::{SubmoduleCoverage, verify_commit_chain_oid};
use super::{GitlinkMap, GitlinkOidMap, StagedDigests, gitlinks_to_oid_map, gitlinks_to_sha1_map};
use crate::cache::{PackDeps, merge_pack_deps};
use crate::canonical::{
    B3Digest, CanonicalTreeEntryOid, CanonicalTreeTargetOid, ContextKeys, GitlinkTargetOid, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD, build_canonical_commit,
    encode_canonical_tree_oid, validate_sorted_unique, validate_tree_entry_name,
};
use crate::git::{GitOid, GitRepo, GitTreeEntry, ObjKind, Oid, parse_git_tree_oid, parse_tag_target_oid};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::vec::IntoIter;

static EMPTY_GITLINKS: GitlinkOidMap = BTreeMap::new();

/// Stream a blob from `git cat-file --batch-command` into single-threaded BLAKE3 (`CTX_FILE`).
pub fn hash_blob_streaming_oid(repo: &mut GitRepo, ctx: &ContextKeys, oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    hash_blob_streaming_with_deps(repo, ctx, oid, cache).map(|(d, _)| d)
}

/// Stream a SHA-1 blob into single-threaded BLAKE3 (`CTX_FILE`) (1.x compatibility API).
pub fn hash_blob_streaming(repo: &mut GitRepo, ctx: &ContextKeys, oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    hash_blob_streaming_oid(repo, ctx, &GitOid::Sha1(*oid), cache)
}

pub(super) fn ensure_oid_matches_repo(repo: &GitRepo, oid: &GitOid) -> Result<(), ChainError> {
    if oid.format() != repo.object_format {
        return Err(ChainError::malformed(format!(
            "object ID format {} does not match repository object format {}",
            oid.format().as_str(),
            repo.object_format.as_str()
        )));
    }
    Ok(())
}

fn hash_blob_streaming_with_deps(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    oid: &GitOid,
    cache: &mut DigestCache,
) -> Result<(B3Digest, Option<PackDeps>), ChainError> {
    ensure_oid_matches_repo(repo, oid)?;
    if let Some(hit) = cache.get_blob_with_deps(oid) {
        return Ok(hit);
    }
    let dig = repo.stream_object_oid(
        oid,
        ObjKind::Blob,
        ChainError::store,
        |kind| ChainError::mismatch(format!("expected blob for {}, got {}", oid.to_hex(), kind.as_str())),
        |size, reader| {
            let small_u64 = u64::try_from(SMALL_BLOB_THRESHOLD).unwrap();
            let mut buf = [0u8; SMALL_BLOB_THRESHOLD];
            if size <= small_u64 {
                let len = usize::try_from(size).unwrap();
                reader.read_exact(&mut buf[..len]).map_err(|e| ChainError::store_failure(format!("blob read: {e}")))?;
                Ok(ctx.hash_file(&buf[..len]))
            } else {
                let mut hasher = ctx.file_hasher();
                let mut remaining = size;
                while remaining > 0 {
                    let want = usize::try_from(remaining.min(small_u64)).unwrap();
                    reader.read_exact(&mut buf[..want]).map_err(|e| ChainError::store_failure(format!("blob stream read: {e}")))?;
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

struct ContainmentRoots<'a> {
    child: &'a Path,
    modules: Option<&'a Path>,
}

impl ContainmentRoots<'_> {
    fn contains(&self, path: &Path) -> bool {
        std::fs::canonicalize(path).is_ok_and(|c| c.starts_with(self.child) || self.modules.is_some_and(|m| c.starts_with(m)))
    }

    fn read_pointer(&self, file: &Path, meta: &std::fs::Metadata, base: &Path, prefix: Option<&str>) -> Option<PathBuf> {
        const MAX_GITDIR_FILE_BYTES: u64 = 64 * 1024;
        if !meta.file_type().is_file() || meta.len() > MAX_GITDIR_FILE_BYTES {
            return None;
        }
        let raw = std::fs::read_to_string(file).ok()?;
        let line = raw.lines().next().unwrap_or("");
        let target = prefix.map_or(Some(line), |p| line.strip_prefix(p))?.trim();
        let resolved = base.join(target);
        self.contains(&resolved).then_some(resolved)
    }
}

fn validate_submodule_dir(canon_work_tree: &Path, canon_modules: Option<&Path>, child_path: &Path) -> Option<PathBuf> {
    if !std::fs::symlink_metadata(child_path).ok()?.file_type().is_dir() {
        return None;
    }
    let canon_child = std::fs::canonicalize(child_path).ok().filter(|c| c.starts_with(canon_work_tree))?;
    let roots = ContainmentRoots { child: &canon_child, modules: canon_modules };
    let dot_git = child_path.join(".git");
    let dg_meta = std::fs::symlink_metadata(&dot_git).ok()?;
    let candidate_gitdir = if dg_meta.file_type().is_file() {
        roots.read_pointer(&dot_git, &dg_meta, &canon_child, Some("gitdir:"))?
    } else if dg_meta.file_type().is_dir() {
        dot_git
    } else {
        return None;
    };
    let commondir_file = candidate_gitdir.join("commondir");
    if let Ok(cm) = std::fs::symlink_metadata(&commondir_file) {
        roots.read_pointer(&commondir_file, &cm, &candidate_gitdir, None)?;
    }
    Some(canon_child)
}

/// Open a checked-out submodule at `child_path` ONLY when `child_path` is a non-symlink directory
/// inside `canon_work_tree`, any `.git` gitdir pointer and `commondir` stay within the allowed
/// containment roots before opening, and BOTH resolved `git_dir` and `common_dir` sit inside
/// `canon_child` or `<super_common_dir>/modules/` (Audit round-3 A14 & round-4 hardening).
fn open_contained_submodule(canon_work_tree: &Path, canon_modules: Option<&Path>, child_path: &Path) -> Result<Option<GitRepo>, String> {
    let Some(canon_child) = validate_submodule_dir(canon_work_tree, canon_modules, child_path) else {
        return Ok(None);
    };
    let sub_repo = GitRepo::open(Some(&canon_child))?;
    let roots = ContainmentRoots { child: &canon_child, modules: canon_modules };
    Ok((roots.contains(&sub_repo.git_dir) && roots.contains(&sub_repo.common_dir)).then_some(sub_repo))
}

/// Memoized object-only check for whether `oid` or any of its subtrees contains at
/// least one `160000` gitlink entry (zero blob I/O).
fn tree_has_gitlink(repo: &mut GitRepo, oid: &GitOid, cache: &mut DigestCache) -> Result<bool, ChainError> {
    Ok(scan_tree_gitlink_coverage(repo, oid, cache)?.legacy_sha1_gitlinks > 0)
}

/// Walk `root_tree` and invoke `visit(gitlink_oid, &child_path, open_sub)` for every gitlink
/// entry; `open_sub` lazily validates containment and opens the submodule only when requested.
pub(super) fn walk_checked_out_gitlinks(
    repo: &mut GitRepo,
    root_tree: &GitOid,
    cache: &mut DigestCache,
    mut visit: impl FnMut(GitOid, &Path, &mut dyn FnMut() -> Result<Option<GitRepo>, String>) -> Result<(), ChainError>,
) -> Result<(), ChainError> {
    let Some(work_tree) = repo.work_tree() else {
        return Ok(());
    };
    let Ok(canon_wt) = std::fs::canonicalize(&work_tree) else {
        return Ok(());
    };
    if !tree_has_gitlink(repo, root_tree, cache)? {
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
        visited_nodes += 1;
        if visited_nodes > MAX_CHECKOUT_SCAN_NODES {
            return Err(ChainError::malformed("checked-out submodule scan exceeded node budget"));
        }
        let (kind, raw) = repo.read_object_oid(&tree_oid).map_err(ChainError::store)?;
        if kind != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while scanning gitlinks"));
        }
        for e in parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)? {
            validate_tree_entry_name(&e.name).map_err(ChainError::malformed)?;
            #[cfg(unix)]
            let child_path = {
                use std::os::unix::ffi::OsStrExt;
                dir_path.join(std::ffi::OsStr::from_bytes(&e.name))
            };
            #[cfg(not(unix))]
            let child_path = match std::str::from_utf8(&e.name) {
                Ok(name_str) => {
                    let mut comps = Path::new(name_str).components();
                    let is_safe_single = !name_str.contains('\\')
                        && !name_str.contains(':')
                        && matches!((comps.next(), comps.next()), (Some(std::path::Component::Normal(_)), None));
                    if !is_safe_single {
                        continue;
                    }
                    dir_path.join(name_str)
                }
                Err(_) if e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?) => {
                    return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform"));
                }
                Err(_) => continue,
            };
            if e.is_dir {
                if tree_has_gitlink(repo, &e.oid, cache)? && std::fs::symlink_metadata(&child_path).is_ok_and(|m| m.file_type().is_dir()) {
                    stack.push((e.oid, child_path, depth + 1));
                }
            } else if e.is_gitlink {
                let mut open_sub = || open_contained_submodule(&canon_wt, canon_modules.as_deref(), &child_path);
                visit(e.oid, &child_path, &mut open_sub)?;
            }
        }
    }
    Ok(())
}

/// Resolve any locally checked-out submodule gitlinks inside `root_tree` into a `GitlinkOidMap`.
/// Verifies each submodule commit chain before recording its BLAKE3 digest so forged submodule
/// headers are never copied into `bolt-gitlink`.
pub fn resolve_local_gitlinks_oid(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &GitOid) -> Result<GitlinkOidMap, ChainError> {
    let mut empty = DigestCache::memory_only();
    resolve_local_gitlinks_cached(repo, ctx, root_tree, &mut empty)
}

/// Resolve locally checked-out SHA-1 submodule gitlinks (1.x compatibility API).
pub fn resolve_local_gitlinks(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &Oid) -> Result<GitlinkMap, ChainError> {
    let gl = resolve_local_gitlinks_oid(repo, ctx, &GitOid::Sha1(*root_tree))?;
    gitlinks_to_sha1_map(&gl).map_err(ChainError::malformed)
}

pub(super) fn resolve_local_gitlinks_cached(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_tree: &GitOid,
    cache: &mut DigestCache,
) -> Result<GitlinkOidMap, ChainError> {
    let mut out = BTreeMap::new();
    walk_checked_out_gitlinks(repo, root_tree, cache, |gitlink_oid, _child_path, open_sub| {
        if !out.contains_key(&gitlink_oid)
            && let Ok(Some(mut sub_repo)) = open_sub()
            && sub_repo.object_format == gitlink_oid.format()
        {
            match verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, true, true) {
                Ok(rep) => {
                    if !rep.shallow_boundary_hit
                        && let Some(sub_b3) = rep.digest
                    {
                        out.insert(gitlink_oid, sub_b3);
                    }
                }
                Err(e) if matches!(e.kind, ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary) => {}
                Err(e) => return Err(e),
            }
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

/// Compute the canonical pure-BLAKE3 root tree digest (`b3_tree`, `CTX_DIR` + `CTX_FILE`)
/// for a single commit object. Works on `--depth=1` shallow clones with zero parent walk
/// and incorporates any `bolt-gitlink` assertions carried by the commit.
pub fn compute_commit_tree_digest_oid(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid) -> Result<B3Digest, ChainError> {
    compute_commit_tree_cached(repo, ctx, commit_oid, &mut DigestCache::memory_only())
}

pub(super) fn compute_commit_tree_cached(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    ensure_oid_matches_repo(repo, commit_oid)?;
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::not_a_commit(format!("object {} is {}, not commit", commit_oid.to_hex(), kind.as_str())));
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    let gl = match &parsed.class {
        CommitClassOid::Carrying { gitlinks, .. } => gitlinks,
        _ => &EMPTY_GITLINKS,
    };
    compute_tree_digest_oid(repo, ctx, &parsed.tree, gl, cache)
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

pub(super) fn scan_tree_gitlink_coverage(repo: &mut GitRepo, root_oid: &GitOid, cache: &mut DigestCache) -> Result<SubmoduleCoverage, ChainError> {
    Ok(walk_tree(repo, TreeWalkMode::ScanGitlinks, root_oid, cache)?.coverage())
}

pub(super) fn compute_tree_digest_with_coverage(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    gitlinks: &GitlinkOidMap,
    cache: &mut DigestCache,
) -> Result<(B3Digest, SubmoduleCoverage, Option<PackDeps>), ChainError> {
    let res = walk_tree(repo, TreeWalkMode::Digest { ctx, gitlinks }, root_oid, cache)?;
    let cov = res.coverage();
    let (dig, deps) = res.digested.expect("digest walk always produces a digest");
    Ok((dig, cov, deps))
}

pub(super) fn checked_add_cov(a: usize, b: usize) -> Result<usize, ChainError> {
    a.checked_add(b).ok_or_else(|| ChainError::malformed("submodule coverage count overflow"))
}

fn canon_entry(e: GitTreeEntry, target: CanonicalTreeTargetOid) -> CanonicalTreeEntryOid {
    CanonicalTreeEntryOid { mode: e.mode, mode_val: e.mode_val, name: e.name, target }
}

fn legacy_gitlink_target(oid: GitOid) -> GitlinkTargetOid {
    match oid {
        GitOid::Sha1(b) => GitlinkTargetOid::LegacySha1(b),
        GitOid::Sha256(b) => GitlinkTargetOid::LegacySha256(b),
    }
}

#[derive(Clone, Copy)]
enum TreeWalkMode<'a> {
    ScanGitlinks,
    Digest { ctx: &'a ContextKeys, gitlinks: &'a GitlinkOidMap },
}

impl<'a> TreeWalkMode<'a> {
    const fn ctx(self) -> Option<&'a ContextKeys> {
        match self {
            Self::ScanGitlinks => None,
            Self::Digest { ctx, .. } => Some(ctx),
        }
    }

    fn gitlinks(self) -> &'a GitlinkOidMap {
        match self {
            Self::ScanGitlinks => &EMPTY_GITLINKS,
            Self::Digest { gitlinks, .. } => gitlinks,
        }
    }

    const fn needs_digest(self) -> bool {
        matches!(self, Self::Digest { .. })
    }

    fn uses_plain_cache(self) -> bool {
        self.gitlinks().is_empty()
    }
}

#[derive(Clone)]
struct TreeChildResult {
    digested: Option<(B3Digest, Option<PackDeps>)>,
    height: usize,
    legacy_gl: usize,
    asserted_gl: usize,
}

impl TreeChildResult {
    fn from_plain_memo(m: PlainTreeMemo, need_digest: bool) -> Self {
        Self { digested: if need_digest { m.digested } else { None }, height: m.height, legacy_gl: m.legacy_gitlinks, asserted_gl: 0 }
    }

    const fn coverage(&self) -> SubmoduleCoverage {
        SubmoduleCoverage { legacy_sha1_gitlinks: self.legacy_gl, asserted_blake3_gitlinks: self.asserted_gl, verified_submodules: 0 }
    }
}

fn lookup_plain_tree(mode: TreeWalkMode<'_>, cache: &mut DigestCache, oid: &GitOid) -> Option<TreeChildResult> {
    if !mode.uses_plain_cache() {
        return None;
    }
    let need_digest = mode.needs_digest();
    cache.get_plain_tree_memo(oid).filter(|m| !need_digest || m.digested.is_some()).map(|m| TreeChildResult::from_plain_memo(m, need_digest))
}

struct TreeFrame {
    oid: GitOid,
    incoming: Option<GitTreeEntry>,
    entries: IntoIter<GitTreeEntry>,
    canon: Vec<CanonicalTreeEntryOid>,
    max_child_height: usize,
    legacy_gl: usize,
    asserted_gl: usize,
    deps: Option<PackDeps>,
}

impl TreeFrame {
    fn accept_child(&mut self, entry: GitTreeEntry, child: TreeChildResult) -> Result<(), ChainError> {
        self.max_child_height = self.max_child_height.max(child.height);
        self.legacy_gl = checked_add_cov(self.legacy_gl, child.legacy_gl)?;
        self.asserted_gl = checked_add_cov(self.asserted_gl, child.asserted_gl)?;
        if let Some((dig, deps)) = child.digested {
            self.deps = merge_pack_deps(self.deps.take(), deps.as_ref());
            self.canon.push(canon_entry(entry, CanonicalTreeTargetOid::Tree(dig)));
        }
        Ok(())
    }
}

fn load_tree_frame(
    repo: &mut GitRepo,
    cache: &mut DigestCache,
    oid: GitOid,
    incoming: Option<GitTreeEntry>,
    mode: TreeWalkMode<'_>,
) -> Result<TreeFrame, ChainError> {
    let label = if incoming.is_some() { "subtree" } else { "tree" };
    let (kind, raw) = repo.read_object_oid(&oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected {label} for {}, got {}", oid.to_hex(), kind.as_str())));
    }
    let entries = parse_git_tree_oid(&raw, repo.object_format).map_err(ChainError::mismatch)?;
    if mode.needs_digest() {
        // Deliberately pre-validate sort order and uniqueness before resolving children so a
        // malformed tree with a missing child still surfaces `Mismatch` rather than `Incomplete`.
        validate_sorted_unique(entries.iter().map(|e| (e.name.as_slice(), e.is_dir)), entries.len()).map_err(ChainError::mismatch)?;
    }
    // Include overlay-only trees too: even when a tree isn't memoizable,
    // its bytes can contribute to the result of a later commit.
    cache.record_input(&oid);
    let deps = if mode.needs_digest() && mode.uses_plain_cache() { cache.object_pack_deps(&oid) } else { None };
    Ok(TreeFrame { oid, incoming, entries: entries.into_iter(), canon: Vec::new(), max_child_height: 0, legacy_gl: 0, asserted_gl: 0, deps })
}

fn walk_tree(repo: &mut GitRepo, mode: TreeWalkMode<'_>, root_oid: &GitOid, cache: &mut DigestCache) -> Result<TreeChildResult, ChainError> {
    ensure_oid_matches_repo(repo, root_oid)?;
    if let Some(hit) = lookup_plain_tree(mode, cache, root_oid) {
        return Ok(hit);
    }

    let gitlinks = mode.gitlinks();
    let need_digest = mode.needs_digest();
    let mut stack = vec![load_tree_frame(repo, cache, *root_oid, None, mode)?];
    let mut active = HashSet::new();
    active.insert(*root_oid);
    let mut local_trees: HashMap<GitOid, TreeChildResult> = HashMap::new();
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
                        GitlinkTargetOid::Blake3(b3)
                    }
                    None => {
                        top.legacy_gl = checked_add_cov(top.legacy_gl, 1)?;
                        legacy_gitlink_target(e.oid)
                    }
                };
                if need_digest {
                    top.canon.push(canon_entry(e, CanonicalTreeTargetOid::Gitlink(target)));
                }
            } else if e.is_dir {
                let cached = lookup_plain_tree(mode, cache, &e.oid).or_else(|| (!mode.uses_plain_cache()).then(|| local_trees.get(&e.oid).cloned()).flatten());
                if let Some(child) = cached {
                    if cur_depth + child.height > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.accept_child(e, child)?;
                } else {
                    if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    let frame = load_tree_frame(repo, cache, e.oid, Some(e), mode)?;
                    stack.push(frame);
                }
            } else if let Some(ctx) = mode.ctx() {
                let (d, bdeps) = hash_blob_streaming_with_deps(repo, ctx, &e.oid, cache)?;
                top.deps = merge_pack_deps(top.deps.take(), bdeps.as_ref());
                top.canon.push(canon_entry(e, CanonicalTreeTargetOid::Blob(d)));
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let digested = match mode.ctx() {
                Some(ctx) => {
                    let encoded = encode_canonical_tree_oid(&done.canon).map_err(ChainError::mismatch)?;
                    Some((ctx.hash_dir(&encoded), done.deps))
                }
                None => None,
            };
            let height = done.max_child_height + 1;
            let child = TreeChildResult { digested, height, legacy_gl: done.legacy_gl, asserted_gl: done.asserted_gl };
            if mode.uses_plain_cache() {
                cache.put_tree_plain(done.oid, PlainTreeMemo { height, legacy_gitlinks: done.legacy_gl, digested: child.digested.clone() });
            } else {
                let local_dig = child.digested.as_ref().map(|&(d, _)| (d, None));
                local_trees.insert(done.oid, TreeChildResult { digested: local_dig, ..child });
            }
            if let Some(parent) = stack.last_mut() {
                let entry = done.incoming.expect("non-root tree frame carries its parent entry");
                parent.accept_child(entry, child)?;
            } else {
                if need_digest && matched_gitlinks.len() != gitlinks.len() {
                    return Err(ChainError::malformed("unmatched bolt-gitlink header(s) not present in commit tree"));
                }
                return Ok(child);
            }
        }
    }
}

/// Compute the canonical hash-algorithm-free BLAKE3 commit ID (`CTX_COMMIT`, `SPEC.md §2.3`).
pub fn compute_commit_digest_oid(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &GitOid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    let mut staged = StagedDigests::new();
    let (dig, _) = compute_commit_digest_with_deps(repo, ctx, root_oid, cache, &mut staged)?;
    cache.absorb_staged(staged);
    Ok(dig)
}

/// Compute the canonical BLAKE3 commit ID for a SHA-1 commit (1.x compatibility API).
pub fn compute_commit_digest(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    compute_commit_digest_oid(repo, ctx, &GitOid::Sha1(*root_oid), cache)
}

pub(super) fn staged_lookup(staged: &StagedDigests, cache: &DigestCache, oid: &GitOid) -> Option<(B3Digest, Option<PackDeps>)> {
    staged.get(oid).cloned().or_else(|| cache.get_commit_with_deps(oid))
}

fn staged_has(staged: &StagedDigests, cache: &DigestCache, oid: &GitOid) -> bool {
    staged.contains_key(oid) || cache.get_commit_oid(oid).is_some()
}

pub(super) fn compute_commit_digest_with_deps(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &GitOid,
    cache: &mut DigestCache,
    staged: &mut StagedDigests,
) -> Result<(B3Digest, Option<PackDeps>), ChainError> {
    ensure_oid_matches_repo(repo, root_oid)?;
    if let Some(hit) = staged_lookup(staged, cache, root_oid) {
        return Ok(hit);
    }

    struct ReadyCommit {
        parsed: ParsedCommitOid,
        tree_dig: B3Digest,
        tree_deps: Option<PackDeps>,
    }

    let mut stack: Vec<(GitOid, Option<ReadyCommit>)> = vec![(*root_oid, None)];
    let mut active: HashSet<GitOid> = HashSet::new();
    let mut shallow_blocked: HashSet<GitOid> = HashSet::new();
    let mut first_shallow_graft: Option<GitOid> = None;

    while let Some((oid, ready_opt)) = stack.pop() {
        let ReadyCommit { parsed, tree_dig, tree_deps } = match ready_opt {
            Some(ready) => ready,
            None => {
                if shallow_blocked.contains(&oid) || staged_has(staged, cache, &oid) {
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
                    let cdeps = cache.object_pack_deps(&oid);
                    staged.insert(oid, (ctx.hash_commit(&canon), cdeps));
                    continue;
                }
                // Audit I1 + RC-2: Always verify this plain commit's tree/blobs BEFORE checking
                // shallow truncation, and if it IS a `.git/shallow` graft, mark it shallow-blocked
                // instead of early-returning so every sibling merge arm above declared grafts is
                // still fully verified (never masking a missing blob on another arm!).
                let (tree_dig, _, tree_deps) = compute_tree_digest_with_coverage(repo, ctx, &p.tree, &EMPTY_GITLINKS, cache)?;
                if repo.is_shallow_graft(&oid) && !p.parents.is_empty() {
                    active.remove(&oid);
                    shallow_blocked.insert(oid);
                    first_shallow_graft.get_or_insert(oid);
                    continue;
                }
                let missing_parents: Vec<GitOid> =
                    p.parents.iter().copied().filter(|pid| !shallow_blocked.contains(pid) && !staged_has(staged, cache, pid)).collect();
                if !missing_parents.is_empty() {
                    stack.push((oid, Some(ReadyCommit { parsed: p, tree_dig, tree_deps })));
                    for pid in missing_parents.into_iter().rev() {
                        stack.push((pid, None));
                    }
                    continue;
                }
                ReadyCommit { parsed: p, tree_dig, tree_deps }
            }
        };
        active.remove(&oid);
        if parsed.parents.iter().any(|pid| shallow_blocked.contains(pid)) {
            shallow_blocked.insert(oid);
            continue;
        }
        let mut deps = merge_pack_deps(cache.object_pack_deps(&oid), tree_deps.as_ref());
        let mut parent_digs = Vec::with_capacity(parsed.parents.len());
        for pid in &parsed.parents {
            let (pd, pdeps) = staged_lookup(staged, cache, pid).ok_or_else(|| ChainError::mismatch("missing computed parent digest"))?;
            deps = merge_pack_deps(deps, pdeps.as_ref());
            parent_digs.push(pd);
        }
        let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
        staged.insert(oid, (ctx.hash_commit(&canon), deps));
    }

    if let Some(graft) = first_shallow_graft {
        return Err(ChainError::shallow_boundary(format!("plain ancestor {} is a .git/shallow graft", graft.to_hex())));
    }

    staged_lookup(staged, cache, root_oid).ok_or_else(|| ChainError::mismatch("failed to compute commit digest"))
}

/// One peel for all target kinds. Inspect only the outer tag for ref-specific
/// claims, before following its edge. Never materialize a terminal blob.
pub(crate) fn peel_target_oid(
    repo: &mut GitRepo,
    start: &GitOid,
    mut inspect_outer: impl FnMut(&[u8]) -> Result<(), ChainError>,
) -> Result<(ObjKind, GitOid), ChainError> {
    ensure_oid_matches_repo(repo, start)?;
    let mut cur = *start;
    let mut seen = HashSet::new();
    let mut expected_kind: Option<ObjKind> = None;
    const MAX_TAG_DEPTH: usize = 64;
    for depth in 0..=MAX_TAG_DEPTH {
        if !seen.insert(cur) {
            return Err(ChainError::mismatch("tag cycle"));
        }
        let (kind, _) = repo.object_info_oid(&cur).map_err(ChainError::store)?;
        if let Some(exp) = expected_kind
            && kind != exp
        {
            return Err(ChainError::mismatch(format!("tag target type mismatch: declared {}, actual {}", exp.as_str(), kind.as_str())));
        }
        if kind != ObjKind::Tag {
            return Ok((kind, cur));
        }
        if depth == MAX_TAG_DEPTH {
            break;
        }
        let (_, raw) = repo.read_object_oid(&cur).map_err(ChainError::store)?;
        if depth == 0 {
            inspect_outer(&raw)?;
        }
        let (next, decl_kind) = parse_tag_target_oid(&raw, repo.object_format).map_err(ChainError::mismatch)?;
        cur = next;
        expected_kind = Some(decl_kind);
    }
    Err(ChainError::mismatch(format!("tag chain exceeds depth {MAX_TAG_DEPTH}")))
}

/// Peel up to 64 annotated tag layers to a commit, checking declared target types and rejecting cycles.
pub fn peel_to_commit_oid(repo: &mut GitRepo, start: &GitOid) -> Result<GitOid, ChainError> {
    match peel_target_oid(repo, start, |_| Ok(()))? {
        (ObjKind::Commit, oid) => Ok(oid),
        (kind, _) => Err(ChainError::not_a_commit(format!("expected commit or tag, got {}", kind.as_str()))),
    }
}

/// Peel up to 64 annotated tag layers to a SHA-1 commit (1.x compatibility API).
pub fn peel_to_commit(repo: &mut GitRepo, start: &Oid) -> Result<Oid, ChainError> {
    peel_to_commit_oid(repo, &GitOid::Sha1(*start))?.as_sha1().map_err(ChainError::malformed)
}
