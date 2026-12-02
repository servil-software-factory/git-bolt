//! `bolt-tree` / `bolt-parent` / `bolt-gitlink` header codec and BLAKE3 commit-chain verifier.
//!
//! Computes and checks 256-bit BLAKE3 digests over the canonical SHA-1-free object model in
//! [`crate::canonical`]. Explicit audit commands (`fsck`, `check`, `id`, `coverage`) run strictly
//! memory-only; hook paths (`post-commit`, `reference-transaction`) may back `DigestCache` with
//! the internal pack/loose-bound local cache (`crate::cache`).

use crate::cache::{DiskCache, PackDeps, merge_pack_deps, pack_deps_for_object};
use crate::canonical::{
    B3Digest, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, HEADER_ALGO_TOKEN, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD,
    build_canonical_commit, encode_canonical_tree, has_gpgsig_header, split_header_body,
};
use crate::git::{GitRepo, ObjKind, Oid, StoreError, StoreErrorKind, TreeEntry, parse_commit_tree_and_parents, parse_git_tree, parse_tag_target};
use crate::hex::{decode_lower_hex, to_hex};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::vec::IntoIter;

pub const HEADER_TREE_PREFIX: &[u8] = b"bolt-tree ";
pub const HEADER_PARENT_PREFIX: &[u8] = b"bolt-parent ";
pub const HEADER_GITLINK_PREFIX: &[u8] = b"bolt-gitlink ";

/// Map from submodule SHA-1 commit ID to its canonical 32-byte BLAKE3 commit ID.
pub type GitlinkMap = BTreeMap<Oid, B3Digest>;

/// Digest memoization map scoped to one operation, optionally backed by the internal
/// pack/loose-bound local disk cache for hook paths. Audit commands always construct `memory_only()`.
pub struct DigestCache {
    blobs: HashMap<Oid, B3Digest>,
    blob_pack_deps: HashMap<Oid, Option<PackDeps>>,
    trees_plain: HashMap<Oid, (B3Digest, usize, usize)>,
    tree_pack_deps: HashMap<Oid, Option<PackDeps>>,
    trees_plain_gitlinks: HashMap<Oid, (usize, usize)>,
    commits: HashMap<Oid, B3Digest>,
    commit_pack_deps: HashMap<Oid, Option<PackDeps>>,
    disk: Option<DiskCache>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self {
            blobs: HashMap::new(),
            blob_pack_deps: HashMap::new(),
            trees_plain: HashMap::new(),
            tree_pack_deps: HashMap::new(),
            trees_plain_gitlinks: HashMap::new(),
            commits: HashMap::new(),
            commit_pack_deps: HashMap::new(),
            disk: None,
        }
    }

    /// Open a pack/loose-bound disk cache under `common_dir`, falling back silently to
    /// memory-only if disabled (`GIT_BOLT_NO_CACHE=1`) or the object store cannot be indexed.
    pub(crate) fn open_disk(common_dir: &Path) -> Self {
        let mut c = Self::memory_only();
        c.disk = DiskCache::open(common_dir);
        c
    }

    /// Atomically persist validated entries accumulated during a successful hook run.
    pub(crate) fn persist(&mut self) {
        if let Some(disk) = self.disk.as_mut() {
            disk.persist();
        }
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<B3Digest> {
        if let Some(&d) = self.blobs.get(oid) {
            return Some(d);
        }
        self.disk.as_ref()?.get_blob(oid).map(|(d, _)| d)
    }

    fn get_blob_with_deps(&mut self, oid: &Oid) -> Option<(B3Digest, Option<PackDeps>)> {
        if let Some(&d) = self.blobs.get(oid) {
            return Some((d, self.blob_pack_deps.get(oid).cloned().flatten()));
        }
        let (d, deps) = self.disk.as_ref()?.get_blob(oid)?;
        self.blobs.insert(*oid, d);
        self.blob_pack_deps.insert(*oid, deps.clone());
        Some((d, deps))
    }

    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize)> {
        if let Some(&(d, h, _)) = self.trees_plain.get(oid) {
            return Some((d, h));
        }
        self.disk.as_ref()?.get_tree_plain(oid).map(|(d, h, _, _)| (d, h))
    }

    fn get_tree_plain_with_deps(&mut self, oid: &Oid) -> Option<(B3Digest, usize, usize, Option<PackDeps>)> {
        if let Some(&(d, h, legacy)) = self.trees_plain.get(oid) {
            return Some((d, h, legacy, self.tree_pack_deps.get(oid).cloned().flatten()));
        }
        let (d, h, legacy, deps) = self.disk.as_ref()?.get_tree_plain(oid)?;
        self.trees_plain.insert(*oid, (d, h, legacy));
        self.trees_plain_gitlinks.insert(*oid, (legacy, h));
        self.tree_pack_deps.insert(*oid, Some(deps.clone()));
        Some((d, h, legacy, Some(deps)))
    }

    fn get_plain_tree_gitlinks(&self, oid: &Oid) -> Option<(usize, usize)> {
        if let Some(&v) = self.trees_plain_gitlinks.get(oid) {
            return Some(v);
        }
        self.disk.as_ref()?.get_tree_plain(oid).map(|(_, h, legacy, _)| (legacy, h))
    }

    pub fn get_commit(&self, oid: &Oid) -> Option<B3Digest> {
        self.commits.get(oid).copied()
    }

    fn get_commit_with_deps(&self, oid: &Oid) -> Option<(B3Digest, Option<PackDeps>)> {
        let d = *self.commits.get(oid)?;
        Some((d, self.commit_pack_deps.get(oid).cloned().flatten()))
    }

    fn put_blob(&mut self, oid: Oid, dig: B3Digest) -> Option<PackDeps> {
        self.blobs.insert(oid, dig);
        let deps = self.disk.as_mut().and_then(|disk| disk.put_blob(oid, dig));
        self.blob_pack_deps.insert(oid, deps.clone());
        deps
    }

    fn put_tree_plain(&mut self, oid: Oid, dig: B3Digest, height: usize, legacy_gitlinks: usize, deps: Option<PackDeps>) {
        self.trees_plain.insert(oid, (dig, height, legacy_gitlinks));
        self.trees_plain_gitlinks.insert(oid, (legacy_gitlinks, height));
        if let Some(disk) = self.disk.as_mut() {
            disk.put_tree_plain(oid, deps.as_ref(), dig, height, legacy_gitlinks);
        }
        self.tree_pack_deps.insert(oid, deps);
    }

    fn put_commit(&mut self, oid: Oid, dig: B3Digest, deps: Option<PackDeps>) {
        self.commits.insert(oid, dig);
        self.commit_pack_deps.insert(oid, deps);
    }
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

/// Extract unrecognized `bolt-*` algorithm tokens from raw commit header bytes
/// (sorted and deduplicated) without failing on malformed `blake3` payloads.
fn scan_unknown_bolt_algorithms(raw: &[u8]) -> Vec<String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut unknown = BTreeSet::new();
    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            continue;
        }
        let rest =
            line.strip_prefix(HEADER_TREE_PREFIX).or_else(|| line.strip_prefix(HEADER_PARENT_PREFIX)).or_else(|| line.strip_prefix(HEADER_GITLINK_PREFIX));
        let Some(rest) = rest else {
            continue;
        };
        let token = rest.split(|&b| b == b' ').next().unwrap_or(b"");
        if token != b"blake3"
            && !token.is_empty()
            && token.iter().all(|&b| b.is_ascii_graphic())
            && let Ok(s) = std::str::from_utf8(token)
        {
            unknown.insert(s.to_owned());
        }
    }
    unknown.into_iter().collect()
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
    let after = rest.strip_prefix(HEADER_ALGO_TOKEN.as_bytes())?;
    after.strip_prefix(b" ")
}

fn is_bare_blake3_token(rest: &[u8]) -> bool {
    rest == HEADER_ALGO_TOKEN.as_bytes()
}

/// Parse a raw commit object's `tree`, `parent`, `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers.
pub fn parse_commit(raw: Vec<u8>) -> Result<ParsedCommit, ChainError> {
    let (tree, parents) = parse_commit_tree_and_parents(&raw).map_err(ChainError::malformed)?;
    let (header_bytes, _) = split_header_body(&raw);

    let mut tree_claim: Option<(Oid, B3Digest)> = None;
    let mut parent_claims: Vec<B3Digest> = Vec::new();
    let mut gitlinks: GitlinkMap = BTreeMap::new();
    let mut unknown_algos: BTreeSet<String> = BTreeSet::new();

    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(HEADER_TREE_PREFIX) {
            if let Some(args) = strip_blake3_token(rest) {
                let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed("non-UTF-8 bolt-tree header"))?;
                let mut it = s.split(' ');
                let (Some(tree_hex), Some(dig_hex), None) = (it.next(), it.next(), it.next()) else {
                    return Err(ChainError::malformed(format!("malformed bolt-tree blake3 header: {s:?}")));
                };
                if tree_claim.is_some() {
                    return Err(ChainError::malformed("duplicate bolt-tree blake3 headers"));
                }
                let claim_tree = decode_lower_hex::<20>(tree_hex).map_err(|e| ChainError::malformed(format!("bad bolt-tree id: {e}")))?;
                let claim_dig = decode_lower_hex::<32>(dig_hex).map_err(|e| ChainError::malformed(format!("bad bolt-tree digest: {e}")))?;
                tree_claim = Some((claim_tree, claim_dig));
            } else if is_bare_blake3_token(rest) {
                return Err(ChainError::malformed("malformed bolt-tree blake3 header: missing arguments"));
            } else {
                validate_unknown_algo_token(rest, "bolt-tree", &mut unknown_algos)?;
            }
        } else if let Some(rest) = line.strip_prefix(HEADER_PARENT_PREFIX) {
            if let Some(args) = strip_blake3_token(rest) {
                let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed("non-UTF-8 bolt-parent header"))?;
                if s.contains(' ') {
                    return Err(ChainError::malformed(format!("malformed bolt-parent blake3 header: {s:?}")));
                }
                let claim_dig = decode_lower_hex::<32>(s).map_err(|e| ChainError::malformed(format!("bad bolt-parent digest: {e}")))?;
                parent_claims.push(claim_dig);
            } else if is_bare_blake3_token(rest) {
                return Err(ChainError::malformed("malformed bolt-parent blake3 header: missing digest"));
            } else {
                validate_unknown_algo_token(rest, "bolt-parent", &mut unknown_algos)?;
            }
        } else if let Some(rest) = line.strip_prefix(HEADER_GITLINK_PREFIX) {
            if let Some(args) = strip_blake3_token(rest) {
                let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed("non-UTF-8 bolt-gitlink header"))?;
                let mut it = s.split(' ');
                let (Some(sha1_hex), Some(b3_hex), None) = (it.next(), it.next(), it.next()) else {
                    return Err(ChainError::malformed(format!("malformed bolt-gitlink blake3 header: {s:?}")));
                };
                let sub_sha1 = decode_lower_hex::<20>(sha1_hex).map_err(|e| ChainError::malformed(format!("bad bolt-gitlink sha1: {e}")))?;
                let sub_b3 = decode_lower_hex::<32>(b3_hex).map_err(|e| ChainError::malformed(format!("bad bolt-gitlink digest: {e}")))?;
                if let Some(prev) = gitlinks.insert(sub_sha1, sub_b3)
                    && prev != sub_b3
                {
                    return Err(ChainError::malformed("conflicting duplicate bolt-gitlink headers"));
                }
            } else if is_bare_blake3_token(rest) {
                return Err(ChainError::malformed("malformed bolt-gitlink blake3 header: missing arguments"));
            } else {
                validate_unknown_algo_token(rest, "bolt-gitlink", &mut unknown_algos)?;
            }
        }
    }

    let unknown_algorithms: Vec<String> = unknown_algos.into_iter().collect();

    let class = match tree_claim {
        None if parent_claims.is_empty() && gitlinks.is_empty() => {
            if unknown_algorithms.is_empty() {
                CommitClass::Plain
            } else {
                CommitClass::Unsupported
            }
        }
        None => return Err(ChainError::malformed("bolt-parent/bolt-gitlink blake3 header(s) without bolt-tree header")),
        Some((claim_tree, claim_dig)) => {
            if parent_claims.len() != parents.len() {
                return Err(ChainError::malformed(format!(
                    "bolt-parent count ({}) does not match commit parent count ({})",
                    parent_claims.len(),
                    parents.len()
                )));
            }
            if claim_tree != tree { CommitClass::Stale } else { CommitClass::Carrying { expected_tree: claim_dig, expected_parents: parent_claims, gitlinks } }
        }
    };

    Ok(ParsedCommit { raw, tree, parents, class, unknown_algorithms })
}

/// Stream a blob from `git cat-file --batch-command` into single-threaded BLAKE3 (`CTX_FILE`).
pub fn hash_blob_streaming(repo: &mut GitRepo, ctx: &ContextKeys, oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    hash_blob_streaming_with_deps(repo, ctx, oid, cache).map(|(d, _)| d)
}

fn hash_blob_streaming_with_deps(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    oid: &Oid,
    cache: &mut DigestCache,
) -> Result<(B3Digest, Option<PackDeps>), ChainError> {
    if let Some(hit) = cache.get_blob_with_deps(oid) {
        return Ok(hit);
    }
    let dig = repo.stream_object(
        oid,
        ObjKind::Blob,
        ChainError::store,
        |kind| ChainError::mismatch(format!("expected blob for {}, got {}", to_hex(oid), kind.as_str())),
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

/// Verify that an opened submodule's `git_dir` sits inside either the submodule's own checkout
/// (`child_path`, standalone `.git/`) or the superproject's `<common_dir>/modules/` directory
/// (standard Git submodule layout). Blocks `.git`-file `gitdir:` steering to arbitrary outside
/// repositories (Audit round-3 A14).
fn submodule_git_dir_is_contained(super_common_dir: &std::path::Path, child_path: &std::path::Path, sub_git_dir: &std::path::Path) -> bool {
    let Ok(canon_sub) = std::fs::canonicalize(sub_git_dir) else {
        return false;
    };
    let in_child = std::fs::canonicalize(child_path).is_ok_and(|c| canon_sub.starts_with(&c));
    let in_modules = std::fs::canonicalize(super_common_dir.join("modules")).is_ok_and(|m| canon_sub.starts_with(&m));
    in_child || in_modules
}

/// Resolve any locally checked-out submodule gitlinks inside `root_tree` into a `GitlinkMap`.
/// Verifies each submodule commit chain before recording its BLAKE3 digest so forged submodule
/// headers are never copied into `bolt-gitlink`.
pub fn resolve_local_gitlinks(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &Oid) -> Result<GitlinkMap, ChainError> {
    let empty = DigestCache::memory_only();
    resolve_local_gitlinks_cached(repo, ctx, root_tree, &empty)
}

fn resolve_local_gitlinks_cached(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &Oid, cache: &DigestCache) -> Result<GitlinkMap, ChainError> {
    let mut out = BTreeMap::new();
    let Some(work_tree) = repo.work_tree() else {
        return Ok(out);
    };
    let super_common_dir = repo.common_dir.clone();
    let mut stack: Vec<(Oid, std::path::PathBuf, usize)> = vec![(*root_tree, work_tree, 0)];
    let mut seen: HashSet<(Oid, std::path::PathBuf)> = HashSet::new();
    while let Some((tree_oid, dir_path, depth)) = stack.pop() {
        if depth >= MAX_TREE_DEPTH || !seen.insert((tree_oid, dir_path.clone())) {
            continue;
        }
        // Pack-bound plain tree cache records exact recursive gitlink counts; subtrees proven
        // to contain zero gitlinks need not be re-read on every commit.
        if let Some((0, _)) = cache.get_plain_tree_gitlinks(&tree_oid) {
            continue;
        }
        let (kind, raw) = repo.read_object(&tree_oid).map_err(ChainError::store)?;
        if kind != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while scanning gitlinks"));
        }
        for e in parse_git_tree(&raw).map_err(ChainError::mismatch)? {
            let Ok(name_str) = std::str::from_utf8(&e.name) else {
                continue;
            };
            let child_path = dir_path.join(name_str);
            if e.is_dir {
                stack.push((e.oid, child_path, depth + 1));
            } else if e.is_gitlink
                && !out.contains_key(&e.oid)
                && child_path.join(".git").exists()
                && let Ok(mut sub_repo) = GitRepo::open(Some(&child_path))
                && submodule_git_dir_is_contained(&super_common_dir, &child_path, &sub_repo.git_dir)
                && let Ok(rep) = verify_commit_chain(&mut sub_repo, ctx, &e.oid, None, true, true)
                && let Some(sub_b3) = rep.digest
            {
                out.insert(e.oid, sub_b3);
            }
        }
    }
    Ok(out)
}

/// Count legacy `0x01` gitlink entries in a plain tree without hashing blobs,
/// memoizing shared subtrees in `cache`.
fn count_plain_tree_gitlinks(repo: &mut GitRepo, root_oid: &Oid, cache: &mut DigestCache) -> Result<usize, ChainError> {
    if let Some((count, _)) = cache.get_plain_tree_gitlinks(root_oid) {
        return Ok(count);
    }
    struct Frame {
        oid: Oid,
        entries: IntoIter<TreeEntry>,
        gitlinks: usize,
        max_child_height: usize,
    }
    let (kind, raw) = repo.read_object(root_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected tree for {}, got {}", to_hex(root_oid), kind.as_str())));
    }
    let entries = parse_git_tree(&raw).map_err(ChainError::mismatch)?;
    let mut stack = vec![Frame { oid: *root_oid, entries: entries.into_iter(), gitlinks: 0, max_child_height: 0 }];
    let mut active = HashSet::new();
    active.insert(*root_oid);

    loop {
        let cur_depth = stack.len();
        let top = stack.last_mut().unwrap();
        if let Some(e) = top.entries.next() {
            if e.is_gitlink {
                top.gitlinks += 1;
            } else if e.is_dir {
                if let Some((sub_gl, child_h)) = cache.get_plain_tree_gitlinks(&e.oid) {
                    if cur_depth + child_h > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.gitlinks += sub_gl;
                    top.max_child_height = top.max_child_height.max(child_h);
                } else {
                    if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    let (ck, craw) = repo.read_object(&e.oid).map_err(ChainError::store)?;
                    if ck != ObjKind::Tree {
                        return Err(ChainError::mismatch(format!("expected subtree for {}, got {}", to_hex(&e.oid), ck.as_str())));
                    }
                    let centries = parse_git_tree(&craw).map_err(ChainError::mismatch)?;
                    stack.push(Frame { oid: e.oid, entries: centries.into_iter(), gitlinks: 0, max_child_height: 0 });
                }
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let height = done.max_child_height + 1;
            cache.trees_plain_gitlinks.insert(done.oid, (done.gitlinks, height));
            if let Some(parent) = stack.last_mut() {
                parent.gitlinks += done.gitlinks;
                parent.max_child_height = parent.max_child_height.max(height);
            } else {
                return Ok(done.gitlinks);
            }
        }
    }
}

/// Compute the canonical BLAKE3 directory digest (`CTX_DIR`, `SPEC.md §2.2`) of `root_oid`.
pub fn compute_tree_digest(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &Oid,
    gitlinks: &GitlinkMap,
    cache: &mut DigestCache,
) -> Result<B3Digest, ChainError> {
    compute_tree_digest_with_coverage(repo, ctx, root_oid, gitlinks, cache).map(|(dig, _, _)| dig)
}

fn compute_tree_digest_with_coverage(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &Oid,
    gitlinks: &GitlinkMap,
    cache: &mut DigestCache,
) -> Result<(B3Digest, SubmoduleCoverage, Option<PackDeps>), ChainError> {
    let use_plain_cache = gitlinks.is_empty();
    if use_plain_cache && let Some((d, _, legacy, deps)) = cache.get_tree_plain_with_deps(root_oid) {
        return Ok((d, SubmoduleCoverage { legacy_sha1_gitlinks: legacy, asserted_blake3_gitlinks: 0, verified_submodules: 0 }, deps));
    }
    struct Frame {
        oid: Oid,
        entries: IntoIter<TreeEntry>,
        canon: Vec<CanonicalTreeEntry>,
        max_child_height: usize,
        legacy_gl: usize,
        asserted_gl: usize,
        deps: Option<PackDeps>,
    }

    let (kind, raw) = repo.read_object(root_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected tree for {}, got {}", to_hex(root_oid), kind.as_str())));
    }
    let entries = parse_git_tree(&raw).map_err(ChainError::mismatch)?;
    let root_deps = if use_plain_cache { pack_deps_for_object(cache.disk.as_ref(), root_oid) } else { None };
    let mut stack =
        vec![Frame { oid: *root_oid, entries: entries.into_iter(), canon: Vec::new(), max_child_height: 0, legacy_gl: 0, asserted_gl: 0, deps: root_deps }];
    let mut active = HashSet::new();
    active.insert(*root_oid);
    let mut local_trees: HashMap<Oid, (B3Digest, usize, usize, usize)> = HashMap::new();
    let mut matched_gitlinks: HashSet<Oid> = HashSet::new();

    loop {
        let cur_depth = stack.len();
        let top = stack.last_mut().unwrap();
        if let Some(e) = top.entries.next() {
            if e.is_gitlink {
                let target = match gitlinks.get(&e.oid) {
                    Some(&b3) => {
                        top.asserted_gl += 1;
                        matched_gitlinks.insert(e.oid);
                        GitlinkTarget::Blake3(b3)
                    }
                    None => {
                        top.legacy_gl += 1;
                        GitlinkTarget::LegacySha1(e.oid)
                    }
                };
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Gitlink(target) });
            } else if e.is_dir {
                let cached = if use_plain_cache {
                    cache.get_tree_plain_with_deps(&e.oid).map(|(d, h, l, deps)| (d, h, l, 0, deps))
                } else {
                    local_trees.get(&e.oid).map(|&(d, h, l, a)| (d, h, l, a, None))
                };
                if let Some((d, child_h, child_legacy, child_asserted, child_deps)) = cached {
                    if cur_depth + child_h > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.max_child_height = top.max_child_height.max(child_h);
                    top.legacy_gl += child_legacy;
                    top.asserted_gl += child_asserted;
                    top.deps = merge_pack_deps(top.deps.take(), child_deps.as_ref());
                    top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree(d) });
                } else {
                    if cur_depth >= MAX_TREE_DEPTH || !active.insert(e.oid) {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    let (ck, craw) = repo.read_object(&e.oid).map_err(ChainError::store)?;
                    if ck != ObjKind::Tree {
                        return Err(ChainError::mismatch(format!("expected subtree for {}, got {}", to_hex(&e.oid), ck.as_str())));
                    }
                    let centries = parse_git_tree(&craw).map_err(ChainError::mismatch)?;
                    let cdeps = if use_plain_cache { pack_deps_for_object(cache.disk.as_ref(), &e.oid) } else { None };
                    top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree([0u8; 32]) });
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
            } else {
                let (d, bdeps) = hash_blob_streaming_with_deps(repo, ctx, &e.oid, cache)?;
                top.deps = merge_pack_deps(top.deps.take(), bdeps.as_ref());
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Blob(d) });
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let encoded = encode_canonical_tree(&done.canon).map_err(ChainError::mismatch)?;
            let dig = ctx.hash_dir(&encoded);
            let height = done.max_child_height + 1;
            if use_plain_cache {
                cache.put_tree_plain(done.oid, dig, height, done.legacy_gl, done.deps.clone());
            } else {
                local_trees.insert(done.oid, (dig, height, done.legacy_gl, done.asserted_gl));
            }
            if let Some(parent) = stack.last_mut() {
                parent.max_child_height = parent.max_child_height.max(height);
                parent.legacy_gl += done.legacy_gl;
                parent.asserted_gl += done.asserted_gl;
                parent.deps = merge_pack_deps(parent.deps.take(), done.deps.as_ref());
                parent.canon.last_mut().unwrap().target = CanonicalTreeTarget::Tree(dig);
            } else {
                // Audit C4: Reject any `bolt-gitlink` header that matches no gitlink entry in the
                // commit's tree so unmatched headers cannot be attached as malleable no-ops.
                if matched_gitlinks.len() != gitlinks.len() {
                    return Err(ChainError::malformed("unmatched bolt-gitlink header(s) not present in commit tree"));
                }
                return Ok((
                    dig,
                    SubmoduleCoverage { legacy_sha1_gitlinks: done.legacy_gl, asserted_blake3_gitlinks: done.asserted_gl, verified_submodules: 0 },
                    done.deps,
                ));
            }
        }
    }
}

/// Compute the canonical SHA-1-free BLAKE3 commit ID (`CTX_COMMIT`, `SPEC.md §2.3`).
pub fn compute_commit_digest(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    compute_commit_digest_with_deps(repo, ctx, root_oid, cache).map(|(d, _)| d)
}

fn compute_commit_digest_with_deps(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &Oid,
    cache: &mut DigestCache,
) -> Result<(B3Digest, Option<PackDeps>), ChainError> {
    if let Some(hit) = cache.get_commit_with_deps(root_oid) {
        return Ok(hit);
    }

    let mut stack: Vec<(Oid, Option<ParsedCommit>)> = vec![(*root_oid, None)];
    let mut active: HashSet<Oid> = HashSet::new();

    while let Some((oid, parsed_opt)) = stack.pop() {
        let parsed = match parsed_opt {
            Some(p) => p,
            None => {
                if !active.insert(oid) {
                    return Err(ChainError::mismatch(format!("commit graph cycle at {}", to_hex(&oid))));
                }
                let (kind, raw) = repo.read_object(&oid).map_err(ChainError::store)?;
                if kind != ObjKind::Commit {
                    return Err(ChainError::mismatch(format!("expected commit for {}, got {}", to_hex(&oid), kind.as_str())));
                }
                let p = parse_commit(raw)?;
                if let CommitClass::Carrying { ref expected_tree, ref expected_parents, .. } = p.class {
                    active.remove(&oid);
                    let canon = build_canonical_commit(expected_tree, expected_parents, &p.raw);
                    let cdeps = pack_deps_for_object(cache.disk.as_ref(), &oid);
                    cache.put_commit(oid, ctx.hash_commit(&canon), cdeps);
                    continue;
                }
                // Audit I1: Always verify this plain commit's tree/blobs BEFORE checking shallow
                // truncation or descending into parents so a missing blob/tree is never masked by
                // a downstream `.git/shallow` graft.
                let empty_gl = GitlinkMap::new();
                let _ = compute_tree_digest_with_coverage(repo, ctx, &p.tree, &empty_gl, cache)?;
                if repo.shallow.contains(&oid) && !p.parents.is_empty() {
                    return Err(ChainError::shallow_boundary(format!("plain ancestor {} is a .git/shallow graft", to_hex(&oid))));
                }
                let missing_parents: Vec<Oid> = p.parents.iter().copied().filter(|pid| cache.get_commit(pid).is_none()).collect();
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
        let empty_gl = GitlinkMap::new();
        let (tree_dig, _, tree_deps) = compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, &empty_gl, cache)?;
        let mut deps = merge_pack_deps(pack_deps_for_object(cache.disk.as_ref(), &oid), tree_deps.as_ref());
        let mut parent_digs = Vec::with_capacity(parsed.parents.len());
        for pid in &parsed.parents {
            let (pd, pdeps) = cache.get_commit_with_deps(pid).ok_or_else(|| ChainError::mismatch("missing computed parent digest"))?;
            deps = merge_pack_deps(deps, pdeps.as_ref());
            parent_digs.push(pd);
        }
        let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
        cache.put_commit(oid, ctx.hash_commit(&canon), deps);
    }

    cache.get_commit_with_deps(root_oid).ok_or_else(|| ChainError::mismatch("failed to compute commit digest"))
}

/// Peel up to 64 annotated tag layers to a commit, checking declared target types and rejecting cycles.
pub fn peel_to_commit(repo: &mut GitRepo, start: &Oid) -> Result<Oid, ChainError> {
    let mut cur = *start;
    let mut seen = HashSet::new();
    let mut expected_kind: Option<ObjKind> = None;
    for _ in 0..=64 {
        if !seen.insert(cur) {
            return Err(ChainError::mismatch("tag cycle"));
        }
        let (kind, _) = repo.object_info(&cur).map_err(ChainError::store)?;
        if let Some(exp) = expected_kind
            && kind != exp
        {
            return Err(ChainError::mismatch(format!("tag target type mismatch: declared {}, actual {}", exp.as_str(), kind.as_str())));
        }
        match kind {
            ObjKind::Commit => return Ok(cur),
            ObjKind::Tag => {
                let (_, raw) = repo.read_object(&cur).map_err(ChainError::store)?;
                let (next, decl_kind) = parse_tag_target(&raw).map_err(ChainError::mismatch)?;
                cur = next;
                expected_kind = Some(decl_kind);
            }
            other => return Err(ChainError::not_a_commit(format!("expected commit or tag, got {}", other.as_str()))),
        }
    }
    Err(ChainError::mismatch("tag chain exceeds depth 64"))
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

impl VerifyReport {
    /// Require that the target commit has a cleanly verified `git-bolt-blake3-v1` commitment,
    /// returning its verified 32-byte `b3_commit` digest or a descriptive rejection explaining
    /// the exact [`CommitmentStatus`] without re-running verification (`#12`).
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        match &self.status {
            CommitmentStatus::Verified => self.digest.ok_or_else(|| "commit verified without computed digest (call with need_tip_digest = true)".to_string()),
            CommitmentStatus::Absent => Err(format!("commit {} has no BLAKE3 commitment (status: absent)", to_hex(&self.commit_oid))),
            CommitmentStatus::Stale => Err(format!("commit {} has stale BLAKE3 headers (status: stale)", to_hex(&self.commit_oid))),
            CommitmentStatus::Unsupported { algorithms } => {
                Err(format!("commit {} carries only unsupported bolt algorithm(s): {} (status: unsupported)", to_hex(&self.commit_oid), algorithms.join(", ")))
            }
            CommitmentStatus::Malformed { message } => {
                Err(format!("commit {} has malformed bolt headers: {message} (status: malformed)", to_hex(&self.commit_oid)))
            }
            CommitmentStatus::DigestMismatch { message } => {
                Err(format!("commit {} failed BLAKE3 digest verification: {message} (status: digest_mismatch)", to_hex(&self.commit_oid)))
            }
        }
    }
}

#[derive(Clone, Debug)]
struct VerifiedCommitInfo {
    status: CommitmentStatus,
    unknown_companion_algorithms: Vec<String>,
    reachable_grafts: BTreeSet<Oid>,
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
    verified: HashMap<Oid, VerifiedCommitInfo>,
    allow_shallow: bool,
    has_shallow: bool,
    pending_disk_dir: Option<PathBuf>,
}

impl VerifySession {
    pub fn new(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), verified: HashMap::new(), allow_shallow, has_shallow: false, pending_disk_dir: None }
    }

    /// Create a verification session lazily backed by the pack/loose-bound local disk cache
    /// (`<common_dir>/bolt-cache`). Used strictly by hook paths (`verify_ref_batch`), never
    /// by `fsck` or `check`. The disk cache is opened only if a ref update actually requires
    /// chain inspection (skipping all cache/index I/O on deletes, symbolic updates, and
    /// fast-skipped plain local commits).
    pub(crate) fn new_with_disk_cache(allow_shallow: bool, common_dir: &Path, has_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), verified: HashMap::new(), allow_shallow, has_shallow, pending_disk_dir: Some(common_dir.to_path_buf()) }
    }

    fn ensure_disk_cache_loaded(&mut self, repo_has_shallow: bool) {
        let Some(common_dir) = self.pending_disk_dir.take() else {
            return;
        };
        let has_shallow = self.has_shallow || repo_has_shallow;
        self.has_shallow = has_shallow;
        let Some(disk) = DiskCache::open(&common_dir) else {
            return;
        };
        if !has_shallow {
            for (oid, dig, legacy_gl, deps) in disk.verified_commits(has_shallow) {
                self.verified.insert(
                    oid,
                    VerifiedCommitInfo {
                        status: CommitmentStatus::Verified,
                        unknown_companion_algorithms: Vec::new(),
                        reachable_grafts: BTreeSet::new(),
                        tip_submodules: SubmoduleCoverage { legacy_sha1_gitlinks: legacy_gl, asserted_blake3_gitlinks: 0, verified_submodules: 0 },
                        pack_deps: Some(deps.clone()),
                        can_cache_verified: false,
                    },
                );
                self.cache.put_commit(oid, dig, Some(deps));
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
        self.verified.values().filter(|info| info.status == CommitmentStatus::Verified).count()
    }
}

fn ancestry_from_grafts(grafts: &BTreeSet<Oid>) -> AncestryCoverage {
    if grafts.is_empty() { AncestryCoverage::CompleteToRoots } else { AncestryCoverage::ShallowBoundary { grafts: grafts.iter().copied().collect() } }
}

/// Detect whether walking plain (non-carrying) ancestors from `start_oid`
/// terminates strictly at `.git/shallow` graft(s) whose parent object(s) are
/// missing from the shallow object store (M6: mixed Maya-on-Sam shallow clones).
/// Returns `Ok(grafts)` (non-empty) ONLY when every missing object encountered
/// is a parent of a recorded `.git/shallow` graft commit; if any non-graft
/// object is missing, returns `Err(StoreError)` so corrupt stores still fail closed.
fn plain_shallow_grafts(repo: &mut GitRepo, start_oid: &Oid) -> Result<Vec<Oid>, StoreError> {
    if repo.shallow.is_empty() {
        return Ok(Vec::new());
    }
    let mut grafts = BTreeSet::new();
    let mut stack = vec![*start_oid];
    let mut seen = HashSet::new();
    while let Some(oid) = stack.pop() {
        if !seen.insert(oid) {
            continue;
        }
        let (kind, raw) = repo.read_object(&oid)?;
        if kind != ObjKind::Commit {
            continue;
        }
        let Ok(parsed) = parse_commit(raw) else {
            continue;
        };
        if matches!(parsed.class, CommitClass::Carrying { .. }) {
            continue;
        }
        if repo.shallow.contains(&oid) {
            grafts.insert(oid);
            continue;
        }
        for p in parsed.parents {
            stack.push(p);
        }
    }
    Ok(grafts.into_iter().collect())
}

fn store_err_from_chain(e: ChainError) -> Result<ChainError, StoreError> {
    match e.kind {
        ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary => Err(StoreError { kind: StoreErrorKind::Missing, message: e.message }),
        ChainErrorKind::StoreFailure => Err(StoreError { kind: StoreErrorKind::Failed, message: e.message }),
        _ => Ok(e),
    }
}

fn status_from_non_store_err(e: ChainError) -> CommitmentStatus {
    match e.kind {
        ChainErrorKind::Malformed => CommitmentStatus::Malformed { message: e.message },
        _ => CommitmentStatus::DigestMismatch { message: e.message },
    }
}

/// Inspect `tip` and its reachable carrying chain, returning:
/// - `Err(StoreError)` ONLY when object reads fail (missing/unreadable objects -> incomplete check),
/// - `Ok(VerifyReport)` with a structured [`CommitmentStatus`], [`AncestryCoverage`], and
///   [`SubmoduleCoverage`] for every cryptographic/header outcome (`#12`, `#13`).
pub fn inspect_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, StoreError> {
    let mut session = VerifySession::new(allow_shallow);
    inspect_commit_chain_in_session(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Inspect `tip` using a shared [`VerifySession`], returning `Err(StoreError)` strictly for
/// object-store failures and `Ok(VerifyReport)` for all commitment statuses (`#12`, `#13`).
pub fn inspect_commit_chain_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReport, StoreError> {
    session.ensure_disk_cache_loaded(!repo.shallow.is_empty());
    let allow_shallow = session.allow_shallow;
    let mut carrying_commits = 0usize;
    let mut plain_commits = 0usize;

    let fail_report = |status: CommitmentStatus, unknown: Vec<String>, carrying: usize, plain: usize| VerifyReport {
        commit_oid: *tip,
        digest: None,
        status,
        unknown_companion_algorithms: unknown,
        ancestry: AncestryCoverage::CompleteToRoots,
        submodules: SubmoduleCoverage::default(),
        carrying_commits: carrying,
        plain_commits: plain,
        tip_carries_lines: false,
        shallow_boundary_hit: false,
    };

    if let Some(info) = session.verified.get(tip).cloned() {
        let carries = info.status == CommitmentStatus::Verified;
        if carries {
            carrying_commits = 1;
        } else {
            plain_commits = 1;
        }
        let tip_digest = if let Some(d) = session.cache.get_commit(tip) {
            Some(d)
        } else if need_tip_digest || expected_digest.is_some() {
            match compute_commit_digest(repo, ctx, tip, &mut session.cache) {
                Ok(d) => Some(d),
                Err(e) => {
                    let ce = store_err_from_chain(e)?;
                    return Ok(fail_report(status_from_non_store_err(ce), info.unknown_companion_algorithms, carrying_commits, plain_commits));
                }
            }
        } else {
            None
        };
        let ancestry = ancestry_from_grafts(&info.reachable_grafts);
        let shallow_boundary_hit = !info.reachable_grafts.is_empty();
        if let (Some(exp), Some(actual)) = (expected_digest, tip_digest.as_ref())
            && actual != exp
        {
            return Ok(VerifyReport {
                commit_oid: *tip,
                digest: tip_digest,
                status: CommitmentStatus::DigestMismatch {
                    message: format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", to_hex(tip), to_hex(exp), to_hex(actual)),
                },
                unknown_companion_algorithms: info.unknown_companion_algorithms,
                ancestry,
                submodules: info.tip_submodules,
                carrying_commits,
                plain_commits,
                tip_carries_lines: false,
                shallow_boundary_hit,
            });
        }
        return Ok(VerifyReport {
            commit_oid: *tip,
            digest: tip_digest,
            status: info.status,
            unknown_companion_algorithms: info.unknown_companion_algorithms,
            ancestry,
            submodules: info.tip_submodules,
            carrying_commits,
            plain_commits,
            tip_carries_lines: carries,
            shallow_boundary_hit,
        });
    }

    let repo_has_shallow = session.has_shallow || !repo.shallow.is_empty();

    // Iterative post-order DFS over unverified commits so every commit records its exact
    // own `reachable_grafts` and `tip_submodules`, while merging into `session.verified`
    // ONLY if the entire walk passes cleanly.
    struct Pending {
        status: CommitmentStatus,
        unknown_companion_algorithms: Vec<String>,
        parents: Vec<Oid>,
        is_graft: bool,
        extra_shallow_grafts: Vec<Oid>,
        tip_submodules: SubmoduleCoverage,
        self_deps: Option<PackDeps>,
        can_cache_verified: bool,
    }

    let mut stack: Vec<(Oid, Option<Pending>)> = vec![(*tip, None)];
    let mut active: HashSet<Oid> = HashSet::new();
    let mut local_verified: HashMap<Oid, VerifiedCommitInfo> = HashMap::new();
    let mut tip_unknown_cache: Vec<String> = Vec::new();

    while let Some((oid, pending_opt)) = stack.pop() {
        if let Some(pending) = pending_opt {
            active.remove(&oid);
            let mut reachable_grafts = BTreeSet::new();
            reachable_grafts.extend(pending.extra_shallow_grafts.iter().copied());
            let mut pack_deps = if pending.is_graft || repo_has_shallow { None } else { pending.self_deps };
            if pending.is_graft {
                reachable_grafts.insert(oid);
            } else {
                for p in &pending.parents {
                    if let Some(pinfo) = session.verified.get(p).or_else(|| local_verified.get(p)) {
                        reachable_grafts.extend(pinfo.reachable_grafts.iter().copied());
                        pack_deps = merge_pack_deps(pack_deps, pinfo.pack_deps.as_ref());
                    } else {
                        pack_deps = None;
                    }
                }
            }
            if !reachable_grafts.is_empty() {
                pack_deps = None;
            }
            local_verified.insert(
                oid,
                VerifiedCommitInfo {
                    status: pending.status,
                    unknown_companion_algorithms: pending.unknown_companion_algorithms,
                    reachable_grafts,
                    tip_submodules: pending.tip_submodules,
                    pack_deps,
                    can_cache_verified: pending.can_cache_verified,
                },
            );
            continue;
        }

        if session.verified.contains_key(&oid) || local_verified.contains_key(&oid) {
            continue;
        }
        if !active.insert(oid) {
            return Ok(fail_report(
                CommitmentStatus::DigestMismatch { message: format!("commit graph cycle at {}", to_hex(&oid)) },
                tip_unknown_cache,
                carrying_commits,
                plain_commits,
            ));
        }

        let (kind, raw) = repo.read_object(&oid)?;
        if kind != ObjKind::Commit {
            return Ok(fail_report(
                CommitmentStatus::Malformed { message: format!("expected commit for {}, got {}", to_hex(&oid), kind.as_str()) },
                tip_unknown_cache,
                carrying_commits,
                plain_commits,
            ));
        }

        let raw_unknowns = if oid == *tip { scan_unknown_bolt_algorithms(&raw) } else { Vec::new() };
        if oid == *tip {
            tip_unknown_cache = raw_unknowns.clone();
        }

        let parsed = match parse_commit(raw) {
            Ok(p) => p,
            Err(e) => {
                let ce = store_err_from_chain(e)?;
                return Ok(fail_report(status_from_non_store_err(ce), tip_unknown_cache, carrying_commits, plain_commits));
            }
        };
        let is_graft = allow_shallow && repo.shallow.contains(&oid);
        let mut extra_shallow_grafts: Vec<Oid> = Vec::new();

        let (commit_status, unknown_companions, tip_submodules, self_deps, can_cache_verified) = match &parsed.class {
            CommitClass::Carrying { expected_tree, expected_parents, gitlinks } => {
                carrying_commits += 1;
                let (actual_tree, sub_cov, tree_deps) = match compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, gitlinks, &mut session.cache) {
                    Ok(v) => v,
                    Err(e) => {
                        let ce = store_err_from_chain(e)?;
                        return Ok(fail_report(status_from_non_store_err(ce), tip_unknown_cache, carrying_commits, plain_commits));
                    }
                };
                if actual_tree != *expected_tree {
                    return Ok(fail_report(
                        CommitmentStatus::DigestMismatch {
                            message: format!(
                                "bolt-tree mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                                to_hex(&oid),
                                to_hex(expected_tree),
                                to_hex(&actual_tree)
                            ),
                        },
                        tip_unknown_cache,
                        carrying_commits,
                        plain_commits,
                    ));
                }
                let canon = build_canonical_commit(expected_tree, expected_parents, &parsed.raw);
                let commit_own_deps = pack_deps_for_object(session.cache.disk.as_ref(), &oid);
                session.cache.put_commit(oid, ctx.hash_commit(&canon), commit_own_deps.clone());
                let mut agg_deps = merge_pack_deps(commit_own_deps, tree_deps.as_ref());
                if !is_graft {
                    for (idx, (p_oid, exp_p)) in parsed.parents.iter().zip(expected_parents.iter()).enumerate() {
                        let (actual_p, p_digest_deps) = match compute_commit_digest_with_deps(repo, ctx, p_oid, &mut session.cache) {
                            Ok(d) => d,
                            Err(e) => {
                                // Audit I1: Only skip `bolt-parent` comparison when `compute_commit_digest`
                                // hit an explicit `.git/shallow` graft boundary (after verifying all trees
                                // and blobs above it). Never swallow `ChainErrorKind::Incomplete` (missing
                                // blob/tree/object).
                                if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary {
                                    let grafts = plain_shallow_grafts(repo, p_oid)?;
                                    if !grafts.is_empty() {
                                        extra_shallow_grafts.extend(grafts);
                                        agg_deps = None;
                                        continue;
                                    }
                                }
                                let ce = store_err_from_chain(e)?;
                                return Ok(fail_report(status_from_non_store_err(ce), tip_unknown_cache, carrying_commits, plain_commits));
                            }
                        };
                        if actual_p != *exp_p {
                            return Ok(fail_report(
                                CommitmentStatus::DigestMismatch {
                                    message: format!(
                                        "bolt-parent #{idx} mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                                        to_hex(&oid),
                                        to_hex(exp_p),
                                        to_hex(&actual_p)
                                    ),
                                },
                                tip_unknown_cache,
                                carrying_commits,
                                plain_commits,
                            ));
                        }
                        agg_deps = merge_pack_deps(agg_deps, p_digest_deps.as_ref());
                    }
                } else {
                    agg_deps = None;
                }
                let cacheable = !repo_has_shallow && gitlinks.is_empty() && parsed.unknown_algorithms.is_empty() && !is_graft;
                (CommitmentStatus::Verified, parsed.unknown_algorithms.clone(), sub_cov, agg_deps, cacheable)
            }
            CommitClass::Plain | CommitClass::Stale | CommitClass::Unsupported => {
                plain_commits += 1;
                let legacy_gl = match count_plain_tree_gitlinks(repo, &parsed.tree, &mut session.cache) {
                    Ok(n) => n,
                    Err(e) => {
                        let ce = store_err_from_chain(e)?;
                        return Ok(fail_report(status_from_non_store_err(ce), tip_unknown_cache, carrying_commits, plain_commits));
                    }
                };
                let sub_cov = SubmoduleCoverage { legacy_sha1_gitlinks: legacy_gl, asserted_blake3_gitlinks: 0, verified_submodules: 0 };
                match parsed.class {
                    CommitClass::Plain => {
                        let pdeps = if repo_has_shallow { None } else { pack_deps_for_object(session.cache.disk.as_ref(), &oid) };
                        (CommitmentStatus::Absent, Vec::new(), sub_cov, pdeps, false)
                    }
                    CommitClass::Stale => (CommitmentStatus::Stale, parsed.unknown_algorithms.clone(), sub_cov, None, false),
                    CommitClass::Unsupported => {
                        (CommitmentStatus::Unsupported { algorithms: parsed.unknown_algorithms.clone() }, Vec::new(), sub_cov, None, false)
                    }
                    CommitClass::Carrying { .. } => unreachable!(),
                }
            }
        };

        let parents_to_visit = parsed.parents.clone();
        stack.push((
            oid,
            Some(Pending {
                status: commit_status,
                unknown_companion_algorithms: unknown_companions,
                parents: parsed.parents,
                is_graft,
                extra_shallow_grafts,
                tip_submodules,
                self_deps,
                can_cache_verified,
            }),
        ));
        if !is_graft {
            for p_oid in parents_to_visit.into_iter().rev() {
                if !session.verified.contains_key(&p_oid) && !local_verified.contains_key(&p_oid) {
                    stack.push((p_oid, None));
                }
            }
        }
    }

    let tip_info = local_verified.get(tip).cloned().expect("tip must be verified after clean post-order DFS");
    let newly_cacheable: Vec<(Oid, PackDeps, usize)> = local_verified
        .iter()
        .filter_map(|(&oid, info)| {
            if info.can_cache_verified && info.status == CommitmentStatus::Verified {
                info.pack_deps.as_ref().map(|d| (oid, d.clone(), info.tip_submodules.legacy_sha1_gitlinks))
            } else {
                None
            }
        })
        .collect();
    session.verified.extend(local_verified);

    let tip_digest = if let Some(d) = session.cache.get_commit(tip) {
        Some(d)
    } else if need_tip_digest || expected_digest.is_some() {
        match compute_commit_digest(repo, ctx, tip, &mut session.cache) {
            Ok(d) => Some(d),
            Err(e) => {
                if allow_shallow && expected_digest.is_none() && e.kind == ChainErrorKind::ShallowBoundary && !plain_shallow_grafts(repo, tip)?.is_empty() {
                    None
                } else {
                    let ce = store_err_from_chain(e)?;
                    return Ok(fail_report(status_from_non_store_err(ce), tip_info.unknown_companion_algorithms, carrying_commits, plain_commits));
                }
            }
        }
    } else {
        None
    };

    let ancestry = ancestry_from_grafts(&tip_info.reachable_grafts);
    let shallow_boundary_hit = !tip_info.reachable_grafts.is_empty();
    let carries = tip_info.status == CommitmentStatus::Verified;

    if let (Some(exp), Some(actual)) = (expected_digest, tip_digest.as_ref())
        && actual != exp
    {
        return Ok(VerifyReport {
            commit_oid: *tip,
            digest: tip_digest,
            status: CommitmentStatus::DigestMismatch {
                message: format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", to_hex(tip), to_hex(exp), to_hex(actual)),
            },
            unknown_companion_algorithms: tip_info.unknown_companion_algorithms,
            ancestry,
            submodules: tip_info.tip_submodules,
            carrying_commits,
            plain_commits,
            tip_carries_lines: false,
            shallow_boundary_hit,
        });
    }

    // Record newly verified pack-only carrying commits in the disk cache buffer (persisted
    // only when the enclosing hook finishes cleanly).
    if !repo_has_shallow {
        for (oid, deps, legacy_gl) in newly_cacheable {
            if let Some(dig) = session.cache.get_commit(&oid)
                && let Some(disk) = session.cache.disk.as_mut()
            {
                disk.put_verified_commit(oid, repo_has_shallow, Some(&deps), dig, legacy_gl);
            }
        }
    }

    Ok(VerifyReport {
        commit_oid: *tip,
        digest: tip_digest,
        status: tip_info.status,
        unknown_companion_algorithms: tip_info.unknown_companion_algorithms,
        ancestry,
        submodules: tip_info.tip_submodules,
        carrying_commits,
        plain_commits,
        tip_carries_lines: carries,
        shallow_boundary_hit,
    })
}

/// Independently verify locally checked-out submodule repositories referenced by `bolt-gitlink`
/// headers on `report.commit_oid`, upgrading each independently verified submodule from
/// `asserted_blake3_gitlinks` to `verified_submodules` and failing closed on any mismatch (`#13`).
pub fn verify_checked_out_submodules(repo: &mut GitRepo, ctx: &ContextKeys, report: &mut VerifyReport) -> Result<(), ChainError> {
    verify_checked_out_submodules_with_options(repo, ctx, report, true)
}

/// Independently verify locally checked-out submodule repositories with explicit `allow_shallow`.
pub fn verify_checked_out_submodules_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReport,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    if report.submodules.asserted_blake3_gitlinks == 0 {
        return Ok(());
    }
    let Some(work_tree) = repo.work_tree() else {
        return Ok(());
    };
    let (kind, raw) = repo.read_object(&report.commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::malformed("expected commit for submodule verification"));
    }
    let parsed = parse_commit(raw)?;
    let CommitClass::Carrying { gitlinks, .. } = parsed.class else {
        return Ok(());
    };
    if gitlinks.is_empty() {
        return Ok(());
    }

    let mut stack: Vec<(Oid, std::path::PathBuf, usize)> = vec![(parsed.tree, work_tree, 0)];
    let mut seen: HashSet<(Oid, std::path::PathBuf)> = HashSet::new();
    while let Some((tree_oid, dir_path, depth)) = stack.pop() {
        if depth >= MAX_TREE_DEPTH || !seen.insert((tree_oid, dir_path.clone())) {
            continue;
        }
        let (tk, traw) = repo.read_object(&tree_oid).map_err(ChainError::store)?;
        if tk != ObjKind::Tree {
            return Err(ChainError::mismatch("expected tree while verifying checked-out submodules"));
        }
        for e in parse_git_tree(&traw).map_err(ChainError::mismatch)? {
            let Ok(name_str) = std::str::from_utf8(&e.name) else {
                continue;
            };
            let child_path = dir_path.join(name_str);
            if e.is_dir {
                stack.push((e.oid, child_path, depth + 1));
            } else if e.is_gitlink
                && let Some(&expected_sub_b3) = gitlinks.get(&e.oid)
                && child_path.join(".git").exists()
            {
                let mut sub_repo = GitRepo::open(Some(&child_path)).map_err(|m| ChainError::store(StoreError::failed(m)))?;
                let _ = verify_commit_chain(&mut sub_repo, ctx, &e.oid, Some(&expected_sub_b3), allow_shallow, true)?;
                report.submodules.asserted_blake3_gitlinks = report.submodules.asserted_blake3_gitlinks.saturating_sub(1);
                report.submodules.verified_submodules += 1;
            }
        }
    }
    Ok(())
}

/// Verify every reachable carrying commit's BLAKE3 tree and parent chain starting at `tip`.
/// Returns `Err(ChainError)` on malformed headers, digest mismatches, or store errors,
/// while preserving transparent mode for plain/stale/unsupported commits.
pub fn verify_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, ChainError> {
    let mut session = VerifySession::new(allow_shallow);
    verify_commit_chain_in_session(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Verify `tip` and its reachable carrying chain while reusing verified commits and digests
/// from `session`. Only commits from a completely passing walk are recorded into `session`.
pub fn verify_commit_chain_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReport, ChainError> {
    let rep = inspect_commit_chain_in_session(repo, ctx, tip, expected_digest, need_tip_digest, session).map_err(ChainError::store)?;
    match &rep.status {
        CommitmentStatus::Malformed { message } => Err(ChainError::malformed(message.clone())),
        CommitmentStatus::DigestMismatch { message } => Err(ChainError::mismatch(message.clone())),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale | CommitmentStatus::Unsupported { .. } => Ok(rep),
    }
}

/// Insert `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers immediately after the
/// `committer` header block (including any space-prefixed continuation lines), preserving
/// any unrelated headers intact.
pub fn insert_bolt_headers(raw_commit: &[u8], tree_oid: &Oid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkMap) -> Vec<u8> {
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
        append_bolt_header_lines(&mut new_lines, tree_oid, tree_dig, parent_digs, gitlinks);
    }

    let mut out = Vec::with_capacity(raw_commit.len() + 160 + 84 * (parent_digs.len() + gitlinks.len()));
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

fn append_bolt_header_lines(dst: &mut Vec<Vec<u8>>, tree_oid: &Oid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkMap) {
    dst.push(format!("bolt-tree blake3 {} {}", to_hex(tree_oid), to_hex(tree_dig)).into_bytes());
    for pd in parent_digs {
        dst.push(format!("bolt-parent blake3 {}", to_hex(pd)).into_bytes());
    }
    for (sub_sha1, sub_b3) in gitlinks {
        dst.push(format!("bolt-gitlink blake3 {} {}", to_hex(sub_sha1), to_hex(sub_b3)).into_bytes());
    }
}

/// Add `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers to commit `oid` if missing or stale.
/// Commits carrying a `gpgsig` or `gpgsig-sha256` signature are left untouched.
pub fn add_blake3_headers_to_commit(repo: &mut GitRepo, oid: &Oid) -> Result<Oid, String> {
    add_blake3_headers_to_commit_with_digest(repo, oid).map(|(new_oid, _)| new_oid)
}

/// Stamp commit `oid` with `bolt-*` headers and also return its canonical 32-byte `b3_commit`
/// digest when a carrying commit was written (or `None` when left untouched).
pub(crate) fn add_blake3_headers_to_commit_with_digest(repo: &mut GitRepo, oid: &Oid) -> Result<(Oid, Option<B3Digest>), String> {
    let (kind, raw) = repo.read_object(oid).map_err(|e| e.message)?;
    if kind != ObjKind::Commit {
        return Ok((*oid, None));
    }
    let parsed = parse_commit(raw).map_err(|e| e.message)?;
    if matches!(parsed.class, CommitClass::Carrying { .. }) {
        return Ok((*oid, None));
    }
    if has_gpgsig_header(&parsed.raw) {
        return Ok((*oid, None));
    }

    let ctx = ContextKeys::new();
    let mut cache = DigestCache::open_disk(&repo.common_dir);
    let gitlinks = resolve_local_gitlinks_cached(repo, &ctx, &parsed.tree, &cache).map_err(|e| e.message)?;
    let tree_dig = compute_tree_digest(repo, &ctx, &parsed.tree, &gitlinks, &mut cache).map_err(|e| e.message)?;
    let mut parent_digs = Vec::with_capacity(parsed.parents.len());
    for p in &parsed.parents {
        parent_digs.push(compute_commit_digest(repo, &ctx, p, &mut cache).map_err(|e| e.message)?);
    }

    let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
    let b3_commit = ctx.hash_commit(&canon);
    let final_bytes = insert_bolt_headers(&parsed.raw, &parsed.tree, &tree_dig, &parent_digs, &gitlinks);
    let new_oid = repo.hash_object_write(ObjKind::Commit, &final_bytes)?;
    cache.persist();
    Ok((new_oid, Some(b3_commit)))
}
