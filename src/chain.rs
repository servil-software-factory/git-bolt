//! `bolt-tree` / `bolt-parent` / `bolt-gitlink` header codec and BLAKE3 commit-chain verifier.
//!
//! Computes and checks 256-bit BLAKE3 digests over the canonical SHA-1-free object model in
//! [`crate::canonical`], keeping all digest memoization strictly in memory for a single run.

use crate::canonical::{
    B3Digest, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, MAX_TREE_DEPTH, SMALL_BLOB_THRESHOLD, build_canonical_commit,
    encode_canonical_tree, has_gpgsig_header, split_header_body,
};
use crate::git::{GitRepo, ObjKind, Oid, StoreError, StoreErrorKind, TreeEntry, parse_commit_tree_and_parents, parse_git_tree, parse_tag_target};
use crate::hex::{decode_lower_hex, to_hex};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::vec::IntoIter;

pub const HEADER_TREE_PREFIX: &[u8] = b"bolt-tree ";
pub const HEADER_PARENT_PREFIX: &[u8] = b"bolt-parent ";
pub const HEADER_GITLINK_PREFIX: &[u8] = b"bolt-gitlink ";

/// Map from submodule SHA-1 commit ID to its canonical 32-byte BLAKE3 commit ID.
pub type GitlinkMap = BTreeMap<Oid, B3Digest>;

/// Fresh memory-only memoization map scoped to one operation (never reads unverified disk caches).
pub struct DigestCache {
    blobs: HashMap<Oid, B3Digest>,
    trees_plain: HashMap<Oid, (B3Digest, usize)>,
    commits: HashMap<Oid, B3Digest>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self { blobs: HashMap::new(), trees_plain: HashMap::new(), commits: HashMap::new() }
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<B3Digest> {
        self.blobs.get(oid).copied()
    }
    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize)> {
        self.trees_plain.get(oid).copied()
    }
    pub fn get_commit(&self, oid: &Oid) -> Option<B3Digest> {
        self.commits.get(oid).copied()
    }

    fn put_blob(&mut self, oid: Oid, dig: B3Digest) {
        self.blobs.insert(oid, dig);
    }
    fn put_tree_plain(&mut self, oid: Oid, dig: B3Digest, height: usize) {
        self.trees_plain.insert(oid, (dig, height));
    }
    fn put_commit(&mut self, oid: Oid, dig: B3Digest) {
        self.commits.insert(oid, dig);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitClass {
    Carrying { expected_tree: B3Digest, expected_parents: Vec<B3Digest>, gitlinks: GitlinkMap },
    Plain,
    Stale,
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub raw: Vec<u8>,
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub class: CommitClass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    Mismatch,
    Incomplete,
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
    pub fn incomplete(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Incomplete, message: msg.into() }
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

/// Parse a raw commit object's `tree`, `parent`, `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers.
pub fn parse_commit(raw: Vec<u8>) -> Result<ParsedCommit, ChainError> {
    let (tree, parents) = parse_commit_tree_and_parents(&raw).map_err(ChainError::mismatch)?;
    let (header_bytes, _) = split_header_body(&raw);

    let mut tree_claim: Option<(Oid, B3Digest)> = None;
    let mut parent_claims: Vec<B3Digest> = Vec::new();
    let mut gitlinks: GitlinkMap = BTreeMap::new();

    for line in header_bytes.split(|&b| b == b'\n') {
        if line.starts_with(b" ") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(HEADER_TREE_PREFIX) {
            if let Some(args) = rest.strip_prefix(b"blake3 ") {
                let s = std::str::from_utf8(args).map_err(|_| ChainError::mismatch("non-UTF-8 bolt-tree header"))?;
                let mut it = s.split(' ');
                let (Some(tree_hex), Some(dig_hex), None) = (it.next(), it.next(), it.next()) else {
                    return Err(ChainError::mismatch(format!("malformed bolt-tree blake3 header: {s:?}")));
                };
                if tree_claim.is_some() {
                    return Err(ChainError::mismatch("duplicate bolt-tree blake3 headers"));
                }
                let claim_tree = decode_lower_hex::<20>(tree_hex).map_err(|e| ChainError::mismatch(format!("bad bolt-tree id: {e}")))?;
                let claim_dig = decode_lower_hex::<32>(dig_hex).map_err(|e| ChainError::mismatch(format!("bad bolt-tree digest: {e}")))?;
                tree_claim = Some((claim_tree, claim_dig));
            } else if rest == b"blake3" {
                return Err(ChainError::mismatch("malformed bolt-tree blake3 header: missing arguments"));
            }
        } else if let Some(rest) = line.strip_prefix(HEADER_PARENT_PREFIX) {
            if let Some(args) = rest.strip_prefix(b"blake3 ") {
                let s = std::str::from_utf8(args).map_err(|_| ChainError::mismatch("non-UTF-8 bolt-parent header"))?;
                if s.contains(' ') {
                    return Err(ChainError::mismatch(format!("malformed bolt-parent blake3 header: {s:?}")));
                }
                let claim_dig = decode_lower_hex::<32>(s).map_err(|e| ChainError::mismatch(format!("bad bolt-parent digest: {e}")))?;
                parent_claims.push(claim_dig);
            } else if rest == b"blake3" {
                return Err(ChainError::mismatch("malformed bolt-parent blake3 header: missing digest"));
            }
        } else if let Some(rest) = line.strip_prefix(HEADER_GITLINK_PREFIX) {
            if let Some(args) = rest.strip_prefix(b"blake3 ") {
                let s = std::str::from_utf8(args).map_err(|_| ChainError::mismatch("non-UTF-8 bolt-gitlink header"))?;
                let mut it = s.split(' ');
                let (Some(sha1_hex), Some(b3_hex), None) = (it.next(), it.next(), it.next()) else {
                    return Err(ChainError::mismatch(format!("malformed bolt-gitlink blake3 header: {s:?}")));
                };
                let sub_sha1 = decode_lower_hex::<20>(sha1_hex).map_err(|e| ChainError::mismatch(format!("bad bolt-gitlink sha1: {e}")))?;
                let sub_b3 = decode_lower_hex::<32>(b3_hex).map_err(|e| ChainError::mismatch(format!("bad bolt-gitlink digest: {e}")))?;
                if let Some(prev) = gitlinks.insert(sub_sha1, sub_b3)
                    && prev != sub_b3
                {
                    return Err(ChainError::mismatch("conflicting duplicate bolt-gitlink headers"));
                }
            } else if rest == b"blake3" {
                return Err(ChainError::mismatch("malformed bolt-gitlink blake3 header: missing arguments"));
            }
        }
    }

    let class = match tree_claim {
        None if parent_claims.is_empty() && gitlinks.is_empty() => CommitClass::Plain,
        None => return Err(ChainError::mismatch("bolt-parent/bolt-gitlink blake3 header(s) without bolt-tree header")),
        Some((claim_tree, claim_dig)) => {
            if parent_claims.len() != parents.len() {
                return Err(ChainError::mismatch(format!(
                    "bolt-parent count ({}) does not match commit parent count ({})",
                    parent_claims.len(),
                    parents.len()
                )));
            }
            if claim_tree != tree { CommitClass::Stale } else { CommitClass::Carrying { expected_tree: claim_dig, expected_parents: parent_claims, gitlinks } }
        }
    };

    Ok(ParsedCommit { raw, tree, parents, class })
}

/// Stream a blob from `git cat-file --batch-command` into single-threaded BLAKE3 (`CTX_FILE`).
pub fn hash_blob_streaming(repo: &mut GitRepo, ctx: &ContextKeys, oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    if let Some(d) = cache.get_blob(oid) {
        return Ok(d);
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
    cache.put_blob(*oid, dig);
    Ok(dig)
}

/// Resolve any locally checked-out submodule gitlinks inside `root_tree` into a `GitlinkMap`.
/// Verifies each submodule commit chain before recording its BLAKE3 digest so forged submodule
/// headers are never copied into `bolt-gitlink`.
pub fn resolve_local_gitlinks(repo: &mut GitRepo, ctx: &ContextKeys, root_tree: &Oid) -> Result<GitlinkMap, ChainError> {
    let mut out = BTreeMap::new();
    let Some(work_tree) = repo.work_tree() else {
        return Ok(out);
    };
    let mut stack: Vec<(Oid, std::path::PathBuf, usize)> = vec![(*root_tree, work_tree, 0)];
    let mut seen: HashSet<(Oid, std::path::PathBuf)> = HashSet::new();
    while let Some((tree_oid, dir_path, depth)) = stack.pop() {
        if depth >= MAX_TREE_DEPTH || !seen.insert((tree_oid, dir_path.clone())) {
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
                && let Ok(rep) = verify_commit_chain(&mut sub_repo, ctx, &e.oid, None, true, true)
                && let Some(sub_b3) = rep.digest
            {
                out.insert(e.oid, sub_b3);
            }
        }
    }
    Ok(out)
}

/// Compute the canonical BLAKE3 directory digest (`CTX_DIR`, `SPEC.md §2.2`) of `root_oid`.
pub fn compute_tree_digest(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    root_oid: &Oid,
    gitlinks: &GitlinkMap,
    cache: &mut DigestCache,
) -> Result<B3Digest, ChainError> {
    let use_plain_cache = gitlinks.is_empty();
    if use_plain_cache && let Some((d, _)) = cache.get_tree_plain(root_oid) {
        return Ok(d);
    }
    struct Frame {
        oid: Oid,
        entries: IntoIter<TreeEntry>,
        canon: Vec<CanonicalTreeEntry>,
        max_child_height: usize,
    }

    let (kind, raw) = repo.read_object(root_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Tree {
        return Err(ChainError::mismatch(format!("expected tree for {}, got {}", to_hex(root_oid), kind.as_str())));
    }
    let entries = parse_git_tree(&raw).map_err(ChainError::mismatch)?;
    let mut stack = vec![Frame { oid: *root_oid, entries: entries.into_iter(), canon: Vec::new(), max_child_height: 0 }];
    let mut active = HashSet::new();
    active.insert(*root_oid);
    let mut local_trees: HashMap<Oid, (B3Digest, usize)> = HashMap::new();

    loop {
        let cur_depth = stack.len();
        let top = stack.last_mut().unwrap();
        if let Some(e) = top.entries.next() {
            if e.is_gitlink {
                let target = match gitlinks.get(&e.oid) {
                    Some(&b3) => GitlinkTarget::Blake3(b3),
                    None => GitlinkTarget::LegacySha1(e.oid),
                };
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Gitlink(target) });
            } else if e.is_dir {
                let cached = if use_plain_cache { cache.get_tree_plain(&e.oid) } else { local_trees.get(&e.oid).copied() };
                if let Some((d, child_h)) = cached {
                    if cur_depth + child_h > MAX_TREE_DEPTH {
                        return Err(ChainError::mismatch("git tree cycle or excessive depth"));
                    }
                    top.max_child_height = top.max_child_height.max(child_h);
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
                    top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Tree([0u8; 32]) });
                    stack.push(Frame { oid: e.oid, entries: centries.into_iter(), canon: Vec::new(), max_child_height: 0 });
                }
            } else {
                let d = hash_blob_streaming(repo, ctx, &e.oid, cache)?;
                top.canon.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target: CanonicalTreeTarget::Blob(d) });
            }
        } else {
            let done = stack.pop().unwrap();
            active.remove(&done.oid);
            let encoded = encode_canonical_tree(&done.canon).map_err(ChainError::mismatch)?;
            let dig = ctx.hash_dir(&encoded);
            let height = done.max_child_height + 1;
            if use_plain_cache {
                cache.put_tree_plain(done.oid, dig, height);
            } else {
                local_trees.insert(done.oid, (dig, height));
            }
            if let Some(parent) = stack.last_mut() {
                parent.max_child_height = parent.max_child_height.max(height);
                parent.canon.last_mut().unwrap().target = CanonicalTreeTarget::Tree(dig);
            } else {
                return Ok(dig);
            }
        }
    }
}

/// Compute the canonical SHA-1-free BLAKE3 commit ID (`CTX_COMMIT`, `SPEC.md §2.3`).
pub fn compute_commit_digest(repo: &mut GitRepo, ctx: &ContextKeys, root_oid: &Oid, cache: &mut DigestCache) -> Result<B3Digest, ChainError> {
    if let Some(d) = cache.get_commit(root_oid) {
        return Ok(d);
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
                    cache.put_commit(oid, ctx.hash_commit(&canon));
                    continue;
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
        let tree_dig = compute_tree_digest(repo, ctx, &parsed.tree, &empty_gl, cache)?;
        let mut parent_digs = Vec::with_capacity(parsed.parents.len());
        for pid in &parsed.parents {
            let pd = cache.get_commit(pid).ok_or_else(|| ChainError::mismatch("missing computed parent digest"))?;
            parent_digs.push(pd);
        }
        let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
        cache.put_commit(oid, ctx.hash_commit(&canon));
    }

    cache.get_commit(root_oid).ok_or_else(|| ChainError::mismatch("failed to compute commit digest"))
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

#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub commit_oid: Oid,
    pub digest: Option<B3Digest>,
    pub carrying_commits: usize,
    pub plain_commits: usize,
    pub tip_carries_lines: bool,
    pub shallow_boundary_hit: bool,
}

/// Reusable multi-ref verification state bound to a single `allow_shallow` mode.
/// Sharing one `VerifySession` across refs (e.g., `fsck`, `coverage`, `verify_ref_batch`)
/// turns `O(refs * commits)` verification into `O(refs + unique_commits)` without ever
/// mixing shallow modes or caching partially verified subgraphs on error.
pub struct VerifySession {
    cache: DigestCache,
    verified: HashMap<Oid, bool>,
    allow_shallow: bool,
}

impl VerifySession {
    pub fn new(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), verified: HashMap::new(), allow_shallow }
    }
}

/// Verify every reachable carrying commit's BLAKE3 tree and parent chain starting at `tip`.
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
    let allow_shallow = session.allow_shallow;
    let mut carrying_commits = 0usize;
    let mut plain_commits = 0usize;
    let mut tip_carries_lines = false;
    let mut shallow_boundary_hit = false;

    if let Some(&carries) = session.verified.get(tip) {
        tip_carries_lines = carries;
        if carries {
            carrying_commits = 1;
        } else {
            plain_commits = 1;
        }
    } else {
        let mut visited: HashSet<Oid> = HashSet::new();
        let mut newly_verified: HashMap<Oid, bool> = HashMap::new();
        let mut queue: VecDeque<Oid> = VecDeque::new();
        queue.push_back(*tip);
        visited.insert(*tip);

        while let Some(oid) = queue.pop_front() {
            let (kind, raw) = repo.read_object(&oid).map_err(ChainError::store)?;
            if kind != ObjKind::Commit {
                return Err(ChainError::mismatch(format!("expected commit for {}, got {}", to_hex(&oid), kind.as_str())));
            }
            let parsed = parse_commit(raw)?;
            let is_graft = allow_shallow && repo.shallow.contains(&oid);

            match &parsed.class {
                CommitClass::Carrying { expected_tree, expected_parents, gitlinks } => {
                    carrying_commits += 1;
                    newly_verified.insert(oid, true);
                    if oid == *tip {
                        tip_carries_lines = true;
                    }
                    let actual_tree = compute_tree_digest(repo, ctx, &parsed.tree, gitlinks, &mut session.cache)?;
                    if actual_tree != *expected_tree {
                        return Err(ChainError::mismatch(format!(
                            "bolt-tree mismatch at commit {}: header {}, computed {}",
                            to_hex(&oid),
                            to_hex(expected_tree),
                            to_hex(&actual_tree)
                        )));
                    }
                    let canon = build_canonical_commit(expected_tree, expected_parents, &parsed.raw);
                    session.cache.put_commit(oid, ctx.hash_commit(&canon));
                    if is_graft {
                        shallow_boundary_hit = true;
                    } else {
                        for (idx, (p_oid, exp_p)) in parsed.parents.iter().zip(expected_parents.iter()).enumerate() {
                            let actual_p = compute_commit_digest(repo, ctx, p_oid, &mut session.cache)?;
                            if actual_p != *exp_p {
                                return Err(ChainError::mismatch(format!(
                                    "bolt-parent #{idx} mismatch at commit {}: header {}, computed {}",
                                    to_hex(&oid),
                                    to_hex(exp_p),
                                    to_hex(&actual_p)
                                )));
                            }
                            if !session.verified.contains_key(p_oid) && visited.insert(*p_oid) {
                                queue.push_back(*p_oid);
                            }
                        }
                    }
                }
                CommitClass::Plain | CommitClass::Stale => {
                    plain_commits += 1;
                    newly_verified.insert(oid, false);
                    if is_graft {
                        shallow_boundary_hit = true;
                    } else {
                        for p_oid in &parsed.parents {
                            if !session.verified.contains_key(p_oid) && visited.insert(*p_oid) {
                                queue.push_back(*p_oid);
                            }
                        }
                    }
                }
            }
        }
        session.verified.extend(newly_verified);
    }

    let tip_digest = if let Some(d) = session.cache.get_commit(tip) {
        Some(d)
    } else if need_tip_digest || expected_digest.is_some() {
        Some(compute_commit_digest(repo, ctx, tip, &mut session.cache)?)
    } else {
        None
    };

    if let (Some(exp), Some(actual)) = (expected_digest, tip_digest.as_ref())
        && actual != exp
    {
        return Err(ChainError::mismatch(format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", to_hex(tip), to_hex(exp), to_hex(actual))));
    }

    Ok(VerifyReport { commit_oid: *tip, digest: tip_digest, carrying_commits, plain_commits, tip_carries_lines, shallow_boundary_hit })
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
    let (kind, raw) = repo.read_object(oid).map_err(|e| e.message)?;
    if kind != ObjKind::Commit {
        return Ok(*oid);
    }
    let parsed = parse_commit(raw).map_err(|e| e.message)?;
    if matches!(parsed.class, CommitClass::Carrying { .. }) {
        return Ok(*oid);
    }
    if has_gpgsig_header(&parsed.raw) {
        return Ok(*oid);
    }

    let ctx = ContextKeys::new();
    let mut cache = DigestCache::memory_only();
    let gitlinks = resolve_local_gitlinks(repo, &ctx, &parsed.tree).map_err(|e| e.message)?;
    let tree_dig = compute_tree_digest(repo, &ctx, &parsed.tree, &gitlinks, &mut cache).map_err(|e| e.message)?;
    let mut parent_digs = Vec::with_capacity(parsed.parents.len());
    for p in &parsed.parents {
        parent_digs.push(compute_commit_digest(repo, &ctx, p, &mut cache).map_err(|e| e.message)?);
    }

    let final_bytes = insert_bolt_headers(&parsed.raw, &parsed.tree, &tree_dig, &parent_digs, &gitlinks);
    repo.hash_object_write(ObjKind::Commit, &final_bytes)
}
