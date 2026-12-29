//! The walk that verifies a commit with its whole history. It computes the digest of every commit from
//! the objects, parents first. What the stamp of a commit says about its directory and parents is
//! compared with these digests, and is never used in place of one.

use super::cache::DigestCache;
use super::hash::{file_digest, tree_digest};
use super::held::Held;
use super::legacy::OldDigests;
use super::parallel::prefetch_cold_history;
use super::stamp::{Stamp, Stamps, wrong};
use super::{ChainError, ChainErrorKind};
use crate::cache::{Fact, Frontier};
use crate::canonical::{canonical_commit, hash_commit};
use crate::digest::{B3Digest, Digest, Format, Scope};
use crate::git::{GitOid, GitRepo, ObjKind, parent_at, parse_commit};
use crate::notebook::Notebook;
use crate::tag::TagPath;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Whether a verified commit's full history was present, or cut off at a shallow boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    Complete(B3Digest),
    Incomplete { missing: GitOid },
}

/// What is known of a commit that was verified with all of its history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub history: History,
    pub stamp: Stamp,
}

impl Verified {
    /// Complete history digest, or `None` when a part of the history is missing.
    pub const fn digest(&self) -> Option<B3Digest> {
        match self.history {
            History::Complete(digest) => Some(digest),
            History::Incomplete { .. } => None,
        }
    }

    /// The first commit in history whose parents are missing, or `None` when complete.
    pub const fn missing(&self) -> Option<GitOid> {
        match self.history {
            History::Complete(_) => None,
            History::Incomplete { missing } => Some(missing),
        }
    }
}

/// All that can be said about a commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReport {
    pub commit: GitOid,
    pub verified: Verified,
    /// The digest of its files.
    pub files: B3Digest,
    /// Stamps in other formats, which nobody looked at.
    pub other_stamps: Vec<String>,
    /// Whether there are submodules in it, of which only the Git IDs are covered.
    pub submodules: bool,
    /// How many commits the [`Verifier`] has verified up to now, and how many of them have a complete stamp.
    pub commits: usize,
    pub stamped: usize,
}

/// Verifies the commits of one repository. It remembers what it has seen, so that many refs cost no
/// more than the commits that they have together. The verdict on one does not depend on the others.
pub struct Verifier<'r> {
    pub(crate) repo: &'r mut GitRepo,
    pub(super) cache: DigestCache,
    old: OldDigests,
    pub(crate) tags: HashMap<GitOid, Result<Arc<TagPath>, ChainError>>,
    allow_shallow: bool,
    /// How many more digests are looked for that are not those of their commits. It takes a while.
    searches: usize,
}

impl<'r> Verifier<'r> {
    /// With `allow_shallow`, the history of a shallow clone may end where it was cut off.
    pub fn new(repo: &'r mut GitRepo, allow_shallow: bool) -> Self {
        Self { repo, cache: DigestCache::default(), old: OldDigests::default(), tags: HashMap::new(), allow_shallow, searches: 20 }
    }

    /// The same for a hook. With `reuse`, it goes on from what an earlier one verified.
    pub(crate) fn for_hook(repo: &'r mut GitRepo, reuse: bool) -> Self {
        let cache = DigestCache::for_hook(repo, reuse);
        Self { cache, ..Self::new(repo, true) }
    }

    /// Verifies a commit with all of its history.
    pub fn commit(&mut self, oid: &GitOid) -> Result<Verified, ChainError> {
        let mut inside = HashSet::new();
        if let Err(e) = self.walk(oid, &mut inside) {
            // Each of these has the commit with the error in its history, so another ref need not find it again.
            let reason = Arc::new(e.clone());
            self.cache.failed.extend(inside.into_iter().map(|oid| (oid, Arc::clone(&reason))));
            return Err(e);
        }
        self.cache.verified(oid).ok_or_else(|| ChainError::failed("the walk ended before its first commit"))
    }

    fn walk(&mut self, tip: &GitOid, inside: &mut HashSet<GitOid>) -> Result<(), ChainError> {
        let mut fetched = prefetch_cold_history(self.repo, tip, &mut self.cache, self.allow_shallow)?;
        let mut stack = Held::new(ObjKind::Commit);
        let mut next = Some(*tip);
        loop {
            if let Some(oid) = next.take() {
                if let Some(e) = self.cache.failed.get(&oid) {
                    return Err((**e).clone());
                }
                if self.cache.commit(&oid).is_none() {
                    if !inside.insert(oid) {
                        return Err(ChainError::malformed(format!("commit {} has itself in its history", oid.to_hex())));
                    }
                    let raw = match fetched.remove(&oid) {
                        Some(raw) => raw,
                        None => read_commit(self.repo, &oid)?,
                    };
                    let open = Open::new(self, oid, &raw)?;
                    stack.push(oid, raw, open);
                }
            }
            let Some((oid, raw, open)) = stack.top(self.repo)? else { return Ok(()) };
            if !open.cut && open.next_parent < open.parents {
                next = Some(parent_at(raw, open.next_parent, oid.format()).map_err(ChainError::malformed)?);
                open.next_parent += 1;
                continue;
            }
            let Some((oid, raw, open)) = stack.pop() else { return Ok(()) };
            let verified = open.close(oid, &raw, &self.cache)?;
            self.cache.add_commit(oid, verified);
            inside.remove(&oid);
        }
    }

    /// Verifies a commit, and says all that is to be said about it.
    pub fn report(&mut self, commit: &GitOid) -> Result<CommitReport, ChainError> {
        let verified = self.commit(commit)?;
        let raw = read_commit(self.repo, commit)?;
        let (tree, _) = parse_commit(&raw, self.repo.object_format).map_err(ChainError::malformed)?;
        let tree = tree_digest(self.repo, &tree, &mut self.cache)?;
        let (commits, stamped) = (self.cache.count, self.cache.stamped);
        let other_stamps = Stamps::read(&raw)?.others.into_iter().collect();
        Ok(CommitReport { commit: *commit, verified, files: tree.digest, other_stamps, submodules: tree.submodules, commits, stamped })
    }

    /// The digest of a commit in any format: of its files, which needs none of the history, or of the
    /// commit with all of that. The latter is given only for a history in which the stamps are right.
    pub fn digest(&mut self, commit: &GitOid, scope: Scope, format: Format) -> Result<B3Digest, ChainError> {
        match (format, scope) {
            (Format::B31, Scope::Tree) => {
                let raw = read_commit(self.repo, commit)?;
                let (tree, _) = parse_commit(&raw, self.repo.object_format).map_err(ChainError::malformed)?;
                Ok(tree_digest(self.repo, &tree, &mut self.cache)?.digest)
            }
            (Format::B31, Scope::Commit) => match self.commit(commit)?.history {
                History::Complete(digest) => Ok(digest),
                History::Incomplete { missing } => Err(ChainError::shallow(&missing)),
            },
            (format, Scope::Tree) => super::legacy::files(self.repo, commit, format, &mut self.cache),
            (format, Scope::Commit) => self.old.digest(self.repo, commit, format, &mut self.cache),
        }
    }

    /// Compares a digest that is stated with the computed one.
    pub fn check(&mut self, commit: &GitOid, scope: Scope, stated: Digest) -> Result<(), ChainError> {
        let computed = Digest { bytes: self.digest(commit, scope, stated.format)?, ..stated };
        if computed == stated {
            return Ok(());
        }
        let id = commit.to_hex();
        let message = match scope {
            Scope::Tree => format!("the files of commit {id} should have {stated}, but have {computed}"),
            Scope::Commit => {
                let hint = match self.commit_with(stated) {
                    Some(same) if same == *commit => "; what it should have is also what the Notebook recorded".to_owned(),
                    Some(other) => format!("; the one with {stated} is {}", other.to_hex()),
                    None => String::new(),
                };
                format!("commit {id} should have {stated}, but has {computed}{hint}")
            }
        };
        Err(ChainError::mismatch(*commit, message))
    }

    /// The commit with a digest, if it was verified here before. For a tag that was moved, that is where it was.
    fn commit_with(&mut self, stated: Digest) -> Option<GitOid> {
        self.searches = self.searches.checked_sub(1)?;
        if stated.format != Format::B31 {
            return self.old.commit_with(stated);
        }
        self.cache.commit_with(&stated.bytes).or_else(|| {
            let mut book = Notebook::of(self.repo).ok()?;
            Some(book.commits_between(&stated.bytes, &stated.bytes).ok()?.first()?.oid)
        })
    }

    /// Hashes a file or a directory that a ref leads to.
    pub(crate) fn hash_object(&mut self, kind: ObjKind, oid: &GitOid) -> Result<(), ChainError> {
        match kind {
            ObjKind::Tree => tree_digest(self.repo, oid, &mut self.cache).map(drop),
            ObjKind::Blob => file_digest(self.repo, oid, &mut self.cache).map(drop),
            ObjKind::Commit | ObjKind::Tag => Ok(()),
        }
    }

    /// The digest of a file blob, computing and caching it on first access.
    pub(crate) fn file_digest(&mut self, oid: &GitOid) -> Result<B3Digest, ChainError> {
        file_digest(self.repo, oid, &mut self.cache)
    }

    /// The cached digest of a directory already verified in this run.
    pub(crate) fn cached_tree_digest(&self, oid: &GitOid) -> Option<B3Digest> {
        self.cache.hashed_tree(oid).map(|tree| tree.digest)
    }

    /// The digests of the files, directories and commits that were computed, and not taken from an earlier hook.
    pub(crate) fn computed(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        self.cache.computed()
    }

    /// How many of the commits that were verified have a complete stamp.
    pub(crate) fn stamped(&self) -> usize {
        self.cache.stamped
    }

    pub(crate) fn into_facts(self) -> Option<(Box<Frontier>, Vec<(GitOid, Fact)>)> {
        self.cache.into_facts()
    }
}

pub(super) fn read_commit(repo: &mut GitRepo, oid: &GitOid) -> Result<Vec<u8>, ChainError> {
    match repo.read_object(oid)? {
        (ObjKind::Commit, raw) => Ok(raw),
        (kind, _) => Err(ChainError::new(ChainErrorKind::NotACommit, format!("{} is a {}, not a commit", oid.to_hex(), kind.as_str()))),
    }
}

/// A commit that the walk is inside of, while it verifies its parents.
struct Open {
    files: B3Digest,
    /// Its parents are missing, because this is a shallow clone.
    cut: bool,
    /// Whether it has a stamp to look at once more.
    stamped: bool,
    parents: usize,
    next_parent: usize,
}

impl Open {
    fn new(verifier: &mut Verifier<'_>, oid: GitOid, raw: &[u8]) -> Result<Self, ChainError> {
        let (repo, cache) = (&mut *verifier.repo, &mut verifier.cache);
        cache.record_input(&oid);
        let (tree, parents) = parse_commit(raw, repo.object_format).map_err(|why| ChainError::malformed(format!("commit {}: {why}", oid.to_hex())))?;
        let stamps = Stamps::read(raw).map_err(|e| ChainError { message: format!("commit {}: {}", oid.to_hex(), e.message), ..e })?;
        let files = tree_digest(repo, &tree, cache)?.digest;
        let record = stamps.of(repo.object_format);
        if let Some((id, stated)) = record.map(|record| record.tree()).filter(|(id, _)| *id == tree)
            && stated != files
        {
            return Err(wrong("directory", &id, &stated, &files, oid));
        }
        let cut = verifier.allow_shallow && !parents.is_empty() && repo.is_shallow_graft(&oid);
        Ok(Self { files, cut, stamped: record.is_some(), parents: parents.len(), next_parent: 0 })
    }

    /// All parents are verified, so the digest of the commit itself can be computed. It was parsed
    /// before. Its parents take up memory for each commit that the walk is inside of, so they were not
    /// kept, and most commits have no stamp to look at again.
    fn close(self, oid: GitOid, raw: &[u8], cache: &DigestCache) -> Result<Verified, ChainError> {
        let format = oid.format();
        let (tree, parents) = parse_commit(raw, format).map_err(ChainError::malformed)?;
        let stamps = if self.stamped { Stamps::read(raw)? } else { Stamps::default() };
        let record = stamps.of(format);
        let mut missing = self.cut.then_some(oid);
        let mut parent_digests = (!self.cut || parents.is_empty()).then(|| Vec::with_capacity(parents.len()));
        if !self.cut {
            for id in &parents {
                let known = cache.verified(id);
                if missing.is_none() {
                    missing = known.and_then(|parent| parent.missing());
                }
                match known.and_then(|parent| parent.digest()) {
                    Some(ref computed) => {
                        if let Some(stated) = record.and_then(|record| record.of_parent(id))
                            && stated != *computed
                        {
                            return Err(wrong("parent", id, &stated, computed, oid));
                        }
                        if let Some(list) = &mut parent_digests {
                            list.push(*computed);
                        }
                    }
                    None => parent_digests = None,
                }
            }
        }
        let digest = parent_digests.map(|parents| hash_commit(Format::B31, &canonical_commit(Format::B31, &self.files, &parents, raw)));
        let stamp = match record {
            None => Stamp::None,
            Some(record) if !record.is_for(&tree, &parents) => Stamp::Copied,
            Some(_) if digest.is_none() => Stamp::Partial,
            Some(_) => Stamp::Verified,
        };
        let history = match (digest, missing) {
            (Some(digest), _) => History::Complete(digest),
            (None, Some(missing)) => History::Incomplete { missing },
            (None, None) => History::Incomplete { missing: oid },
        };
        Ok(Verified { history, stamp })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::hash_file;
    use crate::git::TestRepo;
    use crate::hex::to_hex;

    const ALL: [Format; 3] = [Format::B31, Format::V3, Format::H1];

    /// No hash function gives such an ID. But in a repository that is damaged, any file can be there for an object.
    #[test]
    fn a_history_that_goes_in_a_circle_is_an_error() {
        let mut test = TestRepo::new();
        let id = GitOid::Sha1([0x11; 20]);
        let commit = test.commit(test.tree(&[]), &[id], "x");
        std::fs::copy(test.loose(&commit), test.loose(&id)).unwrap();
        for format in ALL {
            let said = Verifier::new(&mut test.repo, true).digest(&commit, Scope::Commit, format).unwrap_err().message;
            assert_eq!(said, format!("commit {} has itself in its history", id.to_hex()));
        }
    }

    #[test]
    fn where_history_is_missing_there_is_a_digest_of_the_files_alone() {
        let mut test = TestRepo::new();
        let file = test.write(ObjKind::Blob, b"x");
        let (tree, id) = (test.tree(&[("100644", "file", file)]), GitOid::Sha1([0x11; 20]));
        let last = test.commit(tree, &[id], "x");
        let above = test.commit(tree, &[last], "y");
        test.repo.shallow = HashSet::from([last]);
        for format in ALL {
            let mut verifier = Verifier::new(&mut test.repo, true);
            let e = verifier.digest(&above, Scope::Commit, format).unwrap_err();
            assert_eq!(e.kind, ChainErrorKind::Shallow);
            assert!(e.message.starts_with(&format!("the history before commit {} is missing (shallow clone)", last.to_hex())), "{}", e.message);
            verifier.digest(&above, Scope::Tree, format).unwrap();
        }
        // Git also names a first commit there, of which nothing is missing.
        let first = test.commit(tree, &[], "z");
        test.repo.shallow = HashSet::from([first]);
        for format in ALL {
            Verifier::new(&mut test.repo, true).digest(&first, Scope::Commit, format).unwrap();
        }
    }

    /// The line that versions 3 to 5 wrote into a commit is a part of what versions 1 and 2 hash. So whoever asks
    /// for both in one run must not get the one for the other.
    #[test]
    fn digests_of_different_formats_are_not_mixed_up() {
        let mut test = TestRepo::new();
        let tree = test.tree(&[("100644", "file", test.write(ObjKind::Blob, b"x"))]);
        let line = format!("bolt-links blake3-v3 sha1 t={}:{}", tree.to_hex(), to_hex(&hash_file(b"any")));
        let raw = format!("tree {}\nauthor A <a@e> 1 +0000\ncommitter A <a@e> 1 +0000\n{line}\n\nx\n", tree.to_hex());
        let first = test.write(ObjKind::Commit, raw.as_bytes());
        let commit = test.commit(tree, &[first], "above");
        let alone = ALL.map(|format| Verifier::new(&mut test.repo, true).digest(&commit, Scope::Commit, format).unwrap());
        assert!(alone[0] != alone[1] && alone[1] != alone[2]);
        let mut verifier = Verifier::new(&mut test.repo, true);
        assert_eq!(ALL.map(|format| verifier.digest(&commit, Scope::Commit, format).unwrap()), alone);
    }
}
