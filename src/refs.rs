//! Verifies what branches, tags and other refs lead to, and compares it with the Notebook of the repository.

use crate::chain::{Stamp, Verified, Verifier};
use crate::digest::{Format, Scope, VerifyScope};
use crate::error::BoltError;
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, StoreErrorKind};
use crate::index::INDEX_REF;
use crate::notebook::{Notebook, Recorded, Writer, seen, v5};
use crate::tag::{By, FETCHED, Stated, TagRules, peel, show_ref, tag_name, verify_tag};
use crate::text::say;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::str::FromStr;

/// What to do about a ref that leads to a commit without a complete stamp: the setting `bolt.missing`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingPolicy {
    Ignore,
    Warn,
    Error,
}

impl MissingPolicy {
    pub fn of(repo: &GitRepo) -> Result<Self, BoltError> {
        repo.setting("bolt.missing").and_then(Self::from_setting).map_err(BoltError::policy)
    }

    pub(crate) fn from_setting(setting: Option<String>) -> Result<Self, String> {
        setting.map_or(Ok(Self::Ignore), |value| value.parse())
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

impl FromStr for MissingPolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "ignore" => Ok(Self::Ignore),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => Err(format!("bolt.missing is {text:?}, and has to be ignore, warn or error")),
        }
    }
}

/// What is asked for besides that everything is right.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rules {
    pub(crate) missing: MissingPolicy,
    /// Everything comes from elsewhere, so that no ref is spared because it can be local work.
    pub(crate) from_elsewhere: bool,
    /// Git has to find the signature good of each tag that states a digest.
    pub(crate) signatures: bool,
}

/// The refs that Git and Jujutsu write for work that is done here, where nobody can ask for stamps yet.
fn is_local(name: &str) -> bool {
    let start = ["refs/heads/", "refs/notes/", "refs/bisect/", "refs/rewritten/", "refs/jj/"];
    // Those like `HEAD` and `ORIG_HEAD` have no `/`. What is in `FETCH_HEAD` always comes from elsewhere.
    name == "refs/stash" || !name.contains('/') && name != "FETCH_HEAD" || start.iter().any(|start| name.starts_with(start))
}

/// A repository can have a million refs, and nobody reads that many lines.
#[derive(Debug, Default)]
pub(crate) struct Warnings {
    shown: Vec<String>,
    more: usize,
}

impl Warnings {
    pub(crate) fn add(&mut self, warning: String) {
        const MAX_SHOWN: usize = 20;
        if self.shown.len() < MAX_SHOWN {
            self.shown.push(warning);
        } else {
            self.more += 1;
        }
    }

    pub(crate) fn print(&self) {
        for warning in &self.shown {
            say(&format!("warning: {warning}"));
        }
        if self.more > 0 {
            say(&format!("warning: ... and {} more", self.more));
        }
    }
}

/// How many refs were verified, and to what they lead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefCount {
    pub refs: usize,
    /// How many lead to a commit with a complete stamp.
    pub stamped: usize,
    /// How many state a digest.
    pub with_digest: usize,
}

/// Verifies what a ref leads to: a commit with its history and everything that is stated about it on
/// the way there, or else a directory or a file.
fn verify_ref(verifier: &mut Verifier<'_>, name: &str, oid: &GitOid) -> Result<Option<(Verified, Vec<Stated>)>, BoltError> {
    let peeled = peel(verifier, name, oid)?;
    let blame = |e: BoltError| e.prefix(show_ref(name));
    if peeled.kind != ObjKind::Commit {
        // Nothing is stated then: otherwise `peel` refuses it.
        verifier.hash_object(peeled.kind, &peeled.oid).map_err(|e| blame(e.into()))?;
        return Ok(None);
    }
    peeled.check(verifier, Scope::Commit).map_err(blame)?;
    let commit = verifier.commit(&peeled.oid).map_err(|e| blame(e.into()))?;
    Ok(Some((commit, peeled.stated)))
}

/// Verifies what each of these refs leads to. It goes on after one that is wrong, and then reports all of these.
pub(crate) fn verify_refs<'a>(
    verifier: &mut Verifier<'_>,
    refs: impl IntoIterator<Item = (&'a str, &'a GitOid)>,
    rules: Rules,
    warnings: &mut Warnings,
) -> Result<RefCount, BoltError> {
    let mut count = RefCount::default();
    let mut wrong = Vec::new();
    for (name, oid) in refs {
        count.refs += 1;
        let (commit, stated) = match verify_ref(verifier, name, oid) {
            Ok(Some(found)) => found,
            Ok(None) => continue,
            Err(e) => {
                wrong.push(e);
                continue;
            }
        };
        count.with_digest += usize::from(!stated.is_empty());
        count.stamped += usize::from(commit.stamp == Stamp::Verified);
        // A tag object can also be somewhere else than under `refs/tags/`. And a branch with a digest in its name is no tag.
        if rules.signatures && stated.iter().any(|stated| stated.by == By::Tag || tag_name(name).is_some()) {
            let rules = TagRules { signature: true, scope: VerifyScope::Commit { require_stamp: false } };
            wrong.extend(verify_tag(verifier, name, oid, rules).err());
        }
        let spared = name == INDEX_REF || !rules.from_elsewhere && !verifier.repo.is_bare && is_local(name);
        let why = match commit.stamp {
            _ if spared => continue,
            Stamp::Verified => continue,
            Stamp::Partial => "has a stamp that covers history which is missing here",
            Stamp::Copied => "has a stamp that was made for another commit",
            Stamp::None => "has no stamp",
        };
        let message = format!("the commit of {} {why}", show_ref(name));
        match rules.missing {
            MissingPolicy::Ignore => {}
            MissingPolicy::Warn => warnings.add(message),
            MissingPolicy::Error => wrong.push(BoltError::policy(format!("{message} (bolt.missing=error)"))),
        }
    }
    BoltError::all(wrong).map(|()| count)
}

/// What a `FETCH_HEAD` lists: objects, and what the refs to them are called where they come from. A digest can be in
/// that name.
pub fn parse_fetch_head(raw: &[u8], format: ObjectFormat) -> BTreeSet<(String, GitOid)> {
    let read = |line: &[u8]| {
        let mut parts = line.splitn(3, |&b| b == b'\t');
        let oid = GitOid::from_hex(std::str::from_utf8(parts.next()?).ok()?, format).ok()?;
        let name = fetched_from(&String::from_utf8_lossy(parts.nth(1).unwrap_or_default()));
        Some((name.map_or_else(|| "FETCH_HEAD".to_owned(), |name| format!("{FETCHED}{name}")), oid))
    };
    raw.split(|&b| b == b'\n').filter_map(read).collect()
}

/// The name of the ref in what Git writes there: `tag 'v1' of <url>`, `branch 'main' of <url>` or `'refs/notes/x' of <url>`.
/// For `HEAD` it is only the URL, and for a commit that was asked for by its ID, that ID is in the place of a name.
fn fetched_from(what: &str) -> Option<String> {
    let kinds = [("tag '", "refs/tags/"), ("branch '", "refs/heads/"), ("remote-tracking branch '", "refs/remotes/"), ("'", "")];
    // No name of a ref has a blank in it.
    let name = kinds.iter().find_map(|(start, dir)| Some(format!("{dir}{}", what.strip_prefix(start)?.split_once("' of ")?.0)))?;
    Some(name).filter(|name| name.starts_with("refs/"))
}

/// What is in `FETCH_HEAD`, if the objects are here: there may be no ref to them yet.
pub(crate) fn fetched(repo: &mut GitRepo) -> Result<Vec<(String, GitOid)>, BoltError> {
    // More than a million refs.
    const MAX_FETCH_HEAD_BYTES: u64 = 256 << 20;
    let path = repo.git_dir.join("FETCH_HEAD");
    let raw = crate::fsutil::read_regular_file(&path, MAX_FETCH_HEAD_BYTES, "file").map_err(BoltError::policy)?.unwrap_or_default();
    let listed = parse_fetch_head(&raw, repo.object_format);
    let mut here = HashSet::new();
    for oid in listed.iter().map(|(_, oid)| *oid).collect::<BTreeSet<_>>() {
        match repo.object_info(&oid) {
            Ok(_) => drop(here.insert(oid)),
            Err(e) if e.kind == StoreErrorKind::Missing => {}
            Err(e) => return Err(BoltError::from(e).prefix(format_args!("look for {} from FETCH_HEAD", oid.to_hex()))),
        }
    }
    Ok(listed.into_iter().filter(|(_, oid)| here.contains(oid)).collect())
}

/// How to verify a whole repository.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// Only compare with the Notebook, and record nothing.
    pub read_only: bool,
    pub signatures: bool,
    /// A part of the history may be missing.
    pub allow_shallow: bool,
    /// Also verify the stamps that `git-bolt` 1 and 2 wrote.
    pub old_stamps: bool,
    /// Also compare with the Notebook of `git-bolt` 5 at this path.
    pub v5: Option<&'a Path>,
}

/// A repository in which everything is right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub count: RefCount,
    pub commits: usize,
    pub trees: usize,
    pub files: usize,
    /// How many of these were not in the Notebook yet.
    pub new: usize,
    /// How many commits have a complete stamp, wherever they are in the history.
    pub stamped: usize,
    /// How many of these objects the Notebook of `git-bolt` 5 has.
    pub in_v5: usize,
}

/// Verifies everything that a ref, `HEAD` or `FETCH_HEAD` leads to, and compares it with the Notebook.
/// If something is wrong, the rest is still compared, but nothing is recorded.
pub fn verify_repository(repo: &mut GitRepo, options: Options<'_>) -> Result<Report, BoltError> {
    let (mut refs, unreadable) = repo.refs_with_detached_head().map_err(BoltError::policy)?;
    refs.extend(fetched(repo)?);
    let rules = Rules { missing: MissingPolicy::of(repo)?, from_elsewhere: false, signatures: options.signatures };
    let mut warnings = Warnings::default();
    let mut verifier = Verifier::new(repo, options.allow_shallow);
    let mut wrong: Vec<BoltError> = unreadable.into_iter().map(BoltError::policy).collect();
    let count = verify_refs(&mut verifier, refs.iter().map(|(name, oid)| (name.as_str(), oid)), rules, &mut warnings).unwrap_or_else(|e| {
        wrong.push(e);
        RefCount::default()
    });
    if options.old_stamps {
        let tips = refs.iter().filter_map(|(name, oid)| Some((name, peel(&mut verifier, name, oid).ok().filter(|peeled| peeled.kind == ObjKind::Commit)?.oid)));
        for (name, tip) in tips.collect::<Vec<_>>() {
            // The digest of a commit in this format is only given if all of these are right.
            match verifier.digest(&tip, Scope::Commit, Format::H1) {
                Err(e) if !e.is_incomplete() => wrong.push(BoltError::from(e).prefix(show_ref(name))),
                Err(_) => {
                    warnings.add(format!("{}: stamps of git-bolt 1 and 2 were not all verified, because a part of the history is missing", show_ref(name)))
                }
                Ok(_) => {}
            }
        }
    }
    warnings.print();
    let seen = seen(verifier.computed())?;
    let in_v5 = options.v5.map_or(Ok(0), |path| v5::compare(path, &seen, &mut verifier)).unwrap_or_else(|e| {
        wrong.push(e);
        0
    });
    let stamped = verifier.stamped();
    drop(verifier);
    if !options.allow_shallow && repo.has_shallow_grafts() && wrong.is_empty() {
        wrong.push(BoltError::policy("this repository is a shallow clone (--no-shallow)"));
    }
    let (common_dir, format) = (repo.common_dir.clone(), repo.object_format);
    let mut new = 0;
    if options.read_only || !wrong.is_empty() {
        let compared = Notebook::open(&common_dir, format).and_then(|mut book| book.compare(&seen));
        match compared.and_then(|(not_there, different)| different.into_result(repo).map(|()| not_there.len())) {
            Ok(not_there) => new = not_there,
            Err(e) => wrong.push(e),
        }
        BoltError::all(wrong)?;
    } else {
        let mut writer = Writer::open(&common_dir, format)?;
        for _ in 0..2 {
            match writer.record(&seen)? {
                Recorded::New(count) => {
                    new = count;
                    break;
                }
                Recorded::Differs(different) => different.into_result(repo)?,
                Recorded::NotWritten(e) => return Err(e),
                Recorded::BegunAnew => {}
            }
        }
        if let Some(damage) = writer.damage() {
            return Err(BoltError::own_files(format!("{damage}. Everything in the repository was verified, and recorded in the new one")));
        }
    }
    let of = |kind| seen.iter().filter(|record| record.kind == kind).count();
    Ok(Report { count, commits: of(ObjKind::Commit), trees: of(ObjKind::Tree), files: of(ObjKind::Blob), new, stamped, in_v5 })
}
