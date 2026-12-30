//! The Notebook: what each object of a repository was when `git-bolt` first saw it, so that it is
//! noticed when the same Git ID has other bytes later. It lies in the repository itself, and all of it
//! can be made again from there: `git bolt verify` does that. So when it is damaged, it is put aside,
//! and a new one is begun.
//!
//! `<git-common-dir>/bolt-notebook/base` holds the records in the order of their IDs, and `log` those
//! that came since. Every state of the Notebook has a digest that covers the state before it. The log
//! counts up to the first entry that was not finished, and only if it starts from the state of `base`.
//! So a crash does no harm at any moment: half an entry does not count, and once a new `base` is in its
//! place, neither does the log that went into it. Anything else that does not fit is damage.

pub mod v5;

use crate::canonical::hash_with_context;
use crate::digest::{B3Digest, Digest};
use crate::error::{BoltError, FailureKind};
use crate::fsutil::{Durable, Unfinished, create_dir_like, lock_beside, open_regular_file, open_regular_write_io, share_file_like, write_whole};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, parse_commit, tree_entry_at};
use crate::text::show_path;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// The log is read whole each time. A commit adds about ten records.
const MAX_LOG_RECORDS: usize = 4096;
/// What that many records need, each in an entry of its own.
const MAX_LOG_BYTES: u64 = (MAX_LOG_RECORDS * (4 + 65 + 32)) as u64;
/// `base` has a section for each first byte of an ID, with a digest of its own, so that looking up a
/// few objects needs only a few parts of the file.
const SECTIONS: usize = 256;
const HEADER_LEN: usize = 8 + 32 + SECTIONS * (4 + 32) + 32;
/// The state of a Notebook that has no `base`.
const NOTHING: B3Digest = [0; 32];

/// What a damaged Notebook is called that was put aside, in front of its number.
const ASIDE: &str = "bolt-notebook.damaged-";

const HEADER_CONTEXT: &str = "git-bolt notebook base v3";
const SECTION_CONTEXT: &str = "git-bolt notebook section v3";
const LOG_CONTEXT: &str = "git-bolt notebook log v3";

/// An object, and the `b31` digest of it: of a file, of a directory, or of a commit with its history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Record {
    pub oid: GitOid,
    pub kind: ObjKind,
    pub digest: B3Digest,
}

const fn row_len(format: ObjectFormat) -> usize {
    format.oid_len() + 1 + 32
}

impl Record {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.oid.as_bytes());
        out.push(match self.kind {
            ObjKind::Blob => 1,
            ObjKind::Tree => 2,
            ObjKind::Commit => 3,
            ObjKind::Tag => 4,
        });
        out.extend_from_slice(&self.digest);
    }

    fn decode(row: &[u8], format: ObjectFormat) -> Option<Self> {
        let (oid, rest) = row.split_at_checked(format.oid_len())?;
        let (kind, digest) = rest.split_first()?;
        let kind = match kind {
            1 => ObjKind::Blob,
            2 => ObjKind::Tree,
            3 => ObjKind::Commit,
            4 => ObjKind::Tag,
            _ => return None,
        };
        Some(Self { oid: GitOid::from_bytes(oid, format).ok()?, kind, digest: digest.try_into().ok()? })
    }

    fn decode_all(rows: &[u8], format: ObjectFormat) -> Option<Vec<Self>> {
        rows.chunks(row_len(format)).map(|row| Self::decode(row, format)).collect()
    }

    fn section(&self) -> u8 {
        self.oid.as_bytes()[0]
    }

    fn stated(&self) -> (ObjKind, Digest) {
        (self.kind, Digest::new(self.digest))
    }
}

/// The header of `base`, and the file, for the sections.
struct Base {
    file: File,
    format: ObjectFormat,
    /// Where each section starts, counted in records, and where the last one ends.
    starts: Vec<u64>,
    digests: Vec<B3Digest>,
    /// The state of the Notebook that this file took the place of.
    follows: B3Digest,
    state: B3Digest,
}

impl Base {
    fn magic(format: ObjectFormat) -> [u8; 8] {
        [b'G', b'B', b'N', b'B', 3, format.oid_len() as u8, 0, 0]
    }

    fn open(path: &Path, format: ObjectFormat) -> Result<Option<Self>, String> {
        let Some(mut file) = open_regular_file(path, "Notebook")? else { return Ok(None) };
        let damaged = |what: &str| format!("Notebook {}: {what}", path.display());
        let mut header = vec![0; HEADER_LEN];
        file.read_exact(&mut header).map_err(|e| damaged(&format!("cannot read the header: {e}")))?;
        let (body, state) = header.split_at(HEADER_LEN - 32);
        if hash_with_context(HEADER_CONTEXT, body) != state {
            return Err(damaged("the header is damaged"));
        }
        let (magic, rest) = body.split_at(8);
        if magic != Self::magic(format) {
            return Err(damaged(&format!("this is not a Notebook for {} IDs that this version of git-bolt can read", format.as_str())));
        }
        let (follows, rest) = rest.split_at(32);
        let (counts, digests) = rest.split_at(SECTIONS * 4);
        let mut starts = vec![0];
        for count in counts.as_chunks::<4>().0 {
            starts.push(starts[starts.len() - 1] + u64::from(u32::from_le_bytes(*count)));
        }
        let want = HEADER_LEN as u64 + starts[SECTIONS] * row_len(format) as u64;
        let len = file.metadata().map_err(|e| damaged(&e.to_string()))?.len();
        if len != want {
            return Err(damaged(&format!("it has {len} bytes instead of {want}")));
        }
        let array = |bytes: &[u8]| bytes.try_into().expect("32 bytes");
        Ok(Some(Self { file, format, starts, digests: digests.as_chunks::<32>().0.to_vec(), follows: array(follows), state: array(state) }))
    }

    fn header(format: ObjectFormat, follows: &B3Digest, counts: &[u32], digests: &[B3Digest]) -> Vec<u8> {
        let mut out = Self::magic(format).to_vec();
        out.extend_from_slice(follows);
        counts.iter().for_each(|n| out.extend_from_slice(&n.to_le_bytes()));
        digests.iter().for_each(|digest| out.extend_from_slice(digest));
        let state = hash_with_context(HEADER_CONTEXT, &out);
        out.extend_from_slice(&state);
        out
    }

    fn len(&self) -> u64 {
        self.starts[SECTIONS]
    }

    fn section(&mut self, n: u8) -> Result<Vec<Record>, String> {
        let damaged = |what: &str| format!("the part of the Notebook for IDs that start with {n:02x} {what}");
        let row = row_len(self.format) as u64;
        let (start, end) = (self.starts[usize::from(n)], self.starts[usize::from(n) + 1]);
        let mut rows = vec![0; usize::try_from((end - start) * row).map_err(|_| damaged("is too large"))?];
        let read = self.file.seek(SeekFrom::Start(HEADER_LEN as u64 + start * row)).and_then(|_| self.file.read_exact(&mut rows));
        if read.is_err() || hash_with_context(SECTION_CONTEXT, &rows) != self.digests[usize::from(n)] {
            return Err(damaged("is damaged, or cannot be read"));
        }
        Record::decode_all(&rows, self.format).ok_or_else(|| damaged("is damaged"))
    }
}

/// The first entry of a log, the digest behind it, and the rest. `None` if it is cut short, as a crash can leave it.
fn split_entry(log: &[u8], row: usize) -> Option<(&[u8], B3Digest, &[u8])> {
    let count = usize::try_from(u32::from_le_bytes(*log.first_chunk()?)).ok()?;
    let (entry, rest) = log.split_at_checked(count.checked_mul(row)?.checked_add(4)?)?;
    let (digest, rest) = rest.split_first_chunk::<32>()?;
    Some((entry, *digest, rest))
}

fn state_after(state: &B3Digest, entry: &[u8]) -> B3Digest {
    hash_with_context(LOG_CONTEXT, &[&state[..], entry].concat())
}

/// The Notebook of a repository.
pub struct Notebook {
    dir: PathBuf,
    /// A directory of Git's. The files here get the same permissions.
    like: PathBuf,
    format: ObjectFormat,
    base: Option<Base>,
    log: BTreeMap<GitOid, Record>,
    log_len: u64,
    /// The states that the Notebook went through, as far as that is known.
    states: Vec<B3Digest>,
}

impl Notebook {
    pub fn dir(common_dir: &Path) -> PathBuf {
        common_dir.join("bolt-notebook")
    }

    pub fn of(repo: &GitRepo) -> Result<Self, BoltError> {
        Self::open(&repo.common_dir, repo.object_format)
    }

    /// Reads what is needed to look something up. [`Writer`] can also write to it.
    pub fn open(common_dir: &Path, format: ObjectFormat) -> Result<Self, BoltError> {
        let dir = Self::dir(common_dir);
        let read_base = || Base::open(&dir.join("base"), format).map_err(BoltError::own_files);
        // Without the lock, a new base can take the place of the one that was just read, and the log
        // then starts from that one.
        for _ in 0..100 {
            let base = read_base()?;
            let state = base.as_ref().map(|base| base.state);
            let mut book = Self {
                dir: dir.clone(),
                like: common_dir.join("objects"),
                format,
                states: base.iter().flat_map(|base| [base.follows, base.state]).collect(),
                base,
                log: BTreeMap::new(),
                log_len: 0,
            };
            let log = book.read_log();
            if log.is_ok() && book.log_len > 0 || read_base()?.map(|base| base.state) == state {
                return log.map(|()| book).map_err(BoltError::own_files);
            }
        }
        Err(BoltError::policy(format!("other processes keep changing the Notebook {}; try again", dir.display())))
    }

    fn read_log(&mut self) -> Result<(), String> {
        let path = self.dir.join("log");
        let mut raw = Vec::new();
        if let Some(file) = open_regular_file(&path, "Notebook log")? {
            file.take(MAX_LOG_BYTES + 1).read_to_end(&mut raw).map_err(|e| format!("read Notebook log {}: {e}", path.display()))?;
        }
        if raw.len() as u64 > MAX_LOG_BYTES {
            return Err(format!("Notebook log {}: it is larger than {MAX_LOG_BYTES} bytes", path.display()));
        }
        let mut rest = &raw[..];
        while let Some((entry, state, after)) = split_entry(rest, row_len(self.format)) {
            let records = if state_after(&self.state(), entry) == state { Record::decode_all(&entry[4..], self.format) } else { None };
            let Some(records) = records else {
                // The log that went into `base` starts from the state before `base` and ends in `base.follows`.
                // Where the end of the last entry was not written before power failed, the remaining bytes can be zeros.
                let stale_log = rest.len() == raw.len() && self.base.as_ref().is_some_and(|base| raw.ends_with(&base.follows));
                let zeroed_tail = rest.ends_with(&[0; 4]) && after.iter().all(|&b| b == 0);
                if stale_log || zeroed_tail {
                    break;
                }
                return Err(format!("Notebook log {}: the entry at byte {} is damaged", path.display(), raw.len() - rest.len()));
            };
            self.log.extend(records.into_iter().map(|r| (r.oid, r)));
            self.states.push(state);
            rest = after;
        }
        if rest.first_chunk::<4>().is_some_and(|bytes| u32::from_le_bytes(*bytes) > MAX_LOG_RECORDS as u32) {
            return Err(format!("Notebook log {}: the record count at byte {} is damaged", path.display(), raw.len() - rest.len()));
        }
        self.log_len = (raw.len() - rest.len()) as u64;
        Ok(())
    }

    fn state(&self) -> B3Digest {
        self.states.last().copied().unwrap_or(NOTHING)
    }

    pub fn len(&self) -> u64 {
        self.base.as_ref().map_or(0, Base::len) + self.log.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn section(&mut self, n: u8) -> Result<Vec<Record>, String> {
        self.base.as_mut().map_or_else(|| Ok(Vec::new()), |base| base.section(n)).map_err(|e| format!("{}: {e}", self.dir.display()))
    }

    /// Compares objects, in the order of their IDs, with what is recorded. Returns those that are new, and
    /// those that are not what was recorded.
    pub fn compare(&mut self, seen: &[Record]) -> Result<(Vec<Record>, Differences), BoltError> {
        let mut new = Vec::new();
        let mut wrong = Differences::with("the Notebook");
        for group in seen.chunk_by(|a, b| a.section() == b.section()) {
            let recorded = self.section(group[0].section()).map_err(BoltError::own_files)?;
            let mut recorded = recorded.iter().peekable();
            for now in group {
                while recorded.next_if(|r| r.oid < now.oid).is_some() {}
                match recorded.next_if(|r| r.oid == now.oid).or_else(|| self.log.get(&now.oid)) {
                    None => new.push(*now),
                    Some(record) if record == now => {}
                    Some(record) => wrong.add(now.oid, record.stated(), now.stated()),
                }
            }
        }
        Ok((new, wrong))
    }

    fn add(&mut self, new: &[Record]) -> Result<(), BoltError> {
        if new.is_empty() {
            return Ok(());
        }
        create_dir_like(&self.dir, &self.like).map_err(BoltError::own_files)?;
        let added = if self.log.len() + new.len() <= MAX_LOG_RECORDS { self.append(new) } else { self.rewrite(new) };
        added.map_err(BoltError::own_files)
    }

    /// Does not wait until the entry is on the disk. If the power fails first, the next hook sees that
    /// the state is not the one it knows, and checks everything again.
    fn append(&mut self, new: &[Record]) -> Result<(), String> {
        let count = u32::try_from(new.len()).map_err(|e| e.to_string())?;
        let mut entry = count.to_le_bytes().to_vec();
        new.iter().for_each(|record| record.encode(&mut entry));
        let state = state_after(&self.state(), &entry);
        entry.extend_from_slice(&state);
        let path = self.dir.join("log");
        let is_new = fs::symlink_metadata(&path).is_err();
        let written = open_regular_write_io(&path).and_then(|mut file| {
            // Behind the last entry that counts is only what a crash left there.
            file.set_len(self.log_len)?;
            file.seek(SeekFrom::End(0))?;
            file.write_all(&entry)?;
            if is_new {
                share_file_like(&file, &self.like);
            }
            Ok(())
        });
        written.map_err(|e| format!("write Notebook log {}: {e}", path.display()))?;
        self.log_len += entry.len() as u64;
        self.log.extend(new.iter().map(|r| (r.oid, *r)));
        self.states.push(state);
        Ok(())
    }

    /// Writes a new base with everything in it.
    fn rewrite(&mut self, new: &[Record]) -> Result<(), String> {
        Unfinished::remove_all(&self.dir);
        let mut added: Vec<Record> = self.log.values().chain(new).copied().collect();
        added.sort_unstable();
        let mut added = &added[..];
        let (format, follows, like) = (self.format, self.state(), self.like.clone());
        let path = self.dir.join("base");
        let written = write_whole(&path, Some(&like), Durable::Yes, |out| {
            let failed = |e: io::Error| format!("write Notebook {}: {e}", path.display());
            let (mut counts, mut digests) = (Vec::new(), Vec::new());
            out.write_all(&[0; HEADER_LEN]).map_err(failed)?;
            for n in 0..=255 {
                let (here, later) = added.split_at(added.partition_point(|record| record.section() <= n));
                added = later;
                let mut records = self.section(n)?;
                records.extend_from_slice(here);
                records.sort_unstable();
                counts.push(u32::try_from(records.len()).map_err(|_| "too many objects for the Notebook")?);
                let mut rows = Vec::with_capacity(records.len() * row_len(format));
                records.iter().for_each(|record| record.encode(&mut rows));
                digests.push(hash_with_context(SECTION_CONTEXT, &rows));
                out.write_all(&rows).map_err(failed)?;
            }
            // Windows does not replace a file that is open.
            self.base = None;
            out.seek(SeekFrom::Start(0)).map_err(failed)?;
            out.write_all(&Base::header(format, &follows, &counts, &digests)).map_err(failed)
        });
        // If something went wrong, it is still the old one.
        self.base = Base::open(&path, format)?;
        written?;
        // It counts no more: it does not start from the new base.
        let _ = fs::remove_file(self.dir.join("log"));
        self.states = self.base.iter().flat_map(|base| [base.follows, base.state]).collect();
        self.log.clear();
        self.log_len = 0;
        Ok(())
    }

    /// A recorded commit with this exact digest, if any.
    pub(crate) fn commit_by_digest(&mut self, digest: &B3Digest) -> Result<Option<GitOid>, BoltError> {
        let matches = |record: &Record| record.kind == ObjKind::Commit && record.digest == *digest;
        if let Some(record) = self.log.values().find(|record| matches(record)) {
            return Ok(Some(record.oid));
        }
        for n in 0..=255 {
            if let Some(record) = self.section(n).map_err(BoltError::own_files)?.into_iter().find(matches) {
                return Ok(Some(record.oid));
            }
        }
        Ok(None)
    }

    /// Reads all of it, and says what is damaged.
    pub fn check(&mut self) -> Result<(), BoltError> {
        for n in 0..=255 {
            self.section(n).map_err(BoltError::own_files)?;
        }
        Ok(())
    }

    /// The damaged Notebooks that were put aside and are still there, by their numbers.
    pub(crate) fn put_aside_earlier(common_dir: &Path) -> BTreeMap<u32, PathBuf> {
        let numbered = |file: fs::DirEntry| Some((file.file_name().to_str()?.strip_prefix(ASIDE)?.parse().ok()?, file.path()));
        fs::read_dir(common_dir).into_iter().flatten().flatten().filter_map(numbered).collect()
    }

    /// Puts a Notebook aside that is damaged or cannot be read, whole, and returns where it is then.
    fn put_aside(common_dir: &Path) -> Result<PathBuf, BoltError> {
        let dir = Self::dir(common_dir);
        let last = Self::put_aside_earlier(common_dir).last_key_value().map_or(0, |(n, _)| *n);
        let aside = common_dir.join(format!("{ASIDE}{}", last.saturating_add(1)));
        fs::rename(&dir, &aside).map_err(|e| BoltError::own_files(format!("rename {} to {}: {e}", dir.display(), aside.display())))?;
        Ok(aside)
    }
}

/// The Notebook, while nobody else can change it. Or, if that cannot be had, only to compare with it.
pub struct Writer {
    book: Notebook,
    common_dir: PathBuf,
    /// What was wrong with the Notebook that was here before, and where that is now.
    damage: Option<String>,
    lock: Result<File, BoltError>,
}

/// What came of recording what was seen.
#[derive(Debug, PartialEq, Eq)]
pub enum Recorded {
    /// So many were new. All others are as they were recorded before.
    New(usize),
    /// Nothing was recorded, because these are not what was recorded before.
    Differs(Differences),
    /// All of them are as they were recorded before, or new. But those that are new could not be recorded.
    NotWritten(BoltError),
    /// The Notebook was damaged. The one that was begun in its place has nothing in it yet.
    BegunAnew,
}

impl Writer {
    /// Fails only if nothing can be compared either.
    pub fn open(common_dir: &Path, format: ObjectFormat) -> Result<Self, BoltError> {
        let lock = lock_beside(&Notebook::dir(common_dir), &common_dir.join("objects"));
        let (book, damage) = match Notebook::open(common_dir, format) {
            Ok(book) => (book, None),
            Err(e) if e.kind() == FailureKind::OwnFiles && lock.is_ok() => {
                let damage = Self::begin_anew(common_dir, &e)?;
                (Notebook::open(common_dir, format)?, Some(damage))
            }
            Err(e) => return Err(e),
        };
        Ok(Self { book, common_dir: common_dir.to_owned(), damage, lock })
    }

    fn begin_anew(common_dir: &Path, damage: &BoltError) -> Result<String, BoltError> {
        let aside = Notebook::put_aside(common_dir)?;
        Ok(format!("{damage}. That Notebook is now {}, and a new one was begun", show_path(&aside)))
    }

    /// Whether everything that was recorded in that state still is.
    pub(crate) fn had(&self, state: &B3Digest) -> bool {
        self.book.states.contains(state)
    }

    /// The digest of everything that is recorded.
    pub(crate) fn state(&self) -> B3Digest {
        self.book.state()
    }

    pub(crate) fn damage(&self) -> Option<&str> {
        self.damage.as_deref()
    }

    pub fn len(&self) -> u64 {
        self.book.len()
    }

    pub fn is_empty(&self) -> bool {
        self.book.is_empty()
    }

    /// Compares objects, in the order of their IDs, with what is recorded, and records those that are new.
    pub fn record(&mut self, seen: &[Record]) -> Result<Recorded, BoltError> {
        let damage = match self.book.compare(seen) {
            Ok((_, wrong)) if !wrong.is_empty() => return Ok(Recorded::Differs(wrong)),
            Ok((new, _)) if new.is_empty() => return Ok(Recorded::New(0)),
            Ok((new, _)) => match self.lock.as_ref().map_err(Clone::clone) {
                Err(e) => return Ok(Recorded::NotWritten(e)),
                Ok(_) => match self.book.add(&new) {
                    Ok(()) => return Ok(Recorded::New(new.len())),
                    // Whoever writes a new `base` also reads what nobody had asked for.
                    Err(e) => match self.book.check() {
                        Ok(()) => return Ok(Recorded::NotWritten(e)),
                        Err(damage) => damage,
                    },
                },
            },
            Err(e) => e,
        };
        if damage.kind() != FailureKind::OwnFiles || self.lock.is_err() {
            return Err(damage);
        }
        // Windows does not rename a directory with an open file in it.
        self.book.base = None;
        self.damage = Some(Self::begin_anew(&self.common_dir, &damage)?);
        self.book = Notebook::open(&self.common_dir, self.book.format)?;
        Ok(Recorded::BegunAnew)
    }
}

/// An object that is not what was recorded.
#[derive(Debug, PartialEq, Eq)]
struct Difference {
    oid: GitOid,
    was: (ObjKind, Digest),
    is: (ObjKind, Digest),
}

/// All objects of a run that are not what a Notebook has recorded.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct Differences {
    book: &'static str,
    found: Vec<Difference>,
}

impl Differences {
    pub(crate) const fn with(book: &'static str) -> Self {
        Self { book, found: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.found.is_empty()
    }

    pub(crate) fn add(&mut self, oid: GitOid, was: (ObjKind, Digest), is: (ObjKind, Digest)) {
        self.found.push(Difference { oid, was, is });
    }

    /// The error for these, if there are any. As soon as a file is different, all directories and commits that
    /// it is in have other digests too. So only those are named in which nothing else is different.
    pub(crate) fn into_result(self, repo: &mut GitRepo) -> Result<(), BoltError> {
        const MAX_SHOWN: usize = 20;
        const MAX_OBJECTS: usize = 8;
        if self.is_empty() {
            return Ok(());
        }
        let all: HashSet<GitOid> = self.found.iter().map(|one| one.oid).collect();
        let causes: Vec<&Difference> = self.found.iter().filter(|one| !parts_of(repo, one).iter().any(|part| all.contains(part))).collect();
        let text = |one: &&Difference| {
            let (id, book, (kind_was, was), (kind_is, is)) = (one.oid.to_hex(), self.book, one.was, one.is);
            match kind_was == kind_is {
                true => format!("{} {id}: {book} recorded {was}, these bytes have {is}", kind_is.as_str()),
                false => format!("Git ID {id}: {book} recorded a {}, these bytes are a {}", kind_was.as_str(), kind_is.as_str()),
            }
        };
        let mut lines: Vec<String> = causes.iter().take(MAX_SHOWN).map(text).collect();
        if causes.len() > MAX_SHOWN {
            lines.push(format!("... and {} more", causes.len() - MAX_SHOWN));
        }
        if all.len() > causes.len() {
            lines.push(format!("Directories and commits that lead there, and have other digests than recorded because of that: {}", all.len() - causes.len()));
        }
        Err(BoltError::notebook_record(lines.join("\n")).about(causes.iter().take(MAX_OBJECTS).map(|one| one.oid)))
    }
}

/// The objects whose digests are in that of this one.
fn parts_of(repo: &mut GitRepo, one: &Difference) -> Vec<GitOid> {
    if one.is.0 == ObjKind::Blob {
        return Vec::new();
    }
    let format = repo.object_format;
    let mut parts = Vec::new();
    match repo.read_object(&one.oid) {
        Ok((ObjKind::Commit, raw)) => {
            if let Ok((tree, parents)) = parse_commit(&raw, format) {
                parts = parents;
                parts.push(tree);
            }
        }
        Ok((ObjKind::Tree, raw)) => {
            let mut at = 0;
            while let Ok(Some(entry)) = tree_entry_at(&raw, at, format) {
                parts.push(entry.oid);
                at = entry.end;
            }
        }
        _ => {}
    }
    parts
}

/// What a session has read, in the order of the IDs. An ID that is there twice is two objects.
pub(crate) fn seen(digests: impl Iterator<Item = (ObjKind, GitOid, B3Digest)>) -> Result<Vec<Record>, BoltError> {
    let mut seen: Vec<Record> = digests.map(|(kind, oid, digest)| Record { oid, kind, digest }).collect();
    seen.sort_unstable();
    match seen.windows(2).find(|pair| pair[0].oid == pair[1].oid) {
        None => Ok(seen),
        Some(pair) => {
            let (oid, kinds) = (pair[0].oid, [pair[0].kind.as_str(), pair[1].kind.as_str()]);
            Err(BoltError::seen_twice(format!("Git ID {} was read as a {} and as a {}", oid.to_hex(), kinds[0], kinds[1])).about([oid]))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;
    use crate::git::TestRepo;

    fn record(first: u8, rest: u32, digest: u8) -> Record {
        let mut oid = [first; 20];
        oid[16..].copy_from_slice(&rest.to_be_bytes());
        Record { oid: GitOid::Sha1(oid), kind: ObjKind::Blob, digest: [digest; 32] }
    }

    fn many(count: u32, digest: u8) -> Vec<Record> {
        let mut records: Vec<Record> = (0..count).map(|i| record(i as u8, i, digest)).collect();
        records.sort_unstable();
        records
    }

    fn repo_dir(label: &str) -> TempDir {
        let dir = TempDir::create(label).unwrap();
        fs::create_dir(dir.path().join("objects")).unwrap();
        dir
    }

    fn open(dir: &TempDir) -> Notebook {
        Notebook::open(dir.path(), ObjectFormat::Sha1).unwrap()
    }

    #[test]
    fn one_id_that_was_read_as_two_kinds_of_object_is_a_disagreement() {
        let oid = |n| GitOid::Sha1([n; 20]);
        let read = |kinds: [ObjKind; 2]| seen([(kinds[0], oid(1), [1; 32]), (ObjKind::Commit, oid(2), [2; 32]), (kinds[1], oid(1), [3; 32])].into_iter());
        assert_eq!(seen([(ObjKind::Blob, oid(1), [1; 32])].into_iter()).unwrap().len(), 1);
        let e = read([ObjKind::Blob, ObjKind::Tree]).unwrap_err();
        assert_eq!((e.exit_code(), e.objects()), (2, &[oid(1)][..]), "{}", e.message());
        assert!(e.message().contains("was read as a blob and as a tree"), "{}", e.message());
    }

    /// What a command does with what it saw.
    fn merge(dir: &TempDir, seen: &[Record]) -> Result<usize, BoltError> {
        let mut writer = Writer::open(dir.path(), ObjectFormat::Sha1)?;
        let recorded = writer.record(seen)?;
        assert_eq!(open(dir).state(), writer.state(), "what was written is what is in memory");
        assert_eq!(writer.damage(), None);
        match recorded {
            Recorded::New(new) => Ok(new),
            Recorded::Differs(different) => different.into_result(&mut TestRepo::new().repo).map(|()| 0),
            Recorded::NotWritten(e) => Err(e),
            Recorded::BegunAnew => panic!("it was not damaged"),
        }
    }

    #[test]
    fn records_go_to_the_log_first_and_then_to_the_base() {
        let dir = repo_dir("book-grow");
        assert!(open(&dir).is_empty());
        assert!(!Notebook::dir(dir.path()).exists(), "reading creates nothing");
        let all = many(5000, 1);
        assert_eq!(merge(&dir, &all[..100]).unwrap(), 100);
        assert_eq!(merge(&dir, &all[50..200]).unwrap(), 100);
        assert_eq!(merge(&dir, &all[..200]).unwrap(), 0);
        let log = Notebook::dir(dir.path()).join("log");
        assert!(log.exists() && !Notebook::dir(dir.path()).join("base").exists());
        let before = open(&dir).state();

        let left_by_a_crash = Notebook::dir(dir.path()).join(".base.bolt.tmp.1.2.3");
        fs::write(&left_by_a_crash, "half a file").unwrap();
        assert_eq!(merge(&dir, &all).unwrap(), 4800);
        assert!(!left_by_a_crash.exists());
        assert!(!log.exists() && Notebook::dir(dir.path()).join("base").exists());
        let mut book = open(&dir);
        assert_eq!(book.len(), 5000);
        assert!(book.states.contains(&before), "the state before the new base is known");
        let (new, different) = book.compare(&all).unwrap();
        assert!(new.is_empty() && different.is_empty());
        book.check().unwrap();

        // And a second generation.
        let more = many(10_000, 1);
        assert_eq!(merge(&dir, &more[..60]).unwrap(), more[..60].iter().filter(|r| !all.contains(r)).count());
        merge(&dir, &more).unwrap();
        assert_eq!(open(&dir).len(), 10_000);
        assert!(!open(&dir).states.contains(&before), "older states are forgotten");
    }

    #[test]
    fn only_one_writes_at_a_time() {
        let dir = repo_dir("book-lock");
        merge(&dir, &many(10, 1)).unwrap();
        let state = open(&dir).state();
        let first = Writer::open(dir.path(), ObjectFormat::Sha1).unwrap();
        // Whoever cannot write still compares.
        let mut second = Writer::open(dir.path(), ObjectFormat::Sha1).unwrap();
        assert!(second.had(&state));
        assert_eq!(second.record(&many(10, 1)).unwrap(), Recorded::New(0));
        assert!(matches!(second.record(&many(10, 2)).unwrap(), Recorded::Differs(_)));
        match second.record(&many(11, 1)).unwrap() {
            Recorded::NotWritten(e) => assert!(e.message().ends_with("locked; try again"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(open(&dir).state(), state);
        // And whoever cannot compare says so, and leaves the damaged one where it is.
        fs::write(Notebook::dir(dir.path()).join("base"), "damaged").unwrap();
        assert_eq!(Writer::open(dir.path(), ObjectFormat::Sha1).err().unwrap().exit_code(), 3);
        assert!(Notebook::dir(dir.path()).exists());
        drop(first);
        assert_eq!(merge_damaged(&dir, &many(11, 1)), 11);
    }

    /// Windows has other rules for a file that someone has open.
    #[test]
    fn whoever_reads_keeps_nobody_from_writing() {
        let dir = repo_dir("book-reader");
        merge(&dir, &many(5000, 1)).unwrap();
        let mut reader = open(&dir);
        assert_eq!(merge(&dir, &many(10_000, 1)), Ok(5000));
        assert!(reader.compare(&many(5000, 1)).unwrap().0.is_empty());
        assert_eq!(open(&dir).len(), 10_000);
    }

    /// The same with a Notebook that is damaged.
    fn merge_damaged(dir: &TempDir, seen: &[Record]) -> usize {
        let mut writer = Writer::open(dir.path(), ObjectFormat::Sha1).unwrap();
        for _ in 0..2 {
            match writer.record(seen).unwrap() {
                Recorded::New(new) => {
                    assert!(writer.damage().is_some());
                    return new;
                }
                Recorded::BegunAnew => {}
                other => panic!("{other:?}"),
            }
        }
        panic!("it was begun anew twice");
    }

    #[test]
    fn another_digest_or_kind_is_reported_and_nothing_is_recorded() {
        for in_base in [false, true] {
            let dir = repo_dir("book-differ");
            merge(&dir, &many(if in_base { 5000 } else { 50 }, 1)).unwrap();
            let state = open(&dir).state();
            let mut seen = many(5100, 1);
            let at = |wanted: Record| seen.iter().position(|r| *r == wanted).unwrap();
            let (other, kind) = (at(record(3, 3, 1)), at(record(7, 7, 1)));
            seen[other].digest = [2; 32];
            seen[kind].kind = ObjKind::Commit;
            let e = merge(&dir, &seen).unwrap_err();
            assert_eq!((e.kind(), e.exit_code()), (FailureKind::NotebookRecord, 2));
            assert_eq!(e.objects(), [seen[other].oid, seen[kind].oid]);
            assert!(e.message().contains("the Notebook recorded b3:") && e.message().contains("recorded a blob, these bytes are a commit"), "{e}");
            assert_eq!(open(&dir).state(), state);
        }
        let dir = repo_dir("book-differ-all");
        merge(&dir, &many(5000, 1)).unwrap();
        let e = merge(&dir, &many(5000, 2)).unwrap_err();
        assert_eq!(e.message().lines().count(), 21);
        assert!(e.message().ends_with("\n... and 4980 more"), "{e}");
    }

    #[test]
    fn a_crash_at_any_moment_leaves_a_notebook_that_works() {
        let dir = repo_dir("book-crash");
        let all = many(5000, 1);
        let log = Notebook::dir(dir.path()).join("log");
        merge(&dir, &all[..3]).unwrap();
        let first = fs::read(&log).unwrap();
        merge(&dir, &all[..9]).unwrap();
        let both = fs::read(&log).unwrap();
        for cut in first.len()..both.len() {
            // The end of the entry never got to the disk, or something else is there.
            let mut zeroed = both.clone();
            zeroed[cut..].fill(0);
            let zeroed = Some(&zeroed[..]).filter(|_| both.len() - cut >= 4);
            for torn in std::iter::once(&both[..cut]).chain(zeroed) {
                fs::write(&log, torn).unwrap();
                assert_eq!(open(&dir).len(), 3, "cut at {cut}");
            }
        }
        assert_eq!(merge(&dir, &all[..9]).unwrap(), 6);
        assert_eq!(fs::read(&log).unwrap(), both, "the next entry takes the place of what was torn");

        // A new base is there, but the old log was not deleted yet.
        merge(&dir, &all).unwrap();
        let state = open(&dir).state();
        fs::write(&log, &both).unwrap();
        assert_eq!((open(&dir).len(), open(&dir).state()), (5000, state));
        assert_eq!(merge(&dir, &many(5001, 1)).unwrap(), 1);
        assert_eq!(open(&dir).len(), 5001);
    }

    #[test]
    fn a_damaged_notebook_is_put_aside_and_a_new_one_begun() {
        let dir = repo_dir("book-damage");
        let all = many(5000, 1);
        merge(&dir, &all).unwrap();
        let base = Notebook::dir(dir.path()).join("base");
        let good = fs::read(&base).unwrap();
        let flipped = |at: usize| {
            let mut bytes = good.clone();
            bytes[at] ^= 1;
            bytes
        };
        let of_sha256 = Base::header(ObjectFormat::Sha256, &NOTHING, &[0; SECTIONS], &[hash_with_context(SECTION_CONTEXT, b""); SECTIONS]);
        let in_header = [flipped(0), flipped(9), flipped(41), flipped(HEADER_LEN - 1), good[1..].to_vec(), Vec::new(), of_sha256];
        let in_section = [flipped(HEADER_LEN), flipped(good.len() - 1)];
        for (n, bad) in in_header.iter().chain(&in_section).enumerate() {
            fs::write(&base, bad).unwrap();
            let e = Notebook::open(dir.path(), ObjectFormat::Sha1).and_then(|mut book| book.check()).unwrap_err();
            assert_eq!(e.exit_code(), 3, "{e}");
            assert_eq!(fs::read(&base).unwrap(), *bad, "whoever only reads changes nothing");
            let mut writer = Writer::open(dir.path(), ObjectFormat::Sha1).unwrap();
            let expected = if n < in_header.len() { Recorded::New(5000) } else { Recorded::BegunAnew };
            assert_eq!(writer.record(&all).unwrap(), expected);
            let aside = dir.path().join(format!("bolt-notebook.damaged-{}", n + 1));
            assert!(writer.damage().unwrap().contains(&show_path(&aside)), "{:?}", writer.damage());
            assert_eq!(fs::read(aside.join("base")).unwrap(), *bad);
            if expected == Recorded::BegunAnew {
                assert_eq!((writer.len(), writer.record(&all).unwrap()), (0, Recorded::New(5000)));
            }
            drop(writer);
            assert_eq!(open(&dir).len(), 5000);
        }
        // A section that nobody asks for does not keep anyone from working, until all of it is to be written anew.
        fs::write(&base, flipped(HEADER_LEN)).unwrap();
        assert!(open(&dir).compare(&[record(9, 9, 1)]).unwrap().0.is_empty());
        assert!(open(&dir).compare(&[record(0, 0, 1)]).is_err());
        merge(&dir, &[record(9, 9, 1), record(9, 5000, 1)]).unwrap();
        let more: Vec<Record> = (5000..9100).map(|i| record(9, i, 1)).collect();
        assert_eq!(merge_damaged(&dir, &more), 4100);
    }

    /// Only what a crash can leave does not count without a word.
    #[test]
    fn a_damaged_log_is_damage_like_any_other() {
        for in_base in [0, 5000] {
            let dir = repo_dir("book-damaged-log");
            let all = many(5100, 1);
            merge(&dir, &all[..in_base]).unwrap();
            merge(&dir, &all[..in_base + 3]).unwrap();
            merge(&dir, &all[..in_base + 9]).unwrap();
            let log = Notebook::dir(dir.path()).join("log");
            let good = fs::read(&log).unwrap();
            // In the first entry, in the last one, and at its very end.
            for (n, at) in [4, 100, good.len() / 2, good.len() - 40, good.len() - 1].into_iter().enumerate() {
                let mut bad = good.clone();
                bad[at] ^= 1;
                fs::write(&log, &bad).unwrap();
                let e = Notebook::open(dir.path(), ObjectFormat::Sha1).err().unwrap();
                assert!(e.exit_code() == 3 && e.message().contains(" is damaged"), "{at}: {e}");
                assert_eq!(merge_damaged(&dir, &all[..in_base + 9]), in_base + 9);
                assert_eq!(fs::read(dir.path().join(format!("{ASIDE}{}", n + 1)).join("log")).unwrap(), bad);
                fs::remove_dir_all(Notebook::dir(dir.path())).unwrap();
                merge(&dir, &all[..in_base]).unwrap();
                merge(&dir, &all[..in_base + 3]).unwrap();
                merge(&dir, &all[..in_base + 9]).unwrap();
                assert_eq!(fs::read(&log).unwrap(), good);
            }
            // The user deletes the first two of them, and the next one still gets a number of its own.
            fs::remove_dir_all(dir.path().join(format!("{ASIDE}1"))).unwrap();
            fs::remove_dir_all(dir.path().join(format!("{ASIDE}2"))).unwrap();
            fs::write(&log, "\x01\0\0\0".repeat(100)).unwrap();
            merge_damaged(&dir, &all[..3]);
            assert_eq!(Notebook::put_aside_earlier(dir.path()).into_keys().collect::<Vec<_>>(), [3, 4, 5, 6]);
        }
    }

    /// Trailing zeros, a stale `base.follows` suffix, a corrupt count above `MAX_LOG_RECORDS`,
    /// and oversized logs must all be reported as damage instead of silently truncating the log.
    #[test]
    fn log_corruption_masks_and_oversized_logs_are_reported_as_damage() {
        let dir = repo_dir("book-log-guards");
        let all = many(5100, 1);
        merge(&dir, &all[..3]).unwrap();
        merge(&dir, &all[..5000]).unwrap();
        let base_follows = open(&dir).base.as_ref().unwrap().follows;
        assert_ne!(base_follows, NOTHING);
        merge(&dir, &all[..5003]).unwrap();
        merge(&dir, &all[..5009]).unwrap();
        let log = Notebook::dir(dir.path()).join("log");
        let good = fs::read(&log).unwrap();

        // 1. Damage in entry 1 followed by valid entry 2 and trailing zero bytes at EOF.
        let mut masked_by_zeros = good.clone();
        masked_by_zeros[4] ^= 1;
        masked_by_zeros.extend_from_slice(&[0; 16]);
        fs::write(&log, &masked_by_zeros).unwrap();
        let e = Notebook::open(dir.path(), ObjectFormat::Sha1).err().unwrap();
        assert!(e.exit_code() == 3 && e.message().contains(" is damaged"), "{e}");

        // 2. Corrupted entry 1 record count (above MAX_LOG_RECORDS) in byte 2 or byte 3.
        for at in [2, 3] {
            let mut bad_count = good.clone();
            bad_count[at] ^= 1;
            fs::write(&log, &bad_count).unwrap();
            let e = Notebook::open(dir.path(), ObjectFormat::Sha1).err().unwrap();
            assert!(e.exit_code() == 3 && e.message().contains(" is damaged"), "byte {at}: {e}");
        }

        // 3. Valid entry 1 followed by damaged entry 2 ending in `base.follows`.
        let mut fake_stale = good.clone();
        fake_stale[good.len() - 40] ^= 1;
        fake_stale.extend_from_slice(&base_follows);
        fs::write(&log, &fake_stale).unwrap();
        let e = Notebook::open(dir.path(), ObjectFormat::Sha1).err().unwrap();
        assert!(e.exit_code() == 3 && e.message().contains(" is damaged"), "{e}");

        // 4. Oversized log exceeding MAX_LOG_BYTES.
        let mut oversized = good.clone();
        oversized.resize(MAX_LOG_BYTES as usize + 1, 0);
        fs::write(&log, &oversized).unwrap();
        let e = Notebook::open(dir.path(), ObjectFormat::Sha1).err().unwrap();
        assert!(e.exit_code() == 3 && e.message().contains("larger than"), "{e}");

        // 5. Legitimate crash-zeroed multi-byte count (> 255 records) still recovers cleanly.
        let dir2 = repo_dir("book-log-multibyte-crash");
        let big = many(400, 2);
        merge(&dir2, &big[..3]).unwrap();
        let log2 = Notebook::dir(dir2.path()).join("log");
        let first_len = fs::read(&log2).unwrap().len();
        merge(&dir2, &big[..303]).unwrap();
        let both2 = fs::read(&log2).unwrap();
        for cut in [first_len, first_len + 1, first_len + 2, first_len + 100] {
            let mut zeroed = both2.clone();
            zeroed[cut..].fill(0);
            fs::write(&log2, &zeroed).unwrap();
            assert_eq!(open(&dir2).len(), 3, "multibyte zeroed cut at {cut}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn others_who_may_write_to_the_repository_may_write_to_its_notebook() {
        use std::os::unix::fs::PermissionsExt;
        let dir = repo_dir("book-shared");
        fs::set_permissions(dir.path().join("objects"), fs::Permissions::from_mode(0o775)).unwrap();
        merge(&dir, &many(3, 1)).unwrap();
        let mode = |path: PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(Notebook::dir(dir.path()).join("log")), 0o664);
        merge(&dir, &many(5000, 1)).unwrap();
        assert_eq!(mode(Notebook::dir(dir.path()).join("base")), 0o664);
        assert_eq!(mode(Notebook::dir(dir.path())), 0o775);
        assert_eq!(mode(dir.path().join(".bolt-notebook.lock")), 0o664);
    }

    #[cfg(unix)]
    #[test]
    fn append_refuses_symlink_and_fifo_log_without_modifying_target_or_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;

        // Baseline: appending to a fresh regular notebook directory succeeds.
        let base_dir = repo_dir("book-append-baseline");
        let mut base_book = open(&base_dir);
        base_book.add(&many(1, 1)).unwrap();

        // 1. Symlinked `log` must fail closed without truncating or appending to its target.
        let dir = repo_dir("book-append-symlink");
        let target = dir.path().join("outside-target");
        fs::write(&target, b"keep intact").unwrap();
        let mut book = open(&dir);
        fs::create_dir_all(Notebook::dir(dir.path())).unwrap();
        symlink(&target, Notebook::dir(dir.path()).join("log")).unwrap();
        let err = book.add(&many(1, 1)).unwrap_err();
        assert!(err.message().contains("no regular file"), "symlinked log gave: {err}");
        assert_eq!(fs::read(&target).unwrap(), b"keep intact", "symlink target must not be truncated or overwritten");

        // 2. FIFO at `log` must fail immediately without blocking.
        let fifo_dir = repo_dir("book-append-fifo");
        let mut fifo_book = open(&fifo_dir);
        fs::create_dir_all(Notebook::dir(fifo_dir.path())).unwrap();
        let fifo = Notebook::dir(fifo_dir.path()).join("log");
        let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo should run on Unix");
        assert!(status.success(), "mkfifo failed");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(fifo_book.add(&many(1, 1)));
        });
        let err = rx.recv_timeout(Duration::from_secs(5)).expect("Notebook::append blocked on a FIFO log").unwrap_err();
        assert!(err.message().contains("no regular file"), "FIFO log gave: {err}");
    }
}
