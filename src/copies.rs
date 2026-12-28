//! Git can have more than one object with the same ID: in two packs, in a pack and loose, or even twice in one pack.
//! It reads one of them. Which one can change later, when it writes its packs or the list of them anew. So unless they
//! are all equal, what was verified now says nothing about what Git will check out tomorrow.
//!
//! When an object arrives, Git compares it with the one that is here already, but not with others that arrive at the
//! same time, in the same pack or in another one. So a server that has two different objects with one ID can send both.
//!
//! This module finds everything that is here more than once, and has Git read each copy by itself. An object of which
//! the copies are not equal is never used: [`GitRepo`] refuses to read it.

mod midx;
pub(crate) use midx::verify_midx;

use crate::chain::hash_content;
use crate::digest::B3Digest;
use crate::fsutil::{TempDir, open_regular_file_io};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, StoreError, StoreErrorKind};
use crate::text::show_path;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where the names begin in the index of a pack, after its first bytes and the 256 counts.
pub(crate) const NAMES_AT: usize = 8 + 256 * 4;

/// Replaces a trailing `.idx` suffix with `.pack` on raw `OsStr` bytes so dotfiles like `.idx` and non-UTF-8
/// filenames are handled identically to Git's `strip_suffix(d_name, ".idx")`.
pub(crate) fn pack_for_index(index: &Path) -> Option<PathBuf> {
    replace_suffix(index, b".idx", ".pack")
}

fn replace_suffix(path: &Path, from: &[u8], to: &str) -> Option<PathBuf> {
    let name = path.file_name()?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let stem = name.as_bytes().strip_suffix(from)?;
        let mut out = Vec::with_capacity(stem.len() + to.len());
        out.extend_from_slice(stem);
        out.extend_from_slice(to.as_bytes());
        Some(path.with_file_name(OsString::from_vec(out)))
    }
    #[cfg(not(unix))]
    {
        let from_str = std::str::from_utf8(from).ok()?;
        let stem = name.to_str()?.strip_suffix(from_str)?;
        Some(path.with_file_name(format!("{stem}{to}")))
    }
}

fn has_suffix(name: &OsStr, suffix: &[u8]) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().ends_with(suffix)
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(suffix).ok().is_some_and(|s| name.to_str().is_some_and(|n| n.ends_with(s)))
    }
}

/// The names of the objects in a pack, in their order.
pub(crate) struct PackIndex {
    format: ObjectFormat,
    /// How many names begin with this byte or a lower one.
    counts: [usize; 256],
    names: Vec<u8>,
    /// Whether an ID is there more than once. Git itself never writes such a pack.
    repeats: bool,
}

impl PackIndex {
    /// Reads the index of a pack, which has to be as Git writes it, in version 2. What stands behind the names is not
    /// looked at, but for the checksum that says which pack this is for.
    pub(crate) fn read(path: &Path, format: ObjectFormat) -> Result<Self, String> {
        let failed = |e: io::Error| format!("read {}: {e}", path.display());
        let wrong = || format!("{} is not the index of a pack as Git writes it (`git fsck` says more)", path.display());
        let width = format.oid_len();
        let mut file = open_regular_file_io(path).map_err(failed)?;
        let len = file.metadata().map_err(failed)?.len();
        let mut start = [0; NAMES_AT];
        file.read_exact(&mut start).map_err(|_| wrong())?;
        if start[..8] != *b"\xfftOc\0\0\0\x02" {
            return Err(format!(
                "{} is not a version 2 pack index (`git repack -a -d` rewrites older pack indexes; `git fsck` checks for damage)",
                path.display()
            ));
        }
        let mut counts = [0; 256];
        for (count, be) in counts.iter_mut().zip(start[8..].as_chunks::<4>().0) {
            *count = usize::try_from(u32::from_be_bytes(*be)).map_err(|_| wrong())?;
        }
        // For each object a name, a checksum and a place in the pack, then the places that do not fit there, which take
        // 8 bytes each, and two checksums.
        let least = (counts[255] as u64).checked_mul(width as u64 + 8).and_then(|rows| rows.checked_add((NAMES_AT + 2 * width) as u64));
        if !counts.is_sorted() || !least.is_some_and(|least| least <= len && (len - least).is_multiple_of(8)) {
            return Err(wrong());
        }
        let byte_len = counts[255].checked_mul(width).ok_or_else(wrong)?;
        let mut names = Vec::new();
        names.try_reserve_exact(byte_len).map_err(|_| wrong())?;
        names.resize(byte_len, 0);
        file.read_exact(&mut names).map_err(failed)?;
        // Like Git, this goes by the checksum at the end of the pack. Not every program puts it into the name.
        let at_the_end = |file: &mut File, back: usize| {
            let mut checksum = vec![0; width];
            file.seek(SeekFrom::End(-(back as i64))).and_then(|_| file.read_exact(&mut checksum)).map(|()| checksum)
        };
        let pack = pack_for_index(path).ok_or_else(wrong)?;
        let of_pack = open_regular_file_io(&pack).and_then(|mut pack| at_the_end(&mut pack, width)).map_err(|e| format!("read {}: {e}", pack.display()))?;
        if at_the_end(&mut file, 2 * width).map_err(failed)? != of_pack {
            return Err(wrong());
        }
        let mut repeats = false;
        let mut prev: Option<&[u8]> = None;
        for name in names.chunks_exact(width) {
            if let Some(prev) = prev {
                match prev.cmp(name) {
                    Ordering::Greater => return Err(wrong()),
                    Ordering::Equal => repeats = true,
                    Ordering::Less => {}
                }
            }
            prev = Some(name);
        }
        let index = Self { format, counts, names, repeats };
        let ends = |names: Range<usize>, first: u8| names.is_empty() || [names.start, names.end - 1].iter().all(|&n| index.name(n)[0] == first);
        if (0..=255).all(|first| ends(index.bucket(first), first)) { Ok(index) } else { Err(wrong()) }
    }

    pub(crate) fn len(&self) -> usize {
        self.counts[255]
    }

    fn name(&self, n: usize) -> &[u8] {
        let width = self.format.oid_len();
        &self.names[n * width..(n + 1) * width]
    }

    fn oid(&self, n: usize) -> GitOid {
        GitOid::from_bytes(self.name(n), self.format).expect("it has the length of an ID")
    }

    /// The names that begin with this byte.
    fn bucket(&self, first: u8) -> Range<usize> {
        first.checked_sub(1).map_or(0, |before| self.counts[usize::from(before)])..self.counts[usize::from(first)]
    }

    /// All that are this one.
    pub(crate) fn find(&self, oid: &GitOid) -> Range<usize> {
        let id = oid.as_bytes();
        let bucket = if oid.format() == self.format { self.bucket(id[0]) } else { 0..0 };
        let (mut start, mut end) = (bucket.start, bucket.end);
        while start < end {
            let middle = start + (end - start) / 2;
            if self.name(middle) < id { start = middle + 1 } else { end = middle }
        }
        start..start + (start..bucket.end).take_while(|&n| self.name(n) == id).count()
    }

    pub(crate) fn contains(&self, oid: &GitOid) -> bool {
        !self.find(oid).is_empty()
    }

    pub(crate) fn oids(&self) -> impl Iterator<Item = GitOid> + '_ {
        (0..self.len()).map(|n| self.oid(n))
    }

    /// Binary-searches one fanout bucket in an already-validated v2 `.idx` file on disk.
    /// Returns `None` on I/O failure (neither proving presence nor absence).
    pub(crate) fn probe_file(file: &mut File, oid: &GitOid) -> Option<bool> {
        let b = u64::from(oid.as_bytes()[0]);
        let mut word = [0; 4];
        let mut bound = |bucket: u64| {
            file.seek(SeekFrom::Start(8 + 4 * bucket)).ok()?;
            file.read_exact(&mut word).ok()?;
            Some(u64::from(u32::from_be_bytes(word)))
        };
        let mut lo = if b == 0 { 0 } else { bound(b - 1)? };
        let mut hi = bound(b)?;
        let mut bytes = [0; 32];
        let key = &mut bytes[..oid.as_bytes().len()];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            file.seek(SeekFrom::Start(NAMES_AT as u64 + mid * key.len() as u64)).ok()?;
            file.read_exact(key).ok()?;
            match (*key).cmp(oid.as_bytes()) {
                Ordering::Equal => return Some(true),
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }
        Some(false)
    }
}

/// What Git reads objects from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Store {
    /// The loose objects in this `objects` directory, plus any non-canonical (e.g. uppercase) on-disk paths.
    Loose(PathBuf, BTreeMap<GitOid, PathBuf>),
    /// An additional case-variant loose object file for one specific ID in an `objects` directory
    /// that already had another copy of that ID.
    LooseFile(GitOid, PathBuf),
    /// The pack with this index.
    Pack(PathBuf),
}

impl Store {
    pub(crate) fn loose(objects: PathBuf) -> Self {
        Self::Loose(objects, BTreeMap::new())
    }
}

/// The objects that are in more than one place, by store number.
#[derive(Default)]
pub(crate) struct Copies(BTreeMap<usize, BTreeSet<GitOid>>);

/// The copies of an object that are not equal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Unequal {
    /// Each store that holds copies of this object, and how many copies it holds.
    stores: Vec<(Store, usize)>,
    /// If one of them cannot be read (and none were seen to differ): why not.
    unread: Option<String>,
}

impl Copies {
    /// All that are in more than one of these packs and loose objects, or in one of them more than once.
    pub(crate) fn among(packs: &[(usize, PackIndex)], mut loose: Vec<(GitOid, usize)>) -> Self {
        let mut copies = Self::default();
        if packs.len() <= 1 && loose.is_empty() && !packs.iter().any(|(_, pack)| pack.repeats) {
            return copies;
        }
        loose.sort_unstable();
        // Mostly there is a large pack, and what came since. So the names in that one are not gone through.
        let largest = packs.iter().max_by_key(|(_, pack)| pack.len());
        let mut here: Vec<(GitOid, usize)> = Vec::new();
        for first in 0..=255 {
            here.clear();
            let start = loose.partition_point(|(oid, _)| oid.as_bytes()[0] < first);
            here.extend(loose[start..].iter().take_while(|(oid, _)| oid.as_bytes()[0] == first).copied());
            for (store, pack) in packs {
                let is_largest = largest.is_some_and(|(largest, _)| largest == store);
                if !is_largest {
                    here.extend(pack.bucket(first).map(|n| (pack.oid(n), *store)));
                }
            }
            if let Some((store, pack)) = largest {
                let mut known: BTreeSet<GitOid> = here.iter().map(|(oid, _)| *oid).collect();
                if pack.repeats {
                    for n in pack.bucket(first) {
                        if n > 0 && pack.name(n - 1) == pack.name(n) {
                            known.insert(pack.oid(n));
                        }
                    }
                }
                for oid in known {
                    for _ in pack.find(&oid) {
                        here.push((oid, *store));
                    }
                }
            }
            here.sort_unstable();
            for same in here.chunk_by(|a, b| a.0 == b.0).filter(|same| same.len() > 1) {
                same.iter().for_each(|&(oid, store)| copies.add(store, oid));
            }
        }
        copies
    }

    pub(crate) fn add(&mut self, store: usize, oid: GitOid) {
        self.0.entry(store).or_default().insert(oid);
    }

    /// Reads each copy by itself, and returns those objects of which they are not all equal.
    pub(crate) fn compare(&self, stores: &[Store], format: ObjectFormat) -> BTreeMap<GitOid, Unequal> {
        enum Outcome {
            Different,
            Unread(String),
        }
        let mut first: HashMap<GitOid, (ObjKind, B3Digest)> = HashMap::new();
        let mut wrong: BTreeMap<GitOid, Outcome> = BTreeMap::new();
        let mut counts: HashMap<(usize, GitOid), usize> = HashMap::new();
        for (&store, oids) in &self.0 {
            let mut view = View::of(&stores[store], oids, format);
            for &oid in oids {
                match view.as_mut() {
                    Ok(view) => {
                        let ids = view.read_as(&oid);
                        counts.insert((store, oid), ids.len());
                        for read_as in ids {
                            match view.digest(&read_as) {
                                Ok(copy) if *first.entry(oid).or_insert(copy) == copy => {}
                                Ok(_) => drop(wrong.insert(oid, Outcome::Different)),
                                Err(why) => drop(wrong.entry(oid).or_insert(Outcome::Unread(why))),
                            }
                        }
                        if let Some(why) = view.orig_cyclic.get(&oid) {
                            wrong.entry(oid).or_insert_with(|| Outcome::Unread(why.clone()));
                        }
                    }
                    Err(why) => {
                        counts.insert((store, oid), 1);
                        wrong.entry(oid).or_insert(Outcome::Unread(why.clone()));
                    }
                }
            }
        }
        let unequal = |(oid, outcome)| {
            let in_stores = self
                .0
                .iter()
                .filter(|(_, oids)| oids.contains(&oid))
                .map(|(&store, _)| (stores[store].clone(), counts.get(&(store, oid)).copied().unwrap_or(1)))
                .collect();
            let unread = match outcome {
                Outcome::Different => None,
                Outcome::Unread(why) => Some(why),
            };
            (oid, Unequal { stores: in_stores, unread })
        };
        wrong.into_iter().map(unequal).collect()
    }
}

impl Unequal {
    pub(crate) fn is_different(&self) -> bool {
        self.unread.is_none()
    }

    /// Why nobody may read an object with this ID.
    pub(crate) fn error(&self, oid: &GitOid) -> StoreError {
        let name = |store: &Store| match store {
            Store::Loose(objects, actual) => show_path(actual.get(oid).map_or_else(|| loose_path(objects, oid), PathBuf::clone).as_path()),
            Store::LooseFile(_, path) => show_path(path),
            Store::Pack(index) => show_path(&pack_for_index(index).unwrap_or_else(|| index.with_extension("pack"))),
        };
        let places = self
            .stores
            .iter()
            .map(|(store, count)| if *count > 1 { format!("{} (×{count})", name(store)) } else { name(store) })
            .collect::<Vec<_>>()
            .join(", ");
        let id = oid.to_hex();
        match &self.unread {
            None => StoreError { kind: StoreErrorKind::Twice(*oid), message: format!("there are different objects with the ID {id} here: in {places}") },
            Some(why) => StoreError::failed(format!("there are several objects with the ID {id} here (in {places}), and one of them cannot be read: {why}")),
        }
    }
}

/// Calls `each` with a repository and the ID under which Git reads this object there. If there are several copies
/// here that are not equal, it is called once for each of them.
pub(crate) fn each_copy<T>(repo: &mut GitRepo, oid: &GitOid, mut each: impl FnMut(&mut GitRepo, GitOid) -> Result<T, String>) -> Vec<Result<T, String>> {
    let Some(unequal) = repo.unequal().ok().and_then(|unequal| unequal.get(oid)).cloned() else { return vec![each(repo, *oid)] };
    let oids = BTreeSet::from([*oid]);
    let mut results = Vec::new();
    for (store, _) in &unequal.stores {
        match View::of(store, &oids, oid.format()) {
            Ok(mut view) => {
                if let Some(why) = view.bad.get(oid) {
                    results.push(Err(why.clone()));
                    continue;
                }
                for read_as in view.read_as(oid) {
                    results.push(each(&mut view.repo, read_as));
                }
            }
            Err(why) => results.push(Err(why)),
        }
    }
    results
}

/// A repository in which there is only one store.
struct View {
    repo: GitRepo,
    /// For a pack where an ID appears more than once: every ID under which its copies are read in this view.
    aliases: HashMap<GitOid, Vec<GitOid>>,
    /// Per-OID errors (such as a delta cycle in the rewritten index) that must not prevent checking other OIDs.
    bad: HashMap<GitOid, String>,
    /// Per-OID delta cycles in the ORIGINAL multi-edge pack index (so equal copies cannot let real Git spin).
    orig_cyclic: HashMap<GitOid, String>,
    _dir: TempDir,
}

impl View {
    fn of(store: &Store, oids: &BTreeSet<GitOid>, format: ObjectFormat) -> Result<Self, String> {
        let dir = TempDir::create("copies")?;
        let to = |name: &str| dir.path().join(name);
        let failed = |e: io::Error| format!("prepare {}: {e}", dir.path().display());
        fs::write(to("HEAD"), "ref: refs/heads/main\n").map_err(failed)?;
        fs::write(to("config"), format!("[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = {}\n", format.as_str()))
            .map_err(failed)?;
        ["refs", "objects/pack"].iter().try_for_each(|name| fs::create_dir_all(to(name))).map_err(failed)?;
        let mut aliases = HashMap::new();
        let mut bad = HashMap::new();
        let mut orig_cyclic = HashMap::new();
        match store {
            Store::Loose(objects, actual) => {
                for oid in oids {
                    let src = actual.get(oid).cloned().unwrap_or_else(|| loose_path(objects, oid));
                    let link = loose_path(&to("objects"), oid);
                    fs::create_dir_all(link.parent().unwrap_or(dir.path())).and_then(|()| link_file(&src, &link)).map_err(failed)?;
                }
            }
            Store::LooseFile(target, src) => {
                for oid in oids {
                    if oid != target {
                        return Err(format!("loose file store for {} asked for {}", target.to_hex(), oid.to_hex()));
                    }
                    let link = loose_path(&to("objects"), oid);
                    fs::create_dir_all(link.parent().unwrap_or(dir.path())).and_then(|()| link_file(src, &link)).map_err(failed)?;
                }
            }
            Store::Pack(index) => {
                let pack = pack_for_index(index).ok_or_else(|| format!("{} is not a pack index", index.display()))?;
                link_file(&pack, &to("objects/pack/pack-copy.pack")).map_err(failed)?;
                let new = to("objects/pack/pack-copy.idx");
                let parsed = PackIndex::read(index, format)?;
                let prepared = prepare_pack(index, &pack, &parsed, oids, format)?;
                bad = prepared.bad;
                orig_cyclic = prepared.orig_cyclic;
                match prepared.rewritten {
                    Some(bytes) => {
                        fs::write(new, bytes).map_err(failed)?;
                        aliases = prepared.aliases;
                    }
                    None => link_file(index, &new).map_err(failed)?,
                }
            }
        }
        let repo = GitRepo::open_with_git_dir(dir.path())?;
        repo.all_copies_are_equal();
        Ok(Self { repo, aliases, bad, orig_cyclic, _dir: dir })
    }

    fn read_as(&self, oid: &GitOid) -> Vec<GitOid> {
        self.aliases.get(oid).cloned().unwrap_or_else(|| vec![*oid])
    }

    fn digest(&mut self, oid: &GitOid) -> Result<(ObjKind, B3Digest), String> {
        if let Some(why) = self.bad.get(oid) {
            return Err(why.clone());
        }
        self.repo.stream_object(
            oid,
            |e| e.message,
            |kind, size, content| Ok((kind, hash_content(size, content).map_err(|e| format!("read {}: {e}", oid.to_hex()))?)),
        )
    }
}

/// What kind of delta, if any, stands at `offset` in `pack`.
enum DeltaBase {
    None,
    Ofs(u64),
    Ref(GitOid),
}

fn delta_base(pack: &mut File, pack_path: &Path, offset: u64, format: ObjectFormat) -> Result<DeltaBase, String> {
    let failed = |e: io::Error| format!("read {}: {e}", pack_path.display());
    pack.seek(SeekFrom::Start(offset)).map_err(failed)?;
    let mut byte = [0u8; 1];
    pack.read_exact(&mut byte).map_err(failed)?;
    let kind = (byte[0] >> 4) & 7;
    if kind != 6 && kind != 7 {
        return Ok(DeltaBase::None);
    }
    let mut steps = 0;
    while byte[0] & 0x80 != 0 {
        steps += 1;
        if steps > 10 {
            return Err(format!("invalid object header in {} at offset {offset}", pack_path.display()));
        }
        pack.read_exact(&mut byte).map_err(failed)?;
    }
    if kind == 6 {
        pack.read_exact(&mut byte).map_err(failed)?;
        let mut back = u64::from(byte[0] & 0x7f);
        let mut steps = 0;
        while byte[0] & 0x80 != 0 {
            steps += 1;
            if steps > 10 {
                return Err(format!("invalid delta offset in {} at offset {offset}", pack_path.display()));
            }
            pack.read_exact(&mut byte).map_err(failed)?;
            back = back
                .checked_add(1)
                .filter(|&v| v >> 57 == 0)
                .map(|v| v << 7)
                .and_then(|v| v.checked_add(u64::from(byte[0] & 0x7f)))
                .ok_or_else(|| format!("invalid delta offset in {} at offset {offset}", pack_path.display()))?;
        }
        let target =
            offset.checked_sub(back).filter(|_| back > 0).ok_or_else(|| format!("invalid delta offset in {} at offset {offset}", pack_path.display()))?;
        return Ok(DeltaBase::Ofs(target));
    }
    let mut base = vec![0; format.oid_len()];
    pack.read_exact(&mut base).map_err(failed)?;
    Ok(DeltaBase::Ref(GitOid::from_bytes(&base, format).expect("width matches format")))
}

struct PreparedPack {
    rewritten: Option<Vec<u8>>,
    aliases: HashMap<GitOid, Vec<GitOid>>,
    bad: HashMap<GitOid, String>,
    orig_cyclic: HashMap<GitOid, String>,
}

/// Checks delta chains in the ORIGINAL pack index (across all copies of every referenced base, with shared
/// `verified` memoization so work is linear), and if `index.repeats` is true, rewrites the index so every
/// entry has a distinct ID and checks acyclicity of the rewritten index too. Cycles in the original index
/// alone are recorded in `orig_cyclic` so differing copies still read cleanly in the rewritten view (exit 2/4),
/// while equal copies with a cycle in the original index fail closed rather than letting real Git spin.
fn prepare_pack(path: &Path, pack_path: &Path, index: &PackIndex, oids: &BTreeSet<GitOid>, format: ObjectFormat) -> Result<PreparedPack, String> {
    let width = format.oid_len();
    let raw = midx::read_regular_bytes(path)?;
    let n = index.len();
    let offsets = midx::PackOffsets::from_bytes(&raw, n, format, path)?;
    if raw.get(NAMES_AT..offsets.crcs_at) != Some(index.names.as_slice()) {
        return Err(format!("{} has changed", path.display()));
    }
    let mut pack = open_regular_file_io(pack_path).map_err(|e| format!("read {}: {e}", pack_path.display()))?;
    let slot_offset = |slot: usize| -> Result<u64, String> { offsets.offset(slot).ok_or_else(|| format!("{} has an invalid offset", path.display())) };

    let check_graph =
        |start_off: u64, pack: &mut File, verified: &mut HashSet<u64>, resolve: &dyn Fn(&GitOid) -> Result<Vec<u64>, String>| -> Result<(), String> {
            let mut active: HashSet<u64> = HashSet::new();
            let mut stack: Vec<(u64, Vec<u64>)> = Vec::new();
            let push_node =
                |off: u64, pack: &mut File, active: &mut HashSet<u64>, verified: &HashSet<u64>, stack: &mut Vec<(u64, Vec<u64>)>| -> Result<(), String> {
                    if verified.contains(&off) {
                        return Ok(());
                    }
                    if !active.insert(off) {
                        return Err(format!("delta cycle in {} at offset {off}", pack_path.display()));
                    }
                    let next = match delta_base(pack, pack_path, off, format)? {
                        DeltaBase::None => Vec::new(),
                        DeltaBase::Ofs(target) => vec![target],
                        DeltaBase::Ref(base) => resolve(&base)?,
                    };
                    stack.push((off, next));
                    Ok(())
                };
            push_node(start_off, pack, &mut active, verified, &mut stack)?;
            while let Some((off, mut edges)) = stack.pop() {
                if let Some(next_off) = edges.pop() {
                    stack.push((off, edges));
                    push_node(next_off, pack, &mut active, verified, &mut stack)?;
                } else {
                    active.remove(&off);
                    verified.insert(off);
                }
            }
            Ok(())
        };

    let orig_resolve = |base: &GitOid| -> Result<Vec<u64>, String> {
        let mut targets = Vec::new();
        for slot in index.find(base) {
            targets.push(slot_offset(slot)?);
        }
        Ok(targets)
    };
    let mut orig_verified: HashSet<u64> = HashSet::new();
    let mut orig_cyclic: HashMap<GitOid, String> = HashMap::new();
    for &oid in oids {
        for slot in index.find(&oid) {
            let off = slot_offset(slot)?;
            if let Err(why) = check_graph(off, &mut pack, &mut orig_verified, &orig_resolve) {
                orig_cyclic.entry(oid).or_insert(why);
                break;
            }
        }
    }

    if !index.repeats {
        return Ok(PreparedPack { rewritten: None, aliases: HashMap::new(), bad: orig_cyclic, orig_cyclic: HashMap::new() });
    }

    let mut rows: Vec<(GitOid, [u8; 4], [u8; 4], u64)> = Vec::with_capacity(n);
    for i in 0..n {
        let oid = GitOid::from_bytes(&raw[NAMES_AT + i * width..NAMES_AT + (i + 1) * width], format).expect("width matches");
        let crc: [u8; 4] = raw[offsets.crcs_at + i * 4..offsets.crcs_at + (i + 1) * 4].try_into().unwrap();
        let off4: [u8; 4] = raw[offsets.offs_at + i * 4..offsets.offs_at + (i + 1) * 4].try_into().unwrap();
        rows.push((oid, crc, off4, slot_offset(i)?));
    }

    let mut next_id = 1u64;
    let mut fresh = || -> GitOid {
        loop {
            let mut bytes = [0u8; 32];
            bytes[width - 8..width].copy_from_slice(&next_id.to_be_bytes());
            next_id += 1;
            let oid = GitOid::from_bytes(&bytes[..width], format).expect("width matches");
            if !index.contains(&oid) {
                return oid;
            }
        }
    };

    let mut bad: HashMap<GitOid, String> = HashMap::new();
    let mut aliases: HashMap<GitOid, Vec<GitOid>> = HashMap::new();
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && rows[j].0 == rows[i].0 {
            j += 1;
        }
        if j - i >= 2 {
            let oid = rows[i].0;
            let mut bases = Vec::with_capacity(j - i);
            for row in &rows[i..j] {
                bases.push(delta_base(&mut pack, pack_path, row.3, format));
            }
            let keep = bases
                .iter()
                .position(|b| matches!(b, Ok(DeltaBase::None | DeltaBase::Ofs(_))))
                .or_else(|| bases.iter().position(|b| matches!(b, Ok(DeltaBase::Ref(base)) if *base != oid)));
            let keep = match keep {
                Some(k) => k,
                None => {
                    if oids.contains(&oid) {
                        bad.entry(oid).or_insert_with(|| format!("every copy of {} in {} is a delta of itself", oid.to_hex(), pack_path.display()));
                    }
                    0
                }
            };
            let mut names = Vec::with_capacity(j - i);
            for (k, row) in rows[i..j].iter_mut().enumerate() {
                if k != keep {
                    row.0 = fresh();
                }
                names.push(row.0);
            }
            if oids.contains(&oid) {
                aliases.insert(oid, names);
            }
        }
        i = j;
    }

    rows.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let by_oid: HashMap<GitOid, u64> = rows.iter().map(|r| (r.0, r.3)).collect();
    let view_resolve = |base: &GitOid| -> Result<Vec<u64>, String> { Ok(by_oid.get(base).copied().into_iter().collect()) };
    let mut view_verified: HashSet<u64> = HashSet::new();
    for (&real_oid, ids) in &aliases {
        for &id in ids {
            if let Some(&off) = by_oid.get(&id)
                && let Err(why) = check_graph(off, &mut pack, &mut view_verified, &view_resolve)
            {
                bad.entry(id).or_insert_with(|| why.clone());
                bad.entry(real_oid).or_insert(why);
            }
        }
    }
    for &oid in oids {
        if !aliases.contains_key(&oid)
            && let Some(&off) = by_oid.get(&oid)
            && let Err(why) = check_graph(off, &mut pack, &mut view_verified, &view_resolve)
        {
            bad.entry(oid).or_insert(why);
        }
    }

    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&raw[..8]);
    let mut count = 0u32;
    let mut pos = 0;
    for byte in 0..=255u8 {
        while pos < n && rows[pos].0.as_bytes()[0] <= byte {
            count += 1;
            pos += 1;
        }
        out.extend_from_slice(&count.to_be_bytes());
    }
    rows.iter().for_each(|r| out.extend_from_slice(r.0.as_bytes()));
    rows.iter().for_each(|r| out.extend_from_slice(&r.1));
    rows.iter().for_each(|r| out.extend_from_slice(&r.2));
    out.extend_from_slice(&raw[offsets.large_at..]);
    Ok(PreparedPack { rewritten: Some(out), aliases, bad, orig_cyclic })
}

pub(crate) fn loose_path(objects: &Path, oid: &GitOid) -> PathBuf {
    let hex = oid.to_hex();
    objects.join(&hex[..2]).join(&hex[2..])
}

// No hard link where a symbolic one is possible: it would change the ctime of the user's file.
#[cfg(unix)]
fn link_file(from: &Path, to: &Path) -> io::Result<()> {
    let abs = std::path::absolute(from)?;
    std::os::unix::fs::symlink(abs, to)
}
#[cfg(windows)]
fn link_file(from: &Path, to: &Path) -> io::Result<()> {
    // Symbolic links need a privilege here; hard links fail across volumes or on read-only NTFS, so fall back to copy.
    std::os::windows::fs::symlink_file(from, to).or_else(|_| fs::hard_link(from, to)).or_else(|_| fs::copy(from, to).map(drop))
}
#[cfg(not(any(unix, windows)))]
fn link_file(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Looks for objects of which the copies are not equal, in everything that Git reads from in a repository.
pub(crate) fn find_unequal(repo: &GitRepo) -> Result<BTreeMap<GitOid, Unequal>, String> {
    let mut tries = 0;
    loop {
        let found = look_for_unequal(repo);
        tries += 1;
        // Git can be at work here too, and delete a pack that was just listed.
        if tries == 5 || found.as_ref().is_ok_and(|unequal| unequal.values().all(|one| one.unread.is_none())) {
            return found;
        }
        std::thread::sleep(Duration::from_millis(20 * tries));
    }
}

fn look_for_unequal(repo: &GitRepo) -> Result<BTreeMap<GitOid, Unequal>, String> {
    let format = repo.object_format;
    let hex_len = format.hex_len();
    let (mut stores, mut packs, mut loose) = (Vec::new(), Vec::new(), Vec::new());
    let mut pack_dirs: Vec<(PathBuf, Vec<(PathBuf, usize)>)> = Vec::new();
    for objects in repo.object_dirs()? {
        let dir = objects.join("pack");
        let entries = names_in(&dir)?;
        let mut dir_packs = Vec::new();
        for name in &entries {
            if has_suffix(name, b".pack") {
                let pack_path = dir.join(name);
                let Some(idx_path) = replace_suffix(&pack_path, b".pack", ".idx") else {
                    return Err(format!("{} has no valid pack index name", pack_path.display()));
                };
                if !idx_path.exists() {
                    return Err(format!("{} has no .idx file (`git index-pack` or `git fsck`)", pack_path.display()));
                }
            }
        }
        for name in &entries {
            if has_suffix(name, b".idx") {
                let index = dir.join(name);
                let Some(pack) = pack_for_index(&index) else { continue };
                if pack.exists() {
                    let pack_pos = packs.len();
                    packs.push((stores.len(), PackIndex::read(&index, format)?));
                    stores.push(Store::Pack(index.clone()));
                    dir_packs.push((index, pack_pos));
                }
            }
        }
        pack_dirs.push((dir, dir_packs));

        let base_store = stores.len();
        let mut actual_paths: BTreeMap<GitOid, PathBuf> = BTreeMap::new();
        let mut seen_loose: HashSet<GitOid> = HashSet::new();
        let mut extra_loose: Vec<(GitOid, PathBuf)> = Vec::new();
        for sub in names_in(&objects)? {
            let Some(sub_str) = sub.to_str() else { continue };
            if sub_str.len() != 2 || !sub_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let sub_lower = sub_str.to_ascii_lowercase();
            let sub_dir = objects.join(&sub);
            if !sub_dir.is_dir() {
                continue;
            }
            for rest in names_in(&sub_dir)? {
                let Some(rest_str) = rest.to_str() else { continue };
                if rest_str.len() != hex_len - 2 || !rest_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let full_lower = format!("{sub_lower}{}", rest_str.to_ascii_lowercase());
                let Ok(oid) = GitOid::from_hex(&full_lower, format) else { continue };
                let is_noncanonical = sub_str != sub_lower || rest_str != rest_str.to_ascii_lowercase();
                register_loose_entry(oid, sub_dir.join(&rest), is_noncanonical, base_store, &mut seen_loose, &mut actual_paths, &mut loose, &mut extra_loose);
            }
        }
        stores.push(Store::Loose(objects, actual_paths));
        for (oid, path) in extra_loose {
            loose.push((oid, stores.len()));
            stores.push(Store::LooseFile(oid, path));
        }
    }
    let unequal = Copies::among(&packs, loose).compare(&stores, format);
    if unequal.values().any(Unequal::is_different) {
        return Ok(unequal);
    }
    for (dir, dir_packs) in pack_dirs {
        let refs: Vec<(PathBuf, &PackIndex)> = dir_packs.into_iter().map(|(path, pos)| (path, &packs[pos].1)).collect();
        verify_midx(&dir, &refs, format)?;
    }
    Ok(unequal)
}

/// Record one discovered loose-object file in an `objects/` directory. The first path seen for `oid`
/// lives in `base_store` (`Store::Loose`); any additional case-variant path for the same `oid` in the
/// same `objects/` directory is placed in `extra_loose` so it gets its own `Store::LooseFile` and
/// cannot shadow the canonical lowercase copy.
#[allow(clippy::too_many_arguments)]
fn register_loose_entry(
    oid: GitOid,
    path: PathBuf,
    is_noncanonical: bool,
    base_store: usize,
    seen: &mut HashSet<GitOid>,
    actual_paths: &mut BTreeMap<GitOid, PathBuf>,
    loose: &mut Vec<(GitOid, usize)>,
    extra_loose: &mut Vec<(GitOid, PathBuf)>,
) {
    if seen.insert(oid) {
        if is_noncanonical {
            actual_paths.insert(oid, path);
        }
        loose.push((oid, base_store));
    } else {
        extra_loose.push((oid, path));
    }
}

/// The names of what is in a directory, if that is there.
fn names_in(dir: &Path) -> Result<Vec<OsString>, String> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries,
    };
    let names = entries.and_then(|entries| entries.map(|entry| Ok(entry?.file_name())).collect());
    names.map_err(|e: io::Error| format!("read directory {}: {e}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: GitOid = GitOid::Sha1([0x11; 20]);

    /// The index of a pack with these objects, in this order.
    fn index(oids: &[GitOid]) -> Vec<u8> {
        let counts = (0..=255).flat_map(|b| (oids.iter().filter(|oid| oid.as_bytes()[0] <= b).count() as u32).to_be_bytes());
        let mut raw = [b"\xfftOc\0\0\0\x02".to_vec(), counts.collect()].concat();
        oids.iter().for_each(|oid| raw.extend_from_slice(oid.as_bytes()));
        // Checksums and places, the checksum of the pack, and one of all this.
        raw.resize(raw.len() + oids.len() * 8, 0);
        [&raw, PACK.as_bytes(), &[0; 20]].concat()
    }

    fn read(index: &[u8]) -> Result<PackIndex, String> {
        let dir = TempDir::create("index").unwrap();
        fs::write(dir.path().join("x.pack"), [b"PACK", PACK.as_bytes()].concat()).unwrap();
        fs::write(dir.path().join("x.idx"), index).unwrap();
        PackIndex::read(&dir.path().join("x.idx"), ObjectFormat::Sha1)
    }

    #[test]
    fn only_an_index_as_git_writes_it_is_read() {
        let (one, two, other) = (GitOid::Sha1([0x02; 20]), GitOid::Sha1([0xab; 20]), GitOid::Sha1([0xff; 20]));
        let right = index(&[one, two]);
        let found = read(&right).unwrap();
        assert_eq!([&one, &two, &other].map(|oid| found.contains(oid)), [true, true, false]);
        assert!(!found.repeats && !found.contains(&GitOid::Sha256([0x02; 32])));
        let changed = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut raw = right.clone();
            change(&mut raw);
            raw
        };
        let count = |byte: usize| 8 + 4 * byte + 3;
        for (what, raw) in [
            ("another kind of file", changed(&|raw| raw[0] = 0)),
            ("another version", changed(&|raw| raw[7] = 3)),
            ("the index of another pack", changed(&|raw| *raw.iter_mut().rev().nth(39).unwrap() ^= 1)),
            ("cut short", changed(&|raw| raw.truncate(900))),
            ("without a place for the second object", [&right[..1032 + 40 + 8], PACK.as_bytes(), &[0; 20]].concat()),
            ("of an odd length", [&right[..1032 + 40 + 16 + 4], PACK.as_bytes(), &[0; 20]].concat()),
            ("counts that go down", changed(&|raw| raw[count(0x10)] = 2)),
            ("a count above that of all objects", changed(&|raw| raw[count(0xab)] = 9)),
            ("an object where nobody looks for it", changed(&|raw| raw[count(0x02)] = 0)),
            ("an object that is counted too early", changed(&|raw| (0x02..0xab).for_each(|byte| raw[count(byte)] = 2))),
            ("an object that is counted too late", changed(&|raw| (0x02..0xab).for_each(|byte| raw[count(byte)] = 0))),
            ("objects in another order", index(&[two, one])),
        ] {
            assert!(read(&raw).is_err(), "{what}");
        }
        let twice = read(&index(&[one, one, two])).unwrap();
        assert!(twice.repeats && twice.find(&one) == (0..2) && twice.find(&two) == (2..3));
        // Large tables (5,000 entries) in both SHA-1 and SHA-256, including out-of-order detection.
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let width = format.oid_len();
            let make = |n: u32, last: u8| {
                let mut bytes = vec![last; width];
                bytes[..4].copy_from_slice(&n.to_be_bytes());
                GitOid::from_bytes(&bytes, format).unwrap()
            };
            let make_idx = |oids: &[GitOid]| {
                let pack_id = vec![0x11; width];
                let counts = (0..=255).flat_map(|b| (oids.iter().filter(|oid| oid.as_bytes()[0] <= b).count() as u32).to_be_bytes());
                let mut raw = [b"\xfftOc\0\0\0\x02".to_vec(), counts.collect()].concat();
                oids.iter().for_each(|oid| raw.extend_from_slice(oid.as_bytes()));
                raw.resize(raw.len() + oids.len() * 8, 0);
                let dir = TempDir::create("index-large").unwrap();
                fs::write(dir.path().join("x.pack"), [b"PACK", pack_id.as_slice()].concat()).unwrap();
                fs::write(dir.path().join("x.idx"), [&raw, pack_id.as_slice(), &vec![0; width]].concat()).unwrap();
                PackIndex::read(&dir.path().join("x.idx"), format)
            };
            let mut oids: Vec<GitOid> = (0..5000).map(|n| make(n, 0)).collect();
            let loaded = make_idx(&oids).unwrap();
            assert_eq!(loaded.len(), 5000);
            assert!(loaded.contains(&oids[4096]) && !loaded.contains(&make(9999, 1)));
            oids[4096] = make(4094, 1);
            assert!(make_idx(&oids).is_err());
        }
    }

    /// The same as `among`, without its economies.
    fn plainly(packs: &[(usize, PackIndex)], loose: &[(GitOid, usize)]) -> BTreeMap<usize, BTreeSet<GitOid>> {
        let mut places: BTreeMap<GitOid, Vec<usize>> = BTreeMap::new();
        loose.iter().for_each(|&(oid, store)| places.entry(oid).or_default().push(store));
        for (store, pack) in packs {
            for oid in pack.oids() {
                places.entry(oid).or_default().push(*store);
            }
        }
        let mut copies = BTreeMap::<usize, BTreeSet<GitOid>>::new();
        for (oid, stores) in places.into_iter().filter(|(_, stores)| stores.len() > 1) {
            for store in stores {
                copies.entry(store).or_default().insert(oid);
            }
        }
        copies
    }

    #[test]
    fn everything_that_is_there_more_than_once_is_found() {
        let mut state = 7u64;
        let mut number = |below: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % below
        };
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let width = format.oid_len();
            let mut found = 0;
            for round in 0..200 {
                // Few different ones, of which some begin with the same byte.
                let kinds = 2 + number(40);
                let mut oid = || {
                    let pair = [if number(2) == 0 { 0 } else { 0xff }, number(kinds) as u8];
                    GitOid::from_bytes(&pair.repeat(width / 2), format).unwrap()
                };
                let loose: BTreeSet<GitOid> = (0..round % 5).map(|_| oid()).collect();
                let mut packs = Vec::new();
                for store in 1..=round % 4 {
                    let mut oids: Vec<GitOid> = (0..(round * store) % 23).map(|_| oid()).collect();
                    oids.sort();
                    if round % 2 == 0 {
                        oids.dedup();
                    }
                    let pack_id = vec![0x11; width];
                    let counts = (0..=255).flat_map(|b| (oids.iter().filter(|oid| oid.as_bytes()[0] <= b).count() as u32).to_be_bytes());
                    let mut raw = [b"\xfftOc\0\0\0\x02".to_vec(), counts.collect()].concat();
                    oids.iter().for_each(|oid| raw.extend_from_slice(oid.as_bytes()));
                    raw.resize(raw.len() + oids.len() * 8, 0);
                    let dir = TempDir::create("prop").unwrap();
                    fs::write(dir.path().join("x.pack"), [b"PACK", pack_id.as_slice()].concat()).unwrap();
                    fs::write(dir.path().join("x.idx"), [&raw, pack_id.as_slice(), &vec![0; width]].concat()).unwrap();
                    packs.push((store, PackIndex::read(&dir.path().join("x.idx"), format).unwrap()));
                }
                let loose: Vec<(GitOid, usize)> = loose.into_iter().map(|oid| (oid, 0)).collect();
                let expected = plainly(&packs, &loose);
                found += expected.values().map(BTreeSet::len).sum::<usize>();
                assert_eq!(Copies::among(&packs, loose).0, expected, "{format:?} round {round}");
            }
            assert!(found > 500, "{format:?} {found}");
        }
    }

    #[test]
    fn case_variant_loose_files_cannot_shadow_each_other_or_a_pack() {
        let dir = TempDir::create("loose-shadow").unwrap();
        let run_git = |args: &[&str], stdin: Option<&[u8]>| -> String {
            let mut cmd = std::process::Command::new("git");
            cmd.current_dir(dir.path()).args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            if stdin.is_some() {
                cmd.stdin(std::process::Stdio::piped());
            }
            let mut child = cmd.spawn().unwrap();
            if let Some(bytes) = stdin {
                use std::io::Write;
                child.stdin.take().unwrap().write_all(bytes).unwrap();
            }
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        run_git(&["init", "--bare", "-q", "--object-format=sha1"], None);
        let good_hex = run_git(&["hash-object", "-w", "--stdin"], Some(b"good\n"));
        let evil_hex = run_git(&["hash-object", "-w", "--stdin"], Some(b"evil\n"));
        let pack_stem = run_git(&["pack-objects", "-q", "objects/pack/pack"], Some(format!("{good_hex}\n").as_bytes()));
        let pack_idx_path = dir.path().join(format!("objects/pack/pack-{pack_stem}.idx"));
        let oid = GitOid::from_hex(&good_hex, ObjectFormat::Sha1).unwrap();
        let good_src = dir.path().join("objects").join(&good_hex[..2]).join(&good_hex[2..]);
        let evil_src = dir.path().join("objects").join(&evil_hex[..2]).join(&evil_hex[2..]);

        // Put canonical `objects/<aa>/<bb..>` containing `evil` alongside a separate decoy file
        // containing `good` (simulating `objects/AB/<bb..>` on a case-sensitive filesystem), and
        // test both discovery orders with and without a pack containing `good`.
        let fake_objects = dir.path().join("fake-objects");
        let canonical_dst = loose_path(&fake_objects, &oid);
        fs::create_dir_all(canonical_dst.parent().unwrap()).unwrap();
        fs::copy(&evil_src, &canonical_dst).unwrap();
        let decoy_good = dir.path().join("decoy-good");
        fs::copy(&good_src, &decoy_good).unwrap();

        for (with_pack, canonical_first) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut stores = Vec::new();
            let mut packs = Vec::new();
            if with_pack {
                packs.push((stores.len(), PackIndex::read(&pack_idx_path, ObjectFormat::Sha1).unwrap()));
                stores.push(Store::Pack(pack_idx_path.clone()));
            }
            let mut loose = Vec::new();
            let base_store = stores.len();
            let mut actual_paths = BTreeMap::new();
            let mut seen = HashSet::new();
            let mut extra_loose = Vec::new();
            let entries = if canonical_first {
                [(canonical_dst.clone(), false), (decoy_good.clone(), true)]
            } else {
                [(decoy_good.clone(), true), (canonical_dst.clone(), false)]
            };
            for (path, noncanonical) in entries {
                register_loose_entry(oid, path, noncanonical, base_store, &mut seen, &mut actual_paths, &mut loose, &mut extra_loose);
            }
            stores.push(Store::Loose(fake_objects.clone(), actual_paths));
            for (extra_oid, path) in extra_loose {
                loose.push((extra_oid, stores.len()));
                stores.push(Store::LooseFile(extra_oid, path));
            }
            let unequal = Copies::among(&packs, loose).compare(&stores, ObjectFormat::Sha1);
            assert!(unequal.get(&oid).is_some_and(Unequal::is_different), "with_pack={with_pack} canonical_first={canonical_first}");
            let msg = unequal[&oid].error(&oid).message;
            assert!(msg.contains("decoy-good"), "error must list decoy path: {msg}");
        }

        // Identical duplicate case-variant loose copies (with and without matching pack) remain accepted.
        let canonical_good_dir = dir.path().join("fake-objects-good");
        let canonical_good = loose_path(&canonical_good_dir, &oid);
        fs::create_dir_all(canonical_good.parent().unwrap()).unwrap();
        fs::copy(&good_src, &canonical_good).unwrap();
        for with_pack in [true, false] {
            let mut stores = Vec::new();
            let mut packs = Vec::new();
            if with_pack {
                packs.push((stores.len(), PackIndex::read(&pack_idx_path, ObjectFormat::Sha1).unwrap()));
                stores.push(Store::Pack(pack_idx_path.clone()));
            }
            let base_store = stores.len();
            let mut loose = Vec::new();
            let mut actual_paths = BTreeMap::new();
            let mut seen = HashSet::new();
            let mut extra_loose = Vec::new();
            register_loose_entry(oid, canonical_good.clone(), false, base_store, &mut seen, &mut actual_paths, &mut loose, &mut extra_loose);
            register_loose_entry(oid, decoy_good.clone(), true, base_store, &mut seen, &mut actual_paths, &mut loose, &mut extra_loose);
            stores.push(Store::Loose(canonical_good_dir.clone(), actual_paths));
            for (extra_oid, path) in extra_loose {
                loose.push((extra_oid, stores.len()));
                stores.push(Store::LooseFile(extra_oid, path));
            }
            assert!(
                Copies::among(&packs, loose).compare(&stores, ObjectFormat::Sha1).is_empty(),
                "identical duplicate loose copies should be accepted (with_pack={with_pack})"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn pack_index_and_prepare_pack_refuse_symlinks_and_fifos_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = TempDir::create("copies-pack-symlinks-fifos").unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let pack_id = [0x42u8; 20];
        let mut raw_idx = Vec::new();
        raw_idx.extend_from_slice(b"\xfftOc\0\0\0\x02");
        raw_idx.extend_from_slice(&[0u8; 256 * 4]);
        raw_idx.extend_from_slice(&pack_id);
        raw_idx.extend_from_slice(&[0u8; 20]);
        let out_pack = outside.join("pack-00.pack");
        let out_idx = outside.join("pack-00.idx");
        fs::write(&out_pack, [b"PACK".as_slice(), &pack_id].concat()).unwrap();
        fs::write(&out_idx, &raw_idx).unwrap();
        // Baseline: non-symlinked regular pack + index succeed in both `PackIndex::read` and `prepare_pack`.
        let parsed = PackIndex::read(&out_idx, ObjectFormat::Sha1).unwrap();
        prepare_pack(&out_idx, &out_pack, &parsed, &BTreeSet::new(), ObjectFormat::Sha1).unwrap();

        // 1. Symlinked `.idx` fails closed in `PackIndex::read` and `prepare_pack`.
        let d1 = dir.path().join("d1");
        fs::create_dir_all(&d1).unwrap();
        fs::copy(&out_pack, d1.join("pack-00.pack")).unwrap();
        symlink(&out_idx, d1.join("pack-00.idx")).unwrap();
        let err = PackIndex::read(&d1.join("pack-00.idx"), ObjectFormat::Sha1).err().unwrap();
        assert!(err.contains("no regular file"), "symlinked idx gave: {err}");
        let err = prepare_pack(&d1.join("pack-00.idx"), &d1.join("pack-00.pack"), &parsed, &BTreeSet::new(), ObjectFormat::Sha1).err().unwrap();
        assert!(err.contains("no regular file"), "prepare_pack symlinked idx gave: {err}");

        // 2. Symlinked `.pack` fails closed in `PackIndex::read` and `prepare_pack`.
        let d2 = dir.path().join("d2");
        fs::create_dir_all(&d2).unwrap();
        fs::copy(&out_idx, d2.join("pack-00.idx")).unwrap();
        symlink(&out_pack, d2.join("pack-00.pack")).unwrap();
        let err = PackIndex::read(&d2.join("pack-00.idx"), ObjectFormat::Sha1).err().unwrap();
        assert!(err.contains("no regular file"), "symlinked pack gave: {err}");
        let err = prepare_pack(&d2.join("pack-00.idx"), &d2.join("pack-00.pack"), &parsed, &BTreeSet::new(), ObjectFormat::Sha1).err().unwrap();
        assert!(err.contains("no regular file"), "prepare_pack symlinked pack gave: {err}");

        // 3. FIFO at `.idx` and `.pack` fail immediately without blocking.
        let d3 = dir.path().join("d3");
        fs::create_dir_all(&d3).unwrap();
        fs::copy(&out_pack, d3.join("pack-00.pack")).unwrap();
        let fifo_idx = d3.join("pack-00.idx");
        assert!(Command::new("mkfifo").arg(&fifo_idx).status().unwrap().success());
        let (tx, rx) = mpsc::channel();
        let p = fifo_idx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(PackIndex::read(&p, ObjectFormat::Sha1));
        });
        let err = rx.recv_timeout(Duration::from_secs(5)).expect("PackIndex::read blocked on FIFO .idx").err().unwrap();
        assert!(err.contains("no regular file"), "FIFO idx gave: {err}");

        let d4 = dir.path().join("d4");
        fs::create_dir_all(&d4).unwrap();
        fs::copy(&out_idx, d4.join("pack-00.idx")).unwrap();
        let fifo_pack = d4.join("pack-00.pack");
        assert!(Command::new("mkfifo").arg(&fifo_pack).status().unwrap().success());
        let (tx, rx) = mpsc::channel();
        let p = d4.join("pack-00.idx");
        std::thread::spawn(move || {
            let _ = tx.send(PackIndex::read(&p, ObjectFormat::Sha1));
        });
        let err = rx.recv_timeout(Duration::from_secs(5)).expect("PackIndex::read blocked on FIFO .pack").err().unwrap();
        assert!(err.contains("no regular file"), "FIFO pack gave: {err}");
    }
}
