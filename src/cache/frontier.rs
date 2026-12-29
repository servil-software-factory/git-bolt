//! Disposable, hook-only proofs of two independent facts: a previously
//! checked object graph still resolves to the same bytes, and the Notebook
//! still covers it. Neither a branch name nor an old Git ID alone
//! qualifies. Any uncertainty discards the acceleration, not the checks.
use super::catalog::Catalog;
use super::{Fact, FileFingerprint, PackIdentity, Reader, StoreFiles, index_path, loose_path, midx_path, put_u32_count};
use crate::canonical::hash_with_context;
use crate::copies::{Copies, PackIndex, Store, verify_midx};
use crate::digest::B3Digest;
use crate::fsutil::{Durable, create_dir_like, open_regular_file_io, read_regular_file, write_whole};
use crate::git::{GitOid, GitRepo, ObjectFormat};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"GBFR\0\0\0\x09";
const CONTEXT: &str = "git-bolt verified frontier v9";
/// How much is read of loose objects whose timestamps do not say that they are still the same. On Windows none do, so
/// there all of them are read each time. That still takes less time than to verify everything again.
const MAX_RECENT_BYTES: u64 = if cfg!(unix) { 32 << 20 } else { u64::MAX };
const MAX_SPARSE_PROBES: usize = 256;

/// A file is racy until *both* timestamps strictly precede this boundary: it can change again
/// without a new timestamp. On Unix a ctime that the same filesystem has issued since, for a
/// directory, is such a boundary. The clock of this process is another, less some seconds, because
/// a filesystem's clock can be behind it. Ties, other devices and Windows still require a byte
/// comparison. Save the original boundary: aging alone cannot excuse a comparison later.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cutoff {
    device: u64,
    nanos: i64,
}

impl Cutoff {
    const BILLION: i64 = 1_000_000_000;
    const CLOCK_MARGIN_SECS: i64 = 2;

    fn capture(dir: &Path) -> Option<Self> {
        #[cfg(unix)]
        let (device, issued) = {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(dir).ok()?;
            (meta.dev(), meta.ctime().checked_mul(Self::BILLION)?.checked_add(meta.ctime_nsec())?)
        };
        #[cfg(not(unix))]
        let (device, issued) = {
            let _ = dir;
            (0, 0)
        };
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos()).ok()?;
        let clock = (now / Self::BILLION).checked_sub(Self::CLOCK_MARGIN_SECS)?.checked_mul(Self::BILLION)?;
        Some(Self { device, nanos: if issued <= now { clock.max(issued) } else { clock } })
    }

    fn stable(self, fp: FileFingerprint) -> bool {
        #[cfg(unix)]
        {
            fp.dev == self.device && fp.stable_before((self.nanos / Self::BILLION, self.nanos % Self::BILLION))
        }
        #[cfg(not(unix))]
        {
            // Rust's standard library says neither when a file of Windows was last changed in any way,
            // nor which file it is, so its bytes are always read.
            let _ = fp;
            false
        }
    }

    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.device.to_le_bytes());
        out.extend_from_slice(&self.nanos.to_le_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let result = Self { device: r.u64()?, nanos: r.i64()? };
        (result.nanos >= 0).then_some(result)
    }
}

#[test]
fn only_prior_ticks_on_the_same_device_can_skip_file_bytes() {
    let before = FileFingerprint { dev: 4, ino: 17, size: 6, mtime_sec: 10, mtime_nsec: 2, ctime_sec: 10, ctime_nsec: 2 };
    let cutoff = Cutoff { device: 4, nanos: 10_000_000_003 };
    assert_eq!(cutoff.stable(before), cfg!(unix));
    assert!(!cutoff.stable(FileFingerprint { ctime_nsec: 3, ..before }), "ctime tie must check bytes");
    assert!(!cutoff.stable(FileFingerprint { mtime_nsec: 3, ..before }), "mtime tie must check bytes");
    assert!(!cutoff.stable(FileFingerprint { mtime_sec: 11, ..before }));
    assert!(!cutoff.stable(FileFingerprint { dev: 5, ..before }));
    #[cfg(windows)]
    {
        let win_old = FileFingerprint { dev: 1u64 << 63, ino: 0, size: 6, mtime_sec: 7, mtime_nsec: 0, ctime_sec: 7, ctime_nsec: 0 };
        assert!(!cutoff.stable(win_old), "windows lacks ChangeTime/inode identity and must always check bytes");
    }
}

/// Git may freshen an object or pack. Compare the bytes, never just the
/// filename, size or Git hash. Stream through a fixed-size buffer even when a
/// file consumes the entire budget.
fn witness(path: &Path, fp: FileFingerprint, budget: &mut u64) -> Option<B3Digest> {
    use blake3_servil_core::{Mode, convenience::Hasher, initialize};
    *budget = budget.checked_sub(fp.size)?;
    let file = open_regular_file_io(path).ok()?;
    if FileFingerprint::from_metadata(&file.metadata().ok()?) != Some(fp) {
        return None;
    }
    let mut file = file.take(fp.size.checked_add(1)?);
    initialize();
    let mut h = Hasher::new(Mode::DeriveKey("git-bolt physical file v1"), Some(fp.size));
    let mut buf = vec![0u8; fp.size.clamp(1, 64 << 10) as usize];
    let mut seen = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        seen += n as u64;
        h.update(&buf[..n]);
    }
    if seen != fp.size || FileFingerprint::from_regular_file(path) != Some(fp) {
        return None;
    }
    Some(*h.finalize().as_bytes())
}

/// A file of the object store, as it was when the objects in it were verified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Sealed {
    fp: FileFingerprint,
    digest: Option<B3Digest>,
}

impl Sealed {
    /// A file that was not sealed before. It has to be read if it could still change unnoticed.
    fn new(path: &Path, fp: FileFingerprint, cutoff: Cutoff, budget: &mut u64) -> Option<Self> {
        let digest = if cutoff.stable(fp) { None } else { Some(witness(path, fp, budget)?) };
        Some(Self { fp, digest })
    }

    /// The file as it is now, if it still has the same bytes. An equal fingerprint is enough only if
    /// the file was last changed before `since`. Git renews the timestamp of a pack when an object in
    /// it is written again, so another one does not mean other bytes.
    fn still(self, path: &Path, now: FileFingerprint, since: Cutoff, budget: &mut u64) -> Option<Self> {
        if now == self.fp && since.stable(now) {
            return Some(self);
        }
        let sealed = self.digest?;
        (witness(path, now, budget)? == sealed).then_some(Self { fp: now, digest: self.digest })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        self.fp.encode(out);
        out.push(u8::from(self.digest.is_some()));
        out.extend_from_slice(self.digest.as_ref().map_or(&[], |d| d.as_slice()));
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let fp = FileFingerprint::decode(r)?;
        let digest = match r.arr::<1>()? {
            [0] => None,
            [1] => Some(r.arr()?),
            _ => return None,
        };
        Some(Self { fp, digest })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SealedPack {
    pack: Sealed,
    idx: Sealed,
}

/// A conservative superset of all the dependencies of every fact. Every
/// existing member must survive, even when a new ref points elsewhere.
struct Seal {
    /// The multi-pack-index files, which take part in Git's choice between copies of an object.
    midx: BTreeMap<String, Sealed>,
    packs: BTreeMap<GitOid, SealedPack>,
    loose: BTreeMap<GitOid, Sealed>,
    cutoff: Cutoff,
}

impl Seal {
    fn capture(common: &Path, files: &StoreFiles, cutoff: Cutoff, old: Option<&Seal>, validate_sources: bool) -> Option<(Self, Sources)> {
        if let Some(prior) = old
            && (!prior.midx.keys().eq(files.midx.keys())
                || prior.packs.keys().any(|hash| files.packs.binary_search_by_key(hash, |live| live.hash).is_err())
                || prior.loose.keys().any(|k| !files.loose.contains_key(k)))
        {
            return None;
        }
        let sources = if validate_sources { Sources::validate(common, files, old)? } else { Sources::Uncovered };
        // Packs are read whole, whatever their size. That is needed seldom, and takes a small part of
        // the time that it takes to verify again what is in them.
        let mut no_limit = u64::MAX;
        let mut seal = |path: &Path, now: FileFingerprint, prior: Option<Sealed>| match (prior, old) {
            (Some(prior), Some(old)) => prior.still(path, now, old.cutoff, &mut no_limit),
            _ => Sealed::new(path, now, cutoff, &mut no_limit),
        };
        let mut midx = BTreeMap::new();
        for (name, &fp) in &files.midx {
            midx.insert(name.clone(), seal(&midx_path(common, name), fp, old.and_then(|s| s.midx.get(name).copied()))?);
        }
        let mut packs = BTreeMap::new();
        for id in &files.packs {
            let prior = old.and_then(|s| s.packs.get(&id.hash));
            let idx_path = index_path(common, id);
            let pack = seal(&idx_path.with_extension("pack"), id.pack_fp, prior.map(|p| p.pack))?;
            let idx = seal(&idx_path, id.idx_fp, prior.map(|p| p.idx))?;
            packs.insert(id.hash, SealedPack { pack, idx });
        }
        let mut budget = MAX_RECENT_BYTES;
        let mut loose = BTreeMap::new();
        // Those that have to be read come first. While the budget lasts, others are read as well,
        // so that a new timestamp does no harm.
        let mut ordered: Vec<(bool, GitOid, FileFingerprint)> = files
            .loose
            .iter()
            .map(|(&oid, &fp)| {
                let optional = match old.and_then(|s| s.loose.get(&oid).map(|prior| (s.cutoff, prior))) {
                    Some((since, prior)) => fp == prior.fp && since.stable(fp),
                    None => cutoff.stable(fp),
                };
                (optional, oid, fp)
            })
            .collect();
        ordered.sort_unstable_by_key(|&(optional, oid, _)| (optional, oid));
        for (optional, oid, fp) in ordered {
            let path = loose_path(common, &oid);
            let sealed = match old.and_then(|s| s.loose.get(&oid).map(|prior| (s.cutoff, prior))) {
                Some((since, prior)) => prior.still(&path, fp, since, &mut budget)?,
                None if optional => Sealed { fp, digest: witness(&path, fp, &mut budget) },
                None => Sealed::new(&path, fp, cutoff, &mut budget)?,
            };
            loose.insert(oid, sealed);
        }
        Some((Self { midx, packs, loose, cutoff }, sources))
    }

    /// Whether every file still has the bytes that were sealed, and there are no others.
    fn still_same(&self, common: &Path, files: &StoreFiles) -> bool {
        let (mut no_limit, mut budget) = (u64::MAX, MAX_RECENT_BYTES);
        let same = |sealed: &Sealed, path: &Path, now: FileFingerprint, budget: &mut u64| sealed.still(path, now, self.cutoff, budget).is_some();
        self.midx.keys().eq(files.midx.keys())
            && files.midx.iter().all(|(name, &fp)| same(&self.midx[name], &midx_path(common, name), fp, &mut no_limit))
            && self.packs.len() == files.packs.len()
            && files.packs.iter().all(|id| {
                let idx_path = index_path(common, id);
                self.packs.get(&id.hash).is_some_and(|sealed| {
                    same(&sealed.idx, &idx_path, id.idx_fp, &mut no_limit) && same(&sealed.pack, &idx_path.with_extension("pack"), id.pack_fp, &mut no_limit)
                })
            })
            && self.loose.len() == files.loose.len()
            && files.loose.iter().all(|(oid, &fp)| self.loose.get(oid).is_some_and(|sealed| same(sealed, &loose_path(common, oid), fp, &mut budget)))
    }

    fn fingerprints(&self) -> impl Iterator<Item = FileFingerprint> + '_ {
        let packs = self.packs.values().flat_map(|p| [p.pack.fp, p.idx.fp]);
        self.midx.values().chain(self.loose.values()).map(|s| s.fp).chain(packs)
    }

    /// The packs, as [`StoreFiles`] lists them.
    fn pack_ids(&self) -> impl Iterator<Item = PackIdentity> + '_ {
        self.packs.iter().map(|(&hash, p)| PackIdentity { hash, pack_fp: p.pack.fp, idx_fp: p.idx.fp })
    }

    /// Reads the packs that were not read yet, so that a new timestamp on one does not cost all that
    /// was found out. That is only worth it when something was.
    fn witness_packs(&mut self, common: &Path) {
        let mut no_limit = u64::MAX;
        for id in self.pack_ids().collect::<Vec<_>>() {
            let idx_path = index_path(common, &id);
            if let Some(sealed) = self.packs.get_mut(&id.hash) {
                for (file, path) in [(&mut sealed.idx, idx_path.clone()), (&mut sealed.pack, idx_path.with_extension("pack"))] {
                    if file.digest.is_none() {
                        file.digest = witness(&path, file.fp, &mut no_limit);
                    }
                }
            }
        }
    }

    fn encode(&self, buf: &mut Vec<u8>) -> Option<()> {
        put_u32_count(buf, self.midx.len())?;
        for (name, sealed) in &self.midx {
            put_u32_count(buf, name.len())?;
            buf.extend_from_slice(name.as_bytes());
            sealed.encode(buf);
        }
        put_u32_count(buf, self.packs.len())?;
        for (hash, sealed) in &self.packs {
            buf.extend_from_slice(hash.as_bytes());
            sealed.pack.encode(buf);
            sealed.idx.encode(buf);
        }
        put_u32_count(buf, self.loose.len())?;
        for (oid, sealed) in &self.loose {
            buf.extend_from_slice(oid.as_bytes());
            sealed.encode(buf);
        }
        self.cutoff.encode(buf);
        Some(())
    }

    fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        let mut midx = BTreeMap::new();
        for _ in 0..r.count_bounded(5)? {
            let len = r.count_bounded(1)?;
            let name = std::str::from_utf8(r.bytes(len)?).ok()?.to_owned();
            if midx.insert(name, Sealed::decode(r)?).is_some() {
                return None;
            }
        }
        let mut packs = BTreeMap::new();
        for _ in 0..r.count_bounded(fmt.oid_len() + 1)? {
            if packs.insert(r.oid(fmt)?, SealedPack { pack: Sealed::decode(r)?, idx: Sealed::decode(r)? }).is_some() {
                return None;
            }
        }
        let mut loose = BTreeMap::new();
        for _ in 0..r.count_bounded(fmt.oid_len() + 1)? {
            if loose.insert(r.oid(fmt)?, Sealed::decode(r)?).is_some() {
                return None;
            }
        }
        Some(Self { midx, packs, loose, cutoff: Cutoff::decode(r)? })
    }
}

/// Looks up whether everything that was read is in the files that the checkpoint is bound to. For
/// anything else it proves nothing.
enum Sources {
    /// In the indexes of all packs, which are in memory.
    Loaded(Vec<PackIndex>),
    /// In the files of the indexes, which were asked this many times.
    Sparse(usize),
    /// Something was not there.
    Uncovered,
}

impl Sources {
    /// Every object that is here more than once has to have equal copies: which one Git reads can change.
    fn validate(common: &Path, files: &StoreFiles, prior: Option<&Seal>) -> Option<Self> {
        // The first store has the loose objects, and those after it are the packs in their order.
        let mut stores = vec![Store::Loose(common.join("objects"))];
        stores.extend(files.packs.iter().map(|id| Store::Pack(index_path(common, id))));
        let read = |n: usize| PackIndex::read(&index_path(common, &files.packs[n]), files.format).ok().map(|index| (n + 1, index));
        let all_loose = || files.loose.keys().map(|&oid| (oid, 0)).collect();
        let midx_changed = !files.midx.is_empty()
            && prior.is_none_or(|old| {
                !old.midx.keys().eq(files.midx.keys())
                    || files.midx.iter().any(|(name, &fp)| old.midx.get(name).is_none_or(|s| s.fp != fp || !old.cutoff.stable(fp)))
            });
        if let Some(old) = prior
            && !midx_changed
        {
            let mut additions: Vec<(usize, GitOid)> = files.loose.keys().filter(|oid| !old.loose.contains_key(oid)).map(|&oid| (0, oid)).collect();
            let (old_packs, new_packs): (Vec<usize>, Vec<usize>) = (0..files.packs.len()).partition(|&n| old.packs.contains_key(&files.packs[n].hash));
            // Overestimate from v2 index sizes before reading any. For small
            // fetches and loose additions, don't even parse the old indexes.
            let most = |n: &usize| usize::try_from(files.packs[*n].idx_fp.size.saturating_sub(1032) / 28).unwrap_or(usize::MAX);
            let incoming = new_packs.iter().map(most).fold(additions.len(), usize::saturating_add);
            if incoming.saturating_mul(old_packs.len().max(1)) <= MAX_SPARSE_PROBES {
                let extra = new_packs.into_iter().map(read).collect::<Option<Vec<_>>>()?;
                let mut copies = Copies::among(&extra, all_loose());
                additions.extend(extra.iter().flat_map(|(store, index)| index.oids().map(|oid| (*store, oid))));
                if !additions.is_empty() {
                    for n in old_packs {
                        let mut index = open_regular_file_io(&index_path(common, &files.packs[n])).ok()?;
                        for &(store, oid) in &additions {
                            if crate::copies::PackIndex::probe_file(&mut index, &oid)? {
                                copies.add(store, oid);
                                copies.add(n + 1, oid);
                            }
                        }
                    }
                }
                return copies.compare(&stores, files.format).is_empty().then_some(Self::Sparse(0));
            }
        }
        let packs = (0..files.packs.len()).map(read).collect::<Option<Vec<_>>>()?;
        if !files.midx.is_empty() {
            let refs: Vec<(PathBuf, &PackIndex)> = files.packs.iter().zip(&packs).map(|(id, (_, idx))| (index_path(common, id), idx)).collect();
            verify_midx(&common.join("objects/pack"), &refs, files.format).ok()?;
        }
        let are_equal = Copies::among(&packs, all_loose()).compare(&stores, files.format).is_empty();
        are_equal.then(|| Self::Loaded(packs.into_iter().map(|(_, index)| index).collect()))
    }

    fn check(&mut self, common: &Path, seal: &Seal, oid: &GitOid) -> Option<()> {
        // Git knows the empty tree by heart and never reads it from a file.
        if oid.is_empty_tree() || seal.loose.contains_key(oid) {
            return Some(());
        }
        if let Self::Sparse(probes) = self {
            // A few misses use bucket probes. For a large uncached branch,
            // switch to one sequential parse, not a seek per object per pack.
            *probes += seal.packs.len();
            if *probes <= MAX_SPARSE_PROBES {
                for id in seal.pack_ids() {
                    if crate::copies::PackIndex::probe_file(&mut open_regular_file_io(&index_path(common, &id)).ok()?, oid)? {
                        return Some(());
                    }
                }
                return None;
            }
            *self = Self::Loaded(seal.pack_ids().map(|id| PackIndex::read(&index_path(common, &id), id.hash.format()).ok()).collect::<Option<_>>()?);
        }
        let Self::Loaded(packs) = self else {
            return None;
        };
        packs.iter().any(|p| p.contains(oid)).then_some(())
    }
}

pub(crate) struct Frontier {
    common: PathBuf,
    fmt: ObjectFormat,
    allow_commit_cuts: bool,
    seal: Seal,
    sources: Sources,
    changed: bool,
    /// `true` once `current()` has verified `seal_still_valid()` after all object reads completed.
    seal_checked_after_reads: bool,
    /// The state of the Notebook when the facts were recorded there.
    pub prior: Option<B3Digest>,
    pub used: bool,
    catalog: Catalog,
}

impl Frontier {
    /// Whether it can hold commits. Those of a shallow clone have no digests.
    pub(crate) const fn takes_commits(&self) -> bool {
        self.allow_commit_cuts
    }

    fn load(common: &Path, fmt: ObjectFormat) -> Option<(Seal, B3Digest, Catalog)> {
        let bytes = read_regular_file(&common.join("bolt-frontier").join("manifest"), u64::MAX, "file").ok()??;
        let (body, sum) = bytes.split_at(bytes.len().checked_sub(32)?);
        if hash_with_context(CONTEXT, body).as_slice() != sum {
            return None;
        }
        let mut r = Reader::new(body);
        if r.arr::<8>()? != *MAGIC || r.arr::<1>()? != [fmt.oid_len() as u8] {
            return None;
        }
        let seal = Seal::decode(&mut r, fmt)?;
        let state = r.arr()?;
        let catalog = Catalog::decode(&mut r, fmt)?;
        if !r.is_eof() {
            return None;
        }
        Some((seal, state, catalog))
    }

    pub(crate) fn open(repo: &GitRepo, reuse: bool) -> Option<Self> {
        if repo.has_quarantine() {
            // Verify there are no unequal duplicates between quarantined and existing objects before
            // reusing any cached facts from `common/objects`, and do not publish a seal while
            // quarantined objects remain outside `common/objects`.
            if !reuse || !repo.unequal().is_ok_and(BTreeMap::is_empty) {
                return None;
            }
            return Self::of(repo, true, false);
        }
        let frontier = Self::of(repo, reuse, true)?;
        repo.all_copies_are_equal();
        Some(frontier)
    }

    fn of(repo: &GitRepo, reuse: bool, validate_sources: bool) -> Option<Self> {
        if !cfg!(any(unix, windows)) || !super::enabled() {
            return None;
        }
        let allow_commit_cuts = !repo.has_shallow_grafts();
        let common = &repo.common_dir;
        let fmt = repo.object_format;
        let cutoff = Cutoff::capture(&common.join("objects"))?;
        let files = StoreFiles::scan(common, fmt)?;
        if reuse
            && let Some((old, state, catalog)) = Self::load(common, fmt)
            && let Some((seal, sources)) = Seal::capture(common, &files, cutoff, Some(&old), validate_sources)
        {
            // Also when nothing was added: files that had to be read this time can be trusted by their
            // timestamps next time.
            let is_same = (&seal.midx, &seal.packs, &seal.loose) == (&old.midx, &old.packs, &old.loose);
            let changed = !is_same || old.fingerprints().any(|fp| !old.cutoff.stable(fp) && cutoff.stable(fp));
            return Some(Self {
                common: common.clone(),
                fmt,
                allow_commit_cuts,
                seal,
                sources,
                changed,
                seal_checked_after_reads: false,
                prior: Some(state),
                used: false,
                catalog,
            });
        }
        let (seal, sources) = Seal::capture(common, &files, cutoff, None, validate_sources)?;
        Some(Self {
            common: common.clone(),
            fmt,
            allow_commit_cuts,
            seal,
            sources,
            changed: true,
            seal_checked_after_reads: false,
            prior: None,
            used: false,
            catalog: Catalog::default(),
        })
    }

    pub(crate) fn record_input(&mut self, oid: &GitOid) {
        self.seal_checked_after_reads = false;
        if !matches!(self.sources, Sources::Uncovered) && self.sources.check(&self.common, &self.seal, oid).is_none() {
            self.sources = Sources::Uncovered;
        }
    }

    pub(crate) fn lookup(&mut self, oid: &GitOid) -> Option<Fact> {
        let fact = self.catalog.lookup(&self.common, oid)?;
        if !self.allow_commit_cuts && matches!(fact, Fact::Commit(..)) {
            return None;
        }
        self.used = true;
        Some(fact)
    }

    /// Under the Notebook lock, never enroll packs or open pack views.
    /// A concurrent change can be checked by a fresh walk outside the lock.
    pub(crate) fn current(&mut self) -> bool {
        if !self.used {
            return true;
        }
        let ok = self.seal_still_valid();
        self.seal_checked_after_reads = ok;
        ok
    }

    /// The new loose commit must not change any earlier resolution.
    pub(crate) fn after_stamp(&mut self) -> bool {
        self.seal_checked_after_reads = false;
        let files = StoreFiles::scan(&self.common, self.fmt);
        let Some((seal, _)) = files.and_then(|files| Seal::capture(&self.common, &files, self.seal.cutoff, Some(&self.seal), true)) else {
            return false;
        };
        self.seal = seal;
        true
    }

    fn seal_still_valid(&self) -> bool {
        StoreFiles::scan(&self.common, self.fmt).is_some_and(|files| self.seal.still_same(&self.common, &files))
    }

    /// Writes it for the next hook. `state` is that of the Notebook which has recorded everything in it.
    pub(crate) fn publish(mut self, state: B3Digest, facts: Vec<(GitOid, Fact)>) -> Option<()> {
        if matches!(self.sources, Sources::Uncovered) {
            return None;
        }
        self.sources = Sources::Uncovered;
        if !facts.is_empty() {
            self.seal.witness_packs(&self.common);
        } else if !self.changed && self.prior == Some(state) {
            // Nothing to write: the on-disk manifest already reflects this seal and Notebook state.
            return Some(());
        }
        if !self.seal_checked_after_reads && !self.seal_still_valid() {
            return None;
        }
        let mut prefix = MAGIC.to_vec();
        prefix.push(self.fmt.oid_len() as u8);
        self.seal.encode(&mut prefix)?;
        prefix.extend_from_slice(&state);
        let dir = self.common.join("bolt-frontier");
        let like = self.common.join("objects");
        create_dir_like(&dir, &like).ok()?;
        self.catalog.extend(&dir, &like, facts)?;
        let mut buf = prefix;
        self.catalog.encode(&mut buf)?;
        let checksum = hash_with_context(CONTEXT, &buf);
        buf.extend_from_slice(&checksum);
        write_whole(&dir.join("manifest"), Some(&like), Durable::No, |out| out.write_all(&buf).map_err(|e| e.to_string())).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{ObjKind, TestRepo};
    use std::fs;

    /// The files of an object store with two packs, two objects of their own and a `multi-pack-index`.
    fn store() -> (TestRepo, Vec<PathBuf>) {
        let test = TestRepo::new();
        let objects = test.repo.common_dir.join("objects");
        let mut files = Vec::new();
        for text in ["one", "two"] {
            let oid = test.write(ObjKind::Blob, text.as_bytes());
            let name = test.repo.run_output_with_input(["pack-objects", "-q", objects.join("pack/pack").to_str().unwrap()], oid.to_hex().as_bytes()).unwrap();
            let name = String::from_utf8(name.stdout).unwrap();
            fs::remove_file(test.loose(&oid)).unwrap();
            files.extend(["pack", "idx"].map(|end| objects.join(format!("pack/pack-{}.{end}", name.trim()))));
        }
        for text in ["three", "four"] {
            files.push(test.loose(&test.write(ObjKind::Blob, text.as_bytes())));
        }
        files.push(objects.join("pack/multi-pack-index"));
        assert!(test.repo.run_output(["multi-pack-index", "write"]).unwrap().status.success());
        (test, files)
    }

    /// Between the look at the files and the moment when what was found out is recorded, anything can happen to them.
    #[test]
    fn every_change_of_the_files_is_seen() {
        let (test, files) = store();
        let common = &test.repo.common_dir;
        let scan = || StoreFiles::scan(common, ObjectFormat::Sha1);
        let try_seal = || Seal::capture(common, &scan().unwrap(), Cutoff::capture(&common.join("objects")).unwrap(), None, true).map(|(s, _)| s);
        let seal = || try_seal().unwrap();
        let away = common.join("away");
        let is_same = |seal: &Seal| scan().is_some_and(|files| seal.still_same(common, &files));
        // Without the two files of a pack, without one object, or without that other file.
        for (i, group) in [&files[..2], &files[4..5], &files[6..]].into_iter().enumerate() {
            let whole = seal();
            assert!(is_same(&whole));
            fs::create_dir(&away).unwrap();
            let moved: Vec<PathBuf> = group.iter().map(|file| away.join(file.file_name().unwrap())).collect();
            group.iter().zip(&moved).for_each(|(file, to)| fs::rename(file, to).unwrap());
            assert!(!is_same(&whole), "gone: {group:?}");
            if i == 0 {
                // `multi-pack-index` still names the removed pack, so no new seal may trust it.
                assert!(try_seal().is_none());
            } else {
                let less = seal();
                group.iter().zip(&moved).for_each(|(file, to)| fs::rename(to, file).unwrap());
                assert!(!is_same(&less), "new: {group:?}");
                fs::remove_dir(&away).unwrap();
                continue;
            }
            group.iter().zip(&moved).for_each(|(file, to)| fs::rename(to, file).unwrap());
            fs::remove_dir(&away).unwrap();
        }
        // In the same tick of the clock, only the bytes show it.
        let mut raced = Seal::capture(common, &scan().unwrap(), Cutoff { device: 0, nanos: 0 }, None, true).unwrap().0;
        assert!(is_same(&raced));
        raced.loose.values_mut().next().unwrap().digest = Some([7; 32]);
        assert!(!is_same(&raced));
        for file in &files {
            let whole = seal();
            let content = fs::read(file).unwrap();
            fs::remove_file(file).unwrap();
            fs::write(file, [&content[..], b"x"].concat()).unwrap();
            assert!(!is_same(&whole), "changed: {}", file.display());
            fs::remove_file(file).unwrap();
            fs::write(file, content).unwrap();
        }
    }

    /// A file can be changed twice within one tick of the clock, and then its timestamps say nothing.
    #[test]
    fn timestamps_are_only_believed_when_they_are_old_enough() {
        let (test, files) = store();
        let now = FileFingerprint::from_regular_file(&files[0]).unwrap();
        let mut no_limit = u64::MAX;
        let read = witness(&files[0], now, &mut no_limit);
        let later = Cutoff { device: now.dev, nanos: i64::MAX };
        for (since, is_read) in [(Cutoff { nanos: 0, ..later }, true), (later, cfg!(not(unix)))] {
            let mut still = |sealed: Sealed| sealed.still(&files[0], now, since, &mut no_limit).is_some();
            assert_eq!(still(Sealed { fp: now, digest: Some([7; 32]) }), !is_read);
            assert!(still(Sealed { fp: now, digest: read }));
            // With another timestamp, the bytes decide.
            let before = FileFingerprint { mtime_sec: now.mtime_sec - 9, ..now };
            assert!(still(Sealed { fp: before, digest: read }) && !still(Sealed { fp: before, digest: Some([7; 32]) }));
        }
        drop(test);
    }

    #[cfg(unix)]
    #[test]
    fn witness_refuses_symlinks_and_fifos_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = crate::fsutil::TempDir::create("frontier-witness-regular").unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"hello").unwrap();
        let fp = FileFingerprint::from_regular_file(&target).unwrap();

        // Baseline: regular file witnesses cleanly.
        let mut budget = u64::MAX;
        assert!(witness(&target, fp, &mut budget).is_some());

        // 1. Symlink pointing at the exact same file fails closed (`None`).
        let link = dir.path().join("link");
        symlink(&target, &link).unwrap();
        let mut budget = u64::MAX;
        assert!(witness(&link, fp, &mut budget).is_none(), "witness must not follow symlinks");

        // 2. FIFO fails immediately (`None`) without blocking.
        let fifo = dir.path().join("fifo");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        let (tx, rx) = mpsc::channel();
        let p = fifo.clone();
        std::thread::spawn(move || {
            let mut b = u64::MAX;
            let _ = tx.send(witness(&p, fp, &mut b));
        });
        assert!(rx.recv_timeout(Duration::from_secs(5)).expect("witness blocked on a FIFO").is_none());
    }

    /// Even with a warm sealed frontier on `objects/`, a quarantined object colliding under an
    /// existing ID must prevent frontier reuse and be detected by `repo.unequal()`.
    #[test]
    fn quarantined_duplicate_object_is_caught_even_with_warm_frontier() {
        let (mut test, _) = store();
        let common = test.repo.common_dir.clone();
        let first_hex = test.repo.write_object(crate::git::ObjKind::Blob, b"honest-blob").unwrap().to_hex();
        let other_hex = test.repo.write_object(crate::git::ObjKind::Blob, b"evil-blob").unwrap().to_hex();
        // Publish a warm frontier over `.git/objects`.
        let frontier = Frontier::open(&test.repo, false).expect("initial frontier");
        assert!(frontier.publish([1; 32], Vec::new()).is_some());

        // Plant a different loose object under `first_hex` inside a fetch quarantine dir.
        let q = crate::fsutil::TempDir::create_in(&common, "fetch-quarantine").unwrap();
        let src_evil = common.join("objects").join(&other_hex[..2]).join(&other_hex[2..]);
        let dst_sub = q.path().join(&first_hex[..2]);
        fs::create_dir_all(&dst_sub).unwrap();
        fs::copy(&src_evil, dst_sub.join(&first_hex[2..])).unwrap();

        test.repo.set_quarantine(Some(q.path().to_path_buf()));
        assert!(Frontier::open(&test.repo, true).is_none(), "warm frontier must not reuse across quarantined unequal duplicate");
        let unequal = test.repo.unequal().expect("unequal scan");
        assert!(!unequal.is_empty(), "quarantined duplicate object must be reported as unequal");
    }
}
