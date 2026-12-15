//! Disposable, hook-only proofs of two independent facts: a previously
//! checked object graph still resolves to the same bytes, and the selected
//! Notebook still covers it. Neither a branch name nor an old Git ID alone
//! qualifies. Any uncertainty discards the acceleration, not the checks.
use super::catalog::Catalog;
use super::copies::Copies;
use super::{Fact, FileFingerprint, MAX_PACKS, ObjectIndex, PackIdentity, PackInfo, Reader, StoreFiles, index_path, is_real_dir, put_u32_count};
use crate::canonical::{B3Digest, hash_with_context_key};
use crate::git::{GitOid, GitRepo, ObjectFormat};
use crate::notebook::{atomic_write_new_file, ensure_private_dir, read_bounded_regular_bytes_opt};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"GBFR\0\0\0\x01";
const CONTEXT: &str = "git-bolt verified frontier v1";
const MAX_MANIFEST: u64 = 3 << 20;
// A changed timestamp never suffices for reuse. Cap the cost of optional
// byte witnesses for Git's freshening of already existing packed objects.
const MAX_PACK_WITNESS_BYTES: u64 = 8 << 30;
const MAX_LOOSE: usize = 16_384;
const MAX_RECENT_BYTES: u64 = 32 << 20;
const MAX_SPARSE_PROBES: usize = 256;

/// A file is racy until *both* timestamps strictly precede this boundary.
/// Never use the process clock's finer precision than a whole second. On
/// Unix a later ctime already issued by the same filesystem (e.g. for the
/// directory entry of the last shard renamed) also proves a tick elapsed.
/// Ties, other devices and Windows still require a byte comparison. Save
/// the original boundary: aging alone cannot excuse a comparison later.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Cutoff {
    device: u64,
    nanos: i64,
}

impl Cutoff {
    const BILLION: i64 = 1_000_000_000;

    pub(crate) fn capture(dir: &Path) -> Option<Self> {
        #[cfg(unix)]
        let (device, seconds, tick) = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(dir).ok()?;
            (meta.dev(), meta.ctime(), meta.ctime_nsec())
        };
        #[cfg(not(unix))]
        let (device, seconds, tick) = {
            let _ = dir;
            (0, 0, 0)
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        let sec = i64::try_from(now.as_secs()).ok()?;
        let fraction = if seconds == sec && (0..=i64::from(now.subsec_nanos())).contains(&tick) { tick } else { 0 };
        Some(Self { device, nanos: sec.checked_mul(Self::BILLION)?.checked_add(fraction)? })
    }

    pub(crate) fn stable(self, fp: FileFingerprint) -> bool {
        fp.dev == self.device && fp.stable_before((self.nanos / Self::BILLION, self.nanos % Self::BILLION))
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
}

// Check one bucket in an unchanged, previously validated pack index. A
// short read is neither a proof of absence nor a proof of membership.
fn pack_contains(file: &mut File, oid: &GitOid) -> Option<bool> {
    let b = u64::from(oid.as_bytes()[0]);
    let mut word = [0; 4];
    let mut bound = |bucket: u64| {
        file.seek(SeekFrom::Start(8 + 4 * bucket)).ok()?;
        file.read_exact(&mut word).ok()?;
        Some(u64::from(u32::from_be_bytes(word)))
    };
    let mut lo = if b == 0 { 0 } else { bound(b - 1)? };
    let mut hi = bound(b)?;
    if lo > hi {
        return None;
    }
    let mut bytes = [0; 32];
    let key = &mut bytes[..oid.as_bytes().len()];
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        file.seek(SeekFrom::Start(1032 + mid * key.len() as u64)).ok()?;
        file.read_exact(key).ok()?;
        match (*key).cmp(oid.as_bytes()) {
            std::cmp::Ordering::Equal => return Some(true),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Some(false)
}

/// Git may freshen an object or pack. Compare the bytes, never just the
/// filename, size or Git hash. Also used for racy Notebook shards. Stream
/// through a fixed-size buffer even when a file consumes the entire budget.
pub(crate) fn witness(path: &Path, fp: FileFingerprint, budget: &mut u64) -> Option<B3Digest> {
    use blake3_servil_core::{Mode, convenience::Hasher, initialize};
    *budget = budget.checked_sub(fp.size)?;
    if FileFingerprint::from_regular_file(path) != Some(fp) {
        return None;
    }
    let file = File::open(path).ok()?;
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
        if seen > fp.size {
            return None;
        }
        h.update(&buf[..n]);
    }
    if seen != fp.size || FileFingerprint::from_regular_file(path) != Some(fp) {
        return None;
    }
    Some(*h.finalize().as_bytes())
}

/// A multi-pack-index also participates in Git's choice of pack and
/// offset. Bind both the single-file and the incremental chain layouts.
/// As for .idx, Git publishes these files by replacement, not in-place edit.
fn pack_mapping(common: &Path) -> Option<B3Digest> {
    let dir = common.join("objects/pack");
    let flat = dir.join("multi-pack-index");
    let chain = dir.join("multi-pack-index.d");
    let has_flat = flat.try_exists().ok()?;
    let mut bytes = vec![u8::from(has_flat)];
    if has_flat {
        FileFingerprint::from_regular_file(&flat)?.encode(&mut bytes);
    }
    if chain.try_exists().ok()? {
        if !is_real_dir(&chain) {
            return None;
        }
        let mut files = BTreeMap::new();
        for file in fs::read_dir(chain).ok()? {
            let entry = file.ok()?;
            if files.len() >= MAX_PACKS + 1 {
                return None;
            }
            files.insert(entry.file_name(), FileFingerprint::from_regular_file(&entry.path())?);
        }
        for (name, fp) in files {
            let b = name.as_encoded_bytes();
            put_u32_count(&mut bytes, b.len())?;
            bytes.extend_from_slice(b);
            fp.encode(&mut bytes);
        }
    }
    Some(hash_with_context_key("git-bolt pack mapping v1", &bytes))
}

fn loose_path(common: &Path, oid: &GitOid) -> PathBuf {
    let hex = oid.to_hex();
    common.join("objects").join(&hex[..2]).join(&hex[2..])
}

/// A conservative superset of all the dependencies of every fact. Every
/// existing member must survive, even when a new ref points elsewhere.
struct Seal {
    mapping: B3Digest,
    packs: Vec<(PackIdentity, Option<B3Digest>)>,
    loose: BTreeMap<GitOid, (FileFingerprint, Option<B3Digest>)>,
    cutoff: Cutoff,
}

impl Seal {
    fn capture(common: &Path, files: &StoreFiles, cutoff: Cutoff, old: Option<&Seal>) -> Option<(Self, Sources)> {
        let mapping = pack_mapping(common)?;
        if let Some(prior) = old
            && (mapping != prior.mapping
                || prior.packs.iter().any(|(p, _)| !files.packs.iter().any(|live| live.hash == p.hash && live.idx_fp == p.idx_fp))
                || prior.loose.keys().any(|k| !files.loose.contains_key(k)))
        {
            return None;
        }
        let sources = Sources::validate(common, files, old)?;
        let mut packs = Vec::new();
        let mut pack_budget = MAX_PACK_WITNESS_BYTES;
        for &id in &files.packs {
            let prev = old.and_then(|s| s.packs.iter().find(|(p, _)| p.hash == id.hash));
            let digest = match prev {
                Some((p, d)) if *p == id => *d,
                _ => {
                    let fresh = witness(&index_path(common, &id).with_extension("pack"), id.pack_fp, &mut pack_budget);
                    if let Some((_, d)) = prev
                        && (fresh.is_none() || fresh != *d)
                    {
                        return None;
                    }
                    fresh
                }
            };
            packs.push((id, digest));
        }
        let mut budget = MAX_RECENT_BYTES;
        let mut loose = BTreeMap::new();
        for (&oid, &fp) in &files.loose {
            let prev = old.and_then(|s| s.loose.get(&oid).map(|item| (s.cutoff, *item)));
            let digest = match prev {
                Some((t, (p, d))) if fp == p && t.stable(fp) => d,
                _ => {
                    let fresh = witness(&loose_path(common, &oid), fp, &mut budget);
                    if let Some((_, (_, d))) = prev
                        && (fresh.is_none() || fresh != d)
                    {
                        return None;
                    }
                    fresh
                }
            };
            if digest.is_none() && !cutoff.stable(fp) {
                return None;
            }
            loose.insert(oid, (fp, digest));
        }
        Some((Self { mapping, packs, loose, cutoff }, sources))
    }

    fn still_same(&self, common: &Path, files: &StoreFiles) -> bool {
        let mut budget = MAX_RECENT_BYTES;
        pack_mapping(common) == Some(self.mapping)
            && self.packs.iter().map(|(p, _)| p).eq(&files.packs)
            && files.loose.len() == self.loose.len()
            && self.loose.iter().all(|(oid, &(fp, digest))| {
                files.loose.get(oid) == Some(&fp)
                    && (self.cutoff.stable(fp) || (digest.is_some() && witness(&loose_path(common, oid), fp, &mut budget) == digest))
            })
    }

    fn encode(&self, buf: &mut Vec<u8>) -> Option<()> {
        buf.extend_from_slice(&self.mapping);
        put_u32_count(buf, self.packs.len())?;
        for (id, d) in &self.packs {
            id.encode(buf);
            write_digest(buf, d);
        }
        put_u32_count(buf, self.loose.len())?;
        for (oid, (fp, d)) in &self.loose {
            buf.extend_from_slice(oid.as_bytes());
            fp.encode(buf);
            write_digest(buf, d);
        }
        self.cutoff.encode(buf);
        Some(())
    }

    fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        let mapping = r.arr()?;
        let mut packs = Vec::new();
        for _ in 0..r.count(MAX_PACKS)? {
            packs.push((PackIdentity::decode(r, fmt)?, read_digest(r)?));
        }
        if !packs.is_sorted_by(|a, b| a.0.hash < b.0.hash) {
            return None;
        }
        let mut loose = BTreeMap::new();
        for _ in 0..r.count(MAX_LOOSE)? {
            if loose.insert(r.oid(fmt)?, (FileFingerprint::decode(r)?, read_digest(r)?)).is_some() {
                return None;
            }
        }
        Some(Self { mapping, packs, loose, cutoff: Cutoff::decode(r)? })
    }
}
fn write_digest(out: &mut Vec<u8>, d: &Option<B3Digest>) {
    out.push(u8::from(d.is_some()));
    if let Some(d) = d {
        out.extend_from_slice(d);
    }
}
fn read_digest(r: &mut Reader<'_>) -> Option<Option<B3Digest>> {
    match r.arr::<1>()?[0] {
        0 => Some(None),
        1 => Some(Some(r.arr()?)),
        _ => None,
    }
}

// Certify *every* new graph input, including trees with gitlink overlays
// which aren't themselves memoized. Git can supply e.g. its empty tree
// without a backing object. That is fine for a raw walk, not a checkpoint.
enum Sources {
    Loaded(Vec<PackInfo>),
    Sparse(usize),
    Uncovered,
}

impl Sources {
    fn validate(common: &Path, files: &StoreFiles, prior: Option<&Seal>) -> Option<Self> {
        let mut copies = Copies::default();
        if let Some(old) = prior {
            let mut additions: Vec<_> = files.loose.keys().filter(|k| !old.loose.contains_key(k)).copied().collect();
            let new = files.packs.iter().filter(|id| !old.packs.iter().any(|(p, _)| p.hash == id.hash));
            // Overestimate from v2 index sizes before reading any. For small
            // fetches and loose additions, don't even parse the old indexes.
            let incoming: usize = new.clone().map(|id| (id.idx_fp.size.saturating_sub(1032) / 28) as usize).sum();
            if (incoming + additions.len()).saturating_mul(old.packs.len()) <= MAX_SPARSE_PROBES && incoming <= MAX_SPARSE_PROBES {
                let extra = new.map(|id| PackInfo::parse_v2(*id, &index_path(common, id))).collect::<Option<Vec<_>>>()?;
                // New packs must be disjoint from one another and ALL loose
                // objects on this shortcut. For a repeated packed name (as in
                // a thin fetch), compare every copy before using the old cut.
                if !extra.is_empty() && !ObjectIndex::check_disjoint(&extra, &files.loose) {
                    return None;
                }
                additions.extend(extra.iter().flat_map(|p| p.oids.iter()));
                if !additions.is_empty() {
                    for (pack, _) in &old.packs {
                        let mut index = File::open(index_path(common, pack)).ok()?;
                        for oid in &additions {
                            if pack_contains(&mut index, oid)? {
                                // A loose addition has no new owning pack: miss.
                                let owner = extra.iter().find(|p| p.contains(oid))?;
                                if !copies.add(pack.hash, owner.id.hash, *oid) {
                                    return None;
                                }
                            }
                        }
                    }
                }
                copies.verify(common)?;
                return Some(Self::Sparse(0));
            }
        }
        let index = files.validated_packs(common)?;
        if !ObjectIndex::check_locations(&index, &files.loose, |a, b, oid| copies.add(a, b, oid)) {
            return None;
        }
        copies.verify(common)?;
        Some(Self::Loaded(index))
    }

    fn check(&mut self, common: &Path, seal: &Seal, oid: &GitOid) -> Option<()> {
        if seal.loose.contains_key(oid) {
            return Some(());
        }
        if let Self::Sparse(probes) = self {
            // A few misses use bucket probes. For a large uncached branch,
            // switch to one sequential parse, not a seek per object per pack.
            *probes += seal.packs.len();
            if *probes <= MAX_SPARSE_PROBES {
                for (p, _) in &seal.packs {
                    if pack_contains(&mut File::open(index_path(common, p)).ok()?, oid)? {
                        return Some(());
                    }
                }
                return None;
            }
            *self = Self::Loaded(seal.packs.iter().map(|(id, _)| PackInfo::parse_v2(*id, &index_path(common, id))).collect::<Option<_>>()?);
        }
        let Self::Loaded(packs) = self else {
            return None;
        };
        packs.iter().any(|p| p.contains(oid)).then_some(())
    }
}

fn store(common: &Path, fmt: ObjectFormat) -> Option<StoreFiles> {
    // No certificates across shallow boundaries, even when the shallow
    // file appeared after GitRepo was opened. StoreFiles also checks redirects.
    if common.join("shallow").try_exists().ok()? {
        return None;
    }
    StoreFiles::scan(common, fmt, MAX_LOOSE)
}

/// A digest of the Notebook's physical state, never a substitute for
/// validating Git storage. The cutoff is used for recent-file rechecks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Mark {
    pub cutoff: Cutoff,
    pub digest: B3Digest,
}

impl Mark {
    pub(crate) const SIZE: usize = 16 + 32;
    pub(crate) fn encode(self, out: &mut Vec<u8>) {
        self.cutoff.encode(out);
        out.extend_from_slice(&self.digest);
    }
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let mark = Self { cutoff: Cutoff::decode(&mut r)?, digest: r.arr()? };
        r.is_eof().then_some(mark)
    }
}

pub(crate) struct Frontier {
    common: PathBuf,
    fmt: ObjectFormat,
    seal: Seal,
    sources: Sources,
    changed: bool,
    pub prior: Option<Mark>,
    catalog: Catalog,
    new_loose: HashSet<GitOid>,
}

impl Frontier {
    fn identity(common: &Path, fmt: ObjectFormat) -> Option<B3Digest> {
        let mut key = vec![fmt.oid_len() as u8];
        key.extend_from_slice(common.canonicalize().ok()?.as_os_str().as_encoded_bytes());
        Some(hash_with_context_key("git-bolt frontier repository v1", &key))
    }

    fn load(common: &Path, fmt: ObjectFormat) -> Option<(Seal, Mark, Catalog)> {
        if !super::enabled() {
            return None;
        }
        let dir = common.join("bolt-frontier");
        if !is_real_dir(&dir) {
            return None;
        }
        let bytes = read_bounded_regular_bytes_opt(&dir.join("manifest"), MAX_MANIFEST, "frontier").ok()??;
        let (body, sum) = bytes.split_at(bytes.len().checked_sub(32)?);
        if hash_with_context_key(CONTEXT, body).as_slice() != sum {
            return None;
        }
        let mut r = Reader::new(body);
        if r.arr::<8>()? != *MAGIC || r.arr::<32>()? != Self::identity(common, fmt)? {
            return None;
        }
        let seal = Seal::decode(&mut r, fmt)?;
        let mark = Mark::decode(&r.arr::<{ Mark::SIZE }>()?)?;
        let catalog = Catalog::decode(&mut r, fmt)?;
        if !r.is_eof() {
            return None;
        }
        Some((seal, mark, catalog))
    }

    /// A stamping hook only needs an existing, validated catalog. Never
    /// build a cold snapshot, only to throw it away before falling back.
    pub(crate) fn for_stamp(repo: &GitRepo) -> Option<Self> {
        let loaded = Self::load(&repo.common_dir, repo.object_format)?;
        Self::open(repo, Some(loaded), false).filter(|f| f.seal.loose.len() < MAX_LOOSE)
    }

    pub(crate) fn for_notebook(repo: &GitRepo, reuse: bool) -> Option<Self> {
        let prior = if reuse { Self::load(&repo.common_dir, repo.object_format) } else { None };
        Self::open(repo, prior, true)
    }

    fn open(repo: &GitRepo, prior: Option<(Seal, Mark, Catalog)>, allow_new: bool) -> Option<Self> {
        if repo.has_shallow_grafts() || !cfg!(any(unix, windows)) {
            return None;
        }
        let common = &repo.common_dir;
        let fmt = repo.object_format;
        let cutoff = Cutoff::capture(&common.join("objects"))?;
        let files = store(common, fmt)?;
        if let Some((old, mark, catalog)) = prior
            && let Some((seal, sources)) = Seal::capture(common, &files, cutoff, Some(&old))
        {
            let new_loose = files.loose.keys().filter(|k| !old.loose.contains_key(k)).copied().collect();
            let changed = seal.packs != old.packs
                || seal.loose != old.loose
                || (cutoff != old.cutoff && old.loose.values().any(|(p, _)| !old.cutoff.stable(*p) && cutoff.stable(*p)));
            return Some(Self { common: common.clone(), fmt, seal, sources, changed, prior: Some(mark), catalog, new_loose });
        }
        if !allow_new {
            return None;
        }
        let (seal, sources) = Seal::capture(common, &files, cutoff, None)?;
        Some(Self { common: common.clone(), fmt, seal, sources, changed: true, prior: None, catalog: Catalog::default(), new_loose: HashSet::new() })
    }

    pub(crate) fn record_input(&mut self, oid: &GitOid) {
        if !matches!(self.sources, Sources::Uncovered) && self.sources.check(&self.common, &self.seal, oid).is_none() {
            self.sources = Sources::Uncovered;
        }
    }

    pub(crate) fn lookup(&mut self, oid: &GitOid) -> Option<Fact> {
        if self.prior.is_none() || oid.format() != self.fmt || self.new_loose.contains(oid) {
            return None;
        }
        self.catalog.lookup(&self.common, oid)
    }

    /// Under the Notebook lock, never enroll packs or open pack views.
    /// A concurrent change can be checked by a fresh walk outside the lock.
    pub(crate) fn current(&self) -> bool {
        store(&self.common, self.fmt).is_some_and(|files| self.seal.still_same(&self.common, &files))
    }

    /// Another writer (or our own stamping hook) may have added unrelated
    /// objects. Accept only if they cannot affect any earlier resolution.
    /// Publishing is stricter: the exact snapshot must still be present.
    pub(crate) fn still_covered(&self) -> bool {
        store(&self.common, self.fmt)
            .is_some_and(|s| self.seal.still_same(&self.common, &s) || Seal::capture(&self.common, &s, self.seal.cutoff, Some(&self.seal)).is_some())
    }

    pub(crate) fn publish(mut self, book: Mark, facts: impl Iterator<Item = (GitOid, Fact)>) -> Option<()> {
        if matches!(self.sources, Sources::Uncovered) {
            return None;
        }
        drop(self.sources);
        let mut facts = facts.peekable();
        if !self.changed && self.prior == Some(book) && facts.peek().is_none() {
            return Some(());
        }
        let dir = self.common.join("bolt-frontier");
        if dir.try_exists().ok()? && !is_real_dir(&dir) {
            return None;
        }
        ensure_private_dir(&dir).ok()?;
        self.catalog.extend(&dir, facts)?;
        let mut buf = MAGIC.to_vec();
        buf.extend_from_slice(&Self::identity(&self.common, self.fmt)?);
        self.seal.encode(&mut buf)?;
        book.encode(&mut buf);
        self.catalog.encode(&mut buf)?;
        let checksum = hash_with_context_key(CONTEXT, &buf);
        buf.extend_from_slice(&checksum);
        if buf.len() as u64 > MAX_MANIFEST || !self.seal.still_same(&self.common, &store(&self.common, self.fmt)?) {
            return None;
        }
        atomic_write_new_file(&dir.join("manifest"), false, |w| w.write_all(&buf).map_err(|e| e.to_string())).ok()
    }
}
