//! Pack- and loose-file-bound local digest cache (`<common_dir>/bolt-cache`).
//!
//! Used ONLY by hook paths (`add_blake3_headers_to_commit` and `verify_ref_batch`), never by
//! explicit audit/inspection commands (`git bolt fsck`, `git bolt check`, `git bolt id`,
//! `git bolt coverage`), and disabled whenever `GIT_BOLT_NO_CACHE=1`.
//!
//! Security invariants:
//! 1. **Immutable-storage binding:** every cached blob digest is bound to either a specific
//!    `.pack`+`.idx` pair (`pack_hash` + both files' `(dev, ino, size, mtime, ctime)`) or a
//!    specific loose object's `(dev, ino, size, mtime, ctime)`. Any newly fetched packfile or
//!    pruned-and-recreated loose object is a guaranteed cache miss.
//! 2. **Ambiguity fails closed:** if an OID exists in more than one place (two packs, or both
//!    loose and packed), `locate` returns `ObjectLocation::Ambiguous` (guaranteed cache miss).
//! 3. **Whole-store disjointness for composites:** cached plain trees and verified carrying
//!    commits are used ONLY when every pack in `objects/pack/` is pairwise disjoint and disjoint
//!    from all loose objects, AND every pack in the entry's dependency set still matches its
//!    recorded fingerprint.
//! 4. **Commit-on-success only:** `persist()` is called strictly after a hook operation succeeds;
//!    rejected fetches or failing commits never write to `.git/bolt-cache`.
//! 5. **Fail-safe I/O:** corrupt, truncated, wrong-version, bad-checksum, or unreadable cache
//!    files are silently ignored (falling back to raw-byte hashing), and write failures never
//!    abort a hook.

use crate::canonical::B3Digest;
use crate::git::Oid;
use crate::hex::decode_lower_hex;
use blake3_servil_core::throughput::context_key;
use blake3_servil_core::{Mode, convenience, initialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_MAGIC: &[u8; 8] = b"GBC1\0\0\0\x01";
const CTX_LOCAL_CACHE: &str = "git-bolt 2026-12-01 local-cache-v1";
const MAX_CACHE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IDX_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_TOTAL_IDX_BYTES: usize = 128 * 1024 * 1024;
const MAX_PACKS: usize = 256;
const MAX_LOOSE_SCAN: usize = 200_000;
const MAX_OVERLAP_PROBES: usize = 2_000_000;
const MAX_CACHE_ENTRIES: usize = 500_000;
const MAX_PACK_DEPS_PER_ENTRY: usize = 256;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Regular-file identity fingerprint bound to device, inode, size, and nanosecond timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl FileFingerprint {
    const BYTE_LEN: usize = 56;

    #[cfg(unix)]
    fn from_regular_file(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }

    #[cfg(not(unix))]
    fn from_regular_file(_path: &Path) -> Option<Self> {
        None
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.dev.to_le_bytes());
        out.extend_from_slice(&self.ino.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.mtime_sec.to_le_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.ctime_sec.to_le_bytes());
        out.extend_from_slice(&self.ctime_nsec.to_le_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self { dev: r.u64()?, ino: r.u64()?, size: r.u64()?, mtime_sec: r.i64()?, mtime_nsec: r.i64()?, ctime_sec: r.i64()?, ctime_nsec: r.i64()? })
    }
}

/// Unique live storage location of an object inside `common_dir/objects/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectLocation {
    UniquePack(u32),
    UniqueLoose(FileFingerprint),
    Ambiguous,
    Missing,
}

/// Sorted, deduplicated set of live pack indices on which a composite digest depends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackDeps(pub Vec<u32>);

impl PackDeps {
    pub fn single(pack_idx: u32) -> Self {
        Self(vec![pack_idx])
    }

    pub fn merge_in(&mut self, other: &Self) {
        if other.0.is_empty() {
            return;
        }
        let mut set: BTreeSet<u32> = self.0.iter().copied().collect();
        set.extend(other.0.iter().copied());
        self.0 = set.into_iter().collect();
    }
}

/// Merge two optional pack-only dependency sets (`None` taints the result as non-pack-only).
pub fn merge_pack_deps(a: Option<PackDeps>, b: Option<&PackDeps>) -> Option<PackDeps> {
    let mut out = a?;
    out.merge_in(b?);
    Some(out)
}

#[derive(Debug)]
struct PackInfo {
    pack_hash: Oid,
    pack_fp: FileFingerprint,
    idx_fp: FileFingerprint,
    fanout: [u32; 256],
    /// Contiguous sorted table of `object_count * 20` SHA-1 object IDs.
    oids: Vec<u8>,
}

impl PackInfo {
    fn object_count(&self) -> usize {
        usize::try_from(self.fanout[255]).unwrap_or(0)
    }

    fn oid_at(&self, idx: usize) -> &[u8; 20] {
        let start = idx * 20;
        self.oids[start..start + 20].try_into().unwrap()
    }

    fn contains(&self, oid: &Oid) -> bool {
        let b = usize::from(oid[0]);
        let lo = if b == 0 { 0 } else { usize::try_from(self.fanout[b - 1]).unwrap_or(0) };
        let hi = usize::try_from(self.fanout[b]).unwrap_or(0);
        if lo >= hi {
            return false;
        }
        let mut left = lo;
        let mut right = hi;
        while left < right {
            let mid = left + (right - left) / 2;
            let entry = self.oid_at(mid);
            match entry.cmp(oid) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => left = mid + 1,
                std::cmp::Ordering::Greater => right = mid,
            }
        }
        false
    }

    /// Strictly parse a Git pack `.idx` v2 file and verify its header, fanout table,
    /// sorted OID table, bucket prefixes, size alignment, and trailing pack checksum.
    fn parse_v2(pack_hash: Oid, pack_fp: FileFingerprint, idx_path: &Path) -> Option<Self> {
        let idx_fp = FileFingerprint::from_regular_file(idx_path)?;
        let len = usize::try_from(idx_fp.size).ok()?;
        if !(1072..=MAX_IDX_FILE_BYTES).contains(&len) {
            return None;
        }
        let bytes = fs::read(idx_path).ok()?;
        if bytes.len() != len {
            return None;
        }
        if &bytes[0..4] != b"\xfftOc" || u32::from_be_bytes(bytes[4..8].try_into().ok()?) != 2 {
            return None;
        }
        let mut fanout = [0u32; 256];
        let mut prev_count = 0u32;
        for (i, slot) in fanout.iter_mut().enumerate() {
            let off = 8 + i * 4;
            let val = u32::from_be_bytes(bytes[off..off + 4].try_into().ok()?);
            if val < prev_count {
                return None;
            }
            *slot = val;
            prev_count = val;
        }
        let n = usize::try_from(fanout[255]).ok()?;
        let oid_bytes_len = n.checked_mul(20)?;
        let min_len = 1072usize.checked_add(n.checked_mul(28)?)?;
        if len < min_len || !(len - min_len).is_multiple_of(8) {
            return None;
        }
        // Trailing 40 bytes: 20-byte pack checksum + 20-byte idx checksum.
        let idx_pack_checksum = &bytes[len - 40..len - 20];
        if idx_pack_checksum != pack_hash.as_slice() {
            return None;
        }
        let oid_slice = &bytes[1032..1032 + oid_bytes_len];
        // Verify every fanout bucket's first byte and strict ascending OID order so binary
        // search is guaranteed sound even on a malformed `.idx`.
        let mut start = 0usize;
        for (b, &end_u32) in fanout.iter().enumerate() {
            let end = usize::try_from(end_u32).ok()?;
            let b_u8 = u8::try_from(b).ok()?;
            let mut prev_oid: Option<&[u8]> = None;
            for i in start..end {
                let cur = &oid_slice[i * 20..(i + 1) * 20];
                if cur[0] != b_u8 {
                    return None;
                }
                if let Some(prev) = prev_oid
                    && prev >= cur
                {
                    return None;
                }
                prev_oid = Some(cur);
            }
            start = end;
        }
        Some(Self { pack_hash, pack_fp, idx_fp, fanout, oids: oid_slice.to_vec() })
    }
}

/// Snapshot of `common_dir/objects/` (packs + loose files) taken once at hook startup.
#[derive(Debug)]
struct ObjectIndex {
    packs: Vec<PackInfo>,
    pack_by_hash: HashMap<Oid, u32>,
    loose: HashMap<Oid, FileFingerprint>,
    /// Wall-clock second at scan start (racy-git smudge boundary for loose files).
    scan_started_sec: i64,
    /// True iff EVERY object in every pack and loose file has a globally unique OID across
    /// the entire snapshot (no duplicate OIDs between packs or between loose and packed).
    store_is_disjoint: bool,
}

fn has_active_alternates(objects_dir: &Path) -> bool {
    let alt_path = objects_dir.join("info").join("alternates");
    if !alt_path.exists() {
        return false;
    }
    match fs::read_to_string(&alt_path) {
        Ok(text) => text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        }),
        // Fail closed if alternates file exists but cannot be read.
        Err(_) => true,
    }
}

fn has_active_grafts(common_dir: &Path) -> bool {
    let grafts_path = common_dir.join("info").join("grafts");
    if !grafts_path.exists() {
        return false;
    }
    match fs::read_to_string(&grafts_path) {
        Ok(text) => text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        }),
        // Fail closed if legacy grafts file exists but cannot be read.
        Err(_) => true,
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn parse_pack_stem(name: &str, suffix: &str) -> Option<Oid> {
    let stem = name.strip_prefix("pack-")?.strip_suffix(suffix)?;
    decode_lower_hex::<20>(stem).ok()
}

impl ObjectIndex {
    fn scan(common_dir: &Path) -> Option<Self> {
        if env::var("GIT_BOLT_NO_CACHE").as_deref() == Ok("1") {
            return None;
        }
        if env::var_os("GIT_OBJECT_DIRECTORY").is_some_and(|v| !v.is_empty()) || env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some_and(|v| !v.is_empty())
        {
            return None;
        }
        let scan_started_sec = SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok())?;
        let objects_dir = common_dir.join("objects");
        if !is_real_dir(&objects_dir) || has_active_alternates(&objects_dir) || has_active_grafts(common_dir) {
            return None;
        }

        // 1. Scan `objects/pack/`: every `.pack` and `.idx` must pair 1-to-1 and parse as v2.
        let mut pack_paths: BTreeMap<Oid, PathBuf> = BTreeMap::new();
        let mut idx_paths: BTreeMap<Oid, PathBuf> = BTreeMap::new();
        let pack_dir = objects_dir.join("pack");
        if pack_dir.exists() {
            if !is_real_dir(&pack_dir) {
                return None;
            }
            let entries = fs::read_dir(&pack_dir).ok()?;
            for entry in entries {
                let entry = entry.ok()?;
                let fname = entry.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if name.ends_with(".pack") {
                    let hash = parse_pack_stem(name, ".pack")?;
                    pack_paths.insert(hash, entry.path());
                } else if name.ends_with(".idx") {
                    let hash = parse_pack_stem(name, ".idx")?;
                    idx_paths.insert(hash, entry.path());
                }
            }
        }
        if pack_paths.len() != idx_paths.len() || pack_paths.len() > MAX_PACKS {
            return None;
        }
        let mut packs = Vec::with_capacity(pack_paths.len());
        let mut total_idx_bytes = 0usize;
        for (hash, pack_path) in pack_paths {
            let idx_path = idx_paths.get(&hash)?;
            let pack_fp = FileFingerprint::from_regular_file(&pack_path)?;
            let idx_meta = FileFingerprint::from_regular_file(idx_path)?;
            let idx_size = usize::try_from(idx_meta.size).ok()?;
            total_idx_bytes = total_idx_bytes.checked_add(idx_size)?;
            if total_idx_bytes > MAX_TOTAL_IDX_BYTES {
                return None;
            }
            let info = PackInfo::parse_v2(hash, pack_fp, idx_path)?;
            packs.push(info);
        }
        // Sort ascending by object count so pairwise disjointness probes the smallest packs
        // against the largest packs (microseconds when a small fetch pack joins a large base pack).
        packs.sort_by(|a, b| a.object_count().cmp(&b.object_count()).then_with(|| a.pack_hash.cmp(&b.pack_hash)));
        let mut pack_by_hash = HashMap::with_capacity(packs.len());
        for (idx, p) in packs.iter().enumerate() {
            pack_by_hash.insert(p.pack_hash, u32::try_from(idx).ok()?);
        }

        // 2. Scan loose fanout directories `objects/[0-9a-f]{2}/[0-9a-f]{38}`.
        let mut loose = HashMap::new();
        let obj_entries = fs::read_dir(&objects_dir).ok()?;
        for dir_ent in obj_entries {
            let dir_ent = dir_ent.ok()?;
            let dname = dir_ent.file_name();
            let Some(dstr) = dname.to_str() else {
                continue;
            };
            if dstr.len() != 2 || !dstr.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                continue;
            }
            let dpath = dir_ent.path();
            if !is_real_dir(&dpath) {
                return None;
            }
            let sub_entries = fs::read_dir(&dpath).ok()?;
            for file_ent in sub_entries {
                let file_ent = file_ent.ok()?;
                let fname = file_ent.file_name();
                let fstr = fname.to_str()?;
                if fstr.starts_with("tmp_obj_") {
                    continue;
                }
                if fstr.len() != 38 || !fstr.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                    continue;
                }
                if loose.len() >= MAX_LOOSE_SCAN {
                    return None;
                }
                let full_hex = format!("{dstr}{fstr}");
                let oid = decode_lower_hex::<20>(&full_hex).ok()?;
                let fp = FileFingerprint::from_regular_file(&file_ent.path())?;
                loose.insert(oid, fp);
            }
        }

        // 3. Prove whole-store disjointness (zero OIDs duplicated across packs or loose+pack).
        let store_is_disjoint = Self::check_disjoint(&packs, &loose);
        Some(Self { packs, pack_by_hash, loose, scan_started_sec, store_is_disjoint })
    }

    fn check_disjoint(packs: &[PackInfo], loose: &HashMap<Oid, FileFingerprint>) -> bool {
        let mut probes = 0usize;
        for oid in loose.keys() {
            for p in packs {
                probes += 1;
                if probes > MAX_OVERLAP_PROBES {
                    return false;
                }
                if p.contains(oid) {
                    return false;
                }
            }
        }
        for i in 0..packs.len() {
            let pi = &packs[i];
            let count_i = pi.object_count();
            for k in 0..count_i {
                let oid = pi.oid_at(k);
                for pj in &packs[i + 1..] {
                    probes += 1;
                    if probes > MAX_OVERLAP_PROBES {
                        return false;
                    }
                    if pj.contains(oid) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn locate(&self, oid: &Oid) -> ObjectLocation {
        let mut found: Option<ObjectLocation> = self.loose.get(oid).copied().map(ObjectLocation::UniqueLoose);
        for (idx, p) in self.packs.iter().enumerate() {
            if p.contains(oid) {
                if found.is_some() {
                    return ObjectLocation::Ambiguous;
                }
                let Ok(pack_idx) = u32::try_from(idx) else {
                    return ObjectLocation::Ambiguous;
                };
                found = Some(ObjectLocation::UniquePack(pack_idx));
            }
        }
        found.unwrap_or(ObjectLocation::Missing)
    }
}

/// Validated pack- and loose-bound persistent local digest cache (`<common_dir>/bolt-cache`).
#[derive(Debug)]
pub struct DiskCache {
    cache_path: PathBuf,
    index: ObjectIndex,
    blobs_pack: HashMap<Oid, (u32, B3Digest)>,
    blobs_loose: HashMap<Oid, (FileFingerprint, B3Digest)>,
    /// Pack-only plain tree digests: `oid -> (deps, b3_dir, height, legacy_gitlinks)`.
    trees_pack: HashMap<Oid, (PackDeps, B3Digest, usize, usize)>,
    /// Pack-only verified carrying commits: `oid -> (deps, b3_commit, legacy_gitlinks)`.
    verified_commits: HashMap<Oid, (PackDeps, B3Digest, usize)>,
    dirty: bool,
}

impl DiskCache {
    /// Open and validate `<common_dir>/bolt-cache` against a fresh snapshot of `common_dir/objects/`.
    /// Returns `None` if caching is disabled or the object store layout cannot be safely indexed.
    pub fn open(common_dir: &Path) -> Option<Self> {
        let index = ObjectIndex::scan(common_dir)?;
        let cache_path = common_dir.join("bolt-cache");
        let mut cache = Self {
            cache_path,
            index,
            blobs_pack: HashMap::new(),
            blobs_loose: HashMap::new(),
            trees_pack: HashMap::new(),
            verified_commits: HashMap::new(),
            dirty: false,
        };
        cache.load_existing();
        Some(cache)
    }

    pub fn locate(&self, oid: &Oid) -> ObjectLocation {
        self.index.locate(oid)
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<(B3Digest, Option<PackDeps>)> {
        if let Some(&(pack_idx, dig)) = self.blobs_pack.get(oid) {
            return Some((dig, Some(PackDeps::single(pack_idx))));
        }
        if let Some(&(_, dig)) = self.blobs_loose.get(oid) {
            return Some((dig, None));
        }
        None
    }

    pub fn put_blob(&mut self, oid: Oid, dig: B3Digest) -> Option<PackDeps> {
        match self.index.locate(&oid) {
            ObjectLocation::UniquePack(pack_idx) => {
                if self.blobs_pack.get(&oid).is_none_or(|&(p, d)| p != pack_idx || d != dig) {
                    self.blobs_pack.insert(oid, (pack_idx, dig));
                    self.dirty = true;
                }
                Some(PackDeps::single(pack_idx))
            }
            ObjectLocation::UniqueLoose(fp) => {
                // Classic racy-git smudge rule: only cache loose files whose mtime and ctime
                // strictly precede the wall-clock second of this scan so sub-tick inode reuse
                // on coarse-timer filesystems cannot alias a freshly replaced loose object.
                if fp.mtime_sec < self.index.scan_started_sec
                    && fp.ctime_sec < self.index.scan_started_sec
                    && self.blobs_loose.get(&oid).is_none_or(|&(f, d)| f != fp || d != dig)
                {
                    self.blobs_loose.insert(oid, (fp, dig));
                    self.dirty = true;
                }
                None
            }
            ObjectLocation::Ambiguous | ObjectLocation::Missing => None,
        }
    }

    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize, usize, PackDeps)> {
        if !self.index.store_is_disjoint {
            return None;
        }
        let (deps, dig, height, legacy_gl) = self.trees_pack.get(oid)?;
        Some((*dig, *height, *legacy_gl, deps.clone()))
    }

    pub fn put_tree_plain(&mut self, oid: Oid, deps: Option<&PackDeps>, dig: B3Digest, height: usize, legacy_gl: usize) {
        if !self.index.store_is_disjoint {
            return;
        }
        let Some(deps) = deps else {
            return;
        };
        if deps.0.is_empty() || deps.0.len() > MAX_PACK_DEPS_PER_ENTRY {
            return;
        }
        if !matches!(self.index.locate(&oid), ObjectLocation::UniquePack(_)) {
            return;
        }
        if self.trees_pack.get(&oid).is_none_or(|(d, b, h, l)| d != deps || *b != dig || *h != height || *l != legacy_gl) {
            self.trees_pack.insert(oid, (deps.clone(), dig, height, legacy_gl));
            self.dirty = true;
        }
    }

    /// Iterate all load-time-validated pack-only verified carrying commits (empty if the store is
    /// not disjoint or the repository has `.git/shallow` grafts).
    pub fn verified_commits(&self, has_shallow: bool) -> Vec<(Oid, B3Digest, usize, PackDeps)> {
        if !self.index.store_is_disjoint || has_shallow {
            return Vec::new();
        }
        self.verified_commits.iter().map(|(&oid, (deps, dig, legacy_gl))| (oid, *dig, *legacy_gl, deps.clone())).collect()
    }

    pub fn put_verified_commit(&mut self, oid: Oid, has_shallow: bool, deps: Option<&PackDeps>, dig: B3Digest, legacy_gl: usize) {
        if !self.index.store_is_disjoint || has_shallow {
            return;
        }
        let Some(deps) = deps else {
            return;
        };
        if deps.0.is_empty() || deps.0.len() > MAX_PACK_DEPS_PER_ENTRY {
            return;
        }
        if !matches!(self.index.locate(&oid), ObjectLocation::UniquePack(_)) {
            return;
        }
        if self.verified_commits.get(&oid).is_none_or(|(d, b, l)| d != deps || *b != dig || *l != legacy_gl) {
            self.verified_commits.insert(oid, (deps.clone(), dig, legacy_gl));
            self.dirty = true;
        }
    }

    fn load_existing(&mut self) {
        let Ok(meta) = fs::symlink_metadata(&self.cache_path) else {
            return;
        };
        let Ok(file_len) = usize::try_from(meta.len()) else {
            return;
        };
        if !meta.file_type().is_file() || file_len > MAX_CACHE_FILE_BYTES {
            return;
        }
        let Ok(bytes) = fs::read(&self.cache_path) else {
            return;
        };
        if bytes.len() < CACHE_MAGIC.len() + 32 || &bytes[..CACHE_MAGIC.len()] != CACHE_MAGIC {
            return;
        }
        let body = &bytes[..bytes.len() - 32];
        let stored_mac = &bytes[bytes.len() - 32..];
        if compute_cache_mac(body).as_slice() != stored_mac {
            return;
        }

        let mut r = Reader::new(&body[CACHE_MAGIC.len()..]);
        let Some(pack_count) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
            return;
        };
        if pack_count > MAX_PACKS {
            return;
        }
        let mut old_to_new: Vec<Option<u32>> = Vec::with_capacity(pack_count);
        let mut dropped_any = false;
        for _ in 0..pack_count {
            let Some(pack_hash) = r.oid() else {
                return;
            };
            let Some(pack_fp) = FileFingerprint::decode(&mut r) else {
                return;
            };
            let Some(idx_fp) = FileFingerprint::decode(&mut r) else {
                return;
            };
            let mapped = self.index.pack_by_hash.get(&pack_hash).copied().filter(|&live_idx| {
                usize::try_from(live_idx).ok().and_then(|i| self.index.packs.get(i)).is_some_and(|live| live.pack_fp == pack_fp && live.idx_fp == idx_fp)
            });
            if mapped.is_none() {
                dropped_any = true;
            }
            old_to_new.push(mapped);
        }

        // 1. Pack-only verified carrying commits (highest leverage first in entry budget)
        let Some(vc_count) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
            return;
        };
        if vc_count > MAX_CACHE_ENTRIES {
            return;
        }
        let mut verified_commits = HashMap::new();
        for _ in 0..vc_count {
            let Some(oid) = r.oid() else {
                return;
            };
            let Some(deps_opt) = decode_mapped_deps(&mut r, &old_to_new) else {
                return;
            };
            let Some(dig) = r.b3() else {
                return;
            };
            let Some(legacy_gl) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
                return;
            };
            if let Some(deps) = deps_opt
                && self.index.store_is_disjoint
                && let ObjectLocation::UniquePack(own_pack) = self.index.locate(&oid)
                && deps.0.binary_search(&own_pack).is_ok()
            {
                verified_commits.insert(oid, (deps, dig, legacy_gl));
            } else {
                dropped_any = true;
            }
        }

        // 2. Pack-only plain trees
        let Some(tp_count) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
            return;
        };
        if tp_count > MAX_CACHE_ENTRIES {
            return;
        }
        let mut trees_pack = HashMap::new();
        for _ in 0..tp_count {
            let Some(oid) = r.oid() else {
                return;
            };
            let Some(deps_opt) = decode_mapped_deps(&mut r, &old_to_new) else {
                return;
            };
            let Some(dig) = r.b3() else {
                return;
            };
            let Some(height) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
                return;
            };
            let Some(legacy_gl) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
                return;
            };
            if let Some(deps) = deps_opt
                && self.index.store_is_disjoint
                && let ObjectLocation::UniquePack(own_pack) = self.index.locate(&oid)
                && deps.0.binary_search(&own_pack).is_ok()
            {
                trees_pack.insert(oid, (deps, dig, height, legacy_gl));
            } else {
                dropped_any = true;
            }
        }

        // 3. Loose blobs
        let Some(bl_count) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
            return;
        };
        if bl_count > MAX_CACHE_ENTRIES {
            return;
        }
        let mut blobs_loose = HashMap::new();
        for _ in 0..bl_count {
            let Some(oid) = r.oid() else {
                return;
            };
            let Some(fp) = FileFingerprint::decode(&mut r) else {
                return;
            };
            let Some(dig) = r.b3() else {
                return;
            };
            if self.index.locate(&oid) == ObjectLocation::UniqueLoose(fp)
                && fp.mtime_sec < self.index.scan_started_sec
                && fp.ctime_sec < self.index.scan_started_sec
            {
                blobs_loose.insert(oid, (fp, dig));
            } else {
                dropped_any = true;
            }
        }

        // 4. Packed blobs
        let Some(bp_count) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
            return;
        };
        if bp_count > MAX_CACHE_ENTRIES {
            return;
        }
        let mut blobs_pack = HashMap::new();
        for _ in 0..bp_count {
            let Some(oid) = r.oid() else {
                return;
            };
            let Some(old_idx) = r.u32().and_then(|n| usize::try_from(n).ok()) else {
                return;
            };
            let Some(dig) = r.b3() else {
                return;
            };
            if let Some(&Some(live_idx)) = old_to_new.get(old_idx)
                && self.index.locate(&oid) == ObjectLocation::UniquePack(live_idx)
            {
                blobs_pack.insert(oid, (live_idx, dig));
            } else {
                dropped_any = true;
            }
        }

        if !r.is_eof() {
            return;
        }
        self.blobs_pack = blobs_pack;
        self.blobs_loose = blobs_loose;
        self.trees_pack = trees_pack;
        self.verified_commits = verified_commits;
        if dropped_any {
            self.dirty = true;
        }
    }

    /// Atomically persist the validated cache to `<common_dir>/bolt-cache`.
    /// Must be called ONLY after the enclosing hook operation succeeded.
    /// I/O errors are ignored so read-only stores never fail a hook.
    pub fn persist(&mut self) {
        if !self.dirty {
            return;
        }
        // Compute capped section counts first so capacity calculation is strictly bounded.
        let mut remaining_budget = MAX_CACHE_ENTRIES;
        let vc_n = self.verified_commits.len().min(remaining_budget);
        remaining_budget -= vc_n;
        let tp_n = self.trees_pack.len().min(remaining_budget);
        remaining_budget -= tp_n;
        let bl_n = self.blobs_loose.len().min(remaining_budget);
        remaining_budget -= bl_n;
        let bp_n = self.blobs_pack.len().min(remaining_budget);

        let cap = CACHE_MAGIC.len()
            + 32
            + self.index.packs.len().saturating_mul(20 + 2 * FileFingerprint::BYTE_LEN)
            + vc_n.saturating_mul(68)
            + tp_n.saturating_mul(72)
            + bl_n.saturating_mul(108)
            + bp_n.saturating_mul(56);
        let mut out = Vec::with_capacity(cap.min(MAX_CACHE_FILE_BYTES));
        out.extend_from_slice(CACHE_MAGIC);

        // Pack table
        let Ok(pack_len_u32) = u32::try_from(self.index.packs.len()) else {
            return;
        };
        out.extend_from_slice(&pack_len_u32.to_le_bytes());
        for p in &self.index.packs {
            out.extend_from_slice(&p.pack_hash);
            p.pack_fp.encode(&mut out);
            p.idx_fp.encode(&mut out);
        }

        // 1. Pack-only verified carrying commits (highest leverage)
        let Ok(vc_n_u32) = u32::try_from(vc_n) else {
            return;
        };
        out.extend_from_slice(&vc_n_u32.to_le_bytes());
        for (&oid, (deps, dig, legacy_gl)) in self.verified_commits.iter().take(vc_n) {
            out.extend_from_slice(&oid);
            if !encode_deps(&mut out, deps) {
                return;
            }
            out.extend_from_slice(dig);
            out.extend_from_slice(&(u32::try_from(*legacy_gl).unwrap_or(u32::MAX)).to_le_bytes());
        }

        // 2. Pack-only plain trees
        let Ok(tp_n_u32) = u32::try_from(tp_n) else {
            return;
        };
        out.extend_from_slice(&tp_n_u32.to_le_bytes());
        for (&oid, (deps, dig, height, legacy_gl)) in self.trees_pack.iter().take(tp_n) {
            out.extend_from_slice(&oid);
            if !encode_deps(&mut out, deps) {
                return;
            }
            out.extend_from_slice(dig);
            out.extend_from_slice(&(u32::try_from(*height).unwrap_or(u32::MAX)).to_le_bytes());
            out.extend_from_slice(&(u32::try_from(*legacy_gl).unwrap_or(u32::MAX)).to_le_bytes());
        }

        // 3. Loose blobs
        let Ok(bl_n_u32) = u32::try_from(bl_n) else {
            return;
        };
        out.extend_from_slice(&bl_n_u32.to_le_bytes());
        for (&oid, &(fp, dig)) in self.blobs_loose.iter().take(bl_n) {
            out.extend_from_slice(&oid);
            fp.encode(&mut out);
            out.extend_from_slice(&dig);
        }

        // 4. Packed blobs
        let Ok(bp_n_u32) = u32::try_from(bp_n) else {
            return;
        };
        out.extend_from_slice(&bp_n_u32.to_le_bytes());
        for (&oid, &(pack_idx, dig)) in self.blobs_pack.iter().take(bp_n) {
            out.extend_from_slice(&oid);
            out.extend_from_slice(&pack_idx.to_le_bytes());
            out.extend_from_slice(&dig);
        }

        let mac = compute_cache_mac(&out);
        out.extend_from_slice(&mac);

        if out.len() > MAX_CACHE_FILE_BYTES {
            return;
        }

        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("bolt-cache.tmp.{}.{}", std::process::id(), seq);
        let tmp_path = self.cache_path.with_file_name(tmp_name);
        let write_ok = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path).and_then(|mut f| {
            f.write_all(&out)?;
            f.flush()
        });
        if write_ok.is_ok() && fs::rename(&tmp_path, &self.cache_path).is_ok() {
            self.dirty = false;
            return;
        }
        let _ = fs::remove_file(&tmp_path);
    }
}

fn compute_cache_mac(body: &[u8]) -> B3Digest {
    initialize();
    let key = context_key(CTX_LOCAL_CACHE);
    *convenience::hash_with(Mode::DeriveKeyWith(&key), body).as_bytes()
}

fn encode_deps(out: &mut Vec<u8>, deps: &PackDeps) -> bool {
    let Ok(len_u16) = u16::try_from(deps.0.len()) else {
        return false;
    };
    out.extend_from_slice(&len_u16.to_le_bytes());
    for &p in &deps.0 {
        out.extend_from_slice(&p.to_le_bytes());
    }
    true
}

/// Decode a `PackDeps` list and remap old pack indices through `old_to_new`.
/// Returns `None` on malformed encoding; returns `Some(None)` if any dependency pack is gone.
fn decode_mapped_deps(r: &mut Reader<'_>, old_to_new: &[Option<u32>]) -> Option<Option<PackDeps>> {
    let count = usize::from(r.u16()?);
    if count == 0 || count > MAX_PACK_DEPS_PER_ENTRY {
        return None;
    }
    let mut set = BTreeSet::new();
    let mut all_live = true;
    for _ in 0..count {
        let old_idx = usize::try_from(r.u32()?).ok()?;
        match old_to_new.get(old_idx) {
            Some(&Some(live_idx)) => {
                set.insert(live_idx);
            }
            Some(&None) => {
                all_live = false;
            }
            None => return None,
        }
    }
    if !all_live {
        return Some(None);
    }
    Some(Some(PackDeps(set.into_iter().collect())))
}

/// Deduplicated pack-dependency helper used during tree/commit traversal.
pub fn pack_deps_for_object(cache: Option<&DiskCache>, oid: &Oid) -> Option<PackDeps> {
    match cache?.locate(oid) {
        ObjectLocation::UniquePack(p) => Some(PackDeps::single(p)),
        ObjectLocation::UniqueLoose(_) | ObjectLocation::Ambiguous | ObjectLocation::Missing => None,
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn oid(&mut self) -> Option<Oid> {
        self.take(20)?.try_into().ok()
    }

    fn b3(&mut self) -> Option<B3Digest> {
        self.take(32)?.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_objects_dir(label: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("git-bolt-cache-unit-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("objects/pack")).unwrap();
        p
    }

    fn build_valid_v2_idx(pack_hash: Oid, oids: &[Oid]) -> Vec<u8> {
        let mut sorted = oids.to_vec();
        sorted.sort();
        let mut out = Vec::new();
        out.extend_from_slice(b"\xfftOc");
        out.extend_from_slice(&2u32.to_be_bytes());
        let mut count = 0u32;
        for b in 0u8..=255 {
            while (count as usize) < sorted.len() && sorted[count as usize][0] <= b {
                count += 1;
            }
            out.extend_from_slice(&count.to_be_bytes());
        }
        for o in &sorted {
            out.extend_from_slice(o);
        }
        // CRC32 + 4-byte offsets
        out.resize(out.len() + sorted.len() * 8, 0);
        // Trailing 20-byte pack checksum + 20-byte idx checksum
        out.extend_from_slice(&pack_hash);
        out.extend_from_slice(&[0u8; 20]);
        out
    }

    #[test]
    fn idx_parser_rejects_malformed_inputs_and_loose_shadow_marks_ambiguous() {
        let root = temp_objects_dir("idx-strict");
        let pack_hash = [0x11u8; 20];
        let hex_pack = crate::hex::to_hex(&pack_hash);
        let pack_path = root.join(format!("objects/pack/pack-{hex_pack}.pack"));
        let idx_path = root.join(format!("objects/pack/pack-{hex_pack}.idx"));
        let oid_a = [0x02u8; 20];
        let oid_b = [0xab; 20];

        // 1. Unindexed .pack fails closed (ObjectIndex::scan returns None).
        fs::write(&pack_path, b"PACK").unwrap();
        assert!(ObjectIndex::scan(&root).is_none(), "pack without .idx must disable cache");

        // 2. Valid v2 .idx parses cleanly and proves disjoint store.
        let valid_idx = build_valid_v2_idx(pack_hash, &[oid_a, oid_b]);
        fs::write(&idx_path, &valid_idx).unwrap();
        let idx = ObjectIndex::scan(&root).expect("valid v2 .idx must load");
        assert!(idx.store_is_disjoint);
        assert_eq!(idx.locate(&oid_a), ObjectLocation::UniquePack(0));
        assert_eq!(idx.locate(&oid_b), ObjectLocation::UniquePack(0));
        assert_eq!(idx.locate(&[0xffu8; 20]), ObjectLocation::Missing);

        // 3. Loose file at oid_a creates loose+pack duplicate -> Ambiguous & non-disjoint!
        let a_hex = crate::hex::to_hex(&oid_a);
        let loose_dir = root.join("objects").join(&a_hex[..2]);
        fs::create_dir_all(&loose_dir).unwrap();
        fs::write(loose_dir.join(&a_hex[2..]), b"shadow").unwrap();
        let idx_dup = ObjectIndex::scan(&root).expect("scan succeeds with non-disjoint flag");
        assert!(!idx_dup.store_is_disjoint);
        assert_eq!(idx_dup.locate(&oid_a), ObjectLocation::Ambiguous);
        assert_eq!(idx_dup.locate(&oid_b), ObjectLocation::UniquePack(0));
        fs::remove_dir_all(&loose_dir).unwrap();

        // 4. Bad magic, bad version, unsorted OIDs, or mismatched pack checksum ALL fail closed.
        let mut bad_magic = valid_idx.clone();
        bad_magic[0] = 0x00;
        fs::write(&idx_path, &bad_magic).unwrap();
        assert!(ObjectIndex::scan(&root).is_none());

        let mut bad_ver = valid_idx.clone();
        bad_ver[7] = 3;
        fs::write(&idx_path, &bad_ver).unwrap();
        assert!(ObjectIndex::scan(&root).is_none());

        let mut bad_cksum = valid_idx.clone();
        let len = bad_cksum.len();
        bad_cksum[len - 40] ^= 0xff;
        fs::write(&idx_path, &bad_cksum).unwrap();
        assert!(ObjectIndex::scan(&root).is_none());

        let mut dup_oid_idx = build_valid_v2_idx(pack_hash, &[oid_a, oid_a]);
        fs::write(&idx_path, &dup_oid_idx).unwrap();
        assert!(ObjectIndex::scan(&root).is_none(), "duplicate/unsorted OIDs in .idx must fail closed");
        dup_oid_idx.clear();

        // 5. Restore valid .idx; verify legacy info/grafts disables cache fail-closed.
        fs::write(&idx_path, &valid_idx).unwrap();
        assert!(ObjectIndex::scan(&root).is_some());
        let grafts = root.join("info/grafts");
        fs::create_dir_all(grafts.parent().unwrap()).unwrap();
        fs::write(&grafts, format!("{}\n", crate::hex::to_hex(&oid_a))).unwrap();
        assert!(ObjectIndex::scan(&root).is_none(), "active legacy info/grafts must disable disk cache");
        fs::remove_file(&grafts).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
