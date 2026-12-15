//! Local hook accelerators. `frontier` binds the whole object store and a
//! successful Notebook merge to a lazy catalog. It shares file identities,
//! strict v2 index parsing and disjointness checks with the original GBC
//! cache below. GBC alone cannot establish Notebook coverage.
//!
//! Explicit audits never read either cache. `GIT_BOLT_NO_CACHE=1` disables
//! both. The remaining invariants here describe `<common_dir>/bolt-cache`:
//! 1. **Immutable-storage binding:** every cached blob digest is bound to either a specific
//!    `.pack`+`.idx` pair (`pack_hash` + both files' fingerprints) or a specific loose object's
//!    fingerprint — `(dev, ino, size, mtime, ctime)` on Unix, and `(file_attributes, size,
//!    100ns last_write_time, 100ns creation_time)` tagged with high-bit sentinel on Windows.
//!    Any newly fetched packfile or pruned-and-recreated loose object is a guaranteed cache miss.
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

mod catalog;
mod copies;
mod frontier;
pub(crate) use catalog::Fact;
pub(crate) use frontier::{Cutoff, Frontier, Mark, witness};

use crate::canonical::{B3Digest, hash_with_context_key};
use crate::git::{GitOid, GitRepo, ObjectFormat};
use crate::hex::is_lower_hex;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_MAGIC_SHA1: &[u8; 8] = b"GBC1\0\0\0\x01";
const CACHE_MAGIC_SHA256: &[u8; 8] = b"GBC2\0\0\0\x01";
const CTX_LOCAL_CACHE: &str = "git-bolt 2026-12-01 local-cache-v1";

fn cache_magic_for(fmt: ObjectFormat) -> &'static [u8; 8] {
    match fmt {
        ObjectFormat::Sha1 => CACHE_MAGIC_SHA1,
        ObjectFormat::Sha256 => CACHE_MAGIC_SHA256,
    }
}
const MAX_CACHE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IDX_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_TOTAL_IDX_BYTES: usize = 128 * 1024 * 1024;
const MAX_PACKS: usize = 256;
const MAX_LOOSE_SCAN: usize = 200_000;
const MAX_OVERLAP_PROBES: usize = 2_000_000;
const MAX_CACHE_ENTRIES: usize = 500_000;
const MAX_PACK_DEPS_PER_ENTRY: usize = 256;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn enabled() -> bool {
    env::var("GIT_BOLT_NO_CACHE").as_deref() != Ok("1")
}

/// A full walk and a reusable checkpoint are separate decisions. Without
/// a checkpoint we may still reuse uniquely located *blobs*: each such hit
/// is itself a full observation, never permission to omit a descendant.
pub(crate) enum HookCache {
    Fresh,
    Blobs { disk: Box<DiskCache>, used: bool },
    Frontier(Box<Frontier>),
}

impl HookCache {
    pub(crate) fn open(repo: &GitRepo, reuse: bool) -> Self {
        if let Some(f) = Frontier::for_notebook(repo, reuse) {
            Self::Frontier(Box::new(f))
        } else if reuse && let Some(disk) = DiskCache::open(&repo.common_dir, repo.object_format) {
            Self::Blobs { disk: Box::new(disk), used: false }
        } else {
            Self::Fresh
        }
    }

    pub(crate) fn prior(&self) -> Option<Mark> {
        if let Self::Frontier(f) = self { f.prior } else { None }
    }

    pub(crate) fn current(&self) -> bool {
        match self {
            Self::Frontier(f) => f.prior.is_none() || f.current(),
            Self::Blobs { disk, used: true } => disk.current(),
            _ => true,
        }
    }

    pub(crate) fn publish(self, receipt: Option<Mark>, facts: impl Iterator<Item = (GitOid, Fact)>) {
        match (self, receipt) {
            (Self::Frontier(f), Some(mark)) => {
                let _ = f.publish(mark, facts);
            }
            (Self::Blobs { mut disk, .. }, _) => disk.persist(),
            _ => {}
        }
    }
}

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

/// Convert a Windows `FILETIME` (100-nanosecond ticks since 1601-01-01 UTC)
/// into Unix epoch `(seconds, nanoseconds)` with Euclidean division so
/// `0 <= nsec < 1_000_000_000` even for pre-1970 timestamps.
#[cfg(any(windows, test))]
fn windows_filetime_to_unix(ticks_100ns: u64) -> Option<(i64, i64)> {
    const WINDOWS_TO_UNIX_EPOCH_TICKS: i128 = 116_444_736_000_000_000;
    const TICKS_PER_SEC: i128 = 10_000_000;
    let diff = i128::from(ticks_100ns) - WINDOWS_TO_UNIX_EPOCH_TICKS;
    let sec = i64::try_from(diff.div_euclid(TICKS_PER_SEC)).ok()?;
    let nsec = i64::try_from(diff.rem_euclid(TICKS_PER_SEC) * 100).ok()?;
    Some((sec, nsec))
}

impl FileFingerprint {
    fn from_regular_file(path: &Path) -> Option<Self> {
        Self::from_metadata(&fs::symlink_metadata(path).ok()?)
    }

    fn stable_before(self, cutoff: (i64, i64)) -> bool {
        cfg!(unix) && (self.ctime_sec, self.ctime_nsec) < cutoff && (self.mtime_sec, self.mtime_nsec) < cutoff
    }

    #[cfg(unix)]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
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

    #[cfg(windows)]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        use std::os::windows::fs::MetadataExt;
        if !meta.file_type().is_file() {
            return None;
        }
        let (mtime_sec, mtime_nsec) = windows_filetime_to_unix(meta.last_write_time())?;
        let (ctime_sec, ctime_nsec) = windows_filetime_to_unix(meta.creation_time())?;
        Some(Self {
            // High bit separates Windows attribute-tagged fingerprints from Unix `(dev, ino)`
            // entries so a repository shared across WSL and native Windows can never false-hit.
            dev: (1u64 << 63) | u64::from(meta.file_attributes()),
            ino: 0,
            size: meta.file_size(),
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
        })
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn from_metadata(_meta: &fs::Metadata) -> Option<Self> {
        None
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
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

    fn normalize(&mut self) {
        self.0.sort_unstable();
        self.0.dedup();
    }

    pub fn merge_in(&mut self, other: &Self) {
        if other.0.is_empty() {
            return;
        }
        self.0.extend_from_slice(&other.0);
        self.normalize();
    }
}

/// Merge two optional pack-only dependency sets (`None` taints the result as non-pack-only).
pub fn merge_pack_deps(a: Option<PackDeps>, b: Option<&PackDeps>) -> Option<PackDeps> {
    let mut out = a?;
    out.merge_in(b?);
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PackIdentity {
    hash: GitOid,
    pack_fp: FileFingerprint,
    idx_fp: FileFingerprint,
}

impl PackIdentity {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.hash.as_bytes());
        self.pack_fp.encode(out);
        self.idx_fp.encode(out);
    }

    fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        Some(Self { hash: r.oid(fmt)?, pack_fp: FileFingerprint::decode(r)?, idx_fp: FileFingerprint::decode(r)? })
    }
}

#[derive(Debug)]
enum PackOids {
    Sha1(Vec<[u8; 20]>),
    Sha256(Vec<[u8; 32]>),
}

impl PackOids {
    fn len(&self) -> usize {
        match self {
            Self::Sha1(v) => v.len(),
            Self::Sha256(v) => v.len(),
        }
    }

    fn iter(&self) -> impl Iterator<Item = GitOid> + '_ {
        let (sha1, sha256): (&[[u8; 20]], &[[u8; 32]]) = match self {
            Self::Sha1(v) => (v, &[]),
            Self::Sha256(v) => (&[], v),
        };
        sha1.iter().copied().map(GitOid::Sha1).chain(sha256.iter().copied().map(GitOid::Sha256))
    }
}

fn parse_sorted_oids<const N: usize>(fanout: &[u32; 256], oid_slice: &[u8]) -> Option<Vec<[u8; N]>> {
    let (chunks, rem) = oid_slice.as_chunks::<N>();
    if !rem.is_empty() || !chunks.is_sorted_by(|a, b| a < b) {
        return None;
    }
    let mut start = 0usize;
    for (b, &end_u32) in (0u8..=255).zip(fanout) {
        let end = usize::try_from(end_u32).ok()?;
        if end > start && (chunks[start][0] != b || chunks[end - 1][0] != b) {
            return None;
        }
        start = end;
    }
    Some(chunks.to_vec())
}

fn bucket_contains<const N: usize>(fanout: &[u32; 256], oids: &[[u8; N]], target: &[u8; N]) -> bool {
    let b = usize::from(target[0]);
    let lo = if b == 0 { 0 } else { usize::try_from(fanout[b - 1]).unwrap_or(0) };
    let hi = usize::try_from(fanout[b]).unwrap_or(0);
    oids.get(lo..hi).is_some_and(|bucket| bucket.binary_search(target).is_ok())
}

#[derive(Debug)]
struct PackInfo {
    id: PackIdentity,
    fanout: [u32; 256],
    oids: PackOids,
}

impl PackInfo {
    fn object_count(&self) -> usize {
        self.oids.len()
    }

    fn contains(&self, oid: &GitOid) -> bool {
        match (&self.oids, oid) {
            (PackOids::Sha1(v), GitOid::Sha1(t)) => bucket_contains(&self.fanout, v, t),
            (PackOids::Sha256(v), GitOid::Sha256(t)) => bucket_contains(&self.fanout, v, t),
            _ => false,
        }
    }

    /// Strictly parse a Git pack `.idx` v2 file (SHA-1 or SHA-256) and verify its header,
    /// fanout table, sorted OID table, bucket prefixes, size alignment, and trailing pack checksum.
    fn parse_v2(id: PackIdentity, idx_path: &Path) -> Option<Self> {
        let format = id.hash.format();
        let oid_len = format.oid_len();
        let trailer_len = oid_len * 2;
        let base_min_len = 1032usize + trailer_len;
        let len = usize::try_from(id.idx_fp.size).ok()?;
        if !(base_min_len..=MAX_IDX_FILE_BYTES).contains(&len) {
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
        for (slot, be) in fanout.iter_mut().zip(bytes[8..1032].as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*be);
        }
        if !fanout.is_sorted() {
            return None;
        }
        let n = usize::try_from(fanout[255]).ok()?;
        let oid_bytes_len = n.checked_mul(oid_len)?;
        let min_len = base_min_len.checked_add(n.checked_mul(oid_len + 8)?)?;
        if len < min_len || !(len - min_len).is_multiple_of(8) {
            return None;
        }
        // Trailing `2 * oid_len` bytes: pack checksum + idx checksum.
        let idx_pack_checksum = &bytes[len - trailer_len..len - oid_len];
        if idx_pack_checksum != id.hash.as_bytes() {
            return None;
        }
        let oid_slice = &bytes[1032..1032 + oid_bytes_len];
        // Global strict ascending order + matching first bytes at both ends of every non-empty
        // bucket proves every bucket is sorted, duplicate-free, and homogeneous in its first byte.
        let oids = match format {
            ObjectFormat::Sha1 => PackOids::Sha1(parse_sorted_oids::<20>(&fanout, oid_slice)?),
            ObjectFormat::Sha256 => PackOids::Sha256(parse_sorted_oids::<32>(&fanout, oid_slice)?),
        };
        Some(Self { id, fanout, oids })
    }
}

/// Snapshot of `common_dir/objects/` (packs + loose files) taken once at hook startup.
#[derive(Debug)]
struct ObjectIndex {
    format: ObjectFormat,
    packs: Vec<PackInfo>,
    loose: HashMap<GitOid, FileFingerprint>,
    /// Wall-clock second at scan start (racy-git smudge boundary for loose files).
    scan_started_sec: i64,
    /// True iff EVERY object in every pack and loose file has a globally unique OID across
    /// the entire snapshot (no duplicate OIDs between packs or between loose and packed).
    store_is_disjoint: bool,
}

/// True iff `path` exists (or stat fails with anything other than `NotFound`) and either
/// is not a regular file, cannot be read, or contains any non-empty non-comment (`#`) line.
fn has_active_lines(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return true,
        Ok(m) if !m.file_type().is_file() => return true,
        Ok(_) => {}
    }
    match fs::read_to_string(path) {
        Ok(text) => text.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        }),
        Err(_) => true,
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn parse_pack_stem(name: &str, suffix: &str, format: ObjectFormat) -> Option<GitOid> {
    let stem = name.strip_prefix("pack-")?.strip_suffix(suffix)?;
    GitOid::from_hex(stem, format).ok()
}

/// Classify a loose-object directory or filename of exact expected hex length:
/// - `Some(true)`: canonical lowercase hex
/// - `Some(false)`: unrelated name (skip)
/// - `None`: non-canonical uppercase/mixed hex that can shadow lowercase objects on APFS/NTFS (fail closed)
fn canonical_hex_name(s: &str, expected_len: usize) -> Option<bool> {
    if s.len() != expected_len {
        return Some(false);
    }
    if is_lower_hex(s) {
        Some(true)
    } else if s.bytes().all(|b| b.is_ascii_hexdigit()) {
        None
    } else {
        Some(false)
    }
}

// Listing the physical files does not read pack indexes. The legacy cache
// always decodes them; an unchanged, already validated frontier need not.
#[derive(PartialEq, Eq)]
struct StoreFiles {
    packs: Vec<PackIdentity>,
    loose: HashMap<GitOid, FileFingerprint>,
}

fn index_path(common_dir: &Path, id: &PackIdentity) -> PathBuf {
    common_dir.join("objects/pack").join(format!("pack-{}.idx", id.hash.to_hex()))
}

impl StoreFiles {
    fn scan(common_dir: &Path, format: ObjectFormat, max_loose: usize) -> Option<Self> {
        const STORE_REDIRECT_VARS: [&str; 4] = ["GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE"];
        if !enabled() || STORE_REDIRECT_VARS.iter().any(|k| env::var_os(k).is_some_and(|v| !v.is_empty())) {
            return None;
        }
        let objects_dir = common_dir.join("objects");
        if !is_real_dir(&objects_dir)
            || has_active_lines(&objects_dir.join("info").join("alternates"))
            || has_active_lines(&common_dir.join("info").join("grafts"))
        {
            return None;
        }

        // 1. Scan `objects/pack/`: every `.pack` and `.idx` must pair 1-to-1 and parse as v2.
        let mut pack_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let mut idx_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let pack_dir = objects_dir.join("pack");
        if pack_dir.try_exists().ok()? {
            if !is_real_dir(&pack_dir) {
                return None;
            }
            for entry in fs::read_dir(&pack_dir).ok()? {
                let entry = entry.ok()?;
                let fname = entry.file_name();
                let name = fname.to_str()?;
                if name.ends_with(".pack") {
                    pack_paths.insert(parse_pack_stem(name, ".pack", format)?, entry.path());
                } else if name.ends_with(".idx") {
                    idx_paths.insert(parse_pack_stem(name, ".idx", format)?, entry.path());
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
            let id = PackIdentity { hash, pack_fp: FileFingerprint::from_regular_file(&pack_path)?, idx_fp: FileFingerprint::from_regular_file(idx_path)? };
            let idx_size = usize::try_from(id.idx_fp.size).ok()?;
            total_idx_bytes = total_idx_bytes.checked_add(idx_size)?;
            if total_idx_bytes > MAX_TOTAL_IDX_BYTES {
                return None;
            }
            packs.push(id);
        }
        packs.sort_unstable_by_key(|p| p.hash);

        // 2. Scan loose fanout directories `objects/[0-9a-f]{2}/[0-9a-f]{38|62}`.
        let hex_len = format.hex_len();
        let loose_rest_len = hex_len - 2;
        let mut loose = HashMap::new();
        let mut hex_buf = [0u8; 64];
        for dir_ent in fs::read_dir(&objects_dir).ok()? {
            let dir_ent = dir_ent.ok()?;
            let dname = dir_ent.file_name();
            let Some(dstr) = dname.to_str() else {
                continue;
            };
            if !canonical_hex_name(dstr, 2)? {
                continue;
            }
            let dpath = dir_ent.path();
            if !is_real_dir(&dpath) {
                return None;
            }
            hex_buf[..2].copy_from_slice(dstr.as_bytes());
            for file_ent in fs::read_dir(&dpath).ok()? {
                let file_ent = file_ent.ok()?;
                let fname = file_ent.file_name();
                let fstr = fname.to_str()?;
                if fstr.starts_with("tmp_obj_") || !canonical_hex_name(fstr, loose_rest_len)? {
                    continue;
                }
                if loose.len() >= max_loose {
                    return None;
                }
                hex_buf[2..hex_len].copy_from_slice(fstr.as_bytes());
                let full_hex = std::str::from_utf8(&hex_buf[..hex_len]).ok()?;
                let oid = GitOid::from_hex(full_hex, format).ok()?;
                let fp = FileFingerprint::from_regular_file(&file_ent.path())?;
                loose.insert(oid, fp);
            }
        }

        Some(Self { packs, loose })
    }

    fn validated_packs(&self, common_dir: &Path) -> Option<Vec<PackInfo>> {
        let mut packs = self.packs.iter().map(|id| PackInfo::parse_v2(*id, &index_path(common_dir, id))).collect::<Option<Vec<_>>>()?;
        // Check the smaller pack against the larger when looking for overlap.
        packs.sort_unstable_by_key(|p| (p.object_count(), p.id.hash));
        Some(packs)
    }
}

impl ObjectIndex {
    fn scan(common_dir: &Path, format: ObjectFormat) -> Option<Self> {
        let scan_started_sec = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
        let files = StoreFiles::scan(common_dir, format, MAX_LOOSE_SCAN)?;
        let packs = files.validated_packs(common_dir)?;
        let store_is_disjoint = Self::check_disjoint(&packs, &files.loose);
        Some(Self { format, packs, loose: files.loose, scan_started_sec, store_is_disjoint })
    }

    fn check_disjoint(packs: &[PackInfo], loose: &HashMap<GitOid, FileFingerprint>) -> bool {
        Self::check_locations(packs, loose, |_, _, _| false)
    }

    /// Loose names must be unique. Every repeated packed name must either
    /// stop the scan (GBC) or be accounted for by the caller (frontier).
    fn check_locations(packs: &[PackInfo], loose: &HashMap<GitOid, FileFingerprint>, mut repeat: impl FnMut(GitOid, GitOid, GitOid) -> bool) -> bool {
        let mut probes = 0usize;
        let mut check = |oid: &GitOid, owner: Option<GitOid>, candidates: &[PackInfo]| -> bool {
            candidates.iter().all(|p| {
                probes += 1;
                probes <= MAX_OVERLAP_PROBES && (!p.contains(oid) || owner.is_some_and(|a| repeat(a, p.id.hash, *oid)))
            })
        };
        loose.keys().all(|oid| check(oid, None, packs))
            && packs.iter().enumerate().all(|(i, pi)| pi.oids.iter().all(|oid| check(&oid, Some(pi.id.hash), &packs[i + 1..])))
    }

    fn locate(&self, oid: &GitOid) -> ObjectLocation {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeEntry {
    deps: PackDeps,
    dig: B3Digest,
    height: usize,
    legacy_gl: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommitEntry {
    deps: PackDeps,
    dig: B3Digest,
    legacy_gl: usize,
}

fn upsert<V: PartialEq>(map: &mut HashMap<GitOid, V>, dirty: &mut bool, oid: GitOid, val: V) {
    if map.get(&oid) != Some(&val) {
        map.insert(oid, val);
        *dirty = true;
    }
}

/// Validated pack- and loose-bound persistent local digest cache (`<common_dir>/bolt-cache`).
#[derive(Debug)]
pub struct DiskCache {
    common_dir: PathBuf,
    index: ObjectIndex,
    blobs_pack: HashMap<GitOid, (u32, B3Digest)>,
    blobs_loose: HashMap<GitOid, (FileFingerprint, B3Digest)>,
    trees_pack: HashMap<GitOid, TreeEntry>,
    verified_commits: HashMap<GitOid, CommitEntry>,
    dirty: bool,
}

impl DiskCache {
    /// Open and validate `<common_dir>/bolt-cache` against a fresh snapshot of `common_dir/objects/`.
    /// Returns `None` if caching is disabled or the object store layout cannot be safely indexed.
    pub fn open(common_dir: &Path, format: ObjectFormat) -> Option<Self> {
        let index = ObjectIndex::scan(common_dir, format)?;
        let mut cache = Self {
            common_dir: common_dir.to_path_buf(),
            index,
            blobs_pack: HashMap::new(),
            blobs_loose: HashMap::new(),
            trees_pack: HashMap::new(),
            verified_commits: HashMap::new(),
            dirty: false,
        };
        let _ = cache.try_load_existing();
        Some(cache)
    }

    fn cache_path(&self) -> PathBuf {
        self.common_dir.join("bolt-cache")
    }

    fn current(&self) -> bool {
        let Some(live) = StoreFiles::scan(&self.common_dir, self.index.format, MAX_LOOSE_SCAN) else {
            return false;
        };
        let mut packs: Vec<_> = self.index.packs.iter().map(|p| p.id).collect();
        packs.sort_unstable_by_key(|p| p.hash);
        live.packs == packs && live.loose == self.index.loose
    }

    pub fn locate(&self, oid: &GitOid) -> ObjectLocation {
        self.index.locate(oid)
    }

    pub fn get_blob(&self, oid: &GitOid) -> Option<(B3Digest, Option<PackDeps>)> {
        if let Some(&(pack_idx, dig)) = self.blobs_pack.get(oid) {
            return Some((dig, Some(PackDeps::single(pack_idx))));
        }
        if let Some(&(_, dig)) = self.blobs_loose.get(oid) {
            return Some((dig, None));
        }
        None
    }

    /// Loose-object disk caching relies on kernel-enforced inode change time (`ctime`) and the
    /// classic racy-git smudge rule (both `mtime` and `ctime` strictly precede scan start) so
    /// in-place edits or sub-tick inode reuse cannot false-hit. Windows `MetadataExt` does not
    /// expose NTFS `ChangeTime`, so Windows restricts disk caching to content-addressed packfiles.
    fn loose_cacheable(&self, fp: &FileFingerprint) -> bool {
        fp.stable_before((self.index.scan_started_sec, 0))
    }

    pub fn put_blob(&mut self, oid: GitOid, dig: B3Digest) -> Option<PackDeps> {
        match self.index.locate(&oid) {
            ObjectLocation::UniquePack(pack_idx) => {
                upsert(&mut self.blobs_pack, &mut self.dirty, oid, (pack_idx, dig));
                Some(PackDeps::single(pack_idx))
            }
            ObjectLocation::UniqueLoose(fp) => {
                if self.loose_cacheable(&fp) {
                    upsert(&mut self.blobs_loose, &mut self.dirty, oid, (fp, dig));
                }
                None
            }
            ObjectLocation::Ambiguous | ObjectLocation::Missing => None,
        }
    }

    fn is_valid_pack_composite(&self, oid: &GitOid, deps: &PackDeps) -> bool {
        self.index.store_is_disjoint
            && !deps.0.is_empty()
            && deps.0.len() <= MAX_PACK_DEPS_PER_ENTRY
            && matches!(self.index.locate(oid), ObjectLocation::UniquePack(own_pack) if deps.0.binary_search(&own_pack).is_ok())
    }

    /// Return a validated pack-only plain tree entry (maps stay empty whenever `!store_is_disjoint`
    /// because every load and insertion checks `is_valid_pack_composite`).
    pub fn get_tree_plain(&self, oid: &GitOid) -> Option<(B3Digest, usize, usize, PackDeps)> {
        let e = self.trees_pack.get(oid)?;
        Some((e.dig, e.height, e.legacy_gl, e.deps.clone()))
    }

    pub fn put_tree_plain(&mut self, oid: GitOid, deps: Option<&PackDeps>, dig: B3Digest, height: usize, legacy_gl: usize) {
        let Some(deps) = deps.filter(|d| self.is_valid_pack_composite(&oid, d)) else {
            return;
        };
        upsert(&mut self.trees_pack, &mut self.dirty, oid, TreeEntry { deps: deps.clone(), dig, height, legacy_gl });
    }

    /// Iterate all load-time-validated pack-only verified carrying commits (empty whenever
    /// `!store_is_disjoint`; callers are responsible for excluding shallow repositories).
    pub fn verified_commits(&self) -> Vec<(GitOid, B3Digest, usize, PackDeps)> {
        self.verified_commits.iter().map(|(&oid, e)| (oid, e.dig, e.legacy_gl, e.deps.clone())).collect()
    }

    pub fn put_verified_commit(&mut self, oid: GitOid, deps: Option<&PackDeps>, dig: B3Digest, legacy_gl: usize) {
        let Some(deps) = deps.filter(|d| self.is_valid_pack_composite(&oid, d)) else {
            return;
        };
        upsert(&mut self.verified_commits, &mut self.dirty, oid, CommitEntry { deps: deps.clone(), dig, legacy_gl });
    }

    fn try_load_existing(&mut self) -> Option<()> {
        let fmt = self.index.format;
        let magic = cache_magic_for(fmt);
        let cache_path = self.cache_path();
        let meta = fs::symlink_metadata(&cache_path).ok()?;
        let file_len = usize::try_from(meta.len()).ok()?;
        if !meta.file_type().is_file() || file_len > MAX_CACHE_FILE_BYTES {
            return None;
        }
        let bytes = fs::read(&cache_path).ok()?;
        if bytes.len() < magic.len() + 32 || &bytes[..magic.len()] != magic {
            return None;
        }
        let body = &bytes[..bytes.len() - 32];
        let stored_checksum = &bytes[bytes.len() - 32..];
        if compute_cache_checksum(body).as_slice() != stored_checksum {
            return None;
        }

        let mut r = Reader::new(&body[magic.len()..]);
        let pack_count = r.count(MAX_PACKS)?;
        let mut old_to_new: Vec<Option<u32>> = Vec::with_capacity(pack_count);
        let mut dropped_any = false;
        for _ in 0..pack_count {
            let id = PackIdentity::decode(&mut r, fmt)?;
            let mapped = self.index.packs.iter().position(|live| live.id == id).and_then(|idx| u32::try_from(idx).ok());
            dropped_any |= mapped.is_none();
            old_to_new.push(mapped);
        }

        // 1. Pack-only verified carrying commits (highest leverage first in entry budget)
        let verified_commits = read_section(&mut r, MAX_CACHE_ENTRIES, &mut dropped_any, |r| {
            let (oid, deps_opt, dig, legacy_gl) = (r.oid(fmt)?, decode_mapped_deps(r, &old_to_new)?, r.arr::<32>()?, usize::try_from(r.u32()?).ok()?);
            Some(deps_opt.filter(|d| self.is_valid_pack_composite(&oid, d)).map(|deps| (oid, CommitEntry { deps, dig, legacy_gl })))
        })?;

        // 2. Pack-only plain trees
        let trees_pack = read_section(&mut r, MAX_CACHE_ENTRIES, &mut dropped_any, |r| {
            let (oid, deps_opt, dig, height, legacy_gl) =
                (r.oid(fmt)?, decode_mapped_deps(r, &old_to_new)?, r.arr::<32>()?, usize::try_from(r.u32()?).ok()?, usize::try_from(r.u32()?).ok()?);
            Some(deps_opt.filter(|d| self.is_valid_pack_composite(&oid, d)).map(|deps| (oid, TreeEntry { deps, dig, height, legacy_gl })))
        })?;

        // 3. Loose blobs
        let blobs_loose = read_section(&mut r, MAX_CACHE_ENTRIES, &mut dropped_any, |r| {
            let (oid, fp, dig) = (r.oid(fmt)?, FileFingerprint::decode(r)?, r.arr::<32>()?);
            let live = self.loose_cacheable(&fp) && self.index.locate(&oid) == ObjectLocation::UniqueLoose(fp);
            Some(live.then_some((oid, (fp, dig))))
        })?;

        // 4. Packed blobs
        let blobs_pack = read_section(&mut r, MAX_CACHE_ENTRIES, &mut dropped_any, |r| {
            let (oid, old_idx, dig) = (r.oid(fmt)?, usize::try_from(r.u32()?).ok()?, r.arr::<32>()?);
            let mapped = old_to_new.get(old_idx).copied().flatten().filter(|&live_idx| self.index.locate(&oid) == ObjectLocation::UniquePack(live_idx));
            Some(mapped.map(|live_idx| (oid, (live_idx, dig))))
        })?;

        if !r.is_eof() {
            return None;
        }
        self.blobs_pack = blobs_pack;
        self.blobs_loose = blobs_loose;
        self.trees_pack = trees_pack;
        self.verified_commits = verified_commits;
        self.dirty |= dropped_any;
        Some(())
    }

    fn encode_body(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(cache_magic_for(self.index.format));
        put_u32_count(&mut out, self.index.packs.len())?;
        for p in &self.index.packs {
            p.id.encode(&mut out);
        }

        // Reserve 32 bytes for trailing BLAKE3 checksum + 4 section u32 headers (16 bytes).
        let max_body_bytes = MAX_CACHE_FILE_BYTES.saturating_sub(32);
        let mut budget = MAX_CACHE_ENTRIES;
        write_section(&mut out, &self.verified_commits, &mut budget, max_body_bytes.saturating_sub(12), |out, e| {
            encode_deps(out, &e.deps)?;
            out.extend_from_slice(&e.dig);
            put_u32_count(out, e.legacy_gl)
        })?;
        write_section(&mut out, &self.trees_pack, &mut budget, max_body_bytes.saturating_sub(8), |out, e| {
            encode_deps(out, &e.deps)?;
            out.extend_from_slice(&e.dig);
            put_u32_count(out, e.height)?;
            put_u32_count(out, e.legacy_gl)
        })?;
        write_section(&mut out, &self.blobs_loose, &mut budget, max_body_bytes.saturating_sub(4), |out, (fp, dig)| {
            fp.encode(out);
            out.extend_from_slice(dig);
            Some(())
        })?;
        write_section(&mut out, &self.blobs_pack, &mut budget, max_body_bytes, |out, (pack_idx, dig)| {
            out.extend_from_slice(&pack_idx.to_le_bytes());
            out.extend_from_slice(dig);
            Some(())
        })?;

        let checksum = compute_cache_checksum(&out);
        out.extend_from_slice(&checksum);
        (out.len() <= MAX_CACHE_FILE_BYTES).then_some(out)
    }

    /// Atomically persist the validated cache to `<common_dir>/bolt-cache`.
    /// Must be called ONLY after the enclosing hook operation succeeded.
    /// Revalidates that the pack snapshot has not changed during the hook before writing
    /// so concurrent fetches adding colliding packs can never bind a digest to the wrong pack.
    /// I/O errors are ignored so read-only stores never fail a hook.
    pub fn persist(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(fresh) = ObjectIndex::scan(&self.common_dir, self.index.format) else {
            return;
        };
        let packs_unchanged = fresh.store_is_disjoint && fresh.packs.iter().map(|p| p.id).eq(self.index.packs.iter().map(|p| p.id));
        if !packs_unchanged {
            return;
        }
        let Some(out) = self.encode_body() else {
            return;
        };

        let cache_path = self.cache_path();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.common_dir.join(format!("bolt-cache.tmp.{}.{}", std::process::id(), seq));
        let write_ok = fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path).and_then(|mut f| {
            f.write_all(&out)?;
            f.flush()
        });
        if write_ok.is_ok() && fs::rename(&tmp_path, &cache_path).is_ok() {
            self.dirty = false;
            return;
        }
        let _ = fs::remove_file(&tmp_path);
    }
}

fn put_u32_count(out: &mut Vec<u8>, n: usize) -> Option<()> {
    out.extend_from_slice(&u32::try_from(n).ok()?.to_le_bytes());
    Some(())
}

fn read_section<V>(
    r: &mut Reader<'_>,
    max_entries: usize,
    dropped_any: &mut bool,
    mut decode_entry: impl FnMut(&mut Reader<'_>) -> Option<Option<(GitOid, V)>>,
) -> Option<HashMap<GitOid, V>> {
    let count = r.count(max_entries)?;
    let mut map = HashMap::new();
    for _ in 0..count {
        match decode_entry(r)? {
            Some((oid, val)) => {
                map.insert(oid, val);
            }
            None => *dropped_any = true,
        }
    }
    Some(map)
}

fn write_section<V>(
    out: &mut Vec<u8>,
    map: &HashMap<GitOid, V>,
    budget: &mut usize,
    max_end_bytes: usize,
    mut encode_val: impl FnMut(&mut Vec<u8>, &V) -> Option<()>,
) -> Option<()> {
    let count_pos = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    let limit = map.len().min(*budget);
    let mut written = 0usize;
    let mut scratch = Vec::new();
    for (oid, val) in map.iter().take(limit) {
        scratch.clear();
        scratch.extend_from_slice(oid.as_bytes());
        encode_val(&mut scratch, val)?;
        if out.len().saturating_add(scratch.len()) > max_end_bytes {
            break;
        }
        out.extend_from_slice(&scratch);
        written += 1;
    }
    *budget -= written;
    let count_bytes = u32::try_from(written).ok()?.to_le_bytes();
    out[count_pos..count_pos + 4].copy_from_slice(&count_bytes);
    Some(())
}

fn compute_cache_checksum(body: &[u8]) -> B3Digest {
    hash_with_context_key(CTX_LOCAL_CACHE, body)
}

fn encode_deps(out: &mut Vec<u8>, deps: &PackDeps) -> Option<()> {
    out.extend_from_slice(&u16::try_from(deps.0.len()).ok()?.to_le_bytes());
    for &p in &deps.0 {
        out.extend_from_slice(&p.to_le_bytes());
    }
    Some(())
}

/// Decode a `PackDeps` list and remap old pack indices through `old_to_new`.
/// Returns `None` on malformed encoding; returns `Some(None)` if any dependency pack is gone.
fn decode_mapped_deps(r: &mut Reader<'_>, old_to_new: &[Option<u32>]) -> Option<Option<PackDeps>> {
    let count = usize::from(r.u16()?);
    if count == 0 || count > MAX_PACK_DEPS_PER_ENTRY {
        return None;
    }
    let mut deps = Vec::with_capacity(count);
    let mut all_live = true;
    for _ in 0..count {
        let old_idx = usize::try_from(r.u32()?).ok()?;
        match *old_to_new.get(old_idx)? {
            Some(live_idx) => deps.push(live_idx),
            None => all_live = false,
        }
    }
    if !all_live {
        return Some(None);
    }
    let mut pd = PackDeps(deps);
    pd.normalize();
    Some(Some(pd))
}

/// Deduplicated pack-dependency helper used during tree/commit traversal.
pub fn pack_deps_for_object(cache: Option<&DiskCache>, oid: &GitOid) -> Option<PackDeps> {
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

    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.pos.checked_add(N)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        slice.try_into().ok()
    }

    fn oid(&mut self, fmt: ObjectFormat) -> Option<GitOid> {
        match fmt {
            ObjectFormat::Sha1 => self.arr::<20>().map(GitOid::Sha1),
            ObjectFormat::Sha256 => self.arr::<32>().map(GitOid::Sha256),
        }
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.arr()?))
    }

    fn count(&mut self, max: usize) -> Option<usize> {
        let n = usize::try_from(self.u32()?).ok()?;
        (n <= max).then_some(n)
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

    fn build_valid_v2_idx(pack_hash: GitOid, oids: &[GitOid]) -> Vec<u8> {
        let mut sorted = oids.to_vec();
        sorted.sort();
        let mut out = Vec::new();
        out.extend_from_slice(b"\xfftOc");
        out.extend_from_slice(&2u32.to_be_bytes());
        let mut count = 0u32;
        for b in 0u8..=255 {
            while (count as usize) < sorted.len() && sorted[count as usize].as_bytes()[0] <= b {
                count += 1;
            }
            out.extend_from_slice(&count.to_be_bytes());
        }
        for o in &sorted {
            out.extend_from_slice(o.as_bytes());
        }
        // CRC32 + 4-byte offsets
        out.resize(out.len() + sorted.len() * 8, 0);
        // Trailing pack checksum + idx checksum
        out.extend_from_slice(pack_hash.as_bytes());
        out.resize(out.len() + pack_hash.format().oid_len(), 0);
        out
    }

    #[test]
    fn windows_filetime_conversion_handles_epoch_subsecond_and_pre_1970() {
        assert_eq!(windows_filetime_to_unix(116_444_736_000_000_000), Some((0, 0)));
        // 2026-12-13T00:00:00.1234567Z -> 1_797_120_000s + 123_456_700ns
        let ticks = 116_444_736_000_000_000u64 + 1_797_120_000u64 * 10_000_000 + 1_234_567;
        assert_eq!(windows_filetime_to_unix(ticks), Some((1_797_120_000, 123_456_700)));
        // 100ns before Unix epoch: sec = -1, nsec = 999_999_900.
        assert_eq!(windows_filetime_to_unix(116_444_735_999_999_999), Some((-1, 999_999_900)));
        // Year 1601 tick 0 and u64::MAX must both convert cleanly without overflow.
        assert_eq!(windows_filetime_to_unix(0), Some((-11_644_473_600, 0)));
        assert!(windows_filetime_to_unix(u64::MAX).is_some());
    }

    #[test]
    fn idx_parser_rejects_malformed_inputs_and_loose_shadow_marks_ambiguous() {
        let root = temp_objects_dir("idx-strict");
        let pack_hash = GitOid::Sha1([0x11u8; 20]);
        let hex_pack = pack_hash.to_hex();
        let pack_path = root.join(format!("objects/pack/pack-{hex_pack}.pack"));
        let idx_path = root.join(format!("objects/pack/pack-{hex_pack}.idx"));
        let oid_a = GitOid::Sha1([0x02u8; 20]);
        let oid_b = GitOid::Sha1([0xab; 20]);

        // 1. Unindexed .pack fails closed (ObjectIndex::scan returns None).
        fs::write(&pack_path, b"PACK").unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none(), "pack without .idx must disable cache");

        // 2. Valid v2 .idx parses cleanly and proves disjoint store.
        let valid_idx = build_valid_v2_idx(pack_hash, &[oid_a, oid_b]);
        fs::write(&idx_path, &valid_idx).unwrap();
        let idx = ObjectIndex::scan(&root, ObjectFormat::Sha1).expect("valid v2 .idx must load");
        assert!(idx.store_is_disjoint);
        assert_eq!(idx.locate(&oid_a), ObjectLocation::UniquePack(0));
        assert_eq!(idx.locate(&oid_b), ObjectLocation::UniquePack(0));
        assert_eq!(idx.locate(&GitOid::Sha1([0xffu8; 20])), ObjectLocation::Missing);

        // 3. Loose file at oid_a creates loose+pack duplicate -> Ambiguous & non-disjoint!
        let a_hex = oid_a.to_hex();
        let loose_dir = root.join("objects").join(&a_hex[..2]);
        fs::create_dir_all(&loose_dir).unwrap();
        fs::write(loose_dir.join(&a_hex[2..]), b"shadow").unwrap();
        let idx_dup = ObjectIndex::scan(&root, ObjectFormat::Sha1).expect("scan succeeds with non-disjoint flag");
        assert!(!idx_dup.store_is_disjoint);
        assert_eq!(idx_dup.locate(&oid_a), ObjectLocation::Ambiguous);
        assert_eq!(idx_dup.locate(&oid_b), ObjectLocation::UniquePack(0));
        fs::remove_dir_all(&loose_dir).unwrap();

        // 4. Bad magic, bad version, unsorted OIDs, or mismatched pack checksum ALL fail closed.
        let mut bad_magic = valid_idx.clone();
        bad_magic[0] = 0x00;
        fs::write(&idx_path, &bad_magic).unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none());

        let mut bad_ver = valid_idx.clone();
        bad_ver[7] = 3;
        fs::write(&idx_path, &bad_ver).unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none());

        let mut bad_cksum = valid_idx.clone();
        let len = bad_cksum.len();
        bad_cksum[len - 40] ^= 0xff;
        fs::write(&idx_path, &bad_cksum).unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none());

        let mut dup_oid_idx = build_valid_v2_idx(pack_hash, &[oid_a, oid_a]);
        fs::write(&idx_path, &dup_oid_idx).unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none(), "duplicate/unsorted OIDs in .idx must fail closed");
        dup_oid_idx.clear();

        // 5. Restore valid .idx; verify legacy info/grafts disables cache fail-closed.
        fs::write(&idx_path, &valid_idx).unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_some());
        let grafts = root.join("info/grafts");
        fs::create_dir_all(grafts.parent().unwrap()).unwrap();
        fs::write(&grafts, format!("{}\n", oid_a.to_hex())).unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none(), "active legacy info/grafts must disable disk cache");
        fs::remove_file(&grafts).unwrap();

        // 6. P4-1: uppercase-hex loose fanout dir disables cache fail-closed (case-insensitive FS shadowing).
        let upper_dir = root.join("objects/AA");
        fs::create_dir_all(&upper_dir).unwrap();
        fs::write(upper_dir.join("bb".repeat(19)), b"shadow").unwrap();
        assert!(ObjectIndex::scan(&root, ObjectFormat::Sha1).is_none(), "uppercase loose hex dir must disable disk cache");
        fs::remove_dir_all(&upper_dir).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
