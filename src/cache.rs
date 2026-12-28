//! What the hooks verified, so that the next one can go on from there: the Frontier, in
//! `<git-common-dir>/bolt-frontier/`. It is bound to the files of Git's object store as they were, and to
//! a state of the Notebook. If either has changed in a way that could matter, it is not used, and
//! everything is verified again. Nothing is lost with it but time.
//!
//! The commands that people run never read it, and `GIT_BOLT_NO_CACHE=1` turns it off.

mod catalog;
mod frontier;
pub(crate) use catalog::Fact;
pub(crate) use frontier::Frontier;

use crate::canonical::hash_with_context;
use crate::copies;
use crate::digest::B3Digest;
use crate::fsutil::read_regular_file;
use crate::git::{GitOid, ObjectFormat};
use crate::hex::is_lower_hex;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn enabled() -> bool {
    !crate::hooks::env_flag("GIT_BOLT_NO_CACHE")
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

    #[cfg(unix)]
    fn stable_before(self, cutoff: (i64, i64)) -> bool {
        (self.ctime_sec, self.ctime_nsec) < cutoff && (self.mtime_sec, self.mtime_nsec) < cutoff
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PackIdentity {
    hash: GitOid,
    pack_fp: FileFingerprint,
    idx_fp: FileFingerprint,
}

/// Whether a file like `info/alternates` says anything, or there is something that cannot be read.
fn has_active_lines(path: &Path) -> bool {
    // As Git reads it: only an empty line, or one that begins with `#`, says nothing.
    match read_regular_file(path, 1 << 20, "file") {
        Ok(raw) => raw.unwrap_or_default().split(|&b| b == b'\n').any(|l| !l.is_empty() && l[0] != b'#'),
        Err(_) => true,
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

/// Returns `Some(None)` if `path` does not exist (without following symlinks),
/// `Some(Some(meta))` if it exists, or `None` on I/O error.
fn absent_or_meta(path: &Path) -> Option<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Some(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

/// True when `path` is absent (no file or symlink) or is a real (non-symlink) directory.
fn absent_or_real_dir(path: &Path) -> bool {
    match absent_or_meta(path) {
        Some(None) => true,
        Some(Some(meta)) => meta.file_type().is_dir(),
        None => false,
    }
}

fn parse_pack_stem(name: &str, suffix: &str, format: ObjectFormat) -> Option<GitOid> {
    let stem = name.strip_prefix("pack-")?.strip_suffix(suffix)?;
    GitOid::from_hex(stem, format).ok()
}

/// Whether this is the name of a loose object, or of a directory with such. `None` if it is one but for
/// uppercase letters: on a Mac or on Windows, that is the same file as the one in lowercase.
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

fn loose_path(common: &Path, oid: &GitOid) -> PathBuf {
    copies::loose_path(&common.join("objects"), oid)
}

// Only listed files can supply new facts. An unchanged frontier usually
// needs no pack index reads; an oversized loose set needs a disjointness check.
struct StoreFiles {
    format: ObjectFormat,
    /// `multi-pack-index`, and the files in `multi-pack-index.d/`, by their path under `objects/pack/`.
    midx: BTreeMap<String, FileFingerprint>,
    packs: Vec<PackIdentity>,
    loose: HashMap<GitOid, FileFingerprint>,
}

fn midx_path(common_dir: &Path, name: &str) -> PathBuf {
    common_dir.join("objects/pack").join(name)
}

fn index_path(common_dir: &Path, id: &PackIdentity) -> PathBuf {
    common_dir.join("objects/pack").join(format!("pack-{}.idx", id.hash.to_hex()))
}

impl StoreFiles {
    fn scan(common_dir: &Path, format: ObjectFormat) -> Option<Self> {
        let objects_dir = common_dir.join("objects");
        if !is_real_dir(&objects_dir)
            || !absent_or_real_dir(&objects_dir.join("info"))
            || !absent_or_real_dir(&common_dir.join("info"))
            || has_active_lines(&objects_dir.join("info").join("alternates"))
            || has_active_lines(&common_dir.join("info").join("grafts"))
        {
            return None;
        }

        // Packs that Git can use: each has an index beside it, and every index has its pack.
        let mut pack_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let mut idx_paths: HashMap<GitOid, PathBuf> = HashMap::new();
        let pack_dir = objects_dir.join("pack");
        if let Some(pack_meta) = absent_or_meta(&pack_dir)? {
            if !pack_meta.file_type().is_dir() {
                return None;
            }
            for entry in fs::read_dir(&pack_dir).ok()? {
                let entry = entry.ok()?;
                let fname = entry.file_name();
                let name = fname.to_str()?;
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".pack") {
                    if pack_paths.insert(parse_pack_stem(name, ".pack", format)?, entry.path()).is_some() {
                        return None;
                    }
                } else if lower.ends_with(".idx") && idx_paths.insert(parse_pack_stem(name, ".idx", format)?, entry.path()).is_some() {
                    return None;
                }
            }
        }
        if idx_paths.len() != pack_paths.len() {
            return None;
        }
        let mut packs = Vec::with_capacity(pack_paths.len());
        for (hash, pack_path) in pack_paths {
            let idx_path = idx_paths.get(&hash)?;
            let id = PackIdentity { hash, pack_fp: FileFingerprint::from_regular_file(&pack_path)?, idx_fp: FileFingerprint::from_regular_file(idx_path)? };
            packs.push(id);
        }
        packs.sort_unstable_by_key(|p| p.hash);
        let mut midx = BTreeMap::new();
        let (flat, chain) = ("multi-pack-index", "multi-pack-index.d");
        let flat_path = midx_path(common_dir, flat);
        if let Some(meta) = absent_or_meta(&flat_path)? {
            midx.insert(flat.to_owned(), FileFingerprint::from_metadata(&meta)?);
        }
        let chain_path = midx_path(common_dir, chain);
        if let Some(meta) = absent_or_meta(&chain_path)? {
            if !meta.file_type().is_dir() {
                return None;
            }
            for entry in fs::read_dir(&chain_path).ok()? {
                let entry = entry.ok()?;
                midx.insert(format!("{chain}/{}", entry.file_name().to_str()?), FileFingerprint::from_regular_file(&entry.path())?);
            }
        }

        // Loose objects.
        let hex_len = format.hex_len();
        let loose_rest_len = hex_len - 2;
        let mut names = Vec::new();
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
                if !canonical_hex_name(fstr, loose_rest_len)? {
                    continue;
                }
                hex_buf[2..hex_len].copy_from_slice(fstr.as_bytes());
                let full_hex = std::str::from_utf8(&hex_buf[..hex_len]).ok()?;
                let oid = GitOid::from_hex(full_hex, format).ok()?;
                names.push(oid);
            }
        }
        let mut files = Self { format, midx, packs, loose: HashMap::with_capacity(names.len()) };
        for oid in names {
            let fp = FileFingerprint::from_regular_file(&loose_path(common_dir, &oid))?;
            files.loose.insert(oid, fp);
        }
        Some(files)
    }
}

fn put_u32_count(out: &mut Vec<u8>, n: usize) -> Option<()> {
    out.extend_from_slice(&u32::try_from(n).ok()?.to_le_bytes());
    Some(())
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

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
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

    /// Decode a `u32` count bounded strictly by remaining bytes in the buffer (no arbitrary repo cap!).
    fn count_bounded(&mut self, min_item_bytes: usize) -> Option<usize> {
        let n = usize::try_from(self.u32()?).ok()?;
        let need = n.checked_mul(min_item_bytes)?;
        (need <= self.remaining()).then_some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;

    #[test]
    fn times_of_windows_are_converted() {
        assert_eq!(windows_filetime_to_unix(116_444_736_000_000_000), Some((0, 0)));
        // 2026-12-13T00:00:00.1234567Z
        let ticks = 116_444_736_000_000_000u64 + 1_797_120_000u64 * 10_000_000 + 1_234_567;
        assert_eq!(windows_filetime_to_unix(ticks), Some((1_797_120_000, 123_456_700)));
        assert_eq!(windows_filetime_to_unix(116_444_735_999_999_999), Some((-1, 999_999_900)));
        assert_eq!(windows_filetime_to_unix(0), Some((-11_644_473_600, 0)));
        assert!(windows_filetime_to_unix(u64::MAX).is_some());
    }

    /// Other places that Git reads objects from, and files that can change without a sign of it.
    #[test]
    fn a_store_with_anything_unusual_in_it_is_not_used() {
        const PACK: GitOid = GitOid::Sha1([0x11; 20]);
        let store = || {
            let dir = TempDir::create("store").unwrap();
            for sub in ["objects/pack", "objects/info", "info"] {
                fs::create_dir_all(dir.path().join(sub)).unwrap();
            }
            for end in ["pack", "idx"] {
                fs::write(dir.path().join(format!("objects/pack/pack-{}.{end}", PACK.to_hex())), b"x").unwrap();
            }
            dir
        };
        let is_ok = |dir: &TempDir| StoreFiles::scan(dir.path(), ObjectFormat::Sha1).is_some();
        let (rest, upper) = ("ab".repeat(19), "AB".repeat(19));
        let write = |dir: &TempDir, file: &str, text: &str| {
            let path = dir.path().join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        for (file, text, is_used) in [
            (&*format!("objects/ab/{rest}"), "x", true),
            ("objects/ab/tmp_obj_1234", "x", true),
            ("objects/abc/def", "x", true),
            ("objects/pack/tmp_pack_1234", "x", true),
            ("objects/info/alternates", "# a comment\n\n", true),
            ("objects/info/alternates", "/another/store\n", false),
            ("objects/info/alternates", " # no comment\n", false),
            ("objects/info/alternates/file", "x", false),
            ("info/grafts", "x\n", false),
            (&format!("objects/ab/{upper}"), "x", false),
            (&format!("objects/AB/{rest}"), "x", false),
            ("objects/pack/of-another-name.pack", "x", false),
            (&format!("objects/pack/pack-{}.pack", "2".repeat(40)), "without an index", false),
            (&format!("objects/pack/pack-{}.idx", "2".repeat(40)), "without a pack", false),
            (&format!("objects/pack/pack-{}.PACK", "2".repeat(40)), "uppercase pack", false),
            (&format!("objects/pack/pack-{}.IDX", "2".repeat(40)), "uppercase idx", false),
            ("objects/pack/multi-pack-index/file", "x", false),
            ("objects/pack/multi-pack-index.d/file/file", "x", false),
        ] {
            let dir = store();
            write(&dir, file, text);
            assert_eq!(is_ok(&dir), is_used, "{file} with {text:?}");
        }
        // The same names, but of a file and not of a directory, or of a link to one.
        for name in ["objects/pack/multi-pack-index.d", "objects/ab", "objects/info", "info"] {
            let dir = store();
            let p = dir.path().join(name);
            if p.is_dir() {
                fs::remove_dir_all(&p).unwrap();
            }
            write(&dir, name, "x");
            assert!(!is_ok(&dir), "{name}");
        }
        // Paired uppercase `.PACK`/`.IDX` extensions must fail closed independently of orphan checks.
        for (p_ext, i_ext) in [("PACK", "IDX"), ("PACK", "idx"), ("pack", "IDX")] {
            let dir = store();
            let stem = "2".repeat(40);
            write(&dir, &format!("objects/pack/pack-{stem}.{p_ext}"), "x");
            write(&dir, &format!("objects/pack/pack-{stem}.{i_ext}"), "x");
            assert!(!is_ok(&dir), "paired .{p_ext}/.{i_ext}");
        }
        #[cfg(unix)]
        for name in [
            "objects",
            "objects/pack",
            "objects/info",
            "info",
            "objects/pack/multi-pack-index.d",
            "objects/ab",
            &format!("objects/ab/{rest}"),
            &format!("objects/pack/pack-{}.pack", PACK.to_hex()),
        ] {
            let (dir, elsewhere) = (store(), TempDir::create("elsewhere").unwrap());
            write(&dir, &format!("objects/ab/{rest}"), "x");
            write(&dir, "objects/pack/multi-pack-index.d/multi-pack-index-chain", "");
            let moved = elsewhere.path().join("moved");
            fs::rename(dir.path().join(name), &moved).unwrap();
            std::os::unix::fs::symlink(moved, dir.path().join(name)).unwrap();
            assert!(!is_ok(&dir), "symlinked {name}");
        }
        // Dangling symlinks at optional store paths must also disable the frontier cache.
        #[cfg(unix)]
        for name in ["objects/pack", "objects/info", "info", "objects/pack/multi-pack-index", "objects/pack/multi-pack-index.d"] {
            let dir = store();
            let target = dir.path().join(name);
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&target).unwrap();
                } else {
                    fs::remove_file(&target).unwrap();
                }
            }
            std::os::unix::fs::symlink(dir.path().join("nonexistent-target"), &target).unwrap();
            assert!(!is_ok(&dir), "dangling symlink {name}");
        }
    }
}
