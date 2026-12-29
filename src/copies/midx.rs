//! Verification of Git's `multi-pack-index` (flat and incremental chains in `multi-pack-index.d/`).
//!
//! A `multi-pack-index` maps `(oid) -> (pack, offset)`. If it points to a pack without a `.idx` or to a
//! different offset than that pack's `.idx` records, Git could read one object during verification and
//! another object when the MIDX is absent or rewritten. Every entry in a MIDX must match a validated `.idx`.

use super::PackIndex;
use crate::fsutil::{is_there, open_regular_file_io, read_regular_file, refuse_symlink};
use crate::git::{GitOid, ObjectFormat};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum size for a `multi-pack-index-chain` list of hex layer checksums.
const MAX_CHAIN_BYTES: u64 = 16 << 20;

/// Reads a regular file atomically without following symlinks or blocking on a FIFO.
pub(super) fn read_regular_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = open_regular_file_io(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(raw)
}

/// Checks that every `multi-pack-index` (and every layer of `multi-pack-index.d/`) in `pack_dir`
/// references only packs in `packs` and agrees with their `.idx` files on every `(oid, offset)`.
pub(crate) fn verify_midx(pack_dir: &Path, packs: &[(PathBuf, &PackIndex)], format: ObjectFormat) -> Result<(), String> {
    let flat = pack_dir.join("multi-pack-index");
    let chain_dir = pack_dir.join("multi-pack-index.d");
    let has_flat = is_there(&flat)?;
    let has_chain = is_there(&chain_dir)?;
    if !has_flat && !has_chain {
        return Ok(());
    }
    let mut by_name: HashMap<OsString, &PackIndex> = HashMap::with_capacity(packs.len());
    for (path, index) in packs {
        if let Some(name) = path.file_name() {
            by_name.insert(name.to_os_string(), *index);
        }
    }
    if has_flat {
        check_layer(&flat, format, &by_name, None)?;
    }
    if has_chain {
        refuse_symlink(&chain_dir)?;
        let chain_file = chain_dir.join("multi-pack-index-chain");
        let raw =
            read_regular_file(&chain_file, MAX_CHAIN_BYTES, "multi-pack-index-chain")?.ok_or_else(|| format!("read {}: not found", chain_file.display()))?;
        let text = String::from_utf8(raw).map_err(|e| format!("read {}: {e}", chain_file.display()))?;
        if !text.is_empty() {
            let mut seen_layers = HashSet::new();
            let body = text.strip_suffix('\n').unwrap_or(&text);
            for line in body.split('\n') {
                if !is_chain_hash(line, format) {
                    return Err(format!("{}: invalid multi-pack-index-chain entry {line:?}", chain_file.display()));
                }
                if !seen_layers.insert(line) {
                    return Err(format!("{}: duplicate multi-pack-index-chain entry {line:?}", chain_file.display()));
                }
                let expected_trailer = GitOid::from_hex(line, format).expect("validated hex matches format");
                let layer = chain_dir.join(format!("multi-pack-index-{line}.midx"));
                check_layer(&layer, format, &by_name, Some(&expected_trailer))?;
            }
        }
    }
    Ok(())
}

/// Each line in `multi-pack-index-chain` is a canonical lowercase object-format hex checksum.
fn is_chain_hash(line: &str, format: ObjectFormat) -> bool {
    line.len() == format.oid_len() * 2 && line.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_layer(path: &Path, format: ObjectFormat, by_name: &HashMap<OsString, &PackIndex>, expected_trailer: Option<&GitOid>) -> Result<(), String> {
    let bad = |why: &str| format!("{}: {why}", path.display());
    let width = format.oid_len();
    let raw = read_regular_bytes(path)?;
    if raw.len() < 12 + 12 + width {
        return Err(bad("not a valid multi-pack-index"));
    }
    let expected_hash_id = if format == ObjectFormat::Sha1 { 1u8 } else { 2u8 };
    if &raw[0..4] != b"MIDX" || raw[4] != 1 || raw[5] != expected_hash_id {
        return Err(bad("unsupported multi-pack-index version or format"));
    }
    let num_chunks = usize::from(raw[6]);
    let num_packs = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    let table_end =
        12usize.checked_add((num_chunks + 1).checked_mul(12).ok_or_else(|| bad("chunk table overflow"))?).ok_or_else(|| bad("chunk table overflow"))?;
    let data_end = raw.len() - width;
    if table_end > data_end {
        return Err(bad("truncated chunk table"));
    }
    if let Some(expected) = expected_trailer
        && &raw[data_end..] != expected.as_bytes()
    {
        return Err(bad("multi-pack-index trailer does not match chain entry"));
    }
    let mut entries = Vec::with_capacity(num_chunks + 1);
    let mut prev_off = table_end as u64;
    for i in 0..=num_chunks {
        let at = 12 + i * 12;
        let id: [u8; 4] = raw[at..at + 4].try_into().unwrap();
        let off = u64::from_be_bytes(raw[at + 4..at + 12].try_into().unwrap());
        if off < prev_off || off > data_end as u64 {
            return Err(bad("invalid chunk offset"));
        }
        prev_off = off;
        entries.push((id, usize::try_from(off).map_err(|_| bad("chunk offset overflow"))?));
    }
    if entries.last().map(|(id, _)| *id) != Some([0; 4]) {
        return Err(bad("missing chunk table terminator"));
    }
    let mut chunks: HashMap<[u8; 4], &[u8]> = HashMap::with_capacity(num_chunks);
    for pair in entries.windows(2) {
        let (id, start) = pair[0];
        let (_, end) = pair[1];
        if chunks.insert(id, &raw[start..end]).is_some() {
            return Err(bad("duplicate chunk"));
        }
    }

    // Parse PNAM: `num_packs` NUL-terminated filenames belonging to this layer (0-indexed in OOFF).
    let mut layer_packs = Vec::new();
    if num_packs > 0 {
        let pnam = chunks.get(b"PNAM").ok_or_else(|| bad("missing PNAM chunk"))?;
        // Each valid pack entry is at least one non-NUL byte plus its NUL terminator.
        if num_packs > pnam.len() / 2 {
            return Err(bad("truncated PNAM chunk"));
        }
        layer_packs.reserve_exact(num_packs);
        let mut rest = *pnam;
        for _ in 0..num_packs {
            let nul = rest.iter().position(|&b| b == 0).ok_or_else(|| bad("truncated PNAM chunk"))?;
            if nul == 0 {
                return Err(bad("empty pack name in PNAM"));
            }
            let name = os_from_bytes(&rest[..nul]).ok_or_else(|| bad("invalid pack name encoding in PNAM"))?;
            if !by_name.contains_key(&name) {
                return Err(bad(&format!("references pack {} which has no validated index here", name.to_string_lossy())));
            }
            layer_packs.push(name);
            rest = &rest[nul + 1..];
        }
        if rest.iter().any(|&b| b != 0) {
            return Err(bad("unexpected trailing bytes in PNAM"));
        }
    }

    let oidf = chunks.get(b"OIDF").ok_or_else(|| bad("missing OIDF chunk"))?;
    if oidf.len() != 1024 {
        return Err(bad("invalid OIDF chunk size"));
    }
    let mut counts = [0usize; 256];
    let mut prev_count = 0usize;
    for (slot, chunk) in counts.iter_mut().zip(oidf.chunks_exact(4)) {
        let c = usize::try_from(u32::from_be_bytes(chunk.try_into().unwrap())).map_err(|_| bad("OID count overflow"))?;
        if c < prev_count {
            return Err(bad("non-monotonic OIDF fanout"));
        }
        *slot = c;
        prev_count = c;
    }
    let n_oids = prev_count;
    if n_oids == 0 {
        return Ok(());
    }
    let oidl = chunks.get(b"OIDL").ok_or_else(|| bad("missing OIDL chunk"))?;
    let ooff = chunks.get(b"OOFF").ok_or_else(|| bad("missing OOFF chunk"))?;
    let loff = chunks.get(b"LOFF").copied();
    if oidl.len() != n_oids.checked_mul(width).ok_or_else(|| bad("OIDL size overflow"))?
        || ooff.len() != n_oids.checked_mul(8).ok_or_else(|| bad("OOFF size overflow"))?
    {
        return Err(bad("OIDL or OOFF size mismatch"));
    }
    if loff.is_some_and(|b| !b.len().is_multiple_of(8)) {
        return Err(bad("invalid LOFF chunk size"));
    }

    let mut prev_oid: Option<&[u8]> = None;
    for i in 0..n_oids {
        let oid_bytes = &oidl[i * width..(i + 1) * width];
        if let Some(prev) = prev_oid
            && prev >= oid_bytes
        {
            return Err(bad("unsorted or duplicate OID in multi-pack-index"));
        }
        prev_oid = Some(oid_bytes);
        let oid = GitOid::from_bytes(oid_bytes, format).expect("width matches format");
        let pack_id = u32::from_be_bytes(ooff[i * 8..i * 8 + 4].try_into().unwrap()) as usize;
        let off32 = u32::from_be_bytes(ooff[i * 8 + 4..i * 8 + 8].try_into().unwrap());
        // Per gitformat-pack(5) and Git's `nth_midxed_offset`, bit 31 selects an index
        // in `LOFF` only when the optional `LOFF` chunk is present; without `LOFF`, every
        // offset is < 2^32 and `OOFF` stores raw unsigned 32-bit offsets (including 2..4 GiB).
        let offset = if let Some(loff) = loff
            && off32 & 0x8000_0000 != 0
        {
            let at = ((off32 & 0x7fff_ffff) as usize).checked_mul(8).ok_or_else(|| bad("LOFF index overflow"))?;
            let end = at.checked_add(8).ok_or_else(|| bad("LOFF index overflow"))?;
            u64::from_be_bytes(loff.get(at..end).ok_or_else(|| bad("LOFF index out of bounds"))?.try_into().unwrap())
        } else {
            u64::from(off32)
        };
        let pack_name = layer_packs.get(pack_id).ok_or_else(|| bad("pack ID out of range"))?;
        let pack_idx = by_name.get(pack_name).copied().ok_or_else(|| bad("missing pack index"))?;
        if !pack_idx.find(&oid).any(|slot| pack_idx.offset(slot) == Some(offset)) {
            return Err(bad(&format!("disagrees with {} on object {}", pack_name.to_string_lossy(), oid.to_hex())));
        }
    }
    for (first, &end) in counts.iter().enumerate() {
        let start = if first == 0 { 0 } else { counts[first - 1] };
        if start < end && (oidl[start * width] != first as u8 || oidl[(end - 1) * width] != first as u8) {
            return Err(bad("OIDF fanout disagrees with OIDL"));
        }
    }
    Ok(())
}

fn os_from_bytes(bytes: &[u8]) -> Option<OsString> {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Some(OsStr::from_bytes(bytes).to_os_string())
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(OsString::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("git-bolt-midx-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Build a minimal syntactically valid MIDX v1 layer with an empty OIDF (0 objects)
    /// and caller-supplied `num_packs` header count.
    fn minimal_midx(format: ObjectFormat, num_packs: u32, pnam: Option<&[u8]>) -> Vec<u8> {
        let hash_id = if format == ObjectFormat::Sha1 { 1u8 } else { 2u8 };
        let mut chunks: Vec<([u8; 4], Vec<u8>)> = Vec::new();
        if let Some(p) = pnam {
            chunks.push((*b"PNAM", p.to_vec()));
        }
        chunks.push((*b"OIDF", vec![0u8; 1024]));
        let mut out = Vec::new();
        out.extend_from_slice(b"MIDX");
        out.push(1); // version
        out.push(hash_id);
        out.push(chunks.len() as u8);
        out.push(0); // base layers
        out.extend_from_slice(&num_packs.to_be_bytes());
        let mut off = (12 + (chunks.len() + 1) * 12) as u64;
        for (id, data) in &chunks {
            out.extend_from_slice(id);
            out.extend_from_slice(&off.to_be_bytes());
            off += data.len() as u64;
        }
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&off.to_be_bytes());
        for (_, data) in &chunks {
            out.extend_from_slice(data);
        }
        out.extend_from_slice(&vec![0u8; format.oid_len()]); // trailing checksum
        out
    }

    #[test]
    fn crafted_midx_huge_num_packs_returns_err_without_oom() {
        let dir = unique_temp_dir("huge-packs");
        let midx_path = dir.join("multi-pack-index");
        // Both missing-PNAM and tiny-PNAM variants with num_packs = u32::MAX must fail cleanly
        // without attempting a ~103 GiB Vec::with_capacity allocation.
        for (pnam, want) in [(None, "missing PNAM chunk"), (Some(&b"a\0"[..]), "truncated PNAM chunk")] {
            fs::write(&midx_path, minimal_midx(ObjectFormat::Sha1, u32::MAX, pnam)).unwrap();
            let err = verify_midx(&dir, &[], ObjectFormat::Sha1).unwrap_err();
            assert!(err.contains(want), "expected {want:?}, got: {err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn midx_chain_rejects_path_traversal_and_non_hex_entries() {
        let dir = unique_temp_dir("chain-traversal");
        let pack_dir = dir.join("pack");
        let chain_dir = pack_dir.join("multi-pack-index.d");
        fs::create_dir_all(&chain_dir).unwrap();
        // Place a valid empty MIDX outside `multi-pack-index.d/` at the exact traversal target so
        // an unvalidated `chain_dir.join(format!("multi-pack-index-{line}.midx"))` would follow
        // `..` and return `Ok(())`.
        let escaped = dir.join("escaped.midx");
        fs::write(&escaped, minimal_midx(ObjectFormat::Sha1, 0, None)).unwrap();
        let traversal = "../".repeat(2) + "escaped";
        // Notice: `multi-pack-index-../../escaped.midx` resolves inside `dir` when the prefix is a
        // sibling directory, so also create that dummy directory to make traversal resolvable.
        fs::create_dir_all(chain_dir.join("multi-pack-index-..")).unwrap();
        fs::write(chain_dir.join("multi-pack-index-chain"), format!("../{traversal}\n")).unwrap();
        let err = verify_midx(&pack_dir, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("invalid multi-pack-index-chain entry"), "got: {err}");

        // Valid-looking non-lowercase / wrong-length / blank / CRLF entries are also rejected.
        for bad_entry in ["deadbeef", &"A".repeat(40), &"0".repeat(64), "", &format!("{}\r", "0".repeat(40))] {
            fs::write(chain_dir.join("multi-pack-index-chain"), format!("{bad_entry}\n")).unwrap();
            let err = verify_midx(&pack_dir, &[], ObjectFormat::Sha1).unwrap_err();
            assert!(err.contains("invalid multi-pack-index-chain entry"), "entry {bad_entry:?} gave: {err}");
        }

        // Duplicate entries and filename-to-trailer checksum mismatch fail closed.
        let h = "11".repeat(20);
        let mut layer = minimal_midx(ObjectFormat::Sha1, 0, None);
        let len = layer.len();
        layer[len - 20..].fill(0x22); // mismatched trailer
        fs::write(chain_dir.join(format!("multi-pack-index-{h}.midx")), &layer).unwrap();
        fs::write(chain_dir.join("multi-pack-index-chain"), format!("{h}\n")).unwrap();
        let err = verify_midx(&pack_dir, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("multi-pack-index trailer does not match chain entry"), "got: {err}");

        layer[len - 20..].fill(0x11); // matching trailer
        fs::write(chain_dir.join(format!("multi-pack-index-{h}.midx")), &layer).unwrap();
        verify_midx(&pack_dir, &[], ObjectFormat::Sha1).unwrap();
        fs::write(chain_dir.join("multi-pack-index-chain"), format!("{h}\n{h}\n")).unwrap();
        let err = verify_midx(&pack_dir, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("duplicate multi-pack-index-chain entry"), "got: {err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn verify_midx_rejects_symlinks_and_fifos_without_blocking() {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;

        let assert_fifo_fails_fast = |pack_dir: PathBuf, fifo: &Path, label: &str| {
            let status = Command::new("mkfifo").arg(fifo).status().expect("mkfifo should run on Unix");
            assert!(status.success(), "mkfifo failed for {label}");
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(verify_midx(&pack_dir, &[], ObjectFormat::Sha1));
            });
            let err = rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| panic!("verify_midx blocked on a FIFO at {label}")).unwrap_err();
            assert!(err.contains("no regular file"), "{label} FIFO gave: {err}");
        };

        let dir = unique_temp_dir("midx-symlinks-fifos");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let h = "33".repeat(20);
        let mut valid_layer = minimal_midx(ObjectFormat::Sha1, 0, None);
        let len = valid_layer.len();
        valid_layer[len - 20..].fill(0x33);
        let out_midx = outside.join("multi-pack-index");
        fs::write(&out_midx, &valid_layer).unwrap();
        let out_chain_dir = outside.join("multi-pack-index.d");
        fs::create_dir_all(&out_chain_dir).unwrap();
        fs::write(out_chain_dir.join(format!("multi-pack-index-{h}.midx")), &valid_layer).unwrap();
        let out_chain_file = out_chain_dir.join("multi-pack-index-chain");
        fs::write(&out_chain_file, format!("{h}\n")).unwrap();
        // Baseline: the non-symlinked outside fixtures pass `verify_midx` cleanly.
        verify_midx(&outside, &[], ObjectFormat::Sha1).unwrap();

        // 1. Symlinked flat `multi-pack-index` pointing to a valid MIDX outside fails closed.
        let p1 = dir.join("p1");
        fs::create_dir_all(&p1).unwrap();
        symlink(&out_midx, p1.join("multi-pack-index")).unwrap();
        let err = verify_midx(&p1, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("no regular file"), "symlinked flat midx gave: {err}");

        // 2. Symlinked `multi-pack-index.d` directory fails closed.
        let p2 = dir.join("p2");
        fs::create_dir_all(&p2).unwrap();
        symlink(&out_chain_dir, p2.join("multi-pack-index.d")).unwrap();
        let err = verify_midx(&p2, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("symbolic link"), "symlinked chain dir gave: {err}");

        // 3. Symlinked `multi-pack-index-chain` file fails closed.
        let p3 = dir.join("p3");
        let p3_chain = p3.join("multi-pack-index.d");
        fs::create_dir_all(&p3_chain).unwrap();
        fs::write(p3_chain.join(format!("multi-pack-index-{h}.midx")), &valid_layer).unwrap();
        symlink(&out_chain_file, p3_chain.join("multi-pack-index-chain")).unwrap();
        let err = verify_midx(&p3, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("no regular file"), "symlinked chain file gave: {err}");

        // 4. Symlinked incremental `.midx` layer fails closed.
        let p4 = dir.join("p4");
        let p4_chain = p4.join("multi-pack-index.d");
        fs::create_dir_all(&p4_chain).unwrap();
        fs::write(p4_chain.join("multi-pack-index-chain"), format!("{h}\n")).unwrap();
        symlink(&out_midx, p4_chain.join(format!("multi-pack-index-{h}.midx"))).unwrap();
        let err = verify_midx(&p4, &[], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("no regular file"), "symlinked layer gave: {err}");

        // 5. FIFO at `multi-pack-index` and `multi-pack-index-chain` fail immediately without blocking.
        let p5 = dir.join("p5");
        fs::create_dir_all(&p5).unwrap();
        assert_fifo_fails_fast(p5.clone(), &p5.join("multi-pack-index"), "multi-pack-index");

        let p6 = dir.join("p6");
        let p6_chain = p6.join("multi-pack-index.d");
        fs::create_dir_all(&p6_chain).unwrap();
        assert_fifo_fails_fast(p6, &p6_chain.join("multi-pack-index-chain"), "multi-pack-index-chain");

        let _ = fs::remove_dir_all(&dir);
    }

    /// Write a minimal valid v2 `.idx` (and its trailing-checksum `.pack` partner) for sorted `(oid, offset)` pairs.
    fn write_pack_index(dir: &Path, stem: &str, format: ObjectFormat, entries: &[(GitOid, u64)]) -> (PathBuf, PackIndex) {
        let width = format.oid_len();
        let pack_checksum = vec![0xABu8; width];
        let idx_path = dir.join(format!("{stem}.idx"));
        let pack_path = dir.join(format!("{stem}.pack"));
        fs::write(&pack_path, &pack_checksum).unwrap();

        let mut counts = [0u32; 256];
        for (oid, _) in entries {
            let b = usize::from(oid.as_bytes()[0]);
            for slot in &mut counts[b..] {
                *slot += 1;
            }
        }
        let mut raw = Vec::new();
        raw.extend_from_slice(b"\xfftOc\0\0\0\x02");
        for c in counts {
            raw.extend_from_slice(&c.to_be_bytes());
        }
        for (oid, _) in entries {
            raw.extend_from_slice(oid.as_bytes());
        }
        raw.resize(raw.len() + entries.len() * 4, 0); // CRCs
        let mut off8 = Vec::new();
        for &(_, off) in entries {
            if off < 0x8000_0000 {
                raw.extend_from_slice(&(off as u32).to_be_bytes());
            } else {
                let idx = (off8.len() / 8) as u32;
                raw.extend_from_slice(&(0x8000_0000 | idx).to_be_bytes());
                off8.extend_from_slice(&off.to_be_bytes());
            }
        }
        raw.extend_from_slice(&off8);
        raw.extend_from_slice(&pack_checksum);
        raw.extend_from_slice(&vec![0xCDu8; width]);
        fs::write(&idx_path, &raw).unwrap();
        let parsed = PackIndex::read(&idx_path, format).unwrap();
        (idx_path, parsed)
    }

    /// Build a syntactically valid MIDX v1 layer containing `PNAM`, `OIDF`, `OIDL`, `OOFF`, and optional `LOFF`.
    fn build_midx(format: ObjectFormat, pack_idx_name: &str, entries: &[(GitOid, u32)], loff: Option<&[u8]>, trailer_byte: u8) -> Vec<u8> {
        let hash_id = if format == ObjectFormat::Sha1 { 1u8 } else { 2u8 };
        let mut pnam = pack_idx_name.as_bytes().to_vec();
        pnam.push(0);
        while !pnam.len().is_multiple_of(4) {
            pnam.push(0);
        }
        let mut counts = [0u32; 256];
        let mut oidl = Vec::new();
        let mut ooff = Vec::new();
        for &(oid, off32) in entries {
            let b = usize::from(oid.as_bytes()[0]);
            for slot in &mut counts[b..] {
                *slot += 1;
            }
            oidl.extend_from_slice(oid.as_bytes());
            ooff.extend_from_slice(&0u32.to_be_bytes());
            ooff.extend_from_slice(&off32.to_be_bytes());
        }
        let mut oidf = Vec::with_capacity(1024);
        for c in counts {
            oidf.extend_from_slice(&c.to_be_bytes());
        }
        let mut chunks: Vec<([u8; 4], Vec<u8>)> = vec![(*b"PNAM", pnam), (*b"OIDF", oidf), (*b"OIDL", oidl), (*b"OOFF", ooff)];
        if let Some(l) = loff {
            chunks.push((*b"LOFF", l.to_vec()));
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"MIDX");
        out.push(1);
        out.push(hash_id);
        out.push(chunks.len() as u8);
        out.push(0);
        out.extend_from_slice(&1u32.to_be_bytes());
        let mut off = (12 + (chunks.len() + 1) * 12) as u64;
        for (id, data) in &chunks {
            out.extend_from_slice(id);
            out.extend_from_slice(&off.to_be_bytes());
            off += data.len() as u64;
        }
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&off.to_be_bytes());
        for (_, data) in &chunks {
            out.extend_from_slice(data);
        }
        out.extend_from_slice(&vec![trailer_byte; format.oid_len()]);
        out
    }

    #[test]
    fn midx_without_loff_accepts_offsets_at_or_above_2gib_and_rejects_mismatch() {
        // Regression test for #279: when all pack offsets are < 2^32, Git omits the `LOFF` chunk
        // and stores raw unsigned 32-bit offsets in `OOFF` (so offsets in [2 GiB, 4 GiB) have bit 31 set).
        let dir = unique_temp_dir("no-loff-2gib");
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let sub = dir.join(format!("{format:?}"));
            fs::create_dir_all(&sub).unwrap();
            let make_oid = |lead: u8| {
                let mut raw = vec![0u8; format.oid_len()];
                raw[0] = lead;
                raw[1] = 0x42;
                GitOid::from_bytes(&raw, format).unwrap()
            };
            let entries = [
                (make_oid(0x10), 12u64),
                (make_oid(0x20), 0x8000_0000u64), // exact 2 GiB (bit 31 set, no LOFF)
                (make_oid(0x30), 0xAFFF_1234u64), // ~2.75 GiB (bit 31 set, no LOFF)
                (make_oid(0x40), 0xFFFF_FFFFu64), // 4 GiB - 1 (max raw 32-bit offset)
            ];
            let (idx_path, pack_idx) = write_pack_index(&sub, "pack-large", format, &entries);
            let ooff_entries: Vec<(GitOid, u32)> = entries.iter().map(|&(oid, off)| (oid, off as u32)).collect();

            // 1. Flat `multi-pack-index` without `LOFF` matching `.idx` succeeds.
            let midx = build_midx(format, "pack-large.idx", &ooff_entries, None, 0x55);
            fs::write(sub.join("multi-pack-index"), &midx).unwrap();
            verify_midx(&sub, &[(idx_path.clone(), &pack_idx)], format).unwrap();

            // 2. Incremental layer in `multi-pack-index.d/` without `LOFF` also succeeds.
            fs::remove_file(sub.join("multi-pack-index")).unwrap();
            let chain_dir = sub.join("multi-pack-index.d");
            fs::create_dir_all(&chain_dir).unwrap();
            let h = "55".repeat(format.oid_len());
            fs::write(chain_dir.join(format!("multi-pack-index-{h}.midx")), &midx).unwrap();
            fs::write(chain_dir.join("multi-pack-index-chain"), format!("{h}\n")).unwrap();
            verify_midx(&sub, &[(idx_path.clone(), &pack_idx)], format).unwrap();
            fs::remove_dir_all(&chain_dir).unwrap();

            // 3. A 1-byte disagreement on a >= 2 GiB offset without `LOFF` still fails closed.
            let mut bad_ooff = ooff_entries.clone();
            bad_ooff[2].1 += 1;
            fs::write(sub.join("multi-pack-index"), build_midx(format, "pack-large.idx", &bad_ooff, None, 0x55)).unwrap();
            let err = verify_midx(&sub, &[(idx_path.clone(), &pack_idx)], format).unwrap_err();
            assert!(err.contains("disagrees with pack-large.idx"), "{format:?} mismatch gave: {err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn midx_with_loff_decodes_64bit_offsets_and_rejects_bad_loff() {
        let dir = unique_temp_dir("with-loff-64bit");
        let make_oid = |lead: u8| {
            let mut raw = [0u8; 20];
            raw[0] = lead;
            raw[1] = 0x77;
            GitOid::from_bytes(&raw, ObjectFormat::Sha1).unwrap()
        };
        let entries = [
            (make_oid(0x10), 128u64),           // < 2 GiB (direct)
            (make_oid(0x20), 0x8000_0000u64),   // 2 GiB (LOFF[0])
            (make_oid(0x30), 0x1_0000_0042u64), // > 4 GiB (LOFF[1])
        ];
        let (idx_path, pack_idx) = write_pack_index(&dir, "pack-huge", ObjectFormat::Sha1, &entries);
        let ooff_entries = [
            (entries[0].0, 128u32),
            (entries[1].0, 0x8000_0000u32), // LOFF index 0
            (entries[2].0, 0x8000_0001u32), // LOFF index 1
        ];
        let mut loff = Vec::new();
        loff.extend_from_slice(&entries[1].1.to_be_bytes());
        loff.extend_from_slice(&entries[2].1.to_be_bytes());

        // 1. Valid `LOFF` matching `.idx` succeeds.
        fs::write(dir.join("multi-pack-index"), build_midx(ObjectFormat::Sha1, "pack-huge.idx", &ooff_entries, Some(&loff), 0x66)).unwrap();
        verify_midx(&dir, &[(idx_path.clone(), &pack_idx)], ObjectFormat::Sha1).unwrap();

        // 2. Non-8-byte-multiple `LOFF` (even when every referenced entry is in bounds) fails closed.
        let mut padded_loff = loff.clone();
        padded_loff.extend_from_slice(&[0u8; 4]);
        fs::write(dir.join("multi-pack-index"), build_midx(ObjectFormat::Sha1, "pack-huge.idx", &ooff_entries, Some(&padded_loff), 0x66)).unwrap();
        let err = verify_midx(&dir, &[(idx_path.clone(), &pack_idx)], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("invalid LOFF chunk size"), "non-8-byte LOFF gave: {err}");

        // 3. Out-of-bounds `LOFF` index (including empty `LOFF`) fails closed.
        for bad_loff in [&[][..], &loff[..8]] {
            fs::write(dir.join("multi-pack-index"), build_midx(ObjectFormat::Sha1, "pack-huge.idx", &ooff_entries, Some(bad_loff), 0x66)).unwrap();
            let err = verify_midx(&dir, &[(idx_path.clone(), &pack_idx)], ObjectFormat::Sha1).unwrap_err();
            assert!(err.contains("LOFF index out of bounds"), "OOB LOFF (len={}) gave: {err}", bad_loff.len());
        }

        // 4. `LOFF` entry disagreeing with `.idx` fails closed.
        let mut bad_loff = loff.clone();
        bad_loff[15] ^= 1;
        fs::write(dir.join("multi-pack-index"), build_midx(ObjectFormat::Sha1, "pack-huge.idx", &ooff_entries, Some(&bad_loff), 0x66)).unwrap();
        let err = verify_midx(&dir, &[(idx_path.clone(), &pack_idx)], ObjectFormat::Sha1).unwrap_err();
        assert!(err.contains("disagrees with pack-huge.idx"), "LOFF mismatch gave: {err}");

        let _ = fs::remove_dir_all(&dir);
    }
}
