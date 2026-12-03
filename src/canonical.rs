//! Canonical Git-hash-free BLAKE3 object model for `git-bolt` (`SPEC.md §2`).
//!
//! Blobs (`b3_blob`), trees (`b3_tree`), and commits (`b3_commit`) are hashed over canonical,
//! Git-hash-free, signature-free byte encodings so that adding or removing `bolt-tree` /
//! `bolt-parent` / signature headers never changes a commit's BLAKE3 ID (whereas adding a
//! `bolt-gitlink` assertion intentionally upgrades a legacy submodule entry to a `0x02` BLAKE3 entry).

use crate::hex::to_hex;
use blake3_servil_core::throughput::{TreeHasher, context_key};
use blake3_servil_core::{ContextKey, Mode, convenience, initialize};
use std::cmp::Ordering;
use std::collections::HashSet;

/// 32-byte canonical BLAKE3 digest (`b3_blob`, `b3_tree`, or `b3_commit`).
pub type B3Digest = [u8; 32];

pub const MAX_TREE_DEPTH: usize = 4_096;
pub const SMALL_BLOB_THRESHOLD: usize = 16_384;

/// Versioned canonicalization profile identifier (`SPEC.md §0.1`).
/// Permanently mapped to the `blake3` commit-header algorithm token and the
/// exact context strings, canonical tree/commit encodings, and overlay rules in `SPEC.md`.
pub const CANONICAL_PROFILE_ID: &str = "git-bolt-blake3-v1";

/// Commit-header algorithm token mapped to [`CANONICAL_PROFILE_ID`].
pub const HEADER_ALGO_TOKEN: &str = "blake3";

// Disjoint BLAKE3_derive_key context strings (SPEC.md §1).
pub const CTX_FILE: &str = "git-bolt 2026-11-28 file";
pub const CTX_DIR: &str = "git-bolt 2026-11-28 directory";
pub const CTX_COMMIT: &str = "git-bolt 2026-11-28 commit";

pub const GITLINK_TAG_LEGACY_SHA1: u8 = 0x01;
pub const GITLINK_TAG_BLAKE3: u8 = 0x02;
pub const GITLINK_TAG_LEGACY_SHA256: u8 = 0x03;

/// Prepared BLAKE3 `ContextKey`s for canonical object hashing (single-threaded).
pub struct ContextKeys {
    pub file: ContextKey,
    pub dir: ContextKey,
    pub commit: ContextKey,
}

impl Default for ContextKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextKeys {
    pub fn new() -> Self {
        initialize();
        Self { file: context_key(CTX_FILE), dir: context_key(CTX_DIR), commit: context_key(CTX_COMMIT) }
    }

    #[inline]
    pub fn hash_file(&self, bytes: &[u8]) -> B3Digest {
        if bytes.len() <= SMALL_BLOB_THRESHOLD {
            *TreeHasher::new(Mode::DeriveKeyWith(&self.file)).on_this_core().hash(bytes).as_bytes()
        } else {
            *TreeHasher::new(Mode::DeriveKeyWith(&self.file)).hash(bytes).as_bytes()
        }
    }

    #[inline]
    pub fn hash_dir(&self, encoded: &[u8]) -> B3Digest {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.dir), encoded).as_bytes()
    }

    #[inline]
    pub fn hash_commit(&self, canonical_commit: &[u8]) -> B3Digest {
        *convenience::hash_with(Mode::DeriveKeyWith(&self.commit), canonical_commit).as_bytes()
    }
}

/// Replace ASCII/Unicode control and bidirectional-formatting characters with `?` before printing.
pub fn sanitize_for_tty(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let is_bidi = matches!(ch, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        if ch.is_control() || is_bidi {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Split raw commit bytes at the first `\n\n` into `(header_bytes, Some(body_bytes))`,
/// or `(raw, None)` if `\n\n` is absent.
pub fn split_header_body(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    match raw.windows(2).position(|w| w == b"\n\n") {
        Some(pos) => (&raw[..pos], Some(&raw[pos + 2..])),
        None => (raw, None),
    }
}

/// One logical Git commit header block: its opening line (`None` for leading orphan
/// space-prefixed continuation lines per `SPEC.md §2.3`) and the exact raw slice spanning
/// that line plus any immediately following space-prefixed continuation lines.
pub(crate) struct HeaderBlock<'a> {
    pub(crate) first: Option<&'a [u8]>,
    pub(crate) raw: &'a [u8],
}

/// Zero-allocation streaming iterator over logical header blocks in `header_bytes`,
/// matching `header_bytes.split(|&b| b == b'\n')` line boundaries verbatim (including
/// empty `header_bytes`, trailing `\n`, and leading orphan continuations).
pub(crate) struct HeaderBlocks<'a> {
    bytes: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> HeaderBlocks<'a> {
    pub(crate) fn new(header_bytes: &'a [u8]) -> Self {
        Self { bytes: header_bytes, pos: 0, done: false }
    }

    fn peek_line_end(&self, start: usize) -> usize {
        self.bytes[start..].iter().position(|&b| b == b'\n').map_or(self.bytes.len(), |rel| start + rel)
    }
}

impl<'a> Iterator for HeaderBlocks<'a> {
    type Item = HeaderBlock<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let start = self.pos;
        let first_end = self.peek_line_end(start);
        let first_line = &self.bytes[start..first_end];
        let first = if first_line.starts_with(b" ") { None } else { Some(first_line) };
        let mut end = first_end;
        loop {
            if end == self.bytes.len() {
                self.done = true;
                self.pos = end;
                break;
            }
            let next_start = end + 1;
            let next_end = self.peek_line_end(next_start);
            if self.bytes[next_start..next_end].starts_with(b" ") {
                end = next_end;
            } else {
                self.pos = next_start;
                break;
            }
        }
        Some(HeaderBlock { first, raw: &self.bytes[start..end] })
    }
}

/// Reassemble raw commit header chunks (joined with `\n`) and optional body (after `\n\n`).
pub(crate) fn join_header_body<T: AsRef<[u8]>>(chunks: &[T], body: Option<&[u8]>) -> Vec<u8> {
    let total: usize = chunks.iter().map(|c| c.as_ref().len() + 1).sum::<usize>() + body.map_or(0, |b| b.len() + 2);
    let mut out = Vec::with_capacity(total);
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(chunk.as_ref());
    }
    if let Some(b) = body {
        out.extend_from_slice(b"\n\n");
        out.extend_from_slice(b);
    }
    out
}

pub(crate) const fn is_dir_mode(mode_val: u32) -> bool {
    mode_val == 0o040000
}

fn is_all_octal(raw: &[u8]) -> bool {
    raw.iter().all(|&b| matches!(b, b'0'..=b'7'))
}

/// Validate an octal Git tree mode string and strip leading zeros (`040000` -> `40000`).
pub fn canonicalize_mode(raw: &[u8]) -> Result<(Vec<u8>, u32), String> {
    if raw.is_empty() || !is_all_octal(raw) {
        return Err(format!("malformed tree mode {:?}", String::from_utf8_lossy(raw)));
    }
    let val = u32::from_str_radix(std::str::from_utf8(raw).unwrap(), 8).map_err(|_| "tree mode overflow".to_string())?;
    let trimmed = raw.iter().position(|&b| b != b'0').map(|i| &raw[i..]).unwrap_or(b"0");
    Ok((trimmed.to_vec(), val))
}

/// Reject empty, `.`, `..`, `/`, or NUL bytes in a single tree entry name.
pub fn validate_tree_entry_name(name: &[u8]) -> Result<(), String> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
        return Err(format!("invalid tree entry name {:?}", String::from_utf8_lossy(name)));
    }
    Ok(())
}

/// Canonical Git tree sort order (directories sort as if suffixed with `/`).
pub fn git_tree_name_cmp(a_name: &[u8], a_is_dir: bool, b_name: &[u8], b_is_dir: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {
            let ca = a_name.get(min_len).copied().or(if a_is_dir { Some(b'/') } else { None });
            let cb = b_name.get(min_len).copied().or(if b_is_dir { Some(b'/') } else { None });
            ca.cmp(&cb)
        }
        other => other,
    }
}

/// 1.x SHA-1 gitlink target (preserved unchanged for semver compatibility).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitlinkTarget {
    LegacySha1([u8; 20]),
    Blake3(B3Digest),
}

/// Format-aware gitlink target (`Sha1` legacy `0x01`, `Blake3` `0x02`, or `Sha256` legacy `0x03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitlinkTargetOid {
    LegacySha1([u8; 20]),
    Blake3(B3Digest),
    LegacySha256([u8; 32]),
}

impl From<GitlinkTarget> for GitlinkTargetOid {
    fn from(g: GitlinkTarget) -> Self {
        match g {
            GitlinkTarget::LegacySha1(s) => Self::LegacySha1(s),
            GitlinkTarget::Blake3(b) => Self::Blake3(b),
        }
    }
}

impl GitlinkTargetOid {
    fn write_tagged(&self, dst: &mut Vec<u8>) {
        match self {
            Self::LegacySha1(sha1) => {
                dst.push(GITLINK_TAG_LEGACY_SHA1);
                dst.extend_from_slice(sha1);
            }
            Self::Blake3(b3) => {
                dst.push(GITLINK_TAG_BLAKE3);
                dst.extend_from_slice(b3);
            }
            Self::LegacySha256(sha256) => {
                dst.push(GITLINK_TAG_LEGACY_SHA256);
                dst.extend_from_slice(sha256);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalTreeTarget {
    Blob(B3Digest),
    Tree(B3Digest),
    Gitlink(GitlinkTarget),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalTreeTargetOid {
    Blob(B3Digest),
    Tree(B3Digest),
    Gitlink(GitlinkTargetOid),
}

impl From<CanonicalTreeTarget> for CanonicalTreeTargetOid {
    fn from(t: CanonicalTreeTarget) -> Self {
        match t {
            CanonicalTreeTarget::Blob(b) => Self::Blob(b),
            CanonicalTreeTarget::Tree(t) => Self::Tree(t),
            CanonicalTreeTarget::Gitlink(g) => Self::Gitlink(g.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalTreeEntry {
    pub mode: Vec<u8>,
    pub mode_val: u32,
    pub name: Vec<u8>,
    pub target: CanonicalTreeTarget,
}

impl CanonicalTreeEntry {
    pub fn is_dir(&self) -> bool {
        is_dir_mode(self.mode_val)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalTreeEntryOid {
    pub mode: Vec<u8>,
    pub mode_val: u32,
    pub name: Vec<u8>,
    pub target: CanonicalTreeTargetOid,
}

impl CanonicalTreeEntryOid {
    pub fn is_dir(&self) -> bool {
        is_dir_mode(self.mode_val)
    }
}

impl From<&CanonicalTreeEntry> for CanonicalTreeEntryOid {
    fn from(e: &CanonicalTreeEntry) -> Self {
        Self { mode: e.mode.clone(), mode_val: e.mode_val, name: e.name.clone(), target: e.target.into() }
    }
}

fn validate_canonical_tree_mode(mode: &[u8], mode_val: u32, target: &CanonicalTreeTargetOid) -> Result<(), String> {
    if mode.is_empty() || mode.starts_with(b"0") || !is_all_octal(mode) {
        return Err(format!("non-canonical tree entry mode {:?}", String::from_utf8_lossy(mode)));
    }
    let mode_str = std::str::from_utf8(mode).map_err(|_| "non-UTF-8 tree mode".to_string())?;
    let parsed = u32::from_str_radix(mode_str, 8).map_err(|_| format!("invalid octal tree mode {mode_str:?}"))?;
    if parsed != mode_val {
        return Err(format!("tree mode {:?} disagrees with mode_val {mode_val:#o}", mode_str));
    }
    match (parsed, target) {
        (0o040000, CanonicalTreeTargetOid::Tree(_)) | (0o160000, CanonicalTreeTargetOid::Gitlink(_)) => Ok(()),
        (m, CanonicalTreeTargetOid::Blob(_)) if m != 0o040000 && m != 0o160000 => Ok(()),
        _ => Err(format!("tree entry mode {mode_str:?} incompatible with target kind")),
    }
}

/// Incremental per-entry tree-name, non-adjacent duplicate, and strict Git tree sort-order validator.
pub(crate) struct TreeOrderValidator<'a> {
    seen_names: HashSet<&'a [u8]>,
    prev: Option<(&'a [u8], bool)>,
}

impl<'a> TreeOrderValidator<'a> {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self { seen_names: HashSet::with_capacity(cap), prev: None }
    }

    pub(crate) fn push(&mut self, name: &'a [u8], is_dir: bool) -> Result<(), String> {
        validate_tree_entry_name(name)?;
        if !self.seen_names.insert(name) {
            return Err(format!("duplicate tree entry {:?}", String::from_utf8_lossy(name)));
        }
        if let Some((prev_name, prev_is_dir)) = self.prev
            && git_tree_name_cmp(prev_name, prev_is_dir, name, is_dir) != Ordering::Less
        {
            return Err(format!("unsorted tree entries: {:?} >= {:?}", String::from_utf8_lossy(prev_name), String::from_utf8_lossy(name)));
        }
        self.prev = Some((name, is_dir));
        Ok(())
    }
}

/// Validate entry names, reject duplicates (including non-adjacent), and verify strict Git tree sort order.
pub(crate) fn validate_sorted_unique<'a>(entries: impl IntoIterator<Item = (&'a [u8], bool)>, cap: usize) -> Result<(), String> {
    let mut v = TreeOrderValidator::with_capacity(cap);
    for (name, is_dir) in entries {
        v.push(name, is_dir)?;
    }
    Ok(())
}

/// Encode format-aware sorted tree entries (`Sha1` or `Sha256`) into the canonical byte format hashed under `CTX_DIR`.
pub fn encode_canonical_tree_oid(entries: &[CanonicalTreeEntryOid]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(entries.len() * 48);
    let mut order = TreeOrderValidator::with_capacity(entries.len());
    for e in entries {
        validate_canonical_tree_mode(&e.mode, e.mode_val, &e.target)?;
        order.push(&e.name, e.is_dir())?;
        out.extend_from_slice(&e.mode);
        out.push(b' ');
        out.extend_from_slice(&e.name);
        out.push(0);
        match e.target {
            CanonicalTreeTargetOid::Blob(id) | CanonicalTreeTargetOid::Tree(id) => out.extend_from_slice(&id),
            CanonicalTreeTargetOid::Gitlink(g) => g.write_tagged(&mut out),
        }
    }
    Ok(out)
}

/// Encode sorted tree entries into the canonical byte format hashed under `CTX_DIR` (1.x SHA-1 compatibility API).
pub fn encode_canonical_tree(entries: &[CanonicalTreeEntry]) -> Result<Vec<u8>, String> {
    let converted: Vec<CanonicalTreeEntryOid> = entries.iter().map(Into::into).collect();
    encode_canonical_tree_oid(&converted)
}

const GPGSIG_PREFIXES: [&[u8]; 2] = [b"gpgsig ", b"gpgsig-sha256 "];
const STRIPPED_HEADER_PREFIXES: [&[u8]; 9] =
    [b"tree ", b"parent ", b"bolt-tree ", b"bolt-parent ", b"bolt-gitlink ", b"signet-tree ", b"signet-parent ", GPGSIG_PREFIXES[0], GPGSIG_PREFIXES[1]];

fn is_stripped_commit_header(line: &[u8]) -> bool {
    STRIPPED_HEADER_PREFIXES.iter().any(|p| line.starts_with(p))
}

/// Build the Git-hash-free, signature-free `CanonicalCommit` bytes (`SPEC.md §2.3`)
/// from `tree_b3`, ordered `parent_b3s`, and a raw Git commit.
pub fn build_canonical_commit(tree_b3: &B3Digest, parent_b3s: &[B3Digest], raw_commit: &[u8]) -> Vec<u8> {
    let (header_bytes, body_opt) = split_header_body(raw_commit);
    let mut out = Vec::with_capacity(raw_commit.len() + 64 * (1 + parent_b3s.len()));
    out.extend_from_slice(b"tree ");
    out.extend_from_slice(to_hex(tree_b3).as_bytes());
    out.push(b'\n');
    for p in parent_b3s {
        out.extend_from_slice(b"parent ");
        out.extend_from_slice(to_hex(p).as_bytes());
        out.push(b'\n');
    }
    let mut kept_any = false;
    for block in HeaderBlocks::new(header_bytes) {
        if block.first.is_some_and(is_stripped_commit_header) {
            continue;
        }
        out.extend_from_slice(block.raw);
        out.push(b'\n');
        kept_any = true;
    }
    if let Some(body) = body_opt {
        out.push(b'\n');
        out.extend_from_slice(body);
    } else if (kept_any || !parent_b3s.is_empty()) && out.ends_with(b"\n") {
        out.pop();
    }
    out
}

/// Return `true` if `raw_commit` carries a `gpgsig` or `gpgsig-sha256` signature header.
pub fn has_gpgsig_header(raw_commit: &[u8]) -> bool {
    let (header_bytes, _) = split_header_body(raw_commit);
    header_bytes.split(|&b| b == b'\n').any(|line| GPGSIG_PREFIXES.iter().any(|p| line.starts_with(p)))
}
