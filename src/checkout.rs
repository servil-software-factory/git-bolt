//! Compares the files checked out on disk against a verified commit (`git bolt verify checkout`).
//!
//! Git can transform files on checkout (via `.gitattributes` `eol=crlf`, `ident`, `filter=`,
//! `working-tree-encoding`, `core.autocrlf`, or `core.symlinks=false`) while still reporting a
//! clean working tree. This module verifies the commit first, then compares the checkout directory
//! entry-by-entry directly against the verified commit's tree without asking Git to filter bytes
//! and without ever following a symbolic link.

use crate::canonical::{DirHasher, MAX_TREE_DEPTH, Target, file_hasher, hash_file};
use crate::chain::{Stamp, Verifier};
use crate::digest::{B3Digest, Digest, Format, Scope};
use crate::error::BoltError;
use crate::fsutil::{open_regular_file_io, read_regular_file};
use crate::git::{GitOid, GitRepo, ObjKind, check_git_tree, parse_commit, tree_entry_at};
use crate::hooks::check::{check_peeled_commit, resolve};
use crate::tag::{By, Stated};
use crate::text::{count, sanitize_for_tty, show_path};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, FileType};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// Cap reported mismatch lines so a checkout far from `<commit>` stays readable and bounded in RAM.
const MAX_REPORTED_MISMATCHES: usize = 200;
/// Files larger than this check their size against Git before streaming, avoiding reading sparse multi-GB files.
const LARGE_FILE_THRESHOLD: u64 = 64 * 1024;

/// Options for [`verify_checkout`].
pub struct CheckoutOptions<'a> {
    pub expected: &'a [Digest],
    pub scope: Scope,
    pub strict: bool,
    pub allow_shallow: bool,
    pub skip_submodules: bool,
}

/// How an unverified submodule directory in the checkout was handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmoduleState {
    /// Directory exists and is empty (uninitialized submodule): no unverified files on disk.
    Empty,
    /// Directory contains files and was explicitly skipped via `--skip-submodules`.
    Skipped,
}

/// One submodule entry encountered in the commit tree that was not verified here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmoduleNote {
    pub path: String,
    pub oid: GitOid,
    pub state: SubmoduleState,
}

/// Outcome of a checkout that matches the verified commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckoutReport {
    pub root: PathBuf,
    pub commit: GitOid,
    pub digest: Option<B3Digest>,
    pub missing: Option<GitOid>,
    pub files_digest: B3Digest,
    pub files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub submodules: Vec<SubmoduleNote>,
}

/// Verifies `rev` (and every stated or `--expect` digest), then checks that the working tree on
/// disk matches `<rev>^{tree}` byte-for-byte with no missing, modified, or unexpected entries.
pub fn verify_checkout(repo: &mut GitRepo, rev: &str, opts: &CheckoutOptions<'_>) -> Result<CheckoutReport, BoltError> {
    if opts.scope == Scope::Tree && opts.strict {
        return Err(BoltError::policy("--tree-only and --strict cannot be used together"));
    }
    if repo.is_bare() {
        return Err(BoltError::policy("this repository has no checkout"));
    }
    if repo.setting("core.worktree").map_err(BoltError::policy)?.is_some() {
        return Err(BoltError::policy("core.worktree is set; run `git bolt verify checkout` in a standard checkout or worktree"));
    }
    let root = repo.work_tree().ok_or_else(|| BoltError::policy("this repository has no checkout"))?;
    let root_meta = fs::symlink_metadata(&root).map_err(|_| BoltError::policy(format!("checkout directory {} is not there", show_path(&root))))?;
    if !root_meta.is_dir() {
        return Err(BoltError::policy(format!("checkout path {} is not a directory", show_path(&root))));
    }
    let repo_git_dir = repo.git_dir.clone();

    // Step 1: verify the commit (and tags / --expect / --strict / duplicate IDs) before trusting its tree.
    let mut verifier = Verifier::new(repo, opts.allow_shallow);
    let peeled = resolve(&mut verifier, rev)?;
    let commit_oid = peeled.oid;

    let (commit_digest, missing, files_digest) = match opts.scope {
        Scope::Commit => {
            let report = check_peeled_commit(&mut verifier, peeled, opts.expected)?.report;
            if opts.strict && report.verified.stamp != Stamp::Verified {
                return Err(BoltError::policy(format!("commit {} has no complete stamp", report.commit.to_hex())));
            }
            (report.verified.digest(), report.verified.missing(), report.files)
        }
        Scope::Tree => {
            peeled.check(&mut verifier, Scope::Tree)?;
            for &digest in opts.expected {
                Stated { by: By::User, scope: Scope::Tree, digest, covered: false }.check(&mut verifier, &commit_oid)?;
            }
            let files_digest = verifier.digest(&commit_oid, Scope::Tree, Format::B31)?;
            if !opts.allow_shallow && verifier.repo.has_shallow_grafts() {
                return Err(BoltError::policy("this repository is a shallow clone (--no-shallow)"));
            }
            (None, None, files_digest)
        }
    };

    let (kind, raw_commit) = verifier.repo.read_object(&commit_oid).map_err(BoltError::from)?;
    if kind != ObjKind::Commit {
        return Err(BoltError::seen_twice(format!("{} was read as a commit and then as a {}", commit_oid.to_hex(), kind.as_str())).about([commit_oid]));
    }
    let (tree_oid, _) = parse_commit(&raw_commit, verifier.repo.object_format).map_err(BoltError::policy)?;
    if verifier.cached_tree_digest(&tree_oid) != Some(files_digest) {
        return Err(BoltError::seen_twice(format!("commit {} changed tree while it was being checked", commit_oid.to_hex())).about([commit_oid]));
    }

    // Step 2: walk the verified tree and the checkout directory in lockstep without following symlinks.
    let mut state = WalkState {
        verifier: &mut verifier,
        repo_git_dir,
        skip_submodules: opts.skip_submodules,
        files: 0,
        directories: 0,
        symlinks: 0,
        submodules: Vec::new(),
        mismatches: Vec::new(),
        total_mismatches: 0,
    };
    state.walk(tree_oid, files_digest, root.clone(), dir_id(&root_meta))?;

    if state.total_mismatches > 0 {
        let mut msg = format!(
            "checkout does not match commit {} ({}):\n  {}",
            commit_oid.to_hex(),
            count(state.total_mismatches, "difference"),
            state.mismatches.join("\n  ")
        );
        if state.total_mismatches > state.mismatches.len() {
            msg.push_str(&format!("\n  ... and {} more", state.total_mismatches - state.mismatches.len()));
        }
        return Err(BoltError::policy(msg));
    }

    Ok(CheckoutReport {
        root,
        commit: commit_oid,
        digest: commit_digest,
        missing,
        files_digest,
        files: state.files,
        directories: state.directories,
        symlinks: state.symlinks,
        submodules: state.submodules,
    })
}

struct Frame {
    tree: GitOid,
    expected_digest: B3Digest,
    dir: PathBuf,
    dir_id: Option<(u64, u64)>,
    prefix: String,
    depth: usize,
}

struct WalkState<'a, 'r> {
    verifier: &'a mut Verifier<'r>,
    repo_git_dir: PathBuf,
    skip_submodules: bool,
    files: usize,
    directories: usize,
    symlinks: usize,
    submodules: Vec<SubmoduleNote>,
    mismatches: Vec<String>,
    total_mismatches: usize,
}

impl WalkState<'_, '_> {
    fn note_mismatch(&mut self, line: String) {
        self.total_mismatches += 1;
        if self.mismatches.len() < MAX_REPORTED_MISMATCHES {
            self.mismatches.push(sanitize_for_tty(&line));
        }
    }

    fn walk(&mut self, root_tree: GitOid, root_digest: B3Digest, root_dir: PathBuf, root_id: Option<(u64, u64)>) -> Result<(), BoltError> {
        let mut stack = vec![Frame { tree: root_tree, expected_digest: root_digest, dir: root_dir, dir_id: root_id, prefix: String::new(), depth: 0 }];
        while let Some(frame) = stack.pop() {
            if frame.depth >= MAX_TREE_DEPTH {
                return Err(BoltError::policy(format!("there are more than {MAX_TREE_DEPTH} directories within one another")));
            }
            let format = self.verifier.repo.object_format;
            let (kind, raw_tree) = self.verifier.repo.read_object(&frame.tree).map_err(BoltError::from)?;
            if kind != ObjKind::Tree {
                return Err(
                    BoltError::seen_twice(format!("{} was read as a directory and then as a {}", frame.tree.to_hex(), kind.as_str())).about([frame.tree])
                );
            }
            check_git_tree(&raw_tree, format).map_err(BoltError::policy)?;

            // Re-authenticate the raw tree bytes against the verified BLAKE3 directory digest from Step 1.
            let mut dir = DirHasher::default();
            let mut entries = Vec::new();
            let mut at = 0;
            while let Some(entry) = tree_entry_at(&raw_tree, at, format).map_err(BoltError::policy)? {
                at = entry.end;
                let (target, child_digest) = if entry.is_dir() {
                    let digest = self.verifier.cached_tree_digest(&entry.oid).ok_or_else(|| {
                        BoltError::seen_twice(format!("directory {} was not in the tree verified in this run", entry.oid.to_hex())).about([frame.tree])
                    })?;
                    (Target::Directory(digest), Some(digest))
                } else if entry.is_submodule() {
                    (Target::Submodule(entry.oid), None)
                } else {
                    (Target::File(self.verifier.file_digest(&entry.oid)?), None)
                };
                dir.push(entry.mode, entry.name, &target);
                entries.push((entry.mode_val, entry.name, entry.oid, child_digest));
            }
            if dir.finish() != frame.expected_digest {
                return Err(BoltError::seen_twice(format!("directory {} changed while it was being checked", frame.tree.to_hex())).about([frame.tree]));
            }

            if !matches_dir(&frame.dir, frame.dir_id) {
                let label = if frame.prefix.is_empty() { "checkout root" } else { &frame.prefix };
                self.note_mismatch(format!("{label}: directory changed while it was being read"));
                continue;
            }
            let mut on_disk = read_disk_dir(&frame.dir, frame.depth == 0, &self.repo_git_dir)?;
            if !matches_dir(&frame.dir, frame.dir_id) {
                let label = if frame.prefix.is_empty() { "checkout root" } else { &frame.prefix };
                self.note_mismatch(format!("{label}: directory changed while it was being read"));
                continue;
            }

            let mut subdirs = Vec::new();
            for (mode_val, name, oid, child_digest) in entries {
                let rel = join_rel(&frame.prefix, name);
                let Some(disk_path) = take_disk_entry(&mut on_disk, name) else {
                    self.note_mismatch(format!("{rel}: missing {}", tree_entry_kind(mode_val)));
                    continue;
                };
                self.check_entry(&rel, mode_val, oid, child_digest, disk_path, frame.depth, &mut subdirs)?;
            }

            // Anything left in `on_disk` was not in the verified Git tree.
            for (name, disk_path) in on_disk {
                let rel = join_rel(&frame.prefix, &os_display_bytes(&name));
                let kind = match fs::symlink_metadata(&disk_path) {
                    Ok(meta) => file_type_label(meta.file_type()),
                    Err(_) => "entry",
                };
                self.note_mismatch(format!("{rel}: unexpected {kind} in checkout"));
            }

            // Push in reverse so child directories pop in deterministic tree order.
            for child in subdirs.into_iter().rev() {
                stack.push(child);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_entry(
        &mut self,
        rel: &str,
        mode_val: u32,
        oid: GitOid,
        child_digest: Option<B3Digest>,
        disk_path: PathBuf,
        depth: usize,
        subdirs: &mut Vec<Frame>,
    ) -> Result<(), BoltError> {
        let meta = match fs::symlink_metadata(&disk_path) {
            Ok(meta) => meta,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot inspect checkout entry: {e}"));
                return Ok(());
            }
        };

        if mode_val == 0o040000 {
            if !meta.is_dir() {
                self.note_mismatch(format!("{rel}: expected directory, found {}", file_type_label(meta.file_type())));
            } else {
                self.directories += 1;
                subdirs.push(Frame {
                    tree: oid,
                    expected_digest: child_digest.expect("directory entries carry their verified digest"),
                    dir: disk_path,
                    dir_id: dir_id(&meta),
                    prefix: rel.to_owned(),
                    depth: depth + 1,
                });
            }
            return Ok(());
        }

        if mode_val == 0o160000 {
            if !meta.is_dir() {
                self.note_mismatch(format!("{rel}: expected submodule directory, found {}", file_type_label(meta.file_type())));
                return Ok(());
            }
            let sub_id = dir_id(&meta);
            let mut entries = match fs::read_dir(&disk_path) {
                Ok(entries) => entries,
                Err(e) => {
                    self.note_mismatch(format!("{rel}: cannot read submodule directory: {e}"));
                    return Ok(());
                }
            };
            let first = entries.next();
            drop(entries);
            if !matches_dir(&disk_path, sub_id) {
                self.note_mismatch(format!("{rel}: directory changed while it was being read"));
                return Ok(());
            }
            match first {
                None => self.submodules.push(SubmoduleNote { path: rel.to_owned(), oid, state: SubmoduleState::Empty }),
                Some(Ok(_)) if self.skip_submodules => self.submodules.push(SubmoduleNote { path: rel.to_owned(), oid, state: SubmoduleState::Skipped }),
                Some(Ok(_)) => self.note_mismatch(format!(
                    "{rel}: submodule {} has files here that are not covered by this commit's digest (verify inside it on its own, or pass --skip-submodules)",
                    oid.to_hex()
                )),
                Some(Err(e)) => self.note_mismatch(format!("{rel}: cannot read submodule directory: {e}")),
            }
            return Ok(());
        }

        if (mode_val & 0o170000) == 0o120000 {
            if !meta.file_type().is_symlink() {
                self.note_mismatch(format!("{rel}: expected symbolic link, found {}", file_type_label(meta.file_type())));
                return Ok(());
            }
            let target = match fs::read_link(&disk_path) {
                Ok(target) => target,
                Err(e) => {
                    self.note_mismatch(format!("{rel}: cannot read symbolic link: {e}"));
                    return Ok(());
                }
            };
            let (kind, expected) = self.verifier.repo.read_object(&oid).map_err(BoltError::from)?;
            if kind != ObjKind::Blob {
                return Err(BoltError::seen_twice(format!("{} was read as a file and then as a {}", oid.to_hex(), kind.as_str())).about([oid]));
            }
            let expected_digest = self.verifier.file_digest(&oid)?;
            if hash_file(&expected) != expected_digest {
                return Err(BoltError::seen_twice(format!("symbolic link target {} changed while it was being checked", oid.to_hex())).about([oid]));
            }
            if !symlink_target_matches(&target, &expected) {
                self.note_mismatch(format!("{rel}: symbolic link target differs"));
            } else {
                self.symlinks += 1;
            }
            return Ok(());
        }

        // Regular file (100644, 100755, or historical Git-consistent blob mode).
        if !meta.is_file() {
            self.note_mismatch(format!("{rel}: expected file, found {}", file_type_label(meta.file_type())));
            return Ok(());
        }
        let mut file = match open_regular_file_io(&disk_path) {
            Ok(file) => file,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot open file: {e}"));
                return Ok(());
            }
        };
        let fmeta = match file.metadata() {
            Ok(fmeta) => fmeta,
            Err(e) => {
                self.note_mismatch(format!("{rel}: cannot inspect open file: {e}"));
                return Ok(());
            }
        };
        if !same_regular_file(&meta, &fmeta) {
            self.note_mismatch(format!("{rel}: file changed while it was being opened"));
            return Ok(());
        }

        let expected_digest = self.verifier.file_digest(&oid)?;
        let mut ok = true;
        // For files above LARGE_FILE_THRESHOLD, compare lengths first so a multi-GB sparse or growing file fails immediately.
        let stat_len = fmeta.len();
        let mut skip_hash = false;
        let bound = if stat_len > LARGE_FILE_THRESHOLD {
            let (kind, want) = self.verifier.repo.object_info(&oid).map_err(BoltError::from)?;
            if kind != ObjKind::Blob {
                return Err(BoltError::seen_twice(format!("{} was read as a file and then as a {}", oid.to_hex(), kind.as_str())).about([oid]));
            }
            if stat_len != want {
                ok = false;
                skip_hash = true;
                self.note_mismatch(format!("{rel}: content differs ({stat_len} bytes in checkout, {want} in commit)"));
            }
            want.saturating_add(1)
        } else {
            LARGE_FILE_THRESHOLD + 1
        };

        if !skip_hash {
            let (disk_len, disk_digest) = match hash_reader(&mut (&mut file).take(bound)) {
                Ok(res) => res,
                Err(e) => {
                    self.note_mismatch(format!("{rel}: cannot read file: {e}"));
                    return Ok(());
                }
            };
            if disk_len >= bound || disk_digest != expected_digest {
                ok = false;
                let expected_len = self.verifier.repo.object_info(&oid).ok().map(|(_, len)| len);
                match expected_len {
                    Some(want) if disk_len >= bound => {
                        self.note_mismatch(format!("{rel}: content differs (more than {} bytes in checkout, {want} in commit)", bound - 1));
                    }
                    Some(want) if want != disk_len => {
                        self.note_mismatch(format!("{rel}: content differs ({disk_len} bytes in checkout, {want} in commit)"));
                    }
                    _ => self.note_mismatch(format!("{rel}: content differs ({disk_len} bytes)")),
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unix_mode = fmeta.permissions().mode();
            let want_exec = (mode_val & 0o100) != 0;
            let special_bits = (unix_mode & 0o7000) != 0;
            let mode_ok = !special_bits && if want_exec { (unix_mode & 0o100) != 0 } else { (unix_mode & 0o111) == 0 };
            if !mode_ok {
                ok = false;
                let want = if want_exec { "executable (100755)" } else { "not executable (100644)" };
                self.note_mismatch(format!("{rel}: mode differs (commit is {want}, checkout permissions are {:04o})", unix_mode & 0o7777));
            }
        }
        if ok {
            self.files += 1;
        }
        Ok(())
    }
}

fn dir_id(meta: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn matches_dir(path: &Path, expected: Option<(u64, u64)>) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else { return false };
    meta.is_dir() && expected.is_none_or(|id| dir_id(&meta) == Some(id))
}

fn read_disk_dir(dir: &Path, is_root: bool, repo_git_dir: &Path) -> Result<BTreeMap<OsString, PathBuf>, BoltError> {
    let entries = fs::read_dir(dir).map_err(|e| BoltError::policy(format!("cannot read directory {}: {e}", show_path(dir))))?;
    let mut map = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| BoltError::policy(format!("cannot read directory {}: {e}", show_path(dir))))?;
        map.insert(entry.file_name(), entry.path());
    }
    if is_root {
        // Skip at most one root administrative entry, and only if it genuinely resolves to this repository's `git_dir`.
        // If an exact `.git` entry exists, never skip any case variant (such as a `.GIT` hardlink or symlink).
        if let Some(path) = map.get(OsStr::new(".git")) {
            if is_own_git_admin(path, repo_git_dir) {
                map.remove(OsStr::new(".git"));
            }
        } else {
            let dot_git = dir.join(".git");
            let found = map
                .iter()
                .find(|(name, path)| {
                    name.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                        && same_case_variant_entry(path, &dot_git)
                        && is_own_git_admin(path, repo_git_dir)
                })
                .map(|(name, _)| name.clone());
            if let Some(name) = found {
                map.remove(&name);
            }
        }
    }
    Ok(map)
}

/// Checks whether a root `.git` entry (directory or worktree/submodule gitfile) is non-symlink and
/// genuinely resolves to `repo_git_dir`.
fn is_own_git_admin(entry_path: &Path, repo_git_dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(entry_path) else { return false };
    if meta.file_type().is_symlink() {
        return false;
    }
    let Ok(want_git_dir) = fs::canonicalize(repo_git_dir) else { return false };
    if meta.is_dir() {
        return fs::canonicalize(entry_path).is_ok_and(|got| got == want_git_dir);
    }
    if meta.is_file() {
        let Ok(Some(raw)) = read_regular_file(entry_path, 64 * 1024, "gitfile") else { return false };
        let Ok(text) = std::str::from_utf8(&raw) else { return false };
        let line = text.trim_end_matches(['\r', '\n']);
        if line.contains(['\r', '\n']) {
            return false;
        }
        let Some(target) = line.strip_prefix("gitdir:") else { return false };
        let target = Path::new(target.trim());
        let resolved = if target.is_absolute() { target.to_path_buf() } else { entry_path.parent().unwrap_or_else(|| Path::new(".")).join(target) };
        return fs::canonicalize(&resolved).is_ok_and(|got| got == want_git_dir);
    }
    false
}

/// Confirms a case-variant `.GIT` entry on a case-insensitive filesystem resolves to the same non-symlink
/// entry as `<root>/.git`.
fn same_case_variant_entry(entry_path: &Path, dot_git: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(entry_path) else { return false };
    if meta.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::symlink_metadata(dot_git).is_ok_and(|b| meta.dev() == b.dev() && meta.ino() == b.ino())
    }
    #[cfg(not(unix))]
    {
        match (fs::canonicalize(entry_path), fs::canonicalize(dot_git)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

fn tree_name(name: &[u8]) -> Option<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(OsStr::from_bytes(name))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(name).ok().map(OsStr::new)
    }
}

fn take_disk_entry(on_disk: &mut BTreeMap<OsString, PathBuf>, name: &[u8]) -> Option<PathBuf> {
    on_disk.remove(tree_name(name)?)
}

fn os_display_bytes(name: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        name.to_string_lossy().into_owned().into_bytes()
    }
}

fn hash_reader(reader: &mut impl Read) -> std::io::Result<(u64, B3Digest)> {
    let mut hasher = file_hasher();
    let mut buf = [0u8; 16_384];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok((total, *hasher.finalize().as_bytes()));
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
}

fn same_regular_file(lstat: &fs::Metadata, fstat: &fs::Metadata) -> bool {
    if !fstat.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        lstat.dev() == fstat.dev() && lstat.ino() == fstat.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = lstat;
        true
    }
}

fn symlink_target_matches(target: &Path, expected: &[u8]) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        target.as_os_str().as_bytes() == expected
    }
    #[cfg(not(unix))]
    {
        let Some(got) = target.to_str() else { return false };
        let got = crate::fsutil::plain_path(got);
        if got.as_bytes() == expected {
            return true;
        }
        // Git for Windows writes NTFS symlinks with `\` for `/` when the committed target has no `\`.
        cfg!(windows) && !expected.contains(&b'\\') && got.replace('\\', "/").as_bytes() == expected
    }
}

fn join_rel(prefix: &str, name: &[u8]) -> String {
    let part = match std::str::from_utf8(name) {
        Ok(s) => s.to_owned(),
        Err(_) => format_non_utf8_bytes(name),
    };
    if prefix.is_empty() { part } else { format!("{prefix}/{part}") }
}

fn format_non_utf8_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if ch == '\\' {
                out.push_str("\\\\");
            } else {
                out.push(ch);
            }
        }
        for &b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

fn tree_entry_kind(mode_val: u32) -> &'static str {
    if mode_val == 0o040000 {
        "directory"
    } else if mode_val == 0o160000 {
        "submodule"
    } else if (mode_val & 0o170000) == 0o120000 {
        "symbolic link"
    } else {
        "file"
    }
}

fn file_type_label(ft: FileType) -> &'static str {
    if ft.is_symlink() {
        "symbolic link"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_file() {
        "regular file"
    } else {
        "special file"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::hash_file;

    #[test]
    fn hash_reader_retries_on_interrupted() {
        struct Flaky<'a> {
            bytes: &'a [u8],
            interrupted: bool,
        }
        impl Read for Flaky<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(ErrorKind::Interrupted, "signal"));
                }
                let n = self.bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&self.bytes[..n]);
                self.bytes = &self.bytes[n..];
                Ok(n)
            }
        }
        let mut r = Flaky { bytes: b"hello checkout\n", interrupted: false };
        let (len, digest) = hash_reader(&mut r).unwrap();
        assert_eq!(len, 15);
        assert_eq!(digest, hash_file(b"hello checkout\n"));
    }

    #[test]
    fn distinct_invalid_utf8_names_produce_distinct_diagnostics() {
        assert_ne!(join_rel("", b"report-\x80.txt"), join_rel("", b"report-\x81.txt"));
        assert_eq!(join_rel("dir", b"report-\x80.txt"), r"dir/report-\x80.txt");
    }

    #[test]
    fn is_own_git_admin_rejects_multiline_gitfiles() {
        let dir = crate::fsutil::TempDir::create("checkout-gitfile").unwrap();
        let real_git_dir = dir.path().join("real-git-dir");
        fs::create_dir(&real_git_dir).unwrap();
        let gitfile = dir.path().join(".git");

        fs::write(&gitfile, format!("gitdir: {}\n", real_git_dir.display())).unwrap();
        assert!(is_own_git_admin(&gitfile, &real_git_dir));

        fs::write(&gitfile, format!("gitdir: {}\r\n", real_git_dir.display())).unwrap();
        assert!(is_own_git_admin(&gitfile, &real_git_dir));

        // Extra trailing line is not a valid Git gitfile and must not be silently skipped.
        fs::write(&gitfile, format!("gitdir: {}\nextra payload\n", real_git_dir.display())).unwrap();
        assert!(!is_own_git_admin(&gitfile, &real_git_dir));

        fs::write(&gitfile, format!("gitdir: {}\rextra\n", real_git_dir.display())).unwrap();
        assert!(!is_own_git_admin(&gitfile, &real_git_dir));
    }
}
