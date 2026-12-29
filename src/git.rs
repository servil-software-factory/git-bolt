//! Runs Git, and reads its objects from `git cat-file --batch-command`.
//!
//! No variable of the environment leads to another repository, and nothing takes the place of an object
//! or is fetched while it is read ([`scrubbed_git_cmd`]). An answer that is not about the object that was
//! asked for, or does not end where it says, is an error, and the process is started anew after it.

use crate::canonical::{TreeOrderValidator, canonicalize_mode, is_git_consistent_blob_mode, split_header_body};
use crate::copies::{Unequal, find_unequal};
use crate::hex::{decode_lower_hex, to_hex};
use crate::text::{sanitize_for_tty, stderr_line};
use std::cell::{Cell, OnceCell};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::thread::JoinHandle;

pub const MAX_METADATA_OBJECT_BYTES: usize = 64 << 20;

/// With this set, Git also keeps the ID of every object in the other format. It then refuses each
/// commit that has a header it does not know, since there could be an ID in it. A stamp is one.
pub(crate) const COMPAT_FORMAT: &str = "extensions.compatObjectFormat";

/// Git repository object hash algorithm (`extensions.objectFormat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectFormat {
    Sha1,
    Sha256,
}

impl ObjectFormat {
    pub const fn oid_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub const fn zero_oid(self) -> GitOid {
        match self {
            Self::Sha1 => GitOid::Sha1([0u8; 20]),
            Self::Sha256 => GitOid::Sha256([0u8; 32]),
        }
    }
}

/// Format-tagged Git object ID (20-byte SHA-1 or 32-byte SHA-256).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GitOid {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

impl GitOid {
    pub const fn format(self) -> ObjectFormat {
        match self {
            Self::Sha1(_) => ObjectFormat::Sha1,
            Self::Sha256(_) => ObjectFormat::Sha256,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(b) => b,
            Self::Sha256(b) => b,
        }
    }

    pub fn to_hex(&self) -> String {
        to_hex(self.as_bytes())
    }

    pub fn is_zero(&self) -> bool {
        self.as_bytes().iter().all(|&b| b == 0)
    }

    /// Git knows this object by heart and never reads it from a file.
    pub(crate) fn is_empty_tree(&self) -> bool {
        const SHA1: [u8; 20] = *b"\x4b\x82\x5d\xc6\x42\xcb\x6e\xb9\xa0\x60\xe5\x4b\xf8\xd6\x92\x88\xfb\xee\x49\x04";
        const SHA256: [u8; 32] =
            *b"\x6e\xf1\x9b\x41\x22\x5c\x53\x69\xf1\xc1\x04\xd4\x5d\x8d\x85\xef\xa9\xb0\x57\xb5\x3b\x14\xb4\xb9\xb9\x39\xdd\x74\xde\xcc\x53\x21";
        *self == Self::Sha1(SHA1) || *self == Self::Sha256(SHA256)
    }

    pub fn from_hex(s: &str, fmt: ObjectFormat) -> Result<Self, String> {
        match fmt {
            ObjectFormat::Sha1 => decode_lower_hex::<20>(s).map(Self::Sha1),
            ObjectFormat::Sha256 => decode_lower_hex::<32>(s).map(Self::Sha256),
        }
    }

    /// Parse a 40-hex SHA-1 or 64-hex SHA-256 Git OID, rejecting any other length.
    pub fn from_hex_auto(s: &str) -> Result<Self, String> {
        let fmt = match s.len() {
            40 => ObjectFormat::Sha1,
            64 => ObjectFormat::Sha256,
            n => return Err(format!("invalid git oid length {n} (expected 40 or 64)")),
        };
        Self::from_hex(s, fmt)
    }

    pub fn from_bytes(bytes: &[u8], fmt: ObjectFormat) -> Result<Self, String> {
        let bad = |_| format!("expected {}-byte {} oid, got {} bytes", fmt.oid_len(), fmt.as_str(), bytes.len());
        match fmt {
            ObjectFormat::Sha1 => bytes.try_into().map(Self::Sha1).map_err(bad),
            ObjectFormat::Sha256 => bytes.try_into().map(Self::Sha256).map_err(bad),
        }
    }
}

impl From<[u8; 20]> for GitOid {
    fn from(oid: [u8; 20]) -> Self {
        Self::Sha1(oid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

impl ObjKind {
    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        match b {
            b"blob" => Ok(Self::Blob),
            b"tree" => Ok(Self::Tree),
            b"commit" => Ok(Self::Commit),
            b"tag" => Ok(Self::Tag),
            other => Err(format!("unknown git object type {:?}", String::from_utf8_lossy(other))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreErrorKind {
    Missing,
    /// There are different objects with this ID.
    Twice(GitOid),
    /// `git cat-file` ended instead of answering.
    Ended,
    Failed,
}

#[derive(Clone, Debug)]
pub struct StoreError {
    pub kind: StoreErrorKind,
    pub message: String,
}

impl StoreError {
    pub fn missing_oid(oid: &GitOid) -> Self {
        Self::missing_msg(format!("missing git object {}", oid.to_hex()))
    }

    pub fn missing_msg(msg: impl Into<String>) -> Self {
        Self { kind: StoreErrorKind::Missing, message: msg.into() }
    }

    pub fn failed(msg: impl Into<String>) -> Self {
        Self { kind: StoreErrorKind::Failed, message: msg.into() }
    }
}

impl From<StoreError> for String {
    fn from(e: StoreError) -> Self {
        e.message
    }
}

/// The program that is `git` for this user: what `GIT_BOLT_REAL_GIT` names, or else the first one in `PATH`.
pub fn resolve_real_git() -> Result<PathBuf, String> {
    const NAMED: &str = "GIT_BOLT_REAL_GIT";
    if let Some(named) = env::var_os(NAMED).filter(|path| !path.is_empty()).map(PathBuf::from) {
        let is_right = named.is_absolute() && is_executable_file(&named);
        return if is_right { Ok(named) } else { Err(format!("{NAMED}={} is not the whole path of a program", named.display())) };
    }
    // A program in the current directory must not be taken for Git.
    let path = env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = env::split_paths(&path).filter(|dir| dir.is_absolute()).collect();
    // For `git bolt`, Git puts the directory of its own programs in front. The Git in there is the same one, but
    // users know it by another path.
    let (own, others): (Vec<_>, Vec<_>) = dirs.into_iter().partition(|dir| dir.ends_with("git-core"));
    let usual = if cfg!(unix) { &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"][..] } else { &[] };
    let all = others.into_iter().chain(own).chain(usual.iter().map(PathBuf::from));
    let name = format!("git{}", env::consts::EXE_SUFFIX);
    all.map(|dir| dir.join(&name)).find(|path| is_executable_file(path)).ok_or_else(|| format!("there is no `git` in PATH, and {NAMED} names none"))
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn chomp_eol(b: &[u8]) -> &[u8] {
    let b = b.strip_suffix(b"\n").unwrap_or(b);
    b.strip_suffix(b"\r").unwrap_or(b)
}

/// A path or the name of a ref, as Git printed it. On Unix these need not be UTF-8.
fn os_string(bytes: &[u8]) -> Result<OsString, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(bytes).to_owned())
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).map(OsString::from).map_err(|_| "Git printed a name that is not UTF-8".to_owned())
    }
}

/// Strip only Git's line terminator from raw pathname output (preserving literal trailing `\r`
/// bytes on Unix filenames).
fn chomp_git_path_eol(b: &[u8]) -> &[u8] {
    #[cfg(unix)]
    {
        b.strip_suffix(b"\n").unwrap_or(b)
    }
    #[cfg(not(unix))]
    {
        chomp_eol(b)
    }
}

fn read_shallow_file(common_dir: &Path, object_format: ObjectFormat) -> Result<HashSet<GitOid>, String> {
    // More than a million commits.
    const MAX_SHALLOW_BYTES: u64 = 64 << 20;
    let raw = crate::fsutil::read_regular_file(&common_dir.join("shallow"), MAX_SHALLOW_BYTES, "file")?.unwrap_or_default();
    let text = std::str::from_utf8(&raw).map_err(|_| ".git/shallow is not UTF-8")?;
    let lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    lines.map(|line| GitOid::from_hex(line, object_format).map_err(|e| format!("malformed line in .git/shallow: {e}"))).collect()
}

fn git_failure(what: impl std::fmt::Display, out: &Output) -> String {
    format!("{what}: {}", String::from_utf8_lossy(&out.stderr).trim())
}

/// Has a Git command read a setting, with options like `--type=bool`. `None` if it is not there.
pub(crate) fn read_setting(mut git: Command, options: &[&str], key: &str) -> Result<Option<String>, String> {
    let out = git.args(["config", "--null"]).args(options).args(["--get", "--", key]).output().map_err(|e| format!("run git config: {e}"))?;
    match out.status.code() {
        Some(0) => {
            let value = out.stdout.strip_suffix(b"\0").ok_or_else(|| format!("the output of git config for {key} is cut short"))?;
            std::str::from_utf8(value).map(|value| Some(value.to_owned())).map_err(|_| format!("the setting {key} is not UTF-8"))
        }
        Some(1) => Ok(None),
        _ => Err(git_failure(format_args!("the setting {key} cannot be used"), &out)),
    }
}

/// For a repository that is not the user's, and for a fetch that the user did not type: no hooks from a directory, and
/// nothing that starts another program. Hooks in the user's own configuration run (since Git 2.54), but not ours.
pub(crate) const NO_HOOKS: [&str; 6] = [
    "-c",
    if cfg!(windows) { "core.hooksPath=NUL" } else { "core.hooksPath=/dev/null" },
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "fetch.recurseSubmodules=false",
];

/// Runs a Git command that talks to another machine, which can send any amount of text. Returns what it
/// prints, of which there may be `limit` bytes.
pub(crate) fn run_remote(mut cmd: Command, limit: u64) -> Result<Vec<u8>, String> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("run git: {e}"))?;
    let (stdout, stderr) = child.stdout.take().zip(child.stderr.take()).ok_or("git has no output")?;
    let said = keep_beginning(stderr);
    let mut printed = Vec::new();
    let read = stdout.take(limit + 1).read_to_end(&mut printed);
    let too_much = printed.len() as u64 > limit;
    if read.is_err() || too_much {
        let _ = child.kill();
    }
    let (status, said) = (child.wait(), said.join().unwrap_or_default());
    read.map_err(|e| format!("read what git prints: {e}"))?;
    if too_much {
        return Err(format!("it sent more than {limit} bytes"));
    }
    if status.map_err(|e| format!("wait for git: {e}"))?.success() { Ok(printed) } else { Err(stderr_line(&said)) }
}

/// Reads all that a program writes to stderr, so that it never waits for that, and keeps the beginning.
pub(crate) fn keep_beginning(mut stderr: ChildStderr) -> JoinHandle<Vec<u8>> {
    const MAX_BYTES: u64 = 8192;
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let _ = stderr.by_ref().take(MAX_BYTES).read_to_end(&mut kept);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        kept
    })
}

pub(crate) struct BatchProc {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Drop for BatchProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl BatchProc {
    fn spawn(real_git: &Path, git_dir: &Path, quarantine: Option<(&Path, &Path)>) -> Result<Self, StoreError> {
        let mut cmd = scrubbed_git_cmd(real_git, Some(git_dir));
        if let Some((q, real_objects)) = quarantine {
            apply_quarantine_env(&mut cmd, q, real_objects);
        }
        cmd.args(["cat-file", "--batch-command"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = cmd.spawn().map_err(|e| StoreError::failed(format!("spawn git cat-file --batch-command: {e}")))?;
        let stdin = BufWriter::new(child.stdin.take().ok_or_else(|| StoreError::failed("no cat-file stdin"))?);
        let stdout = BufReader::with_capacity(64 * 1024, child.stdout.take().ok_or_else(|| StoreError::failed("no cat-file stdout"))?);
        Ok(Self { child, stdin, stdout })
    }

    pub(crate) fn spawn_buffered(repo: &GitRepo, delta_bases_mib: usize) -> Option<Self> {
        let mut cmd = repo.cmd();
        cmd.args(["-c", &format!("core.deltaBaseCacheLimit={delta_bases_mib}m"), "cat-file", "--batch-command", "--buffer"]);
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let stdin = BufWriter::new(child.stdin.take()?);
        let stdout = BufReader::with_capacity(256 * 1024, child.stdout.take()?);
        Some(Self { child, stdin, stdout })
    }

    pub(crate) fn ask_batch(&mut self, what: &str, oids: &[GitOid]) -> std::io::Result<()> {
        for oid in oids {
            writeln!(self.stdin, "{what} {}", oid.to_hex())?;
        }
        self.stdin.write_all(b"flush\n")?;
        self.stdin.flush()
    }

    pub(crate) fn next_header(&mut self, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        let line = read_bounded_batch_line(&mut self.stdout)?;
        parse_batch_header(&line, oid, &oid.to_hex())
    }

    pub(crate) fn stdout_mut(&mut self) -> &mut BufReader<ChildStdout> {
        &mut self.stdout
    }

    fn send_cmd(&mut self, verb: &str, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        let hex = oid.to_hex();
        writeln!(self.stdin, "{verb} {hex}").and_then(|()| self.stdin.flush()).map_err(|_| cat_file_ended())?;
        let line = read_bounded_batch_line(&mut self.stdout)?;
        parse_batch_header(&line, oid, &hex)
    }

    pub(crate) fn read_trailing_lf(&mut self) -> Result<(), StoreError> {
        let mut nl = [0u8; 1];
        self.stdout.read_exact(&mut nl).map_err(|e| StoreError::failed(format!("cat-file trailing newline: {e}")))?;
        if nl[0] != b'\n' {
            return Err(StoreError::failed("cat-file framing error: expected trailing newline"));
        }
        Ok(())
    }
}

pub struct GitRepo {
    pub real_git: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub is_bare: bool,
    pub object_format: ObjectFormat,
    /// Where it was looked for, if that is not the current directory.
    dir: Option<PathBuf>,
    pub shallow: HashSet<GitOid>,
    /// Temporary incoming object directory used by `git bolt fetch` before verified objects move into `objects/`.
    quarantine: Option<PathBuf>,
    batch: Option<BatchProc>,
    partial_clone: Cell<Option<bool>>,
    /// The objects of which there are different ones with the same ID. They are looked for before the first one is read.
    unequal: OnceCell<Result<BTreeMap<GitOid, Unequal>, String>>,
}

/// Formats one directory path for `GIT_ALTERNATE_OBJECT_DIRECTORIES`, quoting C-style if it contains a separator or quote.
pub(crate) fn format_alternate_object_dir(dir: &Path) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = dir.as_os_str().as_bytes();
        if !bytes.iter().any(|&b| matches!(b, b':' | b'"' | b'\\' | b'\n' | b'\r')) {
            return dir.as_os_str().to_os_string();
        }
        let mut out = Vec::with_capacity(bytes.len() + 4);
        out.push(b'"');
        for &b in bytes {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                _ => out.push(b),
            }
        }
        out.push(b'"');
        OsString::from_vec(out)
    }
    #[cfg(not(unix))]
    {
        let s = dir.to_string_lossy();
        if !s.contains([';', '"', '\n', '\r']) {
            return dir.as_os_str().to_os_string();
        }
        let mut out = String::with_capacity(s.len() + 4);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                _ => out.push(ch),
            }
        }
        out.push('"');
        OsString::from(out)
    }
}

/// Configures a scrubbed Git command to read newly fetched objects from `quarantine` and existing objects from `real_objects`.
pub(crate) fn apply_quarantine_env(cmd: &mut Command, quarantine: &Path, real_objects: &Path) {
    cmd.env("GIT_OBJECT_DIRECTORY", quarantine).env("GIT_ALTERNATE_OBJECT_DIRECTORIES", format_alternate_object_dir(real_objects));
}

/// A `git` command for one repository. Every call of Git goes through here: no variable that is set leads
/// it to other objects or to another repository, no `refs/replace` takes the place of an object, and
/// nothing that is missing is fetched in between.
pub fn scrubbed_git_cmd(real_git: &Path, git_dir: Option<&Path>) -> Command {
    let mut cmd = Command::new(real_git);
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_INDEX_FILE",
        "GIT_GRAFT_FILE",
        "GIT_SHALLOW_FILE",
        "GIT_CONFIG",
        "GIT_EXEC_PATH",
    ] {
        cmd.env_remove(var);
    }
    cmd.arg("--no-replace-objects").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_NO_LAZY_FETCH", "1");
    if let Some(gd) = git_dir {
        cmd.arg("--git-dir").arg(gd);
    }
    cmd
}

impl GitRepo {
    pub fn open(dir: Option<&Path>) -> Result<Self, String> {
        Self::open_internal(dir, None)
    }

    /// Opens the repository that Git names in `GIT_DIR` when it runs a hook from somewhere else, as
    /// `git clone` does.
    pub(crate) fn open_with_git_dir(git_dir: &Path) -> Result<Self, String> {
        Self::open_internal(None, Some(git_dir))
    }

    fn open_internal(dir: Option<&Path>, explicit_git_dir: Option<&Path>) -> Result<Self, String> {
        let real_git = resolve_real_git()?;
        let mut cmd = scrubbed_git_cmd(&real_git, explicit_git_dir);
        if let Some(d) = dir {
            cmd.arg("-C").arg(d);
        }
        cmd.args(["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir", "--is-bare-repository", "--show-object-format"]);
        let out = cmd.output().map_err(|e| format!("failed to run git rev-parse: {e}"))?;
        if !out.status.success() {
            return Err(git_failure("Git finds no repository that it can use here", &out));
        }
        let stdout = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
        #[cfg(unix)]
        let raw_lines: Vec<&[u8]> = stdout.split(|&b| b == b'\n').collect();
        #[cfg(not(unix))]
        let raw_lines: Vec<&[u8]> = stdout.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)).collect();
        if raw_lines[0] == b"--path-format=absolute" {
            return Err(format!("{} is too old: git-bolt needs Git {OLDEST_GIT} or newer", real_git.display()));
        }
        if raw_lines.len() != 4 {
            return Err("git-bolt cannot use a repository whose path has a line break in it".into());
        }
        let git_dir = PathBuf::from(os_string(raw_lines[0])?);
        let common_dir = PathBuf::from(os_string(raw_lines[1])?);
        // Linked worktrees of a bare repository still have a checkout (`gitdir` + `commondir` files).
        let is_linked_worktree = git_dir.join("gitdir").is_file() && git_dir.join("commondir").is_file();
        let is_bare = !is_linked_worktree && raw_lines[2] == b"true";
        let fmt_str = std::str::from_utf8(raw_lines[3]).map_err(|_| "non-UTF-8 git object format".to_string())?;
        let object_format =
            ObjectFormat::from_name(fmt_str).ok_or_else(|| format!("unsupported git object format {fmt_str:?}; git-bolt supports sha1 and sha256"))?;

        let shallow = read_shallow_file(&common_dir, object_format)?;

        Ok(Self {
            real_git,
            git_dir,
            common_dir,
            is_bare,
            object_format,
            dir: dir.map(Path::to_path_buf),
            shallow,
            quarantine: None,
            batch: None,
            partial_clone: Cell::new(None),
            unequal: OnceCell::new(),
        })
    }

    /// Reads newly fetched objects from `quarantine` while keeping `common_dir/objects` as the alternate store.
    pub(crate) fn set_quarantine(&mut self, quarantine: Option<PathBuf>) {
        self.quarantine = quarantine;
        self.reset_batch();
    }

    /// Whether this repository handle is reading objects from a fetch quarantine directory.
    pub(crate) fn has_quarantine(&self) -> bool {
        self.quarantine.is_some()
    }

    /// Reads the objects anew from here on, since the packs can be other ones by now.
    pub(crate) fn reset_batch(&mut self) {
        self.batch = None;
        self.unequal = OnceCell::new();
    }

    /// Looks at the repository again after another Git command has changed it.
    pub fn refresh_state(&mut self) -> Result<(), String> {
        self.reset_batch();
        self.shallow = read_shallow_file(&self.common_dir, self.object_format)?;
        self.partial_clone.set(None);
        Ok(())
    }

    /// The objects of which there are different ones with the same ID.
    pub(crate) fn unequal(&self) -> Result<&BTreeMap<GitOid, Unequal>, String> {
        self.unequal.get_or_init(|| find_unequal(self)).as_ref().map_err(Clone::clone)
    }

    /// For someone who has looked already.
    pub(crate) fn all_copies_are_equal(&self) {
        let _ = self.unequal.set(Ok(BTreeMap::new()));
    }

    /// Where Git reads objects from: the fetch quarantine if active, this repository, and others that it borrows from.
    pub(crate) fn object_dirs(&self) -> Result<Vec<PathBuf>, String> {
        let own = self.common_dir.join("objects");
        let mut dirs = Vec::new();
        if let Some(q) = &self.quarantine {
            dirs.push(q.clone());
        }
        dirs.push(own.clone());
        if !own.join("info/alternates").exists() {
            return Ok(dirs);
        }
        let out = scrubbed_git_cmd(&self.real_git, Some(&self.git_dir))
            .args(["-c", "core.quotePath=false", "count-objects", "-v"])
            .output()
            .map_err(|e| format!("run git: {e}"))?;
        if !out.status.success() {
            return Err(git_failure("git count-objects failed", &out));
        }
        for line in out.stdout.split(|&b| b == b'\n') {
            let Some(path) = line.strip_prefix(b"alternate: ") else { continue };
            let dir = match path {
                [b'"', ..] => {
                    return Err(format!("git-bolt cannot use a repository that borrows objects from one with such a path: {}", String::from_utf8_lossy(path)));
                }
                _ => os_string(chomp_git_path_eol(path)).map(PathBuf::from)?,
            };
            dirs.push(dir);
        }
        Ok(dirs)
    }

    /// Return whether `oid` is an active shallow graft in this repository.
    pub(crate) fn is_shallow_graft(&self, oid: &GitOid) -> bool {
        self.shallow.contains(oid)
    }

    /// Whether this repository currently has any active shallow grafts.
    pub(crate) fn has_shallow_grafts(&self) -> bool {
        !self.shallow.is_empty()
    }

    /// Every ref, and `HEAD` if it is detached. And what is wrong with the others: Git leaves out those that it cannot
    /// read, and only warns of it.
    pub(crate) fn refs_with_detached_head(&self) -> Result<(Vec<(String, GitOid)>, Vec<String>), String> {
        let (mut refs, said) = self.list_refs(None)?;
        if self.head_symref()?.is_none() {
            refs.push(("HEAD".to_owned(), self.rev_parse("HEAD")?));
        }
        let unreadable = said.lines().filter_map(|line| {
            let name = ["warning: ignoring broken ref ", "warning: ignoring ref with broken name "].iter().find_map(|start| line.strip_prefix(start))?;
            Some(format!("Git cannot read the ref {name}, so nobody knows what it leads to"))
        });
        Ok((refs, unreadable.collect()))
    }

    pub fn cmd(&self) -> Command {
        let mut cmd = scrubbed_git_cmd(&self.real_git, Some(&self.git_dir));
        if let Some(q) = &self.quarantine {
            let real_objects = self.common_dir.join("objects");
            apply_quarantine_env(&mut cmd, q, &real_objects);
        }
        cmd
    }

    pub fn run_output<I, S>(&self, args: I) -> Result<Output, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.cmd().args(args).output().map_err(|e| format!("run git: {e}"))
    }

    /// Run a Git subcommand feeding `input` over stdin on a scoped thread (avoiding both OS
    /// argv length limits and stdout/stdin pipe deadlocks, while always reaping the child).
    pub fn run_output_with_input<I, S>(&self, args: I, input: &[u8]) -> Result<Output, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = self.cmd();
        cmd.args(args);
        run_cmd_with_input(cmd, Some(input))
    }

    pub fn rev_parse(&self, rev: &str) -> Result<GitOid, String> {
        let out = self.run_output(["rev-parse", "--verify", "--end-of-options", rev])?;
        if !out.status.success() {
            return Err(git_failure(format_args!("cannot resolve revision {rev:?}"), &out));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        GitOid::from_hex(s.trim(), self.object_format).map_err(|e| format!("bad oid for {rev:?}: {e}"))
    }

    /// The object that the ref of exactly this name points to, if there is such a ref and Git can read it.
    pub(crate) fn exact_ref(&self, refname: &str) -> Result<Option<GitOid>, String> {
        let refs = self.refs(Some(refname))?;
        Ok(refs.into_iter().find(|(name, _)| name == refname).map(|(_, oid)| oid))
    }

    fn decode_git_line(bytes: &[u8], what: &str) -> Result<String, String> {
        std::str::from_utf8(chomp_eol(bytes)).map(str::to_owned).map_err(|_| format!("non-UTF-8 {what}"))
    }

    /// The commit that `HEAD` leads to. `None` if its branch has none yet.
    pub(crate) fn head(&self) -> Result<Option<GitOid>, String> {
        match self.rev_parse("HEAD") {
            Ok(oid) => Ok(Some(oid)),
            // Only an unborn branch (whose loose ref file does not exist) is `None`; a corrupt ref file is an error.
            Err(why) => match self.head_symref()? {
                None => Err(why),
                Some(branch) => {
                    let loose = self.common_dir.join(&branch);
                    if loose.symlink_metadata().is_ok() { Err(why) } else { Ok(None) }
                }
            },
        }
    }

    /// The branch that `HEAD` is on, whether that has a commit yet or not. `None` if it is detached.
    pub(crate) fn head_symref(&self) -> Result<Option<OsString>, String> {
        let out = self.run_output(["symbolic-ref", "-q", "HEAD"])?;
        match out.status.code() {
            Some(0) => os_string(chomp_eol(&out.stdout)).map(Some),
            Some(1) => Ok(None),
            _ => Err(git_failure("git symbolic-ref HEAD failed", &out)),
        }
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>, String> {
        read_setting(self.cmd(), &[], key)
    }

    pub fn write_object(&self, kind: ObjKind, bytes: &[u8]) -> Result<GitOid, String> {
        let out = self.run_output_with_input(["hash-object", "-w", "-t", kind.as_str(), "--stdin"], bytes)?;
        if !out.status.success() {
            return Err(git_failure("git hash-object failed", &out));
        }
        GitOid::from_hex(String::from_utf8_lossy(&out.stdout).trim(), self.object_format)
    }

    /// The top of the checkout, if there is one.
    pub fn work_tree(&self) -> Option<PathBuf> {
        if self.is_bare {
            return None;
        }
        // Linked worktree: `<git_dir>/gitdir` points directly to `<worktree>/.git`.
        if self.git_dir.join("commondir").is_file()
            && let Ok(raw) = fs::read(self.git_dir.join("gitdir"))
            && let Ok(gitfile) = os_string(chomp_eol(&raw))
            && !gitfile.is_empty()
        {
            let p = PathBuf::from(gitfile);
            let abs = if p.is_absolute() { p } else { self.git_dir.join(p) };
            if let Some(root) = abs.parent() {
                return Some(root.to_path_buf());
            }
        }
        let mut cmd = scrubbed_git_cmd(&self.real_git, None);
        if let Some(dir) = &self.dir {
            cmd.arg("-C").arg(dir);
        }
        let out = cmd.args(["rev-parse", "--show-toplevel"]).output().ok().filter(|out| out.status.success());
        // Within `.git`, Git says that this has to be run in a checkout.
        let above = || self.git_dir.parent().filter(|_| self.git_dir.ends_with(".git")).map(Path::to_path_buf);
        out.and_then(|out| os_string(chomp_git_path_eol(&out.stdout)).ok()).map(PathBuf::from).or_else(above)
    }

    pub fn resolve_full_refname(&self, rev: &str) -> Result<Option<String>, String> {
        if GitOid::from_hex(rev, self.object_format).is_ok() {
            // Git always resolves full-length hex strings as raw object IDs, never as refs.
            return Ok(None);
        }
        let out = self
            .cmd()
            .env("LC_ALL", "C")
            .env_remove("LANGUAGE")
            .args(["-c", "core.warnAmbiguousRefs=true", "rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])
            .output()
            .map_err(|e| format!("run git: {e}"))?;
        let trimmed = Self::decode_git_line(&out.stdout, "refname")?;
        if trimmed.is_empty() {
            if String::from_utf8_lossy(&out.stderr).contains("is ambiguous") {
                return Err(format!("revision {:?} is ambiguous (matches multiple refs)", sanitize_for_tty(rev)));
            }
            return Ok(None);
        }
        Ok(Some(trimmed))
    }

    /// The refs under a prefix, or all of them. Git takes any bytes from 0x80 on for the name of a ref.
    /// One that is not UTF-8 is listed with replacement characters: it has to be verified like any
    /// other, and must not keep the others from being verified.
    pub fn refs(&self, pattern: Option<&str>) -> Result<Vec<(String, GitOid)>, String> {
        self.list_refs(pattern).map(|(refs, _)| refs)
    }

    /// The same, and the warnings that Git gives.
    fn list_refs(&self, pattern: Option<&str>) -> Result<(Vec<(String, GitOid)>, String), String> {
        let mut cmd = self.cmd();
        cmd.env("LC_ALL", "C").env_remove("LANGUAGE").args(["for-each-ref", "--format=%(objectname) %(refname)", "--"]).args(pattern);
        let out = cmd.output().map_err(|e| format!("run git: {e}"))?;
        if !out.status.success() {
            return Err(git_failure("git for-each-ref failed", &out));
        }
        let lines = out.stdout.split(|&b| b == b'\n').filter(|line| !line.is_empty());
        let refs = lines.map(|line| {
            let line = String::from_utf8_lossy(line);
            let (oid, name) = line.split_once(' ').ok_or("malformed output of git for-each-ref")?;
            Ok((name.to_owned(), GitOid::from_hex(oid, self.object_format)?))
        });
        Ok((refs.collect::<Result<_, String>>()?, String::from_utf8_lossy(&out.stderr).into_owned()))
    }

    pub(crate) fn is_partial_clone(&self) -> bool {
        if let Some(cached) = self.partial_clone.get() {
            return cached;
        }
        let res = self.setting("extensions.partialclone").ok().flatten().is_some()
            || self.run_output(["config", "--type=bool", "--get-regexp", "^remote\\..*\\.promisor$"]).is_ok_and(|out| {
                let is_true = |line: &[u8]| chomp_eol(line).ends_with(b" true");
                out.stdout.split(|&b| b == b'\n').any(is_true)
            });
        self.partial_clone.set(Some(res));
        res
    }

    /// Send one `cat-file --batch-command` verb and return the child session owned.
    /// Callers re-park `self.batch = Some(proc)` ONLY after the entire reply is consumed;
    /// any early return drops `proc` -> kill + reap so streams can never desynchronize.
    fn begin_batch_with(&mut self, verb: &str, oid: &GitOid, check_unequal: bool) -> Result<(BatchProc, ObjKind, u64), StoreError> {
        if oid.format() != self.object_format {
            return Err(StoreError::failed(format!(
                "cannot query {} oid {} in {} repository",
                oid.format().as_str(),
                oid.to_hex(),
                self.object_format.as_str(),
            )));
        }
        if check_unequal {
            let unequal = self.unequal().map_err(StoreError::failed)?;
            if let Some((other, copies)) = unequal
                .get(oid)
                .filter(|c| c.is_different())
                .map(|c| (oid, c))
                .or_else(|| unequal.iter().find(|(_, c)| c.is_different()))
                .or_else(|| unequal.get(oid).map(|c| (oid, c)))
                .or_else(|| unequal.iter().next())
            {
                return Err(copies.error(other));
            }
        }
        let mut proc = match self.batch.take() {
            Some(p) => p,
            None => {
                let real_objects = self.common_dir.join("objects");
                let q = self.quarantine.as_deref().map(|q| (q, real_objects.as_path()));
                BatchProc::spawn(&self.real_git, &self.git_dir, q)?
            }
        };
        match proc.send_cmd(verb, oid) {
            Ok((kind, size)) => Ok((proc, kind, size)),
            Err(mut e) => {
                if e.kind == StoreErrorKind::Missing {
                    self.batch = Some(proc);
                }
                // Git 2.39.5, for example, does not say that an object is missing in a partial clone, but ends.
                if matches!(e.kind, StoreErrorKind::Missing | StoreErrorKind::Ended) && self.is_partial_clone() {
                    let why = "this is a partial clone, and `git bolt help disable` says how to leave it out";
                    e.message = format!("missing git object {} ({why})", oid.to_hex());
                }
                Err(e)
            }
        }
    }

    fn object_info_with(&mut self, oid: &GitOid, check_unequal: bool) -> Result<(ObjKind, u64), StoreError> {
        let (proc, kind, size) = self.begin_batch_with("info", oid, check_unequal)?;
        self.batch = Some(proc);
        Ok((kind, size))
    }

    fn stream_object_with<T, E>(
        &mut self,
        oid: &GitOid,
        check_unequal: bool,
        map_store: impl Fn(StoreError) -> E,
        consumer: impl FnOnce(ObjKind, u64, &mut dyn Read) -> Result<T, E>,
    ) -> Result<T, E> {
        let (mut proc, kind, size) = self.begin_batch_with("contents", oid, check_unequal).map_err(&map_store)?;
        let mut limited = proc.stdout.by_ref().take(size);
        let val = consumer(kind, size, &mut limited)?;
        if limited.limit() != 0 {
            return Err(map_store(StoreError::failed("cat-file stream left unread bytes")));
        }
        proc.read_trailing_lf().map_err(&map_store)?;
        self.batch = Some(proc);
        Ok(val)
    }

    /// Streams one object for evidence saving without failing on an unrelated unequal object elsewhere in the
    /// repository (`Evidence::save` re-hashes the bytes with `git hash-object` before accepting them).
    pub(crate) fn stream_object_for_evidence<T, E>(
        &mut self,
        oid: &GitOid,
        map_store: impl Fn(StoreError) -> E,
        consumer: impl FnOnce(ObjKind, u64, &mut dyn Read) -> Result<T, E>,
    ) -> Result<T, E> {
        self.stream_object_with(oid, false, map_store, consumer)
    }

    /// Query `(ObjKind, byte_len)` for `oid` without checking unrelated unequal objects (for `Evidence::find`).
    pub(crate) fn object_info_for_evidence(&mut self, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        self.object_info_with(oid, false)
    }

    /// Query `(ObjKind, byte_len)` for `oid` via `info <oid>` without transferring object contents.
    pub fn object_info(&mut self, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        self.object_info_with(oid, true)
    }

    /// Reads a commit, tree or tag, or a small file, which may have up to [`MAX_METADATA_OBJECT_BYTES`].
    pub fn read_object(&mut self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>), StoreError> {
        self.stream_object(
            oid,
            |e| e,
            |kind, size, reader| {
                let target = usize::try_from(size).unwrap_or(usize::MAX);
                if target > MAX_METADATA_OBJECT_BYTES {
                    return Err(StoreError::failed(format!("{} {} has {size} bytes; the limit is {MAX_METADATA_OBJECT_BYTES}", kind.as_str(), oid.to_hex())));
                }
                let mut buf = Vec::with_capacity(target.min(64 * 1024));
                let mut chunk = [0u8; 64 * 1024];
                loop {
                    let n = match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(StoreError::failed(format!("cat-file body read: {e}"))),
                    };
                    buf.try_reserve(n).map_err(|_| StoreError::failed("out of memory reading git object"))?;
                    buf.extend_from_slice(&chunk[..n]);
                }
                Ok((kind, buf))
            },
        )
    }

    /// Stream an object of any [`ObjKind`] to `consumer`, passing the observed `(kind, size, reader)`.
    pub(crate) fn stream_object<T, E>(
        &mut self,
        oid: &GitOid,
        map_store: impl Fn(StoreError) -> E,
        consumer: impl FnOnce(ObjKind, u64, &mut dyn Read) -> Result<T, E>,
    ) -> Result<T, E> {
        self.stream_object_with(oid, true, map_store, consumer)
    }
}

/// Run `cmd`, optionally feeding `stdin_bytes` on a scoped thread (avoiding OS argv limits and
/// stdin/stdout pipe deadlocks while always reaping the child).
pub(crate) fn run_cmd_with_input(mut cmd: Command, stdin_bytes: Option<&[u8]>) -> Result<Output, String> {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    let Some(bytes) = stdin_bytes else {
        return cmd.output().map_err(|e| format!("spawn {prog}: {e}"));
    };
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("spawn {prog}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| format!("{prog}: missing stdin pipe"))?;
    let prog_ref = prog.as_str();
    std::thread::scope(|s| {
        let writer = s.spawn(move || stdin.write_all(bytes).map_err(|e| format!("write to {prog_ref} stdin: {e}")));
        let wait_res = child.wait_with_output().map_err(|e| format!("wait for {prog_ref}: {e}"));
        let write_res = writer.join().map_err(|_| format!("{prog_ref} stdin writer panicked"))?;
        let out = wait_res?;
        if out.status.success() {
            write_res?;
        }
        Ok(out)
    })
}

/// The first Git that has `cat-file --batch-command`.
const OLDEST_GIT: &str = "2.36";

fn cat_file_ended() -> StoreError {
    let message = format!("`git cat-file --batch-command` ended too early (git-bolt needs Git {OLDEST_GIT} or newer)");
    StoreError { kind: StoreErrorKind::Ended, message }
}

const MAX_BATCH_HEADER_BYTES: u64 = 512;

/// Reads the line in front of an object.
pub(crate) fn read_bounded_batch_line(stdout: &mut impl BufRead) -> Result<String, StoreError> {
    let mut raw = Vec::with_capacity(64);
    let n = stdout.take(MAX_BATCH_HEADER_BYTES).read_until(b'\n', &mut raw).map_err(|e| StoreError::failed(format!("cat-file read: {e}")))?;
    if n == 0 {
        return Err(cat_file_ended());
    }
    if raw.pop() != Some(b'\n') {
        return Err(StoreError::failed("cat-file header is cut short, or too long"));
    }
    String::from_utf8(raw).map_err(|_| StoreError::failed("non-UTF-8 cat-file header"))
}

pub(crate) fn parse_batch_header(header: &str, oid: &GitOid, hex: &str) -> Result<(ObjKind, u64), StoreError> {
    let malformed = || StoreError::failed(format!("malformed cat-file header {header:?}"));
    let (got_hex, rest) = header.split_once(' ').ok_or_else(malformed)?;
    if got_hex != hex {
        return Err(StoreError::failed(format!("cat-file oid mismatch: expected {hex}, got {got_hex}")));
    }
    if rest == "missing" {
        return Err(StoreError::missing_oid(oid));
    }
    let (kind_s, size_s) = rest.split_once(' ').ok_or_else(malformed)?;
    let kind = ObjKind::from_bytes(kind_s.as_bytes()).map_err(StoreError::failed)?;
    let size = size_s.parse::<u64>().map_err(|e| StoreError::failed(format!("bad cat-file size: {e}")))?;
    Ok((kind, size))
}

/// One entry of a raw tree object, borrowed from it.
pub(crate) struct TreeEntryRef<'a> {
    /// Without leading zeros.
    pub(crate) mode: &'a [u8],
    pub(crate) mode_val: u32,
    pub(crate) name: &'a [u8],
    pub(crate) oid: GitOid,
    /// Where the next entry starts.
    pub(crate) end: usize,
}

impl TreeEntryRef<'_> {
    pub(crate) fn is_dir(&self) -> bool {
        self.mode_val == 0o040000
    }

    pub(crate) fn is_submodule(&self) -> bool {
        self.mode_val == 0o160000
    }
}

/// Reads the entry that starts at `at`, or `None` at the end of the tree. [`check_git_tree`] checks the names.
pub(crate) fn tree_entry_at(raw: &[u8], at: usize, fmt: ObjectFormat) -> Result<Option<TreeEntryRef<'_>>, String> {
    let rest = raw.get(at..).ok_or("malformed git tree: it became shorter while it was read")?;
    if rest.is_empty() {
        return Ok(None);
    }
    let space = rest.iter().position(|&b| b == b' ').ok_or("malformed git tree: missing space after mode")?;
    let (mode, mode_val) = canonicalize_mode(&rest[..space])?;
    if mode_val != 0o040000 && mode_val != 0o160000 && !is_git_consistent_blob_mode(mode_val) {
        return Err(format!("unsupported git tree mode {:?}: Git classifies this mode differently from a blob", String::from_utf8_lossy(mode)));
    }
    let after_mode = &rest[space + 1..];
    let nul = after_mode.iter().position(|&b| b == 0).ok_or("malformed git tree: missing NUL after name")?;
    let name = &after_mode[..nul];
    let oid_len = fmt.oid_len();
    let oid = after_mode.get(nul + 1..nul + 1 + oid_len).ok_or_else(|| format!("malformed git tree: truncated {oid_len}-byte oid"))?;
    Ok(Some(TreeEntryRef { mode, mode_val, name, oid: GitOid::from_bytes(oid, fmt)?, end: at + space + 1 + nul + 1 + oid_len }))
}

/// Checks that a raw tree is well formed and sorted, with names that Git can write, and none of them twice.
pub(crate) fn check_git_tree(raw: &[u8], fmt: ObjectFormat) -> Result<(), String> {
    let mut order = TreeOrderValidator::with_capacity(raw.len() / (fmt.oid_len() + 16));
    let mut at = 0;
    while let Some(e) = tree_entry_at(raw, at, fmt)? {
        order.push(e.name, e.is_dir())?;
        at = e.end;
    }
    Ok(())
}

/// The ID on a `parent` line, counted from 0, of a commit that [`parse_commit`]
/// accepted. The lines before it have a fixed length.
pub(crate) fn parent_at(raw: &[u8], index: usize, fmt: ObjectFormat) -> Result<GitOid, String> {
    let (tree_line, parent_line) = ("tree \n".len() + fmt.hex_len(), "parent \n".len() + fmt.hex_len());
    let line = raw.get(tree_line + index * parent_line..).unwrap_or_default();
    let hex = line.strip_prefix(b"parent ").and_then(|rest| rest.get(..fmt.hex_len())).ok_or("commit has no such parent")?;
    GitOid::from_hex(std::str::from_utf8(hex).map_err(|_| "non-UTF-8 parent oid")?, fmt)
}

/// Parse the canonical `tree <hex>` (first header line) and contiguous `parent <hex>`
/// headers of a raw Git commit for `fmt`. Rejects duplicate `tree` or out-of-order `parent` lines,
/// and a continuation line after either: both are one line each, and no digest covers more of them.
pub fn parse_commit(raw: &[u8], fmt: ObjectFormat) -> Result<(GitOid, Vec<GitOid>), String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut lines = header_bytes.split(|&b| b == b'\n');
    let first = lines.next().ok_or_else(|| "empty commit header".to_string())?;
    let tree_rest = first.strip_prefix(b"tree ").ok_or_else(|| "commit must begin with tree header".to_string())?;
    let tree_s = std::str::from_utf8(tree_rest).map_err(|_| "non-UTF-8 tree oid".to_string())?;
    let tree = GitOid::from_hex(tree_s, fmt)?;

    let mut parents = Vec::new();
    let mut parents_done = false;
    for line in lines {
        if !parents_done && line.starts_with(b" ") {
            return Err("commit has a continuation line after its tree or parent header".into());
        }
        if line.starts_with(b"tree ") {
            return Err("commit has duplicate tree headers".into());
        }
        if let Some(rest) = line.strip_prefix(b"parent ") {
            if parents_done {
                return Err("commit has non-contiguous parent header".into());
            }
            let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 parent oid".to_string())?;
            parents.push(GitOid::from_hex(s, fmt)?);
        } else {
            parents_done = true;
        }
    }
    Ok((tree, parents))
}

/// Parse the canonical positional `object <hex>`, `type <kind>`, and `tag <name>` headers
/// of a raw Git annotated tag for `fmt`.
pub fn parse_tag_target(raw: &[u8], fmt: ObjectFormat) -> Result<(GitOid, ObjKind), String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut lines = header_bytes.split(|&b| b == b'\n');
    let line1 = lines.next().ok_or("tag missing object header")?;
    let obj_rest = line1.strip_prefix(b"object ").ok_or("tag must begin with `object ` header")?;
    let obj_s = std::str::from_utf8(obj_rest).map_err(|_| "non-UTF-8 tag object oid".to_string())?;
    let target = GitOid::from_hex(obj_s, fmt)?;

    let line2 = lines.next().ok_or("tag missing type header")?;
    let type_rest = line2.strip_prefix(b"type ").ok_or("tag second header must be `type `")?;
    let kind = ObjKind::from_bytes(type_rest)?;

    let line3 = lines.next().ok_or("tag missing `tag ` header")?;
    if !line3.starts_with(b"tag ") {
        return Err("tag third header must be `tag `".into());
    }
    for line in lines {
        if line.starts_with(b"object ") {
            return Err("tag has duplicate object headers".into());
        }
        if line.starts_with(b"type ") {
            return Err("tag has duplicate type headers".into());
        }
    }
    Ok((target, kind))
}

/// A repository of its own for a test, in which nothing is as Git would write it.
#[cfg(test)]
pub(crate) struct TestRepo {
    pub(crate) repo: GitRepo,
    dir: crate::fsutil::TempDir,
}

#[cfg(test)]
impl TestRepo {
    pub(crate) fn new() -> Self {
        let dir = crate::fsutil::TempDir::create("test").unwrap();
        let mut init = scrubbed_git_cmd(&resolve_real_git().unwrap(), None);
        assert!(init.current_dir(dir.path()).args(["init", "-q", "-b", "main", "--object-format=sha1"]).status().unwrap().success());
        Self { repo: GitRepo::open(Some(dir.path())).unwrap(), dir }
    }

    /// Writes an object as it is, whatever Git thinks of it.
    pub(crate) fn write(&self, kind: ObjKind, raw: &[u8]) -> GitOid {
        let out = self.repo.run_output_with_input(["hash-object", "-w", "--literally", "-t", kind.as_str(), "--stdin"], raw).unwrap();
        GitOid::from_hex(String::from_utf8_lossy(&out.stdout).trim(), self.repo.object_format).unwrap()
    }

    /// Writes a directory with these entries, in this order: the mode, the name and the ID of each.
    pub(crate) fn tree(&self, entries: &[(&str, &str, GitOid)]) -> GitOid {
        let raw: Vec<u8> = entries.iter().flat_map(|(mode, name, oid)| [format!("{mode} {name}\0").as_bytes(), oid.as_bytes()].concat()).collect();
        self.write(ObjKind::Tree, &raw)
    }

    pub(crate) fn commit(&self, tree: GitOid, parents: &[GitOid], message: &str) -> GitOid {
        let parents: String = parents.iter().map(|parent| format!("parent {}\n", parent.to_hex())).collect();
        let who = "A <a@e> 1 +0000";
        self.write(ObjKind::Commit, format!("tree {}\n{parents}author {who}\ncommitter {who}\n\n{message}\n", tree.to_hex()).as_bytes())
    }

    /// The file of a loose object. With another file there, Git takes that for the object.
    pub(crate) fn loose(&self, oid: &GitOid) -> PathBuf {
        let hex = oid.to_hex();
        let dir = self.dir.path().join(".git/objects").join(&hex[..2]);
        fs::create_dir_all(&dir).unwrap();
        dir.join(&hex[2..])
    }
}

#[test]
fn an_answer_about_another_object_is_an_error() {
    let (asked, other) = (GitOid::Sha1([1; 20]), GitOid::Sha1([2; 20]));
    let answer = |about: &GitOid| parse_batch_header(&format!("{} blob 3", about.to_hex()), &asked, &asked.to_hex());
    assert_eq!(answer(&asked).unwrap(), (ObjKind::Blob, 3));
    assert!(answer(&other).unwrap_err().message.contains("oid mismatch"));
    let long = TestRepo::new().repo.object_info(&GitOid::Sha256([1; 32])).unwrap_err();
    assert!(long.message.contains("cannot query sha256 oid"), "{}", long.message);
}

/// If Git is stopped in the middle, half a size must not be taken for a size.
#[test]
fn the_line_in_front_of_an_object_has_an_end() {
    let read = |raw: &[u8]| read_bounded_batch_line(&mut &raw[..]).map_err(|e| e.message);
    assert_eq!(read(b"x blob 12\ny"), Ok("x blob 12".to_owned()));
    assert!(read(b"").unwrap_err().contains("ended too early"));
    for wrong in [&b"x blob 1"[..], &[b'x'; 600], b"\xff\n"] {
        assert!(read(wrong).is_err(), "{wrong:?}");
    }
}

#[test]
fn the_empty_directory_is_known_in_both_formats() {
    for format in ["sha1", "sha256"] {
        let dir = crate::fsutil::TempDir::create("empty").unwrap();
        let mut init = scrubbed_git_cmd(&resolve_real_git().unwrap(), None);
        assert!(init.current_dir(dir.path()).args(["init", "-q", &format!("--object-format={format}")]).status().unwrap().success());
        let repo = GitRepo::open(Some(dir.path())).unwrap();
        let [tree, file] = [ObjKind::Tree, ObjKind::Blob].map(|kind| repo.write_object(kind, b"").unwrap());
        assert!(tree.is_empty_tree() && !file.is_empty_tree());
    }
}

/// Every way to change one byte of a tree, to leave it out, or to end the tree there.
#[test]
fn any_bytes_are_read_as_a_tree_or_refused() {
    let entry = |mode: &str, name: &str, id: u8| [mode.as_bytes(), b" ", name.as_bytes(), b"\0", &[id; 20]].concat();
    let tree = [entry("100644", "a.txt", 1), entry("40000", "a", 2), entry("160000", "b", 3), entry("120000", "c", 4)].concat();
    let (mut read, mut refused) = (0, 0);
    let mut try_it = |raw: &[u8]| {
        if check_git_tree(raw, ObjectFormat::Sha1).is_err() {
            refused += 1;
            return;
        }
        let (mut at, mut again) = (0, Vec::new());
        while let Some(entry) = tree_entry_at(raw, at, ObjectFormat::Sha1).unwrap() {
            again.extend([entry.mode, b" ", entry.name, b"\0", entry.oid.as_bytes()].concat());
            at = entry.end;
        }
        assert_eq!(again, raw);
        read += 1;
    };
    for at in 0..tree.len() {
        for byte in 0..=255 {
            try_it(&[&tree[..at], &[byte], &tree[at + 1..]].concat());
        }
        try_it(&[&tree[..at], &tree[at + 1..]].concat());
        try_it(&tree[..at]);
    }
    assert!(read > 80 * 256 && refused > 2_000, "{read} {refused}");
}

#[test]
fn bare_dot_git_and_linked_worktree_of_bare_report_consistent_is_bare_and_work_tree() {
    let dir = crate::fsutil::TempDir::create("bare-wt").unwrap();
    let real_git = resolve_real_git().unwrap();
    let bare = dir.path().join(".git");
    assert!(scrubbed_git_cmd(&real_git, None).args(["init", "-q", "--bare"]).arg(&bare).status().unwrap().success());
    // Bare repo whose directory happens to be named `.git` must be bare with no work tree.
    let bare_repo = GitRepo::open_with_git_dir(&bare).unwrap();
    assert!(bare_repo.is_bare);
    assert_eq!(bare_repo.work_tree(), None);

    // Create a commit inside the bare repo and attach a linked worktree.
    let empty_tree = bare_repo.write_object(ObjKind::Tree, b"").unwrap();
    let raw_commit = format!("tree {}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\n\ninit\n", empty_tree.to_hex());
    let commit = bare_repo.write_object(ObjKind::Commit, raw_commit.as_bytes()).unwrap();
    assert!(scrubbed_git_cmd(&real_git, Some(&bare)).args(["update-ref", "refs/heads/main", &commit.to_hex()]).status().unwrap().success());
    let wt = dir.path().join("linked-wt");
    assert!(scrubbed_git_cmd(&real_git, Some(&bare)).args(["worktree", "add", "-q"]).arg(&wt).arg("main").status().unwrap().success());
    let wt_git_dir = bare.join("worktrees/linked-wt");
    let wt_repo = GitRepo::open_with_git_dir(&wt_git_dir).unwrap();
    assert!(!wt_repo.is_bare, "linked worktree of bare repo must not be reported as bare");
    let expected_wt = fs::canonicalize(&wt).unwrap();
    let got_wt = fs::canonicalize(wt_repo.work_tree().expect("linked worktree has a work tree")).unwrap();
    assert_eq!(got_wt, expected_wt);
}

#[test]
fn format_alternate_object_dir_quotes_platform_delimiters() {
    assert_eq!(format_alternate_object_dir(Path::new("/tmp/plain/objects")), OsStr::new("/tmp/plain/objects"));
    #[cfg(unix)]
    {
        assert_eq!(format_alternate_object_dir(Path::new("/tmp/a:b/objects")), OsStr::new("\"/tmp/a:b/objects\""));
        assert_eq!(format_alternate_object_dir(Path::new("/tmp/a\"b\\c")), OsStr::new("\"/tmp/a\\\"b\\\\c\""));
    }
    #[cfg(not(unix))]
    {
        assert_eq!(format_alternate_object_dir(Path::new(r"C:\plain\objects")), OsStr::new(r"C:\plain\objects"));
        assert_eq!(format_alternate_object_dir(Path::new(r"C:\a;b\objects")), OsStr::new("\"C:\\\\a;b\\\\objects\""));
    }
}
