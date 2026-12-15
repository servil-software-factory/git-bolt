//! Hardened Git subprocess & single `git cat-file --batch-command` object-store interface.
//!
//! Security boundaries:
//! - Supports `sha1` and `sha256` Git object formats; rejects any unknown `extensions.objectFormat`.
//! - Passes `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`
//!   on every Git invocation so replacement refs or lazy promisor fetches cannot hijack reads.
//! - Owns `cat-file --batch-command` response framing completely (exact body bytes + trailing LF),
//!   automatically resetting and reaping the child process if any read or streaming closure exits
//!   early or encounters an error.
//! - Enforces `MAX_METADATA_OBJECT_BYTES` (64 MiB) before allocating object buffers.

mod temp;
pub(crate) use temp::TempDirGuard;

pub use crate::canonical::{MAX_TREE_DEPTH, sanitize_for_tty, split_header_body};
use crate::canonical::{canonicalize_mode, validate_tree_entry_name};
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::HashSet;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};

pub type Oid = [u8; 20];
pub type Dig = [u8; 32];

pub const ZERO_OID: Oid = [0u8; 20];
pub const MAX_METADATA_OBJECT_BYTES: usize = 64 << 20;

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

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub const fn sig_header_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha1 => b"gpgsig ",
            Self::Sha256 => b"gpgsig-sha256 ",
        }
    }

    pub const fn foreign_sig_header_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha1 => b"gpgsig-sha256 ",
            Self::Sha256 => b"gpgsig ",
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

    pub fn as_sha1(self) -> Result<Oid, String> {
        match self {
            Self::Sha1(b) => Ok(b),
            Self::Sha256(_) => Err("cannot convert sha256 GitOid to 20-byte sha1 Oid; use the *_oid API".into()),
        }
    }
}

impl From<Oid> for GitOid {
    fn from(oid: Oid) -> Self {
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
    Failed,
}

#[derive(Clone, Debug)]
pub struct StoreError {
    pub kind: StoreErrorKind,
    pub message: String,
}

impl StoreError {
    pub fn missing(oid: &Oid) -> Self {
        Self::missing_oid(&GitOid::Sha1(*oid))
    }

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

/// Locate the stock `git` executable (`GIT_BOLT_REAL_GIT`, `PATH`, or standard system paths).
pub fn resolve_real_git() -> Result<PathBuf, String> {
    resolve_real_git_with("GIT_BOLT_REAL_GIT", None)
}

/// Locate the stock `git` executable, checking `env_override` first, then `PATH`, then standard
/// system paths, while skipping any candidate whose canonical path matches `avoid_exe` (preventing
/// recursion for `git` wrapper shims such as `jj-bolt-git`).
pub fn resolve_real_git_with(env_override: &str, avoid_exe: Option<&Path>) -> Result<PathBuf, String> {
    let avoid_canon = avoid_exe.map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    let is_avoided = |p: &Path| avoid_canon.as_deref().is_some_and(|a| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()) == a);
    if let Some(explicit_raw) = env::var_os(env_override).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(explicit_raw);
        if !is_executable_file(&p) {
            return Err(format!("{env_override}={} is not an executable file", p.display()));
        }
        if is_avoided(&p) {
            return Err(format!("{env_override}={} points to the wrapper executable itself", p.display()));
        }
        return Ok(p);
    }
    let git_name = format!("git{}", env::consts::EXE_SUFFIX);
    // When invoked as `git bolt ...`, Git prepends `GIT_EXEC_PATH` (`.../libexec/git-core`)
    // to `PATH`. Prefer user-facing `bin/git` entries ahead of internal `git-core` copies so
    // `git bolt doctor` recommends `~/.local/bin/git` rather than `~/.local/libexec/git-core/git`.
    // Ignore relative PATH entries so an unverified `./git` in cwd can never be executed.
    let mut normal_path = Vec::new();
    let mut git_core_path = Vec::new();
    if let Some(p) = env::var_os("PATH") {
        for d in env::split_paths(&p) {
            if !d.is_absolute() {
                continue;
            }
            let cand = d.join(&git_name);
            if d.file_name() == Some(OsStr::new("git-core")) {
                git_core_path.push(cand);
            } else {
                normal_path.push(cand);
            }
        }
    }
    let fallbacks = ["/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"].into_iter().map(PathBuf::from);
    normal_path
        .into_iter()
        .chain(git_core_path)
        .chain(fallbacks)
        .find(|p| is_executable_file(p) && !is_avoided(p))
        .ok_or_else(|| format!("could not locate `git` executable on PATH (set {env_override} to override)"))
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

fn git_failure(what: impl std::fmt::Display, out: &Output) -> String {
    format!("{what}: {}", String::from_utf8_lossy(&out.stderr).trim())
}

struct BatchProc {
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
    fn spawn(real_git: &Path, git_dir: &Path) -> Result<Self, StoreError> {
        let mut cmd = scrubbed_git_cmd(real_git, Some(git_dir));
        cmd.args(["cat-file", "--batch-command"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = cmd.spawn().map_err(|e| StoreError::failed(format!("spawn git cat-file --batch-command: {e}")))?;
        let stdin = BufWriter::new(child.stdin.take().ok_or_else(|| StoreError::failed("no cat-file stdin"))?);
        let stdout = BufReader::with_capacity(64 * 1024, child.stdout.take().ok_or_else(|| StoreError::failed("no cat-file stdout"))?);
        Ok(Self { child, stdin, stdout })
    }

    fn send_cmd(&mut self, verb: &str, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        let hex = oid.to_hex();
        writeln!(self.stdin, "{verb} {hex}").and_then(|()| self.stdin.flush()).map_err(|e| StoreError::failed(format!("cat-file write/flush: {e}")))?;
        let line = read_bounded_batch_line(&mut self.stdout)?;
        parse_batch_header(&line, oid, &hex)
    }

    fn read_trailing_lf(&mut self) -> Result<(), StoreError> {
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
    work_tree_path: Option<PathBuf>,
    pub shallow: HashSet<Oid>,
    shallow_sha256: HashSet<[u8; 32]>,
    batch: Option<BatchProc>,
}

/// Build a hardened `git` command with inherited repo/object-store env vars scrubbed
/// (Audit I6 + round-3 A9/A14), `--no-replace-objects`, and `GIT_NO_LAZY_FETCH=1`.
/// Every Git subprocess in the crate flows through this helper so an exported `GIT_DIR`,
/// `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, or `GIT_ALTERNATE_OBJECT_DIRECTORIES` can
/// never steer discovery, object reads, or hook probes to another repository.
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

    /// Open a repository at an explicit `GIT_DIR` (used by `reference-transaction` hooks during
    /// `git clone` / `git --git-dir=...`, where Git runs from the caller's cwd and passes the target
    /// repository via `GIT_DIR`), while still scrubbing `GIT_OBJECT_DIRECTORY`,
    /// `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_COMMON_DIR`, `GIT_WORK_TREE`, and `GIT_INDEX_FILE`.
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
            return Err(git_failure("not a git repository", &out));
        }
        let stdout = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
        let raw_lines: Vec<&[u8]> = stdout.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)).collect();
        if raw_lines.len() != 4 {
            return Err(format!("unexpected git rev-parse output ({} lines)", raw_lines.len()));
        }
        #[cfg(unix)]
        let path_from_bytes = |b: &[u8]| -> Result<PathBuf, String> {
            use std::os::unix::ffi::OsStrExt;
            Ok(PathBuf::from(std::ffi::OsStr::from_bytes(b)))
        };
        #[cfg(not(unix))]
        let path_from_bytes =
            |b: &[u8]| -> Result<PathBuf, String> { std::str::from_utf8(b).map(PathBuf::from).map_err(|_| "non-UTF-8 git rev-parse output".to_string()) };
        let git_dir = path_from_bytes(raw_lines[0])?;
        let common_dir = path_from_bytes(raw_lines[1])?;
        let is_bare = raw_lines[2] == b"true";
        let fmt_str = std::str::from_utf8(raw_lines[3]).map_err(|_| "non-UTF-8 git object format".to_string())?;
        let object_format =
            ObjectFormat::from_name(fmt_str).ok_or_else(|| format!("unsupported git object format {fmt_str:?}; git-bolt supports sha1 and sha256"))?;

        let mut shallow = HashSet::new();
        let mut shallow_sha256 = HashSet::new();
        let shallow_file = common_dir.join("shallow");
        match fs::symlink_metadata(&shallow_file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("stat {}: {e}", shallow_file.display())),
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(format!("{} is not a regular file", shallow_file.display()));
                }
                let raw = fs::read_to_string(&shallow_file).map_err(|e| format!("read {}: {e}", shallow_file.display()))?;
                for line in raw.lines() {
                    let s = line.trim();
                    if s.is_empty() {
                        continue;
                    }
                    match GitOid::from_hex(s, object_format).map_err(|e| format!("malformed entry in {}: {e}", shallow_file.display()))? {
                        GitOid::Sha1(b) => {
                            shallow.insert(b);
                        }
                        GitOid::Sha256(b) => {
                            shallow_sha256.insert(b);
                        }
                    }
                }
            }
        }

        let fallback_wt = || if git_dir.file_name() == Some(OsStr::new(".git")) { git_dir.parent().map(Path::to_path_buf) } else { None };
        let work_tree_path = if is_bare || explicit_git_dir.is_some() {
            None
        } else {
            let mut wt_cmd = scrubbed_git_cmd(&real_git, None);
            if let Some(d) = dir {
                wt_cmd.arg("-C").arg(d);
            }
            wt_cmd.args(["rev-parse", "--show-toplevel"]);
            match wt_cmd.output() {
                Ok(o) if o.status.success() => {
                    let raw = chomp_eol(&o.stdout);
                    if raw.is_empty() { fallback_wt() } else { Some(path_from_bytes(raw)?) }
                }
                _ => fallback_wt(),
            }
        };

        Ok(Self { real_git, git_dir, common_dir, is_bare, object_format, work_tree_path, shallow, shallow_sha256, batch: None })
    }

    /// Start the transaction's object reader against the current pack set,
    /// even if the caller kept a GitRepo open across a repack.
    pub(crate) fn reset_batch(&mut self) {
        self.batch = None;
    }

    /// Whether `oid` is an active shallow graft in this repository.
    /// For SHA-1 repositories, `self.shallow` (the 1.x public field) is authoritative so callers
    /// that mutate `repo.shallow` after `open` observe immediate effect.
    pub(crate) fn is_shallow_graft(&self, oid: &GitOid) -> bool {
        match (self.object_format, *oid) {
            (ObjectFormat::Sha1, GitOid::Sha1(b)) => self.shallow.contains(&b),
            (ObjectFormat::Sha256, GitOid::Sha256(b)) => self.shallow_sha256.contains(&b),
            _ => false,
        }
    }

    /// Whether this repository currently has any active shallow grafts.
    pub(crate) fn has_shallow_grafts(&self) -> bool {
        match self.object_format {
            ObjectFormat::Sha1 => !self.shallow.is_empty(),
            ObjectFormat::Sha256 => !self.shallow_sha256.is_empty(),
        }
    }

    /// Snapshot of all active shallow grafts in format-tagged form (single source of truth).
    pub(crate) fn effective_shallow_oids(&self) -> HashSet<GitOid> {
        match self.object_format {
            ObjectFormat::Sha1 => self.shallow.iter().copied().map(GitOid::Sha1).collect(),
            ObjectFormat::Sha256 => self.shallow_sha256.iter().copied().map(GitOid::Sha256).collect(),
        }
    }

    pub fn cmd(&self) -> Command {
        scrubbed_git_cmd(&self.real_git, Some(&self.git_dir))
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
        let mut child =
            self.cmd().args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("spawn git: {e}"))?;
        let mut stdin = child.stdin.take().ok_or_else(|| "missing git child stdin".to_string())?;
        let (write_res, out_res) = std::thread::scope(|s| {
            let writer = s.spawn(move || stdin.write_all(input));
            let out = child.wait_with_output();
            let w = writer.join().map_err(|_| std::io::Error::other("stdin writer thread panicked")).and_then(|r| r);
            (w, out)
        });
        let out = out_res.map_err(|e| format!("wait git: {e}"))?;
        if out.status.success() {
            write_res.map_err(|e| format!("write git stdin: {e}"))?;
        }
        Ok(out)
    }

    pub fn rev_parse_oid(&self, rev: &str) -> Result<GitOid, String> {
        let out = self.run_output(["rev-parse", "--verify", "--end-of-options", rev])?;
        if !out.status.success() {
            return Err(git_failure(format_args!("cannot resolve revision {rev:?}"), &out));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        GitOid::from_hex(s.trim(), self.object_format).map_err(|e| format!("bad oid for {rev:?}: {e}"))
    }

    pub(crate) fn require_sha1(&self, api: &str) -> Result<(), String> {
        self.require_sha1_with(api, &format!("{api}_oid"))
    }

    pub(crate) fn require_sha1_with(&self, api: &str, replacement: &str) -> Result<(), String> {
        if self.object_format == ObjectFormat::Sha1 { Ok(()) } else { Err(format!("{api} requires a sha1 repository; use {replacement} for sha256")) }
    }

    fn decode_git_line(bytes: &[u8], what: &str) -> Result<String, String> {
        std::str::from_utf8(chomp_eol(bytes)).map(str::to_owned).map_err(|_| format!("non-UTF-8 {what}"))
    }

    /// Resolve `HEAD` as a symbolic ref name (`Some("refs/heads/...")`) or `None` if detached.
    /// Decodes UTF-8 strictly and strips only the trailing Git line terminator (`\r`/`\n`).
    pub(crate) fn head_symref(&self) -> Result<Option<String>, String> {
        let out = self.run_output(["symbolic-ref", "-q", "HEAD"])?;
        match out.status.code() {
            Some(0) => Ok(Some(Self::decode_git_line(&out.stdout, "symbolic-ref HEAD")?)),
            Some(1) => Ok(None),
            _ => Err(git_failure("git symbolic-ref HEAD failed", &out)),
        }
    }

    pub fn rev_parse(&self, rev: &str) -> Result<Oid, String> {
        self.rev_parse_oid(rev)?.as_sha1()
    }

    pub fn config_get_checked(&self, key: &str) -> Result<Option<String>, String> {
        let out = self.run_output(["config", "--null", "--get", "--", key])?;
        match out.status.code() {
            Some(0) => {
                let raw = out.stdout.strip_suffix(b"\0").ok_or_else(|| format!("unterminated git config value for {key}"))?;
                let val = std::str::from_utf8(raw).map_err(|_| format!("non-UTF-8 git config value for {key}"))?;
                Ok(Some(val.to_owned()))
            }
            Some(1) => Ok(None),
            _ => Err(git_failure(format_args!("git config --get {key} failed"), &out)),
        }
    }

    pub fn hash_object_write_oid(&self, kind: ObjKind, bytes: &[u8]) -> Result<GitOid, String> {
        let out = self.run_output_with_input(["hash-object", "-w", "-t", kind.as_str(), "--stdin"], bytes)?;
        if !out.status.success() {
            return Err(git_failure("git hash-object failed", &out));
        }
        GitOid::from_hex(String::from_utf8_lossy(&out.stdout).trim(), self.object_format)
    }

    pub fn hash_object_write(&self, kind: ObjKind, bytes: &[u8]) -> Result<Oid, String> {
        self.require_sha1("hash_object_write")?;
        self.hash_object_write_oid(kind, bytes)?.as_sha1()
    }

    pub fn work_tree(&self) -> Option<PathBuf> {
        self.work_tree_path.clone()
    }

    pub fn resolve_full_refname(&self, rev: &str) -> Result<Option<String>, String> {
        if rev.is_empty() || rev.starts_with('-') {
            return Ok(None);
        }
        let out = self.run_output(["rev-parse", "--verify", "--symbolic-full-name", "--end-of-options", rev])?;
        if !out.status.success() {
            return Ok(None);
        }
        let trimmed = Self::decode_git_line(&out.stdout, "refname")?;
        if trimmed.is_empty() {
            if String::from_utf8_lossy(&out.stderr).contains("is ambiguous") {
                return Err(format!("revision {:?} is ambiguous (matches multiple refs)", sanitize_for_tty(rev)));
            }
            return Ok(None);
        }
        if trimmed.contains('\n') {
            return Err(format!("revision {:?} resolved to multiple refs", sanitize_for_tty(rev)));
        }
        Ok(Some(trimmed))
    }

    pub fn for_each_ref_oid(&self, pattern: Option<&str>) -> Result<Vec<(String, GitOid)>, String> {
        self.for_each_ref_oid_filtered(pattern, false)
    }

    /// List direct (non-symbolic) refs only, excluding symbolic refs such as
    /// `refs/remotes/origin/HEAD` so ref-rollback transactions never fail with
    /// duplicate updates via symref dereferencing.
    pub fn for_each_direct_ref_oid(&self, pattern: Option<&str>) -> Result<Vec<(String, GitOid)>, String> {
        self.for_each_ref_oid_filtered(pattern, true)
    }

    fn for_each_ref_oid_filtered(&self, pattern: Option<&str>, skip_symrefs: bool) -> Result<Vec<(String, GitOid)>, String> {
        let mut args: Vec<OsString> = vec!["for-each-ref".into(), "--format=%(objectname)\t%(symref)\t%(refname)".into()];
        if let Some(p) = pattern {
            args.push("--".into());
            args.push(p.into());
        }
        let out = self.run_output(args)?;
        if !out.status.success() {
            return Err(git_failure("git for-each-ref failed", &out));
        }
        let mut refs = Vec::new();
        for raw_line in out.stdout.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            let mut cols = raw_line.splitn(3, |&b| b == b'\t');
            let hex_b = cols.next().ok_or("malformed git for-each-ref output line")?;
            let sym_b = cols.next().ok_or("malformed git for-each-ref output line")?;
            let ref_b = cols.next().ok_or("malformed git for-each-ref output line")?;
            if skip_symrefs && !sym_b.is_empty() {
                continue;
            }
            let hex = std::str::from_utf8(hex_b).map_err(|_| "non-UTF-8 oid in for-each-ref".to_string())?;
            let refname = std::str::from_utf8(ref_b).map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
            let oid = GitOid::from_hex(hex, self.object_format)?;
            refs.push((refname.to_owned(), oid));
        }
        Ok(refs)
    }

    pub fn for_each_ref(&self, pattern: Option<&str>) -> Result<Vec<(String, Oid)>, String> {
        self.require_sha1("for_each_ref")?;
        self.for_each_ref_oid(pattern)?.into_iter().map(|(r, o)| Ok((r, o.as_sha1()?))).collect()
    }

    fn is_partial_clone(&self) -> bool {
        if self.config_get_checked("extensions.partialclone").ok().flatten().is_some() {
            return true;
        }
        self.run_output(["config", "--type=bool", "--get-regexp", "^remote\\..*\\.promisor$"])
            .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).lines().any(|l| l.rsplit_once(' ').is_some_and(|(_, v)| v == "true")))
    }

    fn annotate_missing(&self, mut e: StoreError) -> StoreError {
        if e.kind == StoreErrorKind::Missing && self.is_partial_clone() {
            e.message.push_str(
                " (this repository is a partial/promisor clone and git-bolt disables lazy network fetches; \
                 run `git fetch --refetch --no-filter` to hydrate local objects or re-clone without `--filter`)",
            );
        }
        e
    }

    /// Send one `cat-file --batch-command` verb and return the child session owned.
    /// Callers re-park `self.batch = Some(proc)` ONLY after the entire reply is consumed;
    /// any early return drops `proc` -> kill + reap so streams can never desynchronize.
    fn begin_batch(&mut self, verb: &str, oid: &GitOid) -> Result<(BatchProc, ObjKind, u64), StoreError> {
        let mut proc = match self.batch.take() {
            Some(p) => p,
            None => BatchProc::spawn(&self.real_git, &self.git_dir)?,
        };
        match proc.send_cmd(verb, oid) {
            Ok((kind, size)) => Ok((proc, kind, size)),
            Err(e) => {
                if e.kind == StoreErrorKind::Missing {
                    self.batch = Some(proc);
                }
                Err(self.annotate_missing(e))
            }
        }
    }

    /// Query `(ObjKind, byte_len)` for `oid` via `info <oid>` without transferring object contents.
    pub fn object_info_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        let (proc, kind, size) = self.begin_batch("info", oid)?;
        self.batch = Some(proc);
        Ok((kind, size))
    }

    pub fn object_info(&mut self, oid: &Oid) -> Result<(ObjKind, u64), StoreError> {
        self.object_info_oid(&GitOid::Sha1(*oid))
    }

    /// Read a complete metadata object (`Commit`, `Tree`, `Tag`, or bounded small `Blob`),
    /// checking `size <= MAX_METADATA_OBJECT_BYTES` BEFORE allocating.
    pub fn read_object_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>), StoreError> {
        let (mut proc, kind, size) = self.begin_batch("contents", oid)?;
        let len = usize::try_from(size).map_err(|_| StoreError::failed("object size exceeds usize"))?;
        if len > MAX_METADATA_OBJECT_BYTES {
            return Err(StoreError::failed(format!("{} object {} exceeds 64 MiB limit ({len} bytes)", kind.as_str(), oid.to_hex())));
        }
        let mut buf = vec![0u8; len];
        proc.stdout.read_exact(&mut buf).map_err(|e| StoreError::failed(format!("cat-file body read: {e}")))?;
        proc.read_trailing_lf()?;
        self.batch = Some(proc);
        Ok((kind, buf))
    }

    pub fn read_object(&mut self, oid: &Oid) -> Result<(ObjKind, Vec<u8>), StoreError> {
        self.read_object_oid(&GitOid::Sha1(*oid))
    }

    /// Stream an object of `expected_kind` to `consumer` with owned response framing.
    ///
    /// Takes ownership of the `cat-file --batch-command` session during the call and restores it
    /// ONLY if `consumer` succeeds, consumes all `size` bytes, and the trailing LF matches; any
    /// error, early exit, or type mismatch kills and reaps the child so streams never desynchronize.
    pub(crate) fn stream_object_oid<T, E>(
        &mut self,
        oid: &GitOid,
        expected_kind: ObjKind,
        map_store: impl Fn(StoreError) -> E,
        map_mismatch: impl FnOnce(ObjKind) -> E,
        consumer: impl FnOnce(u64, &mut dyn Read) -> Result<T, E>,
    ) -> Result<T, E> {
        let (mut proc, kind, size) = self.begin_batch("contents", oid).map_err(&map_store)?;
        if kind != expected_kind {
            return Err(map_mismatch(kind));
        }
        let mut limited = proc.stdout.by_ref().take(size);
        let val = consumer(size, &mut limited)?;
        if limited.limit() != 0 {
            return Err(map_store(StoreError::failed("cat-file stream left unread bytes")));
        }
        proc.read_trailing_lf().map_err(&map_store)?;
        self.batch = Some(proc);
        Ok(val)
    }
}

const MAX_BATCH_HEADER_BYTES: usize = 512;

fn read_bounded_batch_line(stdout: &mut BufReader<ChildStdout>) -> Result<String, StoreError> {
    let mut raw = Vec::with_capacity(64);
    let mut limited = stdout.take(u64::try_from(MAX_BATCH_HEADER_BYTES + 1).unwrap());
    let n = limited.read_until(b'\n', &mut raw).map_err(|e| StoreError::failed(format!("cat-file read: {e}")))?;
    if n == 0 {
        return Err(StoreError::failed("unexpected EOF from git cat-file --batch-command"));
    }
    if raw.len() > MAX_BATCH_HEADER_BYTES || !raw.ends_with(b"\n") {
        return Err(StoreError::failed("cat-file header missing LF or exceeds 512 bytes"));
    }
    raw.pop();
    String::from_utf8(raw).map_err(|_| StoreError::failed("non-UTF-8 cat-file header"))
}

fn parse_batch_header(header: &str, oid: &GitOid, hex: &str) -> Result<(ObjKind, u64), StoreError> {
    let malformed = || StoreError::failed(format!("malformed cat-file header {header:?}"));
    let (got_hex, rest) = header.split_once(' ').ok_or_else(malformed)?;
    if got_hex != hex {
        return Err(StoreError::failed(format!("cat-file oid mismatch: expected {hex}, got {got_hex}")));
    }
    if rest == "missing" || rest == "ambiguous" {
        return Err(StoreError::missing_oid(oid));
    }
    let (kind_s, size_s) = rest.split_once(' ').ok_or_else(malformed)?;
    if size_s.contains(' ') {
        return Err(malformed());
    }
    let kind = ObjKind::from_bytes(kind_s.as_bytes()).map_err(StoreError::failed)?;
    let size = size_s.parse::<u64>().map_err(|e| StoreError::failed(format!("bad cat-file size: {e}")))?;
    Ok((kind, size))
}

/// A parsed entry inside a raw Git tree object (`<mode> <name>\0<oid-bytes>`).
#[derive(Clone, Debug)]
pub struct TreeEntry {
    pub mode: Vec<u8>,
    pub mode_val: u32,
    pub name: Vec<u8>,
    pub oid: Oid,
    pub is_dir: bool,
    pub is_gitlink: bool,
}

/// Format-aware parsed entry inside a raw Git tree object (`<mode> <name>\0<20|32-byte-oid>`).
#[derive(Clone, Debug)]
pub struct GitTreeEntry {
    pub mode: Vec<u8>,
    pub mode_val: u32,
    pub name: Vec<u8>,
    pub oid: GitOid,
    pub is_dir: bool,
    pub is_gitlink: bool,
}

/// Strictly parse a raw Git tree object for `fmt` (20-byte SHA-1 or 32-byte SHA-256 OIDs).
pub fn parse_git_tree_oid(raw: &[u8], fmt: ObjectFormat) -> Result<Vec<GitTreeEntry>, String> {
    let oid_len = fmt.oid_len();
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off < raw.len() {
        let Some(sp) = raw[off..].iter().position(|&b| b == b' ') else {
            return Err("malformed git tree: missing space after mode".into());
        };
        let (canon_mode, mode_val) = canonicalize_mode(&raw[off..off + sp])?;
        let name_start = off + sp + 1;
        let Some(nul) = raw[name_start..].iter().position(|&b| b == 0) else {
            return Err("malformed git tree: missing NUL after name".into());
        };
        let name = &raw[name_start..name_start + nul];
        validate_tree_entry_name(name)?;
        let oid_start = name_start + nul + 1;
        if oid_start + oid_len > raw.len() {
            return Err(format!("malformed git tree: truncated {oid_len}-byte oid"));
        }
        let oid = GitOid::from_bytes(&raw[oid_start..oid_start + oid_len], fmt)?;
        entries.push(GitTreeEntry { mode: canon_mode, mode_val, name: name.to_vec(), oid, is_dir: mode_val == 0o040000, is_gitlink: mode_val == 0o160000 });
        off = oid_start + oid_len;
    }
    Ok(entries)
}

/// Strictly parse a raw SHA-1 Git tree object into canonicalized entries (1.x compatibility API).
pub fn parse_git_tree(raw: &[u8]) -> Result<Vec<TreeEntry>, String> {
    parse_git_tree_oid(raw, ObjectFormat::Sha1)?
        .into_iter()
        .map(|e| Ok(TreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, oid: e.oid.as_sha1()?, is_dir: e.is_dir, is_gitlink: e.is_gitlink }))
        .collect()
}

/// Parse the canonical `tree <hex>` (first header line) and contiguous `parent <hex>`
/// headers of a raw Git commit for `fmt`. Rejects duplicate `tree` or out-of-order `parent` lines.
pub fn parse_commit_tree_and_parents_oid(raw: &[u8], fmt: ObjectFormat) -> Result<(GitOid, Vec<GitOid>), String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut lines = header_bytes.split(|&b| b == b'\n');
    let first = lines.next().ok_or_else(|| "empty commit header".to_string())?;
    let tree_rest = first.strip_prefix(b"tree ").ok_or_else(|| "commit must begin with tree header".to_string())?;
    let tree_s = std::str::from_utf8(tree_rest).map_err(|_| "non-UTF-8 tree oid".to_string())?;
    let tree = GitOid::from_hex(tree_s, fmt)?;

    let mut parents = Vec::new();
    let mut parents_done = false;
    for line in lines {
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

/// Parse the canonical `tree <40-hex>` and `parent <40-hex>` headers of a SHA-1 commit (1.x compatibility API).
pub fn parse_commit_tree_and_parents(raw: &[u8]) -> Result<(Oid, Vec<Oid>), String> {
    let (t, ps) = parse_commit_tree_and_parents_oid(raw, ObjectFormat::Sha1)?;
    Ok((t.as_sha1()?, ps.into_iter().map(GitOid::as_sha1).collect::<Result<Vec<_>, _>>()?))
}

/// Parse the canonical positional `object <hex>`, `type <kind>`, and `tag <name>` headers
/// of a raw Git annotated tag for `fmt`.
pub fn parse_tag_target_oid(raw: &[u8], fmt: ObjectFormat) -> Result<(GitOid, ObjKind), String> {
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

/// Parse the `object <40-hex>` and `type <kind>` headers of a SHA-1 annotated tag (1.x compatibility API).
pub fn parse_tag_target(raw: &[u8]) -> Result<(Oid, ObjKind), String> {
    let (o, k) = parse_tag_target_oid(raw, ObjectFormat::Sha1)?;
    Ok((o.as_sha1()?, k))
}
