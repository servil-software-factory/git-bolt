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

    pub fn from_bytes(bytes: &[u8], fmt: ObjectFormat) -> Result<Self, String> {
        match fmt {
            ObjectFormat::Sha1 => bytes.try_into().map(Self::Sha1).map_err(|_| format!("expected 20-byte sha1 oid, got {} bytes", bytes.len())),
            ObjectFormat::Sha256 => bytes.try_into().map(Self::Sha256).map_err(|_| format!("expected 32-byte sha256 oid, got {} bytes", bytes.len())),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    let explicit = env::var(env_override).ok().filter(|s| !s.is_empty()).map(PathBuf::from).into_iter();
    let on_path = env::var_os("PATH").into_iter().flat_map(|p| env::split_paths(&p).map(|d| d.join("git")).collect::<Vec<_>>());
    let fallbacks = ["/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"].into_iter().map(PathBuf::from);
    explicit
        .chain(on_path)
        .chain(fallbacks)
        .filter(|p| is_executable_file(p))
        .map(|p| fs::canonicalize(&p).unwrap_or(p))
        .find(|p| avoid_canon.as_deref() != Some(p.as_path()))
        .ok_or_else(|| format!("could not locate `git` executable on PATH (set {env_override} to override)"))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

struct BatchProc {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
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

    fn shutdown(mut self) {
        drop(self.stdin);
        let _ = self.child.kill();
        let _ = self.child.wait();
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
    pub(crate) shallow_oids: HashSet<GitOid>,
    batch: Option<BatchProc>,
}

/// Build a hardened `git` command with inherited repo/object-store env vars scrubbed
/// (Audit I6 + round-3 A9/A14), `--no-replace-objects`, and `GIT_NO_LAZY_FETCH=1`.
/// Every Git subprocess in the crate flows through this helper so an exported `GIT_DIR`,
/// `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, or `GIT_ALTERNATE_OBJECT_DIRECTORIES` can
/// never steer discovery, object reads, or hook probes to another repository.
pub fn scrubbed_git_cmd(real_git: &Path, git_dir: Option<&Path>) -> Command {
    let mut cmd = Command::new(real_git);
    for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE"] {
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
            return Err(format!("not a git repository: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let text = String::from_utf8(out.stdout).map_err(|_| "non-UTF-8 git rev-parse output".to_string())?;
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != 4 {
            return Err(format!("unexpected git rev-parse output ({} lines)", lines.len()));
        }
        let git_dir = PathBuf::from(lines[0]);
        let common_dir = PathBuf::from(lines[1]);
        let is_bare = lines[2] == "true";
        let object_format = match lines[3] {
            "sha1" => ObjectFormat::Sha1,
            "sha256" => ObjectFormat::Sha256,
            other => return Err(format!("unsupported git object format {other:?}; git-bolt supports sha1 and sha256")),
        };

        let mut shallow = HashSet::new();
        let mut shallow_oids = HashSet::new();
        let shallow_file = common_dir.join("shallow");
        if shallow_file.exists() {
            let raw = fs::read_to_string(&shallow_file).map_err(|e| format!("read {}: {e}", shallow_file.display()))?;
            for line in raw.lines() {
                let s = line.trim();
                if s.is_empty() {
                    continue;
                }
                let oid = GitOid::from_hex(s, object_format).map_err(|e| format!("malformed entry in {}: {e}", shallow_file.display()))?;
                if let GitOid::Sha1(b) = oid {
                    shallow.insert(b);
                }
                shallow_oids.insert(oid);
            }
        }

        let work_tree_path = if is_bare || explicit_git_dir.is_some() {
            None
        } else {
            let mut wt_cmd = scrubbed_git_cmd(&real_git, explicit_git_dir);
            if let Some(d) = dir {
                wt_cmd.arg("-C").arg(d);
            }
            wt_cmd.args(["rev-parse", "--show-toplevel"]);
            match wt_cmd.output() {
                Ok(o) if o.status.success() => String::from_utf8(o.stdout)
                    .ok()
                    .map(|s| s.strip_suffix('\n').unwrap_or(&s).to_owned())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| git_dir.parent().map(Path::to_path_buf)),
                _ => git_dir.parent().map(Path::to_path_buf),
            }
        };

        Ok(Self { real_git, git_dir, common_dir, is_bare, object_format, work_tree_path, shallow, shallow_oids, batch: None })
    }

    /// Whether `oid` is an active shallow graft in this repository.
    /// For SHA-1 repositories, `self.shallow` (the 1.x public field) is authoritative so callers
    /// that mutate `repo.shallow` after `open` observe immediate effect.
    pub(crate) fn is_shallow_graft(&self, oid: &GitOid) -> bool {
        match (self.object_format, *oid) {
            (ObjectFormat::Sha1, GitOid::Sha1(b)) => self.shallow.contains(&b),
            (ObjectFormat::Sha256, GitOid::Sha256(_)) => self.shallow_oids.contains(oid),
            _ => false,
        }
    }

    /// Whether this repository currently has any active shallow grafts.
    pub(crate) fn has_shallow_grafts(&self) -> bool {
        match self.object_format {
            ObjectFormat::Sha1 => !self.shallow.is_empty(),
            ObjectFormat::Sha256 => !self.shallow_oids.is_empty(),
        }
    }

    /// Snapshot of all active shallow grafts in format-tagged form (single source of truth).
    pub(crate) fn effective_shallow_oids(&self) -> HashSet<GitOid> {
        match self.object_format {
            ObjectFormat::Sha1 => self.shallow.iter().copied().map(GitOid::Sha1).collect(),
            ObjectFormat::Sha256 => self.shallow_oids.clone(),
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

    pub fn rev_parse_oid(&self, rev: &str) -> Result<GitOid, String> {
        let out = self.run_output(["rev-parse", "--verify", "--end-of-options", rev])?;
        if !out.status.success() {
            return Err(format!("cannot resolve revision {rev:?}: {}", String::from_utf8_lossy(&out.stderr).trim()));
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

    /// Resolve `HEAD` as a symbolic ref name (`Some("refs/heads/...")`) or `None` if detached.
    /// Decodes UTF-8 strictly and strips only the trailing Git line terminator (`\r`/`\n`).
    pub(crate) fn head_symref(&self) -> Result<Option<String>, String> {
        let out = self.run_output(["symbolic-ref", "-q", "HEAD"])?;
        match out.status.code() {
            Some(0) => {
                Ok(Some(String::from_utf8(out.stdout).map_err(|_| "non-UTF-8 symbolic-ref HEAD".to_string())?.trim_end_matches(['\r', '\n']).to_owned()))
            }
            Some(1) => Ok(None),
            _ => Err(format!("git symbolic-ref HEAD failed: {}", String::from_utf8_lossy(&out.stderr).trim())),
        }
    }

    pub fn rev_parse(&self, rev: &str) -> Result<Oid, String> {
        self.rev_parse_oid(rev)?.as_sha1()
    }

    pub fn config_get_checked(&self, key: &str) -> Result<Option<String>, String> {
        let out = self.run_output(["config", "--get", "--", key])?;
        if out.status.success() {
            let raw = String::from_utf8(out.stdout).map_err(|_| format!("non-UTF-8 git config value for {key}"))?;
            let val = raw.strip_suffix('\n').unwrap_or(&raw);
            let val = val.strip_suffix('\r').unwrap_or(val);
            return Ok(Some(val.to_owned()));
        }
        if out.status.code() == Some(1) {
            return Ok(None);
        }
        Err(format!("git config --get {key} failed: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }

    pub fn hash_object_write_oid(&self, kind: ObjKind, bytes: &[u8]) -> Result<GitOid, String> {
        let mut child = self
            .cmd()
            .args(["hash-object", "-w", "-t", kind.as_str(), "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn git hash-object: {e}"))?;
        child.stdin.take().unwrap().write_all(bytes).map_err(|e| format!("write git hash-object: {e}"))?;
        let out = child.wait_with_output().map_err(|e| format!("wait git hash-object: {e}"))?;
        if !out.status.success() {
            return Err(format!("git hash-object failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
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
        let out = self.run_output(["rev-parse", "--symbolic-full-name", rev])?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if s.is_empty() { Ok(None) } else { Ok(Some(s)) }
    }

    pub fn for_each_ref_oid(&self, pattern: Option<&str>) -> Result<Vec<(String, GitOid)>, String> {
        let mut args: Vec<OsString> = vec!["for-each-ref".into(), "--format=%(objectname) %(refname)".into()];
        if let Some(p) = pattern {
            args.push(p.into());
        }
        let out = self.run_output(args)?;
        if !out.status.success() {
            return Err(format!("git for-each-ref failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let mut refs = Vec::new();
        for raw_line in out.stdout.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            let Some(sp) = raw_line.iter().position(|&b| b == b' ') else {
                return Err("malformed git for-each-ref output line".into());
            };
            let hex = std::str::from_utf8(&raw_line[..sp]).map_err(|_| "non-UTF-8 oid in for-each-ref".to_string())?;
            let refname = std::str::from_utf8(&raw_line[sp + 1..]).map_err(|_| "non-UTF-8 refname in for-each-ref".to_string())?;
            let oid = GitOid::from_hex(hex, self.object_format)?;
            refs.push((refname.to_owned(), oid));
        }
        Ok(refs)
    }

    pub fn for_each_ref(&self, pattern: Option<&str>) -> Result<Vec<(String, Oid)>, String> {
        self.for_each_ref_oid(pattern)?.into_iter().map(|(r, o)| Ok((r, o.as_sha1()?))).collect()
    }

    fn take_batch(&mut self) -> Result<BatchProc, StoreError> {
        match self.batch.take() {
            Some(p) => Ok(p),
            None => BatchProc::spawn(&self.real_git, &self.git_dir),
        }
    }

    fn finish_batch(&mut self, proc: BatchProc, keep: bool) {
        if keep {
            self.batch = Some(proc);
        } else {
            proc.shutdown();
        }
    }

    fn is_partial_clone(&self) -> bool {
        if self.config_get_checked("extensions.partialclone").ok().flatten().is_some() {
            return true;
        }
        self.run_output(["config", "--get-regexp", "^remote\\..*\\.promisor$"]).is_ok_and(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).lines().any(|l| l.split_whitespace().nth(1).is_some_and(|v| v.eq_ignore_ascii_case("true")))
        })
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

    fn with_batch<T>(&mut self, f: impl FnOnce(&mut BatchProc) -> Result<T, StoreError>) -> Result<T, StoreError> {
        let mut proc = self.take_batch()?;
        let res = f(&mut proc);
        let keep = match &res {
            Ok(_) => true,
            Err(e) => e.kind == StoreErrorKind::Missing,
        };
        self.finish_batch(proc, keep);
        res.map_err(|e| self.annotate_missing(e))
    }

    /// Query `(ObjKind, byte_len)` for `oid` via `info <oid>` without transferring object contents.
    pub fn object_info_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, u64), StoreError> {
        self.with_batch(|proc| proc.send_cmd("info", oid))
    }

    pub fn object_info(&mut self, oid: &Oid) -> Result<(ObjKind, u64), StoreError> {
        self.object_info_oid(&GitOid::Sha1(*oid))
    }

    /// Read a complete metadata object (`Commit`, `Tree`, `Tag`, or bounded small `Blob`),
    /// checking `size <= MAX_METADATA_OBJECT_BYTES` BEFORE allocating.
    pub fn read_object_oid(&mut self, oid: &GitOid) -> Result<(ObjKind, Vec<u8>), StoreError> {
        self.with_batch(|proc| {
            let (kind, size) = proc.send_cmd("contents", oid)?;
            let len = usize::try_from(size).map_err(|_| StoreError::failed("object size exceeds usize"))?;
            if len > MAX_METADATA_OBJECT_BYTES {
                return Err(StoreError::failed(format!("{} object {} exceeds 64 MiB limit ({len} bytes)", kind.as_str(), oid.to_hex())));
            }
            let mut buf = vec![0u8; len];
            proc.stdout.read_exact(&mut buf).map_err(|e| StoreError::failed(format!("cat-file body read: {e}")))?;
            proc.read_trailing_lf()?;
            Ok((kind, buf))
        })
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
        let mut proc = self.take_batch().map_err(&map_store)?;
        let (kind, size) = match proc.send_cmd("contents", oid) {
            Ok(hdr) => hdr,
            Err(e) => {
                self.finish_batch(proc, e.kind == StoreErrorKind::Missing);
                return Err(map_store(self.annotate_missing(e)));
            }
        };
        if kind != expected_kind {
            self.finish_batch(proc, false);
            return Err(map_mismatch(kind));
        }
        let (out, remaining) = {
            let mut limited = (&mut proc.stdout).take(size);
            let r = consumer(size, &mut limited);
            (r, limited.limit())
        };
        match out {
            Ok(val) if remaining == 0 => {
                let lf = proc.read_trailing_lf();
                self.finish_batch(proc, lf.is_ok());
                lf.map_err(&map_store)?;
                Ok(val)
            }
            Ok(_) => {
                self.finish_batch(proc, false);
                Err(map_store(StoreError::failed("cat-file stream left unread bytes")))
            }
            Err(e) => {
                self.finish_batch(proc, false);
                Err(e)
            }
        }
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
    let Some((got_hex, rest)) = header.split_once(' ') else {
        return Err(StoreError::failed(format!("malformed cat-file header {header:?}")));
    };
    if got_hex != hex {
        return Err(StoreError::failed(format!("cat-file oid mismatch: expected {hex}, got {got_hex}")));
    }
    if rest == "missing" || rest == "ambiguous" {
        return Err(StoreError::missing_oid(oid));
    }
    let Some((kind_s, size_s)) = rest.split_once(' ') else {
        return Err(StoreError::failed(format!("malformed cat-file header {header:?}")));
    };
    if size_s.contains(' ') {
        return Err(StoreError::failed(format!("malformed cat-file header {header:?}")));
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

/// Parse the `object <hex>` and `type <kind>` headers of a raw Git annotated tag for `fmt`.
pub fn parse_tag_target_oid(raw: &[u8], fmt: ObjectFormat) -> Result<(GitOid, ObjKind), String> {
    let (header_bytes, _) = split_header_body(raw);
    let mut target: Option<GitOid> = None;
    let mut kind: Option<ObjKind> = None;
    for line in header_bytes.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"object ") {
            if target.is_some() {
                return Err("tag has duplicate object headers".into());
            }
            let s = std::str::from_utf8(rest).map_err(|_| "non-UTF-8 tag object oid".to_string())?;
            target = Some(GitOid::from_hex(s, fmt)?);
        } else if let Some(rest) = line.strip_prefix(b"type ") {
            if kind.is_some() {
                return Err("tag has duplicate type headers".into());
            }
            kind = Some(ObjKind::from_bytes(rest)?);
        }
    }
    Ok((target.ok_or("tag missing object header")?, kind.ok_or("tag missing type header")?))
}

/// Parse the `object <40-hex>` and `type <kind>` headers of a SHA-1 annotated tag (1.x compatibility API).
pub fn parse_tag_target(raw: &[u8]) -> Result<(Oid, ObjKind), String> {
    let (o, k) = parse_tag_target_oid(raw, ObjectFormat::Sha1)?;
    Ok((o.as_sha1()?, k))
}
