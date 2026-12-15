//! Read-only GitHub Actions & `.bolt/pins.lock` BLAKE3 pin verification
//! (`git bolt verify pins` & `git bolt lock`).
//!
//! - Workflow YAML files are strictly read-only (zero inline `# blake3:` comments,
//!   keeping Dependabot bumps clean).
//! - Default verification uses `--depth=1` `Bolt-Tree` (`b3_tree`) with `git ls-remote --tags`
//!   tag discovery in ephemeral temp repos (zero 281 MB clones, zero `--cache-dir` surface).
//! - Supports clean `.bolt/policy` (human) + `.bolt/pins.lock` (machine) separation and
//!   additive `--personal` policy overlays (`.git/bolt/policy` + `~/.config/git-bolt/policy`).

pub mod policy;

use crate::anchor::{AnchorDigestMode, verify_signed_anchor_tag_for_commit_typed};
use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty, sanitize_multiline_stderr};
use crate::chain::{ChainError, ChainErrorKind, CommitmentStatus, compute_commit_tree_digest_oid, peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjectFormat, TempDirGuard, resolve_real_git, scrubbed_git_cmd};
use crate::hex::to_hex;
use crate::notebook::{FileLock, atomic_write_new_file, refuse_symlink};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;

pub use policy::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LOCKFILE_HEADER, LockEntry, POLICY_HEADER, PinScope, PolicyLayer, UnlistedPolicy, WorkflowPin,
    collect_workflow_files, default_user_policy_path, is_valid_repo_segment, normalize_repo_key, parse_lockfile, parse_policy_file, parse_workflow_file,
    parse_workflow_uses_line, validate_remote_spec,
};

/// Default GitHub base URL used to turn `owner/repo` slugs into clone URLs.
pub const DEFAULT_GITHUB_BASE: &str = "https://github.com";

/// Distinct error classification so CI/users immediately separate routine Dependabot
/// bumps (`PolicyOrMissing`, exit code 1) from cryptographic attacks (`Collision`, exit code 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinFailureKind {
    PolicyOrMissing,
    Collision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinError {
    pub kind: PinFailureKind,
    pub message: String,
}

impl PinError {
    pub fn policy(msg: impl Into<String>) -> Self {
        Self { kind: PinFailureKind::PolicyOrMissing, message: msg.into() }
    }

    pub fn collision(msg: impl Into<String>) -> Self {
        Self { kind: PinFailureKind::Collision, message: msg.into() }
    }
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Runtime options for [`verify_pins`] and [`lock_pins`].
#[derive(Clone, Debug)]
pub struct PinOptions {
    pub github_base: String,
    pub remote_map: BTreeMap<String, String>,
    pub allow_custom_remotes: bool,
    /// Force full-history `Bolt-Commit` verification on every pin (overrides `tree` scope).
    pub full_history: bool,
    /// Explicit CLI override for `unlisted` policy (`None` = use additive policy layers).
    pub unlisted_override: Option<UnlistedPolicy>,
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            github_base: DEFAULT_GITHUB_BASE.to_owned(),
            remote_map: BTreeMap::new(),
            allow_custom_remotes: false,
            full_history: false,
            unlisted_override: None,
        }
    }
}

impl PinOptions {
    fn effective_unlisted(&self, layers: &[PolicyLayer]) -> UnlistedPolicy {
        self.unlisted_override.unwrap_or_else(|| {
            if layers.is_empty() || layers.iter().any(|l| l.unlisted == UnlistedPolicy::Error) { UnlistedPolicy::Error } else { UnlistedPolicy::Ignore }
        })
    }
}

/// Summary returned by a clean [`verify_pins`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinVerifyReport {
    pub files_scanned: usize,
    pub pins_verified: usize,
    pub pins_skipped_unlisted: usize,
    pub unique_commits_checked: usize,
    pub verified_lines: Vec<String>,
}

#[derive(Clone, Debug)]
struct FetchedPin {
    digest: B3Digest,
    /// `Some(Ok(tag_label))` / `Some(Err(pin_err))` when signed-tag verification ran.
    tag_status: Option<Result<String, PinError>>,
}

#[derive(Default)]
struct PinFetchCache(HashMap<(String, GitOid, PinScope), FetchedPin>);

impl PinFetchCache {
    fn get_or_fetch(&mut self, url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool) -> Result<&FetchedPin, PinError> {
        let key = (url.to_owned(), oid, scope);
        let need_fetch = self.0.get(&key).is_none_or(|hit| need_signed_tag && hit.tag_status.is_none());
        if need_fetch {
            let fetched = fetch_and_compute(url, oid, scope, need_signed_tag)?;
            self.0.insert(key.clone(), fetched);
        }
        Ok(self.0.get(&key).expect("just inserted or verified present"))
    }

    fn unique_commits(&self) -> usize {
        self.0.keys().map(|(u, o, _)| (u.as_str(), *o)).collect::<BTreeSet<_>>().len()
    }
}

fn resolve_remote_url(repo: &str, opts: &PinOptions) -> Result<String, String> {
    let norm = normalize_repo_key(repo);
    if let Some((_, mapped)) = opts.remote_map.iter().find(|(k, _)| normalize_repo_key(k) == norm) {
        return Ok(mapped.clone());
    }
    validate_remote_spec(repo, opts.allow_custom_remotes)?;
    if repo.contains("://") {
        return Ok(repo.to_owned());
    }
    let base = opts.github_base.trim_end_matches('/');
    Ok(format!("{base}/{norm}.git"))
}

fn run_temp_git<I, S>(real_git: &Path, dir: &Path, args: I, ctx: &str) -> Result<Output, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    scrubbed_git_cmd(real_git, None).current_dir(dir).env("GIT_TERMINAL_PROMPT", "0").args(args).output().map_err(|e| format!("{ctx}: {e}"))
}

fn ensure_git_ok(out: &Output, ctx: &str) -> Result<(), String> {
    if !out.status.success() {
        return Err(format!("{ctx} failed: {}", sanitize_multiline_stderr(&String::from_utf8_lossy(&out.stderr))));
    }
    Ok(())
}

fn init_bare_temp(real_git: &Path, dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let args: &[&str] = match fmt {
        ObjectFormat::Sha1 => &["init", "--bare", "--object-format=sha1", "--quiet"],
        ObjectFormat::Sha256 => &["init", "--bare", "--object-format=sha256", "--quiet"],
    };
    let out = run_temp_git(real_git, dir, args, "git init --bare")?;
    ensure_git_ok(&out, "git init --bare")
}

fn is_safe_remote_refname(refname: &str) -> bool {
    !refname.is_empty()
        && !refname.starts_with('-')
        && !refname.contains("..")
        && !refname.contains('*')
        && !refname.contains(':')
        && !refname.contains("@{")
        && !refname.ends_with('/')
        && !refname.ends_with('.')
        && !refname.ends_with(".lock")
        && !refname.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b'?' | b'[' | b'\\'))
}

/// Query `git ls-remote [--tags]` to find safe remote ref(s) pointing to `oid_hex`.
fn ls_remote_matching_refs(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str, tags_only: bool) -> Result<Vec<String>, String> {
    let mut args = vec!["ls-remote"];
    if tags_only {
        args.push("--tags");
    }
    args.extend(["--", remote_url]);
    let ctx = format!("git ls-remote {}", sanitize_for_tty(remote_url));
    let out = run_temp_git(real_git, dir, &args, &ctx)?;
    ensure_git_ok(&out, &ctx)?;
    let mut refs = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((sha, refname)) = line.split_once('\t') else {
            continue;
        };
        if sha != oid_hex {
            continue;
        }
        let clean = refname.strip_suffix("^{}").unwrap_or(refname);
        let allowed = clean.starts_with("refs/tags/") || (!tags_only && clean.starts_with("refs/heads/"));
        if allowed && is_safe_remote_refname(clean) {
            refs.insert(clean.to_owned());
        }
    }
    Ok(refs.into_iter().collect())
}

fn run_temp_fetch(real_git: &Path, dir: &Path, remote_url: &str, shallow: bool, force: bool, refspecs: &[String]) -> Result<Output, String> {
    let mut args: Vec<&str> = vec!["fetch", "--no-tags", "--quiet"];
    if force {
        args.push("--force");
    }
    if shallow {
        args.push("--depth=1");
    }
    args.extend(["--", remote_url]);
    args.extend(refspecs.iter().map(String::as_str));
    run_temp_git(real_git, dir, &args, &format!("git fetch {}", sanitize_for_tty(remote_url)))
}

fn map_chain_err(safe_url: &str, oid_hex: &str, e: ChainError) -> PinError {
    let msg = format!("remote {safe_url}@{oid_hex}: {}", e.message);
    if e.kind == ChainErrorKind::Mismatch { PinError::collision(msg) } else { PinError::policy(msg) }
}

fn fetch_and_compute(remote_url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool) -> Result<FetchedPin, PinError> {
    let real_git = resolve_real_git().map_err(PinError::policy)?;
    let tmp = TempDirGuard::create("pins-fetch").map_err(PinError::policy)?;
    init_bare_temp(&real_git, tmp.path(), oid.format()).map_err(PinError::policy)?;
    let oid_hex = oid.to_hex();
    let safe_url = sanitize_for_tty(remote_url);
    let shallow = scope == PinScope::Tree;

    if need_signed_tag {
        let tag_refs = ls_remote_matching_refs(&real_git, tmp.path(), remote_url, &oid_hex, true).map_err(PinError::policy)?;
        if !tag_refs.is_empty() {
            let specs: Vec<String> = tag_refs.iter().map(|tr| format!("+{tr}:{tr}")).collect();
            let out = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, false, &specs).map_err(PinError::policy)?;
            ensure_git_ok(&out, &format!("git fetch tags {safe_url} ({oid_hex})")).map_err(PinError::policy)?;
        }
    }

    let has_oid = run_temp_git(&real_git, tmp.path(), ["cat-file", "-e", &format!("{oid_hex}^{{commit}}")], "git cat-file").is_ok_and(|o| o.status.success());
    if !has_oid {
        let direct = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, false, std::slice::from_ref(&oid_hex)).map_err(PinError::policy)?;
        if !direct.status.success() {
            let fb_specs =
                if let Some(matched) = ls_remote_matching_refs(&real_git, tmp.path(), remote_url, &oid_hex, false).ok().and_then(|v| v.into_iter().next()) {
                    vec![format!("+{matched}:refs/bolt-tmp/target")]
                } else {
                    vec!["refs/heads/*:refs/bolt-tmp/heads/*".into(), "refs/tags/*:refs/bolt-tmp/tags/*".into()]
                };
            let fb = run_temp_fetch(&real_git, tmp.path(), remote_url, shallow, true, &fb_specs).map_err(PinError::policy)?;
            ensure_git_ok(&fb, &format!("git fetch {safe_url} ({oid_hex})")).map_err(PinError::policy)?;
        }
    }

    let mut repo = GitRepo::open(Some(tmp.path())).map_err(PinError::policy)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
    let ctx = ContextKeys::new();

    let (digest, anchor_mode) = match scope {
        PinScope::Tree => {
            let td = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
            (td, AnchorDigestMode::Tree(td))
        }
        PinScope::Commit => {
            let rep = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true).map_err(|e| map_chain_err(&safe_url, &oid_hex, e))?;
            match &rep.status {
                CommitmentStatus::DigestMismatch { message } => {
                    return Err(PinError::collision(format!("remote {safe_url}@{oid_hex}: {message}")));
                }
                other if other.failure_message().is_some() => {
                    return Err(PinError::policy(format!("remote {safe_url}@{oid_hex}: {}", other.failure_message().unwrap())));
                }
                _ => {}
            }
            let cd = rep.digest.ok_or_else(|| PinError::policy(format!("remote {safe_url}@{oid_hex}: missing computed BLAKE3 commit digest")))?;
            (cd, AnchorDigestMode::Commit(cd))
        }
    };

    let tag_status = need_signed_tag.then(|| {
        verify_signed_anchor_tag_for_commit_typed(&mut repo, &commit_oid, anchor_mode)
            .map_err(|(is_col, msg)| if is_col { PinError::collision(msg) } else { PinError::policy(msg) })
    });
    Ok(FetchedPin { digest, tag_status })
}

/// Single-pass resolved policy summary shared identically by `verify_pins` and `lock_pins`.
struct RepoPolicy {
    signed_layers: Vec<String>,
    has_required_pin: bool,
    scope: PinScope,
}

impl RepoPolicy {
    fn resolve(repo: &str, layers: &[PolicyLayer], full_history: bool) -> Self {
        let mut signed_layers = Vec::new();
        let mut has_required_pin = false;
        let mut scope = if full_history { PinScope::Commit } else { PinScope::Tree };
        for layer in layers {
            if let Some(&sc) = layer.signed_tags.get(repo) {
                signed_layers.push(layer.label.clone());
                scope = scope.max(sc);
            }
            if let Some(&sc) = layer.required_pins.get(repo) {
                has_required_pin = true;
                scope = scope.max(sc);
            }
        }
        Self { signed_layers, has_required_pin, scope }
    }

    fn is_governed(&self) -> bool {
        !self.signed_layers.is_empty() || self.has_required_pin
    }

    fn is_signed_only(&self) -> bool {
        !self.signed_layers.is_empty() && !self.has_required_pin
    }

    fn needs_lock(&self) -> bool {
        !self.is_signed_only()
    }
}

#[derive(Default)]
struct ErrorCollector {
    verify: BTreeMap<(String, GitOid), (Vec<String>, String)>,
    pre: BTreeMap<(String, String), (Vec<String>, String)>,
    saw_collision: bool,
}

impl ErrorCollector {
    fn push_pre(&mut self, repo: &str, ref_key: String, loc: String, msg: String) {
        self.pre.entry((repo.to_owned(), ref_key)).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
    }

    fn push_verify(&mut self, repo: &str, oid: GitOid, loc: String, err: PinError) {
        self.saw_collision |= err.kind == PinFailureKind::Collision;
        self.verify.entry((repo.to_owned(), oid)).or_insert_with(|| (Vec::new(), err.message)).0.push(loc);
    }

    fn finish(self) -> Result<(), PinError> {
        if self.verify.is_empty() && self.pre.is_empty() {
            return Ok(());
        }
        let mut formatted = Vec::with_capacity(self.verify.len() + self.pre.len());
        for (locs, msg) in self.verify.into_values() {
            formatted.push(format!("{}: {msg}", locs.join(", ")));
        }
        for (locs, msg) in self.pre.into_values() {
            formatted.push(format!("{}: {msg}", locs.join(", ")));
        }
        Err(if self.saw_collision { PinError::collision(formatted.join("\n")) } else { PinError::policy(formatted.join("\n")) })
    }
}

/// Evaluate all workflow `uses:` pins and standalone lockfile entries against one or more
/// additive [`PolicyLayer`]s (repo `.bolt/policy`, plus optional `.git/bolt/policy` and
/// `~/.config/git-bolt/policy` when `--personal` is enabled).
pub fn verify_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
) -> Result<PinVerifyReport, PinError> {
    let mut wf_pins = Vec::new();
    for wf in workflow_files {
        wf_pins.extend(parse_workflow_file(wf).map_err(PinError::policy)?);
    }

    let effective_unlisted = opts.effective_unlisted(layers);

    let mut errors = ErrorCollector::default();
    let mut skipped_unlisted = 0usize;

    struct CheckTask {
        loc: String,
        repo: String,
        url: String,
        oid: GitOid,
        scope: PinScope,
        expected_lock: Option<LockEntry>,
        signed_layers: Vec<String>,
    }
    let mut tasks: Vec<CheckTask> = Vec::new();
    let mut seen_lock_keys: BTreeSet<(String, GitOid)> = BTreeSet::new();

    for pin in &wf_pins {
        let loc = format!("{}:{}", pin.source.display(), pin.line_no);
        let policy = RepoPolicy::resolve(&pin.repo, layers, opts.full_history);

        let Some(oid) = pin.git_oid else {
            if policy.is_governed() || effective_unlisted == UnlistedPolicy::Error {
                let msg = format!("UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA", pin.repo, sanitize_for_tty(&pin.git_ref));
                errors.push_pre(&pin.repo, pin.git_ref.clone(), loc, msg);
            } else {
                skipped_unlisted += 1;
            }
            continue;
        };

        let lock_hit = lock_entries.get(&(pin.repo.clone(), oid)).copied();
        let req_scope = lock_hit.map_or(policy.scope, |le| {
            seen_lock_keys.insert((pin.repo.clone(), oid));
            policy.scope.max(le.scope)
        });

        if !policy.is_governed() && lock_hit.is_none() {
            if effective_unlisted == UnlistedPolicy::Ignore {
                skipped_unlisted += 1;
                continue;
            }
            let msg = format!(
                "UNLISTED / MISSING PIN: no `.bolt/policy` signed-tag rule or `.bolt/pins.lock` entry for `{}@{}` (run `git bolt lock` to pin, or add a `signed-tag` rule)",
                pin.repo,
                oid.to_hex()
            );
            errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
            continue;
        }

        if policy.needs_lock() && lock_hit.is_none() {
            let msg = format!(
                "MISSING PIN: no recorded digest in `.bolt/pins.lock` for `{}@{}` (if this is a routine Dependabot bump, inspect the commit and run `git bolt lock`)",
                pin.repo,
                oid.to_hex()
            );
            errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
            continue;
        }
        if let Some(le) = lock_hit {
            if req_scope == PinScope::Commit && le.scope == PinScope::Tree && policy.needs_lock() {
                let msg = format!(
                    "MISSING PIN: policy requires full-history `commit` pin for `{}@{}` but `.bolt/pins.lock` only holds a `tree` pin (run `git bolt lock`)",
                    pin.repo,
                    oid.to_hex()
                );
                errors.push_pre(&pin.repo, oid.to_hex(), loc, msg);
                continue;
            }
        }

        let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask { loc, repo: pin.repo.clone(), url, oid, scope: req_scope, expected_lock: lock_hit, signed_layers: policy.signed_layers });
    }

    // Standalone `.bolt/pins.lock` entries follow the exact same `RepoPolicy::resolve` rules.
    for ((repo, oid), entry) in lock_entries {
        if seen_lock_keys.contains(&(repo.clone(), *oid)) {
            continue;
        }
        let policy = RepoPolicy::resolve(repo, layers, opts.full_history);
        let req_scope = policy.scope.max(entry.scope);
        if req_scope == PinScope::Commit && entry.scope == PinScope::Tree && policy.needs_lock() {
            let msg = format!(
                "MISSING PIN: policy/`--full-history` requires full-history `commit` pin for standalone `{repo}@{}` but `.bolt/pins.lock` only holds a `tree` pin",
                oid.to_hex()
            );
            errors.push_pre(repo, oid.to_hex(), DEFAULT_LOCKFILE_REL.to_owned(), msg);
            continue;
        }
        let url = resolve_remote_url(repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask {
            loc: DEFAULT_LOCKFILE_REL.to_owned(),
            repo: repo.clone(),
            url,
            oid: *oid,
            scope: req_scope,
            expected_lock: Some(*entry),
            signed_layers: policy.signed_layers,
        });
    }

    let mut computed = PinFetchCache::default();
    let mut verified_lines: Vec<String> = Vec::new();
    let mut verified_logged: BTreeSet<(String, GitOid)> = BTreeSet::new();
    let mut verified = 0usize;

    for task in tasks {
        let res: Result<(Option<B3Digest>, Vec<String>), PinError> = (|| {
            let mut last_observed: Option<B3Digest> = None;
            let mut verified_via: Vec<String> = Vec::new();
            let need_signed = !task.signed_layers.is_empty();

            if let Some(lock_ent) = task.expected_lock {
                let lock_fetch = computed.get_or_fetch(&task.url, task.oid, lock_ent.scope, need_signed && lock_ent.scope == task.scope)?;
                last_observed = Some(lock_fetch.digest);
                if lock_fetch.digest != lock_ent.digest {
                    return Err(PinError::collision(format!(
                        "COLLISION / DIGEST MISMATCH on `{}@{}` ({}): locked blake3:{}, fetched blake3:{}",
                        task.repo,
                        task.oid.to_hex(),
                        lock_ent.scope.as_str(),
                        to_hex(&lock_ent.digest),
                        to_hex(&lock_fetch.digest),
                    )));
                }
                verified_via.push(format!("pins.lock ({})", lock_ent.scope.as_str()));
            }

            if !task.signed_layers.is_empty() {
                let fetched = computed.get_or_fetch(&task.url, task.oid, task.scope, true)?;
                last_observed = Some(fetched.digest);
                match fetched.tag_status.as_ref() {
                    Some(Ok(lbl)) => verified_via.push(format!("tag {lbl} [{}]", task.signed_layers.join("+"))),
                    Some(Err(e)) => {
                        return Err(PinError {
                            kind: e.kind,
                            message: format!(
                                "[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: {}",
                                task.signed_layers.join("+"),
                                task.repo,
                                task.oid.to_hex(),
                                e.message
                            ),
                        });
                    }
                    None => {
                        return Err(PinError::policy(format!(
                            "[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: no verified signed BLAKE3 anchor tag found",
                            task.signed_layers.join("+"),
                            task.repo,
                            task.oid.to_hex(),
                        )));
                    }
                }
            }
            Ok((last_observed, verified_via))
        })();

        match res {
            Err(err) => errors.push_verify(&task.repo, task.oid, task.loc, err),
            Ok((last_observed, verified_via)) => {
                verified += 1;
                if verified_logged.insert((task.repo.clone(), task.oid)) {
                    if let Some(obs) = last_observed {
                        let oid_hex = task.oid.to_hex();
                        let b3_hex = to_hex(&obs);
                        verified_lines.push(format!(
                            "  OK {}@{} <- {} [{}:blake3:{}...]",
                            task.repo,
                            &oid_hex[..12],
                            verified_via.join(" + "),
                            task.scope.as_str(),
                            &b3_hex[..12]
                        ));
                    }
                }
            }
        }
    }

    errors.finish()?;

    Ok(PinVerifyReport {
        files_scanned: workflow_files.len(),
        pins_verified: verified,
        pins_skipped_unlisted: skipped_unlisted,
        unique_commits_checked: computed.unique_commits(),
        verified_lines,
    })
}

/// Compute and atomically update `.bolt/pins.lock` for all non-signed-tag SHA-pinned
/// workflow `uses:` lines (never touching `.github/workflows/*.yml`).
///
/// - Preserves standalone lockfile entries for repos not present in workflows, adds newly
///   referenced workflow SHAs, and prunes stale SHAs of workflow repos.
/// - Acquires an exclusive lock when writing, refuses symlinked `.bolt/` parent dirs, and
///   verifies existing entries at their recorded scope **even when scope changes** — refusing
///   to overwrite a differing digest (exit code `2`) or silently downgrade `commit` to `tree`.
pub fn lock_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
) -> Result<(usize, usize, usize), PinError> {
    let parent = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        refuse_symlink(dir).map_err(PinError::policy)?;
    }
    // Place the advisory lock inside `.git/` (when inside a repo) rather than in the tracked
    // `.bolt/` worktree directory so `git bolt lock` never leaves an untracked `.pins.lock.lock`.
    let _lock = if check_only {
        None
    } else {
        let lock_target = parent
            .and_then(|d| GitRepo::open(Some(d)).ok())
            .or_else(|| GitRepo::open(None).ok())
            .map_or_else(|| lockfile_path.to_path_buf(), |r| r.git_dir.join("bolt-pins-lock"));
        Some(FileLock::acquire(&lock_target).map_err(PinError::policy)?)
    };
    let existing = if fs::symlink_metadata(lockfile_path).is_ok() { parse_lockfile(lockfile_path).map_err(PinError::policy)? } else { BTreeMap::new() };

    let mut desired: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    let mut workflow_repos: BTreeSet<String> = BTreeSet::new();
    let mut computed = PinFetchCache::default();
    let mut checked = 0usize;

    let effective_unlisted = opts.effective_unlisted(layers);
    let mut unpinned_errors = ErrorCollector::default();

    for wf in workflow_files {
        for pin in parse_workflow_file(wf).map_err(PinError::policy)? {
            let policy = RepoPolicy::resolve(&pin.repo, layers, opts.full_history);
            let Some(oid) = pin.git_oid else {
                if policy.is_governed() || effective_unlisted == UnlistedPolicy::Error {
                    let loc = format!("{}:{}", pin.source.display(), pin.line_no);
                    unpinned_errors.push_pre(
                        &pin.repo,
                        pin.git_ref.clone(),
                        loc,
                        format!(
                            "UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA before running `git bolt lock`",
                            pin.repo,
                            sanitize_for_tty(&pin.git_ref)
                        ),
                    );
                }
                continue;
            };
            workflow_repos.insert(pin.repo.clone());
            if policy.is_signed_only() {
                continue;
            }
            let scope = policy.scope;
            let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
            let fetched_digest = computed.get_or_fetch(&url, oid, scope, false)?.digest;
            checked += 1;

            let key = (pin.repo.clone(), oid);
            let entry = LockEntry { scope, digest: fetched_digest };
            if let Some(&prev) = existing.get(&key) {
                // Always verify against the previously recorded scope even when upgrading scope!
                let observed_prev = if prev.scope == entry.scope { entry.digest } else { computed.get_or_fetch(&url, oid, prev.scope, false)?.digest };
                if observed_prev != prev.digest {
                    return Err(PinError::collision(format!(
                        "COLLISION / DIGEST MISMATCH: refusing to overwrite `{}` entry for `{}@{}` ({}:blake3:{} != {}:blake3:{})",
                        lockfile_path.display(),
                        pin.repo,
                        oid.to_hex(),
                        prev.scope.as_str(),
                        to_hex(&prev.digest),
                        prev.scope.as_str(),
                        to_hex(&observed_prev),
                    )));
                }
                if prev.scope == PinScope::Commit && entry.scope == PinScope::Tree {
                    return Err(PinError::policy(format!(
                        "refusing to downgrade `{}` entry for `{}@{}` from `commit` to `tree` (pass `--full-history` or set `pin {} commit`)",
                        lockfile_path.display(),
                        pin.repo,
                        oid.to_hex(),
                        pin.repo
                    )));
                }
            }
            desired.insert(key, entry);
        }
    }
    unpinned_errors.finish()?;

    // Preserve standalone lockfile entries for repositories not referenced by any workflow file.
    for (k, &v) in &existing {
        if !workflow_repos.contains(&k.0) {
            desired.entry(k.clone()).or_insert(v);
        }
    }

    let added = desired.iter().filter(|(k, v)| existing.get(*k) != Some(*v)).count();
    let pruned = existing.keys().filter(|k| !desired.contains_key(*k)).count();
    if !check_only && (added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err()) {
        if let Some(parent) = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| PinError::policy(format!("create lockfile dir {}: {e}", parent.display())))?;
        }
        atomic_write_new_file(lockfile_path, false, |w| {
            writeln!(w, "{LOCKFILE_HEADER}").map_err(|e| format!("write lockfile header: {e}"))?;
            for ((repo, oid), entry) in &desired {
                writeln!(w, "{repo}\t{}\t{}:blake3:{}", oid.to_hex(), entry.scope.as_str(), to_hex(&entry.digest))
                    .map_err(|e| format!("write lockfile entry: {e}"))?;
            }
            Ok(())
        })
        .map_err(PinError::policy)?;
    }

    Ok((checked, added, pruned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_uses_parser_handles_pinned_floating_subpath_quoted_and_rejects_malformed() {
        let p = Path::new(".github/workflows/ci.yml");
        let sha = "a".repeat(40);

        let pin = parse_workflow_uses_line(p, 10, &format!("      - uses: Actions/Checkout@{sha} # v4.2.2")).unwrap().unwrap();
        assert_eq!(pin.repo, "actions/checkout");
        assert_eq!(pin.subpath, None);
        assert_eq!(pin.git_oid, Some(GitOid::Sha1([0xaa; 20])));

        let rw = parse_workflow_uses_line(p, 11, &format!("    uses: 'my-org/shared/.github/workflows/ci.yml@{sha}'")).unwrap().unwrap();
        assert_eq!(rw.repo, "my-org/shared");
        assert_eq!(rw.subpath.as_deref(), Some(".github/workflows/ci.yml"));

        let floating = parse_workflow_uses_line(p, 12, "      - uses: actions/checkout@v4").unwrap().unwrap();
        assert_eq!(floating.git_oid, None);

        assert!(parse_workflow_uses_line(p, 13, "      - uses: ./local-action").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 14, "      - uses: docker://alpine:3.20").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 15, "      # uses: actions/checkout@v4").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 16, "      - run: echo \"uses\"").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 17, &format!("      - uses: -evil/repo@{sha}")).is_err());
    }
}
