//! `git bolt fetch`: atomic `git fetch` with a hook and incoming object quarantine of its own, so
//! that nothing is written to a ref or to `.git/objects` before it is verified. Requires Git's
//! `--atomic` and `--write-fetch-head` (Git 2.31+; `git-bolt` requires 2.36+) and works uniformly
//! on both `files` and `reftable` ref backends without reflog surgery.

use super::events::{parse_ref_transaction, verify_fetched};
use super::setup::this_program_for_sh;
use super::{RefTarget, RefUpdate, open_repo_for_hook};
use crate::error::BoltError;
use crate::fsutil::{Durable, TempDir, create_dir_like, lock_beside, read_regular_file, refuse_symlink, sync_dir, write_whole};
use crate::git::{GitOid, GitRepo, apply_quarantine_env, scrubbed_git_cmd};
use crate::refs::fetched;
use crate::text::{first_few, sanitize_for_tty, shell_quote};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

/// Where the hook writes the exit code of each check.
const RESULTS: &str = "GIT_BOLT_FETCH_RESULTS";
/// Temporary incoming object directory shared between `git bolt fetch` and its hook.
const QUARANTINE: &str = "GIT_BOLT_FETCH_QUARANTINE";
const QUARANTINE_PREFIX: &str = "git-bolt-fetch-quarantine-";
const MAX_SHALLOW_BYTES: u64 = 64 << 20;

/// Snapshots `<common_dir>/shallow` before `git fetch` and restores it whenever the fetch drops
/// its quarantine directory without migrating the fetched objects into `.git/objects`.
struct ShallowGuard {
    path: PathBuf,
    common_dir: PathBuf,
    before: Option<Vec<u8>>,
    armed: bool,
}

impl ShallowGuard {
    fn capture(common_dir: &Path) -> Result<Self, String> {
        let path = common_dir.join("shallow");
        let before = read_regular_file(&path, MAX_SHALLOW_BYTES, "shallow file")?;
        Ok(Self { path, common_dir: common_dir.to_path_buf(), before, armed: true })
    }

    fn restore(&mut self) -> Result<(), String> {
        if !self.armed {
            return Ok(());
        }
        refuse_symlink(&self.path)?;
        if read_regular_file(&self.path, MAX_SHALLOW_BYTES, "shallow file").is_ok_and(|cur| cur == self.before) {
            self.armed = false;
            return Ok(());
        }
        match &self.before {
            Some(bytes) => {
                write_whole(&self.path, Some(&self.common_dir), Durable::Yes, |out| {
                    out.write_all(bytes).map_err(|e| format!("write {}: {e}", self.path.display()))
                })?;
            }
            None => match fs::remove_file(&self.path) {
                Ok(()) => {
                    let _ = sync_dir(&self.common_dir);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("remove {}: {e}", self.path.display())),
            },
        }
        self.armed = false;
        Ok(())
    }

    fn commit(&mut self) {
        self.armed = false;
    }
}

impl Drop for ShallowGuard {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// What came of a `git bolt fetch` that did not fail otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// Everything that was fetched is right.
    Verified { before_writing: bool },
    /// The hook refused something and has said why. This is the exit code for it.
    Refused(u8),
}

/// Validates that `path` names a real directory directly inside `common_dir` with `QUARANTINE_PREFIX`.
fn validate_quarantine_path(common_dir: &Path, path: &Path) -> Result<PathBuf, BoltError> {
    let name_ok = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(QUARANTINE_PREFIX));
    let parent_ok =
        path.parent().is_some_and(|p| p == common_dir || (fs::canonicalize(p).ok().zip(fs::canonicalize(common_dir).ok()).is_some_and(|(a, b)| a == b)));
    let meta = fs::symlink_metadata(path).map_err(|e| BoltError::policy(format!("read quarantine {}: {e}", path.display())))?;
    if !name_ok || !parent_ok || !meta.file_type().is_dir() {
        return Err(BoltError::policy(format!("invalid fetch quarantine directory: {}", path.display())));
    }
    Ok(path.to_path_buf())
}

/// Validates that `QUARANTINE`, if set by `git bolt fetch`, names a real directory directly inside `common_dir`.
fn quarantine_for_hook(common_dir: &Path) -> Result<Option<PathBuf>, BoltError> {
    let Some(raw) = env::var_os(QUARANTINE).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    validate_quarantine_path(common_dir, Path::new(&raw)).map(Some)
}

/// The hook of `git bolt fetch`, for a transaction that is prepared. Unlike the one that `git bolt enable`
/// configures, it does not ask whether hooks are wanted here: the user typed the command.
pub fn run_fetch_hook(verify_sig: bool) -> Result<(), BoltError> {
    let updates = parse_ref_transaction(io::stdin().lock()).map_err(BoltError::policy)?;
    let mut repo = open_repo_for_hook()?;
    if let Some(q) = quarantine_for_hook(&repo.common_dir)? {
        repo.set_quarantine(Some(q));
    }
    verify_fetched(&mut repo, &updates, verify_sig)
}

fn hook_script(verify_sig: bool) -> Result<String, BoltError> {
    let exe = shell_quote(&this_program_for_sh().map_err(BoltError::policy)?);
    let option = if verify_sig { " --verify-sig" } else { "" };
    Ok(format!("#!/bin/sh\n[ \"$1\" = prepared ] || exit 0\n{exe} __hook-fetch{option}\ncode=$?\necho \"$code\" >> \"${RESULTS}\"\nexit \"$code\"\n"))
}

/// A directory with the hook in it.
fn hook_dir(verify_sig: bool) -> Result<TempDir, BoltError> {
    let dir = TempDir::create("fetch").map_err(BoltError::policy)?;
    let hook = dir.path().join("reference-transaction");
    let failed = |e: io::Error| BoltError::policy(format!("the hook {} cannot be used: {e}; set TMPDIR to a directory where programs can run", hook.display()));
    fs::write(&hook, hook_script(verify_sig)?).map_err(failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).map_err(failed)?;
        // Git says nothing about a hook that it cannot run, for example because of a mount option.
        let status = std::process::Command::new(&hook).arg("preparing").status().map_err(failed)?;
        if !status.success() {
            return Err(failed(io::Error::other(format!("{status}"))));
        }
    }
    Ok(dir)
}

/// Returns `true` if `arg` is an unambiguous Git `parse-options` prefix of `full` (at least `min_prefix`).
fn is_opt_prefix(arg: &str, min_prefix: &str, full: &str) -> bool {
    arg.len() >= min_prefix.len() && full.starts_with(arg)
}

/// Returns `true` if `arg` is a long `git fetch` option that consumes the next argv element as its value.
fn long_opt_takes_separate_value(arg: &str) -> bool {
    is_opt_prefix(arg, "--ser", "--server-option")
        || is_opt_prefix(arg, "--upl", "--upload-pack")
        || is_opt_prefix(arg, "--refm", "--refmap")
        || is_opt_prefix(arg, "--fi", "--filter")
        || is_opt_prefix(arg, "--dep", "--depth")
        || is_opt_prefix(arg, "--dee", "--deepen")
        || is_opt_prefix(arg, "--shallow-s", "--shallow-since")
        || is_opt_prefix(arg, "--shallow-e", "--shallow-exclude")
        || is_opt_prefix(arg, "--negotiati", "--negotiation-tip")
        || is_opt_prefix(arg, "--su", "--submodule-prefix")
        || is_opt_prefix(arg, "--j", "--jobs")
        || is_opt_prefix(arg, "--recurse-submodules-", "--recurse-submodules-default")
}

/// Validates `git fetch` arguments before spawning Git:
/// - Locates the true `--` or `--end-of-options` terminator (ignoring values consumed by options).
/// - Fails closed on trailing value-taking options (so injected `--atomic` can never be swallowed).
/// - Rejects `--dry-run`, `--all`, `--multiple`/`-m`, `--no-atomic`, `--no-write-fetch-head`,
///   `--append`/`-a`, and `--negotiate-only` using Git's shortest unambiguous prefixes and
///   last-one-wins negation rules.
///
/// Returns `(options_end, first_positional)` where `args[..options_end]` are all option/pre-terminator
/// arguments and `first_positional` is the first non-option operand (remote/URL/group, if any).
fn parse_fetch_args(args: &[String]) -> Result<(usize, Option<&str>), BoltError> {
    let (mut dry_run, mut all, mut multiple, mut atomic, mut write_fetch_head, mut append, mut negotiate_only) =
        (false, false, false, true, true, false, false);
    let mut first_positional: Option<&str> = None;
    let mut options_end = args.len();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" || arg == "--end-of-options" {
            options_end = i;
            if first_positional.is_none() {
                first_positional = args.get(i + 1).map(String::as_str);
            }
            break;
        }
        if long_opt_takes_separate_value(arg) {
            if i + 1 >= args.len() {
                return Err(BoltError::policy(format!("git-bolt fetch: option `{}` requires a value", sanitize_for_tty(arg))));
            }
            i += 2;
            continue;
        }
        if let Some(short) = arg.strip_prefix('-')
            && !short.starts_with('-')
            && !short.is_empty()
        {
            for (idx, ch) in short.char_indices() {
                match ch {
                    'o' | 'j' => {
                        if idx + 1 == short.len() {
                            if i + 1 >= args.len() {
                                return Err(BoltError::policy(format!("git-bolt fetch: option `{}` requires a value", sanitize_for_tty(arg))));
                            }
                            i += 1;
                        }
                        break;
                    }
                    'm' => multiple = true,
                    'a' => append = true,
                    _ => {}
                }
            }
        } else if arg.starts_with("--") {
            if is_opt_prefix(arg, "--dr", "--dry-run") {
                dry_run = true;
            } else if is_opt_prefix(arg, "--no-dr", "--no-dry-run") {
                dry_run = false;
            } else if is_opt_prefix(arg, "--al", "--all") {
                all = true;
            } else if is_opt_prefix(arg, "--no-al", "--no-all") {
                all = false;
            } else if is_opt_prefix(arg, "--m", "--multiple") {
                multiple = true;
            } else if is_opt_prefix(arg, "--no-m", "--no-multiple") {
                multiple = false;
            } else if is_opt_prefix(arg, "--no-at", "--no-atomic") {
                atomic = false;
            } else if is_opt_prefix(arg, "--at", "--atomic") {
                atomic = true;
            } else if is_opt_prefix(arg, "--no-write-f", "--no-write-fetch-head") {
                write_fetch_head = false;
            } else if is_opt_prefix(arg, "--write-f", "--write-fetch-head") {
                write_fetch_head = true;
            } else if is_opt_prefix(arg, "--ap", "--append") {
                append = true;
            } else if is_opt_prefix(arg, "--no-ap", "--no-append") {
                append = false;
            } else if is_opt_prefix(arg, "--negotiate", "--negotiate-only") {
                negotiate_only = true;
            } else if is_opt_prefix(arg, "--no-negotiate", "--no-negotiate-only") {
                negotiate_only = false;
            }
        } else if first_positional.is_none() {
            first_positional = Some(arg.as_str());
        }
        i += 1;
    }
    if dry_run {
        return Err(BoltError::policy("git-bolt fetch verifies fetched objects and does not support --dry-run; run `git fetch --dry-run` directly"));
    }
    if negotiate_only {
        return Err(BoltError::policy(
            "git-bolt fetch verifies fetched objects and does not support --negotiate-only; run `git fetch --negotiate-only` directly",
        ));
    }
    if all || multiple {
        return Err(BoltError::policy("git-bolt fetch updates one remote atomically and does not support --all or --multiple (-m)"));
    }
    if !atomic {
        return Err(BoltError::policy("git-bolt fetch requires atomic ref updates and does not support --no-atomic"));
    }
    if !write_fetch_head {
        return Err(BoltError::policy("git-bolt fetch requires FETCH_HEAD to verify fetched objects and does not support --no-write-fetch-head"));
    }
    if append {
        return Err(BoltError::policy("git-bolt fetch owns FETCH_HEAD for the fetch it verifies and does not support --append (-a)"));
    }
    Ok((options_end, first_positional))
}

/// Refuses Git `[remotes] <group> = ...` multi-remote groups, which trigger Git's non-atomic
/// `fetch_multiple` even without `--all` or `--multiple`.
fn reject_remote_group(repo: &GitRepo, positional: Option<&str>) -> Result<(), BoltError> {
    let target: String = match positional {
        Some(name) => name.to_owned(),
        None => {
            let head_branch = repo
                .cmd()
                .args(["symbolic-ref", "--short", "-q", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                .filter(|s| !s.is_empty());
            let branch_remote = head_branch.and_then(|b| {
                repo.cmd()
                    .args(["config", "--get", "--", &format!("branch.{b}.remote")])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
                    .filter(|s| !s.is_empty())
            });
            match branch_remote {
                Some(r) => r,
                None => {
                    // Match Git's default remote lookup: `origin` if configured, or the sole configured remote.
                    let remotes = repo
                        .cmd()
                        .arg("remote")
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(str::to_owned).collect::<Vec<_>>())
                        .unwrap_or_default();
                    if remotes.len() == 1 && remotes[0] != "origin" { remotes[0].clone() } else { "origin".to_owned() }
                }
            }
        }
    };
    // If a real remote `remote.<target>.url` exists, Git fetches that single remote rather than a group.
    let has_remote_url = repo
        .cmd()
        .args(["config", "--get", "--", &format!("remote.{target}.url")])
        .output()
        .map_err(|e| BoltError::policy(format!("check remote.{target}.url: {e}")))?;
    if has_remote_url.status.success() {
        return Ok(());
    }
    let out = repo
        .cmd()
        .args(["config", "--get-all", "--", &format!("remotes.{target}")])
        .output()
        .map_err(|e| BoltError::policy(format!("check remotes.{target}: {e}")))?;
    match out.status.code() {
        Some(0) => Err(BoltError::policy(format!(
            "git-bolt fetch updates one remote atomically and does not support remote group `remotes.{}`",
            sanitize_for_tty(&target)
        ))),
        Some(1) => Ok(()),
        _ => Err(BoltError::policy(format!("check remotes.{}: {}", sanitize_for_tty(&target), String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

fn all_refs(repo: &GitRepo) -> Result<BTreeMap<String, GitOid>, BoltError> {
    Ok(repo.refs(None).map_err(BoltError::policy)?.into_iter().collect())
}

/// Reads an optional hook side-channel file (`results`), distinguishing missing files
/// (`Ok(None)`) from real I/O or UTF-8 failures (`Err`).
fn read_hook_channel(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Checks whether `FETCH_HEAD` is byte-identical to its pre-fetch snapshot, propagating read errors
/// rather than misclassifying an unreadable file as modified.
fn is_fetch_head_unchanged(path: &Path, before_fetch_head: Option<&[u8]>) -> Result<bool, String> {
    let Some(prev) = before_fetch_head else {
        return Ok(false);
    };
    let cur = read_regular_file(path, MAX_SHALLOW_BYTES, "FETCH_HEAD")?;
    Ok(cur.as_deref() == Some(prev))
}

/// Removes `FETCH_HEAD` when this fetch may have written it, ignoring only `NotFound`.
fn forget_fetch_head(repo: &GitRepo, should_forget: bool) -> Result<(), String> {
    if !should_forget {
        return Ok(());
    }
    let path = repo.git_dir.join("FETCH_HEAD");
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {}: {e}", path.display())),
    }
}

/// Runs `git fetch` atomically with incoming-object quarantine in the current repository.
pub fn fetch(args: &[String], verify_sig: bool) -> Result<Fetched, BoltError> {
    let (options, first_positional) = parse_fetch_args(args)?;
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    reject_remote_group(&repo, first_positional)?;
    let real_objects = repo.common_dir.join("objects");
    // Serialize concurrent `git bolt fetch` runs so `ShallowGuard` and `FETCH_HEAD` snapshots belong exclusively to this fetch.
    let _fetch_lock = lock_beside(&repo.common_dir.join("bolt-fetch"), &real_objects)?;
    let dir = hook_dir(verify_sig)?;
    let results = dir.path().join("results");
    let mut quarantine = TempDir::create_in(&repo.common_dir, "fetch-quarantine").map_err(BoltError::policy)?;
    let mut hooks_path = std::ffi::OsString::from("core.hooksPath=");
    hooks_path.push(dir.path());
    let before = all_refs(&repo)?;
    let mut shallow = ShallowGuard::capture(&repo.common_dir).map_err(BoltError::policy)?;
    let fetch_head_path = repo.git_dir.join("FETCH_HEAD");
    let before_fetch_head = read_regular_file(&fetch_head_path, MAX_SHALLOW_BYTES, "FETCH_HEAD").map_err(BoltError::policy)?;

    let mut fetch_cmd = scrubbed_git_cmd(&repo.real_git, None);
    apply_quarantine_env(&mut fetch_cmd, quarantine.path(), &real_objects);
    let status = fetch_cmd
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .env(RESULTS, &results)
        .env(QUARANTINE, quarantine.path())
        .arg("-c")
        .arg(hooks_path)
        // Since Git 2.98, false in the user's configuration would turn off this hook too.
        .args(["-c", "hook.reference-transaction.enabled=true"])
        // Single-remote atomic fetch; never repack, prune, run maintenance, or write a commit-graph inside quarantine.
        .args(["-c", "fetch.all=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.writeCommitGraph=false"])
        .arg("fetch")
        .args(&args[..options])
        .arg("--atomic")
        .arg("--write-fetch-head")
        .arg("--no-recurse-submodules")
        .arg("--no-write-commit-graph")
        .arg("--no-auto-maintenance")
        .args(&args[options..])
        .status()
        .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;

    let resolve_should_forget = |changed_empty: bool, codes_empty: bool| -> Result<bool, String> {
        if !status.success() && changed_empty && codes_empty {
            return Ok(!is_fetch_head_unchanged(&fetch_head_path, before_fetch_head.as_deref())?);
        }
        Ok(true)
    };
    let preserve_with = |repo: &mut GitRepo, quarantine: &mut TempDir, shallow: &mut ShallowGuard, reason: String, should_forget: bool| -> BoltError {
        repo.set_quarantine(None);
        let mut msg = reason;
        if let Err(fe) = forget_fetch_head(repo, should_forget) {
            msg.push_str("; ");
            msg.push_str(&fe);
        }
        preserve_quarantine(quarantine, shallow, msg)
    };
    let fail_discarding = |repo: &mut GitRepo, quarantine: &mut TempDir, shallow: &mut ShallowGuard, err: BoltError, should_forget: bool| -> BoltError {
        repo.set_quarantine(None);
        if let Err(se) = shallow.restore() {
            return preserve_with(repo, quarantine, shallow, format!("{err}; {se}"), should_forget);
        }
        if let Err(fe) = forget_fetch_head(repo, should_forget) {
            return err.with_note(fe);
        }
        err
    };

    repo.set_quarantine(Some(quarantine.path().to_path_buf()));
    if let Err(err) = repo.refresh_state() {
        return Err(match resolve_should_forget(true, true) {
            Ok(sf) => preserve_with(&mut repo, &mut quarantine, &mut shallow, err, sf),
            Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
        });
    }

    let codes_raw = match read_hook_channel(&results) {
        Ok(raw) => raw,
        Err(err) => {
            return Err(match resolve_should_forget(true, true) {
                Ok(sf) => preserve_with(&mut repo, &mut quarantine, &mut shallow, err, sf),
                Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
            });
        }
    };
    let codes: Vec<u8> = codes_raw.as_deref().unwrap_or_default().lines().map(|code| code.parse().unwrap_or(1)).collect();
    let after = match all_refs(&repo) {
        Ok(refs) => refs,
        Err(err) => {
            return Err(match resolve_should_forget(true, codes.is_empty()) {
                Ok(sf) => preserve_with(&mut repo, &mut quarantine, &mut shallow, err.to_string(), sf),
                Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
            });
        }
    };
    let changed: Vec<(String, GitOid)> = after.into_iter().filter(|(name, oid)| before.get(name) != Some(oid)).collect();
    let should_forget = match resolve_should_forget(changed.is_empty(), codes.is_empty()) {
        Ok(sf) => sf,
        Err(err) => return Err(preserve_quarantine(&mut quarantine, &mut shallow, err)),
    };

    // The gravest hook refusal code first, as in one report.
    if let Some(code) = [4, 2, 3].into_iter().find(|code| codes.contains(code)).or_else(|| codes.iter().any(|&code| code != 0).then_some(1)) {
        repo.set_quarantine(None);
        if !changed.is_empty() {
            // Under `--atomic`, a refused hook aborts the entire transaction; if refs changed anyway,
            // never import rejected objects or delete quarantine out from under them.
            let msg = format!("git fetch updated refs despite --atomic hook refusal: {}", already_written(&changed));
            return Err(preserve_with(&mut repo, &mut quarantine, &mut shallow, msg, should_forget));
        }
        if let Err(se) = shallow.restore() {
            return Err(preserve_with(&mut repo, &mut quarantine, &mut shallow, se, should_forget));
        }
        if let Err(fe) = forget_fetch_head(&repo, should_forget) {
            return Err(BoltError::policy(fe));
        }
        return Ok(Fetched::Refused(code));
    }

    // If `git fetch` failed early before touching refs, hooks, or pre-existing `FETCH_HEAD`,
    // report the Git failure directly instead of reading or verifying stale `FETCH_HEAD` entries.
    if !status.success() && changed.is_empty() && codes.is_empty() && !should_forget {
        return Err(fail_discarding(&mut repo, &mut quarantine, &mut shallow, BoltError::policy(format!("git fetch failed ({status})")), false));
    }

    let in_fetch_head = match fetched(&mut repo) {
        Ok(items) => items,
        Err(err) => {
            return Err(if changed.is_empty() {
                fail_discarding(&mut repo, &mut quarantine, &mut shallow, err, should_forget)
            } else {
                preserve_with(&mut repo, &mut quarantine, &mut shallow, err.to_string(), should_forget)
            });
        }
    };
    let update = |(refname, oid)| RefUpdate { refname, old_target: RefTarget::Delete, target: RefTarget::Object(oid) };
    let updates: Vec<RefUpdate> = changed.iter().cloned().chain(in_fetch_head).map(update).collect();
    if updates.is_empty() {
        if !status.success() {
            return Err(fail_discarding(&mut repo, &mut quarantine, &mut shallow, BoltError::policy(format!("git fetch failed ({status})")), should_forget));
        }
        let has_quarantined = match quarantine_has_objects(quarantine.path()) {
            Ok(v) => v,
            Err(err) => return Err(fail_discarding(&mut repo, &mut quarantine, &mut shallow, BoltError::policy(err), should_forget)),
        };
        repo.set_quarantine(None);
        if has_quarantined {
            let err = BoltError::policy(
                "git-bolt fetch: fetched objects cannot be verified because no refs changed and FETCH_HEAD is empty; quarantined objects were discarded",
            );
            return Err(fail_discarding(&mut repo, &mut quarantine, &mut shallow, err, should_forget));
        }
        shallow.commit();
        return Ok(Fetched::Verified { before_writing: true });
    }

    // The hook has already checked updated refs; verify FETCH_HEAD entries too (and everything if Git skipped the hook).
    let before_writing = changed.is_empty() || !codes.is_empty();
    if let Err(e) = verify_fetched(&mut repo, &updates, verify_sig) {
        if changed.is_empty() {
            return Err(fail_discarding(&mut repo, &mut quarantine, &mut shallow, e, should_forget));
        }
        repo.set_quarantine(None);
        // Never import rejected objects into `.git/objects`; keep quarantine isolated so surviving refs do not dangle.
        shallow.commit();
        let kept = quarantine.keep();
        let forgot = forget_fetch_head(&repo, should_forget);
        let mut out = if !before_writing {
            e.with_note(already_written(&changed))
        } else {
            let names: Vec<String> = changed.iter().map(|(name, _)| sanitize_for_tty(name)).collect();
            e.with_note(format!("these refs had already updated before FETCH_HEAD verification failed: {}", first_few(&names, 20)))
        };
        out = out.with_note(format!("rejected objects were not imported into .git/objects; kept fetch quarantine at {} for recovery", kept.display()));
        if let Err(fe) = forgot {
            out = out.with_note(fe);
        }
        return Err(out);
    }

    if !status.success() && changed.is_empty() {
        let err = BoltError::policy(format!("git fetch failed ({status}); what it did fetch was verified"));
        return Err(fail_discarding(&mut repo, &mut quarantine, &mut shallow, err, should_forget));
    }

    repo.set_quarantine(None);
    if let Err(err) = migrate_quarantine(quarantine.path(), &real_objects) {
        return Err(if changed.is_empty() {
            fail_discarding(&mut repo, &mut quarantine, &mut shallow, BoltError::policy(err), should_forget)
        } else {
            preserve_with(&mut repo, &mut quarantine, &mut shallow, err, should_forget)
        });
    }
    shallow.commit();
    repo.refresh_state().map_err(BoltError::policy)?;
    if status.success() && !changed.is_empty() {
        // Seal `bolt-frontier` over the migrated `.git/objects` store (reusing Notebook/frontier).
        let changed_updates: Vec<RefUpdate> = changed.iter().cloned().map(update).collect();
        verify_fetched(&mut repo, &changed_updates, verify_sig)?;
    }
    if !status.success() {
        return Err(BoltError::policy(format!("git fetch failed ({status}); what it did fetch was verified")));
    }
    Ok(Fetched::Verified { before_writing })
}

/// Returns `true` if `quarantine` received any packfiles or loose objects from `git fetch`.
fn quarantine_has_objects(quarantine: &Path) -> Result<bool, String> {
    let entries = fs::read_dir(quarantine).map_err(|e| format!("read quarantine {}: {e}", quarantine.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read quarantine {}: {e}", quarantine.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("inspect {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink in fetch quarantine: {}", path.display()));
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(format!("unexpected non-UTF-8 entry in fetch quarantine: {}", path.display()));
        };
        if (name == "pack" || (name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))) && meta.file_type().is_dir() {
            if fs::read_dir(&path).map_err(|e| format!("read {}: {e}", path.display()))?.next().is_some() {
                return Ok(true);
            }
        } else if name == "info" && meta.file_type().is_dir() {
            if fs::read_dir(&path).map_err(|e| format!("read {}: {e}", path.display()))?.next().is_some() {
                return Err(format!("unexpected files in fetch quarantine info dir: {}", path.display()));
            }
        } else {
            return Err(format!("unexpected entry in fetch quarantine: {}", path.display()));
        }
    }
    Ok(false)
}

/// Retains the quarantine directory and leaves `.git/shallow` untouched when recovery fails, so
/// we never delete the only copy of objects referenced by surviving refs.
fn preserve_quarantine(quarantine: &mut TempDir, shallow: &mut ShallowGuard, reason: String) -> BoltError {
    shallow.commit();
    let kept = quarantine.keep();
    BoltError::policy(format!("{reason}; kept fetch quarantine at {} for recovery", kept.display()))
}

fn migrate_file(from: &Path, to: &Path) -> Result<(), String> {
    let verify_existing_regular = || -> Result<(), String> {
        let meta = fs::symlink_metadata(to).map_err(|e| format!("inspect existing {}: {e}", to.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!("refusing non-regular destination during quarantine migration: {}", to.display()));
        }
        Ok(())
    };
    match fs::hard_link(from, to) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // `copies::find_unequal` already confirmed equal copies under any shared ID; verify `to` is a real file.
            verify_existing_regular()?;
        }
        Err(_) => match fs::symlink_metadata(to) {
            Ok(meta) if meta.file_type().is_file() => {}
            Ok(_) => return Err(format!("refusing non-regular destination during quarantine migration: {}", to.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::rename(from, to).map_err(|e| format!("move {} to {}: {e}", from.display(), to.display()))?;
                return Ok(());
            }
            Err(e) => return Err(format!("inspect {}: {e}", to.display())),
        },
    }
    let _ = fs::remove_file(from);
    Ok(())
}

/// Moves verified objects from `quarantine` into `real_objects`, publishing pack `.idx` files last.
fn migrate_quarantine(quarantine: &Path, real_objects: &Path) -> Result<(), String> {
    let entries = fs::read_dir(quarantine).map_err(|e| format!("read quarantine {}: {e}", quarantine.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read quarantine {}: {e}", quarantine.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("inspect {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink in fetch quarantine: {}", path.display()));
        }
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            return Err(format!("unexpected non-UTF-8 entry in fetch quarantine: {}", path.display()));
        };
        if name == "pack" && meta.file_type().is_dir() {
            let dst_pack = real_objects.join("pack");
            create_dir_like(&dst_pack, real_objects)?;
            let mut other = Vec::new();
            let mut idxs = Vec::new();
            for item in fs::read_dir(&path).map_err(|e| format!("read {}: {e}", path.display()))? {
                let item = item.map_err(|e| format!("read {}: {e}", path.display()))?;
                let p = item.path();
                let m = fs::symlink_metadata(&p).map_err(|e| format!("inspect {}: {e}", p.display()))?;
                if !m.file_type().is_file() {
                    return Err(format!("unexpected non-file in fetch quarantine pack dir: {}", p.display()));
                }
                let fname = item.file_name();
                if fname.to_str().is_some_and(|s| s.ends_with(".idx")) {
                    idxs.push((p, dst_pack.join(fname)));
                } else {
                    other.push((p, dst_pack.join(fname)));
                }
            }
            for (from, to) in other {
                migrate_file(&from, &to)?;
            }
            for (from, to) in idxs {
                migrate_file(&from, &to)?;
            }
        } else if name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && meta.file_type().is_dir() {
            let dst_sub = real_objects.join(name);
            create_dir_like(&dst_sub, real_objects)?;
            for item in fs::read_dir(&path).map_err(|e| format!("read {}: {e}", path.display()))? {
                let item = item.map_err(|e| format!("read {}: {e}", path.display()))?;
                let p = item.path();
                let m = fs::symlink_metadata(&p).map_err(|e| format!("inspect {}: {e}", p.display()))?;
                if !m.file_type().is_file() {
                    return Err(format!("unexpected non-file in fetch quarantine object dir: {}", p.display()));
                }
                migrate_file(&p, &dst_sub.join(item.file_name()))?;
            }
        } else if name == "info" && meta.file_type().is_dir() {
            if fs::read_dir(&path).map_err(|e| format!("read {}: {e}", path.display()))?.next().is_some() {
                return Err(format!("unexpected files in fetch quarantine info dir: {}", path.display()));
            }
        } else {
            return Err(format!("unexpected entry in fetch quarantine: {}", path.display()));
        }
    }
    Ok(())
}

fn already_written(changed: &[(String, GitOid)]) -> String {
    let names: Vec<String> = changed.iter().map(|(name, _)| sanitize_for_tty(name)).collect();
    format!("Git did not run the check before it wrote. These refs have changed: {}", first_few(&names, 20))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_validation_and_migration_fail_closed() {
        let base = TempDir::create("quarantine-unit").unwrap();
        let common = base.path().join("git");
        let objects = common.join("objects");
        fs::create_dir_all(&objects).unwrap();

        let valid = TempDir::create_in(&common, "fetch-quarantine").unwrap();
        assert_eq!(validate_quarantine_path(&common, valid.path()).unwrap(), valid.path());

        let wrong_prefix = TempDir::create_in(&common, "other").unwrap();
        assert!(validate_quarantine_path(&common, wrong_prefix.path()).is_err());

        let outside = TempDir::create_in(base.path(), "fetch-quarantine").unwrap();
        assert!(validate_quarantine_path(&common, outside.path()).is_err());

        // Missing quarantine directory fails closed in both `quarantine_has_objects` and `migrate_quarantine`.
        let missing = common.join("git-bolt-fetch-quarantine-missing");
        assert!(quarantine_has_objects(&missing).is_err());
        assert!(migrate_quarantine(&missing, &objects).is_err());

        #[cfg(unix)]
        {
            let link = common.join(format!("{QUARANTINE_PREFIX}link"));
            std::os::unix::fs::symlink(outside.path(), &link).unwrap();
            assert!(validate_quarantine_path(&common, &link).is_err());

            let q_sym = TempDir::create_in(&common, "fetch-quarantine").unwrap();
            fs::create_dir_all(q_sym.path().join("ab")).unwrap();
            let real_file = base.path().join("real");
            fs::write(&real_file, b"x").unwrap();
            std::os::unix::fs::symlink(&real_file, q_sym.path().join("ab/cd")).unwrap();
            assert!(migrate_quarantine(q_sym.path(), &objects).is_err());
            assert!(!objects.join("ab/cd").exists());
        }
    }

    #[test]
    fn shallow_guard_restores_replaces_removes_and_refuses_symlinks() {
        let base = TempDir::create("shallow-guard-unit").unwrap();
        let common = base.path().join("git");
        fs::create_dir_all(&common).unwrap();
        let shallow = common.join("shallow");

        let orig = b"0123456789abcdef0123456789abcdef01234567\n";
        fs::write(&shallow, orig).unwrap();
        {
            let mut guard = ShallowGuard::capture(&common).unwrap();
            fs::write(&shallow, b"fedcba9876543210fedcba9876543210fedcba98\n").unwrap();
            guard.restore().unwrap();
            assert_eq!(fs::read(&shallow).unwrap(), orig);
        }
        {
            let _guard = ShallowGuard::capture(&common).unwrap();
            fs::remove_file(&shallow).unwrap();
        }
        assert_eq!(fs::read(&shallow).unwrap(), orig);
        {
            let mut guard = ShallowGuard::capture(&common).unwrap();
            fs::remove_file(&shallow).unwrap();
            guard.commit();
        }
        assert!(!shallow.exists());
        {
            let mut guard = ShallowGuard::capture(&common).unwrap();
            fs::write(&shallow, orig).unwrap();
            guard.restore().unwrap();
        }
        assert!(!shallow.exists());

        #[cfg(unix)]
        {
            let target = base.path().join("outside");
            fs::write(&target, b"keep").unwrap();
            std::os::unix::fs::symlink(&target, &shallow).unwrap();
            assert!(ShallowGuard::capture(&common).is_err());
            fs::remove_file(&shallow).unwrap();

            let mut guard = ShallowGuard::capture(&common).unwrap();
            std::os::unix::fs::symlink(&target, &shallow).unwrap();
            assert!(guard.restore().is_err());
            assert_eq!(fs::read(&target).unwrap(), b"keep");
            guard.commit();
            fs::remove_file(&shallow).unwrap();
        }
    }

    #[test]
    fn unsupported_fetch_flags_and_channel_errors_fail_closed() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        for bad in [
            &["--dry-run", "origin"][..],
            &["--dr", "origin"],
            &["--all"],
            &["--al"],
            &["--multiple", "origin", "up"],
            &["--mu", "origin"],
            &["--m", "origin", "up"],
            &["-m", "origin"],
            &["-fm", "origin"],
            &["--no-atomic", "origin"],
            &["--no-at", "origin"],
            &["--no-write-fetch-head", "origin"],
            &["--no-write-f", "origin"],
            &["--append", "origin"],
            &["--ap", "origin"],
            &["-a", "origin"],
            &["-fa", "origin"],
            &["--negotiate-only", "origin"],
            &["--negotiate", "origin"],
            &["--recurse-submodules", "--no-write-fetch-head", "origin"],
            &["origin", "-o"],
            &["origin", "-j"],
            &["origin", "--su"],
            &["origin", "--j"],
            &["origin", "--submodule-prefix"],
        ] {
            assert!(parse_fetch_args(&s(bad)).is_err(), "{bad:?} must be refused");
        }
        for (ok, want_end, want_pos) in [
            (&["-n", "origin"][..], 2, Some("origin")),
            (&["-om", "origin"], 2, Some("origin")),
            (&["-oa", "origin"], 2, Some("origin")),
            (&["-o", "--dry-run", "origin"], 3, Some("origin")),
            (&["-o", "--", "origin", "main"], 4, Some("origin")),
            (&["-o", "--end-of-options", "origin", "main"], 4, Some("origin")),
            (&["--j", "2", "origin"], 3, Some("origin")),
            (&["--su", "sub", "origin"], 3, Some("origin")),
            (&["--dry-run", "--no-dr", "origin"], 3, Some("origin")),
            (&["--all", "--no-all", "origin"], 3, Some("origin")),
            (&["--multiple", "--no-m", "origin"], 3, Some("origin")),
            (&["--append", "--no-ap", "origin"], 3, Some("origin")),
            (&["--negotiate-only", "--no-negotiate", "origin"], 3, Some("origin")),
            (&["--no-atomic", "--atomic", "origin"], 3, Some("origin")),
            (&["--no-write-fetch-head", "--write-fetch-head", "origin"], 3, Some("origin")),
            (&["--quiet", "--", "origin", "main"], 1, Some("origin")),
            (&["--quiet", "--end-of-options", "origin", "main"], 1, Some("origin")),
        ] {
            let argv = s(ok);
            let (end, pos) = parse_fetch_args(&argv).unwrap_or_else(|e| panic!("{ok:?} must be allowed: {e}"));
            assert_eq!((end, pos), (want_end, want_pos), "{ok:?}");
        }
        let base = TempDir::create("fetch-channel-unit").unwrap();
        assert!(read_hook_channel(&base.path().join("absent")).unwrap().is_none());
        let bad_utf8 = base.path().join("bad-utf8");
        fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert!(read_hook_channel(&bad_utf8).is_err());
        let fh_dir = base.path().join("fh-as-dir");
        fs::create_dir(&fh_dir).unwrap();
        assert!(is_fetch_head_unchanged(&fh_dir, Some(b"prior\n")).is_err());
    }
}
