//! `git bolt fetch`: `git fetch` with a hook and incoming object quarantine of its own, so that
//! nothing is written to a ref or to `.git/objects` before it is verified. That needs no setup,
//! and works with every Git that git-bolt works with.

use super::events::{parse_ref_transaction, verify_fetched};
use super::setup::this_program_for_sh;
use super::{RefTarget, RefUpdate, open_repo_for_hook};
use crate::error::BoltError;
use crate::fsutil::{Durable, TempDir, create_dir_like, read_regular_file, refuse_symlink, sync_dir, write_whole};
use crate::git::{GitOid, GitRepo, apply_quarantine_env, keep_beginning, scrubbed_git_cmd};
use crate::refs::fetched;
use crate::text::{first_few, sanitize_for_tty, shell_quote};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::{env, fs, io};

/// Where the hook writes the exit code of each check.
const RESULTS: &str = "GIT_BOLT_FETCH_RESULTS";
/// Temporary incoming object directory shared between `git bolt fetch` and its hook.
const QUARANTINE: &str = "GIT_BOLT_FETCH_QUARANTINE";
const QUARANTINE_PREFIX: &str = "git-bolt-fetch-quarantine-";
const MAX_SHALLOW_BYTES: u64 = 64 << 20;
const ROLLBACK_REFLOG_MSG: &str = "git-bolt:rollback";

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

    fn changed(&self) -> Result<bool, String> {
        Ok(read_regular_file(&self.path, MAX_SHALLOW_BYTES, "shallow file")? != self.before)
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
    /// `--dry-run`: preview only; no quarantined objects were imported and nothing was verified.
    DryRun,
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
    verify_fetched(&mut repo, &updates, verify_sig)?;
    if let Some(results) = env::var_os(RESULTS).filter(|v| !v.is_empty()) {
        let touched = Path::new(&results).with_file_name("touched");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&touched)
            .map_err(|e| BoltError::policy(format!("record fetched refs in {}: {e}", touched.display())))?;
        let mut line = format!("{}\t", updates.len());
        for (i, u) in updates.iter().enumerate() {
            if i > 0 {
                line.push('\t');
            }
            line.push_str(&u.refname);
        }
        line.push('\n');
        f.write_all(line.as_bytes()).map_err(|e| BoltError::policy(format!("record fetched refs in {}: {e}", touched.display())))?;
    }
    Ok(())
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

/// Parsed `git fetch` options relevant to quarantine verification and `FETCH_HEAD` ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FetchFlags {
    dry_run: bool,
    writes_fetch_head: bool,
}

/// Returns `true` if `arg` is an unambiguous Git `parse-options` prefix of `full` (at least `min_prefix`).
fn is_opt_prefix(arg: &str, min_prefix: &str, full: &str) -> bool {
    arg.len() >= min_prefix.len() && full.starts_with(arg)
}

/// Returns `true` if `arg` is a `git fetch` option that consumes the next argv element as its value
/// (when written without `=`). Skipping these prevents values like `-o --dry-run` from being
/// misread as fetch flags.
fn fetch_opt_takes_separate_value(arg: &str) -> bool {
    // Bundled short options whose last flag takes a value (`-o`, `-j`, `-vo`, `-qj`),
    // provided no earlier char in the bundle already consumed the remainder as its value.
    if let Some(short) = arg.strip_prefix('-')
        && !short.starts_with('-')
        && let Some((head, tail)) = short.split_at_checked(short.len().saturating_sub(1))
        && matches!(tail, "o" | "j")
        && !head.contains(['o', 'j'])
    {
        return true;
    }
    is_opt_prefix(arg, "--ser", "--server-option")
        || is_opt_prefix(arg, "--upl", "--upload-pack")
        || is_opt_prefix(arg, "--refm", "--refmap")
        || is_opt_prefix(arg, "--fi", "--filter")
        || is_opt_prefix(arg, "--dep", "--depth")
        || is_opt_prefix(arg, "--dee", "--deepen")
        || is_opt_prefix(arg, "--shallow-s", "--shallow-since")
        || is_opt_prefix(arg, "--shallow-e", "--shallow-exclude")
        || is_opt_prefix(arg, "--negotiati", "--negotiation-tip")
        || is_opt_prefix(arg, "--sub", "--submodule-prefix")
        || is_opt_prefix(arg, "--jo", "--jobs")
        || is_opt_prefix(arg, "--recurse-submodules-", "--recurse-submodules-default")
}

/// Parses `--dry-run` and `--[no-]write-fetch-head` (including unambiguous Git
/// prefixes and last-one-wins negation) while skipping separate option values.
/// Note: in `git fetch`, `-n` means `--no-tags`, NOT `--dry-run`.
fn parse_fetch_flags(args: &[String]) -> FetchFlags {
    let mut dry_run = false;
    let mut write_fetch_head = true;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if fetch_opt_takes_separate_value(arg) {
            i += 2;
            continue;
        }
        if is_opt_prefix(arg, "--dr", "--dry-run") {
            dry_run = true;
        } else if is_opt_prefix(arg, "--no-dr", "--no-dry-run") {
            dry_run = false;
        } else if is_opt_prefix(arg, "--no-write-f", "--no-write-fetch-head") {
            write_fetch_head = false;
        } else if is_opt_prefix(arg, "--write-f", "--write-fetch-head") {
            write_fetch_head = true;
        }
        i += 1;
    }
    FetchFlags { dry_run, writes_fetch_head: !dry_run && write_fetch_head }
}

fn all_refs(repo: &GitRepo) -> Result<BTreeMap<String, GitOid>, BoltError> {
    Ok(repo.refs(None).map_err(BoltError::policy)?.into_iter().collect())
}

/// Reads an optional hook side-channel file (`results` or `touched`), distinguishing missing files
/// (`Ok(None)`) from real I/O or UTF-8 failures (`Err`).
fn read_hook_channel(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

/// Parses the length-framed `touched` journal written by `run_fetch_hook` (one line per accepted
/// transaction: `<count>\t<ref1>\t...\n`) and verifies it matches `accepted_txs` completely.
fn parse_touched_journal(raw: Option<&str>, accepted_txs: usize, path: &Path) -> Result<Vec<String>, String> {
    let Some(text) = raw else {
        return if accepted_txs == 0 { Ok(Vec::new()) } else { Err(format!("hook accepted {accepted_txs} transaction(s) but {} is missing", path.display())) };
    };
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(format!("truncated touched-ref journal {}", path.display()));
    }
    let mut tx_count = 0usize;
    let mut refs = Vec::new();
    for line in text.lines() {
        let (count_str, rest) = line.split_once('\t').ok_or_else(|| format!("malformed touched-ref record in {}", path.display()))?;
        let expected: usize = count_str.parse().map_err(|_| format!("invalid count in {}", path.display()))?;
        let names: Vec<&str> = if expected == 0 && rest.is_empty() { Vec::new() } else { rest.split('\t').collect() };
        if names.len() != expected || names.iter().any(|n| n.is_empty()) {
            return Err(format!("incomplete touched-ref record in {} (expected {expected}, got {})", path.display(), names.len()));
        }
        refs.extend(names.into_iter().map(str::to_owned));
        tx_count += 1;
    }
    if tx_count != accepted_txs {
        return Err(format!("{} recorded {tx_count} transaction(s), expected {accepted_txs}", path.display()));
    }
    Ok(refs)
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

/// Removes `FETCH_HEAD` when this fetch may have written it, propagating genuine removal failures
/// (ignoring only `NotFound`).
fn forget_fetch_head(repo: &GitRepo, writes_fetch_head: bool) -> Result<(), String> {
    if !writes_fetch_head {
        return Ok(());
    }
    let path = repo.git_dir.join("FETCH_HEAD");
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {}: {e}", path.display())),
    }
}

/// Runs `git fetch` with these arguments in the current directory.
pub fn fetch(args: &[String], verify_sig: bool) -> Result<Fetched, BoltError> {
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let dir = hook_dir(verify_sig)?;
    let results = dir.path().join("results");
    let mut quarantine = TempDir::create_in(&repo.common_dir, "fetch-quarantine").map_err(BoltError::policy)?;
    let real_objects = repo.common_dir.join("objects");
    let mut hooks_path = std::ffi::OsString::from("core.hooksPath=");
    hooks_path.push(dir.path());
    let before = all_refs(&repo)?;
    let mut shallow = ShallowGuard::capture(&repo.common_dir).map_err(BoltError::policy)?;
    // What a submodule fetches would not be verified.
    let options = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
    let flags = parse_fetch_flags(&args[..options]);
    let is_dry_run = flags.dry_run;
    let writes_fetch_head = flags.writes_fetch_head;
    let fetch_head_path = repo.git_dir.join("FETCH_HEAD");
    let before_fetch_head =
        if writes_fetch_head { read_regular_file(&fetch_head_path, MAX_SHALLOW_BYTES, "FETCH_HEAD").map_err(BoltError::policy)? } else { None };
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
        // Do not repack, prune, run maintenance, or write a commit-graph inside the quarantine directory.
        .args(["-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.writeCommitGraph=false"])
        .arg("fetch")
        .args(&args[..options])
        .arg("--no-recurse-submodules")
        .arg("--no-write-commit-graph")
        .arg("--no-auto-maintenance")
        .args(&args[options..])
        .status()
        .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;
    let preserve_with = |repo: &GitRepo, quarantine: &mut TempDir, shallow: &mut ShallowGuard, reason: String, should_forget: bool| {
        let mut msg = reason;
        if let Err(fe) = forget_fetch_head(repo, should_forget) {
            msg.push_str("; ");
            msg.push_str(&fe);
        }
        preserve_quarantine(quarantine, shallow, msg)
    };
    let resolve_should_forget = |changed_empty: bool, codes_empty: bool| -> Result<bool, String> {
        if !writes_fetch_head {
            return Ok(false);
        }
        if !status.success() && changed_empty && codes_empty {
            return Ok(!is_fetch_head_unchanged(&fetch_head_path, before_fetch_head.as_deref())?);
        }
        Ok(true)
    };

    repo.set_quarantine(Some(quarantine.path().to_path_buf()));
    if let Err(err) = repo.refresh_state() {
        return Err(match resolve_should_forget(true, true) {
            Ok(sf) => preserve_with(&repo, &mut quarantine, &mut shallow, err, sf),
            Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
        });
    }

    let codes_raw = match read_hook_channel(&results) {
        Ok(raw) => raw,
        Err(err) => {
            return Err(match resolve_should_forget(true, true) {
                Ok(sf) => preserve_with(&repo, &mut quarantine, &mut shallow, err, sf),
                Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
            });
        }
    };
    let codes: Vec<u8> = codes_raw.as_deref().unwrap_or_default().lines().map(|code| code.parse().unwrap_or(1)).collect();
    let accepted_txs = codes.iter().filter(|&&c| c == 0).count();
    let touched_path = results.with_file_name("touched");
    let touched_raw = match read_hook_channel(&touched_path) {
        Ok(raw) => raw,
        Err(err) => {
            return Err(match resolve_should_forget(true, codes.is_empty()) {
                Ok(sf) => preserve_with(&repo, &mut quarantine, &mut shallow, err, sf),
                Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
            });
        }
    };
    let touched = match parse_touched_journal(touched_raw.as_deref(), accepted_txs, &touched_path) {
        Ok(refs) => refs,
        Err(err) => {
            return Err(match resolve_should_forget(true, codes.is_empty()) {
                Ok(sf) => preserve_with(&repo, &mut quarantine, &mut shallow, err, sf),
                Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
            });
        }
    };
    let after = match all_refs(&repo) {
        Ok(refs) => refs,
        Err(err) => {
            return Err(match resolve_should_forget(true, codes.is_empty()) {
                Ok(sf) => preserve_with(&repo, &mut quarantine, &mut shallow, err.to_string(), sf),
                Err(fe) => preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")),
            });
        }
    };
    let changed: Vec<(String, GitOid)> = after.into_iter().filter(|(name, oid)| before.get(name) != Some(oid)).collect();
    let active_fetch_head = match resolve_should_forget(changed.is_empty(), codes.is_empty()) {
        Ok(active) => active,
        Err(err) => return Err(preserve_quarantine(&mut quarantine, &mut shallow, err)),
    };
    let forget = |repo: &GitRepo| forget_fetch_head(repo, active_fetch_head);
    // The gravest first, as in one report.
    if let Some(code) = [4, 2, 3].into_iter().find(|code| codes.contains(code)).or_else(|| codes.iter().any(|&code| code != 0).then_some(1)) {
        if is_dry_run {
            if !changed.is_empty()
                && let Err(err) = restore_refs(&repo, &changed, &touched, &before)
            {
                repo.set_quarantine(None);
                return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
            }
            repo.set_quarantine(None);
            if let Err(err) = shallow.restore() {
                return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
            }
            let _ = forget(&repo);
            return Ok(Fetched::Refused(code));
        }
        let settled = settle_refused_fetch(&mut repo, &changed, &touched, &before, &mut shallow, &mut quarantine);
        let forgot = forget(&repo);
        return match (settled, forgot) {
            (Ok(()), Ok(())) => Ok(Fetched::Refused(code)),
            (Ok(()), Err(fe)) => Err(preserve_quarantine(&mut quarantine, &mut shallow, fe)),
            (Err(se), Ok(())) => Err(se),
            (Err(se), Err(fe)) => Err(preserve_quarantine(&mut quarantine, &mut shallow, format!("{se}; {fe}"))),
        };
    }
    if is_dry_run {
        // Dry run must never import quarantined objects into `.git/objects` or claim verification.
        repo.set_quarantine(None);
        if let Err(err) = shallow.restore() {
            return Err(preserve_quarantine(&mut quarantine, &mut shallow, err));
        }
        repo.refresh_state().map_err(BoltError::policy)?;
        if !changed.is_empty() {
            // `git fetch --dry-run --tags` can create `refs/remotes/<remote>/HEAD` pointing at
            // an already-local branch; any ref pointing to an object missing from `.git/objects`
            // indicates a real ref mutation whose objects were only in quarantine — roll it back.
            let has_missing_target = changed.iter().any(|(_, oid)| repo.object_info(oid).is_err());
            if has_missing_target {
                let _ = restore_refs(&repo, &changed, &touched, &before);
                return Err(BoltError::policy(
                    "git-bolt fetch: refs changed during --dry-run to quarantined objects; rolled back refs and discarded quarantine",
                ));
            }
        }
        if !status.success() {
            return Err(BoltError::policy(format!("git fetch --dry-run failed ({status})")));
        }
        return Ok(Fetched::DryRun);
    }
    let in_fetch_head = if active_fetch_head {
        match fetched(&mut repo) {
            Ok(items) => items,
            Err(err) => {
                let settled = settle_refused_fetch(&mut repo, &changed, &touched, &before, &mut shallow, &mut quarantine);
                let forgot = forget(&repo);
                let mut err = match settled {
                    Ok(()) => err,
                    Err(settle_err) => err.with_note(settle_err.to_string()),
                };
                if let Err(fe) = forgot {
                    let kept = preserve_quarantine(&mut quarantine, &mut shallow, fe);
                    err = err.with_note(kept.to_string());
                }
                return Err(err);
            }
        }
    } else {
        Vec::new()
    };
    let update = |(refname, oid)| RefUpdate { refname, old_target: RefTarget::Delete, target: RefTarget::Object(oid) };
    let updates: Vec<RefUpdate> = changed.iter().cloned().chain(in_fetch_head).map(update).collect();
    if updates.is_empty() {
        if !status.success() {
            if !touched.is_empty()
                && let Err(err) = scrub_touched_reflogs(&repo, &touched, &[])
            {
                repo.set_quarantine(None);
                return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
            }
            repo.set_quarantine(None);
            if let Err(err) = shallow.restore() {
                return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
            }
            if let Err(fe) = forget(&repo) {
                return Err(preserve_quarantine(&mut quarantine, &mut shallow, fe));
            }
            return Err(BoltError::policy(format!("git fetch failed ({status})")));
        }
        let has_quarantined = quarantine_has_objects(quarantine.path()).map_err(BoltError::policy)?;
        repo.set_quarantine(None);
        if has_quarantined {
            if let Err(err) = shallow.restore() {
                return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
            }
            return Err(BoltError::policy(
                "git-bolt fetch: fetched objects cannot be verified because no refs changed and FETCH_HEAD was not written; quarantined objects were discarded (drop --no-write-fetch-head or fetch into a ref)",
            ));
        }
        shallow.commit();
        return Ok(Fetched::Verified { before_writing: true });
    }
    // The hook has just seen most of this, so it takes no time. What it did not see is only in FETCH_HEAD,
    // unless Git did not run the hook, for whatever reason.
    let before_writing = changed.is_empty() || !codes.is_empty();
    if let Err(e) = verify_fetched(&mut repo, &updates, verify_sig) {
        if !before_writing && !changed.is_empty() {
            repo.set_quarantine(None);
            // Git ignored the hook and already updated refs; keep the repository readable while reporting the failure.
            let mig = migrate_quarantine(quarantine.path(), &real_objects);
            let forgot = forget(&repo);
            let mut out = match mig {
                Ok(()) => {
                    shallow.commit();
                    e.with_note(already_written(&changed))
                }
                Err(mig_err) => {
                    shallow.commit();
                    let kept = quarantine.keep();
                    e.with_note(already_written(&changed))
                        .with_note(format!("could not move fetched objects out of {}; kept quarantine directory: {mig_err}", kept.display()))
                }
            };
            if let Err(fe) = forgot {
                out = out.with_note(fe);
            }
            return Err(out);
        }
        let settled = settle_refused_fetch(&mut repo, &changed, &touched, &before, &mut shallow, &mut quarantine);
        repo.set_quarantine(None);
        let forgot = forget(&repo);
        let mut out = match settled {
            Ok(()) => e,
            Err(err) => e.with_note(err.to_string()),
        };
        if let Err(fe) = forgot {
            let kept = preserve_quarantine(&mut quarantine, &mut shallow, fe);
            out = out.with_note(kept.to_string());
        }
        return Err(out);
    }
    if !status.success() && changed.is_empty() {
        if !touched.is_empty()
            && let Err(err) = scrub_touched_reflogs(&repo, &touched, &[])
        {
            repo.set_quarantine(None);
            return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
        }
        repo.set_quarantine(None);
        if let Err(err) = shallow.restore() {
            return Err(preserve_with(&repo, &mut quarantine, &mut shallow, err, active_fetch_head));
        }
        if let Err(fe) = forget(&repo) {
            return Err(preserve_quarantine(&mut quarantine, &mut shallow, fe));
        }
        return Err(BoltError::policy(format!("git fetch failed ({status}); what it did fetch was verified")));
    }
    let migrated = if writes_fetch_head {
        repo.set_quarantine(None);
        migrate_quarantine(quarantine.path(), &real_objects)
    } else {
        // Without FETCH_HEAD, only objects reachable from verified `changed` refs were checked;
        // migrate only those objects so any unreferenced `<oid>` fetched alongside stays discarded.
        let res = migrate_reachable(&repo, &changed, &before);
        repo.set_quarantine(None);
        res
    };
    if let Err(err) = migrated {
        repo.set_quarantine(Some(quarantine.path().to_path_buf()));
        if !changed.is_empty()
            && let Err(rb_err) = restore_refs(&repo, &changed, &touched, &before)
        {
            repo.set_quarantine(None);
            return Err(preserve_with(&repo, &mut quarantine, &mut shallow, format!("{err}; could not roll back updated refs ({rb_err})"), active_fetch_head));
        }
        if changed.is_empty()
            && !touched.is_empty()
            && let Err(rb_err) = scrub_touched_reflogs(&repo, &touched, &[])
        {
            repo.set_quarantine(None);
            return Err(preserve_with(&repo, &mut quarantine, &mut shallow, format!("{err}; could not scrub reflogs ({rb_err})"), active_fetch_head));
        }
        repo.set_quarantine(None);
        if let Err(sh_err) = shallow.restore() {
            return Err(preserve_with(&repo, &mut quarantine, &mut shallow, format!("{err}; could not restore .git/shallow ({sh_err})"), active_fetch_head));
        }
        if let Err(fe) = forget(&repo) {
            return Err(preserve_quarantine(&mut quarantine, &mut shallow, format!("{err}; {fe}")));
        }
        return Err(BoltError::policy(err));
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
    let entries = match fs::read_dir(quarantine) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("read quarantine {}: {e}", quarantine.display())),
    };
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
/// we never delete the only copy of objects referenced by un-rolled-back refs.
fn preserve_quarantine(quarantine: &mut TempDir, shallow: &mut ShallowGuard, reason: String) -> BoltError {
    shallow.commit();
    let kept = quarantine.keep();
    BoltError::policy(format!("{reason}; kept fetch quarantine at {} for recovery", kept.display()))
}

/// Settles a refused fetch cleanly before the quarantine directory is dropped:
/// - If `.git/shallow` changed, rolls back any earlier-transaction `changed` refs and restores `.git/shallow`.
/// - Otherwise, migrates only objects reachable from `changed` refs into `.git/objects` (rolling back `changed`
///   if selective migration fails).
/// - If recovery itself fails, preserves the quarantine directory and `.git/shallow` rather than discarding
///   the only copy of objects needed by surviving refs.
fn settle_refused_fetch(
    repo: &mut GitRepo,
    changed: &[(String, GitOid)],
    touched: &[String],
    before: &BTreeMap<String, GitOid>,
    shallow: &mut ShallowGuard,
    quarantine: &mut TempDir,
) -> Result<(), BoltError> {
    let shallow_changed = match shallow.changed() {
        Ok(c) => c,
        Err(err) => {
            repo.set_quarantine(None);
            return Err(preserve_quarantine(quarantine, shallow, err));
        }
    };
    if shallow_changed {
        if !changed.is_empty() {
            if let Err(err) = restore_refs(repo, changed, touched, before) {
                repo.set_quarantine(None);
                return Err(preserve_quarantine(quarantine, shallow, err));
            }
        } else if !touched.is_empty() {
            if let Err(err) = scrub_touched_reflogs(repo, touched, &[]) {
                repo.set_quarantine(None);
                return Err(preserve_quarantine(quarantine, shallow, err));
            }
        }
        repo.set_quarantine(None);
        if let Err(err) = shallow.restore() {
            return Err(preserve_quarantine(quarantine, shallow, err));
        }
    } else {
        if !changed.is_empty() {
            // An earlier transaction already accepted and committed these refs; copy only their
            // verified reachable objects into `.git/objects`, leaving rejected objects in quarantine.
            if let Err(err) = migrate_reachable(repo, changed, before) {
                if let Err(rb_err) = restore_refs(repo, changed, touched, before) {
                    repo.set_quarantine(None);
                    return Err(preserve_quarantine(quarantine, shallow, format!("{err}; could not roll back updated refs ({rb_err})")));
                }
                repo.set_quarantine(None);
                shallow.commit();
                return Err(BoltError::policy(err));
            }
        }
        if !changed.is_empty() || !touched.is_empty() {
            let symrefs = match symbolic_refs(repo) {
                Ok(s) => s,
                Err(err) => {
                    repo.set_quarantine(None);
                    return Err(preserve_quarantine(quarantine, shallow, err));
                }
            };
            let mut refs_to_scrub: Vec<String> = touched.to_vec();
            refs_to_scrub.extend(changed.iter().filter(|(n, _)| !symrefs.contains(n)).map(|(n, _)| n.clone()));
            if let Err(err) = scrub_touched_reflogs(repo, &refs_to_scrub, &[]) {
                repo.set_quarantine(None);
                return Err(preserve_quarantine(quarantine, shallow, err));
            }
        }
        repo.set_quarantine(None);
        shallow.commit();
    }
    Ok(())
}

/// Returns all symbolic refs under `refs/` (such as `refs/remotes/origin/HEAD`) so ref rollback
/// never emits duplicate dereferenced updates alongside their target branch.
fn symbolic_refs(repo: &GitRepo) -> Result<std::collections::BTreeSet<String>, String> {
    let out = repo.cmd().args(["for-each-ref", "--format=%(refname)%09%(symref)"]).output().map_err(|e| format!("run git for-each-ref: {e}"))?;
    if !out.status.success() {
        return Err(format!("list symbolic refs: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| "git for-each-ref output is not UTF-8")?;
    let mut syms = std::collections::BTreeSet::new();
    for line in text.lines() {
        if let Some((name, target)) = line.split_once('\t')
            && !target.is_empty()
        {
            syms.insert(name.to_owned());
        }
    }
    Ok(syms)
}

/// Returns the target branch if `HEAD` is a symbolic ref, `Ok(None)` if detached, or `Err` on Git failure.
fn symbolic_ref_head(repo: &GitRepo) -> Result<Option<String>, String> {
    let out = repo.cmd().args(["symbolic-ref", "-q", "HEAD"]).output().map_err(|e| format!("run git symbolic-ref HEAD: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())),
        Some(1) => Ok(None),
        _ => Err(format!("inspect HEAD: {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}

/// Returns whether `<refname>` has a reflog, propagating any Git execution or repository error.
fn reflog_exists(repo: &GitRepo, refname: &str) -> Result<bool, String> {
    let out = repo.cmd().args(["reflog", "exists", refname]).output().map_err(|e| format!("run git reflog exists {refname}: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(format!("check reflog for {refname}: {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}

/// One physical `files`-backend reflog record in `@{0}, @{1}, ...` (newest-first) order,
/// independent of object type (commits, blobs, trees, and annotated tags alike).
#[derive(Debug)]
struct ReflogRecord {
    old_oid: String,
    new_oid: String,
    msg: String,
}

/// Resolves the `files`-backend reflog path for `refname` without trusting unsafe path components.
fn files_reflog_path(repo: &GitRepo, refname: &str) -> Result<PathBuf, String> {
    if refname == "HEAD" {
        return Ok(repo.git_dir.join("logs").join("HEAD"));
    }
    let mut path = repo.common_dir.join("logs");
    for comp in Path::new(refname).components() {
        match comp {
            std::path::Component::Normal(part) => path.push(part),
            _ => return Err(format!("unsafe refname for reflog path: {refname}")),
        }
    }
    Ok(path)
}

/// Reads all physical reflog records of `refname` in exact `@{0}, @{1}, ...` order from the `files`
/// reflog file (all object types, both `old_oid` and `new_oid`, plus exact message). Fails closed
/// on non-`files` ref storage (e.g. `reftable`) so callers preserve quarantine rather than trusting
/// a partial enumeration that cannot verify both `old_oid` and `new_oid` endpoints.
fn read_physical_reflog(repo: &GitRepo, refname: &str) -> Result<Vec<ReflogRecord>, String> {
    let path = files_reflog_path(repo, refname)?;
    let Some(raw) = read_regular_file(&path, MAX_SHALLOW_BYTES, "reflog")? else {
        return Err(format!("cannot verify both physical reflog endpoints for {refname} without files-backend log {}", path.display()));
    };
    let text = String::from_utf8(raw).map_err(|_| format!("reflog {} is not UTF-8", path.display()))?;
    let mut records = Vec::new();
    for line in text.lines().rev() {
        if line.is_empty() {
            continue;
        }
        let (meta, msg) = line.split_once('\t').map_or((line, ""), |(m, s)| (m, s));
        let mut parts = meta.split_whitespace();
        let old_oid = parts.next().ok_or_else(|| format!("malformed reflog line in {}", path.display()))?;
        let new_oid = parts.next().ok_or_else(|| format!("malformed reflog line in {}", path.display()))?;
        records.push(ReflogRecord { old_oid: old_oid.to_owned(), new_oid: new_oid.to_owned(), msg: msg.to_owned() });
    }
    Ok(records)
}

/// Runs `git cat-file --batch-check` with fallible scoped stdin streaming (never deadlocks or panics).
fn run_batch_check(cmd: &mut std::process::Command, queries: &[&str]) -> Result<Vec<String>, String> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = String::new();
    for q in queries {
        input.push_str(q);
        input.push('\n');
    }
    let mut child =
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("spawn git cat-file --batch-check: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("git cat-file has no stdin")?;
    let (write_res, out) = std::thread::scope(|scope| {
        let writer = match std::thread::Builder::new().spawn_scoped(scope, move || {
            let res = stdin.write_all(input.as_bytes());
            drop(stdin);
            res
        }) {
            Ok(handle) => handle,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("spawn git cat-file stdin writer: {e}"));
            }
        };
        let out = child.wait_with_output().map_err(|e| format!("wait git cat-file --batch-check: {e}"));
        let write_res = writer.join().map_err(|_| "git cat-file stdin writer panicked".to_owned())?;
        Ok((write_res, out?))
    })?;
    if !out.status.success() {
        return Err(format!("git cat-file --batch-check failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    write_res.map_err(|e| format!("write git cat-file --batch-check: {e}"))?;
    let lines: Vec<String> =
        std::str::from_utf8(&out.stdout).map_err(|_| "git cat-file --batch-check output is not UTF-8")?.lines().map(str::to_owned).collect();
    if lines.len() != queries.len() {
        return Err(format!("git cat-file --batch-check returned {} lines for {} queries", lines.len(), queries.len()));
    }
    Ok(lines)
}

/// Returns a `Vec<bool>` indicating whether each OID in `oids` exists in the repository's permanent
/// `.git/objects` store (without quarantine) using a single deadlock-free `git cat-file --batch-check` call.
fn oids_in_real_objects(repo: &GitRepo, oids: &[&str]) -> Result<Vec<bool>, String> {
    let mut cmd = scrubbed_git_cmd(&repo.real_git, Some(&repo.git_dir));
    cmd.args(["cat-file", "--batch-check"]);
    let lines = run_batch_check(&mut cmd, oids)?;
    Ok(lines.into_iter().map(|line| !line.ends_with(" missing")).collect())
}

fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

fn delete_reflog_entry(repo: &GitRepo, refname: &str, index: usize) -> Result<(), String> {
    let spec = format!("{refname}@{{{index}}}");
    let out = repo.cmd().args(["reflog", "delete", "--rewrite", &spec]).output().map_err(|e| format!("run git reflog delete {spec}: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("scrub reflog {spec}: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

/// Removes quarantine-only physical reflog records (`quarantine \ real_objects`) and reconciles the
/// verified rollback record (`ROLLBACK_REFLOG_MSG`) across all object types (commits, blobs, trees,
/// annotated tags). Fails closed on non-`files` ref storage (preserving quarantine) rather than
/// claiming an unverified reflog invariant.
fn scrub_reflog(repo: &GitRepo, refname: &str, expected_rollback_oid: Option<&str>) -> Result<(), String> {
    if !reflog_exists(repo, refname)? {
        return Ok(());
    }
    let records = read_physical_reflog(repo, refname)?;
    let start = if let Some(old_hex) = expected_rollback_oid {
        match records.first() {
            Some(rec) if rec.new_oid == old_hex && rec.msg == ROLLBACK_REFLOG_MSG => 1,
            other => {
                return Err(format!("unexpected top reflog entry on {refname} after rollback: {other:?}"));
            }
        }
    } else {
        0
    };
    if records.len() > start {
        let oids: Vec<&str> = records[start..].iter().map(|r| r.new_oid.as_str()).collect();
        let in_real = oids_in_real_objects(repo, &oids)?;
        for (offset, present) in in_real.into_iter().enumerate().rev() {
            if !present {
                delete_reflog_entry(repo, refname, start + offset)?;
            }
        }
    }
    if let Some(old_hex) = expected_rollback_oid {
        let remaining = read_physical_reflog(repo, refname)?;
        if remaining.get(1).is_none_or(|r| r.new_oid == old_hex) {
            delete_reflog_entry(repo, refname, 0)?;
        }
    }
    // Final invariant check: no surviving physical reflog record may still reference any non-zero
    // `old_oid` or `new_oid` absent from permanent `.git/objects`.
    let surviving = read_physical_reflog(repo, refname)?;
    let mut check_oids: Vec<&str> = Vec::new();
    for rec in &surviving {
        if !is_zero_oid(&rec.new_oid) {
            check_oids.push(rec.new_oid.as_str());
        }
        if !is_zero_oid(&rec.old_oid) {
            check_oids.push(rec.old_oid.as_str());
        }
    }
    if oids_in_real_objects(repo, &check_oids)?.into_iter().any(|present| !present) {
        return Err(format!("reflog for {refname} still references an object outside permanent .git/objects"));
    }
    Ok(())
}

/// Scrubs quarantine-only entries from an unborn `HEAD` reflog (`git reflog delete` refuses to edit
/// an unborn `HEAD`, even though `update-ref delete` left `q_oid -> 0000...` in `logs/HEAD`).
fn scrub_unborn_head_reflog(repo: &GitRepo) -> Result<(), String> {
    if !reflog_exists(repo, "HEAD")? {
        return Ok(());
    }
    let path = files_reflog_path(repo, "HEAD")?;
    let Some(raw) = read_regular_file(&path, MAX_SHALLOW_BYTES, "HEAD reflog")? else {
        return Err("cannot scrub unborn HEAD reflog on non-files ref backend".to_owned());
    };
    let text = String::from_utf8(raw).map_err(|_| format!("reflog {} is not UTF-8", path.display()))?;
    let mut lines: Vec<&str> = Vec::new();
    let mut oids: Vec<&str> = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let meta = line.split_once('\t').map_or(line, |(m, _)| m);
        let mut parts = meta.split_whitespace();
        let old_oid = parts.next().ok_or_else(|| format!("malformed reflog line in {}", path.display()))?;
        let new_oid = parts.next().ok_or_else(|| format!("malformed reflog line in {}", path.display()))?;
        let start = oids.len();
        if !is_zero_oid(old_oid) {
            oids.push(old_oid);
        }
        if !is_zero_oid(new_oid) {
            oids.push(new_oid);
        }
        spans.push((start, oids.len()));
        lines.push(line);
    }
    let present = oids_in_real_objects(repo, &oids)?;
    let mut kept = String::new();
    for (line, (start, end)) in lines.into_iter().zip(spans) {
        if present[start..end].iter().all(|&ok| ok) {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    refuse_symlink(&path)?;
    if kept.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = sync_dir(parent);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove {}: {e}", path.display())),
        }
    } else {
        write_whole(&path, Some(&repo.common_dir), Durable::Yes, |out| out.write_all(kept.as_bytes()).map_err(|e| format!("write {}: {e}", path.display())))?;
    }
    Ok(())
}

/// Scrubs quarantine-only reflog entries from refs accepted during the fetch that ended at their
/// pre-fetch OID (net-zero updates such as `A -> Q1 -> A`), plus `HEAD` if symbolic to one of them.
fn scrub_touched_reflogs(repo: &GitRepo, touched: &[String], skip: &[&str]) -> Result<(), String> {
    let head_target = symbolic_ref_head(repo)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut scrub_head = false;
    for name in touched {
        if skip.contains(&name.as_str()) || !seen.insert(name.as_str()) {
            continue;
        }
        scrub_reflog(repo, name, None)?;
        if head_target.as_deref() == Some(name.as_str()) {
            scrub_head = true;
        }
    }
    if scrub_head {
        scrub_reflog(repo, "HEAD", None)?;
    }
    Ok(())
}

/// Rolls back refs updated during `git fetch` if moving verified objects out of quarantine fails
/// or a refused fetch mutated `.git/shallow`, so no ref or reflog entry points at dropped objects.
fn restore_refs(repo: &GitRepo, changed: &[(String, GitOid)], touched: &[String], before: &BTreeMap<String, GitOid>) -> Result<(), String> {
    let head_target = symbolic_ref_head(repo)?;
    let symrefs = symbolic_refs(repo)?;
    let mut updated_logs: Vec<(&str, String)> = Vec::new();
    let mut head_old_hex: Option<String> = None;
    let mut scrub_unborn_head = false;
    let mut handled: Vec<&str> = Vec::new();
    let mut script = Vec::new();
    for (name, new_oid) in changed {
        if symrefs.contains(name) {
            continue;
        }
        handled.push(name.as_str());
        match before.get(name) {
            Some(old_oid) => {
                let old_hex = old_oid.to_hex();
                if head_target.as_deref() == Some(name.as_str()) {
                    head_old_hex = Some(old_hex.clone());
                }
                updated_logs.push((name.as_str(), old_hex.clone()));
                let _ = write!(script, "update {name}\0{old_hex}\0{}\0", new_oid.to_hex());
            }
            None => {
                if head_target.as_deref() == Some(name.as_str()) {
                    scrub_unborn_head = true;
                }
                let _ = write!(script, "delete {name}\0{}\0", new_oid.to_hex());
            }
        }
    }
    if !script.is_empty() {
        let out = repo.run_output_with_input(["-c", "core.hooksPath=", "update-ref", "--no-deref", "-m", ROLLBACK_REFLOG_MSG, "--stdin", "-z"], &script)?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
        }
    }
    for (name, old_hex) in &updated_logs {
        scrub_reflog(repo, name, Some(old_hex))?;
    }
    if let Some(old_hex) = &head_old_hex {
        scrub_reflog(repo, "HEAD", Some(old_hex))?;
    } else if scrub_unborn_head {
        scrub_unborn_head_reflog(repo)?;
    }
    scrub_touched_reflogs(repo, touched, &handled)?;
    Ok(())
}

fn migrate_file(from: &Path, to: &Path) -> Result<(), String> {
    match fs::hard_link(from, to) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // `copies::find_unequal` already confirmed equal copies under any shared ID; keep destination intact.
        }
        Err(_) => {
            if !to.try_exists().map_err(|e| format!("check {}: {e}", to.display()))? {
                fs::rename(from, to).map_err(|e| format!("move {} to {}: {e}", from.display(), to.display()))?;
                return Ok(());
            }
        }
    }
    let _ = fs::remove_file(from);
    Ok(())
}

/// Moves verified objects from `quarantine` into `real_objects`, publishing pack `.idx` files last.
fn migrate_quarantine(quarantine: &Path, real_objects: &Path) -> Result<(), String> {
    let entries = match fs::read_dir(quarantine) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read quarantine {}: {e}", quarantine.display())),
    };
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

/// Streams only objects reachable from already-committed `changed` refs (excluding `before` refs)
/// from quarantine directly into `.git/objects` via `pack-objects | unpack-objects` (no full pack in RAM).
fn migrate_reachable(repo: &GitRepo, changed: &[(String, GitOid)], before: &BTreeMap<String, GitOid>) -> Result<(), String> {
    let mut revs = String::new();
    for (_, oid) in changed {
        revs.push_str(&oid.to_hex());
        revs.push('\n');
    }
    for oid in before.values() {
        revs.push('^');
        revs.push_str(&oid.to_hex());
        revs.push('\n');
    }
    let mut pack = repo
        .cmd()
        .args(["pack-objects", "--revs", "--stdout", "-q"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn git pack-objects: {e}"))?;
    let mut pack_in = pack.stdin.take().ok_or("git pack-objects has no stdin")?;
    let pack_out = pack.stdout.take().ok_or("git pack-objects has no stdout")?;
    let pack_err = keep_beginning(pack.stderr.take().ok_or("git pack-objects has no stderr")?);

    let mut unpack = scrubbed_git_cmd(&repo.real_git, Some(&repo.git_dir))
        .args(["unpack-objects", "-q"])
        .stdin(Stdio::from(pack_out))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn git unpack-objects: {e}"))?;
    let unpack_err = keep_beginning(unpack.stderr.take().ok_or("git unpack-objects has no stderr")?);

    let write_res = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let res = pack_in.write_all(revs.as_bytes());
            drop(pack_in);
            res
        });
        let unpack_status = unpack.wait();
        let pack_status = pack.wait();
        let write_err = writer.join().map_err(|_| io::Error::other("pack-objects stdin writer panicked"))?;
        Ok::<_, io::Error>((write_err, pack_status?, unpack_status?))
    })
    .map_err(|e| format!("stream verified objects: {e}"))?;
    let (write_err, pack_status, unpack_status) = write_res;
    let pack_stderr = pack_err.join().unwrap_or_default();
    let unpack_stderr = unpack_err.join().unwrap_or_default();
    if !pack_status.success() {
        return Err(format!("pack verified objects: {}", String::from_utf8_lossy(&pack_stderr).trim()));
    }
    if let Err(e) = write_err {
        return Err(format!("write pack-objects revisions: {e}"));
    }
    if !unpack_status.success() {
        return Err(format!("unpack verified objects: {}", String::from_utf8_lossy(&unpack_stderr).trim()));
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

        // 1. Existing `.git/shallow` modified or deleted -> restored on restore() / Drop.
        let orig = b"0123456789abcdef0123456789abcdef01234567\n";
        fs::write(&shallow, orig).unwrap();
        {
            let mut guard = ShallowGuard::capture(&common).unwrap();
            assert!(!guard.changed().unwrap());
            fs::write(&shallow, b"fedcba9876543210fedcba9876543210fedcba98\n").unwrap();
            assert!(guard.changed().unwrap());
            guard.restore().unwrap();
            assert_eq!(fs::read(&shallow).unwrap(), orig);
        }
        {
            let _guard = ShallowGuard::capture(&common).unwrap();
            fs::remove_file(&shallow).unwrap();
        }
        assert_eq!(fs::read(&shallow).unwrap(), orig);

        // 2. Commit disarms Drop so legitimate `--unshallow` removal stays.
        {
            let mut guard = ShallowGuard::capture(&common).unwrap();
            fs::remove_file(&shallow).unwrap();
            guard.commit();
        }
        assert!(!shallow.exists());

        // 3. Previously absent `.git/shallow` created (e.g. refused `--depth=1`) -> removed.
        {
            let mut guard = ShallowGuard::capture(&common).unwrap();
            fs::write(&shallow, orig).unwrap();
            assert!(guard.changed().unwrap());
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
    fn settle_refused_fetch_rolls_back_changed_refs_when_shallow_changed() {
        let base = TempDir::create("settle-shallow-unit").unwrap();
        let dir = base.path().join("repo");
        fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q"]);
        fs::write(dir.join("f"), "one\n").unwrap();
        git(&["add", "f"]);
        git(&["commit", "-qm", "one"]);
        let old_hex = git(&["rev-parse", "HEAD"]);
        // Create an unrelated unreachable commit in the reflog (`git reset --hard HEAD~1`) to prove
        // surgical rollback preserves the user's legitimate reflog recovery history.
        fs::write(dir.join("f"), "two-reset\n").unwrap();
        git(&["add", "f"]);
        git(&["commit", "-qm", "two-reset"]);
        let unreachable_hex = git(&["rev-parse", "HEAD"]);
        git(&["reset", "-q", "--hard", "HEAD~1"]);

        let main_ref = git(&["symbolic-ref", "HEAD"]);
        let common = dir.join(".git");
        let shallow_path = common.join("shallow");
        fs::write(&shallow_path, format!("{old_hex}\n")).unwrap();
        let before_main_log_bytes = fs::read(common.join("logs").join(&main_ref)).unwrap();
        let before_head_log_bytes = fs::read(common.join("logs/HEAD")).unwrap();
        assert!(String::from_utf8_lossy(&before_main_log_bytes).contains(&unreachable_hex));

        let mut repo = GitRepo::open(Some(&dir)).unwrap();
        let before = all_refs(&repo).unwrap();
        let mut shallow = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut quarantine = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(quarantine.path().to_path_buf()));

        // 1. Two consecutive quarantined commits (`old -> q1 -> q2`) on `main` (updating both branch & HEAD),
        //    plus a newly created remote ref, while `.git/shallow` is removed -> byte-for-byte pre-fetch reflog restoration.
        let tree = git(&["rev-parse", &format!("{old_hex}^{{tree}}")]);
        let make_q_commit = |r: &GitRepo, parent: &str, msg: &str| {
            let out = r.cmd().args(["-c", "user.name=t", "-c", "user.email=t@t", "commit-tree", &tree, "-p", parent, "-m", msg]).output().unwrap();
            assert!(out.status.success(), "commit-tree failed: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let q1 = make_q_commit(&repo, &old_hex, "q1");
        let q2 = make_q_commit(&repo, &q1, "q2");
        let upd = |r: &GitRepo, refname: &str, new_v: &str, old_v: &str| {
            let out = r.cmd().args(["-c", "user.name=t", "-c", "user.email=t@t", "update-ref", "-m", "fetch: sim", refname, new_v, old_v]).output().unwrap();
            assert!(out.status.success(), "update-ref failed: {}", String::from_utf8_lossy(&out.stderr));
        };
        upd(&repo, &main_ref, &q1, &old_hex);
        upd(&repo, &main_ref, &q2, &q1);
        upd(&repo, "refs/remotes/origin/extra", &q2, "0000000000000000000000000000000000000000");
        fs::remove_file(&shallow_path).unwrap();

        let q2_oid = GitOid::from_hex(&q2, repo.object_format).unwrap();
        let changed = vec![(main_ref.clone(), q2_oid), ("refs/remotes/origin/extra".to_owned(), q2_oid)];
        settle_refused_fetch(&mut repo, &changed, &[], &before, &mut shallow, &mut quarantine).unwrap();
        drop(quarantine);

        assert_eq!(fs::read_to_string(&shallow_path).unwrap().trim(), old_hex);
        assert_eq!(git(&["rev-parse", &main_ref]), old_hex);
        assert!(!common.join("refs/remotes/origin/extra").exists());
        assert_eq!(fs::read(common.join("logs").join(&main_ref)).unwrap(), before_main_log_bytes, "main reflog bytes must match pre-fetch exactly");
        assert_eq!(fs::read(common.join("logs/HEAD")).unwrap(), before_head_log_bytes, "HEAD reflog bytes must match pre-fetch exactly");
        git(&["fsck", "--strict"]);

        // 2. Mixed permanent/quarantined (`old -> qm -> unreachable_hex`) & net-zero (`old -> qz -> old`)
        //    updates leave zero references to discarded quarantine objects AND keep the reflog tip
        //    consistent with the restored ref (`old_hex`) on both branch and HEAD reflogs.
        let mut sh_mix = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut q_mix = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(q_mix.path().to_path_buf()));
        let qm = make_q_commit(&repo, &old_hex, "qm");
        upd(&repo, &main_ref, &qm, &old_hex);
        upd(&repo, &main_ref, &unreachable_hex, &qm);
        fs::remove_file(&shallow_path).unwrap();
        let unreach_oid = GitOid::from_hex(&unreachable_hex, repo.object_format).unwrap();
        settle_refused_fetch(&mut repo, &[(main_ref.clone(), unreach_oid)], &[], &before, &mut sh_mix, &mut q_mix).unwrap();
        drop(q_mix);
        assert_eq!(git(&["rev-parse", &format!("{main_ref}@{{0}}")]), old_hex, "mixed rollback branch reflog tip must match restored ref");
        assert_eq!(git(&["rev-parse", "HEAD@{0}"]), old_hex, "mixed rollback HEAD reflog tip must match restored ref");
        assert!(!String::from_utf8_lossy(&fs::read(common.join("logs").join(&main_ref)).unwrap()).contains(&qm));
        assert!(!String::from_utf8_lossy(&fs::read(common.join("logs/HEAD")).unwrap()).contains(&qm));
        git(&["fsck", "--strict"]);

        let mut sh_zero = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut q_zero = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(q_zero.path().to_path_buf()));
        let qz = make_q_commit(&repo, &old_hex, "qz");
        upd(&repo, &main_ref, &qz, &old_hex);
        upd(&repo, &main_ref, &old_hex, &qz);
        fs::remove_file(&shallow_path).unwrap();
        settle_refused_fetch(&mut repo, &[], &[main_ref.clone()], &before, &mut sh_zero, &mut q_zero).unwrap();
        drop(q_zero);
        assert!(!String::from_utf8_lossy(&fs::read(common.join("logs").join(&main_ref)).unwrap()).contains(&qz));
        assert!(!String::from_utf8_lossy(&fs::read(common.join("logs/HEAD")).unwrap()).contains(&qz));
        git(&["fsck", "--strict"]);

        // 2b. Successful selective migration (`shallow` unchanged) with an intermediate quarantined commit
        //     (`old -> qi -> unreachable_hex`, where `unreachable_hex` is already permanent and does not
        //     reach `qi`) must still scrub `qi` from the changed ref's and HEAD's reflogs — even if
        //     `touched` is empty!
        let mut sh_sel = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut q_sel = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(q_sel.path().to_path_buf()));
        let qi = make_q_commit(&repo, &old_hex, "qi");
        upd(&repo, &main_ref, &qi, &old_hex);
        upd(&repo, &main_ref, &unreachable_hex, &qi);
        settle_refused_fetch(&mut repo, &[(main_ref.clone(), unreach_oid)], &[], &before, &mut sh_sel, &mut q_sel).unwrap();
        drop(q_sel);
        assert!(!String::from_utf8_lossy(&fs::read(common.join("logs").join(&main_ref)).unwrap()).contains(&qi));
        assert!(!String::from_utf8_lossy(&fs::read(common.join("logs/HEAD")).unwrap()).contains(&qi));
        git(&["fsck", "--strict"]);
        // Restore `main_ref` back to `old_hex` for subsequent sub-checks.
        git(&["reset", "-q", "--hard", &old_hex]);

        // 2c. Large batch-check input (> 64 KiB pipe buffer, 2,000 OIDs) completes without pipe deadlock.
        let many_oids: Vec<&str> = std::iter::repeat_n(old_hex.as_str(), 2000).collect();
        let batch_res = oids_in_real_objects(&repo, &many_oids).unwrap();
        assert_eq!(batch_res.len(), 2000);
        assert!(batch_res.iter().all(|&ok| ok));

        // 3. Existing empty reflog (`A -> Q1` then rollback) succeeds without false error.
        git(&["branch", "emptylog", &old_hex]);
        fs::write(common.join("logs/refs/heads/emptylog"), b"").unwrap();
        let before_empty = all_refs(&repo).unwrap();
        let mut sh_empty = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut q_empty = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(q_empty.path().to_path_buf()));
        let qe = make_q_commit(&repo, &old_hex, "qe");
        upd(&repo, "refs/heads/emptylog", &qe, &old_hex);
        fs::remove_file(&shallow_path).unwrap();
        let qe_oid = GitOid::from_hex(&qe, repo.object_format).unwrap();
        let head_before_noncurrent = fs::read(common.join("logs/HEAD")).unwrap();
        settle_refused_fetch(&mut repo, &[("refs/heads/emptylog".to_owned(), qe_oid)], &[], &before_empty, &mut sh_empty, &mut q_empty).unwrap();
        drop(q_empty);
        assert_eq!(fs::read(common.join("logs/HEAD")).unwrap(), head_before_noncurrent, "attached HEAD must not change on non-current branch rollback");
        assert!(fs::read(common.join("logs/refs/heads/emptylog")).unwrap().is_empty());
        git(&["fsck", "--strict"]);

        // 4. Unexpected top reflog entry fails closed (never deletes unverified entries).
        assert!(scrub_reflog(&repo, &main_ref, Some(&old_hex)).is_err());

        // 4b. Non-commit physical reflog records (blob, tree, annotated tag over permanent commit)
        //     are enumerated and scrubbed accurately on physical `@{i}` indices.
        let mut q_noncommit = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(q_noncommit.path().to_path_buf()));
        let make_q_blob = |r: &GitRepo, data: &str| {
            let mut c = r.cmd().args(["hash-object", "-w", "--stdin"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
            c.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
            let o = c.wait_with_output().unwrap();
            assert!(o.status.success());
            String::from_utf8(o.stdout).unwrap().trim().to_owned()
        };
        let q_blob = make_q_blob(&repo, "quarantined-blob\n");
        let q_tree = {
            let out = repo.run_output_with_input(["mktree"], format!("100644 blob {q_blob}\tf.txt\n").as_bytes()).unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let q_tag = {
            let tag_obj = format!("object {old_hex}\ntype commit\ntag v-qtag\ntagger t <t@t> 1700000000 +0000\n\nqtag\n");
            let out = repo.run_output_with_input(["mktag"], tag_obj.as_bytes()).unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let out = repo
            .cmd()
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "update-ref", "--create-reflog", "-m", "base", "refs/custom/nc", &old_hex])
            .output()
            .unwrap();
        assert!(out.status.success());
        let before_nc_bytes = fs::read(common.join("logs/refs/custom/nc")).unwrap();
        upd(&repo, "refs/custom/nc", &q_blob, &old_hex);
        upd(&repo, "refs/custom/nc", &q_tree, &q_blob);
        upd(&repo, "refs/custom/nc", &q_tag, &q_tree);
        upd(&repo, "refs/custom/nc", &old_hex, &q_tag);
        let before_nc = all_refs(&repo).unwrap();
        let mut sh_nc = ShallowGuard::capture(&repo.common_dir).unwrap();
        settle_refused_fetch(&mut repo, &[], &["refs/custom/nc".to_owned()], &before_nc, &mut sh_nc, &mut q_noncommit).unwrap();
        drop(q_noncommit);
        let after_nc = fs::read_to_string(common.join("logs/refs/custom/nc")).unwrap();
        assert!(!after_nc.contains(&q_blob) && !after_nc.contains(&q_tree) && !after_nc.contains(&q_tag));
        assert!(after_nc.starts_with(std::str::from_utf8(&before_nc_bytes).unwrap()));
        git(&["fsck", "--strict"]);

        // 4c. Initially unborn attached branch created with a quarantined commit: rollback deletes
        //     the branch, leaves HEAD symbolic unborn, and leaves zero discarded OIDs in HEAD reflog.
        let unborn_dir = base.path().join("unborn");
        fs::create_dir_all(&unborn_dir).unwrap();
        let ugit = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&unborn_dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(["-c", "user.name=t", "-c", "user.email=t@t"])
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "unborn git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        ugit(&["init", "-q"]);
        let unborn_head_ref = ugit(&["symbolic-ref", "HEAD"]);
        let mut urepo = GitRepo::open(Some(&unborn_dir)).unwrap();
        let ubefore = all_refs(&urepo).unwrap();
        let mut ush = ShallowGuard::capture(&urepo.common_dir).unwrap();
        let mut uq = TempDir::create_in(&urepo.common_dir, "fetch-quarantine").unwrap();
        urepo.set_quarantine(Some(uq.path().to_path_buf()));
        let empty_tree = {
            let out = urepo.run_output_with_input(["mktree"], b"").unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let uq_commit = {
            let out = urepo.cmd().args(["-c", "user.name=t", "-c", "user.email=t@t", "commit-tree", &empty_tree, "-m", "unborn-q"]).output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        let out = urepo
            .cmd()
            .args(["-c", "user.name=t", "-c", "user.email=t@t", "update-ref", "-m", "fetch: unborn", &unborn_head_ref, &uq_commit])
            .output()
            .unwrap();
        assert!(out.status.success());
        fs::write(urepo.common_dir.join("shallow"), format!("{uq_commit}\n")).unwrap();
        let uq_oid = GitOid::from_hex(&uq_commit, urepo.object_format).unwrap();
        settle_refused_fetch(&mut urepo, &[(unborn_head_ref.clone(), uq_oid)], &[], &ubefore, &mut ush, &mut uq).unwrap();
        drop(uq);
        assert!(!urepo.common_dir.join("shallow").exists());
        assert_eq!(ugit(&["symbolic-ref", "HEAD"]), unborn_head_ref);
        assert!(!urepo.common_dir.join(&unborn_head_ref).exists());
        let uhead_log = fs::read_to_string(urepo.git_dir.join("logs/HEAD")).unwrap_or_default();
        assert!(!uhead_log.contains(&uq_commit), "unborn HEAD reflog must not keep discarded OID");
        ugit(&["fsck", "--strict"]);

        // 4d. Option parsing (`-n` is `--no-tags`, NOT `--dry-run`) & hook channel error discrimination.
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(parse_fetch_flags(&s(&["-n", "origin"])).writes_fetch_head);
        assert!(!parse_fetch_flags(&s(&["--dry-run", "origin"])).writes_fetch_head);
        assert!(!parse_fetch_flags(&s(&["--dry", "origin"])).writes_fetch_head);
        assert!(parse_fetch_flags(&s(&["--dry-run", "--no-dry-run", "origin"])).writes_fetch_head);
        assert!(!parse_fetch_flags(&s(&["-n", "--no-write-fetch-head", "origin"])).writes_fetch_head);
        assert!(read_hook_channel(&base.path().join("absent")).unwrap().is_none());
        let bad_utf8 = base.path().join("bad-utf8");
        fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert!(read_hook_channel(&bad_utf8).is_err());

        // 4e. Length-framed touched journal rejects missing, empty, truncated, or count-mismatched records,
        //     and post-fetch `is_fetch_head_unchanged` propagates read errors rather than returning `Ok(false)`.
        let tp = Path::new("touched");
        assert!(parse_touched_journal(None, 0, tp).unwrap().is_empty());
        assert!(parse_touched_journal(None, 1, tp).is_err());
        assert!(parse_touched_journal(Some(""), 1, tp).is_err());
        assert!(parse_touched_journal(Some("1\trefs/heads/a\n"), 2, tp).is_err());
        assert!(parse_touched_journal(Some("2\trefs/heads/a\n"), 1, tp).is_err());
        assert!(parse_touched_journal(Some("1\trefs/heads/a"), 1, tp).is_err());
        assert_eq!(parse_touched_journal(Some("1\trefs/heads/a\n2\trefs/heads/b\trefs/heads/c\n"), 2, tp).unwrap().len(), 3);
        assert!(parse_touched_journal(Some("0\t\n"), 1, tp).unwrap().is_empty());
        let fh_dir = base.path().join("fh-as-dir");
        fs::create_dir(&fh_dir).unwrap();
        assert!(is_fetch_head_unchanged(&fh_dir, Some(b"prior\n")).is_err());

        // 5. Detached HEAD + non-current branch rollback leaves HEAD reflog bytes untouched.
        git(&["branch", "side", &old_hex]);
        git(&["checkout", "-q", "--detach", &old_hex]);
        let detached_head_bytes = fs::read(common.join("logs/HEAD")).unwrap();
        let before_side = all_refs(&repo).unwrap();
        let mut sh_side = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut q_side = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        repo.set_quarantine(Some(q_side.path().to_path_buf()));
        let q3 = make_q_commit(&repo, &old_hex, "q3");
        upd(&repo, "refs/heads/side", &q3, &old_hex);
        fs::remove_file(&shallow_path).unwrap();
        let q3_oid = GitOid::from_hex(&q3, repo.object_format).unwrap();
        settle_refused_fetch(&mut repo, &[("refs/heads/side".to_owned(), q3_oid)], &[], &before_side, &mut sh_side, &mut q_side).unwrap();
        drop(q_side);
        assert_eq!(fs::read(common.join("logs/HEAD")).unwrap(), detached_head_bytes);
        assert_eq!(git(&["rev-parse", "refs/heads/side"]), old_hex);
        git(&["fsck", "--strict"]);

        // 6. If ref rollback fails (stale ref mismatch), real quarantined objects & shallow state are preserved.
        let mut shallow2 = ShallowGuard::capture(&repo.common_dir).unwrap();
        let mut q2_dir = TempDir::create_in(&repo.common_dir, "fetch-quarantine").unwrap();
        let q2_path = q2_dir.path().to_path_buf();
        repo.set_quarantine(Some(q2_path.clone()));
        let q_kept = make_q_commit(&repo, &old_hex, "kept");
        let q_kept_oid = GitOid::from_hex(&q_kept, repo.object_format).unwrap();
        fs::remove_file(&shallow_path).unwrap();
        let bogus_changed = vec![(main_ref.clone(), q_kept_oid)];
        assert!(settle_refused_fetch(&mut repo, &bogus_changed, &[], &before, &mut shallow2, &mut q2_dir).is_err());
        drop(shallow2);
        drop(q2_dir);
        assert!(q2_path.is_dir(), "quarantine must be kept when ref rollback fails");
        assert!(q2_path.join(&q_kept[..2]).join(&q_kept[2..]).is_file(), "real quarantined commit must survive failed rollback");
        assert!(!shallow_path.exists(), ".git/shallow must not be restored out from under un-rolled-back refs");
        let _ = fs::remove_dir_all(&q2_path);
    }
}
