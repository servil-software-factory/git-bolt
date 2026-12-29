//! `git bolt fetch`: `git fetch` with a hook and incoming object quarantine of its own, so that
//! nothing is written to a ref or to `.git/objects` before it is verified. That needs no setup,
//! and works with every Git that git-bolt works with.

use super::events::{parse_ref_transaction, verify_fetched};
use super::setup::this_program_for_sh;
use super::{RefTarget, RefUpdate, open_repo_for_hook};
use crate::error::BoltError;
use crate::fsutil::{TempDir, create_dir_like};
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

/// Runs `git fetch` with these arguments in the current directory.
pub fn fetch(args: &[String], verify_sig: bool) -> Result<Fetched, BoltError> {
    let mut repo = GitRepo::open(None).map_err(BoltError::policy)?;
    let dir = hook_dir(verify_sig)?;
    let results = dir.path().join("results");
    let quarantine = TempDir::create_in(&repo.common_dir, "fetch-quarantine").map_err(BoltError::policy)?;
    let real_objects = repo.common_dir.join("objects");
    let mut hooks_path = std::ffi::OsString::from("core.hooksPath=");
    hooks_path.push(dir.path());
    let before = all_refs(&repo)?;
    // What a submodule fetches would not be verified.
    let options = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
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
        // Do not repack, prune, or write a commit-graph inside the quarantine directory.
        .args(["-c", "gc.auto=0", "-c", "fetch.writeCommitGraph=false"])
        .arg("fetch")
        .args(&args[..options])
        .arg("--no-recurse-submodules")
        .args(&args[options..])
        .status()
        .map_err(|e| BoltError::policy(format!("run git fetch: {e}")))?;
    repo.set_quarantine(Some(quarantine.path().to_path_buf()));
    repo.refresh_state().map_err(BoltError::policy)?;

    let flags = parse_fetch_flags(&args[..options]);
    let is_dry_run = flags.dry_run;
    let writes_fetch_head = flags.writes_fetch_head;
    // Otherwise it is from an earlier fetch.
    let forget = |repo: &GitRepo| if writes_fetch_head { fs::remove_file(repo.git_dir.join("FETCH_HEAD")) } else { Ok(()) };
    let codes = fs::read_to_string(&results).unwrap_or_default();
    let codes: Vec<u8> = codes.lines().map(|code| code.parse().unwrap_or(1)).collect();
    let changed: Vec<(String, GitOid)> = all_refs(&repo)?.into_iter().filter(|(name, oid)| before.get(name) != Some(oid)).collect();
    // The gravest first, as in one report.
    if let Some(code) = [4, 2, 3].into_iter().find(|code| codes.contains(code)).or_else(|| codes.iter().any(|&code| code != 0).then_some(1)) {
        if !is_dry_run && !changed.is_empty() {
            // An earlier transaction already accepted and committed these refs; copy only their
            // verified reachable objects into `.git/objects`, leaving rejected objects in quarantine.
            migrate_reachable(&repo, &changed, &before).map_err(BoltError::policy)?;
        }
        repo.set_quarantine(None);
        if is_dry_run && !changed.is_empty() {
            let _ = restore_refs(&repo, &changed, &before);
        }
        let _ = forget(&repo);
        return Ok(Fetched::Refused(code));
    }
    if is_dry_run {
        // Dry run must never import quarantined objects into `.git/objects` or claim verification.
        repo.set_quarantine(None);
        repo.refresh_state().map_err(BoltError::policy)?;
        if !changed.is_empty() {
            // `git fetch --dry-run --tags` can create `refs/remotes/<remote>/HEAD` pointing at
            // an already-local branch; any ref pointing to an object missing from `.git/objects`
            // indicates a real ref mutation whose objects were only in quarantine — roll it back.
            let has_missing_target = changed.iter().any(|(_, oid)| repo.object_info(oid).is_err());
            if has_missing_target {
                let _ = restore_refs(&repo, &changed, &before);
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
    let in_fetch_head = if writes_fetch_head { fetched(&mut repo)? } else { Vec::new() };
    let update = |(refname, oid)| RefUpdate { refname, old_target: RefTarget::Delete, target: RefTarget::Object(oid) };
    let updates: Vec<RefUpdate> = changed.iter().cloned().chain(in_fetch_head).map(update).collect();
    if updates.is_empty() {
        if !status.success() {
            repo.set_quarantine(None);
            return Err(BoltError::policy(format!("git fetch failed ({status})")));
        }
        let has_quarantined = quarantine_has_objects(quarantine.path()).map_err(BoltError::policy)?;
        repo.set_quarantine(None);
        if has_quarantined {
            return Err(BoltError::policy(
                "git-bolt fetch: fetched objects cannot be verified because no refs changed and FETCH_HEAD was not written; quarantined objects were discarded (drop --no-write-fetch-head or fetch into a ref)",
            ));
        }
        return Ok(Fetched::Verified { before_writing: true });
    }
    // The hook has just seen most of this, so it takes no time. What it did not see is only in FETCH_HEAD,
    // unless Git did not run the hook, for whatever reason.
    let before_writing = changed.is_empty() || !codes.is_empty();
    if let Err(e) = verify_fetched(&mut repo, &updates, verify_sig) {
        repo.set_quarantine(None);
        if !before_writing && !changed.is_empty() {
            // Git ignored the hook and already updated refs; keep the repository readable while reporting the failure.
            let _ = migrate_quarantine(quarantine.path(), &real_objects);
        }
        let _ = forget(&repo);
        return Err(if before_writing { e } else { e.with_note(already_written(&changed)) });
    }
    if !status.success() && changed.is_empty() {
        repo.set_quarantine(None);
        return Err(BoltError::policy(format!("git fetch failed ({status}); what it did fetch was verified")));
    }
    if writes_fetch_head {
        repo.set_quarantine(None);
        if let Err(err) = migrate_quarantine(quarantine.path(), &real_objects) {
            if !changed.is_empty() {
                let _ = restore_refs(&repo, &changed, &before);
            }
            return Err(BoltError::policy(err));
        }
    } else {
        // Without FETCH_HEAD, only objects reachable from verified `changed` refs were checked;
        // migrate only those objects so any unreferenced `<oid>` fetched alongside stays discarded.
        let migrated = migrate_reachable(&repo, &changed, &before);
        repo.set_quarantine(None);
        if let Err(err) = migrated {
            let _ = restore_refs(&repo, &changed, &before);
            return Err(BoltError::policy(err));
        }
    }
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

/// Rolls back refs updated during `git fetch` if moving verified objects out of quarantine fails,
/// so no ref is left pointing at missing objects.
fn restore_refs(repo: &GitRepo, changed: &[(String, GitOid)], before: &BTreeMap<String, GitOid>) -> Result<(), String> {
    let mut script = Vec::new();
    for (name, new_oid) in changed {
        match before.get(name) {
            Some(old_oid) => {
                let _ = write!(script, "update {name}\0{}\0{}\0", old_oid.to_hex(), new_oid.to_hex());
            }
            None => {
                let _ = write!(script, "delete {name}\0{}\0", new_oid.to_hex());
            }
        }
    }
    let out = repo.run_output_with_input(["-c", "core.hooksPath=", "update-ref", "--stdin", "-z"], &script)?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()) }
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
}
