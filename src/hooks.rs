//! Git 2.56+ native `[hook]` setup, hook handlers, `check`, `fsck`, and `coverage`.

use crate::cache::{Frontier, HookCache};
use crate::canonical::{B3Digest, CANONICAL_PROFILE_ID, ContextKeys, sanitize_for_tty};
use crate::chain::{
    AncestryCoverageOid, ChainErrorKind, CommitClassOid, CommitmentStatus, DigestCache, ParsedCommitOid, StampOutcome, VerifyReport, VerifyReportOid,
    VerifySession, compute_tree_digest_oid, hash_blob_streaming_oid, inspect_commit_chain_oid, parse_commit_oid, peel_to_commit_oid, stamp_commit_in_cache,
    stamp_parsed_commit_in_cache, verify_checked_out_submodules_oid_with_options, verify_commit_chain_in_session_oid,
};
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind, ObjectFormat, Oid, is_executable_file, resolve_real_git, scrubbed_git_cmd};
use crate::hex::{agree, extract_blake3_pin_from_refname, to_hex};
use crate::notebook::{HookMerge, Notebook};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

const MAX_HOOK_STDIN_BYTES: usize = MAX_METADATA_OBJECT_BYTES;

/// Missing-header enforcement mode from Git's `bolt.missing` config key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingPolicy {
    Ignore,
    Warn,
    Error,
}

impl MissingPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ignore" => Ok(Self::Ignore),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!("invalid bolt.missing policy {other:?} (expected ignore, warn, or error)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Enforce `bolt.missing` for an unpinned ref whose tip carries no BLAKE3 headers.
/// Returns `Ok(Some(warning))` under `Warn`, `Ok(None)` under `Ignore`, or `Err` under `Error`.
pub fn enforce_missing_policy(policy: MissingPolicy, refname: &str) -> Result<Option<String>, String> {
    match policy {
        MissingPolicy::Ignore => Ok(None),
        MissingPolicy::Warn => Ok(Some(format!("ref {} carries no BLAKE3 headers", sanitize_for_tty(refname)))),
        MissingPolicy::Error => Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),
    }
}

const HOOK_EVENTS: [&str; 4] = ["post-commit", "post-merge", "post-rewrite", "reference-transaction"];

fn normalize_hook_exe_path(raw: &str, windows_style: bool) -> String {
    if !windows_style {
        return raw.to_owned();
    }
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") { format!(r"\\{unc}") } else { raw.strip_prefix(r"\\?\").unwrap_or(raw).to_owned() };
    // Git for Windows executes hook commands through MSYS2 sh; stripping the
    // verbatim `\\?\` prefix and using forward slashes avoids shell failures.
    stripped.replace('\\', "/")
}

fn current_exe_str() -> Result<String, String> {
    let exe = env::current_exe().map_err(|e| format!("locate git-bolt executable: {e}"))?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    let s = canon.to_str().ok_or_else(|| "non-UTF-8 executable path".to_string())?;
    Ok(normalize_hook_exe_path(s, cfg!(windows)))
}

fn env_flag_enabled(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| v == "1")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HookMode {
    Off,
    ReadOnly,
    StampCommits,
}

impl HookMode {
    fn events(self) -> &'static [&'static str] {
        match self {
            Self::Off => &[],
            Self::ReadOnly => &["reference-transaction"],
            Self::StampCommits => &HOOK_EVENTS,
        }
    }

    fn classify(configured: &[&str]) -> Option<Self> {
        if configured.is_empty() {
            Some(Self::Off)
        } else if configured == ["reference-transaction"] {
            Some(Self::ReadOnly)
        } else if configured.len() == HOOK_EVENTS.len() {
            Some(Self::StampCommits)
        } else {
            None
        }
    }
}

fn run_git_config(real_git: &Path, global: bool, args: &[&str], ok_codes: &[i32]) -> Result<(), String> {
    let mut cmd = scrubbed_git_cmd(real_git, None);
    cmd.arg("config").arg(if global { "--global" } else { "--local" });
    let out = cmd.args(args).output().map_err(|e| format!("git config {}: {e}", args.join(" ")))?;
    if !out.status.success() && !out.status.code().is_some_and(|c| ok_codes.contains(&c)) {
        return Err(format!("git config {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn supports_native_config_hooks(real_git: &Path) -> bool {
    scrubbed_git_cmd(real_git, None).args(["hook", "list", "-h"]).output().is_ok_and(|o| {
        let txt = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        txt.contains("git hook list")
    })
}

fn configure_hooks(global: bool, mode: HookMode) -> Result<(), String> {
    let real_git = resolve_real_git()?;
    let active = mode.events();
    let exe = if !active.is_empty() {
        if !supports_native_config_hooks(&real_git) {
            return Err("git-bolt enable requires Git 2.56+ native config hooks (`git hook list`); \
                 on older Git versions use zero-hook `git bolt scan`, `git bolt verify`, or `git bolt fetch`"
                .into());
        }
        Some(current_exe_str()?)
    } else {
        None
    };
    for event in HOOK_EVENTS {
        let ev_key = format!("hook.bolt-{event}.event");
        let cmd_key = format!("hook.bolt-{event}.command");
        if let Some(ref exe_str) = exe
            && active.contains(&event)
        {
            run_git_config(&real_git, global, &["--replace-all", &ev_key, event], &[])?;
            run_git_config(&real_git, global, &["--replace-all", &cmd_key, &hook_command(exe_str, event, global)], &[])?;
        } else {
            run_git_config(&real_git, global, &["--unset-all", &ev_key], &[5])?;
            run_git_config(&real_git, global, &["--unset-all", &cmd_key], &[5])?;
        }
    }
    if exe.is_some() {
        run_git_config(&real_git, global, &["--replace-all", "bolt.notebook", "true"], &[])?;
    } else {
        run_git_config(&real_git, global, &["--unset-all", "bolt.notebook"], &[5])?;
    }
    Ok(())
}

/// Install Git 2.56+ native `[hook]` entries for **read-only verification** (v2 default):
/// installs `hook.bolt-reference-transaction`, enables automatic sharded local Notebook
/// recording (`bolt.notebook = true`), and removes any commit-rewriting hooks
/// (`post-commit`, `post-merge`, `post-rewrite`) in that scope so commits are never mutated.
pub fn enable_bolt_read_only(global: bool) -> Result<(), String> {
    configure_hooks(global, HookMode::ReadOnly)
}

/// Install all four Git 2.56+ native `[hook]` entries (`hook.bolt-*`; leaves `core.hooksPath`
/// untouched) for advanced per-commit header stamping (`--stamp-commits`).
pub fn enable_bolt(global: bool) -> Result<(), String> {
    configure_hooks(global, HookMode::StampCommits)
}

/// POSIX `sh` snippet stored in `hook.bolt-<event>.command`. Git appends `"$@"` to it, so the final `exec`
/// must stay last for the hook arguments to reach git-bolt. If the binary is gone (for example after
/// `cargo uninstall`) the snippet fails closed and prints the path and a recovery command, which cannot be
/// `git bolt disable` because that needs the missing binary.
fn hook_command(exe: &str, event: &str, global: bool) -> String {
    let q_exe = posix_single_quote(exe);
    let scope = if global { "--global" } else { "--local" };
    let events = HOOK_EVENTS.join(" ");
    // The path is passed as a `printf` argument so no character in it can alter the message format.
    let hint = format!(
        "printf 'git-bolt: %s is missing or not executable, so this Git operation is blocked. \
         Reinstall git-bolt, or remove its hooks with: \
         for e in {events}; do git config {scope} --remove-section hook.bolt-$e; done\\n' {q_exe} >&2"
    );
    format!("[ -x {q_exe} ] || {{ {hint}; exit 1; }}; exec {q_exe} __hook-{event}")
}

/// Remove the four `hook.bolt-*` config entries and `bolt.notebook`.
pub fn disable_bolt(global: bool) -> Result<(), String> {
    configure_hooks(global, HookMode::Off)
}

/// Set the missing-header policy (`ignore` | `warn` | `error`) via `bolt.missing`.
pub fn set_missing_policy(global: bool, policy: &str) -> Result<(), String> {
    let parsed = MissingPolicy::parse(policy)?;
    let real_git = resolve_real_git()?;
    run_git_config(&real_git, global, &["--replace-all", "bolt.missing", parsed.as_str()], &[])
}

/// Read up to `limit` bytes from stdin, failing closed if more bytes are present.
pub fn read_bounded_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let take_n = limit.checked_add(1).ok_or_else(|| "stdin limit too large".to_string())?;
    let take_u64 = u64::try_from(take_n).map_err(|_| "stdin limit too large".to_string())?;
    let mut buf = Vec::new();
    let mut limited = io::stdin().take(take_u64);
    limited.read_to_end(&mut buf).map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > limit {
        return Err(format!("stdin exceeds {limit}-byte limit"));
    }
    Ok(buf)
}

fn parse_git_bool_output(key: &str, out: &std::process::Output) -> Result<Option<bool>, String> {
    match out.status.code() {
        Some(1) => Ok(None),
        Some(0) => match String::from_utf8_lossy(&out.stdout).trim() {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            other => Err(format!("invalid {key} value {:?} (expected true or false)", sanitize_for_tty(other))),
        },
        _ => Err(format!("invalid {key} value: {}", sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim()))),
    }
}

fn repo_config_bool(repo: &GitRepo, key: &str, default: bool) -> Result<bool, String> {
    Ok(parse_git_bool_output(key, &repo.run_output(["config", "--type=bool", "--get", "--", key])?)?.unwrap_or(default))
}

fn load_resign_enabled(repo: &GitRepo) -> Result<bool, String> {
    repo_config_bool(repo, "bolt.resign", true)
}

fn hook_disabled() -> bool {
    env_flag_enabled("GIT_BOLT_SKIP_HOOK")
}

fn stamp_head(repo: &mut GitRepo, head_oid: GitOid, parsed: Option<&ParsedCommitOid>) -> Result<(), String> {
    let resign_enabled = load_resign_enabled(repo)?;
    // Stamping needs verified object digests, but does not itself contribute
    // Notebook observations. A validated frontier is read-only on this path.
    let mut cache = match Frontier::for_stamp(repo) {
        Some(frontier) => DigestCache::for_hook(HookCache::Frontier(Box::new(frontier))),
        None => DigestCache::open_disk(&repo.common_dir, repo.object_format),
    };
    let outcome = match parsed {
        Some(p) => stamp_parsed_commit_in_cache(repo, p, &mut cache, resign_enabled)?,
        None => stamp_commit_in_cache(repo, &head_oid, &mut cache, resign_enabled)?,
    };
    let (new_oid, b3_commit, resigned) = match outcome {
        StampOutcome::Unchanged => return Ok(()),
        StampOutcome::SkippedSigned => {
            let oid_hex = head_oid.to_hex();
            eprintln!("git-bolt: skipped signed commit {} (bolt.resign=false; existing signature preserved)", &oid_hex[..7]);
            return Ok(());
        }
        StampOutcome::ResignFailed(reason) => {
            let oid_hex = head_oid.to_hex();
            eprintln!(
                "git-bolt: warning: could not re-sign commit {} ({reason}); kept original signed commit and its headers (set `git config bolt.resign false` to disable)",
                &oid_hex[..7]
            );
            return Ok(());
        }
        StampOutcome::Stamped { new_oid, b3_commit, resigned } => (new_oid, b3_commit, resigned),
    };
    if cache.frontier().is_some_and(|f| !f.still_covered()) {
        return Err("object store changed during stamping; retry".into());
    }
    let target_ref = repo.head_symref()?.unwrap_or_else(|| "HEAD".to_owned());
    if let Some(pin) = extract_blake3_pin_from_refname(&target_ref)?
        && pin != b3_commit
    {
        return Err(format!(
            "ref {} pins BLAKE3 digest {} but stamped commit has {} (refusing to overwrite pinned ref)",
            sanitize_for_tty(&target_ref),
            to_hex(&pin),
            to_hex(&b3_commit)
        ));
    }
    let out = repo
        .cmd()
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["update-ref", "--no-deref", "-m", "git-bolt: add BLAKE3 commit headers", &target_ref, &new_oid.to_hex(), &head_oid.to_hex()])
        .output()
        .map_err(|e| format!("git update-ref: {e}"))?;
    if !out.status.success() {
        return Err(format!("update-ref after adding BLAKE3 headers failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    cache.persist();
    let oid_hex = new_oid.to_hex();
    let suffix = if resigned { ", re-signed" } else { "" };
    eprintln!("git-bolt: blake3 {} ({} {}{suffix})", to_hex(&b3_commit), repo.object_format.as_str(), &oid_hex[..7]);
    Ok(())
}

fn head_on_remote(repo: &GitRepo, head_hex: &str) -> Result<bool, String> {
    let on_remote = repo.run_output(["for-each-ref", "--contains", head_hex, "refs/remotes/"])?;
    if !on_remote.status.success() {
        return Err(format!("git for-each-ref --contains failed: {}", String::from_utf8_lossy(&on_remote.stderr).trim()));
    }
    Ok(!on_remote.stdout.is_empty())
}

pub fn run_post_commit_hook() -> Result<(), String> {
    if hook_disabled() {
        return Ok(());
    }
    // Intentionally scrub `GIT_DIR` via `GitRepo::open(None)` so a poisoned `GIT_DIR` env var
    // cannot steer `post-commit`/`post-merge`/`post-rewrite` to the wrong repository.
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    stamp_head(&mut repo, head_oid, None)
}

pub fn run_post_merge_hook() -> Result<(), String> {
    if hook_disabled() || env::args().nth(2).as_deref() == Some("1") {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    let (kind, raw) = repo.read_object_oid(&head_oid)?;
    if kind != ObjKind::Commit {
        return Ok(());
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    if parsed.parents.len() < 2 {
        return Ok(());
    }
    let reflog = repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"])?;
    // Require positive reflog evidence of a freshly created local merge commit so disabled
    // reflogs cannot fail open and rewrite (or re-sign) a fast-forwarded foreign merge commit.
    let reflog_subj = String::from_utf8_lossy(&reflog.stdout);
    let head_hex = head_oid.to_hex();
    if !reflog.status.success() || !reflog_subj.contains(": Merge made by ") {
        if reflog.status.success() && reflog_subj.trim().is_empty() && !head_on_remote(&repo, &head_hex)? {
            eprintln!("git-bolt: skipped merge commit {} (reflog unavailable; enable core.logAllRefUpdates to stamp merges automatically)", &head_hex[..7]);
        }
        return Ok(());
    }
    if head_on_remote(&repo, &head_hex)? {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid, Some(&parsed))
}

pub fn run_post_rewrite_hook() -> Result<(), String> {
    if hook_disabled() {
        return Ok(());
    }
    let stdin_bytes = read_bounded_stdin(MAX_HOOK_STDIN_BYTES)?;
    let text = std::str::from_utf8(&stdin_bytes).map_err(|_| "post-rewrite stdin is not valid UTF-8".to_string())?;
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    let head_hex = head_oid.to_hex();
    if !text.lines().any(|line| line.split(' ').nth(1) == Some(head_hex.as_str())) {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid, None)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefTarget {
    Delete,
    Object(Oid),
    Symbolic(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub refname: String,
    pub target: RefTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RefTargetOid {
    Delete,
    Object(GitOid),
    Symbolic(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefUpdateOid {
    refname: String,
    old_target: RefTargetOid,
    target: RefTargetOid,
}

fn bolt_notebook_enabled(repo: &GitRepo) -> Result<bool, String> {
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        return Ok(false);
    }
    repo_config_bool(repo, "bolt.notebook", false)
}

/// Read and strictly validate `bolt.missing` (`ignore` | `warn` | `error`, default `ignore`).
pub fn load_missing_policy(repo: &GitRepo) -> Result<MissingPolicy, String> {
    match repo.config_get_checked("bolt.missing")? {
        None => Ok(MissingPolicy::Ignore),
        Some(raw) => MissingPolicy::parse(&raw),
    }
}

/// True for non-bare local branch and operational refs (`HEAD`, `refs/heads/*`,
/// `refs/stash`, `refs/notes/*`, `refs/bisect/*`, `refs/rewritten/*`, `refs/jj/*`, `*_HEAD`, `AUTO_MERGE`)
/// that Git or Jujutsu updates locally without incoming remote commits; these are still verified for
/// BLAKE3 tampering and `+blake3-` ref pins, but are exempt from `bolt.missing` rejection.
fn is_local_operational_ref(is_bare: bool, refname: &str) -> bool {
    if is_bare {
        return false;
    }
    matches!(refname, "HEAD" | "AUTO_MERGE" | "refs/stash")
        || (refname.ends_with("_HEAD") && !refname.contains('/'))
        || refname.starts_with("refs/heads/")
        || refname.starts_with("refs/notes/")
        || refname.starts_with("refs/bisect/")
        || refname.starts_with("refs/rewritten/")
        || refname.starts_with("refs/jj/")
}

pub(crate) fn verify_ref_commit_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    safe_ref: &str,
    commit_oid: &GitOid,
    pin: Option<&B3Digest>,
    compute_plain_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, String> {
    let report = verify_commit_chain_in_session_oid(repo, ctx, commit_oid, pin, compute_plain_digest, session).map_err(|e| {
        if e.kind == ChainErrorKind::Mismatch {
            format!("ref {safe_ref}: COLLISION / DIGEST MISMATCH: {}", e.message)
        } else {
            format!("ref {safe_ref}: {}", e.message)
        }
    })?;
    if let CommitmentStatus::DigestMismatch { message } = &report.status {
        return Err(format!("ref {safe_ref}: COLLISION / DIGEST MISMATCH: {message}"));
    }
    if let Some(msg) = report.status.failure_message() {
        return Err(format!("ref {safe_ref}: {msg}"));
    }
    if let Some(expected) = pin
        && report.digest != Some(*expected)
    {
        return Err(format!("ref {safe_ref}: COLLISION / DIGEST MISMATCH (pinned {} could not be verified)", to_hex(expected)));
    }
    Ok(report)
}

pub(crate) fn hash_standalone_object(repo: &mut GitRepo, ctx: &ContextKeys, kind: ObjKind, oid: &GitOid, cache: &mut DigestCache) -> Result<(), String> {
    match kind {
        ObjKind::Tree => {
            let _ = compute_tree_digest_oid(repo, ctx, oid, &BTreeMap::new(), cache).map_err(|e| e.message)?;
        }
        ObjKind::Blob => {
            let _ = hash_blob_streaming_oid(repo, ctx, oid, cache).map_err(|e| e.message)?;
        }
        ObjKind::Commit | ObjKind::Tag => {}
    }
    Ok(())
}

fn verify_single_ref_inner(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    compute_plain_digest: bool,
    session: &mut VerifySession,
    warn: impl FnOnce(String),
) -> Result<Option<bool>, String> {
    let safe_ref = sanitize_for_tty(refname);
    let mut b3_pin: Option<B3Digest> = extract_blake3_pin_from_refname(refname)?;
    let mut tree_pin: Option<B3Digest> = None;
    let is_local_ref = is_local_operational_ref(repo.is_bare, refname);

    // If this ref is an annotated/signed tag carrying `Bolt-Tree:` and/or `Bolt-Commit:`
    // trailers, verify the signed `tag <name>` header matches the ref name and enforce
    // both anchored BLAKE3 commitments alongside any `+blake3-` refname pin.
    if let Some(bare_tag) = refname.strip_prefix("refs/tags/") {
        let (kind, _) = repo.object_info_oid(new_oid).map_err(|e| format!("ref {safe_ref}: {}", e.message))?;
        if kind == ObjKind::Tag {
            let (_, raw_tag) = repo.read_object_oid(new_oid).map_err(|e| format!("ref {safe_ref}: {}", e.message))?;
            let parsed = crate::anchor::parse_anchor_tag_object(&raw_tag)?;
            let has_anchor = parsed.tree_digest.is_some() || parsed.commit_digest.is_some();
            if has_anchor && parsed.inner_name != bare_tag {
                return Err(format!("ref {safe_ref}: tag rename mismatch (signed tag header names {:?})", sanitize_for_tty(&parsed.inner_name)));
            }
            tree_pin = parsed.tree_digest;
            b3_pin = agree(b3_pin, parsed.commit_digest, |a, b| {
                format!("ref {safe_ref}: COLLISION / DIGEST MISMATCH: conflicting +blake3- name ({}) vs Bolt-Commit body ({})", to_hex(a), to_hex(b))
            })?;
        }
    }

    let commit_oid = match peel_to_commit_oid(repo, new_oid) {
        Ok(c) => c,
        Err(e) if e.kind == ChainErrorKind::NotACommit => {
            if b3_pin.is_some() || tree_pin.is_some() {
                return Err(format!("ref {safe_ref} pins a BLAKE3 commit digest but {}", e.message));
            }
            return Ok(None);
        }
        Err(e) => return Err(format!("ref {safe_ref}: {}", e.message)),
    };

    if let Some(exp_tree) = tree_pin {
        let actual_tree = session.anchored_tree(repo, ctx, &commit_oid).map_err(|e| format!("ref {safe_ref}: {}", e.message))?;
        if actual_tree != exp_tree {
            return Err(format!("ref {safe_ref}: COLLISION / DIGEST MISMATCH on Bolt-Tree (expected {}, got {})", to_hex(&exp_tree), to_hex(&actual_tree)));
        }
    }

    // Always verify reachable carrying ancestors even when a local ref's tip is plain
    // under `bolt.missing=ignore`. A Notebook record is not a stopping point for the walk.
    let report = verify_ref_commit_in_session(repo, ctx, &safe_ref, &commit_oid, b3_pin.as_ref(), compute_plain_digest, session)?;

    if !report.tip_carries_lines
        && !is_local_ref
        && let Some(warning) = enforce_missing_policy(missing_policy, refname)?
    {
        warn(warning);
    }
    Ok(Some(report.tip_carries_lines))
}

/// Verify a single ref pointing to `new_oid`, enforcing optional `+blake3-` / `Bolt-Tree:` /
/// `Bolt-Commit:` pins and `missing_policy`.
/// Returns `Ok(Some(tip_carries_lines))` for commit/commit-tag targets, or `Ok(None)` for unpinned non-commits.
pub fn verify_single_ref(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    _skip_local_when_ignore: bool,
    session: &mut VerifySession,
) -> Result<Option<bool>, String> {
    verify_single_ref_inner(repo, ctx, refname, new_oid, missing_policy, false, session, print_warning)
}

fn print_warning(warning: String) {
    eprintln!("git-bolt: warning: {warning}");
}

fn verify_ref_batch_oid(repo: &mut GitRepo, updates: &[RefUpdateOid]) -> Result<(), String> {
    if updates.is_empty() {
        return Ok(());
    }
    let missing_policy = load_missing_policy(repo)?;
    let record_notebook = bolt_notebook_enabled(repo)?;
    // A cache of Git digests alone cannot tell us which *objects* a fresh
    // Notebook must see. Only the frontier can omit covered observations.
    if !record_notebook || !updates.iter().any(|u| u.target != u.old_target && matches!(u.target, RefTargetOid::Object(_))) {
        let mut session = VerifySession::new_with_disk_cache(true);
        check_updates(repo, updates, missing_policy, false, &mut session, print_warning)?;
        session.persist_cache();
        return Ok(());
    }
    for reuse in [true, false] {
        repo.reset_batch();
        let mut session = VerifySession::notebook(repo, reuse);
        // A tentative walk must not emit duplicate policy warnings if we
        // discover under the Notebook lock that it needs to be replayed.
        let mut warnings = Vec::new();
        let obs = check_updates(repo, updates, missing_policy, true, &mut session, |w| warnings.push(w))?;
        if let Some(cache) = session.take_hook_cache()
            && (cache.prior().is_some() || !obs.is_empty())
        {
            let path = Notebook::default_path()?;
            let receipt = Notebook::merge_frontier(&path, &obs, cache.prior(), || cache.current())?;
            drop(obs);
            match receipt {
                // Nothing was written. Discard all cuts and try once, without
                // ever retrying a true policy, verification or Notebook error.
                HookMerge::Recheck => continue,
                HookMerge::Accepted(mark) => cache.publish(mark, session.fresh_facts()),
            }
        } else if !obs.is_empty() {
            Notebook::merge_and_save_locked(&Notebook::default_path()?, &obs, false)?;
        }
        warnings.into_iter().for_each(print_warning);
        return Ok(());
    }
    Err("object store changed during verification; retry the ref update".into())
}

fn check_updates(
    repo: &mut GitRepo,
    updates: &[RefUpdateOid],
    missing_policy: MissingPolicy,
    record_notebook: bool,
    session: &mut VerifySession,
    mut warn: impl FnMut(String),
) -> Result<Vec<(ObjKind, GitOid, B3Digest)>, String> {
    let ctx = ContextKeys::new();

    for u in updates {
        if u.old_target == u.target {
            continue;
        }
        let new_oid = match &u.target {
            RefTargetOid::Delete => continue,
            RefTargetOid::Symbolic(_) => {
                if extract_blake3_pin_from_refname(&u.refname)?.is_some() {
                    return Err(format!("pinned ref {} cannot target a symbolic ref", sanitize_for_tty(&u.refname)));
                }
                continue;
            }
            RefTargetOid::Object(oid) => *oid,
        };
        let res = verify_single_ref_inner(repo, &ctx, &u.refname, &new_oid, missing_policy, record_notebook, session, &mut warn)?;
        if res.is_none() && record_notebook {
            let (target_kind, target_oid) =
                crate::notebook::peel_tag_chain(repo, &new_oid).map_err(|e| format!("ref {}: {e}", sanitize_for_tty(&u.refname)))?;
            let memo = session.memo_for(repo);
            hash_standalone_object(repo, &ctx, target_kind, &target_oid, memo).map_err(|e| format!("ref {}: {e}", sanitize_for_tty(&u.refname)))?;
        }
    }

    if !record_notebook {
        return Ok(Vec::new());
    }
    Ok(session.iter_session_digests().collect())
}

/// Verify a batch of incoming ref updates under BLAKE3 chain integrity, `bolt.missing` policy,
/// and optional `+blake3-<64>` refname pins (SHA-1 1.x compatibility API).
pub fn verify_ref_batch(repo: &mut GitRepo, updates: &[RefUpdate]) -> Result<(), String> {
    let converted: Vec<RefUpdateOid> = updates
        .iter()
        .map(|u| RefUpdateOid {
            refname: u.refname.clone(),
            old_target: RefTargetOid::Delete,
            target: match &u.target {
                RefTarget::Delete => RefTargetOid::Delete,
                RefTarget::Object(o) => RefTargetOid::Object(GitOid::Sha1(*o)),
                RefTarget::Symbolic(s) => RefTargetOid::Symbolic(s.clone()),
            },
        })
        .collect();
    verify_ref_batch_oid(repo, &converted)
}

fn parse_ref_tx_token(tok: &str, label: &str, detected: &mut Option<ObjectFormat>) -> Result<RefTargetOid, String> {
    if let Some(sym) = tok.strip_prefix("ref:") {
        if sym.is_empty() {
            return Err(format!("malformed reference-transaction {label}: empty symbolic target"));
        }
        return Ok(RefTargetOid::Symbolic(sym.to_owned()));
    }
    let oid = GitOid::from_hex_auto(tok).map_err(|e| format!("malformed reference-transaction {label} {tok:?}: {e}"))?;
    let fmt = oid.format();
    if let Some(exp) = *detected
        && fmt != exp
    {
        return Err(format!("malformed reference-transaction {label} {tok:?}: expected {} ({} hex chars), got {}", exp.as_str(), exp.hex_len(), fmt.as_str()));
    }
    if detected.is_none() {
        *detected = Some(fmt);
    }
    Ok(if oid.is_zero() { RefTargetOid::Delete } else { RefTargetOid::Object(oid) })
}

fn parse_ref_tx_lines(stdin_bytes: &[u8], expected: Option<ObjectFormat>) -> Result<(Vec<RefUpdateOid>, Option<ObjectFormat>), String> {
    if stdin_bytes.is_empty() {
        return Ok((Vec::new(), None));
    }
    let trimmed = stdin_bytes.strip_suffix(b"\n").unwrap_or(stdin_bytes);
    let mut updates = Vec::new();
    let mut detected_fmt = expected;
    for line in trimmed.split(|&b| b == b'\n') {
        if line.is_empty() {
            return Err("malformed reference-transaction record: empty line".into());
        }
        let Some(first_sp) = line.iter().position(|&b| b == b' ') else {
            return Err("malformed reference-transaction record: missing first ASCII space".into());
        };
        let old_b = &line[..first_sp];
        let rest = &line[first_sp + 1..];
        let Some(second_sp) = rest.iter().position(|&b| b == b' ') else {
            return Err("malformed reference-transaction record: missing second ASCII space".into());
        };
        let new_b = &rest[..second_sp];
        let refname_b = &rest[second_sp + 1..];
        if refname_b.is_empty() || refname_b.contains(&b' ') {
            return Err("malformed reference-transaction record: invalid refname".into());
        }
        let old_s = std::str::from_utf8(old_b).map_err(|_| "malformed reference-transaction old ID: non-UTF-8".to_string())?;
        let new_s = std::str::from_utf8(new_b).map_err(|_| "malformed reference-transaction new ID: non-UTF-8".to_string())?;
        let old_target = parse_ref_tx_token(old_s, "old ID", &mut detected_fmt)?;
        let target = parse_ref_tx_token(new_s, "new ID", &mut detected_fmt)?;
        // Git refnames are byte strings; decode lossily if non-UTF-8 so valid
        // non-UTF-8 refnames cannot abort transactions while ASCII hex OIDs
        // remain strictly validated.
        let refname = String::from_utf8_lossy(refname_b).into_owned();
        updates.push(RefUpdateOid { refname, old_target, target });
    }
    Ok((updates, detected_fmt))
}

/// Strictly parse Git `reference-transaction` stdin lines on exact ASCII spaces (`0x20`) (SHA-1 1.x compatibility API).
pub fn parse_ref_transaction_lines(stdin_bytes: &[u8]) -> Result<Vec<RefUpdate>, String> {
    let (updates, _) = parse_ref_tx_lines(stdin_bytes, Some(ObjectFormat::Sha1))?;
    updates
        .into_iter()
        .map(|u| {
            let target = match u.target {
                RefTargetOid::Delete => RefTarget::Delete,
                RefTargetOid::Object(o) => RefTarget::Object(o.as_sha1()?),
                RefTargetOid::Symbolic(s) => RefTarget::Symbolic(s),
            };
            Ok(RefUpdate { refname: u.refname, target })
        })
        .collect()
}

fn open_repo_for_hook() -> Result<GitRepo, String> {
    match env::var_os("GIT_DIR").filter(|v| !v.is_empty()) {
        Some(gd) => GitRepo::open_with_git_dir(std::path::Path::new(&gd)),
        None => GitRepo::open(None),
    }
}

fn check_tx_format(detected_fmt: Option<ObjectFormat>, repo: &GitRepo) -> Result<(), String> {
    if let Some(fmt) = detected_fmt
        && fmt != repo.object_format
    {
        return Err(format!("reference-transaction OID format {} does not match repository object format {}", fmt.as_str(), repo.object_format.as_str()));
    }
    Ok(())
}

pub fn run_reference_transaction_hook(phase: &str) -> Result<(), String> {
    if hook_disabled() {
        return Ok(());
    }
    // Audit I3: Fail closed on missing or unrecognized phase arguments so miswired hooks do not
    // silently bypass verification. Git 2.56+ also passes `preparing` before `prepared`.
    match phase {
        "prepared" => {}
        "preparing" | "committed" | "aborted" => return Ok(()),
        other => {
            return Err(format!("reference-transaction hook requires phase argument ('preparing', 'prepared', 'committed', or 'aborted'), got {other:?}"));
        }
    }
    let stdin_bytes = read_bounded_stdin(MAX_HOOK_STDIN_BYTES)?;
    let (updates, detected_fmt) = parse_ref_tx_lines(&stdin_bytes, None)?;
    let needs_repo = updates.iter().any(|u| {
        matches!(u.target, RefTargetOid::Object(_)) || (matches!(u.target, RefTargetOid::Symbolic(_)) && u.refname.contains(crate::hex::BLAKE3_PREFIX))
    });
    if !needs_repo {
        if detected_fmt.is_some()
            && let Ok(repo) = open_repo_for_hook()
        {
            check_tx_format(detected_fmt, &repo)?;
        }
        return Ok(());
    }
    let mut repo = open_repo_for_hook()?;
    check_tx_format(detected_fmt, &repo)?;
    verify_ref_batch_oid(&mut repo, &updates)
}

/// Inspect a single revision (`Sha1` or `Sha256`) and return its full structured [`VerifyReportOid`].
pub fn inspect_revision_oid(
    repo: &mut GitRepo,
    rev: &str,
    expected_digest: Option<&B3Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<VerifyReportOid, String> {
    let ctx = ContextKeys::new();
    let full_ref = repo.resolve_full_refname(rev)?.unwrap_or_else(|| rev.to_owned());
    let oid = repo.rev_parse_oid(rev)?;
    let commit_oid = peel_to_commit_oid(repo, &oid)?;

    let pin_dig = extract_blake3_pin_from_refname(&full_ref)?;
    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {
        format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))
    })?;

    let mut report = inspect_commit_chain_oid(repo, &ctx, &commit_oid, want_dig.as_ref(), !no_shallow, true)?;
    if let Some(expected) = want_dig
        && report.status.failure_message().is_none()
        && report.digest != Some(expected)
    {
        return Err(format!("pinned BLAKE3 digest {} could not be verified (shallow boundary?)", to_hex(&expected)));
    }
    if verify_submodules && report.status == CommitmentStatus::Verified {
        verify_checked_out_submodules_oid_with_options(repo, &ctx, &mut report, !no_shallow)?;
    }
    Ok(report)
}

/// Inspect a single revision (SHA-1 1.x compatibility API; fails closed on SHA-256 repositories).
pub fn inspect_revision(
    repo: &mut GitRepo,
    rev: &str,
    expected_digest: Option<&B3Digest>,
    no_shallow: bool,
    verify_submodules: bool,
) -> Result<VerifyReport, String> {
    let rep = inspect_revision_oid(repo, rev, expected_digest, no_shallow, verify_submodules)?;
    VerifyReport::try_from(rep)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format a [`VerifyReportOid`] (`Sha1` or `Sha256`) as deterministic JSON.
pub fn format_verify_report_oid_json(report: &VerifyReportOid) -> String {
    let digest_json = match &report.digest {
        Some(d) => json_escape(&to_hex(d)),
        None => "null".to_owned(),
    };
    let status_detail = match &report.status {
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale => "null".to_owned(),
        CommitmentStatus::Unsupported { algorithms } => {
            let items: Vec<String> = algorithms.iter().map(|a| json_escape(a)).collect();
            format!("[{}]", items.join(", "))
        }
        CommitmentStatus::Malformed { message } | CommitmentStatus::DigestMismatch { message } => json_escape(message),
    };
    let unknown_json: Vec<String> = report.unknown_companion_algorithms.iter().map(|a| json_escape(a)).collect();
    let (ancestry_kind, grafts_json) = match &report.ancestry {
        AncestryCoverageOid::CompleteToRoots => ("complete_to_roots", String::new()),
        AncestryCoverageOid::ShallowBoundary { grafts } => {
            let items: Vec<String> = grafts.iter().map(|g| json_escape(&g.to_hex())).collect();
            ("shallow_boundary", items.join(", "))
        }
    };
    let fmt_str = report.commit_oid.format().as_str();
    format!(
        "{{\n  \"profile\": {},\n  \"commit_{fmt_str}\": {},\n  \"blake3\": {digest_json},\n  \"status\": {},\n  \"status_detail\": {status_detail},\n  \"unknown_companion_algorithms\": [{}],\n  \"ancestry\": {{\n    \"kind\": {},\n    \"shallow_grafts\": [{grafts_json}]\n  }},\n  \"submodules\": {{\n    \"legacy_{fmt_str}_gitlinks\": {},\n    \"asserted_blake3_gitlinks\": {},\n    \"verified_submodules\": {}\n  }},\n  \"commits\": {{\n    \"carrying\": {},\n    \"plain\": {}\n  }}\n}}",
        json_escape(CANONICAL_PROFILE_ID),
        json_escape(&report.commit_oid.to_hex()),
        json_escape(report.status.kind_name()),
        unknown_json.join(", "),
        json_escape(ancestry_kind),
        report.submodules.legacy_sha1_gitlinks,
        report.submodules.asserted_blake3_gitlinks,
        report.submodules.verified_submodules,
        report.carrying_commits,
        report.plain_commits,
    )
}

/// Format a [`VerifyReport`] as deterministic JSON (SHA-1 1.x compatibility API).
pub fn format_verify_report_json(report: &VerifyReport) -> String {
    format_verify_report_oid_json(&VerifyReportOid::from(report))
}

/// Format a non-failing [`VerifyReportOid`] for human-readable `git bolt check` output.
pub fn format_verify_report_oid_human(rev: &str, report: &VerifyReportOid) -> Result<String, String> {
    let header_line = match &report.status {
        CommitmentStatus::Verified => format!("OK {}", sanitize_for_tty(rev)),
        other => format!("UNVERIFIED ({}) {}", other.kind_name(), sanitize_for_tty(rev)),
    };
    let digest_str = match &report.digest {
        Some(d) => to_hex(d),
        None => "<unavailable: shallow boundary>".to_owned(),
    };
    let shallow_note = if report.shallow_boundary_hit { " (shallow boundary reached)" } else { "" };
    let ancestry_desc = match &report.ancestry {
        AncestryCoverageOid::CompleteToRoots => "complete_to_roots".to_owned(),
        AncestryCoverageOid::ShallowBoundary { grafts } => format!("shallow_boundary ({} graft(s))", grafts.len()),
    };
    let fmt_str = report.commit_oid.format().as_str();
    let sub_line = if report.submodules.legacy_sha1_gitlinks > 0 || report.submodules.asserted_blake3_gitlinks > 0 || report.submodules.verified_submodules > 0
    {
        format!(
            "\n  submodules: {} legacy-{fmt_str}, {} asserted-blake3, {} verified",
            report.submodules.legacy_sha1_gitlinks, report.submodules.asserted_blake3_gitlinks, report.submodules.verified_submodules
        )
    } else {
        String::new()
    };
    let companion_line = if report.unknown_companion_algorithms.is_empty() {
        String::new()
    } else {
        format!("\n  unknown companion algorithms: {}", report.unknown_companion_algorithms.join(", "))
    };
    Ok(format!(
        "{}\n  blake3:  {}\n  status:  {}\n  ancestry: {}\n  commits: {} carrying, {} plain{}{}{}",
        header_line,
        digest_str,
        report.status.kind_name(),
        ancestry_desc,
        report.carrying_commits,
        report.plain_commits,
        shallow_note,
        sub_line,
        companion_line
    ))
}

/// Format a non-failing [`VerifyReport`] for human-readable `git bolt check` output (SHA-1 1.x compatibility API).
pub fn format_verify_report_human(rev: &str, report: &VerifyReport) -> Result<String, String> {
    format_verify_report_oid_human(rev, &VerifyReportOid::from(report))
}

/// Check a single revision's BLAKE3 chain plus optional `--expect` / `+blake3-` digest pins.
pub fn check_revision(repo: &mut GitRepo, rev: &str, expected_digest: Option<&B3Digest>, no_shallow: bool) -> Result<String, String> {
    let report = inspect_revision_oid(repo, rev, expected_digest, no_shallow, false)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    format_verify_report_oid_human(rev, &report)
}

/// Verify all refs in a repository in one pass (run alongside `git fsck`),
/// reusing one `VerifySession` across refs so shared history is verified once.
pub fn fsck_repo(repo: &mut GitRepo) -> Result<String, String> {
    fsck_repo_with_options(repo, true)
}

pub(crate) fn refs_with_detached_head(repo: &GitRepo) -> Result<Vec<(String, GitOid)>, String> {
    let mut refs = repo.for_each_ref_oid(None)?;
    if repo.head_symref()?.is_none() {
        let head_oid = repo.rev_parse_oid("HEAD")?;
        refs.push(("HEAD".to_owned(), head_oid));
    }
    Ok(refs)
}

/// Verify all refs in a repository with explicit `allow_shallow` control.
pub fn fsck_repo_with_options(repo: &mut GitRepo, allow_shallow: bool) -> Result<String, String> {
    let refs = refs_with_detached_head(repo)?;
    let ctx = ContextKeys::new();
    let missing_policy = load_missing_policy(repo)?;
    let mut session = VerifySession::new(allow_shallow);
    let mut checked = 0usize;
    let mut carrying_tips = 0usize;
    for (refname, oid) in &refs {
        if let Some(carries) = verify_single_ref(repo, &ctx, refname, oid, missing_policy, false, &mut session)? {
            checked += 1;
            if carries {
                carrying_tips += 1;
            }
        }
    }
    let carrying_commits = session.verified_carrying_commits();
    if carrying_commits == 0 {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked (0 carrying tips, 0 carrying commits — no BLAKE3 commitments verified)."))
    } else if carrying_tips == 0 {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked (0 carrying tips; {carrying_commits} carrying commit(s) verified in history)."))
    } else {
        Ok(format!("git-bolt fsck: {checked} ref(s) checked ({carrying_tips} carrying tip(s); {carrying_commits} carrying commit(s) verified)."))
    }
}

const DEFAULT_COVERAGE_PLAIN_LIMIT: usize = 10;

/// Report how many ref tips in the repository currently carry BLAKE3 headers
/// (truncating plain tips to 10 lines by default; see [`coverage_report_verbose`]).
pub fn coverage_report(repo: &mut GitRepo) -> Result<String, String> {
    coverage_report_verbose(repo, false)
}

/// Report how many ref tips carry BLAKE3 headers, printing all plain tips when `verbose` is true.
pub fn coverage_report_verbose(repo: &mut GitRepo, verbose: bool) -> Result<String, String> {
    let ctx = ContextKeys::new();
    let refs = repo.for_each_ref_oid(None)?;
    let missing_policy = load_missing_policy(repo)?;
    let mut session = VerifySession::new(true);
    let mut total_refs = 0usize;
    let mut carrying_refs = 0usize;
    let mut plain_refs: Vec<String> = Vec::new();
    for (refname, oid) in &refs {
        let commit_oid = match peel_to_commit_oid(repo, oid) {
            Ok(c) => c,
            Err(e) if e.kind == ChainErrorKind::NotACommit => continue,
            Err(e) => return Err(format!("ref {}: {}", sanitize_for_tty(refname), e.message)),
        };
        total_refs += 1;
        let rep = verify_ref_commit_in_session(repo, &ctx, &sanitize_for_tty(refname), &commit_oid, None, false, &mut session)?;
        if rep.tip_carries_lines {
            carrying_refs += 1;
        } else {
            plain_refs.push(refname.clone());
        }
    }
    let mut out = format!("git-bolt coverage (policy: bolt.missing={}): {carrying_refs}/{total_refs} ref tips carry BLAKE3 headers.", missing_policy.as_str());
    let limit = if verbose { plain_refs.len() } else { plain_refs.len().min(DEFAULT_COVERAGE_PLAIN_LIMIT) };
    for r in &plain_refs[..limit] {
        out.push_str(&format!("\n  plain tip: {}", sanitize_for_tty(r)));
    }
    if plain_refs.len() > limit {
        out.push_str(&format!("\n  ... and {} more (pass --verbose to list all)", plain_refs.len() - limit));
    }
    Ok(out)
}

/// Validate a digest-bound tag prefix (`<prefix>` in `<prefix>+blake3-<64-hex>`).
/// Fails closed on empty prefixes, leading `-`/`/`, trailing `/`/`.`, `.lock`,
/// consecutive `//` or `..`, `@{`, whitespace, ASCII control chars, Git ref
/// metacharacters, or an existing `+blake3-` suffix.
pub fn validate_tag_prefix(prefix: &str) -> Result<(), String> {
    if prefix.is_empty()
        || prefix.starts_with('-')
        || prefix.starts_with('/')
        || prefix.starts_with("refs/")
        || prefix.ends_with('/')
        || prefix.ends_with('.')
        || prefix.ends_with(".lock")
        || prefix.contains("//")
        || prefix.contains("..")
        || prefix.contains("@{")
    {
        return Err(format!("invalid tag prefix {:?}", sanitize_for_tty(prefix)));
    }
    if prefix.contains("+blake3-") {
        return Err(format!("tag prefix must not already contain '+blake3-': {:?}", sanitize_for_tty(prefix)));
    }
    if prefix.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')) {
        return Err(format!("tag prefix contains whitespace, control, or ref-metacharacters: {:?}", sanitize_for_tty(prefix)));
    }
    for component in prefix.split('/') {
        if component.is_empty() || component.starts_with('.') || component.ends_with(".lock") {
            return Err(format!("invalid path component in tag prefix {:?}", sanitize_for_tty(prefix)));
        }
    }
    Ok(())
}

/// Parse a digest-bound tag name `<prefix>+blake3-<64-lower-hex>` strictly.
pub fn parse_digest_bound_tag_name(tag: &str) -> Result<(&str, B3Digest), String> {
    let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
    let Some((prefix, hex_part)) = bare.rsplit_once("+blake3-") else {
        return Err(format!("tag {:?} is not digest-bound (expected <prefix>+blake3-<64-hex>)", sanitize_for_tty(bare)));
    };
    validate_tag_prefix(prefix)?;
    let dig = crate::hex::decode_lower_hex::<32>(hex_part).map_err(|e| format!("invalid BLAKE3 digest in tag {:?}: {e}", sanitize_for_tty(bare)))?;
    Ok((prefix, dig))
}

/// Strictly verify `rev` (`--strict --no-shallow`) and format `<prefix>+blake3-<64-hex>`.
pub fn format_bolt_tag(repo: &mut GitRepo, prefix: &str, rev: &str) -> Result<(String, GitOid, B3Digest), String> {
    validate_tag_prefix(prefix)?;
    let report = inspect_revision_oid(repo, rev, None, true, false)?;
    let dig = report.require_verified()?;
    let tag = format!("{prefix}+blake3-{}", to_hex(&dig));
    Ok((tag, report.commit_oid, dig))
}

/// Verify that `refs/tags/<tag>` exists, carries a strictly formatted
/// `<prefix>+blake3-<64-hex>` suffix, and resolves to a commit whose strictly
/// verified (`--strict --no-shallow`) canonical BLAKE3 ID equals `<64-hex>`.
pub fn verify_bolt_tag(repo: &mut GitRepo, tag: &str) -> Result<B3Digest, String> {
    let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
    let (_, expected) = parse_digest_bound_tag_name(bare)?;
    let full_ref = format!("refs/tags/{bare}");
    let out = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
    if !out.status.success() {
        return Err(format!("tag {:?} does not exist", sanitize_for_tty(bare)));
    }
    let report = inspect_revision_oid(repo, &full_ref, Some(&expected), true, false)?;
    report.require_verified()
}

/// Create (or verify if already pointing to the exact same commit) a digest-bound
/// Git tag `<prefix>+blake3-<64-hex>` on `rev`, after strictly verifying `rev`.
/// Creates an annotated tag by default (with message `message` or
/// `"<prefix> (blake3:<64-hex>)"`), or a lightweight tag when `lightweight` is true.
pub fn create_bolt_tag(repo: &mut GitRepo, prefix: &str, rev: &str, message: Option<&str>, lightweight: bool) -> Result<String, String> {
    let (tag, commit_oid, dig) = format_bolt_tag(repo, prefix, rev)?;
    let full_ref = format!("refs/tags/{tag}");
    let existing = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
    if existing.status.success() {
        let existing_oid = repo.rev_parse_oid(&full_ref)?;
        let existing_commit = peel_to_commit_oid(repo, &existing_oid)?;
        if existing_commit != commit_oid {
            return Err(format!("tag {:?} already exists on commit {} (requested {})", sanitize_for_tty(&tag), existing_commit.to_hex(), commit_oid.to_hex()));
        }
        let _ = verify_bolt_tag(repo, &tag)?;
        return Ok(tag);
    }

    let commit_hex = commit_oid.to_hex();
    let out = if lightweight {
        repo.run_output(["-c", "tag.gpgSign=false", "tag", "--", &tag, &commit_hex])?
    } else {
        let default_msg = format!("{prefix} (blake3:{})", to_hex(&dig));
        let msg = message.unwrap_or(&default_msg);
        repo.run_output(["-c", "tag.gpgSign=false", "tag", "-a", "-m", msg, "--", &tag, &commit_hex])?
    };
    if !out.status.success() {
        return Err(format!("git tag failed for {:?}: {}", sanitize_for_tty(&tag), String::from_utf8_lossy(&out.stderr).trim()));
    }
    if let Err(err) = verify_bolt_tag(repo, &tag) {
        let _ = repo.run_output(["tag", "-d", "--", &tag]);
        return Err(err);
    }
    Ok(tag)
}

/// Verify every tag under `refs/tags/` (or only `+blake3-` tags when
/// `only_digest_bound` is true), returning the number of tags verified.
pub fn verify_all_bolt_tags(repo: &mut GitRepo, only_digest_bound: bool) -> Result<usize, String> {
    let tags = repo.for_each_ref_oid(Some("refs/tags"))?;
    let mut verified = 0usize;
    for (refname, _) in tags {
        let bare = refname.strip_prefix("refs/tags/").unwrap_or(&refname);
        if only_digest_bound && !bare.contains("+blake3-") {
            continue;
        }
        let _ = verify_bolt_tag(repo, bare)?;
        verified += 1;
    }
    Ok(verified)
}

/// Read-only environment and hook diagnostics for `git bolt doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    pub lines: Vec<String>,
    pub ok: bool,
}

fn unquote_posix_single_quoted(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix('\'')?;
    let mut out = String::new();
    let mut cur = rest;
    while let Some(idx) = cur.find('\'') {
        out.push_str(&cur[..idx]);
        cur = &cur[idx + 1..];
        if let Some(after) = cur.strip_prefix("\\''") {
            out.push('\'');
            cur = after;
        } else {
            return Some((out, cur));
        }
    }
    None
}

/// Extract the configured `git-bolt` executable path from a `hook.bolt-*.command` value.
pub(crate) fn extract_hook_exe_path(cmd: &str) -> Option<String> {
    if let Some(rest) = cmd.trim().strip_prefix("[ -x ") {
        if let Some((path, tail)) = unquote_posix_single_quoted(rest) {
            if tail.starts_with(" ] ||") {
                return Some(path);
            }
        }
    }
    let tail = cmd.rsplit_once("; exec ").map_or(cmd.trim(), |(_, rhs)| rhs.trim());
    let tail = tail.strip_prefix("exec ").map_or(tail, str::trim_start);
    if tail.starts_with('\'') {
        let (path, _) = unquote_posix_single_quoted(tail)?;
        return Some(path);
    }
    let tok = tail.split_whitespace().next()?;
    (!tok.is_empty()).then(|| tok.to_owned())
}

fn git_version_line(git_bin: &Path) -> Option<String> {
    let out = scrubbed_git_cmd(git_bin, None).arg("--version").output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl DoctorReport {
    fn push(&mut self, level: &str, msg: impl std::fmt::Display) {
        if level == "FAIL" {
            self.ok = false;
        }
        self.lines.push(format!("{level} {msg}"));
    }
}

/// Run read-only onboarding and configuration diagnostics (`git bolt doctor`).
pub fn doctor_report() -> DoctorReport {
    let mut rep = DoctorReport { lines: Vec::new(), ok: true };

    let real_git = match resolve_real_git() {
        Ok(p) => p,
        Err(e) => {
            rep.push("FAIL", format!("git: {e}"));
            return rep;
        }
    };
    let ver = git_version_line(&real_git).unwrap_or_else(|| "unknown version".into());
    if supports_native_config_hooks(&real_git) {
        rep.push("PASS", format!("git: {} ({ver}; native config hooks supported)", real_git.display()));
    } else {
        rep.push("FAIL", format!("git: {} ({ver}; requires Git 2.56+ native config hooks)", real_git.display()));
    }

    #[cfg(unix)]
    {
        let sys_git = Path::new("/usr/bin/git");
        if is_executable_file(sys_git) {
            let sys_canon = fs::canonicalize(sys_git).unwrap_or_else(|_| sys_git.to_path_buf());
            if sys_canon != real_git && !supports_native_config_hooks(sys_git) {
                let sys_ver = git_version_line(sys_git).unwrap_or_else(|| "unknown version".into());
                rep.push(
                    "WARN",
                    format!(
                        "ide-git: /usr/bin/git ({sys_ver}) lacks Git 2.56+ hooks; IDEs hardcoding /usr/bin/git will bypass git-bolt (set git.path to {})",
                        real_git.display()
                    ),
                );
            }
        }
    }

    let mut configured = Vec::new();
    let mut missing_events = Vec::new();
    for event in HOOK_EVENTS {
        let key = format!("hook.bolt-{event}.command");
        let out = scrubbed_git_cmd(&real_git, None).args(["config", "--get-all", "--show-scope", &key]).output();
        match out {
            Ok(o) if o.status.success() => {
                configured.push(event);
                for raw in String::from_utf8_lossy(&o.stdout).lines() {
                    let (scope, cmd_str) = raw.split_once('\t').unwrap_or(("?", raw));
                    match extract_hook_exe_path(cmd_str) {
                        Some(exe) if is_executable_file(Path::new(&exe)) => rep.push("PASS", format!("hook.{event} ({scope}): {exe}")),
                        Some(exe) => rep.push(
                            "FAIL",
                            format!(
                                "hook.{event} ({scope}): binary missing or not executable: {exe} (reinstall git-bolt or run `git config --{scope} --remove-section hook.bolt-{event}`)"
                            ),
                        ),
                        None => rep.push("FAIL", format!("hook.{event} ({scope}): could not parse executable path from command")),
                    }
                }
            }
            _ => missing_events.push(event),
        }
    }
    match HookMode::classify(&configured) {
        Some(HookMode::Off) => {
            rep.push("INFO", "hooks: no `hook.bolt-*` entries configured (zero-hook mode; run `git bolt enable` for automatic read-only fetch verification + local notebook)");
        }
        Some(HookMode::ReadOnly) => {
            rep.push("PASS", "hooks: read-only verification mode (`reference-transaction` + local notebook; commits are never rewritten)");
        }
        Some(HookMode::StampCommits) => {}
        None => rep.push(
            "WARN",
            format!(
                "hooks: incomplete hook config (missing: {}); run `git bolt enable` or `git bolt enable --stamp-commits` to repair",
                missing_events.join(", ")
            ),
        ),
    }

    // Effective policy keys (works both inside and outside a repo).
    let missing_out = scrubbed_git_cmd(&real_git, None).args(["config", "--get", "--", "bolt.missing"]).output();
    match missing_out {
        Ok(o) if o.status.success() => match MissingPolicy::parse(String::from_utf8_lossy(&o.stdout).trim()) {
            Ok(p) => rep.push("PASS", format!("policy: bolt.missing = {}", p.as_str())),
            Err(e) => rep.push("FAIL", format!("policy: {e}")),
        },
        _ => rep.push("PASS", "policy: bolt.missing = ignore (default)"),
    }

    match scrubbed_git_cmd(&real_git, None).args(["config", "--type=bool", "--get", "--", "bolt.resign"]).output() {
        Ok(o) => match parse_git_bool_output("bolt.resign", &o) {
            Ok(Some(b)) => rep.push("PASS", format!("policy: bolt.resign = {b}")),
            Ok(None) => rep.push("PASS", "policy: bolt.resign = true (default)"),
            Err(e) => rep.push("FAIL", format!("policy: {e}")),
        },
        Err(e) => rep.push("WARN", format!("policy: could not read bolt.resign ({e})")),
    }

    // Notebook writability check (issue #141): catch read-only $HOME / sandboxed data dirs upfront.
    if env_flag_enabled("GIT_BOLT_NO_NOTEBOOK") {
        rep.push("INFO", "notebook: disabled via GIT_BOLT_NO_NOTEBOOK=1");
    } else {
        match Notebook::default_path().and_then(|p| crate::notebook::check_notebook_writable(&p).map(|()| p)) {
            Ok(nb_path) => rep.push("PASS", format!("notebook: {} (writable)", nb_path.display())),
            Err(e) => rep.push("FAIL", format!("notebook: {e}")),
        }
    }

    // Repository-specific checks (only when run inside a Git repository).
    if let Ok(mut repo) = GitRepo::open(None) {
        let fmt = repo.object_format.as_str();
        let shallow = repo.has_shallow_grafts();
        rep.push("PASS", format!("repo: objectFormat={fmt}, shallow={shallow}"));
        if shallow {
            rep.push("WARN", "repo: shallow clone cannot verify plain ancestry past `.git/shallow`");
        }
        if let Ok(po) = repo.run_output(["config", "--get-regexp", r"^remote\..*\.partialclonefilter$"]) {
            if po.status.success() && !po.stdout.is_empty() {
                rep.push("WARN", "repo: partial clone (`partialclonefilter`) is incompatible with git-bolt");
            }
        }
        if let HeadState::Commit { oid, carrying } = inspect_head_state(&mut repo) {
            let short = &oid.to_hex()[..7];
            if carrying {
                rep.push("PASS", format!("head: {short} carries BLAKE3 headers"));
            } else {
                rep.push("INFO", format!("head: {short} is plain (no BLAKE3 headers yet)"));
            }
        }
    } else {
        rep.push("INFO", "repo: not inside a Git repository (skipped repo checks)");
    }

    rep
}

enum HeadState {
    Unborn,
    Unavailable,
    Commit { oid: GitOid, carrying: bool },
    Invalid(String),
}

fn inspect_head_state(repo: &mut GitRepo) -> HeadState {
    let head_oid = match repo.rev_parse_oid("HEAD") {
        Ok(o) => o,
        Err(_) => {
            return if repo.head_symref().ok().flatten().is_some() { HeadState::Unborn } else { HeadState::Unavailable };
        }
    };
    let commit_oid = match peel_to_commit_oid(repo, &head_oid) {
        Ok(c) => c,
        Err(e) => return HeadState::Invalid(e.message),
    };
    match repo.read_object_oid(&commit_oid) {
        Ok((ObjKind::Commit, raw)) => match parse_commit_oid(raw, repo.object_format) {
            Ok(p) => HeadState::Commit { oid: commit_oid, carrying: matches!(p.class, CommitClassOid::Carrying { .. }) },
            Err(e) => HeadState::Invalid(format!("{} (unreadable: {})", &commit_oid.to_hex()[..7], e.message)),
        },
        Ok((kind, _)) => HeadState::Invalid(format!("{} (expected commit, got {})", &commit_oid.to_hex()[..7], kind.as_str())),
        Err(e) => HeadState::Invalid(format!("{} (unreadable: {})", &commit_oid.to_hex()[..7], e.message)),
    }
}

fn format_optional_file<T>(path: &Path, parse: impl FnOnce(&Path) -> Result<T, String>, fmt_ok: impl FnOnce(T) -> String) -> String {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => "none".to_owned(),
        Err(e) => format!("{} (invalid: {e})", path.display()),
        Ok(_) => match parse(path) {
            Ok(v) => format!("{} ({})", path.display(), fmt_ok(v)),
            Err(e) => format!("{} (invalid: {e})", path.display()),
        },
    }
}

/// Concise 5-line status summary for `git bolt status`.
pub fn status_report() -> Result<String, String> {
    let real_git = resolve_real_git()?;
    let configured: Vec<&str> = HOOK_EVENTS
        .iter()
        .copied()
        .filter(|event| {
            scrubbed_git_cmd(&real_git, None).args(["config", "--get", &format!("hook.bolt-{event}.command")]).output().is_ok_and(|o| o.status.success())
        })
        .collect();
    let hooks_line = match HookMode::classify(&configured) {
        Some(HookMode::Off) => "none (zero-hook mode; run `git bolt enable` for automatic fetch verification)".to_owned(),
        Some(HookMode::ReadOnly) => "read-only (reference-transaction + local notebook; commits untouched)".to_owned(),
        Some(HookMode::StampCommits) => "stamp-commits (all 4 hooks active)".to_owned(),
        None => format!("partial ({}; run `git bolt doctor`)", configured.join(", ")),
    };

    let nb_path = Notebook::default_path()?;
    let nb_line = match Notebook::count_entries_at(&nb_path) {
        Ok(n) => format!("{} ({n} entries)", nb_path.display()),
        Err(e) => format!("{} (invalid: {e})", nb_path.display()),
    };

    let mut opened_repo = GitRepo::open(None).ok();
    let root = opened_repo.as_ref().and_then(|r| r.work_tree()).unwrap_or_else(|| Path::new(".").to_path_buf());
    let policy_line = format_optional_file(
        &root.join(crate::pins::DEFAULT_POLICY_REL),
        |p| crate::pins::parse_policy_file(p, "repo"),
        |p| {
            format!(
                "{} signed-tag, {} pin; unlisted={}",
                p.signed_tags.len(),
                p.required_pins.len(),
                match p.unlisted {
                    crate::pins::UnlistedPolicy::Error => "error",
                    crate::pins::UnlistedPolicy::Ignore => "ignore",
                }
            )
        },
    );
    let lock_line = format_optional_file(&root.join(crate::pins::DEFAULT_LOCKFILE_REL), crate::pins::parse_lockfile, |m| format!("{} entries", m.len()));

    let repo_line = if let Some(ref mut repo) = opened_repo {
        let fmt = repo.object_format.as_str();
        let head_desc = match inspect_head_state(repo) {
            HeadState::Unborn => "unborn HEAD".to_owned(),
            HeadState::Unavailable => "HEAD unavailable".to_owned(),
            HeadState::Commit { oid, carrying } => {
                format!("HEAD {} ({})", &oid.to_hex()[..7], if carrying { "carrying" } else { "plain" })
            }
            HeadState::Invalid(e) => format!("HEAD invalid ({e})"),
        };
        format!("{fmt}, {head_desc}")
    } else {
        "not inside a Git repository".to_owned()
    };

    Ok(format!("hooks:    {hooks_line}\nnotebook: {nb_line}\npolicy:   {policy_line}\npins:     {lock_line}\nrepo:     {repo_line}"))
}

#[cfg(test)]
mod audit_harden_tests {
    use super::*;

    #[test]
    fn extract_hook_exe_path_parses_quoted_and_legacy_commands() {
        let cmd = hook_command("/opt/my 'dir'/git-bolt", "post-commit", true);
        assert_eq!(extract_hook_exe_path(&cmd).as_deref(), Some("/opt/my 'dir'/git-bolt"));
        assert_eq!(extract_hook_exe_path("'/usr/local/bin/git-bolt' __hook-post-commit").as_deref(), Some("/usr/local/bin/git-bolt"));
        assert_eq!(extract_hook_exe_path("exec /usr/local/bin/git-bolt __hook-post-commit").as_deref(), Some("/usr/local/bin/git-bolt"));
    }

    #[test]
    fn normalize_hook_exe_path_strips_windows_verbatim_prefix() {
        assert_eq!(normalize_hook_exe_path(r"\\?\C:\Users\john\.cargo\bin\git-bolt.exe", true), "C:/Users/john/.cargo/bin/git-bolt.exe");
        assert_eq!(normalize_hook_exe_path(r"\\?\UNC\server\share\git-bolt.exe", true), "//server/share/git-bolt.exe");
        assert_eq!(normalize_hook_exe_path("/usr/local/bin/git-bolt", false), "/usr/local/bin/git-bolt");
    }

    #[test]
    fn parse_ref_tx_lines_accepts_non_utf8_refname() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"0000000000000000000000000000000000000000 ");
        raw.extend_from_slice(b"1111111111111111111111111111111111111111 ");
        raw.extend_from_slice(b"refs/heads/bad-\xff-utf8\n");
        let (updates, fmt) = parse_ref_tx_lines(&raw, None).expect("non-UTF-8 refname must parse");
        assert_eq!(fmt, Some(ObjectFormat::Sha1));
        assert_eq!(updates.len(), 1);
        assert!(updates[0].refname.starts_with("refs/heads/bad-"));
    }
}
