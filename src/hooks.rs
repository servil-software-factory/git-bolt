//! Git 2.56+ native `[hook]` setup, hook handlers, `check`, `fsck`, and `coverage`.

use crate::canonical::{B3Digest, CANONICAL_PROFILE_ID, ContextKeys, sanitize_for_tty};
use crate::chain::{
    AncestryCoverageOid, ChainErrorKind, CommitClassOid, CommitmentStatus, DigestCache, StampOutcome, VerifyReport, VerifyReportOid, VerifySession,
    inspect_commit_chain_oid, parse_commit_oid, peel_to_commit_oid, stamp_commit_in_cache, verify_checked_out_submodules_oid_with_options,
    verify_commit_chain_in_session_oid,
};
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind, ObjectFormat, Oid, resolve_real_git, scrubbed_git_cmd};
use crate::hex::{agree, extract_blake3_pin_from_refname, to_hex};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::Command;

const MAX_HOOK_STDIN_BYTES: usize = MAX_METADATA_OBJECT_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MissingPolicy {
    Ignore,
    Warn,
    Error,
}

impl MissingPolicy {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ignore" => Ok(Self::Ignore),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!("invalid bolt.missing policy {other:?} (expected ignore, warn, or error)")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

const HOOK_EVENTS: [&str; 4] = ["post-commit", "post-merge", "post-rewrite", "reference-transaction"];

fn current_exe_str() -> Result<String, String> {
    let exe = env::current_exe().map_err(|e| format!("locate git-bolt executable: {e}"))?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    canon.to_str().map(|s| s.to_owned()).ok_or_else(|| "non-UTF-8 executable path".to_string())
}

fn global_git_cmd() -> Result<Command, String> {
    let real_git = resolve_real_git()?;
    Ok(scrubbed_git_cmd(&real_git, None))
}

fn run_git_config(global: bool, args: &[&str], ok_codes: &[i32]) -> Result<(), String> {
    let mut cmd = global_git_cmd()?;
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

/// Install Git 2.56+ native `[hook]` entries (`hook.bolt-*`; leaves `core.hooksPath` untouched).
pub fn enable_bolt(global: bool) -> Result<(), String> {
    let real_git = resolve_real_git()?;
    if !supports_native_config_hooks(&real_git) {
        return Err("git-bolt enable requires Git 2.56+ native config hooks (`git hook list`); \
             upgrade Git or wire the four hooks (`__hook-post-commit`, `__hook-post-merge`, \
             `__hook-post-rewrite`, `__hook-reference-transaction`) in your hook runner"
            .into());
    }
    let exe = current_exe_str()?;
    let q_exe = posix_single_quote(&exe);
    for event in HOOK_EVENTS {
        run_git_config(global, &["--replace-all", &format!("hook.bolt-{event}.event"), event], &[])?;
        run_git_config(global, &["--replace-all", &format!("hook.bolt-{event}.command"), &format!("{q_exe} __hook-{event}")], &[])?;
    }
    Ok(())
}

/// Remove the four `hook.bolt-*` config entries.
pub fn disable_bolt(global: bool) -> Result<(), String> {
    for event in HOOK_EVENTS {
        run_git_config(global, &["--unset-all", &format!("hook.bolt-{event}.event")], &[5])?;
        run_git_config(global, &["--unset-all", &format!("hook.bolt-{event}.command")], &[5])?;
    }
    Ok(())
}

/// Set the missing-header policy (`ignore` | `warn` | `error`) via `bolt.missing`.
pub fn set_missing_policy(global: bool, policy: &str) -> Result<(), String> {
    let parsed = MissingPolicy::parse(policy)?;
    run_git_config(global, &["bolt.missing", parsed.as_str()], &[])
}

fn read_bounded_stdin(limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = io::stdin().take(u64::try_from(limit + 1).unwrap());
    limited.read_to_end(&mut buf).map_err(|e| format!("read stdin: {e}"))?;
    if buf.len() > limit {
        return Err(format!("stdin exceeds {limit}-byte limit"));
    }
    Ok(buf)
}

fn load_resign_enabled(repo: &GitRepo) -> Result<bool, String> {
    let out = repo.run_output(["config", "--type=bool", "--get", "--", "bolt.resign"])?;
    match out.status.code() {
        Some(1) => Ok(true),
        Some(0) => match String::from_utf8_lossy(&out.stdout).trim() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!("invalid bolt.resign value {other:?} (expected true or false)")),
        },
        _ => Err(format!("invalid bolt.resign value: {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}

fn hook_disabled() -> bool {
    env::var("GIT_BOLT_SKIP_HOOK").as_deref() == Ok("1")
}

fn stamp_head(repo: &mut GitRepo, head_oid: GitOid) -> Result<(), String> {
    let resign_enabled = load_resign_enabled(repo)?;
    let mut cache = DigestCache::open_disk(&repo.common_dir, repo.object_format);
    let (new_oid, b3_commit, resigned) = match stamp_commit_in_cache(repo, &head_oid, &mut cache, resign_enabled)? {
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
    let sym = repo.run_output(["symbolic-ref", "-q", "HEAD"])?;
    let target_ref = match sym.status.code() {
        Some(0) => String::from_utf8(sym.stdout).map_err(|_| "non-UTF-8 symbolic-ref HEAD".to_string())?.trim_end_matches(['\r', '\n']).to_owned(),
        Some(1) => "HEAD".to_owned(),
        _ => return Err(format!("git symbolic-ref HEAD failed: {}", String::from_utf8_lossy(&sym.stderr).trim())),
    };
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

pub fn run_post_commit_hook() -> Result<(), String> {
    if hook_disabled() {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    stamp_head(&mut repo, head_oid)
}

pub fn run_post_merge_hook() -> Result<(), String> {
    if hook_disabled() || env::args().nth(2).as_deref() == Some("1") {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let head_oid = repo.rev_parse_oid("HEAD")?;
    let (kind, raw) = repo.read_object_oid(&head_oid).map_err(|e| e.message)?;
    if kind != ObjKind::Commit {
        return Ok(());
    }
    let parsed = parse_commit_oid(raw, repo.object_format).map_err(|e| e.message)?;
    if parsed.parents.len() < 2 {
        return Ok(());
    }
    let reflog = repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"])?;
    // Require positive reflog evidence of a freshly created local merge commit so disabled
    // reflogs cannot fail open and rewrite (or re-sign) a fast-forwarded foreign merge commit.
    let reflog_subj = String::from_utf8_lossy(&reflog.stdout);
    let head_hex = head_oid.to_hex();
    if !reflog.status.success() || !reflog_subj.contains(": Merge made by ") {
        if reflog.status.success() && reflog_subj.trim().is_empty() {
            let on_remote = repo.run_output(["for-each-ref", "--contains", &head_hex, "refs/remotes/"])?;
            if !(on_remote.status.success() && !on_remote.stdout.is_empty()) {
                eprintln!("git-bolt: skipped merge commit {} (reflog unavailable; enable core.logAllRefUpdates to stamp merges automatically)", &head_hex[..7]);
            }
        }
        return Ok(());
    }
    let on_remote = repo.run_output(["for-each-ref", "--contains", &head_hex, "refs/remotes/"])?;
    if on_remote.status.success() && !on_remote.stdout.is_empty() {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid)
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
    let mut saw_any = false;
    let mut head_was_rewritten = false;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        saw_any = true;
        if line.split(' ').nth(1) == Some(head_hex.as_str()) {
            head_was_rewritten = true;
            break;
        }
    }
    if saw_any && !head_was_rewritten {
        return Ok(());
    }
    stamp_head(&mut repo, head_oid)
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
    target: RefTargetOid,
}

fn load_missing_policy(repo: &GitRepo) -> Result<MissingPolicy, String> {
    match repo.config_get_checked("bolt.missing")? {
        None => Ok(MissingPolicy::Ignore),
        Some(raw) => MissingPolicy::parse(&raw),
    }
}

/// True for non-bare local branch and operational refs (`HEAD`, `refs/heads/*`,
/// `refs/stash`, `refs/notes/*`, `refs/bisect/*`, `refs/replace/*`, `*_HEAD`, `AUTO_MERGE`)
/// that Git updates locally without incoming remote commits; these are still verified for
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
        || refname.starts_with("refs/replace/")
        || refname.starts_with("refs/rewritten/")
}

/// Verify a single ref pointing to `new_oid`, enforcing optional `+blake3-` pins and `missing_policy`.
/// Returns `Ok(Some(tip_carries_lines))` for commit/commit-tag targets, or `Ok(None)` for unpinned non-commits.
fn verify_single_ref(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    refname: &str,
    new_oid: &GitOid,
    missing_policy: MissingPolicy,
    skip_local_when_ignore: bool,
    session: &mut VerifySession,
) -> Result<Option<bool>, String> {
    let b3_pin: Option<B3Digest> = extract_blake3_pin_from_refname(refname)?;
    let is_local_ref = is_local_operational_ref(repo.is_bare, refname);

    let commit_oid = match peel_to_commit_oid(repo, new_oid) {
        Ok(c) => c,
        Err(e) if e.kind == ChainErrorKind::NotACommit => {
            if b3_pin.is_some() {
                return Err(format!("ref {} pins a BLAKE3 commit digest but {}", sanitize_for_tty(refname), e.message));
            }
            return Ok(None);
        }
        Err(e) => return Err(format!("ref {}: {}", sanitize_for_tty(refname), e.message)),
    };

    // M3: Under `bolt.missing=ignore` on local operational/branch refs with no pin,
    // fast-skip ONLY genuinely plain (non-carrying) commits in O(1); if the tip carries
    // `bolt-*` headers (e.g. a tampered carrying commit fetched directly onto a local
    // branch via `git fetch origin bad:refs/heads/bad` or `git pull <url> <branch>`),
    // or carries malformed/stale headers, verify the full chain!
    if skip_local_when_ignore && is_local_ref && b3_pin.is_none() && missing_policy == MissingPolicy::Ignore {
        let (_, raw) = repo.read_object_oid(&commit_oid).map_err(|e| format!("ref {}: {}", sanitize_for_tty(refname), e.message))?;
        if let Ok(parsed) = parse_commit_oid(raw, repo.object_format)
            && matches!(parsed.class, CommitClassOid::Plain)
        {
            return Ok(None);
        }
    }

    let report = verify_commit_chain_in_session_oid(repo, ctx, &commit_oid, b3_pin.as_ref(), false, session)
        .map_err(|e| format!("ref {}: {}", sanitize_for_tty(refname), e.message))?;

    if !report.tip_carries_lines && !is_local_ref {
        match missing_policy {
            MissingPolicy::Error => return Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),
            MissingPolicy::Warn => eprintln!("git-bolt: warning: ref {} carries no BLAKE3 headers", sanitize_for_tty(refname)),
            MissingPolicy::Ignore => {}
        }
    }
    Ok(Some(report.tip_carries_lines))
}

fn verify_ref_batch_oid(repo: &mut GitRepo, updates: &[RefUpdateOid]) -> Result<(), String> {
    if updates.is_empty() {
        return Ok(());
    }
    let ctx = ContextKeys::new();
    let missing_policy = load_missing_policy(repo)?;
    let mut session = VerifySession::new_with_disk_cache(true, &repo.common_dir, repo.object_format, repo.has_shallow_grafts());

    for u in updates {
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
        let _ = verify_single_ref(repo, &ctx, &u.refname, &new_oid, missing_policy, true, &mut session)?;
    }
    session.persist_cache();
    Ok(())
}

/// Verify a batch of incoming ref updates under BLAKE3 chain integrity, `bolt.missing` policy,
/// and optional `+blake3-<64>` refname pins (SHA-1 1.x compatibility API).
pub fn verify_ref_batch(repo: &mut GitRepo, updates: &[RefUpdate]) -> Result<(), String> {
    let converted: Vec<RefUpdateOid> = updates
        .iter()
        .map(|u| RefUpdateOid {
            refname: u.refname.clone(),
            target: match &u.target {
                RefTarget::Delete => RefTargetOid::Delete,
                RefTarget::Object(o) => RefTargetOid::Object(GitOid::Sha1(*o)),
                RefTarget::Symbolic(s) => RefTargetOid::Symbolic(s.clone()),
            },
        })
        .collect();
    verify_ref_batch_oid(repo, &converted)
}

fn parse_ref_tx_token_with_format(tok: &str, label: &str, expected: Option<ObjectFormat>) -> Result<(RefTargetOid, Option<ObjectFormat>), String> {
    if let Some(sym) = tok.strip_prefix("ref:") {
        if sym.is_empty() {
            return Err(format!("malformed reference-transaction {label}: empty symbolic target"));
        }
        Ok((RefTargetOid::Symbolic(sym.to_owned()), None))
    } else {
        let fmt = match tok.len() {
            40 => ObjectFormat::Sha1,
            64 => ObjectFormat::Sha256,
            _ => return Err(format!("malformed reference-transaction {label} {tok:?}: expected 40-hex sha1 or 64-hex sha256 oid")),
        };
        if let Some(exp) = expected
            && fmt != exp
        {
            return Err(format!(
                "malformed reference-transaction {label} {tok:?}: expected {} ({} hex chars), got {}",
                exp.as_str(),
                exp.hex_len(),
                fmt.as_str()
            ));
        }
        let oid = GitOid::from_hex(tok, fmt).map_err(|e| format!("malformed reference-transaction {label} {tok:?}: {e}"))?;
        let target = if oid.is_zero() { RefTargetOid::Delete } else { RefTargetOid::Object(oid) };
        Ok((target, Some(fmt)))
    }
}

fn parse_ref_transaction_lines_with_format(stdin_bytes: &[u8], expected: Option<ObjectFormat>) -> Result<(Vec<RefUpdateOid>, Option<ObjectFormat>), String> {
    let text = std::str::from_utf8(stdin_bytes).map_err(|_| "reference-transaction stdin is not valid UTF-8".to_string())?;
    if text.is_empty() {
        return Ok((Vec::new(), None));
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let mut updates = Vec::new();
    let mut detected_fmt = expected;
    for line in trimmed.split('\n') {
        if line.is_empty() {
            return Err("malformed reference-transaction record: empty line".into());
        }
        let Some((old_s, rest)) = line.split_once(' ') else {
            return Err("malformed reference-transaction record: missing first ASCII space".into());
        };
        let Some((new_s, refname)) = rest.split_once(' ') else {
            return Err("malformed reference-transaction record: missing second ASCII space".into());
        };
        if refname.is_empty() || refname.contains(' ') {
            return Err("malformed reference-transaction record: invalid refname".into());
        }
        let (_, old_fmt) = parse_ref_tx_token_with_format(old_s, "old ID", detected_fmt)?;
        if detected_fmt.is_none() {
            detected_fmt = old_fmt;
        }
        let (target, new_fmt) = parse_ref_tx_token_with_format(new_s, "new ID", detected_fmt)?;
        if detected_fmt.is_none() {
            detected_fmt = new_fmt;
        }
        updates.push(RefUpdateOid { refname: refname.to_owned(), target });
    }
    Ok((updates, detected_fmt))
}

/// Strictly parse Git `reference-transaction` stdin lines on exact ASCII spaces (`0x20`) (SHA-1 1.x compatibility API).
pub fn parse_ref_transaction_lines(stdin_bytes: &[u8]) -> Result<Vec<RefUpdate>, String> {
    let (updates, _) = parse_ref_transaction_lines_with_format(stdin_bytes, Some(ObjectFormat::Sha1))?;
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

fn open_repo_for_ref_tx() -> Result<GitRepo, String> {
    match env::var_os("GIT_DIR").filter(|v| !v.is_empty()) {
        Some(gd) => GitRepo::open_with_git_dir(std::path::Path::new(&gd)),
        None => GitRepo::open(None),
    }
}

pub fn run_reference_transaction_hook(phase: &str) -> Result<(), String> {
    if env::var("GIT_BOLT_SKIP_HOOK").as_deref() == Ok("1") {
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
    let (updates, detected_fmt) = parse_ref_transaction_lines_with_format(&stdin_bytes, None)?;
    let needs_repo = updates.iter().any(|u| {
        matches!(u.target, RefTargetOid::Object(_)) || (matches!(u.target, RefTargetOid::Symbolic(_)) && u.refname.contains(crate::hex::BLAKE3_PREFIX))
    });
    if !needs_repo {
        if let Some(fmt) = detected_fmt
            && let Ok(repo) = open_repo_for_ref_tx()
            && fmt != repo.object_format
        {
            return Err(format!("reference-transaction OID format {} does not match repository object format {}", fmt.as_str(), repo.object_format.as_str()));
        }
        return Ok(());
    }
    let mut repo = open_repo_for_ref_tx()?;
    if let Some(fmt) = detected_fmt
        && fmt != repo.object_format
    {
        return Err(format!("reference-transaction OID format {} does not match repository object format {}", fmt.as_str(), repo.object_format.as_str()));
    }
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
    let commit_oid = peel_to_commit_oid(repo, &oid).map_err(|e| e.message)?;

    let pin_dig = extract_blake3_pin_from_refname(&full_ref)?;
    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {
        format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))
    })?;

    let mut report = inspect_commit_chain_oid(repo, &ctx, &commit_oid, want_dig.as_ref(), !no_shallow, true).map_err(|e| e.message)?;
    if verify_submodules && report.status == CommitmentStatus::Verified {
        verify_checked_out_submodules_oid_with_options(repo, &ctx, &mut report, !no_shallow).map_err(|e| e.message)?;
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
    let (commit_key, legacy_gl_key) = match report.commit_oid.format() {
        ObjectFormat::Sha1 => ("commit_sha1", "legacy_sha1_gitlinks"),
        ObjectFormat::Sha256 => ("commit_sha256", "legacy_sha256_gitlinks"),
    };
    format!(
        "{{\n  \"profile\": {},\n  \"{commit_key}\": {},\n  \"blake3\": {digest_json},\n  \"status\": {},\n  \"status_detail\": {status_detail},\n  \"unknown_companion_algorithms\": [{}],\n  \"ancestry\": {{\n    \"kind\": {},\n    \"shallow_grafts\": [{grafts_json}]\n  }},\n  \"submodules\": {{\n    \"{legacy_gl_key}\": {},\n    \"asserted_blake3_gitlinks\": {},\n    \"verified_submodules\": {}\n  }},\n  \"commits\": {{\n    \"carrying\": {},\n    \"plain\": {}\n  }}\n}}",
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
    let legacy_gl_label = match report.commit_oid.format() {
        ObjectFormat::Sha1 => "legacy-sha1",
        ObjectFormat::Sha256 => "legacy-sha256",
    };
    let sub_line = if report.submodules.legacy_sha1_gitlinks > 0 || report.submodules.asserted_blake3_gitlinks > 0 || report.submodules.verified_submodules > 0
    {
        format!(
            "\n  submodules: {} {legacy_gl_label}, {} asserted-blake3, {} verified",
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
    match &report.status {
        CommitmentStatus::Malformed { message } | CommitmentStatus::DigestMismatch { message } => return Err(message.clone()),
        _ => {}
    }
    format_verify_report_oid_human(rev, &report)
}

/// Verify all refs in a repository in one pass (run alongside `git fsck`),
/// reusing one `VerifySession` across refs so shared history is verified once.
pub fn fsck_repo(repo: &mut GitRepo) -> Result<String, String> {
    fsck_repo_with_options(repo, true)
}

/// Verify all refs in a repository with explicit `allow_shallow` control.
pub fn fsck_repo_with_options(repo: &mut GitRepo, allow_shallow: bool) -> Result<String, String> {
    let mut refs = repo.for_each_ref_oid(None)?;
    let sym = repo.run_output(["symbolic-ref", "-q", "HEAD"])?;
    match sym.status.code() {
        Some(0) => {}
        Some(1) => {
            let head_oid = repo.rev_parse_oid("HEAD")?;
            refs.push(("HEAD".to_owned(), head_oid));
        }
        _ => {
            return Err(format!("git symbolic-ref HEAD failed: {}", String::from_utf8_lossy(&sym.stderr).trim()));
        }
    }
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
        let rep = verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, false, &mut session).map_err(|e| e.message)?;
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
