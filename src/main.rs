use git_bolt::anchor::{AnchorTagOptions, create_anchor_tag, verify_all_anchor_tags, verify_anchor_tag_with_options};
use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{ChainError, ChainErrorKind, CommitmentStatus, compute_commit_tree_digest_oid, peel_to_commit_oid, verify_commit_chain_oid};
use git_bolt::git::{GitOid, GitRepo, resolve_real_git, scrubbed_git_cmd};
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::{
    MissingPolicy, coverage_report_verbose, create_bolt_tag, disable_bolt, doctor_report, enable_bolt, enable_bolt_read_only, format_bolt_tag,
    format_verify_report_oid_human, format_verify_report_oid_json, fsck_repo_with_options, inspect_revision_oid, run_post_commit_hook, run_post_merge_hook,
    run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy, status_report,
};
use git_bolt::notebook::{Notebook, scan_repo_to_path};
use git_bolt::pins::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LockEntry, PinError, PinFailureKind, PinOptions, PinVerifyReport, PolicyLayer, UnlistedPolicy,
    collect_workflow_files, default_user_policy_path, lock_pins, parse_lockfile, parse_policy_file, verify_pins,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
git-bolt — zero-mutation BLAKE3 integrity for Git

Commands:
  git bolt enable [options]             install read-only fetch verification + local notebook
  git bolt disable [--global|--local]   remove git-bolt hooks (default: --global)
  git bolt verify [pins|tag|history]    verify notebook, tags, workflow pins, or commit history
  git bolt tag <name> [<rev>] [opts]    create a signed BLAKE3 anchor tag (`Bolt-Tree` + `Bolt-Commit`)
  git bolt lock [options]               update `.bolt/pins.lock` for workflow SHA pins (Dependabot-safe)
  git bolt scan [options]               read-only scan & verify against your local BLAKE3 notebook
  git bolt fetch [options] [-- ...]     zero-hook `git fetch` + immediate notebook & tag verification
  git bolt id [<rev>] [--tree|--commit] print a commit's 64-hex BLAKE3 digest (default: --commit)
  git bolt status                       show active hooks, notebook, policy, and lockfile summary
  git bolt doctor                       diagnose Git version, hooks, policy, and repo compatibility

Exit codes: 0 = verified, 1 = missing pin / policy / usage error, 2 = COLLISION / DIGEST MISMATCH.
Run `git bolt help <command>` (or `git bolt <command> --help`) for options.
";

struct CliErr {
    code: u8,
    msg: String,
}

impl CliErr {
    fn from_msg(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        // Match explicit uppercase cryptographic-collision markers emitted by library verifiers
        // (never arbitrary lowercase refnames or directory paths containing the word "collision").
        let code = if msg.contains("COLLISION DETECTED")
            || msg.contains("DIGEST MISMATCH")
            || msg.contains("BLAKE3 digest mismatch")
            || msg.contains("BLAKE3 MISMATCH")
            || msg.contains("blake3 mismatch")
        {
            2
        } else {
            1
        };
        Self { code, msg }
    }

    fn from_pin(err: PinError) -> Self {
        let code = match err.kind {
            PinFailureKind::Collision => 2,
            PinFailureKind::PolicyOrMissing => 1,
        };
        Self { code, msg: err.message }
    }
}

impl From<String> for CliErr {
    fn from(s: String) -> Self {
        Self::from_msg(s)
    }
}

impl From<&str> for CliErr {
    fn from(s: &str) -> Self {
        Self::from_msg(s)
    }
}

impl From<ChainError> for CliErr {
    fn from(e: ChainError) -> Self {
        let code = if e.kind == ChainErrorKind::Mismatch { 2 } else { 1 };
        Self { code, msg: e.message }
    }
}

type CliResult = Result<(), CliErr>;

fn subcommand_help(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "enable" => {
            "usage: git bolt enable [--global | --local] [--missing ignore|warn|error] [--stamp-commits]\n\nInstall Git 2.54+ read-only `reference-transaction` verification + sharded local notebook (commits are never rewritten). Pass `--stamp-commits` for optional per-commit `bolt-*` headers.\n"
        }
        "disable" => "usage: git bolt disable [--global | --local]\n\nRemove `hook.bolt-*` and `bolt.notebook` config entries (default: --global).\n",
        "verify" => {
            "usage:\n  git bolt verify [--personal] [--full-history] [--notebook <path>] [--read-only] [--no-shallow] [--skip-pins] [--verify-sig]\n  git bolt verify pins [<path>...] [--policy <path>] [--lockfile <path>] [--personal] [--full-history] [--unlisted error|ignore] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n  git bolt verify tag <name> [--allow-unsigned] [--tree-only] [--strict] [--no-shallow]\n  git bolt verify history [<rev>] [--expect <64-hex>] [--strict] [--no-shallow] [--verify-submodules] [--all-refs] [--json]\n"
        }
        "tag" => {
            "usage:\n  git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]\n  git bolt tag <prefix> [<rev>] --format [--strict]\n  git bolt tag --verify <tag> [--verify-sig] [--strict]\n  git bolt tag --verify-all [--only-digest-bound] [--verify-sig] [--strict]\n\nCreate a signed (`-s`, default) or annotated (`--unsigned`) BLAKE3 anchor tag embedding both `Bolt-Tree:` and `Bolt-Commit:`. Pass `--digest-name` to append `+blake3-<64-hex>` to the tag name.\n"
        }
        "lock" => {
            "usage: git bolt lock [<path>...] [--policy <path>] [--lockfile <path>] [--check] [--full-history] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n\nCompute and atomically update `.bolt/pins.lock` for workflow SHA pins without modifying workflow YAML files.\n"
        }
        "scan" => {
            "usage: git bolt scan [--notebook <path>] [--no-shallow] [--read-only]\n\nRead-only scan of reachable commits, trees, and blobs against your local BLAKE3 notebook.\n"
        }
        "fetch" => {
            "usage: git bolt fetch [--notebook <path>] [--read-only] [--verify-sig] [--] [<git-fetch-args>...]\n\nRun stock `git fetch` (works on any Git version) and immediately verify fetched refs against your notebook and anchored tags.\n"
        }
        "id" => {
            "usage: git bolt id [<rev>] [--commit | --tree]\n\nPrint a commit's canonical 64-hex BLAKE3 commit digest (default: --commit) or shallow-friendly tree digest (--tree).\n"
        }
        "status" => "usage: git bolt status\n\nPrint a concise summary of active hooks, local notebook, policy, lockfile, and current repository.\n",
        "doctor" => "usage: git bolt doctor\n\nRead-only check of Git 2.54+ availability, hook setup, policy, and repository compatibility.\n",
        "check" => "usage: git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]\n",
        "verify history" => {
            "usage: git bolt verify history [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--all-refs] [--json]\n"
        }
        "fsck" => "usage: git bolt fsck [--no-shallow]\n",
        "policy" => "usage: git bolt policy --missing ignore|warn|error [--global | --local]\n",
        "coverage" => "usage: git bolt coverage [-v | --verbose]\n",
        "version" => "usage: git bolt version\n",
        _ => return None,
    })
}

fn main() -> ExitCode {
    let mut args: Vec<String> = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("git-bolt: error: non-UTF-8 command-line argument");
                return ExitCode::from(1);
            }
        }
    }
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "help" {
        if let Some(sub) = args.get(1) {
            if let Some(help) = subcommand_help(sub) {
                print!("{help}");
                return ExitCode::SUCCESS;
            }
            eprintln!("git-bolt: error: unknown subcommand {sub:?}\n\n{USAGE}");
            return ExitCode::from(1);
        }
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let res: CliResult = match args[0].as_str() {
        "__hook-post-commit" => run_post_commit_hook().map_err(CliErr::from),
        "__hook-post-merge" => run_post_merge_hook().map_err(CliErr::from),
        "__hook-post-rewrite" => run_post_rewrite_hook().map_err(CliErr::from),
        "__hook-reference-transaction" => run_reference_transaction_hook(args.get(1).map_or("", String::as_str)).map_err(CliErr::from),
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "verify" => cmd_verify(&args[1..]),
        "tag" => cmd_tag(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "fetch" => cmd_fetch(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "check" => cmd_verify_history(&args[1..], "check"),
        "fsck" => cmd_fsck(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "-V" | "--version" | "version" => no_args(&args[1..], "version", || {
            println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }),
        other => Err(CliErr { code: 1, msg: format!("unknown subcommand {other:?}\n\n{USAGE}") }),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("git-bolt: error: {}", err.msg);
            ExitCode::from(err.code)
        }
    }
}

#[derive(Default)]
struct ScopeFlags {
    global: bool,
    local: bool,
}

impl ScopeFlags {
    fn take(&mut self, arg: &str) -> bool {
        match arg {
            "--global" => {
                self.global = true;
                true
            }
            "--local" => {
                self.local = true;
                true
            }
            _ => false,
        }
    }

    fn resolve(self, default_global: bool) -> Result<bool, String> {
        if self.global && self.local {
            return Err("cannot pass both --global and --local".into());
        }
        Ok(if default_global { !self.local } else { self.global })
    }
}

fn print_help(cmd: &str) -> CliResult {
    print!("{}", subcommand_help(cmd).expect("known subcommand help key"));
    Ok(())
}

fn set_exclusive<T: Copy + Eq>(slot: &mut Option<T>, val: T, err: &str) -> Result<(), CliErr> {
    if slot.is_some_and(|prev| prev != val) {
        return Err(err.into());
    }
    *slot = Some(val);
    Ok(())
}

fn verify_tags_then_scan(
    repo: &mut GitRepo,
    notebook_path: &Path,
    verify_sig: bool,
    allow_shallow: bool,
    read_only: bool,
) -> Result<(git_bolt::notebook::ScanReport, usize), String> {
    // Always verify anchor tags BEFORE recording new observations in the notebook so objects
    // rejected by a signed anchor tag never poison the local notebook.
    let tags = verify_all_anchor_tags(repo, true, verify_sig, false, allow_shallow)?;
    let scan = scan_repo_to_path(repo, notebook_path, allow_shallow, read_only)?;
    Ok((scan, tags))
}

fn format_scan_tag_summary(scan: &git_bolt::notebook::ScanReport, tags: usize) -> String {
    format!(
        "{} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {tags} anchored tag(s)",
        scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched
    )
}

fn resolve_notebook_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    explicit.map_or_else(Notebook::default_path, Ok)
}

fn parse_remote_map_arg(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("--map requires `<slug>=<url>`, got {raw:?}"));
    };
    if k.is_empty() || v.is_empty() {
        return Err(format!("--map requires non-empty `<slug>=<url>`, got {raw:?}"));
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn no_args(args: &[String], cmd: &str, run: impl FnOnce() -> CliResult) -> CliResult {
    match args {
        [] => run(),
        [a] if matches!(a.as_str(), "-h" | "--help") => print_help(cmd),
        [other, ..] => Err(CliErr { code: 1, msg: format!("unknown option for {cmd}: {other}") }),
    }
}

fn check_commitment_status(status: &CommitmentStatus) -> CliResult {
    match status {
        CommitmentStatus::DigestMismatch { message } => Err(CliErr { code: 2, msg: message.clone() }),
        other => match other.failure_message() {
            Some(msg) => Err(CliErr { code: 1, msg: msg.to_owned() }),
            None => Ok(()),
        },
    }
}

#[derive(Default)]
struct PinCliArgs {
    policy: Option<PathBuf>,
    lockfile: Option<PathBuf>,
    personal: bool,
    opts: PinOptions,
}

impl PinCliArgs {
    fn take(&mut self, arg: &str, it: &mut std::slice::Iter<'_, String>, allow_personal: bool) -> Result<bool, String> {
        match arg {
            "--policy" => self.policy = Some(PathBuf::from(it.next().ok_or("--policy requires a path")?)),
            "--lockfile" => self.lockfile = Some(PathBuf::from(it.next().ok_or("--lockfile requires a path")?)),
            "--personal" if allow_personal => self.personal = true,
            "--full-history" => self.opts.full_history = true,
            "--allow-custom-remotes" => self.opts.allow_custom_remotes = true,
            "--github-base" => self.opts.github_base = it.next().ok_or("--github-base requires a URL")?.clone(),
            "--map" => {
                let (k, v) = parse_remote_map_arg(it.next().ok_or("--map requires `<slug>=<url>`")?)?;
                self.opts.remote_map.insert(k, v);
            }
            "--unlisted" => {
                let raw = it.next().ok_or("--unlisted requires `error` or `ignore`")?;
                self.opts.unlisted_override = Some(UnlistedPolicy::parse(raw)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn load_policy(&self, root: &Path) -> Result<Vec<PolicyLayer>, String> {
        let mut layers = Vec::new();
        if let Some(p) = self.policy.as_deref() {
            layers.push(parse_policy_file(p, "policy")?);
        }
        let mut push_if_present = |p: &Path, label: &str| -> Result<(), String> {
            if default_path_present(p)? {
                layers.push(parse_policy_file(p, label)?);
            }
            Ok(())
        };
        if self.policy.is_none() {
            push_if_present(&root.join(DEFAULT_POLICY_REL), "repo")?;
        }
        if self.personal {
            if let Ok(repo) = GitRepo::open(None) {
                push_if_present(&repo.git_dir.join("bolt").join("policy"), "local-personal")?;
            }
            if let Some(user_pol) = default_user_policy_path() {
                push_if_present(&user_pol, "user-personal")?;
            }
        }
        Ok(layers)
    }

    /// Return `Ok(None)` when no lockfile exists (and none was explicitly passed), or
    /// `Ok(Some(entries))` when a lockfile was present (even if empty).
    fn load_lockfile(&self, root: &Path) -> Result<Option<BTreeMap<(String, GitOid), LockEntry>>, String> {
        match &self.lockfile {
            Some(p) => parse_lockfile(p).map(Some),
            None => {
                let def = root.join(DEFAULT_LOCKFILE_REL);
                if default_path_present(&def)? { parse_lockfile(&def).map(Some) } else { Ok(None) }
            }
        }
    }

    fn verify_and_print(&self, wf: &[PathBuf], layers: &[PolicyLayer], locks: &BTreeMap<(String, GitOid), LockEntry>) -> Result<PinVerifyReport, CliErr> {
        let report = verify_pins(wf, layers, locks, &self.opts).map_err(CliErr::from_pin)?;
        for line in &report.verified_lines {
            println!("{line}");
        }
        Ok(report)
    }
}

/// Resolve the repository worktree root (when inside a non-bare Git repo), else `.`.
fn repo_worktree_root() -> PathBuf {
    GitRepo::open(None).ok().and_then(|r| r.work_tree()).unwrap_or_else(|| PathBuf::from("."))
}

/// Distinguish genuinely absent (`NotFound` -> `Ok(false)`) from symlinks, directories,
/// permission errors, or regular files (`Ok(true)` so strict parsers fail closed on bad types).
fn default_path_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn repo_rel_path(root: &Path, rel: &Path) -> PathBuf {
    let at_root = fs::canonicalize(".").ok().zip(fs::canonicalize(root).ok()).is_some_and(|(a, b)| a == b);
    if at_root { rel.to_path_buf() } else { root.join(rel) }
}

fn discover_workflows(root: &Path, explicit_paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut paths = explicit_paths.to_vec();
    if paths.is_empty() {
        let def_wf = repo_rel_path(root, &Path::new(".github").join("workflows"));
        if default_path_present(&def_wf)? {
            paths.push(def_wf);
        }
    }
    collect_workflow_files(&paths)
}

fn cmd_enable_disable(args: &[String], enable: bool) -> CliResult {
    let cmd = if enable { "enable" } else { "disable" };
    let mut scope = ScopeFlags::default();
    let mut stamp_commits = false;
    let mut missing: Option<MissingPolicy> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "-h" | "--help") {
            return print_help(cmd);
        }
        if enable && a == "--stamp-commits" {
            stamp_commits = true;
            continue;
        }
        if enable && a == "--missing" {
            let raw = it.next().ok_or("--missing requires ignore, warn, or error")?;
            missing = Some(MissingPolicy::parse(raw)?);
            continue;
        }
        if !scope.take(a) {
            return Err(format!("unknown option: {a}").into());
        }
    }
    let global = scope.resolve(true)?;
    let label = if global { "global" } else { "local" };
    if enable {
        if stamp_commits {
            enable_bolt(global)?;
            println!("Enabled git-bolt ({label} per-commit stamping `hook.bolt-*` + local notebook; `core.hooksPath` untouched).");
        } else {
            enable_bolt_read_only(global)?;
            println!("Enabled git-bolt ({label} read-only verification + local notebook; commits are never rewritten).");
        }
        if let Some(pol) = missing {
            set_missing_policy(global, pol.as_str())?;
            println!("Set bolt.missing = {} ({label}).", pol.as_str());
        }
    } else {
        disable_bolt(global)?;
        println!("Disabled git-bolt ({label}).");
    }
    Ok(())
}

fn cmd_policy(args: &[String]) -> CliResult {
    let mut missing: Option<&str> = None;
    let mut scope = ScopeFlags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            return print_help("policy");
        }
        if scope.take(arg) {
            continue;
        }
        match arg.as_str() {
            "--missing" => missing = Some(it.next().ok_or("--missing requires ignore, warn, or error")?.as_str()),
            other => return Err(format!("unknown option for policy: {other}").into()),
        }
    }
    let global = scope.resolve(false)?;
    let pol = missing.ok_or("usage: git bolt policy --missing ignore|warn|error [--global | --local]")?;
    set_missing_policy(global, pol)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(())
}

fn cmd_coverage(args: &[String]) -> CliResult {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("coverage"),
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option for coverage: {other}").into()),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", coverage_report_verbose(&mut repo, verbose)?);
    Ok(())
}

fn cmd_id(args: &[String]) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut tree_mode: Option<bool> = None;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("id"),
            "--tree" => set_exclusive(&mut tree_mode, true, "cannot pass both --tree and --commit")?,
            "--commit" => set_exclusive(&mut tree_mode, false, "cannot pass both --tree and --commit")?,
            other if other.starts_with('-') => return Err(format!("unknown option for id: {other}").into()),
            other => {
                if rev.is_some() {
                    return Err("usage: git bolt id [<rev>] [--commit | --tree]".into());
                }
                rev = Some(other);
            }
        }
    }
    let target = rev.unwrap_or("HEAD");
    let mut repo = GitRepo::open(None)?;
    let oid = repo.rev_parse_oid(target)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();
    if tree_mode == Some(true) {
        let dig = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid)?;
        println!("{}", to_hex(&dig));
    } else {
        let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, true, true)?;
        check_commitment_status(&report.status)?;
        let dig = report.digest.ok_or_else(|| "missing computed tip digest".to_string())?;
        println!("{}", to_hex(&dig));
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> CliResult {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => return print_help("verify"),
            "pins" => return cmd_verify_pins(&args[1..]),
            "tag" => return cmd_verify_tag(&args[1..]),
            "history" => return cmd_verify_history(&args[1..], "verify history"),
            _ => {}
        }
    }
    cmd_verify_all(args)
}

fn cmd_verify_all(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut skip_pins = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify"),
            "--expect" | "--strict" | "--verify-submodules" | "--json" | "--all-refs" => {
                return cmd_verify_history(args, "verify history");
            }
            "--notebook" => nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a path")?)),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            "--verify-sig" => verify_sig = true,
            "--skip-pins" => skip_pins = true,
            other if pin_args.take(other, &mut it, true)? => {}
            other if !other.starts_with('-') => return cmd_verify_history(args, "verify history"),
            other => return Err(format!("unknown option for verify: {other}").into()),
        }
    }

    let path = resolve_notebook_path(nb_path)?;
    let mut repo = GitRepo::open(None)?;
    let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
    let (scan, tags) = verify_tags_then_scan(&mut repo, &path, verify_sig, !no_shallow, read_only)?;

    let pin_summary = if skip_pins {
        "pins skipped".to_owned()
    } else {
        let wf_files = discover_workflows(&root, &[])?;
        let layers = pin_args.load_policy(&root)?;
        let locks = pin_args.load_lockfile(&root)?;
        let configured = !layers.is_empty() || locks.is_some() || pin_args.opts.unlisted_override.is_some() || pin_args.personal;
        if !configured {
            if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
        } else {
            let pr = pin_args.verify_and_print(&wf_files, &layers, &locks.unwrap_or_default())?;
            format!("{} pin(s) verified", pr.pins_verified)
        }
    };

    println!("git-bolt verify: OK ({}; {pin_summary})", format_scan_tag_summary(&scan, tags));
    Ok(())
}

fn cmd_verify_pins(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify"),
            other if pin_args.take(other, &mut it, true)? => {}
            other if other.starts_with('-') => return Err(format!("unknown option for verify pins: {other}").into()),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths)?;
    let layers = pin_args.load_policy(&root)?;
    let locks = pin_args.load_lockfile(&root)?.unwrap_or_default();
    if wf_files.is_empty() && locks.is_empty() {
        return Err("no workflow files or `.bolt/pins.lock` found".into());
    }
    let report = pin_args.verify_and_print(&wf_files, &layers, &locks)?;
    println!(
        "git-bolt verify pins: {} file(s) scanned, {} pin(s) verified ({} skipped unlisted, {} unique remote commit(s) checked)",
        report.files_scanned, report.pins_verified, report.pins_skipped_unlisted, report.unique_commits_checked
    );
    Ok(())
}

fn cmd_verify_tag(args: &[String]) -> CliResult {
    let mut tag: Option<String> = None;
    let mut allow_unsigned = false;
    let mut tree_only = false;
    let mut strict = false;
    let mut no_shallow = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return print_help("verify"),
            "--allow-unsigned" => allow_unsigned = true,
            "--tree-only" => tree_only = true,
            "--strict" => strict = true,
            "--no-shallow" => no_shallow = true,
            other if other.starts_with('-') => return Err(format!("unknown option for verify tag: {other}").into()),
            other => {
                if tag.is_some() {
                    return Err("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only] [--strict] [--no-shallow]".into());
                }
                tag = Some(other.to_owned());
            }
        }
    }
    let name = tag.ok_or("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only] [--strict] [--no-shallow]")?;
    let mut repo = GitRepo::open(None)?;
    let v = verify_anchor_tag_with_options(&mut repo, &name, !allow_unsigned, tree_only, strict, !no_shallow)?;
    let sig_note = match (&v.signer, v.signature_verified) {
        (Some(s), true) => format!(", sig verified: {s}"),
        (None, true) => ", sig verified".to_owned(),
        (_, false) => ", unsigned allowed".to_owned(),
    };
    let mode_note = if tree_only { "tree" } else { "commit" };
    println!("OK {} ({mode_note}:blake3:{}{sig_note})", v.tag, to_hex(&v.digest));
    Ok(())
}

fn cmd_verify_history(args: &[String], help_key: &str) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut expected: Option<[u8; 32]> = None;
    let (mut no_shallow, mut strict, mut verify_submodules, mut all_refs, mut json) = (false, false, false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help(help_key),
            "--expect" => {
                let h = it.next().ok_or("--expect requires 64-hex BLAKE3 digest")?;
                let dig = decode_lower_hex::<32>(h)?;
                expected = git_bolt::hex::agree(expected, Some(dig), |a, b| format!("conflicting --expect digests: {} vs {}", to_hex(a), to_hex(b)))?;
            }
            "--no-shallow" => no_shallow = true,
            "--strict" => strict = true,
            "--verify-submodules" => verify_submodules = true,
            "--all-refs" => all_refs = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(format!("unknown option for verify history: {other}").into()),
            other => {
                if rev.is_some() {
                    return Err(
                        "usage: git bolt verify history [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--all-refs] [--json]"
                            .into(),
                    );
                }
                rev = Some(other);
            }
        }
    }
    if all_refs {
        if rev.is_some() || expected.is_some() || strict || verify_submodules || json {
            return Err(CliErr { code: 1, msg: "--all-refs cannot be combined with <rev>, --expect, --strict, --verify-submodules, or --json".into() });
        }
        let mut repo = GitRepo::open(None)?;
        println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let target = rev.unwrap_or("HEAD");
    let report = inspect_revision_oid(&mut repo, target, expected.as_ref(), no_shallow, verify_submodules)?;
    if json {
        println!("{}", format_verify_report_oid_json(&report));
    }
    check_commitment_status(&report.status)?;
    if strict {
        let _ = report.require_verified()?;
        if verify_submodules && report.submodules.asserted_blake3_gitlinks > 0 {
            return Err(CliErr {
                code: 1,
                msg: format!(
                    "{} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                    report.submodules.asserted_blake3_gitlinks
                ),
            });
        }
    }
    if !json {
        println!("{}", format_verify_report_oid_human(target, &report)?);
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> CliResult {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help("fsck"),
            "--no-shallow" => no_shallow = true,
            other => return Err(format!("unknown option for fsck: {other}").into()),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    Ok(())
}

fn cmd_lock(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut check_only = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("lock"),
            "--check" => check_only = true,
            other if pin_args.take(other, &mut it, false)? => {}
            other if other.starts_with('-') => return Err(format!("unknown option for lock: {other}").into()),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths)?;
    if wf_files.is_empty() {
        return Err("no workflow files found (pass path(s) or run inside a repo with `.github/workflows`)".into());
    }
    let layers = pin_args.load_policy(&root)?;
    let lf = pin_args.lockfile.unwrap_or_else(|| repo_rel_path(&root, Path::new(DEFAULT_LOCKFILE_REL)));
    let (checked, added, pruned) = lock_pins(&wf_files, &layers, &lf, check_only, &pin_args.opts).map_err(CliErr::from_pin)?;
    if check_only {
        if added > 0 || pruned > 0 {
            return Err(format!("{} is out of date (+{added} new, -{pruned} stale; run `git bolt lock`)", lf.display()).into());
        }
        println!("git-bolt lock --check: {} is up to date ({checked} pin(s) checked)", lf.display());
    } else {
        println!("git-bolt lock: updated {} ({checked} pin(s) checked, +{added} added/updated, -{pruned} pruned)", lf.display());
    }
    Ok(())
}

fn cmd_scan(args: &[String]) -> CliResult {
    let mut notebook_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("scan"),
            "--notebook" => notebook_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a path")?)),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            other => return Err(format!("unknown option for scan: {other}").into()),
        }
    }
    let path = resolve_notebook_path(notebook_path)?;
    let mut repo = GitRepo::open(None)?;
    let report = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
    let mode = if read_only { " (read-only)" } else { "" };
    println!(
        "git-bolt scan{mode}: {} ref(s), {} commit(s), {} tree(s), {} blob(s) checked (+{} new, {} matched; {} total in {})",
        report.refs_checked,
        report.commits_checked,
        report.trees_checked,
        report.blobs_checked,
        report.added,
        report.matched,
        report.total_entries,
        path.display()
    );
    Ok(())
}

fn is_forbidden_fetch_arg(arg: &str) -> bool {
    if arg.starts_with("-C") || arg.starts_with("-c") {
        return true;
    }
    let flag = arg.split_once('=').map_or(arg, |(f, _)| f);
    if !flag.starts_with("--") || flag.len() <= 2 {
        return false;
    }
    // Reject exact flags AND any unambiguous Git parse-options abbreviation (e.g. `--upload=<cmd>`).
    const FORBIDDEN_LONG: [&str; 8] =
        ["--git-dir", "--work-tree", "--config-env", "--upload-pack", "--exec-path", "--filter", "--recurse-submodules", "--recurse-submodules-default"];
    FORBIDDEN_LONG.iter().any(|&full| full.starts_with(flag))
}

fn is_local_work_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
}

fn checked_fetch_head_path(repo: &GitRepo) -> Result<(PathBuf, bool), String> {
    let fh = repo.git_dir.join("FETCH_HEAD");
    match fs::symlink_metadata(&fh) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((fh, false)),
        Err(e) => Err(format!("stat FETCH_HEAD: {e}")),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("refusing symlinked FETCH_HEAD {}", fh.display())),
        Ok(_) => Ok((fh, true)),
    }
}

struct FetchSnapshot {
    refs: BTreeMap<String, GitOid>,
    fetch_head: Option<Vec<u8>>,
}

impl FetchSnapshot {
    fn capture(repo: &GitRepo) -> Result<Self, String> {
        let refs = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
        let (fh, exists) = checked_fetch_head_path(repo)?;
        let fetch_head = if exists { Some(fs::read(&fh).map_err(|e| format!("read FETCH_HEAD: {e}"))?) } else { None };
        Ok(Self { refs, fetch_head })
    }

    fn restore(&self, repo: &GitRepo) -> Result<(), String> {
        let after: BTreeMap<String, GitOid> = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
        let mut script: Vec<u8> = Vec::new();
        for name in self.refs.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            if is_local_work_ref(name) {
                continue;
            }
            match (self.refs.get(name), after.get(name)) {
                (Some(old_oid), Some(cur_oid)) if old_oid != cur_oid => {
                    script.extend_from_slice(format!("update {name}\0{}\0{}\0", old_oid.to_hex(), cur_oid.to_hex()).as_bytes());
                }
                (Some(old_oid), None) => {
                    script.extend_from_slice(format!("create {name}\0{}\0", old_oid.to_hex()).as_bytes());
                }
                (None, Some(cur_oid)) => {
                    script.extend_from_slice(format!("delete {name}\0{}\0", cur_oid.to_hex()).as_bytes());
                }
                _ => {}
            }
        }
        let refs_res = if script.is_empty() {
            Ok(())
        } else {
            (|| -> Result<(), String> {
                let mut child = repo
                    .cmd()
                    .env("GIT_BOLT_SKIP_HOOK", "1")
                    .args(["update-ref", "--stdin", "-z", "--no-deref"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("spawn git update-ref: {e}"))?;
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(&script);
                }
                let out = child.wait_with_output().map_err(|e| format!("wait git update-ref: {e}"))?;
                if !out.status.success() {
                    return Err(format!("restore pre-fetch refs failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
                }
                Ok(())
            })()
        };
        let fh_res = (|| -> Result<(), String> {
            let (fh, exists) = checked_fetch_head_path(repo)?;
            match &self.fetch_head {
                Some(bytes) => fs::write(&fh, bytes).map_err(|e| format!("restore FETCH_HEAD: {e}")),
                None if exists => fs::remove_file(&fh).map_err(|e| format!("remove FETCH_HEAD: {e}")),
                None => Ok(()),
            }
        })();
        refs_res.and(fh_res)
    }
}

fn cmd_fetch(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut git_args: Vec<String> = Vec::new();
    let mut passthrough = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if !passthrough {
            match arg.as_str() {
                "-h" | "--help" => return print_help("fetch"),
                "--notebook" => {
                    nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a path")?));
                    continue;
                }
                "--read-only" => {
                    read_only = true;
                    continue;
                }
                "--verify-sig" => {
                    verify_sig = true;
                    continue;
                }
                "--" => {
                    passthrough = true;
                    continue;
                }
                _ => {}
            }
        }
        if is_forbidden_fetch_arg(arg) {
            return Err(format!("refusing repo-redirecting or unsafe fetch flag {arg:?}; cd into the target repository first").into());
        }
        git_args.push(arg.clone());
    }
    let cwd = env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let mut repo = GitRepo::open(Some(&cwd))?;
    // Resolve notebook path and snapshot direct refs + FETCH_HEAD BEFORE fetching so no
    // post-fetch error can bypass verification or rollback.
    let path = resolve_notebook_path(nb_path)?;
    let snapshot = FetchSnapshot::capture(&repo)?;
    let real_git = resolve_real_git()?;
    let status = scrubbed_git_cmd(&real_git, None)
        .current_dir(&cwd)
        .args(["fetch", "--no-recurse-submodules"])
        .args(&git_args)
        .status()
        .map_err(|e| format!("run git fetch: {e}"))?;

    // Always verify fetched objects/refs even when `git fetch` exited non-zero (partial update).
    match verify_tags_then_scan(&mut repo, &path, verify_sig, true, read_only) {
        Err(err) => {
            let rollback_note = match snapshot.restore(&repo) {
                Ok(()) => "Pre-fetch refs were restored; run `git gc --prune=now --no-cruft` to purge dangling fetched objects.".to_owned(),
                Err(rb) => format!("WARNING: failed to restore pre-fetch refs ({rb}); inspect refs before running `git gc`."),
            };
            Err(CliErr::from_msg(format!("{err}\n{rollback_note}")))
        }
        Ok((scan, tags)) => {
            if !status.success() {
                return Err(CliErr { code: 1, msg: format!("git fetch failed with exit status {:?}", status.code()) });
            }
            println!("git-bolt fetch: OK ({})", format_scan_tag_summary(&scan, tags));
            Ok(())
        }
    }
}

fn cmd_status(args: &[String]) -> CliResult {
    no_args(args, "status", || {
        println!("{}", status_report()?);
        Ok(())
    })
}

fn cmd_doctor(args: &[String]) -> CliResult {
    no_args(args, "doctor", || {
        let report = doctor_report();
        for line in &report.lines {
            println!("{line}");
        }
        if report.ok { Ok(()) } else { Err("doctor found one or more problems above".into()) }
    })
}

fn cmd_tag(args: &[String]) -> CliResult {
    enum TagMode {
        Create,
        Format,
        VerifyOne(String),
        VerifyAll,
    }
    #[derive(Default, PartialEq, Eq)]
    struct TagCreateOpts {
        sign: Option<bool>,
        digest_name: bool,
        lightweight: bool,
        message: Option<String>,
    }
    let mut mode = TagMode::Create;
    let set_mode = |slot: &mut TagMode, next: TagMode| -> Result<(), CliErr> {
        if !matches!(slot, TagMode::Create) {
            return Err("cannot combine --verify, --verify-all, and --format".into());
        }
        *slot = next;
        Ok(())
    };
    let mut create = TagCreateOpts::default();
    let mut only_digest_bound = false;
    let mut verify_sig = false;
    let mut strict = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return print_help("tag"),
            "-s" | "--sign" | "--anchor" => set_exclusive(&mut create.sign, true, "cannot combine -s/--sign/--anchor with --unsigned")?,
            "--unsigned" => set_exclusive(&mut create.sign, false, "cannot combine -s/--sign/--anchor with --unsigned")?,
            "--digest-name" => create.digest_name = true,
            "--format" => set_mode(&mut mode, TagMode::Format)?,
            "--lightweight" => create.lightweight = true,
            "--verify" => set_mode(&mut mode, TagMode::VerifyOne(it.next().ok_or("--verify requires a tag name")?.clone()))?,
            "--verify-all" => set_mode(&mut mode, TagMode::VerifyAll)?,
            "--only-digest-bound" => only_digest_bound = true,
            "--verify-sig" => verify_sig = true,
            "--strict" => strict = true,
            "-m" | "--message" => {
                if create.message.is_some() {
                    return Err("-m/--message specified more than once".into());
                }
                create.message = Some(it.next().ok_or("-m/--message requires a tag message")?.clone());
            }
            other if other.starts_with('-') => return Err(format!("unknown option for tag: {other}").into()),
            other => positionals.push(other.to_owned()),
        }
    }

    let has_create_flags = create != TagCreateOpts::default();
    if only_digest_bound && !matches!(mode, TagMode::VerifyAll) {
        return Err("--only-digest-bound is only valid with --verify-all".into());
    }
    if verify_sig && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) {
        return Err("--verify-sig is only valid with --verify or --verify-all".into());
    }
    if strict && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll | TagMode::Format) {
        return Err("--strict is only valid with --verify, --verify-all, or --format".into());
    }
    if matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) && (!positionals.is_empty() || has_create_flags) {
        return Err("unexpected extra arguments or creation flags with --verify / --verify-all".into());
    }

    let mut repo = GitRepo::open(None)?;
    match mode {
        TagMode::VerifyOne(t) => {
            let v = verify_anchor_tag_with_options(&mut repo, &t, verify_sig, false, strict, false)?;
            let sig_note = if v.signature_verified { ", sig verified" } else { "" };
            println!("OK {} ({}{sig_note})", v.tag, to_hex(&v.digest));
        }
        TagMode::VerifyAll => {
            let count = verify_all_anchor_tags(&mut repo, only_digest_bound, verify_sig, strict, false)?;
            println!("OK: verified {count} anchored tag(s).");
        }
        TagMode::Format => {
            if has_create_flags {
                return Err("cannot combine --format with -m/--message, --lightweight, --unsigned, or --digest-name".into());
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err("usage: git bolt tag <prefix> [<rev>] --format [--strict]".into());
            }
            let prefix = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let tag = if strict {
                format_bolt_tag(&mut repo, prefix, rev)?.0
            } else {
                git_bolt::hooks::validate_tag_prefix(prefix)?;
                let report = inspect_revision_oid(&mut repo, rev, None, true, false)?;
                check_commitment_status(&report.status)?;
                let dig = report.digest.ok_or("could not compute BLAKE3 commit digest (shallow history?)")?;
                format!("{prefix}+blake3-{}", to_hex(&dig))
            };
            println!("{tag}");
        }
        TagMode::Create => {
            if create.lightweight && (create.message.is_some() || create.sign.is_some() || create.digest_name) {
                return Err("cannot combine --lightweight with -m/--message, -s/--sign, --unsigned, or --digest-name".into());
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err("usage: git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]".into());
            }
            let name = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let tag = if create.lightweight {
                create_bolt_tag(&mut repo, name, rev, None, true)?
            } else {
                let opts =
                    AnchorTagOptions { sign: create.sign.unwrap_or(true), digest_name: create.digest_name, message: create.message, allow_shallow: false };
                create_anchor_tag(&mut repo, name, rev, &opts)?
            };
            println!("{tag}");
        }
    }
    Ok(())
}
