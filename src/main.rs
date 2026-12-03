use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{peel_to_commit_oid, verify_commit_chain_oid};
use git_bolt::git::GitRepo;
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::{
    coverage_report_verbose, disable_bolt, enable_bolt, format_verify_report_oid_human, format_verify_report_oid_json, fsck_repo_with_options,
    inspect_revision_oid, run_post_commit_hook, run_post_merge_hook, run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy,
};
use std::env;
use std::process::ExitCode;

const USAGE: &str = "\
git-bolt — transparent BLAKE3 integrity overlay for Git

Commands:
  git bolt enable [--global | --local]           install native Git hooks (default: --global)
  git bolt disable [--global | --local]          remove git-bolt hooks (default: --global)
  git bolt coverage [--verbose]                  report how many ref tips carry BLAKE3 headers
  git bolt policy --missing ignore|warn|error [--global | --local]   set missing-header policy (default: --local)
  git bolt id [<rev>]                            print a commit's canonical 64-hex BLAKE3 ID
  git bolt check|verify [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]  verify a revision's BLAKE3 chain
  git bolt fsck [--no-shallow]                   verify all refs in the repository
  git bolt version
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let res: Result<(), String> = match args[0].as_str() {
        "__hook-post-commit" => run_post_commit_hook(),
        "__hook-post-merge" => run_post_merge_hook(),
        "__hook-post-rewrite" => run_post_rewrite_hook(),
        "__hook-reference-transaction" => run_reference_transaction_hook(args.get(1).map_or("", String::as_str)),
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "check" | "verify" => cmd_check(&args[1..]),
        "fsck" => cmd_fsck(&args[1..]),
        "-V" | "--version" | "version" => {
            println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        other => Err(format!("unknown subcommand {other:?}\n\n{USAGE}")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("git-bolt: error: {msg}");
            ExitCode::from(1)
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

fn cmd_enable_disable(args: &[String], enable: bool) -> Result<(), String> {
    let mut scope = ScopeFlags::default();
    for a in args {
        if !scope.take(a) {
            return Err(format!("unknown option: {a}"));
        }
    }
    let global = scope.resolve(true)?;
    let label = if global { "global" } else { "local" };
    if enable {
        enable_bolt(global)?;
        println!("Enabled git-bolt ({label} native Git hooks `hook.bolt-*`; `core.hooksPath` untouched).");
    } else {
        disable_bolt(global)?;
        println!("Disabled git-bolt ({label}).");
    }
    Ok(())
}

fn cmd_policy(args: &[String]) -> Result<(), String> {
    let mut missing: Option<&str> = None;
    let mut scope = ScopeFlags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if scope.take(arg) {
            continue;
        }
        match arg.as_str() {
            "--missing" => missing = Some(it.next().ok_or("--missing requires ignore, warn, or error")?.as_str()),
            other => return Err(format!("unknown option for policy: {other}")),
        }
    }
    let global = scope.resolve(false)?;
    let pol = missing.ok_or("usage: git bolt policy --missing ignore|warn|error [--global | --local]")?;
    set_missing_policy(global, pol)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(())
}

fn cmd_coverage(args: &[String]) -> Result<(), String> {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option for coverage: {other} (expected --verbose)")),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", coverage_report_verbose(&mut repo, verbose)?);
    Ok(())
}

fn cmd_id(args: &[String]) -> Result<(), String> {
    if args.len() > 1 {
        return Err("usage: git bolt id [<rev>]".into());
    }
    let rev = args.first().map_or("HEAD", String::as_str);
    let mut repo = GitRepo::open(None)?;
    let oid = repo.rev_parse_oid(rev)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, true, true)?;
    let dig = report.digest.ok_or_else(|| "missing computed tip digest".to_string())?;
    println!("{}", to_hex(&dig));
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut rev: Option<&str> = None;
    let mut expected: Option<[u8; 32]> = None;
    let (mut no_shallow, mut strict, mut verify_submodules, mut json) = (false, false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--expect" => {
                let h = it.next().ok_or("--expect requires 64-hex BLAKE3 digest")?;
                let dig = decode_lower_hex::<32>(h)?;
                expected = git_bolt::hex::agree(expected, Some(dig), |a, b| format!("conflicting --expect digests: {} vs {}", to_hex(a), to_hex(b)))?;
            }
            "--no-shallow" => no_shallow = true,
            "--strict" => strict = true,
            "--verify-submodules" => verify_submodules = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(format!("unknown option for check: {other}")),
            other => {
                if rev.is_some() {
                    return Err("usage: git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]".into());
                }
                rev = Some(other);
            }
        }
    }
    let target = rev.unwrap_or("HEAD");
    let mut repo = GitRepo::open(None)?;
    let report = inspect_revision_oid(&mut repo, target, expected.as_ref(), no_shallow, verify_submodules)?;
    if json {
        println!("{}", format_verify_report_oid_json(&report));
    }
    if strict {
        let _ = report.require_verified()?;
        if verify_submodules && report.submodules.asserted_blake3_gitlinks > 0 {
            return Err(format!(
                "{} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                report.submodules.asserted_blake3_gitlinks
            ));
        }
    } else if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    if !json {
        println!("{}", format_verify_report_oid_human(target, &report)?);
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> Result<(), String> {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "--no-shallow" => no_shallow = true,
            other => return Err(format!("unknown option for fsck: {other}")),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    Ok(())
}
