use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{CommitmentStatus, peel_to_commit, verify_commit_chain};
use git_bolt::git::GitRepo;
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::{
    coverage_report_verbose, disable_bolt, enable_bolt, format_verify_report_human, format_verify_report_json, fsck_repo_with_options, inspect_revision,
    run_post_commit_hook, run_post_merge_hook, run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy,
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
  git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]  verify a revision's BLAKE3 chain
  git bolt fsck [--no-shallow]                   verify all refs in the repository
  git bolt version
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let first = args[0].as_str();
    let res: Result<i32, String> = match first {
        "__hook-post-commit" => run_post_commit_hook().map(|()| 0),
        "__hook-post-merge" => run_post_merge_hook().map(|()| 0),
        "__hook-post-rewrite" => run_post_rewrite_hook().map(|()| 0),
        "__hook-reference-transaction" => {
            let phase = args.get(1).map(|s| s.as_str()).unwrap_or("");
            run_reference_transaction_hook(phase).map(|()| 0)
        }
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "check" | "verify" => cmd_check(&args[1..]),
        "fsck" => cmd_fsck(&args[1..]),
        "-V" | "--version" | "version" => {
            println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        other => Err(format!("unknown subcommand {other:?}\n\n{USAGE}")),
    };

    match res {
        Ok(0) => ExitCode::SUCCESS,
        Ok(c) => ExitCode::from(u8::try_from(c).unwrap_or(1)),
        Err(msg) => {
            eprintln!("git-bolt: error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn cmd_enable_disable(args: &[String], enable: bool) -> Result<i32, String> {
    let (mut global, mut local) = (false, false);
    for a in args {
        match a.as_str() {
            "--global" => global = true,
            "--local" => local = true,
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if global && local {
        return Err("cannot pass both --global and --local".into());
    }
    if !global && !local {
        global = true;
    }
    if enable {
        enable_bolt(global)?;
        let scope = if global { "global" } else { "repository" };
        println!("Enabled git-bolt ({scope} native Git hooks `hook.bolt-*`; `core.hooksPath` untouched).");
    } else {
        disable_bolt(global)?;
        println!("Disabled git-bolt ({}).", if global { "global" } else { "local" });
    }
    Ok(0)
}

fn cmd_policy(args: &[String]) -> Result<i32, String> {
    let mut missing: Option<String> = None;
    let (mut global, mut local) = (false, false);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--missing" => {
                i += 1;
                missing = Some(args.get(i).ok_or("--missing requires ignore, warn, or error")?.clone());
            }
            "--global" => global = true,
            "--local" => local = true,
            other => return Err(format!("unknown option for policy: {other}")),
        }
        i += 1;
    }
    if global && local {
        return Err("cannot pass both --global and --local".into());
    }
    let pol = missing.ok_or("usage: git bolt policy --missing ignore|warn|error [--global | --local]")?;
    set_missing_policy(global, &pol)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(0)
}

fn cmd_coverage(args: &[String]) -> Result<i32, String> {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option for coverage: {other} (expected --verbose)")),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", coverage_report_verbose(&mut repo, verbose)?);
    Ok(0)
}

fn cmd_id(args: &[String]) -> Result<i32, String> {
    if args.len() > 1 {
        return Err("usage: git bolt id [<rev>]".into());
    }
    let rev = args.first().map(|s| s.as_str()).unwrap_or("HEAD");
    let mut repo = GitRepo::open(None)?;
    let oid = repo.rev_parse(rev)?;
    let commit_oid = peel_to_commit(&mut repo, &oid).map_err(|e| e.message)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain(&mut repo, &ctx, &commit_oid, None, true, true).map_err(|e| e.message)?;
    let dig = report.digest.ok_or_else(|| "missing computed tip digest".to_string())?;
    println!("{}", to_hex(&dig));
    Ok(0)
}

fn cmd_check(args: &[String]) -> Result<i32, String> {
    let mut rev: Option<String> = None;
    let mut expected: Option<[u8; 32]> = None;
    let mut no_shallow = false;
    let mut strict = false;
    let mut verify_submodules = false;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--expect" => {
                i += 1;
                let h = args.get(i).ok_or("--expect requires 64-hex BLAKE3 digest")?;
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
                rev = Some(other.to_owned());
            }
        }
        i += 1;
    }
    let target = rev.as_deref().unwrap_or("HEAD");
    let mut repo = GitRepo::open(None)?;
    let report = inspect_revision(&mut repo, target, expected.as_ref(), no_shallow, verify_submodules)?;
    if json {
        println!("{}", format_verify_report_json(&report));
    }
    if strict {
        let _ = report.require_verified()?;
        if verify_submodules && report.submodules.asserted_blake3_gitlinks > 0 {
            return Err(format!(
                "{} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                report.submodules.asserted_blake3_gitlinks
            ));
        }
    } else if let CommitmentStatus::Malformed { message } | CommitmentStatus::DigestMismatch { message } = &report.status {
        return Err(message.clone());
    }
    if !json {
        println!("{}", format_verify_report_human(target, &report)?);
    }
    Ok(0)
}

fn cmd_fsck(args: &[String]) -> Result<i32, String> {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "--no-shallow" => no_shallow = true,
            other => return Err(format!("unknown option for fsck: {other}")),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    Ok(0)
}
