//! The program `git-bolt`, which Git runs for `git bolt`.

mod cli;
mod commands;
mod help;

use git_bolt::error::BoltError;
use git_bolt::evidence::{keep_nothing, keep_objects_of};
use git_bolt::git::GitRepo;
use git_bolt::hooks;
use git_bolt::text::sanitize_for_tty;
use std::env;
use std::io::{ErrorKind, Write};
use std::process::ExitCode;

/// Writes to stdout. Whoever reads it may stop, like `grep -q` or `head`: that is no error, and what the
/// command finds still decides its exit code. Anything else, like a full disk, is one.
pub fn write_stdout(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_all(text.as_bytes()).and_then(|()| stdout.flush())
        && e.kind() != ErrorKind::BrokenPipe
    {
        write_stderr(&format!("git-bolt: error: cannot write the output: {e}"));
        std::process::exit(1);
    }
}

fn write_stderr(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

fn run() -> Result<(), BoltError> {
    let words: Result<Vec<String>, _> = env::args_os().skip(1).map(|word| word.into_string()).collect();
    let words = words.map_err(|word| BoltError::policy(format!("{} is not UTF-8", word.to_string_lossy())))?;
    let argument = words.get(1).map_or("", String::as_str);
    match words.first().map(String::as_str) {
        Some("__hook-post-commit") => hooks::run_post_commit_hook(),
        Some("__hook-post-merge") => hooks::run_post_merge_hook(argument == "1"),
        Some("__hook-post-rewrite") => hooks::run_post_rewrite_hook(),
        Some("__hook-reference-transaction") => hooks::run_reference_transaction_hook(argument),
        Some("__hook-fetch") => hooks::run_fetch_hook(argument == "--verify-sig"),
        _ => {
            let result = cli::run(&words).map(|text| write_stdout(&text.unwrap_or_default()));
            // Whatever a command found to be wrong in this repository, a copy of it is kept here.
            // Check `--read-only` only before `--` and avoid spawning `GitRepo::open` when there are no objects to keep.
            result.map_err(|e| {
                if e.objects().is_empty() {
                    return e;
                }
                let read_only = words.iter().take_while(|w| *w != "--").any(|word| word == "--read-only");
                if read_only {
                    return keep_nothing(e);
                }
                match GitRepo::open(None) {
                    Ok(mut repo) => keep_objects_of(&mut repo, e),
                    Err(_) => e,
                }
            })
        }
    }
}

fn main() -> ExitCode {
    blake3_servil_core::initialize();
    let Err(e) = run() else { return ExitCode::SUCCESS };
    // Names, paths and what Git says can have any characters in them.
    let report: Vec<String> = e.report().lines().map(sanitize_for_tty).collect();
    write_stderr(&format!("git-bolt: error: {}", report.join("\n")));
    ExitCode::from(e.exit_code())
}
