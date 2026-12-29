//! What each command does: it calls the library, and prints what came of it.

use crate::cli::Args;
use crate::write_stdout;
use git_bolt::chain::Stamp;
use git_bolt::checkout::{CheckoutOptions, SubmoduleState, verify_checkout as run_verify_checkout};
use git_bolt::digest::{Digest, Format, Scope, VerifyScope};
use git_bolt::error::BoltError;
use git_bolt::evidence::{Evidence, keep_objects_of};
use git_bolt::git::GitRepo;
use git_bolt::hex::to_hex;
use git_bolt::hooks::{self, Fetched, HookState};
use git_bolt::index;
use git_bolt::notebook::v5;
use git_bolt::pins::{self, LOCKFILE_PATH, Lockfile, POLICY_PATH, Policy, Remotes, is_there};
use git_bolt::refs::{Options, Report, verify_repository};
use git_bolt::tag::{self, NewTag, TagRules};
use git_bolt::text::{count, sanitize_for_tty, say, show_path};
use std::path::{Path, PathBuf};

type Done = Result<(), BoltError>;

// Those of the standard library panic when nobody reads the output.
macro_rules! println {
    ($($arg:tt)*) => { write_stdout(&(format!($($arg)*) + "\n")) };
}

fn open() -> Result<GitRepo, BoltError> {
    GitRepo::open(None).map_err(BoltError::policy)
}

pub fn version(_: &Args) -> Done {
    println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

pub fn enable(args: &Args) -> Done {
    args.at_most_one(&["--global", "--local"])?;
    let stamp = args.has("--stamp-commits");
    if stamp && !args.has("--global") && !args.has("--local") {
        return Err(args.wrong("--stamp-commits changes the Git ID of each new commit, so say where: --local for this repository, or --global for all"));
    }
    let global = !args.has("--local");
    let state = hooks::enable(global, stamp).map_err(BoltError::policy)?;
    let here = match state {
        HookState::Verify if !stamp => "Your commits are not changed.",
        HookState::Stamp if stamp || global => "New commits here get a stamp.",
        HookState::Verify if global => "In this one the hooks only verify, by its own configuration, so new commits here get no stamp.",
        HookState::OffHere if global => "But it is off in this one, by its own configuration. `git bolt enable --local` turns it on.",
        _ => return Err(BoltError::policy("the hooks are in your Git configuration now, but they do not work here; `git bolt doctor` says why")),
    };
    let place = if global { "all your repositories" } else { "this repository" };
    println!("git-bolt is on in {place}: it verifies what a branch or tag leads to before Git writes it.\n{here}");
    Ok(())
}

pub fn disable(args: &Args) -> Done {
    args.at_most_one(&["--global", "--local"])?;
    let global = !args.has("--local");
    let state = hooks::disable(global).map_err(BoltError::policy)?;
    let (place, other) = match state {
        HookState::Off if global => ("all your repositories", "."),
        HookState::Off => ("this repository", "."),
        HookState::OffHere if !global => ("this repository", ", and still on in the others."),
        _ if global => ("your global Git configuration", ", but on here by another one: `git bolt disable --local` turns it off here."),
        _ => return Err(BoltError::policy("the hooks are still on here; `git config --show-origin --get-regexp '^hook[.]'` shows by which configuration")),
    };
    println!("git-bolt is off in {place}{other}");
    Ok(())
}

pub fn fetch(args: &Args) -> Done {
    // Strip `--verify-sig` only before `--` so positional arguments after `--` are passed through verbatim.
    let mut verify_sig = false;
    let mut rest = Vec::with_capacity(args.operands.len());
    let mut after_sep = false;
    for arg in &args.operands {
        if !after_sep && arg == "--" {
            after_sep = true;
            rest.push(arg.clone());
        } else if !after_sep && arg == "--verify-sig" {
            verify_sig = true;
        } else {
            rest.push(arg.clone());
        }
    }
    match hooks::fetch(&rest, verify_sig)? {
        Fetched::Verified { before_writing } => {
            if !before_writing {
                say("warning: Git did not run the check before it wrote the refs; what they lead to was verified afterwards");
            }
            println!("git-bolt fetch: OK, what was fetched is verified");
            Ok(())
        }
        Fetched::DryRun => {
            println!("git-bolt fetch: dry run; nothing was imported or verified");
            Ok(())
        }
        Fetched::Refused(code) => {
            say("this fetch was refused, for the reason above. Nothing of it is in FETCH_HEAD. No rejected objects were kept in the object store.");
            // The hook has said what is wrong, so there is no error to report here, only its exit code.
            std::process::exit(code.into());
        }
    }
}

/// The files that say which actions are right, and where to fetch these.
struct PinFiles {
    checkout: PathBuf,
    policy: Option<Policy>,
    lockfile: Option<Lockfile>,
    lockfile_is_current: bool,
    lockfile_path: PathBuf,
    remotes: Remotes,
}

impl PinFiles {
    /// Reads the files in `.bolt/`, or those that the options name.
    fn read(checkout: PathBuf, args: Option<&Args>) -> Result<Self, BoltError> {
        let mut remotes = Remotes::default();
        let (mut policy_path, mut lockfile_path) = (None, None);
        if let Some(args) = args {
            policy_path = args.value("--policy").map(PathBuf::from);
            lockfile_path = args.value("--lockfile").map(PathBuf::from);
            args.values("--map").try_for_each(|text| remotes.add(text)).map_err(|why| args.wrong(&format!("--map: {why}")))?;
            if let Some(url) = args.value("--github-base") {
                remotes.github_base = url.to_owned();
            }
        }
        let is_named = policy_path.is_some();
        let policy_path = policy_path.unwrap_or_else(|| checkout.join(POLICY_PATH));
        let lockfile_path = lockfile_path.unwrap_or_else(|| checkout.join(LOCKFILE_PATH));
        let exists = |path: &Path| is_there(path).map_err(BoltError::policy);
        let policy = if is_named || exists(&policy_path)? { Some(pins::parse_policy(&policy_path).map_err(BoltError::policy)?) } else { None };
        let (lockfile, lockfile_is_current) = if exists(&lockfile_path)? {
            let (rows, is_current) = pins::parse_lockfile_with_version(&lockfile_path).map_err(BoltError::policy)?;
            (Some(rows), is_current)
        } else {
            (None, false)
        };
        Ok(Self { checkout, policy, lockfile, lockfile_is_current, lockfile_path, remotes })
    }

    fn verify(self, evidence: Option<&Evidence>) -> Result<pins::Report, BoltError> {
        let (policy, lockfile) = (self.policy.unwrap_or_default(), self.lockfile.unwrap_or_default());
        let report = pins::verify_pins(&self.checkout, &policy, &lockfile, &self.remotes, evidence)?;
        for line in &report.verified {
            println!("  OK {}", sanitize_for_tty(line));
        }
        for local in &report.not_here {
            println!("  NOT CHECKED {} (not in this checkout, so the actions that it uses are not known)", sanitize_for_tty(local));
        }
        Ok(report)
    }
}

pub fn verify(args: &Args) -> Done {
    let mut repo = open()?;
    // Whatever cannot be read is reported before the long part.
    let work_tree = repo.work_tree();
    let has_checkout = work_tree.is_some();
    let pin_files = match work_tree {
        Some(checkout) if !args.has("--skip-pins") => Some(PinFiles::read(checkout, None)?).filter(|files| files.policy.is_some() || files.lockfile.is_some()),
        _ => None,
    };
    let (read_only, signatures) = (args.has("--read-only"), args.has("--verify-sig"));
    let options = Options { read_only, signatures, allow_shallow: !args.has("--no-shallow"), ..Options::default() };
    let report = verify_repository(&mut repo, options)?;
    let has_pins = pin_files.is_some();
    let actions = match pin_files {
        Some(files) => {
            let report = files.verify((!read_only).then(|| Evidence::of(&repo)).as_ref())?;
            format!("{} verified, {} without a rule", report.verified.len(), report.unlisted)
        }
        None if args.has("--skip-pins") => "not verified".to_owned(),
        None if !has_checkout => "not verified, because this repository has no checkout".to_owned(),
        None => format!("not verified, because there is no {LOCKFILE_PATH} and no {POLICY_PATH}"),
    };
    let refs = report.count;
    println!("git-bolt verify: OK");
    println!("  refs:       {}; with a digest: {}, on a commit with a complete stamp: {}", refs.refs, refs.with_digest, refs.stamped);
    println!("  objects:    {}; {} in the Notebook: {}", objects(&report), if read_only { "not" } else { "new" }, report.new);
    println!("  signatures: {}", if signatures { "good on each tag that states a digest" } else { "not checked (--verify-sig)" });
    println!("  actions:    {actions}");
    if refs.with_digest == 0 && report.stamped == 0 && !has_pins && !args.has("--skip-pins") {
        let what = if has_checkout { "tag, stamp or lockfile" } else { "tag or stamp" };
        println!("note: no {what} states a digest here, so this was only compared with what git-bolt saw here before.");
    }
    Ok(())
}

fn objects(report: &Report) -> String {
    [count(report.commits, "commit"), count(report.trees, "directory"), count(report.files, "file")].join(", ")
}

pub fn verify_tag(args: &Args) -> Done {
    args.at_most_one(&["--tree-only", "--strict"])?;
    let scope = if args.has("--tree-only") { VerifyScope::TreeOnly } else { VerifyScope::Commit { require_stamp: args.has("--strict") } };
    let rules = TagRules { signature: !args.has("--no-verify-sig"), scope };
    let tag = tag::verify_tag_named(&mut open()?, args.operand(0).unwrap_or_default(), rules, !args.has("--no-shallow"))?;
    println!("OK: {tag}");
    Ok(())
}

pub fn verify_checkout(args: &Args) -> Done {
    args.at_most_one(&["--tree-only", "--strict"])?;
    let expected: Vec<Digest> = args.values("--expect").map(stated_digest).collect::<Result<_, _>>().map_err(|why| args.wrong(&format!("--expect: {why}")))?;
    let rev = args.operand(0).unwrap_or("HEAD");
    let scope = if args.has("--tree-only") { VerifyScope::TreeOnly } else { VerifyScope::Commit { require_stamp: args.has("--strict") } };
    let opts = CheckoutOptions { expected: &expected, scope, allow_shallow: !args.has("--no-shallow"), skip_submodules: args.has("--skip-submodules") };
    let mut repo = open()?;
    let report = run_verify_checkout(&mut repo, rev, &opts).map_err(|e| keep_objects_of(&mut repo, e))?;
    for sub in &report.submodules {
        let why = match sub.state {
            SubmoduleState::Empty => "empty directory",
            SubmoduleState::Skipped => "skipped by --skip-submodules",
        };
        println!("  NOT CHECKED {} (submodule {}; {why})", sanitize_for_tty(&sub.path), sub.oid.to_hex());
    }
    let mut parts = vec![count(report.files, "file"), count(report.directories, "directory")];
    if report.symlinks > 0 {
        parts.push(count(report.symlinks, "symbolic link"));
    }
    println!("git-bolt verify checkout: OK ({}, commit {})", sanitize_for_tty(rev), report.commit.to_hex());
    println!("  checkout: {}", sanitize_for_tty(&show_path(&report.root)));
    if let Some(digest) = report.digest {
        println!("  digest:   {}", Digest::new(digest));
    } else {
        println!("  files:    {}", Digest::new(report.files_digest));
        match report.missing {
            Some(at) => println!("  history:  incomplete (shallow clone; parents of {} are missing)", at.to_hex()),
            None => println!("  history:  not checked (--tree-only)"),
        }
    }
    println!("  checked:  {}", parts.join(", "));
    Ok(())
}

/// Opens the current repository once (if any), returning its checkout root and evidence handle.
fn checkout_and_evidence() -> (PathBuf, Option<Evidence>) {
    match open() {
        Ok(repo) => {
            let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
            let evidence = Evidence::of(&repo);
            (root, Some(evidence))
        }
        Err(_) => (PathBuf::from("."), None),
    }
}

pub fn verify_pins(args: &Args) -> Done {
    let (root, evidence) = checkout_and_evidence();
    let files = PinFiles::read(root, Some(args))?;
    let has_lockfile = files.lockfile.is_some();
    if args.has("--lockfile") && !has_lockfile {
        return Err(BoltError::policy(format!("there is no lockfile {}", files.lockfile_path.display())));
    }
    let report = files.verify(evidence.as_ref())?;
    if report.files == 0 && !has_lockfile {
        return Err(BoltError::policy(format!("there are no workflows here, and no {LOCKFILE_PATH}")));
    }
    let others = if report.unlisted == 0 { String::new() } else { format!("; not verified, because there is no rule for them: {}", report.unlisted) };
    println!("git-bolt verify pins: OK, {} in {}{others}", count(report.verified.len(), "pinned action"), count(report.files, "file"));
    Ok(())
}

pub fn lock(args: &Args) -> Done {
    let (root, evidence) = checkout_and_evidence();
    let PinFiles { checkout, policy, lockfile, lockfile_is_current, lockfile_path, remotes } = PinFiles::read(root, Some(args))?;
    let extra: Vec<_> = args.values("--pin").map(pins::parse_pin_spec).collect::<Result<_, _>>().map_err(|why| args.wrong(&format!("--pin: {why}")))?;
    let is_legacy_header = lockfile.is_some() && !lockfile_is_current;
    let (is_new, old, policy) = (lockfile.is_none(), lockfile.unwrap_or_default(), policy.unwrap_or_default());
    let options = pins::LockOptions { whole_history: args.has("--full-history"), prune: args.has("--prune"), extra };
    let rows = pins::lock_pins(&checkout, &policy, &old, &options, &remotes, evidence.as_ref())?;
    let written = rows.iter().filter(|(key, row)| old.get(*key) != Some(*row)).count();
    let removed = old.keys().filter(|key| !rows.contains_key(*key)).count();
    let (path, is_same) = (lockfile_path.display(), written + removed == 0 && !is_new && !is_legacy_header);
    if args.has("--check") {
        if !is_same {
            if written == 0 && removed == 0 && is_legacy_header {
                return Err(BoltError::policy(format!("{path} uses a legacy lockfile header; run `git bolt lock` to upgrade it")));
            }
            return Err(BoltError::policy(format!("{path} is out of date (missing or older: {written}, not needed: {removed}); run `git bolt lock`")));
        }
        println!("git-bolt lock --check: OK, {path} has what is pinned: {}", count(rows.len(), "pin"));
        return Ok(());
    }
    if !is_same {
        pins::write_lockfile(&lockfile_path, &rows).map_err(BoltError::policy)?;
    }
    println!("git-bolt lock: OK, {path} has {}; added or changed: {written}, removed: {removed}", count(rows.len(), "pin"));
    Ok(())
}

/// A digest as people have it at hand: with `b3:` or `blake3:`, or only what follows that.
fn stated_digest(text: &str) -> Result<Digest, String> {
    match text.len() {
        _ if text.contains(':') => text.parse(),
        64 => Digest::from_hex(text),
        _ => Digest::from_b3(text),
    }
}

pub fn check(args: &Args) -> Done {
    let expected: Vec<Digest> = args.values("--expect").map(stated_digest).collect::<Result<_, _>>().map_err(|why| args.wrong(&format!("--expect: {why}")))?;
    let rev = args.operand(0).unwrap_or("HEAD");
    let checked = hooks::check_revision(&mut open()?, rev, &expected, !args.has("--no-shallow"))?;
    let is_strict = !args.has("--strict") || checked.report.verified.stamp == Stamp::Verified;
    let result = if is_strict { Ok(()) } else { Err(BoltError::policy(format!("commit {} has no complete stamp", checked.report.commit.to_hex()))) };
    if args.has("--json") {
        println!("{}", hooks::to_json(&checked, result.as_ref().err()));
    } else if result.is_ok() {
        println!("{}", hooks::describe(rev, &checked));
    }
    result
}

pub fn id(args: &Args) -> Done {
    let scope = if args.has("--tree") { Scope::Tree } else { Scope::Commit };
    let digest = hooks::digest_of_revision(&mut open()?, args.operand(0).unwrap_or("HEAD"), scope)?;
    println!("{}", Digest::new(digest).text());
    Ok(())
}

pub fn tag(args: &Args) -> Done {
    args.at_most_one(&["--lightweight", "--format"])?;
    let only_a_name = args.has("--lightweight") || args.has("--format");
    if only_a_name && ["-m", "--digest-name", "--unsigned"].iter().any(|option| args.has(option)) {
        return Err(args.wrong("--lightweight and --format have only --strict beside them"));
    }
    let (name, rev, stamp) = (args.operand(0).unwrap_or_default(), args.operand(1).unwrap_or("HEAD"), args.has("--strict"));
    let mut repo = open()?;
    let tag = if args.has("--format") {
        tag::name_with_digest(&mut repo, name, rev, stamp)?.0
    } else if args.has("--lightweight") {
        tag::create_lightweight(&mut repo, name, rev, stamp)?
    } else {
        let new = NewTag { sign: !args.has("--unsigned"), digest_name: args.has("--digest-name"), message: args.value("-m").map(str::to_owned), stamp };
        tag::create(&mut repo, name, rev, &new)?
    };
    println!("{tag}");
    Ok(())
}

fn query(args: &Args, n: usize) -> Result<index::Query, BoltError> {
    args.operand(n).unwrap_or_default().parse().map_err(|why| args.wrong(&format!("this is no digest, nor the beginning of one: {why}")))
}

pub fn index_lookup(args: &Args) -> Done {
    println!("{}", index::lookup(&mut open()?, &query(args, 0)?)?.to_hex());
    Ok(())
}

pub fn index_fetch(args: &Args) -> Done {
    println!("{}", index::fetch(&mut open()?, args.operand(0).unwrap_or_default(), &query(args, 1)?)?.to_hex());
    Ok(())
}

pub fn index_update(_: &Args) -> Done {
    let index::Updated { index, changed, commits, left_out, reason } = index::update(&mut open()?)?;
    println!("OK {} {} {} ({})", index::INDEX_REF, if changed { "is now" } else { "is still" }, index.to_hex(), count(commits, "commit"));
    if let Some(reason) = reason {
        say(&format!("warning: commits and tags that are not in it, because something in their history is wrong: {left_out}. The first: {reason}"));
    }
    Ok(())
}

pub fn evidence(_: &Args) -> Done {
    let evidence = Evidence::of(&open()?);
    let copies = evidence.list()?;
    println!("{} in {}", count(copies.len(), "copy"), show_path(evidence.dir()));
    for copy in copies {
        println!("  {} {}, b3sum {}", copy.kind.as_str(), copy.oid.to_hex(), to_hex(&copy.file_digest));
    }
    Ok(())
}

pub fn evidence_find(args: &Args) -> Done {
    let repos: Vec<PathBuf> = std::iter::once(".").chain(args.operands.iter().map(String::as_str)).map(PathBuf::from).collect();
    println!("{}", Evidence::of(&open()?).find(&repos)?);
    Ok(())
}

pub fn status(args: &Args) -> Done {
    let report = if args.has("--json") { hooks::status_report_json() } else { hooks::status_report() };
    println!("{}", report.map_err(BoltError::policy)?);
    Ok(())
}

pub fn doctor(args: &Args) -> Done {
    let report = hooks::doctor_report();
    println!("{}", if args.has("--json") { report.to_json() } else { report.lines().join("\n") });
    report.result()
}

pub fn migrate(args: &Args) -> Done {
    let from = args.value("--from").map(PathBuf::from);
    if let Some(path) = from.as_ref().filter(|path| !v5::exists_at(path)) {
        return Err(BoltError::policy(format!("there is no Notebook of git-bolt 5 in {}", path.display())));
    }
    let old = from.or_else(v5::default_path).filter(|path| v5::exists_at(path));
    match &old {
        Some(path) => println!("The Notebook of git-bolt 5 is {}. It is only read.", path.display()),
        None => println!("There is no Notebook of git-bolt 5 to compare with."),
    }
    let mut repos: Vec<PathBuf> = args.operands.iter().map(PathBuf::from).collect();
    if repos.is_empty() {
        repos.push(PathBuf::from("."));
    }
    // One repository in which something is wrong does not keep the others from being compared.
    let failed: Vec<BoltError> = repos.iter().filter_map(|path| migrate_repo(path, old.as_deref()).err().map(|e| e.prefix(path.display()))).collect();
    BoltError::all(failed)
}

fn migrate_repo(path: &Path, old: Option<&Path>) -> Done {
    let mut repo = GitRepo::open(Some(path)).map_err(BoltError::policy)?;
    let options = Options { allow_shallow: true, old_stamps: true, v5: old, ..Options::default() };
    let report = verify_repository(&mut repo, options).map_err(|e| keep_objects_of(&mut repo, e))?;
    let mut lines = vec![
        format!("objects:  {}", objects(&report)),
        format!("notebook: as git-bolt 5 recorded them: {}, new in the Notebook of this repository: {}", report.in_v5, report.new),
    ];
    let done = migrate_rest(&mut repo, &mut lines).map_err(|e| keep_objects_of(&mut repo, e));
    println!("{}: {}\n  {}", path.display(), if done.is_ok() { "OK" } else { "NOT DONE" }, lines.join("\n  "));
    done
}

/// What there is to say about the tags and the lockfile, and the index anew.
fn migrate_rest(repo: &mut GitRepo, lines: &mut Vec<String>) -> Done {
    let tags = tag::count_tag_formats(repo)?;
    lines.push(format!("tags:     with a digest of this version: {}, only of git-bolt 5: {}, only of an earlier version: {}", tags.b31, tags.v3, tags.h1));
    let lockfile = repo.work_tree().map(|root| root.join(LOCKFILE_PATH));
    if let Some(file) = lockfile.filter(|file| is_there(file) != Ok(false)) {
        let rows = pins::parse_lockfile(&file).map_err(BoltError::policy)?;
        if rows.values().any(|row| row.digest.format != Format::B31) {
            lines.push(format!("lockfile: {LOCKFILE_PATH} has digests of an earlier version; `git bolt lock` writes them anew"));
        }
    }
    if !repo.refs(Some(index::INDEX_REF)).map_err(BoltError::policy)?.is_empty() {
        lines.push(format!("index:    {} has {} now", index::INDEX_REF, count(index::update(repo)?.commits, "commit")));
    }
    Ok(())
}
