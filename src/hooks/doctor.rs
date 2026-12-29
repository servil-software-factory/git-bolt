//! `git bolt doctor` and `git bolt status`: how git-bolt is set up here, and whether that works.

use super::setup::{HookState, configured, runs_configured_hooks};
use super::{env_flag, ignore};
use crate::chain::Stamps;
use crate::error::AFTER_AN_ALARM;
use crate::error::BoltError;
use crate::evidence::Evidence;
use crate::fsutil::is_there;
use crate::git::{COMPAT_FORMAT, GitOid, GitRepo, ObjKind, is_executable_file, parse_commit, read_setting, resolve_real_git, scrubbed_git_cmd};
use crate::notebook::{Notebook, v5};
use crate::pins::{LOCKFILE_PATH, POLICY_PATH, parse_lockfile, parse_policy};
use crate::refs::MissingPolicy;
use crate::text::{count, json_string, sanitize_for_tty, show_path};
use std::collections::BTreeSet;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    Pass,
    Info,
    Warn,
    Fail,
}

impl Level {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

/// Something that `git bolt doctor` can find. `--json` prints these words only: no paths, no names of
/// programs, no settings.
struct Finding {
    code: &'static str,
    level: Level,
    summary: &'static str,
    remedy: Option<&'static str>,
}

const fn finding(code: &'static str, level: Level, summary: &'static str, remedy: Option<&'static str>) -> Finding {
    Finding { code, level, summary, remedy }
}

use Level::{Fail, Info, Pass, Warn};
const NO_GIT: Finding = finding("git.resolve", Fail, "Git was not found", Some("Install Git 2.54+, or set GIT_BOLT_REAL_GIT to the path of the program"));
const GIT_NEW: Finding = finding("git.native_hooks", Pass, "Git runs hooks from its configuration", None);
const GIT_OLD: Finding = finding(
    "git.native_hooks",
    Warn,
    "Git is too old for `git bolt enable`, which needs 2.54+",
    Some("Upgrade Git, or use `git bolt fetch` in place of `git fetch`"),
);
const OTHER_GIT: Finding = finding(
    "git.ide",
    Warn,
    "Another Git on this system is too old to run the hooks, so nothing is verified where that one is used",
    Some("Tell your editor to use the newer Git, for example with the setting `git.path`"),
);
const PROGRAM: Finding = finding("hook.binary", Pass, "The program that the hooks run is there", None);
const PROGRAM_OTHER: Finding =
    finding("hook.binary", Warn, "The hooks run another copy of git-bolt than this one", Some("Run `git bolt enable` with the one that is to be used"));
const PROGRAM_MISSING: Finding =
    finding("hook.binary", Fail, "The program that the hooks run is missing, or cannot be run", Some("Install git-bolt again, or run `git bolt enable`"));
const HOOKS_OFF: Finding =
    finding("hooks.off", Info, "The hooks are off", Some("`git bolt enable` turns them on, so that everything is verified before Git writes it"));
const HOOKS_OFF_HERE: Finding = finding(
    "hooks.off_here",
    Warn,
    "The hooks are on in your other repositories, and a setting in this one turns them off here",
    Some("`git bolt enable --local` turns them on"),
);
const HOOKS_VERIFY: Finding = finding("hooks.verify", Pass, "The hooks verify what branches and tags lead to; your commits are not changed", None);
const HOOKS_STAMP: Finding = finding("hooks.stamp", Pass, "The hooks verify what branches and tags lead to, and stamp new commits", None);
const HOOKS_STAMP_REFUSED: Finding = finding(
    "hooks.stamp",
    Warn,
    "The hooks are to stamp new commits, but Git refuses stamped ones in this repository, because of extensions.compatObjectFormat",
    Some("Run `git bolt enable --local` for hooks that only verify in this repository"),
);
const HOOKS_PARTIAL: Finding = finding(
    "hooks.partial",
    Fail,
    "Some of the hooks are missing, or a setting turns them off",
    Some("Run `git bolt enable` again, and with `--stamp-commits` if new commits are to be stamped"),
);
const HOOKS_CHANGED: Finding =
    finding("hooks.review", Fail, "The hooks run something else than what `git bolt enable` configures", Some("Run `git bolt enable` again"));
const HOOKS_TURNED_OFF: Finding = finding(
    "hooks.turned_off",
    Fail,
    "The hooks are configured, but Git does not run them, because a setting turns them off",
    Some("`git config --show-origin --get-regexp '^hook[.].*[.]enabled$'` shows which; take it out"),
);
const HOOKS_TOO_OLD: Finding =
    finding("hooks.turned_off", Fail, "The hooks are configured, but this Git is too old to run them", Some("Upgrade Git to 2.54+, or use `git bolt fetch`"));
const HOOKS_UNREADABLE: Finding = finding("hooks.unreadable", Fail, "The configuration of the hooks cannot be read", Some("Check your Git configuration"));
const HOOKS_SKIPPED: Finding = finding("hooks.skipped", Warn, "GIT_BOLT_SKIP_HOOK is set, so the hooks do nothing", Some("Unset GIT_BOLT_SKIP_HOOK"));
const MISSING_VALID: Finding = finding("policy.missing", Pass, "bolt.missing is valid", None);
const MISSING_INVALID: Finding = finding("policy.missing", Fail, "bolt.missing cannot be used", Some("Set it to ignore, warn or error"));
const RESIGN_VALID: Finding = finding("policy.resign", Pass, "bolt.resign is valid", None);
const RESIGN_INVALID: Finding = finding("policy.resign", Fail, "bolt.resign cannot be used", Some("Set it to true or false"));
const IGNORE_PATHS: Finding = finding("policy.ignore_paths", Info, "bolt.ignorePaths turns the hooks off in some directories", None);
const IGNORE_PATHS_INVALID: Finding = finding(
    "policy.ignore_paths_invalid",
    Warn,
    "An entry of bolt.ignorePaths does not count, because it is not valid",
    Some("Use absolute paths, or `~/...` for a directory in your home directory"),
);
const IGNORE_PATHS_LOCAL: Finding = finding(
    "policy.ignore_paths_local",
    Warn,
    "bolt.ignorePaths in the configuration of a repository does not count",
    Some("Set it for yourself: `git config --global --add bolt.ignorePaths <directory>`"),
);
const IGNORE_PATHS_UNREADABLE: Finding =
    finding("policy.ignore_paths_unreadable", Fail, "bolt.ignorePaths cannot be read", Some("Check your Git configuration"));
const NOTEBOOK_GOOD: Finding = finding("notebook.stats", Pass, "The Notebook of this repository is not damaged", None);
const NOTEBOOK_DAMAGED: Finding = finding(
    "notebook.integrity",
    Fail,
    "The Notebook of this repository is damaged, or cannot be read",
    Some("Run `git bolt verify`, which puts it aside and begins a new one"),
);
const NOTEBOOK_ASIDE: Finding = finding(
    "notebook.damaged_aside",
    Info,
    "A damaged Notebook of this repository was put aside earlier",
    Some("Find out what damaged it, for example with a check of the disk, and then delete it"),
);
const NOTEBOOK_V5: Finding = finding(
    "notebook.pre_b31",
    Info,
    "There is a Notebook of git-bolt 5, which this version does not use",
    Some("Run `git bolt migrate` in each repository to compare it with that, then delete it"),
);
const EVIDENCE_KEPT: Finding = finding(
    "evidence.kept",
    Info,
    "There are copies of objects that were not what was recorded or stated; `git bolt evidence` lists them",
    Some(AFTER_AN_ALARM),
);
const EVIDENCE_UNREADABLE: Finding = finding(
    "evidence.unreadable",
    Fail,
    "Nobody can say whether there are copies of objects that were not what was recorded or stated: their directory cannot be read",
    Some("Check who may read it"),
);
const NO_REPOSITORY: Finding = finding("repository.unavailable", Info, "This is not in a repository that Git and git-bolt can use", None);
const REPOSITORY: Finding = finding("repository.format", Pass, "The repository can be read", None);
const HOOKS_IGNORED: Finding = finding(
    "repository.hooks_ignored",
    Warn,
    "The hooks do nothing in this repository, because of bolt.ignorePaths",
    Some("`git config --global --edit` can take the entry out"),
);
const SHALLOW: Finding = finding(
    "repository.shallow",
    Warn,
    "A part of the history is missing in this shallow clone, so commit digests cannot be verified (files and tree digests still can)",
    Some("Run `git fetch --unshallow`"),
);
const PARTIAL_CLONE: Finding = finding(
    "repository.partial",
    Warn,
    "Files are missing in this partial clone, and git-bolt needs all of them",
    Some("`git fetch --refetch --no-filter` gets them, and `git bolt disable --local` turns git-bolt off here"),
);
const HEAD_STAMPED: Finding = finding("head.stamped", Pass, "HEAD has a stamp; `git bolt check` verifies it", None);
const HEAD_PLAIN: Finding = finding("head.plain", Info, "HEAD has no stamp", None);
const HEAD_UNREADABLE: Finding = finding("head.invalid", Fail, "HEAD is not a commit that git-bolt can read", Some("Run `git bolt check HEAD`"));

/// What `git bolt doctor` found.
#[derive(Default)]
pub struct DoctorReport {
    lines: Vec<String>,
    checks: Vec<String>,
    failed: bool,
    damaged: bool,
}

impl DoctorReport {
    fn add(&mut self, what: &Finding, detail: impl Display) {
        let (level, detail) = (what.level.as_str(), sanitize_for_tty(&detail.to_string()));
        self.failed |= what.level == Fail;
        self.damaged |= what.code == NOTEBOOK_DAMAGED.code;
        self.lines.push(if detail.is_empty() { format!("{level} {}", what.summary) } else { format!("{level} {} ({detail})", what.summary) });
        self.lines.extend(what.remedy.map(|remedy| format!("     {remedy}")));
        let remedy = what.remedy.map_or_else(|| "null".to_owned(), json_string);
        self.checks.push(format!(r#"{{"code":"{}","level":"{level}","summary":{},"remediation":{remedy}}}"#, what.code, json_string(what.summary)));
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The same without anything that is particular to this machine.
    pub fn to_json(&self) -> String {
        let version = json_string(env!("CARGO_PKG_VERSION"));
        format!(r#"{{"schema_version":1,"command":"doctor","version":{version},"ok":{},"checks":[{}]}}"#, !self.failed, self.checks.join(","))
    }

    pub fn result(&self) -> Result<(), BoltError> {
        match (self.failed, self.damaged) {
            (false, _) => Ok(()),
            (true, false) => Err(BoltError::policy("this setup has the problems that are marked with FAIL")),
            (true, true) => Err(BoltError::own_files("the Notebook of this repository")),
        }
    }
}

fn git_version(git: &Path) -> String {
    let out = scrubbed_git_cmd(git, None).arg("--version").output().ok().filter(|out| out.status.success());
    out.map_or_else(|| "unknown version".to_owned(), |out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The Git that comes with the system, if it is another one and runs without a question to the user.
fn other_system_git(git: &Path) -> Option<&'static Path> {
    let system = Path::new("/usr/bin/git");
    // On a Mac without developer tools this only offers to install them.
    let is_real = !cfg!(target_os = "macos") || Command::new("/usr/bin/xcode-select").arg("-p").output().is_ok_and(|out| out.status.success());
    let is_other = cfg!(unix) && is_executable_file(system) && fs::canonicalize(system).ok() != fs::canonicalize(git).ok();
    (is_real && is_other).then_some(system)
}

pub fn doctor_report() -> DoctorReport {
    let mut report = DoctorReport::default();
    let git = match resolve_real_git() {
        Ok(git) => git,
        Err(e) => {
            report.add(&NO_GIT, e);
            return report;
        }
    };
    let is_new = runs_configured_hooks(&git);
    report.add(if is_new { &GIT_NEW } else { &GIT_OLD }, format_args!("{}, {}", git.display(), git_version(&git)));
    if let Some(other) = other_system_git(&git).filter(|other| is_new && !runs_configured_hooks(other)) {
        report.add(&OTHER_GIT, format_args!("{}, {}", other.display(), git_version(other)));
    }
    examine_hooks(&mut report, &git, is_new);
    let ignore_paths = examine_settings(&mut report, &git);
    match GitRepo::open(None) {
        Ok(mut repo) => examine_repository(&mut report, &mut repo, ignore_paths.as_ref()),
        Err(why) => report.add(&NO_REPOSITORY, why),
    }
    report
}

fn examine_hooks(report: &mut DoctorReport, git: &Path, is_new: bool) {
    let hooks = match configured(git) {
        Ok(hooks) => hooks,
        Err(e) => return report.add(&HOOKS_UNREADABLE, e),
    };
    let this = env::current_exe().and_then(fs::canonicalize).ok();
    for program in hooks.iter().filter_map(|hook| hook.program.as_deref()).collect::<BTreeSet<_>>() {
        let what = match fs::canonicalize(program) {
            _ if !is_executable_file(Path::new(program)) => &PROGRAM_MISSING,
            Ok(path) if Some(&path) == this.as_ref() => &PROGRAM,
            _ => &PROGRAM_OTHER,
        };
        report.add(what, program);
    }
    let compat = || read_setting(scrubbed_git_cmd(git, None), &[], COMPAT_FORMAT).is_ok_and(|setting| setting.is_some());
    match HookState::of(&hooks) {
        HookState::Off => report.add(&HOOKS_OFF, ""),
        HookState::OffHere => report.add(&HOOKS_OFF_HERE, ""),
        HookState::NotRun => report.add(if is_new { &HOOKS_TURNED_OFF } else { &HOOKS_TOO_OLD }, ""),
        HookState::Changed(events) => report.add(&HOOKS_CHANGED, events.join(", ")),
        HookState::Partial(events) => report.add(&HOOKS_PARTIAL, events.join(", ")),
        HookState::Verify => report.add(&HOOKS_VERIFY, scopes(&hooks)),
        HookState::Stamp => report.add(if compat() { &HOOKS_STAMP_REFUSED } else { &HOOKS_STAMP }, scopes(&hooks)),
    }
    if env_flag("GIT_BOLT_SKIP_HOOK") {
        report.add(&HOOKS_SKIPPED, "");
    }
}

/// Where the hooks are configured that Git runs.
fn scopes(hooks: &[super::setup::Hook]) -> String {
    let scopes: BTreeSet<&str> = hooks.iter().filter(|hook| hook.runs).map(|hook| hook.scope.as_str()).collect();
    format!("{} configuration", scopes.into_iter().collect::<Vec<_>>().join(" and "))
}

fn examine_settings(report: &mut DoctorReport, git: &Path) -> Option<ignore::IgnorePaths> {
    let read = |options: &[&str], key| read_setting(scrubbed_git_cmd(git, None), options, key);
    match read(&[], "bolt.missing").and_then(MissingPolicy::from_setting) {
        Ok(value) => report.add(&MISSING_VALID, value.as_str()),
        Err(e) => report.add(&MISSING_INVALID, e),
    }
    match read(&["--type=bool"], "bolt.resign") {
        Ok(value) => report.add(&RESIGN_VALID, value.as_deref().unwrap_or("true")),
        Err(e) => report.add(&RESIGN_INVALID, e),
    }
    let loaded = match ignore::load(git, None) {
        Ok(paths) => {
            let active: Vec<String> = paths.active.iter().map(|(e, _)| e.clone()).collect();
            for (what, entries) in [(&IGNORE_PATHS, &active), (&IGNORE_PATHS_INVALID, &paths.invalid), (&IGNORE_PATHS_LOCAL, &paths.of_repositories)] {
                if !entries.is_empty() {
                    report.add(what, entries.join(", "));
                }
            }
            Some(paths)
        }
        Err(e) => {
            report.add(&IGNORE_PATHS_UNREADABLE, e);
            None
        }
    };
    if let Some(old) = v5::default_path().filter(|path| v5::exists_at(path)) {
        report.add(&NOTEBOOK_V5, old.display());
    }
    loaded
}

fn examine_repository(report: &mut DoctorReport, repo: &mut GitRepo, ignore_paths: Option<&ignore::IgnorePaths>) {
    report.add(&REPOSITORY, repo.object_format.as_str());
    if let Some(paths) = ignore_paths
        && let Some(entry) = ignore::matching(&repo.common_dir, &paths.active)
    {
        report.add(&HOOKS_IGNORED, entry);
    }
    if repo.has_shallow_grafts() {
        report.add(&SHALLOW, "");
    }
    if repo.is_partial_clone() {
        report.add(&PARTIAL_CLONE, "");
    }
    match Notebook::of(repo).and_then(|mut book| book.check().map(|()| book.len())) {
        Ok(0) => {}
        Ok(len) => report.add(&NOTEBOOK_GOOD, format_args!("{}, {}", count(len, "object"), show_path(&Notebook::dir(&repo.common_dir)))),
        Err(e) => report.add(&NOTEBOOK_DAMAGED, e),
    }
    for damaged in Notebook::put_aside_earlier(&repo.common_dir).values() {
        report.add(&NOTEBOOK_ASIDE, show_path(damaged));
    }
    let evidence = Evidence::of(repo);
    match evidence.list().as_deref() {
        Ok([]) => {}
        Ok(copies) => report.add(&EVIDENCE_KEPT, format_args!("{} in {}", copies.len(), show_path(evidence.dir()))),
        Err(e) => report.add(&EVIDENCE_UNREADABLE, e),
    }
    match Head::of(repo) {
        Head::None => {}
        Head::Commit { oid, stamped } => report.add(if stamped { &HEAD_STAMPED } else { &HEAD_PLAIN }, &oid.to_hex()[..7]),
        Head::Unreadable(why) => report.add(&HEAD_UNREADABLE, why),
    }
}

enum Head {
    /// The branch has no commit yet.
    None,
    /// `stamped` says that the stamp is for this commit, and not whether it is right.
    Commit {
        oid: GitOid,
        stamped: bool,
    },
    Unreadable(String),
}

impl Head {
    fn of(repo: &mut GitRepo) -> Self {
        match repo.head() {
            Ok(None) => Self::None,
            Ok(Some(oid)) => Self::is_stamped(repo, &oid).map_or_else(Self::Unreadable, |stamped| Self::Commit { oid, stamped }),
            Err(why) => Self::Unreadable(why),
        }
    }

    fn is_stamped(repo: &mut GitRepo, oid: &GitOid) -> Result<bool, String> {
        let (ObjKind::Commit, raw) = repo.read_object(oid)? else { return Err("it is not a commit".to_owned()) };
        let (tree, parents) = parse_commit(&raw, repo.object_format)?;
        let stamps = Stamps::read(&raw).map_err(|e| e.message)?;
        Ok(stamps.of(repo.object_format).is_some_and(|record| record.is_for(&tree, &parents)))
    }
}

/// `git bolt status --json`, without paths, IDs, or anything else that is particular to this machine.
pub fn status_report_json() -> Result<String, String> {
    let hooks = match HookState::here()? {
        HookState::Off | HookState::OffHere => "off",
        HookState::Verify => "verify",
        HookState::Stamp => "stamp",
        HookState::NotRun | HookState::Changed(_) | HookState::Partial(_) => "broken",
    };
    let repository = match GitRepo::open(None) {
        Err(_) => "null".to_owned(),
        Ok(mut repo) => {
            let head = match Head::of(&mut repo) {
                Head::None => "none",
                Head::Commit { stamped: true, .. } => "stamped",
                Head::Commit { stamped: false, .. } => "plain",
                Head::Unreadable(_) => "unreadable",
            };
            let (format, shallow, ignored) = (repo.object_format.as_str(), repo.has_shallow_grafts(), ignore::entry_for(&repo)?.is_some());
            format!(r#"{{"head":"{head}","object_format":"{format}","shallow":{shallow},"hooks_ignored":{ignored}}}"#)
        }
    };
    let (version, skipped) = (json_string(env!("CARGO_PKG_VERSION")), env_flag("GIT_BOLT_SKIP_HOOK"));
    Ok(format!(r#"{{"schema_version":2,"command":"status","version":{version},"hooks":"{hooks}","hooks_skipped":{skipped},"repository":{repository}}}"#))
}

/// A file of the user's, if it is there, and what is in it.
fn describe_file<T>(root: &Path, name: &str, read: impl Fn(&Path) -> Result<T, String>, describe: impl Fn(&T) -> String) -> String {
    let path = root.join(name);
    match is_there(&path).and_then(|there| if there { read(&path).map(Some) } else { Ok(None) }) {
        Ok(None) => "none".to_owned(),
        Ok(Some(content)) => format!("{name} ({})", describe(&content)),
        Err(e) => format!("{name} cannot be used: {e}"),
    }
}

/// `git bolt status`, in five lines.
pub fn status_report() -> Result<String, String> {
    let hooks = match HookState::here()? {
        HookState::Off => "off (`git bolt enable` turns them on)",
        HookState::OffHere => "off in this repository (`git bolt enable --local` turns them on)",
        HookState::Verify => "on (they verify what branches and tags lead to; your commits are not changed)",
        HookState::Stamp => "on (they verify what branches and tags lead to, and stamp new commits)",
        HookState::NotRun | HookState::Changed(_) | HookState::Partial(_) => "do not work (`git bolt doctor` says why)",
    };
    let skipped = if env_flag("GIT_BOLT_SKIP_HOOK") { "; now they do nothing, because GIT_BOLT_SKIP_HOOK is set" } else { "" };
    let mut lines = vec![format!("hooks:      {hooks}{skipped}")];
    match GitRepo::open(None) {
        Err(why) => lines.push(format!("repository: none ({why})")),
        Ok(mut repo) => {
            let book = Notebook::of(&repo).map_or_else(|e| format!("damaged ({e})"), |book| count(book.len(), "object"));
            let head = match Head::of(&mut repo) {
                Head::None => "no commit yet".to_owned(),
                Head::Commit { oid, stamped } => format!("HEAD is {}, {}", &oid.to_hex()[..7], if stamped { "with a stamp" } else { "without a stamp" }),
                Head::Unreadable(why) => format!("HEAD cannot be read ({why})"),
            };
            let ignored =
                ignore::entry_for(&repo)?.map_or_else(String::new, |entry| format!("; the hooks do nothing here, because of bolt.ignorePaths ({entry})"));
            let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
            let policy = describe_file(&root, POLICY_PATH, parse_policy, |policy| {
                let unlisted = if policy.ignore_unlisted { "ignored" } else { "refused" };
                format!("{} `pin` and {} `signed-tag` rules, others are {unlisted}", policy.pins.len(), policy.signed_tags.len())
            });
            let lockfile = describe_file(&root, LOCKFILE_PATH, parse_lockfile, |rows| count(rows.len(), "action"));
            lines.push(format!("repository: {}, {head}{ignored}", repo.object_format.as_str()));
            lines.push(format!("notebook:   {book}"));
            lines.push(format!("policy:     {policy}"));
            lines.push(format!("lockfile:   {lockfile}"));
        }
    }
    Ok(lines.iter().map(|line| sanitize_for_tty(line)).collect::<Vec<_>>().join("\n"))
}
