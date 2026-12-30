//! `git bolt doctor`, `status`, `enable` and `disable`: how it is set up, and whether that works.

mod support;
use std::fs;
use support::*;

/// What is configured, as `status --json` says it in one word, and whether `doctor` is content with it.
fn state(repo: &Repo<'_>) -> (String, bool) {
    let status = repo.bolt(&["status", "--json"]).ok();
    assert!(status.starts_with(r#"{"schema_version":2,"command":"status","#) && !status.contains(repo.sandbox.root.to_str().unwrap()), "{status}");
    let (_, hooks) = status.split_once(r#""hooks":""#).unwrap();
    (hooks.split('"').next().unwrap().to_owned(), repo.bolt(&["doctor"]).code == Some(0))
}

fn head_is_stamped(repo: &Repo<'_>) -> bool {
    repo.raw(&repo.id("HEAD")).contains("\nbolt-links b31 ")
}

#[test]
fn enable_and_disable_say_and_show_what_the_hooks_do() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let (repo, other) = (sandbox.repo("repo"), sandbox.repo("other"));
    let is = |repo: &Repo<'_>, word: &str| assert_eq!(state(repo), (word.to_owned(), true));
    // A setting of version 5, which is taken out.
    repo.git(&["config", "--global", "bolt.notebook", "false"]);
    is(&repo, "off");
    assert_has(&repo.bolt(&["enable"]).ok(), &["on in all your repositories", "Your commits are not changed."]);
    is(&repo, "verify");
    assert_has(&repo.bolt(&["doctor"]).ok(), &["PASS Git runs hooks from its configuration (", "PASS The program that the hooks run is there ("]);
    assert_has(&Said::by(repo.command(BOLT).env("GIT_BOLT_SKIP_HOOK", "1").arg("doctor")).ok(), &["WARN GIT_BOLT_SKIP_HOOK is set, so the hooks do nothing"]);
    for (value, skipped) in [("1", true), ("0", false)] {
        let status = |args: &[&str]| Said::by(repo.command(BOLT).env("GIT_BOLT_SKIP_HOOK", value).arg("status").args(args)).ok();
        assert_eq!(status(&[]).contains("; now they do nothing, because GIT_BOLT_SKIP_HOOK is set\n"), skipped, "{value}");
        assert_has(&status(&["--json"]), &[&format!(r#""hooks":"verify","hooks_skipped":{skipped},"#)]);
    }
    let copy = sandbox.root.join("copy.exe");
    fs::copy(BOLT, &copy).unwrap();
    assert_has(&Said::by(repo.command(&copy).arg("doctor")).ok(), &["WARN The hooks run another copy of git-bolt than this one ("]);
    repo.commit_all("one");
    assert!(!head_is_stamped(&repo));

    // The README teaches this: hooks for all repositories, and stamps in one.
    assert_has(&repo.bolt(&["enable", "--stamp-commits"]).fails(1), &["so say where: --local", "usage: git bolt enable"]);
    assert_has(&repo.bolt(&["enable", "--local", "--stamp-commits"]).ok(), &["on in this repository", "New commits here get a stamp."]);
    is(&repo, "stamp");
    is(&other, "verify");
    assert_has(&repo.bolt(&["enable"]).ok(), &["on in all your repositories", "New commits here get a stamp."]);
    repo.commit_all("two");
    assert!(head_is_stamped(&repo));
    assert_has(&repo.bolt(&["doctor"]).ok(), &["PASS The hooks verify", "stamp new commits (local configuration)"]);

    // The other way round, `--local` is about this repository alone as well.
    repo.bolt(&["enable", "--global", "--stamp-commits"]).ok();
    is(&other, "stamp");
    assert_has(&other.bolt(&["enable", "--local"]).ok(), &["Your commits are not changed."]);
    is(&other, "verify");
    let said = other.bolt(&["enable", "--global", "--stamp-commits"]).ok();
    assert_has(&said, &["on in all your repositories", "In this one the hooks only verify, by its own configuration, so new commits here get no stamp."]);
    is(&other, "verify");
    other.commit_all("one");
    assert!(!head_is_stamped(&other));

    // Off here, and on in the others.
    assert_eq!(other.bolt(&["disable", "--local"]).ok(), "git-bolt is off in this repository, and still on in the others.");
    is(&other, "off");
    assert_has(&other.bolt(&["status"]).ok(), &["hooks:      off in this repository (`git bolt enable --local` turns them on)"]);
    assert_has(
        &other.bolt(&["doctor"]).ok(),
        &["WARN The hooks are on in your other repositories, and a setting in this one turns them off here\n     `git bolt enable --local`"],
    );
    other.commit_all("two");
    assert!(!head_is_stamped(&other));
    assert_has(&other.bolt(&["enable"]).ok(), &["on in all your repositories", "But it is off in this one, by its own configuration."]);
    is(&other, "off");
    is(&sandbox.repo("third"), "verify");
    other.bolt(&["enable", "--local"]).ok();
    is(&other, "verify");
    assert_has(&other.bolt(&["disable"]).ok(), &["git-bolt is off in your global Git configuration, but on here by another one"]);
    assert_eq!(other.bolt(&["disable", "--local"]).ok(), "git-bolt is off in this repository.");
    is(&other, "off");
    is(&repo, "stamp");
    repo.bolt(&["disable", "--local"]).ok();
    is(&repo, "off");
    assert_eq!(repo.bolt(&["disable"]).ok(), "git-bolt is off in all your repositories.");
    assert_eq!(fs::read_to_string(sandbox.home().join(".gitconfig")).unwrap_or_default().trim(), "");
    for command in ["enable", "disable"] {
        assert_has(&repo.bolt(&[command, "--local", "--global"]).fails(1), &["cannot be used together"]);
    }
    // Another program is writing there.
    repo.bolt(&["enable", "--local"]).ok();
    fs::write(repo.join(".git/config.lock"), "").unwrap();
    assert_has(&repo.bolt(&["disable", "--local"]).fails(1), &["git config --remove-section hook.bolt-", " failed: "]);
    is(&repo, "verify");
}

/// A package manager can put each version into a directory of its own, and lead to it with a link in `PATH`.
#[cfg(unix)]
#[test]
fn the_hooks_find_the_program_after_an_upgrade_and_from_everywhere() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let (program, link) = (sandbox.root.join("versions/6/git-bolt"), repo.join("git-bolt"));
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    fs::copy(BOLT, &program).unwrap();
    std::os::unix::fs::symlink(&program, &link).unwrap();
    // A relative path in `PATH` leads somewhere else from another directory.
    for (path, expected) in [(repo.to_str().unwrap(), &link), (".", &program)] {
        Said::by(repo.command(&program).env("PATH", path).args(["enable", "--local"])).ok();
        let command = repo.git(&["config", "hook.bolt-reference-transaction.command"]);
        assert!(command.ends_with(&format!("exec '{}' __hook-reference-transaction", expected.display())), "{command}");
    }
}

/// `doctor` is content if Git runs the hooks, and only then, whatever is wrong with them.
#[test]
fn doctor_status_and_enable_agree_with_git_on_whether_the_hooks_run() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit_all("one");
    let enable = || repo.bolt(&["enable", "--local", "--stamp-commits"]);
    let broken = |change: &[&str], said: &str| {
        enable().ok();
        repo.git(change);
        assert_eq!(state(&repo), ("broken".to_owned(), false), "{change:?}");
        assert_has(&repo.bolt(&["doctor"]).out, &[said]);
        assert_has(&repo.bolt(&["status"]).ok(), &["hooks:      do not work (`git bolt doctor` says why)"]);
    };
    broken(&["config", "hook.bolt-reference-transaction.enabled", "false"], "FAIL The hooks are configured, but Git does not run them, because a setting");
    broken(&["config", "--unset", "hook.bolt-reference-transaction.event"], "FAIL The hooks are configured, but Git does not run them");
    broken(&["config", "hook.bolt-post-merge.enabled", "false"], "FAIL Some of the hooks are missing, or a setting turns them off (post-merge)");
    broken(
        &["config", "--remove-section", "hook.bolt-reference-transaction"],
        "FAIL Some of the hooks are missing, or a setting turns them off (reference-transaction)",
    );
    broken(
        &["config", "hook.bolt-reference-transaction.command", "true"],
        "FAIL The hooks run something else than what `git bolt enable` configures (reference-transaction)",
    );
    // The program that is looked for has to be the one that runs, with no injected prefix, suffix, or weakened guard.
    enable().ok();
    let command = repo.git(&["config", "hook.bolt-reference-transaction.command"]);
    assert!(command.starts_with("[ -x '") && command.ends_with(" __hook-reference-transaction"), "{command}");
    for tampered in [
        format!("{command} || true"),
        format!("exit 0; {command}"),
        format!("export GIT_BOLT_SKIP_HOOK=1; {command}"),
        command.replace("; exit 1; }", "; exit 0; }"),
        command.replacen("[ -x '", "[ -x '/nonexistent-guard-", 1),
    ] {
        broken(&["config", "hook.bolt-reference-transaction.command", &tampered], "FAIL The hooks run something else");
    }
    enable().ok();
    repo.git(&["config", "hook.bolt-post-commit.command", "'/nonexistent/git-bolt' __hook-post-commit"]);
    assert_has(&repo.bolt(&["doctor"]).out, &["FAIL The program that the hooks run is missing, or cannot be run (/nonexistent/git-bolt)"]);

    // All of that is gone when they are enabled again, but not what is about the hooks of other programs too.
    enable().ok();
    assert_eq!(state(&repo), ("stamp".to_owned(), true));
    repo.git(&["config", "hook.reference-transaction.enabled", "false"]);
    let runs = repo.git(&["hook", "list", "reference-transaction"]).lines().any(|line| line == "bolt-reference-transaction");
    assert_eq!(runs, repo.git(&["version"]).starts_with("git version 2.54."), "that version has no such setting yet");
    assert_eq!(enable().code == Some(0), runs);
    assert_eq!(state(&repo).1, runs);
}

#[test]
fn doctor_finds_what_is_wrong_and_says_what_to_do() {
    let sandbox = Sandbox::new();
    let outside = sandbox.bolt(&sandbox.root, &["doctor"]).ok();
    assert_has(
        &outside,
        &["INFO The hooks are off\n     `git bolt enable` turns them on", "INFO This is not in a repository", "PASS bolt.missing is valid (ignore)"],
    );
    assert_has(&sandbox.bolt(&sandbox.root, &["status"]).ok(), &["hooks:      off", "repository: none ("]);
    assert_has(&sandbox.bolt(&sandbox.root, &["status", "--json"]).ok(), &[r#""repository":null"#]);

    let repo = sandbox.repo("repo");
    assert_has(&repo.bolt(&["status", "--json"]).ok(), &[r#""head":"none","object_format":"sha1","shallow":false,"hooks_ignored":false"#]);
    repo.commit_all("one");
    assert_has(&repo.bolt(&["doctor"]).ok(), &["INFO HEAD has no stamp ("]);
    repo.git(&["update-ref", "HEAD", &repo.stamped("HEAD")]);
    assert_has(&repo.bolt(&["doctor"]).ok(), &["PASS HEAD has a stamp"]);
    assert_has(&repo.bolt(&["status"]).ok(), &["HEAD is ", ", with a stamp", "notebook:   0 objects", "policy:     none", "lockfile:   none"]);
    repo.write(".bolt/policy", "# git-bolt-policy-v3\npin https://github.com/a/a\npin https://github.com/a/b\nsigned-tag https://github.com/a/a\n");
    repo.write(".bolt/pins.lock", "# git-bolt-pins-v5\n");
    let files = "policy:     .bolt/policy (2 `pin` and 1 `signed-tag` rules, others are refused)\nlockfile:   .bolt/pins.lock (0 actions)";
    assert_has(&repo.bolt(&["status"]).ok(), &[files]);
    repo.write(".bolt/policy", "# git-bolt-policy-v3\nunlisted = ignore\n");
    repo.write(".bolt/pins.lock", "");
    let files = ["(0 `pin` and 0 `signed-tag` rules, others are ignored)\n", "lockfile:   .bolt/pins.lock cannot be used: "];
    assert_has(&repo.bolt(&["status"]).ok(), &files);
    fs::remove_dir_all(repo.join(".bolt")).unwrap();
    // The stamp is that of another commit now.
    repo.git(&["commit", "-q", "--allow-empty", "--amend", "-m", "one"]);
    let raw = repo.raw(&repo.stamped("HEAD"));
    let tree = repo.id("HEAD^{tree}");
    let other = repo.write_object("tree", b"");
    assert_eq!(tree, other);
    repo.write("file", "x");
    repo.git(&["add", "."]);
    let copied = repo.write_object("commit", raw.replacen(&tree, &repo.git(&["write-tree"]), 1).as_bytes());
    repo.git(&["update-ref", "HEAD", &copied]);
    assert_has(&repo.bolt(&["doctor"]).ok(), &["INFO HEAD has no stamp ("]);

    for (key, bad) in [("bolt.missing", "private-value"), ("bolt.resign", "private-value")] {
        repo.git(&["config", key, bad]);
        assert_has(&repo.bolt(&["doctor"]).out, &[&format!("FAIL {key} cannot be used ("), "private-value"]);
        let json = repo.bolt(&["doctor", "--json"]);
        assert!(
            json.out.starts_with(r#"{"schema_version":1,"command":"doctor","#) && json.out.contains(r#""ok":false"#) && json.out.lines().count() == 1,
            "{}",
            json.out
        );
        assert!(!json.out.contains("private-value") && !json.out.contains(sandbox.root.to_str().unwrap()), "{}", json.out);
        json.fails(1);
        repo.git(&["config", "--unset", key]);
    }
    let shallow = sandbox.repo("shallow");
    sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", &format!("file://{}", repo.display()), "cut"]).ok();
    fs::remove_dir_all(&shallow.dir).unwrap();
    repo.commit_all("two");
    let cut = sandbox.at("cut");
    fs::write(cut.join(".git/shallow"), format!("{}\n", cut.id("HEAD"))).unwrap();
    assert_has(&cut.bolt(&["doctor"]).ok(), &["WARN A part of the history is missing in this shallow clone"]);
    cut.git(&["config", "extensions.partialClone", "origin"]);
    assert_has(&cut.bolt(&["doctor"]).ok(), &["WARN Files are missing in this partial clone"]);

    cut.git(&["config", "--unset", "extensions.partialClone"]);
    for (value, is_partial) in [("true", true), ("false", false)] {
        cut.git(&["config", "remote.origin.promisor", value]);
        assert_eq!(cut.bolt(&["doctor"]).ok().contains("partial clone"), is_partial, "{value}");
    }

    // Copies that nobody can look at are no copies that were seen.
    fs::write(repo.join(".git/bolt-evidence"), "no directory").unwrap();
    let said = repo.bolt(&["doctor"]);
    assert!(said.out.contains("FAIL Nobody can say whether there are copies of objects") && !said.out.contains("INFO There are copies"), "{}", said.out);
    said.fails(1);
    fs::remove_file(repo.join(".git/bolt-evidence")).unwrap();
    // A branch that cannot be read is no branch without a commit, and a file that cannot be read is there.
    let (branch, before) = (repo.join(".git/refs/heads/main"), repo.id("HEAD"));
    fs::write(&branch, "").unwrap();
    fs::write(repo.join(".bolt"), "no directory").unwrap();
    assert_has(&repo.bolt(&["doctor"]).out, &["FAIL HEAD is not a commit that git-bolt can read ("]);
    assert_has(
        &repo.bolt(&["status"]).ok(),
        &["HEAD cannot be read (", "policy:     .bolt/policy cannot be used: ", "lockfile:   .bolt/pins.lock cannot be used: "],
    );
    assert_has(&repo.bolt(&["status", "--json"]).ok(), &[r#""head":"unreadable""#]);
    fs::write(&branch, before + "\n").unwrap();
    fs::remove_file(repo.join(".bolt")).unwrap();

    // A repository that Git does not open: they say why.
    repo.git(&["config", "core.repositoryFormatVersion", "1"]);
    repo.git(&["config", "extensions.fromTheFuture", "true"]);
    for command in ["doctor", "status"] {
        assert_has(&repo.bolt(&[command]).ok().to_lowercase(), &["fromthefuture"]);
    }
}

/// The hooks need Git 2.54. An older one is told so, and what works with it.
#[cfg(unix)]
#[test]
fn an_older_git_cannot_run_the_hooks() {
    let sandbox = Sandbox::new();
    let help = "case \" $* \" in *' hook list -h '*) echo 'usage: git hook run ...' >&2; exit 129;; *' --version '*) echo 'git version 2.53.0'; exit;; esac";
    let old = script(&sandbox.root.join("git-2.53"), &format!("{help}\nexec '{}' \"$@\"", git_program().display()));
    let with_old = |args: &[&str]| Said::by(sandbox.command(BOLT, &sandbox.root).env("GIT_BOLT_REAL_GIT", &old).args(args));
    assert_has(&with_old(&["enable"]).fails(1), &["`git bolt enable` needs Git 2.54+", "`git bolt fetch`"]);
    assert_has(
        &with_old(&["doctor"]).ok(),
        &["WARN Git is too old for `git bolt enable`, which needs 2.54+ (", "git version 2.53.0)", "     Upgrade Git, or use `git bolt fetch`"],
    );
    // Hooks that were turned on when there was a newer one.
    sandbox.git(&sandbox.root, &["config", "--global", "hook.bolt-reference-transaction.command", &format!("{BOLT} __hook-reference-transaction")]).ok();
    let said = with_old(&["doctor"]);
    assert_has(&said.out, &["FAIL The hooks are configured, but this Git is too old to run them\n     Upgrade Git to 2.54+, or use `git bolt fetch`"]);
    said.fails(1);
    with_old(&["disable"]).ok();
    with_old(&["doctor"]).ok();
}

/// An editor can come with a Git of its own, or use that of the system.
#[cfg(target_os = "linux")]
#[test]
fn another_git_that_cannot_run_the_hooks_is_named() {
    let sandbox = Sandbox::new();
    let system = std::path::Path::new("/usr/bin/git");
    let runs_hooks = |git: &std::path::Path| {
        let out = std::process::Command::new(git).args(["hook", "list", "-h"]).output().unwrap();
        String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).contains("git hook list")
    };
    let is_other = system.exists() && fs::canonicalize(system).ok() != fs::canonicalize(git_program()).ok();
    let expected = is_other && runs_hooks(&git_program()) && !runs_hooks(system);
    let said = sandbox.bolt(&sandbox.root, &["doctor"]).ok();
    assert_eq!(
        said.contains("WARN Another Git on this system is too old to run the hooks, so nothing is verified where that one is used (/usr/bin/git, "),
        expected
    );
}
