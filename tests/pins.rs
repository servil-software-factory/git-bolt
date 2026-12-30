//! `git bolt lock` and `git bolt verify pins`, with actions that are fetched from other repositories.
//! `tests/workflows.rs` has what the workflow files may look like.

mod support;
use git_bolt::digest::{Format, Scope};
use std::fs;
use support::*;

/// A repository with a workflow that uses the actions `acme/act` and `acme/other`, which are repositories
/// beside it.
struct Pins<'a> {
    act: Repo<'a>,
    other: Repo<'a>,
    repo: Repo<'a>,
}

impl<'a> Pins<'a> {
    fn new(sandbox: &'a Sandbox) -> Self {
        let new = |name: &str| {
            let repo = sandbox.repo(name);
            repo.commit("action.yml", &format!("name: {name}\n"));
            repo.write("sub/dir/action.yml", &format!("name: {name} sub\n"));
            repo.commit("action.yml", &format!("name: {name} 2\n"));
            repo
        };
        Self { act: new("act"), other: new("other"), repo: sandbox.repo("consumer") }
    }

    /// Has the workflow use these, each `acme/<name>@<ref>`.
    fn uses(&self, actions: &[&str]) -> String {
        let steps: String = actions.iter().map(|action| format!("      - uses: {action} # v1\n")).collect();
        let text = format!("jobs:\n  build:\n    steps:\n      - run: |\n          uses: not/this@v1\n{steps}");
        self.repo.write(".github/workflows/ci.yml", &text);
        text
    }

    fn policy(&self, lines: &str) {
        self.repo.write(".bolt/policy", format!("# git-bolt-policy-v3\n{lines}"));
    }

    fn lock_file(&self, lines: &str) -> String {
        let text = format!("# git-bolt-pins-v5\n{lines}");
        self.repo.write(".bolt/pins.lock", &text);
        text
    }

    fn lockfile(&self) -> String {
        fs::read_to_string(self.repo.join(".bolt/pins.lock")).unwrap()
    }

    fn run(&self, args: &[&str]) -> Said {
        self.repo.bolt(&[args, &["--map", "https://github.com/acme/act=../act", "--map", "Acme/Other=../other"]].concat())
    }

    fn verify(&self) -> Said {
        self.run(&["verify", "pins"])
    }
}

fn row(name: &str, repo: &Repo<'_>, id: &str, scope: Scope) -> String {
    format!("https://github.com/acme/{name}\t{id}\t{}\t{}\n", scope.as_str(), repo.digest_as(id, scope, Format::B31))
}

#[test]
fn the_lockfile_says_what_the_workflows_use_and_nothing_else() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let (one, two, other) = (pins.act.id("HEAD~1"), pins.act.id("HEAD"), pins.other.id("HEAD"));
    let text = pins.uses(&[&format!("Acme/Act@{one}"), &format!("acme/other/sub/dir@{other}")]);
    let missing = pins.verify().fails(1);
    assert_has(
        &missing,
        &[
            &format!(".github/workflows/ci.yml:6: MISSING PIN: .bolt/pins.lock has no row for `https://github.com/acme/act@{one}`"),
            "ci.yml:7: MISSING PIN",
            "run `git bolt lock`",
        ],
    );
    pins.run(&["lock", "--check"]).fails(1);
    assert!(!pins.repo.join(".bolt").exists());
    let everywhere = format!("acme/act@{one}");
    for (times, places) in [(5, ".github/workflows/ci.yml:9, .github/workflows/ci.yml:10: MISSING"), (7, "ci.yml:10 and 2 more: MISSING PIN")] {
        pins.uses(&vec![everywhere.as_str(); times]);
        assert_has(&pins.verify().fails(1), &[places]);
    }
    pins.uses(&[&format!("Acme/Act@{one}"), &format!("acme/other/sub/dir@{other}")]);

    let rows = |act: &str| format!("{}{}", row("act", &pins.act, act, Scope::Tree), row("other", &pins.other, &other, Scope::Tree));
    assert_has(&pins.run(&["lock"]).ok(), &["pins.lock has 2 pins; added or changed: 2, removed: 0"]);
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", rows(&one)));
    let said = pins.verify().ok();
    let digest = pins.act.digest_as(&one, Scope::Tree, Format::B31);
    assert_has(
        &said,
        &[&format!("  OK https://github.com/acme/act@{one} (lockfile, tree {digest})\n"), "git-bolt verify pins: OK, 2 pinned actions in 1 file"],
    );
    assert_has(&pins.run(&["lock", "--check"]).ok(), &["git-bolt lock --check: OK, ", " has what is pinned: 2 pins"]);
    assert_eq!(fs::read_to_string(pins.repo.join(".github/workflows/ci.yml")).unwrap(), text, "the workflows are not changed");

    // Dependabot changes the ID in the workflow. Somebody has to look at the new commit, and run `lock`.
    pins.uses(&[&format!("acme/act@{two}"), &format!("acme/other@{other}")]);
    assert_has(&pins.verify().fails(1), &["MISSING PIN", &two]);
    assert_has(&pins.run(&["lock", "--check"]).fails(1), &["is out of date (missing or older: 1, not needed: 1); run `git bolt lock`"]);
    assert_has(&pins.run(&["lock"]).ok(), &["has 2 pins; added or changed: 1, removed: 1"]);
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", rows(&two)));
    pins.verify().ok();

    // Something else has come under one of the IDs. It is never written over.
    let wrong = pins.lock_file(&rows(&two).replace(&pins.act.digest_as(&two, Scope::Tree, Format::B31).to_string(), &wrong_digest()));
    for args in [&["verify", "pins"][..], &["lock"], &["lock", "--check"], &["lock", "--commit"]] {
        let said = pins.run(args).fails(2);
        assert_has(&said, &[STATED, &format!("`https://github.com/acme/act@{two}`: the files of commit {two} should have {}", wrong_digest())]);
        assert_eq!(pins.lockfile(), wrong);
    }
    // An action that is not pinned does not hide that.
    pins.uses(&["acme/other@v1", &format!("acme/act@{two}")]);
    assert_has(
        &pins.verify().fails(2),
        &[STATED, "also: .github/workflows/ci.yml:6: UNPINNED REF: `https://github.com/acme/other@v1` has to have the full ID of a commit after the `@`"],
    );
    pins.lock_file(&rows(&two));
    for args in [&["verify", "pins"][..], &["lock"]] {
        assert_has(&pins.run(args).fails(1), &["ci.yml:6: UNPINNED REF: `https://github.com/acme/other@v1`"]);
    }
    // A row that no workflow names is verified AND preserved by `lock` unless `--prune` is given.
    pins.uses(&[&format!("acme/act@{two}")]);
    assert_has(&pins.verify().ok(), &[&format!("  OK https://github.com/acme/other@{other} (lockfile, ")]);
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", rows(&two)));
    pins.run(&["lock", "--prune"]).ok();
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", row("act", &pins.act, &two, Scope::Tree)));
    // Also if there are no workflows any more.
    fs::remove_dir_all(pins.repo.join(".github")).unwrap();
    assert_has(&pins.verify().ok(), &["OK, 1 pinned action in 0 files"]);
}

/// A rule can ask for the digest of the history, and a repository keeps the scope that it has.
#[test]
fn the_history_of_an_action_is_covered_where_that_is_asked_for() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let (one, two) = (pins.act.id("HEAD~1"), pins.act.id("HEAD"));
    pins.uses(&[&format!("acme/act@{one}")]);
    pins.run(&["lock"]).ok();
    pins.policy("pin https://github.com/acme/act commit\n");
    assert_has(
        &pins.verify().fails(1),
        &["MISSING PIN: .bolt/pins.lock has only the digest of the files of `https://github.com/acme/act@", "and a rule asks for that of its history"],
    );
    // The old row is compared before the new one takes its place.
    let before = pins.lockfile();
    pins.lock_file(&format!("https://github.com/acme/act\t{one}\ttree\t{}\n", wrong_digest()));
    pins.run(&["lock"]).fails(2);
    fs::write(pins.repo.join(".bolt/pins.lock"), before).unwrap();
    pins.run(&["lock"]).ok();
    let locked = format!("# git-bolt-pins-v5\n{}", row("act", &pins.act, &one, Scope::Commit));
    assert_eq!(pins.lockfile(), locked);
    assert_has(&pins.verify().ok(), &[&format!("(lockfile, commit {})", pins.act.digest(&one))]);
    // Without the rule, or with a smaller one, the repository keeps it, also for the next commit.
    pins.policy("pin https://github.com/acme/act tree\n");
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), locked);
    fs::remove_file(pins.repo.join(".bolt/policy")).unwrap();
    pins.uses(&[&format!("acme/act@{two}"), &format!("acme/other@{}", pins.other.id("HEAD"))]);
    pins.run(&["lock"]).ok();
    let other = |scope| row("other", &pins.other, &pins.other.id("HEAD"), scope);
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}{}", row("act", &pins.act, &two, Scope::Commit), other(Scope::Tree)));
    pins.run(&["lock", "--commit"]).ok();
    assert_has(&pins.lockfile(), &[&other(Scope::Commit)]);
    pins.verify().ok();
}

/// A signed tag of the publisher can take the place of a row, so that nobody has to look at each new
/// release. Whose signature is good is up to Git.
#[test]
fn a_signed_tag_says_that_an_action_is_right() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let key = sandbox.ssh_key("key", "release@example.org");
    pins.act.sign_with(key.to_str().unwrap());
    let signers = sandbox.root.join("allowed_signers");
    pins.repo.git(&["config", "--global", "gpg.ssh.allowedSignersFile", signers.to_str().unwrap()]);
    let head = |change: &str| {
        let id = pins.act.commit("action.yml", change);
        pins.uses(&[&format!("acme/act@{id}")]);
        id
    };
    pins.policy("signed-tag https://github.com/acme/act\n");
    head("name: one\n");
    assert_has(&pins.verify().fails(1), &["no signed tag states the digest of commit ", "(there is no tag on it)"]);
    pins.act.bolt(&["tag", "v1"]).ok();
    assert_has(&pins.verify().ok(), &["(tag v1 (good, by release@example.org))"]);
    // It has no row in the lockfile, and needs no change for the next release. But it has to be pinned.
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), "# git-bolt-pins-v5\n");
    pins.uses(&["acme/act@v1"]);
    for args in [&["lock"][..], &["verify", "pins"]] {
        assert_has(&pins.run(args).fails(1), &["ci.yml:6: UNPINNED REF: `https://github.com/acme/act@v1`"]);
    }
    head("name: two\n");
    pins.act.bolt(&["tag", "v2", "--digest-name"]).ok();
    pins.verify().ok();

    // Others can put tags on the commit that are not signed, or state something else. They are passed over.
    let annotate = |name: &str, message: &str, sign: &str| pins.act.git(&["tag", sign, name, "-m", message]);
    annotate("a-decoy", &format!("x\n\nBolt-Tree: {}", wrong_digest()), "-a");
    annotate("a-malformed", "x\n\nBolt-Tree: nonsense", "-a");
    pins.verify().ok();
    // But not one that is signed with a good key.
    let id = head("name: three\n");
    annotate("v3", &format!("x\n\nBolt-Tree: {}", wrong_digest()), "-s");
    assert_has(&pins.verify().fails(2), &[STATED, &format!("`https://github.com/acme/act@{id}`: signed tag v3: ")]);
    pins.act.bolt(&["tag", "v3.1"]).ok();
    pins.verify().ok();

    // Each reason why a tag is not good enough.
    head("name: four\n");
    pins.act.bolt(&["tag", "light", "--lightweight"]).ok();
    pins.act.bolt(&["tag", "unsigned", "--unsigned"]).ok();
    annotate("only-history", &format!("x\n\nBolt-Commit: {}", pins.act.digest("HEAD")), "-s");
    let stranger = sandbox.root.join("stranger");
    Said::by(pins.act.command("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&stranger)).ok();
    pins.act.git(&["config", "user.signingkey", stranger.to_str().unwrap()]);
    pins.act.bolt(&["tag", "v4"]).ok();
    let said = pins.verify().fails(1);
    assert_has(
        &said,
        &[
            "light+b3-",
            ": not signed, only-history: no `Bolt-Tree:` line that its signature covers, unsigned: not signed, v4: unauthorized signer (No principal matched)",
        ],
    );

    // Of a tag that is on another one, the signature covers no digest, only the Git ID of that.
    head("name: five\n");
    pins.act.git(&["config", "user.signingkey", key.to_str().unwrap()]);
    pins.act.bolt(&["tag", "inner", "--unsigned"]).ok();
    pins.act.git(&["tag", "-s", "outer", "inner", "-m", "Release"]);
    assert_has(&pins.verify().fails(1), &["(inner: not signed, outer: no `Bolt-Tree:` line that its signature covers)"]);
    pins.act.git(&["tag", "-s", "outer2", "inner", "-m", &format!("Release\n\nBolt-Tree: {}", pins.act.digest_as("HEAD", Scope::Tree, Format::B31))]);
    pins.verify().ok();
}

/// Each signature starts a program, so whoever can push tags could keep this busy for ever.
#[test]
fn only_so_many_signatures_are_checked() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    pins.act.sign_with(sandbox.ssh_key("key", "release@example.org").to_str().unwrap());
    pins.repo.git(&["config", "--global", "gpg.ssh.allowedSignersFile", sandbox.root.join("allowed_signers").to_str().unwrap()]);
    let id = pins.act.id("HEAD");
    pins.uses(&[&format!("acme/act@{id}")]);
    pins.policy("signed-tag https://github.com/acme/act\n");
    pins.act.bolt(&["tag", "v1"]).ok();
    let files = pins.act.digest_as("HEAD", Scope::Tree, Format::B31);
    let decoy = |n: usize| {
        let signature = "-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----";
        let tag = format!("object {id}\ntype commit\ntag a{n}\ntagger A <a@e> 1 +0000\n\nBolt-Tree: {files}\n{signature}\n");
        pins.act.git(&["update-ref", &format!("refs/tags/a{n}"), &pins.act.write_object("tag", tag.as_bytes())]);
    };
    (1..64).for_each(decoy);
    assert_has(&pins.verify().ok(), &["(tag v1 (good, by release@example.org))"]);
    decoy(64);
    let said = pins.verify().fails(1);
    assert_has(&said, &["no signed tag states the digest of commit ", " and 56 more; not checked, because 64 signatures were not good: 1 more)"]);
}

/// `pin` and `signed-tag` can both be asked for, and each has a scope of its own.
#[test]
fn two_rules_for_one_action_are_both_kept() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let key = sandbox.ssh_key("key", "release@example.org");
    pins.act.sign_with(key.to_str().unwrap());
    pins.repo.git(&["config", "--global", "gpg.ssh.allowedSignersFile", sandbox.root.join("allowed_signers").to_str().unwrap()]);
    let id = pins.act.id("HEAD");
    pins.uses(&[&format!("acme/act@{id}")]);
    let files = format!("x\n\nBolt-Tree: {}", pins.act.digest_as("HEAD", Scope::Tree, Format::B31));
    pins.act.git(&["tag", "-s", "files", "-m", &files]);
    pins.policy("pin https://github.com/acme/act\nsigned-tag https://github.com/acme/act commit\n");
    assert_has(&pins.verify().fails(1), &["MISSING PIN: .bolt/pins.lock has no row for "]);
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", row("act", &pins.act, &id, Scope::Tree)));
    assert_has(&pins.verify().fails(1), &["no signed tag states the digest of commit ", "files: no `Bolt-Commit:` line"]);
    pins.act.bolt(&["tag", "both"]).ok();
    assert_has(&pins.verify().ok(), &["(lockfile, tree b3:", "; tag both (good, by release@example.org))"]);
    pins.act.git(&["tag", "-d", "both"]);
    pins.policy("pin https://github.com/acme/act commit\nsigned-tag https://github.com/acme/act tree\n");
    assert_has(&pins.verify().fails(1), &["and a rule asks for that of its history"]);
    pins.run(&["lock"]).ok();
    assert_has(&pins.verify().ok(), &["(lockfile, commit b3:", "; tag files (good, by "]);
}

/// `unlisted = ignore` leaves out what neither the policy nor the lockfile names, and nothing else: another
/// commit of a locked action, or a floating tag in its place, is not passed over.
#[test]
fn ignoring_unlisted_actions_does_not_unlock_the_locked_ones() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let (id, other) = (pins.act.id("HEAD"), pins.other.id("HEAD"));
    pins.uses(&[&format!("acme/act@{id}"), &format!("acme/other@{other}")]);
    pins.policy("unlisted = ignore\npin https://github.com/acme/act\n");
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", row("act", &pins.act, &id, Scope::Tree)));
    pins.policy("unlisted = ignore\n");
    assert_has(&pins.verify().ok(), &["OK, 1 pinned action in 1 file; not verified, because there is no rule for them: 1"]);
    for (now, message) in [(pins.act.id("HEAD~1"), "MISSING PIN"), ("v1".to_owned(), "UNPINNED REF")] {
        pins.uses(&[&format!("acme/act@{now}"), "acme/other@v1"]);
        let said = pins.verify().fails(1);
        assert!(said.contains(message) && said.contains("https://github.com/acme/act@") && !said.contains("acme/other"), "{said}");
    }
    pins.policy("unlisted = error\n");
    assert_has(&pins.verify().fails(1), &["UNPINNED REF: `https://github.com/acme/other@v1`"]);
}

/// GitHub does not tell `Acme/Act` from `acme/act`, and the workflow scanner writes lowercase. So a
/// GitHub URL with capitals in a policy, a lockfile, `--pin` or `--map` is the same repository.
#[test]
fn a_github_url_with_capitals_is_the_same_repository() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let id = pins.act.id("HEAD");
    pins.uses(&[&format!("Acme/Act@{id}")]);
    let commit_row = format!("# git-bolt-pins-v5\n{}", row("act", &pins.act, &id, Scope::Commit));

    pins.policy("signed-tag https://github.com/Acme/Act commit\n");
    assert_has(&pins.verify().fails(1), &["no signed tag states the digest of commit "]);

    pins.policy("pin https://GitHub.com/Acme/Act.git commit\n");
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), commit_row);

    pins.policy("unlisted = ignore\npin https://GitHub.com/Acme/Act.GIT/ commit\n");
    fs::remove_file(pins.repo.join(".bolt/pins.lock")).unwrap();
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), commit_row);
    assert_has(&pins.verify().ok(), &["OK, 1 pinned action in 1 file"]);

    pins.policy("unlisted = ignore\npin https://github.com/Acme/Act commit\n");
    fs::remove_file(pins.repo.join(".bolt/pins.lock")).unwrap();
    pins.run(&["lock"]).ok();
    assert_eq!(pins.lockfile(), commit_row);
    assert_has(&pins.verify().ok(), &["OK, 1 pinned action in 1 file"]);

    pins.policy("pin https://github.com/Acme/Act\npin https://github.com/acme/act\n");
    assert_has(&pins.verify().fails(1), &["policy:3: a second `pin` rule for https://github.com/acme/act"]);

    pins.policy("pin https://github.com/acme/act commit\n");
    pins.lock_file(&row("act", &pins.act, &id, Scope::Commit).replace("acme/act", "Acme/Act"));
    let with_capitals = ["--map", "https://github.com/Acme/Act=../act"];
    pins.repo.bolt(&[&["verify", "pins"], &with_capitals[..]].concat()).ok();
    fs::remove_file(pins.repo.join(".bolt/pins.lock")).unwrap();
    pins.uses(&[]);
    pins.repo.bolt(&[&["lock", "--pin", &format!("https://github.com/Acme/Act@{id}")], &with_capitals[..]].concat()).ok();
    assert_eq!(pins.lockfile(), commit_row);
}

/// Legacy lockfile (`v2`–`v4`) and policy (`v2`) headers are refused in v7.
#[test]
fn legacy_lockfile_and_policy_headers_are_refused() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let id = pins.act.id("HEAD");
    pins.uses(&[&format!("acme/act@{id}")]);
    for header in ["# git-bolt-pins-v4", "# git-bolt-pins-v3", "# git-bolt-pins-v2"] {
        pins.repo.write(".bolt/pins.lock", format!("{header}\n"));
        assert_has(&pins.verify().fails(1), &["the first line has to be `# git-bolt-pins-v5`"]);
        assert_has(&pins.run(&["lock"]).fails(1), &["the first line has to be `# git-bolt-pins-v5`"]);
    }
    pins.repo.write(".bolt/policy", "# git-bolt-policy-v2\nunlisted = ignore\n");
    assert_has(&pins.verify().fails(1), &["the first line has to be `# git-bolt-policy-v3`"]);
}

#[test]
fn a_line_that_is_not_understood_is_an_error() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let id = pins.act.id("HEAD");
    let right = row("act", &pins.act, &id, Scope::Tree);
    pins.uses(&[&format!("acme/act@{id}")]);
    let digest = pins.act.digest_as(&id, Scope::Tree, Format::B31).to_string();
    for (line, why) in [
        (right.replace("tree", "files"), "expected `tree` or `commit`"),
        (right.replace('\t', " "), "with one tab between them"),
        (right.trim_end().to_owned() + "\t\n", "with one tab between them"),
        (right.replace("https://github.com/acme/act", "acme/act"), "explicit scheme"),
        (right.replace("https://github.com/acme/act", "https://user:pass@example.org/a/b"), "explicit scheme"),
        (right.replace(&id, &id[..39]), "invalid git oid length 39"),
        (right.replace(&digest, &digest[3..]), "expected b3:<52 characters>"),
        (right.replace(&digest, &pins.act.digest_as(&id, Scope::Tree, Format::V3).to_string()), "is a digest of another version than the first line says"),
        (right.clone() + &right.replace(&digest, &wrong_digest()), "another row says something else about the same pin"),
        (format!(" # not a comment\n{right}"), "with one tab between them"),
    ] {
        pins.lock_file(&line);
        for args in [&["verify", "pins"][..], &["lock"], &["verify"]] {
            let said = if args == ["verify"] { pins.repo.bolt(args) } else { pins.run(args) };
            assert_has(&said.fails(1), &["pins.lock:", why]);
        }
    }
    pins.lock_file(&(right.clone() + "\n# comment\n" + &right));
    pins.verify().ok();
    for first in ["", "# git-bolt-pins-v1\n", "# git-bolt-pins-v6\n", "\n# git-bolt-pins-v5\n"] {
        pins.repo.write(".bolt/pins.lock", format!("{first}{right}"));
        assert_has(&pins.verify().fails(1), &["pins.lock:1: the first line has to be `# git-bolt-pins-v5`"]);
    }
    pins.lock_file(&right);
    for (lines, why) in [
        ("pin\n", "expected `pin` or `signed-tag`"),
        ("pin https://github.com/acme/act files\n", "expected `tree` or `commit`"),
        ("pin https://github.com/acme/act tree commit\n", "expected `pin` or `signed-tag`"),
        ("pins https://github.com/acme/act\n", "expected `pin` or `signed-tag`"),
        ("pin acme/act\n", "explicit scheme"),
        ("pin acme\n", "explicit scheme"),
        ("pin https://example.org/acme/..\n", "explicit scheme"),
        ("pin https://github.com/acme/act\npin HTTPS://GITHUB.COM/acme/act commit\n", "a second `pin` rule for HTTPS://GITHUB.COM/acme/act"),
        ("unlisted = never\n", "has to be `error` or `ignore`"),
        ("unlisted = ignore\nunlisted = error\n", "a second line with `unlisted`"),
    ] {
        pins.policy(lines);
        assert_has(&pins.verify().fails(1), &["policy:", why]);
    }
    pins.policy("  # comment\n\n \t\n\tpin   HTTPS://GITHUB.COM/acme/act.git\ttree \nunlisted=ignore\nsigned-tag https://code.example.org/acme/none\n");
    pins.verify().ok();
    pins.run(&["verify", "pins", "--policy", "nowhere"]).fails(1);
    fs::rename(pins.repo.join(".bolt"), pins.repo.join("elsewhere")).unwrap();
    pins.verify().fails(1);
    pins.run(&["verify", "pins", "--policy", "elsewhere/policy", "--lockfile", "elsewhere/pins.lock"]).ok();
    for map in ["acme/act", "acme/act=", "acme=x"] {
        assert_has(&pins.repo.bolt(&["lock", "--map", map]).fails(1), &["--map: expected "]);
    }
}

/// A checkout can come from anybody. Nothing in it leads this program to other files of the user.
#[cfg(unix)]
#[test]
fn a_file_that_leads_elsewhere_is_refused() {
    use std::os::unix::fs::symlink;
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let outside = sandbox.root.join("outside");
    fs::create_dir(&outside).unwrap();
    pins.uses(&[&format!("acme/act@{}", pins.act.id("HEAD"))]);
    symlink(&outside, pins.repo.join(".bolt")).unwrap();
    assert_has(&pins.run(&["lock"]).fails(1), &[".bolt is a symbolic link"]);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    fs::remove_file(pins.repo.join(".bolt")).unwrap();

    pins.run(&["lock"]).ok();
    for (file, why) in [
        (".bolt/pins.lock", "pins.lock: this is no regular file"),
        (".github/workflows", "workflows is a symbolic link"),
        (".github/workflows/ci.yml", "ci.yml: this is no regular file"),
    ] {
        let (here, there) = (pins.repo.join(file), outside.join("moved"));
        fs::rename(&here, &there).unwrap();
        symlink(&there, &here).unwrap();
        assert_has(&pins.verify().fails(1), &[why]);
        fs::remove_file(&here).unwrap();
        fs::rename(&there, &here).unwrap();
        pins.verify().ok();
    }
    // Whoever opens a pipe waits until somebody writes to it.
    Said::by(pins.repo.command("mkfifo").arg(".bolt/policy")).ok();
    assert_has(&pins.verify().fails(1), &["policy: this is no regular file"]);
}

/// `git bolt verify` also verifies the actions, if there is a file that says what is right.
#[test]
fn verify_includes_the_actions() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let id = pins.act.id("HEAD");
    assert_has(&pins.repo.bolt(&["verify", "pins"]).fails(1), &["there are no workflows here, and no .bolt/pins.lock"]);
    assert_has(&pins.repo.bolt(&["lock"]).fails(1), &["there are no workflows in "]);
    // The actions can be on another server via host-neutral prefix `--map` (longest prefix wins),
    // and Git can also be told via `url.<base>.insteadOf`.
    let server = sandbox.root.join("server");
    fs::create_dir_all(server.join("acme")).unwrap();
    fs::rename(&pins.act.dir, server.join("acme/act.git")).unwrap();
    pins.uses(&[&format!("acme/act@{id}")]);
    let prefix_map = format!("https://github.com/={}", server.display());
    for args in [&["lock"][..], &["verify", "pins"]] {
        pins.repo.bolt(&[args, &["--map", &prefix_map]].concat()).ok();
    }
    // Longest prefix wins regardless of CLI order, exact `--map` overrides any prefix,
    // uppercase prefixes canonicalize, `file:///` targets preserve `file:///`, and prefix mapping is host-neutral.
    let more_specific = format!("https://github.com/acme/={}/acme/", server.display());
    // Longer prefix FIRST, shorter prefix SECOND (proves max-length wins, not last-arg order).
    pins.repo.bolt(&["verify", "pins", "--map", &more_specific, "--map", "https://github.com/=/nonexistent-mirror"]).ok();
    // Exact `--map` FIRST, prefix `--map` SECOND (proves exact beats prefix regardless of order).
    pins.repo
        .bolt(&[
            "verify",
            "pins",
            "--map",
            &format!("https://github.com/acme/act={}/acme/act.git", server.display()),
            "--map",
            "https://github.com/=/nonexistent-mirror",
        ])
        .ok();
    // Uppercase scheme/host canonicalizes and matches `https://github.com/acme/act`; boundary `/ac/` does NOT match `/acme/`.
    pins.repo
        .bolt(&["verify", "pins", "--map", &format!("HTTPS://GITHUB.COM/={}", server.display()), "--map", "https://github.com/ac/=/nonexistent-mirror"])
        .ok();
    // `file:///` target preserves `file:///` (never stripped into SCP-like `file:/...`).
    let server_root_url = format!("file:///{}", server.display().to_string().trim_start_matches('/').replace('\\', "/"));
    pins.repo.bolt(&["verify", "pins", "--map", &format!("https://github.com/={server_root_url}")]).ok();
    // Non-GitHub host prefix mapping works identically, and `https://codeberg.org.evil/` never matches `https://codeberg.org/`.
    let other_host = sandbox.repo("other-host");
    other_host.bolt(&["lock", "--pin", &format!("https://codeberg.org/acme/act@{id}"), "--map", &format!("https://codeberg.org/={}", server.display())]).ok();
    other_host
        .bolt(&["verify", "pins", "--map", &format!("https://codeberg.org/={}", server.display()), "--map", "https://codeberg.org.evil/=/nonexistent"])
        .ok();
    // Invalid prefix mappings and bare-scheme targets fail closed without leaking internal sentinels.
    for bad in [
        "https://github.com//=/tmp",
        "ftp://github.com/=/tmp",
        "https://github.com/?q/=/tmp",
        "https://github.com/#frag/=/tmp",
        "https://=/tmp",
        "https:///=/tmp",
        "file://=/tmp",
        "https://github.com/./=/tmp",
        "https://github.com/../=/tmp",
        "https://github.com/=https://",
        "https://github.com/=file://",
    ] {
        let err = pins.repo.bolt(&["verify", "pins", "--map", bad]).fails(1);
        assert_has(&err, &["--map:"]);
        assert!(!err.contains("__probe"), "error leaked internal sentinel: {err}");
    }
    // Retired v6 CLI flags are rejected.
    assert_has(&pins.repo.bolt(&["verify", "pins", "--github-base", server.to_str().unwrap()]).fails(1), &["--github-base"]);
    assert_has(&pins.repo.bolt(&["lock", "--full-history"]).fails(1), &["--full-history"]);
    assert_has(&pins.repo.bolt(&["verify", "checkout", "--tree-only"]).fails(1), &["--tree-only"]);
    fs::remove_dir_all(pins.repo.join(".bolt")).unwrap();
    pins.repo.git(&["config", "--global", &format!("url.{}/.insteadOf", server.display()), "https://github.com/"]);
    pins.uses(&["acme/act@v1"]);
    assert_has(&pins.repo.bolt(&["verify"]).ok(), &["actions:    not verified, because there is no .bolt/pins.lock and no .bolt/policy"]);
    pins.repo.bolt(&["verify", "pins"]).fails(1);
    pins.uses(&[&format!("acme/act@{id}")]);
    pins.repo.bolt(&["lock"]).ok();
    assert_has(&pins.repo.bolt(&["verify"]).ok(), &[&format!("  OK https://github.com/acme/act@{id} (lockfile, "), "actions:    1 verified, 0 without a rule"]);
    pins.uses(&["acme/act@v1"]);
    assert_has(&pins.repo.bolt(&["verify"]).fails(1), &["UNPINNED REF"]);
    assert!(pins.repo.bolt(&["verify", "--skip-pins"]).ok().ends_with("\n  actions:    not verified"));
    // Without a lockfile, the policy says that every action needs a row in it.
    fs::remove_file(pins.repo.join(".bolt/pins.lock")).unwrap();
    pins.policy("");
    pins.uses(&[&format!("acme/act@{id}")]);
    assert_has(&pins.repo.bolt(&["verify"]).fails(1), &["MISSING PIN"]);
}

/// What an action of the repository itself uses is found, and where it cannot be looked for, that is said.
#[test]
fn local_actions_are_looked_into() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    pins.uses(&["./build", "./fetched-later", "docker://alpine:3.20"]);
    pins.repo.write("build/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: evil/action@main\n");
    assert_has(&pins.verify().fails(1), &["build/action.yml:4: UNPINNED REF: `https://github.com/evil/action@main`"]);
    pins.repo.write("build/action.yml", "runs:\n  using: composite\n  steps:\n    - run: make\n");
    let not_checked = "  NOT CHECKED .github/workflows/ci.yml:7: ./fetched-later (not in this checkout, so the actions that it uses are not known)\n";
    assert_has(&pins.verify().ok(), &[not_checked, "OK, 0 pinned actions in 2 files"]);
}

/// The actions are fetched into temporary repositories. The hooks that the user has for all repositories are not
/// about these, whether they are ours or not.
#[cfg(unix)]
#[test]
fn no_hook_of_the_user_runs_for_what_is_only_fetched_to_be_checked() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    pins.uses(&[&format!("acme/act@{}", pins.act.id("HEAD"))]);
    let (hooks, ran) = (sandbox.root.join("hooks"), sandbox.root.join("ran"));
    script(&hooks.join("reference-transaction"), &format!("echo \"$1\" >> '{}'\nexit 1", ran.display()));
    pins.repo.git(&["config", "--global", "core.hooksPath", hooks.to_str().unwrap()]);
    pins.run(&["lock"]).ok();
    pins.verify().ok();
    assert!(!ran.exists());
}

/// How a server hands out a commit that is not where a branch or a tag is depends on its settings.
#[test]
fn an_action_is_fetched_from_servers_of_every_kind() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let url = |repo: &Repo<'_>| format!("acme/act=file://{}{}", if cfg!(windows) { "/" } else { "" }, repo.display().to_string().replace('\\', "/"));
    let lock = |id: &str, repo: &Repo<'_>, args: &[&str]| {
        pins.uses(&[&format!("acme/act@{id}")]);
        pins.repo.bolt(&[&["lock", "--map", &url(repo)], args].concat())
    };
    let (old, tip) = (pins.act.id("HEAD~1"), pins.act.id("HEAD"));
    lock(&old, &pins.act, &[]).ok();
    // The older protocol only hands out what the server lists.
    pins.repo.git(&["config", "--global", "protocol.version", "0"]);
    lock(&tip, &pins.act, &[]).ok();
    assert_has(&lock(&old, &pins.act, &[]).fails(1), &["git fetch from file://", " failed: "]);
    lock(&old, &pins.act, &["--commit"]).ok();
    // For such a server, a tag object leads only to itself.
    pins.act.git(&["checkout", "-q", "--detach"]);
    let tagged = pins.act.commit("action.yml", "name: tagged\n");
    pins.act.git(&["tag", "-a", "v0", "-m", "x"]);
    pins.act.git(&["checkout", "-q", "main"]);
    lock(&tagged, &pins.act, &[]).ok();
    pins.repo.git(&["config", "--global", "--unset", "protocol.version"]);
    fs::remove_file(pins.repo.join(".bolt/pins.lock")).unwrap();

    // A repository with IDs of the other length, and the ID of a tag, which GitHub takes too.
    let long = sandbox.repo_in("long", "sha256");
    let id = long.commit("action.yml", "name: long\n");
    lock(&id, &long, &[]).ok();
    assert_eq!(pins.lockfile(), format!("# git-bolt-pins-v5\n{}", row("act", &long, &id, Scope::Tree)));
    pins.repo.bolt(&["verify", "pins", "--map", &url(&long)]).ok();
    pins.act.git(&["tag", "-a", "v1", "-m", "x"]);
    let tag = pins.act.id("refs/tags/v1");
    lock(&tag, &pins.act, &[]).ok();
    assert_has(&pins.lockfile(), &[&format!("https://github.com/acme/act\t{tag}\ttree\t{}\n", pins.act.digest_as("HEAD", Scope::Tree, Format::B31))]);

    // What is not there, or is no commit. The words of Git are on one line, and no password is among them.
    assert_has(&lock(&pins.act.id("HEAD^{tree}"), &pins.act, &[]).fails(1), &["it is a tree, not a commit"]);
    pins.uses(&[&format!("acme/act@{tip}")]);
    for (map, why) in [
        ("acme/act=/nonexistent", "git ls-remote from /nonexistent failed: "),
        ("acme/act=http://me:secret@127.0.0.1:1/x", "git ls-remote from http://***@127.0.0.1:1/x failed: "),
    ] {
        let said = pins.repo.bolt(&["lock", "--map", map]).fails(1);
        assert_has(&said, &[why]);
        assert!(said.lines().count() == 1 && !said.contains("me:secret@127.0.0.1:1/x failed"), "{said}");
    }
}

/// Backslashes in local `uses:` paths and symlinked `.github` directories are refused.
#[test]
fn a_backslash_in_a_local_action_or_symlinked_dot_github_is_refused() {
    let sandbox = Sandbox::new();
    for bad in ["./a\\b", ".\\a"] {
        let pins = Pins::new(&sandbox);
        pins.uses(&[bad]);
        assert_has(&pins.verify().fails(1), &["use `/`"]);
    }
    #[cfg(unix)]
    {
        let repo = sandbox.repo("sym-github");
        let outside = sandbox.root.join("outside-workflows");
        fs::create_dir_all(outside.join("workflows")).unwrap();
        fs::write(outside.join("workflows/ci.yml"), "jobs:\n  a:\n    steps:\n      - uses: evil/act@main\n").unwrap();
        std::os::unix::fs::symlink(&outside, repo.join(".github")).unwrap();
        repo.write(".bolt/policy", "# git-bolt-policy-v3\n");
        assert_has(&repo.bolt(&["verify", "pins"]).fails(1), &["symbolic link"]);
    }
}

/// `safe.bareRepository = explicit` does not break pin fetches, and workflow filenames are sanitized in output.
#[test]
fn pins_work_with_safe_bare_repository_explicit_and_sanitize_output() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let tip = pins.act.id("HEAD");
    pins.repo.git(&["config", "--global", "safe.bareRepository", "explicit"]);
    pins.uses(&[&format!("acme/act@{tip}"), "./missing-dir"]);
    pins.run(&["lock"]).ok();
    pins.verify().ok();
    #[cfg(unix)]
    {
        pins.repo.write(".github/workflows/bad\x1b[31m.yml", format!("jobs:\n  a:\n    steps:\n      - uses: acme/act@{tip}\n      - uses: ./other\n"));
        let out = pins.verify().ok();
        assert!(!out.contains('\x1b'), "raw escape sequence in output: {out:?}");
    }
}

/// Self-hosted non-GitHub litmus test: a repository with ZERO `.github/workflows` and ZERO GitHub
/// references can lock and verify explicit host-neutral repository URLs end-to-end.
#[test]
fn self_hosted_repo_pins_work_with_zero_github() {
    let sandbox = Sandbox::new();
    let dep = sandbox.repo("self-hosted-lib");
    let commit = dep.commit("lib.rs", "pub fn ok() -> bool { true }\n");
    let consumer = sandbox.repo("consumer-no-gh");

    let file_url = format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, dep.display().to_string().replace('\\', "/"));
    let custom_url = "https://code.myorg.example/Team/MyLib";
    consumer.write(".bolt/policy", format!("# git-bolt-policy-v3\npin {custom_url} commit\n"));
    consumer.bolt(&["lock", "--pin", &format!("{custom_url}@{commit}"), "--map", &format!("{custom_url}={file_url}")]).ok();
    let lock = fs::read_to_string(consumer.join(".bolt/pins.lock")).unwrap();
    let want = format!("# git-bolt-pins-v5\n{custom_url}\t{commit}\tcommit\t{}\n", dep.digest(&commit));
    assert_eq!(lock, want);
    assert!(!lock.contains("github.com"));

    // Verify directly against the self-hosted URL via `--map` (and natively via `file://` with zero `--map`).
    assert_has(
        &consumer.bolt(&["verify", "pins", "--map", &format!("{custom_url}={file_url}")]).ok(),
        &[&format!("  OK {custom_url}@{commit} (lockfile, commit "), "OK, 1 pinned action in 0 files"],
    );

    // Also lock and verify a direct `file://` URL with zero `--map`.
    let consumer2 = sandbox.repo("consumer-file-url");
    consumer2.bolt(&["lock", "--pin", &format!("{file_url}@{commit}")]).ok();
    assert_has(&consumer2.bolt(&["verify", "pins"]).ok(), &[&format!("  OK {file_url}@{commit} (lockfile, tree ")]);

    // Verify repeatable `--pin` (multiple explicit pins in a single `git bolt lock` invocation).
    let dep2 = sandbox.repo("self-hosted-lib2");
    let commit2 = dep2.commit("lib2.rs", "pub fn two() -> u32 { 2 }\n");
    let file_url2 = format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, dep2.display().to_string().replace('\\', "/"));
    let consumer3 = sandbox.repo("consumer-multi-pin");
    consumer3.bolt(&["lock", "--pin", &format!("{file_url}@{commit}"), "--pin", &format!("{file_url2}@{commit2}")]).ok();
    let multi_lock = fs::read_to_string(consumer3.join(".bolt/pins.lock")).unwrap();
    let tree1 = dep.digest_as(&commit, Scope::Tree, Format::B31);
    let tree2 = dep2.digest_as(&commit2, Scope::Tree, Format::B31);
    assert!(multi_lock.contains(&format!("{file_url}\t{commit}\ttree\t{tree1}\n")));
    assert!(multi_lock.contains(&format!("{file_url2}\t{commit2}\ttree\t{tree2}\n")));
    assert_has(&consumer3.bolt(&["verify", "pins"]).ok(), &["OK, 2 pinned actions in 0 files"]);
}

/// Evil-GitHub litmus test: moving a pinned repository from GitHub to another forge changes ONLY
/// the URL column in `.bolt/pins.lock` while the `b3:` digest stays bit-for-bit identical.
#[test]
fn switching_away_from_github_preserves_identical_b3_digest() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let id = pins.act.id("HEAD");
    pins.uses(&[&format!("acme/act@{id}")]);
    pins.run(&["lock"]).ok();
    let gh_lock = pins.lockfile();
    assert!(gh_lock.contains("https://github.com/acme/act\t"));

    // Switch to an independent forge URL without changing the b3: digest!
    let migrated = gh_lock.replace("https://github.com/acme/act", "https://codeberg.org/acme/act");
    fs::remove_dir_all(pins.repo.join(".github")).unwrap();
    pins.repo.write(".bolt/pins.lock", &migrated);
    let said = pins.repo.bolt(&["verify", "pins", "--map", "https://codeberg.org/acme/act=../act"]).ok();
    assert_has(&said, &[&format!("  OK https://codeberg.org/acme/act@{id} (lockfile, tree ")]);
}

/// Non-clobbering `git bolt lock`: running `git bolt lock` in a repo that has BOTH `.github/workflows`
/// and non-workflow pins (e.g., Cargo Git deps or self-hosted libs) updates workflow pins while
/// verifying and preserving non-workflow rows, removing them only when `--prune` is passed.
#[test]
fn lock_preserves_non_workflow_rows_unless_pruned() {
    let sandbox = Sandbox::new();
    let pins = Pins::new(&sandbox);
    let dep = sandbox.repo("cargo-dep");
    let dep_oid = dep.commit("Cargo.toml", "[package]\nname = \"dep\"\n");
    let dep_url = "https://code.myorg.example/rust/dep";
    let dep_map = format!("{dep_url}=../cargo-dep");
    let (act1, act2) = (pins.act.id("HEAD~1"), pins.act.id("HEAD"));

    // Lock both a workflow action and an external non-workflow repo.
    pins.uses(&[&format!("acme/act@{act1}")]);
    pins.run(&["lock", "--pin", &format!("{dep_url}@{dep_oid}"), "--map", &dep_map]).ok();
    let lock1 = pins.lockfile();
    assert!(lock1.contains(&format!("{dep_url}\t{dep_oid}\ttree\t")));
    assert!(lock1.contains(&format!("https://github.com/acme/act\t{act1}\ttree\t")));

    // Workflow updates `acme/act` from `act1` to `act2`; running plain `git bolt lock` updates
    // `acme/act` and PRESERVES (and verifies!) the non-workflow `dep` row.
    pins.uses(&[&format!("acme/act@{act2}")]);
    pins.run(&["lock", "--map", &dep_map]).ok();
    let lock2 = pins.lockfile();
    assert!(lock2.contains(&format!("{dep_url}\t{dep_oid}\ttree\t")), "non-workflow row must not be clobbered:\n{lock2}");
    assert!(lock2.contains(&format!("https://github.com/acme/act\t{act2}\ttree\t")));
    assert!(!lock2.contains(&act1), "updated workflow repo must drop its superseded commit");

    // Passing `--prune` explicitly drops the non-workflow row.
    pins.run(&["lock", "--prune", "--map", &dep_map]).ok();
    let lock3 = pins.lockfile();
    assert!(!lock3.contains(dep_url), "--prune must drop non-workflow rows:\n{lock3}");
    assert!(lock3.contains(&format!("https://github.com/acme/act\t{act2}\ttree\t")));
}

/// Regression for #239 (CVE-2025-30154 shape): a pinned remote composite action whose own
/// `action.yml` uses a mutable tag (`evil/inner@v1`) must fail closed on both `lock` and `verify pins`.
#[test]
fn remote_composite_action_unpinned_inner_is_refused() {
    let sandbox = Sandbox::new();
    let outer = sandbox.repo("outer");
    let outer_id = outer.commit("action.yml", "name: outer\nruns:\n  using: composite\n  steps:\n    - uses: evil/inner@v1\n");

    let repo = sandbox.repo("proj");
    repo.write(".github/workflows/ci.yml", &format!("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: own/outer@{outer_id}\n"));
    repo.write(".bolt/policy", "# git-bolt-policy-v3\nunlisted = error\npin https://github.com/own/outer tree\n");

    let err_lock = repo.bolt(&["lock", "--map", "own/outer=../outer"]).fails(1);
    assert_has(&err_lock, &["UNPINNED REF", "https://github.com/evil/inner@v1", "(action.yml):5"]);

    // Even if someone hand-wrote a valid lockfile row for `own/outer`, `verify pins` still refuses it.
    let outer_b3 = outer.digest_as(&outer_id, Scope::Tree, Format::B31);
    repo.write(".bolt/pins.lock", &format!("# git-bolt-pins-v5\nhttps://github.com/own/outer\t{outer_id}\ttree\t{outer_b3}\n"));
    let err_verify = repo.bolt(&["verify", "pins", "--map", "own/outer=../outer"]).fails(1);
    assert_has(&err_verify, &["UNPINNED REF", "https://github.com/evil/inner@v1", "(action.yml):5"]);

    // Non-workflow `--pin` rows (e.g. Cargo Git deps) are NOT scanned as GitHub Actions.
    let non_wf = sandbox.repo("non-wf");
    non_wf.bolt(&["lock", "--pin", &format!("https://github.com/own/outer@{outer_id}"), "--map", "own/outer=../outer"]).ok();
    non_wf.bolt(&["verify", "pins", "--map", "own/outer=../outer"]).ok();
}

/// Transitive SHA-pinned remote composite actions (including subpaths, in-remote `$/` actions,
/// and remote reusable workflows) are locked recursively by `git bolt lock` and verified by
/// `git bolt verify pins`.
#[test]
fn remote_composite_subpath_and_reusable_workflow_are_locked_and_verified() {
    let sandbox = Sandbox::new();
    let leaf = sandbox.repo("leaf");
    let leaf_id = leaf.commit("action.yml", "name: leaf\nruns:\n  using: node20\n  main: index.js\n");

    let shared_wf = sandbox.repo("shared-wf");
    let shared_wf_id = shared_wf.commit(
        ".github/workflows/call.yml",
        &format!("on: workflow_call\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: org/leaf@{leaf_id}\n"),
    );

    let mid = sandbox.repo("mid");
    mid.write(
        "helpers/inner/action.yml",
        &format!("name: inner\nruns:\n  using: composite\n  steps:\n    - uses: org/shared-wf/.github/workflows/call.yml@{shared_wf_id}\n"),
    );
    let mid_id = mid.commit("sub/action.yaml", "name: sub\nruns:\n  using: composite\n  steps:\n    - uses: $/helpers/inner\n");

    let outer = sandbox.repo("outer");
    let outer_id = outer.commit("action.yml", &format!("name: outer\nruns:\n  using: composite\n  steps:\n    - uses: org/mid/sub@{mid_id}\n"));

    let repo = sandbox.repo("proj");
    repo.write(".github/workflows/ci.yml", &format!("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: org/outer@{outer_id}\n"));
    repo.write(".bolt/policy", "# git-bolt-policy-v3\nunlisted = error\n");

    let maps = ["--map", "org/outer=../outer", "--map", "org/mid=../mid", "--map", "org/shared-wf=../shared-wf", "--map", "org/leaf=../leaf"];
    let mut lock_args = vec!["lock"];
    lock_args.extend_from_slice(&maps);
    repo.bolt(&lock_args).ok();

    let lock = fs::read_to_string(repo.join(".bolt/pins.lock")).unwrap();
    for expected in [
        format!("https://github.com/org/outer\t{outer_id}\ttree\t"),
        format!("https://github.com/org/mid\t{mid_id}\ttree\t"),
        format!("https://github.com/org/shared-wf\t{shared_wf_id}\ttree\t"),
        format!("https://github.com/org/leaf\t{leaf_id}\ttree\t"),
    ] {
        assert!(lock.contains(&expected), "missing transitive lock row {expected:?} in:\n{lock}");
    }

    let mut verify_args = vec!["verify", "pins"];
    verify_args.extend_from_slice(&maps);
    let ok = repo.bolt(&verify_args).ok();
    assert_has(&ok, &["OK, 4 pinned actions", "https://github.com/org/leaf@"]);

    // Removing the deepest transitive row from `.bolt/pins.lock` must fail closed.
    let stripped: String = lock.lines().filter(|l| !l.contains("org/leaf")).map(|l| format!("{l}\n")).collect();
    repo.write(".bolt/pins.lock", &stripped);
    let missing = repo.bolt(&verify_args).fails(1);
    assert_has(&missing, &["MISSING PIN", "https://github.com/org/leaf@"]);
}

/// Mutual cycles terminate cleanly while deep nesting (> 8 hops), missing remote subpaths, and
/// symlinked `action.yml` files inside remote commits fail closed.
#[test]
fn remote_transitive_bounds_cycles_and_symlinks() {
    let sandbox = Sandbox::new();

    // 1. Missing remote subpath fails closed.
    let empty_act = sandbox.repo("empty-act");
    let empty_id = empty_act.commit("README.md", "hi\n");
    let repo_miss = sandbox.repo("proj-miss");
    repo_miss.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/empty/missing-sub@{empty_id}\n"));
    let err_miss = repo_miss.bolt(&["lock", "--map", "org/empty=../empty-act"]).fails(1);
    assert_has(&err_miss, &["`missing-sub` is not in this commit"]);

    // 2. Depth > 8 (10-hop chain r0 -> r1 -> ... -> r9) fails closed with depth error.
    let mut prev_id = leaf_commit(&sandbox, "hop9", "name: hop9\nruns:\n  using: node20\n  main: index.js\n");
    let mut map_storage = vec!["org/hop9=../hop9".to_owned()];
    for i in (0..9).rev() {
        let name = format!("hop{i}");
        let next = format!("hop{}", i + 1);
        prev_id = leaf_commit(&sandbox, &name, &format!("name: {name}\nruns:\n  using: composite\n  steps:\n    - uses: org/{next}@{prev_id}\n"));
        map_storage.push(format!("org/{name}=../{name}"));
    }
    let repo_deep = sandbox.repo("proj-deep");
    repo_deep.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/hop0@{prev_id}\n"));
    let mut deep_args = vec!["lock".to_owned()];
    for m in &map_storage {
        deep_args.push("--map".to_owned());
        deep_args.push(m.clone());
    }
    let deep_refs: Vec<&str> = deep_args.iter().map(String::as_str).collect();
    let err_deep = repo_deep.bolt(&deep_refs).fails(1);
    assert_has(&err_deep, &["exceeds maximum depth (8)"]);

    // 3. Symlinked action.yml inside a fetched remote commit fails closed.
    #[cfg(unix)]
    {
        let sym = sandbox.repo("sym");
        sym.write("real.yml", "name: real\nruns:\n  using: node20\n  main: index.js\n");
        std::os::unix::fs::symlink("real.yml", sym.join("action.yml")).unwrap();
        sym.git(&["add", "real.yml", "action.yml"]);
        sym.git(&["commit", "-qm", "symlink action"]);
        let sym_id = sym.id("HEAD");
        let repo_sym = sandbox.repo("proj-sym");
        repo_sym.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/sym@{sym_id}\n"));
        let err_sym = repo_sym.bolt(&["lock", "--map", "org/sym=../sym"]).fails(1);
        assert_has(&err_sym, &["is a symbolic link"]);
    }

    // 4. Mutual in-remote cycle (`a -> $/b -> $/a`) terminates cleanly.
    let cyc = sandbox.repo("cyc");
    cyc.write("a/action.yml", "name: a\nruns:\n  using: composite\n  steps:\n    - uses: $/b\n");
    let cyc_id = cyc.commit("b/action.yml", "name: b\nruns:\n  using: composite\n  steps:\n    - uses: $/a\n");
    let repo_cyc = sandbox.repo("proj-cyc");
    repo_cyc.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/cyc/a@{cyc_id}\n"));
    repo_cyc.bolt(&["lock", "--map", "org/cyc=../cyc"]).ok();
    repo_cyc.bolt(&["verify", "pins", "--map", "org/cyc=../cyc"]).ok();

    // 5. Valid `action.yml` with an unrelated `Dockerfile` symlink succeeds (Dockerfile is fallback-only).
    #[cfg(unix)]
    {
        let mixed = sandbox.repo("mixed-df");
        mixed.write("action.yml", "name: mixed\nruns:\n  using: node20\n  main: index.js\n");
        std::os::unix::fs::symlink("docker/Dockerfile", mixed.join("Dockerfile")).unwrap();
        mixed.git(&["add", "action.yml", "Dockerfile"]);
        mixed.git(&["commit", "-qm", "action with dockerfile symlink"]);
        let mixed_id = mixed.id("HEAD");
        let repo_mixed = sandbox.repo("proj-mixed");
        repo_mixed.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/mixed@{mixed_id}\n"));
        repo_mixed.bolt(&["lock", "--map", "org/mixed=../mixed-df"]).ok();
        repo_mixed.bolt(&["verify", "pins", "--map", "org/mixed=../mixed-df"]).ok();
    }

    // 6. Transitive discovery of `org/shared@new` preserves an unrelated pre-existing non-workflow row `org/shared@old`.
    let shared = sandbox.repo("shared-preserve");
    let old_id = shared.commit("Cargo.toml", "[package]\nname = \"shared\"\n");
    let new_id = shared.commit("action.yml", "name: shared\nruns:\n  using: node20\n  main: index.js\n");
    let wrapper = sandbox.repo("wrapper-preserve");
    let wrap_id = wrapper.commit("action.yml", &format!("name: wrap\nruns:\n  using: composite\n  steps:\n    - uses: org/shared@{new_id}\n"));
    let repo_pres = sandbox.repo("proj-pres");
    repo_pres.bolt(&["lock", "--pin", &format!("https://github.com/org/shared@{old_id}"), "--map", "org/shared=../shared-preserve"]).ok();
    repo_pres.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/wrap@{wrap_id}\n"));
    repo_pres.bolt(&["lock", "--map", "org/wrap=../wrapper-preserve", "--map", "org/shared=../shared-preserve"]).ok();
    let pres_lock = fs::read_to_string(repo_pres.join(".bolt/pins.lock")).unwrap();
    assert!(pres_lock.contains(&old_id), "pre-existing non-workflow row must survive transitive lock:\n{pres_lock}");
    assert!(pres_lock.contains(&new_id), "transitive workflow row must be locked:\n{pres_lock}");

    // 7. Remote composite action using `./helper` resolves against the caller's checkout
    // (`$GITHUB_WORKSPACE`) so an unpinned tag hidden in `checkout/helper/action.yml` fails closed.
    let ws_outer = sandbox.repo("ws-outer");
    let ws_outer_id = ws_outer.commit("action.yml", "name: ws-outer\nruns:\n  using: composite\n  steps:\n    - uses: ./helper\n");
    let repo_ws = sandbox.repo("proj-ws");
    repo_ws.write("helper/action.yml", "name: helper\nruns:\n  using: composite\n  steps:\n    - uses: evil/from-checkout@v1\n");
    repo_ws.write(".github/workflows/ci.yml", &format!("jobs:\n  a:\n    steps:\n      - uses: org/ws-outer@{ws_outer_id}\n"));
    let err_ws_lock = repo_ws.bolt(&["lock", "--map", "org/ws-outer=../ws-outer"]).fails(1);
    assert_has(&err_ws_lock, &["UNPINNED REF", "https://github.com/evil/from-checkout@v1", "helper/action.yml:5"]);
    let ws_b3 = ws_outer.digest_as(&ws_outer_id, Scope::Tree, Format::B31);
    repo_ws.write(".bolt/pins.lock", &format!("# git-bolt-pins-v5\nhttps://github.com/org/ws-outer\t{ws_outer_id}\ttree\t{ws_b3}\n"));
    let err_ws_verify = repo_ws.bolt(&["verify", "pins", "--map", "org/ws-outer=../ws-outer"]).fails(1);
    assert_has(&err_ws_verify, &["UNPINNED REF", "https://github.com/evil/from-checkout@v1", "helper/action.yml:5"]);
}

fn leaf_commit(sandbox: &Sandbox, name: &str, action_yml: &str) -> String {
    let r = sandbox.repo(name);
    r.commit("action.yml", action_yml)
}

#[test]
fn repo_url_canonicalizes_valid_host_neutral_urls() {
    for (input, expected) in [
        ("https://GitHub.com/Acme/Act.git", "https://github.com/acme/act"),
        ("https://GitHub.com/Acme/Act.GIT/", "https://github.com/acme/act"),
        ("https://GitHub.com:443/Acme/Act.git", "https://github.com:443/acme/act"),
        ("https://Git.Example-1.org:8443/Team/Repo.git", "https://git.example-1.org:8443/Team/Repo"),
        ("http://127.0.0.1:8080/org/repo", "http://127.0.0.1:8080/org/repo"),
        ("git://localhost/org/repo.git", "git://localhost/org/repo"),
        ("ssh://git@SSH.GitHub.com:443/Org/Repo.git", "ssh://git@ssh.github.com:443/Org/Repo"),
        ("ssh://DeployUser@Example.com/Org/Repo", "ssh://DeployUser@example.com/Org/Repo"),
        ("https://[::1]/Org/Repo.git", "https://[::1]/Org/Repo"),
        ("https://[2001:DB8::1]:8443/Org/Repo", "https://[2001:db8::1]:8443/Org/Repo"),
        ("ssh://git@[::1]:2222/Org/Repo", "ssh://git@[::1]:2222/Org/Repo"),
        ("file:///srv/git/Repo.git/", "file:///srv/git/Repo"),
    ] {
        assert_eq!(git_bolt::pins::repo_url(input).as_deref(), Ok(expected), "{input}");
    }
}

#[test]
fn repo_url_rejects_credential_smuggling_option_injection_and_malformed_authorities() {
    for bad in [
        // Multiple '@' in ssh authority (embedded password / userinfo smuggling).
        "ssh://git@attacker:secret@github.com/owner/repo",
        "ssh://git@other@example.com/owner/repo",
        // Leading '-' in ssh username (OpenSSH option-injection surface).
        "ssh://-oProxyCommand=evil@github.com/owner/repo",
        "ssh://-@example.com/owner/repo",
        // Passwords and non-ssh userinfo.
        "ssh://git:secret@github.com/owner/repo",
        "https://user@github.com/owner/repo",
        // Empty, malformed, or trailing-garbage IPv6 brackets.
        "https://[]/owner/repo",
        "https://[not-ipv6]/owner/repo",
        "https://[::1/owner/repo",
        "https://[::1]garbage/owner/repo",
        "https://[::1]:notaport/owner/repo",
        "https://[::1]:0/owner/repo",
        "https://[::1]:0443/owner/repo",
        "https://[::1]:65536/owner/repo",
        // Empty, non-numeric, zero-prefixed, out-of-range, or extra-colon ports.
        "https://github.com:/owner/repo",
        "https://github.com:abc/owner/repo",
        "https://github.com:0/owner/repo",
        "https://github.com:0443/owner/repo",
        "https://github.com:+443/owner/repo",
        "https://github.com:65536/owner/repo",
        "https://a:b:c/owner/repo",
        // Trailing DNS root dot (which would bypass github.com path lowercasing) and malformed hostnames.
        "https://github.com./Owner/Repo",
        "https://.github.com/owner/repo",
        "https://a..b/owner/repo",
        "https://-bad.example/owner/repo",
        "https://bad-.example/owner/repo",
        "https://foo]bar/owner/repo",
        "https://a%2fb/owner/repo",
        // Empty path segments hidden before `.git` suffix or traversal via `..git`.
        "https://github.com/owner/repo///.git",
        "https://github.com/owner/repo/..git",
        "https://github.com/owner/repo/...git",
        "https://github.com/.git",
    ] {
        assert!(git_bolt::pins::repo_url(bad).is_err(), "must reject malformed repo URL: {bad}");
    }
}

/// Regression tests for `git-bolt` Simplicity Audit PR #2:
/// 1. Non-workflow lockfile rows enforce `.bolt/policy` `pin <repo> commit` and `signed-tag <repo>` (SPEC.md §7.2).
/// 2. `git bolt lock --pin repo@oid2` preserves an existing `repo@oid1` row instead of clobbering it.
#[test]
fn non_workflow_policy_rules_and_additive_pin() {
    let sandbox = Sandbox::new();
    let dep = sandbox.repo("dep");
    let oid1 = dep.commit("lib.rs", "v1\n");
    let oid2 = dep.commit("lib.rs", "v2\n");
    let dep_url = "https://example.com/org/dep";
    let dep_map = format!("{dep_url}=../dep");

    let repo = sandbox.repo("consumer");
    // 1. Additive `--pin`: pinning `oid2` preserves existing `oid1` row for the same repo.
    repo.bolt(&["lock", "--pin", &format!("{dep_url}@{oid1}"), "--map", &dep_map]).ok();
    repo.bolt(&["lock", "--pin", &format!("{dep_url}@{oid2}"), "--map", &dep_map]).ok();
    let locked = fs::read_to_string(repo.join(".bolt/pins.lock")).unwrap();
    assert!(locked.contains(&oid1), "existing row {oid1} must be preserved when adding --pin {oid2}:\n{locked}");
    assert!(locked.contains(&oid2), "new row {oid2} must be added:\n{locked}");

    // 2. Non-workflow row enforces `pin <repo> commit` policy rule.
    repo.write(".bolt/policy", &format!("# git-bolt-policy-v3\npin {dep_url} commit\n"));
    let err_scope = repo.bolt(&["verify", "pins", "--map", &dep_map]).fails(1);
    assert_has(&err_scope, &["MISSING PIN", "history", &oid1]);
    // Upgrading lockfile satisfies `pin <repo> commit`.
    repo.bolt(&["lock", "--map", &dep_map]).ok();
    repo.bolt(&["verify", "pins", "--map", &dep_map]).ok();

    // 3. Non-workflow row enforces `signed-tag <repo>` policy rule.
    repo.write(".bolt/policy", &format!("# git-bolt-policy-v3\nsigned-tag {dep_url}\n"));
    let err_sig = repo.bolt(&["verify", "pins", "--map", &dep_map]).fails(1);
    assert_has(&err_sig, &["tag", dep_url]);
}
