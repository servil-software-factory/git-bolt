//! The command line: what is printed, the exit codes, and what is said about a command that is wrong.

mod support;
use git_bolt::digest::{Format, Scope};
use support::*;

#[test]
fn every_command_has_a_help_text_and_what_is_gone_says_what_to_use() {
    let sandbox = Sandbox::new();
    let bolt = |args: &[&str]| sandbox.bolt(&sandbox.root, args);
    let overview = bolt(&[]).ok();
    let names: Vec<String> = overview.lines().filter_map(|line| line.strip_prefix("  git bolt ")?.split("  ").next()).map(str::to_owned).collect();
    assert!(names.len() > 15 && names.contains(&"verify tag".to_owned()), "{names:?}");
    for name in &names {
        let words: Vec<&str> = name.split(' ').collect();
        let help = bolt(&[&["help"], &words[..]].concat()).ok();
        assert_has(&help, &[&format!("usage: git bolt {name}")]);
        for option in ["--help", "-h"] {
            assert_eq!(bolt(&[&words[..], &[option]].concat()).ok(), help, "{name}");
        }
    }
    for args in [&["help"][..], &["-h"], &["--help"]] {
        assert_eq!(bolt(args).ok(), overview);
    }
    let version = format!("git-bolt {}", env!("CARGO_PKG_VERSION"));
    for args in [&["version"][..], &["-V"], &["--version"]] {
        assert_eq!(bolt(args).ok(), version);
    }
    for (args, instead) in [
        (&["fsck"][..], "`git bolt fsck` is no longer there: `git bolt verify` does all of it"),
        (&["scan", "--read-only"], "`git bolt verify` does all of it"),
        (&["coverage"], "says how many branches and tags lead to a stamped commit"),
        (&["policy", "--missing", "error"], "use `git config bolt.missing ignore|warn|error`"),
        (&["verify", "history", "HEAD"], "`git bolt verify history` is no longer there: `git bolt check <commit>`"),
        (&["help", "notebook"], "each repository has its own"),
    ] {
        assert_has(&bolt(args).fails(1), &[instead]);
    }
    // A mistake is never taken for an alarm, which has exit code 2 or more.
    for args in
        [&["nothing"][..], &["help", "nothing"], &["check", "--nothing"], &["verify", "HEAD"], &["verify", "tag"], &["id", "a", "b"], &["lock", "--policy"]]
    {
        bolt(args).fails(1);
    }
    assert_has(
        &bolt(&["verify", "HEAD"]).fails(1),
        &["`git bolt verify` has only options after it, not \"HEAD\"\nusage: git bolt verify ", "`git bolt help verify` says more."],
    );
}

#[test]
fn check_says_the_same_in_words_and_in_json() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let commit = repo.commit("a.txt", "two\n");
    let (digest, files) = (repo.digest("HEAD"), repo.bolt(&["id", "--tree"]).ok());
    let text = |rev: &str, compared: &str| {
        format!(
            "commit {commit} ({rev})\n  digest:     {digest}\n  compared:   {compared}\n  history:    complete; 2 commits, 0 with a complete stamp\n  stamp:      none"
        )
    };
    assert_eq!(repo.bolt(&["check"]).ok(), text("HEAD", "with nothing: no digest is stated for it here (`--expect` states one)"));
    let json = |commit: &str, stamp: &str, stamped: usize, submodules: bool, error: &str| {
        format!(
            "{{\n  \"commit\": \"{commit}\",\n  \"digest\": \"{}\",\n  \"files\": \"b3:{files}\",\n  \"compared\": [],\n  \"stamp\": \"{stamp}\",\n  \"other_stamps\": [],\n  \"history_ends_at\": null,\n  \"submodules\": {submodules},\n  \"commits\": 2,\n  \"stamped_commits\": {stamped},\n  \"error\": {error}\n}}",
            repo.digest(commit)
        )
    };
    assert_eq!(repo.bolt(&["check", "--json"]).ok(), json(&commit, "none", 0, false, "null"));

    // What was compared is said, also by which rules.
    let tag = repo.bolt(&["tag", "v2", "--unsigned", "--digest-name"]).ok();
    assert_eq!(repo.bolt(&["check", &tag]).ok(), text(&tag, "its name, Bolt-Tree, Bolt-Commit: right"));
    let old = [Format::V3, Format::H1].map(|format| repo.digest_as("HEAD", Scope::Commit, format).to_string());
    let expect = ["--expect", old[0].as_str(), "--expect", old[1].as_str()];
    let compared = "its name, Bolt-Tree, Bolt-Commit: right; --expect: right, by the rules of git-bolt 5; --expect: right, by the rules of git-bolt 1 to 4";
    assert_eq!(repo.bolt(&[&["check", tag.as_str()][..], &expect].concat()).ok(), text(&tag, compared));
    let json_of_tag = repo.bolt(&["check", &tag, "--json", "--expect", &old[1]]).ok();
    assert_has(&json_of_tag, &[r#""compared": ["its name", "Bolt-Tree", "Bolt-Commit", "--expect"]"#]);

    // Whoever reads only the JSON has to see that `--strict` was not met.
    let why = format!("commit {commit} has no complete stamp");
    let said = repo.bolt(&["check", "--json", "--strict"]);
    assert_eq!(said.out.trim_end(), json(&commit, "none", 0, false, &format!("\"{why}\"")));
    assert_eq!(said.fails(1), format!("git-bolt: error: {why}\n"));
    let said = repo.bolt(&["check", "--strict"]);
    assert_eq!((said.out.as_str(), said.err.as_str()), ("", format!("git-bolt: error: {why}\n").as_str()));
    let stamped = repo.stamped("HEAD");
    assert_eq!(repo.bolt(&["check", "--json", "--strict", &stamped]).ok(), json(&stamped, "verified", 1, false, "null"));
    assert_has(&repo.bolt(&["check", &stamped]).ok(), &["2 commits, 1 with a complete stamp\n  stamp:      complete and right"]);
    // Something is wrong, so there is no report in which one could look for the reason.
    let said = repo.bolt(&["check", "--json", "--expect", &wrong_digest()]);
    assert_eq!(said.out, "");
    said.fails(2);

    // Only the ID of a submodule is covered, whatever is checked out there.
    repo.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{commit},sub")]);
    repo.git(&["commit", "-q", "-m", "submodule"]);
    let before = repo.digest("HEAD");
    sandbox.git(&repo.dir, &["clone", "-q", ".", "sub"]).ok();
    assert_eq!(repo.digest("HEAD"), before);
    assert_has(&repo.bolt(&["check"]).ok(), &["\n  submodules: covered by their Git IDs alone; each is a repository of its own to verify"]);
    assert_has(&repo.bolt(&["check", "--json"]).ok(), &["\"submodules\": true"]);
    assert_eq!(repo.digest(&repo.stamped("HEAD")), before, "and a stamp does not change the digest");
}

/// `git bolt verify | grep -q OK` is no failure of `verify`, and does not hide one.
#[cfg(unix)]
#[test]
fn a_closed_pipe_does_not_change_the_exit_code_and_a_full_disk_is_an_error() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let wrong = wrong_digest();
    let closed = |args: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = repo.command(BOLT).args(args).stdout(writer).stderr(std::process::Stdio::piped()).output().unwrap();
        (out.status.code(), String::from_utf8(out.stderr).unwrap())
    };
    for args in [&["verify"][..], &["status"], &["help"], &["doctor", "--json"], &["check", "--json"]] {
        assert_eq!(closed(args), (Some(0), String::new()), "{args:?}");
    }
    assert_eq!(closed(&["check", "--json", "--expect", &wrong]).0, Some(2));
    // Nor does it matter whether anybody reads the warnings.
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["config", "bolt.missing", "warn"]);
    let without_stderr = |args: &[&str]| {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        repo.command(BOLT).args(args).stdout(std::process::Stdio::null()).stderr(writer).status().unwrap().code()
    };
    assert_has(&repo.bolt(&["verify"]).err, &["warning: the commit of ref refs/remotes/origin/main has no stamp"]);
    assert_eq!([&["verify"][..], &["check", "--expect", &wrong]].map(without_stderr), [Some(0), Some(2)]);
    repo.git(&["tag", "-a", "bad", "-m", &format!("bad\n\nBolt-Commit: {wrong}")]);
    let other = sandbox.repo("other");
    let status = other.command(BOLT).args(["fetch", "-q", "../repo", "refs/tags/bad:refs/tags/bad"]).stderr(std::io::pipe().unwrap().1).status().unwrap();
    assert_eq!(status.code(), Some(2));
    repo.git(&["tag", "-d", "bad"]);
    if let Ok(full) = std::fs::File::options().write(true).open("/dev/full") {
        let out = repo.command(BOLT).arg("verify").stdout(full).stderr(std::process::Stdio::piped()).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert_has(&String::from_utf8(out.stderr).unwrap(), &["cannot write the output"]);
    }
}

/// A name or a path cannot do anything else in the terminal than be shown (EV-06).
#[test]
fn errors_have_no_control_characters_in_them() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    for args in [&["migrate", "no\u{1b}[31m\u{7}such"][..], &["id", "no\u{1b}]0;title\u{7}such"], &["no\u{9b}such"], &["verify", "no\u{1b}such"]] {
        let said = repo.bolt(args).fails(1);
        assert!(said.contains("such") && !said.chars().any(|c| c.is_control() && c != '\n'), "{said:?}");
    }
}

/// The value of an option can be any text, also one that is an option elsewhere.
#[test]
fn a_message_that_looks_like_an_option_is_a_message() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    assert_eq!(repo.bolt(&["tag", "v1", "--unsigned", "-m", "-h"]).ok(), "v1");
    assert_has(&repo.raw(&repo.id("refs/tags/v1")), &["\n\n-h\n\nBolt-Tree: "]);
    assert_eq!(repo.bolt(&["tag", "v1b", "--unsigned", "-m", "--- release ---"]).ok(), "v1b");
    assert_has(&repo.raw(&repo.id("refs/tags/v1b")), &["\n\n--- release ---\n\nBolt-Tree: "]);
    for args in [&["tag", "-h"][..], &["tag", "v2", "--unsigned", "--help"], &["verify", "tag", "-h"]] {
        assert_has(&repo.bolt(args).ok(), &["usage: git bolt "]);
    }
    assert_eq!(repo.git(&["tag"]), "v1\nv1b");
}

/// A typing error in the name of a file must not turn a check off.
#[test]
fn a_file_that_is_named_has_to_be_there() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.write(".github/workflows/ci.yml", format!("jobs:\n  a:\n    steps:\n      - uses: a/b@{}\n", "1".repeat(40)));
    repo.write(".bolt/policy", "# git-bolt-policy-v2\nunlisted = ignore\n");
    repo.bolt(&["verify", "pins"]).ok();
    assert_has(&repo.bolt(&["verify", "pins", "--lockfile", ".bolt/pin.lock"]).fails(1), &["there is no lockfile .bolt/pin.lock"]);
    assert_has(&repo.bolt(&["verify", "pins", "--policy", ".bolt/polcy"]).fails(1), &["polcy"]);
    // This one makes it.
    repo.bolt(&["lock", "--lockfile", "new.lock"]).ok();
    repo.bolt(&["verify", "pins", "--lockfile", "new.lock"]).ok();
}

/// A bare repository has no checkout, so `verify` says so rather than claiming `.bolt/` is absent.
#[test]
fn verify_in_a_bare_repository_says_it_has_no_checkout() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "hello\n");
    sandbox.git(&sandbox.root, &["clone", "--bare", "-q", "repo", "bare.git"]).ok();
    let bare = sandbox.at("bare.git");
    let out = bare.bolt(&["verify"]).ok();
    assert_has(&out, &["actions:    not verified, because this repository has no checkout", "note: no tag or stamp states a digest here"]);
    assert!(!out.contains("because there is no .bolt/pins.lock"), "{out}");
}
