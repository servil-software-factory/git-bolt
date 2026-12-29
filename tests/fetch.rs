//! `git bolt fetch`: nothing is written to a ref before it is verified, with every Git that is here.
#![cfg(unix)]

mod support;
use git_bolt::git::ObjKind;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::*;

/// A repository to fetch from, and a clone of it as it was with one commit, for one Git.
struct Pair<'a> {
    git: PathBuf,
    up: Repo<'a>,
    down: Repo<'a>,
}

impl<'a> Pair<'a> {
    fn new(sandbox: &'a Sandbox, git: &Path, name: &str) -> Self {
        let up = sandbox.repo(&format!("{name}-up"));
        up.commit("file", "one");
        let down = sandbox.clone_of(&format!("{name}-up"), &format!("{name}-down"));
        fs::create_dir_all(sandbox.root.join("tmp")).unwrap();
        Self { git: git.to_owned(), up, down }
    }

    /// Runs git-bolt in the clone with the Git of this pair.
    fn bolt(&self, args: &[&str]) -> Said {
        let tmp = self.down.sandbox.root.join("tmp");
        let said = Said::by(self.down.command(BOLT).env("GIT_BOLT_REAL_GIT", &self.git).env("TMPDIR", &tmp).args(args));
        assert_eq!(fs::read_dir(tmp).unwrap().count(), 0, "{args:?} left something in TMPDIR");
        said
    }

    fn at(&self, name: &str) -> Option<String> {
        let said = self.down.try_git(&["rev-parse", "--verify", "-q", name]);
        (said.code == Some(0)).then(|| said.out.trim().to_owned())
    }

    /// Whether the clone has a record of this commit, as it is in the other repository.
    fn is_recorded(&self, commit: &str) -> bool {
        self.down.is_recorded(ObjKind::Commit, commit, self.up.digest(commit).bytes)
    }

    fn fetch_head(&self) -> PathBuf {
        self.down.join(".git/FETCH_HEAD")
    }

    fn tag(&self, name: &str, digest: &str) {
        self.up.git(&["tag", "-a", name, "-m", &format!("{name}\n\nBolt-Commit: {digest}")]);
    }
}

/// The Git that is used, and the one of the system if that is another.
fn gits() -> Vec<PathBuf> {
    let mut gits = vec![git_program()];
    let system = PathBuf::from("/usr/bin/git");
    let works = || Command::new(&system).arg("version").output().is_ok_and(|out| out.status.success());
    if fs::canonicalize(&system).is_ok_and(|path| path != fs::canonicalize(&gits[0]).unwrap()) && works() {
        gits.push(system);
    }
    gits
}

#[test]
fn what_is_fetched_is_verified_and_recorded() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        let symbolic = || pair.down.git(&["symbolic-ref", "refs/remotes/origin/HEAD"]);
        assert_eq!(symbolic(), "refs/remotes/origin/main");
        let two = pair.up.commit("file", "two");
        assert_has(&pair.bolt(&["fetch"]).ok(), &["git-bolt fetch: OK"]);
        assert!(pair.at("origin/main") == Some(two.clone()) && pair.is_recorded(&two));
        assert_eq!(symbolic(), "refs/remotes/origin/main");
        assert_has(&pair.bolt(&["fetch"]).ok(), &["git-bolt fetch: OK"]);

        // Only into FETCH_HEAD, and with arguments after `--`.
        pair.up.git(&["checkout", "-q", "-b", "request"]);
        let three = pair.up.commit("file", "three");
        pair.up.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
        pair.bolt(&["fetch", "--quiet", "--", "origin", &three]).ok();
        assert!(pair.at("FETCH_HEAD") == Some(three.clone()) && pair.is_recorded(&three));

        // What Git does not accept, and what is not there, fails as with Git.
        for args in [&["fetch", "--no-such-option"][..], &["fetch", "nowhere"], &["fetch", "origin", "nothing"]] {
            assert_has(&pair.bolt(args).fails(1), &["git fetch failed ("]);
        }
        assert_has(&pair.bolt(&["fetch", "--help"]).ok(), &["usage: git bolt fetch"]);
    }
}

#[test]
fn a_ref_to_something_wrong_is_never_written() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        // A tag that states another digest. The branch may come through: nothing is wrong with it.
        let pair = Pair::new(&sandbox, git, &format!("tag-{n}"));
        let two = pair.up.commit("file", "two");
        pair.tag("v-forged", &wrong_digest());
        let said = pair.bolt(&["fetch", "origin", "--tags"]).fails(2);
        assert_has(&said, &["v-forged", "this fetch was refused"]);
        assert_eq!(said.matches(STATED).count(), 1, "{said}");
        assert!(pair.at("refs/tags/v-forged").is_none() && !pair.fetch_head().exists());
        assert_eq!(pair.is_recorded(&two), pair.at("origin/main") == Some(two), "recorded only if it was accepted");

        // Something else was recorded for the commit, so no ref to it is written, whichever is asked for.
        let pair = Pair::new(&sandbox, git, &format!("record-{n}"));
        pair.down.record(ObjKind::Commit, &pair.up.commit("file", "two"), [7; 32]);
        let before = pair.down.refs();
        for args in [&["fetch"][..], &["fetch", "origin", "main:refs/heads/fetched"], &["fetch", "--all"], &["fetch", "--force", "origin", "main:copy"]] {
            assert_eq!(pair.bolt(args).fails(2).matches(RECORDED).count(), 1, "{args:?}");
            assert_eq!(pair.down.refs(), before, "{args:?}");
            assert!(!pair.fetch_head().exists());
        }
        // No ref, so the hook has nothing to see, and FETCH_HEAD is what is verified.
        let said = pair.bolt(&["fetch", "--refmap=", "origin", "main"]).fails(2);
        assert!(said.contains(RECORDED) && !said.contains("Git did not run the check"), "{said}");
        assert!(pair.down.refs() == before && !pair.fetch_head().exists());
    }
}

/// `git bolt fetch` is what the user typed, so nothing that is about the hooks is about it: not a setting
/// that turns them off (since Git 2.98 that is also about a hook in a directory), nor `bolt.ignorePaths`,
/// nor the hooks that are configured, or in the directory of the repository.
#[test]
fn settings_about_hooks_are_not_about_git_bolt_fetch() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.down.record(ObjKind::Commit, &pair.up.commit("file", "two"), [7; 32]);
        script(&pair.down.join(".git/hooks/reference-transaction"), "echo ran >> own-hook");
        if runs_configured_hooks() {
            pair.down.bolt(&["enable", "--local"]).ok();
        }
        pair.down.git(&["config", "--global", "hook.reference-transaction.enabled", "false"]);
        pair.down.git(&["config", "--global", "bolt.ignorePaths", sandbox.root.to_str().unwrap()]);
        let _ = fs::remove_file(pair.down.join("own-hook"));
        let before = pair.down.refs();
        assert_eq!(pair.bolt(&["fetch"]).fails(2).matches(RECORDED).count(), 1);
        assert!(pair.down.refs() == before && !pair.down.join("own-hook").exists());
        fs::remove_file(sandbox.home().join(".gitconfig")).unwrap();
    }
}

/// The history that was missing comes with the fetch, and then a digest of it can be compared.
#[test]
fn a_shallow_clone_gets_the_rest_of_its_history() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let mut pair = Pair::new(&sandbox, git, &n.to_string());
        let two = pair.up.commit("file", "two");
        let url = format!("file://{}", pair.up.display());
        sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", &url, &format!("{n}-cut")]).ok();
        pair.down = sandbox.at(&format!("{n}-cut"));
        pair.up.git(&["tag", &format!("v2+b3-{}", pair.up.digest("HEAD").text())]);
        assert_has(&pair.bolt(&["fetch", "--tags"]).fails(1), &["the history before commit "]);
        pair.bolt(&["fetch", "--tags", "--unshallow"]).ok();
        assert!(pair.is_recorded(&two));
    }
}

/// What a submodule fetches would not be verified, so it is not fetched, whatever Git would do.
#[test]
fn submodules_are_left_as_they_are() {
    let sandbox = Sandbox::new();
    sandbox.git(&sandbox.root, &["config", "--global", "protocol.file.allow", "always"]).ok();
    sandbox.git(&sandbox.root, &["config", "--global", "fetch.recurseSubmodules", "true"]).ok();
    for (n, git) in gits().iter().enumerate() {
        let library = sandbox.repo(&format!("{n}-library"));
        library.commit("lib", "one");
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.up.git(&["submodule", "add", "-q", library.to_str().unwrap(), "lib"]);
        pair.up.commit_all("with a submodule");
        pair.down.git(&["pull", "-q"]);
        pair.down.git(&["submodule", "update", "-q", "--init"]);
        let two = library.commit("lib", "two");
        let submodule = Repo { sandbox: &sandbox, dir: pair.down.join("lib") };
        let before = submodule.refs();
        pair.bolt(&["fetch"]).ok();
        pair.bolt(&["fetch", "--recurse-submodules"]).ok();
        assert_eq!(submodule.refs(), before);
        pair.down.git(&["fetch"]);
        assert_eq!(submodule.id("origin/main"), two, "this is about something that Git would fetch");
    }
}

#[test]
fn with_verify_sig_a_tag_that_states_a_digest_needs_a_good_signature() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.up.commit("file", "two");
        pair.up.git(&["tag", "-a", "plain", "-m", "states nothing"]);
        pair.bolt(&["fetch", "--verify-sig", "--tags"]).ok();
        assert!(pair.at("refs/tags/plain").is_some());
        pair.tag("unsigned", &pair.up.digest("HEAD").to_string());
        assert_has(&pair.bolt(&["fetch", "--tags", "--verify-sig"]).fails(1), &["it is not signed"]);
        assert!(pair.at("refs/tags/unsigned").is_none());
        // Git can also fetch it without a tag of that name, and then `git merge FETCH_HEAD` takes it.
        assert_has(&pair.bolt(&["fetch", "--verify-sig", "origin", "refs/tags/unsigned"]).fails(1), &["tag unsigned: it is not signed"]);
        pair.bolt(&["fetch", "--tags"]).ok();
        assert!(pair.at("refs/tags/unsigned").is_some());
    }
}

/// If Git does not run the hook, what it wrote is verified afterwards, and the user is told.
#[test]
fn a_git_that_does_not_run_the_hook_is_noticed() {
    let sandbox = Sandbox::new();
    let real = git_program();
    let text = format!("case \"$*\" in *core.hooksPath=*) set -- fetch origin --tags;; esac\nexec '{}' \"$@\"", real.display());
    let pair = Pair::new(&sandbox, &script(&sandbox.root.join("old-git"), &text), "old");
    pair.up.commit("file", "two");
    let said = pair.bolt(&["fetch"]);
    assert_has(&said.err, &["warning: Git did not run the check before it wrote the refs"]);
    said.ok();
    let said = pair.bolt(&["fetch"]);
    assert!(!said.err.contains("warning"), "nothing was written: {}", said.err);
    said.ok();
    pair.up.commit("file", "three");
    pair.tag("v-forged", &wrong_digest());
    assert_has(&pair.bolt(&["fetch"]).fails(2), &[STATED, "These refs have changed: refs/remotes/origin/HEAD, refs/remotes/origin/main, refs/tags/v-forged"]);
    assert!(!pair.fetch_head().exists());
}

/// `bolt.missing` is about what comes from elsewhere, and with `git bolt fetch` that is all of it,
/// whichever ref it is written to. A hook cannot know that of a local branch.
#[test]
fn an_unstamped_commit_is_refused_on_every_ref_if_it_has_to_be_stamped() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.up.commit("file", "two");
        let before = pair.down.refs();
        pair.down.git(&["config", "bolt.missing", "error"]);
        for args in [&["fetch"][..], &["fetch", "origin", "main:local"], &["fetch", "origin", "main:refs/notes/x"], &["fetch", "--refmap=", "origin", "main"]] {
            assert_has(&pair.bolt(args).fails(1), &["has no stamp (bolt.missing=error)"]);
            assert!(pair.down.refs() == before && !pair.fetch_head().exists(), "{args:?}");
        }
        pair.down.git(&["config", "bolt.missing", "warn"]);
        let said = pair.bolt(&["fetch", "origin", "main:local"]);
        assert_has(&said.err, &["warning: the commit of ref refs/heads/local has no stamp"]);
        said.ok();
    }
}

/// Without a place to write it to, what is fetched is only in `FETCH_HEAD`, with the name that it has over there. A digest
/// in that name was announced, so it has to be right, whatever the server has under it now.
#[test]
fn a_digest_in_a_name_counts_also_if_only_fetch_head_has_it() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        let one = pair.up.digest("HEAD");
        // With its URL, Git writes no remote branch either.
        let url = pair.up.to_str().unwrap();
        let named = |kind: &str| format!("refs/{kind}/v1+b3-{}", one.text());
        for kind in ["tags", "heads", "remotes/x", "changes/1"] {
            pair.up.git(&["update-ref", &named(kind), "HEAD"]);
            pair.bolt(&["fetch", "--no-tags", url, &named(kind)]).ok();
            assert_eq!(pair.at("FETCH_HEAD"), Some(pair.up.id("HEAD")));
        }
        pair.up.commit("file", "two");
        for kind in ["tags", "heads", "remotes/x", "changes/1"] {
            pair.up.git(&["update-ref", &named(kind), "HEAD"]);
            let wrong = format!("ref {} in FETCH_HEAD: its name: commit {} should have {one}, but has ", named(kind), pair.up.id("HEAD"));
            assert_has(&pair.bolt(&["fetch", "--no-tags", url, &named(kind)]).fails(2), &[STATED, &wrong]);
            assert!(!pair.fetch_head().exists());
            // `git fetch` alone verifies nothing then, but `git bolt verify` does.
            pair.down.git(&["fetch", "--no-tags", url, &named(kind)]);
            assert_has(&pair.bolt(&["verify"]).fails(2), &[STATED, &wrong]);
        }
        pair.down.git(&["fetch", "origin"]);
        // A tag that has another name in itself, and one without a signature.
        pair.tag("v3", &pair.up.digest("HEAD").to_string());
        pair.up.git(&["update-ref", "refs/tags/v4", "refs/tags/v3"]);
        assert_has(&pair.bolt(&["fetch", "--no-tags", "origin", "refs/tags/v4"]).fails(1), &["ref refs/tags/v4 in FETCH_HEAD: tag rename mismatch"]);
        pair.bolt(&["fetch", "--no-tags", "origin", "refs/tags/v3"]).ok();
        let right = format!("refs/tags/v2+b3-{}", pair.up.digest("HEAD").text());
        pair.up.git(&["update-ref", &right, "HEAD"]);
        assert_has(&pair.bolt(&["fetch", "--verify-sig", "--no-tags", "origin", &right]).fails(1), &["it is not signed"]);
        pair.bolt(&["fetch", "--no-tags", "origin", &right]).ok();
    }
}

/// `git bolt verify` asks for a stamp of what is in `FETCH_HEAD`, as it does for a remote branch.
#[test]
fn what_is_in_fetch_head_is_no_local_work() {
    let sandbox = Sandbox::new();
    let pair = Pair::new(&sandbox, &git_program(), "x");
    pair.up.commit("file", "two");
    let url = pair.up.to_str().unwrap().to_owned();
    pair.down.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    pair.down.git(&["update-ref", "--no-deref", "-d", "refs/remotes/origin/HEAD"]);
    pair.down.git(&["config", "bolt.missing", "error"]);
    pair.bolt(&["verify"]).ok();
    for (args, name) in [(&["fetch", "-q", &url, "main"][..], "ref refs/heads/main in FETCH_HEAD"), (&["fetch", "-q", &url], "ref FETCH_HEAD")] {
        pair.down.git(args);
        assert_has(&pair.bolt(&["verify"]).fails(1), &[&format!("the commit of {name} has no stamp (bolt.missing=error)")]);
    }
    // A warning is given also when something else is wrong.
    pair.down.git(&["config", "bolt.missing", "warn"]);
    pair.down.git(&["update-ref", "refs/tags/v1+b3-short", "HEAD"]);
    assert_has(&pair.bolt(&["verify"]).fails(1), &["git-bolt: warning: the commit of ref FETCH_HEAD has no stamp\n", "malformed digest in the name"]);
}

/// Then `FETCH_HEAD` is from an earlier fetch, and that is no reason to delete it.
#[test]
fn a_fetch_that_leaves_fetch_head_alone_leaves_it_alone() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        let pair = Pair::new(&sandbox, git, &n.to_string());
        pair.bolt(&["fetch", "-q", "origin", "main"]).ok();
        let before = fs::read(pair.fetch_head()).unwrap();
        pair.up.commit("file", "two");
        pair.tag("v-forged", &wrong_digest());
        for option in ["--no-write-fetch-head", "--no-write-f"] {
            assert_has(&pair.bolt(&["fetch", option, "origin", "--tags"]).fails(2), &["v-forged", "Nothing of it is in FETCH_HEAD."]);
            assert_eq!(fs::read(pair.fetch_head()).unwrap(), before, "{option}");
        }
        pair.bolt(&["fetch", "--no-write-fetch-head", "--write-fetch-head", "origin", "--tags"]).fails(2);
        assert!(!pair.fetch_head().exists());
    }
}

/// Asserts that `oid` is absent from `.git/objects` specifically because Git cannot find it.
fn assert_object_absent(repo: &Repo<'_>, oid: &str, context: &str) {
    let said = repo.try_git(&["cat-file", "-t", oid]);
    assert_ne!(said.code, Some(0), "{context}: {oid} leaked into .git/objects");
    assert!(
        said.err.contains("Not a valid object name") || said.err.contains("could not get object info"),
        "{context}: unexpected cat-file error for {oid}: {}",
        said.err
    );
}

fn assert_no_quarantine_dirs(repo: &Repo<'_>, context: &str) {
    assert!(
        fs::read_dir(repo.git_dir()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with("git-bolt-fetch-quarantine-")),
        "{context}: quarantine directory leaked"
    );
}

fn assert_evidence_non_empty(repo: &Repo<'_>, context: &str) {
    let dir = repo.join(".git/bolt-evidence");
    assert!(dir.is_dir(), "{context}: evidence directory missing");
    assert!(fs::read_dir(&dir).unwrap().next().is_some(), "{context}: evidence directory is empty");
}

/// Rejected fetches — loose, packed, or `FETCH_HEAD`-only — leave no rejected objects in `.git/objects`,
/// leave no quarantine directory behind, preserve non-empty `.git/bolt-evidence/`, and keep `git fsck` clean.
#[test]
fn rejected_fetch_leaves_no_objects_in_store() {
    let sandbox = Sandbox::new();
    for (n, git) in gits().iter().enumerate() {
        for (mode, unpack_limit) in [("loose", "100"), ("pack", "1")] {
            // 1. Forged annotated tag: the rejected tag object must never enter `.git/objects`
            //    (on older Git that commits `origin/main` in an earlier transaction, only the
            //    accepted branch commit may be present; `bad_tag` never is).
            let pair = Pair::new(&sandbox, git, &format!("q-tag-{mode}-{n}"));
            pair.down.git(&["config", "transfer.unpackLimit", unpack_limit]);
            pair.down.git(&["config", "fetch.writeCommitGraph", "true"]);
            let commit_two = pair.up.commit("secret", &format!("forged-{mode}"));
            pair.tag("v-forged", &wrong_digest());
            let bad_tag = pair.up.git(&["rev-parse", "refs/tags/v-forged"]);

            let said = pair.bolt(&["fetch", "origin", "--tags"]).fails(2);
            assert_has(&said, &["v-forged", "No rejected objects were kept in the object store."]);
            assert_object_absent(&pair.down, &bad_tag, &format!("{mode} forged tag"));
            assert_eq!(
                pair.down.try_git(&["cat-file", "-t", &commit_two]).code == Some(0),
                pair.at("origin/main") == Some(commit_two.clone()),
                "{mode}: commit present iff its ref was accepted"
            );
            assert_evidence_non_empty(&pair.down, mode);
            assert_no_quarantine_dirs(&pair.down, mode);
            pair.down.try_git(&["fsck", "--strict"]).ok();

            // 2. Rejected commit (Notebook mismatch): both ref-transaction fetch and FETCH_HEAD-only
            //    fetch (`--refmap=`) must leave zero rejected commit/blob objects in `.git/objects`.
            let pair = Pair::new(&sandbox, git, &format!("q-commit-{mode}-{n}"));
            pair.down.git(&["config", "transfer.unpackLimit", unpack_limit]);
            pair.down.git(&["config", "fetch.writeCommitGraph", "true"]);
            let bad_commit = pair.up.commit("secret", &format!("rejected-commit-{mode}"));
            let bad_blob = pair.up.git(&["rev-parse", "HEAD:secret"]);
            pair.down.record(ObjKind::Commit, &bad_commit, [9; 32]);
            for args in [&["fetch", "origin"][..], &["fetch", "--refmap=", "origin", "main"]] {
                pair.bolt(args).fails(2);
                for oid in [&bad_commit, &bad_blob] {
                    assert_object_absent(&pair.down, oid, &format!("{mode} {args:?}"));
                }
                assert_evidence_non_empty(&pair.down, &format!("{mode} {args:?}"));
                assert_no_quarantine_dirs(&pair.down, &format!("{mode} {args:?}"));
                pair.down.try_git(&["fsck", "--strict"]).ok();
            }
        }
    }
}

/// Issue #52: after a malicious remote is refused, its objects are not in `.git/objects`, so fetching
/// from an honest remote works immediately. Under `--all`, an accepted remote keeps its objects while
/// a refused remote's objects stay out of `.git/objects`.
#[test]
fn honest_fetch_succeeds_after_malicious_fetch_is_quarantined() {
    let sandbox = Sandbox::new();
    let git = git_program();
    let good = sandbox.repo("good-up");
    good.commit("file", "base");
    let evil = sandbox.clone_of("good-up", "evil-up");
    let down = sandbox.clone_of("good-up", "client");
    down.git(&["remote", "add", "evil", evil.to_str().unwrap()]);
    down.git(&["config", "transfer.unpackLimit", "1"]);
    down.git(&["config", "fetch.writeCommitGraph", "true"]);

    let good_two = good.commit("file", "honest-two");
    let good_digest = good.digest(&good_two).text();
    let tag_name = format!("v2+b3-{good_digest}");
    good.git(&["tag", &tag_name, &good_two]);

    let evil_two = evil.commit("file", "malicious-two");
    let evil_blob = evil.git(&["rev-parse", "HEAD:file"]);
    evil.git(&["tag", &tag_name, &evil_two]);

    // Malicious tag fetch is refused and leaves zero evil objects in `.git/objects` on every Git version.
    fs::create_dir_all(sandbox.root.join("tmp")).unwrap();
    let pair = Pair { git: git.clone(), up: evil, down };
    pair.bolt(&["fetch", "--no-tags", "evil", &format!("refs/tags/{tag_name}:refs/tags/{tag_name}")]).fails(2);
    assert_object_absent(&pair.down, &evil_two, "malicious tag commit");
    assert_object_absent(&pair.down, &evil_blob, "malicious tag blob");
    assert_evidence_non_empty(&pair.down, "malicious tag");
    assert_no_quarantine_dirs(&pair.down, "malicious tag");

    // Honest fetch succeeds immediately with no manual `git gc --prune=now`.
    pair.bolt(&["fetch", "origin", "--tags"]).ok();
    assert_eq!(pair.at(&format!("refs/tags/{tag_name}")), Some(good_two.clone()));
    assert!(pair.down.try_git(&["cat-file", "-t", &good_two]).code == Some(0));

    // Multi-remote `fetch --all`: `origin` advances cleanly while `evil` is refused via Notebook mismatch.
    let good_three = good.commit("file", "honest-three");
    let evil_three = pair.up.commit("file", "malicious-three");
    let evil_three_blob = pair.up.git(&["rev-parse", "HEAD:file"]);
    pair.down.record(ObjKind::Commit, &evil_three, [5; 32]);
    pair.bolt(&["fetch", "--all"]).fails(2);
    assert_eq!(pair.at("origin/main"), Some(good_three.clone()));
    assert_eq!(pair.down.try_git(&["cat-file", "-t", &good_three]).code, Some(0));
    assert_object_absent(&pair.down, &evil_three, "multi-remote rejected commit");
    assert_object_absent(&pair.down, &evil_three_blob, "multi-remote rejected blob");
    assert_no_quarantine_dirs(&pair.down, "multi-remote");
    pair.down.try_git(&["fsck", "--strict"]).ok();
}

/// Quarantine works inside linked worktrees (`git_dir != common_dir`) and paths containing `:` (Unix).
#[test]
fn fetch_quarantine_works_in_linked_worktree_and_colon_path() {
    let sandbox = Sandbox::new();
    let git = git_program();
    let up = sandbox.repo("colon-up");
    up.commit("file", "one");
    let down_dir = sandbox.root.join("repo:with:colon");
    sandbox.git(&sandbox.root, &["clone", "-q", up.to_str().unwrap(), down_dir.to_str().unwrap()]).ok();
    let wt_dir = sandbox.root.join("linked:wt");
    sandbox.git(&down_dir, &["worktree", "add", "-q", "-b", "wt", wt_dir.to_str().unwrap()]).ok();
    let down = Repo { sandbox: &sandbox, dir: wt_dir };
    fs::create_dir_all(sandbox.root.join("tmp")).unwrap();
    let pair = Pair { git, up, down };

    let bad = pair.up.commit("file", "bad-in-wt");
    pair.tag("v-forged", &wrong_digest());
    pair.bolt(&["fetch", "--no-tags", "origin", "refs/tags/v-forged:refs/tags/v-forged"]).fails(2);
    assert_object_absent(&pair.down, &bad, "linked worktree rejected tag");

    pair.up.git(&["tag", "-d", "v-forged"]);
    pair.bolt(&["fetch", "origin"]).ok();
    assert_eq!(pair.at("origin/main"), Some(bad));
}

/// Refused `--deepen`, `--unshallow`, and `--depth` fetches restore `.git/shallow` so no tip is
/// left pointing at quarantined parents, while valid `--unshallow` commits `.git/shallow` removal
/// alongside the migrated history (git-bolt#269).
#[test]
fn refused_shallow_fetch_restores_shallow_file_and_keeps_fsck_clean() {
    let sandbox = Sandbox::new();
    fs::create_dir_all(sandbox.root.join("tmp")).unwrap();
    let git = git_program();
    let file_url = |p: &std::path::Path| format!("file://{}", p.display().to_string().replace('\\', "/"));

    // Build a 4-commit upstream repo A -> B -> C -> D with a valid +b3- tag on D.
    let src = sandbox.repo("shallow-src");
    let c_a = src.commit("f", "A");
    let c_b = src.commit("f", "B");
    let c_c = src.commit("f", "C");
    let c_d = src.commit("f", "D");
    let d_digest_raw = src.bolt(&["id", "HEAD"]).ok();
    let d_digest = d_digest_raw.trim().strip_prefix("b3:").unwrap_or(d_digest_raw.trim());
    src.git(&["tag", &format!("v1.0+b3-{d_digest}")]);

    let remote_dir = sandbox.root.join("shallow-remote.git");
    sandbox.git(&sandbox.root, &["clone", "-q", "--bare", src.to_str().unwrap(), remote_dir.to_str().unwrap()]).ok();
    let remote_url = file_url(&remote_dir);

    // 1. Correct +b3- tag, --deepen=1 (refused with exit 1: history before C is still missing).
    let l1_dir = sandbox.root.join("l-correct-deepen");
    sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", "--no-tags", &remote_url, l1_dir.to_str().unwrap()]).ok();
    let l1 = Repo { sandbox: &sandbox, dir: l1_dir };
    let orig_shallow = fs::read(l1.join(".git/shallow")).unwrap();
    let p1 = Pair { git: git.clone(), up: sandbox.at("shallow-src"), down: l1 };
    p1.bolt(&["fetch", "--deepen=1", "--tags", "origin"]).fails(1);
    assert_eq!(fs::read(p1.down.join(".git/shallow")).unwrap(), orig_shallow, "case 1: shallow restored");
    assert_object_absent(&p1.down, &c_c, "case 1: parent C stays out of .git/objects");
    p1.down.try_git(&["log", "--oneline"]).ok();
    p1.down.try_git(&["fsck", "--connectivity-only"]).ok();

    // 2. Valid --unshallow succeeds and removes .git/shallow alongside migrated parents.
    p1.bolt(&["fetch", "--unshallow", "--tags", "origin"]).ok();
    assert!(!p1.down.join(".git/shallow").exists(), "valid --unshallow removes .git/shallow");
    assert_eq!(p1.down.try_git(&["cat-file", "-t", &c_a]).code, Some(0));
    assert_eq!(p1.down.try_git(&["cat-file", "-t", &c_b]).code, Some(0));
    assert_eq!(p1.down.try_git(&["cat-file", "-t", &c_c]).code, Some(0));
    p1.down.try_git(&["fsck", "--strict"]).ok();

    // Build a second remote whose tag carries a wrong +b3- digest.
    let bad_src = sandbox.repo("shallow-bad-src");
    let _ = bad_src.commit("f", "A");
    let _ = bad_src.commit("f", "B");
    let bad_c = bad_src.commit("f", "C");
    let bad_d = bad_src.commit("f", "D");
    let wrong_raw = wrong_digest();
    let bad_tag = format!("v1.0+b3-{}", wrong_raw.strip_prefix("b3:").unwrap_or(&wrong_raw));
    bad_src.git(&["tag", &bad_tag]);
    let bad_remote_dir = sandbox.root.join("shallow-bad-remote.git");
    sandbox.git(&sandbox.root, &["clone", "-q", "--bare", bad_src.to_str().unwrap(), bad_remote_dir.to_str().unwrap()]).ok();
    let bad_url = file_url(&bad_remote_dir);

    // 3-6. Wrong digest with --deepen=1 and --unshallow, both without and with the tag already cloned.
    for (label, clone_extra, fetch_args, expect_code) in [
        ("wrong-deepen-notags", &["--no-tags"][..], &["fetch", "--deepen=1", "--tags", "origin"][..], 1),
        ("wrong-unshallow-notags", &["--no-tags"][..], &["fetch", "--unshallow", "--tags", "origin"][..], 2),
        ("wrong-deepen-hastag", &[][..], &["fetch", "--deepen=1", "--tags", "origin"][..], 1),
        ("wrong-unshallow-hastag", &[][..], &["fetch", "--unshallow", "--tags", "origin"][..], 2),
    ] {
        let dir = sandbox.root.join(label);
        let mut clone_args = vec!["clone", "-q", "--depth=1"];
        clone_args.extend_from_slice(clone_extra);
        clone_args.push(&bad_url);
        clone_args.push(dir.to_str().unwrap());
        sandbox.git(&sandbox.root, &clone_args).ok();
        let down = Repo { sandbox: &sandbox, dir };
        let before_shallow = fs::read(down.join(".git/shallow")).unwrap();
        assert_eq!(String::from_utf8_lossy(&before_shallow).trim(), bad_d);
        let pair = Pair { git: git.clone(), up: sandbox.at("shallow-bad-src"), down };
        pair.bolt(fetch_args).fails(expect_code);
        assert_eq!(fs::read(pair.down.join(".git/shallow")).unwrap(), before_shallow, "{label}: .git/shallow restored");
        assert_object_absent(&pair.down, &bad_c, &format!("{label}: parent C absent"));
        pair.down.try_git(&["log", "--oneline"]).ok();
        pair.down.try_git(&["fsck", "--connectivity-only"]).ok();
        assert_no_quarantine_dirs(&pair.down, label);
    }

    // 7. Refused `--depth=1` on a non-shallow repo does not leave a newly created `.git/shallow` behind
    //    (fetch only the bad tag refspec so even older non-atomic Git leaves `changed` empty).
    let non_shallow_dir = sandbox.root.join("non-shallow");
    sandbox.git(&sandbox.root, &["init", "-q", non_shallow_dir.to_str().unwrap()]).ok();
    let non_shallow = Repo { sandbox: &sandbox, dir: non_shallow_dir };
    non_shallow.git(&["remote", "add", "origin", &bad_url]);
    let p_ns = Pair { git: git.clone(), up: sandbox.at("shallow-bad-src"), down: non_shallow };
    let bad_tag_refspec = format!("refs/tags/{bad_tag}:refs/tags/{bad_tag}");
    p_ns.bolt(&["fetch", "--depth=1", "--no-tags", "origin", &bad_tag_refspec]).fails(1);
    assert!(!p_ns.down.join(".git/shallow").exists(), "non-shallow refused --depth=1 leaves no .git/shallow");
    p_ns.down.try_git(&["fsck", "--connectivity-only"]).ok();

    // 8. Linked worktree refused --deepen=1 restores common_dir/shallow cleanly.
    let wt_main_dir = sandbox.root.join("wt-shallow-main");
    sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", "--no-tags", &remote_url, wt_main_dir.to_str().unwrap()]).ok();
    let wt_linked_dir = sandbox.root.join("wt-shallow-linked");
    sandbox.git(&wt_main_dir, &["worktree", "add", "-q", "-b", "wt", wt_linked_dir.to_str().unwrap()]).ok();
    let orig_wt_shallow = fs::read(wt_main_dir.join(".git/shallow")).unwrap();
    let p_wt = Pair { git: git.clone(), up: sandbox.at("shallow-src"), down: Repo { sandbox: &sandbox, dir: wt_linked_dir } };
    p_wt.bolt(&["fetch", "--deepen=1", "--tags", "origin"]).fails(1);
    assert_eq!(fs::read(wt_main_dir.join(".git/shallow")).unwrap(), orig_wt_shallow, "linked worktree restores common_dir/shallow");
    assert_object_absent(&p_wt.down, &c_c, "linked worktree: parent C absent");
    p_wt.down.try_git(&["log", "--oneline"]).ok();
    p_wt.down.try_git(&["fsck", "--connectivity-only"]).ok();

    // 9. Single-remote refused `--depth=1 --tags` when remote has both a valid new branch and a
    //    forged tag: whether Git commits the branch in an earlier transaction or aborts atomically,
    //    `.git/shallow` only keeps boundaries reachable from accepted refs, rejected objects stay
    //    out of `.git/objects`, and `git fsck --connectivity-only` exits 0.
    let single_ns_dir = sandbox.root.join("shallow-single-ns");
    sandbox.git(&sandbox.root, &["init", "-q", single_ns_dir.to_str().unwrap()]).ok();
    let single_ns = Repo { sandbox: &sandbox, dir: single_ns_dir };
    let mixed_src = sandbox.repo("shallow-mixed-src");
    let _m1 = mixed_src.commit("m", "m1");
    let m2 = mixed_src.commit("m", "m2");
    mixed_src.git(&["checkout", "-q", "--detach"]);
    let m_bad = mixed_src.commit("m", "m-bad");
    mixed_src.git(&["tag", &bad_tag]);
    mixed_src.git(&["checkout", "-q", "main"]);
    let mixed_url = file_url(&mixed_src.dir);
    single_ns.git(&["remote", "add", "origin", &mixed_url]);
    let p_mixed = Pair { git, up: mixed_src, down: single_ns };
    p_mixed.bolt(&["fetch", "--depth=1", "--tags", "origin"]).fails(1);
    assert_object_absent(&p_mixed.down, &m_bad, "single-remote depth=1: forged-branch tip absent");
    if p_mixed.at("origin/main").as_deref() == Some(m2.as_str()) {
        let kept = fs::read_to_string(p_mixed.down.join(".git/shallow")).unwrap();
        assert_eq!(kept.lines().collect::<Vec<_>>(), vec![m2.as_str()]);
    } else {
        assert!(!p_mixed.down.join(".git/shallow").exists(), "aborted non-shallow depth=1 removes .git/shallow");
    }
    p_mixed.down.try_git(&["fsck", "--connectivity-only"]).ok();
    assert_no_quarantine_dirs(&p_mixed.down, "shallow-single-ns");

    // 10. Two-transaction partial fetch modifying `.git/shallow`: Tx 1 commits an accepted shallow
    //     branch `good` (`--depth=1`, adding `g_tip` to `.git/shallow`), then Tx 2 deepens `main`
    //     (`--deepen=1`, replacing `bad_d` with `bad_c`) and is refused on the forged tag.
    //     `.git/shallow` must keep both `bad_d` (pre-existing boundary) and `g_tip` (accepted
    //     shallow boundary), drop `bad_c` (rejected deepen boundary), migrate `g_tip`, keep `bad_c`
    //     absent, and leave `git log` + `git fsck --connectivity-only` clean.
    let part_src = sandbox.repo("shallow-part-src");
    let _pa = part_src.commit("f", "A");
    let _pb = part_src.commit("f", "B");
    let part_c = part_src.commit("f", "C");
    let part_d = part_src.commit("f", "D");
    part_src.git(&["tag", &bad_tag]);
    part_src.git(&["checkout", "-q", "--orphan", "good"]);
    let part_g_parent = part_src.commit("g", "G1");
    let part_g = part_src.commit("g", "G2");
    part_src.git(&["checkout", "-q", "main"]);
    let part_url = file_url(&part_src.dir);
    let part_clone_dir = sandbox.root.join("shallow-part-clone");
    sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", "-b", "main", "--no-tags", &part_url, part_clone_dir.to_str().unwrap()]).ok();
    let real = git_program();
    // Wrapper runs two transactions inside the same quarantined fetch: accept shallow `good`, then
    // fail `--deepen=1 --tags` on `origin`. Forward all `-c ...` args before `fetch`.
    let wrapper_text = format!(
        "case \"$*\" in\n\
         *core.hooksPath=*)\n\
           cfg=\"\"\n\
           while [ $# -gt 0 ]; do\n\
             case \"$1\" in\n\
               fetch) shift; break ;;\n\
               -c) cfg=\"$cfg -c $2\"; shift 2 ;;\n\
               *) shift ;;\n\
             esac\n\
           done\n\
           '{real}' $cfg fetch --depth=1 --no-tags origin refs/heads/good:refs/remotes/origin/good || exit $?\n\
           exec '{real}' $cfg fetch --deepen=1 --tags origin\n\
           ;;\n\
         esac\n\
         exec '{real}' \"$@\"",
        real = real.display()
    );
    let wrapper = script(&sandbox.root.join("two-tx-shallow-git"), &wrapper_text);
    let p_part = Pair { git: wrapper, up: part_src, down: Repo { sandbox: &sandbox, dir: part_clone_dir } };
    p_part.bolt(&["fetch", "origin"]).fails(1);
    let mut kept_lines: Vec<String> = fs::read_to_string(p_part.down.join(".git/shallow")).unwrap().lines().map(str::to_owned).collect();
    kept_lines.sort();
    // Pre-existing boundary `part_d` is always preserved and rejected deepen boundary `part_c` is
    // always dropped; `origin/good`'s kept boundary is `part_g` (Git <= 2.50) or `part_g_parent`
    // (Git >= 2.53, where `--deepen=1` also deepened `good`).
    let mut want_g = vec![part_d.clone(), part_g.clone()];
    want_g.sort();
    let mut want_g_parent = vec![part_d.clone(), part_g_parent.clone()];
    want_g_parent.sort();
    assert!(
        kept_lines == want_g || kept_lines == want_g_parent,
        "partial shallow restore must keep pre-existing D and accepted good boundary (dropping rejected C): got {kept_lines:?}"
    );
    assert_eq!(p_part.at("origin/good"), Some(part_g.clone()));
    assert_eq!(p_part.down.try_git(&["cat-file", "-t", &part_g]).code, Some(0));
    assert_object_absent(&p_part.down, &part_c, "partial shallow restore: rejected deepened parent C absent");
    p_part.down.try_git(&["log", "--oneline"]).ok();
    p_part.down.try_git(&["fsck", "--connectivity-only"]).ok();
    assert_no_quarantine_dirs(&p_part.down, "shallow-part-clone");
    let _ = c_d;
}
