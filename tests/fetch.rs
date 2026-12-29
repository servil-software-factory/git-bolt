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
    let bad_three = pair.up.commit("file", "three");
    pair.tag("v-forged", &wrong_digest());
    assert_has(&pair.bolt(&["fetch"]).fails(2), &[STATED, "These refs have changed: refs/remotes/origin/HEAD, refs/remotes/origin/main, refs/tags/v-forged"]);
    assert!(!pair.fetch_head().exists());
    // Even when Git bypassed the hook before writing refs, rejected objects must NEVER be imported into `.git/objects`.
    assert_object_absent(&pair.down, &bad_three, "hook-bypassed rejected commit must never enter .git/objects");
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

/// Regression tests for git-bolt#271:
/// 1. `--dry-run` must never import quarantined objects or claim "what was fetched is verified".
/// 2. `--no-write-fetch-head <oid>` with no changed refs must fail closed and drop quarantined objects.
/// 3. `--no-write-fetch-head` fetching a valid ref alongside an unreferenced malformed `<oid>` must
///    import only objects reachable from the verified ref, never the unreferenced `<oid>`.
/// 4. `-n` means `--no-tags` (not `--dry-run`), so `-n origin <malformed-oid>` still writes and
///    verifies `FETCH_HEAD` and refuses malformed commits.
#[test]
fn dry_run_and_no_write_fetch_head_never_import_unverified_objects_or_claim_verified() {
    for git in gits() {
        let sandbox = Sandbox::new();
        let pair = Pair::new(&sandbox, &git, "issue271");
        let base = pair.up.commit("base", "base");
        pair.bolt(&["fetch", "origin"]).ok();
        assert_eq!(pair.at("origin/main"), Some(base.clone()));

        // Create a side branch pointing at a commit with a malformed `bolt-links` header,
        // and a tag pointing at a child commit whose digest name disagrees.
        let side_plain = pair.up.commit("side.txt", "malformed-payload");
        let malformed = pair.up.raw(&side_plain).replacen("\n\n", "\nbolt-links b31 sha1 bad\n\n", 1);
        let bad_side = pair.up.write_object("commit", malformed.as_bytes());
        pair.up.git(&["update-ref", "refs/heads/side", &bad_side]);
        pair.up.git(&["reset", "--hard", &base]);
        let forged_child = pair.up.commit("forged.txt", "forged-payload");
        let forged_tag = format!("bad+b3-{}", "0".repeat(51) + "1");
        pair.up.git(&["tag", &forged_tag, &forged_child]);
        pair.up.git(&["reset", "--hard", &base]);

        // 1a. `--dry-run origin side`: exits 0, does NOT claim verified, leaves `bad_side` absent.
        let dry_side = pair.bolt(&["fetch", "--dry-run", "origin", "side"]).ok();
        assert!(!dry_side.contains("what was fetched is verified"), "dry-run must never claim verified: {dry_side}");
        assert!(dry_side.contains("dry run"), "expected dry-run notice: {dry_side}");
        assert_object_absent(&pair.down, &bad_side, "dry-run side commit");
        assert_no_quarantine_dirs(&pair.down, "dry-run side");

        // 1b. `--dry-run --tags origin`: exits 0, does NOT claim verified, leaves forged tag object absent.
        let dry_tags = pair.bolt(&["fetch", "--dry-run", "--tags", "origin"]).ok();
        assert!(!dry_tags.contains("what was fetched is verified"), "dry-run --tags must never claim verified: {dry_tags}");
        assert_object_absent(&pair.down, &forged_child, "dry-run forged tag target");
        assert_no_quarantine_dirs(&pair.down, "dry-run tags");

        // 2. `--no-write-fetch-head origin <oid>`: fails closed, drops quarantined objects.
        let nfh = pair.bolt(&["fetch", "--no-write-fetch-head", "origin", &bad_side]).fails(1);
        assert!(!nfh.contains("what was fetched is verified"), "--no-write-fetch-head <oid> must never claim verified: {nfh}");
        assert_has(&nfh, &["cannot be verified"]);
        assert_object_absent(&pair.down, &bad_side, "--no-write-fetch-head <oid>");
        assert_no_quarantine_dirs(&pair.down, "--no-write-fetch-head <oid>");

        // 3. `-n` means `--no-tags` (NOT `--dry-run`): fetching `<bad_side>` with `-n` must verify
        //    via FETCH_HEAD, refuse the malformed commit, and drop quarantined objects.
        let dash_n = pair.bolt(&["fetch", "-n", "origin", &bad_side]).fails(1);
        assert_has(&dash_n, &["bolt-links"]);
        assert_object_absent(&pair.down, &bad_side, "-n origin <oid>");
        assert_no_quarantine_dirs(&pair.down, "-n origin <oid>");

        // 4. `--dr` / `--no-dr` unambiguous prefixes and `--dry-run --no-dry-run` (last option wins).
        let dr_side = pair.bolt(&["fetch", "--dr", "origin", "side"]).ok();
        assert!(!dr_side.contains("what was fetched is verified"), "--dr must never claim verified: {dr_side}");
        assert!(dr_side.contains("dry run"), "expected dry-run notice for --dr: {dr_side}");
        assert_object_absent(&pair.down, &bad_side, "--dr side commit");

        let no_dry = pair.bolt(&["fetch", "--dry-run", "--no-dr", "origin", &bad_side]).fails(1);
        assert_has(&no_dry, &["bolt-links"]);
        assert_object_absent(&pair.down, &bad_side, "--dry-run --no-dr <oid>");

        // 5. `--prefetch`, `--no-write-fetch-head`, and `--dr` with a pre-existing valid `FETCH_HEAD`:
        //    must NEVER validate stale `FETCH_HEAD` to import `<bad_side>`, nor delete prior `FETCH_HEAD`.
        let good_main = pair.up.commit("good.txt", "good-main");
        pair.bolt(&["fetch", "--no-tags", "origin", "main"]).ok();
        let saved_fh = fs::read_to_string(pair.fetch_head()).unwrap();
        assert!(!saved_fh.is_empty());

        // `--prefetch origin` writes `refs/prefetch/remotes/origin/*` AND `FETCH_HEAD`;
        // hook must refuse `bad_side`, drop quarantined objects, and remove `FETCH_HEAD` cleanly.
        let prefetch_refused = pair.bolt(&["fetch", "--prefetch", "origin"]).fails(1);
        assert_has(&prefetch_refused, &["bolt-links"]);
        assert_object_absent(&pair.down, &bad_side, "--prefetch refused side commit");
        assert!(!pair.fetch_head().exists(), "refused --prefetch must not leave refused commit in FETCH_HEAD");

        // Re-create a valid `FETCH_HEAD` before testing `--no-write-fetch-head` and `--dr` with stale `FETCH_HEAD`.
        pair.bolt(&["fetch", "--no-tags", "origin", "main"]).ok();
        let saved_fh = fs::read_to_string(pair.fetch_head()).unwrap();
        assert!(!saved_fh.is_empty());

        // `--no-write-fetch-head origin <bad_side>` with pre-existing valid `FETCH_HEAD` must still fail closed.
        let nfh_with_fh = pair.bolt(&["fetch", "--no-write-fetch-head", "origin", &bad_side]).fails(1);
        assert!(!nfh_with_fh.contains("what was fetched is verified"));
        assert_has(&nfh_with_fh, &["cannot be verified"]);
        assert_object_absent(&pair.down, &bad_side, "--no-write-fetch-head <oid> with pre-existing FETCH_HEAD");
        assert_eq!(fs::read_to_string(pair.fetch_head()).unwrap(), saved_fh, "--no-write-fetch-head must leave prior FETCH_HEAD intact");

        // `--dr` with pre-existing valid `FETCH_HEAD` must also never import `<bad_side>`.
        let dr_with_fh = pair.bolt(&["fetch", "--dr", "origin", "side"]).ok();
        assert!(!dr_with_fh.contains("what was fetched is verified"));
        assert_object_absent(&pair.down, &bad_side, "--dr with pre-existing FETCH_HEAD");
        assert_eq!(fs::read_to_string(pair.fetch_head()).unwrap(), saved_fh, "--dr must leave prior FETCH_HEAD intact");

        // `--recurse-submodules` takes no separate value and must NOT swallow a following
        // `--no-write-fetch-head` or `--dry-run` flag (even with a pre-existing valid `FETCH_HEAD`).
        let rs_nfh = pair.bolt(&["fetch", "--recurse-submodules", "--no-write-fetch-head", "origin", &bad_side]).fails(1);
        assert_has(&rs_nfh, &["cannot be verified"]);
        assert_object_absent(&pair.down, &bad_side, "--recurse-submodules --no-write-fetch-head <oid>");
        let rs_dry = pair.bolt(&["fetch", "--recurse-submodules", "--dry-run", "origin", "side"]).ok();
        assert!(!rs_dry.contains("what was fetched is verified"));
        assert_object_absent(&pair.down, &bad_side, "--recurse-submodules --dry-run side");

        // 6. `--no-write-fetch-head` fetching a valid ref alongside an unreferenced malformed `<oid>`:
        //    only objects reachable from verified `main` migrate into `.git/objects`; `<bad_side>` stays absent.
        let good_main2 = pair.up.commit("good2.txt", "good-main-2");
        pair.bolt(&["fetch", "--no-write-fetch-head", "--no-tags", "origin", "refs/heads/main:refs/remotes/origin/main", &bad_side]).ok();
        assert_eq!(pair.at("origin/main"), Some(good_main2));
        assert_object_absent(&pair.down, &bad_side, "unreferenced <oid> alongside verified ref under --no-write-fetch-head");
        assert_no_quarantine_dirs(&pair.down, "mixed --no-write-fetch-head");
        assert_eq!(fs::read_to_string(pair.fetch_head()).unwrap(), saved_fh, "--no-write-fetch-head must leave prior FETCH_HEAD intact");
        let _ = good_main;
        pair.down.try_git(&["fsck", "--strict"]).ok();
    }
}

/// CLI `--write-commit-graph` and `--auto-maintenance` / `--auto-gc` must not override the
/// quarantine protections and leave files inside `quarantine/info/` that abort an honest fetch.
#[test]
fn fetch_cli_commit_graph_and_maintenance_flags_do_not_break_quarantine() {
    for git in gits() {
        let sandbox = Sandbox::new();
        let pair = Pair::new(&sandbox, &git, "cli-cg");
        pair.down.git(&["config", "maintenance.auto", "true"]);
        pair.down.git(&["config", "fetch.writeCommitGraph", "true"]);

        let commit_two = pair.up.commit("file", "two");
        pair.bolt(&["fetch", "--write-commit-graph", "--auto-maintenance", "--auto-gc", "origin"]).ok();
        assert_eq!(pair.at("origin/main"), Some(commit_two.clone()));
        assert_eq!(pair.down.try_git(&["cat-file", "-t", &commit_two]).code, Some(0));
        assert_no_quarantine_dirs(&pair.down, "cli-cg");
        pair.down.try_git(&["fsck", "--strict"]).ok();
    }
}

/// Issue #269: refusing `--deepen`, `--unshallow`, or `--depth` restores `<common_dir>/shallow`
/// (and rolls back any earlier-transaction refs if shallow changed), keeping `git log` and
/// `git fsck --strict` clean and leaving zero rejected objects in `.git/objects`.
#[test]
fn refused_shallow_fetch_restores_shallow_file_and_keeps_clone_intact() {
    let sandbox = Sandbox::new();
    let git = git_program();
    fs::create_dir_all(sandbox.root.join("tmp")).unwrap();

    let src = sandbox.repo("shallow-src");
    let c_a = src.commit("f", "A\n");
    let c_b = src.commit("f", "B\n");
    let c_c = src.commit("f", "C\n");
    let c_d = src.commit("f", "D\n");
    let good_digest = src.digest(&c_d).text();
    let good_tag = format!("v1.0+b3-{good_digest}");
    let bad_tag = format!("v1.0+b3-{}", wrong_digest().strip_prefix("b3:").unwrap());

    let make_shallow_clone = |name: &str, remote: &Repo<'_>| -> Repo<'_> {
        let dir = sandbox.root.join(name);
        let url = format!("file://{}", remote.dir.display());
        sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", "--no-tags", &url, dir.to_str().unwrap()]).ok();
        Repo { sandbox: &sandbox, dir }
    };

    let assert_shallow_intact = |down: &Repo<'_>, shallow_path: &Path, label: &str| {
        assert_eq!(fs::read_to_string(shallow_path).unwrap().trim(), c_d, "{label}: .git/shallow mutated");
        assert_eq!(down.try_git(&["log", "--oneline"]).code, Some(0), "{label}: git log broken");
        down.try_git(&["fsck", "--strict"]).ok();
        assert_object_absent(down, &c_c, &format!("{label}: parent C leaked"));
        assert_object_absent(down, &c_b, &format!("{label}: ancestor B leaked"));
        assert_object_absent(down, &c_a, &format!("{label}: ancestor A leaked"));
        assert_no_quarantine_dirs(down, label);
    };

    // Case 1: correct +b3- tag on tip with `--deepen=1` -> exit 1 (still shallow), clone stays intact.
    let remote_good = sandbox.clone_of("shallow-src", "shallow-remote-good");
    remote_good.git(&["tag", &good_tag, &c_d]);
    let down1 = make_shallow_clone("shallow-case1", &remote_good);
    let pair1 = Pair { git: git.clone(), up: remote_good, down: down1 };
    pair1.bolt(&["fetch", "--deepen=1", "--tags", "origin"]).fails(1);
    assert_shallow_intact(&pair1.down, &pair1.down.join(".git/shallow"), "case1 correct tag --deepen=1");
    // Positive follow-up: full `--unshallow` succeeds immediately on the intact clone.
    pair1.bolt(&["fetch", "--unshallow", "--tags", "origin"]).ok();
    assert!(!pair1.down.join(".git/shallow").exists(), "valid --unshallow must remove .git/shallow");
    assert_eq!(pair1.down.git(&["rev-list", "--count", "HEAD"]), "4");
    pair1.down.try_git(&["fsck", "--strict"]).ok();

    // Cases 2–5: wrong digest tag on remote (`--deepen=1` -> 1, `--unshallow` -> 2),
    // both when the tag is new and when the tag is already in the clone.
    let remote_bad = sandbox.clone_of("shallow-src", "shallow-remote-bad");
    remote_bad.git(&["tag", &bad_tag, &c_d]);
    for (name, pre_tag, args, expected_code) in [
        ("shallow-case2", false, &["fetch", "--deepen=1", "--tags", "origin"][..], 1),
        ("shallow-case3", false, &["fetch", "--unshallow", "--tags", "origin"][..], 2),
        ("shallow-case4", true, &["fetch", "--deepen=1", "--tags", "origin"][..], 1),
        ("shallow-case5", true, &["fetch", "--unshallow", "--tags", "origin"][..], 2),
    ] {
        let down = make_shallow_clone(name, &remote_bad);
        if pre_tag {
            down.git(&["tag", &bad_tag, &c_d]);
        }
        let pair = Pair { git: git.clone(), up: sandbox.at("shallow-remote-bad"), down };
        pair.bolt(args).fails(expected_code);
        assert_shallow_intact(&pair.down, &pair.down.join(".git/shallow"), name);
    }

    // Case 6: linked worktree of a shallow clone (`git_dir != common_dir`, `shallow` lives in `common_dir`).
    let wt_base = make_shallow_clone("shallow-wt-base", &remote_bad);
    let wt_dir = sandbox.root.join("shallow-wt-linked");
    sandbox.git(&wt_base.dir, &["worktree", "add", "-q", "-b", "wt", wt_dir.to_str().unwrap()]).ok();
    let wt_pair = Pair { git: git.clone(), up: sandbox.at("shallow-remote-bad"), down: Repo { sandbox: &sandbox, dir: wt_dir } };
    wt_pair.bolt(&["fetch", "--unshallow", "--tags", "origin"]).fails(2);
    assert_shallow_intact(&wt_pair.down, &wt_base.join(".git/shallow"), "case6 linked worktree --unshallow");

    // Case 7: non-shallow clone refusing `--depth=1` removes the newly created `.git/shallow`.
    let non_shallow_up = sandbox.repo("non-shallow-up");
    non_shallow_up.commit("f", "base\n");
    let non_shallow_down = sandbox.clone_of("non-shallow-up", "non-shallow-down");
    non_shallow_up.commit("f", "mid\n");
    let bad_tip = non_shallow_up.commit("f", "tip\n");
    non_shallow_up.git(&["tag", &bad_tag, &bad_tip]);
    let url = format!("file://{}", non_shallow_up.dir.display());
    non_shallow_down.git(&["remote", "set-url", "origin", &url]);
    let pair7 = Pair { git: git.clone(), up: non_shallow_up, down: non_shallow_down };
    assert!(!pair7.down.join(".git/shallow").exists());
    pair7.bolt(&["fetch", "--depth=1", "--tags", "origin"]).fails(1);
    assert!(!pair7.down.join(".git/shallow").exists(), "case7 refused --depth=1 left .git/shallow behind");
    pair7.down.try_git(&["fsck", "--strict"]).ok();

    // Case 8: remote advances `main` AND carries a forged tag while `--deepen=1` / `--unshallow` runs
    // across every available Git version (single-tx on Git >= 2.51, multi-tx on older Git < 2.51):
    // both `origin/main` and `.git/shallow` stay at their pre-fetch state, with zero leaked objects.
    for (n, each_git) in gits().iter().enumerate() {
        for (flag, expected_code) in [("--deepen=1", 1), ("--unshallow", 2)] {
            let up = sandbox.clone_of("shallow-src", &format!("adv-up-{flag}-{n}"));
            let down = make_shallow_clone(&format!("adv-down-{flag}-{n}"), &up);
            let before_origin_main = down.git(&["rev-parse", "refs/remotes/origin/main"]);
            let before_shallow = fs::read_to_string(down.join(".git/shallow")).unwrap();
            assert_eq!(before_shallow.trim(), c_d);

            let new_tip = up.commit("f", "E-advanced\n");
            up.git(&["tag", &bad_tag, &new_tip]);
            let pair = Pair { git: each_git.clone(), up, down };
            pair.bolt(&["fetch", "--tags", flag, "origin"]).fails(expected_code);
            assert_eq!(fs::read_to_string(pair.down.join(".git/shallow")).unwrap(), before_shallow, "adv {flag} ({n}): .git/shallow mutated");
            assert_eq!(pair.at("origin/main"), Some(before_origin_main), "adv {flag} ({n}): origin/main not rolled back");
            assert_object_absent(&pair.down, &new_tip, &format!("adv {flag} ({n}): new_tip leaked"));
            assert_object_absent(&pair.down, &c_c, &format!("adv {flag} ({n}): parent C leaked"));
            assert_eq!(pair.down.try_git(&["log", "--oneline"]).code, Some(0), "adv {flag} ({n}): git log broken");
            pair.down.try_git(&["fsck", "--strict"]).ok();
            assert_no_quarantine_dirs(&pair.down, &format!("adv {flag} ({n})"));
        }
    }

    // Case 9: `-n` means `--no-tags`, NOT `--dry-run`, so `git bolt fetch -n --refmap= origin main`
    // must still verify `FETCH_HEAD` and remove it on refusal, while `--dry-run` and `-n --no-write-fetch-head`
    // preserve an existing `FETCH_HEAD`.
    let up_n = sandbox.repo("dash-n-up");
    up_n.commit("f", "one\n");
    let down_n = sandbox.clone_of("dash-n-up", "dash-n-down");
    let bad_n = up_n.commit("f", "two-bad\n");
    down_n.record(ObjKind::Commit, &bad_n, [8; 32]);
    let pair_n = Pair { git: git.clone(), up: up_n, down: down_n };
    let fh = pair_n.fetch_head();
    pair_n.bolt(&["fetch", "-n", "--refmap=", "origin", "main"]).fails(2);
    assert!(!fh.exists(), "refused `fetch -n` must remove newly written FETCH_HEAD");
    assert_object_absent(&pair_n.down, &bad_n, "refused `fetch -n` must not leak objects");
    fs::write(&fh, "prior-fetch-head\n").unwrap();
    pair_n.bolt(&["fetch", "--dry-run", "origin", "main"]).ok();
    assert_eq!(fs::read_to_string(&fh).unwrap(), "prior-fetch-head\n", "--dry-run must preserve FETCH_HEAD");
    pair_n.bolt(&["fetch", "-n", "--no-write-fetch-head", "origin", "main"]).fails(2);
    assert_eq!(fs::read_to_string(&fh).unwrap(), "prior-fetch-head\n", "-n --no-write-fetch-head must preserve FETCH_HEAD");
    // Early Git failure before modifying FETCH_HEAD preserves an untouched prior FETCH_HEAD even if
    // its contents would not parse as a current fetch result.
    pair_n.bolt(&["fetch", "--no-such-flag"]).fails(1);
    assert_eq!(fs::read_to_string(&fh).unwrap(), "prior-fetch-head\n", "early git fetch failure must preserve untouched FETCH_HEAD");
}
