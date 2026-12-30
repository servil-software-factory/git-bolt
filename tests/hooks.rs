//! The hook that verifies what a ref is about to lead to, before Git writes it. Most tests run it as Git
//! does, with a line for each ref on stdin, so that they work with every Git.

mod support;
use git_bolt::digest::{Format, Scope};
use git_bolt::git::ObjKind;
use std::fs;
#[cfg(unix)]
use std::path::Path;
use support::*;

/// What the hook says when these refs, which are new, are about to lead to these objects.
fn prepared(repo: &Repo<'_>, refs: &[(&str, &str)]) -> Said {
    let lines: Vec<u8> = refs.iter().flat_map(|(name, id)| format!("{} {id} {name}\n", "0".repeat(id.len())).into_bytes()).collect();
    tell(repo, "prepared", &lines)
}

fn tell(repo: &Repo<'_>, phase: &str, lines: &[u8]) -> Said {
    Said::by_with_input(repo.command(BOLT).args(["__hook-reference-transaction", phase]), lines)
}

fn tag(repo: &Repo<'_>, target: &str, kind: &str, name: &str, message: &str) -> String {
    repo.write_object("tag", format!("object {target}\ntype {kind}\ntag {name}\ntagger A <a@e> 1 +0000\n\n{message}\n").as_bytes())
}

/// Whatever the ref is called, and whatever is to be done about commits without a stamp.
#[test]
fn no_ref_gets_to_a_commit_with_a_false_stamp_in_its_history() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        let right = repo.commit("a.txt", "one\n");
        let forged = repo.forged(&right);
        let above = repo.git(&["commit-tree", "HEAD^{tree}", "-p", &forged, "-m", "above"]);
        let tag = tag(&repo, &above, "commit", "t", "says nothing");
        for policy in ["ignore", "warn", "error"] {
            repo.git(&["config", "bolt.missing", policy]);
            for name in ["HEAD", "refs/heads/x", "refs/stash", "refs/notes/x", "refs/tags/t", "refs/remotes/o/x", "refs/jj/keep/x"] {
                for id in [&forged, &above, &tag] {
                    let said = prepared(&repo, &[("refs/heads/right", &right), (name, id)]).fails(2);
                    assert_has(&said, &[STATED, &format!("ref {name}: the stamp of commit {forged} says ")]);
                    assert!(!said.contains("refs/heads/right"), "{said}");
                }
            }
            assert!(!repo.join(".git/bolt-notebook").exists(), "nothing is recorded, not even what is right");
        }
        prepared(&repo, &[("refs/heads/right", &right)]).ok();
        assert!(repo.is_recorded(ObjKind::Commit, &right, repo.digest(&right).bytes));
    }
}

/// The ancestors of a commit are compared with the Notebook too, and all refs that are wrong are named.
#[test]
fn what_was_recorded_is_compared_with_the_whole_history() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let ids: Vec<String> = (1..=4).map(|n| repo.commit("a.txt", &format!("{n}\n"))).collect();
    repo.record(ObjKind::Commit, &ids[0], [7; 32]);
    let said = prepared(&repo, &[("refs/remotes/origin/main", &ids[3])]).fails(2);
    assert_has(&said, &[RECORDED, &ids[0], "bolt-evidence: commit "]);
    assert!(!repo.is_recorded(ObjKind::Commit, &ids[1], repo.digest(&ids[1]).bytes));
}

/// The usual reason for an alarm is a tag that was moved. Then the message says which commit it was on.
#[test]
fn for_a_tag_that_was_moved_the_right_commit_is_shown() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let one = repo.commit("a.txt", "one\n");
    let digests = [Format::B31, Format::V3, Format::H1].map(|format| repo.digest_as("HEAD", Scope::Commit, format));
    let name = |digest: &git_bolt::digest::Digest| format!("refs/tags/v1+{}-{}", if digest.format == Format::H1 { "blake3" } else { "b3" }, digest.text());
    let two = repo.commit("a.txt", "two\n");
    let moved = |digest, to: &str| prepared(&repo, &[(&name(digest), to)]).fails(2);
    for digest in &digests {
        assert_has(&moved(digest, &two), &[&format!("; the one with {digest} is {one}\n")]);
    }
    // Where the new commit has nothing to do with it, the Notebook may know it.
    let other = repo.git(&["commit-tree", "HEAD^{tree}", "-m", "other"]);
    assert!(!moved(&digests[0], &other).contains("the one with"));
    repo.bolt(&["verify"]).ok();
    assert_has(&moved(&digests[0], &other), &[&format!("; the one with {} is {one}\n", digests[0])]);
    // Or it knows that the tag is right, and the commit is not what it was.
    let before = git_bolt::digest::Digest::new([7; 32]);
    repo.record(ObjKind::Commit, &other, before.bytes);
    assert_has(&moved(&before, &other), &["; what it should have is also what the Notebook recorded\n"]);
}

#[test]
fn what_a_tag_states_has_to_be_right() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let commit = repo.commit("a.txt", "one\n");
    let (tree, wrong) = (repo.id("HEAD^{tree}"), wrong_digest());
    for format in [Format::B31, Format::V3, Format::H1] {
        let word = if format == Format::H1 { "blake3" } else { "b3" };
        let (files, digest) = (repo.digest_as("HEAD", Scope::Tree, format), repo.digest_as("HEAD", Scope::Commit, format));
        let other = git_bolt::digest::Digest { format, bytes: [0; 32] };
        // In the name of a ref, whichever it is.
        for start in ["refs/tags/v1", "refs/heads/v1", "refs/remotes/o/v1"] {
            prepared(&repo, &[(&format!("{start}+{word}-{}", digest.text()), &commit)]).ok();
            let said = prepared(&repo, &[(&format!("{start}+{word}-{}", other.text()), &commit)]).fails(2);
            assert_has(&said, &[STATED, &format!("its name: commit {commit} should have {other}, but has {digest}")]);
        }
        // In the message of a tag, or of one that it is on.
        for (line, right) in [("Bolt-Tree:", files), ("Bolt-Commit:", digest)] {
            let states = |digest| tag(&repo, &commit, "commit", "v1", &format!("one\n\n{line} {digest}"));
            let (good, bad) = (states(right), states(other));
            prepared(&repo, &[("refs/tags/v1", &good)]).ok();
            assert_has(&prepared(&repo, &[("refs/tags/v1", &bad)]).fails(2), &[STATED, &format!("ref refs/tags/v1: `{line}`: ")]);
            let above = |inner: &str| tag(&repo, inner, "tag", "outer", "says nothing");
            prepared(&repo, &[("refs/tags/outer", &above(&good)), ("refs/heads/x", &commit)]).ok();
            assert_has(&prepared(&repo, &[("refs/tags/v2", &above(&good))]).fails(1), &["tag rename mismatch: the tag object names \"outer\""]);
            assert_has(&prepared(&repo, &[("refs/tags/outer", &above(&bad))]).fails(2), &[STATED, "ref refs/tags/outer: "]);
            let outer = |digest| tag(&repo, &tag(&repo, &commit, "commit", "inner", "says nothing"), "tag", "v1", &format!("one\n\n{line} {digest}"));
            prepared(&repo, &[("refs/tags/v1", &outer(right))]).ok();
            prepared(&repo, &[("refs/tags/v1", &outer(other))]).fails(2);
            // A tag object is no less wrong if a branch leads to it.
            prepared(&repo, &[("refs/heads/x", &bad)]).fails(2);
        }
    }

    // Nothing here is wrong about the commit, but nobody could rely on such a tag.
    let digest = repo.digest("HEAD");
    let states = format!("one\n\nBolt-Commit: {digest}");
    let named = format!("refs/tags/v1+b3-{}", digest.text());
    let remote_named = format!("refs/remotes/origin/tags/v1+b3-{}", digest.text());
    for (name, id, why) in [
        ("refs/tags/v2", tag(&repo, &commit, "commit", "v1", &states), "tag rename mismatch: the tag object names \"v1\""),
        ("refs/remotes/origin/tags/v2", tag(&repo, &commit, "commit", "v1", &states), "tag rename mismatch: the tag object names \"v1\""),
        (&named, tag(&repo, &commit, "commit", "v1", "says nothing"), "tag rename mismatch: the tag object names \"v1\""),
        (&remote_named, tag(&repo, &commit, "commit", "v1", "says nothing"), "tag rename mismatch: the tag object names \"v1\""),
        ("refs/tags/v1", tag(&repo, &tree, "tree", "v1", &states), "it states the digest of a commit, but leads to a tree"),
        (&named, tree.clone(), "it states the digest of a commit, but leads to a tree"),
        ("refs/tags/v1", tag(&repo, &commit, "commit", "v1", &format!("one\n\nBolt-Commit: {}", &wrong[..40])), "malformed line"),
        ("refs/tags/v1", tag(&repo, &commit, "commit", "v1", &format!("{states}\nBolt-Commit: {digest}")), "two lines like"),
        ("refs/tags/v1+b3-short", commit.clone(), "malformed digest in the name"),
        ("refs/tags/v1", tag(&repo, &commit, "blob", "v1", "a file"), "is a blob, but it is a commit"),
        (
            "refs/tags/v1",
            repo.write_object("tag", format!("object {commit}\ntype commit\ntagger A <a@e> 1 +0000\n\nno name\n").as_bytes()),
            "tag third header must be `tag `",
        ),
    ] {
        assert_has(&prepared(&repo, &[(name, &id)]).fails(1), &[why]);
    }
    // Remote-namespaced matching annotated tags (Cargo / uv) succeed cleanly; mismatches warn against bypassing hooks.
    prepared(&repo, &[("refs/remotes/origin/tags/v1", &tag(&repo, &commit, "commit", "v1", &states))]).ok();
    assert_has(
        &prepared(&repo, &[("refs/remotes/origin/tags/v2", &tag(&repo, &commit, "commit", "v1", &states))]).fails(1),
        &["tag rename mismatch: the tag object names \"v1\"", "net.git-fetch-with-cli = false"],
    );
    let remote_bad_digest = format!("refs/remotes/origin/tags/v1+b3-{}", git_bolt::digest::Digest::new([0x55; 32]).text());
    assert_has(&prepared(&repo, &[(&remote_bad_digest, &commit)]).fails(2), &[STATED, "net.git-fetch-with-cli = false"]);
    // What states nothing is only followed to its end, whatever it is called.
    let latin1 = [format!("object {commit}\ntype commit\ntag caf").as_bytes(), b"\xe9\ntagger A <a@e> 1 +0000\n\nx\n"].concat();
    let latin1 = repo.write_object("tag", &latin1);
    prepared(&repo, &[("refs/tags/v2", &tag(&repo, &commit, "commit", "v1", "x")), ("refs/tags/v3", &latin1), ("refs/tags/v4", &tree)]).ok();
}

#[test]
fn tags_on_tags_are_followed_to_a_limit() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let mut id = repo.commit("a.txt", "one\n");
    for n in 0..65 {
        id = tag(&repo, &id, if n == 0 { "commit" } else { "tag" }, "t", "x");
        if n == 63 {
            prepared(&repo, &[("refs/tags/t", &id)]).ok();
        }
    }
    assert_has(&prepared(&repo, &[("refs/tags/t", &id)]).fails(1), &["there are more than 64 tags on one another"]);
}

/// `bolt.missing` is about what comes from elsewhere. Git tells a hook only the name of a ref, so those
/// that are written for work that is done here are spared, but not in a repository that others push to.
#[test]
fn a_commit_without_a_stamp_is_treated_as_configured() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let plain = repo.commit("a.txt", "one\n");
    let stamped = repo.stamped(&plain);
    let tag = tag(&repo, &plain, "commit", "t", "x");
    let local = ["HEAD", "ORIG_HEAD", "AUTO_MERGE", "refs/heads/x", "refs/stash", "refs/notes/x", "refs/bisect/bad", "refs/rewritten/x", "refs/jj/keep/x"];
    let from_elsewhere = [("refs/remotes/o/x", &plain), ("refs/tags/t", &plain), ("refs/tags/t", &tag), ("refs/pull/1/head", &plain), ("refs/HEAD", &plain)];
    let set = |value: &str| repo.git(&["config", "bolt.missing", value]);
    set("error");
    prepared(&repo, &local.map(|name| (name, plain.as_str()))).ok();
    for (name, id) in from_elsewhere {
        let said = prepared(&repo, &[(name, id)]).fails(1);
        assert_has(&said, &[&format!("the commit of ref {name} has no stamp (bolt.missing=error)")]);
        prepared(&repo, &[(name, &stamped)]).ok();
    }
    // The stamp of another commit is none, and neither is one that covers history that is missing.
    let copied = repo.write_object("commit", repo.raw(&stamped).replacen(&repo.id("HEAD^{tree}"), &repo.write_object("tree", b""), 1).as_bytes());
    assert_has(&prepared(&repo, &[("refs/remotes/o/x", &copied)]).fails(1), &["has a stamp that was made for another commit"]);
    let above = repo.stamped(&repo.git(&["commit-tree", "HEAD^{tree}", "-p", &plain, "-m", "above"]));
    fs::write(repo.join(".git/shallow"), format!("{above}\n")).unwrap();
    assert_has(&prepared(&repo, &[("refs/remotes/o/x", &above)]).fails(1), &["has a stamp that covers history which is missing here"]);
    fs::remove_file(repo.join(".git/shallow")).unwrap();
    // `git bolt verify` has the same rule.
    repo.bolt(&["verify"]).ok();
    repo.git(&["update-ref", "refs/remotes/o/x", &plain]);
    assert_has(&repo.bolt(&["verify"]).fails(1), &["the commit of ref refs/remotes/o/x has no stamp (bolt.missing=error)"]);

    set("warn");
    let names: Vec<String> = (0..25).map(|n| format!("refs/remotes/o/x{n}")).collect();
    let said = prepared(&repo, &names.iter().map(|name| (name.as_str(), plain.as_str())).collect::<Vec<_>>());
    assert_has(&said.err, &["git-bolt: warning: the commit of ref refs/remotes/o/x0 has no stamp\n", "git-bolt: warning: ... and 5 more"]);
    assert_eq!(said.err.lines().count(), 21, "{}", said.err);
    said.ok();
    set("ignore");
    assert_eq!(prepared(&repo, &[("refs/remotes/o/x", &plain)]).err, "");
    for wrong in ["never", " ignore ", "Error", ""] {
        set(wrong);
        assert_has(&prepared(&repo, &[("refs/heads/x", &stamped)]).fails(1), &[&format!("bolt.missing is {wrong:?}, and has to be ignore, warn or error")]);
    }

    // In a bare repository, every ref is one that somebody pushed.
    set("ignore");
    let bare = sandbox.clone_of("repo", "clone");
    bare.git(&["config", "core.bare", "true"]);
    bare.git(&["config", "bolt.missing", "error"]);
    for name in &local {
        assert_has(&prepared(&bare, &[(name, &plain)]).fails(1), &["has no stamp"]);
    }
}

/// A tag object whose `type` header contradicts the target object's actual type must fail verification.
#[test]
fn a_tag_stating_wrong_target_type_is_refused() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let good = repo.commit("f", "one\n");
    let bad_tag = repo.write_object("tag", format!("object {good}\ntype blob\ntag odd\n\nx\n").as_bytes());
    repo.git(&["update-ref", "refs/tags/odd", &bad_tag]);
    assert_has(&repo.bolt(&["verify"]).fails(1), &["is a blob, but it is a commit"]);
}

/// Git runs the hook in several phases, and with refs that lead to no object.
#[test]
fn the_hook_says_yes_only_to_what_git_can_say() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let commit = repo.commit("a.txt", "one\n");
    let (zero, forged) = ("0".repeat(40), repo.forged("HEAD"));
    let wrong = format!("{zero} {forged} refs/heads/x\n");
    for phase in ["preparing", "committed", "aborted"] {
        tell(&repo, phase, wrong.as_bytes()).ok();
    }
    for phase in ["bogus", "", "PREPARED"] {
        assert_has(&tell(&repo, phase, b"").fails(1), &["the reference-transaction hook was run with "]);
    }
    Said::by(repo.command(BOLT).arg("__hook-reference-transaction")).fails(1);

    // There is no repository yet when `git init` writes HEAD.
    let nowhere = sandbox.at("nowhere");
    fs::create_dir(&nowhere.dir).unwrap();
    let digest = format!("refs/heads/x+b3-{}", repo.digest("HEAD").text());
    for repo in [&repo, &nowhere] {
        for line in [format!("{zero} ref:refs/heads/main HEAD\n"), format!("{commit} {zero} refs/heads/gone\n"), format!("{zero} {zero} HEAD\n")] {
            tell(repo, "prepared", line.as_bytes()).ok();
        }
        assert_has(&tell(repo, "prepared", b"what is this\n").fails(1), &["malformed line from Git about a ref"]);
        // A digest in a name is that of a commit, and not of whatever another ref leads to later.
        let line = format!("{zero} ref:refs/heads/main {digest}\n");
        assert_has(&tell(repo, "prepared", line.as_bytes()).fails(1), &["has a digest in its name, so it cannot lead to another ref"]);
    }
    tell(&nowhere, "prepared", format!("{zero} {commit} refs/heads/x\n").as_bytes()).fails(1);

    // A name can have any bytes in it, and what is wrong with the ref is seen all the same.
    let line = |id: &str| [format!("{zero} {id} refs/heads/caf").as_bytes(), b"\xe9\x1b[2J\n"].concat();
    tell(&repo, "prepared", &line(&commit)).ok();
    let said = tell(&repo, "prepared", &line(&forged)).fails(2);
    assert!(said.contains("ref refs/heads/caf\u{fffd}") && !said.contains('\x1b'), "{said}");

    // What is already there is not asked for again.
    tell(&repo, "prepared", format!("{forged} {forged} refs/heads/x\n").as_bytes()).ok();
    // Whoever wants a command of Git's to pass, whatever is wrong, can say so for all hooks.
    let with = |value: &str, args: &[&str], lines: &str| {
        let mut cmd = repo.command(BOLT);
        Said::by_with_input(cmd.env("GIT_BOLT_SKIP_HOOK", value).args(args), lines.as_bytes())
    };
    for lines in [&*wrong, "what is this\n"] {
        for (value, is_skipped) in [("1", true), ("true", true), ("0", false), ("", false)] {
            assert_eq!(with(value, &["__hook-reference-transaction", "prepared"], lines).code == Some(0), is_skipped, "{value:?}");
        }
    }
    with("1", &["__hook-post-commit"], "").ok();
    assert_eq!(repo.id("HEAD"), commit);
}

/// The same through Git itself, for every command that writes a ref.
#[test]
fn git_writes_no_ref_that_the_hook_refuses() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let up = sandbox.repo_in(&format!("{format}-up"), format);
        up.commit("a.txt", "one\n");
        let down = sandbox.clone_of(&format!("{format}-up"), &format!("{format}-down"));
        up.git(&["update-ref", "refs/heads/forged", &up.forged("HEAD")]);
        up.git(&["tag", &format!("v1+b3-{}", &wrong_digest()[3..]), "main"]);
        down.bolt(&["enable", "--local"]).ok();
        let before = down.refs();
        for args in [&["fetch"][..], &["fetch", "origin", "forged:x"], &["pull", "origin", "forged"], &["fetch", "origin", "--tags", "main"]] {
            assert_has(&down.try_git(args).is_refused(), &[STATED]);
            assert_eq!(down.refs(), before, "{args:?}");
        }
        // What is made here is recorded.
        down.git(&["checkout", "-q", "-b", "work"]);
        let mine = down.commit("b.txt", "two\n");
        down.write("b.txt", "three\n");
        down.git(&["stash"]);
        down.git(&["tag", "-a", "mine", "-m", "x"]);
        down.git(&["worktree", "add", "-q", "--detach", &format!("../{format}-worktree")]);
        for id in [&mine, &down.id("refs/stash")] {
            assert!(down.is_recorded(ObjKind::Commit, id, down.digest(id).bytes));
        }
    }
}

/// With hooks for all repositories, a new clone is verified by the hook in that clone, wherever `git clone`
/// was typed: not in the repository around it, and not in the format of that one (#75).
#[test]
fn a_new_clone_is_verified_wherever_it_is_made() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    sandbox.bolt(&sandbox.root, &["enable"]).ok();
    let around = sandbox.repo("around");
    around.commit("a.txt", "one\n");
    let before = around.book().len();
    for format in ["sha1", "sha256"] {
        let source = sandbox.repo_in(&format!("{format}-source"), format);
        let head = source.commit("a.txt", "two\n");
        for (n, dir) in [&sandbox.root, &around.dir].into_iter().enumerate() {
            for option in ["--no-tags", "--bare", "--depth=1"] {
                let name = format!("{format}-{n}{option}");
                let url = format!("file://{}", source.display());
                sandbox.git(dir, &["clone", "-q", option, &url, &name]).ok();
                let made = Repo { sandbox: &sandbox, dir: dir.join(&name) };
                assert!(made.is_recorded(ObjKind::Commit, &head, source.digest("HEAD").bytes), "{name}");
            }
        }
    }
    assert_eq!(around.book().len(), before);
}

/// Repositories in the directories of `bolt.ignorePaths` are left alone by the hooks. Only the user can say
/// so, and nobody can lead a repository there that is somewhere else.
#[test]
fn the_hooks_leave_out_the_directories_that_the_user_names() {
    let sandbox = Sandbox::new();
    let ignore = |dir: &str| {
        sandbox.git(&sandbox.root, &["config", "--global", "--add", "bolt.ignorePaths", dir]).ok();
    };
    let is_ignored = |repo: &Repo<'_>| {
        let status = repo.bolt(&["status", "--json"]).ok();
        let ignored = status.contains(r#""hooks_ignored":true"#);
        assert!(ignored || status.contains(r#""hooks_ignored":false"#), "{status}");
        repo.bolt(&["__hook-post-commit"]).ok();
        let is_stamped = repo.raw(&repo.id("HEAD")).contains("\nbolt-links ");
        assert_eq!(prepared(repo, &[("refs/heads/x", &repo.forged("HEAD"))]).code, Some(if ignored { 0 } else { 2 }));
        let symbolic = format!("{} ref:refs/heads/main refs/heads/x+b3-{}\n", "0".repeat(40), &wrong_digest()[3..]);
        assert_eq!(tell(repo, "prepared", symbolic.as_bytes()).code, Some(if ignored { 0 } else { 1 }));
        assert_eq!(is_stamped, !ignored);
        ignored
    };
    let new = |name: &str| {
        fs::create_dir_all(sandbox.root.join(name).parent().unwrap()).unwrap();
        let repo = sandbox.repo(name);
        repo.commit("a.txt", "one\n");
        repo
    };
    ignore(sandbox.root.join("scratch").to_str().unwrap());
    ignore("~/scratch");
    let (inside, in_home) = (new("scratch/deep/repo"), new("home/scratch/repo"));
    assert!(is_ignored(&inside) && is_ignored(&in_home));
    assert_has(&inside.bolt(&["status"]).ok(), &["; the hooks do nothing here, because of bolt.ignorePaths ("]);
    assert_has(&inside.bolt(&["doctor"]).ok(), &["WARN The hooks do nothing in this repository, because of bolt.ignorePaths", "INFO bolt.ignorePaths turns"]);
    // What the user types is done all the same.
    assert_has(&inside.bolt(&["verify"]).ok(), &["1 commit, 1 directory, 1 file; new in the Notebook: 3"]);

    let (sibling, other) = (new("scratch2/repo"), new("other"));
    // The files are inside, but the repository that the commits are written into is not.
    sibling.git(&["worktree", "add", "-q", "--detach", "../../scratch/worktree"]);
    assert!(!is_ignored(&sandbox.at("scratch/worktree")));
    // Neither is this one, of which only the HEAD is inside.
    let odd = sandbox.root.join("scratch/odd");
    fs::create_dir(&odd).unwrap();
    fs::write(odd.join("HEAD"), "ref: refs/heads/odd\n").unwrap();
    fs::write(odd.join("commondir"), other.join(".git").to_str().unwrap()).unwrap();
    let line = format!("{} {} refs/heads/odd\n", "0".repeat(40), other.forged("HEAD"));
    let hook = ["__hook-reference-transaction", "prepared"];
    assert_has(&Said::by_with_input(other.command(BOLT).env("GIT_DIR", &odd).args(hook), line.as_bytes()).fails(2), &[STATED]);
    // In the configuration of a repository, the setting does not count, and these are not valid.
    other.git(&["config", "bolt.ignorePaths", other.to_str().unwrap()]);
    for dir in ["/", "~", "~//", "relative/dir", "", "~/..", other.join("..").to_str().unwrap(), sandbox.root.join("home/..").to_str().unwrap()] {
        ignore(dir);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, symlink};
        // Links of the user's, to a directory with other repositories, and from the one that is ignored.
        let link = sandbox.root.join("link");
        symlink(&sandbox.root, &link).unwrap();
        if fs::symlink_metadata(&link).unwrap().uid() != 0 {
            ignore(link.join("scratch").to_str().unwrap());
            assert_has(&other.bolt(&["doctor"]).ok(), &[&format!(", {}/scratch)", link.display())]);
        }
        symlink(&other.dir, sandbox.root.join("scratch/other")).unwrap();
        assert!(!is_ignored(&sandbox.at("scratch/other")));
    }
    let linked = new("linked");
    assert!(!is_ignored(&linked) && !is_ignored(&new("again")));
    let said = other.bolt(&["doctor"]).ok();
    assert_has(
        &said,
        &[
            "WARN bolt.ignorePaths in the configuration of a repository does not count",
            "WARN An entry of bolt.ignorePaths does not count, because it is not valid (/, ~, ~//, relative/dir, ",
        ],
    );
}

/// Whatever way leads to the home directory, an entry for it would turn the hooks off for all that the user has.
#[cfg(unix)]
#[test]
fn the_home_directory_is_no_entry_in_other_words_either() {
    use std::os::unix::fs::symlink;
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("home/repo");
    repo.commit("a.txt", "one\n");
    let line = format!("{} {} refs/heads/x\n", "0".repeat(40), repo.forged("HEAD"));
    let is_refused = |home: &Path, entry: &Path| {
        repo.git(&["config", "--global", "--replace-all", "bolt.ignorePaths", entry.to_str().unwrap()]);
        let command = || {
            let mut cmd = repo.command(BOLT);
            // Without a home, the variable is empty.
            cmd.env("HOME", home).env_remove("USERPROFILE").env("GIT_CONFIG_GLOBAL", sandbox.home().join(".gitconfig"));
            cmd
        };
        assert_has(&Said::by(command().arg("doctor")).ok(), &[&format!("because it is not valid ({})", entry.display())]);
        Said::by_with_input(command().args(["__hook-reference-transaction", "prepared"]), line.as_bytes()).fails(2);
    };
    let link = sandbox.root.join("link");
    symlink(sandbox.home(), &link).unwrap();
    is_refused(&link, &sandbox.home());
    is_refused(&sandbox.root.join("not/there"), &sandbox.root.join("not"));
    is_refused(Path::new(""), Path::new("/"));
    // A link of the system to a directory in which everyone can write: on a Mac, and on most kinds of Linux.
    for (link, dir) in [("/tmp", "/private/tmp"), ("/var/lock", "/run/lock")] {
        let (link, dir) = (Path::new(link), Path::new(dir));
        let name = format!("git-bolt-home-{}", std::process::id());
        if fs::canonicalize(link).is_ok_and(|to| to == dir) && fs::create_dir(dir.join(&name)).is_ok() {
            is_refused(&dir.join(&name), &link.join(&name));
            fs::remove_dir(dir.join(&name)).unwrap();
        }
    }
}

/// Without the program, nothing would be verified any more, and nobody would know.
#[test]
fn git_stops_if_the_program_is_gone_and_says_how_to_go_on() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let program = sandbox.root.join(if cfg!(windows) { "it's git-bolt.exe" } else { "it's git-bolt" });
    for (name, options, remove) in [
        ("one", &["enable", "--local"][..], "git config --local --remove-section hook.bolt-reference-transaction\n"),
        (
            "all",
            &["enable", "--global", "--stamp-commits"],
            "for e in post-commit post-merge post-rewrite reference-transaction; do git config --global --remove-section hook.bolt-$e; done\n",
        ),
    ] {
        fs::copy(BOLT, &program).unwrap();
        let repo = sandbox.repo(name);
        Said::by(repo.command(&program).args(options)).ok();
        let before = repo.commit("a.txt", "one\n");
        assert_eq!(repo.raw(&before).contains("\nbolt-links "), options.contains(&"--stamp-commits"));
        fs::remove_file(&program).unwrap();
        let said = repo.try_git(&["commit", "-q", "--allow-empty", "-m", "two"]).is_refused();
        let shown = program.to_str().unwrap().replace('\\', if cfg!(windows) { "/" } else { "\\" });
        assert_has(
            &said,
            &[&format!("git-bolt: {shown} is missing, so this Git operation is stopped. Install git-bolt again, or take its hooks out with: {remove}")],
        );
        assert_eq!(repo.id("HEAD"), before);
        // What it says to do is right, as it stands there.
        let sh = if cfg!(windows) { "sh.exe" } else { "sh" };
        let path =
            std::env::join_paths(git_program().parent().into_iter().map(|dir| dir.to_owned()).chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())))
                .unwrap();
        Said::by(repo.command(sh).env("PATH", path).args(["-c", remove.trim_end()])).ok();
        repo.commit("a.txt", "two\n");
        assert_has(&repo.bolt(&["status", "--json"]).ok(), &[r#""hooks":"off""#]);
    }
}

/// Unless it is told otherwise, Git 3 is going to keep branches and tags in another format, and to use longer IDs.
#[test]
fn it_all_works_in_a_repository_as_git_3_makes_it() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let git3 = |args: &[&str]| {
        let mut cmd = sandbox.command(git_program(), &sandbox.root);
        Said::by(cmd.env("GIT_DEFAULT_HASH", "sha256").env("GIT_DEFAULT_REF_FORMAT", "reftable").args(args)).ok()
    };
    git3(&["init", "-q", "-b", "main", "source"]);
    let source = sandbox.at("source");
    assert_eq!(source.git(&["rev-parse", "--show-object-format", "--show-ref-format"]), "sha256\nreftable");
    source.commit("a.txt", "one\n");
    sandbox.bolt(&sandbox.root, &["enable", "--global", "--stamp-commits"]).ok();
    git3(&["clone", "-q", "source", "clone"]);
    let clone = sandbox.at("clone");
    let has_stamp = || clone.raw(&clone.id("HEAD")).contains("\nbolt-links b31 sha256 t=");
    clone.commit("b.txt", "two\n");
    assert!(has_stamp());
    source.commit("c.txt", "three\n");
    clone.git(&["pull", "-q", "--no-rebase", "--no-edit"]);
    assert!(has_stamp() && clone.id("HEAD^2") == source.id("HEAD"), "a merge");

    let wrong = format!("refs/tags/v1+b3-{}", &wrong_digest()[3..]);
    Said::by(source.command(git_program()).env("GIT_BOLT_SKIP_HOOK", "1").args(["update-ref", &wrong, "HEAD"])).ok();
    let before = clone.refs();
    assert_has(&clone.try_git(&["fetch", "-q"]).is_refused(), &[STATED, &wrong]);
    assert_has(&clone.bolt(&["fetch", "-q"]).fails(2), &[STATED, &wrong]);
    assert_eq!(clone.refs(), before);
    assert_has(&clone.bolt(&["verify"]).ok(), &["4 commits, "]);
    assert_has(&clone.bolt(&["tag", "v2", "--unsigned", "--digest-name", "-m", "two"]).ok(), &["v2+b3-"]);
}

/// Whatever keeps the Notebook from being written, like a file that belongs to another user, it is still compared with.
#[test]
fn a_notebook_that_cannot_be_locked_is_compared_all_the_same() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let one = repo.commit("a.txt", "one\n");
    prepared(&repo, &[("refs/heads/x", &one)]).ok();
    let two = repo.commit("a.txt", "two\n");
    let three = repo.commit("a.txt", "three\n");
    repo.record(ObjKind::Commit, &three, [7; 32]);
    let lock = repo.join(".git/.bolt-notebook.lock");
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    let right = prepared(&repo, &[("refs/heads/x", &two)]);
    assert_has(&right.err, &["git-bolt: warning: nothing was recorded: lock "]);
    right.ok();
    assert_has(&prepared(&repo, &[("refs/heads/x", &three)]).fails(2), &[RECORDED, &three]);
    let known = prepared(&repo, &[("refs/heads/x", &one)]);
    assert_eq!(known.err, "", "there is nothing new to record");
    known.ok();
    assert_has(&repo.bolt(&["verify"]).fails(2), &[RECORDED, &three]);
    repo.git(&["reset", "-q", "--hard", &two]);
    assert_has(&repo.bolt(&["verify"]).fails(3), &[DAMAGED, "lock "]);
    // Without anything to compare with, nobody can say that it is right.
    fs::write(repo.join(".git/bolt-notebook/base"), "damaged").unwrap();
    assert_has(&prepared(&repo, &[("refs/heads/x", &one)]).fails(3), &[DAMAGED]);
}

/// A new Notebook has nothing in it, so what earlier hooks found does not count any more, and everything is verified
/// once more. The reason for that is told.
#[test]
fn the_user_is_told_that_the_notebook_was_damaged() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    for file in ["log", "base"] {
        let one = repo.commit(file, "one\n");
        for _ in 0..2 {
            prepared(&repo, &[("refs/heads/x", &one)]).ok();
        }
        let path = repo.join(".git/bolt-notebook").join(file);
        let mut raw = fs::read(&path).unwrap_or_else(|_| vec![0; 10_000]);
        raw[8] ^= 1;
        fs::write(&path, raw).unwrap();
        let said = prepared(&repo, &[("refs/heads/x", &one)]);
        assert_has(&said.err, &["git-bolt: warning: Notebook ", " and a new one was begun\n"]);
        assert_eq!(said.err.lines().count(), 1, "{}", said.err);
        said.ok();
        assert!(repo.is_recorded(ObjKind::Commit, &one, repo.digest(&one).bytes));
    }
}
