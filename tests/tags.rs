//! `git bolt tag` and `git bolt verify tag`. `tests/hooks.rs` has what a tag may state.

mod support;
use git_bolt::digest::{Digest, Format, Scope};
use support::*;

/// A repository with one commit, its digest and that of its files.
fn new<'a>(sandbox: &'a Sandbox, name: &str, format: &str) -> (Repo<'a>, Digest, Digest) {
    let repo = sandbox.repo_in(name, format);
    repo.commit("a.txt", "one\n");
    let (digest, files) = (repo.digest("HEAD"), repo.digest_as("HEAD", Scope::Tree, Format::B31));
    (repo, digest, files)
}

fn annotate(repo: &Repo<'_>, name: &str, message: &str) {
    repo.git(&["tag", "-f", "-a", name, "-m", message]);
}

#[test]
fn a_new_tag_states_the_digests_of_its_commit() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let (repo, digest, files) = new(&sandbox, format, format);
        let commit = repo.id("HEAD");
        // Settings that would sign it all the same.
        repo.git(&["config", "tag.gpgSign", "true"]);
        repo.git(&["config", "tag.forceSignAnnotated", "true"]);
        let tag = |args: &[&str]| repo.bolt(&[&["tag"], args].concat());
        let (text, lines) = (digest.text(), format!("Bolt-Tree: {files}\nBolt-Commit: {digest}\n"));
        let raw = |name: &str, message: &str| {
            format!("object {commit}\ntype commit\ntag {name}\ntagger A U Thor <a@example.org> 1767323045 +0000\n\n{message}\n\n{lines}")
        };

        assert_eq!(tag(&["v1", "--unsigned", "-m", "# Release 1\n\n- one\n\n"]).ok(), "v1");
        assert_eq!(repo.raw(&repo.id("refs/tags/v1")), raw("v1", "# Release 1\n\n- one"));
        assert_eq!(tag(&["v0", "--unsigned", "-m", ""]).ok(), "v0");
        assert_eq!(repo.raw(&repo.id("refs/tags/v0")), raw("v0", "").replacen("\n\n\n\n", "\n\n", 1));
        repo.git(&["tag", "-d", "v0"]);
        // The name with the digest is the same in all three ways to get one, and `--format` makes no tag.
        let name = format!("v2+b3-{text}");
        assert_eq!(tag(&["v2", "HEAD", "--format"]).ok(), name);
        assert_eq!(repo.git(&["tag"]), "v1");
        assert_eq!(tag(&["v2", "--unsigned", "--digest-name"]).ok(), name);
        assert_eq!(repo.raw(&repo.id(&format!("refs/tags/{name}"))), raw(&name, "v2"));
        let light = format!("release/3+b3-{text}");
        for _ in 0..2 {
            assert_eq!(tag(&["release/3", "v1", "--lightweight"]).ok(), light, "and it does not matter if it is there");
        }
        assert_eq!(repo.id(&format!("refs/tags/{light}")), commit);
        assert_has(&tag(&["v2", "--lightweight"]).fails(1), &["already exists, and is not a lightweight tag on "]);
        assert_has(&tag(&["v1", "--unsigned"]).fails(1), &["git tag failed: ", "already exists"]);

        // The commit is what it was, and Git finds nothing wrong either.
        assert_eq!(repo.id("HEAD"), commit);
        repo.git(&["fsck", "--strict"]);
        for name in ["v1", &name, "refs/tags/v1"] {
            let said = repo.bolt(&["verify", "tag", name, "--no-verify-sig", "--no-shallow"]).ok();
            assert_eq!(
                said,
                format!("OK: tag {}\n  commit: {commit}\n  digest: {digest}, as the tag says\n  signature: not checked", name.replace("refs/tags/", ""))
            );
        }
        repo.bolt(&["verify", "tag", &light, "--no-verify-sig"]).ok();
        assert_has(&repo.bolt(&["verify"]).ok(), &["4; with a digest: 3"]);
    }
}

#[test]
fn a_stamp_can_be_asked_for() {
    let sandbox = Sandbox::new();
    let (repo, ..) = new(&sandbox, "repo", "sha1");
    let ways = [&["--unsigned"][..], &["--format"], &["--lightweight"]];
    for way in ways {
        let args = [&["tag", "v1", "HEAD", "--strict"], way].concat();
        assert_has(&repo.bolt(&args).fails(1), &["has no complete stamp"]);
    }
    assert_eq!(repo.git(&["tag"]), "");
    repo.bolt(&["tag", "plain", "--unsigned"]).ok();
    let stamped = repo.stamped("HEAD");
    for way in ways {
        repo.bolt(&[&["tag", "v1", &stamped, "--strict"], way].concat()).ok();
    }
    repo.bolt(&["verify", "tag", "v1", "--no-verify-sig", "--strict"]).ok();
    assert_has(&repo.bolt(&["verify", "tag", "plain", "--no-verify-sig", "--strict"]).fails(1), &["tag plain: commit ", "has no complete stamp"]);
}

/// Once others have it, a tag cannot be taken back. So nothing is made that would not be found right.
#[test]
fn a_name_or_a_message_that_would_not_do_makes_no_tag() {
    let sandbox = Sandbox::new();
    let (repo, digest, _) = new(&sandbox, "repo", "sha1");
    let with_digest = format!("v1+b3-{}", digest.text());
    for name in [
        "",
        "-v1",
        "/v1",
        "v1/",
        "v1.",
        "v1.lock",
        "a//b",
        "a..b",
        "a@{b}",
        "v1 0",
        "v1\n0",
        "v1~1",
        "v1^1",
        "v1:2",
        "v1*2",
        "v1?2",
        "v1[2",
        "v1\\2",
        "dir/.hidden",
        "refs/tags/v1",
        "v1+blake3-deadbeef",
        "v1+b3-",
        "v1+B3-rc1",
        &with_digest,
    ] {
        for way in ["--unsigned", "--format", "--lightweight"] {
            let said = repo.bolt(&["tag", way, "--", name]).fails(1);
            assert_has(&said, &["invalid name for a new tag, or for what stands in front of its digest: "]);
        }
    }
    for message in ["Bolt-Tree: x", "one\n\nBolt-Commit: b3:x", "one\n-----BEGIN SSH SIGNATURE-----", "one\n-----BEGIN PGP SIGNATURE-----\n"] {
        assert_has(&repo.bolt(&["tag", "v1", "--unsigned", "-m", message]).fails(1), &["the message must not have a "]);
    }
    for args in [&["--lightweight", "-m", "x"][..], &["--lightweight", "--unsigned"], &["--format", "--digest-name"], &["--format", "--lightweight"]] {
        assert_has(&repo.bolt(&[&["tag", "v1"], args].concat()).fails(1), &["usage: git bolt tag"]);
    }
    assert_eq!(repo.git(&["tag"]), "");
    // No key is there to sign with. All that Git says is on one line.
    let said = repo.bolt(&["tag", "v1", "-m", "one"]).fails(1);
    assert_has(&said, &["git-bolt: error: git tag failed: ", "\nHint: configure SSH/GPG signing in Git, or pass `--unsigned` for an unsigned tag.\n"]);
    assert_eq!((said.lines().count(), repo.git(&["tag"])), (2, String::new()), "{said}");
}

/// Git writes the tag, and could change its message, for example because of a setting that is new.
#[cfg(unix)]
#[test]
fn a_tag_that_is_not_as_it_was_to_be_is_an_error() {
    let sandbox = Sandbox::new();
    let (repo, ..) = new(&sandbox, "repo", "sha1");
    for line in ["Bolt-Tree", "Bolt-Commit"] {
        let text = format!("case \" $* \" in *' tag '*) grep -v {line} | '{0}' \"$@\"; exit;; esac\nexec '{0}' \"$@\"", git_program().display());
        let git = script(&sandbox.root.join("git"), &text);
        let said = Said::by(repo.command(BOLT).env("GIT_BOLT_REAL_GIT", git).args(["tag", "v1", "--unsigned"])).fails(1);
        assert_has(&said, &["tag \"v1\" does not state the digests that it was to state. Do not publish it: `git tag -d` deletes it"]);
        repo.git(&["tag", "-d", "v1"]);
    }
}

/// Whatever a tag states is compared, in the format in which it is stated.
#[test]
fn verify_tag_compares_everything_that_the_tag_states() {
    let sandbox = Sandbox::new();
    let (repo, digest, files) = new(&sandbox, "repo", "sha1");
    let (wrong, old) = (wrong_digest(), repo.digest_as("HEAD", Scope::Commit, Format::H1));
    let old_files = repo.digest_as("HEAD", Scope::Tree, Format::V3);
    let verify = |name: &str, args: &[&str]| repo.bolt(&[&["verify", "tag", name, "--no-verify-sig"], args].concat());
    let named = format!("v1+b3-{}", digest.text());
    for (name, lines, result) in [
        ("v1", format!("Bolt-Commit: {digest}"), 0),
        ("v1", format!("Bolt-Commit: {old}"), 0),
        ("v1", format!("Bolt-Tree: {old_files}\nBolt-Commit: {digest}"), 0),
        ("v1", format!("Bolt-Commit: {wrong}"), 2),
        ("v1", format!("Bolt-Tree: {wrong}\nBolt-Commit: {digest}"), 2),
        ("v1", format!("Bolt-Tree: {files}\nBolt-Commit: {wrong}"), 2),
        ("v1", format!("Bolt-Commit: {digest}\n\nThe last lines are these."), 1),
        (&named, String::new(), 0),
        (&named, format!("Bolt-Commit: {old}"), 0),
        (&named, format!("Bolt-Commit: {wrong}"), 2),
        (&format!("v1+b3-{}", &wrong[3..]), format!("Bolt-Commit: {digest}"), 2),
        (&format!("v1+blake3-{}", old.text()), String::new(), 0),
        (&format!("v1+blake3-{}", "0".repeat(64)), String::new(), 2),
    ] {
        annotate(&repo, name, &format!("one\n\n{lines}"));
        let said = verify(name, &[]);
        assert_eq!(said.code, Some(result), "{name}, {lines}: {}{}", said.out, said.err);
        // The same tag is found right or wrong in every other way to look at it.
        for args in [&["check", name][..], &["verify"], &["id", name]] {
            let states_nothing = said.err.contains("states no digest");
            assert_eq!(repo.bolt(args).code, Some(if states_nothing { 0 } else { result }), "{name}, {lines}: {args:?}");
        }
        repo.git(&["tag", "-d", name]);
    }
    annotate(&repo, "only-files", &format!("one\n\nBolt-Tree: {files}"));
    assert_has(&verify("only-files", &[]).ok(), &["\n  files of commit: ", &format!("\n  digest: {files}, as the tag says")]);
    annotate(&repo, "nothing", "one");
    assert_has(&verify("nothing", &[]).fails(1), &["tag nothing states no digest, neither in its name nor in its message"]);
    assert_has(&verify("not-there", &[]).fails(1), &["there is no tag \"not-there\""]);
    assert_has(&verify("main", &[]).fails(1), &["there is no tag \"main\""]);
    assert_has(&verify("only-files", &["--tree", "--strict"]).fails(1), &["--tree and --strict cannot be used together"]);

    // One release cannot be shown as another, but a tag can have an odd name.
    repo.git(&["update-ref", "refs/tags/v9", "refs/tags/only-files"]);
    assert_has(&verify("v9", &[]).fails(1), &["tag rename mismatch: the tag object names \"only-files\""]);
    annotate(&repo, "refs/tags/odd", &format!("one\n\nBolt-Commit: {digest}"));
    assert_has(&verify("refs/tags/refs/tags/odd", &[]).ok(), &["OK: tag refs/tags/odd\n"]);
}

/// A continuous integration has a clone without history. The files of a release can be verified in it.
#[test]
fn the_files_of_a_release_are_verified_without_its_history() {
    let sandbox = Sandbox::new();
    let (source, ..) = new(&sandbox, "source", "sha1");
    source.commit("a.txt", "two\n");
    let (digest, files) = (source.digest("HEAD"), source.digest_as("HEAD", Scope::Tree, Format::B31));
    let named = format!("v2+b3-{}", digest.text());
    source.bolt(&["tag", "v1", "--unsigned"]).ok();
    let key = sandbox.ssh_key("key", "releases@example.org");
    source.sign_with(key.to_str().unwrap());
    source.bolt(&["tag", "v2", "--digest-name"]).ok();
    annotate(&source, "v4", &format!("one\n\nBolt-Commit: {digest}"));
    annotate(&source, "v5", &format!("one\n\nBolt-Tree: {}", wrong_digest()));
    sandbox.git(&sandbox.root, &["clone", "-q", "--depth=1", &format!("file://{}", source.display()), "clone"]).ok();
    let clone = sandbox.at("clone");
    clone.git(&["fetch", "-q", "--depth=1", "origin", "refs/tags/*:refs/tags/*"]);
    clone.sign_with(key.to_str().unwrap());
    let verify = |name: &str| clone.bolt(&["verify", "tag", name, "--no-verify-sig", "--tree"]);
    for said in [verify("v1"), clone.bolt(&["verify", "tag", &named, "--tree"])] {
        assert_has(&said.ok(), &[&format!("  files of commit: {}\n  digest: {files}, as the tag says", source.id("HEAD"))]);
    }
    assert_has(&clone.bolt(&["verify", "tag", "v1", "--no-verify-sig", "--tree", "--no-shallow"]).fails(1), &["this repository is a shallow clone"]);
    // Its history is missing, so nobody can say whether the other digest is right.
    for name in ["v1", &named] {
        assert_has(&clone.bolt(&["verify", "tag", name, "--no-verify-sig"]).fails(1), &["is missing (shallow clone)"]);
    }
    assert_eq!(clone.bolt(&["id", "--tree", "v1"]).ok(), files.text());
    // The digest in a name is about the history too. So here it is worth no more than the signature.
    assert_has(&verify(&named).fails(1), &["the digest in its name is about the history, which is not looked at. So its signature has to be checked"]);
    assert_has(&verify("v4").fails(1), &["it has no `Bolt-Tree:` line, so its files cannot be checked without the history"]);
    assert_has(&verify("v5").fails(2), &[STATED, "`Bolt-Tree:`: the files of commit "]);
}

/// Whose signature is good is up to Git, and to the keys that the user knows.
#[test]
fn a_tag_is_signed_and_its_signature_is_checked_unless_the_user_says_otherwise() {
    let sandbox = Sandbox::new();
    let (repo, digest, _) = new(&sandbox, "repo", "sha1");
    let key = sandbox.ssh_key("key", "releases@example.org");
    repo.sign_with(key.to_str().unwrap());
    let verify = |name: &str| repo.bolt(&["verify", "tag", name]);
    assert_eq!(repo.bolt(&["tag", "v1", "-m", "one"]).ok(), "v1");
    let named = repo.bolt(&["tag", "v2", "--digest-name", "--strict", &repo.stamped("HEAD")]).ok();
    for name in ["v1", &named] {
        assert_has(&verify(name).ok(), &[&format!("  digest: {digest}, as the tag says\n  signature: good, by releases@example.org")]);
        repo.git(&["verify-tag", name]);
    }
    repo.bolt(&["verify", "tag", &named, "--strict", "--no-shallow"]).ok();
    assert_has(&repo.bolt(&["verify", "--verify-sig"]).ok(), &["signatures: good on each tag that states a digest"]);

    // Not signed, only a name, signed by someone else, and signed when it was about something else.
    repo.bolt(&["tag", "unsigned", "--unsigned"]).ok();
    let light = repo.bolt(&["tag", "light", "--lightweight"]).ok();
    let other = sandbox.root.join("other");
    Said::by(repo.command("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&other)).ok();
    repo.git(&["config", "user.signingkey", other.to_str().unwrap()]);
    repo.bolt(&["tag", "stranger"]).ok();
    let changed = repo.write_object("tag", repo.raw(&repo.id("refs/tags/v1")).replace("\ntag v1\n", "\ntag changed\n").as_bytes());
    repo.git(&["update-ref", "refs/tags/changed", &changed]);
    for (name, why) in [
        ("unsigned", "it is not signed (`git bolt check` verifies its digests without that)"),
        (&light, "it is not signed"),
        ("stranger", "unauthorized signer (No principal matched)"),
        ("changed", "git verify-tag failed: "),
    ] {
        assert_has(&verify(name).fails(1), &[&format!("tag {name}: {why}")]);
        repo.bolt(&["verify", "tag", name, "--no-verify-sig"]).ok();
        assert_has(&repo.bolt(&["verify", "--verify-sig"]).fails(1), &[&format!("tag {name}: {why}")]);
        repo.git(&["tag", "-d", name]);
    }
    // One that states nothing is not asked for its signature, and a branch has none, whatever its name says.
    annotate(&repo, "nothing", "one");
    repo.git(&["branch", &format!("branch+b3-{}", digest.text())]);
    repo.bolt(&["verify", "--verify-sig"]).ok();
}

/// A signature covers what is in the tag itself. Of another tag that this one is on, that is only the Git ID, and
/// somebody could have two tags with that.
#[test]
fn a_signature_does_not_cover_what_another_tag_states() {
    let sandbox = Sandbox::new();
    let (repo, digest, files) = new(&sandbox, "repo", "sha1");
    repo.sign_with(sandbox.ssh_key("key", "releases@example.org").to_str().unwrap());
    let verify = |name: &str, args: &[&str]| repo.bolt(&[&["verify", "tag", name], args].concat());
    repo.bolt(&["tag", "inner", "--unsigned"]).ok();
    repo.git(&["tag", "-s", "outer", "inner", "-m", "Release"]);
    let why = "tag outer: its signature covers no digest: only another tag that it is on states one";
    for args in [&[][..], &["--tree"]] {
        assert_has(&verify("outer", args).fails(1), &[why]);
    }
    assert_has(&repo.bolt(&["verify", "--verify-sig"]).fails(1), &[why]);
    // Without its signature it is worth as much as the other one.
    assert_has(&verify("outer", &["--no-verify-sig"]).ok(), &[&format!("  digest: {digest}, as the tag says")]);
    // What it states itself counts, and what the other one states has to be right all the same.
    repo.git(&["tag", "-s", "-f", "outer", "inner", "-m", &format!("Release\n\nBolt-Tree: {files}")]);
    assert_has(&verify("outer", &[]).ok(), &["\n  files of commit: ", &format!("\n  digest: {files}, as the tag says\n  signature: good")]);
    let named = format!("v1+b3-{}", digest.text());
    repo.git(&["tag", "-s", &named, "inner", "-m", "Release"]);
    assert_has(&verify(&named, &[]).ok(), &[&format!("\n  digest: {digest}, as the tag says\n  signature: good")]);
    annotate(&repo, "wrong", &format!("one\n\nBolt-Commit: {}", wrong_digest()));
    repo.git(&["tag", "-s", "-f", "outer", "wrong", "-m", &format!("Release\n\nBolt-Tree: {files}")]);
    verify("outer", &[]).fails(2);

    // Nobody can show one release as another by putting a tag in front of it.
    repo.git(&["tag", "-s", "-f", "outer", "inner", "-m", "Release"]);
    repo.git(&["update-ref", "refs/tags/v2.0", "refs/tags/outer"]);
    for args in [&["verify", "tag", "v2.0"][..], &["check", "v2.0"]] {
        assert_has(&repo.bolt(args).fails(1), &["ref refs/tags/v2.0: tag rename mismatch: the tag object names \"outer\""]);
    }
}
