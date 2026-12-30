//! `git bolt verify checkout`: files checked out on disk against a verified commit.

mod support;
use std::fs;
use support::*;

#[test]
fn clean_checkout_and_subdir_and_sha256_and_worktree_verify() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        repo.commit("sub/file.txt", "hello world\n");
        let digest = repo.digest("HEAD").to_string();
        let out = repo.bolt(&["verify", "checkout"]).ok();
        assert_has(&out, &["git-bolt verify checkout: OK (HEAD, commit", &digest, "1 file, 1 directory"]);
        // Also works with explicit commit + --expect and from a subdirectory.
        let out = repo.bolt(&["verify", "checkout", "HEAD", "--expect", &digest]).ok();
        assert_has(&out, &["git-bolt verify checkout: OK"]);
        let sub_out = sandbox.bolt(&repo.join("sub"), &["verify", "checkout", "--expect", &digest]).ok();
        assert_has(&sub_out, &["git-bolt verify checkout: OK", "1 file, 1 directory"]);
        // Also works with a digest-bound tag name.
        let tag = repo.bolt(&["tag", "v1.0.0", "--lightweight"]).ok();
        repo.bolt(&["verify", "checkout", &tag]).ok();
        // Also works in a linked `git worktree` (where `.git` is a regular file, not a directory).
        let wt_path = sandbox.root.join(format!("wt-{format}"));
        repo.git(&["worktree", "add", "-q", "--detach", wt_path.to_str().unwrap(), "HEAD"]);
        assert!(wt_path.join(".git").is_file());
        let wt_out = sandbox.bolt(&wt_path, &["verify", "checkout", "--expect", &digest]).ok();
        assert_has(&wt_out, &["git-bolt verify checkout: OK", "1 file, 1 directory"]);
    }
}

#[test]
fn gitattributes_eol_crlf_divergence_is_caught_even_when_git_status_is_clean() {
    let sandbox = Sandbox::new();
    let origin = sandbox.repo("origin");
    // 27-byte LF file + .gitattributes forcing CRLF on checkout (exact scenario from #222).
    origin.write(".gitattributes", "*.txt eol=crlf\n");
    origin.write("hello.txt", "12345678901234567890123456\n");
    origin.git(&["add", "."]);
    origin.git(&["commit", "-q", "-m", "crlf"]);

    let clone_path = sandbox.root.join("clone");
    origin.git(&["clone", "-q", origin.dir.to_str().unwrap(), clone_path.to_str().unwrap()]);
    let clone = sandbox.at("clone");
    assert_eq!(fs::read(clone.join("hello.txt")).unwrap().len(), 28);
    assert_eq!(clone.git(&["status", "--porcelain"]), "", "Git itself reports a clean checkout");

    let err = clone.bolt(&["verify", "checkout"]).fails(1);
    assert_has(&err, &["hello.txt: content differs (28 bytes in checkout, 27 in commit)"]);
}

#[test]
fn modified_missing_extra_gitignored_and_nested_dotgit_entries_fail() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.write(".gitignore", "ignored.out\nignored_dir/\n");
    repo.write("a.txt", "alpha\n");
    repo.write("sub/b.txt", "bravo\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "init"]);
    repo.bolt(&["verify", "checkout"]).ok();

    // Same-size byte modification.
    repo.write("a.txt", "alphe\n");
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["a.txt: content differs (6 bytes)"]);
    repo.write("a.txt", "alpha\n");

    // Missing file and missing directory.
    fs::remove_file(repo.join("a.txt")).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["a.txt: missing file"]);
    repo.write("a.txt", "alpha\n");
    fs::remove_dir_all(repo.join("sub")).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["sub: missing directory"]);
    repo.write("sub/b.txt", "bravo\n");

    // Unexpected extra file, gitignored file, gitignored directory, and nested `.git` (even a gitfile pointing to ../.git!).
    repo.write("extra.txt", "nope\n");
    repo.write("ignored.out", "secret build artifact\n");
    repo.write("ignored_dir/x.bin", "hidden\n");
    repo.write("sub/.git", "gitdir: ../.git\n");
    let err = repo.bolt(&["verify", "checkout"]).fails(1);
    assert_has(
        &err,
        &[
            "extra.txt: unexpected regular file in checkout",
            "ignored.out: unexpected regular file in checkout",
            "ignored_dir: unexpected directory in checkout",
            "sub/.git: unexpected regular file in checkout",
        ],
    );
    // Clean up and confirm verification passes again.
    fs::remove_file(repo.join("extra.txt")).unwrap();
    fs::remove_file(repo.join("ignored.out")).unwrap();
    fs::remove_dir_all(repo.join("ignored_dir")).unwrap();
    fs::remove_file(repo.join("sub/.git")).unwrap();
    repo.bolt(&["verify", "checkout"]).ok();
}

#[cfg(unix)]
#[test]
fn unix_executable_bits_are_checked_in_both_directions() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.write("plain.txt", "plain\n");
    repo.write("run.sh", "#!/bin/sh\necho hi\n");
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "modes"]);
    repo.bolt(&["verify", "checkout"]).ok();

    // Executable file loses +x (both 0644 and 0655 where group/other execute remain without owner execute),
    // or gains a special bit (setuid/setgid/sticky).
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["run.sh: mode differs (commit is executable (100755), checkout permissions are 0644)"]);
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o655)).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["run.sh: mode differs (commit is executable (100755), checkout permissions are 0655)"]);
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o1755)).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["run.sh: mode differs (commit is executable (100755), checkout permissions are 1755)"]);
    fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();

    // Non-executable file gains +x (even group-only).
    fs::set_permissions(repo.join("plain.txt"), fs::Permissions::from_mode(0o654)).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["plain.txt: mode differs (commit is not executable (100644), checkout permissions are 0654)"]);
    fs::set_permissions(repo.join("plain.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    repo.bolt(&["verify", "checkout"]).ok();
}

#[cfg(unix)]
#[test]
fn dangling_symlinks_verify_and_fifos_never_hang() {
    use std::os::unix::fs::symlink;
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.write("real.txt", "ok\n");
    symlink("does/not/exist", repo.join("dangling")).unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "dangling"]);
    let out = repo.bolt(&["verify", "checkout"]).ok();
    assert_has(&out, &["1 file, 0 directories, 1 symbolic link"]);

    // Extra FIFO in checkout is reported without opening (no hang).
    let pipe = repo.join("extra.fifo");
    Said::by(repo.command("mkfifo").arg(&pipe)).ok();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["extra.fifo: unexpected special file in checkout"]);
    fs::remove_file(&pipe).unwrap();

    // Regular file replaced by a FIFO is reported without opening (no hang).
    fs::remove_file(repo.join("real.txt")).unwrap();
    Said::by(repo.command("mkfifo").arg(repo.join("real.txt"))).ok();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["real.txt: expected file, found special file"]);
    fs::remove_file(repo.join("real.txt")).unwrap();
    repo.write("real.txt", "ok\n");

    // On a case-sensitive filesystem, an extra `.GIT` directory alongside `.git` is rejected.
    if fs::create_dir(repo.join(".GIT")).is_ok() {
        assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &[".GIT: unexpected directory in checkout"]);
        fs::remove_dir(repo.join(".GIT")).unwrap();
    }
    repo.bolt(&["verify", "checkout"]).ok();
}

#[test]
fn empty_commit_checkout_verifies_and_rejects_extra_files() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.git(&["commit", "-q", "--allow-empty", "-m", "empty"]);
    let out = repo.bolt(&["verify", "checkout"]).ok();
    assert_has(&out, &["0 files, 0 directories"]);
    repo.write("stray.txt", "nope\n");
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["stray.txt: unexpected regular file in checkout"]);
}

#[cfg(unix)]
#[test]
fn symlinks_are_checked_by_target_and_never_followed() {
    use std::os::unix::fs::symlink;
    let sandbox = Sandbox::new();
    let outside = sandbox.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "inside\n").unwrap();

    let repo = sandbox.repo("repo");
    repo.write("dir/inside.txt", "inside\n");
    symlink("dir/inside.txt", repo.join("link")).unwrap();
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "symlink"]);
    let out = repo.bolt(&["verify", "checkout"]).ok();
    assert_has(&out, &["1 file, 1 directory, 1 symbolic link"]);

    // Wrong symlink target (even if pointing to a file with identical bytes!).
    fs::remove_file(repo.join("link")).unwrap();
    symlink(outside.join("secret.txt"), repo.join("link")).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["link: symbolic link target differs"]);

    // Symlink replaced by regular file (like `core.symlinks = false`).
    fs::remove_file(repo.join("link")).unwrap();
    repo.write("link", "dir/inside.txt");
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["link: expected symbolic link, found regular file"]);
    fs::remove_file(repo.join("link")).unwrap();
    symlink("dir/inside.txt", repo.join("link")).unwrap();

    // Regular file replaced by symlink pointing to identical bytes outside the checkout.
    fs::remove_file(repo.join("dir/inside.txt")).unwrap();
    symlink(outside.join("secret.txt"), repo.join("dir/inside.txt")).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["dir/inside.txt: expected file, found symbolic link"]);
    fs::remove_file(repo.join("dir/inside.txt")).unwrap();
    repo.write("dir/inside.txt", "inside\n");

    // Directory replaced by symlink pointing to a directory with identical files.
    let outside_dir = sandbox.root.join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("inside.txt"), "inside\n").unwrap();
    fs::remove_dir_all(repo.join("dir")).unwrap();
    symlink(&outside_dir, repo.join("dir")).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["dir: expected directory, found symbolic link"]);
    fs::remove_file(repo.join("dir")).unwrap();
    repo.write("dir/inside.txt", "inside\n");

    // Unexpected symlink pointing outside checkout is caught without descending.
    symlink(&outside_dir, repo.join("rogue-link")).unwrap();
    assert_has(&repo.bolt(&["verify", "checkout"]).fails(1), &["rogue-link: unexpected symbolic link in checkout"]);
    fs::remove_file(repo.join("rogue-link")).unwrap();
    repo.bolt(&["verify", "checkout"]).ok();
}

#[test]
fn submodules_are_reported_when_empty_and_refused_when_non_empty_unless_skipped() {
    let sandbox = Sandbox::new();
    let sub = sandbox.repo("sub");
    let sub_tip = sub.commit("lib.txt", "sub\n");

    let parent = sandbox.repo("parent");
    parent.commit("main.txt", "main\n");
    parent.git(&["-c", "protocol.file.allow=always", "submodule", "-q", "add", sub.dir.to_str().unwrap(), "libs/sub"]);
    parent.git(&["commit", "-q", "-m", "add submodule"]);

    // Checked-out (non-empty) submodule fails closed by default.
    let err = parent.bolt(&["verify", "checkout"]).fails(1);
    assert_has(&err, &["libs/sub: submodule", &sub_tip, "has files here that are not covered by this commit's digest"]);

    // With `--skip-submodules`, non-empty submodule is skipped and reported explicitly.
    let out = parent.bolt(&["verify", "checkout", "--skip-submodules"]).ok();
    assert_has(&out, &["NOT CHECKED libs/sub", &sub_tip, "skipped by --skip-submodules", "git-bolt verify checkout: OK"]);

    // Fresh clone without `--recurse-submodules`: empty submodule dir passes and is reported explicitly.
    let clone_path = sandbox.root.join("clone");
    parent.git(&["clone", "-q", parent.dir.to_str().unwrap(), clone_path.to_str().unwrap()]);
    let clone = sandbox.at("clone");
    let out = clone.bolt(&["verify", "checkout"]).ok();
    assert_has(&out, &["NOT CHECKED libs/sub", &sub_tip, "empty directory", "git-bolt verify checkout: OK"]);

    // Dropping a rogue file into an uninitialized submodule directory fails closed!
    clone.write("libs/sub/backdoor.sh", "evil\n");
    assert_has(&clone.bolt(&["verify", "checkout"]).fails(1), &["libs/sub: submodule", "has files here"]);

    // Replacing the submodule directory with a regular file fails even with `--skip-submodules`.
    fs::remove_dir_all(clone.join("libs/sub")).unwrap();
    clone.write("libs/sub", "not a dir\n");
    assert_has(&clone.bolt(&["verify", "checkout", "--skip-submodules"]).fails(1), &["libs/sub: expected submodule directory, found regular file"]);
}

#[test]
fn commit_checks_strict_shallow_bare_and_exit_codes_are_enforced() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("f.txt", "one\n");
    repo.commit("f.txt", "two\n");

    // Wrong `--expect` fails with exit code 2 (digest disagreement), strictly separate from exit 1 checkout mismatch.
    let err = repo.bolt(&["verify", "checkout", "--expect", &wrong_digest()]).fails(2);
    assert_has(&err, &[STATED]);

    // Forged digest in tag name fails with exit code 2.
    let forged = format!("v9+b3-{}", wrong_digest().strip_prefix("b3:").unwrap());
    repo.git(&["tag", &forged, "HEAD"]);
    assert_has(&repo.bolt(&["verify", "checkout", &forged]).fails(2), &[STATED]);

    // `--strict` fails on unstamped commit, succeeds on stamped commit (works on Git 2.36+ without hooks).
    assert_has(&repo.bolt(&["verify", "checkout", "--strict"]).fails(1), &["has no complete stamp"]);
    let stamped = repo.stamped("HEAD");
    repo.git(&["reset", "-q", "--hard", &stamped]);
    repo.bolt(&["verify", "checkout", "--strict"]).ok();

    // `--tree` and `--strict` cannot be combined.
    assert_has(&repo.bolt(&["verify", "checkout", "--tree", "--strict"]).fails(1), &["cannot be used together"]);

    // Non-commit revision (a blob) is refused with exit 1.
    let blob = repo.id("HEAD:f.txt");
    assert_has(&repo.bolt(&["verify", "checkout", &blob]).fails(1), &["leads to a blob, not to a commit"]);

    // Shallow clone: `--tree` works (and checks `--expect <tree-digest>`), default mode notes incomplete history, `--no-shallow` fails.
    let tree_digest = repo.bolt(&["id", "--tree"]).ok();
    let shallow_path = sandbox.root.join("shallow");
    let file_url = format!("file://{}", repo.dir.display().to_string().replace('\\', "/"));
    repo.git(&["clone", "-q", "--depth=1", &file_url, shallow_path.to_str().unwrap()]);
    let shallow = sandbox.at("shallow");
    let out = shallow.bolt(&["verify", "checkout", "--tree", "--expect", &tree_digest]).ok();
    assert_has(&out, &["git-bolt verify checkout: OK", "checkout:", &tree_digest, "history:  not checked (--tree)"]);
    let default_shallow = shallow.bolt(&["verify", "checkout"]).ok();
    assert_has(&default_shallow, &["git-bolt verify checkout: OK", "history:  incomplete (shallow clone"]);
    assert_has(&shallow.bolt(&["verify", "checkout", "--tree", "--expect", &wrong_digest()]).fails(2), &[STATED]);
    assert_has(&shallow.bolt(&["verify", "checkout", "--no-shallow"]).fails(1), &["missing"]);
    assert_has(&shallow.bolt(&["verify", "checkout", "--tree", "--no-shallow"]).fails(1), &["shallow clone"]);

    // Bare repository fails cleanly with exit 1 — including one literally named `.git`!
    let bare_path = sandbox.root.join("bare.git");
    repo.git(&["clone", "-q", "--bare", repo.dir.to_str().unwrap(), bare_path.to_str().unwrap()]);
    let bare = sandbox.at("bare.git");
    assert_has(&bare.bolt(&["verify", "checkout"]).fails(1), &["this repository has no checkout"]);
    let bare_dotgit = sandbox.root.join("bare-holder/.git");
    repo.git(&["clone", "-q", "--bare", repo.dir.to_str().unwrap(), bare_dotgit.to_str().unwrap()]);
    assert_has(&sandbox.bolt(&bare_dotgit, &["verify", "checkout"]).fails(1), &["this repository has no checkout"]);
}

#[test]
fn bare_repo_linked_worktree_core_worktree_sparse_file_and_duplicate_id_are_handled() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let first = repo.commit("f.txt", "first\n");
    let first_digest = repo.digest(&first).to_string();
    repo.commit("f.txt", "second\n");

    // 1. Linked worktree attached to a bare repository (on a different commit than bare HEAD) succeeds.
    let bare_path = sandbox.root.join("bare.git");
    repo.git(&["clone", "-q", "--bare", repo.dir.to_str().unwrap(), bare_path.to_str().unwrap()]);
    let bare = sandbox.at("bare.git");
    let wt_path = sandbox.root.join("bare-wt");
    bare.git(&["worktree", "add", "-q", "--detach", wt_path.to_str().unwrap(), &first]);
    let wt_out = sandbox.bolt(&wt_path, &["verify", "checkout", "--expect", &first_digest]).ok();
    assert_has(&wt_out, &["git-bolt verify checkout: OK", &first_digest]);

    // 2. Hardlinked `.GIT` alongside `.git` in a linked worktree is caught as unexpected on case-sensitive Unix.
    #[cfg(unix)]
    if fs::hard_link(wt_path.join(".git"), wt_path.join(".GIT")).is_ok() {
        assert_has(&sandbox.bolt(&wt_path, &["verify", "checkout"]).fails(1), &[".GIT: unexpected regular file in checkout"]);
        fs::remove_file(wt_path.join(".GIT")).unwrap();
    }

    // 3. `core.worktree` redirection to a pristine sibling checkout is refused (cannot bypass tampered cwd).
    let pristine = sandbox.root.join("pristine");
    repo.git(&["clone", "-q", repo.dir.to_str().unwrap(), pristine.to_str().unwrap()]);
    let tampered = sandbox.clone_of(repo.dir.to_str().unwrap(), "tampered");
    tampered.write("f.txt", "tampered!\n");
    tampered.git(&["config", "core.worktree", pristine.to_str().unwrap()]);
    assert_has(&tampered.bolt(&["verify", "checkout"]).fails(1), &["core.worktree is set"]);

    // 4. Huge sparse file (1 GiB) replacing a small tracked file fails immediately without reading gigabytes.
    let sparse_repo = sandbox.repo("sparse");
    sparse_repo.commit("tiny.txt", "tiny\n");
    let f = fs::OpenOptions::new().write(true).truncate(true).open(sparse_repo.join("tiny.txt")).unwrap();
    f.set_len(1 << 30).unwrap();
    drop(f);
    assert_has(&sparse_repo.bolt(&["verify", "checkout"]).fails(1), &["tiny.txt: content differs (1073741824 bytes in checkout, 5 in commit)"]);

    // 5. Unequal duplicate objects under one Git ID fail with exit code 2 (not 0 or 1).
    let dup = sandbox.repo("dup");
    dup.commit("f.txt", "good\n");
    let good = dup.id("HEAD:f.txt");
    dup.git(&["repack", "-adq"]);
    let evil = dup.write_object("blob", b"evil\n");
    let evil_loose = dup.join(".git/objects").join(&evil[..2]).join(&evil[2..]);
    let target_dir = dup.join(".git/objects").join(&good[..2]);
    fs::create_dir_all(&target_dir).unwrap();
    fs::rename(&evil_loose, target_dir.join(&good[2..])).unwrap();
    assert_has(&dup.bolt(&["verify", "checkout"]).fails(2), &["ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN"]);
}
