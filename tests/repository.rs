//! Which repository, which Git, which ref and which objects are looked at.

mod support;
use git_bolt::digest::{Format, Scope};
use std::fs;
use support::*;

/// The repository is that of the current directory, whatever the environment says. Only a hook goes by
/// `GIT_DIR`, since Git sets it (`tests/stamping.rs`).
#[test]
fn the_environment_leads_to_no_other_repository() {
    let sandbox = Sandbox::new();
    let (here, other) = (sandbox.repo("here"), sandbox.repo("other"));
    let commit = here.commit("a.txt", "one\n");
    other.commit("a.txt", "two\n");
    let empty = sandbox.root.join("empty");
    fs::create_dir(&empty).unwrap();
    let shallow = sandbox.root.join("shallow");
    fs::write(&shallow, format!("{commit}\n")).unwrap();
    for (name, value) in [
        ("GIT_DIR", other.join(".git")),
        ("GIT_COMMON_DIR", other.join(".git")),
        ("GIT_WORK_TREE", other.dir.clone()),
        ("GIT_OBJECT_DIRECTORY", empty.clone()),
        ("GIT_INDEX_FILE", empty.clone()),
        ("GIT_CONFIG", empty.clone()),
        ("GIT_EXEC_PATH", empty.clone()),
        ("GIT_SHALLOW_FILE", shallow.clone()),
        ("GIT_GRAFT_FILE", shallow),
    ] {
        let bolt = |args: &[&str]| Said::by(here.command(BOLT).env(name, &value).args(args)).ok();
        assert_eq!(bolt(&["id"]), here.digest("HEAD").text(), "{name}");
        assert_has(&bolt(&["verify"]), &["1; with a digest: 0", "1 commit, 1 directory, 1 file"]);
        assert_has(&bolt(&["status"]), &[&format!("HEAD is {}", &commit[..7])]);
    }
    assert!(!other.join(".git/bolt-notebook").exists());
}

/// What Git shows in place of an object is not that object.
#[test]
fn replaced_objects_and_grafts_do_not_count() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let one = repo.commit("a.txt", "one\n");
    let two = repo.commit("a.txt", "two\n");
    let digest = repo.bolt(&["id"]).ok();
    repo.git(&["replace", &two, &repo.git(&["commit-tree", &format!("{one}^{{tree}}"), "-p", &one, "-m", "another"])]);
    repo.git(&["replace", &repo.id(&format!("{one}:a.txt")), &repo.id(&format!("{two}:a.txt"))]);
    fs::create_dir_all(repo.join(".git/info")).unwrap();
    fs::write(repo.join(".git/info/grafts"), format!("{two}\n")).unwrap();
    assert_eq!(repo.bolt(&["id"]).ok(), digest);
    // The replacements are refs like any other, so what they lead to is verified too.
    assert_has(&repo.bolt(&["verify"]).ok(), &["refs:       3; ", "3 commits, 2 directories, 2 files"]);
}

#[cfg(unix)]
#[test]
fn the_git_that_is_used_is_the_one_that_the_user_runs() {
    let sandbox = Sandbox::new();
    sandbox.repo("repo").commit("a.txt", "one\n");
    let real = git_program();
    let git = |dir: &str| script(&sandbox.root.join(dir).join("git"), &format!("exec '{}' \"$@\"", real.display()));
    let (core, bin) = (git("libexec/git-core"), git("bin"));
    git("repo/relative");
    fs::create_dir_all(sandbox.root.join("sources/git")).unwrap();
    // `git bolt` puts the directory of Git's own programs in front of `PATH`.
    let path = |dirs: &[&str]| std::env::join_paths(dirs.iter().map(|dir| if *dir == "relative" { dir.into() } else { sandbox.root.join(dir) })).unwrap();
    let doctor = |name: &str, value: &std::ffi::OsStr| {
        let repo = sandbox.at("repo");
        Said::by(repo.command(BOLT).env_remove("GIT_BOLT_REAL_GIT").env(name, value).arg("doctor"))
    };
    assert_has(&doctor("PATH", &path(&["relative", "sources", "libexec/git-core", "bin"])).out, &[&format!("({}, git version", bin.display())]);
    assert_has(&doctor("PATH", &path(&["relative", "libexec/git-core"])).out, &[&format!("({}, git version", core.display())]);
    assert_has(&doctor("GIT_BOLT_REAL_GIT", core.as_ref()).out, &[&format!("({}, git version", core.display())]);
    for wrong in ["relative/git", "/nonexistent/git", sandbox.root.join("repo/a.txt").to_str().unwrap()] {
        let said = doctor("GIT_BOLT_REAL_GIT", wrong.as_ref());
        assert_has(&said.out, &["FAIL Git was not found (GIT_BOLT_REAL_GIT=", "     Install Git 2.54+"]);
        said.fails(1);
    }
    // One that does not know what git-bolt needs. This is what 2.30 prints.
    let old = script(
        &sandbox.root.join("git-2.30"),
        &format!("case \"$*\" in *--path-format=absolute*) echo --path-format=absolute;; esac\nexec '{}' \"$@\"", real.display()),
    );
    let said = Said::by(sandbox.at("repo").command(BOLT).env("GIT_BOLT_REAL_GIT", &old).arg("verify")).fails(1);
    assert_has(&said, &["is too old: git-bolt needs Git 2.36 or newer"]);
}

/// Git 2.30 is caught by the test above. One from 2.31 to 2.35 opens the repository, and then has no such command.
#[cfg(unix)]
#[test]
fn a_git_that_cannot_hand_out_objects_is_too_old() {
    let sandbox = Sandbox::new();
    sandbox.repo("repo").commit("a.txt", "one\n");
    let text = format!("case \"$*\" in *'cat-file --batch-command'*) echo usage >&2; exit 129;; esac\nexec '{}' \"$@\"", git_program().display());
    let old = script(&sandbox.root.join("git-2.35"), &text);
    let said = Said::by(sandbox.at("repo").command(BOLT).env("GIT_BOLT_REAL_GIT", &old).arg("verify")).fails(1);
    assert_has(&said, &["ended too early (git-bolt needs Git 2.36 or newer)"]);
}

/// Where a command is typed, and what the path of the repository is.
#[test]
fn a_repository_is_found_from_every_place_in_it() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("dir/a.txt", "one\n");
    repo.write(".bolt/pins.lock", "no lockfile\n");
    for dir in [".", "dir", ".git", ".git/refs"] {
        let said = Said::by(repo.command(BOLT).current_dir(repo.join(dir)).arg("verify")).fails(1);
        assert_has(&said, &["pins.lock:1: the first line has to be "]);
    }
    #[cfg(unix)]
    {
        let odd = sandbox.repo("with \"quotes\" and\ttabs");
        odd.commit("a.txt", "one\n");
        odd.bolt(&["verify"]).ok();
        let odd = sandbox.repo("two\nlines");
        assert_has(&odd.bolt(&["verify"]).fails(1), &["git-bolt cannot use a repository whose path has a line break in it"]);
    }
}

/// Commits, directories and tags are read into memory whole.
#[test]
fn a_commit_that_is_too_large_is_refused() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let raw = repo.raw(&repo.id("HEAD")) + &"x".repeat(64 << 20);
    let large = repo.write_object("commit", raw.as_bytes());
    assert_has(&repo.bolt(&["check", &large]).fails(1), &[&format!("commit {large} has {} bytes; the limit is 67108864", raw.len())]);
}

/// Git has rules for a name that fits several refs. Here it has to fit one, since what is stated in the
/// name of a ref is about that ref.
#[test]
fn a_revision_is_one_ref_or_none() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let one = repo.commit("a.txt", "one\n");
    repo.commit("a.txt", "two\n");
    repo.git(&["update-ref", "refs/heads/same", &one]);
    repo.git(&["update-ref", "refs/tags/same", "HEAD"]);
    repo.git(&["config", "core.warnAmbiguousRefs", "false"]);
    for args in [&["check", "same"][..], &["id", "same"], &["tag", "v1", "same", "--unsigned"]] {
        assert_has(&repo.bolt(args).fails(1), &["revision \"same\" is ambiguous (matches multiple refs)"]);
    }
    assert_eq!(repo.bolt(&["id", "refs/heads/same"]).ok(), repo.digest(&one).text());

    // A name with a wrong digest in it, however it is written, also with a `-` at its start.
    let wrong = format!("-v1+b3-{}", &wrong_digest()[3..]);
    repo.git(&["update-ref", &format!("refs/tags/{wrong}"), "HEAD"]);
    for name in [format!("refs/tags/{wrong}"), format!("tags/{wrong}")] {
        assert_has(&repo.bolt(&["check", &name]).fails(2), &[STATED, "its name: "]);
    }
    for args in [["check", "--", &wrong], ["id", "--", &wrong]] {
        assert_has(&repo.bolt(&args).fails(2), &[STATED, "its name: "]);
    }
    // A whole ID is that of an object, and never the name of a ref.
    repo.git(&["update-ref", &format!("refs/tags/{one}"), "HEAD"]);
    assert_eq!(repo.bolt(&["id", &one]).ok(), repo.digest(&one).text());
    let tag = repo.bolt(&["tag", "v3", &one, "--unsigned"]).ok();
    let tag = repo.id(&format!("refs/tags/{tag}"));
    repo.git(&["update-ref", &format!("refs/tags/{tag}"), "HEAD"]);
    assert_has(&repo.bolt(&["check", &tag]).ok(), &[&format!("commit {one} ("), "compared:   Bolt-Tree, Bolt-Commit: right"]);
    for nothing in ["", "nothing", "HEAD~9", "HEAD:a.txt", "HEAD^{tree}", "--all"] {
        repo.bolt(&["check", "--", nothing]).fails(1);
    }
    assert_has(&repo.bolt(&["check", "nothing"]).fails(1), &["cannot resolve revision \"nothing\""]);
}

/// Otherwise a list of refs that could not be made would be an empty one, and nothing in it would be wrong.
#[cfg(unix)]
#[test]
fn a_command_of_git_that_fails_is_an_error() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    for (what, args) in [
        ("for-each-ref", &["verify"][..]),
        ("symbolic-ref", &["verify"]),
        ("config", &["verify"]),
        ("check-ref-format", &["tag", "v1", "--unsigned"]),
        ("tag", &["tag", "v1", "--unsigned"]),
    ] {
        let text = format!("case \" $* \" in *' {what} '*) echo 'fatal: out of order' >&2; exit 128;; esac\nexec '{}' \"$@\"", git_program().display());
        let git = script(&sandbox.root.join("git"), &text);
        let said = Said::by(repo.command(BOLT).env("GIT_BOLT_REAL_GIT", git).args(args)).fails(1);
        assert_has(&said, &[if what == "check-ref-format" { "invalid name for a new tag" } else { "out of order" }]);
    }
    // And one in the configuration of the user keeps Git from doing anything.
    fs::write(sandbox.home().join(".gitconfig"), "[broken").unwrap();
    let doctor = repo.bolt(&["doctor"]);
    assert_has(&doctor.out, &["FAIL The configuration of the hooks cannot be read ("]);
    doctor.fails(1);
}

#[test]
fn verify_looks_at_everything_that_is_in_use() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    // Nothing is there yet.
    assert_has(&repo.bolt(&["verify"]).ok(), &["refs:       0; with a digest: 0", "0 commits, 0 directories, 0 files"]);
    let head = repo.commit("a.txt", "one\n");
    repo.git(&["tag", &format!("v1+b3-{}", repo.digest("HEAD").text())]);
    repo.git(&["update-ref", "refs/heads/stamped", &repo.stamped("HEAD")]);
    repo.git(&["update-ref", "refs/tags/tree", "HEAD^{tree}"]);
    repo.git(&["update-ref", "refs/tags/file", &repo.write_object("blob", b"only a tag leads here\n")]);
    let said = repo.bolt(&["verify"]).ok();
    assert_has(&said, &["refs:       5; with a digest: 1, on a commit with a complete stamp: 1", "2 commits, 1 directory, 2 files"]);
    assert_has(&said, &["signatures: not checked (--verify-sig)", "actions:    not verified, because there is no .bolt/pins.lock and no .bolt/policy"]);
    assert!(!said.contains("note:"), "{said}");
    // Only where nothing at all states a digest, there is a note.
    repo.git(&["branch", "-D", "stamped"]);
    assert!(!repo.bolt(&["verify"]).ok().contains("note:"), "there is a tag");
    repo.git(&["tag", "-d", &format!("v1+b3-{}", repo.digest("HEAD").text())]);
    let note = "\nnote: no tag, stamp or lockfile states a digest here, so this was only compared with what git-bolt saw here before.";
    assert_has(&repo.bolt(&["verify"]).ok(), &[note]);
    repo.git(&["update-ref", "refs/heads/stamped", &repo.stamped("HEAD")]);
    assert!(!repo.bolt(&["verify"]).ok().contains("note:"), "there is a stamp");
    let above = repo.git(&["commit-tree", "HEAD^{tree}", "-p", "stamped", "-m", "above"]);
    repo.git(&["update-ref", "refs/heads/stamped", &above]);
    let said = repo.bolt(&["verify"]).ok();
    assert!(said.contains("on a commit with a complete stamp: 0") && !said.contains("note:"), "there is one further back: {said}");
    repo.git(&["branch", "-D", "stamped"]);
    repo.write(".bolt/pins.lock", "# git-bolt-pins-v5\n");
    assert!(!repo.bolt(&["verify"]).ok().contains("note:"), "there is a lockfile");
    fs::remove_dir_all(repo.join(".bolt")).unwrap();

    // No ref leads to these: a commit that is checked out by itself, and one that was only fetched.
    let forged = repo.forged("HEAD");
    repo.git(&["checkout", "-q", "--detach", &forged]);
    assert_has(&repo.bolt(&["verify"]).fails(2), &[STATED, "ref HEAD: "]);
    repo.git(&["checkout", "-q", "main"]);
    repo.bolt(&["verify"]).ok();
    fs::write(repo.join(".git/FETCH_HEAD"), format!("{head}\t\tbranch 'x' of y\n{forged}\tnot-for-merge\tbranch 'x' of y\n")).unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(2), &[STATED, "ref refs/heads/x in FETCH_HEAD: "]);
    // One that was deleted since is not asked for.
    fs::write(repo.join(".git/FETCH_HEAD"), format!("{}\t\tbranch 'x' of y\n", "5".repeat(40))).unwrap();
    repo.bolt(&["verify"]).ok();

    // A linked worktree has the same Notebook.
    repo.git(&["worktree", "add", "-q", "--detach", "../worktree"]);
    let worktree = sandbox.at("worktree");
    worktree.commit("b.txt", "two\n");
    assert_has(&worktree.bolt(&["verify"]).ok(), &["refs:       4; ", "3 files; new in the Notebook: 3"]);
    assert_has(&worktree.bolt(&["verify"]).ok(), &["; new in the Notebook: 0"]);

    // A ref that leads to nothing.
    fs::write(repo.join(".git/refs/heads/broken"), format!("{}\n", "6".repeat(40))).unwrap();
    let said = repo.bolt(&["verify"]).fails(1);
    assert!(said.contains("6666666666") && !said.contains("partial clone"), "{said}");
    // One that Git cannot read, and leaves out wherever it lists them.
    for content in ["", "garbage\n"] {
        fs::write(repo.join(".git/refs/heads/broken"), content).unwrap();
        assert!(!repo.refs().contains("broken"));
        assert_has(&repo.bolt(&["verify"]).fails(1), &["Git cannot read the ref refs/heads/broken, so nobody knows what it leads to"]);
    }
    fs::remove_file(repo.join(".git/refs/heads/broken")).unwrap();
    // A symbolic ref to nothing does no harm. After the main branch of a remote was renamed, there is one.
    repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone"]);
    repo.bolt(&["verify"]).ok();
}

/// An object that is not here cannot be verified, and is not fetched on the quiet. Some Gits before 2.45 cannot
/// leave that, and get what is missing.
#[test]
fn a_partial_clone_is_told_what_is_missing() {
    let sandbox = Sandbox::new();
    let source = sandbox.repo("source");
    source.commit("a.txt", "one\n");
    source.git(&["config", "uploadpack.allowFilter", "true"]);
    let url = format!("file://{}", source.display());
    sandbox.git(&sandbox.root, &["clone", "-q", "--no-checkout", "--filter=blob:none", &url, "clone"]).ok();
    let clone = sandbox.at("clone");
    let file = source.id("HEAD:a.txt");
    if Said::by(clone.command(git_program()).env("GIT_NO_LAZY_FETCH", "1").args(["cat-file", "-e", &file])).code == Some(0) {
        assert!(!runs_configured_hooks(), "this Git is not that old");
        clone.bolt(&["verify"]).ok();
        return;
    }
    for args in [&["verify"][..], &["check"], &["id", "--tree"]] {
        assert_has(&clone.bolt(args).fails(1), &[&format!("missing git object {file} (this is a partial clone, and `git bolt help disable` says how")]);
    }
    if runs_configured_hooks() {
        // What the help says works, for a new clone and for one that is there.
        sandbox.bolt(&sandbox.root, &["enable"]).ok();
        source.commit("a.txt", "two\n");
        assert_has(&sandbox.git(&sandbox.root, &["clone", "-q", "--filter=blob:none", &url, "refused"]).is_refused(), &["`git bolt help disable`"]);
        assert_has(&clone.try_git(&["fetch", "-q"]).is_refused(), &["`git bolt help disable`"]);
        let help = clone.bolt(&["help", "disable"]).ok();
        let command = help.lines().find_map(|line| line.strip_prefix("  git clone ")?.strip_suffix(" <address>")).unwrap();
        sandbox.git(&sandbox.root, &[&["clone", "-q"], &command.split(' ').collect::<Vec<_>>()[..], &[&url, "new"]].concat()).ok();
        assert_has(&sandbox.at("new").bolt(&["status"]).ok(), &["hooks:      off in this repository ("]);
        clone.bolt(&["disable", "--local"]).ok();
        clone.git(&["fetch", "-q"]);
        clone.bolt(&["enable", "--local"]).ok();
    }
    // Only what is missing is said to be missing. This Git answers about another object.
    #[cfg(unix)]
    {
        let answer = format!("case \" $* \" in *' cat-file --batch-command '*) read -r _; echo '{} blob 4'; exit;; esac", "1".repeat(40));
        let odd = script(&sandbox.root.join("odd-git"), &format!("{answer}\nexec '{}' \"$@\"", git_program().display()));
        let said = Said::by(clone.command(BOLT).env("GIT_BOLT_REAL_GIT", odd).arg("check")).fails(1);
        assert!(said.contains("cat-file oid mismatch: expected ") && !said.contains("missing git object"), "{said}");
    }
    // With all files, it is a repository like any other.
    clone.git(&["-c", "hook.bolt-reference-transaction.enabled=false", "fetch", "-q", "--refetch", "--no-filter"]);
    clone.bolt(&["verify"]).ok();
}

/// The limit in `SPEC.md` §9 counts the directory of the commit too. The tests in `src/` have a lower one.
#[test]
fn there_can_be_4096_directories_within_one_another() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    for (depth, is_right) in [(4096, true), (4097, false)] {
        let path = "d/".repeat(depth - 1) + "file";
        let stream = format!("commit refs/heads/x{depth}\ncommitter T <t@example.org> 1700000000 +0000\ndata 2\nx\nM 100644 inline {path}\ndata 2\nx\n\n");
        Said::by_with_input(repo.command(git_program()).args(["fast-import", "--quiet"]), stream.as_bytes()).ok();
        let said = repo.bolt(&["check", &format!("x{depth}")]);
        if is_right {
            said.ok();
        } else {
            assert_has(&said.fails(1), &["there are more than 4096 directories within one another"]);
        }
    }
}

/// What `git bolt check` and `id` compute is the same in every way to ask.
#[test]
fn check_compares_each_digest_that_is_expected() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let commit = repo.commit("a.txt", "two\n");
    let digest = repo.digest("HEAD");
    let old = [Format::V3, Format::H1].map(|format| repo.digest_as("HEAD", Scope::Commit, format));
    let files = repo.digest_as("HEAD", Scope::Tree, Format::B31);
    assert_eq!([repo.bolt(&["id"]).ok(), repo.bolt(&["id", "--tree"]).ok()], [digest.text(), files.text()]);
    let forms: Vec<String> = [digest, old[0], old[1]].iter().flat_map(|digest| [digest.to_string(), digest.text()]).collect();
    for form in &forms {
        repo.bolt(&["check", "--expect", form]).ok();
        repo.bolt(&["check", "--expect", form, "--expect", &forms[0]]).ok();
        // Every one has to fit, in whatever order.
        for expected in [[form, &wrong_digest()], [&wrong_digest(), form]] {
            let said = repo.bolt(&["check", "--expect", expected[0], "--expect", expected[1]]).fails(2);
            assert_has(&said, &[STATED, &format!("commit {commit} should have {}, but has {digest}", wrong_digest())]);
        }
    }
    // The digest of the files is another one than that of the commit.
    repo.bolt(&["check", "--expect", &files.to_string()]).fails(2);
    for wrong in ["", "b3:", &digest.text()[1..], &digest.text().to_uppercase(), &format!("blake3:{}", digest.text()), &commit, &format!(" {digest}")] {
        assert_has(&repo.bolt(&["check", "--expect", wrong]).fails(1), &["--expect: ", "usage: git bolt check"]);
    }
}
