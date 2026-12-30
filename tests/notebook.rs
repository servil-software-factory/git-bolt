//! The Notebook of a repository, from the command line and through the hooks. `src/notebook.rs` tests the
//! files themselves: crashes, damage in each part, and the change from the log to a new base.

mod support;
use git_bolt::git::{GitOid, ObjKind, ObjectFormat};
use git_bolt::notebook::{Notebook, Record, Writer};
use std::fs;
use std::path::{Path, PathBuf};
use support::*;

#[test]
fn verify_records_a_repository_and_changes_nothing_else_in_it() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        let head = repo.commit("hello.txt", "hello\n");
        let book = repo.join(".git/bolt-notebook");
        let count = "1 commit, 1 directory, 1 file; ";

        assert_has(&repo.bolt(&["verify", "--read-only"]).ok(), &[count, "; not in the Notebook: 3"]);
        assert!(!book.exists() && !repo.join(".git/.bolt-notebook.lock").exists(), "--read-only writes nothing");
        assert_has(&repo.bolt(&["verify"]).ok(), &["git-bolt verify: OK", count, "; new in the Notebook: 3"]);
        let log = fs::read(book.join("log")).unwrap();
        assert_has(&repo.bolt(&["verify"]).ok(), &["1 file; new in the Notebook: 0"]);
        assert_eq!(fs::read(book.join("log")).unwrap(), log);
        assert_eq!(repo.id("HEAD"), head);
        assert!(fs::read_dir(sandbox.home()).unwrap().next().is_none(), "nothing is kept outside the repository");
    }
}

/// Another digest, or another kind, was recorded for an object: exit 2, from `verify` and from a hook, and
/// nothing is recorded. It is no proof of a collision, and nothing says so.
#[test]
fn an_object_that_is_not_what_was_recorded_is_an_alarm() {
    let sandbox = Sandbox::new();
    for (name, kind, expected) in [
        ("digest", ObjKind::Blob, format!(": the Notebook recorded {}, these bytes have b3:", wrong_digest())),
        ("kind", ObjKind::Tree, ": the Notebook recorded a tree, these bytes are a blob".to_owned()),
    ] {
        let repo = sandbox.repo(name);
        let head = repo.commit("hello.txt", "hello\n");
        let file = repo.id("HEAD:hello.txt");
        repo.record(kind, &file, [0; 32]);
        let log = repo.join(".git/bolt-notebook/log");
        let before = fs::read(&log).unwrap();
        let alarm = |said: String| {
            assert_has(&said, &[RECORDED, &file, &expected]);
            assert!(!said.to_lowercase().contains("collision"), "{said}");
            assert_eq!(fs::read(&log).unwrap(), before, "nothing is recorded");
        };
        alarm(repo.bolt(&["verify"]).fails(2));
        alarm(repo.bolt(&["verify", "--read-only"]).fails(2));
        if runs_configured_hooks() {
            repo.bolt(&["enable", "--local"]).ok();
            repo.write("second.txt", "more\n");
            repo.git(&["add", "."]);
            alarm(repo.try_git(&["commit", "-m", "second"]).is_refused());
            assert_eq!(repo.id("HEAD"), head, "the branch was not moved");
        }
    }
}

/// So many records that they are in `base`, of objects that are not in the repository.
fn fill_base(repo: &Repo<'_>) -> PathBuf {
    let other = |i: u32| {
        let mut oid = [i as u8; 20];
        oid[16..].copy_from_slice(&i.to_be_bytes());
        Record { oid: GitOid::Sha1(oid), kind: ObjKind::Blob, digest: [7; 32] }
    };
    let mut others: Vec<Record> = (0..5000).map(other).collect();
    others.sort_unstable();
    Writer::open(&repo.git_dir(), ObjectFormat::Sha1).unwrap().record(&others).unwrap();
    let base = Notebook::dir(&repo.git_dir()).join("base");
    assert!(base.exists());
    base
}

type Damage = fn(&Path);

fn damages() -> Vec<(&'static str, Damage)> {
    vec![
        ("emptied", |base| fs::write(base, b"").unwrap()),
        ("cut", |base| {
            let bytes = fs::read(base).unwrap();
            fs::write(base, &bytes[..bytes.len() - 20]).unwrap();
        }),
        ("newer", |base| {
            let mut bytes = fs::read(base).unwrap();
            bytes[4] += 1;
            fs::write(base, bytes).unwrap();
        }),
        // Every section, so that one that is asked for is among them.
        ("altered", |base| {
            let mut bytes = fs::read(base).unwrap();
            let end = bytes.len();
            (end - 5000 * 53..end).step_by(53).for_each(|at| bytes[at + 30] ^= 1);
            fs::write(base, bytes).unwrap();
        }),
        #[cfg(unix)]
        ("a directory", |base| {
            fs::remove_file(base).unwrap();
            fs::create_dir(base).unwrap();
        }),
    ]
}

/// A damaged Notebook fails closed with exit code 3 and is left untouched for inspection.
/// Removing `.git/bolt-notebook` and running `git bolt verify` rebuilds it cleanly.
#[test]
fn verify_and_hooks_fail_closed_on_a_damaged_notebook() {
    let sandbox = Sandbox::new();
    for (name, damage) in damages() {
        let repo = sandbox.repo(name);
        repo.commit("hello.txt", "hello\n");
        let base = fill_base(&repo);
        repo.bolt(&["verify"]).ok();
        assert_has(&repo.bolt(&["doctor"]).ok(), &["PASS The Notebook of this repository is not damaged (5003 objects, "]);

        damage(&base);
        let damaged = fs::read(&base).ok();
        let doctor = repo.bolt(&["doctor"]);
        assert_has(&doctor.out, &["FAIL The Notebook of this repository is damaged", "run `git bolt verify` to rebuild it"]);
        doctor.fails(3);
        let json = repo.bolt(&["doctor", "--json"]);
        assert_has(&json.out, &[r#""code":"notebook.integrity","level":"FAIL""#]);
        assert!(!json.out.contains(sandbox.root.to_str().unwrap()), "{}", json.out);
        assert_has(&repo.bolt(&["verify", "--read-only"]).fails(3), &[DAMAGED]);
        assert_eq!(fs::read(&base).ok(), damaged, "--read-only changes nothing");

        assert_has(&repo.bolt(&["verify"]).fails(3), &[DAMAGED]);
        assert_eq!(fs::read(&base).ok(), damaged, "{name}: damaged Notebook is left untouched");

        if runs_configured_hooks() {
            repo.bolt(&["enable", "--local"]).ok();
            repo.write("second.txt", "more\n");
            repo.git(&["add", "."]);
            let said = repo.try_git(&["commit", "-q", "-m", "second"]);
            assert_has(&said.is_refused(), &[DAMAGED]);
            assert_eq!(fs::read(&base).ok(), damaged, "{name}: hook leaves damaged Notebook untouched");
        }

        // Removing the damaged Notebook directory and re-running `verify` rebuilds it cleanly.
        fs::remove_dir_all(repo.join(".git/bolt-notebook")).unwrap();
        assert_has(&repo.bolt(&["verify"]).ok(), &["1 file; new in the Notebook: 3"]);
        assert_has(&repo.bolt(&["doctor"]).ok(), &["PASS The Notebook", "3 objects"]);
    }
}

/// If a file is different, so are the digests of all directories and commits that it is in. With a long history,
/// these would hide it, and there would be no copy of it.
#[test]
fn only_the_object_that_is_different_is_named() {
    let sandbox = Sandbox::new();
    for cause in ["HEAD:dir/file", "HEAD:dir", "HEAD~30"] {
        let repo = sandbox.repo("repo");
        repo.commit("dir/file", "it is different\n");
        for n in 0..30 {
            repo.commit(&format!("other-{n}"), "the same in all\n");
        }
        let cause = repo.id(cause);
        // All that is recorded of it, and of what leads to it, is something else.
        let kind = |id: &str| ObjKind::from_bytes(repo.git(&["cat-file", "-t", id]).as_bytes()).unwrap();
        let listed = repo.git(&["rev-list", "--objects", "--all"]);
        let ids = listed.lines().map(|line| line.split(' ').next().unwrap());
        let above = |kind_of_one: ObjKind| kind_of_one == ObjKind::Commit || kind(&cause) != ObjKind::Commit && kind_of_one == ObjKind::Tree;
        let wrong: Vec<&str> = ids.filter(|id| *id == cause || above(kind(id)) && !(kind(&cause) == ObjKind::Tree && kind(id) == ObjKind::Blob)).collect();
        for id in &wrong {
            repo.record(kind(id), id, [7; 32]);
        }
        let line = format!("{} {} refs/heads/x\n", "0".repeat(40), repo.id("HEAD"));
        let hook = Said::by_with_input(repo.command(BOLT).args(["__hook-reference-transaction", "prepared"]), line.as_bytes());
        for said in [repo.bolt(&["verify"]).fails(2), hook.fails(2)] {
            let count = wrong.len() - 1;
            assert_has(
                &said,
                &[
                    RECORDED,
                    &format!(" {cause}: the Notebook recorded b3:"),
                    &format!("\nDirectories and commits that lead there, and have other digests than recorded because of that: {count}\n"),
                ],
            );
            assert_eq!(said.matches("the Notebook recorded").count(), 1, "{said}");
            assert_has(&said, &[&format!("bolt-evidence: {} {cause}\n", kind(&cause).as_str())]);
        }
        fs::remove_dir_all(&repo.dir).unwrap();
    }
}

/// Git gives the files in a shared repository the permissions that others need, and so does git-bolt,
/// whatever the umask of the user is who comes first.
#[cfg(unix)]
#[test]
fn others_can_go_on_in_a_shared_repository() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    sandbox.git(&sandbox.root, &["init", "-q", "-b", "main", "--shared=group", "repo"]).ok();
    let repo = sandbox.at("repo");
    let head = repo.commit("hello.txt", "hello\n");
    let alone = |args: &str, input: &str| {
        let mut cmd = repo.command("sh");
        Said::by_with_input(cmd.args(["-c", &format!("umask 077; exec \"$0\" {args}"), BOLT]), input.as_bytes())
    };
    let hook = "__hook-reference-transaction prepared";
    alone(hook, &format!("{} {head} refs/heads/x\n", "0".repeat(40))).ok();
    alone(&format!("check --expect {}", wrong_digest()), "").fails(2);
    let git_dir = repo.join(".git");
    let copy = fs::read_dir(git_dir.join("bolt-evidence")).unwrap().next().unwrap().unwrap().path();
    // The Notebook begins with a log, and then has a base.
    let mut files: Vec<PathBuf> = ["bolt-notebook", "bolt-notebook/log", ".bolt-notebook.lock", "bolt-frontier", "bolt-frontier/manifest", "bolt-evidence"]
        .map(|name| git_dir.join(name))
        .into();
    files.push(copy);
    let check = |files: &[PathBuf]| {
        for file in files {
            let mode = fs::metadata(file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o660, 0o660, "{} has {mode:o}", file.display());
            assert_eq!(mode & 0o111 != 0, file.is_dir(), "{} has {mode:o}", file.display());
        }
    };
    check(&files);
    check(&[fill_base(&repo)]);
}

/// Nothing can be recorded there. What Git is about to write is right all the same.
#[test]
fn a_notebook_that_cannot_be_opened_or_written_does_not_stop_git() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("hello.txt", "hello\n");
    repo.bolt(&["enable", "--local"]).ok();
    let lock = repo.join(".git/.bolt-notebook.lock");
    fs::create_dir(&lock).unwrap();
    let said = repo.try_git(&["commit", "-q", "--allow-empty", "-m", "second"]);
    assert_has(&said.err, &["git-bolt: warning: nothing was recorded: "]);
    said.ok();
    assert!(!repo.join(".git/bolt-notebook").exists());
    // `verify` is there to record it.
    assert_has(&repo.bolt(&["verify"]).fails(3), &[DAMAGED]);
    fs::remove_dir(&lock).unwrap();
    repo.bolt(&["verify"]).ok();
    #[cfg(unix)]
    a_log_that_cannot_be_written(&repo);
}

#[cfg(unix)]
fn a_log_that_cannot_be_written(repo: &Repo<'_>) {
    use std::os::unix::fs::PermissionsExt;
    let book = repo.join(".git/bolt-notebook");
    fs::set_permissions(&book, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(book.join("log"), fs::Permissions::from_mode(0o444)).unwrap();
    let is_root = fs::write(book.join("probe"), "").is_ok();
    let said = repo.try_git(&["commit", "-q", "--allow-empty", "-m", "second"]);
    fs::set_permissions(&book, fs::Permissions::from_mode(0o755)).unwrap();
    if !is_root {
        assert_has(&said.err, &["git-bolt: warning: nothing was recorded: "]);
    }
    said.ok();
}
