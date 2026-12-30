//! The copies that are kept of objects that are not what was recorded or stated, from the command line and
//! through the hooks. `src/evidence.rs` tests what is proof of a collision.

mod support;
use git_bolt::evidence::{Evidence, SavedObject};
use git_bolt::git::ObjKind;
use std::fs;
use std::path::Path;
use support::*;

const NEXT: &str = "\nWhat to do now: https://github.com/servil-software-factory/git-bolt/blob/main/SECURITY.md#after-an-alarm\n";

fn copies(repo: &Repo<'_>) -> Vec<SavedObject> {
    Evidence::of(&repo.open()).list().unwrap()
}

fn copied_ids(repo: &Repo<'_>) -> Vec<String> {
    copies(repo).into_iter().map(|copy| copy.oid.to_hex()).collect()
}

/// A repository with one file, of which something else is recorded. Returns the ID of the file.
fn with_wrong_record<'a>(sandbox: &'a Sandbox, name: &str) -> (Repo<'a>, String) {
    let repo = sandbox.repo(name);
    repo.commit("data.txt", "the bytes of a file\n");
    let file = repo.id("HEAD:data.txt");
    repo.record(ObjKind::Blob, &file, [7; 32]);
    (repo, file)
}

#[test]
fn a_copy_is_kept_of_what_is_not_as_recorded() {
    let sandbox = Sandbox::new();
    let (repo, file) = with_wrong_record(&sandbox, "verify");
    let said = repo.bolt(&["verify"]).fails(2);
    assert_has(&said, &[RECORDED, &format!("bolt-evidence: blob {file}\n"), NEXT]);
    let kept = copies(&repo);
    assert_eq!(kept.iter().map(|copy| (copy.oid.to_hex(), copy.kind)).collect::<Vec<_>>(), [(file, ObjKind::Blob)]);
    assert_eq!(fs::read(&kept[0].path).unwrap(), b"the bytes of a file\n");
    repo.bolt(&["verify"]).fails(2);
    assert_eq!(copies(&repo), kept, "another time it is the same copy");
    // And when the object comes with a fetch.
    let (origin, clone) = (sandbox.repo("origin"), sandbox.repo("clone"));
    origin.commit("data.txt", "the bytes of a file\n");
    let file = origin.id("HEAD:data.txt");
    clone.record(ObjKind::Blob, &file, [7; 32]);
    let said = clone.bolt(&["fetch", "-q", "../origin", "main:refs/remotes/o/main"]).fails(2);
    assert_has(&said, &[RECORDED, &format!("bolt-evidence: blob {file}\n"), NEXT]);
    assert_eq!((copied_ids(&clone), clone.refs()), (vec![file], String::new()));
}

/// Git deletes a clone that the hook refuses, with everything in it.
#[test]
fn the_copies_outlive_a_clone_that_is_refused() {
    if !runs_configured_hooks() {
        return;
    }
    let sandbox = Sandbox::new();
    let source = sandbox.repo("source");
    source.commit("data.txt", "payload\n");
    source.git(&["tag", &format!("v1+b3-{}", &wrong_digest()[3..])]);
    sandbox.bolt(&sandbox.root, &["enable"]).ok();
    // Where the copies are, as the message says.
    let refused = |dir: &Path, args: &[&str]| {
        let said = sandbox.git(dir, args).is_refused();
        assert_has(&said, &[STATED]);
        let (dir, copies) = said.lines().find_map(|line| line.split_once("Copies are in ")?.1.split_once(": ")).unwrap();
        assert!(copies.contains("commit ") && copies.contains("tree ") && fs::read_dir(dir).unwrap().count() == 2, "{args:?}: {said}");
        (fs::canonicalize(dir).unwrap(), said)
    };
    let root = fs::canonicalize(&sandbox.root).unwrap();
    for (args, made) in [(&["clone", "-q", "source", "new"][..], "new"), (&["clone", "-q", "--bare", "source", "new.git"], "new.git")] {
        let (kept, said) = refused(&root, args);
        assert!(!root.join(made).exists(), "Git deleted it");
        assert_eq!(kept, root.join(format!("{made}.bolt-evidence")));
        assert_has(&said, &["\nGit deletes a clone that is refused. Copies are in ", NEXT]);
    }
    // For the hook, this looks like a clone. So what it says has to be right here too.
    let git_dir = sandbox.repo("fetched-from-outside").join(".git");
    let (kept, said) = refused(&root, &["--git-dir", git_dir.to_str().unwrap(), "fetch", "-q", "source", "refs/tags/*:refs/tags/*"]);
    assert!(git_dir.exists() && kept == root.join("fetched-from-outside.bolt-evidence"));
    assert_has(&said, &["\nGit deletes a clone that is refused. Copies are in ", NEXT]);
    // A new repository that something is fetched into, or pushed to, stays.
    sandbox.repo("fetched");
    sandbox.git(&root, &["init", "-q", "--bare", "pushed"]).ok();
    // For a linked worktree, Git gives the hook the whole path of the repository too.
    source.git(&["worktree", "add", "-q", "--detach", "../worktree"]);
    let wrong = format!("refs/heads/x+b3-{}", &wrong_digest()[3..]);
    for (dir, args, kept) in [
        ("fetched", &["fetch", "-q", "../source", "refs/tags/*:refs/tags/*"][..], "fetched/.git/bolt-evidence"),
        ("source", &["push", "-q", "../pushed", "refs/tags/*:refs/tags/*"], "pushed/bolt-evidence"),
        ("worktree", &["update-ref", &wrong, "HEAD"], "source/.git/bolt-evidence"),
    ] {
        let (dir, said) = refused(&root.join(dir), args);
        assert_eq!(dir, root.join(kept));
        assert_has(&said, &["\nCopies are in ", NEXT]);
    }
}

#[test]
fn nothing_is_kept_with_read_only() {
    let sandbox = Sandbox::new();
    let (repo, _) = with_wrong_record(&sandbox, "repo");
    assert_has(&repo.bolt(&["verify", "--read-only"]).fails(2), &[RECORDED, "No copy was kept, because of --read-only.", NEXT]);
    assert!(!repo.join(".git/bolt-evidence").exists());
    // Nor is there anything to say about it when no object is wrong.
    repo.git(&["update-ref", "refs/tags/v1+b3-short", "HEAD"]);
    let other = sandbox.repo("other");
    other.commit("a.txt", "one\n");
    other.git(&["update-ref", "refs/tags/v1+b3-short", "HEAD"]);
    assert_eq!(other.bolt(&["verify", "--read-only"]).fails(1).lines().count(), 1);
    for args in [&["check", "v1+b3-short"][..], &["verify", "tag", "v1+b3-short"], &["check", "nothing"]] {
        assert_eq!(repo.bolt(args).fails(1).lines().count(), 1, "{args:?}");
    }
    let line = format!("{} {} refs/tags/v1+b3-short\n", "0".repeat(40), repo.id("HEAD"));
    let said = Said::by_with_input(repo.command(BOLT).args(["__hook-reference-transaction", "prepared"]), line.as_bytes());
    assert_eq!(said.fails(1).lines().count(), 1);
}

/// Git itself knows the objects that were made with the known methods, and does not take them. So a copy of one is
/// nothing that could be compared with another.
#[cfg(unix)]
#[test]
fn no_copy_is_kept_of_what_gits_own_detector_refuses() {
    let sandbox = Sandbox::new();
    let (repo, file) = with_wrong_record(&sandbox, "repo");
    let says = "*' hash-object --stdin '*) cat > /dev/null; echo 'fatal: SHA1 COLLISION FOUND WITH x !' >&2; exit 128";
    let git = script(&sandbox.root.join("git"), &format!("case \" $* \" in {says};; esac\nexec '{}' \"$@\"", git_program().display()));
    let said = Said::by(repo.command(BOLT).env("GIT_BOLT_REAL_GIT", git).arg("verify")).fails(2);
    assert_has(&said, &[RECORDED, &format!("kept no copy of {file}: Git's own collision detector refuses these bytes")]);
}

/// GitHub takes files of up to 100 MB. A copy of any size could fill the disk.
#[test]
fn no_copy_is_kept_of_an_object_that_is_too_large() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let size = (128 << 20) + 1;
    fs::File::create(repo.join("large")).unwrap().set_len(size).unwrap();
    repo.commit_all("a large file");
    let file = repo.id("HEAD:large");
    repo.record(ObjKind::Blob, &file, [7; 32]);
    assert_has(&repo.bolt(&["verify"]).fails(2), &[RECORDED, &format!("kept no copy of {file}: it has {size} bytes, and at most 128 MiB are kept")]);
    assert_eq!(fs::read_dir(repo.join(".git/bolt-evidence")).unwrap().count(), 0);
}

/// A copy that could not be kept is said to be missing, and the finding stays what it was.
#[test]
fn a_copy_that_cannot_be_written_is_reported_with_the_finding() {
    let sandbox = Sandbox::new();
    let (repo, file) = with_wrong_record(&sandbox, "repo");
    fs::write(repo.join(".git/bolt-evidence"), "no directory").unwrap();
    let said = repo.bolt(&["verify"]).fails(2);
    assert_has(&said, &[RECORDED, &format!("kept no copy of {file}: "), NEXT]);
    assert!(!said.contains("Copies are in"), "{said}");
}

#[test]
fn a_copy_is_kept_of_a_commit_and_its_directory_that_are_not_as_stated() {
    let sandbox = Sandbox::new();
    let source = sandbox.repo("source");
    let commit = source.commit("data.txt", "payload\n");
    let mut both = [commit.clone(), source.id("HEAD^{tree}")];
    let kinds = [format!("commit {commit}"), format!("tree {}", both[1])];
    both.sort_unstable();
    let wrong = wrong_digest();
    for (name, args) in [("check", ["check", "--expect", &wrong, "HEAD"]), ("tag", ["verify", "tag", "bad", "--no-verify-sig"])] {
        let repo = sandbox.clone_of("source", name);
        repo.git(&["tag", "-a", "bad", "-m", &format!("bad\n\nBolt-Commit: {wrong}")]);
        let said = repo.bolt(&args).fails(2);
        assert_has(&said, &[STATED, &format!("/bolt-evidence: {}", kinds.join(", "))]);
        assert_eq!(copied_ids(&repo), both, "{name}");
    }

    // A false stamp, which `verify` finds as well.
    let repo = sandbox.clone_of("source", "stamp");
    let forged = repo.forged("HEAD");
    repo.git(&["update-ref", "refs/heads/forged", &forged]);
    assert_has(&repo.bolt(&["verify"]).fails(2), &[STATED, "ref refs/heads/forged: "]);
    assert!(copied_ids(&repo).contains(&forged) && !copied_ids(&repo).contains(&commit));

    // The repository of a pinned action is there only for a moment. The copies are in the one with the workflow.
    let consumer = sandbox.repo("consumer");
    consumer.write(".github/workflows/ci.yml", format!("jobs:\n  build:\n    steps:\n      - uses: acme/act@{commit}\n"));
    consumer.write(".bolt/pins.lock", format!("# git-bolt-pins-v5\nhttps://github.com/acme/act\t{commit}\ttree\t{wrong}\n"));
    // Git runs elsewhere, but the path is meant from here.
    assert_has(&consumer.bolt(&["verify", "pins", "--map", "acme/act=../source"]).fails(2), &[STATED, "consumer/.git/bolt-evidence: ", NEXT]);
    assert_eq!(copied_ids(&consumer), both);
}

#[test]
fn evidence_is_listed_and_the_same_ids_are_looked_for_elsewhere() {
    let sandbox = Sandbox::new();
    let (repo, file) = with_wrong_record(&sandbox, "repo");
    sandbox.repo("same").commit("other-name", "the bytes of a file\n");
    sandbox.repo("other").commit("data.txt", "another file\n");
    assert_has(&repo.bolt(&["evidence"]).ok(), &["0 copies in "]);
    assert_has(&repo.bolt(&["evidence", "find"]).fails(1), &["there is nothing to compare: name the directory of another clone"]);
    repo.bolt(&["verify"]).fails(2);
    assert_has(&repo.bolt(&["evidence"]).ok(), &["1 copy in ", &format!("  blob {file}, b3sum ")]);
    let same = "  .: 3 objects\n  ../same: 3 objects, compared: 1\n  ../other: 3 objects, compared: 0\n\
        Every object that is in more than one of them is the same there. There is no hash collision.";
    assert_eq!(repo.bolt(&["evidence", "find", "../same", "../other"]).ok(), same);
    assert_eq!(copied_ids(&repo), [file]);
    assert_has(&repo.bolt(&["evidence", "find", "../gone", "../same"]).fails(1), &["../gone: "]);
    assert_has(&repo.bolt(&["doctor"]).ok(), &["INFO There are copies of objects", "SECURITY.md#after-an-alarm"]);
}

/// Puts another object under an ID, and returns the file that was there. Git does not hash what it reads from such a
/// file, so this passes for the object with that ID.
fn plant(repo: &Repo<'_>, id: &str, by: &str) -> Vec<u8> {
    let loose = |id: &str| repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
    let before = fs::read(loose(id)).unwrap();
    fs::remove_file(loose(id)).unwrap();
    fs::copy(loose(by), loose(id)).unwrap();
    before
}

fn is_damaged(id: &str, by: &str) -> String {
    format!(".: kept no copy of {id}: the bytes stored under that ID have the ID {by}; `git fsck` shows what is damaged")
}

/// The digest of a commit is wrong, and the reason is a file deep in its history. Two clones show which one.
#[test]
fn the_object_that_is_different_is_found_in_another_clone() {
    let sandbox = Sandbox::new();
    let right = sandbox.repo("right");
    right.commit("dir/deep/data.txt", "as it was\n");
    right.commit("other.txt", "other\n");
    right.commit("dir/deep/data.txt", "newer\n");
    let digest = right.digest("HEAD").to_string();
    let (file, tree) = (right.id("HEAD~1:dir/deep/data.txt"), right.id("HEAD~1:dir/deep"));
    sandbox.git(&sandbox.root, &["clone", "-q", "--no-hardlinks", "right", "wrong"]).ok();
    let wrong = sandbox.at("wrong");
    let copies = || copied_ids(&wrong).len();
    for (id, by) in [(&file, wrong.id("HEAD:other.txt")), (&tree, wrong.id("HEAD:dir/deep"))] {
        let before = plant(&wrong, id, &by);
        wrong.bolt(&["check", "--expect", &digest]).fails(2);
        assert_eq!(copies(), 2, "only the commit and its directory");
        let said = wrong.bolt(&["evidence", "find", "../right"]).fails(1);
        assert_has(&said, &[&is_damaged(id, &by)]);
        assert_eq!((said.lines().count(), copies()), (1, 3), "and nothing else is different: {said}");
        let path = wrong.join(".git/objects").join(&id[..2]).join(&id[2..]);
        fs::remove_file(&path).unwrap();
        fs::write(path, before).unwrap();
        assert_has(&wrong.bolt(&["evidence", "find", "../right"]).ok(), &["  .: ", "Every object that is in more than one of them is the same there."]);
        fs::remove_dir_all(wrong.join(".git/bolt-evidence")).unwrap();
    }
    // Something that cannot be read is no object that is the same.
    let path = wrong.join(".git/objects").join(&file[..2]).join(&file[2..]);
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert_has(&wrong.bolt(&["evidence", "find", "../right"]).ok(), &["  .: 12 objects\n  ../right: 13 objects, compared: 12\n"]);
    fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    assert_has(&wrong.bolt(&["evidence", "find", "../right"]).fails(1), &[".: not all of it was compared: "]);
}

/// A digest that is stated wrong somewhere in the history keeps nothing from being compared, and neither does it matter
/// which branch is checked out.
#[test]
fn whatever_is_stated_all_objects_are_compared() {
    let sandbox = Sandbox::new();
    let right = sandbox.repo("right");
    right.commit("a.txt", "one\n");
    let forged = right.forged("HEAD");
    let above = |message: &str| right.git(&["commit-tree", "HEAD^{tree}", "-p", &forged, "-m", message]);
    let (tip, other, elsewhere) = (above("above"), above("something else"), right.write_object("blob", b"on another branch\n"));
    right.git(&["update-ref", "refs/heads/main", &tip]);
    right.git(&["update-ref", "refs/tags/file", &elsewhere]);
    sandbox.git(&sandbox.root, &["clone", "-q", "--no-hardlinks", "--mirror", "right", "wrong/.git"]).ok();
    let wrong = sandbox.at("wrong");
    let others = [wrong.write_object("commit", right.raw(&other).as_bytes()), wrong.write_object("blob", b"other\n")];
    assert_has(&wrong.bolt(&["evidence", "find", "../right"]).ok(), &["Every object that is in more than one of them is the same there."]);
    for (id, by) in [&tip, &elsewhere].into_iter().zip(&others) {
        let before = plant(&wrong, id, by);
        assert_has(&wrong.bolt(&["evidence", "find", "../right"]).fails(1), &[&is_damaged(id, by)]);
        let path = wrong.join(".git/objects").join(&id[..2]).join(&id[2..]);
        fs::remove_file(&path).unwrap();
        fs::write(path, before).unwrap();
    }
}

/// Two people have the same commit and get two digests, but no command has raised an alarm. The clone of an action is
/// such a case too: what was wrong was seen in another repository.
#[test]
fn clones_are_compared_without_an_alarm() {
    let sandbox = Sandbox::new();
    let right = sandbox.repo("right");
    for n in 0..9 {
        right.write(&format!("dir/{n}"), format!("{n}\n"));
    }
    right.commit_all("nine files");
    sandbox.git(&sandbox.root, &["clone", "-q", "--no-hardlinks", "right", "wrong"]).ok();
    let wrong = sandbox.at("wrong");
    assert_has(&wrong.bolt(&["evidence", "find", "../right"]).ok(), &["  .: 12 objects\n  ../right: 12 objects, compared: 12\n"]);
    let ids: Vec<String> = (0..9).map(|n| right.id(&format!("HEAD:dir/{n}"))).collect();
    plant(&wrong, &ids[0], &ids[8]);
    // One of them can be ahead, or have no commit at all.
    right.commit("dir/0", "newer\n");
    let said = wrong.bolt(&["evidence", "find", "../right"]).fails(1);
    assert_eq!(said, format!("git-bolt: error: {}\n", is_damaged(&ids[0], &ids[8])));
    assert_eq!(copied_ids(&wrong), [ids[0].clone()], "the right one");
    sandbox.repo("empty");
    assert_has(&right.bolt(&["evidence", "find", "../empty"]).ok(), &["  ../empty: 0 objects, compared: 0\n"]);
    assert_has(&right.bolt(&["evidence", "find", ".git"]).fails(1), &[".git is the same repository, so there is nothing to compare"]);
    let said = right.bolt(&["evidence", "find", "../gone"]).fails(1);
    assert_has(&said, &["../gone: Git finds no repository that it can use here", "there is nothing to compare: name the directory of another clone"]);
    assert_has(&right.bolt(&["evidence", "find"]).fails(1), &["there is nothing to compare"]);
    // Nobody looks through copies of a thousand files.
    wrong.write("other", "other\n");
    let other = wrong.git(&["hash-object", "-w", "other"]);
    for id in &ids {
        plant(&wrong, id, &other);
    }
    assert_eq!(wrong.bolt(&["evidence", "find", "../right"]).fails(1).lines().count(), 8, "of nine");
}

/// No two objects are known that Git would take in under one ID. So here it is made to give one to two files.
#[cfg(unix)]
#[test]
fn two_files_with_one_id_in_two_clones_are_a_proof() {
    let sandbox = Sandbox::new();
    let right = sandbox.repo("right");
    right.commit("dir/data.txt", "as it was\n");
    right.commit("other.txt", "other\n");
    let digest = right.digest("HEAD").to_string();
    let (file, other) = (right.id("HEAD:dir/data.txt"), right.id("HEAD:other.txt"));
    sandbox.git(&sandbox.root, &["clone", "-q", "--no-hardlinks", "right", "wrong"]).ok();
    let wrong = sandbox.at("wrong");
    plant(&wrong, &file, &other);
    let (root, real) = (sandbox.root.display(), git_program());
    let hashes = format!(
        "*' hash-object --stdin '*) cat > '{root}/in'; if cmp -s '{root}/in' '{root}/right/dir/data.txt' || cmp -s '{root}/in' '{root}/right/other.txt'; \
         then echo {file}; exit; fi; exec '{}' \"$@\" < '{root}/in'",
        real.display()
    );
    let git = script(&sandbox.root.join("git"), &format!("case \" $* \" in {hashes};; esac\nexec '{}' \"$@\"", real.display()));
    let bolt = |args: &[&str]| Said::by(wrong.command(BOLT).env("GIT_BOLT_REAL_GIT", &git).args(args));
    bolt(&["check", "--expect", &digest]).fails(2);
    let said = bolt(&["evidence", "find", "../right"]).fails(4);
    let object = |n: usize, len: usize| format!("\nobject {n}: a blob of {len} bytes, {}", wrong.join(".git/bolt-evidence").display());
    assert!(said.starts_with(&format!("git-bolt: error: PROOF OF A HASH COLLISION\ngit id: {file} (sha1)\nobject 1: a blob of ")), "{said}");
    assert!((said.contains(&object(1, 6)) && said.contains(&object(2, 10))) || (said.contains(&object(1, 10)) && said.contains(&object(2, 6))), "{said}");
    assert_has(&said, &[NEXT]);
    // Another look, without the other clone, finds the same.
    bolt(&["evidence", "find"]).fails(4);
}

/// Git reads a loose object without hashing it, so anyone can leave a file in a repository that passes for
/// an object that thousands of others have. Such a file is not kept.
#[test]
fn a_planted_object_is_not_kept_as_evidence() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("hostile");
    let commit = repo.commit("data.txt", "a very common file\n");
    let tree = repo.id("HEAD^{tree}");
    let loose = |id: &str| repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
    repo.write("other.txt", "other\n");
    repo.git(&["add", "other.txt"]);
    let other = repo.git(&["write-tree"]);
    fs::remove_file(loose(&tree)).unwrap();
    fs::copy(loose(&other), loose(&tree)).unwrap();
    let said = repo.bolt(&["check", "--expect", &wrong_digest()]).fails(2);
    assert_has(&said, &[STATED, &format!("kept no copy of {tree}: the bytes stored under that ID have the ID {other}")]);
    assert_eq!(copied_ids(&repo), [commit]);
}
