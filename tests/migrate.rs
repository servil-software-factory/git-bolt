//! `git bolt migrate`: from the one Notebook of git-bolt 5 to one in each repository, and what is said
//! about the digests of earlier versions.

mod support;
use git_bolt::canonical::hash_with_context;
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::{GitOid, ObjKind};
use git_bolt::hex::to_hex;
use std::fs;
use support::*;

/// A record as git-bolt 5 kept it. A 4 stands for a commit with a digest of git-bolt 4.
fn record(kind: u8, id: &str, digest: &Digest) -> Vec<u8> {
    [GitOid::from_hex_auto(id).unwrap().as_bytes(), &[kind], &digest.bytes].concat()
}

/// A file of such records, all with SHA-1 IDs.
fn shard(records: &[Vec<u8>]) -> Vec<u8> {
    [b"GBNB\x02\0\0\0".as_slice(), &(records.len() as u64).to_le_bytes(), &[0; 8], &records.concat()].concat()
}

fn log(records: &[Vec<u8>]) -> Vec<u8> {
    let entry = [b"GBWF\x01\0\0\0".as_slice(), &(records.len() as u32).to_le_bytes(), &[0; 4], &records.concat()].concat();
    let sum = hash_with_context("git-bolt notebook wal frame v1", &entry);
    [entry.as_slice(), &sum].concat()
}

/// A commit with the stamp of git-bolt 1 or 2, which gives these digests for its files and its parents.
fn old_stamp(repo: &Repo<'_>, rev: &str, files: &[u8; 32], parents: &[&[u8; 32]]) -> String {
    let parents: String = parents.iter().map(|digest| format!("\nbolt-parent blake3 {}", to_hex(*digest))).collect();
    let line = format!("\nbolt-tree blake3 {} {}{parents}\n\n", repo.id(&format!("{rev}^{{tree}}")), to_hex(files));
    repo.write_object("commit", repo.raw(&repo.id(rev)).replacen("\n\n", &line, 1).as_bytes())
}

#[test]
fn a_repository_is_compared_with_the_old_notebook_and_gets_its_own() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("hello.txt", "one\n");
    repo.commit("hello.txt", "two\n");
    let digest = |rev: &str, format| repo.digest_as(rev, Scope::Commit, format);
    let file = Digest::new(git_bolt::canonical::hash_file(b"two\n"));
    let (one, two, file_id) = (repo.id("HEAD~1"), repo.id("HEAD"), repo.id("HEAD:hello.txt"));
    for (name, format) in [("six", Format::B31), ("five", Format::V3), ("four", Format::H1)] {
        repo.git(&["tag", "-a", name, "-m", &format!("one\n\nBolt-Commit: {}", digest("HEAD", format))]);
    }
    repo.git(&["tag", &format!("v5+b3-{}", digest("HEAD", Format::V3).text())]);
    repo.git(&["tag", "states-nothing"]);
    repo.write(".bolt/pins.lock", format!("# git-bolt-pins-v3\nacme/demo\t{two}\tcommit:{}\n", digest("HEAD", Format::V3)));

    // Where git-bolt 5 kept it, by default.
    let old = sandbox.home().join(".local/share").join("git-bolt").join("notebook");
    fs::create_dir_all(&old).unwrap();
    let files = [
        (format!("{}.nb", &file_id[..2]), shard(&[record(1, &file_id, &file)])),
        ("wal.nb".to_owned(), log(&[record(3, &two, &digest("HEAD", Format::V3)), record(4, &one, &digest("HEAD~1", Format::H1))])),
    ];
    files.iter().for_each(|(name, raw)| fs::write(old.join(name), raw).unwrap());
    // Not everything that is there is a part of it.
    fs::write(old.join("notes.tsv"), "date\tnote\n").unwrap();
    assert_has(
        &repo.bolt(&["doctor"]).ok(),
        &["INFO There is a Notebook of git-bolt 5, which this version does not use", "Run `git bolt migrate` in each repository"],
    );
    let said = repo.bolt(&["migrate"]).ok();
    assert_eq!(
        said,
        format!(
            "The Notebook of git-bolt 5 is {}. It is only read.\n.: OK\n  objects:  2 commits, 2 directories, 2 files\n  notebook: as git-bolt 5 recorded them: 3, new in the Notebook of this repository: 6\n  tags:     with a digest of this version: 1, only of git-bolt 5: 2, only of an earlier version: 1\n  lockfile: .bolt/pins.lock has digests of an earlier version; `git bolt lock` writes them anew",
            old.display()
        )
    );
    assert!(files.iter().all(|(name, raw)| fs::read(old.join(name)).unwrap() == *raw));
    assert!(repo.is_recorded(ObjKind::Blob, &file_id, file.bytes) && repo.is_recorded(ObjKind::Commit, &two, repo.digest("HEAD").bytes));
    assert_has(&repo.bolt(&["migrate"]).ok(), &["as git-bolt 5 recorded them: 3, new in the Notebook of this repository: 0"]);

    // Something else is recorded there, in each of its formats.
    let elsewhere = sandbox.root.join("elsewhere");
    let from = |raw: &[u8]| {
        fs::write(&elsewhere, raw).unwrap();
        repo.bolt(&["migrate", "--from", "../elsewhere"])
    };
    let wrong = |format| Digest { format, bytes: [7; 32] };
    let line = |kind: &str, id: &str, digest: &Digest| format!("# git-bolt-notebook-v1\n{kind}\t{id}\t{}\n", to_hex(&digest.bytes)).into_bytes();
    for (raw, id, was) in [
        (shard(&[record(1, &file_id, &wrong(Format::V3))]), format!("blob {file_id}"), format!("{}, these bytes have ", wrong(Format::H1))),
        (log(&[record(3, &two, &wrong(Format::V3))]), format!("commit {two}"), format!("{}, these bytes have ", wrong(Format::V3))),
        (shard(&[record(4, &one, &wrong(Format::H1))]), format!("commit {one}"), format!("{}, these bytes have ", wrong(Format::H1))),
        (line("commit", &two, &wrong(Format::H1)), format!("commit {two}"), format!("{}, these bytes have ", wrong(Format::H1))),
        (line("tree", &two, &wrong(Format::H1)), format!("Git ID {two}"), "a tree, these bytes are a commit".to_owned()),
    ] {
        assert_has(&from(&raw).fails(2), &[RECORDED, &format!("{id}: the Notebook of git-bolt 5 recorded {was}"), "\nCopies are in "]);
    }
    assert_has(&from(&line("commit", &two, &digest("HEAD", Format::H1))).ok(), &["as git-bolt 5 recorded them: 1,"]);
    assert_has(&from(b"something else").fails(3), &[DAMAGED, "elsewhere: this is no Notebook of git-bolt 5"]);
    assert_has(&from(b"# git-bolt-notebook-v12\n").fails(3), &["elsewhere: this version of the format is unknown"]);
    // Version 5 had a digest of this commit, so it could read the stamp that was there then.
    let unreadable = repo.write_object("commit", repo.raw(&two).replacen("\n\n", "\nbolt-links blake3-v3 nonsense\n\n", 1).as_bytes());
    repo.git(&["update-ref", "refs/heads/unreadable", &unreadable]);
    let said = from(&log(&[record(3, &unreadable, &wrong(Format::V3))])).fails(1);
    assert_has(&said, &["to compare it with the Notebook of git-bolt 5: malformed stamp of an older git-bolt: "]);
    repo.git(&["update-ref", "-d", "refs/heads/unreadable"]);
    // Version 5 could have it somewhere else.
    fs::write(&elsewhere, line("commit", &two, &digest("HEAD", Format::H1))).unwrap();
    let said = Said::by(repo.command(BOLT).env("GIT_BOLT_NOTEBOOK", &elsewhere).arg("migrate")).ok();
    assert_has(&said, &[&format!("The Notebook of git-bolt 5 is {}.", elsewhere.display()), "as git-bolt 5 recorded them: 1,"]);
    assert_has(&repo.bolt(&["migrate", "--from", "../nowhere"]).fails(1), &["there is no Notebook of git-bolt 5 in ../nowhere"]);
}

/// The stamps of versions 1 and 2 are looked at here, for the last time, and then only where a digest of that
/// time has to be computed.
#[test]
fn the_stamps_of_the_first_versions_are_verified_once() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("a.txt", "one\n");
    let old = |rev: &str, scope| repo.digest_as(rev, scope, Format::H1).bytes;
    let first = old_stamp(&repo, "HEAD", &old("HEAD", Scope::Tree), &[]);
    let next = repo.git(&["commit-tree", "HEAD^{tree}", "-p", &first, "-m", "next"]);
    let right = old_stamp(&repo, &next, &old("HEAD", Scope::Tree), &[&old(&first, Scope::Commit)]);
    repo.git(&["update-ref", "refs/heads/right", &right]);
    repo.bolt(&["migrate"]).ok();
    let digest = Digest { format: Format::H1, bytes: old(&right, Scope::Commit) };
    repo.bolt(&["check", "--expect", &digest.to_string(), "right"]).ok();
    for (name, wrong, what) in [
        ("files", old_stamp(&repo, &next, &[7; 32], &[&old(&first, Scope::Commit)]), "directory"),
        ("parent", old_stamp(&repo, &next, &old("HEAD", Scope::Tree), &[&[7; 32]]), "parent"),
    ] {
        let name = format!("refs/heads/{name}");
        repo.git(&["update-ref", &name, &repo.git(&["commit-tree", "HEAD^{tree}", "-p", &wrong, "-m", "above"])]);
        let said = repo.bolt(&["migrate"]).fails(2);
        assert_has(
            &said,
            &[
                STATED,
                &format!("ref {name}: the stamp of an older git-bolt on commit {wrong} says blake3:0707"),
                &format!(" for its {what}, which has blake3:"),
            ],
        );
        // Its files and its history are what they are, and that is what this version is about.
        repo.bolt(&["verify"]).ok();
        repo.bolt(&["check", &name]).ok();
        repo.bolt(&["check", "--expect", &digest.to_string(), &name]).fails(2);
        repo.bolt(&["check", "--expect", &repo.digest_as(&name, Scope::Commit, Format::V3).to_string(), &name]).ok();
        repo.git(&["update-ref", "-d", &name]);
    }
    // A part of the history is missing, so these cannot be verified. That is no error, but the user is told.
    fs::write(repo.join(".git/shallow"), format!("{right}\n")).unwrap();
    let old = sandbox.root.join("old");
    fs::write(&old, log(&[record(3, &right, &digest)])).unwrap();
    let said = repo.bolt(&["migrate", "--from", "../old"]);
    assert_has(&said.err, &["warning: ref refs/heads/right: stamps of git-bolt 1 and 2 were not all verified, because a part of the history is missing\n"]);
    assert_has(&said.ok(), &["as git-bolt 5 recorded them: 0, new in "]);
}

/// What is not brought up to date is an error, and never passed over.
#[test]
fn several_repositories_are_done_one_by_one_and_what_was_not_is_named() {
    let sandbox = Sandbox::new();
    let (good, bad) = (sandbox.repo("good"), sandbox.repo("bad"));
    let in_root = |args: &[&str]| sandbox.bolt(&sandbox.root, args);
    good.commit("a.txt", "one\n");
    bad.commit("a.txt", "one\n");
    assert_has(&in_root(&["migrate"]).fails(1), &["Git finds no repository that it can use here"]);
    let said = good.bolt(&["migrate"]).ok();
    assert_has(&said, &["There is no Notebook of git-bolt 5 to compare with.", "as git-bolt 5 recorded them: 0, new in the Notebook of this repository: 3"]);
    assert!(!said.contains("lockfile:"), "{said}");

    // The lockfile of an earlier version is reported.
    bad.write(".bolt/pins.lock", "no lockfile\n");
    good.write(".bolt/pins.lock", format!("# git-bolt-pins-v3\nacme/demo\t{}\ttree:{}\n", good.id("HEAD"), good.digest_as("HEAD", Scope::Tree, Format::V3)));
    let said = in_root(&["migrate", "bad", "missing", "good"]);
    assert_has(&said.out, &["\nbad: NOT DONE\n", "\ngood: OK\n", "\n  lockfile: .bolt/pins.lock has digests of an earlier version"]);
    assert_has(
        &said.fails(1),
        &["bad: ", "pins.lock:1: the first line has to be `# git-bolt-pins-v5`", "missing: Git finds no repository that it can use here"],
    );
    // A linked worktree has files of its own.
    good.git(&["worktree", "add", "-q", "--detach", "../linked"]);
    fs::create_dir(sandbox.root.join("linked/.bolt")).unwrap();
    fs::rename(good.join(".bolt/pins.lock"), sandbox.root.join("linked/.bolt/pins.lock")).unwrap();
    assert_has(&in_root(&["migrate", "linked"]).ok(), &["  lockfile: .bolt/pins.lock has digests of an earlier version"]);
    // Something that keeps the lockfile from being read is not the same as no lockfile.
    fs::rename(bad.join(".bolt"), bad.join("bolt")).unwrap();
    fs::write(bad.join(".bolt"), "no directory").unwrap();
    assert_has(&bad.bolt(&["migrate"]).fails(1), &["pins.lock"]);
    fs::remove_file(bad.join(".bolt")).unwrap();
    fs::rename(bad.join("bolt"), bad.join(".bolt")).unwrap();
    #[cfg(unix)]
    {
        fs::remove_file(bad.join(".bolt/pins.lock")).unwrap();
        std::os::unix::fs::symlink("nowhere", bad.join(".bolt/pins.lock")).unwrap();
        bad.bolt(&["migrate"]).fails(1);
    }
}
