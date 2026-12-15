include!("../tools/require_nextest.rs");

use git_bolt::anchor::{AnchorTagOptions, create_anchor_tag, verify_anchor_tag};
use git_bolt::git::{GitRepo, resolve_real_git};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-anchor-tag-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Anchor User")
        .env("GIT_AUTHOR_EMAIL", "anchor@example.org")
        .env("GIT_COMMITTER_NAME", "Anchor User")
        .env("GIT_COMMITTER_EMAIL", "anchor@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Anchor User")
        .env("GIT_AUTHOR_EMAIL", "anchor@example.org")
        .env("GIT_COMMITTER_NAME", "Anchor User")
        .env("GIT_COMMITTER_EMAIL", "anchor@example.org")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn plain_repo_anchor_tag_create_verify_rename_rejection_and_conflict_rejection() {
    let root = temp_dir("plain");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // 100% PLAIN Git repo (zero hooks, zero bolt-* commit headers, works on Git < 2.54!).
    git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    git_ok(&repo_dir, &home, &["config", "user.name", "Anchor User"]);
    git_ok(&repo_dir, &home, &["config", "user.email", "anchor@example.org"]);
    fs::write(repo_dir.join("a.txt"), b"first file\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "a.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "commit 1"]);
    fs::write(repo_dir.join("b.txt"), b"second file\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "b.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "commit 2"]);
    let head_oid = git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]);
    assert!(!git_ok(&repo_dir, &home, &["cat-file", "commit", "HEAD"]).contains("bolt-tree"));

    // 1. Create plain-named annotated anchor tag via CLI (`--unsigned`) — leaves commits untouched
    //    and embeds BOTH `Bolt-Tree:` and `Bolt-Commit:` trailers!
    let mk = bolt(&repo_dir, &home, &["tag", "--unsigned", "v1.4.0", "-m", "Release v1.4.0"]);
    assert!(mk.status.success(), "stderr={}", String::from_utf8_lossy(&mk.stderr));
    assert_eq!(String::from_utf8_lossy(&mk.stdout).trim(), "v1.4.0");
    assert_eq!(git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]), head_oid, "commit must not be rewritten");

    let raw_tag = git_ok(&repo_dir, &home, &["cat-file", "tag", "v1.4.0"]);
    assert!(raw_tag.contains("Bolt-Tree: blake3:"), "tag={raw_tag}");
    assert!(raw_tag.contains("Bolt-Commit: blake3:"), "tag={raw_tag}");

    // 2. `git bolt verify tag` checks signatures ON by default (rejecting unsigned tag);
    //    `--allow-unsigned` verifies both Bolt-Tree & Bolt-Commit on plain repo, while `--strict` requires carrying.
    assert!(!bolt(&repo_dir, &home, &["verify", "tag", "v1.4.0"]).status.success(), "verify tag must require sig by default");
    let ok = bolt(&repo_dir, &home, &["verify", "tag", "v1.4.0", "--allow-unsigned"]);
    assert!(ok.status.success(), "stderr={}", String::from_utf8_lossy(&ok.stderr));
    let strict_plain = bolt(&repo_dir, &home, &["verify", "tag", "v1.4.0", "--allow-unsigned", "--strict"]);
    assert!(!strict_plain.status.success(), "--strict must reject plain commits");

    // 2b. Shallow `--depth=1` clone verifies cleanly with `verify tag --tree-only --allow-unsigned`!
    let shallow_dir = root.join("shallow");
    let repo_url = format!("file://{}", repo_dir.to_str().unwrap().replace('\\', "/"));
    git_ok(&root, &home, &["clone", "--depth=1", "--quiet", &repo_url, shallow_dir.to_str().unwrap()]);
    git_ok(&shallow_dir, &home, &["fetch", "--depth=1", "--quiet", "origin", "tag", "v1.4.0"]);
    let sh_ok = bolt(&shallow_dir, &home, &["verify", "tag", "v1.4.0", "--allow-unsigned", "--tree-only"]);
    assert!(sh_ok.status.success(), "shallow --tree-only verify failed: {}", String::from_utf8_lossy(&sh_ok.stderr));
    let id_tree = bolt(&shallow_dir, &home, &["id", "--tree", "v1.4.0"]);
    assert!(id_tree.status.success());
    assert!(raw_tag.contains(&format!("Bolt-Tree: blake3:{}", String::from_utf8_lossy(&id_tree.stdout).trim())));

    // 3. Tag-rename attack: point `refs/tags/v1.4.1` at `v1.4.0`'s tag object -> MUST FAIL CLOSED!
    let tag_obj_oid = git_ok(&repo_dir, &home, &["rev-parse", "refs/tags/v1.4.0"]).trim().to_owned();
    git_ok(&repo_dir, &home, &["update-ref", "refs/tags/v1.4.1", &tag_obj_oid]);
    let renamed = bolt(&repo_dir, &home, &["verify", "tag", "v1.4.1", "--allow-unsigned"]);
    assert!(!renamed.status.success(), "renamed tag ref must fail closed");
    assert!(String::from_utf8_lossy(&renamed.stderr).contains("tag rename mismatch"));
    git_ok(&repo_dir, &home, &["tag", "-d", "v1.4.1"]);

    // 4. Forged Bolt-Commit or Bolt-Tree trailer -> MUST FAIL CLOSED WITH EXIT CODE 2!
    let wrong = "0".repeat(64);
    git_ok(&repo_dir, &home, &["tag", "-a", "v-forged", "-m", &format!("forged\n\nBolt-Commit: blake3:{wrong}"), "HEAD"]);
    let bad = bolt(&repo_dir, &home, &["verify", "tag", "v-forged", "--allow-unsigned"]);
    assert_eq!(bad.status.code(), Some(2), "forged Bolt-Commit must exit 2: stderr={}", String::from_utf8_lossy(&bad.stderr));
    git_ok(&repo_dir, &home, &["tag", "-d", "v-forged"]);

    git_ok(&repo_dir, &home, &["tag", "-a", "v-forged-tree", "-m", &format!("forged\n\nBolt-Tree: blake3:{wrong}"), "HEAD"]);
    let bad_t = bolt(&repo_dir, &home, &["verify", "tag", "v-forged-tree", "--allow-unsigned", "--tree-only"]);
    assert_eq!(bad_t.status.code(), Some(2), "forged Bolt-Tree must exit 2: stderr={}", String::from_utf8_lossy(&bad_t.stderr));
    git_ok(&repo_dir, &home, &["tag", "-d", "v-forged-tree"]);

    // 5. Conflicting +blake3- suffix vs Bolt-Commit body -> MUST FAIL CLOSED!
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let verified = verify_anchor_tag(&mut repo, "v1.4.0", false, false, false).unwrap();
    let conflict_name = format!("v-conflict+blake3-{}", git_bolt::hex::to_hex(&verified.digest));
    git_ok(&repo_dir, &home, &["tag", "-a", &conflict_name, "-m", &format!("bad\n\nBolt-Commit: blake3:{wrong}"), "HEAD"]);
    assert!(verify_anchor_tag(&mut repo, &conflict_name, false, false, false).is_err());
    git_ok(&repo_dir, &home, &["tag", "-d", &conflict_name]);

    // 6. Lightweight tag rejected by default signed verification.
    let lw_name = format!("v-lw+blake3-{}", git_bolt::hex::to_hex(&verified.digest));
    git_ok(&repo_dir, &home, &["tag", &lw_name, "HEAD"]);
    assert!(!bolt(&repo_dir, &home, &["verify", "tag", &lw_name]).status.success());

    // 7. Reserved lines (`-----BEGIN `, `Bolt-Tree:`, `Bolt-Commit:`) in `-m` rejected BEFORE leaving any orphan tag ref!
    assert!(!bolt(&repo_dir, &home, &["tag", "--unsigned", "v-bad-msg", "-m", "hello\n-----BEGIN FAKE-----"]).status.success());
    assert!(!bolt(&repo_dir, &home, &["tag", "--unsigned", "v-bad-msg", "-m", "Bolt-Tree: blake3:00"]).status.success());
    assert!(!bolt(&repo_dir, &home, &["tag", "--unsigned", "v-bad-msg", "-m", "Bolt-Commit: blake3:00"]).status.success());
    let check_orphan =
        Command::new(resolve_real_git().unwrap()).current_dir(&repo_dir).args(["rev-parse", "--verify", "--quiet", "refs/tags/v-bad-msg"]).output().unwrap();
    assert!(!check_orphan.status.success(), "failed tag creation must not leave orphan ref behind");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn signed_ssh_anchor_tag_end_to_end_on_plain_repo() {
    if Command::new("ssh-keygen").arg("-V").output().is_err() {
        return;
    }
    let root = temp_dir("ssh-signed");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let key = root.join("id_ed25519");
    let kg = Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()]).output().unwrap();
    assert!(kg.status.success(), "ssh-keygen failed: {}", String::from_utf8_lossy(&kg.stderr));
    let pub_key = fs::read_to_string(root.join("id_ed25519.pub")).unwrap();
    let allowed = root.join("allowed_signers");
    fs::write(&allowed, format!("anchor@example.org {}\n", pub_key.trim())).unwrap();

    git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    git_ok(&repo_dir, &home, &["config", "user.name", "Anchor User"]);
    git_ok(&repo_dir, &home, &["config", "user.email", "anchor@example.org"]);
    git_ok(&repo_dir, &home, &["config", "gpg.format", "ssh"]);
    git_ok(&repo_dir, &home, &["config", "user.signingkey", key.to_str().unwrap()]);
    git_ok(&repo_dir, &home, &["config", "gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()]);

    fs::write(repo_dir.join("app.rs"), b"fn main() {}\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "app.rs"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "plain commit"]);

    // Sign a plain-named BLAKE3 anchor tag via `git bolt tag -s v2.0.0` (ONE signing operation!).
    let signed = bolt(&repo_dir, &home, &["tag", "-s", "v2.0.0", "-m", "Signed v2.0.0"]);
    assert!(signed.status.success(), "stderr={}", String::from_utf8_lossy(&signed.stderr));
    assert_eq!(String::from_utf8_lossy(&signed.stdout).trim(), "v2.0.0");

    // Verify signature + inner tag header + full pure-BLAKE3 Merkle root!
    let ver = bolt(&repo_dir, &home, &["tag", "--verify", "v2.0.0", "--verify-sig"]);
    assert!(ver.status.success(), "stderr={}", String::from_utf8_lossy(&ver.stderr));
    let out = String::from_utf8_lossy(&ver.stdout);
    assert!(out.contains("OK v2.0.0") && out.contains("sig verified"), "stdout={out}");

    // Also test `--digest-name` signed tag (`v2.0.1+blake3-...`).
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let dtag = create_anchor_tag(
        &mut repo,
        "v2.0.1",
        "HEAD",
        &AnchorTagOptions { sign: true, digest_name: true, message: Some("Digest-named signed".into()), allow_shallow: false },
    )
    .unwrap();
    assert!(dtag.starts_with("v2.0.1+blake3-"));
    let v2 = verify_anchor_tag(&mut repo, &dtag, true, false, false).unwrap();
    assert!(v2.signature_verified);

    // `--verify-all --verify-sig` verifies both signed anchor tags cleanly.
    let all = bolt(&repo_dir, &home, &["tag", "--verify-all", "--verify-sig"]);
    assert!(all.status.success(), "stderr={}", String::from_utf8_lossy(&all.stderr));

    let _ = fs::remove_dir_all(&root);
}
