include!("../tools/require_nextest.rs");

use blake3_servil_core::throughput::context_key;
use blake3_servil_core::{Mode, convenience, initialize};
use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{DigestCache, GitlinkMap, add_blake3_headers_to_commit, compute_commit_digest, insert_bolt_headers, parse_commit, verify_commit_chain};
use git_bolt::git::{GitRepo, ObjKind, resolve_real_git};
use git_bolt::hex::to_hex;
use git_bolt::hooks::{RefTarget, RefUpdate, check_revision, fsck_repo, verify_ref_batch};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-cache-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Cache Test")
        .env("GIT_AUTHOR_EMAIL", "cache@example.org")
        .env("GIT_COMMITTER_NAME", "Cache Test")
        .env("GIT_COMMITTER_EMAIL", "cache@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {:?} failed:\nstdout: {}\nstderr: {}", args, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_carrying_repo(label: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = temp_dir(label);
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    // These tests exercise the non-Notebook cache regardless of the developer's global enablement.
    run_git_ok(&repo_dir, &home, &["config", "--local", "bolt.notebook", "false"]);
    fs::create_dir_all(repo_dir.join("dir_a")).unwrap();
    fs::create_dir_all(repo_dir.join("dir_b")).unwrap();
    fs::write(repo_dir.join("dir_a/one.txt"), b"alpha content\n").unwrap();
    fs::write(repo_dir.join("dir_b/two.txt"), b"beta content\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c1 = repo.rev_parse("HEAD").unwrap();
    let s1 = add_blake3_headers_to_commit(&mut repo, &c1).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&s1)]);

    fs::write(repo_dir.join("dir_a/one.txt"), b"alpha content v2\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c2"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c2 = repo.rev_parse("HEAD").unwrap();
    let s2 = add_blake3_headers_to_commit(&mut repo, &c2).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&s2)]);

    (root, home, repo_dir)
}

/// Re-sign a modified `.git/bolt-cache` payload with a valid domain-separated BLAKE3 MAC
/// (used to prove audit commands ignore even valid-MAC poisoned cache files, and to prove
/// pack/loose invalidation drops entries even when the cache MAC is valid).
fn resign_cache(cache_path: &Path, mutate: impl FnOnce(&mut [u8])) {
    let mut raw = fs::read(cache_path).unwrap();
    let body_len = raw.len() - 32;
    mutate(&mut raw[..body_len]);
    let context = "git-bolt 2026-12-01 local-cache-v1";
    initialize();
    let key = context_key(context);
    let new_mac = *convenience::hash_with(Mode::DeriveKeyWith(&key), &raw[..body_len]).as_bytes();
    raw[body_len..].copy_from_slice(&new_mac);
    fs::write(cache_path, &raw).unwrap();
}

#[test]
fn disk_cache_persists_and_verifies_packed_repo() {
    let (root, home, repo_dir) = init_carrying_repo("pack-hit");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-cache");
    let _ = fs::remove_file(&cache_path);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_b3 = compute_commit_digest(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();
    assert!(cache_path.is_file(), "verify_ref_batch must persist .git/bolt-cache on success");
    let bytes = fs::read(&cache_path).unwrap();
    assert!(bytes.starts_with(b"GBC1\0\0\0\x01"), "bolt-cache must carry GBC1 v1 header");
    assert!(bytes.windows(32).any(|w| w == head_b3.as_slice()), "bolt-cache must record packed verified commit digest");

    // Second commit editing dir_a/one.txt reuses packed dir_b subtree and stamps identically to raw-byte fsck.
    fs::write(repo_dir.join("dir_a/one.txt"), b"alpha content v3\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c3"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let c3 = repo.rev_parse("HEAD").unwrap();
    let s3 = add_blake3_headers_to_commit(&mut repo, &c3).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&s3)]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let fsck = fsck_repo(&mut repo).unwrap();
    assert!(fsck.contains("3 carrying commit(s) verified"), "unexpected fsck: {fsck}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejected_fetch_never_persists_disk_cache() {
    let (root, home, repo_dir) = init_carrying_repo("reject-no-persist");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-cache");
    let _ = fs::remove_file(&cache_path);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let (_, raw_head) = repo.read_object(&head).unwrap();
    let parsed = parse_commit(raw_head.clone()).unwrap();
    let forged_bytes = insert_bolt_headers(&raw_head, &parsed.tree, &[0xaa; 32], &[[0xbb; 32]], &GitlinkMap::new());
    let forged_oid = repo.hash_object_write(ObjKind::Commit, &forged_bytes).unwrap();

    let err = verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/forged".into(), target: RefTarget::Object(forged_oid) }]).unwrap_err();
    assert!(err.contains("bolt-tree mismatch"), "expected mismatch, got: {err}");
    assert!(!cache_path.exists(), "rejected fetch must never create .git/bolt-cache");

    // Populate a valid cache, then verify another rejected fetch leaves the exact file bytes untouched.
    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();
    let before_bytes = fs::read(&cache_path).unwrap();
    assert!(verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/forged".into(), target: RefTarget::Object(forged_oid) }]).is_err());
    let after_bytes = fs::read(&cache_path).unwrap();
    assert_eq!(before_bytes, after_bytes, "rejected fetch must never modify an existing .git/bolt-cache");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn corrupt_cache_mac_is_rejected_and_rebuilt() {
    let (root, home, repo_dir) = init_carrying_repo("corrupt-cache");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-cache");

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_b3 = compute_commit_digest(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();

    // Poison cached commit digest WITHOUT updating MAC -> MAC verification MUST reject the corrupt
    // cache file so verify_ref_batch recomputes the true digest from raw bytes and passes the pin!
    let mut raw = fs::read(&cache_path).unwrap();
    let body_len = raw.len() - 32;
    let pos = raw[..body_len].windows(32).position(|w| w == head_b3.as_slice()).expect("head_b3 must exist in cache");
    raw[pos..pos + 32].copy_from_slice(&[0xde; 32]);
    fs::write(&cache_path, &raw).unwrap();

    let good_pin = format!("refs/tags/v1.0.0+blake3-{}", to_hex(&head_b3));
    verify_ref_batch(&mut repo, &[RefUpdate { refname: good_pin, target: RefTarget::Object(head) }])
        .expect("bad-MAC poisoned cache must be ignored so raw-byte verification succeeds");

    // Rebuilt cache must now contain the restored true digest.
    let rebuilt = fs::read(&cache_path).unwrap();
    assert!(rebuilt.windows(32).any(|w| w == head_b3.as_slice()), "corrupt cache must be cleanly rebuilt");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn overlapping_pack_and_repack_invalidate_even_valid_mac_poisoned_cache() {
    let (root, home, repo_dir) = init_carrying_repo("invalidation");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-cache");

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_b3 = compute_commit_digest(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();
    let good_pin = format!("refs/tags/v1.0.0+blake3-{}", to_hex(&head_b3));

    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();

    // Poison head_b3 with a VALID cache MAC: while pack-OLD is untouched and disjoint, verify_ref_batch
    // reads the poisoned entry and rejects good_pin (proving the cache was actually consulted!).
    resign_cache(&cache_path, |body| {
        let pos = body.windows(32).position(|w| w == head_b3.as_slice()).expect("head_b3 in cache");
        body[pos..pos + 32].copy_from_slice(&[0xde; 32]);
    });
    assert!(
        verify_ref_batch(&mut repo, &[RefUpdate { refname: good_pin.clone(), target: RefTarget::Object(head) }]).is_err(),
        "sanity check: valid-MAC poisoned cache entry must be consulted when pack is unchanged and disjoint"
    );

    // 1. Overlapping second pack (simulates a duplicate-OID fetch pack) MUST disable composite cache!
    let pack_dir = repo_dir.join(".git/objects/pack");
    let orig_packs: Vec<PathBuf> = fs::read_dir(&pack_dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).collect();
    let p_oid = run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD~1"]).trim().to_owned();
    let pack_in = format!("{p_oid}\n");
    let mut child = Command::new(resolve_real_git().unwrap())
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["pack-objects", "--quiet", pack_dir.join("pack").to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(pack_in.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git pack-objects failed");
    assert!(fs::read_dir(&pack_dir).unwrap().count() > orig_packs.len(), "second overlapping pack must exist");

    // With two overlapping packs, store_is_disjoint is false -> poisoned verified_commits entry MUST
    // be ignored -> verify_ref_batch hashes raw bytes and PASSES good_pin!
    verify_ref_batch(&mut repo, &[RefUpdate { refname: good_pin.clone(), target: RefTarget::Object(head) }])
        .expect("overlapping second pack must disable composite cache and re-verify from raw bytes");

    // 2. Repack (`git repack -a -d -f`) replaces the pack hash/fingerprint -> even a re-poisoned
    //    cache bound to the old pack MUST be completely invalidated!
    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();
    resign_cache(&cache_path, |body| {
        if let Some(pos) = body.windows(32).position(|w| w == head_b3.as_slice()) {
            body[pos..pos + 32].copy_from_slice(&[0xde; 32]);
        }
    });
    // Add one dummy commit & gc so the pack hash changes cleanly while head remains reachable.
    fs::write(repo_dir.join("dir_b/two.txt"), b"beta v2\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c3"]);
    run_git_ok(&repo_dir, &home, &["gc", "--prune=now", "--no-cruft", "--quiet"]);

    verify_ref_batch(&mut repo, &[RefUpdate { refname: good_pin, target: RefTarget::Object(head) }])
        .expect("repack changing pack hash/fingerprint must invalidate old cached entries");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fsck_and_check_ignore_even_valid_mac_poisoned_disk_cache() {
    let (root, home, repo_dir) = init_carrying_repo("audit-ignores-cache");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);
    let cache_path = repo_dir.join(".git/bolt-cache");

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let true_b3 = compute_commit_digest(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();
    resign_cache(&cache_path, |body| {
        let pos = body.windows(32).position(|w| w == true_b3.as_slice()).expect("true_b3 in cache");
        body[pos..pos + 32].copy_from_slice(&[0xde; 32]);
    });

    // Audit commands MUST ignore .git/bolt-cache completely and compute the true raw-byte digest!
    let fsck_out = fsck_repo(&mut repo).expect("fsck must ignore poisoned .git/bolt-cache");
    assert!(fsck_out.contains("2 carrying commit(s) verified"), "unexpected fsck output: {fsck_out}");
    let chk_out = check_revision(&mut repo, "HEAD", Some(&true_b3), false).expect("check --expect must ignore poisoned .git/bolt-cache");
    assert!(chk_out.contains(&to_hex(&true_b3)));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn pinned_ref_mismatch_still_fails_closed_on_cached_verified_commit() {
    let (root, home, repo_dir) = init_carrying_repo("pin-on-cached");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let true_b3 = compute_commit_digest(&mut repo, &ctx, &head, &mut DigestCache::memory_only()).unwrap();

    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head) }]).unwrap();

    // Wrong +blake3- pin targeting cached commit MUST still fail closed!
    let bad_ref = format!("refs/tags/v1.0.0+blake3-{}", "0".repeat(64));
    let err = verify_ref_batch(&mut repo, &[RefUpdate { refname: bad_ref, target: RefTarget::Object(head) }]).unwrap_err();
    assert!(err.contains("BLAKE3 digest mismatch"), "wrong pin on cached commit must fail closed, got: {err}");

    // Matching +blake3- pin targeting cached commit MUST succeed!
    let good_ref = format!("refs/tags/v1.0.0+blake3-{}", to_hex(&true_b3));
    verify_ref_batch(&mut repo, &[RefUpdate { refname: good_ref, target: RefTarget::Object(head) }]).unwrap();

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn alternates_disable_disk_cache_and_worktree_uses_common_dir() {
    let (root, home, repo_dir) = init_carrying_repo("alt-and-wt");
    run_git_ok(&repo_dir, &home, &["gc", "--quiet"]);

    // 1. Linked worktree writes bolt-cache into common_dir, not its private worktree gitdir.
    let wt_dir = root.join("wt");
    run_git_ok(&repo_dir, &home, &["worktree", "add", "-b", "wt-branch", wt_dir.to_str().unwrap()]);
    let cache_path = repo_dir.join(".git/bolt-cache");
    let _ = fs::remove_file(&cache_path);

    fs::write(wt_dir.join("dir_a/one.txt"), b"from worktree\n").unwrap();
    run_git_ok(&wt_dir, &home, &["add", "."]);
    run_git_ok(&wt_dir, &home, &["commit", "-m", "wt commit"]);
    let mut wt_repo = GitRepo::open(Some(&wt_dir)).unwrap();
    let wt_head = wt_repo.rev_parse("HEAD").unwrap();
    let stamped = add_blake3_headers_to_commit(&mut wt_repo, &wt_head).unwrap();
    run_git_ok(&wt_dir, &home, &["update-ref", "refs/heads/wt-branch", &to_hex(&stamped)]);
    assert!(cache_path.is_file(), "linked worktree must write cache to common_dir/bolt-cache");

    // 2. Non-empty objects/info/alternates disables disk cache cleanly (no cache created when absent).
    let _ = fs::remove_file(&cache_path);
    let alt = repo_dir.join(".git/objects/info/alternates");
    fs::create_dir_all(alt.parent().unwrap()).unwrap();
    fs::write(&alt, "/nonexistent/alternate/objects\n").unwrap();
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let main_head = repo.rev_parse("refs/heads/main").unwrap();
    verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(main_head) }]).unwrap();
    assert!(!cache_path.exists(), "active alternates must disable disk cache creation");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cached_subtree_with_submodule_still_resolves_bolt_gitlink() {
    let root = temp_dir("submodule-cache");
    let home = root.join("home");
    let sub_dir = root.join("sub");
    let super_dir = root.join("super");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&super_dir).unwrap();

    run_git_ok(&sub_dir, &home, &["init", "-b", "main"]);
    fs::write(sub_dir.join("lib.txt"), b"sub v1\n").unwrap();
    run_git_ok(&sub_dir, &home, &["add", "."]);
    run_git_ok(&sub_dir, &home, &["commit", "-m", "sub1"]);
    let mut sub_repo = GitRepo::open(Some(&sub_dir)).unwrap();
    let sub_c1 = sub_repo.rev_parse("HEAD").unwrap();
    let sub_s1 = add_blake3_headers_to_commit(&mut sub_repo, &sub_c1).unwrap();
    run_git_ok(&sub_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&sub_s1)]);

    run_git_ok(&super_dir, &home, &["init", "-b", "main"]);
    fs::create_dir_all(super_dir.join("plain_dir")).unwrap();
    fs::write(super_dir.join("plain_dir/p.txt"), b"plain\n").unwrap();
    run_git_ok(&super_dir, &home, &["-c", "protocol.file.allow=always", "submodule", "add", sub_dir.to_str().unwrap(), "deps/sub"]);
    run_git_ok(&super_dir, &home, &["add", "."]);
    run_git_ok(&super_dir, &home, &["commit", "-m", "plain super with sub"]);

    // Pack superproject and warm plain-tree cache (deps/ is packed with legacy_gl == 1).
    run_git_ok(&super_dir, &home, &["gc", "--quiet"]);
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    let c_plain = super_repo.rev_parse("HEAD").unwrap();
    let s1 = add_blake3_headers_to_commit(&mut super_repo, &c_plain).unwrap();
    run_git_ok(&super_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&s1)]);
    // Verify via verify_ref_batch after packing a plain commit whose deps/ subtree has legacy_gl == 1.
    run_git_ok(&super_dir, &home, &["gc", "--quiet"]);
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    verify_ref_batch(&mut super_repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(s1) }]).unwrap();

    // Now commit a change strictly under plain_dir/ while deps/ tree OID stays unchanged & packed:
    // resolve_local_gitlinks_cached MUST NOT skip deps/ (legacy_gl == 1) and MUST attach bolt-gitlink!
    fs::write(super_dir.join("plain_dir/p.txt"), b"plain v2\n").unwrap();
    run_git_ok(&super_dir, &home, &["add", "plain_dir/p.txt"]);
    run_git_ok(&super_dir, &home, &["commit", "-m", "touch plain_dir"]);
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    let c2 = super_repo.rev_parse("HEAD").unwrap();
    let s2 = add_blake3_headers_to_commit(&mut super_repo, &c2).unwrap();
    run_git_ok(&super_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&s2)]);

    let raw_s2 = run_git_ok(&super_dir, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw_s2.contains("bolt-gitlink blake3 "), "cached deps/ subtree containing submodule must still resolve bolt-gitlink:\n{raw_s2}");
    let ctx = ContextKeys::new();
    let rep = verify_commit_chain(&mut super_repo, &ctx, &s2, None, true, false).unwrap();
    assert_eq!(rep.submodules.asserted_blake3_gitlinks, 1);

    let _ = fs::remove_dir_all(&root);
}
