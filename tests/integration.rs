include!("../tools/require_nextest.rs");

use git_bolt::canonical::{CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, build_canonical_commit, encode_canonical_tree};
use git_bolt::chain::{
    ChainErrorKind, DigestCache, GitlinkMap, add_blake3_headers_to_commit, compute_tree_digest, hash_blob_streaming, insert_bolt_headers, parse_commit,
    peel_to_commit, resolve_local_gitlinks, verify_commit_chain,
};
use git_bolt::git::{GitRepo, ObjKind, resolve_real_git};
use git_bolt::hex::{decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use git_bolt::hooks::{RefTarget, RefUpdate, check_revision, coverage_report, fsck_repo, parse_ref_transaction_lines, verify_ref_batch};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-test-{}-{}-{n}", label, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn bolt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"))
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Maya Dev")
        .env("GIT_AUTHOR_EMAIL", "maya@example.org")
        .env("GIT_COMMITTER_NAME", "Maya Dev")
        .env("GIT_COMMITTER_EMAIL", "maya@example.org")
        .env("GIT_AUTHOR_DATE", "1795850000 +0000")
        .env("GIT_COMMITTER_DATE", "1795850000 +0000")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(bolt_bin()).current_dir(dir).env("HOME", home).env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap()
}

fn run_bolt_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_bolt(dir, home, args);
    assert!(
        out.status.success(),
        "git-bolt {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn canonical_tree_commit_and_tag_encoding_and_strict_rejections() {
    let ctx = ContextKeys::new();
    let blob_oid = ctx.hash_file(b"hello world\n");
    let sub_oid = ctx.hash_dir(&[]);
    let gl_b3 = ctx.hash_commit(b"tree 0000000000000000000000000000000000000000000000000000000000000000\n\ninit\n");

    let entries = vec![
        CanonicalTreeEntry { mode: b"100644".to_vec(), mode_val: 0o100644, name: b"a.txt".to_vec(), target: CanonicalTreeTarget::Blob(blob_oid) },
        CanonicalTreeEntry { mode: b"40000".to_vec(), mode_val: 0o040000, name: b"dir".to_vec(), target: CanonicalTreeTarget::Tree(sub_oid) },
        CanonicalTreeEntry {
            mode: b"160000".to_vec(),
            mode_val: 0o160000,
            name: b"sub".to_vec(),
            target: CanonicalTreeTarget::Gitlink(GitlinkTarget::Blake3(gl_b3)),
        },
    ];
    let raw_tree = encode_canonical_tree(&entries).unwrap();
    assert!(!raw_tree.is_empty());

    // Reject duplicate and unsorted entries.
    let dup = vec![entries[0].clone(), entries[0].clone()];
    assert!(encode_canonical_tree(&dup).is_err());
    let unsorted = vec![entries[1].clone(), entries[0].clone()];
    assert!(encode_canonical_tree(&unsorted).is_err());

    // CanonicalCommit strips SHA-1 tree/parent, bolt-*, signet-*, gpgsig headers identically.
    let tree_b3 = ctx.hash_dir(&raw_tree);
    let p_b3 = ctx.hash_commit(b"tree 0000000000000000000000000000000000000000000000000000000000000000\n\nroot\n");
    let raw_plain = b"tree 1111111111111111111111111111111111111111\nparent 2222222222222222222222222222222222222222\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nmsg\n";
    let raw_carrying = format!(
        "tree 1111111111111111111111111111111111111111\nparent 2222222222222222222222222222222222222222\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree blake3 1111111111111111111111111111111111111111 {}\nbolt-parent blake3 {}\ngpgsig -----BEGIN PGP SIGNATURE-----\n dummy\n -----END PGP SIGNATURE-----\n\nmsg\n",
        to_hex(&tree_b3),
        to_hex(&p_b3)
    );
    let c1 = build_canonical_commit(&tree_b3, &[p_b3], raw_plain);
    let c2 = build_canonical_commit(&tree_b3, &[p_b3], raw_carrying.as_bytes());
    assert_eq!(c1, c2, "plain and carrying/signed commits MUST hash to identical CanonicalCommit");

    // Optional +blake3-<64> parser rejects malformed/conflicting/walk-op pins.
    let commit_b3 = ctx.hash_commit(&c1);
    let pin_hex = to_hex(&commit_b3);
    assert_eq!(extract_blake3_pin_from_refname(&format!("refs/tags/v1.0.0+blake3-{pin_hex}")).unwrap(), Some(commit_b3));
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{}", &pin_hex[..48])).is_err());
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{pin_hex}~1")).is_err());
    let _ = fs::remove_dir_all(temp_dir("canon-noop"));
}

#[test]
fn overlay_hooks_policy_and_tamper_detection() {
    let root = temp_dir("overlay");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Enable global hooks without touching core.hooksPath.
    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_bolt_ok(&repo_dir, &home, &["enable", "--global", "--stamp-commits"]);
    assert!(!run_git(&repo_dir, &home, &["config", "--global", "--get", "core.hooksPath"]).status.success());

    // Normal workflow: plain git commits automatically gain bolt-tree & bolt-parent headers.
    fs::write(repo_dir.join("README.md"), b"# Normal App\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "README.md"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "initial commit"]);
    let raw1 = run_git_ok(&repo_dir, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw1.contains("bolt-tree blake3 "), "missing bolt-tree header:\n{raw1}");
    assert!(!raw1.contains("bolt-parent blake3 "));

    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/main.rs"), b"fn main() {}\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "src/main.rs"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "add src/main.rs"]);
    let raw2 = run_git_ok(&repo_dir, &home, &["cat-file", "-p", "HEAD"]);
    assert!(raw2.contains("bolt-tree blake3 "));
    assert!(raw2.contains("bolt-parent blake3 "));

    // Stock `git fsck --strict` and `git bolt fsck` both pass cleanly.
    run_git_ok(&repo_dir, &home, &["fsck", "--strict"]);
    let fsck_out = run_bolt_ok(&repo_dir, &home, &["fsck"]);
    assert!(fsck_out.contains("1 carrying tip(s); 2 carrying commit(s) verified"), "unexpected fsck output: {fsck_out}");

    // Coverage and check with ordinary branch names.
    let cov = run_bolt_ok(&repo_dir, &home, &["coverage"]);
    assert!(cov.contains("1/1 ref tips carry BLAKE3 headers"));
    let head_b3 = run_bolt_ok(&repo_dir, &home, &["id", "HEAD"]).trim().to_owned();
    let chk = run_bolt_ok(&repo_dir, &home, &["check", "HEAD", "--expect", &head_b3]);
    assert!(chk.contains("OK HEAD"));

    // Commit with pre-existing gpgsig is preserved untouched.
    let mut grepo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head_sha1 = grepo.rev_parse("HEAD").unwrap();
    let (_, raw_head) = grepo.read_object(&head_sha1).unwrap();
    let fake_signed = format!(
        "tree {}\nparent {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n abc\n -----END PGP SIGNATURE-----\n\nsigned\n",
        to_hex(&parse_commit(raw_head.clone()).unwrap().tree),
        to_hex(&head_sha1)
    );
    let signed_oid = grepo.hash_object_write(ObjKind::Commit, fake_signed.as_bytes()).unwrap();
    assert_eq!(add_blake3_headers_to_commit(&mut grepo, &signed_oid).unwrap(), signed_oid);

    // `bolt.missing = error` rejects a plain commit arriving on a remote-tracking ref.
    run_bolt_ok(&repo_dir, &home, &["policy", "--missing", "error", "--local"]);
    let plain_raw = format!(
        "tree {}\nparent {}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nplain commit without bolt headers\n",
        to_hex(&parse_commit(raw_head).unwrap().tree),
        to_hex(&head_sha1)
    );
    let plain_oid = grepo.hash_object_write(ObjKind::Commit, plain_raw.as_bytes()).unwrap();
    let err_missing =
        verify_ref_batch(&mut grepo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(plain_oid) }]).unwrap_err();
    assert!(err_missing.contains("bolt.missing=error"), "got: {err_missing}");

    // Tampered bolt-tree digest is caught.
    let tpos = raw2.find("bolt-tree blake3 ").unwrap() + 58;
    let mut bad_tree_raw = raw2.clone();
    let trepl = if &bad_tree_raw[tpos..tpos + 4] == "dead" { "beef" } else { "dead" };
    bad_tree_raw.replace_range(tpos..tpos + 4, trepl);
    let bad_tree_oid = grepo.hash_object_write(ObjKind::Commit, bad_tree_raw.as_bytes()).unwrap();
    let ctx = ContextKeys::new();
    let err_tree = verify_commit_chain(&mut grepo, &ctx, &bad_tree_oid, None, true, false).unwrap_err();
    assert!(err_tree.message.contains("bolt-tree mismatch"), "got: {}", err_tree.message);

    // Tampered bolt-parent digest is caught.
    let ppos = raw2.find("bolt-parent blake3 ").unwrap() + 19;
    let mut bad_p = raw2.clone();
    let repl = if &bad_p[ppos..ppos + 4] == "beef" { "cafe" } else { "beef" };
    bad_p.replace_range(ppos..ppos + 4, repl);
    let bad_p_oid = grepo.hash_object_write(ObjKind::Commit, bad_p.as_bytes()).unwrap();
    let err_parent = verify_commit_chain(&mut grepo, &ctx, &bad_p_oid, None, true, false).unwrap_err();
    assert!(err_parent.message.contains("bolt-parent #0 mismatch"), "got: {}", err_parent.message);

    // Malformed reference-transaction record is rejected.
    assert!(parse_ref_transaction_lines(b"0000000000000000000000000000000000000000 1111111111111111111111111111111111111111\n").is_err());

    // Conflicting +blake3- pin (wrong) vs --expect (matching) fails with a conflict error.
    let other_hex = "00".repeat(32);
    let bad_tag = format!("v1+blake3-{other_hex}");
    assert!(!run_git(&repo_dir, &home, &["tag", &bad_tag]).status.success());
    fs::write(repo_dir.join(".git/refs/tags").join(&bad_tag), format!("{}\n", to_hex(&head_sha1))).unwrap();
    let head_b3_bytes = decode_lower_hex::<32>(&head_b3).unwrap();
    let conflict_err = check_revision(&mut grepo, &bad_tag, Some(&head_b3_bytes), false).unwrap_err();
    assert!(conflict_err.contains("conflicting BLAKE3 expectations"), "got: {conflict_err}");
    fs::remove_file(repo_dir.join(".git/refs/tags").join(&bad_tag)).unwrap();
    let _ = fsck_repo(&mut grepo).unwrap();
    let _ = coverage_report(&mut grepo).unwrap();

    // Shallow graft handling: allow_shallow=true stops at graft; allow_shallow=false walks past.
    fs::write(repo_dir.join(".git/shallow"), format!("{}\n", to_hex(&head_sha1))).unwrap();
    let mut srepo = GitRepo::open(Some(&repo_dir)).unwrap();
    let rep_shallow = verify_commit_chain(&mut srepo, &ctx, &head_sha1, None, true, false).unwrap();
    assert!(rep_shallow.shallow_boundary_hit);
    let rep_no_shallow = verify_commit_chain(&mut srepo, &ctx, &head_sha1, None, false, false).unwrap();
    assert!(!rep_no_shallow.shallow_boundary_hit);

    run_bolt_ok(&repo_dir, &home, &["disable", "--global"]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn causal_fixes_canonical_tree_headers_and_ref_tx_strictness() {
    let ctx = ContextKeys::new();
    let z = [0u8; 32];

    // Non-adjacent duplicate names (file "a" < file "a.c" < dir "a/") MUST be rejected.
    let non_adj_dup = vec![
        CanonicalTreeEntry { mode: b"100644".to_vec(), mode_val: 0o100644, name: b"a".to_vec(), target: CanonicalTreeTarget::Blob(z) },
        CanonicalTreeEntry { mode: b"100644".to_vec(), mode_val: 0o100644, name: b"a.c".to_vec(), target: CanonicalTreeTarget::Blob(z) },
        CanonicalTreeEntry { mode: b"40000".to_vec(), mode_val: 0o040000, name: b"a".to_vec(), target: CanonicalTreeTarget::Tree(z) },
    ];
    assert!(encode_canonical_tree(&non_adj_dup).is_err(), "non-adjacent file/dir duplicate name 'a' must fail");

    // Stale bolt-tree with wrong bolt-parent count MUST error rather than silently classify as Stale.
    let stale_wrong_parents = format!(
        "tree {}\nparent {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree blake3 {} {}\n\nmsg\n",
        "11".repeat(20),
        "22".repeat(20),
        "33".repeat(20),
        "44".repeat(32),
    );
    assert!(parse_commit(stale_wrong_parents.into_bytes()).is_err(), "stale bolt-tree with missing bolt-parent must error");

    // insert_bolt_headers MUST not split a committer continuation line and MUST preserve foreign headers.
    let raw_with_cont = format!(
        "tree {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n extra-committer-line\nsignet-tree blake3 {}\n\nmsg\n",
        "11".repeat(20),
        "55".repeat(32)
    );
    let inserted = insert_bolt_headers(raw_with_cont.as_bytes(), &[0x11; 20], &[0xaa; 32], &[], &GitlinkMap::new());
    let inserted_s = String::from_utf8(inserted).unwrap();
    assert!(inserted_s.contains("committer A <a@b> 1 +0000\n extra-committer-line\nbolt-tree blake3 "), "got:\n{inserted_s}");
    assert!(inserted_s.contains("signet-tree blake3 "), "unrelated headers must be preserved:\n{inserted_s}");

    // parse_ref_transaction_lines MUST reject invalid old IDs and empty symbolic targets.
    let zero = "00".repeat(20);
    assert!(parse_ref_transaction_lines(format!("not-a-sha1 {zero} refs/heads/main\n").as_bytes()).is_err());
    assert!(parse_ref_transaction_lines(format!("{zero} ref: refs/heads/main\n").as_bytes()).is_err());

    // Distinct multi-pin refnames MUST fail; matching duplicates MUST succeed.
    let a = "aa".repeat(32);
    let b = "bb".repeat(32);
    assert!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{a}.blake3-{b}")).is_err());
    assert_eq!(extract_blake3_pin_from_refname(&format!("refs/tags/v1+blake3-{a}.blake3-{a}")).unwrap(), Some([0xaa; 32]));

    // build_canonical_commit distinguishes absent body, empty body, and non-empty body.
    let t_b3 = [0x12; 32];
    let base_hdr = format!("tree {}\ncommitter X <x@y> 1 +0000", "11".repeat(20));
    let c_absent = String::from_utf8(build_canonical_commit(&t_b3, &[], base_hdr.as_bytes())).unwrap();
    let c_empty = String::from_utf8(build_canonical_commit(&t_b3, &[], format!("{base_hdr}\n\n").as_bytes())).unwrap();
    let c_msg = String::from_utf8(build_canonical_commit(&t_b3, &[], format!("{base_hdr}\n\nm").as_bytes())).unwrap();
    assert!(c_absent.ends_with("committer X <x@y> 1 +0000"));
    assert!(c_empty.ends_with("committer X <x@y> 1 +0000\n\n"));
    assert!(c_msg.ends_with("committer X <x@y> 1 +0000\n\nm"));
    let _ = ctx;
}

#[test]
fn causal_fixes_independent_blake3_oracle_gitlinks_tags_and_hooks() {
    let root = temp_dir("causal-repo");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let ctx = ContextKeys::new();

    // 1. Independent pure-Python BLAKE3 derive-key vectors at exact 0 / 16384 / 16385 boundaries.
    let vectors: [(usize, &str); 3] = [
        (0, "6dfbad1212ac4d6caa44a5195623e26cc4c6e185d58cc40fd2e9835dbac5c2e6"),
        (16_384, "eac324f20f2729600d25efa27c6802fef2062dce90a1742b481ec216a2b35336"),
        (16_385, "11b0e519ba1dc3d98bcee0dde008788d5665b0a880559f2a37d56859659bba33"),
    ];
    let mut cache = DigestCache::memory_only();
    for (len, expected_hex) in vectors {
        let payload: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let oid = repo.hash_object_write(ObjKind::Blob, &payload).unwrap();
        assert_eq!(to_hex(&ctx.hash_file(&payload)), expected_hex);
        assert_eq!(to_hex(&hash_blob_streaming(&mut repo, &ctx, &oid, &mut cache).unwrap()), expected_hex);
    }

    // 2. Independent pure-Python vectors for 0x01 legacy vs 0x02 BLAKE3 gitlink encoding.
    let sub_sha1 = [0x11u8; 20];
    let sub_b3 = [0x22u8; 32];
    let mut raw_tree = b"160000 sub\0".to_vec();
    raw_tree.extend_from_slice(&sub_sha1);
    let tree_oid = repo.hash_object_write(ObjKind::Tree, &raw_tree).unwrap();
    let d_legacy = compute_tree_digest(&mut repo, &ctx, &tree_oid, &GitlinkMap::new(), &mut cache).unwrap();
    assert_eq!(to_hex(&d_legacy), "3c907d6a1eca2469df402a5eb957cf06745b1d8695034cf70afd8ae908bc8cdf");
    let mut gl = GitlinkMap::new();
    gl.insert(sub_sha1, sub_b3);
    let d_b3 = compute_tree_digest(&mut repo, &ctx, &tree_oid, &gl, &mut cache).unwrap();
    assert_eq!(to_hex(&d_b3), "80fcd7939df982d6ac3ee97589cb871969c3c2c9a962e76f83a62028cc83c1d9");

    // 3. Commit with gpgsig-sha256 MUST NOT be rewritten by add_blake3_headers_to_commit.
    fs::write(repo_dir.join("f.txt"), b"hi\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "f.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "base"]);
    let base_sha1 = repo.rev_parse("HEAD").unwrap();
    let (_, base_raw) = repo.read_object(&base_sha1).unwrap();
    let base_tree = parse_commit(base_raw).unwrap().tree;
    let sig256_raw = format!(
        "tree {}\nparent {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n dummy\n -----END SSH SIGNATURE-----\n\nsigned256\n",
        to_hex(&base_tree),
        to_hex(&base_sha1)
    );
    let sig256_oid = repo.hash_object_write(ObjKind::Commit, sig256_raw.as_bytes()).unwrap();
    assert_eq!(add_blake3_headers_to_commit(&mut repo, &sig256_oid).unwrap(), sig256_oid);

    // 4. Tag declaring `type blob` pointing to a commit MUST fail with Mismatch (not NotACommit).
    let bad_tag_raw = format!("object {}\ntype blob\ntag liar\ntagger A <a@b> 1 +0000\n\nlie\n", to_hex(&base_sha1));
    let bad_tag_oid = repo.hash_object_write(ObjKind::Tag, bad_tag_raw.as_bytes()).unwrap();
    let err = verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/tags/liar".into(), target: RefTarget::Object(bad_tag_oid) }]).unwrap_err();
    assert!(err.contains("tag target type mismatch"), "got: {err}");

    // 5. Exactly 64 nested annotated tags succeed; 65th tag MUST fail.
    let mut cur_oid = base_sha1;
    let mut cur_kind = "commit";
    for i in 1..=65 {
        let traw = format!("object {}\ntype {cur_kind}\ntag t{i}\ntagger A <a@b> {i} +0000\n\nt{i}\n", to_hex(&cur_oid));
        cur_oid = repo.hash_object_write(ObjKind::Tag, traw.as_bytes()).unwrap();
        cur_kind = "tag";
        if i == 64 {
            assert_eq!(peel_to_commit(&mut repo, &cur_oid).unwrap(), base_sha1);
        }
    }
    assert!(peel_to_commit(&mut repo, &cur_oid).is_err());

    // 6. Padded bolt.missing = " ignore " MUST be rejected rather than silently trimmed.
    run_git_ok(&repo_dir, &home, &["config", "--local", "bolt.missing", " ignore "]);
    assert!(verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/heads/main".into(), target: RefTarget::Object(base_sha1) }]).is_err());
    run_git_ok(&repo_dir, &home, &["config", "--local", "--unset", "bolt.missing"]);

    // 7. Forged submodule carrying commit MUST NOT be accepted by resolve_local_gitlinks.
    let sub_dir = repo_dir.join("submod");
    fs::create_dir_all(&sub_dir).unwrap();
    run_git_ok(&sub_dir, &home, &["init", "-b", "main"]);
    fs::write(sub_dir.join("s.txt"), b"sub\n").unwrap();
    run_git_ok(&sub_dir, &home, &["add", "s.txt"]);
    run_git_ok(&sub_dir, &home, &["commit", "-m", "sub init"]);
    let mut sub_repo = GitRepo::open(Some(&sub_dir)).unwrap();
    let sub_head = sub_repo.rev_parse("HEAD").unwrap();
    let (_, sub_raw) = sub_repo.read_object(&sub_head).unwrap();
    let sub_tree = parse_commit(sub_raw).unwrap().tree;
    let forged_sub = format!(
        "tree {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree blake3 {} {}\n\nforged\n",
        to_hex(&sub_tree),
        to_hex(&sub_tree),
        "ff".repeat(32)
    );
    let forged_sub_oid = sub_repo.hash_object_write(ObjKind::Commit, forged_sub.as_bytes()).unwrap();
    let mut parent_tree_bytes = b"160000 submod\0".to_vec();
    parent_tree_bytes.extend_from_slice(&forged_sub_oid);
    let parent_tree_oid = repo.hash_object_write(ObjKind::Tree, &parent_tree_bytes).unwrap();
    let err = resolve_local_gitlinks(&mut repo, &ctx, &parent_tree_oid).unwrap_err();
    assert_eq!(err.kind, ChainErrorKind::Mismatch, "forged submodule commit must fail closed with Mismatch, got: {err:?}");

    // 8. Squash post-merge hook (arg "1") MUST leave a pre-existing plain 2-parent HEAD untouched.
    let merge_raw = format!(
        "tree {}\nparent {}\nparent {}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nplain merge\n",
        to_hex(&base_tree),
        to_hex(&base_sha1),
        to_hex(&base_sha1)
    );
    let merge_oid = repo.hash_object_write(ObjKind::Commit, merge_raw.as_bytes()).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &to_hex(&merge_oid)]);
    run_bolt_ok(&repo_dir, &home, &["__hook-post-merge", "1"]);
    assert_eq!(repo.rev_parse("HEAD").unwrap(), merge_oid, "squash post-merge must not rewrite pre-existing HEAD");

    // 9. post-rewrite hook whose stdin lists another commit (not HEAD) MUST leave plain HEAD untouched.
    let other_hex = "ab".repeat(20);
    let post_rw = Command::new(bolt_bin())
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["__hook-post-rewrite", "rebase"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    post_rw.stdin.as_ref().unwrap().write_all(format!("{} {other_hex}\n", to_hex(&base_sha1)).as_bytes()).unwrap();
    let rw_out = post_rw.wait_with_output().unwrap();
    assert!(rw_out.status.success(), "stderr: {}", String::from_utf8_lossy(&rw_out.stderr));
    assert_eq!(repo.rev_parse("HEAD").unwrap(), merge_oid, "post-rewrite for non-HEAD commit must not rewrite HEAD");

    // 10. fsck_repo and coverage_report MUST propagate corrupt tag/missing-target errors (even on local branches).
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/tags/corrupt-tag-ref", &to_hex(&bad_tag_oid)]);
    assert!(fsck_repo(&mut repo).is_err(), "fsck_repo must propagate tag target type mismatch");
    assert!(coverage_report(&mut repo).is_err(), "coverage_report must propagate peel errors");
    run_git_ok(&repo_dir, &home, &["update-ref", "-d", "refs/tags/corrupt-tag-ref"]);
    fs::write(repo_dir.join(".git/refs/heads/dangling-local"), format!("{}\n", "ee".repeat(20))).unwrap();
    assert!(fsck_repo(&mut repo).is_err(), "fsck_repo must propagate missing target on local branch under bolt.missing=ignore");
    assert!(coverage_report(&mut repo).is_err(), "coverage_report must propagate missing target");
    fs::remove_file(repo_dir.join(".git/refs/heads/dangling-local")).unwrap();

    // 11. Carrying shallow graft with genuinely absent parent + plain merge over (carrying root, plain shallow graft).
    let carrying_root = add_blake3_headers_to_commit(&mut repo, &base_sha1).unwrap();
    let missing_parent = [0xdeu8; 20];
    let graft_plain_raw =
        format!("tree {}\nparent {}\nauthor A <a@b> 3 +0000\ncommitter A <a@b> 3 +0000\n\ngraft plain\n", to_hex(&base_tree), to_hex(&missing_parent));
    let graft_plain_oid = repo.hash_object_write(ObjKind::Commit, graft_plain_raw.as_bytes()).unwrap();
    let mix_merge_raw = format!(
        "tree {}\nparent {}\nparent {}\nauthor A <a@b> 4 +0000\ncommitter A <a@b> 4 +0000\n\nmix merge\n",
        to_hex(&base_tree),
        to_hex(&carrying_root),
        to_hex(&graft_plain_oid)
    );
    let mix_merge_oid = repo.hash_object_write(ObjKind::Commit, mix_merge_raw.as_bytes()).unwrap();

    let mut cache2 = DigestCache::memory_only();
    let t_dig = compute_tree_digest(&mut repo, &ctx, &base_tree, &GitlinkMap::new(), &mut cache2).unwrap();
    let graft_carrying_raw = format!(
        "tree {}\nparent {}\nauthor A <a@b> 5 +0000\ncommitter A <a@b> 5 +0000\nbolt-tree blake3 {} {}\nbolt-parent blake3 {}\n\ngraft carrying\n",
        to_hex(&base_tree),
        to_hex(&missing_parent),
        to_hex(&base_tree),
        to_hex(&t_dig),
        "99".repeat(32)
    );
    let graft_carrying_oid = repo.hash_object_write(ObjKind::Commit, graft_carrying_raw.as_bytes()).unwrap();
    fs::write(repo_dir.join(".git/shallow"), format!("{}\n{}\n", to_hex(&graft_plain_oid), to_hex(&graft_carrying_oid))).unwrap();
    let mut repo_shallow = GitRepo::open(Some(&repo_dir)).unwrap();

    // Plain merge with parent 1 = carrying_root, parent 2 = shallow graft (whose parent is absent).
    let mix_rep = verify_commit_chain(&mut repo_shallow, &ctx, &mix_merge_oid, None, true, false).unwrap();
    assert!(mix_rep.shallow_boundary_hit, "shallow graft boundary must be recorded");
    assert!(verify_commit_chain(&mut repo_shallow, &ctx, &mix_merge_oid, None, false, false).is_err(), "disallow shallow must fail on absent parent");

    // Valid carrying shallow graft with genuinely absent parent MUST pass when allow_shallow=true and fail when false.
    let gc_rep = verify_commit_chain(&mut repo_shallow, &ctx, &graft_carrying_oid, None, true, false).unwrap();
    assert!(gc_rep.shallow_boundary_hit);
    assert!(verify_commit_chain(&mut repo_shallow, &ctx, &graft_carrying_oid, None, false, false).is_err());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn audit_h1_id_rejects_tampered_carrying_commit() {
    let root = temp_dir("audit-h1");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &home, &["init", "-q", "-b", "main"]);
    run_git(&repo_dir, &home, &["config", "user.name", "Test"]);
    run_git(&repo_dir, &home, &["config", "user.email", "t@e"]);
    fs::write(repo_dir.join("app.sh"), "honest\n").unwrap();
    run_git(&repo_dir, &home, &["add", "."]);
    run_git(&repo_dir, &home, &["commit", "-q", "-m", "release 1.0"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let orig_oid = repo.rev_parse("HEAD").unwrap();
    let carrying_oid = add_blake3_headers_to_commit(&mut repo, &orig_oid).unwrap();
    let carrying_hex = to_hex(&carrying_oid);

    // Honest carrying commit: `git-bolt id` succeeds and prints its 64-hex BLAKE3 digest.
    let honest_out = Command::new(bolt_bin()).args(["id", &carrying_hex]).current_dir(&repo_dir).output().unwrap();
    assert!(honest_out.status.success(), "honest id failed: {}", String::from_utf8_lossy(&honest_out.stderr));
    let honest_id = String::from_utf8_lossy(&honest_out.stdout).trim().to_owned();
    assert_eq!(honest_id.len(), 64);

    // Tamper the tree pointer while keeping the claimed `bolt-tree` header intact.
    let evil_blob = repo.hash_object_write(ObjKind::Blob, b"evil\n").unwrap();
    let mut evil_tree_raw = b"100644 app.sh\0".to_vec();
    evil_tree_raw.extend_from_slice(&evil_blob);
    let evil_tree = repo.hash_object_write(ObjKind::Tree, &evil_tree_raw).unwrap();
    let orig_tree = repo.rev_parse(&format!("{carrying_hex}^{{tree}}")).unwrap();
    let raw_commit = String::from_utf8(repo.read_object(&carrying_oid).unwrap().1).unwrap();
    let forged_raw = raw_commit.replace(&to_hex(&orig_tree), &to_hex(&evil_tree));
    let forged_oid = repo.hash_object_write(ObjKind::Commit, forged_raw.as_bytes()).unwrap();
    let forged_hex = to_hex(&forged_oid);

    // `git-bolt id` MUST fail closed on a forged carrying commit rather than printing the claimed ID.
    let forged_out = Command::new(bolt_bin()).args(["id", &forged_hex]).current_dir(&repo_dir).output().unwrap();
    assert!(
        !forged_out.status.success(),
        "git-bolt id must reject tampered carrying commit, but succeeded with: {}",
        String::from_utf8_lossy(&forged_out.stdout)
    );
    let stderr = String::from_utf8_lossy(&forged_out.stderr);
    assert!(stderr.contains("bolt-tree mismatch"), "expected bolt-tree mismatch, got: {stderr}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn audit_h2_ref_tx_hook_allows_symbolic_head_init_outside_git_repo() {
    use std::io::Write;
    use std::process::Stdio;

    let root = temp_dir("audit-h2");
    let non_repo = root.join("fresh");
    fs::create_dir_all(&non_repo).unwrap();

    // During `git init`, Git invokes reference-transaction `prepared` with a symbolic
    // HEAD update before `.git/HEAD` exists. The hook must exit 0 without trying to open `.git`.
    let sym_line = format!("{} ref:refs/heads/main HEAD\n", "0".repeat(40));
    let mut child = Command::new(bolt_bin())
        .args(["__hook-reference-transaction", "prepared"])
        .current_dir(&non_repo)
        .env("GIT_DIR", non_repo.join(".git"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(sym_line.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "symbolic-only ref transaction should succeed during git init, stderr: {}", String::from_utf8_lossy(&out.stderr));

    // Delete-only ref transactions also have no object target and return cleanly without opening `.git`.
    let del_line = format!("{} {} refs/heads/old\n", "1".repeat(40), "0".repeat(40));
    let mut child2 = Command::new(bolt_bin())
        .args(["__hook-reference-transaction", "prepared"])
        .current_dir(&non_repo)
        .env("GIT_DIR", non_repo.join(".git"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child2.stdin.as_mut().unwrap().write_all(del_line.as_bytes()).unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert!(out2.status.success(), "delete-only ref transaction should succeed, stderr: {}", String::from_utf8_lossy(&out2.stderr));

    // Malformed lines MUST still fail closed before the early return.
    let mut child3 = Command::new(bolt_bin())
        .args(["__hook-reference-transaction", "prepared"])
        .current_dir(&non_repo)
        .env("GIT_DIR", non_repo.join(".git"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child3.stdin.as_mut().unwrap().write_all(b"not-a-valid-line\n").unwrap();
    let out3 = child3.wait_with_output().unwrap();
    assert!(!out3.status.success(), "malformed ref-tx line must still fail closed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shared_session_fsck_coverage_truncation_work_tree_and_strict_local_ops() {
    let root = temp_dir("m4-m5-m8-cov");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    assert!(run_git(&repo_dir, &home, &["init", "-b", "main"]).status.success());
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    assert!(run_git(&repo_dir, &home, &["add", "a.txt"]).status.success());
    assert!(run_git(&repo_dir, &home, &["commit", "-m", "initial"]).status.success());

    // Create 14 plain branches so coverage has 15 plain tips (>10 truncation threshold).
    for i in 0..14 {
        assert!(run_git(&repo_dir, &home, &["branch", &format!("plain-{i:02}")]).status.success());
    }

    // M8: opening repo from an unrelated process CWD must return repo_dir's own work_tree!
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let wt = repo.work_tree().expect("non-bare repo must have work_tree");
    assert_eq!(fs::canonicalize(&wt).unwrap(), fs::canonicalize(&repo_dir).unwrap(), "work_tree() must match opened repo, not process CWD");

    // #5: coverage truncates at 10 plain tips by default and lists all with --verbose.
    let cov_short = coverage_report(&mut repo).unwrap();
    assert!(cov_short.contains("0/15 ref tips carry BLAKE3 headers."));
    assert!(cov_short.contains("... and 5 more (pass --verbose to list all)"), "expected truncation notice:\n{cov_short}");
    assert_eq!(cov_short.matches("  plain tip: ").count(), 10);

    let cov_cli =
        Command::new(bolt_bin()).args(["coverage", "--verbose"]).current_dir(&repo_dir).env("HOME", &home).env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
    assert!(cov_cli.status.success(), "git-bolt coverage --verbose failed: {}", String::from_utf8_lossy(&cov_cli.stderr));
    let cov_full = String::from_utf8_lossy(&cov_cli.stdout);
    assert!(!cov_full.contains("pass --verbose"));
    assert_eq!(cov_full.matches("  plain tip: ").count(), 15);

    // M5/#6: fsck_repo with shared VerifySession passes cleanly across all 15 refs,
    // and MUST STILL fail closed if a tampered branch is added!
    let fsck_ok = fsck_repo(&mut repo).unwrap();
    assert!(fsck_ok.contains("15 ref(s) checked (0 carrying tips, 0 carrying commits — no BLAKE3 commitments verified)"), "unexpected fsck output: {fsck_ok}");

    let head_oid = repo.rev_parse("HEAD").unwrap();
    let (_, raw_head) = repo.read_object(&head_oid).unwrap();
    let parsed = parse_commit(raw_head.clone()).unwrap();
    let tampered_bytes = insert_bolt_headers(&raw_head, &parsed.tree, &[0xde; 32], &[], &GitlinkMap::new());
    let tampered_oid = repo.hash_object_write(ObjKind::Commit, &tampered_bytes).unwrap();
    assert!(run_git(&repo_dir, &home, &["update-ref", "refs/heads/zz-tampered", &to_hex(&tampered_oid)]).status.success());
    assert!(fsck_repo(&mut repo).is_err(), "fsck_repo must fail closed on tampered ref even with shared VerifySession");
    assert!(run_git(&repo_dir, &home, &["update-ref", "-d", "refs/heads/zz-tampered"]).status.success());

    // M4: under bolt.missing=error, local refs/stash and refs/notes/commits succeed for plain commits,
    // while remote-tracking plain refs fail AND tampered refs/stash STILL fails closed!
    assert!(run_git(&repo_dir, &home, &["config", "--local", "bolt.missing", "error"]).status.success());
    verify_ref_batch(
        &mut repo,
        &[
            RefUpdate { refname: "refs/stash".into(), target: RefTarget::Object(head_oid) },
            RefUpdate { refname: "refs/notes/commits".into(), target: RefTarget::Object(head_oid) },
            RefUpdate { refname: "ORIG_HEAD".into(), target: RefTarget::Object(head_oid) },
        ],
    )
    .expect("local operational refs must not be blocked by bolt.missing=error");

    assert!(
        verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/remotes/origin/main".into(), target: RefTarget::Object(head_oid) }]).is_err(),
        "remote plain ref must still fail under bolt.missing=error"
    );
    assert!(
        verify_ref_batch(&mut repo, &[RefUpdate { refname: "refs/stash".into(), target: RefTarget::Object(tampered_oid) }]).is_err(),
        "tampered commit on refs/stash must STILL fail closed"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fsck_counts_carrying_ancestors_under_plain_tips() {
    let root = temp_dir("fsck-plain-tips");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "t@e"]);

    // Plain base commit on main.
    fs::write(repo_dir.join("base.txt"), b"base\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "base.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "plain base"]);

    // Two carrying commits on a feature branch (stamped directly via add_blake3_headers_to_commit).
    run_git_ok(&repo_dir, &home, &["checkout", "-b", "feature"]);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    for (name, body) in [("f1.txt", b"one\n"), ("f2.txt", b"two\n")] {
        fs::write(repo_dir.join(name), body).unwrap();
        run_git_ok(&repo_dir, &home, &["add", name]);
        run_git_ok(&repo_dir, &home, &["commit", "-m", name]);
        let oid = repo.rev_parse("HEAD").unwrap();
        let stamped = add_blake3_headers_to_commit(&mut repo, &oid).unwrap();
        run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/feature", &to_hex(&stamped)]);
    }

    // Merge feature into main as a plain GitHub-style merge commit and delete the feature ref so
    // EVERY remaining ref tip is plain while 2 carrying commits live in verified ancestry (#53).
    run_git_ok(&repo_dir, &home, &["checkout", "main"]);
    run_git_ok(&repo_dir, &home, &["merge", "--no-ff", "feature", "-m", "plain merge"]);
    run_git_ok(&repo_dir, &home, &["branch", "-D", "feature"]);
    // Add a second plain ref sharing the same carrying ancestors to check deduplication.
    fs::write(repo_dir.join("extra.txt"), b"extra\n").unwrap();
    run_git_ok(&repo_dir, &home, &["checkout", "-b", "other"]);
    run_git_ok(&repo_dir, &home, &["add", "extra.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "plain tip on other"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let out = fsck_repo(&mut repo).expect("fsck must succeed with carrying ancestors under plain tips");
    assert!(!out.contains("no BLAKE3 commitments verified"), "fsck falsely claimed zero commitments verified: {out}");
    assert!(out.contains("2 ref(s) checked (0 carrying tips; 2 carrying commit(s) verified in history)"), "unexpected fsck summary: {out}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mismatch_errors_explain_non_collision_causes() {
    let root = temp_dir("mismatch-wording");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "t@e"]);

    fs::write(repo_dir.join("a.txt"), b"one\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c1"]);
    fs::write(repo_dir.join("a.txt"), b"two\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "c2"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let ctx = ContextKeys::new();
    let head = repo.rev_parse("HEAD").unwrap();
    let (_, raw_head) = repo.read_object(&head).unwrap();
    let parsed = parse_commit(raw_head.clone()).unwrap();
    let mut cache = DigestCache::memory_only();
    let real_tree = compute_tree_digest(&mut repo, &ctx, &parsed.tree, &GitlinkMap::new(), &mut cache).unwrap();

    // Forged bolt-tree header.
    let bad_tree_bytes = insert_bolt_headers(&raw_head, &parsed.tree, &[0u8; 32], &[[0u8; 32]], &GitlinkMap::new());
    let bad_tree_oid = repo.hash_object_write(ObjKind::Commit, &bad_tree_bytes).unwrap();
    let err_tree = verify_commit_chain(&mut repo, &ctx, &bad_tree_oid, None, true, false).unwrap_err();
    assert!(
        err_tree.message.contains("forged header, tool/rebase bug, or collision"),
        "bolt-tree mismatch should explain non-collision causes, got: {}",
        err_tree.message
    );

    // Valid bolt-tree, forged bolt-parent header.
    let bad_parent_bytes = insert_bolt_headers(&raw_head, &parsed.tree, &real_tree, &[[0u8; 32]], &GitlinkMap::new());
    let bad_parent_oid = repo.hash_object_write(ObjKind::Commit, &bad_parent_bytes).unwrap();
    let err_parent = verify_commit_chain(&mut repo, &ctx, &bad_parent_oid, None, true, false).unwrap_err();
    assert!(
        err_parent.message.contains("forged header, tool/rebase bug, or collision"),
        "bolt-parent mismatch should explain non-collision causes, got: {}",
        err_parent.message
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn post_commit_prints_blake3_and_final_sha1() {
    let root = temp_dir("post-commit-prints-b3");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "t@e"]);

    // 1. Direct __hook-post-commit invocation (works on every Git version): must print the exact
    //    64-hex canonical BLAKE3 ID matching `git bolt id HEAD` and the 7-hex post-hook SHA-1.
    fs::write(repo_dir.join("hello.txt"), b"hello\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "hello.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "first"]);
    let pc = Command::new(bolt_bin()).arg("__hook-post-commit").current_dir(&repo_dir).env("HOME", &home).env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
    assert!(pc.status.success(), "__hook-post-commit failed: {}", String::from_utf8_lossy(&pc.stderr));
    let head_sha = run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let head_b3 = run_bolt_ok(&repo_dir, &home, &["id", "HEAD"]).trim().to_owned();
    let expected = format!("git-bolt: blake3 {head_b3} (sha1 {})", &head_sha[..7]);
    let stderr = String::from_utf8_lossy(&pc.stderr);
    assert!(stderr.contains(&expected), "post-commit must print {expected:?}, got stderr: {stderr:?}");

    // 2. Running __hook-post-commit again on an already-carrying commit is a no-op and prints nothing.
    let pc2 = Command::new(bolt_bin()).arg("__hook-post-commit").current_dir(&repo_dir).env("HOME", &home).env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
    assert!(pc2.status.success());
    assert!(!String::from_utf8_lossy(&pc2.stderr).contains("git-bolt: blake3"), "no-op post-commit must not reprint blake3 line");

    // 3. End-to-end `git commit` with `git bolt enable --local` on Git 2.54+.
    let enable = Command::new(bolt_bin())
        .args(["enable", "--local", "--stamp-commits"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    if enable.status.success() {
        fs::write(repo_dir.join("hello.txt"), b"hello v2\n").unwrap();
        run_git_ok(&repo_dir, &home, &["add", "hello.txt"]);
        let commit_out = run_git(&repo_dir, &home, &["commit", "-m", "second"]);
        assert!(commit_out.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit_out.stderr));
        let head2_sha = run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).trim().to_owned();
        let head2_b3 = run_bolt_ok(&repo_dir, &home, &["id", "HEAD"]).trim().to_owned();
        let expected2 = format!("git-bolt: blake3 {head2_b3} (sha1 {})", &head2_sha[..7]);
        let commit_stderr = String::from_utf8_lossy(&commit_out.stderr);
        assert!(commit_stderr.contains(&expected2), "git commit must display {expected2:?}, got stderr: {commit_stderr:?}");
    }

    let _ = fs::remove_dir_all(&root);
}
