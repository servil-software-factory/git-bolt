//! Integration fixtures for `#12` (structured `CommitmentStatus`, `require_verified()`,
//! mixed/unknown headers, distinct `StoreError`) and `#13` (per-tip `AncestryCoverage`
//! across shared `VerifySession` cache hits & reversed order, and 3-tier `SubmoduleCoverage`).

include!("../tools/require_nextest.rs");

use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{
    AncestryCoverage, CommitmentStatus, DigestCache, GitlinkMap, SubmoduleCoverage, VerifySession, add_blake3_headers_to_commit, compute_tree_digest,
    insert_bolt_headers, inspect_commit_chain, inspect_commit_chain_in_session, parse_commit, verify_checked_out_submodules, verify_commit_chain,
};
use git_bolt::git::{GitRepo, ObjKind, StoreErrorKind, resolve_real_git};
use git_bolt::hex::to_hex;
use git_bolt::hooks::format_verify_report_json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-strict-cov-{}-{}-{n}", label, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn bolt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"))
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    let out = Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.org")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.org")
        .env("GIT_AUTHOR_DATE", "1795850000 +0000")
        .env("GIT_COMMITTER_DATE", "1795850000 +0000")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    out
}

#[test]
fn commitment_status_mixed_headers_require_verified_and_distinct_store_errors() {
    let root = temp_dir("issue12");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("f.txt"), "v1\n").unwrap();
    run_git(&repo_dir, &home, &["add", "f.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "plain commit"]);

    let ctx = ContextKeys::new();
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let plain_oid = repo.rev_parse("HEAD").unwrap();

    // 1. Absent (plain commit): transparent passes, strict require_verified() fails with Absent!
    let rep_absent = inspect_commit_chain(&mut repo, &ctx, &plain_oid, None, true, true).unwrap();
    assert_eq!(rep_absent.status, CommitmentStatus::Absent);
    assert!(rep_absent.unknown_companion_algorithms.is_empty());
    assert!(rep_absent.require_verified().unwrap_err().contains("absent"));
    verify_commit_chain(&mut repo, &ctx, &plain_oid, None, true, true).expect("transparent mode accepts plain commit");

    // 2. Verified carrying commit: require_verified() returns exact digest!
    let carrying_oid = add_blake3_headers_to_commit(&mut repo, &plain_oid).unwrap();
    let rep_ver = inspect_commit_chain(&mut repo, &ctx, &carrying_oid, None, true, true).unwrap();
    assert_eq!(rep_ver.status, CommitmentStatus::Verified);
    assert!(rep_ver.unknown_companion_algorithms.is_empty());
    let ver_dig = rep_ver.require_verified().expect("verified commit passes require_verified()");
    assert_eq!(ver_dig, rep_absent.digest.unwrap());

    // 3. Stale commit (bolt-tree tree_sha1 != commit's tree): transparent accepts, strict rejects as Stale!
    let (_, carrying_raw) = repo.read_object(&carrying_oid).unwrap();
    let parsed_c = parse_commit(carrying_raw.clone()).unwrap();
    let stale_bytes = insert_bolt_headers(&carrying_raw, &[0x11; 20], &[0x22; 32], &[], &GitlinkMap::new());
    let stale_oid = repo.hash_object_write(ObjKind::Commit, &stale_bytes).unwrap();
    let rep_stale = inspect_commit_chain(&mut repo, &ctx, &stale_oid, None, true, true).unwrap();
    assert_eq!(rep_stale.status, CommitmentStatus::Stale);
    assert!(rep_stale.require_verified().unwrap_err().contains("stale"));
    verify_commit_chain(&mut repo, &ctx, &stale_oid, None, true, true).expect("transparent mode accepts stale commit");

    // 4. Unsupported-only (only unrecognized bolt-* algorithm token): transparent accepts, strict rejects as Unsupported!
    let (_, plain_raw) = repo.read_object(&plain_oid).unwrap();
    let plain_s = String::from_utf8(plain_raw.clone()).unwrap();
    let unsupported_s = plain_s.replace("\n\n", &format!("\nbolt-tree blake3-v2 {} {}\n\n", to_hex(&parsed_c.tree), "aa".repeat(32)));
    let unsupported_oid = repo.hash_object_write(ObjKind::Commit, unsupported_s.as_bytes()).unwrap();
    let rep_unsup = inspect_commit_chain(&mut repo, &ctx, &unsupported_oid, None, true, true).unwrap();
    assert_eq!(rep_unsup.status, CommitmentStatus::Unsupported { algorithms: vec!["blake3-v2".to_owned()] });
    assert!(rep_unsup.unknown_companion_algorithms.is_empty());
    assert!(rep_unsup.require_verified().unwrap_err().contains("unsupported"));
    verify_commit_chain(&mut repo, &ctx, &unsupported_oid, None, true, true).expect("transparent mode accepts unsupported-only commit");

    // 5. Mixed valid blake3 + unknown companion token: Verified AND reports companion separately!
    let carrying_s = String::from_utf8(carrying_raw.clone()).unwrap();
    let mixed_ok_s = carrying_s.replace("\n\n", "\nbolt-tree future-alg payload\n\n");
    let mixed_ok_oid = repo.hash_object_write(ObjKind::Commit, mixed_ok_s.as_bytes()).unwrap();
    let rep_mixed_ok = inspect_commit_chain(&mut repo, &ctx, &mixed_ok_oid, None, true, true).unwrap();
    assert_eq!(rep_mixed_ok.status, CommitmentStatus::Verified);
    assert_eq!(rep_mixed_ok.unknown_companion_algorithms, vec!["future-alg".to_owned()]);
    assert_eq!(rep_mixed_ok.require_verified().unwrap(), ver_dig);

    // 6. Mixed MALFORMED blake3 + unknown companion token: MUST fail as Malformed!
    let mixed_bad_s = plain_s.replace("\n\n", "\nbolt-tree future-alg payload\nbolt-tree blake3 bad-short\n\n");
    let mixed_bad_oid = repo.hash_object_write(ObjKind::Commit, mixed_bad_s.as_bytes()).unwrap();
    let rep_mixed_bad = inspect_commit_chain(&mut repo, &ctx, &mixed_bad_oid, None, true, true).unwrap();
    assert!(matches!(rep_mixed_bad.status, CommitmentStatus::Malformed { .. }), "expected Malformed, got {:?}", rep_mixed_bad.status);
    assert_eq!(rep_mixed_bad.unknown_companion_algorithms, vec!["future-alg".to_owned()]);
    assert!(rep_mixed_bad.require_verified().is_err());
    assert!(verify_commit_chain(&mut repo, &ctx, &mixed_bad_oid, None, true, true).is_err());

    // 7. Mixed DIGEST-MISMATCH blake3 + unknown companion token: MUST fail as DigestMismatch!
    let mismatch_raw = insert_bolt_headers(&plain_raw, &parsed_c.tree, &[0xde; 32], &[], &GitlinkMap::new());
    let mixed_mis_s = String::from_utf8(mismatch_raw).unwrap().replace("\n\n", "\nbolt-tree future-alg payload\n\n");
    let mixed_mis_oid = repo.hash_object_write(ObjKind::Commit, mixed_mis_s.as_bytes()).unwrap();
    let rep_mixed_mis = inspect_commit_chain(&mut repo, &ctx, &mixed_mis_oid, None, true, true).unwrap();
    assert!(matches!(rep_mixed_mis.status, CommitmentStatus::DigestMismatch { .. }), "expected DigestMismatch, got {:?}", rep_mixed_mis.status);
    assert_eq!(rep_mixed_mis.unknown_companion_algorithms, vec!["future-alg".to_owned()]);
    assert!(rep_mixed_mis.require_verified().is_err());
    assert!(verify_commit_chain(&mut repo, &ctx, &mixed_mis_oid, None, true, true).is_err());

    // 8. Missing object -> distinct Err(StoreError { kind: Missing }), NOT a CommitmentStatus!
    let missing_oid = [0xef; 20];
    let store_err = inspect_commit_chain(&mut repo, &ctx, &missing_oid, None, true, true).unwrap_err();
    assert_eq!(store_err.kind, StoreErrorKind::Missing);

    // 9. CLI `--strict` and `--json` behavior
    let strict_plain = Command::new(bolt_bin())
        .args(["check", "HEAD", "--strict", "--json"])
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(!strict_plain.status.success(), "--strict must reject plain commit");
    let json_s = String::from_utf8_lossy(&strict_plain.stdout);
    assert!(json_s.contains("\"status\": \"absent\""));
    assert!(json_s.contains("\"profile\": \"git-bolt-blake3-v1\""));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn verify_session_reports_exact_per_tip_shallow_boundaries_on_cache_hits_and_reversed_order() {
    let root = temp_dir("issue13-shallow-session");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Build commit graph:
    //   R (root) -> S (shared clean commit) -> B (clean tip, reaches R)
    //                                       \
    //   G0 -> G (marked shallow graft) ------+-> A (merge tip: parents [S, G], reaches graft G!)
    run_git(&repo_dir, &home, &["init", "-b", "clean"]);
    fs::write(repo_dir.join("r.txt"), "root\n").unwrap();
    run_git(&repo_dir, &home, &["add", "r.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "R"]);

    fs::write(repo_dir.join("s.txt"), "shared\n").unwrap();
    run_git(&repo_dir, &home, &["add", "s.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "S"]);
    let s_hex = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();

    fs::write(repo_dir.join("b.txt"), "clean tip\n").unwrap();
    run_git(&repo_dir, &home, &["add", "b.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "B"]);
    let b_plain_hex = String::from_utf8_lossy(&run_git(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();

    // Create orphan branch G0 -> G (where G will be marked in `.git/shallow`)
    run_git(&repo_dir, &home, &["checkout", "--orphan", "graft-branch"]);
    run_git(&repo_dir, &home, &["rm", "-rf", "."]);
    fs::write(repo_dir.join("g0.txt"), "g0\n").unwrap();
    run_git(&repo_dir, &home, &["add", "g0.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "G0"]);
    fs::write(repo_dir.join("g.txt"), "g\n").unwrap();
    run_git(&repo_dir, &home, &["add", "g.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "G"]);

    let ctx = ContextKeys::new();
    let mut repo_prep = GitRepo::open(Some(&repo_dir)).unwrap();
    let g_plain = repo_prep.rev_parse("HEAD").unwrap();
    let g_carrying = add_blake3_headers_to_commit(&mut repo_prep, &g_plain).unwrap();
    let s_oid = repo_prep.rev_parse(&s_hex).unwrap();
    let b_plain = repo_prep.rev_parse(&b_plain_hex).unwrap();
    let b_carrying = add_blake3_headers_to_commit(&mut repo_prep, &b_plain).unwrap();

    // Build merge commit A with parents [S, g_carrying] and stamp it!
    let tree_oid = repo_prep.rev_parse(&format!("{s_hex}^{{tree}}")).unwrap();
    let a_raw = format!(
        "tree {}\nparent {}\nparent {}\nauthor T <t@e> 1795850100 +0000\ncommitter T <t@e> 1795850100 +0000\n\nA merge\n",
        to_hex(&tree_oid),
        to_hex(&s_oid),
        to_hex(&g_carrying)
    );
    let a_plain = repo_prep.hash_object_write(ObjKind::Commit, a_raw.as_bytes()).unwrap();
    let a_carrying = add_blake3_headers_to_commit(&mut repo_prep, &a_plain).unwrap();
    drop(repo_prep);

    // Record `g_carrying` in `.git/shallow`!
    fs::write(repo_dir.join(".git/shallow"), format!("{}\n", to_hex(&g_carrying))).unwrap();
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();

    // Order 1: [A, B], then cache-hit re-checks [A, B] in ONE VerifySession!
    let mut sess1 = VerifySession::new(true);
    let rep_a1 = inspect_commit_chain_in_session(&mut repo, &ctx, &a_carrying, None, true, &mut sess1).unwrap();
    let rep_b1 = inspect_commit_chain_in_session(&mut repo, &ctx, &b_carrying, None, true, &mut sess1).unwrap();
    assert_eq!(rep_a1.ancestry, AncestryCoverage::ShallowBoundary { grafts: vec![g_carrying] });
    assert!(rep_a1.shallow_boundary_hit);
    assert_eq!(rep_b1.ancestry, AncestryCoverage::CompleteToRoots);
    assert!(!rep_b1.shallow_boundary_hit);

    // Direct cache hits in sess1 MUST still report exact per-tip boundaries!
    let rep_a1_hit = inspect_commit_chain_in_session(&mut repo, &ctx, &a_carrying, None, true, &mut sess1).unwrap();
    let rep_b1_hit = inspect_commit_chain_in_session(&mut repo, &ctx, &b_carrying, None, true, &mut sess1).unwrap();
    assert_eq!(rep_a1_hit.ancestry, AncestryCoverage::ShallowBoundary { grafts: vec![g_carrying] });
    assert!(rep_a1_hit.shallow_boundary_hit);
    assert_eq!(rep_b1_hit.ancestry, AncestryCoverage::CompleteToRoots);
    assert!(!rep_b1_hit.shallow_boundary_hit);

    // Order 2 (reversed!): [B, A], then cache-hit re-checks [B, A] in a fresh VerifySession!
    let mut sess2 = VerifySession::new(true);
    let rep_b2 = inspect_commit_chain_in_session(&mut repo, &ctx, &b_carrying, None, true, &mut sess2).unwrap();
    let rep_a2 = inspect_commit_chain_in_session(&mut repo, &ctx, &a_carrying, None, true, &mut sess2).unwrap();
    assert_eq!(rep_b2.ancestry, AncestryCoverage::CompleteToRoots);
    assert!(!rep_b2.shallow_boundary_hit);
    assert_eq!(rep_a2.ancestry, AncestryCoverage::ShallowBoundary { grafts: vec![g_carrying] });
    assert!(rep_a2.shallow_boundary_hit);

    let rep_b2_hit = inspect_commit_chain_in_session(&mut repo, &ctx, &b_carrying, None, true, &mut sess2).unwrap();
    let rep_a2_hit = inspect_commit_chain_in_session(&mut repo, &ctx, &a_carrying, None, true, &mut sess2).unwrap();
    assert_eq!(rep_b2_hit.ancestry, AncestryCoverage::CompleteToRoots);
    assert_eq!(rep_a2_hit.ancestry, AncestryCoverage::ShallowBoundary { grafts: vec![g_carrying] });

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn submodule_coverage_reports_legacy_asserted_and_independently_verified_submodules() {
    let root = temp_dir("issue13-submodules");
    let home = root.join("home");
    let sub_src = root.join("sub-src");
    let super_dir = root.join("super");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&sub_src).unwrap();
    fs::create_dir_all(&super_dir).unwrap();

    // Create submodule repo with a carrying commit
    run_git(&sub_src, &home, &["init", "-b", "main"]);
    fs::write(sub_src.join("lib.rs"), "pub fn x() {}\n").unwrap();
    run_git(&sub_src, &home, &["add", "lib.rs"]);
    run_git(&sub_src, &home, &["commit", "-m", "sub init"]);
    let mut sub_repo = GitRepo::open(Some(&sub_src)).unwrap();
    let sub_head = sub_repo.rev_parse("HEAD").unwrap();
    let sub_carrying = add_blake3_headers_to_commit(&mut sub_repo, &sub_head).unwrap();
    run_git(&sub_src, &home, &["update-ref", "refs/heads/main", &to_hex(&sub_carrying)]);

    // Create superproject with checked-out submodule
    run_git(&super_dir, &home, &["init", "-b", "main"]);
    run_git(&super_dir, &home, &["-c", "protocol.file.allow=always", "submodule", "add", sub_src.to_str().unwrap(), "deps/sub"]);
    run_git(&super_dir, &home, &["commit", "-m", "add submodule"]);

    let ctx = ContextKeys::new();
    let mut super_repo = GitRepo::open(Some(&super_dir)).unwrap();
    let plain_tip = super_repo.rev_parse("HEAD").unwrap();

    // 1. Plain superproject commit (no bolt-gitlink): reports legacy_sha1_gitlinks == 1!
    let rep_legacy = inspect_commit_chain(&mut super_repo, &ctx, &plain_tip, None, true, true).unwrap();
    assert_eq!(rep_legacy.submodules, SubmoduleCoverage { legacy_sha1_gitlinks: 1, asserted_blake3_gitlinks: 0, verified_submodules: 0 });

    // 2. Carrying superproject commit (with bolt-gitlink): superproject-only verification reports
    //    asserted_blake3_gitlinks == 1, verified_submodules == 0!
    let carrying_tip = add_blake3_headers_to_commit(&mut super_repo, &plain_tip).unwrap();
    let mut rep_asserted = inspect_commit_chain(&mut super_repo, &ctx, &carrying_tip, None, true, true).unwrap();
    assert_eq!(rep_asserted.status, CommitmentStatus::Verified);
    assert_eq!(rep_asserted.submodules, SubmoduleCoverage { legacy_sha1_gitlinks: 0, asserted_blake3_gitlinks: 1, verified_submodules: 0 });
    assert!(format_verify_report_json(&rep_asserted).contains("\"asserted_blake3_gitlinks\": 1"));

    // 3. Independent submodule raw-object verification upgrades asserted -> verified_submodules == 1!
    verify_checked_out_submodules(&mut super_repo, &ctx, &mut rep_asserted).expect("checked-out submodule must verify cleanly");
    assert_eq!(rep_asserted.submodules, SubmoduleCoverage { legacy_sha1_gitlinks: 0, asserted_blake3_gitlinks: 0, verified_submodules: 1 });

    // 4. Forged bolt-gitlink digest (wrong sub_b3 while superproject bolt-tree matches forged bolt-gitlink):
    //    superproject-only sees asserted_blake3_gitlinks == 1, while verify_checked_out_submodules FAILS CLOSED!
    let (_, plain_raw) = super_repo.read_object(&plain_tip).unwrap();
    let parsed_plain = parse_commit(plain_raw.clone()).unwrap();
    let mut bad_gl = GitlinkMap::new();
    bad_gl.insert(sub_carrying, [0x99; 32]);
    let mut c = DigestCache::memory_only();
    let forged_tree_dig = compute_tree_digest(&mut super_repo, &ctx, &parsed_plain.tree, &bad_gl, &mut c).unwrap();
    let forged_super_bytes = insert_bolt_headers(&plain_raw, &parsed_plain.tree, &forged_tree_dig, &[], &bad_gl);
    let forged_super_oid = super_repo.hash_object_write(ObjKind::Commit, &forged_super_bytes).unwrap();
    let mut rep_forged = inspect_commit_chain(&mut super_repo, &ctx, &forged_super_oid, None, true, true).unwrap();
    assert_eq!(rep_forged.status, CommitmentStatus::Verified);
    assert_eq!(rep_forged.submodules.asserted_blake3_gitlinks, 1);
    assert!(
        verify_checked_out_submodules(&mut super_repo, &ctx, &mut rep_forged).is_err(),
        "independent submodule verification MUST fail closed on mismatched bolt-gitlink digest"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn failed_pin_mismatch_does_not_populate_session_verified_cache() {
    let root = temp_dir("pin-mismatch-no-cache");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let plain = repo.rev_parse("HEAD").unwrap();
    let carrying = add_blake3_headers_to_commit(&mut repo, &plain).unwrap();
    let ctx = ContextKeys::new();

    let mut session = VerifySession::new(true);
    let wrong_pin = [0xab; 32];
    let rep = inspect_commit_chain_in_session(&mut repo, &ctx, &carrying, Some(&wrong_pin), false, &mut session).unwrap();
    assert!(matches!(rep.status, CommitmentStatus::DigestMismatch { .. }));
    assert_eq!(session.verified_carrying_commits(), 0, "failed tip pin check must not pollute VerifySession.verified");

    // Control: inspecting without the bad pin succeeds and records 1 verified carrying commit.
    let ok = inspect_commit_chain_in_session(&mut repo, &ctx, &carrying, None, true, &mut session).unwrap();
    assert_eq!(ok.status, CommitmentStatus::Verified);
    assert_eq!(session.verified_carrying_commits(), 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn simplicity_pass_status_helpers_error_conversions_and_header_blocks() {
    // 1. Additive CommitmentStatus::failure_message() / is_failure() across all 6 variants.
    assert_eq!(CommitmentStatus::Verified.failure_message(), None);
    assert!(!CommitmentStatus::Verified.is_failure());
    assert_eq!(CommitmentStatus::Absent.failure_message(), None);
    assert_eq!(CommitmentStatus::Stale.failure_message(), None);
    assert_eq!(CommitmentStatus::Unsupported { algorithms: vec!["v2".into()] }.failure_message(), None);
    let mal = CommitmentStatus::Malformed { message: "bad header".into() };
    assert_eq!(mal.failure_message(), Some("bad header"));
    assert!(mal.is_failure());
    let mis = CommitmentStatus::DigestMismatch { message: "mismatch".into() };
    assert_eq!(mis.failure_message(), Some("mismatch"));
    assert!(mis.is_failure());

    // 2. Additive String conversions & StoreError::missing_msg.
    let ce = git_bolt::chain::ChainError::malformed("broken");
    assert_eq!(String::from(ce), "broken");
    let se = git_bolt::git::StoreError::missing_msg("gone");
    assert_eq!(se.kind, git_bolt::git::StoreErrorKind::Missing);
    assert_eq!(String::from(se), "gone");

    // 3. Streaming HeaderBlocks preserves edge cases (empty header, trailing LF, orphan leading
    //    continuation, and continued committer header) across canonicalization and header insertion.
    let tree_b3 = [0x11u8; 32];
    let tree_oid = git_bolt::git::GitOid::Sha1([0x22u8; 20]);
    let gl = git_bolt::chain::GitlinkOidMap::new();

    let orphan_raw = b" orphan-cont\nauthor A <a@x> 1 +0000\ncommitter C <c@x> 1 +0000\n cont-line\n\nmsg\n";
    let canon = git_bolt::canonical::build_canonical_commit(&tree_b3, &[], orphan_raw);
    let canon_s = std::str::from_utf8(&canon).unwrap();
    assert!(canon_s.contains("\n orphan-cont\nauthor A "), "orphan leading continuation must be preserved verbatim");
    assert!(canon_s.contains("committer C <c@x> 1 +0000\n cont-line\n\nmsg\n"));

    let stamped = git_bolt::chain::insert_bolt_headers_oid(orphan_raw, &tree_oid, &tree_b3, &[], &gl);
    let stamped_s = std::str::from_utf8(&stamped).unwrap();
    assert!(stamped_s.contains("committer C <c@x> 1 +0000\n cont-line\nbolt-tree blake3 "), "bolt headers must follow committer continuation lines");

    let trailing_lf_no_body = b"author A <a@x> 1 +0000\n";
    let stamped_tlf = git_bolt::chain::insert_bolt_headers_oid(trailing_lf_no_body, &tree_oid, &tree_b3, &[], &gl);
    assert!(stamped_tlf.ends_with(b"\n") && !stamped_tlf.windows(2).any(|w| w == b"\n\n"), "body-less trailing LF must not turn into \\n\\n separator");

    // 4. CLI USAGE lists the `verify` alias cleanly.
    let help = Command::new(env!("CARGO_BIN_EXE_git-bolt")).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("git bolt check|verify"));
}

#[test]
fn rc121_sha256_submodule_hint_names_exact_replacement() {
    let root = temp_dir("rc121-sha256-hint");
    let home = root.join("home");
    let repo_dir = root.join("repo256");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git(&repo_dir, &home, &["init", "--object-format=sha256", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "hi\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let ctx = ContextKeys::new();
    let mut dummy = git_bolt::chain::VerifyReport {
        commit_oid: [0u8; 20],
        digest: None,
        status: CommitmentStatus::Verified,
        unknown_companion_algorithms: Vec::new(),
        ancestry: git_bolt::chain::AncestryCoverage::CompleteToRoots,
        submodules: git_bolt::chain::SubmoduleCoverage::default(),
        carrying_commits: 1,
        plain_commits: 0,
        tip_carries_lines: true,
        shallow_boundary_hit: false,
    };
    let err = verify_checked_out_submodules(&mut repo, &ctx, &mut dummy).unwrap_err();
    assert!(err.message.contains("verify_checked_out_submodules_oid_with_options"), "expected exact replacement hint, got: {}", err.message);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shared_policy_and_seam_helpers_work() {
    use git_bolt::chain::{ChainError, VerifySession, add_blake3_headers_to_commit_oid_typed};
    use git_bolt::git::{GitOid, resolve_real_git_with, scrubbed_git_cmd};
    use git_bolt::hex::is_lower_hex;
    use git_bolt::hooks::{MissingPolicy, enforce_missing_policy, load_missing_policy, verify_single_ref};

    assert_eq!(MissingPolicy::parse("ignore").unwrap().as_str(), "ignore");
    assert_eq!(MissingPolicy::parse("warn").unwrap().as_str(), "warn");
    assert_eq!(MissingPolicy::parse("error").unwrap().as_str(), "error");
    assert!(MissingPolicy::parse("bogus").is_err());
    assert!(git_bolt::hooks::read_bounded_stdin(usize::MAX).is_err(), "usize::MAX limit must fail closed without wrapping");

    assert_eq!(enforce_missing_policy(MissingPolicy::Ignore, "refs/remotes/origin/main").unwrap(), None);
    assert!(enforce_missing_policy(MissingPolicy::Warn, "refs/remotes/origin/main").unwrap().is_some());
    assert!(enforce_missing_policy(MissingPolicy::Error, "refs/remotes/origin/main").is_err());

    assert!(is_lower_hex("0123456789abcdef"));
    assert!(!is_lower_hex("0123456789ABCDEF"));
    assert!(!is_lower_hex("xyz"));

    let git_path = resolve_real_git_with("GIT_BOLT_NONEXISTENT_TEST_OVERRIDE", None).expect("find real git");
    let cmd = scrubbed_git_cmd(&git_path, None);
    assert_eq!(cmd.get_program(), git_path.as_os_str());
    let _: fn(&mut GitRepo, &GitOid) -> Result<GitOid, ChainError> = add_blake3_headers_to_commit_oid_typed;

    let root = temp_dir("shared-seam-helpers");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &home, &["init", "-b", "main"]);
    run_git(&repo_dir, &home, &["config", "user.name", "Test"]);
    run_git(&repo_dir, &home, &["config", "user.email", "t@example.com"]);
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    run_git(&repo_dir, &home, &["add", "a.txt"]);
    run_git(&repo_dir, &home, &["commit", "-m", "plain"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    assert_eq!(load_missing_policy(&repo).unwrap(), MissingPolicy::Ignore);
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let mut session = VerifySession::new(true);
    // `refs/jj/` is treated as a local operational ref (exempt from `bolt.missing=error` on plain commits).
    assert_eq!(verify_single_ref(&mut repo, &ctx, "refs/jj/keep/abc", &head, MissingPolicy::Error, false, &mut session).unwrap(), Some(false));
    // Remote ref under `bolt.missing=error` fails closed on a plain commit.
    assert!(verify_single_ref(&mut repo, &ctx, "refs/remotes/origin/main", &head, MissingPolicy::Error, false, &mut session).is_err());
    // Typed stamping stamps the plain commit into a carrying commit.
    let stamped = add_blake3_headers_to_commit_oid_typed(&mut repo, &head).unwrap();
    assert_ne!(stamped, head);
    let _ = fs::remove_dir_all(&root);
}
