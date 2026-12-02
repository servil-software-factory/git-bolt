include!("../tools/require_nextest.rs");

use git_bolt::canonical::has_gpgsig_header;
use git_bolt::chain::{CommitClass, parse_commit};
use git_bolt::git::{GitRepo, ObjKind, resolve_real_git};
use git_bolt::hooks::fsck_repo;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-sign-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn bolt_bin() -> &'static str {
    env!("CARGO_BIN_EXE_git-bolt")
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Sign Test")
        .env("GIT_AUTHOR_EMAIL", "sign@example.org")
        .env("GIT_COMMITTER_NAME", "Sign Test")
        .env("GIT_COMMITTER_EMAIL", "sign@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {:?} failed:\nstdout: {}\nstderr: {}", args, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    out
}

fn run_bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(bolt_bin()).current_dir(dir).env("HOME", home).env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap()
}

fn gen_ssh_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(name);
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .args(["-C", "sign@example.org"])
        .output()
        .expect("ssh-keygen must be installed");
    assert!(out.status.success(), "ssh-keygen failed: {}", String::from_utf8_lossy(&out.stderr));
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub"))).unwrap().trim().to_owned();
    (key_path, pub_key)
}

fn init_ssh_repo(label: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let root = temp_dir(label);
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let (key_path, pub_key) = gen_ssh_key(&root, "id_ed25519");
    let allowed = root.join("allowed_signers");
    fs::write(&allowed, format!("sign@example.org {pub_key}\n")).unwrap();

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Sign Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "sign@example.org"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "ssh"]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", key_path.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "commit.gpgsign", "true"]);

    let en = run_bolt(&repo_dir, &home, &["enable", "--local"]);
    assert!(en.status.success(), "enable failed: {}", String::from_utf8_lossy(&en.stderr));
    (root, home, repo_dir, key_path, allowed)
}

fn assert_carrying_and_verified(repo_dir: &Path, home: &Path, rev: &str) {
    let verify = run_git(repo_dir, home, &["verify-commit", rev]);
    assert!(
        verify.status.success(),
        "git verify-commit {rev} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let check = run_bolt(repo_dir, home, &["check", rev, "--strict"]);
    assert!(
        check.status.success(),
        "git-bolt check {rev} --strict failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    let mut repo = GitRepo::open(Some(repo_dir)).unwrap();
    let oid = repo.rev_parse(rev).unwrap();
    let (kind, raw) = repo.read_object(&oid).unwrap();
    assert_eq!(kind, ObjKind::Commit);
    assert!(has_gpgsig_header(&raw), "{rev} must carry gpgsig");
    let parsed = parse_commit(raw).unwrap();
    assert!(matches!(parsed.class, CommitClass::Carrying { .. }), "{rev} must be carrying");
}

#[test]
fn ssh_signed_commit_amend_merge_and_rebase_resign_by_default() {
    let (root, home, repo_dir, _, _) = init_ssh_repo("ssh-e2e");

    // 1. Root signed commit -> carrying + valid SSH signature!
    fs::write(repo_dir.join("a.txt"), "one\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    let c1 = run_git_ok(&repo_dir, &home, &["commit", "-m", "root signed"]);
    let c1_err = String::from_utf8_lossy(&c1.stderr);
    assert!(c1_err.contains("re-signed)"), "expected re-signed stderr notice, got:\n{c1_err}");
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");

    // 2. Signed amend -> still carrying + valid SSH signature!
    fs::write(repo_dir.join("a.txt"), "one-amended\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    let ca = run_git_ok(&repo_dir, &home, &["commit", "--amend", "--no-edit"]);
    assert!(String::from_utf8_lossy(&ca.stderr).contains("re-signed)"));
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");

    // 3. Branch + non-FF signed merge -> carrying + valid SSH signature!
    run_git_ok(&repo_dir, &home, &["checkout", "-b", "side"]);
    fs::write(repo_dir.join("side.txt"), "side\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "side.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "side signed"]);
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");

    run_git_ok(&repo_dir, &home, &["checkout", "main"]);
    fs::write(repo_dir.join("main.txt"), "main\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "main.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "main signed"]);
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");

    run_git_ok(&repo_dir, &home, &["merge", "--no-ff", "side", "-m", "merge signed"]);
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");

    // 4. Signed 2-commit rebase -> every rebased commit is carrying + valid SSH signature!
    run_git_ok(&repo_dir, &home, &["checkout", "-b", "feat", "HEAD~2"]);
    fs::write(repo_dir.join("f1.txt"), "f1\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "f1.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "feat 1"]);
    fs::write(repo_dir.join("f2.txt"), "f2\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "f2.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "feat 2"]);
    run_git_ok(&repo_dir, &home, &["rebase", "main"]);
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");
    assert_carrying_and_verified(&repo_dir, &home, "HEAD~1");

    // 5. Full fsck passes across every ref!
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let msg = fsck_repo(&mut repo).unwrap();
    assert!(msg.contains("carrying tip(s)"), "unexpected fsck: {msg}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ssh_signed_commit_respects_bolt_resign_false_and_prints_notice() {
    let (root, home, repo_dir, _, _) = init_ssh_repo("resign-false");
    run_git_ok(&repo_dir, &home, &["config", "bolt.resign", "false"]);

    fs::write(repo_dir.join("a.txt"), "plain signed\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    let out = run_git_ok(&repo_dir, &home, &["commit", "-m", "skip resign"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("skipped signed commit") && stderr.contains("bolt.resign=false"), "expected skip notice, got:\n{stderr}");

    // Original signature valid, no bolt-* headers attached.
    run_git_ok(&repo_dir, &home, &["verify-commit", "HEAD"]);
    let strict = run_bolt(&repo_dir, &home, &["check", "HEAD", "--strict"]);
    assert!(!strict.status.success(), "HEAD must remain plain when bolt.resign=false");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ssh_key_mismatch_preserves_original_signature_and_warns() {
    let (root, home, repo_dir, _, allowed) = init_ssh_repo("key-mismatch");
    let (key_b, pub_b) = gen_ssh_key(&root, "id_other");
    // Allow both keys in allowed_signers so git verify-commit can verify key_b.
    let mut cur = fs::read_to_string(&allowed).unwrap();
    cur.push_str(&format!("other@example.org {pub_b}\n"));
    fs::write(&allowed, cur).unwrap();

    // Commit explicitly signed with key_b while repo user.signingkey is key_a!
    fs::write(repo_dir.join("a.txt"), "other key\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    let out = run_git_ok(&repo_dir, &home, &["commit", &format!("-S{}", key_b.display()), "-m", "signed with key_b"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("differs from the key that signed the commit"), "expected key-mismatch warning, got:\n{stderr}");

    // Original key_b signature MUST be preserved untouched (NOT replaced with key_a!).
    let verify = run_git_ok(&repo_dir, &home, &["verify-commit", "HEAD"]);
    let v_err = String::from_utf8_lossy(&verify.stderr);
    assert!(v_err.contains("other@example.org"), "expected original key_b signature preserved, got:\n{v_err}");
    let strict = run_bolt(&repo_dir, &home, &["check", "HEAD", "--strict"]);
    assert!(!strict.status.success(), "commit with mismatched signing key must not be overwritten");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ssh_literal_key_and_default_key_command_work_with_custom_program() {
    let (root, home, repo_dir, key_path, _) = init_ssh_repo("literal-key");
    let pub_key = fs::read_to_string(root.join("id_ed25519.pub")).unwrap().trim().to_owned();

    // Custom gpg.ssh.program shim that intercepts `-U` + temp pubkey file and delegates to real
    // `ssh-keygen` using the private key file (testing literal `key::` + `-U` plumbing without
    // relying on a running host ssh-agent).
    let shim = root.join("mock-ssh-sign.sh");
    let flag_log = root.join("flags.log");
    let script = format!(
        "#!/bin/sh\nset -eu\ncase \"$*\" in\n  *\"-Y sign\"*)\n    printf '%s\\n' \"$*\" >> '{}'\n    payload=\"\"\n    for a in \"$@\"; do payload=\"$a\"; done\n    exec ssh-keygen -q -Y sign -n git -f '{}' \"$payload\"\n    ;;\n  *) exec ssh-keygen \"$@\" ;;\nesac\n",
        flag_log.display(),
        key_path.display()
    );
    fs::write(&shim, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    }

    run_git_ok(&repo_dir, &home, &["config", "gpg.ssh.program", shim.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", &format!("key::{pub_key}")]);

    fs::write(repo_dir.join("lit.txt"), "literal key\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "lit.txt"]);
    let c1 = run_git_ok(&repo_dir, &home, &["commit", "-m", "literal key commit"]);
    assert!(String::from_utf8_lossy(&c1.stderr).contains("re-signed)"));
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");
    let logged = fs::read_to_string(&flag_log).unwrap();
    assert!(logged.contains(" -U "), "literal key:: signing must pass -U to ssh-keygen, got:\n{logged}");

    // Also test gpg.ssh.defaultKeyCommand fallback when user.signingkey is unset!
    run_git_ok(&repo_dir, &home, &["config", "--unset", "user.signingkey"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.ssh.defaultKeyCommand", &format!("printf 'key::%s\\n' '{pub_key}'")]);
    fs::write(repo_dir.join("dkc.txt"), "defaultKeyCommand\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "dkc.txt"]);
    let c2 = run_git_ok(&repo_dir, &home, &["commit", "-m", "defaultKeyCommand commit"]);
    assert!(String::from_utf8_lossy(&c2.stderr).contains("re-signed)"));
    assert_carrying_and_verified(&repo_dir, &home, "HEAD");

    let _ = fs::remove_dir_all(&root);
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

/// Build a syntactically valid RFC 4880 v4 OpenPGP signature packet carrying a 20-byte Issuer Fingerprint.
fn make_openpgp_v4_armor(fp_byte: u8) -> String {
    // Hashed subpacket: len=22, type=33 (Issuer Fingerprint), version=4, 20-byte fp.
    let mut hashed = vec![22u8, 33, 4];
    hashed.extend_from_slice(&[fp_byte; 20]);
    let mut body = vec![4u8, 0x00, 22, 8]; // v4, binary, EdDSA, SHA-256
    body.extend_from_slice(&u16::try_from(hashed.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&hashed);
    body.extend_from_slice(&0u16.to_be_bytes()); // unhashed len = 0
    body.extend_from_slice(&[0x12, 0x34, 0x00, 0x08, 0xaa]); // hash prefix + dummy sig
    let mut pkt = vec![0xc2u8, u8::try_from(body.len()).unwrap()]; // new-format tag 2
    pkt.extend_from_slice(&body);
    let b64 = base64_encode(&pkt);
    format!("-----BEGIN PGP SIGNATURE-----\n\n{b64}\n=AAAA\n-----END PGP SIGNATURE-----")
}

/// Build a syntactically valid RFC 5652 DER CMS SignedData armor carrying a SubjectKeyIdentifier sid.
fn make_x509_cms_armor(ski_byte: u8) -> String {
    let tlv = |tag: u8, val: &[u8]| -> Vec<u8> {
        let mut v = vec![tag, u8::try_from(val.len()).unwrap()];
        v.extend_from_slice(val);
        v
    };
    let sid = tlv(0x80, &[ski_byte; 8]);
    let mut si_body = tlv(0x02, &[3]); // SignerInfo version=3 (SKI)
    si_body.extend_from_slice(&sid);
    let signer_infos = tlv(0x31, &tlv(0x30, &si_body));
    let mut sd_body = tlv(0x02, &[3]); // SignedData version=3
    sd_body.extend_from_slice(&tlv(0x31, &[])); // digestAlgorithms
    sd_body.extend_from_slice(&tlv(0x30, &[])); // encapContentInfo
    sd_body.extend_from_slice(&signer_infos);
    let signed_data = tlv(0x30, &sd_body);
    let mut ci_body = tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]); // signedData OID
    ci_body.extend_from_slice(&tlv(0xa0, &signed_data));
    let der = tlv(0x30, &ci_body);
    let b64 = base64_encode(&der);
    format!("-----BEGIN SIGNED MESSAGE-----\n{b64}\n-----END SIGNED MESSAGE-----")
}

#[test]
fn openpgp_mock_program_resigns_enforces_key_match_and_handles_failure() {
    let root = temp_dir("openpgp-mock");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let armor_a = make_openpgp_v4_armor(0xAA);
    let armor_b = make_openpgp_v4_armor(0xBB);
    let armor_a_path = root.join("sig-a.asc");
    let armor_b_path = root.join("sig-b.asc");
    fs::write(&armor_a_path, format!("{armor_a}\n")).unwrap();
    fs::write(&armor_b_path, format!("{armor_b}\n")).unwrap();

    // Mock gpg.program supporting both `-bsa -u <key>` signing and `--verify <sig> -` verification.
    let fail_marker = root.join("fail-next");
    let mock_gpg = root.join("mock-gpg.sh");
    let script = format!(
        "#!/bin/sh\nset -eu\ncase \"$*\" in\n  *--verify*)\n    cat >/dev/null\n    sig=\"\"\n    prev=\"\"\n    for a in \"$@\"; do\n      if [ \"$prev\" = \"--verify\" ]; then sig=\"$a\"; break; fi\n      prev=\"$a\"\n    done\n    if cmp -s \"$sig\" '{}'; then\n      echo '[GNUPG:] VALIDSIG AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-12-02 1796224421 0 4 0 22 8 00 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >&2\n      exit 0\n    elif cmp -s \"$sig\" '{}'; then\n      echo '[GNUPG:] VALIDSIG BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB 2026-12-02 1796224421 0 4 0 22 8 00 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' >&2\n      exit 0\n    else\n      echo '[GNUPG:] BADSIG 0000000000000000' >&2\n      exit 1\n    fi\n    ;;\nesac\ncat >/dev/null\nif [ -f '{}' ]; then\n  echo 'mock gpg error' >&2\n  exit 2\nfi\necho '[GNUPG:] SIG_CREATED D 22 8 00 1796224421 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >&2\ncase \"$*\" in\n  *KEYB*) cat '{}' ;;\n  *) cat '{}' ;;\nesac\n",
        armor_a_path.display(),
        armor_b_path.display(),
        fail_marker.display(),
        armor_b_path.display(),
        armor_a_path.display()
    );
    fs::write(&mock_gpg, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_gpg, fs::Permissions::from_mode(0o755)).unwrap();
    }

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "PGP Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "pgp@example.org"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "openpgp"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.program", mock_gpg.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", "KEYA"]);
    run_git_ok(&repo_dir, &home, &["config", "commit.gpgsign", "true"]);

    let en = run_bolt(&repo_dir, &home, &["enable", "--local"]);
    assert!(en.status.success());

    // 1. Matching OpenPGP key -> carrying + PGP signature preserved!
    fs::write(repo_dir.join("p.txt"), "pgp\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "p.txt"]);
    let c1 = run_git_ok(&repo_dir, &home, &["commit", "-m", "pgp signed"]);
    assert!(String::from_utf8_lossy(&c1.stderr).contains("re-signed)"));
    let check = run_bolt(&repo_dir, &home, &["check", "HEAD", "--strict"]);
    assert!(check.status.success(), "check failed: {}", String::from_utf8_lossy(&check.stderr));
    let raw = run_git_ok(&repo_dir, &home, &["cat-file", "commit", "HEAD"]);
    let raw_s = String::from_utf8_lossy(&raw.stdout);
    assert!(raw_s.contains("bolt-tree blake3 ") && raw_s.contains("gpgsig -----BEGIN PGP SIGNATURE-----"));

    // 2. OpenPGP key mismatch (commit signed with -SKEYB while user.signingkey=KEYA) -> MUST NOT overwrite!
    fs::write(repo_dir.join("pb.txt"), "pgp key b\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "pb.txt"]);
    let cb = run_git_ok(&repo_dir, &home, &["commit", "-SKEYB", "-m", "signed with KEYB"]);
    let cb_err = String::from_utf8_lossy(&cb.stderr);
    assert!(cb_err.contains("differs from the key that signed the commit"), "expected OpenPGP key-mismatch warning, got:\n{cb_err}");
    let strict_b = run_bolt(&repo_dir, &home, &["check", "HEAD", "--strict"]);
    assert!(!strict_b.status.success(), "OpenPGP commit signed with mismatched key must not be overwritten");

    // 3. If re-signing fails during post-commit, keep the original signed commit intact and warn!
    fs::write(repo_dir.join("p2.txt"), "pgp2\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "p2.txt"]);
    let git = resolve_real_git().unwrap();
    let c2 = Command::new(&git)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["commit", "-m", "pgp signed 2"])
        .output()
        .unwrap();
    assert!(c2.status.success());
    let orig_head = String::from_utf8_lossy(&run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();

    fs::write(&fail_marker, "1").unwrap();
    let hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(hook.status.success(), "failed resign must preserve original commit cleanly");
    assert!(String::from_utf8_lossy(&hook.stderr).contains("could not re-sign commit"));
    let after_head = String::from_utf8_lossy(&run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).trim().to_owned();
    assert_eq!(orig_head, after_head, "HEAD must stay at original signed commit when re-signing fails");

    // 4. Invalid bolt.resign value fails closed!
    let _ = fs::remove_file(&fail_marker);
    run_git_ok(&repo_dir, &home, &["config", "bolt.resign", "maybe"]);
    let bad_cfg = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(!bad_cfg.status.success());
    assert!(String::from_utf8_lossy(&bad_cfg.stderr).contains("invalid bolt.resign value"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn x509_mock_program_resigns_and_enforces_signer_id_match() {
    let root = temp_dir("x509-mock");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let cms_a = root.join("cms-a.pem");
    let cms_b = root.join("cms-b.pem");
    fs::write(&cms_a, format!("{}\n", make_x509_cms_armor(0x11))).unwrap();
    fs::write(&cms_b, format!("{}\n", make_x509_cms_armor(0x22))).unwrap();

    let mock_gpgsm = root.join("mock-gpgsm.sh");
    let script = format!(
        "#!/bin/sh\nset -eu\ncase \"$*\" in\n  *--verify*)\n    cat >/dev/null\n    sig=\"\"\n    prev=\"\"\n    for a in \"$@\"; do\n      if [ \"$prev\" = \"--verify\" ]; then sig=\"$a\"; break; fi\n      prev=\"$a\"\n    done\n    if cmp -s \"$sig\" '{}'; then\n      echo '[GNUPG:] VALIDSIG 1111111111111111111111111111111111111111' >&2\n      exit 0\n    elif cmp -s \"$sig\" '{}'; then\n      echo '[GNUPG:] VALIDSIG 2222222222222222222222222222222222222222' >&2\n      exit 0\n    else\n      echo '[GNUPG:] BADSIG' >&2\n      exit 1\n    fi\n    ;;\nesac\ncat >/dev/null\necho '[GNUPG:] SIG_CREATED D 1 8 00 1796224421 BBBB' >&2\ncase \"$*\" in\n  *CERTB*) cat '{}' ;;\n  *) cat '{}' ;;\nesac\n",
        cms_a.display(),
        cms_b.display(),
        cms_b.display(),
        cms_a.display()
    );
    fs::write(&mock_gpgsm, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_gpgsm, fs::Permissions::from_mode(0o755)).unwrap();
    }

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "X509 Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "x509@example.org"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "x509"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.x509.program", mock_gpgsm.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", "CERTA"]);
    run_git_ok(&repo_dir, &home, &["config", "commit.gpgsign", "true"]);

    let en = run_bolt(&repo_dir, &home, &["enable", "--local"]);
    assert!(en.status.success());

    // 1. Matching X.509 cert -> re-signs cleanly!
    fs::write(repo_dir.join("x.txt"), "x509\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "x.txt"]);
    let c1 = run_git_ok(&repo_dir, &home, &["commit", "-m", "x509 signed"]);
    assert!(String::from_utf8_lossy(&c1.stderr).contains("re-signed)"));
    assert!(run_bolt(&repo_dir, &home, &["check", "HEAD", "--strict"]).status.success());

    // 2. Mismatched X.509 cert -> refuses to overwrite!
    fs::write(repo_dir.join("xb.txt"), "x509 b\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "xb.txt"]);
    let cb = run_git_ok(&repo_dir, &home, &["commit", "-SCERTB", "-m", "x509 cert b"]);
    assert!(String::from_utf8_lossy(&cb.stderr).contains("differs from the key that signed the commit"));
    assert!(!run_bolt(&repo_dir, &home, &["check", "HEAD", "--strict"]).status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn forged_ssh_signature_carrying_victim_pubkey_is_never_resigned() {
    let (root, home, repo_dir, _key_path, _allowed) = init_ssh_repo("forged-ssh");

    // Create a legitimate signed commit first (skipping git-bolt so we capture a real sig from victim's key).
    fs::write(repo_dir.join("good.txt"), "good\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "good.txt"]);
    let git = resolve_real_git().unwrap();
    let c_good = Command::new(&git)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["commit", "-m", "good commit"])
        .output()
        .unwrap();
    assert!(c_good.status.success());
    let raw_good = String::from_utf8(run_git_ok(&repo_dir, &home, &["cat-file", "commit", "HEAD"]).stdout).unwrap();

    // Transplant victim's real `gpgsig` onto a DIFFERENT commit message (invalid signature carrying victim's exact pubkey!).
    let forged_raw = raw_good.replace("\n\ngood commit\n", "\n\nevil forged commit\n");
    assert_ne!(raw_good, forged_raw);
    let mut ho = Command::new(&git)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(ho.stdin.as_mut().unwrap(), forged_raw.as_bytes()).unwrap();
    let ho_out = ho.wait_with_output().unwrap();
    assert!(ho_out.status.success());
    let forged_oid = String::from_utf8(ho_out.stdout).unwrap().trim().to_owned();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &forged_oid]);

    // Running post-commit MUST reject the forged signature and MUST NOT mint a valid victim signature!
    let hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(hook.status.success());
    let stderr = String::from_utf8_lossy(&hook.stderr);
    assert!(stderr.contains("original SSH commit signature did not verify"), "expected forged-sig warning, got:\n{stderr}");
    let head_after = String::from_utf8(run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();
    assert_eq!(head_after, forged_oid, "forged commit must NOT be re-signed into a valid victim signature");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn openpgp_unhashed_subpacket_spoof_and_x509_nested_ber_dos_and_shell_cmd_rejected() {
    let root = temp_dir("sign-hardening");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // 1. OpenPGP forged signature with unhashed subpacket 33 claiming victim's fingerprint must NOT be re-signed!
    let armor_victim = make_openpgp_v4_armor(0xAA);
    let armor_victim_path = root.join("victim.asc");
    fs::write(&armor_victim_path, format!("{armor_victim}\n")).unwrap();
    let mock_gpg = root.join("mock-gpg-verify.sh");
    let script = format!(
        "#!/bin/sh\nset -eu\ncat >/dev/null\ncase \"$*\" in\n  *--verify*)\n    echo '[GNUPG:] BADSIG' >&2\n    exit 1\n    ;;\nesac\necho '[GNUPG:] SIG_CREATED D 22 8 00 1796224421 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >&2\ncat '{}'\n",
        armor_victim_path.display()
    );
    fs::write(&mock_gpg, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_gpg, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Build a v4 OpenPGP packet with empty hashed area + UNHASHED subpacket 33 = 0xAA*20.
    let mut unhashed = vec![22u8, 33, 4];
    unhashed.extend_from_slice(&[0xAA; 20]);
    let mut body = vec![4u8, 0x00, 22, 8, 0, 0]; // hashed len = 0
    body.extend_from_slice(&u16::try_from(unhashed.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&unhashed);
    body.extend_from_slice(&[0x12, 0x34, 0x00, 0x08, 0xaa]);
    let mut pkt = vec![0xc2u8, u8::try_from(body.len()).unwrap()];
    pkt.extend_from_slice(&body);
    let spoofed_pgp = format!("-----BEGIN PGP SIGNATURE-----\n\n{}\n=AAAA\n-----END PGP SIGNATURE-----", base64_encode(&pkt));

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Hardening"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "h@example.org"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "openpgp"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.program", mock_gpg.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", "KEYA"]);
    fs::write(repo_dir.join("a.txt"), "a\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "base"]);
    let raw_base = String::from_utf8(run_git_ok(&repo_dir, &home, &["cat-file", "commit", "HEAD"]).stdout).unwrap();
    let indented_pgp =
        spoofed_pgp.lines().enumerate().map(|(i, l)| if i == 0 { format!("gpgsig {l}") } else { format!(" {l}") }).collect::<Vec<_>>().join("\n");
    let raw_spoofed = raw_base.replacen("\n\n", &format!("\n{indented_pgp}\n\n"), 1);
    let git = resolve_real_git().unwrap();
    let mut ho = Command::new(&git)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(ho.stdin.as_mut().unwrap(), raw_spoofed.as_bytes()).unwrap();
    let spoof_oid = String::from_utf8(ho.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &spoof_oid]);

    let hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(hook.status.success());
    let err = String::from_utf8_lossy(&hook.stderr);
    assert!(err.contains("lacks issuer fingerprint or key ID"), "unhashed subpacket 33 must be rejected, got:\n{err}");
    assert_eq!(String::from_utf8(run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).unwrap().trim(), spoof_oid);

    // 2. Deeply nested BER indefinite-length CMS armor must fail cleanly without stack overflow!
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "x509"]);
    let mut nested_ber = Vec::new();
    for _ in 0..1024 {
        nested_ber.extend_from_slice(&[0x30, 0x80]);
    }
    for _ in 0..1024 {
        nested_ber.extend_from_slice(&[0x00, 0x00]);
    }
    let bad_x509 = format!("-----BEGIN SIGNED MESSAGE-----\n{}\n-----END SIGNED MESSAGE-----", base64_encode(&nested_ber));
    let indented_x509 = bad_x509.lines().enumerate().map(|(i, l)| if i == 0 { format!("gpgsig {l}") } else { format!(" {l}") }).collect::<Vec<_>>().join("\n");
    let raw_ber = raw_base.replacen("\n\n", &format!("\n{indented_x509}\n\n"), 1);
    let mut ho2 = Command::new(&git)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(ho2.stdin.as_mut().unwrap(), raw_ber.as_bytes()).unwrap();
    let ber_oid = String::from_utf8(ho2.wait_with_output().unwrap().stdout).unwrap().trim().to_owned();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &ber_oid]);
    let ber_hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(ber_hook.status.success(), "deeply nested BER must not crash/overflow stack");
    assert!(String::from_utf8_lossy(&ber_hook.stderr).contains("ASN.1 nesting depth exceeded"));

    // 3. `gpg.ssh.defaultKeyCommand` MUST NOT invoke a shell (`;` metacharacter must not execute)!
    let (ssh_key, pub_key) = gen_ssh_key(&root, "noshell");
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "ssh"]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", ssh_key.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "commit.gpgsign", "true"]);
    fs::write(repo_dir.join("s.txt"), "s\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "s.txt"]);
    let cs = Command::new(&git)
        .current_dir(&repo_dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .args(["commit", "-m", "signed for dkc test"])
        .output()
        .unwrap();
    assert!(cs.status.success());
    let pwn_file = root.join("pwned-by-shell");
    run_git_ok(&repo_dir, &home, &["config", "--unset", "user.signingkey"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.ssh.defaultKeyCommand", &format!("printf '%s\\n' '{pub_key}' ; touch '{}'", pwn_file.display())]);
    let _ = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(!pwn_file.exists(), "gpg.ssh.defaultKeyCommand must NEVER invoke sh -c");

    // 4. Valueless Git boolean `[bolt]\n\tresign\n` must be accepted as `true`!
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", ssh_key.to_str().unwrap()]);
    let cfg_path = repo_dir.join(".git/config");
    let mut cfg_txt = fs::read_to_string(&cfg_path).unwrap();
    cfg_txt.push_str("\n[bolt]\n\tresign\n");
    fs::write(&cfg_path, cfg_txt).unwrap();
    let valueless_hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(valueless_hook.status.success(), "valueless [bolt] resign must succeed: {}", String::from_utf8_lossy(&valueless_hook.stderr));
    assert!(String::from_utf8_lossy(&valueless_hook.stderr).contains("re-signed)"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn post_merge_with_disabled_reflog_does_not_rewrite_foreign_merge_commit() {
    let root = temp_dir("post-merge-noreflog");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Merge Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "m@example.org"]);
    fs::write(repo_dir.join("base.txt"), "base\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "base.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "base"]);

    run_git_ok(&repo_dir, &home, &["checkout", "-q", "-b", "side"]);
    fs::write(repo_dir.join("side.txt"), "side\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "side.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "side"]);

    run_git_ok(&repo_dir, &home, &["checkout", "-q", "main"]);
    fs::write(repo_dir.join("main.txt"), "main\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "main.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "main"]);

    // Disable reflogs and delete existing HEAD reflog, then run a merge.
    run_git_ok(&repo_dir, &home, &["config", "core.logAllRefUpdates", "false"]);
    let _ = fs::remove_dir_all(repo_dir.join(".git/logs"));
    run_git_ok(&repo_dir, &home, &["merge", "--no-ff", "-m", "merge without reflog", "side"]);
    let before = String::from_utf8(run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();

    let pm = run_bolt(&repo_dir, &home, &["__hook-post-merge", "0"]);
    assert!(pm.status.success());
    let after = String::from_utf8(run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();
    assert_eq!(before, after, "post-merge must fail safe when reflog evidence of a local merge is absent");
    assert!(
        String::from_utf8_lossy(&pm.stderr).contains("skipped merge commit"),
        "expected helpful stderr notice when reflog is disabled, got: {}",
        String::from_utf8_lossy(&pm.stderr)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn multi_signature_openpgp_armor_is_rejected_and_subpacket_len_224_accepted() {
    let root = temp_dir("pgp-multi-and-sub224");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // Build a valid OpenPGP v4 signature packet containing a 9000-byte hashed notation subpacket
    // (two-octet subpacket length with first octet > 223: 9000 - 192 = 8808 => b0 = 192 + 34 = 226!)
    // followed by a valid hashed Issuer Fingerprint (subpacket 33, v4 + 20 bytes).
    let fpr_bytes = [0x42u8; 20];
    let mut hashed = Vec::new();
    // Subpacket 1: length = 9000 (type 20 = notation + 8999 zero bytes); b0 = 226 (in 224..=254!), b1 = 104
    let sub1_len = 9000usize;
    let enc = sub1_len - 192;
    let b0 = u8::try_from(192 + (enc >> 8)).unwrap();
    let b1 = u8::try_from(enc & 0xff).unwrap();
    assert!((224..=254).contains(&b0));
    hashed.push(b0);
    hashed.push(b1);
    hashed.push(20); // notation data subpacket type
    hashed.resize(hashed.len() + (sub1_len - 1), 0);
    // Subpacket 2: Issuer Fingerprint (len 22 = type 33 + version 4 + 20 bytes)
    hashed.push(22);
    hashed.push(33);
    hashed.push(4);
    hashed.extend_from_slice(&fpr_bytes);

    let mut body = vec![4, 0, 1, 8]; // v4, sigtype 0, RSA, SHA-256
    body.extend_from_slice(&u16::try_from(hashed.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&hashed);
    body.extend_from_slice(&0u16.to_be_bytes()); // unhashed len 0
    body.extend_from_slice(&[0, 0]); // hash left 16 bits

    let mut pkt = vec![0xc2, 255]; // new-format tag 2, 5-octet length
    pkt.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    pkt.extend_from_slice(&body);

    let b64 = base64_encode(&pkt);
    let single_armor = format!("-----BEGIN PGP SIGNATURE-----\n\n{b64}\n=AAAA\n-----END PGP SIGNATURE-----");
    let double_armor = format!("{single_armor}\n{single_armor}");

    // Mock gpg script that prints VALIDSIG for single_armor and re-signs cleanly.
    let mock_gpg = root.join("mock-gpg.sh");
    let fpr_hex = "42".repeat(20);
    let script = format!(
        "#!/bin/sh\n\
         cat >/dev/null\n\
         for a in \"$@\"; do\n\
           if [ \"$a\" = \"--verify\" ]; then\n\
             echo \"[GNUPG:] VALIDSIG {fpr_hex} 2026-12-02 1796200000 0 4 0 1 8 00 {fpr_hex}\" >&2\n\
             exit 0\n\
           fi\n\
         done\n\
         echo \"[GNUPG:] SIG_CREATED D 1 8 00 1796200000 {fpr_hex}\" >&2\n\
         cat <<'EOF'\n\
         {single_armor}\n\
         EOF\n"
    );
    fs::write(&mock_gpg, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mock_gpg, fs::Permissions::from_mode(0o755)).unwrap();
    }

    run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &home, &["config", "user.name", "PGP Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "p@example.org"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.format", "openpgp"]);
    run_git_ok(&repo_dir, &home, &["config", "gpg.program", mock_gpg.to_str().unwrap()]);
    run_git_ok(&repo_dir, &home, &["config", "user.signingkey", &fpr_hex]);
    fs::write(repo_dir.join("a.txt"), "hello\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "a.txt"]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "base"]);

    let raw = String::from_utf8(run_git_ok(&repo_dir, &home, &["cat-file", "commit", "HEAD"]).stdout).unwrap();
    let inject = |armor: &str| {
        let mut hdr = String::from("gpgsig ");
        for (i, line) in armor.lines().enumerate() {
            if i > 0 {
                hdr.push_str("\n ");
            }
            hdr.push_str(line);
        }
        raw.replacen("\n\n", &format!("\n{hdr}\n\n"), 1)
    };

    // 1. Single OpenPGP sig with subpacket length first-octet 226 (in 224..=254) MUST succeed!
    let repo = git_bolt::git::GitRepo::open(Some(&repo_dir)).unwrap();
    let single_oid = repo.hash_object_write(git_bolt::git::ObjKind::Commit, inject(&single_armor).as_bytes()).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &git_bolt::hex::to_hex(&single_oid)]);
    let ok_hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(ok_hook.status.success(), "hook failed: {}", String::from_utf8_lossy(&ok_hook.stderr));
    assert!(
        String::from_utf8_lossy(&ok_hook.stderr).contains("re-signed)"),
        "expected re-sign with subpacket len 226 to succeed, got: {}",
        String::from_utf8_lossy(&ok_hook.stderr)
    );

    // 2. Concatenated multi-signature armor MUST be rejected (never collapse two signatures into one)!
    let double_oid = repo.hash_object_write(git_bolt::git::ObjKind::Commit, inject(&double_armor).as_bytes()).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &git_bolt::hex::to_hex(&double_oid)]);
    let dup_hook = run_bolt(&repo_dir, &home, &["__hook-post-commit"]);
    assert!(dup_hook.status.success());
    assert!(
        String::from_utf8_lossy(&dup_hook.stderr).contains("trailing data after END marker"),
        "expected multi-signature armor rejection, got: {}",
        String::from_utf8_lossy(&dup_hook.stderr)
    );
    let head_after = String::from_utf8(run_git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]).stdout).unwrap().trim().to_owned();
    assert_eq!(head_after, git_bolt::hex::to_hex(&double_oid), "multi-signature commit must be preserved untouched");

    let _ = fs::remove_dir_all(&root);
}
