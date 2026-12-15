include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-doctor-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Doctor Test")
        .env("GIT_AUTHOR_EMAIL", "doc@example.org")
        .env("GIT_COMMITTER_NAME", "Doctor Test")
        .env("GIT_COMMITTER_EMAIL", "doc@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn doctor_reports_healthy_setup_and_detects_missing_hook_binary_and_bad_policy() {
    let root = temp_dir("env");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // 1. `--help` works on doctor.
    let help = bolt(&root, &home, &["doctor", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage: git bolt doctor"));

    // 2. Outside any repo, with no hooks yet: passes with INFO lines.
    let outside = bolt(&root, &home, &["doctor"]);
    let out_txt = String::from_utf8_lossy(&outside.stdout);
    assert!(outside.status.success(), "doctor outside repo should pass: {out_txt}\n{}", String::from_utf8_lossy(&outside.stderr));
    assert!(out_txt.contains("PASS git:"));
    assert!(out_txt.contains("INFO hooks:"));
    assert!(out_txt.contains("INFO repo:"));

    // 3. Inside an enabled repo with a carrying commit: all checks pass.
    assert!(git(&repo, &home, &["init", "-b", "main"]).status.success());
    assert!(bolt(&repo, &home, &["enable", "--local", "--stamp-commits"]).status.success());
    assert!(git(&repo, &home, &["commit", "--allow-empty", "-m", "first"]).status.success());
    let healthy = bolt(&repo, &home, &["doctor"]);
    let h_txt = String::from_utf8_lossy(&healthy.stdout);
    assert!(healthy.status.success(), "doctor in healthy repo should pass: {h_txt}\n{}", String::from_utf8_lossy(&healthy.stderr));
    assert!(h_txt.contains("PASS hook.post-commit (local):"));
    assert!(h_txt.contains("PASS head:") && h_txt.contains("carries BLAKE3 headers"));

    // 4. Stale/missing hook binary path: doctor fails closed with actionable hint.
    assert!(git(&repo, &home, &["config", "--local", "hook.bolt-post-commit.command", "'/nonexistent/path/git-bolt' __hook-post-commit"]).status.success());
    let broken_hook = bolt(&repo, &home, &["doctor"]);
    let bh_txt = String::from_utf8_lossy(&broken_hook.stdout);
    assert!(!broken_hook.status.success(), "doctor must fail on missing hook binary: {bh_txt}");
    assert!(bh_txt.contains("FAIL hook.post-commit (local): binary missing"));

    // Restore valid hook, then test invalid bolt.missing policy.
    assert!(bolt(&repo, &home, &["enable", "--local", "--stamp-commits"]).status.success());
    assert!(git(&repo, &home, &["config", "--local", "bolt.missing", "bogus"]).status.success());
    let bad_pol = bolt(&repo, &home, &["doctor"]);
    let bp_txt = String::from_utf8_lossy(&bad_pol.stdout);
    assert!(!bad_pol.status.success(), "doctor must fail on invalid bolt.missing: {bp_txt}");
    assert!(bp_txt.contains("FAIL policy:"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn enable_and_doctor_report_git_254_requirement() {
    let root = temp_dir("git254");
    let home = root.join("home");
    fs::create_dir_all(&home).unwrap();

    for cmd in ["enable", "doctor"] {
        let help = bolt(&root, &home, &[cmd, "--help"]);
        let out = String::from_utf8_lossy(&help.stdout);
        assert!(help.status.success(), "{cmd} --help failed: {out}");
        assert!(out.contains("Git 2.54+"), "{cmd} --help must document Git 2.54+: {out}");
        assert!(!out.contains("2.56"), "{cmd} --help must not mention Git 2.56: {out}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let make_shim = |name: &str, body: &str| -> PathBuf {
            let p = root.join(name);
            fs::write(&p, body).unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
            p
        };

        // Pre-2.54 Git (e.g. 2.53): lacks `git hook list`, so enable and doctor must report Git 2.54+.
        let git_253 = make_shim(
            "fake-git-253",
            "#!/bin/sh\n\
             case \" $* \" in\n\
               *' --version '*) echo 'git version 2.53.0'; exit 0 ;;\n\
               *' hook list -h '*) echo 'usage: git hook run ...' >&2; exit 129 ;;\n\
             esac\n\
             exit 1\n",
        );

        let en_253 = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&root)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_BOLT_REAL_GIT", &git_253)
            .args(["enable", "--local"])
            .output()
            .unwrap();
        let en_err = String::from_utf8_lossy(&en_253.stderr);
        assert!(!en_253.status.success(), "enable must refuse Git 2.53: {en_err}");
        assert!(en_err.contains("Git 2.54+"), "enable error must mention Git 2.54+: {en_err}");
        assert!(!en_err.contains("2.56"), "enable error must not mention Git 2.56: {en_err}");

        let doc_253 = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&root)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_BOLT_REAL_GIT", &git_253)
            .args(["doctor"])
            .output()
            .unwrap();
        let doc_253_out = String::from_utf8_lossy(&doc_253.stdout);
        assert!(!doc_253.status.success(), "doctor must fail on Git 2.53: {doc_253_out}");
        assert!(doc_253_out.contains("FAIL git:") && doc_253_out.contains("requires Git 2.54+ native config hooks"), "doctor 2.53 output: {doc_253_out}");
        assert!(!doc_253_out.contains("2.56"), "doctor 2.53 output must not mention 2.56: {doc_253_out}");

        // Git 2.54+: supports `git hook list`, so doctor passes the git capability check and any ide-git warning cites 2.54+.
        let git_254 = make_shim(
            "fake-git-254",
            "#!/bin/sh\n\
             case \" $* \" in\n\
               *' --version '*) echo 'git version 2.54.0'; exit 0 ;;\n\
               *' hook list -h '*) echo 'usage: git hook list <hook-name>'; exit 0 ;;\n\
             esac\n\
             exit 1\n",
        );

        let doc_254 = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&root)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_BOLT_REAL_GIT", &git_254)
            .args(["doctor"])
            .output()
            .unwrap();
        let doc_254_out = String::from_utf8_lossy(&doc_254.stdout);
        assert!(doc_254.status.success(), "doctor must pass on Git 2.54 outside repo: {doc_254_out}");
        assert!(
            doc_254_out.contains("PASS git:") && doc_254_out.contains("git version 2.54.0; native config hooks supported"),
            "doctor 2.54 output: {doc_254_out}"
        );
        if doc_254_out.contains("ide-git:") {
            assert!(doc_254_out.contains("lacks Git 2.54+ hooks"), "ide-git warning must cite Git 2.54+: {doc_254_out}");
        }
        assert!(!doc_254_out.contains("2.56"), "doctor 2.54 output must not mention 2.56: {doc_254_out}");
    }

    let _ = fs::remove_dir_all(&root);
}
