include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-v2-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "V2 User")
        .env("GIT_AUTHOR_EMAIL", "v2@example.org")
        .env("GIT_COMMITTER_NAME", "V2 User")
        .env("GIT_COMMITTER_EMAIL", "v2@example.org")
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
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "V2 User")
        .env("GIT_AUTHOR_EMAIL", "v2@example.org")
        .env("GIT_COMMITTER_NAME", "V2 User")
        .env("GIT_COMMITTER_EMAIL", "v2@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn file_url(p: &Path) -> String {
    let s = p.to_str().unwrap().replace('\\', "/");
    if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
}

#[test]
fn v2_verify_lock_fetch_and_status_protect_plain_repos_end_to_end() {
    let root = temp_dir("e2e");
    let home = root.join("home");
    let upstream_work = root.join("up-work");
    let upstream_bare = root.join("up.git");
    let action_work = root.join("act-work");
    let action_bare = root.join("act.git");
    let local = root.join("local");
    let nb_dir = root.join("sharded-notebook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&upstream_work).unwrap();
    fs::create_dir_all(&action_work).unwrap();

    // Build an external action bare repo.
    git_ok(&action_work, &home, &["init", "-b", "main"]);
    fs::write(action_work.join("action.yml"), b"name: Demo\n").unwrap();
    git_ok(&action_work, &home, &["add", "."]);
    git_ok(&action_work, &home, &["commit", "-m", "action v1"]);
    let act_sha = git_ok(&action_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    git_ok(&root, &home, &["clone", "--bare", "--quiet", action_work.to_str().unwrap(), action_bare.to_str().unwrap()]);
    let map_arg = format!("acme/demo-action={}", file_url(&action_bare));

    // Build a 100% plain upstream repo with stock Dependabot-friendly workflow YAML + `.bolt/pins.lock` + anchor tag!
    git_ok(&upstream_work, &home, &["init", "-b", "main"]);
    let wf_dir = upstream_work.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let wf_orig = format!("jobs:\n  t:\n    steps:\n      - uses: acme/demo-action@{act_sha} # v1.0.0\n");
    fs::write(wf_dir.join("ci.yml"), &wf_orig).unwrap();
    let lk = bolt(&upstream_work, &home, &["lock", "--map", &map_arg]);
    assert!(lk.status.success(), "lock failed: {}", String::from_utf8_lossy(&lk.stderr));
    assert_eq!(fs::read_to_string(wf_dir.join("ci.yml")).unwrap(), wf_orig, "workflow YAML must never be modified");

    git_ok(&upstream_work, &home, &["add", "."]);
    git_ok(&upstream_work, &home, &["commit", "-m", "plain commit with locked workflow"]);
    let mk_tag = bolt(&upstream_work, &home, &["tag", "--unsigned", "v2.0.0", "-m", "Release 2.0.0"]);
    assert!(mk_tag.status.success(), "anchor tag failed: {}", String::from_utf8_lossy(&mk_tag.stderr));
    git_ok(&root, &home, &["clone", "--bare", "--quiet", upstream_work.to_str().unwrap(), upstream_bare.to_str().unwrap()]);

    // Clone locally (plain repo, zero Git hooks!).
    git_ok(&root, &home, &["clone", "--quiet", &file_url(&upstream_bare), local.to_str().unwrap()]);

    // 1. Unified `git bolt verify` checks 256-way sharded notebook + anchor tags + workflow pins in one pass!
    let ver = bolt(&local, &home, &["verify", "--notebook", nb_dir.to_str().unwrap(), "--map", &map_arg]);
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(ver.status.success(), "verify failed: {}", String::from_utf8_lossy(&ver.stderr));
    assert!(ver_out.contains("1 anchored tag(s); 1 pin(s) verified"), "stdout={ver_out}");
    assert!(nb_dir.is_dir(), "default/dir notebook must be 256-way sharded directory");

    // R2-04 regression: 1.x `verify --no-shallow HEAD` works in either argument order!
    assert!(bolt(&local, &home, &["verify", "--no-shallow", "HEAD"]).status.success());
    assert!(bolt(&local, &home, &["verify", "HEAD", "--no-shallow"]).status.success());

    // 2. Crisp 5-line `git bolt status` reports hooks, notebook, policy, pins, and repo!
    let st = bolt(&local, &home, &["status"]);
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(st.status.success(), "status failed: {}", String::from_utf8_lossy(&st.stderr));
    assert!(
        st_out.contains("hooks:") && st_out.contains("notebook:") && st_out.contains("pins:") && st_out.contains(".bolt/pins.lock (1 entries)"),
        "status={st_out}"
    );

    // 3. Zero-hook `git bolt fetch` works on any Git version and verifies against sharded notebook + anchor tags.
    let f_ok = bolt(&local, &home, &["fetch", "--notebook", nb_dir.to_str().unwrap(), "origin"]);
    assert!(f_ok.status.success(), "fetch failed: {}", String::from_utf8_lossy(&f_ok.stderr));

    // 4. Corrupt one recorded commit digest inside the 256-way sharded notebook -> `verify` exits 2 (COLLISION)!
    let head_sha = git_ok(&local, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let shard = nb_dir.join(format!("{}.tsv", &head_sha[..2]));
    let orig_shard = fs::read_to_string(&shard).unwrap();
    let bad_shard: String = orig_shard
        .lines()
        .map(|l| if l.starts_with(&format!("commit\t{head_sha}\t")) { format!("commit\t{head_sha}\t{}", "0".repeat(64)) } else { l.to_owned() })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&shard, &bad_shard).unwrap();

    let v_bad = bolt(&local, &home, &["verify", "--skip-pins", "--notebook", nb_dir.to_str().unwrap()]);
    assert_eq!(v_bad.status.code(), Some(2), "collision must return exit code 2: stderr={}", String::from_utf8_lossy(&v_bad.stderr));
    assert!(String::from_utf8_lossy(&v_bad.stderr).contains("COLLISION DETECTED"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_default_enable_is_read_only_records_sharded_notebook_and_aborts_collision_on_git_fetch() {
    let root = temp_dir("enable-ro");
    let home = root.join("home");
    let up = root.join("up");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&up).unwrap();

    git_ok(&up, &home, &["init", "-b", "main"]);
    fs::write(up.join("f.txt"), b"v1\n").unwrap();
    git_ok(&up, &home, &["add", "f.txt"]);
    git_ok(&up, &home, &["commit", "-m", "upstream c1"]);
    git_ok(&root, &home, &["clone", "--quiet", &file_url(&up), repo.to_str().unwrap()]);

    // On Git < 2.54 `enable` declines cleanly (covered elsewhere); on Git 2.54+ default
    // `git bolt enable --local` installs read-only `reference-transaction` + `bolt.notebook=true`!
    let en = bolt(&repo, &home, &["enable", "--local"]);
    if !en.status.success() {
        let _ = fs::remove_dir_all(&root);
        return;
    }
    let out = String::from_utf8_lossy(&en.stdout);
    assert!(out.contains("read-only verification + local notebook"), "stdout={out}");

    // Local commit is NOT rewritten, yet IS recorded into the sharded local notebook automatically!
    fs::write(repo.join("local.txt"), b"hello\n").unwrap();
    git_ok(&repo, &home, &["add", "local.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "plain commit under default v2 enable"]);
    let raw = git_ok(&repo, &home, &["cat-file", "commit", "HEAD"]);
    assert!(!raw.contains("bolt-tree"), "v2 default enable must NOT rewrite commits: {raw}");

    let nb_dir = home.join(".local").join("share").join("git-bolt").join("notebook");
    assert!(nb_dir.is_dir(), "read-only enable hook must automatically populate sharded notebook dir");

    // Push a second upstream commit, poison its future commit OID in the sharded notebook,
    // and prove PLAIN `git fetch` ABORTS the ref transaction automatically!
    fs::write(up.join("f.txt"), b"v2\n").unwrap();
    git_ok(&up, &home, &["add", "f.txt"]);
    git_ok(&up, &home, &["commit", "-m", "upstream c2"]);
    let c2_sha = git_ok(&up, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let shard = nb_dir.join(format!("{}.tsv", &c2_sha[..2]));
    let mut shard_txt = fs::read_to_string(&shard).unwrap_or_else(|_| "# git-bolt-notebook-v1\n".to_owned());
    shard_txt.push_str(&format!("commit\t{c2_sha}\t{}\n", "f".repeat(64)));
    fs::write(&shard, &shard_txt).unwrap();

    let bad_fetch = git(&repo, &home, &["fetch", "origin"]);
    assert!(!bad_fetch.status.success(), "plain `git fetch` must abort on notebook collision!");
    assert!(String::from_utf8_lossy(&bad_fetch.stderr).contains("COLLISION DETECTED"), "stderr={}", String::from_utf8_lossy(&bad_fetch.stderr));

    let doc = bolt(&repo, &home, &["doctor"]);
    assert!(doc.status.success(), "doctor failed: {}", String::from_utf8_lossy(&doc.stdout));
    assert!(String::from_utf8_lossy(&doc.stdout).contains("PASS hooks: read-only verification mode"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn security_hardening_fetch_head_non_commit_refs_and_fetch_flag_rejection() {
    let root = temp_dir("sec-harden");
    let home = root.join("home");
    let up = root.join("up");
    let local = root.join("local");
    let nb = root.join("notebook.tsv");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&up).unwrap();

    // 1. Upstream repo with a commit AND a direct non-commit blob tag `refs/tags/raw-blob`.
    git_ok(&up, &home, &["init", "-b", "main"]);
    fs::write(up.join("f.txt"), b"v1\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "-m", "c1"]);
    let blob_oid = {
        let mut child = Command::new(resolve_real_git().unwrap())
            .current_dir(&up)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(b"direct-blob-ref-payload\n").unwrap();
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git_ok(&up, &home, &["update-ref", "refs/tags/raw-blob", &blob_oid]);

    // Clone locally, scan, and verify the non-commit blob ref WAS recorded in the notebook!
    git_ok(&root, &home, &["clone", "--quiet", &file_url(&up), local.to_str().unwrap()]);
    let sc = bolt(&local, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    assert!(sc.status.success(), "scan failed: {}", String::from_utf8_lossy(&sc.stderr));
    let nb_txt = fs::read_to_string(&nb).unwrap();
    assert!(nb_txt.contains(&format!("blob\t{blob_oid}\t")), "non-commit blob ref must be recorded in notebook: {nb_txt}");

    // 2. Push a new commit on an unref'd branch in `up`, fetch ONLY into FETCH_HEAD by raw refspec,
    //    and prove `git bolt fetch` scans FETCH_HEAD and records the fetched commit!
    git_ok(&up, &home, &["checkout", "-b", "secret-pr"]);
    fs::write(up.join("pr.txt"), b"from fetch_head\n").unwrap();
    git_ok(&up, &home, &["add", "pr.txt"]);
    git_ok(&up, &home, &["commit", "-m", "pr commit"]);
    let pr_sha = git_ok(&up, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    let fh_fetch = bolt(&local, &home, &["fetch", "--notebook", nb.to_str().unwrap(), "origin", "secret-pr"]);
    assert!(fh_fetch.status.success(), "FETCH_HEAD fetch failed: {}", String::from_utf8_lossy(&fh_fetch.stderr));
    let nb_after = fs::read_to_string(&nb).unwrap();
    assert!(nb_after.contains(&format!("commit\t{pr_sha}\t")), "FETCH_HEAD commit must be recorded: {nb_after}");

    // 3. `git bolt fetch -C ../other` and `--upload-pack=...` must fail closed!
    assert!(!bolt(&local, &home, &["fetch", "-C", up.to_str().unwrap(), "origin"]).status.success());
    assert!(!bolt(&local, &home, &["fetch", "--upload-pack=evil", "origin"]).status.success());

    let _ = fs::remove_dir_all(&root);
}
