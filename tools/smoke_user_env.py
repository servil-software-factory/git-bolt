#!/usr/bin/env python3
"""Clean-$HOME real-user end-to-end smoke suite for git-bolt.

Installs the compiled `git-bolt` binary into an isolated temporary bin/ on PATH,
creates a completely clean temporary $HOME (stripping inherited GIT_* variables),
runs `git bolt enable` once globally, and exercises real-user Git workflows:

  1. Global `git bolt enable` + `git init` + commits (SHA-1)
  2. `git clone` (normal) from a non-Git directory and from inside another repo (#75)
  3. `git clone --depth=1` (shallow) + strict `--no-shallow` rejection
  4. `git clone --recurse-submodules` + `--verify-submodules`
  5. `git fetch` + `git pull --ff-only`
  6. Fail-closed rejection of a tampered upstream `bolt-tree` header on clone/fetch
  7. `git rebase` (verifying `post-rewrite` re-stamping)
  8. `git worktree add` + commits inside linked worktree
  9. Digest-bound tag (`v1.0.0+blake3-<64-hex>`) acceptance and mismatched-pin rejection
 10. Native SHA-256 repo (`--object-format=sha256`): commit, clone from SHA-1 repo, rebase
 11. `git bolt disable` clean teardown
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def clean_env(home: Path, bin_dir: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") and k not in ("HOME", "XDG_CONFIG_HOME", "USERPROFILE")
    }
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = str(home / ".gitconfig")
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PATH"] = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
    return env


def run(cmd: list[str], cwd: Path, env: dict[str, str], check: bool = True, stdin_data: bytes | None = None) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=str(cwd), env=env, input=stdin_data, capture_output=True)
    if check and res.returncode != 0:
        out = res.stdout.decode("utf-8", errors="replace")
        err = res.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"command failed (exit {res.returncode}): {' '.join(cmd)}\ncwd: {cwd}\nstdout:\n{out}\nstderr:\n{err}")
    return res


def file_url(path: Path) -> str:
    return path.resolve().as_uri()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def resolve_binary(explicit: str | None) -> Path:
    exe_name = "git-bolt.exe" if os.name == "nt" else "git-bolt"
    if explicit:
        p = Path(explicit)
        require(p.is_file(), f"git-bolt binary not found at {p}")
        return p
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
    res = subprocess.run(["cargo", "build", "--locked", "--bin", "git-bolt"], cwd=str(ROOT))
    require(res.returncode == 0, f"cargo build failed with exit {res.returncode}")
    cand = target_dir / "debug" / exe_name
    require(cand.is_file(), f"expected built binary at {cand}")
    return cand


def ensure_git_native_hooks(cwd: Path, env: dict[str, str]) -> None:
    ver = run(["git", "--version"], cwd, env).stdout.decode("utf-8", errors="replace").strip()
    r = run(["git", "hook", "list", "-h"], cwd, env, check=False)
    txt = (r.stdout + r.stderr).decode("utf-8", errors="replace")
    if "git hook list" not in txt:
        raise RuntimeError(f"clean-$HOME smoke suite requires Git 2.54+ native config hooks (`git hook list`), got: {ver}")
    print(f"Using {ver} (native config hooks supported)")


def write_and_commit(repo: Path, env: dict[str, str], filename: str, content: str, msg: str) -> None:
    (repo / filename).write_text(content, encoding="utf-8")
    run(["git", "add", filename], repo, env)
    run(["git", "commit", "-m", msg], repo, env)


def run_smoke(bin_path: Path) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="git-bolt-user-smoke-"))
    try:
        home = tmp / "home"
        bin_dir = tmp / "bin"
        non_repo = tmp / "non-repo"
        home.mkdir()
        bin_dir.mkdir()
        non_repo.mkdir()

        exe_name = "git-bolt.exe" if os.name == "nt" else "git-bolt"
        installed = bin_dir / exe_name
        shutil.copy2(bin_path, installed)
        if os.name != "nt":
            installed.chmod(0o755)

        env = clean_env(home, bin_dir)
        ensure_git_native_hooks(tmp, env)

        # Standard user identity in clean $HOME/.gitconfig.
        run(["git", "config", "--global", "user.name", "Smoke User"], non_repo, env)
        run(["git", "config", "--global", "user.email", "smoke@example.invalid"], non_repo, env)
        run(["git", "config", "--global", "init.defaultBranch", "main"], non_repo, env)

        # 1. Global enable + plain SHA-1 commits.
        run(["git", "bolt", "enable", "--stamp-commits"], non_repo, env)
        hooks_path = run(["git", "config", "--global", "--get", "core.hooksPath"], non_repo, env, check=False)
        require(hooks_path.returncode != 0, "git bolt enable must not touch core.hooksPath")

        upstream = tmp / "upstream"
        upstream.mkdir()
        run(["git", "init", "-b", "main"], upstream, env)
        write_and_commit(upstream, env, "a.txt", "hello world\n", "initial commit")
        write_and_commit(upstream, env, "b.txt", "second file\n", "second commit")
        raw_head = run(["git", "cat-file", "-p", "HEAD"], upstream, env).stdout.decode("utf-8", errors="replace")
        require("\nbolt-tree " in raw_head and "\nbolt-parent " in raw_head, f"missing bolt headers:\n{raw_head}")
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], upstream, env)
        run(["git", "bolt", "fsck", "--no-shallow"], upstream, env)
        print("  [1/11] global enable + SHA-1 commits: OK")

        # 2. Normal `git clone` from non-Git dir AND from inside another Git repo (#75).
        other_repo = tmp / "other-repo"
        other_repo.mkdir()
        run(["git", "init", "-b", "main"], other_repo, env)
        write_and_commit(other_repo, env, "other.txt", "unrelated\n", "unrelated commit")

        clone_non_repo = tmp / "clone-from-non-repo"
        run(["git", "clone", file_url(upstream), str(clone_non_repo)], non_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone_non_repo, env)

        clone_from_other = tmp / "clone-from-other-repo"
        run(["git", "clone", file_url(upstream), str(clone_from_other)], other_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone_from_other, env)
        print("  [2/11] global git clone (non-repo & inside another repo): OK")

        # 3. Shallow `git clone --depth=1` + strict `--no-shallow` rejection.
        clone_shallow = tmp / "clone-shallow"
        run(["git", "clone", "--depth=1", file_url(upstream), str(clone_shallow)], non_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict"], clone_shallow, env)
        strict_shallow = run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone_shallow, env, check=False)
        require(strict_shallow.returncode != 0, "expected --no-shallow to fail closed on shallow clone")
        print("  [3/11] shallow clone + --no-shallow rejection: OK")

        # 4. Submodule `git clone --recurse-submodules` + `--verify-submodules`.
        sub_up = tmp / "sub-upstream"
        sub_up.mkdir()
        run(["git", "init", "-b", "main"], sub_up, env)
        write_and_commit(sub_up, env, "lib.txt", "sub content\n", "sub initial")
        run(["git", "-c", "protocol.file.allow=always", "submodule", "add", file_url(sub_up), "deps/sub"], upstream, env)
        run(["git", "commit", "-m", "add carrying submodule"], upstream, env)
        clone_sub = tmp / "clone-sub"
        run(["git", "-c", "protocol.file.allow=always", "clone", "--recurse-submodules", file_url(upstream), str(clone_sub)], non_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow", "--verify-submodules"], clone_sub, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone_sub / "deps" / "sub", env)
        print("  [4/11] clone --recurse-submodules + --verify-submodules: OK")

        # 5. `git fetch` + `git pull --ff-only`.
        write_and_commit(upstream, env, "c.txt", "third file\n", "third commit")
        run(["git", "fetch", "origin"], clone_non_repo, env)
        run(["git", "pull", "--ff-only", "origin", "main"], clone_non_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone_non_repo, env)
        print("  [5/11] git fetch + pull --ff-only: OK")

        # 6. Fail-closed rejection of tampered upstream `bolt-tree` header on BOTH clone and fetch.
        bad_up = tmp / "tampered-upstream"
        bad_up.mkdir()
        run(["git", "init", "-b", "main"], bad_up, env)
        blob = run(["git", "hash-object", "-w", "--stdin"], bad_up, env, stdin_data=b"tampered\n").stdout.decode().strip()
        run(["git", "update-index", "--add", "--cacheinfo", f"100644,{blob},evil.txt"], bad_up, env)
        tree = run(["git", "write-tree"], bad_up, env).stdout.decode().strip()
        forged_commit = (
            f"tree {tree}\n"
            "author Evil <evil@example.invalid> 1700000000 +0000\n"
            "committer Evil <evil@example.invalid> 1700000000 +0000\n"
            f"bolt-tree blake3 {tree} " + ("0" * 64) + "\n"
            "\n"
            "forged commit\n"
        ).encode("utf-8")
        bad_oid = run(["git", "hash-object", "-t", "commit", "-w", "--stdin"], bad_up, env, stdin_data=forged_commit).stdout.decode().strip()
        (bad_up / ".git" / "refs" / "heads" / "main").write_text(bad_oid + "\n", encoding="utf-8")

        bad_clone = tmp / "clone-tampered"
        bad_res = run(["git", "clone", file_url(bad_up), str(bad_clone)], non_repo, env, check=False)
        bad_clone_err = bad_res.stderr.decode("utf-8", errors="replace")
        require(bad_res.returncode != 0 and "bolt-tree mismatch" in bad_clone_err, f"global hook MUST reject tampered clone with bolt-tree mismatch, got:\n{bad_clone_err}")

        # Also verify `git fetch` of a forged ref into an existing clone fails closed without creating the ref.
        bad_fetch = run(["git", "fetch", file_url(bad_up), "refs/heads/main:refs/remotes/tampered/main"], clone_non_repo, env, check=False)
        bad_fetch_err = bad_fetch.stderr.decode("utf-8", errors="replace")
        require(bad_fetch.returncode != 0 and "bolt-tree mismatch" in bad_fetch_err, f"global hook MUST reject tampered fetch with bolt-tree mismatch, got:\n{bad_fetch_err}")
        ref_check = run(["git", "show-ref", "--verify", "refs/remotes/tampered/main"], clone_non_repo, env, check=False)
        require(ref_check.returncode != 0, "rejected tampered fetch MUST NOT create destination ref")
        print("  [6/11] tampered upstream clone & fetch rejected (fail-closed): OK")

        # 7. `git rebase` re-stamping via `post-rewrite`.
        run(["git", "checkout", "-b", "feature", "HEAD~2"], clone_non_repo, env)
        write_and_commit(clone_non_repo, env, "feat.txt", "feature work\n", "feature commit")
        run(["git", "rebase", "main"], clone_non_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone_non_repo, env)
        run(["git", "checkout", "main"], clone_non_repo, env)
        print("  [7/11] git rebase post-rewrite re-stamping: OK")

        # 8. `git worktree add` + commits inside linked worktree.
        wt = tmp / "linked-worktree"
        run(["git", "worktree", "add", "-b", "wt-branch", str(wt), "main"], clone_non_repo, env)
        write_and_commit(wt, env, "wt.txt", "worktree edit\n", "worktree commit")
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], wt, env)
        run(["git", "bolt", "fsck", "--no-shallow"], clone_non_repo, env)
        print("  [8/11] git worktree add + commit + fsck: OK")

        # 9. Native `git bolt tag` + digest-bound tag acceptance & mismatched-pin rejection.
        tip_b3 = run(["git", "bolt", "id", "HEAD"], upstream, env).stdout.decode().strip()
        require(len(tip_b3) == 64, f"expected 64-hex BLAKE3 id, got {tip_b3!r}")
        fmt_tag = run(["git", "bolt", "tag", "v1.0.0", "--format"], upstream, env).stdout.decode().strip()
        good_tag = f"v1.0.0+blake3-{tip_b3}"
        require(fmt_tag == good_tag, f"expected formatted tag {good_tag!r}, got {fmt_tag!r}")
        created_tag = run(["git", "bolt", "tag", "v1.0.0", "--unsigned", "--digest-name", "-m", "Release v1.0.0"], upstream, env).stdout.decode().strip()
        require(created_tag == good_tag, f"expected created tag {good_tag!r}, got {created_tag!r}")
        run(["git", "bolt", "verify", "tag", good_tag, "--allow-unsigned"], upstream, env)
        run(["git", "bolt", "tag", "--verify-all"], upstream, env)
        run(["git", "fetch", "--tags", "origin"], clone_non_repo, env)
        run(["git", "bolt", "verify", good_tag, "--strict", "--no-shallow"], clone_non_repo, env)
        run(["git", "bolt", "verify", "tag", good_tag, "--allow-unsigned"], clone_non_repo, env)

        wrong_b3 = ("f" if tip_b3[0] != "f" else "0") + tip_b3[1:]
        bad_tag = f"v1.0.1+blake3-{wrong_b3}"
        bad_tag_res = run(["git", "tag", bad_tag, "HEAD"], upstream, env, check=False)
        bad_tag_err = bad_tag_res.stderr.decode("utf-8", errors="replace")
        require(
            bad_tag_res.returncode != 0 and "BLAKE3 digest mismatch" in bad_tag_err,
            f"global hook MUST reject mismatched digest-bound tag with mismatch diagnostic, got:\n{bad_tag_err}",
        )
        print("  [9/11] native git bolt tag accepted & mismatched pin rejected: OK")

        # 10. Native SHA-256 repository: commit, clone from SHA-1 repo, rebase.
        up256 = tmp / "upstream-sha256"
        up256.mkdir()
        run(["git", "init", "--object-format=sha256", "-b", "main"], up256, env)
        write_and_commit(up256, env, "s1.txt", "sha256 one\n", "sha256 first")
        write_and_commit(up256, env, "s2.txt", "sha256 two\n", "sha256 second")
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], up256, env)

        clone256 = tmp / "clone-sha256-from-sha1"
        run(["git", "clone", file_url(up256), str(clone256)], other_repo, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone256, env)
        run(["git", "checkout", "-b", "feat256", "HEAD~1"], clone256, env)
        write_and_commit(clone256, env, "sfeat.txt", "sha256 feat\n", "sha256 feature")
        run(["git", "rebase", "main"], clone256, env)
        run(["git", "bolt", "verify", "HEAD", "--strict", "--no-shallow"], clone256, env)
        run(["git", "bolt", "fsck", "--no-shallow"], clone256, env)
        print("  [10/11] native SHA-256 commit, cross-format clone, rebase, fsck: OK")

        # 11. Global disable clean teardown.
        run(["git", "bolt", "disable"], non_repo, env)
        left = run(["git", "config", "--global", "--get-regexp", r"^hook\.bolt-"], non_repo, env, check=False)
        require(left.returncode != 0, f"hook.bolt-* entries remained after disable:\n{left.stdout.decode()}")
        print("  [11/11] global disable clean teardown: OK")

        # v2 zero-mutation workflow (zero write hooks!).
        v2_up = tmp / "v2-upstream"
        v2_up.mkdir()
        run(["git", "init", "-b", "main"], v2_up, env)
        write_and_commit(v2_up, env, "app.txt", "plain v2 content\n", "plain v2 commit")
        plain_sha = run(["git", "rev-parse", "HEAD"], v2_up, env).stdout.decode().strip()

        has_ssh = shutil.which("ssh-keygen") is not None
        allowed_signers_txt = ""
        if has_ssh:
            key = tmp / "v2_ed25519"
            run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key)], tmp, env)
            pub_txt = (tmp / "v2_ed25519.pub").read_text(encoding="utf-8").strip()
            allowed_signers_txt = f"smoke@example.invalid {pub_txt}\n"
            allowed_signers = tmp / "v2-allowed-signers"
            allowed_signers.write_text(allowed_signers_txt, encoding="utf-8")
            run(["git", "config", "--global", "gpg.format", "ssh"], non_repo, env)
            run(["git", "config", "--global", "gpg.ssh.allowedSignersFile", str(allowed_signers)], non_repo, env)
            run(["git", "config", "user.signingkey", str(key)], v2_up, env)
            run(["git", "bolt", "tag", "v2.0.0", "-m", "Release v2.0.0"], v2_up, env)
            run(["git", "bolt", "verify", "tag", "v2.0.0"], v2_up, env)
        else:
            run(["git", "bolt", "tag", "--unsigned", "v2.0.0", "-m", "Release v2.0.0"], v2_up, env)
            run(["git", "bolt", "verify", "tag", "v2.0.0", "--allow-unsigned"], v2_up, env)

        # Clone into clean consumer repo; test scan, fetch, verify, lock, status without mutating commits.
        v2_local = tmp / "v2-local"
        run(["git", "clone", file_url(v2_up), str(v2_local)], non_repo, env)
        nb_dir = tmp / "v2-notebook"
        run(["git", "bolt", "scan", "--notebook", str(nb_dir)], v2_local, env)
        shard = nb_dir / f"{plain_sha[:2]}.tsv"
        require(shard.is_file() and plain_sha in shard.read_text(encoding="utf-8"), "v2 scan must record plain commit in sharded notebook")

        write_and_commit(v2_up, env, "app2.txt", "second plain\n", "plain v2 second")
        run(["git", "bolt", "fetch", "--notebook", str(nb_dir), "origin"], v2_local, env)
        run(["git", "bolt", "verify", "--notebook", str(nb_dir), "--skip-pins"], v2_local, env)
        st = run(["git", "bolt", "status"], v2_local, env).stdout.decode("utf-8", errors="replace")
        require("hooks:" in st and "notebook:" in st, f"unexpected status output:\n{st}")

        if has_ssh:
            wf_dir = v2_local / ".github" / "workflows"
            wf_dir.mkdir(parents=True, exist_ok=True)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  ci:\n    uses: org/v2-up/.github/workflows/ci.yml@{plain_sha} # v2.0.0\n",
                encoding="utf-8",
            )
            bolt_dir = v2_local / ".bolt"
            bolt_dir.mkdir(parents=True, exist_ok=True)
            (bolt_dir / "policy").write_text(
                "# git-bolt-policy-v2\nunlisted = error\nsigned-tag org/v2-up\n",
                encoding="utf-8",
            )
            run(["git", "bolt", "verify", "pins", "--map", f"org/v2-up={file_url(v2_up)}"], v2_local, env)

        # Default `git bolt enable` is read-only (`reference-transaction` + sharded notebook) and NEVER rewrites commits.
        run(["git", "bolt", "enable"], non_repo, env)
        write_and_commit(v2_local, env, "ro.txt", "read-only enable\n", "plain under default enable")
        ro_raw = run(["git", "cat-file", "-p", "HEAD"], v2_local, env).stdout.decode("utf-8", errors="replace")
        require("\nbolt-tree " not in ro_raw, f"default v2 enable must not stamp commits:\n{ro_raw}")
        run(["git", "bolt", "disable"], non_repo, env)
        print("  [v2] zero-mutation workflow (scan/tag/verify/pins/fetch/status/ro-enable): OK")

        print("PASS: all clean-$HOME real-user smoke scenarios succeeded.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Clean-$HOME real-user smoke suite for git-bolt")
    ap.add_argument("--bin", dest="binary", help="Path to compiled git-bolt executable")
    args = ap.parse_args()
    bin_path = resolve_binary(args.binary)
    run_smoke(bin_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
