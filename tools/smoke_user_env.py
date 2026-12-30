#!/usr/bin/env python3
"""What a user does with git-bolt, with the finished program, real Git and a new home directory.

    python3 tools/smoke_user_env.py [--bin PATH]

The tests in tests/ look at one thing each. Here the hooks are on for all repositories, and one thing comes
after the other, as in the life of a user. Without --bin, the program is built first.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = "git-bolt.exe" if os.name == "nt" else "git-bolt"
STATED = "A STATED DIGEST AND THESE BYTES DISAGREE"


def require(condition, what):
    if not condition:
        sys.exit(f"FAIL: {what}")


class Session:
    """A home directory with git-bolt in PATH, and repositories beside it, which are named by their directories."""

    def __init__(self, top, program):
        self.top = top
        for name in "home", "bin", "nowhere":
            (top / name).mkdir()
        shutil.copy2(program, top / "bin" / PROGRAM)
        home = {"HOME": top / "home", "USERPROFILE": top / "home", "GIT_CONFIG_GLOBAL": top / "home" / ".gitconfig"}
        kept = {name: value for name, value in os.environ.items() if not name.startswith("GIT_") and not name.startswith("XDG_")}
        path = os.pathsep.join([str(top / "bin"), os.environ.get("PATH", "")])
        self.env = {**kept, **{name: str(value) for name, value in home.items()}, "PATH": path, "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}

    def run(self, where, *command, stdin=""):
        # In bytes: as text, Python would send `\r\n` to Git on Windows.
        done = subprocess.run(command, cwd=self.top / where, env=self.env, input=stdin.encode(), capture_output=True)
        out, err = (raw.decode("utf-8", "replace").replace("\r\n", "\n") for raw in (done.stdout, done.stderr))
        return subprocess.CompletedProcess(command, done.returncode, out, err)

    def git(self, where, *args, stdin=""):
        """A Git command that has to succeed. Returns what it prints."""
        done = self.run(where, "git", *args, stdin=stdin)
        require(done.returncode == 0, f"git {' '.join(args)} in {where} (exit code {done.returncode})\n{done.stdout}{done.stderr}")
        return done.stdout.strip()

    def fails(self, where, *args):
        """One that has to fail. Returns what it says about that."""
        done = self.run(where, "git", *args)
        require(done.returncode != 0, f"git {' '.join(args)} in {where} should have failed\n{done.stdout}{done.stderr}")
        return done.stderr

    def init(self, name, *options):
        self.git(".", "init", "-q", "-b", "main", *options, name)

    def commit(self, where, file, message):
        (self.top / where / file).write_text(f"{message}\n", encoding="utf-8")
        self.git(where, "add", file)
        self.git(where, "commit", "-q", "-m", message)

    def url(self, name):
        return (self.top / name).as_uri()

    def is_stamped(self, where, rev="HEAD"):
        self.git(where, "bolt", "check", rev, "--strict", "--no-shallow")


def with_stamps(s):
    s.git("nowhere", "bolt", "enable", "--global", "--stamp-commits")
    require(s.run("nowhere", "git", "config", "--global", "core.hooksPath").returncode == 1, "`git bolt enable` leaves core.hooksPath alone")
    s.git("nowhere", "bolt", "doctor")
    s.init("upstream")
    s.commit("upstream", "a.txt", "first")
    s.commit("upstream", "b.txt", "second")
    raw = s.git("upstream", "cat-file", "commit", "HEAD")
    require("\nbolt-links b31 sha1 t=" in raw and " p=" in raw, f"a new commit has a stamp:\n{raw}")
    s.is_stamped("upstream")
    s.git("upstream", "bolt", "verify", "--no-shallow")
    print("  the hooks are on, and new commits get a stamp")

    # Git runs the hooks of a clone from the directory in which the user is, which can be another repository.
    s.init("other")
    s.commit("other", "x.txt", "something else")
    for start, clone in ("nowhere", "clone"), ("other", "clone-from-other"):
        s.git(start, "clone", "-q", s.url("upstream"), str(s.top / clone))
        s.is_stamped(clone)
    s.git("nowhere", "clone", "-q", "--depth=1", s.url("upstream"), str(s.top / "shallow"))
    report = json.loads(s.git("shallow", "bolt", "check", "--json"))
    require((report["digest"], report["stamp"]) == (None, "partial"), f"a shallow clone has no digest of a commit: {report}")
    s.fails("shallow", "bolt", "check", "--strict")
    s.fails("shallow", "bolt", "verify", "--no-shallow")
    print("  clones, whole and shallow")

    s.init("library")
    s.commit("library", "lib.txt", "library")
    local = "-c", "protocol.file.allow=always"
    s.git("upstream", *local, "submodule", "--quiet", "add", s.url("library"), "deps/library")
    s.git("upstream", "commit", "-q", "-m", "a submodule")
    s.git("nowhere", *local, "clone", "-q", "--recurse-submodules", s.url("upstream"), str(s.top / "clone-with-library"))
    s.is_stamped("clone-with-library")
    s.is_stamped("clone-with-library/deps/library")
    s.commit("upstream", "c.txt", "third")
    s.git("clone", "fetch", "-q", "origin")
    s.git("clone", "pull", "-q", "--ff-only", "origin", "main")
    s.is_stamped("clone")
    print("  a submodule, fetch and pull")

    # A commit whose stamp gives a wrong digest for its files, written past the hooks.
    s.init("forged")
    blob = s.git("forged", "hash-object", "-w", "--stdin", stdin="forged\n")
    s.git("forged", "update-index", "--add", "--cacheinfo", f"100644,{blob},file")
    tree, who = s.git("forged", "write-tree"), "M <m@example.org> 1797900000 +0000"
    commit = f"tree {tree}\nauthor {who}\ncommitter {who}\nbolt-links b31 sha1 t={tree}:{'0' * 51}1\n\nforged\n"
    forged = s.git("forged", "hash-object", "-w", "-t", "commit", "--stdin", stdin=commit)
    (s.top / "forged/.git/refs/heads/main").write_text(forged + "\n", encoding="utf-8")
    said = s.fails("nowhere", "clone", s.url("forged"), str(s.top / "clone-of-forged"))
    require(STATED in said, f"a clone of it is refused:\n{said}")
    require(len(list((s.top / "clone-of-forged.bolt-evidence").iterdir())) == 2, "copies of the commit and of its directory are kept")
    said = s.fails("clone", "fetch", s.url("forged"), "main:refs/remotes/forged/main")
    require(STATED in said, f"a fetch of it is refused:\n{said}")
    s.fails("clone", "show-ref", "--verify", "refs/remotes/forged/main")
    # Git has written it into FETCH_HEAD all the same, where it stays until the next fetch.
    said = s.fails("clone", "bolt", "verify")
    require("ref refs/heads/main in FETCH_HEAD: " in said and STATED in said, f"`git bolt verify` says that too:\n{said}")
    s.git("clone", "fetch", "-q", "origin")
    print("  a wrong stamp is refused by clone and fetch, and copies are kept")

    s.git("clone", "switch", "-q", "-c", "feature", "HEAD~2")
    s.commit("clone", "feature.txt", "feature")
    s.commit("clone", "more.txt", "more of it")
    s.git("clone", "rebase", "-q", "main")
    s.is_stamped("clone", "HEAD^")
    s.is_stamped("clone")
    s.git("clone", "worktree", "add", "-q", "-b", "beside", str(s.top / "worktree"), "main")
    s.commit("worktree", "beside.txt", "in a worktree")
    s.is_stamped("worktree")
    s.git("clone", "bolt", "verify", "--no-shallow")
    print("  rebase and a worktree")

    digest = s.git("upstream", "bolt", "id")
    require(len(digest) == 52 and digest[-1] in "1h", f"a digest: {digest}")
    name = s.git("upstream", "bolt", "tag", "v1.0.0", "--digest-name", "--unsigned", "-m", "Version 1")
    require(name == f"v1.0.0+b3-{digest}" == s.git("upstream", "bolt", "tag", "v1.0.0", "--format"), f"the name of the tag: {name}")
    s.git("clone", "fetch", "-q", "--tags", "origin")
    s.git("clone", "bolt", "verify", "tag", name, "--no-verify-sig", "--strict", "--no-shallow")
    said = s.fails("upstream", "tag", f"v1.0.1+b3-{'z' if digest[0] == '0' else '0'}{digest[1:]}")
    require(STATED in said, f"a tag with a wrong digest in its name is refused:\n{said}")
    print("  a tag with the digest in its name")

    s.init("upstream256", "--object-format=sha256")
    s.commit("upstream256", "a.txt", "first")
    s.commit("upstream256", "b.txt", "second")
    s.git("other", "clone", "-q", s.url("upstream256"), str(s.top / "clone256"))
    s.git("clone256", "switch", "-q", "-c", "feature", "HEAD~1")
    s.commit("clone256", "feature.txt", "feature")
    s.git("clone256", "rebase", "-q", "main")
    s.is_stamped("clone256")
    s.git("clone256", "bolt", "verify", "--no-shallow")
    print("  a repository with SHA-256 IDs")

    s.git("nowhere", "bolt", "disable")
    left = s.run("nowhere", "git", "config", "--global", "--get-regexp", r"^hook\.bolt-").stdout
    require(left == "", f"`git bolt disable` leaves nothing in the configuration:\n{left}")
    print("  the hooks are off again")


def without_stamps(s):
    """What most people do: their commits stay as Git makes them."""
    s.init("project")
    s.commit("project", "app.txt", "first")
    first = s.git("project", "rev-parse", "HEAD")
    if shutil.which("ssh-keygen"):
        key = s.top / "key"
        made = s.run(".", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        require(made.returncode == 0, made.stderr)
        (s.top / "signers").write_text(f"smoke@example.org {key.with_suffix('.pub').read_text(encoding='utf-8')}", encoding="utf-8")
        for name, value in {"gpg.format": "ssh", "gpg.ssh.allowedSignersFile": s.top / "signers", "user.signingkey": key}.items():
            s.git("nowhere", "config", "--global", name, str(value))
        s.git("project", "bolt", "tag", "v1.0.0", "-m", "Version 1")
        s.git("project", "bolt", "verify", "tag", "v1.0.0")
    else:
        s.git("project", "bolt", "tag", "v1.0.0", "--unsigned")

    s.git("nowhere", "clone", "-q", s.url("project"), str(s.top / "mine"))
    s.git("mine", "bolt", "verify")
    log = s.top / "mine/.git/bolt-notebook/log"
    require(bytes.fromhex(first) in log.read_bytes(), "`git bolt verify` records the commit in the Notebook of the repository")
    s.commit("project", "more.txt", "second")
    said = s.git("mine", "bolt", "fetch", "origin")
    require("git-bolt fetch: OK" in said, said)
    require("notebook:" in s.git("mine", "bolt", "status"), "`git bolt status` names the Notebook")
    print("  without stamps: a tag, verify and fetch")

    (s.top / "mine/.github/workflows").mkdir(parents=True)
    (s.top / "mine/.github/workflows/ci.yml").write_text(f"jobs:\n  ci:\n    steps:\n      - uses: acme/project@{first} # v1.0.0\n", encoding="utf-8")
    remote = "--map", f"acme/project={s.url('project')}"
    s.fails("mine", "bolt", "verify", "pins", *remote)
    s.git("mine", "bolt", "lock", *remote)
    s.git("mine", "bolt", "verify", "pins", *remote)
    if shutil.which("ssh-keygen"):
        (s.top / "mine/.bolt/policy").write_text("# git-bolt-policy-v3\nsigned-tag https://github.com/acme/project\n", encoding="utf-8")
        s.git("mine", "bolt", "verify", "pins", *remote)
    print("  actions: a lockfile and a policy")

    s.git("nowhere", "bolt", "enable")
    s.commit("mine", "mine.txt", "with the hooks that only verify")
    raw = s.git("mine", "cat-file", "commit", "HEAD")
    require("bolt-" not in raw, f"`git bolt enable` does not change commits:\n{raw}")
    s.git("nowhere", "bolt", "disable")
    print("  the hooks that only verify")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", type=Path)
    program = parser.parse_args().bin
    if program is None:
        # Where Cargo puts it depends on its settings.
        command = ["cargo", "build", "--locked", "--bin", "git-bolt", "--message-format=json-render-diagnostics"]
        messages = subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout.splitlines()
        [program] = [message["executable"] for message in map(json.loads, messages) if message.get("executable")]
    with tempfile.TemporaryDirectory(prefix="git-bolt-smoke-", ignore_cleanup_errors=True) as top:
        s = Session(Path(top).resolve(), program)
        for name, value in {"user.name": "Smoke User", "user.email": "smoke@example.org"}.items():
            s.git("nowhere", "config", "--global", name, value)
        with_stamps(s)
        without_stamps(s)
    print("Everything a user does here works.")


if __name__ == "__main__":
    main()
