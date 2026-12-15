#!/usr/bin/env python3
"""Compare two installed git-bolt binaries on real Git commands (POSIX, Git 2.56+).

    python3 tools/bench_hooks.py /path/to/previous/git-bolt target/release/git-bolt

Prints JSON lines. Use a quiet machine. No timing assertion runs in CI.
Each binary gets its own fresh HOME, repository, hooks and Notebook.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def emit(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def history(n):
    # After 500 commits the tree stops changing. Vary the ancestry, not the
    # amount of unique file data, to isolate the cost of revisiting history.
    chunks = [b"blob\nmark :1\ndata 1\nx\n"]
    for i in range(n):
        chunks.append((f"commit refs/heads/main\ncommitter t <t@t.invalid> {1700000000+i} +0000\n"
                       f"data 3\nc{i%10}\nM 100644 :1 f{i%500}.txt\n\n").encode())
    return b"".join(chunks)


class Fixture:
    def __init__(self, home, git, exe, n, stream):
        self.exe = exe
        self.repo = home / "repo"
        self.repo.mkdir(parents=True)
        self.book = home / ".local/share/git-bolt/notebook"
        (home / "empty").mkdir()
        self.env = dict(HOME=str(home), GIT_CONFIG_NOSYSTEM="1", GIT_TEMPLATE_DIR=str(home / "empty"),
                        PATH=os.pathsep.join([str(git.parent), os.defpath]), GIT_BOLT_REAL_GIT=str(git),
                        LC_ALL="C", GIT_AUTHOR_NAME="t", GIT_COMMITTER_NAME="t",
                        GIT_AUTHOR_EMAIL="t@t.invalid", GIT_COMMITTER_EMAIL="t@t.invalid",
                        GIT_AUTHOR_DATE="1700123456 +0000", GIT_COMMITTER_DATE="1700123456 +0000")
        self.run(git, "init", "-q", "-b", "main", "--object-format=sha1")
        self.run(git, "config", "gc.auto", "0")
        self.run(git, "fast-import", "--quiet", stdin=stream)
        self.run(git, "reset", "-q", "--hard")
        if int(self.run(git, "rev-list", "--count", "HEAD")) != n:
            raise RuntimeError("wrong fixture size")
        self.tip = self.run(git, "rev-parse", "HEAD")
        self.run(exe, "enable", "--local")
        cold = self.elapsed(git, "branch", "warm")
        self.run(git, "commit", "-q", "--allow-empty", "-m", "warm")
        self.reset(git)
        emit(n=n, binary=home.name, cold_branch_ns=cold)

    def run(self, *args, stdin=None, **extra):
        p = subprocess.run(args, cwd=self.repo, env=self.env | extra, input=stdin, capture_output=True, timeout=180)
        if p.returncode:
            raise RuntimeError(f"{args}: exit {p.returncode}: {p.stderr[-1000:]!r}")
        return p.stdout.decode().strip()

    def elapsed(self, *args):
        start = time.perf_counter_ns()
        self.run(*args)
        return time.perf_counter_ns() - start

    def reset(self, git):
        # The timed commits are empty; no index or worktree reset is needed.
        self.run(git, "update-ref", "refs/heads/main", self.tip, GIT_BOLT_SKIP_HOOK="1")

    def notebook(self):
        shards = sorted(self.book.glob("*.tsv"))
        if not shards:
            raise RuntimeError("missing Notebook; check Git version and hooks")
        digest = hashlib.sha256()
        for path in shards:
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
        return digest.hexdigest()


def compare(git, binaries, n, tmp):
    stream = history(n)
    runs = {k: Fixture(tmp / k, git, exe, n, stream) for k, exe in binaries.items()}
    before, after = runs.values()

    def equivalent():
        results = [(r.run(git, "rev-parse", "HEAD"), r.run(r.exe, "id", "HEAD"), r.notebook()) for r in runs.values()]
        if results[0] != results[1]:
            raise RuntimeError(f"Git, BLAKE3 or Notebook mismatch: {results}")
        emit(n=n, git=results[0][0], blake3=results[0][1], notebook_sha256=results[0][2])

    equivalent()
    for op in ("branch", "empty_commit"):
        samples = {name: [] for name in runs}
        for i in range(5):
            msg = f"trial-{i}"
            args = ("branch", msg) if op == "branch" else ("commit", "-q", "--allow-empty", "-m", msg)
            for name in (reversed(runs) if i % 2 else runs):
                r = runs[name]
                samples[name].append(r.elapsed(git, *args))
                if op == "empty_commit":
                    r.reset(git)
        emit(n=n, operation=op, ns=samples, median_ns={k: statistics.median(v) for k, v in samples.items()})
    equivalent()
    for name, r in runs.items():
        emit(n=n, binary=name, verify_ns=r.elapsed(r.exe, "verify", "--read-only"))
    path = after.repo / ".git/bolt-frontier"
    if not (path / "manifest").is_file():
        raise RuntimeError("no candidate checkpoint: unsuitable fixture or filesystem")
    emit(n=n, checkpoint_bytes={p.name: p.stat().st_size for p in path.iterdir()})

    if n == 20000:
        # No resets or repacks in this series. Time Git commit, not Git add.
        series = []
        for i in range(100):
            if i % 2:
                (after.repo / "f7.txt").write_text(f"edit {i}")
                after.run(git, "add", "f7.txt")
            series.append(after.elapsed(git, "commit", "-q", "--allow-empty", "-m", f"series {i}"))
        after.run(after.exe, "verify", "--read-only")
        # Give the independent walk the same initial TSVs, including the
        # earlier (now unreachable) reset trials. Check the entire final set.
        after.run(before.exe, "verify", GIT_BOLT_NOTEBOOK=str(before.book), GIT_BOLT_NO_CACHE="1")
        if after.notebook() != before.notebook():
            raise RuntimeError("Notebook after consecutive updates differs from raw walk")
        emit(n=n, alternating_empty_edit_ns=series, final_notebook_sha256=after.notebook())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--git", default="git")
    parser.add_argument("--sizes", type=int, nargs="+", default=[1000, 5000, 20000, 60000])
    args = parser.parse_args()
    if os.name != "posix" or not shutil.which(args.git) or min(args.sizes) < 1:
        parser.error("requires POSIX, Git 2.56+ and positive sizes")
    git = Path(shutil.which(args.git)).resolve(strict=True)
    binaries = {k: v.resolve(strict=True) for k, v in [("baseline", args.baseline), ("candidate", args.candidate)]}
    for name, exe in {"git": git, **binaries}.items():
        emit(binary=name, sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
             version=subprocess.check_output([exe, "--version"], text=True).strip())
    for n in args.sizes:
        with tempfile.TemporaryDirectory(prefix="bolt-hooks-") as tmp:
            compare(git, binaries, n, Path(tmp))


if __name__ == "__main__":
    main()
