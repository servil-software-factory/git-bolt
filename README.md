# git-bolt

**git-bolt** is a transparent overlay that stamps every commit you create with a 256-bit BLAKE3 hash of its full tree and prior history. It does this via native Git hooks, so stock Git and your collaborators keep working exactly as before.

- **SHA-1 is broken.** It is still Git's default object format for new repositories.
- **Migrating to SHA-256** makes repos safer. It is something that requires planning and careful implementation, and `git-bolt` works alongside it before, during, and after the transition.
- **git-bolt was built to help** make your repository safer with a fast and easy implementation.

## Quickstart with git-bolt

**Step 1.** Check environment (Git and Rust)

```sh
git --version
# must be ≥ 2.56

rustc --version
# must be stable (edition 2024)
```

**Step 2.** Install **git-bolt**

```sh
# install from crates.io
cargo install git-bolt --locked

# check installation
git bolt --version
```

**Step 3.** Enable git-bolt on your machine

```sh
git bolt enable
# machine-wide by default (--local scopes to one repo); prints nothing on success
```

**Step 4.** Verify on your next commit

```sh
git commit --allow-empty -m "try git-bolt"
# stderr shows: git-bolt: blake3 <64-hex> (sha1 <7-hex>)

git bolt fsck
# verify the whole repo
```

Platform-specific Git 2.56+ setup (macOS Homebrew, Linux tarball) and prebuilt release binaries: [Install](#install).

## Introduction

SHA-1 is broken. In 2017, researchers published two different PDFs with the same SHA-1 hash, and later work made chosen-prefix collisions practical. Many Git repositories still name every commit with SHA-1.

Git's native SHA-256 format is now supported on GitHub, while existing SHA-1 repositories continue relying on SHA1DC's collision-technique detector until they are converted.

**git-bolt** is an additional, backwards-compatible strengthening alongside Git's SHA-256 support: a set of native Git hooks that fit your workflow and stamp every commit you create—in both SHA-1 and native SHA-256 repositories—with a 256-bit BLAKE3 commitment over its full tree and prior history.

**Our recommendation:** install `git-bolt` right now—it is fast, easy, and backwards-compatible with every tool and collaborator you already work with. Then upgrade your repositories to Git's native SHA-256 format when you can. Upgrading to SHA-256 is a larger transition because rewriting object IDs can disrupt tools or collaborators that interoperate with your repository. Whether you upgrade right away or later, `git-bolt` works the same way before, during, and after the transition, so install `git-bolt` now and upgrade to SHA-256 too whenever you can.

- **Works automatically across BOTH SHA-1 and native SHA-256 Git repos.** Install `git-bolt`, run `git bolt enable` once, and keep typing plain `git` in every SHA-1 *and* SHA-256 (`git init --object-format=sha256`) repo on your machine — zero per-repo setup, existing GitHub/CI/tools unchanged.
- **Same canonical BLAKE3 commit ID across SHA-1 → SHA-256 migration.** Converting a repository from SHA-1 to SHA-256 (`git fast-export --all | git fast-import`) preserves the exact same 64-hex canonical BLAKE3 commit ID (for trees without unasserted submodules), and new SHA-256 commits continue anchoring prior history by that identical ID.
- **Verifies on fetch and fsck.** Anchored history and BLAKE3-pinned releases are checked on `git fetch` and `git bolt fsck`. A SHA-1 collision that slips past the detector still has to match the BLAKE3 commitment.
- **Adopt solo; teammates opt in individually.** Teammates who skip git-bolt see ordinary commits, branch names, and tag names. Every teammate who installs it verifies BLAKE3 chains automatically, so one adopter's commits anchor shared history for all of them.
- **Stronger options when you want them.** Strict missing-header enforcement, digest-bound (`+blake3-<64>`) and signet-bound (`.blincs-<52>`) identifiers, and SHA-1 shutdown are documented in [ADVANCED.md](ADVANCED.md).
- **A path to a faster, SHA-1-free Git.** Every commit already carries a BLAKE3 identity, so a team that chooses to drop SHA-1 compatibility can move to a pure-BLAKE3 store. In the companion benchmark prototype [git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3), `zstd -3` + BLAKE3 runs initial commits 10–24× faster and full `fsck` 6–23× faster than stock Git across `ripgrep`, `git/git`, `cpython`, and `torvalds/linux`.

Status: **Official 1.x** (current release: **`1.2.0`**, Servil Software Factory). The `git-bolt-blake3-v1` header format and BLAKE3 context strings are frozen as of 1.0 (see `DESIGN.md`, "Frozen decisions for 1.0"). Commit IDs recorded now remain valid across future 1.x releases and across SHA-1 → SHA-256 repository migrations. git-bolt was written mostly by AI agents under the direction of Jason Hadler. It has been audited in repeated cross-family AI audit rounds, with Lean machine-checked proofs of the canonical core. It has not yet been audited by a human security auditor (see `QUALITY.md`).

## How it works on a real team: Maya, Sam, and Dana

Suppose three engineers work on a repository hosted on GitHub.

### Monday — Maya installs git-bolt on her own

```sh
git bolt enable
```

Nobody else on the team has installed it or even heard of it. Maya changes nothing about how she works: she keeps running plain `git add`, `git commit`, `git merge`, and `git push` to `main`, with ordinary branch and tag names. When she creates a commit (unsigned or signed with SSH/GPG/X.509), git-bolt quietly attaches `bolt-tree` and `bolt-parent` headers holding 256-bit BLAKE3 hashes of the commit's files, directories, and parent chain. Stock Git preserves and ignores these extra headers.

### Tuesday — Sam pulls Maya's code without installing anything

Sam runs plain `git pull`, reviews Maya's pull request on GitHub, pushes his own commits, and merges. He sees zero errors, zero warnings, and zero workflow changes.

### Wednesday — Dana installs git-bolt

```sh
git bolt enable
```

Nothing changes in the repository, yet the moment Dana runs `git fetch`, git-bolt automatically checks every commit Maya wrote since Monday — hashing every file, subtree, and parent link with BLAKE3. Sam's plain commits pass silently under the default policy, so Dana is never blocked by teammates who have not installed git-bolt yet. When Dana pushes her own commits, Maya's next `git fetch` checks Dana's commits automatically too.

### Months later — a Tuesday morning bombshell

On an ordinary Tuesday morning, no cryptographer publishes a polite academic paper. Instead, forensic investigators disclose that they have caught SHA1DC-evading SHA-1 collisions already being exploited in the wild — slipping straight past Git's collision-detecting SHA-1 defense without triggering a single alarm. Nobody knows how the attackers are generating them, and nobody knows how long they have had the capability. Engineering teams everywhere scramble to answer the same sickening question: did anyone sneak a colliding file or swapped tree into our history months ago, and how could we even tell now?

On Maya and Dana's team, nobody has to guess for history already anchored below their commits. Because Maya and Dana's carrying commits have bound their trees and ancestor chains under 256-bit BLAKE3 since that first Monday, any carrying commit already held locally (or any release pinned out-of-band by `--expect <64-hex>` or `+blake3-<64-hex>`) immediately catches any file, tree, or ancestor commit swapped under a SHA1DC collision beneath it. Note that an unpinned branch tip with no honest carrying descendant still requires an out-of-band BLAKE3 pin for authenticity — see [SECURITY.md](SECURITY.md).

If Maya and Dana later want stricter guarantees — rejecting headerless commits on fetch, pinning commit digests or post-quantum author identities in ref names, or eventually moving off SHA-1 altogether — those optional patterns are covered in [ADVANCED.md](ADVANCED.md).

## Install

Prerequisites:

- Rust stable toolchain (edition 2024)
- **Git 2.56 or newer** (for native `[hook]` config entries, which let `git-bolt` run alongside any existing `core.hooksPath` or hook manager such as Husky or pre-commit without overwriting them):
  - **macOS:** stock Apple Git may be `< 2.56`; install Homebrew Git (`brew install git`) and ensure `/opt/homebrew/bin` precedes `/usr/bin` on `PATH`.
  - **Linux:** if your distro ships Git `< 2.56`, install Git 2.56+ from a current package repository or build a SHA-256-verified `git-2.56.x` tarball into `~/.local` (`make -j4 prefix=$HOME/.local NO_GETTEXT=1 NO_TCLTK=1 NO_PERL=1 install`).
  - **Git `< 2.56` workaround:** `git bolt enable` intentionally requires Git 2.56+ rather than rewriting `core.hooksPath`; if you cannot upgrade Git yet, you can still invoke `git-bolt __hook-post-commit`, `__hook-post-merge`, `__hook-post-rewrite`, and `__hook-reference-transaction` directly from your existing hook runner.
- Platforms tested: macOS (Apple Silicon) and Linux (`x86_64`). Windows is untested.

Install from crates.io (or download a SHA-256-verified Linux `x86_64`/`aarch64` binary from [GitHub Releases](https://github.com/servil-software-factory/git-bolt/releases)):

```sh
cargo install git-bolt --locked
```

Or build from a local checkout:

```sh
cargo install --path . --locked
```

Git automatically discovers `git-bolt` on your `PATH` as `git bolt`.

## Transparent merge-time stamping on GitHub (`/bolt-merge`)

If you want every PR merged into `main` to carry a verified BLAKE3 commitment even when external contributors do not have `git-bolt` installed locally, you can drop a ~10-line reusable GitHub Actions workflow into `.github/workflows/bolt-merge.yml` (zero external server to host):

```yaml
name: bolt-merge
on:
  issue_comment:
    types: [created]
permissions:
  contents: write
  pull-requests: write
jobs:
  merge:
    if: github.event.issue.pull_request && startsWith(github.event.comment.body, '/bolt-merge')
    uses: servil-software-factory/.github/.github/workflows/bolt-merge.yml@b03d6ee1e8dc4c8312e8010d24071775b5b1787f
```

Collaborators with `write`, `maintain`, or `admin` permission comment `/bolt-merge` (or `/bolt-merge squash`) on an open, green PR; the workflow performs a zero-checkout bare-repo `git merge-tree` + `git commit-tree`, stamps and strictly verifies the merge commit with the SHA-256-verified `git-bolt 1.1.0` binary, and pushes atomically fast-forward. A standalone self-hosted GitHub App is also available at [`servil-software-factory/git-bolt-app`](https://github.com/servil-software-factory/git-bolt-app).

## Everyday commands

```sh
git bolt enable [--global | --local]    # install native Git hooks (default: --global)
git bolt disable [--global | --local]   # remove git-bolt hooks (default: --global)
git bolt fsck                           # verify BLAKE3 chains across all refs in the repo
git bolt version
```

`git bolt enable` adds four `hook.bolt-*` entries (`post-commit`, `post-merge`, `post-rewrite`, and `reference-transaction`). It leaves your existing repository hooks and hook managers (Husky, pre-commit) alone. `git bolt disable` removes those four config entries; headers already written into past commits remain harmlessly in history.

Additional commands for strict policies, coverage tracking, and manual digest checks (`coverage`, `policy`, `id`, `check`) are documented in [ADVANCED.md](ADVANCED.md).

## What it costs and what it doesn't cover

Read these limits before using git-bolt:

- **Commit and fetch latency:** on Apple Silicon, `git commit` with the hook enabled took about 70 ms instead of 9 ms on a 50-commit source repo (+61 ms), and 118 ms instead of 10 ms on a 64 MiB repo (+108 ms) without an on-disk cache. Hook invocations now maintain a strictly local, pack- and loose-file-bound `.git/bolt-cache` (never read by `git bolt fsck` or `git bolt check`, and disabled by `GIT_BOLT_NO_CACHE=1`) so unchanged packed blobs, subtrees, and already-verified carrying ancestors are not re-hashed on every commit, rebase, or fetch; cold first-run commits and explicit `git bolt fsck` still hash the full tree from `.git/objects`.
- **Changed commit hash after `git commit`:** Git runs `post-commit` *before* printing its `[branch <oid>]` summary line, using the pre-hook commit ID it computed earlier. The hook writes the carrying commit, moves `HEAD` to it, and prints `git-bolt: blake3 <64-hex> (sha1 <7-hex>)` or `(sha256 <7-hex>)` (with `, re-signed` when re-signed) on stderr, and then Git prints its summary line showing the stale pre-hook object ID on stdout. Scripts should read `git rev-parse HEAD` rather than scraping `git commit`'s porcelain stdout.
- **Which commands stamp commits (Git 2.56+):** `git bolt enable` registers native `[hook]` entries for `post-commit`, `post-merge` (non-fast-forward, non-squash local merges), and `post-rewrite` (amend and rebase). With Git 2.56+, `git commit`, `git commit --amend`, non-fast-forward `git merge`, `git cherry-pick`, and every commit replayed by `git rebase` (including `git rebase --update-refs`) run `post-commit` and produce carrying commits. Commands that bypass those hooks — such as `git am`, `git stash`, low-level `git commit-tree` plumbing (including `git subtree add --squash`), and commits created on a forge web UI — produce plain commits without headers. Setting `GIT_BOLT_SKIP_HOOK=1` also bypasses hooks on the local machine. If wiring `.git/hooks/reference-transaction` manually on Git < 2.56, forward the phase argument (`"$1"`) and stdin (`exec git-bolt __hook-reference-transaction "$1"`).
- **Signed commits and annotated tags:** By default (`bolt.resign = true`), when `post-commit` sees a freshly signed local commit (`gpgsig` via SSH, OpenPGP, or X.509), git-bolt strips `gpgsig`, inserts `bolt-*` headers, and re-signs the commit with Git's configured signing backend so the signature covers the BLAKE3 headers too (preserving `git verify-commit` and GitHub's "Verified" badge; across all three formats, git-bolt verifies the re-signing key/certificate identity matches the original commit's signer and leaves the original commit untouched with a warning if re-signing fails or uses a different key). Because Git signs once before `post-commit` runs, hardware keys requiring physical touch (e.g. FIDO2/YubiKey) or uncached passphrases will prompt twice per commit; set `git config bolt.resign false` to skip re-signing and preserve original signed commits untouched (git-bolt prints a one-line stderr notice when skipping). Annotated tags cannot carry custom headers (Git's `fsck` rejects them); git-bolt peels each tag to its target commit and verifies that commit.
- **Commits created or rewritten on GitHub:** pull-request merges, squash merges, web edits, and bot commits carry no headers; they pass silently in default mode and fail only if you opt into `bolt.missing = error`. Avoid GitHub's **Rebase and merge** button on multi-commit carrying pull requests: GitHub rewrites committer timestamps without updating `bolt-parent` headers, which breaks chain verification on child commits (prefer fast-forward push, merge commit, or squash merge).
- **Unpinned tips and strict mode:** `bolt-*` headers are unauthenticated — anyone can compute valid headers over arbitrary content. "Verified" means the commit's tree and ancestor chain are internally consistent with its `bolt-*` headers, **not** that an unpinned tip is authentic. `bolt.missing = error` is a coverage/hygiene policy ensuring incoming tips carry consistent headers; preventing a malicious mirror from substituting an unpinned branch tip requires an out-of-band BLAKE3 pin (`+blake3-<64-hex>` or `--expect <64-hex>`) or an honest carrying descendant already held locally.
- **Partial and shallow clones:** partial clones (`--filter=...`) are incompatible with `git-bolt` because `GIT_NO_LAZY_FETCH=1` refuses on-demand blob fetches. Shallow clones cannot verify plain ancestry past `.git/shallow` grafts (use `--no-shallow` to require full history).
- **Client-side verification only:** checks run only on machines with git-bolt installed. GitHub and other Git hosts check nothing.
- **Unmigrated submodules:** if a submodule is not checked out locally at commit time, its tree entry embeds its native Git commit ID (`0x01 || sha1[20]` in SHA-1 repos, `0x03 || sha256[32]` in SHA-256 repos) rather than a BLAKE3 `bolt-gitlink` assertion; in SHA-1 repos, a SHA-1 collision inside an unmigrated submodule is not detected.

## Documentation

- [ADVANCED.md](ADVANCED.md) — optional stronger patterns: `bolt.missing` enforcement, digest-bound (`+blake3-`) and signet-bound (`.blincs-`) identifiers, manual checks, and moving to a pure-BLAKE3 store.
- [DESIGN.md](DESIGN.md) — problem statement, why transparent adoption matters, how BLAKE3 strengthens Git alongside Git's SHA-256 support, and the SHA-1-free canonical object model.
- [SPEC.md](SPEC.md) — normative byte formats, context strings, commit headers, verification rules, and what a Git Bolt commitment binds (and reliance boundaries).
- [SECURITY.md](SECURITY.md) — threat model, what git-bolt stops, what it does not stop, and vulnerability reporting.
- [QUALITY.md](QUALITY.md) — dependencies, compiler and script checks, causal testing, planted-fault controls, and what is not yet done.
- [CONTRIBUTING.md](CONTRIBUTING.md) — prerequisites, development workflow, and required checks.

## License

Dual-/multi-licensed under your choice of [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL), or [BOSL-1.0](LICENSE-BOSL.txt).
