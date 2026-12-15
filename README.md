# git-bolt

A file can keep its name and change its contents. A SHA-1 collision lets it keep its Git object ID, too.

`git-bolt` remembers a second number: the 256-bit BLAKE3 digest of what you saw.

## Protect yourself in 30 seconds

On **Git 2.56 or later**, run these two commands once:

```sh
cargo install git-bolt --locked
git bolt enable
```

Every ordinary `git fetch`, `git pull`, and `git clone` now checks the objects that arrive. If a commit, tree, or blob changes under an object ID you've seen before, `git-bolt` aborts the reference update.

The hook is global and read-only. No commit changes. No signature breaks. Nobody else on your team has to install a thing.

**Large repository?** Even an empty commit or a new branch can make the hook walk the entire history of commits without `bolt-*` headers. The cost can grow with the number of reachable commits, even after `git bolt scan`. To try it in just one repository, run `git bolt enable --local` there **instead of** enabling it globally.

**On older Git**, install as above, then run this once in each repository you care about:

```sh
git bolt scan
```

That records what you have today. From now on, type `git bolt fetch` where you used to type `git fetch`. It runs ordinary `git fetch`, checks what arrived, and puts your refs back where they were if verification fails. No hooks required. Because IDEs and coding agents still call plain `git fetch`, pair `git bolt verify` in CI with periodic local `git bolt scan`.

No Rust toolchain? [GitHub Releases](https://github.com/servil-software-factory/git-bolt/releases) publishes reproducible builds for Linux, macOS, and Windows.

**That's enough. You can stop reading here and get back to work.** The rest of this page is for the day you publish a release or pin a GitHub Action.

## Tomorrow morning

Suppose you wake up to this headline:

> Attackers slip malware into Git repositories worldwide. New SHA-1 collisions evade SHA1DC.

Yesterday you ran `git bolt scan` and recorded every commit, tree, and blob in your repository. You also signed a release with `git bolt tag`. A thousand people took a copy.

This morning someone offers you a different blob under yesterday's SHA-1. Your Notebook says it isn't the same blob. `git bolt verify` stops you before you build a thing.

What about the thousand people? They don't need your local record. Your signed tag carries a BLAKE3 digest of the entire release tree. Even a newcomer with a shallow clone can verify every file against it.

**You can recognize a substitution because you saw the original. Your readers can recognize it because you signed the original.**

Neither of you has to wait for a list of affected repositories.

## What your machine remembers

The local record is the **Notebook**. It's append-only and divided into 256 shards selected by the first byte of the Git object ID:

```text
~/.local/share/git-bolt/notebook/<00..ff>.tsv
```

The Notebook records BLAKE3 digests for commits, trees, and blobs (and rejects reusing the same Git object ID across different object kinds). Tags are never Notebook keys; tags are verified through the anchors they carry. For read-only `$HOME` or sandboxed environments, set `GIT_BOLT_NOTEBOOK=<writable-dir>`, set `GIT_BOLT_NO_NOTEBOOK=1`, or set `bolt.notebook = false`.

`git bolt enable` installs one read-only `reference-transaction` hook. It leaves `core.hooksPath` alone and never rewrites a commit. As Git updates references, the hook checks three things:

- **Arriving objects.** It checks and records every verified commit, tree, and blob in the Notebook against earlier records.
- **Anchored tags.** Does the release still match the BLAKE3 digests in its tag?
- **Carrying chains.** Where commits carry `bolt-*` headers, do their trees and parents still match?

To seed the Notebook for repositories you already have on disk, run `git bolt scan`. To check the Notebook, anchored tags, and workflow pins in one pass, run:

```sh
git bolt verify
```

The first check can walk your whole history. After that, creating a branch at a checked tip can take **zero commit-body reads**, and an empty commit just **one**. No stamping required. The hook can stop at a [local checkpoint](DESIGN.md#when-the-hook-can-stop-walking) only if the underlying objects are still the same and this Notebook still covers them. A repack or a replaced Notebook can mean another full walk. `git bolt verify` and `git bolt scan` always read objects afresh.

The first time you see an object, the Notebook has nothing to compare it with. If that first copy already carries malware, recording it won't tell you so. A signed release tag gives you an independent point of comparison.

See [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md) for how the two work together.

## Publish a release

One command per release:

```sh
git bolt tag v1.4.0
```

`git-bolt` writes two BLAKE3 trailers into the tag body and delegates signing to `git tag -s`. The tag name stays plain SemVer:

```text
Bolt-Tree: blake3:<64-hex>
Bolt-Commit: blake3:<64-hex>
```

- **`Bolt-Tree`** covers the files, names, and modes recorded in the tagged commit's Git tree (excluding unverified submodules; see [SPEC.md §2.2](SPEC.md#22-tree-canonicaltree-and-b3_tree)). A reader with a `--depth=1` clone can verify it immediately.
- **`Bolt-Commit`** covers the commit, its tree, and its history back to every reachable root commit.

Both digests live in the tag, never in a commit. Keep using GitHub's merge button, Squash, Rebase and merge, Merge Queues, and Dependabot. Your teammates keep working as before.

Pass `--digest-name` to put the commit digest in the tag name as well (`v1.4.0+blake3-<64-hex>`—recommended for high-assurance releases and immutable release URLs; see [Advanced use](ADVANCED.md#4-digest-bound-tags-tagblake3-64-hex)), or `--unsigned` to create an unsigned anchor tag.

### Check a release

```sh
git bolt verify tag v1.4.0               # with the full history
git bolt verify tag v1.4.0 --tree-only   # with a shallow clone
```

Both commands hand signature verification to Git's own `git verify-tag`, confirm the signed tag name matches the ref name, and recompute the BLAKE3 digests in scope. Git decides which signers to accept from the SSH, OpenPGP, or X.509 configuration you already maintain. `--tree-only` leaves ancestry unchecked while still checking the signature and `Bolt-Tree`.

For an unsigned tag, add `--allow-unsigned` to check the digests alone. That tells you whether the contents match the tag, not who made the tag.

## Protect GitHub Actions pins

You pin an action to a full Git SHA so tomorrow's build runs today's code. A SHA-1 collision defeats that precaution without changing a single line of YAML.

`git-bolt` keeps the second digest beside your workflows in two files at the **repository worktree root** (resolved from there no matter which subdirectory you run from):

| File | Who writes it | What it holds |
| --- | --- | --- |
| `.bolt/policy` | You | Which actions to check and how |
| `.bolt/pins.lock` | `git bolt lock` | The BLAKE3 digest for each locally pinned SHA |

`git-bolt` only reads your `.github/workflows/*.yml` files, so Dependabot's edits and yours never collide.

### 1. Write the policy

Here is a `.bolt/policy` for a project that locks `actions/checkout` and requires signed release tags for an in-house action:

```text
# git-bolt-policy-v2
unlisted = error
pin actions/checkout tree
signed-tag example/build-action tree
```

Replace `example/build-action` with your own action, or omit that line.

| Rule | Meaning |
| --- | --- |
| `unlisted = error` | Fail on any workflow action with no rule. |
| `unlisted = ignore` | Skip workflow actions with no rule. |
| `pin <owner/repo> [tree\|commit]` | Check the workflow SHA against `.bolt/pins.lock`. |
| `signed-tag <owner/repo> [tree\|commit]` | Require a signed tag (`git verify-tag`) and verify its BLAKE3 anchor. |

`tree` is the default scope. Choose `commit` to check the full history (including 1.x `Bolt-Commit`-only tags that have not been re-tagged with v2 `Bolt-Tree` trailers).

A `signed-tag` rule asks stock `git verify-tag` whether any key Git is configured to accept signed the tag; it does not tie a key to a specific repository. If your CI job configures Git to accept keys from two unrelated publishers, either publisher's key satisfies `signed-tag` for both repositories. To keep unrelated publishers separate, pin third-party actions in `.bolt/pins.lock` or verify each publisher in a separate CI job with its own Git signer config.

### 2. Record the pins

```sh
git bolt lock
```

Review and commit `.bolt/policy` and `.bolt/pins.lock`. `git bolt lock` records new workflow SHAs, prunes replaced SHAs for workflow repositories, and preserves standalone entries for other repositories. It **refuses to overwrite a mismatched digest for an existing SHA** (exiting `2`) and refuses `commit` to `tree` downgrades.

### 3. Check the pins in CI

Run this with `permissions: contents: read` before the build uses the actions:

```sh
git bolt verify pins
```

By default, `git-bolt` checks tags with `git ls-remote --tags` and fetches at `--depth=1` into an ephemeral temporary directory—checking `Bolt-Tree` without keeping a persistent mirror between runs.

Pass `--full-history` to check `Bolt-Commit` across all actions, or `--personal` to add rules from `.git/bolt/policy` and `~/.config/git-bolt/policy` (or under `$XDG_CONFIG_HOME`). Personal rules can tighten the project's policy; they cannot loosen it.

### When Dependabot opens a pull request

Dependabot's new SHA has no lock entry yet, so `git bolt verify pins` exits `1`. Review the upstream commit diff between the old and new SHAs, then check out the branch, record the new digest in `.bolt/pins.lock`, and push:

```sh
gh pr checkout <pr> && git bolt lock && git diff .bolt/pins.lock
```

If the upstream change looks right, commit `.bolt/pins.lock` and push.

Exit `2` is a different matter: a SHA you already locked now has different contents.

A new SHA needs a new entry. An old SHA with new contents needs an explanation.

## Exit codes

Every `git-bolt` command uses the same three exit codes:

| Exit | Meaning | What to do |
| --- | --- | --- |
| `0` | Verified | Proceed. |
| `1` | Policy, missing-pin, or usage error | Read the message. For a routine Dependabot SHA bump, run `git bolt lock`. |
| `2` | **Collision or digest mismatch** | Stop the build. Investigate before accepting the object. |

## Scope and limits

- **Dual format:** Works on both SHA-1 and native SHA-256 Git repositories.
- **What it catches:** Substitutions in commits, trees, blobs, anchored tags, and CI workflow pins—including SHA-1 collisions that evade SHA1DC—wherever a prior Notebook record or anchor exists.
- **What it leaves to you and Git:** It cannot judge whether original code is safe or authorize signers. Git handles SSH, OpenPGP, and X.509 authentication; `git-bolt` keeps no signing keys and manages no key files.
- **Zero infrastructure:** No `git-bolt` server and no transparency log. Your Notebook stays on your machine. Two people shown different objects from the start, who never exchange an anchor, cannot detect it. [Security](SECURITY.md) lists every limit.
- **Assurance:** Safe Rust (`#![forbid(unsafe_code)]`), Lean 4 proofs of the canonical core, and two rounds of pre-registered, published three-family AI security audits—plans, exact prompts, and target commits timestamped publicly before spending a single token, followed by remediation and publication of all unedited transcripts, metrics, and costs in [`audits/v2.0.0/REPORT.md`](audits/v2.0.0/REPORT.md) and [`audits/v2.0.0-r2/REPORT.md`](audits/v2.0.0-r2/REPORT.md) (see [Quality and testing](QUALITY.md#pre-registered-and-published-ai-auditing)).

## Command reference

| Command | Purpose |
| --- | --- |
| `git bolt enable` | Install the global read-only hook and Notebook on Git 2.56+. |
| `git bolt disable` | Turn off automatic checks. Run this before uninstalling `git-bolt`. |
| `git bolt verify` | Check the Notebook, anchored tags, and workflow pins. Narrow with `verify pins`, `verify tag <name>`, or `verify history`. |
| `git bolt tag <name>` | Create a signed release tag with `Bolt-Tree` and `Bolt-Commit` anchors. |
| `git bolt lock` | Update `.bolt/pins.lock` at the worktree root from workflow pins. |
| `git bolt scan` | Record a repository's reachable commits, trees, and blobs in the Notebook. |
| `git bolt fetch` | Run `git fetch`, verify the result, and restore refs if verification fails. |
| `git bolt id` | Print a BLAKE3 digest: `--commit` (default) or `--tree`. |
| `git bolt status` | Show active hooks, Notebook, policy, lockfile, and repo status. |
| `git bolt doctor` | Diagnose Git version, hooks, policy, and repo compatibility. |

The 1.x aliases `check`, `fsck`, `policy`, and `coverage` still work.

For teams that want every new commit to carry its own `bolt-tree` and `bolt-parent` headers, `git bolt enable --stamp-commits` enables per-commit stamping (**off by default**). See [Advanced use](ADVANCED.md).

## Further reading

- [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md): how the two records work together
- [Security](SECURITY.md): threat model, limits, and rejected-fetch cleanup
- [Quality and testing](QUALITY.md): tests, proofs, and the published audit
- [Proofs](lean/README.md): run `cd lean && lake build` with Lean 4.36.0 to check the models, including when a checkpoint preserves the result. The proofs assume stable object resolution and Notebook coverage; they don't prove the filesystem checks.
- [Specification](SPEC.md): the normative formats
- [Design](DESIGN.md): why it's built this way
- [Advanced use](ADVANCED.md): per-commit headers and strict policies
- [Changelog](CHANGELOG.md) and [Contributing](CONTRIBUTING.md)
- [jj-bolt for Jujutsu users](https://github.com/servil-software-factory/jj-bolt)
