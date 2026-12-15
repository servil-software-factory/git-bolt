# Advanced use

You need nothing on this page to use `git-bolt`. The default commands (`enable`, `verify`, `tag`, `lock`, `scan`, `fetch`) work without editing a single commit.

This page is for teams that own their repositories, run **Git 2.56 or newer**, and want every new commit to carry its own `bolt-tree` and `bolt-parent` headers—using the same frozen `git-bolt-blake3-v1` digests.

## 1. Stamp headers into every commit (`--stamp-commits`, off by default)

Bare `git bolt enable` installs only the read-only `reference-transaction` hook and local Notebook (`bolt.notebook = true`). To opt into classic `1.x` per-commit stamping:

```sh
git bolt enable --stamp-commits              # global (--local scopes to one repo)
```

This adds four native Git 2.56+ `[hook]` entries (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`) while leaving `core.hooksPath`, Husky, and `pre-commit` untouched. Run `git bolt disable` before uninstalling `git-bolt`.

Trade-offs before opting into `--stamp-commits`:

- **Requires Git 2.56+** for native `[hook]` entries.
- **Post-commit SHA update:** `post-commit` writes the carrying commit and moves `HEAD` before Git prints its `[branch <pre-hook-oid>]` summary line; scripts should read `git rev-parse HEAD` instead of scraping `git commit` stdout.
- **Concurrent writers:** `post-commit` stamps synchronously inside `git commit`. External processes rewriting refs concurrently with a commit are outside what Git's hook protocol can make atomic; run one writer at a time in stamped repositories.
- **Hardware-key double touch when re-signing:** with default `bolt.resign = true`, locally signed commits (`gpgsig` in SHA-1 repos; `gpgsig-sha256` in SHA-256 repos) are verified and re-signed over the stamped headers so local signature verification stays valid; physical-touch keys prompt twice per commit (`git config bolt.resign false` skips re-signing and leaves signed commits unstamped with a stderr notice).
- **Avoid GitHub's "Rebase and merge" button** on multi-commit carrying PRs (GitHub rewrites committer timestamps without updating child `bolt-parent` headers; prefer fast-forward push, merge commit, or squash merge).
- **Optional merge-time stamping on GitHub:** teams that want GitHub-merged PRs to carry `bolt-*` headers can use `/bolt-merge` from `servil-software-factory/.github` (requires `issue_comment` + `contents: write`) or self-hosted [`servil-software-factory/git-bolt-app`](https://github.com/servil-software-factory/git-bolt-app).
- **Rejected-fetch cleanup:** see [SECURITY.md › Clearing objects from a rejected fetch](SECURITY.md#clearing-objects-from-a-rejected-fetch).

## 2. Measuring coverage and enforcing `bolt-*` headers

The default `bolt.missing = ignore` allows a tip without `bolt-*` headers. It does not exempt earlier commits from verification. A [verified checkpoint](DESIGN.md#when-the-hook-can-stop-walking) can save a repeat walk, but it never turns a plain commit into a stamped one. Once contributors and automation on a repository have installed `git-bolt`, you can enforce incoming header coverage as a **coverage and hygiene policy**:

```sh
git bolt coverage                    # count ref tips carrying BLAKE3 headers
git bolt policy --missing warn       # warn on incoming remote/tag refs lacking headers
git bolt policy --missing error      # reject incoming remote/tag refs lacking headers
```

`coverage` and `policy` are 1.x command names kept as aliases. `git bolt policy` writes `bolt.missing` to local repository config by default (pass `--global` for user-wide config).

`bolt.missing = error` is a **coverage policy, not an authentication boundary**: `bolt-*` headers alone are unauthenticated. To prevent tip substitution by an external mirror, use a signed anchor tag (`git bolt tag`), a digest-bound ref name (`+blake3-<64-hex>`), or `--expect <64-hex>` obtained over an authenticated channel.

Limits before enabling `bolt.missing = error`:

- Incoming tips created without `git-bolt` (such as web UI merges, squash merges, or bots that do not stamp commits) will be rejected on fetch.
- Signed commits left unstamped (`bolt.resign = false` or failed re-sign) will be rejected under `bolt.missing = error`.
- Annotated tags cannot carry custom headers; under `bolt.missing = error`, `git-bolt` peels each incoming tag to its target commit and requires that commit to carry verified `bolt-*` headers.

## 3. Manual digest lookup and history inspection

Compute a commit's canonical 64-hex BLAKE3 digest or inspect commit history explicitly:

```sh
git bolt id [<rev>] [--commit | --tree]
git bolt verify history [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]
git bolt verify history --all-refs [--no-shallow]          # alias: git bolt fsck [--no-shallow]
```

`git bolt check` is kept as a 1.x alias for `git bolt verify history`.

- `--strict` requires the target commit itself to have status `verified` (failing on `absent`, `stale`, or `unsupported` commits, and when combined with `--verify-submodules`, failing if any asserted BLAKE3 gitlink remains unverified).
- `--no-shallow` fails if verification encounters any commit listed in `<common_dir>/shallow` whose ancestry is truncated.
- `--verify-submodules` independently verifies locally checked-out submodules referenced by `bolt-gitlink` headers.
- `--json` emits a machine-readable JSON report including `status`, `ancestry`, and `submodules` coverage (cannot be combined with `--all-refs`).
- `git bolt id` only *computes* a digest: it is meaningful only when compared against an expectation obtained over a verifiable channel (`+blake3-` pin, `--expect`, signed anchor tag, or release notes).

## 4. Digest-bound tags (`<tag>+blake3-<64-hex>`)

Plain SemVer (`git bolt tag v1.2.3`) is the default because some external ecosystems (such as Go module tags or container registries) disallow `+` or long tag names. Wherever your ecosystem accepts SemVer build metadata, **we recommend digest-bound tags (`--digest-name`)** for releases, specification snapshots, and audit checkpoints:

```sh
git bolt tag v1.2.3 --digest-name            # creates signed v1.2.3+blake3-<64-hex>
git bolt tag v1.2.3 --format                 # print the digest-bound name for scripts/CI
git bolt tag --verify-all                    # verify every anchored/digest-bound tag
git bolt tag --verify-all --only-digest-bound
```

`--format` works on both plain and `--stamp-commits` repositories (add `--strict` to require carrying `bolt-*` headers).

### Why we recommend digest-bound tags

- **Self-authenticating URLs and announcements:** When you publish `https://github.com/org/repo/releases/tag/v1.2.3%2Bblake3-<64-hex>` in release notes, security advisories, social posts, or an Internet Archive Wayback Machine snapshot, the link itself carries the 256-bit BLAKE3 commitment. Anyone checking out that tag detects a swapped release commit without needing a separate checksum file or key lookup.
- **Defense-in-depth with signed anchor tags:** `git bolt tag v1.2.3 --digest-name` combines cryptographic signer authentication (`git tag -s`), shallow-clone tree verification (`Bolt-Tree:` in the signed body), full-history verification (`Bolt-Commit:` in the signed body), and a URL-visible commitment (`+blake3-<64-hex>` in the tag name)—and fails closed if the tag name and `Bolt-Commit:` body ever disagree ([SPEC.md §6.1](SPEC.md#61-signed-blake3-anchor-tags-bolt-tree-and-bolt-commit)).
- **Immutable GitHub Tag Rulesets:** On GitHub, pair `--digest-name` with a repository or organization **Tag Ruleset** requiring tag names to match `*+blake3-[0-9a-f]{64}` (blocking deletion and non-fast-forward updates) alongside a CI workflow running `git bolt verify tag <tag>` or `git bolt tag --verify-all`. Even a compromised host account cannot silently repoint a published release URL to different bytes.
- **Checked unconditionally:** `+blake3-<64-hex>` pins are enforced regardless of `bolt.missing`—by the `reference-transaction` hook during `git fetch`, by `git bolt verify` / `scan` / `fetch`, by `git bolt verify history` (`check`), and by `git bolt fsck`.
- **Reliance boundary:** `git-bolt` proves that the peeled target commit matches `<64-hex>`. Reliance on the mapping from `(repository, release version)` to the tag string comes from whichever authenticated channel delivered that string. See [SPEC.md §4](SPEC.md#4-optional-digest-pinned-ref-names) and [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries).

### Compatibility with `git-signet`

`git-bolt` excludes `signet-tree` and `signet-parent` headers from canonical commit bytes ([SPEC.md §2.3](SPEC.md#23-commit-canonicalcommit-and-b3_commit)) and leaves them intact when stamping, so a commit's BLAKE3 ID is invariant to whether [git-signet](https://github.com/servil-software-factory/git-signet) headers are present.

## 5. Dropping SHA-1 altogether (`git-bolt-b3`)

Because `git-bolt`'s canonical object model omits SHA-1 IDs, a team that wants a pure-BLAKE3 repository format can experiment with the separate storage prototype in [jasonhadler25/git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3) (which holds its own benchmarks and caveats). Stock Git and GitHub cannot read pure-BLAKE3 repositories.
