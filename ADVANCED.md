# Advanced use patterns

> Status: **Official 1.0** (Servil Software Factory). The `git-bolt-blake3-v1` format is frozen; see [README.md](README.md) and [QUALITY.md](QUALITY.md) for status and caveats.

You do not need anything on this page to get immediate value from `git-bolt`. Default transparent mode (`git bolt enable`) already anchors every carrying commit and its ancestry under 256-bit BLAKE3 with zero workflow changes.

When a team wants stronger guarantees later — or eventually wants to drop SHA-1 altogether — these optional patterns layer on top of the exact same commit headers without changing the format.

## 1. Measuring coverage and enforcing `bolt-*` headers

In default mode (`bolt.missing = ignore`), commits without `bolt-*` headers pass silently so teammates without git-bolt are never blocked.

Once contributors and automation on a repository have installed git-bolt, you can enforce header coverage on incoming remote/tag tips as a **coverage and hygiene policy** in two steps:

```sh
git bolt coverage                    # count ref tips carrying BLAKE3 headers
git bolt policy --missing warn       # warn on incoming remote/tag refs lacking headers
git bolt policy --missing error      # reject incoming remote/tag refs lacking headers
```

Note: `bolt.missing = error` is a **coverage policy, not an authentication boundary**. Because `bolt-*` headers are unauthenticated, a malicious mirror that can strip headers can equally recompute self-consistent headers over arbitrary content. To prevent tip substitution by a mirror you do not rely on, use digest-bound ref names (`+blake3-<64-hex>`) or `--expect <64-hex>` obtained over an authenticated channel (section 3 below).

`git bolt policy` writes `bolt.missing` to repository config by default (`--local`), or pass `--global`.

Limits to keep in mind before enabling `bolt.missing = error`:

- Pull-request merges, squash merges, web edits, and bot commits created on GitHub carry no `bolt-*` headers and will be rejected on fetch.
- Signed commits where `bolt.resign = false` (or where re-signing fails/cannot match the original signing key) are left untouched without `bolt-*` headers and will be rejected under `bolt.missing = error`. With the default `bolt.resign = true`, locally signed SSH/OpenPGP/X.509 commits are automatically re-signed with `bolt-*` headers and pass `bolt.missing = error`.
- Annotated tags cannot carry custom headers; under `bolt.missing = error`, git-bolt peels each incoming tag to its target commit and requires that commit to carry verified `bolt-*` headers.

## 2. Manual digest lookup and verification

You can compute a commit's canonical 64-hex BLAKE3 ID and verify any revision against an expected digest or without shallow grafts:

```sh
git bolt id [<rev>]                                        # print canonical 64-hex BLAKE3 commit ID
git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]
git bolt fsck [--no-shallow]                               # verify all refs in the repository
```

- `--strict` requires the target commit itself to have `CommitmentStatus::Verified` (failing on `absent`, `stale`, or `unsupported` commits, and when combined with `--verify-submodules`, failing if any asserted BLAKE3 gitlink remains unverified).
- `--no-shallow` fails if verification encounters any commit listed in `.git/shallow` whose parent history is truncated.
- `--verify-submodules` independently verifies locally checked-out submodules referenced by `bolt-gitlink` headers.
- `--json` emits a machine-readable JSON report including `status`, `ancestry`, and `submodules` coverage.
- `git bolt id` only *computes* an ID: the output is meaningful solely when compared against an expectation obtained through a channel you can verify (a `+blake3-` pin, `--expect`, or a release note). An ID printed for a plain or unsupported commit attests to nothing by itself.
- Hook limitation: `post-commit` stamps the commit synchronously inside `git commit`. An external process rewriting refs concurrently with a commit is outside what Git's hook protocol can make atomic; run one writer at a time in stamped repositories.
- Rejected-fetch cleanup: `git fetch` writes received objects into `.git/objects` before `reference-transaction` aborts the ref update; run `git gc --prune=now --no-cruft` (or re-clone) to purge dangling objects from a rejected fetch — see [SECURITY.md](SECURITY.md#clearing-objects-from-a-rejected-fetch).

## 3. Bound identifiers

Ordinary branch and tag names (`main`, `v1.0.0`) remain untouched by default. When a workflow needs an identifier itself to carry a cryptographic binding — for example in a release pipeline, dependency pin, or CI script — two complementary bound-identifier patterns are available.

### Digest-bound ref names (`+blake3-<64-hex>`) — recommended for releases & pins

Appending `+blake3-<64-lowercase-hex>` to any branch or tag name — for example:

```sh
B3=$(git bolt id HEAD)
git tag -a "v1.2.3+blake3-${B3}" -m "Release v1.2.3"
```

pins that ref directly to a specific 256-bit canonical BLAKE3 commit ID while remaining both a valid Git tag name and valid SemVer build metadata:

- **Enforced unconditionally:** on `git fetch` (`reference-transaction`), `git bolt check`, and `git bolt fsck`, `git-bolt` extracts the 64-hex pin and rejects any update where the target commit's verified BLAKE3 ID does not match — **even when `bolt.missing = ignore`**, without requiring server changes or a flag-day migration.
- **Annotated tags:** when applied to an annotated tag ref, the pin binds the peeled target commit's `b3_commit` ID (not the tag wrapper's own tagger/message fields).
- **Fail-closed parsing:** if multiple `+blake3-` tokens appear in the same ref name and disagree, or if `--expect` disagrees with a refname pin, `git-bolt` fails closed.
- **Reliance boundary:** `git-bolt` proves that the fetched commit matches `<64-hex>`. Reliance on the mapping from `(repository, release name)` to the tag string `v1.2.3+blake3-<64-hex>` comes from whatever authenticated channel delivered that tag string (signed release notes, signed attestation, or a pinned CI/lockfile entry).
- See [SPEC.md §4](SPEC.md#4-optional-digest-pinned-ref-names) for parsing rules and [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries) for complete commitment-binding boundaries.

### Signet-bound identifiers (`.blincs-<52>` / `git-signet`)

BLAKE3 proves that nobody substituted a different file, directory, or parent commit under an ID, but it does not prove *who* authored a commit.

For post-quantum hash-based author authentication alongside BLAKE3 integrity, the companion tool [git-signet](https://github.com/servil-software-factory/git-signet) uses `BLINCS-48-X` signet identities (`.blincs-<52>`) that bind refs or repositories to an author's signing identity without relying on SHA-1 or classical elliptic curves.

`git-bolt` and `git-signet` compose cleanly:

- `git-bolt` leaves foreign `signet-*` headers intact when inserting `bolt-*` headers into raw commits.
- `git-bolt` excludes `signet-tree` and `signet-parent` headers from its canonical commit bytes ([SPEC.md §2.3](SPEC.md#23-commit-canonicalcommit-and-b3_commit)), so a commit's BLAKE3 ID is invariant to whether `signet-*` headers are present.

## 4. Dropping SHA-1 backwards compatibility for speed (`git-bolt-b3`)

As long as a team needs stock Git, GitHub, and existing IDEs to read a repository directly, SHA-1 remains underneath and `git-bolt` runs as an overlay on top.

Because `git-bolt`'s canonical object model is already SHA-1-free, a team that someday decides to drop SHA-1 backwards compatibility can move to a pure-BLAKE3 repository format — keeping the exact same BLAKE3 integrity model while replacing Git's single-threaded SHA1DC + zlib storage path with multithreaded BLAKE3 + `zstd`.

That pure-BLAKE3 storage engine lives in a separate experimental repository so `git-bolt` users depend on minimal code:

- Companion repository: [jasonhadler25/git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3)

In measured Apple Silicon benchmarks against stock Git (`git 2.56.1`) across four real repositories (`BurntSushi/ripgrep`, `git/git`, `python/cpython`, and `torvalds/linux`), `git-bolt-b3` with default `zstd -3` compression ran:

- `init + add + commit`: **10.1× to 24.5× faster** (`torvalds/linux` HEAD: `43.89 s` → `1.79 s`, with `.git` `318 MiB` vs Git's `587 MiB`).
- `fsck --full`: **6.4× to 23.4× faster** (`torvalds/linux` HEAD: `7.55 s` → `322 ms`).

Important caveats (see `git-bolt-b3` for full tables and reproduction scripts): `git-bolt-b3` is an early storage prototype — it is not a drop-in C-Git replacement yet (it lacks `merge`, `branch`, `diff`, `.gitignore`, pack delta compression for deep histories, and SSH/HTTPS network remotes, its `status` walk is still slower than stock Git on large trees, and stock Git/GitHub cannot read pure-BLAKE3 repositories).
