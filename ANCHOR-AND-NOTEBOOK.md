# The Anchor and the Notebook

`git-bolt` needs somewhere to keep a 256-bit BLAKE3 digest where a SHA-1 collision cannot follow it. It uses two places:

- An **anchor** is a digest you publish: in a signed release tag, or in a lockfile committed beside your workflows.
- The **Notebook** is a digest you keep: a local, append-only record of every Git object your machine has seen.

Neither lives inside a commit. Commit IDs stay untouched, commit signatures stay valid, and GitHub's merge button, merge queues, and bots work without interruption.

## One digest covers an entire history

`git-bolt` computes canonical digests from the bottom up ([SPEC.md §1–§2](SPEC.md)):

1. **Blob (`b3_blob`):** the domain-separated BLAKE3 digest of the file's raw bytes.
2. **Tree (`b3_tree`):** the digest of the directory's sorted entries—each entry's normalized mode, name, and its own `b3_blob` or `b3_tree`. Git's object IDs do not enter into it.
3. **Commit (`b3_commit`):** the digest of the root `b3_tree`, every ordered parent's `b3_commit`, and the commit's author, committer, non-stripped headers, and message.

Change one byte of one file from years ago and every `b3_commit` above it changes, even if every SHA-1 stays the same. One 64-character digest, kept where a collision cannot alter it, covers every commit beneath it—even on a plain repository that has never run `git-bolt` before.

One exception: a submodule entry with no `bolt-gitlink` header is bound only by its Git commit ID (`0x01 || sha1` on SHA-1 repos, `0x03 || sha256` on SHA-256 repos; see [SPEC.md §2.2](SPEC.md#22-tree-canonicaltree-and-b3_tree)).

## Anchors: digests you publish

### Signed release tags

`git bolt tag v1.4.0` computes `b3_tree` and `b3_commit` for the target commit, writes them as trailers in the tag message, and calls `git tag -s`:

```text
Bolt-Tree: blake3:<64-hex>
Bolt-Commit: blake3:<64-hex>
```

Your signature covers both digests. Every commit below the tag is covered, however it was merged.

`git bolt verify tag v1.4.0` performs four checks:

1. Hands signature verification to Git's own `git verify-tag`. Git decides which signers to accept from your SSH, OpenPGP, or X.509 configuration; `git-bolt` holds no keys.
2. Requires the signed `tag <name>` header inside the tag object to match the ref name (blocking tag-rename spoofing).
3. Parses trailers strictly before signature armor (`-----BEGIN `), rejecting duplicates or malformed lines.
4. Recomputes the BLAKE3 digests from the local objects and compares.

`--tree-only` verifies `Bolt-Tree` alone, which works on a `--depth=1` shallow clone while still verifying the tag signature. `--allow-unsigned` skips step 1 and checks only that the contents match the tag.

### Workflow pin lockfiles

A GitHub Actions line like `uses: actions/checkout@<sha>` relies on a 40-hex SHA-1. `git bolt lock` records the BLAKE3 digest for each pinned SHA in `.bolt/pins.lock` at the repository worktree root without editing workflow YAML. `git bolt verify pins` checks those pins in CI with `permissions: contents: read`. A locked digest never changes silently: `git bolt lock` refuses to overwrite a mismatched digest (exiting `2`) and refuses `commit` to `tree` downgrades.

See [README.md](README.md#protect-github-actions-pins) for setup and [SPEC.md §6.3](SPEC.md#63-external-pin-policy-boltpolicy-and-lockfile-boltpinslock) for the normative grammar.

## The Notebook: digests you keep

The Notebook is an append-only store of plain TSV files on your machine:

```text
~/.local/share/git-bolt/notebook/<00..ff>.tsv
```

Each row maps an object to its canonical BLAKE3 digest:

```text
<blob|tree|commit>	<git-oid>	<64-hex-blake3>
```

Rows are sharded by the first byte of `<git-oid>`, so lookups touch only the shards needed for that batch.

| Entry point | What it records and checks |
| --- | --- |
| Read-only hook (`git bolt enable`, Git 2.54+) on `git fetch`, `pull`, and `clone` | Every verified commit, tree, and blob in the arriving history, plus direct tree/blob refs, anchored tags, and carrying chains. |
| `git bolt scan`, `git bolt fetch`, `git bolt verify` (any Git) | Every reachable commit, tree, and blob, plus `FETCH_HEAD` and direct tree/blob refs. |

Rows are only ever added. If an object ID arrives with a different BLAKE3 digest—or reuses a recorded object ID under a different kind (`blob`, `tree`, or `commit`)—`git-bolt` writes nothing and exits `2`. The hook aborts the reference update; `git bolt fetch` restores the refs it moved.

Writers acquire a single kernel-released directory advisory lock on the Notebook, reload and verify every touched shard, and only write once every check passes. A collision leaves the Notebook unchanged.

In read-only `$HOME` or sandboxed environments where the default data directory is not writable, redirect the Notebook with `GIT_BOLT_NOTEBOOK=<writable-dir>`, disable it for one command with `GIT_BOLT_NO_NOTEBOOK=1`, disable it in Git config with `git config --global bolt.notebook false`, or run `git bolt disable`. `git bolt doctor` checks Notebook writability upfront.

## How the two cover for each other

| Situation | Notebook | Anchor |
| --- | --- | --- |
| An object you fetched last month arrives with different contents | Catches it | Catches it if beneath a tag or pin |
| You clone a release for the first time | Has nothing to compare yet | The signed tag catches it |
| Commits newer than the latest tag | Catches changes on machines that saw them | Covered at the next tag |
| An action pinned by SHA in CI | Not involved | The lockfile or `signed-tag` catches it |
| Two people are shown different objects from the start and never exchange an anchor | Cannot know | Cannot know |

The last row is a real boundary. [SECURITY.md](SECURITY.md#what-git-bolt-does-not-stop) states it and every other limit in full.

## Per-commit headers

`git bolt enable --stamp-commits` writes `bolt-tree` and `bolt-parent` headers into each new local commit, as 1.x did, using the same `git-bolt-blake3-v1` digests. It is off by default because it changes commit IDs and requires Git 2.54+. See [ADVANCED.md](ADVANCED.md).

[DESIGN.md](DESIGN.md) explains why 2.0 moved the digests out of commits. Found an edge case? [Open an issue](https://github.com/servil-software-factory/git-bolt/issues).
