# Design

This page records why `git-bolt` is built the way it is. [README.md](README.md) explains how to use it. [SPEC.md](SPEC.md) defines the byte-level formats.

## The problem

Git identifies blobs, trees, commits, and tags by a cryptographic hash—historically SHA-1 (now alongside optional SHA-256 repositories). Practical SHA-1 collisions exist, so Git ships a collision-detecting SHA-1 implementation (SHA1DC) while keeping 160-bit object IDs on disk and on the wire.

Moving an existing repository off SHA-1 stalls on adoption friction. Any format switch that breaks stock `git`, forks, CI runners, or teammates forces a flag day that teams keep postponing.

`git-bolt` takes a smaller step. It computes a 256-bit BLAKE3 digest over ordinary Git objects and keeps that digest where a collision cannot reach it: a signed tag, a lockfile, or a local Notebook.

## Why 2.0 stopped editing commits

Versions 1.0 through 1.3 wrote `bolt-tree` and `bolt-parent` headers into every commit as it was created. The format was sound, but modifying commits by default carried heavy friction:

- It required Git 2.56+. Ubuntu 24.04, stock macOS, and many IDEs ship older Git.
- It changed the commit ID after `git commit` had printed one, surprising scripts and coding agents.
- It invalidated the commit's signature, forcing a re-sign and a second hardware-key touch.
- It inserted headers into third-party repositories that the user did not own.
- GitHub's "Rebase and merge" broke multi-commit header chains, and commits created by merge buttons, bots, and merge queues carried no headers.
- It did nothing for `uses: owner/repo@<sha>` pins in GitHub Actions workflows.

The digest never required headers inside commits. `b3_commit` is a pure function of the stored Git objects, so it can be computed for any plain commit. Version 2.0 keeps the exact same `git-bolt-blake3-v1` digest and moves it to boundaries teams already sign or commit:

- **Signed tags** carry `Bolt-Tree` and `Bolt-Commit` trailers. `git tag -s` signs them; `git verify-tag` checks the signature. `git-bolt` owns no key files.
- **`.bolt/pins.lock`** carries digests for workflow pins at the worktree root. Humans maintain `.bolt/policy`; `git bolt lock` writes the lockfile; workflow YAML stays read-only. Each check fetches into an ephemeral temporary repository and keeps no mirror between runs.
- **The Notebook** stores append-only TSV records across 256 shards selected by the first byte of the object ID. Writers take one directory lock and verify every touched shard before writing any.
- **The read-only hook** installed by `git bolt enable` uses Git 2.56+ native `[hook]` entries, leaves `core.hooksPath` alone, and never rewrites a commit.
- **`git bolt fetch`** gives older Git the same verification without hooks, restoring refs if verification fails.

There is no `git-bolt` server. A central service would introduce another party to authenticate, and none of the checks above needs one.

Per-commit headers remain available via `git bolt enable --stamp-commits` ([ADVANCED.md](ADVANCED.md)). The `git-bolt-blake3-v1` wire format did not change.

## When the hook can stop walking

Suppose you create an empty commit `D` on a plain commit `C`. To compute `D` the hook needs the new commit bytes, the digest of the unchanged tree, and the canonical BLAKE3 digest of `C`. It must also have checked every reachable parent assertion and compared the covered observations with your Notebook. The Git ID of `C` alone tells us none of that.

The reference algorithm is [SPEC.md §3.2](SPEC.md#32-chain-verification-algorithm). `GIT_BOLT_NO_CACHE=1` selects it for hooks. Explicit audit commands always use it. The default hook has two independent ways to avoid repeating work:

1. **One pass on a complete history.** Check trees on descent. On the way back up the same stack, compute each plain commit's digest using its parents in order, and compare each carrying commit's parent claims with the computed values. Retain at most 64 MiB of pending plain commit bodies. Beyond that, reread a body on ascent and check its BLAKE3 hash against the bytes parsed on descent. The graph and the set of new observations still require memory proportional to the work done.
2. **Stop each parent path at an eligible checkpoint.** The hook records a digest, actual header status (plain or carrying) and legacy gitlink count for complete results. It also saves plain tree heights and digests, and blob digests. It does not restore a shallow, stale, unknown-algorithm or gitlink-overlay tip. The current ref name, tag contents, pins and `bolt.missing` policy are evaluated on every update. An edit still requires reading and encoding changed directories. A merge needs evidence for **all** its parents.

Two independent conditions govern reuse:

- **Same object resolution.** [The storage check](src/cache/frontier.rs) binds an unambiguous local store, including the pack files, v2 indexes, multi-pack-index mapping and loose files, to the repository path and object format. Every new graph input must be accounted for in that store. Loose names must not overlap packed ones. A small addition needs only targeted lookups in already checked indexes. A normal thin fetch can put a second copy of a delta base in the new pack. In that case [ask Git to decode each copy in isolation](src/cache/copies.rs) and require the same type and bytes before reusing any checkpoint. The compressed streams need not match. Git sometimes refreshes a pack or loose file's timestamp without changing its contents; reuse then requires a matching BLAKE3 hash of the file bytes. A changed mapping, missing dependency, unsupported layout or uncertain identity costs a fresh walk.
- **Same Notebook coverage.** [The Notebook check](src/notebook/continuity.rs) runs under the same lock as the merge. It compares the selected path and the state of every shard, including absence. A disposable `.bolt-continuity` file can connect up to 256 earlier states through successful append-only merges, so two repositories can share the Notebook. A flat `.tsv` uses a direct snapshot comparison instead. If coverage or storage has changed, discard the tentative results and walk once without old checkpoints. A real mismatch stops the operation; it never resets the Notebook.

A store that cannot support checkpoints still gets a fresh single pass on complete histories. It can reuse individually validated blob digests, but must submit each one to the Notebook. A blob has no descendants to lose; skipping a whole tree on the same evidence would leave a new Notebook incomplete. A writable `scan` can extend an existing receipt trail *after* checking the raw objects; it never uses that trail for verification.

[Lean checks both reuse rules](lean/GitBolt/Frontier.lean) at the level of the DAG and Notebook models. The proofs assume unchanged modeled objects and a history of successful Notebook merges. The filesystem checks that must establish these conditions are tested separately, not proved.

Only a successful verification and Notebook merge can publish a new checkpoint. The [catalog](src/cache/catalog.rs) keeps 256 recent entries plus up to four sorted files, with BLAKE3 checksums linking the manifest to each page read. A lookup follows a path through the index instead of loading a history-sized table. Details, limits and local filesystem assumptions are in [SECURITY.md](SECURITY.md#hardening-in-git-subprocess-calls-pins-and-caches). Losing a cache is a speed issue. Losing the **Notebook TSVs** loses evidence of what you previously saw.

## One canonical BLAKE3 identity

Every commit's BLAKE3 ID is computed over a canonical, signature-free byte representation (`src/canonical.rs`, specified in [SPEC.md](SPEC.md)):

- Blobs hash their raw file bytes under `CTX_FILE`.
- Trees encode sorted entries using 32-byte BLAKE3 IDs for blobs and subtrees under `CTX_DIR`.
- Commits replace Git `tree` and `parent` IDs with 64-hex BLAKE3 IDs and strip `bolt-tree`, `bolt-parent`, `bolt-gitlink`, `signet-tree`, `signet-parent`, `gpgsig`, and `gpgsig-sha256` headers before hashing under `CTX_COMMIT`.

That gives three useful properties:

- Adding or removing `bolt-tree`, `bolt-parent`, `signet-tree`, or `signet-parent` headers never changes a commit's BLAKE3 ID. (Adding or removing a `bolt-gitlink` header switches a submodule entry between legacy `0x01`/`0x03` and `0x02 || b3_commit`, which does change `b3_tree` and `b3_commit`; see [SPEC.md §5.1](SPEC.md#51-commit-scope-replacement-stripped-headers-and-tag-peeling).)
- Two commits differing only in their `gpgsig` / `gpgsig-sha256` signature share one BLAKE3 ID (`b3_commit` binds content, not signer identity; see [SPEC.md §5.2](SPEC.md#52-binding-independent-signature-and-approval-evidence-to-the-same-raw-commit)).
- Because the canonical object model omits SHA-1 IDs (except for unasserted submodules and any raw `mergetag` header), commits already carry a stable BLAKE3 identity across a SHA-1 → SHA-256 repository conversion.

The experimental pure-BLAKE3 storage engine lives in a separate repository ([git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3)) so `git-bolt` stays focused. [QUALITY.md](QUALITY.md) lists the modules and the single runtime dependency.

## Strengthening Git alongside SHA-256 mode

Git also offers a native `objectFormat = sha256` repository format. `git-bolt` complements it in two ways:

1. **Adopt today, convert when you can.** `git-bolt` works identically before, during, and after a SHA-1 → SHA-256 conversion, preserving the exact same 64-hex `b3_commit` ID across the conversion (for trees without unasserted submodules).
2. **Cryptographic diversity and clean domain separation.** Even on a native SHA-256 repository, `git-bolt` adds an independent 256-bit BLAKE3 commitment using native `derive_key` context separation for blobs, trees, and commits.

The trade-off is explicit: `git-bolt` is an additive overlay alongside Git's object store. Stock Git continues hashing objects with SHA1DC (or SHA-256) underneath, verification runs on machines where `git-bolt` is installed, and under optional `--stamp-commits`, locally signed commits require re-signing in `post-commit` (`bolt.resign = true` by default).

## Compatibility constraints

- **Native `[hook]` entries:** `git bolt enable` configures `hook.bolt-*` instead of `core.hooksPath`, leaving existing repository hooks, Husky, and `pre-commit` intact.
- **Untouched tag objects (under `--stamp-commits`):** Annotated tag objects are never rewritten with extra headers because `git -c fsck.extraHeaderEntry=error fsck` rejects custom tag headers. Instead, chain verification peels annotated tags (up to depth 64, verifying each declared target kind and rejecting cycles), while v2 anchor tags put `Bolt-Tree:` and `Bolt-Commit:` trailers inside the ordinary signed tag message body.
- **Signature preservation (under `--stamp-commits`):** Locally created signed commits (`gpgsig` in SHA-1 repos; `gpgsig-sha256` in SHA-256 repos) are re-signed with Git's configured backend when `bolt.resign = true`, verifying signer key/certificate equality across SSH, OpenPGP, and X.509; foreign signature headers, `bolt.resign = false`, failed re-signs, and the non-resigning library helper leave existing signatures untouched.
- **Stale vs. tampered detection (under `--stamp-commits`):** Repeating `<tree_oid>` inside `bolt-tree blake3 <tree_oid> <b3_tree>` distinguishes an un-hooked `git commit --amend` (`stale`) from a corrupted tree (`digest_mismatch`).

## Frozen format (`git-bolt-blake3-v1`)

The `git-bolt-blake3-v1` profile (header token `blake3`) is permanent: any future incompatible change to canonical encodings, context strings, or overlay semantics must allocate a new profile identifier and header token. [SPEC.md](SPEC.md) is the single normative definition for the canonical encodings, header grammar, shallow semantics, SHA-256 gitlinks (`0x03`), and v2 anchor/Notebook/pin formats.
