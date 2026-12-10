# Design

> Status: **Official 1.0** (Servil Software Factory). The `git-bolt-blake3-v1` format is frozen (see "Frozen decisions for 1.0" below); see [README.md](README.md) and [QUALITY.md](QUALITY.md) for status and caveats.

## Problem statement

Git identifies every blob, tree, commit, and tag by a SHA-1 hash. Practical SHA-1 collisions exist, so Git ships a collision-detecting SHA-1 implementation (SHA1DC) as a defense, while keeping 160-bit SHA-1 object IDs on disk and on the wire.

Moving an existing repository off SHA-1 has stalled for years on adoption friction. Any format switch that breaks stock `git`, GitHub, CI runners, or teammates who have not upgraded forces an all-or-nothing flag day that teams keep postponing.

git-bolt takes a smaller, immediate step: add BLAKE3 verification on top of ordinary SHA-1 Git repositories through native Git hooks, with zero visible friction for teammates who have not installed it.

## Why transparent mode is useful right away

An integrity overlay does not have to wait for 100% adoption before it starts protecting a repository.

In the Maya, Sam, and Dana workflow from [README.md](README.md):

- Maya installs `git-bolt` alone and keeps pushing ordinary commits to GitHub.
- Sam installs nothing and sees zero disruption.
- Dana installs `git-bolt` later and immediately verifies every commit Maya has already written.

Even while `bolt.missing` stays at its transparent default (`ignore`), every carrying commit Maya and Dana write locks its entire file tree and ancestor history under 256-bit BLAKE3. If forensic investigators disclose on some future Tuesday morning that SHA1DC-evading collisions have already been exploited in the wild — with nobody knowing how the attackers did it or how long they have had the capability — every file, directory, and ancestor commit already anchored by Maya and Dana's carrying commits is immediately verifiable with `git bolt fsck` and on `git fetch`.

When a team wants stronger guarantees later, the same tool scales up without changing the commit format — strict `bolt.missing` policies, digest-bound or signet-bound identifiers, and eventually migrating to a pure-BLAKE3 store are described in [ADVANCED.md](ADVANCED.md).

## One SHA-1-free BLAKE3 identity from day one

Every commit's BLAKE3 ID is computed over a canonical, SHA-1-free, signature-free byte representation (`src/canonical.rs`, specified in [SPEC.md](SPEC.md)):

- Blobs hash their raw file bytes under `CTX_FILE`.
- Trees encode sorted entries using 32-byte BLAKE3 IDs for blobs and subtrees under `CTX_DIR`.
- Commits replace SHA-1 `tree` and `parent` headers with 64-hex BLAKE3 IDs and strip `bolt-*`, `signet-*`, and signature headers before hashing under `CTX_COMMIT`.

That gives three useful properties:

- Adding or removing `bolt-tree`, `bolt-parent`, or `signet-*` headers never changes a commit's BLAKE3 ID. (One explicit exception: adding or removing a `bolt-gitlink` header switches a submodule tree entry between legacy `0x01 || sha1` and `0x02 || b3_commit`, which changes `b3_tree` and `b3_commit`; see [SPEC.md §5.1](SPEC.md#51-commit-scope-replacement-stripped-headers-and-tag-peeling).)
- Two commits that differ only in their `gpgsig` / `gpgsig-sha256` signature share one BLAKE3 ID (meaning `b3_commit` binds content only, not signer identity; see [SPEC.md §5.2](SPEC.md#52-binding-independent-signature-and-approval-evidence-to-the-same-raw-commit)).
- Because the canonical object model contains no SHA-1 references (except unmigrated submodules and any raw `mergetag` header), commits created today already have stable BLAKE3 identities if a team later moves to a pure-BLAKE3 repository engine.

For the exact commitment-binding and reliance boundaries — including what a digest does not bind (repository, branch, tag identity, review approvals, and host claims) and how to pair `b3_commit` with digest-bound tags (`<tag>+blake3-<64-hex>`) or external attestations — see [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries).

The experimental pure-BLAKE3 storage prototype and its benchmarks live in a separate repository ([git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3)) rather than inside `git-bolt`. Keeping the two separate lets `git-bolt` stay small and legible (about 6,030 lines of shipped Rust across eight single-responsibility modules: `hex.rs`, `canonical.rs`, `git.rs`, `cache.rs`, `sign.rs`, `chain.rs`, `hooks.rs`, and `main.rs`, with one direct runtime dependency) and avoids exposing overlay users to unfinished storage experiments.

One exception exists for submodules: if a submodule is not checked out locally at commit time (or if its local commit chain fails verification), its tree entry embeds its 20-byte legacy SHA-1 commit ID with a distinct tag byte (`0x01` instead of `0x02`). A SHA-1 collision inside an unmigrated submodule is therefore not detected.

## How git-bolt strengthens Git alongside SHA-256 mode

Git ships an `objectFormat = sha256` repository format (now hosted on GitHub as well) alongside an interoperability design for translating between SHA-1 and SHA-256 repositories. `git-bolt` is designed as an additional, backwards-compatible strengthening alongside Git's SHA-256 support:

1. **Install today, convert to SHA-256 when you can.** Installing `git-bolt` is fast, easy, and backwards-compatible with every tool and collaborator you already work with. Upgrading an existing SHA-1 (`SHA1DC`) repository to SHA-256 is a larger transition because rewriting object IDs can disrupt tools, forks, tags, submodules, or collaborators that interoperate with the repository. Whether you convert right away or later, `git-bolt` works the same way before, during, and after the transition—preserving the exact same 64-hex canonical BLAKE3 commit ID across a SHA-1 → SHA-256 conversion while continuing to anchor history in SHA-256.
2. **Cryptographic diversity, hash speed, and clean domain separation.** Even on a native SHA-256 repository, `git-bolt` adds an independent 256-bit BLAKE3 commitment over the canonical object graph alongside SHA-256. BLAKE3 hashes several times faster than SHA-256 and SHA1DC on a single core (and scales cleanly across cores in a pure-BLAKE3 store) while providing native `derive_key` context separation for blobs, trees, and commits without ad hoc prefixes.

The trade-off is equally clear: `git-bolt` is an additive overlay alongside Git's object format. Stock Git continues hashing objects with SHA1DC (or SHA-256) underneath, verification runs on machines where `git-bolt` is installed, and locally signed commits (`gpgsig` / `gpgsig-sha256`) require re-signing in `post-commit` (`bolt.resign = true` by default) to carry `bolt-*` headers while keeping their signatures valid.

## Compatibility constraints

- Native Git 2.56+ `[hook]` entries (`hook.bolt-*`) are used instead of `core.hooksPath`, so existing repository hooks, Husky, and pre-commit continue working undisturbed.
- Annotated tag objects are never modified, because `git -c fsck.extraHeaderEntry=error fsck` rejects custom headers on tags. Instead, annotated tags are peeled (up to depth 64, checking each declared target type and rejecting cycles) to verify the target commit.
- Locally created signed commits (`gpgsig`) are re-signed with Git's configured backend (`bolt.resign = true` by default; `bolt.resign = false` opts out), verifying signer key/certificate equality across SSH, OpenPGP, and X.509 and falling back to preserving the original signed commit untouched if re-signing fails; commits with `gpgsig-sha256` and calls to the low-level library helper `add_blake3_headers_to_commit` leave existing signatures untouched.
- Repeating `<tree_sha1>` inside `bolt-tree blake3 <tree_sha1> <b3_tree>` lets verifiers tell a stale header (for example, from a `git commit --amend` run while the hook was disabled) apart from a tampered tree.

## Frozen decisions for 1.0 (`git-bolt-blake3-v1`)

Recorded at the 1.0 design freeze. Changing any of these after 1.0 requires a new profile identifier, not a silent reinterpretation:

1. **Profile and headers.** The profile is `git-bolt-blake3-v1` (header token `blake3`). `bolt-tree`/`bolt-parent`/`bolt-gitlink` header grammar is as in `SPEC.md`; headers with any other algorithm token make the commit `Unsupported` under v1 — never partially verified.
2. **Canonical encodings.** Blob/tree/commit canonical bytes are exactly `SPEC.md` §2 (domain-separated `derive_key` contexts for file/directory/commit). Two different object graphs must never share canonical bytes; one graph must never yield two digests.
3. **Gitlink matching (C4).** Every `bolt-gitlink` header must match a gitlink entry in the commit's *root* tree; the check runs once, after the root tree is fully walked (never at intermediate subtrees). Unmatched headers are `Malformed`. Canonical tree entries keep the `0x01` (legacy SHA-1) vs `0x02` (asserted BLAKE3) tag distinction.
4. **Shallow semantics (I1).** `.git/shallow` grafts bound only the ancestry of plain tips verified without an expected digest; a graft never swallows a missing blob/tree/object, and `--no-shallow` refuses shallow histories outright.
5. **`bolt.missing` default.** Default is `ignore` (transparent adoption: plain commits never block local work). `error` is an opt-in coverage/hygiene policy for incoming tips — explicitly *not* an authentication boundary; authenticity comes only from out-of-band pins (`+blake3-<64-hex>` ref names or `--expect`).
6. **SHA-256 repositories.** Initially refused at 1.0 until native SHA-256 support shipped in 1.2.0 (`extensions.objectFormat = sha256`, with unmigrated SHA-256 submodule gitlinks tagged `0x03 || sha256[32]` in `SPEC.md` §2.2); unrecognized object formats remain refused at open (`src/git.rs`), never reinterpreted.
7. **`git-signet` boundary.** `signet-*` headers are stripped from canonical bytes exactly like signature headers; signer identity is a separate layer (`SPEC.md` §5) and no part of v1 commitments.
8. **Outcome determinism.** A verification outcome is a function of the stored objects, the shallow set, and the expected digest alone — never of walk order, caching, or session state.
