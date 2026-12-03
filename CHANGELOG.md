# Changelog

All notable changes to `git-bolt` are documented in this file.

## 1.2.1 — 2026-12-03

Patch release fixing global `git clone` under Git 2.56+ native hooks, adding an end-to-end
clean-`$HOME` real-user smoke suite, and landing a `1.x`-compatible simplicity and
consistency pass backed by a fresh-context two-family cumulative RC audit
(`openai/gpt-6.2-astra` + `anthropic/claude-fable-5.2`). Preserves 100% of the frozen
`git-bolt-blake3-v1` format and `1.x` public library API.

### Fixed
- **Global `git clone` under native hooks (`#75`, `#76`):** `reference-transaction` now
  honors Git's explicit `GIT_DIR` when invoked during `git clone` from a non-Git directory
  or from inside another repository (both SHA-1 and SHA-256), leaving `work_tree_path`
  unset in explicit-`GIT_DIR` mode (saving an extra `git rev-parse` subprocess and ensuring
  the caller's cwd is never treated as the cloned work tree).
- **Fail-closed `post-merge` remote check:** `head_on_remote` now returns an error if
  `git for-each-ref --contains` fails rather than authorizing `post-merge` stamping.
- **SHA-256 hint accuracy:** `verify_checked_out_submodules` on a SHA-256 repository now
  names the exact replacement `verify_checked_out_submodules_oid_with_options`.

### Changed & Added
- **Clean-`$HOME` real-user smoke suite (`#78`):** `tools/smoke_user_env.py` installs the
  compiled `git-bolt` binary into an isolated temporary `bin/` + `$HOME`, runs
  `git bolt enable` once globally, and verifies 11 real-user Git 2.56+ workflows (`clone`,
  shallow `--depth=1` + `--no-shallow`, `--recurse-submodules`, `fetch`/`pull`, tampered
  clone/fetch rejection, `rebase`, `worktree`, digest-bound tags, native SHA-256, and
  `disable`), wired into `tools/land.py` alongside planted-fault Control #16.
- **1.x Simplicity & Consistency Pass (`#79`):** skipped the empty last-pack OID scan in
  `cache::check_disjoint`, introduced zero-allocation streaming `HeaderBlocks` and shared
  `TreeOrderValidator`, unified `bolt-*` header dispatch and staged verification
  publication, added additive `CommitmentStatus::failure_message()` / `is_failure()`,
  `StoreError::missing_msg()`, and `From<ChainError/StoreError> for String`, reused
  already-parsed `HEAD` on `post-merge`, documented the `verify` CLI alias, and synced
  `SPEC.md` to `1.x` dual-format (`sha1`/`sha256`) rules.
- **Docs (`#77`):** framed `git-bolt` clearly as additive strengthening alongside Git's
  native SHA-256 support.

## 1.2.0 — 2026-12-02

Frictionless, automatic deployment across **both SHA-1 and native Git SHA-256 repositories**
(`extensions.objectFormat = sha256`) from a single `git bolt enable`. Backed by a
two-family release-candidate delta audit (`openai/gpt-6.2-astra` + `anthropic/claude-fable-5.2`)
and synchronized Lean 4 formal proofs. Preserves 100% of the frozen `git-bolt-blake3-v1`
format and `1.x` public library API.

### Added
- **Full native Git SHA-256 repository support (`#70`):**
  - Every hook (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`) and
    every CLI command (`enable`, `disable`, `check`, `id`, `fsck`, `coverage`, `policy`)
    detects `extensions.objectFormat` automatically per repository and behaves identically
    in SHA-1 and SHA-256 repositories with zero per-repo configuration.
  - **Canonical BLAKE3 ID invariance across SHA-1 → SHA-256 migration:** converting a
    carrying SHA-1 repo to SHA-256 (`git fast-export --all | git fast-import`) preserves
    the exact same 64-hex canonical BLAKE3 commit ID (for trees without unasserted
    submodules), and new SHA-256 commits anchor migrated history via that identical
    BLAKE3 ID (`tests/sha256_repo.rs`).
  - **Signed commits in SHA-256 repos:** automatically re-signs `gpgsig-sha256` headers
    under `bolt.resign = true` while rejecting foreign `gpgsig` headers.
  - **Format-isolated local disk cache (`GBC2`):** SHA-256 packfile `.idx` v2 (32-byte
    OIDs) and loose-object caching under separate `GBC2` magic (`GBC1` for SHA-1).
  - **Unmigrated SHA-256 submodule gitlink tag (`0x03 || sha256[32]`):** specified in
    `SPEC.md §2.2` and formally proved domain-separated from `0x01` (legacy SHA-1) and
    `0x02` (asserted BLAKE3) in Lean 4 (`#72`, zero `sorry`), with 11/11 Lean→Rust L3
    differential conformance vectors.
  - **Format-aware `1.x`-compatible library API:** new `ObjectFormat`, `GitOid`,
    `VerifyReportOid`, `AncestryCoverageOid`, `GitlinkTargetOid`, `CanonicalTreeEntryOid`,
    and `*_oid` functions. All existing `1.x` SHA-1 public types and functions remain
    unchanged and fail closed if called on a SHA-256 repository.
- **Idempotent global/local `git bolt enable` (`--replace-all`):** re-enabling after an
  upgrade overwrites cleanly even if duplicate hook entries existed in `.gitconfig`.

### Changed
- **Simplicity Pass (`#71`):** deleted the 92-line duplicate `tree_has_gitlink` iterative
  DFS (reusing count-only `walk_tree(ctx: None)`) and `DiskCache::load_existing` wrapper
  (−99 net LOC).

## 1.1.0 — 2026-12-02

Driven directly by early user and dogfooding feedback after 1.0.0, backed by a 7-run
three-family security/correctness/simplicity audit and a fresh-context two-family
release-candidate delta audit (`openai/gpt-6.2-astra` + `anthropic/claude-fable-5.2`).
Preserves the frozen `git-bolt-blake3-v1` format and 1.x public library API.

### Added
- **Signed-commit re-signing by default (`bolt.resign = true`, `#65`, `#66`):**
  - Responds to real-world trial feedback from users with `commit.gpgsign = true`:
    locally created SSH, OpenPGP, and X.509 signed commits are automatically stamped
    with `bolt-*` headers and re-signed with the same key so `git verify-commit` and
    GitHub "Verified" badges now cover 256-bit BLAKE3 commitments too.
  - Cryptographically verifies BOTH the original signature over the stripped payload and
    the replacement signature over the carrying payload (`ssh-keygen -Y check-novalidate`,
    `gpg`/`gpgsm --verify` requiring a single `VALIDSIG` with zero error/expiry/revocation
    statuses), enforces exact signer-key identity matching, rejects concatenated
    multi-signature armor, and never invokes a shell for `gpg.ssh.defaultKeyCommand`.
  - Users with hardware-touch keys who prefer single-touch signing can set
    `git config bolt.resign false` (preserving existing signatures with a clear stderr notice).
- **Pack- and loose-bound local digest cache for hooks (`#54`):**
  - Responds to user feedback on a 1,114-commit monorepo where per-commit stamping took
    1.2–1.6 s: adds a strictly local, BLAKE3-checksummed `<common_dir>/bolt-cache` bound to
    immutable packfile hashes and file fingerprints (requiring whole-store OID disjointness
    for composite tree/commit entries and persisting only on hook success; disable with
    `GIT_BOLT_NO_CACHE=1`). Cuts warm monorepo commits by >30× while keeping explicit audit
    commands (`fsck`, `check`, `id`, `coverage`) strictly raw-byte memory-only.
- **Post-commit BLAKE3 + final SHA-1 stderr output (`#60`):**
  - Responds to user feedback requesting immediate visibility of the stamped commit's
    canonical 64-hex BLAKE3 ID and final SHA-1 right after `git commit`, while documenting
    stock Git's pre-hook summary ordering in `README.md` (with upstream Git patch
    `gitgitgadget/git#2347` submitted to refresh Git's summary OID natively).

### Changed
- **Two dedicated Simplicity Passes (`#64`, `#67`):** collapsed parallel `DigestCache`
  maps, unified tree/header/batch/signing/CLI boilerplate, and added single-`rev-parse`
  `GitRepo::open_if_sha1` + shared `stamp_head` hook execution (removing 1–2 `git`
  subprocess spawns per hook) with zero 1.x public API breakage.
- **Lean 4 formal verification (`lean/GitBolt/Chain.lean`):** replaced the list-based
  chain relation with an explicit DAG store (`CommitStore`, `DagLinked`, executable
  `verifyDag`/`verifyTip`), non-trivial soundness/completeness proofs, an end-to-end
  collision-resistance composition theorem (`verified_tip_determines_commit_under_cr`),
  and position-sensitive linear, merge-diamond, swapped-parent, and tampered-parent
  witnesses (0 `sorry`, built in CI).
- **Expanded planted-fault controls (`tools/controls.py`):** increased from 7 to 15
  controls covering signing verification, signer-key equality, tip-pin comparison,
  duplicate headers/tree entries, unmatched gitlinks, tag target types, and cache checksums.

### Fixed
- **User-reported bugs & docs (`#51`, `#53`, `#55`, `ops#53`):** `git bolt fsck` now counts
  verified carrying commits reachable beneath plain ref tips (`#53`); mismatch errors
  explain non-collision causes and rejected-fetch cleanup (`#51`); partial/promisor clones
  (`--filter=blob:none`) emit an actionable missing-object hint (`git fetch --refetch --no-filter`);
  `README.md` documents Git 2.56 cherry-pick/rebase stamping and pre-hook summary ordering
  accurately (`#55`).
- **Audit hardening (Round 3, Round 4, and RC 1.1.0 Delta Audits):**
  - Scrubbed inherited Git environment variables across all subprocess opens; anchored
    submodule containment to canonical superproject worktree + `common_dir`; added
    memoized object-only `tree_has_gitlink` pruning so large 0-submodule repos never hit
    the checkout scan budget.
  - Bound `VerifySession` to `(common_dir, shallow)` to prevent cross-repo cache reuse;
    staged commit digests until full verification passes; kept checking all sibling merge
    arms above `.git/shallow` grafts so a graft on one arm never masks a missing blob on
    another; made `verify_checked_out_submodules_with_options` idempotent/atomic.
  - Rejected symbolic ref targets under `+blake3-<64-hex>` pinned refnames, conflicting
    repeated `--expect` flags, malformed `blake3-` pin tokens (while allowing descriptive
    hyphenated branch names), and detached corrupt `HEAD` in `fsck`; hardened `post-merge`
    to require positive reflog evidence of a local merge commit.

## 1.0.0 — 2026-12-01

First crates.io release and first Git release tag (`v1.0.0+blake3-<64-hex>`, digest-bound).
Promoted to **Official** under the Servil Software Factory promotion checklist:

- **Design frozen:** the `git-bolt-blake3-v1` profile, canonical encodings, gitlink matching,
  shallow semantics, `bolt.missing` default, SHA-256 refusal, and git-signet boundary are
  recorded as frozen decisions in `DESIGN.md`; any change requires a new profile identifier.
- **Audit rounds closed:** the Fable 5.2 audit backlog (#21-#24), the C9 conformance-vector
  expansion (14 positive + 6 reject vectors), and a fresh cross-family audit round (#41)
  with confirmed items fixed (truncated-pin rejection, Git-env scrubbing) are all landed.
- **Parser fuzzing:** deterministic mutation fuzzing (20k seeded cases) covers every public
  parser in CI; all parsers fail closed without panicking.
- **Formal verification:** Lean 4 proofs of the canonical/commitment core (L1 canonical
  invariance, L2 commitment binding and chain soundness under an explicit BLAKE3
  collision-resistance assumption) plus L3 Rust↔Lean differential conformance, all built
  in CI with a pinned toolchain.
- **Landing integrity:** multi-commit carrying PRs are landed by fast-forward replay only
  (GitHub rebase-merge rewrites committer timestamps and breaks `bolt-parent` chains, #36).

## Pre-1.0 (0.5.0, unpublished)

### Added
- **Normative commitment specification & standalone conformance vectors (`#11`, `#14`):**
  - Added normative `SPEC.md §5` (*What a Git Bolt Commitment Binds*) documenting reliance boundaries and digest-bound tag pinning (`<tag>+blake3-<64-hex>`).
  - Defined canonicalization profile ID `git-bolt-blake3-v1` (`CANONICAL_PROFILE_ID`, `HEADER_ALGO_TOKEN`), standalone `vectors/v1.json` (9 positive and 4 negative test vectors computed via independent pure-Python `tools/blake3.py`), and `tests/conformance.rs`.
- **Structured verification API, ancestry & submodule coverage (`#12`, `#13`):**
  - Added `CommitmentStatus` (`Verified`, `Absent`, `Stale`, `Unsupported`, `Malformed`, `DigestMismatch`), `VerifyReport::require_verified()`, `unknown_companion_algorithms`, and distinct `StoreError` (`Missing` vs `Failed`) via `inspect_commit_chain` / `inspect_commit_chain_in_session`.
  - Added per-tip `AncestryCoverage` (`CompleteToRoots` vs `ShallowBoundary { grafts }`) preserved across shared `VerifySession` cache hits and arbitrary tip order.
  - Added 3-tier `SubmoduleCoverage` (`legacy_sha1_gitlinks`, `asserted_blake3_gitlinks`, `verified_submodules`), `verify_checked_out_submodules`, and `git bolt check --strict --verify-submodules --json`.
- **Factory QA bar & reproducible release tooling (`#7`):**
  - Added zero-exemption `cargo-deny` + `cargo-vet` supply-chain policy gate (`deny.toml`, `supply-chain/`, `tools/dependency_policy.py` with planted-fault controls) and multi-platform CI (`ubuntu-24.04` + `macos-15`).
  - Added `tools/release.toolchain` and `tools/crates-release.sh` for fresh-clone, `--frozen`, exact-toolchain `.crate` packaging with `.sha256` and `.b3` sidecar digests.
  - Added `CHANGELOG.md` and explicit Git 2.56+ upgrade guidance in `README.md` (`#3`).

### Changed
- **Upgraded BLAKE3 dependency (`#4`):** pinned `blake3-servil-core = "=0.12.0"`.
- **Fast shared-session verification (`#5`, `#6`):** shared `VerifySession` across refs in `fsck`, `coverage`, and `verify_ref_batch` (cutting `fsck` on 1,322 refs from ~26 s to ~0.2 s) and truncated `git bolt coverage` plain-tip output to 10 lines by default (`--verbose` prints all).

### Fixed
- **Audit hardening (`git-bolt@660f765` GPT Astra audit, H1–H2 & M1–M10):**
  - **H1:** `git bolt id` now verifies carrying commits instead of hashing unverified headers.
  - **H2:** `__hook-reference-transaction` exits early on symbolic-only updates (such as `git init` creating `HEAD`) before opening `.git`.
  - **M1 / M2 / M8:** fixed `GitRepo::work_tree()` CWD query bug, verified checked-out submodules against `bolt-gitlink`, and corrected `DESIGN.md` `bolt-gitlink` invariance notes.
  - **M3 / M4:** under `bolt.missing = ignore`, local operational/branch refs fast-skip only genuinely `Plain` commits so tampered carrying commits landing directly on `refs/heads/*` are caught; strict `error`/`warn` modes keep local operational refs (`git stash`, `git notes`, `git reset`) working cleanly.
  - **M6:** mixed shallow histories (carrying tip over plain `.git/shallow` graft) now verify cleanly when shallow mode is allowed, reporting `AncestryCoverage::ShallowBoundary`, while `--no-shallow` continues to fail closed.
  - **M7:** all four global hooks stand aside cleanly on explicit Git SHA-256 repositories while still failing closed on SHA-1 repos.
  - **M9 / M10:** added causal regression tests covering carrying-ancestor tree tampering, bare-repo `refs/heads/*` enforcement, and non-FF vs fast-forward `post-merge`; hardened `tools/causal_check.py` to classify 0-test runner failures as `INFRA_ERROR` rather than `RUNTIME_FAIL`.
