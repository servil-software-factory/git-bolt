# Changelog

All notable changes to `git-bolt` are documented in this file.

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
