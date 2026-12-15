# Quality

Every protection below is stated beside what remains outside it.

## Dependencies and codebase layout

`git-bolt` consists of focused, `#![forbid(unsafe_code)]` Rust modules (`hex.rs`, `canonical.rs`, `git.rs` and `git/`, `cache.rs` and `cache/`, `sign.rs`, `chain/`, `hooks.rs`, `notebook.rs` and `notebook/`, `anchor.rs`, `pins/`, and `main.rs`) with a single direct runtime dependency:

- All platforms (Linux, macOS, and Windows) use `blake3-servil-core = "=0.20.0"` (with its companion `blake3-servil-version` crate).

`git-bolt` links no SHA-1 library, no compression library, no YAML crate, and no signature library. An independent pure-Go `git-bolt-blake3-v1` verifier exists in [`terraform-provider-gitbolt`](https://github.com/servil-software-factory/terraform-provider-gitbolt) (verified against [`vectors/v1.json`](vectors/v1.json)), alongside pure-Python BLAKE3 reference vectors in [`tools/blake3_ref.py`](tools/blake3_ref.py).

## Compiler checks (`Cargo.toml`)

- `unsafe_code = "forbid"`: keeps this crate within Rust's safe subset (does not apply to the BLAKE3 assembly dependencies).
- `unused_must_use = "deny"` and `unreachable_patterns = "deny"`: prevent silently ignored `Result` values and dead match arms.
- `clippy::correctness = "deny"` (with `clippy::all = "allow"`): fail builds on real Clippy correctness bugs without gating on noisy style churn.

Limit: compiler checks do not prevent panics from `.unwrap()` on broken invariants or out-of-memory aborts on huge inputs.

## Hazards, protections, and limits

For Git subprocess isolation, `.bolt/` SSRF/YAML hardening, ephemeral fetches, and hook cache validation, see [SECURITY.md › Hardening](SECURITY.md#hardening-in-git-subprocess-calls-pins-and-caches).

| Hazard | Protection | What remains outside it |
|---|---|---|
| Oversized metadata object or hook stdin causes unbounded allocation | Metadata reads (`tree`, `commit`, `tag`, `FETCH_HEAD`) and hook stdin are capped at 64 MiB; Notebook reads stream line-by-line up to 256 MiB. | Very large single trees under 64 MiB can still allocate several times their raw size when parsed. |
| Deeply nested or cyclic trees exhaust the stack | Tree walks are iterative with a depth limit of 4,096; tag peeling stops at depth 64 and rejects cycles. | Extremely wide single directories (millions of entries) can still consume substantial RAM. |
| Forged submodule carrying commit copied into `bolt-gitlink` | `resolve_local_gitlinks` verifies each checked-out submodule commit chain before recording its digest and propagates `Mismatch`/`Malformed` failures fail-closed. | Unchecked-out submodules fall back to their legacy Git commit ID (`0x01` in SHA-1 repos, `0x03` in SHA-256 repos). |
| Terminal escape or bidi-override injection from ref names or remote stderr | `sanitize_for_tty` replaces ASCII/Unicode control, line/paragraph separator, zero-width, and bidirectional-formatting characters with `?` before printing. | Raw bytes printed directly by stock `git` are unaffected. |
| Malformed Git tree, commit, tag, Notebook, workflow YAML, or `reference-transaction` inputs | Strict parsers rejecting invalid modes, unsorted or duplicate tree entries, uppercase hex, continuation lines on `bolt-* blake3` headers, symlinks, and malformed lines; seeded mutation fuzzing (`tests/parser_fuzz.rs`, 20k cases in CI) requires parsers to fail closed without panicking. | Seeded mutation fuzzing is finite; it does not prove the absence of panics on untested input shapes. |

## Causal testing and formal verification

- **Lean 4 proofs (`lean/`):** Machine-checked Lean 4.36.0 proofs (`lean/lean-toolchain`) covering canonical commit/tree encodings (`Canonical.lean`, `Tree.lean`), chain soundness under collision resistance (`Chain.lean`), equivalence of accepted pins and final Notebook rows under the [checkpoint assumptions](lean/README.md#checkpoint-equivalence-gitboltfrontierlean-33-and-62) (`Frontier.lean`), pre-canonicalization commit header validation (`CommitHeader.lean`), signed anchor tag `-----BEGIN ` truncation / duplicate-trailer rejection (`Anchor.lean`), `+blake3-<64-hex>` digest-pin parsing (`Pin.lean`), local Notebook parsing / collision detection / atomic merge (`Notebook.lean`), and workflow-pin remote specifier validation & additive policy overlay monotonicity (`Policy.lean`), kept synced to shipped Rust via 86 L3 differential conformance vectors (`lean/TestVectors.lean` ↔ `tests/lean_conformance.rs`, regenerated and diffed in Linux CI; reproduce locally with `cd lean && lake build && lake env lean --run TestVectors.lean`).
- **Red→green regression verification ([`cargo-causal`](https://github.com/servil-software-factory/cargo-causal)):** On every pull request, Linux CI applies only the PR's test diff onto the base commit and requires new regression tests for bug fixes to fail at runtime on the base commit and pass on the PR commit.
- **Hook equivalence and work counts ([`tests/frontier.rs`](tests/frontier.rs)):** Real SHA-1 and SHA-256 repositories, isolated Notebooks and comparison with `GIT_BOLT_NO_CACHE=1`. Tests exercise repeat updates, merges, changed paths, stamps, gitlinks, tags, repacks, lost files, cold replay and concurrent writers. On Unix a Git wrapper counts actual `cat-file` requests. A 600-commit fixture requires one body request per commit cold, zero bodies at the same tip, and just the new commit on an empty child. Reproduce with `cargo nextest run --locked --test frontier` (Git 2.56+).
- **Planted-fault controls ([`tools/controls.py`](tools/controls.py)):** Runs a clean baseline and requires a runtime test failure for each of 40 individual changes. The 20 original controls cover commit and tree validation, ref policy, shallow boundaries, cache checksums, signing, submodules, Git directory selection, the Notebook, anchor tags and workflow pins. The 20 checkpoint controls require a specific test to fail for each change to header status, coverage, parent comparisons, checksums, physical storage or Notebook continuity.

Limit: these tests check observable examples. The Lean proofs do not model the Rust cache implementation, filesystems or concurrent Git processes. A work count is not a wall-clock guarantee.

## Pre-registered and published AI auditing

Before every major release, `git-bolt` undergoes a three-stage **pre-registered and published AI security audit** across independent frontier model families (specified in the [Servil Software Factory Manual, Chapter 5](https://github.com/servil-software-factory/.github/blob/main/manual/05-preregistered-audits.md)) so anyone can verify that nothing was cherry-picked or buried:

1. **Stage 1 — Public pre-registration before spending a token:** We commit `audits/<release>/PREREGISTRATION.md`, `manifest.json`, the prompt template, and the exact rendered `prompts.json` (pinning the target commit SHA, canonical `git-bolt` BLAKE3 ID, exact model identifiers, reasoning settings, and clean-room code partitions) and timestamp them externally (immutable digest-bound Git tag, public posts, and Internet Archive Wayback Machine) before the first API call runs.
2. **Stage 2 — Private execution and remediation:** Every pre-registered run executes verbatim under a short private embargo while findings are verified at primary source. Every confirmed vulnerability affecting users is fixed with automated `cargo-causal` regression tests before raw transcripts are released.
3. **Stage 3 — Complete unedited publication:** We publish `audits/<release>/REPORT.md` (with a full disposition ledger mapping every finding to its fix or documented boundary, plus wall-clock time, prompt/reasoning/output token counts, and exact USD spend), `runs.json`, and **every unedited raw transcript** under `audits/<release>/raw/`—including incomplete runs, token-ceiling hits, or model refusals.

### The v2.0.0 audits (Round 1 & Round 2)

Three AI model families (`anthropic/claude-fable-5.2`, `google/gemini-4-neon`, `openai/gpt-6.3-astra`) audited `git-bolt` v2.0.0 across two full pre-registered rounds covering 100% of `src/` and `SPEC.md` (four clean-room partitions per round):

- **Round 1 (candidate `700ce73f`, 12 runs, `$17.11` USD):** [`PREREGISTRATION.md`](audits/v2.0.0/PREREGISTRATION.md), [`manifest.json`](audits/v2.0.0/manifest.json), [`prompts.json`](audits/v2.0.0/prompts.json), [`REPORT.md`](audits/v2.0.0/REPORT.md), [`runs.json`](audits/v2.0.0/runs.json), and all 12 unedited transcripts under [`audits/v2.0.0/raw/`](audits/v2.0.0/raw/). All verified Critical (2/2), High (15/15), Medium, and Low findings were fixed with regression tests before publication.
- **Round 2 (post-remediation / post-refactor / post-dogfood candidate `52b9cc78`, 15 attempts across 12 runs, `$19.99` USD):** [`PREREGISTRATION.md`](audits/v2.0.0-r2/PREREGISTRATION.md), [`manifest.json`](audits/v2.0.0-r2/manifest.json), [`prompts.json`](audits/v2.0.0-r2/prompts.json), [`REPORT.md`](audits/v2.0.0-r2/REPORT.md), [`runs.json`](audits/v2.0.0-r2/runs.json), and all 15 unedited attempt transcripts under [`audits/v2.0.0-r2/raw/`](audits/v2.0.0-r2/raw/). All verified Critical (1/1), High (5/5), Medium, and Low findings were fixed with regression tests before publication.

Limits: the two pre-registered audits examined candidates `700ce73f` and `52b9cc78`, while the final remediation commit (`004ef4f7`) was verified by `cargo-causal`, 121 integration/unit tests, 20 planted-fault controls, and 12 clean-`$HOME` smoke scenarios.

## Tested platforms and CI

- **Linux (`ubuntu-24.04`):** `tools/land.py` (including all 40 `tools/controls.py` planted-fault checks and the clean-`$HOME` real-user smoke suite), `cargo package --locked --no-verify`, Lean 4 proof build and test-vector diff, and hash-pinned `cargo-causal` on PRs.
- **macOS (`macos-15`):** `tools/land.py --skip-controls` (native build, `nextest`, and clean-`$HOME` smoke suite).
- **Windows (`windows-latest`):** `tools/land.py --skip-controls`, locked `cargo install`, and release binary build + SHA-256 sidecar verification.
- **Org-wide supply-chain checks:** `cargo-deny`, `cargo-vet`, and strict `git-bolt` commitment verification on every pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md#required-checks) to reproduce all gates locally.
