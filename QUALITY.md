# Quality

> Status: **Official 1.1** (Servil Software Factory). Audited by repeated cross-family AI audit rounds (including a 7-run three-family audit and a fresh two-family 1.1.0 release-candidate delta audit) and Lean 4 DAG proofs of the canonical core; no human security audit yet. See [README.md](README.md).

Following the Servil Software Factory manual, every protection layer below is stated beside what remains outside it.

## Dependencies and codebase size

`Cargo.lock` contains three entries total:

- `git-bolt` (this crate, ~6,030 lines of shipped Rust across eight focused modules: `hex.rs`, `canonical.rs`, `git.rs`, `cache.rs`, `sign.rs`, `chain.rs`, `hooks.rs`, and `main.rs`)
- `blake3-servil-core = "=0.12.0"` (the only direct runtime dependency, providing single-threaded BLAKE3 hashing)
- `blake3-servil-version` (a small version-constant crate depended on by `blake3-servil-core`)

`git-bolt` links no SHA-1 library, no compression library, and no signature library.

## Compiler and script checks

### Rust and Clippy lints (`Cargo.toml`)

- `unsafe_code = "forbid"`: keeps memory safety within Rust's safe subset (outside `blake3-servil-core`'s own SIMD assembly).
- `unused_must_use = "deny"` and `unreachable_patterns = "deny"`: prevent silently ignored `Result` values and dead match arms.
- `clippy::correctness = "deny"` and `clippy::suspicious = "deny"`: fail builds on likely logic bugs.
- `clippy::cast_possible_truncation = "deny"`, `clippy::cast_sign_loss = "deny"`, and `clippy::cast_possible_wrap = "deny"`: forbid silent narrowing or sign-changing integer casts (`as`) when parsing sizes and counts, forcing explicit `try_from` conversions.

Limit: these lints do not prevent panics from `.unwrap()` on impossible-looking invariants or out-of-memory aborts on huge inputs.

### Shipped-code safety counts (`tools/counts.py`)

Run by `tools/land.py` and CI (not by `cargo build`). It strips comments, strings, and `#[cfg(test)]` blocks from `src/**/*.rs` and enforces zero count for:

- `unsafe_blocks`: matches `Cargo.toml`'s forbid rule across shipped files.
- `debug_asserts`: invariants worth checking must run in release builds too, not vanish when compiled with `--release`.
- `truncation_allows`: prevents local `#[allow(clippy::cast_possible_truncation)]` overrides.
- `drop_impls`: keeps teardown crash-only, relying on OS process/pipe cleanup rather than custom `Drop` handlers.

`tools/counts.py --self-test` verifies that four planted violations are caught. The script raises `RuntimeError` explicitly rather than relying on Python `assert`, which `python3 -O` strips.

## Hazards, protections, and limits

| Hazard | Protection in 1.1.0 | What remains outside it |
|---|---|---|
| Repository redirects `git cat-file` via replace refs or lazy promisor fetches | Every Git subprocess sets `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. | Malicious `.git/config` hooks or a compromised `git` binary on `PATH` are outside scope. |
| Poisoned or stale on-disk digest cache | Explicit audit commands (`git bolt fsck`, `git bolt check`, `git bolt id`, `git bolt coverage`) remain strictly raw-byte memory-only and never read or write `.git/bolt-cache`. Hook paths (`post-commit`, `post-merge`, `post-rewrite`, `reference-transaction`) use a strictly local, BLAKE3-checksummed `<common_dir>/bolt-cache` bound to immutable packfile hashes and `(dev, ino, size, mtime, ctime)` fingerprints (plus loose-object fingerprints with a 1-second racy-git smudge boundary), requiring whole-store OID disjointness for composite tree and verified-commit entries and persisting only on success (`GIT_BOLT_NO_CACHE=1` disables it). | Relies on local `.git/` directory integrity (already out of scope alongside `.git/config` hooks) and absence of silent in-place bit-rot inside an existing packfile without changing its file fingerprint (caught by `git bolt fsck` or `git fsck`). |
| Oversized metadata object or hook stdin causes unbounded allocation | Metadata reads (`tree`, `commit`, `tag`) and hook stdin are capped at 64 MiB; larger inputs return an error. | Streaming blobs are hashed in 16 KiB chunks, but very large single trees under 64 MiB can still allocate several times their raw size when parsed. |
| Deeply nested or cyclic trees exhaust the stack | Tree walks are iterative with an explicit depth limit of 4,096; tag peeling stops at depth 64 and rejects cycles. | Extremely wide single directories (millions of entries) can still consume substantial RAM. |
| Forged submodule carrying commit copied into `bolt-gitlink` | `resolve_local_gitlinks` runs `verify_commit_chain` on each checked-out submodule commit before recording its digest. | Unchecked-out submodules still fall back to legacy 20-byte SHA-1 gitlinks (`0x01`). |
| Terminal escape or bidi-override injection from ref names | `sanitize_for_tty` replaces ASCII/Unicode control and bidirectional-formatting characters with `?` before printing. | Raw bytes printed by stock `git` itself are unaffected. |
| Malformed Git tree, commit, tag, or `reference-transaction` inputs | Strict parsers rejecting invalid modes, unsorted or non-adjacent duplicate tree entries, uppercase hex, padded config values, and malformed transaction lines; deterministic mutation fuzzing (`tests/parser_fuzz.rs`, 20k seeded cases in CI) requires every parser to fail closed without panicking. | Mutation fuzzing is seeded and finite; it does not prove the absence of panics on untested input shapes. |

## Causal testing (`cargo-causal` + cross-family review)

`git-bolt` adopts Causal Testing from the Servil Software Factory manual in two halves:

1. **Deterministic red→green split verification ([`cargo-causal`](https://github.com/servil-software-factory/cargo-causal))**: checks out `BASE` in a detached temporary worktree, applies only the test diff from `BASE..HEAD`, runs `cargo nextest run --locked` on `BASE` (requiring at least one new/modified test to fail at runtime — not merely fail to compile — in `fix` mode), and then runs the same tests on `HEAD` (requiring every witness test to pass). Supports explicit `Causal-Mode:` commit trailers (`fix`, `api`, `perf`, `refactor`). CI builds hash-pinned `servil-software-factory/cargo-causal` and runs it on every pull request with `--github-step-summary`.
2. **Cross-family adversarial review + independent oracle vectors**: a fresh-context review from a different model family plants semantic faults and inspects parsers, hook invariants, and test gaps against `SPEC.md`. In 0.5.0, this pass surfaced 11 concrete bugs (including non-adjacent duplicate file/directory tree names, tag type mismatches returning `NotACommit`, unverified submodule `bolt-gitlink` publishing, `fsck` swallowing peel errors, squash `post-merge` and non-HEAD `post-rewrite` rewrites, `committer` continuation splitting, and padded config trimming) — all fixed and verified with a causal `RUNTIME_FAIL -> PASSED` receipt, alongside independent pure-Python BLAKE3 (`tools/blake3.py`) reference vectors at `0`, `16,384`, and `16,385` bytes and for `0x01`/`0x02` gitlink tree entries.

Limit: causal testing verifies that every fix has a real failing witness and surfaces semantic bugs that syntax-level mutation misses, but it is not exhaustive formal verification or fuzzing.

## Planted-fault controls (`tools/controls.py`)

`tools/controls.py` copies the repository to a temporary directory, disables one check at a time, and requires `cargo nextest run --locked` to fail (exit code 100 with a failing test) for each of the 16 planted faults:

1. `skip_bolt_tree_compare` (`src/chain.rs`) — disables `bolt-tree` mismatch check.
2. `skip_bolt_parent_compare` (`src/chain.rs`) — disables `bolt-parent` mismatch check.
3. `ignore_missing_error_policy` (`src/hooks.rs`) — ignores `bolt.missing = error`.
4. `ignore_malformed_ref_tx_line` (`src/hooks.rs`) — skips malformed `reference-transaction` stdin lines.
5. `disable_no_shallow_enforcement` (`src/chain.rs`) — ignores `--no-shallow` in `git bolt check`.
6. `allow_conflicting_expect_pin` (`src/hooks.rs`) — lets `--expect` silently override a conflicting `+blake3-` refname pin.
7. `ignore_cache_checksum_check` (`src/cache.rs`) — bypasses the BLAKE3 integrity checksum on `.git/bolt-cache`.
8. `skip_ssh_pubkey_match` (`src/sign.rs`) — disables SSH signer public-key equality check on re-sign.
9. `skip_gpg_like_signer_match` (`src/sign.rs`) — disables OpenPGP/X.509 verified `VALIDSIG` fingerprint equality check on re-sign.
10. `skip_orig_ssh_sig_verify` (`src/sign.rs`) — disables cryptographic verification of the original SSH signature before re-signing.
11. `skip_tip_digest_compare` (`src/chain.rs`) — disables tip-pin expected BLAKE3 digest comparison.
12. `skip_unmatched_gitlink_reject` (`src/chain.rs`) — disables `C4` unmatched `bolt-gitlink` header rejection.
13. `skip_dup_tree_entry_reject` (`src/canonical.rs`) — disables duplicate tree entry name rejection.
14. `skip_tag_type_check` (`src/chain.rs`) — disables annotated tag declared-vs-actual target type validation.
15. `skip_dup_bolt_tree_reject` (`src/chain.rs`) — disables duplicate `bolt-tree blake3` header rejection.
16. `ignore_git_dir_in_ref_tx` (`src/hooks.rs`) — ignores Git's explicit `GIT_DIR` when invoked during `git clone` from a non-Git directory.

Limit: these 16 controls confirm that the core verification and signing checks are exercised by integration tests; they do not cover every branch in the codebase.

## Tested platforms and CI

- Local development: macOS on Apple Silicon (`Darwin arm64`), Git 2.56.1.
- CI (`.github/workflows/ci.yml`): GitHub Actions `ubuntu-24.04` (full `tools/land.py`, including planted-fault `tools/controls.py`, Lean proofs, package check, and hash-pinned `cargo-causal` on PRs) and `macos-15` (`tools/land.py --skip-controls`: native build, nextest, and clean-`$HOME` real-user smoke suite), alongside the org-level `git-bolt` required workflow enforcing strict BLAKE3 commitments on PR commits.
- Windows: untested.

## Reproducing checks locally

Prerequisites: Rust stable toolchain, `cargo-nextest`, Python 3, and Git 2.56+.

`tools/land.py` is a check-only gate (it never modifies git branches or pushes):

```sh
python3 tools/land.py --skip-clean-check   # check uncommitted changes
python3 tools/land.py                      # check a clean committed tree
cargo causal --base HEAD~1 --locked        # verify RED->GREEN causality of latest commit (servil-software-factory/cargo-causal)
```

`tools/land.py` runs `cargo fetch --locked`, `cargo fmt -- --check`, `tools/counts.py`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo doc --no-deps --locked` with `RUSTDOCFLAGS="-D warnings"`, `cargo nextest run --locked`, `cargo test --doc --locked`, and `tools/controls.py`.

## Not yet done

- No human security or code audit.
- Independent pure-Go `git-bolt-blake3-v1` verifier exists in [`terraform-provider-gitbolt`](https://github.com/servil-software-factory/terraform-provider-gitbolt) (verified against the `vectors/v1.json` conformance vectors), alongside pure-Python BLAKE3 vectors in `tools/blake3.py`.
