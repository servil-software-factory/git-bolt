# Contributing

## Prerequisites

- Rust stable toolchain (edition 2024, MSRV 1.89) with `rustfmt` and `clippy`
- `cargo-nextest`
- Git 2.54 or newer (required for native config hooks exercised by the integration and smoke suites)
- Python 3
- Optional for local red→green verification: [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal) (also run automatically on pull requests in Linux CI)

## How to propose a change

Open an issue or pull request describing the problem and the proposed change. Reviews may include automated or cross-family AI review passes alongside maintainer review.

Contributions are accepted under the repository's four-license choice ([MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL), or [BOSL-1.0](LICENSE-BOSL.txt)).

## Required checks

Run the local landing gate before opening a pull request:

```sh
python3 tools/land.py --skip-clean-check   # while iterating on uncommitted work
python3 tools/land.py                      # on a clean committed tree before landing
cargo causal --base main --locked          # optional locally; runs in Linux CI on PRs
```

`tools/land.py` is check-only (it never modifies branches or pushes). It runs every local gate in order:

1. `cargo fetch --locked`
2. `cargo fmt -- --check`
3. `cargo clippy --all-targets --locked -- -D warnings` (`unsafe_code = "forbid"`, `unused_must_use = "deny"`, `unreachable_patterns = "deny"`, `clippy::correctness = "deny"`)
4. `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`
5. `cargo nextest run --locked`
6. `cargo test --doc --locked`
7. `python3 tools/smoke_user_env.py` (clean-`$HOME` real-user shell scenarios)
8. `python3 tools/controls.py` (verifies all 20 planted-fault controls fail the test suite)

Linux CI additionally runs `cargo package --locked --no-verify`, the Lean 4 proof build and test-vector diff (`lean/`), `cargo-deny`/`cargo-vet`, and `cargo-causal`.

## Prove the test catches the bug

For bug fixes and behavior changes, write your regression test against the existing public API so [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal) can prove that the test fails at runtime on the base commit and passes on yours. For changes that legitimately cannot show a runtime failure on the base commit (a new public API, a performance change, or a pure refactoring/docs change), add the commit trailer documented in the `cargo-causal` README.

## Rules to keep in mind

- Keep `git-bolt` small and focused on the stock-Git overlay. Pure-BLAKE3 storage work belongs in [git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3).
- Run integration tests via `cargo nextest run --locked`, not plain `cargo test`. A guard test (`aaa_require_nextest`) fails under plain `cargo test` because `nextest` isolates each test in its own process so environment variables and temporary repositories never interfere across tests. (`cargo test --doc --locked` is fine because `nextest` does not run doctests.)
- Add a planted-fault control in `tools/controls.py` whenever you add a new verification check, proving that removing the check makes at least one test fail.
- Keep `Cargo.toml` minimal (single direct runtime dependency `blake3-servil-core`).
- Match the documentation style in `README.md` and `QUALITY.md`: say plainly what a change does, what it costs, and what remains outside its guarantees; use concrete security verbs (*verify*, *authenticate*, *configured signers*) and keep PR/issue numbers inside `CHANGELOG.md` and `audits/`.
