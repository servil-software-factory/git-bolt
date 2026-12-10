# Contributing

> Status: **Official 1.x** (Servil Software Factory). See [README.md](README.md).

## Prerequisites

- Rust stable toolchain (edition 2024) with `rustfmt` and `clippy`
- `cargo-nextest`
- Git 2.56 or newer (required for native config hooks tested by the integration suite)
- Python 3

## How to propose a change

Open an issue or pull request describing the problem and the proposed change. Reviews are performed by Jason Hadler and may include automated or cross-family AI review passes.

Contributions are accepted under the repository's four-license choice ([MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL), or [BOSL-1.0](LICENSE-BOSL.txt)).

## Required checks

Run the full check script before opening a pull request:

```sh
python3 tools/land.py --skip-clean-check   # while iterating on uncommitted work
python3 tools/land.py                      # on a clean committed tree before landing
cargo causal --base main --locked          # verify RED->GREEN causal witness (servil-software-factory/cargo-causal)
```

`tools/land.py` is check-only (it does not modify branches or push). It runs every required gate in order:

1. `cargo fetch --locked`
2. `cargo fmt -- --check`
3. `python3 tools/counts.py` (enforces zero `unsafe`, `debug_assert!`, truncation lint overrides, and `Drop` impls)
4. `cargo clippy --all-targets --locked -- -D warnings`
5. `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`
6. `cargo nextest run --locked`
7. `cargo test --doc --locked`
8. `python3 tools/controls.py` (verifies all 16 planted-fault controls fail the test suite)

## Causal testing and commit trailers

For bug fixes and behavior changes, write your regression test against the existing public API so [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal) can prove that the new test fails at runtime on `BASE` and passes on `HEAD`. Add a `Causal-Mode:` trailer to your commit message when the change is not a standard bug fix:

- `Causal-Mode: fix` (default) — test must fail at runtime on `BASE` and pass on `HEAD`
- `Causal-Mode: api` — new public API where `BASE + test_diff` legitimately fails to compile
- `Causal-Mode: perf` — performance change with no semantic failure expected on `BASE`
- `Causal-Mode: refactor` — pure refactoring or docs/tooling change with unchanged behavior

## Rules to keep in mind

- Keep `git-bolt` small and focused on the stock-Git overlay. Pure-BLAKE3 storage work belongs in [git-bolt-b3](https://github.com/jasonhadler25/git-bolt-b3) so `git-bolt` users depend on minimal code.
- Run integration tests via `cargo nextest run --locked`, not plain `cargo test`. A test named `aaa_require_nextest` runs first and fails under plain `cargo test` so you notice immediately; `nextest` isolates each test in its own process, which keeps environment variables and temporary repositories from interfering across tests. `cargo test --doc --locked` is allowed because `nextest` does not run doctests.
- Add a planted-fault control in `tools/controls.py` whenever you add a new verification check, proving that removing the check makes at least one test fail.
- Keep `Cargo.toml` minimal. Avoid adding runtime dependencies without a clear, compelling reason.
- Match the documentation style in `README.md` and `QUALITY.md`: state what a change does, what it costs, and what remains outside its guarantees.
