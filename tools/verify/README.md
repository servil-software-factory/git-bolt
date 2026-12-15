# Check git-bolt source against the Lean models

The [standalone models](../../lean/README.md) state the rules and generate
finite conformance vectors. These additional proofs start with **the Rust
files in this checkout**. CI checks 28 claims on eight entry points in
both Cargo dev and release. No special build of the shipped program is
needed, and no generated Rust or replacement implementation is used.

```sh
python3 tools/verify/run.py --controls          # full proof gate
python3 tools/verify/test_verify.py             # fast tests; no bootstrap
```

Run on Linux x86-64 / AArch64 or macOS arm64 with Python 3.11+, rustup,
Git, curl, tar and zstd. The checker targets the host's 64-bit little-endian
Rust triple. Provisioning needs network access and several GiB of space.
`--bootstrap-only` installs the proof tools without claiming a proof. The
runner checks SHA-256s of Lean and Aeneas archives before installation, uses
rustup for the pinned compiler, checks the compiler and Lean revisions,
and uses a separate Cargo home. Keep that cache trusted, like the compiler.
The proof runs use `--locked` and offline Cargo. See [toolchain.py](toolchain.py)
for the version pins and the optional pre-provisioned environment.

Use `--jobs 1` for serial controls, or `--jobs 3` as in CI. Use
`--out-dir NEW_PATH` **outside the checkout** to retain both `proof.ndjson`
exports, extraction and Lean logs, the input inventory, diagnostic evidence
and `summary.json`. Otherwise the runner uses a private temporary directory
and removes successful control workspaces as it goes.

## Which decisions are checked?

| Shipped Rust | Guarantee | Boundary |
| --- | --- | --- |
| [`Notebook::get`, `check_and_record`](../../src/notebook.rs) | A new observation is added, the same kind **and** digest match, and either discrepancy returns the previous and observed digests without changing the map. All existing observations survive any finite sequence of these calls, including errors. Even identical digest bytes cannot excuse a change of object kind. | This is the single-record API in memory. It does **not** prove `merge_observations`, disk parsing, locks, shards, or which objects Git actually supplies. |
| [`GitOid::format`, `as_bytes`](../../src/git.rs) | SHA-1 and SHA-256 remain distinguishable and retain all 20 or 32 bytes. The derived `Ord` compares equal iff the tagged IDs are equal. | No claim about collision resistance of either Git hash. |
| [`hex::agree`](../../src/hex.rs) | For optional decoded 32-byte expectations, distinct values cannot produce success, even if generating the diagnostic fails. A supplied expectation is preserved on success. | The hexadecimal abstraction is proved injective, not a verification of the Rust text decoder or refname parser. |
| [`GitlinkTargetOid::write_tagged`, `is_dir_mode`](../../src/canonical.rs) | The writer preserves the preceding bytes and appends the correct tag and payload. Equal writes to a common prefix, even followed by arbitrary suffixes, require the same kind, payload and suffix. Directory mode is exactly octal `040000`. | Assumes room for the vector operations and successful allocation. Does not cover tree parsing, ordering or submodule selection. |
| [`anchor::signed_tag_body`](../../src/anchor.rs) | Keeps the bytes before the first line starting with `-----BEGIN ` (including the space). Any suffix from that boundary is ignored. Proved on arbitrary bytes, including a missing final newline. | This helper **does not authenticate** the prefix. Trailer parsing, cryptographic signature verification, trust in a signer and a tag name are separate concerns. |

[Records](Records.lean), [Expectations](Expectations.lean),
[Gitlinks](Gitlinks.lean) and [BodyLines](BodyLines.lean) connect those
operations to `GitBolt.Notebook.checkAndRecord`, `GitBolt.Pin.agree`,
`GitBolt.encodeEntry` and `GitBolt.Anchor.signedTagBody` respectively. For
the anchor's line model the bridge uses LF-terminated lines and a lossless
one-character-per-byte representation. [Armor](Armor.lean) proves the more
general raw-byte result. See [Claims.lean](Claims.lean) for the actual types.

## What the proof runner trusts and checks

- [check.py](check.py) runs Charon 0.1.341 and Aeneas on the eight Rust
  entry points. It checks Charon's input bytes, target and runtime-check
  flags and the translator's external signatures. It compiles `Types.lean`
  and `Funs.lean` **verbatim**, once per profile. Only two additions in the
  anchor walk become wrapping additions in release. Both are proved in
  bounds; the profile comparison is never used to rewrite a proof input.
- [Bolt/](Bolt/) supplies explicit value models for standard-library
  operations. For example, the map adapter represents bindings by a list,
  consulting the Rust ordering passed to lookup. There is no assumption
  that the Notebook decision already agrees with the specification.
- [certificate.py](certificate.py) checks allowed axioms (`propext`,
  `Classical.choice`, `Quot.sound`), theorem names and 24 required paths
  in the exported expression graph, then replays with `leanchecker` and
  `leanchecker-paranoid` without the project's compiled module path.
- [controls.py](controls.py) checks 15 planted Rust faults in separate
  disposable copies, such as truncating a SHA-256 ID, overwriting an entry
  on a collision, dropping a pin or retaining bytes past the marker. Each
  must change translated functions and fail at the designated proof. A
  wrong module, mixed compilation error, timeout, crash or lint alone
  cannot count. Omit `--controls` to run just the positive proofs.

Rust-to-Lean translation, the value models, Lean kernels, build tools,
compiler and hardware remain trusted. These checks are neither a proof of
all `git bolt` commands nor an attestation of a binary or a repository's
history. Authenticating an initial observation still needs a trusted source.
