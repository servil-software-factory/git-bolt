# Check git-bolt source against the Lean models

The [standalone models](../../lean/README.md) state the rules and generate
finite conformance vectors. These additional proofs start with **the Rust
files in this checkout**. CI checks 55 claims on 17 entry points in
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
and `summary.json`. Add `--compact` with `--controls --out-dir NEW_PATH`
to keep every rejection log but not every mutation build. Without
`--out-dir`, the runner uses a private temporary directory.

## Would changing an object go unnoticed?

Take a previously unseen SHA-1 or SHA-256 Git OID. Hash and record a blob,
encoded directory or canonical commit. Repeat for the **same OID and kind**
with different bytes. [Objects.observe](Objects.lean) proves that, for this
composition of the Rust APIs, either:

- `Notebook::check_and_record` returns the collision error with **both**
  digests, leaving the Notebook unchanged; or
- the **two distinct inputs in question** give equal 32-byte outputs under
  the specified C2SP BLAKE3 `derive_key` function for that kind.

`Objects.changed` allows any finite intervening sequence of individual
observations. `Objects.substitution` starts from different ordered lists of
structurally valid [tree entries](../../lean/GitBolt/Tree.lean) and their
supplied encodings. It uses `canonicalTree_injective` to rule out an
encoding ambiguity instead of assuming that a changed entry changes the
bytes. Conversely, `Objects.overlay` shows why inserting a stripped header
group, such as `gpgsig` with its continuations, does **not** affect the
hash on UTF-8 encodings from the [grouped model](../../lean/GitBolt/Canonical.lean).

These results require the library contract below. They do **not** assume
hash injectivity, prove collision resistance, or authenticate the initial
observation. This is an explicit composition of calls, **not** a proof of
object lookup, raw parsing, Rust canonical byte construction, the separate
batch merger, the CLI or disk persistence.

## Which decisions are checked?

| Shipped Rust | Guarantee | Boundary |
| --- | --- | --- |
| [`ContextKeys::new`, `hash_file`, `hash_dir`, `hash_commit`, `file_hasher`, `hash_with_context_key`](../../src/canonical.rs) | Exact [§1](../../SPEC.md#1-hash-function-and-domain-separation) context bytes and slots. Both file paths use the full slice in prepared-key mode. Only the path for ≤16,384 bytes requests `on_this_core`. The incremental constructor receives the file key and no size hint. | Result equations with arbitrary pure library replies; no proof of incremental updates, thread placement, CPU features or hidden effects. |
| [`git_tree_name_cmp`, `is_all_octal`](../../src/canonical.rs), [`is_lower_hex`](../../src/hex.rs) | For names without `/`, the comparator is ordinary unsigned lexicographic order with `/` appended to directory names. It compares equal iff name **and directory bit** match. Exact ASCII digit tests `0–7` and `0–9` or `a–f`; uppercase is rejected. | The predicates accept an empty input. No validation of length, numeric range, entry names, sorting or duplicate rejection by callers. |
| [`Notebook::get`, `check_and_record`](../../src/notebook.rs) | A new observation is added, the same kind **and** digest match, and either discrepancy returns the previous and observed digests without changing the map. All existing observations survive any finite sequence of these calls, including errors. Even identical digest bytes cannot excuse a change of object kind. | This is the single-record API in memory. It does **not** prove `merge_observations`, disk parsing, locks, shards, or which objects Git actually supplies. |
| [`GitOid::format`, `as_bytes`](../../src/git.rs) | SHA-1 and SHA-256 remain distinguishable and retain all 20 or 32 bytes. The derived `Ord` compares equal iff the tagged IDs are equal. | No claim about collision resistance of either Git hash. |
| [`hex::agree`](../../src/hex.rs) | For optional decoded 32-byte expectations, distinct values cannot produce success, even if generating the diagnostic fails. A supplied expectation is preserved on success. | The hexadecimal abstraction is proved injective, not a verification of the Rust text decoder or refname parser. |
| [`GitlinkTargetOid::write_tagged`, `is_dir_mode`](../../src/canonical.rs) | The writer preserves the preceding bytes and appends the correct tag and payload. Equal writes to a common prefix, even followed by arbitrary suffixes, require the same kind, payload and suffix. Directory mode is exactly octal `040000`. | Assumes room for the vector operations and successful allocation. Does not cover tree parsing, enforcing order or submodule selection. |
| [`anchor::signed_tag_body`](../../src/anchor.rs) | Keeps the bytes before the first line starting with `-----BEGIN ` (including the space). Any suffix from that boundary is ignored. Proved on arbitrary bytes, including a missing final newline. | This helper **does not authenticate** the prefix. Trailer parsing, cryptographic signature verification, trust in a signer and a tag name are separate concerns. |

[Records](Records.lean), [Expectations](Expectations.lean),
[Gitlinks](Gitlinks.lean) and [BodyLines](BodyLines.lean) connect those
operations to `GitBolt.Notebook.checkAndRecord`, `GitBolt.Pin.agree`,
`GitBolt.encodeEntry` and `GitBolt.Anchor.signedTagBody` respectively. For
the anchor's line model the bridge uses LF-terminated lines and a lossless
one-character-per-byte representation. [Armor](Armor.lean) proves the more
general raw-byte result. See [Claims.lean](Claims.lean) for the actual types.

[Radix](Radix.lean) and [TreeOrder](TreeOrder.lean) use the actual digit
closures, prefix comparisons and optional next bytes. The slash restriction
is essential: the Rust tie-breaker compares only **one** extra byte, which
might itself be a slash in an invalid longer name.

## What is assumed about BLAKE3?

[Routes](Routes.lean) first proves the caller equations, including the
initialization and key preparation binds, **without** assuming that a
library call succeeds. [Derivation.Library](Derivation.lean) separately
specifies successful primitive replies. A prepared key represents the
32 bytes of the `DERIVE_KEY_CONTEXT` phase. The two hashing APIs in
prepared-key mode must decode those bytes into little-endian words, use
`DERIVE_KEY_MATERIAL` and return the 32-byte result on the supplied data,
with or without core confinement. `Derivation.possible` constructs a model
of these assumptions. `Objects.derive` uses the extracted constructor and
each Rust method to obtain exactly `Blake3.derive_key` on the prescribed
context and input. No conclusion about a manually populated key set having
the right domains.

The [specification](spec/Blake3.lean) is an unmodified copy from
[BLAKE3-Servil](https://github.com/servil-software-factory/BLAKE3/blob/6ac8736db36153a994c2316abac5e88ff2ca451a/c2sp/BLAKE3/Blake3.lean),
under its [MIT license](spec/LICENSE-MIT). SHA-256 (checked by the runner):
`ef233d0586e1ba85ea3634be9fefb6721937504579ec50d73b47f300d092fd65`;
BLAKE3: `0d17626c61d735db104858545e5dfc9607704e72b0a6b824e1215254c75db183`.
This does not establish that the linked `blake3-servil-core` or any native
kernel meets the contract.

## What the proof runner trusts and checks

- [check.py](check.py) runs Charon 0.1.341 and Aeneas on the 17 Rust
  entry points. It checks Charon's input bytes, target and runtime-check
  flags and the translator's external signatures. It compiles `Types.lean`
  verbatim, including the library's `Mode`, and adds one reversible
  `HashCalls` binder to `Funs.lean`, changing no function bodies. There
  is no global library instance. Only two additions in the
  anchor walk become wrapping additions in release. Both are proved in
  bounds; the profile comparison is never used to rewrite a proof input.
- [Bolt/](Bolt/) supplies explicit value models for standard-library
  operations. For example, the map adapter represents bindings by a list,
  consulting the Rust ordering passed to lookup. There is no assumption
  that the Notebook decision already agrees with the specification.
- [certificate.py](certificate.py) checks allowed axioms (`propext`,
  `Classical.choice`, `Quot.sound`), theorem names and 94 required paths
  in the exported expression graph, then replays with `leanchecker` and
  `leanchecker-paranoid` without the project's compiled module path.
- [controls.py](controls.py) checks 31 planted Rust faults in separate
  disposable copies, including swapped contexts, ignored file bytes, the
  wrong directory suffix, uppercase hex, truncating a SHA-256 ID, overwriting
  an entry on a collision and dropping a pin. Each must change translated
  functions and fail at the designated proof after a fresh build of its
  dependencies, not by reusing objects from the positive run. For the
  hashing, radix and ordering faults the first failed goal must also
  show the disputed terms. A wrong module, mixed compilation error,
  timeout, crash or lint alone
  cannot count. Omit `--controls` to run just the positive proofs.

Rust-to-Lean translation, the value models, Lean kernels, build tools,
compiler and hardware remain trusted. These checks are neither a proof of
all `git bolt` commands nor an attestation of a binary or a repository's
history. Authenticating an initial observation still needs a trusted source.
