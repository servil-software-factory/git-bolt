# git-bolt Lean formal verification (`git-bolt#30`)

Lean 4 proofs linking `git-bolt`'s shipped behavior to `SPEC.md`, following
the Servil Software Factory Manual's spec-first discipline: the spec stands
alone, assumptions are explicit, and every concrete encoding and parser model
(commit canonicalization, canonical tree encoding, commit header validation,
signed anchor tags, digest-pin parsing, collision Notebook, and workflow-pin
remote specifiers) is kept from drifting by L3 differential conformance tests
regenerated and diffed in CI.

## L1 — canonical object model (`GitBolt/Canonical.lean`)

Models grouped commit headers and `SPEC.md` §2.3 canonicalization. Proved
(checked with `lake build`; only the standard `propext`/`Classical.choice`/
`Quot.sound` axioms):

- `keepHeaders_idempotent` — stripping is idempotent.
- `canonical_invariant_under_stripped` — **core invariance (SPEC §5.1):**
  inserting an overlay (`bolt-*`/`signet-*`) or signature (`gpgsig`) header
  anywhere never changes the canonical bytes, hence never changes
  `b3_commit` for any hash applied to them.
- `canonical_invariant_under_gpgsig` — the signature special case.
- `body_present_empty_ne_absent` — present-but-empty body ≠ absent body.

## Tree model (`GitBolt/Tree.lean`, §2.2)

Models tree entries and canonical entry/tree byte encoding. Proved (`lake build`;
standard axioms only):

- `gitlink_assertion_changes_encoding` /
  `gitlink_assertion_changes_encoding_sha256` /
  `gitlink_legacy_sha1_ne_sha256` — asserting a `bolt-gitlink` digest changes
  an entry's canonical bytes (`0x01`/`0x02`/`0x03` tag byte separation), hence
  changes `b3_tree`/`b3_commit` (SPEC §5.1; contrast commit overlay headers,
  which provably do not).
- `encodeEntry_prefix_free` / `encodeEntry_injective` /
  `canonicalTree_injective` — **full-tree canonical injectivity:** valid entry
  encodings are prefix-free and `canonicalTree` is injective over ordered lists
  of valid entries, so under BLAKE3 collision resistance no substitution of any
  mode, filename, order, blob/subtree digest, or gitlink tag can preserve
  `b3_tree`.

## L2 — commitment binding & chain soundness (`GitBolt/Chain.lean`)

Token-level model of commit digests and chain verification (byte rendering
assumed injective; L1 covers how the kept remainder is produced). BLAKE3 is
an abstract `hash`; all results are conditional on the explicit
collision-resistance assumption `Function.Injective hash` (SPEC §0.2).
Proved (`lake build`; axioms: `propext`/`Quot.sound` only):

- `canonTokens_injective` — the canonical token encoding is injective.
- `digest_eq_iff_components` — under collision resistance, equal
  `b3_commit` digests hold *iff* tree digest, ordered parent digests, and
  kept remainder are all equal: nothing in a commit can be substituted
  without changing its digest (SPEC §5.1).
- `verifyDag_sound` / `verifyDag_complete` — accepted chains are
  genuinely digest-linked; honestly linked chains are accepted.

## Checkpoint equivalence (`GitBolt/Frontier.lean`, §3.3 and §6.2)

`lake build` checks two refinements of the existing models, for arbitrary
commit IDs and hash functions. Neither theorem needs collision resistance:
they are about equality with a fresh check, not hash binding.

- `same_pins`: if previously stored objects are unchanged and each saved
  digest passed `verifyTip` in that store, a walk stopping at those cuts
  accepts exactly the same expected digests as `verifyTip` on the current
  DAG. The proof expands every cut and preserves each ordered parent edge.
  The two finite walks need not have the same depth.
- `same_notebook`: over any finite succession of successful merges,
  omitting any subset of already covered `(kind, oid, digest)` triples
  preserves the failure or the resulting entries of `mergeObservations`.
  The count of redundant matches need not be preserved.

Concrete examples show why changing a stored object or replacing the
Notebook invalidates reuse. `Chain` starts with the canonical tree and
ordered parent digest values, computed for plain commits and claimed for
carrying ones. The model does not prove the Rust implementation, its
storage witnesses, the publication protocol or the I/O assumptions.
`cargo nextest run --locked --test frontier` exercises those boundaries.

## Pre-canonicalization commit header validation (`GitBolt/CommitHeader.lean`, §2.3)

Models the structural commit header checks enforced before canonicalization
(`src/git.rs::parse_commit_tree_and_parents_oid`). Proved (`lake build`;
standard axioms only):

- `validate_rejects_empty` — empty commit header fails closed.
- `validate_rejects_non_tree_first` / `validate_rejects_leading_continuation` —
  leading continuation lines (starting with `' '`) and any header before
  `tree ` fail closed.
- `validate_rejects_dup_tree` — duplicate `tree ` headers anywhere fail closed.
- `validate_rejects_non_contiguous_parent` — any `parent ` header appearing
  after a non-`parent ` header (such as `author ` or `committer `) fails
  closed, preventing parent-graph divergence against Git.
- `validate_valid_headers_ok` — well-formed `tree ` + contiguous `parent `s +
  tail headers validate and recover the exact ordered `(tree, parents)` pair.

## Signed BLAKE3 anchor tags (`GitBolt/Anchor.lean`, §6.1)

Models annotated/signed Git anchor tag parsing (`src/anchor.rs::parse_anchor_tag_object`).
Proved (`lake build`; standard axioms only):

- `signedTagBody_ignores_after_begin` / `signedTagBody_idempotent` /
  `parseAnchorTag_armor_spoof_immune` — **signature-armor truncation (SPEC
  §6.1 rule 1):** any unsigned bytes appended at or after the first
  `"-----BEGIN "` line (including forged `Bolt-Tree:` or `Bolt-Commit:`
  trailers) never change the parsed anchor result.
- `parseAnchorTag_rejects_dup_tree` / `parseAnchorTag_rejects_dup_commit` —
  duplicate `Bolt-Tree:` or `Bolt-Commit:` lines in the signed body fail
  closed even when their digests agree.
- `parseAnchorTag_rejects_missing_tag` / `parseAnchorTag_rejects_dup_tag` /
  `parseAnchorTag_body_tag_line_immune` — missing or duplicate `tag ` headers
  fail closed, and `"tag "` lines inside the message body never alter or
  conflict with the signed `tag ` header name.

## Digest-bound refname pin parser (`GitBolt/Pin.lean`, §4)

Models `+blake3-<64-hex>` digest-pin extraction (`src/hex.rs::extract_blake3_pin_from_refname`).
Proved (`lake build`; standard axioms only):

- `agree_same` / `agree_conflict` / `agree_comm` / `agree_ok_preserves_some` —
  equal pins agree, distinct pins fail closed, and agreement is commutative.
- `scanToken_rejects_uppercase_prefix` / `scanTokens_rejects_uppercase_token` —
  non-lowercase ASCII variants (`+BLAKE3-...`, `/Blake3-...`) fail closed so
  case-insensitive filesystems (APFS/NTFS) cannot alias pinned refs.
- `scanToken_rejects_bad_64byte_payload` / `scanToken_rejects_truncated_hex_pin` —
  non-lowercase-hex 64-UTF-8-byte pins (including multi-byte UTF-8) and
  truncated/wrong-length hex pins (`len >= 8, != 64`) fail closed rather than
  silently falling back to unpinned.
- `scanToken_valid_pin` / `scanTokens_rejects_conflicting_pins` — valid 64-hex
  pins extract cleanly; distinct valid pins in the same refname fail closed.
- `extractPin_rejects_walk_op` / `extractPin_rejects_misplaced` — revspec walk
  operators (`^`, `~`, `:`, `..`, `@{`) on pinned refs and misplaced hyphen-glued
  hex pins (`v2.0.0-blake3-...`) always fail closed.

## Local collision Notebook (`GitBolt/Notebook.lean`, §6.2)

Models the append-only local `GitOid -> (ObjKind, B3Digest)` collision Notebook
(`src/notebook.rs::Notebook::{parse, check_and_record, merge_observations}`).
Proved (`lake build`; standard axioms only):

- `checkAndRecord_idempotent` — re-observing an existing `(kind, oid, b3)`
  matches without modifying the Notebook.
- `checkAndRecord_rejects_digest_collision` / `checkAndRecord_rejects_cross_type` —
  re-observing a recorded Git OID with a different BLAKE3 digest OR a different
  object kind (`blob`/`tree`/`commit` sharing one OID, even with matching
  digests) always fails closed.
- `checkAndRecord_preserves_existing` / `mergeObservations_preserves_existing` —
  **monotonicity / never-overwrite:** existing commitments are never erased or
  altered by any successful single or batch update.
- `mergeObservations_rejects_existing_conflict` /
  `mergeObservations_rejects_intra_batch_conflict` — any conflict against
  recorded state or between two entries inside the same observation batch fails
  closed atomically without mutating the Notebook.
- `parseNotebook_rejects_oversized` / `parseNotebook_rejects_empty` /
  `parseNotebook_rejects_bad_header` / `parseEntryLine_rejects_tag_kind` /
  `parseEntryLine_rejects_extra_column` — inputs exceeding 256 MiB UTF-8,
  truncated 0-byte files, missing/wrong `# git-bolt-notebook-v1` headers,
  unsupported `tag` rows, and extra tab columns fail closed.

## Workflow-pin policy & remote specifier gate (`GitBolt/Policy.lean`, §6.3)

Models `src/pins/policy.rs::validate_remote_spec` and the additive personal
policy overlay merge (`src/pins/mod.rs::{effective_unlisted, RepoPolicy::resolve}`).
Proved (`lake build`; standard axioms only):

- `validateRemoteSpec_rejects_empty` / `validateRemoteSpec_rejects_leading_dash` /
  `validateRemoteSpec_rejects_control_or_ws` — empty strings, Git CLI option
  injections starting with `'-'` (`--upload-pack=...`), and ASCII control or
  whitespace bytes always fail closed, even when `allowCustom = true`.
- `validateRemoteSpec_blocks_urls_by_default` — `https://`, `http://`, `file://`,
  and `ssh://` URLs fail closed when `allowCustom = false`.
- `validateRemoteSpec_rejects_dot_owner` / `validateRemoteSpec_rejects_dot_repo` /
  `validateRemoteSpec_rejects_extra_slash` / `validateRemoteSpec_valid_slug_ok` —
  `.`/`..` traversal and extra slashes fail closed; valid `owner/repo` slugs succeed.
- `effectiveUnlisted_empty_is_error` / `effectiveUnlisted_additive_never_weakens` /
  `resolve_additive_preserves_signed_tag` / `resolve_additive_preserves_required_pin` /
  `resolve_additive_scope_monotone` — **additive personal policy overlays can only
  tighten requirements** (for nonempty base layers without a CLI override, never
  weakening `unlisted = error`; and unconditionally never dropping a `signed-tag`
  or `pin` rule, or downgrading `commit` scope to `tree`).

## L3 — Rust↔Lean differential conformance (`TestVectors.lean`)

`lean/TestVectors.lean` emits `lean/test-vectors.txt`: 86 differential
conformance cases (11 canonical commit shapes, 9 signed anchor tag shapes,
8 pre-canonicalization commit header shapes, 18 digest-pin refname shapes
including multi-byte UTF-8 byte-length boundary cases, 10 Notebook TSV parse
shapes, 5 atomic Notebook batch-merge shapes, 18 remote specifier shapes, and
7 canonical tree byte-encoding shapes). The Rust test `tests/lean_conformance.rs`
runs shipped `build_canonical_commit`, `parse_anchor_tag_object`,
`parse_commit_tree_and_parents_oid`, `extract_blake3_pin_from_refname`,
`Notebook::parse`, `Notebook::merge_observations`, `validate_remote_spec`, and
`encode_canonical_tree_oid` on each case and requires exact parity with the Lean
models (plus full sorted mapping parity and zero mutation on failed merges); CI
regenerates the golden file and diffs it.
This already caught one real model error: the body-absent rule for
newline-terminated header blocks nets to the unmodified base (the copied blank
line and the stripped newline cancel), which the model now states directly. The
unterminated-header-block shape (only constructible via `hash-object --literally`)
is outside the grouped model and is covered on the Rust side by `vectors/v1.json`
instead.

## Honest boundary

The Lean models cover grouped commit canonicalization (§2.3), pre-canonicalization
header structure (§2.3), canonical tree entry/gitlink encoding & injectivity
(§2.2), token-level chain soundness (§3.2, under `Function.Injective hash`),
signed anchor tag parsing (§6.1), `+blake3-<64-hex>` digest-pin extraction
(§4), local Notebook parsing / collision detection / atomic merge (§6.2), and
workflow-pin remote specifier validation + additive policy overlay monotonicity
(§6.3), plus conditional checkpoint equivalence (§3.3). Abstract chain
soundness (`Chain.lean`), checkpoint equivalence (`Frontier.lean`) and
additive multi-layer policy evaluation use integration tests rather than
new byte-format cases in `TestVectors.lean`. File locking / sharded disk I/O, low-level
UTF-8/byte decoding, Git subprocess I/O, signature cryptography (delegated to
stock `git verify-tag`), and BLAKE3 compression itself (proved separately in
`BLAKE3`) remain outside these models.

## Build (pinned toolchain in `lean/lean-toolchain`)

```sh
cd lean && lake build && lake env lean --run TestVectors.lean > /tmp/test-vectors.txt && diff -u test-vectors.txt /tmp/test-vectors.txt
```
