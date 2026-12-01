# git-bolt Lean formal verification (`git-bolt#30`)

Lean 4 proofs linking `git-bolt`'s shipped behavior to `SPEC.md`, following
the Servil Software Factory Manual's spec-first discipline: the spec stands
alone, assumptions are explicit, and the proved model is kept from drifting
by differential conformance tests (L3, planned).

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

Models tree entries and canonical entry/tree byte encoding. Proved:
`gitlink_assertion_changes_encoding` — asserting a `bolt-gitlink` digest
changes an entry's canonical bytes (the `0x01`/`0x02` tag byte), hence
changes `b3_tree`/`b3_commit` (SPEC §5.1; contrast commit overlay headers,
which provably do not).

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
- `verifyChain_sound` / `verifyChain_complete` — accepted chains are
  genuinely digest-linked; honestly linked chains are accepted.

## Honest boundary

This models grouped headers (header + continuations). Byte-level line
splitting, hex decoding, tree canonicalization (§2.2), chain verification
(§3.2, L2), and BLAKE3 itself (an arbitrary `hash` of the canonical bytes
here; collision resistance is the stated assumption of SPEC §0.2) are
outside L1.

## Build

```sh
cd lean && lake build
```
