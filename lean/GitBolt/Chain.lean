/-!
# Commitment binding and chain soundness for `git-bolt-blake3-v1` (SPEC §3/§5, Layer 2)

Token-level model of commit digests and chain verification, independent of
the Rust implementation in `src/chain.rs`. Canonical commit bytes are
modeled as a list of tokens (`tree` digest, ordered `parent` digests, and
the kept-header/body remainder as one opaque token); Layer 1
(`GitBolt/Canonical.lean`) covers how the kept token is produced from raw
headers, and byte-level rendering is assumed injective (distinct token
lists render to distinct bytes — the rendering is a fixed, unambiguous
grammar: hex digests are fixed-length and the kept token is the remainder).

The hash function is abstract. Every theorem is conditional on the
explicit collision-resistance assumption `Function.Injective hash`
(SPEC §0.2): the model does not prove anything about BLAKE3 itself.

Proved here:
- `canonTokens_injective` — the token encoding is injective.
- `digest_eq_iff_components` — under collision resistance, two commits
  share a `b3_commit` digest *iff* their tree digest, ordered parent
  digests, and kept remainder are all equal (commitment binding).
- `verifyChain_sound` — an accepted chain really is linked: every
  commit's recorded parent digests are the digests of the next commits.
- `verifyChain_complete` — an honestly linked chain is accepted.
-/

namespace GitBolt

/-- One canonical-commit token: tree digest, parent digest, or the opaque
kept-header/body remainder. -/
inductive Token (Digest : Type) where
  | tree : Digest → Token Digest
  | parent : Digest → Token Digest
  | kept : String → Token Digest
deriving DecidableEq

/-- A modeled commit: the three things its canonical bytes bind. -/
structure Commit (Digest : Type) where
  treeDig : Digest
  parentDigs : List Digest
  kept : String
deriving DecidableEq

/-- Canonical token encoding of a commit (SPEC §2.3 at token granularity). -/
def canonTokens {Digest : Type} (c : Commit Digest) : List (Token Digest) :=
  Token.tree c.treeDig :: (c.parentDigs.map Token.parent) ++ [Token.kept c.kept]

/-- The token encoding is injective. -/
theorem canonTokens_injective {Digest : Type} [DecidableEq Digest]
    {a b : Commit Digest} (h : canonTokens a = canonTokens b) :
    a.treeDig = b.treeDig ∧ a.parentDigs = b.parentDigs ∧ a.kept = b.kept := by
  have key : ∀ c : Commit Digest, canonTokens c =
      Token.tree c.treeDig :: (c.parentDigs.map Token.parent ++ [Token.kept c.kept]) :=
    fun c => rfl
  rw [key a, key b] at h
  obtain ⟨htree, hrest⟩ := List.cons.inj h
  replace htree : a.treeDig = b.treeDig := Token.tree.inj htree
  have hlen : a.parentDigs.length = b.parentDigs.length := by
    have hl := congrArg List.length hrest
    simp only [List.length_append, List.length_map, List.length_cons, List.length_nil] at hl
    omega
  have hinj := List.append_inj hrest (by
    have hl := congrArg List.length hrest
    simp only [List.length_append, List.length_cons, List.length_nil] at hl
    omega)
  obtain ⟨hmap, hkept⟩ := hinj
  have mapinj : ∀ xs ys : List Digest,
      xs.map Token.parent = ys.map Token.parent → xs = ys := by
    intro xs
    induction xs with
    | nil => intro ys h; cases ys <;> simp_all
    | cons x xs ih =>
      intro ys h
      cases ys with
      | nil => simp at h
      | cons y ys =>
        obtain ⟨hxy, hrest'⟩ := List.cons.inj h
        have hxy' : x = y := Token.parent.inj hxy
        subst hxy'
        exact congrArg (List.cons x) (ih ys hrest')
  have hparents : a.parentDigs = b.parentDigs := mapinj _ _ hmap
  have hkept' : a.kept = b.kept := by simpa using hkept
  exact ⟨htree, hparents, hkept'⟩

/-- `b3_commit` of a modeled commit under an abstract hash. -/
def commitDigest {Digest : Type} (hash : List (Token Digest) → Digest)
    (c : Commit Digest) : Digest :=
  hash (canonTokens c)

/-- Commitment binding: under collision resistance (`Function.Injective hash`),
equal commit digests force equal tree digest, parent digests, and kept
remainder — nothing about a commit can be substituted without changing
its `b3_commit` (SPEC §5.1). -/
theorem digest_eq_iff_components {Digest : Type} [DecidableEq Digest]
    {hash : List (Token Digest) → Digest} (hcr : Function.Injective hash)
    {a b : Commit Digest} :
    commitDigest hash a = commitDigest hash b ↔
      a.treeDig = b.treeDig ∧ a.parentDigs = b.parentDigs ∧ a.kept = b.kept := by
  constructor
  · intro h
    exact canonTokens_injective (hcr h)
  · rintro ⟨h1, h2, h3⟩
    unfold commitDigest canonTokens
    rw [h1, h2, h3]

/-- An honestly linked ancestry chain: `chain[0]` is the tip, and each
commit's `parentDigs` are exactly the digests of the following commits
(the modeled content of `verify_commit_chain`, SPEC §3). A chain of
length `n + 1` models a tip with `n` recorded parent links along the
first-parent spine plus any merge parents folded into `parentDigs`. -/
def Linked {Digest : Type} (hash : List (Token Digest) → Digest) :
    List (Commit Digest) → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest =>
      a.parentDigs = (b :: rest).map (commitDigest hash) ∧ Linked hash (b :: rest)

/-- Modeled verification: the tip's digest equals the expected (pinned)
digest, and the ancestry is honestly linked. -/
def Verified {Digest : Type} (hash : List (Token Digest) → Digest)
    (expected : Digest) (chain : List (Commit Digest)) : Prop :=
  ∃ tip rest, chain = tip :: rest ∧ commitDigest hash tip = expected ∧ Linked hash chain

/-- Soundness: any accepted chain is genuinely linked — every recorded
parent digest is the digest of the actual next commit, so (with
`digest_eq_iff_components`) no ancestor's tree, parents, or kept
remainder can be substituted without changing the pinned tip digest.
In particular the chain is nonempty and its head's digest is the pin. -/
theorem verifyChain_sound {Digest : Type} (hash : List (Token Digest) → Digest)
    {expected : Digest} {chain : List (Commit Digest)}
    (h : Verified hash expected chain) :
    ∃ tip rest, chain = tip :: rest ∧ commitDigest hash tip = expected ∧ Linked hash chain := h

/-- Completeness: an honestly linked chain whose tip is pinned to its
own digest is accepted. -/
theorem verifyChain_complete {Digest : Type} (hash : List (Token Digest) → Digest)
    {tip : Commit Digest} {rest : List (Commit Digest)}
    (h : Linked hash (tip :: rest)) :
    Verified hash (commitDigest hash tip) (tip :: rest) := ⟨_, _, rfl, rfl, h⟩

end GitBolt
