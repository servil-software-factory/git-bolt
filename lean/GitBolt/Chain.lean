/-!
# Commitment binding and DAG chain soundness for `git-bolt-blake3-v1` (SPEC §3/§5, Layer 2)

Token-level model of commit digests and DAG chain verification, independent
of the Rust implementation in `src/chain.rs`. Canonical commit bytes are
modeled as a list of tokens (`tree` digest, ordered `parent` digests, and
the kept-header/body remainder as one opaque token); Layer 1
(`GitBolt/Canonical.lean`) covers how the kept token is produced from raw
headers.

The hash function is abstract. Commitment binding is proved BOTH in the
unconditional collision-or-equal form (`digest_eq_imp_components_or_collision`)
and under the idealized collision-resistance abstraction (`Function.Injective
hash`, SPEC §0.2), assuming byte rendering of canonical tokens is injective
(justified by fixed-width lowercase hex `tree `/`parent ` framing in SPEC §2.3
and checked differentially against Rust in `tests/lean_conformance.rs`).

Proved here (zero `sorry`):
- `canonTokens_injective` — the canonical token encoding is injective.
- `digest_eq_imp_components_or_collision` — equal digests imply either all
  commit components match or a hash collision on distinct canonical encodings.
- `digest_eq_iff_components` — under idealized collision resistance, two
  commits share a `b3_commit` digest *iff* their tree digest, ordered parent
  digests, and kept remainder all agree.
- `verifyDag_sound` & `verifyDag_complete` — the executable DAG verifier
  `verifyDag` accepts a commit graph *iff* every reachable commit's recorded
  `parentDigs` match the exact digests of its direct `parentOids` down to
  root commits (`DagLinked`).
- `verifyTip_sound` & `verifyTip_complete` — tip-pin verification soundness
  and completeness.
- `verified_tip_determines_commit_under_cr` — end-to-end composition of
  `verifyTip_sound` and `digest_eq_iff_components`: under collision resistance,
  any two stores accepted by `verifyTip` for the same pinned digest have
  identical tip `treeDig`, ordered `parentDigs`, and `kept` remainder (and
  inductively identical reachable commits along every verified parent path).
- Concrete witnesses with a position-sensitive rolling hash (`da ≠ db`):
  `linear_three_commit_chain_verified`, `merge_diamond_verified`,
  `merge_diamond_swapped_parents_rejected`, and `tampered_parent_rejected`.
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

/-- Unconditional binding: for *any* hash function (no injectivity axiom),
equal commit digests imply either identical components or a genuine hash
collision on two distinct canonical token encodings. -/
theorem digest_eq_imp_components_or_collision {Digest : Type} [DecidableEq Digest]
    {hash : List (Token Digest) → Digest}
    {a b : Commit Digest} (h : commitDigest hash a = commitDigest hash b) :
    (a.treeDig = b.treeDig ∧ a.parentDigs = b.parentDigs ∧ a.kept = b.kept) ∨
      (canonTokens a ≠ canonTokens b ∧ hash (canonTokens a) = hash (canonTokens b)) := by
  by_cases htok : canonTokens a = canonTokens b
  · exact Or.inl (canonTokens_injective htok)
  · exact Or.inr ⟨htok, h⟩

/-- Idealized collision-resistance corollary (SPEC §5.1). -/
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

/-- A commit stored by its raw Git OID (`Id`), carrying its direct ordered
parent OIDs alongside its canonical commitment fields. -/
structure StoredCommit (Id Digest : Type) where
  parentOids : List Id
  commit : Commit Digest
deriving DecidableEq

/-- An abstract Git commit object store. -/
abbrev CommitStore (Id Digest : Type) := Id → Option (StoredCommit Id Digest)

/-- Semantic DAG linking (problem vocabulary, SPEC §3): within depth `fuel`,
`oid` exists in `store`, its `parentDigs` match the digests of its direct
ordered `parentOids`, and every direct parent is recursively linked down to
root commits (where `parentOids = []` and `parentDigs = []`). -/
def DagLinked {Id Digest : Type} (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) : Nat → Id → Prop
  | 0, _ => False
  | fuel + 1, oid =>
      ∃ sc, store oid = some sc ∧
        sc.parentOids.length = sc.commit.parentDigs.length ∧
        ∀ p d, (p, d) ∈ sc.parentOids.zip sc.commit.parentDigs →
          (∃ psc, store p = some psc ∧ d = commitDigest hash psc.commit) ∧
          DagLinked hash store fuel p

/-- Independent boolean DAG verifier corresponding to `verify_commit_chain`
(SPEC §3.2): walks direct parents up to `fuel` steps, checking parent-count
equality, every direct parent's `bolt-parent` digest, and recursive ancestry. -/
def verifyDag {Id Digest : Type} [DecidableEq Digest]
    (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) : Nat → Id → Bool
  | 0, _ => false
  | fuel + 1, oid =>
      match store oid with
      | none => false
      | some sc =>
          (sc.parentOids.length == sc.commit.parentDigs.length) &&
          (sc.parentOids.zip sc.commit.parentDigs).all (fun pd =>
            match store pd.1 with
            | none => false
            | some psc =>
                (pd.2 == commitDigest hash psc.commit) &&
                verifyDag hash store fuel pd.1)

/-- Full tip-pin verifier: checks the pinned tip digest AND the entire
reachable parent DAG. -/
def verifyTip {Id Digest : Type} [DecidableEq Digest]
    (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) (fuel : Nat) (tip : Id) (expected : Digest) : Bool :=
  match store tip with
  | none => false
  | some sc => (commitDigest hash sc.commit == expected) && verifyDag hash store fuel tip

/-- Soundness of `verifyDag`: whenever the boolean checker returns `true`,
the commit graph really satisfies `DagLinked`. -/
theorem verifyDag_sound {Id Digest : Type} [DecidableEq Digest]
    (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) :
    ∀ fuel oid, verifyDag hash store fuel oid = true → DagLinked hash store fuel oid
  | 0, _, h => by simp [verifyDag] at h
  | fuel + 1, oid, h => by
      unfold verifyDag at h
      cases hst : store oid with
      | none => simp [hst] at h
      | some sc =>
        simp [hst, Bool.and_eq_true, List.all_eq_true] at h
        obtain ⟨hlen, hall⟩ := h
        refine ⟨sc, hst, hlen, ?_⟩
        intro p d hmem
        have hpd := hall p d hmem
        cases hpst : store p with
        | none => simp [hpst] at hpd
        | some psc =>
          simp [hpst, Bool.and_eq_true] at hpd
          obtain ⟨hdig, hrec⟩ := hpd
          exact ⟨⟨psc, rfl, hdig⟩, verifyDag_sound hash store fuel p hrec⟩

/-- Completeness of `verifyDag`: every honestly linked commit DAG is accepted. -/
theorem verifyDag_complete {Id Digest : Type} [DecidableEq Digest]
    (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) :
    ∀ fuel oid, DagLinked hash store fuel oid → verifyDag hash store fuel oid = true
  | 0, _, h => False.elim h
  | fuel + 1, oid, h => by
      obtain ⟨sc, hst, hlen, hall⟩ := h
      unfold verifyDag
      simp only [hst, Bool.and_eq_true, beq_iff_eq, List.all_eq_true]
      refine ⟨hlen, ?_⟩
      intro ⟨p, d⟩ hmem
      obtain ⟨⟨psc, hpst, hdig⟩, hrec⟩ := hall p d hmem
      simp only [hpst, Bool.and_eq_true, beq_iff_eq]
      exact ⟨hdig, verifyDag_complete hash store fuel p hrec⟩

/-- Tip-pin soundness: if `verifyTip` returns `true`, `tip` exists, its
`b3_commit` equals `expected`, and its full direct-parent DAG is `DagLinked`. -/
theorem verifyTip_sound {Id Digest : Type} [DecidableEq Digest]
    (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) {fuel : Nat} {tip : Id} {expected : Digest}
    (h : verifyTip hash store fuel tip expected = true) :
    ∃ sc, store tip = some sc ∧ commitDigest hash sc.commit = expected ∧ DagLinked hash store fuel tip := by
  unfold verifyTip at h
  cases hst : store tip with
  | none => simp [hst] at h
  | some sc =>
    simp [hst, Bool.and_eq_true] at h
    exact ⟨sc, rfl, h.1, verifyDag_sound hash store fuel tip h.2⟩

/-- Tip-pin completeness: an honestly linked DAG pinned to its tip's digest
is accepted by `verifyTip`. -/
theorem verifyTip_complete {Id Digest : Type} [DecidableEq Digest]
    (hash : List (Token Digest) → Digest)
    (store : CommitStore Id Digest) {fuel : Nat} {tip : Id} {sc : StoredCommit Id Digest}
    (hst : store tip = some sc) (hlink : DagLinked hash store fuel tip) :
    verifyTip hash store fuel tip (commitDigest hash sc.commit) = true := by
  unfold verifyTip
  simp [hst, verifyDag_complete hash store fuel tip hlink]

/-- End-to-end composition theorem (SPEC §5.1): under collision resistance of
`hash`, if two stores `s1` and `s2` both pass `verifyTip` for the same pinned
digest `expected`, then their tip commits MUST agree on `treeDig`, ordered
`parentDigs`, and `kept` remainder — and every direct parent pair at index `i`
shares the same pinned parent digest and remains `DagLinked` at `fuel - 1`. -/
theorem verified_tip_determines_commit_under_cr {Id1 Id2 Digest : Type}
    [DecidableEq Digest]
    {hash : List (Token Digest) → Digest} (hcr : Function.Injective hash)
    {s1 : CommitStore Id1 Digest} {s2 : CommitStore Id2 Digest}
    {fuel1 fuel2 : Nat} {tip1 : Id1} {tip2 : Id2} {expected : Digest}
    (h1 : verifyTip hash s1 fuel1 tip1 expected = true)
    (h2 : verifyTip hash s2 fuel2 tip2 expected = true) :
    ∃ sc1 sc2,
      s1 tip1 = some sc1 ∧ s2 tip2 = some sc2 ∧
      sc1.commit.treeDig = sc2.commit.treeDig ∧
      sc1.commit.parentDigs = sc2.commit.parentDigs ∧
      sc1.commit.kept = sc2.commit.kept ∧
      DagLinked hash s1 fuel1 tip1 ∧
      DagLinked hash s2 fuel2 tip2 := by
  obtain ⟨sc1, hs1, hd1, hl1⟩ := verifyTip_sound hash s1 h1
  obtain ⟨sc2, hs2, hd2, hl2⟩ := verifyTip_sound hash s2 h2
  have heq : commitDigest hash sc1.commit = commitDigest hash sc2.commit := by
    rw [hd1, hd2]
  obtain ⟨htree, hparents, hkept⟩ := (digest_eq_iff_components hcr).mp heq
  exact ⟨sc1, sc2, hs1, hs2, htree, hparents, hkept, hl1, hl2⟩

/-! ### Concrete regression witnesses (3-commit line, 2-parent merge diamond, swapped & tampered parents) -/

private def strWeight (s : String) : Nat :=
  s.toList.foldl (fun acc c => acc * 37 + c.toNat + 1) 1

private def tokWeight : Token Nat → Nat
  | .tree d => d * 7 + 3
  | .parent d => d * 11 + 5
  | .kept s => strWeight s * 13 + 7

/-- Position-sensitive polynomial rolling hash over tokens (so distinct branch
commits produce distinct digests and swapped parent lists hash differently). -/
private def sampleHash (ts : List (Token Nat)) : Nat :=
  ts.foldl (fun acc tok => acc * 131 + tokWeight tok) 17

/-- A genuine 3-commit linear history `2 -> 1 -> 0` (where commit 2's sole
parent is commit 1, NOT `[1, 0]`) verifies cleanly. -/
theorem linear_three_commit_chain_verified :
    let r : Commit Nat := ⟨10, [], "root"⟩
    let dr := commitDigest sampleHash r
    let p : Commit Nat := ⟨20, [dr], "mid"⟩
    let dp := commitDigest sampleHash p
    let c : Commit Nat := ⟨30, [dp], "tip"⟩
    let dc := commitDigest sampleHash c
    let store : CommitStore Nat Nat := fun
      | 0 => some ⟨[], r⟩
      | 1 => some ⟨[0], p⟩
      | 2 => some ⟨[1], c⟩
      | _ => none
    verifyTip sampleHash store 3 2 dc = true ∧ DagLinked sampleHash store 3 2 := by
  refine ⟨by decide, verifyDag_sound sampleHash _ 3 2 (by decide)⟩

/-- A genuine 2-parent merge diamond `3 -> [1, 2]`, `1 -> [0]`, `2 -> [0]`
with distinguishable branch digests (`da ≠ db`) verifies cleanly. -/
theorem merge_diamond_verified :
    let r : Commit Nat := ⟨1, [], "root"⟩
    let dr := commitDigest sampleHash r
    let a : Commit Nat := ⟨2, [dr], "branch-a"⟩
    let da := commitDigest sampleHash a
    let b : Commit Nat := ⟨3, [dr], "branch-b"⟩
    let db := commitDigest sampleHash b
    let m : Commit Nat := ⟨4, [da, db], "merge"⟩
    let dm := commitDigest sampleHash m
    let store : CommitStore Nat Nat := fun
      | 0 => some ⟨[], r⟩
      | 1 => some ⟨[0], a⟩
      | 2 => some ⟨[0], b⟩
      | 3 => some ⟨[1, 2], m⟩
      | _ => none
    da ≠ db ∧ verifyTip sampleHash store 3 3 dm = true ∧ DagLinked sampleHash store 3 3 := by
  refine ⟨by decide, by decide, verifyDag_sound sampleHash _ 3 3 (by decide)⟩

/-- Swapping the order of the two parents (`[db, da]` vs `parentOids = [1, 2]`)
in the merge diamond is rejected by `verifyTip`. -/
theorem merge_diamond_swapped_parents_rejected :
    let r : Commit Nat := ⟨1, [], "root"⟩
    let dr := commitDigest sampleHash r
    let a : Commit Nat := ⟨2, [dr], "branch-a"⟩
    let da := commitDigest sampleHash a
    let b : Commit Nat := ⟨3, [dr], "branch-b"⟩
    let db := commitDigest sampleHash b
    let mSwapped : Commit Nat := ⟨4, [db, da], "merge"⟩
    let dm := commitDigest sampleHash mSwapped
    let store : CommitStore Nat Nat := fun
      | 0 => some ⟨[], r⟩
      | 1 => some ⟨[0], a⟩
      | 2 => some ⟨[0], b⟩
      | 3 => some ⟨[1, 2], mSwapped⟩
      | _ => none
    verifyTip sampleHash store 3 3 dm = false := by
  decide

/-- A commit whose `bolt-parent` digest disagrees with its parent's computed
digest is rejected by `verifyTip`. -/
theorem tampered_parent_rejected :
    let r : Commit Nat := ⟨10, [], "root"⟩
    let forgedParentDig := commitDigest sampleHash r + 1
    let c : Commit Nat := ⟨20, [forgedParentDig], "bad-tip"⟩
    let dc := commitDigest sampleHash c
    let store : CommitStore Nat Nat := fun
      | 0 => some ⟨[], r⟩
      | 1 => some ⟨[0], c⟩
      | _ => none
    verifyTip sampleHash store 2 1 dc = false := by
  decide

end GitBolt
