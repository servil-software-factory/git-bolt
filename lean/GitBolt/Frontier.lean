import GitBolt.Chain
import GitBolt.Notebook

/-!
# When may the hook omit work? (SPEC §§3.2–3.3, 6.2)

Two refinements of the existing reference models. `Chain` starts with
canonical tree and ordered parent digests (computed for plain commits,
claimed for carrying ones). `Notebook` starts with typed observations.
These are *not* claims about Git I/O, file identity, hashing, parsing,
the Rust implementation or lock atomicity. In particular an OID match
does not imply either `ExtendsStore` or `History` below.
-/

namespace GitBolt.Frontier

variable {Id Digest : Type} [DecidableEq Digest]

/-- Newly present objects are allowed. For every existing dependency the
    whole modeled object, not just the Git name, must stay unchanged. -/
def ExtendsStore (old cur : CommitStore Id Digest) : Prop :=
  ∀ i sc, old i = some sc → cur i = some sc

/-- Every saved digest came from a successful complete check in `old`.
    Nothing requires the table to cover all commits or to be prefix closed. -/
def Certified (hash : List (Token Digest) → Digest) (old : CommitStore Id Digest)
    (height : Nat) (cuts : Id → Option Digest) : Prop :=
  ∀ i d, cuts i = some d → verifyTip hash old height i d = true

/-- Check a pin, or a parent's digest, against a verified cut when available.
    Otherwise check this commit and recurse on *each* ordered parent edge. -/
def check (hash : List (Token Digest) → Digest) (cur : CommitStore Id Digest)
    (cuts : Id → Option Digest) : Nat → Id → Digest → Bool
  | 0, _, _ => false
  | n + 1, i, expected =>
    match cuts i with
    | some saved => saved == expected
    | none => match cur i with
      | none => false
      | some sc =>
        (commitDigest hash sc.commit == expected) &&
        (sc.parentOids.length == sc.commit.parentDigs.length) &&
        (sc.parentOids.zip sc.commit.parentDigs).all (fun pd => check hash cur cuts n pd.1 pd.2)

variable {hash : List (Token Digest) → Digest} {old cur : CommitStore Id Digest}
         {cuts : Id → Option Digest} {height : Nat}

omit [DecidableEq Digest] in
/-- Transport a complete linked subgraph to an extended store. Extra fuel
    does not change the links, even when other branches were added. -/
theorem transport (same : ExtendsStore old cur) (extra : Nat) {n : Nat} {i : Id}
    (h : DagLinked hash old n i) : DagLinked hash cur (extra + n) i := by
  induction n generalizing i with
  | zero => exact False.elim h
  | succ n ih =>
    obtain ⟨sc, hs, len, parents⟩ := h
    refine ⟨sc, same _ _ hs, len, ?_⟩
    intro p d edge
    obtain ⟨⟨pc, hp, hd⟩, linked⟩ := parents p d edge
    exact ⟨⟨pc, same _ _ hp, hd⟩, ih linked⟩

/-- Expanding a cut adds at most the height of the prior check. -/
theorem sound (same : ExtendsStore old cur) (cert : Certified hash old height cuts)
    {n : Nat} {i : Id} {d : Digest} (ok : check hash cur cuts n i d = true) :
    verifyTip hash cur (height + n) i d = true := by
  induction n generalizing i d with
  | zero => simp [check] at ok
  | succ n ih =>
    cases hit : cuts i with
    | some saved =>
      have eq : saved = d := by simpa [check, hit] using ok
      obtain ⟨sc, hs, hd, links⟩ := verifyTip_sound hash old (cert _ _ hit)
      rw [← eq, ← hd, Nat.add_comm]
      exact verifyTip_complete hash cur (same _ _ hs) (transport same _ links)
    | none =>
      cases hs : cur i with
      | none => simp [check, hit, hs] at ok
      | some sc =>
        simp only [check, hit, hs, Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at ok
        obtain ⟨⟨hd, len⟩, all⟩ := ok
        rw [← hd]
        apply verifyTip_complete hash cur hs
        refine ⟨sc, hs, len, ?_⟩
        intro p claim edge
        obtain ⟨pc, hp, dig, links⟩ := verifyTip_sound hash cur (ih (all (p, claim) edge))
        exact ⟨⟨pc, hp, dig.symm⟩, links⟩

/-- A cut cannot turn a successful raw check into a rejection. -/
theorem complete (same : ExtendsStore old cur) (cert : Certified hash old height cuts)
    {n : Nat} {i : Id} {d : Digest} (ok : verifyTip hash cur n i d = true) :
    check hash cur cuts n i d = true := by
  induction n generalizing i d with
  | zero => obtain ⟨_, _, _, impossible⟩ := verifyTip_sound hash cur ok; exact False.elim impossible
  | succ n ih =>
    obtain ⟨sc, hs, hd, links⟩ := verifyTip_sound hash cur ok
    cases hit : cuts i with
    | some saved =>
      obtain ⟨prior, hp, dig, _⟩ := verifyTip_sound hash old (cert _ _ hit)
      have eq := Option.some.inj ((same _ _ hp).symm.trans hs)
      subst prior
      simp [check, hit, ← dig, hd]
    | none =>
      obtain ⟨sc', hs', len, parents⟩ := links
      have eq := Option.some.inj (hs'.symm.trans hs)
      subst sc'
      simp only [check, hit, hs, Bool.and_eq_true, beq_iff_eq, List.all_eq_true]
      refine ⟨⟨hd, len⟩, ?_⟩
      intro ⟨p, claim⟩ edge
      obtain ⟨⟨pc, hp, dig⟩, linked⟩ := parents p claim edge
      apply ih
      exact dig.symm ▸ verifyTip_complete hash cur hp linked

/-- Equivalence for every expected digest, including every possible pin.
    The finite depth bounds need not be equal: a cut can save a long walk. -/
theorem same_pins (same : ExtendsStore old cur) (cert : Certified hash old height cuts)
    (i : Id) (d : Digest) :
    (∃ n, check hash cur cuts n i d = true) ↔ (∃ n, verifyTip hash cur n i d = true) := by
  constructor
  · rintro ⟨_, ok⟩; exact ⟨_, sound same cert ok⟩
  · rintro ⟨_, ok⟩; exact ⟨_, complete same cert ok⟩

open GitBolt.Notebook

abbrev Observation := ObjKind × String × String

/-- A receipt follows an arbitrary finite sequence of successful merges. -/
inductive History (seen : Entries) : Entries → Prop where
  | same : History seen seen
  | next {a b obs added matched} : History seen a →
      mergeObservations a obs = .ok (b, added, matched) → History seen b

theorem retained {seen now : Entries} (h : History seen now) {oid value}
    (oldRow : lookup seen oid = some value) : lookup now oid = some value := by
  induction h with
  | same => exact oldRow
  | next _ ok ih => exact mergeObservations_preserves_existing _ _ _ _ _ _ _ ih ok

/-- Delete any subset of observations, anywhere in the batch, but only
    those whose full (kind, OID, digest) triple was already compared. -/
inductive Omit (seen : Entries) : List Observation → List Observation → Prop where
  | nil : Omit seen [] []
  | keep {x xs ys} : Omit seen xs ys → Omit seen (x :: xs) (x :: ys)
  | skip {k o d xs ys} : lookup seen o = some (k, d) → Omit seen xs ys →
      Omit seen ((k, o, d) :: xs) ys

private def outcome (x : Entries × Nat × Bool) := (x.1, x.2.2)

private theorem staged {seen now : Entries} {xs ys : List Observation}
    (h : History seen now) (skip : Omit seen xs ys) (s : Entries) (m n : Nat) (bad : Bool) :
    outcome (mergeLoop now xs s m bad) = outcome (mergeLoop now ys s n bad) := by
  induction skip generalizing s m n bad with
  | nil => rfl
  | @keep x _ _ _ ih =>
    obtain ⟨k, o, d⟩ := x
    simp only [mergeLoop]
    split <;> try apply ih
    split <;> try apply ih
    split <;> apply ih
  | skip row _ ih =>
    simp only [mergeLoop, lookupOr, retained h row, beq_self_eq_true, Bool.true_and, ↓reduceIte]
    split <;> apply ih

/-- A hook exposes success or failure and the resulting rows. The number
    of redundant matches counted by the raw algorithm is deliberately hidden. -/
def result (book : Entries) (xs : List Observation) : Except String Entries :=
  match mergeObservations book xs with
  | .ok (rows, _, _) => .ok rows
  | .error reason => .error reason

theorem same_notebook {seen now : Entries} {xs ys : List Observation}
    (h : History seen now) (skip : Omit seen xs ys) : result now xs = result now ys := by
  have eq := staged h skip [] 0 0 false
  have ⟨rows, collision⟩ := Prod.mk.inj eq
  unfold result mergeObservations
  simp only [rows, collision]
  cases (mergeLoop now ys [] 0 false).2.2 <;> rfl

/-! Both conditions matter. The first example changes the stored tree;
    the second replaces the previously covered Notebook with an empty one. -/
private def treeToken : List (Token Nat) → Nat
  | .tree n :: _ => n
  | _ => 0

example :
    let initial : CommitStore Nat Nat := fun _ => some ⟨[], ⟨1, [], "root"⟩⟩
    let changed : CommitStore Nat Nat := fun _ => some ⟨[], ⟨2, [], "root"⟩⟩
    verifyTip treeToken initial 1 0 1 = true ∧
      check treeToken changed (fun _ => some 1) 1 0 1 = true ∧
      verifyTip treeToken changed 1 0 1 = false := by decide

example :
    let before : Entries := [("id", (.blob, "A"))]
    let batch : List Observation := [(.blob, "id", "A")]
    Omit before batch [] ∧ result [] batch = .ok before ∧ result [] [] = .ok [] :=
  ⟨.skip rfl .nil, rfl, rfl⟩

end GitBolt.Frontier
