import Render
import GitBolt.Notebook

/-! The actual in-memory `Notebook` decision on a single observation.
    There is no disk, parsing, batch or locking assumption in this model.
    The map adapter models successful standard-library lookups and inserts. -/
open Aeneas Aeneas.Std Result rust_bolt
namespace BoltProof.Records
open notebook

abbrev Entry := Kind × Digest
abbrev Rows := List (Oid × Entry)
abbrev Answer := core.result.Result RecordOutcome Collision

def lookup (key : Oid) : Rows → Option Entry
  | [] => none
  | (k,v)::xs => if k = key then some v else lookup key xs

private theorem search (oid : Oid) (xs : Rows) :
    alloc.collections.btree.map.BTreeMap.find (core.borrow.Borrow.Blanket Oid)
      git.GitOid.Insts.CoreCmpOrd oid xs = ok (lookup oid xs) := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    obtain ⟨k,v⟩ := p
    obtain ⟨o,h,eq⟩ := oid_order k oid
    rw [alloc.collections.btree.map.BTreeMap.find]
    change (Std.bind (ok k) fun key => Std.bind (git.GitOid.Insts.CoreCmpOrd.cmp key oid) _) = _
    simp only [bind_ok,h,eq,lookup,ih]
    split <;> rfl

/-- `get` returns a stored digest only for the requested object kind. -/
theorem get_exact (nb : Notebook) (kind : Kind) (key : Oid) :
    nb.get kind key = ok (match lookup key nb.entries with
      | none => none
      | some (k,d) => if k = kind then some d else none) := by
  rw [Notebook.get,alloc.collections.btree.map.BTreeMap.get, search,bind_ok]
  cases h : lookup key nb.entries with
  | none => rfl
  | some p =>
    obtain ⟨k,d⟩ := p
    simp only [core.option.Option.and_then,
      Notebook.get.closure.Insts.CoreOpsFunctionFnOnceTupleShared2PairObjKindArrayU832OptionArrayU832.call_once,
      uncurry_apply_pair,kind_eq,bind_ok,core.bool.Bool.then_some,decide_eq_true_eq]

theorem get_some (nb : Notebook) (kind : Kind) (key : Oid) (d : Digest) :
    nb.get kind key = ok (some d) ↔ lookup key nb.entries = some (kind,d) := by
  rw [get_exact,ok.injEq]
  cases lookup key nb.entries with
  | none => simp
  | some p => obtain ⟨k,v⟩ := p; by_cases e : k = kind <;> simp [e]

/-- Exact returned value *and* returned Notebook, for every call. The
    collision contains the old bytes, not just the proposed replacement. -/
theorem record (nb : Notebook) (kind : Kind) (key : Oid) (d : Digest) :
    nb.check_and_record kind key d = ok (match lookup key nb.entries with
      | none => (.Ok .Added, ⟨(key,(kind,d)) :: nb.entries⟩)
      | some (k,v) => if k = kind ∧ v = d then (.Ok .Matched, nb)
        else (.Err ⟨kind,key,v,d⟩,nb)) := by
  rw [Notebook.check_and_record,alloc.collections.btree.map.BTreeMap.get,search,bind_ok]
  cases h : lookup key nb.entries with
  | none =>
    simp only [alloc.collections.btree.map.BTreeMap.insert,search,h,bind_ok,uncurry_apply_pair]
  | some p =>
    obtain ⟨k,v⟩ := p
    by_cases hk : k = kind <;> by_cases hv : v = d <;>
      simp [kind_eq,array_eq,hk,hv]

theorem added (nb : Notebook) (k : Kind) (key : Oid) (d : Digest)
    (fresh : lookup key nb.entries = none) :
    ∃ nb', nb.check_and_record k key d = ok (.Ok .Added, nb') ∧ nb'.get k key = ok (some d) := by
  refine ⟨⟨(key,(k,d)) :: nb.entries⟩,?_,?_⟩
  · rw [record,fresh]
  · rw [get_some,lookup,ite_eq_left rfl]

theorem matched (nb : Notebook) (k : Kind) (key : Oid) (d : Digest)
    (old : nb.get k key = ok (some d)) :
    nb.check_and_record k key d = ok (.Ok .Matched, nb) := by
  rw [record,(get_some ..).mp old]; simp

/-- Cross-type reuse fails even when the observed digest equals the old
    one. A digest change alone also suffices. No state change in either case. -/
theorem collision (nb : Notebook) (k k' : Kind) (key : Oid) (d d' : Digest)
    (old : nb.get k key = ok (some d)) (conflict : k ≠ k' ∨ d ≠ d') :
    nb.check_and_record k' key d' = ok (.Err ⟨k',key,d,d'⟩,nb) := by
  rw [record,(get_some ..).mp old]
  exact congrArg ok (ite_eq_right (fun h => conflict.elim (· h.1) (· h.2)))

/-- Any existing observation survives every successful or rejected call. -/
theorem preserves (nb nb' : Notebook) (k k' : Kind) (key other : Oid) (d d' : Digest) (a : Answer)
    (old : nb.get k key = ok (some d))
    (run : nb.check_and_record k' other d' = ok (a,nb')) : nb'.get k key = ok (some d) := by
  rw [record,ok.injEq] at run
  cases h : lookup other nb.entries with
  | none =>
    have had := (get_some ..).mp old
    have ne : other ≠ key := by rintro rfl; rw [h] at had; cases had
    rw [h] at run
    cases run
    rw [get_some,lookup,ite_eq_right ne]; exact had
  | some p =>
    rw [h] at run
    obtain ⟨prev,v⟩ := p
    by_cases e : prev = k' ∧ v = d' <;>
      simp only [e,and_self,↓reduceIte,Prod.mk.injEq] at run <;>
      rw [← run.2] <;> exact old

/-- Any finite sequence of these API calls, including collisions. Not the
    separately implemented, atomic `merge_observations` operation. -/
inductive Calls (initial : Notebook) : Notebook → Prop where
  | start : Calls initial initial
  | step {nb nb' kind key d a} (trace : Calls initial nb)
      (call : nb.check_and_record kind key d = ok (a,nb')) : Calls initial nb'

theorem never_overwrites {initial last : Notebook} (calls : Calls initial last)
    (k : Kind) (key : Oid) (d : Digest) (old : initial.get k key = ok (some d)) :
    last.get k key = ok (some d) := by
  induction calls with
  | start => exact old
  | step _ run ih => exact preserves _ _ _ _ _ _ _ _ _ ih run

/-- The collision alarm is sticky across the same history of observations. -/
theorem sticky_collision {initial last : Notebook} (calls : Calls initial last)
    (k k' : Kind) (key : Oid) (d d' : Digest) (old : initial.get k key = ok (some d))
    (conflict : k ≠ k' ∨ d ≠ d') :
    last.check_and_record k' key d' = ok (.Err ⟨k',key,d,d'⟩,last) :=
  collision last k k' key d d' (never_overwrites calls k key d old) conflict

def specKind : Kind → GitBolt.Notebook.ObjKind
  | .Blob => .blob
  | .Tree => .tree
  | .Commit => .commit
  | .Tag => .tag

private theorem kinds : Function.Injective specKind := by
  intro a b
  cases a <;> cases b <;> simp [specKind]

def entry (e : Entry) := (specKind e.1, digestText e.2)
def rows (xs : Rows) : GitBolt.Notebook.Entries := xs.map fun (oid,v) => (keyText oid,entry v)

private theorem spec_lookup (oid : Oid) (xs : Rows) :
    GitBolt.Notebook.lookup (rows xs) (keyText oid) = (lookup oid xs).map entry := by
  induction xs with
  | nil => rfl
  | cons p xs ih =>
    obtain ⟨k,v⟩ := p
    change GitBolt.Notebook.lookup ((keyText k,entry v)::rows xs) _ = _
    by_cases h : k = oid
    · subst k; rw [GitBolt.Notebook.lookup_cons_same,lookup,ite_eq_left rfl]; rfl
    · have ne : keyText k ≠ keyText oid := fun e => h (key_injective e)
      rw [GitBolt.Notebook.lookup_cons_ne _ _ _ _ ne,ih,lookup,ite_eq_right h]

def interpret (a : Answer) (nb : Notebook) :
    Except String (GitBolt.Notebook.Entries × GitBolt.Notebook.RecordOutcome) :=
  match a with
  | .Ok .Added => .ok (rows nb.entries,.added)
  | .Ok .Matched => .ok (rows nb.entries,.matched)
  | .Err _ => .error "COLLISION DETECTED"

/-- Direct refinement of the independently maintained §6.2 spec. The
    model abstracts the alarm payload (specified exactly by `record`). -/
theorem refines (nb : Notebook) (k : Kind) (key : Oid) (d : Digest) :
    ∃ a next, nb.check_and_record k key d = ok (a,next) ∧
      interpret a next = GitBolt.Notebook.checkAndRecord
        (rows nb.entries) (specKind k) (keyText key) (digestText d) := by
  rw [record,GitBolt.Notebook.checkAndRecord,spec_lookup]
  cases lookup key nb.entries with
  | none => exact ⟨.Ok .Added,⟨(key,(k,d))::nb.entries⟩,rfl,rfl⟩
  | some e =>
    obtain ⟨prev,v⟩ := e
    simp only [Option.map_some,entry,Bool.and_eq_true,beq_iff_eq,kinds.eq_iff,digest_injective.eq_iff]
    by_cases h : prev = k ∧ v = d
    · rw [ite_eq_left h,ite_eq_left h];exact ⟨_,_,rfl,rfl⟩
    · rw [ite_eq_right h,ite_eq_right h];exact ⟨_,_,rfl,rfl⟩
end BoltProof.Records
