import Derivation
import Records
import Gitlinks
import GitBolt.Canonical

/-! Explicit composition on supplied canonical bytes, not a proof of
    Git's object store, of the encoders, or of the batch or disk Notebook. -/
open Aeneas Aeneas.Std Result rust_bolt canonical
namespace BoltProof.Objects
open Derivation

inductive Domain where
  | blob | tree | commit
  deriving DecidableEq

def kind : Domain → Kind
  | .blob => .Blob
  | .tree => .Tree
  | .commit => .Commit

/-- Independently specified §1 strings, including the fixed date. -/
def label : Domain → ByteArray
  | .blob => "git-bolt 2026-11-28 file".toUTF8
  | .tree => "git-bolt 2026-11-28 directory".toUTF8
  | .commit => "git-bolt 2026-11-28 commit".toUTF8

/-- Different *inputs to the first phase*. No assumption or assertion
    that distinct contexts or messages give different digest bytes. -/
theorem distinct : Function.Injective label := by
  intro a b
  cases a <;> cases b <;> simp only [label,String.toUTF8_eq_toByteArray,String.toByteArray_inj] <;>
    decide

/-- Each case calls the extracted constructor and the extracted method. -/
noncomputable def run (r : HashCalls) (domain : Domain) (x : Buf) : Result Digest :=
  Std.bind (@ContextKeys.new r) fun ks =>
    match domain with
    | .blob => @ContextKeys.hash_file r ks x
    | .tree => @ContextKeys.hash_dir r ks x
    | .commit => @ContextKeys.hash_commit r ks x

def Collision (domain : Domain) (x y : Buf) : Prop :=
  bytes x.val ≠ bytes y.val ∧
    Blake3.derive_key (label domain) (bytes x.val) 32 =
    Blake3.derive_key (label domain) (bytes y.val) 32

variable {r : HashCalls} (law : Library r)
include law

/-- §1–2: raw blob, encoded tree or canonical commit bytes. -/
theorem derive (domain : Domain) (x : Buf) :
    ∃ d, run r domain x = ok d ∧ bytes d.val = Blake3.derive_key (label domain) (bytes x.val) 32 := by
  rw [run,ready law,bind_ok]
  have h := slots law keys x
  cases domain with
  | blob => exact ⟨_,h.1,phases (label .blob) x⟩
  | tree => exact ⟨_,h.2.1,phases (label .tree) x⟩
  | commit => exact ⟨_,h.2.2,phases (label .commit) x⟩

/-- An in-memory check on the same Git OID and changed bytes either
    reports both digests without changing state, or yields a collision
    on *these specific distinct inputs*. Any finite calls may intervene. -/
theorem changed (domain : Domain) (x y : Buf) (ne : x.val ≠ y.val)
    {first last : notebook.Notebook} (history : Records.Calls first last)
    (oid : Oid) (old : Digest) (had : run r domain x = ok old)
    (stored : first.get (kind domain) oid = ok (some old)) :
    ∃ d, run r domain y = ok d ∧
      (last.check_and_record (kind domain) oid d = ok (.Err ⟨kind domain,oid,old,d⟩,last) ∨
        Collision domain x y) := by
  obtain ⟨a,prev,left⟩ := derive law domain x
  obtain ⟨b,next,right⟩ := derive law domain y
  rw [had,ok.injEq] at prev
  subst a
  refine ⟨b,next,?_⟩
  by_cases same : old = b
  · exact .inr ⟨fun eq => ne (bytes_injective eq), left.symm.trans (same.symm ▸ right)⟩
  · exact .inl (Records.sticky_collision history _ _ _ _ _ stored (.inr same))

/-- Starting from an absent binding, even two inputs which Git maps to
    the same OID need a real C2SP collision to get past this API together. -/
theorem observe (domain : Domain) (x y : Buf) (ne : x.val ≠ y.val)
    (nb : notebook.Notebook) (oid : Oid) (fresh : Records.lookup oid nb.entries = none) :
    ∃ a b next, run r domain x = ok a ∧ run r domain y = ok b ∧
      nb.check_and_record (kind domain) oid a = ok (.Ok .Added,next) ∧
      (next.check_and_record (kind domain) oid b = ok (.Err ⟨kind domain,oid,a,b⟩,next) ∨
       Collision domain x y) := by
  obtain ⟨a,ha,_⟩ := derive law domain x
  obtain ⟨next,added,stored⟩ := Records.added nb (kind domain) oid a fresh
  obtain ⟨b,hb,check⟩ := changed law domain x y ne .start oid a ha stored
  exact ⟨a,b,next,ha,hb,added,check⟩

/-- A changed list of valid canonical entries cannot be hidden in the
    encoding. Reduce evasion at this boundary to a directory collision. -/
theorem substitution (es fs : List GitBolt.Entry) (different : es ≠ fs)
    (valid : ∀ e ∈ es, GitBolt.ValidEntry e) (valid' : ∀ e ∈ fs, GitBolt.ValidEntry e)
    (x y : Buf) (before : Links.bytes x.val = GitBolt.canonicalTree es)
    (after : Links.bytes y.val = GitBolt.canonicalTree fs)
    {first last : notebook.Notebook} (history : Records.Calls first last)
    (oid : Oid) (old : Digest) (had : run r .tree x = ok old)
    (stored : first.get .Tree oid = ok (some old)) :
    ∃ d, run r .tree y = ok d ∧
      (last.check_and_record .Tree oid d = ok (.Err ⟨.Tree,oid,old,d⟩,last) ∨ Collision .tree x y) := by
  apply changed law .tree x y _ history oid old had stored
  intro eq
  apply different
  apply GitBolt.canonicalTree_injective es fs valid valid'
  rw [← before,← after,eq]

/-- For UTF-8 encodings from the grouped-header §2.3 model, a stripped
    header including its continuations cannot affect the computed digest.
    Not a validation or parsing result about untrusted raw commit text. -/
theorem overlay (tree : String) (parents : List String) (a b : List GitBolt.Header)
    (h : GitBolt.Header) (body : Option String) (strip : GitBolt.isStripped h = true)
    (x y : Buf) (before : bytes x.val = (GitBolt.canonicalCommit tree parents (a ++ b) body).toUTF8)
    (after : bytes y.val = (GitBolt.canonicalCommit tree parents (a ++ h::b) body).toUTF8) :
    ∃ d, run r .commit x = ok d ∧ run r .commit y = ok d ∧
      bytes d.val = Blake3.derive_key (label .commit) (bytes x.val) 32 := by
  rw [GitBolt.canonical_invariant_under_stripped tree parents a b h body strip,← before] at after
  have eq : y = x := Slice.ext _ _ (bytes_injective after)
  obtain ⟨d,call,digest⟩ := derive law .commit x
  exact ⟨d,call,by rwa [eq],digest⟩

end BoltProof.Objects
