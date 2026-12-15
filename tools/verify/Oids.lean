import Bolt.Funs

/-! Byte comparison and the extracted Git key operations used at the
    standard-library map boundary. No injectivity assumption on a hash. -/
open Aeneas Aeneas.Std Result rust_bolt
namespace BoltProof

abbrev Oid := git.GitOid
abbrev Kind := git.ObjKind
abbrev Digest := Std.Array U8 32#usize
abbrev Buf := Slice U8

deriving instance DecidableEq for git.GitOid, git.ObjKind

theorem succeeds {α : Type} {r : Result α} {p : α → Prop} (h : WP.spec r p) :
    ∃ a, r = .ok a ∧ p a := by
  cases r <;> simp_all only [WP.spec_div, WP.spec_vis, WP.spec_ok, Result.ok.injEq, exists_eq_left']

theorem array_eq {n : Usize} (a b : Std.Array U8 n) :
    core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b = ok (decide (a = b)) := by
  obtain ⟨v,h,iff⟩ := succeeds
    (core.slice.cmp.PartialEqSlice.eq_homo_spec core.cmp.PartialEqU8 a.to_slice b.to_slice (by
      intro x y
      change WP.spec (ok (decide (x ≠ y))) _
      simp only [WP.spec_ok,decide_eq_true_eq]))
  have converted : core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b =
      core.slice.cmp.PartialEqSlice.eq core.cmp.PartialEqU8 a.to_slice b.to_slice := by
    simp only [core.array.equality.PartialEqArray.eq,core.slice.cmp.PartialEqSlice.eq,
      Std.Array.length,Slice.length,Std.Array.val_to_slice,a.property,b.property,↓reduceIte]
  rw [converted,h]
  apply congrArg ok
  apply Bool.eq_iff_iff.mpr
  rw [iff,decide_eq_true_iff,Slice.eq_iff,Std.Array.val_to_slice,Std.Array.val_to_slice,Std.Array.eq_iff]

theorem kind_eq (a b : Kind) :
    git.ObjKind.Insts.CoreCmpPartialEqObjKind.eq a b = ok (decide (a = b)) := by
  cases a <;> cases b <;>
    simp [git.ObjKind.Insts.CoreCmpPartialEqObjKind.eq,git.ObjKind.read_discriminant]

theorem oid_eq (a b : Oid) : git.GitOid.Insts.CoreCmpPartialEqGitOid.eq a b = ok (decide (a = b)) := by
  cases a <;> cases b <;>
    simp [git.GitOid.Insts.CoreCmpPartialEqGitOid.eq,git.GitOid.read_discriminant,array_eq]

private theorem lex (xs ys : List U8) :
    ∃ o, rust_bolt.Array.Insts.CoreCmpOrd.lex core.cmp.OrdU8 xs ys = ok o ∧ (o = .eq ↔ xs = ys) := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp [rust_bolt.Array.Insts.CoreCmpOrd.lex]
  | cons x xs ih =>
    cases ys with
    | nil => simp [rust_bolt.Array.Insts.CoreCmpOrd.lex]
    | cons y ys =>
      rw [rust_bolt.Array.Insts.CoreCmpOrd.lex]
      have c : core.cmp.OrdU8.cmp x y = ok (compare x.val y.val) := rfl
      rw [c,bind_ok]
      by_cases h : x = y
      · subst y; simpa using ih ys
      · have ne : compare x.val y.val ≠ .eq := fun he => h (UScalar.eq_of_val_eq (compare_eq_iff_eq.mp he))
        exact ⟨_,ite_eq_right ne,by simp [ne,h]⟩

/-- The derived ordering tested by the map cannot compare a SHA-1 key
    equal to a SHA-256 key, or two different IDs of the same format. -/
theorem oid_order (a b : Oid) :
    ∃ o, git.GitOid.Insts.CoreCmpOrd.cmp a b = ok o ∧ (o = .eq ↔ a = b) := by
  cases a <;> cases b
  · rename_i x y
    simpa only [git.GitOid.Insts.CoreCmpOrd.cmp,rust_bolt.Array.Insts.CoreCmpOrd.cmp,
      git.GitOid.Sha1.injEq,Std.Array.eq_iff] using lex x.val y.val
  · refine ⟨.lt,?_,by simp⟩
    simp [git.GitOid.Insts.CoreCmpOrd.cmp,git.GitOid.read_discriminant,core.cmp.impls.OrdIsize.cmp]; decide
  · refine ⟨.gt,?_,by simp⟩
    simp [git.GitOid.Insts.CoreCmpOrd.cmp,git.GitOid.read_discriminant,core.cmp.impls.OrdIsize.cmp]; decide
  · rename_i x y
    simpa only [git.GitOid.Insts.CoreCmpOrd.cmp,rust_bolt.Array.Insts.CoreCmpOrd.cmp,
      git.GitOid.Sha256.injEq,Std.Array.eq_iff] using lex x.val y.val

def oidBytes : Oid → Buf
  | .Sha1 a => a.to_slice
  | .Sha256 a => a.to_slice

theorem oid_view (oid : Oid) : oid.as_bytes = ok (oidBytes oid) ∧
    match oid with
    | .Sha1 _ => oid.format = ok .Sha1 ∧ (oidBytes oid).val.length = 20
    | .Sha256 _ => oid.format = ok .Sha256 ∧ (oidBytes oid).val.length = 32 := by
  cases oid <;> simp [git.GitOid.as_bytes,git.GitOid.format,oidBytes]

theorem oid_bytes_injective : Function.Injective oidBytes := by
  rintro (_|_) (_|_) h
  all_goals simp only [oidBytes,Slice.eq_iff,Std.Array.val_to_slice] at h
  · exact congrArg git.GitOid.Sha1 (Std.Array.ext _ _ h)
  · have := congrArg List.length h; simp at this
  · have := congrArg List.length h; simp at this
  · exact congrArg git.GitOid.Sha256 (Std.Array.ext _ _ h)

end BoltProof
