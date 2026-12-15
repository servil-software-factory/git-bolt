import Oids

/-! Byte predicates (§0, §2.2). `all` accepts an empty iterator. These
    results concern the actual predicates, not a length check, UTF-8
    decoder, numeric accumulator or the separate Rust hexadecimal codec. -/
open Aeneas Aeneas.Std Result rust_bolt
namespace BoltProof.Radix

def octal (x : U8) : Bool := decide (48 ≤ x.val ∧ x.val ≤ 55)
def lower (x : U8) : Bool := decide ((48 ≤ x.val ∧ x.val ≤ 57) ∨ (97 ≤ x.val ∧ x.val ≤ 102))

private theorem octalByte (x : U8) :
    canonical.is_all_octal.closure.Insts.CoreOpsFunctionFnMutTupleShared1U8Bool.call_mut () x
      = ok (octal x,()) := by
  have interval (lo hi : Nat) :
      (if lo ≤ x.val then if x.val ≤ hi then ok (true,()) else ok (false,()) else ok (false,())) =
      ok (decide (lo ≤ x.val ∧ x.val ≤ hi),()) := by
    by_cases a : lo ≤ x.val <;> by_cases b : x.val ≤ hi <;> simp [a,b]
  simp only [canonical.is_all_octal.closure.Insts.CoreOpsFunctionFnMutTupleShared1U8Bool.call_mut,
    UScalar.le_equiv,UScalar.ofNatCore_val_eq,interval,octal]

private theorem hexByte (x : U8) :
    hex.is_lower_hex.closure.Insts.CoreOpsFunctionFnMutTupleU8Bool.call_mut () x = ok (lower x,()) := by
  have interval (lo hi : U8) : core.ops.range.RangeInclusive.contains core.cmp.PartialOrdU8
      core.cmp.PartialOrdU8 core.cmp.PartialOrdU8 ⟨lo,hi,false⟩ x =
      ok (decide (lo.val ≤ x.val ∧ x.val ≤ hi.val)) := by
    simp only [core.ops.range.RangeInclusive.contains,core.cmp.impls.PartialOrdU8.le,
      Bool.false_eq_true,↓reduceIte,bind_ok,decide_eq_true_eq]
    by_cases h : lo.val ≤ x.val <;> simp [h]
    rfl
  by_cases digit : 48 ≤ x.val ∧ x.val ≤ 57 <;>
    simp only [hex.is_lower_hex.closure.Insts.CoreOpsFunctionFnMutTupleU8Bool.call_mut,
      core.num.U8.is_ascii_digit,core.ops.range.RangeInclusive.new,interval,UScalar.ofNatCore_val_eq,
      bind_ok,lower,digit,and_self,decide_false,decide_true,Bool.false_eq_true,↓reduceIte,true_or,false_or]

private theorem loop (f : core.ops.function.FnMut Unit U8 Bool) (p : U8 → Bool)
    (step : ∀ x, f.call_mut () x = ok (p x,())) (xs : List U8) (n : Nat) :
    ∃ i, checkAll f xs n () = ok (xs.all p,i) := by
  induction xs generalizing n with
  | nil => exact ⟨n,rfl⟩
  | cons x xs ih =>
    rw [checkAll,step,bind_ok,uncurry_apply_pair,List.all_cons]
    cases h : p x with
    | false => exact ⟨n+1,rfl⟩
    | true => exact ih (n+1)

/-- No numeric overflow precondition: this checks digits only. -/
theorem octal_bytes (s : Buf) : canonical.is_all_octal s = ok (s.val.all octal) := by
  obtain ⟨i,h⟩ := loop
    canonical.is_all_octal.closure.Insts.CoreOpsFunctionFnMutTupleShared1U8Bool octal octalByte s.val 0
  simp only [canonical.is_all_octal,core.slice.Slice.iter,
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.all,List.drop_zero,h,
    bind_ok,uncurry_apply_pair]

theorem hex_bytes (s : Str) : hex.is_lower_hex s = ok ((show Buf from s).val.all lower) := by
  obtain ⟨i,h⟩ := loop hex.is_lower_hex.closure.Insts.CoreOpsFunctionFnMutTupleU8Bool lower hexByte
    (show Buf from s).val 0
  simp only [hex.is_lower_hex,core.str.Str.bytes,core.slice.Slice.iter,
    core.str.iter.Bytes.Insts.CoreIterTraitsIteratorIteratorU8.all,
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.all,List.drop_zero,h,
    bind_ok,uncurry_apply_pair]

/-- One uppercase ASCII byte anywhere is enough, even among valid digits. -/
theorem uppercase (s : Str) (x : U8) (present : x ∈ (show Buf from s).val)
    (upper : 65 ≤ x.val ∧ x.val ≤ 90) : hex.is_lower_hex s = ok false := by
  rw [hex_bytes,ok.injEq,Bool.eq_false_iff]
  intro accepted
  have bad := List.all_eq_true.mp accepted x present
  simp only [lower,decide_eq_true_eq] at bad
  omega

end BoltProof.Radix
