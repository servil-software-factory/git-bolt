import Oids

/-! Byte-level contract for the *actual* anchor body truncation loop.
    Bytes need not be UTF-8. LF is the only line delimiter, and the
    marker must be at column zero (including at byte zero). -/
open Aeneas Aeneas.Std Result ControlFlow rust_bolt
namespace BoltProof.Armor

def marker : List U8 :=
  [45#u8,45#u8,45#u8,45#u8,45#u8,66#u8,69#u8,71#u8,73#u8,78#u8,32#u8]

def cut (xs : List U8) : List U8 :=
  if marker.isPrefixOf xs then []
  else if 10#u8 ∈ xs then
    let n := xs.idxOf 10#u8 + 1
    xs.take n ++ cut (xs.drop n)
  else xs
termination_by xs.length
decreasing_by
  have := List.idxOf_lt_length_iff.mpr (by assumption : 10#u8 ∈ xs)
  rw [List.length_drop]; omega

private theorem begins_eq (xs ys : List U8) :
    begins core.cmp.PartialEqU8 xs ys = ok (ys.isPrefixOf xs) := by
  induction ys generalizing xs with
  | nil => cases xs <;> rfl
  | cons b ys ih =>
    cases xs with
    | nil => rfl
    | cons a xs =>
      by_cases e : a = b
      · subst b; simp [begins,core.cmp.impls.PartialEqU8.eq,ih]
      · simp [begins,core.cmp.impls.PartialEqU8.eq,List.isPrefixOf_cons_cons,e,Ne.symm e]

abbrev newline := anchor.signed_tag_body.closure.Insts.CoreOpsFunctionFnMutTupleShared1U8Bool

private theorem find_lf (xs : List U8) :
    scan newline xs () = ok (if 10#u8 ∈ xs then some (xs.idxOf 10#u8) else none) := by
  induction xs with
  | nil => simp [scan]
  | cons a xs ih =>
    have isLF : newline.call_mut () a = ok (decide (a = 10#u8), ()) := rfl
    rw [scan,isLF,bind_ok]
    by_cases e : a = 10#u8
    · subst a; simp [uncurry_apply_pair]
    · by_cases h : 10#u8 ∈ xs <;>
        simp [uncurry_apply_pair,e,Ne.symm e,ih,h]

private theorem position (s : Buf) :
    ∃ it, core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.position newline
      ⟨s,0⟩ () = ok ((if 10#u8 ∈ s.val then some (indexWord (s.val.idxOf 10#u8)) else none), it) := by
  rw [core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.position]
  simp only [List.drop_zero,find_lf,bind_ok]
  split <;> exact ⟨_,rfl⟩

private theorem val_index (n : Nat) (h : n ≤ Usize.max) : (indexWord n).val = n := by
  change (BitVec.ofNat UScalarTy.Usize.numBits n).toNat = n
  rw [BitVec.toNat_ofNat,Nat.mod_eq_of_lt]
  rw [Usize.max,Usize.numBits] at h
  have := Nat.two_pow_pos UScalarTy.Usize.numBits
  omega

private theorem plus (a b : Usize) (h : a.val + b.val ≤ Usize.max) :
    ∃ k : Usize, (a + b = ok k ∧ Std.Usize.wrapping_add a b = k) ∧ k.val = a.val + b.val := by
  have bound : a.val + b.val ≤ UScalar.max .Usize := by
    rw [UScalar.max,UScalarTy.Usize_numBits_eq]; rw [Usize.max,Usize.numBits] at h; exact h
  obtain ⟨k,run,hk⟩ := succeeds (UScalar.add_spec (x := a) (y := b) bound)
  refine ⟨k,⟨run,?_⟩,hk⟩
  apply UScalar.eq_of_val_eq
  change (UScalar.wrapping_add a b).val = k.val
  rw [UScalar.wrapping_add_val_eq,← hk,UScalar.size,Nat.mod_eq_of_lt k.hBounds]

private theorem step (body : Buf) (off : Usize) (inside : off < body.len)
    (rest : Buf) (part : rest.val = body.val.drop off.val) :
    anchor.signed_tag_body_loop.body body off =
      if marker.isPrefixOf rest.val then (do
        let front ← core.slice.index.SliceIndexRangeToUsizeSlice.index ⟨off⟩ body
        ok (done front))
      else if 10#u8 ∈ rest.val then
        ok (cont (indexWord (off.val + (rest.val.idxOf 10#u8 + 1))))
      else ok (done body) := by
  have lt : off.val < body.val.length := (UScalar.lt_equiv ..).mp inside
  obtain ⟨s,get,view,_⟩ := succeeds
    (core.slice.index.SliceIndexRangeFromUsizeSlice.index.step_spec ⟨off⟩ body (Nat.le_of_lt lt))
  have same : s = rest := Slice.ext _ _ (view.trans part.symm)
  subst s
  obtain ⟨it,hit⟩ := position rest
  simp only [anchor.signed_tag_body_loop.body,inside,↓reduceIte,
    Slice.index_SliceIndexRangeFromUsizeSliceInst,get,Std.lift,bind_ok,
    core.slice.Slice.starts_with,begins_eq,Std.Array.val_to_slice,Std.Array.make_val,
    Slice.index_SliceIndexRangeToUsizeSliceInst,core.slice.Slice.iter,hit,uncurry_apply_pair,marker]
  split
  · rename_i mark; erw [ite_eq_left mark]
  · rename_i mark; erw [ite_eq_right mark]
    by_cases line : 10#u8 ∈ rest.val
    · have ilt := List.idxOf_lt_length_iff.mpr line
      have max := body.property
      have cnt : rest.val.length = body.val.length - off.val := by rw [part,List.length_drop]
      have v := val_index (rest.val.idxOf 10#u8) (by omega)
      obtain ⟨n,plus1,hn⟩ := plus (indexWord (rest.val.idxOf 10#u8)) 1#usize (by simp only [v,UScalar.ofNatCore_val_eq]; omega)
      rw [v,UScalar.ofNatCore_val_eq] at hn
      obtain ⟨next,move,hnext⟩ := plus off n (by omega)
      have eq : next = indexWord (off.val + (rest.val.idxOf 10#u8 + 1)) := by
        apply UScalar.eq_of_val_eq; rw [val_index _ (by omega),hnext,hn]
      simp [line,plus1,move,eq]
    · simp only [line,↓reduceIte]

private theorem walk (body : Buf) (off : Usize) (pre rest : List U8)
    (parts : body.val = pre ++ rest) (len : off.val = pre.length) :
    ∃ out, anchor.signed_tag_body_loop body off = ok out ∧ out.val = pre ++ cut rest := by
  induction h : rest.length using Nat.strong_induction_on generalizing pre rest off with
  | ind n ih =>
    have all := body.property
    have size : body.val.length = pre.length + rest.length := by rw [parts,List.length_append]
    unfold anchor.signed_tag_body_loop
    rw [loop.eq_1]
    by_cases empty : rest = []
    · subst rest
      have stop : ¬off < body.len := by
        rw [UScalar.lt_equiv,Slice.len_val,Slice.length,len,size,List.length_nil]; omega
      refine ⟨body,?_,?_⟩
      · simp only [anchor.signed_tag_body_loop.body,stop,↓reduceIte,bind_ok]
      · rw [parts,cut]; simp [marker]
    have inside : off < body.len := by
      have nz := List.length_pos_iff.mpr empty
      rw [UScalar.lt_equiv,Slice.len_val,Slice.length]; omega
    let tail : Buf := Slice.from rest (by omega)
    have eq : tail.val = rest := Slice.from_val _ _
    have part : tail.val = body.val.drop off.val := by rw [eq,parts,len,List.drop_left]
    rw [step body off inside tail part,eq,cut]
    by_cases markerHere : marker.isPrefixOf rest = true
    · obtain ⟨front,read,val,_⟩ := succeeds
        (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec ⟨off⟩ body (by
          change off.val ≤ body.val.length; omega))
      refine ⟨front,?_,?_⟩
      · simp only [markerHere,↓reduceIte,read,bind_ok]
      · simp [markerHere,val,List.slice,len,parts]
    · by_cases nl : 10#u8 ∈ rest
      · let k := rest.idxOf 10#u8 + 1
        have enough : k ≤ rest.length := List.idxOf_lt_length_iff.mpr nl
        obtain ⟨out,run,bytes⟩ := ih (rest.drop k).length (by rw [List.length_drop]; unfold k;omega)
          (indexWord (off.val + k)) (pre ++ rest.take k) (rest.drop k)
          (by rw [List.append_assoc,List.take_append_drop,parts])
          (by rw [val_index _ (by omega),List.length_append,List.length_take,Nat.min_eq_left enough,len]) rfl
        refine ⟨out,?_,?_⟩
        · simp only [markerHere,Bool.false_eq_true,nl,↓reduceIte,bind_ok]
          exact run
        · simp only [markerHere,Bool.false_eq_true,nl,↓reduceIte,bytes,List.append_assoc,k]
      · refine ⟨body,?_,?_⟩
        · simp only [markerHere,Bool.false_eq_true,nl,↓reduceIte,bind_ok]
        · simp only [markerHere,Bool.false_eq_true,nl,↓reduceIte,parts]

/-- All byte strings, including an empty body, no final newline, CRLF and
    bytes after the marker which need not be valid UTF-8. -/
theorem exact_bytes (body : Buf) :
    ∃ out, anchor.signed_tag_body body = ok out ∧ out.val = cut body.val :=
  walk body 0#usize [] body.val rfl rfl
end BoltProof.Armor
