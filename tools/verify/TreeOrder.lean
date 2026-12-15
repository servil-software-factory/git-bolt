import Gitlinks

/-! Raw Git tree ordering: unsigned bytes, no UTF-8 or locale assumptions.
    The slash-free hypothesis matters when one name is a proper prefix. -/
open Aeneas Aeneas.Std Result rust_bolt canonical
namespace BoltProof.TreeOrder
open Links

/-- §2.2 sort key: a directory sorts as if suffixed by a slash. -/
def key (xs : List U8) (dir : Bool) : GitBolt.Bytes :=
  bytes xs ++ (if dir then [47] else [])

private theorem lex (xs ys : List U8) :
    rust_bolt.Array.Insts.CoreCmpOrd.lex core.cmp.OrdU8 xs ys = ok (compare (bytes xs) (bytes ys)) := by
  induction xs generalizing ys with
  | nil => cases ys <;> rfl
  | cons x xs ih =>
    cases ys with
    | nil => rfl
    | cons y ys =>
      have c : core.cmp.OrdU8.cmp x y = ok (compare x.val y.val) := rfl
      rw [rust_bolt.Array.Insts.CoreCmpOrd.lex,c,bind_ok,ih]
      change _ = ok (compare (x.val :: bytes xs) (y.val :: bytes ys))
      rw [List.compare_cons_cons]
      cases compare x.val y.val <;> rfl

private theorem optionCmp (a b : Option U8) :
    core.option.Option.Insts.CoreCmpOrd.cmp core.cmp.OrdU8 a b =
      ok (compare (a.map UScalar.val) (b.map UScalar.val)) := by
  cases a <;> cases b <;> rfl

private def nextByte (a : Option U8) (dir : Bool) :=
  (if a.isSome then a else if dir then some 47#u8 else none).map UScalar.val

/-- All inputs, even invalid names, including both empty. The two prefix
    slices are in bounds. When they tie the Rust checks just one byte. -/
theorem raw (a : Buf) (ad : Bool) (b : Buf) (bd : Bool) :
    git_tree_name_cmp a ad b bd =
    let n := min a.val.length b.val.length
    ok ((compare (bytes (a.val.take n)) (bytes (b.val.take n))).then
      (compare (nextByte a.val[n]? ad) (nextByte b.val[n]? bd))) := by
  let m := core.cmp.impls.OrdUsize.min a.len b.len
  have hm : m.val = min a.val.length b.val.length := by
    simp only [m,core.cmp.impls.OrdUsize.min_val,Slice.len_val,Slice.length]
  obtain ⟨pa,getA,ea,_⟩ := succeeds (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec
    ⟨m⟩ a (show m.val ≤ a.val.length by rw [hm]; exact min_le_left ..))
  obtain ⟨pb,getB,eb,_⟩ := succeeds (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec
    ⟨m⟩ b (show m.val ≤ b.val.length by rw [hm]; exact min_le_right ..))
  change pa.val = a.val.slice 0 m.val at ea
  change pb.val = b.val.slice 0 m.val at eb
  have peek (s : Buf) : core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice U8) s m =
      ok s.val[m.val]? := rfl
  unfold m at getA getB ea eb peek hm
  simp only [git_tree_name_cmp,Std.lift,bind_ok,Slice.index_SliceIndexRangeToUsizeSliceInst,
    getA,getB,rust_bolt.Slice.Insts.CoreCmpOrd.cmp,lex,ea,eb,List.slice_zero_j,
    peek,core.option.OptionShared0T.copied,hm]
  let n := min a.val.length b.val.length
  cases compare (bytes (a.val.take n)) (bytes (b.val.take n)) with
  | lt | gt => rfl
  | eq =>
    cases ad <;> cases bd <;>
      simp only [↓reduceIte,Bool.false_eq_true,bind_ok,core.option.Option.or,optionCmp,nextByte] <;> rfl

private theorem first (x y : List U8) (ad bd : Bool) (short : x = [] ∨ y = [])
    (ha : 47 ∉ bytes x) (hb : 47 ∉ bytes y) :
    compare (nextByte x.head? ad) (nextByte y.head? bd) = compare (key x ad) (key y bd) := by
  cases x with
  | nil =>
    cases y with
    | nil => cases ad <;> cases bd <;> rfl
    | cons y ys =>
      cases ad with
      | false => rfl
      | true =>
        have ne : compare 47 y.val ≠ .eq := fun e => hb (List.mem_cons.mpr (.inl (compare_eq_iff_eq.mp e)))
        change compare 47 y.val = compare [47] (y.val :: key ys bd)
        rw [List.compare_cons_cons]
        cases h : compare 47 y.val <;> first | rfl | exact absurd h ne
  | cons x xs =>
    have empty : y = [] := short.resolve_left (by simp)
    subst y
    cases bd with
    | false => rfl
    | true =>
      have ne : compare x.val 47 ≠ .eq := fun e => ha (List.mem_cons.mpr (.inl (compare_eq_iff_eq.mp e).symm))
      change compare x.val 47 = compare (x.val :: key xs ad) [47]
      rw [List.compare_cons_cons]
      cases h : compare x.val 47 <;> first | rfl | exact absurd h ne

private theorem parts (x : List U8) (n : Nat) (dir : Bool) :
    key x dir = bytes (x.take n) ++ key (x.drop n) dir := by
  simp only [key,bytes,← List.append_assoc,← List.map_append,List.take_append_drop]

/-- With slash-free names the one-byte test suffices for comparison of
    the *whole* sort keys using Lean's ordinary lexicographic order. -/
theorem ordered (a : Buf) (ad : Bool) (b : Buf) (bd : Bool)
    (ha : 47 ∉ bytes a.val) (hb : 47 ∉ bytes b.val) :
    git_tree_name_cmp a ad b bd = ok (compare (key a.val ad) (key b.val bd)) := by
  let n := min a.val.length b.val.length
  have len : (bytes (a.val.take n)).length = (bytes (b.val.take n)).length := by
    simp only [bytes,List.length_map,List.length_take,n]; omega
  have short : a.val.drop n = [] ∨ b.val.drop n = [] := by
    unfold n; rcases le_total a.val.length b.val.length with h|h
    · left; rw [min_eq_left h,List.drop_length]
    · right; rw [min_eq_right h,List.drop_length]
  have free (s : Buf) (h : 47 ∉ bytes s.val) : 47 ∉ bytes (s.val.drop n) := by
    rw [bytes,List.map_drop]; exact fun mem => h (List.mem_of_mem_drop mem)
  have same := first _ _ ad bd short (free a ha) (free b hb)
  rw [List.head?_drop,List.head?_drop] at same
  rw [raw,parts a.val n ad,parts b.val n bd,List.compare_append_append_of_length_eq len,← same]

theorem equal (a : Buf) (ad : Bool) (b : Buf) (bd : Bool)
    (ha : 47 ∉ bytes a.val) (hb : 47 ∉ bytes b.val) :
    git_tree_name_cmp a ad b bd = ok .eq ↔ a = b ∧ ad = bd := by
  rw [ordered a ad b bd ha hb,ok.injEq,_root_.Std.LawfulEqOrd.compare_eq_iff_eq]
  constructor
  · intro eq
    have dirs : ad = bd := by
      have mem : 47 ∈ key a.val ad ↔ 47 ∈ key b.val bd := by rw [eq]
      cases ad <;> cases bd <;> first | rfl | simp [key,ha,hb] at mem
    subst bd
    have same := List.append_cancel_right (show bytes a.val ++ _ = bytes b.val ++ _ from eq)
    exact ⟨Slice.ext _ _ (List.map_injective_iff.mpr (fun _ _ h => UScalar.eq_of_val_eq h) same),rfl⟩
  · rintro ⟨rfl,rfl⟩; rfl

end BoltProof.TreeOrder
