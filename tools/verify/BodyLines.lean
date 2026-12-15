import Armor
import GitBolt.Anchor

/-! Relate raw LF-framed byte lines to the line model of SPEC §6.1.
    The abstraction uses one character per byte, not lossy UTF-8 decoding.
    Only the ASCII marker and LF have special meaning here. -/
open Aeneas Aeneas.Std Result rust_bolt
namespace BoltProof.Armor

def frame (lines : List (List U8)) := lines.flatMap fun line => line ++ [10#u8]

private theorem at_start (p l tail : List U8) (lf : 10#u8 ∉ p) :
    p.isPrefixOf (l ++ 10#u8 :: tail) = p.isPrefixOf l := by
  induction p generalizing l with
  | nil => simp
  | cons x xs ih =>
    have ne : x ≠ 10#u8 := by intro h; exact lf (h ▸ List.mem_cons_self)
    have hr : 10#u8 ∉ xs := fun h => lf (List.mem_cons_of_mem _ h)
    cases l with
    | nil => simp [List.isPrefixOf_cons_cons,beq_false_of_ne ne]
    | cons y ys => simp only [List.cons_append,List.isPrefixOf_cons_cons,ih ys hr]

private theorem line (l tail : List U8) (lf : 10#u8 ∉ l) :
    cut (l ++ 10#u8 :: tail) =
      if marker.isPrefixOf l then [] else l ++ 10#u8 :: cut tail := by
  have mem : 10#u8 ∈ l ++ 10#u8 :: tail := by simp
  have n : (l ++ 10#u8 :: tail).idxOf 10#u8 = l.length := by
    rw [List.idxOf_append,ite_eq_right lf,List.idxOf_cons_self,Nat.zero_add]
  have le : l.length + 1 = (l ++ [10#u8]).length := by simp
  rw [cut,at_start marker l tail (by decide),ite_eq_left mem,n,le]
  have parts : l ++ 10#u8 :: tail = (l ++ [10#u8]) ++ tail := by simp
  simp only [parts,List.take_append_length,List.drop_left]
  rw [List.append_assoc]; rfl

/-- A marker line ends the signed portion. Its remaining bytes and all
    following bytes are arbitrary, even if not LF-terminated. -/
theorem ignores_suffix (body : Buf) (pre : List (List U8)) (suffix : List U8)
    (plain : ∀ l ∈ pre, 10#u8 ∉ l ∧ marker.isPrefixOf l = false)
    (bytes : body.val = frame pre ++ marker ++ suffix) :
    ∃ out, anchor.signed_tag_body body = ok out ∧ out.val = frame pre := by
  obtain ⟨out,run,h⟩ := exact_bytes body
  refine ⟨out,run,?_⟩
  rw [h,bytes]
  clear run h bytes
  induction pre with
  | nil =>
    change cut (marker ++ suffix) = []
    rw [cut,ite_eq_left (List.isPrefixOf_iff_prefix.mpr ⟨suffix,rfl⟩)]
  | cons l ls ih =>
    obtain ⟨lf,notMarker⟩ := plain l List.mem_cons_self
    have same := ih (fun k hk => plain k (List.mem_cons_of_mem _ hk))
    simp only [frame,List.flatMap_cons,List.append_assoc,List.cons_append,List.nil_append] at same ⊢
    rw [line _ _ lf,notMarker]
    simp only [Bool.false_eq_true,↓reduceIte,same]

def token (x : U8) : Char := Char.ofNat x.val

def text (l : List U8) := String.ofList (l.map token)

private theorem token_inj : Function.Injective token := by
  intro x y h
  have val (u : U8) : (token u).toNat = u.val := by
    have bound : u.val < 256 := u.hBounds
    rw [token,Char.toNat_ofNat,ite_eq_left (by unfold Nat.isValidChar;omega)]
  exact UScalar.eq_of_val_eq (by rw [← val x,← val y,h])

private theorem chars (p l : List U8) :
    (p.map token).isPrefixOf (l.map token) = p.isPrefixOf l := by
  induction p generalizing l with
  | nil => simp
  | cons a p ih =>
    cases l with
    | nil => rfl
    | cons b l =>
      have test : (token a == token b) = (a == b) := by
        apply Bool.eq_iff_iff.mpr
        rw [beq_iff_eq,beq_iff_eq,token_inj.eq_iff]
      simp only [List.map_cons,List.isPrefixOf_cons_cons,ih,test]

theorem exact_marker (l : List U8) :
    GitBolt.Anchor.hasPrefix GitBolt.Anchor.beginPrefix (text l) = marker.isPrefixOf l := by
  have code : GitBolt.Anchor.beginPrefix.toList = marker.map token := by decide
  rw [GitBolt.Anchor.hasPrefix,code,text,String.toList_ofList,chars]

def toChars (ls : List String) : List Char := ls.flatMap fun l => l.toList ++ ['\n']

/-- For LF-terminated records, the extracted helper keeps exactly the
    records identified by the existing independent anchor model. -/
theorem refines (body : Buf) (ls : List (List U8)) (noLF : ∀ l ∈ ls, 10#u8 ∉ l)
    (bytes : body.val = frame ls) :
    ∃ out, anchor.signed_tag_body body = ok out ∧
      out.val.map token = toChars (GitBolt.Anchor.signedTagBody (ls.map text)) := by
  obtain ⟨out,run,h⟩ := exact_bytes body
  refine ⟨out,run,?_⟩
  rw [h,bytes];clear run h bytes
  induction ls with
  | nil => simp [frame,toChars,GitBolt.Anchor.signedTagBody,cut,marker]
  | cons l ls ih =>
    have rest := ih (fun x hx => noLF x (List.mem_cons_of_mem _ hx))
    have enc : frame (l::ls) = l ++ 10#u8 :: frame ls := by simp [frame]
    rw [enc,line l _ (noLF l List.mem_cons_self),List.map_cons,GitBolt.Anchor.signedTagBody,exact_marker]
    split
    · rfl
    · rw [List.map_append,List.map_cons,rest]
      simp [toChars,text,show token 10#u8 = '\n' by decide]

end BoltProof.Armor
