import Oids

/-! Injective lowercase hexadecimal representation for the existing
    String-based specification. This is the abstraction function, not
    verification of the separate Rust `to_hex`/`decode_lower_hex` codecs. -/
open Aeneas Aeneas.Std
namespace BoltProof

def nibble (n : Nat) : Char := Char.ofNat (if n < 10 then 48+n else 87+n)

theorem nibble_code {n : Nat} (h : n < 16) :
    (nibble n).toNat = if n < 10 then 48+n else 87+n := by
  rw [nibble,Char.toNat_ofNat,ite_eq_left (by unfold Nat.isValidChar; split <;> omega)]

private theorem nibble_inj {n m : Nat} (a : n < 16) (b : m < 16) (e : nibble n = nibble m) : n = m := by
  have h := congrArg Char.toNat e
  rw [nibble_code a, nibble_code b] at h
  split_ifs at h <;> omega

def digits : List U8 → List Char
  | [] => []
  | b :: bs => nibble (b.val / 16) :: nibble (b.val % 16) :: digits bs

theorem digit_length (xs : List U8) : (digits xs).length = 2 * xs.length := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp only [digits,List.length_cons,ih,Nat.mul_succ]

private theorem digits_injective : Function.Injective digits := by
  intro xs
  induction xs with
  | nil => intro ys eq; cases ys <;> simp_all [digits]
  | cons x xs ih =>
    rintro (_ | ⟨y,ys⟩) eq
    · simp [digits] at eq
    · have hx : x.val < 256 := x.hBounds
      have hy : y.val < 256 := y.hBounds
      simp only [digits,List.cons.injEq] at eq
      have high := nibble_inj (by omega) (by omega) eq.1
      have low := nibble_inj (by omega) (by omega) eq.2.1
      rw [ih eq.2.2, UScalar.eq_of_val_eq (show x.val = y.val by omega)]

def render (xs : List U8) : String := String.ofList (digits xs)
def keyText (oid : Oid) : String := render (oidBytes oid).val
def digestText (d : Digest) : String := render d.val

theorem render_injective : Function.Injective render :=
  fun _ _ eq => digits_injective (String.ofList_injective eq)

theorem key_injective : Function.Injective keyText :=
  fun _ _ eq => oid_bytes_injective (Slice.ext _ _ (render_injective eq))

theorem digest_injective : Function.Injective digestText :=
  fun _ _ eq => Std.Array.ext _ _ (render_injective eq)
end BoltProof
