import Render
import GitBolt.Pin

/-! Combining two already-decoded optional 32-byte expectations. This
    checks the shared Rust combiner, not textual pin extraction. -/
open Aeneas Aeneas.Std Result rust_bolt
namespace BoltProof.Expectations

def digestEq : core.cmp.Eq Digest where
  partialEqInst := rust_bolt.Array.Insts.CoreCmpPartialEqArray 32#usize core.cmp.PartialEqU8

private theorem different (x y : Digest) :
    digestEq.partialEqInst.ne x y = ok (decide (x ≠ y)) := by
  change (do let b ← core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 x y
             ok (!b)) = _
  simp [array_eq]

abbrev Report (T : Type) := core.ops.function.FnOnce T (Digest × Digest) String
variable {T : Type}

/-- All cases including no expectations, one-sided expectations, and
    a conflict. On conflict the diagnostic sees the two digests in order. -/
theorem exact_result (report : Report T) (ctx : T) (a b : Option Digest) :
    hex.agree digestEq report a b ctx =
      match a,b with
      | none,y => ok (.Ok y)
      | some x,none => ok (.Ok (some x))
      | some x,some y => if x = y then ok (.Ok (some x)) else
        Std.bind (report.call_once ctx (x,y)) (fun msg => ok (.Err msg)) := by
  cases a with
  | none => rfl
  | some x =>
    cases b with
    | none => rfl
    | some y =>
      by_cases e : x = y <;> simp [hex.agree,different,e]

/-- Even a failing or diverging diagnostic cannot cause conflicting pins
    to turn into a successful, possibly unpinned, answer. -/
theorem conflict (report : Report T) (ctx : T) (x y : Digest) (ne : x ≠ y) (answer : Option Digest) :
    hex.agree digestEq report (some x) (some y) ctx ≠ ok (.Ok answer) := by
  rw [exact_result]
  simp only [ne,↓reduceIte]
  cases report.call_once ctx (x,y) <;> simp only [bind_ok,bind_vis,bind_div,ok.injEq,
    vis_not_ok,div_not_ok,ne_eq,reduceCtorEq,not_false_eq_true]

def interpret : core.result.Result (Option Digest) String → Except String (Option String)
  | .Ok v => .ok (v.map digestText)
  | .Err _ => .error "conflicting blake3 digest pins"

/-- Abstract away only the diagnostic text, as in the §4 model. -/
theorem refines (report : Report T) (ctx : T) (a b : Option Digest) (reply)
    (run : hex.agree digestEq report a b ctx = ok reply) :
    interpret reply = GitBolt.Pin.agree (a.map digestText) (b.map digestText) := by
  rw [exact_result] at run
  cases a with
  | none => cases ok_injective run; rfl
  | some x =>
    cases b with
    | none => cases ok_injective run; rfl
    | some y =>
      by_cases e : x = y
      · subst y; simp only [↓reduceIte,ok.injEq] at run
        rw [← run,Option.map_some,GitBolt.Pin.agree_same]; rfl
      · have ne : digestText x ≠ digestText y := fun h => e (digest_injective h)
        rw [Option.map_some,Option.map_some,GitBolt.Pin.agree_conflict _ _ ne]
        cases reply with
        | Ok a => exact False.elim (conflict report ctx x y e a (by rw [exact_result]; exact run))
        | Err => rfl

/-- Success retains the first expectation, including on agreement with
    a separately supplied one. -/
theorem retains (report : Report T) (ctx : T) (x : Digest) (b answer : Option Digest)
    (run : hex.agree digestEq report (some x) b ctx = ok (.Ok answer)) : answer = some x := by
  have h := refines report ctx (some x) b (.Ok answer) run
  have same := GitBolt.Pin.agree_ok_preserves_some (digestText x) (b.map digestText)
    (answer.map digestText) h.symm
  cases answer with
  | none => cases same
  | some y => exact congrArg some (digest_injective (Option.some.inj same))
end BoltProof.Expectations
