module
public import Bolt.Types
@[expose] public section
open Aeneas Aeneas.Std Result
namespace rust_bolt

/-! Value-level adapters for the standard-library operations not provided
    by Aeneas. None of these operations refers to the GitBolt spec. -/

def Array.Insts.CoreCmpOrd.lex {T : Type} (inst : core.cmp.Ord T) :
    List T → List T → Result Ordering
  | [], [] => ok .eq
  | [], _::_ => ok .lt
  | _::_, [] => ok .gt
  | a::xs, b::ys => do
    let o ← inst.cmp a b
    if o = .eq then lex inst xs ys else ok o

def Array.Insts.CoreCmpOrd.cmp {T : Type} {n : Usize} (inst : core.cmp.Ord T)
    (a b : Std.Array T n) := Array.Insts.CoreCmpOrd.lex inst a.val b.val

def Slice.Insts.CoreCmpOrd.cmp {T : Type} (inst : core.cmp.Ord T)
    (a b : Slice T) := Array.Insts.CoreCmpOrd.lex inst a.val b.val

def core.option.Option.Insts.CoreCmpOrd.cmp {T : Type} (inst : core.cmp.Ord T) :
    Option T → Option T → Result Ordering
  | none, none => ok .eq
  | none, some _ => ok .lt
  | some _, none => ok .gt
  | some a, some b => inst.cmp a b

def core.option.OptionShared0T.copied {T : Type} (_ : core.marker.Copy T) (x : Option T) := ok x

def core.option.Option.or {T : Type} (x y : Option T) := ok (if x.isSome then x else y)

def core.bool.Bool.then_some {T : Type} (b : Bool) (v : T) : Result (Option T) :=
  ok (if b then some v else none)

def core.option.Option.and_then {T U F : Type} (inst : core.ops.function.FnOnce F T (Option U))
    (o : Option T) (f : F) : Result (Option U) :=
  match o with
  | none => ok none
  | some x => inst.call_once f x

/-- Call the actual predicate in order, threading its state. -/
def scan {T P : Type} (f : core.ops.function.FnMut P T Bool) : List T → P → Result (Option Nat)
  | [], _ => ok none
  | x :: xs, p => do
    let (b, next) ← f.call_mut p x
    if b then ok (some 0) else
      let i ← scan f xs next
      ok (i.map Nat.succ)

def indexWord (n : Nat) : Usize := ⟨.ofNat _ n⟩

def core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.position
    {T P : Type} (f : core.ops.function.FnMut P T Bool) (it : core.slice.iter.Iter T) (p : P) :
    Result (Option Usize × core.slice.iter.Iter T) := do
  let hit ← scan f (it.slice.val.drop it.i) p
  let i := match hit with | some n => it.i + n + 1 | none => it.slice.val.length
  ok (hit.map indexWord, {it with i := i})

def core.num.U8.is_ascii_digit (b : U8) : Result Bool := ok (decide (48 ≤ b.val ∧ b.val ≤ 57))

def core.ops.range.RangeInclusive.contains {I U : Type} (_ : core.cmp.PartialOrd I I)
    (l : core.cmp.PartialOrd I U) (r : core.cmp.PartialOrd U I)
    (range : core.ops.range.RangeInclusive I) (x : U) : Result Bool := do
  if range.exhausted then ok false
  else
    let lo ← l.le range.start x
    if lo then r.le x range.«end» else ok false

/-- `all` consumes up to and including the first failure. The Rust
    predicates are not parameters of the proof: the translator supplies them. -/
def checkAll {T F : Type} (f : core.ops.function.FnMut F T Bool) :
    List T → Nat → F → Result (Bool × Nat)
  | [], i, _ => ok (true, i)
  | x::xs, i, state => do
    let (good, next) ← f.call_mut state x
    if good then checkAll f xs (i + 1) next else ok (false, i + 1)

def core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.all
    {T F : Type} (f : core.ops.function.FnMut F T Bool) (it : core.slice.iter.Iter T) (state : F) :
    Result (Bool × core.slice.iter.Iter T) := do
  let (b,i) ← checkAll f (it.slice.val.drop it.i) it.i state
  ok (b, {it with i := i})

def core.str.Str.bytes (s : Str) : Result core.str.iter.Bytes := core.slice.Slice.iter (T := U8) s

def core.str.iter.Bytes.Insts.CoreIterTraitsIteratorIteratorU8.all
    {F : Type} (f : core.ops.function.FnMut F U8 Bool) (it : core.str.iter.Bytes) (state : F) :=
  core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.all f it state

def begins {T : Type} (eq : core.cmp.PartialEq T T) : List T → List T → Result Bool
  | _, [] => ok true
  | [], _::_ => ok false
  | x::xs, y::ys => do
    let same ← eq.eq x y
    if same then begins eq xs ys else ok false

def core.slice.Slice.starts_with {T : Type} (eq : core.cmp.PartialEq T T)
    (s start : Slice T) := begins eq s.val start.val

namespace alloc.collections.btree.map.BTreeMap

def find {K Q V : Type} (br : core.borrow.Borrow K Q) (ord : core.cmp.Ord Q) (q : Q) :
    List (K × V) → Result (Option V)
  | [] => ok none
  | (k,v) :: xs => do
    let key ← br.borrow k
    let o ← ord.cmp key q
    if o = .eq then ok (some v) else find br ord q xs

def get {K V A Q : Type} (_ : core.alloc.AllocatorClone A) (br : core.borrow.Borrow K Q)
    (_ : core.cmp.Ord K) (ord : core.cmp.Ord Q) (m : BTreeMap K V A) (q : Q) :=
  find br ord q m

/-- Newest binding shadows older ones. At the call site, the proof shows
    that an existing key never reaches this operation. -/
def insert {K V A : Type} (_ : core.alloc.AllocatorClone A) (ord : core.cmp.Ord K)
    (m : BTreeMap K V A) (k : K) (v : V) : Result (Option V × BTreeMap K V A) := do
  let old ← find (core.borrow.Borrow.Blanket K) ord k m
  ok (old, (k,v) :: m)

end alloc.collections.btree.map.BTreeMap

open blake3_servil_core

/-- Arbitrary pure replies at the exact external calls. No cryptographic
    postcondition or reference to git-bolt's implementation in this interface. -/
class HashCalls where
  init : Result Unit
  prepare : Str → Result ContextKey
  newTree : Mode → Result throughput.TreeHasher
  localize : throughput.TreeHasher → Result throughput.TreeHasher
  hash : throughput.TreeHasher → Slice U8 → Result Hash
  hashWith : Mode → Slice U8 → Result Hash
  view : Hash → Result (Std.Array U8 32#usize)
  stream : Mode → Option U64 → Result incremental.Hasher

namespace blake3_servil_core
variable [r : HashCalls]

def «initialize» := r.init
def throughput.context_key := r.prepare
def throughput.TreeHasher.new := r.newTree
def throughput.TreeHasher.on_this_core := r.localize
def throughput.TreeHasher.hash := r.hash
def convenience.hash_with := r.hashWith
def Hash.as_bytes := r.view
def incremental.Hasher.new := r.stream

end blake3_servil_core
end rust_bolt
