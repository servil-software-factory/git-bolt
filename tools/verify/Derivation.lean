import Routes
import spec.Blake3

/-! The 32-byte contract at the BLAKE3 boundary. There is no hypothesis
    about any git-bolt result. In particular a hash of an already prepared
    key is specified as the *second phase*, not as a fresh derivation. -/
open Aeneas Aeneas.Std Result rust_bolt canonical blake3_servil_core
namespace BoltProof.Derivation

def byte (b : U8) : UInt8 := .ofBitVec b.bv
def bytes (xs : List U8) : ByteArray := ⟨(xs.map byte).toArray⟩
def context (s : Str) : ByteArray := bytes (show Buf from s).val

private theorem byteList (b : ByteArray) : b.toList = b.data.toList := by
  have loop (i : Nat) (r : List UInt8) :
      ByteArray.toList.loop b i r = r.reverse ++ b.data.toList.drop i := by
    fun_induction ByteArray.toList.loop b i r with
    | case1 i r lt ih =>
      have bound : i < b.data.toList.length := by simpa using lt
      have nth : b.get! i = b.data.toList[i] := by
        change b.data[i]! = _
        rw [getElem!_pos b.data i (by simpa using lt),Array.getElem_toList]
      rw [ih, List.reverse_cons, List.append_assoc, List.drop_eq_getElem_cons bound,nth]
      rfl
    | case2 i r ge =>
      rw [List.drop_eq_nil_of_le (by simpa using Nat.le_of_not_lt ge),List.append_nil]
  simp only [ByteArray.toList,loop,List.reverse_nil,List.nil_append,List.drop_zero]

/-- The stock Aeneas literal conversion preserves every UTF-8 byte. -/
theorem literal (s : String) (fit : s.toByteArray.size ≤ U32.max) :
    context (toStr s fit) = s.toUTF8 := by
  simp only [context,toStr,Slice.from_val,bytes,List.map_map,byteList,String.toUTF8_eq_toByteArray]
  congr 1
  apply _root_.Array.toList_inj.mp
  rw [List.toList_toArray]
  exact List.map_id _

theorem bytes_injective : Function.Injective bytes := by
  intro a b eq
  have h := congrArg (fun x : ByteArray => x.data.toList) eq
  simp only [bytes,List.toList_toArray] at h
  apply List.map_injective_iff.mpr _ h
  intro x y same
  exact congrArg (fun b : UInt8 => (⟨b.toBitVec⟩ : U8)) same

/-- A typed 32-byte output with no truncation or error default in the bridge. -/
private theorem size (k : Vector Blake3.Word 8) (flag : Blake3.Word) (msg : ByteArray) :
    (Blake3.blake3 k flag msg 32).data.toList.length = 32 := by
  unfold Blake3.blake3 Blake3.output Blake3.bytesLE
  simp only [show (32 + 63) / 64 = 1 by decide, List.range_succ, List.range_zero,
    List.nil_append, List.map_cons, List.map_nil, List.flatten_cons, List.flatten_nil,
    List.append_nil, ByteArray.data_extract, Array.toList_extract, List.extract_eq_take_drop,
    List.toList_toArray, Nat.sub_zero, List.drop_zero, List.length_take, List.length_flatMap]
  have words (ws : List Blake3.Word) :
      (ws.map fun w : Blake3.Word => [w.toUInt8, (w >>> 8).toUInt8, (w >>> 16).toUInt8, (w >>> 24).toUInt8].length).sum
        = 4 * ws.length := by
    induction ws with
    | nil => rfl
    | cons x xs ih =>
      rw [List.map_cons,List.sum_cons,ih,List.length_cons]
      change 4 + 4 * xs.length = 4 * (xs.length + 1); omega
  rw [words,Vector.length_toList]; decide

def digest (k : Vector Blake3.Word 8) (flag : Blake3.Word) (msg : ByteArray) : Digest :=
  Std.Array.from ((Blake3.blake3 k flag msg 32).data.toList.map fun b => (⟨b.toBitVec⟩ : U8))
    (by rw [List.length_map,size]; rfl)

private theorem unpack (k : Vector Blake3.Word 8) (flag : Blake3.Word) (msg : ByteArray) :
    bytes (digest k flag msg).val = Blake3.blake3 k flag msg 32 := by
  have rev : (byte ∘ fun b : UInt8 => (⟨b.toBitVec⟩ : U8)) = id := rfl
  simp only [bytes,digest,Std.Array.from_val,List.map_map,rev,List.map_id,Array.toArray_toList]

def key (label : ByteArray) : ContextKey :=
  ⟨digest Blake3.IV Blake3.DERIVE_KEY_CONTEXT label⟩

def material (k : ContextKey) (x : Buf) : Digest :=
  digest (Blake3.wordsLE (bytes k.bytes.val) 0 8) Blake3.DERIVE_KEY_MATERIAL (bytes x.val)

theorem phases (label : ByteArray) (x : Buf) : bytes (material (key label) x).val =
    Blake3.derive_key label (bytes x.val) 32 := by
  simp only [material,key,unpack,Blake3.derive_key]

/-- Successful primitives, in their value views. No assertion about the
    incremental service, plain or keyed modes, or a particular binary. -/
structure Library (r : HashCalls) : Prop where
  init : r.init = ok ()
  prepare (s : Str) : r.prepare s = ok (key (context s))
  newTree (k : ContextKey) : r.newTree (.DeriveKeyWith k) = ok ⟨k,false⟩
  localize (k : ContextKey) : r.localize ⟨k,false⟩ = ok ⟨k,true⟩
  hash (k : ContextKey) (pinned : Bool) (x : Buf) :
    r.hash ⟨k,pinned⟩ x = ok ⟨material k x⟩
  hashWith (k : ContextKey) (x : Buf) : r.hashWith (.DeriveKeyWith k) x = ok ⟨material k x⟩
  view (h : Hash) : r.view h = ok h.bytes

/-- The primitive contract can be met simultaneously, using C2SP itself. -/
theorem possible : ∃ r, Library r := by
  let r : HashCalls := {
    init := ok ()
    prepare := fun s => ok (key (context s))
    newTree := fun m => match m with
      | .DeriveKeyWith k => ok ⟨k,false⟩
      | _ => fail .panic
    localize := fun t => ok {t with onCore := true}
    hash := fun t x => ok ⟨material t.key x⟩
    hashWith := fun m x => match m with
      | .DeriveKeyWith k => ok ⟨material k x⟩
      | _ => fail .panic
    view := fun h => ok h.bytes
    stream := fun _ _ => fail .panic }
  exact ⟨r,⟨rfl,fun _ => rfl,fun _ => rfl,fun _ => rfl,fun _ _ _ => rfl,
    fun _ _ => rfl,fun _ => rfl⟩⟩

variable {r : HashCalls} (law : Library r)
include law

theorem one_shot (ctx : Str) (x : Buf) :
    ∃ d, @hash_with_context_key r ctx x = ok d ∧
      bytes d.val = Blake3.derive_key (context ctx) (bytes x.val) 32 := by
  refine ⟨material (key (context ctx)) x,?_,phases _ _⟩
  simp only [Routes.one_shot,law.init,bind_ok,law.prepare,law.hashWith,law.view]

/-- An arbitrary supplied key set is not necessarily the one git-bolt
    constructs. This equation specifies all three slots independently. -/
theorem slots (ks : ContextKeys) (x : Buf) :
    @ContextKeys.hash_file r ks x = ok (material ks.file x) ∧
    @ContextKeys.hash_dir r ks x = ok (material ks.dir x) ∧
    @ContextKeys.hash_commit r ks x = ok (material ks.commit x) := by
  simp only [Routes.file,Routes.directory,Routes.commit,law.newTree,law.localize,law.hash,
    law.hashWith,law.view,bind_ok,ite_self,and_self]

def keys : ContextKeys :=
  ⟨key "git-bolt 2026-11-28 file".toUTF8, key "git-bolt 2026-11-28 directory".toUTF8,
    key "git-bolt 2026-11-28 commit".toUTF8⟩

theorem ready : @ContextKeys.new r = ok keys := by
  simp only [Routes.setup,law.init,law.prepare,bind_ok,keys,literal]

end BoltProof.Derivation
