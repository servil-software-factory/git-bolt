module
public import Aeneas
@[expose] public section
open Aeneas Aeneas.Std
namespace rust_bolt

abbrev core.str.iter.Bytes := core.slice.iter.Iter U8

/-- Value view of a standard-library map. Only lookup and insertion of an
    absent key are needed, not B-tree layout, allocation or iteration order.
    The first binding wins. Keys are compared using the passed Rust `Ord`. -/
abbrev alloc.collections.btree.map.BTreeMap (K V : Type) (_A : Type) := List (K × V)

/-! Views of BLAKE3 values, not claims about their layout. Prepared keys
    are viewed as the 32 bytes *before* decoding into little-endian words.
    Only the prepared derive-key mode is used here. The incremental state
    is an uninterpreted handle: only its constructor call is in scope. -/
namespace blake3_servil_core

structure ContextKey where
  bytes : Std.Array U8 32#usize

structure Hash where
  bytes : Std.Array U8 32#usize

structure throughput.TreeHasher where
  key : ContextKey
  onCore : Bool

abbrev incremental.Hasher := Nat

end blake3_servil_core
end rust_bolt
