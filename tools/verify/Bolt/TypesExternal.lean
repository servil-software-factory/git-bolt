module
public import Aeneas
@[expose] public section
namespace rust_bolt

/-- Value view of a standard-library map. Only lookup and insertion of an
    absent key are needed, not B-tree layout, allocation or iteration order.
    The first binding wins. Keys are compared using the passed Rust `Ord`. -/
abbrev alloc.collections.btree.map.BTreeMap (K V : Type) (_A : Type) := List (K × V)
end rust_bolt
