import Oids

/-! The §1 caller boundary. These are result equations with *arbitrary*
    pure library replies, including failure. They do not assume the calls
    implement BLAKE3. No assertion about hidden effects, e.g. scheduling. -/
open Aeneas Aeneas.Std Result rust_bolt canonical blake3_servil_core
namespace BoltProof.Routes

variable (r : HashCalls)

/-- Pin the three inputs independently of the extracted Rust constants. -/
theorem labels :
    CTX_FILE = toStr "git-bolt 2026-11-28 file" ∧
    CTX_DIR = toStr "git-bolt 2026-11-28 directory" ∧
    CTX_COMMIT = toStr "git-bolt 2026-11-28 commit" := by
  unfold CTX_FILE CTX_DIR CTX_COMMIT
  constructor
  · rfl
  constructor <;> rfl

theorem setup : @ContextKeys.new r = (do
    r.init
    let f ← r.prepare (toStr "git-bolt 2026-11-28 file")
    let d ← r.prepare (toStr "git-bolt 2026-11-28 directory")
    let c ← r.prepare (toStr "git-bolt 2026-11-28 commit")
    ok ⟨f,d,c⟩) := by
  rw [ContextKeys.new,labels.1,labels.2.1,labels.2.2]
  rfl

/-- Only the short branch requests core confinement. Both branches use
    the file slot, prepared-key mode and the entire original slice. -/
theorem file (ks : ContextKeys) (x : Buf) :
    @ContextKeys.hash_file r ks x =
      (if x.val.length ≤ 16384 then do
        let tree ← r.newTree (.DeriveKeyWith ks.file)
        let pinned ← r.localize tree
        let h ← r.hash pinned x
        r.view h
      else do
        let tree ← r.newTree (.DeriveKeyWith ks.file)
        let h ← r.hash tree x
        r.view h) := by
  simp only [ContextKeys.hash_file,SMALL_BLOB_THRESHOLD,UScalar.le_equiv,
    Slice.len_val,UScalar.ofNatCore_val_eq]
  rfl

/-- Only the construction of the incremental hasher, not any later updates. -/
theorem stream (ks : ContextKeys) : @ContextKeys.file_hasher r ks =
    r.stream (.DeriveKeyWith ks.file) none := by
  rw [ContextKeys.file_hasher]
  rfl

theorem prepared (k : ContextKey) (x : Buf) :
    @hash_prepared r k x = (do
      let h ← r.hashWith (.DeriveKeyWith k) x
      r.view h) := by
  rw [hash_prepared]
  rfl

theorem directory (ks : ContextKeys) (x : Buf) :
    @ContextKeys.hash_dir r ks x = (do
      let h ← r.hashWith (.DeriveKeyWith ks.dir) x
      r.view h) := by
  rw [ContextKeys.hash_dir,prepared]

theorem commit (ks : ContextKeys) (x : Buf) :
    @ContextKeys.hash_commit r ks x = (do
      let h ← r.hashWith (.DeriveKeyWith ks.commit) x
      r.view h) := by
  rw [ContextKeys.hash_commit,prepared]

theorem one_shot (ctx : Str) (x : Buf) : @hash_with_context_key r ctx x = (do
    r.init
    let k ← r.prepare ctx
    let h ← r.hashWith (.DeriveKeyWith k) x
    r.view h) := by
  simp only [hash_with_context_key,prepared]
  rfl

end BoltProof.Routes
