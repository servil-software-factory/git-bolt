import Oids
import GitBolt.Tree

/-! The gitlink payload writer, not the enclosing tree parser. The tag
    separates two legacy Git formats from assertions of a BLAKE3 digest. -/
open Aeneas Aeneas.Std Result rust_bolt canonical
namespace BoltProof.Links

abbrev Link := GitlinkTargetOid
abbrev Buffer := alloc.vec.Vec U8

theorem directory_bit (m : U32) : is_dir_mode m = ok (decide (m.val = 16384)) := by
  simp only [is_dir_mode,UScalar.eq_equiv,UScalar.ofNatCore_val_eq]

def packet : Link → List U8
  | .LegacySha1 id => 1#u8 :: id.val
  | .Blake3 digest => 2#u8 :: digest.val
  | .LegacySha256 id => 3#u8 :: id.val

private theorem clone_bytes (l : List U8) : List.clone core.clone.CloneU8.clone l = ok ⟨l,rfl⟩ := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    simp [List.clone,List.mapM_with_length,liftFun1,core.clone.impls.CloneU8.clone] at ih ⊢
    rw [ih]; simp [Std.bind_tc_eq,Functor.map,bind_ok]

private theorem extend (v : Buffer) (s : Buf) (space : v.val.length + s.val.length ≤ Usize.max) :
    ∃ v', alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v s = ok v' ∧ v'.val = v.val ++ s.val := by
  have le : v.length + s.length ≤ Usize.max := space
  have len : (v.val ++ s.val).length ≤ Usize.max := by rw [List.length_append]; exact space
  refine ⟨alloc.vec.Vec.from (v.val ++ s.val) len,?_,by simp [alloc.vec.Vec.from,alloc.vec.Vec.val,Slice.from_val]⟩
  simp only [alloc.vec.Vec.extend_from_slice,le,↓reduceDIte]
  change (do let xs ← List.clone core.clone.CloneU8.clone s.val; ok _) = _
  rw [clone_bytes,Std.bind_tc_eq,bind_ok]

private theorem put (dst : Buffer) (tag : U8) {n} (a : Std.Array U8 n)
    (space : dst.val.length + (tag :: a.val).length ≤ Usize.max) :
    ∃ out, Std.bind (alloc.vec.Vec.push dst tag)
      (fun d => alloc.vec.Vec.extend_from_slice core.clone.CloneU8 d a.to_slice) = ok out ∧
      out.val = dst.val ++ (tag :: a.val) := by
  rw [List.length_cons] at space
  obtain ⟨v,h,bytes⟩ := succeeds (alloc.vec.Vec.push_spec dst tag (by omega))
  obtain ⟨out,run,eq⟩ := extend v a.to_slice (by
    rw [bytes,Std.Array.val_to_slice,List.length_append,List.length_singleton];omega)
  exact ⟨out,by rw [h,bind_ok,run],by rw [eq,bytes,Std.Array.val_to_slice,List.append_assoc];rfl⟩

/-- Preserve the exact preceding bytes and append only the tag and payload. -/
theorem write_tagged (dst : Buffer) (t : Link)
    (space : dst.val.length + (packet t).length ≤ Usize.max) :
    ∃ out, t.write_tagged dst = ok out ∧ out.val = dst.val ++ packet t := by
  cases t <;> simp only [GitlinkTargetOid.write_tagged,Std.lift,bind_ok,uncurry_apply_pair,
    GITLINK_TAG_LEGACY_SHA1,GITLINK_TAG_BLAKE3,GITLINK_TAG_LEGACY_SHA256,packet] <;>
    exact put _ _ _ space

def bytes (l : List U8) : GitBolt.Bytes := l.map UScalar.val

def target : Link → GitBolt.Target
  | .LegacySha1 id => .gitlinkLegacy (bytes id.val)
  | .Blake3 digest => .gitlinkB3 (bytes digest.val)
  | .LegacySha256 id => .gitlinkLegacySha256 (bytes id.val)

private theorem encoded (mode file : GitBolt.Bytes) (t : Link) :
    GitBolt.encodeEntry ⟨mode,file,target t⟩ =
      mode ++ [0x20] ++ file ++ [0] ++ bytes (packet t) := by
  cases t <;> rfl

/-- Given a canonical mode/name prefix, the actual trailing writer
    completes precisely the §2.2 encoding. -/
theorem refines (dst : Buffer) (t : Link) (mode file : GitBolt.Bytes)
    (header : bytes dst.val = mode ++ [0x20] ++ file ++ [0])
    (space : dst.val.length + (packet t).length ≤ Usize.max) :
    ∃ out, t.write_tagged dst = ok out ∧
      bytes out.val = GitBolt.encodeEntry ⟨mode,file,target t⟩ := by
  obtain ⟨v,run,eq⟩ := write_tagged dst t space
  refine ⟨v,run,?_⟩
  rw [encoded,← header,eq,bytes,List.map_append]; rfl

private theorem inj : Function.Injective bytes := List.map_injective_iff.mpr
  (fun _ _ h => UScalar.eq_of_val_eq h)

private theorem target_inj : Function.Injective target := by
  intro x y
  cases x <;> cases y <;> simp [target,inj.eq_iff,Std.Array.eq_iff]

private theorem valid (t : Link) : GitBolt.ValidEntry ⟨GitBolt.gitlinkModeBytes,[],target t⟩ := by
  refine ⟨by change 32 ∉ GitBolt.gitlinkModeBytes; decide,by simp,?_⟩
  cases t <;> simp [target,bytes]

/-- Equal completed buffers with arbitrary suffixes require the same tag,
    the same payload *and* the same suffix. Reuse the spec's prefix theorem
    with a common mode/name to isolate the tags even for arbitrary `dst`. -/
theorem prefix_free (dst : Buffer) (x y : Link) (a b : List U8)
    (sx : dst.val.length + (packet x).length ≤ Usize.max)
    (sy : dst.val.length + (packet y).length ≤ Usize.max) :
    ∃ v w, x.write_tagged dst = ok v ∧ y.write_tagged dst = ok w ∧
      (v.val ++ a = w.val ++ b ↔ x = y ∧ a = b) := by
  obtain ⟨v,run,hv⟩ := write_tagged dst x sx
  obtain ⟨w,run',hw⟩ := write_tagged dst y sy
  refine ⟨v,w,run,run',?_⟩
  rw [hv,hw,List.append_assoc,List.append_assoc,List.append_cancel_left_eq]
  constructor
  · intro h
    have h' := congrArg bytes h
    change bytes (packet x ++ a) = bytes (packet y ++ b) at h'
    have he := GitBolt.encodeEntry_prefix_free _ _ (bytes a) (bytes b) (valid x) (valid y) (by
      rw [encoded,encoded,List.append_assoc _ (bytes (packet x)),List.append_assoc _ (bytes (packet y)),
        List.append_cancel_left_eq]
      simpa only [bytes,List.map_append] using h')
    exact ⟨target_inj (congrArg GitBolt.Entry.target he.1),inj he.2⟩
  · rintro ⟨rfl,rfl⟩;rfl

end BoltProof.Links
