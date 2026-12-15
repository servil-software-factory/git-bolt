import Records
import Expectations
import Gitlinks
import BodyLines

open Aeneas Aeneas.Std Result rust_bolt BoltProof

/- Check the types of the four source-to-model interfaces explicitly.
   Do not hide preconditions in a predicate about a runtime. -/
#check (Records.refines :
  ∀ (nb : notebook.Notebook) (k : Kind) (key : Oid) (d : Digest),
    ∃ a next, nb.check_and_record k key d = ok (a,next) ∧
      Records.interpret a next = GitBolt.Notebook.checkAndRecord
        (Records.rows nb.entries) (Records.specKind k) (keyText key) (digestText d))
#check (Records.sticky_collision :
  ∀ {initial last : notebook.Notebook}, Records.Calls initial last →
    ∀ (k k' : Kind) (key : Oid) (d d' : Digest), initial.get k key = ok (some d) →
      k ≠ k' ∨ d ≠ d' → last.check_and_record k' key d' = ok (.Err ⟨k',key,d,d'⟩,last))
#check (Expectations.refines :
  ∀ {T : Type} (report : Expectations.Report T) (ctx : T) (a b : Option Digest) (reply),
    hex.agree Expectations.digestEq report a b ctx = ok reply →
      Expectations.interpret reply = GitBolt.Pin.agree (a.map digestText) (b.map digestText))
#check (Links.refines :
  ∀ (dst : Links.Buffer) (t : Links.Link) (mode file : GitBolt.Bytes),
    Links.bytes dst.val = mode ++ [0x20] ++ file ++ [0] →
    dst.val.length + (Links.packet t).length ≤ Usize.max →
      ∃ out, t.write_tagged dst = ok out ∧ Links.bytes out.val = GitBolt.encodeEntry ⟨mode,file,Links.target t⟩)
#check (Armor.refines :
  ∀ (body : Buf) (ls : List (List U8)), (∀ l ∈ ls, 10#u8 ∉ l) → body.val = Armor.frame ls →
    ∃ out, anchor.signed_tag_body body = ok out ∧
      out.val.map Armor.token = Armor.toChars (GitBolt.Anchor.signedTagBody (ls.map Armor.text)))
#check (Armor.ignores_suffix :
  ∀ (body : Buf) (pre : List (List U8)) (suffix : List U8),
    (∀ l ∈ pre, 10#u8 ∉ l ∧ Armor.marker.isPrefixOf l = false) →
    body.val = Armor.frame pre ++ Armor.marker ++ suffix →
      ∃ out, anchor.signed_tag_body body = ok out ∧ out.val = Armor.frame pre)

#print axioms BoltProof.kind_eq
#print axioms BoltProof.oid_eq
#print axioms BoltProof.oid_order
#print axioms BoltProof.oid_view
#print axioms BoltProof.oid_bytes_injective
#print axioms BoltProof.key_injective
#print axioms BoltProof.digest_injective
#print axioms BoltProof.Records.get_exact
#print axioms BoltProof.Records.record
#print axioms BoltProof.Records.added
#print axioms BoltProof.Records.matched
#print axioms BoltProof.Records.collision
#print axioms BoltProof.Records.preserves
#print axioms BoltProof.Records.never_overwrites
#print axioms BoltProof.Records.sticky_collision
#print axioms BoltProof.Records.refines
#print axioms BoltProof.Expectations.exact_result
#print axioms BoltProof.Expectations.conflict
#print axioms BoltProof.Expectations.refines
#print axioms BoltProof.Expectations.retains
#print axioms BoltProof.Links.directory_bit
#print axioms BoltProof.Links.write_tagged
#print axioms BoltProof.Links.refines
#print axioms BoltProof.Links.prefix_free
#print axioms BoltProof.Armor.exact_bytes
#print axioms BoltProof.Armor.exact_marker
#print axioms BoltProof.Armor.ignores_suffix
#print axioms BoltProof.Armor.refines
