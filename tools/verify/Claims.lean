import Records
import Expectations
import Gitlinks
import BodyLines
import Radix
import TreeOrder
import Objects

open Aeneas Aeneas.Std Result rust_bolt BoltProof

/- Check key source-to-model interfaces explicitly. Only the cryptographic
   results below require Derivation.Library, not the caller equations. -/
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

#check (Radix.hex_bytes : ∀ (s : Str),
    hex.is_lower_hex s = ok ((show Buf from s).val.all Radix.lower))
#check (TreeOrder.ordered : ∀ (a : Buf) (ad : Bool) (b : Buf) (bd : Bool),
    47 ∉ Links.bytes a.val → 47 ∉ Links.bytes b.val →
      canonical.git_tree_name_cmp a ad b bd =
        ok (compare (TreeOrder.key a.val ad) (TreeOrder.key b.val bd)))
#check (Routes.setup : ∀ r : HashCalls, @canonical.ContextKeys.new r = (do
    r.init
    let f ← r.prepare (toStr "git-bolt 2026-11-28 file")
    let d ← r.prepare (toStr "git-bolt 2026-11-28 directory")
    let c ← r.prepare (toStr "git-bolt 2026-11-28 commit")
    ok ⟨f,d,c⟩))
#check (Derivation.possible : ∃ r, Derivation.Library r)
#check (Objects.derive : ∀ {r : HashCalls}, Derivation.Library r → ∀ (domain : Objects.Domain) (x : Buf),
    ∃ d, Objects.run r domain x = ok d ∧ Derivation.bytes d.val =
      Blake3.derive_key (Objects.label domain) (Derivation.bytes x.val) 32)
#check (Objects.observe : ∀ {r : HashCalls}, Derivation.Library r →
    ∀ (domain : Objects.Domain) (x y : Buf), x.val ≠ y.val →
    ∀ (nb : notebook.Notebook) (oid : Oid), Records.lookup oid nb.entries = none →
    ∃ a b next, Objects.run r domain x = ok a ∧ Objects.run r domain y = ok b ∧
      nb.check_and_record (Objects.kind domain) oid a = ok (.Ok .Added,next) ∧
      (next.check_and_record (Objects.kind domain) oid b = ok (.Err ⟨Objects.kind domain,oid,a,b⟩,next) ∨
       Objects.Collision domain x y))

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
#print axioms BoltProof.Radix.octal_bytes
#print axioms BoltProof.Radix.hex_bytes
#print axioms BoltProof.Radix.uppercase
#print axioms BoltProof.TreeOrder.raw
#print axioms BoltProof.TreeOrder.ordered
#print axioms BoltProof.TreeOrder.equal
#print axioms BoltProof.Routes.labels
#print axioms BoltProof.Routes.setup
#print axioms BoltProof.Routes.file
#print axioms BoltProof.Routes.stream
#print axioms BoltProof.Routes.prepared
#print axioms BoltProof.Routes.directory
#print axioms BoltProof.Routes.commit
#print axioms BoltProof.Routes.one_shot
#print axioms BoltProof.Derivation.literal
#print axioms BoltProof.Derivation.bytes_injective
#print axioms BoltProof.Derivation.phases
#print axioms BoltProof.Derivation.possible
#print axioms BoltProof.Derivation.one_shot
#print axioms BoltProof.Derivation.slots
#print axioms BoltProof.Derivation.ready
#print axioms BoltProof.Objects.distinct
#print axioms BoltProof.Objects.derive
#print axioms BoltProof.Objects.changed
#print axioms BoltProof.Objects.observe
#print axioms BoltProof.Objects.substitution
#print axioms BoltProof.Objects.overlay
