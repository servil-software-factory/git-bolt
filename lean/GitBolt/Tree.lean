/-!
# Canonical tree model for `git-bolt-blake3-v1` (SPEC §2.2, Layer 1)

Models tree entries and their canonical byte encoding at the level the spec
states it: an entry is a mode, a name, and a target; a gitlink target is
encoded with tag `0x01` (legacy SHA-1 assertion) or `0x02` (BLAKE3 assertion
from a matching `bolt-gitlink` header). The key proved property is the one
SPEC §5.1 relies on: adding a `bolt-gitlink` assertion for an entry *changes*
that entry's canonical bytes (unlike overlay headers on commits), because
the tag byte differs.
-/

namespace GitBolt

/-- Bytes, for canonical encodings. -/
abbrev Bytes := List Nat

/-- What a tree entry points at. Digests/IDs are abstract byte strings. -/
inductive Target where
  | blob (digest : Bytes)
  | tree (digest : Bytes)
  | gitlinkLegacy (sha1 : Bytes)
  | gitlinkB3 (digest : Bytes)
deriving DecidableEq, Repr

/-- A tree entry: mode as canonical ASCII bytes (e.g. `"40000"`), raw name
bytes, and its target. -/
structure Entry where
  mode : Bytes
  name : Bytes
  target : Target
deriving DecidableEq, Repr

/-- Canonical encoding of one entry (SPEC §2.2):
`mode || 0x20 || name || 0x00 || tagged-target`. -/
def encodeEntry (e : Entry) : Bytes :=
  e.mode ++ [0x20] ++ e.name ++ [0x00] ++
    match e.target with
    | .blob d => d
    | .tree d => d
    | .gitlinkLegacy sha1 => 0x01 :: sha1
    | .gitlinkB3 d => 0x02 :: d

/-- Canonical tree bytes: entries concatenated in their (spec-sorted) order. -/
def canonicalTree (entries : List Entry) : Bytes :=
  (entries.map encodeEntry).flatten

/-- A gitlink entry *without* a `bolt-gitlink` assertion (legacy encoding). -/
def gitlinkEntry (mode name sha1 : Bytes) : Entry :=
  ⟨mode, name, .gitlinkLegacy sha1⟩

/-- The same gitlink entry *with* a `bolt-gitlink` assertion (SPEC §2.2). -/
def gitlinkEntryAsserted (mode name _sha1 digest : Bytes) : Entry :=
  ⟨mode, name, .gitlinkB3 digest⟩

/-- **Gitlink assertions bind (SPEC §5.1):** asserting a `bolt-gitlink`
digest for an entry changes its canonical bytes — the `0x01`/`0x02` tag
byte differs — so `b3_tree` changes unless the hash collides on those two
distinct encodings. (Contrast `canonical_invariant_under_stripped`: commit
overlay headers do *not* change canonical bytes.) -/
theorem gitlink_assertion_changes_encoding (mode name sha1 digest : Bytes) :
    encodeEntry (gitlinkEntryAsserted mode name sha1 digest)
      ≠ encodeEntry (gitlinkEntry mode name sha1) := by
  intro hEq
  unfold encodeEntry gitlinkEntry gitlinkEntryAsserted at hEq
  have h := congrArg (fun l => List.drop (((mode ++ [0x20]) ++ name) ++ [0x00]).length l) hEq
  simp only [List.drop_append_length] at h
  simp at h

end GitBolt
