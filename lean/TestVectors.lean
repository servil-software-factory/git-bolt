import GitBolt.Canonical

/-!
# L3 differential conformance vectors (#30)

Generates `lean/test-vectors.txt`: for each modeled case (grouped headers
plus a body), the raw commit text (all headers rendered) and the canonical
commit bytes computed by the *Lean model* (`GitBolt.canonicalCommit`).
The Rust test `tests/lean_conformance.rs` reconstructs each raw commit,
runs the shipped `build_canonical_commit`, and requires byte equality —
so the proved model cannot drift from the shipped code.

Regenerate with: `lake env lean TestVectors.lean > test-vectors.txt`
(CI does exactly this and diffs, so a stale golden file fails the build.)
-/

namespace GitBolt.L3

/-- Render ALL grouped headers (not just kept ones) as raw header text. -/
def renderAll (hs : List Header) : String :=
  String.join (hs.map (fun h => String.join (h.lines.map (· ++ "\n"))))

/-- Raw commit text for a case: tree/parent lines first (as Git stores
them), then all headers, then the body separator/body exactly as modeled. -/
def rawCommit (treeLine : String) (parentLines : List String)
    (hs : List Header) (body : Option String) : String :=
  "tree " ++ treeLine ++ "\n"
    ++ String.join (parentLines.map (fun p => "parent " ++ p ++ "\n"))
    ++ renderAll hs
    ++ match body with
       | some b => "\n" ++ b
       | none => ""

structure Case where
  id : String
  treeLine : String
  parentLines : List String
  headers : List Header
  body : Option String

def treeHex : String := "1111111111111111111111111111111111111111111111111111111111111111"
def parentHex1 : String := "2222222222222222222222222222222222222222222222222222222222222222"
def parentHex2 : String := "3333333333333333333333333333333333333333333333333333333333333333"

def author : Header := ⟨"author", ["author Alice <alice@example.org> 1795850000 +0000"]⟩
def committer : Header := ⟨"committer", ["committer Alice <alice@example.org> 1795850000 +0000"]⟩

def cases : List Case := [
  ⟨"plain_body", treeHex, [], [author, committer], some "root commit\n"⟩,
  ⟨"body_absent", treeHex, [], [author, committer], none⟩,
  ⟨"body_empty", treeHex, [], [author, committer], some ""⟩,
  ⟨"two_parents", treeHex, [parentHex1, parentHex2], [author, committer], some "merge\n"⟩,
  ⟨"gpgsig_with_fake_parent_continuation", treeHex, [],
    [author, committer,
     ⟨"gpgsig", ["gpgsig -----BEGIN SIGNATURE-----", " fake-signature-line",
                  " parent 0000000000000000000000000000000000000000"]⟩],
    some "signed\n"⟩,
  ⟨"carrying_bolt_headers", treeHex, [parentHex1],
    [author, committer,
     ⟨"bolt-tree", ["bolt-tree blake3 1111111111111111111111111111111111111111 " ++ treeHex]⟩,
     ⟨"bolt-parent", ["bolt-parent blake3 " ++ parentHex1]⟩],
    some "carrying\n"⟩,
  ⟨"signet_headers", treeHex, [],
    [author, committer,
     ⟨"signet-tree", ["signet-tree blincs-aaaa"]⟩,
     ⟨"signet-parent", ["signet-parent blincs-bbbb"]⟩],
    some "signet\n"⟩,
  ⟨"kept_custom_header_with_continuation", treeHex, [],
    [author, committer,
     ⟨"x-note", ["x-note first line", " second line kept"]⟩],
    some "noted\n"⟩,
  ⟨"stripped_after_kept", treeHex, [],
    [author, committer,
     ⟨"x-note", ["x-note kept"]⟩,
     ⟨"gpgsig-sha256", ["gpgsig-sha256 -----BEGIN-----", " cont"]⟩],
    some "after\n"⟩,
  ⟨"kept_continuation_mentioning_parent", treeHex, [],
    [author, committer,
     ⟨"x-note", ["x-note first", " parent not-a-header"]⟩],
    some "tricky\n"⟩,
  ⟨"sha256_carrying_bolt_and_gpgsig_sha256", treeHex, [parentHex1],
    [author, committer,
     ⟨"bolt-tree", ["bolt-tree blake3 " ++ treeHex ++ " " ++ treeHex]⟩,
     ⟨"bolt-parent", ["bolt-parent blake3 " ++ parentHex1]⟩,
     ⟨"gpgsig-sha256", ["gpgsig-sha256 -----BEGIN SSH SIGNATURE-----", " cont-line"]⟩],
    some "sha256 carrying\n"⟩
]

/-- Minimal JSON-style string escaping (backslash, quote, newline). -/
def esc (s : String) : String :=
  "\"" ++ ((s.replace "\\" "\\\\").replace "\"" "\\\"").replace "\n" "\\n" ++ "\""

def emit (c : Case) : String :=
  "CASE " ++ c.id ++ "\n"
    ++ "TREE " ++ c.treeLine ++ "\n"
    ++ "PARENTS " ++ (if c.parentLines.isEmpty then "-" else String.intercalate "," c.parentLines) ++ "\n"
    ++ "RAW " ++ esc (rawCommit c.treeLine c.parentLines c.headers c.body) ++ "\n"
    ++ "EXPECTED " ++ esc (canonicalCommit c.treeLine c.parentLines c.headers c.body) ++ "\n"

def main : IO Unit := do
  IO.print (String.join (cases.map emit))

end GitBolt.L3

def main : IO Unit := GitBolt.L3.main
