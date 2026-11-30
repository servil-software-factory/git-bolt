#!/usr/bin/env python3
"""Generate the C9 conformance vectors appended to vectors/v1.json (#22).

Expected canonical bytes/digests are computed here, in Python, directly from
SPEC.md §2 (mirroring src/canonical.rs semantics line by line) with the
repo's pure-Python BLAKE3 (tools/blake3.py) — not by running the Rust code —
so the vectors remain an independent check on the Rust implementation.
"""
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import blake3

CTX_FILE = "git-bolt 2026-11-28 file"
CTX_DIR = "git-bolt 2026-11-28 directory"
CTX_COMMIT = "git-bolt 2026-11-28 commit"


def git_sha1(kind: str, raw: bytes) -> str:
    return hashlib.sha1(f"{kind} {len(raw)}\0".encode() + raw).hexdigest()


def obj(kind: str, raw: bytes) -> dict:
    return {"kind": kind, "raw_hex": raw.hex(), "sha1": git_sha1(kind, raw)}


def b3_blob(raw: bytes) -> bytes:
    return blake3.derive_key(CTX_FILE, raw)


def b3_tree(canon: bytes) -> bytes:
    return blake3.derive_key(CTX_DIR, canon)


def b3_commit(canon: bytes) -> bytes:
    return blake3.derive_key(CTX_COMMIT, canon)


STRIPPED = (b"tree ", b"parent ", b"bolt-tree ", b"bolt-parent ", b"bolt-gitlink ",
            b"signet-tree ", b"signet-parent ", b"gpgsig ", b"gpgsig-sha256 ")


def build_canonical_commit(tree_b3: bytes, parent_b3s: list, raw: bytes) -> bytes:
    # Mirror src/canonical.rs::build_canonical_commit exactly.
    pos = raw.find(b"\n\n")
    if pos >= 0:
        header, body = raw[:pos], raw[pos + 2:]
    else:
        header, body = raw, None
    out = b"tree " + tree_b3.hex().encode() + b"\n"
    for p in parent_b3s:
        out += b"parent " + p.hex().encode() + b"\n"
    skipping = False
    kept_any = False
    for line in header.split(b"\n"):
        if line.startswith(b" "):
            if skipping:
                continue
            out += line + b"\n"
            kept_any = True
            continue
        if any(line.startswith(p) for p in STRIPPED):
            skipping = True
            continue
        skipping = False
        out += line + b"\n"
        kept_any = True
    if body is not None:
        out += b"\n" + body
    elif (kept_any or parent_b3s) and out.endswith(b"\n"):
        out = out[:-1]
    return out


def tree_entry(mode: bytes, name: bytes, target20: bytes) -> bytes:
    return mode + b" " + name + b"\x00" + target20


def canon_entry(mode: bytes, name: bytes, tagged_target: bytes) -> bytes:
    return mode + b" " + name + b"\x00" + tagged_target


AUTHOR = b"author Alice <alice@example.org> 1795850000 +0000\n"
COMMITTER = b"committer Alice <alice@example.org> 1795850000 +0000\n"


def make_commit(tree_sha_hex: str, extra_headers: bytes, ending: bytes):
    raw = b"tree " + tree_sha_hex.encode() + b"\n" + AUTHOR + COMMITTER + extra_headers + ending
    return raw


def main():
    vectors = []
    rejects = []

    blob = b"hello git-bolt\n"
    blob_sha = git_sha1("blob", blob)
    tree_raw = tree_entry(b"100644", b"hello.txt", bytes.fromhex(blob_sha))
    tree_sha = git_sha1("tree", tree_raw)
    tree_canon = canon_entry(b"100644", b"hello.txt", b3_blob(blob))
    tree_dig = b3_tree(tree_canon)

    # 1. Empty tree.
    vectors.append({
        "id": "tree_empty",
        "description": "Empty tree (no entries) hashed under CTX_DIR",
        "profile": "git-bolt-blake3-v1",
        "target_kind": "tree",
        "target_sha1": git_sha1("tree", b""),
        "objects": [obj("tree", b"")],
        "expected_canonical_hex": "",
        "expected_digest": b3_tree(b"").hex(),
    })

    # 2. Non-UTF-8 path in tree.
    nu_blob = b"non-utf8 path\n"
    nu_blob_sha = git_sha1("blob", nu_blob)
    nu_name = b"\xff\xfe.bin"
    nu_tree_raw = tree_entry(b"100644", nu_name, bytes.fromhex(nu_blob_sha))
    nu_tree_canon = canon_entry(b"100644", nu_name, b3_blob(nu_blob))
    vectors.append({
        "id": "tree_non_utf8_path",
        "description": "Tree entry whose name is non-UTF-8 bytes (0xff 0xfe .bin)",
        "profile": "git-bolt-blake3-v1",
        "target_kind": "tree",
        "target_sha1": git_sha1("tree", nu_tree_raw),
        "objects": [obj("blob", nu_blob), obj("tree", nu_tree_raw)],
        "expected_canonical_hex": nu_tree_canon.hex(),
        "expected_digest": b3_tree(nu_tree_canon).hex(),
    })

    base_objects = [obj("blob", blob), obj("tree", tree_raw)]

    # 3. Body-absent commit (no \n\n separator at all).
    raw_absent = make_commit(tree_sha, b"", b"")
    canon_absent = build_canonical_commit(tree_dig, [], raw_absent)
    vectors.append({
        "id": "commit_body_absent",
        "description": "Commit with no body separator (body absent): canonical form strips the single trailing LF",
        "profile": "git-bolt-blake3-v1",
        "target_kind": "commit",
        "target_sha1": git_sha1("commit", raw_absent),
        "objects": base_objects + [obj("commit", raw_absent)],
        "expected_canonical_hex": canon_absent.hex(),
        "expected_digest": b3_commit(canon_absent).hex(),
        "expected_tree_digest": tree_dig.hex(),
    })

    # 4. Empty-body commit (separator present, body is "").
    raw_empty_body = make_commit(tree_sha, b"", b"\n")
    canon_empty = build_canonical_commit(tree_dig, [], raw_empty_body)
    vectors.append({
        "id": "commit_empty_body",
        "description": "Commit with present-but-empty body: distinct canonical bytes (and digest) from the body-absent form",
        "profile": "git-bolt-blake3-v1",
        "target_kind": "commit",
        "target_sha1": git_sha1("commit", raw_empty_body),
        "objects": base_objects + [obj("commit", raw_empty_body)],
        "expected_canonical_hex": canon_empty.hex(),
        "expected_digest": b3_commit(canon_empty).hex(),
        "expected_tree_digest": tree_dig.hex(),
    })

    # 5. Continuation lines after a stripped (gpgsig) header, incl. a fake
    #    "parent" continuation that must be stripped with its header, plus a
    #    kept custom header with its own continuation.
    extra = (b"gpgsig -----BEGIN SIGNATURE-----\n"
             b" fake-signature-line\n"
             b" parent 0000000000000000000000000000000000000000\n"
             b"x-note first line\n"
             b" second line kept\n")
    raw_cont = make_commit(tree_sha, extra, b"\nmessage\n")
    canon_cont = build_canonical_commit(tree_dig, [], raw_cont)
    vectors.append({
        "id": "commit_continuation_after_stripped_header",
        "description": "gpgsig continuation lines (including a fake parent line) are stripped with their header; a kept custom header keeps its continuation",
        "profile": "git-bolt-blake3-v1",
        "target_kind": "commit",
        "target_sha1": git_sha1("commit", raw_cont),
        "objects": base_objects + [obj("commit", raw_cont)],
        "expected_canonical_hex": canon_cont.hex(),
        "expected_digest": b3_commit(canon_cont).hex(),
        "expected_tree_digest": tree_dig.hex(),
    })

    # Negative / reject vectors (parse-level fail-closed).
    rejects.append({
        "id": "reject_tree_entry_name_with_slash",
        "description": "Tree entry name containing a slash must be rejected",
        "kind": "tree",
        "raw_hex": tree_entry(b"100644", b"a/b", bytes.fromhex(blob_sha)).hex(),
    })
    rejects.append({
        "id": "reject_commit_bolt_tree_missing_arguments",
        "description": "Commit with bare 'bolt-tree blake3' header (missing arguments) must be rejected as malformed",
        "kind": "commit",
        "raw_hex": make_commit(tree_sha, b"bolt-tree blake3\n", b"\nmessage\n").hex(),
    })

    path = pathlib.Path(__file__).parent.parent / "vectors" / "v1.json"
    doc = json.loads(path.read_text())
    have = {v["id"] for v in doc["vectors"]} | {v["id"] for v in doc["reject_vectors"]}
    for v in vectors:
        assert v["id"] not in have, v["id"]
        doc["vectors"].append(v)
    for v in rejects:
        assert v["id"] not in have, v["id"]
        doc["reject_vectors"].append(v)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"added {len(vectors)} vectors + {len(rejects)} rejects; total {len(doc['vectors'])}/{len(doc['reject_vectors'])}")


if __name__ == "__main__":
    main()
