//! Standalone conformance verification against `vectors/v1.json` (`SPEC.md §0.1`).
//!
//! Uses a tiny zero-dependency JSON parser so `git-bolt` adds zero third-party crates.

include!("../tools/require_nextest.rs");

use git_bolt::canonical::{
    CANONICAL_PROFILE_ID, CTX_COMMIT, CTX_DIR, CTX_FILE, CanonicalTreeEntry, CanonicalTreeTarget, ContextKeys, GitlinkTarget, HEADER_ALGO_TOKEN,
    build_canonical_commit, encode_canonical_tree,
};
use git_bolt::chain::{
    CommitClass, DigestCache, GitlinkMap, compute_commit_digest, compute_tree_digest, hash_blob_streaming, parse_commit, verify_commit_chain,
};
use git_bolt::git::{GitRepo, ObjKind, parse_git_tree, resolve_real_git};
use git_bolt::hex::{decode_lower_hex, to_hex};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
enum Json {
    Str(String),
    Num(i64),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }
    fn as_i64(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected JSON integer, got {other:?}"),
        }
    }
    fn get(&self, key: &str) -> &Json {
        self.as_obj().get(key).unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }
    fn get_opt(&self, key: &str) -> Option<&Json> {
        self.as_obj().get(key)
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> u8 {
        self.ws();
        self.b[self.i]
    }
    fn parse_val(&mut self) -> Json {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b'0'..=b'9' | b'-' => Json::Num(self.parse_num()),
            c => panic!("unexpected JSON byte {c:?} at offset {}", self.i),
        }
    }
    fn parse_str(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return out;
            }
            if c == b'\\' {
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported JSON escape \\{}", other as char),
                }
            } else {
                out.push(c as char);
            }
        }
        panic!("unterminated JSON string")
    }
    fn parse_num(&mut self) -> i64 {
        self.ws();
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i]).unwrap().parse().unwrap()
    }
    fn parse_arr(&mut self) -> Json {
        assert_eq!(self.peek(), b'[');
        self.i += 1;
        let mut out = Vec::new();
        if self.peek() == b']' {
            self.i += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.parse_val());
            match self.peek() {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Json::Arr(out);
                }
                c => panic!("expected ',' or ']' in array, got {}", c as char),
            }
        }
    }
    fn parse_obj(&mut self) -> Json {
        assert_eq!(self.peek(), b'{');
        self.i += 1;
        let mut out = BTreeMap::new();
        if self.peek() == b'}' {
            self.i += 1;
            return Json::Obj(out);
        }
        loop {
            let k = self.parse_str();
            assert_eq!(self.peek(), b':');
            self.i += 1;
            let v = self.parse_val();
            out.insert(k, v);
            match self.peek() {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Json::Obj(out);
                }
                c => panic!("expected ',' or '}}' in object, got {}", c as char),
            }
        }
    }
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    assert!(rem.is_empty(), "odd hex length");
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let s = std::str::from_utf8(chunk).unwrap();
        out.push(u8::from_str_radix(s, 16).unwrap());
    }
    out
}

fn temp_bare_repo(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-conformance-{}-{}-{n}.git", label, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    let git = resolve_real_git().unwrap();
    let out = Command::new(git).current_dir(&p).args(["init", "--bare", "-q"]).output().unwrap();
    assert!(out.status.success(), "git init --bare failed: {}", String::from_utf8_lossy(&out.stderr));
    p
}

fn write_object_literally(repo: &GitRepo, kind: ObjKind, raw: &[u8]) -> [u8; 20] {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = repo
        .cmd()
        .args(["hash-object", "--literally", "-w", "-t", kind.as_str(), "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(raw).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git hash-object --literally failed: {}", String::from_utf8_lossy(&out.stderr));
    decode_lower_hex::<20>(String::from_utf8_lossy(&out.stdout).trim()).unwrap()
}

#[test]
fn conformance_vectors_v1_match_profile_and_reject_invalid() {
    let raw_json = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/v1.json")).unwrap();
    let mut parser = Parser { b: raw_json.as_bytes(), i: 0 };
    let doc = parser.parse_val();

    assert_eq!(doc.get("schema_version").as_i64(), 1);
    assert_eq!(doc.get("profile").as_str(), CANONICAL_PROFILE_ID);
    assert_eq!(doc.get("header_algorithm_token").as_str(), HEADER_ALGO_TOKEN);
    let ctx_obj = doc.get("context_strings");
    assert_eq!(ctx_obj.get("file").as_str(), CTX_FILE);
    assert_eq!(ctx_obj.get("directory").as_str(), CTX_DIR);
    assert_eq!(ctx_obj.get("commit").as_str(), CTX_COMMIT);

    let ctx = ContextKeys::new();
    let vectors = doc.get("vectors").as_arr();
    assert!(vectors.len() >= 14, "expected full v1 conformance vector suite (incl. C9 edge cases)");

    let mut digests_by_id: BTreeMap<String, String> = BTreeMap::new();

    for v in vectors {
        let id = v.get("id").as_str();
        assert_eq!(v.get("profile").as_str(), CANONICAL_PROFILE_ID, "vector {id}: wrong profile");
        let target_kind = v.get("target_kind").as_str();
        let target_sha1_str = v.get("target_sha1").as_str();
        let target_oid = decode_lower_hex::<20>(target_sha1_str).unwrap();
        let expected_canon = decode_hex_bytes(v.get("expected_canonical_hex").as_str());
        let expected_digest = decode_lower_hex::<32>(v.get("expected_digest").as_str()).unwrap();

        let repo_path = temp_bare_repo(id);
        let mut repo = GitRepo::open(Some(&repo_path)).unwrap();

        // Populate every object in the fixture and verify its exact Git SHA-1 matches!
        for obj in v.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            let raw = decode_hex_bytes(obj.get("raw_hex").as_str());
            let written = write_object_literally(&repo, kind, &raw);
            assert_eq!(to_hex(&written), obj.get("sha1").as_str(), "vector {id}: object SHA-1 mismatch");
        }

        let mut cache = DigestCache::memory_only();
        match target_kind {
            "blob" => {
                let (k, raw) = repo.read_object(&target_oid).unwrap();
                assert_eq!(k, ObjKind::Blob);
                assert_eq!(raw, expected_canon, "vector {id}: canonical blob bytes mismatch");
                let actual = hash_blob_streaming(&mut repo, &ctx, &target_oid, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: blob digest mismatch");
            }
            "tree" => {
                let (k, raw) = repo.read_object(&target_oid).unwrap();
                assert_eq!(k, ObjKind::Tree);
                let parsed = parse_git_tree(&raw).unwrap();
                let mut canon_entries = Vec::with_capacity(parsed.len());
                let empty_gl = GitlinkMap::new();
                for e in parsed {
                    let target = if e.mode_val == 0o040000 {
                        CanonicalTreeTarget::Tree(compute_tree_digest(&mut repo, &ctx, &e.oid, &empty_gl, &mut cache).unwrap())
                    } else if e.mode_val == 0o160000 {
                        CanonicalTreeTarget::Gitlink(GitlinkTarget::LegacySha1(e.oid))
                    } else {
                        CanonicalTreeTarget::Blob(hash_blob_streaming(&mut repo, &ctx, &e.oid, &mut cache).unwrap())
                    };
                    canon_entries.push(CanonicalTreeEntry { mode: e.mode, mode_val: e.mode_val, name: e.name, target });
                }
                let actual_canon = encode_canonical_tree(&canon_entries).unwrap();
                assert_eq!(actual_canon, expected_canon, "vector {id}: canonical tree bytes mismatch");
                let actual = compute_tree_digest(&mut repo, &ctx, &target_oid, &empty_gl, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: tree digest mismatch");
            }
            "commit" => {
                let (k, raw) = repo.read_object(&target_oid).unwrap();
                assert_eq!(k, ObjKind::Commit);
                let parsed = parse_commit(raw.clone()).unwrap();
                let empty_gl = GitlinkMap::new();
                let gl = match &parsed.class {
                    CommitClass::Carrying { gitlinks, .. } => gitlinks,
                    CommitClass::Plain | CommitClass::Stale | CommitClass::Unsupported => &empty_gl,
                };
                let tree_dig = compute_tree_digest(&mut repo, &ctx, &parsed.tree, gl, &mut cache).unwrap();
                if let Some(exp_tree) = v.get_opt("expected_tree_digest") {
                    assert_eq!(to_hex(&tree_dig), exp_tree.as_str(), "vector {id}: tree digest mismatch");
                }
                let mut parent_digs = Vec::with_capacity(parsed.parents.len());
                for p in &parsed.parents {
                    parent_digs.push(compute_commit_digest(&mut repo, &ctx, p, &mut cache).unwrap());
                }
                let actual_canon = build_canonical_commit(&tree_dig, &parent_digs, &raw);
                assert_eq!(actual_canon, expected_canon, "vector {id}: canonical commit bytes mismatch");

                let rep = verify_commit_chain(&mut repo, &ctx, &target_oid, Some(&expected_digest), false, true).unwrap();
                assert_eq!(rep.digest.unwrap(), expected_digest, "vector {id}: commit digest mismatch");
            }
            other => panic!("unsupported target_kind {other:?}"),
        }

        digests_by_id.insert(id.to_owned(), to_hex(&expected_digest));
        let _ = fs::remove_dir_all(&repo_path);
    }

    // Cross-vector invariants explicitly required by #11:
    assert_eq!(
        digests_by_id["commit_merge_with_mergetag"], digests_by_id["commit_omitted_headers_equivalence"],
        "omitted overlay & signature headers must not change commit digest"
    );
    assert_ne!(
        digests_by_id["commit_gitlink_legacy_sha1"], digests_by_id["commit_gitlink_resolved_blake3"],
        "0x01 legacy vs 0x02 resolved gitlink must produce distinct digests"
    );

    // Negative / reject vectors MUST fail closed!
    let rejects = doc.get("reject_vectors").as_arr();
    assert!(rejects.len() >= 6, "expected reject vectors incl. C9 cases");
    for rv in rejects {
        let id = rv.get("id").as_str();
        let raw = decode_hex_bytes(rv.get("raw_hex").as_str());
        match rv.get("kind").as_str() {
            "tree" => {
                let parsed_ok = parse_git_tree(&raw).and_then(|entries| {
                    let canon: Vec<CanonicalTreeEntry> = entries
                        .into_iter()
                        .map(|e| CanonicalTreeEntry {
                            mode: e.mode,
                            mode_val: e.mode_val,
                            name: e.name,
                            target: if e.mode_val == 0o040000 { CanonicalTreeTarget::Tree([0; 32]) } else { CanonicalTreeTarget::Blob([0; 32]) },
                        })
                        .collect();
                    encode_canonical_tree(&canon)
                });
                assert!(parsed_ok.is_err(), "reject vector {id} unexpectedly succeeded");
            }
            "commit" => {
                assert!(parse_commit(raw).is_err(), "reject vector {id} unexpectedly succeeded");
            }
            other => panic!("unexpected reject kind {other:?}"),
        }
    }
}
