//! L3 differential conformance (#30): canonical bytes computed by the Lean
//! model (`lean/TestVectors.lean`, regenerated and diffed in CI) must match
//! the shipped Rust `build_canonical_commit` byte-for-byte, so the proved
//! model cannot drift from the code.

include!("../tools/require_nextest.rs");

use git_bolt::canonical::build_canonical_commit;
use git_bolt::hex::decode_lower_hex;
use std::fs;

fn unescape(s: &str) -> Vec<u8> {
    let inner = s
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .expect("quoted string");
    let mut out = Vec::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next().expect("escape") {
                'n' => out.push(b'\n'),
                '\\' => out.push(b'\\'),
                '"' => out.push(b'"'),
                other => panic!("unsupported escape \\{other}"),
            }
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

#[test]
fn lean_model_canonical_bytes_match_rust() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/lean/test-vectors.txt");
    let text = fs::read_to_string(path)
        .expect("lean/test-vectors.txt (generate: cd lean && lake env lean --run TestVectors.lean > test-vectors.txt)");
    let mut cases = 0usize;
    let mut id = String::new();
    let mut tree = [0u8; 32];
    let mut parents: Vec<[u8; 32]> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("TREE ") {
            tree = decode_lower_hex::<32>(rest).unwrap();
        } else if let Some(rest) = line.strip_prefix("PARENTS ") {
            parents = if rest == "-" {
                Vec::new()
            } else {
                rest.split(',')
                    .map(|h| decode_lower_hex::<32>(h).unwrap())
                    .collect()
            };
        } else if let Some(rest) = line.strip_prefix("RAW ") {
            raw = unescape(rest);
        } else if let Some(rest) = line.strip_prefix("EXPECTED ") {
            let expected = unescape(rest);
            let actual = build_canonical_commit(&tree, &parents, &raw);
            assert_eq!(
                actual, expected,
                "L3 case {id}: Lean model and Rust build_canonical_commit disagree"
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 10, "expected all 10 Lean L3 cases");
}
