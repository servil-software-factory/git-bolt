//! Deterministic mutation fuzzing for git-bolt's parsers (QUALITY.md gap):
//! mutated Git objects and hook input must always fail closed (an `Err`),
//! never panic. Zero new dependencies: a fixed-seed xorshift PRNG mutates
//! seed objects (bit flips, truncations, insertions, duplications) and
//! feeds every public parser. Same seeds on every run, in CI and locally.

include!("../tools/require_nextest.rs");

use git_bolt::canonical::build_canonical_commit;
use git_bolt::chain::parse_commit;
use git_bolt::git::{parse_commit_tree_and_parents, parse_git_tree, parse_tag_target};
use git_bolt::hex::extract_blake3_pin_from_refname;
use git_bolt::hooks::parse_ref_transaction_lines;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        let m = u64::try_from(n.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next() % m).expect("modulo result is below n")
    }
    fn byte(&mut self) -> u8 {
        u8::try_from(self.next() & 0xff).expect("masked to one byte")
    }
}

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut buf = seed.to_vec();
    for _ in 0..=rng.below(4) {
        if buf.is_empty() {
            break;
        }
        match rng.below(4) {
            0 => {
                let i = rng.below(buf.len());
                buf[i] = buf[i].wrapping_add(1 + rng.byte() % 255);
            }
            1 => {
                let len = rng.below(buf.len() + 1);
                buf.truncate(len);
            }
            2 => {
                let i = rng.below(buf.len() + 1);
                buf.insert(i, rng.byte());
            }
            _ => {
                let i = rng.below(buf.len());
                let b = buf[i];
                buf.insert(i, b);
            }
        }
    }
    buf
}

fn seeds() -> Vec<Vec<u8>> {
    let blob_sha = "949c2828564416dfad4aeb5b64f54ceebe31170c";
    let tree_raw: Vec<u8> = [
        b"100644 hello.txt\0".as_slice(),
        &[0x94, 0x9c, 0x28, 0x28, 0x56, 0x44, 0x16, 0xdf, 0xad, 0x4a, 0xeb, 0x5b, 0x64, 0xf5, 0x4c, 0xec, 0xeb, 0xe3, 0x11, 0x70],
    ]
    .concat();
    let commit_raw = format!(
        "tree {tree}\nauthor Alice <alice@example.org> 1795850000 +0000\ncommitter Alice <alice@example.org> 1795850000 +0000\nbolt-tree blake3 {tree} 8b7d2c9ccb92ee62a3ce9c4bc781c0792987a41a8f6cf3b31e3e3b7561aab84d\ngpgsig -----BEGIN-----\n continuation line\n\nroot commit\n",
        tree = blob_sha
    )
    .into_bytes();
    let tag_raw = format!("object {blob_sha}\ntype commit\ntag v0\ntagger Alice <alice@example.org> 1795850000 +0000\n\nmsg\n").into_bytes();
    let ref_tx = format!("{} {} refs/heads/main\n", "0".repeat(40), "1".repeat(40)).into_bytes();
    vec![tree_raw, commit_raw, tag_raw, ref_tx]
}

#[test]
fn parsers_fail_closed_on_20000_mutations() {
    let corpus = seeds();
    let mut rng = Rng(0x853c_49e6_748f_ea9b);
    for i in 0..20_000usize {
        let seed = &corpus[i % corpus.len()];
        let mutated = mutate(&mut rng, seed);
        // Every parser must return (Ok or Err), never panic.
        let _ = parse_git_tree(&mutated);
        let _ = parse_commit(mutated.clone());
        let _ = parse_commit_tree_and_parents(&mutated);
        let _ = parse_tag_target(&mutated);
        let _ = parse_ref_transaction_lines(&mutated);
        let _ = build_canonical_commit(&[7u8; 32], &[[9u8; 32]], &mutated);
        if i % 97 == 0 {
            let s = String::from_utf8_lossy(&mutated);
            let _ = extract_blake3_pin_from_refname(&s);
        }
    }
}

#[test]
fn parsers_fail_closed_on_pure_random_bytes() {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    for _ in 0..4_000usize {
        let len = rng.below(600);
        let buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let _ = parse_git_tree(&buf);
        let _ = parse_commit(buf.clone());
        let _ = parse_tag_target(&buf);
        let _ = parse_ref_transaction_lines(&buf);
    }
}
