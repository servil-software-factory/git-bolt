//! Whatever bytes come from a repository or a server, they are read or refused, and nothing panics. The numbers
//! are the same in each run.

mod support;
use git_bolt::canonical::{canonical_commit, has_signature};
use git_bolt::chain::{Record, add_record};
use git_bolt::digest::{Digest, Format};
use git_bolt::git::{ObjectFormat, parse_commit, parse_tag_target};
use git_bolt::hooks::parse_ref_transaction;
use git_bolt::pins::scan_workflow;
use git_bolt::refs::parse_fetch_head;
use git_bolt::tag::read_tag_object;

struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit.max(1) as u64) as usize
    }
}

/// A few changes: another byte, one more, one twice, a piece in another place, or a shorter end.
fn change(numbers: &mut Numbers, text: &[u8]) -> Vec<u8> {
    let mut text = text.to_vec();
    for _ in 0..=numbers.below(4) {
        let (at, byte) = (numbers.below(text.len()), b"\0\n\r\t :=-ab01{}[]'\"#\xff"[numbers.below(20)]);
        match numbers.below(5) {
            _ if text.is_empty() => break,
            0 => text[at] = byte,
            1 => text.insert(at, byte),
            2 => text.insert(at, text[at]),
            3 => {
                let piece: Vec<u8> = text[at..].iter().take(numbers.below(60)).copied().collect();
                let to = numbers.below(text.len());
                text.splice(to..to, piece);
            }
            _ => text.truncate(at),
        }
    }
    text
}

/// Gives each reader the bytes, and says how many of them took these for what they read.
fn read_all(raw: &[u8]) -> usize {
    let sha1 = ObjectFormat::Sha1;
    let text = String::from_utf8_lossy(raw);
    let commit = parse_commit(raw, sha1);
    for format in [Format::B31, Format::V3, Format::H1] {
        canonical_commit(format, &[7; 32], &[[9; 32]], raw);
    }
    has_signature(raw);
    parse_fetch_head(raw, sha1);
    // Puts a stamp into it, and reads those that are there.
    let stamped = commit.as_ref().is_ok_and(|(tree, parents)| {
        let record = Record::new((*tree, [1; 32]), parents.iter().map(|parent| (*parent, [2; 32])).collect());
        record.is_ok_and(|record| add_record(raw, &record).is_ok())
    });
    let read = [
        commit.is_ok(),
        stamped,
        parse_tag_target(raw, sha1).is_ok(),
        read_tag_object(raw).is_ok(),
        parse_ref_transaction(raw).is_ok(),
        text.parse::<Digest>().is_ok(),
        matches!(Digest::in_name(&text), Ok(Some(_))),
        scan_workflow("ci.yml", &text).is_ok(),
    ];
    read.into_iter().filter(|is_ok| *is_ok).count()
}

#[test]
fn every_reader_takes_or_refuses_what_it_gets() {
    let (id, digest) = ("7".repeat(40), Digest::new([7; 32]));
    let who = "A <a@e> 1 +0000";
    let old = format!(
        "bolt-tree blake3 {id} {}\nbolt-parent blake3 {}\nbolt-links blake3-v3 sha1 t={id}:{} g={id}:{}",
        "0".repeat(64),
        "1".repeat(64),
        "0".repeat(64),
        "1".repeat(64)
    );
    let seeds: Vec<Vec<u8>> = vec![
        format!("tree {id}\nparent {id}\nauthor {who}\ncommitter {who}\nbolt-links b31 sha1 t={id}:{0} p={id}:{0}\ngpgsig x\n y\n\nmessage\n", digest.text())
            .into_bytes(),
        format!("tree {id}\nparent {id}\nauthor {who}\ncommitter {who}\n{old}\nmergetag object {id}\n type commit\n\nmessage\n").into_bytes(),
        format!("object {id}\ntype commit\ntag v1\ntagger {who}\n\none\n\nBolt-Tree: {digest}\nBolt-Commit: {digest}\n-----BEGIN SSH SIGNATURE-----\n")
            .into_bytes(),
        format!("{} {id} refs/heads/main\n{id} ref:refs/heads/x HEAD\n", "0".repeat(40)).into_bytes(),
        digest.to_string().into_bytes(),
        format!("refs/tags/v1+b3-{}", digest.text()).into_bytes(),
        format!("name: |\n  x\non: [push, {{a: 'b'}}]\njobs:\n  a:\n    steps:\n      - uses: acme/act@{id} # v1\n      - {{ run: \"x\" }}\n").into_bytes(),
    ];
    let mut numbers = Numbers(0x2026_1222);
    assert!(seeds.iter().all(|seed| read_all(seed) > 0), "each of these is right for one of the readers");
    let read = (0..40_000).filter(|n| read_all(&change(&mut numbers, &seeds[n % seeds.len()])) > 0).count();
    assert!((1_000..39_000).contains(&read), "changes that some reader takes, and changes that none takes: {read}");
    for _ in 0..4_000 {
        let any: Vec<u8> = (0..numbers.below(600)).map(|_| numbers.below(256) as u8).collect();
        read_all(&any);
    }
}
