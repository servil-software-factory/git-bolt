//! Several objects with the same ID in one repository. Git reads one of them, and which one can change.

mod support;
use git_bolt::evidence::Evidence;
use std::fs;
use std::path::{Path, PathBuf};
use support::*;

const TWICE: &str = "ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN";

/// Puts these objects into a pack, and nothing else.
fn pack(repo: &Repo<'_>, ids: &[&str]) -> PathBuf {
    let mut cmd = repo.command(git_program());
    let name = Said::by_with_input(cmd.args(["pack-objects", "-q", ".git/objects/pack/pack"]), ids.join("\n").as_bytes()).ok();
    repo.join(format!(".git/objects/pack/pack-{name}.idx"))
}

fn all_in_one_pack(repo: &Repo<'_>, more: &[&str]) -> PathBuf {
    let all = repo.git(&["rev-list", "--objects", "--all", "--no-object-names"]);
    let index = pack(repo, &all.lines().chain(more.iter().copied()).collect::<Vec<_>>());
    repo.git(&["prune-packed", "-q"]);
    index
}

/// Changes the index of a pack, so that the object `other` has the ID `id`. Nobody has two objects with one ID that
/// Git would not notice, but Git does not hash again what it reads, so for everyone who reads it is the same. The one
/// that is renamed gets its place `in_front` of others with this ID, or behind them. With `equal`, it is the same object
/// that is there twice.
fn rename(index: &Path, other: &str, id: &str, in_front: bool, equal: bool) {
    let width = id.len() / 2;
    let raw = fs::read(index).unwrap();
    let count = u32::from_be_bytes(raw[1028..1032].try_into().unwrap()) as usize;
    let part = |at: usize, width: usize| raw[at..at + count * width].chunks(width).map(<[u8]>::to_vec).collect::<Vec<_>>();
    let bytes = |hex: &str| (0..width).map(|n| u8::from_str_radix(&hex[2 * n..2 * n + 2], 16).unwrap()).collect::<Vec<u8>>();
    let (names, checks, places) = (part(1032, width), part(1032 + count * width, 4), part(1032 + count * (width + 4), 4));
    let mut rows: Vec<_> = names.iter().cloned().zip(checks).zip(places.clone()).map(|((name, check), place)| (name, 1, check, place)).collect();
    let renamed = rows.iter_mut().find(|row| row.0 == bytes(other)).unwrap();
    renamed.0 = bytes(id);
    renamed.1 = if in_front { 0 } else { 2 };
    if equal {
        renamed.3 = places[names.iter().position(|name| *name == bytes(id)).unwrap()].clone();
    }
    rows.sort();
    let mut new = raw[..8].to_vec();
    new.extend((0..=255).flat_map(|byte| (rows.iter().filter(|row| row.0[0] <= byte).count() as u32).to_be_bytes()));
    rows.iter().for_each(|row| new.extend_from_slice(&row.0));
    rows.iter().for_each(|row| new.extend_from_slice(&row.2));
    rows.iter().for_each(|row| new.extend_from_slice(&row.3));
    new.extend_from_slice(&raw[raw.len() - 2 * width..]);
    assert_eq!(new.len(), raw.len());
    fs::remove_file(index).unwrap();
    fs::write(index, new).unwrap();
}

fn hook(repo: &Repo<'_>, refname: &str, id: &str) -> Said {
    let line = format!("{} {id} {refname}\n", "0".repeat(id.len()));
    Said::by_with_input(repo.command(BOLT).args(["__hook-reference-transaction", "prepared"]), line.as_bytes())
}

#[track_caller]
fn is_refused(said: Said, id: &str, places: &[&Path]) -> String {
    let said = said.fails(2);
    let places: Vec<String> = places.iter().map(|place| place.display().to_string().replace('\\', "/")).collect();
    let shown = if places.len() == 2 && places[0] == places[1] { format!("{} (×2)", places[0]) } else { places.join(", ") };
    assert_has(&said, &[TWICE, &format!("there are different objects with the ID {id} here: in {shown}\n")]);
    said
}

/// A server can send both in one pack. Git compares none of them, and finds the one or the other: after it wrote a
/// multi-pack index, as `git maintenance run` does, that can be the other one.
#[test]
fn a_pack_can_have_two_objects_with_one_id() {
    let sandbox = Sandbox::new();
    for (format, in_front) in [("sha1", true), ("sha1", false), ("sha256", true)] {
        let repo = sandbox.repo_in(&format!("{format}-{in_front}"), format);
        let first = repo.commit("other.txt", "other\n");
        let tip = repo.commit("dir/file.txt", "good\n");
        let (good, evil) = (repo.id("HEAD:dir/file.txt"), repo.write_object("blob", b"evil, and longer\n"));
        let digest = repo.digest("HEAD").to_string();
        let index = all_in_one_pack(&repo, &[&evil]);
        repo.bolt(&["verify"]).ok();
        rename(&index, &evil, &good, in_front, false);
        let read = || repo.git(&["cat-file", "blob", &good]);
        let before = read();
        repo.git(&["multi-pack-index", "write"]);
        let after = read();
        assert!(before != after || !in_front, "this is what makes it dangerous");

        let pack = index.with_extension("pack");
        for args in [&["verify"][..], &["check", "--expect", &digest], &["id"], &["id", "--tree"], &["tag", "v1", "--unsigned"], &["migrate"]] {
            let said = is_refused(repo.bolt(args), &good, &[&pack, &pack]);
            // What is real is kept. The other one does not have this ID, as anyone can compute.
            assert_has(&said, &[&format!("kept no copy of {good}: the bytes stored under that ID have the ID {evil}; `git fsck` shows what is damaged\n")]);
            let copies = Evidence::of(&repo.open()).list().unwrap();
            assert!(copies.len() == 1 && copies[0].oid.to_hex() == good && fs::read(&copies[0].path).unwrap() == b"good\n", "{args:?}");
        }
        for _ in 0..2 {
            is_refused(hook(&repo, "refs/heads/x", &tip), &good, &[&pack, &pack]);
        }
        assert_eq!(repo.git(&["tag"]), "");
        // Even an older commit cannot be trusted here: any object in the pack could be a delta based on the colliding ID.
        is_refused(hook(&repo, "refs/heads/x", &first), &good, &[&pack, &pack]);
        is_refused(repo.bolt(&["check", &first]), &good, &[&pack, &pack]);
        // Rebuilding the pack index gives the impostor back its real ID, so every ID appears once again.
        fs::remove_file(repo.join(".git/objects/pack/multi-pack-index")).unwrap();
        fs::remove_file(&index).unwrap();
        repo.git(&["index-pack", pack.to_str().unwrap()]);
        repo.bolt(&["verify"]).ok();
    }
}

/// Some old programs sent the same object twice. That does no harm.
#[test]
fn the_same_object_can_be_there_twice() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let tip = repo.commit("file.txt", "good\n");
    let (good, other) = (repo.id("HEAD:file.txt"), repo.write_object("blob", b"other\n"));
    let index = all_in_one_pack(&repo, &[&other]);
    rename(&index, &other, &good, true, true);
    repo.bolt(&["verify"]).ok();
    for _ in 0..3 {
        hook(&repo, "refs/heads/x", &tip).ok();
    }
    assert!(repo.join(".git/bolt-frontier/manifest").exists(), "and it does not make the hooks slow");
}

/// Two fetches at the same time can bring one each, and Git can also have one that is loose.
#[test]
fn two_places_can_have_different_objects_with_one_id() {
    let sandbox = Sandbox::new();
    for place in ["pack", "loose", "alternate"] {
        let repo = sandbox.repo(place);
        repo.commit("file.txt", "good\n");
        let good = repo.id("HEAD:file.txt");
        let index = all_in_one_pack(&repo, &[]);
        let old = repo.id("HEAD");
        hook(&repo, "refs/heads/x", &old).ok();
        // `git cat-file` can give the size of the one and the content of the other. Nobody may wait for the rest.
        let evil = repo.write_object("blob", "evil, and much longer\n".repeat(1000).as_bytes());
        let loose = |id: &str| repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
        let other_place = match place {
            "loose" => {
                fs::create_dir_all(loose(&good).parent().unwrap()).unwrap();
                fs::rename(loose(&evil), loose(&good)).unwrap();
                loose(&good)
            }
            _ => {
                let second = pack(&repo, &[&evil, &repo.write_object("blob", b"filler\n")]);
                rename(&second, &evil, &good, true, false);
                second.with_extension("pack")
            }
        };
        let mut places = [index.with_extension("pack"), other_place.clone()];
        if place == "alternate" {
            // It is in another repository that this one borrows objects from.
            let lender = sandbox.repo("jürgens repository");
            let there = lender.join(".git/objects/pack").join(other_place.file_name().unwrap());
            fs::rename(&other_place, &there).unwrap();
            fs::rename(other_place.with_extension("idx"), there.with_extension("idx")).unwrap();
            fs::write(repo.join(".git/objects/info/alternates"), format!("{}\n", lender.join(".git/objects").display())).unwrap();
            places[1] = there;
        } else {
            places.sort();
        }
        let tip = repo.commit("more.txt", "more\n");
        let said = [repo.bolt(&["verify"]), hook(&repo, "refs/heads/x", &tip), repo.bolt(&["check", &old])].map(|said| said.fails(2));
        for said in said {
            assert_has(&said, &[TWICE, &format!("there are different objects with the ID {good} here: in ")]);
            places.iter().for_each(|place| assert_has(&said, &[&place.display().to_string().replace('\\', "/")]));
        }
    }
}

/// Then nobody knows whether they are equal. And Git could read the damaged one at any time.
#[test]
fn a_second_copy_that_cannot_be_read_is_an_error() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let first = repo.commit("other.txt", "other\n");
    repo.commit("file.txt", "good\n");
    let good = repo.id("HEAD:file.txt");
    let loose = repo.join(".git/objects").join(&good[..2]).join(&good[2..]);
    let content = fs::read(&loose).unwrap();
    all_in_one_pack(&repo, &[]);
    fs::create_dir_all(loose.parent().unwrap()).unwrap();
    fs::write(&loose, &content[..content.len() / 2]).unwrap();
    for said in [repo.bolt(&["verify"]), repo.bolt(&["check", &first]), hook(&repo, "refs/heads/x", &repo.id("HEAD"))] {
        assert_has(&said.fails(1), &[&format!("there are several objects with the ID {good} here (in "), "), and one of them cannot be read: "]);
    }
    fs::write(&loose, content).unwrap();
    repo.bolt(&["verify"]).ok();
}

/// A long history is read by several processes at once. They must not read what nobody may read.
#[test]
fn it_is_also_noticed_in_a_long_history() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let commits =
        (0..3000).map(|n| format!("commit refs/heads/main\ncommitter T <t@example.org> {} +0000\ndata 1\nx\nM 100644 :1 d{}/f\n\n", 1700000000 + n, n % 12));
    let stream: String = ["blob\nmark :1\ndata 5\ngood\n\n".to_owned()].into_iter().chain(commits).collect();
    Said::by_with_input(repo.command(git_program()).args(["fast-import", "--quiet"]), stream.as_bytes()).ok();
    let (good, evil) = (repo.id("main:d1/f"), repo.write_object("blob", "evil, and much longer\n".repeat(1000).as_bytes()));
    let loose = |id: &str| repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
    fs::create_dir_all(loose(&good).parent().unwrap()).unwrap();
    fs::rename(loose(&evil), loose(&good)).unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(2), &[TWICE, &format!("there are different objects with the ID {good} here: in ")]);
}

/// `git bolt evidence find` compares repositories with one another, and says that there is no collision. That includes
/// the objects that Git does not mention.
#[test]
fn all_objects_with_an_id_are_compared() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("file.txt", "good\n");
    let clone = sandbox.clone_of("repo", "clone");
    let (good, evil) = (repo.id("HEAD:file.txt"), repo.write_object("blob", b"evil\n"));
    let index = all_in_one_pack(&repo, &[&evil]);
    clone.bolt(&["evidence", "find", "../repo"]).ok();
    rename(&index, &evil, &good, false, false);
    for (from, other) in [(&repo, "../clone"), (&clone, "../repo")] {
        let said = from.bolt(&["evidence", "find", other]).fails(2);
        assert_has(&said, &[TWICE, &format!("there are different objects with the ID {good} here: in "), &format!("have the ID {evil}; `git fsck`")]);
    }
}

/// A tag is an object as well.
#[test]
fn a_tag_can_be_there_twice_too() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("file.txt", "good\n");
    repo.bolt(&["tag", "v1", "--unsigned"]).ok();
    let (tag, other) = (repo.id("refs/tags/v1"), repo.write_object("tag", repo.raw(&repo.id("refs/tags/v1")).replace("v1\n\n", "v2\n\n").as_bytes()));
    let index = all_in_one_pack(&repo, &[&other]);
    rename(&index, &other, &tag, true, false);
    let pack = index.with_extension("pack");
    for args in [&["verify"][..], &["verify", "tag", "v1", "--no-verify-sig"], &["check", "v1"], &["id", "--tree", "HEAD"]] {
        is_refused(repo.bolt(args), &tag, &[&pack, &pack]);
    }
}

/// Even an unreachable object with two different copies under one ID is refused: a reachable object in a pack can be
/// stored as a REF_DELTA based on it, so changing which copy Git reads changes the reachable object too.
#[test]
fn an_unreachable_colliding_object_is_refused_too() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    repo.commit("file.txt", "good\n");
    let base_a = repo.write_object("blob", &"alpha ".repeat(200).into_bytes());
    let base_b = repo.write_object("blob", &"bravo ".repeat(200).into_bytes());
    let index = all_in_one_pack(&repo, &[&base_a, &base_b]);
    rename(&index, &base_b, &base_a, true, false);
    let pack = index.with_extension("pack");
    for args in [&["verify"][..], &["check", "HEAD"], &["id", "--tree", "HEAD"]] {
        is_refused(repo.bolt(args), &base_a, &[&pack, &pack]);
    }
}

/// Covers the bypasses found by the 3-family review of `src/copies.rs`:
/// - `objects/pack/.pack` + `.idx` dotfile (Rust `Path::with_extension` turned `.idx` into `.idx.pack`)
/// - uppercase loose object filenames (`objects/AB/CDEF...`)
/// - `multi-pack-index` offset divergence or missing `.idx` for a `.pack`
/// - `FETCH_HEAD` non-empty, `index lookup`, and single-repo `evidence find` preserving exit code 2
#[test]
fn dotfile_packs_uppercase_loose_midx_and_fetch_head_cannot_bypass_detection() {
    let sandbox = Sandbox::new();

    // 1. Literal `.pack` + `.idx` dotfile pack holding two different objects under one ID.
    let dot = sandbox.repo("dot");
    dot.commit("f.txt", "good\n");
    let (good, evil) = (dot.id("HEAD:f.txt"), dot.write_object("blob", b"evil\n"));
    let index = all_in_one_pack(&dot, &[&evil]);
    rename(&index, &evil, &good, true, false);
    let dot_idx = dot.join(".git/objects/pack/.idx");
    let dot_pack = dot.join(".git/objects/pack/.pack");
    fs::rename(&index, &dot_idx).unwrap();
    fs::rename(index.with_extension("pack"), &dot_pack).unwrap();
    is_refused(dot.bolt(&["verify"]), &good, &[&dot_pack, &dot_pack]);

    // 2. Uppercase loose object alongside a packed copy (bypasses lowercase-only scanners on macOS/Windows).
    let upper = sandbox.repo("upper");
    upper.commit("f.txt", "good\n");
    let good = upper.id("HEAD:f.txt");
    all_in_one_pack(&upper, &[]);
    let evil = upper.write_object("blob", b"evil\n");
    let evil_loose = upper.join(".git/objects").join(&evil[..2]).join(&evil[2..]);
    let upper_dir = upper.join(".git/objects").join(good[..2].to_ascii_uppercase());
    fs::create_dir_all(&upper_dir).unwrap();
    let upper_file = upper_dir.join(good[2..].to_ascii_uppercase());
    fs::rename(&evil_loose, &upper_file).unwrap();
    assert_has(&upper.bolt(&["verify"]).fails(2), &[TWICE, &good]);
    // With FETCH_HEAD present, `verify` still exits 2 (not 1).
    let head = upper.id("HEAD");
    fs::write(upper.join(".git/FETCH_HEAD"), format!("{head}\t\tbranch 'main' of origin\n")).unwrap();
    assert_has(&upper.bolt(&["verify"]).fails(2), &[TWICE, &good]);
    // Single-repo `evidence find` also exits 2.
    assert_has(&upper.bolt(&["evidence", "find"]).fails(2), &[TWICE, &good]);

    // 3. `multi-pack-index` honest flat (+ incremental on Git 2.54+) pass; forged offset divergence and pack without `.idx` fail.
    let midx = sandbox.repo("midx");
    midx.commit("a.txt", "one\n");
    midx.git(&["repack", "-adq", "--write-midx"]);
    midx.bolt(&["verify"]).ok();
    if runs_configured_hooks() {
        midx.commit("b.txt", "two\n");
        midx.git(&["repack", "-dq"]);
        midx.git(&["multi-pack-index", "write", "--incremental"]);
        midx.bolt(&["verify"]).ok();
        fs::remove_dir_all(midx.join(".git/objects/pack/multi-pack-index.d")).unwrap();
        midx.git(&["repack", "-adq", "--write-midx"]);
    }
    // Corrupt an offset in the flat `multi-pack-index` so it disagrees with the `.idx` file.
    let midx_path = midx.join(".git/objects/pack/multi-pack-index");
    let mut raw = fs::read(&midx_path).unwrap();
    // OOFF is the last chunk before the trailing 20-byte checksum; flip a byte in its offset.
    let at = raw.len() - 24;
    raw[at] ^= 0x01;
    fs::remove_file(&midx_path).unwrap();
    fs::write(&midx_path, raw).unwrap();
    assert_has(&midx.bolt(&["verify"]).fails(1), &["disagrees with"]);
    // Pack without a `.idx` file fails closed.
    fs::remove_file(&midx_path).unwrap();
    fs::write(midx.join(".git/objects/pack/orphan.pack"), b"PACK").unwrap();
    assert_has(&midx.bolt(&["verify"]).fails(1), &["has no .idx file"]);
}

/// Build a minimal syntactically valid MIDX v1 layer with an empty OIDF (0 objects)
/// and caller-supplied `num_packs` header count.
fn minimal_midx_v1(num_packs: u32, pnam: Option<&[u8]>) -> Vec<u8> {
    let mut chunks: Vec<([u8; 4], Vec<u8>)> = Vec::new();
    if let Some(p) = pnam {
        chunks.push((*b"PNAM", p.to_vec()));
    }
    chunks.push((*b"OIDF", vec![0u8; 1024]));
    let mut out = Vec::new();
    out.extend_from_slice(b"MIDX");
    out.push(1);
    out.push(1); // SHA-1
    out.push(chunks.len() as u8);
    out.push(0);
    out.extend_from_slice(&num_packs.to_be_bytes());
    let mut off = (12 + (chunks.len() + 1) * 12) as u64;
    for (id, data) in &chunks {
        out.extend_from_slice(id);
        out.extend_from_slice(&off.to_be_bytes());
        off += data.len() as u64;
    }
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&off.to_be_bytes());
    for (_, data) in &chunks {
        out.extend_from_slice(data);
    }
    out.extend_from_slice(&[0u8; 20]);
    out
}

/// Crafted `multi-pack-index` headers with `num_packs = u32::MAX` must return a clean error
/// (exit 1) without OOM-aborting, and `multi-pack-index-chain` must reject path traversal and
/// non-hex entries before opening any layer file.
#[test]
fn crafted_midx_huge_pack_count_and_chain_traversal_fail_closed() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("midx-crafted");
    repo.commit("a.txt", "hello\n");
    let pack_dir = repo.join(".git/objects/pack");
    fs::create_dir_all(&pack_dir).unwrap();

    // 1. Forged `num_packs = u32::MAX` (missing PNAM and tiny PNAM) fails cleanly with exit 1.
    let midx_path = pack_dir.join("multi-pack-index");
    for (pnam, want) in [(None, "missing PNAM chunk"), (Some(&b"a\0"[..]), "truncated PNAM chunk")] {
        fs::write(&midx_path, minimal_midx_v1(u32::MAX, pnam)).unwrap();
        assert_has(&repo.bolt(&["verify"]).fails(1), &[want]);
    }
    fs::remove_file(&midx_path).unwrap();

    // 2. Crafted `multi-pack-index-chain` attempting `..` traversal to a valid empty MIDX outside
    //    `multi-pack-index.d/` is rejected before reading the target file.
    let chain_dir = pack_dir.join("multi-pack-index.d");
    fs::create_dir_all(chain_dir.join("multi-pack-index-..")).unwrap();
    fs::write(pack_dir.join("escaped.midx"), minimal_midx_v1(0, None)).unwrap();
    fs::write(chain_dir.join("multi-pack-index-chain"), "../..//../escaped\n").unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(1), &["invalid multi-pack-index-chain entry"]);

    // Non-canonical hex (short, uppercase, wrong hash width for SHA-1) also fails closed.
    for bad in ["deadbeef", &"A".repeat(40), &"0".repeat(64)] {
        fs::write(chain_dir.join("multi-pack-index-chain"), format!("{bad}\n")).unwrap();
        assert_has(&repo.bolt(&["verify"]).fails(1), &["invalid multi-pack-index-chain entry"]);
    }
}

/// Poisoned `OIDF` fanout buckets (still monotonic, with sorted `OIDL` and matching `.idx` offsets)
/// and malformed `multi-pack-index-chain` files (blank lines, CRLF, duplicate layers, or mismatched
/// layer trailer checksums) must fail closed during `verify_midx`.
#[test]
fn poisoned_midx_oidf_fanout_and_chain_anomalies_fail_closed() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("midx-oidf");
    repo.commit("a.txt", "hello\n");
    // Add an extra blob so we can shift an OIDF bucket boundary without necessarily breaking HEAD lookup first.
    let extra = repo.write_object("blob", b"extra unreachable blob\n");
    all_in_one_pack(&repo, &[&extra]);
    repo.git(&["multi-pack-index", "write"]);
    repo.bolt(&["verify"]).ok();

    let midx_path = repo.join(".git/objects/pack/multi-pack-index");
    let mut raw = fs::read(&midx_path).unwrap();
    let nchunks = usize::from(raw[6]);
    let mut oidf_range = None;
    for i in 0..nchunks {
        let at = 12 + i * 12;
        let id = &raw[at..at + 4];
        let start = u64::from_be_bytes(raw[at + 4..at + 12].try_into().unwrap()) as usize;
        let end = u64::from_be_bytes(raw[at + 16..at + 24].try_into().unwrap()) as usize;
        if id == b"OIDF" {
            oidf_range = Some((start, end));
        }
    }
    let (oidf_s, oidf_e) = oidf_range.expect("OIDF chunk present");
    let total = u32::from_be_bytes(raw[oidf_e - 4..oidf_e].try_into().unwrap());
    assert!(total >= 2);
    // Keep OIDF monotonic with the exact same total, but move the first non-zero bucket one slot
    // earlier so its boundary OID has the wrong leading byte.
    let first_nonzero = (0..256).find(|&b| u32::from_be_bytes(raw[oidf_s + b * 4..oidf_s + b * 4 + 4].try_into().unwrap()) > 0).unwrap();
    if first_nonzero > 0 {
        let c = u32::from_be_bytes(raw[oidf_s + first_nonzero * 4..oidf_s + first_nonzero * 4 + 4].try_into().unwrap());
        raw[oidf_s + (first_nonzero - 1) * 4..oidf_s + first_nonzero * 4].copy_from_slice(&c.to_be_bytes());
    } else {
        raw[oidf_s..oidf_s + 4].copy_from_slice(&0u32.to_be_bytes());
    }
    fs::remove_file(&midx_path).unwrap();
    fs::write(&midx_path, &raw).unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(1), &["OIDF fanout disagrees with OIDL"]);
    fs::remove_file(&midx_path).unwrap();

    // Incremental chain anomalies: blank lines, CRLF, mismatched trailer, duplicate layer hashes.
    let chain_dir = repo.join(".git/objects/pack/multi-pack-index.d");
    fs::create_dir_all(&chain_dir).unwrap();
    let h = "ab".repeat(20);
    let mut layer = minimal_midx_v1(0, None);
    let len = layer.len();
    layer[len - 20..].fill(0xcd);
    fs::write(chain_dir.join(format!("multi-pack-index-{h}.midx")), &layer).unwrap();
    fs::write(chain_dir.join("multi-pack-index-chain"), format!("{h}\n")).unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(1), &["multi-pack-index trailer does not match chain entry"]);

    layer[len - 20..].fill(0xab);
    fs::write(chain_dir.join(format!("multi-pack-index-{h}.midx")), &layer).unwrap();
    for (bad_chain, want) in [
        (format!("{h}\n\n"), "invalid multi-pack-index-chain entry"),
        (format!("{h}\r\n"), "invalid multi-pack-index-chain entry"),
        (format!("{h}\n{h}\n"), "duplicate multi-pack-index-chain entry"),
    ] {
        fs::write(chain_dir.join("multi-pack-index-chain"), bad_chain).unwrap();
        assert_has(&repo.bolt(&["verify"]).fails(1), &[want]);
    }
}

/// On case-sensitive filesystems, placing a benign uppercase decoy loose object (`objects/AB/cdef...`)
/// alongside a colliding canonical lowercase loose object (`objects/ab/cdef...`) must not shadow the
/// canonical copy or blind duplicate-object detection.
#[test]
fn decoy_uppercase_loose_object_cannot_shadow_canonical_loose_collision() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("decoy-shadow");
    let probe = repo.join(".git/case-probe");
    fs::create_dir_all(&probe).unwrap();
    fs::write(probe.join("a"), b"lower").unwrap();
    let case_insensitive = probe.join("A").exists();
    let _ = fs::remove_dir_all(&probe);
    if case_insensitive {
        // Case-insensitive filesystem cannot hold both `ab/...` and `AB/...` simultaneously;
        // the pure unit test in `src/copies.rs` covers `Store::LooseFile` on every OS.
        return;
    }

    repo.commit("f.txt", "good\n");
    let good = repo.id("HEAD:f.txt");
    let good_loose = repo.join(".git/objects").join(&good[..2]).join(&good[2..]);
    let good_bytes = fs::read(&good_loose).unwrap();
    let evil = repo.write_object("blob", b"evil\n");
    let evil_loose = repo.join(".git/objects").join(&evil[..2]).join(&evil[2..]);
    let evil_bytes = fs::read(&evil_loose).unwrap();
    let _ = fs::remove_file(&evil_loose);
    all_in_one_pack(&repo, &[]);

    // Place evil at canonical lowercase path and a benign decoy at an uppercase path for the same OID.
    let upper_dir = repo.join(".git/objects").join(good[..2].to_ascii_uppercase());
    let upper_file = upper_dir.join(good[2..].to_ascii_uppercase());
    fs::create_dir_all(good_loose.parent().unwrap()).unwrap();
    fs::create_dir_all(&upper_dir).unwrap();
    fs::write(&good_loose, &evil_bytes).unwrap();
    fs::write(&upper_file, &good_bytes).unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(2), &[TWICE, &good]);

    // Even without any pack (only canonical lowercase vs uppercase loose copy), differing bytes fail exit 2.
    let pack_dir = repo.join(".git/objects/pack");
    for entry in fs::read_dir(&pack_dir).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    assert!(fs::read_dir(&pack_dir).unwrap().next().is_none(), "objects/pack must be empty before loose-only check");
    fs::write(&good_loose, &good_bytes).unwrap();
    fs::write(&upper_file, &evil_bytes).unwrap();
    assert_has(&repo.bolt(&["verify"]).fails(2), &[TWICE, &good]);
}
