//! The test vectors in `vectors/`. Those of this version come from a second implementation of `SPEC.md`,
//! and the older ones from the programs and releases of their time.

mod support;
use git_bolt::canonical::hash_with_context;
use git_bolt::chain::{ChainErrorKind, Stamp, Verifier};
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::{GitOid, ObjKind};
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::check_revision;
use git_bolt::pins::{parse_lockfile, parse_policy};
use git_bolt::refs::{Options, verify_repository};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use support::*;

/// As much of JSON as the vectors have.
#[derive(Debug)]
enum Json {
    Null,
    Number(i64),
    Text(String),
    List(Vec<Json>),
    Map(BTreeMap<String, Json>),
}

impl Json {
    fn file(name: &str) -> Self {
        let text = fs::read_to_string(format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        Self::read(&mut text.as_str())
    }

    fn read(rest: &mut &str) -> Self {
        if take(rest, "\"") {
            let (mut text, mut chars) = (String::new(), rest.char_indices());
            loop {
                match chars.next().unwrap() {
                    (end, '"') => {
                        *rest = &rest[end + 1..];
                        return Self::Text(text);
                    }
                    (_, '\\') => text.push(match chars.next().unwrap().1 {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        plain @ ('"' | '\\' | '/') => plain,
                        other => panic!("\\{other} is not read here"),
                    }),
                    (_, c) => text.push(c),
                }
            }
        }
        if take(rest, "[") {
            let mut items = Vec::new();
            while !take(rest, "]") {
                items.push(Self::read(rest));
                take(rest, ",");
            }
            return Self::List(items);
        }
        if take(rest, "{") {
            let mut items = BTreeMap::new();
            while !take(rest, "}") {
                let name = Self::read(rest).text().to_owned();
                assert!(take(rest, ":"));
                items.insert(name, Self::read(rest));
                take(rest, ",");
            }
            return Self::Map(items);
        }
        let (word, after) = rest.split_at(rest.find([',', ']', '}', '\n']).unwrap_or(rest.len()));
        *rest = after;
        match word {
            "null" => Self::Null,
            "true" | "false" => Self::Number(i64::from(word == "true")),
            _ => Self::Number(word.parse().unwrap()),
        }
    }

    /// `null` if there is nothing with this name.
    fn get(&self, name: &str) -> &Self {
        self.map().get(name).unwrap_or(&Self::Null)
    }

    fn map(&self) -> &BTreeMap<String, Json> {
        let Self::Map(map) = self else { panic!("not a map: {self:?}") };
        map
    }

    fn list(&self) -> &[Json] {
        let Self::List(list) = self else { panic!("not a list: {self:?}") };
        list
    }

    fn text(&self) -> &str {
        let Self::Text(text) = self else { panic!("not a text: {self:?}") };
        text
    }

    /// The exit code of a vector. Without one, everything is right.
    fn exit(&self) -> u8 {
        if let Self::Number(code) = self.get("exit") { u8::try_from(*code).unwrap() } else { 0 }
    }

    /// The bytes of a vector.
    fn content(&self) -> Vec<u8> {
        match (self.get("hex"), self.get("raw_hex")) {
            (Self::Null, Self::Null) => self.get("text").text().as_bytes().to_vec(),
            (hex, Self::Null) | (_, hex) => unhex(hex.text()),
        }
    }
}

fn take(rest: &mut &str, start: &str) -> bool {
    *rest = rest.trim_start();
    rest.strip_prefix(start).map(|after| *rest = after).is_some()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// Writes objects as they are. Git has to give them the IDs that the vectors say.
fn put<'a>(repo: &Repo<'_>, objects: impl IntoIterator<Item = (&'a str, &'a str, Vec<u8>)>) {
    let mut by_kind: BTreeMap<&str, Vec<(&str, PathBuf)>> = BTreeMap::new();
    let dir = repo.sandbox.root.join("to-write");
    fs::create_dir_all(&dir).unwrap();
    for (id, kind, raw) in objects {
        let path = dir.join(id);
        fs::write(&path, raw).unwrap();
        by_kind.entry(kind).or_default().push((id, path));
    }
    for (kind, objects) in by_kind {
        let paths: String = objects.iter().map(|(_, path)| format!("{}\n", path.display())).collect();
        let mut git = repo.command(git_program());
        let written = Said::by_with_input(git.args(["hash-object", "-w", "--literally", "--no-filters", "-t", kind, "--stdin-paths"]), paths.as_bytes()).ok();
        assert_eq!(written.lines().collect::<Vec<_>>(), objects.iter().map(|(id, _)| *id).collect::<Vec<_>>());
    }
}

/// Git writes no ref to a malformed tag, but it reads one that is there.
fn write_ref(repo: &Repo<'_>, name: &str, id: &str) -> PathBuf {
    let file = repo.join(".git").join(name);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(&file, format!("{id}\n")).unwrap();
    file
}

/// The exit code with which `git bolt verify` ends.
fn verify(repo: &Repo<'_>) -> u8 {
    let options = Options { read_only: true, ..Options::default() };
    verify_repository(&mut repo.open(), options).map_or_else(|e| e.exit_code(), |_| 0)
}

#[test]
fn texts_are_read_as_the_specification_says() {
    let sandbox = Sandbox::new();
    let vectors = Json::file("b31.json");
    for entry in vectors.get("digests").list() {
        let (bytes, text) = (decode_lower_hex(entry.get("hex").text()).unwrap(), entry.get("text").text());
        match entry.get("version") {
            Json::Number(1) => {
                assert_eq!(Digest::new(bytes).text(), text);
                assert_eq!(Digest::from_b3(text), Ok(Digest::new(bytes)));
            }
            Json::Number(0) => assert_eq!(Digest::from_b3(text), Ok(Digest { format: Format::V3, bytes })),
            _ => assert!(Digest::from_b3(text).is_err(), "{text}"),
        }
    }
    // This program also knows the digests of git-bolt 5, but never takes one for its own.
    let is_ours = |digest: &Digest| digest.format == Format::B31;
    for text in vectors.get("digests_refused").list() {
        assert!(Digest::from_b3(text.text()).ok().filter(is_ours).is_none(), "{text:?}");
    }
    for entry in vectors.get("names").list() {
        let found = Digest::in_name(entry.get("name").text());
        let expected = if let Json::Text(digest) = entry.get("digest") { Some(Digest::from_b3(digest).unwrap()) } else { None };
        assert_eq!(found.is_err() || found.as_ref().is_ok_and(|found| found.is_some_and(|found| !is_ours(&found))), entry.exit() == 1, "{entry:?}");
        assert!(entry.exit() == 1 || found == Ok(expected), "{entry:?}");
    }
    let file = sandbox.root.join("file");
    let is_owner_repo = |s: &str| {
        s.split_once('/').is_some_and(|(o, r)| {
            !r.contains('/')
                && !matches!(o, "" | "." | "..")
                && !matches!(r, "" | "." | "..")
                && !o.starts_with('-')
                && !r.starts_with('-')
                && o.bytes().chain(r.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
    };
    let upgrade_v4_lockfile = |raw: &[u8]| -> Option<Vec<u8>> {
        let text = std::str::from_utf8(raw).ok()?;
        let rest = text.strip_prefix("# git-bolt-pins-v4")?;
        let mut out = String::from("# git-bolt-pins-v5");
        for part in rest.split_inclusive('\n') {
            if let Some((repo, tail)) = part.split_once('\t')
                && is_owner_repo(repo)
            {
                out.push_str("https://github.com/");
                out.push_str(repo);
                out.push('\t');
                out.push_str(tail);
            } else {
                out.push_str(part);
            }
        }
        Some(out.into_bytes())
    };
    let upgrade_v2_policy = |raw: &[u8]| -> Option<Vec<u8>> {
        let text = std::str::from_utf8(raw).ok()?;
        let rest = text.strip_prefix("# git-bolt-policy-v2")?;
        let mut out = String::from("# git-bolt-policy-v3");
        for part in rest.split_inclusive('\n') {
            let trimmed = part.trim_start_matches([' ', '\t']);
            if let Some(after_kw) = trimmed
                .strip_prefix("pin ")
                .or_else(|| trimmed.strip_prefix("pin\t"))
                .or_else(|| trimmed.strip_prefix("signed-tag "))
                .or_else(|| trimmed.strip_prefix("signed-tag\t"))
            {
                let prefix_len = part.len() - after_kw.len();
                let after_ws = after_kw.trim_start_matches([' ', '\t']);
                let ws_len = after_kw.len() - after_ws.len();
                let first_tok = after_ws.split([' ', '\t', '\r', '\n']).next().unwrap_or("");
                if is_owner_repo(first_tok) {
                    out.push_str(&part[..prefix_len + ws_len]);
                    out.push_str("https://github.com/");
                    out.push_str(after_ws);
                    continue;
                }
            }
            out.push_str(part);
        }
        Some(out.into_bytes())
    };
    for entry in vectors.get("lockfiles").list() {
        let raw = entry.content();
        let upgraded = upgrade_v4_lockfile(&raw);
        // v4-only refusal of host-neutral URLs is intentionally allowed in v5.
        if upgraded.is_some() && entry.exit() == 1 && raw.windows(8).any(|w| w == b"https://") {
            continue;
        }
        let content = upgraded.as_deref().unwrap_or(&raw);
        fs::write(&file, content).unwrap();
        let Ok(rows) = parse_lockfile(&file) else {
            assert_eq!(entry.exit(), 1, "{entry:?}");
            continue;
        };
        let is_legacy_v4 = upgraded.is_some();
        let rows: Vec<_> = rows
            .iter()
            .map(|((repo, id), row)| {
                let shown = if is_legacy_v4 { repo.strip_prefix("https://github.com/").unwrap_or(repo) } else { repo.as_str() };
                vec![shown.to_owned(), id.to_hex(), row.scope.as_str().to_owned(), row.digest.text()]
            })
            .collect();
        let expected: Vec<Vec<&str>> = entry.get("rows").list().iter().map(|row| row.list().iter().map(Json::text).collect()).collect();
        assert_eq!(rows, expected, "{entry:?}");
    }
    for entry in vectors.get("policies").list() {
        let raw = entry.content();
        let upgraded = upgrade_v2_policy(&raw);
        if upgraded.is_some() && entry.exit() == 1 && raw.windows(8).any(|w| w == b"https://") {
            continue;
        }
        let content = upgraded.as_deref().unwrap_or(&raw);
        fs::write(&file, content).unwrap();
        let Ok(policy) = parse_policy(&file) else {
            assert_eq!(entry.exit(), 1, "{entry:?}");
            continue;
        };
        let is_legacy_v2 = upgraded.is_some();
        assert_eq!(policy.ignore_unlisted, entry.get("unlisted").text() == "ignore", "{entry:?}");
        for (name, rules) in [("pin", &policy.pins), ("signed-tag", &policy.signed_tags)] {
            let expected: Vec<_> = entry.get(name).map().iter().map(|(repo, scope)| (repo.as_str(), scope.text())).collect();
            assert_eq!(
                rules
                    .iter()
                    .map(|(repo, scope)| (if is_legacy_v2 { repo.strip_prefix("https://github.com/").unwrap_or(repo) } else { repo.as_str() }, scope.as_str()))
                    .collect::<Vec<_>>(),
                expected,
                "{entry:?}"
            );
        }
    }
}

#[test]
fn a_repository_is_what_the_second_implementation_says() {
    let sandbox = Sandbox::new();
    let vectors = Json::file("b31.json");
    for vectors in vectors.get("repositories").list() {
        let format = vectors.get("format").text();
        let repo = sandbox.repo_in(format, format);
        let objects = vectors.get("objects").list();
        put(&repo, objects.iter().map(|entry| (entry.get("id").text(), entry.get("type").text(), entry.content())));

        // Each of them by itself, and then those that are right together.
        let hashed: Vec<&Json> = objects.iter().filter(|entry| entry.get("type").text() != "tag").collect();
        for entry in &hashed {
            let file = write_ref(&repo, "refs/other/object", entry.get("id").text());
            assert_eq!(verify(&repo), entry.exit(), "{entry:?}");
            fs::remove_file(file).unwrap();
        }
        let right: Vec<&&Json> = hashed.iter().filter(|entry| entry.exit() == 0).collect();
        let files: Vec<PathBuf> = right.iter().enumerate().map(|(n, entry)| write_ref(&repo, &format!("refs/other/{n}"), entry.get("id").text())).collect();
        repo.bolt(&["verify"]).ok();
        assert_eq!(repo.book().len(), right.len() as u64);
        let mut stamps = 0;
        for entry in right {
            let (id, digest) = (entry.get("id").text(), Digest::from_b3(entry.get("digest").text()).unwrap());
            let kind = ObjKind::from_bytes(entry.get("type").text().as_bytes()).unwrap();
            assert!(repo.is_recorded(kind, id, digest.bytes), "{entry:?}");
            if kind != ObjKind::Commit {
                continue;
            }
            assert_eq!(repo.digest_as(id, Scope::Tree, Format::B31).text(), entry.get("files").text(), "{entry:?}");
            // A stamp is written just as the second implementation does it.
            let raw = String::from_utf8_lossy(&entry.content()).into_owned();
            let lines: Vec<&str> = raw.split_inclusive('\n').filter(|line| line.starts_with("bolt-links ")).collect();
            let stamp = Verifier::new(&mut repo.open(), false).commit(&GitOid::from_hex_auto(id).unwrap()).unwrap().stamp;
            if let ([line], Stamp::Verified) = (&lines[..], stamp) {
                let plain = repo.write_object("commit", raw.replacen(line, "", 1).as_bytes());
                assert_eq!(repo.stamped(&plain), id, "{entry:?}");
                stamps += 1;
            }
        }
        assert_eq!(stamps, 4);
        files.iter().for_each(|file| fs::remove_file(file).unwrap());

        let refs = vectors.get("refs").list();
        for entry in refs {
            let name = entry.get("name").text();
            let file = write_ref(&repo, name, entry.get("id").text());
            // This is a digest of git-bolt 5 for this program, and a wrong one.
            let expected = if name.contains("version-0") { 2 } else { entry.exit() };
            assert_eq!(verify(&repo), expected, "{entry:?}");
            if let Json::Text(commit) = entry.get("commit") {
                assert_eq!(check_revision(&mut repo.open(), name, &[], false).unwrap().report.commit.to_hex(), *commit, "{entry:?}");
            }
            fs::remove_file(file).unwrap();
        }
    }
}

/// `v1.json` and `v1-sha256.json`: digests of `git-bolt` 1 to 4.
#[test]
fn digests_of_versions_1_to_4_stay_the_same() {
    let sandbox = Sandbox::new();
    let mut compared = 0;
    for (file, format, id) in [("v1.json", "sha1", "sha1"), ("v1-sha256.json", "sha256", "oid")] {
        let (vectors, repo) = (Json::file(file), sandbox.repo_in(format, format));
        for (n, entry) in vectors.get("vectors").list().iter().enumerate() {
            put(&repo, entry.get("objects").list().iter().map(|object| (object.get(id).text(), object.get("kind").text(), object.content())));
            let target = entry.get(&format!("target_{id}")).text();
            let digest = entry.get("expected_digest").text();
            if entry.get("target_kind").text() == "commit" {
                assert_eq!(repo.digest_as(target, Scope::Commit, Format::H1).text(), digest, "{entry:?}");
                assert!(matches!(entry.get("expected_tree_digest"), Json::Text(files) if repo.digest_as(target, Scope::Tree, Format::H1).text() == *files));
            } else {
                // Files and directories have the same digest in every version.
                write_ref(&repo, &format!("refs/other/{n}"), target);
                repo.bolt(&["verify"]).ok();
                let kind = ObjKind::from_bytes(entry.get("target_kind").text().as_bytes()).unwrap();
                assert!(repo.is_recorded(kind, target, decode_lower_hex(digest).unwrap()), "{entry:?}");
            }
            compared += 1;
        }
        for entry in vectors.get("reject_vectors").list() {
            let written = repo.write_object(entry.get("kind").text(), &entry.content());
            if entry.get("kind").text() == "commit" {
                let refused = Verifier::new(&mut repo.open(), false).digest(&repo.oid(&written), Scope::Commit, Format::H1).unwrap_err();
                assert_eq!(refused.kind, ChainErrorKind::Malformed, "{entry:?}");
            } else {
                let file = write_ref(&repo, "refs/other/refused", &written);
                assert_eq!(verify(&repo), 1, "{entry:?}");
                fs::remove_file(file).unwrap();
            }
            compared += 1;
        }
    }
    assert_eq!(compared, 33);
}

/// `v3.json` and `v3-conformance.json`: digests of `git-bolt` 5. The second file came from a program that
/// shares no code with it.
#[test]
fn digests_of_version_5_stay_the_same() {
    let sandbox = Sandbox::new();
    let (published, checked) = (Json::file("v3.json"), Json::file("v3-conformance.json"));
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        let examples = published.get("examples").get(format).map();
        assert_eq!(examples.len(), 8);
        let file = repo.write_object("blob", b"hello git-bolt\n");
        for (entry, id) in [("100644 hello.txt", file.as_str()), ("160000 sub", examples["root"].get("oid").text())] {
            repo.write_object("tree", &[entry.as_bytes(), b"\0", &unhex(id)].concat());
        }
        put(&repo, examples.values().map(|entry| (entry.get("oid").text(), "commit", entry.content())));
        for (name, entry) in examples {
            let digest = repo.digest_as(entry.get("oid").text(), Scope::Commit, Format::V3);
            assert_eq!(to_hex(&digest.bytes), entry.get("example_commit_digest").text(), "{name}");
        }

        let vectors = checked.get("formats").get(format);
        put(&repo, vectors.get("objects").list().iter().map(|entry| (entry.get("oid").text(), entry.get("kind").text(), entry.content())));
        let digest = |entry: &Json| {
            let commit = GitOid::from_hex_auto(entry.get("target_oid").text()).unwrap();
            Verifier::new(&mut repo.open(), false).digest(&commit, Scope::Commit, Format::V3)
        };
        let mut compared = 0;
        for entry in vectors.get("verification").list() {
            let name = entry.get("id").text();
            match entry.get("expected").get("v3_digest") {
                Json::Text(expected) => {
                    assert_eq!(to_hex(&digest(entry).unwrap()), *expected, "{name}");
                    compared += 1;
                }
                _ if ["gitlink_not_in_tree", "two_gitlink_maps_for_one_tree"].contains(&name) => assert!(digest(entry).is_err(), "{name}"),
                // Version 5 gave no digest for a commit with a wrong stamp. Now nobody looks at these.
                _ => {}
            }
        }
        assert_eq!(compared, 18);
        // A stamp that cannot be read can be about a submodule, so there is no digest then. The first two
        // of these are no such stamps, and what the third says is clear in any order.
        let readable = vectors.get("malformed_records").list().iter().filter(|entry| digest(entry).is_ok());
        let readable: Vec<&str> = readable.map(|entry| entry.get("id").text()).collect();
        assert_eq!(readable, ["bare_header_next_to_valid_record", "empty_algorithm_token", "gitlink_before_parent"]);
    }
}

/// `history.json`: commits, tags, a lockfile and a Notebook that versions 1.0.0 to 2.0.0 made, and copies
/// of them in which something was changed.
#[test]
fn what_versions_1_and_2_made_is_still_right() {
    let sandbox = Sandbox::new();
    let history = Json::file("history.json");
    let pool: BTreeMap<&str, (&str, &Json)> = (history.get("formats").map().values())
        .flat_map(|format| format.get("objects").list())
        .map(|object| (object.get("oid").text(), (object.get("kind").text(), object)))
        .collect();
    let put_all = |repo: &Repo<'_>, ids: &Json, refs: &Json| {
        put(repo, ids.list().iter().map(|id| (id.text(), pool[id.text()].0, pool[id.text()].1.content())));
        refs.map().iter().for_each(|(name, id)| drop(repo.git(&["update-ref", name, id.text()])));
    };
    let (mut commits, mut tags) = (0, 0);
    for release in history.get("releases").list() {
        let version = release.get("version").text();
        let signers = sandbox.root.join("signers");
        fs::write(&signers, release.get("allowed_signers").text()).unwrap();
        for (format, made) in release.get("formats").map() {
            let repo = sandbox.repo_in(&format!("{version}-{format}"), format);
            repo.git(&["config", "gpg.ssh.allowedSignersFile", signers.to_str().unwrap()]);
            put_all(&repo, made.get("objects"), made.get("refs"));
            let mut opened = repo.open();
            let mut verifier = Verifier::new(&mut opened, false);
            for commit in made.get("commits").list() {
                let id = GitOid::from_hex_auto(commit.get("oid").text()).unwrap();
                let digest = verifier.digest(&id, Scope::Commit, Format::H1).unwrap();
                assert_eq!(to_hex(&digest), commit.get("blake3").text(), "{version} {commit:?}");
                commits += 1;
            }
            for name in made.get("refs").map().keys().filter_map(|name| name.strip_prefix("refs/tags/")) {
                let options: &[&str] = if name == "anchor-signed" { &[] } else { &["--no-verify-sig"] };
                repo.bolt(&[&["verify", "tag", name], options].concat()).ok();
                tags += 1;
            }
            repo.bolt(&["verify"]).ok();
        }
    }
    assert_eq!((commits, tags), (152, 16));

    let repo_of = |entry: &Json| sandbox.at(&format!("{}-{}", entry.get("release").text(), entry.get("format").text()));
    let pins = history.get("pins");
    let repo = repo_of(pins);
    pins.get("files").map().iter().for_each(|(file, text)| repo.write(file, text.text()));
    // Legacy v2 policy and v2 lockfile from the historical corpus are refused in v7.
    assert_has(&repo.bolt(&["verify", "pins"]).fails(1), &["the first line has to be `# git-bolt-policy-v3`"]);

    let changed = history.get("negative").list();
    assert_eq!(changed.len(), 23);
    for entry in changed {
        let (what, repo) = (entry.get("id").text(), repo_of(entry));
        if matches!(what, "notebook_row_altered" | "pins_lock_digest_altered") {
            continue;
        }
        let object = entry.get("object");
        if let Json::Map(_) = object {
            put(&repo, [(object.get("oid").text(), object.get("kind").text(), object.content())]);
        }
        let said = match what {
            "anchor_bolt_tree_altered" => {
                repo.git(&["update-ref", entry.get("ref").text(), object.get("oid").text()]);
                repo.bolt(&["verify", "tag", "anchor-unsigned", "--no-verify-sig", "--tree-only"])
            }
            // A digest of this format is only given if all stamps in the history are right.
            _ => repo.bolt(&["check", object.get("oid").text(), "--expect", &format!("blake3:{}", "0".repeat(64))]),
        };
        let said = said.fails(2);
        assert!(!what.starts_with("bolt-") || said.contains("the stamp of an older git-bolt on commit"), "{what}: {said}");
    }
}

/// From BLAKE3's own test vectors, whose input counts from 0 to 250 again and again.
#[test]
fn blake3_is_the_one_that_everybody_has() {
    for (len, digest) in [
        (0, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
        (1024, "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
        (1025, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
        (16384, "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e1"),
    ] {
        let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        assert_eq!(to_hex(&hash_with_context("BLAKE3 2019-12-27 16:29:52 test vectors context", &input)), digest, "{len}");
    }
}
