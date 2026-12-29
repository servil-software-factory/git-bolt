//! The index (`SPEC.md §6`): a list in the ref `refs/bolt/index` of the commits of a repository and their
//! digests. Anyone who can write the ref can put anything into it, so what it says is only a hint: the
//! digest of a commit that it names is always computed. A wrong hint is an error, but no sign that
//! anything was tampered with.

use crate::base32;
use crate::chain::{ChainError, ChainErrorKind, Verifier, follow_tags};
use crate::digest::{B3Digest, Digest, Format, Scope};
use crate::error::BoltError;
use crate::fsutil::TempDir;
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, NO_HOOKS, ObjKind, ObjectFormat, run_remote, scrubbed_git_cmd, tree_entry_at};
use crate::notebook::{Notebook, Record};
use crate::text::{sanitize_for_tty, say, stderr_line};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;
use std::{env, fs};

/// The ref of the index. Git does not show it among branches and tags, nor fetch it unasked.
pub const INDEX_REF: &str = "refs/bolt/index";

const VERSION: u8 = 3;
/// What the commit of an index ends in.
const MESSAGE: &str = "\n\ngit-bolt index v3 (b31)\n";
/// How many commits are looked at for one digest. Only copies of a commit with other signatures have the
/// same digest, so there are seldom more than two.
const MAX_CANDIDATES: usize = 16;
/// How many rows are read for one digest, to find those among them that name a commit which is here.
const MAX_ROWS: usize = 1024;

/// A commit and its digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct IndexRow {
    pub digest: B3Digest,
    pub oid: GitOid,
}

/// What to look for: a digest, or the first 8 or more characters of one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    text: String,
    low: B3Digest,
    high: B3Digest,
}

impl FromStr for Query {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let text = text.strip_prefix("b3:").unwrap_or(text);
        let (low, high) = if text.len() == base32::LEN {
            match Digest::from_b3(text)? {
                Digest { format: Format::B31, bytes } => (bytes, bytes),
                _ => return Err(format!("b3:{text} is a digest of git-bolt 5, and only those of this version can be looked up")),
            }
        } else {
            base32::range(text)?
        };
        Ok(Self { text: text.to_owned(), low, high })
    }
}

fn header(format: ObjectFormat, first_byte: u8) -> [u8; 8] {
    let b31 = 4;
    [b'G', b'B', b'I', b'X', VERSION, b31, format.oid_len() as u8, first_byte]
}

/// The file with the digests that begin with a certain byte.
pub fn encode_shard(format: ObjectFormat, first_byte: u8, rows: &[IndexRow]) -> Result<Vec<u8>, String> {
    if rows.is_empty() {
        return Err("it is not one for this repository, or damaged".to_owned());
    }
    let mut rows = rows.to_vec();
    rows.sort_unstable();
    rows.dedup();
    let row_len = 32 + format.oid_len();
    let total_len = 8usize.checked_add(rows.len().checked_mul(row_len).ok_or("shard size overflow")?).ok_or("shard size overflow")?;
    if total_len > MAX_METADATA_OBJECT_BYTES {
        return Err(format!("it has more than {} MiB", MAX_METADATA_OBJECT_BYTES >> 20));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header(format, first_byte));
    for row in rows {
        if row.oid.format() != format || row.digest[0] != first_byte {
            return Err("it is not one for this repository, or damaged".to_owned());
        }
        out.extend_from_slice(&row.digest);
        out.extend_from_slice(row.oid.as_bytes());
    }
    Ok(out)
}

/// The rows of such a file, in order.
pub fn decode_shard(raw: &[u8], format: ObjectFormat, first_byte: u8) -> Result<Vec<IndexRow>, String> {
    let (found, rows) = raw.split_first_chunk::<8>().ok_or("it has no header")?;
    if found.starts_with(b"GBIX") && found[4] != VERSION {
        return Err(format!("it has version {} of the format, not {VERSION}; `git bolt index update` writes it anew", found[4]));
    }
    if raw.len() > MAX_METADATA_OBJECT_BYTES {
        return Err(format!("it has more than {} MiB", MAX_METADATA_OBJECT_BYTES >> 20));
    }
    let row_len = 32 + format.oid_len();
    if *found != header(format, first_byte) || rows.is_empty() || !rows.len().is_multiple_of(row_len) {
        return Err("it is not one for this repository, or damaged".to_owned());
    }
    let row = |row: &[u8]| {
        let (digest, oid) = row.split_first_chunk().ok_or("it is cut short")?;
        Ok(IndexRow { digest: *digest, oid: GitOid::from_bytes(oid, format)? })
    };
    let rows: Vec<IndexRow> = rows.chunks_exact(row_len).map(row).collect::<Result<_, String>>()?;
    if !rows.is_sorted_by(|a, b| a < b) || rows.iter().any(|row| row.digest[0] != first_byte) {
        return Err("its rows are not in order".to_owned());
    }
    Ok(rows)
}

/// The first of the rows whose digests a query can mean.
fn matching(rows: &[IndexRow], query: &Query) -> Vec<IndexRow> {
    let start = rows.partition_point(|row| row.digest < query.low);
    rows[start..].iter().take_while(|row| row.digest <= query.high).take(MAX_ROWS).copied().collect()
}

/// The files in the directory of the index, by their names: `00` to `ff`, and nothing else.
fn shards(tree: &[u8], format: ObjectFormat) -> Result<BTreeMap<u8, GitOid>, String> {
    let (mut shards, mut at) = (BTreeMap::new(), 0);
    while let Some(entry) = tree_entry_at(tree, at, format)? {
        let name = String::from_utf8_lossy(entry.name);
        let byte = u8::from_str_radix(&name, 16).ok().filter(|byte| format!("{byte:02x}") == name && entry.mode == b"100644");
        let byte = byte.ok_or_else(|| format!("there is {:?} in its directory", sanitize_for_tty(&name)))?;
        if shards.insert(byte, entry.oid).is_some() {
            return Err(format!("{name} is there twice"));
        }
        at = entry.end;
    }
    Ok(shards)
}

/// What `git bolt index update` did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Updated {
    pub index: GitOid,
    /// Whether it is another one than before.
    pub changed: bool,
    pub commits: usize,
    /// How many branches, tags and commits have no digest, because something is wrong with them or in
    /// their history, and what that is for the first of them.
    pub left_out: usize,
    pub reason: Option<String>,
}

fn git(repo: &GitRepo, args: &[&str], input: &str) -> Result<String, BoltError> {
    let out = repo.run_output_with_input(args, input.as_bytes()).map_err(BoltError::policy)?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("git {} failed: {}", args[0], stderr_line(&out.stderr))));
    }
    String::from_utf8(out.stdout).map_err(|_| BoltError::policy(format!("the output of git {} is not text", args[0])))
}

/// Writes the index of all commits that the branches and tags lead to. It is always made as a whole, so
/// that the same commits give the same index to the byte.
///
/// A commit has no digest if something in its history is wrong. It is left out, since otherwise one such
/// commit in a repository would mean that nobody can have an index of it.
pub fn update(repo: &mut GitRepo) -> Result<Updated, BoltError> {
    if repo.has_shallow_grafts() {
        return Err(BoltError::policy("a shallow clone cannot have an index, since its commits have no digests (`git fetch --unshallow` gets the rest)"));
    }
    let (mut left_out, mut reason) = (0, None);
    let mut leave_out = |e: ChainError| {
        if !matches!(e.kind, ChainErrorKind::Mismatch | ChainErrorKind::Malformed) {
            return Err(BoltError::from(e));
        }
        left_out += 1;
        reason.get_or_insert(e.message);
        Ok(())
    };
    let format = repo.object_format;
    let mut verifier = Verifier::new(repo, false);
    let mut tips = BTreeSet::new();
    for pattern in ["refs/heads", "refs/tags"] {
        for (_, oid) in verifier.repo.refs(Some(pattern)).map_err(BoltError::policy)? {
            match follow_tags(verifier.repo, &oid, |_| ()) {
                Ok((ObjKind::Commit, commit)) => drop(tips.insert(commit)),
                Ok(_) => {}
                Err(e) => leave_out(e)?,
            }
        }
    }
    let input: String = tips.iter().map(|tip| tip.to_hex() + "\n").collect();
    let commits = git(verifier.repo, &["rev-list", "--stdin"], &input)?;
    let mut rows: BTreeMap<u8, Vec<IndexRow>> = BTreeMap::new();
    for line in commits.lines() {
        let oid = GitOid::from_hex(line, format).map_err(BoltError::policy)?;
        match verifier.digest(&oid, Scope::Commit, Format::B31) {
            Ok(digest) => rows.entry(digest[0]).or_default().push(IndexRow { digest, oid }),
            Err(e) => leave_out(e)?,
        }
    }
    drop(verifier);

    let tree = write_shards(repo, &rows)?;
    let who = "git-bolt <git-bolt@localhost> 0 +0000";
    let commit = format!("tree {}\nauthor {who}\ncommitter {who}{MESSAGE}", tree.to_hex());
    let index = repo.write_object(ObjKind::Commit, commit.as_bytes()).map_err(BoltError::policy)?;
    let before = repo.exact_ref(INDEX_REF).map_err(BoltError::policy)?;
    if before != Some(index) {
        git(repo, &["update-ref", "--no-deref", INDEX_REF, &index.to_hex(), &before.unwrap_or(format.zero_oid()).to_hex()], "")?;
    }
    Ok(Updated { index, changed: before != Some(index), commits: rows.values().map(Vec::len).sum(), left_out, reason })
}

/// Writes the files of the index and their directory into the object store.
fn write_shards(repo: &GitRepo, rows: &BTreeMap<u8, Vec<IndexRow>>) -> Result<GitOid, BoltError> {
    let dir = TempDir::create("index").map_err(BoltError::policy)?;
    let mut paths = String::new();
    for (&byte, rows) in rows {
        let path = dir.path().join(format!("{byte:02x}"));
        let shard = encode_shard(repo.object_format, byte, rows).map_err(BoltError::policy)?;
        fs::write(&path, shard).map_err(|e| BoltError::policy(format!("write {}: {e}", path.display())))?;
        paths += path.to_str().ok_or_else(|| BoltError::policy("the name of the directory for temporary files is not UTF-8"))?;
        paths += "\n";
    }
    let files = git(repo, &["hash-object", "-w", "--no-filters", "--stdin-paths"], &paths)?;
    let files: Vec<GitOid> = files.lines().map(|line| GitOid::from_hex(line, repo.object_format)).collect::<Result<_, _>>().map_err(BoltError::policy)?;
    let entry = |(byte, file): (&u8, &GitOid)| [format!("100644 {byte:02x}\0").as_bytes(), file.as_bytes()].concat();
    let tree: Vec<u8> = rows.keys().zip(&files).flat_map(entry).collect();
    repo.write_object(ObjKind::Tree, &tree).map_err(BoltError::policy)
}

/// What the index of this repository says about a digest.
fn hints(repo: &mut GitRepo, query: &Query) -> Result<Vec<IndexRow>, String> {
    if repo.exact_ref(INDEX_REF)?.is_none() {
        return Ok(Vec::new());
    }
    let mut read = |kind| Ok::<_, String>(repo.read_object(&repo.rev_parse(&format!("{INDEX_REF}^{{{kind}}}"))?)?.1);
    let (commit, tree) = (read("commit")?, read("tree")?);
    let Some(file) = shards(&tree, repo.object_format)?.remove(&query.low[0]) else { return no_rows(&commit) };
    let (_, raw) = repo.read_object(&file)?;
    decode_shard(&raw, repo.object_format, query.low[0]).map(|rows| matching(&rows, query))
}

/// There is no file with such digests in an index. If it is of an earlier version, that says nothing.
fn no_rows(index: &[u8]) -> Result<Vec<IndexRow>, String> {
    if index.ends_with(MESSAGE.as_bytes()) { Ok(Vec::new()) } else { Err("it is of another version; `git bolt index update` writes it anew".to_owned()) }
}

fn is_here(repo: &mut GitRepo, oid: &GitOid) -> bool {
    matches!(repo.object_info(oid), Ok((ObjKind::Commit, _)))
}

/// Finds the commit with a digest. The Notebook of this repository is asked first, and then the index.
pub fn lookup(repo: &mut GitRepo, query: &Query) -> Result<GitOid, BoltError> {
    let unequal = repo.unequal().map_err(BoltError::policy)?;
    if let Some((oid, copies)) = unequal.iter().find(|(_, c)| c.is_different()).or_else(|| unequal.iter().next()) {
        return Err(BoltError::from(copies.error(oid)));
    }
    let recorded = Notebook::of(repo)?.commits_between(&query.low, &query.high)?;
    let mut found: Vec<(IndexRow, bool)> = recorded.iter().map(|Record { oid, digest, .. }| (IndexRow { digest: *digest, oid: *oid }, true)).collect();
    let unusable = match hints(repo, query) {
        Ok(rows) => {
            found.extend(rows.into_iter().map(|row| (row, false)));
            None
        }
        Err(why) => Some(format!("{INDEX_REF} cannot be used: {why}")),
    };
    let is_named = !found.is_empty();
    found.retain(|(row, _)| is_here(repo, &row.oid));
    // Check one candidate per distinct digest first so many copies of one commit cannot hide another under a prefix.
    let mut seen_digests = BTreeSet::new();
    let (mut ordered, mut rest): (Vec<_>, Vec<_>) = found.into_iter().partition(|(row, _)| seen_digests.insert(row.digest));
    ordered.append(&mut rest);
    ordered.truncate(MAX_CANDIDATES);

    let mut verifier = Verifier::new(repo, true);
    let mut right: Option<IndexRow> = None;
    let mut errors: Vec<BoltError> = Vec::new();
    for (row, recorded) in ordered {
        if !recorded && right.is_some_and(|right| right.digest == row.digest) {
            continue;
        }
        match (check(&mut verifier, &row, recorded), right) {
            (Ok(()), None) => right = Some(row),
            (Ok(()), Some(right)) if right.digest == row.digest => {}
            (Ok(()), Some(right)) => {
                let (one, other) = (Digest::new(right.digest), Digest::new(row.digest));
                errors.push(BoltError::policy(format!("there are {one} and {other}, so more characters are needed than {}", query.text)));
                return Err(BoltError::all(errors).unwrap_err());
            }
            (Err(e), _) => errors.push(e),
        }
    }
    if errors.iter().any(|e| e.exit_code() != 1) {
        return Err(BoltError::all(errors).unwrap_err());
    }
    if let (Some(_), Some(why)) = (right, &unusable) {
        say(&format!("warning: {why}"));
    }
    right.map(|row| row.oid).ok_or_else(|| {
        if !errors.is_empty() {
            return BoltError::all(errors).unwrap_err();
        }
        let nothing = if is_named { "a commit that is not in this repository has it" } else { "neither the Notebook nor the index has it" };
        BoltError::policy(format!("there is no commit b3:{} here: {}", query.text, unusable.as_deref().unwrap_or(nothing)))
    })
}

/// Whether a commit has the digest that the Notebook or an index gives for it.
fn check(verifier: &mut Verifier<'_>, row: &IndexRow, recorded: bool) -> Result<(), BoltError> {
    let digest = verifier.digest(&row.oid, Scope::Commit, Format::B31)?;
    if digest == row.digest {
        return Ok(());
    }
    let (id, is, stated) = (row.oid.to_hex(), Digest::new(digest), Digest::new(row.digest));
    Err(match recorded {
        true => BoltError::notebook_record(format!("commit {id}: the Notebook recorded {stated}, these bytes have {is}")).about([row.oid]),
        false => BoltError::policy(format!("the index is wrong: commit {id} has {is}, not {stated}")),
    })
}

/// Another repository, as Git can fetch from it.
struct Remote {
    url: String,
    /// The directory from which a relative path in `url` leads there.
    dir: PathBuf,
}

impl Remote {
    fn find(repo: &GitRepo, name_or_url: &str) -> Result<Self, String> {
        let configured = repo.run_output(["remote", "get-url", "--", name_or_url])?;
        if !configured.status.success() {
            return Ok(Self { url: name_or_url.to_owned(), dir: env::current_dir().map_err(|e| format!("the current directory: {e}"))? });
        }
        let url = String::from_utf8_lossy(&configured.stdout).trim_end_matches(['\r', '\n']).to_owned();
        Ok(Self { url, dir: repo.work_tree().unwrap_or_else(|| repo.git_dir.clone()) })
    }

    fn run(&self, mut git: Command, args: &[&str], limit: usize) -> Result<Vec<u8>, String> {
        git.current_dir(&self.dir).env("GIT_BOLT_SKIP_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0").args(NO_HOOKS).args(args);
        run_remote(git, limit as u64).map_err(|why| format!("git {} failed: {why}", args[0]))
    }

    /// What the index of this repository says about a digest. It is fetched into a repository of its own,
    /// so that a part of an index does not turn the user's repository into a partial clone.
    fn hints(&self, repo: &GitRepo, query: &Query) -> Result<Vec<IndexRow>, String> {
        const SMALL: usize = 256 << 10;
        let (format, scratch) = (repo.object_format, TempDir::create("index-fetch")?);
        let run = |args: &[&str], limit| self.run(scrubbed_git_cmd(&repo.real_git, Some(scratch.path())), args, limit);
        run(&["init", "--bare", "-q", &format!("--object-format={}", format.as_str())], SMALL)?;
        run(&["config", "--", "remote.origin.url", &self.url], SMALL)?;
        let refspec = format!("+{INDEX_REF}:{INDEX_REF}");
        let fetch = |filter: &[&str]| run(&[&["fetch", "--quiet", "--depth=1", "--no-tags"], filter, &["origin", &refspec]].concat(), SMALL);
        // Without the files, if the remote can do that.
        fetch(&["--filter=blob:none"]).or_else(|_| fetch(&[]))?;
        let tree = run(&["cat-file", "tree", &format!("{INDEX_REF}^{{tree}}")], SMALL)?;
        let Some(file) = shards(&tree, format)?.remove(&query.low[0]) else { return no_rows(&run(&["cat-file", "commit", INDEX_REF], SMALL)?) };
        // Git fetches the file at this point, unless it came with the rest.
        let mut cat = scrubbed_git_cmd(&repo.real_git, Some(scratch.path()));
        cat.env("GIT_NO_LAZY_FETCH", "0");
        let raw = self.run(cat, &["cat-file", "blob", &file.to_hex()], MAX_METADATA_OBJECT_BYTES)?;
        decode_shard(&raw, format, query.low[0]).map(|rows| matching(&rows, query))
    }

    fn fetch(&self, repo: &mut GitRepo, oid: &GitOid) -> Result<(), String> {
        self.run(repo.cmd(), &["fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--", &self.url, &oid.to_hex()], 256 << 10).map(drop)
    }
}

/// Gets the commit with a digest from a remote that has an index, and verifies it. No ref leads to it then.
///
/// The index of the remote names at most a few commits for a digest. They are fetched and verified one
/// after the other, up to the first that has it. As with any `git fetch`, what was fetched for nothing
/// stays in the object store until `git gc` removes it.
pub fn fetch(repo: &mut GitRepo, name_or_url: &str, query: &Query) -> Result<GitOid, BoltError> {
    if query.text.len() != base32::LEN {
        return Err(BoltError::policy(format!("all {} characters of the digest are needed, not {}", base32::LEN, query.text.len())));
    }
    let remote = Remote::find(repo, name_or_url).map_err(BoltError::policy)?;
    let rows = remote.hints(repo, query).map_err(|why| BoltError::policy(format!("{INDEX_REF} of the remote cannot be used: {why}")))?;
    let mut candidates: Vec<(bool, IndexRow)> = rows.into_iter().map(|row| (!is_here(repo, &row.oid), row)).collect();
    candidates.sort_by_key(|(is_missing, _)| *is_missing);
    let mut errors = Vec::new();
    for (is_missing, row) in candidates.into_iter().take(MAX_CANDIDATES) {
        let fetched = if is_missing { remote.fetch(repo, &row.oid).map_err(BoltError::policy) } else { Ok(()) };
        match fetched.and_then(|()| check(&mut Verifier::new(repo, false), &row, false)) {
            Ok(()) if errors.iter().any(|e: &BoltError| e.exit_code() != 1) => return Err(BoltError::all(errors).unwrap_err()),
            Ok(()) => return Ok(row.oid),
            Err(e) => errors.push(e),
        }
    }
    if !errors.is_empty() {
        return Err(BoltError::all(errors).unwrap_err());
    }
    Err(BoltError::policy(format!("{INDEX_REF} of the remote has no commit b3:{}", query.text)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(digest: [u8; 3], id: u8, format: ObjectFormat) -> IndexRow {
        let mut bytes = [0; 32];
        bytes[..3].copy_from_slice(&digest);
        IndexRow { digest: bytes, oid: GitOid::from_bytes(&[id; 32][..format.oid_len()], format).unwrap() }
    }

    #[test]
    fn a_shard_is_read_as_it_is_written_and_every_other_is_refused() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let rows = [row([0xab, 1, 2], 1, format), row([0xab, 1, 2], 2, format), row([0xab, 9, 0], 0, format)];
            let good = encode_shard(format, 0xab, &[rows[2], rows[0], rows[1], rows[0]]).unwrap();
            let len = 32 + format.oid_len();
            assert_eq!(good[..8], [b'G', b'B', b'I', b'X', 3, 4, format.oid_len() as u8, 0xab]);
            assert_eq!((&good[8..40], &good[40..8 + len], good.len()), (&rows[0].digest[..], rows[0].oid.as_bytes(), 8 + 3 * len));
            assert_eq!(decode_shard(&good, format, 0xab).unwrap(), rows);

            let mut wrong = vec![good[..8].to_vec(), good[..good.len() - 1].to_vec(), good[..7].to_vec()];
            for (at, value) in [(0, b'X'), (4, 2), (5, 3), (6, 0), (7, 0xac), (8, 0xac)] {
                let mut bad = good.clone();
                bad[at] = value;
                wrong.push(bad);
            }
            // Two rows in the wrong order, and one twice.
            wrong.push([&good[..8], &good[8 + len..8 + 2 * len], &good[8..8 + len]].concat());
            wrong.push([&good[..8 + len], &good[8..8 + len]].concat());
            wrong.push(b"this is no index".to_vec());
            for bad in wrong {
                let said = decode_shard(&bad, format, 0xab).unwrap_err();
                assert_eq!(said.contains("it has version 2 of the format"), bad.starts_with(b"GBIX\x02"), "{said}: {bad:?}");
                assert!(!said.contains("it has version 32"), "{said}");
            }
            assert!(encode_shard(format, 0xab, &[]).is_err() && encode_shard(format, 0xac, &rows).is_err());
        }
        assert!(encode_shard(ObjectFormat::Sha1, 0xab, &[row([0xab, 0, 0], 1, ObjectFormat::Sha256)]).is_err());
    }

    #[test]
    fn a_query_finds_the_rows_with_its_digest_and_not_too_many() {
        let format = ObjectFormat::Sha1;
        let many = (0..MAX_ROWS as u32 + 5).map(|n| IndexRow {
            digest: row([1, 2, 3], 0, format).digest,
            oid: GitOid::Sha1(std::array::from_fn(|i| if i < 4 { n.to_be_bytes()[i] } else { 0 })),
        });
        let rows: Vec<IndexRow> = [row([1, 2, 2], 0, format)].into_iter().chain(many).chain([row([1, 2, 4], 0, format)]).collect();
        let find = |text: &str| matching(&rows, &text.parse().unwrap());
        let text = |digest: &B3Digest| Digest::new(*digest).to_string();
        assert_eq!(find(&text(&rows[0].digest)), rows[..1]);
        assert_eq!(find(&text(&rows[1].digest)), rows[1..=MAX_ROWS]);
        assert_eq!(find(&text(&rows[1].digest)[..11]), rows[1..=MAX_ROWS]);
        assert!(find(&text(&[1; 32])).is_empty());
        for wrong in ["0123456", "b31:01234567", "0123456i", "ABCDEFGH", &base32::encode(&[1; 32], 0), &base32::encode(&[1; 32], 2)] {
            assert!(wrong.parse::<Query>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn there_are_only_shards_in_the_directory_of_an_index() {
        let entry = |mode: &str, name: &str| [format!("{mode} {name}\0").as_bytes(), &[7; 20]].concat();
        let read = |tree: &[Vec<u8>]| shards(&tree.concat(), ObjectFormat::Sha1);
        assert_eq!(read(&[entry("100644", "0a"), entry("100644", "ff")]).unwrap().into_keys().collect::<Vec<_>>(), [0x0a, 0xff]);
        for wrong in [entry("100755", "0a"), entry("40000", "0a"), entry("100644", "0A"), entry("100644", "a"), entry("100644", "+a"), entry("100644", "0a0")] {
            assert!(read(&[wrong.clone()]).is_err(), "{wrong:?}");
        }
        assert!(read(&[entry("100644", "0a"), entry("100644", "0a")]).is_err());
    }

    #[test]
    fn many_copies_of_one_commit_do_not_hide_another_under_a_prefix() {
        let dir = TempDir::create("index-prefix").unwrap();
        let git = crate::git::resolve_real_git().unwrap();
        let run = |args: &[&str]| {
            let out =
                Command::new(&git).current_dir(dir.path()).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "T"]);
        run(&["config", "user.email", "t@e"]);
        fs::write(dir.path().join("a"), "one\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "one"]);
        let base = run(&["rev-parse", "HEAD"]);
        let mut repo = GitRepo::open(Some(dir.path())).unwrap();
        let (_, raw) = repo.read_object(&GitOid::from_hex_auto(&base).unwrap()).unwrap();
        let raw = String::from_utf8(raw).unwrap();
        // Find two distinct commits whose digests share their first byte (by birthday paradox, within ~20 tries).
        let mut by_first: BTreeMap<u8, (B3Digest, String)> = BTreeMap::new();
        let ((mut base_raw, mut d_base), (mut other_oid, mut d_other)) = (0u32..)
            .find_map(|n| {
                let text = format!("{raw}{n}\n");
                let oid = repo.write_object(ObjKind::Commit, text.as_bytes()).unwrap();
                let digest = Verifier::new(&mut repo, true).digest(&oid, Scope::Commit, Format::B31).unwrap();
                if let Some((prev_digest, prev_text)) = by_first.get(&digest[0])
                    && *prev_digest != digest
                {
                    return Some(((prev_text.clone(), *prev_digest), (oid, digest)));
                }
                by_first.insert(digest[0], (digest, text));
                None
            })
            .unwrap();
        if d_base > d_other {
            let (_, raw_other) = repo.read_object(&other_oid).unwrap();
            let base_oid = repo.write_object(ObjKind::Commit, base_raw.as_bytes()).unwrap();
            base_raw = String::from_utf8(raw_other).unwrap();
            other_oid = base_oid;
            std::mem::swap(&mut d_base, &mut d_other);
        }
        // Put 20 copies of `d_base` + 1 `d_other` into `refs/bolt/index`: `encode_shard` sorts by digest,
        // so all 20 copies of `d_base` strictly precede `d_other` in `found`.
        let mut rows = Vec::new();
        for n in 0..20 {
            let signed = base_raw.replace("\n\n", &format!("\ngpgsig -----BEGIN SSH SIGNATURE-----\n {n}\n -----END SSH SIGNATURE-----\n\n"));
            let oid = repo.write_object(ObjKind::Commit, signed.as_bytes()).unwrap();
            rows.push(IndexRow { digest: d_base, oid });
        }
        rows.push(IndexRow { digest: d_other, oid: other_oid });
        let shard = encode_shard(repo.object_format, d_base[0], &rows).unwrap();
        let blob = repo.write_object(ObjKind::Blob, &shard).unwrap();
        let tree = repo.write_object(ObjKind::Tree, &[format!("100644 {:02x}\0", d_base[0]).as_bytes(), blob.as_bytes()].concat()).unwrap();
        let commit = run(&["commit-tree", &tree.to_hex(), "-m", "index\n\ngit-bolt index v3 (b31)\n"]);
        run(&["update-ref", INDEX_REF, &commit]);
        let (mut low, mut high) = ([0; 32], [0xff; 32]);
        low[0] = d_base[0];
        high[0] = d_base[0];
        let wide = Query { text: "00000000".to_owned(), low, high };
        let err = lookup(&mut repo, &wide).unwrap_err();
        assert!(err.message().contains("more characters are needed"), "{}", err.message());
    }
}
