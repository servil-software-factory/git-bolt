//! The index is a bag of optional memo entries, not a verification engine.
//! Small transactions replace just the bounded hot set in the manifest. Bulk
//! results are immutable sorted runs. Lookups read a root-to-leaf path, not a
//! million-row hash map. Each page is bound to its parent by a BLAKE3 digest.
//! Replacing a file concurrently or dropping an old run can only cause misses.
use super::{B3Digest, GitOid, ObjectFormat, Path, Reader, hash_with_context_key, put_u32_count};
use crate::canonical::MAX_TREE_DEPTH;
use crate::notebook::atomic_write_new_file;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};

const CONTEXT: &str = "git-bolt frontier page v1";
const FANOUT: usize = 128;
const PAGE_LIMIT: usize = 1 + FANOUT * (32 + 1 + 32 + 2 + 8);
const MAX_RECORDS: usize = 3_000_000;
const MAX_BYTES: u64 = 256 << 20;
const HOT: usize = 256;
const RUNS: usize = 4;
const MAX_LEVEL: u8 = 3; // 128^4 records

/// A checkpoint for an ordinary commit never attests to a `bolt-tree` header.
/// No overlay trees, shallow or partially covered commits are put here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fact {
    Plain(B3Digest, usize),
    Carrying(B3Digest, usize),
    Tree(B3Digest, usize, usize), // digest, height, legacy gitlink count
    Blob(B3Digest),
}

impl Fact {
    fn encode(self, out: &mut Vec<u8>) {
        let (tag, digest, height, links) = match self {
            Self::Plain(d, n) => (1, d, 0, n),
            Self::Carrying(d, n) => (2, d, 0, n),
            Self::Tree(d, h, n) => (3, d, h, n),
            Self::Blob(d) => (4, d, 0, 0),
        };
        out.push(tag);
        out.extend_from_slice(&digest);
        out.extend_from_slice(&(height as u16).to_le_bytes()); // MAX_TREE_DEPTH = 4096
        out.extend_from_slice(&(links as u64).to_le_bytes());
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let tag = r.arr::<1>()?[0];
        let dig = r.arr()?;
        let height = usize::from(r.u16()?);
        let links = usize::try_from(r.u64()?).ok()?;
        match (tag, height, links) {
            (1, 0, n) => Some(Self::Plain(dig, n)),
            (2, 0, n) => Some(Self::Carrying(dig, n)),
            (3, 1..=MAX_TREE_DEPTH, n) => Some(Self::Tree(dig, height, n)),
            (4, 0, 0) => Some(Self::Blob(dig)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Page {
    offset: u32,
    len: u16,
    checksum: B3Digest,
}

impl Page {
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.checksum);
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        let page = Self { offset: r.u32()?, len: r.u16()?, checksum: r.arr()? };
        (usize::from(page.len) <= PAGE_LIMIT && u64::from(page.offset) + u64::from(page.len) <= MAX_BYTES).then_some(page)
    }
}

enum Block {
    Leaf(Vec<(GitOid, Fact)>),
    Branch(Vec<(GitOid, Page)>),
}

fn rows<T>(r: &mut Reader<'_>, fmt: ObjectFormat, decode: impl Fn(&mut Reader<'_>) -> Option<T>) -> Option<Vec<(GitOid, T)>> {
    let mut result = Vec::new();
    while !r.is_eof() && result.len() < FANOUT {
        result.push((r.oid(fmt)?, decode(r)?));
    }
    (r.is_eof() && !result.is_empty() && result.is_sorted_by(|a, b| a.0 < b.0)).then_some(result)
}

struct Run {
    slot: u8,
    count: usize,
    root: Page,
    file: Option<File>,
    loaded: HashMap<Page, Block>,
}

impl Run {
    // Distinguish a valid negative lookup from a broken run. Stop consulting
    // the latter immediately instead of retrying a bad page for every object.
    fn lookup(&mut self, common: &Path, oid: &GitOid) -> Option<Option<Fact>> {
        let mut page = self.root;
        for _ in 0..=MAX_LEVEL {
            if !self.loaded.contains_key(&page) {
                if self.file.is_none() {
                    let path = common.join("bolt-frontier").join(format!("pages-{}", self.slot));
                    let meta = fs::symlink_metadata(&path).ok()?;
                    if !meta.file_type().is_file() || meta.len() > MAX_BYTES {
                        return None;
                    }
                    self.file = Some(File::open(path).ok()?);
                }
                let file = self.file.as_mut()?;
                file.seek(SeekFrom::Start(page.offset.into())).ok()?;
                let mut bytes = vec![0; page.len.into()];
                file.read_exact(&mut bytes).ok()?;
                if hash_with_context_key(CONTEXT, &bytes) != page.checksum {
                    return None;
                }
                let mut r = Reader::new(&bytes);
                let block = match r.arr::<1>()?[0] {
                    0 => Block::Leaf(rows(&mut r, oid.format(), Fact::decode)?),
                    1..=MAX_LEVEL => Block::Branch(rows(&mut r, oid.format(), Page::decode)?),
                    _ => return None,
                };
                if self.loaded.len() >= 256 {
                    self.loaded.clear();
                }
                self.loaded.insert(page, block);
            }
            match self.loaded.get(&page)? {
                Block::Leaf(v) => return Some(v.binary_search_by_key(oid, |row| row.0).ok().map(|i| v[i].1)),
                Block::Branch(v) => {
                    let Some(row) = v.get(v.partition_point(|row| row.0 < *oid)) else {
                        return Some(None);
                    };
                    page = row.1;
                }
            }
        }
        None
    }

    fn write(dir: &Path, slot: u8, facts: &[(GitOid, Fact)]) -> Option<Self> {
        let mut top = None;
        atomic_write_new_file(&dir.join(format!("pages-{slot}")), false, |out| {
            let mut offset = 0u32;
            let mut write = |bytes: &[u8]| {
                let p = Page { offset, len: bytes.len() as u16, checksum: hash_with_context_key(CONTEXT, bytes) };
                out.write_all(bytes).map_err(|e| e.to_string())?;
                offset += u32::from(p.len);
                Ok::<_, String>(p)
            };
            let mut level = Vec::new();
            let mut page = Vec::with_capacity(PAGE_LIMIT);
            for chunk in facts.chunks(FANOUT) {
                page.clear();
                page.push(0);
                for (oid, fact) in chunk {
                    page.extend_from_slice(oid.as_bytes());
                    fact.encode(&mut page);
                }
                level.push((chunk.last().unwrap().0, write(&page)?));
            }
            for height in 1..=MAX_LEVEL {
                if level.len() <= 1 {
                    break;
                }
                let mut parents = Vec::new();
                for chunk in level.chunks(FANOUT) {
                    page.clear();
                    page.push(height);
                    for (oid, child) in chunk {
                        page.extend_from_slice(oid.as_bytes());
                        child.encode(&mut page);
                    }
                    parents.push((chunk.last().unwrap().0, write(&page)?));
                }
                level = parents;
            }
            if level.len() != 1 || u64::from(offset) > MAX_BYTES {
                return Err("frontier index too large".into());
            }
            top = Some(level[0].1);
            Ok(())
        })
        .ok()?;
        Some(Self { slot, count: facts.len(), root: top?, file: None, loaded: HashMap::new() })
    }
}

#[derive(Default)]
pub(super) struct Catalog {
    hot: BTreeMap<GitOid, Fact>,
    runs: Vec<Run>,
}

impl Catalog {
    pub(super) fn lookup(&mut self, common: &Path, oid: &GitOid) -> Option<Fact> {
        if let Some(fact) = self.hot.get(oid) {
            return Some(*fact);
        }
        for i in (0..self.runs.len()).rev() {
            match self.runs[i].lookup(common, oid) {
                Some(Some(fact)) => return Some(fact),
                Some(None) => {}
                None => {
                    self.runs.remove(i);
                }
            }
        }
        None
    }

    pub(super) fn extend(&mut self, dir: &Path, facts: impl Iterator<Item = (GitOid, Fact)>) -> Option<()> {
        // Eviction is harmless. Even a transaction larger than our budget
        // can leave useful commits behind for the next operation.
        let mut rows: Vec<_> = facts.take(MAX_RECORDS - self.hot.len()).collect();
        if rows.len() + self.hot.len() <= HOT {
            self.hot.extend(rows);
            return Some(());
        }
        rows.extend(std::mem::take(&mut self.hot));
        rows.sort_unstable_by_key(|&(oid, _)| oid);
        rows.dedup_by_key(|row| row.0);
        // Keep the largest (usually the clone) and rotate the other slots.
        if self.runs.len() == RUNS {
            let largest = self.runs.iter().max_by_key(|r| r.count)?.slot;
            self.runs.remove(self.runs.iter().position(|r| r.slot != largest)?);
        }
        let slot = (0..RUNS as u8).find(|&s| self.runs.iter().all(|r| r.slot != s))?;
        self.runs.push(Run::write(dir, slot, &rows)?);
        Some(())
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Option<()> {
        put_u32_count(out, self.hot.len())?;
        for (oid, fact) in &self.hot {
            out.extend_from_slice(oid.as_bytes());
            fact.encode(out);
        }
        put_u32_count(out, self.runs.len())?;
        for run in &self.runs {
            out.push(run.slot);
            put_u32_count(out, run.count)?;
            run.root.encode(out);
        }
        Some(())
    }

    pub(super) fn decode(r: &mut Reader<'_>, fmt: ObjectFormat) -> Option<Self> {
        let mut c = Self::default();
        for _ in 0..r.count(HOT)? {
            if c.hot.insert(r.oid(fmt)?, Fact::decode(r)?).is_some() {
                return None;
            }
        }
        for _ in 0..r.count(RUNS)? {
            let slot = r.arr::<1>()?[0];
            if usize::from(slot) >= RUNS || c.runs.iter().any(|run| run.slot == slot) {
                return None;
            }
            c.runs.push(Run { slot, count: r.count(MAX_RECORDS)?, root: Page::decode(r)?, file: None, loaded: HashMap::new() });
        }
        Some(c)
    }
}
