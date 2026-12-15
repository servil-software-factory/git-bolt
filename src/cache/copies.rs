//! `git index-pack --fix-thin` can add another copy of a local delta base
//! to a fetched pack. Equal names are not enough to seal such a store. Ask
//! Git to decode each copy in isolation and require equal type and raw bytes.
//! Different compression is fine. Unavailable isolation or any disagreement
//! means no checkpoint. No paths in the user's object database are changed.

use crate::git::{GitOid, GitRepo, ObjKind, TempDirGuard};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const MAX_VIEWS: usize = 16;
const MAX_PAIRS: usize = 4096;
const MAX_BYTES: u64 = 64 << 20;

#[derive(Default)]
pub(super) struct Copies {
    packs: BTreeMap<GitOid, BTreeSet<GitOid>>,
    pairs: usize,
}

impl Copies {
    pub(super) fn add(&mut self, a: GitOid, b: GitOid, oid: GitOid) -> bool {
        self.pairs += 1;
        self.packs.entry(a).or_default().insert(oid);
        self.packs.entry(b).or_default().insert(oid);
        self.pairs <= MAX_PAIRS && self.packs.len() <= MAX_VIEWS
    }

    pub(super) fn verify(self, common: &Path) -> Option<()> {
        let mut first = BTreeMap::new();
        let mut remaining = MAX_BYTES;
        for (pack, oids) in self.packs {
            let guard = TempDirGuard::create("pack-view").ok()?;
            let mut view = single_pack(guard.path(), common, pack)?;
            for oid in oids {
                let (kind, size) = view.object_info_oid(&oid).ok()?;
                remaining = remaining.checked_sub(size)?;
                // Git can synthesize its empty tree. We need an actual copy.
                if kind == ObjKind::Tree && size == 0 {
                    return None;
                }
                let raw = view.read_object_oid(&oid).ok()?;
                if raw.0 != kind || raw.1.len() as u64 != size || !agrees(&mut first, oid, raw) {
                    return None;
                }
            }
        }
        Some(())
    }
}

type Raw = (ObjKind, Vec<u8>);

fn agrees(first: &mut BTreeMap<GitOid, Raw>, oid: GitOid, raw: Raw) -> bool {
    match first.entry(oid) {
        std::collections::btree_map::Entry::Occupied(e) => *e.get() == raw,
        std::collections::btree_map::Entry::Vacant(e) => {
            e.insert(raw);
            true
        }
    }
}

// A minimal, private bare repository: no init templates, hooks, alternates,
// inherited object directories or other packs. Only these two links are
// created, to already enumerated regular files with canonical names. Avoid
// hard links: even adding one would change a source file's ctime.
fn single_pack(dir: &Path, common: &Path, pack: GitOid) -> Option<GitRepo> {
    let fmt = pack.format();
    fs::write(dir.join("HEAD"), b"ref: refs/heads/main\n").ok()?;
    fs::create_dir(dir.join("refs")).ok()?;
    fs::write(dir.join("config"), format!("[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = {}\n", fmt.as_str())).ok()?;
    let dest = dir.join("objects/pack");
    fs::create_dir_all(&dest).ok()?;
    let source = common.canonicalize().ok()?.join("objects/pack");
    for ext in ["idx", "pack"] {
        let name = format!("pack-{}.{ext}", pack.to_hex());
        link_file(&source.join(&name), &dest.join(&name)).ok()?;
    }
    let repo = GitRepo::open_with_git_dir(dir).ok()?;
    (repo.object_format == fmt && repo.common_dir.canonicalize().ok()? == dir.canonicalize().ok()?).then_some(repo)
}

#[cfg(unix)]
use std::os::unix::fs::symlink as link_file;
#[cfg(windows)]
use std::os::windows::fs::symlink_file as link_file;
#[cfg(not(any(unix, windows)))]
fn link_file(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[test]
fn duplicate_names_require_equal_kind_and_raw_bytes() {
    let mut first = BTreeMap::new();
    let oid = GitOid::Sha1([7; 20]);
    assert!(agrees(&mut first, oid, (ObjKind::Blob, vec![1, 2, 3])));
    assert!(agrees(&mut first, oid, (ObjKind::Blob, vec![1, 2, 3])));
    assert!(!agrees(&mut first, oid, (ObjKind::Blob, vec![1, 2, 4])));
    assert!(!agrees(&mut first, oid, (ObjKind::Tree, vec![1, 2, 3])));
}
