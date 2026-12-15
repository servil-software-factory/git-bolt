//! A coverage receipt must follow the Notebook, not a pathname. Under the
//! same writer lock as the TSV merge, compare every shard's identity. Keep a
//! short trail of states connected *only* by successful append-only merges,
//! so alternating between repositories doesn't invalidate every checkpoint.
//! An old writer, an external edit, or a lost file breaks the trail. The
//! fallback checks every observation again; it never resets the Notebook.
use super::{Notebook, atomic_write_new_file, read_bounded_regular_bytes_opt};
use crate::cache::{Cutoff, FileFingerprint, Mark, witness};
use crate::canonical::{B3Digest, hash_with_context_key};
use crate::git::{GitOid, ObjKind};
use std::{fs, io::Write, path::Path};

const TRAIL: &str = ".bolt-continuity";
const LIMIT: usize = 256;
const CTX: &str = "git-bolt notebook transitions v1";

fn snapshot(path: &Path, single: bool, cutoff: Cutoff) -> Option<Mark> {
    let absolute = path.canonicalize().ok()?;
    let name = absolute.as_os_str().as_encoded_bytes();
    let mut buf = Vec::with_capacity(16384);
    buf.push(u8::from(single));
    buf.extend_from_slice(&(name.len() as u64).to_le_bytes());
    buf.extend_from_slice(name);
    let mut budget = 256u64 << 20;
    let mut bind = |file: &Path| -> Option<()> {
        match fs::symlink_metadata(file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => buf.push(0),
            Ok(m) if m.is_file() => {
                buf.push(1);
                let fp = FileFingerprint::from_metadata(&m)?;
                fp.encode(&mut buf);
                // Revalidate against the *original* cutoff, even if the
                // time has since advanced beyond a racy file's timestamp.
                if cutoff.stable(fp) {
                    buf.push(0);
                } else {
                    buf.push(1);
                    buf.extend_from_slice(&witness(file, fp, &mut budget)?);
                }
            }
            _ => return None,
        }
        Some(())
    };
    if single {
        bind(path)?;
    } else {
        for shard in 0..=255 {
            bind(&path.join(format!("{shard:02x}.tsv")))?;
        }
    }
    Some(Mark { cutoff, digest: hash_with_context_key("git-bolt notebook snapshot v1", &buf) })
}

struct Trail {
    latest: Mark,
    earlier: Vec<B3Digest>,
}

impl Trail {
    fn load(path: &Path) -> Option<Self> {
        let raw = read_bounded_regular_bytes_opt(&path.join(TRAIL), (Mark::SIZE + 32 * (LIMIT + 1)) as u64, "notebook transitions").ok()??;
        let (body, tag) = raw.split_at(raw.len().checked_sub(32)?);
        if hash_with_context_key(CTX, body).as_slice() != tag {
            return None;
        }
        let latest = Mark::decode(body.get(..Mark::SIZE)?)?;
        let (earlier, rest) = body[Mark::SIZE..].as_chunks::<32>();
        if !rest.is_empty() || snapshot(path, false, latest.cutoff)? != latest {
            return None;
        }
        Some(Self { latest, earlier: earlier.to_vec() })
    }

    fn save(&self, path: &Path) {
        let mut body = Vec::new();
        self.latest.encode(&mut body);
        for state in self.earlier.iter().rev().take(LIMIT).rev() {
            body.extend_from_slice(state);
        }
        let tag = hash_with_context_key(CTX, &body);
        let _ = atomic_write_new_file(&path.join(TRAIL), true, |f| f.write_all(&body).and_then(|()| f.write_all(&tag)).map_err(|e| e.to_string()));
    }
}

/// Even a fresh audit can add observations to a Notebook shared with
/// other repositories. It never takes a cut or needs a receipt. Maintain
/// an existing valid trail strictly as a side effect of a successful write.
pub(super) fn append(path: &Path, single: bool, merge: super::PreparedMerge) -> Result<(usize, usize, usize), String> {
    let prior = if !single && !merge.dirty.is_empty() && crate::cache::enabled() { Trail::load(path) } else { None };
    let counts = merge.save()?;
    if prior.is_some() {
        let _ = advance(path, single, prior, counts.0);
    }
    Ok(counts)
}

fn advance(path: &Path, single: bool, trail: Option<Trail>, added: usize) -> Option<Mark> {
    let cutoff = Cutoff::capture(if single { super::parent_or_dot(path) } else { path })?;
    if added == 0
        && let Some(t) = &trail
        && cutoff == t.latest.cutoff
    {
        return Some(t.latest);
    }
    let latest = snapshot(path, single, cutoff)?;
    if !single {
        let mut earlier = Vec::new();
        if let Some(mut t) = trail {
            if t.latest.digest == latest.digest {
                return Some(t.latest);
            }
            t.earlier.push(t.latest.digest);
            earlier = t.earlier;
        }
        Trail { latest, earlier }.save(path);
    }
    Some(latest)
}

pub(crate) enum HookMerge {
    Recheck,
    Accepted(Option<Mark>),
}

impl Notebook {
    pub(crate) fn merge_frontier(
        path: &Path,
        observed: &[(ObjKind, GitOid, B3Digest)],
        prior: Option<Mark>,
        store_covered: impl FnOnce() -> bool,
    ) -> Result<HookMerge, String> {
        let single = Self::is_single_file_path(path);
        let _lock = Self::write_lock(path, single)?;
        let trail = if single { None } else { Trail::load(path) };
        if let Some(mark) = prior {
            let covered = match &trail {
                Some(t) => t.latest.digest == mark.digest || t.earlier.contains(&mark.digest),
                None => snapshot(path, single, mark.cutoff) == Some(mark),
            };
            if !covered {
                return Ok(HookMerge::Recheck);
            }
        }
        let merge = if observed.is_empty() { None } else { Some(Self::prepare_merge(path, single, observed, false)?) };
        // Last check before acceptance, under the Notebook lock. Even a
        // replay racing with a new writer hasn't modified a shard yet.
        if !store_covered() {
            return Ok(HookMerge::Recheck);
        }
        let added = match merge {
            Some(m) => m.save()?.0,
            None => 0,
        };
        Ok(HookMerge::Accepted(advance(path, single, trail, added)))
    }
}
