//! Private, short-lived directories for repositories and signing scratch.
use crate::hex::to_hex;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII exclusive private temporary directory removed automatically on drop.
/// Uses an unpredictable 128-bit BLAKE3-derived suffix and exclusive atomic `mkdir`
/// (`0o700` on Unix) so a pre-existing path can never claim the directory.
pub(crate) struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub(crate) fn create(label: &str) -> Result<Self, String> {
        Self::create_in(&std::env::temp_dir(), label)
    }

    pub(crate) fn create_in(base: &Path, label: &str) -> Result<Self, String> {
        let pid = std::process::id();
        for attempt in 0u64..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_nanos());
            let mut h1 = RandomState::new().build_hasher();
            h1.write_u64(seq);
            let mut h2 = RandomState::new().build_hasher();
            h2.write_u64(attempt);
            let mut seed = [0u8; 44];
            seed[0..4].copy_from_slice(&pid.to_le_bytes());
            seed[4..12].copy_from_slice(&seq.to_le_bytes());
            seed[12..28].copy_from_slice(&nanos.to_le_bytes());
            seed[28..36].copy_from_slice(&h1.finish().to_le_bytes());
            seed[36..44].copy_from_slice(&h2.finish().to_le_bytes());
            let digest = crate::canonical::hash_with_context_key("git-bolt temp dir 2026-12-14", &seed);
            let dir = base.join(format!("git-bolt-{label}-{}", to_hex(&digest[..16])));

            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create exclusive temp dir {}: {e}", dir.display())),
            }
        }
        Err("failed to create exclusive temporary directory after 32 attempts".into())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
