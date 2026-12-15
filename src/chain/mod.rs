//! Commit-chain BLAKE3 computation, header parsing, stamping, and verification.
//!
//! Organized into five focused submodules while preserving the exact `git-bolt` 1.x public API:
//! - `cache`: per-operation `MemoCache` and optional `DiskCache` (`DigestCache`)
//! - `parse`: `bolt-*` header parsing, commit classification, and `ChainError`
//! - `hash`: canonical blob, tree, gitlink, and commit digest computation
//! - `verify`: chain inspection, `VerifySession`, and submodule verification
//! - `stamp`: writing `bolt-*` headers onto commits

mod cache;
mod hash;
mod parse;
mod stamp;
mod verify;

use crate::cache::PackDeps;
use crate::canonical::B3Digest;
use crate::git::{GitOid, Oid};
use std::collections::{BTreeMap, HashMap};

pub use cache::DigestCache;
pub(crate) use hash::peel_target_oid;
pub use hash::{
    compute_commit_digest, compute_commit_digest_oid, compute_commit_tree_digest_oid, compute_tree_digest, compute_tree_digest_oid, hash_blob_streaming,
    hash_blob_streaming_oid, peel_to_commit, peel_to_commit_oid, resolve_local_gitlinks, resolve_local_gitlinks_oid,
};
pub use parse::{ChainError, ChainErrorKind, CommitClass, CommitClassOid, ParsedCommit, ParsedCommitOid, parse_commit, parse_commit_oid};
pub(crate) use stamp::{StampOutcome, stamp_commit_in_cache, stamp_parsed_commit_in_cache};
pub use stamp::{
    add_blake3_headers_to_commit, add_blake3_headers_to_commit_oid, add_blake3_headers_to_commit_oid_typed, insert_bolt_headers, insert_bolt_headers_oid,
};
pub use verify::{
    AncestryCoverage, AncestryCoverageOid, CommitmentStatus, SubmoduleCoverage, VerifyReport, VerifyReportOid, VerifySession, inspect_commit_chain,
    inspect_commit_chain_in_session, inspect_commit_chain_in_session_oid, inspect_commit_chain_oid, verify_checked_out_submodules,
    verify_checked_out_submodules_oid_with_options, verify_checked_out_submodules_with_options, verify_commit_chain, verify_commit_chain_in_session,
    verify_commit_chain_in_session_oid, verify_commit_chain_oid,
};

pub(super) type StagedDigests = HashMap<GitOid, (B3Digest, Option<PackDeps>)>;

pub use crate::canonical::{HEADER_GITLINK_PREFIX, HEADER_PARENT_PREFIX, HEADER_TREE_PREFIX};

/// Map from legacy SHA-1 submodule commit OID -> verified canonical BLAKE3 commit digest.
pub type GitlinkMap = BTreeMap<Oid, B3Digest>;

/// Format-aware map from submodule commit OID (`Sha1` or `Sha256`) -> verified canonical BLAKE3 digest.
pub type GitlinkOidMap = BTreeMap<GitOid, B3Digest>;

pub(super) fn gitlinks_to_oid_map(gl: &GitlinkMap) -> GitlinkOidMap {
    gl.iter().map(|(&k, &v)| (GitOid::Sha1(k), v)).collect()
}

pub(super) fn gitlinks_to_sha1_map(gl: &GitlinkOidMap) -> Result<GitlinkMap, String> {
    gl.iter().map(|(k, &v)| Ok((k.as_sha1()?, v))).collect()
}
