//! `git-bolt` — transparent BLAKE3 integrity overlay for stock Git.
//!
//! Architecture (small, single-responsibility modules + `main.rs` CLI):
//! - [`hex`]: strict lowercase hex codecs and optional `+blake3-<64>` refname pin parsing.
//! - [`canonical`]: SHA-1-free, signature-free canonical byte encodings for blobs, trees, and commits.
//! - [`git`]: hardened `git` subprocess and `cat-file --batch-command` framing.
//! - `cache` (internal): pack- and loose-file-bound local digest cache (`<common_dir>/bolt-cache`) for hooks.
//! - `sign` (internal): re-signing support (`bolt.resign`) for locally created signed commits.
//! - [`chain`]: `bolt-tree` / `bolt-parent` / `bolt-gitlink` header codec and BLAKE3 chain verifier.
//! - [`hooks`]: Git 2.54+ native `[hook]` configuration, hook handlers, `check`, `fsck`, and `coverage`.

#![forbid(unsafe_code)]

pub mod anchor;
pub(crate) mod cache;
pub mod canonical;
pub mod chain;
pub mod git;
pub mod hex;
pub mod hooks;
pub mod notebook;
pub mod pins;
pub(crate) mod sign;
