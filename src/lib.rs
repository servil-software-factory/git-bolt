//! `git-bolt` — transparent BLAKE3 integrity overlay for stock Git (pre-1.0 experimental).
//!
//! Architecture (six small, single-responsibility modules: five library modules + `main.rs` CLI):
//! - [`hex`]: strict lowercase hex codecs and optional `+blake3-<64>` refname pin parsing.
//! - [`canonical`]: SHA-1-free, signature-free canonical byte encodings for blobs, trees, and commits.
//! - [`git`]: hardened `git` subprocess and `cat-file --batch-command` framing.
//! - [`chain`]: `bolt-tree` / `bolt-parent` / `bolt-gitlink` header codec and BLAKE3 chain verifier.
//! - [`hooks`]: Git 2.56+ native `[hook]` configuration, hook handlers, `check`, `fsck`, and `coverage`.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod chain;
pub mod git;
pub mod hex;
pub mod hooks;
