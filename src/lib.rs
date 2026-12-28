//! `git-bolt` gives the commits of a Git repository a second ID, a BLAKE3 digest of their files and
//! their history, and compares it with what is stated or recorded. This library is made for the
//! program of the same name. Others can use it, but it changes with every version.
//!
//! **Contract:** Exact digest formats, canonical encoding rules, and refusal conditions are
//! specified in `SPEC.md`; threat model, caller obligations, and non-goals are in `SECURITY.md`;
//! design rationale is in `DESIGN.md`. Verification is fail-closed: mismatches reject refs or
//! return typed errors, and `git-bolt` does not validate what happened before the first digest you
//! compare against or look inside submodules.
//!
//! - [`chain`]: the digests of commits and their files, and stamps. Start with [`chain::Verifier`].
//! - [`digest`]: digests as they are stated and written
//! - [`canonical`]: what is hashed
//! - [`tag`]: tags with the digest of a commit
//! - [`refs`]: verifies what branches and tags lead to
//! - [`notebook`]: what the objects of a repository were when they were first seen
//! - [`pins`]: the actions that workflows use
//! - [`index`]: finds a commit by its digest
//! - [`hooks`]: runs all this before Git writes a ref
//! - [`evidence`]: keeps copies after an alarm, and proves a hash collision
//! - [`error`]: what kind of finding an error is
//! - [`git`]: runs Git, and reads its objects
//! - [`base32`], [`hex`], [`text`]: how things are written

pub mod base32;
mod cache;
pub mod canonical;
pub mod chain;
pub mod checkout;
mod copies;
pub mod digest;
pub mod error;
pub mod evidence;
mod fsutil;
pub mod git;
pub mod hex;
pub mod hooks;
pub mod index;
pub mod notebook;
pub mod pins;
pub mod refs;
mod sign;
pub mod tag;
pub mod text;
