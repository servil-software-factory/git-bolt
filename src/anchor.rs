//! Zero-mutation BLAKE3 Anchor Tags (`git bolt tag -s` / `--verify --verify-sig`).
//!
//! Creates and verifies annotated or cryptographically signed Git tags whose
//! signed payload commits to the canonical `git-bolt-blake3-v1` 256-bit BLAKE3
//! Merkle root (`Bolt-Commit: blake3:<64-hex>`) over the entire plain-commit
//! tree and ancestor history — with zero commit mutation, one signing tap, and
//! compatibility with Git 2.0+, plain SemVer tag names, GitHub UI merges,
//! Squash, Rebase-and-merge, Merge Queues, bots, and cloud coding agents.

use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty, sanitize_multiline_stderr, split_header_body};
use crate::chain::{ChainError, compute_commit_tree_digest_oid, peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjKind};
use crate::hex::{agree, decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use crate::hooks::validate_tag_prefix;

/// Signed trailer line committing to the single-commit checkout tree (`b3_tree`).
pub const BOLT_TREE_TRAILER_PREFIX: &str = "Bolt-Tree: blake3:";

/// Signed trailer line committing to the full-history commit Merkle root (`b3_commit`).
pub const BOLT_COMMIT_TRAILER_PREFIX: &str = "Bolt-Commit: blake3:";

/// Options for creating a BLAKE3 anchor tag on a plain or carrying repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorTagOptions {
    /// Invoke `git tag -s` to cryptographically sign the tag object (default `true`).
    pub sign: bool,
    /// Append `+blake3-<64-hex>` to the tag name (false keeps plain `<name>`).
    pub digest_name: bool,
    /// Optional human tag message placed above `Bolt-Tree:` / `Bolt-Commit:`.
    pub message: Option<String>,
    /// Allow tagging/verifying across a `.git/shallow` boundary (default false).
    pub allow_shallow: bool,
}

impl Default for AnchorTagOptions {
    fn default() -> Self {
        Self { sign: true, digest_name: false, message: None, allow_shallow: false }
    }
}

/// Parsed fields of an annotated/signed Git tag object (strictly before signature armor).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAnchorTag {
    pub inner_name: String,
    pub tree_digest: Option<B3Digest>,
    pub commit_digest: Option<B3Digest>,
}

/// Verified outcome of [`verify_anchor_tag_with_options`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAnchorTag {
    pub tag: String,
    pub commit_oid: GitOid,
    pub tree_digest: Option<B3Digest>,
    pub commit_digest: Option<B3Digest>,
    pub digest: B3Digest,
    pub signature_verified: bool,
    pub signer: Option<String>,
}

/// Strip any trailing PGP / SSH / X.509 armor block from a Git tag body so
/// unsigned text appended after a signature can never be treated as signed.
fn signed_tag_body(body: &[u8]) -> &[u8] {
    let mut offset = 0usize;
    while offset < body.len() {
        let rest = &body[offset..];
        if rest.starts_with(b"-----BEGIN ") {
            return &body[..offset];
        }
        match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => offset += nl + 1,
            None => break,
        }
    }
    body
}

fn parse_bolt_trailer(slot: &mut Option<B3Digest>, line: &str, key: &str, prefix: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("malformed tag object: duplicate `{key}` trailer"));
    }
    let hex = line.strip_prefix(prefix).ok_or_else(|| format!("malformed {key} trailer {line:?} (expected `{key} blake3:<64-lowercase-hex>`)"))?;
    *slot = Some(decode_lower_hex::<32>(hex).map_err(|e| format!("invalid {key} digest: {e}"))?);
    Ok(())
}

/// Parse an annotated/signed Git tag object (headers parsed byte-by-byte; body truncated
/// at `-----BEGIN `). Rejects duplicate `Bolt-Tree:` or `Bolt-Commit:` lines anywhere in
/// the signed body.
pub fn parse_anchor_tag_object(raw_tag: &[u8]) -> Result<ParsedAnchorTag, String> {
    let (header, body) = split_header_body(raw_tag);
    let mut inner_name: Option<String> = None;
    for line in header.split(|&b| b == b'\n') {
        if let Some(name_bytes) = line.strip_prefix(b"tag ") {
            if inner_name.is_some() {
                return Err("malformed tag object: duplicate `tag ` header".into());
            }
            let name = std::str::from_utf8(name_bytes).map_err(|_| "malformed tag object: `tag ` header is not valid UTF-8".to_string())?;
            if name.is_empty() {
                return Err("malformed tag object: empty `tag ` header".into());
            }
            inner_name = Some(name.to_owned());
        }
    }
    let inner_name = inner_name.ok_or_else(|| "malformed tag object: missing `tag ` header".to_string())?;

    let mut tree_digest: Option<B3Digest> = None;
    let mut commit_digest: Option<B3Digest> = None;
    if let Some(body_bytes) = body {
        let signed = signed_tag_body(body_bytes);
        let text = String::from_utf8_lossy(signed);
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.starts_with("Bolt-Tree:") {
                parse_bolt_trailer(&mut tree_digest, line, "Bolt-Tree:", BOLT_TREE_TRAILER_PREFIX)?;
            } else if line.starts_with("Bolt-Commit:") {
                parse_bolt_trailer(&mut commit_digest, line, "Bolt-Commit:", BOLT_COMMIT_TRAILER_PREFIX)?;
            }
        }
    }
    Ok(ParsedAnchorTag { inner_name, tree_digest, commit_digest })
}

fn resolve_tag_ref(repo: &GitRepo, full_ref: &str) -> Result<Option<GitOid>, String> {
    let bare = full_ref.strip_prefix("refs/tags/").unwrap_or(full_ref);
    let out = repo.run_output(["show-ref", "--verify", "--", full_ref])?;
    if !out.status.success() {
        let stderr = sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim());
        if !stderr.is_empty() && !stderr.contains("not a valid ref") {
            return Err(format!("failed to resolve tag {:?}: {stderr}", sanitize_for_tty(bare)));
        }
        return Ok(None);
    }
    let hex = String::from_utf8_lossy(&out.stdout).split_whitespace().next().unwrap_or("").to_owned();
    GitOid::from_hex(&hex, repo.object_format).map(Some)
}

/// Create a signed (`-s`, default) or annotated (`-a`, `--unsigned`) BLAKE3 anchor tag on `rev`,
/// embedding both `Bolt-Tree: blake3:<64-hex>` and `Bolt-Commit: blake3:<64-hex>`.
pub fn create_anchor_tag(repo: &mut GitRepo, name: &str, rev: &str, opts: &AnchorTagOptions) -> Result<String, String> {
    validate_tag_prefix(name)?;
    if !opts.allow_shallow && repo.has_shallow_grafts() {
        return Err("shallow clone: cannot compute complete `Bolt-Commit` digest (fetch full history first)".into());
    }
    let oid = repo.rev_parse_oid(rev)?;
    let commit_oid = peel_to_commit_oid(repo, &oid)?;
    let ctx = ContextKeys::new();
    let tree_dig = compute_commit_tree_digest_oid(repo, &ctx, &commit_oid).map_err(|e| e.message)?;
    let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, None, opts.allow_shallow, true)?;
    let dig = report.digest.ok_or_else(|| "missing computed canonical BLAKE3 commit digest".to_string())?;
    let tree_hex = to_hex(&tree_dig);
    let dig_hex = to_hex(&dig);

    let tag_name = if opts.digest_name { format!("{name}+blake3-{dig_hex}") } else { name.to_owned() };
    let full_ref = format!("refs/tags/{tag_name}");
    if resolve_tag_ref(repo, &full_ref)?.is_some() {
        return Err(format!("tag {:?} already exists", sanitize_for_tty(&tag_name)));
    }

    let base_msg = opts.message.as_deref().unwrap_or(name).trim_end_matches('\n');
    for raw_line in base_msg.lines() {
        let trimmed_cr = raw_line.trim_end_matches('\r');
        if trimmed_cr.starts_with("-----BEGIN ") {
            return Err("tag message must not contain a line starting with `-----BEGIN ` (reserved for signature armor)".into());
        }
        if trimmed_cr.starts_with("Bolt-Tree:") || trimmed_cr.starts_with("Bolt-Commit:") {
            return Err("tag message must not contain a manual `Bolt-Tree:` or `Bolt-Commit:` line (git-bolt appends them automatically)".into());
        }
    }
    let trailers = format!("{BOLT_TREE_TRAILER_PREFIX}{tree_hex}\n{BOLT_COMMIT_TRAILER_PREFIX}{dig_hex}\n");
    let full_msg = if base_msg.is_empty() { trailers } else { format!("{base_msg}\n\n{trailers}") };

    let commit_hex = commit_oid.to_hex();
    let flag = if opts.sign { "-s" } else { "-a" };
    // Pass `--cleanup=verbatim` so Markdown `#` headings in release messages are preserved,
    // `--no-sign` when `!opts.sign` so `tag.gpgSign=true` cannot override `--unsigned`,
    // and stdin (`-F -`) so large release changelogs never exceed OS argv limits.
    let mut args = vec!["tag", flag];
    if !opts.sign {
        args.push("--no-sign");
    }
    args.extend(["--cleanup=verbatim", "-F", "-", "--", &tag_name, &commit_hex]);
    let out = repo.run_output_with_input(args, full_msg.as_bytes())?;
    if !out.status.success() {
        let detail = sanitize_multiline_stderr(&String::from_utf8_lossy(&out.stderr));
        let hint = if opts.sign { "\nHint: configure SSH/GPG signing in Git, or pass `--unsigned` for an unsigned BLAKE3 anchor tag." } else { "" };
        return Err(format!("git tag {flag} failed for {:?}: {detail}{hint}", sanitize_for_tty(&tag_name)));
    }
    let mut check_written = || -> Result<(), String> {
        let ref_oid = resolve_tag_ref(repo, &full_ref)?.ok_or_else(|| format!("created tag {:?} not found", sanitize_for_tty(&tag_name)))?;
        let (kind, raw) = repo.read_object_oid(&ref_oid)?;
        if kind != ObjKind::Tag {
            return Err(format!("created tag {:?} is not an annotated tag object", sanitize_for_tty(&tag_name)));
        }
        let parsed = parse_anchor_tag_object(&raw)?;
        if parsed.inner_name != tag_name
            || parsed.tree_digest != Some(tree_dig)
            || parsed.commit_digest != Some(dig)
            || peel_to_commit_oid(repo, &ref_oid)? != commit_oid
        {
            return Err(format!("created tag {:?} failed read-back integrity check", sanitize_for_tty(&tag_name)));
        }
        Ok(())
    };
    if let Err(err) = check_written() {
        let _ = repo.run_output(["tag", "-d", "--", &tag_name]);
        return Err(err);
    }
    Ok(tag_name)
}

/// Format `git verify-tag` failure output so the actual failure cause leads
/// (Git SSH verification often prints `Good "git" signature...` before `No principal matched.`).
fn format_verify_tag_failure(bare: &str, stderr: &str) -> String {
    let detail = sanitize_multiline_stderr(stderr);
    if detail.contains("No principal matched") {
        return format!("unauthorized signer (No principal matched) for {:?}: {detail}", sanitize_for_tty(bare));
    }
    if detail.contains("no signature found") {
        return format!("unsigned tag {:?} (no signature found)", sanitize_for_tty(bare));
    }
    format!("git verify-tag failed for {:?}: {detail}", sanitize_for_tty(bare))
}

/// Extract an optional signer principal/identity hint from `git verify-tag` stderr for audit logs.
fn extract_signer_hint(stderr: &str) -> Option<String> {
    for line in stderr.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Good \"git\" signature for ") {
            let principal = rest.split(" with ").next().unwrap_or(rest).trim();
            if !principal.is_empty() {
                return Some(sanitize_for_tty(principal));
            }
        }
        if let Some(rest) = t.strip_prefix("gpg: Good signature from ") {
            let principal = rest.trim().trim_matches('"');
            if !principal.is_empty() {
                return Some(sanitize_for_tty(principal));
            }
        }
    }
    None
}

/// Run Git's native `git verify-tag` on an exact immutable tag OID (preventing mutable-ref
/// TOCTOU) using Git's configured SSH/OpenPGP/X.509 verification setup.
fn run_verify_tag_oid(repo: &GitRepo, ref_oid: &GitOid, bare: &str) -> Result<Option<String>, String> {
    let ref_oid_hex = ref_oid.to_hex();
    let sig_out = repo.run_output(["verify-tag", "--", &ref_oid_hex])?;
    let stderr = String::from_utf8_lossy(&sig_out.stderr);
    if !sig_out.status.success() {
        return Err(format_verify_tag_failure(bare, &stderr));
    }
    Ok(extract_signer_hint(&stderr))
}

enum AnchorErr {
    Invalid(String),
    Collision(String),
}

impl AnchorErr {
    fn into_tuple(self) -> (bool, String) {
        match self {
            Self::Collision(m) => (true, m),
            Self::Invalid(m) => (false, m),
        }
    }

    fn into_msg(self) -> String {
        self.into_tuple().1
    }
}

#[derive(Clone, Copy)]
enum VerifyTagMode {
    TreeOnly,
    Commit { require_carrying: bool },
}

#[derive(Clone, Copy)]
struct VerifyTagOpts {
    verify_sig: bool,
    mode: VerifyTagMode,
    allow_shallow: bool,
}

fn bare_tag_name(tag_or_ref: &str) -> &str {
    tag_or_ref.strip_prefix("refs/tags/").unwrap_or(tag_or_ref)
}

pub(crate) struct TagAnchors {
    pub(crate) tree: Option<B3Digest>,
    pub(crate) commit: Option<B3Digest>,
    name_commit: Option<B3Digest>,
    body_commit: Option<B3Digest>,
}

impl TagAnchors {
    fn resolve(full_ref: &str, parsed: Option<ParsedAnchorTag>) -> Result<Self, AnchorErr> {
        let name_commit = extract_blake3_pin_from_refname(full_ref).map_err(AnchorErr::Invalid)?;
        Self::combine(bare_tag_name(full_ref), name_commit, parsed)
    }

    /// A hook checks the tag header's name only for an actual anchor.
    /// Ordinary, unanchored tags can still be given local aliases.
    pub(crate) fn for_update(bare: &str, name_commit: Option<B3Digest>, raw: &[u8]) -> Result<Self, ChainError> {
        let tag = parse_anchor_tag_object(raw).map_err(ChainError::malformed)?;
        let anchored = tag.tree_digest.is_some() || tag.commit_digest.is_some();
        Self::combine(bare, name_commit, anchored.then_some(tag)).map_err(|err| match err {
            AnchorErr::Invalid(msg) => ChainError::malformed(msg),
            AnchorErr::Collision(msg) => ChainError::mismatch(msg),
        })
    }

    /// Common SPEC §6.1 tag-rename and name/body agreement rules.
    fn combine(bare: &str, name_commit: Option<B3Digest>, parsed: Option<ParsedAnchorTag>) -> Result<Self, AnchorErr> {
        let (tree, body_commit) = match parsed {
            Some(p) => {
                let inner_name = p.inner_name;
                if inner_name != bare {
                    return Err(AnchorErr::Invalid(format!(
                        "tag rename mismatch: ref is {:?} but signed tag header names {:?}",
                        sanitize_for_tty(bare),
                        sanitize_for_tty(&inner_name)
                    )));
                }
                (p.tree_digest, p.commit_digest)
            }
            None => (None, None),
        };
        let commit = agree(name_commit, body_commit, |a, b| {
            format!(
                "COLLISION / DIGEST MISMATCH on tag {:?}: +blake3- name ({}) conflicts with Bolt-Commit body ({})",
                sanitize_for_tty(bare),
                to_hex(a),
                to_hex(b)
            )
        })
        .map_err(AnchorErr::Collision)?;
        Ok(Self { tree, commit, name_commit, body_commit })
    }

    /// Enforce SPEC §6.1 rule 4 for shallow Tree-only verification.
    fn require_tree_only(&self, bare: &str) -> Result<B3Digest, String> {
        if let Some(nc) = self.name_commit
            && self.body_commit != Some(nc)
        {
            return Err(format!("tag {:?} has `+blake3-` name digest without matching signed `Bolt-Commit:` body trailer", sanitize_for_tty(bare)));
        }
        self.tree
            .ok_or_else(|| format!("tag {:?} has no `Bolt-Tree:` trailer for shallow `--tree-only` verification (fetch full history)", sanitize_for_tty(bare)))
    }
}

/// Enforce SPEC §6.1 rule 5: recompute and compare `Bolt-Tree:` against `exp_tree`.
fn verify_tree_anchor(repo: &mut GitRepo, ctx: &ContextKeys, commit_oid: &GitOid, bare: &str, exp_tree: B3Digest) -> Result<(), AnchorErr> {
    let actual_tree = compute_commit_tree_digest_oid(repo, ctx, commit_oid).map_err(|e| AnchorErr::Invalid(e.message))?;
    if actual_tree != exp_tree {
        return Err(AnchorErr::Collision(format!(
            "COLLISION / DIGEST MISMATCH on tag {:?} Bolt-Tree: expected {}, got {}",
            sanitize_for_tty(bare),
            to_hex(&exp_tree),
            to_hex(&actual_tree)
        )));
    }
    Ok(())
}

/// Internal OID-direct verifier avoiding double `refs/tags/` stripping, DWIM ambiguity,
/// and redundant tag reads during `verify_all_anchor_tags`.
fn verify_anchor_tag_oid(
    repo: &mut GitRepo,
    full_ref: &str,
    ref_oid: &GitOid,
    preloaded: Option<(ObjKind, Vec<u8>)>,
    opts: VerifyTagOpts,
) -> Result<VerifiedAnchorTag, String> {
    let bare = bare_tag_name(full_ref);
    let (obj_kind, raw_obj) = match preloaded {
        Some(pair) => pair,
        None => repo.read_object_oid(ref_oid)?,
    };

    let signer = if opts.verify_sig {
        if obj_kind != ObjKind::Tag {
            return Err(format!("tag {:?} is lightweight (not a signed tag object)", sanitize_for_tty(bare)));
        }
        run_verify_tag_oid(repo, ref_oid, bare)?
    } else {
        None
    };

    let parsed = if obj_kind == ObjKind::Tag { Some(parse_anchor_tag_object(&raw_obj)?) } else { None };
    let anchors = TagAnchors::resolve(full_ref, parsed).map_err(AnchorErr::into_msg)?;
    if anchors.tree.is_none() && anchors.commit.is_none() {
        return Err(format!("tag {:?} carries neither `Bolt-Tree:`, `Bolt-Commit:`, nor a `+blake3-<64-hex>` suffix", sanitize_for_tty(bare)));
    }

    let commit_oid = peel_to_commit_oid(repo, ref_oid)?;
    let ctx = ContextKeys::new();

    if let Some(exp_tree) = anchors.tree {
        verify_tree_anchor(repo, &ctx, &commit_oid, bare, exp_tree).map_err(AnchorErr::into_msg)?;
    }

    let (commit_digest, digest) = match opts.mode {
        VerifyTagMode::TreeOnly => (None, anchors.require_tree_only(bare)?),
        VerifyTagMode::Commit { require_carrying } => {
            let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, anchors.commit.as_ref(), opts.allow_shallow, anchors.commit.is_some())?;
            if require_carrying {
                let _ = report.require_verified()?;
            }
            match (anchors.commit, anchors.tree) {
                (Some(exp_commit), _) => {
                    let dig = report.digest.ok_or_else(|| "missing computed canonical BLAKE3 commit digest".to_string())?;
                    if dig != exp_commit {
                        return Err(format!(
                            "COLLISION / DIGEST MISMATCH on tag {:?} Bolt-Commit: expected {}, got {}",
                            sanitize_for_tty(bare),
                            to_hex(&exp_commit),
                            to_hex(&dig)
                        ));
                    }
                    (Some(dig), dig)
                }
                (None, Some(td)) => (None, td),
                (None, None) => unreachable!("checked at least one anchor present above"),
            }
        }
    };

    Ok(VerifiedAnchorTag { tag: bare.to_owned(), commit_oid, tree_digest: anchors.tree, commit_digest, digest, signature_verified: opts.verify_sig, signer })
}

/// Verify an anchor tag (supporting `Bolt-Tree:`, `Bolt-Commit:`, and `+blake3-` names).
pub fn verify_anchor_tag_with_options(
    repo: &mut GitRepo,
    tag: &str,
    verify_sig: bool,
    tree_only: bool,
    require_carrying: bool,
    allow_shallow: bool,
) -> Result<VerifiedAnchorTag, String> {
    if tree_only && require_carrying {
        return Err("cannot combine `--tree-only` with `--strict` (strict carrying verification requires full history)".into());
    }
    let bare = bare_tag_name(tag);
    let full_ref = format!("refs/tags/{bare}");
    let ref_oid = resolve_tag_ref(repo, &full_ref)?.ok_or_else(|| format!("tag {:?} does not exist", sanitize_for_tty(bare)))?;
    let mode = if tree_only { VerifyTagMode::TreeOnly } else { VerifyTagMode::Commit { require_carrying } };
    verify_anchor_tag_oid(repo, &full_ref, &ref_oid, None, VerifyTagOpts { verify_sig, mode, allow_shallow })
}

pub fn verify_anchor_tag(repo: &mut GitRepo, tag: &str, verify_sig: bool, require_carrying: bool, allow_shallow: bool) -> Result<VerifiedAnchorTag, String> {
    verify_anchor_tag_with_options(repo, tag, verify_sig, false, require_carrying, allow_shallow)
}

/// Expected digest mode when verifying a publisher-signed anchor tag for a pinned commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorDigestMode {
    Tree(B3Digest),
    Commit(B3Digest),
}

impl AnchorDigestMode {
    pub fn bytes(self) -> B3Digest {
        match self {
            Self::Tree(d) | Self::Commit(d) => d,
        }
    }
}

/// Find and cryptographically verify (via Git's native `git verify-tag`) at least one
/// signed anchor tag in `repo` whose peeled target commit equals `commit_oid` and whose
/// signed `Bolt-Tree:` (or `Bolt-Commit:` in `Commit` mode) matches `expected`.
///
/// Signatures are checked FIRST so unsigned floating tags (`v1`), unauthorized decoy tags,
/// or renamed alias refs can never DoS a valid signed tag.
pub fn verify_signed_anchor_tag_for_commit(repo: &mut GitRepo, commit_oid: &GitOid, expected: AnchorDigestMode) -> Result<String, String> {
    verify_signed_anchor_tag_for_commit_typed(repo, commit_oid, expected).map_err(|(_, msg)| msg)
}

/// Typed internal variant distinguishing cryptographic collision (`is_collision = true`, exit 2)
/// from missing/unauthorized tags without substring parsing.
pub(crate) fn verify_signed_anchor_tag_for_commit_typed(repo: &mut GitRepo, commit_oid: &GitOid, expected: AnchorDigestMode) -> Result<String, (bool, String)> {
    let tags = repo.for_each_ref_oid(Some("refs/tags")).map_err(|e| (false, e))?;
    let mut verified_label: Option<String> = None;
    let mut candidate_errors: Vec<String> = Vec::new();
    let mut unsigned_conflicts: Vec<String> = Vec::new();

    for (refname, tag_oid) in tags {
        let Ok(peeled) = peel_to_commit_oid(repo, &tag_oid) else {
            continue;
        };
        if peeled != *commit_oid {
            continue;
        }
        let bare = bare_tag_name(&refname);
        let (kind, raw) = repo.read_object_oid(&tag_oid).map_err(|e| (false, e.message))?;
        if kind != ObjKind::Tag {
            candidate_errors.push(format!("{bare}: lightweight (unsigned)"));
            continue;
        }

        let signer_hint = match run_verify_tag_oid(repo, &tag_oid, bare) {
            Ok(hint) => hint,
            Err(sig_err) => {
                if let Ok(p) = parse_anchor_tag_object(&raw) {
                    let cand = match expected {
                        AnchorDigestMode::Tree(_) => p.tree_digest,
                        AnchorDigestMode::Commit(_) => p.commit_digest,
                    };
                    if cand.is_some_and(|d| d != expected.bytes()) {
                        unsigned_conflicts.push(format!("{bare} (non-authoritative conflicting digest)"));
                    }
                }
                candidate_errors.push(format!("{bare}: {sig_err}"));
                continue;
            }
        };

        let parsed = parse_anchor_tag_object(&raw).map_err(|e| (false, e))?;
        let anchors = match TagAnchors::resolve(&refname, Some(parsed)) {
            Ok(a) => a,
            Err(AnchorErr::Collision(msg)) => return Err((true, msg)),
            Err(AnchorErr::Invalid(msg)) => {
                candidate_errors.push(format!("{bare}: {msg}"));
                continue;
            }
        };
        let signed_dig = match expected {
            AnchorDigestMode::Tree(_) => match anchors.require_tree_only(bare) {
                Ok(d) => d,
                Err(msg) => {
                    candidate_errors.push(format!("{bare}: {msg}"));
                    continue;
                }
            },
            AnchorDigestMode::Commit(_) => {
                if let Some(exp_tree) = anchors.tree {
                    verify_tree_anchor(repo, &ContextKeys::new(), commit_oid, bare, exp_tree).map_err(AnchorErr::into_tuple)?;
                }
                match anchors.commit {
                    Some(d) => d,
                    None => {
                        candidate_errors.push(format!("{bare}: signed tag has no `Bolt-Commit:` trailer or `+blake3-` pin"));
                        continue;
                    }
                }
            }
        };
        if signed_dig != expected.bytes() {
            return Err((
                true,
                format!(
                    "COLLISION / DIGEST MISMATCH on authorized signed tag {:?}: signed {}, computed {}",
                    sanitize_for_tty(bare),
                    to_hex(&signed_dig),
                    to_hex(&expected.bytes())
                ),
            ));
        }
        if verified_label.is_none() {
            verified_label = Some(match signer_hint {
                Some(s) => format!("{bare} ({s})"),
                None => bare.to_owned(),
            });
        }
    }

    if let Some(label) = verified_label {
        if !unsigned_conflicts.is_empty() {
            eprintln!("git-bolt: warning: ignored non-authoritative conflicting tag(s) on {}: {}", commit_oid.to_hex(), unsigned_conflicts.join(", "));
        }
        return Ok(label);
    }
    if candidate_errors.is_empty() {
        Err((false, format!("no signed BLAKE3 anchor tag points to commit {}", commit_oid.to_hex())))
    } else {
        Err((false, format!("no valid signed BLAKE3 anchor tag verified for {} ({})", commit_oid.to_hex(), candidate_errors.join("; "))))
    }
}

/// Check whether `refs/tags/<bare>` carries any BLAKE3 anchor (`+blake3-`, `Bolt-Tree:`, or `Bolt-Commit:`).
pub fn tag_has_bolt_anchor(repo: &mut GitRepo, bare: &str) -> Result<bool, String> {
    let full_ref = format!("refs/tags/{bare}");
    if extract_blake3_pin_from_refname(&full_ref)?.is_some() {
        return Ok(true);
    }
    let Some(oid) = resolve_tag_ref(repo, &full_ref)? else {
        return Ok(false);
    };
    let (kind, raw) = repo.read_object_oid(&oid)?;
    if kind != ObjKind::Tag {
        return Ok(false);
    }
    let parsed = parse_anchor_tag_object(&raw)?;
    Ok(parsed.tree_digest.is_some() || parsed.commit_digest.is_some())
}

/// Verify all tags (or all anchored tags when `only_anchored` is true).
pub fn verify_all_anchor_tags(repo: &mut GitRepo, only_anchored: bool, verify_sig: bool, require_carrying: bool, allow_shallow: bool) -> Result<usize, String> {
    let tags = repo.for_each_ref_oid(Some("refs/tags"))?;
    let opts = VerifyTagOpts { verify_sig, mode: VerifyTagMode::Commit { require_carrying }, allow_shallow };
    let mut verified = 0usize;
    for (refname, tag_oid) in tags {
        let preloaded = if only_anchored {
            let has_name_pin = extract_blake3_pin_from_refname(&refname)?.is_some();
            let (kind, raw) = repo.read_object_oid(&tag_oid)?;
            let has_body_anchor = kind == ObjKind::Tag && {
                let p = parse_anchor_tag_object(&raw)?;
                p.tree_digest.is_some() || p.commit_digest.is_some()
            };
            if !has_name_pin && !has_body_anchor {
                continue;
            }
            Some((kind, raw))
        } else {
            None
        };
        let _ = verify_anchor_tag_oid(repo, &refname, &tag_oid, preloaded, opts)?;
        verified += 1;
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_anchor_tag_ignores_text_after_signature_armor_and_rejects_conflicts() {
        let t_hex = "a".repeat(64);
        let c_hex = "b".repeat(64);
        let evil_hex = "c".repeat(64);
        let raw = format!(
            "object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nRelease v1.4.0\n\nBolt-Tree: blake3:{t_hex}\nBolt-Commit: blake3:{c_hex}\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\nBolt-Tree: blake3:{evil_hex}\n",
            "1".repeat(40)
        );
        let parsed = parse_anchor_tag_object(raw.as_bytes()).expect("must ignore unsigned trailing trailer");
        assert_eq!(parsed.inner_name, "v1.4.0");
        assert_eq!(parsed.tree_digest, Some([0xaa; 32]));
        assert_eq!(parsed.commit_digest, Some([0xbb; 32]));

        let dup = format!(
            "object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Commit: blake3:{c_hex}\nBolt-Commit: blake3:{evil_hex}\n",
            "1".repeat(40)
        );
        assert!(parse_anchor_tag_object(dup.as_bytes()).is_err());

        let bad_fmt = format!("object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Commit: sha256:{c_hex}\n", "1".repeat(40));
        assert!(parse_anchor_tag_object(bad_fmt.as_bytes()).is_err());

        let mut non_utf8 = format!("object {}\ntype commit\ntag v1.4.0\ntagger Ren", "1".repeat(40)).into_bytes();
        non_utf8.push(0xe9);
        non_utf8.extend_from_slice(format!(" <r@e> 1 +0000\n\nBolt-Tree: blake3:{t_hex}\n").as_bytes());
        let p2 = parse_anchor_tag_object(&non_utf8).expect("non-UTF-8 tagger must parse");
        assert_eq!(p2.inner_name, "v1.4.0");
        assert_eq!(p2.tree_digest, Some([0xaa; 32]));
    }
}
