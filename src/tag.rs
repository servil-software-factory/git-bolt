//! Tags that state the BLAKE3 digest of a commit: in the name of the tag (`<prefix>+b3-<52 characters>`)
//! or in the last lines of its message, which its signature covers (`SPEC.md §5`). `Bolt-Commit:` is
//! about the commit with its whole history, `Bolt-Tree:` only about its files.

use crate::canonical::{GIT_TAG_SIG_MARKERS, split_header_body};
use crate::chain::{ChainError, ChainErrorKind, CommitReport, Stamp, Verifier, follow_tags};
use crate::digest::{B3Digest, Digest, Format, Scope, VerifyScope};
use crate::error::BoltError;
use crate::git::{GitOid, GitRepo, ObjKind, run_cmd_with_input};
use crate::text::{first_few, sanitize_for_tty, stderr_line};
use std::sync::Arc;

const TREE_LINE: &str = "Bolt-Tree:";
const COMMIT_LINE: &str = "Bolt-Commit:";

/// What a tag object says in front of its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagObject {
    /// The name that is in the tag itself.
    pub inner_name: String,
    pub files: Option<Digest>,
    pub commit: Option<Digest>,
    /// Whether there is a signature. Nothing is known about whose it is, or whether it is good.
    pub signed: bool,
}

/// The part of a tag that its signature covers. Like in Git, it ends at the last line that starts a signature.
fn signed_part(raw: &[u8]) -> &[u8] {
    let (mut at, mut end) = (0, raw.len());
    while at < raw.len() {
        if GIT_TAG_SIG_MARKERS.iter().any(|marker| raw[at..].starts_with(marker)) {
            end = at;
        }
        at = raw[at..].iter().position(|&b| b == b'\n').map_or(raw.len(), |line_end| at + line_end + 1);
    }
    &raw[..end]
}

/// The `Bolt-Tree:` and `Bolt-Commit:` lines in the last paragraph of a tag's message. In others they
/// are prose. Like in Git, a line of blanks also separates paragraphs.
fn digest_lines(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    let is_blank = |line: &&[u8]| line.iter().all(|b| matches!(b, b' ' | b'\t' | b'\r'));
    let message = split_header_body(signed_part(raw)).1.unwrap_or_default();
    let last_paragraph = message.rsplit(|&b| b == b'\n').skip_while(is_blank).take_while(move |line| !is_blank(line));
    last_paragraph
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| line.starts_with(TREE_LINE.as_bytes()) || line.starts_with(COMMIT_LINE.as_bytes()))
}

pub fn read_tag_object(raw: &[u8]) -> Result<TagObject, String> {
    let mut names = split_header_body(raw).0.split(|&b| b == b'\n').filter_map(|line| line.strip_prefix(b"tag "));
    let name = match (names.next(), names.next()) {
        (Some(name), None) if !name.is_empty() => std::str::from_utf8(name).map_err(|_| "malformed tag object: its name is not UTF-8")?,
        _ => return Err("malformed tag object: it has no name, or more than one".into()),
    };
    let mut parsed = TagObject { inner_name: name.to_owned(), files: None, commit: None, signed: signed_part(raw).len() < raw.len() };
    for line in digest_lines(raw) {
        let line = String::from_utf8_lossy(line);
        let (slot, digest) = match line.strip_prefix(TREE_LINE) {
            Some(digest) => (&mut parsed.files, digest),
            None => (&mut parsed.commit, &line[COMMIT_LINE.len()..]),
        };
        let digest = digest.strip_prefix(' ').ok_or_else(|| "no space after the colon".to_owned()).and_then(str::parse);
        if slot.replace(digest.map_err(|why| format!("malformed line {line:?} in a tag: {why}"))?).is_some() {
            return Err(format!("malformed tag object: two lines like {line:?}"));
        }
    }
    Ok(parsed)
}

/// An annotated tag, followed to its end, with what each tag on the way says, and whether that
/// includes a digest. A tag without one may be malformed for all that matters here.
pub(crate) struct TagPath {
    kind: ObjKind,
    end: GitOid,
    tags: Vec<(bool, Result<TagObject, String>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum By {
    /// The name of the ref.
    Name,
    /// A tag object on the way from the ref to the commit.
    Tag,
    /// The person who runs the command.
    User,
}

/// A digest that is stated for a commit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stated {
    pub(crate) by: By,
    pub(crate) scope: Scope,
    pub(crate) digest: Digest,
    /// Whether the signature of the tag that the ref leads to covers it. If that is on another tag, it covers only
    /// the Git ID of that one, and not what it says.
    pub(crate) covered: bool,
}

impl Stated {
    /// Where it is stated.
    pub(crate) fn place(&self) -> &'static str {
        match (self.by, self.scope) {
            (By::User, _) => "--expect",
            (By::Name, _) => "its name",
            (By::Tag, Scope::Tree) => TREE_LINE.trim_end_matches(':'),
            (By::Tag, Scope::Commit) => COMMIT_LINE.trim_end_matches(':'),
        }
    }

    pub(crate) fn check(&self, verifier: &mut Verifier<'_>, commit: &GitOid) -> Result<(), BoltError> {
        let checked = verifier.check(commit, self.scope, self.digest).map_err(|mut e| {
            if e.kind == ChainErrorKind::Shallow && self.by != By::User {
                e.message += ", and `--no-tags` leaves out such tags";
            }
            BoltError::from(e)
        });
        match self.by {
            By::User => checked,
            By::Name => checked.map_err(|e| e.prefix(self.place())),
            By::Tag => checked.map_err(|e| e.prefix(format_args!("`{}:`", self.place()))),
        }
    }
}

/// What a ref leads to, and everything that is stated about it on the way.
pub(crate) struct Peeled {
    pub(crate) kind: ObjKind,
    pub(crate) oid: GitOid,
    pub(crate) stated: Vec<Stated>,
    signed: bool,
}

/// How a ref is called that only `FETCH_HEAD` names: this, and its name where it comes from. No name of a ref has a colon.
pub(crate) const FETCHED: &str = "FETCH_HEAD:";

/// The name of the tag, if this is the ref of one, here (`refs/tags/<name>`) or under a
/// remote-namespaced tag ref (`refs/remotes/<remote>/tags/<name>`, as used by Cargo and `uv`),
/// directly or via `FETCH_HEAD:`.
pub(crate) fn tag_name(refname: &str) -> Option<&str> {
    let bare = refname.strip_prefix(FETCHED).unwrap_or(refname);
    if let Some(tag) = bare.strip_prefix("refs/tags/") {
        return (!tag.is_empty()).then_some(tag);
    }
    remote_tag_name(bare)
}

/// The tag name inside `refs/remotes/<remote>/tags/<name>`, where `<remote>` is a single path
/// component and `<name>` is non-empty.
pub(crate) fn remote_tag_name(refname: &str) -> Option<&str> {
    let bare = refname.strip_prefix(FETCHED).unwrap_or(refname);
    bare.strip_prefix("refs/remotes/")
        .and_then(|rest| rest.split_once("/tags/"))
        .filter(|(remote, tag)| !remote.is_empty() && !remote.contains('/') && !tag.is_empty())
        .map(|(_, tag)| tag)
}

/// A ref in a message.
pub(crate) fn show_ref(refname: &str) -> String {
    let (name, place) = refname.strip_prefix(FETCHED).map_or((refname, ""), |name| (name, " in FETCH_HEAD"));
    format!("ref {}{place}", sanitize_for_tty(name))
}

/// Follows a ref, or an object ID that someone gave, to a commit or whatever else it is. If anything
/// is stated about a commit on the way, that has to be well formed, there has to be one, and the tag
/// object that the ref leads to has to have its name, so that nobody can present one release as another.
pub(crate) fn peel(verifier: &mut Verifier<'_>, refname: &str, oid: &GitOid) -> Result<Peeled, BoltError> {
    let blame = |e: BoltError| e.prefix(show_ref(refname));
    let in_name = Digest::in_name(refname).map_err(|why| blame(BoltError::policy(why)))?;
    let path = tags_from(verifier, oid).map_err(|e| blame(e.into()))?;
    // The name is in the tag object too.
    let mut stated: Vec<Stated> = in_name.map(|digest| Stated { by: By::Name, scope: Scope::Commit, digest, covered: true }).into_iter().collect();
    let is_stated = in_name.is_some() || path.tags.iter().any(|(states_digest, _)| *states_digest);
    for (depth, (states_digest, tag)) in path.tags.iter().enumerate() {
        if !states_digest && !(depth == 0 && is_stated) {
            continue;
        }
        let tag = tag.as_ref().map_err(|why| blame(BoltError::policy(why)))?;
        if depth == 0 && tag_name(refname).is_some_and(|name| name != tag.inner_name) {
            return Err(blame(BoltError::policy(format!("tag rename mismatch: the tag object names {:?}", sanitize_for_tty(&tag.inner_name)))));
        }
        stated.extend(tag.files.map(|digest| Stated { by: By::Tag, scope: Scope::Tree, digest, covered: depth == 0 }));
        stated.extend(tag.commit.map(|digest| Stated { by: By::Tag, scope: Scope::Commit, digest, covered: depth == 0 }));
    }
    if !stated.is_empty() && path.kind != ObjKind::Commit {
        return Err(blame(BoltError::policy(format!("it states the digest of a commit, but leads to a {}", path.kind.as_str()))));
    }
    let signed = path.tags.first().is_some_and(|(_, tag)| tag.as_ref().is_ok_and(|tag| tag.signed));
    Ok(Peeled { kind: path.kind, oid: path.end, stated, signed })
}

/// Any number of refs can lead to one tag object, so each is read only once.
fn tags_from(verifier: &mut Verifier<'_>, oid: &GitOid) -> Result<Arc<TagPath>, ChainError> {
    if let Some(known) = verifier.tags.get(oid) {
        return known.clone();
    }
    let mut tags = Vec::new();
    let end = follow_tags(verifier.repo, oid, |raw| tags.push((digest_lines(raw).next().is_some(), read_tag_object(raw))));
    let path = end.map(|(kind, end)| Arc::new(TagPath { kind, end, tags }));
    verifier.tags.insert(*oid, path.clone());
    path
}

impl Peeled {
    /// Compares everything that is stated with the commit, or only with its files.
    pub(crate) fn check(&self, verifier: &mut Verifier<'_>, scope: Scope) -> Result<(), BoltError> {
        self.stated.iter().filter(|stated| stated.scope <= scope).try_for_each(|stated| stated.check(verifier, &self.oid))
    }

    /// A digest that is stated of the files, or of the commit. With `signed`, only one that the signature covers.
    fn digest(&self, scope: Scope, signed: bool) -> Option<Digest> {
        self.stated.iter().find(|stated| stated.scope == scope && (stated.covered || !signed)).map(|stated| stated.digest)
    }
}

/// How many tags of a repository state a digest in each format, in their name or in the tag itself.
/// One that states several counts for the newest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TagFormats {
    pub b31: usize,
    pub v3: usize,
    pub h1: usize,
}

pub fn count_tag_formats(repo: &mut GitRepo) -> Result<TagFormats, BoltError> {
    let mut count = TagFormats::default();
    let tags = repo.refs(Some("refs/tags")).map_err(BoltError::policy)?;
    let mut verifier = Verifier::new(repo, true);
    for (name, oid) in tags {
        let stated = peel(&mut verifier, &name, &oid)?.stated;
        let states = |format| stated.iter().any(|stated| stated.digest.format == format);
        if states(Format::B31) {
            count.b31 += 1;
        } else if states(Format::V3) {
            count.v3 += 1;
        } else if states(Format::H1) {
            count.h1 += 1;
        }
    }
    Ok(count)
}

/// What has to be right about a tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TagRules {
    /// Git has to find its signature good.
    pub signature: bool,
    /// Whether to inspect only files (`TreeOnly`) or full commit history (optionally requiring a complete stamp).
    pub scope: VerifyScope,
}

/// A tag of which everything that it states is right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTag {
    pub name: String,
    pub commit: GitOid,
    /// The digest that it states of the commit, or, if there is none or it was not asked for, of the files.
    pub digest: Digest,
    pub scope: Scope,
    /// Who has signed it, as Git says. `None` if nobody asked.
    pub signer: Option<String>,
}

impl std::fmt::Display for VerifiedTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let of = if self.scope == Scope::Tree { "files of commit" } else { "commit" };
        writeln!(f, "tag {}", sanitize_for_tty(&self.name))?;
        writeln!(f, "  {of}: {}", self.commit.to_hex())?;
        writeln!(f, "  digest: {}, as the tag says", self.digest)?;
        write!(f, "  signature: {}", self.signer.as_deref().unwrap_or("not checked"))
    }
}

/// Asks Git whether the signature of a tag is good, by its rules and with the user's keys. Returns who has signed it.
fn check_signature(repo: &GitRepo, tag_oid: &GitOid) -> Result<String, String> {
    let out = repo.run_output(["verify-tag", "--", &tag_oid.to_hex()])?;
    let said = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let detail = stderr_line(&out.stderr);
        // Git prints `Good "git" signature` in front of the first one.
        let why = if detail.contains("No principal matched") { "unauthorized signer (No principal matched)" } else { "git verify-tag failed" };
        return Err(format!("{why}: {detail}"));
    }
    Ok(signer(&said).map_or_else(|| "good".to_owned(), |name| format!("good, by {}", sanitize_for_tty(name))))
}

/// Who has signed something, as `ssh-keygen` or `gpg` says. The name can have anything in it.
fn signer(said: &str) -> Option<&str> {
    let name = said.lines().find_map(|line| {
        let ssh = line.strip_prefix("Good \"git\" signature for ").and_then(|rest| rest.rsplit_once(" with "));
        let gpg = line.strip_prefix("gpg: Good signature from \"").and_then(|rest| rest.rsplit_once('"'));
        ssh.or(gpg).map(|(name, _)| name)
    });
    name.filter(|name| !name.is_empty())
}

/// Verifies one tag, or returns `None` if it states nothing.
pub(crate) fn verify_tag(verifier: &mut Verifier<'_>, full_ref: &str, oid: &GitOid, rules: TagRules) -> Result<Option<VerifiedTag>, BoltError> {
    let peeled = peel(verifier, full_ref, oid)?;
    if peeled.stated.is_empty() {
        return Ok(None);
    }
    let name = tag_name(full_ref).unwrap_or(full_ref);
    let blame = |e: BoltError| e.prefix(format_args!("tag {}", sanitize_for_tty(name)));
    let refuse = |why: String| blame(BoltError::policy(why));
    let signer = match rules.signature {
        true if !peeled.signed => return Err(refuse("it is not signed (`git bolt check` verifies its digests without that)".to_owned())),
        true => Some(check_signature(verifier.repo, oid).map_err(refuse)?),
        false => None,
    };
    peeled.check(verifier, rules.scope.scope()).map_err(blame)?;
    if rules.signature && !peeled.stated.iter().any(|stated| stated.covered) {
        return Err(refuse("its signature covers no digest: only another tag that it is on states one".to_owned()));
    }
    let (files, commit) = (peeled.digest(Scope::Tree, rules.signature), peeled.digest(Scope::Commit, rules.signature));
    let digest = match rules.scope {
        VerifyScope::TreeOnly => {
            // The name is in the tag itself too, so whoever has signed that says that its digest is right.
            if signer.is_none() && peeled.stated.iter().any(|stated| stated.by == By::Name) {
                return Err(refuse("the digest in its name is about the history, which is not looked at. So its signature has to be checked".to_owned()));
            }
            files.ok_or_else(|| refuse(format!("it has no `{TREE_LINE}` line, so its files cannot be checked without the history")))?
        }
        VerifyScope::Commit { require_stamp } => {
            let stamp = verifier.commit(&peeled.oid).map_err(|e| blame(e.into()))?.stamp;
            if require_stamp && stamp != Stamp::Verified {
                return Err(refuse(format!("commit {} has no complete stamp", peeled.oid.to_hex())));
            }
            commit.or(files).expect("something is stated")
        }
    };
    let scope = if commit.is_none() { Scope::Tree } else { rules.scope.scope() };
    Ok(Some(VerifiedTag { name: name.to_owned(), commit: peeled.oid, digest, scope, signer }))
}

/// Compares everything that a tag states with the commit that it is on.
pub fn verify_tag_named(repo: &mut GitRepo, name: &str, rules: TagRules, allow_shallow: bool) -> Result<VerifiedTag, BoltError> {
    let name = name.strip_prefix("refs/tags/").unwrap_or(name);
    let (shown, full_ref) = (sanitize_for_tty(name), format!("refs/tags/{name}"));
    let oid = repo.exact_ref(&full_ref).map_err(BoltError::policy)?.ok_or_else(|| BoltError::policy(format!("there is no tag {shown:?}")))?;
    let verified = verify_tag(&mut Verifier::new(repo, allow_shallow), &full_ref, &oid, rules)?
        .ok_or_else(|| BoltError::policy(format!("tag {shown} states no digest, neither in its name nor in its message")))?;
    if !allow_shallow && repo.has_shallow_grafts() {
        return Err(BoltError::policy("this repository is a shallow clone (--no-shallow)"));
    }
    Ok(verified)
}

/// Finds a tag on `commit` that states the right digest, of its files or with [`Scope::Commit`] of the
/// commit itself, and has a signature that covers this. Returns the name of the tag and of the signer.
///
/// Whose signature is good is up to Git and the user's keys. It is checked last, since that starts
/// another program: neither a tag without a signature nor one that states something else can keep a
/// good one from being found. After 64 that are not good, nobody looks any further. Only when none is good, one that is signed and states something else
/// counts as a disagreement.
pub(crate) fn find_signed_tag(verifier: &mut Verifier<'_>, commit: &GitOid, scope: Scope) -> Result<String, BoltError> {
    const MAX_SIGNATURES: usize = 64;
    const MAX_REASONS: usize = 8;
    let (mut signatures, mut not_checked) = (0, 0);
    let mut reasons: Vec<String> = Vec::new();
    let mut wrong: Vec<(GitOid, BoltError)> = Vec::new();
    for (refname, oid) in verifier.repo.refs(Some("refs/tags")).map_err(BoltError::policy)? {
        let name = sanitize_for_tty(tag_name(&refname).unwrap_or(&refname));
        let reason = match peel(verifier, &refname, &oid) {
            Ok(peeled) if peeled.oid != *commit => continue,
            Ok(peeled) if !peeled.signed => "not signed".to_owned(),
            Ok(peeled) => match peeled.check(verifier, scope) {
                Ok(()) if peeled.digest(scope, true).is_none() => {
                    format!("no `{}` line that its signature covers", if scope == Scope::Tree { TREE_LINE } else { COMMIT_LINE })
                }
                Ok(()) if signatures == MAX_SIGNATURES => {
                    not_checked += 1;
                    continue;
                }
                Ok(()) => {
                    signatures += 1;
                    match check_signature(verifier.repo, &oid) {
                        Ok(signer) => return Ok(format!("{name} ({signer})")),
                        Err(why) => why,
                    }
                }
                Err(e) => {
                    let reason = e.message().to_owned();
                    if e.is_disagreement() {
                        wrong.push((oid, e.prefix(format_args!("signed tag {name}"))));
                    }
                    reason
                }
            },
            Err(e) => e.message().to_owned(),
        };
        reasons.push(format!("{name}: {reason}"));
    }
    for (oid, e) in wrong.into_iter().take(MAX_SIGNATURES) {
        if check_signature(verifier.repo, &oid).is_ok() {
            return Err(e);
        }
    }
    let mut why = if reasons.is_empty() { "there is no tag on it".to_owned() } else { first_few(&reasons, MAX_REASONS) };
    if not_checked > 0 {
        why += &format!("; not checked, because {MAX_SIGNATURES} signatures were not good: {not_checked} more");
    }
    Err(BoltError::policy(format!("no signed tag states the digest of commit {} ({why})", commit.to_hex())))
}

/// How to create an annotated tag that states the digests of its commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewTag {
    /// Sign the tag, with the key that Git is configured to use.
    pub sign: bool,
    /// Also put the digest of the commit into the name of the tag.
    pub digest_name: bool,
    /// What stands above the digests. By default the name of the tag.
    pub message: Option<String>,
    /// The commit has to have a complete stamp.
    pub stamp: bool,
}

impl Default for NewTag {
    fn default() -> Self {
        Self { sign: true, digest_name: false, message: None, stamp: false }
    }
}

/// Refuses a name for a new tag that Git would not take, or that looks as if there were a digest in it.
fn check_new_name(repo: &GitRepo, name: &str) -> Result<(), BoltError> {
    let full_ref = format!("refs/tags/{name}");
    let fits_git = repo.run_output(["check-ref-format", &full_ref]).map_err(BoltError::policy)?.status.success();
    if !fits_git || name.starts_with(['-', '/']) || name.starts_with("refs/") || Digest::in_name(&full_ref) != Ok(None) {
        return Err(BoltError::policy(format!("invalid name for a new tag, or for what stands in front of its digest: {:?}", sanitize_for_tty(name))));
    }
    Ok(())
}

/// Verifies `rev` with its whole history, and everything that is stated about it on the way there.
/// Returns the commit, the digest of its files and its own.
fn measure(repo: &mut GitRepo, rev: &str, stamp: bool) -> Result<(GitOid, B3Digest, B3Digest), BoltError> {
    let CommitReport { commit, verified, files, .. } = crate::hooks::check_revision(repo, rev, &[], false)?.report;
    if stamp && verified.stamp != Stamp::Verified {
        return Err(BoltError::policy(format!("commit {} has no complete stamp", commit.to_hex())));
    }
    let digest = verified
        .digest()
        .ok_or_else(|| BoltError::policy("a part of the history is missing (shallow clone), so the commit has no digest; fetch the whole history first"))?;
    Ok((commit, files, digest))
}

/// The name `<prefix>+b3-<52 characters>` for a tag on `rev`, and the commit that it is about.
pub fn name_with_digest(repo: &mut GitRepo, prefix: &str, rev: &str, stamp: bool) -> Result<(String, GitOid), BoltError> {
    check_new_name(repo, prefix)?;
    let (commit, _, digest) = measure(repo, rev, stamp)?;
    Ok((format!("{prefix}+b3-{}", Digest::new(digest).text()), commit))
}

/// Creates a tag that is only a name, `<prefix>+b3-<52 characters>`, if it is not there yet.
pub fn create_lightweight(repo: &mut GitRepo, prefix: &str, rev: &str, stamp: bool) -> Result<String, BoltError> {
    let (tag, commit) = name_with_digest(repo, prefix, rev, stamp)?;
    match repo.exact_ref(&format!("refs/tags/{tag}")).map_err(BoltError::policy)? {
        Some(existing) if existing == commit => return Ok(tag),
        Some(_) => {
            return Err(BoltError::policy(format!("tag {:?} already exists, and is not a lightweight tag on {}", sanitize_for_tty(&tag), commit.to_hex())));
        }
        None => {}
    }
    git_tag(repo, &["-c", "tag.gpgSign=false", "tag", "--", &tag, &commit.to_hex()], None)?;
    Ok(tag)
}

/// Runs `git tag` without this tool's own hook, which would only verify the commit once more.
fn git_tag(repo: &GitRepo, args: &[&str], message: Option<&str>) -> Result<(), BoltError> {
    let mut cmd = repo.cmd();
    cmd.env("GIT_BOLT_SKIP_HOOK", "1").args(args);
    let out = run_cmd_with_input(cmd, message.map(str::as_bytes)).map_err(BoltError::policy)?;
    if out.status.success() {
        return Ok(());
    }
    let hint = if args.contains(&"-s") { "\nHint: configure SSH/GPG signing in Git, or pass `--unsigned` for an unsigned tag." } else { "" };
    Err(BoltError::policy(format!("git tag failed: {}{hint}", stderr_line(&out.stderr))))
}

/// Creates an annotated tag on `rev` that states the digest of the commit and that of its files.
pub fn create(repo: &mut GitRepo, name: &str, rev: &str, opts: &NewTag) -> Result<String, BoltError> {
    check_new_name(repo, name)?;
    let (commit, files, digest) = measure(repo, rev, opts.stamp)?;
    let (files, digest) = (Digest::new(files), Digest::new(digest));
    let tag = if opts.digest_name { format!("{name}+b3-{}", digest.text()) } else { name.to_owned() };
    let message = opts.message.as_deref().unwrap_or(name).trim_end_matches('\n');
    if message.lines().any(|line| line.starts_with(TREE_LINE) || line.starts_with(COMMIT_LINE)) || signed_part(message.as_bytes()).len() < message.len() {
        return Err(BoltError::policy(format!(
            "the message must not have a `{TREE_LINE}`, `{COMMIT_LINE}` or `-----BEGIN ... SIGNATURE-----` line of its own"
        )));
    }
    let lines = format!("{TREE_LINE} {files}\n{COMMIT_LINE} {digest}\n");
    let message = if message.is_empty() { lines } else { format!("{message}\n\n{lines}") };
    let commit_hex = commit.to_hex();
    // `tag.forceSignAnnotated` would sign it all the same.
    let mut args = if opts.sign { vec!["tag", "-s"] } else { vec!["-c", "tag.gpgSign=false", "-c", "tag.forceSignAnnotated=false", "tag", "-a"] };
    args.extend(["--cleanup=verbatim", "-F", "-", "--", &tag, &commit_hex]);
    git_tag(repo, &args, Some(&message))?;

    // Once others have it, a tag cannot be taken back. It is not deleted here: by now it could be the tag of someone else.
    let created = repo.exact_ref(&format!("refs/tags/{tag}")).map_err(BoltError::policy)?.ok_or_else(|| BoltError::policy("git tag created no tag"))?;
    let (_, raw) = repo.read_object(&created)?;
    if read_tag_object(&raw).is_ok_and(|written| (written.files, written.commit) == (Some(files), Some(digest))) {
        return Ok(tag);
    }
    let shown = sanitize_for_tty(&tag);
    Err(BoltError::policy(format!("tag {shown:?} does not state the digests that it was to state. Do not publish it: `git tag -d` deletes it")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base32::encode;
    use crate::git::TestRepo;
    use crate::hex::to_hex;

    fn tag(message: &str) -> Vec<u8> {
        format!("object {}\ntype commit\ntag v1\ntagger A <a@e> 1 +0000\n\n{message}", "1".repeat(40)).into_bytes()
    }

    #[test]
    fn tag_name_recognizes_local_and_remote_tag_refs() {
        assert_eq!(tag_name("refs/tags/v1.4.0"), Some("v1.4.0"));
        assert_eq!(tag_name("FETCH_HEAD:refs/tags/v1.4.0"), Some("v1.4.0"));
        assert_eq!(tag_name("refs/remotes/origin/tags/v1.4.0"), Some("v1.4.0"));
        assert_eq!(tag_name("refs/remotes/upstream/tags/releases/v1.4.0"), Some("releases/v1.4.0"));
        assert_eq!(tag_name("FETCH_HEAD:refs/remotes/origin/tags/v1.4.0"), Some("v1.4.0"));
        for non_tag in [
            "refs/tags/",
            "refs/heads/v1.4.0",
            "refs/remotes/origin/main",
            "refs/remotes/origin/tags/",
            "refs/remotes//tags/v1.4.0",
            "refs/remotes/a/b/tags/v1.4.0",
        ] {
            assert_eq!(tag_name(non_tag), None, "{non_tag}");
        }
    }

    #[test]
    fn lines_of_every_format_are_read() {
        let (tree, commit) = ([0xaa; 32], [0xbb; 32]);
        for format in [Format::B31, Format::V3, Format::H1] {
            let (tree, commit) = (Digest { format, bytes: tree }, Digest { format, bytes: commit });
            let parsed = read_tag_object(&tag(&format!("Release\n\nBolt-Tree: {tree}\nBolt-Commit: {commit}\n"))).unwrap();
            assert_eq!((parsed.files, parsed.commit), (Some(tree), Some(commit)));
            assert_eq!((parsed.inner_name.as_str(), parsed.signed), ("v1", false));
        }
    }

    #[test]
    fn whoever_has_signed_is_named_as_the_programs_say() {
        let ssh = |name: &str| format!("Good \"git\" signature for {name} with ED25519 key SHA256:abc\n");
        let gpg = |name: &str| format!("gpg: Signature made today\ngpg:                issuer \"x\"\ngpg: Good signature from \"{name}\" [ultimate]\n");
        for name in ["releases@example.org", "A U Thor <a@example.org>", "One with \"Two\" <a@example.org>"] {
            assert_eq!((signer(&ssh(name)), signer(&gpg(name))), (Some(name), Some(name)));
        }
        for said in [ssh(""), gpg(""), "gpgsm: Good signature from \"/CN=x\"".to_owned(), String::new()] {
            assert_eq!(signer(&said), None, "{said}");
        }
    }

    /// Only the last paragraph counts. It ends where Git takes the signature to start, and a line of blanks
    /// separates paragraphs.
    #[test]
    fn the_last_paragraph_in_front_of_the_signature_counts() {
        let (right, wrong) = (encode(&[0xbb; 32], 1), encode(&[0xcc; 32], 1));
        let lines = format!("Bolt-Commit: b3:{right}\n");
        let other = format!("Bolt-Commit: b3:{wrong}\n");
        let ssh = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n";
        for (message, signed) in [
            (lines.clone(), false),
            (format!("Example:\nBolt-Commit: no-digest\n\n{lines}"), false),
            (format!("{other} \t\r\n{lines}\r\n  \n"), false),
            (format!("{lines}{ssh}"), true),
            (format!("{lines}{ssh}{other}"), true),
            (format!("{other}-----BEGIN CHANGELOG-----\nx\n\n{lines}{ssh}"), true),
            (format!("{other}-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{lines}-----BEGIN PGP SIGNATURE-----\n"), true),
            (format!("{other}-----BEGIN SSH SIGNATURE-----\n\n{lines}{ssh}"), true),
        ] {
            let parsed = read_tag_object(&tag(&message)).unwrap_or_else(|e| panic!("{message}: {e}"));
            assert_eq!(parsed.commit, Some(Digest::new([0xbb; 32])), "{message}");
            assert_eq!(parsed.signed, signed, "{message}");
        }
        assert!(digest_lines(&tag("Bolt-Tree: an example\n\nThe last paragraph.\n")).next().is_none());
    }

    /// A server can say that a tag is on the pinned commit, and then send one that is on another.
    #[test]
    fn a_signed_tag_on_another_commit_does_not_count() {
        let mut test = TestRepo::new();
        let one = test.commit(test.tree(&[]), &[], "one");
        let two = test.commit(test.tree(&[]), &[one], "two");
        let digest = Verifier::new(&mut test.repo, false).digest(&one, Scope::Commit, Format::B31).unwrap();
        let signature = "-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----";
        let tag =
            format!("object {}\ntype commit\ntag v1\ntagger x <x@example.org> 1 +0000\n\n{COMMIT_LINE} {}\n{signature}\n", one.to_hex(), Digest::new(digest));
        let tag = test.write(ObjKind::Tag, tag.as_bytes());
        assert!(test.repo.run_output(["update-ref", "refs/tags/v1", &tag.to_hex()]).unwrap().status.success());
        let mut why = |commit| find_signed_tag(&mut Verifier::new(&mut test.repo, false), commit, Scope::Commit).unwrap_err().message().to_owned();
        assert!(why(&one).contains("(v1: "), "the tag on this one is looked at: {}", why(&one));
        assert!(why(&two).contains("there is no tag on it"), "{}", why(&two));
    }

    /// `VerifyScope::TreeOnly` checks files; `VerifyScope::Commit { require_stamp: true }` enforces a complete stamp.
    #[test]
    fn a_stamp_that_was_not_looked_at_is_not_passed_over() {
        let mut test = TestRepo::new();
        let commit = test.commit(test.tree(&[]), &[], "one");
        let files = Verifier::new(&mut test.repo, false).digest(&commit, Scope::Tree, Format::B31).unwrap();
        let tag = format!("object {}\ntype commit\ntag v1\ntagger x <x@example.org> 1 +0000\n\n{TREE_LINE} {}\n", commit.to_hex(), Digest::new(files));
        let tag = test.write(ObjKind::Tag, tag.as_bytes());
        assert!(test.repo.run_output(["update-ref", "refs/tags/v1", &tag.to_hex()]).unwrap().status.success());
        let mut verified = |scope| verify_tag_named(&mut test.repo, "v1", TagRules { signature: false, scope }, false);
        assert_eq!(verified(VerifyScope::TreeOnly).unwrap().digest, Digest::new(files));
        assert!(verified(VerifyScope::Commit { require_stamp: true }).unwrap_err().message().contains("has no complete stamp"));
    }

    #[test]
    fn malformed_lines_are_refused() {
        let digest = encode(&[0xbb; 32], 1);
        for lines in [
            format!("Bolt-Commit: b3:{digest}\nBolt-Commit: b3:{digest}\n"),
            format!("Bolt-Commit: sha256:{}\n", to_hex(&[0xbb; 32])),
            format!("Bolt-Commit:b3:{digest}\n"),
            format!("Bolt-Commit: b3:{digest} \n"),
            format!("Bolt-Tree: {digest}\n"),
            "Bolt-Tree: \n".to_owned(),
        ] {
            assert!(read_tag_object(&tag(&format!("Release\n\n{lines}"))).is_err(), "{lines}");
        }
        let mut latin1_tagger = tag(&format!("Bolt-Tree: b3:{digest}\n"));
        let at = latin1_tagger.windows(9).position(|w| w == b"tagger A ").unwrap() + 7;
        latin1_tagger[at] = 0xe9;
        assert!(read_tag_object(&latin1_tagger).is_ok_and(|tag| tag.files.is_some()));
    }
}
