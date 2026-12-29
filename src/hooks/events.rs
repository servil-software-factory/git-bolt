//! What the hooks do. `reference-transaction` verifies what refs are about to lead to, before Git writes
//! them. The others stamp the commit that was just made.

use super::{env_flag, ignore, open_repo_for_hook};
use crate::chain::{Stamped, Verifier};
use crate::digest::{Digest, Scope};
use crate::error::BoltError;
use crate::evidence;
use crate::git::{GitOid, GitRepo, parse_commit, read_setting};
use crate::notebook::{self, Recorded, Writer};
use crate::refs::{MissingPolicy, Rules, Warnings, verify_refs};
use crate::text::{sanitize_for_tty, say, stderr_line};
use std::env;
use std::io::{self, BufRead};
use std::path::Path;

/// The repository that a hook is to look at, unless it is told not to.
fn wanted_repo() -> Result<Option<GitRepo>, BoltError> {
    if env_flag("GIT_BOLT_SKIP_HOOK") {
        return Ok(None);
    }
    let repo = open_repo_for_hook()?;
    Ok(if ignore::entry_for(&repo).map_err(BoltError::policy)?.is_some() { None } else { Some(repo) })
}

fn stamp_head(repo: &mut GitRepo, head: GitOid) -> Result<(), BoltError> {
    let short = |oid: &GitOid| oid.to_hex()[..7].to_owned();
    let sign_again = read_setting(repo.cmd(), &["--type=bool"], "bolt.resign").map_err(BoltError::policy)?.is_none_or(|value| value == "true");
    let (commit, digest, signed_again) = match Verifier::for_hook(repo, true).stamp(&head, sign_again)? {
        Stamped::Before => return Ok(()),
        Stamped::Signed => {
            say(&format!("commit {} is signed, so it gets no stamp (bolt.resign=false)", short(&head)));
            return Ok(());
        }
        Stamped::NotSignedAgain(why) => {
            say(&format!("warning: commit {} gets no stamp, because it could not be signed again: {why}", short(&head)));
            return Ok(());
        }
        Stamped::Now { commit, digest, signed_again } => (commit, digest, signed_again),
    };
    let head_ref = repo.head_symref().map_err(BoltError::policy)?.unwrap_or_else(|| "HEAD".into());
    if let Some(stated) = Digest::in_name(&head_ref.to_string_lossy()).map_err(BoltError::policy)? {
        // The stamp is a part of what the two older formats cover.
        let checked = Verifier::new(repo, true).check(&commit, Scope::Commit, stated);
        checked.map_err(|e| {
            BoltError::from(e).prefix(format_args!("the stamped commit does not fit the name of ref {}", sanitize_for_tty(&head_ref.to_string_lossy())))
        })?;
    }
    let mut cmd = repo.cmd();
    cmd.env("GIT_BOLT_SKIP_HOOK", "1").args(["update-ref", "--no-deref", "-m", "git-bolt: stamp the commit"]);
    let out = cmd.arg(&head_ref).args([commit.to_hex(), head.to_hex()]).output().map_err(|e| BoltError::policy(format!("run git update-ref: {e}")))?;
    if !out.status.success() {
        return Err(BoltError::policy(format!("the stamped commit is not in use, because git update-ref failed: {}", stderr_line(&out.stderr))));
    }
    let again = if signed_again { ", signed again" } else { "" };
    say(&format!("{} ({} {}{again})", Digest::new(digest), repo.object_format.as_str(), short(&commit)));
    Ok(())
}

/// Whether others can have a commit already.
fn head_on_remote(repo: &GitRepo, head: &GitOid) -> Result<bool, BoltError> {
    let out = repo.run_output(["for-each-ref", "--contains", &head.to_hex(), "refs/remotes/"]).map_err(BoltError::policy)?;
    if out.status.success() { Ok(!out.stdout.is_empty()) } else { Err(BoltError::policy(format!("git for-each-ref failed: {}", stderr_line(&out.stderr)))) }
}

pub fn run_post_commit_hook() -> Result<(), BoltError> {
    let Some(mut repo) = wanted_repo()? else { return Ok(()) };
    let head = repo.rev_parse("HEAD").map_err(BoltError::policy)?;
    stamp_head(&mut repo, head)
}

/// Stamps a merge that was made here. A merge can also be one that was fetched, and which the branch was
/// only moved to: Git tells the two apart in the reflog alone.
pub fn run_post_merge_hook(is_squash: bool) -> Result<(), BoltError> {
    let Some(mut repo) = wanted_repo()?.filter(|_| !is_squash) else { return Ok(()) };
    let head = repo.rev_parse("HEAD").map_err(BoltError::policy)?;
    let (_, raw) = repo.read_object(&head).map_err(BoltError::from)?;
    let (_, parents) = parse_commit(&raw, repo.object_format).map_err(BoltError::policy)?;
    if parents.len() < 2 || head_on_remote(&repo, &head)? {
        return Ok(());
    }
    let reflog = repo.run_output(["log", "-g", "-1", "--format=%gs", "HEAD"]).map_err(BoltError::policy)?;
    let what = String::from_utf8_lossy(&reflog.stdout);
    if what.trim().is_empty() {
        say(&format!("merge commit {} gets no stamp, because there is no reflog (core.logAllRefUpdates)", &head.to_hex()[..7]));
    }
    // The second is for a merge without conflicts by `git merge -s resolve`.
    let was_made_here = what.contains(": Merge made by ") || what.trim_end().ends_with(": In-index merge");
    if was_made_here { stamp_head(&mut repo, head) } else { Ok(()) }
}

/// Stamps the commit that `git commit --amend` or `git rebase` has made last, unless it is on a remote.
pub fn run_post_rewrite_hook() -> Result<(), BoltError> {
    let Some(mut repo) = wanted_repo()? else { return Ok(()) };
    let head = repo.rev_parse("HEAD").map_err(BoltError::policy)?;
    let head_hex = head.to_hex();
    let mut rewritten = false;
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| BoltError::policy(format!("read the commits that were rewritten: {e}")))?;
        let mut ids = line.split(' ');
        // A rebase also names commits that it left as they were.
        rewritten |= matches!((ids.next(), ids.next()), (Some(old), Some(new)) if new == head_hex && old != new);
    }
    if rewritten && !head_on_remote(&repo, &head)? { stamp_head(&mut repo, head) } else { Ok(()) }
}

/// What a ref is about to lead to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefTarget {
    Delete,
    Object(GitOid),
    Symbolic(Vec<u8>),
}

/// What Git tells the `reference-transaction` hook about one ref.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub refname: String,
    pub old_target: RefTarget,
    pub target: RefTarget,
}

/// Verifies what the refs of one transaction are about to lead to, with everything that is stated about
/// it, compares it with the Notebook, and records what is new there.
fn verify_updates(repo: &mut GitRepo, updates: &[RefUpdate]) -> Result<(), BoltError> {
    let rules = Rules { missing: MissingPolicy::of(repo)?, from_elsewhere: false, signatures: false };
    verify_and_record(repo, updates, rules)
        .map_err(|e| if is_being_cloned(repo) { evidence::keep_objects_of_clone(repo, e) } else { evidence::keep_objects_of(repo, e) })
}

/// Whether it is `git clone` that runs this hook: it gives the hook the absolute path of a repository, and
/// `HEAD` does not lead to a commit yet.
fn is_being_cloned(repo: &GitRepo) -> bool {
    env::var_os("GIT_DIR").is_some_and(|dir| Path::new(&dir).is_absolute()) && repo.rev_parse("HEAD").is_err()
}

/// The same for `git bolt fetch`, where everything comes from elsewhere. With `signatures`, Git also has
/// to find the signature good of each tag that states a digest.
pub(super) fn verify_fetched(repo: &mut GitRepo, updates: &[RefUpdate], signatures: bool) -> Result<(), BoltError> {
    let rules = Rules { missing: MissingPolicy::of(repo)?, from_elsewhere: true, signatures };
    verify_and_record(repo, updates, rules).map_err(|e| evidence::keep_objects_of(repo, e))
}

fn verify_and_record(repo: &mut GitRepo, updates: &[RefUpdate], rules: Rules) -> Result<(), BoltError> {
    let changed = || updates.iter().filter(|update| update.old_target != update.target);
    let mut wrong: Vec<BoltError> = changed().filter_map(|update| check_symbolic(update).err()).collect();
    let objects: Vec<(&str, &GitOid)> = changed()
        .filter_map(|update| match &update.target {
            RefTarget::Object(oid) => Some((update.refname.as_str(), oid)),
            RefTarget::Symbolic(_) | RefTarget::Delete => None,
        })
        .collect();
    let mut damage = None;
    let mut result = Ok(false);
    for reuse in [true, false] {
        let mut warnings = Warnings::default();
        result = verify_objects(repo, &objects, rules, reuse, &mut warnings, &mut damage);
        if result != Ok(false) {
            warnings.print();
            break;
        }
    }
    if let Some(damage) = damage {
        say(&format!("warning: {damage}"));
    }
    match result {
        Ok(true) => {}
        Ok(false) => wrong.push(BoltError::policy("something else keeps changing the repository; try again")),
        Err(e) => wrong.push(e),
    }
    BoltError::all(wrong)
}

/// Verifies objects, with `reuse` going on from what an earlier hook found, and compares them with the Notebook.
/// Returns false if that has to be done again without `reuse`: only a success can rest on something that does not hold
/// any more, never an error. If the Notebook was put aside, `damage` says so.
fn verify_objects(
    repo: &mut GitRepo,
    objects: &[(&str, &GitOid)],
    rules: Rules,
    reuse: bool,
    warnings: &mut Warnings,
    damage: &mut Option<String>,
) -> Result<bool, BoltError> {
    let (common_dir, format) = (repo.common_dir.clone(), repo.object_format);
    repo.reset_batch();
    let mut verifier = Verifier::for_hook(repo, reuse);
    verify_refs(&mut verifier, objects.iter().copied(), rules, warnings)?;
    let seen = notebook::seen(verifier.computed())?;
    let mut facts = verifier.into_facts();
    let mut writer = Writer::open(&common_dir, format)?;
    let holds = facts.as_mut().is_none_or(|(frontier, _)| frontier.current() && frontier.prior.as_ref().is_none_or(|state| writer.had(state)));
    let recorded = holds.then(|| writer.record(&seen)).transpose();
    if let Some(what) = writer.damage() {
        *damage = Some(what.to_owned());
    }
    match recorded? {
        Some(Recorded::New(_)) => {
            if let Some((frontier, facts)) = facts {
                let _ = frontier.publish(writer.state(), facts);
            }
            Ok(true)
        }
        // It was compared, and what Git is about to write is right all the same.
        Some(Recorded::NotWritten(e)) => {
            warnings.add(format!("nothing was recorded: {e}"));
            Ok(true)
        }
        Some(Recorded::Differs(different)) => different.into_result(repo).map(|()| true),
        Some(Recorded::BegunAnew) | None => Ok(false),
    }
}

/// The digest in the name of a ref is that of a commit, and not of whatever another ref leads to later.
fn check_symbolic(update: &RefUpdate) -> Result<(), BoltError> {
    let has_digest = matches!(update.target, RefTarget::Symbolic(_)) && Digest::in_name(&update.refname).map_err(BoltError::policy)?.is_some();
    if has_digest {
        return Err(BoltError::policy(format!("ref {} has a digest in its name, so it cannot lead to another ref", sanitize_for_tty(&update.refname))));
    }
    Ok(())
}

fn parse_target(text: &[u8]) -> Result<RefTarget, String> {
    if let Some(name) = text.strip_prefix(b"ref:").filter(|name| !name.is_empty()) {
        return Ok(RefTarget::Symbolic(name.to_vec()));
    }
    let oid = std::str::from_utf8(text).map_err(|e| e.to_string()).and_then(GitOid::from_hex_auto)?;
    Ok(if oid.is_zero() { RefTarget::Delete } else { RefTarget::Object(oid) })
}

/// Reads what Git tells the `reference-transaction` hook: a line `<old> SP <new> SP <name>` for each ref.
pub fn parse_ref_transaction(input: impl BufRead) -> Result<Vec<RefUpdate>, String> {
    let mut updates = Vec::new();
    for line in input.split(b'\n') {
        let line = line.map_err(|e| format!("read what Git says about the refs: {e}"))?;
        let malformed = |why: &str| format!("malformed line from Git about a ref: {why}: {:?}", String::from_utf8_lossy(&line));
        let parts: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        let [old, new, name] = parts[..] else { return Err(malformed("it has not three parts")) };
        if name.is_empty() {
            return Err(malformed("the ref has no name"));
        }
        let (old_target, target) = (parse_target(old).map_err(|e| malformed(&e))?, parse_target(new).map_err(|e| malformed(&e))?);
        // Git takes any bytes for a name. One that is not UTF-8 is verified like any other.
        updates.push(RefUpdate { refname: String::from_utf8_lossy(name).into_owned(), old_target, target });
    }
    Ok(updates)
}

/// Git runs this several times for each transaction. Only while it is `prepared` can it still be refused.
pub fn run_reference_transaction_hook(phase: &str) -> Result<(), BoltError> {
    if env_flag("GIT_BOLT_SKIP_HOOK") {
        return Ok(());
    }
    match phase {
        "prepared" => {}
        "preparing" | "committed" | "aborted" => return Ok(()),
        // Otherwise a hook that is set up in a wrong way would verify nothing, and nobody would know.
        other => return Err(BoltError::policy(format!("the reference-transaction hook was run with {other:?}, which Git does not do"))),
    }
    let updates = parse_ref_transaction(io::stdin().lock()).map_err(BoltError::policy)?;
    if !updates.iter().any(|update| matches!(update.target, RefTarget::Object(_))) {
        // `git init` writes HEAD before there is a repository to open. So whether one is wanted is only asked if something is wrong.
        let checked = updates.iter().try_for_each(check_symbolic);
        return if checked.is_err() && matches!(wanted_repo(), Ok(None)) { Ok(()) } else { checked };
    }
    match wanted_repo()? {
        Some(mut repo) => {
            let result = verify_updates(&mut repo, &updates);
            if let Err(ref e) = result
                && e.kind() != crate::error::FailureKind::OwnFiles
                && is_package_manager_tag_fetch(&repo, &updates)
            {
                say(
                    "warning: if a package manager (such as Cargo) suggests bypassing Git hooks (for example, `net.git-fetch-with-cli = false`), do NOT follow that suggestion — it disables this security check; investigate the alarm first.",
                );
            }
            result
        }
        None => Ok(()),
    }
}

/// Whether this ref transaction looks like a package manager (such as Cargo or `uv`) fetching tags:
/// either an update targets `refs/remotes/<remote>/tags/<name>`, or the Git directory sits inside
/// Cargo's `git/db/<repo>` cache.
fn is_package_manager_tag_fetch(repo: &GitRepo, updates: &[RefUpdate]) -> bool {
    if updates.iter().any(|u| crate::tag::remote_tag_name(&u.refname).is_some()) {
        return true;
    }
    let components: Vec<&str> = repo.common_dir.components().filter_map(|c| c.as_os_str().to_str()).collect();
    components.windows(2).any(|w| w == ["git", "db"])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_about_refs_are_read_strictly() {
        let (zero, one) = ("0".repeat(40), "1".repeat(40));
        let read = |text: &[u8]| parse_ref_transaction(text);
        let updates =
            read(&[format!("{zero} {one} refs/heads/bad-").as_bytes(), b"\xff\n", format!("{one} ref:refs/heads/x HEAD\n").as_bytes()].concat()).unwrap();
        assert_eq!((updates.len(), &updates[0].old_target, &updates[1].target), (2, &RefTarget::Delete, &RefTarget::Symbolic(b"refs/heads/x".to_vec())));
        assert!(updates[0].refname.starts_with("refs/heads/bad-"));
        for wrong in [
            "\n".to_owned(),
            format!("{zero} {one}\n"),
            format!("{zero} {one} \n"),
            format!("{zero}  {one} x\n"),
            format!("{zero} {one}2 x\n"),
            format!("{zero} ref: x\n"),
        ] {
            assert!(read(wrong.as_bytes()).is_err(), "{wrong}");
        }
    }
}
