//! The actions that workflows use (`SPEC.md §7`): `git bolt verify pins` compares them with
//! `.bolt/policy` and `.bolt/pins.lock`, and `git bolt lock` writes the latter.
//!
//! Each pinned commit is fetched into a temporary repository and verified there: its files, or its whole
//! history where a rule or the lockfile asks for that.

pub mod policy;
pub mod workflow;

pub use crate::fsutil::is_there;
pub use policy::{LOCKFILE_PATH, Lockfile, POLICY_PATH, Policy, Row, github_repo_url, parse_lockfile, parse_policy, repo_prefix, repo_url, write_lockfile};
pub use workflow::{Action, ActionsUsed, actions_used, scan_workflow};
use workflow::{RemoteUses, scan_checkout_locals, scan_remote_tree};

use crate::chain::{Verifier, follow_tags};
use crate::digest::{Digest, Format, Scope};
use crate::error::BoltError;
use crate::evidence::Evidence;
use crate::git::{GitOid, GitRepo, NO_HOOKS, ObjKind, resolve_real_git, run_remote, scrubbed_git_cmd};
use crate::tag::find_signed_tag;
use crate::text::{first_few, sanitize_for_tty};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Where pinned repositories are fetched from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Remotes {
    /// Exact fetch URL overrides keyed by canonical repository URL.
    pub map: BTreeMap<String, String>,
    /// Host-neutral prefix overrides keyed by canonical URL prefix ending in `/` (longest prefix wins).
    pub prefixes: BTreeMap<String, String>,
}

impl Remotes {
    /// Adds a repository override from `<repo-url>=<fetch-url>`, `<prefix/>=<base-url>`,
    /// or `<owner>/<name>=<fetch-url>`.
    pub fn add(&mut self, text: &str) -> Result<(), String> {
        let (repo, url) =
            text.split_once('=').filter(|(_, url)| !url.is_empty() && !url.ends_with("://")).ok_or_else(|| format!("expected <from>=<url>, not {text:?}"))?;
        // Git runs in a temporary directory, so a path that is meant from here has to say all of it.
        let path = Path::new(url);
        let url = if path.exists() { std::path::absolute(path).map_err(|e| format!("{url}: {e}"))?.to_string_lossy().into_owned() } else { url.to_owned() };
        if repo.ends_with('/') && repo.contains("://") {
            self.prefixes.insert(repo_prefix(repo)?, url);
        } else {
            let key = if repo.contains("://") { repo_url(repo)? } else { github_repo_url(repo)? };
            self.map.insert(key, url);
        }
        Ok(())
    }

    fn url(&self, repo: &str) -> String {
        if let Some(mapped) = self.map.get(repo) {
            return mapped.clone();
        }
        if let Some((_, target, rest)) = self
            .prefixes
            .iter()
            .filter_map(|(prefix, target)| repo.strip_prefix(prefix.as_str()).map(|rest| (prefix.len(), target, rest)))
            .max_by_key(|(len, _, _)| *len)
        {
            return if target.ends_with('/') { format!("{target}{rest}") } else { format!("{target}/{rest}") };
        }
        repo.to_owned()
    }
}

/// Hides the user name and password in a URL.
fn redact(url: &str) -> String {
    let shown = url.split_once("://").and_then(|(scheme, rest)| {
        let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        rest[..host_end].rfind('@').map(|at| format!("{scheme}://***@{}", &rest[at + 1..]))
    });
    sanitize_for_tty(shown.as_deref().unwrap_or(url))
}

/// The places in the workflows that something is about.
fn places(all: &[String]) -> String {
    first_few(all, 5)
}

/// Problems that can be seen without a fetch, each with the places that have it.
#[derive(Default)]
struct Problems(BTreeMap<String, Vec<String>>);

impl Problems {
    fn add(&mut self, action: Action, what: impl FnOnce(&Action) -> String) {
        self.0.entry(what(&action)).or_default().push(action.place);
    }

    fn into_errors(self) -> Vec<BoltError> {
        self.0.into_iter().map(|(what, at)| BoltError::policy(format!("{}: {what}", places(&at)))).collect()
    }
}

fn unpinned(action: &Action) -> String {
    format!("UNPINNED REF: `{}@{}` has to have the full ID of a commit after the `@`", action.repo, sanitize_for_tty(&action.git_ref))
}

/// Maximum transitive nesting depth when scanning remote composite actions and reusable workflows.
const MAX_TRANSITIVE_DEPTH: usize = 8;

/// A pinned commit that is to be verified.
struct Pin {
    repo: String,
    oid: GitOid,
    url: String,
    /// What names it.
    places: Vec<String>,
    /// Workflow-referenced subpaths to scan inside this commit (`None` = root `action.yml`).
    /// Empty for non-workflow pins (`--pin` or preserved Cargo/submodule lockfile rows).
    subpaths: BTreeSet<Option<String>>,
    row: Option<Row>,
    /// A signed tag has to state a digest of this scope.
    signed_tag: Option<Scope>,
    /// The digest of this scope is wanted for the lockfile.
    wanted: Option<Scope>,
}

type Pins = BTreeMap<(String, GitOid), Pin>;

/// A pin that is right.
struct Verified {
    /// By which statements.
    by: Vec<String>,
    /// The digest that was wanted.
    digest: Option<Digest>,
    /// Transitive `uses:` found inside workflow-referenced files of this commit.
    uses: RemoteUses,
}

impl Pin {
    fn new(remotes: &Remotes, repo: &str, oid: GitOid) -> Self {
        Self { repo: repo.to_owned(), oid, url: remotes.url(repo), places: Vec::new(), subpaths: BTreeSet::new(), row: None, signed_tag: None, wanted: None }
    }

    /// Fetches the commit and verifies it. If something is wrong with it, copies are kept before the
    /// temporary repository goes.
    fn verify(&self, evidence: Option<&Evidence>) -> Result<Verified, BoltError> {
        let dir = crate::fsutil::TempDir::create("pins").map_err(BoltError::policy)?;
        let whole_history = [self.row.map(|row| row.scope), self.signed_tag, self.wanted].contains(&Some(Scope::Commit));
        let git = resolve_real_git().map_err(BoltError::policy)?;
        let remote = Remote { git, dir: dir.path(), url: &self.url, whole_history };
        remote.get(&self.oid, self.signed_tag.is_some()).map_err(BoltError::policy)?;
        let mut repo = GitRepo::open_with_git_dir(dir.path()).map_err(BoltError::policy)?;
        self.verify_fetched(&mut repo).map_err(|e| match evidence {
            Some(evidence) => evidence.keep_objects_of(&mut repo, e),
            None => e,
        })
    }

    fn verify_fetched(&self, repo: &mut GitRepo) -> Result<Verified, BoltError> {
        let mut verifier = Verifier::new(repo, false);
        let (kind, commit) = follow_tags(verifier.repo, &self.oid, |_| ())?;
        if kind != ObjKind::Commit {
            return Err(BoltError::policy(format!("it is a {}, not a commit", kind.as_str())));
        }
        let mut by = Vec::new();
        if let Some(Row { scope, digest }) = self.row {
            verifier.check(&commit, scope, digest)?;
            by.push(format!("lockfile, {} {digest}", scope.as_str()));
        }
        if let Some(scope) = self.signed_tag {
            by.push(format!("tag {}", find_signed_tag(&mut verifier, &commit, scope)?));
        }
        let digest = self.wanted.map(|scope| verifier.digest(&commit, scope, Format::B31)).transpose()?;
        let uses = if self.subpaths.is_empty() {
            RemoteUses::default()
        } else {
            let origin = format!("{} -> `{}@{}`", places(&self.places), self.repo, self.oid.to_hex());
            scan_remote_tree(verifier.repo, &commit, &origin, &self.subpaths).map_err(BoltError::policy)?
        };
        Ok(Verified { by, digest: digest.map(Digest::new), uses })
    }
}

/// Verifies a few pins at a time. The results are in the order of the pins.
fn verify_all<'a>(pins: &'a Pins, evidence: Option<&Evidence>) -> Vec<(&'a Pin, Result<Verified, BoltError>)> {
    const MAX_THREADS: usize = 6;
    let pins: Vec<&Pin> = pins.values().collect();
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(pins.len()));
    std::thread::scope(|threads| {
        for _ in 0..pins.len().min(MAX_THREADS) {
            threads.spawn(|| {
                while let Some(&pin) = pins.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let result = pin.verify(evidence).map_err(|e| e.prefix(format_args!("{}: `{}@{}`", places(&pin.places), pin.repo, pin.oid.to_hex())));
                    results.lock().expect("no thread panics while it holds this").push((pin, result));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("no thread panics while it holds this");
    results.sort_by_key(|(pin, _)| (&pin.repo, pin.oid));
    results
}

/// What `git bolt verify pins` found, if everything is right.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub files: usize,
    /// Each action that was verified, with what says that it is right.
    pub verified: Vec<String>,
    /// How many actions were not looked at, because the policy says `unlisted = ignore`.
    pub unlisted: usize,
    /// Local actions that are not in the checkout, so what they use is not known.
    pub not_here: Vec<String>,
}

/// Shared transitive BFS walker for both [`verify_pins`] and [`lock_pins`].
///
/// Guarantees by construction that locking and verification walk the exact same transitive
/// GitHub Actions graph (`depth <= MAX_TRANSITIVE_DEPTH`, identical deduplication of
/// `(repo, oid, subpath)` targets, and identical `$GITHUB_WORKSPACE` local action scanning).
fn walk_pin_waves(
    mut wave: Pins,
    stop_on_error: bool,
    evidence: Option<&Evidence>,
    mut attempted: Option<&mut BTreeSet<(String, GitOid)>>,
    errors: &mut Vec<BoltError>,
    mut on_verified: impl FnMut(&Pin, Verified, usize, &mut Problems, &mut Pins, &mut BTreeSet<PathBuf>, &mut Vec<BoltError>),
) {
    let mut seen_checkout_locals: BTreeSet<PathBuf> = BTreeSet::new();
    let mut depth = 0;
    while !wave.is_empty() {
        let mut next_problems = Problems::default();
        let mut next_wave = Pins::new();
        for (pin, result) in verify_all(&wave, evidence) {
            if let Some(seen) = attempted.as_deref_mut() {
                seen.insert((pin.repo.clone(), pin.oid));
            }
            match result {
                Ok(verified) => on_verified(pin, verified, depth + 1, &mut next_problems, &mut next_wave, &mut seen_checkout_locals, errors),
                Err(e) => errors.push(e),
            }
        }
        errors.extend(next_problems.into_errors());
        if stop_on_error && !errors.is_empty() {
            break;
        }
        wave = next_wave;
        depth += 1;
    }
}

/// Verifies every action that the workflows of a checkout use (including actions invoked transitively
/// inside fetched remote composite actions and reusable workflows), and every row of the lockfile.
pub fn verify_pins(checkout: &Path, policy: &Policy, lockfile: &Lockfile, remotes: &Remotes, evidence: Option<&Evidence>) -> Result<Report, BoltError> {
    let used = actions_used(checkout).map_err(BoltError::policy)?;
    let mut report = Report { files: used.files, not_here: used.not_here, ..Report::default() };
    let mut errors = Vec::new();
    let mut verified_by: BTreeMap<(String, GitOid), Vec<String>> = BTreeMap::new();
    let mut attempted_pins: BTreeSet<(String, GitOid)> = BTreeSet::new();
    let mut scanned_targets: BTreeSet<(String, GitOid, Option<String>)> = BTreeSet::new();

    let mut queue_actions = |actions: Vec<Action>, depth: usize, problems: &mut Problems, wave: &mut Pins, report: &mut Report| {
        for action in actions {
            let asked = policy.asks(&action.repo, lockfile);
            if asked.row.is_none() && asked.signed_tag.is_none() {
                report.unlisted += 1;
                continue;
            }
            let Some(oid) = action.oid else {
                problems.add(action, unpinned);
                continue;
            };
            let key = (action.repo.clone(), oid);
            let row = lockfile.get(&key).copied();
            if asked.row.is_some_and(|scope| row.is_none_or(|row| row.scope < scope)) {
                problems.add(action, |action| {
                    let name = format!("`{}@{}`", action.repo, oid.to_hex());
                    if row.is_some() {
                        return format!(
                            "MISSING PIN: {LOCKFILE_PATH} has only the digest of the files of {name}, and a rule asks for that of its history; run `git bolt lock`"
                        );
                    }
                    format!("MISSING PIN: {LOCKFILE_PATH} has no row for {name}; look at what is new in this commit, and then run `git bolt lock`")
                });
                continue;
            }
            if !scanned_targets.insert((action.repo.clone(), oid, action.subpath.clone())) {
                if let Some(pin) = wave.get_mut(&key) {
                    pin.places.push(action.place);
                }
                continue;
            }
            if depth > MAX_TRANSITIVE_DEPTH {
                problems.add(action, |action| {
                    format!("transitive action nesting for `{}@{}` exceeds maximum depth ({MAX_TRANSITIVE_DEPTH})", action.repo, oid.to_hex())
                });
                continue;
            }
            let pin = wave.entry(key).or_insert_with(|| Pin { row, signed_tag: asked.signed_tag, ..Pin::new(remotes, &action.repo, oid) });
            pin.places.push(action.place);
            pin.subpaths.insert(action.subpath);
        }
    };

    let mut problems = Problems::default();
    let mut wave = Pins::new();
    queue_actions(used.actions, 0, &mut problems, &mut wave, &mut report);
    errors.extend(problems.into_errors());

    walk_pin_waves(
        wave,
        false,
        evidence,
        Some(&mut attempted_pins),
        &mut errors,
        |pin, verified, next_depth, next_problems, next_wave, seen_locals, errors| {
            verified_by.entry((pin.repo.clone(), pin.oid)).or_insert(verified.by);
            queue_actions(verified.uses.actions, next_depth, next_problems, next_wave, &mut report);
            match scan_checkout_locals(checkout, &verified.uses.caller_locals, seen_locals) {
                Ok(local_used) => {
                    report.not_here.extend(local_used.not_here);
                    queue_actions(local_used.actions, next_depth, next_problems, next_wave, &mut report);
                }
                Err(why) => errors.push(BoltError::policy(why)),
            }
        },
    );

    // Verify any remaining lockfile rows not reached by workflow actions (e.g., Cargo Git deps,
    // submodules, or unreferenced lockfile entries) without scanning them for `action.yml`,
    // still enforcing any `.bolt/policy` `signed-tag` or `pin <repo> commit` rule (SPEC.md §7.2).
    let mut extra_rows = Pins::new();
    for ((repo, oid), row) in lockfile {
        let key = (repo.clone(), *oid);
        if attempted_pins.contains(&key) {
            continue;
        }
        let asked = policy.asks(repo, lockfile);
        if asked.row.is_some_and(|scope| row.scope < scope) {
            errors.push(BoltError::policy(format!(
                "{LOCKFILE_PATH}: MISSING PIN: {LOCKFILE_PATH} has only the digest of the files of `{repo}@{}`, and a rule asks for that of its history; run `git bolt lock`",
                oid.to_hex()
            )));
            continue;
        }
        extra_rows.insert(key, Pin { row: Some(*row), signed_tag: asked.signed_tag, places: vec![LOCKFILE_PATH.to_owned()], ..Pin::new(remotes, repo, *oid) });
    }
    for (pin, result) in verify_all(&extra_rows, evidence) {
        match result {
            Ok(verified) => {
                verified_by.insert((pin.repo.clone(), pin.oid), verified.by);
            }
            Err(e) => errors.push(e),
        }
    }

    report.verified = verified_by.into_iter().map(|((repo, oid), by)| format!("{repo}@{} ({})", oid.to_hex(), by.join("; "))).collect();
    BoltError::all(errors).map(|()| report)
}

/// Whether a scheduled pin is a plain repository pin (no `action.yml` scan) or a GitHub Actions
/// target at either the repository root (`None`) or a subdirectory (`Some(path)`).
enum PinTarget {
    Repository,
    Action(Option<String>),
}

/// Options controlling [`lock_pins`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockOptions {
    /// Compute full commit-history digests instead of tree-only digests.
    pub whole_history: bool,
    /// Drop lockfile rows for repositories not referenced by `.github/workflows` or `extra`.
    /// By default (`false`), non-workflow rows (e.g., Cargo Git deps, submodules, self-hosted
    /// repos) are verified and preserved instead of clobbered.
    pub prune: bool,
    /// Additional explicit `(canonical_repo_url, oid)` pins to lock (e.g. via `--pin <url>@<oid>`),
    /// enabling self-hosted and non-workflow locking with zero GitHub Actions files.
    pub extra: Vec<(String, GitOid)>,
}

/// Parses a `<repo-url>@<full-oid>` argument (for `git bolt lock --pin`).
pub fn parse_pin_spec(text: &str) -> Result<(String, GitOid), String> {
    let (raw_repo, raw_oid) = text.rsplit_once('@').ok_or_else(|| format!("expected <repo-url>@<full-commit-id>, not {:?}", sanitize_for_tty(text)))?;
    let repo = repo_url(raw_repo)?;
    let oid = GitOid::from_hex_auto(raw_oid)?;
    Ok((repo, oid))
}

/// Makes the lockfile for the checkout's pinned dependencies: updates workflow-referenced repositories,
/// adds any explicit pins, and preserves & verifies non-workflow rows unless `options.prune` is set.
/// An existing digest for a `(repo, oid)` is verified before writing and is never silently replaced.
pub fn lock_pins(
    checkout: &Path,
    policy: &Policy,
    old: &Lockfile,
    options: &LockOptions,
    remotes: &Remotes,
    evidence: Option<&Evidence>,
) -> Result<Lockfile, BoltError> {
    let used = actions_used(checkout).map_err(BoltError::policy)?;
    if used.files == 0 && options.extra.is_empty() && old.is_empty() {
        return Err(BoltError::policy(format!(
            "there are no workflows in {} (.github/workflows/*.yml, or action.yml at the top), no existing {LOCKFILE_PATH}, and no `--pin` arguments",
            checkout.display()
        )));
    }
    let mut problems = Problems::default();
    let mut wave = Pins::new();
    let mut managed_repos = BTreeSet::new();
    let mut scanned_targets: BTreeSet<(String, GitOid, Option<String>)> = BTreeSet::new();
    let schedule_pin = |wave: &mut Pins, repo: &str, oid: GitOid, base_scope: Scope, place: String, target: PinTarget| {
        let rows = old.range((repo.to_owned(), GitOid::Sha1([0; 20]))..).take_while(|((r, _), _)| r == repo);
        let before = rows.map(|(_, row)| row.scope).max();
        let scope = if options.whole_history { Scope::Commit } else { base_scope.max(before.unwrap_or(base_scope)) };
        let key = (repo.to_owned(), oid);
        let row = old.get(&key).copied();
        let pin = wave.entry(key).or_insert_with(|| Pin { row, wanted: Some(scope), ..Pin::new(remotes, repo, oid) });
        pin.row = pin.row.or(row);
        pin.wanted = Some(pin.wanted.map_or(scope, |cur| cur.max(scope)));
        pin.places.push(place);
        if let PinTarget::Action(sub) = target {
            pin.subpaths.insert(sub);
        }
    };

    let mut queue_actions = |actions: Vec<Action>, depth: usize, problems: &mut Problems, wave: &mut Pins, managed: &mut BTreeSet<String>| {
        for action in actions {
            if depth == 0 {
                managed.insert(action.repo.clone());
            }
            let asked = policy.asks(&action.repo, old);
            let Some(oid) = action.oid else {
                if asked.row.is_some() || asked.signed_tag.is_some() {
                    problems.add(action, unpinned);
                }
                continue;
            };
            if asked.row.is_none() && asked.signed_tag.is_none() {
                continue;
            }
            let key = (action.repo.clone(), oid);
            if !scanned_targets.insert((action.repo.clone(), oid, action.subpath.clone())) {
                if let Some(pin) = wave.get_mut(&key) {
                    pin.places.push(action.place);
                }
                continue;
            }
            if depth > MAX_TRANSITIVE_DEPTH {
                problems.add(action, |action| {
                    format!("transitive action nesting for `{}@{}` exceeds maximum depth ({MAX_TRANSITIVE_DEPTH})", action.repo, oid.to_hex())
                });
                continue;
            }
            // If policy asks only for `signed-tag` (no lockfile row), still verify and scan its tree
            // for transitive unpinned actions without writing a lockfile row for it.
            if let Some(scope) = asked.row {
                schedule_pin(wave, &action.repo, oid, scope, action.place, PinTarget::Action(action.subpath));
            } else {
                let pin = wave.entry(key).or_insert_with(|| Pin { signed_tag: asked.signed_tag, ..Pin::new(remotes, &action.repo, oid) });
                pin.signed_tag = pin.signed_tag.or(asked.signed_tag);
                pin.places.push(action.place);
                pin.subpaths.insert(action.subpath);
            }
        }
    };

    queue_actions(used.actions, 0, &mut problems, &mut wave, &mut managed_repos);
    // `--pin repo@oid` adds explicit rows without clobbering existing rows of the same repository
    // (unless `--prune` was requested).
    for (repo, oid) in &options.extra {
        let asked = policy.asks(repo, old);
        schedule_pin(&mut wave, repo, *oid, asked.row.unwrap_or(Scope::Tree), "--pin".to_owned(), PinTarget::Repository);
    }

    let mut errors = problems.into_errors();
    let mut rows = Lockfile::new();
    if errors.is_empty() {
        walk_pin_waves(wave, true, evidence, None, &mut errors, |pin, verified, next_depth, next_problems, next_wave, seen_locals, errors| {
            if let Some((scope, digest)) = pin.wanted.zip(verified.digest) {
                rows.entry((pin.repo.clone(), pin.oid)).or_insert(Row { scope, digest });
            }
            queue_actions(verified.uses.actions, next_depth, next_problems, next_wave, &mut managed_repos);
            match scan_checkout_locals(checkout, &verified.uses.caller_locals, seen_locals) {
                Ok(local_used) => queue_actions(local_used.actions, next_depth, next_problems, next_wave, &mut managed_repos),
                Err(why) => errors.push(BoltError::policy(why)),
            }
        });
    }

    // Preserve & verify every existing non-workflow row (Cargo, submodules, self-hosted pins)
    // unless `--prune` was explicitly requested.
    if errors.is_empty() && !options.prune {
        let mut preserved = Pins::new();
        for ((repo, oid), row) in old {
            if managed_repos.contains(repo) || rows.contains_key(&(repo.clone(), *oid)) {
                continue;
            }
            let asked = policy.asks(repo, old);
            let min_scope = asked.row.unwrap_or(row.scope).max(row.scope);
            let scope = if options.whole_history { Scope::Commit } else { min_scope };
            let pin = preserved.entry((repo.clone(), *oid)).or_insert_with(|| Pin { row: Some(*row), wanted: Some(scope), ..Pin::new(remotes, repo, *oid) });
            pin.places.push(LOCKFILE_PATH.to_owned());
        }
        for (pin, result) in verify_all(&preserved, evidence) {
            match result {
                Ok(Verified { digest, .. }) => {
                    let row = pin.wanted.zip(digest).map(|(scope, digest)| Row { scope, digest });
                    rows.insert((pin.repo.clone(), pin.oid), row.expect("a digest was asked for"));
                }
                Err(e) => errors.push(e),
            }
        }
    }
    BoltError::all(errors).map(|()| rows)
}

/// Another repository, which is fetched from into a temporary one.
struct Remote<'a> {
    git: PathBuf,
    dir: &'a Path,
    url: &'a str,
    whole_history: bool,
}

impl Remote<'_> {
    fn git(&self, args: &[&str], limit: u64) -> Result<Vec<u8>, String> {
        let mut cmd: Command = scrubbed_git_cmd(&self.git, Some(self.dir));
        cmd.current_dir(self.dir).env("GIT_BOLT_SKIP_HOOK", "1").env("GIT_TERMINAL_PROMPT", "0").args(NO_HOOKS).args(args);
        run_remote(cmd, limit).map_err(|why| format!("git {} from {} failed: {why}", args[0], redact(self.url)))
    }

    fn fetch(&self, refspecs: &[String]) -> Result<(), String> {
        let depth: &[&str] = if self.whole_history { &[] } else { &["--depth=1"] };
        let refspecs: Vec<&str> = refspecs.iter().map(String::as_str).collect();
        self.git(&[&["fetch", "--no-tags", "--quiet"], depth, &["--", self.url], &refspecs].concat(), 1 << 20).map(drop)
    }

    /// The tags that lead to a commit.
    fn tags_on(&self, id: &str) -> Result<BTreeSet<String>, String> {
        // More than a million tags.
        const MAX_BYTES: u64 = 128 << 20;
        let listed = self.git(&["ls-remote", "--tags", "--", self.url], MAX_BYTES)?;
        let listed = String::from_utf8_lossy(&listed);
        let here = listed.lines().filter_map(|line| line.split_once('\t')).filter(|(oid, _)| *oid == id);
        // The server chooses the names. With one that Git cannot have, the fetch fails, and a `*` only brings
        // more tags of the same server.
        Ok(here.map(|(_, name)| name.strip_suffix("^{}").unwrap_or(name).to_owned()).collect())
    }

    /// Gets the pinned commit, and with `tags` also the tags that lead to it.
    fn get(&self, oid: &GitOid, tags: bool) -> Result<(), String> {
        self.git(&["init", "--bare", "--quiet", &format!("--object-format={}", oid.format().as_str())], 1 << 20)?;
        let id = oid.to_hex();
        let mut cached_tags = None;
        if tags {
            let found = self.tags_on(&id)?;
            let refspecs: Vec<String> = found.iter().map(|tag| format!("+{tag}:{tag}")).collect();
            if !refspecs.is_empty() {
                self.fetch(&refspecs)?;
            }
            cached_tags = Some(found);
        }
        if self.git(&["cat-file", "-e", &format!("{id}^{{commit}}")], 1 << 20).is_ok() {
            return Ok(());
        }
        let Err(refused) = self.fetch(std::slice::from_ref(&id)) else { return Ok(()) };
        // Some servers only hand out what a branch or a tag leads to, and do not count a tag object as one.
        let fallback_tags = match cached_tags {
            Some(found) => found,
            None => self.tags_on(&id)?,
        };
        match fallback_tags.first() {
            Some(tag) => self.fetch(&[format!("+{tag}:refs/bolt/pin")]),
            None if self.whole_history => self.fetch(&["+refs/heads/*:refs/bolt/heads/*".to_owned(), "+refs/tags/*:refs/bolt/tags/*".to_owned()]),
            None => Err(refused),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Remotes;

    #[test]
    fn prefix_map_preserves_file_root_and_enforces_longest_exact_and_boundaries() {
        let mut r = Remotes::default();
        r.add("https://github.com/=file:///").unwrap();
        assert_eq!(r.url("https://github.com/acme/act"), "file:///acme/act");
        assert_eq!(r.url("https://github.com.evil/acme/act"), "https://github.com.evil/acme/act");

        let mut r2 = Remotes::default();
        r2.add("https://github.com/acme/=https://mirror.internal/acme/").unwrap();
        r2.add("https://github.com/=https://wrong.internal").unwrap();
        r2.add("https://github.com/ac/=https://wrong-boundary.internal").unwrap();
        assert_eq!(r2.url("https://github.com/acme/act"), "https://mirror.internal/acme/act");
        r2.add("https://github.com/acme/act=https://exact.internal/act.git").unwrap();
        assert_eq!(r2.url("https://github.com/acme/act"), "https://exact.internal/act.git");
    }
}
