//! The two files in `.bolt/` (`SPEC.md §7`): `policy`, which people write, and `pins.lock`, which
//! `git bolt lock` writes.

use crate::digest::{Digest, Format, Scope};
use crate::fsutil::{Durable, parent_or_dot, read_text_file, refuse_symlink, write_whole};
use crate::git::GitOid;
use crate::text::sanitize_for_tty;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

pub const POLICY_PATH: &str = ".bolt/policy";
pub const LOCKFILE_PATH: &str = ".bolt/pins.lock";

const POLICY_HEADER: &str = "# git-bolt-policy-v3";
const POLICY_HEADERS: [(&str, bool); 2] = [(POLICY_HEADER, false), ("# git-bolt-policy-v2", true)];
const LOCKFILE_HEADER: &str = "# git-bolt-pins-v5";
/// The first line shows the format of the digests and whether column 1 holds host-neutral URLs
/// (`legacy_repo = false`, v5+) or legacy GitHub `owner/name` (`legacy_repo = true`, v2..=v4).
/// Only the current format (`# git-bolt-pins-v5`) is written.
const LOCKFILE_HEADERS: [(&str, Format, bool); 4] = [
    (LOCKFILE_HEADER, Format::B31, false),
    ("# git-bolt-pins-v4", Format::B31, true),
    ("# git-bolt-pins-v3", Format::V3, true),
    ("# git-bolt-pins-v2", Format::H1, true),
];

/// The only white space in a policy. Rust's `trim` would take more, such as a no-break space.
const BLANK: [char; 2] = [' ', '\t'];

/// Reads `owner/name`, the legacy GitHub Actions shorthand (case-insensitive on GitHub).
pub fn repo_name(text: &str) -> Result<String, String> {
    let is_part = |part: &str| {
        !matches!(part, "" | "." | "..") && !part.starts_with('-') && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    };
    match text.split_once('/') {
        Some((owner, name)) if is_part(owner) && is_part(name) => Ok(text.to_ascii_lowercase()),
        _ => Err(format!("expected <owner>/<name>, not {:?}", sanitize_for_tty(text))),
    }
}

/// Expands a GitHub `owner/name` shorthand into its canonical `https://github.com/<owner>/<name>` URL.
/// Used only by the `.github/workflows` scanner, legacy `v2..=v4` files, and legacy `--map owner/name=...`.
pub fn github_repo_url(text: &str) -> Result<String, String> {
    Ok(format!("https://github.com/{}", repo_name(text)?))
}

/// Validates a TCP port string: `1..=65535` in canonical decimal form (no leading zero or sign).
fn valid_port(port: &str) -> bool {
    !port.is_empty() && !port.starts_with('0') && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Validates a non-bracketed hostname or IPv4 address (dot-separated RFC 1123 labels; no trailing root dot).
fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host
            .split('.')
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Validates a lowercased `host[:port]` or `[ipv6][:port]` authority suffix and returns the host part.
fn parse_hostport(hostport: &str) -> Option<&str> {
    if let Some(after_open) = hostport.strip_prefix('[') {
        let (addr, rest) = after_open.split_once(']')?;
        addr.parse::<std::net::Ipv6Addr>().ok()?;
        if !rest.is_empty() && !rest.strip_prefix(':').is_some_and(valid_port) {
            return None;
        }
        return Some(&hostport[..addr.len() + 2]);
    }
    let host = match hostport.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return None,
        None => hostport,
    };
    valid_hostname(host).then_some(host)
}

/// Validates and canonicalizes an explicit, host-neutral repository URL (`https://`, `http://`,
/// `ssh://`, `git://`, or `file://`). Rejects bare `owner/name` (no implicit default host),
/// whitespace/control bytes, queries/fragments, passwords, malformed hosts/ports, and `.`/`..` path traversal.
/// Lowercases scheme and host, strips trailing `/` and `.git`, and preserves path case on
/// arbitrary Git servers. On `github.com` the path is lowercased too: GitHub does not tell
/// `Owner/Name` from `owner/name`, and the workflow scanner writes lowercase.
pub fn repo_url(text: &str) -> Result<String, String> {
    let bad = || format!("expected a repository URL with an explicit scheme (`https://`, `ssh://`, `git://`, `file://`), not {:?}", sanitize_for_tty(text));
    if text.is_empty() || text.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'?' | b'#' | b'\\')) {
        return Err(bad());
    }
    let Some((raw_scheme, rest)) = text.split_once("://") else {
        return Err(bad());
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "https" | "http" | "ssh" | "git" | "file") {
        return Err(bad());
    }
    let clean_path = |raw: &str| -> Result<String, String> {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() || trimmed.split('/').any(|seg| matches!(seg, "" | "." | "..")) {
            return Err(bad());
        }
        let stripped = trimmed.strip_suffix(".git").unwrap_or(trimmed).trim_end_matches('/');
        if stripped.is_empty() || stripped.split('/').any(|seg| matches!(seg, "" | "." | "..")) {
            return Err(bad());
        }
        Ok(stripped.to_owned())
    };
    if scheme == "file" {
        let Some(after_slash) = rest.strip_prefix('/') else {
            return Err(bad());
        };
        return Ok(format!("file:///{}", clean_path(after_slash)?));
    }
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(bad());
    };
    let (canon_auth, host_only) = if let Some((user, hostport)) = authority.split_once('@') {
        if scheme != "ssh" || user.is_empty() || user.starts_with('-') || user.contains(':') || hostport.is_empty() {
            return Err(bad());
        }
        let lower_hp = hostport.to_ascii_lowercase();
        (format!("{user}@{lower_hp}"), lower_hp)
    } else {
        if authority.is_empty() {
            return Err(bad());
        }
        let lower_hp = authority.to_ascii_lowercase();
        (lower_hp.clone(), lower_hp)
    };
    let Some(host_part) = parse_hostport(&host_only) else {
        return Err(bad());
    };
    let lower_path;
    let path = if host_part == "github.com" {
        lower_path = path.to_ascii_lowercase();
        lower_path.as_str()
    } else {
        path
    };
    let canon_path = clean_path(path)?;
    Ok(format!("{scheme}://{canon_auth}/{canon_path}"))
}

/// Parses a repository target: accepts an explicit host-neutral URL, or (when `legacy_repo` is true)
/// a legacy GitHub `owner/name` shorthand mapped to `https://github.com/<owner>/<name>`.
fn parse_repo(text: &str, legacy_repo: bool) -> Result<String, String> {
    if legacy_repo { github_repo_url(text) } else { repo_url(text) }
}

/// What `.bolt/policy` asks for. Without that file, every action needs a row in the lockfile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// `unlisted = ignore`
    pub ignore_unlisted: bool,
    pub pins: BTreeMap<String, Scope>,
    pub signed_tags: BTreeMap<String, Scope>,
}

/// The digest of an action, and what it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub scope: Scope,
    pub digest: Digest,
}

/// The rows of a lockfile, by repository and ID.
pub type Lockfile = BTreeMap<(String, GitOid), Row>;

/// What the policy and the lockfile ask of an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Asked {
    /// The lockfile has to have a row for it, with at least this scope.
    pub(super) row: Option<Scope>,
    /// A signed tag has to state a digest of this scope.
    pub(super) signed_tag: Option<Scope>,
}

impl Policy {
    pub(super) fn asks(&self, repo: &str, lockfile: &Lockfile) -> Asked {
        let (pin, signed_tag) = (self.pins.get(repo).copied(), self.signed_tags.get(repo).copied());
        let without_rule = signed_tag.is_none() && (!self.ignore_unlisted || lockfile.keys().any(|(locked, _)| locked == repo));
        Asked { row: pin.or(without_rule.then_some(Scope::Tree)), signed_tag }
    }
}

/// Reads the first line with `header`, and the others with `line`, without those that are empty or a
/// comment.
fn read_lines<H: Copy>(path: &Path, header: impl FnOnce(&str) -> Result<H, String>, mut line: impl FnMut(H, &str) -> Result<(), String>) -> Result<(), String> {
    let text = read_text_file(path)?;
    let blame = |n: usize, why: String| format!("{}:{}: {why}", path.display(), n + 1);
    let mut lines = text.split('\n').map(|text| text.strip_suffix('\r').unwrap_or(text)).enumerate();
    let first = header(lines.next().map_or("", |(_, text)| text)).map_err(|why| blame(0, why))?;
    for (n, text) in lines.filter(|(_, text)| !text.is_empty() && !text.starts_with('#')) {
        line(first, text).map_err(|why| blame(n, why))?;
    }
    Ok(())
}

pub fn parse_policy(path: &Path) -> Result<Policy, String> {
    let mut policy = Policy::default();
    let mut unlisted = false;
    let header = |line: &str| {
        POLICY_HEADERS.iter().find(|(h, _)| *h == line).map(|(_, legacy)| *legacy).ok_or_else(|| format!("the first line has to be `{POLICY_HEADER}`"))
    };
    read_lines(path, header, |legacy_repo, line| {
        let line = line.trim_matches(BLANK);
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some((what, value)) = line.split_once('=').filter(|(what, _)| what.trim_end_matches(BLANK) == "unlisted") {
            policy.ignore_unlisted = match value.trim_start_matches(BLANK) {
                "error" => false,
                "ignore" => true,
                _ => return Err(format!("`{what}=` has to be `error` or `ignore`")),
            };
            return if std::mem::replace(&mut unlisted, true) { Err("a second line with `unlisted`".to_owned()) } else { Ok(()) };
        }
        let words: Vec<&str> = line.split(BLANK).filter(|word| !word.is_empty()).collect();
        let (kind, repo, scope) = match words[..] {
            [kind @ ("pin" | "signed-tag"), repo] => (kind, repo, Scope::Tree),
            [kind @ ("pin" | "signed-tag"), repo, scope] => (kind, repo, scope.parse()?),
            _ => {
                return Err("expected `pin` or `signed-tag`, then <repo-url>, and then `tree`, `commit` or nothing; or `unlisted = error|ignore`".to_owned());
            }
        };
        let rules = if kind == "pin" { &mut policy.pins } else { &mut policy.signed_tags };
        if rules.insert(parse_repo(repo, legacy_repo)?, scope).is_some() { Err(format!("a second `{kind}` rule for {repo}")) } else { Ok(()) }
    })?;
    Ok(policy)
}

/// Parses a lockfile and also reports whether its header is already the current version (`# git-bolt-pins-v5`).
pub fn parse_lockfile_with_version(path: &Path) -> Result<(Lockfile, bool), String> {
    let mut rows = Lockfile::new();
    let mut is_current = false;
    let header = |line: &str| {
        let known = LOCKFILE_HEADERS.iter().find(|(header, _, _)| *header == line);
        is_current = line == LOCKFILE_HEADER;
        known.map(|(_, format, legacy)| (*format, *legacy)).ok_or_else(|| format!("the first line has to be `{LOCKFILE_HEADER}`"))
    };
    read_lines(path, header, |(format, legacy_repo), line| {
        let (key, row) = parse_row(line, format, legacy_repo)?;
        match rows.insert(key, row) {
            Some(other) if other != row => Err("another row says something else about the same pin".to_owned()),
            _ => Ok(()),
        }
    })?;
    Ok((rows, is_current))
}

pub fn parse_lockfile(path: &Path) -> Result<Lockfile, String> {
    parse_lockfile_with_version(path).map(|(rows, _)| rows)
}

fn parse_row(line: &str, format: Format, legacy_repo: bool) -> Result<((String, GitOid), Row), String> {
    let columns: Vec<&str> = line.split('\t').collect();
    let (repo, id, scope, digest) = match (&columns[..], format) {
        ([repo, id, scope, digest], Format::B31) => (repo, id, *scope, *digest),
        // Before version 6, the last two were one.
        ([repo, id, last], Format::V3 | Format::H1) => {
            let (scope, digest) = last.split_once(':').ok_or("expected `tree:` or `commit:` before the digest")?;
            (repo, id, scope, digest)
        }
        _ => return Err("expected <repo-url>, an ID, `tree` or `commit`, and a digest, with one tab between them".to_owned()),
    };
    let digest: Digest = digest.parse()?;
    if digest.format != format {
        return Err(format!("{digest} is a digest of another version than the first line says"));
    }
    Ok(((parse_repo(repo, legacy_repo)?, GitOid::from_hex_auto(id)?), Row { scope: scope.parse()?, digest }))
}

pub fn write_lockfile(path: &Path, rows: &Lockfile) -> Result<(), String> {
    let dir = parent_or_dot(path);
    refuse_symlink(dir)?;
    fs::create_dir_all(dir).map_err(|e| format!("create directory {}: {e}", dir.display()))?;
    let lines: String = rows.iter().map(|((repo, id), row)| format!("{repo}\t{}\t{}\t{}\n", id.to_hex(), row.scope.as_str(), row.digest)).collect();
    write_whole(path, None, Durable::Yes, |file| write!(file, "{LOCKFILE_HEADER}\n{lines}").map_err(|e| format!("write {}: {e}", path.display())))
}
