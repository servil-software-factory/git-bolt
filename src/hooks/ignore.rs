//! `bolt.ignorePaths`: directories in whose repositories the hooks do nothing, for repositories that are
//! made and thrown away. Only the global and the system configuration count, so that no repository can
//! turn off its own hooks.

use crate::fsutil::home_dir;
use crate::git::{GitRepo, scrubbed_git_cmd};
use crate::text::stderr_line;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// The entries of the setting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IgnorePaths {
    /// `(raw_entry, resolved_dir)` pairs validated once during [`parse`].
    pub(super) active: Vec<(String, PathBuf)>,
    pub(super) invalid: Vec<String>,
    /// Those in the configuration of a repository, which do not count.
    pub(super) of_repositories: Vec<String>,
}

/// Whether somebody other than the system could make this path lead somewhere else, a repository for example.
fn is_link_of_a_user(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else { return false };
    #[cfg(unix)]
    let is_of_the_system = std::os::unix::fs::MetadataExt::uid(&meta) == 0;
    #[cfg(not(unix))]
    let is_of_the_system = false;
    // A junction of Windows is no symbolic link for Rust, but `read_link` knows it.
    let is_link = meta.is_symlink() || cfg!(windows) && fs::read_link(path).is_ok();
    is_link && !is_of_the_system
}

/// The directory that an entry names, without the links of the system on the way, like `/tmp` on a Mac.
/// `None` if the entry is not a valid one.
fn named_dir(entry: &str) -> Option<PathBuf> {
    let in_home = entry.strip_prefix("~/").or_else(|| entry.strip_prefix(r"~\").filter(|_| cfg!(windows)));
    let path = match in_home {
        Some(rest) => home_dir()?.join(rest.trim_start_matches(std::path::is_separator)),
        None => PathBuf::from(entry),
    };
    // What `..` means depends on symbolic links, and is never needed here.
    let is_plain = path.is_absolute() && !path.components().any(|part| part == Component::ParentDir);
    if !is_plain || path.ancestors().any(is_link_of_a_user) {
        return None;
    }
    // It need not be there yet.
    let dir = fs::canonicalize(&path).unwrap_or_else(|_| path.components().filter(|part| *part != Component::CurDir).collect());
    // A typo, or `~/$UNSET`, must not turn off the hooks for everything that the user has.
    let home = home_dir().unwrap_or_default();
    let has_home = dir.parent().is_none() || home.starts_with(&dir) || fs::canonicalize(home).is_ok_and(|home| home.starts_with(&dir));
    (!has_home).then_some(dir)
}

/// Reads the scope and the value of each setting.
fn parse(raw: &[u8]) -> IgnorePaths {
    let mut found = IgnorePaths::default();
    for pair in String::from_utf8_lossy(raw).split_terminator('\0').collect::<Vec<_>>().chunks_exact(2) {
        let entry = pair[1].trim();
        match pair[0] {
            "global" | "system" => match named_dir(entry) {
                Some(dir) => found.active.push((entry.to_owned(), dir)),
                None => found.invalid.push(entry.to_owned()),
            },
            _ => found.of_repositories.push(entry.to_owned()),
        }
    }
    found
}

pub(super) fn load(real_git: &Path, git_dir: Option<&Path>) -> Result<IgnorePaths, String> {
    let out = scrubbed_git_cmd(real_git, git_dir)
        .args(["config", "--null", "--show-scope", "--get-all", "--", "bolt.ignorePaths"])
        .output()
        .map_err(|e| format!("read bolt.ignorePaths: {e}"))?;
    match out.status.code() {
        Some(1) => Ok(IgnorePaths::default()),
        Some(0) => Ok(parse(&out.stdout)),
        _ => Err(format!("read bolt.ignorePaths failed: {}", stderr_line(&out.stderr))),
    }
}

/// The first of the entries that a Git directory is under.
pub(super) fn matching(git_dir: &Path, entries: &[(String, PathBuf)]) -> Option<String> {
    let git_dir = fs::canonicalize(git_dir).ok()?;
    entries.iter().find(|(_, dir)| git_dir.starts_with(dir)).map(|(entry, _)| entry.clone())
}

/// The entry that a repository is under, if any. This is about where its objects and refs are, and not
/// about where the files are checked out.
pub(super) fn entry_for(repo: &GitRepo) -> Result<Option<String>, String> {
    let cfg = load(&repo.real_git, Some(&repo.git_dir))?;
    // A linked worktree writes its commits and branches into the repository that it belongs to.
    Ok(matching(&repo.common_dir, &cfg.active))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;

    #[test]
    fn only_whole_paths_in_the_users_own_configuration_count() {
        let (one, two, three, root) =
            if cfg!(windows) { (r"C:\Temp", r"C:\Scratch", r"C:\Users\x", r"C:\") } else { ("/srv/scratch", "/dev/shm", "/home/x", "/") };
        let raw = format!("global\0{one}\0system\0 {two} \0local\0{three}\0global\0relative/dir\0global\0\0global\0{root}\0global\0~//\0");
        let found = parse(raw.as_bytes());
        let active_names: Vec<&str> = found.active.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(active_names, [one, two]);
        assert_eq!(found.of_repositories, [three]);
        assert_eq!(found.invalid, ["relative/dir", "", root, "~//"]);
    }

    /// Nobody but the system can change where `/bin` leads on Linux, or `/tmp` on a Mac.
    #[cfg(unix)]
    #[test]
    fn links_of_the_system_are_followed() {
        for path in ["/bin", "/etc", "/tmp", "/var", "/var/run", "/var/lock"] {
            assert!(!is_link_of_a_user(Path::new(path)), "{path}");
        }
    }

    /// None of these may turn the hooks off for everything that the user has.
    #[test]
    fn the_home_directory_what_is_above_it_and_parent_directories_are_no_entries() {
        let home = home_dir().unwrap();
        let text = |path: &Path| path.to_str().unwrap().to_owned();
        let above = home.ancestors().map(text);
        for refused in above.chain(["~", "~/", "~/.", "~/a/.."].map(str::to_owned)).chain([text(&home.join("a/../b"))]) {
            assert_eq!(named_dir(&refused), None, "{refused}");
        }
        let not_there = home.join("no-such-directory");
        assert_eq!(named_dir("~/no-such-directory/./x/"), Some(not_there.join("x")));
        assert_eq!(named_dir(&text(&not_there)), Some(not_there));
    }

    #[test]
    fn a_repository_is_under_the_directory_that_it_is_in_and_no_other() {
        let dir = TempDir::create("ignore").unwrap();
        let (inside, beside, outside) = (dir.path().join("scratch/one/.git"), dir.path().join("scratch2/two/.git"), dir.path().join("three/.git"));
        for path in [&inside, &beside, &outside] {
            fs::create_dir_all(path).unwrap();
        }
        let raw_entry = format!("{}/", dir.path().join("scratch").display());
        let entries = parse(format!("global\0{raw_entry}\0").as_bytes()).active;
        assert_eq!(matching(&inside, &entries).as_ref(), Some(&raw_entry));
        assert_eq!([&beside, &outside].map(|path| matching(path, &entries)), [None, None]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, symlink};
            // A link in there does not make another repository one of these.
            symlink(dir.path().join("three"), dir.path().join("scratch/link")).unwrap();
            assert_eq!(matching(&dir.path().join("scratch/link/.git"), &entries), None);
            // An entry that is a link of the user's is not valid. (All links are root's if root runs this.)
            let link = dir.path().join("link");
            symlink(dir.path().join("three"), &link).unwrap();
            if fs::symlink_metadata(&link).unwrap().uid() != 0 {
                let link_entries = parse(format!("global\0{}\0", link.to_str().unwrap()).as_bytes()).active;
                assert_eq!(matching(&outside, &link_entries), None);
            }
        }
    }
}
