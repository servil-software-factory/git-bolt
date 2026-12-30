//! What the hooks keep for one another in `bolt-frontier/`: how much work it saves, and that nothing hides
//! behind it. A program in front of Git counts the objects that are read; no test goes by the clock.

mod support;
use git_bolt::canonical::hash_with_context;
use git_bolt::git::ObjKind;
use git_bolt::hex::to_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::*;

type Rows = BTreeMap<String, Vec<u8>>;

struct Hooked<'a> {
    repo: Repo<'a>,
    /// What was asked of `git cat-file` in the last run.
    requests: PathBuf,
}

/// Notes each object that is asked for before it hands the request on. It can also move a file when it is asked
/// for the first time, which is after git-bolt has listed the files of the repository.
#[cfg(unix)]
const COUNT_GIT: &str = r#"case "$*" in
  *'cat-file --batch-command'*)
    if test -s "$GB_REQUESTS.move"; then
      { IFS= read -r from && IFS= read -r to; } < "$GB_REQUESTS.move" && mv "$from" "$to" && rm "$GB_REQUESTS.move" || exit 2
    fi
    while IFS= read -r line; do
      printf '%s\n' "$line" >> "$GB_REQUESTS" || exit 2
      printf '%s\n' "$line"
    done | "$GB_REAL" "$@";;
  *) exec "$GB_REAL" "$@";;
esac"#;

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap().map(Result::unwrap) {
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), to).unwrap();
        }
    }
}

impl<'a> Hooked<'a> {
    fn new(sandbox: &'a Sandbox, name: &str, format: &str) -> Self {
        let repo = sandbox.repo_in(name, format);
        // From Git 2.54 on, a fetch can put packs together in the background.
        repo.git(&["config", "maintenance.auto", "false"]);
        fs::create_dir_all(sandbox.root.join("temp")).unwrap();
        #[cfg(unix)]
        script(&sandbox.root.join("count-git"), COUNT_GIT);
        Self { repo, requests: sandbox.root.join(format!("{name}-requests")) }
    }

    /// The same with two commits in a pack.
    fn packed(sandbox: &'a Sandbox, name: &str, format: &str) -> (Self, String, String) {
        let hooked = Self::new(sandbox, name, format);
        let root = hooked.repo.commit("file", "contents");
        let tip = hooked.repo.commit_all("plain");
        hooked.repo.git(&["gc", "--quiet"]);
        hooked.let_time_pass();
        (hooked, root, tip)
    }

    /// A hook goes by the timestamps of a file only if the directory was changed later than the file, and not in
    /// the same tick of the clock.
    fn let_time_pass(&self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let changed = |path: &Path| fs::metadata(path).map(|meta| (meta.ctime(), meta.ctime_nsec())).unwrap();
            let (objects, later) = (self.repo.join(".git/objects"), self.repo.join(".git/objects/later"));
            let files = fs::read_dir(&objects).unwrap().flat_map(|dir| fs::read_dir(dir.unwrap().path()).unwrap());
            let last = files.map(|file| changed(&file.unwrap().path())).max();
            while Some(changed(&objects)) <= last {
                fs::create_dir(&later).unwrap();
                fs::remove_dir(&later).unwrap();
            }
        }
    }

    fn bolt(&self) -> Command {
        let mut cmd = self.repo.command(BOLT);
        if cfg!(unix) {
            let root = &self.repo.sandbox.root;
            cmd.env("TMPDIR", root.join("temp")).env("GIT_BOLT_REAL_GIT", root.join("count-git"));
            cmd.env("GB_REAL", git_program()).env("GB_REQUESTS", &self.requests);
        }
        fs::write(&self.requests, "").unwrap();
        cmd
    }

    fn run(&self, args: &[&str]) -> Said {
        Said::by(self.bolt().args(args))
    }

    /// The hook, for these new refs.
    fn hook(&self, refs: &[(&str, &str)]) -> Said {
        Self::prepared(&mut self.bolt(), refs)
    }

    fn prepared(cmd: &mut Command, refs: &[(&str, &str)]) -> Said {
        let lines: String = refs.iter().map(|(id, name)| format!("{} {id} {name}\n", "0".repeat(id.len()))).collect();
        Said::by_with_input(cmd.args(["__hook-reference-transaction", "prepared"]), lines.as_bytes())
    }

    fn visit(&self, id: &str) {
        self.hook(&[(id, "refs/heads/probe")]).ok();
    }

    /// The same in a copy of the repository, which has nothing from an earlier hook, and what is recorded there.
    fn fresh(&self, refs: &[(&str, &str)]) -> (Said, Rows) {
        let copy = Repo { sandbox: self.repo.sandbox, dir: self.repo.sandbox.root.join("fresh") };
        fs::create_dir(&copy.dir).unwrap();
        copy_dir(&self.repo.join(".git"), &copy.join(".git"));
        for name in ["bolt-notebook", "bolt-frontier"] {
            let _ = fs::remove_dir_all(copy.join(".git").join(name));
        }
        let said = Self::prepared(copy.command(BOLT).env("GIT_BOLT_NO_CACHE", "1"), refs);
        assert!(!copy.join(".git/bolt-frontier").exists());
        let rows = rows(&copy.join(".git/bolt-notebook"), copy.format().oid_len());
        fs::remove_dir_all(&copy.dir).unwrap();
        (said, rows)
    }

    /// Everything that would be recorded without what was kept is in the Notebook, and it is the same.
    #[track_caller]
    fn has_all_of(&self, refs: &[(&str, &str)]) {
        let (said, fresh) = self.fresh(refs);
        said.ok();
        let book = self.rows();
        assert!(!fresh.is_empty() && fresh.iter().all(|(id, row)| book.get(id) == Some(row)), "the Notebook differs from a fresh one");
    }

    fn rows(&self) -> Rows {
        rows(&self.book(), self.repo.format().oid_len())
    }

    fn book(&self) -> PathBuf {
        self.repo.join(".git/bolt-notebook")
    }

    fn manifest(&self) -> PathBuf {
        self.repo.join(".git/bolt-frontier/manifest")
    }

    fn kept(&self) -> Vec<u8> {
        fs::read(self.manifest()).unwrap()
    }

    fn loose(&self, id: &str) -> PathBuf {
        self.repo.join(".git/objects").join(&id[..2]).join(&id[2..])
    }

    /// How often an object was read in the last run. Only a Unix can count that here.
    fn count(&self, id: &str) -> usize {
        fs::read_to_string(&self.requests).unwrap().lines().filter(|line| line.strip_prefix("contents ") == Some(id)).count()
    }

    #[track_caller]
    fn reads_again(&self, id: &str) {
        assert!(cfg!(not(unix)) || self.count(id) > 0, "{id} was not read again");
    }

    /// The last run read these objects and no others.
    #[track_caller]
    fn reads(&self, ids: &[&str]) {
        let requests = fs::read_to_string(&self.requests).unwrap();
        let mut read: Vec<&str> = requests.lines().filter_map(|line| line.strip_prefix("contents ")).collect();
        let mut expected = ids.to_vec();
        read.sort_unstable();
        expected.sort_unstable();
        assert!(cfg!(not(unix)) || read == expected, "read {read:#?}, and not {expected:#?}");
    }

    /// Puts an object into a pack of its own.
    fn pack(&self, id: &str) -> PathBuf {
        let mut cmd = self.repo.command(git_program());
        let name = Said::by_with_input(cmd.args(["pack-objects", "--quiet", ".git/objects/pack/pack"]), format!("{id}\n").as_bytes()).ok();
        self.repo.join(format!(".git/objects/pack/pack-{name}.pack"))
    }

    fn import(&self, stream: &str) {
        Said::by_with_input(self.repo.command(git_program()).args(["fast-import", "--quiet"]), stream.as_bytes()).ok();
    }

    #[cfg(unix)]
    fn move_during_the_next_run(&self, from: &Path, to: &Path) {
        fs::write(self.requests.with_extension("move"), format!("{}\n{}\n", from.display(), to.display())).unwrap();
    }
}

/// What is recorded in a Notebook, in `base` and `log`: the kind and the digest of each object.
fn rows(dir: &Path, oid_len: usize) -> Rows {
    const HEADER_LEN: usize = 8 + 32 + 256 * (4 + 32) + 32;
    let base = fs::read(dir.join("base")).unwrap_or_default();
    let mut all = base.get(HEADER_LEN..).unwrap_or_default().to_vec();
    let log = fs::read(dir.join("log")).unwrap_or_default();
    let mut rest = &log[..];
    while let Some((count, after)) = rest.split_first_chunk::<4>() {
        let (records, after) = after.split_at(u32::from_le_bytes(*count) as usize * (oid_len + 33));
        all.extend_from_slice(records);
        rest = &after[32..];
    }
    all.chunks_exact(oid_len + 33).map(|row| (to_hex(&row[..oid_len]), row[oid_len..].to_vec())).collect()
}

#[test]
fn a_hook_reads_only_what_is_new() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let r = Hooked::new(&sandbox, format, format);
        let commits = (0..600).map(|n| {
            format!("commit refs/heads/main\ncommitter T <t@example.org> {} +0000\ndata 3\nc{}\nM 100644 :1 d{}/f\n\n", 1700000000 + n, n % 10, n % 12)
        });
        r.import(&["blob\nmark :1\ndata 1\nx\n".to_owned()].into_iter().chain(commits).collect::<String>());
        r.repo.git(&["reset", "--hard", "-q"]);
        let old = r.repo.id("HEAD");
        r.visit(&old);
        let history = r.repo.git(&["rev-list", "HEAD"]);
        assert_eq!(history.lines().count(), 600);
        assert!(cfg!(not(unix)) || history.lines().all(|id| r.count(id) == 1), "each commit is read once");
        r.visit(&old);
        r.reads(&[]);

        // A page that is cut short or changed is not used.
        let digest = r.repo.digest(&old);
        let right = format!("refs/tags/right+b3-{}", digest.text());
        let page = r.manifest().with_file_name("pages-0");
        let whole = fs::read(&page).unwrap();
        let mut changed = whole.clone();
        let at = whole.windows(32).position(|bytes| bytes == digest.bytes).unwrap();
        changed[at] ^= 1;
        let manifest = r.kept();
        for damaged in [&whole[..whole.len() - 1], &changed] {
            fs::write(r.manifest(), &manifest).unwrap();
            fs::write(&page, damaged).unwrap();
            r.hook(&[(&old, &right)]).ok();
            r.reads_again(&old);
            r.visit(&old);
            r.reads(&[]);
        }

        let tip = r.repo.commit_all("empty");
        r.visit(&tip);
        r.reads(&[&tip]);
        let changed = r.repo.commit("d7/f", "changed");
        r.visit(&changed);
        r.reads(&["HEAD", "HEAD^{tree}", "HEAD:d7", "HEAD:d7/f"].map(|rev| r.repo.id(rev)).each_ref().map(String::as_str));
        let refs = [(changed.as_str(), &*format!("refs/tags/v1+b3-{}", r.repo.digest("HEAD").text())), (old.as_str(), "refs/heads/old")];
        r.hook(&refs).ok();
        r.reads(&[]);
        r.has_all_of(&refs);
        // What people type reads everything, whatever a hook found, and leaves nothing for the hooks.
        let kept = r.kept();
        r.run(&["verify"]).ok();
        assert!(cfg!(not(unix)) || history.lines().all(|id| r.count(id) == 1), "verify");
        assert_eq!(r.kept(), kept);
    }
}

/// What is known saves reading, but it does not answer for the rules, and what is refused changes nothing.
#[test]
fn what_is_known_is_held_to_the_rules() {
    let sandbox = Sandbox::new();
    let (r, _, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&tip);
    r.repo.git(&["config", "bolt.missing", "error"]);
    r.visit(&tip);
    r.reads(&[]);
    let (kept, rows) = (r.kept(), r.rows());
    let new = r.repo.commit_all("not recorded yet");
    let wrong = format!("refs/tags/v1+b3-{}", &wrong_digest()[3..]);
    for (refs, code, why) in [
        (vec![(tip.as_str(), "refs/remotes/origin/main")], 1, "bolt.missing=error"),
        (vec![(new.as_str(), "refs/heads/new"), (tip.as_str(), wrong.as_str())], 2, STATED),
        (vec![(tip.as_str(), "refs/tags/v1+b3-short")], 1, "malformed digest in the name"),
    ] {
        for said in [r.hook(&refs), r.fresh(&refs).0] {
            assert_has(&said.fails(code), &[why]);
        }
        assert!(r.kept() == kept && r.rows() == rows, "{refs:?}");
    }
    // The stamp of another commit is none, also for a hook that knows the commit.
    r.repo.commit("file", "of another directory");
    let copied = r.repo.raw(&r.repo.stamped("HEAD")).replacen(&r.repo.id("HEAD^{tree}"), &r.repo.id(&format!("{tip}^{{tree}}")), 1);
    let copied = r.repo.write_object("commit", copied.as_bytes());
    r.visit(&copied);
    assert_has(&r.hook(&[(&copied, "refs/remotes/origin/main")]).fails(1), &["has a stamp that was made for another commit"]);
    r.reads(&[]);
}

/// The objects that something new rests on were known, and the pack that they were in is gone.
#[test]
fn a_pack_that_is_gone_does_not_hide_behind_what_is_known() {
    let sandbox = Sandbox::new();
    let (r, _, _) = Hooked::packed(&sandbox, "repo", "sha1");
    let (tree, next) = (r.repo.id("HEAD^{tree}"), r.repo.commit_all("not in the pack"));
    r.visit(&next);
    r.visit(&next);
    r.reads(&[]);
    for file in fs::read_dir(r.repo.join(".git/objects/pack")).unwrap() {
        fs::remove_file(file.unwrap().path()).unwrap();
    }
    assert_has(&r.hook(&[(&next, "refs/heads/x")]).fails(1), &["missing git object", &tree]);
}

/// What was kept belongs to the Notebook in which it was recorded. Another one gets everything again, and
/// is compared with everything.
#[test]
fn another_notebook_gets_everything_again() {
    let sandbox = Sandbox::new();
    let (r, root, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&tip);
    let recorded = r.rows();
    assert_eq!(recorded.len(), 4);
    fs::rename(r.book(), sandbox.root.join("first")).unwrap();
    r.repo.git(&["config", "bolt.missing", "warn"]);
    let said = r.hook(&[(&tip, "refs/remotes/origin/main")]);
    assert_eq!(said.err.matches("git-bolt: warning:").count(), 1, "it is said once: {}", said.err);
    said.ok();
    assert_eq!(r.rows(), recorded);

    fs::rename(r.book(), sandbox.root.join("second")).unwrap();
    r.repo.record(ObjKind::Commit, &root, [7; 32]);
    let (before, kept) = (r.rows(), r.kept());
    assert_has(&r.hook(&[(&tip, "refs/heads/x")]).fails(2), &[RECORDED, &root]);
    assert!(r.rows() == before && r.kept() == kept);
}

/// If the Notebook rolls back to an earlier complete state (e.g. a log rename did not hit disk),
/// what an earlier hook found is no longer in the Notebook, so it is verified and recorded again.
/// A damaged or truncated log fails closed with exit code 3.
#[test]
fn what_an_older_log_lost_is_recorded_again() {
    let sandbox = Sandbox::new();
    let (r, root, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&root);
    r.visit(&tip);
    let (recorded, log) = (r.rows(), r.book().join("log"));
    let whole = fs::read(&log).unwrap();
    let first = 4 + 3 * 53 + 32;
    assert_eq!((recorded.len(), whole.len()), (4, first + 4 + 53 + 32));
    let flipped = |at: usize| {
        let mut bytes = whole.clone();
        bytes[at] ^= 1;
        bytes
    };
    for damaged in [flipped(30), flipped(first + 30), whole[..whole.len() - 1].to_vec()] {
        fs::write(&log, damaged).unwrap();
        r.hook(&[(&tip, "refs/heads/x")]).fails(3);
    }
    fs::write(&log, &whole).unwrap();
    for older in [whole[..first].to_vec(), Vec::new()] {
        r.visit(&tip);
        r.reads(&[]);
        fs::write(&log, older).unwrap();
        r.visit(&tip);
        r.reads_again(&root);
        assert_eq!(r.rows(), recorded);
    }
}

/// What `verify` and other worktrees add to the Notebook does not make a hook forget what it knows.
#[test]
fn verify_and_worktrees_extend_the_same_notebook() {
    let sandbox = Sandbox::new();
    let (r, _, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&tip);
    let next = r.repo.commit_all("verified");
    r.run(&["verify"]).ok();
    assert!(r.rows().contains_key(&next));
    r.visit(&tip);
    r.reads(&[]);

    r.repo.git(&["worktree", "add", "-q", "-b", "elsewhere", "../worktree"]);
    let there = Hooked { repo: sandbox.at("worktree"), requests: r.requests.clone() };
    let new = there.repo.commit_all("in the worktree");
    there.visit(&new);
    r.reads(&[&next, &new]);
    let own = PathBuf::from(there.repo.git(&["rev-parse", "--absolute-git-dir"]));
    assert!(own.join("HEAD").exists() && !own.join("bolt-notebook").exists() && !own.join("bolt-frontier").exists());
    assert!(r.rows().contains_key(&new));
    r.visit(&new);
    r.reads(&[]);
    r.has_all_of(&[(&new, "refs/heads/elsewhere")]);
}

/// The digests of the commits in a shallow clone are not known, so none is kept. Files and directories are.
#[test]
fn in_a_shallow_clone_only_files_and_directories_are_known() {
    let sandbox = Sandbox::new();
    let (r, _, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    let stamp = r.repo.stamped("HEAD");
    r.visit(&stamp);
    r.visit(&stamp);
    r.reads(&[]);
    let shallow = r.repo.join(".git/shallow");
    fs::write(&shallow, format!("{tip}\n{stamp}\n")).unwrap();
    for _ in 0..2 {
        r.visit(&stamp);
        r.reads(&[&stamp]);
    }
    let named = format!("refs/tags/v1+b3-{}", {
        fs::remove_file(&shallow).unwrap();
        let digest = r.repo.digest(&stamp);
        fs::write(&shallow, format!("{stamp}\n")).unwrap();
        digest.text()
    });
    let kept = r.kept();
    for said in [r.hook(&[(&stamp, &named)]), r.fresh(&[(&stamp, &named)]).0] {
        assert_has(&said.fails(1), &["the history before commit "]);
    }
    assert_eq!(r.kept(), kept);
    // Another Notebook gets all files and directories again.
    fs::rename(r.book(), sandbox.root.join("first")).unwrap();
    r.visit(&stamp);
    for rev in ["HEAD^{tree}", "HEAD:file"] {
        r.reads_again(&r.repo.id(rev));
    }
    r.has_all_of(&[(&stamp, "refs/heads/x")]);
    // A commit on it cannot get a stamp.
    r.repo.git(&["reset", "-q", "--hard", &stamp]);
    let child = r.repo.commit_all("child");
    r.run(&["__hook-post-commit"]).fails(1);
    assert_eq!(r.repo.id("HEAD"), child);
    r.repo.git(&["config", "bolt.missing", "error"]);
    assert_has(&r.hook(&[(&stamp, "refs/remotes/o/x")]).fails(1), &["covers history which is missing here (bolt.missing=error)"]);
}

#[test]
fn after_a_repack_everything_is_read_again() {
    let sandbox = Sandbox::new();
    let (r, root, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&tip);
    let next = r.repo.commit_all("new");
    r.repo.git(&["repack", "-a", "-d", "-f"]);
    r.visit(&next);
    r.reads_again(&root);
    r.has_all_of(&[(&next, "refs/heads/main")]);
    r.repo.git(&["multi-pack-index", "write"]);
    r.visit(&next);
    r.reads_again(&root);
    r.visit(&next);
    r.reads(&[]);
}

/// The hooks believe what they kept, as far as its checksum and the files of Git say that it still holds. What
/// people type does not.
#[test]
fn what_was_kept_counts_for_the_hooks_alone_and_only_while_it_holds() {
    let sandbox = Sandbox::new();
    let (r, _, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    let digest = r.repo.digest("HEAD");
    let right = format!("refs/tags/v1+b3-{}", digest.text());
    r.repo.git(&["tag", "-a", "v1", "-m", &format!("v1\n\nBolt-Commit: {digest}")]);
    r.visit(&tip);
    let honest = r.kept();
    let mut raw = honest.clone();
    let body = raw.len() - 32;
    let at = raw.windows(32).position(|bytes| bytes == digest.bytes).unwrap();
    raw[at..at + 32].copy_from_slice(&[0xde; 32]);
    fs::write(r.manifest(), &raw).unwrap();
    r.hook(&[(&tip, &right)]).ok();
    r.reads_again(&tip);

    let sum = |body: &[u8]| hash_with_context("git-bolt verified frontier v9", body);
    let longer = [&honest[..body], b"\0"].concat();
    fs::write(r.manifest(), [&longer[..], &sum(&longer)].concat()).unwrap();
    r.hook(&[(&tip, &right)]).ok();
    r.reads_again(&tip);

    let sum = sum(&raw[..body]);
    raw[body..].copy_from_slice(&sum);
    fs::write(r.manifest(), &raw).unwrap();
    r.hook(&[(&tip, &right)]).fails(2);
    r.run(&["check", "--expect", &digest.to_string()]).ok();
    r.run(&["verify"]).ok();
    assert_eq!(r.run(&["id"]).ok(), digest.text());
    r.hook(&[(&tip, &right)]).fails(2);
    // With other files in the store, or a change to one, it is not looked at.
    r.pack(&r.repo.write_object("blob", b"another"));
    r.repo.git(&["repack", "-a", "-d", "-f"]);
    r.hook(&[(&tip, &right)]).ok();
}

/// Git can have an object twice, and which one it reads can change. That does no harm if they are equal.
#[test]
fn a_loose_copy_of_a_packed_object_is_compared_with_it() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let r = Hooked::new(&sandbox, format, format);
        r.repo.commit("file", "one");
        let file = r.repo.id("HEAD:file");
        let equal = fs::read(r.loose(&file)).unwrap();
        let tip = r.repo.commit("file", "two");
        let other = fs::read(r.loose(&r.repo.id("HEAD:file"))).unwrap();
        r.repo.git(&["gc", "--quiet"]);
        r.visit(&tip);
        let kept = r.kept();
        fs::create_dir_all(r.loose(&file).parent().unwrap()).unwrap();

        // Git 2.56 streams a file from the loose copy, but reads a commit from the pack.
        fs::write(r.loose(&file), other).unwrap();
        fs::rename(r.book(), sandbox.root.join("book")).unwrap();
        let said = r.hook(&[(&tip, "refs/heads/probe")]).fails(2);
        assert_has(&said, &[&format!("there are different objects with the ID {file} here: in ")]);
        assert_eq!(r.kept(), kept, "nothing may rest on a store with two contents for one ID");
        assert!(!r.book().exists());
        fs::rename(sandbox.root.join("book"), r.book()).unwrap();

        fs::write(r.loose(&file), equal).unwrap();
        r.visit(&tip);
        r.reads(&[&file, &file]);
        r.visit(&tip);
        r.reads(&[]);
    }
}

#[test]
fn a_new_pack_keeps_what_is_known_also_where_it_repeats_an_object() {
    let sandbox = Sandbox::new();
    let (r, root, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&tip);
    let more = r.repo.commit_all("fetched");
    r.pack(&more);
    fs::remove_file(r.loose(&more)).unwrap();
    r.visit(&more);
    r.reads(&[&more]);
    let twice = r.repo.commit_all("loose, and then also in a pack");
    r.visit(&twice);
    r.pack(&twice);
    r.visit(&twice);
    r.reads(&[&twice, &twice]);
    // What an earlier hook relied on is gone, even if there is another copy.
    fs::remove_file(r.loose(&twice)).unwrap();
    r.visit(&twice);
    r.reads_again(&root);
    r.pack(&root);
    r.visit(&twice);
    r.reads(&[&root, &root]);
    r.has_all_of(&[(&twice, "refs/heads/main")]);
}

/// Eclipse and other programs in Java call a pack something else than Git does.
#[test]
fn a_pack_can_have_any_name() {
    let sandbox = Sandbox::new();
    let (r, _, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    for file in fs::read_dir(r.repo.join(".git/objects/pack")).unwrap().map(|file| file.unwrap().path()) {
        fs::rename(&file, file.with_file_name(format!("pack-{}", "5".repeat(40))).with_extension(file.extension().unwrap())).unwrap();
    }
    r.let_time_pass();
    r.visit(&tip);
    r.visit(&tip);
    r.reads(&[]);
    assert!(r.manifest().exists());
}

/// Windows does not say whether a file is still the same, so there it is read each time.
#[test]
fn a_large_file_is_no_reason_to_begin_anew() {
    let sandbox = Sandbox::new();
    let r = Hooked::new(&sandbox, "repo", "sha1");
    // A number for each byte, from a generator that makes nothing that could be compressed.
    let mut state = 1u64;
    let bytes = std::iter::repeat_with(|| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 56) as u8
    });
    fs::write(r.repo.join("large"), bytes.take(33 << 20).collect::<Vec<u8>>()).unwrap();
    let tip = r.repo.commit_all("large");
    assert!(fs::metadata(r.loose(&r.repo.id("HEAD:large"))).unwrap().len() > 32 << 20);
    r.let_time_pass();
    r.visit(&tip);
    r.visit(&tip);
    r.reads(&[]);
    assert!(r.manifest().exists());
}

/// Git adds a copy of an old object to a pack that it fetches, if others are given as changes to that one.
#[test]
fn an_ordinary_fetch_of_changes_does_not_make_the_hooks_forget() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let origin = sandbox.repo_in(&format!("{format}-origin"), format);
        let r = Hooked::new(&sandbox, format, format);
        let text: String = (0..800).map(|n| format!("different line {n:04} value {}\n", n * n)).collect();
        let first = origin.commit("file", &text);
        let base = origin.id("HEAD:file");
        let from = format!("../{format}-origin");
        let fetch = || r.repo.git(&["-c", "fetch.unpackLimit=1", "fetch", "-q", &from, "main:refs/remotes/origin/main"]);
        fetch();
        r.visit(&first);
        let next = origin.commit("file", &(text + "one more line\n"));
        fetch();
        let packs = fs::read_dir(r.repo.join(".git/objects/pack")).unwrap().map(|file| file.unwrap().path());
        let indexes: Vec<PathBuf> = packs.filter(|path| path.extension().is_some_and(|end| end == "idx")).collect();
        let copies = indexes.iter().filter(|path| r.repo.git(&["verify-pack", "-v", path.to_str().unwrap()]).lines().any(|line| line.starts_with(&base)));
        assert_eq!(copies.count(), 2, "this is about a fetch that brings a copy");
        let refs = [(next.as_str(), "refs/remotes/origin/main")];
        let temp = sandbox.root.join("temp");
        if cfg!(unix) {
            // Without a place where the copies can be compared, nothing of before is used, nothing is kept,
            // and the hook refuses rather than trust an uncompared duplicate.
            let kept = r.kept();
            fs::remove_dir(&temp).unwrap();
            assert_has(&r.hook(&refs).fails(1), &["and one of them cannot be read: "]);
            assert_eq!(r.kept(), kept);
            fs::create_dir(&temp).unwrap();
        }
        r.hook(&refs).ok();
        assert!(cfg!(not(unix)) || r.count(&base) == 2 && r.count(&first) == 0, "both copies are compared, and nothing else is read again");
        assert_eq!(fs::read_dir(&temp).unwrap().count(), 0);
        r.hook(&refs).ok();
        r.reads(&[]);
        r.has_all_of(&refs);
    }
}

/// A commit is known, and a file in it is gone or has other bytes of the same length.
#[test]
fn a_change_in_a_file_does_not_hide_behind_its_commit() {
    let sandbox = Sandbox::new();
    for change in ["gone", "other"] {
        let r = Hooked::new(&sandbox, change, "sha1");
        let tip = r.repo.commit("file", "v1");
        let file = r.repo.id("HEAD:file");
        r.visit(&tip);
        r.visit(&tip);
        r.reads(&[]);
        let rows = r.rows();
        let other = r.loose(&r.repo.write_object("blob", b"v2"));
        assert_eq!(fs::metadata(r.loose(&file)).unwrap().len(), fs::metadata(&other).unwrap().len());
        fs::remove_file(r.loose(&file)).unwrap();
        if change == "other" {
            fs::copy(other, r.loose(&file)).unwrap();
        }
        // Git itself says that a file which is gone is missing. It hands out one with other bytes.
        let refs = [(tip.as_str(), "refs/heads/main")];
        assert_has(&r.hook(&refs).fails(if change == "gone" { 1 } else { 2 }), &[if change == "gone" { "missing git object" } else { RECORDED }, &file]);
        r.reads_again(&file);
        assert_eq!(r.rows(), rows);
    }
}

#[test]
fn hooks_that_run_at_once_all_record_what_they_saw() {
    let sandbox = Sandbox::new();
    let (r, _, base) = Hooked::packed(&sandbox, "repo", "sha1");
    r.visit(&base);
    let tips: Vec<String> = (0..8).map(|n| r.repo.git(&["commit-tree", "HEAD^{tree}", "-p", &base, "-m", &format!("branch {n}")])).collect();
    let mut hooks: Vec<Command> = tips.iter().map(|_| r.bolt()).collect();
    std::thread::scope(|threads| {
        for (n, (tip, hook)) in tips.iter().zip(&mut hooks).enumerate() {
            hook.env("GB_REQUESTS", sandbox.root.join(format!("requests-{n}")));
            threads.spawn(move || Hooked::prepared(hook, &[(tip, &format!("refs/heads/branch-{n}"))]).ok());
        }
    });
    assert!(tips.iter().all(|tip| r.rows().contains_key(tip)));
    let refs: Vec<(&str, &str)> = tips.iter().map(|tip| (tip.as_str(), "refs/heads/x")).collect();
    r.has_all_of(&refs);
    r.hook(&refs).ok();
    r.hook(&refs).ok();
    r.reads(&[]);
}

/// In a store that is spread over several directories, or when it is turned off, nothing is used or kept.
#[test]
fn it_is_left_out_where_it_would_not_be_safe_and_where_nobody_wants_it() {
    let sandbox = Sandbox::new();
    let (r, root, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    let all = [root, tip.clone(), r.repo.id("HEAD^{tree}"), r.repo.id("HEAD:file")];
    let all = all.each_ref().map(String::as_str);
    r.visit(&tip);
    let kept = r.kept();
    Hooked::prepared(r.bolt().env("GIT_BOLT_NO_CACHE", "1"), &[(&tip, "refs/heads/x")]).ok();
    r.reads(&all);
    let other = sandbox.repo("other");
    let alternates = r.repo.join(".git/objects/info/alternates");
    fs::write(&alternates, format!("{}\n", other.join(".git/objects").display())).unwrap();
    r.visit(&tip);
    r.reads(&all);
    for args in [&["verify"][..], &["verify", "--read-only"], &["check"]] {
        r.run(args).ok();
        assert!(cfg!(not(unix)) || all[..2].iter().all(|id| r.count(id) > 0));
    }
    assert_eq!(r.kept(), kept);
    fs::remove_file(alternates).unwrap();
    r.visit(&tip);
    r.reads(&[]);
}

/// Git knows the empty directory by heart, so there need not be a file with it.
#[test]
fn the_empty_directory_needs_no_file() {
    let sandbox = Sandbox::new();
    let r = Hooked::new(&sandbox, "repo", "sha1");
    let tip = r.repo.commit_all("without files");
    fs::remove_file(r.loose(&r.repo.id("HEAD^{tree}"))).unwrap();
    r.visit(&tip);
    r.visit(&tip);
    r.reads(&[]);
}

/// Something else changes the files of the repository while a hook runs.
#[cfg(unix)]
#[test]
fn a_change_during_a_hook_is_noticed() {
    let sandbox = Sandbox::new();
    let away = sandbox.root.join("away");
    // A file comes that was not there at the start: nothing is kept.
    let r = Hooked::new(&sandbox, "comes", "sha1");
    let tip = r.repo.commit("file", "original");
    let file = r.loose(&r.repo.id("HEAD:file"));
    fs::rename(&file, &away).unwrap();
    r.move_during_the_next_run(&away, &file);
    r.visit(&tip);
    assert!(file.exists() && !r.manifest().exists());
    r.visit(&tip);
    r.visit(&tip);
    r.reads(&[]);

    // A file goes that an earlier hook relied on: everything is verified again before anything is recorded.
    let next = r.repo.commit_all("next");
    let (rows, kept) = (r.rows(), r.kept());
    r.move_during_the_next_run(&file, &away);
    assert_has(&r.hook(&[(&next, "refs/heads/x")]).fails(1), &["missing git object"]);
    assert_eq!((r.count(&next), away.exists()), (2, true));
    assert!(r.rows() == rows && r.kept() == kept);
    fs::rename(&away, &file).unwrap();

    // The same while a commit gets its stamp: the branch stays where it is.
    r.move_during_the_next_run(&file, &away);
    assert_has(&r.run(&["__hook-post-commit"]).fails(1), &["something else changed the repository meanwhile; try again"]);
    assert_eq!(r.repo.id("HEAD"), next);
}

/// Git gives a pack a new timestamp when an object in it is written again. That alone means nothing.
#[cfg(unix)]
#[test]
fn a_pack_with_a_new_timestamp_has_to_have_the_same_bytes() {
    let sandbox = Sandbox::new();
    let (r, root, tip) = Hooked::packed(&sandbox, "repo", "sha1");
    // It is another pack than the one with the commits, since Git would refuse to read these.
    let extra = r.repo.write_object("blob", b"no ref leads to this");
    let pack = r.pack(&extra);
    fs::remove_file(r.loose(&extra)).unwrap();
    r.visit(&tip);
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000);
    for file in [&pack, &pack.with_extension("idx")] {
        fs::File::open(file).unwrap().set_modified(time).unwrap();
        r.visit(&tip);
        r.reads(&[]);
    }
    // The list that Git can have of all packs is such a file too. The new timestamp is kept, so that nobody has to read it
    // again for the same reason.
    r.repo.git(&["multi-pack-index", "write"]);
    for _ in 0..2 {
        r.visit(&tip);
        r.let_time_pass();
    }
    r.visit(&tip);
    let before = r.kept();
    fs::File::open(r.repo.join(".git/objects/pack/multi-pack-index")).unwrap().set_modified(time).unwrap();
    r.visit(&tip);
    r.reads(&[]);
    assert_ne!(r.kept(), before);
    fs::remove_file(r.repo.join(".git/objects/pack/multi-pack-index")).unwrap();
    r.visit(&tip);

    let mut raw = fs::read(&pack).unwrap();
    raw[16] ^= 1;
    fs::remove_file(&pack).unwrap();
    fs::write(&pack, raw).unwrap();
    r.visit(&tip);
    r.reads_again(&root);
}

/// What is known goes into a few files. When there are too many, the largest stays, and the newest.
#[test]
fn many_large_steps_leave_the_beginning_and_the_end_known() {
    let sandbox = Sandbox::new();
    let r = Hooked::new(&sandbox, "repo", "sha1");
    let mut tips = Vec::new();
    for batch in 0..6 {
        let mut stream = if batch == 0 { "blob\nmark :1\ndata 1\nx\n".to_owned() } else { String::new() };
        for n in 0..if batch == 0 { 400 } else { 260 } {
            stream += &format!("commit refs/heads/main\ncommitter T <t@example.org> {} +0000\ndata 2\nc\n", 1700000000 + batch * 1000 + n);
            stream += &match (n, tips.last()) {
                (0, None) => "M 100644 :1 file\n".to_owned(),
                (0, Some(tip)) => format!("from {tip}\n"),
                _ => String::new(),
            };
            stream += "\n";
        }
        r.import(&stream);
        tips.push(r.repo.id("main"));
        r.visit(&tips[batch]);
        r.visit(&tips[batch]);
        r.reads(&[]);
    }
    let files = fs::read_dir(r.manifest().parent().unwrap()).unwrap().map(|file| file.unwrap().file_name().into_string().unwrap());
    assert_eq!(files.filter(|name| name.starts_with("pages-")).count(), 4);
    r.visit(&tips[0]);
    r.reads(&[]);
    r.has_all_of(&[(&tips[5], "refs/heads/main")]);
}

/// Stamping goes on from what the hooks know, and leaves nothing for them: it has recorded nothing.
#[test]
fn stamping_reads_only_what_is_new_and_a_false_stamp_is_found_above_what_is_known() {
    let sandbox = Sandbox::new();
    for format in ["sha1", "sha256"] {
        let (r, _, base) = Hooked::packed(&sandbox, format, format);
        r.visit(&base);
        let plain = r.repo.commit("file", "new");
        let (tree, file) = (r.repo.id("HEAD^{tree}"), r.repo.id("HEAD:file"));
        r.visit(&plain);
        r.reads(&[&plain, &tree, &file]);
        let kept = r.kept();
        r.run(&["__hook-post-commit"]).ok();
        let stamp = r.repo.id("HEAD");
        assert_ne!(stamp, plain);
        // The new commit is read back, and then verified like any other.
        r.reads(&[&plain, &stamp, &stamp]);
        assert_eq!(r.kept(), kept);
        r.repo.git(&["config", "bolt.missing", "error"]);
        let refs = [(stamp.as_str(), "refs/remotes/origin/main"), (plain.as_str(), "refs/heads/plain")];
        r.hook(&refs).ok();
        r.reads(&[&stamp]);
        r.hook(&refs).ok();
        r.reads(&[]);
        r.has_all_of(&refs);

        // What it says about its parent is compared, although all of that history is known.
        let digest = r.repo.digest(&base).text();
        let forged = r.repo.write_object("commit", r.repo.raw(&stamp).replace(&digest, &wrong_digest()[3..]).as_bytes());
        let above = r.repo.git(&["commit-tree", "HEAD^{tree}", "-p", &forged, "-m", "above"]);
        let kept = r.kept();
        for id in [&forged, &above] {
            let refs = [(id.as_str(), "refs/heads/x")];
            for said in [r.hook(&refs), r.fresh(&refs).0] {
                assert_has(&said.fails(2), &[STATED, &format!("the stamp of commit {forged} says {} for its parent {base}", wrong_digest())]);
            }
        }
        assert_eq!(r.kept(), kept);
    }
}

#[test]
fn files_directories_tags_and_merges_are_known_too() {
    let sandbox = Sandbox::new();
    let (r, _, base) = Hooked::packed(&sandbox, "repo", "sha1");
    let (tree, file) = (r.repo.id("HEAD^{tree}"), r.repo.id("HEAD:file"));
    let direct = [(tree.as_str(), "refs/tags/tree"), (file.as_str(), "refs/tags/file")];
    r.hook(&direct).ok();
    r.reads(&[&tree, &file]);
    r.hook(&direct).ok();
    r.reads(&[]);
    r.has_all_of(&direct);
    r.visit(&base);
    // A tag that states digests is read each time, and nothing below it is.
    r.repo.bolt(&["tag", "v1", "--unsigned"]).ok();
    let tag = r.repo.id("refs/tags/v1");
    r.hook(&[(&tag, "refs/tags/v1")]).ok();
    r.reads(&[&tag, &base]);

    r.repo.git(&["checkout", "-q", "-b", "side"]);
    let side = r.repo.commit("b", "side");
    r.visit(&side);
    r.repo.git(&["checkout", "-q", "main"]);
    let main = r.repo.commit("c", "main");
    r.visit(&main);
    r.repo.git(&["merge", "-q", "--no-ff", "side", "-m", "merge"]);
    let (merge, tree) = (r.repo.id("HEAD"), r.repo.id("HEAD^{tree}"));
    let refs = [(merge.as_str(), "refs/heads/main"), (side.as_str(), "refs/heads/side")];
    r.hook(&refs).ok();
    r.reads(&[&merge, &tree]);
    r.has_all_of(&refs);
    // An older commit that it rests on is gone.
    fs::remove_file(r.loose(&side)).unwrap();
    for said in [r.hook(&refs[..1]), r.fresh(&refs[..1]).0] {
        assert_has(&said.fails(1), &["missing git object", &side]);
    }
}
