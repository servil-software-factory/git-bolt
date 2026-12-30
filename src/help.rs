//! The commands: their names, options and texts, and what runs them.

use crate::cli::{Command, Opt};
use crate::commands::{self, version};

pub const EXIT_CODES: &str = "\
Exit codes:
  0  everything is right
  1  something is missing, refused or not allowed, or the command was wrong
  2  something is not what was recorded or stated
  3  one of git-bolt's own files is damaged, or cannot be read or written
  4  proof of a hash collision: two different objects that Git hashes to one ID
";

/// Commands of earlier versions, and what does the same.
pub const GONE: &[(&str, &str)] = &[
    ("fsck", "`git bolt verify` does all of it"),
    ("scan", "`git bolt verify` does all of it"),
    ("coverage", "`git bolt verify` says how many branches and tags lead to a stamped commit"),
    ("verify history", "`git bolt check <commit>` verifies a commit with its history, and `git bolt verify` all of them"),
    ("policy", "use `git config bolt.missing ignore|warn|error` and `git config --global --add bolt.ignorePaths <directory>`"),
    ("notebook", "each repository has its own; `git bolt verify` compares everything with it, and `git bolt doctor` checks it"),
];

/// What a command has that says nothing else.
const PLAIN: Command = Command { name: "", summary: "", usage: &[""], about: "", options: &[], more: "", operands: 0..=0, run: version };

const VERIFY_SIG: &str = "Git also has to find the signature good of each tag that states a digest.";
const NO_SHALLOW: &str = "Fail if a part of the history is missing here.";
const POLICY: Opt = Opt::one("--policy", "<file>", "Use this file in place of .bolt/policy.");
const LOCKFILE: Opt = Opt::one("--lockfile", "<file>", "Use this file in place of .bolt/pins.lock.");
const MAP: Opt = Opt::many("--map", "<repo-url>=<url>", "Fetch this repo from another URL/path (or <owner>/<name>=<url>). Repeatable.");
const GITHUB_BASE: Opt = Opt::one("--github-base", "<url>", "Rewrite https://github.com/ URLs to fetch from this server instead.");

pub const COMMANDS: &[Command] = &[
    Command {
        name: "enable",
        summary: "from now on, verify what a branch or tag leads to before Git writes it",
        usage: &["[--global | --local] [--stamp-commits]"],
        about: "From now on, Git runs git-bolt each time before it writes a branch or a tag, and writes nothing if something
is wrong with what that leads to. This needs Git 2.54+. Your commits are not changed.",
        options: &[
            Opt::flag("--global", "In all your repositories. This is the default."),
            Opt::flag("--local", "Only in this repository, whatever is configured for the others."),
            Opt::flag(
                "--stamp-commits",
                "Also write a stamp into each new commit: the digests of its files and of its parents. The
commit gets another Git ID by that. This needs --global or --local.",
            ),
        ],
        more: "To leave out all repositories in a directory:   git config --global --add bolt.ignorePaths /tmp
To refuse what is fetched without a stamp:      git config bolt.missing error",
        run: commands::enable,
        ..PLAIN
    },
    Command {
        name: "disable",
        summary: "undo that",
        usage: &["[--global | --local]"],
        about: "Turns the hooks of git-bolt off. Do this before you uninstall it: Git writes nothing while a hook that it
should run is missing.",
        options: &[
            Opt::flag("--global", "In all your repositories. This is the default."),
            Opt::flag("--local", "Only in this repository, also if they are on in the others."),
        ],
        more: "git-bolt needs all files, so it cannot verify a partial clone. To leave one out when you make it:
  git clone -c hook.bolt-reference-transaction.enabled=false --filter=blob:none <address>",
        run: commands::disable,
        ..PLAIN
    },
    Command {
        name: "fetch",
        summary: "`git fetch` with the same check, without any setup",
        usage: &["[--verify-sig] [<arguments of git fetch>...]"],
        about: "Fetches like `git fetch`, and verifies what that brings before Git writes it to a branch or a tag: against the
digests in names, tags and stamps, and against the Notebook of this repository, which then records it. If
something is wrong, the branch or tag stays as it was, and nothing of it is left in FETCH_HEAD. What a tag or
branch is called where it comes from counts too, also if it is only written to FETCH_HEAD.",
        options: &[Opt::flag("--verify-sig", VERIFY_SIG)],
        more: "Submodules are not fetched. Hooks in the hooks directory of this repository do not run meanwhile.",
        operands: 0..=usize::MAX,
        run: commands::fetch,
        ..PLAIN
    },
    Command {
        name: "verify",
        summary: "verify everything in this repository",
        usage: &["[--read-only] [--verify-sig] [--no-shallow] [--skip-pins]"],
        about: "Verifies all that branches, tags and other refs lead to, with the whole history: against the digests in names,
tags and stamps, and against the Notebook of this repository, which then records what is new. If there is a
policy or a lockfile in .bolt/, it also verifies the actions, like `git bolt verify pins`.",
        options: &[
            Opt::flag("--read-only", "Record nothing, and keep no copy of what is wrong."),
            Opt::flag("--verify-sig", VERIFY_SIG),
            Opt::flag("--no-shallow", NO_SHALLOW),
            Opt::flag("--skip-pins", "Leave out the actions."),
        ],
        run: commands::verify,
        ..PLAIN
    },
    Command {
        name: "verify tag",
        summary: "verify one tag, and its signature",
        usage: &["<name> [--no-verify-sig] [--tree-only | --strict] [--no-shallow]"],
        about: "Verifies the digests in the name and in the message of a tag, and has Git check its signature.",
        options: &[
            Opt::flag("--no-verify-sig", "Do not check the signature."),
            Opt::flag("--tree-only", "Verify only the files of the release, and not its history. This works in a shallow clone."),
            Opt::flag("--strict", "The commit also has to have a complete stamp."),
            Opt::flag("--no-shallow", NO_SHALLOW),
        ],
        operands: 1..=1,
        run: commands::verify_tag,
        ..PLAIN
    },
    Command {
        name: "verify pins",
        summary: "verify pinned repositories in .bolt/pins.lock and workflow actions",
        usage: &["[--policy <file>] [--lockfile <file>]", "[--map <repo-url>=<url>] [--github-base <url>]"],
        about: "Fetches every pinned repository in .bolt/pins.lock (and every action used in
.github/workflows or action.yml) and compares it with .bolt/pins.lock and .bolt/policy.",
        options: &[POLICY, LOCKFILE, MAP, GITHUB_BASE],
        run: commands::verify_pins,
        ..PLAIN
    },
    Command {
        name: "verify checkout",
        summary: "verify that the checked-out files on disk match a commit byte-for-byte",
        usage: &["[<commit>] [--expect <digest>] [--strict | --tree-only]", "[--no-shallow] [--skip-submodules]"],
        about: "Verifies a commit, HEAD if none is named, and compares the checkout directory on disk directly against the
commit's tree without asking Git to filter bytes and without following symbolic links. Fails on differing
content, missing entries, unexpected extra files (including gitignored files), mismatched Unix executable
bits, or mismatched symbolic link targets.",
        options: &[
            Opt::many("--expect", "<digest>", "The commit (or its files with --tree-only) has to have this digest.\nThis can be given more than once."),
            Opt::flag("--strict", "The commit also has to have a complete stamp."),
            Opt::flag("--tree-only", "Verify only the files of the commit, and not its history.\nThis works in a shallow clone."),
            Opt::flag("--no-shallow", NO_SHALLOW),
            Opt::flag("--skip-submodules", "Leave out non-empty submodule directories instead of failing on their\nunverified files."),
        ],
        more: "A checkout mismatch exits 1; exit codes 2 and 4 are only about the commit and its digests. Also fails on
special files, nested .git directories, core.worktree, core.symlinks=false checkouts, and non-empty
submodules. Tag signatures are not checked here; use `git bolt verify tag`.",
        operands: 0..=1,
        run: commands::verify_checkout,
        ..PLAIN
    },
    Command {
        name: "check",
        summary: "verify one commit with its history, and show its digest and its stamp",
        usage: &["[<commit>] [--expect <digest>] [--strict] [--no-shallow] [--json]"],
        about: "Verifies a commit with its whole history, HEAD if none is named, and shows its digest and its stamp.",
        options: &[
            Opt::many("--expect", "<digest>", "The commit has to have this digest. This can be given more than once."),
            Opt::flag("--strict", "The commit has to have a complete stamp."),
            Opt::flag("--no-shallow", NO_SHALLOW),
            Opt::flag("--json", "Print the result as JSON."),
        ],
        operands: 0..=1,
        run: commands::check,
        ..PLAIN
    },
    Command {
        name: "id",
        summary: "print the digest of a commit, or of its files",
        usage: &["[<commit>] [--tree]"],
        about: "Prints the digest of a commit, HEAD if none is named. It covers all its files and its whole history.",
        options: &[Opt::flag("--tree", "Print the digest of its files alone. This works in a shallow clone.")],
        operands: 0..=1,
        run: commands::id,
        ..PLAIN
    },
    Command {
        name: "tag",
        summary: "make a signed tag with the digest of a commit",
        usage: &[
            "<name> [<commit>] [-m <message>] [--digest-name] [--unsigned] [--strict]",
            "<name> [<commit>] --lightweight [--strict]",
            "<name> [<commit>] --format [--strict]",
        ],
        about: "Makes a signed tag with the digests of the commit and of its files in the message, and prints its name. The
commit is HEAD if none is named. It is verified first, with its whole history.",
        options: &[
            Opt::one("-m", "<message>", "What stands above the digests. The default is the name of the tag."),
            Opt::flag("--digest-name", "Also put the digest of the commit into the name: <name>+b3-<52 characters>."),
            Opt::flag("--unsigned", "Do not sign it."),
            Opt::flag("--lightweight", "Make a tag that is only a name with the digest in it, without a message."),
            Opt::flag("--format", "Make no tag, and only print this name."),
            Opt::flag("--strict", "The commit has to have a complete stamp."),
        ],
        operands: 1..=2,
        run: commands::tag,
        ..PLAIN
    },
    Command {
        name: "lock",
        summary: "write down the digests of pinned repositories and workflow actions",
        usage: &[
            "[--check] [--full-history] [--prune] [--pin <repo-url>@<id>]",
            "[--policy <file>] [--lockfile <file>] [--map <repo-url>=<url>] [--github-base <url>]",
        ],
        about: "Writes the digests of pinned repositories (and any actions used in .github/workflows)
to .bolt/pins.lock using explicit host-neutral repository URLs (# git-bolt-pins-v5).
Non-workflow rows already in .bolt/pins.lock are verified and preserved unless --prune
is passed. An existing digest is never silently replaced.",
        options: &[
            Opt::flag("--check", "Write nothing, and fail if the file is not as `git bolt lock` would write it."),
            Opt::flag("--full-history", "Write digests that cover the history of each pin, and not only its files."),
            Opt::flag("--prune", "Remove rows for repositories not referenced by workflows or `--pin`."),
            Opt::many("--pin", "<repo-url>@<id>", "Pin an explicit host-neutral repository URL and full commit ID. Repeatable."),
            POLICY,
            LOCKFILE,
            MAP,
            GITHUB_BASE,
        ],
        run: commands::lock,
        ..PLAIN
    },
    Command {
        name: "evidence",
        summary: "list what was kept after an alarm",
        about: "When an object is not what was recorded or stated, git-bolt keeps a copy of it in .git/bolt-evidence, or in
NAME.bolt-evidence beside the clone NAME, if Git deletes that. This lists the copies.",
        run: commands::evidence,
        ..PLAIN
    },
    Command {
        name: "evidence find",
        summary: "compare two clones, and prove what is behind an alarm",
        usage: &["[<directory of another clone>...]"],
        about: "Compares every object in this repository with every object in the other clones, and also checks for different
objects under one ID inside each repository. Of an object that is different, both versions are kept, and Git
hashes them. Two different objects with one ID are PROOF OF A HASH COLLISION (exit code 4).",
        operands: 0..=usize::MAX,
        run: commands::evidence_find,
        ..PLAIN
    },
    Command {
        name: "status",
        summary: "show how git-bolt is set up here",
        usage: &["[--json]"],
        about: "Shows whether the hooks are on, and what there is of a Notebook, a policy and a lockfile in this repository.",
        options: &[Opt::flag("--json", "Print it as JSON, without anything that is particular to this machine.")],
        run: commands::status,
        ..PLAIN
    },
    Command {
        name: "doctor",
        summary: "look for problems in this setup",
        usage: &["[--json]"],
        about: "Looks for problems with Git, the hooks, the settings and this repository, and says what to do about them.",
        options: &[Opt::flag("--json", "Print it as JSON, without anything that is particular to this machine.")],
        run: commands::doctor,
        ..PLAIN
    },
    Command {
        name: "migrate",
        summary: "compare a repository with the Notebook of git-bolt 5",
        usage: &["[--from <directory>] [<repository>...]"],
        about: "For a repository that was used with an earlier version, this one if none is named. Verifies the stamps of
versions 1 and 2, compares everything with the Notebook that git-bolt 5 kept for all repositories, records it
in the one that this repository has for itself, and says what is still to do. The old Notebook is only read.
When all your repositories are done, delete it: git-bolt 7 will not know it any more.",
        options: &[Opt::one("--from", "<directory>", "Where the Notebook of git-bolt 5 is, if it is not in its usual place.")],
        more: "For a repository whose path is not UTF-8, change into it and run `git bolt migrate` without arguments.",
        operands: 0..=usize::MAX,
        run: commands::migrate,
        ..PLAIN
    },
    Command { name: "version", summary: "print the version", ..PLAIN },
];
