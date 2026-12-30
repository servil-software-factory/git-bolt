# Security

- [Report a vulnerability](#report-a-vulnerability)
- [After an alarm](#after-an-alarm)
- [What it protects from](#what-it-protects-from)
- [What it does not do](#what-it-does-not-do)
- [How it protects itself](#how-it-protects-itself)
- [What it keeps in a repository](#what-it-keeps-in-a-repository)

## Report a vulnerability

Please open a [private security advisory](https://github.com/servil-software-factory/git-bolt/security/advisories/new). If we can confirm the problem, we fix it, publish an advisory, and yank the versions that have it. Then Cargo no longer chooses those versions unless `Cargo.lock` names one of them.

## After an alarm

`git-bolt` has found two digests that should match but do not. The first line of its message says what it compared:

| First line | What was compared |
| --- | --- |
| `A STATED DIGEST AND THESE BYTES DISAGREE` | Something in this repository, and the digest that a tag, `.bolt/pins.lock` or a stamp states for it |
| `YOUR NOTEBOOK AND THESE BYTES DISAGREE` | Something in this repository, and what `git-bolt` recorded when it first saw it |
| `ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN` | Two different objects stored under one ID in this repository, or two answers that Git gave for the same ID during one command |

This can be a mistake, like a tag that somebody has moved, or damaged data, or an attack. The digests alone do not show which. So find out what happened before you use the data in question.

**You have not lost anything.** If a hook has stopped Git, the branch or tag was not written, and you can go on working in this clone. (`git status` shows whether a command like `git rebase` has stopped halfway.) Only four things are important now:

- **Do not use `FETCH_HEAD`,** for example in `git merge FETCH_HEAD`. After `git fetch` was refused, it still names the commits that were refused. (`git bolt fetch` deletes it and discards its quarantined incoming objects, so rejected objects do not enter `.git/objects`.)
- **Do not run `git gc --prune=now` before preserving evidence.** After plain `git fetch` is refused, the refused objects stay dangling in `.git/objects` for two weeks; `git gc --prune=now --no-cruft` removes them once you have copied anything you need to keep. (`git bolt fetch` keeps them out of `.git/objects` automatically while still saving copies of the wrong objects in `.git/bolt-evidence/`.)
- **Leave the copies where they are.** The message says where `git-bolt` has put copies of the objects that are wrong.
- **If you think it could be an attack, copy everything first,** from the directory above it: `cp -a library library.copy`.

What to do next depends on where the wrong digest is. In the examples, names, IDs and digests are shortened. Write them in full. On Windows, use Git Bash.

### A tag is wrong

```text
ref refs/tags/v1.4.0+b3-kqkb...: its name: commit c23b2e06... should have b3:kqkb..., but has b3:szt7...;
the one with b3:kqkb... is 6a6b9193...
```

The tag states a digest in its name or message (`Bolt-Commit`, `Bolt-Tree`), but points to a commit with a different one. Do not use this release until you know which commit is right.

**If the message ends with `the one with b3:kqkb... is 6a6b9193...`,** you have the commit with that digest too. Then the tag was moved, or was put on the wrong commit from the start. These commands show how the files differ and which commits appear in only one of the two histories:

```sh
git diff 6a6b9193 c23b2e06
git log --oneline --left-right 6a6b9193...c23b2e06
```

**In any case, ask the maintainers,** or somebody who has had the release for some time, to run this in their clone:

```sh
git bolt check v1.4.0+b3-kqkb...
```

| What they see | What it means |
| --- | --- |
| The digest is right, and the commit is not the one in your message. | The tag was moved. The maintainers have to put it back. |
| The digest is right, and it is the same commit. | They have different files or a different history under the same ID. Continue with [One ID has two contents](#one-id-has-two-contents). |
| The same error as yours | The tag is wrong there too. The maintainers have to delete it, and make a new one. |

**Until that is settled,** fetch branches without tags, and other tags by name:

```sh
git fetch --no-tags
git fetch --no-tags origin tag v1.3.0
```

`git pull --no-tags` works as well.

### An action is wrong

```text
.github/workflows/ci.yml:7: `actions/checkout@11d5960a...`: the files of commit 11d5960a... should have
b3:0pa8..., but have b3:fpa8...
```

The digest in `.bolt/pins.lock` differs from the one that this commit has now. **Do not let the action run until you know why.** On GitHub, you can turn off a workflow on the *Actions* tab or with `gh workflow disable`.

Then check who wrote that line. Look in the CI logs to see whether `git bolt verify pins` has ever succeeded with it:

```sh
git log -p -- .bolt/pins.lock
```

- **If it has never succeeded,** the line is a mistake or somebody has tried to add something without anyone noticing. Look at the action. If it is good, delete the line and run `git bolt lock` to write a new one.
- **If it has succeeded before,** the action now has different files under the same ID. Continue with [One ID has two contents](#one-id-has-two-contents). You need a clone of the action from before the change. Its maintainers should have one.

### A stamp is wrong

```text
the stamp of commit 6a1906ed... says b3:0mnt... for its parent e341a196..., which has b3:3mnt...
```

Whoever made this commit had something different under the ID of its parent, or used a program that writes wrong stamps. Ask them what `git bolt id e341a196` prints. If it is what the stamp says, continue with [One ID has two contents](#one-id-has-two-contents). If not, they have to make the commit again.

**If the commit is already merged and nobody can make it again,** for example in a repository that you only fetch from, neither it nor any commit after it has a digest. The [specification](SPEC.md#41-reading) says so, because the digests alone do not show whether the stamp or the object is wrong. A stamp that cannot be read has the same effect, but with exit code 1 and ``malformed `bolt-links` line`` in place of the alarm. Two things still work there:

- **The digest of the files alone.** `git bolt id --tree` prints it, and `git bolt verify checkout --tree` compares the files on disk with it. It does not cover the history.
- **Fetching without the hooks.** `GIT_BOLT_SKIP_HOOK=1` turns them off for one command, and [`bolt.ignorePaths`](ADVANCED.md#settings) for a directory. Then they verify nothing at all, not only this stamp.

**To keep such a commit out of your repository,** verify each pull request before you merge it. As they are normally used, `git log` and `git show` do not print the stamp, and neither does the page of a pull request. `git cat-file -p <commit>` does. So let the job fetch the whole history and run:

```sh
git bolt verify --read-only --no-shallow
```

A shallow clone can leave out the commit with the wrong stamp, and then nothing is found without `--no-shallow`. `actions/checkout` fetches one commit unless `fetch-depth: 0` is set. A fast-forward and a merge commit leave the commit with the wrong stamp in your history. `git merge --squash` makes a new commit, and the one with the wrong stamp stays out of your history. `git bolt verify` still finds it for as long as a branch with it is in the repository.

### The Notebook has recorded something else

```text
blob 5626abf0...: the Notebook recorded b3:25m7..., these bytes have b3:fejt...
```

This object is not what it was when `git-bolt` first saw it. This shows which file it is and which commits it appears in:

```sh
git log --all --oneline --name-only --find-object=5626abf0
```

Then run `git fsck`.

**If it reports this object as corrupt, missing or a mismatch,** a file in `.git/objects` is damaged. (An object that is only `dangling` is not.) Check the disk, and make a new clone. This gets the commits you have not yet pushed from the old clone, in this example from the branch `main`. It stops if a damaged object is among them:

```sh
git clone <address> library.new
cd library.new
git fetch ../library main:rescued
```

**If it finds nothing wrong,** compare your clone with a new one: continue with [One ID has two contents](#one-id-has-two-contents).

**If you know that the object is right now,** put the Notebook aside and begin a new one. For example, the object was damaged when `git-bolt` first saw it, and you have since repaired it:

```sh
mv .git/bolt-notebook .git/bolt-notebook.old
git bolt verify
```

### Git gave two answers for one ID

```text
ONE GIT ID WAS READ AS TWO DIFFERENT OBJECTS IN THIS RUN
```

This happens in two cases:

- **The message says `there are different objects with the ID ... here: in ...`:** this repository itself stores two different objects under the same ID — inside one pack, across packs, as a loose object beside a pack, or in an alternate object directory. Git can switch which copy it reads at any time (for example when `git maintenance run` writes a `multi-pack-index`). `git-bolt` has already tried to save copies of both into `.git/bolt-evidence` (and exits with code 4 if Git hashes both to that ID). **Do not run `git repack`** on this repository: Git can fail or keep the wrong copy. Check the notes printed under the alarm (`git fsck` shows if one copy does not match its ID), and make a fresh clone instead of copying from this one.
- **Otherwise:** something is changing the repository now, or this computer's disk or memory is failing. Stop all other programs that use the repository, and run `git bolt verify`. If the same thing happens again, make a new clone on another computer, and compare the two with `git bolt id`.

### One ID has two contents

To find out what differs, you need two clones of the repository: yours, and one from somebody for whom the digest is right. For an action, you need a new clone of its repository and an old one. In the new clone, check out the commit your workflow names.

The other clone has to be on a disk that you can read, for example in an archive that somebody has sent you. The other clone's configuration could make Git run any program. So do not work in that clone. If it belongs to another user, copy it first (`cp -R`) so Git does not refuse it for dubious ownership; then make a clone of it first. If that fails, something in it is damaged, and Git says what:

```sh
git clone --mirror --no-local /path/to/the/other/clone other.git
```

Then run this in your own clone, or in the new clone of the action:

```sh
git bolt evidence find /path/to/other.git
```

It compares every object that Git stores in each repository (including unreachable ones and any duplicates under one ID inside a repository), so the object counts can differ if one clone has extra unreachable objects. The answer is one of these:

- **`the bytes stored under that ID have the ID ...`:** In one of the clones, one of Git's files is damaged, or somebody has put it there by hand. `git fsck` shows it as well.
- **`PROOF OF A HASH COLLISION`** (exit code 4): There are two different objects that Git hashes to one ID. The message gives commands anyone can use to check this without `git-bolt`. As far as we know, nobody has ever seen this in Git. Please do not publish the two objects. Tell the Git project first (`git-security@googlegroups.com`), and [us](#report-a-vulnerability).
- **`Every object that is in more than one of them is the same there`:** The numbers above it show how much was compared. If everything was compared, the two clones are the same. Then it is the digest that is wrong: in the tag, the lockfile, the stamp or the Notebook. If not, one of the clones does not have the commit in question.

### `git clone` was refused

Git deletes the new clone. Copies of the objects that were wrong are in a directory beside it, for example `library.bolt-evidence`. If a tag caused the problem, clone without tags and fetch the tags you need by name:

```sh
git clone --no-tags <address> library
cd library
git fetch origin tag v1.3.0
```

Git remembers that it should not fetch tags here. Once the tag is fixed, this gets all the tags:

```sh
git config --unset remote.origin.tagOpt
git fetch --tags
```

To look at everything as it arrived, turn the check off for one command:

```sh
GIT_BOLT_SKIP_HOOK=1 git clone --bare <address> look.git
cd look.git
git bolt verify
```

### How it ends

Once you know what was wrong and it has been fixed, run the refused command again. If it succeeds, run `git bolt verify` for everything else. Then you can delete `.git/bolt-evidence`.

If nobody can say what happened, make a new clone. Compare the digest of the commit you need with the digest from somebody who has worked with the repository for some time. Keep the old clone, and do not use what was refused.

### Exit code 3

`ONE OF GIT-BOLT'S OWN FILES IS DAMAGED, OR CANNOT BE READ OR WRITTEN` means that no digest was found to be wrong, but that `git-bolt` could not use a file that only it writes. `git-bolt` fails closed and leaves the damaged directory untouched for inspection; check the disk and permissions, remove `.git/bolt-notebook`, and run `git bolt verify` to rebuild it. `git bolt doctor` finds other problems.

## What it protects from

We assume that an attacker can make two different Git objects with the same ID, and that Git does not notice. We also assume that they control something that you fetch from: a server, a mirror, the repository of an action, or a branch in a pull request.

**If you have the right digest of a commit, nothing else passes for it:** not with even one different file, and not with a different message or history. Only somebody who can find two inputs with the same BLAKE3 hash could do that. The [specification](SPEC.md#34-what-the-digest-of-a-commit-does-not-cover) says which parts of a commit are not covered. The most important one is its signature.

So everything depends on where the digest comes from and who else can change it:

| Where the digest is | Who can put another one there |
| --- | --- |
| In the name of a tag that you know from an announcement | Whoever can change the announcement |
| In a tag name you know only from the fetch (including a ref written only to `FETCH_HEAD`) | The server. It can send wrong files with the right digest for them, under a similar name. |
| In the message of a signed tag | Whoever has a key that you accept. `git bolt verify tag` checks the signature, and so do `git bolt verify` and `git bolt fetch` with `--verify-sig`. |
| In the message of an unsigned tag | The server |
| In `.bolt/pins.lock` | Whoever can change your repository |
| In the stamp of a commit | Whoever makes a commit. A stamp covers the files and the parents of its commit. The next commit's stamp covers the message and the author. |
| In the Notebook | Whoever can write into your `.git` directory |

With `git bolt enable` or `git bolt fetch`, Git does not write a branch or a tag if a digest in a tag, a stamp or the Notebook is wrong. `git bolt verify pins` checks the lockfile.

## What it does not do

**It does not say who made something, or whether it is good.** That is what signatures and reviews are for.

**It does not know which key belongs to whom.** It asks Git whether a signature is good, and Git treats all the keys you trust the same way. So if you trust the keys of two publishers, a tag signed by one of them also meets the `signed-tag` [rule](ADVANCED.md#rules-for-actions) for an action of the other. If you want to be sure of the content, require `pin` as well.

**It does not see which action the runner uses.** `git bolt verify pins` downloads each action on its own, and GitHub's runner downloads it again. If the server gives the runner different files than it gives `git-bolt`, or if somebody else controls the runner, this is not noticed.

**It does not look into submodules.** Git records only the ID of a submodule's commit, and that is what the digest covers. Each submodule is a repository of its own, with its own tags and its own Notebook. Verify it there.

**It cannot check itself.** A modified copy of `git-bolt` can say anything. So get it from a place that you trust. Cargo compares what it downloads with the checksum that crates.io has for it. A release on GitHub includes the SHA-256 and BLAKE3 hashes of each binary; anyone can build the same bytes for Linux and Windows inside the pinned container ([`tools/git-bolt-release-container.sh`](tools/git-bolt-release-container.sh)), or for macOS with the same Xcode and SDK ([`tools/git-bolt-release.sh`](tools/git-bolt-release.sh)).

**It cannot protect a machine that somebody else controls.** Whoever can change your files can also change the Notebook, `git-bolt` or Git. This is also true of a `.git` directory you get from somebody else, for example in an archive. Its configuration can turn off the hooks and make Git run any program. Clone such a repository, and use the clone.

**Some things pass, so that you can work:**

- Without a digest to compare with, everything passes.
- With [`bolt.missing = error`](ADVANCED.md#stamps), the hooks refuse a remote branch or a tag that leads to a commit without a stamp. But they accept a local branch that leads to one, because they cannot tell your own work from what `git pull <address>` brings in.
- `GIT_BOLT_SKIP_HOOK=1` turns the hooks off for one command, `git bolt disable --local` for one repository, and `bolt.ignorePaths` for all repositories in a directory.
- In a shallow clone (`--depth`), part of the history is missing, so no commit has a digest. `git-bolt` verifies the files and what stamps say about them. A tag that states a commit digest in its name or its message is refused. With `--no-shallow`, commands fail in a shallow clone.
- A partial clone (`--filter`) cannot be verified, and is refused. Some Git versions before 2.45 fetch the missing files instead, one at a time, which can take very long.

## How it protects itself

- **From settings that lead elsewhere:** it runs Git without variables like `GIT_DIR` that could lead it to another repository, and Git does not replace objects with others (`git replace`).
- **From duplicate objects under one ID:** before reading objects, it checks every pack index, loose object directory and alternate for IDs that appear more than once, reads each copy in isolation (even when both are in the same pack), and refuses the repository with exit code 2 if any copies differ, keeping both copies as evidence.
- **From files in a pull request:** workflow files name GitHub Actions by `owner/name@<id>` (fetched from GitHub unless remapped with `--map`), while `.bolt/policy` and `.bolt/pins.lock` accept explicit host-neutral repository URLs (`https://`, `http://`, `ssh://`, `git://`, `file://`). When verifying an unreviewed pull request, inspect changes to `.bolt/` first or pass `--policy` and `--lockfile` from a reviewed base commit so the pull request cannot redirect fetches. If `git-bolt` does not understand a workflow, it reports an error instead of skipping it.
- **From old results:** the hooks remember what they have verified, along with the size and timestamps of each file in `.git/objects`. If any of these files has changed, the hooks start over. The commands that you type verify everything from the raw objects, except that `git bolt fetch` builds on what the hooks already verified before the fetch.
- **From what it fetches:** `git bolt fetch` receives incoming objects in a temporary quarantine directory inside `.git` and moves them into `.git/objects` only after verification succeeds (deleting the quarantine directory on refusal, while still saving copies of any wrong objects in `.git/bolt-evidence/`). For actions, `git-bolt` puts each fetched action in a temporary directory that only you can read and deletes it afterwards; no hooks of the fetched action run there, and nothing in an action is run.

## What it keeps in a repository

Everything is in the Git directory. This is `.git` or, in a worktree or submodule, the directory that `git rev-parse --git-common-dir` prints. `git-bolt` sends none of it anywhere.

| Path | What it is | Can you delete it? |
| --- | --- | --- |
| `bolt-notebook/` | The digest of every object that was verified here | Yes, but then you can no longer compare anything with it. `git bolt verify` records what is there now. |
| `bolt-frontier/` | What the hooks have already verified | Yes. The next check takes longer. |
| `bolt-evidence/` | Copies of objects that were wrong | When you know what happened. `git-bolt` never deletes them. |
| `.bolt-notebook.lock` | Keeps two programs from writing to the Notebook at the same time | Yes, if no Git command is running |
| `.bolt-fetch.lock` | Serializes concurrent `git bolt fetch` commands in the same repository | Yes, if no `git bolt fetch` is running |
