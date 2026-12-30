# Design

This page says why `git-bolt` is built the way it is. The [README](README.md) says how to use it, and the [specification](SPEC.md) says how the digests are computed.

## The digest stays outside of your commits, unless you want it there

Version 1 wrote digests into every commit. That changed the ID of the commit just after `git commit` had printed it, broke its signature, and did nothing for the commits that GitHub makes when somebody presses a merge button. It also changed the repositories of people who had never heard of `git-bolt`.

None of this is necessary. For every commit in every repository, the digest can be computed from what Git already has. So it can be kept where somebody needs it: in the name or the message of a tag, in a lockfile, or in the Notebook. Stamps are still there for those who want the digests to go with the history, but nobody gets stamps unless they ask for them.

## One digest for everything

`git-bolt` is designed as a complement to Git's native SHA-256, not an alternative: it works in both SHA-1 and SHA-256 repositories, giving every commit one canonical 256-bit BLAKE3 digest that stays identical across SHA-1 ↔ SHA-256 conversions and mirrors.

A commit has one digest, and it is the same in a tag, a lockfile, a stamp, the index and the Notebook. It covers all files and the whole history. A directory's digest is made from the digests of its files. A commit's digest is made from the digests of its directory and its parents. So one line in a lockfile is enough for a history of any length.

As text, a digest has 52 characters rather than 64 hexadecimal digits, so nobody can mistake it for a Git ID. It uses no letters that look alike. The last character also shows which rules were used to compute the digest. An earlier version could not tell that, so changing a rule would have raised false alarms.

## What the digest leaves out

Signatures and stamps are not a part of it. So a commit keeps its digest when it is signed or stamped later, and when Git converts it from SHA-1 to SHA-256. The price is that two commits that differ only in their signatures have the same digest. If you rely on a signature, you have to check it on the commit itself.

When we included a signed tag in the digest of the merge commit that contains it, we tried to normalize the tag. This took a hundred lines of code, and we kept finding cases where the result differed before and after conversion. Now we leave the tag out. If we cannot reliably put something into a single form, it does not belong in a digest.

## Submodules are repositories of their own

Git records a submodule as the ID of a commit in another repository, and that ID is what the digest covers. Versions 1 to 5 let a stamp state the digest of the submodule as well. But then a commit had a different digest with a stamp than without one. The digest also depended on what was checked out when the stamp was made. A digest that is not the same for everyone cannot be compared. Now each submodule is protected in its own repository, by its own tags, lockfile and Notebook.

## A stamp says what it is about

In a stamp, each digest is next to the ID of the object it belongs to. When GitHub rebases a pull request, it copies the stamps to commits with different parents. If a stamp said "my parent has this digest", it would then be wrong, and we have seen `git fetch` fail for everybody after such a merge ([#36](https://github.com/servil-software-factory/git-bolt/issues/36)). "The commit 48bbe2d6 has this digest" stays true wherever it is copied.

What a stamp says applies only to the commit it is in. Version 5 also compared it with all other objects in the history. This rule alone caused nine of the problems found in the version 6 audit. It helped nobody.

## A Notebook in each repository

Up to version 5, all repositories of a user shared one Notebook. It could compare the same object in two clones. But all repositories had to wait for the same file. It kept growing, and a mistake in one repository stopped work in all the others. Now each repository has its own Notebook, which disappears with the repository. To compare two clones, compare the digests of two commits. If the digests differ, `git bolt evidence find` compares the clones object by object and says where they differ.

## Crash-only Notebook files

Everything in the Notebook can be computed again from the repository. So there is no command to repair it, and `git-bolt` never replaces a damaged Notebook automatically. If a Notebook file is damaged, `git-bolt` fails closed with exit code 3 and leaves the directory untouched so you can inspect the cause (for example a disk error), remove `.git/bolt-notebook`, and run `git bolt verify` to rebuild it. Version 4 could rescue single records from a damaged file ([#181](https://github.com/servil-software-factory/git-bolt/issues/181), [#184](https://github.com/servil-software-factory/git-bolt/issues/184)). That took more code than the Notebook itself, and after a repair nobody knew how much of the file to trust.

Both `base` and `log` are written atomically via temp-file + rename so that they are always complete. If the machine stops during a write, the next time `git-bolt` starts it finds either the old complete state or the new complete state.

## An alarm has to say what to do

An alarm that nobody understands is switched off. So the message says what was compared, where the digest came from and what might have caused the alarm. It links to [a page](SECURITY.md#after-an-alarm) with the next step for each case. If a tag was moved, it says which commit it was on. If one file differs, the digests of all directories and commits that contain it differ too. There can be thousands of them. The message names the file but gives only a count of the directories and commits.

## Ask Git

`git-bolt` runs Git for everything Git knows how to do: to read objects, to find branches and tags, to check signatures, and even to find out which hooks will run. It does not try to save time by reading Git's files itself, except to see whether they have changed. What Git thinks is what you get when you check out a commit, so nothing else matters. The price is a few milliseconds for each process.

It uses the hook that Git runs just before it writes a branch or a tag. All these commands go through that hook: `fetch`, `pull`, `clone`, `commit` and all the others. There is one exception. When you rename or copy a branch (`git branch -m` or `-c`), Git does not run the hook for the new name, so `git-bolt` is not asked. A branch can get a name with a wrong digest that way, and `git bolt verify` reports it. Since Git 2.54, you can name a hook in the configuration. So `git-bolt` puts no file in your repositories and does not interfere with existing hooks.

## Refuse, do not guess

If `git-bolt` does not understand something, it says so and stops: a workflow in a format it does not recognize, a tag whose name contains what looks almost like a digest, a directory written in a way Git would not use. An error costs a minute. A wrong guess would leave a security hole that nobody sees.

In the same way, it only says what it knows. Exit code 2 means that two digests differ, and the message lists possible causes. It reports a hash collision only if it has two different objects that Git has just hashed to the same ID. That has its own exit code, 4.

## No server

There is nothing to sign up for, nothing to trust and nothing that can fail. A public log of digests could also show when two people get different files from the start. But everybody would have to use the same one, and somebody would have to run it. If you need this, compare digests with somebody you know, or put them where many people see them. That is what the name of a tag does.

## Old digests stay, old files go

Tag names have been published in announcements that nobody can change. So `git-bolt` will always verify every digest written by an earlier version, using that version's rules. It writes only new ones, and other programs only have to follow the [specification](SPEC.md), and not our [history](LEGACY.md). For files that only `git-bolt` reads, like the Notebook, we change the format in a major version when we can improve it. One command converts the old format to the new one. Then we drop the old format.
