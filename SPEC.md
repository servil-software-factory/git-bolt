# The formats of `git-bolt` 6

This document says how `git-bolt` computes the BLAKE3 digest of a file, a directory and a commit in a Git repository, how it writes these digests down, and what it does when one is wrong. A program that follows it computes the same digests and refuses the same input. In commits and in the code, this format is called `b31`.

`git-bolt` 6 also verifies the digests that its earlier versions gave, but never writes them. They are in [LEGACY.md](LEGACY.md). Other programs can leave them out, and then refuse them, as in §2.2.

The test vectors in [`vectors/b31.json`](vectors/b31.json) hold small repositories in both of Git's formats, with the digest of every object, and examples of what has to be refused. They come from [`tools/gen_b31_vectors.py`](tools/gen_b31_vectors.py), a second implementation of this document in Python, which shares no code with `git-bolt`.

## 1. Terms

- An **object** is the content of a Git blob (a *file*), a tree (a *directory*), a commit or a tag. The `<type> <size>\0` that Git puts in front of it for its own hash is not a part of it.
- An **ID** is Git's name for an object: 20 bytes in a repository in the `sha1` format, 32 in one in the `sha256` format. As text it is 40 or 64 lowercase hexadecimal digits.
- A **digest** is the 32 bytes that §3 defines. `hex(d)` is a digest as 64 lowercase hexadecimal digits.
- `LF`, `SP`, `TAB`, `CR` and `NUL` are the bytes 0x0A, 0x20, 0x09, 0x0D and 0x00. `‖` joins byte strings. `Text like this` in a rule stands for its ASCII bytes.
- Input is bytes. Where nothing else is said, it need not be UTF-8.
- To **refuse** something is to report an error and exit with code 1 (§8). An object that is refused has no digest, and neither has any commit with it in its history.

## 2. Digests

### 2.1 Hashing

`H(context, data)` is BLAKE3 in its `derive_key` mode, with `context` as the context string, `data` as the key material, and 32 bytes of output. The contexts are:

| For | Context |
| --- | --- |
| Files | `git-bolt 2026-11-28 file` |
| Directories | `git-bolt 2026-11-28 directory` |
| Commits | `git-bolt 2026-12-21 commit b31` |

### 2.2 As text

A digest is written as `b3:` and 52 characters. (In the name of a ref it is `b3-`, see §5.1.)

The 52 characters hold 260 bits, five in each: first the 256 bits of the digest, from the highest bit of its first byte on, then the four bits of a version number. The characters for the values 0 to 31 are:

```text
0123456789abcdefghjkmnpqrstvwxyz
```

The last character shows the version:

| Version | Last character | Meaning |
| --- | --- | --- |
| 1 | `1` or `h` | This document. |
| 0 | `0` or `g` | `git-bolt` 5.0 and 5.1; see [LEGACY.md](LEGACY.md). |
| 2 to 15 | | Reserved. |

A reader refuses every text of another length, with any other character (also uppercase letters, `i`, `l`, `o` and `u`), or with a version that it does not support. It never takes a digest of one version for one of another.

The first 8 to 51 characters of a digest can stand for it, but only to look up a commit (§6). They do not show the version, and mean a digest of version 1.

## 3. What is hashed

### 3.1 Files

The digest of a file is `H("git-bolt 2026-11-28 file", content)`. The content of a symbolic link is its target, as in Git.

### 3.2 Directories

A Git tree is a sequence of entries `<mode> SP <name> NUL <ID>`, with the ID in binary. A tree is refused unless all of this holds:

- Every entry is complete.
- A mode consists of octal digits. Its value is `40000` (a directory), `160000` (a submodule), `100000` to `107777` (a file) or `120000` to `127777` (a symbolic link), all octal.
- A name is not empty, not `.` and not `..`, and has no `/` in it.
- No name is there twice, and the names are in Git's order: byte by byte, where the name of a directory counts as if it ended in `/`.
- The object that an entry names is a directory where the mode says so, and a file otherwise. This does not apply to a submodule: its commit is in another repository.

The digest of a directory is made from its entries, in the same order:

```text
digest(directory) = H("git-bolt 2026-11-28 directory", entry ‖ entry ‖ ...)
entry             = <mode> SP <name> NUL <target>
```

`<mode>` is the mode without zeros in front, so `040000` becomes `40000`. `<target>` is:

| Entry | Target |
| --- | --- |
| A file or symbolic link | its digest |
| A directory | its digest |
| A submodule, in the `sha1` format | the byte 0x01 ‖ the ID |
| A submodule, in the `sha256` format | the byte 0x03 ‖ the ID |

Whether a submodule is checked out makes no difference to any digest.

### 3.3 Commits

The first `LF LF` in a commit divides it into a header and a message. A commit without one is all header, and has no message.

`LF` divides the header into lines. (If it ends in `LF`, its last line is empty.) A line that begins with `SP` continues the one before it. A line together with those that continue it is a **field**.

A commit is refused unless its first field is `tree SP <ID>`, the fields `parent SP <ID>` for its parents follow directly, none of these goes on in a second line, and no other line begins with `tree SP` or `parent SP`. It is also refused if it has a malformed stamp (§4).

The digest of a commit is `H("git-bolt 2026-12-21 commit b31", canonical)`, where `canonical` consists of:

1. `tree SP hex(digest(the directory of the commit)) LF`.
2. For each parent, in order, `parent SP hex(digest(parent)) LF`.
3. Every other field, in order and unchanged, each followed by `LF`, but without those that begin with:
   - `mergetag SP`
   - `gpgsig SP`, or `gpgsig-<name> SP`, where `<name>` is one or more of `a` to `z`, `0` to `9` and `-`
   - `bolt-links SP`, `bolt-tree SP`, `bolt-parent SP` or `bolt-gitlink SP`
4. If the commit has a message, `LF` and the message. Otherwise the last `LF` is taken away.

So the digest of a commit covers all its files and its whole history. Where a part of the history is missing, as in a shallow clone, the commits after that have no digest. Only that of their files, `digest(directory)`, can be computed there.

### 3.4 What the digest of a commit does not cover

- **The fields that step 3 leaves out.** Two commits that differ only in these have the same digest, if both are accepted. `gpgsig` and `mergetag` hold signatures, so a digest does not show that a commit is signed, or by whom. Whoever relies on a signature has to check it on the commit itself.
- **Zeros in front of a mode** (§3.2). Some old programs wrote them. They change the ID of a directory, but nothing about its files.
- **What is in a submodule.** The digest has only the ID of its commit, and with SHA-1 this is worth no more than SHA-1 is. A submodule is a repository of its own, and its commits have digests of their own.
- **Where the commit belongs.** The digest says nothing about the repository, the branch or the release that a commit is meant for.

### 3.5 Conversion between SHA-1 and SHA-256

IDs go into a digest only for submodules. So if there are none in the history of a commit, it has the same digest in a `sha1` repository and in a copy that was converted to `sha256`. This includes signed commits and merges of signed tags as Git converts them (`extensions.compatObjectFormat`).

Git does not convert a commit that has a stamp. Git 2.98 refuses every commit with a field that it does not know when it also keeps the IDs of the other format. `git fast-export` leaves the stamp out, and this does not change the digest. A program that converts such commits itself can give them one record for each format (§4).

## 4. Stamps

A commit can state the digests of its directory and its parents in a field of its header, its **stamp**. This is one line, shown here in parts:

```text
bolt-links b31 <format>
  t=<ID>:<digest>
  p=<ID>:<digest> ...
```

There is one `SP` between any two parts, and nothing after the last. `<format>` is `sha1` or `sha256`, and every ID in the line is in that format. Each `<digest>` is the 52 characters of §2.2, of version 1, without `b3:`.

| Part | What it states |
| --- | --- |
| `t=` | The ID and the digest of a directory. There is exactly one. |
| `p=` | The ID and the digest of a commit. There can be any number of these. |

A stamp is **for** a commit if `t=` has the ID of its directory and the `p=` parts have the IDs of its parents, all of them and in order. It is **complete** if it is for its commit and every digest in it was computed and is right. A commit can also have a stamp that is for another one: some tools copy the line when they rewrite a commit, such as `git commit --amend`, or GitHub's *Rebase and merge*.

### 4.1 Reading

A field that begins with `bolt-links SP` is a **record**. What follows, up to the next `SP` or the end of the first line, is its name. It has to consist of 1 to 64 bytes from 0x21 to 0x7E.

- With the name `b31`, the record has to have the form above. The commit is refused if the record differs from this form in any way, goes on in a second line, gives one commit two different digests, has the ID of `t=` also in a `p=`, or is the second one for the same format in this commit. That a record names another directory or other parents than the commit has is no reason to refuse it.
- A record with any other name is in another format. It is not looked at.
- If the name is not as it has to be, the commit is refused. So is one with a field whose first line is `bolt-links` alone or begins with `bolt-links TAB` or `bolt-links CR`.
- Any other field, such as one that begins with `bolt-linksx`, is an ordinary one.

Of the records in a commit, only the one in the format of the repository is used:

- If `t=` has the ID of the directory of this commit, the digest there has to be that of the directory.
- For each parent of this commit that has a `p=` with its ID, the digest there has to be that of the parent. Where the parent has no digest because history is missing, this is not checked.
- Everything else in the record is ignored. In a stamp that was copied, it is about the directory and the parents of the other commit.

If a digest is wrong by these rules, this is exit code 2, and neither this commit nor any with it in its history has a digest. A digest in a record is never used in place of a computed one.

### 4.2 Writing

A writer first verifies the commit and its history. It puts the line directly after the last field that begins with `committer SP`. The new line takes the place of every other `b31` record, and of the fields that earlier versions of `git-bolt` wrote. Records with other names stay as they are.

A commit without such a field gets no stamp, and neither does one that ends with that field, without an `LF` after it. Git makes no such commits.

The line is a part of what a signature on the commit covers. A signed commit has to be signed again after it was stamped, or left without a stamp.

## 5. Digests in names and tags

### 5.1 The name of a ref

The name of a ref can end in the digest of the commit that it leads to:

```text
<prefix>+b3-<52 characters>
```

What follows the first `+b3-` in a name has to be one digest, up to the end of the name. Otherwise the name is refused, and so is one that has `+B3-`. Every other name is an ordinary one, also if it has `b3-` in another place, like `b3-20260401`.

### 5.2 The message of a tag

The message of a tag object can end with these lines, one or both:

```text
Bolt-Tree: b3:<52 characters>
Bolt-Commit: b3:<52 characters>
```

`Bolt-Tree` is the digest of the directory of the commit that the tag leads to, and so of its files. `Bolt-Commit` is the digest of the commit.

- The message is what follows the first `LF LF`, up to the signature. The signature begins at the last line of the tag that begins with `-----BEGIN PGP SIGNATURE-----`, `-----BEGIN PGP MESSAGE-----`, `-----BEGIN SIGNED MESSAGE-----` or `-----BEGIN SSH SIGNATURE-----`.
- Only lines in the last paragraph count. Paragraphs are divided by lines with nothing in them, or only `SP`, `TAB` and `CR`. A `CR` at the end of a line is ignored.
- A line in that paragraph that begins with `Bolt-Tree:` or `Bolt-Commit:` has to go on with one `SP` and a digest and then end, and neither may be there twice. Otherwise the tag is refused.
- A tag object that states a digest has to have exactly one `tag` field, in UTF-8. Otherwise the ref is refused.

A tag object can lead to another one (§5.3). If any of them states a digest, or the name of the ref does, then the first one, to which the ref itself leads, has to have such a `tag` field too. And if the name of the ref is `refs/tags/<name>` or `refs/remotes/<remote>/tags/<name>`, `<name>` has to be the same as in that field. So nobody can present one release under the name of another, whether fetched directly or through a tool such as Cargo or `uv`.

### 5.3 What has to be right

A tag object begins with the lines `object SP <ID>`, `type SP <type>` and `tag SP <name>`, as Git writes them, and no other line of its header begins with `object SP` or `type SP`. The object with that ID has to be of that type. Otherwise the ref is refused.

A ref leads to an object, through any number of tag objects up to 64. Every digest that is stated on the way there, in the name of the ref or in one of the tag objects, is about the commit at the end.

- If a digest is stated and there is no commit at the end, the ref is refused.
- Every digest that is stated has to be right. If one is not, this is exit code 2.
- Where the commit has no digest because history is missing, a digest of it cannot be checked, and this is exit code 1. A program can offer to check only the files. For this the tag needs a `Bolt-Tree` line. And if there is a digest in the name of the ref, which is about the history, the tag needs a good signature: this covers its name too, and nothing else can show that the digest there is right.

Signatures are left to Git: `git verify-tag` decides whether one is good, with the keys of the user. A signature covers the name of the tag object that it is in, and the digests that this one states. Of another tag object to which this one leads, it covers only the ID. So where a good signature is asked for, it has to be that of the first tag object, and a digest has to be in the name of the ref or in that tag object. Those in other tag objects still have to be right.

## 6. (Removed in v7)

The index (`refs/bolt/index`) was removed in `git-bolt` 7.0.0; remove any leftover ref from earlier versions with `git update-ref -d refs/bolt/index`.

## 7. Pinned repositories and workflow actions

A repository can pin external Git dependencies — CI workflow actions, Cargo Git dependencies, submodules, or any self-hosted Git repository — in `.bolt/pins.lock` and govern them with `.bolt/policy`. Both files are host-neutral: every repository is identified by an explicit URL (`https://`, `http://`, `ssh://`, `git://`, or `file://`) with no implicit default host. Because `b3:` digests hash only Git objects, switching a pinned repository to another host or mirror leaves every digest unchanged.

When a checkout also has GitHub Actions workflows (`.github/workflows/*.yml` and `*.yaml`, `action.yml` and `action.yaml` at the top, and the local actions `uses: ./...` they call), the workflow scanner expands GitHub's `owner/name@<ID>` and `owner/name/<path>@<ID>` shorthand into `https://github.com/<owner>/<name>` (lowercased, matching GitHub's namespace). When verifying or locking a workflow-referenced remote commit, `git-bolt` also reads the referenced `action.yml`/`action.yaml` or reusable workflow file directly from that commit's verified Git tree and recursively checks and locks any transitive actions it invokes (up to depth 8, refusing unpinned tags, symlinks, submodules, and missing explicit subpaths). Images (`docker://...`) are not checked. Non-workflow pins (`--pin` or preserved non-workflow lockfile rows) are not scanned as GitHub Actions. How to read YAML is not specified here. `git-bolt` refuses a workflow if it cannot tell with certainty which actions are used in it.

The two files below have to be UTF-8. A `CR` at the end of a line is ignored.

### 7.1 `.bolt/pins.lock`

This file records the digests of pinned repositories. Its first line is `# git-bolt-pins-v5`. Every other line is a row:

```text
<repo-url> TAB <ID> TAB <scope> TAB b3:<52 characters>
```

- `<repo-url>` is an explicit host-neutral repository URL with scheme `https://`, `http://`, `ssh://`, `git://`, or `file://`, with scheme and host lowercased, the path lowercased too when the host is `github.com` (as the workflow scanner writes it), trailing `/` and `.git` removed, no whitespace/control bytes/query/fragment/password, and no empty, `.`, or `..` path segments. Bare `owner/name` is refused in `v5` (no implicit default host).
- `<ID>` is the full commit (or tag) object ID.
- `<scope>` says what the digest covers: `tree` is that of the directory of the commit that the ID leads to, and so of its files; `commit` is that of the commit and its full history.

`git bolt lock` writes the rows in ascending order of repository URL and ID, one for each. It updates repositories referenced by `.github/workflows` or `--pin <repo-url>@<ID>` and preserves and verifies existing rows for other repositories (such as Cargo Git dependencies, submodules, or self-hosted repositories) unless `--prune` is passed. A reader skips empty lines and lines that begin with `#`, accepts any order, and refuses the file if another line does not have this form or if two rows for the same repository and ID differ. For backward compatibility, readers also accept legacy `# git-bolt-pins-v4` (`b31`), `# git-bolt-pins-v3`, and `# git-bolt-pins-v2` lockfiles (mapping their bare `owner/name` column to `https://github.com/<owner>/<name>`), and `git bolt lock` upgrades them to `# git-bolt-pins-v5`.

### 7.2 `.bolt/policy`

People write this file. Its first line is `# git-bolt-policy-v3` (readers also accept legacy `# git-bolt-policy-v2`, mapping bare `owner/name` to `https://github.com/<owner>/<name>`). In the lines after it, any number of blanks (`SP` or `TAB`) can stand between two words, around the `=`, at the start and at the end. Empty lines and lines that begin with `#` are skipped. The others are rules, with `<repo-url>` as in §7.1:

| Line | Meaning for a pinned repository or workflow action |
| --- | --- |
| `pin <repo-url> [tree\|commit]` | It has to have a row in the lockfile, with at least this scope, and the digest has to be right. |
| `signed-tag <repo-url> [tree\|commit]` | A tag with a good signature has to lead to it, and this signature has to cover a right digest of this scope (§5.3). |
| `unlisted = error` | A workflow action without any rule needs a row in the lockfile, as with `pin`. |
| `unlisted = ignore` | A workflow action without a rule is only checked if the lockfile has a row for its repository. |

Without a scope, `tree` is meant. Without an `unlisted` line, `error` is meant. The file is refused if it has any other line, two `unlisted` lines, or two lines of the same kind for one repository. A repository with a rule of both kinds has to meet both, each with its own scope.

- A workflow action that is checked has to be pinned to a full ID. `@v4` is refused.
- Every row in the lockfile is checked, also if no workflow names it.

## 8. Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Everything that was to be checked is right. |
| 1 | Input that is refused, a rule of a policy that is not met, something missing, or wrong use of the program. |
| 2 | A digest that is recorded or stated is not the one that was computed, or one ID was read as two different objects. |
| 3 | A file of `git-bolt`'s own is damaged, or cannot be read or written. This says nothing about the repository. |
| 4 | Two different objects are at hand that Git hashes to the same ID: a hash collision. |

If one run finds several of these, it exits with 4 before 2, 2 before 3, and 3 before 1. A program may stop at the first thing that it finds in a ref or a commit, so another one can be found only after that was put right.

Code 2 is not a proof of anything: a mistaken statement, a damaged disk, an error in a program or an attack can be behind it.

## 9. Limits

| What | Limit |
| --- | --- |
| A file | none |
| A commit, a directory, a tag object, or a file of §7 | 64 MiB each |
| Directories within one another, with the one of the commit | 4,096 |
| Tag objects between a ref and a commit | 64 |
| Commits, and the length of a history | none |

What is over a limit is refused. A program may have lower limits if it says so when it reaches one.

## 10. The files of `git-bolt` in the Git directory

`git-bolt` keeps files of its own there, with names that begin with `bolt-` or `.bolt-`. Their formats are not specified, and any version can change them. Other programs should not read or write them.
