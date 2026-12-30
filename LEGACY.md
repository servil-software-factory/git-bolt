# The formats before `git-bolt` 6

`git-bolt` 6 can verify the digests that its earlier versions gave, by the rules that held then. It will always be able to: they are in the names of tags that were published, and nobody can change these any more. It writes none of this, and only looks at it where a tag, a lockfile or `--expect` states such a digest, and in `git bolt migrate`. Other programs can leave all of it out.

This document only says what is different from [SPEC.md](SPEC.md), and uses its terms. The complete old documents are in [version 5.1.0](https://github.com/servil-software-factory/git-bolt/tree/v5.1.0%2Bb3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40): `SPEC.md` for `blake3`, and `SPEC-v3.md` for `blake3-v3`. The programs that made the test vectors are there too, in `tools/`.

| | `blake3` | `blake3-v3` |
| --- | --- | --- |
| Written by | versions 1 to 4 | versions 3 to 5 in stamps, version 5 everywhere |
| A digest as text | `blake3:` and 64 lowercase hexadecimal digits | `b3:` and 52 characters, the last one `0` or `g` |
| In the code | `H1` | `V3` |
| Test vectors | [`v1.json`](vectors/v1.json), [`v1-sha256.json`](vectors/v1-sha256.json), [`history.json`](vectors/history.json) | [`v3.json`](vectors/v3.json), [`v3-conformance.json`](vectors/v3-conformance.json) |

## 1. Digests

**Files** have the same digest in every version.

**Directories** are hashed as in SPEC.md §3.2, but a stamp could give digests for submodules. `G` is a map from the IDs of submodule commits to digests. For a submodule in `G`, the target is the byte 0x02 and the digest in `G`. If an ID in `G` is not that of a submodule somewhere in the directory or below it, the commit is refused. So a directory for which `G` is empty has the same 32 bytes as its digest in version 6.

**Commits** are hashed as in SPEC.md §3.3, with these differences:

- The context is `git-bolt 2026-11-28 commit` for both.
- The digest of the directory is made with the `G` of the commit (§2).
- Of the fields after the parents, `blake3` leaves out those that begin with `gpgsig SP`, `gpgsig-sha256 SP`, `bolt-tree SP`, `bolt-parent SP`, `bolt-gitlink SP`, `signet-tree SP` or `signet-parent SP`. `blake3-v3` also leaves out `bolt-links SP blake3-v3`, if `SP` or nothing follows. Everything else stays: `mergetag`, other signatures, and all other `bolt-links` fields.
- If the commit has no message, the last `LF` is only taken away if there is a parent, or a field that stays.

So a commit without submodules and `bolt-links` fields has the same 32 bytes in both. A stamp of version 6 is a part of what both cover: a commit has another `blake3` and `blake3-v3` digest after it was stamped.

## 2. Stamps

### 2.1 `bolt-tree`, `bolt-parent` and `bolt-gitlink`

Versions 1 and 2 wrote these fields, each of them one line:

```text
bolt-tree blake3 <ID of the directory> <its digest>
bolt-parent blake3 <digest of a parent>
bolt-gitlink blake3 <ID of a submodule commit> <its digest>
```

The digests are `blake3` digests of 64 hexadecimal digits. There is one `bolt-parent` for each parent, in their order.

The commit has no digest in either of the two formats if one of these fields has another form or goes on in a second line, if there is a second `bolt-tree`, if the number of `bolt-parent` fields is not that of the parents, if there are `bolt-parent` or `bolt-gitlink` fields without a `bolt-tree`, or if two `bolt-gitlink` fields give one ID different digests. Fields with another word in place of `blake3` are for other programs, but they too need a `bolt-tree`.

- If `bolt-tree` has the ID of the directory of the commit, the `bolt-gitlink` fields are `G`. For a `blake3` digest, the digests in `bolt-tree` and in each `bolt-parent` also have to be right, in this commit and in all of its history. If one is not, this is exit code 2.
- If it has another ID, someone changed the commit after it was stamped. The fields then say nothing, and `G` is empty.

`git bolt migrate` verifies all stamps of this kind once, by computing the `blake3` digest of everything that a ref leads to. Nothing else in version 6 looks at them unasked.

### 2.2 `bolt-links blake3-v3`

Versions 3 to 5 wrote a line like the one in SPEC.md §4, with `blake3-v3` in place of `b31`, with digests of 64 hexadecimal digits, and after the parents with parts `g=<ID>:<digest>` for submodules.

`git-bolt` 6 takes from it only what it needs for a `blake3-v3` digest: `G`. That is the `g=` parts of the record that has the ID of this commit's directory in `t=`. If there is no such record, `G` comes from the `bolt-gitlink` fields. If a record cannot be read, or if several are for this directory and their `g=` parts differ, the commit has no `blake3-v3` digest.

The digests in `t=` and `p=` are not compared any more. The computed digest covers all files and the whole history, so it shows on its own whether a tag or a lockfile is right.

## 3. Names and tags

What SPEC.md §5 says also holds for these digests:

- The name of a ref can end in `+blake3-` and 64 hexadecimal digits, with the same rules as for `+b3-`.
- `Bolt-Tree:` and `Bolt-Commit:` can state a digest in each of the formats.
- A digest is always compared with the one that is computed by the rules of its own format. The name of a ref and the tag object that it leads to can state digests in different formats; each is checked.

## 4. Lockfiles

The first line shows the version. In both older ones a row has three columns:

```text
# git-bolt-pins-v3
<repository> TAB <ID> TAB <scope>:b3:<52 characters>

# git-bolt-pins-v2
<repository> TAB <ID> TAB <scope>:blake3:<64 hexadecimal digits>
```

A row for a URL in place of `owner/name` is refused, as in SPEC.md §7.1. `git bolt lock` checks each row that it still needs by its own format, and then writes the whole file anew in the current one.

## 5. The Notebook

Up to version 5, `git-bolt` had one Notebook for all repositories of a user. It is a directory in one of these places:

- `$GIT_BOLT_NOTEBOOK`
- `git-bolt/notebook` in `$XDG_DATA_HOME`, in `%LOCALAPPDATA%` on Windows, or in `~/.local/share`

`git bolt migrate` compares a repository with it. It reads `<00..ff>.nb`, `<00..ff>.tsv` and `wal.nb`, and never changes them. Nothing else in version 6 uses that directory, and version 7 will not know it any more.
