# Advanced use

You do not need anything on this page to use `git-bolt`. The [README](README.md) has the rest, and `git bolt help <command>` shows the options for each command.

- [Stamps](#stamps)
- [Names and signatures of tags](#names-and-signatures-of-tags)
- [Cargo and package managers that call Git](#cargo-and-package-managers-that-call-git)
- [Rules for actions](#rules-for-actions)
- [Shallow and partial clones](#shallow-and-partial-clones)
- [Settings](#settings)
- [For scripts](#for-scripts)
- [From version 5](#from-version-5)

## Stamps

With `git bolt enable --local --stamp-commits`, each new commit states the digests of its files and its parents. [The specification](SPEC.md#4-stamps) shows the format of this line.

**What gets a stamp:** the commits that `git commit`, `git merge`, `git rebase`, `git cherry-pick` and `git revert` make. Commits made by `git am` get no stamp, and neither do those that GitHub makes when somebody presses a merge button. So merge on your own computer, and push the branch.

**What else changes:**

- **The ID of the commit.** `git commit` prints the ID the commit had before it was stamped. Scripts should use `git rev-parse HEAD`.
- **Signatures.** The stamp is a part of what a signature covers. So `git-bolt` signs a signed commit again, with your key and your Git settings. If you have to touch your key to sign, you have to touch it twice. If signing again fails, the commit stays as it was, without a stamp, and a warning says so. With `git config bolt.resign false`, signed commits never get a stamp.
- **Conversion to SHA-256.** If a repository is set up to keep IDs in both Git formats (`extensions.compatObjectFormat`), Git refuses commits with a stamp. Do not use stamps there. `git fast-export` and `git fast-import` can convert such commits. The commits keep their digests but lose their stamps.

**Verify a stamp.** `git bolt check` shows the stamp of a commit. With `--strict`, it fails unless the commit has a stamp that is complete and right:

```sh
git bolt check HEAD --strict --no-shallow
```

Without `git-bolt`, `git rebase` leaves the stamps out. But `git commit --amend` and GitHub's *Rebase and merge* copy them to the new commits, even though the files or parents have changed. That is not an error, because each digest is right for the object it names. But `--strict` does not accept such a stamp. `git bolt verify` says how many branches and tags lead to a commit with a complete stamp.

**Require stamps.** If everybody who writes to a repository makes stamps, you can require them:

```sh
git config bolt.missing error
```

Then `git fetch` refuses a branch or a tag that leads to a commit without a complete stamp, and `git bolt verify` fails. With `warn`, they print a warning and go on. Your local branches are left out. Only the last commit on each branch counts, not the earlier commits. So this tells you when somebody works without `git-bolt`. It does not keep out an attacker, who can make stamps too.

## Names and signatures of tags

| Command | Name of the tag | Digests in its message | Signed |
| --- | --- | --- | --- |
| `git bolt tag v1.4.0` | `v1.4.0` | yes | yes |
| `git bolt tag v1.4.0 --digest-name` | `v1.4.0+b3-<52 characters>` | yes | yes |
| `git bolt tag v1.4.0 --unsigned` | `v1.4.0` | yes | no |
| `git bolt tag v1.4.0 --lightweight` | `v1.4.0+b3-<52 characters>` | it has no message | no |

`git bolt tag v1.4.0 --format` prints the name with the digest but makes no tag.

Under [SemVer](https://semver.org), the digest in the name is build metadata, so it does not affect the order of versions. But container registries and Go modules do not accept a `+` in a tag. For those, use a plain name and sign the tag.

**Signatures** are made and checked by Git, with its own settings: `gpg.format`, `user.signingKey` and, for SSH, `gpg.ssh.allowedSignersFile`. `git-bolt` has no keys. `git bolt verify tag` checks the signature of a tag. `git bolt fetch` and `git bolt verify` check only the digests, unless you use `--verify-sig`.

**On GitHub, you can keep tags from being moved.** In the settings of the repository, add a ruleset for all tags with *Restrict updates* and *Restrict deletions*. Then nobody can move the tag of a release without changing the rule first. Organizations with GitHub Enterprise can also restrict the names of tags. This regular expression allows only tags that end in a digest:

```text
^.+\+b3-[0-9a-hjkmnp-tv-z]{51}[1h]$
```

If you have such tags from version 5, use `[01gh]` at the end. GitHub does not check whether the digest is right.

## Cargo and package managers that call Git

Starting with Rust 1.101.0, Cargo fetches Git dependencies by running the `git` CLI by default (`net.git-fetch-with-cli = true`). When a `Cargo.toml` names a digest-bound tag:

```toml
[dependencies]
example = { git = "https://github.com/org/example.git", tag = "v1.4.0+b3-j5r3m7wp5jq8d2vsqm7k23bmbx37yqdkhh48dkr4n7x9atvzvr31" }
```

and `git bolt enable` is active on your machine (Git 2.54 or later), Git runs `git-bolt`'s `reference-transaction` hook before Cargo writes the fetched ref (`refs/remotes/origin/tags/...`).

If somebody compromises the repository *after* that tag was published and force-moves the tag to a different commit — even without breaking SHA-1 — `git-bolt` refuses the fetch with `A STATED DIGEST AND THESE BYTES DISAGREE` before Cargo checks out any file.

**Do not follow Cargo's fallback hint after an alarm.** Cargo currently treats a hook refusal (exit status 128) as a transient network error, retries three times, and prints `help: re-try with net.git-fetch-with-cli = false`. Switching `net.git-fetch-with-cli` off falls back to Cargo's built-in Git library, which does not run Git hooks and will silently fetch the moved tag. Inspect `git-bolt`'s alarm message first ([After an alarm](SECURITY.md#after-an-alarm)).

This applies to Git dependencies (`git = "...", tag = "..."`), not crates.io tarballs (which Cargo downloads over HTTPS and verifies against `Cargo.lock` SHA-256 checksums). Any other package manager that fetches a `+b3-...` tag by calling the `git` CLI gets the same check automatically once `git bolt enable` is on.

## Rules for actions

Without a policy, every action that your workflows use has to be in `.bolt/pins.lock`. In `.bolt/policy`, you can set host-neutral rules for any Git repository URL (with no implicit default host; legacy `# git-bolt-policy-v2` files using `owner/name` are still accepted on read):

```text
# git-bolt-policy-v3
unlisted = error
pin https://github.com/actions/checkout
pin https://code.example.org/my-org/deploy commit
signed-tag https://code.example.org/my-org/release-tools
```

| Rule | What it asks for |
| --- | --- |
| `pin <repo-url>` | The repository is in the lockfile, and its digest is right. |
| `signed-tag <repo-url>` | A tag in that repository leads to the commit, states its digest and has a signature that Git accepts. |
| `unlisted = error` | Every other workflow action has to be in the lockfile too. This is the default. |
| `unlisted = ignore` | Other workflow actions are not checked, unless the lockfile has something from their repository. |

Adding `commit` to a rule requires a digest of the whole history. Without it, or with `tree`, the digest covers the files, and `git-bolt` only fetches those. If a repository has a `pin` rule and a `signed-tag` rule, both have to be met.

Each action that is checked has to be pinned to a full ID, not to a tag like `@v4`. For both local actions (`uses: ./...`) and fetched remote composite actions and reusable workflows (`uses: owner/repo@<sha>`, `uses: owner/repo/sub@<sha>`, `uses: owner/repo/.github/workflows/x.yml@<sha>`), `git-bolt` recursively checks the actions that they use (up to depth 8) so an unpinned inner tag like `evil/inner@v1` cannot hide behind an outer commit pin. If a `./...` local action is missing because an earlier step creates it, `git-bolt` says it was not checked and goes on.

**For private repositories,** Git needs a token. Put this step before the steps in the [README](README.md#lock-your-github-actions):

```yaml
      - env:
          TOKEN: ${{ github.token }}
        run: git config --global url."https://x-access-token:$TOKEN@github.com/".insteadOf https://github.com/
```

`github.token` works only for the repository that contains the workflow. If your actions are in other private repositories, use a token that can read them too.

**Other servers.** For GitHub Enterprise, use `--github-base https://github.example.org` with `git bolt lock` and `git bolt verify pins`. `--map owner/name=<address>` fetches one repository from somewhere else.

## Shallow and partial clones

**In a shallow clone** (`--depth`), a part of the history is missing. The digest of a commit covers its history, so you cannot compute it there. You can still compute the digest of its files:

```sh
git bolt id --tree
git bolt verify tag v1.4.0 --tree-only
```

The second command verifies the files of a release against the digest in the tag message. A server could change that message, so the tag has to be signed.

If the hooks are on, `git clone --depth 1` is refused if a fetched tag states a commit digest in its name or its message, because that digest cannot be verified. This is on purpose: a server can make a clone shallow even if you did not ask for that. To get a shallow clone anyway, use `--no-tags`.

**In a partial clone** (`--filter`), some files that `git-bolt` needs are missing. `git bolt help disable` says how to turn it off for such a clone.

## Settings

These settings are in the Git configuration:

| Setting | Meaning |
| --- | --- |
| `bolt.missing` | What to do about a branch or tag that leads to a commit without a stamp: `ignore` (the default), `warn` or `error` |
| `bolt.resign` | Whether to sign a signed commit again after stamping it. The default is `true`. |
| `bolt.ignorePaths` | The hooks do nothing in repositories under this directory. It can be set several times: `git config --global --add bolt.ignorePaths /tmp`. This setting applies only in your own configuration, not in a repository's configuration. |

And these are environment variables:

| Variable | Meaning |
| --- | --- |
| `GIT_BOLT_SKIP_HOOK=1` | The hooks do nothing. |
| `GIT_BOLT_NO_CACHE=1` | The hooks verify everything again. |
| `GIT_BOLT_SINGLE_THREAD=1` | Use one Git process at a time to read a large history. |
| `GIT_BOLT_REAL_GIT=<path>` | Use this Git, and not the first one in `PATH`. |
| `GIT_BOLT_NOTEBOOK=<path>` | Where `git bolt migrate` finds the version 5 Notebook. |

## For scripts

**Exit codes** are the same for all commands. If a hook stops a Git command, the command returns Git's own exit code.

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing is wrong. This also applies if there was no digest to compare with. |
| 1 | Something is missing, refused or not allowed, or the command was wrong. |
| 2 | Something is not what was recorded or stated. This is an [alarm](SECURITY.md#after-an-alarm). |
| 3 | One of `git-bolt`'s own files is damaged, or cannot be read or written. |
| 4 | Proof of a hash collision: two different objects that Git hashes to the same ID |

**`git bolt check --json`** prints one object. If a digest is wrong, or something cannot be read, it prints nothing on standard output, and the exit code is not 0.

| Field | Meaning |
| --- | --- |
| `commit`, `digest`, `files` | The Git ID, the commit digest and the digest of the files alone. `digest` is `null` in a shallow clone. |
| `compared` | Where a correct digest was stated: `its name`, `Bolt-Tree`, `Bolt-Commit`, or `--expect` for a digest you gave. If the list is empty, there was nothing to compare with. |
| `stamp` | `verified`, `partial` (correct for the available history), `copied` (from another commit) or `none` |
| `other_stamps` | Stamps in other formats, which were not checked |
| `history_ends_at` | A commit whose parents are missing in this shallow clone, or `null` |
| `submodules` | Whether there are submodules. Only their Git IDs are covered. |
| `commits`, `stamped_commits` | How many commits there are in the history, and how many of them have a complete stamp |
| `error` | `null`. With `--strict`, if there is no complete stamp, this field gives the reason and the exit code is 1. |

**`git bolt status --json`** prints how `git-bolt` is set up. `hooks` is `off`, `verify`, `stamp` or `broken`, `hooks_skipped` is `true` when `GIT_BOLT_SKIP_HOOK` is set, and `repository` is `null` outside a repository. **`git bolt doctor --json`** prints a list of `checks`, each with a `code`, a `level` (`PASS`, `INFO`, `WARN` or `FAIL`), a `summary` and, if you can do something about it, a `remediation`. `ok` is `false` if one of them has the level `FAIL`, and then the exit code is not 0. Neither output contains paths, IDs or names, so you can include both in a bug report.

Please ignore fields and codes that you do not know, and look at the exit code as well.

## From version 5

**Upgrade on all machines before you make the first tag or lockfile with version 6.** Version 5 does not recognize version 6 digests and refuses them. With version 5 hooks, `git fetch` fails as soon as there is such a tag. In commits that version 6 has stamped, version 5 sees no stamp. So it refuses them if `bolt.missing` is `error`.

1. `cargo install git-bolt --locked`
2. Run `git bolt enable` again, with the same options as before. `--stamp-commits` now also needs `--local` or `--global`.
3. In each repository, run `git bolt migrate`. It compares the repository with the version 5 Notebook, which all repositories shared, and makes a new Notebook for this repository. It also says which tags and locked actions still have older digests.
4. Where there is a lockfile, run `git bolt lock`. It verifies each old digest before it writes the new one.
5. When all repositories are done, delete the old Notebook. It is in `~/.local/share/git-bolt/notebook`, or in `%LOCALAPPDATA%\git-bolt\notebook` on Windows. Version 7 will no longer recognize it.

You do not have to make old tags again: `git-bolt` will verify the digests of all earlier versions forever.

Version 6 digests end in `1` or `h`. Version 5 digests end in `0` or `g`. Some commands are gone. [The changelog](CHANGELOG.md) says what to use instead. So does `git-bolt` if you type one of the old commands.
