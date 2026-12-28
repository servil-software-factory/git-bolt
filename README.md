# git-bolt

**`git-bolt` is a complement to Git's own SHA-256, not an alternative: it gives every Git commit in both SHA-1 and native SHA-256 repositories a canonical 256-bit BLAKE3 ID, computed from all its files and its whole history. If somebody you trust tells you that ID, you can check that you have the same files and the same history.**

Git's own commit ID is meant to do that, but there are two gaps:

- **In most repositories, it is a SHA-1 hash.** In 2017, researchers made [two different files with the same SHA-1](https://shattered.io). Git recognizes files made with that method. If somebody finds a new method, two people can have different files under the same commit ID, and Git will not notice. ([What about Git's own SHA-256?](#what-about-gits-own-sha-256))
- **The name of a release is not tied to its content.** Whoever controls a repository can put the tag `v1.4.0` on another commit. If you did not have that tag before, Git will not notice that either.

The second ID is a 256-bit BLAKE3 hash. We call it the **digest** of a commit. `git-bolt` computes it for any commit in a full clone, and does not change the commit:

```text
$ git bolt id
j5r3m7wp5jq8d2vsqm7k23bmbx37yqdkhh48dkr4n7x9atvzvr31
```

A digest is only useful if you can compare it with one from a source that you trust:

| What you want to know | What you compare the digest with |
| --- | --- |
| Is this the release that the maintainers published? | The digest in the name of its tag, `v1.4.0+b3-j5r3m7wp...`, as they announced it |
| Do my colleague and I have the same files and history? | What `git bolt id` prints for your colleague |
| Do the actions in my workflows still have the files that I locked? | The digests in `.bolt/pins.lock`, a file in your repository |
| Has something in this clone changed since `git-bolt` first saw it? | The digests that it has recorded here, in its [Notebook](#the-notebook) |

Without such a digest, `git-bolt` cannot tell you whether the first copy that you get is right. It never says who made the files, or whether they are any good. And it does not look into submodules: they are repositories of their own.

The full contract — exact digest formats, caller obligations, what `git-bolt` covers, and what it does not — is in [SPEC.md](SPEC.md) and [SECURITY.md](SECURITY.md#what-it-protects-from).

## Try it

This changes nothing in your repositories. [Download the program](https://github.com/servil-software-factory/git-bolt/releases/latest) for Linux, macOS or Windows, or, if you have Rust, run `cargo install git-bolt --locked`. (If you use version 5, read [how to upgrade](ADVANCED.md#from-version-5) first.)

Then check a release of `git-bolt` itself. We announced version 5.1.0 on [X](https://x.com/johnservil/status/2134763774855041398) and on [Bluesky](https://bsky.app/profile/johnservil.bsky.social/post/3n54xwhncfx2s), with the full name of its tag. The digest in that name was computed by the rules of version 5, which differ from today's:

```text
$ git clone https://github.com/servil-software-factory/git-bolt
$ cd git-bolt
$ git bolt check v5.1.0+b3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40
commit 009f5d00581a726748447e27a5edd40b3703c170 (v5.1.0+b3-419p3zgycyk9zka1c2k0vrafaxp3hwsryavse6wvcs2wgnctrv40)
  digest:     b3:j78skb6j11jxwvf57tv5z590pk04y29nwhxfbszhggqvf3ze3rah
  compared:   its name, Bolt-Tree, Bolt-Commit: right, by the rules of git-bolt 5
  history:    complete; 229 commits, 0 with a complete stamp
  stamp:      none; in other formats, not checked: blake3-v3
```

The `compared` line has the answer: the files and the history match the tag name in the announcement. If anybody had changed a file, or a commit from years ago, you would see an error here. (The `digest` line shows a different digest because it uses today's rules. `Bolt-Tree` and `Bolt-Commit` in the tag message also state digests. [Stamps](#stamp-your-commits) are explained below.)

## Publish a release

```sh
git bolt tag v1.4.0 --digest-name
```

This makes a signed tag with the digest in its name: `v1.4.0+b3-j5r3m7wp5jq8d2vsqm7k23bmbx37yqdkhh48dkr4n7x9atvzvr31`. If you have no key to sign with, add `--unsigned`. Push it like any other tag.

Then put the full name where somebody who breaks into the repository cannot change it: on your website, in an email or in a post. Anyone who gets the name there can check the release with `git bolt check`, and needs no key for that.

The digests are also in the tag message:

```text
Bolt-Tree: b3:h62sewepbekb2jjxp0y9g2ed2qfnxh8ehf6em05v59j5yft8yakh
Bolt-Commit: b3:j5r3m7wp5jq8d2vsqm7k23bmbx37yqdkhh48dkr4n7x9atvzvr31
```

So your signature covers them. An ordinary signed tag names its commit only by Git's ID. People who trust your key can run `git bolt verify tag <name>`, which checks the signature and the digests.

This also works for a tag with a plain name, which you get without `--digest-name`. Use one if your users need the tag for something that does not allow `+` in a name, such as a container registry or a Go module.

To verify that the checked-out files on disk match a verified commit byte-for-byte — catching `.gitattributes` filters such as `eol=crlf`, unexpected or gitignored files, wrong executable bits on Unix, and mismatched symbolic link targets — run `git bolt verify checkout` (or `git bolt verify checkout <commit> --expect <digest>`).

## Lock your GitHub Actions

A workflow names an action by its commit ID, a SHA-1 hash: `uses: actions/checkout@3d3c42e5...`. This computes a digest for each action that your workflows use:

```sh
git bolt lock
```

It writes the digests to a file, which you commit:

```text
$ cat .bolt/pins.lock
# git-bolt-pins-v5
https://github.com/actions/checkout	3d3c42e5aac5ba805825da76410c181273ba90b1	tree	b3:kd3hy67qs3rzjy8g8387p4dg5r28g10nvy6td1sv3n3zs2dvmvh1
```

Each row uses an explicit, host-neutral repository URL (no implicit default host), so the same lockfile works for GitHub Actions, self-hosted Git servers, submodules, and Cargo Git dependencies alike — and switching mirrors changes only the URL column, never the `b3:` digest. `git bolt lock` updates workflow actions and preserves non-workflow rows unless `--prune` is passed; use `git bolt lock --pin <repo-url>@<commit-id>` to pin any repository directly. Legacy `# git-bolt-pins-v4` files remain readable and upgrade cleanly on `git bolt lock`.

`git bolt verify pins` fetches each action and compares its files with the recorded digest. Run it before the jobs that use the actions:

```yaml
jobs:
  pins:
    runs-on: ubuntu-latest
    steps:
      # Not with actions/checkout, because that is one of the actions to be checked.
      - run: git clone --depth=1 --revision="$GITHUB_SHA" "https://github.com/$GITHUB_REPOSITORY" .
      - run: cargo install git-bolt@6.1.0 --locked
      - run: git bolt verify pins
  build:
    needs: pins
    # ...
```

- **It exits with 1 if an action is not in the file,** for example in a pull request from Dependabot. Look at what is new in the action, then run `git bolt lock` again.
- **It exits with 2 if an action has different files** than when you locked it. Do not let the action run until [you know why](SECURITY.md#an-action-is-wrong).
- **It checks what the pull request says.** Whoever can change the workflow or the files in `.bolt/` can also change what is checked. So check the workflow and those files when you review the pull request.
- **It does not see what the runner gets.** GitHub's runner downloads each action again on its own. So the check detects changes to an action's repository, but not to GitHub or the runner.

With a `.bolt/policy` file, you can also require a signed tag, or leave out some actions: see [Rules for actions](ADVANCED.md#rules-for-actions).

## Have Git check by itself

With `git bolt enable`, Git runs a check before each branch or tag it writes: in `git fetch`, `git pull`, `git clone`, `git commit` and so on. It compares what is new with every digest that it finds: in the names and messages of tags, in [stamps](#stamp-your-commits), and in the Notebook.

There are two things that it cannot do. Most commits come without a digest. They pass because there is nothing to compare them with. And it does not know what was announced. Check for yourself whether the tag name matches the announcement.

Before you turn it on:

- **It applies to all your repositories — and tools that call Git.** `git bolt enable --local` turns it on in one repository. With global `git bolt enable` on Git 2.54+, tools that fetch via the `git` CLI (including Cargo 1.101.0+, `uv`, `npm`, and `git submodule` for Git dependencies pinned to `+b3-...` tags; see [Cargo and package managers that call Git](ADVANCED.md#cargo-and-package-managers-that-call-git) and the [live Cross-Ecosystem Package Manager Matrix](https://servil-software-factory.github.io/git-bolt/)) are checked automatically. `git bolt disable` turns it off again, and `git bolt disable --local` turns it off in one.
- **It needs Git 2.54 or later.** With Git 2.36 to 2.53, use `git bolt fetch` in place of `git fetch`. That checks what you fetch, and needs no setup.
- **It can stop a Git command** if a digest is wrong or something it needs is missing. This happens in partial clones (`git clone --filter`), and in shallow clones (`--depth`) if a fetched tag states a commit digest in its name or its message. The message says what to do next.
- **It does not change your commits,** and your other hooks still run.
- **It adds about 5 ms** to a commit or a fetch. The first time it runs in a repository, it reads the whole history. That takes 4 seconds for Git's own repository, with 87,000 commits, and 99 seconds for the Linux kernel, with 1.5 million. It does this again after Git has packed its files anew (`git gc`), which Git does by itself from time to time. On Windows, hooks re-read loose objects on each run until `git gc` packs them. ([How we measured](QUALITY.md#speed))

```sh
git bolt enable
```

This is what an alarm looks like. The maintainers of a library announce `v1.4.0+b3-kqkbwtct...`. Then somebody moves that tag to another commit, and you fetch it (IDs and digests are shortened here):

```text
$ git fetch
git-bolt: error: A STATED DIGEST AND THESE BYTES DISAGREE
ref refs/tags/v1.4.0+b3-kqkbwtct...: its name: commit c23b2e06... should have b3:kqkbwtct...,
but has b3:szt700rp...; the one with b3:kqkbwtct... is 6a6b9193...
Copies are in /home/alice/library/.git/bolt-evidence: commit c23b2e06..., tree 4b08a716...
This can be a mistake, like a tag that was moved, or damaged data, or an attack. ...
What to do now: https://github.com/servil-software-factory/git-bolt/blob/main/SECURITY.md#after-an-alarm
fatal: in 'prepared' phase, update aborted by the reference-transaction hook
```

Git did not write the tag, and [After an alarm](SECURITY.md#after-an-alarm) says what to do now. Git alone would have accepted it because you did not have this tag before. Nobody had to break SHA-1 for that.

## The Notebook

In `.git/bolt-notebook`, `git-bolt` records the digest of each object it verifies. When it sees the same Git ID again, it compares the digests. This needs no digest from anybody else. It shows when an object in your clone has changed, for example because a disk has failed or a program has written to `.git`.

It does not take the place of the other digests. It has nothing to compare a new object with. And if you already have an object, Git keeps the first copy and does not look at a second one. So the Notebook will seldom detect an attack during a fetch.

This verifies everything at once: all branches and tags with their whole history, the locked actions, and all of it against the Notebook. With `--verify-sig`, it checks the signatures of tags as well.

```sh
git bolt verify
```

`git bolt help` lists all commands.

## Stamp your commits

**This changes your commits.** So agree on it with everybody who works on the repository, and read [what else changes](ADVANCED.md#stamps) first. With

```sh
git bolt enable --local --stamp-commits
```

each new commit in this repository gets one more line, with the digests of its files and of its parents (shortened):

```text
$ git cat-file -p HEAD
tree eac2bf2cc12658d03934c08cf9a2fdfc4707eca8
parent 7c973f93409a1e07ac2371c0d300c8ec353fb1f3
author Alice <alice@example.org> 1797897600 +0000
committer Alice <alice@example.org> 1797897600 +0000
bolt-links b31 sha1 t=eac2bf2c...:xyz3tmzj... p=7c973f93...:bt7t8n7n...

With a stamp
```

So every clone includes the digests, and `git-bolt` compares them there. The stamp changes the commit's Git ID: `git commit` still prints the old ID, and `git log` shows the new one. The digest stays the same, because the stamp is not a part of it.

## What about Git's own SHA-256?

**`git-bolt` is a complement to Git's own SHA-256, not an alternative.**

Git can also make repositories that use SHA-256 in place of SHA-1, and GitHub has [a preview of them](https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories#about-sha-256-repositories). For a new repository, using SHA-256 is a good idea — and `git-bolt` works natively in SHA-256 repositories too. Running `git-bolt` alongside SHA-256 adds defense in depth from a second, independent hash family (BLAKE3 + SHA-256), plus three things Git's SHA-256 does not provide on its own:

- **Digest-bound release tags** (`v1.4.0+b3-...`) tying a tag's name and signature to the exact files and history.
- **Working-tree verification** (`git bolt verify checkout`) catching `.gitattributes` filters, unexpected files, permissions, and symlinks on disk.
- **GitHub Actions pin locking** (`.bolt/pins.lock`) verifying workflow actions even while GitHub Actions itself still pins actions by SHA-1 commit IDs.

For existing SHA-1 repositories, switching to SHA-256 means converting into a new repository where every commit gets a different ID, and stock Git cannot fetch or push between the two. `git-bolt` works in the SHA-1 repository you have today with zero server changes — and when a repository migrates to SHA-256 (or mirrors SHA-1 and SHA-256 side by side with [`bolt-bridge`](https://github.com/servil-software-factory/bolt-bridge)), its commits keep the exact same 52-character Base32 `b3:...` digest across both formats (unless it has submodules).

## How we check it

- **The format is [specified](SPEC.md).** A second implementation, written in Python from that text alone, computes the same digests for all our examples.
- **There is a [proof in Lean](lean/README.md)** that two commits with the same digest have the same files, messages and history, unless somebody has found two inputs with the same BLAKE3 hash. It is about the format, and not about our program.
- **We test the tests:** a program puts more than two hundred mistakes into the code, one at a time, and the tests have to notice each of them.
- **Two machines build each binary,** and we publish it only if both produce the same bytes.
- **Before every major release, AI models from three companies look for mistakes in all the code.** We announce the review before it starts and publish all the answers in [`audits/`](audits).
- **It is written in Rust without `unsafe`.** It uses one library, [our own BLAKE3](https://github.com/servil-software-factory/BLAKE3), which has assembly code and `unsafe` in it. For everything else it relies on Git.

[Quality](QUALITY.md) has the details, and says what all of this does not cover.

## More

- [Security](SECURITY.md): what `git-bolt` protects you from, what it does not do, and what to do after an alarm
- [Advanced use](ADVANCED.md): stamps, signatures, rules for actions, settings, scripts, and moving from version 5
- [Design](DESIGN.md): why it is built this way
- [The formats](SPEC.md) and [those of earlier versions](LEGACY.md)
- [Contributing](CONTRIBUTING.md) and the [Changelog](CHANGELOG.md)
- [jj-bolt](https://github.com/servil-software-factory/jj-bolt) does the same for Jujutsu

## Thanks to our early adopters and contributors

Thank you to everyone who reported a bug, sent a fix, wrote vectors or documentation, tried `git-bolt` in a project of their own and told us what happened, told us where they think we are wrong, or cheered us on:

[@AArnott](https://github.com/AArnott),
[@aphelionz](https://github.com/aphelionz),
[@david415](https://github.com/david415),
[@erenyegit](https://github.com/erenyegit),
[@hu55a1n1](https://github.com/hu55a1n1),
[@huitseeker](https://github.com/huitseeker),
[@josephlhall](https://github.com/josephlhall),
[@Michae2xl](https://github.com/Michae2xl),
[@patcon](https://github.com/patcon),
[@smk762](https://github.com/smk762),
[@vinibarbosabr](https://github.com/vinibarbosabr),
[@Yonkoo11](https://github.com/Yonkoo11),
[@zmanian](https://github.com/zmanian).

And on X, each name linked to a post of theirs:

[@abecedarius](https://x.com/abecedarius/status/2132289754138042471),
[@BTCTurtle](https://x.com/BTCTurtle/status/2131852823121875196),
[@dragonhound3](https://x.com/dragonhound3/status/2132712134903759073),
[@EAEarly_Adaptor](https://x.com/EAEarly_Adaptor/status/2132052015736115421),
[@holosko_eth](https://x.com/holosko_eth/status/2132706976035402068),
[@lamb356_](https://x.com/lamb356_/status/2132199273944998389),
[@Leon_Defi](https://x.com/Leon_Defi/status/2132669191245455510),
[@LeoVasanko](https://x.com/LeoVasanko/status/2132115048533246210),
[@lin_xiao_xia](https://x.com/lin_xiao_xia/status/2131918525321167311),
[@mamudiins](https://x.com/mamudiins/status/2132036817289425123),
[@michael2xl](https://x.com/michael2xl/status/2132836948477895066),
[@rickmanelius](https://x.com/rickmanelius/status/2132186947741417664),
[@rustaceans_rs](https://x.com/rustaceans_rs/status/2132578419456053690),
[@sebuzdugan](https://x.com/sebuzdugan/status/2132090167091401024),
[@shieldedmark](https://x.com/shieldedmark/status/2131391839726948593),
[@Simon_doozie](https://x.com/Simon_doozie/status/2132668159329185814),
[@soligxbt](https://x.com/soligxbt/status/2132236079751409867),
[@sug0x0](https://x.com/sug0x0/status/2132868859015123194),
[@TechySchulz](https://x.com/TechySchulz/status/2132099436620685612),
[@ZEALZdotfun](https://x.com/ZEALZdotfun/status/2131920772348407934).

The lists were gathered from GitHub and from X through December 17, 2026. Someone may be on both, under two names. If you belong here and are missing, or would rather be named differently, open an issue or a pull request, or tell us on X.
