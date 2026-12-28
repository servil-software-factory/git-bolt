# Quality

This page says how we make sure that `git-bolt` does what it promises, and what that does not cover.

## The format

- **[SPEC.md](SPEC.md) comes first.** It says what every digest is computed from, and what has to be refused.
- **There is a second implementation,** [`tools/gen_b31_vectors.py`](tools/gen_b31_vectors.py), which was written in Python from the specification alone. It computes the published [test vectors](vectors/b31.json): small repositories with the digest of every object, and an example that breaks each rule. The tests compare the results from `git-bolt` with all these vectors.
- **There are proofs in [Lean](lean/README.md).** The most important one: two commits with the same digest have the same files, the same message and the same history, or somebody has found a hash collision. The definitions behind the proofs compute the same test vectors.
- **Old digests have their own vectors,** from the versions that wrote them. [`tools/check_history.py`](tools/check_history.py) also verifies all our release tags from 1.0 on against the digests in their names.

## The tests

- **They use real Git** in temporary repositories, and each test runs in its own process with an empty home directory.
- **We test the tests too.** [`tools/controls.py`](tools/controls.py) has a list of faults, such as "a digest in the name of a tag is not compared". It puts each fault into the code. The tests for that fault then have to fail. Before version 6.0.0, we also removed each condition in the program and each part of each condition, one at a time. There were more than a thousand in all. We ran all the tests each time. If no test failed, we wrote one or removed the condition. What is left without a test only saves time or memory, or handles things that we cannot cause in a test, like a power failure.
- **A new test has to fail without the change it tests.** On every pull request, [cargo-causal](https://github.com/servil-software-factory/cargo-causal) runs the new tests with the old code.
- **They feed damaged input to every parser.** They make it from good input with the same random changes each time.
- **We compare the workflow reader with a YAML library.** GitHub reads workflows with a .NET library. [`tools/workflow-fuzz`](tools/workflow-fuzz) makes strange workflows and checks whether that library sees an action that `git-bolt` misses. In December 2026, `git-bolt` read 214 million of them, in which the library saw 264 million actions, and missed none. We also put faults into the reader, such as quoted text that ends with its line. The comparison noticed each fault that can hide an action within 20 seconds.
- **[`tools/smoke_user_env.py`](tools/smoke_user_env.py) does what a user does** with the finished program: it turns it on, fetches, makes a release and stamps commits.
- **They check the documentation too.** Every command, option, setting and link in these pages has to exist.

CI runs all of this on Linux. On macOS and Windows, it leaves out the planted faults.

## Speed

[`tools/bench.py`](tools/bench.py) compares `git-bolt` with plain Git and compares different versions of `git-bolt` with each other. These are medians from December 22, 2026, with Git 2.98 on a PC with a Ryzen 7 9700X. In the Linux kernel's repository, each was measured once:

| | Git alone | With `git-bolt` 6 | With 5.1 |
| --- | --- | --- | --- |
| A commit in a small repository | 1.4 ms | 6.3 ms | 8.1 ms |
| The same with `--stamp-commits` | | 11.7 ms | 13.7 ms |
| A fetch of one commit | 3.8 ms | 8.0 ms | 9.8 ms |
| The same with `git bolt fetch` | | 10.6 ms | 8.2 ms |
| Writing a branch in Git's own repository, with 87,000 commits | 0.5 ms | 5.2 ms | 7.2 ms |
| The first check of that repository by a hook | | 4.2 s | 6.4 s |
| `git bolt verify` in that repository | | 4.5 s | 7.2 s |
| The first check of the Linux kernel's repository, with 1.5 million commits | | 99 s | 117 s |
| Writing a branch there after the first two times | | a few ms | 117 s |
| `git bolt verify` there | | 90 s | 151 s |

## Dependencies and releases

- **There is one dependency:** [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3), our own BLAKE3. It contains `unsafe` code and assembly. `git-bolt` itself has none: the compiler refuses it.
- **CI checks the dependencies** with `cargo-deny` and `cargo-vet` ([`supply-chain/`](supply-chain)). It also checks that nobody adds one unnoticed.
- **Two machines build each binary,** and we publish it only if both produce the same bytes. The SHA-256 and BLAKE3 hashes are next to it, and the release name contains the digest of the source.

## Audits

Before every major release, AI models from three companies read the code and look for security problems. To make sure nobody can leave out an answer they do not like, we do the audit like this:

1. **We announce it first.** Before the first model is asked, we publish the exact commit, the models, their settings and every prompt, and have the Internet Archive keep a copy.
2. **We fix what they find.** Each problem that we can confirm gets a test.
3. **We publish everything:** what became of each finding, what the audit cost, and all answers as we received them, including failed ones.

The whole procedure is in [chapter 7 of our manual](https://github.com/servil-software-factory/.github/blob/main/manual/07-preregistered-audits.md).

| Audit | What was examined | Answers | Cost |
| --- | --- | --- | --- |
| [6.1.0](audits/v6.1.0/REPORT.md) | what was new | 7 | $6 |
| [6.0.0](audits/v6.0.0/REPORT.md), [again](audits/v6.0.0-r2/REPORT.md) | everything | 145 | $200 |
| [5.1.0](audits/v5.1.0/REPORT.md) | what was new | 9 | $9 |
| [5.0.0](audits/v5.0.0/REPORT.md) | everything | 36 | $41 |
| [4.1.0](audits/v4.1.0/REPORT.md), [again](audits/v4.1.0-r2/REPORT.md) | the index and the cache | 19 | $20 |
| [4.0.0](audits/v4.0.0/REPORT.md) | everything | 34 | $36 |
| [3.0.0](audits/v3.0.0/REPORT.md), [again](audits/v3.0.0-r2/REPORT.md) | everything | 48 | $66 |
| [2.0.0](audits/v2.0.0/REPORT.md), [again](audits/v2.0.0-r2/REPORT.md) | everything | 27 | $37 |

## What this does not cover

- **AI audits catch only what the models notice.** Each audit works alongside tests, planted faults, and formal proofs; none of them replaces the others.
- **Nothing is proved about the Rust code.** The proofs are about the format. We use examples to test whether the code follows the format.
- **We rely on others:** on Git, on the compiler, on the operating system, and on the assumption that nobody can find two inputs with the same BLAKE3 hash.
- **The code that is released is a little newer than the code that was audited,** because it contains the fixes. Another model reviews the fixes, but not as thoroughly as the audit.
