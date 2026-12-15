# Registration receipt: git-bolt verified frontier

This is the public commitment **before the first model call in this round**. The scope is functional correctness and the evidence for documented security controls, not vulnerability discovery or certification. It concerns a development snapshot, not a release. An earlier, separate design-only review informed the candidate; those reports are not input to this round.

- [Pre-registration](https://github.com/servil-software-factory/git-bolt/blob/633eab3dcac4195b6b44bd3d25c20b45b87b6790/audits/verified-frontier-273a727/PREREGISTRATION.md) · [manifest](https://github.com/servil-software-factory/git-bolt/blob/633eab3dcac4195b6b44bd3d25c20b45b87b6790/audits/verified-frontier-273a727/manifest.json) · [verbatim prompt template](https://github.com/servil-software-factory/git-bolt/blob/633eab3dcac4195b6b44bd3d25c20b45b87b6790/audits/verified-frontier-273a727/prompt-template.txt) · [prompt hashes](https://github.com/servil-software-factory/git-bolt/blob/633eab3dcac4195b6b44bd3d25c20b45b87b6790/audits/verified-frontier-273a727/prompts.json)
- Registration commit `633eab3dcac4195b6b44bd3d25c20b45b87b6790` · canonical git-bolt BLAKE3 `30f4275994fab55a6a63b6b91103e18d2ef962e78a20486c763417328a85705c`
- [Candidate `273a727b93fef1179511835b51971990471bd485`](https://github.com/servil-software-factory/git-bolt/tree/273a727b93fef1179511835b51971990471bd485) · canonical git-bolt BLAKE3 `555b1bacc06563a26301fabdd9463070e475b95037ca5a796c45136736ca144b`
- `prompts.json` SHA-256 `6a8ab2a0ef32d0f4261894f50418e50f12b5b0ac57c98acccb743488602f5a18`
- [Pinned runner](https://github.com/servil-software-factory/.github/blob/ecc2d6e6a37ddfc3ad099475980be160a8811327/tools/audit_run.py) · SHA-256 `1d0e022fc1535700c7ba8fae2e91c0d5d381d824dc5ee09f6908d36df152303e`

Each of the three independent model families receives the same two cumulative change sets since [2.0.0](https://github.com/servil-software-factory/git-bolt/releases/tag/v2.0.0%2Bblake3-929b0f7553d6b4df867bf0203964b54a742fc7328d7d06317cd391e39277bab0) and seven whole-file contexts. The latter cover all 23 Rust source files, the specification, both Cargo files and selected supporting evidence. Some files intentionally occur in multiple contexts. All 27 assignments start in fresh contexts. No earlier response is included. A missing or filtered response will not count as a pass. The template, parameter schedule, automatic ceiling recovery and disposition rules are fixed in the registration above.

To reproduce without API access, use a checkout containing the registered commit and baseline tag. Download the pinned runner, verify its SHA-256, and from the checkout root run:

```sh
p=audits/verified-frontier-273a727
python3 audit_run.py build --manifest "$p/manifest.json" --repo . --out-dir rebuilt
cmp "$p/prompts.json" rebuilt/prompts.json
```

Use `b3sum` on `PATH` for the BLAKE3 fields. The timing record of the public archive is separate from the Git commit dates. Execution uses the runner's `run` command with the locked prompts, parallel model families and a 900-second request timeout. Raw outputs remain separate from the candidate during review.
