# Security

> Status: **Official 1.0** (Servil Software Factory). `git-bolt-blake3-v1` is frozen; audited by repeated cross-family AI audit rounds and Lean proofs of the canonical core, not yet by a human security auditor. See [README.md](README.md) and [QUALITY.md](QUALITY.md).

## Reporting vulnerabilities

If you find a security issue, please open a private advisory through GitHub's security advisory form for this repository (Security tab -> Advisories -> New draft security advisory) or contact Jason Hadler directly. Confirmed vulnerabilities receive fixes, public advisories, crate yanks where unsafe, and public after-action reports for serious released defects.

## Threat model

### Adversaries considered

1. A compromised Git host or mirror attempting to serve a SHA-1 collision or silently alter a blob, tree, commit, or ancestor commit in history.
2. A contributor who crafts a SHA-1 collision in a branch or pull request.

### What git-bolt stops

- **Collision detection below an authentic carrying commit** (`bolt.missing = ignore` or `warn`): whenever a verifier already holds an authentic carrying commit (or verifies a tip against an out-of-band BLAKE3 pin), git-bolt recomputes the 256-bit BLAKE3 hashes of its tree, blobs, and parent commits and aborts on any mismatch, exposing retroactive SHA-1-colliding swaps of any blob, tree, or ancestor beneath that anchor.
- **Explicit pins (`+blake3-<64-hex>` in a ref name or `--expect <64-hex>` in `git bolt check --no-shallow`):** any mismatch between that pinned commit ID and the verified commit chain is rejected fail-closed regardless of `bolt.missing`.
- **Header-coverage policy (`bolt.missing = error`, see [ADVANCED.md](ADVANCED.md)):** rejects incoming remote branch tips and tags lacking verified `bolt-*` headers. This is a **coverage and hygiene policy** ensuring tips stay stamped — not an authentication boundary against a malicious mirror (which can compute valid headers over arbitrary content).

### What git-bolt does NOT stop

- **Unpinned tip substitution:** `bolt-*` headers are unauthenticated. Without an out-of-band BLAKE3 pin (`+blake3-<64-hex>` or `--expect <64-hex>`) or an honest carrying descendant already held locally, an attacker with chosen-prefix SHA-1 collisions (or a malicious mirror) can serve a different commit carrying self-consistent `bolt-*` headers, even under `bolt.missing = error`.
- **Fetch blocking via forged or broken `bolt-*` headers (denial of service):** because `bolt-*` headers are unauthenticated, any contributor with push access (or a malicious mirror, or a history-rewriting tool such as GitHub's "Rebase and merge" on a multi-commit carrying PR) can introduce a commit whose `bolt-*` headers disagree with its content or parents. Plain Git accepts the commit silently, while `git-bolt` fails closed and refuses `git fetch` / `git pull` on that branch until the broken commit is replaced. This is a denial-of-service vector rather than an integrity bypass; inspect the disagreeing commit before using `GIT_BOLT_SKIP_HOOK=1` so routine false alarms do not train contributors to disable verification.
- **Fetch paths without ref updates:** objects arriving without triggering `reference-transaction` (e.g., `git pull <url> <branch>`, `FETCH_HEAD`, bundles, `git am`) are not checked until a later `git bolt check` or `git bolt fsck`.
- Signed commits when re-signing is disabled or unavailable, and annotated tags: by default (`bolt.resign = true`), git-bolt hooks cryptographically verify the original signature, insert `bolt-*` headers, and re-sign locally created SSH, OpenPGP, and X.509 signed commits (verifying the replacement signature and signer-key equality) so the signature covers the BLAKE3 headers too; if `bolt.resign = false`, if re-signing fails/mismatches keys, or if a commit carries `gpgsig-sha256`, the original signed commit is left untouched. Annotated tags never carry `bolt-*` headers (only their target commits are checked).
- Commits created on a forge web UI or by bots without git-bolt: these carry no headers and are rejected under `bolt.missing = error`.
- Server-side enforcement: verification happens only on client machines running git-bolt (unless enforced separately via CI / org rulesets or `git-bolt-app`).
- Unmigrated submodules: gitlinks without a locally checked-out, verified BLAKE3 submodule commit embed a legacy 20-byte SHA-1 commit ID (`0x01`), so a SHA-1 collision inside an unmigrated submodule is not detected.
- Compromised local host, `GIT_BOLT_SKIP_HOOK=1`, malicious `.git/config` hooks, or compromised `git` binary.

## Hardening in Git subprocess calls

Every stock `git` command launched by git-bolt passes `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. Without these flags, a hostile repository could use `refs/replace/*` or a promisor remote to feed the verifier different objects from the ones recorded in history.

Explicit verification commands (`git bolt fsck`, `git bolt check`, `git bolt id`, `git bolt coverage`) always build a fresh, memory-only digest map and never read or write any on-disk cache. Hook paths (`post-commit`, `post-merge`, `post-rewrite`, and `reference-transaction`) use a strictly local `<common_dir>/bolt-cache` protected by a domain-separated unkeyed BLAKE3 integrity checksum (relying on local `.git/` write isolation just like `.git/config`, `.git/hooks/`, and `.git/refs/`), where every cached entry is bound to its immutable packfile hash and file fingerprint (`dev, ino, size, mtime, ctime`, or loose-object fingerprint with a 1-second racy-git smudge guard); any newly fetched packfile or loose object, any duplicate OID across packs/loose files, or any corrupted cache file is a guaranteed cache miss, and rejected fetches never write to the cache (set `GIT_BOLT_NO_CACHE=1` to force memory-only hooks). Metadata object reads (`tree`, `commit`, `tag`) and hook stdin are capped at 64 MiB; if an object or hook input exceeds 64 MiB, git-bolt returns an error and aborts verification rather than allocating unbounded memory.

## Clearing objects from a rejected fetch

Stock `git fetch` writes received objects (loose or packed) into `.git/objects` before the `reference-transaction` hook aborts the ref update. Because `git fetch` has no object quarantine, rejected objects stay dangling in `.git/objects` even though no ref moved.

In a collision scenario — where a malicious mirror served a colliding object under an honest SHA-1 that you did not yet hold locally — a subsequent `git fetch` from an honest remote would reuse that dangling local object and continue to fail verification until the local object store is cleared.

To purge unreachable loose and packed objects left behind by a rejected fetch:

```sh
git gc --prune=now --no-cruft
```

If the repository has `.keep` packs or you are uncertain whether any local ref or reflog already reaches the rejected objects, discard the clone and re-clone from an honest remote.

## Commitment scope and reliance boundaries

Before relying on a verified `b3_commit` digest in a release pipeline or policy gate, note what `git-bolt` binds and what requires separate authenticated evidence (normative details in [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries)):

- **What `b3_commit` binds:** blob contents (`CTX_FILE`), canonical sorted trees (`CTX_DIR`), ordered parent `b3_commit` chains down to roots (unless stopped at `.git/shallow` under `allow_shallow = true`), non-stripped headers (`author`, `committer`, `encoding`, `change-id`, `mergetag`, custom headers), and exact commit message bytes. Submodule gitlinks bind an asserted `0x02 || sub_b3` (when `bolt-gitlink` is present, without verifying the submodule's own objects) or legacy `0x01 || sub_sha1` otherwise.
- **What `b3_commit` does NOT bind:** raw SHA-1 `tree`/`parent` IDs, `bolt-*` / `signet-*` headers, `gpgsig` / `gpgsig-sha256` signatures, annotated tag objects (peeled to the target commit), repository identity, branch identity, release-tag identity, or ordered-stack/review approvals.
- **Tying signatures/approvals to the verified commit:** Prefer signing an explicit attestation directly over `b3_commit` plus policy claims (repository, branch/tag, signer/key ID). If relying on legacy `gpgsig` on a Git commit, verify `gpgsig` and compute `b3_commit` from the **exact same raw commit object** read once by immutable OID, and note that a signature made before `bolt-*` headers existed directly covers SHA-1 `tree`/`parent` IDs.
- **Local inspection vs. host claims:** Verification describes only the local objects inspected during that run — never what a remote host serves to other clients or at other times. Claims about host behavior require host-authenticated evidence or independent transparency logs.
- **Recommended release pinning — digest-bound tags (`<tag>+blake3-<64-hex>`):** Pinning releases with tags like `v1.2.3+blake3-<64-hex>` ([ADVANCED.md](ADVANCED.md#digest-bound-ref-names-blake3-64-hex)) is valid Git + SemVer syntax and is enforced unconditionally on `git fetch`, `git bolt check`, and `git bolt fsck` even under default `bolt.missing = ignore`. Deliver the full `<tag>+blake3-<64-hex>` string over an authenticated channel (signed announcement, attestation, or pinned manifest) so both the human release label and the 256-bit BLAKE3 commitment are bound.

## Hash integrity vs. author authentication

git-bolt provides collision-resistant content integrity (BLAKE3), not author signatures:

- Knowing a commit's BLAKE3 ID guarantees that nobody can substitute different files or history under that ID. It does not prove who wrote the commit.
- For post-quantum or classical author signing alongside BLAKE3 integrity, use an external signing tool (such as GPG, SSH commit signing, or [git-signet](https://github.com/servil-software-factory/git-signet)); see [ADVANCED.md](ADVANCED.md) and those tools' documentation for details.
