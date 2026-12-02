#!/usr/bin/env python3
"""Planted-fault verification controls for git-bolt."""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "skip_bolt_tree_compare",
        "src/chain.rs",
        "if actual_tree != *expected_tree {",
        "if false && actual_tree != *expected_tree {",
    ),
    (
        "skip_bolt_parent_compare",
        "src/chain.rs",
        "if actual_p != *exp_p {",
        "if false && actual_p != *exp_p {",
    ),
    (
        "ignore_missing_error_policy",
        "src/hooks.rs",
        'MissingPolicy::Error => return Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),',
        "MissingPolicy::Error => {},",
    ),
    (
        "ignore_malformed_ref_tx_line",
        "src/hooks.rs",
        'return Err("malformed reference-transaction record: missing second ASCII space".into());',
        "continue;",
    ),
    (
        "disable_no_shallow_enforcement",
        "src/chain.rs",
        "let is_graft = allow_shallow && repo.shallow.contains(&oid);",
        "let is_graft = repo.shallow.contains(&oid);",
    ),
    (
        "allow_conflicting_expect_pin",
        "src/hooks.rs",
        '    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {\n        format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))\n    })?;',
        "    let want_dig = expected_digest.copied().or(pin_dig);",
    ),
    (
        "ignore_cache_mac_check",
        "src/cache.rs",
        "if compute_cache_mac(body).as_slice() != stored_mac {",
        "if false && compute_cache_mac(body).as_slice() != stored_mac {",
    ),
    (
        "skip_ssh_pubkey_match",
        "src/sign.rs",
        "if orig_pk != new_pk {",
        "if false && orig_pk != new_pk {",
    ),
    (
        "skip_gpg_like_signer_match",
        "src/sign.rs",
        "if orig_fpr != new_fpr || orig_signer != new_signer {",
        "if false && (orig_fpr != new_fpr || orig_signer != new_signer) {",
    ),
    (
        "skip_orig_ssh_sig_verify",
        "src/sign.rs",
        'if verify_ssh_sig(&program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor).is_err() {',
        'if false && verify_ssh_sig(&program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor).is_err() {',
    ),
    (
        "skip_tip_digest_compare",
        "src/chain.rs",
        "(Some(exp), Some(actual)) if actual != exp => (",
        "(Some(exp), Some(actual)) if false && actual != exp => (",
    ),
    (
        "skip_unmatched_gitlink_reject",
        "src/chain.rs",
        "if need_digest && matched_gitlinks.len() != gitlinks.len() {",
        "if false && need_digest && matched_gitlinks.len() != gitlinks.len() {",
    ),
    (
        "skip_dup_tree_entry_reject",
        "src/canonical.rs",
        "if !seen_names.insert(e.name.as_slice()) {",
        "if false && !seen_names.insert(e.name.as_slice()) {",
    ),
    (
        "skip_tag_type_check",
        "src/chain.rs",
        "if let Some(exp) = expected_kind\n            && kind != exp",
        "if false && let Some(exp) = expected_kind\n            && kind != exp",
    ),
    (
        "skip_dup_bolt_tree_reject",
        "src/chain.rs",
        "if tree_claim.is_some() {",
        "if false && tree_claim.is_some() {",
    ),
]


def main():
    tmp = tempfile.mkdtemp(prefix="git-bolt-controls-")
    try:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "target", "__pycache__"))
        target_dir = os.path.join(tmp, "target")
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir

        base = subprocess.run(["cargo", "nextest", "run", "--locked", "--no-fail-fast"], cwd=work, env=env, capture_output=True, text=True)
        if base.returncode != 0:
            print("FAIL: clean baseline did not pass!", file=sys.stderr)
            print(base.stdout, file=sys.stderr)
            print(base.stderr, file=sys.stderr)
            return 1

        caught = 0
        for name, rel_path, old, new in CONTROLS:
            full = os.path.join(work, rel_path)
            orig = open(full).read()
            if orig.count(old) != 1:
                print(f"FAIL: control {name}: pattern appeared {orig.count(old)} times in {rel_path}", file=sys.stderr)
                return 1
            open(full, "w").write(orig.replace(old, new, 1))
            try:
                res = subprocess.run(["cargo", "nextest", "run", "--locked"], cwd=work, env=env, capture_output=True, text=True)
            finally:
                open(full, "w").write(orig)

            if res.returncode == 0:
                print(f"FAIL: planted fault {name} was NOT caught!", file=sys.stderr)
                return 1
            if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
                print(f"FAIL: planted fault {name} exited {res.returncode} (expected 100):\n{res.stdout}\n{res.stderr}", file=sys.stderr)
                return 1
            caught += 1
            print(f"  CAUGHT ({caught}/{len(CONTROLS)}): {name}")

        print(f"PASS: all {caught}/{len(CONTROLS)} planted faults caught.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
