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
        "src/chain/verify.rs",
        "if actual_tree != expected_tree {",
        "if false && actual_tree != expected_tree {",
    ),
    (
        "skip_bolt_parent_compare",
        "src/chain/verify.rs",
        "if actual_p != *exp_p {",
        "if false && actual_p != *exp_p {",
    ),
    (
        "ignore_missing_error_policy",
        "src/hooks.rs",
        'MissingPolicy::Error => Err(format!("ref {} has no BLAKE3 bolt headers (bolt.missing=error)", sanitize_for_tty(refname))),',
        "MissingPolicy::Error => Ok(None),",
    ),
    (
        "ignore_malformed_ref_tx_line",
        "src/hooks.rs",
        'return Err("malformed reference-transaction record: missing second ASCII space".into());',
        "continue;",
    ),
    (
        "disable_no_shallow_enforcement",
        "src/chain/verify.rs",
        "let is_graft = allow_shallow && repo.is_shallow_graft(&oid);",
        "let is_graft = repo.is_shallow_graft(&oid);",
    ),
    (
        "allow_conflicting_expect_pin",
        "src/hooks.rs",
        '    let want_dig = agree(pin_dig, expected_digest.copied(), |a, b| {\n        format!("conflicting BLAKE3 expectations: refname pins {}, --expect requests {}", to_hex(a), to_hex(b))\n    })?;',
        "    let want_dig = expected_digest.copied().or(pin_dig);",
    ),
    (
        "ignore_cache_checksum_check",
        "src/cache.rs",
        "if compute_cache_checksum(body).as_slice() != stored_checksum {",
        "if false && compute_cache_checksum(body).as_slice() != stored_checksum {",
    ),
    (
        "skip_signer_identity_match",
        "src/sign.rs",
        "if orig_id != new_id {",
        "if false && orig_id != new_id {",
    ),
    (
        "skip_gpg_like_wire_validate",
        "src/sign.rs",
        "validate_openpgp_wire(armor)?;",
        "let _ = armor;",
    ),
    (
        "skip_orig_sig_verify",
        "src/sign.rs",
        'verify_sig_identity(fmt, &program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor)',
        'Ok::<Vec<u8>, String>(Vec::new())',
    ),
    (
        "skip_tip_digest_compare",
        "src/chain/verify.rs",
        "(Some(exp), Some(actual)) if actual != exp => (",
        "(Some(exp), Some(actual)) if false && actual != exp => (",
    ),
    (
        "skip_unmatched_gitlink_reject",
        "src/chain/hash.rs",
        "if need_digest && matched_gitlinks.len() != gitlinks.len() {",
        "if false && need_digest && matched_gitlinks.len() != gitlinks.len() {",
    ),
    (
        "skip_dup_tree_entry_reject",
        "src/canonical.rs",
        "if !self.seen_names.insert(name) {",
        "if false && !self.seen_names.insert(name) {",
    ),
    (
        "skip_tag_type_check",
        "src/chain/hash.rs",
        "if let Some(exp) = expected_kind\n            && kind != exp",
        "if false && let Some(exp) = expected_kind\n            && kind != exp",
    ),
    (
        "skip_dup_bolt_tree_reject",
        "src/chain/parse.rs",
        "if st.tree_claim.is_some() {",
        "if false && st.tree_claim.is_some() {",
    ),
    (
        "ignore_git_dir_in_ref_tx",
        "src/hooks.rs",
        "Some(gd) => GitRepo::open_with_git_dir(std::path::Path::new(&gd)),",
        "Some(_) => GitRepo::open(None),",
    ),
    (
        "skip_notebook_collision_reject",
        "src/notebook.rs",
        "if !collisions.is_empty() {",
        "if false && !collisions.is_empty() {",
    ),
    (
        "skip_anchor_tag_rename_reject",
        "src/anchor.rs",
        "if inner_name != bare {",
        "if false && inner_name != bare {",
    ),
    (
        "skip_pin_mismatch_reject",
        "src/pins/mod.rs",
        "if lock_fetch.digest != lock_ent.digest {",
        "if false && lock_fetch.digest != lock_ent.digest {",
    ),
    (
        "skip_signed_tag_pin_verify",
        "src/pins/mod.rs",
        "if !task.signed_layers.is_empty() {",
        "if false && !task.signed_layers.is_empty() {",
    ),
]


# Each new control has a specific runtime witness. Require that test to
# fail, not an unrelated failure, compilation error, or empty selection.
FRONTIER_CONTROLS = [
    (
        "frontier_plain_as_stamped", "src/chain/cache.rs",
        "Some(Fact::Plain(d, n)) => (d, n, false)", "Some(Fact::Plain(d, n)) => (d, n, true)",
        "plain_is_not_stamped_policies_and_rejected_transactions_still_apply",
    ),
    (
        "frontier_lose_gitlink_coverage", "src/chain/cache.rs",
        "Fact::Tree(m.digest()?, m.height, m.legacy_gitlinks)", "Fact::Tree(m.digest()?, m.height, 0)",
        "cached_legacy_coverage_still_resolves_checked_out_submodules_when_stamping",
    ),
    (
        "frontier_skip_parent_check", "src/chain/verify.rs",
        "check_parent(idx, &oid, digest(p)?, exp)?;", "let _ = check_parent(idx, &oid, digest(p)?, exp);",
        "stamped_parent_checks_hold_across_a_plain_tip_and_a_warm_cut",
    ),
    (
        "frontier_ignore_manifest_checksum", "src/cache/frontier.rs",
        "if hash_with_context_key(CONTEXT, body).as_slice() != sum {", "if false && hash_with_context_key(CONTEXT, body).as_slice() != sum {",
        "shallow_and_repacked_history_do_not_reuse_an_old_generation",
    ),
    (
        "frontier_ignore_page_checksum", "src/cache/catalog.rs",
        "if hash_with_context_key(CONTEXT, &bytes) != page.checksum {", "if false && hash_with_context_key(CONTEXT, &bytes) != page.checksum {",
        "same_tip_empty_commit_and_changed_path_do_only_new_work",
    ),
    (
        "frontier_ignore_overlap", "src/cache/frontier.rs",
        "if pack_contains(&mut index, oid)? {", "if false && pack_contains(&mut index, oid)? {",
        "added_loose_copy_of_packed_object_forces_full_verification",
    ),
    (
        "frontier_ignore_pack_bytes", "src/cache/frontier.rs",
        "fresh.is_none() || fresh != *d", "fresh.is_none() && fresh != *d",
        "metadata_refresh_requires_unchanged_pack_bytes_and_index",
    ),
    (
        "frontier_ignore_index_identity", "src/cache/frontier.rs",
        "live.hash == p.hash && live.idx_fp == p.idx_fp", "live.hash == p.hash",
        "metadata_refresh_requires_unchanged_pack_bytes_and_index",
    ),
    (
        "frontier_ignore_pack_mapping", "src/cache/frontier.rs",
        "mapping != prior.mapping", "false",
        "catalog_rotation_keeps_the_base_and_recent_work",
    ),
    (
        "frontier_accept_unbacked_input", "src/cache/frontier.rs",
        "if matches!(self.sources, Sources::Uncovered) {", "if false && matches!(self.sources, Sources::Uncovered) {",
        "virtual_tree_not_in_the_sealed_store_is_not_published",
    ),
    (
        "frontier_ignore_removed_dependency", "src/cache/frontier.rs",
        "prior.loose.keys().any(|k| !files.loose.contains_key(k))", "false",
        "warm_loose_tree_missing_blob_cannot_hide_behind_commit",
    ),
    (
        "frontier_ignore_concurrent_storage_change", "src/notebook/continuity.rs",
        "if !store_covered() {", "if false && !store_covered() {",
        "changed_store_during_verification_replays_before_recording",
    ),
    (
        "frontier_ignore_notebook_change", "src/notebook/continuity.rs",
        "if !covered {", "if false && !covered {",
        "changed_notebook_is_replayed_and_a_previous_match_cannot_hide_a_conflict",
    ),
    (
        "frontier_ignore_history_checksum", "src/notebook/continuity.rs",
        "if hash_with_context_key(CTX, body).as_slice() != tag {", "if false && hash_with_context_key(CTX, body).as_slice() != tag {",
        "sharing_a_notebook_preserves_coverage_but_a_different_one_starts_cold",
    ),
    (
        "frontier_skip_same_tick_comparison", "src/cache.rs",
        "(self.ctime_sec, self.ctime_nsec) < cutoff", "(self.ctime_sec, self.ctime_nsec) <= cutoff",
        "cache::frontier::only_prior_ticks_on_the_same_device_can_skip_file_bytes",
    ),
    (
        "frontier_accept_any_valid_trail", "src/notebook/continuity.rs",
        "Some(t) => t.latest.digest == mark.digest || t.earlier.contains(&mark.digest),", "Some(_) => true,",
        "sharing_a_notebook_preserves_coverage_but_a_different_one_starts_cold",
    ),
    (
        "frontier_skip_new_pack_against_loose", "src/cache/frontier.rs",
        "if !extra.is_empty() && !ObjectIndex::check_disjoint(&extra, &files.loose) {",
        "if false && !extra.is_empty() && !ObjectIndex::check_disjoint(&extra, &files.loose) {",
        "disjoint_new_pack_reuses_history_but_overlapping_pack_does_not",
    ),
    (
        "frontier_skip_comparing_pack_copies", "src/cache/frontier.rs",
        "                copies.verify(common)?;", "                drop(copies);",
        "normal_thin_fetch_with_a_local_delta_base_does_not_disable_future_hits",
    ),
    (
        "frontier_ignore_duplicate_bytes", "src/cache/copies.rs",
        "*e.get() == raw,", "e.get().0 == raw.0,",
        "cache::copies::duplicate_names_require_equal_kind_and_raw_bytes",
    ),
    (
        "frontier_forget_blob_observation", "src/chain/cache.rs",
        "*used = true;\n            (d, None)", "*used = true;\n            return Some((d, None));",
        "shallow_fallback_reobserves_a_cached_blob_without_skipping_its_tree",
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
        cases = [(*case, None) for case in CONTROLS] + FRONTIER_CONTROLS
        for name, rel_path, old, new, witness in cases:
            full = os.path.join(work, rel_path)
            orig = open(full).read()
            if orig.count(old) != 1:
                print(f"FAIL: control {name}: pattern appeared {orig.count(old)} times in {rel_path}", file=sys.stderr)
                return 1
            command = ["cargo", "nextest", "run", "--locked"]
            if witness:
                command += ["--lib"] if "::" in witness else ["--test", "frontier"]
                command += ["-E", f"test(={witness})"]
            open(full, "w").write(orig.replace(old, new, 1))
            try:
                res = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True)
            finally:
                open(full, "w").write(orig)

            if res.returncode == 0:
                print(f"FAIL: planted fault {name} was NOT caught!", file=sys.stderr)
                return 1
            if res.returncode != 100 or "failed" not in (res.stdout + res.stderr):
                print(f"FAIL: planted fault {name} exited {res.returncode} (expected 100):\n{res.stdout}\n{res.stderr}", file=sys.stderr)
                return 1
            if witness and f"test {witness} ... FAILED" not in res.stdout + res.stderr:
                print(f"FAIL: control {name}: expected failure of {witness}:\n{res.stdout}\n{res.stderr}", file=sys.stderr)
                return 1
            if name == "ignore_git_dir_in_ref_tx":
                exe_name = "git-bolt.exe" if os.name == "nt" else "git-bolt"
                mut_bin = os.path.join(target_dir, "debug", exe_name)
                if not os.path.isfile(mut_bin):
                    print(f"FAIL: mutated binary missing at {mut_bin}", file=sys.stderr)
                    return 1
                smoke = subprocess.run([sys.executable, os.path.join(work, "tools", "smoke_user_env.py"), "--bin", mut_bin], cwd=work, env=env, capture_output=True, text=True)
                smoke_out = smoke.stdout + smoke.stderr
                if smoke.returncode == 0:
                    print("FAIL: clean-$HOME smoke suite did NOT catch planted fault ignore_git_dir_in_ref_tx!", file=sys.stderr)
                    return 1
                if "[1/11] global enable + SHA-1 commits: OK" not in smoke_out or "reference-transaction hook" not in smoke_out or "clone-from-non-repo" not in smoke_out:
                    print(f"FAIL: smoke suite failed for an unrelated reason on ignore_git_dir_in_ref_tx:\n{smoke_out}", file=sys.stderr)
                    return 1
            caught += 1
            print(f"  CAUGHT ({caught}/{len(cases)}): {name}", flush=True)

        print(f"PASS: all {caught}/{len(cases)} planted faults caught.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
