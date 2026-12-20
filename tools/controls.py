#!/usr/bin/env python3
"""Planted-fault control suite for bolt-bridge.

Copies the repository into a disposable temp directory with an isolated
CARGO_TARGET_DIR, verifies the clean baseline passes, then plants each targeted
semantic fault one at a time and asserts that the witness test compiles and
fails at runtime (exit code 100 + FAIL line in nextest output).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "cas_check_enforced_against_peer",
        "src/bridge.rs",
        '            if current_dst != expected_old_dst {\n                return Err(BridgeError::conflict(format!(\n                    "concurrent push / non-fast-forward on {:?}: peer is at {:?}, expected {:?} (pull & rebase/merge first)",\n                    sanitize_for_tty(&upd.refname),\n                    current_dst.map(|o| o.to_hex()),\n                    expected_old_dst.map(|o| o.to_hex())\n                )));\n            }',
        "            let expected_old_dst = current_dst;",
        ("bridge", "multi_ref_push_atomicity_prevents_partial_peer_mutation"),
    ),
    (
        "multi_ref_staged_atomically_not_committed_eagerly",
        "src/bridge.rs",
        "                    tx_ops.push(RefTxOp::Update { refname: upd.refname.clone(), expected_old: expected_old_dst, new_oid: new_d });",
        "                    self.pair.dst.update_refs_atomic(&[RefTxOp::Update { refname: upd.refname.clone(), expected_old: expected_old_dst, new_oid: new_d }])?;",
        ("bridge", "multi_ref_push_atomicity_prevents_partial_peer_mutation"),
    ),
    (
        "rev_shard_blake3_checksum_verified",
        "src/store.rs",
        "    if mac != expected.as_slice() {",
        "    if false && mac != expected.as_slice() {",
        ("lib", "store::tests::rev_shard_roundtrip_and_tamper_detection"),
    ),
    (
        "rev_shard_conflicting_digest_rejected",
        "src/store.rs",
        "                if last.1 != row.1 {",
        "                if false && last.1 != row.1 {",
        ("lib", "store::tests::rev_shard_roundtrip_and_tamper_detection"),
    ),
    (
        "tag_foreign_signature_stripped",
        "src/translate.rs",
        "        if let Some(pos) = cut {\n            return body[..pos].to_vec();\n        }",
        "        if false && cut.is_some() {\n            return body[..0].to_vec();\n        }",
        ("tags_and_submodules", "annotated_lightweight_nested_and_signed_tags_bridge_bidirectionally"),
    ),
    (
        "commit_gpgsig_stripped_on_translation",
        "src/translate.rs",
        '        if k == "gpgsig" || k == "gpgsig-sha256" || k == "bolt-tree" || k == "bolt-parent" || k == "bolt-gitlink" {',
        '        if k == "bolt-tree" || k == "bolt-parent" || k == "bolt-gitlink" {',
        ("lib", "translate::tests::rewrite_commit_translates_bolt_links_and_strips_gpgsig"),
    ),
    (
        "bolt_links_header_translated_across_formats",
        "src/translate.rs",
        '        if k == "bolt-links" {',
        '        if false && k == "bolt-links" {',
        ("bridge", "git_bolt_v5_stamped_commits_and_gbix_v2_index_interoperate_across_sha1_and_sha256"),
    ),
    (
        "submodule_fails_closed_in_live_push",
        "src/bridge.rs",
        "            } else if ftype == 0o160000 {\n                return Err(fail_submodule(&se.name, se.oid));",
        "            } else if ftype == 0o160000 {\n                let fake = GitOid::from_bytes(&vec![0u8; self.pair.dst.fmt().oid_len()], self.pair.dst.fmt()).unwrap();\n                dst_entries.push((0o100644, se.name.clone(), fake));\n                canon_entries.push(mk_canon_entry(b\"100644\", se.name, CanonicalTreeTargetOid::Blob([0u8; 32]))?);",
        ("tags_and_submodules", "submodule_gitlink_fails_closed_in_both_migrate_and_live_push"),
    ),
    (
        "submodule_fails_closed_in_migrate",
        "src/migrate.rs",
        "            if ftype == 0o160000 {\n                return Err(fail_submodule(name, child_oid));\n            }",
        "            if false && ftype == 0o160000 {\n                return Err(fail_submodule(name, child_oid));\n            }",
        ("tags_and_submodules", "submodule_gitlink_fails_closed_in_both_migrate_and_live_push"),
    ),
    (
        "verify_parity_catches_ref_divergence",
        "src/bridge.rs",
        "    if !missing_in_1.is_empty() || !missing_in_2.is_empty() {",
        "    if false && (!missing_in_1.is_empty() || !missing_in_2.is_empty()) {",
        ("tags_and_submodules", "corrupt_reverse_store_and_verify_divergence_including_non_commit_refs_fail_closed"),
    ),
    (
        "verify_parity_catches_tampered_annotated_tag",
        "src/bridge.rs",
        '            let meta_h = to_crockford_32(&ctx.hash_file(meta_tail));',
        '            let meta_h = "bypassed";',
        ("tags_and_submodules", "corrupt_reverse_store_and_verify_divergence_including_non_commit_refs_fail_closed"),
    ),
    (
        "pack_writer_patches_dedup_object_count",
        "src/migrate.rs",
        "        if self.written == self.expected {",
        "        if true || self.written == self.expected {",
        ("migrate_and_sync", "migrate_handles_gpgsig_dedup_and_ref_reachability_scoping"),
    ),
    (
        "init_pair_refuses_foreign_hook_without_force",
        "src/bridge.rs",
        '                if !prev.contains("# managed by bolt-bridge") {',
        '                if false && !prev.contains("# managed by bolt-bridge") {',
        ("migrate_and_sync", "init_pair_refuses_foreign_hook_without_force_and_sync_prune_plus_post_receive_crash_resilience"),
    ),
    (
        "reserved_refs_bolt_push_rejected",
        "src/bridge.rs",
        '            if is_reserved_bridge_ref(&upd.refname) {\n                return Err(BridgeError::general(format!("refusing client push to reserved namespace {:?}", sanitize_for_tty(&upd.refname))));\n            }',
        "            if is_reserved_bridge_ref(&upd.refname) {\n                continue;\n            }",
        ("audit_regressions", "rejects_client_push_to_refs_bolt_index_and_refs_replace"),
    ),
    (
        "index_lookup_cross_verified_against_bolt_rev",
        "src/bridge.rs",
        "        if !peer_h3_ok {",
        "        if false && !peer_h3_ok {",
        ("audit_regressions", "rejects_poisoned_refs_bolt_index_via_bolt_rev_cross_check"),
    ),
    (
        "positional_duplicate_tag_object_header_rejected",
        "src/translate.rs",
        '        if matches!(k.as_str(), "object" | "type" | "tag") {',
        '        if false && matches!(k.as_str(), "object" | "type" | "tag") {',
        ("audit_regressions", "rejects_duplicate_or_out_of_position_tag_and_commit_headers"),
    ),
    (
        "some_none_cas_mismatch_rejected",
        "src/bridge.rs",
        "                (None, Some(_)) | (Some(_), None) => {",
        "                (Some(_), None) => None,\n                (None, Some(_)) => {",
        ("audit_regressions", "rejects_forged_client_old_oid_and_some_none_cas_bypass"),
    ),
]


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="bolt-bridge-controls-")
    try:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "target", "__pycache__"))
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = os.path.join(tmp, "target")
        env["CARGO_PROFILE_TEST_OPT_LEVEL"] = "0"
        env["CARGO_INCREMENTAL"] = "1"
        env["CARGO_TERM_COLOR"] = "never"
        env["NEXTEST_COLOR"] = "never"

        base = subprocess.run(["cargo", "nextest", "run", "--locked", "--no-fail-fast"], cwd=work, env=env, capture_output=True, text=True)
        if base.returncode != 0:
            print("FAIL: clean baseline did not pass:\n" + base.stdout + base.stderr, file=sys.stderr)
            return 1

        total = len(CONTROLS)
        for idx, (name, rel, old, new, (target, witness)) in enumerate(CONTROLS, 1):
            path = os.path.join(work, rel)
            orig = open(path, encoding="utf-8").read()
            if orig.count(old) != 1:
                print(f"FAIL: control {name!r}: expected 1 match for snippet in {rel}, found {orig.count(old)}", file=sys.stderr)
                return 1
            open(path, "w", encoding="utf-8").write(orig.replace(old, new, 1))
            try:
                cmd = ["cargo", "nextest", "run", "--locked", "--fail-fast"]
                if target == "lib":
                    cmd += ["--lib"]
                else:
                    cmd += ["--test", target]
                cmd += ["-E", f"test(={witness})"]
                p = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True)
            finally:
                open(path, "w", encoding="utf-8").write(orig)

            combined = ANSI_RE.sub("", p.stdout + p.stderr)
            if p.returncode != 100 or "FAIL [" not in combined:
                print(f"ESCAPED ({idx}/{total}): {name} (rc={p.returncode})\n{combined}", file=sys.stderr)
                return 1
            print(f"  CAUGHT ({idx}/{total}): {name}", flush=True)

        print(f"PASS: all {total}/{total} planted faults caught.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
