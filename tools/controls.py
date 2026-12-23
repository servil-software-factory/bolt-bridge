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
        "            if current_dst != expected_old_dst {",
        "            if false && current_dst != expected_old_dst {",
        ("bridge", "multi_ref_push_atomicity_prevents_partial_peer_mutation"),
    ),
    (
        "multi_ref_staged_atomically_not_committed_eagerly",
        "src/bridge.rs",
        "                    tx_ops.push(RefTxOp::Update { refname: upd.refname.clone(), expected_old: expected_old_dst, new_oid: new_d });",
        "                    self.pair.dst().update_refs_atomic(&[RefTxOp::Update { refname: upd.refname.clone(), expected_old: expected_old_dst, new_oid: new_d }])?;",
        ("bridge", "multi_ref_push_atomicity_prevents_partial_peer_mutation"),
    ),
    (
        "digest_shard_blake3_checksum_verified",
        "src/store.rs",
        "    if mac != expected.as_slice() {",
        "    if false && mac != expected.as_slice() {",
        ("lib", "store::tests::digest_shard_roundtrip_conflict_and_tamper_detection"),
    ),
    (
        "digest_shard_conflicting_digest_rejected",
        "src/store.rs",
        "                if last.1 != row.1 {",
        "                if false && last.1 != row.1 {",
        ("lib", "store::tests::digest_shard_roundtrip_conflict_and_tamper_detection"),
    ),
    (
        "tag_foreign_signature_relocated_to_gpgsig",
        "src/translate.rs",
        "    if let Some(sig) = trailing_sig {",
        "    if false && let Some(sig) = trailing_sig {",
        ("tags_and_submodules", "annotated_lightweight_nested_and_signed_tags_bridge_bidirectionally"),
    ),
    (
        "commit_mergetag_converted_for_git_compat",
        "src/translate.rs",
        '        } else if k == "mergetag" {',
        '        } else if false && k == "mergetag" {',
        ("git_compat_parity", "bolt_bridge_matches_git_compat_object_format_byte_for_byte"),
    ),
    (
        "verify_parity_catches_tampered_annotated_tag",
        "src/bridge.rs",
        "                let meta_h = Digest::new(hash_file(&meta));",
        '                let meta_h = "bypassed";',
        ("tags_and_submodules", "corrupt_digest_store_and_verify_divergence_including_non_commit_refs_fail_closed"),
    ),
    (
        "bolt_links_header_translated_across_formats",
        "src/translate.rs",
        '        if k == "bolt-links" {',
        '        if false && k == "bolt-links" {',
        ("bridge", "stamps_and_the_index_of_git_bolt_work_on_both_sides"),
    ),
    (
        "submodule_fails_closed_in_live_push",
        "src/bridge.rs",
        "            } else if se.mode.is_gitlink() {\n                return Err(fail_submodule(&se.name, se.oid));",
        "            } else if se.mode.is_gitlink() {\n                let fake = GitOid::from_bytes(&vec![0u8; self.pair.dst().fmt().oid_len()], self.pair.dst().fmt()).unwrap();\n                dst_entries.push((TreeMode::parse(b\"100644\")?, se.name.clone(), fake));\n                targets.push(Target::File([0; 32]));",
        ("tags_and_submodules", "submodule_gitlink_fails_closed_in_both_sync_and_live_push"),
    ),
    (
        "submodule_fails_closed_in_bulk_sync",
        "src/migrate.rs",
        "            if e.mode.is_gitlink() {\n                return Err(fail_submodule(e.name, e.oid));\n            }",
        "            if false && e.mode.is_gitlink() {\n                return Err(fail_submodule(e.name, e.oid));\n            }",
        ("tags_and_submodules", "submodule_gitlink_fails_closed_in_both_sync_and_live_push"),
    ),
    (
        "verify_parity_catches_ref_divergence",
        "src/bridge.rs",
        "    if !missing_in_1.is_empty() || !missing_in_2.is_empty() {",
        "    if false && (!missing_in_1.is_empty() || !missing_in_2.is_empty()) {",
        ("tags_and_submodules", "corrupt_digest_store_and_verify_divergence_including_non_commit_refs_fail_closed"),
    ),
    (
        "pack_writer_patches_dedup_object_count",
        "src/migrate.rs",
        "        let trailer: Vec<u8> = if self.written == self.expected {",
        "        let trailer: Vec<u8> = if true || self.written == self.expected {",
        ("migrate_and_sync", "cold_sync_handles_dedup_auto_creates_peer_and_scopes_refs"),
    ),
    (
        "init_pair_refuses_foreign_hook_without_force",
        "src/bridge.rs",
        "        if inspect_hook(repo_dir, name) == HookState::Foreign {",
        "        if false && inspect_hook(repo_dir, name) == HookState::Foreign {",
        ("migrate_and_sync", "init_pair_guards_and_sync_fast_forward_prune_and_post_receive_resilience"),
    ),
    (
        "sync_refuses_non_fast_forward_without_force",
        "src/bridge.rs",
        "    if !is_ff {",
        "    if false && !is_ff {",
        ("migrate_and_sync", "init_pair_guards_and_sync_fast_forward_prune_and_post_receive_resilience"),
    ),
    (
        "reserved_refs_bolt_push_rejected",
        "src/bridge.rs",
        '            if is_reserved_bridge_ref(&upd.refname) {\n                return Err(BridgeError::general(format!("refusing client push to reserved namespace {:?}", sanitize_for_tty(&upd.refname))));\n            }',
        "            if is_reserved_bridge_ref(&upd.refname) {\n                continue;\n            }",
        ("audit_regressions", "rejects_client_push_to_refs_bolt_index_and_refs_replace"),
    ),
    (
        "index_lookup_cross_verified_against_bolt_b3",
        "src/bridge.rs",
        "        if of_peer != digest {",
        "        if false && of_peer != digest {",
        ("audit_regressions", "rejects_poisoned_refs_bolt_index_via_bolt_b3_cross_check"),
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
        "                (Some(_), None) => {\n                    if upd.new_oid.is_none() {\n                        continue;\n                    }\n                    return Err(BridgeError::conflict(format!(\n                        \"concurrent push / non-fast-forward on {:?}: peer is at None, source old_oid was {:?} (pull & rebase/merge first)\",\n                        sanitize_for_tty(&upd.refname),\n                        upd.old_oid.map(|o| o.to_hex())\n                    )));\n                }",
        "                (Some(_), None) => None,",
        ("audit_regressions", "rejects_forged_client_old_oid_and_some_none_cas_bypass"),
    ),
    (
        "index_with_the_digests_of_git_bolt_5_is_rebuilt",
        "src/store.rs",
        "    if raw.starts_with(b\"GBIX\") && raw.get(4).is_some_and(|&v| v < 3) {",
        "    if false && raw.starts_with(b\"GBIX\") && raw.get(4).is_some_and(|&v| v < 3) {",
        ("bridge", "a_pair_from_the_time_of_git_bolt_5_goes_on"),
    ),
    (
        "upgrade_translates_only_what_is_new",
        "src/bridge.rs",
        "            && current_index(self.pair.src(), &mut self.src.reader)?.is_none()",
        "            && false && current_index(self.pair.src(), &mut self.src.reader)?.is_none()",
        ("bridge", "a_pair_from_the_time_of_git_bolt_5_goes_on"),
    ),
    (
        "stamp_in_an_unknown_form_is_left_out",
        "src/translate.rs",
        'if toks.len() < 3 || !["b31", "blake3-v3"].contains(&toks[0]) || toks[1] != src_fmt.as_str() {',
        'if toks.len() < 3 || toks[1] != src_fmt.as_str() {',
        ("lib", "translate::tests::stamps_of_both_formats_are_translated"),
    ),
    (
        "verified_commit_rejects_same_format",
        "src/translate.rs",
        "        if src.format() == dst.format() {",
        "        if false && src.format() == dst.format() {",
        ("lib", "translate::tests::verified_commit_rejects_same_format_and_parent_mismatch"),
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
