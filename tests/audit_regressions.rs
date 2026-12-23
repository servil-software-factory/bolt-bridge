//! Security & correctness regression tests closing every verified finding from audits.

mod common;

use common::{TestDir, bridge, bridge_ok, git, git_in, git_raw_in};
use git_bolt::git::resolve_real_git;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn rejects_client_push_to_refs_bolt_index_and_refs_replace() {
    let td = TestDir::create("reserved-refs");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "hello\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    for forbidden in ["HEAD:refs/bolt/index", "HEAD:refs/BOLT/index", "HEAD:refs/replace/deadbeef"] {
        let out = git_raw_in(&c1, &home, &["push", "--force", "origin", forbidden], None);
        assert!(!out.status.success(), "push to {forbidden} must be rejected");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("reserved namespace"), "unexpected stderr for {forbidden}: {err}");
    }
}

#[test]
fn rejects_poisoned_refs_bolt_index_via_bolt_b3_cross_check() {
    let td = TestDir::create("poisoned-index");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "c1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    fs::write(seed.join("a.txt"), "c2\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c2"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Poison srv2's `refs/bolt/index` so c1's digest points to c2's SHA-256 OID!
    let c1_s1 = git(&srv1, &home, &["rev-parse", "refs/heads/main~1"]).trim().to_owned();
    let c2_s2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let mut r1 = git_bolt::git::GitRepo::open(Some(&srv1)).unwrap();
    let c1 = r1.rev_parse(&c1_s1).unwrap();
    let digest = git_bolt::chain::Verifier::new(&mut r1, false).digest(&c1, git_bolt::digest::Scope::Commit, git_bolt::digest::Format::B31).unwrap();
    let wrong_oid = git_bolt::git::GitOid::from_hex(&c2_s2, git_bolt::git::ObjectFormat::Sha256).unwrap();
    let bad_row = git_bolt::index::IndexRow { digest, oid: wrong_oid };
    let shard = digest[0];
    let bad_blob = git_bolt::index::encode_shard(git_bolt::git::ObjectFormat::Sha256, shard, &[bad_row]).unwrap();
    let bad_blob_oid = git_in(&srv2, &home, &["hash-object", "-w", "--stdin"], &bad_blob).trim().to_owned();
    let bad_tree = git_in(&srv2, &home, &["mktree"], format!("100644 blob {bad_blob_oid}\t{shard:02x}\n").as_bytes()).trim().to_owned();
    let bad_idx_commit = git_in(
        &srv2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {bad_tree}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000\n\ngit-bolt index v3 (b31)\n")
            .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&srv2, &home, &["update-ref", "refs/bolt/index", &bad_idx_commit]);

    let c1_clone = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1_clone.to_str().unwrap()]);
    let push = git_raw_in(&c1_clone, &home, &["push", "origin", &format!("{c1_s1}:refs/heads/poison-test")], None);
    assert!(!push.status.success(), "push relying on poisoned refs/bolt/index must fail closed");
    assert!(
        String::from_utf8_lossy(&push.stderr).contains("refs/bolt/index says that"),
        "expected mismatch diagnostic, got: {}",
        String::from_utf8_lossy(&push.stderr)
    );
}

#[test]
fn rejects_forged_client_old_oid_and_some_none_cas_bypass() {
    let td = TestDir::create("cas-hardening");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["tag", "-a", "v1", "HEAD", "-m", "tag 1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "--tags"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 1. Delete refs/tags/v1 ONLY on srv2 -> invoking pre-receive with Some(tag1) -> Some(tag1) MUST fail with exit 4 (CAS)!
    let tag1 = git(&srv1, &home, &["rev-parse", "refs/tags/v1"]).trim().to_owned();
    git(&srv2, &home, &["update-ref", "-d", "refs/tags/v1"]);
    let real_git = resolve_real_git().unwrap();
    let err = bolt_bridge::pre_receive(&real_git, &srv1, &srv2, &format!("{tag1} {tag1} refs/tags/v1\n")).unwrap_err();
    assert_eq!(err.kind(), bolt_bridge::ErrorKind::Conflict, "Some(old) vs None(peer) must be Conflict, got: {err}");

    // 2. Forged client old_oid on pre-receive stdin (zero OID when ref actually exists on src) MUST fail with exit 4!
    let main_oid = git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let zero = "0".repeat(40);
    let err2 = bolt_bridge::pre_receive(&real_git, &srv1, &srv2, &format!("{zero} {main_oid} refs/heads/main\n")).unwrap_err();
    assert_eq!(err2.kind(), bolt_bridge::ErrorKind::Conflict, "forged old_oid must be Conflict, got: {err2}");
}

#[test]
fn rejects_duplicate_or_out_of_position_tag_and_commit_headers() {
    let td = TestDir::create("dup-headers");
    let home = td.home();
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"hi\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\thi.txt\n").as_bytes()).trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let c2 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nparent {c1}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nc2\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let crafted_tag = git_in(
        &src,
        &home,
        &["hash-object", "-t", "tag", "--literally", "-w", "--stdin"],
        format!("object {c1}\ntype commit\ntag v1\ntagger A <a@b> 2 +0000\nobject {c2}\n\nforged\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c2]);
    git(&src, &home, &["update-ref", "refs/tags/v1", &crafted_tag]);

    let out = bridge(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    assert!(!out.status.success(), "tag with duplicate object header must fail closed");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("duplicate or out-of-position tag object header"),
        "unexpected error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn preserves_mid_message_markers_non_utf8_tagger_and_header_only_tag_newline() {
    let td = TestDir::create("tag-fidelity");
    let home = td.home();
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"ok\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\tok.txt\n").as_bytes()).trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c1]);

    let prose_tag = git_in(
        &src,
        &home,
        &["hash-object", "-t", "tag", "-w", "--stdin"],
        format!("object {c1}\ntype commit\ntag prose\ntagger A <a@b> 1 +0000\n\nExample:\n-----BEGIN PGP SIGNATURE-----\nMore release notes after example!\n")
            .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/tags/prose", &prose_tag]);

    let mut latin1_tag = Vec::new();
    latin1_tag.extend_from_slice(format!("object {c1}\ntype commit\ntag latin1\ntagger Ren").as_bytes());
    latin1_tag.push(0xe9);
    latin1_tag.extend_from_slice(b" <r@b> 1 +0000\n\nBody\n-----BEGIN PGP MESSAGE-----\r\nFAKE\r\n-----END PGP MESSAGE-----\r\n");
    let latin1_oid = git_in(&src, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], &latin1_tag).trim().to_owned();
    git(&src, &home, &["update-ref", "refs/tags/latin1", &latin1_oid]);

    let hdr_only = git_in(
        &src,
        &home,
        &["hash-object", "-t", "tag", "--literally", "-w", "--stdin"],
        format!("object {c1}\ntype commit\ntag hdr-only\ntagger A <a@b> 1 +0000\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/tags/hdr-only", &hdr_only]);

    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);

    let dst_prose = git(&dst, &home, &["cat-file", "tag", "refs/tags/prose"]);
    assert!(dst_prose.contains("More release notes after example!"), "mid-message prose was wrongly truncated: {dst_prose}");
    let dst_latin1 = git_raw_in(&dst, &home, &["cat-file", "tag", "refs/tags/latin1"], None).stdout;
    assert!(dst_latin1.windows(2).any(|w| w == [b'n', 0xe9]), "ISO-8859-1 tagger byte must be preserved");
    let latin1_s = String::from_utf8_lossy(&dst_latin1);
    assert!(
        latin1_s.contains("gpgsig -----BEGIN PGP MESSAGE-----\r\n FAKE\r\n -----END PGP MESSAGE-----\r\n\nBody\n"),
        "trailing CRLF PGP MESSAGE must relocate into gpgsig header: {latin1_s:?}"
    );
    assert!(!latin1_s.split("\n\n").nth(1).unwrap_or("").contains("PGP MESSAGE"));
    let dst_hdr = git_raw_in(&dst, &home, &["cat-file", "tag", "refs/tags/hdr-only"], None).stdout;
    assert!(dst_hdr.ends_with(b"\n"), "header-only tag must keep trailing newline");
}

#[test]
fn sync_guards_force_tags_prunes_annotated_tags_and_handles_explicit_notes_refs_idempotently() {
    let td = TestDir::create("sync-edge-cases");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["tag", "-a", "rel-1", "HEAD", "-m", "v1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "--tags"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 1. Force-update annotated tag on srv1 -> sync without `--force` refuses (exit 4), sync with `--force` updates cleanly!
    let tip1 = git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    git(&srv1, &home, &["tag", "-f", "-a", "rel-1", &tip1, "-m", "v1 revised"]);
    let blocked = bridge(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);
    assert_eq!(blocked.status.code(), Some(4), "rewritten tag must require --force");
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all", "--force"]);
    assert!(git(&srv2, &home, &["cat-file", "tag", "refs/tags/rel-1"]).contains("v1 revised"));
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 2. Delete annotated tag on srv1 and sync --all --prune -> deleted on srv2!
    git(&srv1, &home, &["update-ref", "-d", "refs/tags/rel-1"]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all", "--prune"]);
    assert!(!git_raw_in(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/tags/rel-1"], None).status.success());
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 3. Explicit --ref refs/notes/commits syncs idempotently on second invocation!
    git(&srv1, &home, &["update-ref", "refs/notes/commits", &tip1]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "refs/notes/commits"]);
    let second = bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "refs/notes/commits"]);
    assert!(second.contains("synced 0 updated, 0 deleted"), "second notes sync must be a no-op: {second}");

    // 4. --prune with --ref MUST fail with exit 1!
    let bad_prune = bridge(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "refs/heads/main", "--prune"]);
    assert_eq!(bad_prune.status.code(), Some(1));
}

#[test]
fn rejects_nested_tags_exceeding_max_depth_deterministically_in_bulk_sync() {
    let td = TestDir::create("tag-depth");
    let home = td.home();
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"hi\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\thi.txt\n").as_bytes()).trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c1]);

    let mut target = c1;
    let mut target_type = "commit";
    for i in 1..=17 {
        let raw = format!("object {target}\ntype {target_type}\ntag t{i}\ntagger A <a@b> {i} +0000\n\nlayer {i}\n");
        target = git_in(&src, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], raw.as_bytes()).trim().to_owned();
        target_type = "tag";
    }
    git(&src, &home, &["update-ref", "refs/tags/too-deep", &target]);

    let out = bridge(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    assert!(!out.status.success(), "17-deep tag chain must fail closed");
    assert!(String::from_utf8_lossy(&out.stderr).contains("nested annotated tag depth exceeds 16"));
}

#[test]
fn pre_receive_enforces_receive_policies_before_mutating_peer() {
    let td = TestDir::create("receive-policies");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["branch", "side"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "side"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);

    // 1. Default `receive.denyDeleteCurrent`: deleting `main` MUST be rejected BEFORE deleting `main` on srv2!
    let del_main = git_raw_in(&c1, &home, &["push", "origin", ":refs/heads/main"], None);
    assert!(!del_main.status.success(), "deleting current HEAD branch must fail");
    assert!(git_raw_in(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/heads/main"], None).status.success(), "peer HEAD branch must remain intact!");
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 2. `receive.denyDeletes = true` on srv1: deleting `side` MUST fail BEFORE touching srv2!
    git(&srv1, &home, &["config", "receive.denyDeletes", "true"]);
    let del_side = git_raw_in(&c1, &home, &["push", "origin", ":refs/heads/side"], None);
    assert!(!del_side.status.success(), "receive.denyDeletes must reject branch delete");
    assert!(git_raw_in(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/heads/side"], None).status.success(), "peer branch must remain intact!");
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

#[test]
fn pending_journal_blocks_opposite_side_concurrent_delete_without_split_brain() {
    let td = TestDir::create("pending-journal-cas");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Simulate Push 1 on srv1 creating `refs/heads/feat`: pre-receive commits `feat` on srv2 and records
    // `sha1` pending entry, BEFORE srv1 updates `refs/heads/feat`!
    let c1_oid = git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let zero1 = "0".repeat(40);
    let real_git = resolve_real_git().unwrap();
    bolt_bridge::pre_receive(&real_git, &srv1, &srv2, &format!("{zero1} {c1_oid} refs/heads/feat\n")).unwrap();
    let d1_oid = git(&srv2, &home, &["rev-parse", "refs/heads/feat"]).trim().to_owned();

    // Now an OPPOSITE-SIDE push on srv2 trying to delete `refs/heads/feat` (`d1 -> 0`) inside the
    // commit window MUST be rejected with Conflict (exit 4), preventing silent split-brain!
    let zero2 = "0".repeat(64);
    let opp_err = bolt_bridge::pre_receive(&real_git, &srv2, &srv1, &format!("{d1_oid} {zero2} refs/heads/feat\n")).unwrap_err();
    assert_eq!(opp_err.kind(), bolt_bridge::ErrorKind::Conflict, "opposite-side delete during pending push must fail with Conflict");

    // Meanwhile, a SAME-SIDE retry on srv1 (`0 -> c1`) succeeds (self-healing!), and post-receive clears the journal!
    bolt_bridge::pre_receive(&real_git, &srv1, &srv2, &format!("{zero1} {c1_oid} refs/heads/feat\n")).unwrap();
    git(&srv1, &home, &["update-ref", "refs/heads/feat", &c1_oid]);
    bolt_bridge::post_receive(&real_git, &srv1, &srv2, &format!("{zero1} {c1_oid} refs/heads/feat\n")).unwrap();
    assert!(!srv1.join("bolt-bridge.pending").exists());
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

#[test]
fn parse_hook_lines_preserves_unicode_whitespace_and_verify_covers_custom_refs() {
    let oid = "11".repeat(20);
    let zero = "0".repeat(40);
    let line = format!("{zero} {oid} refs/heads/release\u{00a0}\n");
    let parsed = bolt_bridge::parse_hook_lines(&line, git_bolt::git::ObjectFormat::Sha1).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].refname, "refs/heads/release\u{00a0}", "parse_hook_lines must not trim Unicode whitespace");

    let td = TestDir::create("custom-ref-verify");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "v1\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(&c1, &home, &["push", "-q", "origin", "HEAD:refs/notes/commits"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Delete `refs/notes/commits` on srv2 -> verify MUST catch custom-ref divergence (exit 2)!
    git(&srv2, &home, &["update-ref", "-d", "refs/notes/commits"]);
    let ver = bridge(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert_eq!(ver.status.code(), Some(2), "verify must catch divergence outside refs/heads & refs/tags");
}

#[test]
fn duplicate_b31_commits_survive_cleared_bolt_b3_without_cas_lockout_or_reparenting() {
    let td = TestDir::create("dup-b31");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "plain", "--object-format=sha1"]);

    let blob = git_in(&srv1, &home, &["hash-object", "-w", "--stdin"], b"hello\n").trim().to_owned();
    let tree = git_in(&srv1, &home, &["mktree"], format!("100644 blob {blob}\thello.txt\n").as_bytes()).trim().to_owned();
    let raw_plain = format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nsame\n");
    let raw_signed = format!(
        "tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n FAKE\n -----END PGP SIGNATURE-----\n\nsame\n"
    );
    let c_plain = git_in(&srv1, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], raw_plain.as_bytes()).trim().to_owned();
    let c_signed = git_in(&srv1, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], raw_signed.as_bytes()).trim().to_owned();
    git(&srv1, &home, &["update-ref", "refs/heads/plain", &c_plain]);
    git(&srv1, &home, &["update-ref", "refs/heads/signed", &c_signed]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    let d_signed = git(&srv2, &home, &["rev-parse", "refs/heads/signed"]).trim().to_owned();

    // Clear derived `bolt-b3/` on srv2, then push a child commit on top of `signed` from a SHA-1 client!
    fs::remove_dir_all(srv2.join("bolt-b3")).unwrap();
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", "-b", "signed", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    fs::write(c1.join("next.txt"), "next\n").unwrap();
    git(&c1, &home, &["add", "next.txt"]);
    git(&c1, &home, &["commit", "-q", "-m", "child of signed"]);
    git(&c1, &home, &["push", "-q", "origin", "signed"]);

    // Parent on srv2 MUST stay `d_signed` (NOT reparented onto `d_plain`!)
    assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/signed~1"]).trim(), d_signed);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

#[test]
fn rejects_poisoned_index_trees_symref_index_and_cli_edge_cases_plus_full_submodule_path() {
    let td = TestDir::create("index-and-cli-hardening");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    // Branch and tag share name `release` -> `init-pair` must preserve `refs/heads/release` (NOT `heads/release`)!
    git(&seed, &home, &["init", "-q", "-b", "release", "--object-format=sha1"]);
    fs::write(seed.join("README.md"), "hi\n").unwrap();
    git(&seed, &home, &["add", "README.md"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["tag", "release", "HEAD"]);
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "release", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "refs/heads/release", "refs/tags/release"]);

    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert_eq!(git(&srv2, &home, &["symbolic-ref", "HEAD"]).trim(), "refs/heads/release");

    // 1. `--ref --help` must NOT exit 0!
    let bad_help = bridge(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--ref", "--help"]);
    assert_eq!(bad_help.status.code(), Some(1));

    // 2. Non-empty non-bare directory must be refused by `sync`!
    let non_empty = td.path().join("not-a-bare-repo");
    fs::create_dir_all(&non_empty).unwrap();
    fs::write(non_empty.join("file.txt"), "keep me\n").unwrap();
    let bad_dir = bridge(&home, &["sync", srv1.to_str().unwrap(), non_empty.to_str().unwrap()]);
    assert_eq!(bad_dir.status.code(), Some(1));
    assert!(!non_empty.join("HEAD").exists());

    // 3. Point `refs/bolt/index` to normal repo commit (contains `README.md`) -> exit 3 (CorruptStore)!
    let orig_idx = git(&srv1, &home, &["rev-parse", "refs/bolt/index"]).trim().to_owned();
    let main_oid = git(&srv1, &home, &["rev-parse", "refs/heads/release"]).trim().to_owned();
    git(&srv1, &home, &["update-ref", "refs/bolt/index", &main_oid]);
    assert_eq!(bridge(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap()]).status.code(), Some(3));

    // 3b. Index commit containing a valid shard PLUS an unexpected `extra.txt` entry -> exit 3 (CorruptStore)!
    let orig_ls = git(&srv1, &home, &["ls-tree", &orig_idx]);
    let extra_blob = git_in(&srv1, &home, &["hash-object", "-w", "--stdin"], b"junk\n").trim().to_owned();
    let bad_tree = git_in(&srv1, &home, &["mktree"], format!("{orig_ls}100644 blob {extra_blob}\textra.txt\n").as_bytes()).trim().to_owned();
    let bad_idx = git_in(
        &srv1,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {bad_tree}\nauthor git-bolt <git-bolt@localhost> 0 +0000\ncommitter git-bolt <git-bolt@localhost> 0 +0000\n\ngit-bolt index v3 (b31)\n")
            .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&srv1, &home, &["update-ref", "refs/bolt/index", &bad_idx]);
    assert_eq!(bridge(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap()]).status.code(), Some(3));

    // 4. Symbolic `refs/bolt/index` -> exit 3 (CorruptStore), NOT exit 4!
    git(&srv1, &home, &["symbolic-ref", "refs/bolt/index", "refs/heads/release"]);
    assert_eq!(bridge(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap()]).status.code(), Some(3));
    git(&srv1, &home, &["update-ref", "--no-deref", "refs/bolt/index", &orig_idx]);

    // 5. Nested submodule `src/vendor/sub` in bulk sync must report FULL repo-relative path!
    let sub_src = td.path().join("sub-nested-src.git");
    let sub_dst = td.path().join("sub-nested-dst.git");
    let sw = td.path().join("sw");
    fs::create_dir_all(&sw).unwrap();
    git(&sw, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    git(&sw, &home, &["update-index", "--add", "--cacheinfo", "160000,1234567890abcdef1234567890abcdef12345678,src/vendor/sub"]);
    git(&sw, &home, &["commit", "-q", "-m", "nested sub"]);
    fs::create_dir_all(&sub_src).unwrap();
    git(&sub_src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&sw, &home, &["push", "-q", sub_src.to_str().unwrap(), "main"]);
    let sub_out = bridge(&home, &["sync", sub_src.to_str().unwrap(), sub_dst.to_str().unwrap()]);
    assert_eq!(sub_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&sub_out.stderr).contains("src/vendor/sub"),
        "expected full repo-relative submodule path, got: {}",
        String::from_utf8_lossy(&sub_out.stderr)
    );
}

#[test]
fn diamond_merge_dag_verifies_in_linear_time() {
    // 25 stacked diamond merges (2^25 = 33M paths!) — proves `compute_commit_b3` is O(V + E), never exponential!
    let td = TestDir::create("diamond-dag");
    let home = td.home();
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"dag\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\tdag.txt\n").as_bytes()).trim().to_owned();
    let mut tip = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nroot\n").as_bytes(),
    )
    .trim()
    .to_owned();
    for i in 1..=25u32 {
        let left = git_in(
            &src,
            &home,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            format!("tree {tree}\nparent {tip}\nauthor A <a@b> {} +0000\ncommitter A <a@b> {} +0000\n\nL{i}\n", i * 3, i * 3).as_bytes(),
        )
        .trim()
        .to_owned();
        let right = git_in(
            &src,
            &home,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            format!("tree {tree}\nparent {tip}\nauthor A <a@b> {} +0000\ncommitter A <a@b> {} +0000\n\nR{i}\n", i * 3 + 1, i * 3 + 1).as_bytes(),
        )
        .trim()
        .to_owned();
        tip = git_in(
            &src,
            &home,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            format!("tree {tree}\nparent {left}\nparent {right}\nauthor A <a@b> {} +0000\ncommitter A <a@b> {} +0000\n\nM{i}\n", i * 3 + 2, i * 3 + 2)
                .as_bytes(),
        )
        .trim()
        .to_owned();
    }
    git(&src, &home, &["update-ref", "refs/heads/main", &tip]);
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
}

#[test]
fn rule2_policy_scope_journal_matching_concurrent_creates_rollback_and_reserved_refs() {
    let td = TestDir::create("rule2-fixes");
    let home = td.home();
    let r1 = td.path().join("r1.git");
    let r2 = td.path().join("r2.git");
    bridge_ok(&home, &["init-pair", r1.to_str().unwrap(), r2.to_str().unwrap()]);

    let w1 = td.path().join("w1");
    git(td.path(), &home, &["clone", "-q", r1.to_str().unwrap(), w1.to_str().unwrap()]);
    git(&w1, &home, &["checkout", "-q", "-b", "main"]);
    fs::write(w1.join("a.txt"), "one\n").unwrap();
    git(&w1, &home, &["add", "."]);
    git(&w1, &home, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&w1, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    fs::write(w1.join("a.txt"), "two\n").unwrap();
    git(&w1, &home, &["add", "."]);
    git(&w1, &home, &["commit", "-q", "-m", "c2"]);
    let c2 = git(&w1, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    git(&w1, &home, &["tag", "v1", &c1]);
    // 1. Valid distinct ASCII namespace `refs/bo-lt/topic` is NOT falsely classified as reserved!
    git(&w1, &home, &["push", "-q", "origin", "main", "refs/tags/v1", "HEAD:refs/bo-lt/topic"]);
    bridge_ok(&home, &["verify", r1.to_str().unwrap(), r2.to_str().unwrap()]);
    assert!(!git(&r2, &home, &["rev-parse", "refs/bo-lt/topic"]).trim().is_empty());

    // 2. Git scopes `receive.denyDeletes` & `receive.denyNonFastForwards` to `refs/heads/*` only:
    // deleting a tag and force-updating a tag succeed even when both policies are true!
    git(&r1, &home, &["config", "receive.denyDeletes", "true"]);
    git(&r1, &home, &["config", "receive.denyNonFastForwards", "true"]);
    git(&w1, &home, &["push", "-q", "--force", "origin", &format!("{c2}:refs/tags/v1")]);
    git(&w1, &home, &["push", "-q", "origin", ":refs/tags/v1"]);
    bridge_ok(&home, &["verify", r1.to_str().unwrap(), r2.to_str().unwrap()]);

    // 3. Delayed Push 1 `post-receive` (`c1 -> c2`) must NOT wipe Push 2's (`c2 -> c3`) pending journal!
    fs::write(w1.join("a.txt"), "three\n").unwrap();
    git(&w1, &home, &["add", "."]);
    git(&w1, &home, &["commit", "-q", "-m", "c3"]);
    let c3 = git(&w1, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let pending_path = r1.join("bolt-bridge.pending");
    fs::write(&pending_path, format!("sha1\t{c2}\t{c3}\trefs/heads/main\n")).unwrap();
    let mut pr1 = Command::new(env!("CARGO_BIN_EXE_bolt-bridge"))
        .current_dir(&r1)
        .env("HOME", &home)
        .env("GIT_DIR", &r1)
        .args(["hook", "post-receive", "--peer", r2.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    pr1.stdin.take().unwrap().write_all(format!("{c1} {c2} refs/heads/main\n").as_bytes()).unwrap();
    let pr1_out = pr1.wait_with_output().unwrap();
    assert!(pr1_out.status.success(), "post-receive failed: {}", String::from_utf8_lossy(&pr1_out.stderr));
    let still_pending = fs::read_to_string(&pending_path).unwrap();
    assert!(still_pending.contains(&c3), "delayed Push 1 post-receive erased Push 2 pending entry: {still_pending}");
    let _ = fs::remove_file(&pending_path);

    // 4. Concurrent ref creates pointing to the SAME unindexed commit `c_new` must NOT cancel out in post-receive!
    let blob_n = git_in(&r1, &home, &["hash-object", "-w", "--stdin"], b"conc\n").trim().to_owned();
    let tree_n = git_in(&r1, &home, &["mktree"], format!("100644 blob {blob_n}\tconc.txt\n").as_bytes()).trim().to_owned();
    let c_new = git_in(
        &r1,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree_n}\nparent {c2}\nauthor A <a@b> 99 +0000\ncommitter A <a@b> 99 +0000\n\nconcurrent-create\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let idx_before = git(&r1, &home, &["rev-parse", "refs/bolt/index"]).trim().to_owned();
    git(&r1, &home, &["update-ref", "refs/heads/br-a", &c_new]);
    git(&r1, &home, &["update-ref", "refs/heads/br-b", &c_new]);
    let zero = "0".repeat(40);
    let mut pr2 = Command::new(env!("CARGO_BIN_EXE_bolt-bridge"))
        .current_dir(&r1)
        .env("HOME", &home)
        .env("GIT_DIR", &r1)
        .args(["hook", "post-receive", "--peer", r2.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    pr2.stdin.take().unwrap().write_all(format!("{zero} {c_new} refs/heads/br-a\n").as_bytes()).unwrap();
    let pr2_out = pr2.wait_with_output().unwrap();
    assert!(pr2_out.status.success(), "post-receive failed: {}", String::from_utf8_lossy(&pr2_out.stderr));
    let idx_after = git(&r1, &home, &["rev-parse", "refs/bolt/index"]).trim().to_owned();
    assert_ne!(idx_before, idx_after, "concurrent ref create must still update refs/bolt/index with the shared unindexed commit");

    // 5. Failed `init-pair` (e.g. repo containing a submodule) must roll back newly installed hooks!
    let sub_src = td.path().join("sub-fail.git");
    let sub_dst = td.path().join("sub-fail-dst.git");
    fs::create_dir_all(&sub_src).unwrap();
    git(&sub_src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    let sub_tree = git_in(&sub_src, &home, &["mktree"], format!("160000 commit {}\tsub\n", "a".repeat(40)).as_bytes()).trim().to_owned();
    let sub_c = git_in(
        &sub_src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {sub_tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nsub\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&sub_src, &home, &["update-ref", "refs/heads/main", &sub_c]);
    let init_fail = bridge(&home, &["init-pair", sub_src.to_str().unwrap(), sub_dst.to_str().unwrap()]);
    assert_eq!(init_fail.status.code(), Some(1));
    assert!(!sub_src.join("hooks/pre-receive").exists(), "failed init-pair must roll back newly installed hooks");
    assert!(!sub_src.join("hooks/post-receive").exists(), "failed init-pair must roll back newly installed hooks");
}

#[test]
fn sync_carries_later_and_ancestor_signatures_and_never_substitutes_unsigned_peer() {
    let td = TestDir::create("resign-sync");
    let home = td.home();
    let src = td.path().join("a.git");
    let dst = td.path().join("b.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let sig1 = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----";
    let sig2 = "-----BEGIN SSH SIGNATURE-----\nBBBB\n-----END SSH SIGNATURE-----";
    let tree = git_in(&src, &home, &["mktree"], b"").trim().to_owned();
    let c_plain = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\n\none\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let mk_tag = |repo: &std::path::Path, target: &str, msg: &str| {
        let raw = format!("object {target}\ntype commit\ntag v1\ntagger a <a@example.com> 1700000000 +0000\n\n{msg}\n");
        let oid = git_in(repo, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], raw.as_bytes()).trim().to_owned();
        git(repo, &home, &["update-ref", "refs/tags/v1", &oid]);
        oid
    };
    git(&src, &home, &["update-ref", "refs/heads/main", &c_plain]);
    mk_tag(&src, &c_plain, "release");
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // 1. Both commit and tag are signed AFTER the initial sync (same canonical b31!).
    let c_signed1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!(
            "tree {tree}\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\ngpgsig {}\n\none\n",
            sig1.replace('\n', "\n ")
        )
        .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c_signed1]);
    mk_tag(&src, &c_plain, &format!("release\n{sig1}"));

    // Without `--force`, sync MUST detect non-FF divergence (exit 4) instead of silently exiting 0!
    let no_force = bridge(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert_eq!(no_force.status.code(), Some(4), "sync without --force must refuse overwriting re-signed refs: {}", String::from_utf8_lossy(&no_force.stderr));
    // Verify MUST catch the unsynced tag signature mismatch (exit 2)!
    let ver_before = bridge(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert_eq!(ver_before.status.code(), Some(2), "verify must catch unsynced tag signature");

    // With `--force`, sync MUST carry BOTH signatures to `b.git`!
    let synced = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(synced.contains("synced 2 updated"), "expected 2 updated refs, got: {synced}");
    let dst_tag = git(&dst, &home, &["cat-file", "tag", "refs/tags/v1"]);
    let dst_commit = git(&dst, &home, &["cat-file", "commit", "refs/heads/main"]);
    assert!(dst_tag.contains("gpgsig -----BEGIN SSH SIGNATURE-----"), "dst tag missing relocated gpgsig: {dst_tag}");
    assert!(dst_commit.contains("gpgsig -----BEGIN SSH SIGNATURE-----"), "dst commit missing gpgsig: {dst_commit}");
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    // Subsequent warm no-op sync MUST be idempotent (`0 updated`).
    let noop = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(noop.contains("synced 0 updated"), "expected 0 updated on warm no-op, got: {noop}");

    // 2. Re-sign with a DIFFERENT signature (`sig2`), then strip signature back to unsigned!
    let c_signed2 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!(
            "tree {tree}\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\ngpgsig {}\n\none\n",
            sig2.replace('\n', "\n ")
        )
        .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c_signed2]);
    mk_tag(&src, &c_plain, &format!("release\n{sig2}"));
    // Delete `bolt-b3/` on both sides to prove raw-object fallback works identically!
    let _ = fs::remove_dir_all(src.join("bolt-b3"));
    let _ = fs::remove_dir_all(dst.join("bolt-b3"));
    let synced2 = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(synced2.contains("synced 2 updated"), "expected 2 updated refs on re-sign with cleared cache: {synced2}");
    assert!(git(&dst, &home, &["cat-file", "commit", "refs/heads/main"]).contains("BBBB"));
    assert!(git(&dst, &home, &["cat-file", "tag", "refs/tags/v1"]).contains("BBBB"));

    // 3. Ancestor re-signing: unsigned child `c2_plain` synced on top of `c_plain`, then rebased onto `c_signed1`
    // (`c2_rebased`, itself unsigned with identical `b31` to `c2_plain`!).
    let c2_plain = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nparent {c_plain}\nauthor a <a@example.com> 1700000001 +0000\ncommitter a <a@example.com> 1700000001 +0000\n\nchild\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let c2_rebased = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nparent {c_signed1}\nauthor a <a@example.com> 1700000001 +0000\ncommitter a <a@example.com> 1700000001 +0000\n\nchild\n")
            .as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c2_plain]);
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(!git(&dst, &home, &["cat-file", "commit", "refs/heads/main~1"]).contains("gpgsig"));
    git(&src, &home, &["update-ref", "refs/heads/main", &c2_rebased]);
    let synced_anc = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(synced_anc.contains("synced 1 updated"), "ancestor re-sign must update child branch: {synced_anc}");
    assert!(git(&dst, &home, &["cat-file", "commit", "refs/heads/main~1"]).contains("AAAA"), "rebased child's parent on dst must carry ancestor's gpgsig");

    // 4. Hidden index-ambiguity guard: even when `dst`'s `refs/bolt/index` has ONLY `c_plain'` for `b31`,
    // and `src/bolt-b3/` holds `c_signed1` without `peer_oid` (e.g. legacy upgrade), translating a new branch
    // rooted at `c_signed1` MUST translate `c_signed1` with `gpgsig` instead of substituting `c_plain'`!
    let src2 = td.path().join("a2.git");
    let dst2 = td.path().join("b2.git");
    fs::create_dir_all(&src2).unwrap();
    git(&src2, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    let t2 = git_in(&src2, &home, &["mktree"], b"").trim().to_owned();
    let p_plain = git_in(
        &src2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\n\nsolo\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src2, &home, &["update-ref", "refs/heads/main", &p_plain]);
    bridge_ok(&home, &["sync", src2.to_str().unwrap(), dst2.to_str().unwrap()]);
    let p_signed = git_in(
        &src2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!(
            "tree {t2}\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\ngpgsig {}\n\nsolo\n",
            sig1.replace('\n', "\n ")
        )
        .as_bytes(),
    )
    .trim()
    .to_owned();
    let p_child = git_in(
        &src2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nparent {p_signed}\nauthor a <a@example.com> 1700000001 +0000\ncommitter a <a@example.com> 1700000001 +0000\n\nchild\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src2, &home, &["update-ref", "refs/heads/signed-branch", &p_child]);
    // Downgrade `src2` `refs/bolt/index` to legacy v2 and drop `bolt-b3` so `upgrade_legacy_src_if_needed`
    // populates `src2/bolt-b3` with `(p_signed, b31, peer=None)` while `dst2` index has ONLY `[p_plain']`!
    let _ = fs::remove_dir_all(src2.join("bolt-b3"));
    let v2_files = td.path().join("v2-idx");
    fs::create_dir_all(&v2_files).unwrap();
    for name in git(&src2, &home, &["ls-tree", "--name-only", "refs/bolt/index"]).lines() {
        let mut raw = git_raw_in(&src2, &home, &["cat-file", "blob", &format!("refs/bolt/index:{name}")], None).stdout;
        raw[4] = 2;
        fs::write(v2_files.join(name), raw).unwrap();
    }
    let gd = format!("--git-dir={}", src2.display());
    let wt = format!("--work-tree={}", v2_files.display());
    git(&src2, &home, &[&gd, &wt, "add", "-A"]);
    let v2_tree = git(&src2, &home, &["write-tree"]).trim().to_owned();
    let _ = fs::remove_file(src2.join("index"));
    let v2_idx = git(&src2, &home, &["-c", "user.name=git-bolt", "-c", "user.email=x@y", "commit-tree", "-m", "v2", &v2_tree]).trim().to_owned();
    git(&src2, &home, &["update-ref", "refs/bolt/index", &v2_idx]);

    bridge_ok(&home, &["sync", src2.to_str().unwrap(), dst2.to_str().unwrap()]);
    assert!(
        git(&dst2, &home, &["cat-file", "commit", "refs/heads/signed-branch~1"]).contains("AAAA"),
        "resolve_peer_commit must NOT substitute unsigned commit sharing b31 for signed parent!"
    );
}

#[test]
fn verify_and_sync_catch_tampered_tag_message_after_quoted_signature() {
    let td = TestDir::create("quoted-tag-tamper");
    let home = td.home();
    let src = td.path().join("a.git");
    let dst = td.path().join("c.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let sig = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----";
    let quote = "-----BEGIN PGP SIGNATURE-----\nquoted\n-----END PGP SIGNATURE-----";
    let tree = git_in(&src, &home, &["mktree"], b"").trim().to_owned();
    let c = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {tree}\nauthor a <a@example.com> 1700000000 +0000\ncommitter a <a@example.com> 1700000000 +0000\n\none\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c]);
    let set_tag = |repo: &std::path::Path, target: &str, msg: &str| {
        let raw = format!("object {target}\ntype commit\ntag v1\ntagger a <a@example.com> 1700000000 +0000\n\n{msg}\n");
        let oid = git_in(repo, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], raw.as_bytes()).trim().to_owned();
        git(repo, &home, &["update-ref", "refs/tags/v1", &oid]);
    };

    // 1. Signed tag containing a quoted PGP signature followed by `by alice` + real SSH signature.
    set_tag(&src, &c, &format!("release\n{quote}\nby alice\n{sig}"));
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    // Reverse warm sync `dst -> src` MUST recognize the exact twin as 0 updated (not corrupt `src`!).
    let rev_noop = bridge_ok(&home, &["sync", dst.to_str().unwrap(), src.to_str().unwrap()]);
    assert!(rev_noop.contains("synced 0 updated"), "reverse sync must treat synced quoted-armor tag as up to date: {rev_noop}");

    // 2. Mallory modifies `by alice` -> `by mallory` on `dst` (dropping `gpgsig`).
    let dst_c = git(&dst, &home, &["rev-parse", "refs/tags/v1^{}"]).trim().to_owned();
    set_tag(&dst, &dst_c, &format!("release\n{quote}\nby mallory"));
    let ver1 = bridge(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert_eq!(ver1.status.code(), Some(2), "verify must catch tampered text after quoted armor (without gpgsig)");
    // `sync --force` MUST repair `dst` back to `by alice` (even with cleared `bolt-b3/`!).
    let _ = fs::remove_dir_all(src.join("bolt-b3"));
    let _ = fs::remove_dir_all(dst.join("bolt-b3"));
    let repair1 = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(repair1.contains("synced 1 updated"), "sync --force must repair tampered tag: {repair1}");
    assert!(git(&dst, &home, &["cat-file", "tag", "refs/tags/v1"]).contains("by alice"));
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // 3. Mallory keeps `gpgsig` intact on `dst` and ONLY changes `by alice` -> `by mallory`!
    let dst_raw = git(&dst, &home, &["cat-file", "tag", "refs/tags/v1"]);
    let forged = dst_raw.replace("by alice", "by mallory");
    let forged_oid = git_in(&dst, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], forged.as_bytes()).trim().to_owned();
    git(&dst, &home, &["update-ref", "refs/tags/v1", &forged_oid]);
    let ver2 = bridge(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert_eq!(ver2.status.code(), Some(2), "verify must catch tampered text after quoted armor even when gpgsig is kept");
    let repair2 = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap(), "--force"]);
    assert!(repair2.contains("synced 1 updated"), "sync --force must repair forged tag: {repair2}");
    assert!(git(&dst, &home, &["cat-file", "tag", "refs/tags/v1"]).contains("by alice"));
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // 4. Unsigned tag containing quoted armor + `by alice`: synced to `dst`, Mallory tampers text inside `dst`'s relocated `gpgsig`.
    let dst_u = td.path().join("u.git");
    set_tag(&src, &c, &format!("release\n{quote}\nby alice"));
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst_u.to_str().unwrap()]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst_u.to_str().unwrap()]);
    let u_forged = git(&dst_u, &home, &["cat-file", "tag", "refs/tags/v1"]).replace("by alice", "by mallory");
    let u_forged_oid = git_in(&dst_u, &home, &["hash-object", "-t", "tag", "-w", "--stdin"], u_forged.as_bytes()).trim().to_owned();
    git(&dst_u, &home, &["update-ref", "refs/tags/v1", &u_forged_oid]);
    let ver3 = bridge(&home, &["verify", src.to_str().unwrap(), dst_u.to_str().unwrap()]);
    assert_eq!(ver3.status.code(), Some(2), "verify must catch tampered text in relocated unsigned quoted-armor tag");
    let repair3 = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst_u.to_str().unwrap(), "--force"]);
    assert!(repair3.contains("synced 1 updated"), "sync --force must repair unsigned quoted-armor tag: {repair3}");
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst_u.to_str().unwrap()]);
}

#[test]
fn handles_gc_pruned_dst_commit_and_ancestor_stripped_headers_and_17_deep_tag_parity() {
    let td = TestDir::create("r2-v5-edge-cases");
    let home = td.home();

    // 1. After deleting a branch on `dst` and running `git gc --prune=now`, stale `bolt-b3` v5 rows
    //    must NOT prevent re-translating the re-pushed commit or its descendants!
    let src = td.path().join("gc-src.git");
    let dst = td.path().join("gc-dst.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    let t = git_in(&src, &home, &["mktree"], b"").trim().to_owned();
    let c1 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nc1\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let c2 = git_in(
        &src,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t}\nparent {c1}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nc2\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&src, &home, &["update-ref", "refs/heads/main", &c1]);
    git(&src, &home, &["update-ref", "refs/heads/ephemeral", &c2]);
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    // Delete `ephemeral` on dst and prune its commit from dst's object store while `bolt-b3/` keeps the v5 row!
    git(&dst, &home, &["update-ref", "-d", "refs/heads/ephemeral"]);
    git(&dst, &home, &["update-ref", "-d", "refs/bolt/index"]);
    git(&dst, &home, &["gc", "--prune=now", "-q"]);
    let resync = bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(resync.contains("synced 1 updated"), "re-sync after dst GC must retranslate pruned commit: {resync}");
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);

    // 2. Ancestor header-stripping propagation: two identical children whose parents differ ONLY by a
    //    stripped legacy `bolt-tree` header translate to the same dst commit without exit-2 peer conflict!
    let s2 = td.path().join("anc-src.git");
    let d2 = td.path().join("anc-dst.git");
    fs::create_dir_all(&s2).unwrap();
    git(&s2, &home, &["init", "--bare", "-q", "-b", "clean", "--object-format=sha1"]);
    let t2 = git_in(&s2, &home, &["mktree"], b"").trim().to_owned();
    let p_clean = git_in(
        &s2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\nroot\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let p_legacy = git_in(
        &s2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree {}\n\nroot\n", "0".repeat(64)).as_bytes(),
    )
    .trim()
    .to_owned();
    let ch_clean = git_in(
        &s2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nparent {p_clean}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nchild\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let ch_legacy = git_in(
        &s2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nparent {p_legacy}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nchild\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&s2, &home, &["update-ref", "refs/heads/clean", &ch_clean]);
    git(&s2, &home, &["update-ref", "refs/heads/legacy", &ch_legacy]);
    bridge_ok(&home, &["sync", s2.to_str().unwrap(), d2.to_str().unwrap()]);
    bridge_ok(&home, &["verify", s2.to_str().unwrap(), d2.to_str().unwrap()]);
    // Also exercise incremental warm sync adding a third identical grandchild under `ch_legacy`!
    let gc_clean = git_in(
        &s2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nparent {ch_clean}\nauthor A <a@b> 3 +0000\ncommitter A <a@b> 3 +0000\n\ngrandchild\n").as_bytes(),
    )
    .trim()
    .to_owned();
    let gc_legacy = git_in(
        &s2,
        &home,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        format!("tree {t2}\nparent {ch_legacy}\nauthor A <a@b> 3 +0000\ncommitter A <a@b> 3 +0000\n\ngrandchild\n").as_bytes(),
    )
    .trim()
    .to_owned();
    git(&s2, &home, &["update-ref", "refs/heads/clean", &gc_clean]);
    git(&s2, &home, &["update-ref", "refs/heads/legacy", &gc_legacy]);
    bridge_ok(&home, &["sync", s2.to_str().unwrap(), d2.to_str().unwrap()]);
    bridge_ok(&home, &["verify", s2.to_str().unwrap(), d2.to_str().unwrap()]);

    // 3. 17 nested annotated tags on both sides MUST fail closed in warm `sync` (`objects_match_compat`),
    //    matching `verify_ref_pair` (`MAX_TAG_DEPTH = 16`).
    let mut cur_s = c1.clone();
    let mut cur_d = git(&dst, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    for i in 1..=17 {
        let tgt_type = if i == 1 { "commit" } else { "tag" };
        cur_s = git_in(
            &src,
            &home,
            &["hash-object", "-t", "tag", "-w", "--stdin"],
            format!("object {cur_s}\ntype {tgt_type}\ntag deep-{i}\ntagger A <a@b> 1 +0000\n\ndepth {i}\n").as_bytes(),
        )
        .trim()
        .to_owned();
        cur_d = git_in(
            &dst,
            &home,
            &["hash-object", "-t", "tag", "-w", "--stdin"],
            format!("object {cur_d}\ntype {tgt_type}\ntag deep-{i}\ntagger A <a@b> 1 +0000\n\ndepth {i}\n").as_bytes(),
        )
        .trim()
        .to_owned();
    }
    git(&src, &home, &["update-ref", "refs/tags/too-deep", &cur_s]);
    git(&dst, &home, &["update-ref", "refs/tags/too-deep", &cur_d]);
    let deep_sync = bridge(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(!deep_sync.status.success(), "17 nested tags must fail closed in sync: {}", String::from_utf8_lossy(&deep_sync.stdout));
    assert!(
        String::from_utf8_lossy(&deep_sync.stderr).contains("nested annotated tag depth exceeds 16"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&deep_sync.stderr)
    );
}
