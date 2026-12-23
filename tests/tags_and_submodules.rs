//! Integration tests for annotated/lightweight/nested/signed tags, fail-closed submodule
//! rejection, corrupt digest store detection, and non-commit `verify` tamper detection.

mod common;

use common::{TestDir, bridge, bridge_ok, git, git_raw};
use std::fs;

#[test]
fn annotated_lightweight_nested_and_signed_tags_bridge_bidirectionally() {
    let td = TestDir::create("tags");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("f.txt"), "one\n").unwrap();
    git(&seed, &home, &["add", "f.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);

    git(&seed, &home, &["tag", "lw-v1", "HEAD"]);
    git(
        &seed,
        &home,
        &[
            "tag",
            "-a",
            "ann-v1",
            "HEAD",
            "-m",
            "Release v1\n\nBolt-Commit: b3:0000000000000000000000000000000000000000000000000000\n-----BEGIN SSH SIGNATURE-----\nFAKE\n-----END SSH SIGNATURE-----",
        ],
    );
    git(&seed, &home, &["tag", "-a", "nested-v1", "ann-v1", "-m", "tag pointing at annotated tag"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "--tags"]);

    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let ann_raw = git(&srv2, &home, &["cat-file", "tag", "refs/tags/ann-v1"]);
    assert!(ann_raw.contains("Bolt-Commit: b3:"), "Bolt-Commit trailer must be preserved: {ann_raw}");
    assert!(
        ann_raw.contains("gpgsig -----BEGIN SSH SIGNATURE-----\n FAKE\n -----END SSH SIGNATURE-----\n\nRelease v1"),
        "SHA-1 trailing SSH signature must relocate into gpgsig header (Git compatObjectFormat): {ann_raw}"
    );
    assert!(!ann_raw.split("\n\n").nth(1).unwrap_or("").contains("SSH SIGNATURE"), "SHA-256 tag body must not retain raw SHA-1 trailing signature: {ann_raw}");
    assert_eq!(git(&srv2, &home, &["cat-file", "-t", "refs/tags/nested-v1"]).trim(), "tag");

    // Push a NEW annotated tag from native SHA-256 client -> arrives cleanly on SHA-1 server!
    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);
    fs::write(c2.join("f.txt"), "two\n").unwrap();
    git(&c2, &home, &["add", "f.txt"]);
    git(&c2, &home, &["commit", "-q", "-m", "c2"]);
    git(&c2, &home, &["tag", "-a", "v2.0.0", "HEAD", "-m", "release from sha256"]);
    git(&c2, &home, &["push", "-q", "origin", "main", "refs/tags/v2.0.0"]);

    assert_eq!(git(&srv1, &home, &["cat-file", "-t", "refs/tags/v2.0.0"]).trim(), "tag");
    assert!(git(&srv1, &home, &["cat-file", "tag", "refs/tags/v2.0.0"]).contains("release from sha256"));
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Delete tag from SHA-1 -> deleted on SHA-256!
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(&c1, &home, &["push", "-q", "origin", ":refs/tags/lw-v1"]);
    assert!(!git_raw(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/tags/lw-v1"]).status.success());
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

#[test]
fn submodule_gitlink_fails_closed_in_both_sync_and_live_push() {
    let td = TestDir::create("submodules");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");

    let sub_oid_sha1 = "1234567890abcdef1234567890abcdef12345678";

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("readme.txt"), "parent repo\n").unwrap();
    git(&seed, &home, &["add", "readme.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "clean base"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 1. Live push introducing a 160000 submodule gitlink MUST fail closed cleanly!
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(&c1, &home, &["update-index", "--add", "--cacheinfo", &format!("160000,{sub_oid_sha1},vendor/sub")]);
    git(&c1, &home, &["commit", "-q", "-m", "add submodule gitlink"]);
    let push = git_raw(&c1, &home, &["push", "origin", "main"]);
    assert!(!push.status.success(), "live push with submodule must fail closed");
    let push_err = String::from_utf8_lossy(&push.stderr);
    assert!(push_err.contains("submodule") && push_err.contains(sub_oid_sha1), "unclear error: {push_err}");

    // 2. Cold bulk sync of a repo containing a 160000 submodule MUST also fail closed!
    let sub_src = td.path().join("sub-src.git");
    let sub_dst = td.path().join("sub-dst.git");
    fs::create_dir_all(&sub_src).unwrap();
    git(&sub_src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&c1, &home, &["push", "-q", sub_src.to_str().unwrap(), "main"]);
    let mig = bridge(&home, &["sync", sub_src.to_str().unwrap(), sub_dst.to_str().unwrap(), "--all"]);
    assert!(!mig.status.success(), "sync with submodule must fail closed");
    let mig_err = String::from_utf8_lossy(&mig.stderr);
    assert!(mig_err.contains("submodule") && mig_err.contains(sub_oid_sha1), "unclear sync error: {mig_err}");
}

#[test]
fn corrupt_digest_store_and_verify_divergence_including_non_commit_refs_fail_closed() {
    let td = TestDir::create("corrupt-and-diverge");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    fs::write(seed.join("a.txt"), "hello\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "c1"]);
    git(&seed, &home, &["tag", "-a", "v1", "HEAD", "-m", "good tag message"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "--tags"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 1. Corrupt a byte in a unified `bolt-b3/` shard -> status MUST fail closed with exit code 3 (CorruptStore)!
    let store_dir = srv1.join("bolt-b3");
    let first_shard = fs::read_dir(&store_dir).unwrap().next().unwrap().unwrap().path();
    let orig = fs::read(&first_shard).unwrap();
    let mut bad = orig.clone();
    bad[9] ^= 0xff;
    fs::write(&first_shard, &bad).unwrap();
    let st_out = bridge(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert_eq!(st_out.status.code(), Some(3), "corrupt digest shard must return exit 3, got: {}", String::from_utf8_lossy(&st_out.stderr));
    fs::write(&first_shard, &orig).unwrap();

    // 2. Tamper annotated tag message on srv2 -> verify MUST catch tag metadata mismatch (exit 2)!
    let tip2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let orig_tag2 = git(&srv2, &home, &["rev-parse", "refs/tags/v1"]).trim().to_owned();
    git(&srv2, &home, &["tag", "-f", "-a", "v1", &tip2, "-m", "tampered tag message"]);
    let tag_ver = bridge(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert_eq!(tag_ver.status.code(), Some(2), "tampered annotated tag must return exit 2, got: {}", String::from_utf8_lossy(&tag_ver.stderr));
    git(&srv2, &home, &["update-ref", "refs/tags/v1", &orig_tag2]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 3. Plant an unbridged ref divergence -> verify MUST fail closed with exit code 2 (Verification)!
    git(&srv2, &home, &["update-ref", "refs/heads/rogue", &tip2]);
    let ver_out = bridge(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert_eq!(ver_out.status.code(), Some(2), "ref divergence must return exit 2, got: {}", String::from_utf8_lossy(&ver_out.stderr));
}
