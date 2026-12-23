//! Integration tests for unified `sync` (cold Packfile v2 with dedup + reachability scoping,
//! auto-creating missing peer, fast-forward protection + `--force`, `--prune`),
//! `init-pair` foreign-hook guard & divergence refusal, and `post-receive` crash resilience.

mod common;

use common::{TestDir, bridge, bridge_ok, git, git_in, write_and_commit};
use std::fs;

#[test]
fn cold_sync_handles_dedup_auto_creates_peer_and_scopes_refs() {
    let td = TestDir::create("pack-dedup-and-scope");
    let home = td.home();
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);

    let blob = git_in(&src, &home, &["hash-object", "-w", "--stdin"], b"hello pack sync\n").trim().to_owned();
    let tree = git_in(&src, &home, &["mktree"], format!("100644 blob {blob}\thello.txt\n").as_bytes()).trim().to_owned();
    let file = git_bolt::canonical::Target::File(git_bolt::canonical::hash_file(b"hello pack sync\n"));
    let canon_tree = git_bolt::canonical::canonical_tree(&[(b"100644", b"hello.txt", file)]).unwrap();
    let tree_b3_hex = git_bolt::hex::to_hex(&git_bolt::canonical::hash_directory(&canon_tree));
    let raw_a = format!("tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\n\nsame commit\n");
    let raw_b =
        format!("tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\nbolt-tree blake3 {tree} {tree_b3_hex}\n\nsame commit\n");
    let raw_sig_a = format!(
        "tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n SIG_A\n -----END PGP SIGNATURE-----\n\nsigned commit\n"
    );
    let raw_sig_b = format!(
        "tree {tree}\nauthor A <a@b> 1700000000 +0000\ncommitter A <a@b> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n SIG_B\n -----END PGP SIGNATURE-----\n\nsigned commit\n"
    );
    let ca = git_in(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], raw_a.as_bytes()).trim().to_owned();
    let cb = git_in(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], raw_b.as_bytes()).trim().to_owned();
    let sa = git_in(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], raw_sig_a.as_bytes()).trim().to_owned();
    let sb = git_in(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], raw_sig_b.as_bytes()).trim().to_owned();
    assert_ne!(ca, cb);
    assert_ne!(sa, sb);
    git(&src, &home, &["update-ref", "refs/heads/main", &ca]);
    git(&src, &home, &["update-ref", "refs/heads/dup", &cb]);
    git(&src, &home, &["update-ref", "refs/heads/sig-a", &sa]);
    git(&src, &home, &["update-ref", "refs/heads/sig-b", &sb]);
    git(&src, &home, &["tag", "-a", "v1.0", &ca, "-m", "annotated tag"]);

    // Plant an unreachable commit containing a submodule gitlink -> MUST be ignored cleanly!
    let bad_tree = git_in(&src, &home, &["mktree"], b"160000 commit 1234567890abcdef1234567890abcdef12345678\tsub\n").trim().to_owned();
    let bad_commit_raw = format!("tree {bad_tree}\nauthor A <a@b> 1700000001 +0000\ncommitter A <a@b> 1700000001 +0000\n\ndangling sub\n");
    let _dangling = git_in(&src, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], bad_commit_raw.as_bytes());

    // 1. Default `sync` (no `--all` required!) auto-creates missing `dst.git`, handles legacy-header dedup
    //    (exercising PackWriter count-patching), preserves distinct gpgsig commits, ignores dangling submodule, passes fsck & verify!
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst.to_str().unwrap()]);
    git(&dst, &home, &["fsck", "--full", "--strict"]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert_eq!(git(&dst, &home, &["rev-parse", "refs/heads/main"]).trim(), git(&dst, &home, &["rev-parse", "refs/heads/dup"]).trim());
    assert_ne!(git(&dst, &home, &["rev-parse", "refs/heads/sig-a"]).trim(), git(&dst, &home, &["rev-parse", "refs/heads/sig-b"]).trim());

    // 2. `--ref` syncs ONLY the requested ref (and auto-creates missing `dst-one.git`)!
    let dst_one = td.path().join("dst-one.git");
    bridge_ok(&home, &["sync", src.to_str().unwrap(), dst_one.to_str().unwrap(), "--ref", "refs/heads/main"]);
    git(&dst_one, &home, &["fsck", "--full", "--strict"]);
    assert_eq!(git(&dst_one, &home, &["for-each-ref", "--format=%(refname)", "refs/heads"]).trim(), "refs/heads/main");
}

#[test]
fn init_pair_guards_and_sync_fast_forward_prune_and_post_receive_resilience() {
    let td = TestDir::create("init-sync-resilience");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "v1\n", "c1");
    git(&seed, &home, &["branch", "ephemeral"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "ephemeral"]);

    // Foreign hook guard runs BEFORE creating `srv2`!
    fs::write(srv1.join("hooks/pre-receive"), "#!/bin/sh\necho custom hook\n").unwrap();
    let fail = bridge(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert!(!fail.status.success(), "init-pair must refuse to clobber foreign hook without --force");
    assert!(String::from_utf8_lossy(&fail.stderr).contains("foreign hook"));
    assert!(!srv2.exists(), "init-pair must validate foreign hooks before creating peer repo");

    // With --force, ONE command `init-pair` creates peer, syncs history, and installs managed hooks!
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--force"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Crash resilience: remove srv1's post-receive hook -> status reports `missing`, and pushing from SHA-256 back to SHA-1 still works!
    fs::remove_file(srv1.join("hooks/post-receive")).unwrap();
    let st = bridge_ok(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--json"]);
    assert!(st.contains(r#""post_receive":"missing""#), "status must report missing hook: {st}");

    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    write_and_commit(&c1, &home, "a.txt", "from sha1 without post-receive\n", "c2");
    git(&c1, &home, &["push", "-q", "origin", "main"]);

    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(c2.join("a.txt")).unwrap(), "from sha1 without post-receive\n");
    write_and_commit(&c2, &home, "a.txt", "immediately back from sha256\n", "c3");
    git(&c2, &home, &["push", "-q", "origin", "main"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // Safe-by-default fast-forward check on `sync`: rewind `main` on srv1 -> `sync` refuses with exit 4 without `--force`, succeeds with `--force`!
    let prev_tip = git(&srv1, &home, &["rev-parse", "refs/heads/main~1"]).trim().to_owned();
    git(&srv1, &home, &["update-ref", "refs/heads/main", &prev_tip]);
    let non_ff = bridge(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);
    assert_eq!(non_ff.status.code(), Some(4), "non-FF sync must refuse with exit 4: {}", String::from_utf8_lossy(&non_ff.stderr));
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all", "--force"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // `sync --all --prune` deletes removed refs on dst.
    git(&srv1, &home, &["update-ref", "-d", "refs/heads/ephemeral"]);
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all", "--prune"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // `init-pair` on two existing diverging repos refuses cleanly with exit 4 instead of clobbering!
    let div_a = td.path().join("div-a.git");
    let div_b = td.path().join("div-b.git");
    let wa = td.path().join("wa");
    let wb = td.path().join("wb");
    fs::create_dir_all(&wa).unwrap();
    fs::create_dir_all(&wb).unwrap();
    git(&wa, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    git(&wb, &home, &["init", "-q", "-b", "main", "--object-format=sha256"]);
    write_and_commit(&wa, &home, "x.txt", "a\n", "a");
    write_and_commit(&wb, &home, "x.txt", "b\n", "b");
    git(td.path(), &home, &["clone", "-q", "--bare", wa.to_str().unwrap(), div_a.to_str().unwrap()]);
    git(td.path(), &home, &["clone", "-q", "--bare", wb.to_str().unwrap(), div_b.to_str().unwrap()]);
    let div = bridge(&home, &["init-pair", div_a.to_str().unwrap(), div_b.to_str().unwrap()]);
    assert_eq!(div.status.code(), Some(4), "init-pair must refuse differing populated repos with exit 4");
}
