//! End-to-end bidirectional SHA-1 <-> SHA-256 bridge integration tests:
//! plain Git clients, git-bolt 6 clients & v5 upgrades, concurrent push races,
//! multi-ref atomicity, half-applied push self-healing, historical `100664` modes,
//! branch deletes, and status reporting.

mod common;

use common::{TestDir, bridge_ok, git, git_in, git_raw, write_and_commit};
use git_bolt::chain::{Stamp, Verifier};
use git_bolt::digest::{Digest, Format, Scope};
use git_bolt::git::GitRepo;
use std::fs;
use std::thread;

#[test]
fn bidirectional_plain_clients_merge_delete_and_parity() {
    let td = TestDir::create("bidir-plain");
    let home = td.home();
    let srv1 = td.path().join("srv-sha1.git");
    let srv2 = td.path().join("srv-sha256.git");

    // 1. Seed a SHA-1 bare repo with nested files, branch, merge commit, and non-`main` default branch `trunk`.
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "trunk", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "README.md", "hello bridge\n", "initial commit");
    write_and_commit(&seed, &home, "src/lib.rs", "pub fn x() -> u32 { 1 }\n", "add lib");
    git(&seed, &home, &["checkout", "-q", "-b", "feature"]);
    write_and_commit(&seed, &home, "src/feat.rs", "pub fn f() -> u32 { 2 }\n", "feature commit");
    git(&seed, &home, &["checkout", "-q", "trunk"]);
    write_and_commit(&seed, &home, "docs/guide.md", "guide\n", "docs on trunk");
    git(&seed, &home, &["merge", "-q", "--no-ff", "feature", "-m", "merge feature"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "trunk", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "trunk", "feature"]);

    // 2. ONE command `init-pair`: creates peer (preserving `trunk`), bulk-syncs history, installs hooks!
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert_eq!(git(&srv2, &home, &["symbolic-ref", "--short", "HEAD"]).trim(), "trunk");
    let verify_out = bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert!(verify_out.contains("VERIFIED: 2 refs match 100% canonical 256-bit BLAKE3"));

    // 3. Plain stock Git SHA-256 client clones, commits, and pushes -> SHA-1 server updates automatically!
    let c2 = td.path().join("client-sha256");
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);
    assert_eq!(git(&c2, &home, &["rev-parse", "--show-object-format"]).trim(), "sha256");
    write_and_commit(&c2, &home, "src/from_sha256.rs", "pub const N: usize = 256;\n", "commit from native sha256");
    git(&c2, &home, &["push", "-q", "origin", "trunk"]);

    // 4. Plain stock Git SHA-1 client clones, verifies file from SHA-256 arrived, commits & pushes back!
    let c1 = td.path().join("client-sha1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    assert_eq!(git(&c1, &home, &["rev-parse", "--show-object-format"]).trim(), "sha1");
    assert_eq!(fs::read_to_string(c1.join("src/from_sha256.rs")).unwrap(), "pub const N: usize = 256;\n");
    write_and_commit(&c1, &home, "src/from_sha1.rs", "pub const M: usize = 1;\n", "commit from plain sha1");
    git(&c1, &home, &["push", "-q", "origin", "trunk"]);

    // 5. SHA-256 client pulls SHA-1 commit and verifies byte-for-byte identical trees + delete branch!
    git(&c2, &home, &["pull", "-q", "--ff-only", "origin", "trunk"]);
    assert_eq!(fs::read_to_string(c2.join("src/from_sha1.rs")).unwrap(), "pub const M: usize = 1;\n");
    git(&c2, &home, &["push", "-q", "origin", ":refs/heads/feature"]);

    assert!(!git_raw(&srv1, &home, &["show-ref", "--verify", "--quiet", "refs/heads/feature"]).status.success());
    assert!(!git_raw(&srv2, &home, &["show-ref", "--verify", "--quiet", "refs/heads/feature"]).status.success());
    let v2 = bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    assert!(v2.contains("1 refs match"));

    assert!(srv1.join("bolt-bridge.lock").exists());
    let st = bridge_ok(&home, &["status", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--json"]);
    assert!(
        st.contains(r#""format":"sha1""#)
            && st.contains(r#""format":"sha256""#)
            && st.contains(r#""pre_receive":"managed""#)
            && st.contains(r#""post_receive":"managed""#)
            && st.contains(r#""digest_entries":"#),
        "unexpected status JSON: {st}"
    );
}

#[test]
fn multi_ref_push_atomicity_prevents_partial_peer_mutation() {
    let td = TestDir::create("multi-ref-atomic");
    let home = td.home();
    let srv1 = td.path().join("srv-sha1.git");
    let srv2 = td.path().join("srv-sha256.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "v1\n", "init");
    git(&seed, &home, &["branch", "other"]);

    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main", "other"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let c1 = td.path().join("c1");
    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);

    let c1_main = write_and_commit(&c1, &home, "a.txt", "from c1 main\n", "c1 main");
    git(&c1, &home, &["checkout", "-q", "-b", "other", "origin/other"]);
    write_and_commit(&c1, &home, "o.txt", "from c1 other\n", "c1 other");

    let main_before_2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let other_before_2 = git(&srv2, &home, &["rev-parse", "refs/heads/other"]).trim().to_owned();
    git(&c2, &home, &["checkout", "-q", "-b", "other", "origin/other"]);
    let c2_other = write_and_commit(&c2, &home, "o2.txt", "conflicting other\n", "c2 other");
    let saved_hook = srv2.join("hooks/pre-receive");
    let bak_hook = td.path().join("pre-receive.bak");
    fs::rename(&saved_hook, &bak_hook).unwrap();
    git(&c2, &home, &["push", "-q", "origin", "other"]);
    fs::rename(&bak_hook, &saved_hook).unwrap();
    assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/other"]).trim(), c2_other);
    assert_ne!(c2_other, other_before_2);

    let push_out = git_raw(&c1, &home, &["push", "origin", "main", "other"]);
    assert!(!push_out.status.success(), "multi-ref push with conflicting second ref must fail");
    let main_after_2 = git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    assert_eq!(main_after_2, main_before_2, "valid first ref `main` must NOT be committed on peer when second ref fails!");

    // Also verify Pass-2 atomicity (both refs pass CAS, ref #2 fails mid-translation on a 160000 submodule):
    // `main` MUST remain completely untouched on srv2!
    git(&c1, &home, &["checkout", "-q", "-b", "bad-sub", "origin/main"]);
    git(&c1, &home, &["update-index", "--add", "--cacheinfo", "160000,1234567890abcdef1234567890abcdef12345678,sub"]);
    git(&c1, &home, &["commit", "-q", "-m", "sub commit"]);
    let sub_push = git_raw(&c1, &home, &["push", "origin", "main", "bad-sub"]);
    assert!(!sub_push.status.success(), "multi-ref push with submodule on second ref must fail");
    assert_eq!(
        git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim(),
        main_before_2,
        "valid first ref `main` must NOT be committed when second ref fails in Pass 2!"
    );

    // Self-heal a genuine half-applied push (pre-receive committed peer & wrote bolt-bridge.pending,
    // then local Git aborted before committing `srv1` / running `post-receive`):
    // retrying the identical push from c1 brings `srv1` back into parity cleanly!
    git(&srv2, &home, &["update-ref", "refs/heads/other", &other_before_2]);
    let old_main_1 = git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim().to_owned();
    let saved_post = srv1.join("hooks/post-receive");
    let bak_post = td.path().join("post-receive.bak");
    fs::rename(&saved_post, &bak_post).unwrap();
    git(&c1, &home, &["push", "-q", "origin", "main"]);
    assert_eq!(git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim(), c1_main);
    assert!(srv1.join("bolt-bridge.pending").is_file(), "pending journal must exist before post-receive runs");
    // Simulate local abort before srv1 updated main (pending journal still records this exact transition!).
    git(&srv1, &home, &["update-ref", "refs/heads/main", &old_main_1]);
    fs::rename(&bak_post, &saved_post).unwrap();
    git(&c1, &home, &["push", "-q", "origin", "main"]);
    assert_eq!(git(&srv1, &home, &["rev-parse", "refs/heads/main"]).trim(), c1_main);
    assert!(!srv1.join("bolt-bridge.pending").exists(), "post-receive must clear completed pending journal");
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

#[test]
fn concurrent_sha1_vs_sha256_push_races_preserve_linearizability() {
    let td = TestDir::create("race-cas");
    let home = td.home();
    let srv1 = td.path().join("srv-sha1.git");
    let srv2 = td.path().join("srv-sha256.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "n.txt", "0\n", "base");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let c1 = td.path().join("c1");
    let c2 = td.path().join("c2");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c2.to_str().unwrap()]);

    for round in 1..=5 {
        git(&c1, &home, &["fetch", "-q", "origin"]);
        git(&c1, &home, &["reset", "-q", "--hard", "origin/main"]);
        git(&c2, &home, &["fetch", "-q", "origin"]);
        git(&c2, &home, &["reset", "-q", "--hard", "origin/main"]);

        write_and_commit(&c1, &home, "n.txt", &format!("sha1 round {round}\n"), &format!("sha1 r{round}"));
        write_and_commit(&c2, &home, "n.txt", &format!("sha256 round {round}\n"), &format!("sha256 r{round}"));

        let (c1p, c2p, h1, h2) = (c1.clone(), c2.clone(), home.clone(), home.clone());
        let t1 = thread::spawn(move || git_raw(&c1p, &h1, &["push", "origin", "main"]).status.success());
        let t2 = thread::spawn(move || git_raw(&c2p, &h2, &["push", "origin", "main"]).status.success());
        let (ok1, ok2) = (t1.join().unwrap(), t2.join().unwrap());
        assert_ne!(ok1, ok2, "round {round}: exactly one racing push must win (got sha1={ok1}, sha256={ok2})");

        // Zero split-brain: both servers must verify 100% BLAKE3 parity immediately after every race!
        bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    }
}

#[test]
fn stamps_and_the_index_of_git_bolt_work_on_both_sides() {
    let td = TestDir::create("git-bolt-interop");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");

    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "root\n", "root");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // `git-bolt` itself finds the commit by its digest in the index of either server.
    let open = |dir: &std::path::Path| GitRepo::open(Some(dir)).unwrap();
    let id = |dir: &std::path::Path, rev: &str| git(dir, &home, &["rev-parse", rev]).trim().to_owned();
    let digest = |dir: &std::path::Path, rev: &str| {
        let oid = open(dir).rev_parse(rev).unwrap();
        Digest::new(Verifier::new(&mut open(dir), false).digest(&oid, Scope::Commit, Format::B31).unwrap())
    };
    let found = |dir: &std::path::Path, digest: Digest| git_bolt::index::lookup(&mut open(dir), &digest.text()[..12].parse().unwrap()).unwrap().to_hex();
    let root = digest(&srv1, "refs/heads/main");
    assert_eq!(root, digest(&srv2, "refs/heads/main"));
    for dir in [&srv1, &srv2] {
        assert_eq!(found(dir, root), id(dir, "refs/heads/main"));
    }

    // A commit with a stamp of git-bolt 6, and one with a stamp of git-bolt 5, which has the same digests here:
    // only their text is different, and the one of its files is the same in every version.
    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    let plain = write_and_commit(&c1, &home, "b.txt", "stamped\n", "plain before stamp");
    let plain = git_bolt::git::GitOid::from_hex(&plain, git_bolt::git::ObjectFormat::Sha1).unwrap();
    let stamped = git_bolt::chain::stamp_commit(&mut open(&c1), &plain).unwrap().to_hex();
    git(&c1, &home, &["reset", "-q", "--hard", &stamped]);
    assert!(git(&c1, &home, &["cat-file", "commit", &stamped]).contains("\nbolt-links b31 sha1 t="));
    git(&c1, &home, &["push", "-q", "origin", "main"]);
    let raw = git(&srv2, &home, &["cat-file", "commit", "refs/heads/main"]);
    assert!(raw.contains("\nbolt-links b31 sha256 t="), "expected a stamp with the IDs of that repository, got:\n{raw}");
    let mut there = open(&srv2);
    let oid = there.rev_parse("refs/heads/main").unwrap();
    assert_eq!(Verifier::new(&mut there, false).commit(&oid).unwrap().stamp, Stamp::Verified);
    assert_eq!(digest(&srv1, "refs/heads/main"), digest(&srv2, "refs/heads/main"));

    // The hooks bring the index up to date.
    let (tree, parent) = (id(&c1, "HEAD^{tree}"), id(&c1, "HEAD"));
    let hex = |byte: &str| byte.repeat(32);
    let old = format!(
        "tree {tree}\nparent {parent}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-links blake3-v3 sha1 t={tree}:{} p={parent}:{}\n\nold\n",
        hex("11"),
        hex("22")
    );
    fs::write(td.path().join("old"), old).unwrap();
    let old = git(&c1, &home, &["hash-object", "-t", "commit", "-w", td.path().join("old").to_str().unwrap()]).trim().to_owned();
    git(&c1, &home, &["push", "-q", "origin", &format!("{old}:refs/heads/main")]);
    let raw = git(&srv2, &home, &["cat-file", "commit", "refs/heads/main"]);
    let (tree, parent) = (id(&srv2, "refs/heads/main^{tree}"), id(&srv2, "refs/heads/main~1"));
    assert!(raw.contains(&format!("\nbolt-links blake3-v3 sha256 t={tree}:{} p={parent}:{}\n", hex("11"), hex("22"))), "{raw}");
    for dir in [&srv1, &srv2] {
        assert_eq!(found(dir, digest(dir, "refs/heads/main")), id(dir, "refs/heads/main"));
        assert_eq!(found(dir, root), id(dir, "refs/heads/main~2"));
    }
}

#[test]
fn live_push_preserves_historical_100664_tree_mode_matching_bulk_sync() {
    let td = TestDir::create("mode-100664");
    let home = td.home();
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "base\n", "base");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    let c1 = td.path().join("c1");
    git(td.path(), &home, &["clone", "-q", srv1.to_str().unwrap(), c1.to_str().unwrap()]);
    let parent = git(&c1, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let blob_hex = git_in(&c1, &home, &["hash-object", "-w", "--stdin"], b"hist\n").trim().to_owned();
    let blob_bytes = (0..20).map(|i| u8::from_str_radix(&blob_hex[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>();
    let mut raw_tree = Vec::new();
    raw_tree.extend_from_slice(b"100664 hist.txt\0");
    raw_tree.extend_from_slice(&blob_bytes);
    let tree_oid = git_in(&c1, &home, &["hash-object", "-t", "tree", "--literally", "-w", "--stdin"], &raw_tree).trim().to_owned();
    let commit_raw = format!("tree {tree_oid}\nparent {parent}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\n\nhistorical 100664\n");
    let c_hist = git_in(&c1, &home, &["hash-object", "-t", "commit", "-w", "--stdin"], commit_raw.as_bytes()).trim().to_owned();
    git(&c1, &home, &["push", "-q", "origin", &format!("{c_hist}:refs/heads/main")]);

    let dst_tree = git_raw(&srv2, &home, &["cat-file", "tree", "refs/heads/main^{tree}"]).stdout;
    assert!(dst_tree.starts_with(b"100664 hist.txt\0"), "live push must preserve historical 100664 mode byte-for-byte");

    let srv2_bulk = td.path().join("srv2-bulk.git");
    bridge_ok(&home, &["sync", srv1.to_str().unwrap(), srv2_bulk.to_str().unwrap()]);
    assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/main"]).trim(), git(&srv2_bulk, &home, &["rev-parse", "refs/heads/main"]).trim());
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

/// `bolt-bridge` with `git-bolt` 5 kept other digests, and an index with them. A pair from that time goes on without
/// any command: what was kept is ignored, and made anew with the next push.
#[test]
fn a_pair_from_the_time_of_git_bolt_5_goes_on() {
    let td = TestDir::create("from-git-bolt-5");
    let home = td.home();
    let (seed, srv1, srv2) = (td.path().join("seed"), td.path().join("srv1.git"), td.path().join("srv2.git"));
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "-b", "main", "--object-format=sha1"]);
    write_and_commit(&seed, &home, "a.txt", "root\n", "root");
    write_and_commit(&seed, &home, "a.txt", "second\n", "second");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    let before = git(&srv2, &home, &["rev-list", "refs/heads/main"]);
    for dir in [&srv1, &srv2] {
        let _ = fs::remove_dir_all(dir.join("bolt-b3"));
        // The files of its index say that they are of version 2.
        let files = td.path().join("index-v2");
        fs::create_dir_all(&files).unwrap();
        for name in git(dir, &home, &["ls-tree", "--name-only", "refs/bolt/index"]).lines() {
            let mut raw = git_raw(dir, &home, &["cat-file", "blob", &format!("refs/bolt/index:{name}")]).stdout;
            raw[4] = 2;
            fs::write(files.join(name), raw).unwrap();
        }
        let (git_dir, work_tree) = (format!("--git-dir={}", dir.display()), format!("--work-tree={}", files.display()));
        git(dir, &home, &[&git_dir, &work_tree, "add", "-A"]);
        let tree = git(dir, &home, &["write-tree"]);
        fs::remove_file(dir.join("index")).unwrap();
        fs::remove_dir_all(&files).unwrap();
        let old = git(dir, &home, &["-c", "user.name=git-bolt", "-c", "user.email=x@y", "commit-tree", "-m", "git-bolt index v2", tree.trim()]);
        git(dir, &home, &["update-ref", "refs/bolt/index", old.trim()]);
    }

    let has_the_new_index = |dir: &std::path::Path, revs: &[&str]| {
        assert!(git(dir, &home, &["log", "-1", "--format=%s", "refs/bolt/index"]).starts_with("git-bolt index v3"));
        let mut repo = GitRepo::open(Some(dir)).unwrap();
        for rev in revs {
            let oid = repo.rev_parse(rev).unwrap();
            let digest = Digest::new(Verifier::new(&mut repo, false).digest(&oid, Scope::Commit, Format::B31).unwrap());
            assert_eq!(git_bolt::index::lookup(&mut repo, &digest.text().parse().unwrap()).unwrap(), oid, "{rev}");
        }
    };
    write_and_commit(&seed, &home, "a.txt", "third\n", "third");
    for (name, new, revs) in [("nothing-new", 0, &["main", "main~1"][..]), ("one-commit", 1, &["main", "main~1", "main~2"])] {
        let copies = [&srv1, &srv2].map(|dir| {
            let copy = td.path().join(name).join(dir.file_name().unwrap());
            fs::create_dir_all(copy.parent().unwrap()).unwrap();
            git(td.path(), &home, &["clone", "-q", "--mirror", dir.to_str().unwrap(), copy.to_str().unwrap()]);
            copy
        });
        if new == 1 {
            git(&seed, &home, &["push", "-q", copies[0].to_str().unwrap(), "main"]);
        }
        let said = bridge_ok(&home, &["sync", copies[0].to_str().unwrap(), copies[1].to_str().unwrap(), "--all"]);
        assert!(said.contains(&format!("synced {new} updated, 0 deleted ({new} commits, ")), "{said}");
        for copy in &copies {
            has_the_new_index(copy, revs);
        }
    }

    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "main"]);
    assert!(git(&srv2, &home, &["rev-list", "refs/heads/main"]).ends_with(&before), "the earlier commits have the same IDs");
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    for dir in [&srv1, &srv2] {
        has_the_new_index(dir, &["main", "main~1", "main~2"]);
    }
}
