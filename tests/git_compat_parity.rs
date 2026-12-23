//! Live differential parity tests comparing `bolt-bridge` (`migrate` and live `push` sync,
//! SHA-1 -> SHA-256 and SHA-256 -> SHA-1) byte-for-byte against stock Git 2.56
//! `extensions.compatObjectFormat = sha256` and `extensions.compatObjectFormat = sha1`
//! across plain commits, SSH-signed commits, signed tags (normal, empty-message, multiline),
//! `mergetag` merges (normal, empty-message, nested `type tag`, octopus), and descendants.

use git_bolt::git::resolve_real_git;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);
impl TestDir {
    fn create(label: &str) -> Self {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("bolt-bridge-compat-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_raw(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let real_git = resolve_real_git().expect("resolve git");
    let empty_cfg = home.join("empty-gitconfig");
    let _ = fs::create_dir_all(home);
    if !empty_cfg.exists() {
        let _ = fs::write(&empty_cfg, "");
    }
    Command::new(real_git)
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .env("GIT_AUTHOR_NAME", "Bridge Test")
        .env("GIT_AUTHOR_EMAIL", "bridge@example.org")
        .env("GIT_COMMITTER_NAME", "Bridge Test")
        .env("GIT_COMMITTER_EMAIL", "bridge@example.org")
        .output()
        .expect("run git")
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_raw(dir, home, args);
    assert!(
        out.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn copy_raw_obj(src_repo: &Path, dst_repo: &Path, home: &Path, kind: &str, rev: &str) {
    let real_git = resolve_real_git().expect("resolve git");
    let empty_cfg = home.join("empty-gitconfig");
    let raw = Command::new(&real_git)
        .args(["cat-file", kind, rev])
        .current_dir(src_repo)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(raw.status.success(), "cat-file {kind} {rev} failed: {}", String::from_utf8_lossy(&raw.stderr));
    let mut child = Command::new(&real_git)
        .args(["hash-object", "-w", "-t", kind, "--stdin"])
        .current_dir(dst_repo)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&raw.stdout).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hash-object {kind} {rev} in {} failed:\nstdout: {}\nstderr: {}",
        dst_repo.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn bridge_ok(home: &Path, args: &[&str]) -> String {
    let bin = env!("CARGO_BIN_EXE_bolt-bridge");
    let empty_cfg = home.join("empty-gitconfig");
    let _ = fs::create_dir_all(home);
    if !empty_cfg.exists() {
        let _ = fs::write(&empty_cfg, "");
    }
    let out = Command::new(bin)
        .args(args)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .output()
        .expect("run bolt-bridge");
    assert!(
        out.status.success(),
        "bolt-bridge {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn bolt_bridge_matches_git_compat_object_format_byte_for_byte() {
    let td = TestDir::create("git-compat-parity");
    let home = td.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Generate throwaway SSH signing key.
    let key = td.path().join("id_ed25519");
    let kg = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key).output().expect("ssh-keygen");
    assert!(kg.status.success(), "ssh-keygen failed: {}", String::from_utf8_lossy(&kg.stderr));
    let key_pub = td.path().join("id_ed25519.pub");

    // 1. Build SHA-1 history with plain, SSH-signed, normal mergetag, empty mergetag, nested mergetag, and octopus mergetag commits + signed tags.
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git(&seed, &home, &["init", "-q", "--object-format=sha1", "-b", "main"]);
    git(&seed, &home, &["config", "user.name", "Bridge Test"]);
    git(&seed, &home, &["config", "user.email", "bridge@example.org"]);
    git(&seed, &home, &["config", "gpg.format", "ssh"]);
    git(&seed, &home, &["config", "user.signingkey", key_pub.to_str().unwrap()]);

    fs::write(seed.join("a.txt"), "a\n").unwrap();
    git(&seed, &home, &["add", "a.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "plain root"]);
    let c_root = git(&seed, &home, &["rev-parse", "HEAD"]);

    fs::write(seed.join("b.txt"), "b\n").unwrap();
    git(&seed, &home, &["add", "b.txt"]);
    git(&seed, &home, &["commit", "-q", "-S", "-m", "ssh signed commit"]);
    let c_signed = git(&seed, &home, &["rev-parse", "HEAD"]);

    // Side branch 1: normal SSH-signed tag.
    git(&seed, &home, &["checkout", "-q", "-b", "s1", &c_root]);
    fs::write(seed.join("s1.txt"), "s1\n").unwrap();
    git(&seed, &home, &["add", "s1.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "s1"]);
    let c_s1 = git(&seed, &home, &["rev-parse", "HEAD"]);
    git(&seed, &home, &["tag", "-s", "-m", "signed release tag\n\nline 2", "t1", "HEAD"]);
    let tag_t1 = git(&seed, &home, &["rev-parse", "t1"]);

    // Side branch 2: empty-message SSH-signed tag.
    git(&seed, &home, &["checkout", "-q", "-b", "s2", &c_root]);
    fs::write(seed.join("s2.txt"), "s2\n").unwrap();
    git(&seed, &home, &["add", "s2.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "s2"]);
    let c_s2 = git(&seed, &home, &["rev-parse", "HEAD"]);
    git(&seed, &home, &["tag", "-s", "-m", "", "t_empty", "HEAD"]);
    let tag_empty = git(&seed, &home, &["rev-parse", "t_empty"]);

    // Side branch 3: nested signed tag-of-tag.
    git(&seed, &home, &["checkout", "-q", "-b", "s3", &c_root]);
    fs::write(seed.join("s3.txt"), "s3\n").unwrap();
    git(&seed, &home, &["add", "s3.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "s3"]);
    let c_s3 = git(&seed, &home, &["rev-parse", "HEAD"]);
    git(&seed, &home, &["tag", "-s", "-m", "inner", "t_inner", "HEAD"]);
    let tag_inner = git(&seed, &home, &["rev-parse", "t_inner"]);
    git(&seed, &home, &["tag", "-s", "-m", "outer", "t_outer", "t_inner"]);
    let tag_outer = git(&seed, &home, &["rev-parse", "t_outer"]);

    // Merge all three tags on main + add a descendant commit.
    git(&seed, &home, &["checkout", "-q", "main"]);
    git(&seed, &home, &["merge", "-q", "--no-ff", "-m", "merge t1", "t1"]);
    let c_m1 = git(&seed, &home, &["rev-parse", "HEAD"]);
    git(&seed, &home, &["merge", "-q", "--no-ff", "-m", "merge t_empty", "t_empty"]);
    let c_m2 = git(&seed, &home, &["rev-parse", "HEAD"]);
    git(&seed, &home, &["merge", "-q", "--no-ff", "-m", "merge t_outer", "t_outer"]);
    let c_m3 = git(&seed, &home, &["rev-parse", "HEAD"]);
    fs::write(seed.join("after.txt"), "after\n").unwrap();
    git(&seed, &home, &["add", "after.txt"]);
    git(&seed, &home, &["commit", "-q", "-m", "descendant after mergetags"]);
    let c_desc = git(&seed, &home, &["rev-parse", "HEAD"]);

    // 2. Ground-truth conversion using stock Git `extensions.compatObjectFormat = sha256`
    // when the host Git binary was compiled with Rust compat support (Linux/Windows CI & x86-workhorse;
    // Homebrew macOS Git 2.56.1 currently builds without `WITH_RUST=1`).
    let compat_oracle = td.path().join("compat-oracle.git");
    fs::create_dir_all(&compat_oracle).unwrap();
    git(&compat_oracle, &home, &["init", "-q", "--bare", "--object-format=sha1"]);
    git(&compat_oracle, &home, &["config", "core.repositoryFormatVersion", "1"]);
    git(&compat_oracle, &home, &["config", "extensions.compatObjectFormat", "sha256"]);

    let probe_compat = {
        let real_git = resolve_real_git().expect("resolve git");
        let empty_cfg = home.join("empty-gitconfig");
        let mut child = Command::new(&real_git)
            .args(["hash-object", "-w", "-t", "blob", "--stdin"])
            .current_dir(&compat_oracle)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"probe\n").unwrap();
        child.wait_with_output().unwrap()
    };
    let compat_err = String::from_utf8_lossy(&probe_compat.stderr);
    let host_has_compat = if probe_compat.status.success() {
        true
    } else if compat_err.contains("requires Rust") {
        assert!(
            cfg!(target_os = "macos") || std::env::var_os("CI").is_none(),
            "Linux/Windows CI Git must support extensions.compatObjectFormat=sha256: {compat_err}"
        );
        false
    } else {
        panic!("unexpected compatObjectFormat probe failure: {compat_err}");
    };

    let all_blobs = [
        format!("{c_root}:a.txt"),
        format!("{c_signed}:b.txt"),
        format!("{c_s1}:s1.txt"),
        format!("{c_s2}:s2.txt"),
        format!("{c_s3}:s3.txt"),
        format!("{c_desc}:after.txt"),
    ];
    let all_commits = [&c_root, &c_signed, &c_s1, &c_s2, &c_s3, &c_m1, &c_m2, &c_m3, &c_desc];
    let all_tags = [&tag_t1, &tag_empty, &tag_inner, &tag_outer];
    if host_has_compat {
        for b in &all_blobs {
            copy_raw_obj(&seed, &compat_oracle, &home, "blob", b);
        }
        for c in &all_commits {
            copy_raw_obj(&seed, &compat_oracle, &home, "tree", &format!("{c}^{{tree}}"));
        }
        for c in [&c_root, &c_signed, &c_s1, &c_s2, &c_s3] {
            copy_raw_obj(&seed, &compat_oracle, &home, "commit", c);
        }
        for t in &all_tags {
            copy_raw_obj(&seed, &compat_oracle, &home, "tag", t);
        }
        for c in [&c_m1, &c_m2, &c_m3, &c_desc] {
            copy_raw_obj(&seed, &compat_oracle, &home, "commit", c);
        }
    }
    let git_expected_256 = |oid1: &str| git(&compat_oracle, &home, &["rev-parse", "--output-object-format=sha256", oid1]);

    // 3. Migrate via `bolt-bridge init-pair` + `bolt-bridge migrate --all`!
    let srv1 = td.path().join("srv1.git");
    let srv2 = td.path().join("srv2.git");
    fs::create_dir_all(&srv1).unwrap();
    git(&srv1, &home, &["init", "-q", "--bare", "--object-format=sha1", "-b", "main"]);
    git(&seed, &home, &["push", "-q", srv1.to_str().unwrap(), "refs/heads/main", "--tags"]);

    bridge_ok(&home, &["init-pair", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
    bridge_ok(&home, &["migrate", srv1.to_str().unwrap(), srv2.to_str().unwrap(), "--all"]);
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 4. Assert 100% EXACT BYTE-FOR-BYTE OID EQUALITY between `bolt-bridge` and stock Git `compatObjectFormat=sha256`!
    if host_has_compat {
        assert_eq!(
            git(&srv2, &home, &["rev-parse", "refs/heads/main"]),
            git_expected_256(&c_desc),
            "descendant tip must match Git compatObjectFormat byte-for-byte"
        );
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/main~1"]), git_expected_256(&c_m3), "nested mergetag commit must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/main~2"]), git_expected_256(&c_m2), "empty mergetag commit must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/main~3"]), git_expected_256(&c_m1), "normal mergetag commit must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/main~4"]), git_expected_256(&c_signed), "SSH-signed commit must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/heads/main~5"]), git_expected_256(&c_root), "plain root commit must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/tags/t1"]), git_expected_256(&tag_t1), "signed tag t1 must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/tags/t_empty"]), git_expected_256(&tag_empty), "empty signed tag must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/tags/t_inner"]), git_expected_256(&tag_inner), "inner signed tag must match Git compatObjectFormat");
        assert_eq!(git(&srv2, &home, &["rev-parse", "refs/tags/t_outer"]), git_expected_256(&tag_outer), "outer nested tag must match Git compatObjectFormat");
    }

    // 5. Verify `git fsck --full --strict` AND `git log --show-signature` has ZERO `malformed mergetag`!
    git(&srv2, &home, &["fsck", "--full", "--strict"]);
    let log_out = git_raw(&srv2, &home, &["log", "--show-signature", "refs/heads/main"]);
    assert!(log_out.status.success());
    let log_combined = format!("{}{}", String::from_utf8_lossy(&log_out.stdout), String::from_utf8_lossy(&log_out.stderr));
    assert!(!log_combined.contains("malformed mergetag"), "bridged SHA-256 repo must never print malformed mergetag:\n{log_combined}");

    // 6. Reverse compatibility check (the exact failure reported in bolt-bridge#10):
    // Import `bolt-bridge`'s SHA-256 objects into a SHA-256 repo with `extensions.compatObjectFormat = sha1`
    // and assert ZERO `error: bogus tag object` and 100% EXACT recovery of every original SHA-1 OID!
    if host_has_compat {
        let compat_rev = td.path().join("compat-rev.git");
        fs::create_dir_all(&compat_rev).unwrap();
        git(&compat_rev, &home, &["init", "-q", "--bare", "--object-format=sha256"]);
        git(&compat_rev, &home, &["config", "core.repositoryFormatVersion", "1"]);
        git(&compat_rev, &home, &["config", "extensions.compatObjectFormat", "sha1"]);
        for b in &all_blobs {
            let o1 = git(&seed, &home, &["rev-parse", b]);
            copy_raw_obj(&srv2, &compat_rev, &home, "blob", &git_expected_256(&o1));
        }
        for c in &all_commits {
            let t1 = git(&seed, &home, &["rev-parse", &format!("{c}^{{tree}}")]);
            copy_raw_obj(&srv2, &compat_rev, &home, "tree", &git_expected_256(&t1));
        }
        for c in [&c_root, &c_signed, &c_s1, &c_s2, &c_s3] {
            copy_raw_obj(&srv2, &compat_rev, &home, "commit", &git_expected_256(c));
        }
        for t in &all_tags {
            copy_raw_obj(&srv2, &compat_rev, &home, "tag", &git_expected_256(t));
        }
        for c in [&c_m1, &c_m2, &c_m3, &c_desc] {
            copy_raw_obj(&srv2, &compat_rev, &home, "commit", &git_expected_256(c));
        }
        for &c1 in &all_commits {
            let c256 = git_expected_256(c1);
            let rt1 = git(&compat_rev, &home, &["rev-parse", "--output-object-format=sha1", &c256]);
            assert_eq!(rt1, *c1, "reverse compatObjectFormat=sha1 failed to recover exact SHA-1 commit {c1}");
        }
        for &t1 in &all_tags {
            let t256 = git_expected_256(t1);
            let rt1 = git(&compat_rev, &home, &["rev-parse", "--output-object-format=sha1", &t256]);
            assert_eq!(rt1, *t1, "reverse compatObjectFormat=sha1 failed to recover exact SHA-1 tag {t1}");
        }
    }

    // 7. Live bidirectional `git push` from SHA-1 client carrying a NEW signed commit + NEW signed mergetag!
    git(&seed, &home, &["remote", "add", "origin", srv1.to_str().unwrap()]);
    git(&seed, &home, &["checkout", "-q", "-b", "s4", &c_desc]);
    fs::write(seed.join("s4.txt"), "s4\n").unwrap();
    git(&seed, &home, &["add", "s4.txt"]);
    git(&seed, &home, &["commit", "-q", "-S", "-m", "live signed commit"]);
    let c_s4 = git(&seed, &home, &["rev-parse", "HEAD"]);
    git(&seed, &home, &["tag", "-s", "-m", "live signed tag", "t_live", "HEAD"]);
    let tag_live = git(&seed, &home, &["rev-parse", "t_live"]);
    git(&seed, &home, &["checkout", "-q", "main"]);
    git(&seed, &home, &["merge", "-q", "--no-ff", "-m", "live merge t_live", "t_live"]);
    let c_live_merge = git(&seed, &home, &["rev-parse", "HEAD"]);

    if host_has_compat {
        // Replay the new live objects into oracle to get exact expected SHA-256 OIDs.
        copy_raw_obj(&seed, &compat_oracle, &home, "blob", &format!("{c_s4}:s4.txt"));
        copy_raw_obj(&seed, &compat_oracle, &home, "tree", &format!("{c_s4}^{{tree}}"));
        copy_raw_obj(&seed, &compat_oracle, &home, "tree", &format!("{c_live_merge}^{{tree}}"));
        copy_raw_obj(&seed, &compat_oracle, &home, "commit", &c_s4);
        copy_raw_obj(&seed, &compat_oracle, &home, "tag", &tag_live);
        copy_raw_obj(&seed, &compat_oracle, &home, "commit", &c_live_merge);
    }

    git(&seed, &home, &["push", "-q", "origin", "refs/heads/main", "refs/tags/t_live"]);
    if host_has_compat {
        assert_eq!(
            git(&srv2, &home, &["rev-parse", "refs/heads/main"]),
            git_expected_256(&c_live_merge),
            "live push mergetag must match Git compatObjectFormat"
        );
        assert_eq!(
            git(&srv2, &home, &["rev-parse", "refs/tags/t_live"]),
            git_expected_256(&tag_live),
            "live push signed tag must match Git compatObjectFormat"
        );
    }
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);

    // 8. Reverse `bolt-bridge migrate` (SHA-256 -> fresh SHA-1 bare repo) must recover EVERY SINGLE ORIGINAL SHA-1 OID BYTE-FOR-BYTE!
    let rt_sha1 = td.path().join("rt-sha1.git");
    fs::create_dir_all(&rt_sha1).unwrap();
    git(&rt_sha1, &home, &["init", "-q", "--bare", "--object-format=sha1", "-b", "main"]);
    bridge_ok(&home, &["migrate", srv2.to_str().unwrap(), rt_sha1.to_str().unwrap(), "--all"]);
    assert_eq!(
        git(&rt_sha1, &home, &["rev-parse", "refs/heads/main"]),
        c_live_merge,
        "bolt-bridge SHA-1 -> SHA-256 -> SHA-1 round-trip must recover exact original SHA-1 tip!"
    );
    assert_eq!(git(&rt_sha1, &home, &["rev-parse", "refs/tags/t1"]), tag_t1);
    assert_eq!(git(&rt_sha1, &home, &["rev-parse", "refs/tags/t_empty"]), tag_empty);
    assert_eq!(git(&rt_sha1, &home, &["rev-parse", "refs/tags/t_outer"]), tag_outer);
    assert_eq!(git(&rt_sha1, &home, &["rev-parse", "refs/tags/t_live"]), tag_live);
    git(&rt_sha1, &home, &["fsck", "--full", "--strict"]);
    bridge_ok(&home, &["verify", srv2.to_str().unwrap(), rt_sha1.to_str().unwrap()]);

    // 9. Genuine octopus merge of TWO signed tags + native SHA-256 -> SHA-1 live push
    // of a signed SHA-256 commit, signed SHA-256 tag, and SHA-256 mergetag merge!
    let c256_client = td.path().join("c256-client");
    git(td.path(), &home, &["clone", "-q", srv2.to_str().unwrap(), c256_client.to_str().unwrap()]);
    git(&c256_client, &home, &["config", "user.name", "Bridge Test"]);
    git(&c256_client, &home, &["config", "user.email", "bridge@example.org"]);
    git(&c256_client, &home, &["config", "gpg.format", "ssh"]);
    git(&c256_client, &home, &["config", "user.signingkey", key_pub.to_str().unwrap()]);

    let tip256 = git(&c256_client, &home, &["rev-parse", "HEAD"]);
    git(&c256_client, &home, &["checkout", "-q", "-b", "oct1", &tip256]);
    fs::write(c256_client.join("oct1.txt"), "oct1\n").unwrap();
    git(&c256_client, &home, &["add", "oct1.txt"]);
    git(&c256_client, &home, &["commit", "-q", "-S", "-m", "sha256 signed oct1"]);
    git(&c256_client, &home, &["tag", "-s", "-m", "sha256 signed tag 1", "t256_1", "HEAD"]);

    git(&c256_client, &home, &["checkout", "-q", "-b", "oct2", &tip256]);
    fs::write(c256_client.join("oct2.txt"), "oct2\n").unwrap();
    git(&c256_client, &home, &["add", "oct2.txt"]);
    git(&c256_client, &home, &["commit", "-q", "-S", "-m", "sha256 signed oct2"]);
    git(&c256_client, &home, &["tag", "-s", "-m", "sha256 signed tag 2", "t256_2", "HEAD"]);

    git(&c256_client, &home, &["checkout", "-q", "main"]);
    git(&c256_client, &home, &["merge", "-q", "--no-ff", "-m", "sha256 octopus merge of 2 signed tags", "t256_1", "t256_2"]);
    let oct_256 = git(&c256_client, &home, &["rev-parse", "HEAD"]);
    assert_eq!(git(&c256_client, &home, &["cat-file", "commit", &oct_256]).matches("\nmergetag object ").count(), 2);

    git(&c256_client, &home, &["push", "-q", "origin", "refs/heads/main", "refs/tags/t256_1", "refs/tags/t256_2"]);
    git(&srv1, &home, &["fsck", "--full", "--strict"]);
    let log1 = git_raw(&srv1, &home, &["log", "--show-signature", "-n", "3", "refs/heads/main"]);
    assert!(log1.status.success());
    let log1_s = format!("{}{}", String::from_utf8_lossy(&log1.stdout), String::from_utf8_lossy(&log1.stderr));
    assert!(!log1_s.contains("malformed mergetag"), "bridged SHA-1 repo must not report malformed mergetag:\n{log1_s}");
    bridge_ok(&home, &["verify", srv1.to_str().unwrap(), srv2.to_str().unwrap()]);
}

#[test]
fn migrate_orders_nested_mergetag_targeting_non_parent_commit() {
    // Regression for B1: commit M has NO parent edge to C, only `mergetag -> type tag T -> type commit C`.
    // Kahn's scheduler MUST order C before M so T and M translate deterministically!
    let td = TestDir::create("nested-mergetag-kahn");
    let home = td.path().join("home");
    let src = td.path().join("src.git");
    let dst = td.path().join("dst.git");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();
    git(&src, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha1"]);
    git(&dst, &home, &["init", "--bare", "-q", "-b", "main", "--object-format=sha256"]);

    let real_git = resolve_real_git().expect("resolve git");
    let empty_cfg = home.join("empty-gitconfig");
    fs::create_dir_all(&home).unwrap();
    fs::write(&empty_cfg, "").unwrap();
    let hash_in = |kind: &str, data: &[u8]| -> String {
        let mut ch = Command::new(&real_git)
            .args(["hash-object", "-w", "-t", kind, "--stdin"])
            .current_dir(&src)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(data).unwrap();
        String::from_utf8_lossy(&ch.wait_with_output().unwrap().stdout).trim().to_owned()
    };

    let blob = hash_in("blob", b"x\n");
    let tree = {
        let mut ch = Command::new(&real_git)
            .args(["mktree"])
            .current_dir(&src)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(format!("100644 blob {blob}\tx.txt\n").as_bytes()).unwrap();
        String::from_utf8_lossy(&ch.wait_with_output().unwrap().stdout).trim().to_owned()
    };
    let c_target = hash_in("commit", format!("tree {tree}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\n\ntarget commit\n").as_bytes());
    let t_inner = hash_in("tag", format!("object {c_target}\ntype commit\ntag inner\ntagger A <a@b> 1 +0000\n\ninner\n").as_bytes());
    // Commit M is an orphan root (0 parents!) whose `mergetag` embeds an outer tag targeting `t_inner` (`type tag -> c_target`).
    let m_raw = format!(
        "tree {tree}\nauthor A <a@b> 2 +0000\ncommitter A <a@b> 2 +0000\nmergetag object {t_inner}\n type tag\n tag outer\n tagger A <a@b> 2 +0000\n \n outer\n\norphan with nested mergetag\n"
    );
    let c_m = hash_in("commit", m_raw.as_bytes());
    git(&src, &home, &["update-ref", "refs/heads/side", &c_target]);
    git(&src, &home, &["update-ref", "refs/heads/main", &c_m]);

    bridge_ok(&home, &["migrate", src.to_str().unwrap(), dst.to_str().unwrap(), "--all"]);
    git(&dst, &home, &["fsck", "--full", "--strict"]);
    bridge_ok(&home, &["verify", src.to_str().unwrap(), dst.to_str().unwrap()]);
}
