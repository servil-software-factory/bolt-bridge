//! Tests for the reproducible release pipeline helpers (`tools/stamp_install.py`,
//! `tools/blake3_ref.py`, `tools/gen-ver.py`, and `install.sh`).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn python() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

#[test]
fn stamp_install_and_blake3_ref_validate_release_tags_and_sidecars() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let td = std::env::temp_dir().join(format!("bolt-bridge-reltest-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&td);
    let x86 = td.join("x86");
    let arm = td.join("arm");
    let mac = td.join("mac");
    for d in [&x86, &arm, &mac] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Verify tools/blake3_ref.py matches official BLAKE3("") test vector.
    let b3_out = Command::new(python())
        .arg("-c")
        .arg(format!("import sys; sys.path.insert(0, {:?}); import blake3_ref; print(blake3_ref.hash(b'').hex())", root.join("tools")))
        .output()
        .unwrap();
    assert!(b3_out.status.success(), "blake3_ref failed: {}", String::from_utf8_lossy(&b3_out.stderr));
    assert_eq!(String::from_utf8_lossy(&b3_out.stdout).trim(), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");

    // 2. Write valid SHA-256 and BLAKE3 sidecars for all three targets.
    let d_sha = "a".repeat(64);
    let d_b3 = "b".repeat(64);
    for (dir, target) in [(&x86, "x86_64-unknown-linux-gnu"), (&arm, "aarch64-unknown-linux-gnu"), (&mac, "aarch64-apple-darwin")] {
        fs::write(dir.join(format!("bolt-bridge-{target}.sha256")), format!("{d_sha}  bolt-bridge-{target}\n")).unwrap();
        fs::write(dir.join(format!("bolt-bridge-{target}.b3")), format!("{d_b3}  bolt-bridge-{target}\n")).unwrap();
    }

    let valid_tag = "v0.3.0+b3-4m2mcjkcrk169vkjkcy2m3n0fx6n8pj6xvy2bvhwjtmz6b4q33v0";
    let stamped = td.join("install.stamped.sh");
    let ok = Command::new(python())
        .arg(root.join("tools/stamp_install.py"))
        .args([
            valid_tag,
            root.join("install.sh").to_str().unwrap(),
            stamped.to_str().unwrap(),
            x86.to_str().unwrap(),
            arm.to_str().unwrap(),
            mac.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ok.status.success(), "stamp_install.py failed on valid inputs: {}", String::from_utf8_lossy(&ok.stderr));
    let stamped_text = fs::read_to_string(&stamped).unwrap();
    assert!(stamped_text.contains(&format!("TAG='{valid_tag}'")));
    assert!(stamped_text.contains(&format!("SHA256_X86_64_LINUX='{d_sha}'")));
    assert!(stamped_text.contains(&format!("B3_AARCH64_DARWIN='{d_b3}'")));

    // 2b. Verify stamp_install.py also accepts CRLF-checked-out install.sh (Windows autocrlf).
    let crlf_src = td.join("install.crlf.sh");
    let crlf_out = td.join("install.crlf.out.sh");
    let raw_lf = fs::read_to_string(root.join("install.sh")).unwrap().replace("\r\n", "\n");
    fs::write(&crlf_src, raw_lf.replace('\n', "\r\n")).unwrap();
    let ok_crlf = Command::new(python())
        .arg(root.join("tools/stamp_install.py"))
        .args([valid_tag, crlf_src.to_str().unwrap(), crlf_out.to_str().unwrap(), x86.to_str().unwrap(), arm.to_str().unwrap(), mac.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok_crlf.status.success(), "stamp_install.py must handle CRLF input: {}", String::from_utf8_lossy(&ok_crlf.stderr));

    // 3. Reject invalid release tag grammar.
    let bad_tag = Command::new(python())
        .arg(root.join("tools/stamp_install.py"))
        .args([
            "v0.3.0+badtag",
            root.join("install.sh").to_str().unwrap(),
            stamped.to_str().unwrap(),
            x86.to_str().unwrap(),
            arm.to_str().unwrap(),
            mac.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_tag.status.success(), "stamp_install.py must reject invalid tag grammar");

    // 4. Reject malformed sidecar digest.
    fs::write(x86.join("bolt-bridge-x86_64-unknown-linux-gnu.sha256"), "not-a-hash  bolt-bridge-x86_64-unknown-linux-gnu\n").unwrap();
    let bad_sidecar = Command::new(python())
        .arg(root.join("tools/stamp_install.py"))
        .args([
            valid_tag,
            root.join("install.sh").to_str().unwrap(),
            stamped.to_str().unwrap(),
            x86.to_str().unwrap(),
            arm.to_str().unwrap(),
            mac.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_sidecar.status.success(), "stamp_install.py must reject malformed sidecar");

    // 5. On POSIX, running unstamped source install.sh must fail closed with guidance.
    #[cfg(unix)]
    {
        let unstamped = Command::new("sh").arg(root.join("install.sh")).output().unwrap();
        assert!(!unstamped.status.success(), "unstamped source install.sh must refuse to run");
        assert!(String::from_utf8_lossy(&unstamped.stderr).contains("source copy of install.sh"));
    }

    // 6. Verify release script uses GNU+BSD-compatible mktemp XXXXXX template.
    let rel_sh = fs::read_to_string(root.join("tools/bolt-bridge-release.sh")).unwrap();
    assert!(rel_sh.contains(".tmp.XXXXXX"), "bolt-bridge-release.sh mktemp template must end in XXXXXX");

    let _ = fs::remove_dir_all(&td);
}
