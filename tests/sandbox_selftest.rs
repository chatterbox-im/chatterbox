#![forbid(unsafe_code)]

//! Verifies the startup sandbox actually denies reads outside its allow-list.
//!
//! The sandbox is process-global and irreversible, so it can't be exercised
//! inside the (multithreaded) test runner. Instead we run the real binary in a
//! hidden self-test mode (`CHATTERBOX_SANDBOX_SELFTEST`): it applies the
//! production sandbox allowing only a temp dir, then checks from inside the
//! sandbox that a sibling file in `$HOME` (outside the allow-list) is unreadable
//! while the allowed dir stays read+writable.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::process::Command;

#[test]
fn sandbox_blocks_reads_outside_allowlist() {
    let exe = env!("CARGO_BIN_EXE_chatterbox");

    // Probe data lives under $HOME — a region the sandbox denies by default —
    // with an explicitly-allowed subdir and a sibling "secret" that must remain
    // unreadable once confined.
    let home = dirs::home_dir().expect("home dir");
    let base = home.join(format!(".chatterbox-sbtest-{}", std::process::id()));
    let allow = base.join("allowed");
    let secret = base.join("secret.txt");
    std::fs::create_dir_all(&allow).expect("create allow dir");
    std::fs::write(&secret, b"TOPSECRET").expect("write secret");

    let output = Command::new(exe)
        .env("CHATTERBOX_SANDBOX_SELFTEST", "1")
        .env("CHATTERBOX_ST_ALLOW", &allow)
        .env("CHATTERBOX_ST_DENIED", &secret)
        .output()
        .expect("run sandbox self-test");

    let _ = std::fs::remove_dir_all(&base);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // If the sandbox couldn't be installed here (e.g. a Linux kernel without
    // Landlock), the binary fails open — the test is inconclusive, not failed.
    // On macOS the sandbox (Seatbelt) is always available; treat unavailability
    // as a hard failure so CI on the primary platform never silently skips.
    if stderr.contains("could not enable sandbox") || stderr.contains("not supported") {
        #[cfg(target_os = "macos")]
        panic!("sandbox must be available on macOS: {}", stderr.trim());
        #[cfg(not(target_os = "macos"))]
        {
            eprintln!(
                "SKIP: sandbox unavailable in this environment: {}",
                stderr.trim()
            );
            return;
        }
    }

    assert!(
        stdout.contains("DENIED_READ_BLOCKED=true"),
        "sandbox did NOT block a read outside its allow-list.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("ALLOWED_RW_OK=true"),
        "sandbox blocked its own allowed data dir.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        output.status.success(),
        "self-test probe exited nonzero.\nstdout: {stdout}\nstderr: {stderr}"
    );
}

/// Regression test for the `$TMPDIR` read leak: the sandbox used to grant
/// `(subpath "/private/var")` read access, which made every app's per-user
/// temp dir (`/private/var/folders/.../T/...`, i.e. `$TMPDIR`) readable from
/// inside the sandbox — defeating the private `$TMPDIR/chatterbox` scratch
/// dir. Only a sibling of that private dir must stay unreadable.
#[test]
fn sandbox_blocks_reads_of_sibling_tmpdir_files() {
    let exe = env!("CARGO_BIN_EXE_chatterbox");

    let home = dirs::home_dir().expect("home dir");
    let base = home.join(format!(".chatterbox-sbtest2-{}", std::process::id()));
    let allow = base.join("allowed");
    let secret = base.join("secret.txt");
    std::fs::create_dir_all(&allow).expect("create allow dir");
    std::fs::write(&secret, b"TOPSECRET").expect("write secret");

    // Secret #2 lives in a sibling of the sandbox's private tmp dir
    // (`$TMPDIR/chatterbox`), not inside it — the leak path under test.
    let tmpdir = std::env::temp_dir();
    let tmp_secret_dir = tmpdir.join(format!("chatterbox-sbtest2-{}", std::process::id()));
    let tmp_secret = tmp_secret_dir.join("secret.txt");
    std::fs::create_dir_all(&tmp_secret_dir).expect("create tmp secret dir");
    std::fs::write(&tmp_secret, b"TMPSECRET").expect("write tmp secret");

    let output = Command::new(exe)
        .env("CHATTERBOX_SANDBOX_SELFTEST", "1")
        .env("CHATTERBOX_ST_ALLOW", &allow)
        .env("CHATTERBOX_ST_DENIED", &secret)
        .env("CHATTERBOX_ST_DENIED2", &tmp_secret)
        .output()
        .expect("run sandbox self-test");

    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&tmp_secret_dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Same fail-open handling as the primary test above.
    if stderr.contains("could not enable sandbox") || stderr.contains("not supported") {
        #[cfg(target_os = "macos")]
        panic!("sandbox must be available on macOS: {}", stderr.trim());
        #[cfg(not(target_os = "macos"))]
        {
            eprintln!(
                "SKIP: sandbox unavailable in this environment: {}",
                stderr.trim()
            );
            return;
        }
    }

    assert!(
        stdout.contains("DENIED_READ_BLOCKED2=true"),
        "sandbox could still read a file in a sibling of the private tmp dir \
         ($TMPDIR leak via /private/var).\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("ALLOWED_RW_OK=true"),
        "sandbox blocked its own allowed data dir.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        output.status.success(),
        "self-test probe exited nonzero.\nstdout: {stdout}\nstderr: {stderr}"
    );
}
