// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #7251 — First keyless loopback boot auto-generates and prints an API key:
//! - First keyless loopback `ai-memory serve` boot creates
//!   `<key_dir>/loopback-api-key` with mode `0600` (owner-only), prints the key
//!   once, and emits a clear WARN noting `v1.1.0` flips auth-on-by-default.
//! - Second keyless loopback boot reuses the existing file without modifying it
//!   and NEVER logs or prints the key value again, while still emitting the
//!   `v1.1.0` default-flip WARN.
//! - Keyless non-loopback bind is still refused at boot and mints no key file.
//! - Explicit `api_key` in `config.toml` mints no bootstrap key file.

#![cfg(unix)]
#![allow(clippy::missing_panics_doc)]

#[path = "common/mod.rs"]
mod common;

use std::fs::File;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const LOOPBACK_KEY_FILE: &str = "loopback-api-key";
const LISTEN_SIGNAL_TLS: &str = "listening on https://";
const BOOT_BUDGET: Duration = Duration::from_secs(60);
const PROBE_INTERVAL: Duration = Duration::from_millis(50);
const EXIT_BOOTSTRAP_FATAL: i32 = 75;

fn scratch_dir() -> TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join("keyless-loopback-7251");
    std::fs::create_dir_all(&root).expect("create scratch root");
    tempfile::tempdir_in(&root).expect("tempdir in scratch root")
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn sandboxed_serve(root: &Path, host: &str, port: u16, api_key: Option<&str>) -> Command {
    let keys = root.join("keys");
    std::fs::create_dir_all(&keys).expect("mkdir keys");
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 keys");
    let xdg = root.join("home/.config");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", &xdg)
        .env("AI_MEMORY_KEY_DIR", &keys)
        .env("AI_MEMORY_AUDIT_DIR", root.join("audit"))
        .env("RUST_LOG", "info");
    common::serve_test_env(&mut cmd);
    match api_key {
        Some(key) => {
            let cfg_dir = xdg.join("ai-memory");
            std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg dir");
            std::fs::write(
                cfg_dir.join("config.toml"),
                format!("schema_version = 2\ntier = \"keyword\"\napi_key = \"{key}\"\n"),
            )
            .expect("write config.toml");
        }
        None => {
            cmd.env("AI_MEMORY_NO_CONFIG", "1");
        }
    }
    cmd.arg("--db").arg(root.join("store.db")).args([
        "serve",
        "--host",
        host,
        "--port",
        &port.to_string(),
    ]);
    cmd
}

fn run_serve_until_ready_or_exit(
    mut cmd: Command,
    log_path: &Path,
) -> (Option<ExitStatus>, String) {
    let log = File::create(log_path).expect("create log file");
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().expect("clone log")))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn ai-memory serve");
    let deadline = Instant::now() + BOOT_BUDGET;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let text = std::fs::read_to_string(log_path).unwrap_or_default();
            return (Some(status), text);
        }
        let text = std::fs::read_to_string(log_path).unwrap_or_default();
        if text.contains(LISTEN_SIGNAL_TLS) {
            let _ = child.kill();
            let _ = child.wait();
            return (None, std::fs::read_to_string(log_path).unwrap_or_default());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("serve timed out; log:\n{text}");
        }
        std::thread::sleep(PROBE_INTERVAL);
    }
}

/// #7251 RED-FIRST: first keyless loopback boot mints `0600` key file, prints
/// it once, warns about `v1.1.0` default flip; second boot keeps the exact same
/// key on disk and NEVER logs the key value again.
#[test]
fn keyless_loopback_mints_0600_key_once_and_never_relogs_7251() {
    let tmp = scratch_dir();
    let root = tmp.path();
    let key_path = root.join("keys").join(LOOPBACK_KEY_FILE);

    // Boot 1: first keyless loopback boot.
    let port1 = common::free_port();
    let (status1, log1) = run_serve_until_ready_or_exit(
        sandboxed_serve(root, "127.0.0.1", port1, None),
        &root.join("boot1.log"),
    );
    assert!(
        status1.is_none(),
        "boot 1 must start HTTPS listener; status={status1:?}\nlog:\n{log1}"
    );
    assert!(
        key_path.exists(),
        "first keyless loopback boot must mint {}; log:\n{log1}",
        key_path.display()
    );

    let meta = std::fs::symlink_metadata(&key_path).expect("stat key file");
    assert!(
        meta.file_type().is_file(),
        "key path must be a regular file"
    );
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o600,
        "key file mode must be 0600"
    );

    let minted_key = std::fs::read_to_string(&key_path)
        .expect("read minted key")
        .trim()
        .to_string();
    assert!(
        minted_key.len() >= 32,
        "minted key must carry >= 256 bits of encoded entropy, got len={}",
        minted_key.len()
    );
    assert!(
        log1.contains(&minted_key),
        "first keyless loopback boot must print the minted key once; log:\n{log1}"
    );
    assert!(
        log1.contains("NOT yet enforced in v1.0.x"),
        "first keyless loopback boot banner must clarify the key is not yet enforced in v1.0.x; log:\n{log1}"
    );
    assert!(
        log1.contains("v1.1.0") && log1.contains("copy this key into top-level"),
        "first keyless loopback boot must WARN that v1.1.0 flips auth-on-by-default with adoption guidance; log:\n{log1}"
    );

    // Boot 2: subsequent keyless loopback boot must NEVER re-log the key.
    let port2 = common::free_port();
    let (status2, log2) = run_serve_until_ready_or_exit(
        sandboxed_serve(root, "127.0.0.1", port2, None),
        &root.join("boot2.log"),
    );
    assert!(
        status2.is_none(),
        "boot 2 must start HTTPS listener; status={status2:?}\nlog:\n{log2}"
    );
    let key_after = std::fs::read_to_string(&key_path)
        .expect("read key after boot 2")
        .trim()
        .to_string();
    assert_eq!(key_after, minted_key, "second boot must not overwrite key");
    assert!(
        !log2.contains(&minted_key),
        "second boot must NEVER log or print the minted key again; log:\n{log2}"
    );
    assert!(
        log2.contains("v1.1.0"),
        "second boot must still WARN that v1.1.0 flips auth-on-by-default; log:\n{log2}"
    );
}

/// #7251: non-loopback keyless bind is still boot-refused (exit 75) and mints
/// NO key file.
#[test]
fn keyless_non_loopback_still_refused_and_mints_nothing_7251() {
    let tmp = scratch_dir();
    let root = tmp.path();
    let key_path = root.join("keys").join(LOOPBACK_KEY_FILE);

    let port = common::free_port();
    let (status, log) = run_serve_until_ready_or_exit(
        sandboxed_serve(root, "0.0.0.0", port, None),
        &root.join("nonloopback.log"),
    );
    let status = status.expect("non-loopback keyless bind must exit");
    assert_eq!(
        status.code(),
        Some(EXIT_BOOTSTRAP_FATAL),
        "expected exit {EXIT_BOOTSTRAP_FATAL}; log:\n{log}"
    );
    assert!(
        log.contains("refusing to bind to non-loopback address"),
        "expected non-loopback refusal text; log:\n{log}"
    );
    assert!(
        !key_path.exists(),
        "non-loopback refusal must NOT mint a loopback bootstrap key"
    );
}

/// #7251: explicit `api_key` configured in `config.toml` mints NO bootstrap key.
#[test]
fn explicit_api_key_mints_no_loopback_bootstrap_key_7251() {
    let tmp = scratch_dir();
    let root = tmp.path();
    let key_path = root.join("keys").join(LOOPBACK_KEY_FILE);

    let port = common::free_port();
    let (status, log) = run_serve_until_ready_or_exit(
        sandboxed_serve(
            root,
            "127.0.0.1",
            port,
            Some("explicit-operator-key-7251-0123456789abcdef"),
        ),
        &root.join("explicit.log"),
    );
    assert!(
        status.is_none(),
        "explicit api_key serve must start HTTPS listener; status={status:?}\nlog:\n{log}"
    );
    assert!(
        !key_path.exists(),
        "explicit api_key must NOT mint a loopback bootstrap key"
    );
}
