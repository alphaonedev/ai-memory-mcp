// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10421 — tests must NEVER read or write the operator's real witness
//! key directory (`<config>/ai-memory/witness-keys/head-anchor.log` or
//! `restore-sanctions.log`) when `AI_MEMORY_WITNESS_KEY_DIR` is unset.
//!
//! Serves GA Standard 1 (no data destruction) and GA Standard 2
//! (self-protection: live rollback detection depends on the real host
//! `head-anchor.log` staying uncontaminated by test runs).

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use std::path::{Path, PathBuf};
use std::process::Command;

use ai_memory::governance::audit::{
    HEAD_ANCHOR_LOG_FILENAME, RESTORE_SANCTION_LOG_FILENAME, WITNESS_KEY_DIR_ENV,
    WITNESS_KEY_LABEL, WITNESS_PUBKEY_ENV, append_restore_sanction, witness_key_dir,
};
use ai_memory::identity::test_key_dir::{TEST_KEY_GUARD_ENV, TEST_WITNESS_GUARD_ENV};
use ai_memory::signed_events::{
    SignedEvent, append_signed_event, payload_hash, try_force_emit_audit_head_witness,
};

const PROBE_SQLITE_ENV: &str = "AI_MEMORY_TEST_WITNESS_SQLITE_PROBE_10421";
const PROBE_EMPTY_ENV: &str = "AI_MEMORY_TEST_WITNESS_EMPTY_PROBE_10421";
const PROBE_COMMON_CHILD_ENV: &str = "AI_MEMORY_TEST_WITNESS_COMMON_CHILD_PROBE_10421";
#[cfg(feature = "sal-postgres")]
const PROBE_PG_ENV: &str = "AI_MEMORY_TEST_WITNESS_PG_PROBE_10421";
const SCRATCH_HOME_ENV: &str = "AI_MEMORY_TEST_WITNESS_SCRATCH_HOME_10421";
const SCRATCH_WORK_ENV: &str = "AI_MEMORY_TEST_WITNESS_SCRATCH_WORK_10421";

fn scratch_dir(label: &str) -> tempfile::TempDir {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join("witness-iso-10421");
    key_dir_sandbox::mkdir_0700(&root);
    let dir = tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(&root)
        .expect("create scratch dir under .local-runs");
    key_dir_sandbox::mkdir_0700(dir.path());
    dir
}

/// Both platform default witness-keys locations under a given `home`:
/// Linux (`$XDG_CONFIG_HOME/ai-memory/witness-keys`) and macOS
/// (`$HOME/Library/Application Support/ai-memory/witness-keys`).
fn default_witness_dirs(home: &Path) -> [PathBuf; 2] {
    [
        home.join(".config").join("ai-memory").join("witness-keys"),
        home.join("Library")
            .join("Application Support")
            .join("ai-memory")
            .join("witness-keys"),
    ]
}

/// Plant a valid enrolled witness keypair in both Linux and macOS default
/// config directories under `home` so any unsandboxed fallback will load it
/// and write `head-anchor.log` into `home`. Returns `(dirs, pubkey_bytes)`.
fn plant_decoy_witness_keys(home: &Path) -> ([PathBuf; 2], [u8; 32]) {
    let dirs = default_witness_dirs(home);
    let kp = ai_memory::identity::keypair::generate(WITNESS_KEY_LABEL).expect("generate witness");
    let pubkey_bytes = kp.public.to_bytes();
    for dir in &dirs {
        key_dir_sandbox::mkdir_0700(dir);
        ai_memory::identity::keypair::save(&kp, dir).expect("save decoy witness key");
    }
    (dirs, pubkey_bytes)
}

fn sample_event(tag: &str) -> SignedEvent {
    SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: "alice-10421".to_string(),
        event_type: "memory_link.created".to_string(),
        payload_hash: payload_hash(tag.as_bytes()),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..SignedEvent::default()
    }
}

#[test]
fn sqlite_audit_probe_10421() {
    if std::env::var_os(PROBE_SQLITE_ENV).is_none() {
        return;
    }
    let work = PathBuf::from(std::env::var_os(SCRATCH_WORK_ENV).expect("work dir"));
    let db_path = work.join("audit.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite db");
    append_signed_event(&conn, &sample_event("sqlite-10421")).expect("append signed event");
    try_force_emit_audit_head_witness(&conn).expect("force emit audit head witness");
    append_restore_sanction(r#"{"probe":"sqlite-10421"}"#).expect("append restore sanction");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn sqlite_audit_path_never_writes_home_witness_log_when_env_unset_10421() {
    let home = scratch_dir("sqlite-decoy-home");
    let work = scratch_dir("sqlite-work");
    let (decoy_dirs, _) = plant_decoy_witness_keys(home.path());

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "witness_key_dir_isolation_10421::sqlite_audit_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_SQLITE_ENV, "1")
        .env(SCRATCH_WORK_ENV, work.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(WITNESS_PUBKEY_ENV)
        .env_remove(TEST_KEY_GUARD_ENV)
        .output()
        .expect("spawn sqlite probe");

    assert!(
        out.status.success(),
        "sqlite probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for dir in &decoy_dirs {
        assert!(
            !dir.join(HEAD_ANCHOR_LOG_FILENAME).exists(),
            "#10421 test wrote head-anchor.log into HOME witness dir: {}",
            dir.display()
        );
        assert!(
            !dir.join(RESTORE_SANCTION_LOG_FILENAME).exists(),
            "#10421 test wrote restore-sanctions.log into HOME witness dir: {}",
            dir.display()
        );
    }
}

#[test]
fn empty_home_probe_10421() {
    if std::env::var_os(PROBE_EMPTY_ENV).is_none() {
        return;
    }
    let home = PathBuf::from(std::env::var_os(SCRATCH_HOME_ENV).expect("home dir"));
    let work = PathBuf::from(std::env::var_os(SCRATCH_WORK_ENV).expect("work dir"));
    let canonical_home = home.canonicalize().unwrap_or_else(|_| home.clone());

    let resolved = witness_key_dir().expect("resolve witness_key_dir");
    assert!(
        !resolved.starts_with(&home) && !resolved.starts_with(&canonical_home),
        "#10421 witness_key_dir() resolved under scratch HOME: {}",
        resolved.display()
    );

    let db_path = work.join("empty-home.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite db");
    append_signed_event(&conn, &sample_event("empty-home-10421")).expect("append signed event");
    append_restore_sanction(r#"{"probe":"empty-home-10421"}"#).expect("append restore sanction");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn empty_home_stays_completely_absent_when_env_unset_10421() {
    let home = scratch_dir("empty-home");
    let work = scratch_dir("empty-work");

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "witness_key_dir_isolation_10421::empty_home_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_EMPTY_ENV, "1")
        .env(SCRATCH_HOME_ENV, home.path())
        .env(SCRATCH_WORK_ENV, work.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(WITNESS_PUBKEY_ENV)
        .env_remove(TEST_KEY_GUARD_ENV)
        .output()
        .expect("spawn empty-home probe");

    assert!(
        out.status.success(),
        "empty-home probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for dir in default_witness_dirs(home.path()) {
        assert!(
            !dir.exists(),
            "#10421 witness-keys dir must stay absent under empty HOME: {}",
            dir.display()
        );
    }
    assert_eq!(
        std::fs::read_dir(home.path())
            .expect("read scratch home")
            .count(),
        0,
        "#10421 scratch HOME must stay completely empty"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn common_fixture_child_probe_10421() {
    if std::env::var_os(PROBE_COMMON_CHILD_ENV).is_none() {
        return;
    }
    let work = PathBuf::from(std::env::var_os(SCRATCH_WORK_ENV).expect("work dir"));
    // Exercise the shared `tests/common` fixture entry points.
    let _in_mem = common::fresh_conn();
    let db_path = work.join("child.db");
    let conn = ai_memory::db::open(&db_path).expect("open child db");
    append_signed_event(&conn, &sample_event("common-child-10421")).expect("append signed event");
    drop(conn);

    // Spawn the real `ai-memory` binary through `common::serve_test_env` so
    // `src/main.rs::main()` executes.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env("AI_MEMORY_NO_CONFIG", "1")
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"]);
    common::serve_test_env(&mut cmd);
    let out = cmd.output().expect("spawn ai-memory audit re-anchor");
    assert!(
        out.status.success(),
        "child re-anchor failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("parse re-anchor json");
    assert_eq!(
        json["status"], "skipped",
        "spawned child must see empty isolated witness sandbox, not HOME decoy: {json}"
    );
    assert_eq!(
        json["reason"], "witness_custody_absent",
        "spawned child must report witness_custody_absent: {json}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn common_fixture_and_serve_child_never_write_home_witness_log_10421() {
    let home = scratch_dir("common-child-home");
    let work = scratch_dir("common-child-work");
    let (decoy_dirs, _) = plant_decoy_witness_keys(home.path());

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "witness_key_dir_isolation_10421::common_fixture_child_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_COMMON_CHILD_ENV, "1")
        .env(SCRATCH_WORK_ENV, work.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(WITNESS_PUBKEY_ENV)
        .env_remove(TEST_KEY_GUARD_ENV)
        .output()
        .expect("spawn common-child probe");

    assert!(
        out.status.success(),
        "common-child probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for dir in &decoy_dirs {
        assert!(
            !dir.join(HEAD_ANCHOR_LOG_FILENAME).exists(),
            "#10421 spawned child wrote head-anchor.log into HOME witness dir: {}",
            dir.display()
        );
    }
}

/// #3516 / #10421 Leg 1: an UNMARKED operator `ai-memory` binary (`env_clear()`,
/// no `TEST_KEY_GUARD_ENV`, no `AI_MEMORY_WITNESS_KEY_DIR`) MUST preserve
/// unchanged production behavior and resolve `<config>/ai-memory/witness-keys/`
/// under its own `HOME` / `XDG_CONFIG_HOME` even when built with `cargo test`'s
/// unified `test-support` feature.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn unmarked_operator_binary_still_resolves_home_witness_dir_10421() {
    let home = scratch_dir("operator-plain-home");
    let work = scratch_dir("operator-plain-work");
    let (_decoy_dirs, decoy_pubkey) = plant_decoy_witness_keys(home.path());

    let db_path = work.path().join("operator.db");
    let conn = ai_memory::db::open(&db_path).expect("open operator db");
    append_signed_event(&conn, &sample_event("operator-plain-10421")).expect("append event");
    drop(conn);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"]);
    let out = cmd.output().expect("spawn unmarked operator ai-memory");
    assert!(
        out.status.success(),
        "unmarked operator binary failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("parse operator re-anchor json");
    assert_eq!(
        json["status"], "ok",
        "#3516/#10421 unmarked operator binary must still anchor using its HOME witness key: {json}"
    );
    assert_eq!(
        json["verified"], true,
        "#3516/#10421 unmarked operator binary re-anchor must verify: {json}"
    );
    assert_eq!(json["readback"], "pass", "{json}");
    let cp_id = json["checkpoint_id"]
        .as_str()
        .expect("re-anchor JSON must return checkpoint_id");
    let conn = ai_memory::db::open(&db_path).expect("reopen operator db");
    let resolver_pubkey: Vec<u8> = conn
        .query_row(
            "SELECT resolver_pubkey FROM checkpoints WHERE id = ?1",
            [cp_id],
            |row| row.get(0),
        )
        .expect("read persisted re-anchor checkpoint");
    assert_eq!(
        resolver_pubkey.as_slice(),
        decoy_pubkey.as_slice(),
        "#3516/#10421 unmarked operator binary must sign with the exact HOME witness key"
    );
}

/// #3516 / #10421 Leg 2: the SAME `env_clear()` child binary WITH
/// `TEST_KEY_GUARD_ENV=1` must isolate its witness dir off HOME even when
/// `AI_MEMORY_WITNESS_KEY_DIR` is unset.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn marked_test_child_binary_isolates_witness_dir_even_without_env_10421() {
    let home = scratch_dir("operator-marked-home");
    let work = scratch_dir("operator-marked-work");
    let (decoy_dirs, _) = plant_decoy_witness_keys(home.path());

    let db_path = work.path().join("marked.db");
    let conn = ai_memory::db::open(&db_path).expect("open marked db");
    append_signed_event(&conn, &sample_event("operator-marked-10421")).expect("append event");
    drop(conn);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(TEST_KEY_GUARD_ENV, "1")
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"]);
    let out = cmd.output().expect("spawn marked child ai-memory");
    assert!(
        out.status.success(),
        "marked child binary failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("parse marked re-anchor json");
    assert_eq!(
        json["status"], "skipped",
        "marked test child must see isolated empty witness sandbox, not HOME decoy: {json}"
    );
    assert_eq!(json["reason"], "witness_custody_absent", "{json}");
    for dir in &decoy_dirs {
        assert!(
            !dir.join(HEAD_ANCHOR_LOG_FILENAME).exists(),
            "marked test child must never write head-anchor.log into HOME: {}",
            dir.display()
        );
    }
}

const PROBE_OVERRIDE_ENV: &str = "AI_MEMORY_TEST_WITNESS_OVERRIDE_PROBE_10421";
const PROBE_OVERRIDE_EXPECT_ENV: &str = "AI_MEMORY_TEST_WITNESS_OVERRIDE_EXPECT_10421";

#[test]
fn explicit_override_probe_10421() {
    if std::env::var_os(PROBE_OVERRIDE_ENV).is_none() {
        return;
    }
    let expected = PathBuf::from(std::env::var_os(PROBE_OVERRIDE_EXPECT_ENV).expect("expect path"));
    let _ = common::ensure_witness_key_dir_isolated();
    let resolved = witness_key_dir().expect("resolve explicit witness_key_dir");
    assert_eq!(
        resolved, expected,
        "explicit AI_MEMORY_WITNESS_KEY_DIR override must remain authoritative"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn explicit_witness_key_dir_override_is_still_honoured_in_tests_10421() {
    let custom = scratch_dir("explicit-override");
    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "witness_key_dir_isolation_10421::explicit_override_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_OVERRIDE_ENV, "1")
        .env(PROBE_OVERRIDE_EXPECT_ENV, custom.path())
        .env(WITNESS_KEY_DIR_ENV, custom.path())
        .output()
        .expect("spawn explicit override probe");
    assert!(
        out.status.success(),
        "explicit override probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// #10421 — a spawned `ai-memory` child carrying `TEST_WITNESS_GUARD_ENV=1`
/// (the dedicated witness/role isolation marker used by binary-spawning
/// integration tests that do not redirect `HOME` or arm `#3355`) must isolate
/// its witness dir off HOME even without `AI_MEMORY_WITNESS_KEY_DIR` or
/// `TEST_KEY_GUARD_ENV`.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn witness_guard_env_isolates_spawned_child_without_key_guard_10421() {
    let home = scratch_dir("witness-guard-home");
    let work = scratch_dir("witness-guard-work");
    let (decoy_dirs, _) = plant_decoy_witness_keys(home.path());

    let db_path = work.path().join("witness-guard.db");
    let conn = ai_memory::db::open(&db_path).expect("open witness-guard db");
    append_signed_event(&conn, &sample_event("witness-guard-10421")).expect("append event");
    drop(conn);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(TEST_WITNESS_GUARD_ENV, "1")
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(WITNESS_PUBKEY_ENV)
        .env_remove(TEST_KEY_GUARD_ENV)
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"]);
    let out = cmd.output().expect("spawn witness-guarded ai-memory");
    assert!(
        out.status.success(),
        "witness-guarded child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("parse witness-guard re-anchor json");
    assert_eq!(
        json["status"], "skipped",
        "TEST_WITNESS_GUARD_ENV=1 child must isolate witness dir off HOME: {json}"
    );
    assert_eq!(json["reason"], "witness_custody_absent", "{json}");
    for dir in &decoy_dirs {
        assert!(
            !dir.join(HEAD_ANCHOR_LOG_FILENAME).exists(),
            "TEST_WITNESS_GUARD_ENV=1 child must never write head-anchor.log into HOME: {}",
            dir.display()
        );
    }
}

const PROBE_AMBIENT_DEFAULT_ENV: &str = "AI_MEMORY_TEST_WITNESS_AMBIENT_DEFAULT_PROBE_10421";

#[test]
fn ambient_host_default_probe_10421() {
    if std::env::var_os(PROBE_AMBIENT_DEFAULT_ENV).is_none() {
        return;
    }
    let _ = witness_key_dir();
}

/// #10421 (Security P2-02): even if an ambient shell sets
/// `AI_MEMORY_WITNESS_KEY_DIR` to the live host default custody directory
/// (`<config>/ai-memory/witness-keys`), an isolated test process must refuse
/// it rather than reading or writing the host's live witness log.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn ambient_host_default_witness_dir_override_is_refused_10421() {
    let home = scratch_dir("ambient-default-home");
    let platform_default = if cfg!(target_os = "macos") {
        home.path()
            .join("Library")
            .join("Application Support")
            .join("ai-memory")
            .join("witness-keys")
    } else {
        home.path()
            .join(".config")
            .join("ai-memory")
            .join("witness-keys")
    };
    key_dir_sandbox::mkdir_0700(&platform_default);

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "witness_key_dir_isolation_10421::ambient_host_default_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_AMBIENT_DEFAULT_ENV, "1")
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env(WITNESS_KEY_DIR_ENV, &platform_default)
        .output()
        .expect("spawn ambient host-default probe");
    assert!(
        !out.status.success(),
        "test process must refuse ambient AI_MEMORY_WITNESS_KEY_DIR pointing at host default"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("#10421 test custody directory")
            && stderr.contains("resolves to live host default"),
        "expected #10421 live-host-default refusal message, got:\n{stderr}"
    );
}

const PROBE_SERVE_OVERRIDE_ENV: &str = "AI_MEMORY_TEST_WITNESS_SERVE_OVERRIDE_10421";

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn serve_test_env_override_probe_10421() {
    if std::env::var_os(PROBE_SERVE_OVERRIDE_ENV).is_none() {
        return;
    }
    let work = PathBuf::from(std::env::var_os(SCRATCH_WORK_ENV).expect("work dir"));
    let db_path = work.join("serve-override.db");
    let conn = ai_memory::db::open(&db_path).expect("open serve override db");
    append_signed_event(&conn, &sample_event("serve-override-10421")).expect("append event");
    drop(conn);

    // Leg A: parent env override is preserved by `serve_test_env`.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env("AI_MEMORY_NO_CONFIG", "1")
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"]);
    common::serve_test_env(&mut cmd);
    let out = cmd.output().expect("spawn serve_test_env override child");
    assert!(
        out.status.success(),
        "serve_test_env override child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("parse json");
    assert_eq!(
        json["status"], "ok",
        "serve_test_env must preserve explicit AI_MEMORY_WITNESS_KEY_DIR override: {json}"
    );
    assert_eq!(json["verified"], true, "{json}");

    // Leg B: pre-configured `cmd.env(WITNESS_KEY_DIR_ENV, ...)` and role key
    // dir env BEFORE `serve_test_env(&mut cmd)` use DISTINCT paths from the
    // parent env and MUST NOT be overwritten by `serve_test_env`.
    let parent_explicit = PathBuf::from(std::env::var_os(WITNESS_KEY_DIR_ENV).expect("explicit"));
    let pre_cmd_witness = work.join("pre-cmd-distinct-witness");
    let pre_cmd_recorder = work.join("pre-cmd-distinct-recorder");
    assert_ne!(
        pre_cmd_witness, parent_explicit,
        "Leg B must use a distinct path from parent env to avoid a tautological check"
    );
    let mut pre_cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    pre_cmd
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(WITNESS_KEY_DIR_ENV, &pre_cmd_witness)
        .env(
            ai_memory::governance::audit::RECORDER_KEY_DIR_ENV,
            &pre_cmd_recorder,
        )
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"]);
    common::serve_test_env(&mut pre_cmd);
    let witness_preserved = pre_cmd
        .get_envs()
        .any(|(k, v)| k == WITNESS_KEY_DIR_ENV && v == Some(pre_cmd_witness.as_os_str()));
    assert!(
        witness_preserved,
        "serve_test_env must preserve distinct pre-configured cmd.env(AI_MEMORY_WITNESS_KEY_DIR, ...)"
    );
    let recorder_preserved = pre_cmd.get_envs().any(|(k, v)| {
        k == ai_memory::governance::audit::RECORDER_KEY_DIR_ENV
            && v == Some(pre_cmd_recorder.as_os_str())
    });
    assert!(
        recorder_preserved,
        "serve_test_env must preserve distinct pre-configured cmd.env(AI_MEMORY_RECORDER_KEY_DIR, ...)"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn serve_test_env_preserves_explicit_witness_override_10421() {
    let explicit_dir = scratch_dir("serve-explicit-witness");
    let work = scratch_dir("serve-explicit-work");
    let kp = ai_memory::identity::keypair::generate(WITNESS_KEY_LABEL).expect("gen witness");
    ai_memory::identity::keypair::save(&kp, explicit_dir.path()).expect("save witness");

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "witness_key_dir_isolation_10421::serve_test_env_override_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_SERVE_OVERRIDE_ENV, "1")
        .env(SCRATCH_WORK_ENV, work.path())
        .env(WITNESS_KEY_DIR_ENV, explicit_dir.path())
        .output()
        .expect("spawn serve_test_env override probe");
    assert!(
        out.status.success(),
        "serve_test_env override probe failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const PROBE_SERVE_HOST_DEFAULT_ENV: &str = "AI_MEMORY_TEST_WITNESS_SERVE_HOST_DEFAULT_10421";

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn serve_host_default_refusal_probe_10421() {
    let Some(mode) = std::env::var_os(PROBE_SERVE_HOST_DEFAULT_ENV) else {
        return;
    };
    match mode.to_string_lossy().as_ref() {
        "install_witness" => {
            let _ = ai_memory::identity::test_key_dir::install_witness_sandbox();
        }
        "serve_ambient_witness" | "serve_ambient_recorder" => {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
            common::serve_test_env(&mut cmd);
        }
        "serve_precmd_witness" => {
            let target = PathBuf::from(std::env::var_os(SCRATCH_WORK_ENV).expect("target"));
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
            cmd.env("HOME", "/nonexistent-scratch-home")
                .env(WITNESS_KEY_DIR_ENV, target);
            common::serve_test_env(&mut cmd);
        }
        "serve_precmd_recorder" => {
            let target = PathBuf::from(std::env::var_os(SCRATCH_WORK_ENV).expect("target"));
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
            cmd.env("HOME", "/nonexistent-scratch-home")
                .env(ai_memory::governance::audit::RECORDER_KEY_DIR_ENV, target);
            common::serve_test_env(&mut cmd);
        }
        other => panic!("unexpected probe mode {other}"),
    }
}

/// #10421 (P4-02): `install_witness_sandbox()` and `serve_test_env()` must
/// refuse ambient AND pre-configured `cmd.env(...)` host-default overrides for
/// both `AI_MEMORY_WITNESS_KEY_DIR` and governance role dirs (`RECORDER`).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "re-runs this test binary as a child process (child env isolation: #10183)"
)]
fn serve_test_env_and_install_sandbox_refuse_host_default_overrides_10421() {
    type RefusalCase<'a> = (&'a str, Option<(&'a str, &'a Path)>, Option<&'a Path>);
    let home = scratch_dir("serve-host-default-home");
    let platform_dir = |subdir: &str| {
        if cfg!(target_os = "macos") {
            home.path()
                .join("Library")
                .join("Application Support")
                .join("ai-memory")
                .join(subdir)
        } else {
            home.path().join(".config").join("ai-memory").join(subdir)
        }
    };
    let host_witness = platform_dir("witness-keys");
    let host_recorder = platform_dir("recorder-keys");
    key_dir_sandbox::mkdir_0700(&host_witness);
    key_dir_sandbox::mkdir_0700(&host_recorder);

    let cases: [RefusalCase<'_>; 5] = [
        (
            "install_witness",
            Some((WITNESS_KEY_DIR_ENV, &host_witness)),
            None,
        ),
        (
            "serve_ambient_witness",
            Some((WITNESS_KEY_DIR_ENV, &host_witness)),
            None,
        ),
        (
            "serve_ambient_recorder",
            Some((
                ai_memory::governance::audit::RECORDER_KEY_DIR_ENV,
                &host_recorder,
            )),
            None,
        ),
        ("serve_precmd_witness", None, Some(&host_witness)),
        ("serve_precmd_recorder", None, Some(&host_recorder)),
    ];

    for (mode, ambient, pre_target) in cases {
        let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
        cmd.args([
            "--exact",
            "witness_key_dir_isolation_10421::serve_host_default_refusal_probe_10421",
            "--nocapture",
        ])
        .env(PROBE_SERVE_HOST_DEFAULT_ENV, mode)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(ai_memory::governance::audit::RECORDER_KEY_DIR_ENV)
        .env_remove(ai_memory::governance::audit::JUDGE_KEY_DIR_ENV)
        .env_remove(ai_memory::governance::audit::STOPPER_KEY_DIR_ENV);
        if let Some((var, val)) = ambient {
            cmd.env(var, val);
        }
        if let Some(target) = pre_target {
            cmd.env(SCRATCH_WORK_ENV, target);
        }
        let out = cmd
            .output()
            .expect("spawn serve host-default refusal probe");
        assert!(
            !out.status.success(),
            "mode `{mode}` must refuse live host-default custody dir"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("#10421 test custody directory")
                && stderr.contains("resolves to live host default"),
            "mode `{mode}` missing #10421 refusal diagnostic:\n{stderr}"
        );
    }
}

/// #10421 (P4-01): a non-`env_clear()` child that rewrites `HOME` and
/// `XDG_CONFIG_HOME` while stripping the 4 custody env vars + setting
/// `TEST_WITNESS_GUARD_ENV=1` must NOT inherit an ambient host witness dir.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn home_rewriting_child_strips_inherited_host_witness_env_10421() {
    let host_home = scratch_dir("p4-host-home");
    let child_home = scratch_dir("p4-child-home");
    let work = scratch_dir("p4-work");
    let decoy_witness = if cfg!(target_os = "macos") {
        host_home
            .path()
            .join("Library")
            .join("Application Support")
            .join("ai-memory")
            .join("witness-keys")
    } else {
        host_home
            .path()
            .join(".config")
            .join("ai-memory")
            .join("witness-keys")
    };
    key_dir_sandbox::mkdir_0700(&decoy_witness);
    let decoy_kp = ai_memory::identity::keypair::generate(WITNESS_KEY_LABEL).expect("decoy key");
    ai_memory::identity::keypair::save(&decoy_kp, &decoy_witness).expect("save decoy key");

    let db_path = work.path().join("p4-strip.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");
    append_signed_event(&conn, &sample_event("p4-strip-10421")).expect("append event");
    drop(conn);

    // Seed ambient host witness env on a parent-like Command, then apply the
    // exact non-env_clear() HOME-rewriting isolation pattern: strip all 4
    // custody env vars + bind TEST_WITNESS_GUARD_ENV=1.
    let out = Command::new(env!("CARGO_BIN_EXE_ai-memory"))
        .env(WITNESS_KEY_DIR_ENV, &decoy_witness)
        .env("HOME", child_home.path())
        .env("XDG_CONFIG_HOME", child_home.path().join(".config"))
        .env("AI_MEMORY_NO_CONFIG", "1")
        .env(
            ai_memory::identity::test_key_dir::TEST_WITNESS_GUARD_ENV,
            "1",
        )
        .env_remove(WITNESS_KEY_DIR_ENV)
        .env_remove(ai_memory::governance::audit::RECORDER_KEY_DIR_ENV)
        .env_remove(ai_memory::governance::audit::JUDGE_KEY_DIR_ENV)
        .env_remove(ai_memory::governance::audit::STOPPER_KEY_DIR_ENV)
        .arg("--db")
        .arg(&db_path)
        .args(["audit", "re-anchor", "--json"])
        .output()
        .expect("spawn child");
    assert!(
        out.status.success(),
        "stripped child audit re-anchor should exit 0 with skipped status:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim())
        .expect("parse re-anchor json");
    assert_eq!(
        json["status"], "skipped",
        "stripped child must skip instead of loading inherited decoy witness key: {json}"
    );
    assert_eq!(
        json["reason"], "witness_custody_absent",
        "expected witness_custody_absent when custody env vars are stripped: {json}"
    );
    assert!(
        !decoy_witness.join("head-anchor.log").exists(),
        "decoy host witness dir must never receive head-anchor.log"
    );
}

#[cfg(unix)]
#[test]
fn witness_sandbox_dir_has_mode_0700_10421() {
    use std::os::unix::fs::PermissionsExt as _;
    let witness_dir = ai_memory::identity::test_key_dir::witness_sandbox_for_test_process()
        .expect("integration test binary must have active witness sandbox");
    let parent = witness_dir.parent().expect("sandbox root");
    let root_mode = std::fs::metadata(parent)
        .expect("stat root")
        .permissions()
        .mode()
        & 0o777;
    let sub_mode = std::fs::metadata(&witness_dir)
        .expect("stat witness-keys")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(root_mode, 0o700, "witness sandbox root must be 0700");
    assert_eq!(sub_mode, 0o700, "witness-keys subdir must be 0700");
}

/// Whole-tree allowlist source ratchet (#10421 Invariant 5):
///
/// 1. `crates/ai-memory-security/src/governance/audit.rs::witness_key_dir` and `role_key_dir` must route
///    test processes through `witness_sandbox_for_test_process` /
///    `role_sandbox_for_test_process` BEFORE `dirs::config_dir`;
///    `src/main.rs::main` must call `mark_cli_binary()`; and
///    `crates/ai-memory-security/src/identity/test_key_dir.rs::witness_isolation_active` must cover all
///    four test-process arms (`cfg!(test)`, `armed()`, `!is_cli_binary()`,
///    `witness_guard_inherited()`).
/// 2. Every DB-opening or `CARGO_BIN_EXE_ai-memory`-spawning function under
///    `tests/common/` must isolate `AI_MEMORY_WITNESS_KEY_DIR` (or be listed
///    in `COMMON_EXEMPT` — currently empty).
/// 3. Across the whole tree (`src/`, `tests/`, `examples/`, `benches/`), every
///    function that spawns the binary (`CARGO_BIN_EXE_ai-memory`, `cargo_bin(`,
///    `cargo_bin_cmd!(`) — both `env_clear()` and non-`env_clear()` — must
///    isolate the child's witness directory via `AI_MEMORY_WITNESS_KEY_DIR`,
///    `TEST_WITNESS_GUARD_ENV`, `TEST_KEY_GUARD_ENV`, `serve_test_env(`, or
///    `HOME` redirection (requiring `XDG_CONFIG_HOME` on non-`env_clear()`
///    `HOME` spawns AND stripping/overriding all four custody env vars on any
///    non-`env_clear()` spawn that rewrites `HOME` or `XDG_CONFIG_HOME` so
///    ambient host overrides cannot bypass `assert_witness_dir_not_host_default`).
///
/// Proven red across syntactic mutant forms (deleted call, `//` comment,
/// `/* ... */` block comment, `"..."`, `br#"..."#`, `cr#"..."#`, reordered
/// after `config_dir`, `[T; N]` signature, `'\''`/`b'\''` char escapes,
/// non-ASCII UTF-8 strings, `.env_remove("HOME")` spoof, `HOME`-only
/// non-`env_clear()` without `XDG_CONFIG_HOME`, `HOME`/`XDG_CONFIG_HOME`
/// non-`env_clear()` without stripping all 4 custody env vars, forwarder
/// missing `env_clear()`, `cargo_bin_cmd!(`, cross-directory spawns, and
/// live-tree in-memory deletions).
mod source_ratchet_10421 {
    use std::fs;
    use std::path::{Path, PathBuf};

    const SELF_FILE: &str = "tests/it_pg_residual/witness_key_dir_isolation_10421.rs";
    const COMMON_EXEMPT: &[(&str, &str)] = &[];
    const TREE_EXEMPT: &[(&str, &str)] = &[
        (
            SELF_FILE,
            "this ratchet binary itself quotes synthetic unisolated spawn fixtures",
        ),
        (
            "tests/it_sqlite_http_cli/serve_spawn_boot_wait_4166.rs",
            "source-text guard whose own tests quote synthetic CARGO_BIN_EXE_ai-memory fixtures and never spawn a binary",
        ),
    ];
    /// Checkable env-forwarding helpers that call `env_clear()` and apply a
    /// caller-supplied `ChildEnv` list whose builder functions in the same file
    /// MUST set `("HOME", ...)`. Re-verified on every run; stale or weakened
    /// builders fail the ratchet.
    const ENV_CLEAR_FORWARDERS: &[(&str, &str, &[&str])] = &[(
        "tests/it_pg_pool_protocol/wake_hub_readonly_modes_9562.rs",
        "apply_env",
        &["hub_env", "sink_env"],
    )];

    /// Byte-offset-preserving Rust lexer producing `(code_no_str, code_with_str)`.
    ///
    /// Both outputs have the EXACT same byte length as `src` and preserve every
    /// UTF-8 character boundary and `\n` offset. Strips `//` line comments and
    /// nested `/* ... */` block comments from both outputs; additionally blanks
    /// all string literals (`"..."`, `b"..."`, `c"..."`, `r#"..."#`,
    /// `br#"..."#`, `cr#"..."#`) and char literals (`'...'`, `b'...'`) in
    /// `code_no_str` so neither comments nor literals can spoof a guard token.
    fn lex_rust(src: &str) -> (String, String) {
        let b = src.as_bytes();
        let mut no_str = String::with_capacity(src.len());
        let mut with_str = String::with_capacity(src.len());
        let mut i = 0;
        let mut block_depth: usize = 0;

        let push_blank_span = |dst: &mut String, slice: &str| {
            for &byte in slice.as_bytes() {
                dst.push(if byte == b'\n' { '\n' } else { ' ' });
            }
        };

        while i < b.len() {
            if block_depth > 0 {
                if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                    block_depth += 1;
                    no_str.push_str("  ");
                    with_str.push_str("  ");
                    i += 2;
                } else if i + 1 < b.len() && b[i] == b'*' && b[i + 1] == b'/' {
                    block_depth -= 1;
                    no_str.push_str("  ");
                    with_str.push_str("  ");
                    i += 2;
                } else {
                    let ch = src[i..].chars().next().expect("valid utf-8");
                    push_blank_span(&mut no_str, &src[i..i + ch.len_utf8()]);
                    push_blank_span(&mut with_str, &src[i..i + ch.len_utf8()]);
                    i += ch.len_utf8();
                }
                continue;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
                let start = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                push_blank_span(&mut no_str, &src[start..i]);
                push_blank_span(&mut with_str, &src[start..i]);
                continue;
            }
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
                block_depth = 1;
                no_str.push_str("  ");
                with_str.push_str("  ");
                i += 2;
                continue;
            }
            let boundary = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            let raw_prefix_len = if boundary && b[i] == b'r' {
                Some(1)
            } else if boundary
                && i + 1 < b.len()
                && (b[i] == b'b' || b[i] == b'c')
                && b[i + 1] == b'r'
            {
                Some(2)
            } else {
                None
            };
            if let Some(plen) = raw_prefix_len {
                let mut j = i + plen;
                while j < b.len() && b[j] == b'#' {
                    j += 1;
                }
                if j < b.len() && b[j] == b'"' {
                    let hashes = j - (i + plen);
                    let start = i;
                    i = j + 1;
                    while i < b.len() {
                        if b[i] == b'"'
                            && i + hashes < b.len()
                            && b[i + 1..=i + hashes].iter().all(|&c| c == b'#')
                        {
                            i += hashes + 1;
                            break;
                        }
                        let ch = src[i..].chars().next().expect("valid utf-8");
                        i += ch.len_utf8();
                    }
                    push_blank_span(&mut no_str, &src[start..i]);
                    with_str.push_str(&src[start..i]);
                    continue;
                }
            }
            if boundary && i + 1 < b.len() && (b[i] == b'b' || b[i] == b'c') && b[i + 1] == b'"' {
                let start = i;
                i += 2;
                while i < b.len() {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                        let esc = src[i..].chars().next().expect("valid utf-8");
                        i += esc.len_utf8();
                        continue;
                    }
                    let ch = src[i..].chars().next().expect("valid utf-8");
                    i += ch.len_utf8();
                    if ch == '"' {
                        break;
                    }
                }
                push_blank_span(&mut no_str, &src[start..i]);
                with_str.push_str(&src[start..i]);
                continue;
            }
            let char_prefix = if boundary && i + 1 < b.len() && b[i] == b'b' && b[i + 1] == b'\'' {
                Some(1)
            } else if b[i] == b'\'' {
                Some(0)
            } else {
                None
            };
            if let Some(cp) = char_prefix {
                let quote_start = i + cp;
                let mut k = quote_start + 1;
                if k < b.len() && b[k] != b'\n' {
                    if b[k] == b'\\' && k + 1 < b.len() {
                        k += 1;
                        // Consume the escaped char first so `'\''` / `b'\''` does
                        // not terminate early on the escaped single quote.
                        let esc = src[k..].chars().next().expect("valid utf-8");
                        k += esc.len_utf8();
                        while k < b.len() && b[k] != b'\'' && b[k] != b'\n' {
                            let ch = src[k..].chars().next().expect("valid utf-8");
                            k += ch.len_utf8();
                        }
                    } else {
                        let ch = src[k..].chars().next().expect("valid utf-8");
                        k += ch.len_utf8();
                    }
                    if k < b.len() && b[k] == b'\'' {
                        let end = k + 1;
                        push_blank_span(&mut no_str, &src[i..end]);
                        push_blank_span(&mut with_str, &src[i..end]);
                        i = end;
                        continue;
                    }
                }
            }
            if b[i] == b'"' {
                let start = i;
                i += 1;
                while i < b.len() {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 1;
                        let esc = src[i..].chars().next().expect("valid utf-8");
                        i += esc.len_utf8();
                        continue;
                    }
                    let ch = src[i..].chars().next().expect("valid utf-8");
                    i += ch.len_utf8();
                    if ch == '"' {
                        break;
                    }
                }
                push_blank_span(&mut no_str, &src[start..i]);
                with_str.push_str(&src[start..i]);
                continue;
            }
            let ch = src[i..].chars().next().expect("valid utf-8");
            no_str.push(ch);
            with_str.push(ch);
            i += ch.len_utf8();
        }
        debug_assert_eq!(no_str.len(), src.len());
        debug_assert_eq!(with_str.len(), src.len());
        (no_str, with_str)
    }

    /// Find the opening `{` of a `fn` body after `after_name`, respecting nested
    /// `()` and `[]` (so `[T; N]` array types never abort scanning).
    fn find_fn_open_brace(code: &str, after_name: usize) -> Option<usize> {
        let mut paren: i64 = 0;
        let mut bracket: i64 = 0;
        for (rel, ch) in code[after_name..].char_indices() {
            match ch {
                '(' => paren += 1,
                ')' => paren = (paren - 1).max(0),
                '[' => bracket += 1,
                ']' => bracket = (bracket - 1).max(0),
                ';' if paren == 0 && bracket == 0 => return None,
                '{' if paren == 0 && bracket == 0 => return Some(after_name + rel),
                _ => {}
            }
        }
        None
    }

    /// Extract `(fn_name, body_no_str, body_with_str)` for every function
    /// definition in `src`.
    fn all_fn_bodies(src: &str) -> Vec<(String, String, String)> {
        let (code, code_with_str) = lex_rust(src);
        let mut out = Vec::new();
        let bytes = code.as_bytes();
        let mut pos = 0;
        while let Some(rel) = code[pos..].find("fn ") {
            let idx = pos + rel;
            let boundary_ok =
                idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
            pos = idx + 3;
            if !boundary_ok {
                continue;
            }
            let name: String = code[pos..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                continue;
            }
            let after_name = pos + name.len();
            let Some(open_abs) = find_fn_open_brace(&code, after_name) else {
                continue;
            };
            let mut depth: i64 = 0;
            let mut end_abs = None;
            for (rel_i, ch) in code[open_abs..].char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end_abs = Some(open_abs + rel_i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = end_abs {
                out.push((
                    name,
                    code[open_abs..=end].to_string(),
                    code_with_str[open_abs..=end].to_string(),
                ));
            }
        }
        out
    }

    fn extract_fn_body(src: &str, fn_name: &str) -> Option<String> {
        all_fn_bodies(src)
            .into_iter()
            .find(|(n, _, _)| n == fn_name)
            .map(|(_, no_str, _)| no_str)
    }

    fn check_core_guards(audit_src: &str, main_src: &str, key_dir_src: &str) -> Vec<String> {
        let mut violations = Vec::new();
        for (fname, guard_call) in [
            ("witness_key_dir", "witness_sandbox_for_test_process("),
            ("role_key_dir", "role_sandbox_for_test_process("),
        ] {
            match extract_fn_body(audit_src, fname) {
                None => violations.push(format!(
                    "crates/ai-memory-security/src/governance/audit.rs: missing fn {fname}"
                )),
                Some(body) => {
                    let guard_pos = body.find(guard_call);
                    let config_pos = body.find("dirs::config_dir(");
                    match (guard_pos, config_pos) {
                        (Some(g), Some(c)) if g < c => {}
                        (Some(_), Some(_)) => violations.push(format!(
                            "crates/ai-memory-security/src/governance/audit.rs::{fname}: {guard_call} appears AFTER dirs::config_dir("
                        )),
                        (None, _) => violations.push(format!(
                            "crates/ai-memory-security/src/governance/audit.rs::{fname}: missing {guard_call} before dirs::config_dir("
                        )),
                        (_, None) => violations.push(format!(
                            "crates/ai-memory-security/src/governance/audit.rs::{fname}: expected production dirs::config_dir("
                        )),
                    }
                }
            }
        }
        match extract_fn_body(main_src, "main") {
            None => violations.push("src/main.rs: missing fn main".to_string()),
            Some(body) => {
                if !body.contains("mark_cli_binary(") {
                    violations.push(
                        "src/main.rs::main: missing mark_cli_binary() (#10421/#3516)".to_string(),
                    );
                }
            }
        }
        match extract_fn_body(key_dir_src, "witness_isolation_active") {
            None => violations.push(
                "crates/ai-memory-security/src/identity/test_key_dir.rs: missing fn witness_isolation_active".to_string(),
            ),
            Some(body) => {
                for req in [
                    "cfg!(test)",
                    "armed()",
                    "!is_cli_binary()",
                    "witness_guard_inherited()",
                ] {
                    if !body.contains(req) {
                        violations.push(format!(
                            "crates/ai-memory-security/src/identity/test_key_dir.rs::witness_isolation_active: missing `{req}`"
                        ));
                    }
                }
            }
        }
        violations
    }

    fn check_common_file(rel: &str, src: &str) -> Vec<String> {
        let mut violations = Vec::new();
        for (fname, body_no_str, body_with_str) in all_fn_bodies(src) {
            if COMMON_EXEMPT
                .iter()
                .any(|(f, n)| *f == rel && *n == fname.as_str())
            {
                continue;
            }
            let opens_db = body_no_str.contains("db::open(");
            let spawns_bin = body_with_str.contains("CARGO_BIN_EXE_ai-memory")
                || body_no_str.contains("cargo_bin(")
                || body_no_str.contains("cargo_bin_cmd!(");
            let creates_pg_env = rel.ends_with("postgres_env.rs") && fname == "new";
            if !(opens_db || spawns_bin || creates_pg_env) {
                continue;
            }
            let isolated = body_no_str.contains("ensure_witness_key_dir_isolated(")
                || body_no_str.contains("install_witness_sandbox(")
                || body_no_str.contains("serve_test_env(")
                || body_no_str.contains("WITNESS_KEY_DIR_ENV")
                || body_with_str.contains("\"AI_MEMORY_WITNESS_KEY_DIR\"");
            if !isolated {
                violations.push(format!(
                    "{rel}::{fname}: opens DB or spawns ai-memory without witness-key isolation"
                ));
            }
        }
        violations
    }

    /// Whether `body_with_str` (comments stripped, strings intact) contains a
    /// real env-setting expression for `HOME` (`.env("HOME", ...)` or a tuple
    /// `("HOME", ...)` for `.envs(...)`), rejecting `.env_remove("HOME")` and
    /// bare `"HOME"` mentions in error messages.
    fn sets_home_env(body_with_str: &str) -> bool {
        let compact: String = body_with_str
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        compact.contains(".env(\"HOME\",") || compact.contains("(\"HOME\",")
    }

    /// Whether `body_with_str` also isolates `XDG_CONFIG_HOME` (needed when
    /// redirecting `HOME` without `env_clear()` so Linux `dirs::config_dir()`
    /// does not prefer an inherited host `XDG_CONFIG_HOME`).
    fn sets_or_clears_xdg_config_home(body_with_str: &str) -> bool {
        let compact: String = body_with_str
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        compact.contains(".env(\"XDG_CONFIG_HOME\",")
            || compact.contains("(\"XDG_CONFIG_HOME\",")
            || compact.contains(".env_remove(\"XDG_CONFIG_HOME\")")
    }

    /// Whether `body_no_str` / `body_with_str` explicitly sets or removes a
    /// given custody env var (either by its constant identifier or string literal).
    fn handles_custody_env(
        compact_code: &str,
        compact_str: &str,
        const_name: &str,
        literal: &str,
    ) -> bool {
        let env_set_lit = format!(".env(\"{literal}\",");
        let tuple_lit = format!("(\"{literal}\",");
        let env_rm_lit = format!(".env_remove(\"{literal}\")");
        let env_set_const = format!("{const_name},");
        let env_rm_const = format!(".env_remove({const_name})");
        let qualified_rm = format!("::{const_name})");
        compact_str.contains(&env_set_lit)
            || compact_str.contains(&tuple_lit)
            || compact_str.contains(&env_rm_lit)
            || compact_code.contains(&env_set_const)
            || compact_code.contains(&env_rm_const)
            || (compact_code.contains(".env_remove(") && compact_code.contains(&qualified_rm))
    }

    /// Whether `body_no_str` / `body_with_str` strips or explicitly overrides
    /// ALL 4 custody env vars (`WITNESS`, `RECORDER`, `JUDGE`, `STOPPER`), or
    /// delegates to a helper (`serve_test_env`, `mcp_stdio_child::command`, or
    /// an `AI_MEMORY_*` env-strip loop) that does so. Required for any
    /// non-`env_clear()` spawn that rewrites `HOME` or `XDG_CONFIG_HOME`, since
    /// rewriting `HOME`/`XDG_CONFIG_HOME` changes `dirs::config_dir()` inside
    /// the child and would otherwise blind `assert_witness_dir_not_host_default`.
    fn sets_or_removes_all_custody_envs(body_no_str: &str, body_with_str: &str) -> bool {
        let compact_str: String = body_with_str
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let compact_code: String = body_no_str.chars().filter(|c| !c.is_whitespace()).collect();
        if compact_code.contains("serve_test_env(")
            || compact_code.contains("spawn_serve(")
            || compact_code.contains("mcp_stdio_child::command(")
            || (compact_str.contains("starts_with(\"AI_MEMORY_\")")
                && compact_code.contains(".env_remove("))
        {
            return true;
        }
        [
            ("WITNESS_KEY_DIR_ENV", "AI_MEMORY_WITNESS_KEY_DIR"),
            ("RECORDER_KEY_DIR_ENV", "AI_MEMORY_RECORDER_KEY_DIR"),
            ("JUDGE_KEY_DIR_ENV", "AI_MEMORY_JUDGE_KEY_DIR"),
            ("STOPPER_KEY_DIR_ENV", "AI_MEMORY_STOPPER_KEY_DIR"),
        ]
        .iter()
        .all(|(c, l)| handles_custody_env(&compact_code, &compact_str, c, l))
    }

    /// Whether `HOME` redirection in `body_with_str` is sufficient for a
    /// spawn whose `clears_env` flag is `clears`: with `env_clear()`, `HOME`
    /// alone clears inherited `XDG_CONFIG_HOME` and custody vars; without
    /// `env_clear()`, `XDG_CONFIG_HOME` must also be set/removed AND all 4
    /// custody env vars must be explicitly set or removed.
    fn home_isolation_sufficient(body_no_str: &str, body_with_str: &str, clears: bool) -> bool {
        sets_home_env(body_with_str)
            && (clears
                || (sets_or_clears_xdg_config_home(body_with_str)
                    && sets_or_removes_all_custody_envs(body_no_str, body_with_str)))
    }

    /// Whether `body_no_str` calls `target_fn(` on an identifier boundary.
    fn calls_fn(body_no_str: &str, target_fn: &str) -> bool {
        let needle = format!("{target_fn}(");
        let bytes = body_no_str.as_bytes();
        body_no_str.match_indices(&needle).any(|(idx, _)| {
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
        })
    }

    /// Whether `body_no_str` / `body_with_str` explicitly sets witness or guard
    /// isolation on the child command (or calls a shared isolating helper).
    fn sets_witness_or_guard(body_no_str: &str, body_with_str: &str) -> bool {
        let compact_str: String = body_with_str
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let compact_code: String = body_no_str.chars().filter(|c| !c.is_whitespace()).collect();
        compact_code.contains("serve_test_env(")
            || compact_code.contains("spawn_serve(")
            || compact_code.contains("mcp_stdio_child::command(")
            || compact_code.contains("home_sandbox::child_env(")
            || compact_code.contains("WITNESS_KEY_DIR_ENV,")
            || compact_code.contains("TEST_KEY_GUARD_ENV,")
            || compact_code.contains("TEST_WITNESS_GUARD_ENV,")
            || compact_str.contains(".env(\"AI_MEMORY_WITNESS_KEY_DIR\",")
            || compact_str.contains("(\"AI_MEMORY_WITNESS_KEY_DIR\",")
            || compact_str.contains(".env(\"AI_MEMORY_TEST_KEY_GUARD\",")
            || compact_str.contains("(\"AI_MEMORY_TEST_KEY_GUARD\",")
            || compact_str.contains(".env(\"AI_MEMORY_TEST_WITNESS_GUARD\",")
            || compact_str.contains("(\"AI_MEMORY_TEST_WITNESS_GUARD\",")
    }

    /// Whether a non-`env_clear()` function arms process-wide `TEST_KEY_GUARD_ENV=1`
    /// so its spawned child inherits the guard.
    fn arms_process_guard(body_no_str: &str) -> bool {
        body_no_str.contains("key_dir_sandbox::pin(")
            || body_no_str.contains("test_key_dir::install(")
            || body_no_str.contains("ensure_no_config_env(")
    }

    /// Whether `body` directly constructs an `ai-memory` command (excluding
    /// external-utility calls like `Command::new("curl")` / `Command::new("kill")`).
    fn constructs_ai_memory_command_directly(body_no_str: &str, body_with_str: &str) -> bool {
        if body_no_str.contains("cargo_bin(") || body_no_str.contains("cargo_bin_cmd!(") {
            return true;
        }
        for (idx, _) in body_with_str.match_indices("Command::new(") {
            let arg = body_with_str[idx + "Command::new(".len()..].trim_start();
            // A bare string literal like `"curl"`, `"kill"`, `"sh"` is an
            // external tool, not `ai-memory`.
            if !arg.starts_with('"') {
                return true;
            }
        }
        false
    }

    fn spawns_binary_fn(body_no_str: &str, body_with_str: &str) -> bool {
        (body_with_str.contains("CARGO_BIN_EXE_ai-memory")
            && (!body_with_str.contains("fs::read(env!(\"CARGO_BIN_EXE_ai-memory\"))")
                || body_no_str.contains("Command::")))
            || body_no_str.contains("cargo_bin(")
            || body_no_str.contains("cargo_bin_cmd!(")
    }

    /// Per-function whole-tree check across `src/`, `tests/`, `examples/`, and
    /// `benches/`: EVERY function that constructs or spawns the `ai-memory`
    /// binary (whether via `env_clear()` OR inherited env!) must isolate the
    /// child's witness directory via `.env("HOME", ...)`, `AI_MEMORY_WITNESS_KEY_DIR`,
    /// `TEST_WITNESS_GUARD_ENV`, `TEST_KEY_GUARD_ENV`, `serve_test_env(`, or a
    /// checkable isolating helper / caller chain.
    fn check_binary_spawn_tree_file(rel: &str, src: &str) -> Vec<String> {
        if rel.starts_with("tests/common/") {
            return Vec::new();
        }
        let (file_no_str, file_with_str) = lex_rust(src);
        if let Some((exempt_rel, _)) = TREE_EXEMPT.iter().find(|(f, _)| *f == rel) {
            if *exempt_rel != SELF_FILE {
                // Re-verify non-self exempt files genuinely never spawn a child.
                let spawns_process = file_no_str.contains(".spawn()")
                    || file_no_str.contains(".output()")
                    || file_no_str.contains(".status()");
                if spawns_process {
                    return vec![format!(
                        "{rel}: listed in TREE_EXEMPT as non-spawning but calls .spawn()/.output()/.status()"
                    )];
                }
            }
            return Vec::new();
        }
        let file_spawns_bin = spawns_binary_fn(&file_no_str, &file_with_str);
        if !file_spawns_bin {
            return Vec::new();
        }
        let fns = all_fn_bodies(src);
        // Bounded fixpoint: functions that isolate commands directly or via
        // transitive delegation to an isolated same-file helper (without
        // constructing a separate unisolated `Command::new` themselves).
        let mut isolated = vec![false; fns.len()];
        for (i, (fname, bn, bs)) in fns.iter().enumerate() {
            let clears = bn.contains("env_clear()");
            let rewrites_home_or_xdg = sets_home_env(bs) || sets_or_clears_xdg_config_home(bs);
            let custody_strip_ok =
                clears || !rewrites_home_or_xdg || sets_or_removes_all_custody_envs(bn, bs);
            if custody_strip_ok
                && (home_isolation_sufficient(bn, bs, clears)
                    || sets_witness_or_guard(bn, bs)
                    || (!clears && arms_process_guard(bn)))
            {
                isolated[i] = true;
            } else if let Some((_, _, builder_fns)) = ENV_CLEAR_FORWARDERS
                .iter()
                .find(|(f, n, _)| *f == rel && *n == fname.as_str())
            {
                let builders_ok = clears
                    && !builder_fns.is_empty()
                    && builder_fns.iter().all(|builder_fn| {
                        fns.iter().any(|(other, obn, obs)| {
                            other == builder_fn
                                && (sets_home_env(obs) || sets_witness_or_guard(obn, obs))
                        })
                    });
                if builders_ok {
                    isolated[i] = true;
                }
            }
        }
        let strips_custody: Vec<bool> = fns
            .iter()
            .map(|(_, bn, bs)| {
                bn.contains("env_clear()") || sets_or_removes_all_custody_envs(bn, bs)
            })
            .collect();
        for _ in 0..8 {
            let mut changed = false;
            for (i, (fname, bn, bs)) in fns.iter().enumerate() {
                if isolated[i] {
                    continue;
                }
                let clears = bn.contains("env_clear()");
                let needs_custody_strip = !clears
                    && (sets_home_env(bs) || sets_or_clears_xdg_config_home(bs))
                    && !strips_custody[i];
                let direct_cmd = constructs_ai_memory_command_directly(bn, bs);
                let copies_template_env = bn.contains(".get_envs()");
                let calls_verified_forwarder = ENV_CLEAR_FORWARDERS.iter().any(|(f, fwd, blds)| {
                    *f == rel
                        && calls_fn(bn, fwd)
                        && (sets_home_env(bs) || blds.iter().any(|b| calls_fn(bn, b)))
                });
                let calls_iso = fns.iter().enumerate().any(|(j, (other, _, _))| {
                    j != i
                        && isolated[j]
                        && (!needs_custody_strip || strips_custody[j])
                        && other != fname
                        && calls_fn(bn, other)
                });
                if calls_iso && (!direct_cmd || copies_template_env || calls_verified_forwarder) {
                    isolated[i] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let mut violations = Vec::new();
        for (i, (fname, body_no_str, body_with_str)) in fns.iter().enumerate() {
            let clears_env = body_no_str.contains("env_clear()");
            let spawns_here = spawns_binary_fn(body_no_str, body_with_str);
            if !(spawns_here || clears_env) || isolated[i] {
                continue;
            }
            // Pure path getter / Command factory (e.g. `fn bin() -> PathBuf`) is
            // compliant iff it has at least one caller in the file AND every
            // caller is transitively isolated.
            let callers: Vec<usize> = fns
                .iter()
                .enumerate()
                .filter(|(j, (other, b, _))| *j != i && other != fname && calls_fn(b, fname))
                .map(|(j, _)| j)
                .collect();
            let all_callers_isolated = !callers.is_empty() && callers.iter().all(|&j| isolated[j]);
            if !all_callers_isolated {
                violations.push(format!(
                    "{rel}::{fname}: binary spawn without HOME, AI_MEMORY_WITNESS_KEY_DIR, or witness guard isolation"
                ));
            }
        }
        violations
    }

    fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
        if !dir.exists() {
            return;
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk_rs(&p, out);
            } else if p.extension().is_some_and(|e| e == "rs") {
                out.push(p);
            }
        }
    }

    fn read_audit_key_sources(root: &Path) -> String {
        let audit_dir = root.join("crates/ai-memory-security/src/governance/audit");
        format!(
            "{}\n{}",
            fs::read_to_string(audit_dir.join("keys.rs")).expect("read audit keys.rs"),
            fs::read_to_string(audit_dir.join("roles.rs")).expect("read audit roles.rs"),
        )
    }

    #[test]
    fn core_witness_isolation_ratchet_10421() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let audit_src = read_audit_key_sources(root);
        let main_src = fs::read_to_string(root.join("src/main.rs")).expect("read src/main.rs");
        let key_dir_src =
            fs::read_to_string(root.join("crates/ai-memory-security/src/identity/test_key_dir.rs"))
                .expect("read crates/ai-memory-security/src/identity/test_key_dir.rs");
        let violations = check_core_guards(&audit_src, &main_src, &key_dir_src);
        assert!(
            violations.is_empty(),
            "#10421 core ratchet violations:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn common_fixtures_and_spawners_isolate_witness_dir_10421() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        walk_rs(&root.join("tests/common"), &mut files);
        assert!(
            !files.is_empty(),
            "tests/common scan must find fixture modules"
        );
        let mut violations = Vec::new();
        for p in &files {
            let rel = p.strip_prefix(root).unwrap_or(p).display().to_string();
            let src = fs::read_to_string(p).expect("read common module");
            violations.extend(check_common_file(&rel, &src));
        }
        assert!(
            violations.is_empty(),
            "#10421 tests/common ratchet violations:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn whole_tree_binary_spawns_isolate_witness_dir_10421() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for sub in ["src", "tests", "examples", "benches"] {
            walk_rs(&root.join(sub), &mut files);
        }
        assert!(!files.is_empty(), "whole-tree scan must enumerate files");
        let mut violations = Vec::new();
        for p in &files {
            let rel = p.strip_prefix(root).unwrap_or(p).display().to_string();
            let src = fs::read_to_string(p).expect("read source file");
            violations.extend(check_binary_spawn_tree_file(&rel, &src));
        }
        assert!(
            violations.is_empty(),
            "#10421 whole-tree binary spawn ratchet violations:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn ratchet_turns_red_across_syntactic_mutant_forms_10421() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let good_audit = read_audit_key_sources(root);
        let good_main = fs::read_to_string(root.join("src/main.rs")).expect("read src/main.rs");
        let good_kd =
            fs::read_to_string(root.join("crates/ai-memory-security/src/identity/test_key_dir.rs"))
                .expect("read crates/ai-memory-security/src/identity/test_key_dir.rs");

        // Mutant 1: deleted guard call in witness_key_dir.
        let m_deleted = good_audit.replace(
            "witness_sandbox_for_test_process()",
            "removed_witness_sandbox()",
        );
        assert!(
            !check_core_guards(&m_deleted, &good_main, &good_kd).is_empty(),
            "ratchet must fail when witness_sandbox_for_test_process is deleted"
        );

        // Mutant 2: guard call hidden in a `//` line comment.
        let m_line_comment = r#"
            pub fn witness_key_dir() -> Result<PathBuf> {
                // witness_sandbox_for_test_process()
                let base = dirs::config_dir()?;
                Ok(base.join("ai-memory").join("witness-keys"))
            }
            fn role_key_dir(_: &str, subdir: &str) -> Result<PathBuf> {
                if let Some(s) = role_sandbox_for_test_process(subdir) { return Ok(s); }
                Ok(dirs::config_dir()?.join(subdir))
            }
        "#;
        assert!(
            !check_core_guards(m_line_comment, &good_main, &good_kd).is_empty(),
            "ratchet must fail when guard appears only in a // comment"
        );

        // Mutant 3: guard call hidden in a `/* ... */` block comment.
        let m_block_comment = r#"
            pub fn witness_key_dir() -> Result<PathBuf> {
                /* witness_sandbox_for_test_process() */
                let base = dirs::config_dir()?;
                Ok(base.join("ai-memory").join("witness-keys"))
            }
            fn role_key_dir(_: &str, subdir: &str) -> Result<PathBuf> {
                if let Some(s) = role_sandbox_for_test_process(subdir) { return Ok(s); }
                Ok(dirs::config_dir()?.join(subdir))
            }
        "#;
        assert!(
            !check_core_guards(m_block_comment, &good_main, &good_kd).is_empty(),
            "ratchet must fail when guard appears only in a /* ... */ block comment"
        );

        // Mutant 4: guard call hidden inside `"..."`, `br#"..."#`, and `cr#"..."#` literals.
        for lit in [
            r#""witness_sandbox_for_test_process()""#,
            r##"br#"witness_sandbox_for_test_process()\"#"##,
            r##"cr#"witness_sandbox_for_test_process()"#"##,
        ] {
            let m_lit = format!(
                r#"
                pub fn witness_key_dir() -> Result<PathBuf> {{
                    let _ = {lit};
                    let base = dirs::config_dir()?;
                    Ok(base.join("ai-memory").join("witness-keys"))
                }}
                fn role_key_dir(_: &str, subdir: &str) -> Result<PathBuf> {{
                    if let Some(s) = role_sandbox_for_test_process(subdir) {{ return Ok(s); }}
                    Ok(dirs::config_dir()?.join(subdir))
                }}
                "#
            );
            assert!(
                !check_core_guards(&m_lit, &good_main, &good_kd).is_empty(),
                "ratchet must fail when guard appears only inside literal `{lit}`"
            );
        }

        // Mutant 5: guard placed AFTER dirs::config_dir(.
        let m_reordered = r#"
            pub fn witness_key_dir() -> Result<PathBuf> {
                let base = dirs::config_dir()?;
                let _ = witness_sandbox_for_test_process();
                Ok(base.join("ai-memory").join("witness-keys"))
            }
            fn role_key_dir(_: &str, subdir: &str) -> Result<PathBuf> {
                if let Some(s) = role_sandbox_for_test_process(subdir) { return Ok(s); }
                Ok(dirs::config_dir()?.join(subdir))
            }
        "#;
        assert!(
            !check_core_guards(m_reordered, &good_main, &good_kd).is_empty(),
            "ratchet must fail when guard is placed after dirs::config_dir("
        );

        // Mutant 6: mark_cli_binary removed from src/main.rs, or witness_guard_inherited removed.
        let m_main = good_main.replace("mark_cli_binary()", "removed_mark()");
        assert!(
            !check_core_guards(&good_audit, &m_main, &good_kd).is_empty(),
            "ratchet must fail when mark_cli_binary() is removed from src/main.rs"
        );
        let m_kd = good_kd.replace("witness_guard_inherited()", "false");
        assert!(
            !check_core_guards(&good_audit, &good_main, &m_kd).is_empty(),
            "ratchet must fail when witness_guard_inherited() is removed"
        );

        // Mutant 7: function signature with `[u8; 32]` array type, escaped quote char
        // literals `'\''` / `b'\''` next to `'"'`, and non-ASCII UTF-8 escapes.
        let m_array_sig = r#"
            pub fn leaky_array_sig(_seed: [u8; 32]) {
                let _quotes = ['\'', '"'];
                let _byte_quote = b'\'';
                let _utf8 = "café\é";
                let _ = ai_memory::db::open(Path::new(":memory:"));
            }
        "#;
        assert!(
            !check_common_file("tests/common/mod.rs", m_array_sig).is_empty(),
            "ratchet must parse fn with [u8; 32] signature, escaped quote chars, and non-ASCII escapes"
        );

        // Mutant 8: both env_clear() AND non-env_clear() binary spawns without witness isolation,
        // including `.env_remove("HOME")` spoof, `cargo_bin_cmd!`, and cross-directory spawns.
        for (rel, body) in [
            (
                "tests/spoof_remove_home.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.env_clear().env_remove("HOME").arg("stats").output().expect("HOME failed");
                }
                "#,
            ),
            (
                "tests/spoof_non_env_clear.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.arg("stats").output().unwrap();
                }
                "#,
            ),
            (
                "tests/spoof_home_without_xdg.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.env("HOME", "/scratch/home").arg("stats").output().unwrap();
                }
                "#,
            ),
            (
                "tests/spoof_home_xdg_guard_without_custody_strip.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.env("HOME", "/scratch/home")
                        .env("XDG_CONFIG_HOME", "/scratch/xdg")
                        .env(TEST_WITNESS_GUARD_ENV, "1")
                        .arg("stats")
                        .output()
                        .unwrap();
                }
                "#,
            ),
            (
                "tests/spoof_home_only_witness_removed.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.env("HOME", "/scratch/home")
                        .env("XDG_CONFIG_HOME", "/scratch/xdg")
                        .env(TEST_WITNESS_GUARD_ENV, "1")
                        .env_remove("AI_MEMORY_WITNESS_KEY_DIR")
                        .arg("stats")
                        .output()
                        .unwrap();
                }
                "#,
            ),
            (
                "tests/spoof_xdg_only_without_custody_strip.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.env("XDG_CONFIG_HOME", "/scratch/xdg")
                        .env(TEST_WITNESS_GUARD_ENV, "1")
                        .arg("stats")
                        .output()
                        .unwrap();
                }
                "#,
            ),
            (
                "tests/it_pg_pool_protocol/wake_hub_readonly_modes_9562.rs",
                r#"
                fn apply_env(cmd: &mut Command, pairs: &[(&str, &str)]) {
                    for (k, v) in pairs { cmd.env(k, v); }
                }
                fn hub_env() -> Vec<(&'static str, &'static str)> { vec![("HOME", "/a")] }
                fn sink_env() -> Vec<(&'static str, &'static str)> { vec![("HOME", "/b")] }
                fn caller() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    apply_env(&mut cmd, &hub_env());
                    cmd.output().unwrap();
                }
                "#,
            ),
            (
                "tests/spoof_cargo_bin_cmd.rs",
                r#"
                fn leaky() {
                    let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("ai-memory");
                    cmd.arg("stats").assert();
                }
                "#,
            ),
            (
                "examples/leaky_example.rs",
                r#"
                const BIN: &str = env!("CARGO_BIN_EXE_ai-memory");
                fn leaky() {
                    let mut cmd = Command::new(BIN);
                    cmd.env_clear().arg("stats").output().unwrap();
                }
                "#,
            ),
            (
                "benches/leaky_bench.rs",
                r#"
                fn leaky() {
                    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
                    cmd.arg("stats").output().unwrap();
                }
                "#,
            ),
        ] {
            assert!(
                !check_binary_spawn_tree_file(rel, body).is_empty(),
                "ratchet must reject unisolated binary spawn in {rel}"
            );
        }

        // Live-tree deletion checks: deleting the guard from real tests/common files turns red.
        for (rel, needle) in [
            ("tests/common/mod.rs", "ensure_witness_key_dir_isolated("),
            ("tests/common/postgres_env.rs", "install_witness_sandbox("),
            ("tests/common/mcp_stdio_child.rs", "WITNESS_KEY_DIR_ENV"),
            (
                "tests/common/mcp_stdio_child.rs",
                "install_witness_sandbox(",
            ),
        ] {
            let src = fs::read_to_string(root.join(rel)).expect("read real common file");
            let mutated = src.replace(needle, "removed_witness_guard(");
            assert!(
                !check_common_file(rel, &mutated).is_empty(),
                "live-tree deletion of `{needle}` in {rel} must trip the ratchet"
            );
        }
    }
}

#[cfg(feature = "sal-postgres")]
mod pg_cells {
    use super::*;
    use ai_memory::governance::audit::witness_interval_reached;
    use ai_memory::store::postgres::PostgresStore;
    use common::postgres_env::PostgresTestEnv;

    #[tokio::test(flavor = "multi_thread")]
    async fn pg_audit_probe_10421() {
        if std::env::var_os(PROBE_PG_ENV).is_none() {
            return;
        }
        let env = PostgresTestEnv::new("witness_iso_10421")
            .await
            .expect("AI_MEMORY_TEST_POSTGRES_URL must be set for pg probe");
        let pg = PostgresStore::connect(env.url())
            .await
            .expect("connect PostgresStore");

        let mut head: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(sequence), 0) FROM signed_events")
                .fetch_one(pg.pool())
                .await
                .expect("read initial pg head");
        // Drive across at least one witness interval so
        // `pg_emit_audit_head_witness_in_tx` reaches `load_witness_signing_key`
        // and `append_head_anchor`.
        let mut crossed = false;
        for i in 0..200_u64 {
            let next_due = witness_interval_reached(head + 1);
            pg.emit_spawn_audit(&format!("argv0-10421-{i}"), "caller-10421")
                .await;
            head += 1;
            if next_due {
                crossed = true;
                break;
            }
        }
        assert!(
            crossed,
            "expected pg audit loop to cross a witness interval"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "re-runs this test binary as a child process (child env isolation: #10183)"
    )]
    fn pg_audit_path_never_writes_home_witness_log_when_env_unset_10421() {
        if std::env::var_os("AI_MEMORY_TEST_POSTGRES_URL").is_none() {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        }
        let home = scratch_dir("pg-decoy-home");
        let (decoy_dirs, _) = plant_decoy_witness_keys(home.path());

        let out = Command::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "witness_key_dir_isolation_10421::pg_cells::pg_audit_probe_10421",
                "--nocapture",
            ])
            .env(PROBE_PG_ENV, "1")
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("AI_MEMORY_NO_CONFIG", "1")
            .env_remove(WITNESS_KEY_DIR_ENV)
            .env_remove(WITNESS_PUBKEY_ENV)
            .env_remove(TEST_KEY_GUARD_ENV)
            .output()
            .expect("spawn pg witness probe");

        assert!(
            out.status.success(),
            "pg witness probe failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        for dir in &decoy_dirs {
            assert!(
                !dir.join(HEAD_ANCHOR_LOG_FILENAME).exists(),
                "#10421 pg test wrote head-anchor.log into HOME witness dir: {}",
                dir.display()
            );
        }
    }
}
