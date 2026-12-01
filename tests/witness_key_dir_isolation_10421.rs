// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10421 — tests must NEVER read or write the operator's real witness
//! key directory (`<config>/ai-memory/witness-keys/head-anchor.log` or
//! `restore-sanctions.log`) when `AI_MEMORY_WITNESS_KEY_DIR` is unset.
//!
//! Serves GA Standard 1 (no data destruction) and GA Standard 2
//! (self-protection: live rollback detection depends on the real host
//! `head-anchor.log` staying uncontaminated by test runs).

#![allow(clippy::missing_panics_doc)]

mod common;

#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;

use std::path::{Path, PathBuf};
use std::process::Command;

use ai_memory::governance::audit::{
    HEAD_ANCHOR_LOG_FILENAME, RESTORE_SANCTION_LOG_FILENAME, WITNESS_KEY_DIR_ENV,
    WITNESS_KEY_LABEL, WITNESS_PUBKEY_ENV, append_restore_sanction, witness_key_dir,
};
use ai_memory::identity::test_key_dir::TEST_KEY_GUARD_ENV;
use ai_memory::signed_events::{
    SignedEvent, append_signed_event, payload_hash, try_force_emit_audit_head_witness,
};

const PROBE_SQLITE_ENV: &str = "AI_MEMORY_WITNESS_SQLITE_PROBE_10421";
const PROBE_EMPTY_ENV: &str = "AI_MEMORY_WITNESS_EMPTY_PROBE_10421";
const PROBE_COMMON_CHILD_ENV: &str = "AI_MEMORY_WITNESS_COMMON_CHILD_PROBE_10421";
#[cfg(feature = "sal-postgres")]
const PROBE_PG_ENV: &str = "AI_MEMORY_WITNESS_PG_PROBE_10421";
const SCRATCH_HOME_ENV: &str = "AI_MEMORY_WITNESS_SCRATCH_HOME_10421";
const SCRATCH_WORK_ENV: &str = "AI_MEMORY_WITNESS_SCRATCH_WORK_10421";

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
/// and write `head-anchor.log` into `home`.
fn plant_decoy_witness_keys(home: &Path) -> [PathBuf; 2] {
    let dirs = default_witness_dirs(home);
    let kp = ai_memory::identity::keypair::generate(WITNESS_KEY_LABEL).expect("generate witness");
    for dir in &dirs {
        key_dir_sandbox::mkdir_0700(dir);
        ai_memory::identity::keypair::save(&kp, dir).expect("save decoy witness key");
    }
    dirs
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
fn sqlite_audit_path_never_writes_home_witness_log_when_env_unset_10421() {
    let home = scratch_dir("sqlite-decoy-home");
    let work = scratch_dir("sqlite-work");
    let decoy_dirs = plant_decoy_witness_keys(home.path());

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", "sqlite_audit_probe_10421", "--nocapture"])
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
fn empty_home_stays_completely_absent_when_env_unset_10421() {
    let home = scratch_dir("empty-home");
    let work = scratch_dir("empty-work");

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", "empty_home_probe_10421", "--nocapture"])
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
    // `src/main.rs::main()` executes. Without `tests/common` witness isolation,
    // `audit re-anchor` discovers the decoy witness key in HOME and writes
    // `<scratch_home>/.../witness-keys/head-anchor.log`.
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
        json["reason"], "no_witness_custody",
        "spawned child must report no_witness_custody: {json}"
    );
}

#[test]
fn common_fixture_and_serve_child_never_write_home_witness_log_10421() {
    let home = scratch_dir("common-child-home");
    let work = scratch_dir("common-child-work");
    let decoy_dirs = plant_decoy_witness_keys(home.path());

    let out = Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", "common_fixture_child_probe_10421", "--nocapture"])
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
    fn pg_audit_path_never_writes_home_witness_log_when_env_unset_10421() {
        if std::env::var_os("AI_MEMORY_TEST_POSTGRES_URL").is_none() {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        }
        let home = scratch_dir("pg-decoy-home");
        let decoy_dirs = plant_decoy_witness_keys(home.path());

        let out = Command::new(std::env::current_exe().expect("current_exe"))
            .args(["--exact", "pg_cells::pg_audit_probe_10421", "--nocapture"])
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
