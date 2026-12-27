// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Epic #10646 — S2-PR2 (`G-13` + `G-17`) comprehensive SQLite & PostgreSQL 19.0
//! integration suite:
//! - G-13a: CLI `ai-memory swarm-rewind --store-url <PG_URL>` parity + fail-closed
//!   SQLite-only refusal without touching disk or leaking credentials.
//! - G-13b: Atomic subtree decontamination (`quarantine release --subtree <root_id>`
//!   and `POST /api/v1/admin/quarantine/{id}/release-subtree`) on SQLite & PG 19.0:
//!   walks `contaminated_from` + `derives_from` lineage, restores `prior_lifecycle_state`,
//!   strips `metadata.contamination` while preserving sibling metadata keys, never
//!   releases `quarantined`/`tombstoned` rows, appends ONE signed `swarm.decontaminate`
//!   audit event binding all released ids, idempotent on already-open rows,
//!   admin-gated via `require_admin`, record-stop gated (`503 RECORD_STOPPED`).
//! - G-13c: Optional Ed25519 operator-key attestation (`--operator-key <path>`)
//!   with strict signature verification, key-fingerprint attribution, fail-closed
//!   refusal on bad permissions/length/missing path, and daemon-key fallback.
//! - G-17: Auto-discover routine freeze (`--auto-freeze-routines` /
//!   `auto_freeze_routines`) atomically transitioning referencing `Draft`/`Active`
//!   routines to `Frozen` during `swarm_rewind` on SQLite & PG 19.0 (CLI, HTTP, SAL).

// consolidated: promoted inner attribute to parent module

use std::path::{Path, PathBuf};

use ai_memory::cli::CliOutput;
use ai_memory::cli::commands::swarm_rewind::{SwarmRewindArgs, cmd_swarm_rewind};
use ai_memory::cli::quarantine::{QuarantineArgs, run as quarantine_run};
use ai_memory::config::AppConfig;
use ai_memory::db;
use ai_memory::models::{ConfidenceSource, LifecycleState, Memory, MemoryKind, Tier};
use ai_memory::storage::decontaminate::{
    DAEMON_SIGNER_KEY_ID, OperatorDecontaminateKey, UNSIGNED_SIGNER_KEY_ID,
    decontaminate_subtree_sqlite, operator_dequarantine_with_key_sqlite,
    verify_operator_decontaminate_event,
};
use clap::Parser;
use serde_json::{Value, json};
use tempfile::TempDir;

//
#[allow(unused_imports)]
use crate::common::tmp_retain;

#[derive(Parser)]
struct RewindCliHarness {
    #[command(flatten)]
    args: SwarmRewindArgs,
}

#[derive(Parser)]
struct QuarantineCliHarness {
    #[command(flatten)]
    args: QuarantineArgs,
}

fn parse_rewind_args(argv: &[&str]) -> SwarmRewindArgs {
    let mut full = vec!["swarm-rewind"];
    full.extend_from_slice(argv);
    RewindCliHarness::try_parse_from(full)
        .expect("parse SwarmRewindArgs")
        .args
}

fn parse_quarantine_args(argv: &[&str]) -> QuarantineArgs {
    let mut full = vec!["quarantine"];
    full.extend_from_slice(argv);
    QuarantineCliHarness::try_parse_from(full)
        .expect("parse QuarantineArgs")
        .args
}

fn make_memory(ns: &str, title: &str, state: LifecycleState) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!(
            "distinct memory content for {title} in namespace {ns} nonce {}",
            uuid::Uuid::new_v4()
        ),
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": "ai:tester", "custom_tag": "keep-me"}),
        memory_kind: MemoryKind::Observation,
        confidence_source: ConfidenceSource::CallerProvided,
        version: 1,
        lifecycle_state: state,
        ..Memory::default()
    }
}

fn write_operator_key(dir: &Path, name: &str, seed: [u8; 32], mode: u32) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, seed).expect("write seed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }
    p
}

fn seed_sqlite_cascade(db_path: &Path) -> (Memory, Memory, Memory, Memory) {
    let conn = db::open(db_path).expect("open sqlite");
    let root = make_memory("team/boid", "root", LifecycleState::Open);
    let child = make_memory("team/boid", "child", LifecycleState::Done);
    let grandchild = make_memory("team/boid", "grandchild", LifecycleState::Blocked);
    let unrelated = make_memory("team/boid", "unrelated", LifecycleState::Open);

    for m in [&root, &child, &grandchild, &unrelated] {
        db::insert(&conn, m).expect("insert");
        if m.lifecycle_state != LifecycleState::Open {
            conn.execute(
                "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
                rusqlite::params![m.lifecycle_state.as_str(), m.id],
            )
            .expect("set initial lifecycle");
        }
    }
    db::create_link(&conn, &child.id, &root.id, "derives_from").expect("link child->root");
    db::create_link(&conn, &grandchild.id, &child.id, "derives_from")
        .expect("link grandchild->child");
    (root, child, grandchild, unrelated)
}

fn raw_state_sqlite(conn: &rusqlite::Connection, id: &str) -> String {
    conn.query_row(
        "SELECT lifecycle_state FROM memories WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .expect("read lifecycle_state")
}

fn raw_meta_sqlite(conn: &rusqlite::Connection, id: &str) -> Value {
    let s: String = conn
        .query_row("SELECT metadata FROM memories WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .expect("read metadata");
    serde_json::from_str(&s).expect("parse metadata json")
}

fn decontaminate_events_sqlite(
    conn: &rusqlite::Connection,
) -> Vec<ai_memory::signed_events::SignedEvent> {
    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, prev_hash, COALESCE(sequence, 0), cause_hash \
             FROM signed_events WHERE event_type = ?1 ORDER BY sequence ASC",
        )
        .expect("prepare");
    stmt.query_map(
        [ai_memory::signed_events::event_types::SWARM_DECONTAMINATE],
        |r| {
            Ok(ai_memory::signed_events::SignedEvent {
                id: r.get(0)?,
                agent_id: r.get(1)?,
                event_type: r.get(2)?,
                payload_hash: r.get(3)?,
                signature: r.get(4)?,
                attest_level: r.get(5)?,
                timestamp: r.get(6)?,
                prev_hash: r.get::<_, Option<Vec<u8>>>(7)?.unwrap_or_default(),
                sequence: r.get(8)?,
                cause_hash: r.get(9)?,
                key_id: None,
                suite_id: 0,
            })
        },
    )
    .expect("query")
    .map(|r| r.expect("row"))
    .collect()
}

fn run_rewind_sqlite_json(db_path: &Path, argv: &[&str]) -> Value {
    let parsed = parse_rewind_args(argv);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    cmd_swarm_rewind(db_path, &parsed, &mut out).unwrap_or_else(|e| {
        panic!(
            "cmd_swarm_rewind failed: {e}\nstderr={}",
            String::from_utf8_lossy(&stderr)
        )
    });
    serde_json::from_slice(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid rewind JSON: {e}\nstdout={}",
            String::from_utf8_lossy(&stdout)
        )
    })
}

fn run_quarantine_sqlite_json(db_path: &Path, argv: &[&str]) -> anyhow::Result<Value> {
    let parsed = parse_quarantine_args(argv);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    quarantine_run(db_path, &parsed, Some("ai:cli-op"), true, &mut out)?;
    Ok(serde_json::from_slice(&stdout)?)
}

// ===========================================================================
// 1. CLI end-to-end: G-17 auto-freeze + G-13b subtree decontaminate + G-13c
// ===========================================================================

#[test]
fn red_first_cli_auto_freeze_and_subtree_decontaminate_sqlite_10646() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("s2_pr2_cli.db");
    let (root, child, grandchild, unrelated) = seed_sqlite_cascade(&db_path);

    let r_explicit = format!("rt-explicit-{}", uuid::Uuid::new_v4().simple());
    let r_auto_draft = format!("rt-auto-draft-{}", uuid::Uuid::new_v4().simple());
    let r_auto_active = format!("rt-auto-active-{}", uuid::Uuid::new_v4().simple());
    let r_already_frozen = format!("rt-already-frozen-{}", uuid::Uuid::new_v4().simple());
    let r_unrelated = format!("rt-unrelated-{}", uuid::Uuid::new_v4().simple());
    {
        let conn = db::open(&db_path).expect("open");
        conn.execute(
            "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, metadata) \
             VALUES (?1, 'team/boid', 'explicit', '{}', '[]', 'draft', 'ai:tester', 100, '{}')",
            [&r_explicit],
        )
        .expect("insert explicit routine");
        conn.execute(
            "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, metadata) \
             VALUES (?1, 'team/boid', 'auto-draft', ?2, '[]', 'draft', 'ai:tester', 100, '{}')",
            rusqlite::params![
                r_auto_draft,
                json!({"steps": [{"memory_id": child.id}]}).to_string()
            ],
        )
        .expect("insert draft routine");
        conn.execute(
            "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, metadata) \
             VALUES (?1, 'team/boid', 'auto-active', '{}', '[]', 'active', 'ai:tester', 100, ?2)",
            rusqlite::params![
                r_auto_active,
                json!({"provenance": {"source_memory_id": grandchild.id}}).to_string()
            ],
        )
        .expect("insert active routine");
        conn.execute(
            "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, frozen_at, metadata) \
             VALUES (?1, 'team/boid', 'already-frozen', '{}', '[]', 'frozen', 'ai:tester', 100, 4242, ?2)",
            rusqlite::params![
                r_already_frozen,
                json!({"trigger": format!("memory:{}", root.id)}).to_string()
            ],
        )
        .expect("insert frozen routine");
        conn.execute(
            "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, metadata) \
             VALUES (?1, 'team/boid', 'unrelated', ?2, '[]', 'draft', 'ai:tester', 100, '{}')",
            rusqlite::params![
                r_unrelated,
                json!({"note": format!("{}999", root.id)}).to_string()
            ],
        )
        .expect("insert unrelated routine");
    }

    // Dry-run preview first: zero writes, accurate projected frozen list (both JSON and human output).
    let dry_json = run_rewind_sqlite_json(
        &db_path,
        &[
            "--to",
            &root.id,
            "--freeze-routines",
            &r_explicit,
            "--auto-freeze-routines",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(dry_json["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_json["routines_frozen"].as_u64(), Some(4));
    {
        let args = parse_rewind_args(&["--to", &root.id, "--auto-freeze-routines", "--dry-run"]);
        let mut so = Vec::new();
        let mut se = Vec::new();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        cmd_swarm_rewind(&db_path, &args, &mut out).expect("human dry-run");
        assert!(String::from_utf8_lossy(&so).contains("[dry-run]"));
    }
    {
        let conn = db::open(&db_path).expect("reopen");
        assert_eq!(raw_state_sqlite(&conn, &root.id), "open");
    }

    // Real rewind with explicit + auto-discovered routine freeze.
    let rewind_json = run_rewind_sqlite_json(
        &db_path,
        &[
            "--to",
            &root.id,
            "--freeze-routines",
            &r_explicit,
            "--auto-freeze-routines",
            "--json",
        ],
    );
    let frozen_ids: Vec<&str> = rewind_json["frozen_routine_ids"]
        .as_array()
        .expect("frozen_routine_ids array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(frozen_ids.len(), 4);
    assert!(frozen_ids.contains(&r_explicit.as_str()));
    assert!(frozen_ids.contains(&r_auto_draft.as_str()));
    assert!(frozen_ids.contains(&r_auto_active.as_str()));
    assert!(frozen_ids.contains(&r_already_frozen.as_str()));
    assert!(!frozen_ids.contains(&r_unrelated.as_str()));

    // Human idempotent output branch.
    {
        let args = parse_rewind_args(&["--to", &root.id]);
        let mut so = Vec::new();
        let mut se = Vec::new();
        let mut out = CliOutput::from_std(&mut so, &mut se);
        cmd_swarm_rewind(&db_path, &args, &mut out).expect("human idempotent");
        assert!(String::from_utf8_lossy(&so).contains("already rewound"));
    }

    {
        let conn = db::open(&db_path).expect("reopen");
        let preserved_frozen_at: i64 = conn
            .query_row(
                "SELECT frozen_at FROM routines WHERE id = ?1",
                [&r_already_frozen],
                |r| r.get(0),
            )
            .expect("frozen_at");
        assert_eq!(
            preserved_frozen_at, 4242,
            "already-frozen routine must preserve its original frozen_at"
        );
        let unrelated_rt_state: String = conn
            .query_row(
                "SELECT state FROM routines WHERE id = ?1",
                [&r_unrelated],
                |r| r.get(0),
            )
            .expect("unrelated routine state");
        assert_eq!(unrelated_rt_state, "draft");
    }

    // Subtree dry-run preview: zero writes, zero decontaminate events.
    let dry_rel_json =
        run_quarantine_sqlite_json(&db_path, &["release", "--subtree", &root.id, "--dry-run"])
            .expect("dry-run release");
    assert_eq!(dry_rel_json["result"]["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_rel_json["result"]["released_count"].as_u64(), Some(3));
    assert!(dry_rel_json["result"]["signed_event_id"].is_null());

    // Real atomic subtree release.
    let release_json = run_quarantine_sqlite_json(&db_path, &["release", "--subtree", &root.id])
        .expect("quarantine release --subtree");
    let data = &release_json["result"];
    assert_eq!(data["released_count"].as_u64(), Some(3));
    assert_eq!(data["restored_states"][&root.id].as_str(), Some("open"));
    assert_eq!(data["restored_states"][&child.id].as_str(), Some("done"));
    assert_eq!(
        data["restored_states"][&grandchild.id].as_str(),
        Some("blocked")
    );
    assert!(data["signed_event_id"].as_str().is_some());
    assert!(
        data["signer_key_id"].as_str() == Some(DAEMON_SIGNER_KEY_ID)
            || data["signer_key_id"].as_str() == Some(UNSIGNED_SIGNER_KEY_ID),
        "fallback signer_key_id must be daemon or unsigned, got: {data}"
    );

    // Verify metadata.contamination stripped while sibling metadata keys survive,
    // and idempotent re-run appends NO second audit event.
    let conn = db::open(&db_path).expect("reopen");
    for id in [&root.id, &child.id, &grandchild.id] {
        let meta = raw_meta_sqlite(&conn, id);
        assert!(
            meta.get("contamination").is_none(),
            "contamination marker must be stripped on {id}"
        );
        assert_eq!(
            meta["custom_tag"].as_str(),
            Some("keep-me"),
            "sibling metadata key must survive atomic json_remove"
        );
    }
    assert_eq!(raw_state_sqlite(&conn, &unrelated.id), "open");
    assert_eq!(decontaminate_events_sqlite(&conn).len(), 1);
    drop(conn);

    // Idempotent second run.
    let second_json = run_quarantine_sqlite_json(&db_path, &["release", "--subtree", &root.id])
        .expect("second release");
    assert_eq!(second_json["result"]["released_count"].as_u64(), Some(0));
    assert_eq!(second_json["result"]["already_open"].as_u64(), Some(3));
    assert!(second_json["result"]["signed_event_id"].is_null());
    let conn = db::open(&db_path).expect("reopen");
    assert_eq!(
        decontaminate_events_sqlite(&conn).len(),
        1,
        "idempotent re-run must not append duplicate audit event"
    );
}

#[test]
fn red_first_cli_operator_key_path_is_accepted_10646() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("s2_pr2_opkey.db");
    let (root, _c, _gc, _u) = seed_sqlite_cascade(&db_path);
    let conn = db::open(&db_path).expect("open");
    db::swarm_rewind(
        &conn,
        &root.id,
        db::LINEAGE_MAX_DEPTH,
        "ai:op",
        "memory",
        &[],
        false,
    )
    .expect("rewind");
    drop(conn);

    // Fail-closed checks: lax permissions (0644) and wrong length (16 bytes) refuse BEFORE mutating DB.
    #[cfg(unix)]
    {
        let lax_path = write_operator_key(tmp.path(), "lax.key", [7u8; 32], 0o644);
        let err = run_quarantine_sqlite_json(
            &db_path,
            &[
                "release",
                "--subtree",
                &root.id,
                "--operator-key",
                lax_path.to_str().expect("path"),
            ],
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("0600"),
            "refusal must mention 0600 mode, got: {msg}"
        );
    }
    let short_path = tmp.path().join("short.key");
    std::fs::write(&short_path, [3u8; 16]).expect("write short");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
    let err = run_quarantine_sqlite_json(
        &db_path,
        &[
            "release",
            "--subtree",
            &root.id,
            "--operator-key",
            short_path.to_str().expect("path"),
        ],
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("expected 32"));
    {
        let conn = db::open(&db_path).expect("reopen");
        assert_eq!(
            raw_state_sqlite(&conn, &root.id),
            "contaminated",
            "bad operator key must not mutate DB"
        );
    }

    // Valid 0600 32-byte Ed25519 operator key succeeds, signs, verifies, and records attribution.
    let seed = [7u8; 32];
    let key_path = write_operator_key(tmp.path(), "operator.key", seed, 0o600);
    let expected_key =
        ai_memory::storage::decontaminate::load_operator_decontaminate_key(&key_path)
            .expect("load key");

    let envelope = run_quarantine_sqlite_json(
        &db_path,
        &[
            "release",
            "--subtree",
            &root.id,
            "--operator-key",
            key_path.to_str().expect("key path"),
        ],
    )
    .expect("release --subtree --operator-key");
    let data = &envelope["result"];
    assert_eq!(data["released_count"].as_u64(), Some(3));
    assert_eq!(data["attest_level"].as_str(), Some("self_signed"));
    assert_eq!(data["signature_verified"].as_bool(), Some(true));
    assert_eq!(
        data["signer_key_id"].as_str(),
        Some(expected_key.signer_key_id().as_str())
    );

    // Cryptographically verify the persisted audit event against the operator's public key
    // AND confirm verify_audit_trail chain integrity holds.
    let conn = db::open(&db_path).expect("reopen");
    let events = decontaminate_events_sqlite(&conn);
    assert_eq!(events.len(), 1);
    assert!(
        verify_operator_decontaminate_event(&events[0], &expected_key.verifying_key()),
        "persisted swarm.decontaminate event must strictly verify under operator pubkey"
    );
    let wrong_key = OperatorDecontaminateKey::from_signing_key(
        ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]),
    );
    assert!(
        !verify_operator_decontaminate_event(&events[0], &wrong_key.verifying_key()),
        "event must NOT verify under a different operator pubkey"
    );
    let audit_report =
        ai_memory::signed_events::verify_audit_trail(&conn, None, None).expect("verify chain");
    assert!(
        audit_report.chain_intact,
        "audit hash chain must stay intact"
    );
}

#[test]
fn subtree_decontaminate_sqlite_preserves_system_only_and_finds_marker_orphans_10646() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("system_only_and_orphan.db");
    let (root, child, grandchild, _u) = seed_sqlite_cascade(&db_path);
    let mut conn = db::open(&db_path).expect("open");

    let quarantined = make_memory("team/boid", "quarantined-child", LifecycleState::Open);
    let tombstoned = make_memory("team/boid", "tombstoned-child", LifecycleState::Open);
    let orphan = make_memory("team/boid", "orphan-marker-only", LifecycleState::Done);
    for m in [&quarantined, &tombstoned, &orphan] {
        db::insert(&conn, m).expect("insert");
    }
    db::create_link(&conn, &quarantined.id, &root.id, "derives_from").expect("link q");
    db::create_link(&conn, &tombstoned.id, &root.id, "derives_from").expect("link t");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
        [&quarantined.id],
    )
    .expect("quarantine");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
        [&tombstoned.id],
    )
    .expect("tombstone");

    db::swarm_rewind(
        &conn,
        &root.id,
        db::LINEAGE_MAX_DEPTH,
        "ai:op",
        "memory",
        &[],
        false,
    )
    .expect("rewind");

    // Stamp orphan directly with contaminated_from = root.id (no link edge).
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'contaminated', metadata = ?1 WHERE id = ?2",
        rusqlite::params![
            json!({
                "agent_id": "ai:tester",
                "contamination": {
                    "prior_lifecycle_state": "done",
                    "contaminated_from": root.id,
                    "stamped_at": "2026-12-06T00:00:00Z"
                }
            })
            .to_string(),
            orphan.id
        ],
    )
    .expect("stamp orphan");

    let op_key = OperatorDecontaminateKey::from_signing_key(ed25519_dalek::SigningKey::from_bytes(
        &[42u8; 32],
    ));
    let report = decontaminate_subtree_sqlite(
        &mut conn,
        &root.id,
        db::LINEAGE_MAX_DEPTH,
        "ai:op",
        false,
        Some(&op_key),
    )
    .expect("decontaminate subtree");

    assert_eq!(
        report.released_count, 4,
        "root + child + grandchild + orphan"
    );
    assert_eq!(
        report.skipped_system_only, 1,
        "tombstoned descendant skipped while quarantined is filtered by lineage walk — neither released"
    );
    assert_eq!(
        report.restored_states.get(&orphan.id).map(String::as_str),
        Some("done")
    );
    assert_eq!(raw_state_sqlite(&conn, &quarantined.id), "quarantined");
    assert_eq!(raw_state_sqlite(&conn, &tombstoned.id), "tombstoned");
    assert_eq!(raw_state_sqlite(&conn, &child.id), "done");
    assert_eq!(raw_state_sqlite(&conn, &grandchild.id), "blocked");
    assert_eq!(raw_state_sqlite(&conn, &orphan.id), "done");

    // Single-row operator_dequarantine_with_key_sqlite with operator key.
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'contaminated', metadata = ?1 WHERE id = ?2",
        rusqlite::params![
            json!({"contamination": {"prior_lifecycle_state": "done"}}).to_string(),
            child.id
        ],
    )
    .expect("re-taint child");
    let released =
        operator_dequarantine_with_key_sqlite(&mut conn, &child.id, "ai:op", Some(&op_key))
            .expect("single release");
    assert!(released);
    assert_eq!(raw_state_sqlite(&conn, &child.id), "done");
    let events = decontaminate_events_sqlite(&conn);
    assert_eq!(events.len(), 2);
    assert!(verify_operator_decontaminate_event(
        &events[1],
        &op_key.verifying_key()
    ));
}

#[tokio::test]
async fn cli_swarm_rewind_dispatch_refuses_non_postgres_and_pg_without_feature_10646() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("non_pg.db");
    let cfg = AppConfig::default();

    let non_pg = parse_rewind_args(&["--to", "some-id", "--store-url", "sqlite:///not-pg.db"]);
    let err =
        ai_memory::cli::commands::swarm_rewind::dispatch(&non_pg, &db_path, &cfg, Some("ai:op"))
            .await
            .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("postgres://"),
        "must explain --store-url accepts postgres:// only: {msg}"
    );
    assert!(!db_path.exists(), "must not create local sqlite on refusal");

    #[cfg(not(feature = "sal-postgres"))]
    {
        let pg_cred = "redaction-canary-value";
        let pg_url = format!("postgres://ai_memory:{pg_cred}@127.0.0.1:1/ai_memory");
        let pg_args = parse_rewind_args(&["--to", "some-id", "--store-url", &pg_url]);
        let err = ai_memory::cli::commands::swarm_rewind::dispatch(
            &pg_args,
            &db_path,
            &cfg,
            Some("ai:op"),
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("sal-postgres"),
            "must name sal-postgres: {msg}"
        );
        assert!(msg.contains("#2572"), "must cite #2572: {msg}");
        assert!(
            !msg.contains(pg_cred),
            "must redact credentials from error: {msg}"
        );
        assert!(!db_path.exists(), "must not create local sqlite on refusal");
    }
}

#[test]
fn cli_quarantine_release_clap_conflicts_and_global_store_url_10646() {
    // `--store-url` accepted both before and after `release --subtree`.
    let before = parse_quarantine_args(&[
        "--store-url",
        "postgres://127.0.0.1:1/db",
        "release",
        "--subtree",
        "root-1",
        "--max-depth",
        "3",
        "--dry-run",
    ]);
    assert_eq!(
        before.store_url.as_deref(),
        Some("postgres://127.0.0.1:1/db")
    );

    let after = parse_quarantine_args(&[
        "release",
        "--subtree",
        "root-1",
        "--store-url",
        "postgres://127.0.0.1:1/db",
    ]);
    assert_eq!(
        after.store_url.as_deref(),
        Some("postgres://127.0.0.1:1/db")
    );

    // Passing both positional <id> and --subtree is refused by clap.
    let conflict = QuarantineCliHarness::try_parse_from([
        "quarantine",
        "release",
        "m1",
        "--subtree",
        "root-1",
    ]);
    assert!(conflict.is_err(), "id and --subtree must conflict");

    // Passing neither <id> nor --subtree is refused by clap.
    let neither = QuarantineCliHarness::try_parse_from(["quarantine", "release"]);
    assert!(neither.is_err(), "id or --subtree must be required");
}

// ===========================================================================
// 2. Admin HTTP `POST /api/v1/admin/quarantine/{id}/release-subtree` +
//    `POST /api/v1/memory_swarm_rewind` (`auto_freeze_routines`) — SQLite & PG
// ===========================================================================

#[cfg(feature = "sal")]
mod http_and_pg_tests {
    use super::*;
    use std::sync::Arc;

    use crate::tmp_retain::SidecarTempFile;
    use ai_memory::config::{FeatureTier, HttpIdentityMode, ResolvedScoring, ResolvedTtl};
    use ai_memory::handlers::identity_binding::EnrolledAgentKeys;
    use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
    #[cfg(feature = "sal-postgres")]
    use ai_memory::store::CallerContext;
    use ai_memory::store::MemoryStore;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    const ADMIN: &str = "ai:s2-pr2-admin";
    const NON_ADMIN: &str = "ai:s2-pr2-bob";
    const SHARED_KEY: &str = "s2-pr2-test-shared-key";

    fn build_app_state(
        db: Db,
        store: Arc<dyn MemoryStore>,
        storage_backend: StorageBackend,
    ) -> AppState {
        AppState {
            db,
            resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
            embedder: Arc::new(None),
            vector_index: Arc::new(tokio::sync::RwLock::new(None)),
            federation: Arc::new(None),
            tier_config: Arc::new(FeatureTier::Keyword.config()),
            scoring: Arc::new(ResolvedScoring::default()),
            profile: Arc::new(ai_memory::profile::Profile::full()),
            mcp_config: Arc::new(None),
            active_keypair: Arc::new(None),
            family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
            storage_backend,
            store,
            llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
            auto_tag_model: Arc::new(None),
            llm_call_timeout: std::time::Duration::from_secs(30),
            replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
            verify_require_nonce: false,
            federation_nonce_cache: Arc::new(
                ai_memory::identity::replay::FederationNonceCache::default(),
            ),
            autonomous_hooks: false,
            auto_tag_queue: None,
            atomise_queue: None,
            recall_obs_queue: None,
            recall_scope: Arc::new(None),
            deferred_audit_queue: Arc::new(None),
            admin_agent_ids: Arc::new(vec![ADMIN.to_string()]),
            rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
            resolved_models: Arc::new(ai_memory::reload::Swappable::new(
                ai_memory::config::ResolvedModels::default(),
            )),
            runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
            max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
            enrolled_agent_keys: Arc::new(EnrolledAgentKeys::empty()),
            http_identity_mode: HttpIdentityMode::default(),
        }
    }

    fn build_test_router(app_state: AppState) -> axum::Router {
        ai_memory::handlers::admin_role::mark_request_authn_configured(true);
        let api_key_state = ApiKeyState {
            key: Some(SHARED_KEY.to_string()),
            mtls_enforced: false,
            enrolled_agent_keys: Arc::clone(&app_state.enrolled_agent_keys),
            identity_mode: app_state.http_identity_mode,
            ..Default::default()
        };
        ai_memory::build_router(api_key_state, app_state)
    }

    async fn post_json(
        router: &axum::Router,
        uri: &str,
        agent: Option<&str>,
        raw_body: &str,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(ai_memory::HEADER_API_KEY, SHARED_KEY)
            .header("content-type", "application/json");
        if let Some(a) = agent {
            req = req.header("x-agent-id", a);
        }
        let resp = router
            .clone()
            .oneshot(req.body(Body::from(raw_body.to_string())).expect("body"))
            .await
            .expect("oneshot");
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        (status, json)
    }

    #[tokio::test]
    async fn http_release_subtree_and_auto_freeze_sqlite_parity_10646() {
        let f = SidecarTempFile::new().expect("tempfile");
        let db_path = f.path().to_path_buf();
        let (root, child, grandchild, _u) = seed_sqlite_cascade(&db_path);
        let r_auto = format!("rt-http-auto-{}", uuid::Uuid::new_v4().simple());
        {
            let conn = db::open(&db_path).expect("open");
            conn.execute(
                "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, metadata) \
                 VALUES (?1, 'team/boid', 'http-auto', ?2, '[]', 'active', 'ai:tester', 100, '{}')",
                rusqlite::params![r_auto, json!({"ref": child.id}).to_string()],
            )
            .expect("insert routine");
        }
        let conn = db::open(&db_path).expect("reopen");
        let db_arc: Db = Arc::new(tokio::sync::Mutex::new((
            conn,
            db_path.clone(),
            ResolvedTtl::default(),
            true,
        )));
        let store: Arc<dyn MemoryStore> =
            Arc::new(ai_memory::store::sqlite::SqliteStore::open(&db_path).expect("sqlite store"));
        let router = build_test_router(build_app_state(db_arc, store, StorageBackend::Sqlite));

        // 1. HTTP POST /api/v1/memory_swarm_rewind with auto_freeze_routines=true freezes active referencing routine.
        let (st, rewind_body) = post_json(
            &router,
            "/api/v1/memory_swarm_rewind",
            Some(ADMIN),
            &json!({"to": root.id, "auto_freeze_routines": true}).to_string(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "rewind failed: {rewind_body}");
        assert_eq!(
            rewind_body["auto_discovered_routine_ids"],
            json!([r_auto]),
            "HTTP rewind must auto-discover referencing active routine"
        );

        let subtree_uri = format!("/api/v1/admin/quarantine/{}/release-subtree", root.id);

        // 2. Non-admin is refused (403).
        let (st, _) = post_json(&router, &subtree_uri, Some(NON_ADMIN), "{}").await;
        assert_eq!(st, StatusCode::FORBIDDEN, "non-admin must be refused");

        // 3. Malformed JSON fails closed (400).
        let (st, _) = post_json(&router, &subtree_uri, Some(ADMIN), "{not-json").await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "malformed json must return 400"
        );

        // 4. Dry-run preview returns 200 with zero writes.
        let (st, dry_body) = post_json(
            &router,
            &subtree_uri,
            Some(ADMIN),
            &json!({"dry_run": true}).to_string(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "dry-run failed: {dry_body}");
        assert_eq!(dry_body["released_count"].as_u64(), Some(3));
        assert!(dry_body["signed_event_id"].is_null());

        // 5. Record-stop active -> 503 RECORD_STOPPED.
        {
            let conn = db::open(&db_path).expect("open for stop");
            ai_memory::storage::record_stop::actuate_sqlite(&conn, true, "ai:stopper", "local")
                .expect("engage record-stop");
        }
        let (st, stop_body) = post_json(&router, &subtree_uri, Some(ADMIN), "").await;
        assert_eq!(
            st,
            StatusCode::SERVICE_UNAVAILABLE,
            "record-stop must return 503: {stop_body}"
        );
        assert!(
            stop_body.to_string().contains("RECORD_STOPPED"),
            "503 body must cite RECORD_STOPPED: {stop_body}"
        );
        {
            let conn = db::open(&db_path).expect("open for resume");
            ai_memory::storage::record_stop::actuate_sqlite(&conn, false, "ai:stopper", "local")
                .expect("resume record-stop");
        }

        // 6. Real release with empty body restores all 3 rows + appends 1 event.
        let (st, rel_body) = post_json(&router, &subtree_uri, Some(ADMIN), "").await;
        assert_eq!(st, StatusCode::OK, "release failed: {rel_body}");
        assert_eq!(rel_body["released_count"].as_u64(), Some(3));
        assert_eq!(rel_body["restored_states"][&child.id], json!("done"));
        assert_eq!(
            rel_body["restored_states"][&grandchild.id],
            json!("blocked")
        );
        assert!(rel_body["signed_event_id"].as_str().is_some());

        // 7. Idempotent second call -> released_count = 0, no audit event.
        let (st, second_body) = post_json(&router, &subtree_uri, Some(ADMIN), "{}").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(second_body["released_count"].as_u64(), Some(0));
        assert!(second_body["signed_event_id"].is_null());
    }

    // -----------------------------------------------------------------------
    // Live PostgreSQL 19.0 parity suite (G-13a CLI + G-13b HTTP/SAL + G-13c + G-17)
    // -----------------------------------------------------------------------
    #[cfg(feature = "sal-postgres")]
    mod pg_live {
        use super::*;
        use ai_memory::cli::commands::swarm_rewind::cmd_swarm_rewind_store;
        use ai_memory::cli::quarantine::run_store as quarantine_run_store;
        use ai_memory::store::{MemoryStoreCore, MemoryStoreIdentity, MemoryStoreSafety};

        type PgEventRow = (
            String,
            String,
            String,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            chrono::DateTime<chrono::Utc>,
            Option<Vec<u8>>,
        );

        async fn connect_pg() -> Option<(String, Arc<ai_memory::store::postgres::PostgresStore>)> {
            let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
                eprintln!("SKIP: AI_MEMORY_TEST_POSTGRES_URL not set");
                return None;
            };
            let store = ai_memory::store::postgres::PostgresStore::connect(&url)
                .await
                .expect("connect PostgresStore");
            Some((url, Arc::new(store)))
        }

        async fn seed_pg_cascade(
            store: &ai_memory::store::postgres::PostgresStore,
            ns: &str,
        ) -> (Memory, Memory, Memory, Memory) {
            let ctx = CallerContext::for_agent("ai:tester");
            let mut root = make_memory(ns, "pg-root", LifecycleState::Open);
            let mut child = make_memory(ns, "pg-child", LifecycleState::Open);
            let mut grandchild = make_memory(ns, "pg-grandchild", LifecycleState::Open);
            let mut unrelated = make_memory(ns, "pg-unrelated", LifecycleState::Open);
            for m in [&mut root, &mut child, &mut grandchild, &mut unrelated] {
                m.id = store.store(&ctx, m).await.expect("pg store");
            }
            for (src, tgt) in [(&child, &root), (&grandchild, &child)] {
                store
                    .link(
                        &ctx,
                        &ai_memory::models::MemoryLink {
                            source_id: src.id.clone(),
                            target_id: tgt.id.clone(),
                            relation: ai_memory::models::MemoryLinkRelation::DerivesFrom,
                            created_at: chrono::Utc::now().to_rfc3339(),
                            valid_from: None,
                            valid_until: None,
                            signature: None,
                            observed_by: None,
                            attest_level: None,
                            source_cid: None,
                            target_cid: None,
                        },
                    )
                    .await
                    .expect("pg derives_from link");
            }
            sqlx::query("UPDATE memories SET lifecycle_state = 'done' WHERE id = $1")
                .bind(&child.id)
                .execute(store.pool())
                .await
                .expect("set done");
            sqlx::query("UPDATE memories SET lifecycle_state = 'blocked' WHERE id = $1")
                .bind(&grandchild.id)
                .execute(store.pool())
                .await
                .expect("set blocked");
            (root, child, grandchild, unrelated)
        }

        #[tokio::test]
        #[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL"]
        async fn pg_live_cli_rewind_auto_freeze_and_subtree_decontaminate_with_op_key_10646() {
            let Some((pg_url, store)) = connect_pg().await else {
                return;
            };
            let ns = format!("boid-s2-pg-{}", uuid::Uuid::new_v4().simple());
            let (root, child, grandchild, unrelated) = seed_pg_cascade(&store, &ns).await;

            // Seed referencing Draft + Active routines and an unrelated routine in PG.
            let r_explicit = format!("pg-rt-exp-{}", uuid::Uuid::new_v4().simple());
            let r_draft = format!("pg-rt-draft-{}", uuid::Uuid::new_v4().simple());
            let r_active = format!("pg-rt-active-{}", uuid::Uuid::new_v4().simple());
            let r_unrelated = format!("pg-rt-unrel-{}", uuid::Uuid::new_v4().simple());
            for (rid, name, state, tpl, meta) in [
                (
                    &r_explicit,
                    "exp",
                    "draft",
                    "{}".to_string(),
                    "{}".to_string(),
                ),
                (
                    &r_draft,
                    "auto-draft",
                    "draft",
                    json!({"steps":[{"memory_id": child.id}]}).to_string(),
                    "{}".to_string(),
                ),
                (
                    &r_active,
                    "auto-active",
                    "active",
                    "{}".to_string(),
                    json!({"provenance":{"source_memory_id": grandchild.id}}).to_string(),
                ),
                (
                    &r_unrelated,
                    "unrelated",
                    "draft",
                    json!({"note": format!("{}999", root.id)}).to_string(),
                    "{}".to_string(),
                ),
            ] {
                sqlx::query(
                    "INSERT INTO routines (id, namespace, name, template, parameters, state, created_by, created_at, metadata) \
                     VALUES ($1, $2, $3, $4, '[]', $5, 'ai:tester', 100, $6)",
                )
                .bind(rid)
                .bind(&ns)
                .bind(name)
                .bind(tpl)
                .bind(state)
                .bind(meta)
                .execute(store.pool())
                .await
                .expect("insert pg routine");
            }

            // 1. G-13a + G-17: CLI `swarm-rewind --store-url <PG_URL> --auto-freeze-routines --dry-run --json`
            let tmp = TempDir::new().expect("tempdir");
            let dummy_db = tmp.path().join("must-not-be-created.db");
            let dry_args = parse_rewind_args(&[
                "--to",
                &root.id,
                "--store-url",
                &pg_url,
                "--freeze-routines",
                &r_explicit,
                "--auto-freeze-routines",
                "--dry-run",
                "--json",
            ]);
            let mut so = Vec::new();
            let mut se = Vec::new();
            {
                let mut out = CliOutput::from_std(&mut so, &mut se);
                cmd_swarm_rewind_store(store.as_ref(), &dry_args, Some(ADMIN), &mut out)
                    .await
                    .expect("PG CLI dry-run");
            }
            let dry_json: Value = serde_json::from_slice(&so).expect("pg dry json");
            assert_eq!(dry_json["dry_run"].as_bool(), Some(true));
            assert_eq!(dry_json["routines_frozen"].as_u64(), Some(3));
            assert!(!dummy_db.exists(), "PG CLI must never conjure local SQLite");

            // 2. Real PG CLI rewind via `cmd_swarm_rewind_store` (exercises full CLI PG leg).
            let rw_args = parse_rewind_args(&[
                "--to",
                &root.id,
                "--store-url",
                &pg_url,
                "--freeze-routines",
                &r_explicit,
                "--auto-freeze-routines",
                "--json",
            ]);
            so.clear();
            se.clear();
            {
                let mut out = CliOutput::from_std(&mut so, &mut se);
                cmd_swarm_rewind_store(store.as_ref(), &rw_args, Some(ADMIN), &mut out)
                    .await
                    .expect("PG CLI rewind");
            }
            let rw_json: Value = serde_json::from_slice(&so).expect("pg rw json");
            assert_eq!(rw_json["root_contaminated"].as_bool(), Some(true));
            assert_eq!(rw_json["descendants_stamped"].as_u64(), Some(2));
            let frozen_ids: Vec<&str> = rw_json["frozen_routine_ids"]
                .as_array()
                .expect("frozen_routine_ids")
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert!(frozen_ids.contains(&r_explicit.as_str()));
            assert!(frozen_ids.contains(&r_draft.as_str()));
            assert!(frozen_ids.contains(&r_active.as_str()));
            assert!(!frozen_ids.contains(&r_unrelated.as_str()));

            // 3. G-13b + G-13c: CLI `quarantine release --subtree <root_id> --store-url <PG_URL> --operator-key <path>`
            let key_path = write_operator_key(tmp.path(), "pg-op.key", [19u8; 32], 0o600);
            let expected_key =
                ai_memory::storage::decontaminate::load_operator_decontaminate_key(&key_path)
                    .expect("load");
            let rel_args = parse_quarantine_args(&[
                "release",
                "--subtree",
                &root.id,
                "--store-url",
                &pg_url,
                "--operator-key",
                key_path.to_str().expect("path"),
            ]);
            so.clear();
            se.clear();
            {
                let mut out = CliOutput::from_std(&mut so, &mut se);
                quarantine_run_store(store.as_ref(), &rel_args, Some(ADMIN), true, &mut out)
                    .await
                    .expect("PG CLI release --subtree");
            }
            let rel_json: Value = serde_json::from_slice(&so).expect("pg rel json");
            let data = &rel_json["result"];
            assert_eq!(data["released_count"].as_u64(), Some(3));
            assert_eq!(data["restored_states"][&child.id], json!("done"));
            assert_eq!(data["restored_states"][&grandchild.id], json!("blocked"));
            assert_eq!(data["attest_level"], json!("self_signed"));
            assert_eq!(data["signature_verified"], json!(true));
            assert_eq!(data["signer_key_id"], json!(expected_key.signer_key_id()));

            // Verify persisted PG signed_event verifies strictly under operator pubkey.
            let ev_id = data["signed_event_id"].as_str().expect("event id");
            let row: PgEventRow = sqlx::query_as(
                "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, cause_hash \
                 FROM signed_events WHERE id = $1",
            )
            .bind(ev_id)
            .fetch_one(store.pool())
            .await
            .expect("fetch pg event");
            let pg_event = ai_memory::signed_events::SignedEvent {
                id: row.0,
                agent_id: row.1,
                event_type: row.2,
                payload_hash: row.3,
                signature: row.4,
                attest_level: row.5,
                timestamp: row.6.to_rfc3339(),
                cause_hash: row.7,
                ..ai_memory::signed_events::SignedEvent::default()
            };
            assert!(verify_operator_decontaminate_event(
                &pg_event,
                &expected_key.verifying_key()
            ));

            // 4. Verify Admin HTTP `POST /api/v1/admin/quarantine/{id}/release-subtree` on PG backend.
            let (root2, child2, grandchild2, _) = seed_pg_cascade(&store, &ns).await;
            let ctx = CallerContext::for_admin(ADMIN.to_string());
            store
                .swarm_rewind(&ctx, &root2.id, db::LINEAGE_MAX_DEPTH, "memory", &[], false)
                .await
                .expect("pg rewind 2");

            // Empty scratch SQLite proves HTTP dispatches to PG, never app.db!
            let scratch = SidecarTempFile::new().expect("scratch");
            let scratch_conn = db::open(scratch.path()).expect("open scratch");
            let db_arc: Db = Arc::new(tokio::sync::Mutex::new((
                scratch_conn,
                scratch.path().to_path_buf(),
                ResolvedTtl::default(),
                true,
            )));
            let router = build_test_router(build_app_state(
                db_arc,
                Arc::clone(&store) as Arc<dyn MemoryStore>,
                StorageBackend::Postgres,
            ));

            let uri = format!("/api/v1/admin/quarantine/{}/release-subtree", root2.id);
            let (st, _) = post_json(&router, &uri, Some(NON_ADMIN), "{}").await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // Engage PG record-stop -> 503 RECORD_STOPPED.
            store
                .record_stop(&ctx, true, ADMIN, "local")
                .await
                .expect("pg record_stop");
            let (st, stop_body) = post_json(&router, &uri, Some(ADMIN), "").await;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "got: {stop_body}");
            assert!(stop_body.to_string().contains("RECORD_STOPPED"));
            store
                .record_stop(&ctx, false, ADMIN, "local")
                .await
                .expect("pg record_resume");

            // Real HTTP subtree release on PG.
            let (st, http_rel) = post_json(&router, &uri, Some(ADMIN), "").await;
            assert_eq!(st, StatusCode::OK, "pg http release failed: {http_rel}");
            assert_eq!(http_rel["released_count"].as_u64(), Some(3));
            assert_eq!(http_rel["restored_states"][&child2.id], json!("done"));
            assert_eq!(
                http_rel["restored_states"][&grandchild2.id],
                json!("blocked")
            );
            assert!(http_rel["signed_event_id"].as_str().is_some());

            // Idempotent second call.
            let (st, second) = post_json(&router, &uri, Some(ADMIN), "{}").await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(second["released_count"].as_u64(), Some(0));
            assert!(second["signed_event_id"].is_null());

            // Verify unrelated row untouched.
            let (unrel_st,): (String,) =
                sqlx::query_as("SELECT lifecycle_state FROM memories WHERE id = $1")
                    .bind(&unrelated.id)
                    .fetch_one(store.pool())
                    .await
                    .expect("unrelated state");
            assert_eq!(unrel_st, "open");
        }
    }
}
