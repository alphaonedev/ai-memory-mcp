// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coverage tests for `ai_memory_federation::rewind_intent_ledger` (SQLite and
//! SAL-`SqliteStore` paths): missing-table zero-DDL reads, lazy table creation,
//! duplicate/idempotent claims, 24h age pruning, `since` cursor filtering,
//! corrupt JSON resilience, `extract_pulled_fleet_control`, and the SQLite /
//! SAL puller actuation wrappers.

#[cfg(feature = "sal")]
use std::sync::Arc;

#[cfg(feature = "sal")]
use ai_memory::config::ResolvedTtl;
use ai_memory::federation::peer_attestation::{PeerAttestationConfig, PeerScope};
use ai_memory::federation::rewind_intent::{
    CONTROL_DIR_OUTBOUND, CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_KIND_REWIND_INTENT,
    FleetRecordStopAction, SignedFleetRecordStop, SignedRewindIntent,
    apply_pulled_fleet_control_sqlite, apply_pulled_fleet_stops_sqlite,
    apply_pulled_rewind_intents_sqlite, ensure_fleet_control_ledger_sqlite,
    extract_pulled_fleet_control, is_control_applied_sqlite, recent_fleet_record_stops_sqlite,
    recent_rewind_intents_sqlite, record_applied_control_sqlite,
    record_outbound_fleet_record_stop_sqlite, record_outbound_rewind_intent_sqlite,
};
use ai_memory::models::{Memory, MemoryKind, Tier};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde_json::json;

fn make_mem(id: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{id}"),
        content: format!("body-{id}"),
        memory_kind: MemoryKind::Observation,
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({"agent_id": "ai:ledger-cov"}),
        ..Memory::default()
    }
}

#[test]
fn sqlite_ledger_missing_table_lazy_ddl_since_filter_and_prune() {
    let op_key = SigningKey::from_bytes(&[31_u8; 32]);
    let op_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(op_key.verifying_key().to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[(
        "AI_MEMORY_OPERATOR_PUBKEY",
        Some(op_pub_b64.as_str()),
    )]);

    // Armed SQLite connection with `fleet_control_ledger` dropped to exercise
    // missing-table zero-DDL reads.
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open memory sqlite");
    conn.execute("DROP TABLE IF EXISTS fleet_control_ledger", [])
        .expect("drop ledger for missing-table coverage");

    // Hot-path reads must succeed with zero DDL when the table does not exist.
    assert!(!is_control_applied_sqlite(&conn, CONTROL_KIND_REWIND_INTENT, "missing-1").unwrap());
    assert_eq!(recent_rewind_intents_sqlite(&conn, None), Vec::new());
    assert_eq!(
        recent_rewind_intents_sqlite(&conn, Some("2026-01-01T00:00:00Z")),
        Vec::new()
    );
    assert_eq!(recent_fleet_record_stops_sqlite(&conn, None), Vec::new());
    assert_eq!(
        recent_fleet_record_stops_sqlite(&conn, Some("2026-01-01T00:00:00Z")),
        Vec::new()
    );

    // First write lazily creates fleet_control_ledger.
    let now = chrono::Utc::now().to_rfc3339();
    assert!(
        record_applied_control_sqlite(
            &conn,
            CONTROL_KIND_REWIND_INTENT,
            "intent-1",
            &now,
            Some("team/a"),
            "{}",
        )
        .expect("lazy insert applied")
    );
    assert!(is_control_applied_sqlite(&conn, CONTROL_KIND_REWIND_INTENT, "intent-1").unwrap());
    // Duplicate claim returns false.
    assert!(
        !record_applied_control_sqlite(
            &conn,
            CONTROL_KIND_REWIND_INTENT,
            "intent-1",
            &now,
            Some("team/a"),
            "{}",
        )
        .expect("dup applied")
    );

    // Outbound lazy creation on a second armed connection with the table dropped.
    let conn2 =
        ai_memory::db::open(std::path::Path::new(":memory:")).expect("open memory sqlite 2");
    conn2
        .execute("DROP TABLE IF EXISTS fleet_control_ledger", [])
        .expect("drop ledger 2 for missing-table coverage");
    let intent_a = SignedRewindIntent::sign(
        &op_key,
        "node-a".to_string(),
        "root-a".to_string(),
        4,
        false,
        "reason-a".to_string(),
        "operator".to_string(),
    );
    let mut intent_old = SignedRewindIntent::sign(
        &op_key,
        "node-a".to_string(),
        "root-old".to_string(),
        4,
        false,
        "reason-old".to_string(),
        "operator".to_string(),
    );
    intent_old.issued_at = (chrono::Utc::now() - chrono::Duration::hours(48)).to_rfc3339();

    record_outbound_rewind_intent_sqlite(&conn2, &intent_old, Some("team/old"))
        .expect("record old intent (gets pruned immediately)");
    assert_eq!(recent_rewind_intents_sqlite(&conn2, None), Vec::new());

    record_outbound_rewind_intent_sqlite(&conn2, &intent_a, Some("team/a"))
        .expect("record recent intent");
    // Corrupt JSON row in outbound ledger must be skipped cleanly, never panic.
    conn2
        .execute(
            "INSERT INTO fleet_control_ledger \
             (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
             VALUES (?1, 'bad-json', ?2, ?3, 'team/a', '{not-json', ?3)",
            rusqlite::params![CONTROL_KIND_REWIND_INTENT, CONTROL_DIR_OUTBOUND, &now],
        )
        .expect("seed corrupt intent row");

    let all_intents = recent_rewind_intents_sqlite(&conn2, None);
    assert_eq!(all_intents.len(), 1);
    assert_eq!(all_intents[0].0.intent_id, intent_a.intent_id);
    assert_eq!(all_intents[0].1.as_deref(), Some("team/a"));

    // Empty since string behaves identically to None; past timestamp includes; future excludes.
    assert_eq!(recent_rewind_intents_sqlite(&conn2, Some("")).len(), 1);
    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let future = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    assert_eq!(recent_rewind_intents_sqlite(&conn2, Some(&past)).len(), 1);
    assert_eq!(
        recent_rewind_intents_sqlite(&conn2, Some(&future)),
        Vec::new()
    );

    // Outbound fleet_record_stops + since filtering + corrupt JSON skip.
    let stop_a = SignedFleetRecordStop::sign(
        &op_key,
        "node-a".to_string(),
        FleetRecordStopAction::Engage,
        true,
        "stop-a".to_string(),
        "operator".to_string(),
    );
    record_outbound_fleet_record_stop_sqlite(&conn2, &stop_a).expect("record outbound stop");
    conn2
        .execute(
            "INSERT INTO fleet_control_ledger \
             (entry_kind, entry_id, direction, issued_at, root_namespace, envelope_json, recorded_at) \
             VALUES (?1, 'bad-stop-json', ?2, ?3, NULL, 'not-json', ?3)",
            rusqlite::params![CONTROL_KIND_FLEET_RECORD_STOP, CONTROL_DIR_OUTBOUND, &now],
        )
        .expect("seed corrupt stop row");
    assert_eq!(recent_fleet_record_stops_sqlite(&conn2, None).len(), 1);
    assert_eq!(recent_fleet_record_stops_sqlite(&conn2, Some("")).len(), 1);
    assert_eq!(
        recent_fleet_record_stops_sqlite(&conn2, Some(&past)).len(),
        1
    );
    assert_eq!(
        recent_fleet_record_stops_sqlite(&conn2, Some(&future)),
        Vec::new()
    );

    // Explicit idempotent DDL helper.
    ensure_fleet_control_ledger_sqlite(&conn2).expect("ensure ddl idempotent");

    // extract_pulled_fleet_control: empty body, malformed entries ignored, valid entries kept.
    let (es, ei) = extract_pulled_fleet_control(&json!({}));
    assert!(es.is_empty() && ei.is_empty());
    let (ps, pi) = extract_pulled_fleet_control(&json!({
        "fleet_record_stops": [stop_a, {"malformed": true}],
        "rewind_intents": [intent_a, "not-an-object"],
    }));
    assert_eq!(ps.len(), 1);
    assert_eq!(pi.len(), 1);
}

#[test]
fn sqlite_puller_applies_stops_and_intents_with_filtering_scope_and_dedup() {
    let op_key = SigningKey::from_bytes(&[31_u8; 32]);
    let op_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(op_key.verifying_key().to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[(
        "AI_MEMORY_OPERATOR_PUBKEY",
        Some(op_pub_b64.as_str()),
    )]);
    let bogus_key = SigningKey::from_bytes(&[99_u8; 32]);

    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open memory db");
    let allowed_root = make_mem("pull-root-ok", "pull/allowed");
    let denied_root = make_mem("pull-root-denied", "pull/secret");
    ai_memory::db::insert(&conn, &allowed_root).expect("insert allowed");
    ai_memory::db::insert(&conn, &denied_root).expect("insert denied");

    let mut attest_cfg = PeerAttestationConfig::default();
    attest_cfg.peers.insert(
        "peer-pull".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["peer-pull".to_string()],
            allowed_namespaces: vec!["pull/allowed".to_string()],
        },
    );

    let bad_stop = SignedFleetRecordStop::sign(
        &bogus_key,
        "node-bad".to_string(),
        FleetRecordStopAction::Engage,
        false,
        "bad-sig".to_string(),
        "operator".to_string(),
    );
    let engage_stop = SignedFleetRecordStop::sign(
        &op_key,
        "node-1".to_string(),
        FleetRecordStopAction::Engage,
        false,
        "engage-no-read-freeze".to_string(),
        "operator".to_string(),
    );
    let engage_freeze_stop = SignedFleetRecordStop::sign(
        &op_key,
        "node-1".to_string(),
        FleetRecordStopAction::Engage,
        true,
        "engage-with-read-freeze".to_string(),
        "operator".to_string(),
    );
    let lift_stop = SignedFleetRecordStop::sign(
        &op_key,
        "node-1".to_string(),
        FleetRecordStopAction::Lift,
        false,
        "lift-it".to_string(),
        "operator".to_string(),
    );

    // Filter only Lift when only Engage/bad stops exist -> 0 applied.
    assert_eq!(
        apply_pulled_fleet_stops_sqlite(
            &conn,
            &[bad_stop.clone(), engage_stop.clone()],
            "peer-pull",
            Some(FleetRecordStopAction::Lift),
        ),
        0
    );

    // Apply Engage (record-plane only) + bad_stop -> 1 applied; replay -> 0 applied.
    assert_eq!(
        apply_pulled_fleet_stops_sqlite(
            &conn,
            &[bad_stop, engage_stop.clone()],
            "peer-pull",
            Some(FleetRecordStopAction::Engage),
        ),
        1
    );
    assert_eq!(
        apply_pulled_fleet_stops_sqlite(
            &conn,
            &[engage_stop],
            "peer-pull",
            Some(FleetRecordStopAction::Engage),
        ),
        0
    );

    // Now test intents: bad signature, missing root (unclaimed), out-of-scope root, valid root.
    let bad_intent = SignedRewindIntent::sign(
        &bogus_key,
        "node-bad".to_string(),
        allowed_root.id.clone(),
        3,
        false,
        "bad".to_string(),
        "operator".to_string(),
    );
    let missing_root_intent = SignedRewindIntent::sign(
        &op_key,
        "node-1".to_string(),
        "nonexistent-root-id".to_string(),
        3,
        false,
        "missing".to_string(),
        "operator".to_string(),
    );
    let denied_ns_intent = SignedRewindIntent::sign(
        &op_key,
        "node-1".to_string(),
        denied_root.id.clone(),
        3,
        false,
        "denied".to_string(),
        "operator".to_string(),
    );
    let valid_intent = SignedRewindIntent::sign(
        &op_key,
        "node-1".to_string(),
        allowed_root.id.clone(),
        3,
        false,
        "valid".to_string(),
        "operator".to_string(),
    );

    // Full convenience wrapper lifts first (allowing rewind to run under lifted record stop!),
    // applies the valid rewind intent, and re-engages with freeze_reads=true!
    let (stops_applied, intents_applied) = apply_pulled_fleet_control_sqlite(
        &conn,
        &[lift_stop, engage_freeze_stop],
        &[
            bad_intent,
            missing_root_intent.clone(),
            denied_ns_intent,
            valid_intent.clone(),
        ],
        "peer-pull",
        &attest_cfg,
        true,
    );
    assert_eq!(stops_applied, 2);
    assert_eq!(intents_applied, 1);

    // Missing root stayed unclaimed, valid intent is claimed (re-applying returns 0).
    assert!(
        !is_control_applied_sqlite(
            &conn,
            CONTROL_KIND_REWIND_INTENT,
            &missing_root_intent.intent_id,
        )
        .unwrap()
    );
    assert_eq!(
        apply_pulled_rewind_intents_sqlite(&conn, &[valid_intent], "peer-pull", &attest_cfg, true),
        0
    );
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn sal_sqlite_store_puller_covers_stops_and_intents() {
    use ai_memory::federation::rewind_intent::{
        apply_pulled_fleet_control_store, apply_pulled_fleet_stops_store,
        apply_pulled_rewind_intents_store,
    };
    use ai_memory::store::sqlite::SqliteStore;
    use ai_memory::store::{CallerContext, MemoryStore, MemoryStoreCore};

    let op_key = SigningKey::from_bytes(&[31_u8; 32]);
    let op_pub_b64 =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(op_key.verifying_key().to_bytes());
    let _env = crate::common::MultiEnvVarGuard::apply(&[(
        "AI_MEMORY_OPERATOR_PUBKEY",
        Some(op_pub_b64.as_str()),
    )]);
    let bogus_key = SigningKey::from_bytes(&[77_u8; 32]);

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sal_puller.db");
    let conn = ai_memory::db::open(&db_path).expect("open db");
    let db: ai_memory::federation::db_handle::Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.clone(),
        ResolvedTtl::default(),
        true,
    )));
    let store = SqliteStore::open(&db_path).expect("open SqliteStore");
    let store_ref: &dyn MemoryStore = &store;
    let probe_ctx = CallerContext::for_admin_checked("ai:probe".to_string(), true);

    let ok_root = make_mem("sal-root-ok", "sal/allowed");
    let secret_root = make_mem("sal-root-secret", "sal/secret");
    store
        .store(&probe_ctx, &ok_root)
        .await
        .expect("store ok root");
    store
        .store(&probe_ctx, &secret_root)
        .await
        .expect("store secret root");

    let mut attest_cfg = PeerAttestationConfig::default();
    attest_cfg.peers.insert(
        "peer-sal".to_string(),
        PeerScope {
            allowed_sender_agent_ids: vec!["peer-sal".to_string()],
            allowed_namespaces: vec!["sal/allowed".to_string()],
        },
    );

    // Empty slices short-circuit to 0.
    assert_eq!(
        apply_pulled_fleet_stops_store(store_ref, &db, &[], "peer-sal", None).await,
        0
    );
    assert_eq!(
        apply_pulled_rewind_intents_store(
            store_ref,
            &db,
            &probe_ctx,
            &[],
            "peer-sal",
            &attest_cfg,
            true,
        )
        .await,
        0
    );

    let bad_stop = SignedFleetRecordStop::sign(
        &bogus_key,
        "n0".to_string(),
        FleetRecordStopAction::Engage,
        false,
        "bad".to_string(),
        "operator".to_string(),
    );
    let lift_stop = SignedFleetRecordStop::sign(
        &op_key,
        "n1".to_string(),
        FleetRecordStopAction::Lift,
        false,
        "lift".to_string(),
        "operator".to_string(),
    );
    let engage_stop = SignedFleetRecordStop::sign(
        &op_key,
        "n1".to_string(),
        FleetRecordStopAction::Engage,
        true,
        "engage".to_string(),
        "operator".to_string(),
    );

    let bad_intent = SignedRewindIntent::sign(
        &bogus_key,
        "n0".to_string(),
        ok_root.id.clone(),
        3,
        false,
        "bad".to_string(),
        "operator".to_string(),
    );
    let missing_intent = SignedRewindIntent::sign(
        &op_key,
        "n1".to_string(),
        "sal-missing-root".to_string(),
        3,
        false,
        "missing".to_string(),
        "operator".to_string(),
    );
    let denied_intent = SignedRewindIntent::sign(
        &op_key,
        "n1".to_string(),
        secret_root.id.clone(),
        3,
        false,
        "denied".to_string(),
        "operator".to_string(),
    );
    let ok_intent = SignedRewindIntent::sign(
        &op_key,
        "n1".to_string(),
        ok_root.id.clone(),
        3,
        false,
        "ok".to_string(),
        "operator".to_string(),
    );

    let (stops_applied, intents_applied) = apply_pulled_fleet_control_store(
        store_ref,
        &db,
        &probe_ctx,
        &[bad_stop, lift_stop.clone(), engage_stop.clone()],
        &[bad_intent, missing_intent, denied_intent, ok_intent.clone()],
        "peer-sal",
        &attest_cfg,
        true,
    )
    .await;
    assert_eq!(stops_applied, 2);
    assert_eq!(intents_applied, 1);

    // Replaying already-applied stop & intent yields 0 (durable dedup).
    let (s2, i2) = apply_pulled_fleet_control_store(
        store_ref,
        &db,
        &probe_ctx,
        &[lift_stop, engage_stop],
        &[ok_intent],
        "peer-sal",
        &attest_cfg,
        true,
    )
    .await;
    assert_eq!((s2, i2), (0, 0));
}
