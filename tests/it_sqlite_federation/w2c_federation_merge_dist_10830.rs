// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 2C — SQLite integration tests covering:
//! - `STD1-P1-1`: metadata-only federation merge writes no archive snapshot or `Supersede` leaf
//! - `STD1-P1-2`: consolidation colliding live dest archives prior row, unions provenance/citations, clears stale embedding, preserves `content_principal`
//! - `STD1-P1-3`: title-slot `insert_if_newer` gates `memory_kind`/`kind_provenance`/`source_uri`/`source_span` on `{newer}` and clears stale embedding on content overwrite
//! - `STD1-P1-4`: `merge_inbound` persists `kind_provenance` column + preserves `RESERVED_UPSERT_METADATA_KEYS` + sticky `reflection`/`persona` + atomic confidence tuple
//! - `DIST-P1-1`: Action DAG cycle check normalizes `requires`/`gated_by` vs `blocks`/`unlocks`
//! - `DIST-P1-3`: `expand_erasure_sentinel` preserves explicit `failed_at`, pre-erasure/skewed live row never cancels GDPR erasure, authorized `restore_archived` stamps `_local_restored_at`
//! - `DIST-P1-4`: commutative checkpoint conflict resolution, `lease_renew` rejects expired leases, `transition_leased` atomic lease+transition + clears `claimed_by` on `Pending`, `sweep_expired_leases_audited_requeued` + signed requeue op
//! - `NHI-P1-6`: `read_lineage_since` & `apply_inbound_lineage_record` replication (genesis + rotation + replay noop + equivocation reject + genesis anti-takeover + deferred unregistered)

use std::path::Path;
use std::sync::Arc;

use ai_memory::actions::LeasedTransitionOutcome;
use ai_memory::actions::{
    AddEdgeOutcome, add_edge, create as create_action, get as get_action, lease_acquire,
    lease_renew, sweep_expired_leases_audited_requeued, transition_leased,
};
use ai_memory::checkpoints::{
    InboundResolutionOutcome, apply_inbound_resolution, get as get_checkpoint,
    insert as create_checkpoint,
};
use ai_memory::config::ResolvedTtl;
use ai_memory::coordination_guard::ActingPrincipal;
use ai_memory::db;
use ai_memory::federation::push_dlq::{FederationDlqSink, SentinelExpansion, SqliteDlqSink};
use ai_memory::federation::sync::build_signed_lease_requeue_op;
use ai_memory::identity::keypair;
use ai_memory::identity::lineage::{InboundLineageOutcome, LineageRecord, WireLineageRecord};
use ai_memory::identity::sign::sign_succession;
use ai_memory::models::field_names::{
    ARCHIVE_REASON_CONSOLIDATE, ARCHIVE_REASON_FEDERATION_MERGE, LOCAL_RESTORED_AT,
};
use ai_memory::models::{
    Action, ActionState, Checkpoint, CheckpointState, Citation, ConditionType, ConfidenceSignals,
    ConfidenceSource, EdgeType, Memory, MemoryKind, SourceSpan, Tier,
};
use serde_json::json;

fn mem_fixture(id: &str, ns: &str, title: &str, content: &str, updated_at: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        created_at: "2026-06-01T00:00:00+00:00".to_string(),
        updated_at: updated_at.to_string(),
        metadata: json!({ "agent_id": "agent-w2c", "scope": "team" }),
        ..Memory::default()
    }
}

fn cite(uri: &str) -> Citation {
    Citation {
        uri: uri.to_string(),
        accessed_at: "2026-06-01T00:00:00+00:00".to_string(),
        hash: None,
        span: None,
    }
}

fn action_fixture(id: &str, ns: &str, title: &str, agent: &str, now: i64) -> Action {
    Action {
        id: id.to_string(),
        namespace: ns.to_string(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: title.to_string(),
        payload: json!({}),
        priority: 0,
        agent_id: Some(agent.to_string()),
        claimed_by: None,
        vector_clock: json!({}),
        metadata: json!({}),
        created_at: now,
        updated_at: now,
    }
}

fn checkpoint_fixture(
    id: &str,
    ns: &str,
    resolved_at: Option<i64>,
    by: Option<&str>,
    res: Option<&str>,
    state: CheckpointState,
) -> Checkpoint {
    Checkpoint {
        id: id.to_string(),
        namespace: ns.to_string(),
        title: format!("cp-{id}"),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state,
        created_by: "agent-creator".to_string(),
        resolved_by: by.map(str::to_string),
        resolution: res.map(str::to_string),
        resolution_note: None,
        signature: vec![1, 2, 3],
        resolver_pubkey: vec![4, 5, 6],
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at,
        metadata: json!({}),
    }
}

#[test]
fn std1_p1_1_sqlite_merge_gates_archive_snapshot_and_supersede_on_content_change() {
    let conn = db::open(Path::new(":memory:")).expect("open sqlite");
    let ns = "w2c-std1-p1-1";
    let id = "mem-std1-p1-1";
    let local = mem_fixture(id, ns, "t", "unchanged body", "2026-06-01T01:00:00+00:00");
    db::insert(&conn, &local).expect("insert local");

    // 1. Metadata-only newer remote merge (identical content) => NO archive snapshot.
    let mut meta_only = mem_fixture(id, ns, "t", "unchanged body", "2026-06-01T02:00:00+00:00");
    meta_only.tags = vec!["new-tag".to_string()];
    db::merge_inbound(&conn, &meta_only, false).expect("merge meta-only");
    let snap_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories WHERE id = ?1 AND archive_reason = ?2",
            rusqlite::params![id, ARCHIVE_REASON_FEDERATION_MERGE],
            |r| r.get(0),
        )
        .expect("count snapshots");
    assert_eq!(
        snap_count, 0,
        "metadata-only federation_merge must not write archive snapshot"
    );

    // 2. Content-changing newer remote merge => archive snapshot IS written.
    let content_changed = mem_fixture(id, ns, "t", "new body", "2026-06-01T03:00:00+00:00");
    db::merge_inbound(&conn, &content_changed, false).expect("merge content change");
    let snap_content: String = conn
        .query_row(
            "SELECT content FROM archived_memories WHERE id = ?1 AND archive_reason = ?2",
            rusqlite::params![id, ARCHIVE_REASON_FEDERATION_MERGE],
            |r| r.get(0),
        )
        .expect("snapshot must exist after content change");
    assert_eq!(snap_content, "unchanged body");
}

#[test]
fn std1_p1_2_sqlite_consolidate_colliding_dest_archives_unions_provenance_and_clears_embedding() {
    let conn = db::open(Path::new(":memory:")).expect("open sqlite");
    let ns = "w2c-std1-p1-2";

    let mut existing_dest = mem_fixture(
        "dest-existing",
        ns,
        "shared-summary",
        "prior summary body",
        "2026-06-01T01:00:00+00:00",
    );
    existing_dest.citations = vec![cite("https://example.com/dest")];
    existing_dest.metadata = json!({
        "agent_id": "agent-dest",
        "scope": "team",
        "derived_from": ["prior-src-0"],
        "consolidated_from_agents": ["agent-prior"],
        "content_principal": "agent:dest-principal"
    });
    db::insert(&conn, &existing_dest).expect("insert colliding dest");
    db::set_embedding(&conn, "dest-existing", &[0.5_f32, 0.5, 0.5, 0.5], "space-a")
        .expect("set dest embedding");

    let mut s1 = mem_fixture("src-1", ns, "s1", "source one", "2026-06-01T01:10:00+00:00");
    s1.citations = vec![cite("https://example.com/s1")];
    s1.metadata = json!({ "agent_id": "agent-s1", "scope": "team" });
    db::insert(&conn, &s1).expect("insert s1");

    let mut s2 = mem_fixture("src-2", ns, "s2", "source two", "2026-06-01T01:20:00+00:00");
    s2.citations = vec![
        cite("https://example.com/s2"),
        cite("https://example.com/dest"),
    ];
    s2.metadata = json!({ "agent_id": "agent-s2", "scope": "team" });
    db::insert(&conn, &s2).expect("insert s2");

    let out_id = db::consolidate(
        &conn,
        &["src-1".to_string(), "src-2".to_string()],
        "shared-summary",
        "fresh consolidated summary",
        ns,
        &Tier::Long,
        "consolidation",
        "agent-consolidator",
        true,
    )
    .expect("consolidate into colliding dest");
    assert_eq!(out_id, "dest-existing");

    let archived_body: String = conn
        .query_row(
            "SELECT content FROM archived_memories WHERE id = ?1 AND archive_reason = ?2",
            rusqlite::params!["dest-existing", ARCHIVE_REASON_CONSOLIDATE],
            |r| r.get(0),
        )
        .expect("colliding dest must be archived before overwrite");
    assert_eq!(archived_body, "prior summary body");

    let emb_is_null: bool = conn
        .query_row(
            "SELECT embedding IS NULL AND embedding_space IS NULL FROM memories WHERE id = ?1",
            rusqlite::params!["dest-existing"],
            |r| r.get(0),
        )
        .expect("check embedding");
    assert!(emb_is_null, "stale destination embedding must be cleared");

    let updated = db::get(&conn, "dest-existing")
        .expect("get dest")
        .expect("exists");
    assert_eq!(
        updated
            .metadata
            .get("content_principal")
            .and_then(|v| v.as_str()),
        Some("agent:dest-principal")
    );
    let derived: Vec<String> = serde_json::from_value(
        updated
            .metadata
            .get("derived_from")
            .cloned()
            .expect("derived_from"),
    )
    .expect("derived_from array");
    for expected in ["prior-src-0", "src-1", "src-2"] {
        assert!(
            derived.contains(&expected.to_string()),
            "missing {expected} in {derived:?}"
        );
    }
    let agents: Vec<String> = serde_json::from_value(
        updated
            .metadata
            .get("consolidated_from_agents")
            .cloned()
            .expect("consolidated_from_agents"),
    )
    .expect("agents array");
    for expected in ["agent-prior", "agent-dest", "agent-s1", "agent-s2"] {
        assert!(
            agents.contains(&expected.to_string()),
            "missing {expected} in {agents:?}"
        );
    }
    let cite_uris: Vec<&str> = updated.citations.iter().map(|c| c.uri.as_str()).collect();
    for expected in [
        "https://example.com/dest",
        "https://example.com/s1",
        "https://example.com/s2",
    ] {
        assert!(
            cite_uris.contains(&expected),
            "missing {expected} in {cite_uris:?}"
        );
    }
}

#[test]
fn std1_p1_3_sqlite_title_slot_gates_kind_provenance_source_and_clears_embedding() {
    let conn = db::open(Path::new(":memory:")).expect("open sqlite");
    let ns = "w2c-std1-p1-3";

    let mut local = mem_fixture(
        "local-id",
        ns,
        "slot-title",
        "local body",
        "2026-06-02T00:00:00+00:00",
    );
    local.memory_kind = MemoryKind::Reflection;
    local.source_uri = Some("https://local.example/doc".to_string());
    local.source_span = Some(SourceSpan { start: 10, end: 20 });
    local.metadata = json!({
        "agent_id": "agent-w2c",
        "scope": "team",
        "kind_provenance": "declared"
    });
    db::insert(&conn, &local).expect("insert local");
    db::set_embedding(&conn, "local-id", &[1.0_f32, 0.0, 0.0, 0.0], "space-a")
        .expect("set embedding");

    let mut older_remote = mem_fixture(
        "remote-old-id",
        ns,
        "slot-title",
        "stale remote body",
        "2026-06-01T00:00:00+00:00",
    );
    older_remote.memory_kind = MemoryKind::Observation;
    older_remote.source_uri = Some("https://stale.example/bad".to_string());
    older_remote.metadata = json!({
        "agent_id": "agent-w2c",
        "scope": "team",
        "kind_provenance": "regex"
    });
    db::insert_if_newer(&conn, &older_remote).expect("insert_if_newer older");
    let after_older = db::get(&conn, "local-id").expect("get").expect("exists");
    assert_eq!(after_older.content, "local body");
    assert_eq!(after_older.memory_kind, MemoryKind::Reflection);
    assert_eq!(
        after_older.source_uri.as_deref(),
        Some("https://local.example/doc")
    );
    let kp_col: Option<String> = conn
        .query_row(
            "SELECT kind_provenance FROM memories WHERE id = 'local-id'",
            [],
            |r| r.get(0),
        )
        .expect("kind_provenance");
    assert_eq!(kp_col.as_deref(), Some("declared"));

    let newer_remote = mem_fixture(
        "remote-new-id",
        ns,
        "slot-title",
        "newer remote body",
        "2026-06-03T00:00:00+00:00",
    );
    db::insert_if_newer(&conn, &newer_remote).expect("insert_if_newer newer");
    let emb_cleared: bool = conn
        .query_row(
            "SELECT embedding IS NULL AND embedding_dim IS NULL AND embedding_space IS NULL FROM memories WHERE id = 'local-id'",
            [],
            |r| r.get(0),
        )
        .expect("check embedding cleared");
    assert!(
        emb_cleared,
        "newer title-slot content overwrite must clear stale embedding"
    );
}

#[test]
fn std1_p1_4_sqlite_merge_persists_kind_provenance_and_sticky_kind() {
    let conn = db::open(Path::new(":memory:")).expect("open sqlite");
    let ns = "w2c-std1-p1-4";
    let id = "mem-kp";

    let mut local = mem_fixture(id, ns, "kp-title", "body-1", "2026-06-01T01:00:00+00:00");
    local.memory_kind = MemoryKind::Reflection;
    local.metadata = json!({
        "agent_id": "agent-w2c",
        "scope": "team",
        "kind_provenance": "declared"
    });
    db::insert(&conn, &local).expect("insert local");

    let mut remote = mem_fixture(id, ns, "kp-title", "body-2", "2026-06-01T02:00:00+00:00");
    remote.memory_kind = MemoryKind::Observation;
    remote.confidence = 0.9;
    remote.confidence_source = ConfidenceSource::Calibrated;
    remote.confidence_signals = Some(ConfidenceSignals {
        source_age_days: 1.0,
        atom_derivation: false,
        prior_corroboration_count: 5,
        freshness_factor: 0.9,
        baseline_per_source: 0.75,
    });
    remote.metadata = json!({
        "agent_id": "evil-agent",
        "scope": "team",
        "kind_provenance": "regex",
        "agent_pubkey": "FORGED_KEY"
    });
    db::merge_inbound(&conn, &remote, false).expect("merge_inbound");

    let merged = db::get(&conn, id).expect("get").expect("exists");
    assert_eq!(merged.memory_kind, MemoryKind::Reflection);
    assert!(merged.metadata.get("agent_pubkey").is_none());
    let kp_col: Option<String> = conn
        .query_row(
            "SELECT kind_provenance FROM memories WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .expect("kind_provenance col");
    assert_eq!(kp_col.as_deref(), Some("declared"));
}

#[test]
fn dist_p1_1_sqlite_action_dag_cycle_normalizes_requires_and_blocks() {
    let conn = db::open(Path::new(":memory:")).expect("open sqlite");
    for id in ["act-a", "act-b", "act-c"] {
        let a = action_fixture(
            id,
            "w2c-dag",
            &format!("action {id}"),
            "agent-w2c",
            1_700_000_000,
        );
        create_action(&conn, &a).expect("create action");
    }
    assert_eq!(
        add_edge(&conn, "act-a", "act-b", EdgeType::Requires, 1_700_000_001).expect("edge 1"),
        AddEdgeOutcome::Added
    );
    assert_eq!(
        add_edge(&conn, "act-a", "act-b", EdgeType::Blocks, 1_700_000_002).expect("edge 2"),
        AddEdgeOutcome::WouldCycle,
        "mixed requires + blocks must detect normalized dependency cycle"
    );
    assert_eq!(
        add_edge(&conn, "act-b", "act-c", EdgeType::GatedBy, 1_700_000_003).expect("edge 3"),
        AddEdgeOutcome::Added
    );
    assert_eq!(
        add_edge(&conn, "act-a", "act-c", EdgeType::Unlocks, 1_700_000_004).expect("edge 4"),
        AddEdgeOutcome::WouldCycle,
        "transitive mixed requires/gated_by/unlocks cycle must be rejected"
    );
}

#[tokio::test]
async fn dist_p1_3_sqlite_erasure_sentinel_preserves_failed_at_and_restore_epoch() {
    let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
    let _ = std::fs::create_dir_all(&base);
    let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
    let db_path = dir.path().join("dist_p1_3.db");
    let conn = db::open(&db_path).expect("open sqlite");
    let ns = "w2c-dist-p1-3";

    // 1. Live row with future-skewed `updated_at` and NO `_local_restored_at` must NOT supersede erasure.
    let skewed = mem_fixture(
        "mem-skewed",
        ns,
        "skewed",
        "should stay erased",
        "2026-06-10T00:00:00+00:00",
    );
    db::insert(&conn, &skewed).expect("insert skewed");
    // Seed a forget_tombstones row simulating a GDPR erasure while the stale/skewed row exists.
    conn.execute(
        "INSERT INTO forget_tombstones (memory_id, namespace, forgotten_at, agent_id) \
         VALUES ('mem-skewed', ?1, '2026-06-05T00:00:00+00:00', 'agent-w2c')",
        [ns],
    )
    .expect("seed tombstone");

    // 2. Authorized `restore_archived` stamps `_local_restored_at`.
    let live = mem_fixture(
        "mem-restored",
        ns,
        "restored",
        "body",
        "2026-06-01T00:00:00+00:00",
    );
    db::insert(&conn, &live).expect("insert live");
    assert!(db::archive_memory(&conn, "mem-restored", Some("test")).expect("archive"));
    assert!(db::restore_archived(&conn, "mem-restored").expect("restore"));
    let restored = db::get(&conn, "mem-restored")
        .expect("get")
        .expect("exists");
    assert!(
        restored
            .metadata
            .get(LOCAL_RESTORED_AT)
            .and_then(|v| v.as_str())
            .is_some(),
        "restore_archived must stamp _local_restored_at"
    );

    let db_handle = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path,
        ResolvedTtl::default(),
        false,
    )));
    let sink = SqliteDlqSink::new(db_handle.clone())
        .await
        .expect("sqlite dlq sink");
    let erasure_ts = "2026-06-05T00:00:00+00:00";

    // Skewed live row WITHOUT `_local_restored_at` must NOT cancel GDPR erasure!
    assert!(
        !sink
            .erasure_delete_superseded_by_restore("mem-skewed", erasure_ts)
            .await
            .expect("check skewed"),
        "pre-erasure/skewed live row without _local_restored_at must not supersede GDPR erasure"
    );

    // Authorized local restore (stamped with current `_local_restored_at` > `erasure_ts`) DOES supersede!
    assert!(
        sink.erasure_delete_superseded_by_restore("mem-restored", erasure_ts)
            .await
            .expect("check restored"),
        "authorized local restore after erasure must supersede prior erasure"
    );

    // 3. `expand_erasure_sentinel` preserves explicit `failed_at` on sentinel-to-delete conflict.
    let explicit_ts = "2026-06-02T12:34:56+00:00";
    let sentinel_row_id: i64 = {
        let lock = db_handle.lock().await;
        lock.0
            .execute(
                "INSERT INTO federation_push_dlq (memory_id, peer_id, payload_json, failed_at, last_error, attempt_count) \
                 VALUES ('mem-gone', 'peer-1', '{}', '2026-06-01T00:00:00+00:00', 'old', 0)",
                [],
            )
            .expect("seed existing delete");
        lock.0
            .execute(
                "INSERT INTO federation_push_dlq (memory_id, peer_id, payload_json, failed_at, last_error, attempt_count) \
                 VALUES ('__erasure__:mem-gone', '__erasure_outbox__', '{}', ?1, 'sentinel', 0)",
                [explicit_ts],
            )
            .expect("seed sentinel");
        lock.0.last_insert_rowid()
    };
    let expansion = sink
        .expand_erasure_sentinel(
            sentinel_row_id,
            0,
            "mem-gone",
            &["peer-1".to_string()],
            &json!({"deletions": ["mem-gone"]}),
            "sentinel",
        )
        .await
        .expect("expand sentinel");
    assert_eq!(expansion, SentinelExpansion::Expanded(1));
    let stored_failed_at: String = {
        let lock = db_handle.lock().await;
        lock.0
            .query_row(
                "SELECT failed_at FROM federation_push_dlq WHERE peer_id = 'peer-1' AND memory_id = 'mem-gone'",
                [],
                |r| r.get(0),
            )
            .expect("query failed_at")
    };
    assert_eq!(stored_failed_at, explicit_ts);
}

#[test]
fn dist_p1_4_sqlite_checkpoint_commutativity_lease_renew_and_requeue() {
    let cp_early = checkpoint_fixture(
        "cp-comm",
        "w2c-cp",
        Some(1_700_000_010),
        Some("agent-a"),
        Some("approve"),
        CheckpointState::Resolved,
    );
    let cp_late = checkpoint_fixture(
        "cp-comm",
        "w2c-cp",
        Some(1_700_000_020),
        Some("agent-b"),
        Some("reject"),
        CheckpointState::Resolved,
    );
    let pending = checkpoint_fixture(
        "cp-comm",
        "w2c-cp",
        None,
        None,
        None,
        CheckpointState::Pending,
    );

    let conn1 = db::open(Path::new(":memory:")).expect("open 1");
    create_checkpoint(&conn1, &pending).expect("seed 1");
    assert_eq!(
        apply_inbound_resolution(&conn1, &cp_early).expect("apply early"),
        InboundResolutionOutcome::Applied
    );
    assert_eq!(
        apply_inbound_resolution(&conn1, &cp_late).expect("apply late"),
        InboundResolutionOutcome::Conflict
    );

    let conn2 = db::open(Path::new(":memory:")).expect("open 2");
    create_checkpoint(&conn2, &pending).expect("seed 2");
    assert_eq!(
        apply_inbound_resolution(&conn2, &cp_late).expect("apply late first"),
        InboundResolutionOutcome::Applied
    );
    assert_eq!(
        apply_inbound_resolution(&conn2, &cp_early).expect("apply early second"),
        InboundResolutionOutcome::Applied
    );
    let r1 = get_checkpoint(&conn1, "cp-comm").expect("g1").expect("e1");
    let r2 = get_checkpoint(&conn2, "cp-comm").expect("g2").expect("e2");
    assert_eq!(r1.resolution, r2.resolution);
    assert_eq!(r1.resolved_by, r2.resolved_by);
    assert_eq!(r1.resolved_at, r2.resolved_at);

    let act = action_fixture(
        "act-lease-1",
        "w2c-lease",
        "lease-test",
        "agent-a",
        1_700_000_000,
    );
    create_action(&conn1, &act).expect("create action");
    lease_acquire(
        &conn1,
        "act-lease-1",
        "agent-a",
        1_700_000_000,
        1_700_000_100,
    )
    .expect("acquire");
    assert!(
        lease_renew(
            &conn1,
            "act-lease-1",
            "agent-a",
            1_700_000_100,
            1_700_000_200,
        )
        .expect("renew at expiry")
        .is_none(),
        "expired lease must not be zombie-renewed"
    );
    assert!(matches!(
        transition_leased(
            &conn1,
            "act-lease-1",
            ActingPrincipal::Authenticated("agent-b"),
            ActionState::Claimed,
            Some("agent-b"),
            1_700_000_050,
        )
        .expect("transition by non-holder"),
        LeasedTransitionOutcome::LeaseUnauthorized(_)
    ));
    lease_acquire(
        &conn1,
        "act-lease-1",
        "agent-a",
        1_700_000_200,
        1_700_000_500,
    )
    .expect("re-acquire");
    assert!(matches!(
        transition_leased(
            &conn1,
            "act-lease-1",
            ActingPrincipal::Authenticated("agent-a"),
            ActionState::Claimed,
            Some("agent-a"),
            1_700_000_210,
        )
        .expect("claim"),
        LeasedTransitionOutcome::Applied { .. }
    ));
    assert!(matches!(
        transition_leased(
            &conn1,
            "act-lease-1",
            ActingPrincipal::Authenticated("agent-a"),
            ActionState::Pending,
            Some("agent-a"),
            1_700_000_220,
        )
        .expect("unclaim"),
        LeasedTransitionOutcome::Applied { .. }
    ));
    let after_pending = get_action(&conn1, "act-lease-1")
        .expect("get")
        .expect("exists");
    assert_eq!(after_pending.state, ActionState::Pending);
    assert_eq!(
        after_pending.claimed_by, None,
        "transitioning to Pending must clear claimed_by"
    );

    assert!(matches!(
        transition_leased(
            &conn1,
            "act-lease-1",
            ActingPrincipal::Authenticated("agent-a"),
            ActionState::Claimed,
            Some("agent-a"),
            1_700_000_230,
        )
        .expect("re-claim"),
        LeasedTransitionOutcome::Applied { .. }
    ));
    let (swept, requeued) =
        sweep_expired_leases_audited_requeued(&conn1, 1_700_000_600).expect("sweep");
    assert_eq!(swept, 1);
    assert_eq!(requeued.len(), 1);
    assert_eq!(requeued[0].action_id, "act-lease-1");
    assert_eq!(requeued[0].namespace, "w2c-lease");
    let kp = keypair::generate("node-a").expect("kp");
    let op = build_signed_lease_requeue_op(
        Some(&kp),
        &requeued[0].action_id,
        &requeued[0].namespace,
        "node-a",
        1_700_000_600,
    );
    assert_eq!(op.from_state, ActionState::Claimed);
    assert_eq!(op.to_state, ActionState::Pending);
    assert_eq!(op.signature.len(), 64);
}

#[test]
fn nhi_p1_6_sqlite_lineage_replication_apply_idempotency_equivocation_and_anti_takeover() {
    let conn_src = db::open(Path::new(":memory:")).expect("open src");
    let conn_dst = db::open(Path::new(":memory:")).expect("open dst");

    let agent_id = "agent-nhi-p1-6";
    let k0 = keypair::generate(agent_id).expect("k0");
    let k1 = keypair::generate(agent_id).expect("k1");
    let k_evil = keypair::generate("evil").expect("k_evil");
    let recovery = keypair::generate("recovery").expect("recovery");

    db::register_agent(&conn_src, agent_id, "worker", &[]).expect("register src");

    let gen_rec = db::enroll_lineage(&conn_src, agent_id, &k0, Some(&recovery.public_base64()))
        .expect("enroll genesis");
    let rot_rec = LineageRecord::rotation(
        &gen_rec,
        &k1.public_base64(),
        Some(recovery.public_base64()),
        "2026-06-01T01:00:00+00:00",
    )
    .expect("mint rotation");
    let rot_sig = sign_succession(&k0, &rot_rec.to_signable()).expect("sign rotation");
    db::append_lineage_record(&conn_src, agent_id, &rot_rec, &rot_sig).expect("append rotation");

    let exported = db::read_lineage_since(&conn_src, None, 100).expect("read_lineage_since");
    assert_eq!(exported.len(), 2);
    assert_eq!(exported[0].epoch, 0);
    assert_eq!(exported[1].epoch, 1);

    assert_eq!(
        db::apply_inbound_lineage_record(&conn_dst, &exported[0]).expect("apply before reg"),
        InboundLineageOutcome::DeferredUnregistered
    );

    db::register_agent(&conn_dst, agent_id, "worker", &[]).expect("register dst");
    // #10830 (`NHI-P1-6` / `#3464`) — unanchored TOFU genesis over federation
    // MUST be refused fail-closed when neither bound pubkey nor enrolled key anchors K0.
    assert!(matches!(
        db::apply_inbound_lineage_record(&conn_dst, &exported[0]).expect("unanchored tofu"),
        InboundLineageOutcome::Rejected(_)
    ));

    // Anchor K0 locally on destination (simulating out-of-band / possession-proved
    // binding), then federated genesis + rotation MUST apply cleanly.
    let bind_proof =
        ai_memory::identity::pubkey_bind::PossessionProof::from_verified_lineage_succession(
            agent_id,
            &k0.public_base64(),
            &k0.public_base64(),
        )
        .expect("proof");
    db::bind_agent_pubkey(&conn_dst, agent_id, &k0.public_base64(), bind_proof)
        .expect("bind K0 anchor");
    assert_eq!(
        db::apply_inbound_lineage_record(&conn_dst, &exported[0]).expect("apply gen"),
        InboundLineageOutcome::Applied
    );
    assert_eq!(
        db::apply_inbound_lineage_record(&conn_dst, &exported[1]).expect("apply rot"),
        InboundLineageOutcome::Applied
    );
    assert_eq!(
        db::agent_pubkey(&conn_dst, agent_id)
            .expect("bound key")
            .as_deref(),
        Some(k1.public_base64().as_str()),
        "replicated rotation must update destination's bound agent_pubkey to K1"
    );

    assert_eq!(
        db::apply_inbound_lineage_record(&conn_dst, &exported[1]).expect("replay"),
        InboundLineageOutcome::Noop
    );

    let evil_rot = LineageRecord::rotation(
        &gen_rec,
        &k_evil.public_base64(),
        Some(recovery.public_base64()),
        "2026-06-01T01:00:00+00:00",
    )
    .expect("mint evil rot");
    let evil_sig = sign_succession(&k0, &evil_rot.to_signable()).expect("sign evil");
    let evil_wire = WireLineageRecord::from_record(&evil_rot, &evil_sig, None);
    assert!(matches!(
        db::apply_inbound_lineage_record(&conn_dst, &evil_wire).expect("equivocate"),
        InboundLineageOutcome::Rejected(_)
    ));

    // Non-monotonic `not_before` on rotation must be rejected fail-closed
    // (mutate `not_before` directly so `LineageRecord::rotation` does not clamp it).
    let mut backdated_rot = LineageRecord::rotation(
        &rot_rec,
        &k_evil.public_base64(),
        Some(recovery.public_base64()),
        "2026-06-01T01:00:00+00:00",
    )
    .expect("mint backdated");
    backdated_rot.not_before = "2020-01-01T00:00:00+00:00".to_string();
    let backdated_sig = sign_succession(&k1, &backdated_rot.to_signable()).expect("sign backdated");
    let backdated_wire = WireLineageRecord::from_record(&backdated_rot, &backdated_sig, None);
    assert!(
        db::append_lineage_record(&conn_dst, agent_id, &backdated_rot, &backdated_sig).is_err(),
        "append_lineage_record must reject non-monotonic not_before"
    );
    assert!(matches!(
        db::apply_inbound_lineage_record(&conn_dst, &backdated_wire).expect("backdated"),
        InboundLineageOutcome::Rejected(_)
    ));

    // Forged genesis (`predecessor = K_evil, successor = K0, signed(K_evil)`)
    // must be rejected fail-closed on BOTH `append_lineage_record` and
    // `apply_inbound_lineage_record` even when `K0` is bound on `_agents`.
    let conn_forge = db::open(Path::new(":memory:")).expect("open forge");
    db::register_agent(&conn_forge, agent_id, "worker", &[]).expect("register forge");
    let bind_proof_forge =
        ai_memory::identity::pubkey_bind::PossessionProof::from_verified_lineage_succession(
            agent_id,
            &k0.public_base64(),
            &k0.public_base64(),
        )
        .expect("proof forge");
    db::bind_agent_pubkey(&conn_forge, agent_id, &k0.public_base64(), bind_proof_forge)
        .expect("bind K0 forge");
    let mut forged_gen = LineageRecord::genesis(
        agent_id,
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    forged_gen.predecessor_pubkey_b64 = k_evil.public_base64();
    let forged_gen_sig = sign_succession(&k_evil, &forged_gen.to_signable()).expect("sign forged");
    assert!(
        db::append_lineage_record(&conn_forge, agent_id, &forged_gen, &forged_gen_sig).is_err(),
        "append_lineage_record must refuse mismatched predecessor/successor genesis"
    );
    let forged_gen_wire = WireLineageRecord::from_record(&forged_gen, &forged_gen_sig, None);
    assert!(matches!(
        db::apply_inbound_lineage_record(&conn_forge, &forged_gen_wire).expect("forged gen"),
        InboundLineageOutcome::Rejected(_)
    ));

    // Non-zero epoch genesis must be rejected fail-closed.
    let mut bad_epoch_gen = LineageRecord::genesis(
        agent_id,
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    bad_epoch_gen.epoch = 5;
    let bad_epoch_sig = sign_succession(&k0, &bad_epoch_gen.to_signable()).expect("sign bad epoch");
    assert!(
        db::append_lineage_record(&conn_forge, agent_id, &bad_epoch_gen, &bad_epoch_sig).is_err(),
        "genesis with epoch != 0 must be refused"
    );

    // Record-stop error must propagate as `Err`, NOT `Ok(Rejected(_))`.
    ai_memory::storage::record_stop::actuate_sqlite(&conn_forge, true, "operator", "test-stop")
        .expect("engage stop");
    assert!(
        db::apply_inbound_lineage_record(&conn_forge, &exported[0]).is_err(),
        "record-stop must propagate as Err from SQLite apply_inbound_lineage_record"
    );

    let conn_victim = db::open(Path::new(":memory:")).expect("open victim");
    db::register_agent(&conn_victim, agent_id, "worker", &[]).expect("register victim");
    db::enroll_lineage(&conn_victim, agent_id, &k0, Some(&recovery.public_base64()))
        .expect("enroll victim");
    let evil_gen = LineageRecord::genesis(
        agent_id,
        &k_evil.public_base64(),
        Some(recovery.public_base64()),
        "2026-06-01T00:00:00+00:00",
    );
    let evil_gen_sig = sign_succession(&k_evil, &evil_gen.to_signable()).expect("sign evil gen");
    let evil_gen_wire = WireLineageRecord::from_record(&evil_gen, &evil_gen_sig, None);
    assert!(matches!(
        db::apply_inbound_lineage_record(&conn_victim, &evil_gen_wire).expect("takeover"),
        InboundLineageOutcome::Rejected(_)
    ));
}

#[test]
fn dist_p1_3_local_restored_at_spoofing_stripped_on_wire_insert_and_update() {
    let conn = db::open(Path::new(":memory:")).expect("open");
    let mut inbound = mem_fixture(
        "mem-spoof-wire",
        "w2c-spoof",
        "spoof-wire",
        "body",
        "2026-06-01T00:00:00+00:00",
    );
    inbound.metadata = json!({
        "agent_id": "agent-spoof",
        (LOCAL_RESTORED_AT): "2099-01-01T00:00:00+00:00"
    });
    assert!(
        ai_memory::models::crdt_merge::normalise_inbound_node_local_overlay(&mut inbound),
        "normalise_inbound_node_local_overlay must strip wire _local_restored_at"
    );
    assert!(inbound.metadata.get(LOCAL_RESTORED_AT).is_none());

    // Local insert must strip caller-supplied `_local_restored_at`.
    let mut caller_mem = mem_fixture(
        "mem-spoof-insert",
        "w2c-spoof",
        "spoof-insert",
        "body",
        "2026-06-01T00:00:00+00:00",
    );
    caller_mem.metadata = json!({
        "agent_id": "agent-spoof",
        (LOCAL_RESTORED_AT): "2099-01-01T00:00:00+00:00"
    });
    let id = db::insert(&conn, &caller_mem).expect("insert");
    let stored = db::get(&conn, &id).expect("get").expect("exists");
    assert!(
        stored.metadata.get(LOCAL_RESTORED_AT).is_none(),
        "local insert must strip caller-supplied _local_restored_at"
    );

    // Local update must also strip caller-forged `_local_restored_at`.
    let forged_meta = json!({
        "agent_id": "agent-spoof",
        (LOCAL_RESTORED_AT): "2099-01-01T00:00:00+00:00"
    });
    let _ = db::update_with_expected_version(
        &conn,
        &id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&forged_meta),
        None,
        Some(stored.version),
        None,
    )
    .expect("update");
    let updated = db::get(&conn, &id).expect("get").expect("exists");
    assert!(
        updated.metadata.get(LOCAL_RESTORED_AT).is_none(),
        "local update must strip caller-forged _local_restored_at"
    );

    // Local `insert_with_conflict(..., ConflictMode::Error)` (`turn_capture.rs`)
    // must also strip caller-supplied `_local_restored_at` via `derive_insert_metadata`.
    let mut conflict_mem = mem_fixture(
        "mem-spoof-conflict-err",
        "w2c-spoof",
        "spoof-conflict-err",
        "body",
        "2026-06-01T00:00:00+00:00",
    );
    conflict_mem.metadata = json!({
        "agent_id": "agent-spoof",
        (LOCAL_RESTORED_AT): "2099-01-01T00:00:00+00:00"
    });
    let conflict_id = db::insert_with_conflict(&conn, &conflict_mem, db::ConflictMode::Error)
        .expect("insert_with_conflict(Error)");
    let stored_conflict = db::get(&conn, &conflict_id).expect("get").expect("exists");
    assert!(
        stored_conflict.metadata.get(LOCAL_RESTORED_AT).is_none(),
        "insert_with_conflict(ConflictMode::Error) must strip caller-supplied _local_restored_at"
    );
}

#[test]
fn dist_p1_4_checkpoint_3_replica_convergence_when_resolved_at_differs_for_same_verdict() {
    let base_cp = Checkpoint {
        id: "cp-3rep".to_string(),
        namespace: "w2c-cp3".to_string(),
        title: "3-replica".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Resolved,
        created_by: "agent-0".to_string(),
        resolved_by: Some("ag-a".to_string()),
        resolution: Some("approve".to_string()),
        resolution_note: None,
        signature: vec![1, 2, 3],
        resolver_pubkey: vec![4, 5, 6],
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at: Some(1_700_000_200),
        metadata: json!({}),
    };
    let mut cp_a_early = base_cp.clone();
    cp_a_early.resolved_at = Some(1_700_000_100);
    let mut cp_c_mid = base_cp.clone();
    cp_c_mid.resolved_by = Some("ag-b".to_string());
    cp_c_mid.resolution = Some("reject".to_string());
    cp_c_mid.resolved_at = Some(1_700_000_150);

    // Every delivery permutation across 3 replicas must converge to `(approve, t=100)`.
    let permutations = [
        [&base_cp, &cp_a_early, &cp_c_mid],
        [&base_cp, &cp_c_mid, &cp_a_early],
        [&cp_c_mid, &base_cp, &cp_a_early],
        [&cp_a_early, &cp_c_mid, &base_cp],
    ];
    for order in permutations {
        let conn = db::open(Path::new(":memory:")).expect("open");
        for cp in order {
            let _ = apply_inbound_resolution(&conn, cp).expect("apply");
        }
        let final_cp = get_checkpoint(&conn, "cp-3rep")
            .expect("get")
            .expect("exists");
        assert_eq!(final_cp.resolution.as_deref(), Some("approve"));
        assert_eq!(final_cp.resolved_at, Some(1_700_000_100));
    }

    // `Option<&str>` None vs Some("") must be strictly ordered (never collapsed):
    // both arrival orders converge to `resolved_by == None` (since None < Some("")).
    let mut cp_none = base_cp.clone();
    cp_none.id = "cp-opt-1".to_string();
    cp_none.resolved_by = None;
    let mut cp_empty = cp_none.clone();
    cp_empty.resolved_by = Some(String::new());
    for pair in [[&cp_none, &cp_empty], [&cp_empty, &cp_none]] {
        let conn = db::open(Path::new(":memory:")).expect("open");
        for cp in pair {
            let _ = apply_inbound_resolution(&conn, cp).expect("apply");
        }
        let final_cp = get_checkpoint(&conn, "cp-opt-1")
            .expect("get")
            .expect("exists");
        assert_eq!(final_cp.resolved_by, None);
    }
}
