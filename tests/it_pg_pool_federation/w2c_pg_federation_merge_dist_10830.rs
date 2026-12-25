// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Patch 5 Wave 2C — live PostgreSQL integration tests covering:
//! - `STD1-P1-1`: PG `merge_inbound_authorized` gates archive snapshot + `Supersede` on `content_changed`
//! - `STD1-P1-2`: PG `consolidate` colliding live dest archives prior row, unions provenance/citations, clears stale embedding
//! - `STD1-P1-3`: PG `apply_remote_memory_outcome` title-slot gates `memory_kind`/`kind_provenance`/`source_uri`/`source_span` on `{newer}` and clears stale embedding on content overwrite
//! - `STD1-P1-4`: PG `merge_inbound` persists `kind_provenance` column + sticky `reflection`/`persona` + atomic confidence tuple
//! - `DIST-P1-1`: PG `action_add_edge` catches mixed `requires` + `blocks` cycles
//! - `DIST-P1-3`: PG `archive_restore` stamps `_local_restored_at` + `PostgresDlqSink::expand_erasure_sentinel` preserves explicit `failed_at` & checks restore epoch
//! - `DIST-P1-4`: PG commutative checkpoint conflict resolution, `lease_renew` rejects expired leases, `action_transition_leased` clears `claimed_by` on `Pending`, `lease_sweep_expired_requeued`
//! - `NHI-P1-6`: PG `list_lineage_records_since` & `apply_inbound_lineage_record` (genesis/rotation/noop/equivocation/deferred)

use std::sync::Arc;

use ai_memory::federation::push_dlq::{FederationDlqSink, PostgresDlqSink, SentinelExpansion};
use ai_memory::identity::keypair;
use ai_memory::identity::lineage::{InboundLineageOutcome, LineageRecord, WireLineageRecord};
use ai_memory::identity::sign::sign_succession;
use ai_memory::models::field_names::{
    ARCHIVE_REASON_CONSOLIDATE, ARCHIVE_REASON_FEDERATION_MERGE, LOCAL_RESTORED_AT,
};
use ai_memory::models::{
    Action, ActionState, AgentRegistration, Checkpoint, CheckpointState, Citation, ConditionType,
    EdgeType, Memory, MemoryKind, SourceSpan, Tier,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::sal_workflows::{InboundResolutionOutcome, LeasedTransitionOutcome};
use ai_memory::store::{
    CallerContext, MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCognition,
    MemoryStoreCoordination, MemoryStoreCore, MemoryStoreFederation, MemoryStoreIdentity,
};
use serde_json::json;

async fn connect_pg() -> Option<PostgresStore> {
    let url = std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()?;
    Some(PostgresStore::connect(&url).await.expect("connect pg"))
}

fn uniq(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

fn pg_mem(id: &str, ns: &str, title: &str, content: &str, updated_at: &str, agent: &str) -> Memory {
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        created_at: "2026-06-01T00:00:00+00:00".to_string(),
        updated_at: updated_at.to_string(),
        metadata: json!({ "agent_id": agent, "scope": "team" }),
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

fn pg_action(id: &str, ns: &str, title: &str, agent: &str, now: i64) -> Action {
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

#[tokio::test]
async fn w2c_pg_std1_p1_1_and_4_merge_snapshot_gate_and_kind_provenance() {
    let Some(store) = connect_pg().await else {
        eprintln!("SKIP: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let agent = uniq("ag-p1-1");
    let ns = uniq("ns-p1-1");
    let id = uniq("mem-p1-1");
    let ctx = CallerContext::for_admin(&agent);

    let mut local = pg_mem(
        &id,
        &ns,
        "title-1",
        "same body",
        "2026-06-01T01:00:00+00:00",
        &agent,
    );
    local.memory_kind = MemoryKind::Reflection;
    local.metadata = json!({
        "agent_id": agent,
        "scope": "team",
        "kind_provenance": "declared"
    });
    store.store(&ctx, &local).await.expect("seed local");

    let mut meta_only = pg_mem(
        &id,
        &ns,
        "title-1",
        "same body",
        "2026-06-01T02:00:00+00:00",
        &agent,
    );
    meta_only.tags = vec!["tag-1".to_string()];
    meta_only.memory_kind = MemoryKind::Observation;
    meta_only.metadata = json!({
        "agent_id": "evil-remote",
        "scope": "team",
        "kind_provenance": "regex",
        "agent_pubkey": "FORGED_PUBKEY"
    });
    store
        .merge_inbound(&ctx, &meta_only, false)
        .await
        .expect("merge meta-only");
    let snap_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM archived_memories WHERE id = $1 AND archive_reason = $2",
    )
    .bind(&id)
    .bind(ARCHIVE_REASON_FEDERATION_MERGE)
    .fetch_one(store.pool())
    .await
    .expect("count snapshots");
    assert_eq!(
        snap_count, 0,
        "PG metadata-only merge must not archive snapshot"
    );

    let kp: Option<String> =
        sqlx::query_scalar("SELECT kind_provenance FROM memories WHERE id = $1")
            .bind(&id)
            .fetch_one(store.pool())
            .await
            .expect("query kind_provenance");
    assert_eq!(kp.as_deref(), Some("declared"));
    let live = store.get(&ctx, &id).await.expect("get live");
    assert_eq!(live.memory_kind, MemoryKind::Reflection);
    assert!(live.metadata.get("agent_pubkey").is_none());

    let changed = pg_mem(
        &id,
        &ns,
        "title-1",
        "changed body",
        "2026-06-01T03:00:00+00:00",
        &agent,
    );
    store
        .merge_inbound(&ctx, &changed, false)
        .await
        .expect("merge changed");
    let snap_body: String = sqlx::query_scalar(
        "SELECT content FROM archived_memories WHERE id = $1 AND archive_reason = $2",
    )
    .bind(&id)
    .bind(ARCHIVE_REASON_FEDERATION_MERGE)
    .fetch_one(store.pool())
    .await
    .expect("snapshot must exist after content change");
    assert_eq!(snap_body, "same body");
}

#[tokio::test]
async fn w2c_pg_std1_p1_2_consolidate_colliding_dest_archives_and_unions() {
    let Some(store) = connect_pg().await else {
        eprintln!("SKIP: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let agent = uniq("ag-p1-2");
    let ns = uniq("ns-p1-2");
    let dest_id = uniq("dest-p1-2");
    let s1_id = uniq("s1-p1-2");
    let s2_id = uniq("s2-p1-2");
    let ctx = CallerContext::for_admin(&agent);

    let mut dest = pg_mem(
        &dest_id,
        &ns,
        "cons-title",
        "old summary",
        "2026-06-01T01:00:00+00:00",
        &agent,
    );
    dest.citations = vec![cite("https://example.com/c-dest")];
    dest.metadata = json!({
        "agent_id": agent,
        "scope": "team",
        "derived_from": ["prior-0"],
        "consolidated_from_agents": ["prior-ag"],
        "content_principal": "agent:dest-p"
    });
    store.store(&ctx, &dest).await.expect("seed dest");

    let mut s1 = pg_mem(
        &s1_id,
        &ns,
        "s1",
        "source 1",
        "2026-06-01T01:10:00+00:00",
        "ag-s1",
    );
    s1.citations = vec![cite("https://example.com/c-s1")];
    store.store(&ctx, &s1).await.expect("seed s1");

    let mut s2 = pg_mem(
        &s2_id,
        &ns,
        "s2",
        "source 2",
        "2026-06-01T01:20:00+00:00",
        "ag-s2",
    );
    s2.citations = vec![cite("https://example.com/c-s2")];
    store.store(&ctx, &s2).await.expect("seed s2");

    let out_id = store
        .consolidate(
            &ctx,
            &[s1_id.clone(), s2_id.clone()],
            "cons-title",
            "new consolidated body",
            &ns,
            &Tier::Long,
            "consolidation",
            &agent,
        )
        .await
        .expect("pg consolidate");
    assert_eq!(out_id, dest_id);

    let arch_body: String = sqlx::query_scalar(
        "SELECT content FROM archived_memories WHERE id = $1 AND archive_reason = $2",
    )
    .bind(&dest_id)
    .bind(ARCHIVE_REASON_CONSOLIDATE)
    .fetch_one(store.pool())
    .await
    .expect("colliding dest archived on PG");
    assert_eq!(arch_body, "old summary");

    let updated = store.get(&ctx, &dest_id).await.expect("get dest");
    assert_eq!(
        updated
            .metadata
            .get("content_principal")
            .and_then(|v| v.as_str()),
        Some("agent:dest-p")
    );
    let derived: Vec<String> =
        serde_json::from_value(updated.metadata["derived_from"].clone()).expect("derived_from");
    for exp in ["prior-0", s1_id.as_str(), s2_id.as_str()] {
        assert!(
            derived.contains(&exp.to_string()),
            "missing {exp} in {derived:?}"
        );
    }
    let cite_uris: Vec<&str> = updated.citations.iter().map(|c| c.uri.as_str()).collect();
    for exp in [
        "https://example.com/c-dest",
        "https://example.com/c-s1",
        "https://example.com/c-s2",
    ] {
        assert!(
            cite_uris.contains(&exp),
            "missing citation {exp} in {cite_uris:?}"
        );
    }
}

#[tokio::test]
async fn w2c_pg_std1_p1_3_title_slot_gates_kind_and_clears_embedding() {
    let Some(store) = connect_pg().await else {
        eprintln!("SKIP: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let agent = uniq("ag-p1-3");
    let ns = uniq("ns-p1-3");
    let local_id = uniq("loc-p1-3");
    let ctx = CallerContext::for_admin(&agent);

    let mut local = pg_mem(
        &local_id,
        &ns,
        "slot-pg",
        "local content",
        "2026-06-02T00:00:00+00:00",
        &agent,
    );
    local.memory_kind = MemoryKind::Reflection;
    local.source_uri = Some("https://pg-local.example".to_string());
    local.source_span = Some(SourceSpan { start: 1, end: 5 });
    local.metadata = json!({ "agent_id": agent, "scope": "team", "kind_provenance": "declared" });
    store.store(&ctx, &local).await.expect("seed local");

    let mut older = pg_mem(
        &uniq("rem-old"),
        &ns,
        "slot-pg",
        "older",
        "2026-06-01T00:00:00+00:00",
        &agent,
    );
    older.memory_kind = MemoryKind::Observation;
    older.source_uri = Some("https://stale.example".to_string());
    older.metadata = json!({ "agent_id": agent, "scope": "team", "kind_provenance": "regex" });
    store
        .apply_remote_memory(&ctx, &older)
        .await
        .expect("apply older");
    let got = store.get(&ctx, &local_id).await.expect("get");
    assert_eq!(got.memory_kind, MemoryKind::Reflection);
    assert_eq!(got.source_uri.as_deref(), Some("https://pg-local.example"));

    sqlx::query("UPDATE memories SET embedding_space = 'space-old' WHERE id = $1")
        .bind(&local_id)
        .execute(store.pool())
        .await
        .expect("stamp embedding_space");
    let newer = pg_mem(
        &uniq("rem-new"),
        &ns,
        "slot-pg",
        "newer content",
        "2026-06-03T00:00:00+00:00",
        &agent,
    );
    store
        .apply_remote_memory(&ctx, &newer)
        .await
        .expect("apply newer");
    let emb_space: Option<String> =
        sqlx::query_scalar("SELECT embedding_space FROM memories WHERE id = $1")
            .bind(&local_id)
            .fetch_one(store.pool())
            .await
            .expect("query embedding_space");
    assert!(
        emb_space.is_none(),
        "PG title-slot content overwrite must clear stale embedding_space"
    );
}

#[tokio::test]
async fn w2c_pg_dist_p1_1_3_4_dag_erasure_checkpoint_and_leases() {
    let Some(store) = connect_pg().await else {
        eprintln!("SKIP: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let agent = uniq("ag-dist");
    let ns = uniq("ns-dist");
    let ctx = CallerContext::for_admin(&agent);

    let a1 = pg_action(&uniq("a1"), &ns, "act-1", &agent, 1_700_000_000);
    let a2 = pg_action(&uniq("a2"), &ns, "act-2", &agent, 1_700_000_000);
    store.action_create(&ctx, &a1).await.expect("create a1");
    store.action_create(&ctx, &a2).await.expect("create a2");
    assert!(
        store
            .action_add_edge(&ctx, &a1.id, &a2.id, EdgeType::Requires, 1_700_000_001)
            .await
            .is_ok()
    );
    assert!(
        store
            .action_add_edge(&ctx, &a1.id, &a2.id, EdgeType::Blocks, 1_700_000_002)
            .await
            .is_err(),
        "PG action_add_edge must reject normalized requires+blocks cycle"
    );

    let mid = uniq("mem-rest");
    let m = pg_mem(
        &mid,
        &ns,
        "rest-pg",
        "body",
        "2026-06-01T00:00:00+00:00",
        &agent,
    );
    store.store(&ctx, &m).await.expect("store");
    assert_eq!(
        store
            .archive_by_ids(&ctx, std::slice::from_ref(&mid), Some("test"))
            .await
            .expect("archive"),
        1
    );
    assert!(store.archive_restore(&ctx, &mid).await.expect("restore"));
    let restored = store.get(&ctx, &mid).await.expect("get restored");
    assert!(
        restored
            .metadata
            .get(LOCAL_RESTORED_AT)
            .and_then(|v| v.as_str())
            .is_some(),
        "PG archive_restore must stamp _local_restored_at"
    );

    let store = Arc::new(store);
    let sink = PostgresDlqSink::new(Arc::clone(&store));
    let peer = uniq("peer-dlq");
    let gone_id = uniq("mem-gone");
    let explicit_ts = chrono::DateTime::parse_from_rfc3339("2026-06-02T09:00:00+00:00")
        .expect("ts")
        .with_timezone(&chrono::Utc);
    sqlx::query(
        "INSERT INTO federation_push_dlq (memory_id, peer_id, payload_json, failed_at, last_error, attempt_count) \
         VALUES ($1, $2, '{}'::jsonb, '2026-06-01T00:00:00+00:00'::timestamptz, 'old', 0)",
    )
    .bind(&gone_id)
    .bind(&peer)
    .execute(store.pool())
    .await
    .expect("seed existing delete");
    let sentinel_row_id: i64 = sqlx::query_scalar(
        "INSERT INTO federation_push_dlq (memory_id, peer_id, payload_json, failed_at, last_error, attempt_count) \
         VALUES ($1, '__erasure_outbox__', '{}'::jsonb, $2, 'sentinel', 0) RETURNING id",
    )
    .bind(format!("__erasure__:{gone_id}"))
    .bind(explicit_ts)
    .fetch_one(store.pool())
    .await
    .expect("seed sentinel");
    let exp = sink
        .expand_erasure_sentinel(
            sentinel_row_id,
            0,
            &gone_id,
            std::slice::from_ref(&peer),
            &json!({"deletions": [gone_id]}),
            "sentinel",
        )
        .await
        .expect("expand");
    assert_eq!(exp, SentinelExpansion::Expanded(1));
    let failed_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT failed_at FROM federation_push_dlq WHERE peer_id = $1 AND memory_id = $2",
    )
    .bind(&peer)
    .bind(&gone_id)
    .fetch_one(store.pool())
    .await
    .expect("failed_at");
    assert_eq!(failed_at, explicit_ts);

    let cp_id = uniq("cp-pg");
    let cp_late = Checkpoint {
        id: cp_id.clone(),
        namespace: ns.clone(),
        title: "pg-cp".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Resolved,
        created_by: agent.clone(),
        resolved_by: Some("ag-b".to_string()),
        resolution: Some("reject".to_string()),
        resolution_note: None,
        signature: vec![9, 9],
        resolver_pubkey: vec![8, 8],
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at: Some(1_700_000_050),
        metadata: json!({}),
    };
    let mut cp_early = cp_late.clone();
    cp_early.resolution = Some("approve".to_string());
    cp_early.resolved_by = Some("ag-a".to_string());
    cp_early.resolved_at = Some(1_700_000_010);
    assert_eq!(
        store
            .apply_remote_checkpoint_resolution(&ctx, &cp_late)
            .await
            .expect("late"),
        InboundResolutionOutcome::Applied
    );
    assert_eq!(
        store
            .apply_remote_checkpoint_resolution(&ctx, &cp_early)
            .await
            .expect("early"),
        InboundResolutionOutcome::Applied
    );
    let final_cp = store
        .checkpoint_get(&ctx, &cp_id)
        .await
        .expect("get cp")
        .expect("exists");
    assert_eq!(final_cp.resolution.as_deref(), Some("approve"));

    store
        .lease_acquire(&ctx, &a1.id, &agent, 1_700_000_000, 1_700_000_100)
        .await
        .expect("acq");
    assert!(
        store
            .lease_renew(&ctx, &a1.id, &agent, 1_700_000_100, 1_700_000_200)
            .await
            .is_err(),
        "PG lease_renew must reject expired lease"
    );
    store
        .lease_acquire(&ctx, &a1.id, &agent, 1_700_000_200, 1_700_000_500)
        .await
        .expect("re-acq");
    assert!(matches!(
        store
            .action_transition_leased(
                &ctx,
                &a1.id,
                ActionState::Claimed,
                Some(&agent),
                1_700_000_210,
            )
            .await
            .expect("claim"),
        LeasedTransitionOutcome::Applied { .. }
    ));
    assert!(matches!(
        store
            .action_transition_leased(
                &ctx,
                &a1.id,
                ActionState::Pending,
                Some(&agent),
                1_700_000_220,
            )
            .await
            .expect("pending"),
        LeasedTransitionOutcome::Applied { .. }
    ));
    let a1_now = store
        .action_get(&ctx, &a1.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        a1_now.claimed_by, None,
        "PG Pending transition must clear claimed_by"
    );
    assert!(matches!(
        store
            .action_transition_leased(
                &ctx,
                &a1.id,
                ActionState::Claimed,
                Some(&agent),
                1_700_000_230,
            )
            .await
            .expect("re-claim"),
        LeasedTransitionOutcome::Applied { .. }
    ));
    let (swept, requeued) = store
        .lease_sweep_expired_requeued(1_700_000_600)
        .await
        .expect("sweep");
    assert!(swept >= 1);
    assert!(
        requeued
            .iter()
            .any(|r| r.action_id == a1.id && r.namespace == ns)
    );
}

#[tokio::test]
async fn w2c_pg_nhi_p1_6_lineage_replication_apply_list_and_guards() {
    let Some(store) = connect_pg().await else {
        eprintln!("SKIP: AI_MEMORY_TEST_POSTGRES_URL unset");
        return;
    };
    let agent_id = uniq("ag-nhi-pg");
    let ctx = CallerContext::for_admin(&agent_id);
    let k0 = keypair::generate(&agent_id).expect("k0");
    let k1 = keypair::generate(&agent_id).expect("k1");
    let k_evil = keypair::generate("evil").expect("k_evil");
    let rec_kp = keypair::generate("recovery").expect("rec_kp");

    let gen_rec = LineageRecord::genesis(
        &agent_id,
        &k0.public_base64(),
        Some(rec_kp.public_base64()),
        "2026-06-01T00:00:00+00:00",
    );
    let gen_sig = sign_succession(&k0, &gen_rec.to_signable()).expect("sign gen");
    let gen_wire = WireLineageRecord::from_record(&gen_rec, &gen_sig, None);

    assert_eq!(
        store
            .apply_inbound_lineage_record(&ctx, &gen_wire)
            .await
            .expect("defer"),
        InboundLineageOutcome::DeferredUnregistered
    );

    store
        .register_agent(
            &ctx,
            &AgentRegistration {
                agent_id: agent_id.clone(),
                agent_type: "worker".to_string(),
                capabilities: vec![],
                registered_at: "2026-06-01T00:00:00+00:00".to_string(),
                last_seen_at: "2026-06-01T00:00:00+00:00".to_string(),
            },
        )
        .await
        .expect("register");
    // #10830 (`NHI-P1-6` / `#3464`) — unanchored TOFU genesis over federation
    // MUST be refused fail-closed on Postgres.
    assert!(matches!(
        store
            .apply_inbound_lineage_record(&ctx, &gen_wire)
            .await
            .expect("unanchored tofu"),
        InboundLineageOutcome::Rejected(_)
    ));

    // Anchor K0 on destination `_agents` row, then forged genesis (`K_evil != K0`)
    // MUST still be rejected fail-closed.
    let bind_proof =
        ai_memory::identity::pubkey_bind::PossessionProof::from_verified_lineage_succession(
            &agent_id,
            &k0.public_base64(),
            &k0.public_base64(),
        )
        .expect("proof");
    store
        .bind_agent_pubkey(&ctx, &agent_id, &k0.public_base64(), bind_proof)
        .await
        .expect("bind K0 anchor");
    let mut forged_gen = LineageRecord::genesis(
        &agent_id,
        &k0.public_base64(),
        None,
        "2026-06-01T00:00:00+00:00",
    );
    forged_gen.predecessor_pubkey_b64 = k_evil.public_base64();
    let forged_gen_sig = sign_succession(&k_evil, &forged_gen.to_signable()).expect("sign forged");
    let forged_gen_wire = WireLineageRecord::from_record(&forged_gen, &forged_gen_sig, None);
    assert!(matches!(
        store
            .apply_inbound_lineage_record(&ctx, &forged_gen_wire)
            .await
            .expect("forged gen"),
        InboundLineageOutcome::Rejected(_)
    ));

    assert_eq!(
        store
            .apply_inbound_lineage_record(&ctx, &gen_wire)
            .await
            .expect("apply gen"),
        InboundLineageOutcome::Applied
    );
    let rot_rec = LineageRecord::rotation(
        &gen_rec,
        &k1.public_base64(),
        Some(rec_kp.public_base64()),
        "2026-06-01T01:00:00+00:00",
    )
    .expect("rot");
    let rot_sig = sign_succession(&k0, &rot_rec.to_signable()).expect("sign rot");
    let rot_wire = WireLineageRecord::from_record(&rot_rec, &rot_sig, None);
    assert_eq!(
        store
            .apply_inbound_lineage_record(&ctx, &rot_wire)
            .await
            .expect("apply rot"),
        InboundLineageOutcome::Applied
    );

    // Non-monotonic `not_before` on PG rotation must be refused fail-closed
    // (mutate `not_before` directly so `LineageRecord::rotation` does not clamp it).
    let mut backdated_rot = LineageRecord::rotation(
        &rot_rec,
        &k_evil.public_base64(),
        Some(rec_kp.public_base64()),
        "2026-06-01T01:00:00+00:00",
    )
    .expect("backdated");
    backdated_rot.not_before = "2020-01-01T00:00:00+00:00".to_string();
    let backdated_sig = sign_succession(&k1, &backdated_rot.to_signable()).expect("sign backdated");
    let backdated_wire = WireLineageRecord::from_record(&backdated_rot, &backdated_sig, None);
    assert!(matches!(
        store
            .apply_inbound_lineage_record(&ctx, &backdated_wire)
            .await
            .expect("backdated"),
        InboundLineageOutcome::Rejected(_)
    ));

    // Caller-supplied `_local_restored_at` must be stripped on PG local store.
    let spoof_id = uniq("mem-spoof-pg");
    let mut spoof_mem = pg_mem(
        &spoof_id,
        &uniq("ns-spoof-pg"),
        "spoof-pg",
        "body",
        "2026-06-01T00:00:00+00:00",
        &agent_id,
    );
    spoof_mem.metadata = json!({
        "agent_id": agent_id,
        "scope": "team",
        (LOCAL_RESTORED_AT): "2099-01-01T00:00:00+00:00"
    });
    store.store(&ctx, &spoof_mem).await.expect("store spoof");
    let got_spoof = store.get(&ctx, &spoof_id).await.expect("get spoof");
    assert!(
        got_spoof.metadata.get(LOCAL_RESTORED_AT).is_none(),
        "PG local store must strip caller-supplied _local_restored_at"
    );

    // Caller-supplied `_local_restored_at` must also be stripped on PG `store_batch`.
    let batch_spoof_id = uniq("mem-spoof-batch-pg");
    let mut batch_spoof = pg_mem(
        &batch_spoof_id,
        &uniq("ns-spoof-batch-pg"),
        "spoof-batch-pg",
        "body",
        "2026-06-01T00:00:00+00:00",
        &agent_id,
    );
    batch_spoof.metadata = json!({
        "agent_id": agent_id,
        "scope": "team",
        (LOCAL_RESTORED_AT): "2099-01-01T00:00:00+00:00"
    });
    let batch_ids = store
        .store_batch(&ctx, &[batch_spoof])
        .await
        .expect("store_batch spoof");
    let got_batch = store
        .get(&ctx, &batch_ids[0])
        .await
        .expect("get batch spoof");
    assert!(
        got_batch.metadata.get(LOCAL_RESTORED_AT).is_none(),
        "PG store_batch must strip caller-supplied _local_restored_at"
    );

    // 3-replica PG checkpoint convergence when same verdict has earlier resolved_at.
    let cp3_id = uniq("cp3-pg");
    let cp_late = Checkpoint {
        id: cp3_id.clone(),
        namespace: uniq("ns-cp3-pg"),
        title: "pg-cp3".to_string(),
        condition_type: ConditionType::Approval,
        condition: json!({}),
        state: CheckpointState::Resolved,
        created_by: agent_id.clone(),
        resolved_by: Some("ag-a".to_string()),
        resolution: Some("approve".to_string()),
        resolution_note: None,
        signature: vec![1, 2],
        resolver_pubkey: vec![3, 4],
        created_at: 1_700_000_000,
        deadline_at: None,
        resolved_at: Some(1_700_000_200),
        metadata: json!({}),
    };
    let mut cp_early = cp_late.clone();
    cp_early.resolved_at = Some(1_700_000_100);
    let mut cp_mid_conflict = cp_late.clone();
    cp_mid_conflict.resolved_by = Some("ag-b".to_string());
    cp_mid_conflict.resolution = Some("reject".to_string());
    cp_mid_conflict.resolved_at = Some(1_700_000_150);
    assert_eq!(
        store
            .apply_remote_checkpoint_resolution(&ctx, &cp_late)
            .await
            .expect("late"),
        InboundResolutionOutcome::Applied
    );
    assert_eq!(
        store
            .apply_remote_checkpoint_resolution(&ctx, &cp_early)
            .await
            .expect("early same verdict"),
        InboundResolutionOutcome::Applied
    );
    assert_eq!(
        store
            .apply_remote_checkpoint_resolution(&ctx, &cp_mid_conflict)
            .await
            .expect("mid conflict"),
        InboundResolutionOutcome::Conflict
    );
    let got_cp3 = store
        .checkpoint_get(&ctx, &cp3_id)
        .await
        .expect("get cp3")
        .expect("exists");
    assert_eq!(got_cp3.resolution.as_deref(), Some("approve"));
    assert_eq!(got_cp3.resolved_at, Some(1_700_000_100));

    assert_eq!(
        store
            .apply_inbound_lineage_record(&ctx, &rot_wire)
            .await
            .expect("replay"),
        InboundLineageOutcome::Noop
    );

    let evil_rot = LineageRecord::rotation(
        &gen_rec,
        &k_evil.public_base64(),
        Some(rec_kp.public_base64()),
        "2026-06-01T01:00:00+00:00",
    )
    .expect("evil rot");
    let evil_sig = sign_succession(&k0, &evil_rot.to_signable()).expect("sign evil");
    let evil_wire = WireLineageRecord::from_record(&evil_rot, &evil_sig, None);
    assert!(matches!(
        store
            .apply_inbound_lineage_record(&ctx, &evil_wire)
            .await
            .expect("equiv"),
        InboundLineageOutcome::Rejected(_)
    ));

    assert_eq!(
        store
            .agent_pubkey(&agent_id)
            .await
            .expect("pubkey")
            .as_deref(),
        Some(k1.public_base64().as_str())
    );
    let listed = store
        .list_lineage_records_since(None, 500)
        .await
        .expect("list");
    let for_agent: Vec<_> = listed.iter().filter(|r| r.agent_id == agent_id).collect();
    assert_eq!(for_agent.len(), 2);
    assert_eq!(for_agent[0].epoch, 0);
    assert_eq!(for_agent[1].epoch, 1);
}
