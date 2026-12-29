// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Coverage agent cov4 — live-Postgres integration coverage for the
//! `PostgresStore` SAL adapter knowledge-graph / reflect / entity /
//! capture-turn / pending-action surfaces (`src/store/postgres.rs`).
//!
//! The KG methods dispatch AGE-Cypher when the connected DB has the
//! Apache AGE extension and recursive-CTE fallback otherwise; both
//! arms are exercised by the same trait calls (the runtime backend
//! detection picks the live path). Gated on
//! `AI_MEMORY_TEST_POSTGRES_URL`; skips cleanly when unset.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module
//
//
//
//
//
//

use ai_memory::models::{
    AgentRegistration, ConfidenceSource, GovernanceDecision, Memory, MemoryKind, MemoryLink,
    MemoryLinkRelation, Tier,
};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{ApproveOutcome, CallerContext, GovernedAction};
use ai_memory::store::{
    MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCognition, MemoryStoreCore,
    MemoryStoreGovernance, MemoryStoreIdentity, MemoryStoreIntrospectionKg, MemoryStoreSafety,
};

fn postgres_url() -> Option<String> {
    std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()
}

async fn connect() -> Option<PostgresStore> {
    let url = postgres_url()?;
    Some(
        PostgresStore::connect(&url)
            .await
            .expect("connect postgres"),
    )
}

fn uid(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

fn mem(id: &str, ns: &str, title: &str, content: &str, owner: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec!["covtest".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "cov4-kg".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({ "agent_id": owner }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: ai_memory::models::LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn link(src: &str, tgt: &str) -> MemoryLink {
    MemoryLink {
        source_id: src.to_string(),
        target_id: tgt.to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: Some(chrono::Utc::now().to_rfc3339()),
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

// ───────────────────────────────────────────────────────────────────
// kg_query / kg_timeline / kg_invalidate (trait) + find_paths
// ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn kg_query_traverses_outbound_edges() {
    let Some(store) = connect().await else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let ns = uid("cov-kgq");
    let a = uid("ka");
    let b = uid("kb");
    let c = uid("kc");
    store
        .store(&ctx, &mem(&a, &ns, "kg a", "abody", "ai:cov4"))
        .await
        .unwrap();
    store
        .store(&ctx, &mem(&b, &ns, "kg b", "bbody", "ai:cov4"))
        .await
        .unwrap();
    store
        .store(&ctx, &mem(&c, &ns, "kg c", "cbody", "ai:cov4"))
        .await
        .unwrap();
    store.link(&ctx, &link(&a, &b)).await.unwrap();
    store.link(&ctx, &link(&b, &c)).await.unwrap();

    let rows = ai_memory::store::MemoryStoreIntrospectionKg::kg_query(&store, &a, 3, false)
        .await
        .expect("kg_query");
    assert!(
        rows.iter().any(|r| r.target_id == b),
        "depth-3 traversal must reach b"
    );

    // kg_timeline scans validity-anchored outbound edges.
    let tl = store
        .kg_timeline(&a, None, None, Some(50))
        .await
        .expect("kg_timeline");
    assert!(tl.iter().any(|r| r.target_id == b));

    // find_paths between two connected nodes.
    let paths =
        ai_memory::store::MemoryStoreCognition::find_paths(&store, &ctx, &a, &c, Some(5), Some(10))
            .await
            .expect("find_paths");
    assert!(!paths.is_empty(), "a→b→c path must exist");
}

#[tokio::test]
async fn kg_invalidate_marks_edge_and_misses_unknown() {
    let Some(store) = connect().await else {
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let ns = uid("cov-kginv");
    let a = uid("ia");
    let b = uid("ib");
    store
        .store(&ctx, &mem(&a, &ns, "inv a", "body", "ai:cov4"))
        .await
        .unwrap();
    store
        .store(&ctx, &mem(&b, &ns, "inv b", "body", "ai:cov4"))
        .await
        .unwrap();
    store.link(&ctx, &link(&a, &b)).await.unwrap();

    let found = store
        .invalidate_link(&a, &b, "related_to", None, None)
        .await
        .expect("invalidate found");
    assert!(found.found);

    let miss = store
        .invalidate_link(&uid("nope"), &uid("nope2"), "related_to", None, None)
        .await
        .expect("invalidate miss");
    assert!(!miss.found);
}

#[tokio::test]
async fn find_paths_no_route_returns_empty() {
    let Some(store) = connect().await else {
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let ns = uid("cov-noroute");
    let a = uid("na");
    let b = uid("nb");
    store
        .store(&ctx, &mem(&a, &ns, "iso a", "body", "ai:cov4"))
        .await
        .unwrap();
    store
        .store(&ctx, &mem(&b, &ns, "iso b", "body", "ai:cov4"))
        .await
        .unwrap();
    // No link between a and b.
    let paths =
        ai_memory::store::MemoryStoreCognition::find_paths(&store, &ctx, &a, &b, Some(4), Some(10))
            .await
            .expect("find_paths disconnected");
    assert_eq!(paths, [] as [std::vec::Vec<std::string::String>; 0]);
}

// ───────────────────────────────────────────────────────────────────
// entity_register / entity_get_by_alias
// ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn entity_register_idempotent_then_resolve_by_alias() {
    let Some(store) = connect().await else {
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let ns = uid("cov-entity");
    let canonical = uid("Acme");
    let extra = serde_json::json!({});
    let first = store
        .entity_register(
            &ctx,
            &canonical,
            &ns,
            &["acme".to_string(), "ACME Corp".to_string()],
            &extra,
            Some("ai:cov4"),
        )
        .await
        .expect("entity_register first");
    assert!(first.created, "first registration creates the entity");

    // Re-register unions aliases; created=false.
    let second = store
        .entity_register(
            &ctx,
            &canonical,
            &ns,
            &["Acme Inc".to_string()],
            &extra,
            Some("ai:cov4"),
        )
        .await
        .expect("entity_register idempotent");
    assert!(!second.created, "re-register is idempotent");

    // #1654 — `entity_register` now ALSO populates the `entity_aliases`
    // join table (it formerly stamped only `metadata.aliases`), so
    // `entity_get_by_alias` — which resolves via that table — finds a
    // SAL-trait-registered entity. Exercise the namespace-scoped arm
    // (deterministic: this test's uid namespace), the namespace-wide arm,
    // and the clean miss path.
    let scoped = store
        .entity_get_by_alias("acme", Some(&ns))
        .await
        .expect("entity_get_by_alias ns arm")
        .expect("#1654: 'acme' resolves to the SAL-registered entity (ns-scoped)");
    assert_eq!(
        scoped.entity_id, first.entity_id,
        "alias resolves to the registered entity id"
    );

    // Namespace-wide arm: resolves to some entity carrying the alias. (Not
    // pinned to first.entity_id — on a shared/persistent CI DB other
    // namespaces may also carry an 'acme' alias; the ns-scoped arm above
    // is the deterministic identity check.)
    let wide = store
        .entity_get_by_alias("acme", None)
        .await
        .expect("entity_get_by_alias wide arm");
    assert!(wide.is_some(), "#1654: 'acme' resolves namespace-wide");

    let missing = store
        .entity_get_by_alias("no-such-alias-cov4", Some(&ns))
        .await
        .expect("entity miss");
    assert!(missing.is_none());
}

// ───────────────────────────────────────────────────────────────────
// reflect / get_reflection_origin / list_recall_observations
// ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn reflect_mints_reflection_and_origin() {
    let Some(store) = connect().await else {
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let ns = uid("cov-reflect");
    let a = uid("ra");
    let b = uid("rb");
    store
        .store(&ctx, &mem(&a, &ns, "obs a", "abody", "ai:cov4"))
        .await
        .unwrap();
    store
        .store(&ctx, &mem(&b, &ns, "obs b", "bbody", "ai:cov4"))
        .await
        .unwrap();

    let input = ai_memory::db::ReflectInput {
        source_ids: vec![a.clone(), b.clone()],
        title: uid("reflection"),
        content: "a synthesized reflection over a and b".to_string(),
        namespace: Some(ns.clone()),
        tier: Tier::Long,
        tags: vec!["reflection".to_string()],
        priority: 6,
        confidence: 0.8,
        source: "nhi".to_string(),
        agent_id: "ai:cov4".to_string(),
        metadata: serde_json::json!({}),
    };
    let outcome = store.reflect(&ctx, &input).await.expect("reflect");
    assert_eq!(outcome.reflection_depth, 1, "max(source depth)+1 = 1");
    assert_eq!(outcome.reflects_on.len(), 2);

    // get_reflection_origin walks the new memory's origin metadata.
    let origin = store
        .get_reflection_origin(&outcome.id)
        .await
        .expect("get_reflection_origin");
    assert!(origin.is_some(), "reflection has an origin record");

    // list_recall_observations is a read-only ledger scan.
    let _ = store
        .list_recall_observations(
            ai_memory::observations::ObservationScope::All,
            None,
            None,
            None,
            None,
            10,
        )
        .await
        .expect("list_recall_observations");
}

// ───────────────────────────────────────────────────────────────────
// capture_turn_idempotent — dedup miss then hit (ON CONFLICT arms)
// ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn capture_turn_idempotent_miss_then_hit() {
    use ai_memory::models::CaptureTurnWrite;
    use ai_memory::signed_events::SignedEvent;
    let Some(store) = connect().await else {
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let ns = uid("cov-capture");
    let session = uid("sess");
    let turn = 0i64;
    let sha = {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(format!("{session}|{turn}").as_bytes());
        h.finalize().to_vec()
    };
    let memory = mem(
        &uid("ct"),
        &ns,
        &uid("turn-title"),
        "turn content",
        "ai:cov4",
    );
    let signed_event = SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: "ai:cov4".to_string(),
        event_type: "memory.capture_turn".to_string(),
        payload_hash: sha.clone(),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..SignedEvent::default()
    };
    let write = CaptureTurnWrite {
        memory,
        sha256: sha.clone(),
        host_kind: "claude-code".to_string(),
        host_session_id: session.clone(),
        host_turn_index: turn,
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
        signed_event: signed_event.clone(),
    };
    let first = store
        .capture_turn_idempotent(&ctx, &write)
        .await
        .expect("capture_turn miss");
    assert!(!first.dedup_hit, "first capture is a dedup miss");

    // Second capture with the same (session, turn) key dedups.
    let second = store
        .capture_turn_idempotent(&ctx, &write)
        .await
        .expect("capture_turn hit");
    assert!(second.dedup_hit, "second capture is a dedup hit");
    assert_eq!(first.memory_id, second.memory_id);
}

// ───────────────────────────────────────────────────────────────────
// pending actions: enforce → get_pending → list_pending_actions →
// pending_decide / governance_approve_with_consensus /
// execute_pending_action
// ───────────────────────────────────────────────────────────────────

/// Seed a namespace standard whose governance block requires approval
/// on writes, using only the public trait surface (store a standard
/// memory carrying `metadata.governance`, then point namespace_meta at
/// it). A non-owner write then routes through Pending.
async fn seed_approve_standard(store: &PostgresStore, ns: &str, owner: &str) {
    let ctx = CallerContext::for_admin(owner);
    let std_id = uid("std");
    let mut standard = mem(&std_id, ns, &format!("standard:{ns}"), "policy", owner);
    standard.tier = Tier::Long;
    standard.metadata = serde_json::json!({
        "agent_id": owner,
        "governance": {"write": "approve", "promote": "any", "delete": "owner"},
    });
    store.store(&ctx, &standard).await.expect("store standard");
    store
        .set_namespace_standard(&ctx, ns, &std_id, None)
        .await
        .expect("set_namespace_standard");
}

#[tokio::test]
async fn pending_action_get_list_and_decide() {
    ai_memory::config::override_active_permissions_mode_for_test(
        ai_memory::config::PermissionsMode::Enforce,
    );
    let Some(store) = connect().await else {
        return;
    };
    let owner = uid("ai:cov4-owner");
    let requester = uid("ai:cov4-req");
    let ns = uid("cov-pending");
    seed_approve_standard(&store, &ns, &owner).await;

    let payload = serde_json::json!({"title": "needs approval"});
    let decision = store
        .enforce_governance_action(
            GovernedAction::Store,
            &ns,
            &requester,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce_governance_action");
    let pending_id = match decision {
        GovernanceDecision::Pending(id) => id,
        other => panic!("approve-level non-owner write must Pending; got {other:?}"),
    };

    let ctx = CallerContext::for_admin(&owner);
    let row = store
        .get_pending(&ctx, &pending_id)
        .await
        .expect("get_pending")
        .expect("pending row present");
    assert_eq!(row.status, "pending");
    assert_eq!(row.namespace, ns);

    let listed = store
        .list_pending_actions(Some("pending"), None, 100)
        .await
        .expect("list_pending_actions");
    assert!(
        listed
            .iter()
            .any(|p| p.get("id").and_then(serde_json::Value::as_str) == Some(pending_id.as_str()))
    );

    // pending_decide approves the action.
    let decided = store
        .pending_decide(&ctx, &pending_id, true, &owner)
        .await
        .expect("pending_decide");
    assert!(decided, "decision must apply to the pending row");

    let after = store
        .get_pending(&ctx, &pending_id)
        .await
        .expect("get_pending after")
        .expect("row still present");
    assert_eq!(after.status, "approved");
}

#[tokio::test]
async fn governance_consensus_and_execute_pending() {
    ai_memory::config::override_active_permissions_mode_for_test(
        ai_memory::config::PermissionsMode::Enforce,
    );
    let Some(store) = connect().await else {
        return;
    };
    let owner = uid("ai:cov4-owner2");
    let requester = uid("ai:cov4-req2");
    let ns = uid("cov-consensus");
    seed_approve_standard(&store, &ns, &owner).await;

    // execute_pending_action's "store" arm deserializes the queued
    // payload as a full Memory, so the enforced payload must be a
    // complete serialized memory (a bare {"title": ...} would
    // IntegrityFailed on replay).
    let queued = mem(&uid("pa"), &ns, "consensus write", "body", &requester);
    let payload = serde_json::to_value(&queued).expect("serialize memory payload");
    let decision = store
        .enforce_governance_action(
            GovernedAction::Store,
            &ns,
            &requester,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce");
    let pending_id = match decision {
        GovernanceDecision::Pending(id) => id,
        other => panic!("expected Pending; got {other:?}"),
    };

    let ctx = CallerContext::for_admin(&owner);
    // #1793 — the Human arm now requires the approver to be a REGISTERED agent
    // (and a non-requester; owner != requester here). Register the owner so the
    // approval succeeds and the downstream execute_pending_action has an
    // approved row to run.
    let owner_reg = AgentRegistration {
        agent_id: owner.clone(),
        agent_type: "nhi".to_string(),
        capabilities: vec!["read".to_string(), "write".to_string()],
        registered_at: chrono::Utc::now().to_rfc3339(),
        last_seen_at: chrono::Utc::now().to_rfc3339(),
    };
    store
        .register_agent(&ctx, &owner_reg)
        .await
        .expect("register owner");
    // governance_approve_with_consensus drives the approval state machine.
    let outcome = store
        .governance_approve_with_consensus(&ctx, &pending_id, &owner)
        .await
        .expect("governance_approve_with_consensus");
    // Human approver_type → Approved; the call path is what we exercise.
    let _ = outcome;

    // execute_pending_action runs the approved payload's persistence.
    let _ = store
        .execute_pending_action(&ctx, &pending_id)
        .await
        .expect("execute_pending_action");
}

/// #1793 (5-agent vote 4d3ea1c5) — the postgres Human approval arm must
/// UNCONDITIONALLY refuse self-approval (approver == requester) and refuse an
/// unregistered approver, while a registered non-requester approves. Parity
/// with the sqlite #1787 fix, but unconditional (the postgres SAL is reachable
/// only via the inherently multi-tenant HTTP daemon).
#[tokio::test]
async fn human_arm_refuses_self_approval_and_unregistered_1793() {
    ai_memory::config::override_active_permissions_mode_for_test(
        ai_memory::config::PermissionsMode::Enforce,
    );
    let Some(store) = connect().await else {
        return;
    };
    let owner = uid("ai:1793-owner");
    let requester = uid("ai:1793-req");
    let approver = uid("ai:1793-appr");
    let ns = uid("cov-1793");
    seed_approve_standard(&store, &ns, &owner).await;
    let ctx = CallerContext::for_admin(&owner);
    let payload = serde_json::json!({"title": "needs approval 1793"});

    // (a) the requester self-approving their own Human-gated action → refused.
    let pid_self = match store
        .enforce_governance_action(
            GovernedAction::Store,
            &ns,
            &requester,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce a")
    {
        GovernanceDecision::Pending(id) => id,
        other => panic!("expected Pending; got {other:?}"),
    };
    match store
        .governance_approve_with_consensus(&ctx, &pid_self, &requester)
        .await
        .expect("self-approve")
    {
        ApproveOutcome::Rejected(m) => assert!(
            m.contains("self-approval"),
            "#1793: want self-approval refusal, got: {m}"
        ),
        other => panic!("#1793: expected self-approval rejection, got {other:?}"),
    }

    // (b) a DIFFERENT but UNREGISTERED approver → refused (not a registered agent).
    let pid_unreg = match store
        .enforce_governance_action(
            GovernedAction::Store,
            &ns,
            &requester,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce b")
    {
        GovernanceDecision::Pending(id) => id,
        other => panic!("expected Pending; got {other:?}"),
    };
    match store
        .governance_approve_with_consensus(&ctx, &pid_unreg, &approver)
        .await
        .expect("unregistered approve")
    {
        ApproveOutcome::Rejected(m) => assert!(
            m.contains("not a registered agent"),
            "#1793: want unregistered refusal, got: {m}"
        ),
        other => panic!("#1793: expected unregistered rejection, got {other:?}"),
    }

    // (c) a REGISTERED non-requester approver → Approved.
    let reg = AgentRegistration {
        agent_id: approver.clone(),
        agent_type: "nhi".to_string(),
        capabilities: vec!["read".to_string(), "write".to_string()],
        registered_at: chrono::Utc::now().to_rfc3339(),
        last_seen_at: chrono::Utc::now().to_rfc3339(),
    };
    store.register_agent(&ctx, &reg).await.expect("register");
    let pid_ok = match store
        .enforce_governance_action(
            GovernedAction::Store,
            &ns,
            &requester,
            None,
            None,
            &payload,
            None,
        )
        .await
        .expect("enforce c")
    {
        GovernanceDecision::Pending(id) => id,
        other => panic!("expected Pending; got {other:?}"),
    };
    match store
        .governance_approve_with_consensus(&ctx, &pid_ok, &approver)
        .await
        .expect("registered approve")
    {
        ApproveOutcome::Approved => {}
        other => panic!("#1793: registered non-requester must be Approved, got {other:?}"),
    }
}

// ───────────────────────────────────────────────────────────────────
// notify / schema_version
// ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn notify_writes_inbox_memory_and_schema_version() {
    let Some(store) = connect().await else {
        return;
    };
    let ctx = CallerContext::for_agent("ai:cov4");
    let target = uid("ai:cov4-target");
    let new_id = store
        .notify(
            &ctx,
            &target,
            "cov4 notice",
            "you have mail",
            Some(7),
            Some(&Tier::Mid),
            None,
        )
        .await
        .expect("notify");
    assert_ne!(new_id, "");

    let v = store.schema_version().await.expect("schema_version");
    assert!(v >= 57, "postgres ladder ends at v57+ (got {v})");
}
