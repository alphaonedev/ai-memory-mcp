// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #1787 (5-agent vote 4d3ea1c5 → C) — under the multi-tenant opt-in
/// (`AI_MEMORY_AGENT_ID` set), the `ApproverType::Human` arm refuses
/// self-approval (approver == requester) AND refuses an unregistered
/// approver, while a registered non-requester approves. With the opt-in
/// OFF (single-operator trust-all default), any approval is accepted
/// (byte-unchanged — the requester and approver share one durable id, so
/// reject-self would self-lock the sole operator).
#[test]
fn human_arm_self_approval_gated_under_opt_in_1787() {
    let _envg = crate::identity::agent_id_env_test_lock();
    let conn = test_db();
    let payload = serde_json::json!({"title": "x", "namespace": "ns/h1787"});
    let ns = "ns/h1787"; // no standard → approver defaults to Human

    // (no-regression) opt-in OFF: self-approval accepted (single-operator).
    unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    let pid_unset = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        "ai:alice",
        &payload,
    )
    .unwrap();
    assert!(
        matches!(
            approve_with_approver_type(
                &conn,
                &pid_unset,
                "ai:alice",
                ApproveSurface::LocalOperator
            )
            .unwrap(),
            ApproveOutcome::Approved
        ),
        "single-operator default: self-approval must be accepted (no opt-in)"
    );

    // opt-in ON.
    let pid = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        "ai:alice",
        &payload,
    )
    .unwrap();
    unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };

    // (1) self-approval refused.
    match approve_with_approver_type(&conn, &pid, "ai:alice", ApproveSurface::LocalOperator)
        .unwrap()
    {
        ApproveOutcome::Rejected(m) => {
            assert!(
                m.contains("self-approval"),
                "want self-approval refusal, got: {m}"
            );
        }
        other => panic!("expected self-approval rejection, got {other:?}"),
    }
    // (2) different but UNREGISTERED approver refused.
    match approve_with_approver_type(&conn, &pid, "ai:bob", ApproveSurface::LocalOperator).unwrap()
    {
        ApproveOutcome::Rejected(m) => {
            assert!(
                m.contains("not a registered agent"),
                "want unregistered refusal, got: {m}"
            );
        }
        other => panic!("expected unregistered rejection, got {other:?}"),
    }
    // (3) different REGISTERED approver → approved.
    register_agent(&conn, "ai:bob", "ai:generic", &[]).expect("register");
    assert!(
        matches!(
            approve_with_approver_type(&conn, &pid, "ai:bob", ApproveSurface::LocalOperator)
                .unwrap(),
            ApproveOutcome::Approved
        ),
        "a registered non-requester must be able to approve under the opt-in"
    );

    unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
}

/// #1796 (5-agent vote 4d3ea1c5) — the HTTP surface
/// (`ApproveSurface::Http`) enforces the Human-arm self-approval reject +
/// registered-approver gate UNCONDITIONALLY, even when the
/// `AI_MEMORY_AGENT_ID` opt-in is UNSET (the multi-tenant HTTP daemon never
/// sets it — that was the #1796 hole: a requester could self-approve their
/// own Human-gated action on the sqlite-backed HTTP daemon). The
/// `LocalOperator` surface (MCP/CLI) keeps the opt-in, so with the env unset
/// it STILL accepts self-approval (no self-lock for the lone operator).
#[test]
fn http_surface_rejects_self_approval_without_env_opt_in_1796() {
    let _envg = crate::identity::agent_id_env_test_lock();
    // Env opt-in OFF throughout — this is the multi-tenant HTTP posture.
    unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    let conn = test_db();
    let payload = serde_json::json!({"title": "x", "namespace": "ns/h1796"});
    let ns = "ns/h1796"; // no standard → approver defaults to Human

    // (A) HTTP surface: self-approval REFUSED even with the env opt-in OFF.
    let pid_self = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        "ai:alice",
        &payload,
    )
    .unwrap();
    match approve_with_approver_type(&conn, &pid_self, "ai:alice", ApproveSurface::Http).unwrap() {
        ApproveOutcome::Rejected(m) => assert!(
            m.contains("self-approval"),
            "HTTP surface must refuse self-approval with no env opt-in, got: {m}"
        ),
        other => panic!("HTTP self-approval must be rejected, got {other:?}"),
    }

    // (B) HTTP surface: a DIFFERENT but UNREGISTERED approver is also refused.
    match approve_with_approver_type(&conn, &pid_self, "ai:bob", ApproveSurface::Http).unwrap() {
        ApproveOutcome::Rejected(m) => assert!(
            m.contains("not a registered agent"),
            "HTTP surface must require a registered approver, got: {m}"
        ),
        other => panic!("HTTP unregistered approver must be rejected, got {other:?}"),
    }

    // (C) HTTP surface: a DIFFERENT REGISTERED approver → approved.
    register_agent(&conn, "ai:bob", "ai:generic", &[]).expect("register");
    assert!(
        matches!(
            approve_with_approver_type(&conn, &pid_self, "ai:bob", ApproveSurface::Http).unwrap(),
            ApproveOutcome::Approved
        ),
        "HTTP surface: a registered non-requester must approve"
    );

    // (D) LocalOperator surface, SAME env-OFF posture, STILL accepts
    //     self-approval — the single-operator opt-in is preserved (the lone
    //     operator must not be self-locked out of their own queued action).
    let pid_local = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        "ai:carol",
        &payload,
    )
    .unwrap();
    assert!(
        matches!(
            approve_with_approver_type(
                &conn,
                &pid_local,
                "ai:carol",
                ApproveSurface::LocalOperator
            )
            .unwrap(),
            ApproveOutcome::Approved
        ),
        "LocalOperator must preserve the single-operator opt-in (self-approval accepted, env unset)"
    );
}

/// S5-M1 — a successful approve+execute MUST append a
/// `pending_action.approved` row to `signed_events`. Pre-fix the
/// audit chain had no record of the approval transition.
#[test]
fn test_approve_emits_signed_event() {
    let conn = test_db();
    let mem = make_memory("approved store", "ns/approve", Tier::Mid, 5);
    let payload = serde_json::to_value(&mem).unwrap();
    let pending_id = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        "ns/approve",
        None,
        mem.metadata["agent_id"].as_str().unwrap_or("alice"),
        &payload,
    )
    .unwrap();
    // Requester field is the same as the payload metadata.agent_id
    // (default fixture leaves it as `{}`), so to keep the verifier
    // happy we re-fetch and assert the queue happened. Then approve.
    assert!(decide_pending_action(&conn, &pending_id, true, "approver").unwrap());
    let _ = execute_pending_action(&conn, &pending_id).expect("execute ok");
    assert_eq!(
        count_signed_events(&conn, "pending_action.approved"),
        1,
        "approve+execute must append one audit row"
    );
    // Deny / timeout MUST NOT have been emitted.
    assert_eq!(count_signed_events(&conn, "pending_action.denied"), 0);
    assert_eq!(count_signed_events(&conn, "pending_action.timed_out"), 0);
}

/// S5-M2 — a deny transition (decide_pending_action with approve=false)
/// MUST append a `pending_action.denied` row to `signed_events`.
/// Pre-fix the deny path was silent in the audit chain.
#[test]
fn test_deny_emits_signed_event() {
    let conn = test_db();
    let payload = serde_json::json!({"title": "to-deny", "content": "x"});
    let pending_id = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        "ns/deny",
        None,
        "alice",
        &payload,
    )
    .unwrap();
    let transitioned = decide_pending_action(&conn, &pending_id, false, "approver").unwrap();
    assert!(transitioned, "deny transition must succeed on pending row");
    assert_eq!(
        count_signed_events(&conn, "pending_action.denied"),
        1,
        "deny must append one audit row"
    );
    // Approve / timeout MUST NOT have been emitted.
    assert_eq!(count_signed_events(&conn, "pending_action.approved"), 0);
    assert_eq!(count_signed_events(&conn, "pending_action.timed_out"), 0);
}

/// S5-M2 — the timeout sweeper MUST append one
/// `pending_action.timed_out` row per expired pending row.
/// Pre-fix the sweep transitioned rows silently, leaving the audit
/// chain blind to the auto-expiration.
#[test]
fn test_timeout_sweeper_emits_signed_event() {
    let conn = test_db();
    // Two stale pending rows + one fresh row. Only the stale rows
    // expire under a 1-hour global default; the fresh row stays.
    insert_stale_pending(&conn, "stale-a", "ns/x", 7_200, None);
    insert_stale_pending(&conn, "stale-b", "ns/y", 7_200, None);
    insert_stale_pending(&conn, "fresh-c", "ns/z", 30, None);

    let expired = sweep_pending_action_timeouts(&conn, crate::SECS_PER_HOUR).unwrap();
    assert_eq!(expired.len(), 2, "two stale rows must expire");
    assert_eq!(
        count_signed_events(&conn, "pending_action.timed_out"),
        2,
        "one audit row per expired pending row"
    );
    // The fresh row is still pending; no audit emit for it.
    let fresh_status: String = conn
        .query_row(
            "SELECT status FROM pending_actions WHERE id = 'fresh-c'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(fresh_status, "pending");
}

// -----------------------------------------------------------------
// v0.7.0 S4-INFO2 — `memory_link.created` audit emit
// -----------------------------------------------------------------

#[test]
fn test_memory_link_created_emits_signed_event_unsigned_path() {
    // S4-INFO2 — every successful link create appends one
    // `memory_link.created` row, even on the unsigned path. The
    // emit's `attest_level` and `signature` columns must mirror
    // the source row.
    let conn = test_db();
    let src = make_memory("s4info2-src-u", "test", Tier::Long, 5);
    let tgt = make_memory("s4info2-tgt-u", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    let before = count_signed_events_of_type(&conn, "memory_link.created");
    create_link_signed(&conn, &src.id, &tgt.id, "related_to", None).unwrap();
    let after = count_signed_events_of_type(&conn, "memory_link.created");
    assert_eq!(after, before + 1, "unsigned create must emit one audit row");

    // Inspect the emitted row's signing-surface columns.
    let (attest, sig): (String, Option<Vec<u8>>) = conn
        .query_row(
            "SELECT attest_level, signature FROM signed_events \
             WHERE event_type = 'memory_link.created' \
             ORDER BY timestamp DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(attest, "unsigned");
    assert!(sig.is_none(), "unsigned create must emit NULL signature");
}

#[test]
fn test_memory_link_created_emits_signed_event_signed_path() {
    // S4-INFO2 — signed path: the emitted row's payload_hash
    // must match SHA-256 over the canonical CBOR that the H2
    // signer just committed to, AND the `signature` must equal
    // the link row's signature byte-for-byte (auditor cross-check).
    use crate::identity::{keypair, sign as link_sign};

    let conn = test_db();
    let src = make_memory("s4info2-src-s", "test", Tier::Long, 5);
    let tgt = make_memory("s4info2-tgt-s", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    let kp = keypair::generate("alice").unwrap();
    create_link_signed(&conn, &src.id, &tgt.id, "supersedes", Some(&kp)).unwrap();

    // Read back the link row's signature + valid_from so we can
    // re-derive the canonical CBOR the audit row should commit to.
    let (link_sig, created_at, valid_from): (Vec<u8>, String, String) = conn
        .query_row(
            "SELECT signature, created_at, valid_from FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![&src.id, &tgt.id],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .unwrap();
    let signable = link_sign::SignableLink {
        src_id: &src.id,
        dst_id: &tgt.id,
        relation: "supersedes",
        observed_by: Some(kp.agent_id.as_str()),
        created_at: Some(created_at.as_str()),
        valid_from: Some(valid_from.as_str()),
        valid_until: None,
    };
    let expected_hash =
        crate::signed_events::payload_hash(&link_sign::canonical_cbor(&signable).expect("cbor"));

    let (agent, attest, sig, payload): (String, String, Option<Vec<u8>>, Vec<u8>) = conn
        .query_row(
            "SELECT agent_id, attest_level, signature, payload_hash \
             FROM signed_events \
             WHERE event_type = 'memory_link.created' \
             ORDER BY timestamp DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(agent, "alice");
    assert_eq!(attest, "self_signed");
    assert_eq!(
        sig.as_deref(),
        Some(link_sig.as_slice()),
        "audit row signature must mirror memory_links.signature byte-for-byte"
    );
    assert_eq!(
        payload, expected_hash,
        "audit row payload_hash must SHA-256 the canonical CBOR H2 signed over"
    );
}

#[test]
fn test_memory_link_created_emit_is_idempotent_on_replay() {
    // INSERT OR IGNORE collapses duplicate (src,dst,relation)
    // writes to a no-op at the link layer. The audit emit must
    // NOT fire on the replay — otherwise an idempotent retry by
    // a federation peer would inflate the audit row count for
    // the same logical event.
    let conn = test_db();
    let src = make_memory("s4info2-src-d", "test", Tier::Long, 5);
    let tgt = make_memory("s4info2-tgt-d", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    create_link_signed(&conn, &src.id, &tgt.id, "related_to", None).unwrap();
    let after_first = count_signed_events_of_type(&conn, "memory_link.created");
    create_link_signed(&conn, &src.id, &tgt.id, "related_to", None).unwrap();
    let after_second = count_signed_events_of_type(&conn, "memory_link.created");
    assert_eq!(
        after_second, after_first,
        "duplicate (src,dst,relation) replay must not emit a second audit row"
    );
}

#[test]
fn test_create_link_inbound_emits_signed_event() {
    // The federation-replicated path must emit too — the audit
    // ledger reflects every link visible locally.
    let conn = test_db();
    let src = make_memory("s4info2-in-src", "test", Tier::Long, 5);
    let tgt = make_memory("s4info2-in-tgt", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    let now = chrono::Utc::now().to_rfc3339();
    let link = MemoryLink {
        source_id: src.id.clone(),
        target_id: tgt.id.clone(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: now.clone(),
        signature: None,
        observed_by: Some("peer-bob".to_string()),
        valid_from: Some(now.clone()),
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let before = count_signed_events_of_type(&conn, "memory_link.created");
    create_link_inbound(&conn, &link, "unsigned").unwrap();
    let after = count_signed_events_of_type(&conn, "memory_link.created");
    assert_eq!(after, before + 1);

    let agent: String = conn
        .query_row(
            "SELECT agent_id FROM signed_events \
             WHERE event_type = 'memory_link.created' \
             ORDER BY timestamp DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        agent, "peer-bob",
        "inbound emit must record the peer's claimed observed_by"
    );
}

#[test]
fn test_create_link_signed_emit_failure_rolls_back_link_7095() {
    // Drop the signed_events table to simulate a substrate
    // problem (schema drift, disk error mapped to a SQL
    // failure). #7095: the audit row is part of the link
    // transaction, so the create fails closed and no link persists.
    let conn = test_db();
    let src = make_memory("s4info2-fail-src", "test", Tier::Long, 5);
    let tgt = make_memory("s4info2-fail-tgt", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();

    // Knock out the audit substrate.
    conn.execute("DROP TABLE signed_events", []).unwrap();

    let result = create_link_signed(&conn, &src.id, &tgt.id, "related_to", None);
    assert!(
        result.is_err(),
        "audit emit failure must fail the link create: {result:?}"
    );

    // The link itself must have rolled back.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![&src.id, &tgt.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 0,
        "link row must roll back with its failed audit row"
    );
}

// ─────────────────────────────────────────────────────────────────────────
// L1-1 (v0.7.0) — MemoryKind typed enum + migration v31 tests
//
// Migration v31 (memory_kind) was originally authored as v30 on
// l1/typed-memorykind; renumbered during the L1 wave merge after
// substrate-rules (issue #691) took v30. The backfill SQL is unchanged.
// ─────────────────────────────────────────────────────────────────────────

/// Migration v31 backfill: a row with `memory_kind='observation'` and
/// `metadata.type='reflection'` should be updated to
/// `memory_kind='reflection'` by the backfill SQL in the migration.
#[test]
fn l1_1_migration_backfill_sets_reflection_kind() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();
    // Insert a row that looks like a pre-v31 reflection: memory_kind
    // defaults to 'observation' (the old schema had no such column)
    // but metadata.type = 'reflection' signals it was produced by
    // memory_reflect.
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
         confidence, source, access_count, created_at, updated_at, metadata, \
         reflection_depth, memory_kind) \
         VALUES (?1,'mid','ns','backfill-test','content','[]',5,1.0,'test',0,?2,?2,?3,0,'observation')",
        rusqlite::params![id, now, r#"{"type":"reflection"}"#],
    )
    .unwrap();

    // Confirm the row starts with memory_kind='observation'.
    let before: String = conn
        .query_row(
            "SELECT memory_kind FROM memories WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(before, "observation");

    // Run the backfill SQL (same logic as migration v31).
    conn.execute(
        "UPDATE memories SET memory_kind = 'reflection' \
         WHERE memory_kind = 'observation' \
           AND json_valid(metadata) \
           AND json_extract(metadata, '$.type') = 'reflection'",
        [],
    )
    .unwrap();

    let after: String = conn
        .query_row(
            "SELECT memory_kind FROM memories WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        after, "reflection",
        "backfill must upgrade metadata.type=reflection rows to memory_kind=reflection"
    );
}

/// Backfill must NOT touch rows where `metadata.type` is absent or is
/// something other than `'reflection'`.
#[test]
fn l1_1_migration_backfill_leaves_non_reflection_rows_alone() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
         confidence, source, access_count, created_at, updated_at, metadata, \
         reflection_depth, memory_kind) \
         VALUES (?1,'mid','ns','obs-test','content','[]',5,1.0,'test',0,?2,?2,'{}',0,'observation')",
        rusqlite::params![id, now],
    )
    .unwrap();

    conn.execute(
        "UPDATE memories SET memory_kind = 'reflection' \
         WHERE memory_kind = 'observation' \
           AND json_valid(metadata) \
           AND json_extract(metadata, '$.type') = 'reflection'",
        [],
    )
    .unwrap();

    let after: String = conn
        .query_row(
            "SELECT memory_kind FROM memories WHERE id = ?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        after, "observation",
        "backfill must not change rows without metadata.type=reflection"
    );
}

/// `memories_by_kind(Observation)` returns only observation memories;
/// `memories_by_kind(Reflection)` returns only reflection memories.
#[test]
fn l1_1_memories_by_kind_returns_correct_subset() {
    let conn = test_db();

    // Insert one observation and one reflection memory.
    let obs = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "kind-ns".to_string(),
        title: "obs-memory".to_string(),
        content: "observation content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let ref_mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "kind-ns".to_string(),
        title: "ref-memory".to_string(),
        content: "reflection content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 1,
        memory_kind: crate::models::MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };

    insert(&conn, &obs).unwrap();
    insert(&conn, &ref_mem).unwrap();

    let obs_rows = memories_by_kind(&conn, &crate::models::MemoryKind::Observation).unwrap();
    let ref_rows = memories_by_kind(&conn, &crate::models::MemoryKind::Reflection).unwrap();

    assert!(
        obs_rows
            .iter()
            .all(|m| m.memory_kind == crate::models::MemoryKind::Observation),
        "memories_by_kind(Observation) must return only Observation memories"
    );
    assert!(
        ref_rows
            .iter()
            .all(|m| m.memory_kind == crate::models::MemoryKind::Reflection),
        "memories_by_kind(Reflection) must return only Reflection memories"
    );
    // The inserted observation must appear in obs_rows.
    assert!(
        obs_rows.iter().any(|m| m.title == "obs-memory"),
        "obs-memory must be in Observation results"
    );
    // The inserted reflection must appear in ref_rows.
    assert!(
        ref_rows.iter().any(|m| m.title == "ref-memory"),
        "ref-memory must be in Reflection results"
    );
    // Cross-check: obs memory must NOT be in reflection results.
    assert!(
        !ref_rows.iter().any(|m| m.title == "obs-memory"),
        "obs-memory must not appear in Reflection results"
    );
}

/// Inserting a memory with `memory_kind=Reflection` and then reading it
/// back via `get()` must preserve the `Reflection` variant.
#[test]
fn l1_1_memory_kind_roundtrips_through_insert_get() {
    let conn = test_db();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "roundtrip-ns".to_string(),
        title: "kind-roundtrip".to_string(),
        content: "roundtrip content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 1,
        memory_kind: crate::models::MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id)
        .unwrap()
        .expect("inserted memory must be found");
    assert_eq!(
        got.memory_kind,
        crate::models::MemoryKind::Reflection,
        "memory_kind=Reflection must roundtrip through insert→get"
    );
}

/// The upsert sticky-field logic: if a row already has
/// `memory_kind='reflection'`, a subsequent upsert with
/// `memory_kind='observation'` must NOT overwrite it.
#[test]
fn l1_1_upsert_preserves_reflection_kind() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();

    // First insert: Reflection.
    let mem_reflection = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.clone(),
        tier: Tier::Long,
        namespace: "sticky-ns".to_string(),
        title: "sticky-title".to_string(),
        content: "original content".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 1,
        memory_kind: crate::models::MemoryKind::Reflection,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    insert(&conn, &mem_reflection).unwrap();

    // Second upsert: Observation (same title+namespace → triggers ON CONFLICT).
    let mem_obs = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(), // different id, same title+ns
        tier: Tier::Long,
        namespace: "sticky-ns".to_string(),
        title: "sticky-title".to_string(),
        content: "updated content".to_string(),
        tags: vec![],
        priority: 6,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    insert(&conn, &mem_obs).unwrap();

    // The row must still be Reflection (sticky field wins).
    let got = get(&conn, &id)
        .unwrap()
        .expect("original memory must still exist");
    assert_eq!(
        got.memory_kind,
        crate::models::MemoryKind::Reflection,
        "upsert with Observation must not overwrite an existing Reflection kind"
    );
}

// -----------------------------------------------------------------
// v0.7.0 issue #810 / #812 / #813 — CHECK trigger + strongest_attest
// -----------------------------------------------------------------

#[test]
fn strongest_attest_returns_unsigned_for_isolate_source() {
    // A source with no outbound links — the only honest default
    // is `unsigned`.
    let conn = test_db();
    let lonely = make_memory("lonely", "test", Tier::Long, 5);
    insert(&conn, &lonely).unwrap();
    let got = strongest_attest_level_for_source(&conn, &lonely.id).unwrap();
    assert_eq!(got, "unsigned");
}

#[test]
fn strongest_attest_picks_self_signed_over_unsigned() {
    use crate::identity::keypair;
    // Serialise against the a3 tests that flip the *global* permissions
    // mode to Enforce + install a deny-all link rule; without this gate
    // their Enforce window can race this create_link_signed call and
    // surface a spurious "link denied by permission rule". See the
    // governance-mode test-isolation tracking issue. #626 Layer-3 QC.
    let _gate = crate::config::lock_permissions_mode_for_test();
    let conn = test_db();
    let src = make_memory("attest-src", "test", Tier::Long, 5);
    let a = make_memory("attest-a", "test", Tier::Long, 5);
    let b = make_memory("attest-b", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();
    // One unsigned + one signed outbound link.
    create_link_signed(&conn, &src.id, &a.id, "related_to", None).unwrap();
    let kp = keypair::generate("alice").unwrap();
    create_link_signed(&conn, &src.id, &b.id, "supersedes", Some(&kp)).unwrap();
    let got = strongest_attest_level_for_source(&conn, &src.id).unwrap();
    assert_eq!(got, "self_signed", "self_signed beats unsigned");
}
