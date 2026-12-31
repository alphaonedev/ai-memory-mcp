// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #3655 — malformed cursors are COUNTED and named, not skipped; equal
/// but old cursors age against `now`; a never-pushed peer stays `None`.
#[test]
fn doctor_sync_peer_watermarks_ages_rows_and_names_invalid_ones_3655() {
    let conn = test_db();
    let now = Utc::now();
    let old = (now - chrono::Duration::seconds(2 * crate::SECS_PER_HOUR)).to_rfc3339();
    let fresh = (now - chrono::Duration::seconds(30)).to_rfc3339();
    let ahead = (now + chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
    conn.execute_batch(&format!(
        "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at, last_pushed_at) VALUES \
         ('me', 'quiet-old', '{old}', '{old}', NULL), \
         ('me', 'fresh', '{fresh}', '{fresh}', '{fresh}'), \
         ('me', 'ahead', '{ahead}', '{fresh}', NULL), \
         ('me', 'broken', 'not-a-timestamp', '{fresh}', NULL);"
    ))
    .unwrap();
    let w = doctor_sync_peer_watermarks(&conn, now).unwrap();
    assert_eq!(w.row_count(), 4);
    assert_eq!(w.invalid.len(), 1);
    assert_eq!(w.invalid[0].0, "me/broken");
    assert!(w.invalid[0].1.contains("last_seen_at"), "{:?}", w.invalid);
    let by_peer = |id: &str| w.peers.iter().find(|p| p.peer_id == id).unwrap();
    let quiet = by_peer("quiet-old");
    assert!(
        quiet
            .advanced_age_secs
            .is_some_and(|a| a >= 2 * crate::SECS_PER_HOUR)
    );
    assert_eq!(quiet.clock_lead_secs, Some(0), "equal cursors are not skew");
    assert_eq!(quiet.pushed_age_secs, None);
    // Review rework: no contact row → contact is UNKNOWN (None), never 0.
    assert_eq!(quiet.contact_age_secs, None);
    assert_eq!(quiet.catchup_interval_secs, None);
    let fresh_peer = by_peer("fresh");
    assert!(
        fresh_peer
            .advanced_age_secs
            .is_some_and(|a| (30..60).contains(&a))
    );
    assert!(fresh_peer.pushed_age_secs.is_some());
    // A contact row joins in, aged against `now`, with its cadence; a
    // contact without a cadence stays `None` for the cadence.
    conn.execute_batch(&format!(
        "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, catchup_interval_secs) VALUES \
         ('me', 'quiet-old', '{fresh}', 60), \
         ('me', 'fresh', '{fresh}', NULL);"
    ))
    .unwrap();
    let w2 = doctor_sync_peer_watermarks(&conn, now).unwrap();
    let by_peer2 = |id: &str| w2.peers.iter().find(|p| p.peer_id == id).unwrap();
    let quiet2 = by_peer2("quiet-old");
    assert!(
        quiet2
            .contact_age_secs
            .is_some_and(|c| (30..60).contains(&c))
    );
    assert_eq!(quiet2.catchup_interval_secs, Some(60));
    assert!(
        quiet2
            .advanced_age_secs
            .is_some_and(|a| a >= 2 * crate::SECS_PER_HOUR),
        "data stamp unchanged"
    );
    let fresh2 = by_peer2("fresh");
    assert!(fresh2.contact_age_secs.is_some());
    assert_eq!(fresh2.catchup_interval_secs, None);
    // v3 review: a contact-only peer (empty windows only, no sync_state
    // row) is enumerated from the union with its data cursors None, and
    // a URL-shaped peer id is redacted at construction.
    conn.execute_batch(&format!(
        "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, catchup_interval_secs) VALUES \
         ('me', 'https://bob:s3cret@quiet.example/api/v1/sync/push', '{fresh}', 60);"
    ))
    .unwrap();
    let w3 = doctor_sync_peer_watermarks(&conn, now).unwrap();
    assert_eq!(w3.row_count(), 5, "the contact-only peer is a row");
    let only = w3
        .peers
        .iter()
        .find(|p| p.peer_id.contains("quiet.example"))
        .expect("contact-only peer must be enumerated");
    assert!(!only.peer_id.contains("s3cret"), "{}", only.peer_id);
    assert!(only.contact_age_secs.is_some());
    assert_eq!(only.advanced_age_secs, None);
    assert_eq!(only.data_age_secs, None);
    assert_eq!(only.clock_lead_secs, None);
    assert_eq!(only.pushed_age_secs, None);
    let ahead_peer = by_peer("ahead");
    assert!(
        ahead_peer
            .clock_lead_secs
            .is_some_and(|l| l >= crate::SECS_PER_HOUR - 1)
    );
    assert!(
        ahead_peer.data_age_secs.is_some_and(|d| d < 0),
        "data stamped in the future ages negative"
    );
}

// ---- v0.6.4-009 — capability-expansion audit log ----

#[test]
fn audit_log_record_and_list_grant_and_deny() {
    let conn = test_db();
    record_capability_expansion(&conn, Some("alice"), "graph", true, None);
    record_capability_expansion(&conn, Some("bob"), "power", false, None);
    let rows = list_capability_expansions(&conn, 50, None).unwrap();
    assert_eq!(rows.len(), 2);
    // Newest first.
    assert!(rows[0].timestamp >= rows[1].timestamp);
    let grant_row = rows
        .iter()
        .find(|r| r.agent_id.as_deref() == Some("alice"))
        .unwrap();
    assert!(grant_row.granted);
    assert_eq!(grant_row.requested_family.as_deref(), Some("graph"));
    let deny_row = rows
        .iter()
        .find(|r| r.agent_id.as_deref() == Some("bob"))
        .unwrap();
    assert!(!deny_row.granted);
    assert_eq!(deny_row.requested_family.as_deref(), Some("power"));
}

#[test]
fn audit_log_filter_by_agent() {
    let conn = test_db();
    record_capability_expansion(&conn, Some("alice"), "graph", true, None);
    record_capability_expansion(&conn, Some("bob"), "power", false, None);
    let alice = list_capability_expansions(&conn, 50, Some("alice")).unwrap();
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0].agent_id.as_deref(), Some("alice"));
    let none_match = list_capability_expansions(&conn, 50, Some("nobody")).unwrap();
    assert!(none_match.is_empty());
}

#[test]
fn audit_log_anonymous_caller() {
    let conn = test_db();
    record_capability_expansion(&conn, None, "core", true, None);
    let rows = list_capability_expansions(&conn, 50, None).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].agent_id.is_none());
}

#[test]
fn audit_log_migration_idempotent_on_re_open() {
    // Open the DB twice in succession; the audit_log CREATE TABLE
    // IF NOT EXISTS path must not error.
    let p = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let p = p.path().to_path_buf();
    let _ = open(&p).unwrap();
    let conn = open(&p).unwrap();
    // And the indexes are present.
    let cnt: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'idx_audit_log_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        cnt, 3,
        "expected 3 audit_log indexes (agent_id, ts, event_type)"
    );
}

// ---------------------------------------------------------------
// v0.7.0 K2 — pending_actions timeout sweeper.
//
// Closes the v0.6.3.1 honest-Capabilities-v2 disclosure that
// `default_timeout_seconds` was advertised but unused.
// ---------------------------------------------------------------

#[test]
fn sweep_marks_stale_pending_row_expired() {
    let conn = test_db();
    // 2-hour-old pending row; global default is 1 hour → must expire.
    insert_stale_pending(&conn, "stale-1", "ns/a", 7_200, None);

    let expired = sweep_pending_action_timeouts(&conn, crate::SECS_PER_HOUR).unwrap();
    assert_eq!(expired.len(), 1, "expected exactly one expiry");
    assert_eq!(expired[0], ("stale-1".to_string(), "ns/a".to_string()));

    // Row is now status='expired' with expired_at populated.
    let (status, expired_at): (String, Option<String>) = conn
        .query_row(
            "SELECT status, expired_at FROM pending_actions WHERE id = ?1",
            params!["stale-1"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "expired");
    assert!(
        expired_at.is_some(),
        "expired_at must be stamped by the sweeper"
    );
}

#[test]
fn sweep_leaves_fresh_pending_alone() {
    let conn = test_db();
    // 30-second-old pending row; global default is 1 hour → still pending.
    insert_stale_pending(&conn, "fresh-1", "ns/a", 30, None);

    let expired = sweep_pending_action_timeouts(&conn, crate::SECS_PER_HOUR).unwrap();
    assert!(expired.is_empty());
    let status: String = conn
        .query_row(
            "SELECT status FROM pending_actions WHERE id = ?1",
            params!["fresh-1"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(status, "pending");
}

#[test]
fn sweep_per_row_timeout_overrides_global_default() {
    let conn = test_db();
    // 5-minute-old row; per-row TTL = 60s → MUST expire even
    // though the global default (1h) would say "still fresh".
    insert_stale_pending(&conn, "short-ttl", "ns/a", 300, Some(60));
    // Same age, no per-row override → still pending under the
    // 1h global default.
    insert_stale_pending(&conn, "no-override", "ns/a", 300, None);

    let expired = sweep_pending_action_timeouts(&conn, crate::SECS_PER_HOUR).unwrap();
    let ids: Vec<&String> = expired.iter().map(|(id, _)| id).collect();
    assert_eq!(ids, vec![&"short-ttl".to_string()]);
}

#[test]
fn sweep_skips_already_decided_rows() {
    let conn = test_db();
    // Pre-insert an OLD row already approved — must not touch it.
    let approved_at = (chrono::Utc::now() - chrono::Duration::seconds(7_200)).to_rfc3339();
    conn.execute(
        "INSERT INTO pending_actions
         (id, action_type, namespace, payload, requested_by, requested_at,
          status, decided_by, decided_at)
         VALUES ('approved-old', 'store', 'ns/a', '{}', 'alice', ?1,
                 'approved', 'bob', ?1)",
        params![approved_at],
    )
    .unwrap();

    let expired = sweep_pending_action_timeouts(&conn, 60).unwrap();
    assert!(expired.is_empty(), "non-pending rows must be ignored");
    let status: String = conn
        .query_row(
            "SELECT status FROM pending_actions WHERE id = 'approved-old'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(status, "approved", "decided row status preserved");
}

#[test]
fn sweep_disabled_when_global_default_non_positive() {
    let conn = test_db();
    // Stale row with no per-row TTL.
    insert_stale_pending(&conn, "stale-2", "ns/a", 7_200, None);
    // Operator escape hatch: 0 (or negative) global default
    // disables the sweep entirely.
    let expired = sweep_pending_action_timeouts(&conn, 0).unwrap();
    assert!(expired.is_empty());
    let expired_neg = sweep_pending_action_timeouts(&conn, -1).unwrap();
    assert!(expired_neg.is_empty());
}

#[test]
fn sweep_empty_queue_is_silent_noop() {
    let conn = test_db();
    let expired = sweep_pending_action_timeouts(&conn, 60).unwrap();
    assert!(expired.is_empty());
}

// -----------------------------------------------------------------
// v0.7.0 fix campaign R1-M2 / R1-M3 / R1-M4 (#690)
//
// Substrate-side defense-in-depth: SQL CHECK triggers + typed
// `MemoryLinkRelation` + `ConflictMode`-aware insert primitive.
// The tests below pin the contract the brief calls out by name so
// a future regression surfaces here, not in a downstream consumer.
// -----------------------------------------------------------------

/// R1-M2 — direct-SQL INSERT with a tier outside the closed set is
/// refused by the trigger.
#[test]
fn test_memories_tier_check_rejects_invalid() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    let err = conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, metadata) \
         VALUES (?1, 'long-term', 'ns-ck', 'bad-tier', 'x', '[]', 5, 1.0, 'test', 0, ?2, ?2, '{}')",
        params!["m-bad-tier", now],
    ).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("memories.tier must be one of"),
        "expected R1-M2 tier check, got: {msg}"
    );
}

/// R1-M2 — direct-SQL INSERT with priority out of `[1, 10]` is
/// refused by the trigger.
#[test]
fn test_memories_priority_check_rejects_oob() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    let err = conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, metadata) \
         VALUES (?1, 'mid', 'ns-ck', 'bad-prio', 'x', '[]', 11, 1.0, 'test', 0, ?2, ?2, '{}')",
        params!["m-bad-prio", now],
    ).unwrap_err();
    assert!(
        err.to_string()
            .contains("memories.priority must be between 1 and 10"),
        "expected R1-M2 priority check, got: {err}"
    );
    // Lower bound mirror: priority = 0 is also out-of-band.
    let err_low = conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, metadata) \
         VALUES (?1, 'mid', 'ns-ck', 'bad-prio-low', 'x', '[]', 0, 1.0, 'test', 0, ?2, ?2, '{}')",
        params!["m-bad-prio-low", now],
    ).unwrap_err();
    assert!(err_low.to_string().contains("priority"));
}

/// R1-M2 — confidence outside `[0.0, 1.0]` is refused by the trigger.
#[test]
fn test_memories_confidence_check_rejects_oob() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    let err = conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, metadata) \
         VALUES (?1, 'mid', 'ns-ck', 'bad-conf', 'x', '[]', 5, 1.5, 'test', 0, ?2, ?2, '{}')",
        params!["m-bad-conf", now],
    ).unwrap_err();
    assert!(
        err.to_string().contains("memories.confidence"),
        "expected R1-M2 confidence check, got: {err}"
    );
}

/// R1-M2 / #8811 — direct-SQL link INSERT with an off-closed-set relation
/// is refused by the v33/v63 column-level `CHECK (relation IN (...))` constraint.
#[test]
fn test_memory_links_relation_check_rejects_unknown() {
    let conn = test_db();
    let src = insert(&conn, &make_memory("rel-src", "ns-ck", Tier::Mid, 5)).unwrap();
    let tgt = insert(&conn, &make_memory("rel-tgt", "ns-ck", Tier::Mid, 5)).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    let err = conn
        .execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from) \
         VALUES (?1, ?2, 'follows', ?3, ?3)",
            params![src, tgt, now],
        )
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("CHECK constraint failed") && msg.contains("relation IN ("),
        "expected R1-M2 relation CHECK constraint failure, got: {msg}"
    );
}

/// R1-M2 — direct-SQL link INSERT with an unknown `attest_level` is
/// refused; legacy `NULL` stays allowed.
#[test]
fn test_memory_links_attest_level_check_rejects_unknown() {
    let conn = test_db();
    let src = insert(&conn, &make_memory("att-src", "ns-ck", Tier::Mid, 5)).unwrap();
    let tgt = insert(&conn, &make_memory("att-tgt", "ns-ck", Tier::Mid, 5)).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    // NULL attest_level OK (legacy).
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from, attest_level) \
         VALUES (?1, ?2, 'related_to', ?3, ?3, NULL)",
        params![src, tgt, now],
    )
    .expect("NULL attest_level must remain accepted");
    // Bogus attest_level refused.
    let err = conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from, attest_level) \
         VALUES (?1, ?2, 'supersedes', ?3, ?3, 'totally-fake')",
        params![src, tgt, now],
    ).unwrap_err();
    assert!(err.to_string().contains("memory_links.attest_level"));
}

/// R1-M3 — `insert_with_conflict(.., ConflictMode::Error)` refuses
/// the second write when `(title, namespace)` collides.
#[test]
fn test_insert_with_conflict_error_mode_refuses_duplicate() {
    let conn = test_db();
    let m1 = make_memory("dup-title", "ns-conflict", Tier::Mid, 5);
    let _id = insert_with_conflict(&conn, &m1, ConflictMode::Error).unwrap();
    let mut m2 = make_memory("dup-title", "ns-conflict", Tier::Mid, 7);
    m2.content = "second writer should be refused".to_string();
    let err = insert_with_conflict(&conn, &m2, ConflictMode::Error).unwrap_err();
    let conflict = err.downcast_ref::<ConflictError>();
    assert!(
        conflict.is_some(),
        "expected typed ConflictError, got: {err}"
    );
    // First writer's content is preserved (no silent overwrite).
    let row = find_by_title_namespace(&conn, "dup-title", "ns-conflict", None)
        .unwrap()
        .expect("first row still present");
    let fetched = get(&conn, &row).unwrap().unwrap();
    assert_ne!(
        fetched.content, "second writer should be refused",
        "Error mode must not mutate the existing row"
    );
}

/// R1-M3 — `insert_with_conflict(.., ConflictMode::Merge)` is
/// byte-equivalent to the legacy `insert()` silent-merge path.
#[test]
fn test_insert_with_conflict_merge_mode_updates() {
    let conn = test_db();
    let m1 = make_memory("merge-title", "ns-merge", Tier::Mid, 5);
    let id_a = insert_with_conflict(&conn, &m1, ConflictMode::Merge).unwrap();
    let mut m2 = make_memory("merge-title", "ns-merge", Tier::Mid, 7);
    m2.content = "merged-content".to_string();
    let id_b = insert_with_conflict(&conn, &m2, ConflictMode::Merge).unwrap();
    assert_eq!(id_a, id_b, "merge mode returns the existing row id");
    let fetched = get(&conn, &id_a).unwrap().unwrap();
    assert_eq!(fetched.content, "merged-content");
}

/// R1-M3 — `insert_with_conflict(.., ConflictMode::Version)` keeps
/// both rows; the second writer lands under a versioned title.
#[test]
fn test_insert_with_conflict_version_keeps_both() {
    let conn = test_db();
    let m1 = make_memory("versioned", "ns-v", Tier::Mid, 5);
    let id_a = insert_with_conflict(&conn, &m1, ConflictMode::Version).unwrap();
    let mut m2 = make_memory("versioned", "ns-v", Tier::Mid, 5);
    m2.content = "second version content".to_string();
    let id_b = insert_with_conflict(&conn, &m2, ConflictMode::Version).unwrap();
    assert_ne!(id_a, id_b, "version mode produces a distinct row");
    // Both titles are reachable: original + `(2)` suffix.
    let original_id = find_by_title_namespace(&conn, "versioned", "ns-v", None)
        .unwrap()
        .expect("original row");
    let versioned_id = find_by_title_namespace(&conn, "versioned (2)", "ns-v", None)
        .unwrap()
        .expect("versioned row");
    assert_eq!(original_id, id_a);
    assert_eq!(versioned_id, id_b);
}

/// R1-M4 — `MemoryLink.relation` round-trips through the typed
/// closed set across `create_link` + `get_links`.
#[test]
fn test_memory_link_relation_round_trips() {
    let conn = test_db();
    let src = insert(&conn, &make_memory("rt-src", "ns-rt", Tier::Mid, 5)).unwrap();
    let tgt = insert(&conn, &make_memory("rt-tgt", "ns-rt", Tier::Mid, 5)).unwrap();
    create_link(&conn, &src, &tgt, "supersedes").unwrap();
    let links = get_links(&conn, &src).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links[0].relation,
        crate::models::MemoryLinkRelation::Supersedes,
        "relation must round-trip as the typed Supersedes variant"
    );
    // Cross-check serde wire shape: enum → `"supersedes"` string.
    let wire = serde_json::to_string(&links[0]).unwrap();
    assert!(
        wire.contains("\"relation\":\"supersedes\""),
        "serde wire form must be the canonical lowercase snake_case \
         string; got {wire}"
    );
}

// ---------------------------------------------------------------
// v0.7.0 S5 verdict — approval exec fixes:
//   S5-H1 reflect arm, S5-H4 agent_id verify,
//   S5-M1/M2 signed_events emit on approve/deny/timeout.
// ---------------------------------------------------------------

/// S5-H1 — an approved `reflect` pending action MUST execute through
/// `db::reflect` and persist a new reflection memory whose
/// `metadata.reflection_metadata.sources` matches the queued
/// `source_ids`. Pre-fix this would error with
/// "unknown action_type: reflect" and the queued row would never land.
#[test]
fn test_execute_reflect_arm_succeeds_round_trip() {
    let conn = test_db();
    // Seed two source memories the reflection will reflect on, authored
    // by alice so #4419 read-visibility replay admits them.
    let mut src1 = make_memory("src-1", "ns/reflect", Tier::Mid, 5);
    src1.metadata = serde_json::json!({"agent_id": "alice"});
    let mut src2 = make_memory("src-2", "ns/reflect", Tier::Mid, 5);
    src2.metadata = serde_json::json!({"agent_id": "alice"});
    let src1_id = insert(&conn, &src1).unwrap();
    let src2_id = insert(&conn, &src2).unwrap();

    // Queue an approved reflect pending action with the L1-8 payload shape.
    let payload = serde_json::json!({
        "source_ids": [src1_id, src2_id],
        "title": "reflective synthesis",
        "content": "deep observation across sources",
        "namespace": "ns/reflect",
        "tier": Tier::Mid.as_str(),
        "tags": ["reflective"],
        "priority": 6,
        "confidence": 0.9,
        "agent_id": "alice",
        "proposed_depth": 1,
    });
    let pending_id = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Reflect,
        "ns/reflect",
        None,
        "alice",
        &payload,
    )
    .unwrap();
    // Approve so execute_pending_action accepts the row.
    assert!(decide_pending_action(&conn, &pending_id, true, "approver").unwrap());

    let result = execute_pending_action(&conn, &pending_id).expect("reflect execute ok");
    let new_id = result.expect("reflect must return the new reflection id");
    let mem = get(&conn, &new_id)
        .unwrap()
        .expect("reflection memory landed");
    assert_eq!(mem.title, "reflective synthesis");
    assert_eq!(mem.namespace, "ns/reflect");
    assert_eq!(mem.reflection_depth, 1, "depth = max(source depths) + 1");
    // The substrate stamps `metadata.agent_id` from the input.agent_id field.
    assert_eq!(mem.metadata["agent_id"], "alice");
}

/// #3202 Fable HIGH — a STORE-class destination Approve on vertical
/// promote must clone via `promote_to_namespace`, not
/// `from_value::<Memory>` the `{id, to_namespace, mode:"vertical"}`
/// payload.
#[test]
fn test_execute_store_arm_vertical_promote_clones_3202() {
    let conn = test_db();
    let src = make_memory("src-vert", "parent/child", Tier::Mid, 5);
    let src_id = insert(&conn, &src).unwrap();
    let payload = serde_json::json!({
        "id": src_id,
        (field_names::TO_NAMESPACE): "parent",
        "mode": "vertical",
    });
    let pending_id = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        "parent",
        None,
        "alice",
        &payload,
    )
    .unwrap();
    assert!(decide_pending_action(&conn, &pending_id, true, "approver").unwrap());
    let result = execute_pending_action(&conn, &pending_id).expect("vertical store-arm execute ok");
    let clone_id = result.expect("vertical promote must return the clone id");
    assert_ne!(clone_id, src_id, "clone is a new row");
    let clone = get(&conn, &clone_id).unwrap().expect("clone landed");
    assert_eq!(clone.namespace, "parent");
    assert_eq!(clone.title, "src-vert");
    let source = get(&conn, &src_id).unwrap().expect("source untouched");
    assert_eq!(source.namespace, "parent/child");
}

/// #3202 Fable HIGH (2) — an already-approved SOURCE `promote` pending
/// must not clone into a destination whose `write` policy refuses the
/// requester. Pre-fix this arm called `promote_to_namespace` with no
/// dest evaluation.
#[test]
fn test_execute_promote_arm_destination_owner_refuses_3202() {
    use crate::models::{CorePolicy, GovernanceLevel, GovernancePolicy};
    let _modeg = crate::config::lock_permissions_mode_for_test();
    crate::config::override_active_permissions_mode_for_test(
        crate::config::PermissionsMode::Enforce,
    );
    let conn = test_db();
    let mut dest_std = make_memory("dest-std", "parent", Tier::Mid, 5);
    dest_std.metadata = serde_json::json!({"agent_id": "alice"});
    let dest_std_id = insert(&conn, &dest_std).unwrap();
    let dest_policy = serde_json::to_value(GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Owner,
            ..CorePolicy::default()
        },
        ..GovernancePolicy::default()
    })
    .unwrap();
    set_row_metadata(
        &conn,
        &dest_std_id,
        &serde_json::json!({"agent_id": "alice", "governance": dest_policy}).to_string(),
    )
    .unwrap();
    set_namespace_standard(&conn, "parent", &dest_std_id, None).unwrap();

    let mut src = make_memory("src-vert-deny", "parent/child", Tier::Mid, 5);
    src.metadata = serde_json::json!({"agent_id": "bob"});
    let src_id = insert(&conn, &src).unwrap();
    let payload = serde_json::json!({
        "id": src_id,
        (field_names::TO_NAMESPACE): "parent",
    });
    let pending_id = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Promote,
        "parent/child",
        Some(&src_id),
        "bob",
        &payload,
    )
    .unwrap();
    assert!(decide_pending_action(&conn, &pending_id, true, "approver").unwrap());
    let err = execute_pending_action(&conn, &pending_id)
        .expect_err("dest write:Owner must refuse bob's clone");
    let msg = format!("{err}");
    assert!(
        msg.contains("not the owner") || msg.contains("denied"),
        "expected dest-deny message, got: {msg}"
    );
    let dest_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'parent' AND title = 'src-vert-deny'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dest_count, 0, "refused execute must not land the clone");
}

/// S5-H4 — a queued payload whose `agent_id` does NOT match
/// `pa.requested_by` is approver-on-behalf laundering. Execute MUST
/// refuse, MUST NOT insert the memory, AND MUST emit a
/// `pending_action.refused_agent_id_mismatch` audit row so the
/// attempt is captured by the signed_events chain.
#[test]
fn test_execute_refuses_payload_agent_id_mismatch() {
    let conn = test_db();
    let mut mem = make_memory("laundered store", "ns/launder", Tier::Mid, 5);
    // Requester is "alice", but the payload claims agent_id "bob" —
    // pre-fix this would land a memory attributed to "bob" even
    // though the original requester was "alice".
    mem.metadata = serde_json::json!({"agent_id": "bob"});
    let payload = serde_json::to_value(&mem).unwrap();
    let pending_id = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        "ns/launder",
        None,
        "alice",
        &payload,
    )
    .unwrap();
    assert!(decide_pending_action(&conn, &pending_id, true, "approver").unwrap());

    let err = execute_pending_action(&conn, &pending_id)
        .expect_err("execute MUST refuse laundered agent_id");
    let msg = format!("{err}");
    assert!(
        msg.contains("approver-on-behalf laundering refused"),
        "expected laundering-refusal message, got: {msg}"
    );
    // No memory landed.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = 'ns/launder'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0, "refused execute must not insert a memory");
    // Audit row captured.
    assert_eq!(
        count_signed_events(&conn, "pending_action.refused_agent_id_mismatch"),
        1,
        "refusal must append a signed_events row"
    );
    // No approve audit emitted on refused path.
    assert_eq!(count_signed_events(&conn, "pending_action.approved"), 0);
}

/// #2538 (CWE-863) — the `ApproverType::Agent(required)` NAMED-APPROVER
/// arm was a BARE STRING COMPARE: no self-approval refusal and no
/// registered-agent verification, while the `Human` arm three lines above
/// carried BOTH and the `Consensus` arm below carried the registered
/// check. `approver_agent_id` on the HTTP surface derives from the
/// CLAIMED (unattested) `X-Agent-Id`, so a requester who was also the
/// namespace's designated approver could self-approve their OWN
/// governance-gated action — defeating the separation-of-duties control
/// an operator selects the named-approver arm precisely to impose.
///
/// **R-203 pre-fix behaviour at parent 5449b6da:** leg (A) below returned
/// `ApproveOutcome::Approved` (the bare `approver_agent_id != required`
/// compare passed, since approver == required), so the assertion for
/// `Rejected(SELF_APPROVAL_REFUSED)` FAILED with
/// `expected self-approval rejection, got Approved`. Leg (B) likewise
/// returned `Approved` for a designated approver that was never
/// registered.
#[test]
fn agent_arm_refuses_self_approval_and_unregistered_2538() {
    let conn = test_db();
    let ns = "ns/a2538";
    // The designated approver IS the requester — the exact shape the
    // named-approver arm exists to forbid.
    seed_agent_approver_ns(&conn, ns, "ai:alice");
    let payload = serde_json::json!({"title": "x", "namespace": ns});

    // (A) HTTP surface, approver == required == requester → REFUSED.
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
            "named approver must not self-approve, got: {m}"
        ),
        other => panic!("expected self-approval rejection, got {other:?}"),
    }

    // (B) A DIFFERENT designated approver that was never registered is
    //     refused too (mirrors the Human arm / #216 Consensus ladder:
    //     "claim any string" -> "operator pre-registered this id").
    let ns_b = "ns/a2538b";
    seed_agent_approver_ns(&conn, ns_b, "ai:bob");
    let payload_b = serde_json::json!({"title": "x", "namespace": ns_b});
    let pid_b = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns_b,
        None,
        "ai:alice",
        &payload_b,
    )
    .unwrap();
    match approve_with_approver_type(&conn, &pid_b, "ai:bob", ApproveSurface::Http).unwrap() {
        ApproveOutcome::Rejected(m) => assert!(
            m.contains("not a registered agent"),
            "unregistered designated approver must be refused, got: {m}"
        ),
        other => panic!("expected unregistered rejection, got {other:?}"),
    }

    // (C) Liveness — a REGISTERED designated approver who is NOT the
    //     requester still approves. The gate narrows the arm; it does
    //     not brick it.
    register_agent(&conn, "ai:bob", "ai:generic", &[]).expect("register");
    assert!(
        matches!(
            approve_with_approver_type(&conn, &pid_b, "ai:bob", ApproveSurface::Http).unwrap(),
            ApproveOutcome::Approved
        ),
        "a registered, non-requester designated approver must approve"
    );

    // (D) Wrong-approver refusal is UNCHANGED and still fires FIRST, so
    //     the new gate never leaks whether a non-designated id happens to
    //     be registered.
    let pid_d = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns_b,
        None,
        "ai:carol",
        &payload_b,
    )
    .unwrap();
    match approve_with_approver_type(&conn, &pid_d, "ai:mallory", ApproveSurface::Http).unwrap() {
        ApproveOutcome::Rejected(m) => assert!(
            m.contains("designated approver is"),
            "wrong-approver message must be unchanged, got: {m}"
        ),
        other => panic!("expected wrong-approver rejection, got {other:?}"),
    }
}

/// #2538 — the LocalOperator (single-operator MCP/CLI) surface keeps the
/// `AI_MEMORY_AGENT_ID` opt-in, byte-identically to the Human arm's
/// #1787/#1796 posture. In the trust-all default the requester and the
/// approver both resolve to the SAME durable `host:<hostname>` id
/// (#1720 B1), and the named-approver arm admits exactly ONE approver, so
/// an unconditional reject-self would leave the lone operator's own queued
/// actions permanently unapprovable with no adversary present.
///
/// 3x3 adversarial vote (9 lenses, `4d3ea1c5` protocol): S1
/// (surface-keyed, mirroring Human) beat S2 (unconditional) 7-2.
#[test]
fn agent_arm_local_operator_keeps_opt_in_2538() {
    let _envg = crate::identity::agent_id_env_test_lock();
    unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    let conn = test_db();
    let ns = "ns/a2538local";
    seed_agent_approver_ns(&conn, ns, "ai:solo");
    let payload = serde_json::json!({"title": "x", "namespace": ns});
    let pid = queue_pending_action(
        &conn,
        crate::models::GovernedAction::Store,
        ns,
        None,
        "ai:solo",
        &payload,
    )
    .unwrap();
    assert!(
        matches!(
            approve_with_approver_type(&conn, &pid, "ai:solo", ApproveSurface::LocalOperator)
                .unwrap(),
            ApproveOutcome::Approved
        ),
        "LocalOperator with the opt-in OFF must stay byte-unchanged \
         (no single-operator self-lock)"
    );
}
