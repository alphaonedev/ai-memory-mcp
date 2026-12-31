// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated `ai-memory-engine` cross-crate tests (`notification::invalidation`
//! + `subscriptions::webhook_event_consts_appear_in_array`, #10749 Phase 3C).

use ai_memory::models::{ConfidenceSource, MemoryKind, Tier};
use ai_memory::notification::invalidation::*;
use anyhow::Result;
use rusqlite::{Connection, params};
use serde_json::json;

use ai_memory::models::Memory;
use ai_memory::storage as db;

fn fresh_conn() -> Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn make_mem(title: &str, namespace: &str, kind: MemoryKind) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: format!("body {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({"agent_id": "ai:tester"}),
        reflection_depth: i32::from(matches!(kind, MemoryKind::Reflection)),
        memory_kind: kind,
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

#[test]
fn list_dependents_returns_inbound_reflects_on_only() {
    crate::common::assert_no_lineage_dag();
    let conn = fresh_conn();
    // R1 (reflection) is the target of two reflects_on edges and one
    // related_to edge. Only the reflects_on rows should surface.
    let r1 = make_mem("R1", "ns-a", MemoryKind::Reflection);
    let m1 = make_mem("M1", "ns-a", MemoryKind::Observation);
    let m2 = make_mem("M2", "ns-b", MemoryKind::Observation);
    let m3 = make_mem("M3", "ns-a", MemoryKind::Observation);
    let r1_id = db::insert(&conn, &r1).expect("insert r1");
    let m1_id = db::insert(&conn, &m1).expect("insert m1");
    let m2_id = db::insert(&conn, &m2).expect("insert m2");
    let m3_id = db::insert(&conn, &m3).expect("insert m3");
    db::create_link(&conn, &m1_id, &r1_id, "reflects_on").expect("link m1");
    db::create_link(&conn, &m2_id, &r1_id, "reflects_on").expect("link m2");
    db::create_link(&conn, &m3_id, &r1_id, "related_to").expect("link m3 (noise)");

    let deps = list_dependents_of_invalidated(&conn, &r1_id).expect("walk");
    let ids: Vec<&str> = deps.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids.len(), 2, "only reflects_on edges count, got {ids:?}");
    assert!(ids.contains(&m1_id.as_str()));
    assert!(ids.contains(&m2_id.as_str()));
    assert!(!ids.contains(&m3_id.as_str()), "related_to leaked through");
}

#[test]
fn list_dependents_hides_quarantined_keeps_contaminated_3614() -> Result<()> {
    crate::common::assert_no_lineage_dag();
    let conn = fresh_conn();
    let root = db::insert(
        &conn,
        &make_mem("root-3614", "ns-root", MemoryKind::Reflection),
    )?;
    let mut expected = Vec::new();
    for state in ["open", "contaminated", "quarantined"] {
        let namespace = format!("ns-{state}-3614");
        let id = db::insert(&conn, &make_mem(state, &namespace, MemoryKind::Observation))?;
        db::create_link(&conn, &id, &root, "reflects_on")?;
        conn.execute(
            "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
            params![state, id],
        )?;
        if state != "quarantined" {
            expected.push((id, namespace));
        }
    }
    let mut actual: Vec<_> = list_dependents_of_invalidated(&conn, &root)?
        .into_iter()
        .map(|d| (d.id, d.namespace))
        .collect();
    actual.sort();
    expected.sort();
    assert_eq!(
        actual, expected,
        "#3614 quarantine must hide both id and namespace while retaining the review queue"
    );
    Ok(())
}

/// #3614 (transitive arm) — the same quarantine rule on the `transitive`
/// walk (`db::transitive_suspects` = the lineage-descendants CTE, the
/// walk `memory_lineage` also renders): a quarantined descendant never
/// renders (id, cid, relation, depth), the walk still passes THROUGH it
/// (a row derived from the quarantined one keeps its depth-2 listing),
/// and open / contaminated / tombstoned descendants are listed — the
/// allowed-path control. The MCP tool's `transitive: true` render is
/// asserted on the same fixture.
#[test]
fn transitive_suspects_hide_quarantined_pass_through_keep_the_rest_3614() -> Result<()> {
    crate::common::assert_no_lineage_dag();
    let conn = fresh_conn();
    let root = db::insert(
        &conn,
        &make_mem("root-t-3614", "ns-root", MemoryKind::Reflection),
    )?;
    let mut by_state = std::collections::BTreeMap::new();
    for state in ["open", "contaminated", "quarantined", "tombstoned"] {
        let id = db::insert(
            &conn,
            &make_mem(
                state,
                &format!("ns-{state}-t-3614"),
                MemoryKind::Observation,
            ),
        )?;
        db::create_link(&conn, &id, &root, "reflects_on")?;
        conn.execute(
            "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
            params![state, id],
        )?;
        by_state.insert(state, id);
    }
    // Depth 2, hanging off the QUARANTINED node: the walk passes through.
    let grandchild = db::insert(
        &conn,
        &make_mem(
            "grandchild",
            "ns-grandchild-t-3614",
            MemoryKind::Observation,
        ),
    )?;
    db::create_link(&conn, &grandchild, &by_state["quarantined"], "derived_from")?;

    let suspects = db::transitive_suspects(&conn, &root, db::LINEAGE_MAX_DEPTH)?;
    let listed: Vec<(&str, usize)> = suspects.iter().map(|n| (n.id.as_str(), n.depth)).collect();
    assert!(
        !listed.iter().any(|(id, _)| *id == by_state["quarantined"]),
        "#3614: a quarantined descendant must never render: {listed:?}"
    );
    for state in ["open", "contaminated", "tombstoned"] {
        assert!(
            listed.contains(&(by_state[state].as_str(), 1)),
            "#3614 allowed path: the {state} descendant is listed at depth 1: {listed:?}"
        );
    }
    assert!(
        listed.contains(&(grandchild.as_str(), 2)),
        "#3614: the walk passes through the hidden node: {listed:?}"
    );

    // The MCP tool renders the same set under `transitive: true`.
    let out = ai_memory::mcp::handle_dependents_of_invalidated(
        &conn,
        &serde_json::json!({"memory_id": root, "transitive": true}),
        None,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let rendered: Vec<&str> = out["transitive_suspects"]
        .as_array()
        .expect("transitive_suspects")
        .iter()
        .map(|n| n["id"].as_str().expect("id"))
        .collect();
    assert!(
        !rendered.contains(&by_state["quarantined"].as_str()),
        "{out}"
    );
    assert!(rendered.contains(&by_state["open"].as_str()), "{out}");
    assert!(rendered.contains(&grandchild.as_str()), "{out}");
    assert_eq!(out["transitive_count"], serde_json::json!(4), "{out}");
    Ok(())
}

#[test]
fn propagate_writes_one_notification_per_dependent() {
    crate::common::assert_no_lineage_dag();
    let conn = fresh_conn();
    let r1 = make_mem("R1", "ns-a", MemoryKind::Reflection);
    let r2 = make_mem("R2", "ns-a", MemoryKind::Reflection);
    let m1 = make_mem("M1", "ns-a", MemoryKind::Observation);
    let m2 = make_mem("M2", "ns-b", MemoryKind::Observation);
    let r1_id = db::insert(&conn, &r1).expect("insert r1");
    let r2_id = db::insert(&conn, &r2).expect("insert r2");
    let m1_id = db::insert(&conn, &m1).expect("insert m1");
    let m2_id = db::insert(&conn, &m2).expect("insert m2");
    db::create_link(&conn, &m1_id, &r1_id, "reflects_on").expect("m1→r1");
    db::create_link(&conn, &m2_id, &r1_id, "reflects_on").expect("m2→r1");

    let notified =
        propagate_reflection_invalidation(&conn, &r1_id, &r2_id, "ai:tester").expect("walk");
    assert_eq!(notified.len(), 2);

    // Notification rows landed in the dependent's namespace under
    // /_invalidations.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
            params!["ns-a/_invalidations"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1, "ns-a got 1 notification (for m1)");

    let count_b: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
            params!["ns-b/_invalidations"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count_b, 1, "ns-b got 1 notification (for m2)");
}

#[test]
fn propagate_records_signed_events_row_per_notification() {
    crate::common::assert_no_lineage_dag();
    let conn = fresh_conn();
    let r1 = make_mem("R1", "ns-a", MemoryKind::Reflection);
    let r2 = make_mem("R2", "ns-a", MemoryKind::Reflection);
    let m1 = make_mem("M1", "ns-a", MemoryKind::Observation);
    let r1_id = db::insert(&conn, &r1).expect("insert r1");
    let r2_id = db::insert(&conn, &r2).expect("insert r2");
    let m1_id = db::insert(&conn, &m1).expect("insert m1");
    db::create_link(&conn, &m1_id, &r1_id, "reflects_on").expect("m1→r1");

    let _ = propagate_reflection_invalidation(&conn, &r1_id, &r2_id, "ai:tester").expect("walk");

    let cnt: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            params!["reflection.invalidation_notified"],
            |r| r.get(0),
        )
        .unwrap_or(0);
    assert_eq!(cnt, 1, "one signed_events row per notification");
}

#[test]
fn propagate_with_no_dependents_is_a_no_op() {
    let conn = fresh_conn();
    let r1 = make_mem("R1", "ns-a", MemoryKind::Reflection);
    let r2 = make_mem("R2", "ns-a", MemoryKind::Reflection);
    let r1_id = db::insert(&conn, &r1).expect("insert r1");
    let r2_id = db::insert(&conn, &r2).expect("insert r2");
    let notified =
        propagate_reflection_invalidation(&conn, &r1_id, &r2_id, "ai:tester").expect("walk");
    assert_eq!(notified, Vec::<String>::new());
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE namespace LIKE '%_invalidations'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn metadata_carries_all_four_required_fields() {
    crate::common::assert_no_lineage_dag();
    let conn = fresh_conn();
    let r1 = make_mem("R1", "ns-a", MemoryKind::Reflection);
    let r2 = make_mem("R2", "ns-a", MemoryKind::Reflection);
    let m1 = make_mem("M1", "ns-a", MemoryKind::Observation);
    let r1_id = db::insert(&conn, &r1).expect("insert r1");
    let r2_id = db::insert(&conn, &r2).expect("insert r2");
    let m1_id = db::insert(&conn, &m1).expect("insert m1");
    db::create_link(&conn, &m1_id, &r1_id, "reflects_on").expect("m1→r1");

    let _ = propagate_reflection_invalidation(&conn, &r1_id, &r2_id, "ai:tester").expect("walk");

    let meta_str: String = conn
        .query_row(
            "SELECT metadata FROM memories WHERE namespace = ?1 LIMIT 1",
            params!["ns-a/_invalidations"],
            |r| r.get(0),
        )
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap();
    assert_eq!(meta["dependent_id"].as_str(), Some(m1_id.as_str()));
    assert_eq!(meta["invalidated_id"].as_str(), Some(r1_id.as_str()));
    assert_eq!(meta["invalidating_id"].as_str(), Some(r2_id.as_str()));
    assert!(meta["timestamp"].is_string());
    assert_eq!(
        meta["notification_kind"].as_str(),
        Some("reflection_invalidation")
    );
}

/// v1.0.0 #3465 — the enforcement the `webhook_events` module doc
/// has always CLAIMED ("statically-asserted to contain every const
/// here via the unit test `webhook_event_consts_appear_in_array`")
/// but which did not exist anywhere in the tree: a const added to
/// `mod webhook_events` and forgotten in [`ai_memory::subscriptions::WEBHOOK_EVENT_TYPES`] is
/// silently unsubscribable — `insert` refuses it with "unknown
/// webhook event type" while the emitter fires it into the void,
/// and no test says a word.
///
/// Rather than restate the list (which would drift the same way),
/// this parses `mod webhook_events` out of THIS file and asserts
/// every `pub const` string literal in it appears in the array.
/// Unit tests run with the crate root as CWD.
#[test]
fn webhook_event_consts_appear_in_array() {
    let mut found = Vec::new();
    let root = ai_memory::workspace_paths::workspace_root();
    for rel in ["subscriptions.rs", "models/config_defaults.rs"] {
        let full = ai_memory::workspace_paths::find_workspace_src_file(&root, rel)
            .unwrap_or_else(|| panic!("locate {rel} in workspace source roots"));
        let src = std::fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("read {}: {e}", full.display()))
            .replace("\r\n", "\n");
        let start = src
            .find("\npub mod webhook_events {")
            .unwrap_or_else(|| panic!("locate `pub mod webhook_events` in {}", full.display()));
        let body = &src[start..];
        let end = body
            .find("\n}\n")
            .unwrap_or_else(|| panic!("locate end of webhook_events mod in {}", full.display()));
        for line in body[..end].lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("pub const ") else {
                continue;
            };
            let Some((_, literal)) = rest.split_once("= \"") else {
                continue;
            };
            let Some((value, _)) = literal.split_once('"') else {
                continue;
            };
            found.push(value.to_string());
        }
    }
    assert!(
        found.len() >= 5,
        "parser found only {found:?} — the extraction broke, not the invariant"
    );
    for value in &found {
        assert!(
            ai_memory::subscriptions::WEBHOOK_EVENT_TYPES.contains(&value.as_str()),
            "webhook_events::* const {value:?} is missing from ai_memory::subscriptions::WEBHOOK_EVENT_TYPES; \
             subscribers cannot opt in to an event the canonical list omits"
        );
    }
    // And the array must not name an event no const backs (the
    // MCP tool-name entries are the deliberate exception).
    for event in ai_memory::subscriptions::WEBHOOK_EVENT_TYPES {
        let backed = found.iter().any(|f| f == event)
            || ai_memory::mcp::test_tool_names::ALL.contains(event);
        assert!(
            backed,
            "ai_memory::subscriptions::WEBHOOK_EVENT_TYPES entry {event:?} is backed by neither a \
             webhook_events const nor an MCP tool name"
        );
    }
}
