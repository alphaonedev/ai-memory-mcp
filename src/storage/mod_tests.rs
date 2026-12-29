// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![allow(clippy::needless_pub_self)]
use super::*;
use crate::models::{MID_TTL_EXTEND_SECS, Memory, SHORT_TTL_EXTEND_SECS, Tier};

pub(super) fn test_db() -> Connection {
    open(std::path::Path::new(":memory:")).unwrap()
}

/// #3188 — minimal standard memory for the namespace parent-detection tests.
pub(self) fn std_memory_3188(id: &str, namespace: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: id.to_string(),
        tier: Tier::Long,
        namespace: namespace.to_string(),
        title: format!("std-{id}"),
        content: "policy".to_string(),
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

/// Insert a minimal memory row with an explicit `updated_at` so the
/// federation-catchup tests can control the range boundary. Only the
/// NOT-NULL/no-default columns are specified; everything else falls to
/// the schema defaults (which `row_to_memory` reads cleanly).
pub(self) fn insert_memory_at(conn: &Connection, id: &str, updated_at: &str) {
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
         VALUES (?1, 'mid', 'ns', ?1, 'content body', ?2, ?2)",
        params![id, updated_at],
    )
    .expect("insert memory row");
}

pub(super) fn make_memory(title: &str, ns: &str, tier: Tier, priority: i32) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: tier.clone(),
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("Content for {title}"),
        tags: vec![],
        priority,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: tier
            .default_ttl_secs()
            .map(|s| (chrono::Utc::now() + chrono::Duration::seconds(s)).to_rfc3339()),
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
    }
}

pub(self) fn mem_with_scope(ns: &str, scope: Option<&str>) -> Memory {
    mem_with_scope_owner(ns, scope, None)
}

// v0.8.0 #1720 A4 — the Private arm is owner-keyed, so the
// `is_visible` matrix test needs to stamp `metadata.agent_id` on
// private rows to assert owner / non-owner / inbox-target outcomes.
pub(self) fn mem_with_scope_owner(ns: &str, scope: Option<&str>, owner: Option<&str>) -> Memory {
    let mut m = make_memory("scoped", ns, Tier::Long, 5);
    let mut map = serde_json::Map::new();
    if let Some(s) = scope {
        map.insert(
            crate::META_KEY_SCOPE.to_string(),
            serde_json::Value::String(s.to_string()),
        );
    }
    if let Some(o) = owner {
        map.insert(
            crate::META_KEY_AGENT_ID.to_string(),
            serde_json::Value::String(o.to_string()),
        );
    }
    if !map.is_empty() {
        m.metadata = serde_json::Value::Object(map);
    }
    m
}

pub(self) fn ttl_gap_secs(created_at: &str, expires_at: &str) -> i64 {
    let base = chrono::DateTime::parse_from_rfc3339(created_at).unwrap();
    let exp = chrono::DateTime::parse_from_rfc3339(expires_at).unwrap();
    // v1.0.0 #2332 (FBL-02) — the funnel canonicalizes the stored
    // rendering to MICROsecond precision while `created_at` keeps
    // nanoseconds, so round the gap to the nearest second instead of
    // truncating (a sub-microsecond shortfall must not read as -1s).
    let ms = (exp - base).num_milliseconds();
    (ms + 500).div_euclid(1000)
}

/// Build a memory whose `content` is exactly `content_len` bytes (ASCII
/// 'x'), so the row's `length(title)+length(content)+length(metadata)`
/// payload size is fully predictable for cap arithmetic.
pub(self) fn sized_memory(
    title: &str,
    ns: &str,
    tier: Tier,
    priority: i32,
    content_len: usize,
) -> Memory {
    let mut m = make_memory(title, ns, tier, priority);
    m.content = "x".repeat(content_len);
    m
}

/// Insert a row with explicit metadata so the reown tests can seed
/// owned / unowned / multi-key shapes.
pub(self) fn insert_with_meta(
    conn: &Connection,
    title: &str,
    ns: &str,
    meta: serde_json::Value,
) -> String {
    let mut m = make_memory(title, ns, Tier::Long, 5);
    m.metadata = meta;
    insert(conn, &m).unwrap()
}

pub(self) fn agent_id_of(conn: &Connection, id: &str) -> Option<String> {
    get(conn, id)
        .unwrap()
        .unwrap()
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub(self) fn insert_with_embedding(
    conn: &Connection,
    title: &str,
    ns: &str,
    embedding: &[f32],
) -> String {
    let mem = make_memory(title, ns, Tier::Long, 5);
    let id = insert(conn, &mem).unwrap();
    set_embedding(
        conn,
        &id,
        embedding,
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    id
}

pub(self) fn column_exists(conn: &Connection, table: &str, column: &str) -> bool {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .unwrap();
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    cols.iter().any(|c| c == column)
}

pub(self) fn index_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1",
        params![name],
        |r| r.get::<_, i64>(0),
    )
    .is_ok()
}

/// Insert a link with an explicit `valid_from` so timeline tests can
/// pin event ordering without relying on wall-clock spread.
pub(self) fn insert_link_at(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    valid_from: &str,
) {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![source_id, target_id, relation, now, valid_from],
    )
    .unwrap();
}

/// Insert a namespace standard with `promote: Owner` (a configured court)
/// but `write: Any` (the write lane open) and return the fresh conn.
pub(self) fn court_ns_conn(ns: &str) -> Connection {
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let conn = test_db();
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Owner,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    let mut standard = make_memory("g10-3-std", &format!("_standards-{ns}"), Tier::Long, 9);
    standard.metadata = serde_json::json!({"governance": policy});
    let sid = insert(&conn, &standard).unwrap();
    set_namespace_standard(&conn, ns, &sid, None).unwrap();
    conn
}

pub(self) fn adj(pairs: &[(&str, &[&str])]) -> std::collections::HashMap<String, Vec<String>> {
    pairs
        .iter()
        .map(|(node, ns)| {
            (
                (*node).to_string(),
                ns.iter().map(|n| (*n).to_string()).collect(),
            )
        })
        .collect()
}

/// Insert a link with explicit `temporal/observed_by` columns so the
/// `kg_query` filter tests can pin behavior without relying on
/// wall-clock spread.
pub(self) fn insert_link_full(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
    observed_by: Option<&str>,
) {
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO memory_links \
         (source_id, target_id, relation, created_at, valid_from, valid_until, observed_by) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            source_id,
            target_id,
            relation,
            now,
            valid_from,
            valid_until,
            observed_by
        ],
    )
    .unwrap();
}

/// Insert a `pending_actions` row with a back-dated `requested_at`
/// so we can drive the sweeper without `tokio::time` games.
pub(self) fn insert_stale_pending(
    conn: &Connection,
    id: &str,
    namespace: &str,
    age_secs: i64,
    per_row_timeout: Option<i64>,
) {
    let requested_at = (chrono::Utc::now() - chrono::Duration::seconds(age_secs)).to_rfc3339();
    conn.execute(
        "INSERT INTO pending_actions
         (id, action_type, namespace, payload, requested_by, requested_at,
          status, default_timeout_seconds)
         VALUES (?1, 'store', ?2, '{}', 'tester', ?3, 'pending', ?4)",
        params![id, namespace, requested_at, per_row_timeout],
    )
    .unwrap();
}

/// Helper — count signed_events rows matching `event_type`. Used by
/// the audit-emit tests below so they don't have to scrape the table
/// in raw SQL each time.
pub(self) fn count_signed_events(conn: &Connection, event_type: &str) -> usize {
    crate::signed_events::list_signed_events(conn, None, 1000, 0)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.event_type == event_type)
        .count()
}

/// #2633 — seed `ns` with a namespace standard whose governance policy
/// names `approver` as the DESIGNATED single approver
/// (`ApproverType::Agent`), with `write: Approve` so the arm is live.
pub(self) fn seed_agent_approver_ns(conn: &Connection, ns: &str, approver: &str) {
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    let policy = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Approve,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Agent(approver.to_string()),
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    let mut standard = make_memory(
        &format!("std-2538-{ns}"),
        &format!("_standards-{ns}"),
        Tier::Long,
        9,
    );
    standard.metadata = serde_json::json!({"governance": policy});
    let sid = insert(conn, &standard).unwrap();
    set_namespace_standard(conn, ns, &sid, None).unwrap();
}

/// Count the number of `signed_events` rows for a given event_type
/// and substring match on the row's `payload_hash`-bearing row.
/// Used by the audit emit tests below.
pub(self) fn count_signed_events_of_type(conn: &Connection, event_type: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
        params![event_type],
        |r| r.get(0),
    )
    .unwrap()
}

#[path = "mod_tests/part_01_tests.rs"]
mod part_01_tests;
#[path = "mod_tests/part_02_tests.rs"]
mod part_02_tests;
#[path = "mod_tests/part_03_tests.rs"]
mod part_03_tests;
#[path = "mod_tests/part_04_tests.rs"]
mod part_04_tests;
#[path = "mod_tests/part_05_tests.rs"]
mod part_05_tests;
#[path = "mod_tests/part_06_tests.rs"]
mod part_06_tests;
#[path = "mod_tests/part_07_tests.rs"]
mod part_07_tests;
#[path = "mod_tests/part_08_tests.rs"]
mod part_08_tests;
#[path = "mod_tests/part_09_tests.rs"]
mod part_09_tests;
#[path = "mod_tests/part_10_tests.rs"]
mod part_10_tests;
#[path = "mod_tests/part_11_tests.rs"]
mod part_11_tests;
#[path = "mod_tests/part_12_tests.rs"]
mod part_12_tests;
