// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9708 — MCP `kg_invalidate` and sibling `swarm_rewind` owner/K9 gates must
//! fail closed when the referenced source/root memory row is absent, hidden
//! (contaminated/tombstoned/quarantined), or unreadable.

// consolidated: promoted inner attribute to parent module
//
//
//
//

use std::path::Path;
use std::sync::{LazyLock, Mutex, MutexGuard};

use ai_memory::approvals::{
    SyntheticPermissionRule, clear_synthetic_rules_for_test, record_synthetic_rule,
};
use ai_memory::db;
use ai_memory::governance::{
    PermissionRule, RuleDecision, clear_active_permission_rules_for_test,
    set_active_permission_rules,
};
use ai_memory::mcp::handle_swarm_rewind;
use ai_memory::mcp::tools::kg_invalidate::handle_kg_invalidate;
use ai_memory::models::{LifecycleState, Memory, MemoryKind, Tier};
use serde_json::json;

const VICTIM: &str = "ai:victim-9708";
const STRANGER: &str = "ai:stranger-9708";
const ABSENT_SOURCE_ID: &str = "99999999-9999-4999-8999-999999999708";
const NS_SECRET: &str = "secret/ns-9708";
const RELATION: &str = "related_to";

static ENV_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn lock_env() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct AgentIdEnvGuard {
    prev: Option<std::ffi::OsString>,
}

impl AgentIdEnvGuard {
    fn set(val: Option<&str>) -> Self {
        let prev = std::env::var_os("AI_MEMORY_AGENT_ID");
        // SAFETY: every test in this binary holds `ENV_LOCK` before mutating env.
        unsafe {
            match val {
                Some(v) => std::env::set_var("AI_MEMORY_AGENT_ID", v),
                None => std::env::remove_var("AI_MEMORY_AGENT_ID"),
            }
        }
        Self { prev }
    }
}

impl Drop for AgentIdEnvGuard {
    fn drop(&mut self) {
        // SAFETY: dropped while test still holds `ENV_LOCK`.
        unsafe {
            match self.prev.take() {
                Some(v) => std::env::set_var("AI_MEMORY_AGENT_ID", v),
                None => std::env::remove_var("AI_MEMORY_AGENT_ID"),
            }
        }
    }
}

fn fresh_conn() -> rusqlite::Connection {
    db::open(Path::new(":memory:")).expect("open in-memory db")
}

fn seed_memory(conn: &rusqlite::Connection, ns: &str, owner: &str, title: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("content for {title}"),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({ "agent_id": owner }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ai_memory::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem).expect("insert memory")
}

fn seed_orphan_edge(conn: &rusqlite::Connection, source_id: &str, target_id: &str) {
    conn.execute_batch("PRAGMA foreign_keys = OFF;")
        .expect("disable fk");
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) \
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            source_id,
            target_id,
            RELATION,
            chrono::Utc::now().to_rfc3339()
        ],
    )
    .expect("seed orphan edge");
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .expect("enable fk");
}

fn link_valid_until(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
) -> Option<String> {
    conn.query_row(
        "SELECT valid_until FROM memory_links \
         WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
        rusqlite::params![source_id, target_id, RELATION],
        |r| r.get(0),
    )
    .expect("query valid_until")
}

/// #9708 RED-FIRST: an orphan edge (absent source row, seeded with
/// `PRAGMA foreign_keys = OFF`) must be refused fail-closed under an enforced
/// caller with `SOURCE_MEMORY_NOT_FOUND`, leaving `valid_until` untouched.
#[test]
fn kg_invalidate_orphan_edge_refuses_enforced_stranger_9708() {
    let _lock = lock_env();
    let _agent = AgentIdEnvGuard::set(Some(STRANGER));
    clear_active_permission_rules_for_test();

    let conn = fresh_conn();
    let target_id = seed_memory(&conn, NS_SECRET, VICTIM, "victim-target");
    seed_orphan_edge(&conn, ABSENT_SOURCE_ID, &target_id);

    let params = json!({
        "source_id": ABSENT_SOURCE_ID,
        "target_id": target_id,
        "relation": RELATION,
    });
    let err = handle_kg_invalidate(&conn, Path::new(":memory:"), &params)
        .expect_err("enforced caller must NOT invalidate an orphan edge");
    assert_eq!(
        err,
        ai_memory::errors::msg::SOURCE_MEMORY_NOT_FOUND,
        "exact HTTP-twin refusal text expected"
    );
    assert_eq!(
        link_valid_until(&conn, ABSENT_SOURCE_ID, &target_id),
        None,
        "orphan edge valid_until must remain untouched"
    );
}

/// #9708 RED-FIRST: a hidden/contaminated/tombstoned source row owned by
/// `VICTIM` returns `Ok(None)` from visibility-filtered `db::get`; `kg_invalidate`
/// must read unfiltered (`db::get_any`) and refuse a non-owner with
/// `CALLER_DOES_NOT_OWN_MEMORY`, leaving `valid_until` untouched.
#[test]
fn kg_invalidate_hidden_source_owned_by_victim_refuses_stranger_9708() {
    let _lock = lock_env();
    let _agent = AgentIdEnvGuard::set(Some(STRANGER));
    clear_active_permission_rules_for_test();

    let conn = fresh_conn();
    let src_id = seed_memory(&conn, NS_SECRET, VICTIM, "victim-hidden-src");
    let tgt_id = seed_memory(&conn, NS_SECRET, VICTIM, "victim-tgt");
    db::create_link(&conn, &src_id, &tgt_id, RELATION).expect("create link");
    conn.execute(
        "UPDATE memories SET lifecycle_state = 'contaminated' WHERE id = ?1",
        rusqlite::params![&src_id],
    )
    .expect("hide source row");
    assert!(
        db::get(&conn, &src_id).expect("db::get").is_none(),
        "precondition: visibility-filtered db::get hides contaminated row"
    );

    let params = json!({
        "source_id": src_id,
        "target_id": tgt_id,
        "relation": RELATION,
    });
    let err = handle_kg_invalidate(&conn, Path::new(":memory:"), &params)
        .expect_err("non-owner must be refused even when source row is hidden");
    assert_eq!(err, ai_memory::errors::msg::CALLER_DOES_NOT_OWN_MEMORY);
    assert_eq!(
        link_valid_until(&conn, &src_id, &tgt_id),
        None,
        "edge valid_until must remain untouched"
    );
}

/// #9708 Comment 1 RED-FIRST: a corrupted/unreadable source row must fail
/// closed with a read error (never folded into `DEFAULT_NAMESPACE` in the K9
/// lookup or skipped in the owner gate).
#[test]
fn kg_invalidate_corrupt_source_row_fails_closed_9708() {
    let _lock = lock_env();
    let _agent = AgentIdEnvGuard::set(None);
    clear_active_permission_rules_for_test();

    let conn = fresh_conn();
    let src_id = seed_memory(&conn, NS_SECRET, VICTIM, "corrupt-src");
    let tgt_id = seed_memory(&conn, NS_SECRET, VICTIM, "corrupt-tgt");
    db::create_link(&conn, &src_id, &tgt_id, RELATION).expect("create link");
    conn.execute(
        "UPDATE memories SET tags = X'00' WHERE id = ?1",
        rusqlite::params![&src_id],
    )
    .expect("corrupt tags");
    assert!(
        db::get_any(&conn, &src_id).is_err(),
        "precondition: db::get_any must error on BLOB tags"
    );

    let params = json!({
        "source_id": src_id,
        "target_id": tgt_id,
        "relation": RELATION,
    });
    let err = handle_kg_invalidate(&conn, Path::new(":memory:"), &params)
        .expect_err("corrupt source row must return an error, not fall back to default namespace");
    assert!(
        !err.is_empty(),
        "sanitized foreign error text must be non-empty"
    );
    assert_eq!(
        link_valid_until(&conn, &src_id, &tgt_id),
        None,
        "edge valid_until must remain untouched on source read error"
    );
}

/// #9708 Comment 1 RED-FIRST: when K9 permission rules are active, an orphan
/// edge (absent source row) must NOT silently fold into `DEFAULT_NAMESPACE`
/// to bypass a namespace-scoped deny rule.
#[test]
fn kg_invalidate_orphan_edge_with_active_k9_rules_refuses_9708() {
    let _lock = lock_env();
    let _agent = AgentIdEnvGuard::set(None);
    set_active_permission_rules(vec![PermissionRule {
        op: "memory_link".to_string(),
        namespace_pattern: format!("{NS_SECRET}*"),
        agent_pattern: "*".to_string(),
        decision: RuleDecision::Deny,
        reason: Some("secret links locked".to_string()),
    }]);

    let conn = fresh_conn();
    let tgt_id = seed_memory(&conn, NS_SECRET, VICTIM, "k9-tgt");
    seed_orphan_edge(&conn, ABSENT_SOURCE_ID, &tgt_id);

    let params = json!({
        "source_id": ABSENT_SOURCE_ID,
        "target_id": tgt_id,
        "relation": RELATION,
    });
    let res = handle_kg_invalidate(&conn, Path::new(":memory:"), &params);
    clear_active_permission_rules_for_test();

    let err = res.expect_err("orphan edge must refuse when K9 permission rules are active");
    assert_eq!(err, ai_memory::errors::msg::SOURCE_MEMORY_NOT_FOUND);
    assert_eq!(
        link_valid_until(&conn, ABSENT_SOURCE_ID, &tgt_id),
        None,
        "edge valid_until must remain untouched"
    );
}

/// #9708 Security R2: when K10 synthetic deny rules are active (even with
/// `AI_MEMORY_AGENT_ID` unset and `active_permission_rules()` empty), an orphan
/// edge must still refuse fail-closed with `SOURCE_MEMORY_NOT_FOUND` instead of
/// folding into `DEFAULT_NAMESPACE`.
#[test]
fn kg_invalidate_orphan_edge_with_active_k10_synthetic_rule_refuses_9708() {
    struct ClearSyntheticOnDrop;
    impl Drop for ClearSyntheticOnDrop {
        fn drop(&mut self) {
            clear_synthetic_rules_for_test();
        }
    }

    let _lock = lock_env();
    let _agent = AgentIdEnvGuard::set(None);
    clear_active_permission_rules_for_test();
    clear_synthetic_rules_for_test();
    let _synth_guard = ClearSyntheticOnDrop;

    record_synthetic_rule(SyntheticPermissionRule {
        action_type: "link".to_string(),
        namespace: NS_SECRET.to_string(),
        agent_id: None,
        decision: "deny".to_string(),
        recorded_at: chrono::Utc::now().to_rfc3339(),
    });
    assert!(
        ai_memory::permissions::active_permission_rules().is_empty(),
        "precondition: static K9 permission rules must be empty"
    );

    let conn = fresh_conn();
    let tgt_id = seed_memory(&conn, NS_SECRET, VICTIM, "k10-tgt");
    seed_orphan_edge(&conn, ABSENT_SOURCE_ID, &tgt_id);

    let params = json!({
        "source_id": ABSENT_SOURCE_ID,
        "target_id": tgt_id,
        "relation": RELATION,
    });
    let err = handle_kg_invalidate(&conn, Path::new(":memory:"), &params)
        .expect_err("orphan edge must refuse when a K10 synthetic rule is active");
    assert_eq!(err, ai_memory::errors::msg::SOURCE_MEMORY_NOT_FOUND);
    assert_eq!(
        link_valid_until(&conn, ABSENT_SOURCE_ID, &tgt_id),
        None,
        "edge valid_until must remain untouched"
    );
}

/// #9708 sibling (`ai_memory::mcp::tools::swarm_rewind`) RED-FIRST:
/// when a cascade root owned by `VICTIM` is already `contaminated` (hidden from
/// `db::get`, still visible to `namespace_by_id` and `db::get_any`), a non-owner
/// (`STRANGER`) calling `handle_swarm_rewind` must be refused with
/// `CALLER_DOES_NOT_OWN_MEMORY` instead of skipping the owner gate.
/// Meanwhile, `VICTIM` (the real owner) must still succeed idempotently.
#[test]
fn swarm_rewind_hidden_root_refuses_non_owner_and_allows_owner_9708() {
    let _lock = lock_env();
    clear_active_permission_rules_for_test();

    let conn = fresh_conn();
    let root_id = seed_memory(&conn, NS_SECRET, VICTIM, "victim-cascade-root");

    // Victim rewinds their own root once (root becomes `contaminated`, hidden from `db::get`).
    {
        let _victim_env = AgentIdEnvGuard::set(Some(VICTIM));
        let first = handle_swarm_rewind(&conn, &json!({ "to": root_id }))
            .expect("owner initial rewind succeeds");
        assert_eq!(first["already_rewound"], json!(false));
    }
    assert!(
        db::get(&conn, &root_id).expect("db::get").is_none(),
        "precondition: contaminated root is hidden from db::get"
    );

    // Non-owner attempts to rewind the already-contaminated root -> MUST REFUSE.
    {
        let _stranger_env = AgentIdEnvGuard::set(Some(STRANGER));
        let err = handle_swarm_rewind(&conn, &json!({ "to": root_id }))
            .expect_err("non-owner must NOT bypass owner gate on hidden/contaminated root");
        assert_eq!(err, ai_memory::errors::msg::CALLER_DOES_NOT_OWN_MEMORY);
    }

    // Real owner re-running rewind idempotently -> MUST STILL SUCCEED.
    {
        let _victim_env = AgentIdEnvGuard::set(Some(VICTIM));
        let rerun = handle_swarm_rewind(&conn, &json!({ "to": root_id }))
            .expect("owner idempotent re-run must still succeed");
        assert_eq!(rerun["already_rewound"], json!(true));
    }
}
