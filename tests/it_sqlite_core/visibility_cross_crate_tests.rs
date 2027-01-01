// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3507 — the ONE visibility-clause generator serves both
//! backends, and only the parameter dialect differs.
//!
//! Two properties are load-bearing and neither is obvious from reading
//! the generator:
//!
//! 1. the SQLite rendering is BYTE-IDENTICAL to the pre-#3507 literal, so
//!    adding the dialect knob cannot have silently changed what `recall`,
//!    `search`, `list` and the source-uri paths admit;
//! 2. the PostgreSQL rendering differs from it ONLY by substituting `?n`
//!    with `$n::text` — if a future edit spelled the pg predicate
//!    differently in any other way, the two backends would start
//!    disagreeing about visibility, which is the #951 drift this crate
//!    treats as a defect.

use ai_memory::identity::owner_stamp::caller_owns_for_mutation;
use ai_memory::models::{ConfidenceSource, LifecycleState, Memory, MemoryKind, Tier};
use ai_memory::visibility::{SqlParamStyle, is_visible_to_scope_agent};
use serde_json::json;

/// The verbatim SQLite rendering for `(start = 4, caller = 8,
/// alias = "m")` — the shape `ai_memory::storage::list_by_source_uri` binds
/// (updated in `#10874` to escape literal backslashes before `%` and `_` so
/// `ESCAPE '\\'` matches the proved Trust Kernel subtree predicate).
/// Frozen as a literal on purpose: deriving it from the generator would
/// make the assertion a tautology.
const FROZEN_SQLITE_4_8_M: &str = "AND (\
        ?4 IS NULL \
        OR m.scope_idx = 'collective' \
        OR (m.scope_idx = 'private' AND ?8 IS NOT NULL AND (m.agent_id_idx = ?8 OR m.target_agent_id_idx = ?8)) \
        OR (m.scope_idx = 'team' AND ?5 IS NOT NULL AND (m.namespace = ?5 OR m.namespace LIKE replace(replace(replace(?5, '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
        OR (m.scope_idx = 'unit' AND ?6 IS NOT NULL AND (m.namespace = ?6 OR m.namespace LIKE replace(replace(replace(?6, '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
        OR (m.scope_idx = 'org'  AND ?7  IS NOT NULL AND (m.namespace = ?7  OR m.namespace LIKE replace(replace(replace(?7, '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\'))\
    )";

#[test]
fn sqlite_rendering_is_byte_identical_to_the_pre_3507_literal() {
    assert_eq!(
        ai_memory::storage::visibility_clause_for_test(SqlParamStyle::Sqlite, 4, 8, "m"),
        FROZEN_SQLITE_4_8_M,
        "#3507: the dialect knob must not have changed the SQLite predicate — \
         every existing recall/search/list call site renders through it"
    );
}

#[test]
fn postgres_rendering_differs_only_in_parameter_dialect() {
    let sqlite = ai_memory::storage::visibility_clause_for_test(SqlParamStyle::Sqlite, 4, 8, "m");
    let postgres =
        ai_memory::storage::visibility_clause_for_test(SqlParamStyle::Postgres, 4, 8, "m");
    assert_ne!(sqlite, postgres, "the two dialects must not be identical");
    // Rewrite the sqlite form into the pg dialect and demand equality.
    // Highest index first so `?4` cannot be rewritten before `?8`.
    let mut rewritten = sqlite;
    for n in (4..=8).rev() {
        rewritten = rewritten.replace(&format!("?{n}"), &format!("${n}::text"));
    }
    assert_eq!(
        rewritten, postgres,
        "#3507: the postgres predicate must differ from the sqlite one ONLY by \
         the bound-parameter spelling — any other divergence makes the two \
         backends disagree about who can read what"
    );
}

#[test]
fn text_param_renders_each_dialect() {
    assert_eq!(SqlParamStyle::Sqlite.text_param(3), "?3");
    assert_eq!(SqlParamStyle::Postgres.text_param(3), "$3::text");
}

fn mem_with_metadata(metadata: serde_json::Value) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "test-id".to_string(),
        tier: Tier::Long,
        namespace: "test-ns".to_string(),
        title: "test".to_string(),
        content: "test".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "2026-05-20T00:00:00Z".to_string(),
        updated_at: "2026-05-20T00:00:00Z".to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: vec![],
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

#[test]
fn caller_owns_for_mutation_1786() {
    use ai_memory::identity::owner_stamp::{
        MutationSite, UnstampedMutationMode, funnel, metadata_admits_mutation_with_mode,
    };
    let site = MutationSite::sqlite(funnel::UPDATE);
    // #3124 rule (e) census — the pre-#3124 pin "Unstamped row → ANYONE
    // may mutate" is the `warn` (default) posture of the ONE predicate;
    // `refuse` is its twin. Pinned through the explicit-mode seam so no
    // lib test has to mutate the process environment.
    let unstamped = mem_with_metadata(json!({}));
    assert!(metadata_admits_mutation_with_mode(
        &unstamped.metadata,
        &unstamped.id,
        "ai:alice",
        false,
        site,
        UnstampedMutationMode::Warn
    ));
    assert!(!metadata_admits_mutation_with_mode(
        &unstamped.metadata,
        &unstamped.id,
        "ai:alice",
        false,
        site,
        UnstampedMutationMode::Refuse
    ));
    // #3124 R2 — a MALFORMED (non-string) owner is neither matched nor
    // admitted as unstamped, in either posture (pre-#3124 `as_str()`
    // treated it as unstamped → mutable by anyone).
    let malformed = mem_with_metadata(json!({"agent_id": 123}));
    for mode in [UnstampedMutationMode::Warn, UnstampedMutationMode::Refuse] {
        assert!(!metadata_admits_mutation_with_mode(
            &malformed.metadata,
            &malformed.id,
            "123",
            false,
            site,
            mode
        ));
    }
    // #3124 — an unstamped row is not an addressed inbox row: the inbox
    // carve-out does not rescue it under `refuse` (the #1628 shape).
    let unstamped_inbox = mem_with_metadata(json!({"target_agent_id": "ai:bob"}));
    assert!(!metadata_admits_mutation_with_mode(
        &unstamped_inbox.metadata,
        &unstamped_inbox.id,
        "ai:bob",
        true,
        site,
        UnstampedMutationMode::Refuse
    ));

    // Self-owned → ok; cross-owner → REFUSED (the gap #1786 closes).
    let alice = mem_with_metadata(json!({"agent_id": "ai:alice"}));
    assert!(caller_owns_for_mutation(&alice, "ai:alice", false, site));
    assert!(!caller_owns_for_mutation(&alice, "ai:bob", false, site));

    // Daemon principal bypasses (curator / internal mutations).
    assert!(caller_owns_for_mutation(
        &alice,
        ai_memory::identity::sentinels::DAEMON_PRINCIPAL,
        false,
        site
    ));

    // Inbox carve-out applies ONLY when allow_inbox=true (delete-side).
    let inbox = mem_with_metadata(json!({
        "agent_id": "ai:alice",
        "target_agent_id": "ai:bob"
    }));
    assert!(
        !caller_owns_for_mutation(&inbox, "ai:bob", false, site),
        "no inbox carve-out without allow_inbox"
    );
    assert!(
        caller_owns_for_mutation(&inbox, "ai:bob", true, site),
        "inbox recipient may mutate with allow_inbox"
    );
}

#[test]
fn scope_agent_preserves_legacy_inbox_recipient_3386() {
    let mut m = mem_with_metadata(json!({
        "agent_id": "ai:alice",
        "recipient_agent_id": "ai:bob",
    }));
    m.namespace = format!("{}ai:bob", ai_memory::LEGACY_INBOX_NAMESPACE_PREFIX);
    assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:bob")));
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", Some("ai:eve")));
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", None));
    // The existing private-inbox fallback is namespace-bound.
    m.namespace = "team/notes".to_string();
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", Some("ai:bob")));
}
