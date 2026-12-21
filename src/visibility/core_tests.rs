// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
use serde_json::json;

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
        lifecycle_state: crate::models::LifecycleState::Open,
    }
}

#[test]
fn private_default_owner_can_see() {
    let m = mem_with_metadata(json!({"agent_id": "alice"}));
    assert!(is_visible_to_caller(&m, "alice"));
}

#[test]
fn private_default_non_owner_cannot_see() {
    let m = mem_with_metadata(json!({"agent_id": "alice"}));
    assert!(!is_visible_to_caller(&m, "bob"));
}

#[test]
fn explicit_private_owner_can_see() {
    let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "private"}));
    assert!(is_visible_to_caller(&m, "alice"));
}

#[test]
fn explicit_private_non_owner_cannot_see() {
    let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "private"}));
    assert!(!is_visible_to_caller(&m, "bob"));
}

#[test]
fn shared_scope_anyone_can_see() {
    // #1921 — an UNKNOWN / legacy scope string ("shared") stays broadly
    // visible: this is the documented federation shareable-shape posture
    // (#948 / #978, `scope=shared` projects to any allowlisted peer).
    // #1921 deliberately does NOT tighten this arm — only team/unit/org
    // move to subtree enforcement.
    let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "shared"}));
    assert!(is_visible_to_caller(&m, "bob"));
    assert!(is_visible_to_caller(&m, "carol"));
}

#[test]
fn collective_scope_anyone_can_see() {
    // `collective` is the ONLY scope that is genuinely world-readable.
    let m = mem_with_metadata(json!({"agent_id": "alice", "scope": "collective"}));
    assert!(is_visible_to_caller(&m, "bob"));
    assert!(is_visible_to_caller(&m, "carol"));
}

// ---- #1921 ADVERSARIAL: team/unit/org are subtree-restricted -------
//
// Reproduces the CWE-863 exploit: a co-tenant caller in a DIFFERENT
// namespace subtree lists/gets a victim's team/unit/org-scoped row.
// Pre-fix `is_visible_to_caller` returned `true` unconditionally for
// these scopes; post-fix the cross-subtree caller is DENIED while the
// in-subtree caller is still allowed.

#[test]
fn team_scope_blocks_cross_subtree_caller_1921() {
    let m = mem_with_metadata(json!({"agent_id": "victimorg/unitB/teamC/x", "scope": "team"}));
    // The row lives in the victim's team namespace.
    let m = Memory {
        namespace: "victimorg/unitB/teamC/x".to_string(),
        ..m
    };
    // Attacker in an unrelated subtree: BLOCKED (was leaked pre-fix).
    assert!(
        !is_visible_to_caller(&m, "attackerorg/unitZ/teamZ/a"),
        "#1921: cross-subtree caller must NOT see a team-scoped row"
    );
    // A peer inside the SAME team subtree: allowed (legit team read).
    assert!(
        is_visible_to_caller(&m, "victimorg/unitB/teamC/y"),
        "#1921: same-team caller retains legitimate visibility"
    );
}

#[test]
fn unit_and_org_scope_block_cross_subtree_caller_1921() {
    let base = mem_with_metadata(json!({"agent_id": "victimorg/unitB/teamC/x"}));
    let unit_row = Memory {
        namespace: "victimorg/unitB/teamC/x".to_string(),
        metadata: json!({"agent_id": "victimorg/unitB/teamC/x", "scope": "unit"}),
        ..base.clone()
    };
    let org_row = Memory {
        namespace: "victimorg/unitB/teamC/x".to_string(),
        metadata: json!({"agent_id": "victimorg/unitB/teamC/x", "scope": "org"}),
        ..base
    };
    // Different org entirely → BLOCKED for both unit and org scope.
    assert!(!is_visible_to_caller(&unit_row, "attackerorg/u/t/a"));
    assert!(!is_visible_to_caller(&org_row, "attackerorg/u/t/a"));
    // Same unit, different team → unit + org scope visible.
    assert!(is_visible_to_caller(&unit_row, "victimorg/unitB/teamD/z"));
    assert!(is_visible_to_caller(&org_row, "victimorg/unitX/teamY/z"));
    // Anonymous synthetic id (no `/`) → no ancestors → fail-closed.
    assert!(!is_visible_to_caller(&unit_row, "anonymous:req-abc123"));
    assert!(!is_visible_to_caller(&org_row, "anonymous:req-abc123"));
}

#[test]
fn inbox_target_can_see_private_row() {
    // Inbox carve-out: sender stamps target_agent_id; recipient
    // reads their own inbox even though scope=private under
    // sender's ownership.
    let m = mem_with_metadata(json!({
        "agent_id": "alice",
        "scope": "private",
        "target_agent_id": "bob"
    }));
    assert!(is_visible_to_caller(&m, "bob"));
    // Non-target non-owner still blocked.
    assert!(!is_visible_to_caller(&m, "carol"));
}

#[test]
fn empty_owner_blocks_named_caller() {
    // Legacy unowned (no agent_id) scope=private rows are NOT
    // visible to a named caller — the empty `owner` string
    // doesn't match "alice", so the predicate denies. (Higher-
    // level handler code interprets empty owner as
    // "unowned-legacy" and may treat that as claimable, but
    // the predicate itself is strict-equality.)
    let m = mem_with_metadata(json!({"scope": "private"}));
    assert!(!is_visible_to_caller(&m, "alice"));
}

#[test]
fn empty_owner_not_visible_to_empty_caller_9356() {
    // #9356 — the "" == "" equality was reachable (session_start read
    // the raw empty header; federation_sync_since falls back to ""), so
    // a blank caller saw every owner-less private row. Fail closed.
    let m = mem_with_metadata(json!({"scope": "private"}));
    assert!(!is_visible_to_caller(&m, ""));
    assert!(!is_visible_to_caller(&m, " \t"));
}

#[test]
fn caller_owns_for_mutation_1786() {
    use crate::identity::owner_stamp::{
        MutationSite, UnstampedMutationMode, caller_owns_for_mutation, funnel,
        metadata_admits_mutation_with_mode,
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
        crate::identity::sentinels::DAEMON_PRINCIPAL,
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
fn legacy_owner_admits_read_is_unchanged_3124() {
    // The read-side predicate keeps the pre-#3124 semantics verbatim.
    assert!(legacy_owner_admits_read(
        &mem_with_metadata(json!({})),
        "ai:x",
        true
    ));
    assert!(legacy_owner_admits_read(
        &mem_with_metadata(json!({"agent_id": 7})),
        "ai:x",
        false
    ));
    assert!(!legacy_owner_admits_read(
        &mem_with_metadata(json!({"agent_id": "ai:a"})),
        "ai:x",
        false
    ));
}

// -----------------------------------------------------------------------
// #3386 — `is_visible_to_scope_agent`: the in-process twin of the SQL
// `visibility_clause` (subtree arms keyed on `as_agent`, private arm keyed
// on the identified caller).
// -----------------------------------------------------------------------

/// A `scope=team` row sitting in `acme/eng/notes`.
fn team_scoped_row() -> Memory {
    let mut m = mem_with_metadata(json!({"agent_id": "acme/eng/alice", "scope": "team"}));
    m.namespace = "acme/eng/notes".to_string();
    m
}

#[test]
fn scope_agent_subtree_arm_is_keyed_on_as_agent_3386() {
    let m = team_scoped_row();
    // ALLOWED — the scope agent is inside the row's team subtree.
    assert!(is_visible_to_scope_agent(
        &m,
        "acme/eng/alice",
        Some("acme/eng/alice")
    ));
    // DENIED — outside it, even though the CALLER can see the row. This is
    // the narrowing `as_agent` is supposed to perform and did not, pre-#3386.
    assert!(is_visible_to_caller(&m, "acme/eng/alice"));
    assert!(!is_visible_to_scope_agent(
        &m,
        "other/team/bob",
        Some("acme/eng/alice")
    ));
}

#[test]
fn scope_agent_private_arm_is_keyed_on_the_caller_3386() {
    // Owner-keyed private (scope key ABSENT — the NHI default).
    let m = mem_with_metadata(json!({"agent_id": "ai:alice"}));
    // ALLOWED — the identified caller owns it; the scope agent is
    // irrelevant to the private arm, exactly as the SQL clause binds it.
    assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:alice")));
    // DENIED — no identified caller: FAIL CLOSED. A self-asserted
    // `as_agent` naming the owner must NOT unlock the row, or the wire
    // value would widen a fail-closed baseline.
    assert!(!is_visible_to_scope_agent(&m, "ai:alice", None));
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", None));
    // DENIED — an identified caller who is not the owner.
    assert!(!is_visible_to_scope_agent(&m, "ai:alice", Some("ai:bob")));
}

#[test]
fn scope_agent_preserves_legacy_inbox_recipient_3386() {
    let mut m = mem_with_metadata(json!({
        "agent_id": "ai:alice",
        "recipient_agent_id": "ai:bob",
    }));
    m.namespace = format!("{}ai:bob", crate::LEGACY_INBOX_NAMESPACE_PREFIX);
    assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:bob")));
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", Some("ai:eve")));
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", None));
    // The existing private-inbox fallback is namespace-bound.
    m.namespace = "team/notes".to_string();
    assert!(!is_visible_to_scope_agent(&m, "ai:bob", Some("ai:bob")));
}

#[test]
fn scope_agent_broad_arms_need_no_caller_3386() {
    // `collective` and the closed legacy `shared` token stay broadly
    // visible with no caller at all — the private-arm tightening above
    // must not leak into them.
    let collective = mem_with_metadata(json!({"agent_id": "ai:alice", "scope": "collective"}));
    assert!(is_visible_to_scope_agent(&collective, "ai:bob", None));
    let shared = mem_with_metadata(json!({"agent_id": "ai:alice", "scope": "shared"}));
    assert!(is_visible_to_scope_agent(&shared, "ai:bob", None));
}

#[test]
fn scope_agent_unrecognised_token_takes_the_private_arm_3386() {
    // #2633 — a typo'd token is owner-keyed private, so it also fails
    // closed without an identified caller. Pins that the extracted
    // `classify_scope` kept the #2633 narrowing on BOTH predicates.
    let m = mem_with_metadata(json!({"agent_id": "ai:alice", "scope": "sharedd"}));
    assert!(!is_visible_to_scope_agent(&m, "ai:alice", None));
    assert!(is_visible_to_scope_agent(&m, "ai:bob", Some("ai:alice")));
    // ... and that `is_visible_by_fields` is unchanged by the refactor.
    assert!(is_visible_to_caller(&m, "ai:alice"));
    assert!(!is_visible_to_caller(&m, "ai:bob"));
}
