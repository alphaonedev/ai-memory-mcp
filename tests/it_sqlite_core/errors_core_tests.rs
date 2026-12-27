// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use ai_memory::errors::*;
use axum::http::StatusCode;

#[test]
fn error_codes() {
    assert_eq!(MemoryError::NotFound("x".into()).code(), "NOT_FOUND");
    assert_eq!(
        MemoryError::ValidationFailed("x".into()).code(),
        "VALIDATION_FAILED"
    );
    assert_eq!(
        MemoryError::DatabaseError("x".into()).code(),
        "DATABASE_ERROR"
    );
    assert_eq!(MemoryError::Conflict("x".into()).code(), "CONFLICT");
}

#[test]
fn error_status_codes() {
    assert_eq!(
        MemoryError::NotFound("x".into()).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        MemoryError::ValidationFailed("x".into()).status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        MemoryError::DatabaseError("x".into()).status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        MemoryError::Conflict("x".into()).status(),
        StatusCode::CONFLICT
    );
}

#[test]
fn error_messages() {
    assert_eq!(
        MemoryError::NotFound("not here".into()).message(),
        "not here"
    );
    assert_eq!(
        MemoryError::ValidationFailed("bad input".into()).message(),
        "bad input"
    );
}

#[test]
fn error_display() {
    let err = MemoryError::NotFound("memory xyz".into());
    let display = format!("{err}");
    assert!(display.contains("NOT_FOUND"));
    assert!(display.contains("memory xyz"));
}

#[test]
fn from_anyhow() {
    let err: MemoryError = anyhow::anyhow!("db broke").into();
    assert_eq!(err.code(), "DATABASE_ERROR");
    assert!(err.message().contains("db broke"));
}

/// #963 Phase 2 — a typed `ai_memory::governance::GovernanceRefusal`
/// wrapped in `anyhow::Error` MUST downcast through
/// `From<anyhow::Error>` into the new `RefusedByGovernanceGate`
/// variant (NOT the pre-write-hook `RefusedByGovernance`), preserve
/// the canonical Display in `message()`, surface
/// `GOVERNANCE_REFUSED` + 403, and keep the typed fields readable
/// for downstream JSON projection.
#[test]
fn from_anyhow_downcasts_governance_gate_refusal() {
    use ai_memory::governance::GovernanceRefusal;
    use ai_memory::models::{GovernanceLevel, GovernedAction};

    let refusal = GovernanceRefusal::new(
        GovernedAction::Store,
        GovernanceLevel::Owner,
        "ai:bob",
        "caller 'ai:bob' is not the owner ('ai:alice')",
    )
    .with_namespace("team/prod")
    .with_owner("ai:alice");
    let anyhow_err = anyhow::Error::new(refusal.clone());

    let mem_err: MemoryError = anyhow_err.into();
    assert_eq!(mem_err.code(), "GOVERNANCE_REFUSED");
    assert_eq!(mem_err.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        mem_err.message(),
        "store denied by governance: caller 'ai:bob' is not the owner ('ai:alice')",
    );

    match &mem_err {
        MemoryError::RefusedByGovernanceGate(r) => {
            assert_eq!(r.action, GovernedAction::Store);
            assert_eq!(r.denied_level, GovernanceLevel::Owner);
            assert_eq!(r.namespace.as_deref(), Some("team/prod"));
            assert_eq!(r.owner.as_deref(), Some("ai:alice"));
            assert_eq!(r.agent_id, "ai:bob");
            assert_eq!(r, &refusal);
        }
        other => {
            panic!("typed envelope must downcast to RefusedByGovernanceGate; got {other:?}")
        }
    }
}

/// The substrate pre-write hook refusal
/// (`ai_memory::storage::GovernanceRefusal`, a *different type* with the
/// same name in a different module) still downcasts into the legacy
/// `RefusedByGovernance(String)` variant. Pins the disambiguation —
/// the new `From<anyhow::Error>` arm for the gate-evaluator refusal
/// MUST NOT cannibalise the pre-write-hook path.
#[test]
fn from_anyhow_preserves_pre_write_hook_refusal_variant() {
    let hook_refusal = ai_memory::storage::GovernanceRefusal {
        reason: "rule R1 denies write".to_string(),
    };
    let anyhow_err = anyhow::Error::new(hook_refusal);

    let mem_err: MemoryError = anyhow_err.into();
    assert_eq!(mem_err.code(), "GOVERNANCE_REFUSED");
    assert_eq!(mem_err.status(), StatusCode::FORBIDDEN);
    // The pre-write-hook path wraps with "write refused by substrate
    // governance: " — distinct prefix from the gate-evaluator path
    // ("<action> denied by governance: ").
    assert_eq!(
        mem_err.message(),
        "write refused by substrate governance: rule R1 denies write",
    );
    assert!(
        matches!(mem_err, MemoryError::RefusedByGovernance(_)),
        "pre-write-hook refusal must map to RefusedByGovernance, not the new gate variant",
    );
}

#[test]
fn api_error_serializes() {
    let api_err = ApiError {
        code: "TEST",
        message: "test msg".into(),
    };
    let json = serde_json::to_value(&api_err).unwrap();
    assert_eq!(json["code"], "TEST");
    assert_eq!(json["message"], "test msg");
}

// -----------------------------------------------------------------
// W12-H — variant-by-variant display + into_response coverage
// -----------------------------------------------------------------

#[test]
fn error_display_validation() {
    let err = MemoryError::ValidationFailed("bad input".into());
    let s = format!("{err}");
    assert!(s.contains("VALIDATION_FAILED"));
    assert!(s.contains("bad input"));
}

#[test]
fn error_display_database() {
    let err = MemoryError::DatabaseError("conn refused".into());
    let s = format!("{err}");
    assert!(s.contains("DATABASE_ERROR"));
    assert!(s.contains("conn refused"));
}

#[test]
fn error_display_conflict() {
    let err = MemoryError::Conflict("dup".into());
    let s = format!("{err}");
    assert!(s.contains("CONFLICT"));
    assert!(s.contains("dup"));
}

#[test]
fn error_message_database_and_conflict() {
    assert_eq!(MemoryError::DatabaseError("oops".into()).message(), "oops");
    assert_eq!(MemoryError::Conflict("c".into()).message(), "c");
}

#[test]
fn from_rusqlite_error_maps_to_database() {
    let rusqlite_err = rusqlite::Error::InvalidQuery;
    // #10830 (`ARCH-01`): L0 `ai-memory-core` has zero `rusqlite` dependency;
    // rusqlite errors enter `MemoryError` via `anyhow::Error`.
    let err: MemoryError = anyhow::Error::from(rusqlite_err).into();
    assert_eq!(err.code(), "DATABASE_ERROR");
}

#[test]
fn into_response_carries_status_and_body() {
    use axum::response::IntoResponse;
    let err = MemoryError::NotFound("missing".into());
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn into_response_validation_status() {
    use axum::response::IntoResponse;
    let err = MemoryError::ValidationFailed("v".into());
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn into_response_database_status() {
    use axum::response::IntoResponse;
    let err = MemoryError::DatabaseError("d".into());
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[test]
fn into_response_conflict_status() {
    use axum::response::IntoResponse;
    let err = MemoryError::Conflict("c".into());
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — ReflectionDepthExceeded variant coverage
// (Layer 0 Task 4/8 added the variant; no tests followed)
// -----------------------------------------------------------------

#[test]
fn reflection_depth_exceeded_code() {
    let err = MemoryError::ReflectionDepthExceeded {
        attempted: 4,
        cap: 3,
        namespace: "ns/x".into(),
    };
    assert_eq!(err.code(), "REFLECTION_DEPTH_EXCEEDED");
}

#[test]
fn reflection_depth_exceeded_status_is_conflict() {
    let err = MemoryError::ReflectionDepthExceeded {
        attempted: 5,
        cap: 3,
        namespace: "ns/y".into(),
    };
    assert_eq!(err.status(), StatusCode::CONFLICT);
}

#[test]
fn reflection_depth_exceeded_message_contains_triple() {
    let err = MemoryError::ReflectionDepthExceeded {
        attempted: 7,
        cap: 3,
        namespace: "ai-memory/research".into(),
    };
    let msg = err.message();
    assert!(msg.contains('7'));
    assert!(msg.contains('3'));
    assert!(msg.contains("ai-memory/research"));
    assert!(msg.contains("max_reflection_depth"));
}

#[test]
fn reflection_depth_exceeded_display() {
    let err = MemoryError::ReflectionDepthExceeded {
        attempted: 4,
        cap: 3,
        namespace: "ns".into(),
    };
    let s = format!("{err}");
    assert!(s.contains("REFLECTION_DEPTH_EXCEEDED"));
    assert!(s.contains("max_reflection_depth"));
}

#[test]
fn reflection_depth_exceeded_into_response_is_conflict() {
    use axum::response::IntoResponse;
    let err = MemoryError::ReflectionDepthExceeded {
        attempted: 4,
        cap: 3,
        namespace: "ns".into(),
    };
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

// -----------------------------------------------------------------
// Issue #1240 — SynthesisDepthExceeded variant coverage. Mirrors
// the ReflectionDepthExceeded contract above so the two recursive-
// write primitives stay symmetric across audit + wire surfaces.
// -----------------------------------------------------------------

#[test]
fn synthesis_depth_exceeded_code() {
    let err = MemoryError::SynthesisDepthExceeded {
        attempted: 4,
        cap: 3,
        namespace: "ns/x".into(),
    };
    assert_eq!(err.code(), "SYNTHESIS_DEPTH_EXCEEDED");
}

#[test]
fn synthesis_depth_exceeded_status_is_conflict() {
    let err = MemoryError::SynthesisDepthExceeded {
        attempted: 5,
        cap: 3,
        namespace: "ns/y".into(),
    };
    assert_eq!(err.status(), StatusCode::CONFLICT);
}

#[test]
fn synthesis_depth_exceeded_message_contains_triple() {
    let err = MemoryError::SynthesisDepthExceeded {
        attempted: 7,
        cap: 3,
        namespace: "ai-memory/research".into(),
    };
    let msg = err.message();
    assert!(msg.contains('7'));
    assert!(msg.contains('3'));
    assert!(msg.contains("ai-memory/research"));
    assert!(msg.contains("max_synthesis_depth"));
}

#[test]
fn synthesis_depth_exceeded_display() {
    let err = MemoryError::SynthesisDepthExceeded {
        attempted: 4,
        cap: 3,
        namespace: "ns".into(),
    };
    let s = format!("{err}");
    assert!(s.contains("SYNTHESIS_DEPTH_EXCEEDED"));
    assert!(s.contains("max_synthesis_depth"));
}

// -----------------------------------------------------------------
// L1-2 — ReflectionCycleDetected variant coverage
// (anti-self-reflection cycle check on memory_link)
// -----------------------------------------------------------------

#[test]
fn reflection_cycle_detected_code() {
    let err = MemoryError::ReflectionCycleDetected {
        source: "uuid-A".into(),
        target: "uuid-B".into(),
        cycle_path: vec!["uuid-B".into(), "uuid-C".into(), "uuid-A".into()],
    };
    assert_eq!(err.code(), "REFLECTION_CYCLE_DETECTED");
}

#[test]
fn reflection_cycle_detected_status_is_conflict() {
    let err = MemoryError::ReflectionCycleDetected {
        source: "src".into(),
        target: "dst".into(),
        cycle_path: vec!["dst".into(), "src".into()],
    };
    assert_eq!(err.status(), StatusCode::CONFLICT);
}

#[test]
fn reflection_cycle_detected_message_contains_path() {
    let err = MemoryError::ReflectionCycleDetected {
        source: "uuid-A".into(),
        target: "uuid-B".into(),
        cycle_path: vec!["uuid-B".into(), "uuid-C".into(), "uuid-A".into()],
    };
    let msg = err.message();
    assert!(
        msg.contains("uuid-A"),
        "expected source UUID in message, got: {msg}"
    );
    assert!(
        msg.contains("uuid-B"),
        "expected target UUID in message, got: {msg}"
    );
    assert!(
        msg.contains("uuid-C"),
        "expected cycle path intermediate in message, got: {msg}"
    );
    assert!(
        msg.contains("cycle"),
        "expected cycle context in message, got: {msg}"
    );
}

#[test]
fn reflection_cycle_detected_display_includes_code() {
    let err = MemoryError::ReflectionCycleDetected {
        source: "s".into(),
        target: "t".into(),
        cycle_path: vec!["t".into(), "s".into()],
    };
    let s = format!("{err}");
    assert!(
        s.contains("REFLECTION_CYCLE_DETECTED"),
        "Display should include code prefix; got: {s}"
    );
    assert!(
        s.contains("cycle"),
        "Display should describe the cycle; got: {s}"
    );
}

#[test]
fn reflection_cycle_detected_into_response_is_conflict() {
    use axum::response::IntoResponse;
    let err = MemoryError::ReflectionCycleDetected {
        source: "s".into(),
        target: "t".into(),
        cycle_path: vec!["t".into(), "s".into()],
    };
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

// -----------------------------------------------------------------
// L1-6 Deliverable E — RefusedByGovernance variant coverage
// (storage::insert pre-write hook refusal path)
// -----------------------------------------------------------------

#[test]
fn refused_by_governance_code() {
    let err = MemoryError::RefusedByGovernance("blocked".into());
    assert_eq!(err.code(), "GOVERNANCE_REFUSED");
}

#[test]
fn refused_by_governance_status_is_forbidden() {
    let err = MemoryError::RefusedByGovernance("blocked".into());
    assert_eq!(err.status(), StatusCode::FORBIDDEN);
}

#[test]
fn refused_by_governance_message_contains_reason() {
    let err = MemoryError::RefusedByGovernance("secrets namespace is read-only".into());
    let msg = err.message();
    assert!(
        msg.contains("secrets namespace is read-only"),
        "expected reason in message, got: {msg}"
    );
    assert!(
        msg.contains("substrate governance"),
        "expected refusal context in message, got: {msg}"
    );
}

#[test]
fn refused_by_governance_display_includes_code_and_reason() {
    let err = MemoryError::RefusedByGovernance("rule R042 fired".into());
    let s = format!("{err}");
    assert!(s.contains("GOVERNANCE_REFUSED"));
    assert!(s.contains("rule R042 fired"));
}

#[test]
fn refused_by_governance_into_response_is_forbidden() {
    use axum::response::IntoResponse;
    let err = MemoryError::RefusedByGovernance("nope".into());
    let resp = err.into_response();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[test]
fn from_anyhow_promotes_governance_refusal() {
    // A `GovernanceRefusal` wrapped in `anyhow::Error` round-trips
    // back to the typed `RefusedByGovernance` variant — that's the
    // contract the pre-write hook callers rely on for the 403
    // status mapping.
    let refusal = ai_memory::storage::GovernanceRefusal {
        reason: "test reason".to_string(),
    };
    let any_err: anyhow::Error = anyhow::Error::new(refusal);
    let mapped: MemoryError = any_err.into();
    match mapped {
        MemoryError::RefusedByGovernance(r) => assert_eq!(r, "test reason"),
        other => panic!("expected RefusedByGovernance, got {other:?}"),
    }
}

#[test]
fn from_anyhow_unrelated_falls_through_to_database_error() {
    // Defence-in-depth: a non-governance anyhow chain must still
    // collapse to DatabaseError (we are NOT widening this conversion).
    let any_err = anyhow::anyhow!("plain old db failure");
    let mapped: MemoryError = any_err.into();
    assert_eq!(mapped.code(), "DATABASE_ERROR");
}

// ---------------------------------------------------------------
// #962 — typed StorageError downcast coverage. Pins that every
// variant lands on the right HTTP status discriminant; the wire
// body is the variant's Display impl (preserves byte-identical
// pre-#962 bail!() strings).
// ---------------------------------------------------------------

fn map_storage(se: ai_memory::storage::StorageError) -> MemoryError {
    let any_err: anyhow::Error = anyhow::Error::new(se);
    MemoryError::from(any_err)
}

#[test]
fn from_anyhow_storage_memory_not_found_maps_to_notfound() {
    let mapped = map_storage(ai_memory::storage::StorageError::MemoryNotFound {
        id: "m1".into(),
        role: None,
    });
    assert_eq!(mapped.code(), "NOT_FOUND");
    assert_eq!(mapped.status(), StatusCode::NOT_FOUND);
    assert!(mapped.message().contains("memory not found"));
}

#[test]
fn from_anyhow_storage_pending_action_not_found_maps_to_notfound() {
    let mapped = map_storage(ai_memory::storage::StorageError::PendingActionNotFound {
        pending_id: "pa-1".into(),
    });
    assert_eq!(mapped.status(), StatusCode::NOT_FOUND);
    assert!(mapped.message().contains("pending action not found"));
}

#[test]
fn from_anyhow_storage_ambiguous_id_prefix_maps_to_validation() {
    let mapped = map_storage(ai_memory::storage::StorageError::AmbiguousIdPrefix {
        prefix: "ab".into(),
        candidates: vec!["abc1".into(), "abc2".into()],
    });
    assert_eq!(mapped.code(), "VALIDATION_FAILED");
    assert_eq!(mapped.status(), StatusCode::BAD_REQUEST);
    // Wire body must contain the legacy prefix so consumers that
    // string-match `.contains("ambiguous ID prefix")` keep working.
    assert!(mapped.message().contains("ambiguous ID prefix"));
}

#[test]
fn from_anyhow_storage_invalid_argument_maps_to_validation() {
    let mapped = map_storage(ai_memory::storage::StorageError::InvalidArgument {
        reason: "max_depth must be >= 1".into(),
    });
    assert_eq!(mapped.status(), StatusCode::BAD_REQUEST);
    assert_eq!(mapped.message(), "max_depth must be >= 1");
}

#[test]
fn from_anyhow_storage_pending_action_state_invalid_maps_to_conflict() {
    let mapped = map_storage(
        ai_memory::storage::StorageError::PendingActionStateInvalid {
            pending_id: "pa-9".into(),
            status: "rejected".into(),
        },
    );
    assert_eq!(mapped.code(), "CONFLICT");
    assert_eq!(mapped.status(), StatusCode::CONFLICT);
}

#[test]
fn from_anyhow_storage_unique_conflict_maps_to_conflict() {
    let mapped = map_storage(ai_memory::storage::StorageError::UniqueConflict {
        reason: "title 'X' already exists".into(),
    });
    assert_eq!(mapped.status(), StatusCode::CONFLICT);
}

#[test]
fn from_anyhow_storage_archive_restore_collision_maps_to_conflict() {
    let mapped =
        map_storage(ai_memory::storage::StorageError::ArchiveRestoreCollision { id: "m1".into() });
    assert_eq!(mapped.status(), StatusCode::CONFLICT);
    assert!(mapped.message().contains("already exists in active table"));
}

#[test]
fn from_anyhow_storage_link_reflection_cycle_maps_to_conflict() {
    let mapped = map_storage(ai_memory::storage::StorageError::LinkReflectionCycle {
        source_id: "a".into(),
        target_id: "b".into(),
    });
    // The link handler maps reflects_on cycles to 409 CONFLICT —
    // the graph state conflicts with the new edge.
    assert_eq!(mapped.status(), StatusCode::CONFLICT);
    assert!(
        mapped
            .message()
            .starts_with(ai_memory::storage::LINK_CYCLE_ERR_PREFIX),
        "wire body must preserve the canonical cycle prefix"
    );
}

#[test]
fn from_anyhow_storage_link_permission_denied_maps_to_governance() {
    let mapped = map_storage(ai_memory::storage::StorageError::LinkPermissionDenied {
        reason: "rule R7".into(),
    });
    assert_eq!(mapped.code(), "GOVERNANCE_REFUSED");
    assert_eq!(mapped.status(), StatusCode::FORBIDDEN);
    // `MemoryError::message()` for `RefusedByGovernance` wraps the
    // reason with `"write refused by substrate governance: "`, so we
    // assert containment (not `starts_with`) of the canonical prefix
    // — the typed prefix survives the layered wrap, and the
    // `handlers/links.rs` 403 path that bypasses `MemoryError`
    // serialises `StorageError::Display` directly (see the dedicated
    // unit test in `storage::error`).
    assert!(
        mapped
            .message()
            .contains(ai_memory::storage::LINK_PERMISSION_DENIED_ERR_PREFIX),
        "wire body must preserve the canonical denial prefix as a substring"
    );
}

#[test]
fn from_anyhow_storage_approver_laundering_maps_to_governance() {
    let mapped = map_storage(ai_memory::storage::StorageError::ApproverLaundering {
        pending_id: "pa-1".into(),
        claimed: "x".into(),
        requester: "y".into(),
    });
    assert_eq!(mapped.status(), StatusCode::FORBIDDEN);
    assert!(mapped.message().contains("approver-on-behalf laundering"));
}

#[test]
fn from_anyhow_storage_archive_supersede_failed_maps_to_database_error() {
    let mapped = map_storage(ai_memory::storage::StorageError::ArchiveSupersedeFailed {
        archived_id: "arch-1".into(),
    });
    assert_eq!(mapped.code(), "DATABASE_ERROR");
    assert_eq!(mapped.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[test]
fn from_anyhow_storage_sqlcipher_missing_passphrase_maps_to_database_error() {
    let mapped = map_storage(ai_memory::storage::StorageError::SqlcipherMissingPassphrase);
    assert_eq!(mapped.code(), "DATABASE_ERROR");
    assert!(mapped.message().contains("AI_MEMORY_DB_PASSPHRASE"));
}

// ---------------------------------------------------------------
// #1558 batch 5 wave 2 — `msg::` canonical wire-prose helpers.
// Every templated `format!` helper is pinned byte-exact (against
// the sibling const where one exists) so a future wording change
// fails loudly here instead of drifting the HTTP / MCP / CLI wire
// surfaces apart. Also restores the errors.rs per-module coverage
// floor (99%) after the helpers landed under-covered (GA-drive
// 2026-06-09, HEAD 90929dfd: 98.13% < 99%).
// ---------------------------------------------------------------

#[test]
fn msg_invalid_and_error_line_shapes() {
    assert_eq!(msg::invalid("limit", "boom"), "invalid limit: boom");
    assert_eq!(msg::error_line("boom"), "error: boom");
}

#[test]
fn msg_not_found_family_shapes() {
    assert_eq!(
        msg::memory_not_found("m-1"),
        format!("{}: m-1", msg::MEMORY_NOT_FOUND)
    );
    assert_eq!(
        msg::skill_not_found("sk-1"),
        format!("{}: sk-1", msg::SKILL_NOT_FOUND)
    );
    assert_eq!(
        msg::pending_action_not_found("pa-1"),
        "pending action not found: pa-1"
    );
    assert_eq!(msg::not_found("x-9"), "not found: x-9");
}

#[test]
fn msg_governance_and_quota_shapes() {
    assert_eq!(
        msg::approve_rejected("consensus pending"),
        "approve rejected: consensus pending"
    );
    assert_eq!(
        msg::older_than_days_negative(-3),
        "older_than_days must be non-negative (got -3)"
    );
}

#[test]
fn msg_pubkey_bind_shapes() {
    assert_eq!(
        msg::pubkey_bind_agent_not_registered("ai:missing"),
        "cannot bind pubkey: agent 'ai:missing' is not registered (register it first)"
    );
    assert_eq!(
        msg::pubkey_bind_refused("stale challenge"),
        "refusing to bind: stale challenge"
    );
}

#[test]
fn msg_transport_error_shapes() {
    assert_eq!(
        msg::signature_verify_failed("bad sig"),
        "signature verify failed: bad sig"
    );
    assert_eq!(
        msg::zstd_decompress_body("truncated"),
        "zstd decompress body: truncated"
    );
    assert_eq!(msg::network("timeout"), "network: timeout");
    assert_eq!(msg::unsubscribe("missing id"), "unsubscribe: missing id");
}

#[test]
fn msg_fs_context_label_shapes() {
    assert_eq!(msg::opening("/a/b.toml"), "opening /a/b.toml");
    assert_eq!(msg::reading("/a/b.toml"), "reading /a/b.toml");
    assert_eq!(msg::writing("/a/b.toml"), "writing /a/b.toml");
}

#[test]
fn from_anyhow_storage_governance_refusal_still_wins_when_chained() {
    // The original substrate `GovernanceRefusal` mapping is checked
    // first; pinning here so a future refactor can't silently move
    // it past the new StorageError branch and demote a refusal to
    // an internal DB error.
    let refusal = ai_memory::storage::GovernanceRefusal {
        reason: "policy".into(),
    };
    let mapped: MemoryError = anyhow::Error::new(refusal).into();
    assert_eq!(mapped.code(), "GOVERNANCE_REFUSED");
}

#[test]
fn remaining_memory_error_variants_and_foreign_class_contract() {
    let notify_conflict = MemoryError::NotifyIdempotencyConflict {
        original_id: "notif-42".into(),
    };
    assert_eq!(notify_conflict.code(), error_codes::CONFLICT);
    assert_eq!(notify_conflict.status(), StatusCode::CONFLICT);
    assert!(notify_conflict.message().contains("notif-42"));
    assert!(!notify_conflict.is_foreign_class());

    let quota_err = ai_memory::quotas::QuotaError {
        agent_id: "ai:a".into(),
        namespace: "ns".into(),
        limit: ai_memory::quotas::QuotaLimit::MemoriesPerDay,
        current: 5,
        max: 5,
    };
    let q_mapped: MemoryError = ai_memory::quotas::QuotaCheckError::Quota(quota_err).into();
    assert_eq!(q_mapped.code(), error_codes::QUOTA_EXCEEDED);
    assert_eq!(q_mapped.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(q_mapped.message().contains("QUOTA_EXCEEDED"));
    assert!(!q_mapped.is_foreign_class());

    let q_sql: MemoryError =
        ai_memory::quotas::QuotaCheckError::Sql(anyhow::anyhow!("quota read err")).into();
    assert_eq!(q_sql.code(), error_codes::DATABASE_ERROR);
    assert!(q_sql.is_foreign_class());

    let audit_err = map_storage(ai_memory::storage::StorageError::AuditTrailUnavailable {
        reason: "disk full".into(),
    });
    assert_eq!(audit_err.code(), error_codes::AUDIT_TRAIL_UNAVAILABLE);
    assert_eq!(audit_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(audit_err.message().contains("disk full"));

    let schema_err = map_storage(ai_memory::storage::StorageError::SchemaAheadOfBinary {
        detail: "schema 999 > 109".into(),
    });
    assert_eq!(schema_err.code(), error_codes::SCHEMA_AHEAD_OF_BINARY);
    assert_eq!(schema_err.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(schema_err.message().contains("999"));

    let trav = map_storage(ai_memory::storage::StorageError::TraversalBudgetExceeded);
    assert_eq!(trav.code(), error_codes::VALIDATION_FAILED);
    assert_eq!(trav.status(), StatusCode::BAD_REQUEST);

    assert!(MemoryError::Filesystem("io".into()).is_foreign_class());
    assert!(MemoryError::Codec("serde".into()).is_foreign_class());
    assert!(!MemoryError::Llm("http 401".into()).is_foreign_class());
    assert!(!MemoryError::Refused("denied".into()).is_foreign_class());
    assert_eq!(
        MemoryError::Filesystem("io".into()).code(),
        error_codes::FILESYSTEM_ERROR
    );
    assert_eq!(
        MemoryError::Llm("llm".into()).code(),
        error_codes::LLM_ERROR
    );
    assert_eq!(
        MemoryError::Codec("c".into()).code(),
        error_codes::CODEC_ERROR
    );
    assert_eq!(
        MemoryError::Refused("r".into()).code(),
        error_codes::REFUSED
    );
    assert_eq!(
        MemoryError::Refused("r".into()).status(),
        StatusCode::FORBIDDEN
    );
}

#[test]
fn typed_anyhow_roots_and_from_conversions_preserve_classes() {
    let r: MemoryError = refusal("ATTESTATION_FAILED: bad sig").into();
    assert_eq!(r.code(), error_codes::REFUSED);
    assert_eq!(r.message(), "ATTESTATION_FAILED: bad sig");

    let inv: MemoryError = invalid_input("INVALID_INPUT: bad limit").into();
    assert_eq!(inv.code(), error_codes::VALIDATION_FAILED);
    assert_eq!(inv.message(), "INVALID_INPUT: bad limit");

    let rnf = ReflectionNotFound::new("refl-7");
    assert_eq!(rnf.to_string(), "reflection not found: refl-7");
    let rnf_err: MemoryError = anyhow::Error::new(rnf).into();
    assert_eq!(rnf_err.code(), error_codes::REFUSED);
    assert_eq!(rnf_err.message(), "reflection not found: refl-7");

    let io_err: MemoryError = std::io::Error::new(std::io::ErrorKind::NotFound, "gone").into();
    assert_eq!(io_err.code(), error_codes::FILESYSTEM_ERROR);
    assert_eq!(io_err.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
    let codec_err: MemoryError = json_err.into();
    assert_eq!(codec_err.code(), error_codes::CODEC_ERROR);

    let patch_err: MemoryError = ai_memory::content_patch::PatchError::Empty.into();
    assert_eq!(patch_err.code(), error_codes::VALIDATION_FAILED);
}
