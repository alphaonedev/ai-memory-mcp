// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use ai_memory::errors::error_codes::*;

#[test]
fn arch_9_canonical_slugs_have_stable_string_values() {
    // ARCH-9 — pin the wire string values for the canonical
    // shared slugs (NOT_FOUND, VALIDATION_FAILED, etc.) so a
    // future rename in `error_codes` fails this test loudly.
    // The `STORE_*` prefixed constants have wire values
    // distinct from their constant names (e.g.
    // `STORE_BACKEND_UNAVAILABLE` resolves to the wire slug
    // `"BACKEND_UNAVAILABLE"`); their stability is pinned by
    // the round-trip tests below.
    assert_eq!(NOT_FOUND, "NOT_FOUND");
    assert_eq!(VALIDATION_FAILED, "VALIDATION_FAILED");
    assert_eq!(DATABASE_ERROR, "DATABASE_ERROR");
    assert_eq!(CONFLICT, "CONFLICT");
    assert_eq!(GOVERNANCE_REFUSED, "GOVERNANCE_REFUSED");
    assert_eq!(REFLECTION_DEPTH_EXCEEDED, "REFLECTION_DEPTH_EXCEEDED");
    assert_eq!(SYNTHESIS_DEPTH_EXCEEDED, "SYNTHESIS_DEPTH_EXCEEDED");
    assert_eq!(REFLECTION_CYCLE_DETECTED, "REFLECTION_CYCLE_DETECTED");
    assert_eq!(AMBIGUOUS_ID_PREFIX, "AMBIGUOUS_ID_PREFIX");
    assert_eq!(INVALID_ARGUMENT, "INVALID_ARGUMENT");
    assert_eq!(LINK_PERMISSION_DENIED, "LINK_PERMISSION_DENIED");
    assert_eq!(NOT_OWNER, "NOT_OWNER");
    assert_eq!(LINK_REFLECTION_CYCLE, "LINK_REFLECTION_CYCLE");
    assert_eq!(UNIQUE_CONFLICT, "UNIQUE_CONFLICT");
    // STORE_-prefixed constants — wire values intentionally
    // strip the `STORE_` prefix because the wire is
    // backend-agnostic.
    assert_eq!(STORE_BACKEND_UNAVAILABLE, "BACKEND_UNAVAILABLE");
    assert_eq!(STORE_UNSUPPORTED_CAPABILITY, "UNSUPPORTED_CAPABILITY");
    assert_eq!(STORE_OPERATION_FAILED, "STORE_OPERATION_FAILED");
    assert_eq!(STORE_VERSION_CONFLICT, "VERSION_CONFLICT");
    // #2445 — un-prefixed, like RECORD_STOPPED: a deliberate refusal state
    // shared across surfaces, not a backend fault.
    assert_eq!(SCHEMA_AHEAD_OF_BINARY, "SCHEMA_AHEAD_OF_BINARY");
    // #2564 — the low-end twin of the #2445 refusal, same un-prefixed
    // convention.
    assert_eq!(SCHEMA_STAMP_INVALID, "SCHEMA_STAMP_INVALID");
    // #3196 — un-prefixed like RECORD_STOPPED: a deliberate, caller-
    // triggerable refusal shared across both backends, not a fault.
    assert_eq!(TRAVERSAL_BUDGET_EXCEEDED, "TRAVERSAL_BUDGET_EXCEEDED");
}

// FX-E1 (2026-05-27) — `ai_memory::store` is gated behind
// `#[cfg(feature = "sal")]` in the crate root `lib.rs`. Without this
// matching gate the test fails to compile under the default
// feature set (the `cargo build --tests` invocation used by
// `token-budget.yml`, `mobile-cross-compile`, etc.), which
// cascaded into the Per-Module Coverage / CI Check x3 / Postgres
// gate failures observed on `release/v0.7.0`. The SAL-feature
// gating is intentional — the round-trip test exercises
// `StoreError::code()` which only exists when the SAL trait
// surface is compiled in.
#[cfg(feature = "sal")]
#[test]
fn arch_9_store_error_slug_round_trip() {
    use ai_memory::store::{BoxBackendError, StoreError};
    let variants = [
        StoreError::NotFound { id: "x".into() },
        StoreError::Conflict { id: "x".into() },
        StoreError::PermissionDenied {
            action: "a".into(),
            target: "t".into(),
            reason: "r".into(),
        },
        StoreError::BackendUnavailable {
            backend: "b".into(),
            sqlstate: None,
            detail: "d".into(),
        },
        StoreError::InvalidInput { detail: "d".into() },
        StoreError::LinkRefused { detail: "d".into() },
        StoreError::UnsupportedCapability {
            capability: "c".into(),
        },
        StoreError::IntegrityFailed { detail: "d".into() },
        StoreError::InvalidTransition { detail: "d".into() },
        StoreError::Stopped {
            issued_by: "ai:operator".into(),
            scope: "record-plane".into(),
        },
        StoreError::SchemaAheadOfBinary { detail: "d".into() },
        StoreError::SchemaStampInvalid { detail: "d".into() },
        StoreError::SchemaVersionPoisoned { detail: "d".into() },
        StoreError::TraversalBudgetExceeded { detail: "d".into() },
        StoreError::AuditTrailUnavailable { reason: "r".into() },
        StoreError::SealedExportRefused(ai_memory::export_sealed::SealedExportRefused {
            table: ai_memory::export_sealed::tables::MEMORIES,
            count: 1,
            first_id: "x".into(),
        }),
        StoreError::Backend(BoxBackendError::new("boom")),
    ];
    let expected = [
        NOT_FOUND,
        CONFLICT,
        GOVERNANCE_REFUSED,
        STORE_BACKEND_UNAVAILABLE,
        VALIDATION_FAILED,
        CONFLICT,
        STORE_UNSUPPORTED_CAPABILITY,
        STORE_OPERATION_FAILED,
        CONFLICT,
        RECORD_STOPPED,
        SCHEMA_AHEAD_OF_BINARY,
        SCHEMA_STAMP_INVALID,
        SCHEMA_VERSION_POISONED,
        TRAVERSAL_BUDGET_EXCEEDED,
        AUDIT_TRAIL_UNAVAILABLE,
        SEALED_EXPORT_REFUSED,
        DATABASE_ERROR,
    ];
    // #2445 — `zip` TRUNCATES to the shorter side, so a variant added to
    // one array and not the other would be silently un-exercised (the
    // whole point of this test). Pin the lengths first.
    assert_eq!(
        variants.len(),
        expected.len(),
        "ARCH-9 arrays out of step — a new StoreError variant was added to \
         only one of them, so `zip` would silently skip it"
    );
    for (got, want) in variants.iter().zip(expected.iter()) {
        assert_eq!(got.code(), *want, "ARCH-9 StoreError code drift");
    }
}

#[test]
fn arch_9_storage_error_slug_round_trip() {
    // Walk every StorageError variant and confirm `code()` returns
    // one of the canonical slugs from the const set.
    use ai_memory::storage::{LinkEnd, StorageError};
    let variants = [
        StorageError::MemoryNotFound {
            id: "x".into(),
            role: None,
        },
        StorageError::MemoryNotFound {
            id: "x".into(),
            role: Some(LinkEnd::Source),
        },
        StorageError::PendingActionNotFound {
            pending_id: "p".into(),
        },
        StorageError::AmbiguousIdPrefix {
            prefix: "x".into(),
            candidates: vec!["a".into(), "b".into()],
        },
        StorageError::InvalidArgument { reason: "r".into() },
        StorageError::PendingActionStateInvalid {
            pending_id: "p".into(),
            status: "s".into(),
        },
        StorageError::LinkPermissionDenied { reason: "r".into() },
        StorageError::LinkReflectionCycle {
            source_id: "s".into(),
            target_id: "t".into(),
        },
        StorageError::ApproverLaundering {
            pending_id: "p".into(),
            claimed: "a".into(),
            requester: "b".into(),
        },
        StorageError::PendingReplayAdmissionDenied {
            pending_id: "p".into(),
            namespace: "ns".into(),
            reason: "r".into(),
        },
        StorageError::UniqueConflict { reason: "r".into() },
        StorageError::ArchiveRestoreCollision { id: "x".into() },
        StorageError::ArchiveSupersedeFailed {
            archived_id: "x".into(),
        },
        StorageError::SqlcipherMissingPassphrase,
        StorageError::RecordStopped {
            issued_by: "ai:operator".into(),
            scope: "record-plane".into(),
        },
        StorageError::RecordStopIndeterminate { reason: "r".into() },
        StorageError::TraversalBudgetExceeded,
        StorageError::AuditTrailUnavailable { reason: "r".into() },
        StorageError::SchemaAheadOfBinary { detail: "d".into() },
    ];
    let expected = [
        NOT_FOUND,
        NOT_FOUND,
        PENDING_ACTION_NOT_FOUND,
        AMBIGUOUS_ID_PREFIX,
        INVALID_ARGUMENT,
        PENDING_ACTION_STATE_INVALID,
        LINK_PERMISSION_DENIED,
        LINK_REFLECTION_CYCLE,
        APPROVER_LAUNDERING,
        GOVERNANCE_REFUSED,
        UNIQUE_CONFLICT,
        ARCHIVE_RESTORE_COLLISION,
        ARCHIVE_SUPERSEDE_FAILED,
        SQLCIPHER_MISSING_PASSPHRASE,
        RECORD_STOPPED,
        RECORD_STOP_INDETERMINATE,
        TRAVERSAL_BUDGET_EXCEEDED,
        AUDIT_TRAIL_UNAVAILABLE,
        SCHEMA_AHEAD_OF_BINARY,
    ];
    // #3196 — pin the lengths so a variant added to only one array is a
    // loud failure, not a silently `zip`-truncated skip.
    assert_eq!(
        variants.len(),
        expected.len(),
        "ARCH-9 StorageError arrays out of step — a new variant was added \
         to only one of them"
    );
    for (got, want) in variants.iter().zip(expected.iter()) {
        assert_eq!(got.code(), *want, "ARCH-9 StorageError code drift");
    }
}
