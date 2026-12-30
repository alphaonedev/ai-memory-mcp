// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #851 / #2552 / #2588 — backend-agnostic per-row bulk error classifier
//! and sanitizer lifted from `src/handlers/errors.rs` so `store` (L3)
//! stays within L3 instead of calling upward into `handlers` (L5).

use http::StatusCode;

/// The #851 sanitized, allowlisted wire label for a validation failure
/// (the `VALIDATION_FAILED` / HTTP 400 class). Defined once and referenced
/// by name at every classification site so the label cannot drift between
/// the bulk-row classifier, the identity/create funnel, and the
/// `StoreError` mapping — the canonical mapping being
/// `VALIDATION_FAILED => (VALIDATION_FAILED_LABEL, 400, non-retryable)`.
pub const VALIDATION_FAILED_LABEL: &str = "validation failed";

/// Sanitize a per-row error message that originated in a bulk endpoint
/// (`bulk_create`, `import_memories`, federation fanout). Returns a short
/// classification string safe to echo to an unauthenticated caller.
///
/// The classifier matches on stable substrings produced by `validate::*`,
/// `db::*`, and `crate::federation::*`. Anything that doesn't match falls
/// back to `"internal error"`, which is the safe default.
///
/// Public (rather than `pub(crate)`) so the issue #851 regression test
/// crate (`tests/handler_error_sanitization.rs`) can pin the
/// classifier's allowlist directly without going through the router.
#[must_use]
pub fn sanitize_bulk_row_error(raw: &str) -> &'static str {
    classify_bulk_row_error(raw).label
}

/// #2552 / #2588 — the typed classification of a per-row bulk failure.
///
/// `label` is the #851 sanitized, allowlisted string echoed to the caller;
/// `code` is the machine-readable [`crate::errors::error_codes`] slug a fleet
/// loader switches on to decide retry-vs-backoff-vs-quarantine; `retryable`
/// drives the whole-request status precedence when NOTHING was persisted (a
/// retryable cause must win over a permanent one, so a batch that was half
/// quota-rejected and half invalid reports the retryable 429 rather than
/// telling the fleet "never retry" and permanently dropping the writable
/// rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkRowErrorClass {
    /// Machine-readable slug from [`crate::errors::error_codes`].
    pub code: &'static str,
    /// #851 sanitized human label — the historical `errors[]` string.
    pub label: &'static str,
    /// HTTP status this cause maps to on the single-row surface.
    pub status: StatusCode,
    /// Whether re-submitting the same row could succeed later.
    pub retryable: bool,
}

/// #2552 / #2588 — classify a raw per-row bulk failure into its typed class.
///
/// The classifier matches on stable substrings produced by `validate::*`,
/// `crate::quotas::*`, `db::*`, and `crate::federation::*`. Anything that
/// doesn't match falls back to the safe `"internal error"` default.
///
/// **#2588 — the quota arm is FIRST and load-bearing.** Pre-#2588 there was no
/// quota arm at all, so `"QUOTA_EXCEEDED: agent qtest namespace q hit
/// memories_per_day (current=5, max=5)"` matched nothing and fell through to
/// `"internal error"`. A corpus load that lost 31,000 rows to the per-agent
/// write quota was reported as `200 {"created":0,"errors":["internal error",
/// …]}` with no server-side log line — a silent, unintentional loss of durable
/// writes and the single most severe defect in this cluster. Classifying it
/// costs no confidentiality: the IDENTICAL text is already returned verbatim
/// to the same caller by the single-row `429 QUOTA_EXCEEDED` envelope
/// (`handlers::create`). The match is on the `quota_exceeded` slug rather than
/// a bare `"quota"` so the SUBSTRATE-failure message
/// (`crate::errors::msg::QUOTA_CHECK_FAILED` = `"quota check failed"`) keeps
/// classifying as an internal error — a failed quota READ is not a quota
/// BREACH, and telling a loader to back off when the substrate is broken would
/// be the wrong instruction.
#[must_use]
pub fn classify_bulk_row_error(raw: &str) -> BulkRowErrorClass {
    let lower = raw.to_ascii_lowercase();
    // #3419 — the admit-once replay refusal FIRST. It must never fall through
    // to the retryable INTERNAL_ERROR default at the tail of this function: a
    // refused REPLAY reported to the fleet as a retryable server fault arms
    // retry middleware to re-submit exactly the envelope the guard just
    // rejected. It is a 409 CONFLICT (the signature is valid — it has simply
    // been spent) and it is NOT retryable; the caller must re-sign.
    if lower.contains("attested_write_replay") {
        return BulkRowErrorClass {
            code: crate::identity::attest::ATTESTED_WRITE_REPLAY_CODE,
            label: "conflict: signed write envelope already used",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
    }
    // #9554 — signed write refused because on_conflict=version would rename a signed title.
    if lower.contains("on_conflict=version") && lower.contains("signed write refused") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::SIGNED_CONFLICT_RENAME_REFUSED,
            label: "conflict: signed write cannot be renamed by on_conflict=version",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
    }
    // #9555 — signed write refused because signer/daemon secret_screen_mode differed.
    if lower.contains("secret_screen_mode mismatch") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::SECRET_SCREEN_MODE_MISMATCH,
            label: "forbidden: secret_screen_mode mismatch between signer and daemon",
            status: StatusCode::FORBIDDEN,
            retryable: false,
        };
    }
    // #3419 — a ledger fault is a genuine, transient backend condition: the
    // envelope was NOT admitted (the INSERT failed), so re-submitting the same
    // signed body is safe and correct once the ledger is reachable again.
    if lower.contains("attested_write_ledger_unavailable") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::ATTESTATION_FAILED,
            label: "attestation ledger unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retryable: true,
        };
    }
    // #4400 — the audit-trail latch: the refusal names its knob. Retryable
    // 503: the gate clears itself once the trail records again.
    if lower.contains(&crate::audit::REQUIRE_AUDIT_TRAIL_ENV.to_ascii_lowercase()) {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE,
            label: "audit trail unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retryable: true,
        };
    }
    // #2588 — quota FIRST: retryable, typed, and already caller-visible on
    // the single-row surface.
    if lower.contains("quota_exceeded") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::QUOTA_EXCEEDED,
            label: "quota exceeded",
            status: StatusCode::TOO_MANY_REQUESTS,
            retryable: true,
        };
    }
    // Validation errors are template strings the caller's input can
    // synthesise on the client side; they don't carry DB/path/peer
    // state. Keep them informative.
    if lower.contains("cannot be empty")
        || lower.contains("exceeds max")
        || lower.contains("invalid characters")
        || lower.contains("invalid control characters")
        || lower.contains("must be")
        || lower.contains("required")
    {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::VALIDATION_FAILED,
            label: VALIDATION_FAILED_LABEL,
            status: StatusCode::BAD_REQUEST,
            retryable: false,
        };
    }
    if lower.contains("already exists in namespace") || lower.contains("unique constraint") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::CONFLICT,
            label: "conflict: already exists",
            status: StatusCode::CONFLICT,
            retryable: false,
        };
    }
    if lower.contains("not found") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::NOT_FOUND,
            label: "not found",
            status: StatusCode::NOT_FOUND,
            retryable: false,
        };
    }
    if lower.contains("denied by governance") || lower.contains("permission") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::GOVERNANCE_REFUSED,
            label: "forbidden",
            status: StatusCode::FORBIDDEN,
            retryable: false,
        };
    }
    if lower.contains("quorum") || lower.contains("fanout") || lower.contains("peer") {
        return BulkRowErrorClass {
            code: crate::errors::error_codes::REPLICATION_UNAVAILABLE,
            label: "replication unavailable",
            status: StatusCode::SERVICE_UNAVAILABLE,
            retryable: true,
        };
    }
    BulkRowErrorClass {
        code: crate::errors::error_codes::INTERNAL_ERROR,
        label: "internal error",
        status: StatusCode::INTERNAL_SERVER_ERROR,
        retryable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_and_sanitize_bulk_row_error_exhaustive_cov() {
        let cases = [
            (
                "ATTESTED_WRITE_REPLAY detected",
                StatusCode::CONFLICT,
                false,
            ),
            (
                "signed write refused on on_conflict=version",
                StatusCode::CONFLICT,
                false,
            ),
            ("secret_screen_mode mismatch", StatusCode::FORBIDDEN, false),
            (
                "ATTESTED_WRITE_LEDGER_UNAVAILABLE",
                StatusCode::SERVICE_UNAVAILABLE,
                true,
            ),
            (
                "AI_MEMORY_REQUIRE_AUDIT_TRAIL latch open",
                StatusCode::SERVICE_UNAVAILABLE,
                true,
            ),
            (
                "QUOTA_EXCEEDED: agent hit limit",
                StatusCode::TOO_MANY_REQUESTS,
                true,
            ),
            ("title cannot be empty", StatusCode::BAD_REQUEST, false),
            (
                "row already exists in namespace",
                StatusCode::CONFLICT,
                false,
            ),
            ("memory not found", StatusCode::NOT_FOUND, false),
            ("denied by governance policy", StatusCode::FORBIDDEN, false),
            (
                "quorum fanout peer error",
                StatusCode::SERVICE_UNAVAILABLE,
                true,
            ),
            (
                "unexpected opaque db fault",
                StatusCode::INTERNAL_SERVER_ERROR,
                true,
            ),
        ];
        for (raw, expected_status, expected_retryable) in cases {
            let cls = classify_bulk_row_error(raw);
            assert_eq!(cls.status, expected_status, "raw={raw}");
            assert_eq!(cls.retryable, expected_retryable, "raw={raw}");
            assert_eq!(sanitize_bulk_row_error(raw), cls.label);
        }
    }
}
