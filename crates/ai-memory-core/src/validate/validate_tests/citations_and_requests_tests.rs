// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::super::*;
use crate::models::{CreateMemory, UpdateMemory};

// -----------------------------------------------------------------
// validate_consolidate body branches (lines 588-604)
// -----------------------------------------------------------------

#[test]
fn consolidate_too_few_ids_rejected() {
    let err = validate_consolidate(&["only-one".to_string()], "title", "summary content", "ns")
        .unwrap_err();
    assert!(format!("{err}").contains("at least 2"));
}

#[test]
fn consolidate_too_many_ids_rejected() {
    let ids: Vec<String> = (0..101).map(|i| format!("id-{i}")).collect();
    let err = validate_consolidate(&ids, "title", "summary content", "ns").unwrap_err();
    assert!(format!("{err}").contains("100"));
}

#[test]
fn consolidate_duplicate_ids_rejected() {
    let ids = vec!["a".to_string(), "a".to_string()];
    let err = validate_consolidate(&ids, "title", "summary content", "ns").unwrap_err();
    assert!(format!("{err}").contains("duplicate"));
}

#[test]
fn consolidate_invalid_id_rejected() {
    let ids = vec!["valid".to_string(), String::new()];
    // Empty id fails validate_id
    let err = validate_consolidate(&ids, "title", "summary content", "ns").unwrap_err();
    assert!(format!("{err}").contains("id"));
}

#[test]
fn consolidate_invalid_title_rejected() {
    let ids = vec!["a".to_string(), "b".to_string()];
    assert!(validate_consolidate(&ids, "", "summary content", "ns").is_err());
}

#[test]
fn consolidate_invalid_summary_rejected() {
    let ids = vec!["a".to_string(), "b".to_string()];
    assert!(validate_consolidate(&ids, "title", "", "ns").is_err());
}

#[test]
fn consolidate_invalid_namespace_rejected() {
    let ids = vec!["a".to_string(), "b".to_string()];
    assert!(validate_consolidate(&ids, "title", "summary content", "has space").is_err());
}

#[test]
fn consolidate_happy_path() {
    let ids = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    assert!(validate_consolidate(&ids, "title", "summary content", "ns").is_ok());
}

// -----------------------------------------------------------------
// validate_capabilities — wrapper around validate_tags
// -----------------------------------------------------------------

#[test]
fn capabilities_delegates_to_tags() {
    assert!(validate_capabilities(&["read".to_string(), "write".to_string()]).is_ok());
    assert!(validate_capabilities(&[String::new()]).is_err());
}

#[test]
fn id_oversized_rejected() {
    let big = "a".repeat(129);
    let err = validate_id(&big).unwrap_err();
    assert!(format!("{err}").contains("max length"));
}

#[test]
fn id_with_control_chars_rejected() {
    let err = validate_id("has\0null").unwrap_err();
    assert!(format!("{err}").contains("invalid characters"));
}

// -----------------------------------------------------------------
// v0.7-polish coverage recovery (issue #767) — Form 4 validator
// reject paths for validate_citation / validate_source_uri /
// validate_source_span / validate_source_span_for_body /
// validate_citations.
// -----------------------------------------------------------------

fn good_citation() -> crate::models::Citation {
    crate::models::Citation {
        uri: "doc:abc".to_string(),
        accessed_at: "2026-01-01T00:00:00Z".to_string(),
        hash: None,
        span: None,
    }
}

#[test]
fn validate_source_uri_rejects_empty_string() {
    let err = validate_source_uri("").unwrap_err();
    assert!(format!("{err}").contains("cannot be empty"));
}

#[test]
fn validate_source_uri_rejects_whitespace_only() {
    let err = validate_source_uri("   \t  ").unwrap_err();
    assert!(format!("{err}").contains("cannot be empty"));
}

#[test]
fn validate_source_uri_rejects_bare_string_without_scheme() {
    let err = validate_source_uri("example.com/path").unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("must start with"), "got: {msg}");
    assert!(msg.contains("uri:") || msg.contains("doc:") || msg.contains("file:"));
}

#[test]
fn validate_source_uri_rejects_control_chars() {
    let err = validate_source_uri("uri:has\x07ctrl").unwrap_err();
    assert!(format!("{err}").contains("invalid control characters"));
}

#[test]
fn validate_source_uri_rejects_oversize_input() {
    let big = format!("uri:{}", "a".repeat(8_000));
    let err = validate_source_uri(&big).unwrap_err();
    assert!(format!("{err}").contains("max length"));
}

#[test]
fn validate_source_uri_rejects_scheme_with_empty_payload() {
    let err = validate_source_uri("doc:").unwrap_err();
    assert!(format!("{err}").contains("empty payload"));
    let err = validate_source_uri("file:   ").unwrap_err();
    assert!(format!("{err}").contains("empty payload"));
}

#[test]
fn validate_source_uri_accepts_three_known_schemes() {
    assert!(validate_source_uri("uri:https://example.com").is_ok());
    assert!(validate_source_uri("doc:abc-123").is_ok());
    assert!(validate_source_uri("file:/etc/hosts").is_ok());
}

#[test]
fn validate_source_span_rejects_end_lt_start() {
    let span = crate::models::SourceSpan { start: 10, end: 5 };
    let err = validate_source_span(&span).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("start") && msg.contains("end"), "got: {msg}");
}

#[test]
fn validate_source_span_rejects_end_eq_start() {
    // Half-open interval requires strict start < end.
    let span = crate::models::SourceSpan { start: 4, end: 4 };
    assert!(validate_source_span(&span).is_err());
}

#[test]
fn validate_source_span_accepts_valid_range() {
    let span = crate::models::SourceSpan { start: 0, end: 10 };
    assert!(validate_source_span(&span).is_ok());
}

#[test]
fn validate_source_span_for_body_rejects_end_gt_body_len() {
    let body = "hello";
    let span = crate::models::SourceSpan { start: 0, end: 10 };
    let err = validate_source_span_for_body(&span, body).unwrap_err();
    assert!(format!("{err}").contains("exceeds body length"));
}

#[test]
fn validate_source_span_for_body_rejects_non_char_boundary_start() {
    // "é" is two bytes in UTF-8 (0xC3 0xA9); offset 1 falls
    // mid-codepoint.
    let body = "é-pattern";
    let span = crate::models::SourceSpan { start: 1, end: 3 };
    let err = validate_source_span_for_body(&span, body).unwrap_err();
    assert!(format!("{err}").contains("char boundary"));
}

#[test]
fn validate_source_span_for_body_rejects_non_char_boundary_end() {
    let body = "aéb";
    let span = crate::models::SourceSpan { start: 0, end: 2 };
    let err = validate_source_span_for_body(&span, body).unwrap_err();
    assert!(format!("{err}").contains("char boundary"));
}

#[test]
fn validate_source_span_for_body_accepts_full_body_slice() {
    let body = "hello world";
    let span = crate::models::SourceSpan {
        start: 0,
        end: body.len(),
    };
    assert!(validate_source_span_for_body(&span, body).is_ok());
}

#[test]
fn validate_citation_rejects_bad_uri() {
    let mut c = good_citation();
    c.uri = "bare-string-no-scheme".to_string();
    let err = validate_citation(&c).unwrap_err();
    assert!(format!("{err}").contains("must start with"));
}

#[test]
fn validate_citation_rejects_bad_accessed_at() {
    let mut c = good_citation();
    c.accessed_at = "not-a-date".to_string();
    let err = validate_citation(&c).unwrap_err();
    assert!(format!("{err}").contains("RFC3339"));
}

#[test]
fn validate_citation_rejects_short_hash() {
    let mut c = good_citation();
    c.hash = Some("deadbeef".to_string()); // 8 chars, not 64
    let err = validate_citation(&c).unwrap_err();
    assert!(format!("{err}").contains("64 hex"));
}

#[test]
fn validate_citation_rejects_non_hex_hash() {
    let mut c = good_citation();
    // Right length, wrong alphabet (contains 'z').
    c.hash = Some(format!("{}z", "a".repeat(63)));
    let err = validate_citation(&c).unwrap_err();
    assert!(format!("{err}").contains("64 hex"));
}

#[test]
fn validate_citation_accepts_valid_hash() {
    let mut c = good_citation();
    c.hash = Some("a".repeat(64));
    assert!(validate_citation(&c).is_ok());
}

#[test]
fn validate_citation_propagates_span_rejection() {
    let mut c = good_citation();
    c.span = Some(crate::models::SourceSpan { start: 5, end: 1 });
    let err = validate_citation(&c).unwrap_err();
    assert!(format!("{err}").contains("source_span"));
}

#[test]
fn validate_citation_accepts_minimal_valid_form() {
    assert!(validate_citation(&good_citation()).is_ok());
}

#[test]
fn validate_citations_rejects_count_over_cap() {
    let many = vec![good_citation(); 65];
    let err = validate_citations(&many).unwrap_err();
    assert!(format!("{err}").contains("too many"));
}

#[test]
fn validate_citations_propagates_first_invalid_entry() {
    let mut bad = good_citation();
    bad.uri = "bogus".to_string();
    let v = vec![good_citation(), bad];
    let err = validate_citations(&v).unwrap_err();
    assert!(format!("{err}").contains("must start with"));
}

#[test]
fn validate_citations_accepts_empty_and_full_under_cap() {
    assert!(validate_citations(&[]).is_ok());
    let v = vec![good_citation(); 64];
    assert!(validate_citations(&v).is_ok());
}

// =================================================================
// #966 — RequestValidator fluent-surface tests (Wave-2 Tier-C1)
// =================================================================

fn happy_create() -> CreateMemory {
    // Reuse the same serde-default fixture pattern as cm_valid()
    // above so we don't depend on the private CreateMemory shape.
    serde_json::from_value(serde_json::json!({
        "title": "happy path",
        "content": "memory body",
        "namespace": "test-ns",
        "tags": [],
        "priority": 5,
        "confidence": 0.5,
        "source": "api",
        "metadata": {}
    }))
    .expect("happy_create fixture deserialises")
}

#[test]
fn request_validator_validate_create_happy_path() {
    // Happy path mirrors the legacy `validate_create` test
    // surface; ensures the facade is a 1:1 transparent wrap.
    let req = happy_create();
    assert!(RequestValidator::validate_create(&req).is_ok());
}

#[test]
fn request_validator_validate_create_rejects_empty_title() {
    // Each field-level reject path returns a ValidationError
    // whose `reason` mirrors the legacy bail!() string.
    let mut req = happy_create();
    req.title = String::new();
    let err = RequestValidator::validate_create(&req).expect_err("empty title must fail");
    assert!(
        err.reason.contains("title"),
        "reason should mention `title`: {}",
        err.reason
    );
    assert_eq!(err.field, "create");
}

#[test]
fn request_validator_validate_create_rejects_oob_confidence() {
    // Cross-field range gate: confidence=2.0 (out of 0..=1).
    let mut req = happy_create();
    req.confidence = Some(2.0);
    let err =
        RequestValidator::validate_create(&req).expect_err("oob confidence must fail validation");
    assert!(
        err.reason.contains("confidence") || err.reason.contains("between"),
        "reason should mention confidence range: {}",
        err.reason
    );
}

#[test]
fn request_validator_validate_update_partial_ok() {
    // UpdateMemory is partial; empty update should validate
    // (no fields to check).
    let req: UpdateMemory =
        serde_json::from_value(serde_json::json!({})).expect("empty UpdateMemory deserialises");
    assert!(RequestValidator::validate_update(&req).is_ok());
}

#[test]
fn request_validator_validate_update_rejects_oob_priority() {
    let req: UpdateMemory = serde_json::from_value(serde_json::json!({
        "priority": 99,
    }))
    .expect("oob-priority UpdateMemory deserialises");
    let err =
        RequestValidator::validate_update(&req).expect_err("priority=99 must fail validation");
    assert!(
        err.reason.contains("priority") || err.reason.contains("between"),
        "reason should mention priority range: {}",
        err.reason
    );
}

#[test]
fn request_validator_validate_link_triple_happy_path() {
    assert!(RequestValidator::validate_link_triple("a-id", "b-id", "related_to").is_ok(),);
}

#[test]
fn request_validator_validate_link_triple_rejects_self_link() {
    // Cross-field rule: source_id == target_id is forbidden.
    let err = RequestValidator::validate_link_triple("same", "same", "related_to")
        .expect_err("self-link must fail");
    assert!(
        err.reason.contains("itself") || err.reason.contains("self"),
        "self-link must surface a typed reason: {}",
        err.reason,
    );
}

#[test]
fn request_validator_validate_link_triple_rejects_bad_relation() {
    let err = RequestValidator::validate_link_triple("a", "b", "BAD-CASE-RELATION")
        .expect_err("uppercase relation must fail");
    assert!(
        err.reason.contains("relation") || err.reason.contains("[a-z0-9_]"),
        "reason should mention relation: {}",
        err.reason,
    );
}

#[test]
fn request_validator_validate_consolidate_rejects_under_two_ids() {
    let err = RequestValidator::validate_consolidate(
        &["only-one".to_string()],
        "title",
        "summary body",
        "test-ns",
    )
    .expect_err("single id must fail");
    assert!(
        err.reason.contains("2"),
        "reason should cite the 2-id min: {}",
        err.reason
    );
}

#[test]
fn request_validator_validate_id_and_namespace_bundles_both() {
    // Happy: both fields valid.
    assert!(RequestValidator::validate_id_and_namespace("an-id", "a-ns").is_ok());
    // Reject path: invalid id surfaces first (id-then-ns ordering).
    let err =
        RequestValidator::validate_id_and_namespace("", "ok-ns").expect_err("empty id must fail");
    assert_eq!(err.field, "id");
    // Reject path: valid id, invalid ns surfaces second.
    let err = RequestValidator::validate_id_and_namespace("ok-id", "")
        .expect_err("empty namespace must fail");
    assert_eq!(err.field, "namespace");
}

#[test]
fn request_validator_validate_owner_write_orders_id_ns_agent() {
    // Happy path.
    assert!(RequestValidator::validate_owner_write("an-id", "a-ns", "alice").is_ok());
    // Reject path: agent_id reserved sentinel surfaces last.
    let err = RequestValidator::validate_owner_write("an-id", "a-ns", "daemon")
        .expect_err("reserved agent_id must fail");
    assert_eq!(err.field, "agent_id");
    assert!(
        err.reason.contains("reserved"),
        "reserved-name reject must surface: {}",
        err.reason,
    );
}

#[test]
fn request_validator_validate_confidence_and_priority_bundles_both() {
    assert!(RequestValidator::validate_confidence_and_priority(0.5, 5).is_ok());
    let err = RequestValidator::validate_confidence_and_priority(2.0, 5)
        .expect_err("oob confidence must fail");
    assert_eq!(err.field, "confidence");
    let err = RequestValidator::validate_confidence_and_priority(0.5, 99)
        .expect_err("oob priority must fail");
    assert_eq!(err.field, "priority");
}

#[test]
fn request_validator_validate_agent_id_rejects_reserved_sentinel() {
    // Wire-side agent_id MUST reject the reserved set (issue #977).
    let err = RequestValidator::validate_agent_id("daemon")
        .expect_err("reserved daemon agent_id must be rejected");
    assert_eq!(err.field, "agent_id");
    assert!(err.reason.contains("reserved"));
}

#[test]
fn validation_error_into_anyhow_preserves_reason() {
    // The typed ValidationError must compose cleanly with the
    // anyhow-based call sites that haven't migrated yet.
    let ve = ValidationError::new("agent_id", "reserved for internal use");
    let ae: anyhow::Error = ve.into();
    assert!(format!("{ae}").contains("reserved for internal use"));
}

#[test]
fn validation_error_display_matches_legacy_bail_shape() {
    // Wire-side responses still parse `error.contains("namespace")`
    // — ensure the Display impl mirrors the legacy bail!() shape
    // verbatim (reason only, no field prefix).
    let ve = ValidationError::new("namespace", "namespace cannot be empty");
    assert_eq!(format!("{ve}"), "namespace cannot be empty");
}

#[test]
fn validate_lifecycle_state_rejects_system_only_and_unknown() {
    // Caller-settable states + None pass.
    assert!(validate_lifecycle_state(None).is_ok());
    for ok in ["open", "active", "blocked", "done", "abandoned"] {
        assert!(
            validate_lifecycle_state(Some(ok)).is_ok(),
            "{ok} should pass"
        );
    }
    // v1.0.0 R19/A3 (#1948) — system-only states parse but a CALLER may
    // NOT set them (no self-tombstone / self-quarantine).
    for bad in ["tombstoned", "quarantined"] {
        let err = validate_lifecycle_state(Some(bad)).unwrap_err().to_string();
        assert!(err.contains("system-only"), "{bad}: {err}");
    }
    // Unknown value is still rejected, and the error names the caller-
    // settable set (never the system-only states).
    let err = validate_lifecycle_state(Some("bogus"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("invalid lifecycle_state"));
    assert!(!err.contains("tombstoned") && !err.contains("quarantined"));
}
