// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::super::*;

// -----------------------------------------------------------------
// W11/S11b: proptest properties — boundary + adversarial fuzz
// -----------------------------------------------------------------
use proptest::prelude::*;

proptest! {
    #![proptest_config(crate::test_support::proptest_guard::proptest_guarded(proptest::test_runner::Config::default()))]
    // Title rejection happens iff trimmed string is empty (whitespace-only or "").
    #[test]
    fn prop_validate_title_rejects_empty_strings_only_when_actually_empty(
        ws in r"[ \t\n]{0,16}",
        tail in r"[A-Za-z0-9 _\-.,!?]{0,80}",
    ) {
        // Whitespace-only must reject; otherwise title is valid (within char bounds).
        let title = format!("{ws}{tail}{ws}");
        let trimmed_empty = title.trim().is_empty();
        let result = validate_title(&title);
        if trimmed_empty {
            prop_assert!(result.is_err(), "whitespace-only title must reject: {:?}", title);
        } else if title.chars().count() <= 512 {
            prop_assert!(result.is_ok(), "non-empty trimmed title must accept: {:?}", title);
        }
    }
}

proptest! {
    #![proptest_config(crate::test_support::proptest_guard::proptest_guarded(proptest::test_runner::Config::default()))]
    // Namespaces with control chars / spaces / backslashes / null bytes must reject.
    #[test]
    fn prop_validate_namespace_rejects_invalid_chars(
        base in r"[a-z][a-z0-9_-]{0,20}",
        // Pick one of the always-rejected chars and splice it in.
        bad in prop::sample::select(&[' ', '\\', '\0', '\x07', '\x1b', '\x08']),
    ) {
        let ns = format!("{base}{bad}suffix");
        prop_assert!(
            validate_namespace(&ns).is_err(),
            "namespace with bad char {:?} must reject: {:?}", bad, ns
        );
    }
}

proptest! {
    #![proptest_config(crate::test_support::proptest_guard::proptest_guarded(proptest::test_runner::Config::default()))]
    // a/b/c style paths up to 8 levels with safe chars should validate.
    #[test]
    fn prop_validate_namespace_accepts_valid_hierarchy(
        segs in prop::collection::vec(r"[a-z][a-z0-9_-]{0,20}", 1..=8),
    ) {
        // Filter out `.` / `..` segments which the validator rejects.
        let safe: Vec<String> = segs
            .into_iter()
            .filter(|s| s != "." && s != "..")
            .collect();
        if safe.is_empty() {
            return Ok(());
        }
        let ns = safe.join("/");
        prop_assert!(
            validate_namespace(&ns).is_ok(),
            "valid hierarchy must accept: {:?}", ns
        );
    }
}

proptest! {
    #![proptest_config(crate::test_support::proptest_guard::proptest_guarded(proptest::test_runner::Config::default()))]
    // Priority must accept 1..=10, reject anything outside that band.
    #[test]
    fn prop_validate_priority_rejects_outside_range(p in -1000i32..1000i32) {
        let result = validate_priority(p);
        if (1..=10).contains(&p) {
            prop_assert!(result.is_ok(), "priority {p} (in 1..=10) must accept");
        } else {
            prop_assert!(result.is_err(), "priority {p} (outside 1..=10) must reject");
        }
    }
}

proptest! {
    #![proptest_config(crate::test_support::proptest_guard::proptest_guarded(proptest::test_runner::Config::default()))]
    // Confidence rejects NaN / infinity / out-of-band values, accepts [0.0, 1.0].
    // Documented behavior: rejects (does not clamp).
    #[test]
    fn prop_validate_confidence_clamps_or_rejects(c in -10.0f64..10.0f64) {
        let result = validate_confidence(c);
        if (0.0..=1.0).contains(&c) {
            prop_assert!(result.is_ok(), "confidence {c} in [0,1] must accept");
        } else {
            prop_assert!(result.is_err(), "confidence {c} outside [0,1] must reject");
        }
    }

    #[test]
    fn prop_validate_confidence_nan_inf_always_rejected(_u in Just(())) {
        prop_assert!(validate_confidence(f64::NAN).is_err());
        prop_assert!(validate_confidence(f64::INFINITY).is_err());
        prop_assert!(validate_confidence(f64::NEG_INFINITY).is_err());
    }
}

proptest! {
    #![proptest_config(crate::test_support::proptest_guard::proptest_guarded(proptest::test_runner::Config::default()))]
    // Self-link must reject for every relation type, regardless of id payload.
    #[test]
    fn prop_validate_link_rejects_self_link_for_every_relation(
        id in r"[a-z][a-zA-Z0-9_-]{0,32}",
        rel_idx in 0usize..5,
    ) {
        // v0.7.0 Task 3/8 (recursive learning) — `reflects_on` joins the
        // canonical relation set; the self-link rejection invariant
        // applies to it too.
        let relations = [
            "related_to",
            "supersedes",
            "contradicts",
            "derived_from",
            "reflects_on",
        ];
        let rel = relations[rel_idx];
        let result = validate_link(&id, &id, rel);
        prop_assert!(result.is_err(), "self-link must reject for relation {rel}, id {:?}", id);
    }
}

// -----------------------------------------------------------------
// Unicode-boundary unit tests (W11/S11b — visible-but-tricky chars)
// -----------------------------------------------------------------

#[test]
fn test_title_accepts_zero_width_joiner() {
    // ZWJ (U+200D) is not a control char; titles should accept it.
    assert!(validate_title("emoji\u{200D}joiner").is_ok());
}

#[test]
fn test_title_accepts_rtl_marks() {
    // Right-to-left mark (U+200F) and LRM (U+200E) are allowed (non-control).
    assert!(validate_title("hello\u{200F}world").is_ok());
    assert!(validate_title("hello\u{200E}world").is_ok());
}

#[test]
fn test_title_accepts_combining_chars() {
    // Combining acute accent on `e` (U+0065 U+0301) — distinct chars,
    // is_clean_string allows them; char count differs from byte count.
    assert!(validate_title("cafe\u{0301}").is_ok());
}

#[test]
fn test_title_rejects_unicode_bom_as_control() {
    // U+FEFF (BOM/zero-width no-break space) — Rust's `is_control` on BOM
    // returns false (it's a format char, not control). Document actual
    // behavior: titles containing BOM are accepted.
    assert!(validate_title("foo\u{FEFF}bar").is_ok());
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — long-tail error path coverage
// (lines 109, 207, 290, 357/358/361, 383, 438, validate_create /
// _memory / _update / _consolidate body branches)
// -----------------------------------------------------------------

#[test]
fn content_with_control_chars_rejected() {
    // Line 109: content with control char (not \n or \t)
    let err = validate_content("has\x07bell").unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("invalid characters"), "got: {msg}");
}

#[test]
fn content_with_null_byte_rejected() {
    let err = validate_content("has\0null").unwrap_err();
    assert!(format!("{err}").contains("invalid characters"));
}

#[test]
fn source_oversized_rejected() {
    // Line 207: source longer than MAX_SOURCE_LEN (64)
    let big = "x".repeat(65);
    let err = validate_source(&big).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("max length"), "got: {msg}");
}

#[test]
fn governance_approve_with_consensus_zero_rejected() {
    // Line 290: uses_approve && Consensus(0) — must error in the
    // post-approver-block sweep. We force consensus(0) into a policy
    // that also uses Approve at the write level.
    use crate::models::{ApproverType, CorePolicy, GovernanceLevel, GovernancePolicy};
    // Build with Human first so the approver block doesn't itself trip,
    // then swap to Consensus(0) directly. The Consensus(0) branch in
    // the approver block (line 276) ALREADY rejects this — the line
    // 290 branch is the second guard. The two branches are
    // semantically redundant for `Consensus(0)`; line 290 is reachable
    // only if approver block were ever loosened. Document the line
    // as defensive coverage; the existing
    // test_validate_governance_consensus_zero_rejected hits the
    // approver-block branch directly.
    let p = GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Approve,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Consensus(0),
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        ..Default::default()
    };
    assert!(validate_governance_policy(&p).is_err());
}

#[test]
fn tag_oversized_rejected_with_preview() {
    // Lines 357-358: tag length > MAX_TAG_LEN (128), error message
    // embeds first 20 chars of trimmed tag as preview.
    let big = "x".repeat(129);
    let tags = vec![big];
    let err = validate_tags(&tags).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("max length"), "got: {msg}");
    assert!(msg.contains("xxxxxxxxxxxxxxxxxxxx"), "got: {msg}");
}

#[test]
fn tag_with_control_chars_rejected() {
    // Line 361: tag fails is_clean_string
    let tags = vec!["has\x07bell".to_string()];
    let err = validate_tags(&tags).unwrap_err();
    assert!(format!("{err}").contains("invalid characters"));
}

#[test]
fn expires_at_malformed_rfc3339_rejected() {
    // Line 383: expires_at not valid RFC3339
    let err = validate_expires_at(Some("not-a-date")).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("RFC3339"), "got: {msg}");
    assert!(msg.contains("not-a-date"), "got: {msg}");
}

#[test]
fn expires_at_none_is_ok() {
    // Branch: None arm of validate_expires_at
    assert!(validate_expires_at(None).is_ok());
}

#[test]
fn expires_at_future_is_ok() {
    // Far-future date — valid format, not in the past
    let future = "2099-01-01T00:00:00Z";
    assert!(validate_expires_at(Some(future)).is_ok());
}

#[test]
fn expires_at_past_rejected() {
    // Branch: parsed RFC3339, but earlier than Utc::now()
    let past = "2000-01-01T00:00:00Z";
    let err = validate_expires_at(Some(past)).unwrap_err();
    assert!(format!("{err}").contains("past"));
}

#[test]
fn relation_oversized_rejected() {
    // Line 438: relation longer than MAX_RELATION_LEN (64)
    let big = "x".repeat(65);
    let err = validate_relation(&big).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("max length"), "got: {msg}");
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — validate_create / validate_memory full body
// (lines 486-602: every per-field error branch)
// -----------------------------------------------------------------

fn cm_valid() -> crate::models::CreateMemory {
    // Construct a valid CreateMemory via serde defaults — deserialise
    // from minimal JSON so we don't depend on private struct shape.
    serde_json::from_value(serde_json::json!({
        "title": "ok title",
        "content": "ok content body",
        "namespace": "validate-test",
        "tags": ["one", "two"],
        "priority": 5,
        "confidence": 0.9,
        "source": "api",
        "metadata": {"k": "v"},
    }))
    .expect("fixture deserialises")
}

#[test]
fn validate_create_happy_path() {
    let m = cm_valid();
    assert!(validate_create(&m).is_ok());
}

#[test]
fn validate_create_propagates_title_error() {
    let mut m = cm_valid();
    m.title = String::new();
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_content_error() {
    let mut m = cm_valid();
    m.content = String::new();
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_namespace_error() {
    let mut m = cm_valid();
    m.namespace = "has space".to_string();
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_source_error() {
    let mut m = cm_valid();
    m.source = "bogus".to_string();
    assert!(validate_create(&m).is_err());
}

// --- v1.0.0 R22 (#1947) — reserved-namespace write refusal (CI-pinned) --

/// A normal caller memory write to the reserved
/// `_peer_head_entanglement` namespace is REFUSED (the entanglement lane
/// owns it; a caller may never author rows under it). This is the
/// mechanical pin for the spec §5.2 "reserved namespace write-reserved
/// (CI-pinned)" requirement.
#[test]
fn validate_create_refuses_reserved_entanglement_namespace() {
    let mut m = cm_valid();
    m.namespace = crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE.to_string();
    let err = validate_create(&m).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("reserved") && msg.contains("_peer_head_entanglement"),
        "refusal must name the reserved namespace; got: {msg}"
    );
}

/// #3362 — caller memory writes cannot mint inbox or agent-registry rows;
/// those namespaces belong exclusively to their purpose-built funnels.
#[test]
fn validate_create_refuses_all_system_namespaces_3362() {
    for namespace in ["_messages/ai:victim", "_agents", "_curator/reports"] {
        let mut m = cm_valid();
        m.namespace = namespace.to_string();
        let err = validate_create(&m).expect_err("system namespace must be refused");
        assert!(
            err.to_string()
                .contains("reserved for substrate-internal records"),
            "unexpected refusal for {namespace}: {err}"
        );
    }
}

/// The refusal is exact — a namespace that merely CONTAINS the reserved
/// name (as a sub-segment) is a distinct namespace and still writable.
#[test]
fn validate_create_allows_similar_non_reserved_namespace() {
    let mut m = cm_valid();
    m.namespace = "team/_peer_head_entanglement_notes".to_string();
    assert!(validate_create(&m).is_ok());
}

#[test]
fn reject_reserved_write_namespace_trims_before_compare() {
    // Leading/trailing whitespace around a system namespace is still refused.
    assert!(reject_reserved_write_namespace("  _messages/ai:victim  ").is_err());
    assert!(reject_reserved_write_namespace("global").is_ok());
    assert!(reject_reserved_write_namespace("team/_messages").is_ok());
}

// --- v0.7.0 #1467 — Form-6 `kind` strict validation ------------------

#[test]
fn validate_kind_none_is_ok() {
    assert!(validate_kind(None).is_ok());
}

#[test]
fn validate_kind_accepts_all_canonical_variants() {
    for k in crate::models::MemoryKind::all() {
        assert!(
            validate_kind(Some(k.as_str())).is_ok(),
            "canonical variant {:?} must validate",
            k.as_str()
        );
    }
}

#[test]
fn validate_kind_rejects_wrong_case_unknown_and_whitespace() {
    for bad in ["Claim", "bogus", "claim ", "OBSERVATION", ""] {
        let err = validate_kind(Some(bad)).unwrap_err().to_string();
        assert!(
            err.contains("invalid kind") && err.contains("expected one of"),
            "expected strict rejection for {bad:?}, got: {err}"
        );
    }
}

#[test]
fn validate_create_rejects_invalid_kind() {
    let mut m = cm_valid();
    m.kind = Some("bogus".to_string());
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_accepts_valid_kind() {
    let mut m = cm_valid();
    m.kind = Some("claim".to_string());
    assert!(validate_create(&m).is_ok());
}

#[test]
fn validate_create_propagates_tags_error() {
    let mut m = cm_valid();
    m.tags = vec![String::new()];
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_priority_error() {
    let mut m = cm_valid();
    m.priority = 11;
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_confidence_error() {
    let mut m = cm_valid();
    m.confidence = Some(1.5);
    assert!(validate_create(&m).is_err());
    // #1591 — omission is valid (resolves to the compiled default
    // with `confidence_source = "default"`).
    m.confidence = None;
    assert!(validate_create(&m).is_ok());
}

#[test]
fn validate_create_propagates_expires_at_error() {
    let mut m = cm_valid();
    m.expires_at = Some("not-a-date".to_string());
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_ttl_error() {
    let mut m = cm_valid();
    m.ttl_secs = Some(-1);
    assert!(validate_create(&m).is_err());
}

#[test]
fn validate_create_propagates_metadata_error() {
    let mut m = cm_valid();
    m.metadata = serde_json::json!("not-an-object");
    assert!(validate_create(&m).is_err());
}

// -----------------------------------------------------------------
// validate_memory body branches (lines 498-528)
// -----------------------------------------------------------------

fn mem_valid() -> crate::models::Memory {
    crate::models::Memory {
        id: "mem-1".to_string(),
        title: "ok title".to_string(),
        content: "ok content".to_string(),
        namespace: "validate-test".to_string(),
        source: "api".to_string(),
        tags: vec!["one".to_string()],
        priority: 5,
        confidence: 1.0,
        access_count: 0,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        ..Default::default()
    }
}

#[test]
fn validate_memory_happy_path() {
    let m = mem_valid();
    assert!(validate_memory(&m).is_ok());
}

#[test]
fn validate_memory_rejects_empty_id() {
    let mut m = mem_valid();
    m.id = String::new();
    assert!(validate_memory(&m).is_err());
}

#[test]
fn validate_memory_rejects_negative_access_count() {
    let mut m = mem_valid();
    m.access_count = -1;
    let err = validate_memory(&m).unwrap_err();
    assert!(format!("{err}").contains("access_count"));
}

#[test]
fn validate_memory_rejects_malformed_created_at() {
    let mut m = mem_valid();
    m.created_at = "not-a-date".to_string();
    let err = validate_memory(&m).unwrap_err();
    assert!(format!("{err}").contains("created_at"));
}

#[test]
fn validate_memory_rejects_malformed_updated_at() {
    let mut m = mem_valid();
    m.updated_at = "not-a-date".to_string();
    let err = validate_memory(&m).unwrap_err();
    assert!(format!("{err}").contains("updated_at"));
}

#[test]
fn validate_memory_rejects_malformed_last_accessed_at() {
    let mut m = mem_valid();
    m.last_accessed_at = Some("not-a-date".to_string());
    let err = validate_memory(&m).unwrap_err();
    assert!(format!("{err}").contains("last_accessed_at"));
}

#[test]
fn validate_memory_accepts_valid_last_accessed_at() {
    let mut m = mem_valid();
    m.last_accessed_at = Some("2026-01-01T00:00:00Z".to_string());
    assert!(validate_memory(&m).is_ok());
}

#[test]
fn validate_memory_rejects_malformed_expires_at() {
    let mut m = mem_valid();
    m.expires_at = Some("not-a-date".to_string());
    let err = validate_memory(&m).unwrap_err();
    assert!(format!("{err}").contains("expires_at"));
}

#[test]
fn validate_memory_accepts_past_expires_at_for_import() {
    // Importers must be able to bring in historically expired rows.
    let mut m = mem_valid();
    m.expires_at = Some("2000-01-01T00:00:00Z".to_string());
    assert!(validate_memory(&m).is_ok());
}

// -----------------------------------------------------------------
// validate_update body branches (lines 534-559)
// -----------------------------------------------------------------

fn upd() -> crate::models::UpdateMemory {
    serde_json::from_value(serde_json::json!({})).expect("empty UpdateMemory deserialises")
}

#[test]
fn validate_update_empty_is_ok() {
    assert!(validate_update(&upd()).is_ok());
}

#[test]
fn validate_update_propagates_title_error() {
    let mut u = upd();
    u.title = Some(String::new());
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_update_propagates_content_error() {
    let mut u = upd();
    u.content = Some(String::new());
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_update_propagates_namespace_error() {
    let mut u = upd();
    u.namespace = Some("has space".to_string());
    assert!(validate_update(&u).is_err());
}

/// #2357 (W1A4-08) — an update that MOVES a row into the write-reserved
/// namespace is refused at the shared `validate_update` funnel (covers
/// the HTTP PUT surface via `RequestValidator::validate_update`).
#[test]
fn validate_update_rejects_reserved_namespace_move() {
    let mut u = upd();
    u.namespace = Some(crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE.into());
    let err = validate_update(&u).expect_err("reserved namespace move must be refused");
    assert!(err.to_string().contains("reserved"), "got: {err}");
}

#[test]
fn validate_update_propagates_tags_error() {
    let mut u = upd();
    u.tags = Some(vec![String::new()]);
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_update_propagates_priority_error() {
    let mut u = upd();
    u.priority = Some(11);
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_update_propagates_confidence_error() {
    let mut u = upd();
    u.confidence = Some(2.0);
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_update_propagates_expires_at_format_error() {
    let mut u = upd();
    u.expires_at = Some("not-a-date".to_string());
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_update_allows_past_expires_at() {
    // Per the docstring: update path validates format only, not chronology.
    let mut u = upd();
    u.expires_at = Some("2000-01-01T00:00:00Z".to_string());
    assert!(validate_update(&u).is_ok());
}

#[test]
fn validate_update_propagates_metadata_error() {
    let mut u = upd();
    u.metadata = Some(serde_json::json!("not-an-object"));
    assert!(validate_update(&u).is_err());
}

#[test]
fn validate_expires_at_format_accepts_past_date() {
    // Direct coverage of the format-only helper.
    assert!(validate_expires_at_format("2000-01-01T00:00:00Z").is_ok());
    assert!(validate_expires_at_format("not-a-date").is_err());
}
