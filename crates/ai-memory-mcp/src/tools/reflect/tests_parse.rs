// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `reflect::parse` (owner resolution, input parsing, #1665 entity_id).

use super::parse::{fold_entity_id_into_metadata, parse_reflect_input, resolve_reflect_owner};
use crate::models::Tier;
use crate::storage as db;
use serde_json::{Value, json};

// ── #3423 — the shared reflection-OWNER rule ────────────────────────
//
// `resolve_reflect_owner` is now the ONE site both backends reach
// (`parse_reflect_input` on the postgres path, `handle_reflect_caller` on
// the sqlite path), so these pin the rule itself rather than one backend's
// rendition of it.

#[test]
fn reflect_owner_is_the_authenticated_caller_3423() {
    // ALLOWED — a transport-authenticated principal IS the owner, and it
    // WINS over a divergent wire value rather than being refused by the
    // #3171 binding (the HTTP surface has already checked that the body is
    // only a refinement that agrees).
    let owner = resolve_reflect_owner(None, None, Some("ai:alice")).expect("authenticated");
    assert_eq!(owner, "ai:alice");
    let owner = resolve_reflect_owner(Some("ai:alice"), None, Some("ai:alice")).expect("agreeing");
    assert_eq!(owner, "ai:alice");
}

#[test]
fn reflect_owner_still_validates_an_authenticated_caller_3423() {
    // DENIED — "authenticated" does not mean "unchecked": a reserved
    // sentinel (#977) or a malformed principal is still refused, so a
    // transport bug cannot mint a row owned by an internal identity.
    let err = resolve_reflect_owner(None, None, Some("daemon"))
        .expect_err("a reserved sentinel must refuse");
    assert!(err.contains("agent_id"), "got: {err}");
    let err = resolve_reflect_owner(None, None, Some("has spaces"))
        .expect_err("a malformed principal must refuse");
    assert!(err.contains("agent_id"), "got: {err}");
}

// The `None`-caller half of the owner rule (the #3171 env binding: a forged
// wire id is refused, a matching one and the ambient default resolve to the
// enforced caller) installs `AI_MEMORY_AGENT_ID`, which the #3475 arm of
// `scripts/check-test-env-lock.sh` forbids inside the lib test binary (the
// READERS on sibling threads do not take the lock). It lives in its own
// process instead: `tests/reflect_owner_env_binding_3423.rs`.

#[test]
fn parse_reflect_input_threads_the_authenticated_caller_3423() {
    // The postgres path's parser: the authenticated principal reaches
    // `ReflectInput.agent_id`, which is what the row is owned by. Pre-#3423
    // the HTTP handler had to OVERRIDE this field after the fact, and only
    // did so on the postgres branch — which is exactly how the two backends
    // came to attribute the same request differently.
    let params = json!({
        "source_ids": ["a"],
        "title": "t",
        "content": "c",
    });
    let (input, _) = parse_reflect_input(&params, None, Some("ai:alice")).expect("parse ok");
    assert_eq!(input.agent_id, "ai:alice");
}

/// #3423 — the shipped parser gained a third `authenticated_caller`
/// argument (always `None` off the HTTP surface). This 2-arg shim keeps the
/// pre-existing coverage below byte-identical instead of threading a
/// meaningless `None` through fourteen call sites.
fn parse_reflect_input_t(
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<(db::ReflectInput, Option<i64>), String> {
    parse_reflect_input(params, mcp_client, None)
}

// ── #1549 parse_reflect_input coverage ──────────────────────────
#[test]
fn parse_reflect_input_happy_path() {
    let params = json!({
        "source_ids": ["a", "b"],
        "title": "t",
        "content": "c",
        "namespace": "ns",
        "tier": "long",
        "priority": 7,
        "confidence": 0.5,
        "tags": ["x", "y"],
        "agent_id": "ai:tester@host",
    });
    let (input, caller_depth) = parse_reflect_input_t(&params, None).expect("parse ok");
    assert_eq!(input.source_ids, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(input.title, "t");
    assert_eq!(input.content, "c");
    assert_eq!(input.namespace.as_deref(), Some("ns"));
    assert_eq!(input.tier, Tier::Long);
    assert_eq!(input.priority, 7);
    assert!((input.confidence - 0.5).abs() < f64::EPSILON);
    assert_eq!(input.tags, vec!["x".to_string(), "y".to_string()]);
    assert_eq!(input.agent_id, "ai:tester@host");
    assert_eq!(caller_depth, None);
}

#[test]
fn parse_reflect_input_defaults_when_optional_fields_absent() {
    let params = json!({ "source_ids": ["a"], "title": "t", "content": "c" });
    let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
    // tier defaults to Mid; priority 5; confidence 1.0; namespace None.
    assert_eq!(input.tier, Tier::Mid);
    assert_eq!(input.priority, 5);
    assert!((input.confidence - 1.0).abs() < f64::EPSILON);
    assert!(input.namespace.is_none());
    assert!(input.tags.is_empty());
}

#[test]
fn parse_reflect_input_missing_source_ids_errors() {
    let err = parse_reflect_input_t(&json!({ "title": "t", "content": "c" }), None).unwrap_err();
    assert!(err.contains("source_ids is required"), "got: {err}");
}

#[test]
fn parse_reflect_input_empty_source_ids_errors() {
    let err = parse_reflect_input_t(
        &json!({ "source_ids": [], "title": "t", "content": "c" }),
        None,
    )
    .unwrap_err();
    assert!(err.contains("source_ids cannot be empty"), "got: {err}");
}

#[test]
fn parse_reflect_input_non_string_source_errors() {
    let err = parse_reflect_input_t(
        &json!({ "source_ids": [1], "title": "t", "content": "c" }),
        None,
    )
    .unwrap_err();
    assert!(err.contains("must be a string"), "got: {err}");
}

#[test]
fn parse_reflect_input_missing_title_errors() {
    let err =
        parse_reflect_input_t(&json!({ "source_ids": ["a"], "content": "c" }), None).unwrap_err();
    assert!(err.contains("title is required"), "got: {err}");
}

#[test]
fn parse_reflect_input_negative_depth_is_caller_depth_mismatch() {
    let err = parse_reflect_input_t(
        &json!({ "source_ids": ["a"], "title": "t", "content": "c", "depth": -1 }),
        None,
    )
    .unwrap_err();
    assert!(err.contains("CALLER_DEPTH_MISMATCH"), "got: {err}");
}

#[test]
fn parse_reflect_input_returns_caller_depth_when_present() {
    let (_, caller_depth) = parse_reflect_input_t(
        &json!({ "source_ids": ["a"], "title": "t", "content": "c", "depth": 3 }),
        None,
    )
    .expect("parse ok");
    assert_eq!(caller_depth, Some(3));
}

// ── v0.7.1 #1665 — top-level entity_id desugar coverage ─────────
#[test]
fn fold_entity_id_absent_is_noop() {
    let mut md = json!({"agent_id": "ai:x"});
    fold_entity_id_into_metadata(&mut md, None);
    assert!(md.get(crate::models::field_names::ENTITY_ID).is_none());
}

#[test]
fn fold_entity_id_blank_is_noop() {
    let mut md = json!({});
    fold_entity_id_into_metadata(&mut md, Some("   "));
    assert!(md.get(crate::models::field_names::ENTITY_ID).is_none());
}

#[test]
fn fold_entity_id_inserts_trimmed_when_absent() {
    let mut md = json!({});
    fold_entity_id_into_metadata(&mut md, Some("  acme  "));
    assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("acme"));
}

#[test]
fn fold_entity_id_metadata_wins_on_conflict() {
    let mut md = json!({"entity_id": "real"});
    fold_entity_id_into_metadata(&mut md, Some("alias"));
    assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("real"));
}

#[test]
fn fold_entity_id_replaces_non_object_metadata() {
    let mut md = json!(null);
    fold_entity_id_into_metadata(&mut md, Some("acme"));
    assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("acme"));
}

// #1665 audit follow-up — the common shape: a caller-set
// metadata.entity_id with NO top-level param must be left intact (the
// None early-return must not blank an existing binding).
#[test]
fn fold_entity_id_none_preserves_existing_metadata() {
    let mut md = json!({"entity_id": "real", "agent_id": "ai:x"});
    fold_entity_id_into_metadata(&mut md, None);
    assert_eq!(md[crate::models::field_names::ENTITY_ID], json!("real"));
    assert_eq!(md["agent_id"], json!("ai:x"));
}

// #1665 audit follow-up — a non-string top-level entity_id (number /
// bool / object) yields `as_str() == None` in both parsers, so it is
// ignored rather than coerced.
#[test]
fn parse_reflect_input_non_string_entity_id_ignored() {
    let params = json!({
        "source_ids": ["a"], "title": "t", "content": "c",
        "entity_id": 42,
    });
    let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
    assert!(
        input
            .metadata
            .get(crate::models::field_names::ENTITY_ID)
            .is_none()
    );
}

#[test]
fn parse_reflect_input_top_level_entity_id_binds_metadata() {
    let params = json!({
        "source_ids": ["a"], "title": "t", "content": "c",
        "entity_id": "ent-1",
    });
    let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
    assert_eq!(
        input.metadata[crate::models::field_names::ENTITY_ID],
        json!("ent-1")
    );
}

#[test]
fn parse_reflect_input_nested_metadata_entity_id_wins() {
    let params = json!({
        "source_ids": ["a"], "title": "t", "content": "c",
        "entity_id": "alias",
        "metadata": {"entity_id": "real"},
    });
    let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
    assert_eq!(
        input.metadata[crate::models::field_names::ENTITY_ID],
        json!("real")
    );
}

#[test]
fn parse_reflect_input_blank_entity_id_ignored() {
    let params = json!({
        "source_ids": ["a"], "title": "t", "content": "c",
        "entity_id": "   ",
    });
    let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
    assert!(
        input
            .metadata
            .get(crate::models::field_names::ENTITY_ID)
            .is_none()
    );
}

// Backward-compat: omitting entity_id leaves metadata untouched.
#[test]
fn parse_reflect_input_omitted_entity_id_no_key() {
    let params = json!({ "source_ids": ["a"], "title": "t", "content": "c" });
    let (input, _) = parse_reflect_input_t(&params, None).expect("parse ok");
    assert!(
        input
            .metadata
            .get(crate::models::field_names::ENTITY_ID)
            .is_none()
    );
}
