// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(unsafe_code)]
mod check_duplicate_and_quota_tests;
mod kg_and_entity_tests;
mod reflect_tests;

use super::{db, invoke_handle_request, make_tools_call};
use crate::models::{Memory, Tier};
use serde_json::{Value, json};

// --- verify -------------------------------------------------------

/// verify.rs:62-66 — missing both `source_id` and `target_id`
/// returns the explicit-args error string.
#[test]
fn handle_verify_missing_required_args_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_verify", json!({}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("link_id") || text.contains("source_id"),
        "got {text}"
    );
}

/// verify.rs:62-66 — only `source_id` given, missing `target_id`.
#[test]
fn handle_verify_source_id_without_target_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_verify",
        json!({"source_id": "00000000-0000-0000-0000-000000000000"}),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// verify.rs:52-57 — `link_id` malformed (no `--rel-->`) returns
/// the parse-error string.
#[test]
fn handle_verify_malformed_link_id_returns_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call("memory_verify", json!({"link_id": "totally-bad-shape"}));
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("link_id"), "got {text}");
}

/// verify.rs:77 — `validate::validate_link` rejects a malformed
/// source/target/relation triple before the DB lookup.
#[test]
fn handle_verify_invalid_link_rejected_by_validator() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": "not a uuid",
            "target_id": "11111111-1111-1111-1111-111111111111",
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
}

/// verify.rs:79-81 — `get_link_for_verify` returns Ok(None) when
/// the requested triple does not exist: handler emits a "link not
/// found" error string.
#[test]
fn handle_verify_missing_link_returns_not_found_error() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Seed two memories so validate_link's UUID checks pass but
    // no link row exists.
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vfn".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    let result = resp.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("link not found"), "got {text}");
}

/// verify.rs:106 + 151-173 — unsigned link (no signature blob)
/// returns `signature_verified=false`, `attest_level="unsigned"`,
/// `signed_by`/`signed_at` both null. Drives the
/// `(None, _) | (_, None)` arm and the not-verified `signed_by`/
/// `signed_at` else-branches.
#[test]
fn handle_verify_unsigned_link_reports_unsigned_and_null_fields() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vu".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();

    // H2 outbound with `keypair=None` lands an unsigned row —
    // identical wire shape to the existing tests/memory_verify.rs
    // fixture but reachable from the in-lib coverage harness.
    let attest = db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", None)
        .expect("create_link_signed (unsigned)");
    assert_eq!(attest, "unsigned");

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false);
    assert_eq!(val["attest_level"], "unsigned");
    assert!(val["signed_by"].is_null());
    assert!(val["signed_at"].is_null());
}

/// verify.rs:52-57 — composite `link_id` form parses and resolves
/// the same row as the explicit-arg form. Drives the
/// `parse_link_id(lid)` Ok branch.
#[test]
fn handle_verify_link_id_composite_form_resolves_same_row() {
    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vc".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();
    db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", None)
        .expect("create_link_signed");

    let composite = format!("{src_id}--related_to-->{tgt_id}");
    let req = make_tools_call("memory_verify", json!({"link_id": composite}));
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false);
    assert_eq!(val["attest_level"], "unsigned");
}

/// Single-process gate against parallel `env::set_var` racing on
/// `AI_MEMORY_KEY_DIR`. The H4 verify tests below acquire the
/// keypair module's `pub(crate)` lock so they serialise with both
/// the keypair-module tests AND each other. Mirrors the pattern in
/// `tests/memory_verify.rs::ENV_GUARD`.
pub(super) fn verify_key_env_guard() -> &'static std::sync::Mutex<()> {
    crate::identity::keypair::key_dir_env_lock()
}

/// verify.rs:140-145 — signature present + observed_by present
/// but the pubkey is NOT enrolled on this host. Surfaces the
/// `None pubkey` arm: `signature_verified=false`, attest_level
/// echoes the stored column value (here: "self_signed").
///
/// We construct this state by signing the link with a keypair
/// whose public key is NOT saved under `AI_MEMORY_KEY_DIR`, so
/// the verify-time lookup fails.
#[test]
fn handle_verify_signed_link_without_local_pubkey_reports_stored_attest_and_unverified() {
    // PoisonError-tolerant lock — a panic in a sibling test
    // mustn't cascade-fail this one.
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var("AI_MEMORY_KEY_DIR").ok();
    let tmp = crate::identity::test_key_dir::private_tempdir();
    // SAFETY: lock acquired above; env writes are serialised.
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", tmp.path());
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vnk".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();

    // Generate alice's keypair entirely in memory — we never
    // save the public key under AI_MEMORY_KEY_DIR, so the
    // verify-time lookup returns None even though the link row
    // landed with attest_level="self_signed".
    let alice = crate::identity::keypair::generate("alice").unwrap();
    let attest = db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", Some(&alice))
        .expect("create_link_signed");
    assert_eq!(attest, "self_signed");

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false);
    // Stored attest column = "self_signed"; handler echoes it
    // through the None-pubkey arm.
    assert_eq!(val["attest_level"], "self_signed");

    // SAFETY: lock still held; restore env.
    unsafe {
        match prev {
            Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
            None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
        }
    }
}

/// verify.rs:117-135 — happy path: signature present, observed_by
/// present, pubkey enrolled → `signature_verified=true`,
/// attest_level=self_signed, signed_by + signed_at populated.
///
/// Drives the `Some(pubkey)` arm + the `ok=true` branch + the
/// `stored_attest=SelfSigned` arm + the verified `signed_by`/
/// `signed_at` populate-from-record branches.
#[test]
fn handle_verify_self_signed_link_verifies_and_populates_signed_fields() {
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var("AI_MEMORY_KEY_DIR").ok();
    let key_tmp = crate::identity::test_key_dir::private_tempdir();
    // SAFETY: lock acquired above; env writes serialised.
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", key_tmp.path());
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vss".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();

    // Generate alice's keypair under the key dir so the verify-
    // time lookup succeeds.
    let alice = crate::identity::keypair::generate("alice").unwrap();
    crate::identity::keypair::save(&alice, key_tmp.path()).unwrap();
    let attest = db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", Some(&alice))
        .expect("create_link_signed");
    assert_eq!(attest, "self_signed");

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], true, "got {val}");
    assert_eq!(val["attest_level"], "self_signed");
    assert_eq!(val["signed_by"], "alice");
    assert!(
        val["signed_at"].is_string(),
        "signed_at must be RFC3339 string, got {:?}",
        val["signed_at"]
    );

    // SAFETY: restore env.
    unsafe {
        match prev {
            Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
            None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
        }
    }
}

/// verify.rs:118-119 + 136-137 — sig present, observed_by present,
/// pubkey enrolled → verify FAILS (e.g. tampered signature byte).
/// Drives the `ok=false` arm: `signature_verified=false` with the
/// STORED `attest_level` PRESERVED (#3021 — the pre-fix explicit
/// downgrade to `"unsigned"` erased the tamper evidence, so an
/// auditor sweeping `attest_level != 'unsigned'` skipped exactly the
/// forged edges).
#[test]
fn handle_verify_tampered_signature_returns_false_and_keeps_stored_level_3021() {
    let _g = verify_key_env_guard()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev = std::env::var("AI_MEMORY_KEY_DIR").ok();
    let key_tmp = crate::identity::test_key_dir::private_tempdir();
    // SAFETY: lock acquired above; env writes serialised.
    unsafe {
        std::env::set_var("AI_MEMORY_KEY_DIR", key_tmp.path());
    }

    let conn = db::open(std::path::Path::new(":memory:")).unwrap();
    let src = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "w12-vts".into(),
        title: "src".into(),
        content: "c".into(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".into(),
        access_count: 0,
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    let mut tgt = src.clone();
    tgt.id = uuid::Uuid::new_v4().to_string();
    tgt.title = "tgt".into();
    let src_id = db::insert(&conn, &src).unwrap();
    let tgt_id = db::insert(&conn, &tgt).unwrap();

    let alice = crate::identity::keypair::generate("alice").unwrap();
    crate::identity::keypair::save(&alice, key_tmp.path()).unwrap();
    db::create_link_signed(&conn, &src_id, &tgt_id, "related_to", Some(&alice))
        .expect("create_link_signed");

    // Tamper byte 0 of the stored signature.
    let original_sig: Vec<u8> = conn
        .query_row(
            "SELECT signature FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            rusqlite::params![&src_id, &tgt_id],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .expect("read signature");
    assert_eq!(original_sig.len(), 64);
    let mut tampered = original_sig.clone();
    tampered[0] ^= 0xFF;
    conn.execute(
        "UPDATE memory_links SET signature = ?3 \
         WHERE source_id = ?1 AND target_id = ?2",
        rusqlite::params![&src_id, &tgt_id, &tampered],
    )
    .unwrap();

    let req = make_tools_call(
        "memory_verify",
        json!({
            "source_id": src_id,
            "target_id": tgt_id,
            "relation": "related_to",
        }),
    );
    let resp = invoke_handle_request(&conn, &req);
    assert!(resp.error.is_none(), "err: {:?}", resp.error);
    let text = resp.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let val: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(val["signature_verified"], false, "got {val}");
    // #3021 — a FORGED signature keeps the level the substrate recorded
    // (`self_signed` here); the verdict rides on `signature_verified`.
    assert_eq!(val["attest_level"], "self_signed", "got {val}");
    assert!(val["signed_by"].is_null());
    assert!(val["signed_at"].is_null());

    // SAFETY: restore env.
    unsafe {
        match prev {
            Some(v) => std::env::set_var("AI_MEMORY_KEY_DIR", v),
            None => std::env::remove_var("AI_MEMORY_KEY_DIR"),
        }
    }
}

// =====================================================================
// L0.7-3 Tier B chunk-C coverage closure.
//
// Targets nine handler modules (operations + capabilities + smart_load):
// archive, consolidate, forget, namespace, promote, search, replay,
// capabilities, load_family. Each handler is exercised across the six
// playbook categories (happy / input validation / authz / state /
// idempotency / audit-chain side effects) where applicable, plus the
// F14 control-intent matrix for smart_load.
// =====================================================================

// ─── tiny shared helpers ──────────────────────────────────────────────
