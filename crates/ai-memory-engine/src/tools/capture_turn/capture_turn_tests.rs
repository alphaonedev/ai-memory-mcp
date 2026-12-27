// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Handler, idempotency, Ed25519 host-signature, and #3393 identity unit tests
//! for `memory_capture_turn`.
//!
//! Extracted from `src/mcp/tools/capture_turn.rs`. `AllowlistGuard`,
//! `allowlist_lock`, `fresh_conn`, and
//! `capture_turn_invalid_raw_caller_is_refused_not_stamped_3393` remain in the
//! root module so the existing `static LOCK`, env-mutation, and reader-census
//! pins stay intact.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;

use super::handler_tests::{AllowlistGuard, allowlist_lock, fresh_conn};
use super::*;

/// Test helper — calls the handler with no MCP-handshake caller
/// (`None`). The agent_id agreement check at #1413 is a no-op
/// when the request body carries no `metadata.agent_id`, so
/// every legacy test continues to pass under the new signature.
fn call_handler(conn: &rusqlite::Connection, params: &Value) -> Result<Value, String> {
    handle_capture_turn(conn, params, None)
}

#[test]
fn handler_accepts_minimal_request() {
    let conn = fresh_conn();
    let resp = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-a",
            "host_turn_index": 0,
            "role": "user",
            "content": "hello"
        }),
    )
    .expect("ok");
    assert_eq!(resp["dedup_hit"].as_bool(), Some(false));
    assert_eq!(resp["layer"].as_str(), Some("L4"));
    assert!(resp["memory_id"].as_str().is_some());
}

#[test]
fn handler_rejects_missing_required_fields() {
    let conn = fresh_conn();
    let resp = call_handler(&conn, &json!({ "host_session_id": "x" }));
    let err = resp.expect_err("missing required fields must error");
    assert!(
        err.starts_with("INVALID_INPUT"),
        "error must use INVALID_INPUT prefix, got: {err}"
    );
}

#[test]
fn handler_tolerates_unknown_fields_at_runtime() {
    // #1052 wire-truthful contract: the schema does not advertise
    // `additionalProperties: false`, so the runtime must tolerate
    // (and ignore) unknown extra fields rather than reject the turn.
    // Wider host compat — a host with a newer field set must not
    // have its turns dropped wholesale.
    let conn = fresh_conn();
    let resp = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-a",
            "host_turn_index": 0,
            "role": "user",
            "content": "hello",
            "an_unknown_extra_field": "tolerated and ignored"
        }),
    )
    .expect("unknown extra fields are tolerated at runtime (post-#1052 wire-truthful contract)");
    assert_eq!(resp["layer"].as_str(), Some("L4"));
    assert_eq!(resp["dedup_hit"].as_bool(), Some(false));
}

#[test]
fn handler_rejects_missing_required_field() {
    // Permissive on UNKNOWN fields, but REQUIRED fields are still
    // enforced by serde (no `#[serde(default)]`). A turn missing
    // `content` must error rather than silently store an empty turn.
    let conn = fresh_conn();
    let err = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-a",
            "host_turn_index": 0,
            "role": "user"
        }),
    )
    .expect_err("missing required `content` must error");
    assert!(err.starts_with("INVALID_INPUT"), "got: {err}");
}

#[test]
fn handler_accepts_full_request_with_tool_calls() {
    let conn = fresh_conn();
    let resp = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-a",
            "host_turn_index": 5,
            "role": "assistant",
            "content": "running command",
            "host_kind": "claude-code",
            "host_version": "1.0.0",
            "tool_calls": [
                {"tool": "Bash", "brief": "list files"}
            ],
            "timestamp_iso": "2026-05-28T12:00:00Z",
            "namespace": "test"
        }),
    )
    .expect("ok");
    // Post-storage-tx: memory_id is a UUID. dedup_hit=false on
    // the first call. layer=L4 always.
    assert_eq!(resp["dedup_hit"].as_bool(), Some(false));
    assert_eq!(resp["layer"].as_str(), Some("L4"));
    let memory_id = resp["memory_id"].as_str().expect("memory_id is a string");
    assert!(!memory_id.is_empty(), "memory_id must be non-empty");
    let stored = crate::db::get(&conn, memory_id)
        .expect("get stored memory")
        .expect("memory must exist");
    assert_eq!(
        stored.metadata["tool_calls"],
        json!([{"tool": "Bash", "brief": "list files"}]),
        "#10787: tool_calls must be persisted verbatim under metadata.tool_calls"
    );
}

#[test]
fn handler_persists_tool_calls_roundtrip_10787() {
    let conn = fresh_conn();
    let calls = json!([
        {"tool": "Read", "brief": "src/lib.rs"},
        {"tool": "Bash", "brief": "cargo test"}
    ]);
    let resp = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-10787",
            "host_turn_index": 1,
            "role": "assistant",
            "content": "inspected and tested",
            "tool_calls": calls,
            "metadata": {"custom_key": "keep-me"}
        }),
    )
    .expect("capture ok");
    let memory_id = resp["memory_id"].as_str().expect("memory_id");
    let stored = crate::db::get(&conn, memory_id)
        .expect("get")
        .expect("stored");
    assert_eq!(stored.metadata["tool_calls"], calls);
    assert_eq!(stored.metadata["custom_key"], json!("keep-me"));
    assert!(stored.metadata["agent_id"].as_str().is_some());

    // Empty / omitted tool_calls does not inject an empty metadata key.
    for (idx, extra) in [json!({}), json!({"tool_calls": []})]
        .into_iter()
        .enumerate()
    {
        let mut params = json!({
            "host_session_id": "session-10787-empty",
            "host_turn_index": idx,
            "role": "user",
            "content": "plain text"
        });
        if let (Some(dst), Some(src)) = (params.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        let r = call_handler(&conn, &params).expect("empty tool_calls ok");
        let id = r["memory_id"].as_str().expect("memory_id");
        let m = crate::db::get(&conn, id).expect("get").expect("stored");
        assert!(
            m.metadata.get("tool_calls").is_none(),
            "empty/omitted tool_calls must not inject metadata.tool_calls; got {}",
            m.metadata
        );
    }
}

#[test]
fn handler_idempotent_on_same_session_turn() {
    // Per RFC-0001 §"Idempotency contract": two calls with the
    // same (host_session_id, host_turn_index) produce exactly
    // one memory. The second call returns dedup_hit:true and
    // the existing memory_id.
    let conn = fresh_conn();
    let first = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-idem",
            "host_turn_index": 0,
            "role": "user",
            "content": "operator directive"
        }),
    )
    .expect("first call ok");
    assert_eq!(first["dedup_hit"].as_bool(), Some(false));
    let first_id = first["memory_id"].as_str().unwrap().to_string();

    let second = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-idem",
            "host_turn_index": 0,
            "role": "user",
            "content": "operator directive"
        }),
    )
    .expect("second call ok");
    assert_eq!(
        second["dedup_hit"].as_bool(),
        Some(true),
        "second call must dedup-hit"
    );
    assert_eq!(
        second["memory_id"].as_str().unwrap(),
        first_id,
        "second call returns the first call's memory_id"
    );
}

#[test]
fn handler_distinct_session_turn_creates_separate_memories() {
    let conn = fresh_conn();
    let a = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-a",
            "host_turn_index": 0,
            "role": "user",
            "content": "a"
        }),
    )
    .expect("a ok");
    let b = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-b",
            "host_turn_index": 0,
            "role": "user",
            "content": "b"
        }),
    )
    .expect("b ok");
    let c = call_handler(
        &conn,
        &json!({
            "host_session_id": "session-a",
            "host_turn_index": 1,
            "role": "user",
            "content": "c"
        }),
    )
    .expect("c ok");

    assert_eq!(a["dedup_hit"].as_bool(), Some(false));
    assert_eq!(b["dedup_hit"].as_bool(), Some(false));
    assert_eq!(c["dedup_hit"].as_bool(), Some(false));

    let a_id = a["memory_id"].as_str().unwrap();
    let b_id = b["memory_id"].as_str().unwrap();
    let c_id = c["memory_id"].as_str().unwrap();
    assert_ne!(a_id, b_id, "distinct sessions produce distinct memories");
    assert_ne!(a_id, c_id, "distinct turns produce distinct memories");
    assert_ne!(b_id, c_id);
}

// ------------------------------------------------------------------
// #1414 host-signature verification coverage (2026-06-11). Drives the
// `verify_host_signature` + `is_host_pubkey_enrolled` signed-path
// arms via the pure `prepare_capture_turn` so no governance gate /
// connection is needed.
// ------------------------------------------------------------------

/// Deserialize a request from a JSON object — the same path the
/// production handler uses (`serde_json::from_value`). Lets the
/// signed-path tests build requests without a `Default` impl.
fn req_from(v: Value) -> MemoryCaptureTurnRequest {
    serde_json::from_value(v).expect("valid request shape")
}

/// Build a deterministic signing key + the canonical-bytes signature
/// for a `(session, turn, role, content)` tuple, mirroring the
/// substrate's canonical encoding, and return the request JSON +
/// the b64 pubkey for allowlist enrollment.
fn signed_req_json(
    session: &str,
    turn: i64,
    role: &str,
    content: &str,
    key: &ed25519_dalek::SigningKey,
) -> (Value, String) {
    use ed25519_dalek::Signer;
    let canonical = format!("{session}\0{turn}\0{role}\0{content}");
    let sig = key.sign(canonical.as_bytes());
    let pubkey_b64 = B64_STD.encode(key.verifying_key().to_bytes());
    let sig_b64 = B64_STD.encode(sig.to_bytes());
    let v = json!({
        "host_session_id": session,
        "host_turn_index": turn,
        "role": role,
        "content": content,
        "host_signature_b64": sig_b64,
        "host_pubkey_b64": pubkey_b64,
    });
    (v, pubkey_b64)
}

fn test_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

#[test]
fn signed_path_enrolled_pubkey_verifies_signed_by_peer() {
    let _g = allowlist_lock();
    let key = test_key();
    let (v, pubkey_b64) = signed_req_json("sess-sig", 0, "user", "signed content", &key);
    let _env = AllowlistGuard::set(Some(&pubkey_b64));
    let write = prepare_capture_turn(&req_from(v), "ai:caller").expect("verify ok");
    assert_eq!(
        write.signed_event.attest_level,
        crate::models::AttestLevel::SignedByPeer.as_str()
    );
    assert!(write.signed_event.signature.is_some());
}

#[test]
fn signed_path_unenrolled_pubkey_refused() {
    let _g = allowlist_lock();
    let key = test_key();
    let (v, _pubkey) = signed_req_json("sess-sig", 0, "user", "signed content", &key);
    // Allowlist empty → not enrolled.
    let _env = AllowlistGuard::set(Some(""));
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("must refuse");
    assert!(err.starts_with("HOST_PUBKEY_NOT_ENROLLED"), "got: {err}");
}

#[test]
fn signed_path_unset_allowlist_refuses_every_signed_call() {
    let _g = allowlist_lock();
    let key = test_key();
    let (v, _pubkey) = signed_req_json("sess-sig", 0, "user", "c", &key);
    let _env = AllowlistGuard::set(None);
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("must refuse");
    assert!(err.starts_with("HOST_PUBKEY_NOT_ENROLLED"), "got: {err}");
}

#[test]
fn signed_path_tampered_signature_fails_verification() {
    let _g = allowlist_lock();
    let key = test_key();
    let (mut v, pubkey_b64) = signed_req_json("sess-sig", 0, "user", "original", &key);
    // Enroll the pubkey, but corrupt the content so the signature no
    // longer matches the canonical bytes → verify_strict fails.
    v["content"] = json!("tampered");
    let _env = AllowlistGuard::set(Some(&pubkey_b64));
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("verify must fail");
    assert!(err.contains("signature_verification_failed"), "got: {err}");
}

#[test]
fn signed_path_paired_fields_mismatch_rejected() {
    // Exactly one of (sig, pubkey) present → paired-fields error.
    let v = json!({
        "host_session_id": "s",
        "host_turn_index": 0,
        "role": "user",
        "content": "c",
        "host_signature_b64": "AA",
    });
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("paired-fields");
    assert!(
        err.contains("must both be present or both absent"),
        "got: {err}"
    );
}

#[test]
fn signed_path_bad_base64_pubkey_rejected() {
    let _g = allowlist_lock();
    let v = json!({
        "host_session_id": "s",
        "host_turn_index": 0,
        "role": "user",
        "content": "c",
        "host_signature_b64": "AA",
        "host_pubkey_b64": "!!!not-base64!!!",
    });
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("bad b64");
    assert!(
        err.contains("host_pubkey_b64 not valid base64"),
        "got: {err}"
    );
}

#[test]
fn signed_path_wrong_length_pubkey_rejected() {
    let _g = allowlist_lock();
    // Valid base64 but decodes to != 32 bytes.
    let short = B64_STD.encode([1u8; 16]);
    let v = json!({
        "host_session_id": "s",
        "host_turn_index": 0,
        "role": "user",
        "content": "c",
        "host_signature_b64": "AA",
        "host_pubkey_b64": short,
    });
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("wrong len");
    assert!(err.contains("must decode to 32 bytes"), "got: {err}");
}

/// #3393 — an absent caller resolves through the canonical ladder (env
/// first), never the pre-#3393 `anonymous:mcp-unknown` sentinel, and
/// the envelope + the stored row + the signed_events row all carry it.
/// FAILS ON HEAD: the row is stamped `anonymous:mcp-unknown`.
#[test]
fn capture_turn_none_caller_resolves_canonically_not_sentinel_3393() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::set("ai:env-owner");
    let conn = fresh_conn();
    let resp = handle_capture_turn(
        &conn,
        &json!({
            "host_session_id": "s3393-none",
            "host_turn_index": 0,
            "role": "user",
            "content": "env identity wins"
        }),
        None,
    )
    .expect("ok");
    assert_eq!(resp["agent_id"].as_str(), Some("ai:env-owner"));
    let id = resp["memory_id"].as_str().expect("memory_id");
    let mem = crate::db::get(&conn, id).expect("get").expect("stored");
    assert_eq!(mem.metadata["agent_id"].as_str(), Some("ai:env-owner"));
    let attributed: String = conn
        .query_row(
            "SELECT agent_id FROM signed_events WHERE event_type = 'memory_capture_turn' \
             ORDER BY rowid DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("signed_events row");
    assert_eq!(attributed, "ai:env-owner");
}

/// #3393 — the MCP entry resolves through the #3549 authority: the
/// configured env identity wins over the handshake name.
#[test]
fn capture_turn_mcp_uses_env_identity_over_client_info_3393() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::set("ai:env-owner");
    let authority =
        crate::identity::authority::Authority::resolve_mcp(Some("claude-code")).expect("authority");
    let conn = fresh_conn();
    let resp = handle_capture_turn_mcp(
        &conn,
        &json!({
            "host_session_id": "s3393-env",
            "host_turn_index": 1,
            "role": "assistant",
            "content": "env over clientInfo"
        }),
        &authority,
    )
    .expect("ok");
    assert_eq!(resp["agent_id"].as_str(), Some("ai:env-owner"));
    let id = resp["memory_id"].as_str().expect("memory_id");
    let mem = crate::db::get(&conn, id).expect("get").expect("stored");
    assert_eq!(mem.metadata["agent_id"].as_str(), Some("ai:env-owner"));
}

/// #3393 — with no configured identity the handshake name is only a
/// VALIDATED, `ai:`-prefixed durable derivation, never the raw string.
#[test]
fn capture_turn_mcp_client_info_fallback_is_prefixed_and_valid_3393() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let authority =
        crate::identity::authority::Authority::resolve_mcp(Some("claude-code")).expect("authority");
    let conn = fresh_conn();
    let resp = handle_capture_turn_mcp(
        &conn,
        &json!({
            "host_session_id": "s3393-fallback",
            "host_turn_index": 2,
            "role": "user",
            "content": "derived identity"
        }),
        &authority,
    )
    .expect("ok");
    let stamped = resp["agent_id"].as_str().expect("agent_id in envelope");
    assert!(stamped.starts_with("ai:claude-code@"), "{stamped}");
    assert_ne!(stamped, "claude-code");
    crate::validate::validate_agent_id(stamped).expect("derived id is valid");
    let id = resp["memory_id"].as_str().expect("memory_id");
    let mem = crate::db::get(&conn, id).expect("get").expect("stored");
    assert_eq!(mem.metadata["agent_id"].as_str(), Some(stamped));
}

/// #3393 — a handshake name the id grammar forbids does not reach the
/// row raw: the canonical derivation sanitises it into a VALID durable
/// id (the contract `identity::resolve_agent_id` already implements).
#[test]
fn capture_turn_mcp_invalid_client_info_is_never_stamped_raw_3393() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let raw = "Claude Code (beta)!";
    let authority =
        crate::identity::authority::Authority::resolve_mcp(Some(raw)).expect("authority");
    let conn = fresh_conn();
    let resp = handle_capture_turn_mcp(
        &conn,
        &json!({
            "host_session_id": "s3393-invalid",
            "host_turn_index": 3,
            "role": "user",
            "content": "sanitised identity"
        }),
        &authority,
    )
    .expect("ok");
    let stamped = resp["agent_id"].as_str().expect("agent_id in envelope");
    assert_ne!(stamped, raw);
    assert!(stamped.starts_with("ai:"), "{stamped}");
    crate::validate::validate_agent_id(stamped).expect("derived id is valid");
}

/// #3393 — the #1413 agreement check compares `metadata.agent_id` with
/// the RESOLVED principal: the raw handshake name no longer agrees with
/// itself. FAILS ON HEAD: raw == raw passed.
#[test]
fn capture_turn_mcp_agreement_check_uses_resolved_id_3393() {
    let _id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let authority =
        crate::identity::authority::Authority::resolve_mcp(Some("claude-code")).expect("authority");
    let conn = fresh_conn();
    let err = handle_capture_turn_mcp(
        &conn,
        &json!({
            "host_session_id": "s3393-agree",
            "host_turn_index": 4,
            "role": "user",
            "content": "raw name claimed",
            "metadata": {"agent_id": "claude-code"}
        }),
        &authority,
    )
    .expect_err("the raw handshake name must not agree with the resolved caller")
    .to_string();
    assert!(err.contains("does not match resolved caller"), "{err}");
    let resp = handle_capture_turn_mcp(
        &conn,
        &json!({
            "host_session_id": "s3393-agree",
            "host_turn_index": 5,
            "role": "user",
            "content": "resolved name claimed",
            "metadata": {"agent_id": authority.principal()}
        }),
        &authority,
    )
    .expect("the resolved principal agrees");
    assert_eq!(resp["agent_id"].as_str(), Some(authority.principal()));
}

#[test]
fn agent_id_mismatch_rejected_in_prepare() {
    // #1413 — metadata.agent_id must equal the resolved caller.
    let v = json!({
        "host_session_id": "s",
        "host_turn_index": 0,
        "role": "user",
        "content": "c",
        "metadata": {"agent_id": "ai:someone-else"},
    });
    let err = prepare_capture_turn(&req_from(v), "ai:caller").expect_err("agent mismatch");
    assert!(err.contains("does not match resolved caller"), "got: {err}");
}
