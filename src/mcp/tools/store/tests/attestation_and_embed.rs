// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Attestation (#626/#3496), single-embed (#1579), and quarantined-slot (#3695) tests.

#![cfg(test)]
#![allow(clippy::too_many_lines)]

use super::*;

fn valid_write_v2_for(
    agent_id: &str,
    namespace: &str,
    title: &str,
    content: &str,
    kind: &str,
    root: &crate::identity::keypair::AgentKeypair,
) -> Value {
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    use crate::identity::cbor_array::{
        HashCodec, Multihash, SUITE_ED25519_SHA256, SignableWriteV2, canonical_cbor_write_v2,
    };
    use crate::identity::subkey_cert::{SubkeyCert, sign_subkey_cert};

    let sub = SigningKey::from_bytes(&[0x34; 32]);
    let instance_key_id = sub.verifying_key().to_bytes().to_vec();
    let model_version_ref = vec![0x56; 32];
    let not_before = "2020-01-01T00:00:00Z";
    let not_after = "2099-01-01T00:00:00Z";
    let cert = SubkeyCert {
        principal: agent_id,
        instance_key_id: &instance_key_id,
        model_version_ref: &model_version_ref,
        not_before,
        not_after,
    };
    let root_signing = root.private.as_ref().expect("generated root can sign");
    let cert_signature = sign_subkey_cert(root_signing, &cert);
    let digest: [u8; 32] = Sha256::digest(content.as_bytes()).into();
    let created_at = crate::identity::attest::now_attestable_rfc3339();
    let write = SignableWriteV2 {
        agent_id,
        namespace,
        title,
        kind,
        created_at: &created_at,
        content_digest: Multihash::new(HashCodec::Sha2_256, digest),
        instance_key_id: &instance_key_id,
        model_version_ref: &model_version_ref,
        session_id: None,
        suite_tag: SUITE_ED25519_SHA256,
    };
    let write_signature = sub.sign(&canonical_cbor_write_v2(&write)).to_bytes();
    let b64 = base64::engine::general_purpose::STANDARD;
    json!({
        "cert": {
            "principal": agent_id,
            "instance_key_id": b64.encode(&instance_key_id),
            "model_version_ref": b64.encode(&model_version_ref),
            "not_before": not_before,
            "not_after": not_after,
        },
        "cert_signature": b64.encode(cert_signature),
        "write_signature": b64.encode(write_signature),
        "suite_tag": SUITE_ED25519_SHA256,
        "content_codec": "sha2-256",
        "created_at": created_at,
    })
}

// ----------------------------------------------------------------------
// #626 Layer-3 (C7) — agent-attestation gate on the MCP store path.
//
// These exercise the signature/created_at wire fields added to the
// `memory_store` request. None set the process-global
// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` env var — the strict-require
// rejection path is covered in the dedicated, env-serialised integration
// binary (`tests/agent_attestation_integrity.rs`) so the parallel lib-test
// binary never observes a leaked require flag.
// ----------------------------------------------------------------------

/// Build the standard-base64 Ed25519 signature over the SAME
/// `SignableWrite` envelope the handler re-derives, for the canonical
/// happy-path inputs (`namespace=test-ns`, kind=observation).
fn sign_store_envelope(
    kp: &crate::identity::keypair::AgentKeypair,
    agent_id: &str,
    title: &str,
    content: &str,
    created_at: &str,
) -> String {
    use base64::Engine as _;
    let content_hash = crate::identity::attest::content_sha256(content);
    let write = crate::identity::sign::SignableWrite {
        agent_id,
        namespace: "test-ns",
        title,
        kind: crate::models::MemoryKind::Observation.as_str(),
        created_at,
        content_sha256: &content_hash,
    };
    let sig = crate::identity::sign::sign_write(kp, &write).expect("sign");
    base64::engine::general_purpose::STANDARD.encode(sig)
}

#[test]
fn mcp_store_signed_with_bound_key_stamps_agent_attested() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let kp = crate::identity::keypair::generate("ai:alice").expect("keypair");
    db::register_agent(&conn, "ai:alice", "nhi", &[]).expect("register");
    db::bind_agent_pubkey_with_keypair(&conn, "ai:alice", &kp).expect("bind");

    let title = "signed-mem";
    let content = "This is the body of signed-mem, long enough to be meaningful prose.";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated).
    let created_at = crate::identity::attest::now_attestable_rfc3339();
    let sig_b64 = sign_store_envelope(&kp, "ai:alice", title, content, &created_at);

    let params = json!({
        "title": title,
        "content": content,
        "namespace": "test-ns",
        "agent_id": "ai:alice",
        "signature": sig_b64,
        "created_at": created_at,
    });
    let ttl = ResolvedTtl::default();
    let resp = handle_store(
        &conn,
        &db_path(),
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("signed store ok");
    let id = resp["id"].as_str().expect("id");

    let stored = db::get(&conn, id).expect("get").expect("row");
    assert_eq!(
        stored.metadata["attest_level"].as_str(),
        Some("agent_attested"),
        "a valid signature against the bound key must stamp agent_attested"
    );
    assert_eq!(
        stored.created_at, created_at,
        "the server must adopt the caller-signed created_at verbatim"
    );

    let replay_err = handle_store(
        &conn,
        &db_path(),
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect_err("the identical signed envelope must be admitted only once");
    assert_eq!(
        replay_err,
        crate::identity::attest::ATTESTED_WRITE_REPLAY_REFUSAL,
        "a replay must fail with the stable refusal instead of reaching an overwrite path"
    );
    assert!(
        db::get(&conn, id).expect("get after replay").is_some(),
        "replay refusal must preserve the first admitted row"
    );
}

#[test]
fn mcp_store_signed_ledger_fault_refuses_before_persist_3496() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let kp = crate::identity::keypair::generate("ai:ledger-fault").expect("keypair");
    db::register_agent(&conn, "ai:ledger-fault", "nhi", &[]).expect("register");
    db::bind_agent_pubkey_with_keypair(&conn, "ai:ledger-fault", &kp).expect("bind");
    conn.execute("DROP TABLE attested_write_ledger", [])
        .expect("remove replay ledger to inject a storage fault");

    let title = "signed-ledger-fault";
    let content =
        "A valid signed MCP write must fail closed when its replay ledger is unavailable.";
    let created_at = crate::identity::attest::now_attestable_rfc3339();
    let sig_b64 = sign_store_envelope(&kp, "ai:ledger-fault", title, content, &created_at);
    let params = json!({
        "title": title,
        "content": content,
        "namespace": "test-ns",
        "agent_id": "ai:ledger-fault",
        "signature": sig_b64,
        "created_at": created_at,
    });

    let err = handle_store(
        &conn,
        &db_path(),
        &params,
        None,
        None,
        None,
        &ResolvedTtl::default(),
        false,
        None,
        None,
        None,
    )
    .expect_err("a replay-ledger fault must refuse the signed write");
    assert!(
        err.contains("attested-write replay ledger"),
        "the refusal should identify the failed security ledger: {err}"
    );
    assert!(
        db::find_by_title_namespace(&conn, title, "test-ns", None)
            .expect("lookup after ledger fault")
            .is_none(),
        "ledger failure must happen before memory persistence"
    );
}

#[test]
fn mcp_store_forged_signature_is_rejected() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let bound = crate::identity::keypair::generate("ai:alice").expect("kp1");
    let attacker = crate::identity::keypair::generate("ai:alice").expect("kp2");
    db::register_agent(&conn, "ai:alice", "nhi", &[]).expect("register");
    // Bind the legitimate key; sign with a DIFFERENT key → forgery.
    db::bind_agent_pubkey_with_keypair(&conn, "ai:alice", &bound).expect("bind");

    let title = "forged-mem";
    let content = "This is the body of forged-mem, long enough to be meaningful prose.";
    // #3422 — the attestation funnel accepts ONLY the canonical
    // storage-stable rendering (UTC, `+00:00`, microsecond-truncated).
    let created_at = crate::identity::attest::now_attestable_rfc3339();
    let sig_b64 = sign_store_envelope(&attacker, "ai:alice", title, content, &created_at);

    let params = json!({
        "title": title,
        "content": content,
        "namespace": "test-ns",
        "agent_id": "ai:alice",
        "signature": sig_b64,
        "created_at": created_at,
    });
    let ttl = ResolvedTtl::default();
    let err = handle_store(
        &conn,
        &db_path(),
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect_err("forged signature must be rejected");
    assert!(
        err.contains("attestation") || err.contains("verify"),
        "forged-signature rejection should mention attestation/verification, got: {err}"
    );
    // Hard-reject: nothing persisted.
    assert!(
        db::find_by_title_namespace(&conn, title, "test-ns", None)
            .expect("lookup")
            .is_none(),
        "a forged write must not persist"
    );
}

#[test]
fn mcp_store_signature_without_created_at_errors() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    use base64::Engine as _;
    let conn = fresh_conn();
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    let params = json!({
        "title": "no-ts",
        "content": "This is the body of no-ts, long enough to be meaningful prose.",
        "namespace": "test-ns",
        "agent_id": "ai:alice",
        "signature": sig_b64,
    });
    let ttl = ResolvedTtl::default();
    let err = handle_store(
        &conn,
        &db_path(),
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect_err("signature without created_at must error");
    assert!(
        err.contains("created_at"),
        "missing-created_at error should name the field, got: {err}"
    );
}

#[test]
fn mcp_store_stale_created_at_is_rejected() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    use base64::Engine as _;
    let conn = fresh_conn();
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
    // Far outside the ±300s freshness window.
    let stale = (chrono::Utc::now() - chrono::Duration::seconds(86_400)).to_rfc3339();
    let params = json!({
        "title": "stale",
        "content": "This is the body of stale, long enough to be meaningful prose.",
        "namespace": "test-ns",
        "agent_id": "ai:alice",
        "signature": sig_b64,
        "created_at": stale,
    });
    let ttl = ResolvedTtl::default();
    let err = handle_store(
        &conn,
        &db_path(),
        &params,
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect_err("stale created_at must be rejected");
    assert!(
        err.contains("freshness window"),
        "stale-timestamp rejection should mention the freshness window, got: {err}"
    );
}

// ---------------------------------------------------------------------------
// #1579 A1 — single-embed-per-store contract.
//
// Pre-#1579 every `memory_store` at semantic tier embedded the
// identical `embedding_document(title, content)` text TWICE: once for
// the proactive conflict check (#519) and once for the post-insert
// source embed. At semantic/smart tiers the embed dominates per-store
// latency (~150-400 ms inline MiniLM; one remote round-trip on Ollama
// backends), so the duplicate call ~doubled store latency. These tests
// pin the call count mechanically with a counting `Embed` fake.
// ---------------------------------------------------------------------------

/// Counting wrapper around [`MockEmbedder`] — every `embed` /
/// `embed_batch` text is tallied so tests can assert exact call
/// counts on the store path.
struct CountingEmbedder {
    inner: MockEmbedder,
    calls: std::sync::atomic::AtomicUsize,
}

impl CountingEmbedder {
    fn new() -> Self {
        Self {
            inner: MockEmbedder::new_local().expect("mock"),
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Embed for CountingEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Embed::embed(&self.inner, text)
    }
    fn embed_batch(&self, texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
        self.calls
            .fetch_add(texts.len(), std::sync::atomic::Ordering::SeqCst);
        Embed::embed_batch(&self.inner, texts)
    }
}

#[test]
fn a1_1579_store_embeds_document_exactly_once() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    // Default path: conflict check runs (force absent), source embed
    // reuses the conflict-check vector ⇒ exactly ONE embed call.
    let conn = fresh_conn();
    let ttl = ResolvedTtl::default();
    let counting = CountingEmbedder::new();
    let idx = VectorIndex::empty();
    let resp = handle_store(
        &conn,
        &db_path(),
        &base_params("a1-single-embed"),
        Some(&counting as &dyn Embed),
        None,
        Some(&idx),
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("store ok");
    let id = resp["id"].as_str().expect("id");
    assert_eq!(
        counting.count(),
        1,
        "#1579 A1: memory_store must embed the document text exactly once \
         (conflict check + source embed share one vector)"
    );
    // The shared vector must still land in the embeddings column +
    // the HNSW index (the reuse path is not allowed to drop either
    // persistence side-effect).
    let emb = db::get_embedding(&conn, id).expect("ok").expect("some");
    assert_eq!(emb.len(), 384);
    assert_eq!(idx.len(), 1, "HNSW insert still happens on the reuse path");
}

#[test]
fn a1_1579_force_store_embeds_exactly_once() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    // force=true skips the conflict check entirely; the source embed
    // is then the only embed call — still exactly one.
    let conn = fresh_conn();
    let ttl = ResolvedTtl::default();
    let counting = CountingEmbedder::new();
    let mut params = base_params("a1-force-embed");
    params["force"] = json!(true);
    let resp = handle_store(
        &conn,
        &db_path(),
        &params,
        Some(&counting as &dyn Embed),
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect("store ok");
    assert!(resp["id"].is_string());
    assert_eq!(
        counting.count(),
        1,
        "#1579 A1: force=true path must embed exactly once (source embed only)"
    );
}

#[test]
fn store_valid_write_v2_is_admitted_and_stamped_3496() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    const AGENT_ID: &str = "ai:alice";
    const NAMESPACE: &str = "test-ns";
    const TITLE: &str = "valid-v2-3496";
    const KIND: &str = "instruction";

    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let content = format!("This is the body of {TITLE}, long enough to be meaningful prose.");
    let mut request = base_params(TITLE);
    request["kind"] = json!(KIND);
    crate::db::register_agent(&conn, AGENT_ID, "ai:generic", &[]).expect("register agent");
    let root = crate::identity::keypair::generate(AGENT_ID).expect("generate root");
    crate::db::bind_agent_pubkey_with_keypair(&conn, AGENT_ID, &root).expect("bind root");
    request["write_v2"] = valid_write_v2_for(AGENT_ID, NAMESPACE, TITLE, &content, KIND, &root);

    let response = handle_store(
        &conn, &db_path, &request, None, None, None, &ttl, false, None, None, None,
    )
    .expect("a valid certified-subkey write must be admitted");
    let stored = db::get(&conn, response["id"].as_str().unwrap())
        .expect("read")
        .expect("stored row");
    assert_eq!(stored.metadata["attest_level"], "agent_attested");
    assert_eq!(
        crate::db::list_subkey_certs(&conn, Some("ai:alice"))
            .expect("list certs")
            .len(),
        1
    );
}

#[test]
fn store_insert_and_refund_failures_remain_observable_without_persisting_3496() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    conn.execute_batch(
        "CREATE TRIGGER fail_memory_insert_3496
           BEFORE INSERT ON memories
           BEGIN SELECT RAISE(ABORT, 'forced memory insert failure 3496'); END;
         CREATE TRIGGER fail_quota_refund_3496
           BEFORE UPDATE OF current_memories_today, current_storage_bytes ON agent_quotas
           WHEN NEW.current_memories_today < OLD.current_memories_today
           BEGIN SELECT RAISE(ABORT, 'forced quota refund failure 3496'); END;",
    )
    .expect("install test-local failure triggers");
    let db_path = db_path();
    let ttl = ResolvedTtl::default();

    let err = handle_store(
        &conn,
        &db_path,
        &base_params("insert-refund-fault-3496"),
        None,
        None,
        None,
        &ttl,
        false,
        None,
        None,
        None,
    )
    .expect_err("the forced insert fault must remain observable");
    // #3713 — "observable" means the WRITE FAILS and the quota is refunded
    // (asserted below); the trigger's text is driver text and stays on the
    // operator log, the caller sees the storage class.
    assert_eq!(err, crate::mcp::error_text::DB_ERROR_TEXT, "got: {err}");
    let charged: (i64, i64) = conn
        .query_row(
            "SELECT current_memories_today, current_storage_bytes
               FROM agent_quotas WHERE agent_id = 'ai:alice' AND namespace = 'test-ns'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("the initial quota charge was admitted");
    assert_eq!(
        charged.0, 1,
        "the decrement-only refund trigger must have fired"
    );
    assert!(
        charged.1 > 0,
        "the failed refund must leave the admitted byte charge visible"
    );
    let memories: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        memories, 0,
        "an insert fault must never leave a memory behind"
    );
}

/// #3496 → Consolidation Unit 1 (#3695): the CONTRACT this cell pins
/// CHANGED, deliberately, and the old one is recorded here so the change is
/// not silent.
///
/// The #3496 coverage cell drove the request-echo fallback at
/// `handle_store_inner` (the `db::get` after the write returns nothing → the
/// response is built from the request) by QUARANTINING the `(title,
/// namespace)` slot and storing into it with `on_conflict=merge`: the merge
/// landed INSIDE the quarantined row, the row stayed hidden, the caller got
/// a successful envelope for text nothing could ever read. That vehicle IS
/// the #3695 defect ("a new store matching a QUARANTINED row's (title,
/// namespace) is written into the hidden row"). Since Unit 1 the store is
/// refused AT ADMISSION (`visibility::title_slot_admission` →
/// `Refused`), typed and naming NO row; nothing is written; the quota charge
/// is refunded. For a caller that means: where `memory_store` used to answer
/// `{"id": <hidden row>, "duplicate": true, "action": "updated existing
/// memory"}` for a title held by a quarantined row, it now answers
/// `CONFLICT: … (existing id: )` — a contract change, chosen (Conductor
/// ruling on #3696: integrity over a one-bit existence leak) over writing a
/// caller's text into a row it cannot read.
///
/// The echo fallback itself is NOT dead: it still covers a row that becomes
/// unreadable AFTER the commit — the synchronous atomise pass archiving it,
/// a concurrent forget / gc / quarantine between the write and the echo
/// read — which no in-process test can interpose on this path.
#[test]
fn store_onto_a_quarantined_slot_is_refused_unnamed_not_merged_3496_3695() {
    let _agent_id = crate::identity::test_agent_id::AgentIdOverride::unset();
    let conn = fresh_conn();
    let db_path = db_path();
    let ttl = ResolvedTtl::default();
    let mut params = base_params("quarantined-echo-3496");
    params["on_conflict"] = json!("merge");
    let seeded = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect("seed write");
    let id = seeded["id"].as_str().unwrap().to_string();
    conn.execute(
        "UPDATE memories SET lifecycle_state = ?1 WHERE id = ?2",
        rusqlite::params![crate::models::LifecycleState::Quarantined.as_str(), id],
    )
    .expect("quarantine the dedup slot");
    assert!(db::get(&conn, &id).expect("read").is_none());
    let before: (String, i64) = conn
        .query_row(
            "SELECT content, version FROM memories WHERE id = ?1",
            rusqlite::params![&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("row");

    params["content"] = json!("A second write into the slot hidden by quarantine.");
    let err = handle_store(
        &conn, &db_path, &params, None, None, None, &ttl, false, None, None, None,
    )
    .expect_err("#3695: a store onto a quarantined slot is refused, never merged into it");
    assert!(
        err.starts_with("CONFLICT:") && err.contains("quarantined-echo-3496"),
        "the typed conflict message: {err}"
    );
    assert!(
        err.contains("(existing id: )") && err.contains("not readable by this caller"),
        "the hidden row is never named (empty existing id) and the merge hint is not offered: {err}"
    );
    let after: (String, i64, String) = conn
        .query_row(
            "SELECT content, version, lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("row");
    assert_eq!(
        (after.0, after.1),
        before,
        "the quarantined row is byte-identical"
    );
    assert_eq!(after.2, "quarantined");
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        rows, 1,
        "nothing landed beside it either (the row still holds the slot)"
    );
    // the refused write's quota charge was refunded (the seed alone stands)
    let charged: i64 = conn
        .query_row(
            "SELECT current_memories_today FROM agent_quotas WHERE agent_id = 'ai:alice' AND namespace = 'test-ns'",
            [],
            |r| r.get(0),
        )
        .expect("quota row");
    assert_eq!(
        charged, 1,
        "a fail-closed conflict never landed a row, so its charge is refunded"
    );
}
