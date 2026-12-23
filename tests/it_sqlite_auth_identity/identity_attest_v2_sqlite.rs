// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::identity::attest_v2` (#10749 Phase 3c security test-ref
//! reduction): SQLite-backed `stamp_v2_sync` and `kind_provenance` round-trip
//! tests.

use ai_memory::identity::attest::now_attestable_rfc3339;
use ai_memory::identity::attest_v2::test_support::{content_multihash_for_test, screened_for_test};
use ai_memory::identity::attest_v2::{WRITE_V2_PARAM, parse_presented};
use ai_memory::identity::cbor_array::{
    HashCodec, SUITE_ED25519_SHA256, SignableWriteV2, canonical_cbor_write_v2,
};
use ai_memory::identity::keypair;
use ai_memory::identity::subkey_cert::{SubkeyCert, sign_subkey_cert};
use ai_memory::models::{KindProvenance, Memory, MemoryKind};
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const AGENT: &str = "ai:example-agent@host.example";
const TEST_NS: &str = "global";
const TITLE: &str = "t";
const KIND: &str = "instruction";
const CREATED: &str = "2026-07-11T00:00:00Z";
const CONTENT: &str = "hello world";

fn sub_key() -> SigningKey {
    SigningKey::from_bytes(&[0x22; 32])
}

/// Build a valid `write_v2` presentation JSON `Value` (the object the
/// presentation channel carries) for a registered agent whose bound
/// principal-root is `root_kp`.
fn valid_write_v2_json(root_kp: &keypair::AgentKeypair) -> serde_json::Value {
    let root = root_kp.private.as_ref().expect("root has private key");
    let sub = sub_key();
    let instance_key_id = sub.verifying_key().to_bytes().to_vec();
    let model_version_ref = vec![0xab; 32];
    // Wide window so the real-clock validity check passes on any run date.
    let not_before = "2020-01-01T00:00:00Z";
    let not_after = "2030-01-01T00:00:00Z";
    let cert = SubkeyCert {
        principal: AGENT,
        instance_key_id: &instance_key_id,
        model_version_ref: &model_version_ref,
        not_before,
        not_after,
    };
    let cert_sig = sign_subkey_cert(root, &cert);
    let digest = content_multihash_for_test(HashCodec::Sha2_256, CONTENT);
    let screened_title = screened_for_test(TITLE);
    // The wired `stamp_v2_sync` freshness-checks `created_at` against the
    // real clock, so sign over `now` (not a fixed fixture instant).
    // #3422 — and over the CANONICAL storage-stable rendering, the only one
    // `adopt_created_at` will adopt (chrono's bare `to_rfc3339()` renders
    // nanoseconds, which no postgres `TIMESTAMPTZ` round-trip preserves).
    let fresh = now_attestable_rfc3339();
    let write = SignableWriteV2 {
        agent_id: AGENT,
        namespace: TEST_NS,
        title: &screened_title,
        kind: KIND,
        created_at: &fresh,
        content_digest: digest,
        instance_key_id: &instance_key_id,
        model_version_ref: &model_version_ref,
        session_id: None,
        suite_tag: SUITE_ED25519_SHA256,
    };
    let write_sig = sub.sign(&canonical_cbor_write_v2(&write)).to_bytes();
    serde_json::json!({
        "cert": {
            "principal": AGENT,
            "instance_key_id": B64.encode(&instance_key_id),
            "model_version_ref": B64.encode(&model_version_ref),
            "not_before": not_before,
            "not_after": not_after,
        },
        "cert_signature": B64.encode(cert_sig),
        "write_signature": B64.encode(write_sig),
        "suite_tag": SUITE_ED25519_SHA256,
        "content_codec": "sha2-256",
        "created_at": fresh,
    })
}

fn mem_fixture() -> Memory {
    Memory {
        namespace: TEST_NS.to_string(),
        title: TITLE.to_string(),
        content: CONTENT.to_string(),
        created_at: CREATED.to_string(),
        updated_at: CREATED.to_string(),
        memory_kind: MemoryKind::Instruction,
        metadata: serde_json::json!({ "agent_id": AGENT }),
        ..Memory::default()
    }
}

/// Register `AGENT` and bind its generated root pubkey; return the root
/// keypair so a test can mint certs under it.
fn registered_agent(conn: &rusqlite::Connection) -> keypair::AgentKeypair {
    ai_memory::db::register_agent(conn, AGENT, "ai:generic", &[]).expect("register");
    let root_kp = keypair::generate(AGENT).expect("gen root");
    ai_memory::db::bind_agent_pubkey_with_keypair(conn, AGENT, &root_kp).expect("bind");
    root_kp
}

#[test]
fn wired_valid_v2_stamps_agent_attested_and_persists_cert() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    let root_kp = registered_agent(&conn);
    let params = serde_json::json!({ WRITE_V2_PARAM: valid_write_v2_json(&root_kp) });
    let presented = parse_presented(&params).unwrap().expect("present");

    let mut mem = mem_fixture();
    ai_memory::storage::attest_v2_write::stamp_v2_sync(&conn, &mut mem, AGENT, &presented)
        .expect("valid v2 must attest");
    assert_eq!(
        mem.metadata.get("attest_level").and_then(|v| v.as_str()),
        Some("agent_attested")
    );
    // Cert was TOFU-persisted (idempotent — one row).
    let certs = ai_memory::db::list_subkey_certs(&conn, Some(AGENT)).unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].principal, AGENT);
}

#[test]
fn wired_forged_write_sig_is_rejected_and_not_persisted() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    let root_kp = registered_agent(&conn);
    let mut json = valid_write_v2_json(&root_kp);
    // Corrupt the write signature (still valid base64, wrong bytes).
    let mut sig = B64
        .decode(json["write_signature"].as_str().unwrap())
        .unwrap();
    sig[0] ^= 0x01;
    json["write_signature"] = serde_json::Value::String(B64.encode(&sig));
    let params = serde_json::json!({ WRITE_V2_PARAM: json });
    let presented = parse_presented(&params).unwrap().expect("present");

    let mut mem = mem_fixture();
    assert!(
        ai_memory::storage::attest_v2_write::stamp_v2_sync(&conn, &mut mem, AGENT, &presented)
            .is_err()
    );
    assert!(mem.metadata.get("attest_level").is_none());
    // A rejected presentation must NOT persist a cert.
    assert!(
        ai_memory::db::list_subkey_certs(&conn, Some(AGENT))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn wired_no_bound_root_key_is_rejected() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    // Register but do NOT bind a root key.
    ai_memory::db::register_agent(&conn, AGENT, "ai:generic", &[]).unwrap();
    let root_kp = keypair::generate(AGENT).unwrap();
    let params = serde_json::json!({ WRITE_V2_PARAM: valid_write_v2_json(&root_kp) });
    let presented = parse_presented(&params).unwrap().expect("present");
    let mut mem = mem_fixture();
    let err =
        ai_memory::storage::attest_v2_write::stamp_v2_sync(&conn, &mut mem, AGENT, &presented)
            .unwrap_err();
    assert!(
        err.to_string().contains("no bound principal-root key"),
        "got: {err}"
    );
}

// -- kind_provenance column denormalisation (#1945) ------------------

fn kind_provenance_col(conn: &rusqlite::Connection, id: &str) -> Option<String> {
    conn.query_row(
        "SELECT kind_provenance FROM memories WHERE id = ?1",
        [id],
        |r| r.get::<_, Option<String>>(0),
    )
    .unwrap()
}

#[test]
fn kind_provenance_stamped_metadata_denormalises_to_column() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    let mut mem = mem_fixture();
    mem.id = uuid::Uuid::new_v4().to_string();
    KindProvenance::Declared.stamp(&mut mem.metadata);
    let id = ai_memory::db::insert(&conn, &mem).unwrap();
    assert_eq!(kind_provenance_col(&conn, &id).as_deref(), Some("declared"));
}

#[test]
fn kind_provenance_unstamped_write_leaves_column_null() {
    // v1 regression pin: a write with no provenance carrier leaves the
    // v79 column NULL (legacy-legal), byte-for-byte the prior behaviour.
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).unwrap();
    let mut mem = mem_fixture();
    mem.id = uuid::Uuid::new_v4().to_string();
    mem.title = "untyped".to_string();
    let id = ai_memory::db::insert(&conn, &mem).unwrap();
    assert_eq!(kind_provenance_col(&conn, &id), None);
}
