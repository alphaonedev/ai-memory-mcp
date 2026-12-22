// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use ai_memory_sdk::{
    AgentCard, AgentSigningKey, DOMAIN_SEPARATION_TAG, JwsSignature, SecretBytes, SecretString,
    agent_card_signing_payload, attestation_fields, canonical_cbor_write, canonicalize_created_at,
    content_sha256, jcs_canonicalize, parse_json_no_duplicate_keys, rfc3339_now,
    sign_agent_card_detached, verify_agent_card_bytes, verify_agent_card_signatures,
    verify_signature,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct GoldenVector {
    domain_separation_tag: String,
    agent_id: String,
    namespace: String,
    title: String,
    kind: String,
    created_at: String,
    content: String,
    content_sha256_hex: String,
    canonical_cbor_hex: String,
    rfc8032_test3: Rfc8032Test3,
}

#[derive(Deserialize)]
struct Rfc8032Test3 {
    #[serde(rename = "seed_hex")]
    seed: String,
    #[serde(rename = "public_key_hex")]
    public_key: String,
    #[serde(rename = "message_hex")]
    message: String,
    #[serde(rename = "signature_hex")]
    signature: String,
}

fn load_vector() -> GoldenVector {
    let raw = include_str!("../../fixtures/write_attestation_vector.json");
    serde_json::from_str(raw).expect("valid golden vector JSON")
}

#[test]
fn golden_vector_canonical_cbor_and_rfc8032_test3() {
    let v = load_vector();
    assert_eq!(v.domain_separation_tag, DOMAIN_SEPARATION_TAG);

    let hash = content_sha256(&v.content);
    assert_eq!(hex::encode(hash), v.content_sha256_hex);

    let canonical_ts = canonicalize_created_at(&v.created_at).expect("valid ts");
    assert_eq!(canonical_ts, v.created_at);

    let cbor = canonical_cbor_write(
        &v.agent_id,
        &v.namespace,
        &v.title,
        &v.kind,
        &canonical_ts,
        &hash,
    );
    assert_eq!(hex::encode(&cbor), v.canonical_cbor_hex);

    let seed = hex::decode(&v.rfc8032_test3.seed).expect("seed hex");
    let expected_pk = hex::decode(&v.rfc8032_test3.public_key).expect("pk hex");
    let msg = hex::decode(&v.rfc8032_test3.message).expect("msg hex");
    let expected_sig = hex::decode(&v.rfc8032_test3.signature).expect("sig hex");

    let key = AgentSigningKey::from_bytes(&seed).expect("32-byte seed");
    assert_eq!(
        key.verifying_key().to_bytes().as_slice(),
        expected_pk.as_slice()
    );
    let sig = key.sign(&msg);
    assert_eq!(sig.as_slice(), expected_sig.as_slice());

    let pk_arr: [u8; 32] = expected_pk.try_into().expect("32 bytes");
    verify_signature(&pk_arr, &msg, &sig).expect("valid strict signature");

    let (ts_out, sig_b64) = attestation_fields(
        &key,
        &v.agent_id,
        &v.namespace,
        &v.title,
        &v.kind,
        &v.content,
        Some("2026-07-28T14:00:00.000000999+02:00"),
    )
    .expect("attestation_fields");
    assert_eq!(ts_out, v.created_at);
    let sig_decoded: [u8; 64] = STANDARD
        .decode(sig_b64)
        .expect("b64")
        .try_into()
        .expect("64 bytes");
    verify_signature(&pk_arr, &cbor, &sig_decoded).expect("golden signature verifies");
    assert_eq!(key.public_key_base64(), STANDARD.encode(pk_arr));
}

#[test]
fn canonical_cbor_handles_longer_strings() {
    let long_title = "a".repeat(300);
    let long_ns = "n".repeat(40);
    let hash = content_sha256("body");
    let cbor = canonical_cbor_write(
        "ai:a",
        &long_ns,
        &long_title,
        "note",
        "2026-01-01T00:00:00+00:00",
        &hash,
    );
    assert!(cbor.len() > 350);
    assert_eq!(cbor[0], 0xa7);
}

#[test]
fn created_at_matches_daemon_autosi_3422() {
    // Strictly 0, 3, or 6 fractional digits (SecondsFormat::AutoSi, NO trim_end_matches('0')).
    assert_eq!(
        canonicalize_created_at("2026-07-28T12:00:00Z").expect("Z"),
        "2026-07-28T12:00:00+00:00"
    );
    assert_eq!(
        canonicalize_created_at("2026-07-28T12:00:00.000000999Z").expect("0 frac"),
        "2026-07-28T12:00:00+00:00"
    );
    assert_eq!(
        canonicalize_created_at("2026-07-28T12:00:00.100000Z").expect("3 frac"),
        "2026-07-28T12:00:00.100+00:00"
    );
    assert_eq!(
        canonicalize_created_at("2026-07-28T12:00:00.123400999Z").expect("6 frac"),
        "2026-07-28T12:00:00.123400+00:00"
    );
    assert_eq!(
        canonicalize_created_at("2026-07-28T07:00:00-05:00").expect("offset"),
        "2026-07-28T12:00:00+00:00"
    );
    assert!(canonicalize_created_at("not-a-timestamp").is_err());

    let now = rfc3339_now();
    assert!(now.ends_with("+00:00"));
    if let Some((_, frac)) = now.strip_suffix("+00:00").unwrap().split_once('.') {
        assert!(
            matches!(frac.len(), 3 | 6),
            "AutoSi frac len must be 3 or 6, got {now}"
        );
    }
    assert_eq!(canonicalize_created_at(&now).expect("roundtrip"), now);
}

#[test]
fn secret_types_redact_debug_and_validate_inputs() {
    let key = AgentSigningKey::from_seed([0x42; 32]);
    let key_dbg = format!("{key:?}");
    assert!(!key_dbg.contains("42"));
    assert!(key_dbg.contains("redacted"));

    let secret = SecretString::new("super-secret-api-key-value");
    let secret_dbg = format!("{secret:?}");
    assert!(!secret_dbg.contains("super-secret"));
    assert!(secret_dbg.contains("redacted"));

    let secret_bytes = SecretBytes::new(b"-----BEGIN PRIVATE KEY-----secret".to_vec());
    let sb_dbg = format!("{secret_bytes:?}");
    assert!(!sb_dbg.contains("PRIVATE KEY"));
    assert!(sb_dbg.contains("redacted"));

    assert!(AgentSigningKey::from_bytes(&[1u8; 31]).is_err());
    let mut bad_pk = [0u8; 32];
    bad_pk[0] = 0xff;
    let bad_sig = [0u8; 64];
    assert!(verify_signature(&key.verifying_key().to_bytes(), b"msg", &bad_sig).is_err());
    assert!(verify_signature(&bad_pk, b"msg", &bad_sig).is_err());
}

fn sample_card() -> AgentCard {
    let mut extra = BTreeMap::new();
    extra.insert("protocolVersion".into(), json!("1.0"));
    extra.insert("maxBatch".into(), json!(10));
    AgentCard {
        name: Some("ai-memory".into()),
        description: Some("line1\nline2\t\"quoted\"\\".into()),
        version: Some("1.1.0".into()),
        capabilities: Some(json!({ "streaming": true, "pushNotifications": false, "empty": null })),
        supported_interfaces: vec![
            json!({ "url": "https://node.example/api/v1/a2a", "protocolBinding": "JSONRPC" }),
        ],
        skills: vec![json!({ "id": "memory_recall", "name": "Recall" })],
        signatures: Vec::new(),
        extra,
    }
}

fn trusted_map(kid: &str, key: &AgentSigningKey) -> BTreeMap<String, [u8; 32]> {
    let mut map = BTreeMap::new();
    map.insert(kid.to_owned(), key.verifying_key().to_bytes());
    map
}

#[test]
fn jcs_and_agent_card_skip_serializing_and_duplicate_key_rejection() {
    let val = json!({
        "b": 2,
        "a": [true, false, null, -5, 42],
        "c": "hi\x08\x0c\r\x01"
    });
    let bytes = jcs_canonicalize(&val).expect("integer JCS");
    assert_eq!(
        String::from_utf8(bytes).expect("utf8"),
        r#"{"a":[true,false,null,-5,42],"b":2,"c":"hi\b\f\r\u0001"}"#
    );
    assert!(jcs_canonicalize(&json!({ "score": 0.5 })).is_err());
    assert!(jcs_canonicalize(&json!({ "score": 1.0 })).is_err());

    // Sparse AgentCard omits None and empty Vec fields.
    let sparse = AgentCard {
        name: Some("sparse".into()),
        description: None,
        version: None,
        capabilities: None,
        supported_interfaces: Vec::new(),
        skills: Vec::new(),
        signatures: Vec::new(),
        extra: BTreeMap::new(),
    };
    let encoded = serde_json::to_value(&sparse).expect("serialize");
    assert_eq!(encoded, json!({ "name": "sparse" }));

    // Duplicate keys rejected at top level, nested object, and inside arrays.
    assert!(parse_json_no_duplicate_keys(br#"{"a":1,"a":2}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"outer":{"k":1,"k":2}}"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"[{"x":1,"x":2}]"#).is_err());
    assert!(parse_json_no_duplicate_keys(br#"{"a":1} trailing"#).is_err());
}

#[test]
fn detached_jws_accepts_valid_b64_false_and_standard_payload() {
    let key = AgentSigningKey::from_seed([0x11; 32]);
    let trusted = trusted_map("k-2026-01", &key);
    let mut card = sample_card();
    let sig = sign_agent_card_detached(&card, "k-2026-01", &key).expect("sign");
    card.signatures.push(sig);

    let kids = verify_agent_card_signatures(&card, &trusted).expect("verify b64:false");
    assert_eq!(kids, vec!["k-2026-01"]);

    let raw = serde_json::to_vec(&card).expect("raw json");
    let (decoded, raw_kids) = verify_agent_card_bytes(&raw, &trusted).expect("verify raw bytes");
    assert_eq!(decoded.name.as_deref(), Some("ai-memory"));
    assert_eq!(raw_kids, vec!["k-2026-01"]);

    // Standard detached payload (b64 omitted -> true).
    let payload = agent_card_signing_payload(&card).expect("payload");
    let protected = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "kid": "k-2026-01" })).expect("hdr"));
    let signing_input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(&payload));
    let raw_sig = key.sign(signing_input.as_bytes());
    card.signatures = vec![JwsSignature {
        protected,
        signature: URL_SAFE_NO_PAD.encode(raw_sig),
        header: None,
    }];
    let kids = verify_agent_card_signatures(&card, &trusted).expect("verify standard");
    assert_eq!(kids, vec!["k-2026-01"]);
}

#[test]
fn detached_jws_rejects_all_downgrade_rfc7797_and_header_attacks() {
    let key = AgentSigningKey::from_seed([0x22; 32]);
    let trusted = trusted_map("k-good", &key);
    let base_card = sample_card();

    assert!(sign_agent_card_detached(&base_card, "", &key).is_err());
    assert!(verify_agent_card_signatures(&base_card, &trusted).is_err());

    let valid_sig = sign_agent_card_detached(&base_card, "k-good", &key).expect("sign");
    let mut tampered = base_card.clone();
    tampered.name = Some("evil-node".into());
    tampered.signatures = vec![valid_sig.clone()];
    assert!(verify_agent_card_signatures(&tampered, &trusted).is_err());

    // Duplicate key in raw card body and in protected header JSON.
    let dup_card = format!(
        r#"{{"name":"a","name":"b","signatures":[{{"protected":"{}","signature":"{}"}}]}}"#,
        valid_sig.protected, valid_sig.signature
    );
    assert!(verify_agent_card_bytes(dup_card.as_bytes(), &trusted).is_err());

    let dup_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","alg":"EdDSA","kid":"k-good"}"#);
    let mut dup_hdr_card = base_card.clone();
    dup_hdr_card.signatures = vec![JwsSignature {
        protected: dup_hdr,
        signature: valid_sig.signature.clone(),
        header: None,
    }];
    assert!(verify_agent_card_signatures(&dup_hdr_card, &trusted).is_err());

    // Header variations that must fail closed (incl. null key headers + RFC 7797 rules).
    let bad_headers = [
        json!({ "alg": "none", "kid": "k-good" }),
        json!({ "alg": "HS256", "kid": "k-good" }),
        json!({ "kid": "k-good" }),
        json!({ "alg": "EdDSA" }),
        json!({ "alg": "EdDSA", "kid": "" }),
        json!({ "alg": "EdDSA", "kid": "k-unknown" }),
        json!({ "alg": "EdDSA", "kid": "k-good", "jwk": null }),
        json!({ "alg": "EdDSA", "kid": "k-good", "jku": null }),
        json!({ "alg": "EdDSA", "kid": "k-good", "x5u": null }),
        json!({ "alg": "EdDSA", "kid": "k-good", "x5c": null }),
        json!({ "alg": "EdDSA", "kid": "k-good", "x5t": null }),
        json!({ "alg": "EdDSA", "kid": "k-good", "x5t#S256": null }),
        json!({ "alg": "EdDSA", "kid": "k-good", "crit": [] }),
        json!({ "alg": "EdDSA", "kid": "k-good", "crit": ["exp"] }),
        json!({ "alg": "EdDSA", "kid": "k-good", "crit": ["b64"] }),
        json!({ "alg": "EdDSA", "kid": "k-good", "b64": false }),
        json!({ "alg": "EdDSA", "kid": "k-good", "b64": "false", "crit": ["b64"] }),
    ];
    for hdr in bad_headers {
        let mut card = base_card.clone();
        card.signatures = vec![JwsSignature {
            protected: URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).expect("hdr json")),
            signature: valid_sig.signature.clone(),
            header: None,
        }];
        assert!(
            verify_agent_card_signatures(&card, &trusted).is_err(),
            "header {hdr} must be rejected"
        );
    }

    // Raw `"header": null` and non-object `"header"` must fail closed.
    let null_hdr_raw = format!(
        r#"{{"name":"ai-memory","signatures":[{{"protected":"{}","signature":"{}","header":null}}]}}"#,
        valid_sig.protected, valid_sig.signature
    );
    assert!(verify_agent_card_bytes(null_hdr_raw.as_bytes(), &trusted).is_err());

    let mut non_obj_hdr = base_card.clone();
    let mut bad_entry = valid_sig.clone();
    bad_entry.header = Some(json!("not-an-object"));
    non_obj_hdr.signatures = vec![bad_entry];
    assert!(verify_agent_card_signatures(&non_obj_hdr, &trusted).is_err());

    // Forbidden unprotected header keys.
    for forbidden in [
        "jwk", "jku", "x5u", "x5c", "x5t", "x5t#S256", "alg", "kid", "b64", "crit",
    ] {
        let mut card = base_card.clone();
        let mut sig = valid_sig.clone();
        sig.header = Some(json!({ forbidden: null }));
        card.signatures = vec![sig];
        assert!(
            verify_agent_card_signatures(&card, &trusted).is_err(),
            "unprotected {forbidden} must be rejected"
        );
    }

    let mut bad_b64 = base_card.clone();
    bad_b64.signatures = vec![JwsSignature {
        protected: "!!!".into(),
        signature: valid_sig.signature.clone(),
        header: None,
    }];
    assert!(verify_agent_card_signatures(&bad_b64, &trusted).is_err());

    let mut bad_sig_b64 = base_card.clone();
    bad_sig_b64.signatures = vec![JwsSignature {
        protected: valid_sig.protected.clone(),
        signature: "!!!".into(),
        header: None,
    }];
    assert!(verify_agent_card_signatures(&bad_sig_b64, &trusted).is_err());

    let mut short_sig = base_card.clone();
    short_sig.signatures = vec![JwsSignature {
        protected: valid_sig.protected.clone(),
        signature: URL_SAFE_NO_PAD.encode([0u8; 32]),
        header: None,
    }];
    assert!(verify_agent_card_signatures(&short_sig, &trusted).is_err());

    let mut float_card = base_card;
    float_card.extra.insert("weight".into(), json!(1.25));
    assert!(sign_agent_card_detached(&float_card, "k-good", &key).is_err());
}
