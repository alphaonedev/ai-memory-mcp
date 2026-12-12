// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9362 — Secret-screen `*_b64` suffix carve-out elimination regression tests.
//!
//! Universal invariant: only an **exact closed allowlist** of system
//! cryptographic key names (never a wildcard `_b64` suffix!) may be exempted,
//! and ONLY for flat leaf string values matching the canonical attestation
//! shape (never nested objects/arrays, never arbitrary caller-named `*_b64`
//! keys, and never raw secrets/JWTs smuggled under arbitrary names) across
//! caller screening (`screen_metadata_values_for_caller`, `validate_metadata`,
//! `screen_json_field_for_caller`), storage redaction (`redact_metadata_values`,
//! `redact_memory_for_storage`), and federation-receive redaction
//! (`redact_memory_for_receive`).

use ai_memory::models::Memory;
use ai_memory::secret_screen::{
    REDACTION_PLACEHOLDER, SecretScreenMode, redact_memory_for_receive, redact_memory_for_storage,
    redact_metadata_values, screen_json_field_for_caller, screen_metadata_values_for_caller,
    set_screen_mode,
};
use ai_memory::validate;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// Synthetic credentials assembled at runtime so static secret scanners do not
/// flag test fixtures while every detector sees the real credential shape.
fn synthetic_aws_key() -> String {
    ["AKIA", "IOSFODNN7", "EXAMPLE"].concat()
}

fn synthetic_github_pat() -> String {
    ["ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].concat()
}

fn synthetic_openai_key() -> String {
    ["sk-proj-", "AbCdEf0123456789AbCdEf0123456789"].concat()
}

fn synthetic_openrouter_key() -> String {
    [
        "sk-or-v1-",
        "0123456789abcdef0123456789abcdef0123456789abcdef",
    ]
    .concat()
}

fn synthetic_pem_private_key() -> String {
    [
        "-----BEGIN ",
        "RSA PRIVATE KEY-----\n",
        "MIIEfakebody+AAAA1234567890\n",
        "-----END ",
        "RSA PRIVATE KEY-----",
    ]
    .concat()
}

fn synthetic_jwt() -> String {
    [
        "eyJhbGciOiJFZERTQSJ9",
        ".",
        "eyJzdWIiOiJhaTp0ZXN0IiwiaWF0IjoxNzAwMDAwMDAwfQ",
        ".",
        "aGVsbG8td29ybGQtc2lnbmF0dXJl",
    ]
    .concat()
}

fn synthetic_ed25519_sig_b64() -> String {
    "MEUCIQDk3l2bQm9xY7vN4pR8sT1uW0zA6cF5gH7jK9lM2nO3pQ==".to_string()
}

fn synthetic_ed25519_pubkey_b64() -> String {
    "dGVzdC1lZDI1NTE5LXB1YmtleS0zMmJ5dGVzLWFhYWE=".to_string()
}

struct SecretCase {
    name: &'static str,
    value: String,
    expected_kind: &'static str,
}

fn secret_corpus() -> Vec<SecretCase> {
    vec![
        SecretCase {
            name: "aws_access_key",
            value: synthetic_aws_key(),
            expected_kind: "aws_access_key_id",
        },
        SecretCase {
            name: "github_pat",
            value: synthetic_github_pat(),
            expected_kind: "github_token",
        },
        SecretCase {
            name: "openai_key",
            value: synthetic_openai_key(),
            expected_kind: "openai_style_key",
        },
        SecretCase {
            name: "openrouter_key",
            value: synthetic_openrouter_key(),
            expected_kind: "openai_style_key",
        },
        SecretCase {
            name: "pem_private_key",
            value: synthetic_pem_private_key(),
            expected_kind: "pem_private_key",
        },
        SecretCase {
            name: "jwt",
            value: synthetic_jwt(),
            expected_kind: "jwt",
        },
    ]
}

fn assert_refused_and_redacted(label: &str, meta: &Value, secret: &str, expected_kind: &str) {
    // 1. Caller screen (`screen_metadata_values_for_caller`) MUST refuse with exact kind.
    let Err(err) = screen_metadata_values_for_caller(meta) else {
        panic!("#9362 [{label}]: screen_metadata_values_for_caller failed open on {meta}");
    };
    assert!(
        err.kinds.contains(&expected_kind),
        "#9362 [{label}]: expected refusal kind {expected_kind:?}, got {:?}",
        err.kinds
    );

    // 2. Caller `validate::validate_metadata` MUST refuse.
    let Err(val_err) = validate::validate_metadata(meta) else {
        panic!("#9362 [{label}]: validate_metadata failed open on {meta}");
    };
    assert!(
        val_err.to_string().contains("credential material"),
        "#9362 [{label}]: validate_metadata must refuse with credential material; got {val_err}"
    );

    // 3. Coordination JSON caller helper (`screen_json_field_for_caller`) MUST refuse.
    let mut coord = meta.clone();
    let Err(coord_err) = screen_json_field_for_caller(&mut coord) else {
        panic!("#9362 [{label}]: screen_json_field_for_caller failed open on {meta}");
    };
    assert!(
        coord_err.kinds.contains(&expected_kind),
        "#9362 [{label}]: screen_json_field_for_caller expected {expected_kind:?}, got {:?}",
        coord_err.kinds
    );

    // 4. Storage metadata redactor (`redact_metadata_values`) MUST redact.
    let redacted = redact_metadata_values(meta).unwrap_or_else(|| {
        panic!("#9362 [{label}]: redact_metadata_values returned None on {meta}")
    });
    let redacted_str = redacted.to_string();
    assert!(
        !redacted_str.contains(secret) && redacted_str.contains(REDACTION_PLACEHOLDER),
        "#9362 [{label}]: redact_metadata_values leaked secret or omitted placeholder: {redacted_str}"
    );

    // 5. Whole-row storage redactor (`redact_memory_for_storage`) MUST redact.
    let mem = Memory {
        metadata: meta.clone(),
        ..Memory::default()
    };
    let storage_red = redact_memory_for_storage(&mem).unwrap_or_else(|| {
        panic!("#9362 [{label}]: redact_memory_for_storage returned None on {meta}")
    });
    let storage_str = storage_red.metadata.to_string();
    assert!(
        !storage_str.contains(secret) && storage_str.contains(REDACTION_PLACEHOLDER),
        "#9362 [{label}]: redact_memory_for_storage leaked secret: {storage_str}"
    );

    // 6. Receive redactor (`redact_memory_for_receive`) MUST redact.
    let recv_red = redact_memory_for_receive(&mem).unwrap_or_else(|| {
        panic!("#9362 [{label}]: redact_memory_for_receive returned None on {meta}")
    });
    let recv_str = recv_red.metadata.to_string();
    assert!(
        !recv_str.contains(secret) && recv_str.contains(REDACTION_PLACEHOLDER),
        "#9362 [{label}]: redact_memory_for_receive leaked secret: {recv_str}"
    );
}

/// #9362 break-it table: every secret class (AWS key, GitHub PAT, OpenAI,
/// OpenRouter, PEM private key, JWT) placed in arbitrary `*_b64` caller keys
/// (flat string, nested object, or array) MUST be refused AND redacted on
/// caller, storage, and federation-receive paths.
#[test]
fn arbitrary_b64_suffix_keys_refuse_and_redact_every_secret_shape_9362() {
    set_screen_mode(SecretScreenMode::Refuse);
    let arbitrary_keys = [
        "caller_secret_b64",
        "foo_b64",
        "notes_b64",
        "x_b64",
        "jwt_b64",
        "my_host_signature_b64",
    ];
    for case in secret_corpus() {
        for key in arbitrary_keys {
            // Flat string leaf under arbitrary *_b64 key.
            let flat = json!({ key: case.value });
            assert_refused_and_redacted(
                &format!("flat/{key}/{}", case.name),
                &flat,
                &case.value,
                case.expected_kind,
            );

            // Nested object under arbitrary *_b64 key: `{"foo_b64": {"nested": secret}}`.
            let nested_obj = json!({ key: { "nested": case.value } });
            assert_refused_and_redacted(
                &format!("nested_obj/{key}/{}", case.name),
                &nested_obj,
                &case.value,
                case.expected_kind,
            );

            // Array under arbitrary *_b64 key: `{"foo_b64": [secret]}`.
            let array_val = json!({ key: [case.value] });
            assert_refused_and_redacted(
                &format!("array/{key}/{}", case.name),
                &array_val,
                &case.value,
                case.expected_kind,
            );
        }
    }
}

/// #9362 break-it table: even under keys ON the closed allowlist
/// (`host_signature_b64`, `host_pubkey_b64`, `write_signature`,
/// `attestation_b64`), raw secrets (AWS/GitHub/OpenAI/OpenRouter/PEM),
/// nested objects, nested arrays, and JWT+secret smuggling MUST be refused
/// AND redacted.
#[test]
fn allowlisted_keys_still_refuse_and_redact_non_attestation_and_nested_shapes_9362() {
    set_screen_mode(SecretScreenMode::Refuse);
    let allowlisted_keys = [
        "host_signature_b64",
        "host_pubkey_b64",
        "write_signature",
        "signature",
        "attestation_b64",
    ];
    let non_jwt_secrets: Vec<SecretCase> = secret_corpus()
        .into_iter()
        .filter(|c| c.expected_kind != "jwt")
        .collect();

    for key in allowlisted_keys {
        for case in &non_jwt_secrets {
            // Flat raw credential string under allowlisted key.
            let flat = json!({ key: case.value });
            assert_refused_and_redacted(
                &format!("allowlist_flat/{key}/{}", case.name),
                &flat,
                &case.value,
                case.expected_kind,
            );

            // Nested object under allowlisted key.
            let nested = json!({ key: { "nested": case.value } });
            assert_refused_and_redacted(
                &format!("allowlist_nested/{key}/{}", case.name),
                &nested,
                &case.value,
                case.expected_kind,
            );

            // Array under allowlisted key.
            let arr = json!({ key: [case.value] });
            assert_refused_and_redacted(
                &format!("allowlist_array/{key}/{}", case.name),
                &arr,
                &case.value,
                case.expected_kind,
            );
        }

        // Nested object smuggling a JWT under an allowlisted key (even under
        // `attestation_b64` nested inside `host_signature_b64`) MUST be screened.
        let jwt = synthetic_jwt();
        let nested_jwt = json!({ key: { "attestation_b64": jwt } });
        assert_refused_and_redacted(
            &format!("allowlist_nested_jwt/{key}"),
            &nested_jwt,
            &jwt,
            "jwt",
        );

        // Array smuggling a JWT under an allowlisted key MUST be screened.
        let array_jwt = json!({ key: [jwt] });
        assert_refused_and_redacted(
            &format!("allowlist_array_jwt/{key}"),
            &array_jwt,
            &jwt,
            "jwt",
        );
    }

    // Smuggling a trailing secret after a compact JWT under `attestation_b64`
    // MUST be refused and redacted (strict base64url JWT shape check).
    let aws = synthetic_aws_key();
    let jwt_plus_aws = format!("{} {aws}", synthetic_jwt());
    assert_refused_and_redacted(
        "jwt_plus_trailing_aws",
        &json!({ "attestation_b64": jwt_plus_aws }),
        &aws,
        "aws_access_key_id",
    );

    // Smuggling an AWS key inside a fake 3-segment `eyJ...` string under
    // `attestation_b64` MUST be refused and redacted.
    let fake_jwt_with_aws = format!("eyJhbGciOiJFZERTQSJ9.{aws}.aGVsbG8td29ybGQtc2lnbmF0dXJl");
    assert_refused_and_redacted(
        "fake_jwt_embedding_aws",
        &json!({ "attestation_b64": fake_jwt_with_aws }),
        &aws,
        "aws_access_key_id",
    );

    // Non-JWT allowlisted keys (e.g. `host_pubkey_b64`, `agent_id`, `model_family`)
    // MUST NOT exempt a JWT.
    let jwt = synthetic_jwt();
    for non_jwt_key in [
        "host_pubkey_b64",
        "agent_pubkey",
        "agent_id",
        "model_family",
    ] {
        assert_refused_and_redacted(
            &format!("non_jwt_allowlist_key/{non_jwt_key}"),
            &json!({ non_jwt_key: jwt }),
            &jwt,
            "jwt",
        );
    }
}

/// #9362 positive controls: genuine system attestation fields on the exact
/// closed allowlist (Ed25519 signature/pubkey + attestation JWT) MUST pass
/// caller screening cleanly and survive storage + receive redaction unmangled.
#[test]
fn genuine_system_attestation_fields_on_closed_allowlist_pass_cleanly_9362() {
    set_screen_mode(SecretScreenMode::Refuse);
    let sig = synthetic_ed25519_sig_b64();
    let pubkey = synthetic_ed25519_pubkey_b64();
    let jwt = synthetic_jwt();

    let meta = json!({
        "agent_id": "ai:test:9362",
        "write_signature": sig,
        "host_signature_b64": sig,
        "host_pubkey_b64": pubkey,
        "agent_pubkey": pubkey,
        "signature": sig,
        "attestation_b64": jwt,
        "citations": [{"source": "https://example.invalid/doc"}],
        "consolidated_from_agents": ["ai:agent-a", "ai:agent-b"],
        "imported_from_agent_id": "ai:importer",
        "model_family": "gemini",
        "note": "benign operator note"
    });

    screen_metadata_values_for_caller(&meta)
        .expect("#9362: genuine attestation envelope must pass caller screen");
    validate::validate_metadata(&meta)
        .expect("#9362: genuine attestation envelope must pass validate_metadata");
    assert!(
        redact_metadata_values(&meta).is_none(),
        "#9362: genuine attestation envelope must not be mutated by redact_metadata_values"
    );

    let mem = Memory {
        metadata: meta,
        ..Memory::default()
    };
    assert!(
        redact_memory_for_storage(&mem).is_none(),
        "#9362: genuine attestation envelope must not be mutated by redact_memory_for_storage"
    );
    assert!(
        redact_memory_for_receive(&mem).is_none(),
        "#9362: genuine attestation envelope must not be mutated by redact_memory_for_receive"
    );
}

/// #9362 linear-time bound (`rust-first-pass` class 6): screening and redacting
/// a 100 KiB+ string under both an arbitrary `*_b64` key and an allowlisted key
/// finishes well within a tight wall-clock ceiling.
#[test]
fn large_100k_b64_metadata_screens_in_linear_time_9362() {
    set_screen_mode(SecretScreenMode::Refuse);
    const PAYLOAD_BYTES: usize = 128 * 1024;
    const CEILING: Duration = Duration::from_secs(5);

    let clean_blob = "A".repeat(PAYLOAD_BYTES);
    let meta = json!({
        "caller_secret_b64": clean_blob,
        "host_signature_b64": clean_blob,
    });
    let start = Instant::now();
    screen_metadata_values_for_caller(&meta).expect("clean 128 KiB metadata passes");
    assert!(redact_metadata_values(&meta).is_none());
    let elapsed = start.elapsed();
    assert!(
        elapsed < CEILING,
        "#9362: 128 KiB metadata screen exceeded {CEILING:?}: took {elapsed:?}"
    );
}
