// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! RFC 8785 JCS canonicalization and detached JWS (`EdDSA`) verification for
//! Google/LF A2A v1.0.1 `AgentCard.signatures[]` (`CV-A4`).
//!
//! Security rules (fail-closed):
//! - Rejects floats / non-integer JSON numbers during canonicalization.
//! - Accepts only protected header `alg == "EdDSA"`.
//! - Rejects `alg: "none"` and embedded key material (`jwk`, `jku`, `x5u`, `x5c`).
//! - Requires a `kid` matching an explicitly trusted enrolled public key.
//! - Supports detached JWS (`b64: false` per RFC 7797, or standard detached payload).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

use crate::attestation::{KEY_OR_DIGEST_LEN, verify_signature};
use crate::error::SdkError;
use crate::models::{AgentCard, JwsSignature};

/// Protected JWS header fields inspected during verification.
#[derive(Debug, Deserialize)]
struct ProtectedHeader {
    alg: Option<String>,
    kid: Option<String>,
    #[serde(default)]
    b64: Option<bool>,
    #[serde(default)]
    crit: Option<Vec<String>>,
    #[serde(default)]
    jwk: Option<Value>,
    #[serde(default)]
    jku: Option<Value>,
    #[serde(default)]
    x5u: Option<Value>,
    #[serde(default)]
    x5c: Option<Value>,
}

/// Canonicalize a JSON value using the strict integer-only RFC 8785 JCS subset (`CV-A4`).
///
/// Object keys are sorted by UTF-16 code units per RFC 8785 §3.2.3. Floating-point
/// numbers are rejected fail-closed so signed payloads cannot suffer number
/// formatting ambiguity.
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] if a floating-point or non-finite number is encountered.
pub fn jcs_canonicalize(value: &Value) -> Result<Vec<u8>, SdkError> {
    let mut out = Vec::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

fn write_jcs(value: &Value, out: &mut Vec<u8>) -> Result<(), SdkError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(SdkError::AgentCard(
                    "floating-point numbers are forbidden in JCS-signed Agent Cards".into(),
                ));
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(br#"\""#),
            '\\' => out.extend_from_slice(br"\\"),
            '\u{0008}' => out.extend_from_slice(br"\b"),
            '\u{000C}' => out.extend_from_slice(br"\f"),
            '\n' => out.extend_from_slice(br"\n"),
            '\r' => out.extend_from_slice(br"\r"),
            '\t' => out.extend_from_slice(br"\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Produce the canonical JCS bytes of an [`AgentCard`] with its top-level
/// `signatures` array removed.
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] if serialization fails or floats are present.
pub fn agent_card_signing_payload(card: &AgentCard) -> Result<Vec<u8>, SdkError> {
    let mut value = serde_json::to_value(card)
        .map_err(|e| SdkError::AgentCard(format!("failed to serialize agent card: {e}")))?;
    let Some(obj) = value.as_object_mut() else {
        return Err(SdkError::AgentCard(
            "agent card must be a JSON object".into(),
        ));
    };
    obj.remove("signatures");
    jcs_canonicalize(&value)
}

/// Verify an `AgentCard`'s detached JWS signature(s) against a map of enrolled
/// `kid -> Ed25519 public key (32 bytes)`.
///
/// At least one signature must be present and every signature entry must pass
/// all header checks (`alg == "EdDSA"`, no `jwk`/`jku`/`x5u`/`x5c`, enrolled `kid`)
/// and cryptographic verification. Returns the list of verified `kid`s.
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] on missing signatures, disallowed headers,
/// unknown `kid`, invalid base64url, float numbers, or forged signature bytes.
pub fn verify_agent_card_signatures(
    card: &AgentCard,
    trusted_keys: &BTreeMap<String, [u8; KEY_OR_DIGEST_LEN]>,
) -> Result<Vec<String>, SdkError> {
    if card.signatures.is_empty() {
        return Err(SdkError::AgentCard(
            "agent card is missing required signatures[]".into(),
        ));
    }
    let payload = agent_card_signing_payload(card)?;
    let mut verified_kids = Vec::with_capacity(card.signatures.len());
    for sig in &card.signatures {
        verified_kids.push(verify_one_detached(sig, &payload, trusted_keys)?);
    }
    Ok(verified_kids)
}

fn verify_one_detached(
    entry: &JwsSignature,
    payload: &[u8],
    trusted_keys: &BTreeMap<String, [u8; KEY_OR_DIGEST_LEN]>,
) -> Result<String, SdkError> {
    if let Some(unprotected) = &entry.header
        && let Some(obj) = unprotected.as_object()
    {
        for forbidden in ["jwk", "jku", "x5u", "x5c", "alg"] {
            if obj.contains_key(forbidden) {
                return Err(SdkError::AgentCard(format!(
                    "unprotected JWS header must not contain '{forbidden}'"
                )));
            }
        }
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(entry.protected.as_bytes())
        .map_err(|_| SdkError::AgentCard("invalid base64url in JWS protected header".into()))?;
    let header: ProtectedHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| SdkError::AgentCard("malformed JWS protected header JSON".into()))?;

    if header.jwk.is_some() || header.jku.is_some() || header.x5u.is_some() || header.x5c.is_some()
    {
        return Err(SdkError::AgentCard(
            "embedded key headers (jwk/jku/x5u/x5c) are forbidden".into(),
        ));
    }

    match header.alg.as_deref() {
        Some("EdDSA") => {}
        Some(other) => {
            return Err(SdkError::AgentCard(format!(
                "unsupported JWS alg '{other}'; only 'EdDSA' is permitted"
            )));
        }
        None => {
            return Err(SdkError::AgentCard(
                "JWS protected header missing alg".into(),
            ));
        }
    }

    let kid = header
        .kid
        .filter(|k| !k.is_empty())
        .ok_or_else(|| SdkError::AgentCard("JWS protected header missing kid".into()))?;
    let pubkey = trusted_keys
        .get(&kid)
        .ok_or_else(|| SdkError::AgentCard(format!("untrusted or unknown JWS kid '{kid}'")))?;

    if let Some(crit) = &header.crit {
        for ext in crit {
            if ext != "b64" {
                return Err(SdkError::AgentCard(format!(
                    "unsupported critical JWS header parameter '{ext}'"
                )));
            }
        }
    }

    let sig_raw = URL_SAFE_NO_PAD
        .decode(entry.signature.as_bytes())
        .map_err(|_| SdkError::AgentCard("invalid base64url in JWS signature".into()))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| SdkError::AgentCard("EdDSA JWS signature must be 64 bytes".into()))?;

    let mut signing_input = Vec::with_capacity(entry.protected.len() + 1 + payload.len() * 2);
    signing_input.extend_from_slice(entry.protected.as_bytes());
    signing_input.push(b'.');
    if header.b64 == Some(false) {
        signing_input.extend_from_slice(payload);
    } else {
        signing_input.extend_from_slice(URL_SAFE_NO_PAD.encode(payload).as_bytes());
    }

    verify_signature(pubkey, &signing_input, &sig_bytes)
        .map_err(|_| SdkError::AgentCard("detached JWS signature verification failed".into()))?;

    Ok(kid)
}

/// Helper to create a detached RFC 7797 (`b64: false`) `EdDSA` JWS signature over
/// an [`AgentCard`]'s JCS bytes.
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] if the card cannot be canonicalized.
pub fn sign_agent_card_detached(
    card: &AgentCard,
    kid: &str,
    signing_key: &crate::attestation::AgentSigningKey,
) -> Result<JwsSignature, SdkError> {
    if kid.is_empty() {
        return Err(SdkError::AgentCard("kid must be non-empty".into()));
    }
    let payload = agent_card_signing_payload(card)?;
    let header_json = serde_json::json!({
        "alg": "EdDSA",
        "kid": kid,
        "b64": false,
        "crit": ["b64"],
    });
    let header_bytes = serde_json::to_vec(&header_json)
        .map_err(|e| SdkError::AgentCard(format!("failed to encode protected header: {e}")))?;
    let protected = URL_SAFE_NO_PAD.encode(header_bytes);

    let mut signing_input = Vec::with_capacity(protected.len() + 1 + payload.len());
    signing_input.extend_from_slice(protected.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(&payload);

    let sig = signing_key.sign(&signing_input);
    Ok(JwsSignature {
        protected,
        signature: URL_SAFE_NO_PAD.encode(sig),
        header: None,
    })
}
