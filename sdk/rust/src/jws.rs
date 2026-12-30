// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! RFC 8785 JCS canonicalization, duplicate-key-rejecting JSON parsing, and
//! detached JWS (`EdDSA`) verification for Google/LF A2A v1.0.1
//! `AgentCard.signatures[]` (`CV-A4`).
//!
//! Security rules (fail-closed):
//! - Rejects duplicate JSON object keys anywhere in the Agent Card or JWS header.
//! - Rejects floats / non-integer JSON numbers during canonicalization.
//! - Accepts only protected header `alg == "EdDSA"`.
//! - Rejects ANY presence (even JSON `null`) of `jwk`/`jku`/`x5u`/`x5c`/`x5t`/`x5t#S256`
//!   in protected or unprotected headers, and `alg`/`kid`/`b64`/`crit` in unprotected headers.
//! - Rejects non-object unprotected `header` entries.
//! - Enforces RFC 7797: empty `crit: []` rejected; `b64: false` requires `crit` containing `"b64"`.
//! - Requires a `kid` matching an explicitly trusted enrolled public key.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Number, Value};

use crate::attestation::{KEY_OR_DIGEST_LEN, verify_signature};
use crate::error::SdkError;
use crate::models::{AgentCard, JwsSignature};

const FORBIDDEN_KEY_HEADERS: &[&str] = &["jwk", "jku", "x5u", "x5c", "x5t", "x5t#S256"];
const FORBIDDEN_UNPROTECTED_HEADERS: &[&str] = &[
    "jwk", "jku", "x5u", "x5c", "x5t", "x5t#S256", "alg", "kid", "b64", "crit",
];

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictValueVisitor).map(Self)
    }
}

struct StrictValueSeed;

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictValueSeed)? {
            out.push(item);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            let val = map.next_value_seed(StrictValueSeed)?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

/// Parse raw JSON bytes while rejecting duplicate object keys at any nesting depth.
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] on malformed JSON or duplicate object keys.
pub fn parse_json_no_duplicate_keys(bytes: &[u8]) -> Result<Value, SdkError> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let StrictValue(value) = StrictValue::deserialize(&mut de)
        .map_err(|e| SdkError::AgentCard(format!("invalid JSON (or duplicate key): {e}")))?;
    de.end()
        .map_err(|e| SdkError::AgentCard(format!("trailing bytes after JSON value: {e}")))?;
    Ok(value)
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
    value_signing_payload(&mut value)
}

fn value_signing_payload(value: &mut Value) -> Result<Vec<u8>, SdkError> {
    let Some(obj) = value.as_object_mut() else {
        return Err(SdkError::AgentCard(
            "agent card must be a JSON object".into(),
        ));
    };
    obj.remove("signatures");
    jcs_canonicalize(value)
}

/// Parse raw HTTP JSON bytes for an [`AgentCard`], reject duplicate keys
/// anywhere in the body or protected JWS headers, verify every detached JWS
/// `EdDSA` signature against `trusted_keys`, and only then deserialize into
/// [`AgentCard`] (`SDK-S3` / `SDK-C3`).
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] on duplicate keys, malformed JSON, missing
/// or disallowed headers, RFC 7797 violations, unknown `kid`, floats, or
/// invalid signature bytes.
pub fn verify_agent_card_bytes(
    raw_bytes: &[u8],
    trusted_keys: &BTreeMap<String, [u8; KEY_OR_DIGEST_LEN]>,
) -> Result<(AgentCard, Vec<String>), SdkError> {
    let value = parse_json_no_duplicate_keys(raw_bytes)?;
    let Some(obj) = value.as_object() else {
        return Err(SdkError::AgentCard(
            "agent card must be a JSON object".into(),
        ));
    };
    let Some(sigs_val) = obj.get("signatures") else {
        return Err(SdkError::AgentCard(
            "agent card is missing required signatures[]".into(),
        ));
    };
    let Some(sigs_arr) = sigs_val.as_array() else {
        return Err(SdkError::AgentCard(
            "agent card signatures must be a JSON array".into(),
        ));
    };
    if sigs_arr.is_empty() {
        return Err(SdkError::AgentCard(
            "agent card is missing required signatures[]".into(),
        ));
    }

    // Validate raw signature entry shapes before deserializing so `"header": null`
    // or non-object `"header"` cannot be silently erased by serde defaults.
    let mut entries = Vec::with_capacity(sigs_arr.len());
    for item in sigs_arr {
        let Some(sig_obj) = item.as_object() else {
            return Err(SdkError::AgentCard(
                "each signature entry must be a JSON object".into(),
            ));
        };
        if let Some(hdr_val) = sig_obj.get("header") {
            let Some(unprot_obj) = hdr_val.as_object() else {
                return Err(SdkError::AgentCard(
                    "unprotected JWS header must be a JSON object".into(),
                ));
            };
            for &forbidden in FORBIDDEN_UNPROTECTED_HEADERS {
                if unprot_obj.contains_key(forbidden) {
                    return Err(SdkError::AgentCard(format!(
                        "unprotected JWS header must not contain '{forbidden}'"
                    )));
                }
            }
        }
        let protected = sig_obj
            .get("protected")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                SdkError::AgentCard("JWS signature missing string protected header".into())
            })?;
        let signature = sig_obj
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| SdkError::AgentCard("JWS signature missing string signature".into()))?;
        entries.push((protected.to_owned(), signature.to_owned()));
    }

    let mut payload_val = value.clone();
    let payload = value_signing_payload(&mut payload_val)?;

    let mut verified_kids = Vec::with_capacity(entries.len());
    for (protected, signature) in &entries {
        verified_kids.push(verify_one_detached_raw(
            protected,
            signature,
            &payload,
            trusted_keys,
        )?);
    }

    let card: AgentCard = serde_json::from_value(value)
        .map_err(|e| SdkError::AgentCard(format!("failed to decode verified agent card: {e}")))?;
    Ok((card, verified_kids))
}

/// Verify an [`AgentCard`]'s detached JWS signature(s) against a map of enrolled
/// `kid -> Ed25519 public key (32 bytes)`.
///
/// For raw HTTP responses prefer [`verify_agent_card_bytes`], which also rejects
/// duplicate JSON object keys and `"header": null` prior to deserialization.
///
/// # Errors
///
/// Returns [`SdkError::AgentCard`] on missing signatures, disallowed headers,
/// RFC 7797 violations, unknown `kid`, invalid base64url, float numbers, or
/// forged signature bytes.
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
        if let Some(unprotected) = &sig.header {
            let Some(obj) = unprotected.as_object() else {
                return Err(SdkError::AgentCard(
                    "unprotected JWS header must be a JSON object".into(),
                ));
            };
            for &forbidden in FORBIDDEN_UNPROTECTED_HEADERS {
                if obj.contains_key(forbidden) {
                    return Err(SdkError::AgentCard(format!(
                        "unprotected JWS header must not contain '{forbidden}'"
                    )));
                }
            }
        }
        verified_kids.push(verify_one_detached_raw(
            &sig.protected,
            &sig.signature,
            &payload,
            trusted_keys,
        )?);
    }
    Ok(verified_kids)
}

fn verify_one_detached_raw(
    protected_b64: &str,
    signature_b64: &str,
    payload: &[u8],
    trusted_keys: &BTreeMap<String, [u8; KEY_OR_DIGEST_LEN]>,
) -> Result<String, SdkError> {
    let header_bytes = URL_SAFE_NO_PAD
        .decode(protected_b64.as_bytes())
        .map_err(|_| SdkError::AgentCard("invalid base64url in JWS protected header".into()))?;
    let header_val = parse_json_no_duplicate_keys(&header_bytes)?;
    let Some(header_obj) = header_val.as_object() else {
        return Err(SdkError::AgentCard(
            "JWS protected header must be a JSON object".into(),
        ));
    };

    // Reject ANY presence (even JSON `null`) of embedded key headers.
    for &forbidden in FORBIDDEN_KEY_HEADERS {
        if header_obj.contains_key(forbidden) {
            return Err(SdkError::AgentCard(format!(
                "embedded key header '{forbidden}' is forbidden"
            )));
        }
    }

    match header_obj.get("alg").and_then(Value::as_str) {
        Some("EdDSA") => {}
        Some(other) => {
            return Err(SdkError::AgentCard(format!(
                "unsupported JWS alg '{other}'; only 'EdDSA' is permitted"
            )));
        }
        None => {
            return Err(SdkError::AgentCard(
                "JWS protected header missing string alg".into(),
            ));
        }
    }

    let kid = header_obj
        .get("kid")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty())
        .ok_or_else(|| SdkError::AgentCard("JWS protected header missing kid".into()))?
        .to_owned();
    let pubkey = trusted_keys
        .get(&kid)
        .ok_or_else(|| SdkError::AgentCard(format!("untrusted or unknown JWS kid '{kid}'")))?;

    let b64 = match header_obj.get("b64") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(SdkError::AgentCard(
                "JWS protected header 'b64' must be a boolean".into(),
            ));
        }
    };

    let crit_has_b64 = match header_obj.get("crit") {
        None => false,
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(SdkError::AgentCard(
                    "JWS protected header 'crit' must not be empty".into(),
                ));
            }
            let mut saw_b64 = false;
            for item in items {
                let Some(ext) = item.as_str() else {
                    return Err(SdkError::AgentCard(
                        "JWS protected header 'crit' entries must be strings".into(),
                    ));
                };
                if ext != "b64" {
                    return Err(SdkError::AgentCard(format!(
                        "unsupported critical JWS header parameter '{ext}'"
                    )));
                }
                saw_b64 = true;
            }
            saw_b64
        }
        Some(_) => {
            return Err(SdkError::AgentCard(
                "JWS protected header 'crit' must be an array".into(),
            ));
        }
    };

    if b64 == Some(false) && !crit_has_b64 {
        return Err(SdkError::AgentCard(
            "RFC 7797 requires crit containing 'b64' when b64 is false".into(),
        ));
    }
    if crit_has_b64 && b64.is_none() {
        return Err(SdkError::AgentCard(
            "JWS protected header lists 'b64' in crit without a 'b64' parameter".into(),
        ));
    }

    let sig_raw = URL_SAFE_NO_PAD
        .decode(signature_b64.as_bytes())
        .map_err(|_| SdkError::AgentCard("invalid base64url in JWS signature".into()))?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| SdkError::AgentCard("EdDSA JWS signature must be 64 bytes".into()))?;

    let mut signing_input = Vec::with_capacity(protected_b64.len() + 1 + payload.len() * 2);
    signing_input.extend_from_slice(protected_b64.as_bytes());
    signing_input.push(b'.');
    if b64 == Some(false) {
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
