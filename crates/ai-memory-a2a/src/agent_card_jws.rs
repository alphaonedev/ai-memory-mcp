// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Strict-allowlist public Agent Card, RFC 7515 / RFC 7797 detached JWS
//! signing/verification pinned to `EdDSA` + enrolled `kid`, and
//! `GetExtendedAgentCard` response model (CV-A4 Option B, `#10792`).

use std::collections::HashSet;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use super::error::A2aError;
use super::jcs::{JcsError, MAX_JCS_DEPTH, canonical_jcs_bytes, to_jcs_bytes};
use super::public_url::valid_public_url;
use super::wire::{AgentCard, AgentCardSignature, AgentSkill};
use super::{agent_card, to_value};

/// Classical JWS `alg` header value (pinned; `none` and all unlisted algs rejected).
pub const JWS_ALG_EDDSA: &str = "EdDSA";
/// Post-quantum FIPS 204 ML-DSA-87 JWS `alg` header value (CNSA 2.0, `#10881`).
pub const JWS_ALG_MLDSA87: &str = "ML-DSA-87";
/// Longest accepted JWS `kid` value.
pub const MAX_JWS_KID_LEN: usize = 128;
/// Maximum number of detached signatures accepted on a single Agent Card.
pub const MAX_AGENT_CARD_SIGNATURES: usize = 16;

const FIELD_DESCRIPTION: &str = "description";
const FIELD_CAPABILITIES: &str = "capabilities";
const FIELD_SUPPORTED_INTERFACES: &str = "supportedInterfaces";
const FIELD_SKILLS: &str = "skills";
const FIELD_SIGNATURES: &str = "signatures";
const FIELD_HEADER: &str = "header";
const FIELD_PROTECTED: &str = "protected";
const FIELD_SIGNATURE: &str = "signature";
const FIELD_ALG: &str = "alg";
const FIELD_KID: &str = "kid";

/// Strict allowlist of top-level keys permitted in the signed public Agent Card
/// payload. `signatures` is stripped before signing/verifying; deployment-only
/// fields (`provider`, `documentationUrl`, `iconUrl`, tenant/host fields) are
/// rejected fail-closed.
pub const PUBLIC_CARD_ALLOWLIST: &[&str] = &[
    "name",
    FIELD_DESCRIPTION,
    "version",
    FIELD_SUPPORTED_INTERFACES,
    FIELD_CAPABILITIES,
    "defaultInputModes",
    "defaultOutputModes",
    FIELD_SKILLS,
    "securitySchemes",
    "securityRequirements",
];

const PUBLIC_INTERFACE_ALLOWLIST: &[&str] = &["url", "protocolBinding", "protocolVersion"];
const PUBLIC_CAPABILITIES_ALLOWLIST: &[&str] = &[
    "streaming",
    "pushNotifications",
    "extensions",
    "extendedAgentCard",
];
const PUBLIC_SKILL_ALLOWLIST: &[&str] = &["id", "name", FIELD_DESCRIPTION, "tags"];
const JWS_PROTECTED_ALLOWLIST: &[&str] = &[FIELD_ALG, FIELD_KID];

/// Errors returned by public Agent Card canonicalization and JWS operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardJwsError {
    /// JCS canonicalization failed (including float or depth rejection).
    Jcs(JcsError),
    /// Public card contained a non-allowlisted or structurally invalid field.
    AllowlistViolation(String),
    /// `kid` was empty, too long, or contained control characters.
    InvalidKid,
    /// Protected JWS header was not valid UTF-8 JSON object or failed checks.
    InvalidProtectedHeader(String),
    /// Forbidden header key (`jwk`, `jku`, `x5u`, `x5c`, etc.) or unprotected header.
    ForbiddenHeaderParameter(String),
    /// `alg` was missing or anything other than `EdDSA` (including `none`).
    UnsupportedAlgorithm(String),
    /// Base64url decoding failed or used non-canonical encoding/padding.
    InvalidBase64(String),
    /// Signature bytes were not 64 bytes or failed strict Ed25519 verification.
    InvalidSignature,
    /// Key resolver did not recognize the `kid`.
    UnknownKeyId(String),
    /// Signed card had no `signatures` entries.
    MissingSignature,
    /// Signed card carried more than [`MAX_AGENT_CARD_SIGNATURES`] entries.
    TooManySignatures(usize),
    /// Multiple signatures referenced the same `kid`.
    DuplicateKeyId(String),
    /// Raw JSON input contained a duplicate object key.
    DuplicateJsonKey(String),
    /// Base URL failed strict RFC 3986 validation.
    InvalidPublicUrl,
}

impl fmt::Display for CardJwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Jcs(e) => write!(f, "{e}"),
            Self::AllowlistViolation(msg) => write!(f, "public agent card allowlist: {msg}"),
            Self::InvalidKid => write!(f, "invalid JWS kid"),
            Self::InvalidProtectedHeader(msg) => write!(f, "invalid JWS protected header: {msg}"),
            Self::ForbiddenHeaderParameter(key) => {
                write!(f, "forbidden JWS header parameter: {key}")
            }
            Self::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported JWS alg {alg:?}; only EdDSA is allowed")
            }
            Self::InvalidBase64(field) => write!(f, "invalid canonical base64url in {field}"),
            Self::InvalidSignature => write!(f, "Ed25519 JWS signature verification failed"),
            Self::UnknownKeyId(kid) => write!(f, "unknown enrolled JWS kid: {kid}"),
            Self::MissingSignature => write!(f, "signed agent card has no signatures"),
            Self::TooManySignatures(n) => {
                write!(
                    f,
                    "signed agent card has {n} signatures (max {MAX_AGENT_CARD_SIGNATURES})"
                )
            }
            Self::DuplicateKeyId(kid) => write!(f, "duplicate JWS kid on agent card: {kid}"),
            Self::DuplicateJsonKey(key) => write!(f, "duplicate JSON key in agent card: {key}"),
            Self::InvalidPublicUrl => write!(f, "invalid public agent card base URL"),
        }
    }
}

impl std::error::Error for CardJwsError {}

impl From<JcsError> for CardJwsError {
    fn from(value: JcsError) -> Self {
        Self::Jcs(value)
    }
}

/// Model for the authenticated `GetExtendedAgentCard` response carrying
/// tenant/fleet-specific skills that are never emitted on the public card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtendedAgentCardResponse {
    /// Authenticated extended Agent Card.
    pub card: AgentCard,
}

/// Build the strict, leak-free public Agent Card for `base`.
///
/// # Errors
///
/// Returns [`A2aError`] (`-32602`) when `base` fails [`valid_public_url`].
pub fn public_agent_card(base: &str) -> Result<AgentCard, A2aError> {
    let valid = valid_public_url(base)
        .ok_or_else(|| A2aError::invalid_params("public agent card base URL is invalid"))?;
    Ok(agent_card(&valid))
}

/// Build the authenticated `GetExtendedAgentCard` card carrying caller-scoped
/// extra skills without mutating [`public_agent_card`].
///
/// # Errors
///
/// Returns [`A2aError`] (`-32602`) when `base` fails [`valid_public_url`].
pub fn extended_agent_card(
    base: &str,
    extra_skills: Vec<AgentSkill>,
) -> Result<AgentCard, A2aError> {
    let valid = valid_public_url(base)
        .ok_or_else(|| A2aError::invalid_params("extended agent card base URL is invalid"))?;
    let mut card = agent_card(&valid);
    card.capabilities.extended_agent_card = Some(true);
    card.skills.extend(extra_skills);
    Ok(card)
}

fn check_allowed_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), CardJwsError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(CardJwsError::AllowlistViolation(format!(
                "disallowed field {ctx}.{key}"
            )));
        }
    }
    Ok(())
}

/// Validate a card against the strict public allowlist (stripping `signatures`)
/// and return its RFC 8785 JCS canonical bytes.
///
/// # Errors
///
/// Returns [`CardJwsError::AllowlistViolation`] if any disallowed field is
/// present, [`CardJwsError::InvalidPublicUrl`] if any interface URL lacks a
/// valid `http(s)` origin, or [`CardJwsError::Jcs`] if any float is present.
pub fn public_agent_card_jcs(card: &AgentCard) -> Result<Vec<u8>, CardJwsError> {
    let mut value = to_value(card).map_err(|e| JcsError::Serialize(e.message))?;
    let Some(obj) = value.as_object_mut() else {
        return Err(CardJwsError::AllowlistViolation(
            "card must serialize to a JSON object".to_string(),
        ));
    };
    obj.remove(FIELD_SIGNATURES);
    check_allowed_keys(obj, PUBLIC_CARD_ALLOWLIST, "card")?;

    if let Some(ifaces) = obj
        .get(FIELD_SUPPORTED_INTERFACES)
        .and_then(Value::as_array)
    {
        for iface in ifaces {
            let Some(iobj) = iface.as_object() else {
                return Err(CardJwsError::AllowlistViolation(
                    "supportedInterfaces entry must be an object".to_string(),
                ));
            };
            check_allowed_keys(iobj, PUBLIC_INTERFACE_ALLOWLIST, "supportedInterfaces[]")?;
            let url = iobj.get("url").and_then(Value::as_str).ok_or_else(|| {
                CardJwsError::AllowlistViolation("supportedInterfaces[].url missing".to_string())
            })?;
            let origin = url
                .strip_suffix(super::A2A_RPC_PATH)
                .ok_or(CardJwsError::InvalidPublicUrl)?;
            if valid_public_url(origin).as_deref() != Some(origin) {
                return Err(CardJwsError::InvalidPublicUrl);
            }
        }
    }
    if let Some(caps) = obj.get(FIELD_CAPABILITIES).and_then(Value::as_object) {
        check_allowed_keys(caps, PUBLIC_CAPABILITIES_ALLOWLIST, FIELD_CAPABILITIES)?;
    }
    if let Some(skills) = obj.get(FIELD_SKILLS).and_then(Value::as_array) {
        for skill in skills {
            let Some(sobj) = skill.as_object() else {
                return Err(CardJwsError::AllowlistViolation(
                    "skills entry must be an object".to_string(),
                ));
            };
            check_allowed_keys(sobj, PUBLIC_SKILL_ALLOWLIST, "skills[]")?;
        }
    }
    Ok(canonical_jcs_bytes(&value)?)
}

fn validate_kid(kid: &str) -> Result<(), CardJwsError> {
    if kid.is_empty() || kid.len() > MAX_JWS_KID_LEN || kid.chars().any(char::is_control) {
        return Err(CardJwsError::InvalidKid);
    }
    Ok(())
}

fn decode_b64url_strict(raw: &str, field: &str) -> Result<Vec<u8>, CardJwsError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| CardJwsError::InvalidBase64(field.to_string()))?;
    // Reject non-canonical trailing bits / alternate encodings.
    if URL_SAFE_NO_PAD.encode(&bytes) != raw {
        return Err(CardJwsError::InvalidBase64(field.to_string()));
    }
    Ok(bytes)
}

#[derive(Serialize)]
struct ProtectedHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

fn signing_input(protected_b64: &str, payload_jcs: &[u8]) -> Vec<u8> {
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_jcs);
    let mut input = Vec::with_capacity(protected_b64.len() + 1 + payload_b64.len());
    input.extend_from_slice(protected_b64.as_bytes());
    input.push(b'.');
    input.extend_from_slice(payload_b64.as_bytes());
    input
}

/// Produce a detached RFC 7515 / RFC 7797 JWS signature over the strict JCS
/// canonical bytes of `card`, pinned to `alg = "EdDSA"` and `kid`.
///
/// # Errors
///
/// Returns [`CardJwsError`] if `kid` is invalid or `card` fails strict public
/// canonicalization.
pub fn sign_agent_card(
    card: &AgentCard,
    kid: &str,
    signing_key: &SigningKey,
) -> Result<AgentCardSignature, CardJwsError> {
    validate_kid(kid)?;
    let payload_jcs = public_agent_card_jcs(card)?;
    let protected_jcs = to_jcs_bytes(&ProtectedHeader {
        alg: JWS_ALG_EDDSA,
        kid,
    })?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(&protected_jcs);
    let input = signing_input(&protected_b64, &payload_jcs);
    let sig = signing_key.sign(&input);
    Ok(AgentCardSignature {
        protected: protected_b64,
        signature: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        header: None,
    })
}

/// Sign `card` and append the resulting [`AgentCardSignature`] to `card.signatures`.
///
/// # Errors
///
/// Propagates errors from [`sign_agent_card`].
pub fn attach_agent_card_signature(
    card: &mut AgentCard,
    kid: &str,
    signing_key: &SigningKey,
) -> Result<AgentCardSignature, CardJwsError> {
    let sig = sign_agent_card(card, kid, signing_key)?;
    card.signatures
        .get_or_insert_with(Vec::new)
        .push(sig.clone());
    Ok(sig)
}

/// Produce a detached RFC 7515 / RFC 7797 JWS signature over the strict JCS
/// canonical bytes of `card`, pinned to `alg = "ML-DSA-87"` and `kid` (`#10881`).
///
/// `sign_fn` receives the exact JWS signing input (`base64url(protected) || '.' || base64url(jcs(card))`)
/// and must return a raw 4,627-byte FIPS 204 ML-DSA-87 signature.
///
/// # Errors
///
/// Returns [`CardJwsError`] if `kid` is invalid, `card` fails strict public
/// canonicalization, or `sign_fn` fails / returns a non-4,627-byte signature.
pub fn sign_agent_card_mldsa87<F>(
    card: &AgentCard,
    kid: &str,
    sign_fn: F,
) -> Result<AgentCardSignature, CardJwsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    validate_kid(kid)?;
    let payload_jcs = public_agent_card_jcs(card)?;
    let protected_jcs = to_jcs_bytes(&ProtectedHeader {
        alg: JWS_ALG_MLDSA87,
        kid,
    })?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(&protected_jcs);
    let input = signing_input(&protected_b64, &payload_jcs);
    let sig_bytes = sign_fn(&input).map_err(|_| CardJwsError::InvalidSignature)?;
    if sig_bytes.len() != super::attestation::A2A_MLDSA87_SIGNATURE_LEN {
        return Err(CardJwsError::InvalidSignature);
    }
    Ok(AgentCardSignature {
        protected: protected_b64,
        signature: URL_SAFE_NO_PAD.encode(&sig_bytes),
        header: None,
    })
}

/// Sign `card` with FIPS 204 ML-DSA-87 (`alg = "ML-DSA-87"`) and append the
/// detached [`AgentCardSignature`] to `card.signatures` (`#10881`).
///
/// # Errors
///
/// Propagates errors from [`sign_agent_card_mldsa87`].
pub fn attach_agent_card_signature_mldsa87<F>(
    card: &mut AgentCard,
    kid: &str,
    sign_fn: F,
) -> Result<AgentCardSignature, CardJwsError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    let sig = sign_agent_card_mldsa87(card, kid, sign_fn)?;
    card.signatures
        .get_or_insert_with(Vec::new)
        .push(sig.clone());
    Ok(sig)
}

/// Pinned JWS algorithms accepted on A2A Agent Cards (`#10882` Kani + Lean 4 Trust Kernel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedJwsAlg {
    /// Classical Ed25519 (`"EdDSA"`).
    EdDsa,
    /// Post-quantum FIPS 204 ML-DSA-87 (`"ML-DSA-87"`).
    MlDsa87,
}

/// Zero-allocation byte-level JWS `alg` classifier (`#10882` Kani + Lean 4
/// Trust Kernel — called directly by [`classify_jws_alg`] so Kani can prove
/// fail-closed rejection symbolically across ALL arbitrary byte slices).
#[must_use]
pub const fn classify_jws_alg_bytes(raw: &[u8]) -> Option<PinnedJwsAlg> {
    if raw.len() == 5
        && raw[0] == b'E'
        && raw[1] == b'd'
        && raw[2] == b'D'
        && raw[3] == b'S'
        && raw[4] == b'A'
    {
        return Some(PinnedJwsAlg::EdDsa);
    }
    if raw.len() == 9
        && raw[0] == b'M'
        && raw[1] == b'L'
        && raw[2] == b'-'
        && raw[3] == b'D'
        && raw[4] == b'S'
        && raw[5] == b'A'
        && raw[6] == b'-'
        && raw[7] == b'8'
        && raw[8] == b'7'
    {
        return Some(PinnedJwsAlg::MlDsa87);
    }
    None
}

/// Strictly classify a JWS `alg` header string (`"EdDSA"` or `"ML-DSA-87"` ONLY;
/// `"none"` and all other values fail closed with `UnsupportedAlgorithm`).
///
/// # Errors
///
/// Returns [`CardJwsError::UnsupportedAlgorithm`] for any unlisted `alg`.
pub fn classify_jws_alg(raw: &str) -> Result<PinnedJwsAlg, CardJwsError> {
    classify_jws_alg_bytes(raw.as_bytes())
        .ok_or_else(|| CardJwsError::UnsupportedAlgorithm(raw.to_string()))
}

const ERR_PROTECTED_NOT_OBJ: &str = "protected header must be a JSON object";
const ERR_PROTECTED_NOT_JCS: &str = "protected header must be RFC 8785 JCS canonical";

fn invalid_card_json(e: &serde_json::Error) -> CardJwsError {
    CardJwsError::AllowlistViolation(format!("invalid AgentCard JSON: {e}"))
}

/// Verify that selective Agent Card verification satisfied every required
/// algorithm pin (`#10882` Kani + Lean 4 Trust Kernel).
///
/// Fail-closed (#10882 Round-1 3x3 audit, Voter 1C): at least one algorithm
/// pin (`require_ed25519 || require_mldsa87`) MUST be required; `(false, false)`
/// is refused so zero-signature acceptance is structurally impossible.
///
/// # Errors
///
/// Returns [`CardJwsError::MissingSignature`] if neither algorithm is required
/// or a required algorithm did not verify at least once.
pub const fn check_selective_card_verified(
    require_ed25519: bool,
    require_mldsa87: bool,
    verified_ed25519: usize,
    verified_mldsa87: usize,
) -> Result<(), CardJwsError> {
    if !require_ed25519 && !require_mldsa87 {
        return Err(CardJwsError::MissingSignature);
    }
    if require_ed25519 && verified_ed25519 == 0 {
        return Err(CardJwsError::MissingSignature);
    }
    if require_mldsa87 && verified_mldsa87 == 0 {
        return Err(CardJwsError::MissingSignature);
    }
    Ok(())
}

/// Verified detached Agent Card JWS entry naming both `alg` and `kid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCardSignature {
    /// Verified JWS algorithm (`"EdDSA"` or `"ML-DSA-87"`).
    pub alg: &'static str,
    /// Verified enrolled key identifier.
    pub kid: String,
}

/// Strict JSON value deserializer that rejects duplicate object keys at any
/// nesting depth and bounds container depth at [`MAX_JCS_DEPTH`].
impl<'de> serde::de::DeserializeSeed<'de> for NoDupSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDupVisitor { depth: self.depth })
    }
}

struct NoDupSeed {
    depth: usize,
}

struct NoDupVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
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

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeded maximum of {MAX_JCS_DEPTH}"
            )));
        }
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(NoDupSeed {
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= MAX_JCS_DEPTH {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeded maximum of {MAX_JCS_DEPTH}"
            )));
        }
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom(format!("DUP_KEY:{key}")));
            }
            let val = map.next_value_seed(NoDupSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

fn parse_json_no_duplicates(raw: &[u8]) -> Result<Value, CardJwsError> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    let seed = NoDupSeed { depth: 0 };
    let val = serde::de::DeserializeSeed::deserialize(seed, &mut de).map_err(|e| {
        let msg = e.to_string();
        if let Some(rest) = msg.strip_prefix("DUP_KEY:") {
            let key = rest.split(" at line ").next().unwrap_or(rest);
            CardJwsError::DuplicateJsonKey(key.to_string())
        } else if msg.contains("depth exceeded") {
            CardJwsError::Jcs(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))
        } else {
            CardJwsError::InvalidProtectedHeader(msg)
        }
    })?;
    de.end()
        .map_err(|e| CardJwsError::InvalidProtectedHeader(e.to_string()))?;
    Ok(val)
}

/// Verify a detached JWS [`AgentCardSignature`] over `card`'s strict JCS bytes.
///
/// Fail-closed checks:
/// - Unprotected `header` MUST be absent (`None`; even an empty `{}` is rejected).
/// - `protected` MUST be canonical unpadded base64url of an RFC 8785 JCS JSON
///   object without duplicate keys containing ONLY `alg` (`"EdDSA"`) and valid `kid`.
/// - Explicitly rejects `alg: "none"`, `jwk`, `jku`, `x5u`, `x5c`, `x5t`,
///   `x5t#S256`, `crit`, `b64`, and any unknown parameter.
/// - `kid` MUST resolve to an enrolled Ed25519 [`VerifyingKey`].
/// - `signature` MUST be canonical unpadded base64url of a 64-byte signature
///   passing [`VerifyingKey::verify_strict`].
///
/// # Errors
///
/// Returns the typed [`CardJwsError`] describing the first failed check.
pub fn verify_agent_card_signature(
    card: &AgentCard,
    sig: &AgentCardSignature,
    resolve_key: impl Fn(&str) -> Option<VerifyingKey>,
) -> Result<String, CardJwsError> {
    if let Some(hdr) = &sig.header {
        let key = hdr
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| FIELD_HEADER.to_string());
        return Err(CardJwsError::ForbiddenHeaderParameter(key));
    }
    let protected_bytes = decode_b64url_strict(&sig.protected, FIELD_PROTECTED)?;
    let protected_val = parse_json_no_duplicates(&protected_bytes)?;
    let Some(protected_obj) = protected_val.as_object() else {
        return Err(CardJwsError::InvalidProtectedHeader(
            ERR_PROTECTED_NOT_OBJ.to_string(),
        ));
    };
    for key in protected_obj.keys() {
        if !JWS_PROTECTED_ALLOWLIST.contains(&key.as_str()) {
            return Err(CardJwsError::ForbiddenHeaderParameter(key.clone()));
        }
    }
    // Reject floats or non-canonical protected header encoding.
    let canonical_protected = canonical_jcs_bytes(&protected_val)?;
    if canonical_protected != protected_bytes {
        return Err(CardJwsError::InvalidProtectedHeader(
            ERR_PROTECTED_NOT_JCS.to_string(),
        ));
    }
    let alg = protected_obj
        .get(FIELD_ALG)
        .and_then(Value::as_str)
        .ok_or_else(|| CardJwsError::UnsupportedAlgorithm("<missing>".to_string()))?;
    if alg != JWS_ALG_EDDSA {
        return Err(CardJwsError::UnsupportedAlgorithm(alg.to_string()));
    }
    let kid = protected_obj
        .get(FIELD_KID)
        .and_then(Value::as_str)
        .ok_or(CardJwsError::InvalidKid)?;
    validate_kid(kid)?;
    let key = resolve_key(kid).ok_or_else(|| CardJwsError::UnknownKeyId(kid.to_string()))?;
    let sig_bytes = decode_b64url_strict(&sig.signature, FIELD_SIGNATURE)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CardJwsError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_arr);
    let payload_jcs = public_agent_card_jcs(card)?;
    let input = signing_input(&sig.protected, &payload_jcs);
    key.verify_strict(&input, &signature)
        .map_err(|_| CardJwsError::InvalidSignature)?;
    Ok(kid.to_string())
}

/// Verify every detached JWS entry in `card.signatures` (must be non-empty,
/// bounded by [`MAX_AGENT_CARD_SIGNATURES`], with unique `kid` values) and
/// return the verified `kid` values.
///
/// # Errors
///
/// Returns [`CardJwsError::MissingSignature`], [`CardJwsError::TooManySignatures`],
/// [`CardJwsError::DuplicateKeyId`], or the first verification failure.
pub fn verify_signed_agent_card(
    card: &AgentCard,
    resolve_key: impl Fn(&str) -> Option<VerifyingKey>,
) -> Result<Vec<String>, CardJwsError> {
    let sigs = card
        .signatures
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(CardJwsError::MissingSignature)?;
    if sigs.len() > MAX_AGENT_CARD_SIGNATURES {
        return Err(CardJwsError::TooManySignatures(sigs.len()));
    }
    let mut seen = HashSet::with_capacity(sigs.len());
    let mut kids = Vec::with_capacity(sigs.len());
    for sig in sigs {
        let kid = verify_agent_card_signature(card, sig, &resolve_key)?;
        if !seen.insert(kid.clone()) {
            return Err(CardJwsError::DuplicateKeyId(kid));
        }
        kids.push(kid);
    }
    Ok(kids)
}

/// Parse raw JSON Agent Card bytes rejecting duplicate keys at any nesting
/// depth (before [`AgentCard`] deserialization), then verify every detached JWS
/// signature strictly.
/// Validate a raw JSON Agent Card value before typed deserialization so
/// unknown / attacker-smuggled JSON keys cannot be silently stripped by
/// `serde_json::from_value` prior to detached JWS verification (`#10882` R2).
fn validate_raw_card_json_matches_canonical(
    raw_value: &Value,
    card: &AgentCard,
) -> Result<(), CardJwsError> {
    let Some(obj) = raw_value.as_object() else {
        return Err(CardJwsError::AllowlistViolation(
            "card must be a JSON object".to_string(),
        ));
    };
    if let Some(sigs_val) = obj.get(FIELD_SIGNATURES) {
        let Some(sigs_arr) = sigs_val.as_array() else {
            return Err(CardJwsError::AllowlistViolation(
                "signatures must be an array".to_string(),
            ));
        };
        const JWS_ENTRY_ALLOWLIST: &[&str] = &[FIELD_PROTECTED, FIELD_SIGNATURE];
        for entry in sigs_arr {
            let Some(eobj) = entry.as_object() else {
                return Err(CardJwsError::AllowlistViolation(
                    "signatures[] entry must be an object".to_string(),
                ));
            };
            if eobj.contains_key(FIELD_HEADER) {
                return Err(CardJwsError::ForbiddenHeaderParameter(
                    FIELD_HEADER.to_string(),
                ));
            }
            check_allowed_keys(eobj, JWS_ENTRY_ALLOWLIST, "signatures[]")?;
        }
    }
    let mut stripped = raw_value.clone();
    if let Some(sobj) = stripped.as_object_mut() {
        sobj.remove(FIELD_SIGNATURES);
    }
    let raw_jcs = canonical_jcs_bytes(&stripped)?;
    let card_jcs = public_agent_card_jcs(card)?;
    if raw_jcs != card_jcs {
        return Err(CardJwsError::AllowlistViolation(
            "raw Agent Card JSON contains disallowed or non-canonical fields".to_string(),
        ));
    }
    Ok(())
}

/// Parse raw JSON Agent Card bytes rejecting duplicate keys at any nesting
/// depth, rejecting any smuggled/disallowed JSON fields, and verifying the
/// detached JWS signatures.
///
/// # Errors
///
/// Returns [`CardJwsError::DuplicateJsonKey`] on duplicate JSON keys,
/// [`CardJwsError::AllowlistViolation`] if any unsigned/unknown field is
/// present, [`CardJwsError::Jcs`] if nesting exceeds [`MAX_JCS_DEPTH`], or any
/// error from [`verify_signed_agent_card`].
pub fn verify_raw_agent_card_jws(
    raw: &[u8],
    resolve_key: impl Fn(&str) -> Option<VerifyingKey>,
) -> Result<(AgentCard, Vec<String>), CardJwsError> {
    let value = parse_json_no_duplicates(raw)?;
    let card: AgentCard =
        serde_json::from_value(value.clone()).map_err(|e| invalid_card_json(&e))?;
    validate_raw_card_json_matches_canonical(&value, &card)?;
    let kids = verify_signed_agent_card(&card, resolve_key)?;
    Ok((card, kids))
}

/// Verify a single detached JWS [`AgentCardSignature`] supporting both
/// `EdDSA` (Ed25519) and `ML-DSA-87` (FIPS 204 CNSA 2.0) with strict alg-to-key
/// pinning (`#10881`).
///
/// # Errors
///
/// Returns [`CardJwsError`] on any header, canonicalization, key-lookup, or
/// signature verification failure.
pub fn verify_agent_card_signature_pqc<KE, KP, VP>(
    card: &AgentCard,
    sig: &AgentCardSignature,
    resolve_ed25519: KE,
    resolve_mldsa87: KP,
    verify_mldsa87: VP,
) -> Result<VerifiedCardSignature, CardJwsError>
where
    KE: Fn(&str) -> Option<VerifyingKey>,
    KP: Fn(&str) -> Option<Vec<u8>>,
    VP: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    if let Some(hdr) = &sig.header {
        let key = hdr
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| FIELD_HEADER.to_string());
        return Err(CardJwsError::ForbiddenHeaderParameter(key));
    }
    let protected_bytes = decode_b64url_strict(&sig.protected, FIELD_PROTECTED)?;
    let protected_val = parse_json_no_duplicates(&protected_bytes)?;
    let Some(protected_obj) = protected_val.as_object() else {
        return Err(CardJwsError::InvalidProtectedHeader(
            ERR_PROTECTED_NOT_OBJ.to_string(),
        ));
    };
    for key in protected_obj.keys() {
        if !JWS_PROTECTED_ALLOWLIST.contains(&key.as_str()) {
            return Err(CardJwsError::ForbiddenHeaderParameter(key.clone()));
        }
    }
    let canonical_protected = canonical_jcs_bytes(&protected_val)?;
    if canonical_protected != protected_bytes {
        return Err(CardJwsError::InvalidProtectedHeader(
            ERR_PROTECTED_NOT_JCS.to_string(),
        ));
    }
    let alg = protected_obj
        .get(FIELD_ALG)
        .and_then(Value::as_str)
        .ok_or_else(|| CardJwsError::UnsupportedAlgorithm("<missing>".to_string()))?;
    let kid = protected_obj
        .get(FIELD_KID)
        .and_then(Value::as_str)
        .ok_or(CardJwsError::InvalidKid)?;
    validate_kid(kid)?;
    let sig_bytes = decode_b64url_strict(&sig.signature, FIELD_SIGNATURE)?;
    let payload_jcs = public_agent_card_jcs(card)?;
    let input = signing_input(&sig.protected, &payload_jcs);

    match classify_jws_alg(alg)? {
        PinnedJwsAlg::EdDsa => {
            let key =
                resolve_ed25519(kid).ok_or_else(|| CardJwsError::UnknownKeyId(kid.to_string()))?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| CardJwsError::InvalidSignature)?;
            let signature = Signature::from_bytes(&sig_arr);
            key.verify_strict(&input, &signature)
                .map_err(|_| CardJwsError::InvalidSignature)?;
            Ok(VerifiedCardSignature {
                alg: JWS_ALG_EDDSA,
                kid: kid.to_string(),
            })
        }
        PinnedJwsAlg::MlDsa87 => {
            let pk =
                resolve_mldsa87(kid).ok_or_else(|| CardJwsError::UnknownKeyId(kid.to_string()))?;
            if pk.len() != super::attestation::A2A_MLDSA87_PUBLIC_KEY_LEN
                || sig_bytes.len() != super::attestation::A2A_MLDSA87_SIGNATURE_LEN
            {
                return Err(CardJwsError::InvalidSignature);
            }
            if !verify_mldsa87(&pk, &input, &sig_bytes) {
                return Err(CardJwsError::InvalidSignature);
            }
            Ok(VerifiedCardSignature {
                alg: JWS_ALG_MLDSA87,
                kid: kid.to_string(),
            })
        }
    }
}

/// Verify every detached JWS entry in `card.signatures` supporting `EdDSA` and
/// `ML-DSA-87` (`#10881`). Rejects duplicate `kid`s, unknown `alg`s, and
/// forged signatures fail-closed.
///
/// # Errors
///
/// Returns [`CardJwsError`] on the first failed check.
pub fn verify_signed_agent_card_pqc<KE, KP, VP>(
    card: &AgentCard,
    resolve_ed25519: KE,
    resolve_mldsa87: KP,
    verify_mldsa87: VP,
) -> Result<Vec<VerifiedCardSignature>, CardJwsError>
where
    KE: Fn(&str) -> Option<VerifyingKey>,
    KP: Fn(&str) -> Option<Vec<u8>>,
    VP: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    let sigs = card
        .signatures
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(CardJwsError::MissingSignature)?;
    if sigs.len() > MAX_AGENT_CARD_SIGNATURES {
        return Err(CardJwsError::TooManySignatures(sigs.len()));
    }
    let mut seen = HashSet::with_capacity(sigs.len());
    let mut out = Vec::with_capacity(sigs.len());
    for sig in sigs {
        let verified = verify_agent_card_signature_pqc(
            card,
            sig,
            &resolve_ed25519,
            &resolve_mldsa87,
            &verify_mldsa87,
        )?;
        if !seen.insert(verified.kid.clone()) {
            return Err(CardJwsError::DuplicateKeyId(verified.kid));
        }
        out.push(verified);
    }
    Ok(out)
}

/// Parse raw JSON Agent Card bytes rejecting duplicate keys at any nesting
/// depth and verifying every detached JWS signature (`EdDSA` and `ML-DSA-87`)
/// whose algorithm is enabled by the caller (`#10881`).
///
/// - When `require_ed25519` is `true`, EVERY `EdDSA` signature MUST verify and
///   at least one `EdDSA` signature MUST be present.
/// - When `require_mldsa87` is `true`, EVERY `ML-DSA-87` signature MUST verify
///   and at least one `ML-DSA-87` signature MUST be present.
/// - Duplicate JSON keys, duplicate `kid`s, forbidden header parameters,
///   non-canonical protected headers, and unknown `alg` values (`none`, `HS256`,
///   etc.) are ALWAYS refused fail-closed on every entry.
///
/// # Errors
///
/// Returns [`CardJwsError`] on any parse, structural, duplicate-key, algorithm,
/// missing-required-algorithm, or cryptographic verification failure.
pub fn verify_raw_agent_card_jws_pqc_selective<KE, KP, VP>(
    raw: &[u8],
    require_ed25519: bool,
    require_mldsa87: bool,
    resolve_ed25519: KE,
    resolve_mldsa87: KP,
    verify_mldsa87: VP,
) -> Result<(AgentCard, Vec<VerifiedCardSignature>), CardJwsError>
where
    KE: Fn(&str) -> Option<VerifyingKey>,
    KP: Fn(&str) -> Option<Vec<u8>>,
    VP: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    if !require_ed25519 && !require_mldsa87 {
        return Err(CardJwsError::MissingSignature);
    }
    let value = parse_json_no_duplicates(raw)?;
    let mut card: AgentCard =
        serde_json::from_value(value.clone()).map_err(|e| invalid_card_json(&e))?;
    validate_raw_card_json_matches_canonical(&value, &card)?;
    let sigs = card
        .signatures
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(CardJwsError::MissingSignature)?;
    if sigs.len() > MAX_AGENT_CARD_SIGNATURES {
        return Err(CardJwsError::TooManySignatures(sigs.len()));
    }
    let mut seen_kids = HashSet::with_capacity(sigs.len());
    let mut verified = Vec::with_capacity(sigs.len());
    let mut verified_sigs = Vec::with_capacity(sigs.len());
    for sig in sigs {
        if let Some(hdr) = &sig.header {
            let key = hdr
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| FIELD_HEADER.to_string());
            return Err(CardJwsError::ForbiddenHeaderParameter(key));
        }
        let protected_bytes = decode_b64url_strict(&sig.protected, FIELD_PROTECTED)?;
        let protected_val = parse_json_no_duplicates(&protected_bytes)?;
        let Some(protected_obj) = protected_val.as_object() else {
            return Err(CardJwsError::InvalidProtectedHeader(
                ERR_PROTECTED_NOT_OBJ.to_string(),
            ));
        };
        for key in protected_obj.keys() {
            if !JWS_PROTECTED_ALLOWLIST.contains(&key.as_str()) {
                return Err(CardJwsError::ForbiddenHeaderParameter(key.clone()));
            }
        }
        if canonical_jcs_bytes(&protected_val)? != protected_bytes {
            return Err(CardJwsError::InvalidProtectedHeader(
                ERR_PROTECTED_NOT_JCS.to_string(),
            ));
        }
        let alg = protected_obj
            .get(FIELD_ALG)
            .and_then(Value::as_str)
            .ok_or_else(|| CardJwsError::UnsupportedAlgorithm("<missing>".to_string()))?;
        let kid = protected_obj
            .get(FIELD_KID)
            .and_then(Value::as_str)
            .ok_or(CardJwsError::InvalidKid)?;
        validate_kid(kid)?;
        if !seen_kids.insert(kid.to_string()) {
            return Err(CardJwsError::DuplicateKeyId(kid.to_string()));
        }
        match classify_jws_alg(alg)? {
            PinnedJwsAlg::EdDsa if !require_ed25519 => {
                // Validate strict canonical base64url + exact 64-byte Ed25519 length
                // even on skipped sibling entries; exclude unverified sibling from
                // the returned `card.signatures` so MITMs cannot smuggle payloads.
                let raw_sig = decode_b64url_strict(&sig.signature, FIELD_SIGNATURE)?;
                if raw_sig.len() != 64 {
                    return Err(CardJwsError::InvalidSignature);
                }
            }
            PinnedJwsAlg::MlDsa87 if !require_mldsa87 => {
                // Validate strict canonical base64url + exact FIPS 204 ML-DSA-87
                // length on skipped sibling entries; exclude unverified sibling from
                // the returned `card.signatures`.
                let raw_sig = decode_b64url_strict(&sig.signature, FIELD_SIGNATURE)?;
                if raw_sig.len() != super::attestation::A2A_MLDSA87_SIGNATURE_LEN {
                    return Err(CardJwsError::InvalidSignature);
                }
            }
            PinnedJwsAlg::EdDsa | PinnedJwsAlg::MlDsa87 => {
                let v = verify_agent_card_signature_pqc(
                    &card,
                    sig,
                    &resolve_ed25519,
                    &resolve_mldsa87,
                    &verify_mldsa87,
                )?;
                verified.push(v);
                verified_sigs.push(sig.clone());
            }
        }
    }
    let verified_ed = verified.iter().filter(|v| v.alg == JWS_ALG_EDDSA).count();
    let verified_pq = verified.iter().filter(|v| v.alg == JWS_ALG_MLDSA87).count();
    check_selective_card_verified(require_ed25519, require_mldsa87, verified_ed, verified_pq)?;
    card.signatures = Some(verified_sigs);
    Ok((card, verified))
}

/// Parse raw JSON Agent Card bytes rejecting duplicate keys and verify every
/// detached JWS signature (`EdDSA` and `ML-DSA-87`) strictly (`#10881`).
///
/// # Errors
///
/// Returns [`CardJwsError`] on parse, canonicalization, or verification failure.
pub fn verify_raw_agent_card_jws_pqc<KE, KP, VP>(
    raw: &[u8],
    resolve_ed25519: KE,
    resolve_mldsa87: KP,
    verify_mldsa87: VP,
) -> Result<(AgentCard, Vec<VerifiedCardSignature>), CardJwsError>
where
    KE: Fn(&str) -> Option<VerifyingKey>,
    KP: Fn(&str) -> Option<Vec<u8>>,
    VP: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    let value = parse_json_no_duplicates(raw)?;
    let card: AgentCard =
        serde_json::from_value(value.clone()).map_err(|e| invalid_card_json(&e))?;
    validate_raw_card_json_matches_canonical(&value, &card)?;
    let verified =
        verify_signed_agent_card_pqc(&card, resolve_ed25519, resolve_mldsa87, verify_mldsa87)?;
    Ok((card, verified))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AgentCapabilities, AgentInterface};
    use serde_json::json;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn forge_header(card: &AgentCard, header: &Value, key: &SigningKey) -> AgentCardSignature {
        let protected_b64 = URL_SAFE_NO_PAD.encode(canonical_jcs_bytes(header).expect("jcs"));
        let payload_jcs = public_agent_card_jcs(card).expect("payload jcs");
        let input = signing_input(&protected_b64, &payload_jcs);
        AgentCardSignature {
            protected: protected_b64,
            signature: URL_SAFE_NO_PAD.encode(key.sign(&input).to_bytes()),
            header: None,
        }
    }

    #[test]
    fn sign_and_verify_round_trip_and_tamper_fails() {
        let sk = test_key(7);
        let vk = sk.verifying_key();
        let mut card = public_agent_card("https://agent.example").expect("public card");
        let sig = attach_agent_card_signature(&mut card, "key-2026-01", &sk).expect("sign");
        assert!(sig.header.is_none());

        let kids = verify_signed_agent_card(&card, |k| (k == "key-2026-01").then_some(vk))
            .expect("verify");
        assert_eq!(kids, vec!["key-2026-01"]);

        let mut tampered = card.clone();
        tampered.description.push_str(" tampered");
        let err = verify_signed_agent_card(&tampered, |k| (k == "key-2026-01").then_some(vk))
            .expect_err("tampered must fail");
        assert_eq!(err, CardJwsError::InvalidSignature);

        let err = verify_signed_agent_card(&card, |_| None).expect_err("unknown kid");
        assert_eq!(err, CardJwsError::UnknownKeyId("key-2026-01".to_string()));
    }

    #[test]
    fn rejects_alg_none_jwk_jku_x5u_and_unprotected_headers() {
        let sk = test_key(9);
        let vk = sk.verifying_key();
        let card = public_agent_card("https://agent.example").expect("public card");

        for (bad_hdr, want_prefix) in [
            (json!({"alg": "none", "kid": "k1"}), "unsupported JWS alg"),
            (json!({"alg": "HS256", "kid": "k1"}), "unsupported JWS alg"),
            (
                json!({"alg": "EdDSA", "kid": "k1", "jwk": {"kty": "OKP"}}),
                "forbidden JWS header parameter: jwk",
            ),
            (
                json!({"alg": "EdDSA", "kid": "k1", "jku": "https://evil.example/jwks"}),
                "forbidden JWS header parameter: jku",
            ),
            (
                json!({"alg": "EdDSA", "kid": "k1", "x5u": "https://evil.example/cert"}),
                "forbidden JWS header parameter: x5u",
            ),
            (
                json!({"alg": "EdDSA", "kid": "k1", "b64": false}),
                "forbidden JWS header parameter: b64",
            ),
            (json!({"alg": "EdDSA", "kid": ""}), "invalid JWS kid"),
        ] {
            let forged = forge_header(&card, &bad_hdr, &sk);
            let err = verify_agent_card_signature(&card, &forged, |_| Some(vk))
                .expect_err("must reject forbidden header");
            assert!(err.to_string().contains(want_prefix), "got: {err}");
        }

        let mut with_hdr = sign_agent_card(&card, "k1", &sk).expect("sign");
        with_hdr.header = Some([("jku".to_string(), json!("https://evil"))].into());
        let err = verify_agent_card_signature(&card, &with_hdr, |_| Some(vk))
            .expect_err("unprotected header forbidden");
        assert!(matches!(err, CardJwsError::ForbiddenHeaderParameter(_)));
    }

    #[test]
    fn rejects_non_canonical_protected_header_and_bad_base64() {
        let sk = test_key(11);
        let vk = sk.verifying_key();
        let card = public_agent_card("https://agent.example").expect("public card");

        let raw_unsorted = br#"{"kid":"k1","alg":"EdDSA"}"#;
        let bad = AgentCardSignature {
            protected: URL_SAFE_NO_PAD.encode(raw_unsorted),
            signature: URL_SAFE_NO_PAD.encode([0u8; 64]),
            header: None,
        };
        let err = verify_agent_card_signature(&card, &bad, |_| Some(vk)).expect_err("unsorted");
        assert!(matches!(err, CardJwsError::InvalidProtectedHeader(_)));

        let padded = AgentCardSignature {
            protected: format!(
                "{}==",
                URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"k1"}"#)
            ),
            signature: URL_SAFE_NO_PAD.encode([0u8; 64]),
            header: None,
        };
        let err = verify_agent_card_signature(&card, &padded, |_| Some(vk)).expect_err("padded");
        assert!(matches!(err, CardJwsError::InvalidBase64(_)));

        let short_sig = AgentCardSignature {
            protected: URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"k1"}"#),
            signature: URL_SAFE_NO_PAD.encode([0u8; 63]),
            header: None,
        };
        let err = verify_agent_card_signature(&card, &short_sig, |_| Some(vk)).expect_err("short");
        assert_eq!(err, CardJwsError::InvalidSignature);

        let err = verify_signed_agent_card(&card, |_| Some(vk)).expect_err("missing sig");
        assert_eq!(err, CardJwsError::MissingSignature);
    }

    #[test]
    fn allowlist_rejects_leaked_fields_and_invalid_urls() {
        assert!(public_agent_card("https://evil.example/subpath").is_err());
        assert!(extended_agent_card("not-a-url", vec![]).is_err());

        let mut leaky = public_agent_card("https://agent.example").expect("card");
        leaky.documentation_url = Some("https://internal.local/docs".to_string());
        let err = public_agent_card_jcs(&leaky).expect_err("doc url must fail allowlist");
        assert!(matches!(err, CardJwsError::AllowlistViolation(_)));

        let mut leaky_skill = public_agent_card("https://agent.example").expect("card");
        leaky_skill.skills[0].examples = Some(vec!["tenant=acme".to_string()]);
        let err = public_agent_card_jcs(&leaky_skill).expect_err("examples must fail allowlist");
        assert!(matches!(err, CardJwsError::AllowlistViolation(_)));

        let bad_iface = AgentCard {
            supported_interfaces: vec![AgentInterface::new("ftp://bad/x", "JSONRPC")],
            capabilities: AgentCapabilities {
                streaming: Some(false),
                push_notifications: Some(false),
                extensions: Some(Vec::new()),
                extended_agent_card: Some(false),
            },
            ..public_agent_card("https://agent.example").expect("card")
        };
        assert_eq!(
            public_agent_card_jcs(&bad_iface),
            Err(CardJwsError::InvalidPublicUrl)
        );
    }

    #[test]
    fn extended_agent_card_carries_extra_skills_separately() {
        let extra = AgentSkill {
            id: "tenant-fleet".to_string(),
            name: "Tenant fleet".to_string(),
            description: "Authenticated fleet skill.".to_string(),
            tags: vec!["fleet".to_string()],
            examples: None,
            input_modes: None,
            output_modes: None,
            security_requirements: None,
        };
        let pub_card = public_agent_card("https://agent.example").expect("public");
        let ext = extended_agent_card("https://agent.example", vec![extra]).expect("extended");
        let resp = ExtendedAgentCardResponse { card: ext };
        assert_eq!(pub_card.capabilities.extended_agent_card, Some(false));
        assert_eq!(pub_card.skills.len(), 1);
        assert_eq!(resp.card.capabilities.extended_agent_card, Some(true));
        assert_eq!(resp.card.skills.len(), 2);
        assert_eq!(resp.card.skills[1].id, "tenant-fleet");
    }

    #[test]
    fn rejects_empty_unprotected_header_sig_cap_and_duplicate_kid() {
        let sk1 = test_key(11);
        let vk1 = sk1.verifying_key();
        let sk2 = test_key(22);
        let vk2 = sk2.verifying_key();
        let mut card = public_agent_card("https://agent.example").expect("card");
        let mut sig = attach_agent_card_signature(&mut card, "k1", &sk1).expect("sign");

        // Even an empty unprotected header `{}` must be rejected.
        sig.header = Some(std::collections::HashMap::new());
        let err = verify_agent_card_signature(&card, &sig, |_| Some(vk1))
            .expect_err("empty header must fail");
        assert_eq!(
            err,
            CardJwsError::ForbiddenHeaderParameter("header".to_string())
        );

        // Duplicate kid across two signatures must be rejected.
        let mut dup = public_agent_card("https://agent.example").expect("card");
        attach_agent_card_signature(&mut dup, "k1", &sk1).expect("s1");
        attach_agent_card_signature(&mut dup, "k1", &sk1).expect("s2");
        let err = verify_signed_agent_card(&dup, |k| (k == "k1").then_some(vk1))
            .expect_err("duplicate kid must fail");
        assert_eq!(err, CardJwsError::DuplicateKeyId("k1".to_string()));

        // Signature count > MAX_AGENT_CARD_SIGNATURES must be rejected.
        let mut many = public_agent_card("https://agent.example").expect("card");
        for i in 0..=MAX_AGENT_CARD_SIGNATURES {
            attach_agent_card_signature(&mut many, &format!("k-{i}"), &sk2).expect("s");
        }
        let err = verify_signed_agent_card(&many, |_| Some(vk2))
            .expect_err("exceeding sig cap must fail");
        assert_eq!(
            err,
            CardJwsError::TooManySignatures(MAX_AGENT_CARD_SIGNATURES + 1)
        );
    }

    #[test]
    fn verify_raw_agent_card_jws_accepts_valid_and_rejects_duplicate_keys() {
        let sk = test_key(33);
        let vk = sk.verifying_key();
        let mut card = public_agent_card("https://agent.example").expect("card");
        attach_agent_card_signature(&mut card, "k-raw", &sk).expect("sign");
        let raw = serde_json::to_vec(&card).expect("serialize");

        let (parsed, kids) =
            verify_raw_agent_card_jws(&raw, |k| (k == "k-raw").then_some(vk)).expect("valid raw");
        assert_eq!(parsed.name, "ai-memory");
        assert_eq!(kids, vec!["k-raw"]);

        // Inject duplicate top-level key before deserialization.
        let raw_str = String::from_utf8(raw).expect("utf8");
        let dup_raw = raw_str.replacen(
            r#""name":"ai-memory""#,
            r#""name":"evil","name":"ai-memory""#,
            1,
        );
        let err = verify_raw_agent_card_jws(dup_raw.as_bytes(), |_| Some(vk))
            .expect_err("duplicate key must fail");
        assert_eq!(err, CardJwsError::DuplicateJsonKey("name".to_string()));

        // Duplicate key inside protected header must also fail.
        let mut dup_hdr_card = public_agent_card("https://agent.example").expect("card");
        let bad_prot = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","alg":"EdDSA","kid":"k-raw"}"#);
        let payload_jcs = public_agent_card_jcs(&dup_hdr_card).expect("jcs");
        let input = signing_input(&bad_prot, &payload_jcs);
        dup_hdr_card.signatures = Some(vec![AgentCardSignature {
            protected: bad_prot,
            signature: URL_SAFE_NO_PAD.encode(sk.sign(&input).to_bytes()),
            header: None,
        }]);
        let err = verify_signed_agent_card(&dup_hdr_card, |_| Some(vk))
            .expect_err("dup protected key must fail");
        assert_eq!(err, CardJwsError::DuplicateJsonKey("alg".to_string()));
    }

    #[test]
    fn card_jws_error_display_and_edge_refusals_cov() {
        let errs = [
            CardJwsError::Jcs(JcsError::Serialize("bad".into())),
            CardJwsError::AllowlistViolation("bad".into()),
            CardJwsError::InvalidKid,
            CardJwsError::InvalidProtectedHeader("bad".into()),
            CardJwsError::ForbiddenHeaderParameter("jwk".into()),
            CardJwsError::UnsupportedAlgorithm("RS256".into()),
            CardJwsError::InvalidBase64("sig".into()),
            CardJwsError::InvalidSignature,
            CardJwsError::UnknownKeyId("k1".into()),
            CardJwsError::MissingSignature,
            CardJwsError::TooManySignatures(99),
            CardJwsError::DuplicateKeyId("k1".into()),
            CardJwsError::DuplicateJsonKey("name".into()),
            CardJwsError::InvalidPublicUrl,
        ];
        for e in &errs {
            assert_ne!(e.to_string(), "");
        }
        assert!(public_agent_card("not-a-url").is_err());
        assert!(extended_agent_card("not-a-url", Vec::new()).is_err());
        assert!(validate_kid("").is_err());
        assert!(validate_kid("bad\nkid").is_err());
        assert!(validate_kid(&"k".repeat(MAX_JWS_KID_LEN + 1)).is_err());
        assert!(decode_b64url_strict("===", "f").is_err());

        let sk = test_key(44);
        let vk = sk.verifying_key();
        // Missing signatures
        let unsigned = public_agent_card("https://agent.example").expect("card");
        assert_eq!(
            verify_signed_agent_card(&unsigned, |_| Some(vk)),
            Err(CardJwsError::MissingSignature)
        );
        // Too many signatures
        let mut many = public_agent_card("https://agent.example").expect("card");
        let sig = sign_agent_card(&many, "k1", &sk).expect("sig");
        many.signatures = Some(vec![sig.clone(); MAX_AGENT_CARD_SIGNATURES + 1]);
        assert!(matches!(
            verify_signed_agent_card(&many, |_| Some(vk)),
            Err(CardJwsError::TooManySignatures(_))
        ));
        // Duplicate kid
        let mut dup_kid = public_agent_card("https://agent.example").expect("card");
        dup_kid.signatures = Some(vec![sig.clone(), sig]);
        assert_eq!(
            verify_signed_agent_card(&dup_kid, |_| Some(vk)),
            Err(CardJwsError::DuplicateKeyId("k1".into()))
        );
        // Unknown kid
        let mut valid_card = public_agent_card("https://agent.example").expect("card");
        attach_agent_card_signature(&mut valid_card, "k-unknown", &sk).expect("attach");
        assert_eq!(
            verify_signed_agent_card(&valid_card, |_| None),
            Err(CardJwsError::UnknownKeyId("k-unknown".into()))
        );
        // Wrong verifying key -> InvalidSignature
        let other_vk = test_key(45).verifying_key();
        assert_eq!(
            verify_signed_agent_card(&valid_card, |_| Some(other_vk)),
            Err(CardJwsError::InvalidSignature)
        );
        // Forbidden header param (jwk) & unsupported alg
        type ErrPred = fn(&CardJwsError) -> bool;
        let hdr_cases: [(&[u8], ErrPred); 4] = [
            (br#"{"alg":"EdDSA","kid":"k1","jwk":{}}"#, |e| {
                matches!(e, CardJwsError::ForbiddenHeaderParameter(_))
            }),
            (br#"{"alg":"RS256","kid":"k1"}"#, |e| {
                matches!(e, CardJwsError::UnsupportedAlgorithm(_))
            }),
            (br#"not-json"#, |e| {
                matches!(e, CardJwsError::InvalidProtectedHeader(_))
            }),
            (br#"[]"#, |e| {
                matches!(e, CardJwsError::InvalidProtectedHeader(_))
            }),
        ];
        for (hdr_json, check_fn) in hdr_cases {
            let mut c = public_agent_card("https://agent.example").expect("card");
            c.signatures = Some(vec![AgentCardSignature {
                protected: URL_SAFE_NO_PAD.encode(hdr_json),
                signature: URL_SAFE_NO_PAD.encode([1u8; 64]),
                header: None,
            }]);
            let err = verify_signed_agent_card(&c, |_| Some(vk)).expect_err("must fail");
            assert!(check_fn(&err), "unexpected err={err:?}");
        }
    }

    #[test]
    fn covers_visitor_types_depth_caps_b64_canonical_and_raw_card_errors() {
        // From<JcsError>
        let from_jcs = CardJwsError::from(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH));
        assert!(matches!(
            from_jcs,
            CardJwsError::Jcs(JcsError::MaxDepthExceeded(_))
        ));

        // Non-canonical base64url trailing bits: "AB" decodes to [0] which re-encodes as "AA".
        assert!(matches!(
            decode_b64url_strict("AB", "sig"),
            Err(CardJwsError::InvalidBase64(_))
        ));

        // Interface URL with valid suffix but invalid origin triggers InvalidPublicUrl.
        let mut bad_iface = public_agent_card("https://agent.example").expect("card");
        bad_iface.supported_interfaces[0].url =
            format!("ftp://not-http.example{}", crate::A2A_RPC_PATH);
        assert_eq!(
            public_agent_card_jcs(&bad_iface),
            Err(CardJwsError::InvalidPublicUrl)
        );

        // NoDupVisitor exercises i64, u64, f64, escaped String (visit_string), unit (null),
        // seq, map, trailing tokens (de.end), and max depth on both arrays and objects.
        let parsed = parse_json_no_duplicates(
            br#"{"neg":-7,"pos":42,"flt":1.5,"esc":"line\nbreak","nil":null,"arr":[true,false]}"#,
        )
        .expect("parse all JSON value types");
        assert_eq!(parsed["neg"], json!(-7));
        assert_eq!(parsed["pos"], json!(42));
        assert_eq!(parsed["esc"], json!("line\nbreak"));
        assert_eq!(parsed["nil"], Value::Null);

        // Non-finite f64 directly via visitor + expecting() method.
        let mut expecting_buf = String::new();
        {
            use serde::de::Visitor as _;
            struct FmtProxy;
            impl fmt::Display for FmtProxy {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    NoDupVisitor { depth: 0 }.expecting(f)
                }
            }
            let _ = std::fmt::write(&mut expecting_buf, format_args!("{FmtProxy}"));
            let nan_res: Result<Value, serde::de::value::Error> =
                NoDupVisitor { depth: 0 }.visit_f64(f64::NAN);
            assert!(nan_res.is_err());
        }
        assert!(expecting_buf.contains("duplicate object keys"));

        // Exceeding MAX_JCS_DEPTH via nested arrays and nested objects.
        let deep_arr = format!(
            "{}{}",
            "[".repeat(MAX_JCS_DEPTH + 2),
            "]".repeat(MAX_JCS_DEPTH + 2)
        );
        assert_eq!(
            parse_json_no_duplicates(deep_arr.as_bytes()),
            Err(CardJwsError::Jcs(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH)))
        );
        let deep_obj = format!(
            "{}1{}",
            r#"{"a":"#.repeat(MAX_JCS_DEPTH + 2),
            "}".repeat(MAX_JCS_DEPTH + 2)
        );
        assert_eq!(
            parse_json_no_duplicates(deep_obj.as_bytes()),
            Err(CardJwsError::Jcs(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH)))
        );

        // Trailing tokens after valid JSON fail de.end().
        assert!(matches!(
            parse_json_no_duplicates(br#"{} trailing"#),
            Err(CardJwsError::InvalidProtectedHeader(_))
        ));

        // Missing `alg` in protected header.
        let sk = test_key(55);
        let vk = sk.verifying_key();
        let mut c = public_agent_card("https://agent.example").expect("card");
        c.signatures = Some(vec![AgentCardSignature {
            protected: URL_SAFE_NO_PAD.encode(br#"{"kid":"k1"}"#),
            signature: URL_SAFE_NO_PAD.encode([2u8; 64]),
            header: None,
        }]);
        assert_eq!(
            verify_signed_agent_card(&c, |_| Some(vk)),
            Err(CardJwsError::UnsupportedAlgorithm("<missing>".to_string()))
        );

        // Valid JSON object that fails AgentCard deserialization in verify_raw_agent_card_jws.
        let err = verify_raw_agent_card_jws(br#"{"not_an_agent_card":true}"#, |_| Some(vk))
            .expect_err("invalid AgentCard shape");
        assert!(matches!(err, CardJwsError::AllowlistViolation(_)));

        // Round-2 Voter 1A security regression: attacker injects an unknown
        // top-level JSON field into a validly signed Agent Card. Must fail
        // closed BEFORE returning any verified AgentCard.
        let mut signed = public_agent_card("https://agent.example").expect("card");
        signed.signatures = Some(vec![
            sign_agent_card(&signed, "k-smuggle", &sk).expect("sign card"),
        ]);
        let mut smuggled_val = serde_json::to_value(&signed).expect("to_value");
        smuggled_val
            .as_object_mut()
            .expect("obj")
            .insert("evil_extra".to_string(), serde_json::json!("smuggled"));
        let smuggled_bytes = serde_json::to_vec(&smuggled_val).expect("to_vec");
        assert!(matches!(
            verify_raw_agent_card_jws(&smuggled_bytes, |_| Some(vk)),
            Err(CardJwsError::AllowlistViolation(_))
        ));
        assert!(matches!(
            verify_raw_agent_card_jws_pqc_selective(
                &smuggled_bytes,
                true,
                false,
                |_| Some(vk),
                |_| None,
                |_, _, _| false,
            ),
            Err(CardJwsError::AllowlistViolation(_))
        ));

        // Round-3 Voter 3C security regressions:
        // (1) Explicit `"header": null` in raw JSON `signatures[]` fails closed.
        let mut null_hdr_val = serde_json::to_value(&signed).expect("to_value");
        null_hdr_val["signatures"][0]
            .as_object_mut()
            .expect("sig obj")
            .insert("header".to_string(), serde_json::Value::Null);
        let null_hdr_bytes = serde_json::to_vec(&null_hdr_val).expect("to_vec");
        assert_eq!(
            verify_raw_agent_card_jws(&null_hdr_bytes, |_| Some(vk)),
            Err(CardJwsError::ForbiddenHeaderParameter("header".to_string()))
        );

        // (2) Malformed / wrong-length skipped sibling ML-DSA-87 signature fails closed.
        let mut bad_sib = signed.clone();
        bad_sib
            .signatures
            .as_mut()
            .expect("sigs")
            .push(AgentCardSignature {
                protected: URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-87","kid":"k-pq-smuggle"}"#),
                signature: "not!!valid!!base64".to_string(),
                header: None,
            });
        let bad_sib_bytes = serde_json::to_vec(&bad_sib).expect("to_vec");
        assert!(matches!(
            verify_raw_agent_card_jws_pqc_selective(
                &bad_sib_bytes,
                true,
                false,
                |_| Some(vk),
                |_| None,
                |_, _, _| false,
            ),
            Err(CardJwsError::InvalidBase64(_))
        ));

        // (3) Well-formed skipped sibling ML-DSA-87 signature passes length check
        //     and is stripped from the returned `verified_card.signatures`.
        let mut well_formed_sib = signed.clone();
        well_formed_sib
            .signatures
            .as_mut()
            .expect("sigs")
            .push(AgentCardSignature {
                protected: URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-87","kid":"k-pq-sib"}"#),
                signature: URL_SAFE_NO_PAD.encode(vec![
                    0xABu8;
                    crate::attestation::A2A_MLDSA87_SIGNATURE_LEN
                ]),
                header: None,
            });
        let sib_bytes = serde_json::to_vec(&well_formed_sib).expect("to_vec");
        let (clean_card, ver) = verify_raw_agent_card_jws_pqc_selective(
            &sib_bytes,
            true,
            false,
            |_| Some(vk),
            |_| None,
            |_, _, _| false,
        )
        .expect("selective EdDSA verify with valid-length ML-DSA-87 sibling");
        assert_eq!(ver.len(), 1);
        assert_eq!(clean_card.signatures.as_deref().map(<[_]>::len), Some(1));
    }
}
