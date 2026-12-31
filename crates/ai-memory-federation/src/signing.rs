// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 #791 — federation per-message Ed25519 signing.
//!
//! Every outbound federation POST attaches an `X-Memory-Sig` HTTP
//! header carrying a base64-encoded Ed25519 signature over the
//! canonical body bytes. Receivers verify the header and reject
//! mismatched / missing signatures with `401 Unauthorized` when
//! `AI_MEMORY_FED_REQUIRE_SIG=1` (the v0.7.0 default).
//!
//! Wire format:
//!
//! ```text
//! X-Memory-Sig: ed25519=<base64-standard-padded>
//! ```
//!
//! The `ed25519=` prefix reserves room for a future algorithm-agility
//! upgrade without breaking the v0.7.0 parser. Verifiers MUST tolerate
//! any trailing `; key=value` suffix.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// HTTP header carrying the per-message Ed25519 signature. Lowercase
/// per HTTP/2 wire convention; axum's `HeaderMap` lookups are
/// case-insensitive so callers may write `X-Memory-Sig`.
pub const SIGNATURE_HEADER: &str = "x-memory-sig";

/// Env vars the receiver consults for signed / nonce-bearing federation
/// requests (`#791`, `#922`). Default at v0.7.0 = ON.
pub use crate::models::security_floor_flags::{REQUIRE_NONCE_ENV, REQUIRE_SIG_ENV};

/// v0.7.0 #922 — HTTP header carrying the per-message nonce.
pub const NONCE_HEADER: &str = "x-memory-nonce";

/// v0.7.0 #922 — domain separator between body and nonce.
const NONCE_DOMAIN_SEP: u8 = 0x00;

/// Algorithm prefix on the header value for classical Ed25519.
pub const ED25519_PREFIX: &str = "ed25519=";

/// `#10521` Phase 3 — algorithm prefix on the multi-value `X-Memory-Sig`
/// header for FIPS 204 ML-DSA-87 signatures (`ed25519=<b64>, mldsa87=<b64>`).
pub const MLDSA87_PREFIX: &str = "mldsa87=";

/// `#10521` Phase 3 — pre-auth byte cap on the `X-Memory-Sig` header value
/// checked BEFORE base64 decoding. An Ed25519 (64 B -> 88 b64) + ML-DSA-87
/// (4,627 B -> 6,172 b64) dual header is ~6.3 KiB; 16 KiB bounds unauthenticated
/// decode work cleanly.
pub const MAX_SIG_HEADER_BYTES: usize = 16 * 1024;

/// Produce the `X-Memory-Sig` header value for `body` signed by
/// `key`. Format: `ed25519=<base64-standard-padded>`.
///
/// Legacy v0.7.0 #791 variant — body-only. New call sites prefer
/// [`sign_body_with_nonce_header`].
#[must_use]
pub fn sign_body_header(key: &SigningKey, body: &[u8]) -> String {
    let sig: Signature = key.sign(body);
    let b64 = B64.encode(sig.to_bytes());
    format!("{ED25519_PREFIX}{b64}")
}

/// v0.7.0 #922 — sign `body || 0x00 || nonce`.
#[must_use]
pub fn sign_body_with_nonce_header(key: &SigningKey, body: &[u8], nonce: &str) -> String {
    let input = body_with_nonce_bytes(body, nonce);
    let sig: Signature = key.sign(&input);
    let b64 = B64.encode(sig.to_bytes());
    format!("{ED25519_PREFIX}{b64}")
}

/// `#10521` Phase 3 — produce a pure FIPS 204 ML-DSA-87 `X-Memory-Sig`
/// header value (`mldsa87=<base64>`).
///
/// # Errors
/// Fails if `pq_key` is public-only or AWS-LC signing fails.
pub fn sign_body_header_mldsa87(
    pq_key: &crate::identity::mldsa87::MlDsa87Keypair,
    body: &[u8],
) -> anyhow::Result<String> {
    let sig = pq_key.sign(body)?;
    Ok(format!("{MLDSA87_PREFIX}{}", B64.encode(sig)))
}

/// `#10521` Phase 3 — produce a structured multi-value dual-signed
/// `X-Memory-Sig` header (`ed25519=<b64>, mldsa87=<b64>`).
///
/// # Errors
/// Fails if `pq_key` is public-only or AWS-LC signing fails.
pub fn sign_body_header_dual(
    ed_key: &SigningKey,
    pq_key: &crate::identity::mldsa87::MlDsa87Keypair,
    body: &[u8],
) -> anyhow::Result<String> {
    let ed_part = sign_body_header(ed_key, body);
    let pq_part = sign_body_header_mldsa87(pq_key, body)?;
    Ok(format!("{ed_part}, {pq_part}"))
}

/// `#10521` Phase 3 — sign `body || 0x00 || nonce` with pure ML-DSA-87
/// (`mldsa87=<b64>`).
///
/// # Errors
/// Fails if `pq_key` is public-only or AWS-LC signing fails.
pub fn sign_body_with_nonce_header_mldsa87(
    pq_key: &crate::identity::mldsa87::MlDsa87Keypair,
    body: &[u8],
    nonce: &str,
) -> anyhow::Result<String> {
    let input = body_with_nonce_bytes(body, nonce);
    sign_body_header_mldsa87(pq_key, &input)
}

/// `#10521` Phase 3 — sign `body || 0x00 || nonce` with BOTH Ed25519 and
/// ML-DSA-87 (`ed25519=<b64>, mldsa87=<b64>`).
///
/// # Errors
/// Fails if `pq_key` is public-only or AWS-LC signing fails.
pub fn sign_body_with_nonce_header_dual(
    ed_key: &SigningKey,
    pq_key: &crate::identity::mldsa87::MlDsa87Keypair,
    body: &[u8],
    nonce: &str,
) -> anyhow::Result<String> {
    let input = body_with_nonce_bytes(body, nonce);
    sign_body_header_dual(ed_key, pq_key, &input)
}

fn body_with_nonce_bytes(body: &[u8], nonce: &str) -> Vec<u8> {
    let mut input = Vec::with_capacity(body.len() + 1 + nonce.len());
    input.extend_from_slice(body);
    input.push(NONCE_DOMAIN_SEP);
    input.extend_from_slice(nonce.as_bytes());
    input
}

/// `#10521` Phase 3 / H-6 — sign `body || 0x00 || nonce` honoring the active
/// `AI_MEMORY_SIGNATURE_SUITE` runtime knob:
/// - `Ed25519Sha256` (default): classical `ed25519=<b64>` (byte-identical).
/// - `HybridEd25519MlDsa87`: multi-value `ed25519=<b64>, mldsa87=<b64>` using
///   `agent_id`'s ML-DSA-87 keypair in `AI_MEMORY_KEY_DIR`.
/// - `MlDsa87`: `mldsa87=<b64>` using `agent_id`'s ML-DSA-87 keypair in
///   `AI_MEMORY_KEY_DIR`.
///
/// **Fail-closed anti-downgrade (H-6):** When `AI_MEMORY_SIGNATURE_SUITE` is
/// `mldsa87` or `hybrid-ed25519-mldsa87`, this function NEVER downgrades to
/// classical `ed25519=<b64>`. A missing/empty `agent_id`, unreadable key
/// directory, absent or public-only ML-DSA-87 keypair, or PQ signing error
/// returns `Err(...)`.
///
/// # Errors
/// Fails closed if a PQ/hybrid suite is active and the local ML-DSA-87 signing
/// key cannot be loaded or signing fails.
pub fn sign_body_with_nonce_for_active_suite(
    ed_key: &SigningKey,
    agent_id: Option<&str>,
    body: &[u8],
    nonce: &str,
) -> anyhow::Result<String> {
    use ai_memory_security::identity::suite::active_signature_suite;
    sign_body_with_nonce_for_suite(active_signature_suite(), ed_key, agent_id, body, nonce)
}

/// Suite-parameterized core of [`sign_body_with_nonce_for_active_suite`],
/// enabling deterministic unit testing without mutating global env vars.
///
/// # Errors
/// Fails closed when `suite` requires ML-DSA-87 and the local ML-DSA-87
/// private key is missing, public-only, or signing fails.
pub fn sign_body_with_nonce_for_suite(
    suite: ai_memory_security::identity::suite::SuiteId,
    ed_key: &SigningKey,
    agent_id: Option<&str>,
    body: &[u8],
    nonce: &str,
) -> anyhow::Result<String> {
    use ai_memory_security::identity::mldsa87;
    use ai_memory_security::identity::suite::SuiteId;

    if suite == SuiteId::Ed25519Sha256 {
        return Ok(sign_body_with_nonce_header(ed_key, body, nonce));
    }
    let Some(aid) = agent_id.filter(|s| !s.is_empty()) else {
        tracing::error!(
            target: crate::constants::SIGNING_TRACE_TARGET,
            suite = %suite.as_str(),
            "H-6: active signature suite requires ML-DSA-87 but sender agent_id is missing; refusing classical downgrade"
        );
        anyhow::bail!(
            "active signature suite '{}' requires a sender agent_id for ML-DSA-87 signing; refusing classical downgrade",
            suite.as_str()
        );
    };
    let key_dir = crate::identity::keypair::default_key_dir().map_err(|e| {
        tracing::error!(
            target: crate::constants::SIGNING_TRACE_TARGET,
            agent_id = %aid,
            suite = %suite.as_str(),
            error = %e,
            "H-6: cannot resolve AI_MEMORY_KEY_DIR for ML-DSA-87 signing; refusing classical downgrade"
        );
        anyhow::anyhow!(
            "active signature suite '{}' cannot resolve key directory for '{}': {e}; refusing classical downgrade",
            suite.as_str(),
            aid
        )
    })?;
    let pq_kp = mldsa87::load(aid, &key_dir)
        .ok()
        .filter(mldsa87::MlDsa87Keypair::can_sign)
        .ok_or_else(|| {
            tracing::error!(
                target: crate::constants::SIGNING_TRACE_TARGET,
                agent_id = %aid,
                suite = %suite.as_str(),
                "H-6: active signature suite requires ML-DSA-87 private key but keypair is absent or public-only; refusing classical downgrade"
            );
            anyhow::anyhow!(
                "active signature suite '{}' requires local ML-DSA-87 signing key for '{}'; refusing classical downgrade",
                suite.as_str(),
                aid
            )
        })?;
    match suite {
        SuiteId::MlDsa87 => sign_body_with_nonce_header_mldsa87(&pq_kp, body, nonce)
            .map_err(|e| anyhow::anyhow!("ML-DSA-87 federation sign failed: {e}")),
        SuiteId::HybridEd25519MlDsa87 => {
            sign_body_with_nonce_header_dual(ed_key, &pq_kp, body, nonce)
                .map_err(|e| anyhow::anyhow!("Hybrid ML-DSA-87 federation sign failed: {e}"))
        }
        other => anyhow::bail!(
            "unsupported active signature suite '{}'; refusing classical downgrade",
            other.as_str()
        ),
    }
}

/// v0.7.0 #1031 / v1.0.0 #2290 — canonical byte stream a federation GET
/// request is signed over: `method || '\n' || path || '\n' || query`.
///
/// This is the SINGLE SOURCE OF TRUTH shared by the receiver verifier
/// ([`crate::handlers::federation_signing_check::verify_get_signature_or_reject`]
/// delegates to it) AND every outbound catch-up client (via
/// [`sign_get_request`] / [`sign_get_url`]), so the signed bytes are
/// byte-identical on both ends. Any divergence fails CLOSED (the receiver
/// returns `401`), never silently accepts — the data-integrity posture.
#[must_use]
pub fn canonical_get_bytes(method: &str, path: &str, query: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(method.len() + path.len() + query.len() + 2);
    out.extend_from_slice(method.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(path.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(query.as_bytes());
    out
}

/// v1.0.0 #2290 — sign an outbound federation GET for the #1031 signed-GET
/// contract. Returns `(x_memory_sig_header_value, nonce)`, mirroring the
/// `/sync/push` client signing EXACTLY: [`sign_body_with_nonce_header`] over
/// [`canonical_get_bytes`]`(method, path, query) || 0x00 || nonce`, with a
/// fresh v4-UUID nonce (the same shape the push client generates). An enrolled
/// peer's catch-up GET therefore verifies under the default
/// `AI_MEMORY_FED_REQUIRE_SIG=1` posture, closing #2290.
#[must_use]
pub fn sign_get_request(
    key: &SigningKey,
    method: &str,
    path: &str,
    query: &str,
) -> (String, String) {
    let nonce = uuid::Uuid::new_v4().to_string();
    let canonical = canonical_get_bytes(method, path, query);
    let sig_header = sign_body_with_nonce_header(key, &canonical, &nonce);
    (sig_header, nonce)
}

/// v1.0.0 #2290 — compute the signed-GET headers for an outbound catch-up
/// `GET <url>`. Parses `url` with the SAME parser `reqwest` uses, so the
/// signed `path`/`query` are byte-identical to the wire request-target the
/// receiver reconstructs via axum's `OriginalUri`. Returns `Some((sig, nonce))`
/// for the [`SIGNATURE_HEADER`] / [`NONCE_HEADER`] pair, or `None` when:
/// - `key` is `None` (no daemon signing key on disk) — the outbound GET stays
///   unsigned, preserving the permissive / unenrolled `AI_MEMORY_FED_REQUIRE_SIG=0`
///   posture (byte-identical to pre-#2290), OR
/// - `url` fails to parse (the request would fail at `send()` anyway).
#[must_use]
pub fn sign_get_url(key: Option<&SigningKey>, url: &str) -> Option<(String, String)> {
    let key = key?;
    let parsed = reqwest::Url::parse(url).ok()?;
    let path = parsed.path();
    let query = parsed.query().unwrap_or("");
    Some(sign_get_request(key, "GET", path, query))
}

/// Reason a signature verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Header was absent.
    Missing,
    /// Header was present but carried no recognised algorithm prefix.
    UnknownAlgorithm,
    /// Header was present but oversize, carried duplicate algorithm entries,
    /// failed base64 decode, or had wrong signature length.
    Malformed,
    /// Cryptographic verification failed.
    BadSignature,
    /// `#10521` Phase 3 — peer is enrolled with a post-quantum or hybrid suite
    /// (e.g. `mldsa87`), but the wire header omitted the required algorithm
    /// (anti-downgrade / header-stripping refusal).
    SuiteDowngrade,
    /// v0.7.0 #922 — `(peer_id, nonce)` seen before.
    ReplayedNonce,
    /// v0.7.0 #922 — `X-Memory-Nonce` header absent under strict mode.
    NonceMissing,
    /// #9192 — `X-Memory-Nonce` longer than
    /// [`crate::identity::replay::FEDERATION_NONCE_MAX_BYTES`].
    NonceOversize,
}

impl VerifyError {
    /// Stable wire string for the 401 envelope's `error` field.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Missing => "x_memory_sig_missing",
            Self::UnknownAlgorithm => "x_memory_sig_unknown_algorithm",
            Self::Malformed => "x_memory_sig_malformed",
            Self::BadSignature => "x_memory_sig_bad_signature",
            Self::SuiteDowngrade => "x_memory_sig_suite_downgrade",
            Self::ReplayedNonce => "x_memory_nonce_replay",
            Self::NonceMissing => "x_memory_nonce_missing",
            Self::NonceOversize => "x_memory_nonce_oversize",
        }
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.tag())
    }
}

impl std::error::Error for VerifyError {}

/// Enrolled verifying key(s) for a federation peer — the SOLE authority on
/// which signature algorithm(s) MUST verify on incoming messages (#10521 Phase 3).
#[derive(Debug, Clone, Copy)]
pub enum PeerVerifyingKey<'a> {
    /// Classical Ed25519-enrolled peer. Accepts legacy `ed25519=<b64>` AND
    /// dual headers `ed25519=<b64>, mldsa87=<b64>` (rolling-upgrade compat).
    Ed25519(&'a VerifyingKey),
    /// CNSA 2.0 ML-DSA-87-enrolled peer. MUST carry a valid `mldsa87=<b64>`;
    /// stripping `mldsa87=` or presenting only `ed25519=` fails closed with
    /// [`VerifyError::SuiteDowngrade`].
    MlDsa87(&'a [u8]),
    /// Hybrid dual-enrolled peer. MUST carry BOTH a valid `ed25519=<b64>` AND
    /// a valid `mldsa87=<b64>`; stripping either fails closed.
    Hybrid {
        /// Peer's 32-byte Ed25519 verifying key.
        ed25519: &'a VerifyingKey,
        /// Peer's raw 2,592-byte FIPS 204 ML-DSA-87 public key.
        mldsa87: &'a [u8],
    },
}

/// Parsed components of a single- or multi-value `X-Memory-Sig` header
/// (`ed25519=<b64>`, `mldsa87=<b64>`, or `ed25519=<b64>, mldsa87=<b64>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSigHeader {
    /// Decoded 64-byte Ed25519 signature, if present.
    pub ed25519: Option<[u8; ed25519_dalek::SIGNATURE_LENGTH]>,
    /// Decoded 4,627-byte FIPS 204 ML-DSA-87 signature, if present.
    pub mldsa87: Option<Vec<u8>>,
}

/// Parse a single- or multi-value `X-Memory-Sig` header, tolerating any
/// trailing `; key=value` parameter suffix per the v0.7.0 wire contract.
///
/// # Errors
/// - [`VerifyError::Malformed`] on oversize header, empty token, duplicate
///   algorithm entry, invalid base64, or wrong signature byte length.
/// - [`VerifyError::UnknownAlgorithm`] if no recognised algorithm entry is found.
pub fn parse_sig_header(raw: &str) -> Result<ParsedSigHeader, VerifyError> {
    if raw.len() > MAX_SIG_HEADER_BYTES {
        return Err(VerifyError::Malformed);
    }
    let primary = raw.split(';').next().unwrap_or(raw).trim();
    if primary.is_empty() {
        return Err(VerifyError::UnknownAlgorithm);
    }

    let mut ed25519: Option<[u8; ed25519_dalek::SIGNATURE_LENGTH]> = None;
    let mut mldsa87: Option<Vec<u8>> = None;

    for segment in primary.split(',') {
        let token = segment.trim();
        if token.is_empty() {
            return Err(VerifyError::Malformed);
        }
        if let Some(b64) = token.strip_prefix(ED25519_PREFIX) {
            if ed25519.is_some() {
                return Err(VerifyError::Malformed);
            }
            let bytes = B64
                .decode(b64.as_bytes())
                .map_err(|_| VerifyError::Malformed)?;
            let arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| VerifyError::Malformed)?;
            ed25519 = Some(arr);
        } else if let Some(b64) = token.strip_prefix(MLDSA87_PREFIX) {
            if mldsa87.is_some() {
                return Err(VerifyError::Malformed);
            }
            let bytes = B64
                .decode(b64.as_bytes())
                .map_err(|_| VerifyError::Malformed)?;
            if bytes.len() != crate::identity::mldsa87::MLDSA87_SIGNATURE_LEN {
                return Err(VerifyError::Malformed);
            }
            mldsa87 = Some(bytes);
        }
    }

    if ed25519.is_none() && mldsa87.is_none() {
        return Err(VerifyError::UnknownAlgorithm);
    }
    Ok(ParsedSigHeader { ed25519, mldsa87 })
}

/// Verify an `X-Memory-Sig` header over `payload` enforcing the peer's
/// ENROLLED suite authority ([`PeerVerifyingKey`]).
///
/// # Errors
/// - [`VerifyError::Missing`] when header is `None`.
/// - [`VerifyError::SuiteDowngrade`] when the header omits an algorithm
///   required by `enrolled` (e.g. `mldsa87=` stripped for an ML-DSA-87 peer).
/// - [`VerifyError::UnknownAlgorithm`] / [`VerifyError::Malformed`] /
///   [`VerifyError::BadSignature`] on parse or cryptographic failure.
pub fn verify_header_for_enrolled(
    header: Option<&str>,
    payload: &[u8],
    enrolled: PeerVerifyingKey<'_>,
) -> Result<(), VerifyError> {
    let raw = header.ok_or(VerifyError::Missing)?;
    let parsed = parse_sig_header(raw)?;
    match enrolled {
        PeerVerifyingKey::Ed25519(pubkey) => {
            let sig_arr = parsed.ed25519.ok_or(VerifyError::UnknownAlgorithm)?;
            let sig = Signature::from_bytes(&sig_arr);
            pubkey
                .verify_strict(payload, &sig)
                .map_err(|_| VerifyError::BadSignature)
        }
        PeerVerifyingKey::MlDsa87(pq_pubkey) => {
            let pq_sig = parsed
                .mldsa87
                .as_deref()
                .ok_or(VerifyError::SuiteDowngrade)?;
            crate::identity::mldsa87::verify_mldsa87(pq_pubkey, payload, pq_sig)
                .map_err(|_| VerifyError::BadSignature)
        }
        PeerVerifyingKey::Hybrid { ed25519, mldsa87 } => {
            let ed_arr = parsed.ed25519.ok_or(VerifyError::SuiteDowngrade)?;
            let pq_sig = parsed
                .mldsa87
                .as_deref()
                .ok_or(VerifyError::SuiteDowngrade)?;
            let sig = Signature::from_bytes(&ed_arr);
            ed25519
                .verify_strict(payload, &sig)
                .map_err(|_| VerifyError::BadSignature)?;
            crate::identity::mldsa87::verify_mldsa87(mldsa87, payload, pq_sig)
                .map_err(|_| VerifyError::BadSignature)
        }
    }
}

/// Verify an `X-Memory-Sig` header over `body || 0x00 || nonce` enforcing the
/// peer's ENROLLED suite authority ([`PeerVerifyingKey`]).
///
/// # Errors
/// Propagates [`verify_header_for_enrolled`] errors.
pub fn verify_header_with_nonce_for_enrolled(
    header: Option<&str>,
    body: &[u8],
    nonce: &str,
    enrolled: PeerVerifyingKey<'_>,
) -> Result<(), VerifyError> {
    let input = body_with_nonce_bytes(body, nonce);
    verify_header_for_enrolled(header, &input, enrolled)
}

/// Parse the `X-Memory-Sig` header value, strip the algorithm prefix,
/// decode the base64 payload, and verify against `body` + `pubkey`.
/// Accepts both legacy single `ed25519=<b64>` and multi-value
/// `ed25519=<b64>, mldsa87=<b64>` headers for zero-downtime rolling upgrades.
///
/// # Errors
/// - `Missing` if `header` is `None`.
/// - `UnknownAlgorithm` if no `ed25519=` entry is present.
/// - `Malformed` on base64 decode error or wrong sig length.
/// - `BadSignature` on Ed25519 verification failure.
pub fn verify_header(
    header: Option<&str>,
    body: &[u8],
    pubkey: &VerifyingKey,
) -> Result<(), VerifyError> {
    verify_header_for_enrolled(header, body, PeerVerifyingKey::Ed25519(pubkey))
}

/// v0.7.0 #922 — verify the signature against `body || 0x00 || nonce`.
/// Accepts both legacy single `ed25519=<b64>` and multi-value
/// `ed25519=<b64>, mldsa87=<b64>` headers.
///
/// # Errors
/// - `Missing` if `header` is `None`.
/// - `UnknownAlgorithm` if no `ed25519=` entry is present.
/// - `Malformed` on base64 decode error or wrong sig length.
/// - `BadSignature` on Ed25519 verification failure.
pub fn verify_header_with_nonce(
    header: Option<&str>,
    body: &[u8],
    nonce: &str,
    pubkey: &VerifyingKey,
) -> Result<(), VerifyError> {
    verify_header_with_nonce_for_enrolled(header, body, nonce, PeerVerifyingKey::Ed25519(pubkey))
}

/// Whether the receiver enforces signature verification.
#[must_use]
pub fn require_sig() -> bool {
    if let Some(v) = crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_sig) {
        return v;
    }
    crate::receive_auth::flags::env_flag_default_on(REQUIRE_SIG_ENV)
}

/// v0.7.0 #922 — whether the receiver enforces per-message nonce freshness.
#[must_use]
pub fn require_nonce() -> bool {
    if let Some(v) = crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_nonce)
    {
        return v;
    }
    crate::receive_auth::flags::env_flag_default_on(REQUIRE_NONCE_ENV)
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    fn fresh_key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn sign_then_verify_round_trips() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let body = br#"{"memories":[{"id":"a"}]}"#;
        let header = sign_body_header(&key, body);
        assert!(header.starts_with(ED25519_PREFIX));
        assert!(verify_header(Some(&header), body, &pubkey).is_ok());
    }

    #[test]
    fn tampered_body_fails_verify() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let body = br#"{"memories":[{"id":"a"}]}"#;
        let header = sign_body_header(&key, body);
        let tampered = br#"{"memories":[{"id":"EVIL"}]}"#;
        let err = verify_header(Some(&header), tampered, &pubkey).unwrap_err();
        assert!(matches!(err, VerifyError::BadSignature));
    }

    #[test]
    fn missing_header_returns_missing_variant() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let err = verify_header(None, b"body", &pubkey).unwrap_err();
        assert!(matches!(err, VerifyError::Missing));
    }

    #[test]
    fn unknown_algorithm_prefix_rejected() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let err = verify_header(Some("rsa=abc"), b"body", &pubkey).unwrap_err();
        assert!(matches!(err, VerifyError::UnknownAlgorithm));
    }

    #[test]
    fn malformed_base64_rejected() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let err = verify_header(Some("ed25519=not-base64!!!"), b"body", &pubkey).unwrap_err();
        assert!(matches!(err, VerifyError::Malformed));
    }

    #[test]
    fn wrong_length_signature_rejected() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let header = format!("ed25519={}", B64.encode([0u8; 32]));
        let err = verify_header(Some(&header), b"body", &pubkey).unwrap_err();
        assert!(matches!(err, VerifyError::Malformed));
    }

    #[test]
    fn trailing_suffix_tolerated() {
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let body = b"hello";
        let header_with_suffix = format!("{}; rsa=other", sign_body_header(&key, body));
        assert!(verify_header(Some(&header_with_suffix), body, &pubkey).is_ok());
    }

    /// `REQUIRE_SIG_ENV` is a PROCESS-WIDE env var; the two tests below
    /// touch it concurrently when libtest runs them on different threads,
    /// producing flaky failures (`require_sig_defaults_to_true` returning
    /// false because the other test still has the var set to "0"). This
    /// per-test mutex serialises the env-var manipulation so the two
    /// tests cannot race.
    fn require_sig_env_lock() -> &'static std::sync::Mutex<()> {
        static M: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        M.get_or_init(|| std::sync::Mutex::new(()))
    }

    #[test]
    fn require_sig_defaults_to_true() {
        let _g = require_sig_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
        }
        assert!(require_sig());
    }

    #[test]
    fn require_sig_false_when_zero() {
        let _g = require_sig_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        unsafe {
            std::env::set_var(REQUIRE_SIG_ENV, "0");
        }
        let result = require_sig();
        unsafe {
            std::env::remove_var(REQUIRE_SIG_ENV);
        }
        assert!(!result);
    }

    /// #1914 — `require_sig()` must share the falsy grammar of the sibling
    /// transition/signal knobs: `false`/`no`/`off` (case-trimmed) disable it,
    /// while unknown / empty values stay fail-closed (ON).
    #[test]
    fn require_sig_honours_full_falsy_set() {
        let _g = require_sig_env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for falsy in ["0", "false", "no", "off", " off "] {
            unsafe { std::env::set_var(REQUIRE_SIG_ENV, falsy) };
            assert!(!require_sig(), "{falsy:?} should disable require_sig");
        }
        for truthy in ["1", "true", "yes", "", "banana"] {
            unsafe { std::env::set_var(REQUIRE_SIG_ENV, truthy) };
            assert!(require_sig(), "{truthy:?} should keep require_sig ON");
        }
        unsafe { std::env::remove_var(REQUIRE_SIG_ENV) };
    }

    /// #1901 — a non-canonical (malleable) `S` scalar in the signature must be
    /// rejected. `verify_strict` enforces `S < L`; `S + L` is the classic
    /// non-canonical encoding that must NOT verify.
    #[test]
    fn non_canonical_signature_scalar_rejected() {
        // Ed25519 group order L, little-endian.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let key = fresh_key();
        let pubkey = key.verifying_key();
        let body = b"malleability-guard";
        let header = sign_body_header(&key, body);
        let b64 = header.strip_prefix(ED25519_PREFIX).unwrap();
        let mut sig = B64.decode(b64.as_bytes()).unwrap();
        // Add L to the S half (bytes 32..64), little-endian, with carry.
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
            sig[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        let mutated = format!("{ED25519_PREFIX}{}", B64.encode(&sig));
        let err = verify_header(Some(&mutated), body, &pubkey).unwrap_err();
        assert!(matches!(err, VerifyError::BadSignature));
    }

    #[test]
    fn multi_value_x_memory_sig_dual_and_enrolled_mldsa87_anti_downgrade() {
        let ed_sk = fresh_key();
        let ed_vk = ed_sk.verifying_key();
        let pq_kp =
            crate::identity::mldsa87::MlDsa87Keypair::generate("peer-pqc").expect("pq keygen");
        let body = br#"{"memories":[{"id":"m-pqc-1"}]}"#;
        let nonce = uuid::Uuid::new_v4().to_string();
        let wrong_nonce = uuid::Uuid::new_v4().to_string();

        // 1. Dual header: `ed25519=<b64>, mldsa87=<b64>`.
        let dual_header = sign_body_header_dual(&ed_sk, &pq_kp, body).expect("dual sign");
        assert!(dual_header.contains(ED25519_PREFIX));
        assert!(dual_header.contains(MLDSA87_PREFIX));

        // Legacy Ed25519 verifier accepts the dual header (rolling-upgrade compat).
        verify_header(Some(&dual_header), body, &ed_vk).expect("ed25519 receiver accepts dual");
        // Pure ML-DSA-87 enrolled verifier accepts the dual header.
        verify_header_for_enrolled(
            Some(&dual_header),
            body,
            PeerVerifyingKey::MlDsa87(pq_kp.public_bytes()),
        )
        .expect("mldsa87 receiver accepts dual");
        // Hybrid enrolled verifier accepts the dual header.
        verify_header_for_enrolled(
            Some(&dual_header),
            body,
            PeerVerifyingKey::Hybrid {
                ed25519: &ed_vk,
                mldsa87: pq_kp.public_bytes(),
            },
        )
        .expect("hybrid receiver accepts dual");

        // 2. ANTI-DOWNGRADE: stripping `mldsa87=` (classical-only header) MUST
        // fail closed with `VerifyError::SuiteDowngrade` for ML-DSA-87 & Hybrid peers!
        let ed_only = sign_body_header(&ed_sk, body);
        assert_eq!(
            verify_header_for_enrolled(
                Some(&ed_only),
                body,
                PeerVerifyingKey::MlDsa87(pq_kp.public_bytes()),
            ),
            Err(VerifyError::SuiteDowngrade)
        );
        assert_eq!(
            verify_header_for_enrolled(
                Some(&ed_only),
                body,
                PeerVerifyingKey::Hybrid {
                    ed25519: &ed_vk,
                    mldsa87: pq_kp.public_bytes(),
                },
            ),
            Err(VerifyError::SuiteDowngrade)
        );

        // 3. Stripping `ed25519=` fails closed for Hybrid peer, passes for pure MlDsa87 peer.
        let pq_only = sign_body_header_mldsa87(&pq_kp, body).expect("pq sign");
        verify_header_for_enrolled(
            Some(&pq_only),
            body,
            PeerVerifyingKey::MlDsa87(pq_kp.public_bytes()),
        )
        .expect("pure mldsa87 verifies");
        assert_eq!(
            verify_header_for_enrolled(
                Some(&pq_only),
                body,
                PeerVerifyingKey::Hybrid {
                    ed25519: &ed_vk,
                    mldsa87: pq_kp.public_bytes(),
                },
            ),
            Err(VerifyError::SuiteDowngrade)
        );

        // 4. Nonce-bound dual signing & verification + tamper refusal.
        let dual_nonce =
            sign_body_with_nonce_header_dual(&ed_sk, &pq_kp, body, &nonce).expect("dual nonce");
        verify_header_with_nonce_for_enrolled(
            Some(&dual_nonce),
            body,
            &nonce,
            PeerVerifyingKey::Hybrid {
                ed25519: &ed_vk,
                mldsa87: pq_kp.public_bytes(),
            },
        )
        .expect("dual nonce verifies");
        assert_eq!(
            verify_header_with_nonce_for_enrolled(
                Some(&dual_nonce),
                body,
                &wrong_nonce,
                PeerVerifyingKey::MlDsa87(pq_kp.public_bytes()),
            ),
            Err(VerifyError::BadSignature)
        );

        // 5. Duplicate algorithm entries and oversize headers fail closed as Malformed.
        let dup = format!("{ed_only}, {ed_only}");
        assert_eq!(parse_sig_header(&dup), Err(VerifyError::Malformed));
        let oversize = format!("{ED25519_PREFIX}{}", "A".repeat(MAX_SIG_HEADER_BYTES + 1));
        assert_eq!(parse_sig_header(&oversize), Err(VerifyError::Malformed));
    }

    /// H-6 (outbound PQC downgrade refusal): requesting `MlDsa87` or
    /// `HybridEd25519MlDsa87` MUST fail closed (never emit classical
    /// `ed25519=`) when `agent_id` is absent or no ML-DSA-87 signing key is
    /// provisioned on disk.
    #[test]
    fn outbound_pqc_suite_refuses_classical_downgrade_when_pq_key_missing_h6() {
        use ai_memory_security::identity::suite::SuiteId;

        let ed_sk = SigningKey::from_bytes(&[0x5Au8; 32]);
        let body = br#"{"memories":[]}"#;
        let nonce = uuid::Uuid::new_v4().to_string();
        let nonexistent_agent = format!("ai:missing-pq-key-{}", uuid::Uuid::new_v4());

        // Classical suite still succeeds cleanly.
        let ed_sig = sign_body_with_nonce_for_suite(
            SuiteId::Ed25519Sha256,
            &ed_sk,
            Some(&nonexistent_agent),
            body,
            &nonce,
        )
        .expect("classical suite signs");
        assert!(ed_sig.starts_with(ED25519_PREFIX));

        // PQ and Hybrid suites MUST refuse fail-closed when PQ key or agent_id is missing.
        for suite in [SuiteId::MlDsa87, SuiteId::HybridEd25519MlDsa87] {
            let err_missing_agent =
                sign_body_with_nonce_for_suite(suite, &ed_sk, None, body, &nonce)
                    .expect_err("missing agent_id must refuse PQ downgrade");
            assert!(
                err_missing_agent
                    .to_string()
                    .contains("refusing classical downgrade"),
                "suite={suite:?} err={err_missing_agent}"
            );

            let err_missing_key = sign_body_with_nonce_for_suite(
                suite,
                &ed_sk,
                Some(&nonexistent_agent),
                body,
                &nonce,
            )
            .expect_err("missing PQ keypair must refuse classical downgrade");
            assert!(
                err_missing_key
                    .to_string()
                    .contains("refusing classical downgrade"),
                "suite={suite:?} err={err_missing_key}"
            );
        }
    }
}
