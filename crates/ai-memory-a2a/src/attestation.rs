// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, CV-A2 Option B) — A2A message attestation policy and pure
//! Ed25519 envelope verification.
//!
//! Policy semantics:
//! * **General interop (`required = false`):** unattested inbound messages are
//!   accepted as `claimed` with `M-13` trust weight `0.0` (never elevated to
//!   attested). If an attestation envelope *is* presented and is malformed,
//!   bound to a different agent, references an unknown `kid`, or fails strict
//!   Ed25519 verification, the request is refused (`403 Forbidden`).
//! * **Hardened / cross-org sovereign (`required = true` under `asi-hard` or
//!   cross-org sovereign deployments):** missing attestation is refused
//!   (`403 Forbidden`), and startup without configured verifying keys fails
//!   closed ([`validate_startup_policy`]).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Domain-separation tag for A2A attestation signing preimages.
pub const A2A_ATTEST_DOMAIN: &[u8] = b"ai-memory-a2a-attest-v1\0";
/// HTTP header carrying a JSON-encoded [`A2aAttestationEnvelope`] (optional
/// under general interop, mandatory when `policy.required == true`).
pub const HEADER_A2A_ATTESTATION: &str = "x-a2a-attestation";
/// System metadata key storing the attestation outcome label (`attested` or `claimed`).
pub const META_A2A_ATTESTATION: &str = "a2a_attestation";
/// System metadata key storing the M-13 trust weight (`1.0` attested, `0.0` claimed).
pub const META_A2A_M13_WEIGHT: &str = "a2a_m13_weight";
/// System metadata key storing the verifying key id when attested.
pub const META_A2A_ATTEST_KID: &str = "a2a_attest_kid";
/// Maximum allowed clock skew (in seconds) between an attestation envelope
/// RFC 3339 timestamp and server UTC time.
pub const MAX_ATTESTATION_SKEW_SECS: i64 = 300;

/// Effective A2A attestation policy for a daemon instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A2aAttestationPolicy {
    /// When `true`, unattested inbound A2A requests are refused (`403`) and
    /// daemon boot fails closed without verifying keys.
    pub required: bool,
    /// When `true`, cross-org sovereign mode forced `required = true`.
    pub cross_org_sovereign: bool,
}

impl A2aAttestationPolicy {
    /// Resolve the effective policy from security profile and cross-org flags.
    #[must_use]
    pub const fn resolve(is_asi_hard: bool, cross_org_sovereign: bool) -> Self {
        Self {
            required: is_asi_hard || cross_org_sovereign,
            cross_org_sovereign,
        }
    }
}

/// Optional Ed25519 attestation envelope carried with an A2A RPC request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aAttestationEnvelope {
    /// Claimed sender agent id (must equal the authenticated caller).
    pub agent_id: String,
    /// Enrolled Ed25519 verifying key identifier.
    pub kid: String,
    /// RFC 3339 timestamp included in the signed preimage.
    pub timestamp: String,
    /// Base64 or base64url-no-pad encoded 64-byte Ed25519 signature.
    pub signature_b64: String,
}

/// Verified outcome stamped onto inbound A2A messages and tasks.
#[derive(Debug, Clone, PartialEq)]
pub enum A2aAttestationOutcome {
    /// Valid strict Ed25519 signature matched an enrolled `kid` for the caller.
    Attested {
        /// Authenticated agent id bound by the signature.
        agent_id: String,
        /// Enrolled verifying key id used.
        kid: String,
        /// M-13 weight (`1.0`).
        trust_weight: f64,
    },
    /// No attestation envelope presented under general interop (`required = false`).
    Claimed {
        /// M-13 weight (`0.0` — never elevated).
        trust_weight: f64,
    },
}

impl A2aAttestationOutcome {
    /// Stable metadata label (`"attested"` or `"claimed"`).
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Attested { .. } => "attested",
            Self::Claimed { .. } => "claimed",
        }
    }

    /// Numeric M-13 weight (`1.0` when attested, `0.0` when claimed).
    #[must_use]
    pub const fn m13_weight(&self) -> f64 {
        match self {
            Self::Attested { trust_weight, .. } | Self::Claimed { trust_weight } => *trust_weight,
        }
    }

    /// Enrolled `kid` if attested.
    #[must_use]
    pub fn kid(&self) -> Option<&str> {
        match self {
            Self::Attested { kid, .. } => Some(kid.as_str()),
            Self::Claimed { .. } => None,
        }
    }
}

/// Refusal reasons returned by attestation policy checks (HTTP `403`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum A2aAttestationError {
    /// Policy requires attestation (`asi-hard` or cross-org sovereign) but none was sent.
    RequiredMissing,
    /// Attestation header/envelope could not be parsed or had empty/invalid fields.
    Malformed,
    /// Presented `kid` is not enrolled for the authenticated caller.
    UnknownKey,
    /// Strict Ed25519 signature verification failed.
    InvalidSignature,
    /// Envelope `agent_id` does not match the authenticated caller identity.
    AgentMismatch,
    /// Envelope `timestamp` is not valid RFC 3339.
    InvalidTimestamp,
    /// Envelope `timestamp` falls outside the freshness skew window.
    StaleTimestamp,
    /// Hardened/cross-org startup refused because no verifying keys are configured.
    MissingVerifyingKeys,
}

impl std::fmt::Display for A2aAttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::RequiredMissing => "a2a attestation required by policy",
            Self::Malformed => "malformed a2a attestation envelope",
            Self::UnknownKey => "unknown a2a attestation key id",
            Self::InvalidSignature => "invalid a2a attestation signature",
            Self::AgentMismatch => "a2a attestation agent_id mismatch",
            Self::InvalidTimestamp => "invalid a2a attestation timestamp",
            Self::StaleTimestamp => "stale a2a attestation timestamp",
            Self::MissingVerifyingKeys => {
                "a2a attestation required but no verifying keys are configured"
            }
        };
        f.write_str(msg)
    }
}

impl std::error::Error for A2aAttestationError {}

/// Fail-closed startup guard for hardened (`asi-hard`) and cross-org sovereign nodes.
///
/// # Errors
///
/// Returns [`A2aAttestationError::MissingVerifyingKeys`] when `policy.required`
/// is `true` and `has_verifying_keys` is `false`.
pub const fn validate_startup_policy(
    policy: A2aAttestationPolicy,
    has_verifying_keys: bool,
) -> Result<(), A2aAttestationError> {
    if policy.required && !has_verifying_keys {
        return Err(A2aAttestationError::MissingVerifyingKeys);
    }
    Ok(())
}

/// Build the domain-separated, length-prefixed canonical bytes signed by an
/// [`A2aAttestationEnvelope`].
#[must_use]
pub fn canonical_attestation_bytes(
    agent_id: &str,
    kid: &str,
    timestamp: &str,
    payload: &[u8],
) -> Vec<u8> {
    fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::with_capacity(
        A2A_ATTEST_DOMAIN.len() + agent_id.len() + kid.len() + timestamp.len() + payload.len() + 16,
    );
    out.extend_from_slice(A2A_ATTEST_DOMAIN);
    push_lp(&mut out, agent_id.as_bytes());
    push_lp(&mut out, kid.as_bytes());
    push_lp(&mut out, timestamp.as_bytes());
    push_lp(&mut out, payload);
    out
}

/// Parse an optional raw `x-a2a-attestation` header value.
///
/// # Errors
///
/// Returns [`A2aAttestationError::Malformed`] when the header is present but
/// empty or not valid JSON matching [`A2aAttestationEnvelope`].
pub fn parse_attestation_header(
    raw: Option<&str>,
) -> Result<Option<A2aAttestationEnvelope>, A2aAttestationError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(A2aAttestationError::Malformed);
    }
    serde_json::from_str::<A2aAttestationEnvelope>(trimmed)
        .map(Some)
        .map_err(|_| A2aAttestationError::Malformed)
}

fn decode_sig(b64: &str) -> Result<Signature, A2aAttestationError> {
    let bytes = B64_URL_NO_PAD
        .decode(b64)
        .or_else(|_| B64_STANDARD.decode(b64))
        .map_err(|_| A2aAttestationError::Malformed)?;
    let sig_bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| A2aAttestationError::Malformed)?;
    Ok(Signature::from_bytes(&sig_bytes))
}

fn validate_timestamp_freshness(
    raw_ts: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), A2aAttestationError> {
    let parsed = chrono::DateTime::parse_from_rfc3339(raw_ts)
        .map_err(|_| A2aAttestationError::InvalidTimestamp)?;
    let delta = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
    if delta.num_seconds().abs() > MAX_ATTESTATION_SKEW_SECS {
        return Err(A2aAttestationError::StaleTimestamp);
    }
    Ok(())
}

/// Verify an inbound A2A request under `policy`.
///
/// Always rejects forged/malformed/mismatched/stale/unknown-key envelopes with
/// [`A2aAttestationError`], even when `policy.required == false`.
///
/// `resolve_pubkey` receives `(authenticated_agent_id, kid)` so the registry
/// binds each key identifier strictly to its owning agent.
///
/// # Errors
///
/// Returns an [`A2aAttestationError`] mapped to HTTP `403 Forbidden`.
pub fn verify_request_attestation<F>(
    policy: A2aAttestationPolicy,
    authenticated_agent_id: &str,
    envelope: Option<&A2aAttestationEnvelope>,
    payload: &[u8],
    resolve_pubkey: F,
) -> Result<A2aAttestationOutcome, A2aAttestationError>
where
    F: FnOnce(&str, &str) -> Option<VerifyingKey>,
{
    let Some(env) = envelope else {
        if policy.required {
            return Err(A2aAttestationError::RequiredMissing);
        }
        return Ok(A2aAttestationOutcome::Claimed { trust_weight: 0.0 });
    };

    if env.agent_id.trim().is_empty()
        || env.kid.trim().is_empty()
        || env.timestamp.trim().is_empty()
        || env.signature_b64.trim().is_empty()
    {
        return Err(A2aAttestationError::Malformed);
    }
    if env.agent_id != authenticated_agent_id {
        return Err(A2aAttestationError::AgentMismatch);
    }
    validate_timestamp_freshness(&env.timestamp, chrono::Utc::now())?;
    let sig = decode_sig(&env.signature_b64)?;
    let vk =
        resolve_pubkey(authenticated_agent_id, &env.kid).ok_or(A2aAttestationError::UnknownKey)?;
    let msg = canonical_attestation_bytes(&env.agent_id, &env.kid, &env.timestamp, payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| A2aAttestationError::InvalidSignature)?;

    Ok(A2aAttestationOutcome::Attested {
        agent_id: env.agent_id.clone(),
        kid: env.kid.clone(),
        trust_weight: 1.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn test_key(seed: u8) -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn sign_env_at(
        sk: &SigningKey,
        agent_id: &str,
        kid: &str,
        ts: &str,
        payload: &[u8],
    ) -> A2aAttestationEnvelope {
        let bytes = canonical_attestation_bytes(agent_id, kid, ts, payload);
        let sig = sk.sign(&bytes);
        A2aAttestationEnvelope {
            agent_id: agent_id.to_string(),
            kid: kid.to_string(),
            timestamp: ts.to_string(),
            signature_b64: B64_URL_NO_PAD.encode(sig.to_bytes()),
        }
    }

    fn sign_env(
        sk: &SigningKey,
        agent_id: &str,
        kid: &str,
        payload: &[u8],
    ) -> A2aAttestationEnvelope {
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        sign_env_at(sk, agent_id, kid, &ts, payload)
    }

    #[test]
    fn general_interop_marks_unattested_as_claimed_with_zero_weight() {
        let policy = A2aAttestationPolicy::resolve(false, false);
        assert!(!policy.required);
        assert!(validate_startup_policy(policy, false).is_ok());

        let out = verify_request_attestation(policy, "alice", None, b"{}", |_, _| None).unwrap();
        assert_eq!(out.label(), "claimed");
        assert!((out.m13_weight() - 0.0).abs() < f64::EPSILON);
        assert!(out.kid().is_none());
    }

    #[test]
    fn forged_or_malformed_envelope_is_rejected_even_when_optional() {
        let policy = A2aAttestationPolicy::resolve(false, false);
        let (sk, vk) = test_key(7);
        let env = sign_env(&sk, "alice", "kid-1", b"original");

        // Tampered payload => InvalidSignature
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&env), b"tampered", |_, _| Some(vk)),
            Err(A2aAttestationError::InvalidSignature)
        );
        // Agent mismatch => AgentMismatch
        assert_eq!(
            verify_request_attestation(policy, "bob", Some(&env), b"original", |_, _| Some(vk)),
            Err(A2aAttestationError::AgentMismatch)
        );
        // Unknown kid => UnknownKey
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&env), b"original", |_, _| None),
            Err(A2aAttestationError::UnknownKey)
        );
        // Cross-agent kid reuse => UnknownKey (kid bound to owning agent)
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&env), b"original", |agent, k| {
                (agent == "bob" && k == "kid-1").then_some(vk)
            }),
            Err(A2aAttestationError::UnknownKey)
        );
        // Invalid timestamp => InvalidTimestamp
        let bad_ts = sign_env_at(&sk, "alice", "kid-1", "not-a-timestamp", b"original");
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&bad_ts), b"original", |_, _| Some(
                vk
            )),
            Err(A2aAttestationError::InvalidTimestamp)
        );
        // Stale timestamp => StaleTimestamp
        let old_ts = (chrono::Utc::now()
            - chrono::Duration::seconds(MAX_ATTESTATION_SKEW_SECS + 60))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let stale = sign_env_at(&sk, "alice", "kid-1", &old_ts, b"original");
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&stale), b"original", |_, _| Some(vk)),
            Err(A2aAttestationError::StaleTimestamp)
        );
        // Malformed empty header / garbage signature
        assert_eq!(
            parse_attestation_header(Some("  ")),
            Err(A2aAttestationError::Malformed)
        );
        let bad = A2aAttestationEnvelope {
            signature_b64: "not-base64!!!".to_string(),
            ..env
        };
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&bad), b"original", |_, _| Some(vk)),
            Err(A2aAttestationError::Malformed)
        );
    }

    #[test]
    fn valid_envelope_attests_with_unit_weight() {
        let policy = A2aAttestationPolicy::resolve(true, false);
        let (sk, vk) = test_key(42);
        let payload = br#"{"jsonrpc":"2.0","method":"SendMessage"}"#;
        let env = sign_env(&sk, "alice", "kid-42", payload);

        let out = verify_request_attestation(policy, "alice", Some(&env), payload, |a, k| {
            (a == "alice" && k == "kid-42").then_some(vk)
        })
        .unwrap();
        assert_eq!(out.label(), "attested");
        assert!((out.m13_weight() - 1.0).abs() < f64::EPSILON);
        assert_eq!(out.kid(), Some("kid-42"));
    }

    #[test]
    fn hardened_and_cross_org_require_attestation_and_fail_closed_at_boot() {
        let asi = A2aAttestationPolicy::resolve(true, false);
        assert!(asi.required);
        assert_eq!(
            validate_startup_policy(asi, false),
            Err(A2aAttestationError::MissingVerifyingKeys)
        );
        assert!(validate_startup_policy(asi, true).is_ok());
        assert_eq!(
            verify_request_attestation(asi, "alice", None, b"{}", |_, _| None),
            Err(A2aAttestationError::RequiredMissing)
        );

        let xorg = A2aAttestationPolicy::resolve(false, true);
        assert!(xorg.required);
        assert!(xorg.cross_org_sovereign);
        assert_eq!(
            validate_startup_policy(xorg, false),
            Err(A2aAttestationError::MissingVerifyingKeys)
        );
    }

    #[test]
    fn error_display_and_header_parsing_and_malformed_envelopes() {
        let all_errors = [
            (
                A2aAttestationError::RequiredMissing,
                "a2a attestation required by policy",
            ),
            (
                A2aAttestationError::Malformed,
                "malformed a2a attestation envelope",
            ),
            (
                A2aAttestationError::UnknownKey,
                "unknown a2a attestation key id",
            ),
            (
                A2aAttestationError::InvalidSignature,
                "invalid a2a attestation signature",
            ),
            (
                A2aAttestationError::AgentMismatch,
                "a2a attestation agent_id mismatch",
            ),
            (
                A2aAttestationError::InvalidTimestamp,
                "invalid a2a attestation timestamp",
            ),
            (
                A2aAttestationError::StaleTimestamp,
                "stale a2a attestation timestamp",
            ),
            (
                A2aAttestationError::MissingVerifyingKeys,
                "a2a attestation required but no verifying keys are configured",
            ),
        ];
        for (err, expected) in all_errors {
            assert_eq!(err.to_string(), expected);
        }

        // parse_attestation_header: None, invalid JSON, and valid envelope JSON.
        assert_eq!(parse_attestation_header(None), Ok(None));
        assert_eq!(
            parse_attestation_header(Some("{not-valid-json")),
            Err(A2aAttestationError::Malformed)
        );
        let (sk, vk) = test_key(19);
        let env = sign_env(&sk, "alice", "kid-19", b"body");
        let raw_json = serde_json::to_string(&env).expect("serialize envelope");
        assert_eq!(
            parse_attestation_header(Some(&raw_json)),
            Ok(Some(env.clone()))
        );

        let policy = A2aAttestationPolicy::resolve(false, false);
        // Empty required field -> Malformed.
        let empty_kid = A2aAttestationEnvelope {
            kid: "  ".to_string(),
            ..env.clone()
        };
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&empty_kid), b"body", |_, _| Some(vk)),
            Err(A2aAttestationError::Malformed)
        );
        // Valid base64url but wrong signature byte length (!= 64) -> Malformed.
        let short_sig = A2aAttestationEnvelope {
            signature_b64: B64_URL_NO_PAD.encode([0u8; 32]),
            ..env
        };
        assert_eq!(
            verify_request_attestation(policy, "alice", Some(&short_sig), b"body", |_, _| Some(vk)),
            Err(A2aAttestationError::Malformed)
        );
    }
}
