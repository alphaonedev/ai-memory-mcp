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

/// Domain-separation tag for legacy Ed25519 A2A attestation signing preimages.
pub const A2A_ATTEST_DOMAIN: &[u8] = b"ai-memory-a2a-attest-v1\0";
/// Domain-separation tag for suite-bound (PQC-aware) A2A attestation signing
/// preimages (`#10881` — commits `suite` inside the signed bytes).
pub const A2A_ATTEST_DOMAIN_V2: &[u8] = b"ai-memory-a2a-attest-v2\0";
/// HTTP header carrying a JSON-encoded [`A2aAttestationEnvelope`] (optional
/// under general interop, mandatory when `policy.required == true`).
pub const HEADER_A2A_ATTESTATION: &str = "x-a2a-attestation";
/// System metadata key storing the attestation outcome label (`attested` or `claimed`).
pub const META_A2A_ATTESTATION: &str = "a2a_attestation";
/// System metadata key storing the M-13 trust weight (`1.0` attested, `0.0` claimed).
pub const META_A2A_M13_WEIGHT: &str = "a2a_m13_weight";
/// System metadata key storing the verifying key id when attested.
pub const META_A2A_ATTEST_KID: &str = "a2a_attest_kid";
/// System metadata key storing the verified attestation signature suite
/// (`ed25519`, `hybrid-ed25519-mldsa87`, or `mldsa87`).
pub const META_A2A_ATTEST_SUITE: &str = "a2a_attest_suite";
/// Raw FIPS 204 ML-DSA-87 public-key byte length (CNSA 2.0) for A2A envelopes.
pub const A2A_MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// Raw FIPS 204 ML-DSA-87 signature byte length (CNSA 2.0) for A2A envelopes.
pub const A2A_MLDSA87_SIGNATURE_LEN: usize = 4627;
/// Canonical wire/metadata name for the hybrid Ed25519 + ML-DSA-87 suite.
pub const SUITE_NAME_HYBRID_PQC: &str = "hybrid-ed25519-mldsa87";
/// Maximum allowed clock skew (in seconds) between an attestation envelope
/// RFC 3339 timestamp and server UTC time.
pub const MAX_ATTESTATION_SKEW_SECS: i64 = 300;

/// A2A attestation signature suite matching `ai-memory v1.1.0`'s `SuiteId`
/// (`ed25519`, `hybrid-ed25519-mldsa87`, `mldsa87`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum A2aAttestationSuite {
    /// Classical Ed25519 (`ed25519`, rank `0`).
    Ed25519,
    /// Hybrid dual Ed25519 + FIPS 204 ML-DSA-87 (`hybrid-ed25519-mldsa87`, rank `1`, strict AND).
    HybridEd25519MlDsa87,
    /// Pure FIPS 204 ML-DSA-87 CNSA 2.0 (`mldsa87`, rank `2`).
    MlDsa87,
}

impl A2aAttestationSuite {
    /// Canonical wire/metadata name matching `SuiteId::as_str`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::HybridEd25519MlDsa87 => SUITE_NAME_HYBRID_PQC,
            Self::MlDsa87 => "mldsa87",
        }
    }

    /// Parse a canonical suite name (`ed25519`, `hybrid-ed25519-mldsa87`, `mldsa87`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ed25519" | "ed25519-sha256" => Some(Self::Ed25519),
            SUITE_NAME_HYBRID_PQC | "ed25519+mldsa87" => Some(Self::HybridEd25519MlDsa87),
            "mldsa87" | "ml-dsa-87" | "mldsa87-sha384" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Monotonic anti-downgrade rank: `Ed25519 (0) < HybridEd25519MlDsa87 (1) < MlDsa87 (2)`.
    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Ed25519 => 0,
            Self::HybridEd25519MlDsa87 => 1,
            Self::MlDsa87 => 2,
        }
    }

    /// True when this suite provides post-quantum signature resistance (FIPS 204 ML-DSA-87).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::HybridEd25519MlDsa87 | Self::MlDsa87)
    }
}

/// Enrolled verifying key material for one `(agent_id, kid)` pair.
///
/// The enrolled key material and deployment `min_suite` are the SOLE authority
/// for selecting the verification suite (spec §2.4 anti-downgrade).
#[derive(Debug, Clone, Default)]
pub struct A2aAttestationVerifyingKeys {
    /// Enrolled 32-byte Ed25519 verifying key, if present.
    pub ed25519: Option<VerifyingKey>,
    /// Enrolled raw 2,592-byte FIPS 204 ML-DSA-87 public key, if present.
    pub mldsa87: Option<Vec<u8>>,
}

/// Pure flag-level PQC suite authority decision (`#10882` Kani + Lean 4 Trust Kernel).
///
/// Called directly by [`A2aAttestationVerifyingKeys::resolve_required_suite`]
/// so production code, Kani MIR harnesses, and Lean 4 proofs execute the exact
/// same anti-downgrade logic.
///
/// # Errors
///
/// Returns [`A2aAttestationError::UnknownKey`] when neither key is enrolled,
/// or [`A2aAttestationError::SuiteDowngrade`] when enrolled keys cannot satisfy
/// `min_suite`.
pub const fn resolve_required_suite_flags(
    has_ed: bool,
    has_pq: bool,
    min_suite: A2aAttestationSuite,
) -> Result<A2aAttestationSuite, A2aAttestationError> {
    if !has_ed && !has_pq {
        return Err(A2aAttestationError::UnknownKey);
    }
    match min_suite {
        A2aAttestationSuite::MlDsa87 => {
            if has_pq {
                Ok(A2aAttestationSuite::MlDsa87)
            } else {
                Err(A2aAttestationError::SuiteDowngrade)
            }
        }
        A2aAttestationSuite::HybridEd25519MlDsa87 => match (has_ed, has_pq) {
            (true, true) => Ok(A2aAttestationSuite::HybridEd25519MlDsa87),
            (false, true) => Ok(A2aAttestationSuite::MlDsa87),
            (_, false) => Err(A2aAttestationError::SuiteDowngrade),
        },
        A2aAttestationSuite::Ed25519 => match (has_ed, has_pq) {
            (true, true) => Ok(A2aAttestationSuite::HybridEd25519MlDsa87),
            (false, true) => Ok(A2aAttestationSuite::MlDsa87),
            (true, false) => Ok(A2aAttestationSuite::Ed25519),
            (false, false) => Err(A2aAttestationError::UnknownKey),
        },
    }
}

/// Pure wire-suite anti-downgrade gate (`#10882` Kani + Lean 4 Trust Kernel).
///
/// Enforces Spec §2.4: the wire `declared` suite is strictly advisory and NEVER
/// weakens the enrolled `required` suite.
///
/// # Errors
///
/// Returns [`A2aAttestationError::SuiteDowngrade`],
/// [`A2aAttestationError::SuiteMismatch`], or [`A2aAttestationError::Malformed`].
pub const fn check_wire_suite_gate(
    required: A2aAttestationSuite,
    declared: Option<A2aAttestationSuite>,
    has_ed_sig: bool,
    has_pq_sig: bool,
) -> Result<(), A2aAttestationError> {
    match required {
        A2aAttestationSuite::Ed25519 => {
            if !has_ed_sig {
                return Err(A2aAttestationError::Malformed);
            }
            if has_pq_sig {
                return Err(A2aAttestationError::SuiteMismatch);
            }
            match declared {
                None | Some(A2aAttestationSuite::Ed25519) => Ok(()),
                Some(_) => Err(A2aAttestationError::SuiteMismatch),
            }
        }
        A2aAttestationSuite::HybridEd25519MlDsa87 => match declared {
            None => Err(A2aAttestationError::SuiteDowngrade),
            Some(d) => {
                if d.security_rank() < required.security_rank() {
                    return Err(A2aAttestationError::SuiteDowngrade);
                }
                if !matches!(d, A2aAttestationSuite::HybridEd25519MlDsa87) {
                    return Err(A2aAttestationError::SuiteMismatch);
                }
                if !has_ed_sig {
                    return Err(A2aAttestationError::Malformed);
                }
                if !has_pq_sig {
                    return Err(A2aAttestationError::SuiteDowngrade);
                }
                Ok(())
            }
        },
        A2aAttestationSuite::MlDsa87 => match declared {
            None => Err(A2aAttestationError::SuiteDowngrade),
            Some(d) => {
                if d.security_rank() < required.security_rank() {
                    return Err(A2aAttestationError::SuiteDowngrade);
                }
                if !has_pq_sig {
                    return Err(A2aAttestationError::SuiteDowngrade);
                }
                Ok(())
            }
        },
    }
}

/// Pure signature-outcome combiner enforcing strict AND for hybrid suites
/// (`#10882` Kani + Lean 4 Trust Kernel).
///
/// # Errors
///
/// Returns [`A2aAttestationError::InvalidSignature`] if any required signature
/// failed verification.
pub const fn evaluate_signature_outcomes(
    required: A2aAttestationSuite,
    ed_ok: bool,
    pq_ok: bool,
) -> Result<(), A2aAttestationError> {
    let ok = match required {
        A2aAttestationSuite::Ed25519 => ed_ok,
        A2aAttestationSuite::HybridEd25519MlDsa87 => ed_ok && pq_ok,
        A2aAttestationSuite::MlDsa87 => pq_ok,
    };
    if ok {
        Ok(())
    } else {
        Err(A2aAttestationError::InvalidSignature)
    }
}

/// Overflow-free symmetric timestamp skew check across the entire `i64` epoch
/// range (`#10882` — prevents `i64::MIN.abs()` overflow caught during formal
/// modeling).
#[must_use]
pub const fn is_timestamp_within_skew(now_secs: i64, env_secs: i64) -> bool {
    let diff = (now_secs as i128) - (env_secs as i128);
    diff.unsigned_abs() <= (MAX_ATTESTATION_SKEW_SECS as u128)
}

/// Pure monotonic SSE cursor advance (`#10882`): returns `Some(event_seq)` iff
/// `event_seq > last_emitted` (strictly increasing, zero duplicates, zero
/// regressions).
#[must_use]
pub const fn advance_sse_cursor(last_emitted: i64, event_seq: i64) -> Option<i64> {
    if event_seq > last_emitted {
        Some(event_seq)
    } else {
        None
    }
}

impl A2aAttestationVerifyingKeys {
    /// Construct verifying keys holding only an Ed25519 key.
    #[must_use]
    pub const fn ed25519_only(vk: VerifyingKey) -> Self {
        Self {
            ed25519: Some(vk),
            mldsa87: None,
        }
    }

    /// Resolve the mandatory verification suite from enrolled keys + deployment
    /// minimum suite (anti-downgrade: enrolled PQC key cannot be downgraded to
    /// classical Ed25519).
    ///
    /// # Errors
    ///
    /// Returns [`A2aAttestationError::UnknownKey`] if no valid keys are
    /// enrolled, or [`A2aAttestationError::SuiteDowngrade`] if the enrolled
    /// keys cannot satisfy `min_suite`.
    pub fn resolve_required_suite(
        &self,
        min_suite: A2aAttestationSuite,
    ) -> Result<A2aAttestationSuite, A2aAttestationError> {
        let has_ed = self.ed25519.is_some();
        // Fail closed (#10882 Round-1 3x3 audit, Voter 1C): if an ML-DSA-87
        // key is enrolled (`Some`), a corrupted/wrong-length key MUST fail
        // closed instead of silently setting `has_pq = false` and downgrading
        // to classical Ed25519.
        let has_pq = match self.mldsa87.as_deref() {
            None => false,
            Some(pk) if pk.len() == A2A_MLDSA87_PUBLIC_KEY_LEN => true,
            Some(_) => return Err(A2aAttestationError::SuiteDowngrade),
        };
        resolve_required_suite_flags(has_ed, has_pq, min_suite)
    }
}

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

/// Optional Ed25519 / Hybrid / ML-DSA-87 attestation envelope carried with an
/// A2A RPC request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aAttestationEnvelope {
    /// Claimed sender agent id (must equal the authenticated caller).
    pub agent_id: String,
    /// Enrolled verifying key identifier.
    pub kid: String,
    /// RFC 3339 timestamp included in the signed preimage.
    pub timestamp: String,
    /// Base64 or base64url-no-pad encoded 64-byte Ed25519 signature (required
    /// for `ed25519` and `hybrid-ed25519-mldsa87`; empty only for pure `mldsa87`).
    #[serde(default)]
    pub signature_b64: String,
    /// Optional advisory suite tag (`"ed25519"`, `"hybrid-ed25519-mldsa87"`,
    /// `"mldsa87"`). Committed inside v2 signed bytes; NEVER selects a weaker
    /// verifier than enrolled key / deployment policy (spec §2.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    /// Base64 or base64url-no-pad encoded 4,627-byte FIPS 204 ML-DSA-87
    /// signature (required for `hybrid-ed25519-mldsa87` and `mldsa87`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_b64: Option<String>,
}

/// Verified outcome stamped onto inbound A2A messages and tasks.
#[derive(Debug, Clone, PartialEq)]
pub enum A2aAttestationOutcome {
    /// Valid strict cryptographic signature(s) matched an enrolled `kid` for
    /// the caller under `suite`.
    Attested {
        /// Authenticated agent id bound by the signature.
        agent_id: String,
        /// Enrolled verifying key id used.
        kid: String,
        /// Verified signature suite (`ed25519`, `hybrid-ed25519-mldsa87`, `mldsa87`).
        suite: A2aAttestationSuite,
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

    /// Verified signature suite if attested.
    #[must_use]
    pub const fn suite(&self) -> Option<A2aAttestationSuite> {
        match self {
            Self::Attested { suite, .. } => Some(*suite),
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
    /// Strict Ed25519 or FIPS 204 ML-DSA-87 signature verification failed.
    InvalidSignature,
    /// Envelope `agent_id` does not match the authenticated caller identity.
    AgentMismatch,
    /// Envelope `timestamp` is not valid RFC 3339.
    InvalidTimestamp,
    /// Envelope `timestamp` falls outside the freshness skew window.
    StaleTimestamp,
    /// Hardened/cross-org startup refused because no verifying keys are configured.
    MissingVerifyingKeys,
    /// Envelope attempted to downgrade below the enrolled key or deployment PQC suite.
    SuiteDowngrade,
    /// Envelope declared an unknown or mismatched suite tag.
    SuiteMismatch,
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
            Self::SuiteDowngrade => "a2a attestation signature suite downgrade refused",
            Self::SuiteMismatch => "a2a attestation signature suite mismatch",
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

/// Build the domain-separated, length-prefixed canonical bytes signed by a
/// legacy v1 Ed25519 [`A2aAttestationEnvelope`].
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

/// Build the suite-bound domain-separated, length-prefixed v2 canonical bytes
/// signed by a PQC-aware (`ed25519`, `hybrid-ed25519-mldsa87`, `mldsa87`)
/// [`A2aAttestationEnvelope`]. Commits `suite.as_str()` inside the signed
/// bytes so the suite tag cannot be mutated or stripped in transit.
#[must_use]
pub fn canonical_attestation_bytes_v2(
    agent_id: &str,
    kid: &str,
    timestamp: &str,
    suite: A2aAttestationSuite,
    payload: &[u8],
) -> Vec<u8> {
    fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let suite_str = suite.as_str();
    let mut out = Vec::with_capacity(
        A2A_ATTEST_DOMAIN_V2.len()
            + agent_id.len()
            + kid.len()
            + timestamp.len()
            + suite_str.len()
            + payload.len()
            + 20,
    );
    out.extend_from_slice(A2A_ATTEST_DOMAIN_V2);
    push_lp(&mut out, agent_id.as_bytes());
    push_lp(&mut out, kid.as_bytes());
    push_lp(&mut out, timestamp.as_bytes());
    push_lp(&mut out, suite_str.as_bytes());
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

fn decode_pq_sig(b64: &str) -> Result<Vec<u8>, A2aAttestationError> {
    let bytes = B64_URL_NO_PAD
        .decode(b64)
        .or_else(|_| B64_STANDARD.decode(b64))
        .map_err(|_| A2aAttestationError::Malformed)?;
    if bytes.len() != A2A_MLDSA87_SIGNATURE_LEN {
        return Err(A2aAttestationError::Malformed);
    }
    Ok(bytes)
}

fn validate_timestamp_freshness(
    raw_ts: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), A2aAttestationError> {
    let parsed = chrono::DateTime::parse_from_rfc3339(raw_ts)
        .map_err(|_| A2aAttestationError::InvalidTimestamp)?;
    if !is_timestamp_within_skew(
        now.timestamp(),
        parsed.with_timezone(&chrono::Utc).timestamp(),
    ) {
        return Err(A2aAttestationError::StaleTimestamp);
    }
    Ok(())
}

/// Verify an inbound A2A request under `policy` (classical Ed25519 helper
/// retained for backward compatibility; production ingress calls
/// [`verify_request_attestation_pqc`]).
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
    verify_request_attestation_pqc(
        policy,
        A2aAttestationSuite::Ed25519,
        authenticated_agent_id,
        envelope,
        payload,
        |agent, kid| resolve_pubkey(agent, kid).map(A2aAttestationVerifyingKeys::ed25519_only),
        |_, _, _| false,
    )
}

/// Verify an inbound A2A request under `policy` and `min_suite` with full
/// `ai-memory v1.1.0` PQC parity (`ed25519`, `hybrid-ed25519-mldsa87` strict
/// AND, or pure `mldsa87` CNSA 2.0) and anti-downgrade enforcement (spec §2.4).
///
/// The wire `envelope.suite` is strictly advisory and NEVER selects a weaker
/// verifier: the enrolled key material and `min_suite` determine the required
/// suite, and any downgrade or suite mismatch fails closed (`403 Forbidden`).
///
/// # Errors
///
/// Returns an [`A2aAttestationError`] mapped to HTTP `403 Forbidden`.
/// Pure fail-closed policy gate for missing (`None`) attestation envelopes.
///
/// Called directly as the first step of [`verify_request_attestation_pqc`]:
/// refuses with [`A2aAttestationError::RequiredMissing`] whenever
/// `policy.required == true`, and otherwise returns `Claimed { trust_weight: 0.0 }`.
pub fn evaluate_missing_envelope(
    policy: A2aAttestationPolicy,
) -> Result<A2aAttestationOutcome, A2aAttestationError> {
    if policy.required {
        return Err(A2aAttestationError::RequiredMissing);
    }
    Ok(A2aAttestationOutcome::Claimed { trust_weight: 0.0 })
}

pub fn verify_request_attestation_pqc<K, P>(
    policy: A2aAttestationPolicy,
    min_suite: A2aAttestationSuite,
    authenticated_agent_id: &str,
    envelope: Option<&A2aAttestationEnvelope>,
    payload: &[u8],
    resolve_keys: K,
    verify_mldsa87: P,
) -> Result<A2aAttestationOutcome, A2aAttestationError>
where
    K: FnOnce(&str, &str) -> Option<A2aAttestationVerifyingKeys>,
    P: FnOnce(&[u8], &[u8], &[u8]) -> bool,
{
    let Some(env) = envelope else {
        return evaluate_missing_envelope(policy);
    };

    if env.agent_id.trim().is_empty()
        || env.kid.trim().is_empty()
        || env.timestamp.trim().is_empty()
    {
        return Err(A2aAttestationError::Malformed);
    }
    if env.agent_id != authenticated_agent_id {
        return Err(A2aAttestationError::AgentMismatch);
    }
    validate_timestamp_freshness(&env.timestamp, chrono::Utc::now())?;

    let keys =
        resolve_keys(authenticated_agent_id, &env.kid).ok_or(A2aAttestationError::UnknownKey)?;
    let required_suite = keys.resolve_required_suite(min_suite)?;
    let declared_suite = match env.suite.as_deref() {
        None => None,
        Some(raw) => {
            Some(A2aAttestationSuite::from_name(raw).ok_or(A2aAttestationError::SuiteMismatch)?)
        }
    };
    let has_ed_sig = !env.signature_b64.trim().is_empty();
    let has_pq_sig = env
        .pq_signature_b64
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    check_wire_suite_gate(required_suite, declared_suite, has_ed_sig, has_pq_sig)?;

    match required_suite {
        A2aAttestationSuite::Ed25519 => {
            let msg = if declared_suite.is_some() {
                canonical_attestation_bytes_v2(
                    &env.agent_id,
                    &env.kid,
                    &env.timestamp,
                    A2aAttestationSuite::Ed25519,
                    payload,
                )
            } else {
                canonical_attestation_bytes(&env.agent_id, &env.kid, &env.timestamp, payload)
            };
            let sig = decode_sig(&env.signature_b64)?;
            let vk = keys.ed25519.ok_or(A2aAttestationError::UnknownKey)?;
            let ed_ok = vk.verify_strict(&msg, &sig).is_ok();
            evaluate_signature_outcomes(required_suite, ed_ok, false)?;
        }
        A2aAttestationSuite::HybridEd25519MlDsa87 => {
            let pq_b64 = env
                .pq_signature_b64
                .as_deref()
                .ok_or(A2aAttestationError::SuiteDowngrade)?;
            let ed_sig = decode_sig(&env.signature_b64)?;
            let pq_sig = decode_pq_sig(pq_b64)?;
            let ed_vk = keys.ed25519.ok_or(A2aAttestationError::UnknownKey)?;
            let pq_pk = keys
                .mldsa87
                .as_deref()
                .filter(|pk| pk.len() == A2A_MLDSA87_PUBLIC_KEY_LEN)
                .ok_or(A2aAttestationError::UnknownKey)?;
            let msg = canonical_attestation_bytes_v2(
                &env.agent_id,
                &env.kid,
                &env.timestamp,
                required_suite,
                payload,
            );
            // Strict AND: BOTH Ed25519 and FIPS 204 ML-DSA-87 must verify.
            let ed_ok = ed_vk.verify_strict(&msg, &ed_sig).is_ok();
            let pq_ok = verify_mldsa87(pq_pk, &msg, &pq_sig);
            evaluate_signature_outcomes(required_suite, ed_ok, pq_ok)?;
        }
        A2aAttestationSuite::MlDsa87 => {
            let pq_b64 = env
                .pq_signature_b64
                .as_deref()
                .ok_or(A2aAttestationError::SuiteDowngrade)?;
            let pq_sig = decode_pq_sig(pq_b64)?;
            let pq_pk = keys
                .mldsa87
                .as_deref()
                .filter(|pk| pk.len() == A2A_MLDSA87_PUBLIC_KEY_LEN)
                .ok_or(A2aAttestationError::UnknownKey)?;
            let msg = canonical_attestation_bytes_v2(
                &env.agent_id,
                &env.kid,
                &env.timestamp,
                required_suite,
                payload,
            );
            let pq_ok = verify_mldsa87(pq_pk, &msg, &pq_sig);
            evaluate_signature_outcomes(required_suite, false, pq_ok)?;
        }
    }

    Ok(A2aAttestationOutcome::Attested {
        agent_id: env.agent_id.clone(),
        kid: env.kid.clone(),
        suite: required_suite,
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
            suite: None,
            pq_signature_b64: None,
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

    #[test]
    fn pqc_hybrid_and_mldsa87_strict_and_and_anti_downgrade() {
        let policy = A2aAttestationPolicy::resolve(true, false);
        let (sk, vk) = test_key(55);
        let pq_pk = vec![0xA5u8; A2A_MLDSA87_PUBLIC_KEY_LEN];
        let pq_sig_good = vec![0x5Au8; A2A_MLDSA87_SIGNATURE_LEN];
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let payload = br#"{"jsonrpc":"2.0","method":"SendMessage"}"#;

        // Build valid hybrid envelope.
        let msg_hybrid = canonical_attestation_bytes_v2(
            "alice",
            "alice",
            &ts,
            A2aAttestationSuite::HybridEd25519MlDsa87,
            payload,
        );
        let ed_sig = sk.sign(&msg_hybrid);
        let hybrid_env = A2aAttestationEnvelope {
            agent_id: "alice".to_string(),
            kid: "alice".to_string(),
            timestamp: ts.clone(),
            signature_b64: B64_URL_NO_PAD.encode(ed_sig.to_bytes()),
            suite: Some(SUITE_NAME_HYBRID_PQC.to_string()),
            pq_signature_b64: Some(B64_URL_NO_PAD.encode(&pq_sig_good)),
        };

        let keys = || {
            Some(A2aAttestationVerifyingKeys {
                ed25519: Some(vk),
                mldsa87: Some(pq_pk.clone()),
            })
        };

        // 1. Both Ed25519 + ML-DSA-87 verify -> Attested(HybridEd25519MlDsa87).
        let out = verify_request_attestation_pqc(
            policy,
            A2aAttestationSuite::HybridEd25519MlDsa87,
            "alice",
            Some(&hybrid_env),
            payload,
            |_, _| keys(),
            |pk, msg, sig| {
                pk == pq_pk.as_slice()
                    && msg == msg_hybrid.as_slice()
                    && sig == pq_sig_good.as_slice()
            },
        )
        .expect("valid hybrid attestation must pass");
        assert_eq!(out.suite(), Some(A2aAttestationSuite::HybridEd25519MlDsa87));
        assert_eq!(out.label(), "attested");

        // 2. Strict AND: valid Ed25519 + invalid ML-DSA-87 -> InvalidSignature.
        assert_eq!(
            verify_request_attestation_pqc(
                policy,
                A2aAttestationSuite::HybridEd25519MlDsa87,
                "alice",
                Some(&hybrid_env),
                payload,
                |_, _| keys(),
                |_, _, _| false,
            ),
            Err(A2aAttestationError::InvalidSignature)
        );

        // 3. Anti-downgrade: PQC-enrolled agent sending Ed25519-only envelope -> SuiteDowngrade
        //    EVEN when deployment min_suite is Ed25519!
        let ed_only_env = sign_env_at(&sk, "alice", "alice", &ts, payload);
        assert_eq!(
            verify_request_attestation_pqc(
                policy,
                A2aAttestationSuite::Ed25519,
                "alice",
                Some(&ed_only_env),
                payload,
                |_, _| keys(),
                |_, _, _| true,
            ),
            Err(A2aAttestationError::SuiteDowngrade)
        );

        // 4. Deployment min_suite = Hybrid rejects classical-only key -> SuiteDowngrade.
        assert_eq!(
            verify_request_attestation_pqc(
                policy,
                A2aAttestationSuite::HybridEd25519MlDsa87,
                "alice",
                Some(&ed_only_env),
                payload,
                |_, _| Some(A2aAttestationVerifyingKeys::ed25519_only(vk)),
                |_, _, _| true,
            ),
            Err(A2aAttestationError::SuiteDowngrade)
        );

        // 5. Pure ML-DSA-87 CNSA 2.0 mode succeeds without Ed25519 signature.
        let msg_pq = canonical_attestation_bytes_v2(
            "alice",
            "alice#mldsa87",
            &ts,
            A2aAttestationSuite::MlDsa87,
            payload,
        );
        let pq_env = A2aAttestationEnvelope {
            agent_id: "alice".to_string(),
            kid: "alice#mldsa87".to_string(),
            timestamp: ts,
            signature_b64: String::new(),
            suite: Some("mldsa87".to_string()),
            pq_signature_b64: Some(B64_URL_NO_PAD.encode(&pq_sig_good)),
        };
        let out_pq = verify_request_attestation_pqc(
            policy,
            A2aAttestationSuite::MlDsa87,
            "alice",
            Some(&pq_env),
            payload,
            |_, _| {
                Some(A2aAttestationVerifyingKeys {
                    ed25519: None,
                    mldsa87: Some(pq_pk.clone()),
                })
            },
            |pk, msg, sig| {
                pk == pq_pk.as_slice() && msg == msg_pq.as_slice() && sig == pq_sig_good.as_slice()
            },
        )
        .expect("pure mldsa87 must pass");
        assert_eq!(out_pq.suite(), Some(A2aAttestationSuite::MlDsa87));
    }

    #[test]
    fn rust_matches_lean4_differential_oracle_exhaustively_10882() {
        use crate::agent_card_jws::{
            PinnedJwsAlg, check_selective_card_verified, classify_jws_alg, classify_jws_alg_bytes,
        };
        use crate::wire::TaskState;

        fn to_hex(bytes: &[u8]) -> String {
            let mut out = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        }

        fn from_hex(hex: &str) -> Vec<u8> {
            assert!(hex.len().is_multiple_of(2), "even hex length");
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
                .collect()
        }

        let raw = include_str!("../../../proofs/lean/diff_oracle.csv");
        let err_name = |e: &A2aAttestationError| match e {
            A2aAttestationError::RequiredMissing => "RequiredMissing",
            A2aAttestationError::Malformed => "Malformed",
            A2aAttestationError::UnknownKey => "UnknownKey",
            A2aAttestationError::InvalidSignature => "InvalidSignature",
            A2aAttestationError::AgentMismatch => "AgentMismatch",
            A2aAttestationError::InvalidTimestamp => "InvalidTimestamp",
            A2aAttestationError::StaleTimestamp => "StaleTimestamp",
            A2aAttestationError::MissingVerifyingKeys => "MissingVerifyingKeys",
            A2aAttestationError::SuiteDowngrade => "SuiteDowngrade",
            A2aAttestationError::SuiteMismatch => "SuiteMismatch",
        };
        let mut checked = 0usize;
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let cols: Vec<&str> = line.split(',').collect();
            match cols[0] {
                "RESOLVE" => {
                    let he = cols[1] == "true";
                    let hp = cols[2] == "true";
                    let ms = A2aAttestationSuite::from_name(cols[3]).expect("suite");
                    let got = match resolve_required_suite_flags(he, hp, ms) {
                        Ok(s) => format!("OK:{}", s.as_str()),
                        Err(e) => format!("ERR:{}", err_name(&e)),
                    };
                    assert_eq!(got, cols[4], "RESOLVE mismatch on {line}");
                }
                "WIRE" => {
                    let req = A2aAttestationSuite::from_name(cols[1]).expect("req");
                    let dec = if cols[2] == "none" {
                        None
                    } else {
                        Some(A2aAttestationSuite::from_name(cols[2]).expect("dec"))
                    };
                    let hes = cols[3] == "true";
                    let hps = cols[4] == "true";
                    let got = match check_wire_suite_gate(req, dec, hes, hps) {
                        Ok(()) => "OK".to_string(),
                        Err(e) => format!("ERR:{}", err_name(&e)),
                    };
                    assert_eq!(got, cols[5], "WIRE mismatch on {line}");
                }
                "OUTCOME" => {
                    let req = A2aAttestationSuite::from_name(cols[1]).expect("req");
                    let eo = cols[2] == "true";
                    let po = cols[3] == "true";
                    let got = match evaluate_signature_outcomes(req, eo, po) {
                        Ok(()) => "OK".to_string(),
                        Err(e) => format!("ERR:{}", err_name(&e)),
                    };
                    assert_eq!(got, cols[4], "OUTCOME mismatch on {line}");
                }
                "POLICY" => {
                    let asi = cols[1] == "true";
                    let xorg = cols[2] == "true";
                    let hk = cols[3] == "true";
                    let p = A2aAttestationPolicy::resolve(asi, xorg);
                    let boot = match validate_startup_policy(p, hk) {
                        Ok(()) => "OK".to_string(),
                        Err(e) => format!("ERR:{}", err_name(&e)),
                    };
                    assert_eq!(
                        p.required.to_string(),
                        cols[4],
                        "POLICY required mismatch on {line}"
                    );
                    assert_eq!(boot, cols[5], "POLICY boot mismatch on {line}");
                }
                "CANON_V1" => {
                    let bytes =
                        canonical_attestation_bytes(cols[1], cols[2], cols[3], cols[4].as_bytes());
                    assert_eq!(to_hex(&bytes), cols[5], "CANON_V1 hex mismatch on {line}");
                }
                "CANON_V2" => {
                    let suite = A2aAttestationSuite::from_name(cols[4]).expect("suite");
                    let bytes = canonical_attestation_bytes_v2(
                        cols[1],
                        cols[2],
                        cols[3],
                        suite,
                        cols[5].as_bytes(),
                    );
                    assert_eq!(to_hex(&bytes), cols[6], "CANON_V2 hex mismatch on {line}");
                }
                "TASK_STATE" => {
                    let st: TaskState = serde_json::from_str(&format!("\"{}\"", cols[1]))
                        .expect("valid wire state");
                    assert_eq!(
                        st.is_terminal().to_string(),
                        cols[2],
                        "TASK_STATE is_terminal mismatch on {line}"
                    );
                    assert_eq!(
                        crate::can_cas_transition_state(&st).to_string(),
                        cols[3],
                        "TASK_STATE can_cas_transition mismatch on {line}"
                    );
                }
                "JWS_ALG" => {
                    let mapped = |a: Option<PinnedJwsAlg>| match a {
                        Some(PinnedJwsAlg::EdDsa) => "EdDsa",
                        Some(PinnedJwsAlg::MlDsa87) => "MlDsa87",
                        None => "NONE",
                    };
                    assert_eq!(
                        mapped(classify_jws_alg(cols[1]).ok()),
                        cols[2],
                        "JWS_ALG str mismatch on {line}"
                    );
                    assert_eq!(
                        mapped(classify_jws_alg_bytes(cols[1].as_bytes())),
                        cols[2],
                        "JWS_ALG bytes mismatch on {line}"
                    );
                }
                "SELECTIVE" => {
                    let re = cols[1] == "true";
                    let rp = cols[2] == "true";
                    let ve: usize = cols[3].parse().expect("ve");
                    let vp: usize = cols[4].parse().expect("vp");
                    assert_eq!(
                        check_selective_card_verified(re, rp, ve, vp)
                            .is_ok()
                            .to_string(),
                        cols[5],
                        "SELECTIVE mismatch on {line}"
                    );
                }
                "SSE" => {
                    let mut cur: i64 = cols[1].parse().expect("init");
                    let xs: Vec<i64> = cols[2]
                        .split(';')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.parse::<i64>().expect("seq"))
                        .collect();
                    let mut emitted = Vec::new();
                    for x in xs {
                        if let Some(next) = advance_sse_cursor(cur, x) {
                            emitted.push(next.to_string());
                            cur = next;
                        }
                    }
                    assert_eq!(emitted.join(";"), cols[3], "SSE mismatch on {line}");
                }
                "SKEW" => {
                    let a: i64 = cols[1].parse().expect("a");
                    let b: i64 = cols[2].parse().expect("b");
                    assert_eq!(
                        is_timestamp_within_skew(a, b).to_string(),
                        cols[3],
                        "SKEW mismatch on {line}"
                    );
                }
                "PORT" => {
                    assert_eq!(
                        crate::public_url::valid_port_bytes(cols[1].as_bytes()).to_string(),
                        cols[2],
                        "PORT mismatch on {line}"
                    );
                }
                "REGNAME" => {
                    assert_eq!(
                        crate::public_url::valid_reg_name_bytes(cols[1].as_bytes()).to_string(),
                        cols[2],
                        "REGNAME mismatch on {line}"
                    );
                }
                "HISTLEN" => {
                    let raw = if cols[1] == "none" {
                        None
                    } else {
                        Some(cols[1].parse::<i32>().expect("i32"))
                    };
                    let got = match crate::rpc::history_length(raw) {
                        Ok(None) => "OK:none".to_string(),
                        Ok(Some(k)) => format!("OK:{k}"),
                        Err(e) => format!("ERR:{}", e.code),
                    };
                    assert_eq!(got, cols[2], "HISTLEN mismatch on {line}");
                }
                "VERSION" => {
                    let hdr = if cols[1] == "NONE" {
                        None
                    } else {
                        Some(cols[1])
                    };
                    assert_eq!(
                        crate::rpc::check_version(hdr).is_ok().to_string(),
                        cols[2],
                        "VERSION mismatch on {line}"
                    );
                }
                "VERSION_HEX" => {
                    let raw_bytes = from_hex(cols[1]);
                    let s = std::str::from_utf8(&raw_bytes).expect("utf8 version witness");
                    assert_eq!(
                        crate::rpc::check_version(Some(s)).is_ok().to_string(),
                        cols[2],
                        "VERSION_HEX mismatch on {line}"
                    );
                }
                "HTTPSTAT" => {
                    let code: i32 = cols[1].parse().expect("code");
                    assert_eq!(
                        crate::error::http_status_for(code).to_string(),
                        cols[2],
                        "HTTPSTAT mismatch on {line}"
                    );
                }
                other => panic!("unexpected oracle row kind: {other}"),
            }
            checked += 1;
        }
        assert_eq!(
            checked, 177,
            "all 177 exhaustive Lean 4 oracle rows across all 13 A2A subsystems must be verified"
        );
    }
}
