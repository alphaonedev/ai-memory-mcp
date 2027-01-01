// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Algorithm-suite binding + the anti-downgrade verifier rule for the
//! v1.0.0 crypto-core (#1941, epic #1940, spec §2.4).
//!
//! The `suite_tag` is committed **inside** the signed `SignableWrite` v2
//! bytes (spec §2.2 element [10]), which binds the suite and kills
//! `alg:none` / downgrade at the encoding layer. This module implements
//! the verifier-side rule for it.
//!
//! # Security invariant (binding, spec §2.4)
//!
//! The wire `suite_tag` is **verification-ADVISORY, never a selector.**
//! The **enrolled key/epoch is the SOLE authority** on the acceptable
//! suite; the verifier pins suite→key and only *cross-checks* the wire
//! tag. Dispatching the verification suite off the wire tag is the JWS
//! `alg`-confusion forgery class — banned.
//!
//! [`verify_suite_binding`] enforces this **structurally**: it takes the
//! caller's ENROLLED [`SuiteId`] (the authority) plus the raw wire tag,
//! and returns `Result<(), SuiteError>` — a **unit** on success. It never
//! returns a [`SuiteId`] *derived from the wire*, so a caller cannot use
//! its result to select a verify path off attacker-controlled bytes. The
//! caller must dispatch the actual signature check on the ENROLLED suite
//! it already holds. The alg-confusion attack is therefore not merely
//! rejected — it is unrepresentable in the API shape.
//!
//! # Scope (crypto-core stage 2)
//!
//! Pure functions + the suite registry ONLY; no live-path wiring
//! (stage 3). Per-record PQ signatures are forbidden (spec §2.4); PQ
//! binds at checkpoint granularity via the re-anchor ceremony (§5.3,
//! stage 3).

use crate::identity::cbor_array::SUITE_ED25519_SHA256;

/// Canonical wire/storage tag for Ed25519 + SHA-256 (`0`).
pub const SUITE_TAG_ED25519_SHA256: u64 = SUITE_ED25519_SHA256;
/// #10521 (`PQC-P1-1`/`PQC-P1-3`) — reserved wire/storage tag for FIPS 204
/// ML-DSA-65 + SHA-256 (1,952-byte pubkey -> 2,603 base64url chars; reserved).
pub const SUITE_TAG_MLDSA65_SHA256_RESERVED: u64 = 1;
/// #10521 (`PQC-P1-1`/`PQC-P1-3`) — reserved wire/storage tag for Hybrid
/// Ed25519 + ML-DSA-65 + SHA-256 (1,984-byte pubkey -> 2,646 base64url chars; reserved).
pub const SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED: u64 = 2;
/// #10521 Phase 3 — active CNSA 2.0 wire/storage tag for FIPS 204 ML-DSA-87 +
/// SHA-384 (2,592-byte pubkey -> 3,456 base64url chars; 4,627-byte signature).
pub const SUITE_TAG_MLDSA87_SHA384: u64 = 3;
/// #10521 Phase 3 — active wire/storage tag for Hybrid Ed25519 + ML-DSA-87 +
/// SHA-384 dual-signing (2,624-byte pubkey -> 3,499 base64url chars; 4,691-byte sig).
pub const SUITE_TAG_HYBRID_ED25519_MLDSA87_SHA384: u64 = 4;

/// Canonical base64url-no-pad length of a 32-byte Ed25519 public key.
pub const PUBKEY_B64_LEN_ED25519: usize = 43;
/// Canonical base64url-no-pad length of a 1,952-byte ML-DSA-65 public key.
pub const PUBKEY_B64_LEN_MLDSA65: usize = 2603;
/// Canonical base64url-no-pad length of a 1,984-byte Hybrid Ed25519+ML-DSA-65 public key.
pub const PUBKEY_B64_LEN_HYBRID_ED25519_MLDSA65: usize = 2646;
/// Canonical base64url-no-pad length of a 2,592-byte ML-DSA-87 public key.
pub const PUBKEY_B64_LEN_MLDSA87: usize = 3456;
/// Canonical base64url-no-pad length of a 2,624-byte Hybrid Ed25519+ML-DSA-87 public key.
pub const PUBKEY_B64_LEN_HYBRID_ED25519_MLDSA87: usize = 3499;

/// Environment variable advertising the deployment's active signature suite
/// (`ed25519`, `mldsa87`, `hybrid-ed25519-mldsa87`).
pub const ACTIVE_SIGNATURE_SUITE_ENV: &str = "AI_MEMORY_SIGNATURE_SUITE";
/// Canonical hybrid Ed25519 + ML-DSA-87 wire/CLI suite name.
const SUITE_STR_HYBRID_PQC: &str = "hybrid-ed25519-mldsa87";

/// The enrolled algorithm suite — the SOLE authority on the acceptable
/// verify path for a key/epoch (spec §2.4).
///
/// This is a typed value the caller HOLDS (from enrollment), distinct
/// from the raw `u64` wire tag it cross-checks. Keeping the enrolled
/// authority a typed enum and the wire tag a bare integer is what makes
/// "the tag is advisory, never a selector" a type-level property rather
/// than a convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SuiteId {
    /// Ed25519 signatures over SHA2-256 content digests — wire tag 0.
    Ed25519Sha256,
    /// FIPS 204 ML-DSA-87 (CNSA 2.0) signatures + SHA-384 — wire tag 3.
    MlDsa87,
    /// Dual Ed25519 + FIPS 204 ML-DSA-87 signatures + SHA-384 — wire tag 4.
    HybridEd25519MlDsa87,
}

impl SuiteId {
    /// The committed wire tag (spec §2.2 element [10]) for this suite.
    #[must_use]
    pub const fn tag(self) -> u64 {
        match self {
            Self::Ed25519Sha256 => SUITE_ED25519_SHA256,
            Self::MlDsa87 => SUITE_TAG_MLDSA87_SHA384,
            Self::HybridEd25519MlDsa87 => SUITE_TAG_HYBRID_ED25519_MLDSA87_SHA384,
        }
    }

    /// Canonical CLI/wire/capabilities name for this suite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519Sha256 => "ed25519",
            Self::MlDsa87 => "mldsa87",
            Self::HybridEd25519MlDsa87 => SUITE_STR_HYBRID_PQC,
        }
    }

    /// Parse a canonical suite name (`ed25519`, `mldsa87`, `hybrid-ed25519-mldsa87`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ed25519" | "ed25519-sha256" => Some(Self::Ed25519Sha256),
            "mldsa87" | "ml-dsa-87" | "mldsa87-sha384" => Some(Self::MlDsa87),
            SUITE_STR_HYBRID_PQC | "ed25519+mldsa87" => Some(Self::HybridEd25519MlDsa87),
            _ => None,
        }
    }

    /// Monotonic anti-downgrade security rank: classical (`0`) < PQ hybrid (`1`)
    /// <= CNSA 2.0 pure ML-DSA-87 (`2`). Once an anchor or enrolled peer
    /// advances to a higher rank, downgrading to a lower rank fails closed.
    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Ed25519Sha256 => 0,
            Self::HybridEd25519MlDsa87 => 1,
            Self::MlDsa87 => 2,
        }
    }

    /// True when this suite provides post-quantum signature resistance (ML-DSA-87).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa87 | Self::HybridEd25519MlDsa87)
    }

    /// Map a wire tag to a known [`SuiteId`], or `None` for an unknown
    /// tag. This is the ADVISORY cross-check primitive ONLY — its result
    /// must never be used to dispatch a verify path (that is what
    /// [`verify_suite_binding`] structurally prevents). `None` is the
    /// unknown-suite fail-closed signal.
    #[must_use]
    pub fn from_tag(tag: u64) -> Option<Self> {
        use ai_memory_core::trust_kernel::pqc_suite::GlobalSuiteKind;
        match GlobalSuiteKind::from_tag(tag)? {
            GlobalSuiteKind::Ed25519Sha256 => Some(Self::Ed25519Sha256),
            GlobalSuiteKind::MlDsa87 => Some(Self::MlDsa87),
            GlobalSuiteKind::HybridEd25519MlDsa87 => Some(Self::HybridEd25519MlDsa87),
        }
    }

    /// Every suite this binary understands, in tag order.
    #[must_use]
    pub fn all() -> &'static [Self] {
        &[
            Self::Ed25519Sha256,
            Self::MlDsa87,
            Self::HybridEd25519MlDsa87,
        ]
    }

    /// Parse a stored SQL `INTEGER` `suite_id` into an active [`SuiteId`],
    /// failing closed on negative values or unknown/unactivated suite tags.
    ///
    /// # Errors
    /// [`SuiteError::UnknownTag`] on negative or unrecognised suite tags.
    pub fn from_stored_i32(raw: i32) -> Result<Self, SuiteError> {
        use ai_memory_core::trust_kernel::pqc_suite::{GlobalSuiteError, GlobalSuiteKind};
        match GlobalSuiteKind::from_stored_i32(raw) {
            Ok(GlobalSuiteKind::Ed25519Sha256) => Ok(Self::Ed25519Sha256),
            Ok(GlobalSuiteKind::HybridEd25519MlDsa87) => Ok(Self::HybridEd25519MlDsa87),
            Ok(GlobalSuiteKind::MlDsa87) => Ok(Self::MlDsa87),
            Err(GlobalSuiteError::UnknownTag { tag }) => Err(SuiteError::UnknownTag { tag }),
            Err(GlobalSuiteError::TagMismatch { enrolled, wire }) => {
                Err(SuiteError::TagMismatch { enrolled, wire })
            }
        }
    }

    /// True iff `tag` is one of the reserved `v1.1.0` post-quantum / hybrid
    /// suite tags (`1` = ML-DSA-65, `2` = Hybrid Ed25519+ML-DSA-65).
    #[must_use]
    pub const fn is_reserved_pqc_tag(tag: u64) -> bool {
        matches!(
            tag,
            SUITE_TAG_MLDSA65_SHA256_RESERVED | SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED
        )
    }

    /// Expected canonical base64url-no-pad public-key length for known and
    /// reserved suite tags (`0` -> 43, `1` -> 2603, `2` -> 2646, `3` -> 3456,
    /// `4` -> 3499).
    #[must_use]
    pub const fn expected_pubkey_b64_len(tag: u64) -> Option<usize> {
        match tag {
            SUITE_TAG_ED25519_SHA256 => Some(PUBKEY_B64_LEN_ED25519),
            SUITE_TAG_MLDSA65_SHA256_RESERVED => Some(PUBKEY_B64_LEN_MLDSA65),
            SUITE_TAG_HYBRID_ED25519_MLDSA65_SHA256_RESERVED => {
                Some(PUBKEY_B64_LEN_HYBRID_ED25519_MLDSA65)
            }
            SUITE_TAG_MLDSA87_SHA384 => Some(PUBKEY_B64_LEN_MLDSA87),
            SUITE_TAG_HYBRID_ED25519_MLDSA87_SHA384 => Some(PUBKEY_B64_LEN_HYBRID_ED25519_MLDSA87),
            _ => None,
        }
    }
}

/// Resolve the active signature suite advertised by `AI_MEMORY_SIGNATURE_SUITE`.
/// Defaults to [`SuiteId::Ed25519Sha256`] when unset.
#[must_use]
pub fn active_signature_suite() -> SuiteId {
    match std::env::var(ACTIVE_SIGNATURE_SUITE_ENV) {
        Ok(raw) if !raw.trim().is_empty() => SuiteId::from_name(&raw).unwrap_or(SuiteId::MlDsa87),
        _ => SuiteId::Ed25519Sha256,
    }
}

/// Anti-downgrade guard for suite transitions (re-anchor ceremonies, peer
/// enrollment upgrades): once an anchor or enrolled suite advances to a
/// post-quantum suite (`HybridEd25519MlDsa87` or `MlDsa87`), any attempt to
/// move back to a lower security rank (e.g. `Ed25519Sha256`) fails closed.
///
/// # Errors
/// [`SuiteError::TagMismatch`] when `candidate.security_rank() < enrolled_floor.security_rank()`.
pub fn verify_no_downgrade(enrolled_floor: SuiteId, candidate: SuiteId) -> Result<(), SuiteError> {
    use ai_memory_core::trust_kernel::pqc_suite::{
        GlobalSuiteError, GlobalSuiteKind, verify_no_downgrade_kernel,
    };
    let to_kind = |s: SuiteId| match s {
        SuiteId::Ed25519Sha256 => GlobalSuiteKind::Ed25519Sha256,
        SuiteId::HybridEd25519MlDsa87 => GlobalSuiteKind::HybridEd25519MlDsa87,
        SuiteId::MlDsa87 => GlobalSuiteKind::MlDsa87,
    };
    verify_no_downgrade_kernel(to_kind(enrolled_floor), to_kind(candidate)).map_err(|e| match e {
        GlobalSuiteError::UnknownTag { tag } => SuiteError::UnknownTag { tag },
        GlobalSuiteError::TagMismatch { enrolled, wire } => {
            SuiteError::TagMismatch { enrolled, wire }
        }
    })
}

/// Errors from the suite-binding cross-check (spec §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteError {
    /// The wire `suite_tag` is not a known suite (fail-closed): reject
    /// rather than guess a verify path. The RQ-10 accepted-suite
    /// allowlist is fail-CLOSED by construction here.
    UnknownTag {
        /// The offending wire tag.
        tag: u64,
    },
    /// The wire `suite_tag` is a known suite but does NOT match the
    /// enrolled suite — the anti-downgrade rejection (a captured
    /// signature cannot be re-presented under a different suite).
    TagMismatch {
        /// The enrolled (authoritative) suite's tag.
        enrolled: u64,
        /// The mismatching wire tag.
        wire: u64,
    },
}

impl SuiteError {
    /// Stable machine-readable tag for logs + JSON error envelopes.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::UnknownTag { .. } => "suite_unknown_tag",
            Self::TagMismatch { .. } => "suite_tag_mismatch",
        }
    }
}

impl std::fmt::Display for SuiteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTag { tag } => write!(f, "{} (tag={tag})", self.tag()),
            Self::TagMismatch { enrolled, wire } => {
                write!(f, "{} (enrolled={enrolled}, wire={wire})", self.tag())
            }
        }
    }
}

impl std::error::Error for SuiteError {}

/// Cross-check a wire `suite_tag` against the ENROLLED suite (spec §2.4).
///
/// The `enrolled` [`SuiteId`] is the sole authority (from key/epoch
/// enrollment); `wire_tag` is the advisory tag committed inside the
/// signed write bytes. The rule:
/// 1. an unknown wire tag is rejected fail-closed
///    ([`SuiteError::UnknownTag`]) — never dispatch on an unknown tag;
/// 2. a known-but-different wire tag is rejected as a downgrade attempt
///    ([`SuiteError::TagMismatch`]);
/// 3. otherwise `Ok(())`.
///
/// The return type is `Result<(), SuiteError>` — **unit** on success —
/// so this function can NEVER hand the caller a suite selected FROM the
/// wire. The caller dispatches the actual signature verification on the
/// `enrolled` suite it already holds. This is the structural defense
/// against the JWS `alg`-confusion class: an attacker-controlled tag
/// cannot steer the verify path to a weaker suite because the verify path
/// is chosen from `enrolled`, and `enrolled` is not a function of the
/// wire.
///
/// # Errors
///
/// - [`SuiteError::UnknownTag`] — `wire_tag` is not a known suite.
/// - [`SuiteError::TagMismatch`] — `wire_tag` is known but ≠ `enrolled`.
pub fn verify_suite_binding(enrolled: SuiteId, wire_tag: u64) -> Result<(), SuiteError> {
    use ai_memory_core::trust_kernel::pqc_suite::{
        GlobalSuiteError, GlobalSuiteKind, verify_suite_binding_kernel,
    };
    let kind = match enrolled {
        SuiteId::Ed25519Sha256 => GlobalSuiteKind::Ed25519Sha256,
        SuiteId::HybridEd25519MlDsa87 => GlobalSuiteKind::HybridEd25519MlDsa87,
        SuiteId::MlDsa87 => GlobalSuiteKind::MlDsa87,
    };
    verify_suite_binding_kernel(kind, wire_tag).map_err(|e| match e {
        GlobalSuiteError::UnknownTag { tag } => SuiteError::UnknownTag { tag },
        GlobalSuiteError::TagMismatch { enrolled, wire } => {
            SuiteError::TagMismatch { enrolled, wire }
        }
    })
}

/// Typed verification failure returned by [`SuiteVerifier::verify`] (#10521, PQC-P1-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteVerifyError {
    /// Wire/row `suite_id` failed the §2.4 enrolled-suite binding check.
    Suite(SuiteError),
    /// Public key bytes are malformed or wrong length for the enrolled suite.
    MalformedPublicKey,
    /// Signature bytes are malformed or wrong length for the enrolled suite.
    MalformedSignature,
    /// Signature did not cryptographically verify under the public key.
    SignatureInvalid,
}

impl SuiteVerifyError {
    /// Stable machine-readable tag for logs and audit envelopes.
    #[must_use]
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Suite(e) => e.tag(),
            Self::MalformedPublicKey => "suite_malformed_public_key",
            Self::MalformedSignature => "suite_malformed_signature",
            Self::SignatureInvalid => "suite_signature_invalid",
        }
    }
}

impl From<SuiteError> for SuiteVerifyError {
    fn from(e: SuiteError) -> Self {
        Self::Suite(e)
    }
}

impl std::fmt::Display for SuiteVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Suite(e) => write!(f, "{e}"),
            other => f.write_str(other.tag()),
        }
    }
}

impl std::error::Error for SuiteVerifyError {}

/// Algorithm-agile signature verifier bound to an ENROLLED [`SuiteId`]
/// (#10521, `PQC-P1-3`).
///
/// The verifier is selected exclusively from the enrolled [`SuiteId`], never
/// from attacker-controlled wire bytes; [`SuiteVerifier::verify`] always
/// cross-checks `wire_suite_tag` against `self.suite_id()` FIRST via
/// [`verify_suite_binding`] before decoding keys or checking signatures.
pub trait SuiteVerifier: Send + Sync {
    /// The enrolled algorithm suite this verifier enforces.
    fn suite_id(&self) -> SuiteId;

    /// Cross-check `wire_suite_tag` against `self.suite_id()` and verify
    /// `signature` over `message` under `pubkey_bytes`.
    ///
    /// # Errors
    /// Returns [`SuiteVerifyError`] fail-closed on suite mismatch, unknown
    /// suite, malformed key/signature length, or cryptographic verification
    /// failure.
    fn verify(
        &self,
        wire_suite_tag: u64,
        pubkey_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SuiteVerifyError>;
}

/// [`SuiteVerifier`] implementation for [`SuiteId::Ed25519Sha256`] using strict
/// Ed25519 verification (`verify_strict`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Ed25519SuiteVerifier;

impl SuiteVerifier for Ed25519SuiteVerifier {
    fn suite_id(&self) -> SuiteId {
        SuiteId::Ed25519Sha256
    }

    fn verify(
        &self,
        wire_suite_tag: u64,
        pubkey_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SuiteVerifyError> {
        verify_suite_binding(self.suite_id(), wire_suite_tag)?;
        let pk_arr: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = pubkey_bytes
            .try_into()
            .map_err(|_| SuiteVerifyError::MalformedPublicKey)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr)
            .map_err(|_| SuiteVerifyError::MalformedPublicKey)?;
        let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = signature
            .try_into()
            .map_err(|_| SuiteVerifyError::MalformedSignature)?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig)
            .map_err(|_| SuiteVerifyError::SignatureInvalid)
    }
}

/// Constant singleton [`Ed25519SuiteVerifier`] (zero-sized `const`, promoted to
/// `'static` on borrow without registering a process-global `static`).
pub const ED25519_SUITE_VERIFIER: Ed25519SuiteVerifier = Ed25519SuiteVerifier;

/// [`SuiteVerifier`] implementation for [`SuiteId::MlDsa87`] backed by real
/// `aws-lc-rs` FIPS 204 ML-DSA-87 verification (#10521 Phase 3).
#[derive(Debug, Clone, Copy, Default)]
pub struct MlDsa87SuiteVerifier;

impl SuiteVerifier for MlDsa87SuiteVerifier {
    fn suite_id(&self) -> SuiteId {
        SuiteId::MlDsa87
    }

    fn verify(
        &self,
        wire_suite_tag: u64,
        pubkey_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SuiteVerifyError> {
        verify_suite_binding(self.suite_id(), wire_suite_tag)?;
        crate::identity::mldsa87::verify_mldsa87(pubkey_bytes, message, signature)
    }
}

/// Constant singleton [`MlDsa87SuiteVerifier`].
pub const MLDSA87_SUITE_VERIFIER: MlDsa87SuiteVerifier = MlDsa87SuiteVerifier;

/// [`SuiteVerifier`] implementation for [`SuiteId::HybridEd25519MlDsa87`]
/// enforcing strict AND verification over Ed25519 + FIPS 204 ML-DSA-87.
#[derive(Debug, Clone, Copy, Default)]
pub struct HybridEd25519MlDsa87SuiteVerifier;

impl SuiteVerifier for HybridEd25519MlDsa87SuiteVerifier {
    fn suite_id(&self) -> SuiteId {
        SuiteId::HybridEd25519MlDsa87
    }

    fn verify(
        &self,
        wire_suite_tag: u64,
        pubkey_bytes: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SuiteVerifyError> {
        verify_suite_binding(self.suite_id(), wire_suite_tag)?;
        crate::identity::mldsa87::hybrid_verify(pubkey_bytes, message, signature)
    }
}

/// Constant singleton [`HybridEd25519MlDsa87SuiteVerifier`].
pub const HYBRID_ED25519_MLDSA87_SUITE_VERIFIER: HybridEd25519MlDsa87SuiteVerifier =
    HybridEd25519MlDsa87SuiteVerifier;

/// Resolve the static [`SuiteVerifier`] for an ENROLLED [`SuiteId`].
#[must_use]
pub fn verifier_for_suite(enrolled: SuiteId) -> &'static dyn SuiteVerifier {
    match enrolled {
        SuiteId::Ed25519Sha256 => &ED25519_SUITE_VERIFIER,
        SuiteId::MlDsa87 => &MLDSA87_SUITE_VERIFIER,
        SuiteId::HybridEd25519MlDsa87 => &HYBRID_ED25519_MLDSA87_SUITE_VERIFIER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_tag_passes() {
        verify_suite_binding(SuiteId::Ed25519Sha256, SUITE_ED25519_SHA256)
            .expect("enrolled == wire → ok");
    }

    #[test]
    fn unknown_tag_rejected_fail_closed() {
        // A tag with no known suite is rejected — never guessed / never
        // dispatched (RQ-10 fail-closed allowlist).
        assert_eq!(
            verify_suite_binding(SuiteId::Ed25519Sha256, 999),
            Err(SuiteError::UnknownTag { tag: 999 })
        );
    }

    #[test]
    fn known_but_mismatching_tag_rejected_as_downgrade() {
        // Simulate a second enrolled suite by asking for a DIFFERENT
        // enrolled authority than the wire advertises. Today only one
        // suite exists, so we exercise the mismatch arm via `from_tag`
        // parity: a wire tag that maps to a known suite different from the
        // enrolled one must reject. With a single suite we assert the
        // structural guarantee: the ONLY way a known tag passes is when it
        // equals the enrolled tag.
        for &s in SuiteId::all() {
            for &t in SuiteId::all() {
                let res = verify_suite_binding(s, t.tag());
                if s == t {
                    assert!(res.is_ok(), "equal enrolled/wire must pass");
                } else {
                    assert_eq!(
                        res,
                        Err(SuiteError::TagMismatch {
                            enrolled: s.tag(),
                            wire: t.tag(),
                        })
                    );
                }
            }
        }
    }

    /// JWS `alg`-confusion documentation test (spec §2.4).
    ///
    /// The attack is: an attacker flips the wire tag to steer the verifier
    /// onto a weaker/attacker-chosen verify path. Here it is STRUCTURALLY
    /// impossible: `verify_suite_binding` returns `Result<(), _>` — a unit
    /// on success — so it cannot hand back a suite the caller would use to
    /// dispatch. The caller's dispatch input is the ENROLLED `SuiteId`,
    /// which is not derived from the wire. This test documents the
    /// property: whatever the attacker sets the wire tag to, the function
    /// yields only Ok(()) or Err — never a `SuiteId`.
    #[test]
    fn wire_tag_cannot_select_a_verify_path() {
        let enrolled = SuiteId::Ed25519Sha256;
        for attacker_tag in [0u64, 1, 2, 7, 42, u64::MAX] {
            let outcome = verify_suite_binding(enrolled, attacker_tag);
            // The caller's dispatch key is ALWAYS the enrolled suite,
            // regardless of the wire tag or the cross-check outcome.
            let dispatch_suite = enrolled; // never `outcome`-derived
            assert_eq!(dispatch_suite, SuiteId::Ed25519Sha256);
            // And the cross-check only ever passes for the enrolled tag.
            if attacker_tag == enrolled.tag() {
                assert!(outcome.is_ok());
            } else {
                assert!(outcome.is_err());
            }
        }
    }

    #[test]
    fn suite_id_tag_round_trips() {
        for &s in SuiteId::all() {
            assert_eq!(SuiteId::from_tag(s.tag()), Some(s));
        }
        assert_eq!(SuiteId::from_tag(u64::MAX), None);
    }
}
