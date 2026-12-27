//! Per-row signature classification (#10074, #1925) and legacy cutoff prefix feeder.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::canonical::{
    SIGNED_EVENT_ROW_COLUMNS, SignedEvent, genesis_db_id, read_signed_event_row,
};
use super::event_types;
use super::key_ring::{AuditKeyRing, KeyLookup};
use super::legacy_cutoff::{
    DaemonForm, LEGACY_CUTOFF_EVENT_TYPE, LegacyCutoff, LegacyCutoffResolver, daemon_signature_form,
};

/// Walk all rows in `sequence` order and verify the cross-row chain
/// + per-row signatures.
///
/// For each row:
///   1. Check `sequence == prior + 1` (first row: `sequence == 1`).
///   2. Recompute SHA-256 over [`super::canonical::canonical_chain_bytes`] of the
///      preceding row (or [`super::canonical::ZERO_HASH`] for the first row), compare
///      to the current row's stored `prev_hash`.
///   3. Verify the Ed25519 signature (when present) over the row's
///      `payload_hash`. The verifying-key resolver is provided by
///      the caller; pass `None` to skip signature verification (the
///      chain check is still performed).
///
/// On a chain break (step 1 or step 2 fail) the verifier records
/// the breaking row's `sequence` and continues so the caller still
/// gets per-row signature stats over the rest of the table.
///
/// # Errors
///
/// Returns the underlying `rusqlite` error if the SELECT or any row
/// decode fails. A clean (chain held + zero signature failures)
/// report is returned as `Ok`; the caller checks
/// [`super::chain_verify::ChainVerificationReport::chain_holds`] for the chain bit.
/// v1.0.0 L4 (PR-3) — why a row that did NOT positively verify was SKIPPED
/// rather than counted a failure. A skip is a legitimate withhold, but it is
/// still COUNTED as `unverified` (see [`super::audit_trail::SignatureCheck`]) so that — once an
/// out-of-band audit pin is enrolled — a DOWNGRADE that relabels a verifiable
/// row into a skip class can no longer silently escape the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// v0.9.0 G13 (#1828) — an identity-lineage WITNESS row. Its succession
    /// signature is verified by `identity::lineage::verify_lineage` (surfaced
    /// as [`super::audit_trail::AuditTrailReport::lineage`]), never by the daemon/recorder verifier
    /// here — so the daemon verifier would ALWAYS false-fail it.
    LineageWitness,
    /// v0.9.0 G9 (#1826) — a `recorder_signed` row but NO recorder pubkey is
    /// enrolled (C6): withheld rather than false-failed against the daemon key.
    RecorderUnenrolled,
    /// #10684 — an `operator_signed` row with a well-formed 64-byte signature
    /// when NO operator pubkey is enrolled: withheld rather than false-failed
    /// against the daemon key.
    OperatorUnenrolled,
    /// No daemon/audit verifier is installed (an unsigned daemon with no
    /// out-of-band audit pin): there is no key to verify against.
    NoVerifier,
    /// A by-design legacy `unsigned` row with a verifier installed but no
    /// signature to check (#1452 — never a failure for the `unsigned` class).
    UnsignedByDesign,
    /// #10105 — an AGENT-signed domain object (`self_signed`,
    /// `signed_by_peer`, `peer_attested`). Its signature is by the agent's
    /// (or peer's) own key over that domain's bytes, never by the daemon key,
    /// so the daemon verifier would ALWAYS false-fail it. This walk checks its
    /// chain linkage and that a signature of the right length is present; it
    /// does NOT verify the signature. Reported apart from `Verified` as
    /// [`super::chain_verify::ChainVerificationReport::agent_signed_rows_not_verified`].
    AgentSignedDomainObject,
}

/// #10105 — the agent-signed attestation forms of [`SignerIdentity::Agent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAttestation {
    /// `self_signed`: the writing agent's own key.
    SelfSigned,
    /// `signed_by_peer`: a peer or host key that is not the daemon key.
    SignedByPeer,
    /// `peer_attested`: a peer's attestation key.
    PeerAttested,
}

/// #10105 — who signed a `signed_events` row, as its stored `attest_level`
/// names it. One variant per signer form; [`classify_row_signature`] matches
/// on it exhaustively, so a new form cannot fall through to a default arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerIdentity {
    /// `daemon_signed`: the daemon (or audit-pin) key.
    Daemon,
    /// `recorder_signed`: the separately held recorder key (G9).
    Recorder,
    /// `operator_signed`: the separately held operator key (#10684).
    Operator,
    /// `lineage_signed`: an identity-lineage witness row (G13).
    LineageWitness,
    /// An agent-signed domain object, never verified against the daemon key.
    Agent(AgentAttestation),
    /// `unsigned`: the by-design legacy unsigned class (#1452).
    Unsigned,
    /// Any other `attest_level` string: routed to the daemon verifier, so it
    /// fails closed when a verifier is installed.
    Unrecognised,
}

impl SignerIdentity {
    /// Map a stored `attest_level` to its signer form.
    #[must_use]
    pub fn of(attest_level: &str) -> Self {
        if attest_level == crate::governance::rules_store::OPERATOR_SIGNED_ATTEST_LEVEL {
            return Self::Operator;
        }
        use crate::models::AttestLevel;
        match AttestLevel::from_str(attest_level) {
            Some(AttestLevel::DaemonSigned) => Self::Daemon,
            Some(AttestLevel::RecorderSigned) => Self::Recorder,
            Some(AttestLevel::LineageSigned) => Self::LineageWitness,
            Some(AttestLevel::SelfSigned) => Self::Agent(AgentAttestation::SelfSigned),
            Some(AttestLevel::SignedByPeer) => Self::Agent(AgentAttestation::SignedByPeer),
            Some(AttestLevel::PeerAttested) => Self::Agent(AgentAttestation::PeerAttested),
            Some(AttestLevel::Unsigned) => Self::Unsigned,
            None => Self::Unrecognised,
        }
    }
}

/// v1.0.0 L4 (PR-3) — the failing axis a `Failed` row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureFailure {
    /// Legacy daemon/audit-verifier signature failure (a stripped / forged
    /// daemon-signed row, or a malformed signature blob). The `signature_failure`
    /// axis surfaced in [`super::audit_trail::AuditTrailReport::signature_failures`].
    DaemonSignature,
    /// v0.9.0 G9 — a `recorder_signed` row failed recorder-key verification.
    /// A role-separation failure.
    RecorderVerification,
    /// v0.9.0 G9 (C2) — a `daemon_signed` governance row DEMOTED once a recorder
    /// key is enrolled. A role-separation failure.
    DaemonRoleDemotion,
    /// #10074 (S-6) — a daemon-signed row ABOVE the legacy cutoff carries a
    /// signature that verifies only under the untagged payload-only form. It
    /// fails that row and lands in [`super::audit_trail::AuditTrailReport::signature_failures`];
    /// it never blocks a later append.
    LegacyPayloadOnlyAfterCutoff,
    /// #10105 — an agent-signed row with NO signature (NULL column).
    AgentSignatureMissing,
    /// #10105 — an agent-signed row whose signature is not exactly
    /// [`ed25519_dalek::SIGNATURE_LENGTH`] bytes (an empty blob included).
    AgentSignatureMalformed,
    /// #10684 — an `operator_signed` row with a missing/malformed signature or
    /// one that failed Ed25519 verification against the enrolled operator key.
    OperatorVerification,
}

impl SignatureFailure {
    /// The exact, stable reason string the verify CLIs print for this failure.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::DaemonSignature => "daemon_signature_invalid",
            Self::RecorderVerification => "recorder_signature_invalid",
            Self::DaemonRoleDemotion => "daemon_role_demoted",
            Self::LegacyPayloadOnlyAfterCutoff => "legacy_payload_only_after_cutoff",
            Self::AgentSignatureMissing => "agent_signature_missing",
            Self::AgentSignatureMalformed => "agent_signature_malformed",
            Self::OperatorVerification => "operator_signature_invalid",
        }
    }
}

/// v1.0.0 L4 (PR-3) — TRI-STATE per-row Ed25519 verdict. Every row the chain
/// walk visits lands in EXACTLY ONE bucket, so a skip is no longer silently
/// discarded: `Verified` counts toward `rows_positively_verified`, while both
/// `Skipped` and `Failed` count as UNVERIFIED (folded into [`super::audit_trail::SignatureCheck`]
/// only when an out-of-band audit pin is enrolled).
///
/// The legacy two-bool split is preserved verbatim through
/// [`RowSignatureVerdict::signature_failure`] /
/// [`RowSignatureVerdict::role_separation_failure`], so the
/// `signature_failures` / `role_separation_failures` sets both backends already
/// surface are byte-identical when no pin is enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowSignatureVerdict {
    /// The row's signature POSITIVELY verified against an enrolled key (the
    /// audit-pin daemon key or the recorder pin).
    Verified,
    /// The row was not verified but this is a legitimate WITHHOLD, not a
    /// failure. Carries the [`SkipReason`]. Counted as unverified.
    Skipped(SkipReason),
    /// The row carried a signature that did NOT verify, or a role-separation
    /// demotion. Carries the [`SignatureFailure`] axis. Counted as unverified.
    Failed(SignatureFailure),
}

impl RowSignatureVerdict {
    /// `true` iff the row positively verified against an enrolled key.
    #[must_use]
    pub fn is_verified(self) -> bool {
        matches!(self, RowSignatureVerdict::Verified)
    }

    /// Legacy `signature_failure` axis — a daemon/audit signature that did not
    /// verify. Preserved so [`super::audit_trail::AuditTrailReport::signature_failures`] is
    /// byte-identical to the pre-tri-state behaviour.
    #[must_use]
    pub fn signature_failure(self) -> bool {
        matches!(
            self,
            RowSignatureVerdict::Failed(
                SignatureFailure::DaemonSignature
                    | SignatureFailure::LegacyPayloadOnlyAfterCutoff
                    | SignatureFailure::AgentSignatureMissing
                    | SignatureFailure::AgentSignatureMalformed
                    | SignatureFailure::OperatorVerification
            )
        )
    }

    /// #10105 — `true` iff the row is an agent-signed domain object this walk
    /// did not verify (its own counter, never `Verified`).
    #[must_use]
    pub fn is_agent_signed_skip(self) -> bool {
        matches!(
            self,
            RowSignatureVerdict::Skipped(SkipReason::AgentSignedDomainObject)
        )
    }

    /// #10105 — the exact failure of an agent-signed row whose signature is
    /// missing or malformed, else `None`.
    #[must_use]
    pub fn agent_signature_defect(self) -> Option<SignatureFailure> {
        match self {
            RowSignatureVerdict::Failed(
                f @ (SignatureFailure::AgentSignatureMissing
                | SignatureFailure::AgentSignatureMalformed),
            ) => Some(f),
            _ => None,
        }
    }

    /// v0.9.0 G9 role-separation axis — a recorder-verify failure OR a C2
    /// daemon-governance demotion. Preserved so the role-separation verdict
    /// input is byte-identical to the pre-tri-state behaviour.
    #[must_use]
    pub fn role_separation_failure(self) -> bool {
        matches!(
            self,
            RowSignatureVerdict::Failed(
                SignatureFailure::RecorderVerification | SignatureFailure::DaemonRoleDemotion
            )
        )
    }
}

/// v0.9.0 G9 (#1826) — classify ONE row's per-row Ed25519 verification. The
/// SHARED verification core so the sqlite [`super::chain_verify::verify_chain`] walk and the
/// postgres verify twin (C7) surface IDENTICAL failure sets (K3 parity).
/// It matches EXHAUSTIVELY on the row's [`SignerIdentity`]:
///
/// - a `lineage_signed` witness row is `Skipped(LineageWitness)` (G13);
/// - a `recorder_signed` row is verified against `recorder_verifier` over
///   `DOMAIN_RECORDER || signing_input_bytes(payload, cause)`; when NO recorder
///   pubkey is enrolled the row is SKIPPED (C6 — never false-failed vs daemon);
/// - #10105 — an agent-signed row (`self_signed`, `signed_by_peer`,
///   `peer_attested`) is NEVER checked against the daemon key: a signature of
///   exactly [`ed25519_dalek::SIGNATURE_LENGTH`] bytes is
///   `Skipped(AgentSignedDomainObject)` (never `Verified`), a missing one is
///   `Failed(AgentSignatureMissing)` and any other length is
///   `Failed(AgentSignatureMalformed)`, with or without a daemon verifier;
/// - a `daemon_signed` governance row is DEMOTED to a role-separation failure
///   once a recorder key is enrolled (C2);
/// - every other row (`daemon_signed`, `unsigned`, an unrecognised level)
///   routes to the legacy daemon verifier (#1071 / #1452), so an unrecognised
///   level fails closed when a verifier is installed.
#[must_use]
pub fn classify_row_signature(
    event: &SignedEvent,
    daemon_verifier: Option<&ed25519_dalek::VerifyingKey>,
    recorder_verifier: Option<&ed25519_dalek::VerifyingKey>,
    operator_verifier: Option<&ed25519_dalek::VerifyingKey>,
    cutoff: &LegacyCutoff,
) -> RowSignatureVerdict {
    classify_row_signature_v2(
        event,
        daemon_verifier,
        recorder_verifier,
        operator_verifier,
        cutoff,
        false,
    )
}

/// S3-P0-1 (`#10830`) — downgrade-resistant twin of [`classify_row_signature`].
/// When `require_v2_sig` is `true` (because the chain walk has already observed
/// a transitive v2 link or v2 daemon signature), a legacy v1
/// [`DaemonForm::EventRowTagged`] signature is refused as
/// [`SignatureFailure::DaemonSignature`] so an attacker cannot downgrade a
/// post-v2 row back to a `prev_hash`-free v1 daemon signature.
#[must_use]
pub fn classify_row_signature_v2(
    event: &SignedEvent,
    daemon_verifier: Option<&ed25519_dalek::VerifyingKey>,
    recorder_verifier: Option<&ed25519_dalek::VerifyingKey>,
    operator_verifier: Option<&ed25519_dalek::VerifyingKey>,
    cutoff: &LegacyCutoff,
    mut require_v2_sig: bool,
) -> RowSignatureVerdict {
    classify_row_signature_v2_tracking(
        event,
        daemon_verifier,
        recorder_verifier,
        operator_verifier,
        cutoff,
        &mut require_v2_sig,
    )
}

/// S3-P0-1 (`#10830`) — single-pass twin of [`classify_row_signature_v2`] that
/// also latches `*seen_v2 = true` when a row positively verifies under a v2
/// daemon form (`EventRowV2Tagged` / `CutoffV2Tagged`), avoiding a second
/// Ed25519 verification pass per row during multi-page chain walks.
#[must_use]
pub fn classify_row_signature_v2_tracking(
    event: &SignedEvent,
    daemon_verifier: Option<&ed25519_dalek::VerifyingKey>,
    recorder_verifier: Option<&ed25519_dalek::VerifyingKey>,
    operator_verifier: Option<&ed25519_dalek::VerifyingKey>,
    cutoff: &LegacyCutoff,
    seen_v2: &mut bool,
) -> RowSignatureVerdict {
    let ring = AuditKeyRing::from_primaries(daemon_verifier, recorder_verifier, operator_verifier);
    classify_row_signature_with_keyring_tracking(event, &ring, cutoff, seen_v2)
}

/// #10830 (`NHI-P1-5`) — key-rotation-aware twin of [`classify_row_signature_v2`].
/// Uses [`AuditKeyRing`] and `event.key_id` to resolve the signing key across
/// active and historical daemon / recorder / operator keys, failing closed when
/// an explicit `key_id` does not match any enrolled key for that role.
#[must_use]
pub fn classify_row_signature_with_keyring(
    event: &SignedEvent,
    keyring: &AuditKeyRing,
    cutoff: &LegacyCutoff,
    mut require_v2_sig: bool,
) -> RowSignatureVerdict {
    classify_row_signature_with_keyring_tracking(event, keyring, cutoff, &mut require_v2_sig)
}

/// #10830 (`NHI-P1-5` + `S3-P0-1`) — single-pass tracking twin of
/// [`classify_row_signature_with_keyring`]. Resolves active + historical keys
/// via [`AuditKeyRing`] and latches `*seen_v2 = true` when a row positively
/// verifies under a v2 daemon form (`EventRowV2Tagged` / `CutoffV2Tagged`),
/// avoiding a second Ed25519 verification pass per row during chain walks.
#[must_use]
pub fn classify_row_signature_with_keyring_tracking(
    event: &SignedEvent,
    keyring: &AuditKeyRing,
    cutoff: &LegacyCutoff,
    seen_v2: &mut bool,
) -> RowSignatureVerdict {
    match SignerIdentity::of(&event.attest_level) {
        SignerIdentity::LineageWitness => RowSignatureVerdict::Skipped(SkipReason::LineageWitness),
        SignerIdentity::Recorder => classify_recorder_row(event, keyring),
        SignerIdentity::Operator => classify_operator_row(event, keyring),
        SignerIdentity::Agent(agent_attest) => match event.signature.as_deref() {
            None if agent_attest == AgentAttestation::SelfSigned
                && event.event_type == event_types::MEMORY_CAPTURE_TURN =>
            {
                RowSignatureVerdict::Skipped(SkipReason::UnsignedByDesign)
            }
            None => RowSignatureVerdict::Failed(SignatureFailure::AgentSignatureMissing),
            Some(sig) if sig.len() == ed25519_dalek::SIGNATURE_LENGTH => {
                RowSignatureVerdict::Skipped(SkipReason::AgentSignedDomainObject)
            }
            Some(_) => RowSignatureVerdict::Failed(SignatureFailure::AgentSignatureMalformed),
        },
        SignerIdentity::Unsigned if event.event_type == event_types::MEMORY_LINK_INVALIDATED => {
            match event.signature.as_deref() {
                Some(sig) if sig.len() == ed25519_dalek::SIGNATURE_LENGTH => {
                    RowSignatureVerdict::Skipped(SkipReason::AgentSignedDomainObject)
                }
                Some(sig) if !sig.is_empty() => {
                    RowSignatureVerdict::Failed(SignatureFailure::AgentSignatureMalformed)
                }
                _ => RowSignatureVerdict::Skipped(SkipReason::UnsignedByDesign),
            }
        }
        SignerIdentity::Daemon
            if keyring.has_recorder_key()
                && event.event_type
                    == crate::governance::agent_action::GOVERNANCE_CHECK_EVENT_TYPE =>
        {
            RowSignatureVerdict::Failed(SignatureFailure::DaemonRoleDemotion)
        }
        SignerIdentity::Daemon | SignerIdentity::Unsigned | SignerIdentity::Unrecognised => {
            classify_daemon_row(event, keyring, cutoff, seen_v2)
        }
    }
}

/// v0.9.0 G9 (#1826) + `NHI-P1-5` + `PQC-P1-3` — a `recorder_signed` row
/// (C6: withheld when no recorder pubkey is enrolled; rotated keys resolved by
/// `event.key_id`; `event.suite_id` enforced via [`crate::identity::suite::SuiteVerifier`]).
fn classify_recorder_row(event: &SignedEvent, keyring: &AuditKeyRing) -> RowSignatureVerdict {
    use crate::identity::suite::{ED25519_SUITE_VERIFIER, SuiteVerifier as _};
    let candidates = match keyring.resolve_recorder(event.key_id.as_deref()) {
        KeyLookup::Unenrolled => {
            return RowSignatureVerdict::Skipped(SkipReason::RecorderUnenrolled);
        }
        KeyLookup::UnknownKeyId => {
            return RowSignatureVerdict::Failed(SignatureFailure::RecorderVerification);
        }
        KeyLookup::Candidates(keys) => keys,
    };
    let Ok(wire_suite_tag) = u64::try_from(event.suite_id) else {
        return RowSignatureVerdict::Failed(SignatureFailure::RecorderVerification);
    };
    let ok = match event.signature.as_deref() {
        Some(sig_bytes) if !sig_bytes.is_empty() => {
            let preimage = crate::governance::audit::recorder_signing_preimage(
                &event.payload_hash,
                event.cause_hash.as_deref(),
            );
            candidates.iter().any(|rk| {
                ED25519_SUITE_VERIFIER
                    .verify(wire_suite_tag, &rk.to_bytes(), &preimage, sig_bytes)
                    .is_ok()
            })
        }
        _ => false,
    };
    if ok {
        RowSignatureVerdict::Verified
    } else {
        RowSignatureVerdict::Failed(SignatureFailure::RecorderVerification)
    }
}

/// #10684 + `NHI-P1-5` + `PQC-P1-3` — an `operator_signed` row (`rules_store`,
/// `policy_version`, `epoch_apply`). Resolves active + historical operator
/// keys via `event.key_id` and enforces `event.suite_id` through
/// [`crate::identity::suite::SuiteVerifier`].
fn classify_operator_row(event: &SignedEvent, keyring: &AuditKeyRing) -> RowSignatureVerdict {
    use crate::identity::suite::{ED25519_SUITE_VERIFIER, SuiteVerifier as _};
    let Some(sig_bytes) = event.signature.as_deref().filter(|s| !s.is_empty()) else {
        return RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification);
    };
    let Ok(wire_suite_tag) = u64::try_from(event.suite_id) else {
        return RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification);
    };
    if sig_bytes.len() != ed25519_dalek::SIGNATURE_LENGTH {
        return RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification);
    }
    let candidates = match keyring.resolve_operator(event.key_id.as_deref()) {
        KeyLookup::Unenrolled => {
            return RowSignatureVerdict::Skipped(SkipReason::OperatorUnenrolled);
        }
        KeyLookup::UnknownKeyId => {
            return RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification);
        }
        KeyLookup::Candidates(keys) => keys,
    };
    if candidates.iter().any(|ok| {
        ED25519_SUITE_VERIFIER
            .verify(
                wire_suite_tag,
                &ok.to_bytes(),
                &event.payload_hash,
                sig_bytes,
            )
            .is_ok()
    }) {
        RowSignatureVerdict::Verified
    } else {
        RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification)
    }
}

/// The daemon verifier for `daemon_signed`, `unsigned` and unrecognised rows,
/// supporting multi-year key rotation via `event.key_id` + [`AuditKeyRing`].
fn classify_daemon_row(
    event: &SignedEvent,
    keyring: &AuditKeyRing,
    cutoff: &LegacyCutoff,
    seen_v2: &mut bool,
) -> RowSignatureVerdict {
    let require_v2_sig = *seen_v2;
    let candidates = match keyring.resolve_daemon(event.key_id.as_deref()) {
        KeyLookup::Unenrolled => return RowSignatureVerdict::Skipped(SkipReason::NoVerifier),
        KeyLookup::UnknownKeyId => {
            if event.attest_level == crate::models::AttestLevel::Unsigned.as_str()
                && event.signature.as_ref().is_none_or(Vec::is_empty)
            {
                return RowSignatureVerdict::Skipped(SkipReason::UnsignedByDesign);
            }
            return RowSignatureVerdict::Failed(SignatureFailure::DaemonSignature);
        }
        KeyLookup::Candidates(keys) => keys,
    };
    match event.signature.as_ref() {
        Some(sig_bytes) if !sig_bytes.is_empty() => {
            // #10521 (`PQC-P1-3`) — cross-check `event.suite_id` against the
            // enrolled Ed25519 suite BEFORE checking signature forms.
            let Ok(wire_suite_tag) = u64::try_from(event.suite_id) else {
                return RowSignatureVerdict::Failed(SignatureFailure::DaemonSignature);
            };
            if crate::identity::suite::verify_suite_binding(
                crate::identity::suite::SuiteId::Ed25519Sha256,
                wire_suite_tag,
            )
            .is_err()
            {
                return RowSignatureVerdict::Failed(SignatureFailure::DaemonSignature);
            }
            let in_prefix = event.sequence >= 1 && event.sequence <= cutoff.sequence();
            let mut saw_legacy_after_cutoff = false;
            for vk in candidates {
                let form = daemon_signature_form(vk, event);
                match form {
                    DaemonForm::EventRowV2Tagged
                        if event.event_type != LEGACY_CUTOFF_EVENT_TYPE =>
                    {
                        *seen_v2 = true;
                        return RowSignatureVerdict::Verified;
                    }
                    DaemonForm::EventRowTagged
                        if !require_v2_sig && event.event_type != LEGACY_CUTOFF_EVENT_TYPE =>
                    {
                        return RowSignatureVerdict::Verified;
                    }
                    DaemonForm::CutoffV2Tagged if cutoff.row_sequence() == Some(event.sequence) => {
                        *seen_v2 = true;
                        return RowSignatureVerdict::Verified;
                    }
                    DaemonForm::CutoffTagged
                        if !require_v2_sig && cutoff.row_sequence() == Some(event.sequence) =>
                    {
                        return RowSignatureVerdict::Verified;
                    }
                    DaemonForm::LegacyIdentity | DaemonForm::LegacyPayloadOnly
                        if !require_v2_sig && in_prefix =>
                    {
                        return RowSignatureVerdict::Verified;
                    }
                    DaemonForm::LegacyPayloadOnly => {
                        saw_legacy_after_cutoff = true;
                    }
                    _ => {}
                }
            }
            if saw_legacy_after_cutoff {
                RowSignatureVerdict::Failed(SignatureFailure::LegacyPayloadOnlyAfterCutoff)
            } else {
                RowSignatureVerdict::Failed(SignatureFailure::DaemonSignature)
            }
        }
        _ => {
            if event.attest_level == crate::models::AttestLevel::Unsigned.as_str() {
                RowSignatureVerdict::Skipped(SkipReason::UnsignedByDesign)
            } else {
                RowSignatureVerdict::Failed(SignatureFailure::DaemonSignature)
            }
        }
    }
}

/// #10074 (S-2) — resolve the sqlite legacy cutoff. Exactly one row of type
/// [`LEGACY_CUTOFF_EVENT_TYPE`] must exist and validate against every row
/// below it ([`LegacyCutoffResolver`]); zero, two or more, or an invalid one
/// yields [`LegacyCutoff::none`].
///
/// # Errors
/// Propagates a `rusqlite` read error.
pub fn resolve_sqlite_legacy_cutoff(
    conn: &Connection,
    verifier: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<LegacyCutoff> {
    let ring = AuditKeyRing::from_primaries(verifier, None, None);
    resolve_sqlite_legacy_cutoff_with_keyring(conn, &ring)
}

/// #10830 (`NHI-P1-5`) — resolve the SQLite legacy cutoff using [`AuditKeyRing`]
/// (`keyring.resolve_daemon(cutoff_row.key_id.as_deref())`) so daemon key
/// rotation preserves verification of pre-cutoff legacy rows.
///
/// # Errors
/// Propagates a `rusqlite` read error.
pub fn resolve_sqlite_legacy_cutoff_with_keyring(
    conn: &Connection,
    keyring: &AuditKeyRing,
) -> Result<LegacyCutoff> {
    let has_key_id = super::key_ring::signed_events_has_key_id(conn);
    let cutoff_sql = if has_key_id {
        format!(
            "SELECT {SIGNED_EVENT_ROW_COLUMNS}, key_id FROM signed_events WHERE event_type = ?1 \
             ORDER BY COALESCE(sequence, 0) ASC LIMIT 2"
        )
    } else {
        format!(
            "SELECT {SIGNED_EVENT_ROW_COLUMNS} FROM signed_events WHERE event_type = ?1 \
             ORDER BY COALESCE(sequence, 0) ASC LIMIT 2"
        )
    };
    let mut stmt = conn
        .prepare(&cutoff_sql)
        .context("legacy cutoff: prepare")?;
    let cutoffs: Vec<SignedEvent> = stmt
        .query_map(params![LEGACY_CUTOFF_EVENT_TYPE], |row| {
            let mut ev = read_signed_event_row(row)?;
            if has_key_id {
                ev.key_id = row.get(10)?;
            }
            Ok(ev)
        })
        .context("legacy cutoff: query")?
        .collect::<rusqlite::Result<_>>()
        .context("legacy cutoff: collect")?;
    let [cutoff_row] = cutoffs.as_slice() else {
        return Ok(LegacyCutoff::none());
    };
    let candidates = match keyring.resolve_daemon(cutoff_row.key_id.as_deref()) {
        KeyLookup::Candidates(keys) => keys,
        KeyLookup::Unenrolled | KeyLookup::UnknownKeyId => return Ok(LegacyCutoff::none()),
    };
    let db_id = genesis_db_id(conn)?;
    for vk in candidates {
        let mut resolver = LegacyCutoffResolver::new(cutoff_row, Some(vk), db_id.as_deref());
        feed_sqlite_prefix(conn, cutoff_row.sequence, &mut resolver)?;
        let resolved = resolver.finish();
        if resolved.row_sequence().is_some() {
            return Ok(resolved);
        }
    }
    Ok(LegacyCutoff::none())
}

/// #10074 — feed every row with `sequence < below` to `resolver`, ascending.
pub(super) fn feed_sqlite_prefix(
    conn: &Connection,
    below: i64,
    resolver: &mut LegacyCutoffResolver<'_>,
) -> Result<()> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {SIGNED_EVENT_ROW_COLUMNS} FROM signed_events \
             WHERE COALESCE(sequence, 0) < ?1 ORDER BY COALESCE(sequence, 0) ASC"
        ))
        .context("legacy cutoff: prepare prefix")?;
    let mut rows = stmt
        .query(params![below])
        .context("legacy cutoff: prefix")?;
    while let Some(row) = rows.next().context("legacy cutoff: prefix row")? {
        resolver.feed(&read_signed_event_row(row).context("legacy cutoff: prefix map")?);
    }
    Ok(())
}
