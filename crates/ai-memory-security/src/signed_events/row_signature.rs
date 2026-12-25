//! Per-row signature classification (#10074, #1925) and legacy cutoff prefix feeder.

use anyhow::{Context, Result};
use rusqlite::{Connection, params};

use super::canonical::{
    SIGNED_EVENT_ROW_COLUMNS, SignedEvent, genesis_db_id, read_signed_event_row,
};
use super::event_types;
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
    match SignerIdentity::of(&event.attest_level) {
        // v0.9.0 G13 (#1828) — identity-lineage WITNESS row. Its
        // `signature` is the succession signature by the record's
        // PREDECESSOR key over the `LINEAGE_DOMAIN`-tagged bytes, not a
        // daemon/recorder signature over `signing_input_bytes`, so the
        // daemon verifier would ALWAYS false-fail it. Succession
        // validity is owned by `identity::lineage::verify_lineage`
        // (surfaced as `AuditTrailReport::lineage`); this walk still
        // audits the row's CHAIN LINKAGE — the same disjoint-property
        // split the module docs pin for chain-break vs signature.
        //
        // v1.0.0 L4 (PR-3) — COUNTED as `Skipped(LineageWitness)` rather than
        // silently discarded: once an out-of-band audit pin is enrolled a row
        // DOWNGRADED into this skip class (attest relabeled, signature stripped)
        // stops being a free pass — it is `unverified` → dirty. See
        // [`SignatureCheck`].
        SignerIdentity::LineageWitness => RowSignatureVerdict::Skipped(SkipReason::LineageWitness),
        SignerIdentity::Recorder => classify_recorder_row(event, recorder_verifier),
        SignerIdentity::Operator => classify_operator_row(event, operator_verifier),
        // #10105 (option C, the lineage precedent) — an agent-signed domain
        // object is signed by the agent's (or peer's) own key over that
        // domain's bytes, so the daemon verifier would ALWAYS false-fail it.
        // The walk checks its chain linkage (in the caller) and that a
        // signature of the right length is present; it never verifies it.
        //
        // #10681 (#1414 / #1415 / #3548) — L4 `memory_capture_turn` without a
        // host signature intentionally records `attest_level = "self_signed"`
        // ("host-volunteered, no cryptographic host signature") with
        // `signature = None`, whereas a host-signed capture records
        // `attest_level = "signed_by_peer"` with a verified 64-byte Ed25519
        // signature. Classify that exact by-design shape as `UnsignedByDesign`
        // while keeping `AgentSignatureMissing` fail-closed for every other
        // event type and for `signed_by_peer` / `peer_attested`.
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
            // #3203 / #10681 — `memory_link.invalidated` preserves the
            // superseded link's 64-byte prior Ed25519 signature in `signature`
            // (for forensic join back to `memory_link.created`) under
            // `attest_level = "unsigned"`. It is NOT a daemon signature over
            // the invalidation's `payload_hash`. Fail closed on any malformed
            // non-empty length; skip cleanly as `AgentSignedDomainObject` when
            // a 64-byte prior signature is present, or `UnsignedByDesign` when
            // absent/empty.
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
            if recorder_verifier.is_some()
                && event.event_type
                    == crate::governance::agent_action::GOVERNANCE_CHECK_EVENT_TYPE =>
        {
            // C2 DAEMON DEMOTION — a daemon-signed governance row is no longer an
            // acceptable recorder attestation once a recorder key is enrolled.
            RowSignatureVerdict::Failed(SignatureFailure::DaemonRoleDemotion)
        }
        SignerIdentity::Daemon | SignerIdentity::Unsigned | SignerIdentity::Unrecognised => {
            classify_daemon_row(event, daemon_verifier, cutoff, seen_v2)
        }
    }
}

/// v0.9.0 G9 (#1826) — a `recorder_signed` row (C6: withheld when no recorder
/// pubkey is enrolled).
fn classify_recorder_row(
    event: &SignedEvent,
    recorder_verifier: Option<&ed25519_dalek::VerifyingKey>,
) -> RowSignatureVerdict {
    let Some(rk) = recorder_verifier else {
        // v1.0.0 L4 — COUNTED as `Skipped(RecorderUnenrolled)`, not
        // discarded (closes the same downgrade class as the lineage arm).
        return RowSignatureVerdict::Skipped(SkipReason::RecorderUnenrolled);
    };
    let ok = match event.signature.as_deref() {
        Some(sig_bytes) if !sig_bytes.is_empty() => match <[u8; 64]>::try_from(sig_bytes) {
            Ok(arr) => {
                let sig = ed25519_dalek::Signature::from_bytes(&arr);
                let preimage = crate::governance::audit::recorder_signing_preimage(
                    &event.payload_hash,
                    event.cause_hash.as_deref(),
                );
                rk.verify_strict(&preimage, &sig).is_ok()
            }
            Err(_) => false,
        },
        _ => false,
    };
    if ok {
        RowSignatureVerdict::Verified
    } else {
        RowSignatureVerdict::Failed(SignatureFailure::RecorderVerification)
    }
}

/// #10684 — an `operator_signed` row (`rules_store`, `policy_version`,
/// `epoch_apply`). Signs `event.payload_hash` (32 bytes) directly with the
/// operator Ed25519 key.
///
/// - Missing or malformed (`len != 64`) signature fails closed with
///   `OperatorVerification` even when no operator pubkey is enrolled.
/// - Enrolled `operator_verifier`: `verify_strict(&event.payload_hash, &sig)`
///   -> `Verified` if valid, `Failed(OperatorVerification)` otherwise.
/// - Unenrolled (`None`): `Skipped(OperatorUnenrolled)` (never false-fails
///   against the daemon key).
fn classify_operator_row(
    event: &SignedEvent,
    operator_verifier: Option<&ed25519_dalek::VerifyingKey>,
) -> RowSignatureVerdict {
    let sig_arr: [u8; 64] = match event.signature.as_deref() {
        Some(sig_bytes) => match <[u8; 64]>::try_from(sig_bytes) {
            Ok(arr) => arr,
            Err(_) => {
                return RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification);
            }
        },
        None => return RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification),
    };
    let Some(ok) = operator_verifier else {
        return RowSignatureVerdict::Skipped(SkipReason::OperatorUnenrolled);
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    if ok.verify_strict(&event.payload_hash, &sig).is_ok() {
        RowSignatureVerdict::Verified
    } else {
        RowSignatureVerdict::Failed(SignatureFailure::OperatorVerification)
    }
}

/// The legacy daemon verifier for `daemon_signed`, `unsigned` and
/// unrecognised rows.
fn classify_daemon_row(
    event: &SignedEvent,
    daemon_verifier: Option<&ed25519_dalek::VerifyingKey>,
    cutoff: &LegacyCutoff,
    seen_v2: &mut bool,
) -> RowSignatureVerdict {
    let require_v2_sig = *seen_v2;
    // Legacy daemon verifier (#1071 / #1452), unchanged — the caller resolves
    // the EFFECTIVE verifier (the out-of-band `AI_MEMORY_AUDIT_PUBKEY` pin when
    // enrolled, else the in-process daemon key), so this arm is pin-agnostic.
    let Some(vk) = daemon_verifier else {
        // No key to verify against (unsigned daemon + no pin). v1.0.0 L4 —
        // COUNTED as `Skipped(NoVerifier)`; never dirties without a pin.
        return RowSignatureVerdict::Skipped(SkipReason::NoVerifier);
    };
    match event.signature.as_ref() {
        Some(sig_bytes) if !sig_bytes.is_empty() => {
            // #10074 (CWE-347, 3-agent vote (71472661) V1-SIGNED-EVENTS-FALLBACK)
            // — the signature verifies under exactly ONE form
            // ([`daemon_signature_form`]), and the verdict is a function of
            // that form and the row's place relative to the validated
            // [`LegacyCutoff`]. There is no accept-either: an untagged legacy
            // form is accepted only at or below the cutoff (S-5), the cutoff
            // row only when it IS the validated cutoff row, and every other
            // daemon domain's signature (tombstone, revision leaf, governance,
            // event payload) matches no form here (S-4).
            let form = daemon_signature_form(vk, event);
            let in_prefix = event.sequence >= 1 && event.sequence <= cutoff.sequence();
            match form {
                DaemonForm::EventRowV2Tagged if event.event_type != LEGACY_CUTOFF_EVENT_TYPE => {
                    *seen_v2 = true;
                    RowSignatureVerdict::Verified
                }
                DaemonForm::EventRowTagged
                    if !require_v2_sig && event.event_type != LEGACY_CUTOFF_EVENT_TYPE =>
                {
                    RowSignatureVerdict::Verified
                }
                DaemonForm::CutoffV2Tagged if cutoff.row_sequence() == Some(event.sequence) => {
                    *seen_v2 = true;
                    RowSignatureVerdict::Verified
                }
                DaemonForm::CutoffTagged
                    if !require_v2_sig && cutoff.row_sequence() == Some(event.sequence) =>
                {
                    RowSignatureVerdict::Verified
                }
                DaemonForm::LegacyIdentity | DaemonForm::LegacyPayloadOnly
                    if !require_v2_sig && in_prefix =>
                {
                    RowSignatureVerdict::Verified
                }
                DaemonForm::LegacyPayloadOnly => {
                    RowSignatureVerdict::Failed(SignatureFailure::LegacyPayloadOnlyAfterCutoff)
                }
                _ => RowSignatureVerdict::Failed(SignatureFailure::DaemonSignature),
            }
        }
        // #1452 — fail-closed on a missing signature when a verifier IS
        // installed, EXCEPT the by-design legacy `unsigned` rows (withheld).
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
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {SIGNED_EVENT_ROW_COLUMNS} FROM signed_events WHERE event_type = ?1 \
             ORDER BY COALESCE(sequence, 0) ASC LIMIT 2"
        ))
        .context("legacy cutoff: prepare")?;
    let cutoffs: Vec<SignedEvent> = stmt
        .query_map(params![LEGACY_CUTOFF_EVENT_TYPE], read_signed_event_row)
        .context("legacy cutoff: query")?
        .collect::<rusqlite::Result<_>>()
        .context("legacy cutoff: collect")?;
    let [cutoff_row] = cutoffs.as_slice() else {
        return Ok(LegacyCutoff::none());
    };
    let db_id = genesis_db_id(conn)?;
    let mut resolver = LegacyCutoffResolver::new(cutoff_row, verifier, db_id.as_deref());
    feed_sqlite_prefix(conn, cutoff_row.sequence, &mut resolver)?;
    Ok(resolver.finish())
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
