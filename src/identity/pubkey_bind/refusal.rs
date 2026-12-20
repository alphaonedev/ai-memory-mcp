// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Authority labels and refusal diagnostics for agent public-key binding
//! (#3464, #10109, #10227).

/// Why a presented bind proof was refused.
///
/// The variants exist for logs and audit envelopes; every one of them is a
/// hard refusal on every surface (the [`crate::identity::subkey_cert`]
/// precedent — the wire response must not leak WHICH check failed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindProofError {
    /// The candidate `pubkey_b64` is not a valid 32-byte Ed25519 point.
    MalformedPubkey,
    /// The proof is not a well-formed 64-byte Ed25519 signature.
    MalformedSignature,
    /// The challenge was issued for a different agent or a different
    /// candidate key than the bind being attempted.
    ChallengeMismatch,
    /// The challenge's `expires_at` is not RFC3339, or has passed.
    Expired,
    /// The signature did not verify under the candidate key.
    ProofInvalid,
    /// The witness does not authorize this exact binding, or the binding
    /// would replace/reopen an already-anchored identity without its current
    /// lineage authority.
    BindingNotAuthorized,
}

impl std::fmt::Display for BindProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::MalformedPubkey => "candidate pubkey is not a valid ed25519 key",
            Self::MalformedSignature => "bind proof is not a well-formed ed25519 signature",
            Self::ChallengeMismatch => "bind challenge does not match the requested agent and key",
            Self::Expired => "bind challenge has expired",
            Self::ProofInvalid => "bind proof did not verify under the candidate key",
            Self::BindingNotAuthorized => {
                "bind is not authorized by the target agent's current trust lineage"
            }
        };
        f.write_str(s)
    }
}

impl std::error::Error for BindProofError {}

/// Which authority admitted a key binding.
///
/// Recorded on the append-only key-history row so an auditor can tell a
/// possession-proved enrollment from a lineage rotation without re-deriving
/// it from surrounding tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindAuthority {
    /// The candidate key signed a server-issued challenge. External surfaces
    /// may use it only for an unanchored bootstrap or same-key reassertion;
    /// it never authorizes a distinct replacement.
    PossessionProof,
    /// A verified [`crate::identity::lineage`] succession record: the agent's
    /// CURRENT key-holder signed the rotation to this successor. Possession
    /// of the successor key is not demonstrated, but the party that controls
    /// the identity today authorised the change — the same authority model a
    /// CA uses, and strictly stronger than the pre-#3464 posture (a bare
    /// admin role claim).
    LineageSuccession,
    /// A fully verified M-of-N guardian recovery. Unlike an ordinary
    /// predecessor signature, this independent authority may advance an
    /// identity whose latest key-history window was explicitly closed.
    GuardianRecovery,
}

impl BindAuthority {
    /// Stable wire/row token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PossessionProof => "possession_proof",
            Self::LineageSuccession => "lineage_succession",
            Self::GuardianRecovery => "guardian_recovery",
        }
    }
}

/// Exact internal refusal cause from
/// [`PossessionProof::authorize_storage_state_with_cause`](crate::identity::pubkey_bind::PossessionProof::authorize_storage_state_with_cause)
/// (#10109 r1 item 5, #10227). Used ONLY for operator logs and forensic audit reasons;
/// every variant maps onto the exact same opaque HTTP 403 `BIND_PROOF_REFUSED` wire body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageAuthRefusal {
    /// Target agent already has an open live bound key (requires `identity succeed`).
    ExistingIdentityRequiresLineage,
    /// Target agent's key history head is closed/revoked (requires guardian recovery).
    ClosedIdentityRequiresRecovery,
    /// A stored key in `_agents` or `agent_pubkey_history` is not canonical base64.
    NonCanonicalStoredKey,
    /// Witness claims do not authorize this target/key transition.
    BindingNotAuthorized,
}

impl StorageAuthRefusal {
    /// Forensic audit slug for [`Self::ExistingIdentityRequiresLineage`].
    pub const AUDIT_EXISTING_IDENTITY_REQUIRES_LINEAGE: &'static str =
        "existing_identity_requires_lineage";
    /// Forensic audit slug for [`Self::ClosedIdentityRequiresRecovery`].
    pub const AUDIT_CLOSED_IDENTITY_REQUIRES_RECOVERY: &'static str =
        "closed_identity_requires_recovery";
    /// Forensic audit slug for [`Self::NonCanonicalStoredKey`].
    pub const AUDIT_NON_CANONICAL_STORED_KEY: &'static str = "non_canonical_stored_key";
    /// Forensic audit slug for [`Self::BindingNotAuthorized`].
    pub const AUDIT_BINDING_NOT_AUTHORIZED: &'static str = "binding_not_authorized";
    /// Forensic audit slug when a backend refusal carries no recognized
    /// [`StorageAuthRefusal`] slug (#10227: never silently relabeled as
    /// `binding_not_authorized`).
    pub const AUDIT_UNCLASSIFIED_REFUSAL: &'static str = "unclassified_refusal";

    /// Operator log message for [`Self::ExistingIdentityRequiresLineage`].
    pub const LOG_EXISTING_IDENTITY_REQUIRES_LINEAGE: &'static str = "pubkey bind refused: agent already has a bound key; rotate via \
         `ai-memory identity succeed --agent-id <id>` (#10109)";
    /// Operator log message for [`Self::ClosedIdentityRequiresRecovery`].
    pub const LOG_CLOSED_IDENTITY_REQUIRES_RECOVERY: &'static str = "pubkey bind refused: agent key history is closed or revoked; recover via \
         guardian recovery (`ai-memory identity recover`) (#10109)";
    /// Operator log message for [`Self::NonCanonicalStoredKey`].
    pub const LOG_NON_CANONICAL_STORED_KEY: &'static str = "pubkey bind refused: stored agent public key is non-canonical; inspect and \
         recover via lineage (#10109)";
    /// Operator log message for [`Self::BindingNotAuthorized`].
    pub const LOG_BINDING_NOT_AUTHORIZED: &'static str = "pubkey bind refused: bind requires lineage succession or recovery \
         (`ai-memory identity succeed --agent-id <id>`) (#10109)";
    /// Operator error log message when a refusal cause is absent or unknown (#10227).
    pub const LOG_UNCLASSIFIED_REFUSAL: &'static str = "pubkey bind refused: unclassified storage authorization refusal; inspect \
         backend refusal mapping (#10109)";

    /// Exhaustive list of every classified [`StorageAuthRefusal`] variant.
    pub const ALL_REFUSALS: [Self; 4] = [
        Self::ExistingIdentityRequiresLineage,
        Self::ClosedIdentityRequiresRecovery,
        Self::NonCanonicalStoredKey,
        Self::BindingNotAuthorized,
    ];

    /// Stable forensic audit reason slug (internal only; never returned on the wire).
    #[must_use]
    pub const fn audit_reason(&self) -> &'static str {
        match self {
            Self::ExistingIdentityRequiresLineage => Self::AUDIT_EXISTING_IDENTITY_REQUIRES_LINEAGE,
            Self::ClosedIdentityRequiresRecovery => Self::AUDIT_CLOSED_IDENTITY_REQUIRES_RECOVERY,
            Self::NonCanonicalStoredKey => Self::AUDIT_NON_CANONICAL_STORED_KEY,
            Self::BindingNotAuthorized => Self::AUDIT_BINDING_NOT_AUTHORIZED,
        }
    }

    /// Operator diagnostic log message paired with this cause (internal only).
    #[must_use]
    pub const fn log_message(&self) -> &'static str {
        match self {
            Self::ExistingIdentityRequiresLineage => Self::LOG_EXISTING_IDENTITY_REQUIRES_LINEAGE,
            Self::ClosedIdentityRequiresRecovery => Self::LOG_CLOSED_IDENTITY_REQUIRES_RECOVERY,
            Self::NonCanonicalStoredKey => Self::LOG_NON_CANONICAL_STORED_KEY,
            Self::BindingNotAuthorized => Self::LOG_BINDING_NOT_AUTHORIZED,
        }
    }

    /// Parse a backend `StoreError::PermissionDenied.reason` slug into the
    /// exact typed cause. Unknown or generic strings return `None` (#10227).
    #[must_use]
    pub fn from_audit_reason(reason: &str) -> Option<Self> {
        match reason {
            Self::AUDIT_EXISTING_IDENTITY_REQUIRES_LINEAGE => {
                Some(Self::ExistingIdentityRequiresLineage)
            }
            Self::AUDIT_CLOSED_IDENTITY_REQUIRES_RECOVERY => {
                Some(Self::ClosedIdentityRequiresRecovery)
            }
            Self::AUDIT_NON_CANONICAL_STORED_KEY => Some(Self::NonCanonicalStoredKey),
            Self::AUDIT_BINDING_NOT_AUTHORIZED => Some(Self::BindingNotAuthorized),
            _ => None,
        }
    }
}

impl std::fmt::Display for StorageAuthRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.audit_reason())
    }
}

impl std::error::Error for StorageAuthRefusal {}
