// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — attested-checkpoint [`Checkpoint`] model.
//! Backs the v61 `checkpoints` table (conditional coordination gates
//! whose resolution is Ed25519-attested). The SAL `checkpoint_*` methods
//! + `memory_checkpoint_*` MCP tools + the signing / verification logic
//! operate over these types in subsequent units; this model is
//! storage-only.

use serde::{Deserialize, Serialize};

/// SELECT column list for the `checkpoints` table, in the canonical order
/// `crate::checkpoints::row_to_checkpoint` expects. One definition shared by
/// every checkpoint read.
pub const CHECKPOINT_SELECT_SQL: &str = "SELECT id, namespace, title, condition_type, condition, \
     state, created_by, resolved_by, resolution, resolution_note, signature, resolver_pubkey, \
     created_at, deadline_at, resolved_at, metadata FROM checkpoints";

/// Condition type of a [`Checkpoint`] (the `checkpoints.condition_type`
/// column).
///
/// The canonical wire/DB spellings are
/// `approval | external_signal | condition_predicate | deadline |
/// audit_head_witness`. The set is enforced by the SAL layer (not a SQL
/// CHECK, so a future type needs no migration). Defaults to
/// [`ConditionType::Approval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConditionType {
    /// Resolved by an explicit approval (the default).
    #[default]
    Approval,
    /// Resolved by an external signal arriving (e.g. a `Signal` row).
    ExternalSignal,
    /// Resolved when a predicate over substrate state evaluates true.
    ConditionPredicate,
    /// Resolved (as expired) when a deadline passes.
    Deadline,
    /// v0.9.0 G5b (#1822) — an INDEPENDENT audit-head witness anchor.
    /// Not a coordination gate: the substrate itself emits (and
    /// immediately resolves) one of these, signed by the DISTINCT
    /// audit-witness key, on every `WATERMARK_INTERVAL` boundary of the
    /// `signed_events` append chokepoint. Its `resolution` carries the
    /// dual-chain head (both `signed_events` and `memory_revisions`
    /// `MAX(sequence)` + head hash) so `verify_audit_trail` can pin the
    /// witness pubkey (K1) and detect tail-truncation of EITHER chain
    /// against an anchor a `DELETE FROM signed_events` does not touch.
    AuditHeadWitness,
    /// v0.9.0 G9 (#1826) — a JUDGE-signed governance VERDICT anchor. Emitted
    /// (and immediately resolved) on EVERY governed verdict (allow AND block)
    /// when a judge signing key is enrolled, signed by the DISTINCT judge key
    /// (separate custody from the recorder + stopper). Its `resolution`
    /// carries the versioned verdict tuple (`agent_id`, `action_kind`,
    /// `action_hash`, `verdict`, `rule_id`, `reason`) so `verify_audit_trail`
    /// K1-pins the judge pubkey before trusting the signature. Free-TEXT
    /// condition type — no schema migration (the SAL enforces the closed set).
    GovernanceVerdict,
    /// v0.9.0 G9 (#1826) — a STOPPER-signed governance ENFORCEMENT anchor.
    /// Emitted (and immediately resolved) when a PreToolUse deny is dispatched
    /// and a stopper signing key is enrolled, signed by the DISTINCT stopper
    /// key. Its `resolution` carries the versioned enforcement tuple
    /// (`agent_id`, `action_kind`, `action_hash`, `permission`, `rule_id`,
    /// `reason`). K1-pinned to the enrolled stopper pubkey at verify. The
    /// runtime `deny` is produced independent of (and BEFORE) this anchor —
    /// the anchor is advisory/forensic, never the enforcement itself.
    GovernanceEnforcement,
    /// v0.9.0 §25.3 S5 (RQ-10, #1853) — a VERIFY-ONLY epoch-advance
    /// anchor. Emitted (and immediately resolved) by `ai-memory
    /// epoch-apply` when it accepts an operator-signed epoch manifest:
    /// the monotonic panel/utility-weight freeze for one epoch. Its
    /// `resolution` is the hex of the manifest's content hash; the
    /// triple-anchor (signed manifest file + this resolved checkpoint +
    /// the `epoch.manifest_applied` audit row) shares ONE SHA-256.
    /// Free-TEXT condition type — no schema migration (the SAL enforces
    /// the closed set; the `GovernanceVerdict` precedent).
    EpochAdvance,
    /// v1.0.0 R22 (#1947) — a peer-head ENTANGLEMENT anchor: a
    /// resolved-checkpoint usage recording that this node cross-checked a
    /// peer's signed head at a `(subject, epoch, head_sequence)` divergence
    /// key (spec §5.2). Its `resolution` carries the entanglement evidence
    /// (e.g. an [`crate::identity::equivocation::EquivocationProof`] byte
    /// blob when a divergence is observed). Free-TEXT condition type — no
    /// schema migration (the SAL enforces the closed set; the
    /// `GovernanceVerdict` precedent). Lives under the reserved
    /// [`crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE`].
    PeerHeadEntanglement,
    /// v1.0.0 #2004 (R75) — an operator-invoked crypto-agility RE-ANCHOR
    /// ceremony record. The `re-anchor/v1` signed bridge (spec §5.3,
    /// [`crate::identity::re_anchor`]) countersigns "the NEW suite key has seen
    /// the prior-suite `signed_events` chain head H at sequence N," so a future
    /// crypto-suite rotation (PQ at checkpoint granularity) does not break the
    /// audit chain. Its `resolution` carries the `ReAnchorRecord` fields + the
    /// detached `re_anchor` signature; a verify path re-runs
    /// [`crate::identity::re_anchor::verify_re_anchor`] +
    /// [`crate::identity::suite::verify_suite_binding`]. Mirrors the
    /// [`Self::AuditHeadWitness`] off-daemon-custody, K1-pinnable persistence
    /// (2×5 vote `4d3ea1c5`; verdict A-synthesis). Free-TEXT condition type —
    /// no schema migration (the SAL enforces the closed set). Universal
    /// `suite_tag` across all signed classes stays v1.x-deferred.
    ReAnchor,
}

impl ConditionType {
    /// Canonical wire/DB spelling.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::ExternalSignal => "external_signal",
            Self::ConditionPredicate => "condition_predicate",
            Self::Deadline => "deadline",
            Self::AuditHeadWitness => "audit_head_witness",
            Self::GovernanceVerdict => "governance_verdict",
            Self::GovernanceEnforcement => "governance_enforcement",
            Self::EpochAdvance => "epoch_advance",
            Self::PeerHeadEntanglement => "peer_head_entanglement",
            Self::ReAnchor => "re_anchor",
        }
    }

    /// Parse a DB/wire spelling. `None` on an unknown value.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "approval" => Some(Self::Approval),
            "external_signal" => Some(Self::ExternalSignal),
            "condition_predicate" => Some(Self::ConditionPredicate),
            "deadline" => Some(Self::Deadline),
            "audit_head_witness" => Some(Self::AuditHeadWitness),
            "governance_verdict" => Some(Self::GovernanceVerdict),
            "governance_enforcement" => Some(Self::GovernanceEnforcement),
            "epoch_advance" => Some(Self::EpochAdvance),
            "peer_head_entanglement" => Some(Self::PeerHeadEntanglement),
            "re_anchor" => Some(Self::ReAnchor),
            _ => None,
        }
    }

    /// Every variant, declaration order. MCP `tools/list` enum lists
    /// (#3378) iterate this so the wire vocabulary cannot drift from
    /// [`Self::from_str`] / [`Self::as_str`].
    pub const ALL: [Self; 10] = [
        Self::Approval,
        Self::ExternalSignal,
        Self::ConditionPredicate,
        Self::Deadline,
        Self::AuditHeadWitness,
        Self::GovernanceVerdict,
        Self::GovernanceEnforcement,
        Self::EpochAdvance,
        Self::PeerHeadEntanglement,
        Self::ReAnchor,
    ];

    /// Variants a caller may mint via `memory_checkpoint_create`.
    /// Matches `federation::receive_auth::condition_type_is_reserved`
    /// inverted: reserved substrate anchors are emitted by the
    /// substrate itself, never by a caller. `EpochAdvance` is
    /// caller-mintable (federated freeze-anchor).
    pub const CALLER_MINTABLE: [Self; 5] = [
        Self::Approval,
        Self::ExternalSignal,
        Self::ConditionPredicate,
        Self::Deadline,
        Self::EpochAdvance,
    ];

    /// Index of this variant in [`Self::ALL`] (declaration order, 0..N).
    /// Completeness pin (#3378 unit 3): exhaustive so a new variant fails
    /// to compile, and the const block below asserts `ALL.len() == N` and
    /// `ALL[i].variant_index() == i` so ALL cannot silently omit it.
    const fn variant_index(self) -> usize {
        match self {
            Self::Approval => 0,
            Self::ExternalSignal => 1,
            Self::ConditionPredicate => 2,
            Self::Deadline => 3,
            Self::AuditHeadWitness => 4,
            Self::GovernanceVerdict => 5,
            Self::GovernanceEnforcement => 6,
            Self::EpochAdvance => 7,
            Self::PeerHeadEntanglement => 8,
            Self::ReAnchor => 9,
        }
    }

    /// Completeness pin (#3378 unit 3): a new variant must be classified
    /// as caller-mintable or reserved, so [`Self::CALLER_MINTABLE`] cannot
    /// silently omit it.
    const fn caller_mintable_exhaustive(self) -> bool {
        match self {
            Self::Approval
            | Self::ExternalSignal
            | Self::ConditionPredicate
            | Self::Deadline
            | Self::EpochAdvance => true,
            Self::AuditHeadWitness
            | Self::GovernanceVerdict
            | Self::GovernanceEnforcement
            | Self::PeerHeadEntanglement
            | Self::ReAnchor => false,
        }
    }
}

/// Lifecycle state of a [`Checkpoint`] (the `checkpoints.state` column).
///
/// The canonical wire/DB spellings are
/// `pending | resolved | rejected | expired`. The set is enforced by the
/// SAL layer (not a SQL CHECK). Defaults to [`CheckpointState::Pending`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointState {
    /// Awaiting resolution (the default).
    #[default]
    Pending,
    /// Resolved affirmatively.
    Resolved,
    /// Resolved as rejected.
    Rejected,
    /// Expired (its deadline passed before resolution).
    Expired,
}

impl CheckpointState {
    /// Canonical wire/DB spelling.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Resolved => "resolved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
        }
    }

    /// Parse a DB/wire spelling. `None` on an unknown value.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "resolved" => Some(Self::Resolved),
            "rejected" => Some(Self::Rejected),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    /// Every variant, declaration order. MCP `tools/list` enum lists
    /// (#3378) iterate this so the wire vocabulary cannot drift from
    /// [`Self::from_str`] / [`Self::as_str`].
    pub const ALL: [Self; 4] = [Self::Pending, Self::Resolved, Self::Rejected, Self::Expired];

    /// Values `memory_checkpoint_resolve.state` accepts (`resolved` /
    /// `rejected`). Pending/expired are lifecycle observations, not
    /// caller-supplied resolutions.
    pub const RESOLUTION: [Self; 2] = [Self::Resolved, Self::Rejected];

    /// Index of this variant in [`Self::ALL`] (declaration order, 0..N).
    /// Completeness pin (#3378 unit 3): exhaustive so a new variant fails
    /// to compile, and the const block below asserts `ALL.len() == N` and
    /// `ALL[i].variant_index() == i` so ALL cannot silently omit it.
    const fn variant_index(self) -> usize {
        match self {
            Self::Pending => 0,
            Self::Resolved => 1,
            Self::Rejected => 2,
            Self::Expired => 3,
        }
    }

    /// Completeness pin (#3378 unit 3): a new variant must be classified
    /// as a caller-supplied resolution or a lifecycle observation.
    const fn resolution_exhaustive(self) -> bool {
        match self {
            Self::Resolved | Self::Rejected => true,
            Self::Pending | Self::Expired => false,
        }
    }
}

const _: () = {
    const N: usize = 10;
    assert!(ConditionType::ALL.len() == N);
    let mut i = 0;
    while i < N {
        assert!(ConditionType::ALL[i].variant_index() == i);
        i += 1;
    }
};

const _: fn(ConditionType) -> bool = ConditionType::caller_mintable_exhaustive;

const _: () = {
    const N: usize = 4;
    assert!(CheckpointState::ALL.len() == N);
    let mut i = 0;
    while i < N {
        assert!(CheckpointState::ALL[i].variant_index() == i);
        i += 1;
    }
};

const _: fn(CheckpointState) -> bool = CheckpointState::resolution_exhaustive;

/// A conditional coordination gate — one row in the Pillar-1 `checkpoints`
/// table. Mirrors the v61 `checkpoints` table 1:1.
///
/// `signature` / `resolver_pubkey` carry the Ed25519 attestation over the
/// canonical resolution and are empty until the checkpoint resolves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub id: String,
    pub namespace: String,
    pub title: String,
    pub condition_type: ConditionType,
    /// JSON condition spec.
    pub condition: serde_json::Value,
    pub state: CheckpointState,
    pub created_by: String,
    pub resolved_by: Option<String>,
    pub resolution: Option<String>,
    pub resolution_note: Option<String>,
    /// Ed25519 signature over the canonical resolution.
    pub signature: Vec<u8>,
    /// Resolver's Ed25519 public key.
    pub resolver_pubkey: Vec<u8>,
    /// Epoch seconds.
    pub created_at: i64,
    pub deadline_at: Option<i64>,
    pub resolved_at: Option<i64>,
    pub metadata: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_type_roundtrips_str() {
        assert_eq!(ConditionType::ALL.len(), 10);
        for (i, c) in ConditionType::ALL.into_iter().enumerate() {
            assert_eq!(c.variant_index(), i);
            assert_eq!(ConditionType::from_str(c.as_str()), Some(c));
        }
    }

    #[test]
    fn caller_mintable_is_exactly_the_non_reserved_kinds() {
        for c in ConditionType::ALL {
            let mintable = ConditionType::CALLER_MINTABLE.contains(&c);
            let reserved = matches!(
                c,
                ConditionType::AuditHeadWitness
                    | ConditionType::GovernanceVerdict
                    | ConditionType::GovernanceEnforcement
                    | ConditionType::PeerHeadEntanglement
                    | ConditionType::ReAnchor
            );
            assert_eq!(
                mintable, !reserved,
                "CALLER_MINTABLE drifted from reserved-kind SSOT for {c:?}"
            );
            assert_eq!(
                mintable,
                c.caller_mintable_exhaustive(),
                "CALLER_MINTABLE drifted from caller_mintable_exhaustive for {c:?}"
            );
        }
        assert_eq!(ConditionType::CALLER_MINTABLE.len(), 5);
    }

    #[test]
    fn condition_type_from_str_unknown_is_none() {
        assert_eq!(ConditionType::from_str("bogus"), None);
        assert_eq!(ConditionType::from_str(""), None);
        assert_eq!(ConditionType::from_str("Approval"), None); // case-sensitive
    }

    #[test]
    fn condition_type_default_is_approval() {
        assert_eq!(ConditionType::default(), ConditionType::Approval);
    }

    #[test]
    fn checkpoint_state_roundtrips_str() {
        assert_eq!(CheckpointState::ALL.len(), 4);
        for (i, s) in CheckpointState::ALL.into_iter().enumerate() {
            assert_eq!(s.variant_index(), i);
            assert_eq!(CheckpointState::from_str(s.as_str()), Some(s));
        }
        assert_eq!(
            CheckpointState::RESOLUTION,
            [CheckpointState::Resolved, CheckpointState::Rejected]
        );
        for s in CheckpointState::ALL {
            assert_eq!(
                CheckpointState::RESOLUTION.contains(&s),
                s.resolution_exhaustive(),
                "RESOLUTION drifted from resolution_exhaustive for {s:?}"
            );
        }
    }

    #[test]
    fn checkpoint_state_from_str_unknown_is_none() {
        assert_eq!(CheckpointState::from_str("bogus"), None);
        assert_eq!(CheckpointState::from_str(""), None);
        assert_eq!(CheckpointState::from_str("Pending"), None); // case-sensitive
    }

    #[test]
    fn checkpoint_state_default_is_pending() {
        assert_eq!(CheckpointState::default(), CheckpointState::Pending);
    }
}
