// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10402 / #10027 — Backend-agnostic identity-lineage restore verification
//! and rebind planning (3-agent vote 71472661, V-1..V-6; crossroads vote
//! `#10402` Option A, L-1..L-6).
//!
//! Both SQLite (`portability::import`, `SqliteStore::import_lineage`, admin
//! HTTP SQLite import) and PostgreSQL (`PostgresStore::import_lineage`, admin
//! HTTP PostgreSQL import) call the ONE pure rule set here so neither backend
//! can drift on prior-state protection (V-3), destination recovery policy
//! (L-4 / #10159), verified-head rebinding (V-1/V-2/V-4/V-6), or post-stage
//! `LineageCheck` verdict gating.

use std::collections::HashMap;

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::identity::lineage::{
    LineageCheck, LineageError, LineageReason, LineageRecord, LineageWalkOutcome, RecoveryPolicy,
    compute_lineage_check, verify_lineage_with_recovery, verify_recovery_record,
};
use crate::identity::pubkey_bind::PossessionProof;
use crate::models::{Memory, field_names};
use crate::store::sal_portability::dto_pure::LineageDto;
use crate::store::sal_types::LineageRebindStep;

/// #10027 / #10402 — one agent the bundle carries an `agent_lineage` chain
/// for, with the number of lineage records the destination already held for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorLineage {
    pub agent_id: String,
    pub prior_records: usize,
}

/// #10402 — snapshot of a destination's pre-existing identity state for one
/// agent, read inside the import transaction BEFORE any bundle row is staged.
#[derive(Debug, Clone)]
pub struct DestinationAgentState {
    pub registered: i64,
    pub archived: i64,
    pub ledger: Vec<(String, Option<String>)>,
    pub records: Vec<(LineageRecord, Vec<u8>)>,
    pub witnesses: Vec<Vec<u8>>,
    pub flat_pubkey: Option<String>,
}

/// #10402 — verified rebind plan for one agent, ready to replay through the
/// destination's `agent_pubkey_history` bind family and `_agents` projection.
pub(crate) struct VerifiedLineageRebind {
    pub steps: Vec<LineageRebindStep>,
    pub warning: String,
}

/// #10027 (F6, CBC-04) — a rebind is kept only on a VERIFIED lineage verdict:
/// every enrolled chain walked genesis to head with no failure
/// (`NotDetected`, or `Revoked`, which a revocation or recovery record's
/// signed compromise window raises over a chain that still verifies to its
/// head). `Unknown`, `Missing` and `Forged` never keep a rebind. The match
/// names every variant with no wildcard, so a new verdict breaks the build
/// here instead of silently keeping (or dropping) a binding.
#[must_use]
pub fn rebind_kept(verdict: &LineageCheck) -> bool {
    match verdict {
        LineageCheck::NotDetected | LineageCheck::Revoked { .. } => true,
        LineageCheck::Unknown | LineageCheck::Forged { .. } | LineageCheck::Missing => false,
    }
}

/// #10027 (V-3) / #10402 (L-3) — validate one agent's pre-existing destination
/// identity state against the bundle's `agent_lineage` rows.
///
/// The import proceeds ONLY when the destination holds empty state across
/// EVERY identity source (live `_agents`, archived `_agents`,
/// `agent_pubkey_history`, `agent_lineage`, `signed_events` witnesses), OR
/// holds a byte-identical prefix of the bundle's chain (contiguous epochs
/// starting at 0, matching record + signature per epoch, matching witness
/// payload hashes, no archived registration, and open ledger + flat binding on
/// the held head). Anything else refuses fail-closed.
pub fn validate_prior_state_for_agent(
    id: &str,
    state: &DestinationAgentState,
    bundle_dtos: &[&LineageDto],
) -> Result<PriorLineage> {
    let refuse = || {
        anyhow::anyhow!(
            "portability import REJECTED (fail-closed): agent '{id}' already holds a \
             registration, key binding or lineage in this destination that is not a prefix \
             of the bundle's agent_lineage chain — a restore never overwrites an existing \
             binding; NO rows were applied"
        )
    };

    let mut bundle_by_epoch: HashMap<u64, &LineageDto> = HashMap::with_capacity(bundle_dtos.len());
    for dto in bundle_dtos {
        if bundle_by_epoch.insert(dto.epoch, *dto).is_some() {
            return Err(refuse());
        }
    }

    let Some((head, _)) = state.records.last() else {
        if state.registered > 0
            || state.archived > 0
            || !state.ledger.is_empty()
            || !state.witnesses.is_empty()
        {
            return Err(refuse());
        }
        return Ok(PriorLineage {
            agent_id: id.to_string(),
            prior_records: 0,
        });
    };

    if state.archived > 0
        || state.records.len() > bundle_dtos.len()
        || state.witnesses.len() != state.records.len()
    {
        return Err(refuse());
    }

    let mut held_hashes = Vec::with_capacity(state.records.len());
    for (index, (record, signature)) in state.records.iter().enumerate() {
        let in_place = u64::try_from(index).is_ok_and(|e| e == record.epoch);
        let matches_bundle = bundle_by_epoch
            .get(&record.epoch)
            .and_then(|dto| (*dto).clone().try_into_domain().ok())
            .is_some_and(|export| export.record == *record && export.signature == *signature);
        if !in_place || !matches_bundle {
            return Err(refuse());
        }
        held_hashes.push(record.witness_payload_hash().map_err(|_| refuse())?);
    }

    let mut held_witnesses = state.witnesses.clone();
    held_witnesses.sort_unstable();
    held_hashes.sort_unstable();
    if held_witnesses != held_hashes {
        return Err(refuse());
    }

    let head_key = crate::identity::keypair::canonical_public_base64(&head.successor_pubkey_b64)?;
    let open_on_head = matches!(state.ledger.last(), Some((k, None)) if *k == head_key);
    if !open_on_head || state.flat_pubkey.as_deref() != Some(&head_key) {
        return Err(refuse());
    }

    Ok(PriorLineage {
        agent_id: id.to_string(),
        prior_records: state.records.len(),
    })
}

/// #10027 (3-agent vote 71472661, F2 R-1..R-3) / #10402 (L-4) — the
/// destination recovery bar, an additive gate that only RAISES the committed
/// one. Imported `trust_anchors` stay advisory; guardian recovery verifies
/// against the destination's own [`RecoveryPolicy`].
pub fn destination_recovery_gate(
    id: &str,
    records: &[(LineageRecord, Vec<u8>)],
    policy: Option<&RecoveryPolicy>,
) -> Result<()> {
    for (record, quorum) in records {
        let epoch = record.epoch;
        let needs_policy = match record.reason {
            LineageReason::Recovery | LineageReason::Revocation => true,
            LineageReason::Genesis | LineageReason::Rotation => false,
        };
        if !needs_policy {
            continue;
        }
        let (Some(policy), Some(dest)) = (policy, policy.and_then(|p| p.threshold)) else {
            anyhow::bail!(
                "portability import REJECTED (fail-closed): agent '{id}' lineage holds a recovery \
                 or revocation record at epoch {epoch} but this destination has no recovery \
                 policy — set {} and {} before import; NO rows were applied",
                crate::identity::lineage::RECOVERY_GUARDIAN_PUBKEYS_ENV,
                crate::identity::lineage::RECOVERY_THRESHOLD_ENV
            );
        };
        if record.reason != LineageReason::Recovery {
            continue;
        }
        let signers = match verify_recovery_record(record, quorum, policy) {
            Ok(verified) => verified.distinct_signers,
            Err(LineageError::RecoveryQuorumNotMet { distinct, .. }) => distinct,
            Err(e) => anyhow::bail!(
                "portability import REJECTED (fail-closed): agent '{id}' lineage recovery record \
                 at epoch {epoch} does not verify ({e}) — NO rows were applied"
            ),
        };
        let committed = record
            .recovery_threshold
            .and_then(|t| usize::try_from(t).ok())
            .unwrap_or(usize::MAX);
        let need = committed.max(dest);
        if signers < need {
            anyhow::bail!(
                "portability import REJECTED (fail-closed): agent '{id}' lineage record at epoch \
                 {epoch} carries {signers} distinct valid signer(s) but needs at least {need} \
                 (committed threshold {committed}, destination threshold {dest}) — NO rows were \
                 applied"
            );
        }
    }
    Ok(())
}

/// #10027 (V-1/V-2/V-4/V-6) / #10402 (L-2) — THE pure backend-agnostic rebind
/// planner. Given the staged `agent_lineage` records + `signed_events` witness
/// hashes for `id` and the bundle's claimed `_agents` memory (pre-strip),
/// verifies the recovery bar + full genesis-to-head chain walk and returns
/// `Some(VerifiedLineageRebind)` ONLY when the bundle's claim names the exact
/// verified head key and new records were staged beyond `prior_records`.
pub(crate) fn plan_verified_lineage_rebind(
    id: &str,
    prior_records: usize,
    records: &[(LineageRecord, Vec<u8>)],
    witnesses: &[Vec<u8>],
    claimed_agent_memory: Option<&Memory>,
    policy: Option<&RecoveryPolicy>,
) -> Result<Option<VerifiedLineageRebind>> {
    destination_recovery_gate(id, records, policy)?;
    let Some(claim) = claimed_agent_memory else {
        return Ok(None);
    };
    let field = |name: &str| claim.metadata.get(name).and_then(serde_json::Value::as_str);
    let (Some(key), Some(bound_at)) = (
        field(field_names::AGENT_PUBKEY),
        field(field_names::PUBKEY_BOUND_AT),
    ) else {
        return Ok(None);
    };
    let Ok(key) = crate::identity::keypair::canonical_public_base64(key) else {
        return Ok(None);
    };
    if chrono::DateTime::parse_from_rfc3339(bound_at).is_err() {
        return Ok(None);
    }
    let Ok(verified) = verify_lineage_with_recovery(records, witnesses, Some(&key), policy) else {
        return Ok(None);
    };
    let head = crate::identity::keypair::encode_public_base64(&verified.head_key);
    if head != key || records.len() <= prior_records {
        return Ok(None);
    }
    let last = records.len() - 1;
    let mut steps = Vec::with_capacity(records.len() - prior_records);
    for (index, (record, _)) in records.iter().enumerate().skip(prior_records) {
        let (pred, succ) = (&record.predecessor_pubkey_b64, &record.successor_pubkey_b64);
        let proof = if record.reason == LineageReason::Recovery {
            PossessionProof::from_verified_guardian_recovery(id, pred, succ)?
        } else {
            PossessionProof::from_verified_lineage_succession(id, pred, succ)?
        };
        steps.push(LineageRebindStep {
            pubkey_b64: crate::identity::keypair::canonical_public_base64(succ)?,
            proof,
            bound_at: if index == last {
                bound_at.to_string()
            } else {
                record.not_before.clone()
            },
        });
    }
    let digest = Sha256::digest(verified.head_key.to_bytes());
    let fingerprint: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    let warning = format!(
        "agent '{id}': _agents key binding rebound from verified agent_lineage \
         (sha256:{fingerprint})"
    );
    Ok(Some(VerifiedLineageRebind { steps, warning }))
}

/// #10402 (L-1/L-2) — evaluate the post-stage [`LineageCheck`] verdict across
/// every staged agent inside the import transaction, matching
/// `verify_audit_trail`'s exact `compute_lineage_check` rule.
#[must_use]
pub fn evaluate_staged_lineage_verdict(
    staged: &[(&str, &[(LineageRecord, Vec<u8>)], &[Vec<u8>], Option<&str>)],
    policy: Option<&RecoveryPolicy>,
) -> LineageCheck {
    let mut outcomes = Vec::with_capacity(staged.len());
    for (agent_id, records, witnesses, flat_pubkey) in staged {
        if records.is_empty() {
            continue;
        }
        let outcome = match verify_lineage_with_recovery(records, witnesses, *flat_pubkey, policy) {
            Ok(verified) => LineageWalkOutcome {
                agent_id: (*agent_id).to_string(),
                failure: None,
                revoked_from_seq: verified.revoked_from_seq,
                head_custody_class: verified.head_custody_class,
            },
            Err(err) => LineageWalkOutcome {
                agent_id: (*agent_id).to_string(),
                failure: Some(err.to_string()),
                revoked_from_seq: None,
                head_custody_class: crate::identity::lineage::CustodyClass::SoftwareFile,
            },
        };
        outcomes.push(outcome);
    }
    compute_lineage_check(&outcomes, false)
}
