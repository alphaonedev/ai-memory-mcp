// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic L3 helpers shared by `store` (L3) and `federation` (L4)
//! that depend on Layer 1 (`governance`, `identity`, `ns_standard_ancestor`).
//!
//! Zero `rusqlite`/`sqlx` dependencies, zero upward refs to L4/L5.
//! Every origin module under `src/federation/` re-exports its items via
//! `pub use` so all existing paths remain unchanged (single SSOT).

use crate::ns_standard_ancestor::{GoverningAncestor, SetRefusal, needs_ancestor, set_admission};
use crate::visibility::NamespaceStandardBinding;

// ---------------------------------------------------------------------------
// Checkpoint anchor reservation (`federation::receive_auth::transition`)
// ---------------------------------------------------------------------------

/// PR-1 / L5 (#2708-sibling) — the substrate-RESERVED underscore namespaces the
/// reserved-anchor kinds live under. Built from the canonical SSOT constants
/// (never string literals — the no-hardcoded-literals discipline), so a rename
/// of any anchor namespace propagates here for free. This is the completed
/// SSOT: `_audit_witness`, `_governance_verdict`, `_governance_enforcement`,
/// `_reanchor_ceremony` (all four defined in [`crate::governance::audit`]), plus
/// `_peer_head_entanglement` (defined in [`crate::identity::equivocation`]).
pub const RESERVED_SUBSTRATE_NAMESPACES: &[&str] = &[
    crate::governance::audit::WITNESS_CHECKPOINT_NAMESPACE,
    crate::governance::audit::GOVERNANCE_VERDICT_NAMESPACE,
    crate::governance::audit::GOVERNANCE_ENFORCEMENT_NAMESPACE,
    crate::governance::audit::REANCHOR_CHECKPOINT_NAMESPACE,
    crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE,
];

/// Whether a `condition_type` is a substrate-RESERVED anchor kind — the
/// LOAD-BEARING classifier.
///
/// This is an EXHAUSTIVE `match` with NO wildcard arm ON PURPOSE: a wire-facing
/// trust classifier must FAIL TOWARD "reserved/refuse" for anything
/// unclassified, and the way to guarantee that for a FUTURE `ConditionType`
/// variant is to make adding one BREAK THE BUILD here until someone explicitly
/// classifies it as an audit/identity anchor (reserved) or a
/// caller/coordination/federated kind (not). Do NOT "simplify" this back to a
/// wildcard `_ =>` arm or a `RESERVED_SUBSTRATE_CONDITION_TYPES.contains(...)`
/// membership test — either would let a new trust-anchor variant default to
/// non-reserved (federate = poisonable), which is exactly the silent-new-variant
/// gap this hardening closes. `RESERVED_SUBSTRATE_CONDITION_TYPES` is a DERIVED
/// listing (docs/tests); THIS match is the authority (a test pins them equal).
#[must_use]
pub fn condition_type_is_reserved(condition_type: crate::models::ConditionType) -> bool {
    use crate::models::ConditionType as C;
    match condition_type {
        // Reserved: the LOCAL-ONLY audit / identity trust anchors.
        C::AuditHeadWitness
        | C::GovernanceVerdict
        | C::GovernanceEnforcement
        | C::PeerHeadEntanglement
        | C::ReAnchor => true,
        // Not reserved: caller coordination gates + the legitimately-federated
        // `EpochAdvance` freeze anchor (rides the FED-RQ-01 transport, gated by
        // the per-resolution signature gate — see `receive_auth::transition`).
        C::Approval | C::ExternalSignal | C::ConditionPredicate | C::Deadline | C::EpochAdvance => {
            false
        }
    }
}

/// Whether a `(condition_type, namespace)` pair names a substrate-RESERVED
/// checkpoint anchor — i.e. EITHER the kind is reserved
/// ([`condition_type_is_reserved`], the wildcard-free load-bearing classifier)
/// OR the namespace is in [`RESERVED_SUBSTRATE_NAMESPACES`] (trimmed, exact
/// match). The namespace is trimmed before compare to mirror
/// [`crate::validate::reject_reserved_write_namespace`], so a padded
/// `"  _audit_witness  "` cannot slip past.
#[must_use]
pub fn checkpoint_kind_is_reserved(
    condition_type: crate::models::ConditionType,
    namespace: &str,
) -> bool {
    condition_type_is_reserved(condition_type)
        || RESERVED_SUBSTRATE_NAMESPACES.contains(&namespace.trim())
}

/// PR-1 / L5 (#2708-sibling, CWE-284) — decide whether an inbound federated
/// checkpoint RESOLUTION may touch a checkpoint of the CLAIMED (wire) and
/// STORED (by-id) kind/namespace. Refuses when EITHER end names a
/// substrate-reserved anchor ([`checkpoint_kind_is_reserved`]).
///
/// This is the checkpoint-lane twin of the #2708 stored-vs-claimed discipline
/// applied to the memories lane by `inbound_write_namespace_authorized`: the
/// wire `condition_type`/`namespace` are attacker-chosen, and the
/// `apply_inbound_resolution` CAS keys on `(id, state)` only, so a peer could
/// otherwise present a benign wire kind (`approval` in `public/*`) to resolve a
/// STORED `_audit_witness` anchor by id — hence BOTH ends are checked.
///
/// Reused verbatim by the LOCAL creation path
/// (`crate::mcp::tools::checkpoint::handle_checkpoint_create`, `stored = None`)
/// so a reserved-kind PENDING anchor cannot be created by a caller in the first
/// place either.
///
/// Returns `true` when the resolution/creation is authorized, `false` to refuse
/// (fail CLOSED).
#[must_use]
pub fn inbound_checkpoint_kind_authorized(
    claimed_kind: crate::models::ConditionType,
    claimed_namespace: &str,
    stored: Option<(crate::models::ConditionType, &str)>,
) -> bool {
    if checkpoint_kind_is_reserved(claimed_kind, claimed_namespace) {
        return false;
    }
    if let Some((stored_kind, stored_namespace)) = stored {
        if checkpoint_kind_is_reserved(stored_kind, stored_namespace) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Federated namespace-meta ancestor gate (`federation::ns_meta_ancestor_gate`)
// ---------------------------------------------------------------------------

/// #4478 / #4495 — the shared #3758 + #4356 verdict for one inbound entry, in
/// EVERY binding state: a first bind (or severed repair) needs the governing
/// ancestor's owner, a rebind of a resolved standard needs its current owner
/// (#3758 parity). An actor that cannot be established is refused wherever an
/// owner is consulted, and admitted only where none is (an ungoverned first
/// bind, an unowned standard or ancestor).
///
/// # Errors
///
/// [`SetRefusal`] — the caller skips the entry (fail closed).
pub fn federated_bind_admission(
    actor: Option<&str>,
    namespace: &str,
    binding: &NamespaceStandardBinding,
    ancestor: &GoverningAncestor,
) -> Result<(), SetRefusal> {
    let Some(actor) = actor else {
        if let NamespaceStandardBinding::Resolved(Some(owner)) = binding
            && crate::ns_standard_ancestor::normalise_owner(Some(owner.clone())).is_some()
        {
            return Err(SetRefusal::NotOwner);
        }
        if needs_ancestor(binding) {
            return match ancestor {
                GoverningAncestor::Standard { owner: Some(_) } => Err(SetRefusal::NotOwner),
                GoverningAncestor::Severed => Err(SetRefusal::AncestorUnresolvable),
                GoverningAncestor::None | GoverningAncestor::Standard { owner: None } => Ok(()),
            };
        }
        return Ok(());
    };
    set_admission(actor, false, namespace, binding, ancestor)
}

/// #4495 — a federated bind must not DETACH its target from a governing
/// ancestor the actor does not own: the nearest governing ancestor after the
/// write (`after`, read in the same transaction) must be the one before
/// (`before`), unless there was none (or it was unowned) or the actor owns it.
/// (#2542 per-hop entitlement plus #3758 owner parity already make such a
/// detach unreachable in practice; this is the fail-closed post-condition.)
///
/// # Errors
///
/// [`SetRefusal`] — the write is rolled back and the entry skipped.
pub fn federated_reparent_admission(
    actor: Option<&str>,
    before: &GoverningAncestor,
    after: &GoverningAncestor,
) -> Result<(), SetRefusal> {
    match before {
        GoverningAncestor::None | GoverningAncestor::Standard { owner: None } => Ok(()),
        _ if after == before => Ok(()),
        GoverningAncestor::Standard { owner: Some(o) } if actor == Some(o.as_str()) => Ok(()),
        GoverningAncestor::Standard { .. } => Err(SetRefusal::NotOwner),
        GoverningAncestor::Severed => Err(SetRefusal::AncestorUnresolvable),
    }
}
