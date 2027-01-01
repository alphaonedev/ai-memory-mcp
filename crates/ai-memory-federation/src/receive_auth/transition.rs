// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Receive-side authorization for federated action transitions, checkpoint
//! resolutions, reserved substrate namespaces, policy freshness, and
//! secret-screen pre-attestation redaction.

use crate::identity::sign::{
    SignableCheckpointResolution, SignableCheckpointResolutionV2, SignableTransition,
};
use crate::identity::verify::{
    verify_checkpoint_resolution, verify_checkpoint_resolution_v2_or_v1, verify_transition,
};
use ed25519_dalek::VerifyingKey;

/// Verdict for an inbound federated action transition. Every `Reject*` variant
/// is a non-applied no-op the receive loop counts as `skipped` (with the reason
/// logged) — never a hard error that aborts the rest of the push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionAuthz {
    /// **Authenticated** - the signature verified against the actor's
    /// locally-enrolled key. The ONLY arm that may record a durable operation
    /// identity (#4024 F2, the #3164 `CheckpointResolutionAuthz` precedent).
    Accept,
    /// **Permissively accepted with NO verified signature** - `require_sig` is
    /// off (rollout hatch) and the op was unsigned or its actor has no enrolled
    /// key. Apply via the plain CAS; record NOTHING (an unauthenticated,
    /// sender-chosen nonce must never pre-empt the real actor's signed op).
    AcceptUnverified,
    /// Unsigned op while signatures are required (fail-closed default).
    RejectUnsigned,
    /// Signed, but the attested actor has no enrolled public key locally.
    RejectNotEnrolled,
    /// Signature present but does not verify against the actor's enrolled key
    /// (forged, wrong key, or tampered surface). Rejected unconditionally.
    RejectForged,
    /// A local lease on the action is held by a different agent than the
    /// attested actor — a theft/conflict attempt.
    RejectLeaseConflict,
}

/// Decide whether an inbound action transition may be applied.
///
/// Pure (no I/O): the caller fetches the local action's namespace (to build
/// `signable`), the actor's enrolled key (`lookup_peer_public_key(claimed_by)`),
/// and any local lease holder, then this function renders the verdict. Order:
///
/// 1. **Lease-holder auth (best-effort, local).** If a local lease record
///    exists for the action and its holder is not the attested actor, reject —
///    regardless of signature. Cross-mesh lease auth (when the receiver holds
///    no lease record) rests on the signature below; full federated-lease auth
///    is tracked separately.
/// 2. **Unsigned →** fail-closed (`RejectUnsigned`) under `require_sig`, else
///    `Accept` (operator opt-out for rollout).
/// 3. **Signed →** the actor MUST have an enrolled key and the signature MUST
///    verify against *that* key (binds `from_agent → enrolled key`; verifying
///    against the wire `signer_pubkey` would let a sender forge identity). A
///    present-but-invalid signature is `RejectForged` **unconditionally** (even
///    under permissive `require_sig == false`).
fn map_remote_transition_outcome(
    out: ai_memory_core::trust_kernel::federation_authz::RemoteTransitionOutcome,
) -> TransitionAuthz {
    use ai_memory_core::trust_kernel::federation_authz::RemoteTransitionOutcome;
    match out {
        RemoteTransitionOutcome::Accept => TransitionAuthz::Accept,
        RemoteTransitionOutcome::AcceptUnverified => TransitionAuthz::AcceptUnverified,
        RemoteTransitionOutcome::RejectLeaseConflict => TransitionAuthz::RejectLeaseConflict,
        RemoteTransitionOutcome::RejectUnsigned => TransitionAuthz::RejectUnsigned,
        RemoteTransitionOutcome::RejectNotEnrolled => TransitionAuthz::RejectNotEnrolled,
        RemoteTransitionOutcome::RejectForged => TransitionAuthz::RejectForged,
    }
}

#[must_use]
pub fn authorize_remote_transition(
    signable: &SignableTransition<'_>,
    signature: &[u8],
    enrolled_key: Option<&VerifyingKey>,
    local_lease_holder: Option<&str>,
    require_sig: bool,
) -> TransitionAuthz {
    let lease_conflict = matches!(
        (local_lease_holder, signable.claimed_by),
        (Some(holder), Some(actor)) if holder != actor
    );
    let sig_valid = !lease_conflict
        && !signature.is_empty()
        && enrolled_key.is_some_and(|key| verify_transition(signable, signature, key.as_bytes()));
    map_remote_transition_outcome(
        ai_memory_core::trust_kernel::federation_authz::evaluate_remote_transition_authz(
            lease_conflict,
            !signature.is_empty(),
            enrolled_key.is_some(),
            sig_valid,
            require_sig,
        ),
    )
}

/// NHI-P0-3 (#10830) — history-aware twin of [`authorize_remote_transition`]
/// accepting all candidate verifying keys covering `signable.created_at`.
#[must_use]
pub fn authorize_remote_transition_any(
    signable: &SignableTransition<'_>,
    signature: &[u8],
    enrolled_keys: &[VerifyingKey],
    local_lease_holder: Option<&str>,
    require_sig: bool,
) -> TransitionAuthz {
    let lease_conflict = matches!(
        (local_lease_holder, signable.claimed_by),
        (Some(holder), Some(actor)) if holder != actor
    );
    let sig_valid = !lease_conflict
        && !signature.is_empty()
        && enrolled_keys
            .iter()
            .any(|key| verify_transition(signable, signature, key.as_bytes()));
    map_remote_transition_outcome(
        ai_memory_core::trust_kernel::federation_authz::evaluate_remote_transition_authz(
            lease_conflict,
            !signature.is_empty(),
            !enrolled_keys.is_empty(),
            sig_valid,
            require_sig,
        ),
    )
}

/// FED-RQ-01 (#1936) — verdict for an inbound federated checkpoint RESOLUTION.
/// A resolved commit-checkpoint is an **authority-granting** write (the
/// separation-of-duties attestation: who resolved this coordination gate, to
/// what verdict, when — later consumed as the freeze anchor by the epoch-apply
/// verify-only consumer #1878), so it is fail-closed exactly like the
/// action-transition sibling ([`TransitionAuthz`]). Every `Reject*` variant is a
/// per-item no-op the receive loop counts as `skipped` (reason logged) — never
/// a hard error that drops the rest of the push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointResolutionAuthz {
    /// **Authenticated** — the resolution's Ed25519 signature verified against
    /// the resolver's locally-ENROLLED key, which is carried here.
    ///
    /// v1.0.0 #3164 (ERRORS-09, make illegal states unrepresentable): the key
    /// is a payload of the variant rather than something the caller re-derives
    /// from a separate `Option<&VerifyingKey>`. Before this, `Accept` was also
    /// returned by the two PERMISSIVE branches below with `enrolled_key ==
    /// None`, so "Accept implies an enrolled key" was true only for callers
    /// that hardcoded `require_sig = true` — and one such caller
    /// (`mcp::tools::checkpoint`) turned that assumption into an
    /// `.expect(…)`. Wiring the runtime flag into that call site would have
    /// made a REMOTE peer able to panic an MCP tool. Splitting the variant
    /// makes the unsound pairing impossible to construct.
    Accept(VerifyingKey),
    /// **Permissively accepted with NO verified signature** — `require_sig`
    /// is off (an operator opt-in for a heterogeneous-rollout window) and the
    /// resolution was either unsigned or attributed to a resolver with no
    /// locally-enrolled key. The resolution is applied, but NOTHING about the
    /// resolver's identity has been authenticated, so a caller that needs a
    /// verified attestation (rather than merely "may apply") MUST treat this
    /// as a non-attested outcome.
    AcceptUnverified,
    /// Unsigned resolution while signatures are required (fail-closed default).
    RejectUnsigned,
    /// Signed, but the attested resolver has no enrolled public key locally.
    RejectNotEnrolled,
    /// Signature present but does not verify against the resolver's enrolled
    /// key (forged, wrong key, or tampered resolution). Rejected unconditionally.
    RejectForged,
}

/// FED-RQ-01 (#1936) — decide whether an inbound federated checkpoint
/// resolution may be applied. Mirrors [`authorize_remote_transition`] exactly:
/// the outer `/sync/push` envelope authenticates the peer NODE, not the RESOLVER
/// the resolution is attributed to, so the resolution's own Ed25519 attestation
/// must be verified against the resolver's locally-**enrolled** key — NOT the
/// wire `resolver_pubkey` (verifying against the wire key would let a relayer
/// forge resolver identity, the #1718/#87 authority-lane discipline).
///
/// Pure (no I/O): the caller re-derives `signable` from the inbound checkpoint
/// ([`crate::checkpoints::resolution_signable`]) and looks up the resolver's
/// enrolled key (`lookup_peer_public_key(resolved_by)`), then this renders the
/// verdict:
///
/// 1. **Unsigned →** fail-closed ([`CheckpointResolutionAuthz::RejectUnsigned`])
///    under `require_sig`, else [`CheckpointResolutionAuthz::AcceptUnverified`]
///    (operator opt-out for a heterogeneous-rollout window — applied, but NOT
///    authenticated).
/// 2. **Signed →** the resolver MUST have an enrolled key and the signature MUST
///    verify against *that* key. Only that path yields
///    [`CheckpointResolutionAuthz::Accept`], which carries the verifying key.
///    A present-but-invalid signature is
///    [`CheckpointResolutionAuthz::RejectForged`] **unconditionally** (even under
///    permissive `require_sig == false`).
#[must_use]
pub fn authorize_remote_checkpoint_resolution(
    signable: &SignableCheckpointResolution<'_>,
    signature: &[u8],
    enrolled_key: Option<&VerifyingKey>,
    require_sig: bool,
) -> CheckpointResolutionAuthz {
    if signature.is_empty() {
        return if require_sig {
            CheckpointResolutionAuthz::RejectUnsigned
        } else {
            CheckpointResolutionAuthz::AcceptUnverified
        };
    }
    let Some(key) = enrolled_key else {
        return if require_sig {
            CheckpointResolutionAuthz::RejectNotEnrolled
        } else {
            CheckpointResolutionAuthz::AcceptUnverified
        };
    };
    if verify_checkpoint_resolution(signable, signature, key.as_bytes()) {
        // #3164 — the verifying key travels WITH the verdict, so no call site
        // can pair an `Accept` with a missing key.
        CheckpointResolutionAuthz::Accept(*key)
    } else {
        CheckpointResolutionAuthz::RejectForged
    }
}

/// NHI-P0-3 (#10830) — history-aware twin of
/// [`authorize_remote_checkpoint_resolution`] accepting all candidate
/// verifying keys covering `signable.resolved_at` and returning the exact key
/// that verified.
#[must_use]
pub fn authorize_remote_checkpoint_resolution_any(
    signable: &SignableCheckpointResolution<'_>,
    signature: &[u8],
    enrolled_keys: &[VerifyingKey],
    require_sig: bool,
) -> CheckpointResolutionAuthz {
    if signature.is_empty() {
        return if require_sig {
            CheckpointResolutionAuthz::RejectUnsigned
        } else {
            CheckpointResolutionAuthz::AcceptUnverified
        };
    }
    if enrolled_keys.is_empty() {
        return if require_sig {
            CheckpointResolutionAuthz::RejectNotEnrolled
        } else {
            CheckpointResolutionAuthz::AcceptUnverified
        };
    }
    if let Some(matched) = enrolled_keys
        .iter()
        .find(|key| verify_checkpoint_resolution(signable, signature, key.as_bytes()))
    {
        CheckpointResolutionAuthz::Accept(*matched)
    } else {
        CheckpointResolutionAuthz::RejectForged
    }
}

/// `#10830` (`S3-P2-2`) — v2-aware twin of
/// [`authorize_remote_checkpoint_resolution_any`] accepting v2 signatures
/// (binding `condition_sha256` & `resolution_note`) with legacy v1 fallback.
#[must_use]
pub fn authorize_remote_checkpoint_resolution_v2_any(
    signable: &SignableCheckpointResolutionV2<'_>,
    signature: &[u8],
    enrolled_keys: &[VerifyingKey],
    require_sig: bool,
) -> CheckpointResolutionAuthz {
    if signature.is_empty() {
        return if require_sig {
            CheckpointResolutionAuthz::RejectUnsigned
        } else {
            CheckpointResolutionAuthz::AcceptUnverified
        };
    }
    if enrolled_keys.is_empty() {
        return if require_sig {
            CheckpointResolutionAuthz::RejectNotEnrolled
        } else {
            CheckpointResolutionAuthz::AcceptUnverified
        };
    }
    if let Some(matched) = enrolled_keys
        .iter()
        .find(|key| verify_checkpoint_resolution_v2_or_v1(signable, signature, key.as_bytes()))
    {
        CheckpointResolutionAuthz::Accept(*matched)
    } else {
        CheckpointResolutionAuthz::RejectForged
    }
}

/// PR-1 / L5 (#2708-sibling, CWE-284) — the substrate-RESERVED checkpoint
/// `condition_type` set: the LOCAL-ONLY audit / identity trust anchors the
/// substrate itself EMITS and immediately resolves out-of-band (audit-head
/// witness, governance verdict/enforcement, peer-head entanglement, re-anchor
/// ceremony) and that `verify_audit_trail` / the identity layer reads as a K1
/// pin. None is a caller/peer coordination gate and none has a federation
/// transport — so a wire-reachable `/sync/push` that lands one of these into a
/// substrate anchor location would let a REMOTE attacker (no host access) STEER
/// the witness verdict: audit-signal poisoning.
///
/// **Deliberately EXCLUDED — `ConditionType::EpochAdvance`.** Unlike the anchors
/// above, the epoch-advance freeze anchor is DESIGNED to federate: it rides the
/// FED-RQ-01 checkpoint-resolution transport (#1936/#125, ROADMAP §25.2; the
/// `SyncPushWriteLane::Checkpoints` `ClaimedNamespace` freeze-anchor lane,
/// #2650), it lives in `_epoch` (not a reserved namespace), and its authenticity
/// is already gated by the per-resolution signature gate
/// [`authorize_remote_checkpoint_resolution`] (`AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`
/// default-on) against the resolver's ENROLLED key. Refusing it here would break
/// legitimate epoch federation (pinned by `tests/federation_1936_checkpoint_fed.rs`).
///
/// The caller-creatable coordination kinds (`approval`, `external_signal`,
/// `condition_predicate`, `deadline`) are likewise ABSENT and federate as before.
///
/// **DERIVED listing, NOT the load-bearing check.** The authoritative
/// classifier is the wildcard-free [`condition_type_is_reserved`] match; this
/// array exists only for docs + tests, and a test pins it equal to the match
/// over EVERY `ConditionType` variant so the two cannot drift.
pub const RESERVED_SUBSTRATE_CONDITION_TYPES: &[crate::models::ConditionType] = &[
    crate::models::ConditionType::AuditHeadWitness,
    crate::models::ConditionType::GovernanceVerdict,
    crate::models::ConditionType::GovernanceEnforcement,
    crate::models::ConditionType::PeerHeadEntanglement,
    crate::models::ConditionType::ReAnchor,
];

pub use crate::store::sal_reflect::fed_helpers::{
    RESERVED_SUBSTRATE_NAMESPACES, checkpoint_kind_is_reserved, condition_type_is_reserved,
    inbound_checkpoint_kind_authorized,
};

/// FED-RQ-03 (#1947) — closed-set error tag rendered in the receive-path
/// refusal envelope (and asserted by the invariant tests) so the string is
/// single-sourced (pm-v3.1 hardcoded-literal discipline).
pub const STALE_POLICY_ERROR_TAG: &str = "stale_policy_version";

/// FED-RQ-03 (#1947) — verdict for the cross-node governance policy_version
/// staleness gate. A typed verdict (rust-microsoft **M-STRONG-TYPES-GUARD**)
/// so the HTTP layer maps exactly one refusal shape and the decision is
/// unit-testable without any I/O — the same pure-decision discipline as
/// [`TransitionAuthz`] / [`CheckpointResolutionAuthz`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFreshnessVerdict {
    /// Accept — the push is not detectably stale: the sender is at or ahead of
    /// the local committed policy, did NOT advertise a policy epoch (fail-open,
    /// undeterminable), or the gate is opted out.
    Accept,
    /// Refuse — the sender advertised a governance policy_version STRICTLY
    /// behind the local committed policy (DETECTED-stale, fail-closed).
    RefuseStale {
        /// The sender's advertised committed policy sequence.
        sender_seq: i64,
        /// The receiver's local committed policy sequence.
        local_seq: i64,
    },
}

/// FED-RQ-03 (#1947) — pure decision for the cross-node policy_version
/// staleness gate. Reuses the `SignableEpochManifest` comparison surface —
/// the monotonic append-only `PolicyVersion.seq` that `epoch-apply` binds
/// against ([`crate::governance::policy_version::current_policy_version`]) —
/// differing only in comparison operator: `epoch-apply` requires `==` (a
/// manifest must bind the CURRENT policy), while a cross-node peer at an EQUAL
/// or HIGHER seq is legitimately not stale, so staleness is `<` (strictly
/// behind), never `!=`.
///
/// Rollout-safety ordering (both branches deliberately accept BEFORE the
/// staleness compare):
/// 1. `sender_policy_seq == None` → **fail-OPEN** (`Accept`). Staleness cannot
///    be determined for a peer that does not advertise; never hard-refuse it.
/// 2. `!require_policy_current` → **opt-out** (`Accept`), the heterogeneous-
///    policy rollout escape hatch.
/// 3. `sender_seq < local_seq` → **RefuseStale** (the sole refusal).
#[must_use]
pub fn evaluate_inbound_policy_freshness(
    sender_policy_seq: Option<i64>,
    local_seq: i64,
    require_policy_current: bool,
) -> PolicyFreshnessVerdict {
    // (1) Absent / undeterminable → fail-OPEN. Reserve refusal for a DETECTED
    // value so a non-advertising peer is never hard-refused (rollout safety).
    let Some(sender_seq) = sender_policy_seq else {
        return PolicyFreshnessVerdict::Accept;
    };
    // (2) Operator opt-out for a deliberate heterogeneous-policy rollout.
    if !require_policy_current {
        return PolicyFreshnessVerdict::Accept;
    }
    // (3) The sole refusal: the sender is governed by a policy STRICTLY behind
    // the receiver's committed policy.
    if sender_seq < local_seq {
        PolicyFreshnessVerdict::RefuseStale {
            sender_seq,
            local_seq,
        }
    } else {
        PolicyFreshnessVerdict::Accept
    }
}

#[cfg(test)]
pub(super) use ai_memory_security::secret_screen::apply_screened_inbound;
/// #2340 (FBL-32) — redact an inbound relayed memory to its TO-BE-PERSISTED
/// form BEFORE the per-write content attestation stamps `attest_level`.
///
/// The storage funnels redact under the forced `refuse`→`redact`
/// federation-receive posture (env row #95), so pre-fix the receive path
/// verified + stamped `agent_attested` over the RAW inbound bytes and then
/// persisted DIFFERENT (redacted) bytes — a row whose `write_signature` no
/// longer covers its own stored content, violating the
/// [`crate::identity::attest`] signed-bytes == persisted-bytes contract and
/// env row #94 ("recomputing sha256(content) over the PERSISTED content
/// bytes"). This mirrors the authoring-side redact-before-sign discipline
/// (#1801): attestation is evaluated over exactly the bytes the funnel will
/// store, making the funnel's own later redaction an idempotent no-op.
///
/// Dispositions:
/// - **Same-mode traffic** (the author redacted before signing, or the
///   content carries no credential material): the screen is a no-op or
///   idempotent, the signature still covers the persisted bytes, and
///   `agent_attested` is preserved — byte-identical behavior.
/// - **Cross-mode traffic** (an `off`-mode origin signed + shipped RAW
///   secret-bearing bytes): the SIGNED surface (content and/or title)
///   mutates, so the presented `metadata.write_signature` can no longer
///   cover any bytes this node will persist. The stale signature is DROPPED
///   (with a WARN) so the attestation step lands the row honestly at
///   `claimed` — or refuses an honored third-party relay under the strict
///   flip — instead of stamping a cryptographically false `agent_attested`.
///
/// Returns `true` when the screen mutated the SIGNED surface (any presented
/// raw-bytes `write_signature` was dropped alongside).
///
/// #8855 round 2 (ruling (e)): a row whose redacted copy still screens as a
/// hit is left unchanged here, so the insert funnel refuses it with the
/// exact reason instead of storing the placeholder copy.
pub use ai_memory_security::secret_screen::redact_inbound_before_attestation;
