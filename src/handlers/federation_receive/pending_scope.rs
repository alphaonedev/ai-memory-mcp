// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::db;
use crate::federation::peer_attestation::PeerAttestationConfig;

use crate::handlers::AppState;

use super::wire_types::ATTESTATION_TRACE_TARGET;

/// #1920 (CWE-862) — authorship gate for an inbound federated PENDING
/// action, mirroring [`resolve_inbound_attribution`] (memories) and
/// [`signal_author_authorized`] (signals). A pending action is an
/// authority-granting request: it is later approved + executed as a
/// `store` / `delete` / `promote` / `reflect` side effect, so a hostile
/// peer must NOT be able to inject one attributed to an arbitrary
/// `requested_by` (or smuggle a forged `payload.metadata.agent_id`). The
/// `pendings[]` loop runs BEFORE `pending_decisions[]`, so an ungated
/// upsert + a forged approval in the SAME request is the exploit.
///
/// Returns `true` when the peer may relay this pending row:
/// - Zero-config (no allowlist): faith-based — accept (byte-identical to
///   the pre-fix posture the other lanes preserve for an unenrolled mesh).
/// - Enrolled posture: accept only when every claimed author (the
///   `requested_by` and, when present, the store payload's
///   `metadata.agent_id`) either self-relays (`== sender_agent_id`) or is
///   in the peer's [`peer_attestation::PeerScope::allowed_sender_agent_ids`].
#[must_use]
pub(in crate::handlers) fn pending_author_authorized(
    pa: &crate::models::PendingAction,
    sender_agent_id: &str,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
) -> bool {
    if !attest_cfg.has_allowlist() {
        return true;
    }
    let payload_agent = pa
        .payload
        .get("metadata")
        .and_then(|m| m.get(crate::META_KEY_AGENT_ID))
        .and_then(serde_json::Value::as_str);
    let scope = peer_id.and_then(|p| attest_cfg.scope_for(p));
    let authorized = |claimed: &str| -> bool {
        claimed == sender_agent_id
            || scope.is_some_and(|s| s.allowed_sender_agent_ids.iter().any(|a| a == claimed))
    };
    authorized(&pa.requested_by) && payload_agent.is_none_or(authorized)
}

/// #2478 — payload key naming the namespace a `store` / `reflect` pending
/// action writes into.
///
/// Mirrors the key [`crate::storage::execute_pending_action`] and its
/// `execute_reflect_from_payload` helper read out of `pa.payload`. The two MUST
/// stay in lockstep: this resolver is only a correct security gate for as long
/// as it names the same key the executor obeys.
const PENDING_PAYLOAD_NAMESPACE_KEY: &str = "namespace";

/// #3629 — payload key naming the SOURCE row of a #3202 vertical-promote
/// `store` pending when the row's own `memory_id` is absent. Mirrors the
/// `pa.memory_id.or(payload.id)` fallback in
/// [`crate::storage::execute_pending_action`]'s `store` arm; same lockstep
/// contract as [`PENDING_PAYLOAD_NAMESPACE_KEY`].
const PENDING_PAYLOAD_ID_KEY: &str = "id";

/// The namespaces an approved `pending_actions` row would actually TOUCH when
/// [`crate::storage::execute_pending_action`] replays it (#2478).
///
/// `claimed` are namespaces the execution DECLARES or WRITES INTO; `by_id` are
/// ids of EXISTING local rows it destroys, mutates, or derives from, whose
/// STORED namespace the wire never names and must therefore be resolved.
pub(in crate::handlers) struct PendingEffect<'a> {
    claimed: Vec<&'a str>,
    by_id: Vec<&'a str>,
    /// The `delete` arm — selects the DESTRUCTIVE Layer-2 refusal prose.
    destructive: bool,
}

/// Read a string field out of a pending action's payload.
fn pending_payload_str<'a>(pa: &'a crate::models::PendingAction, key: &str) -> Option<&'a str> {
    pa.payload.get(key).and_then(serde_json::Value::as_str)
}

/// Parse an `action_type` string into the closed [`crate::models::GovernedAction`]
/// vocabulary, keyed off that enum's own `as_str` SSOT so no literal is
/// re-declared here. `None` for anything else — the caller treats that as a
/// refusal (default-deny).
fn governed_action_of(action_type: &str) -> Option<crate::models::GovernedAction> {
    use crate::models::GovernedAction as G;
    [G::Store, G::Delete, G::Promote, G::Reflect]
        .into_iter()
        .find(|candidate| candidate.as_str() == action_type)
}

/// #2478 (CWE-284) — resolve every namespace the execution of `pa` would reach.
///
/// # Why `pa.namespace` alone would be theatre
///
/// [`crate::storage::execute_pending_action`] **never reads `pa.namespace`**.
/// Its `store` arm deserialises `pa.payload` into a `Memory` and inserts
/// `mem.namespace` — or, when `payload.mode == "vertical"` (#3202), clones the
/// row named by `memory_id` / `payload.id` into `payload.to_namespace` exactly
/// like the promote arm (#3629); its `promote` arm clones the target into
/// `payload.to_namespace`; its `reflect` arm writes into `payload.namespace`
/// (falling back to `pa.namespace`) and mints a signed `reflects_on` edge onto
/// every `payload.source_ids[i]`; only its `delete` arm touches
/// `pa.memory_id`. A gate on the row's own declared namespace would let a peer
/// scoped to `public/**` send `namespace: "public/ok"` with
/// `payload.namespace: "secure/ops"` and land the arbitrary-namespace write
/// exactly as before — while a regression test asserting "the pendings lane is
/// namespace-confined" went green over it. This resolver returns the UNION of
/// everything the executor can reach and the caller requires ALL of it to be in
/// scope.
///
/// # Default-deny on an unknown arm
///
/// The `action_type` is parsed into [`crate::models::GovernedAction`] and
/// matched EXHAUSTIVELY, so adding a variant to that enum is a compile error
/// here rather than an arm that silently slips past the gate; an unparseable
/// `action_type` yields `None`, which the caller refuses. Nothing legitimate is
/// lost — the executor's own fall-through arm errors on it anyway.
pub(in crate::handlers) fn pending_action_effect(
    pa: &crate::models::PendingAction,
) -> Option<PendingEffect<'_>> {
    use crate::models::GovernedAction as G;

    let action = governed_action_of(&pa.action_type)?;

    // The row's own declared namespace is where `upsert_pending_action` files
    // it AND the `reflect` arm's namespace fallback, so it is always in the
    // set. An EMPTY value is left in DELIBERATELY: it matches no glob, so a
    // scoped peer is refused rather than waved through, and no legitimate
    // sender produces one (`queue_pending_action` requires a namespace).
    let mut claimed: Vec<&str> = vec![pa.namespace.as_str()];
    let mut by_id: Vec<&str> = Vec::new();
    let mut destructive = false;

    match action {
        G::Store => {
            claimed.extend(pending_payload_str(pa, PENDING_PAYLOAD_NAMESPACE_KEY));
            // #3629 (CWE-284) — #3202 overloaded `store` with the vertical-promote
            // payload `{id, to_namespace, mode: "vertical"}`, which the executor
            // routes onto `promote_to_namespace(<memory_id | payload.id>,
            // to_namespace)` — a CLONE of an existing row into an ancestor
            // namespace, exactly the `promote` arm below. Model it the same
            // way: the source row is reached BY ID (its stored namespace is
            // never on the wire) and the destination is a WRITE. Both ids the
            // executor may fall back through are listed, so the gate can only
            // refuse more than the executor touches, never less.
            if pending_payload_str(pa, crate::models::field_names::MODE)
                == Some(crate::models::field_names::MODE_VERTICAL)
            {
                by_id.extend(pa.memory_id.as_deref());
                by_id.extend(pending_payload_str(pa, PENDING_PAYLOAD_ID_KEY));
                claimed.extend(pending_payload_str(
                    pa,
                    crate::models::field_names::TO_NAMESPACE,
                ));
            }
        }
        G::Delete => {
            destructive = true;
            by_id.extend(pa.memory_id.as_deref());
        }
        G::Promote => {
            // BOTH branches reach an existing row by id: with `to_namespace`
            // present `promote_to_namespace` CLONES it into that namespace (so
            // the destination is a write and must be in scope too); without it
            // the arm is a tier-bump + expiry-clear on that same row.
            by_id.extend(pa.memory_id.as_deref());
            claimed.extend(pending_payload_str(
                pa,
                crate::models::field_names::TO_NAMESPACE,
            ));
        }
        G::Reflect => {
            claimed.extend(pending_payload_str(pa, PENDING_PAYLOAD_NAMESPACE_KEY));
            // `reflect` READS every source row and writes a signed
            // `reflects_on` edge onto it, so each source's stored namespace is
            // touched even though the wire never names it.
            by_id.extend(
                pa.payload
                    .get(crate::models::field_names::SOURCE_IDS)
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str),
            );
        }
    }

    Some(PendingEffect {
        claimed,
        by_id,
        destructive,
    })
}

/// #2478 (CWE-284) — namespace confinement for the `/sync/push` governance
/// lanes (`pendings[]` + `pending_decisions[]`), routed through the SAME shared
/// Layer-1/Layer-2 verdict the `memories[]` / `deletions[]` / `archives[]` /
/// `restores[]` lanes use, so this lane's disposition of all four peer shapes
/// is byte-identical to theirs and the empty-scope case honours
/// `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` instead of hard-coding a verdict.
///
/// Callers must use `inbound_namespace_gate_enabled` (allowlist OR required scope)
/// exactly as the sibling lanes do. With no allowlist, the shared helpers
/// refuse default-required scope; the explicit Standard opt-out skips the
/// gate. Probe elision remains separate from authorization (#3582).
///
/// `stored_pending_namespace` is the namespace of the pending row ALREADY at
/// `pa.id`, or `None` when there provably is none. It is load-bearing, not
/// belt-and-braces: `upsert_pending_action` is `ON CONFLICT(id) DO UPDATE` over
/// every column including `namespace`, so a claimed-only gate would let a
/// `public/**` peer RELOCATE and overwrite a `secure/ops` governance row by
/// pushing its id under an in-scope namespace — the same merge-clobber vector
/// Layer 1's stored-namespace check closes for `memories[]` (#2447).
///
/// # Probe stability
///
/// The receive handler holds the sqlite mutex across the whole request, and no
/// primitive re-namespaces a row in place (`update` takes no namespace;
/// `promote_to_namespace` CLONES), so the by-id probe answers here are stable
/// through to the execute. A future in-place re-namespace primitive would void
/// that and must revisit this gate.
///
/// Returns `true` when the entry may proceed; `false` with an
/// operator-actionable WARN already emitted, in which case the caller must
/// `skipped += 1; continue`.
#[must_use]
pub(in crate::handlers) fn pending_namespaces_authorized(
    conn: &rusqlite::Connection,
    base_lane: &str,
    pa: &crate::models::PendingAction,
    stored_pending_namespace: Option<&str>,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_namespace_scope: bool,
) -> bool {
    // #3075 — the SQLITE reader half. The DECISION lives once in
    // [`pending_namespaces_authorized_resolved`]; this wrapper only supplies
    // the by-id namespace probes, through the same unscoped scalar accessor the
    // inline receive loops use. The elision below is why the probe list is
    // built here rather than inside the verdict: when Layer 1 is unarmed no
    // stored namespace can change the outcome, so a zero-config deployment must
    // pay ZERO extra reads.
    let probes: Vec<(&str, ProbedNamespace)> =
        if pending_scope_needs_by_id_probe(peer_id, attest_cfg) {
            pending_scope_by_id_targets(pa)
                .into_iter()
                .map(|memory_id| {
                    let probed = match db::namespace_by_id(conn, memory_id) {
                        Ok(Some(namespace)) => ProbedNamespace::Resolved(namespace),
                        Ok(None) => ProbedNamespace::Absent,
                        Err(e) => {
                            tracing::warn!(
                                target: ATTESTATION_TRACE_TARGET,
                                pending_id = %pa.id,
                                memory_id = %memory_id,
                                error = %e,
                                "sync_push: pending by-id namespace probe failed (#2478 \
                                 fail-closed)"
                            );
                            ProbedNamespace::Unresolvable
                        }
                    };
                    (memory_id, probed)
                })
                .collect()
        } else {
            Vec::new()
        };
    pending_namespaces_authorized_resolved(
        base_lane,
        pa,
        stored_pending_namespace,
        &probes,
        attest_cfg,
        peer_id,
        require_push_namespace_scope,
    )
}

/// The `pending_actions.status` value of an UNDECIDED governance row.
///
/// #3075 — one SSOT for the #2529 refusals, which the sqlite receive loop and
/// the postgres funnel both make: a wire row claiming a TERMINAL status is
/// refused, and a locally-DECIDED row is never clobbered by a replay. Two
/// spellings of "pending" that could drift is exactly how one backend would
/// start accepting an injection the other refuses.
pub(in crate::handlers) const PENDING_STATUS_PENDING: &str = "pending";

/// #4024 — how a receive funnel counts one AUTHORIZED federated transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::handlers) enum TransitionTally {
    /// The CAS applied (and, for a signed op, its identity was recorded).
    Applied,
    /// Nothing to do on this node: the action does not exist here.
    Noop,
    /// NOT applied and NOT acknowledged — `skipped > 0` is the sender's
    /// non-ack trigger (`federation::sync::success_report_non_ack_reason`), so
    /// the op is parked for retry rather than dropped.
    Skipped,
}

/// #4024 — the ONE disposition of a remote transition's CAS outcome, shared
/// by the sqlite (`sync_push`) and postgres (`sync_push_via_store`) funnels so
/// the two cannot drift on what the sender is told.
///
/// - `Applied` → applied.
/// - `AlreadyApplied` → noop (#4204): the op's identity is already recorded,
///   so a re-delivery (a lost ack, a relay via another peer) is an idempotent
///   SUCCESS. It is acknowledged and re-applies nothing, because the durable
///   identity probe runs before the CAS (#1805 never-re-apply holds). It must
///   NOT be `skipped`: `skipped > 0` is the sender's #2341 non-ack, which would
///   retry an applied op to DLQ quarantine and record NotApplied for a
///   successful op.
/// - `StateMismatch` → skipped, NOT a `noop`. A mismatch only proves the
///   action is not in the op's `from` state — e.g. the op arrived ahead of its
///   causal predecessor — not that the op happened. Pre-#4024 it was acked as
///   a successful `noop` and the op was silently lost.
/// - `Illegal` → skipped: an edge the state machine forbids is refused, never
///   acknowledged as if it had been handled.
/// - `NotFound` → noop, the same disposition as the pre-CAS `actions::get`
///   miss (the action is not on this node).
/// - `IdentityConflict` → skipped with a distinct WARN (F1): the nonce is
///   already recorded for a DIFFERENT signed op, so this op was not applied and
///   must never be acknowledged as a `noop`.
/// - `Err` → skipped: a substrate failure rolled the whole transaction back
///   (state AND identity), so the retry applies.
pub(in crate::handlers) fn tally_remote_transition<E: std::fmt::Display>(
    op: &crate::federation::sync::ActionTransitionOp,
    outcome: Result<crate::actions::RemoteCasOutcome, E>,
    funnel: &str,
) -> TransitionTally {
    use crate::actions::{CasOutcome, RemoteCasOutcome};
    match outcome {
        Ok(RemoteCasOutcome::Fresh(CasOutcome::Applied(_))) => TransitionTally::Applied,
        Ok(RemoteCasOutcome::AlreadyApplied) => {
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                action_id = %op.action_id,
                "{funnel}: re-delivery of an already-applied action transition \
                 acknowledged as a noop; nothing re-applied (#1805, #4204)"
            );
            TransitionTally::Noop
        }
        Ok(RemoteCasOutcome::IdentityConflict) => {
            // F1 (#4024 security review): the nonce is already recorded for a
            // DIFFERENT op (the SAME signer reusing its own nonce for
            // different content). Never a noop: that would acknowledge an op
            // that was not applied. Skipped = the sender's visible non-ack.
            tracing::warn!(
                target: crate::federation::SIGNING_TRACE_TARGET,
                action_id = %op.action_id,
                "{funnel}: action-transition identity collision - (action_id, nonce) is \
                 already recorded for a DIFFERENT signed op (digest mismatch); not applied, \
                 not acknowledged as a noop (#4024)"
            );
            TransitionTally::Skipped
        }
        Ok(RemoteCasOutcome::Fresh(CasOutcome::StateMismatch { current })) => {
            tracing::info!(
                action_id = %op.action_id,
                expected = op.from_state.as_str(),
                current = current.as_str(),
                "{funnel}: action transition not applied (state mismatch); not acknowledged \
                 so the sender retries (#4024)"
            );
            TransitionTally::Skipped
        }
        Ok(RemoteCasOutcome::Fresh(CasOutcome::Illegal { from, to })) => {
            tracing::warn!(
                action_id = %op.action_id,
                "{funnel}: illegal action transition {} -> {} refused",
                from.as_str(),
                to.as_str()
            );
            TransitionTally::Skipped
        }
        Ok(RemoteCasOutcome::Fresh(CasOutcome::NotFound)) => TransitionTally::Noop,
        Err(e) => {
            tracing::warn!(
                "{funnel}: action transition {} cas failed: {e}",
                op.action_id
            );
            TransitionTally::Skipped
        }
    }
}

/// #4024 F1/F2/F3 - build the durable operation identity of a federated
/// transition on the VERIFIED arm only (`TransitionAuthz::Accept`: the
/// signature verified against the actor's enrolled key). `None` (the caller
/// counts the op `skipped`) when the nonce is not exactly
/// [`crate::actions::OP_NONCE_LEN`] bytes, or the canonical bytes cannot be
/// encoded - a refusal before any write. Shared by both receive funnels.
pub(in crate::handlers) fn verified_op_identity<'a>(
    op: &'a crate::federation::sync::ActionTransitionOp,
    signable: &crate::identity::sign::SignableTransition<'_>,
    funnel: &str,
) -> Option<(crate::actions::OpNonce<'a>, crate::actions::OpDigest)> {
    let Some(nonce) = crate::actions::OpNonce::new(&op.nonce) else {
        tracing::warn!(
            action_id = %op.action_id,
            nonce_len = op.nonce.len(),
            "{funnel}: action transition refused - nonce is not exactly {} bytes (#4024)",
            crate::actions::OP_NONCE_LEN
        );
        return None;
    };
    match crate::actions::OpDigest::of(signable) {
        Ok(digest) => Some((nonce, digest)),
        Err(e) => {
            tracing::warn!(
                action_id = %op.action_id,
                "{funnel}: action transition refused - cannot encode its signed bytes: {e}"
            );
            None
        }
    }
}

/// #3075 — one by-id namespace probe's resolution, as fed to
/// [`pending_namespaces_authorized_resolved`].
///
/// Three states, not two, and the distinction is load-bearing: `Absent` is
/// "provably no local row" (nothing in any namespace to protect, so the gate
/// has no subject and must not manufacture a refusal), while `Unresolvable` is
/// a read fault the verdict MUST fail closed on. Collapsing them is the
/// #2497 defect shape.
pub(in crate::handlers) enum ProbedNamespace {
    /// Provably no local row with this id.
    Absent,
    /// The row's stored namespace.
    Resolved(String),
    /// The probe could not be answered — fail CLOSED.
    Unresolvable,
}

/// #3075 — the memory ids a pending action's EXECUTION would touch by id, so a
/// backend can pre-resolve their stored namespaces for
/// [`pending_namespaces_authorized_resolved`]. Empty when the `action_type` is
/// unknown; the verdict itself default-denies that case.
#[must_use]
pub(in crate::handlers) fn pending_scope_by_id_targets(
    pa: &crate::models::PendingAction,
) -> Vec<&str> {
    pending_action_effect(pa)
        .map(|e| e.by_id)
        .unwrap_or_default()
}

/// #3075 — whether a caller must run the by-id probes at all. Mirrors the
/// #2488 ELISION exactly: Layer 1 unarmed ⇒ no stored namespace can change the
/// verdict, so probing would be pure cost.
#[must_use]
pub(in crate::handlers) fn pending_scope_needs_by_id_probe(
    peer_id: Option<&str>,
    attest_cfg: &PeerAttestationConfig,
) -> bool {
    crate::federation::receive_auth::peer_declares_namespace_scope(peer_id, attest_cfg)
}

/// #3075 — the #2478 pending-scope DECISION, fed pre-resolved by-id probes.
///
/// Split out of [`pending_namespaces_authorized`] so the POSTGRES federation
/// funnel renders the IDENTICAL verdict rather than growing a second
/// implementation: the two backends differ only in HOW a stored namespace is
/// read (`db::namespace_by_id` vs `MemoryStore::namespace_by_id`), never in what
/// the answer means. That is the #2488 lesson — the delete lane broke in
/// OPPOSITE directions on the two funnels because each carried its own copy of
/// the gate.
///
/// A by-id target with NO entry in `probes` is treated as
/// [`ProbedNamespace::Unresolvable`] (fail CLOSED), so a caller that forgets to
/// probe refuses rather than passes.
#[must_use]
pub(in crate::handlers) fn pending_namespaces_authorized_resolved(
    base_lane: &str,
    pa: &crate::models::PendingAction,
    stored_pending_namespace: Option<&str>,
    probes: &[(&str, ProbedNamespace)],
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
    require_push_namespace_scope: bool,
) -> bool {
    use crate::federation::receive_auth::{
        LANE_PENDING_DECISION_DELETE, LANE_PENDING_DECISIONS, inbound_by_id_namespace_authorized,
        inbound_write_namespace_authorized, peer_declares_namespace_scope,
    };

    let Some(effect) = pending_action_effect(pa) else {
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            pending_id = %pa.id,
            action_type = %pa.action_type,
            peer_id = %peer_id.unwrap_or(""),
            "sync_push: refusing federated {base_lane} entry — unknown pending action_type, \
             so the namespaces its execution would touch cannot be resolved (#2478 \
             default-deny). A new action_type must be taught to `pending_action_effect` \
             before it may cross a federation boundary."
        );
        return false;
    };

    // Approving a `delete`-typed pending reaches `storage::delete` exactly as
    // `deletions[]` does, so it takes the destructive refusal prose. Injecting
    // one into `pendings[]` only files a row, so that lane keeps its own.
    let lane = if effect.destructive && base_lane == LANE_PENDING_DECISIONS {
        LANE_PENDING_DECISION_DELETE
    } else {
        base_lane
    };

    // Every namespace the execution declares or writes into.
    for namespace in effect.claimed {
        if !inbound_write_namespace_authorized(
            lane,
            &pa.id,
            namespace,
            None,
            attest_cfg,
            peer_id,
            require_push_namespace_scope,
        ) {
            return false;
        }
    }

    // #2488 ELISION (not a gate): Layer 1 unarmed ⇒ no stored namespace can
    // change the verdict, and the loop above has already applied the Layer-2
    // verdict for this peer. Skipping here is what keeps the enrolled-unscoped
    // and header-absent shapes at ZERO extra reads.
    if !peer_declares_namespace_scope(peer_id, attest_cfg) {
        return true;
    }

    // The governance row this upsert would overwrite (see the doc above).
    if stored_pending_namespace.is_some()
        && !inbound_by_id_namespace_authorized(
            lane,
            &pa.id,
            stored_pending_namespace,
            attest_cfg,
            peer_id,
            require_push_namespace_scope,
        )
    {
        return false;
    }

    // Existing rows the execution destroys, mutates, or derives from. The probe
    // is the SCALAR by-id namespace projection on both backends, never a
    // full-row `get`: the full-row mappers are pinned to a fail-closed at-rest
    // decrypt, which would make a row with an unopenable envelope permanently
    // un-actionable by federation (#2497).
    for memory_id in effect.by_id {
        let probed = probes
            .iter()
            .find(|(id, _)| *id == memory_id)
            .map(|(_, p)| p);
        match probed {
            Some(ProbedNamespace::Resolved(stored)) => {
                if !inbound_by_id_namespace_authorized(
                    lane,
                    memory_id,
                    Some(stored.as_str()),
                    attest_cfg,
                    peer_id,
                    require_push_namespace_scope,
                ) {
                    return false;
                }
            }
            // Provably no such local row — there is nothing in any namespace to
            // protect. The arm itself is then a no-op (`delete`) or errors
            // downstream (`promote` / `reflect`); either way this gate has no
            // subject and must not manufacture a refusal.
            Some(ProbedNamespace::Absent) => continue,
            // An unresolvable probe, or a caller that did not probe at all.
            // Both fail CLOSED: reporting either as "provably no local row" is
            // exactly the input the stored-vs-claimed bypass needs.
            Some(ProbedNamespace::Unresolvable) | None => {
                tracing::warn!(
                    target: ATTESTATION_TRACE_TARGET,
                    pending_id = %pa.id,
                    memory_id = %memory_id,
                    cause = crate::federation::receive_auth::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE,
                    "sync_push: refusing federated {lane} entry — a row its execution would \
                     touch has an UNRESOLVABLE namespace on this node, so the scope gate \
                     cannot decide (#2478 fail-closed). Investigate the storage error rather \
                     than the peer's scope."
                );
                return false;
            }
        }
    }

    true
}

/// #2479 — OBSERVABILITY ONLY: warn when an inbound `namespace_meta` write or
/// clear would SEVER an inheritance link to a namespace OUTSIDE the peer's
/// scope. Never returns a verdict and never changes one.
///
/// # The loss this makes visible
///
/// `set_namespace_standard` is `ON CONFLICT(namespace) DO UPDATE SET … ,
/// parent_namespace = ?4`, and when the wire carries no parent the value it
/// writes comes from `auto_detect_parent` — which resolves from the namespace
/// STRING, not from what is already stored. So an entirely in-scope push can
/// silently NULL an operator-configured link to an out-of-scope ancestor, and a
/// clear deletes it outright. Both are unintentional config loss (the North Star
/// constraint), and neither is visible anywhere today.
///
/// # Why a WARN and not a refusal
///
/// The #2479 vote weighed refusing on the STORED parent and rejected it twice
/// over. It would BRICK the row: a namespace whose operator-set parent is out of
/// a peer's scope could never be updated by that peer again, which is the
/// stale-stricter failure made permanent (#2491/#2497 availability lesson). And
/// it would not even hold — the loop applies entries in wire order, so entry #1
/// could rewrite the parent to an in-scope value and entry #2 would then pass
/// the probe, laundering the gate inside a single request. A verdict that can be
/// laundered in-batch is worse than an honest log line, because it reads as a
/// control while providing none.
///
/// Consequently this read is DELIBERATELY best-effort in the fail-OPEN
/// direction: a storage error logs and proceeds. That is safe here precisely
/// because nothing downstream consults the result — the inverse of the
/// `CAUSE_NAMESPACE_PROBE_UNRESOLVABLE` sites, where an unresolvable probe MUST
/// fail closed because a verdict depends on it.
///
/// # Honest note on the `Err` arm — it is UNREACHABLE today
///
/// Both `namespace_meta` accessors currently collapse a read error into "no
/// row": `db::get_namespace_parent` ends in a bare `.ok()`, and
/// `db::get_namespace_meta_entry` — despite its `Result` signature — is
/// `#[allow(clippy::unnecessary_wraps)]` and does the same before wrapping in
/// `Ok`. So the `Err` arm below cannot fire as the code stands, and a genuine
/// storage fault is indistinguishable from "this namespace has no meta row",
/// which silently costs this WARN. It reads through `get_namespace_meta_entry`
/// anyway for two reasons: it returns the whole row (the caller needs the
/// parent AND the fact a row exists), and its signature can already CARRY an
/// error, so tightening that accessor later is a one-line change there rather
/// than a call-site rewrite here. Do not restate this site as "fails closed on
/// a read error" — it does not, by design and, today, by accessor.
pub(super) fn warn_on_severed_out_of_scope_parent(
    conn: &rusqlite::Connection,
    lane: &str,
    namespace: &str,
    declared_parent: Option<&str>,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
) {
    let stored_parent = match db::get_namespace_meta_entry(conn, namespace) {
        Ok(Some(row)) => row.parent_namespace,
        Ok(None) => return,
        Err(e) => {
            warn_severed_parent_unreadable(lane, namespace, peer_id, &e);
            return;
        }
    };
    warn_on_severed_out_of_scope_parent_resolved(
        lane,
        namespace,
        stored_parent.as_deref(),
        declared_parent,
        attest_cfg,
        peer_id,
    );
}

/// #3075 — the "could not read the existing `namespace_meta` row" arm of the
/// #2479 severed-parent WARN, factored out so the sqlite reader above and the
/// postgres reader in [`crate::handlers::federation_signing_check`] emit the SAME
/// operator-facing line. Observability-only in BOTH backends: the scope verdict
/// never depends on it (see the doc on the caller for why this arm is
/// deliberately fail-OPEN).
pub(in crate::handlers) fn warn_severed_parent_unreadable(
    lane: &str,
    namespace: &str,
    peer_id: Option<&str>,
    error: &dyn std::fmt::Display,
) {
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        namespace = %namespace,
        peer_id = %peer_id.unwrap_or(""),
        error = %error,
        "sync_push: could not read the existing namespace_meta row before a federated \
         {lane} entry, so a severed out-of-scope parent link would go unreported \
         (#2479 observability-only; the scope verdict itself is unaffected)"
    );
}

/// #3075 — the #2479 severed-parent DECISION, fed a pre-resolved stored parent.
///
/// The stored `parent_namespace` is read per backend (`db::get_namespace_meta_entry`
/// on sqlite, `MemoryStore::get_namespace_standard` on postgres); everything
/// downstream of that read — the unchanged-link short circuit, the
/// `namespace_allowed` verdict, and the WARN text itself — lives HERE exactly
/// once, so the two federation funnels cannot drift on what counts as a severed
/// out-of-scope inheritance link (the #2488 lesson applied to an
/// observability-only surface).
pub(in crate::handlers) fn warn_on_severed_out_of_scope_parent_resolved(
    lane: &str,
    namespace: &str,
    stored_parent: Option<&str>,
    declared_parent: Option<&str>,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
) {
    let Some(stored_parent) = stored_parent else {
        return;
    };
    // Unchanged link — nothing is severed.
    if declared_parent == Some(stored_parent) {
        return;
    }
    if crate::federation::peer_attestation::namespace_allowed(peer_id, stored_parent, attest_cfg) {
        return;
    }
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        namespace = %namespace,
        stored_parent = %stored_parent,
        declared_parent = %declared_parent.unwrap_or(""),
        peer_id = %peer_id.unwrap_or(""),
        "sync_push: federated {lane} entry REPLACES an inheritance link to a namespace outside \
         this peer's scope — '{namespace}' currently inherits from '{stored_parent}', which the \
         peer may not act in, and this entry drops or re-points that link (#2479). The entry is \
         APPLIED: the peer is in scope for '{namespace}' itself, and refusing here would leave \
         the row permanently un-updatable by this peer. If the link is load-bearing, re-assert \
         it locally or widen the peer's allowed_namespaces to cover '{stored_parent}'."
    );
}

/// v0.7.0 S6-M2 — compute the next UTC midnight in RFC3339, used as
/// the `X-Quota-Reset-At` header value when a federation receive is
/// refused for hitting `memories_per_day` or `links_per_day`. Storage
/// caps reset on midnight UTC via `quotas::reset_daily`. The header
/// matches the HTTP POST refusal surface so clients have one timer
/// to consult regardless of which entry point hit the cap.
pub(in crate::handlers) fn next_utc_midnight() -> String {
    use chrono::{Duration, Timelike};
    let now = chrono::Utc::now();
    let next = now
        .with_hour(0)
        .and_then(|t| t.with_minute(0))
        .and_then(|t| t.with_second(0))
        .and_then(|t| t.with_nanosecond(0))
        .map(|midnight_today| midnight_today + Duration::days(1))
        .unwrap_or_else(|| now + Duration::days(1));
    next.to_rfc3339()
}

/// #1566 / #1579 B1 — deferred receive-side embedding refresh.
///
/// Spawns a detached task that embeds each `(memory_id,
/// embedding_document)` pair OFF the request path: the embed itself
/// runs on the blocking pool (the embedder is CPU-/network-heavy —
/// ~1s/row via ollama), the DB lock is held only for the per-row
/// `set_embedding` UPDATE, and the HNSW index is touched last (its
/// own mutex, never overlapping the DB lock). Errors are logged and
/// the row is left for the boot-time embed backfill
/// (`db::get_unembedded_ids` selects `embedding IS NULL`, which covers
/// federation-applied rows) — same best-effort posture as the
/// pre-#1566 inline loop, minus the quorum-window coupling.
///
/// No-op when `rows` is empty or the receiver runs keyword-only (no
/// embedder): rows stay FTS-recallable, matching the pre-#1566
/// behaviour where the embed loop was gated on `app.embedder`.
pub(super) fn spawn_deferred_embedding_refresh(app: &AppState, rows: Vec<(String, String)>) {
    if rows.is_empty() || app.embedder.as_ref().as_ref().is_none() {
        return;
    }
    let db = app.db.clone();
    let embedder = app.embedder.clone();
    let vector_index = app.vector_index.clone();
    tokio::spawn(async move {
        for (id, text) in rows {
            let emb = embedder.clone();
            let embed_res =
                tokio::task::spawn_blocking(move || emb.as_ref().as_ref().map(|e| e.embed(&text)))
                    .await;
            let vec = match embed_res {
                Ok(Some(Ok(v))) => v,
                Ok(Some(Err(e))) => {
                    tracing::warn!("sync_push: deferred embed failed for {id}: {e}");
                    continue;
                }
                // Embedder vanished (impossible — checked above and the
                // Arc is immutable) — nothing left to do for any row.
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!("sync_push: deferred embed join error for {id}: {e}");
                    continue;
                }
            };
            // #2167 — this is a LOCAL re-embed (the shipped vector was
            // rejected/absent), so it lands in the receiver's ACTIVE space.
            let space = match embedder.as_ref().as_ref() {
                Some(e) => e.space_fingerprint(),
                None => return,
            };
            {
                let lock = db.lock().await;
                if let Err(e) = db::set_embedding(&lock.0, &id, &vec, &space) {
                    tracing::warn!("sync_push: set_embedding failed for {id}: {e}");
                    continue;
                }
            }
            let mut idx_lock = vector_index.lock().await;
            if let Some(idx) = idx_lock.as_mut() {
                idx.remove(&id);
                idx.insert(id.clone(), vec);
            }
        }
    });
}
