// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::federation::peer_attestation::PeerAttestationConfig;
use crate::models::Memory;

use super::wire_types::ATTESTATION_TRACE_TARGET;

/// v0.7.0 S6-M2 / #1464 (v0.8.0, P0, security-high) — resolve the
/// quota + ownership attribution for an inbound federated memory, gating
/// the claimed `metadata.agent_id` against the operator's per-peer
/// authorship allowlist. Returns the agent id the substrate will charge
/// for the row, and mutates `to_insert` in place when a claim is refused.
///
/// ## The hole this closes
///
/// Pre-#1464 the receiver trusted `metadata.agent_id` VERBATIM. The
/// docstring used to claim "a misbehaving peer cannot substitute another
/// agent's id without crashing the upstream signature check (H3)" — that
/// was FALSE (§17 honesty): #791 signs the whole BODY by the *sender*,
/// not each row's author, and `Memory` carries no per-write signature to
/// re-verify. So an enrolled peer `mallory` could push a memory claiming
/// `metadata.agent_id = "alice"` and have alice charged for quota AND
/// recorded as owner (the #1720 owner-keyed visibility row).
///
/// ## The gate (#1464 — chosen by a 5-agent adversarial vote, 4-1)
///
/// Extend the shipped #238 allowlist ([`PeerScope::allowed_sender_agent_ids`])
/// from the body-sender to per-memory granularity:
///   1. No `metadata.agent_id` → attribute to `sender_agent_id` (legacy /
///      unauthored push).
///   2. Claim == `sender_agent_id` → the #238-attested body author; trust.
///   3. Enrolled posture (operator configured an allowlist): trust the
///      claim only if the operator authorized this peer to author as that
///      agent (`scope_for(peer_id).allowed_sender_agent_ids`). Otherwise
///      attribute to the sender AND rewrite `to_insert.metadata.agent_id`
///      to the sender so a forged claim cannot own the row, stamping
///      `attest_level = "claimed"` so downstream knows it is a bare claim.
///   4. Zero-config (no allowlist): preserve the faith-based posture
///      (#1056 / #238 — an unenrolled mesh trusts signed peer-ids; the
///      operator opts into authorship enforcement by enrolling peers).
///
/// This preserves legitimate multi-author relay provenance (a hub/curator
/// relaying a fleet of agents the operator allowlisted) while closing the
/// forge hole for unauthorized claims.
///
/// #2863 — `claim_write_attested` is an INDEPENDENT honor path: when the row
/// carries a `metadata.write_signature` that VERIFIES against the CLAIMED
/// author's locally-enrolled key (computed caller-side over the POST-redaction
/// bytes via [`inbound_claim_is_write_attested`], because the enrolled-key
/// lookup straddles the sync-sqlite / async-pg boundary), the claim is honored
/// regardless of the allowlist. A valid Ed25519 signature over the 6-field
/// `SignableWrite` is unforgeable proof of authorship independent of which peer
/// relayed it — strictly stronger than the operational `allowed_sender_agent_ids`
/// allowlist, which is the authorization for UNSIGNED bare claims. This closes
/// the #2860 re-broadcast divergence where a tombstoned consolidation SOURCE
/// authored by A but relayed under the daemon federation identity was
/// re-attributed to the daemon and downgraded from `agent_attested` to
/// `claimed` at the peer. An unsigned / forged / unenrolled-author claim still
/// re-attributes exactly as before (the honor path requires a VERIFIED enrolled
/// signature, never mere presence).
pub(crate) fn resolve_inbound_attribution(
    to_insert: &mut Memory,
    sender_agent_id: &str,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
    claim_write_attested: bool,
) -> String {
    let Some(claimed) = to_insert
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
    else {
        // #3624 — an author-less inbound row was attributed to the sender for
        // quota AND attestation, but the sender was NEVER written into the
        // PERSISTED metadata, so the replicated row landed UNSTAMPED (#3124):
        // the stored owner disagreed with the quota/attestation subject, and a
        // later caller-scoped mutation of it was refused under
        // `AI_MEMORY_UNSTAMPED_MUTATION=refuse`. Stamp the resolved attribution
        // at this one point — the same `as_object_mut` write the re-attribution
        // branch below uses (write paths always build object metadata) — so the
        // three cannot diverge. `attest_level` is left to
        // `apply_inbound_write_attestation`, which also runs for author-less rows.
        // #3625 — routed through the ONE stamping predicate (moved, not a second
        // copy). Only the reachable object cases fire here (Kept / Applied):
        // the receive loop runs `validate_memory` FIRST, which refuses non-object
        // metadata before attribution, so the `NotAnObject` arm is unreachable at
        // receive (it is exercised only at the two import sites, which validate
        // shape AFTER this predicate).
        crate::identity::owner_stamp::ensure_stamped(&mut to_insert.metadata, sender_agent_id);
        return sender_agent_id.to_string();
    };
    // The #238-attested body author is always trusted to author as itself.
    if claimed == sender_agent_id {
        return claimed;
    }
    // A relayed third-party claim is honored when EITHER (#2863) it carries a
    // write_signature that cryptographically verifies against the claimed
    // author's enrolled key, OR (enrolled posture) the operator authorized this
    // peer to author as that agent. Zero-config (no allowlist) preserves the
    // faith-based posture.
    let authorized = claim_write_attested
        || if attest_cfg.has_allowlist() {
            peer_id
                .and_then(|p| attest_cfg.scope_for(p))
                .is_some_and(|scope| scope.allowed_sender_agent_ids.iter().any(|a| a == &claimed))
        } else {
            true
        };
    if authorized {
        return claimed;
    }
    // Unauthorized relayed claim: do not trust it for quota OR ownership.
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        memory_id = %to_insert.id,
        claimed_agent = %claimed,
        sender = %sender_agent_id,
        peer_id = %peer_id.unwrap_or(""),
        "sync_push: peer not authorized to author as claimed agent_id (#1464); \
         re-attributing the row to the sender"
    );
    if let Some(obj) = to_insert.metadata.as_object_mut() {
        obj.insert(
            crate::META_KEY_AGENT_ID.to_string(),
            serde_json::Value::String(sender_agent_id.to_string()),
        );
        obj.insert(
            crate::models::field_names::ATTEST_LEVEL.to_string(),
            serde_json::Value::String(
                crate::identity::verify::AttestLevel::Claimed
                    .as_str()
                    .to_string(),
            ),
        );
    }
    sender_agent_id.to_string()
}

/// #2863 — does this inbound row's presented `metadata.write_signature` VERIFY
/// against `claimed_author`'s locally-enrolled key over the 6-field
/// `SignableWrite`? Reuses the EXACT `attest_write` path the write-sig lane
/// stamps with (over the POST-redaction persisted bytes — call this AFTER
/// [`crate::federation::receive_auth::redact_inbound_before_attestation`]), so
/// the honor decision [`resolve_inbound_attribution`] makes and the level
/// [`apply_inbound_write_attestation`] stamps cannot disagree. A valid Ed25519
/// signature is unforgeable proof of authorship independent of which peer
/// relayed it; `claimed_bound_key` MUST come from the LOCAL enrolled keystore
/// (`agent_pubkey`), never a wire-presented key. Returns `false` on any absent
/// signature / unenrolled key / verification failure (fail-closed).
pub(crate) fn inbound_claim_is_write_attested(
    mem: &Memory,
    claimed_author: &str,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
) -> bool {
    let presented_sig = mem
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .and_then(|s| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .ok()
        });
    matches!(
        crate::identity::attest::resolve_historical_write_attest_level(
            mem,
            claimed_author,
            resolved_pubkeys,
            presented_sig.as_deref(),
            false,
        ),
        Ok(crate::identity::verify::AttestLevel::AgentAttested)
    )
}

/// #2720 F-12 (CWE-346) — bind the DECIDER of an inbound federated pending
/// REJECT to the attested peer, never the self-asserted wire `decider`.
///
/// ## The hole this closes
///
/// The APPROVE arm routes through [`crate::db::approve_with_approver_type`]
/// (self-approval refusal + `is_registered_agent` + approver-type policy), but
/// the REJECT arm called [`crate::db::decide_pending_action`] with the wire
/// `PendingDecision::decider` VERBATIM. So an in-scope peer could stamp
/// `pending_actions.decided_by` — AND the signed `pending_action.denied` audit
/// row it emits — with ANY identity string, including a real operator's:
/// forging the governance audit trail. #2532 made REJECT symmetric on WHERE
/// (namespace scope) but it stayed asymmetric on WHO.
///
/// This is a faithful mirror of the memory lane's
/// [`resolve_inbound_attribution`] identity discipline (and the signal lane's
/// [`signal_author_authorized`]): a relayed third-party claim is trusted ONLY
/// when the operator authorized this peer to author as that agent (the
/// per-peer [`crate::federation::peer_attestation::PeerScope::allowed_sender_agent_ids`]
/// allowlist), or when it self-relays (`decider == sender_agent_id`).
/// Zero-config (no allowlist) preserves the faith-based posture, byte-identical
/// to pre-fix. Unlike a signal, a `PendingDecision` carries no signed canonical
/// bytes over `decider`, so — exactly like a memory — an unauthorized claim is
/// REBOUND to the attested sender rather than skipped, keeping the reject
/// converging (the originator killed the action) while the audit records the
/// real attested actor.
///
/// Returns the decider string to record on the deny transition.
#[must_use]
pub(crate) fn resolve_inbound_decider(
    claimed_decider: &str,
    sender_agent_id: &str,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
) -> String {
    // The #238-attested sender is always trusted to decide as itself.
    if claimed_decider == sender_agent_id {
        return claimed_decider.to_string();
    }
    // Enrolled posture: a relayed third-party decider is trusted ONLY if the
    // operator authorized this peer to author as that agent. Zero-config
    // (no allowlist) preserves the faith-based posture.
    let authorized = if attest_cfg.has_allowlist() {
        peer_id
            .and_then(|p| attest_cfg.scope_for(p))
            .is_some_and(|scope| {
                scope
                    .allowed_sender_agent_ids
                    .iter()
                    .any(|a| a == claimed_decider)
            })
    } else {
        true
    };
    if authorized {
        return claimed_decider.to_string();
    }
    tracing::warn!(
        target: ATTESTATION_TRACE_TARGET,
        claimed_decider = %claimed_decider,
        sender = %sender_agent_id,
        peer_id = %peer_id.unwrap_or(""),
        "sync_push: peer not authorized to reject-as the claimed decider (#2720 F-12); \
         rebinding the decision actor to the attested sender so the signed audit \
         trail records the real actor"
    );
    sender_agent_id.to_string()
}

/// #1718 / #4027 — the ONE forged-signature predicate for a federated signal,
/// evaluated on the ORIGINAL wire bytes on BOTH receive funnels, BEFORE the
/// #3049 secret screen.
///
/// A present-but-invalid signature (including one whose `sender_pubkey` is
/// empty, which can never verify) is forged and refused unconditionally —
/// regardless of the `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG` staged-rollout knob,
/// which only governs whether a genuinely UNSIGNED signal is accepted. The
/// ordering is load-bearing: the screen CLEARS `signature`/`sender_pubkey`
/// when it redacts a signed field, and the store-side check in
/// `MemoryStore::apply_remote_signal` only fires on a non-empty signature, so
/// a check left until after the screen let a forged signal through as an
/// accepted unsigned one (#4027, postgres funnel).
pub(crate) fn signal_wire_signature_forged(sig: &crate::models::Signal) -> bool {
    !sig.signature.is_empty() && !crate::signals::verify(sig)
}

/// #1843 (v0.8.1, security-high) — author-binding authorization for an inbound
/// relayed signal, shared verbatim by the sqlite (`sync_push`) and postgres
/// (`sync_push_via_store`) receive loops so both backends behave identically.
///
/// ## The hole this closes (CWE-346)
///
/// A federated signal's `from_agent` is set by the wire. The receive loop's
/// forged-signature check ([`crate::signals::verify`]) validates the signature
/// against the signal's OWN wire-supplied `sender_pubkey` — it never binds
/// `from_agent` to the enrolled peer's authorship allowlist nor to
/// `from_agent`'s locally-enrolled key. So an enrolled peer could relay a signal
/// forged as ANY agent. The memory lane ([`resolve_inbound_attribution`]) and
/// the transition lane
/// ([`crate::federation::receive_auth::authorize_remote_transition`]) already
/// close this for their subcollections. A signal cannot be cleanly
/// re-attributed (`from_agent` is inside the signed canonical bytes), so the
/// disposition here is a PER-SIGNAL skip — never re-attribution, never a drop of
/// the rest of the batch.
///
/// Returns `true` when the signal may be stored, `false` (with an author-naming
/// WARN already emitted) when the caller must `skipped += 1; continue`.
///
/// Two composed layers (5-agent vote `4d3ea1c5`):
///
/// - **Layer 1 (always-on base).** Gated on the SAME primitive
///   [`resolve_inbound_attribution`] uses — [`PeerAttestationConfig::has_allowlist`].
///   Under an enrolled posture, a relayed signal is trusted only when it
///   self-relays (`from_agent == sender_agent_id`) OR `from_agent` is in the
///   peer's [`peer_attestation::PeerScope::allowed_sender_agent_ids`].
///   Zero-config (no allowlist) does NOTHING new — byte-identical faith-based
///   behavior.
/// - **Layer 2 (opt-in `require_signal_sig`).** When the operator sets
///   `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG`
///   ([`crate::federation::receive_auth::require_signal_sig_enabled`]),
///   additionally require `signal.signature` to verify against `from_agent`'s
///   locally-ENROLLED key ([`crate::identity::verify::lookup_peer_public_key`])
///   — NOT the wire `sender_pubkey`. An unenrolled / unverified author is
///   skipped. A *forged* signature is already skipped by [`crate::signals::verify`]
///   regardless of this knob.
#[must_use]
pub(crate) fn signal_author_authorized(
    sig: &crate::models::Signal,
    sender_agent_id: &str,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
    require_signal_sig: bool,
    store_keys: Option<&[ed25519_dalek::VerifyingKey]>,
) -> bool {
    // Layer 1 — enrolled-posture authorship allowlist (mirrors the memory lane).
    if attest_cfg.has_allowlist() && sig.from_agent != sender_agent_id {
        let authorized = peer_id
            .and_then(|p| attest_cfg.scope_for(p))
            .is_some_and(|scope| {
                scope
                    .allowed_sender_agent_ids
                    .iter()
                    .any(|a| a == &sig.from_agent)
            });
        if !authorized {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                signal_id = %sig.id,
                from_agent = %sig.from_agent,
                sender = %sender_agent_id,
                peer_id = %peer_id.unwrap_or(""),
                "sync_push: peer not authorized to relay a signal authored as from_agent \
                 — skipping (#1843); batch survives"
            );
            return false;
        }
    }
    // Layer 2 — opt-in strict author-signature against store-backed + historical
    // enrolled keys (NHI-P0-2/NHI-P0-3: revoked keys excluded, rotations preserved).
    if require_signal_sig {
        let verified = match store_keys {
            Some(keys) => keys
                .iter()
                .any(|key| crate::signals::verify_with_key(sig, key.as_bytes())),
            None => crate::identity::verify::lookup_verifying_keys_at(
                &sig.from_agent,
                Some(sig.created_at),
            )
            .iter()
            .any(|key| crate::signals::verify_with_key(sig, key.as_bytes())),
        };
        if !verified {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                signal_id = %sig.id,
                from_agent = %sig.from_agent,
                "sync_push: AI_MEMORY_FED_REQUIRE_SIGNAL_SIG set but signal is not validly \
                 signed by from_agent's enrolled key — skipping (#1843)"
            );
            return false;
        }
    }
    true
}

#[cfg(any(test, feature = "test-support"))]
pub use crate::federation::inbound_attest::attest_inbound_pull_memory_with_policy;
pub(crate) use crate::federation::inbound_attest::{
    apply_inbound_write_attestation, row_is_agent_attested,
};
#[cfg(test)]
pub(crate) use crate::federation::inbound_attest::{
    attest_inbound_pull_memory, sanitize_inbound_pull_memory,
};
pub(crate) use crate::federation::inbound_attest::{
    historical_author_key_or_warn, normalise_inbound_node_local_overlay_or_warn,
    strip_federated_pubkey_binding_or_warn,
};
/// Thin shim delegating to [`crate::federation::inbound_attest::maybe_quarantine_unattributed`];
/// retained as a `fn` item so the immutable `#6124` release-region anchor stays valid.
pub fn maybe_quarantine_unattributed(to_insert: &mut Memory, quarantine_enabled: bool) {
    crate::federation::inbound_attest::maybe_quarantine_unattributed(to_insert, quarantine_enabled);
}
pub use crate::federation::inbound_attest::{
    resolve_author_bound_key, resolve_author_bound_key_in,
};

/// v1.0.0 #3502 — ONE refused memory, reported identically by the SQLite
/// (`sync_push`) and PostgreSQL (`sync_push_via_store`) receive twins.
///
/// ## Why this crosses the wire at all
///
/// Both receive loops answer a partially-refused batch with **HTTP 200** and a
/// bumped `skipped` counter. `skipped` is a single number that also absorbs
/// namespace-confinement refusals, malformed ids and quarantine, so a sender
/// could not tell WHICH of its signed writes never landed, nor why — the
/// refusal was visible only in the receiver's journal, on the far side of an
/// operator boundary. A signed write that the receiver cannot verify must not
/// vanish behind a 200 (#3502): the per-item disposition is now part of the
/// response, so the sender can surface, retry or quarantine exactly the items
/// that were dropped instead of recording a phantom success.
///
/// ## Why only these two fields
///
/// Only the id the PEER ITSELF submitted and a CLOSED-SET cause token cross the
/// boundary. The verifier's `anyhow` chain (which can name local key material,
/// history rows and storage errors) stays in the receiver's WARN. An attacker
/// probing the endpoint therefore learns nothing beyond "this item of mine was
/// refused, in one of four already-documented ways".
///
/// The array is bounded by the request the peer itself sent — at most one entry
/// per submitted `memories[]` item, each a uuid plus a short token, against an
/// inbound row that is itself far larger — so it needs no separate cap beyond
/// the existing HTTP body limit.
#[derive(serde::Serialize)]
pub(crate) struct InboundAttestationRejection {
    /// The id EXACTLY as the peer submitted it, so the sender can join this
    /// entry back onto its own outbound batch without guessing.
    memory_id: String,
    /// One of the four closed-set tokens in
    /// [`crate::federation::receive_auth`]; never free-form verifier text.
    cause: &'static str,
}

/// #3699 — render the per-item rejections in the sender's WIRE order (the
/// receive loop applies in causal order; the response array stays positional).
pub(crate) fn rejections_in_wire_order(
    collected: &[(usize, InboundAttestationRejection)],
) -> Vec<&InboundAttestationRejection> {
    let mut ordered: Vec<&(usize, InboundAttestationRejection)> = collected.iter().collect();
    ordered.sort_by_key(|(wire_idx, _)| *wire_idx);
    ordered.into_iter().map(|(_, r)| r).collect()
}

/// Classify a per-write attestation refusal into its closed-set cause token.
///
/// Split out of the reporter so the classification is a pure, total function of
/// (presented signature, resolved key candidates) — rust-1.98 ERRORS-09: the
/// four dispositions are enumerated once, in one place, and neither backend can
/// grow a fifth silently.
///
/// The `history_exists` arm is the #3502 correction. Pre-#3502 an empty
/// candidate set was labelled `unenrolled_author_strict` unconditionally, which
/// told an operator to enroll a key that IS already enrolled; an authoritative
/// history that simply has no version live at the signed `created_at` is a
/// different fact with a different remedy
/// ([`crate::federation::receive_auth::CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT`]).
fn classify_inbound_attestation_rejection(
    memory: &Memory,
    keys: Option<&crate::storage::AttestationPubkeyAt>,
) -> &'static str {
    use crate::federation::receive_auth::{
        CAUSE_FORGED_OR_MALFORMED, CAUSE_MISSING_SIGNATURE, CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT,
        CAUSE_UNENROLLED_AUTHOR_STRICT,
    };
    // No lookup result at all: no history row and no legacy flat binding.
    let Some(keys) = keys else {
        return CAUSE_UNENROLLED_AUTHOR_STRICT;
    };
    if keys.candidate_pubkeys_b64.is_empty() {
        // History is authoritative and produced no key live at the signed
        // instant. Never fall back to the current key — that is exactly the
        // retroactive-authority hole #3464 closed — so the row is unverifiable
        // at this node, which is a DIFFERENT fact from "never enrolled".
        return if keys.history_exists {
            CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT
        } else {
            CAUSE_UNENROLLED_AUTHOR_STRICT
        };
    }
    // A key WAS resolvable, so the refusal is about the signature itself.
    let has_write_sig = memory
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .is_some_and(|signature| !signature.trim().is_empty());
    if has_write_sig {
        CAUSE_FORGED_OR_MALFORMED
    } else {
        CAUSE_MISSING_SIGNATURE
    }
}

/// v1.0.0 #3502 — emit the per-item refusal WARN and mint the response entry.
///
/// The SSOT funnel for BOTH receive twins: pre-#3502 each twin carried its own
/// hand-copied three-arm `tracing::warn!` cascade, so a cause token or a remedy
/// sentence could drift between backends (and did not cover the #3464
/// timestamp-eligibility miss at all). `backend` keeps the sqlite/postgres
/// discriminator the old per-twin message prefixes carried, sourced from
/// [`crate::handlers::StorageBackend::as_str`] rather than a fresh literal.
///
/// Every arm carries the same structured fields (`memory_id`, `created_at`,
/// `attribute_agent`, `sender`, `cause`, `backend`, `error`) so a log query can
/// select on cause alone; only the operator-remedy prose differs, because the
/// four remedies genuinely differ.
pub(crate) fn report_inbound_attestation_rejection(
    memory: &Memory,
    attribute_agent: &str,
    sender: &str,
    keys: Option<&crate::storage::AttestationPubkeyAt>,
    backend: crate::handlers::StorageBackend,
    error: &anyhow::Error,
) -> InboundAttestationRejection {
    use crate::federation::receive_auth::{
        CAUSE_MISSING_SIGNATURE, CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT,
        CAUSE_UNENROLLED_AUTHOR_STRICT,
    };
    let cause = classify_inbound_attestation_rejection(memory, keys);
    let backend = backend.as_str();
    // #1801→#1954 item 7 (+ #3502) — an actionable cause per refusal, not one
    // generic AttestationRequired line: the four remedies are "enroll the
    // author's key", "bind BEFORE signing", "emit a signature at store time"
    // and "investigate a forgery", and an operator must not be sent down the
    // wrong one.
    match cause {
        CAUSE_UNENROLLED_AUTHOR_STRICT => tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %memory.id,
            created_at = %memory.created_at,
            attribute_agent,
            sender,
            cause,
            backend,
            error = %error,
            "sync_push: honored third-party relay refused — ORIGIN author has no \
             locally-enrolled key to verify the propagated write_signature against; \
             enroll author {attribute_agent}'s Ed25519 key at this node \
             (unenrolled_author_strict, #1464/#1801→#1954)"
        ),
        CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT => tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %memory.id,
            created_at = %memory.created_at,
            attribute_agent,
            sender,
            cause,
            backend,
            error = %error,
            "sync_push: relayed write refused — author {attribute_agent} IS enrolled here, but \
             NO agent_pubkey_history version is live at the SIGNED created_at (skew-expanded), \
             and an authoritative history never falls back to the current key. Re-enrolling \
             changes nothing: the author must bind its key BEFORE it signs \
             (no_eligible_key_at_created_at, #3464/#3502)"
        ),
        CAUSE_MISSING_SIGNATURE => tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %memory.id,
            created_at = %memory.created_at,
            attribute_agent,
            sender,
            cause,
            backend,
            error = %error,
            "sync_push: honored third-party relay refused — no metadata.write_signature \
             present under the strict flip (author must EMIT the signature at store time, \
             #1801→#1954)"
        ),
        // `CAUSE_FORGED_OR_MALFORMED` — and, deliberately, the catch-all: the
        // `cause` FIELD always carries whatever
        // `classify_inbound_attestation_rejection` returned, so a token added
        // later is still reported honestly even before it earns its own
        // remedy sentence here.
        _ => tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %memory.id,
            created_at = %memory.created_at,
            attribute_agent,
            sender,
            cause,
            backend,
            error = %error,
            "sync_push: per-write content attestation failed; rejecting memory (#1464)"
        ),
    }
    InboundAttestationRejection {
        memory_id: memory.id.clone(),
        cause,
    }
}

/// #3901 (SEC, containment) — the row the #1948 route-OUT dequarantine-on-attest
/// may clear after `merge_inbound` returned `applied_id`, shared by the sqlite
/// and postgres receive funnels so the gate cannot diverge between backends.
///
/// `Some(applied_id)` only when BOTH hold:
/// * the inbound unit is `agent_attested` (THIS node's verified verdict, never
///   a peer self-assertion — [`row_is_agent_attested`]); and
/// * the row `merge_inbound` wrote IS the inbound row (`applied_id ==
///   inbound.id`).
///
/// An inbound id absent locally resolves through the `(title, namespace)`
/// title-slot upsert on both backends, which returns the id of a DIFFERENT
/// local row. The attestation covered the inbound unit only — never that other
/// row, nor this node's decision to quarantine it (containment is node-local,
/// #3266 item 3 part 5) — so the cross-id case is `None` and the other row's
/// quarantine is left untouched (fail closed: at worst a legitimately
/// attestable row stays hidden until an operator release; never an un-hide the
/// attestation did not cover).
#[must_use]
pub(crate) fn attest_dequarantine_target<'a>(
    inbound: &Memory,
    applied_id: &'a str,
) -> Option<&'a str> {
    if !row_is_agent_attested(inbound) {
        return None;
    }
    if applied_id != inbound.id {
        tracing::info!(
            target: ATTESTATION_TRACE_TARGET,
            inbound_id = %inbound.id,
            applied_id = %applied_id,
            "federation receive: attested inbound merged into a different local row via \
             the (title, namespace) slot — route-OUT dequarantine skipped; that row's \
             node-local containment is preserved (#3901)"
        );
        return None;
    }
    Some(applied_id)
}

/// #3464 — storage-safe pull gate: remove transported identity-key claims
/// before verifying/stamping the signed row.
///
/// Keeping the ordering inside one helper prevents catch-up callers from
/// recreating the stamp-then-mutate defect where `agent_attested` described
/// bytes different from those ultimately persisted.
#[must_use]
#[cfg(test)]
pub(crate) fn sanitize_and_attest_inbound_pull_memory(
    mem: &mut Memory,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
) -> bool {
    sanitize_inbound_pull_memory(mem);
    attest_inbound_pull_memory(mem, resolved_pubkeys)
}
