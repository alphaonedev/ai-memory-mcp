// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Receive-side lane names, refusal cause constants, and namespace-scope literals.
//!
//! Leaf module with zero imports from sibling federation modules.

/// #1801→#1954 item 7 — closed-set skip/DLQ cause label for a HONORED
/// third-party relayed write refused under the write-sig flip because the
/// ORIGIN author has no locally-enrolled key. Distinct from `unenrolled_peer`
/// (the transport peer IS enrolled; the attributed AUTHOR is not). Emitted in
/// the receiver's structured WARN `cause` field and recognized by the
/// (sal-gated) `push_dlq::classify_quarantine_cause` taxonomy. Lives here (not
/// in the sal-gated `push_dlq`) so the always-compiled receive WARN can name it.
/// Operator remedy: enroll the author's Ed25519 key at the receiving node — the
/// manual substitute for the deferred TOFU key distribution.
pub const CAUSE_UNENROLLED_AUTHOR_STRICT: &str = "unenrolled_author_strict";

/// Closed-set attestation-refusal cause label: an HONORED third-party relay
/// under the strict write-sig flip carried no `metadata.write_signature`.
/// Observability-only (a `tracing` field, NOT matched by
/// [`crate::push_dlq::classify_quarantine_cause`]); the
/// SSOT-shared sibling of [`CAUSE_UNENROLLED_AUTHOR_STRICT`] so the two
/// receive twins (`federation_receive.rs` sqlite + `federation_signing_check.rs`
/// postgres) cannot drift the token.
pub const CAUSE_MISSING_SIGNATURE: &str = "missing_signature";

/// Closed-set attestation-refusal cause label: a `write_signature` was present
/// but failed verification (forged / malformed) against the enrolled key.
/// Observability-only; SSOT-shared across the two receive twins (see
/// [`CAUSE_MISSING_SIGNATURE`]).
pub const CAUSE_FORGED_OR_MALFORMED: &str = "forged_or_malformed";

/// v1.0.0 #3502 — closed-set attestation-refusal cause label: the attributed
/// author DOES have an authoritative `agent_pubkey_history` at this node, but
/// NO key version's `[bound_at, superseded_at)` window (expanded by the
/// [`crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS`] allowance) covers
/// the envelope's SIGNED `created_at`, so
/// [`crate::storage::agent_pubkey_for_attestation_at`] resolved zero
/// candidates and history must never fall back to the current/flat key.
///
/// Distinct from [`CAUSE_UNENROLLED_AUTHOR_STRICT`] because the operator
/// remedy is the OPPOSITE: the author's key is already enrolled here, so
/// enrolling it again changes nothing. The row is unverifiable at this node by
/// construction — the author must bind its key BEFORE it signs (a key bound
/// later can never vouch for an older signed envelope, which is exactly the
/// retroactive-authority hole #3464 closed). This token also covers the
/// fail-closed sentinel [`crate::handlers::federation_receive::historical_author_key_or_warn`]
/// synthesizes when the history lookup itself ERRORS (authoritative-empty, no
/// fallback); that path emits its own distinct WARN naming the lookup failure.
///
/// Observability-only, exactly like [`CAUSE_MISSING_SIGNATURE`] /
/// [`CAUSE_FORGED_OR_MALFORMED`]: a `tracing` field plus the
/// `attestation_rejections[]` entry on the `/sync/push` response, NOT a member
/// of the [`crate::push_dlq::classify_quarantine_cause`] DLQ
/// taxonomy (a 200-with-refusals never enters the sender's DLQ), so the
/// `metrics.rs` quarantine-cause enumeration is deliberately unchanged.
pub const CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT: &str = "no_eligible_key_at_created_at";

/// Lane token for the `/sync/push` `deletions[]` subcollection. Shared by both
/// receive funnels and by the Layer-2 refusal prose (#2488) so the string that
/// selects the delete-lane wording cannot drift from the string the funnels pass.
/// Bound to the L0 SSOT constant (`pub const` preserves `doc-symbol-anchors`
/// and `certification_scope_8262_pins.json` verbatim).
pub const LANE_DELETIONS: &str = crate::models::layer_consts::LANE_DELETIONS;

/// #2478 — lane token for the `/sync/push` `pendings[]` subcollection (the
/// inbound governance-row upsert), distinct from [`LANE_PENDING_DECISIONS`]
/// because refusing an INJECTION and refusing an EXECUTION are different
/// operator remedies and must not share a log line.
pub const LANE_PENDINGS: &str = "pendings";

/// #2478 — lane token for the NON-destructive arms of the `/sync/push`
/// `pending_decisions[]` subcollection (`store` / `promote` / `reflect`).
pub const LANE_PENDING_DECISIONS: &str = "pending_decisions";

/// #2478 — lane token for the DESTRUCTIVE arm of `pending_decisions[]`.
///
/// Split from [`LANE_PENDING_DECISIONS`] for one reason only:
/// [`layer2_unscoped_peer_authorized`] selects its `scope_note` prose from the
/// lane token, and the #2488 lesson is that a destructive lane must never be
/// refused with the write-lane wording ("your write scope would be unbounded")
/// — an operator reading that about a hard `DELETE` is being told the wrong
/// thing. Approving a `delete`-typed pending action reaches `storage::delete`
/// exactly as `deletions[]` does, so it takes the same prose.
pub const LANE_PENDING_DECISION_DELETE: &str = "pending_decisions (delete)";

/// #2479 — lane token for the `/sync/push` `namespace_meta[]` subcollection
/// (the inbound governance-STANDARD bind / re-parent).
pub const LANE_NAMESPACE_META: &str = "namespace_meta";

/// #2479 — lane token for the DESTRUCTIVE `/sync/push` `namespace_meta_clears[]`
/// subcollection. Kept distinct from [`LANE_NAMESPACE_META`] because clearing a
/// standard is a bare `DELETE FROM namespace_meta` that DISARMS a namespace's
/// governance (absent policy resolves permissive, the allow-on-silence default),
/// which is a different operator remedy from a refused bind — and because
/// [`lane_is_destructive`] must give it the destructive refusal prose.
pub const LANE_NAMESPACE_META_CLEARS: &str = "namespace_meta_clears";

/// Gate 1 — `/sync/push` `memories[]` subcollection.
pub const LANE_MEMORIES: &str = "memories";

/// Gate 1 — embeddings ride memories; no standalone apply.
pub const LANE_EMBEDDINGS: &str = "embeddings";

/// Gate 1 / #2489 — `/sync/push` `links[]` subcollection (endpoint-namespace confined).
pub use crate::models::layer_consts::LANE_LINKS;

/// Gate 1 / #2489 — `/sync/push` `signals[]` subcollection (claimed-namespace confined).
pub const LANE_SIGNALS: &str = "signals";

/// Gate 1 / #2649 — `/sync/push` `action_transitions[]` (crypto + namespace).
pub const LANE_ACTION_TRANSITIONS: &str = "action_transitions";

/// Gate 1 / #2650 — `/sync/push` `checkpoints[]` (crypto + namespace).
pub use crate::models::layer_consts::LANE_CHECKPOINTS;

/// #10646 (`G-02` Wave 2A) — `/sync/push` `rewind_intents[]` (Ed25519-signed fleet control).
pub const LANE_REWIND_INTENTS: &str = "rewind_intents";

/// #10646 (`G-02` Wave 2A) — `/sync/push` `fleet_record_stops[]` (Ed25519-signed fleet control).
pub const LANE_FLEET_RECORD_STOPS: &str = "fleet_record_stops";

/// #10830 (`NHI-P1-6`) — `/sync/push` & `/sync/since` `lineage_records[]`
/// (predecessor/guardian-signed `agent_lineage` key-succession records).
pub const LANE_LINEAGE_RECORDS: &str = "lineage_records";

/// Gate 1 — `/sync/push` `archives[]`.
pub use crate::models::layer_consts::LANE_ARCHIVES;

/// Gate 1 — `/sync/push` `restores[]`.
pub use crate::models::layer_consts::LANE_RESTORES;

/// Whether `lane` names a funnel whose refusal prose must describe a
/// DESTRUCTIVE effect rather than a write.
///
/// One predicate rather than an `==` at the branch so that adding a third
/// destructive lane is a single edit here and cannot silently inherit the
/// write-lane wording (#2478, extending the #2488 prose fix).
pub(super) fn lane_is_destructive(lane: &str) -> bool {
    matches!(
        lane,
        LANE_DELETIONS | LANE_PENDING_DECISION_DELETE | LANE_NAMESPACE_META_CLEARS
    )
}

/// The GLOBAL namespace standard's key — the row
/// `crate::storage::build_namespace_chain` unconditionally prepends to the
/// inheritance chain of EVERY namespace in the substrate.
///
/// Declared here (rather than re-spelled at each branch) because #2479's
/// Amendment E turns it into a security-relevant token: a `namespace_meta` row
/// on this key is not one namespace's policy, it is the substrate-wide default.
pub const GLOBAL_STANDARD_NAMESPACE: &str = "*";

/// The one `allowed_namespaces` pattern that means "this peer may act in EVERY
/// namespace" — the deliberate per-peer allow-all the #2447/#2497 docs name as
/// the recovery for an over-tight scope.
///
/// `crate::peer_attestation::glob_match` gives it that meaning; this
/// const exists so #2479's Amendment E can test for the pattern LITERALLY (see
/// [`peer_scope_is_allow_all`]) instead of asking `namespace_allowed` whether the
/// peer may write the namespace `*`, which is the very question that is unsafe.
pub const ALLOW_ALL_NAMESPACE_PATTERN: &str = "**";

/// #2488 — distinguishable refusal cause for a federated deletion that was
/// refused because the target row's namespace could not be RESOLVED, as opposed
/// to resolved-and-out-of-scope.
///
/// Both dispositions increment the same `skipped` counter in a 200 response, so
/// without a cause token an operator cannot tell "your peer lacks scope" (fix
/// the config) from "this node cannot resolve that row" (an un-erasable row —
/// investigate the storage). Emitted as the `cause` field on the refusal WARN
/// and classified by `crate::push_dlq::classify_quarantine_cause`,
/// following the [`CAUSE_UNENROLLED_AUTHOR_STRICT`] precedent.
pub const CAUSE_NAMESPACE_PROBE_UNRESOLVABLE: &str = "namespace_probe_unresolvable";

/// #2536 — suffix appended to `namespace` to form the concrete deep-descendant
/// probe. Two extra segments so single-level `prefix/*` patterns (which match
/// exactly one child segment) fail, while `prefix/**` and `**` succeed.
pub const NAMESPACE_META_DESCENDANT_PROBE_SUFFIX: &str = "/__ai_memory_2536_desc/deep";
