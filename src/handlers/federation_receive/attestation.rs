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
pub(in crate::handlers) fn resolve_inbound_attribution(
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
pub(in crate::handlers) fn inbound_claim_is_write_attested(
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
pub(in crate::handlers) fn resolve_inbound_decider(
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
pub(in crate::handlers) fn signal_wire_signature_forged(sig: &crate::models::Signal) -> bool {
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
pub(in crate::handlers) fn signal_author_authorized(
    sig: &crate::models::Signal,
    sender_agent_id: &str,
    attest_cfg: &PeerAttestationConfig,
    peer_id: Option<&str>,
    require_signal_sig: bool,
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
    // Layer 2 — opt-in strict author-signature against the enrolled key.
    if require_signal_sig {
        let verified = crate::identity::verify::lookup_peer_public_key(&sig.from_agent)
            .is_some_and(|key| crate::signals::verify_with_key(sig, key.as_bytes()));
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

/// #3464 — adapt a timestamp-specific registry lookup to the federation
/// verifier without weakening the existing #2865 key-directory fallback.
///
/// Once any v97 history exists it is authoritative: a timestamp miss (for
/// example, a revoked interval) returns no key, and neither the different
/// current flat key nor an unversioned key-directory entry may replace it.
/// Only a legacy identity with ZERO history rows may use its flat key and then
/// the operator-enrolled key directory as the existing miss-only fallback.
///
/// Backend/corruption errors are noisy and yield no key. The federation data
/// lane then truthfully downgrades or rejects under strict mode; it can never
/// silently upgrade an unverifiable row.
pub(crate) fn historical_author_key_or_warn<E: std::fmt::Display>(
    lookup: Result<crate::storage::AttestationPubkeyAt, E>,
    attribute_agent: &str,
) -> Option<crate::storage::AttestationPubkeyAt> {
    match lookup {
        Ok(resolved) if resolved.history_exists => {
            // History is authoritative even on a timestamp MISS. Falling back
            // to the flat/current key (or key-dir) here would let a rotation
            // rewrite the verifier for an older signed envelope.
            Some(resolved)
        }
        Ok(mut resolved) => {
            let registry_key = resolved.candidate_pubkeys_b64.pop();
            resolved.candidate_pubkeys_b64 =
                resolve_author_bound_key(registry_key, attribute_agent)
                    .into_iter()
                    .collect();
            Some(resolved)
        }
        Err(e) => {
            tracing::warn!(
                "federation: timestamp-specific bound-key lookup FAILED for \
                 {attribute_agent}: {e} \
                 — treating as unenrolled for this row (it can only land `claimed` / be \
                 quarantined, never mis-attested), with NO unversioned fallback. Check \
                 database health and key-history integrity (#3145/#3464)."
            );
            // Preserve a fail-closed, no-fallback sentinel. Callers reach this
            // helper only for a well-shaped presented signature, so an empty
            // authoritative candidate set refuses that row rather than
            // silently downgrading it or consulting the key directory.
            Some(crate::storage::AttestationPubkeyAt {
                candidate_pubkeys_b64: Vec::new(),
                history_exists: true,
            })
        }
    }
}

/// Strip and loudly report a peer-carried `_agents` public-key binding.
///
/// Federation can transport registration data, but it cannot manufacture the
/// target agent's possession/lineage witness.  The v97 database trigger is the
/// atomic enforcement backstop; doing this before persistence makes the
/// refused trust claim visible to operators and keeps both JSON mirrors clean.
pub(crate) fn strip_federated_pubkey_binding_or_warn(mem: &mut Memory) {
    if crate::storage::strip_unproven_agent_pubkey_binding(mem) {
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %mem.id,
            "federated _agents public-key binding stripped: peer transport is not proof of possession or lineage (#3464)"
        );
    }
}

/// #2865 — resolve an unversioned/legacy federation author key: DB registry
/// first, then the operator-enrolled key directory as a miss-only fallback.
///
/// v97 callers must reach this only through [`historical_author_key_or_warn`],
/// which forbids this fallback once any timestamped history exists.
#[must_use]
pub fn resolve_author_bound_key(
    registry_key: Option<String>,
    attribute_agent: &str,
) -> Option<String> {
    use base64::Engine as _;
    registry_key.or_else(|| {
        crate::identity::verify::lookup_peer_public_key(attribute_agent)
            .map(|vk| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.to_bytes()))
    })
}

/// Test seam for [`resolve_author_bound_key`] taking an explicit key
/// directory (mirrors the [`crate::identity::verify::lookup_peer_public_key`]
/// / `lookup_peer_public_key_in` pairing) so a regression test can populate a
/// tempdir key-dir without touching the operator's real key store or mutating
/// `AI_MEMORY_KEY_DIR`.
#[must_use]
pub fn resolve_author_bound_key_in(
    registry_key: Option<String>,
    attribute_agent: &str,
    key_dir: &std::path::Path,
) -> Option<String> {
    use base64::Engine as _;
    registry_key.or_else(|| {
        crate::identity::verify::lookup_peer_public_key_in(attribute_agent, key_dir)
            .map(|vk| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.to_bytes()))
    })
}

/// #1464 (v0.8.0) — per-write CONTENT attestation on the federation receive
/// path. The ATTRIBUTION lane ([`resolve_inbound_attribution`]) resolves
/// WHO a relayed memory is attributed to; this resolves WHETHER the relayed
/// CONTENT is cryptographically attested to that author.
///
/// When the relayed memory carries a base64 detached Ed25519 signature in
/// `metadata.write_signature`, it is verified — through the same store-path
/// [`crate::identity::attest::stamp_attestation`] gate (#626), which
/// recomputes `sha256(content)` over the PERSISTED content bytes (never
/// trusting a presented digest) and re-derives the canonical `SignableWrite`
/// envelope — against the attributed author's locally ENROLLED Ed25519 key
/// (`bound_pubkey_b64`, resolved per-backend by the caller). A valid
/// signature upgrades the row to `attest_level=agent_attested`; an unsigned
/// relayed write keeps `attest_level=claimed` (the documented accept-and-flag
/// data-lane posture). `agent_attested` commits to the six `SignableWrite`
/// fields ONLY (agent_id, namespace, title, kind, created_at,
/// sha256(content)) — NOT tags/priority/metadata.
///
/// Composition rules (the data-lane security semantics, single-sourced here
/// so both the sqlite and postgres receive paths behave identically):
/// - **Re-attributed rows are skipped.** When an unauthorized third-party
///   claim was already downgraded to `claimed` + re-attributed to the sender
///   by [`resolve_inbound_attribution`] (`original_claim != attribute_agent`),
///   a signature minted by the *original* claimant must NOT be checked
///   against the re-attributed sender (it would spuriously read as forged).
///   The row already correctly landed `claimed`; leave it.
/// - **Strict mode is third-party-only.** `require_write_sig_env`
///   (`AI_MEMORY_FED_REQUIRE_WRITE_SIG`, default ON at v1.0.0 per
///   `FED_REQUIRE_WRITE_SIG_DEFAULT` — #1801->#1954; `=0` reverts) is honored only for a
///   HONORED third-party relayed claim (`attribute_agent != sender_agent_id`);
///   self-authored relays stay faith-based (already gated by the #238
///   envelope attestation + #29 signature + #30 nonce + #43 enrollment), so a
///   strict operator never bricks self-authored replication.
///
/// On the honored path this re-stamps `attest_level` from WHAT WE VERIFIED,
/// overriding any peer-asserted `attest_level` in the inbound metadata (a
/// peer cannot self-assert `agent_attested`).
///
/// # Errors
///
/// Returns `Err` when a presented signature is forged/malformed, or when
/// strict mode requires a signature that is absent/unverifiable for a honored
/// third-party claim. The caller rejects (skips) that single memory without
/// aborting the batch. 5-agent vote (`4d3ea1c5`).
pub(in crate::handlers) fn apply_inbound_write_attestation(
    to_insert: &mut Memory,
    attribute_agent: &str,
    sender_agent_id: &str,
    original_claim: Option<&str>,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
    require_write_sig_env: bool,
) -> anyhow::Result<()> {
    // Skip re-attributed rows — the original claimant's signature would not
    // verify against the re-attributed sender, and the row already correctly
    // landed `claimed`.
    if original_claim.is_some_and(|c| c != attribute_agent) {
        return Ok(());
    }
    let presented_sig: Option<Vec<u8>> = match to_insert
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
    {
        None => None,
        Some(serde_json::Value::String(encoded)) => {
            use base64::Engine as _;
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(encoded.trim())
                    .map_err(|_| anyhow::anyhow!("presented write_signature is not base64"))?,
            )
        }
        Some(_) => anyhow::bail!("presented write_signature must be a base64 string"),
    };
    // Strict requirement applies only to HONORED third-party relayed claims.
    let require = require_write_sig_env && attribute_agent != sender_agent_id;
    crate::identity::attest::stamp_historical_attestation(
        to_insert,
        attribute_agent,
        resolved_pubkeys,
        presented_sig.as_deref(),
        require,
    )
    .map(|_| ())
}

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

/// #2715 (CB-11 / B-4, data-integrity/federation) — attested apply-gate for the
/// federation PULL paths (the `serve` catch-up puller
/// [`crate::federation::receive::catchup_once_with_store`] + the `sync-daemon`
/// [`crate::daemon_runtime::sync_cycle_once`]), the read-direction sibling of the
/// `/sync/push` per-write content-attestation gate ([`apply_inbound_write_attestation`]).
///
/// Both pullers previously applied pulled rows with only a namespace check and
/// NO content attestation — a forged `metadata.write_signature` that the push
/// receive path would REJECT was silently accepted through the pull door, and
/// every row landed with whatever `attest_level` the wire asserted. This closes
/// that bypass with the SAME cryptographic core the push path uses.
///
/// A pulled row is applied by the AUTHOR's own claim: unlike push there is no
/// distinct #238-attested relayer (`sender_agent_id`) on the `/sync/since` GET
/// response, so we verify the presented signature against the CLAIMED author and
/// pass `sender == author`, which makes the strict-flip's honored-third-party
/// REFUSAL inert here (it only fires for a relayer honoring someone else's
/// claim). This gate's job is therefore FORGERY REJECTION + honest
/// `attest_level`, never a self-authored-relay brick:
///   - a presented signature that does NOT verify against the author's enrolled
///     key → `Err` → refuse (skip the row, fail-closed — the durable text on the
///     peer is unchanged and re-pull is harmless);
///   - a signature that verifies → `agent_attested`;
///   - no signature, or an author with no locally-enrolled key → `claimed`
///     (DEGRADE, never corrupt — the pull direction has no attested relayer to
///     hold accountable, so an unsigned row is accepted-and-flagged).
///
/// The caller resolves `author_bound_key` from the destination's v97 history
/// at `mem.created_at` through [`historical_author_key_or_warn`]. This keeps
/// SQLite and PostgreSQL pulls backend-uniform and permits the older key-dir
/// fallback only for a truly history-less legacy identity. No `.is_ok()` /
/// `if let Ok` is used as a security predicate — a forged signature is an
/// explicit `Err` that returns `false`.
///
/// #2340 (FBL-32) — redacts to the TO-BE-PERSISTED form FIRST so the attestation
/// verifies + stamps over exactly the bytes the storage funnel
/// (`insert_if_newer` / `apply_remote_memory`, which both secret-screen-degrade
/// on the receive path) will persist; a stale cross-mode `write_signature` is
/// dropped inside the redactor and the row lands honestly `claimed` instead of a
/// false `agent_attested`.
///
/// Wave-2 B4 — author-less rows (no `metadata.agent_id`) still receive-redact
/// before apply. Omitting `agent_id` must not skip the secret screen, and a
/// peer cannot self-assert `agent_attested` with no author to verify against
/// (AttestLevel is Claimed | AgentAttested only; LWW `attest_rank` would
/// otherwise let an author-less catchup row beat a claimed local twin).
/// Author-less rows are still applied (`true`) — there is no owner claim to
/// verify, matching the #2715 degrade-never-corrupt pull model.
///
/// Returns `true` when the (now-attested) row may be applied, `false` when it
/// must be skipped.
#[must_use]
pub(crate) fn attest_inbound_pull_memory(
    mem: &mut Memory,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
) -> bool {
    attest_inbound_pull_memory_with_policy(
        mem,
        resolved_pubkeys,
        crate::federation::receive_auth::require_write_sig_enabled(),
    )
}

/// #10646 G-04 — policy-explicit twin of [`attest_inbound_pull_memory`]:
/// under `require_write_sig = true` (default v1.0.0 posture), an author-less
/// pulled row fails closed (`false`) after Wave-2 B4 secret redaction; under
/// `require_write_sig = false` (staged rollout), it downgrades any
/// self-asserted `agent_attested` to `claimed` and returns `true` so the
/// caller can apply [`maybe_quarantine_unattributed`].
#[must_use]
pub(crate) fn attest_inbound_pull_memory_with_policy(
    mem: &mut Memory,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
    require_write_sig: bool,
) -> bool {
    // Capture the claimed author BEFORE redaction so a credential-shaped
    // `agent_id` (pathological) still attests against the presented claim;
    // the screen may rewrite the stored leaf. Wave-2 B4: do NOT return
    // before the screen — omitting agent_id must not skip redaction.
    let author = mem
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    // #2340 — redact BEFORE verify/stamp so the attestation commits over
    // the persisted bytes (see fn docs). Also runs for author-less rows.
    crate::federation::receive_auth::redact_inbound_before_attestation(mem);
    let Some(author) = author else {
        // #10646 G-04 — fail-closed on author-less pulled rows when per-write
        // signatures are required (closes the pull catch-up author-less bypass).
        if require_write_sig {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                memory_id = %mem.id,
                "federation pull: author-less inbound memory refused under \
                 AI_MEMORY_FED_REQUIRE_WRITE_SIG=1 (#10646 G-04); skipping row"
            );
            return false;
        }
        // Staged rollout (require_write_sig=false): never land a peer-asserted
        // `agent_attested` (ERRORS-09: illegal state).
        if row_is_agent_attested(mem) {
            if let Some(obj) = mem.metadata.as_object_mut() {
                obj.insert(
                    crate::models::field_names::ATTEST_LEVEL.to_string(),
                    serde_json::Value::String(
                        crate::identity::verify::AttestLevel::Claimed
                            .as_str()
                            .to_string(),
                    ),
                );
            }
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                memory_id = %mem.id,
                "federation pull: author-less inbound self-asserted \
                 agent_attested — downgraded to claimed (Wave-2 B4)"
            );
        }
        return true;
    };
    match apply_inbound_write_attestation(
        mem,
        &author,
        &author,
        None,
        resolved_pubkeys,
        require_write_sig,
    ) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(
                target: ATTESTATION_TRACE_TARGET,
                memory_id = %mem.id,
                author = %author,
                error = %e,
                "federation pull: per-write content attestation failed — refusing \
                 forged/unverifiable inbound memory (#2715 B-4); skipping this row, \
                 the batch survives and re-pull is harmless"
            );
            false
        }
    }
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

/// Apply every signed-field mutation required at the federation pull boundary
/// before a caller resolves timestamped key history.
///
/// The subsequent attestation helper repeats the redaction idempotently, but
/// exposing this pre-lookup step prevents an unsigned/malformed or stripped
/// row from parsing attacker-controlled `created_at` through the history
/// resolver when no cryptographic verification can occur.
pub(crate) fn sanitize_inbound_pull_memory(mem: &mut Memory) {
    strip_federated_pubkey_binding_or_warn(mem);
    normalise_inbound_node_local_overlay_or_warn(mem);
    crate::federation::receive_auth::redact_inbound_before_attestation(mem);
}

/// Boids item 3 R2.3 (#3266, ruling tmux-22) — the receive-gate normalisation
/// of a node-local containment overlay, shared by EVERY inbound federation
/// funnel: the `/sync/push` write lane on both backends (called before the
/// #1948 route-IN verdict [`maybe_quarantine_unattributed`]) and the pull /
/// catch-up lanes (via [`sanitize_inbound_pull_memory`]). A wire
/// `contaminated` / `quarantined` lifecycle lands `open` and a wire
/// `metadata.contamination` marker is dropped
/// ([`crate::models::crdt_merge::normalise_inbound_node_local_overlay`]). The
/// send lanes never ship a hidden row, so a wire overlay is abnormal: WARN with
/// identifying fields only (never content).
pub(crate) fn normalise_inbound_node_local_overlay_or_warn(mem: &mut Memory) {
    let wire_state = mem.lifecycle_state;
    if crate::models::crdt_merge::normalise_inbound_node_local_overlay(mem) {
        tracing::warn!(
            target: ATTESTATION_TRACE_TARGET,
            memory_id = %mem.id,
            namespace = %mem.namespace,
            wire_lifecycle_state = %wire_state.as_str(),
            "federation receive: normalised a node-local containment overlay on an \
             inbound row (lifecycle -> open when contaminated/quarantined; \
             metadata.contamination dropped) — containment is node-local and never \
             adopted from the wire (#3266 item 3 R2.3)"
        );
    }
}

/// v1.0.0 R19/A3 (#1948, decision `560c8007`) — route-IN quarantine of a
/// provenance-less inbound relayed memory (write boundary only).
///
/// Call AFTER [`apply_inbound_write_attestation`] has stamped `attest_level`.
/// When `quarantine_enabled`
/// (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`, resolved by
/// [`crate::federation::receive_auth::quarantine_unattributed_enabled`], off on
/// `singleton`/`team` unless set, forced on for `federated`/`hive`/`production`,
/// #2967) AND the row did NOT reach
/// [`crate::models::AttestLevel::AgentAttested`] (i.e. it landed `claimed` — no
/// verified per-write content signature), the row's `lifecycle_state` is set to
/// [`crate::models::LifecycleState::Quarantined`].
///
/// The row is still STORED (the bytes converge — CRDT-safe); only this node's
/// local read/egress view hides it via the fail-closed
/// [`crate::models::lifecycle_visible_clause`] allow-list, until a route-out
/// dequarantine (attest upgrade or operator). With the knob off (`singleton`/`team`
/// unless set) this is a byte-identical no-op (the pre-#1948 accept-visible
/// posture). Honest caveat:
/// a quarantined row does not relay onward (black-hole until dequarantine).
pub(crate) fn maybe_quarantine_unattributed(to_insert: &mut Memory, quarantine_enabled: bool) {
    if !quarantine_enabled {
        return;
    }
    if !row_is_agent_attested(to_insert) {
        to_insert.lifecycle_state = crate::models::LifecycleState::Quarantined;
        // #2966 (L6 5-agent vote 4d3ea1c5) — the pre-#2966 code flipped the
        // row to Quarantined and emitted NOTHING while /sync/push returned
        // 200 (the #2444 silent-hide anti-pattern). Make the black-hole
        // observable: one metric increment per quarantined row + a WARN
        // naming id/namespace/agent_id ONLY (never content or secrets). The
        // attributed author is the row's claimed `metadata.agent_id`.
        crate::metrics::inc_fed_quarantined_unattributed();
        let agent_id = to_insert
            .metadata
            .get(crate::META_KEY_AGENT_ID)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        tracing::warn!(
            target: "federation.quarantine.unattributed",
            id = %to_insert.id,
            namespace = %to_insert.namespace,
            agent_id = %agent_id,
            "sync_push: quarantined provenance-less inbound relayed memory \
             (AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED #123 / #1948) — stored \
             lifecycle_state=quarantined, hidden from local reads until \
             dequarantine-on-attest or operator dequarantine (#2966)"
        );
    }
}

/// Whether a memory's stamped `metadata.attest_level` is
/// [`crate::models::AttestLevel::AgentAttested`] — i.e. its per-write content
/// signature verified against the attributed author's enrolled key. Shared by
/// the route-IN quarantine ([`maybe_quarantine_unattributed`]) and route-OUT
/// dequarantine-on-attest decisions (#1948).
pub(in crate::handlers) fn row_is_agent_attested(mem: &Memory) -> bool {
    mem.metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str())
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
pub(in crate::handlers) fn attest_dequarantine_target<'a>(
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
