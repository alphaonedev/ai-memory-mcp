// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0–L4 inbound federation pull/receive attestation and containment
//! helpers, moved from `src/handlers/federation_receive/attestation.rs` (L5)
//! so `federation` (L4) never imports upward into `handlers` (`#10749` Batch
//! `3A-3c`).
//!
//! Re-exported verbatim by `src/handlers/federation_receive/attestation.rs`.

use crate::models::Memory;
use crate::wire_consts::ATTESTATION_TRACE_TARGET;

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
pub fn historical_author_key_or_warn<E: std::fmt::Display>(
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
pub fn strip_federated_pubkey_binding_or_warn(mem: &mut Memory) {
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
/// path.
///
/// # Errors
///
/// Returns `Err` when a presented signature is forged/malformed, or when
/// strict mode requires a signature that is absent/unverifiable for an honored
/// third-party claim. The caller rejects (skips) that single memory without
/// aborting the batch. 5-agent vote (`4d3ea1c5`).
pub fn apply_inbound_write_attestation(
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

/// Apply per-write content attestation to an inbound pulled memory using the
/// current `AI_MEMORY_FED_REQUIRE_WRITE_SIG` policy.
///
/// Returns `true` when the (now-attested) row may be applied, `false` when it
/// must be skipped.
#[must_use]
pub fn attest_inbound_pull_memory(
    mem: &mut Memory,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
) -> bool {
    attest_inbound_pull_memory_with_policy(
        mem,
        resolved_pubkeys,
        crate::receive_auth::require_write_sig_enabled(),
    )
}

/// #10646 G-04 — policy-explicit twin of [`attest_inbound_pull_memory`]:
/// under `require_write_sig = true` (default v1.0.0 posture), an author-less
/// pulled row fails closed (`false`) after Wave-2 B4 secret redaction; under
/// `require_write_sig = false` (staged rollout), it downgrades any
/// self-asserted `agent_attested` to `claimed` and returns `true` so the
/// caller can apply [`maybe_quarantine_unattributed`].
#[must_use]
pub fn attest_inbound_pull_memory_with_policy(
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
    crate::receive_auth::redact_inbound_before_attestation(mem);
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

/// Apply every signed-field mutation required at the federation pull boundary
/// before a caller resolves timestamped key history.
pub fn sanitize_inbound_pull_memory(mem: &mut Memory) {
    strip_federated_pubkey_binding_or_warn(mem);
    normalise_inbound_node_local_overlay_or_warn(mem);
    crate::receive_auth::redact_inbound_before_attestation(mem);
}

/// Boids item 3 R2.3 (#3266, ruling tmux-22) — receive-gate normalisation of a
/// node-local containment overlay, shared by every inbound federation funnel.
pub fn normalise_inbound_node_local_overlay_or_warn(mem: &mut Memory) {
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
pub fn maybe_quarantine_unattributed(to_insert: &mut Memory, quarantine_enabled: bool) {
    if !quarantine_enabled {
        return;
    }
    if !row_is_agent_attested(to_insert) {
        to_insert.lifecycle_state = crate::models::LifecycleState::Quarantined;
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
/// [`crate::identity::verify::AttestLevel::AgentAttested`].
pub fn row_is_agent_attested(mem: &Memory) -> bool {
    mem.metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str())
}

/// `#10830` (`STD2-NHI-P0-1`) — scrub wire `metadata.corroboration` and enforce
/// `cap_non_operator_writes` for non-operator inbound federation authors after
/// attestation has resolved. Only an attested operator principal bypasses caps.
pub fn apply_inbound_corroboration_caps(
    mem: &mut Memory,
    attributed_author: &str,
    author_is_admin: bool,
    mid_ttl_secs: Option<i64>,
) {
    let is_attested_operator = row_is_agent_attested(mem) && author_is_admin;
    let policy = ai_memory_store_sqlite::corroboration::active_corroboration_config();
    let now = chrono::Utc::now();
    let _ = ai_memory_store_sqlite::corroboration::apply_create_corroboration_policy(
        mem,
        attributed_author,
        is_attested_operator,
        policy,
        mid_ttl_secs,
        &now,
    );
    // #10830 (`STD2-NHI-P0-1`) — an untrusted federation peer can forge wire
    // `confidence_source = "calibrated"` to bypass the `CallerProvided`-only
    // clamp inside `apply_create_corroboration_policy`. Clamp `mem.confidence`
    // unconditionally for non-operator inbound writes.
    if !is_attested_operator
        && policy.cap_non_operator_writes
        && mem.confidence > policy.non_operator_max_confidence
    {
        mem.confidence = policy.non_operator_max_confidence;
    }
}
