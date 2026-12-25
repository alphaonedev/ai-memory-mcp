// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0–L4 inbound federation pull/receive attestation and containment
//! helpers, moved from `src/handlers/federation_receive/attestation.rs` (L5)
//! so `federation` (L4) never imports upward into `handlers` (`#10749` Batch
//! `3A-3c`).
//!
//! Re-exported verbatim by `src/handlers/federation_receive/attestation.rs`.

use crate::models::Memory;
use crate::peer_attestation::PeerAttestationConfig;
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
        Ok(resolved) if resolved.history_exists => Some(resolved),
        Ok(mut resolved) => {
            let registry_key = resolved.candidate_pubkeys_b64.pop();
            resolved.candidate_pubkeys_b64 =
                resolve_author_bound_key(registry_key, attribute_agent)
                    .into_iter()
                    .filter(|k| !resolved.revoked_pubkeys_b64.iter().any(|r| r == k))
                    .collect();
            Some(resolved)
        }
        Err(e) => {
            const M_HIST_ERR: &str =
                "federation: timestamp-specific bound-key lookup FAILED (#3145/#3464)";
            tracing::warn!(agent = %attribute_agent, error = %e, "{M_HIST_ERR}");
            Some(crate::storage::AttestationPubkeyAt {
                candidate_pubkeys_b64: Vec::new(),
                revoked_pubkeys_b64: Vec::new(),
                history_exists: true,
            })
        }
    }
}

/// Strip and loudly report a peer-carried `_agents` public-key binding.
pub fn strip_federated_pubkey_binding_or_warn(mem: &mut Memory) {
    if crate::storage::strip_unproven_agent_pubkey_binding(mem) {
        const M_STRIP_PK: &str = "federated _agents public-key binding stripped: peer transport is not proof of possession or lineage (#3464)";
        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "{M_STRIP_PK}");
    }
}

/// #2865 — resolve an unversioned/legacy federation author key: DB registry
/// first, then the operator-enrolled key directory as a miss-only fallback.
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

/// Test seam for [`resolve_author_bound_key`] taking an explicit key directory.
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

/// #1464 / #2863 / #10830 (`SEC-P0-3`) — resolve the quota and ownership
/// attribution for an inbound federated memory (shared by `/sync/push` AND
/// `/sync/since` pull catch-up), gating the claimed `metadata.agent_id`
/// against `PeerScope::allowed_sender_agent_ids` unless cryptographically
/// attested via [`inbound_claim_is_write_attested`].
pub fn resolve_inbound_attribution(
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
        crate::identity::owner_stamp::ensure_stamped(&mut to_insert.metadata, sender_agent_id);
        return sender_agent_id.to_string();
    };
    if claimed == sender_agent_id {
        return claimed;
    }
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
    const M_REATTR: &str = "federation: peer not authorized to author as claimed agent_id (#1464); re-attributing row to sender";
    tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %to_insert.id, claimed_agent = %claimed, sender = %sender_agent_id, peer_id = %peer_id.unwrap_or(""), "{M_REATTR}");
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

/// #2863 — whether this inbound row's presented `metadata.write_signature`
/// verifies against `claimed_author`'s locally-enrolled key over the 6-field
/// `SignableWrite`. Fail-closed on absent/forged/unenrolled keys.
#[must_use]
pub fn inbound_claim_is_write_attested(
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

/// #1464 (v0.8.0) — per-write CONTENT attestation on the federation receive
/// path.
///
/// # Errors
///
/// Returns `Err` when a presented signature is forged/malformed, or when
/// strict mode requires a signature that is absent/unverifiable for an honored
/// third-party claim.
pub fn apply_inbound_write_attestation(
    to_insert: &mut Memory,
    attribute_agent: &str,
    sender_agent_id: &str,
    original_claim: Option<&str>,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
    require_write_sig_env: bool,
) -> anyhow::Result<()> {
    // On re-attribution (`SEC-P0-3`), strip any presented `write_signature`
    // and ensure `attest_level` stays `claimed` so a foreign or forged
    // signature is never persisted alongside the re-attributed sender.
    if original_claim.is_some_and(|c| c != attribute_agent) {
        if let Some(obj) = to_insert.metadata.as_object_mut() {
            obj.remove(crate::models::field_names::WRITE_SIGNATURE);
            obj.insert(
                crate::models::field_names::ATTEST_LEVEL.to_string(),
                serde_json::json!(crate::identity::verify::AttestLevel::Claimed.as_str()),
            );
        }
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

/// Apply per-write content attestation and peer attribution enforcement to an
/// inbound pulled memory using the current `AI_MEMORY_FED_REQUIRE_WRITE_SIG`
/// policy (`#10830` `SEC-P0-3`).
///
/// `peer_id` is the authenticated pull peer (never the row's self-claimed
/// author). Returns `true` when the row may be applied, `false` when it must
/// be skipped.
#[must_use]
pub fn attest_inbound_pull_memory(
    mem: &mut Memory,
    peer_id: &str,
    attest_cfg: &PeerAttestationConfig,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
) -> bool {
    attest_inbound_pull_memory_with_policy(
        mem,
        peer_id,
        attest_cfg,
        resolved_pubkeys,
        crate::receive_auth::require_write_sig_enabled(),
    )
}

/// #10646 G-04 / #10830 `SEC-P0-3` — policy-explicit twin of
/// [`attest_inbound_pull_memory`]:
/// 1. Redacts secret leaves before attestation so signatures verify over
///    persisted bytes.
/// 2. Refuses author-less pulled rows fail-closed under `require_write_sig = true`;
///    under `require_write_sig = false`, downgrades any self-asserted
///    `agent_attested` to `claimed`.
/// 3. Enforces [`resolve_inbound_attribution`] (`PeerScope::allowed_sender_agent_ids`)
///    against the authenticated `peer_id`.
/// 4. Passes `peer_id` (NOT `&author`) as `sender_agent_id` to
///    [`apply_inbound_write_attestation`] so `AI_MEMORY_FED_REQUIRE_WRITE_SIG=1`
///    enforces per-write signatures on honored third-party attributed memories.
#[must_use]
pub fn attest_inbound_pull_memory_with_policy(
    mem: &mut Memory,
    peer_id: &str,
    attest_cfg: &PeerAttestationConfig,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
    require_write_sig: bool,
) -> bool {
    let original_claim = mem
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    if let Err(refusal) = crate::receive_auth::redact_inbound_before_attestation(mem) {
        const M_PULL_SCREEN: &str = "federation pull: inbound memory refused by secret screen residual check (#10830 SEC-P1-1); skipping row";
        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, refusal = %refusal, "{M_PULL_SCREEN}");
        return false;
    }
    let Some(claimed_author) = original_claim else {
        if require_write_sig {
            const M_NO_AUTHOR: &str = "federation pull: author-less inbound memory refused under AI_MEMORY_FED_REQUIRE_WRITE_SIG=1 (#10646 G-04); skipping row";
            tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "{M_NO_AUTHOR}");
            return false;
        }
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
            const M_DOWNGRADE: &str = "federation pull: author-less inbound self-asserted agent_attested — downgraded to claimed (Wave-2 B4)";
            tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, "{M_DOWNGRADE}");
        }
        return true;
    };

    let has_presented_sig = mem
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .is_some_and(|v| !v.is_null());
    let claim_write_attested =
        inbound_claim_is_write_attested(mem, &claimed_author, resolved_pubkeys);
    // SECURITY.md / #8788 — a presented forged or malformed write_signature is
    // ALWAYS refused unconditionally; never launder it by re-attributing to
    // `peer_id` as `claimed`.
    if has_presented_sig && !claim_write_attested {
        const M_FORGED_PULL: &str = "federation pull: presented write_signature failed verification — refusing forged/malformed inbound memory (#8788/#10830)";
        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, author = %claimed_author, peer_id = %peer_id, "{M_FORGED_PULL}");
        return false;
    }
    let attribute_agent = resolve_inbound_attribution(
        mem,
        peer_id,
        attest_cfg,
        Some(peer_id),
        claim_write_attested,
    );
    let bound = if attribute_agent == claimed_author {
        resolved_pubkeys
    } else {
        None
    };

    match apply_inbound_write_attestation(
        mem,
        &attribute_agent,
        peer_id,
        Some(&claimed_author),
        bound,
        require_write_sig,
    ) {
        Ok(()) => true,
        Err(e) => {
            const M_PULL_FAIL: &str = "federation pull: per-write content attestation failed — refusing forged/unverifiable inbound memory (#2715/#10830)";
            tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, author = %attribute_agent, peer_id = %peer_id, error = %e, "{M_PULL_FAIL}");
            false
        }
    }
}

/// Apply every signed-field mutation required at the federation pull boundary
/// before a caller resolves timestamped key history.
///
/// # Errors
///
/// Propagates [`crate::secret_screen::ResidualRefusal`] fail-closed if the
/// inbound memory cannot be safely screened (`#10830` `SEC-P1-1`).
pub fn sanitize_inbound_pull_memory(
    mem: &mut Memory,
) -> Result<(), crate::secret_screen::ResidualRefusal> {
    strip_federated_pubkey_binding_or_warn(mem);
    normalise_inbound_node_local_overlay_or_warn(mem);
    crate::receive_auth::redact_inbound_before_attestation(mem)?;
    Ok(())
}

/// Boids item 3 R2.3 (#3266, ruling tmux-22) — receive-gate normalisation of a
/// node-local containment overlay, shared by every inbound federation funnel.
pub fn normalise_inbound_node_local_overlay_or_warn(mem: &mut Memory) {
    let wire_state = mem.lifecycle_state;
    if crate::models::crdt_merge::normalise_inbound_node_local_overlay(mem) {
        const M_NORM_OVL: &str =
            "federation receive: normalised node-local containment overlay on inbound row (#3266)";
        tracing::warn!(target: ATTESTATION_TRACE_TARGET, memory_id = %mem.id, namespace = %mem.namespace, wire_lifecycle_state = %wire_state.as_str(), "{M_NORM_OVL}");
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
        const M_QUAR: &str =
            "sync_push: quarantined provenance-less inbound relayed memory (#1948)";
        tracing::warn!(target: "federation.quarantine.unattributed", id = %to_insert.id, namespace = %to_insert.namespace, agent_id = %agent_id, "{M_QUAR}");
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

#[cfg(test)]
mod sec_p0_3_tests {
    use super::*;
    use crate::peer_attestation::PeerScope;
    use std::collections::HashMap;

    fn third_party_mem(author: &str) -> Memory {
        Memory {
            id: "mem-sec-p0-3".to_string(),
            namespace: "team/alpha".to_string(),
            title: "third party".to_string(),
            content: "body".to_string(),
            created_at: "2026-06-01T12:00:00+00:00".to_string(),
            metadata: serde_json::json!({ "agent_id": author }),
            ..Memory::default()
        }
    }

    #[test]
    fn sec_p0_3_pull_strict_write_sig_rejects_unsigned_third_party_claim() {
        let zero = PeerAttestationConfig::default();
        let mut mem = third_party_mem("ai:alice");
        assert!(
            !attest_inbound_pull_memory_with_policy(&mut mem, "peer-relay", &zero, None, true),
            "SEC-P0-3: unsigned third-party pulled row must be rejected when require_write_sig=true"
        );
    }

    #[test]
    fn sec_p0_3_pull_accepts_signed_third_party_and_self_authored() {
        let zero = PeerAttestationConfig::default();
        let author = "ai:alice-signed";
        let kp = crate::identity::keypair::generate(author).expect("keygen");
        let mut signed = third_party_mem(author);
        let sig = crate::identity::attest::sign_memory_write(&kp, &signed, author).expect("sign");
        use base64::Engine as _;
        signed.metadata.as_object_mut().expect("obj").insert(
            crate::models::field_names::WRITE_SIGNATURE.to_string(),
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(sig)),
        );
        let pubkeys = crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: vec![kp.public_base64()],
            history_exists: false,
            revoked_pubkeys_b64: Vec::new(),
        };
        assert!(
            attest_inbound_pull_memory_with_policy(
                &mut signed,
                "peer-relay",
                &zero,
                Some(&pubkeys),
                true,
            ),
            "validly signed third-party pulled row must pass strict write-sig"
        );
        assert!(row_is_agent_attested(&signed));
        assert_eq!(signed.metadata["agent_id"], author);

        // Self-authored by pull peer itself (author == peer_id) lands claimed without write_sig.
        let mut self_authored = third_party_mem("peer-relay");
        assert!(
            attest_inbound_pull_memory_with_policy(
                &mut self_authored,
                "peer-relay",
                &zero,
                None,
                true,
            ),
            "self-authored pulled row must pass as claimed"
        );
        assert_eq!(self_authored.metadata["attest_level"], "claimed");
    }

    #[test]
    fn sec_p0_3_pull_enforces_allowed_sender_agent_ids_attribution() {
        let mut peers = HashMap::new();
        peers.insert(
            "peer-relay".to_string(),
            PeerScope {
                allowed_sender_agent_ids: vec!["ai:allowed-author".to_string()],
                ..PeerScope::default()
            },
        );
        let cfg = PeerAttestationConfig::from_peers(peers);

        // Unauthorized third-party claim with a forged `write_signature` is
        // REFUSED unconditionally (#8788), never laundered by re-attribution.
        let mut forged = third_party_mem("ai:impersonated");
        forged.metadata["write_signature"] = serde_json::json!("forged-sig-bytes");
        assert!(!attest_inbound_pull_memory_with_policy(
            &mut forged,
            "peer-relay",
            &cfg,
            None,
            true,
        ));

        // Unauthorized unsigned third-party claim gets re-attributed to
        // peer-relay (`claimed`) under `SEC-P0-3`.
        let mut unauthorized = third_party_mem("ai:impersonated");
        assert!(attest_inbound_pull_memory_with_policy(
            &mut unauthorized,
            "peer-relay",
            &cfg,
            None,
            true,
        ));
        assert_eq!(unauthorized.metadata["agent_id"], "peer-relay");
        assert_eq!(unauthorized.metadata["attest_level"], "claimed");
        assert!(
            unauthorized.metadata.get("write_signature").is_none(),
            "re-attributed row must carry no write_signature"
        );

        // Authorized third-party claim without write_sig is rejected under strict mode.
        let mut authorized_unsigned = third_party_mem("ai:allowed-author");
        assert!(!attest_inbound_pull_memory_with_policy(
            &mut authorized_unsigned,
            "peer-relay",
            &cfg,
            None,
            true,
        ));
    }
}
