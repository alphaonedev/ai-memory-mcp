// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1558 batch 5 wave 3 — canonical `source` value stamped on rows
/// minted by [`consolidate`] (MCP `memory_consolidate` + the HTTP
/// power-consolidation handler pass it verbatim). Listed in
/// `validate::VALID_SOURCES`; one spelling, hoist-only.
pub const CONSOLIDATION_SOURCE: &str = "consolidation";

/// Consolidate multiple memories into one. Returns the new memory ID.
///
/// Hard-DELETEs the source memories and records their ids on the new
/// memory's `metadata.derived_from` (plus the source authors on
/// `metadata.consolidated_from_agents`). Provenance is stored as metadata
/// — NOT navigable `memory_links` edges — because a real edge to a source
/// would be FK `ON DELETE CASCADE`-killed the instant the source is
/// deleted (and the source is never archived, so it can't be pointed at).
/// Per #1784 these provenance keys are now immutable: a later
/// `update` / dedup metadata overwrite preserves them (existing-wins,
/// like `agent_id`) instead of silently dropping them. The pointer is
/// inherently non-navigable (its targets no longer exist) by design.
///
/// # Covenant clause 1 (#2121)
///
/// `substrate_authored` keys the `metadata.why_trace` substrate stamp on
/// the write's AUTHENTICATED ORIGIN, exactly like `SqliteStore::store` /
/// `reflect` key on `CallerContext::bypass_visibility`. `memory_consolidate`
/// is an ordinary tenant-callable MCP/HTTP/CLI tool whose `summary` is
/// VERBATIM caller content, so an unconditional stamp let a zero-privilege
/// tenant defeat `AI_MEMORY_REQUIRE_WHY_TRACE=1` through this funnel
/// (#2121 HIGH). Only the internal curator/autonomy principal passes
/// `true`; every caller-origin surface passes `false` and the candidate is
/// gated below — merged metadata that inherits a `why_trace` from a source
/// clears the gate (a consolidation is a derivation over already-gated
/// rows), while a why_trace-less tenant consolidate is REFUSED under
/// enforce.
#[allow(clippy::too_many_arguments)]
pub fn consolidate(
    conn: &Connection,
    ids: &[String],
    title: &str,
    summary: &str,
    namespace: &str,
    tier: &Tier,
    source: &str,
    consolidator_agent_id: &str,
    substrate_authored: bool,
) -> Result<String> {
    consolidate_with_expected_versions(
        conn,
        ids,
        title,
        summary,
        namespace,
        tier,
        source,
        consolidator_agent_id,
        substrate_authored,
        None,
    )
}

/// Consolidate only if every source still has the version used to summarize it.
/// `expected_versions`, when present, must be aligned one-for-one with `ids`.
/// The comparison and all mutations share the immediate write transaction.
///
/// # Errors
/// Returns a version conflict for stale inputs and propagates storage errors.
#[allow(clippy::too_many_arguments)]
pub fn consolidate_with_expected_versions(
    conn: &Connection,
    ids: &[String],
    title: &str,
    summary: &str,
    namespace: &str,
    tier: &Tier,
    source: &str,
    consolidator_agent_id: &str,
    substrate_authored: bool,
    expected_versions: Option<&[i64]>,
) -> Result<String> {
    crate::validate::validate_content(summary)?;
    if let Some(versions) = expected_versions {
        anyhow::ensure!(
            versions.len() == ids.len(),
            "source version count must match source ids"
        );
    }
    // #1955 R45 — record-stop fence for the consolidate funnel.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #3014 — a TENANT consolidate is a memory-creating write (it mints a
    // fresh attributable row from verbatim caller content), so it crosses the
    // attestation posture like `store`. consolidate presents no caller
    // signature, so under global-strict attestation it cannot attest and is
    // REFUSED (before any write). Substrate / curator consolidates
    // (`substrate_authored`, the SAL `for_admin` ConsolidationPass) are exempt,
    // exactly like the SAL `store()` surface (env #48).
    // #9926 — a consolidate by the stdio session agent is sealed (signed and
    // verified) below, so it is not unsigned and is admitted here; a seal
    // failure refuses it inside the write transaction.
    let session_sealed =
        !substrate_authored && crate::identity::session_signer::covers(consolidator_agent_id);
    if !substrate_authored
        && !session_sealed
        && crate::identity::attest::global_strict_attestation_enabled()
    {
        return Err(anyhow::anyhow!(
            "{}",
            crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE
        ));
    }
    // #3422 — microsecond-precision stamp: the consolidated row is read back
    // and SELF-ATTESTED by `handlers::consolidate_federation` before fan-out,
    // and that signature commits to `created_at` as TEXT. chrono's nanosecond
    // rendering cannot survive a postgres `TIMESTAMPTZ` round-trip, so a
    // nanosecond stamp would make every consolidated row unverifiable at a
    // postgres peer (and `sign_memory_write` now refuses to sign one).
    let now = crate::identity::attest::now_attestable_rfc3339();
    let new_id = uuid::Uuid::new_v4().to_string();

    let write_txn = connection::WriteTxn::begin(conn)?;

    let result = (|| -> Result<String> {
        // Verify all IDs exist and collect metadata in one pass
        let mut max_priority = 5i32;
        let mut all_tags: Vec<String> = Vec::new();
        let mut all_citations: Vec<crate::models::Citation> = Vec::new();
        let mut all_derived_from: Vec<String> = Vec::new();
        let mut total_access = 0i64;
        let mut merged_metadata = serde_json::Map::new();
        // Collect original agent_ids separately — they go into
        // `consolidated_from_agents` for forensic attribution.
        // The consolidator's own agent_id becomes `agent_id` on the result.
        let mut source_agent_ids: Vec<String> = Vec::new();
        // #7111 + #10830 (`STD1-P1-2`) — admit the destination slot up front
        // (typed, unnamed refusal of a hidden holder BEFORE touching any
        // source) and capture any colliding live row's provenance & citations
        // so they are unioned into the summary instead of clobbered.
        let dest_preimage = consolidate_dest::admit_destination(
            conn,
            title,
            namespace,
            &new_id,
            (!substrate_authored).then_some(consolidator_agent_id),
        )?;
        let dest_prior_version = dest_preimage.as_ref().and_then(|d| d.append_only_version);
        if let Some(dest) = dest_preimage.as_ref()
            && let Some(dest_mem) = get_any(conn, &dest.id)?
        {
            for c in dest_mem.citations {
                if !all_citations.contains(&c) {
                    all_citations.push(c);
                }
            }
            if let Some(obj) = dest_mem.metadata.as_object() {
                if let Some(items) = obj
                    .get(crate::models::MemoryLinkRelation::DerivedFrom.as_str())
                    .and_then(serde_json::Value::as_array)
                {
                    for v in items {
                        if let Some(s) = v.as_str()
                            && !all_derived_from.iter().any(|x| x == s)
                        {
                            all_derived_from.push(s.to_string());
                        }
                    }
                }
                if let Some(items) = obj
                    .get(crate::META_KEY_CONSOLIDATED_FROM_AGENTS)
                    .and_then(serde_json::Value::as_array)
                {
                    for v in items {
                        if let Some(s) = v.as_str()
                            && !source_agent_ids.iter().any(|x| x == s)
                        {
                            source_agent_ids.push(s.to_string());
                        }
                    }
                }
                if let Some(a) = obj
                    .get(crate::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    && !a.is_empty()
                    && !source_agent_ids.iter().any(|x| x == a)
                {
                    source_agent_ids.push(a.to_string());
                }
            }
        }
        // #8443 — each source's metadata, folded into the result's effective
        // principal after the read loop (a missing key is not owner content).
        let mut source_metas: Vec<serde_json::Value> = Vec::new();
        // v0.9.0 G13-mem (#1859) — per-source identity captured for the
        // disposition + CONSOLIDATE-leaf pass below: (id, cid, version,
        // namespace). Populated in this same read so the derived_from
        // edges, the leaves, and `metadata.derived_from_cids` need no
        // re-read.
        let mut source_rows: Vec<(String, Option<String>, i64, String)> = Vec::new();
        // v1.0.0 R20 (#1958) — each source's EFFECTIVE trust tier, captured
        // in this same read so the write-time min-propagation stamp below
        // needs no re-read. The derived record cannot outrank the minimum.
        let mut source_trust_tiers: Vec<crate::trust::TrustTier> = Vec::new();
        // v1.1.0 (#10838) — capture each source's AuthorityOrigin for sticky
        // taint propagation (lowest-trust lattice join; capped at AgentInference
        // so automated consolidation never mints OperatorDirective).
        let mut source_authority_origins: Vec<crate::models::AuthorityOrigin> = Vec::new();
        // v1.0.0 #2935 (R20 residual) — the CONFIDENCE VALUE min-propagation.
        // R20 (#1958) propagated the trust TIER but the confidence float was
        // still hardcoded 1.0 on the derived row, laundering two low-confidence
        // claims into a maximally-certain summary. Capture the running minimum
        // over the source confidences in this same read (float is Copy, so it
        // costs nothing) and stamp it write-time below. Seed at the compiled
        // default (`default_confidence()` = 1.0) so an unavailable / NULL source
        // confidence (which `get` already coalesces to that default) never
        // silently inflates the result.
        let mut min_confidence = crate::models::DEFAULT_CONFIDENCE;
        for (index, id) in ids.iter().enumerate() {
            match get(conn, id)? {
                Some(mem) => {
                    if let Some(versions) = expected_versions
                        && versions[index] != mem.version
                    {
                        return Err(VersionConflict {
                            id: id.clone(),
                            expected: versions[index],
                            current: mem.version,
                        }
                        .into());
                    }
                    source_rows.push((
                        id.clone(),
                        mem.cid.clone(),
                        mem.version,
                        mem.namespace.clone(),
                    ));
                    source_trust_tiers.push(crate::trust::TrustTier::of_metadata(&mem.metadata));
                    source_authority_origins.push(mem.authority_origin);
                    min_confidence = min_confidence.min(mem.confidence);
                    max_priority = max_priority.max(mem.priority);
                    all_tags.extend(mem.tags);
                    for c in mem.citations {
                        if !all_citations.contains(&c) {
                            all_citations.push(c);
                        }
                    }
                    total_access = total_access.saturating_add(mem.access_count);
                    // Merge metadata: later values overwrite earlier ones on key conflict.
                    // Intentionally SKIP `agent_id` to avoid last-write-wins forgery;
                    // the consolidator's id is authoritative on the result.
                    // #8443 — the content principal is FOLDED over every source
                    // below, never last-write-wins: a merge must not turn a
                    // foreign source's content into owner content.
                    source_metas.push(mem.metadata.clone());
                    if let serde_json::Value::Object(map) = mem.metadata {
                        for (k, v) in map {
                            if k == crate::role_grounding::META_CONTENT_PRINCIPAL {
                                continue;
                            }
                            if k == "agent_id" {
                                if let serde_json::Value::String(aid) = &v
                                    && !source_agent_ids.contains(aid)
                                {
                                    source_agent_ids.push(aid.clone());
                                }
                                continue;
                            }
                            if k == crate::models::MemoryLinkRelation::DerivedFrom.as_str() {
                                if let Some(items) = v.as_array() {
                                    for item in items {
                                        if let Some(s) = item.as_str()
                                            && !all_derived_from.iter().any(|x| x == s)
                                        {
                                            all_derived_from.push(s.to_string());
                                        }
                                    }
                                }
                                continue;
                            }
                            if k == crate::META_KEY_CONSOLIDATED_FROM_AGENTS {
                                if let Some(items) = v.as_array() {
                                    for item in items {
                                        if let Some(s) = item.as_str()
                                            && !source_agent_ids.iter().any(|x| x == s)
                                        {
                                            source_agent_ids.push(s.to_string());
                                        }
                                    }
                                }
                                continue;
                            }
                            if crate::identity::attest::is_source_attestation_key(&k)
                                || k == crate::corroboration::CORROBORATION_METADATA_KEY
                            {
                                continue;
                            }
                            if let Some(existing) = merged_metadata.get(&k)
                                && std::mem::discriminant(existing) != std::mem::discriminant(&v)
                            {
                                tracing::warn!(
                                    "consolidate: key '{}' type changed during merge",
                                    k
                                );
                            }
                            merged_metadata.insert(k, v);
                        }
                    } else {
                        tracing::warn!(
                            "memory {} has non-object metadata during consolidate, skipping",
                            id
                        );
                    }
                }
                None => {
                    // #7091 — `get` folds a hidden lifecycle state
                    // (quarantined / contaminated / tombstoned) into
                    // `None`, so tell "absent" from "hidden" with the
                    // unfiltered authz read: a hidden source is the typed
                    // `InvalidTransition` refusal postgres returns (the
                    // same shape the tombstone guard below uses), an absent
                    // one the #962 typed `MemoryNotFound`.
                    if get_any(conn, id)?.is_some() {
                        return Err(consolidate_source_hidden(id).into());
                    }
                    return Err(anyhow::Error::new(StorageError::MemoryNotFound {
                        id: id.to_string(),
                        role: None,
                    }));
                }
            }
        }
        all_tags.sort();
        all_tags.dedup();
        // Record source IDs (unioned with any colliding destination / transitive
        // derived_from provenance, #10830 `STD1-P1-2`).
        for id in ids {
            if !all_derived_from.iter().any(|x| x == id) {
                all_derived_from.push(id.clone());
            }
        }
        merged_metadata.insert(
            crate::models::MemoryLinkRelation::DerivedFrom
                .as_str()
                .to_string(),
            serde_json::Value::Array(
                all_derived_from
                    .into_iter()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        // NHI: the consolidator owns the new memory (authoritative agent_id);
        // original authors are preserved as a separate array for forensics.
        merged_metadata.insert(
            "agent_id".to_string(),
            serde_json::Value::String(consolidator_agent_id.to_string()),
        );
        // #8443 — whose content the merged row is (owner / the one publisher /
        // `mixed`); a substrate pass takes the namespace owner as its hint.
        let ns_owner = substrate_authored.then(|| namespace_owner(conn, namespace));
        if let Some(folded) = crate::role_grounding::fold_consolidated(
            &source_metas,
            ns_owner,
            namespace,
            consolidator_agent_id,
        ) {
            merged_metadata.insert(
                crate::role_grounding::META_CONTENT_PRINCIPAL.to_string(),
                serde_json::Value::String(folded.as_str().to_string()),
            );
        }
        if !source_agent_ids.is_empty() {
            merged_metadata.insert(
                "consolidated_from_agents".to_string(),
                serde_json::Value::Array(
                    source_agent_ids
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        // v0.9.0 G13-mem (#1859) — record the sources' content-ids on the
        // result's `metadata.derived_from_cids` (parallel to the id-array
        // `derived_from`) whenever the lineage-DAG is on: with the
        // tombstone sub-flag ON it is a belt-and-suspenders anchor next to
        // the navigable edges; with it OFF (legacy hard-delete) it is the
        // ONLY federation-portable lineage record across the consolidation
        // boundary. COND 2: `memories.cid` has only a NON-unique index and
        // federation dedups on UUID, so the cids are an advisory
        // best-effort hint — the UUID array stays authoritative.
        if crate::config::lineage_dag_enabled() {
            let cids: Vec<serde_json::Value> = source_rows
                .iter()
                .filter_map(|(_, cid, _, _)| cid.clone().map(serde_json::Value::String))
                .collect();
            merged_metadata.insert(
                "derived_from_cids".to_string(),
                serde_json::Value::Array(cids),
            );
            // v1.0.0 R20 (#1958) — min-propagation: the consolidated
            // (derived) record's effective trust tier is bounded by the
            // MINIMUM over its sources so low-trust inputs cannot be
            // laundered into a high-trust `confidence = 1.0` summary. Stamped
            // write-time under the same DAG-master gate as the cid mirror.
            let propagated = crate::trust::TrustTier::min_over(source_trust_tiers.iter().copied());
            merged_metadata.insert(
                crate::trust::PROPAGATED_TRUST_KEY.to_string(),
                serde_json::Value::String(propagated.as_str().to_string()),
            );
        }
        let mut merged_metadata_value = serde_json::Value::Object(merged_metadata);
        // #8532 — the consolidated row is re-owned by the consolidator, so it
        // never keeps a source's attestation: substrate and tenant alike drop
        // to an honest `claimed` (#3014/#3018 stamp, now unconditional).
        crate::identity::attest::reset_for_reowned_row(
            &mut merged_metadata_value,
            Some(consolidator_agent_id),
            &crate::identity::attest::ReownProvenance {
                kind: crate::identity::attest::ReownKind::Consolidate,
                source_id: ids.first().map_or("", String::as_str),
                source_owner: None,
            },
        );
        // #2121 (supersedes the #2110/#2113 unconditional stamp) — the
        // consolidated summary is VERBATIM caller content on the tenant
        // surfaces (MCP `memory_consolidate` / HTTP / CLI), so the substrate
        // rationale is recorded ONLY for the authenticated internal origin
        // (curator autonomy / SAL `bypass_visibility`). A tenant consolidate
        // is gated below: merged metadata inheriting a source's why_trace
        // clears it; a why_trace-less one is REFUSED under enforce.
        if substrate_authored {
            stamp_substrate_why_trace(&mut merged_metadata_value);
        }
        crate::validate::validate_metadata(&merged_metadata_value)
            .context("merged metadata exceeds size limit")?;

        // FX-C5 — substrate governance pre-write hook parity. Consolidate
        // mints a fresh memory via a raw INSERT that bypasses the
        // `db::insert(..)` tail (which is where the SQLite path normally
        // consults `GOVERNANCE_PRE_WRITE`). Without this call the
        // operator's signed governance rules could be bypassed by
        // routing through the consolidate surface. Compose the candidate
        // memory shape the way the INSERT below would persist it and
        // fire the hook; a refusal short-circuits the transaction body
        // and the outer ROLLBACK undoes any work already done in this
        // closure.
        let candidate = Memory {
            id: new_id.clone(),
            tier: tier.clone(),
            namespace: namespace.to_string(),
            title: title.to_string(),
            content: summary.to_string(),
            tags: all_tags.clone(),
            priority: max_priority,
            // v1.0.0 #2935 — min(source confidences), not a hardcoded 1.0.
            confidence: min_confidence,
            source: source.to_string(),
            access_count: total_access,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata: merged_metadata_value.clone(),
            reflection_depth: 0,
            // v1.0.0 #2935 — a consolidation is a DERIVED synthesis: `Claim`
            // per vote 4d3ea1c5, never a first-hand Observation (the defect).
            memory_kind: crate::models::MemoryKind::Claim,
            entity_id: None,
            persona_version: None,
            citations: all_citations.clone(),
            source_uri: None,
            source_span: None,
            // #1633 / #2935 — the engine DERIVES confidence (now the min over
            // the source confidences, no longer a hardcoded 1.0), so the honest
            // provenance is CuratorDerived (the #1242 audit-honesty
            // invariant: engine-derived values must be discoverable to
            // the calibration sweep; 'caller_provided' rows are
            // excluded by idx_memories_confidence_source).
            confidence_source: crate::models::ConfidenceSource::CuratorDerived,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: crate::models::default_memory_version(),
            lifecycle_state: crate::models::LifecycleState::Open,
            // v0.9.0 G8 (#1825) — stamped below from this candidate's
            // genesis identity; the raw INSERT binds the pair.
            cid: None,
            valid_from: None,
            valid_until: None,
            authority_origin: crate::models::AuthorityOrigin::propagate_derived(
                crate::models::AuthorityOrigin::AgentInference,
                source_authority_origins.iter().copied(),
            ),
            falsifiers: Vec::new(),
        };
        // STD2-P1-6 (#10830) — run origin-blind storage redaction on the
        // consolidated candidate row (refusing residual hits) so Redact mode
        // never persists raw credentials through `consolidate`.
        let candidate = crate::secret_screen::redact_memory_for_storage_checked(&candidate)?
            .unwrap_or(candidate);
        let tags_json = serde_json::to_string(&candidate.tags)?;
        let citations_json = serde_json::to_string(&candidate.citations)?;
        let metadata_json = serde_json::to_string(&candidate.metadata)?;
        consult_governance_pre_write(&candidate)?;
        // #2121 — TRACT covenant clause 1 gate on the consolidate funnel
        // (the raw INSERT below bypasses `insert`'s gate). Unconditional
        // defense-in-depth: the substrate-origin candidate was stamped above
        // so it passes trivially; a tenant candidate passes only when the
        // merged metadata carries a why_trace (caller-supplied or inherited
        // from a source), else it is REFUSED under enforce.
        consult_why_trace_gate(&candidate)?;
        // #8341 - the ledger projection, inside this write txn.
        let projected = agent_projection::projected(conn, &candidate)?;
        // #9926 — seal the row exactly as it will be persisted (after the
        // ledger projection), so the signed title and content are the
        // inserted ones. The replay-ledger admission runs inside this write
        // transaction and rolls back with it.
        let session_row = if session_sealed {
            use crate::identity::session_signer::SealOutcome;
            let mut row = projected.clone().unwrap_or_else(|| candidate.clone());
            // The unsigned gate was skipped because the signer covers this
            // agent, so anything but `Signed` refuses (fail closed).
            match crate::storage::session_signer::seal_sync(conn, &mut row, consolidator_agent_id) {
                SealOutcome::Signed => {}
                SealOutcome::UnsignedOtherAgent => {
                    return Err(crate::errors::refusal(
                        crate::identity::session_signer::SEAL_REFUSAL_PREFIX,
                    ));
                }
                SealOutcome::Refused(reason) => {
                    return Err(crate::errors::refusal(reason));
                }
            }
            crate::validate::validate_metadata(&row.metadata)
                .context("merged metadata exceeds size limit")?;
            Some(row)
        } else {
            None
        };
        let title = session_row
            .as_ref()
            .map_or(candidate.title.as_str(), |row| row.title.as_str());
        let (summary, metadata_json) = match (&session_row, &projected) {
            (Some(row), _) => (row.content.as_str(), serde_json::to_string(&row.metadata)?),
            (None, Some(p)) => (p.content.as_str(), serde_json::to_string(&p.metadata)?),
            (None, None) => (candidate.content.as_str(), metadata_json),
        };
        // v0.9.0 G8 (#1825) — a consolidated memory is a fresh genesis, so
        // it mints its own content-id from the (plaintext) summary + the
        // candidate's genesis identity. Minted BEFORE the #228 seal swap
        // below so the cid always hashes the plaintext summary, never the
        // ciphertext placeholder (mirrors the `db::insert` ordering).
        // #9926 — a sealed row hashes the bytes it signed and persists.
        let cid_stamp =
            crate::identity::cid::stamp_memory_cid(session_row.as_ref().unwrap_or(&candidate));
        // #228/#2301 Commit B — at-rest content encryption on the consolidate
        // funnel. This raw INSERT bypasses the `db::insert` chokepoint (where
        // the SQLite seal normally lands), so without this call a curator
        // consolidation under `AI_MEMORY_ENCRYPT_AT_REST=1` would persist the
        // summary as PLAINTEXT in the `content` column (the SQLite sibling of
        // the Postgres #2292 gap). Mirror `db::insert` (`:1181`) EXACTLY: seal
        // the plaintext summary to the consolidator's per-agent key; on an
        // enabled gate `content` then carries the empty placeholder and the
        // ciphertext lands in `encrypted_envelope`. When disabled (default)
        // `sealed` is None, `content_to_store` is the plaintext summary and
        // the envelope is NULL — byte-identical to pre-#2301 behaviour.
        // `consolidator_agent_id` is the authoritative NHI owner stamped into
        // `metadata.agent_id` above, so it is the correct seal key.
        //
        // #7111 — the summary can now MERGE into an existing destination row
        // (postgres parity), so the seal is keyed to the identity the
        // SURVIVING row retains (#2383), exactly like `insert_inner`, and the
        // post-write `reconcile_envelope_owner` below repairs a concurrent
        // first creation.
        let seal = seal_content_for_upsert(conn, &candidate)?;
        let content_to_store = seal.content_to_store.as_str();
        let encrypted_envelope: Option<&[u8]> = seal.envelope_bytes();

        // #10830 (`STD1-P1-2`) — archive any colliding live destination row
        // BEFORE the upsert overwrites it in place so prior content stays
        // recoverable in `archived_memories` (`archive_reason = 'consolidate'`).
        if let Some(dest) = dest_preimage.as_ref() {
            archive_memory_insert_only(conn, &dest.id, field_names::ARCHIVE_REASON_CONSOLIDATE)?;
        }

        // v0.7.0 #1466 — consolidate mints a fresh memory via this raw
        // INSERT, so it must carry the tier-default expiry too; otherwise a
        // consolidated mid/short row would be immortal (NULL expires_at) and
        // never reaped by GC. `candidate.created_at == now` so the backfill
        // here matches the `?10` bound below.
        // v1.0.0 #2935 — the `confidence` column binds `?17` (min over the
        // source confidences, captured above), NOT the former hardcoded 1.0.
        //
        // #7111 — `ON CONFLICT` upsert onto the live `(title, namespace)` slot
        // (postgres parity): an existing visible destination is overwritten in
        // place and its surviving id returned; a hidden holder that landed
        // after the admission probe updates NOTHING (merge backstop) and
        // surfaces as the typed unnamed conflict.
        let inserted_id: String = match conn
            .prepare_cached(&consolidate_dest::CONSOLIDATE_UPSERT_SQL)?
            .query_row(
                params![
                    new_id,
                    tier.as_str(),
                    namespace,
                    title,
                    content_to_store,
                    tags_json,
                    max_priority,
                    source,
                    total_access,
                    now,
                    candidate.effective_expires_at(),
                    metadata_json,
                    candidate.confidence_source.as_str(),
                    cid_stamp.cid,
                    cid_stamp.genesis,
                    encrypted_envelope,
                    min_confidence,
                    candidate.memory_kind.as_str(),
                    citations_json,
                    candidate.authority_origin.as_str(),
                    serde_json::to_string(&candidate.falsifiers)?,
                    extract_review_due_at(&candidate.metadata),
                ],
                |r| r.get(0),
            ) {
            Ok(id) => id,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(ConflictError {
                    existing_id: String::new(),
                    title: title.to_string(),
                    namespace: namespace.to_string(),
                }
                .into());
            }
            Err(e) => return Err(e.into()),
        };
        // #2383 (N1) — invariant backstop, same tx.
        reconcile_envelope_owner(conn, &inserted_id, summary, &seal)?;
        // The surviving row's id (a fresh row keeps `new_id`).
        let new_id = inserted_id;
        // #2948 — a destination overwritten in place is a COW SUPERSEDE
        // distinct from the per-source CONSOLIDATE leaves; `None` on a fresh
        // consolidate or with the spine off.
        emit_upsert_supersede_leaf_if_enabled(conn, dest_prior_version, &new_id, &candidate)?;

        // v0.9.0 G13-mem (#1859, COND 1) — the SINGLE consolidate-leaf
        // emission site, shared-predicate-keyed with the Postgres twin
        // (`pg_emit_consolidate_leaf_if_enabled`): EXACTLY ONE signed
        // CONSOLIDATE leaf per source when the append-only spine AND/OR
        // the lineage tombstone sub-flag is on; none when both are off
        // (byte-identical legacy). Emitted BEFORE the disposition below
        // (capture-then-compact) in this same transaction.
        if crate::revisions::consolidate_leaf_enabled() {
            for (id, _cid, version, source_ns) in &source_rows {
                crate::revisions::emit_consolidate_leaf(
                    conn,
                    id,
                    Some(*version),
                    source_ns,
                    Some(consolidator_agent_id),
                    &now,
                )?;
            }
        }

        // v0.9.0 G13-mem (#1859) — source disposition. Two paths,
        // flag-gated; the sub-flag OFF keeps the legacy hard-DELETE
        // byte-identical.
        if crate::config::consolidate_tombstone_sources_enabled() {
            // TOMBSTONE path: the sources are RETAINED (id + cid preserved)
            // and a navigable `derived_from` edge C -> source is written —
            // the FK survives because there is no delete + cascade — so
            // multi-hop store -> reflect -> consolidate lineage stays
            // navigable across the consolidation boundary.
            // #10012 — with a session signer installed the `derived_from`
            // edges are signed by the session key when the session covers
            // the consolidator; under strict mode an edge the session cannot
            // sign refuses the whole consolidation (the transaction rolls
            // back). Without a session the legacy unsigned edge stands.
            let link_kp =
                match crate::identity::session_signer::side_row_signer(consolidator_agent_id)
                    .map_err(|reason| anyhow::anyhow!(reason))?
                {
                    crate::identity::session_signer::SideRowSigner::Session(kp) => Some(kp),
                    crate::identity::session_signer::SideRowSigner::NoSession
                    | crate::identity::session_signer::SideRowSigner::NotCoveredPermissive => None,
                };
            for (id, _cid, _version, _source_ns) in &source_rows {
                // #7111 — a source that IS the upserted destination row is
                // the surviving summary itself: never link it to itself or
                // tombstone it (postgres parity).
                if id == &new_id {
                    continue;
                }
                // C -> source `derived_from`, through `create_link_signed`
                // with the session key resolved above (`None` without a
                // session, the legacy unsigned edge) (COND 6): that path
                // populates `source_cid`/`target_cid`.
                // The Pass-0 acyclicity guard is satisfied by construction —
                // C's `created_at == now` is never older than a retained
                // source's.
                create_link_signed(
                    conn,
                    &new_id,
                    id,
                    crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
                    link_kp.as_ref(),
                )?;
                // Logical delete: exclude the source from ordinary recall
                // while keeping the row (and its cid) reachable as a lineage
                // ancestor. Raw UPDATE — this is a system transition, not a
                // caller-reachable `LifecycleState::can_transition_to` edge.
                // #3691 — the tombstone is GUARDED by the visible allow-list
                // (built from `RECALL_VISIBLE_LIFECYCLE_STATES`, never hand-typed):
                // a source that was quarantined / contaminated between the
                // snapshot read above and this write keeps its security state
                // — overwriting it with `tombstoned` would lose the taint and let
                // a later rollback (#2894) make the row visible again. Zero
                // rows affected aborts the WHOLE cluster: the error unwinds the
                // enclosing transaction, so no summary row and no edge commit.
                let tombstoned = conn.execute(
                    &format!(
                        "UPDATE memories SET lifecycle_state = ?1, updated_at = ?2 \
                         WHERE id = ?3 {}",
                        crate::models::lifecycle_visible_clause("")
                    ),
                    params![crate::models::LifecycleState::Tombstoned.as_str(), now, id],
                )?;
                if tombstoned != 1 {
                    return Err(consolidate_source_hidden(id).into());
                }
            }
        } else {
            // LEGACY disposition (tombstone sub-flag OFF). We intentionally
            // do NOT create derived_from links before removal because ON
            // DELETE CASCADE would immediately remove them; source IDs live
            // in `metadata.derived_from` (non-navigable, plus the cid twin
            // above when the master flag is on) instead.
            //
            // #9018 — ARCHIVE-FIRST, never a bare hard delete: each source
            // row and its links move into the archive under
            // `archive_reason = 'consolidate'` in THIS transaction (the
            // `delete_archive_first` precedent; `archive_memory` joins the
            // open tx and keeps the record-stop fence), so the merged-away
            // text stays restorable and a failure rolls the summary back too.
            for id in ids {
                if id == &new_id {
                    continue;
                }
                archive_memory(conn, id, Some(field_names::ARCHIVE_REASON_CONSOLIDATE))?;
            }
        }

        Ok(new_id.clone())
    })();

    match result {
        Ok(id) => {
            write_txn.commit()?;
            Ok(id)
        }
        // #4116 — settle deferred escalations, then report the REAL outcome.
        Err(e) => Err(write_txn.rollback_resolving(e)),
    }
}
