// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_update` handler.

use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::models::{EditSource, LifecycleState, Tier};
use crate::param_names;
use crate::storage::VersionConflict;
use crate::{db, validate};
use serde_json::{Value, json};

#[path = "update/schema.rs"]
mod schema;
// Preserves the exact `mcp::update::UpdateRequest` re-export path while
// `mod update` is private in `src/mcp/mod.rs`.
#[allow(unused_imports)]
pub use schema::UpdateRequest;
pub use schema::UpdateTool;

pub fn handle_update(
    conn: &rusqlite::Connection,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let mut receipt = handle_update_inner(conn, params, embedder, vector_index, mcp_client)?;
    crate::storage::connection::synchronous::sqlite_write_durability(conn)
        .and_then(|durability| durability.attach(&mut receipt))
        .map_err(|error| crate::error_text::mcp_foreign_err("attach", error))?;
    Ok(receipt)
}

#[allow(clippy::too_many_lines)]
fn handle_update_inner(
    conn: &rusqlite::Connection,
    params: &Value,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    validate::validate_id(id).map_err(|e| e.to_string())?;
    // Resolve prefix if exact ID not found
    let resolved_id = if db::get(conn, id)
        .map_err(|e| crate::error_text::mcp_foreign_err("validate_id", e))?
        .is_some()
    {
        id.to_string()
    } else if let Some(mem) =
        db::get_by_prefix(conn, id).map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
    {
        mem.id
    } else {
        return Err(crate::errors::msg::MEMORY_NOT_FOUND.into());
    };
    let title = params["title"].as_str();
    // #1974 — the full-replacement `content`; the opt-in patch primitive
    // (assembled below) takes precedence and is mutually exclusive with it.
    let raw_content = params["content"].as_str();
    // v1.0.0 #3130 — FAIL CLOSED on an unrecognised `tier`. `None` means
    // "leave the tier alone" here, so a typo silently NO-OPed the retier
    // and still answered success.
    let mut tier = Tier::parse_optional(params["tier"].as_str())?;
    let namespace = params["namespace"].as_str();
    let tags: Option<Vec<String>> = params["tags"].as_array().map(|a| {
        a.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    });
    // B4 (R2-LOW) — clamp instead of panic. Validation below enforces 1-10.
    let mut priority = params["priority"]
        .as_i64()
        .map(|p| i32::try_from(p).unwrap_or(i32::MAX));
    let mut confidence = params["confidence"].as_f64();
    let expires_at = params["expires_at"].as_str();
    // v0.7.0 Provenance Gap 2 (#906) — opt-in source_uri patch.
    // Validated below before reaching the storage layer; storage path
    // trusts the value as already-validated.
    let source_uri = params["source_uri"].as_str();
    // v1.0.0 #1834 — opt-in claim-bitemporal valid_until patch (valid_from
    // immutable). Validated below before reaching storage.
    let valid_until = params[ai_memory_core::models::field_names::VALID_UNTIL].as_str();
    // v0.7.0 Provenance Gap 1 (#884) — optimistic-concurrency
    // `expected_version` param. When supplied + non-null, the
    // underlying storage::update_with_expected_version refuses the
    // mutation with a typed VersionConflict envelope if the stored
    // row's `version` no longer matches.
    // #4061 — a PRESENT, non-null value that is not a JSON integer (a string
    // `"1"`, a boolean, a fraction, an out-of-i64 integer) is REFUSED here,
    // before any write. `as_i64()` used to read it as `None`, which storage
    // treats as "no precondition": the caller's compare-and-swap fence
    // vanished and a stale write silently overwrote newer content. Omitted /
    // null still means the documented last-write-wins.
    let mut expected_version = crate::param_guard::optional_i64(params, "expected_version")?;
    // #1974 — opt-in content patch primitive. Assemble the FULL replacement
    // content from the CURRENT stored content plus a single append XOR
    // unique-match replace op, then thread the result through the SAME
    // `validate_content` (empty-reject + secret-screen of the RESULT, below)
    // and version-gated CAS a full-content update takes — so the patch is a
    // pre-step, not a new write path. The read pins the version the content
    // was assembled against and threads it as `expected_version` (TOCTOU
    // fail-close: a concurrent write between the read and the CAS surfaces as
    // a VersionConflict); a caller-supplied `expected_version` must agree
    // with the observed version, else it is rejected here before any write.
    let patch = crate::content_patch::ContentPatch {
        append: params[param_names::CONTENT_APPEND].as_str(),
        replace_from: params[param_names::CONTENT_REPLACE_FROM].as_str(),
        replace_to: params[param_names::CONTENT_REPLACE_TO].as_str(),
    };
    let patched_content: Option<String> = if patch.is_active() {
        if raw_content.is_some() {
            return Err("content cannot be combined with content_append/content_replace_* (full replacement and patch are mutually exclusive)".into());
        }
        let current = db::get(conn, &resolved_id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .ok_or(crate::errors::msg::MEMORY_NOT_FOUND)?;
        if let Some(expected) = expected_version
            && expected != current.version
        {
            return Err(conflict_or_string(anyhow::Error::new(VersionConflict {
                id: resolved_id.clone(),
                expected,
                current: current.version,
            })));
        }
        expected_version = Some(current.version);
        Some(
            patch
                .apply(&current.content)
                .map_err(|e| crate::error_text::mcp_foreign_err("apply", e))?,
        )
    } else {
        None
    };
    // The patched result (when present) is the effective content for the
    // rest of the flow — validation, re-embed, and the CAS all see it.
    let content: Option<&str> = patched_content.as_deref().or(raw_content);
    // v0.8.0 Pillar 2 (#1709) — optional lifecycle transition target.
    // An explicit, non-parseable value is REJECTED here (naming the valid
    // set); the legality of a parseable transition (current → requested)
    // is enforced after the in-place update lands (below).
    let lifecycle_state_req = params[ai_memory_core::models::field_names::LIFECYCLE_STATE].as_str();
    validate::validate_lifecycle_state(lifecycle_state_req).map_err(|e| e.to_string())?;
    let requested_lifecycle = lifecycle_state_req.and_then(LifecycleState::from_str);
    // #1600 — resolve the caller agent id ONCE, up front: it feeds
    // both the omitted-`edit_source` default below and the K9 /
    // governance write gate further down.
    // #3171 — bind the permission / governance / capability-binding SUBJECT to
    // the enforced-read caller; the sibling owner gate is env-keyed, so a wire
    // value here meant the two controls judged different principals.
    // Single-operator default (env unset) unchanged.
    let agent_id = crate::identity::resolve_governance_subject(
        params[param_names::AGENT_ID].as_str(),
        mcp_client,
        "update",
    )
    .map_err(|e| e.to_string())?;
    // #10830 (`S3-P1-1`) — enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` /
    // `asi-hard` on MCP `memory_update` unless the stdio session signer covers
    // `agent_id` (and will reseal the updated row via the #10012 funnel).
    if crate::identity::attest::global_strict_attestation_enabled()
        && !crate::identity::session_signer::covers(&agent_id)
    {
        return Err(crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE.to_string());
    }
    // #1786 — owner gate: refuse a cross-owner update. The MCP update path calls
    // raw `db::update_with_*` directly (bypassing the SAL trait + the HTTP
    // `require_caller_owns_memory`). Keyed on the ENFORCED-read caller
    // (`resolve_read_visibility_caller`, env-only) so it fires ONLY when
    // `AI_MEMORY_AGENT_ID` is set (multi-tenant opt-in), leaving the
    // single-operator trust-all default byte-unchanged. `allow_inbox = false`
    // mirrors the HTTP `PUT /memories/{id}` gate (#954).
    if let Some(caller) = crate::identity::resolve_read_visibility_caller() {
        let target = db::get(conn, &resolved_id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .ok_or(crate::errors::msg::MEMORY_NOT_FOUND)?;
        if !crate::identity::owner_stamp::caller_owns_for_mutation(
            &target,
            &caller,
            false,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::UPDATE,
            ),
        ) {
            return Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into());
        }
    }
    // v0.7.0 Provenance Gap 5 (#888) — typed `edit_source`
    // discriminator. `Llm` and `Hook` route through the
    // append-and-archive path so the pre-edit content is preserved
    // in `archived_memories` for rewind via `memory_archive_list`;
    // `Human` and `Agent` (#1600) mutate in place.
    //
    // #1600 — (b) an UNKNOWN explicit value is now a validation ERROR
    // naming the valid set (pre-fix it silently defaulted to Human,
    // mis-attributing programmatic edits in the audit trail); (c) an
    // OMITTED value derives its default from the resolved caller id
    // (`ai:`-prefixed NHI callers → Agent, else Human).
    let edit_source = match params[param_names::EDIT_SOURCE].as_str() {
        Some(s) => EditSource::from_str(s).ok_or_else(|| {
            format!(
                "invalid edit_source '{s}' (expected {})",
                EditSource::ALL.map(|v| v.as_str()).join("|")
            )
        })?,
        None => EditSource::default_for_agent_id(&agent_id),
    };

    if let Some(t) = title {
        validate::validate_title(t).map_err(|e| e.to_string())?;
    }
    if let Some(c) = content {
        validate::validate_content(c).map_err(|e| e.to_string())?;
    }
    if let Some(ns) = &namespace {
        validate::validate_namespace(ns).map_err(|e| e.to_string())?;
        // #2357 (W1A4-08) — a namespace MOVE is a caller write into the
        // target namespace; consult the R22 reserved-namespace refusal
        // (the MCP update path does not route through `validate_update`).
        validate::reject_reserved_write_namespace(ns).map_err(|e| e.to_string())?;
    }
    if let Some(ref t) = tags {
        validate::validate_tags(t).map_err(|e| e.to_string())?;
    }
    if let Some(p) = priority {
        validate::validate_priority(p).map_err(|e| e.to_string())?;
    }
    if let Some(c) = confidence {
        validate::validate_confidence(c).map_err(|e| e.to_string())?;
    }
    if let Some(ts) = expires_at {
        // Allow past dates in update for programmatic TTL management and GC testing
        validate::validate_expires_at_format(ts).map_err(|e| e.to_string())?;
    }
    if let Some(uri) = source_uri {
        validate::validate_source_uri(uri).map_err(|e| e.to_string())?;
    }
    if let Some(v) = valid_until {
        validate::validate_valid_at(v).map_err(|e| e.to_string())?;
    }
    // v1.1.0 (#10838, #10835) — optional authority_origin + falsifiers patches.
    let requested_authority_origin = validate::validate_authority_origin_str(
        params[ai_memory_core::models::field_names::AUTHORITY_ORIGIN].as_str(),
    )
    .map_err(|e| e.to_string())?;
    let is_operator = crate::identity::is_admin_agent(&agent_id);
    if let Some(req_origin) = requested_authority_origin {
        crate::models::validate_authority_origin_write(req_origin, is_operator)?;
    }
    let requested_falsifiers: Option<Vec<crate::models::Falsifier>> = if let Some(raw) =
        params.get(ai_memory_core::models::field_names::FALSIFIERS)
        && !raw.is_null()
    {
        let parsed: Vec<crate::models::Falsifier> =
            serde_json::from_value(raw.clone()).map_err(|e| format!("invalid falsifiers: {e}"))?;
        validate::validate_falsifiers(&parsed).map_err(|e| e.to_string())?;
        Some(parsed)
    } else {
        None
    };

    let mut metadata = if params["metadata"].is_object() {
        let m = params["metadata"].clone();
        validate::validate_metadata(&m).map_err(|e| e.to_string())?;
        // #2633 — the MCP update path validates inline (it does not route
        // through `validate::validate_update`), so call the shared
        // caller-origin `metadata.scope` gate here directly. Without it a
        // typo'd scope token rode through to the read path, where pre-#2633
        // "unknown ⇒ widest posture" made the row world-readable.
        validate::validate_metadata_scope(&m).map_err(|e| e.to_string())?;
        // Preserve existing metadata.agent_id — provenance is immutable.
        // Without this, any MCP caller could rewrite the author of any memory.
        let existing = db::get(conn, &resolved_id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .map_or_else(|| serde_json::json!({}), |m| m.metadata);
        let mut merged = crate::identity::preserve_update_provenance_keys(&existing, &m);
        // v0.9.0 §25.3 S1 (D3-012, #1870) — a caller mutating metadata
        // can NOT carry (or forge) a `loader_observed` model-family
        // attestation: only the substrate loader may assert it. Downgrade
        // to `claimed` (fail-safe: attestation is only ever LOST here).
        crate::identity::downgrade_loader_attest_on_caller_mutation(&mut merged);
        Some(merged)
    } else {
        None
    };

    // #10817 — optional top-level `review_due_at` patch (or inline metadata validation).
    // Empty string / JSON null clears `review_due_at` and stale notification markers;
    // non-empty string is WriteClock-validated and canonicalized into `metadata`.
    if let Some(raw_due_val) = params.get(crate::models::review_due::META_REVIEW_DUE_AT) {
        let mut target_meta = if let Some(m) = metadata.take() {
            m
        } else {
            db::get(conn, &resolved_id)
                .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
                .map_or_else(|| serde_json::json!({}), |m| m.metadata)
        };
        if raw_due_val.is_null() || raw_due_val.as_str().is_some_and(|s| s.trim().is_empty()) {
            if let Some(obj) = target_meta.as_object_mut() {
                obj.remove(crate::models::review_due::META_REVIEW_DUE_AT);
            }
            crate::models::review_due::clear_review_notified(&mut target_meta);
        } else {
            let raw_str = raw_due_val.as_str().ok_or_else(|| {
                format!(
                    "invalid {}: must be an RFC 3339 string or empty to clear",
                    crate::models::review_due::META_REVIEW_DUE_AT
                )
            })?;
            let canon = crate::models::review_due::validate_review_due_at(raw_str)
                .map_err(|e| e.to_string())?;
            if let Some(obj) = target_meta.as_object_mut() {
                obj.insert(
                    crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                    serde_json::Value::String(canon),
                );
            }
        }
        metadata = Some(target_meta);
    } else if let Some(ref mut m) = metadata
        && let Some(inline_due) =
            crate::models::review_due::read_review_due_at_strict(m).map_err(|e| e.to_string())?
    {
        let canon = crate::models::review_due::validate_review_due_at(inline_due)
            .map_err(|e| e.to_string())?;
        if let Some(obj) = m.as_object_mut() {
            obj.insert(
                crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                serde_json::Value::String(canon),
            );
        }
    }

    // v0.7.0 H1 (HIGH) — write-gate parity for the mutating `update`
    // verb. Pre-fix, `memory_update` mutated stored rows WITHOUT
    // passing through the K9 permission gate or the K3/Task-1.9
    // governance gate that `memory_store` / `memory_delete` /
    // `memory_promote` all enforce — so a namespace that denies stores
    // could be written-around by storing once then patching, and an
    // update could mutate a row in a governed namespace ungated. An
    // update is a store-class mutation: we gate it under the SAME
    // `Op::MemoryStore` / `GovernedAction::Store` policy surface (there
    // is no distinct update-op on the wire). The gate runs against the
    // EFFECTIVE target namespace — the new namespace when the caller is
    // moving the row, else the row's current namespace — so a move INTO
    // a governed namespace is gated by that destination's policy.
    {
        let existing = db::get(conn, &resolved_id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .ok_or(crate::errors::msg::MEMORY_NOT_FOUND)?;
        let effective_namespace = namespace.unwrap_or(existing.namespace.as_str()).to_string();
        // #1600 — `agent_id` was hoisted above (it also drives the
        // omitted-`edit_source` default).
        let mem_owner = existing
            .metadata
            .get(param_names::AGENT_ID)
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let gate_payload = json!({
            "id": resolved_id,
            "title": title.unwrap_or(existing.title.as_str()),
            "namespace": effective_namespace,
        });

        use crate::permissions::{Op, PermissionContext};
        let ctx = PermissionContext {
            op: Op::MemoryStore,
            namespace: effective_namespace.clone(),
            agent_id: agent_id.clone(),
            payload: gate_payload.clone(),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return Err(crate::governance::deny_message(
                    "update",
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                ));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Ok(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": "update",
                    "memory_id": resolved_id,
                }));
            }
        }

        use crate::models::{GovernanceDecision, GovernedAction};
        // v0.9.0 G10.1 (#1827) — edge-parse the optional `capability`
        // param ONCE; inert unless `[capabilities].enabled`.
        let capability = crate::governance::capability::parse_presented_token(
            params[param_names::CAPABILITY].as_str(),
            &agent_id,
        )
        .map_err(|rej| crate::governance::capability::edge_reject_message(&rej))?;
        // #2356 (W1A6-03) — `pre_governance_decision` mandatory-hook-presence
        // consult BEFORE the governance decision dispatches.
        crate::governance_gates::consult_pre_governance_decision_gate(
            &effective_namespace,
            "store",
            &agent_id,
            Some(&resolved_id),
        )?;
        match db::enforce_governance(
            conn,
            GovernedAction::Store,
            &effective_namespace,
            &agent_id,
            Some(&resolved_id),
            mem_owner.as_deref(),
            &gate_payload,
            capability.as_ref(),
        )
        .map_err(|e| {
            crate::error_text::mcp_foreign_err(crate::error_text::site::ENFORCE_GOVERNANCE, e)
        })? {
            GovernanceDecision::Allow => {}
            GovernanceDecision::Deny(refusal) => {
                // #3292 M7 — unowned-standard remedy: Owner + no resolvable
                // ns owner must not lock the namespace for every caller
                // (matches `clear_namespace_standard` unowned-PASS).
                if !refusal.is_unowned_owner_lock() {
                    return Err(crate::governance::deny_message(
                        "update",
                        crate::governance::DenyGate::Governance,
                        &refusal.reason,
                    ));
                }
            }
            GovernanceDecision::Pending(pending_id) => {
                return Ok(json!({
                    "status": "pending",
                    "pending_id": pending_id,
                    "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                    "action": "update",
                    "memory_id": resolved_id,
                }));
            }
        }
        // #10646 G-03b + #10830 (`STD2-NHI-P0-1`) — enforce non-operator update
        // caps, preserve corroboration on metadata-only patches, and reset
        // corroboration to `Asserted` on any title/content/valid_until mutation.
        let is_operator = crate::identity::is_admin_agent(&agent_id);
        let eff_title = title.unwrap_or(existing.title.as_str());
        let eff_content = content.unwrap_or(existing.content.as_str());
        let cur_vu_canon =
            crate::validate::canonical_valid_time_opt(existing.valid_until.as_deref());
        let req_vu_canon = crate::validate::canonical_valid_time_opt(valid_until);
        let eff_valid_until = req_vu_canon.as_deref().or(cur_vu_canon.as_deref());
        let substantive_change = eff_title != existing.title
            || eff_content != existing.content
            || (req_vu_canon.is_some() && req_vu_canon != cur_vu_canon);
        let eff_sha = crate::corroboration::corroboration_content_sha256(
            eff_title,
            eff_content,
            existing.valid_from.as_deref(),
            eff_valid_until,
        );
        let _ = crate::corroboration::apply_update_corroboration_policy_with_mutation(
            Some(&existing.metadata),
            &mut tier,
            &mut priority,
            &mut confidence,
            &mut metadata,
            is_operator,
            crate::corroboration::active_corroboration_config(),
            substantive_change,
            Some(eff_sha),
            Some(existing.version.saturating_add(1)),
        );
    }

    // v0.7.0 Provenance Gap 5 (#888) — append-and-archive branch.
    // When `edit_source` is `Llm` or `Hook`, we archive the OLD row
    // with `archive_reason='superseded'`, then mint a NEW row
    // carrying the patched content + a `supersedes` link new→old.
    // Caller's `expected_version` is still honored as the gate.
    if edit_source.appends_and_archives() {
        let result = db::update_with_archive_on_supersede(
            conn,
            &resolved_id,
            title,
            content,
            tier.as_ref(),
            namespace,
            tags.as_ref(),
            priority,
            confidence,
            expires_at,
            metadata.as_ref(),
            source_uri,
            expected_version,
            edit_source,
        )
        .map_err(conflict_or_string)?;
        // #8907 — the NEW row is minted vectorless; embed its document.
        let embed_status = reembed_changed_row(conn, &result.new_id, embedder, vector_index)?;
        let new_mem = db::get(conn, &result.new_id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?;
        let mut receipt = json!({
            "updated": true,
            "edit_source": edit_source.as_str(),
            "memory": new_mem,
            "superseded_id": result.archived_id,
            "new_id": result.new_id,
        });
        crate::embeddings::attach_embed_status(&mut receipt, &embed_status);
        return Ok(receipt);
    }

    // FBL-12 (v1.0.0 pre-ship 3x7) — charge the storage-byte GROWTH of
    // this in-place update against the row OWNER's per-namespace storage
    // cap BEFORE the write lands. Pre-fix every update funnel (this MCP
    // path, the HTTP PUT path, and the #1974 content_append/replace patch
    // assembled above) skipped the quota entirely — only `insert` charged
    // it — so an agent could grow each stored row to MAX_CONTENT_SIZE
    // while its `current_storage_bytes` counter reflected only the
    // store-time bytes (an unbounded-growth bypass of the per-agent
    // storage cap). Keyed on the immutable row owner (`metadata.agent_id`)
    // + effective namespace; a legacy-unowned row (empty owner) is
    // uncharged, mirroring the insert path's `if !agent_id.is_empty()`.
    let quota_charge: Option<(String, String, i64)> = {
        let existing = db::get(conn, &resolved_id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .ok_or(crate::errors::msg::MEMORY_NOT_FOUND)?;
        let owner = existing
            .metadata
            .get(param_names::AGENT_ID)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if owner.is_empty() {
            None
        } else {
            let eff_ns = namespace.unwrap_or(existing.namespace.as_str()).to_string();
            let new_meta = metadata
                .clone()
                .unwrap_or_else(|| existing.metadata.clone());
            let new_title = title.unwrap_or(existing.title.as_str());
            let new_content = content.unwrap_or(existing.content.as_str());
            let new_bytes =
                crate::quotas::coordination_payload_bytes(&[new_title, new_content], &[&new_meta]);
            let old_bytes = crate::quotas::coordination_payload_bytes(
                &[&existing.title, &existing.content],
                &[&existing.metadata],
            );
            match crate::storage::quotas_sqlite::charge_update_growth(
                conn, &owner, &eff_ns, old_bytes, new_bytes,
            ) {
                Ok(0) => None,
                Ok(delta) => Some((owner, eff_ns, delta)),
                Err(crate::quotas::QuotaCheckError::Quota(qe)) => return Err(qe.to_string()),
                Err(crate::quotas::QuotaCheckError::Sql(se)) => {
                    return Err(crate::error_text::mcp_foreign_err(
                        "charge_update_growth",
                        se,
                    ));
                }
            }
        }
    };

    // #3152 — the patch and the optional lifecycle transition are ONE write
    // transaction, so an illegal edge or a crash between them can no longer
    // persist the patch alone (and a refused unit refunds a growth charge
    // for bytes that genuinely never landed).
    let unit = db::in_write_txn(conn, || {
        let (found, content_changed) = db::update_with_continuity_fields(
            conn,
            &resolved_id,
            title,
            content,
            tier.as_ref(),
            namespace,
            tags.as_ref(),
            priority,
            confidence,
            expires_at,
            metadata.as_ref(),
            source_uri,
            expected_version,
            // v1.0.0 #1834 — opt-in valid_until patch (valid_from immutable).
            valid_until,
            requested_authority_origin,
            requested_falsifiers.as_deref(),
            is_operator,
        )?;
        #[cfg(any(test, feature = "test-support"))]
        crate::recover::in_tx_fault::patched_before_lifecycle(&resolved_id);
        // v0.8.0 Pillar 2 (#1709) — lifecycle transition enforcement. When
        // the caller supplies a `lifecycle_state` that DIFFERS from the
        // stored value, enforce `current.can_transition_to(requested)` (the
        // typed state machine in `models::LifecycleState`). An illegal
        // transition is rejected with a clear error; a legal one is persisted
        // (and bumps the Gap-1 `version`). A request equal to the stored
        // state is a no-op (no self-loop, no error). This is the consumer
        // that makes the column load-bearing rather than inert.
        if found && let Some(requested) = requested_lifecycle {
            let current = db::get(conn, &resolved_id)?
                .ok_or_else(|| anyhow::anyhow!(crate::errors::msg::MEMORY_NOT_FOUND))?
                .lifecycle_state;
            if requested != current {
                if !current.can_transition_to(requested) {
                    // #3713: a typed root (the caller's own bad input), so the
                    // MCP funnel passes the text through verbatim instead of
                    // flattening it to the storage-error class.
                    return Err(crate::errors::invalid_input(format!(
                        "illegal lifecycle transition '{}' -> '{}' (legal: {})",
                        current.as_str(),
                        requested.as_str(),
                        LifecycleState::all()
                            .iter()
                            .filter(|s| current.can_transition_to(**s))
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join("|"),
                    )));
                }
                db::set_lifecycle_state(conn, &resolved_id, requested)?;
            }
        }
        Ok((found, content_changed))
    });
    let (found, content_changed) = match unit {
        Ok(v) => v,
        Err(e) => {
            // FBL-12 — refund the growth charge when the write itself
            // fails (e.g. a VersionConflict, or #3152 an illegal lifecycle
            // edge that rolled the patch back) so a retry storm cannot
            // slowly inflate the counter.
            if let Some((ref owner, ref ns, delta)) = quota_charge
                && let Err(re) = crate::quotas::refund_storage_only(conn, owner, ns, delta)
            {
                tracing::warn!(
                    agent_id = %owner,
                    namespace = %ns,
                    delta,
                    error = %re,
                    "#9617: MCP update quota storage refund failed on write error"
                );
            }
            return Err(conflict_or_string(e));
        }
    };

    if !found {
        // FBL-12 — refund on the not-found tail (the row vanished
        // between the charge and the write); the growth never landed.
        if let Some((ref owner, ref ns, delta)) = quota_charge
            && let Err(re) = crate::quotas::refund_storage_only(conn, owner, ns, delta)
        {
            tracing::warn!(
                agent_id = %owner,
                namespace = %ns,
                delta,
                error = %re,
                "#9617: MCP update quota storage refund failed on not-found path"
            );
        }
        return Err(crate::errors::msg::MEMORY_NOT_FOUND.into());
    }

    // #8907 — regenerate the embedding when title or content changed; the
    // store layer already cleared the old vector with the text.
    let embed_status = if content_changed {
        reembed_changed_row(conn, &resolved_id, embedder, vector_index)?
    } else {
        crate::embeddings::EmbedStatus::Indexed
    };

    let mem =
        db::get(conn, &resolved_id).map_err(|e| crate::error_text::mcp_foreign_err("get", e))?;
    let mut receipt = json!({
        "updated": true,
        "edit_source": edit_source.as_str(),
        "memory": mem,
    });
    crate::embeddings::attach_embed_status(&mut receipt, &embed_status);
    Ok(receipt)
}

/// #8907 — re-embed row `id` after its document changed, through the one
/// embed decision ([`crate::embeddings::embed_document_with_status`]). The
/// store layer already cleared the old vector with the text change, so a
/// failure leaves the row vectorless and the returned degraded status goes
/// on the receipt; the vector index drops the id either way. The text and
/// its stored document bytes come from ONE row read, and the vector lands
/// through ONE compare-and-set statement
/// ([`crate::storage::embed_cas::write_embedding`]): when another writer
/// moved the document on, zero rows match, nothing is written (that
/// writer's vector stays) and the receipt says `Failed` (I-1, I-2).
pub fn reembed_changed_row(
    conn: &rusqlite::Connection,
    id: &str,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
) -> Result<crate::embeddings::EmbedStatus, String> {
    use crate::embeddings::{EMBED_FAILED_REASON, EmbedStatus};
    use crate::storage::embed_cas;
    let Some(emb) = embedder else {
        return Ok(crate::embeddings::no_embedder_status());
    };
    if let Some(idx) = vector_index {
        idx.remove(id);
    }
    let Some((m, snapshot)) = embed_cas::read_document(conn, id)
        .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
    else {
        return Err(crate::errors::msg::MEMORY_NOT_FOUND.into());
    };
    let text = crate::embeddings::embedding_document(&m.title, &m.content);
    let (vector, status) = crate::embeddings::embed_document_with_status(emb, &text);
    let Some(vector) = vector else {
        return Ok(status);
    };
    let space = emb.space_fingerprint();
    match embed_cas::write_embedding(conn, id, &vector, &space, Some(&snapshot)) {
        Ok(1) => {}
        Ok(rows) => {
            tracing::warn!(
                "update: document of {id} moved on before its vector write ({rows} rows)"
            );
            return Ok(EmbedStatus::Failed(EMBED_FAILED_REASON.to_string()));
        }
        Err(e) => {
            tracing::warn!("update: vector write failed for {id}: {e}");
            return Ok(EmbedStatus::Failed(EMBED_FAILED_REASON.to_string()));
        }
    }
    if let Some(idx) = vector_index {
        idx.insert(id.to_string(), vector);
    }
    Ok(status)
}

/// v0.7.0 Provenance Gap 1 (#884) — emit a structured CONFLICT
/// envelope as a JSON string when the underlying storage layer
/// returns a typed [`VersionConflict`]. Other errors stringify
/// verbatim so existing callers and tests continue to see the
/// historic error text.
fn conflict_or_string(e: anyhow::Error) -> String {
    if let Some(vc) = e.downcast_ref::<VersionConflict>() {
        json!({
            "status": "conflict",
            "id": vc.id,
            "expected_version": vc.expected,
            "current_version": vc.current,
        })
        .to_string()
    } else {
        // #3713 — anything that is not the typed conflict goes through the
        // ONE funnel: a typed `StorageError` / governance refusal keeps its
        // message, a driver chain is logged and rendered as the class.
        crate::error_text::mcp_foreign_err("update", e)
    }
}

// v1.0.0 #3152 — one transaction for the patch + lifecycle transition.
#[cfg(test)]
#[path = "update_3152_tests.rs"]
mod update_3152_tests;

#[cfg(test)]
#[path = "update/tests_schema.rs"]
mod d1_6_987_tests;

#[cfg(test)]
#[path = "update/tests_core.rs"]
mod tests_core;

#[cfg(test)]
#[path = "update/tests_provenance_and_governance.rs"]
mod tests_provenance_and_governance;

#[cfg(test)]
#[path = "update/tests_lifecycle_and_patch.rs"]
mod tests_lifecycle_and_patch;

#[cfg(test)]
#[path = "update/tests_cov_l.rs"]
mod tests_cov_l;
