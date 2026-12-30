// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;

use crate::models::field_names;
use crate::portability::link_restore::restore_links_on_conn;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::db;
use crate::models::{Memory, MemoryLink};
use crate::validate;

use crate::handlers::AppState;
use crate::handlers::MAX_BULK_SIZE;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;

pub async fn import_memories(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<ImportBody>,
) -> impl IntoResponse {
    if body.memories.len() > MAX_BULK_SIZE {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("import limited to {} memories", MAX_BULK_SIZE)})),
        )
            .into_response();
    }
    // #8741 round 1 (sec-F1) — the links list is bounded exactly as the
    // memories list is: every created link is one fan-out effect.
    if body.links.as_ref().is_some_and(|l| l.len() > MAX_BULK_SIZE) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": format!("import limited to {} links", MAX_BULK_SIZE)})),
        )
            .into_response();
    }

    // #956 (security-medium, 2026-05-20) — admin-role gate + provenance
    // restamp on `/api/v1/import`. Pre-#956 the handler resolved the
    // caller from `X-Agent-Id` but then took `mem.metadata.agent_id`
    // verbatim from the request body. Any authenticated caller could
    // submit `{"memories":[{"metadata":{"agent_id":"alice", ...}}]}`
    // and stamp alice's name on the imported row — same forge primitive
    // #874/#901/#905/#907/#909 closed across other surfaces. Mirrors
    // #957 (export) and the CLI `--trust-source`-off branch at
    // `src/cli/io.rs:97-118`.
    //
    // 1. Gate via `handlers::admin_role::require_admin` — sanitised
    //    `403 {"error":"admin role required"}` on non-admin callers,
    //    audited via `governance::audit::record_decision` whether
    //    admitted or rejected. Empty allowlist (v0.7.0 default) closes
    //    the endpoint to every caller (safe-by-default).
    //
    // 2. For each admitted row, restamp `metadata.agent_id` to the
    //    admin caller and preserve the body's original claim under
    //    `metadata.imported_from_agent_id` (only when the original
    //    differs from the caller — no provenance noise on identical
    //    writes). Mirrors the CLI restamp contract exactly.
    let caller = match crate::handlers::admin_role::require_admin(&app, &headers, "import_memories")
    {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // #913 (security-medium / SOC2, 2026-05-19) — admin/bulk-write audit.
    // Import landings can move thousands of memories in one call; emit a
    // single forensic-chain entry BEFORE the storage writes so the audit
    // trail captures the batch size + caller identity even on partial
    // success.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        "import_memories",
        "",
        crate::governance::audit::ForensicPayload::new()
            .number("memory_count", body.memories.len())
            .number("link_count", body.links.as_ref().map_or(0, Vec::len)),
    );

    // v0.9.0 G10.1 (#1827) — edge-parse the optional
    // `X-AI-Memory-Capability` header ONCE into the caller context; inert
    // unless `[capabilities].enabled`. The same token gates every row in the
    // batch.
    //
    // #3456 — hoisted out of the postgres branch so BOTH backends parse the
    // capability the same way and feed the SAME token to the governance
    // decision. Pre-#3456 only the postgres branch parsed it, because only the
    // postgres branch had a governance decision to feed.
    let capability = match crate::handlers::capability_from_headers(&headers, &caller) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // #10031 / #10034 (vote A-3) — every `memory_atom_columns[]` entry must
    // name a row of this body's `memories[]`, once, BEFORE any write; a miss
    // refuses the whole request with zero rows written.
    let atom_entries = body.memory_atom_columns;
    let agent_lineage = body.agent_lineage;
    let signed_events = body.signed_events;
    let quarantine_unverified = body.quarantine_unverified;
    let has_lineage = !agent_lineage.is_empty();
    let atom_bundle_ids: std::collections::HashSet<String> = if atom_entries.is_empty() {
        std::collections::HashSet::new()
    } else {
        body.memories.iter().map(|m| m.id.clone()).collect()
    };
    if !atom_entries.is_empty() {
        let view: std::collections::HashSet<&str> =
            atom_bundle_ids.iter().map(String::as_str).collect();
        if let Err(refused) = crate::portability::atom_columns::check_bundle(&atom_entries, &view) {
            return atom_columns_refused(refused.reason);
        }
    }
    // #956 provenance restamp closure. Applied per-row on both
    // backends BEFORE validate / governance / store so all downstream
    // consumers (governance enforce, store.store / db::insert) see
    // the admin caller as the row's principal.
    //
    // #3421 — returns the row's ORIGINAL `metadata.agent_id` claim (pre-restamp)
    // so the attestation reconcile below can apply the re-attribution rule: a
    // row this import RE-OWNED can never verify the original author's
    // `write_signature` against the new attribution, because the signed
    // `SignableWrite` envelope commits to `agent_id`.
    let restamp_agent_id = |mem: &mut Memory| -> Option<String> {
        if !mem.metadata.is_object() {
            mem.metadata = json!({});
        }
        let mut original: Option<String> = None;
        if let Some(obj) = mem.metadata.as_object_mut() {
            original = obj
                .get("agent_id")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String(caller.clone()),
            );
            if let Some(orig) = original.as_ref()
                && orig != &caller
            {
                obj.insert(
                    field_names::IMPORTED_FROM_AGENT_ID.to_string(),
                    serde_json::Value::String(orig.clone()),
                );
            }
            // #8443 (arXiv 2610.38209) - never keep a claimed content_principal.
            crate::role_grounding::restamp_untrusted_import(obj, original.as_deref(), &caller);
            // #10830 (`STD2-NHI-P0-1`) — corroboration is node-local; scrub any
            // wire `metadata.corroboration` on import.
            obj.remove(crate::corroboration::CORROBORATION_METADATA_KEY);
        }
        original
    };
    // #3421 (security-high) — NEVER trust wire attestation on the import
    // surface. Pre-fix this handler re-owned every row to the importing admin
    // (`restamp_agent_id`) but carried the body's `metadata.attest_level` and
    // `metadata.write_signature` through VERBATIM, so an unauthenticated body
    // minted a durable `agent_attested` row whose retained signature was
    // computed over a DIFFERENT agent_id / namespace / title — an attestation
    // no principal ever signed, which every downstream trust surface
    // (`row_is_agent_attested`, federation relay, the attestation census) then
    // believed. The CLI L1 route (`cli::io`, #2264) and the portability v2
    // route (`portability::import`) both already re-derive the attestation
    // from what the DESTINATION can verify; HTTP was the one surface that did
    // neither, so an attacker simply picked it.
    //
    // Resolve destination key HISTORY per row, after stripping any transported
    // binding and immediately before verification. The v97 storage trigger
    // prevents an earlier `_agents` row in this batch (row by row on postgres;
    // one transaction of per-row savepoints on sqlite, #10029) from
    // self-authorizing a later row. A lookup failure is fatal (500), never
    // silently "unenrolled".
    // v0.7.0 Wave-3 Continuation 3 (Phase 18) — postgres-backed daemons
    // route through the SAL trait. We re-use `app.store.store(...)` per
    // memory (the upsert path that preserves agent_id immutability) and
    // `app.store.link(...)` for each link; partial-success surfaces the
    // same `{imported, errors}` envelope as the sqlite path.
    // #10400 — postgres-backed daemons route the entire import (per-row gates,
    // inserts under per-row savepoints, link restoration, and optional
    // `memory_atom_columns[]` sidecar) through ONE `MemoryStore::import_rows`
    // transaction so a refusal rolls every row and link back with zero partial
    // state (matching the SQLite `WriteTxn` contract).
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let ctx = crate::store::CallerContext::for_agent(caller.clone())
            .with_capability(capability.clone())
            .with_server_stamped_principal();
        let wire_lineage = if has_lineage {
            lineage_dtos_to_wire(&agent_lineage)
        } else {
            Vec::new()
        };
        let outcome = match app
            .store
            .import_rows(
                &ctx,
                crate::store::AdminImportRequest {
                    caller,
                    memories: body.memories,
                    links: body.links.unwrap_or_default(),
                    atom_entries,
                    agent_lineage,
                    signed_events,
                    quarantine_unverified,
                },
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::store::StoreError::InvalidInput { detail }) => {
                return atom_columns_refused(detail);
            }
            Err(crate::store::StoreError::IntegrityFailed { detail }) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": detail,
                        "code": crate::errors::error_codes::VALIDATION_FAILED,
                    })),
                )
                    .into_response();
            }
            Err(err) => {
                tracing::error!("import_memories(postgres): atomic import failed: {err}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "import rolled back: backend write failed"})),
                )
                    .into_response();
            }
        };

        let linked: Vec<MemoryLink> = outcome
            .landed_links
            .into_iter()
            .map(federation_link)
            .collect();
        let mut effects = Vec::new();
        if !wire_lineage.is_empty() {
            effects.push(crate::handlers::fed_fanout::OwnedEffect::LineageRecords(
                wire_lineage,
            ));
        }
        let mut unread: Vec<String> = Vec::new();
        for stored_id in &outcome.stored_ids {
            match app.store.get(&ctx, stored_id).await {
                Ok(mem) => effects.push(crate::handlers::fed_fanout::OwnedEffect::Store(mem)),
                Err(e) => {
                    tracing::warn!("import_memories(postgres): read-back of {stored_id}: {e}");
                    unread.push(stored_id.clone());
                }
            }
        }
        // #9996 — each imported link carries both endpoint namespaces.
        for link in linked {
            let ns = crate::handlers::fed_fanout::link_namespaces_store(
                &app,
                &ctx,
                &link.source_id,
                &link.target_id,
            )
            .await;
            effects.push(crate::handlers::fed_fanout::OwnedEffect::Link(link, ns));
        }
        let mut receipt = json!({
            "imported": outcome.imported,
            "errors": outcome.errors,
            "pending": outcome.pending,
            (field_names::PUBKEY_BINDINGS_STRIPPED): outcome.pubkey_bindings_stripped,
            (field_names::STORAGE_BACKEND): "postgres",
        });
        outcome.link_receipt.insert_into(&mut receipt);
        if let Some(absent) = outcome.atoms_absent {
            absent.insert_into(&mut receipt);
        }
        if has_lineage {
            insert_lineage_receipt(
                &mut receipt,
                outcome.agent_lineage_staged,
                outcome.lineage_rebound,
                &outcome.lineage_warnings,
            );
        }
        return import_delivered(&app, effects, &unread, receipt).await;
    }

    let lock = app.db.lock().await;
    // #10029 / #10031 (vote A-3) — the sqlite import is one transaction: each
    // row under its own savepoint (a refused row leaves nothing behind and the
    // batch goes on), then the sidecar, then one commit. A sidecar refusal
    // rolls every row back.
    let import_txn = match crate::storage::connection::WriteTxn::begin(&lock.0) {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("import_memories: import transaction did not open: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "import transaction did not open"})),
            )
                .into_response();
        }
    };
    let prior_lineage = if has_lineage {
        match crate::portability::lineage_rebind::sqlite_prior_lineage_state(
            &lock.0,
            &agent_lineage,
        ) {
            Ok(p) => p,
            Err(e) => {
                drop(import_txn);
                return lineage_rebind_err_to_response(&e);
            }
        }
    } else {
        Vec::new()
    };
    let claimed_agent_memories: Vec<Memory> = if has_lineage {
        body.memories
            .iter()
            .filter(|m| m.namespace == crate::models::AGENTS_NAMESPACE)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let mut imported = 0usize;
    let mut stored_ids: Vec<String> = Vec::new();
    // #10411 F2/F3a — the rows this import wrote under their own id (not
    // already present), and the bundle ids a merge landed on another row.
    let mut atom_written: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut atom_merged: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut linked: Vec<MemoryLink> = Vec::new();
    let mut pubkey_bindings_stripped = 0usize;
    let mut errors = Vec::new();
    let mut pending: Vec<serde_json::Value> = Vec::new();
    for mut mem in body.memories {
        // #956 — restamp before validate / insert.
        let original_claim = restamp_agent_id(&mut mem);
        if crate::storage::strip_unproven_agent_pubkey_binding(&mut mem) {
            pubkey_bindings_stripped += 1;
            errors.push(format!(
                "{}: warning — imported agent_pubkey binding stripped; admin role is not target-agent key possession",
                mem.id
            ));
            tracing::warn!(
                memory_id = %mem.id,
                "import_memories(sqlite): _agents public-key binding stripped (#3464)"
            );
        }
        let resolved_pubkeys = if let Some(author) =
            crate::identity::attest::presented_attestation_author_needing_bound_key(
                &mem,
                original_claim.as_deref(),
            ) {
            match db::agent_pubkey_for_attestation_at(&lock.0, author, &mem.created_at) {
                Ok(bound) => Some(bound),
                Err(e) => {
                    tracing::error!(
                        memory_id = %mem.id,
                        "import_memories: signed row refused because destination key-history resolution failed: {e}"
                    );
                    errors.push("import refused: destination key history unavailable".to_string());
                    continue;
                }
            }
        } else {
            None
        };
        // #3421 — sqlite twin of the postgres reconcile above (one shared
        // funnel, `identity::attest::reconcile_imported_attestation`).
        let attest = crate::identity::attest::reconcile_imported_attestation(
            &mut mem,
            original_claim.as_deref(),
            true,
            resolved_pubkeys.as_ref(),
        );
        if let Some(cause) = attest.skipped() {
            tracing::warn!(
                memory_id = %mem.id,
                "import_memories: row skipped — {cause} (#3421)"
            );
            errors.push(format!("import refused: {cause}"));
            continue;
        }
        if let Some(cause) = attest.downgraded() {
            tracing::warn!(
                memory_id = %mem.id,
                "import_memories: row asserted attest_level=agent_attested but landed \
                 claimed — {cause} (#3421)"
            );
        }
        crate::portability::import::normalise_import_overlay(&mut mem, false);
        if let Err(e) = validate::RequestValidator::validate_memory(&mem) {
            // Issue #851: never echo `<id>: <validate error>` paired —
            // the combo reflects the caller's request and the inner
            // string can carry validate template detail. Sanitize + log.
            tracing::warn!(
                "import_memories: validate_memory failed for {}: {e}",
                mem.id
            );
            errors.push(crate::handlers::sanitize_bulk_row_error(&e.to_string()).to_string());
            continue;
        }
        crate::portability::import::quarantine_if_unverified_import(
            &mut mem,
            quarantine_unverified,
        );

        // #3456 (security-high) — namespace-governance enforcement on the
        // SQLITE import lane. F-A2A1.5 (#705) gated the postgres branch
        // because an imported row is a Store action and must be gated by the
        // destination namespace's standard; the sqlite branch was never
        // followed up, so the SAME admin request against a sqlite-backed
        // daemon bypassed a `write: Deny` / `write: Approve` standard entirely
        // while the postgres-backed daemon refused it or parked it pending —
        // a backend-dependent authorization outcome for one wire call.
        //
        // This is import-specific, not a sqlite-wide gap: every sibling sqlite
        // write funnel already gates (`handlers::create` GovernedAction::Store,
        // `handlers::bulk`, MCP `memory_store`). `db::insert` does consult the
        // substrate `GOVERNANCE_PRE_WRITE` hook + the why_trace gate, but that
        // is the operator-signed SUBSTRATE layer — a different control from the
        // namespace STANDARD decision restored here.
        //
        // Byte-parity with the postgres branch above: the same
        // `consult_pre_governance_decision_gate` presence consult, the same
        // `GovernedAction::Store` decision through the sqlite-native
        // `db::enforce_governance` twin, the same per-row dispositions and the
        // same refusal strings, so a caller cannot tell the two lanes apart.
        use crate::models::GovernanceDecision;
        // Post-#956 restamp, agent_id is always the admin caller.
        let agent_id = mem
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or(caller.as_str());
        let payload_for_pending = serde_json::to_value(&mem).unwrap_or_else(|_| json!({}));
        // #2356 (W1A6-03) — `pre_governance_decision` presence consult BEFORE
        // the per-row governance decision dispatches. A refusal accumulates as
        // a row error (mirroring the Deny arm) so the import envelope stays
        // shape-stable.
        if let Err(reason) = crate::mcp::consult_pre_governance_decision_gate(
            &mem.namespace,
            "store",
            agent_id,
            None,
        ) {
            errors.push(format!("{}: {reason}", mem.id));
            continue;
        }
        match db::enforce_governance(
            &lock.0,
            crate::models::GovernedAction::Store,
            &mem.namespace,
            agent_id,
            None,
            None,
            &payload_for_pending,
            capability.as_ref(),
        ) {
            Ok(GovernanceDecision::Allow) => {}
            Ok(GovernanceDecision::Deny(refusal)) => {
                let mut msg = String::with_capacity(mem.id.len() + 2 + 50 + refusal.reason.len());
                msg.push_str(&mem.id);
                msg.push_str(": ");
                msg.push_str(&crate::governance::deny_message(
                    "import",
                    crate::governance::DenyGate::Governance,
                    &refusal.reason,
                ));
                errors.push(msg);
                continue;
            }
            Ok(GovernanceDecision::Pending(pending_id)) => {
                pending.push(json!({
                    "id": mem.id,
                    "namespace": mem.namespace,
                    (field_names::PENDING_ID): pending_id,
                }));
                continue;
            }
            Err(e) => {
                errors.push(format!("{}: governance error: {e}", mem.id));
                continue;
            }
        }

        // #10411 F3a — whether the row takes its sidecar entry, read inside
        // the same savepoint as the write so the two act on one state: a row
        // no reader can see is one this import writes; a visible row takes
        // the entry only under the shared `written_row_takes_entry` rule,
        // from the rows before and after the write (the postgres branch
        // decides from the same two `get` reads).
        match crate::portability::atom_columns::in_row_savepoint(&lock.0, || {
            // #8932 / #8968 — cross-owner (title, namespace) owner_guard:
            // never allow an imported memory to silently overwrite an existing
            // row with a different id owned by another agent.
            if let Some(existing_id) =
                db::find_by_title_namespace(&lock.0, &mem.title, &mem.namespace, None)?
                && existing_id != mem.id
                && let Some(existing) = db::get(&lock.0, &existing_id)?
            {
                let existing_owner = existing
                    .metadata
                    .get(crate::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let incoming_owner = mem
                    .metadata
                    .get(crate::META_KEY_AGENT_ID)
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let (Some(eo), Some(io)) = (existing_owner, incoming_owner)
                    && eo != io
                {
                    anyhow::bail!(
                        "owner_guard: refusing cross-owner (title, namespace) overwrite of {existing_id} (#8932/#8968)"
                    );
                }
            }
            let before = match db::get(&lock.0, &mem.id)? {
                None => None,
                Some(existing) => Some((
                    !db::imported_row_diverges(&existing, &mem),
                    crate::portability::atom_columns::columns_all_null(&lock.0, &mem.id)?,
                )),
            };
            let stored = if signed_events.is_empty() {
                db::insert(&lock.0, &mem)?
            } else {
                db::insert_without_audit(&lock.0, &mem)?
            };
            let takes = match before {
                None => true,
                Some((before_same, before_all_null)) => {
                    let after_same = db::get(&lock.0, &mem.id)?
                        .is_some_and(|after| !db::imported_row_diverges(&after, &mem));
                    crate::portability::atom_columns::written_row_takes_entry(
                        before_same,
                        before_all_null,
                        after_same,
                    )
                }
            };
            Ok((takes, stored))
        }) {
            Ok((takes, stored_id)) => {
                imported += 1;
                if stored_id != mem.id {
                    atom_merged.insert(mem.id.clone(), stored_id.clone());
                } else if takes {
                    atom_written.insert(stored_id.clone());
                }
                stored_ids.push(stored_id);
            }
            Err(e) => {
                // Issue #851: db::insert errors include raw rusqlite
                // text (SQL fragments, constraint names). Sanitize.
                tracing::warn!("import_memories: db::insert failed for {}: {e}", mem.id);
                errors.push(crate::handlers::sanitize_bulk_row_error(&e.to_string()).to_string());
            }
        }
    }
    // #869 audit (Category B — safe default): sqlite branch mirror of
    // the postgres-branch links loop above; same empty-vec semantics.
    // #10393 — sqlite twin of the postgres loop: the same rule, the ONE
    // SQLite link write, behind the gates `create_link` ran. #10414 N-2: the
    // link gates check the authenticated admin principal `require_admin`
    // resolved above, the same principal the PostgreSQL branch's ctx holds.
    let (link_receipt, landed) = restore_links_on_conn(
        &lock.0,
        body.links.unwrap_or_default(),
        &caller,
        crate::handlers::sanitize_bulk_row_error,
    );
    linked.extend(landed.into_iter().map(federation_link));
    // #10031 — the sidecar, after every live row and link, inside the import
    // transaction: only rows this import wrote take an entry; an absent
    // parent or row rolls the whole import back.
    // #10411 F1 (vote A-2) — the atoms restored with `atom_of` NULL; the
    // receipt keys are present only with a sidecar, as on postgres.
    let mut atoms_absent: Option<crate::portability::atom_columns::AtomParentsAbsent> = None;
    if !atom_entries.is_empty() {
        if let Err(refused) =
            crate::portability::atom_columns::check_merged(&atom_entries, &atom_merged)
        {
            drop(import_txn);
            return atom_columns_refused(refused.reason);
        }
        // #7096 (Campaign X6 parity with `store/postgres/import_10400.rs`):
        // if any sidecar entry's own row or bundled `atom_of` parent failed
        // per-row validation/write, roll back the whole import transaction
        // instead of silently skipping the sidecar entry and committing partial rows.
        let written_set: std::collections::HashSet<&str> =
            stored_ids.iter().map(String::as_str).collect();
        let bundle_set: std::collections::HashSet<&str> =
            atom_bundle_ids.iter().map(String::as_str).collect();
        let needed_entries: Vec<_> = atom_entries
            .iter()
            .filter(|e| !written_set.contains(e.id.as_str()) || atom_written.contains(&e.id))
            .cloned()
            .collect();
        if let Some(first_missing) = crate::portability::atom_columns::unwritten_needed(
            &needed_entries,
            &bundle_set,
            &written_set,
        )
        .first()
        {
            drop(import_txn);
            return atom_columns_refused(crate::portability::atom_columns::reason_row_absent(
                first_missing,
            ));
        }
        match crate::portability::atom_columns::apply(&lock.0, &atom_entries, &|id| {
            atom_written.contains(id)
        }) {
            Ok(applied) => atoms_absent = Some(applied.parents_absent),
            Err(e) => {
                drop(import_txn);
                return match e.downcast::<crate::portability::atom_columns::AtomColumnsRefused>() {
                    Ok(refused) => atom_columns_refused(refused.reason),
                    Err(other) => {
                        tracing::error!("import_memories: atom columns apply failed: {other}");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": "import rolled back: atom columns apply failed"})),
                        )
                            .into_response()
                    }
                };
            }
        }
    }
    let (agent_lineage_staged, lineage_rebound, lineage_warnings) = if has_lineage {
        match crate::portability::lineage_rebind::sqlite_stage_and_rebind_lineage(
            &lock.0,
            &prior_lineage,
            &claimed_agent_memories,
            &agent_lineage,
            &signed_events,
        ) {
            Ok((staged, _, rebound, _, warnings)) => (staged, rebound, warnings),
            Err(e) => {
                drop(import_txn);
                return lineage_rebind_err_to_response(&e);
            }
        }
    } else {
        (0, 0, Vec::new())
    };
    if let Err(e) = import_txn.commit() {
        tracing::error!("import_memories: import commit failed: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "import rolled back: commit failed"})),
        )
            .into_response();
    }
    let mut effects = Vec::new();
    if has_lineage {
        let wire_lineage = lineage_dtos_to_wire(&agent_lineage);
        if !wire_lineage.is_empty() {
            effects.push(crate::handlers::fed_fanout::OwnedEffect::LineageRecords(
                wire_lineage,
            ));
        }
    }
    let mut unread: Vec<String> = Vec::new();
    for stored_id in &stored_ids {
        match db::get(&lock.0, stored_id).ok().flatten() {
            Some(mem) => effects.push(crate::handlers::fed_fanout::OwnedEffect::Store(mem)),
            None => unread.push(stored_id.clone()),
        }
    }
    // #9996 — each imported link carries both endpoint namespaces, read
    // under the lock.
    for link in linked {
        let ns = crate::handlers::fed_fanout::link_namespaces_sqlite(
            &lock.0,
            &link.source_id,
            &link.target_id,
        );
        effects.push(crate::handlers::fed_fanout::OwnedEffect::Link(link, ns));
    }
    drop(lock);
    // #3456 — the sqlite envelope now carries `pending`, so an `Approve`
    // namespace standard is EXPRESSIBLE on this backend: pre-fix a caller had
    // no way to learn a row was parked awaiting consensus, because the sqlite
    // lane never produced one. Additive — `imported` / `errors` are unchanged,
    // and an empty `pending` is the ordinary case.
    let mut receipt = json!({
        "imported": imported,
        "errors": errors,
        "pending": pending,
        (field_names::PUBKEY_BINDINGS_STRIPPED): pubkey_bindings_stripped,
    });
    link_receipt.insert_into(&mut receipt);
    if let Some(absent) = atoms_absent {
        absent.insert_into(&mut receipt);
    }
    if has_lineage {
        insert_lineage_receipt(
            &mut receipt,
            agent_lineage_staged,
            lineage_rebound,
            &lineage_warnings,
        );
    }
    import_delivered(&app, effects, &unread, receipt).await
}

fn insert_lineage_receipt(
    receipt: &mut serde_json::Value,
    staged: usize,
    rebound: usize,
    warnings: &[String],
) {
    receipt["agent_lineage_staged"] = json!(staged);
    receipt["lineage_rebound"] = json!(rebound);
    if !warnings.is_empty() {
        receipt["lineage_warnings"] = json!(warnings);
    }
}

/// #10830 (`NHI-P1-6`) — convert verified imported `LineageDto`s into federation
/// wire records for outbound `broadcast_lineage_records_quorum` fanout.
fn lineage_dtos_to_wire(
    dtos: &[crate::portability::dto::LineageDto],
) -> Vec<crate::identity::lineage::WireLineageRecord> {
    dtos.iter()
        .filter_map(|dto| {
            let export = dto.clone().try_into_domain().ok()?;
            Some(crate::identity::lineage::WireLineageRecord::from_record(
                &export.record,
                &export.signature,
                None,
            ))
        })
        .collect()
}

/// 3-agent vote (71472661) L-8 — the federation wire never carries a link's
/// `attest_level`: every receiver derives it by verifying the signature.
fn federation_link(mut link: MemoryLink) -> MemoryLink {
    link.attest_level = None;
    link
}

/// #8741 (#9153) — the import receipt after every imported row and link
/// went through the ONE bulk funnel (both backends): `200` with the batch
/// quorum fields, or the exact `202 quorum_met false`. #8741 round 1
/// (F7): every readable effect is delivered first; rows that committed but
/// could not be read back then make the response the exact
/// `FANOUT_READBACK_FAILED` 202 naming the first unread id and the count.
async fn import_delivered(
    app: &AppState,
    effects: Vec<crate::handlers::fed_fanout::OwnedEffect>,
    unread: &[String],
    mut receipt: serde_json::Value,
) -> axum::response::Response {
    if let Err(resp) =
        crate::handlers::fed_fanout::fanout_effects_into(app, effects, &mut receipt).await
    {
        return resp;
    }
    let delivered = crate::handlers::fed_fanout::unread_detail(unread).map_or(Ok(()), |detail| {
        crate::handlers::fed_fanout::readback_failed(app, &detail)
    });
    match delivered {
        Ok(()) => Json(receipt).into_response(),
        Err(resp) => resp,
    }
}

#[derive(serde::Deserialize)]
pub struct ImportBody {
    pub memories: Vec<Memory>,
    #[serde(default)]
    pub links: Option<Vec<MemoryLink>>,
    /// #10031 / #10034 — the restore-only atomisation columns of the rows in
    /// `memories` (the admin export's sidecar). Absent means none.
    #[serde(default)]
    pub memory_atom_columns: Vec<crate::portability::dto::AtomColumnsDto>,
    /// #10402 — optional `agent_lineage` succession records to restore
    /// atomically alongside `memories` and rebind verified `_agents` keys.
    #[serde(default)]
    pub agent_lineage: Vec<crate::portability::dto::LineageDto>,
    /// #10402 — optional `signed_events` witness rows accompanying `agent_lineage`.
    #[serde(default)]
    pub signed_events: Vec<crate::portability::dto::SignedEventDto>,
    /// #10646 (`G-16`) — quarantine imported memories lacking verified `agent_attested` provenance.
    #[serde(default)]
    pub quarantine_unverified: bool,
}

/// #3707 / #10402 — sanitize SQLite lineage-rebind errors before rendering on
/// the HTTP wire: storage driver errors route through [`handler_error_500`],
/// and domain validation failures log detail server-side without echoing raw
/// `anyhow::Error` display text to callers.
fn lineage_rebind_err_to_response(err: &anyhow::Error) -> axum::response::Response {
    if err.downcast_ref::<rusqlite::Error>().is_some() {
        return crate::handlers::errors::handler_error_500(err);
    }
    tracing::warn!("import_memories: lineage rebind validation failed: {err}");
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "agent lineage rebind failed validation",
            "code": crate::errors::error_codes::VALIDATION_FAILED,
        })),
    )
        .into_response()
}

/// #10031 / #10034 — the exact sidecar refusal, before any write: `400` with
/// the [`crate::portability::atom_columns::AtomColumnsRefused`] text.
fn atom_columns_refused(reason: String) -> axum::response::Response {
    let refused = crate::portability::atom_columns::AtomColumnsRefused { reason };
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": refused.to_string(),
            "code": crate::errors::error_codes::VALIDATION_FAILED,
        })),
    )
        .into_response()
}
