// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use serde_json::json;

use crate::db;
use crate::mcp::param_names::ON_CONFLICT;
use crate::mcp::tools::OnConflictMode;
use crate::models::Memory;
use crate::models::field_names;

use crate::handlers::AppState;

use super::ledger::{BulkLedger, PreparedRow, classify_persisted, memory_quota_bytes};
use super::post_commit::{distinct_committed_rows, run_bulk_post_commit};

/// Sqlite persist stage.
///
/// #2550-cluster note: this branch additionally gained the namespace-GOVERNANCE
/// consult it never had. The postgres bulk branch has enforced it since
/// F-A2A1.5 (#705) and single-create enforces it on both backends
/// (`create::enforce_create_governance`), but the sqlite bulk branch went
/// straight from the quota check to `db::insert` — the same
/// re-implementation-omits-a-stage root cause as the five filed issues, on the
/// security-most-relevant stage of the funnel.
#[allow(clippy::too_many_arguments)]
pub(super) async fn bulk_create_sqlite(
    app: &AppState,
    headers: &axum::http::HeaderMap,
    caller: &str,
    capability: Option<&crate::governance::capability::CapabilityToken>,
    require_attest: bool,
    prepared: Vec<PreparedRow>,
    embedding_space: Option<String>,
    mut ledger: BulkLedger,
) -> axum::response::Response {
    use crate::models::{GovernanceDecision, GovernedAction};

    let mut outcomes: Vec<(usize, String, String)> = Vec::new();
    let mut committed: Vec<(Memory, Option<Vec<f32>>)> = Vec::new();
    // #2874 — keys that have DURABLY LANDED earlier in THIS batch. Drives the
    // fail-closed write routing below: the FIRST occurrence of an `error`-mode
    // key writes through `db::insert_no_overwrite` (fail-closed against a row
    // that raced past the Stage-2 pre-existing probe), while a later in-batch
    // SIBLING whose key already landed here keeps the legacy upsert so the
    // #2725 last-wins in-batch dedup is preserved (never a self-conflict).
    let mut landed_this_batch: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    {
        let lock = app.db.lock().await;
        // #2725 (CB-23) — snapshot each `error`-mode row's PRE-EXISTING
        // `(title, namespace)` → id BEFORE the sequential upsert loop inserts
        // anything, so a row colliding with an in-batch sibling (which this
        // loop is about to create) is NOT mistaken for a pre-existing
        // collision — that stays the `deduped_rows[]` collapse. `None` caches a
        // confirmed miss so a repeated key is probed once. Only `error` rows
        // consult it (`version` renames, `merge` upserts unconditionally).
        let mut pre_existing: std::collections::HashMap<(String, String), Option<String>> =
            std::collections::HashMap::new();
        for row in &prepared {
            if row.on_conflict != OnConflictMode::Error {
                continue;
            }
            let key = (row.mem.title.clone(), row.mem.namespace.clone());
            if let std::collections::hash_map::Entry::Vacant(slot) = pre_existing.entry(key) {
                // #3696 — as the bulk caller: an occupant it cannot read is
                // never named (the write's admission refuses it unnamed).
                let existing = db::find_by_title_namespace(
                    &lock.0,
                    &row.mem.title,
                    &row.mem.namespace,
                    Some(caller).filter(|c| !c.is_empty()),
                )
                .ok()
                .flatten();
                slot.insert(existing);
            }
        }
        for mut row in prepared {
            // #1919 (CWE-288) — per-row agent attestation, mirroring the
            // single-create sqlite gate. A forged / unverifiable signature (or,
            // under required-attestation, an unsigned row — already
            // batch-rejected above, kept here as a fail-closed backstop)
            // REJECTS the row so it is never persisted or fanned out.
            // #9554 — resolve pre-existing collision disposition BEFORE
            // signature verification & replay-ledger admission so a signed
            // `on_conflict=version` row NEVER mutates `title` post-verify
            // (which persisted a broken `write_signature`) and never burns its
            // replay-ledger slot on a rejected conflict.
            let has_sig = row
                .signature
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            match row.on_conflict {
                OnConflictMode::Error => {
                    let key = (row.mem.title.clone(), row.mem.namespace.clone());
                    if let Some(existing_id) = pre_existing.get(&key).and_then(|o| o.as_deref()) {
                        ledger.reject_conflict(row.index, existing_id);
                        continue;
                    }
                }
                OnConflictMode::Version => {
                    match db::next_versioned_title(&lock.0, &row.mem.title, &row.mem.namespace) {
                        Ok(title) if has_sig && title != row.mem.title => {
                            ledger.reject(
                                row.index,
                                ON_CONFLICT,
                                crate::identity::signed_store_policy::SIGNED_VERSION_CONFLICT_REFUSAL,
                            );
                            continue;
                        }
                        Ok(title) => row.mem.title = title,
                        Err(e) => {
                            ledger.reject(row.index, ON_CONFLICT, &e.to_string());
                            continue;
                        }
                    }
                }
                OnConflictMode::Merge => {}
            }

            if let Some(sig_b64) = row
                .signature
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match crate::identity::attest::prepare_signed_store(
                    sig_b64,
                    row.signed_created_at.as_deref(),
                ) {
                    Ok((sig_bytes, signed_created_at)) => {
                        row.mem.created_at = signed_created_at.to_string();
                        let signer_screen_mode =
                            crate::identity::signed_store_policy::parse_signer_screen_mode(headers);
                        let attest_level =
                            match crate::storage::signed_store_policy::verify_signed_store_sync(
                                &lock.0,
                                &mut row.mem,
                                caller,
                                &sig_bytes,
                                crate::identity::attest::WriteSurface::HttpDirect,
                                signer_screen_mode,
                            ) {
                                crate::identity::signed_store_policy::SignedAttestOutcome::Verified(
                                    level,
                                ) => level,
                                crate::identity::signed_store_policy::SignedAttestOutcome::ScreenModeMismatch {
                                    signer_mode,
                                    daemon_mode,
                                } => {
                                    let msg = crate::identity::signed_store_policy::format_screen_mode_mismatch_refusal(
                                        signer_mode,
                                        daemon_mode,
                                    );
                                    ledger.reject(row.index, "signature", &msg);
                                    continue;
                                }
                                crate::identity::signed_store_policy::SignedAttestOutcome::Failed(
                                    e,
                                ) => {
                                    ledger.reject(row.index, "signature", &e.to_string());
                                    continue;
                                }
                            };
                        // #3419 + #9510 — admit to replay ledger and persist
                        // `metadata.write_signature` ONLY when `attest_level == AgentAttested`.
                        match crate::storage::attest_admission::finalize_signed_write_sync(
                            &lock.0,
                            &mut row.mem,
                            caller,
                            &sig_bytes,
                            attest_level,
                        ) {
                            Ok(crate::identity::attest::AttestedWriteAdmission::Fresh) => {}
                            Ok(crate::identity::attest::AttestedWriteAdmission::Replay) => {
                                ledger.reject(
                                    row.index,
                                    "signature",
                                    crate::identity::attest::ATTESTED_WRITE_REPLAY_REFUSAL,
                                );
                                continue;
                            }
                            Err(msg) => {
                                ledger.reject(row.index, "signature", &msg);
                                continue;
                            }
                        }
                    }
                    Err(msg) => {
                        ledger.reject(row.index, "signature", &msg);
                        continue;
                    }
                }
            } else if require_attest
                && let Err(e) = crate::storage::attest_admission::stamp_attestation_sync(
                    &lock.0,
                    &mut row.mem,
                    caller,
                    None,
                    crate::identity::attest::WriteSurface::HttpDirect,
                )
            {
                ledger.reject(row.index, "signature", &e.to_string());
                continue;
            }

            // Namespace governance — sqlite parity with the postgres bulk
            // branch (F-A2A1.5 #705) and with single-create.
            let agent_for_gov = row
                .mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL);
            // #2356 (W1A6-03) — `pre_governance_decision` presence consult
            // BEFORE the per-row governance decision dispatches.
            if let Err(reason) = crate::mcp::consult_pre_governance_decision_gate(
                &row.mem.namespace,
                "store",
                agent_for_gov,
                None,
            ) {
                ledger.reject(row.index, "namespace", &reason);
                continue;
            }
            let payload = serde_json::to_value(&row.mem).unwrap_or_else(|_| json!({}));
            match db::enforce_governance(
                &lock.0,
                GovernedAction::Store,
                &row.mem.namespace,
                agent_for_gov,
                None,
                None,
                &payload,
                capability,
            ) {
                Ok(GovernanceDecision::Allow) => {}
                Ok(GovernanceDecision::Deny(refusal)) => {
                    ledger.reject(
                        row.index,
                        "namespace",
                        &format!("denied by governance: {}", refusal.reason),
                    );
                    continue;
                }
                Ok(GovernanceDecision::Pending(pending_id)) => {
                    ledger.pending.push(json!({
                        "index": row.index,
                        "title": row.mem.title,
                        "namespace": row.mem.namespace,
                        (field_names::PENDING_ID): pending_id,
                    }));
                    continue;
                }
                Err(e) => {
                    ledger.reject(row.index, "namespace", &e.to_string());
                    continue;
                }
            }

            // #1788 (5-agent vote 4d3ea1c5) — charge the per-agent daily write
            // quota PER ROW so the bulk surface is not a quota-bypass
            // amplifier. A row that would exceed the cap is rejected and NOT
            // persisted (partial fill).
            let quota_op = crate::quotas::QuotaOp::Memory {
                bytes: memory_quota_bytes(&row.mem),
            };
            if !caller.is_empty()
                && let Err(e) = crate::storage::quotas_sqlite::check_and_record(
                    &lock.0,
                    caller,
                    &row.mem.namespace,
                    quota_op,
                )
            {
                match e {
                    crate::quotas::QuotaCheckError::Quota(qe) => {
                        ledger.reject(row.index, "quota", &qe.to_string());
                    }
                    crate::quotas::QuotaCheckError::Sql(se) => {
                        tracing::error!("bulk_create: quota substrate error: {se}");
                        ledger.reject(row.index, "quota", crate::errors::msg::QUOTA_CHECK_FAILED);
                    }
                }
                continue;
            }

            // #2874 — under the default `on_conflict=error` disposition the
            // write must be ATOMICALLY fail-closed so a row racing into
            // `(title, namespace)` BETWEEN the Stage-2 pre-existing probe and
            // this write can no longer be silently upsert-overwritten (the
            // North-Star lost-update the single-create #2771 fix already closed
            // on the create funnel). The FIRST occurrence of a key routes
            // through `db::insert_no_overwrite` (`INSERT … ON CONFLICT DO
            // NOTHING` → typed `ConflictError`); an in-batch SIBLING whose key
            // already LANDED in this batch keeps the legacy upsert so the #2725
            // last-wins in-batch dedup is preserved (NOT turned into a
            // self-conflict). `merge`/`version` always keep the upsert.
            let key = (row.mem.title.clone(), row.mem.namespace.clone());
            let fail_closed =
                row.on_conflict == OnConflictMode::Error && !landed_this_batch.contains(&key);
            let bulk_viewer = Some(caller).filter(|c| !c.is_empty());
            let insert_result = if fail_closed {
                db::insert_no_overwrite_as(&lock.0, &row.mem, bulk_viewer)
            } else {
                db::insert_as(&lock.0, &row.mem, bulk_viewer)
            };
            match insert_result {
                Ok(returned_id) => {
                    landed_this_batch.insert(key);
                    // Issue #219 parity — persist the vector so semantic recall
                    // can find this row immediately (#2594).
                    if let (Some(vec), Some(space)) = (row.embedding.as_ref(), &embedding_space)
                        && let Err(e) = db::set_embedding(&lock.0, &returned_id, vec, space)
                    {
                        tracing::warn!("failed to store embedding for {returned_id}: {e}");
                    }
                    outcomes.push((row.index, row.mem.id.clone(), returned_id.clone()));
                    // Adopt the PERSISTED id before the row leaves this loop.
                    // `db::insert` returns the EXISTING row's id when the
                    // write landed on the `(title, namespace)` conflict arm,
                    // and both consumers below key on it: the HNSW index would
                    // otherwise be seeded with an id that resolves to NOTHING
                    // in the database (recall returns a hit whose `get` 404s —
                    // a WRONG result, not merely a missing one), and the
                    // federation fanout would publish the minted id to peers,
                    // creating a DIVERGENT row there for content that upserted
                    // here. Single-create has done this since #866
                    // (`fanout_and_assemble_create_response` sets
                    // `mem_echo.id = actual_id`); bulk re-implemented the
                    // funnel and omitted it, so an upsert drifted ids across
                    // the fleet.
                    row.mem.id = returned_id;
                    committed.push((row.mem, row.embedding));
                }
                Err(e) => {
                    // #1788 — refund the quota charge since the insert failed
                    // (a fail-closed conflict never landed a row, so the
                    // per-row charge above must be returned, exactly as any
                    // other write failure).
                    if !caller.is_empty()
                        && let Err(re) = crate::quotas::refund_op(
                            &lock.0,
                            caller,
                            &row.mem.namespace,
                            crate::quotas::QuotaOp::Memory {
                                bytes: memory_quota_bytes(&row.mem),
                            },
                        )
                    {
                        crate::quotas::log_refund_op_failed(caller, &re);
                    }
                    // #2874 — the fail-closed `db::insert_no_overwrite` refused
                    // a `(title, namespace)` collision that raced past Stage-2's
                    // probe. Surface it as the SAME typed 409-class conflict
                    // (carrying `existing_id`) the pre-existing-collision arm
                    // emits — NEVER a silent overwrite, and distinct from a
                    // generic store error. Mirrors single-create #2771.
                    if let Some(conflict) = e.downcast_ref::<crate::storage::ConflictError>() {
                        ledger.reject_conflict(row.index, &conflict.existing_id);
                    } else {
                        ledger.reject(row.index, "store", &e.to_string());
                    }
                }
            }
        }
    }
    classify_persisted(&outcomes, &mut ledger);

    // #2594 — HNSW warm-up AFTER the DB lock drops, mirroring single-create.
    if !committed.is_empty() {
        let mut idx_lock = app.vector_index.lock().await;
        if let Some(idx) = idx_lock.as_mut() {
            for (mem, embedding) in &committed {
                if let Some(vec) = embedding {
                    idx.insert(mem.id.clone(), vec.clone());
                }
            }
        }
    }

    // #2724 (CB-22) — post-commit stages, once per distinct persisted row:
    // audit emit + subscription dispatch + federation fanout, matching
    // single-create. The sqlite branch already fanned out; #2724 folds in the
    // audit + dispatch stages it omitted and shares the fanout with postgres.
    let committed_mems =
        distinct_committed_rows(committed.into_iter().map(|(mem, _)| mem).collect());
    run_bulk_post_commit(app, &committed_mems, &mut ledger).await;
    ledger.into_response()
}
