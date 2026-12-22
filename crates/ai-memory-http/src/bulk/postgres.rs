// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

#[cfg(feature = "sal")]
use super::ledger::{BulkLedger, PreparedRow, classify_persisted, memory_quota_bytes};
#[cfg(feature = "sal")]
use super::post_commit::{distinct_committed_rows, run_bulk_post_commit};

#[cfg(feature = "sal")]
use axum::http::HeaderMap;
use serde_json::json;

use crate::embeddings::EmbedStatus;
use crate::mcp::param_names::ON_CONFLICT;
use crate::mcp::tools::OnConflictMode;
use crate::models::Memory;
use crate::models::field_names;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::errors::classify_store_err;

/// Postgres persist stage — the surviving rows land in ONE multi-row INSERT
/// via `store_batch` (#1481).
#[cfg(feature = "sal")]
pub(super) async fn bulk_create_postgres(
    app: &AppState,
    headers: &HeaderMap,
    caller: &str,
    capability: Option<&crate::governance::capability::CapabilityToken>,
    require_attest: bool,
    prepared: Vec<PreparedRow>,
    embedding_space: Option<String>,
    mut ledger: BulkLedger,
) -> axum::response::Response {
    use crate::models::GovernanceDecision;

    let signer_screen_mode =
        crate::identity::signed_store_policy::parse_signer_screen_mode(headers);
    let ctx = crate::store::CallerContext::for_agent(caller.to_string())
        .with_capability(capability.cloned());

    let mut allowed: Vec<PreparedRow> = Vec::with_capacity(prepared.len());
    for mut row in prepared {
        // #9554 — postgres twin: resolve pre-existing collision BEFORE
        // signature verification & replay-ledger admission so a signed
        // `on_conflict=version` row never persists a broken `write_signature`.
        let has_sig = row
            .signature
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        match row.on_conflict {
            OnConflictMode::Error => {
                match app
                    .store
                    .find_by_title_namespace(
                        &row.mem.title,
                        &row.mem.namespace,
                        Some(caller).filter(|c| !c.is_empty()),
                    )
                    .await
                {
                    Ok(Some(existing_id)) => {
                        ledger.reject_conflict(row.index, &existing_id);
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        ledger.reject_class(
                            row.index,
                            ON_CONFLICT,
                            classify_store_err(&e),
                            &e.to_string(),
                        );
                        continue;
                    }
                }
            }
            OnConflictMode::Version => {
                match app
                    .store
                    .next_versioned_title(&row.mem.title, &row.mem.namespace)
                    .await
                {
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
                        ledger.reject_class(
                            row.index,
                            ON_CONFLICT,
                            classify_store_err(&e),
                            &e.to_string(),
                        );
                        continue;
                    }
                }
            }
            OnConflictMode::Merge => {}
        }

        // #1919 (CWE-288) + #9555 — per-row agent attestation (postgres twin).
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
                    let attest_level =
                        match crate::storage::signed_store_policy::verify_signed_store_async(
                            app.store.as_ref(),
                            &mut row.mem,
                            caller,
                            &sig_bytes,
                            crate::identity::attest::WriteSurface::HttpDirect,
                            signer_screen_mode,
                        )
                        .await
                        {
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
                    // #3419 + #9510 — SAL twin of the sqlite branch above.
                    match crate::store::identity_sal::finalize_signed_write_async(
                        app.store.as_ref(),
                        &mut row.mem,
                        caller,
                        &sig_bytes,
                        attest_level,
                    )
                    .await
                    {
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
            && let Err(e) = crate::store::identity_sal::stamp_attestation_async(
                app.store.as_ref(),
                &mut row.mem,
                caller,
                None,
                crate::identity::attest::WriteSurface::HttpDirect,
            )
            .await
        {
            ledger.reject(row.index, "signature", &e.to_string());
            continue;
        }

        // F-A2A1.5 (#705) — namespace governance, per row.
        let agent_id = row
            .mem
            .metadata
            .get("agent_id")
            .and_then(|v| v.as_str())
            .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL)
            .to_string();
        // #2356 (W1A6-03) — presence consult before the decision dispatches.
        if let Err(reason) = crate::mcp::consult_pre_governance_decision_gate(
            &row.mem.namespace,
            "store",
            &agent_id,
            None,
        ) {
            ledger.reject(row.index, "namespace", &reason);
            continue;
        }
        let payload = serde_json::to_value(&row.mem).unwrap_or_else(|_| json!({}));
        match app
            .store
            .enforce_governance_action(
                crate::store::GovernedAction::Store,
                &row.mem.namespace,
                &agent_id,
                None,
                None,
                &payload,
                ctx.capability.as_ref(),
            )
            .await
        {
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

        // #1795 (5-agent vote 4d3ea1c5) — per-agent daily write quota with
        // PARTIAL-FILL parity to the sqlite branch. `check_memory_quota` is a
        // pure read (the batched `store_batch` records later), so the
        // cumulative count is `already-allowed + this row`.
        let pending_count = i64::try_from(allowed.len())
            .unwrap_or(i64::MAX)
            .saturating_add(1);
        if let Err(e) = app
            .store
            .check_memory_quota(
                &ctx,
                &row.mem.namespace,
                pending_count,
                memory_quota_bytes(&row.mem),
            )
            .await
        {
            ledger.reject_class(row.index, "quota", classify_store_err(&e), &e.to_string());
            continue;
        }

        allowed.push(row);
    }

    let mut outcomes: Vec<(usize, String, String)> = Vec::new();
    // #2724 (F3) — the memories that durably committed, each carrying the
    // PERSISTED id the write returned, so the post-commit stages below
    // (audit / dispatch / federation fanout) key on the same id every other
    // consumer keys on.
    let mut committed_mems: Vec<Memory> = Vec::new();

    // #2874 — partition the surviving rows by conflict disposition. Under the
    // default `on_conflict=error` the write MUST be ATOMICALLY fail-closed so a
    // row racing into `(title, namespace)` BETWEEN the Stage-2 probe and the
    // write can no longer be silently upsert-overwritten by `store_batch`'s
    // `ON CONFLICT DO UPDATE` arm — the North-Star lost-update the single-create
    // #2771 fix already closed on the create funnel. `error` rows route per-row
    // through the certified `store_with_embedding_no_overwrite` twin (#2771);
    // `merge`/`version` keep the batched upsert (task-mandated). The per-row
    // `error` lane trades `store_batch`'s single round-trip for reuse of the
    // just-certified no-overwrite primitive — 5-agent vote `4d3ea1c5`, option B
    // (a batched `store_batch_no_overwrite` is the tracked throughput
    // optimisation if error-mode bulk volume is measured to warrant it). Only a
    // batch that mixes `error` with `merge`/`version` on the SAME key (a
    // self-contradictory request no sane loader sends) splits atomicity across
    // the two lanes; the reconciling envelope invariant holds either way.
    let space = embedding_space.as_deref();
    let (error_rows, batch_rows): (Vec<PreparedRow>, Vec<PreparedRow>) = allowed
        .into_iter()
        .partition(|r| r.on_conflict == OnConflictMode::Error);

    // --- error lane: per-row fail-closed, IN INPUT ORDER. `partition`
    // preserves relative order within the lane, so the FIRST occurrence of a
    // key writes through the no-overwrite twin (a raced / pre-existing
    // collision => typed `StoreError::Conflict` => `reject_conflict`, NEVER an
    // overwrite) while a later in-batch SIBLING whose key already landed here
    // keeps the upsert so its content wins LAST exactly as #2725 pins — never a
    // self-conflict.
    let mut landed: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::with_capacity(error_rows.len());
    for row in error_rows {
        let key = (row.mem.title.clone(), row.mem.namespace.clone());
        let store_res = if landed.contains(&key) {
            app.store
                .store_with_embedding(&ctx, &row.mem, row.embedding.as_deref(), space)
                .await
        } else {
            app.store
                .store_with_embedding_no_overwrite(&ctx, &row.mem, row.embedding.as_deref(), space)
                .await
        };
        match store_res {
            Ok(id) => {
                landed.insert(key);
                outcomes.push((row.index, row.mem.id.clone(), id.clone()));
                let mut mem = row.mem.clone();
                mem.id = id;
                committed_mems.push(mem);
            }
            Err(crate::store::StoreError::Conflict { id }) => {
                // The no-overwrite write refused a `(title, namespace)`
                // collision that raced past Stage-2's probe. Surface the SAME
                // typed 409-class conflict (carrying `existing_id`) the
                // pre-existing arm emits — NEVER a silent overwrite. Mirrors
                // single-create #2771 (`store_with_embedding_no_overwrite`
                // charges no quota on the DO-NOTHING arm — the tx never
                // commits — so there is no charge to refund here).
                ledger.reject_conflict(row.index, &id);
            }
            Err(e) => {
                ledger.reject_class(row.index, "store", classify_store_err(&e), &e.to_string());
            }
        }
    }

    // --- merge/version lane: the existing atomic batched upsert (#1481),
    // semantics UNCHANGED, plus the post-commit vector stamp for the rows that
    // landed.
    if !batch_rows.is_empty() {
        let memories: Vec<Memory> = batch_rows.iter().map(|r| r.mem.clone()).collect();
        match app.store.store_batch(&ctx, &memories).await {
            Ok(ids) if ids.len() == batch_rows.len() => {
                for (row, returned) in batch_rows.iter().zip(ids.iter()) {
                    outcomes.push((row.index, row.mem.id.clone(), returned.clone()));
                    let mut mem = row.mem.clone();
                    mem.id = returned.clone();
                    committed_mems.push(mem);
                }
                // #2594 — one entry per PERSISTED id, LAST-wins (the same rule
                // the upsert used to pick the surviving content). Several input
                // rows can share a returned id (in-batch `(title, namespace)`
                // collapse), and duplicate ids in one multi-row UPDATE are the
                // shape postgres refuses with "cannot affect row a second time";
                // pairing surviving CONTENT with an earlier row's VECTOR would
                // also score a row against text it does not hold (a wrong
                // result, which outranks a missing one).
                if let Some(space) = embedding_space.as_deref() {
                    let mut by_id: std::collections::HashMap<&str, &Vec<f32>> =
                        std::collections::HashMap::new();
                    for (row, id) in batch_rows.iter().zip(ids.iter()) {
                        if let Some(v) = row.embedding.as_ref() {
                            by_id.insert(id.as_str(), v);
                        }
                    }
                    let entries: Vec<(String, Vec<f32>)> = by_id
                        .into_iter()
                        .map(|(id, v)| (id.to_string(), v.clone()))
                        .collect();
                    if !entries.is_empty()
                        && let Err(e) = app.store.set_embeddings_batch(&ctx, &entries, space).await
                    {
                        // Degrade, never fail: the durable TEXT landed and the
                        // paced backfill sweep regenerates the vectors.
                        tracing::warn!("bulk_create(postgres): set_embeddings_batch failed: {e}");
                        ledger.embed_status =
                            EmbedStatus::Failed("embedding vectors were not persisted".to_string());
                    }
                }
            }
            Ok(ids) => {
                // A returned vector that is not 1:1 with the input would make
                // every per-row outcome a guess. Refuse to guess.
                let detail = format!(
                    "store_batch returned {} ids for {} rows",
                    ids.len(),
                    batch_rows.len()
                );
                tracing::error!("bulk_create(postgres): {detail}");
                for row in &batch_rows {
                    ledger.reject(row.index, "store", &detail);
                }
            }
            Err(e) => {
                // #2588 — the batch is ATOMIC: a quota breach (or any other
                // failure) inside `store_batch` rolls the WHOLE transaction
                // back, so EVERY merge/version row in the batch was lost. Every
                // lost row gets its own typed, indexed rejection, and
                // `BulkLedger::status` turns the total loss into the dominant
                // cause's status (429 for quota).
                let class = classify_store_err(&e);
                let detail = e.to_string();
                tracing::warn!("bulk_create(postgres): store_batch failed: {detail}");
                for row in &batch_rows {
                    ledger.reject_class(row.index, "store", class, &detail);
                }
            }
        }
    }
    classify_persisted(&outcomes, &mut ledger);

    // #2724 (CB-22) — post-commit stages the postgres bulk branch had omitted
    // ENTIRELY: audit emit + subscription dispatch + federation fanout, once
    // per distinct persisted row, matching `create_memory_postgres`. Pre-#2724
    // a postgres daemon with `--quorum-peers` did not replicate bulk rows and a
    // `memory_store` subscriber saw nothing from a bulk load.
    let committed_mems = distinct_committed_rows(committed_mems);
    run_bulk_post_commit(app, &committed_mems, &mut ledger).await;
    ledger.into_response()
}
