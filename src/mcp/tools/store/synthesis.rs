// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.x Form 1 synthesis batch-action dispatch + verdict honouring.
//!
//! #881 (PR-4 extraction): split out of the monolithic
//! `src/mcp/tools/store.rs` so the synthesis curator branch lives in
//! its own ~250-LOC module. Wire-compat preserved verbatim: every
//! tracing label, error string, and SynthesisCounts shape matches the
//! pre-#881 inline code path.
//!
//! The synthesis pass runs at `memory_store` time when:
//!
//! * `autonomous_hooks = true`
//! * an LLM client is wired
//! * content meets the [`AUTONOMY_MIN_CONTENT_LEN`] threshold
//! * namespace is not internal (`_*`)
//! * the namespace policy has NOT opted in to the legacy per-pair
//!   classifier (`legacy_per_pair_classifier`)
//!
//! On success, the curator returns a single batch of per-candidate
//! verdicts (`add`/`update`/`delete`/`no_op`). The store handler
//! consumes the verdicts in two phases:
//!
//! 1. [`apply_synthesis_updates_and_deletes`] (this module) applies
//!    every update + delete the verdict elected and returns the
//!    primary-update echo response when one exists. The store
//!    handler short-circuits on a non-`None` return.
//! 2. The remaining `add` / `no_op` verdicts fall through to the
//!    standard `db::insert` path in `mod.rs`.

use serde_json::{Value, json};

use crate::identity::keypair::AgentKeypair;
use crate::llm::OllamaClient;
use crate::mcp::param_names;
use crate::models::{GovernancePolicy, Memory, MemoryLinkRelation};
use crate::{db, hnsw::VectorSearchIndex};

use super::types::{AUTONOMY_MIN_CONTENT_LEN, IncomingAttestation};

/// #3173 — `allow_inbox` for every synthesis-plane ownership check.
///
/// STRICTER than the `memory_delete` gate (`allow_inbox = true`) and equal to
/// the `memory_update` / `memory_promote` gates: a synthesis verdict is an
/// AUTONOMOUS mutation the caller never named, so an inbox RECIPIENT — who
/// never asked for that row to be merged away or hard-deleted — must not be
/// treated as an owner here.
const SYNTHESIS_ALLOW_INBOX: bool = false;

/// #3173 — the single ownership predicate every synthesis-plane mutate site
/// applies. Thin, named wrapper over the canonical #1786
/// [`crate::identity::owner_stamp::caller_owns_for_mutation`] so the pool filter in
/// `mod.rs` and the per-site re-checks below can never drift apart.
#[must_use]
pub(super) fn caller_may_mutate(mem: &Memory, caller: &str) -> bool {
    crate::identity::owner_stamp::caller_owns_for_mutation(
        mem,
        caller,
        SYNTHESIS_ALLOW_INBOX,
        crate::identity::owner_stamp::MutationSite::sqlite(
            crate::identity::owner_stamp::funnel::SYNTHESIS,
        ),
    )
}

/// #3173 — emit the security audit row for a REFUSED cross-owner synthesis
/// mutation. `AuditOutcome::Deny`, so a SIEM sees the attempt rather than the
/// pre-#3173 silent success.
pub(super) fn audit_mutation_refusal(
    action: crate::audit::AuditAction,
    mem: &Memory,
    caller: &str,
) {
    tracing::warn!(
        target: "synthesis",
        namespace = %mem.namespace,
        candidate_id = %mem.id,
        caller = %caller,
        "synthesis.refused_cross_owner_mutation",
    );
    crate::audit::emit(
        crate::audit::EventBuilder::new(
            action,
            crate::audit::actor(
                caller.to_string(),
                crate::audit::synthesis_sources::HOST_FALLBACK,
                None,
            ),
            crate::audit::target_memory(
                mem.id.clone(),
                mem.namespace.clone(),
                Some(mem.title.clone()),
                Some(mem.tier.to_string()),
                None,
            ),
        )
        .outcome(crate::audit::AuditOutcome::Deny),
    );
}

/// #3173 — REFUSE (never silently skip) when a synthesis verdict names a row
/// the caller may not mutate.
///
/// `candidates` is the already-ownership-filtered pool, so the target must be
/// present in it AND still pass [`caller_may_mutate`]; a target absent from the
/// vetted pool is refused too (it can only come from a pool/verdict mismatch,
/// which is exactly the state a mutate site must not act on). A `None` caller
/// is the single-operator default — trust-all, byte-unchanged.
///
/// # Errors
/// [`crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY`] when the caller is set
/// and the target is not caller-mutable.
pub(super) fn assert_caller_may_mutate(
    candidates: &[Memory],
    caller: Option<&str>,
    action: crate::audit::AuditAction,
    target_id: &str,
) -> Result<(), String> {
    let Some(caller) = caller else {
        return Ok(());
    };
    match candidates.iter().find(|c| c.id == target_id) {
        Some(row) if caller_may_mutate(row, caller) => Ok(()),
        Some(row) => {
            audit_mutation_refusal(action, row, caller);
            Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into())
        }
        None => {
            tracing::warn!(
                target: "synthesis",
                candidate_id = %target_id,
                caller = %caller,
                "synthesis.refused_unvetted_mutation_target",
            );
            Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into())
        }
    }
}

/// #3173 — [`assert_caller_may_mutate`] over a whole verdict queue, used to
/// vet the deferred delete list BEFORE the standard insert commits.
///
/// # Errors
/// Propagates the first [`assert_caller_may_mutate`] refusal.
pub(super) fn assert_caller_may_mutate_all(
    candidates: &[Memory],
    caller: Option<&str>,
    target_ids: &[String],
) -> Result<(), String> {
    for id in target_ids {
        assert_caller_may_mutate(candidates, caller, crate::audit::AuditAction::Delete, id)?;
    }
    Ok(())
}

/// Outcome of the synthesis pass that the store handler needs to
/// thread through the rest of the write path.
pub(super) struct SynthesisOutcome {
    pub counts: Option<crate::synthesis::SynthesisCounts>,
    pub updates: Vec<(String, String)>,
    pub deletes: Vec<String>,
    /// `Some(reason)` when synthesis fell through (COR-6). The store
    /// handler surfaces this on the response envelope as
    /// `synthesis_failed: true` + `synthesis_failed_reason`.
    pub failed_reason: Option<String>,
}

impl SynthesisOutcome {
    pub(super) fn empty() -> Self {
        Self {
            counts: None,
            updates: Vec::new(),
            deletes: Vec::new(),
            failed_reason: None,
        }
    }
}

/// v0.7.x Form 1 — single batch action-emitting synthesis call.
///
/// Eligibility, K9 re-check on delete verdicts, delete-cap refusal,
/// and failure-mode handling are encapsulated here so the store
/// handler reads the outcome as a single struct.
///
/// # Errors
///
/// Returns `Err(reason)` when:
///
/// * The verdict's delete count exceeds the namespace's
///   `synthesis_max_deletes_per_call` cap (SEC-1 refusal — surfaced
///   as `GOVERNANCE_REFUSED: synthesis batch attempted ...` per the
///   pre-#881 wire shape).
/// * The namespace's `synthesis_failure_mode` is `BlockWrite` and the
///   curator round-trip failed (COR-6 refusal — surfaced as
///   `SYNTHESIS_FAILED: namespace policy 'block_write' refuses ...`
///   per the pre-#881 wire shape).
pub(super) fn run_synthesis_pass(
    llm: &OllamaClient,
    mem: &Memory,
    agent_id: &str,
    existing: &[Memory],
    ns_policy: &GovernancePolicy,
) -> Result<SynthesisOutcome, String> {
    // Cluster-F PERF-14 — borrow the candidates as `&[&Memory]` so
    // the recall hit-set is NOT cloned just to feed the synthesiser.
    let cands: Vec<&Memory> = existing
        .iter()
        .filter(|c| c.id != mem.id && c.title != mem.title)
        .collect();
    if cands.is_empty() {
        return Ok(SynthesisOutcome::empty());
    }

    // PERF-7 — resolve the per-namespace prompt cap once.
    let cap = ns_policy.effective_synthesis_max_candidate_chars();
    match crate::synthesis::synthesise_grounded(
        llm,
        Some(agent_id),
        &mem.title,
        &mem.content,
        &cands,
        cap,
    ) {
        Ok(resp) => {
            let counts = crate::synthesis::SynthesisCounts::from_response(&resp);
            tracing::info!(
                target: "synthesis",
                namespace = %mem.namespace,
                add = counts.add,
                update = counts.update,
                delete = counts.delete,
                no_op = counts.no_op,
                "synthesis batch decision",
            );

            // SEC-1 — refuse batches whose delete count exceeds the
            // namespace's per-call cap. This is the unbounded-delete
            // refusal point: the curator may not mass-delete without
            // an explicit K10 approval flow. Audit-honest WARN log.
            let delete_cap = ns_policy.effective_synthesis_max_deletes_per_call() as usize;
            if counts.delete > delete_cap {
                tracing::warn!(
                    target: "synthesis",
                    namespace = %mem.namespace,
                    requested = counts.delete,
                    cap = delete_cap,
                    "synthesis.refused_unbounded_delete",
                );
                return Err(format!(
                    "GOVERNANCE_REFUSED: synthesis batch attempted {} \
                     deletes, exceeding namespace cap of {} (K10 approval \
                     required for unbounded-delete; raise \
                     `synthesis_max_deletes_per_call` to opt in per-namespace)",
                    counts.delete, delete_cap
                ));
            }

            // COR-5 — honour ALL update verdicts in sequence. Emit a
            // WARN when more than one update verb appears so operators
            // can spot the case in telemetry.
            if counts.update > 1 {
                tracing::warn!(
                    target: "synthesis",
                    namespace = %mem.namespace,
                    update_count = counts.update,
                    "synthesis_decisions.update_count > 1; honouring all updates in sequence",
                );
            }
            let mut updates: Vec<(String, String)> = Vec::new();
            let mut deletes: Vec<String> = Vec::new();
            for v in &resp.verdicts {
                match v.verb {
                    crate::synthesis::SynthesisVerb::Update => {
                        let merged = v
                            .merged_content
                            .clone()
                            .unwrap_or_else(|| mem.content.clone());
                        updates.push((v.candidate_id.clone(), merged));
                    }
                    crate::synthesis::SynthesisVerb::Delete => {
                        // SEC-1 — re-check K9 per delete verdict. The
                        // curator's verdict is advice; the K9 pipeline
                        // remains authoritative.
                        if k9_allows_synthesis_delete(&mem.namespace, agent_id, &v.candidate_id) {
                            deletes.push(v.candidate_id.clone());
                        }
                    }
                    crate::synthesis::SynthesisVerb::Add
                    | crate::synthesis::SynthesisVerb::NoOp => {}
                }
            }
            Ok(SynthesisOutcome {
                counts: Some(counts),
                updates,
                deletes,
                failed_reason: None,
            })
        }
        Err(e) => {
            let reason = e.to_string();
            // COR-6 — observe the failure on the response envelope so
            // callers don't silently inherit the legacy fall-through
            // path. Then consult the namespace's `synthesis_failure_mode`
            // policy to decide whether to fall through or block.
            tracing::warn!(
                target: "synthesis",
                namespace = %mem.namespace,
                "synthesis call failed: {reason}",
            );
            match ns_policy.effective_synthesis_failure_mode() {
                crate::models::SynthesisFailureMode::BlockWrite => Err(format!(
                    "SYNTHESIS_FAILED: namespace policy `block_write` refuses \
                     the store while the curator is unavailable: {reason}"
                )),
                crate::models::SynthesisFailureMode::FallThrough => Ok(SynthesisOutcome {
                    counts: None,
                    updates: Vec::new(),
                    deletes: Vec::new(),
                    failed_reason: Some(reason),
                }),
            }
        }
    }
}

/// SEC-1 helper — consult the K9 permission pipeline on a synthesis
/// delete verdict. Returns `true` when K9 allows (Allow / Modify);
/// `false` when K9 denies or asks for approval (the synthesis path
/// has no operator UI to surface a prompt). The store handler's
/// audit-honest WARN logs the deny/ask reason verbatim — preserved
/// here so the call sites stay aligned with the pre-#881 trace
/// output.
fn k9_allows_synthesis_delete(namespace: &str, agent_id: &str, candidate_id: &str) -> bool {
    use crate::permissions::{Decision, Op, PermissionContext};
    let payload = json!({
        "id": candidate_id,
        "via": "synthesis_verdict",
    });
    let ctx = PermissionContext {
        op: Op::MemoryDelete,
        namespace: namespace.to_string(),
        agent_id: agent_id.to_string(),
        payload,
    };
    match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
        Decision::Allow | Decision::Modify(_) => true,
        Decision::Deny(reason) => {
            tracing::warn!(
                target: "synthesis",
                namespace = %namespace,
                candidate_id = %candidate_id,
                "synthesis delete verdict denied by K9: {reason}",
            );
            false
        }
        Decision::Ask(reason) => {
            // Ask outside K10 flow → treat as deny on the synthesis
            // path (no operator UI to surface the prompt).
            // Curator-driven deletes that need approval must be
            // promoted to an explicit `memory_delete` call.
            tracing::warn!(
                target: "synthesis",
                namespace = %namespace,
                candidate_id = %candidate_id,
                "synthesis delete verdict held for approval (ask): {reason}; \
                 skipping in this batch",
            );
            false
        }
    }
}

/// v0.7.x Form 1 verdict honouring — apply every queued update +
/// delete from the synthesis pass and return the primary-update
/// response envelope when one exists.
///
/// Returns `Some(response)` when the synthesiser elected to UPDATE an
/// existing candidate (the merge subsumes the incoming fact, the new
/// row insert is skipped, and the response echoes the merged
/// candidate's id). Returns `None` when no updates ran, in which case
/// the standard insert path proceeds in the store handler.
///
/// Queued deletes that target the primary-update id are skipped so
/// the store handler does not delete the very row it just merged the
/// incoming fact into.
///
/// #3173 — `caller` is the ENFORCED-read caller (`None` = single-operator
/// trust-all). Every `db::update` / `db::delete` below re-checks ownership
/// against the vetted `existing` pool and REFUSES the whole store call
/// (`Err`) rather than silently skipping a cross-owner mutation. The refusal
/// is raised BEFORE the transaction opens, so no partial merge can land.
///
/// # Errors
/// [`crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY`] when any queued update
/// or delete targets a row the caller does not own.
///
/// #7742 / #7750 — an `Err` with an ids-only message when the supersedes link
/// for an Update verdict fails (integrity fault: audit append or pre-image
/// encode) or is refused by a K9 `memory_link` rule (link permission policy).
/// The `WriteTxn` guard rolls the whole merge back; the incoming memory is not
/// written.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply_synthesis_updates_and_deletes(
    conn: &rusqlite::Connection,
    mem: &Memory,
    existing: &[Memory],
    embedder: Option<&dyn crate::embeddings::Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    outcome: &SynthesisOutcome,
    active_keypair: Option<&AgentKeypair>,
    caller: Option<&str>,
    incoming: IncomingAttestation,
    agent_id: &str,
) -> Result<Option<Value>, String> {
    let primary_update = outcome.updates.first().cloned();
    let Some((primary_id, _)) = primary_update.as_ref() else {
        return Ok(None);
    };

    // #3173 — vet EVERY queued mutation before the BEGIN IMMEDIATE below, so a
    // cross-owner verdict can never leave a half-applied merge behind. The pool
    // is already ownership-filtered in `mod.rs`; this is the mutate-site
    // re-check the issue requires (`delete.rs:231-236` precedent).
    for (cand_id, _) in &outcome.updates {
        assert_caller_may_mutate(existing, caller, crate::audit::AuditAction::Update, cand_id)?;
    }
    for del_id in &outcome.deletes {
        if del_id == primary_id {
            continue;
        }
        assert_caller_may_mutate(existing, caller, crate::audit::AuditAction::Delete, del_id)?;
    }

    // #1700 — apply the whole synthesis merge atomically. db::update /
    // db::insert / db::delete / create_link_signed are all transaction-free, so
    // one BEGIN IMMEDIATE wraps the candidate updates + provenance rows +
    // supersedes links + deletes; a CORE write failure (update/delete) rolls
    // the entire merge back instead of leaving a half-synthesised store.
    // Vector-index mutations are in-memory and DEFERRED until after COMMIT so a
    // rollback can never leave the index out of sync with the DB.
    // #3163 — RAII guard. The early `return Ok(None)` arms below keep their
    // explicit ROLLBACK so the write lock is released at the exact bail-out
    // point; the guard is what covers a PANIC unwind out of any of the
    // update/link/delete calls, and it no-ops once the connection is back in
    // autocommit, so the two are idempotent with each other.
    let Ok(write_txn) = crate::storage::connection::WriteTxn::begin(conn) else {
        return Ok(None);
    };
    // #8907 — `Some(vec)` swaps the id's index entry for the new document's
    // vector; `None` drops it (the re-embed degraded and the store layer
    // already cleared the row's old vector with the text).
    let mut deferred_index_ops: Vec<(String, Option<Vec<f32>>)> = Vec::new();
    // #8907 — the first degraded re-embed of this merge goes on the receipt.
    let mut embed_status = crate::embeddings::EmbedStatus::Indexed;

    // Issue #1239 — counter into `outcome.updates` so subsequent
    // iterations of a multi-update verdict (COR-5) mint distinct ids
    // for their provenance rows instead of colliding on `mem.id` PK.
    let mut updates_emitted: usize = 0;
    // Apply every queued update in sequence.
    for (cand_id, merged_content) in &outcome.updates {
        let Some(target) = existing.iter().find(|c| c.id == *cand_id).cloned() else {
            tracing::warn!(
                target: "synthesis",
                "synthesis update target {cand_id} not found in candidate set",
            );
            continue;
        };
        let preserved_metadata =
            crate::identity::preserve_provenance_keys_for_merge(&target.metadata, &mem.metadata);
        let upd = db::update(
            conn,
            cand_id,
            None,
            Some(merged_content.as_str()),
            Some(&mem.tier),
            None,
            Some(&mem.tags),
            Some(mem.priority),
            Some(mem.confidence),
            None,
            Some(&preserved_metadata),
        );
        let (_found, content_changed) = match upd {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    target: "synthesis",
                    "synthesis update failed for {cand_id}: {e}; rolling back merge",
                );
                let _ = conn.execute_batch(crate::storage::connection::SQL_ROLLBACK);
                return Ok(None);
            }
        };
        // #10011 — a signed store re-seals the merged candidate inside this
        // transaction; a refusal rolls the whole merge back (the guard drops
        // armed) and refuses the store, never committing it as `claimed`.
        incoming.reseal_merged_row(conn, cand_id, agent_id)?;
        if content_changed {
            // #8907 — the one embed decision; `db::update` already cleared
            // the old vector in the same statement as the text change.
            let text = crate::embeddings::embedding_document(&target.title, &merged_content);
            let (vector, status) = synthesis_reembed(conn, cand_id, embedder, &text);
            if status.is_degraded() && !embed_status.is_degraded() {
                embed_status = status;
            }
            if vector_index.is_some() {
                // #1700 — defer the in-memory index swap until after COMMIT.
                deferred_index_ops.push((cand_id.to_string(), vector));
            }
        }

        // Issue #1239 — emit a `supersedes` link so the merge is
        // provenance-visible in the KG. Without this, a synthesis
        // Update verdict silently drops the historical "the new fact
        // subsumed the older one" edge that the legacy supersede path
        // (link.rs + update_with_archive_on_supersede) persists via
        // metadata.superseded_id.
        //
        // The merged content lives in `target.id` after the in-place
        // update above. The incoming `mem.id` is not naturally
        // inserted on the Update path (the new-row insert is skipped
        // since the merge subsumed the incoming fact). To make the
        // supersedes edge structurally valid — both endpoints must
        // resolve in `memories` for the FK to hold — we persist a
        // lightweight provenance row keyed on `mem.id` carrying the
        // merged content. The row is the audit-honest "the new
        // arrival landed (after being merged into target)" record;
        // target.id remains the canonical merged survivor (echoed in
        // the response). Both endpoints alive ⇒ the supersedes link
        // lands in `memory_links`.
        let mut provenance_row = mem.clone();
        // Each Update verdict gets a distinct provenance row id so a
        // multi-update batch (COR-5) doesn't collide on the
        // `memories.id` PK. The first iteration reuses `mem.id` so
        // single-update callers observe the supersedes link's
        // `source_id` matching the new memory's intended identity;
        // subsequent iterations mint fresh UUIDs.
        if updates_emitted > 0 {
            provenance_row.id = uuid::Uuid::new_v4().to_string();
        }
        provenance_row.content = merged_content.clone();
        provenance_row.metadata =
            crate::identity::preserve_provenance_keys_for_merge(&target.metadata, &mem.metadata);
        // #2122 — TRACT covenant clause 1: this provenance row is a GENUINE
        // internal bookkeeping writer — it exists only so the `supersedes`
        // edge has a structurally-valid FK endpoint after a synthesis Update
        // verdict merged the incoming fact into `target` (content already
        // merged into an existing, already-gated row). Without the substrate
        // rationale, `db::insert`'s why_trace gate refused it under
        // AI_MEMORY_REQUIRE_WHY_TRACE=1 and the supersedes lineage edge was
        // silently dropped (warn-only path below). Stamp-if-absent: a
        // caller-supplied why_trace on the incoming memory wins.
        crate::storage::stamp_substrate_why_trace(&mut provenance_row.metadata);
        // The (title, namespace) UNIQUE constraint on `memories`
        // would otherwise collide with the live target — append a
        // stable per-target suffix so the provenance row claims a
        // distinct slot. The trailing ` (sup ⟶ <id>)` is a fixed
        // shape Form-1 telemetry can recognise.
        provenance_row.title = format!("{} (sup ⟶ {})", mem.title, &target.id);
        match db::insert(conn, &provenance_row) {
            Ok(provenance_id) => {
                // #10011 — the provenance row carries the incoming row's
                // metadata but a new title and the merged content, so the
                // incoming seal does not cover it: re-seal it in this txn.
                incoming.reseal_merged_row(conn, &provenance_id, agent_id)?;
                if let Err(e) = db::create_link_signed(
                    conn,
                    &provenance_id,
                    &target.id,
                    MemoryLinkRelation::Supersedes.as_str(),
                    active_keypair,
                ) {
                    // #7742 — always inside the WriteTxn above, and a failed
                    // link may have escalated to a ROLLBACK of it (#7660), so
                    // stop here: continuing would autocommit later writes.
                    // Dropping `write_txn` rolls the merge back as a unit.
                    tracing::error!(
                        target: "synthesis",
                        "synthesis supersedes link emit failed for {provenance_id} -> {}: {e:#}",
                        target.id,
                    );
                    // #7750 — name the class for the caller, ids only: a link
                    // permission refusal is an operator policy outcome, not an
                    // integrity fault. The rule reason text is never echoed
                    // (#7749).
                    let refused = matches!(
                        e.downcast_ref::<crate::storage::StorageError>(),
                        Some(crate::storage::StorageError::LinkPermissionDenied { .. })
                    );
                    return Err(if refused {
                        format!(
                            "supersedes link refused by link permission policy for {provenance_id} -> {}, merge rolled back",
                            target.id,
                        )
                    } else {
                        format!(
                            "synthesis supersedes link emit failed for {provenance_id} -> {}, merge rolled back",
                            target.id,
                        )
                    });
                }
            }
            Err(e) => {
                tracing::warn!(
                    target: "synthesis",
                    "synthesis provenance-row insert failed for {} (target={}): {e}",
                    mem.id,
                    target.id,
                );
            }
        }
        updates_emitted += 1;
    }

    // Apply queued deletes from the same batch (skip the primary
    // update target so we don't delete the very row we just merged
    // the incoming fact into).
    for del_id in &outcome.deletes {
        if del_id == primary_id {
            continue;
        }
        if let Err(e) = db::delete(conn, del_id) {
            tracing::warn!(
                target: "synthesis",
                "synthesis delete failed for {del_id}: {e}; rolling back merge",
            );
            let _ = conn.execute_batch(crate::storage::connection::SQL_ROLLBACK);
            return Ok(None);
        }
    }

    // #1700 — all core writes succeeded; commit the merge as one unit, then
    // apply the deferred in-memory vector-index swaps (the DB is now durable).
    // A failed COMMIT leaves the guard armed: dropping it here rolls the
    // whole merge back, so the deferred vector-index swaps below are never
    // applied against a store that did not durably change.
    if write_txn.commit().is_err() {
        return Ok(None);
    }
    if let Some(idx) = vector_index {
        for (id, embedding) in deferred_index_ops {
            idx.remove(&id);
            if let Some(embedding) = embedding {
                idx.insert(id, embedding);
            }
        }
    }

    // Construct the response from the PRIMARY update's target.
    let Some(target) = existing.iter().find(|c| c.id == *primary_id).cloned() else {
        return Ok(None);
    };
    let preserved_metadata =
        crate::identity::preserve_provenance_keys_for_merge(&target.metadata, &mem.metadata);
    let echoed_agent_id = preserved_metadata
        .get(param_names::AGENT_ID)
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mut resp = json!({
        "id": target.id,
        "tier": mem.tier,
        "title": target.title,
        "namespace": mem.namespace,
        "agent_id": echoed_agent_id,
        "duplicate": true,
        "action": "synthesised: update existing memory",
    });
    if let Some(c) = &outcome.counts {
        resp["synthesis_decisions"] = c.to_json();
    }
    if let Some(reason) = &outcome.failed_reason {
        resp["synthesis_failed"] = json!(true);
        resp["synthesis_failed_reason"] = json!(reason);
    }
    crate::embeddings::attach_embed_status(&mut resp, &embed_status);
    Ok(Some(resp))
}

/// #8907 — re-embed synthesis target `id` (inside the merge transaction)
/// after its content changed. Returns the vector the deferred index swap
/// installs (`None` = drop the id) and the status for the receipt. With no
/// embedder, or a failed embed or vector write, the row stays vectorless:
/// the store layer cleared its old vector with the text change.
fn synthesis_reembed(
    conn: &rusqlite::Connection,
    id: &str,
    embedder: Option<&dyn crate::embeddings::Embed>,
    text: &str,
) -> (Option<Vec<f32>>, crate::embeddings::EmbedStatus) {
    let Some(emb) = embedder else {
        return (None, crate::embeddings::no_embedder_status());
    };
    let (vector, status) = crate::embeddings::embed_document_with_status(emb, text);
    let Some(vector) = vector else {
        return (None, status);
    };
    if let Err(e) = db::set_embedding(conn, id, &vector, &emb.space_fingerprint()) {
        tracing::warn!(target: "synthesis", "synthesis vector write failed for {id}: {e}");
        return (
            None,
            crate::embeddings::EmbedStatus::Failed(
                crate::embeddings::EMBED_FAILED_REASON.to_string(),
            ),
        );
    }
    (Some(vector), status)
}

/// Apply pending delete verdicts when no update fired — the store
/// handler runs the standard `db::insert` afterward.
///
/// Issue #1239 — returns the set of ids that were deleted so the
/// caller (the store handler in `mod.rs`) can emit `supersedes` links
/// from the just-inserted memory to each deleted candidate. Because
/// `db::delete` removes the row from `memories`, the FK on
/// `memory_links` will reject any link to a deleted id — therefore
/// the store handler emits the link BEFORE calling `db::delete` on
/// each candidate. To preserve that order, we expose the list here
/// and let the handler drive the actual deletion + linking sequence.
pub(super) fn pending_synthesis_delete_targets(outcome: &SynthesisOutcome) -> Vec<String> {
    if !outcome.updates.is_empty() {
        return Vec::new();
    }
    outcome.deletes.clone()
}

/// Issue #1239 — emit a `supersedes` link from the newly-inserted
/// memory (`new_id`) to each pending Delete-verdict candidate, then
/// delete each candidate. Order matters: the link FK requires both
/// endpoints to exist in `memories`, so we emit before deleting.
/// Both `new_id` and each `del_id` are alive at the start of this
/// loop; after each emit the candidate is removed.
///
/// Best-effort: a per-candidate failure (link emit, delete) is
/// warn-logged and does not roll back the standard insert.
///
/// #3173 — the LAST-RESORT ownership re-check. The queue was already vetted
/// by [`assert_caller_may_mutate_all`] BEFORE the standard insert committed
/// (that is where a cross-owner verdict REFUSES the store call); by the time
/// this runs the new row is durable, so a violation here cannot refuse — it
/// skips the candidate with a WARN + a `Deny` audit row rather than
/// hard-deleting a row the caller does not own.
pub(super) fn apply_pending_synthesis_deletes_with_links(
    conn: &rusqlite::Connection,
    new_id: &str,
    pending_deletes: &[String],
    active_keypair: Option<&AgentKeypair>,
    candidates: &[Memory],
    caller: Option<&str>,
) {
    for del_id in pending_deletes {
        if assert_caller_may_mutate(
            candidates,
            caller,
            crate::audit::AuditAction::Delete,
            del_id,
        )
        .is_err()
        {
            continue;
        }
        if let Err(e) = db::create_link_signed(
            conn,
            new_id,
            del_id,
            MemoryLinkRelation::Supersedes.as_str(),
            active_keypair,
        ) {
            tracing::warn!(
                target: "synthesis",
                "synthesis supersedes link emit failed for {new_id} -> {del_id}: {e}",
            );
        }
        if let Err(e) = db::delete(conn, del_id) {
            tracing::warn!(
                target: "synthesis",
                "synthesis delete failed for {del_id}: {e}",
            );
        }
    }
}

/// Eligibility predicate for the synthesis pass. Lifted from the
/// inline guard in `handle_store` so the store handler reads a
/// single boolean.
pub(super) fn synthesis_eligible(
    autonomous_hooks: bool,
    llm_present: bool,
    content_len: usize,
    namespace: &str,
    ns_policy: &GovernancePolicy,
) -> bool {
    autonomous_hooks
        && llm_present
        && content_len >= AUTONOMY_MIN_CONTENT_LEN
        && !namespace.starts_with('_')
        && !ns_policy.effective_legacy_per_pair_classifier()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn owned_by(owner: &str) -> Memory {
        Memory {
            id: "mem-3173-alice".to_string(),
            namespace: "shared/ns".to_string(),
            title: "shared title".to_string(),
            metadata: json!({ crate::META_KEY_AGENT_ID: owner }),
            ..Memory::default()
        }
    }

    fn inbox_for(owner: &str, target: &str) -> Memory {
        Memory {
            metadata: json!({
                crate::META_KEY_AGENT_ID: owner,
                crate::META_KEY_TARGET_AGENT_ID: target,
            }),
            ..owned_by(owner)
        }
    }

    fn seed_7742(conn: &rusqlite::Connection, title: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        crate::db::insert(
            conn,
            &Memory {
                id: uuid::Uuid::new_v4().to_string(),
                tier: crate::models::Tier::Long,
                namespace: "synthesis-7742".to_string(),
                title: title.to_string(),
                content: format!("original {title}"),
                created_at: now.clone(),
                updated_at: now,
                metadata: crate::models::default_metadata(),
                ..Memory::default()
            },
        )
        .expect("seed")
    }

    fn content_of(conn: &rusqlite::Connection, id: &str) -> Option<String> {
        conn.query_row("SELECT content FROM memories WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .ok()
    }

    /// #7742 — a failed `ROLLBACK TO` escalates to a full `ROLLBACK`; the
    /// merge must stop there, not autocommit its later updates and deletes.
    #[test]
    fn failed_link_rollback_aborts_the_whole_merge_7742() {
        struct Fault;
        impl Drop for Fault {
            fn drop(&mut self) {
                crate::storage::link_savepoint::FAIL_ROLLBACK_TO.with(|f| f.set(false));
            }
        }
        let _fault = Fault;
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let (p, q, c) = (
            seed_7742(&conn, "p"),
            seed_7742(&conn, "q"),
            seed_7742(&conn, "c"),
        );
        conn.execute_batch(
            "CREATE TRIGGER x7742_audit_fault BEFORE INSERT ON signed_events \
             WHEN NEW.event_type = 'memory_link.created' \
             BEGIN SELECT RAISE(ABORT, 'x7742 injected audit fault'); END;",
        )
        .expect("install fault");
        crate::storage::link_savepoint::FAIL_ROLLBACK_TO.with(|f| f.set(true));
        let existing: Vec<Memory> = [&p, &q, &c]
            .iter()
            .map(|id| crate::db::get(&conn, id).expect("get").expect("row"))
            .collect();
        let incoming = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            title: "incoming".to_string(),
            ..existing[0].clone()
        };
        let outcome = SynthesisOutcome {
            updates: vec![
                (p.clone(), "merged p".into()),
                (q.clone(), "merged q".into()),
            ],
            deletes: vec![c.clone()],
            ..SynthesisOutcome::empty()
        };
        let result = apply_synthesis_updates_and_deletes(
            &conn,
            &incoming,
            &existing,
            None,
            None,
            &outcome,
            None,
            None,
            super::super::IncomingAttestation::Unsigned,
            "",
        );
        let msg = result
            .as_ref()
            .expect_err("#7742: a failed link must fail the merge");
        assert!(msg.contains("merge rolled back"), "{msg}");
        assert!(
            !msg.contains("x7742 injected audit fault"),
            "#7749: db text leaked to the caller: {msg}"
        );
        assert!(content_of(&conn, &c).is_some(), "#7742: candidate deleted");
        assert_eq!(content_of(&conn, &p).as_deref(), Some("original p"));
        assert_eq!(content_of(&conn, &q).as_deref(), Some("original q"));
    }

    /// #7750 — a K9 Deny rule on `memory_link` fails the synthesis merge with a
    /// fixed, ids-only message naming the permission class; the rule reason
    /// never reaches the caller (#7749) and nothing is merged or deleted.
    #[test]
    fn k9_link_deny_fails_the_merge_7742() {
        use crate::permissions::{PermissionRule, RuleDecision, set_active_permission_rules};
        const RULE_REASON: &str = "x7750 secret operator rule reason";
        struct Scope {
            _rules: std::sync::MutexGuard<'static, ()>,
            _mode: std::sync::MutexGuard<'static, ()>,
        }
        impl Drop for Scope {
            fn drop(&mut self) {
                crate::permissions::clear_active_permission_rules_for_test();
                crate::config::clear_permissions_mode_override_for_test();
            }
        }
        let mode = crate::config::lock_permissions_mode_for_test();
        let rules = crate::mcp::SHARED_PERMISSION_RULES_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _scope = Scope {
            _rules: rules,
            _mode: mode,
        };
        crate::config::set_active_permissions_mode(crate::config::PermissionsMode::Enforce);
        set_active_permission_rules(vec![PermissionRule {
            namespace_pattern: "synthesis-7742".to_string(),
            op: "memory_link".to_string(),
            agent_pattern: "*".to_string(),
            decision: RuleDecision::Deny,
            reason: Some(RULE_REASON.to_string()),
        }]);
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let (p, c) = (seed_7742(&conn, "p"), seed_7742(&conn, "c"));
        let existing: Vec<Memory> = [&p, &c]
            .iter()
            .map(|id| crate::db::get(&conn, id).expect("get").expect("row"))
            .collect();
        let incoming = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            title: "incoming".to_string(),
            ..existing[0].clone()
        };
        let outcome = SynthesisOutcome {
            updates: vec![(p.clone(), "merged p".into())],
            deletes: vec![c.clone()],
            ..SynthesisOutcome::empty()
        };
        let result = apply_synthesis_updates_and_deletes(
            &conn,
            &incoming,
            &existing,
            None,
            None,
            &outcome,
            None,
            None,
            super::super::IncomingAttestation::Unsigned,
            "",
        );
        let msg = result
            .as_ref()
            .expect_err("#7750: a refused supersedes link must fail the merge");
        assert!(msg.contains("link permission policy"), "{msg}");
        assert!(
            !msg.contains(RULE_REASON),
            "#7749: rule reason leaked: {msg}"
        );
        assert!(content_of(&conn, &c).is_some(), "#7750: candidate deleted");
        assert_eq!(content_of(&conn, &p).as_deref(), Some("original p"));
    }

    #[test]
    fn caller_may_mutate_owner_yes_cross_owner_no_3173() {
        let alice = owned_by("ai:alice");
        assert!(caller_may_mutate(&alice, "ai:alice"));
        assert!(
            !caller_may_mutate(&alice, "ai:bob"),
            "cross-owner MUST fail the synthesis-plane gate"
        );
    }

    #[test]
    fn caller_may_mutate_inbox_recipient_is_not_owner_3173() {
        // SYNTHESIS_ALLOW_INBOX = false: an inbox recipient never asked
        // for the row to be merged away, so they must not count as owner.
        let inbox = inbox_for("ai:alice", "ai:bob");
        assert!(
            !caller_may_mutate(&inbox, "ai:bob"),
            "inbox recipient must NOT own a synthesis mutation"
        );
        assert!(caller_may_mutate(&inbox, "ai:alice"));
    }

    #[test]
    fn assert_caller_may_mutate_refuses_cross_owner_and_unvetted_3173() {
        let alice = owned_by("ai:alice");
        let pool = [alice];
        assert!(
            assert_caller_may_mutate(
                &pool,
                Some("ai:alice"),
                crate::audit::AuditAction::Update,
                "mem-3173-alice",
            )
            .is_ok()
        );
        let err = assert_caller_may_mutate(
            &pool,
            Some("ai:bob"),
            crate::audit::AuditAction::Update,
            "mem-3173-alice",
        )
        .expect_err("cross-owner MUST refuse, never skip");
        assert_eq!(err, crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY);
        let missing = assert_caller_may_mutate(
            &pool,
            Some("ai:alice"),
            crate::audit::AuditAction::Delete,
            "not-in-pool",
        )
        .expect_err("unvetted target MUST refuse");
        assert_eq!(missing, crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY);
        assert!(
            assert_caller_may_mutate(
                &pool,
                None,
                crate::audit::AuditAction::Update,
                "mem-3173-alice",
            )
            .is_ok(),
            "None caller is the single-operator trust-all default"
        );
    }

    /// The merged document a synthesis update writes over the target.
    const MERGED_8907: &str = "merged body: the deploy moved to the new cluster";

    /// #8907 cells: which embedder the merge runs with.
    #[derive(Debug, Clone, Copy)]
    enum Emb8907 {
        Works,
        Fails,
        Absent,
    }

    /// Seed one target with the OLD document's vector (DB and index), run a
    /// one-update synthesis merge, and return (stored vector, receipt,
    /// index hit for the target's new-document vector, expected new vector).
    fn synthesis_cell_8907(
        cell: Emb8907,
    ) -> (
        Option<Vec<f32>>,
        Value,
        bool,
        Vec<f32>,
        tempfile::NamedTempFile,
    ) {
        use crate::embeddings::Embed;
        use crate::embeddings::test_support::{FailingEmbedder, MockEmbedder};
        std::fs::create_dir_all(".local-runs").expect("create .local-runs");
        let tmp = tempfile::NamedTempFile::new_in(".local-runs").expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        let mock = MockEmbedder::new_local().expect("mock embedder");
        let now = chrono::Utc::now().to_rfc3339();
        let target = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: "syn-8907".to_string(),
            title: "deploy target".to_string(),
            content: "old body: the deploy runs on the old cluster".to_string(),
            created_at: now.clone(),
            updated_at: now,
            metadata: json!({ crate::META_KEY_AGENT_ID: "ai:test" }),
            ..Memory::default()
        };
        let id = db::insert(&conn, &target).expect("insert target");
        let target = db::get(&conn, &id).expect("get").expect("seeded");
        let old = mock
            .embed(&crate::embeddings::embedding_document(
                &target.title,
                &target.content,
            ))
            .expect("old vector");
        db::set_embedding(&conn, &id, &old, &mock.space_fingerprint()).expect("old vector set");
        let index = crate::hnsw::VectorIndex::empty();
        index.insert(id.clone(), old);
        let incoming = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            title: "incoming fact".to_string(),
            ..target.clone()
        };
        let outcome = SynthesisOutcome {
            updates: vec![(id.clone(), MERGED_8907.to_string())],
            ..SynthesisOutcome::empty()
        };
        let failing = FailingEmbedder;
        let embedder: Option<&dyn Embed> = match cell {
            Emb8907::Works => Some(&mock),
            Emb8907::Fails => Some(&failing),
            Emb8907::Absent => None,
        };
        let receipt = apply_synthesis_updates_and_deletes(
            &conn,
            &incoming,
            std::slice::from_ref(&target),
            embedder,
            Some(&index),
            &outcome,
            None,
            None,
            super::super::IncomingAttestation::Unsigned,
            "",
        )
        .expect("merge applies")
        .expect("primary update echoes a receipt");
        let expected = mock
            .embed(&crate::embeddings::embedding_document(
                &target.title,
                MERGED_8907,
            ))
            .expect("new vector");
        let stored = db::get_embedding(&conn, &id).expect("read vector");
        let indexed = index.search(&expected, 5).iter().any(|h| h.id == id);
        (stored, receipt, indexed, expected, tmp)
    }

    /// #8907 — a synthesis merge that changes a target's content leaves the
    /// row with the NEW document's vector, or with none and a degraded
    /// receipt; never the OLD vector, in the DB or in the vector index.
    #[test]
    fn synthesis_merge_vector_follows_content_8907() {
        for cell in [Emb8907::Works, Emb8907::Fails, Emb8907::Absent] {
            let (stored, receipt, indexed, expected, _tmp) = synthesis_cell_8907(cell);
            match cell {
                Emb8907::Works => {
                    assert_eq!(
                        stored,
                        Some(expected),
                        "{cell:?}: not the merged document's vector"
                    );
                    assert!(indexed, "{cell:?}: the index lost the merged row");
                    assert!(receipt.get("embed_status").is_none(), "{cell:?}: {receipt}");
                }
                Emb8907::Fails | Emb8907::Absent => {
                    assert!(
                        stored.is_none(),
                        "{cell:?}: the OLD vector stayed on the row"
                    );
                    assert!(!indexed, "{cell:?}: the index still holds the row");
                    let (status, reason) = if matches!(cell, Emb8907::Fails) {
                        ("failed", crate::embeddings::EMBED_FAILED_REASON)
                    } else {
                        ("skipped", crate::embeddings::NO_EMBEDDER_REASON)
                    };
                    assert_eq!(receipt["embed_status"], status, "{cell:?}: {receipt}");
                    assert_eq!(
                        receipt["embed_status_reason"], reason,
                        "{cell:?}: {receipt}"
                    );
                }
            }
        }
    }

    /// The agent the lib-test session signer covers, and one it does not.
    const KEYED_OWNER_10011: &str = "ai:keyed-synthesis-10011";
    const UNKEYED_OWNER_10011: &str = "ai:unkeyed-synthesis-10011";
    const STORED_BODY_10011: &str = "the stored body before the synthesis merge";
    const MERGED_BODY_10011: &str = "the merged body the synthesiser elected";
    const INCOMING_TITLE_10011: &str = "incoming fact 10011";
    const AGENT_ATTESTED_10011: &str = "agent_attested";

    /// What one synthesis Update verdict must leave behind.
    #[derive(Debug, Clone, Copy)]
    enum Expect10011 {
        /// Merged; the candidate AND the provenance row are re-sealed by the
        /// session key (`agent_attested`, signature over the stored row).
        Attested,
        /// Merged unsigned: the `db::update` outcome, no seal minted.
        MergedUnsigned,
        /// Refused with this exact reason; the whole merge rolled back.
        Refused(&'static str),
    }

    /// `(owner, incoming, expected)`: every incoming attestation against an
    /// owner the session signer covers and one it does not.
    const SYNTHESIS_RESEAL_ROWS: [(&str, super::super::IncomingAttestation, Expect10011); 6] = [
        (
            KEYED_OWNER_10011,
            super::super::IncomingAttestation::SessionSealed,
            Expect10011::Attested,
        ),
        (
            KEYED_OWNER_10011,
            super::super::IncomingAttestation::CallerSigned,
            Expect10011::Attested,
        ),
        (
            // #10012: the write-seal funnel seals every row the session
            // agent owns, so even an unsigned incoming merge is stored
            // `agent_attested` (it was `MergedUnsigned` before #10012).
            KEYED_OWNER_10011,
            super::super::IncomingAttestation::Unsigned,
            Expect10011::Attested,
        ),
        (
            UNKEYED_OWNER_10011,
            super::super::IncomingAttestation::SessionSealed,
            Expect10011::Refused(crate::identity::session_signer::MERGE_RESEAL_REFUSAL),
        ),
        (
            UNKEYED_OWNER_10011,
            super::super::IncomingAttestation::CallerSigned,
            Expect10011::Refused(crate::identity::session_signer::MERGE_RESEAL_REFUSAL),
        ),
        (
            UNKEYED_OWNER_10011,
            super::super::IncomingAttestation::Unsigned,
            Expect10011::MergedUnsigned,
        ),
    ];

    fn row_titled(conn: &rusqlite::Connection, title: &str) -> Option<Memory> {
        let id: Option<String> = conn
            .query_row("SELECT id FROM memories WHERE title = ?1", [title], |r| {
                r.get(0)
            })
            .ok();
        id.and_then(|id| db::get(conn, &id).expect("read"))
    }

    /// The row is `agent_attested` and its stored signature is the session
    /// key's (deterministic Ed25519) signature over the row as stored.
    fn assert_resealed(row: &Memory, kp: &crate::identity::keypair::AgentKeypair, what: &str) {
        use base64::Engine as _;
        assert_eq!(
            row.metadata[crate::models::field_names::ATTEST_LEVEL].as_str(),
            Some(AGENT_ATTESTED_10011),
            "{what}: attest_level"
        );
        let stored = row.metadata[crate::models::field_names::WRITE_SIGNATURE]
            .as_str()
            .expect("write_signature");
        let stored = base64::engine::general_purpose::STANDARD
            .decode(stored)
            .expect("base64 signature");
        let expected = crate::identity::attest::sign_memory_write(kp, row, KEYED_OWNER_10011)
            .expect("re-sign stored row");
        assert_eq!(stored, expected, "{what}: signature over the stored row");
    }

    /// #10011 synthesis sibling: a signed store re-seals the merged candidate
    /// and the provenance row inside the merge txn; with no signer for the
    /// owner it is refused and nothing of the merge is committed. Runs in an
    /// isolated child process so the process-global `SESSION_SIGNER` `OnceLock`
    /// never collides with sibling lib tests (#9953 F4).
    #[test]
    fn synthesis_update_reseals_or_refuses_and_rolls_back_10011() {
        // #10012: installing the process-wide session signer arms every later
        // `db::open` with the write-seal funnel, which under strict mode
        // refuses foreign rows; run alone so no other lib test shares it.
        if crate::config::run_env_isolated_child_or_spawn(
            "mcp::store::synthesis::tests::synthesis_update_reseals_or_refuses_and_rolls_back_10011",
        ) {
            return;
        }
        let kp = crate::identity::keypair::generate(KEYED_OWNER_10011).expect("keypair");
        // #10171: provision the agent's public key in the child's isolated
        // out-of-database trust anchor (empty key dir is refused fail-closed).
        let anchor_dir =
            crate::identity::keypair::resolved_default_key_dir_path().expect("child key dir");
        crate::identity::keypair::save(&kp, &anchor_dir).expect("anchor keypair");
        // The session agent is registered and bound BEFORE the signer exists,
        // as the stdio boot requires (#9926 REFUSE_UNBOUND); the rows then
        // run on a connection opened after install, armed by the funnel
        // (#10012). Each row writes its own candidate (distinct title).
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("synthesis-10011.db");
        {
            let boot = db::open(&path).expect("boot open");
            db::register_agent(&boot, KEYED_OWNER_10011, "nhi", &[]).expect("register");
            db::bind_agent_pubkey_with_keypair(&boot, KEYED_OWNER_10011, &kp).expect("bind");
        }
        assert_eq!(
            crate::identity::session_signer::install_for_lib_test(KEYED_OWNER_10011, kp.clone()),
            KEYED_OWNER_10011,
            "the lib-test session signer covers the keyed owner"
        );
        let conn = db::open(&path).expect("open after install");
        for (row_no, (owner, incoming, expected)) in SYNTHESIS_RESEAL_ROWS.into_iter().enumerate() {
            let what = format!("{owner} {incoming:?}");
            let now = crate::identity::attest::now_attestable_rfc3339();
            let stored = Memory {
                id: uuid::Uuid::new_v4().to_string(),
                namespace: "synthesis-10011".to_string(),
                title: format!("synthesis candidate 10011 row {row_no}"),
                content: STORED_BODY_10011.to_string(),
                created_at: now.clone(),
                updated_at: now,
                metadata: json!({ crate::META_KEY_AGENT_ID: owner }),
                ..Memory::default()
            };
            let id = db::insert(&conn, &stored).expect("seed candidate");
            let candidate = db::get(&conn, &id).expect("read").expect("candidate");
            let incoming_mem = Memory {
                id: uuid::Uuid::new_v4().to_string(),
                title: INCOMING_TITLE_10011.to_string(),
                ..candidate.clone()
            };
            let outcome = SynthesisOutcome {
                updates: vec![(id.clone(), MERGED_BODY_10011.to_string())],
                ..SynthesisOutcome::empty()
            };
            let got = apply_synthesis_updates_and_deletes(
                &conn,
                &incoming_mem,
                std::slice::from_ref(&candidate),
                None,
                None,
                &outcome,
                None,
                Some(owner),
                incoming,
                owner,
            );
            let after = db::get(&conn, &id).expect("read").expect("candidate");
            let provenance = row_titled(&conn, &format!("{INCOMING_TITLE_10011} (sup ⟶ {id})"));
            match expected {
                Expect10011::Refused(reason) => {
                    assert_eq!(got.expect_err("refused"), reason, "{what}");
                    assert_eq!(after.content, STORED_BODY_10011, "{what}: rolled back");
                    assert!(provenance.is_none(), "{what}: no provenance row committed");
                }
                Expect10011::MergedUnsigned => {
                    assert!(got.expect("merged").is_some(), "{what}");
                    assert_eq!(after.content, MERGED_BODY_10011, "{what}: merged");
                    assert_ne!(
                        after.metadata[crate::models::field_names::ATTEST_LEVEL].as_str(),
                        Some(AGENT_ATTESTED_10011),
                        "{what}: an unsigned merge mints no seal"
                    );
                }
                Expect10011::Attested => {
                    assert!(got.expect("merged").is_some(), "{what}");
                    assert_eq!(after.content, MERGED_BODY_10011, "{what}: merged");
                    assert_resealed(&after, &kp, &format!("{what}: candidate"));
                    let provenance = provenance.expect("provenance row");
                    assert_resealed(&provenance, &kp, &format!("{what}: provenance"));
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "synthesis_reseal_txn_10408_tests.rs"]
mod reseal_txn_10408_tests;
