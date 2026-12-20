// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Full-autonomy loop — stacks on the Track A curator daemon (#278).
//!
//! This module provides the four passes beyond auto-tag that are
//! required to earn a defensible "100% autonomous" claim:
//!
//! 1. **Consolidation** — find near-duplicate memories in the same
//!    namespace, LLM-summarise them into a single canonical memory,
//!    archive the originals. Uses `db::consolidate` for the DB work
//!    and `AutonomyLlm::summarize_memories` for the synthesis.
//! 2. **Forgetting of superseded memories** — when a memory carries
//!    `metadata.confirmed_contradictions`, demote or forget the older
//!    contradicted entry (the curator keeps the fresher one). Uses
//!    `db::forget_count` with a targeted id list.
//! 3. **Priority feedback** — nudge `priority` up for memories that
//!    are getting recalled, nudge it down for cold ones. Purely
//!    arithmetic; no LLM call.
//! 4. **Rollback log + self-report** — every autonomous action lands
//!    in a `_curator/rollback/<ts>` memory describing what happened
//!    and how to reverse it, and every cycle lands in
//!    `_curator/reports/<ts>` as a summary the operator (and other
//!    agents) can recall.
//!
//! ## Trait boundary — `AutonomyLlm`
//!
//! The curator previously coupled directly to `llm::OllamaClient`,
//! which blocked unit-testable end-to-end coverage. This module
//! defines a narrow trait that both `OllamaClient` (in prod) and
//! the `StubLlm` (in tests) implement. The autonomy passes
//! are generic over `&dyn AutonomyLlm`.

use anyhow::Result;
use rusqlite::Connection;

use crate::db;
use crate::models::{Memory, Tier, field_names};

mod consolidate;
mod llm;
mod rollback_log;

pub(crate) use consolidate::{ROLLBACK_WRITE_AHEAD_FAILED, find_consolidation_clusters};
pub use llm::{AutonomyLlm, AutonomyPassReport, RollbackEntry};
pub use rollback_log::{ROLLBACK_PENDING_KEY, persist_self_report};
#[allow(unused_imports)]
pub(crate) use rollback_log::{
    build_rollback_memory, build_write_ahead_memory, commit_write_ahead_patch, write_ahead_entry,
};

use consolidate::{ClusterOutcome, apply_priority_feedback, consolidate_cluster};
use llm::note_rollback_write;

/// Source label stamped on memories the autonomy curator writes
/// (one spelling across the three write paths — #1558).
// Shared `source` label for curator-written consolidation + rollback rows.
// `pub(crate)` so the SAL `ConsolidationPass` (#1746 cutover) stamps the SAME
// value on consolidated rows — preserving byte-continuity of the `source`
// column across the autonomy→SAL cutover (the "(autonomy)" suffix is historical
// and kept stable deliberately; it denotes the curator, not the internal pass).
pub(crate) use crate::store::sal_curator_reports::CURATOR_SOURCE_LABEL;

/// Minimum Jaccard-keyword overlap required to treat two memories as
/// "near-duplicates" candidates for a consolidation cluster. Tuned
/// loosely — the merge decision is NOT judged by a model. A pair merges
/// iff it clears BOTH this pre-filter AND the stored-embedding cosine
/// gate at [`CONSOLIDATE_COSINE_THRESHOLD`]; those two fixed thresholds
/// are the whole predicate (`find_consolidation_clusters`). The model's
/// only role in `consolidate_cluster` is to write the summary TEXT via
/// `AutonomyLlm::summarize_memories`, after the cluster is already
/// decided — nothing between that call and the destructive
/// `db::consolidate` re-examines whether the merge should happen. (The
/// call does propagate its error, so an LLM *failure* aborts the merge;
/// that makes the model a hard dependency, not an arbiter.) The SAL
/// successor states the same contract in `src/curator/compaction.rs`,
/// where the per-pair decision is the pure `curator::cluster::pair_merges`.
///
/// v0.7.0 R3-S2 — Jaccard is a *cheap pre-filter* (O(N) per pair);
/// cosine on the 384d MiniLM embeddings is the primary signal at
/// [`CONSOLIDATE_COSINE_THRESHOLD`]. Both must hold for a pair to
/// cluster. Per #1774 (5-agent vote 4d3ea1c5) the Jaccard pre-filter
/// is NOT a stand-alone fall-back: when a stored embedding is absent
/// on either side the pair does not merge — a destructive merge always
/// requires the cosine safety gate. The pre-filter's only role is to
/// skip the embedding lookup on obviously-unrelated pairs.
pub const CONSOLIDATE_JACCARD_THRESHOLD: f64 = 0.55;

/// v0.7.0 R3-S2 — cosine similarity threshold (on 384d L2-normalised
/// MiniLM embeddings) above which two memories cluster for
/// consolidation. Default `0.75` per playbook §2.7 + ROADMAP §5.2:
/// it captures rephrasings and semantically near-equivalent content
/// without merging merely topically-adjacent memories.
///
/// Applied as a MANDATORY gate whenever a pair is considered: both
/// memories must carry an embedding row in the DB (`db::get_embedding`
/// returns `Some`) and clear this threshold. Per #1774 a pair lacking a
/// stored embedding on either side does not merge — there is no
/// Jaccard-only fall-back for the destructive consolidation merge.
pub const CONSOLIDATE_COSINE_THRESHOLD: f64 = 0.75;

/// Cap on the number of memories in a single consolidation cluster —
/// prevents pathological mega-merges that would destroy provenance.
pub const CONSOLIDATE_MAX_CLUSTER_SIZE: usize = 8;

/// Reserved namespace prefix the curator writes to. Excluded from
/// further curator passes (the curator never acts on its own rollback
/// / report memories).
pub const CURATOR_NAMESPACE: &str = "_curator";

/// v1.0.0 #3345 — the namespace the per-sweep self-report lands in. One
/// named const so the writer, the daily rollup, the `--prune-reports`
/// backlog collapse and the tests all address the same rows.
pub use crate::models::layer_consts::CURATOR_REPORTS_NAMESPACE;

/// v1.0.0 #3345 — the namespace the DAILY rollup lands in (one row per UTC
/// date). A child of [`CURATOR_REPORTS_NAMESPACE`], so it inherits the same
/// substrate posture (`_curator/` prefix) without a second SSOT entry.
pub use crate::store::sal_curator_reports::CURATOR_REPORTS_DAILY_NAMESPACE;

/// v1.0.0 #3345 — how long a PER-SWEEP curator self-report stays live.
///
/// The measured defect: a 5-minute sweep interval wrote 287 reports/day and
/// NOTHING ever reaped them, so `_curator/reports` reached 24,930 rows against
/// 512 real memories. `Tier::Short`'s own 6 h default would have been enough to
/// bound them, but the retention the issue asks for is a full day of per-sweep
/// detail, so the writer stamps this explicitly rather than inheriting the tier
/// default. The day's detail is not lost when a row expires: the rollup folds
/// every cycle into the day's summary BEFORE any of the day's rows can reach
/// this TTL, and GC archives what it reaps when `archive_on_gc` is on.
pub use crate::store::sal_curator_reports::CURATOR_REPORT_TTL_HOURS;

/// v1.0.0 #3345 — how long a DAILY rollup row stays live. One row per day, so
/// this is a ~90-row steady state — bounded, and long enough that an operator
/// auditing a quarter of curator activity still has it.
pub use crate::store::sal_curator_reports::CURATOR_REPORT_ROLLUP_TTL_DAYS;

/// Run all autonomy passes over the provided candidates in order:
/// consolidate → forget superseded → priority feedback → record
/// rollback log → write self-report. `dry_run` suppresses all writes.
///
/// `skip_consolidation` suppresses **Pass 1 only** (forget-superseded +
/// priority-feedback still run). Set by the curator when the SAL
/// `ConsolidationPass` owns consolidation (`compaction.enabled`, #1746
/// cutover) so the corpus is never consolidated twice in one cycle. The two
/// consolidators are mutually exclusive, driven from a single
/// `compaction.enabled` predicate in `curator::run_once`.
///
/// `llm_op_budget` is the caller's REMAINING share of
/// `CuratorConfig::max_ops_per_cycle` — documented as a "hard cap on
/// LLM-invoking operations per cycle". Pass 1 is the only LLM-invoking
/// pass (`consolidate_cluster` → `AutonomyLlm::summarize_memories`), and
/// it was previously uncapped: it ran one LLM call per cluster found over
/// up to `max_ops_per_cycle * 4` candidates, so a single cycle could make
/// far more LLM invocations than the operator authorised. Clusters beyond
/// the budget are now skipped and counted in
/// `report.operations_skipped_cap`; they are deferred to the next cycle,
/// never dropped. Passes 2 and 3 invoke no LLM and stay bounded by the
/// candidate batch itself, so they are deliberately NOT charged against
/// this budget.
///
/// `active_keypair` is the caller's authenticated signing identity, used
/// to sign the conserved `contradicts` edge in Pass 2. It is threaded in
/// (rather than loaded ambiently inside the pass) so the edge is attested
/// to the identity the daemon actually runs as; `None` writes the edge
/// unsigned, which is the honest degrade.
///
/// Returns an `AutonomyPassReport` rather than `Result<…>` because
/// per-pass errors are already aggregated into `report.errors`;
/// the function itself cannot fail at the outer level.
pub fn run_autonomy_passes(
    conn: &Connection,
    llm: &dyn AutonomyLlm,
    candidates: &[Memory],
    dry_run: bool,
    skip_consolidation: bool,
    llm_op_budget: usize,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> AutonomyPassReport {
    let mut report = AutonomyPassReport::default();

    // Pass 1 — consolidation. Skipped when the SAL ConsolidationPass owns
    // consolidation (#1746); the curator folds that pass's counts into this
    // report so the self-report stays accurate.
    let mut halted = false;
    if !skip_consolidation {
        let clusters = find_consolidation_clusters(conn, candidates);
        report.clusters_formed = clusters.len();
        for cluster in clusters {
            if halted {
                break;
            }
            // Op-budget gate — one `summarize_memories` LLM call per
            // cluster. Skipped clusters resurface next cycle.
            if report.operations_attempted >= llm_op_budget {
                report.operations_skipped_cap += 1;
                continue;
            }
            report.operations_attempted += 1;
            match consolidate_cluster(conn, llm, &cluster, dry_run) {
                Ok(Some(ClusterOutcome { entry, persisted })) => {
                    // #3692 — real mode persisted the entry write-ahead (and
                    // committed it); the dry run counts a simulated row.
                    let proceed = if persisted {
                        report.rollback_entries_written += 1;
                        true
                    } else {
                        note_rollback_write(conn, &entry, dry_run, &mut report)
                    };
                    if let RollbackEntry::Consolidate { originals, .. } = entry {
                        report.memories_consolidated += originals.len();
                    }
                    halted = !proceed;
                }
                Ok(None) => {}
                Err(e) => {
                    let text = format!("consolidate failed: {e}");
                    // #3692 — an unwritable rollback log halts the destructive
                    // passes exactly as a post-hoc write failure did (fewer
                    // actions, never un-reversible ones), with nothing touched.
                    report.errors.push(text.clone());
                    if text.contains(ROLLBACK_WRITE_AHEAD_FAILED) {
                        report.rollback_log_degraded = true;
                        report.errors.push(
                            "autonomy passes halted for this cycle: the rollback log is not \
                             writable, so no destructive action can be made reversible; \
                             nothing was consolidated and remaining destructive work is deferred"
                                .to_string(),
                        );
                        halted = true;
                    }
                }
            }
        }
    }

    // Pass 2 — forget superseded (CONSERVE; LLM-free, so uncharged).
    for mem in candidates {
        if halted {
            break;
        }
        match forget_if_superseded(conn, mem, candidates, dry_run, active_keypair) {
            Ok(Some(entry)) => {
                halted = !note_rollback_write(conn, &entry, dry_run, &mut report);
                report.memories_forgotten += 1;
            }
            Ok(None) => {}
            Err(e) => report.errors.push(format!("forget failed: {e}")),
        }
    }

    // Pass 3 — priority feedback (LLM-free, so uncharged).
    for mem in candidates {
        if halted {
            break;
        }
        match apply_priority_feedback(conn, mem, dry_run) {
            Ok(Some(entry)) => {
                halted = !note_rollback_write(conn, &entry, dry_run, &mut report);
                report.priority_adjustments += 1;
            }
            Ok(None) => {}
            Err(e) => report.errors.push(format!("priority feedback failed: {e}")),
        }
    }

    report
}

pub(super) fn tier_rank(t: &Tier) -> u8 {
    match t {
        Tier::Short => 0,
        Tier::Mid => 1,
        Tier::Long => 2,
    }
}

/// v0.9.0 G7 (#1824) — CONSERVE a confirmed contradiction instead of
/// hard-deleting the loser. When a contradicting memory is both newer AND
/// carries higher-or-equal confidence, the current `mem` is the LOSER of
/// the pair; we retain BOTH memories, write one canonical signed
/// `contradicts` edge, emit one identity-only SUPERSEDE leaf (flag-gated),
/// and mark the loser with a reversible node-local soft down-weight — via
/// [`crate::db::conserve_contradiction`]. NEITHER memory is deleted.
///
/// `active_keypair` is the caller's AUTHENTICATED signing identity. It is
/// threaded in from `run_autonomy_passes` rather than loaded ambiently:
/// the pre-fix code called a `curator_keypair_best_effort()` helper that
/// picked the lexicographically-first key under the active key dir, so on
/// a host with more than one key the conserved `contradicts` edge could be
/// signed by an identity that is not the daemon's — precisely the kind of
/// mis-attribution the #816 attestation trail exists to prevent. `None`
/// writes the edge unsigned (the honest degrade), matching every other
/// `create_link_signed(None)` caller.
fn forget_if_superseded(
    conn: &Connection,
    mem: &Memory,
    all: &[Memory],
    dry_run: bool,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<Option<RollbackEntry>> {
    // Only act on memories whose `confirmed_contradictions` list is
    // non-empty — i.e., a previous detect_contradiction pass already
    // flagged this pair.
    let contradictions = mem
        .metadata
        .get(field_names::CONFIRMED_CONTRADICTIONS)
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if contradictions.is_empty() {
        return Ok(None);
    }

    // v0.9.0 G7 (#1824) — re-entry gate. A memory already CONSERVED as the
    // loser of a confirmed contradiction is idempotent: never re-process
    // it (no second edge, no second leaf, no marker oscillation). This is
    // the FIRST check after the empty-guard so a re-run of the pass — or a
    // peer that (wrongly) shipped the marker — short-circuits here.
    if mem
        .metadata
        .get(field_names::CONTRADICTION_CONSERVED)
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return Ok(None);
    }

    // The current memory is the LOSER of the pair if a contradicting
    // memory is both newer AND has higher-or-equal confidence. We never
    // act on the contradicting memory alone — the decision requires both
    // freshness and trust. Under G7 the outcome is CONSERVE (retain both),
    // not delete.
    let by_id: std::collections::HashMap<&str, &Memory> =
        all.iter().map(|m| (m.id.as_str(), m)).collect();
    // v1.0.0 #2337 (FBL-26) — BIDIRECTIONAL pair resolution. Both
    // production marker writers (the store-time legacy classifier and the
    // curator sweep's `persist_contradiction`) stamp
    // `confirmed_contradictions` on the row being PROCESSED — the NEWER
    // row, pointing at pre-existing OLDER rows — and the marker-persisting
    // `db::update` refreshes that bearer's `updated_at`, so the original
    // bearer-is-loser condition (`other.updated_at > mem.updated_at`) was
    // FALSE BY CONSTRUCTION in the mainline flow and the whole G7 conserve
    // pipeline (contradicts edge + soft-loser down-weight) never fired.
    // The pass now resolves the pair in EITHER direction:
    //   * bearer-is-loser  — a listed contradictor is newer with >=
    //     confidence (the original arm; still correct for markers a peer
    //     shipped on the older row);
    //   * bearer-is-winner — the bearer is newer than a listed contradictor
    //     whose confidence <= the bearer's: conserve the LISTED (older)
    //     row as the loser (re-entry gated on ITS own conserved marker).
    let mut pair: Option<(&Memory, &Memory)> = None; // (loser, winner)
    for v in contradictions {
        let Some(other_id) = v.as_str() else {
            continue;
        };
        let Some(other) = by_id.get(other_id) else {
            continue;
        };
        // #10403 — newer by INSTANT, never by text form.
        if crate::models::write_clock::clock_newer(&other.updated_at, &mem.updated_at)
            && other.confidence >= mem.confidence
        {
            pair = Some((mem, other));
            break;
        }
        let other_conserved = other
            .metadata
            .get(field_names::CONTRADICTION_CONSERVED)
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if !other_conserved
            && crate::models::write_clock::clock_newer(&mem.updated_at, &other.updated_at)
            && mem.confidence >= other.confidence
        {
            pair = Some((other, mem));
            break;
        }
    }
    let Some((loser, winner)) = pair else {
        return Ok(None);
    };

    // v1.0.0 #2337 — FRESH-STATE re-entry gate. The `all` candidate
    // snapshot is materialized before the pass runs, so with MUTUAL
    // markers (each row listing the other) the second bearer processed in
    // the SAME cycle still sees the pair un-conserved in its stale
    // snapshot. Re-read the selected loser from the DB and no-op when a
    // prior iteration (or cycle) already conserved it — exactly one
    // conserve per pair, no duplicate SUPERSEDE leaf.
    //
    // v1.0.0 #3270 sweep — read through the UNFILTERED `db::get_any`. This is
    // the fresh-state re-entry GUARD, not an authz gate, but #3235 made
    // `db::get` fold a now-hidden (tombstoned / quarantined) loser into
    // `Ok(None)`, which would SKIP the already-conserved short-circuit and
    // re-run the conserve on a row whose lifecycle already moved — a duplicate
    // SUPERSEDE leaf. Reading unfiltered restores the pre-#3235 guard: the
    // conserved-marker check runs regardless of the loser's lifecycle state.
    // `?` still propagates a real lookup error (ERRORS-19).
    if let Some(fresh_loser) = db::get_any(conn, &loser.id)?
        && fresh_loser
            .metadata
            .get(field_names::CONTRADICTION_CONSERVED)
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    {
        return Ok(None);
    }

    // Canonical (min, max) endpoints of the single `contradicts` edge, so
    // the RollbackEntry describes exactly the edge the write will create.
    let (canonical_src, canonical_tgt) = db::canonical_contradiction_pair(&loser.id, &winner.id);
    let entry = RollbackEntry::ConserveContradiction {
        loser_id: loser.id.clone(),
        winner_id: winner.id.clone(),
        canonical_src: canonical_src.to_string(),
        canonical_tgt: canonical_tgt.to_string(),
    };

    // Dry-run: return the descriptor, write nothing.
    if dry_run {
        return Ok(Some(entry));
    }

    // Live: CONSERVE the pair (retain both; one canonical signed edge; one
    // identity-only SUPERSEDE leaf; reversible soft-down-weight marker).
    db::conserve_contradiction(conn, loser, &winner.id, active_keypair)?;
    Ok(Some(entry))
}

/// v1.0.0 #3526 — the ONE refusal both rollback twins raise when the DURABLE
/// row does not carry what the reversal just claimed to write.
///
/// A `curator --rollback` receipt (`rollback <id>: applied`) is a claim about
/// the SUBSTRATE, not about whether a write was issued without error. The two
/// diverge whenever the write funnel MERGES rather than REPLACES: the
/// create-funnel `(title, namespace)` upsert resolves `priority` with
/// `MAX(memories.priority, excluded.priority)` (`GREATEST(...)` on postgres),
/// so a reversal that must LOWER a priority — the entire point of reversing an
/// earlier raise — landed as a silent no-op that still printed `applied`. On an
/// AUDITED reversal path that is a claims-truth defect: the log says the
/// adjustment was undone, the substrate says otherwise.
///
/// Every arm therefore reads the row back and funnels a divergence through
/// here, which (a) emits an `Error`-outcome leaf on the existing audit path so
/// the refusal is on the tamper-evident chain, and (b) returns an error the CLI
/// renders as a `not applied` receipt with a non-zero exit. Fail closed: a
/// reversal that did not land is NEVER reported as one that did.
fn refuse_unapplied_rollback(memory_id: &str, namespace: &str, divergence: &str) -> anyhow::Error {
    let detail = format!("rollback not applied: memory {memory_id} — {divergence} (#3526)");
    crate::audit::emit(
        crate::audit::EventBuilder::new(
            crate::audit::AuditAction::Update,
            // A substrate rollback has no authenticated principal (#3203): the
            // leaf records the curator sentinel, never a borrowed identity.
            crate::audit::actor(
                crate::identity::sentinels::AI_CURATOR,
                crate::audit::synthesis_sources::DEFAULT_FALLBACK,
                None,
            ),
            crate::audit::target_memory(memory_id, namespace, None, None, None),
        )
        // OWNERSHIP-03 — borrow for the leaf (`&str: Into<String>`); the owned
        // `detail` moves into the returned error, so nothing is cloned.
        .error(detail.as_str()),
    );
    anyhow::anyhow!(detail)
}

/// v1.0.0 #3526 — the divergence text for a post-write row that the ORDINARY
/// read lane cannot see (absent, or `quarantined` / `tombstoned`).
///
/// Both twins deliberately verify through the FILTERED read (`db::get` /
/// `MemoryStore::get`) even though the conn twin could reach the unfiltered
/// `db::get_any`: the SAL trait exposes no unfiltered read, and a reversal that
/// applied on one backend and refused on the other is precisely the per-backend
/// drift the store-backed twin (#1748) exists to prevent. When the row the
/// operator would inspect is not readable, the reversal's effect is
/// UNVERIFIABLE — so the honest receipt is `not applied`, never `applied` and
/// never a `no-op` (which would itself claim, falsely, that nothing changed).
const UNVERIFIABLE_AFTER_WRITE: &str = "the durable row could not be read back after the write (absent, or in a \
     non-recall-visible lifecycle state), so the reversal is UNVERIFIABLE";

/// v1.0.0 #3526 — the three `contradiction_*` marker keys a CONSERVE reversal
/// promises to clear, asserted against the DURABLE row.
///
/// The store twin clears them with `get → remove → store.store`, and
/// `store.store` is the create funnel whose `ON CONFLICT` arm re-overlays the
/// STORED row's reserved metadata keys
/// ([`crate::RESERVED_UPSERT_METADATA_KEYS`]) on top of the incoming object.
/// None of the three markers is in that set today, so the clear lands — but the
/// set has grown before (#2941), and the day a marker joins it the clear would
/// silently become a no-op that still reports `applied`: the PriorityAdjust
/// defect in a different column. This read-back turns that drift into a loud
/// refusal instead of a false receipt.
///
/// # Errors
/// [`refuse_unapplied_rollback`] when the durable row still carries a marker.
fn assert_contradiction_markers_cleared(durable: &Memory) -> Result<()> {
    let Some(map) = durable.metadata.as_object() else {
        return Ok(());
    };
    for key in [
        field_names::CONTRADICTION_CONSERVED,
        field_names::CONTRADICTION_SOFT_LOSER,
        field_names::CONTRADICTION_WINNER_ID,
    ] {
        if map.contains_key(key) {
            return Err(refuse_unapplied_rollback(
                &durable.id,
                &durable.namespace,
                &format!(
                    "metadata still carries the marker key `{key}` that the CONSERVE reversal cleared"
                ),
            ));
        }
    }
    Ok(())
}

/// Reverse a single rollback-log entry. Returns `true` if a reverse
/// action was applied, `false` if the entry was already superseded
/// (idempotent rollback).
///
/// Receipt honesty (#3526): every arm READS THE DURABLE ROW BACK and compares
/// it to what the reversal intended. A write the substrate did not take is
/// REFUSED through [`refuse_unapplied_rollback`] (audited, non-zero exit,
/// `not applied` receipt) rather than reported as `applied`.
///
/// Collision safety (#300 item 2): before re-inserting a snapshot we
/// check whether another memory now owns the same
/// `(title, namespace)` key. If it does, we refuse to overwrite —
/// `db::insert` is an UPSERT on that key and would silently replace
/// the unrelated memory's content. We return an error so the operator
/// can resolve the conflict manually (delete the offender or rename
/// one of them) rather than clobbering user data.
pub fn reverse_rollback_entry(conn: &Connection, entry: &RollbackEntry) -> Result<bool> {
    match entry {
        RollbackEntry::Consolidate {
            originals,
            result_id,
        } => {
            // Pre-flight: no title+ns collision against a different id?
            for m in originals {
                check_no_collision(conn, &m.title, &m.namespace, &m.id)?;
            }
            // Delete the consolidated memory; re-insert the originals.
            // #2110 — a rollback re-store is a SUBSTRATE-authored re-insertion
            // (curator autonomy); record the substrate why_trace (stamp-if-absent
            // — a restored original that already carried one keeps it) so the
            // re-store satisfies AI_MEMORY_REQUIRE_WHY_TRACE.
            // #2887 — the actual write is the ATOMIC restore-safe CAS
            // `db::insert_restore_same_id` (not a plain `db::insert` upsert): the
            // upfront `check_no_collision` above is a fast-fail before the
            // destructive delete, but the CAS is the load-bearing guard — a
            // concurrent process that races into an original's (title, namespace)
            // slot between the probe and this write is REFUSED (typed
            // `ConflictError`) and never clobbered, closing the lost-update the
            // separate probe-then-`insert` had.
            let existed = db::delete(conn, result_id)?;
            for m in originals {
                let mut m = m.clone();
                crate::storage::stamp_substrate_why_trace(&mut m.metadata);
                db::insert_restore_same_id(conn, &m)?;
                // #3526 — read-back: this arm's claim is that the snapshot's
                // row is LIVE again at its OWN id.
                if db::get(conn, &m.id)?.is_none() {
                    return Err(refuse_unapplied_rollback(
                        &m.id,
                        &m.namespace,
                        UNVERIFIABLE_AFTER_WRITE,
                    ));
                }
            }
            Ok(existed)
        }
        RollbackEntry::Forget { snapshot } => {
            check_no_collision(conn, &snapshot.title, &snapshot.namespace, &snapshot.id)?;
            let mut snapshot = snapshot.clone();
            crate::storage::stamp_substrate_why_trace(&mut snapshot.metadata);
            db::insert_restore_same_id(conn, &snapshot)?;
            // #3526 — read-back: the claim is that the snapshot's row is LIVE
            // again at its OWN id.
            if db::get(conn, &snapshot.id)?.is_none() {
                return Err(refuse_unapplied_rollback(
                    &snapshot.id,
                    &snapshot.namespace,
                    UNVERIFIABLE_AFTER_WRITE,
                ));
            }
            Ok(true)
        }
        RollbackEntry::PriorityAdjust {
            memory_id,
            before,
            after: _,
        } => {
            // #3526 — this twin already writes through the EXPLICIT `db::update`
            // funnel (`priority=?6`, a REPLACE), which is why the MAX-merge
            // no-op was store-only. What it did NOT do was tell the truth about
            // the outcome: the `(found, content_changed)` tuple was discarded
            // and the arm returned `true` unconditionally, so `curator
            // --rollback` printed `applied` for a memory that no longer exists
            // (the store twin already returned `false` there). Both halves are
            // now asserted against the durable row.
            let (found, _content_changed) = db::update(
                conn,
                memory_id,
                None,
                None,
                None,
                None,
                None,
                Some(*before),
                None,
                None,
                None,
            )?;
            if !found {
                // The target row is gone — nothing was reversed. `false` is the
                // "already superseded" no-op this fn documents, and it matches
                // the store twin's `NotFound` arm (parity).
                return Ok(false);
            }
            let Some(durable) = db::get(conn, memory_id)? else {
                return Err(refuse_unapplied_rollback(
                    memory_id,
                    "",
                    UNVERIFIABLE_AFTER_WRITE,
                ));
            };
            if durable.priority != *before {
                return Err(refuse_unapplied_rollback(
                    memory_id,
                    &durable.namespace,
                    &format!(
                        "priority is {} on the durable row, not the reversed-to {before}",
                        durable.priority
                    ),
                ));
            }
            Ok(true)
        }
        // v0.9.0 G7 (#1824) — reverse a CONSERVE: remove the single
        // canonical `contradicts` edge and clear the three marker keys on
        // the loser (updated_at preserved). No compensating leaf is
        // appended — the one SUPERSEDE leaf emitted at conserve time is the
        // permanent record of the event (a second SUPERSEDE would compound,
        // and no reversal kind exists in the shipped vocabulary).
        RollbackEntry::ConserveContradiction {
            loser_id,
            winner_id: _,
            canonical_src,
            canonical_tgt,
        } => {
            db::reverse_conserve_contradiction(conn, loser_id, canonical_src, canonical_tgt)?;
            // #3526 — read-back: this arm's claim is that the three marker keys
            // are CLEARED. This twin clears them with a targeted metadata
            // UPDATE (no upsert merge), so the assertion is cheap insurance
            // here and parity with the store twin, where the same clear rides
            // the MERGING `store.store` funnel. A loser row the read lane
            // cannot see is left alone: `reverse_conserve_contradiction` is
            // itself a no-op on a missing row, so there is nothing to verify.
            if let Some(durable) = db::get(conn, loser_id)? {
                assert_contradiction_markers_cleared(&durable)?;
            }
            Ok(true)
        }
    }
}

/// v0.8.0 Pillar-2.5 slice-3c2 (#1748) — store-backed, backend-agnostic
/// twin of [`reverse_rollback_entry`]. Reverses a single rollback-log
/// entry through the SAL [`crate::store::MemoryStore`] trait so
/// `ai-memory curator --rollback --store-url postgres://…` reverses a
/// consolidation the store-backed curator wrote (slice-3c1, #1747) —
/// closing the "irreversible hard-DELETE behind a reversible-looking
/// API" gap slice-3c1 disclosed via a runtime WARN.
///
/// Returns `true` if a reverse action was applied, `false` if the entry
/// was already superseded (idempotent rollback) — mirroring
/// [`reverse_rollback_entry`].
///
/// Decision provenance: 5-agent vote `4d3ea1c5` → Option B (free async
/// fn over `&dyn MemoryStore`, 3/5; memory `ed85b972`). The two
/// dissents' hazards are encoded as guardrails:
///
/// * **Collision guard (G2) + Atomicity (G4) — #2887:** each snapshot is
///   reinserted via the ATOMIC restore-safe CAS
///   [`crate::store::MemoryStoreCore::restore_or_conflict`]
///   (`INSERT … ON CONFLICT(title,namespace) DO UPDATE … WHERE memories.id =
///   excluded.id`). A same-id restore merges; a DIFFERENT id owning the key is
///   REFUSED (`StoreError::Conflict`, surfaced as the "rollback refused" error)
///   WITHOUT clobbering it. Because the collision-probe and the restore write
///   are ONE statement, the pre-#2887 probe-then-`store()` lost-update window is
///   closed — no concurrent writer that took the slot can be silently
///   upsert-overwritten. This SUPERSEDES the earlier
///   `find_by_title_namespace`-then-`store.store` probe (Option B's original
///   G2/G4 encoding); the conn-based [`reverse_rollback_entry`] gained the same
///   CAS via `db::insert_restore_same_id`.
/// * **Fail-safe ordering (G3):** the `Consolidate` arm reinserts the
///   originals BEFORE deleting the consolidated summary, so a crash mid-
///   reversal never destroys the summary while the originals are still
///   missing. The summary's `[consolidated]` title never collides with an
///   original.
/// * **Receipt honesty (#3526):** the `PriorityAdjust` arm writes through the
///   EXPLICIT [`crate::store::MemoryStoreCore::update`] funnel addressed by id, not
///   the create-funnel upsert whose `ON CONFLICT` arm resolves
///   `priority = MAX(memories.priority, excluded.priority)` — under which a
///   reversal that must LOWER a priority was a silent no-op that still reported
///   `applied`. EVERY arm then reads the durable row back and refuses through
///   [`refuse_unapplied_rollback`] when the substrate did not take the write.
#[cfg(feature = "sal")]
pub async fn reverse_rollback_entry_store(
    store: &dyn crate::store::MemoryStore,
    ctx: &crate::store::CallerContext,
    entry: &RollbackEntry,
) -> Result<bool> {
    use crate::store::StoreError;

    // #2887 — G2 (collision refusal) + G3 (fail-safe ordering) via the ATOMIC
    // restore-safe CAS `MemoryStore::restore_or_conflict`: it re-stores a
    // snapshot at its OWN id under one `INSERT … ON CONFLICT(title,namespace) DO
    // UPDATE … WHERE memories.id = excluded.id` statement, so a concurrent writer
    // that took the slot after the target was forgotten/consolidated is REFUSED
    // (`StoreError::Conflict`) and NEVER clobbered — closing the pre-#2887
    // probe-then-`store()` lost-update (the prior separate collision probe and
    // the `store()` upsert were two statements, so a race between them silently
    // overwrote the unrelated row). A refused collision surfaces as the same
    // "rollback refused" error the operator saw before.
    async fn restore_snapshot(
        store: &dyn crate::store::MemoryStore,
        ctx: &crate::store::CallerContext,
        m: &Memory,
    ) -> Result<()> {
        match store.restore_or_conflict(ctx, m).await {
            Ok(_) => {}
            Err(StoreError::Conflict { id: occupant }) => anyhow::bail!(
                "rollback refused: (title={:?}, namespace={:?}) is now owned by memory \
                 {occupant}, not the snapshot {} — resolve the conflict (delete the \
                 offender or rename one) before reversing",
                m.title,
                m.namespace,
                m.id
            ),
            Err(e) => return Err(e.into()),
        }
        // #3526 — read-back: this arm's claim is that the snapshot's row is
        // LIVE again at its OWN id, so assert it against the substrate rather
        // than infer it from a write that returned without error.
        match store.get(ctx, &m.id).await {
            Ok(_) => Ok(()),
            Err(StoreError::NotFound { .. }) => Err(refuse_unapplied_rollback(
                &m.id,
                &m.namespace,
                UNVERIFIABLE_AFTER_WRITE,
            )),
            Err(e) => Err(e.into()),
        }
    }

    match entry {
        RollbackEntry::Consolidate {
            originals,
            result_id,
        } => {
            // G3 — reinsert the originals (atomic restore-or-refuse) BEFORE
            // deleting the summary, so a mid-reversal crash over-retains (both
            // live) rather than losing data.
            for m in originals {
                restore_snapshot(store, ctx, m).await?;
            }
            // Delete the consolidated summary; `NotFound` → already removed
            // (idempotent no-op), matching the rusqlite `existed` bool.
            let existed = match store.delete(ctx, result_id).await {
                Ok(()) => true,
                Err(StoreError::NotFound { .. }) => false,
                Err(e) => return Err(e.into()),
            };
            // #3526 — read-back: the other half of this arm's claim is that the
            // consolidated summary is GONE. `existed` distinguishes "deleted
            // now" from "already absent"; neither is allowed to report a
            // reversal whose summary is still live.
            match store.get(ctx, result_id).await {
                Err(StoreError::NotFound { .. }) => Ok(existed),
                Ok(live) => Err(refuse_unapplied_rollback(
                    result_id,
                    &live.namespace,
                    "the consolidated summary is still live after the delete",
                )),
                Err(e) => Err(e.into()),
            }
        }
        RollbackEntry::Forget { snapshot } => {
            restore_snapshot(store, ctx, snapshot).await?;
            Ok(true)
        }
        RollbackEntry::PriorityAdjust {
            memory_id,
            before,
            after: _,
        } => {
            // v1.0.0 #3526 — restore the prior priority through the EXPLICIT
            // update funnel, addressed BY ID, never the create funnel.
            //
            // Pre-fix this arm did `get → mem.priority = before → store.store`.
            // `store.store` is the CREATE funnel, and its
            // `ON CONFLICT(title, namespace) DO UPDATE` arm resolves
            // `priority = MAX(memories.priority, excluded.priority)`
            // (`GREATEST(...)` on postgres). The row always exists here, so the
            // merge always fired: a reversal that RAISES a priority worked, and
            // a reversal that must LOWER one — undoing an earlier raise, the
            // common case — was a silent no-op that still reported `applied`.
            // `MemoryStore::update` writes `priority = COALESCE($n, priority)`
            // (postgres) / `priority=?6` (sqlite): a REPLACE on both backends.
            //
            // The upsert's MAX-merge is load-bearing for the create funnel's
            // other callers and is deliberately UNCHANGED (#3526 scope); it is
            // the rollback that stopped using it.
            let patch = crate::store::UpdatePatch {
                priority: Some(*before),
                ..Default::default()
            };
            match store.update(ctx, memory_id, patch).await {
                Ok(()) => {}
                // The row is gone → nothing to reverse (idempotent no-op),
                // the same `false` the pre-fix arm returned.
                Err(StoreError::NotFound { .. }) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
            // #3526 — READ THE DURABLE ROW BACK. The receipt is a claim about
            // the substrate, so it is asserted against the substrate and not
            // against the fact that a write was issued without error.
            match store.get(ctx, memory_id).await {
                Ok(durable) if durable.priority == *before => Ok(true),
                Ok(durable) => Err(refuse_unapplied_rollback(
                    memory_id,
                    &durable.namespace,
                    &format!(
                        "priority is {} on the durable row, not the reversed-to {before}",
                        durable.priority
                    ),
                )),
                Err(StoreError::NotFound { .. }) => Err(refuse_unapplied_rollback(
                    memory_id,
                    "",
                    UNVERIFIABLE_AFTER_WRITE,
                )),
                Err(e) => Err(e.into()),
            }
        }
        // v0.9.0 G7 (#1824) — store-backed twin of the CONSERVE reversal.
        // Removes the canonical `contradicts` edge (soft-invalidate via the
        // SAL trait — the store-agnostic removal surface; NotFound /
        // unsupported → treated as already-absent, idempotent) and clears
        // the three marker keys on the loser (get → mutate → store,
        // preserving updated_at). Parity caveat (same class as G4 above):
        // the trait exposes no targeted metadata write, so the marker clear
        // rides `store.store`; a compensating revision leaf is deliberately
        // NOT appended by this code.
        RollbackEntry::ConserveContradiction {
            loser_id,
            winner_id: _,
            canonical_src,
            canonical_tgt,
        } => {
            match store
                .invalidate_link(
                    canonical_src,
                    canonical_tgt,
                    crate::models::MemoryLinkRelation::Contradicts.as_str(),
                    None,
                    // #3203 — a substrate rollback has no authenticated
                    // principal, so the audit leaf records the `system`
                    // sentinel. Honest, and never a borrowed identity.
                    None,
                )
                .await
            {
                Ok(_)
                | Err(StoreError::NotFound { .. })
                | Err(StoreError::UnsupportedCapability { .. }) => {}
                Err(e) => return Err(e.into()),
            }
            match store.get(ctx, loser_id).await {
                Ok(mut mem) => {
                    if let Some(map) = mem.metadata.as_object_mut() {
                        map.remove(field_names::CONTRADICTION_CONSERVED);
                        map.remove(field_names::CONTRADICTION_SOFT_LOSER);
                        map.remove(field_names::CONTRADICTION_WINNER_ID);
                    }
                    // #3526 — the marker clear deliberately stays on
                    // `store.store`: it is the only surface that preserves
                    // `updated_at` (the create funnel writes
                    // `updated_at = excluded.updated_at`, and `mem` carries the
                    // stored value), which this reversal documents as a
                    // guarantee; `MemoryStore::update` would stamp `now`. Every
                    // OTHER column `store.store` merges is a fixed point here
                    // because `mem` was just READ from this store
                    // (`MAX(x, x) = x`, `COALESCE(x, x) = x`), so the merge can
                    // only affect the metadata object — which is exactly what
                    // the read-back below checks.
                    store.store(ctx, &mem).await?;
                    match store.get(ctx, loser_id).await {
                        Ok(durable) => {
                            assert_contradiction_markers_cleared(&durable)?;
                            Ok(true)
                        }
                        Err(StoreError::NotFound { .. }) => Err(refuse_unapplied_rollback(
                            loser_id,
                            &mem.namespace,
                            UNVERIFIABLE_AFTER_WRITE,
                        )),
                        Err(e) => Err(e.into()),
                    }
                }
                Err(StoreError::NotFound { .. }) => Ok(false),
                Err(e) => Err(e.into()),
            }
        }
    }
}

/// Refuse to overwrite a memory that took the (title, namespace) slot
/// after the rollback target was forgotten/consolidated.
fn check_no_collision(
    conn: &Connection,
    title: &str,
    namespace: &str,
    expected_id: &str,
) -> Result<()> {
    let rows = db::list(
        conn,
        Some(namespace),
        None,
        50,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )?;
    for row in rows {
        if row.namespace == namespace && row.title == title && row.id != expected_id {
            anyhow::bail!(
                "rollback aborted: memory {} now occupies (title={:?}, namespace={:?}) — \
                 reverting would overwrite it. Resolve the conflict manually.",
                row.id,
                title,
                namespace
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod autonomy_tests;
