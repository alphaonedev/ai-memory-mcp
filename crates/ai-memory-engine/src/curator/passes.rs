// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Private pass drivers extracted from `src/curator/mod.rs`.
//!
//! Pure structural split — behavior, visibility, and error contracts unchanged.

use anyhow::Result;
use rusqlite::Connection;

use crate::llm::OllamaClient;
use crate::models::Memory;

use super::candidates;
use super::{CuratorConfig, CuratorReport};

/// v0.8.0 Pillar-2.5 (#1709) — size-GC pass driver.
///
/// Gated on `cfg.compaction.max_corpus_bytes.is_some()` (a positive cap)
/// AND `!cfg.dry_run` (dry-run must never mutate). For each distinct
/// namespace in the cycle's candidate batch — filtered by the same
/// include / exclude / `_`-prefix rules the rest of the curator honours
/// — calls [`crate::storage::size_gc`] with `archive = true` so victims
/// are restorable. Accumulates the evicted count into
/// `report.memories_evicted_size_gc`. Best-effort: a per-namespace
/// size_gc error is pushed to `report.errors` and the next namespace
/// continues, matching the auto_tag / contradiction / persona passes.
///
/// LLM-free + deterministic (pure SQL ranking inside `size_gc`), so this
/// runs on every cycle with a cap set, including LLM-less deployments.
pub(super) fn run_size_gc_pass(
    conn: &Connection,
    candidates: &[Memory],
    cfg: &CuratorConfig,
    report: &mut CuratorReport,
) {
    // #1750 (Pillar-2.5) — DEFENSIVE GATE: size-GC byte-cap eviction is a
    // hard-DELETE pass (archive-before-delete, restorable) DISTINCT from
    // consolidation. It must never arm decoupled from the operator's
    // compaction opt-in: the #1749 5-agent vote (memory `1817bc8f`) flagged the
    // `max_corpus_bytes.is_some()`-only gate as a hazard — an operator setting
    // only a byte cap would silently activate a second deletion pass. We
    // additionally require `compaction.enabled`. `max_corpus_bytes` stays OUT of
    // operator config this slice (always compiled-default `None` → still inert
    // in production); this gate is future-proofing. FORWARD-CONSTRAINT (#1750
    // vote `a9b2fe09`): if `max_corpus_bytes` is ever exposed, it must get its
    // own dedicated `[curator.size_gc].enabled` switch — NOT ride under
    // `[curator.compaction]` — and this gate switches to that flag.
    if !cfg.compaction.enabled {
        return;
    }
    let Some(cap) = cfg.compaction.max_corpus_bytes else {
        return;
    };
    if cap <= 0 || cfg.dry_run {
        return;
    }

    // Distinct namespaces in the candidate set, honouring the curator's
    // namespace scoping (skip `_`-prefixed + respect include / exclude).
    use std::collections::BTreeSet;
    let mut namespaces: BTreeSet<&str> = BTreeSet::new();
    for mem in candidates {
        let ns = mem.namespace.as_str();
        if !candidates::namespace_in_scope(ns, cfg) {
            continue;
        }
        namespaces.insert(ns);
    }

    for ns in namespaces {
        match crate::storage::size_gc(conn, ns, cap, true) {
            Ok(evicted) => report.memories_evicted_size_gc += evicted,
            Err(e) => report
                .errors
                .push(format!("size_gc failed for namespace {ns}: {e}")),
        }
    }
}

/// v0.8.0 Pillar-2.5 (#1746 cutover) — SAL `ConsolidationPass` live driver.
///
/// Gated on `cfg.compaction.enabled` (default `false` → no-op, production
/// byte-unchanged: autonomy Pass-1 did the consolidation). When enabled, the
/// caller has ALSO suppressed autonomy Pass-1 (single-source predicate in
/// `run_once`), so this pass is the LIVE consolidator: it opens a second
/// `SqliteStore` handle at the curator connection's backing file and runs
/// [`crate::curator::compaction::ConsolidationPass::run`] with `dry_run = cfg.dry_run` — real writes on a
/// normal cycle, simulate-only on a `--dry-run` cycle. Its counts FOLD into
/// `report.autonomy.{clusters_formed, memories_consolidated,
/// rollback_entries_written}` (the self-report is keyed on those fields, so it
/// stays accurate regardless of which consolidator ran); `eligible_clusters`
/// and the Stage-6 (#664) `rolled_back` count surface on the SAL-specific
/// `report.compaction_pass_*` fields. Operator-reversible rollback rows are
/// written by the pass itself at autonomy parity (#1745).
///
/// `clusters_formed` is folded from the pass's `eligible_clusters` (not its raw
/// `clusters_formed`) for parity: autonomy's `clusters_formed` is already
/// post-reserved-namespace-filter, which is what `eligible_clusters` measures.
///
/// Sync↔async bridge: the curator daemon and CLI `--once` both run
/// `run_once` on a `spawn_blocking` thread. That thread HAS a tokio
/// [`Handle`](tokio::runtime::Handle) (1.52 blocking pool `rt.enter()`)
/// but is NOT driving the runtime (`enter_runtime`), so a nested
/// current-thread `block_on` is legal — see [`tokio_current_thread_handle_present`]
/// and #3244. A current-thread worker still degrades to a reported skip
/// (ERRORS-08) instead of panicking. Best-effort: store/runtime/sweep
/// errors land in `report.errors`, never aborting the cycle. In-memory
/// (`:memory:`) connections have no path to re-open and are skipped.
/// Decision provenance: 5-agent vote `4d3ea1c5` (#1746); skip-probe
/// correction #3244.
#[cfg(all(test, feature = "sal"))]
pub(super) fn run_consolidation_pass(
    conn: &Connection,
    candidates: &[Memory],
    cfg: &CuratorConfig,
    llm: &dyn crate::autonomy::AutonomyLlm,
    report: &mut CuratorReport,
) {
    run_consolidation_pass_with_gate(
        conn,
        candidates,
        cfg,
        llm,
        report,
        Some(std::sync::Arc::new(
            |_: &[String], _: &serde_json::Value| Ok(()),
        )),
    );
}

#[cfg(feature = "sal")]
pub(super) fn run_consolidation_pass_with_gate(
    conn: &Connection,
    candidates: &[Memory],
    cfg: &CuratorConfig,
    llm: &dyn crate::autonomy::AutonomyLlm,
    report: &mut CuratorReport,
    pre_compaction_gate: Option<std::sync::Arc<dyn crate::curator::compaction::PreCompactionGate>>,
) {
    if !cfg.compaction.enabled {
        return;
    }
    // ERRORS-08 / CONCURRENCY-22 / #3244 — nested `Runtime::block_on`
    // panics on a *current-thread* worker (`#[tokio::test]` default).
    // `Handle::try_current()` is the wrong probe: a `spawn_blocking`
    // thread also has a Handle (tokio 1.52 `rt.enter()`) and that is
    // the production shape (daemon + CLI `--once`), so the #3116 guard
    // skipped every `compaction.enabled` cycle. Skip only the
    // current-thread Handle (where `block_in_place` itself panics);
    // multi-thread (production) drives via `block_in_place` so a
    // worker is parked rather than nested-block_on'd, and a
    // `spawn_blocking` thread is a no-op then legal `block_on`.
    if tokio_current_thread_handle_present() {
        report
            .errors
            .push(CONSOLIDATION_PASS_SKIPPED_NESTED_RUNTIME.to_string());
        return;
    }
    let Some(path) = conn.path().map(std::path::PathBuf::from) else {
        return; // in-memory DB — no backing file to open a 2nd SAL handle.
    };
    let store = match crate::store::sqlite::SqliteStore::open(&path) {
        Ok(s) => s,
        Err(e) => {
            report
                .errors
                .push(format!("consolidation pass: store open failed: {e}"));
            return;
        }
    };
    let pass = crate::curator::compaction::ConsolidationPass::new(
        &store,
        llm,
        /* dry_run = */ cfg.dry_run,
    )
    // #1750 — thread the operator-resolved cosine gate into the clusterer.
    .with_cosine_threshold(cfg.compaction.cosine_threshold);
    let pass = if let Some(gate) = pre_compaction_gate {
        pass.with_pre_compaction_gate(gate)
    } else {
        pass
    };

    let drive_pass = || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("consolidation pass: runtime build failed: {e}"))?;
        rt.block_on(pass.run(candidates))
            .map_err(|e| format!("consolidation pass: {e}"))
    };
    // Current-thread Handle already skipped. Remaining cases (multi-thread
    // worker, spawn_blocking, no runtime): `block_in_place` is a no-op
    // when not entered and parks a multi-thread worker so nested block_on
    // is legal. CONCURRENCY-22.
    //
    // #3283 — PANIC CONTAINMENT (North Star: degrade, never die). The pass
    // drives an LLM clusterer plus a nested current-thread runtime; a panic in
    // either (or any callee) would otherwise unwind out of `run_once`, out of
    // `run_daemon`'s cycle loop, and out of the `spawn_blocking` closure both
    // daemon drivers await (`daemon_runtime::run_curator_daemon_with_shutdown`
    // / `_with_primitives`) — where the resulting `JoinError` is converted into
    // a hard error that TERMINATES the curator daemon. `catch_unwind` contains
    // the pass so one bad cycle degrades to a logged, reported failure, not a
    // dead daemon (`panic = "unwind"` is deliberately retained in Cargo.toml
    // precisely so this boundary works; `catch_unwind` is inert under
    // `panic = "abort"`). `AssertUnwindSafe` is sound here: on a caught panic we
    // observe NONE of the state reachable through the closure — we only record
    // an error string and return; `report` is mutated only AFTER the boundary,
    // never inside it. The `catch_unwind` `Result` is handled explicitly,
    // never dropped (ERRORS-19). Dropping the pass's inner current-thread
    // runtime while unwinding is safe on every remaining case (no-runtime test
    // thread, spawn_blocking pool thread — both permit blocking); the
    // would-double-panic current-thread-worker case is already skipped above.
    let driven = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tokio::task::block_in_place(drive_pass)
    }));
    let outcome = match driven {
        Ok(result) => result,
        Err(panic) => {
            let detail = panic_payload_message(panic.as_ref());
            tracing::error!(
                slug = super::CONSOLIDATION_PASS_PANIC_CONTAINED,
                detail = %detail,
                "consolidation pass PANIC contained — cycle degraded, curator daemon preserved (#3283)"
            );
            report.errors.push(format!(
                "{}: {detail}",
                super::CONSOLIDATION_PASS_PANIC_CONTAINED
            ));
            return;
        }
    };
    match outcome {
        Ok(out) => {
            // Fold the SAL consolidator's outcome into the autonomy report so
            // the self-report (keyed on AutonomyPassReport fields) is accurate
            // even though autonomy Pass-1 was suppressed this cycle.
            report.autonomy.clusters_formed += out.eligible_clusters;
            report.autonomy.memories_consolidated += out.memories_consolidated;
            report.autonomy.rollback_entries_written += out.rollback_entries_written;
            // SAL-specific counters (no AutonomyPassReport home).
            report.compaction_pass_clusters_eligible += out.eligible_clusters;
            report.compaction_pass_rolled_back += out.rolled_back;
            report.errors.extend(out.errors);
        }
        Err(e) => report.errors.push(e),
    }
}

/// Operator-visible skip when `run_once` is on a thread that is *driving*
/// a tokio runtime (`enter_runtime`). `spawn_blocking` is NOT this case
/// (#3244). Kept as one named const so the production skip and the
/// `#[tokio::test]` assertion share a single spelling.
#[cfg(feature = "sal")]
const CONSOLIDATION_PASS_SKIPPED_NESTED_RUNTIME: &str = "consolidation pass: skipped — curator::run_once was called from inside an async \
     runtime; wrap the call in tokio::task::spawn_blocking so the pass can drive its \
     own runtime";

/// True iff this thread currently holds a **current-thread** tokio Handle.
///
/// Tokio 1.52 `spawn_blocking` threads inherit the outer runtime's Handle
/// via `rt.enter()` (so [`tokio::runtime::Handle::try_current`] is `Ok`) but are not
/// driving (`enter_runtime`). Nested `Runtime::block_on` is legal there
/// on a **multi-thread** runtime — the production daemon / CLI `--once`
/// shape (#3244). A current-thread Handle is the `#[tokio::test]` default
/// worker, where both nested `block_on` and `block_in_place` panic.
/// Probing `enter_runtime` by building a nested runtime and
/// `catch_unwind` is not viable: dropping that runtime on a worker
/// panics a second time ("Cannot drop a runtime in a context where
/// blocking is not allowed"). Fail closed (ERRORS-08): any non-multi-thread
/// Handle is treated as would-panic.
#[cfg(feature = "sal")]
#[must_use]
pub(super) fn tokio_current_thread_handle_present() -> bool {
    match tokio::runtime::Handle::try_current() {
        Err(_) => false,
        Ok(handle) => !matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ),
    }
}

/// Extract a human-readable message from a `catch_unwind` panic payload.
///
/// Rust panic payloads are `&str` (from `panic!("literal")`) or `String` (from
/// `panic!("{}", x)`); anything else is opaque and reported as such. Kept as a
/// named helper so the `#3283` containment site stays readable and the
/// downcast logic is unit-reachable.
#[cfg(feature = "sal")]
#[must_use]
fn panic_payload_message(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<&'static str>()
        .map(|s| (*s).to_string())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

/// Non-`sal` builds carry no SAL `ConsolidationPass`; the consolidation pass is
/// a compile-time no-op so `run_once` stays uniform across feature sets.
#[cfg(not(feature = "sal"))]
pub(super) fn run_consolidation_pass(
    _conn: &Connection,
    _candidates: &[Memory],
    _cfg: &CuratorConfig,
    _llm: &dyn crate::autonomy::AutonomyLlm,
    _report: &mut CuratorReport,
) {
}

/// Issue #816 — auto-persona sweep helper.
///
/// Called from [`super::run_once`] after the auto_tag / contradiction / autonomy
/// passes complete. Scans the cycle's candidate batch for reflections
/// whose `mentioned_entity_id` was populated (by the auto_tag pass earlier
/// in the same cycle, or by a prior cycle), groups by
/// `(entity_id, namespace)`, and for each group that lacks a current
/// persona row calls [`crate::persona::PersonaGenerator::generate`] with
/// `active_keypair` as the signer. The resulting persona row lands with
/// `attest_level='self_signed'` and a 64-byte Ed25519 signature on every
/// `derived_from` link.
///
/// **Namespace scope (v1.0.0)**: every candidate `(entity_id, namespace)`
/// pair is filtered through [`super::candidates::namespace_in_scope`] — the same predicate
/// `needs_curation` and the size-GC pass use — so the operator's
/// `include_namespaces` / `exclude_namespaces` configuration governs this
/// sweep exactly as it governs the rest of the cycle. Pre-fix the scan
/// filtered on the reserved `_`-prefix ONLY, so a namespace the operator
/// had excluded still grew signed persona rows. The predicate is applied
/// twice on purpose: once pushed into the scan SQL (so out-of-scope rows
/// cannot consume the `LIMIT` window and starve in-scope entities) and
/// once per row in the loop (fail-closed backstop).
///
/// **Gating**: skips the entire sweep when `active_keypair` is `None`.
/// The pre-#816 contract on the curator path was "no auto-generated
/// persona at all" rather than "unsigned auto-generated persona", so
/// we hold that line — unsigned persona rows from the curator would
/// muddy the attestation audit trail.
///
/// **Best-effort**: errors per-entity are appended to `report.errors`
/// and the next entity continues. A storage error opening reflections
/// in one namespace cannot crash the cycle.
///
/// **Budget**: each persona generation counts as one operation against
/// `cfg.max_ops_per_cycle`. The sweep stops mid-loop when the budget
/// is exhausted; remaining entities surface in the next cycle.
pub(super) fn persona_sweep(
    conn: &Connection,
    _llm_client: &OllamaClient,
    _candidates: &[Memory],
    cfg: &CuratorConfig,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    report: &mut CuratorReport,
) {
    let Some(keypair) = active_keypair else {
        return;
    };

    // De-duplicate to one `(entity_id, namespace)` pair per cycle.
    //
    // We query `memories` directly for the `mentioned_entity_id`
    // column (populated by `storage::extract_mentioned_entity_id` on
    // insert + the auto_tag pass earlier in this cycle) rather than
    // iterating the `candidates: &[Memory]` batch — the in-memory
    // `Memory` struct does NOT expose that column today, so a SQL
    // query is the only way to see it from this layer.
    //
    // Bounded by the curator's per-cycle op cap (`max_ops_per_cycle`,
    // 2x for headroom): each candidate row may or may not need a
    // persona, so we read a generous superset and let the persona
    // existence check inside the loop short-circuit.
    use std::collections::BTreeSet;
    let limit = (cfg.max_ops_per_cycle.saturating_mul(2)).max(64);
    // PERF-07 — `limit` is a `usize` derived from operator config; a lossy
    // `as i64` would WRAP NEGATIVE on a pathological `max_ops_per_cycle`
    // and turn the LIMIT clause into "no rows" (or worse). Clamp instead.
    let limit_sql = i64::try_from(limit).unwrap_or(i64::MAX);

    // v1.0.0 — the operator's include / exclude namespace configuration is
    // pushed into the SCAN, not just applied after it. Filtering only in
    // the loop would still let out-of-scope rows consume the `LIMIT`
    // window and starve in-scope entities in a busy corpus, so the
    // predicate goes into SQL; the loop below re-checks via
    // `namespace_in_scope` as a fail-closed backstop should this SQL and
    // the predicate ever drift.
    let mut sql = String::from(
        "SELECT mentioned_entity_id, namespace \
         FROM memories \
         WHERE memory_kind = 'reflection' \
           AND mentioned_entity_id IS NOT NULL \
           AND namespace NOT LIKE '\\_%' ESCAPE '\\'",
    );
    let mut binds: Vec<rusqlite::types::Value> =
        Vec::with_capacity(cfg.include_namespaces.len() + cfg.exclude_namespaces.len() + 1);
    for (clause, list) in [
        (" AND namespace IN (", &cfg.include_namespaces),
        (" AND namespace NOT IN (", &cfg.exclude_namespaces),
    ] {
        if list.is_empty() {
            continue;
        }
        sql.push_str(clause);
        for (i, ns) in list.iter().enumerate() {
            if i > 0 {
                sql.push(',');
            }
            sql.push('?');
            binds.push(rusqlite::types::Value::Text(ns.clone()));
        }
        sql.push(')');
    }
    sql.push_str(" ORDER BY created_at DESC LIMIT ?");
    binds.push(rusqlite::types::Value::Integer(limit_sql));

    let mut entity_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let scan_result = (|| -> Result<()> {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(binds.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (eid, ns) = row?;
            entity_pairs.insert((eid, ns));
        }
        Ok(())
    })();
    if let Err(e) = scan_result {
        report.errors.push(format!(
            "persona_sweep: scan for mentioned_entity_id failed: {e}"
        ));
        return;
    }

    if entity_pairs.is_empty() {
        return;
    }

    // Use the OllamaClient as the LLM trait object — PersonaGenerator
    // takes `&dyn AutonomyLlm` and OllamaClient impls it.
    use crate::persona::{PersonaConfig, PersonaGenerator, get_latest_persona};
    let config = PersonaConfig::default();
    let generator = PersonaGenerator::new(conn, _llm_client, Some(keypair), config);

    for (entity_id, namespace) in entity_pairs {
        // Fail-closed backstop for the SQL scope predicate above: a persona
        // row is a SIGNED artifact, so it must never land in a namespace
        // the operator put out of scope, even if the scan drifts.
        if !candidates::namespace_in_scope(&namespace, cfg) {
            continue;
        }
        if report.operations_attempted >= cfg.max_ops_per_cycle {
            report.operations_skipped_cap += 1;
            continue;
        }

        // Skip if a persona already exists for this entity in this
        // namespace. A future enhancement (per the namespace policy
        // `auto_persona_trigger_every_n_memories` field that already
        // exists in GovernancePolicy) would re-generate on cadence;
        // this first cut only fills the "no persona yet" gap so the
        // operator-visible behaviour is "every entity that gets
        // reflected on grows a persona row, signed".
        match get_latest_persona(conn, &entity_id, &namespace) {
            Ok(Some(_)) => continue,
            Ok(None) => {}
            Err(e) => {
                report.errors.push(format!(
                    "persona_sweep: get_latest_persona failed for ({entity_id}, {namespace}): {e}"
                ));
                continue;
            }
        }

        report.operations_attempted += 1;

        if cfg.dry_run {
            // Honour the dry-run contract: count the would-be generation
            // in `personas_generated` so an operator running
            // `ai-memory curator --dry-run` sees the sweep's intended
            // work without committing it.
            report.personas_generated += 1;
            continue;
        }

        match generator.generate(&entity_id, &namespace) {
            Ok(_persona) => {
                report.personas_generated += 1;
            }
            Err(e) => {
                report.errors.push(format!(
                    "persona_sweep: generate failed for ({entity_id}, {namespace}): {e}"
                ));
            }
        }
    }
}
