// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// ---------------------------------------------------------------------------
// Pillar-2.5 (#1738/#1746) — ConsolidationPass live-pass wiring tests.
// ---------------------------------------------------------------------------

use super::*;
use crate::autonomy::AutonomyLlm;
use crate::db;
use crate::models::{Memory, Tier};
use std::sync::Mutex;

/// Counts `summarize_memories` calls so a test can prove the dry-run
/// path never invokes the LLM (and the real path does).
struct CountingStubLlm {
    summarize_calls: Mutex<usize>,
}
impl AutonomyLlm for CountingStubLlm {
    fn auto_tag(&self, _t: &str, _c: &str) -> anyhow::Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _m: &[(String, String)]) -> anyhow::Result<String> {
        *self.summarize_calls.lock().unwrap() += 1;
        Ok("synth".to_string())
    }
}

fn dup(ns: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn seed(conn: &rusqlite::Connection) -> Vec<Memory> {
    // Distinct titles so the (title, namespace) upsert keeps both rows;
    // identical content so Jaccard clusters them.
    let c = "kubernetes rolling canary deploy strategy notes";
    let m1 = dup("ns", "t1", c);
    let m2 = dup("ns", "t2", c);
    crate::db::insert(conn, &m1).unwrap();
    crate::db::insert(conn, &m2).unwrap();
    // #1774 — both sides need a stored embedding to clear the cosine gate;
    // attach aligned vectors (cosine = 1.0) so the dup pair clusters (the
    // un-embedded path no longer merges).
    crate::db::set_embedding(
        conn,
        &m1.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    crate::db::set_embedding(
        conn,
        &m2.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    vec![m1, m2]
}

#[test]
fn consolidation_pass_real_consolidates_and_folds_when_enabled() {
    // #1746 cutover: with compaction.enabled and a normal (non-dry-run)
    // cycle, the SAL pass is the LIVE consolidator — it summarises, writes
    // the [consolidated] row, hard-deletes the sources, and FOLDS its counts
    // into report.autonomy so the self-report is accurate.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let candidates = seed(&conn);
    let cfg = CuratorConfig {
        compaction: super::CompactionConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default() // dry_run = false → real consolidation
    };
    let llm = CountingStubLlm {
        summarize_calls: Mutex::new(0),
    };
    let mut report = CuratorReport::new(false);
    super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &llm, &mut report);

    assert!(
        report.compaction_pass_clusters_eligible >= 1,
        "the dup cluster should be eligible"
    );
    // Counts folded into report.autonomy (self-report parity).
    assert_eq!(
        report.autonomy.memories_consolidated, 2,
        "both sources folded into report.autonomy"
    );
    assert!(report.autonomy.clusters_formed >= 1);
    assert_eq!(
        report.autonomy.rollback_entries_written, 1,
        "one operator-reversible rollback entry persisted (#1745)"
    );
    assert!(
        *llm.summarize_calls.lock().unwrap() >= 1,
        "real mode summarises via the LLM"
    );
    let rows = db::list(
        &conn,
        Some("ns"),
        None,
        16,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(
        rows.iter().any(|m| m.title.starts_with("[consolidated]")),
        "the live pass writes a consolidated row"
    );
    // Source label byte-continuity with the autonomy path (#1746).
    let consolidated = rows
        .iter()
        .find(|m| m.title.starts_with("[consolidated]"))
        .unwrap();
    assert_eq!(consolidated.source, crate::autonomy::CURATOR_SOURCE_LABEL);
}

#[test]
fn consolidation_pass_dry_run_does_not_write_when_enabled() {
    // compaction.enabled but a --dry-run cycle: simulate-only, no LLM, no
    // write — the pass respects cfg.dry_run.
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let candidates = seed(&conn);
    let cfg = CuratorConfig {
        compaction: super::CompactionConfig {
            enabled: true,
            ..Default::default()
        },
        dry_run: true,
        ..Default::default()
    };
    let llm = CountingStubLlm {
        summarize_calls: Mutex::new(0),
    };
    let mut report = CuratorReport::new(true);
    super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &llm, &mut report);

    assert!(
        report.compaction_pass_clusters_eligible >= 1,
        "eligible counted"
    );
    assert_eq!(
        report.autonomy.memories_consolidated, 0,
        "dry-run writes nothing"
    );
    assert_eq!(
        *llm.summarize_calls.lock().unwrap(),
        0,
        "dry-run skips the LLM"
    );
    let rows = db::list(
        &conn,
        Some("ns"),
        None,
        16,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(rows.len(), 2, "both source rows remain live");
}

#[test]
fn consolidation_pass_noop_when_compaction_disabled() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let candidates = seed(&conn);
    // Default config → compaction.enabled = false.
    let cfg = CuratorConfig::default();
    let llm = CountingStubLlm {
        summarize_calls: Mutex::new(0),
    };
    let mut report = CuratorReport::new(false);
    super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &llm, &mut report);

    assert_eq!(
        report.compaction_pass_clusters_eligible, 0,
        "disabled compaction must not run the pass"
    );
    assert_eq!(report.autonomy.memories_consolidated, 0);
    assert!(
        report.errors.is_empty(),
        "no errors expected: {:?}",
        report.errors
    );
}

/// REGRESSION (ox-alpha #8) — `run_once` is a `pub fn` whose SAL
/// consolidation pass drives its own runtime via `block_on`. Reached
/// from a thread that already has an ambient tokio runtime that call
/// PANICS ("Cannot start a runtime from within a runtime"), and the
/// only thing standing between a caller and that panic used to be a
/// doc comment. The in-runtime case is now detected and DEGRADED to a
/// reported skip: the caller gets its report back instead of an
/// unwind, and the corpus is untouched either way.
#[tokio::test]
async fn consolidation_pass_degrades_instead_of_panicking_inside_a_runtime() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let candidates = seed(&conn);
    let cfg = CuratorConfig {
        compaction: CompactionConfig {
            enabled: true,
            ..CompactionConfig::default()
        },
        ..CuratorConfig::default()
    };
    let llm = CountingStubLlm {
        summarize_calls: Mutex::new(0),
    };
    let mut report = CuratorReport::new(false);

    // Pre-fix: this line panicked and took the test thread with it.
    super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &llm, &mut report);

    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("inside an async runtime")),
        "the in-runtime skip must be surfaced to the operator, got {:?}",
        report.errors
    );
    assert_eq!(
        *llm.summarize_calls.lock().unwrap(),
        0,
        "a skipped pass must invoke no LLM"
    );
    assert_eq!(report.autonomy.memories_consolidated, 0);
    for m in &candidates {
        assert!(
            db::get(&conn, &m.id).unwrap().is_some(),
            "a skipped pass must leave every source row intact"
        );
    }
}

/// #3244 — `Handle::try_current()` is true on a `spawn_blocking` thread
/// (tokio 1.52 blocking pool `rt.enter()`) even though that thread is
/// not driving the runtime. Both production entrypoints already wrap
/// `run_once` in `spawn_blocking` on a **multi-thread** runtime; this
/// positive control asserts the SAL pass RAN rather than skipped.
#[tokio::test(flavor = "multi_thread")]
async fn consolidation_pass_runs_under_spawn_blocking() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let candidates = seed(&conn);
    let cfg = CuratorConfig {
        compaction: CompactionConfig {
            enabled: true,
            ..CompactionConfig::default()
        },
        ..CuratorConfig::default()
    };
    let llm = CountingStubLlm {
        summarize_calls: Mutex::new(0),
    };

    let (report, llm) = tokio::task::spawn_blocking(move || {
        let mut report = CuratorReport::new(false);
        super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &llm, &mut report);
        (report, llm)
    })
    .await
    .expect("spawn_blocking join");

    assert!(
        report
            .errors
            .iter()
            .all(|e| !e.contains("inside an async runtime")),
        "must not skip under spawn_blocking, got {:?}",
        report.errors
    );
    assert!(
        report.compaction_pass_clusters_eligible >= 1,
        "the dup cluster should be eligible, report: {report:?}"
    );
    assert_eq!(
        report.autonomy.memories_consolidated, 2,
        "both sources folded into report.autonomy"
    );
    assert!(
        *llm.summarize_calls.lock().unwrap() >= 1,
        "the pass must invoke the LLM, not skip"
    );
}

#[test]
fn tokio_current_thread_handle_absent_without_a_runtime() {
    assert!(
        !super::passes::tokio_current_thread_handle_present(),
        "a plain #[test] thread has no tokio Handle"
    );
}

/// #3283 REGRESSION — a panic inside the SAL `ConsolidationPass` must be
/// CONTAINED at the `run_consolidation_pass` boundary, not unwind out and
/// (via the daemon drivers' `spawn_blocking` → `JoinError` → hard error)
/// kill the curator daemon. Pre-fix `run_consolidation_pass` had no
/// `catch_unwind`, so a panicking clusterer/summariser took the caller's
/// thread with it. Now the call returns normally, the panic is reported
/// under [`CONSOLIDATION_PASS_PANIC_CONTAINED`], the corpus is untouched
/// (summarise panics BEFORE any destructive persist), and a subsequent
/// pass still consolidates — the stand-in for `run_daemon` proceeding to
/// its next cycle rather than dying on the bad one.
#[test]
fn consolidation_pass_contains_panic_and_survives_3283() {
    struct PanicSummarizeLlm;
    impl AutonomyLlm for PanicSummarizeLlm {
        fn auto_tag(&self, _t: &str, _c: &str) -> anyhow::Result<Vec<String>> {
            Ok(vec![])
        }
        fn detect_contradiction(&self, _a: &str, _b: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn summarize_memories(&self, _m: &[(String, String)]) -> anyhow::Result<String> {
            panic!("injected clustering/summarise panic (#3283 regression)")
        }
    }

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let candidates = seed(&conn);
    let cfg = CuratorConfig {
        compaction: CompactionConfig {
            enabled: true,
            ..CompactionConfig::default()
        },
        ..CuratorConfig::default()
    };

    // The pass panics in `summarize_memories`. Pre-fix this unwound and
    // took the test thread down; reaching the asserts below AT ALL proves
    // the panic was contained (the process survived).
    let panic_llm = PanicSummarizeLlm;
    let mut report = CuratorReport::new(false);
    super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &panic_llm, &mut report);

    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(CONSOLIDATION_PASS_PANIC_CONTAINED)),
        "the contained panic must be surfaced to the operator, got {:?}",
        report.errors
    );
    // Data integrity: summarise panics BEFORE persist, so both sources
    // survive untouched — a contained panic never corrupts the corpus.
    assert_eq!(report.autonomy.memories_consolidated, 0);
    for m in &candidates {
        assert!(
            db::get(&conn, &m.id).unwrap().is_some(),
            "a contained-panic cycle must leave every source row intact"
        );
    }

    // Daemon survival: a SUBSEQUENT healthy pass still runs to completion
    // on the same process + db.
    let good_llm = CountingStubLlm {
        summarize_calls: Mutex::new(0),
    };
    let mut report2 = CuratorReport::new(false);
    super::passes::run_consolidation_pass(&conn, &candidates, &cfg, &good_llm, &mut report2);
    assert_eq!(
        report2.autonomy.memories_consolidated, 2,
        "the daemon survives: the next pass consolidates normally"
    );
    assert!(
        *good_llm.summarize_calls.lock().unwrap() >= 1,
        "the recovery pass invoked the LLM"
    );
}

#[tokio::test]
async fn tokio_current_thread_handle_present_on_an_async_worker() {
    assert!(
        super::passes::tokio_current_thread_handle_present(),
        "#[tokio::test] default flavor is current-thread"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tokio_current_thread_handle_absent_under_spawn_blocking() {
    let current_thread =
        tokio::task::spawn_blocking(super::passes::tokio_current_thread_handle_present)
            .await
            .expect("spawn_blocking join");
    assert!(
        !current_thread,
        "spawn_blocking on a multi-thread runtime inherits a MultiThread Handle"
    );
}
