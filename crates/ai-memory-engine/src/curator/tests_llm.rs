// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! LLM-backed `run_once`, size-GC, and smart-tier curator unit tests.
//!
//! Pure structural split from `src/curator/mod.rs`.

use crate::db;
use crate::models::{Memory, Tier};

use super::test_support::{
    FakeOllama, FakeOllamaCfg, StdOrdering, make_eligible_memory, make_sized_curator_memory,
    ollama_for, run_under_hung_test_guard,
};
use super::{CompactionConfig, CuratorConfig, run_once};

/// `run_once` with a working LLM: tags eligible memories, persists
/// `auto_tags` metadata, and reports a non-zero `auto_tagged` count.
/// Exercises the `Ok(tags) if !tags.is_empty()` happy-path branch.
#[test]
fn run_once_with_llm_tags_eligible_memories() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let mem = make_eligible_memory("autotag-ns", "anchor");
    db::insert(&conn, &mem).unwrap();

    let cfg = CuratorConfig {
        // Trim the autonomy pass — it would call summarize_memories
        // for clusters and we want a clean assertion on auto_tag only.
        include_namespaces: vec!["autotag-ns".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();

    assert!(report.memories_eligible >= 1);
    assert!(report.auto_tagged >= 1, "report: {report:?}");
    let updated = db::get(&conn, &mem.id).unwrap().unwrap();
    let tags = updated
        .metadata
        .get("auto_tags")
        .and_then(|v| v.as_array())
        .expect("auto_tags persisted");
    assert!(!tags.is_empty());
}

/// `run_once` with `dry_run=true` and an LLM: the report still
/// reflects work-that-would-happen but no metadata is written and
/// no `_curator/reports` self-report row appears.
#[test]
fn run_once_with_llm_dry_run_skips_writes() {
    // #3140 — this test hung for 72 min on a macOS CI runner (the sync↔async
    // LLM bridge parked with no wall-clock bound). Body runs under a guard.
    run_under_hung_test_guard("run_once_with_llm_dry_run_skips_writes", || {
        let server = FakeOllama::start(FakeOllamaCfg::default());
        let llm = ollama_for(&server);

        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        let conn = db::open(tmp.path()).unwrap();
        let mem = make_eligible_memory("dry-llm-ns", "anchor");
        db::insert(&conn, &mem).unwrap();

        let cfg = CuratorConfig {
            dry_run: true,
            include_namespaces: vec!["dry-llm-ns".to_string()],
            ..CuratorConfig::default()
        };
        let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
        assert!(report.dry_run);

        // No DB writes: original metadata unchanged, no self-report.
        let after = db::get(&conn, &mem.id).unwrap().unwrap();
        assert!(after.metadata.get("auto_tags").is_none());
        let reports = db::list(
            &conn,
            Some("_curator/reports"),
            None,
            10,
            0,
            None,
            None,
            None,
            None,
            None,
            None, // #1834 valid_at (no as-of)
        )
        .unwrap();
        assert!(reports.is_empty(), "dry-run must not persist self-report");
    });
}

/// `max_ops_per_cycle` caps how many memories the LLM loop touches.
/// Set the cap to 1, seed three eligible rows, and assert
/// `operations_attempted == 1` plus `operations_skipped_cap > 0`.
#[test]
fn run_once_max_ops_cap_respected() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    for i in 0..3 {
        let m = make_eligible_memory("capns", &format!("anchor-{i}"));
        db::insert(&conn, &m).unwrap();
    }
    let cfg = CuratorConfig {
        max_ops_per_cycle: 1,
        include_namespaces: vec!["capns".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert_eq!(report.operations_attempted, 1);
    assert!(report.operations_skipped_cap >= 2, "report: {report:?}");
}

/// `include_namespaces` filters the eligible set to the listed
/// namespaces only. Memories outside the list are scanned but not
/// curated.
#[test]
fn run_once_include_namespaces_filter() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let inside = make_eligible_memory("included", "in");
    let outside = make_eligible_memory("not-included", "out");
    db::insert(&conn, &inside).unwrap();
    db::insert(&conn, &outside).unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["included".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    // Both memories are scanned but only the included one is eligible.
    assert!(report.memories_scanned >= 2);
    assert_eq!(report.memories_eligible, 1);
    // The non-included memory still has no auto_tags.
    let after_outside = db::get(&conn, &outside.id).unwrap().unwrap();
    assert!(after_outside.metadata.get("auto_tags").is_none());
}

/// `exclude_namespaces` removes namespaces from the eligible set.
#[test]
fn run_once_exclude_namespaces_filter() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let kept = make_eligible_memory("kept", "k");
    let dropped = make_eligible_memory("dropped", "d");
    db::insert(&conn, &kept).unwrap();
    db::insert(&conn, &dropped).unwrap();

    let cfg = CuratorConfig {
        exclude_namespaces: vec!["dropped".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert!(report.memories_scanned >= 2);
    // Only the non-dropped namespace is eligible.
    assert_eq!(report.memories_eligible, 1);
    let after_dropped = db::get(&conn, &dropped.id).unwrap().unwrap();
    assert!(after_dropped.metadata.get("auto_tags").is_none());
}

/// `run_once` on a database with zero eligible candidates returns a
/// well-formed report with all counters at 0 and no errors that
/// originate from the loop body itself.
#[test]
fn run_once_handles_zero_candidates() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let cfg = CuratorConfig::default();

    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert_eq!(report.memories_scanned, 0);
    assert_eq!(report.memories_eligible, 0);
    assert_eq!(report.operations_attempted, 0);
    assert_eq!(report.auto_tagged, 0);
    assert_eq!(report.contradictions_found, 0);
}

/// When the LLM affirms `yes` to the contradiction prompt and the
/// memory has a sibling, `run_once` records the contradiction in
/// the memory's metadata and bumps `contradictions_found`.
#[test]
fn run_once_records_contradictions_when_llm_affirms() {
    let cfg_server = FakeOllamaCfg {
        contradiction_answer: "yes".to_string(),
        ..FakeOllamaCfg::default()
    };
    let server = FakeOllama::start(cfg_server);
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let m1 = make_eligible_memory("dual", "first");
    let m2 = make_eligible_memory("dual", "second");
    db::insert(&conn, &m1).unwrap();
    db::insert(&conn, &m2).unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["dual".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert!(report.contradictions_found >= 1, "report: {report:?}");
}

/// When the LLM returns HTTP 500 errors, `run_once` records the
/// failures in `report.errors` but still completes the cycle and
/// emits a finished report.
#[test]
fn run_once_records_errors_when_llm_fails() {
    let cfg_server = FakeOllamaCfg {
        chat_returns_error: true,
        ..FakeOllamaCfg::default()
    };
    let server = FakeOllama::start(cfg_server);
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let mem = make_eligible_memory("fail-ns", "anchor");
    db::insert(&conn, &mem).unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["fail-ns".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    // The cycle finishes despite errors.
    assert!(!report.completed_at.is_empty());
    // At least one auto_tag failure surfaced.
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("auto_tag failed") || e.contains("detect_contradiction failed")),
        "expected an LLM-error entry in report.errors: {:?}",
        report.errors
    );
    // No metadata persisted because every LLM call errored.
    let after = db::get(&conn, &mem.id).unwrap().unwrap();
    assert!(after.metadata.get("auto_tags").is_none());
}

/// A successful cycle (LLM available, dry_run=false, eligible row)
/// writes a self-report memory under `_curator/reports/<ts>`.
/// Covers the `persist_self_report` invocation inside `run_once`.
#[test]
fn run_once_writes_self_report_when_not_dry_run() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let mem = make_eligible_memory("report-ns", "anchor");
    db::insert(&conn, &mem).unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["report-ns".to_string()],
        ..CuratorConfig::default()
    };
    let _ = run_once(&conn, Some(&llm), &cfg, None).unwrap();

    let reports = db::list(
        &conn,
        Some("_curator/reports"),
        None,
        10,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].content.contains("memories_consolidated"));
    // v1.0.0 #3345 — the same cycle folds the day into ONE summary row, so
    // the day's aggregate outlives the 24 h per-sweep detail. This is the
    // in-module pin that the rollup is actually wired into `run_once`.
    let daily = db::list(
        &conn,
        Some(crate::autonomy::CURATOR_REPORTS_DAILY_NAMESPACE),
        None,
        10,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert_eq!(
        daily.len(),
        1,
        "#3345: every cycle must leave exactly one summary row for today"
    );
    assert!(
        daily[0].content.contains("\"cycles\""),
        "the summary must carry the folded cycle count: {}",
        daily[0].content
    );
}

/// `run_once` skips already-tagged rows on a re-run — covering the
/// `needs_curation` re-entrancy guard from inside `run_once`. The
/// second cycle should report `memories_eligible == 0` even though
/// the row is still scanned.
#[test]
fn run_once_idempotent_on_already_tagged_rows() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let mem = make_eligible_memory("idem-ns", "anchor");
    db::insert(&conn, &mem).unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["idem-ns".to_string()],
        ..CuratorConfig::default()
    };
    let r1 = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert_eq!(r1.memories_eligible, 1);
    let r2 = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert!(r2.memories_scanned >= 1);
    assert_eq!(r2.memories_eligible, 0);
    assert_eq!(r2.operations_attempted, 0);
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-2.5 (#1709) — size-GC pass wiring in run_once.
// size_gc is LLM-free, so these run with `llm = None` (the pass runs
// before the no-LLM early-return). Long-tier rows are used because the
// curator candidate scan only collects mid + long tier.
// -----------------------------------------------------------------

#[test]
fn run_once_size_gc_evicts_and_increments_counter() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    // Two ~1KB long-tier rows; lower-priority is the eviction victim.
    let low = make_sized_curator_memory("sgc-ns", "low", 1, 1000);
    let high = make_sized_curator_memory("sgc-ns", "high", 9, 1000);
    db::insert(&conn, &low).unwrap();
    db::insert(&conn, &high).unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["sgc-ns".to_string()],
        compaction: CompactionConfig {
            // #1750 — size-GC now additionally requires `enabled`.
            enabled: true,
            max_corpus_bytes: Some(1500),
            ..CompactionConfig::default()
        },
        ..CuratorConfig::default()
    };
    // No LLM needed — size_gc is pure SQL and runs before the early-return.
    let report = run_once(&conn, None, &cfg, None).unwrap();
    assert_eq!(
        report.memories_evicted_size_gc, 1,
        "one lowest-value row evicted, counter incremented"
    );
    assert!(
        db::get(&conn, &low.id).unwrap().is_none(),
        "low-priority evicted"
    );
    assert!(
        db::get(&conn, &high.id).unwrap().is_some(),
        "high-priority kept"
    );
}

#[test]
fn run_once_size_gc_none_cap_does_not_evict() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let m = make_sized_curator_memory("sgc-ns", "a", 1, 5000);
    db::insert(&conn, &m).unwrap();

    // Default compaction → max_corpus_bytes = None → disabled.
    let cfg = CuratorConfig {
        include_namespaces: vec!["sgc-ns".to_string()],
        ..CuratorConfig::default()
    };
    assert!(cfg.compaction.max_corpus_bytes.is_none());
    let report = run_once(&conn, None, &cfg, None).unwrap();
    assert_eq!(report.memories_evicted_size_gc, 0, "None cap = no eviction");
    assert!(db::get(&conn, &m.id).unwrap().is_some(), "row untouched");
}

#[test]
fn run_once_size_gc_dry_run_does_not_evict() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let low = make_sized_curator_memory("sgc-ns", "low", 1, 1000);
    let high = make_sized_curator_memory("sgc-ns", "high", 9, 1000);
    db::insert(&conn, &low).unwrap();
    db::insert(&conn, &high).unwrap();

    let cfg = CuratorConfig {
        dry_run: true,
        include_namespaces: vec!["sgc-ns".to_string()],
        compaction: CompactionConfig {
            // #1750 — `enabled` set so this test pins the dry_run gate
            // specifically (not the new enabled gate).
            enabled: true,
            max_corpus_bytes: Some(1500),
            ..CompactionConfig::default()
        },
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, None, &cfg, None).unwrap();
    assert_eq!(report.memories_evicted_size_gc, 0, "dry_run evicts nothing");
    assert!(
        db::get(&conn, &low.id).unwrap().is_some(),
        "dry_run keeps low"
    );
    assert!(
        db::get(&conn, &high.id).unwrap().is_some(),
        "dry_run keeps high"
    );
}

/// #1750 (Pillar-2.5) — the defensive gate: a byte cap set WITHOUT
/// `compaction.enabled` must NOT evict. Pins the hazard the #1749 vote
/// (`1817bc8f`) flagged — size-GC can no longer arm decoupled from the
/// operator's compaction opt-in.
#[test]
fn run_once_size_gc_cap_without_enabled_does_not_evict() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let low = make_sized_curator_memory("sgc-ns", "low", 1, 1000);
    let high = make_sized_curator_memory("sgc-ns", "high", 9, 1000);
    db::insert(&conn, &low).unwrap();
    db::insert(&conn, &high).unwrap();

    // Cap is set, but compaction.enabled stays false (default).
    let cfg = CuratorConfig {
        include_namespaces: vec!["sgc-ns".to_string()],
        compaction: CompactionConfig {
            max_corpus_bytes: Some(1500),
            ..CompactionConfig::default()
        },
        ..CuratorConfig::default()
    };
    assert!(!cfg.compaction.enabled, "guard: enabled is false");
    let report = run_once(&conn, None, &cfg, None).unwrap();
    assert_eq!(
        report.memories_evicted_size_gc, 0,
        "cap without enabled = no eviction (defensive gate)"
    );
    assert!(db::get(&conn, &low.id).unwrap().is_some(), "low kept");
    assert!(db::get(&conn, &high.id).unwrap().is_some(), "high kept");
}

/// A multi-row cycle records multiple `operations_attempted` and the
/// LLM is invoked for each. The cycle proceeds even if one row's
/// LLM call fails — covered indirectly via the error-server above;
/// here we assert the success-with-multiple-rows path completes
/// cleanly and increments counters in lock-step.
#[test]
fn run_once_iterates_through_multiple_rows() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    for i in 0..3 {
        let m = make_eligible_memory("multi-ns", &format!("anchor-{i}"));
        db::insert(&conn, &m).unwrap();
    }
    let cfg = CuratorConfig {
        include_namespaces: vec!["multi-ns".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert_eq!(report.operations_attempted, 3);
    assert_eq!(report.auto_tagged, 3);
    // `chat_calls` ≥ 3 (one per auto_tag plus contradiction probes).
    assert!(server.chat_calls.load(StdOrdering::Relaxed) >= 3);
}

/// The smart-tier LLM consultation path: with the autonomy passes
/// running and a near-duplicate cluster present, the curator calls
/// `summarize_memories` on the cluster. We assert by chat-call count
/// that the LLM was consulted beyond the per-row auto_tag/contradict
/// pair.
#[test]
fn run_once_smart_tier_consults_llm_for_clusters() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    // Two near-duplicates (≥0.55 jaccard threshold) in one namespace.
    let now = chrono::Utc::now().to_rfc3339();
    let m_a = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: "smart-a".to_string(),
        tier: Tier::Long,
        namespace: "smart".to_string(),
        title: "deploy plan".to_string(),
        content: "kubernetes rolling canary deploy strategy kubernetes deploy".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "api".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now.clone(),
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
    };
    let m_b = Memory {
        id: "smart-b".to_string(),
        content: "kubernetes rolling canary deploy strategy kubernetes deploy".to_string(),
        title: "deploy overview".to_string(),
        ..m_a.clone()
    };
    db::insert(&conn, &m_a).unwrap();
    db::insert(&conn, &m_b).unwrap();
    // #1774 — both sides need a stored embedding to clear the cosine gate;
    // attach aligned vectors (cosine = 1.0) so the dup pair clusters.
    db::set_embedding(
        &conn,
        &m_a.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    db::set_embedding(
        &conn,
        &m_b.id,
        &[1.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["smart".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    // Auto-tag pass + autonomy pass → multiple chat calls.
    assert!(server.chat_calls.load(StdOrdering::Relaxed) >= 3);
    // Autonomy pass found at least the one cluster.
    assert!(report.autonomy.clusters_formed >= 1, "report: {report:?}");
}
