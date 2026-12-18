// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::autonomy::consolidate::apply_priority_feedback;
use crate::autonomy::rollback_log::{commit_write_ahead, persist_write_ahead};

#[test]
fn reverse_consolidation_restores_originals() {
    let (_tmp, conn) = setup_conn();
    let a = sample_mem(
        "a",
        "app",
        "Deploy plan",
        "kubernetes rolling deploy canary",
        Tier::Long,
    );
    let b = sample_mem(
        "b",
        "app",
        "Deploy process",
        "kubernetes rolling canary strategy",
        Tier::Long,
    );
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();

    let llm = StubLlm::new("summary");
    let cluster = vec![a.clone(), b.clone()];
    let entry = consolidate_cluster(&conn, &llm, &cluster, false)
        .unwrap()
        .expect("entry")
        .entry;

    // After consolidation, originals should be gone (merged into
    // the result id).
    if let RollbackEntry::Consolidate {
        result_id,
        originals,
    } = &entry
    {
        assert!(db::get(&conn, result_id).unwrap().is_some());
        for orig in originals {
            assert!(
                db::get(&conn, &orig.id).unwrap().is_none(),
                "{} should be merged-away",
                orig.id
            );
        }
    }

    // Rollback: originals come back, result is removed.
    reverse_rollback_entry(&conn, &entry).unwrap();
    assert!(db::get(&conn, "a").unwrap().is_some());
    assert!(db::get(&conn, "b").unwrap().is_some());
    if let RollbackEntry::Consolidate { result_id, .. } = &entry {
        assert!(db::get(&conn, result_id).unwrap().is_none());
    }
}

// v0.8.0 Pillar-2.5 slice-3c2 (#1748) — store-backed reversal over the
// SAL `MemoryStore` trait. Deterministic SQLite-backed twin of the
// rusqlite `reverse_consolidation_restores_originals`; the postgres arm
// is exercised by tests/cov_postgres_core.rs (soft-skips off-CI).
#[cfg(feature = "sal")]
#[tokio::test]
async fn reverse_rollback_entry_store_restores_originals_sqlite() {
    use crate::store::MemoryStore;
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let store = crate::store::sqlite::SqliteStore::open(tmp.path()).expect("open store");
    let ctx = crate::store::CallerContext::for_admin("ai:test");

    let a = sample_mem(
        "a",
        "app",
        "Deploy plan",
        "kubernetes rolling canary",
        Tier::Long,
    );
    let b = sample_mem(
        "b",
        "app",
        "Deploy process",
        "kubernetes canary strategy",
        Tier::Long,
    );
    let summary = sample_mem("c", "app", "[consolidated] Deploy", "merged", Tier::Long);

    // Simulate the post-consolidation state: originals hard-deleted, the
    // `[consolidated]` summary present, a reversible entry on hand.
    store.store(&ctx, &summary).await.unwrap();
    let entry = RollbackEntry::Consolidate {
        originals: vec![a.clone(), b.clone()],
        result_id: summary.id.clone(),
    };
    assert!(
        store.get(&ctx, "a").await.is_err(),
        "original absent pre-reverse"
    );
    assert!(
        store.get(&ctx, &summary.id).await.is_ok(),
        "summary present pre-reverse"
    );

    let applied = reverse_rollback_entry_store(&store, &ctx, &entry)
        .await
        .unwrap();
    assert!(applied, "summary existed → reverse applied");

    // Originals restored; summary removed.
    assert!(store.get(&ctx, "a").await.is_ok(), "original a restored");
    assert!(store.get(&ctx, "b").await.is_ok(), "original b restored");
    assert!(
        store.get(&ctx, &summary.id).await.is_err(),
        "summary removed"
    );

    // Idempotent: a second reverse is a no-op (summary already gone).
    let again = reverse_rollback_entry_store(&store, &ctx, &entry)
        .await
        .unwrap();
    assert!(!again, "summary already removed → no-op");
}

// #1748 — the G2 collision guard: refuse to clobber a DIFFERENT memory
// that took the (title, namespace) slot, leaving the summary intact
// (G3 ordering guarantees the guard fires before any delete).
#[cfg(feature = "sal")]
#[tokio::test]
async fn reverse_rollback_entry_store_collision_aborts_sqlite() {
    use crate::store::MemoryStore;
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let store = crate::store::sqlite::SqliteStore::open(tmp.path()).expect("open store");
    let ctx = crate::store::CallerContext::for_admin("ai:test");

    let a = sample_mem("a", "app", "Deploy plan", "orig", Tier::Long);
    let summary = sample_mem("c", "app", "[consolidated] Deploy", "merged", Tier::Long);
    store.store(&ctx, &summary).await.unwrap();
    // A DIFFERENT id now owns ("Deploy plan", "app").
    let intruder = sample_mem("z", "app", "Deploy plan", "unrelated", Tier::Long);
    store.store(&ctx, &intruder).await.unwrap();

    let entry = RollbackEntry::Consolidate {
        originals: vec![a],
        result_id: summary.id.clone(),
    };
    let err = reverse_rollback_entry_store(&store, &ctx, &entry)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("rollback refused"),
        "expected collision refusal, got: {err}"
    );
    // Guard fired before the delete: summary and intruder both intact.
    assert!(
        store.get(&ctx, &summary.id).await.is_ok(),
        "summary not deleted"
    );
    assert!(store.get(&ctx, "z").await.is_ok(), "intruder not clobbered");
}

#[test]
fn full_autonomy_cycle_end_to_end() {
    let (_tmp, conn) = setup_conn();
    let llm = StubLlm::new("consolidated");

    // Seed: two near-duplicates in "deploy", one unrelated doc in
    // "chat", and a pair with a confirmed-contradictions pointer.
    let m_a = sample_mem(
        "ma",
        "deploy",
        "canary deploy plan",
        "kubernetes canary rolling deploy strategy",
        Tier::Long,
    );
    let m_b = sample_mem(
        "mb",
        "deploy",
        "canary deploy overview",
        "kubernetes rolling canary deploy strategy",
        Tier::Long,
    );
    let m_chat = sample_mem(
        "mchat",
        "chat",
        "hello",
        "hi there chat only content here",
        Tier::Mid,
    );

    // Superseded pair: m_old is older AND has a confirmed
    // contradiction against m_new.
    let mut m_old = sample_mem(
        "mold",
        "facts",
        "fact v1",
        "the sky is green always uniformly",
        Tier::Long,
    );
    let m_new_id = "mnew";
    m_old.metadata["confirmed_contradictions"] = serde_json::json!([m_new_id]);
    // Push m_old's updated_at to the past so m_new's default now
    // is strictly newer.
    m_old.updated_at = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let m_new = sample_mem(
        m_new_id,
        "facts",
        "fact v2",
        "the sky is blue most of the time for sure",
        Tier::Long,
    );

    for m in [&m_a, &m_b, &m_chat, &m_old, &m_new] {
        db::insert(&conn, m).unwrap();
    }
    // #1774 — the deploy near-duplicates need stored embeddings on both
    // sides to clear the cosine gate; attach aligned vectors (cosine
    // ≈ 1.0) so the deploy cluster forms.
    for id in ["ma", "mb"] {
        db::set_embedding(
            &conn,
            id,
            &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
    }

    let candidates = vec![
        m_a.clone(),
        m_b.clone(),
        m_chat.clone(),
        m_old.clone(),
        m_new.clone(),
    ];
    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, usize::MAX, None);

    // Consolidated at least once (deploy cluster).
    assert!(report.clusters_formed >= 1);
    assert!(report.memories_consolidated >= 2);
    // Forgot m_old because it's superseded by m_new.
    assert!(
        report.memories_forgotten >= 1,
        "expected ≥1 forget, got {report:?}"
    );
    // Rollback entries written for each action.
    assert!(report.rollback_entries_written >= report.clusters_formed);
    // Rollback-log memories exist.
    let log = db::list(
        &conn,
        Some("_curator/rollback"),
        None,
        100,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert!(!log.is_empty(), "rollback log should be populated");
}

#[test]
fn self_report_written_to_reports_namespace() {
    let (_tmp, conn) = setup_conn();
    let pass = AutonomyPassReport {
        clusters_formed: 1,
        memories_consolidated: 2,
        memories_forgotten: 0,
        priority_adjustments: 1,
        rollback_entries_written: 2,
        errors: vec![],
        ..AutonomyPassReport::default()
    };
    persist_self_report(&conn, 1234, &pass, 3, 0, 0, 0).unwrap();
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
    assert_eq!(reports[0].namespace, "_curator/reports");
    assert_eq!(
        reports[0].metadata["why_trace"].as_str(),
        Some(crate::storage::WHY_TRACE_SUBSTRATE_SYSTEM),
        "the sanctioned internal write must retain substrate provenance"
    );
    assert!(reports[0].content.contains("memories_consolidated"));
    // v1.0.0 #3345 — bounded retention. Pre-fix this row was `Tier::Mid`
    // with `expires_at: None`: a permanent first-class memory minted once
    // per sweep, which reached 24,930 rows on the certified f1 tier.
    assert_eq!(
        reports[0].tier,
        Tier::Short,
        "#3345: a self-report is bookkeeping, not a mid-tier memory"
    );
    let expiry = reports[0]
        .expires_at
        .as_deref()
        .expect("#3345: every self-report carries an explicit expiry");
    let parsed = chrono::DateTime::parse_from_rfc3339(expiry).expect("RFC3339 expiry");
    assert!(
        parsed <= chrono::Utc::now() + chrono::Duration::hours(CURATOR_REPORT_TTL_HOURS),
        "#3345: retention must be bounded at {CURATOR_REPORT_TTL_HOURS}h, got {expiry}"
    );
}

#[test]
fn smart_tier_mock_cycle_summarize() {
    // Test that autonomy invokes the LLM's summarize_memories in consolidation.
    let (_tmp, conn) = setup_conn();
    // Use similar enough content to exceed the Jaccard threshold (0.55)
    let a = sample_mem(
        "mem-a",
        "app",
        "Deploy A",
        "kubernetes deployment rolling canary strategy kubernetes rolling deploy canary",
        Tier::Mid,
    );
    let b = sample_mem(
        "mem-b",
        "app",
        "Deploy B",
        "kubernetes deployment rolling canary approach kubernetes rolling canary deploy",
        Tier::Mid,
    );
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    // #1774 — attach aligned embeddings (cosine ≈ 1.0) so the cosine
    // gate is cleared and the pair clusters.
    db::set_embedding(
        &conn,
        &a.id,
        &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    db::set_embedding(
        &conn,
        &b.id,
        &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let llm = StubLlm::new("LLM-generated consolidated summary");
    let candidates = vec![a, b];

    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, usize::MAX, None);

    // Key assertions: LLM was used (clusters formed and consolidation happened)
    assert!(report.clusters_formed > 0);
    assert!(report.memories_consolidated > 0);
}

#[test]
fn autonomy_cycle_with_mock_ollama() {
    // Test run_autonomy_passes end-to-end with StubLlm
    let (_tmp, conn) = setup_conn();
    let a = sample_mem(
        "id-1",
        "ns1",
        "Title A",
        "content similar enough for clustering test similar clustering",
        Tier::Mid,
    );
    let b = sample_mem(
        "id-2",
        "ns1",
        "Title B",
        "content similar enough for clustering test similar clustering",
        Tier::Mid,
    );
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    // #1774 — attach aligned embeddings (cosine ≈ 1.0) so the cosine
    // gate is cleared and consolidation produces a rollback entry.
    db::set_embedding(
        &conn,
        &a.id,
        &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    db::set_embedding(
        &conn,
        &b.id,
        &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let llm = StubLlm::new("mock summary result");
    let candidates = vec![a, b];

    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, usize::MAX, None);

    // Report should reflect successful cycle
    assert_eq!(report.errors.len(), 0, "autonomy cycle should not error");
    assert!(
        report.rollback_entries_written > 0,
        "autonomy cycle should write rollback entries"
    );
}

#[test]
fn rollback_log_captures_consolidation() {
    // Verify rollback log correctly records a consolidation
    let (_tmp, conn) = setup_conn();
    let a = sample_mem(
        "a",
        "test-ns",
        "Memory A",
        "test content aaaa bbbb cccc aaaa bbbb",
        Tier::Mid,
    );
    let b = sample_mem(
        "b",
        "test-ns",
        "Memory B",
        "test content aaaa bbbb cccc aaaa bbbb",
        Tier::Mid,
    );
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();

    let llm = StubLlm::new("consolidated");
    let cluster = vec![a.clone(), b.clone()];
    let entry = consolidate_cluster(&conn, &llm, &cluster, false)
        .unwrap()
        .expect("rollback entry")
        .entry;

    // #3692 — real mode already persisted the entry write-ahead and
    // committed it; a second post-hoc row would double the log.

    // Verify it's in the rollback log
    let log = db::list(
        &conn,
        Some("_curator/rollback"),
        None,
        100,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    assert_eq!(log.len(), 1);
    assert!(log[0].content.contains("consolidate"));
    // #3692 — the committed row carries the real summary id and no
    // pending mark; it deserialises to the entry the call returned.
    let stored: RollbackEntry = serde_json::from_str(&log[0].content).unwrap();
    match (&stored, &entry) {
        (
            RollbackEntry::Consolidate {
                result_id: stored_id,
                originals: stored_originals,
            },
            RollbackEntry::Consolidate {
                result_id,
                originals,
            },
        ) => {
            assert_eq!(stored_id, result_id);
            assert!(!result_id.is_empty());
            assert_eq!(stored_originals.len(), originals.len());
        }
        other => panic!("not a consolidate entry: {other:?}"),
    }
    assert!(
        log[0].metadata.get(ROLLBACK_PENDING_KEY).is_none(),
        "committed entries carry no pending mark: {}",
        log[0].metadata
    );
}

/// #3692 — the write-ahead order, pinned: the rollback row for a cluster
/// exists BEFORE `consolidate` runs (the originals are on disk while the
/// sources still are), marked pending with an empty result id; after the
/// commit it names the summary and the mark is gone. A pending row, when
/// it is all a crash left, still reverses (originals restored).
#[test]
fn issue_3692_write_ahead_row_exists_before_the_merge_and_reverses() {
    let (_tmp, conn) = setup_conn();
    let a = sample_mem("wa-a", "ns", "WA Title A", "alpha text", Tier::Mid);
    let b = sample_mem("wa-b", "ns", "WA Title B", "beta text", Tier::Mid);
    db::insert(&conn, &a).unwrap();
    db::insert(&conn, &b).unwrap();
    let cluster = vec![a.clone(), b.clone()];

    // The write-ahead half on its own: the row lands with the sources
    // still live and untouched.
    let pending_id = persist_write_ahead(&conn, &cluster).unwrap();
    let row = db::get(&conn, &pending_id).unwrap().expect("pending row");
    assert_eq!(
        row.metadata[ROLLBACK_PENDING_KEY],
        serde_json::Value::Bool(true)
    );
    let pending: RollbackEntry = serde_json::from_str(&row.content).unwrap();
    match &pending {
        RollbackEntry::Consolidate {
            originals,
            result_id,
        } => {
            assert!(result_id.is_empty(), "no summary exists yet");
            assert_eq!(originals.len(), 2);
            assert_eq!(originals[0].content, "alpha text");
        }
        other => panic!("{other:?}"),
    }
    assert!(db::get(&conn, "wa-a").unwrap().is_some());
    assert!(db::get(&conn, "wa-b").unwrap().is_some());

    // Simulate the crash window: the sources are hard-deleted (what
    // `consolidate` does with tombstoning off) and NO commit happened.
    db::delete(&conn, "wa-a").unwrap();
    db::delete(&conn, "wa-b").unwrap();
    assert!(db::get(&conn, "wa-a").unwrap().is_none());
    // The pending row alone brings the exact originals back.
    let applied = reverse_rollback_entry(&conn, &pending).unwrap();
    assert!(!applied, "there was no summary to remove");
    assert_eq!(
        db::get(&conn, "wa-a").unwrap().expect("restored").content,
        "alpha text"
    );
    assert_eq!(
        db::get(&conn, "wa-b").unwrap().expect("restored").content,
        "beta text"
    );

    // The commit half: the id lands, the mark clears.
    commit_write_ahead(&conn, &pending_id, &cluster, "summary-xyz").unwrap();
    let row = db::get(&conn, &pending_id).unwrap().expect("committed row");
    assert!(
        row.metadata.get(ROLLBACK_PENDING_KEY).is_none(),
        "{}",
        row.metadata
    );
    let committed: RollbackEntry = serde_json::from_str(&row.content).unwrap();
    assert!(matches!(
        committed,
        RollbackEntry::Consolidate { ref result_id, .. } if result_id == "summary-xyz"
    ));
}

#[test]
fn priority_feedback_never_escalates_on_high_access_g11() {
    // #10646 G-11 — access-driven priority escalation is removed: even
    // a recently-recalled row with high access_count below the ceiling
    // must NOT have its priority bumped in Autonomous mode.
    let (_tmp, conn) = setup_conn();
    let mut mem = sample_mem("id", "ns", "Title", "content", Tier::Mid);
    mem.priority = 5;
    mem.access_count = 100;
    mem.last_accessed_at = Some(chrono::Utc::now().to_rfc3339());
    db::insert(&conn, &mem).unwrap();

    let entry = apply_priority_feedback(&conn, &mem, false).unwrap();
    assert!(
        entry.is_none(),
        "G-11: high access_count must never escalate priority"
    );
    let stored = db::get(&conn, "id").unwrap().expect("row exists");
    assert_eq!(stored.priority, 5, "DB priority must remain unchanged");
}

/// v1.0.0 #2339 (FBL-34) — the decay arm is REACHABLE for accessed
/// rows (staleness-based, not the structurally-dead access_count==0),
/// bounded (-1/cycle, floor 1), and SCOPED to the access band so
/// operator-set 8-10 priorities never silently erode; the up-arm caps
/// at ACCESS_PRIORITY_CEILING.
#[test]
fn priority_feedback_decay_reachable_and_operator_band_protected_2339() {
    let (_tmp, conn) = setup_conn();
    let stale_ts = (chrono::Utc::now() - chrono::Duration::days(40)).to_rfc3339();
    let old_created = (chrono::Utc::now() - chrono::Duration::days(90)).to_rfc3339();

    // (a) Accessed-but-stale row inside the band DECAYS (pre-fix the
    // arm required access_count == 0 — unreachable once ever recalled).
    let mut stale = sample_mem("stale2339", "ns", "T1", "content", Tier::Mid);
    stale.priority = 6;
    stale.access_count = 50;
    stale.created_at = old_created.clone();
    stale.last_accessed_at = Some(stale_ts.clone());
    db::insert(&conn, &stale).unwrap();
    match apply_priority_feedback(&conn, &stale, false).unwrap() {
        Some(RollbackEntry::PriorityAdjust { before, after, .. }) => {
            assert_eq!(before, 6);
            assert_eq!(after, 5, "stale accessed row decays -1");
        }
        other => panic!("expected decay PriorityAdjust, got {other:?}"),
    }

    // (b) Operator band (8-10) NEVER decays — indistinguishable from
    // explicit operator intent (fail-safe).
    let mut operator = sample_mem("op2339", "ns", "T2", "content", Tier::Long);
    operator.priority = 9;
    operator.access_count = 50;
    operator.created_at = old_created.clone();
    operator.last_accessed_at = Some(stale_ts);
    db::insert(&conn, &operator).unwrap();
    assert!(
        apply_priority_feedback(&conn, &operator, false)
            .unwrap()
            .is_none(),
        "operator-band priority must not decay"
    );

    // (c) The hot up-arm stops at the ceiling — no bump into 8-10.
    let mut hot = sample_mem("hot2339", "ns", "T3", "content", Tier::Mid);
    hot.priority = i32::try_from(crate::models::ACCESS_PRIORITY_CEILING).unwrap();
    hot.access_count = 100;
    hot.last_accessed_at = Some(chrono::Utc::now().to_rfc3339());
    db::insert(&conn, &hot).unwrap();
    assert!(
        apply_priority_feedback(&conn, &hot, false)
            .unwrap()
            .is_none(),
        "the access ratchet must not push past the ceiling"
    );
}
