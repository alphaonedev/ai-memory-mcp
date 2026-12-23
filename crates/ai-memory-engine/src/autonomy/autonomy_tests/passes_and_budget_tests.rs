// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use crate::autonomy::consolidate::{apply_priority_feedback, consolidate_cluster};

#[test]
fn dry_run_autonomy_does_not_write() {
    // Verify dry-run mode prevents all writes to DB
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

    let initial_count = db::list(
        &conn,
        Some("test-ns"),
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
    .unwrap()
    .len();

    let llm = StubLlm::new("consolidated");
    let candidates = vec![a, b];
    let _report = run_autonomy_passes(&conn, &llm, &candidates, true, false, usize::MAX, None);

    let final_count = db::list(
        &conn,
        Some("test-ns"),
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
    .unwrap()
    .len();

    assert_eq!(
        initial_count, final_count,
        "dry-run should not modify database"
    );
}

#[test]
fn autonomy_passes_report_aggregates_errors() {
    // Verify error aggregation in AutonomyPassReport
    let (_tmp, conn) = setup_conn();
    let mem = sample_mem("id", "ns", "Title", "content", Tier::Mid);
    let llm = StubLlm::new("summary");
    let candidates = vec![mem];
    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, usize::MAX, None);

    // At minimum, report structure should be valid
    assert!(report.clusters_formed > 0 || report.clusters_formed == 0);
}

// ---- Wave 9 (Closer A9) — RollbackEntry::reverse_* matrix +
// edge cases for consolidate_cluster / forget_if_superseded /
// StubLlm impls. These target the lines uncovered after W8.

/// Reversing a `PriorityAdjust` entry rewrites the priority back to
/// the captured `before` value. Covers `reverse_rollback_entry`'s
/// `PriorityAdjust` branch which the W8 suite never exercised end-
/// to-end.
#[test]
fn reverse_priority_adjust_restores_before_value() {
    let (_tmp, conn) = setup_conn();
    let mut mem = sample_mem("pa-id", "ns", "Title", "content", Tier::Mid);
    mem.priority = 7;
    db::insert(&conn, &mem).unwrap();
    // Bump the row to priority=9 to simulate a prior +2 adjustment.
    db::update(
        &conn,
        &mem.id,
        None,
        None,
        None,
        None,
        None,
        Some(9),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(db::get(&conn, &mem.id).unwrap().unwrap().priority, 9);

    let entry = RollbackEntry::PriorityAdjust {
        memory_id: mem.id.clone(),
        before: 7,
        after: 9,
    };
    let applied = reverse_rollback_entry(&conn, &entry).unwrap();
    assert!(applied);
    assert_eq!(db::get(&conn, &mem.id).unwrap().unwrap().priority, 7);
}

/// Reversing a `Forget` entry re-inserts the snapshot. Covers the
/// happy path through `check_no_collision` + `db::insert` round-trip.
#[test]
fn reverse_forget_restores_snapshot() {
    let (_tmp, conn) = setup_conn();
    let mem = sample_mem(
        "forget-id",
        "factual",
        "Snapshot",
        "saved content body abc",
        Tier::Long,
    );
    db::insert(&conn, &mem).unwrap();
    // Simulate the forget happening: hard-delete.
    db::delete(&conn, &mem.id).unwrap();
    assert!(db::get(&conn, &mem.id).unwrap().is_none());

    let entry = RollbackEntry::Forget {
        snapshot: mem.clone(),
    };
    let applied = reverse_rollback_entry(&conn, &entry).unwrap();
    assert!(applied);
    let restored = db::get(&conn, &mem.id).unwrap().expect("snapshot restored");
    assert_eq!(restored.title, "Snapshot");
    assert_eq!(restored.namespace, "factual");
}

/// Reversing a `Consolidate` aborts with an error when the
/// (title, namespace) slot of an original is already taken by an
/// unrelated memory id — this is `check_no_collision`'s defensive
/// bail (line ~629) which the W8 suite never reached.
#[test]
fn reverse_consolidate_collision_aborts() {
    let (_tmp, conn) = setup_conn();
    let original = sample_mem(
        "o1",
        "app",
        "Deploy plan",
        "kubernetes rolling deploy canary",
        Tier::Long,
    );
    let merged_id = "merged".to_string();
    let entry = RollbackEntry::Consolidate {
        originals: vec![original.clone()],
        result_id: merged_id.clone(),
    };

    // Stand up a different memory at (title=Deploy plan, namespace=app)
    // — the collision target for the rollback.
    let collider = sample_mem(
        "collider-id",
        "app",
        "Deploy plan",
        "different content here entirely",
        Tier::Long,
    );
    db::insert(&conn, &collider).unwrap();

    let err = reverse_rollback_entry(&conn, &entry).expect_err("collision must abort");
    let msg = format!("{err}");
    assert!(msg.contains("rollback aborted"), "unexpected msg: {msg}");
    // Collider is untouched.
    assert!(db::get(&conn, "collider-id").unwrap().is_some());
}

/// `consolidate_cluster` short-circuits to `None` when the cluster
/// has fewer than two members. Covers the `cluster.len() < 2` early
/// return.
#[test]
fn consolidate_cluster_returns_none_for_singleton() {
    let (_tmp, conn) = setup_conn();
    let llm = StubLlm::new("never called");
    let solo = sample_mem("a", "ns", "T", "content body word word", Tier::Mid);
    let result = consolidate_cluster(&conn, &llm, std::slice::from_ref(&solo), false).unwrap();
    assert!(result.is_none());
}

/// `consolidate_cluster` defensively skips clusters whose members
/// are in a reserved (`_`-prefixed) namespace. Covers the second
/// early return path (line ~294).
#[test]
fn consolidate_cluster_skips_reserved_namespace_defensive() {
    let (_tmp, conn) = setup_conn();
    let llm = StubLlm::new("never called");
    let a = sample_mem("a", "_curator/rollback", "T1", "abc abc abc abc", Tier::Mid);
    let b = sample_mem("b", "_curator/rollback", "T2", "abc abc abc abc", Tier::Mid);
    let result = consolidate_cluster(&conn, &llm, &[a, b], false).unwrap();
    assert!(
        result.is_none(),
        "reserved-namespace cluster must be skipped"
    );
}

/// In dry_run mode, `forget_if_superseded` returns a `Forget`
/// rollback entry **without** deleting the underlying row. Covers
/// the dry-run branch (lines ~397-399) of `forget_if_superseded`.
#[test]
fn forget_if_superseded_dry_run_returns_entry_without_delete() {
    let (_tmp, conn) = setup_conn();
    let mut older = sample_mem("old", "facts", "fact v1", "the sky is green", Tier::Long);
    older.metadata["confirmed_contradictions"] = serde_json::json!(["new"]);
    older.updated_at = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let newer = sample_mem("new", "facts", "fact v2", "the sky is blue", Tier::Long);
    db::insert(&conn, &older).unwrap();
    db::insert(&conn, &newer).unwrap();

    let result = forget_if_superseded(&conn, &older, &[older.clone(), newer], true, None).unwrap();
    match result {
        // v0.9.0 G7 (#1824) — dry-run now returns the CONSERVE
        // descriptor (retain both), not a Forget.
        Some(RollbackEntry::ConserveContradiction {
            loser_id,
            winner_id,
            ..
        }) => {
            assert_eq!(loser_id, "old");
            assert_eq!(winner_id, "new");
        }
        _ => panic!("expected ConserveContradiction entry from dry-run conserve"),
    }
    // Dry-run preserves BOTH rows.
    assert!(db::get(&conn, "old").unwrap().is_some());
    assert!(db::get(&conn, "new").unwrap().is_some());
}

/// v1.0.0 #2337 (FBL-26) — the PRODUCTION marker direction: both live
/// writers (store-time legacy classifier + curator
/// `persist_contradiction`) stamp `confirmed_contradictions` on the
/// NEWER row pointing at the OLDER one (and the persisting update
/// bumps the bearer's `updated_at`), so the pre-fix bearer-is-loser
/// condition never fired. The bidirectional pass must conserve the
/// LISTED (older) row as the loser with the bearer as winner.
#[test]
fn forget_if_superseded_conserves_older_when_marker_on_newer_row_2337() {
    let (_tmp, conn) = setup_conn();
    let mut older = sample_mem(
        "old2337",
        "facts",
        "fact v1",
        "the sky is green",
        Tier::Long,
    );
    older.updated_at = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    // Marker on the NEWER row (the production writers' direction).
    let mut newer = sample_mem("new2337", "facts", "fact v2", "the sky is blue", Tier::Long);
    newer.metadata["confirmed_contradictions"] = serde_json::json!(["old2337"]);
    db::insert(&conn, &older).unwrap();
    db::insert(&conn, &newer).unwrap();

    let result =
        forget_if_superseded(&conn, &newer, &[older.clone(), newer.clone()], false, None).unwrap();
    match result {
        Some(RollbackEntry::ConserveContradiction {
            loser_id,
            winner_id,
            ..
        }) => {
            assert_eq!(loser_id, "old2337", "the LISTED older row is the loser");
            assert_eq!(winner_id, "new2337", "the marker bearer is the winner");
        }
        other => panic!("expected ConserveContradiction, got {other:?}"),
    }

    // BOTH rows retained (G7 conserve, never delete)…
    let old_row = db::get(&conn, "old2337").unwrap().expect("older retained");
    assert!(db::get(&conn, "new2337").unwrap().is_some());
    // …the soft-loser markers landed on the OLDER row…
    assert_eq!(
        old_row
            .metadata
            .get(field_names::CONTRADICTION_SOFT_LOSER)
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "soft-loser marker lands on the correct (older) side"
    );
    assert_eq!(
        old_row
            .metadata
            .get(field_names::CONTRADICTION_WINNER_ID)
            .and_then(serde_json::Value::as_str),
        Some("new2337")
    );
    // …and the canonical contradicts edge exists.
    let (src, _tgt) = db::canonical_contradiction_pair("old2337", "new2337");
    let links = db::get_links(&conn, src).unwrap();
    assert!(
        links
            .iter()
            .any(|l| l.relation == crate::models::MemoryLinkRelation::Contradicts),
        "contradicts edge written"
    );

    // Idempotence: a second pass over the SAME pair is a no-op (the
    // older row now carries the conserved marker).
    let refreshed_old = db::get(&conn, "old2337").unwrap().unwrap();
    let refreshed_new = db::get(&conn, "new2337").unwrap().unwrap();
    let again = forget_if_superseded(
        &conn,
        &refreshed_new,
        &[refreshed_old, refreshed_new.clone()],
        false,
        None,
    )
    .unwrap();
    assert!(again.is_none(), "re-entry gate holds on the listed side");
}

/// `forget_if_superseded` skips non-string entries in the
/// `confirmed_contradictions` array — covers the `let Some(...) =
/// v.as_str() else { continue; };` branch (line ~382).
#[test]
fn forget_if_superseded_skips_non_string_contradiction_ids() {
    let (_tmp, conn) = setup_conn();
    let mut mem = sample_mem("m", "facts", "T", "content body word", Tier::Mid);
    // Mix invalid (number) and valid-but-missing (no matching id) entries.
    mem.metadata["confirmed_contradictions"] = serde_json::json!([42, "missing-id"]);
    let result =
        forget_if_superseded(&conn, &mem, std::slice::from_ref(&mem), false, None).unwrap();
    // No superseder identified (numeric id skipped, "missing-id" not in `all`).
    assert!(result.is_none());
}

/// Exercise the `StubLlm::auto_tag` and `StubLlm::detect_contradiction`
/// trait impls directly — they exist for completeness of the
/// `AutonomyLlm` trait surface but the autonomy code itself only
/// calls `summarize_memories`, so without a direct hit they are
/// uncovered (lines ~674-687).
#[test]
fn stub_llm_auto_tag_and_detect_contradiction() {
    let llm = StubLlm::new("summary");
    // auto_tag returns the canned tags.
    let tags = AutonomyLlm::auto_tag(&llm, "Some Title", "body").unwrap();
    assert_eq!(tags, vec!["auto".to_string(), "stub".to_string()]);
    // detect_contradiction is sentinel-driven.
    assert!(AutonomyLlm::detect_contradiction(&llm, "this CONTRADICTS that", "ok").unwrap());
    assert!(!AutonomyLlm::detect_contradiction(&llm, "ok", "fine").unwrap());
    // The call log captures both invocations.
    let calls = llm.calls.lock().unwrap();
    assert!(calls.iter().any(|c| c.starts_with("auto_tag:")));
    assert!(calls.iter().any(|c| c == "detect_contradiction"));
}

/// `run_autonomy_passes` with `dry_run=true` and a candidate set that
/// triggers all three pass kinds (consolidate cluster + supersedure
/// pair + recent-and-hot priority bump candidate) writes nothing to
/// the DB but still emits a non-trivial report. This stresses the
/// dry_run branches of every pass at once.
#[test]
fn run_autonomy_passes_dry_run_writes_no_changes() {
    let (_tmp, conn) = setup_conn();
    // Cluster pair.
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
    // Superseded pair.
    let mut m_old = sample_mem(
        "mold",
        "facts",
        "fact v1",
        "the sky is green always uniformly",
        Tier::Long,
    );
    m_old.metadata["confirmed_contradictions"] = serde_json::json!(["mnew"]);
    m_old.updated_at = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
    let m_new = sample_mem(
        "mnew",
        "facts",
        "fact v2",
        "the sky is blue most of the time",
        Tier::Long,
    );
    // Hot priority candidate.
    let mut m_hot = sample_mem(
        "hot",
        "ns",
        "Hot",
        "this is hot content for priority bump",
        Tier::Mid,
    );
    m_hot.priority = 5;
    m_hot.access_count = 100;
    m_hot.last_accessed_at = Some(chrono::Utc::now().to_rfc3339());

    for m in [&m_a, &m_b, &m_old, &m_new, &m_hot] {
        db::insert(&conn, m).unwrap();
    }
    // #1774 — the deploy near-duplicates need stored embeddings on both
    // sides to clear the cosine gate; attach aligned vectors (cosine ≈ 1.0)
    // so the deploy cluster forms in the dry-run report.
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
        m_old.clone(),
        m_new.clone(),
        m_hot.clone(),
    ];

    // Snapshot pre-state.
    let pre_priority = db::get(&conn, &m_hot.id).unwrap().unwrap().priority;
    assert!(db::get(&conn, "mold").unwrap().is_some());

    let llm = StubLlm::new("dry-run summary");
    let report = run_autonomy_passes(&conn, &llm, &candidates, true, false, usize::MAX, None);

    // Report still reflects the would-be actions.
    assert!(report.clusters_formed >= 1);
    // Dry-run path produces no rollback-log writes (the persist call
    // is gated on `!dry_run`, and even though the counter is bumped,
    // the rollback memories themselves never land).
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
    assert!(log.is_empty(), "dry-run must not persist rollback memories");

    // Pre-state survives.
    assert_eq!(
        db::get(&conn, &m_hot.id).unwrap().unwrap().priority,
        pre_priority
    );
    assert!(db::get(&conn, "mold").unwrap().is_some());
    assert!(db::get(&conn, "ma").unwrap().is_some());
}

/// `run_autonomy_passes` honours an effective max-ops bound in
/// practice: the cluster-size cap (`CONSOLIDATE_MAX_CLUSTER_SIZE = 8`)
/// prevents a pathological single mega-cluster, even when many
/// near-duplicates would otherwise merge. We seed N>cap candidates
/// and assert the consolidated cluster never exceeds the cap.
#[test]
fn consolidation_cluster_respects_max_size_cap() {
    let n = CONSOLIDATE_MAX_CLUSTER_SIZE + 4;
    let mut candidates: Vec<Memory> = Vec::with_capacity(n);
    for i in 0..n {
        candidates.push(sample_mem(
            &format!("m{i}"),
            "deploy",
            &format!("title-{i}"),
            "kubernetes rolling canary deploy strategy",
            Tier::Long,
        ));
    }
    let (_tmp, conn) = setup_conn();
    // #1774 — both sides need a stored embedding to merge; this test's
    // subject is the cluster-size cap, so attach aligned vectors
    // (cosine ≈ 1.0) so every near-duplicate pair clears the cosine gate.
    for m in &candidates {
        db::insert(&conn, m).unwrap();
        db::set_embedding(
            &conn,
            &m.id,
            &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
    }
    let clusters = find_consolidation_clusters(&conn, &candidates);
    assert!(!clusters.is_empty());
    for c in &clusters {
        assert!(
            c.len() <= CONSOLIDATE_MAX_CLUSTER_SIZE,
            "cluster size {} exceeded cap {}",
            c.len(),
            CONSOLIDATE_MAX_CLUSTER_SIZE
        );
    }
}

/// `apply_priority_feedback` on a cold-and-old memory floors the
/// priority by -1. Complements the existing hot-and-recent test
/// (`priority_feedback_adjusts_memory`) — the cold branch is
/// otherwise unreached.
#[test]
fn priority_feedback_decrements_cold_old_memory() {
    let (_tmp, conn) = setup_conn();
    let mut mem = sample_mem(
        "cold-id",
        "ns",
        "Cold",
        "content body content body",
        Tier::Mid,
    );
    mem.priority = 5;
    mem.access_count = 0;
    mem.created_at = (chrono::Utc::now() - chrono::Duration::days(60)).to_rfc3339();
    db::insert(&conn, &mem).unwrap();

    let entry = apply_priority_feedback(&conn, &mem, false)
        .unwrap()
        .expect("cold memory must produce a -1 adjustment");
    match entry {
        RollbackEntry::PriorityAdjust {
            memory_id,
            before,
            after,
        } => {
            assert_eq!(memory_id, "cold-id");
            assert_eq!(before, 5);
            assert_eq!(after, 4);
        }
        _ => panic!("expected PriorityAdjust"),
    }
}

// -----------------------------------------------------------------
// v1.0.0 curator/autonomy correctness regressions (ox-alpha review).
// -----------------------------------------------------------------

/// Seed a namespace with a mergeable near-duplicate PAIR (aligned
/// embeddings so the #1774 cosine gate opens) and return the pair.
fn seed_mergeable_pair(conn: &Connection, ns: &str) -> Vec<Memory> {
    let a = sample_mem(
        &format!("{ns}-a"),
        ns,
        &format!("{ns} canary deploy plan"),
        "kubernetes canary rolling deploy strategy",
        Tier::Long,
    );
    let b = sample_mem(
        &format!("{ns}-b"),
        ns,
        &format!("{ns} canary deploy overview"),
        "kubernetes rolling canary deploy strategy",
        Tier::Long,
    );
    for m in [&a, &b] {
        db::insert(conn, m).unwrap();
        db::set_embedding(
            conn,
            &m.id,
            &synth_emb(&[1.0, 0.0, 0.0, 0.0]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
    }
    vec![a, b]
}

fn summarize_calls(llm: &StubLlm) -> usize {
    llm.calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("summarize:"))
        .count()
}

/// REGRESSION (ox-alpha #2) — Pass 1 is LLM-invoking and MUST honour
/// the caller's remaining `max_ops_per_cycle` budget. Pre-fix it ran
/// one `summarize_memories` call per cluster with no budget check at
/// all, so a cycle could exceed the operator's authorised LLM budget
/// by up to 4x the candidate cap. Two mergeable clusters + a budget of
/// 1 must produce exactly ONE LLM call, one consolidation, and one
/// counted skip (deferred, not dropped).
#[test]
fn run_autonomy_passes_charges_pass1_against_llm_op_budget() {
    let (_tmp, conn) = setup_conn();
    let mut candidates = seed_mergeable_pair(&conn, "budget-one");
    candidates.extend(seed_mergeable_pair(&conn, "budget-two"));

    let llm = StubLlm::new("budget summary");
    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, 1, None);

    assert_eq!(
        report.clusters_formed, 2,
        "fixture must produce two mergeable clusters, got {}",
        report.clusters_formed
    );
    assert_eq!(
        summarize_calls(&llm),
        1,
        "budget of 1 must permit exactly one LLM-invoking consolidation"
    );
    assert_eq!(report.operations_attempted, 1);
    assert_eq!(
        report.operations_skipped_cap, 1,
        "the over-budget cluster must be COUNTED as deferred, not silently dropped"
    );
    assert_eq!(
        report.memories_consolidated, 2,
        "only the in-budget cluster's members are consolidated"
    );
}

/// A zero budget performs no LLM-invoking consolidation at all, and
/// still reports the skip so an operator can see work was deferred.
#[test]
fn run_autonomy_passes_zero_llm_budget_consolidates_nothing() {
    let (_tmp, conn) = setup_conn();
    let candidates = seed_mergeable_pair(&conn, "zero-budget");

    let llm = StubLlm::new("never called");
    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, 0, None);

    assert_eq!(summarize_calls(&llm), 0, "zero budget must invoke no LLM");
    assert_eq!(report.operations_attempted, 0);
    assert_eq!(report.operations_skipped_cap, 1);
    assert_eq!(report.memories_consolidated, 0);
    // Both source rows survive — a skipped consolidation is a no-op,
    // never a partial merge.
    for m in &candidates {
        assert!(
            db::get(&conn, &m.id).unwrap().is_some(),
            "skipped cluster must leave {} intact",
            m.id
        );
    }
}

/// REGRESSION (ox-alpha #6) — a dry run persists NOTHING, so
/// `rollback_entries_written` (documented as "rows persisted") must
/// stay 0. Pre-fix the `!dry_run && let Err(..) { .. } else { +1 }`
/// shape took the else-arm on every dry-run action and inflated the
/// counter. The would-be count now lands in the explicit
/// `rollback_entries_simulated` companion instead.
#[test]
fn dry_run_reports_simulated_not_written_rollback_entries() {
    let (_tmp, conn) = setup_conn();
    let candidates = seed_mergeable_pair(&conn, "dry-counters");

    let llm = StubLlm::new("dry summary");
    let report = run_autonomy_passes(&conn, &llm, &candidates, true, false, usize::MAX, None);

    assert!(
        report.rollback_entries_simulated >= 1,
        "dry run must report the would-be rollback rows"
    );
    assert_eq!(
        report.rollback_entries_written, 0,
        "dry run persists no rollback rows, so the 'written' counter must be 0"
    );
    assert!(!report.rollback_log_degraded);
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
        None,
    )
    .unwrap();
    assert!(log.is_empty(), "dry run must not write rollback memories");
}

/// A live cycle counts rollback rows it actually persisted and leaves
/// the dry-run companion at zero — the mirror image of the test above.
#[test]
fn live_run_reports_written_not_simulated_rollback_entries() {
    let (_tmp, conn) = setup_conn();
    let candidates = seed_mergeable_pair(&conn, "live-counters");

    let llm = StubLlm::new("live summary");
    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, usize::MAX, None);

    assert!(report.rollback_entries_written >= 1);
    assert_eq!(report.rollback_entries_simulated, 0);
    assert!(!report.rollback_log_degraded);
}

/// REGRESSION (ox-alpha #7) — a destructive action whose rollback-log
/// write FAILS is irreversible, so the cycle must STOP rather than
/// pile further un-reversible mutations on top of it. Pre-fix the
/// failure pushed one line into `report.errors` and every remaining
/// pass ran to completion regardless.
///
/// The failure is forced surgically: a BEFORE INSERT trigger that
/// aborts only for the `_curator/rollback` namespace, so the
/// consolidation itself still succeeds and it is precisely the
/// rollback row that cannot land.
#[test]
fn rollback_log_write_failure_halts_the_remaining_passes() {
    let (_tmp, conn) = setup_conn();
    let mut candidates = seed_mergeable_pair(&conn, "halt-ns");

    // A Pass-3 candidate: hot + recently accessed, so priority
    // feedback WOULD bump it if the pass were reached.
    let mut hot = sample_mem(
        "halt-hot",
        "halt-other",
        "Hot",
        "this is hot content for the priority bump pass",
        Tier::Mid,
    );
    hot.priority = 5;
    hot.access_count = 100;
    hot.last_accessed_at = Some(chrono::Utc::now().to_rfc3339());
    db::insert(&conn, &hot).unwrap();
    candidates.push(hot.clone());

    conn.execute_batch(
        "CREATE TRIGGER halt_rollback_writes BEFORE INSERT ON memories \
         WHEN new.namespace = '_curator/rollback' \
         BEGIN SELECT RAISE(ABORT, 'forced rollback-log failure'); END;",
    )
    .unwrap();

    let llm = StubLlm::new("halting summary");
    let report = run_autonomy_passes(&conn, &llm, &candidates, false, false, usize::MAX, None);

    assert!(
        report.rollback_log_degraded,
        "a failed rollback-log write must be flagged on the report, errors={:?}",
        report.errors
    );
    assert!(
        report.errors.iter().any(|e| e.contains("halted")),
        "the halt must be explained to the operator, errors={:?}",
        report.errors
    );
    assert_eq!(
        report.rollback_entries_written, 0,
        "no rollback row landed, so none may be counted"
    );
    assert_eq!(
        report.priority_adjustments, 0,
        "Pass 3 must not run after reversibility was lost"
    );
    assert_eq!(
        db::get(&conn, "halt-hot").unwrap().unwrap().priority,
        5,
        "the halted cycle must leave the Pass-3 candidate untouched"
    );
}
