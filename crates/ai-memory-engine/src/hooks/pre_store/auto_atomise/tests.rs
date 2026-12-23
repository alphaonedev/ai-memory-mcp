// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// ---------------------------------------------------------------------------
// Unit tests — exercise the policy-resolution + threshold + disposition
// logic with an injected mock curator. There is NO process-global to
// serialise against any more (#2983), so every test here is
// self-contained and order-independent — which is exactly why the old
// `known.contains(&tag)` / `dispatch_unset || policy_disabled` hedges
// (that the OnceLock forced) are GONE.
// ---------------------------------------------------------------------------

use super::*;
use crate::atomisation::AtomiserConfig;
use crate::atomisation::curator::{Atom, Curator, CuratorError};
use crate::config::FeatureTier;
use crate::models::{
    ApproverType, AtomisationPolicy, CorePolicy, GovernanceLevel, GovernancePolicy, Tier,
};
use chrono::Utc;
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use tempfile::TempDir;

fn fresh_db() -> (Connection, TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ai-memory.db");
    let conn = db::open(&path).unwrap();
    (conn, dir, path)
}

fn make_memory(ns: &str, content: &str) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: ns.to_string(),
        title: format!("title-{}", uuid::Uuid::new_v4().simple()),
        content: content.to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: serde_json::json!({"agent_id": "ai:test"}),
        ..Default::default()
    }
}

fn seed_policy(conn: &Connection, ns: &str, policy: GovernancePolicy) {
    let now = Utc::now().to_rfc3339();
    let gov_metadata = serde_json::json!({
        "agent_id": "ai:test",
        "governance": serde_json::to_value(&policy).unwrap(),
    });
    let std_mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("__standard_{ns}"),
        content: "standard".into(),
        created_at: now.clone(),
        updated_at: now,
        metadata: gov_metadata,
        ..Default::default()
    };
    let std_id = db::insert(conn, &std_mem).unwrap();
    db::set_namespace_standard(conn, ns, &std_id, None).unwrap();
}

fn opt_in_policy(mode: Option<AutoAtomiseMode>) -> GovernancePolicy {
    GovernancePolicy {
        core: CorePolicy {
            write: GovernanceLevel::Any,
            promote: GovernanceLevel::Any,
            delete: GovernanceLevel::Owner,
            approver: ApproverType::Human,
            inherit: true,
            max_reflection_depth: None,
            required_scope: None,
        },
        atomisation: AtomisationPolicy {
            auto_atomise: Some(true),
            auto_atomise_threshold_cl100k: Some(50),
            auto_atomise_max_atom_tokens: Some(20),
            auto_atomise_max_retries: None,
            auto_atomise_mode: mode,
        },
        ..Default::default()
    }
}

struct SeqCurator {
    responses: StdMutex<Vec<Result<Vec<Atom>, CuratorError>>>,
}
impl SeqCurator {
    fn new(responses: Vec<Result<Vec<Atom>, CuratorError>>) -> Self {
        Self {
            responses: StdMutex::new(responses),
        }
    }
}
impl Curator for SeqCurator {
    fn decompose(
        &self,
        _body: &str,
        _max_atom_tokens: u32,
        _max_retries: u32,
    ) -> Result<Vec<Atom>, CuratorError> {
        let mut rs = self.responses.lock().unwrap();
        if rs.is_empty() {
            return Err(CuratorError::LlmUnavailable("seq exhausted".into()));
        }
        rs.remove(0)
    }
}

fn atomiser_with(curator: Box<dyn Curator>, tier: FeatureTier) -> Atomiser {
    Atomiser::new(curator, None, AtomiserConfig::default(), tier)
}

fn two_atom_atomiser() -> Arc<Atomiser> {
    Arc::new(atomiser_with(
        Box::new(SeqCurator::new(vec![Ok(vec![
            Atom {
                text: "first atomic proposition".into(),
            },
            Atom {
                text: "second atomic proposition".into(),
            },
        ])])),
        FeatureTier::Smart,
    ))
}

fn big_body() -> String {
    "proposition token padding here. ".repeat(400)
}

#[test]
fn off_mode_reports_off_and_policy_disabled() {
    let (conn, _dir, path) = fresh_db();
    let mem = make_memory("off-ns", "hi");
    let d = run_auto_atomise(
        &conn,
        &path,
        &mem,
        &mem.id,
        "ai:test",
        AutoAtomiseMode::Off,
        &db::resolve_governance_policy_for_optional_feature(&conn, &mem.namespace),
        AtomiseWiring::default(),
    );
    assert_eq!(d.mode_ran, AutoAtomiseMode::Off);
    assert_eq!(d.outcome, OUTCOME_SKIPPED_POLICY_DISABLED);
    assert!(d.reason.is_none());
}

#[test]
fn no_curator_reports_skipped_no_curator_not_a_wiring_state() {
    // #2985 — the distinct outcome token. Pre-#2983 this was
    // conflated with the (now-deleted) `skipped_dispatch_unset`.
    let (conn, _dir, path) = fresh_db();
    seed_policy(&conn, "nc-ns", opt_in_policy(None));
    let mem = make_memory("nc-ns", &big_body());
    let d = run_auto_atomise(
        &conn,
        &path,
        &mem,
        &mem.id,
        "ai:test",
        AutoAtomiseMode::Deferred,
        &db::resolve_governance_policy_for_optional_feature(&conn, &mem.namespace),
        AtomiseWiring::default(),
    );
    assert_eq!(d.outcome, OUTCOME_SKIPPED_NO_CURATOR);
    assert_eq!(d.mode_ran, AutoAtomiseMode::Off);
    assert_eq!(d.mode_configured, AutoAtomiseMode::Deferred);
    assert_eq!(d.reason, Some(REASON_NO_CURATOR));
}

#[test]
fn under_threshold_keeps_the_configured_mode_label() {
    let (conn, _dir, path) = fresh_db();
    seed_policy(&conn, "small-ns", opt_in_policy(None));
    let atomiser = two_atom_atomiser();
    let mem = make_memory("small-ns", "hi");
    let d = run_auto_atomise(
        &conn,
        &path,
        &mem,
        &mem.id,
        "ai:test",
        AutoAtomiseMode::Deferred,
        &db::resolve_governance_policy_for_optional_feature(&conn, &mem.namespace),
        AtomiseWiring::new(Some(&atomiser), None),
    );
    assert_eq!(d.outcome, OUTCOME_SKIPPED_UNDER_THRESHOLD);
    assert_eq!(d.mode_ran, AutoAtomiseMode::Deferred);
    assert!(d.reason.is_none());
}

#[test]
fn synchronous_mode_with_injected_curator_atomises_deterministically() {
    // The whole point of abolishing the process-global: this test
    // asserts an EXACT outcome, not a `known.contains(&tag)` hedge.
    let (conn, _dir, path) = fresh_db();
    seed_policy(
        &conn,
        "sync-ns",
        opt_in_policy(Some(AutoAtomiseMode::Synchronous)),
    );
    let atomiser = two_atom_atomiser();
    let mem = make_memory("sync-ns", &big_body());
    let id = db::insert(&conn, &mem).unwrap();
    let d = run_auto_atomise(
        &conn,
        &path,
        &mem,
        &id,
        "ai:test",
        AutoAtomiseMode::Synchronous,
        &db::resolve_governance_policy_for_optional_feature(&conn, &mem.namespace),
        AtomiseWiring::new(Some(&atomiser), None),
    );
    assert_eq!(d.outcome, OUTCOME_ATOMISED, "disposition: {d:?}");
    assert_eq!(d.mode_ran, AutoAtomiseMode::Synchronous);
    assert!(d.reason.is_none());
    let atoms: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE atom_of = ?1",
            rusqlite::params![&id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(atoms, 2, "the injected curator's two atoms must land");
}

#[test]
fn deferred_without_a_queue_degrades_honestly() {
    let (conn, _dir, path) = fresh_db();
    seed_policy(&conn, "noq-ns", opt_in_policy(None));
    let atomiser = two_atom_atomiser();
    let mem = make_memory("noq-ns", &big_body());
    let id = db::insert(&conn, &mem).unwrap();
    let d = run_auto_atomise(
        &conn,
        &path,
        &mem,
        &id,
        "ai:test",
        AutoAtomiseMode::Deferred,
        &db::resolve_governance_policy_for_optional_feature(&conn, &mem.namespace),
        AtomiseWiring::new(Some(&atomiser), None),
    );
    assert_eq!(d.outcome, OUTCOME_SKIPPED_QUEUE_FULL);
    assert_eq!(d.mode_ran, AutoAtomiseMode::Off);
    assert_eq!(d.mode_configured, AutoAtomiseMode::Deferred);
    assert_eq!(d.reason, Some(REASON_QUEUE_FULL));
}

#[test]
fn disposition_merges_mode_on_every_branch() {
    let mut v = serde_json::json!({});
    AtomiseDisposition::ran(AutoAtomiseMode::Off, OUTCOME_SKIPPED_POLICY_DISABLED)
        .merge_into_response(&mut v);
    assert_eq!(v[FIELD_ATOMISE_MODE], "off");
    assert_eq!(v[FIELD_ATOMISE_OUTCOME], OUTCOME_SKIPPED_POLICY_DISABLED);
    assert!(v.get(FIELD_ATOMISE_MODE_CONFIGURED).is_none());

    let mut v2 = serde_json::json!({});
    AtomiseDisposition::diverged(
        AutoAtomiseMode::Deferred,
        AutoAtomiseMode::Synchronous,
        REASON_DEFERRED_ON_HTTP,
        OUTCOME_QUEUED,
    )
    .merge_into_response(&mut v2);
    assert_eq!(v2[FIELD_ATOMISE_MODE], "deferred");
    assert_eq!(v2[FIELD_ATOMISE_MODE_CONFIGURED], "synchronous");
    assert_eq!(v2[FIELD_ATOMISE_MODE_REASON], REASON_DEFERRED_ON_HTTP);
    assert_eq!(v2[FIELD_ATOMISE_OUTCOME], OUTCOME_QUEUED);
}

#[test]
fn namespaces_requesting_auto_atomise_finds_the_opt_in() {
    let (conn, _dir, _path) = fresh_db();
    seed_policy(
        &conn,
        "batman-ns",
        opt_in_policy(Some(AutoAtomiseMode::Synchronous)),
    );
    let found = namespaces_requesting_auto_atomise(&conn);
    assert!(
        found.iter().any(|n| n == "batman-ns"),
        "expected batman-ns in {found:?}"
    );
}

#[test]
fn namespaces_requesting_auto_atomise_is_empty_without_opt_in() {
    let (conn, _dir, _path) = fresh_db();
    assert!(namespaces_requesting_auto_atomise(&conn).is_empty());
}

#[test]
fn run_deferred_atomise_db_open_failure_is_swallowed() {
    let (_conn, dir, _path) = fresh_db();
    let file_as_parent = dir.path().join("not-a-dir");
    std::fs::write(&file_as_parent, b"x").unwrap();
    let bad_path = file_as_parent.join("child.db");
    let atomiser = atomiser_with(Box::new(SeqCurator::new(vec![])), FeatureTier::Smart);
    run_deferred_atomise(&bad_path, &atomiser, "mem-x", 200, "ai:test");
}

#[test]
fn run_deferred_atomise_success_arm_lands_atoms() {
    let (conn, _dir, path) = fresh_db();
    let mem = make_memory("ns-ok", &big_body());
    let id = db::insert(&conn, &mem).unwrap();
    drop(conn);
    let atomiser = two_atom_atomiser();
    run_deferred_atomise(&path, &atomiser, &id, 50, "ai:test");
    let conn2 = db::open(&path).unwrap();
    let atom_count: i64 = conn2
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE atom_of = ?1",
            rusqlite::params![&id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    assert_eq!(atom_count, 2, "expected the two mock atoms");
}

#[test]
fn run_deferred_atomise_not_found_and_tier_locked_arms_are_swallowed() {
    let (conn, _dir, path) = fresh_db();
    let atomiser = atomiser_with(Box::new(SeqCurator::new(vec![])), FeatureTier::Smart);
    run_deferred_atomise(&path, &atomiser, "no-such-id", 200, "ai:test");

    let mem = make_memory("ns-tier", &big_body());
    let id = db::insert(&conn, &mem).unwrap();
    drop(conn);
    let keyword = atomiser_with(Box::new(SeqCurator::new(vec![])), FeatureTier::Keyword);
    run_deferred_atomise(&path, &keyword, &id, 50, "ai:test");
}

#[test]
fn maybe_enqueue_legacy_shape_reports_under_threshold() {
    let (conn, _dir, path) = fresh_db();
    seed_policy(&conn, "legacy-ns", opt_in_policy(None));
    let atomiser = two_atom_atomiser();
    let small = make_memory("legacy-ns", "hi");
    let id = db::insert(&conn, &small).unwrap();
    let outcome = maybe_enqueue_auto_atomise(
        &conn,
        &path,
        &small,
        &id,
        "ai:test",
        AtomiseWiring::new(Some(&atomiser), None),
    );
    match outcome {
        AutoAtomisationOutcome::UnderThreshold { threshold, .. } => assert_eq!(threshold, 50),
        other => panic!("expected UnderThreshold, got {other:?}"),
    }
}

#[test]
fn wiring_debug_redacts_the_atomiser() {
    let atomiser = two_atom_atomiser();
    let w = AtomiseWiring::new(Some(&atomiser), None);
    let s = format!("{w:?}");
    assert!(s.contains("AtomiseWiring"));
    assert!(s.contains("<Arc<Atomiser>>"));
    assert!(w.has_curator());
    assert!(!AtomiseWiring::default().has_curator());
}

#[test]
fn owned_wiring_borrows_back() {
    let owned = OwnedAtomiseWiring {
        atomiser: Some(two_atom_atomiser()),
        queue: None,
    };
    assert!(owned.as_wiring().has_curator());
    assert!(!OwnedAtomiseWiring::default().as_wiring().has_curator());
}

#[test]
fn deferred_queue_full_degrades_honestly() {
    let (conn, _dir, path) = fresh_db();
    seed_policy(&conn, "full-ns", opt_in_policy(None));
    let atomiser = two_atom_atomiser();
    let mem = make_memory("full-ns", &big_body());
    let id = db::insert(&conn, &mem).unwrap();

    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(StdMutex::new(release_rx));
    let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
    let started_tx = Arc::new(StdMutex::new(Some(started_tx)));
    let (queue, handle) = crate::background::atomise_worker::spawn_joinable(Arc::new(move || {
        if let Some(tx) = started_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let _ = release_rx.lock().unwrap().recv();
        None
    }))
    .expect("spawn blocked atomise worker");

    let dummy_job = AtomiseJob {
        db_path: path.clone(),
        memory_id: "filler".into(),
        namespace: "full-ns".into(),
        agent_id: "ai:test".into(),
        max_atom_tokens: 20,
    };
    assert!(queue.try_enqueue(dummy_job.clone()));
    started_rx.recv().expect("worker picked up first job");
    let mut filled = false;
    for _ in 0..1024 {
        if !queue.try_enqueue(dummy_job.clone()) {
            filled = true;
            break;
        }
    }
    assert!(filled, "bounded queue must fill while worker is blocked");

    let d = run_auto_atomise(
        &conn,
        &path,
        &mem,
        &id,
        "ai:test",
        AutoAtomiseMode::Deferred,
        &db::resolve_governance_policy_for_optional_feature(&conn, &mem.namespace),
        AtomiseWiring::new(Some(&atomiser), Some(&queue)),
    );
    assert_eq!(d.outcome, OUTCOME_SKIPPED_QUEUE_FULL);
    assert_eq!(d.mode_ran, AutoAtomiseMode::Off);
    assert_eq!(d.mode_configured, AutoAtomiseMode::Deferred);
    assert_eq!(d.reason, Some(REASON_QUEUE_FULL));

    drop(release_tx);
    drop(queue);
    handle.join().expect("worker exits cleanly after release");
}

#[test]
fn run_synchronous_auto_atomise_covers_skip_and_error_arms() {
    let (conn, _dir, _path) = fresh_db();

    let small = make_memory("sync-arms", "tiny");
    let small_id = db::insert(&conn, &small).unwrap();
    let empty_atomiser = atomiser_with(
        Box::new(SeqCurator::new(vec![Ok(vec![])])),
        FeatureTier::Smart,
    );
    assert_eq!(
        run_synchronous_auto_atomise(&conn, &empty_atomiser, &small_id, 500, "ai:test", 0),
        OUTCOME_SKIPPED_SOURCE_TOO_SMALL
    );

    let big = make_memory("sync-arms", &big_body());
    let big_id = db::insert(&conn, &big).unwrap();
    let ok_atomiser = two_atom_atomiser();
    assert_eq!(
        run_synchronous_auto_atomise(&conn, &ok_atomiser, &big_id, 50, "ai:test", 0),
        OUTCOME_ATOMISED
    );
    assert_eq!(
        run_synchronous_auto_atomise(&conn, &ok_atomiser, &big_id, 50, "ai:test", 0),
        OUTCOME_SKIPPED_ALREADY_ATOMISED
    );

    let failing = make_memory("sync-arms", &big_body());
    let failing_id = db::insert(&conn, &failing).unwrap();
    let fail_atomiser = atomiser_with(Box::new(SeqCurator::new(vec![])), FeatureTier::Smart);
    assert_eq!(
        run_synchronous_auto_atomise(&conn, &fail_atomiser, &failing_id, 50, "ai:test", 0),
        OUTCOME_FAILED
    );
}

#[test]
fn run_deferred_atomise_covers_already_small_curator_and_other_error_arms() {
    let (conn, _dir, path) = fresh_db();

    // AlreadyAtomised arm
    let big_done = make_memory("def-arms", &big_body());
    let done_id = db::insert(&conn, &big_done).unwrap();
    let ok_atomiser = two_atom_atomiser();
    assert_eq!(
        run_synchronous_auto_atomise(&conn, &ok_atomiser, &done_id, 50, "ai:test", 0),
        OUTCOME_ATOMISED
    );

    // SourceTooSmall arm
    let tiny = make_memory("def-arms", "hi");
    let tiny_id = db::insert(&conn, &tiny).unwrap();

    // CuratorFailed arm
    let big_fail = make_memory("def-arms", &big_body());
    let fail_id = db::insert(&conn, &big_fail).unwrap();
    drop(conn);

    let fail_atomiser = atomiser_with(Box::new(SeqCurator::new(vec![])), FeatureTier::Smart);
    run_deferred_atomise(&path, &ok_atomiser, &done_id, 50, "ai:test");
    run_deferred_atomise(&path, &fail_atomiser, &tiny_id, 500, "ai:test");
    run_deferred_atomise(&path, &fail_atomiser, &fail_id, 50, "ai:test");

    // Verify post-call DB state: no duplicate/spurious atoms created by skipped/failed arms.
    let conn_check = db::open(&path).unwrap();
    let count_atoms = |anchor: &str| -> i64 {
        conn_check
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE atom_of = ?1",
                rusqlite::params![anchor],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(
        count_atoms(&done_id),
        2,
        "AlreadyAtomised must not duplicate"
    );
    assert_eq!(
        count_atoms(&tiny_id),
        0,
        "SourceTooSmall must create 0 atoms"
    );
    assert_eq!(
        count_atoms(&fail_id),
        0,
        "CuratorFailed must create 0 atoms"
    );

    // Catch-all error arm (DbError via dropped memories table on a separate db)
    let (conn2, _dir2, path2) = fresh_db();
    conn2.execute_batch("DROP TABLE memories;").unwrap();
    drop(conn2);
    run_deferred_atomise(&path2, &fail_atomiser, "any-id", 50, "ai:test");
}

#[test]
fn namespaces_requesting_auto_atomise_caps_at_max_reported() {
    let (conn, _dir, _path) = fresh_db();
    for i in 0..34 {
        seed_policy(
            &conn,
            &format!("cap-ns-{i:02}"),
            opt_in_policy(Some(AutoAtomiseMode::Deferred)),
        );
    }
    let found = namespaces_requesting_auto_atomise(&conn);
    assert_eq!(found.len(), 32, "MAX_REPORTED cap must bound output");
}

#[test]
fn maybe_enqueue_legacy_shape_reports_skipped_without_curator() {
    let (conn, _dir, path) = fresh_db();
    seed_policy(&conn, "legacy-skip-ns", opt_in_policy(None));
    let big = make_memory("legacy-skip-ns", &big_body());
    let id = db::insert(&conn, &big).unwrap();
    let outcome =
        maybe_enqueue_auto_atomise(&conn, &path, &big, &id, "ai:test", AtomiseWiring::default());
    match outcome {
        AutoAtomisationOutcome::Skipped { reason } => {
            assert_eq!(reason, OUTCOME_SKIPPED_NO_CURATOR);
        }
        other => panic!("expected Skipped, got {other:?}"),
    }
}
