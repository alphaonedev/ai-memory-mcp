// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Targeted unit tests lifting `autonomy.rs` and `autonomy/llm.rs` coverage.

use super::*;
use crate::autonomy::llm::note_rollback_write;
use crate::llm::OllamaClient;

#[test]
fn autonomy_llm_default_and_ollama_delegates_cover_trait_surface() {
    let stub = StubLlm::new("summary");
    assert_eq!(
        stub.summarize_memories_grounded(Some("ai:owner"), &[("t".into(), "c".into())])
            .unwrap(),
        "summary"
    );
    assert!(stub.classify_kind("title", "content").unwrap().is_none());

    // Point at a closed loopback port so every delegation method executes its
    // real body without touching the network or relying on a live daemon.
    let client =
        OllamaClient::new_with_url_no_health_check("http://127.0.0.1:1", "test-model").unwrap();
    let _ = AutonomyLlm::auto_tag(&client, "title", "content");
    let _ = AutonomyLlm::detect_contradiction(&client, "alpha", "beta");
    let _ = AutonomyLlm::summarize_memories(&client, &[("t".into(), "c".into())]);
    let _ = AutonomyLlm::summarize_memories_grounded(
        &client,
        Some("ai:owner"),
        &[("t".into(), "c".into())],
    );
    let _ = AutonomyLlm::classify_kind(&client, "title", "content");
}

#[test]
fn rollback_entry_action_tags_and_note_rollback_write_failure_halt() {
    let m = sample_mem("m1", "ns", "t1", "body", Tier::Mid);
    assert_eq!(
        RollbackEntry::Consolidate {
            originals: vec![m.clone()],
            result_id: "res".into(),
        }
        .action_tag(),
        crate::audit::OP_CONSOLIDATE
    );
    assert_eq!(
        RollbackEntry::Forget {
            snapshot: m.clone(),
        }
        .action_tag(),
        "forget"
    );
    assert_eq!(
        RollbackEntry::PriorityAdjust {
            memory_id: "m1".into(),
            before: 3,
            after: 5,
        }
        .action_tag(),
        "priority_adjust"
    );
    assert_eq!(
        RollbackEntry::ConserveContradiction {
            loser_id: "l".into(),
            winner_id: "w".into(),
            canonical_src: "l".into(),
            canonical_tgt: "w".into(),
        }
        .action_tag(),
        "conserve_contradiction"
    );

    let (_tmp, conn) = setup_conn();
    let entry = RollbackEntry::Forget { snapshot: m };
    let mut dry_report = AutonomyPassReport::default();
    assert!(note_rollback_write(&conn, &entry, true, &mut dry_report));
    assert_eq!(dry_report.rollback_entries_simulated, 1);
    assert_eq!(dry_report.rollback_entries_written, 0);

    let mut ok_report = AutonomyPassReport::default();
    assert!(note_rollback_write(&conn, &entry, false, &mut ok_report));
    assert_eq!(ok_report.rollback_entries_written, 1);
    assert!(!ok_report.rollback_log_degraded);

    conn.execute_batch(
        "CREATE TRIGGER block_rollback_ins BEFORE INSERT ON memories \
         WHEN NEW.namespace LIKE '_curator/rollback%' \
         BEGIN SELECT RAISE(ABORT, 'rollback storage full'); END;",
    )
    .unwrap();
    let mut fail_report = AutonomyPassReport::default();
    assert!(!note_rollback_write(&conn, &entry, false, &mut fail_report));
    assert!(fail_report.rollback_log_degraded);
    assert!(
        fail_report
            .errors
            .iter()
            .any(|e| e.contains("rollback storage full"))
    );
    assert!(
        fail_report
            .errors
            .iter()
            .any(|e| e.contains("autonomy passes halted"))
    );
}

#[test]
fn run_autonomy_passes_halts_on_write_ahead_failure_and_records_pass_errors() {
    let (_tmp, conn) = setup_conn();
    // Create two identical-keyword memories with high-cosine embeddings so two
    // clusters form or one cluster fails write-ahead.
    let shared = "alpha beta gamma delta epsilon zeta eta theta";
    let mut a1 = sample_mem("wa-a1", "ns1", "t-a1", shared, Tier::Mid);
    let mut a2 = sample_mem("wa-a2", "ns1", "t-a2", shared, Tier::Mid);
    let mut b1 = sample_mem("wa-b1", "ns2", "t-b1", shared, Tier::Mid);
    let mut b2 = sample_mem("wa-b2", "ns2", "t-b2", shared, Tier::Mid);
    let old = (chrono::Utc::now() - chrono::Duration::days(120)).to_rfc3339();
    a1.last_accessed_at = Some(old.clone());
    a2.last_accessed_at = Some(old.clone());
    b1.last_accessed_at = Some(old.clone());
    b2.last_accessed_at = Some(old);
    a1.priority = 7;
    a2.priority = 7;
    for m in [&a1, &a2, &b1, &b2] {
        db::insert(&conn, m).unwrap();
        db::set_embedding(
            &conn,
            &m.id,
            &synth_emb(&[1.0, 0.0, 0.0]),
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
    }

    // Block rollback writes so Pass 1 halts on ROLLBACK_WRITE_AHEAD_FAILED and
    // skips the second cluster (covers lines 191, 222-231).
    conn.execute_batch(
        "CREATE TRIGGER block_wa_rollback BEFORE INSERT ON memories \
         WHEN NEW.namespace LIKE '_curator/rollback%' \
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .unwrap();
    let llm = StubLlm::new("merged");
    let report = run_autonomy_passes(&conn, &llm, &[a1, a2, b1, b2], false, false, 10, None);
    assert!(report.rollback_log_degraded);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains(ROLLBACK_WRITE_AHEAD_FAILED))
    );

    // Drop the rollback trigger and trigger priority-feedback pass (Pass 3) +
    // Pass 2 forget error (via trigger blocking memory_links insert).
    conn.execute_batch(
        "DROP TRIGGER block_wa_rollback; \
         CREATE TRIGGER block_link_ins BEFORE INSERT ON memory_links \
         BEGIN SELECT RAISE(ABORT, 'link insert failed'); END;",
    )
    .unwrap();
    let mut c_old = sample_mem("pf-old", "pf", "old title", "unique one", Tier::Mid);
    let mut c_new = sample_mem("pf-new", "pf", "new title", "unique two", Tier::Mid);
    let earlier = (chrono::Utc::now() - chrono::Duration::days(120)).to_rfc3339();
    c_old.updated_at = earlier.clone();
    c_old.created_at = earlier.clone();
    c_old.last_accessed_at = Some(earlier);
    c_old.priority = 6;
    c_new.metadata = serde_json::json!({
        "agent_id": "ai:test",
        (field_names::CONFIRMED_CONTRADICTIONS): ["pf-old"],
    });
    db::insert(&conn, &c_old).unwrap();
    db::insert(&conn, &c_new).unwrap();
    let report2 = run_autonomy_passes(&conn, &llm, &[c_old, c_new], false, true, 10, None);
    assert!(
        report2.errors.iter().any(|e| e.contains("forget failed:")),
        "expected forget error, got {:?}",
        report2.errors
    );
    assert!(report2.priority_adjustments >= 1);

    // Block UPDATE on memories to hit Pass 3 error path (line 263).
    conn.execute_batch("DROP TRIGGER block_link_ins;").unwrap();
    let mut pf_err = sample_mem("pf-err", "pf2", "err title", "err body", Tier::Mid);
    pf_err.priority = 6;
    pf_err.last_accessed_at = Some((chrono::Utc::now() - chrono::Duration::days(120)).to_rfc3339());
    db::insert(&conn, &pf_err).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER block_mem_upd BEFORE UPDATE ON memories \
         WHEN NEW.id = 'pf-err' \
         BEGIN SELECT RAISE(ABORT, 'update denied'); END;",
    )
    .unwrap();
    let report3 = run_autonomy_passes(&conn, &llm, &[pf_err], false, true, 10, None);
    assert!(
        report3
            .errors
            .iter()
            .any(|e| e.contains("priority feedback failed:")),
        "expected priority error, got {:?}",
        report3.errors
    );
}

#[test]
fn forget_if_superseded_reentry_gates_skip_stale_and_fresh_conserved() {
    let (_tmp, conn) = setup_conn();
    let mut bearer_conserved = sample_mem("fg-1", "ns", "fg1", "body", Tier::Mid);
    bearer_conserved.metadata = serde_json::json!({
        "agent_id": "ai:test",
        (field_names::CONFIRMED_CONTRADICTIONS): ["fg-2"],
        (field_names::CONTRADICTION_CONSERVED): true,
    });
    let other = sample_mem("fg-2", "ns", "fg2", "body", Tier::Mid);
    assert!(
        forget_if_superseded(
            &conn,
            &bearer_conserved,
            &[bearer_conserved.clone(), other.clone()],
            true,
            None,
        )
        .unwrap()
        .is_none()
    );

    // Stale snapshot claims loser is NOT conserved, while DB row IS conserved.
    let mut stale_loser = sample_mem("fg-loser", "ns", "loser", "body", Tier::Mid);
    let mut fresh_loser = stale_loser.clone();
    fresh_loser.metadata = serde_json::json!({
        "agent_id": "ai:test",
        (field_names::CONTRADICTION_CONSERVED): true,
    });
    let earlier = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
    stale_loser.updated_at = earlier.clone();
    fresh_loser.updated_at = earlier;
    let mut winner = sample_mem("fg-win", "ns", "winner", "body", Tier::Mid);
    winner.metadata = serde_json::json!({
        "agent_id": "ai:test",
        (field_names::CONFIRMED_CONTRADICTIONS): ["fg-loser"],
    });
    db::insert(&conn, &fresh_loser).unwrap();
    db::insert(&conn, &winner).unwrap();
    assert!(
        forget_if_superseded(&conn, &winner, &[stale_loser, winner.clone()], false, None,)
            .unwrap()
            .is_none()
    );
}

#[test]
fn reverse_rollback_entry_refuses_unverifiable_and_divergent_rows() {
    let (_tmp, conn) = setup_conn();
    // Consolidate & Forget: AFTER INSERT trigger marks restored row quarantined
    // so filtered db::get returns None -> UNVERIFIABLE_AFTER_WRITE.
    conn.execute_batch(
        "CREATE TRIGGER quarantine_on_ins AFTER INSERT ON memories \
         WHEN NEW.id IN ('uv-c', 'uv-f') \
         BEGIN UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = NEW.id; END;",
    )
    .unwrap();
    let mc = sample_mem("uv-c", "uv", "title-c", "body", Tier::Long);
    let err_c = reverse_rollback_entry(
        &conn,
        &RollbackEntry::Consolidate {
            originals: vec![mc],
            result_id: "uv-summary".into(),
        },
    )
    .expect_err("quarantined consolidate restore must refuse");
    assert!(format!("{err_c:#}").contains("UNVERIFIABLE"));

    let mf = sample_mem("uv-f", "uv", "title-f", "body", Tier::Long);
    let err_f = reverse_rollback_entry(&conn, &RollbackEntry::Forget { snapshot: mf })
        .expect_err("quarantined forget restore must refuse");
    assert!(format!("{err_f:#}").contains("UNVERIFIABLE"));

    // PriorityAdjust: trigger quarantines row on update -> UNVERIFIABLE.
    let mut mpq = sample_mem("uv-pq", "uv", "title-pq", "body", Tier::Long);
    mpq.priority = 8;
    db::insert(&conn, &mpq).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER quarantine_on_upd AFTER UPDATE ON memories \
         WHEN NEW.id = 'uv-pq' \
         BEGIN UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = NEW.id; END;",
    )
    .unwrap();
    let err_pq = reverse_rollback_entry(
        &conn,
        &RollbackEntry::PriorityAdjust {
            memory_id: "uv-pq".into(),
            before: 2,
            after: 8,
        },
    )
    .expect_err("quarantined priority rollback must refuse");
    assert!(format!("{err_pq:#}").contains("UNVERIFIABLE"));

    // PriorityAdjust: trigger overwrites priority -> mismatch refusal.
    let mut mpm = sample_mem("uv-pm", "uv", "title-pm", "body", Tier::Long);
    mpm.priority = 8;
    db::insert(&conn, &mpm).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER force_prio AFTER UPDATE ON memories \
         WHEN NEW.id = 'uv-pm' AND NEW.priority = 2 \
         BEGIN UPDATE memories SET priority = 9 WHERE id = NEW.id; END;",
    )
    .unwrap();
    let err_pm = reverse_rollback_entry(
        &conn,
        &RollbackEntry::PriorityAdjust {
            memory_id: "uv-pm".into(),
            before: 2,
            after: 8,
        },
    )
    .expect_err("divergent priority must refuse");
    assert!(format!("{err_pm:#}").contains("priority is 9"));

    // ConserveContradiction: trigger keeps marker key set -> refusal.
    let mut mcons = sample_mem("uv-cons", "uv", "title-cons", "body", Tier::Long);
    mcons.metadata = serde_json::json!({
        "agent_id": "ai:test",
        (field_names::CONTRADICTION_CONSERVED): true,
    });
    db::insert(&conn, &mcons).unwrap();
    let kept_meta = mcons.metadata.to_string().replace('\'', "''");
    conn.execute_batch(&format!(
        "CREATE TRIGGER keep_marker AFTER UPDATE ON memories \
         WHEN NEW.id = 'uv-cons' \
         BEGIN UPDATE memories SET metadata = '{kept_meta}' WHERE id = NEW.id; END;"
    ))
    .unwrap();
    let err_cons = reverse_rollback_entry(
        &conn,
        &RollbackEntry::ConserveContradiction {
            loser_id: "uv-cons".into(),
            winner_id: "w".into(),
            canonical_src: "uv-cons".into(),
            canonical_tgt: "w".into(),
        },
    )
    .expect_err("leftover marker must refuse");
    assert!(format!("{err_cons:#}").contains("marker key"));
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn reverse_rollback_entry_store_covers_error_and_divergence_arms() {
    use crate::store::MemoryStoreCore as _;
    let (tmp, conn) = setup_conn();
    let db_path = tmp.path().to_path_buf();
    conn.execute_batch(
        "CREATE TRIGGER st_block_ins BEFORE INSERT ON memories \
         WHEN NEW.id = 'st-err' \
         BEGIN SELECT RAISE(ABORT, 'store insert boom'); END; \
         CREATE TRIGGER st_quar_ins AFTER INSERT ON memories \
         WHEN NEW.id = 'st-uv' \
         BEGIN UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = NEW.id; END; \
         CREATE TRIGGER st_block_del BEFORE DELETE ON memories \
         WHEN NEW.id = 'st-del-boom' \
         BEGIN SELECT RAISE(ABORT, 'store delete boom'); END; \
         CREATE TRIGGER st_force_prio AFTER UPDATE ON memories \
         WHEN NEW.id = 'st-prio-div' AND NEW.priority = 2 \
         BEGIN UPDATE memories SET priority = 9 WHERE id = NEW.id; END;",
    )
    .unwrap();
    drop(conn);

    let store = crate::store::sqlite::SqliteStore::open(&db_path).expect("open sqlite store");
    let ctx = crate::store::CallerContext::for_agent("ai:owner".to_string());

    // restore_snapshot non-Conflict error (line 746).
    let m_err = sample_mem("st-err", "st", "t-err", "body", Tier::Long);
    assert!(
        reverse_rollback_entry_store(&store, &ctx, &RollbackEntry::Forget { snapshot: m_err })
            .await
            .is_err()
    );

    // restore_snapshot NotFound read-back -> UNVERIFIABLE (lines 753-758).
    let m_uv = sample_mem("st-uv", "st", "t-uv", "body", Tier::Long);
    let err = reverse_rollback_entry_store(&store, &ctx, &RollbackEntry::Forget { snapshot: m_uv })
        .await
        .expect_err("quarantined store restore must refuse");
    assert!(format!("{err:#}").contains("UNVERIFIABLE"));

    // Consolidate delete error (line 778).
    let mut sum = sample_mem("st-del-boom", "st", "t-sum", "body", Tier::Long);
    sum.metadata = serde_json::json!({"agent_id": "ai:owner"});
    store.store(&ctx, &sum).await.unwrap();
    assert!(
        reverse_rollback_entry_store(
            &store,
            &ctx,
            &RollbackEntry::Consolidate {
                originals: vec![],
                result_id: "st-del-boom".into(),
            },
        )
        .await
        .is_err()
    );

    // PriorityAdjust divergent read-back (lines 836-843).
    let mut m_div = sample_mem("st-prio-div", "st", "t-div", "body", Tier::Long);
    m_div.priority = 8;
    m_div.metadata = serde_json::json!({"agent_id": "ai:owner"});
    store.store(&ctx, &m_div).await.unwrap();
    let err_div = reverse_rollback_entry_store(
        &store,
        &ctx,
        &RollbackEntry::PriorityAdjust {
            memory_id: "st-prio-div".into(),
            before: 2,
            after: 8,
        },
    )
    .await
    .expect_err("divergent store priority must refuse");
    assert!(format!("{err_div:#}").contains("priority is 9"));

    // PriorityAdjust unverifiable read-back (lines 844-848).
    let mut m_puv = sample_mem("st-prio-uv", "st", "t-puv", "body", Tier::Long);
    m_puv.priority = 8;
    m_puv.metadata = serde_json::json!({"agent_id": "ai:owner"});
    store.store(&ctx, &m_puv).await.unwrap();
    let conn_puv = db::open(&db_path).unwrap();
    conn_puv
        .execute_batch(
            "CREATE TRIGGER st_quar_upd AFTER UPDATE ON memories \
             WHEN NEW.id = 'st-prio-uv' \
             BEGIN UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = NEW.id; END;",
        )
        .unwrap();
    drop(conn_puv);
    let err_puv = reverse_rollback_entry_store(
        &store,
        &ctx,
        &RollbackEntry::PriorityAdjust {
            memory_id: "st-prio-uv".into(),
            before: 2,
            after: 8,
        },
    )
    .await
    .expect_err("quarantined store priority must refuse");
    assert!(format!("{err_puv:#}").contains("UNVERIFIABLE"));

    // ConserveContradiction unverifiable read-back (lines 909-914).
    let mut m_cuv = sample_mem("st-cons-uv", "st", "t-cuv", "body", Tier::Long);
    m_cuv.metadata = serde_json::json!({
        "agent_id": "ai:owner",
        (field_names::CONTRADICTION_CONSERVED): true,
    });
    store.store(&ctx, &m_cuv).await.unwrap();
    let conn2 = db::open(&db_path).unwrap();
    conn2
        .execute_batch(
            "CREATE TRIGGER st_cons_quar AFTER UPDATE ON memories \
             WHEN NEW.id = 'st-cons-uv' \
             BEGIN UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = NEW.id; END;",
        )
        .unwrap();
    drop(conn2);
    let err_cuv = reverse_rollback_entry_store(
        &store,
        &ctx,
        &RollbackEntry::ConserveContradiction {
            loser_id: "st-cons-uv".into(),
            winner_id: "w".into(),
            canonical_src: "st-cons-uv".into(),
            canonical_tgt: "w".into(),
        },
    )
    .await
    .expect_err("quarantined conserve read-back must refuse");
    assert!(format!("{err_cuv:#}").contains("UNVERIFIABLE"));
}
