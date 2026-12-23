// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Autonomy-budget, persona-sweep, namespace-scope, and persist-guard unit tests.
//!
//! Pure structural split from `src/curator/mod.rs`.

use crate::db;

use super::candidates::namespace_in_scope;
use super::persist::{persist_auto_tags, persist_contradiction};
use super::test_support::{
    FakeOllama, FakeOllamaCfg, make_eligible_memory, ollama_for, seed_reflection_with_entity,
};
use super::{
    AUTONOMY_OP_RESERVE_DIVISOR, CuratorConfig, DEFAULT_MAX_OPS_PER_CYCLE, autonomy_op_reserve,
    run_once,
};

/// v1.0.0 REGRESSION — Pass-1 STARVATION.
///
/// The auto-tag / contradiction loop and the autonomy passes are fed by
/// the SAME `needs_curation` predicate and drew on the same
/// `max_ops_per_cycle` budget, loop first. So whenever the eligible
/// backlog reached the cap the loop consumed all of it and Pass-1
/// consolidation was handed a budget of exactly ZERO — every cycle, and
/// permanently whenever those rows keep yielding empty auto-tags (an
/// empty tag list persists nothing, so the row stays eligible forever).
/// Consolidation would then never run again on a busy corpus, silently:
/// the cycle report looked healthy.
///
/// Backlog of 5 eligible rows against a cap of 4 (one over the cap even
/// before the reserve). The assertions are the two halves of the
/// contract: Pass 1 gets a NON-ZERO budget and actually consolidates,
/// AND the cycle still never exceeds `max_ops_per_cycle` — the reserve is
/// carved out of the cap, never added on top of it.
#[test]
fn run_once_reserves_autonomy_budget_when_autotag_backlog_fills_cap() {
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    // One mergeable near-duplicate pair: `make_eligible_memory` gives both
    // rows identical content (clears the jaccard pre-filter) and aligned
    // embeddings clear the #1774 cosine gate.
    for i in 0..2 {
        let m = make_eligible_memory("starve", &format!("dup-{i}"));
        db::insert(&conn, &m).unwrap();
        db::set_embedding(
            &conn,
            &m.id,
            &[1.0, 0.0],
            &crate::embeddings::embedding_space_fingerprint("test-space"),
        )
        .unwrap();
    }
    // Backlog filler: eligible for auto-tag, but NOT mergeable — with no
    // stored embedding the cosine gate blocks every pair they are in
    // (#1774), so the only cluster available to Pass 1 is the pair above.
    for i in 0..3 {
        let m = make_eligible_memory("starve", &format!("filler-{i}"));
        db::insert(&conn, &m).unwrap();
    }

    let cfg = CuratorConfig {
        max_ops_per_cycle: 4,
        include_namespaces: vec!["starve".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();

    assert_eq!(
        report.memories_eligible, 5,
        "backlog must exceed the cap for this to be the starving case: {report:?}"
    );
    assert!(
        report.autonomy_ops_budget >= 1,
        "Pass 1 must get a non-zero budget even with a cap-filling backlog: {report:?}"
    );
    assert!(
        report.autonomy.clusters_formed >= 1,
        "Pass-1 consolidation must actually run with the reserved budget: {report:?}"
    );
    assert!(
        report.operations_attempted <= cfg.max_ops_per_cycle,
        "the reserve is carved OUT of max_ops_per_cycle, so the documented \
         hard cap must still hold: {report:?}"
    );
    assert!(
        report.operations_skipped_cap >= 1,
        "auto-tag work the reserve deferred must be COUNTED, not dropped: {report:?}"
    );
}

/// The reserve is a share OF the cap, never an addition to it, and it
/// floors at one op so a small-but-splittable cap still reaches Pass 1.
/// A cap of 0 or 1 has nothing to split and reserves nothing (a one-op
/// cycle can only afford the auto-tag loop's first op).
#[test]
fn autonomy_op_reserve_is_a_share_of_the_cap_never_an_addition() {
    assert_eq!(autonomy_op_reserve(0), 0);
    assert_eq!(autonomy_op_reserve(1), 0);
    assert_eq!(autonomy_op_reserve(2), 1, "floors at one op");
    assert_eq!(autonomy_op_reserve(3), 1, "floors at one op");
    assert_eq!(
        autonomy_op_reserve(DEFAULT_MAX_OPS_PER_CYCLE),
        DEFAULT_MAX_OPS_PER_CYCLE / AUTONOMY_OP_RESERVE_DIVISOR
    );
    for cap in [
        0_usize,
        1,
        2,
        3,
        4,
        7,
        99,
        DEFAULT_MAX_OPS_PER_CYCLE,
        10_000,
    ] {
        let reserve = autonomy_op_reserve(cap);
        assert!(
            reserve <= cap,
            "reserve {reserve} must be carved out of cap {cap}, never added on top"
        );
        assert!(
            cap <= 1 || reserve >= 1,
            "a splittable cap {cap} must reserve at least one op for Pass 1"
        );
    }
}

/// Issue #816 — auto-persona sweep generates a signed persona row
/// for an entity that a recent reflection mentions, when the daemon
/// has a signing keypair on disk and the LLM is reachable.
///
/// Pre-#816 the curator path produced no persona work at all (the
/// `personas_generated` counter didn't even exist) — operators had
/// to call `memory_persona_generate` explicitly for every entity.
/// This regression pins the new contract:
///
///   * `report.personas_generated >= 1` after one cycle.
///   * A `__persona_<entity_id>_v1` row exists at the entity's
///     namespace with `metadata.persona.attest_level == "self_signed"`
///     and a 64-byte Ed25519 signature in
///     `metadata.persona.signature`.
///   * Each `derived_from` link the persona writes is also
///     `attest_level = "self_signed"`.
#[test]
fn run_once_persona_sweep_generates_signed_persona_for_new_entity() {
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    // Seed an observation in the test namespace; this is what the
    // reflection will reflect_on. PersonaGenerator pulls reflections
    // via `mentioned_entity_id` not via the source observations,
    // but the reflects_on edge is required for the reflection to
    // be a structurally valid reflection memory.
    let obs = make_eligible_memory("auto-persona-ns", "observation");
    let obs_id = db::insert(&conn, &obs).unwrap();

    // Seed a reflection. Mark it `memory_kind = Reflection` and
    // `reflection_depth = 1` so `is_reflection`-style queries find
    // it, and patch `mentioned_entity_id` post-insert because the
    // public Memory struct doesn't expose that column today
    // (`storage::extract_mentioned_entity_id` populates it from
    // `metadata.entity_mentions` on the real reflect path; the
    // SQL patch here is the test-side equivalent).
    let entity_id = "auto-persona-entity-2026-05-16";
    let mut rfl = make_eligible_memory("auto-persona-ns", "reflection-of-obs");
    rfl.memory_kind = crate::models::MemoryKind::Reflection;
    rfl.reflection_depth = 1;
    rfl.content = "This reflection mentions the entity under test.".to_string();
    let rfl_id = db::insert(&conn, &rfl).unwrap();
    // v0.7.0 #1036 (Agent-3 #7) — test fixture seed. Bumping
    // version here is irrelevant: the test isolates a single
    // reflection row in a fresh in-memory DB; no caller observes
    // the pre-update version, so there's no concurrency contract
    // to violate. Pinned by `tests/non_version_bumping_sites_1036.rs`.
    conn.execute(
        "UPDATE memories SET mentioned_entity_id = ?1 WHERE id = ?2",
        rusqlite::params![entity_id, &rfl_id],
    )
    .unwrap();
    db::create_link(&conn, &rfl_id, &obs_id, "reflects_on").unwrap();

    // Daemon signing keypair — the sweep passes this to
    // PersonaGenerator as the signer so every `derived_from`
    // edge lands `self_signed` and the persona's metadata
    // envelope carries the 64-byte signature.
    let kp = crate::identity::keypair::generate("daemon").unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["auto-persona-ns".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, Some(&kp)).unwrap();

    assert!(
        report.personas_generated >= 1,
        "expected at least one auto-persona generation, report.errors={:?}",
        report.errors
    );

    // Persona row exists and is signed at the artifact level.
    let persona = crate::persona::get_latest_persona(&conn, entity_id, "auto-persona-ns")
        .expect("get_latest_persona failed")
        .expect("persona row must exist after sweep");
    assert_eq!(
        persona.attest_level, "self_signed",
        "persona attest_level must be self_signed (was {:?})",
        persona.attest_level
    );

    // The metadata envelope carries the 64-byte signature.
    let row: String = conn
        .query_row(
            "SELECT metadata FROM memories WHERE id = ?1",
            rusqlite::params![&persona.id],
            |r| r.get(0),
        )
        .unwrap();
    let meta: serde_json::Value = serde_json::from_str(&row).unwrap();
    let sig_b64 = meta
        .get("persona")
        .and_then(|p| p.get("signature"))
        .and_then(|v| v.as_str())
        .expect("metadata.persona.signature missing");
    use base64::Engine;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .expect("signature must be valid base64");
    assert_eq!(
        sig_bytes.len(),
        64,
        "metadata.persona.signature must decode to 64 bytes (got {})",
        sig_bytes.len()
    );

    // Every derived_from link the persona wrote is self_signed.
    let mut stmt = conn
        .prepare(
            "SELECT attest_level, length(signature) \
             FROM memory_links \
             WHERE source_id = ?1 AND relation = 'derived_from'",
        )
        .unwrap();
    let rows: Vec<(String, Option<i64>)> = stmt
        .query_map(rusqlite::params![&persona.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
        })
        .unwrap()
        .map(std::result::Result::unwrap)
        .collect();
    assert!(
        !rows.is_empty(),
        "persona must emit at least one derived_from edge"
    );
    for (attest_level, sig_len) in &rows {
        assert_eq!(
            attest_level, "self_signed",
            "persona derived_from edges must be self_signed"
        );
        assert_eq!(
            sig_len.unwrap_or(0),
            64,
            "persona derived_from signature must be 64 bytes"
        );
    }
}

/// Issue #839 coverage — exercise the persona_sweep `dry_run` branch
/// (curator/mod.rs L479-485). The pre-fix coverage measurement was
/// missing this arm because every persona-sweep regression seeded
/// with `dry_run: false`. The fixture below mirrors
/// `run_once_persona_sweep_generates_signed_persona_for_new_entity`
/// but flips `dry_run = true` so the loop body lands in the
/// dry-run accounting block without invoking the LLM generator.
#[test]
fn run_once_persona_sweep_dry_run_counts_without_writing() {
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);

    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    let obs = make_eligible_memory("dry-persona-ns", "observation");
    let obs_id = db::insert(&conn, &obs).unwrap();

    let entity_id = "dry-persona-entity-2026-05-18";
    let mut rfl = make_eligible_memory("dry-persona-ns", "reflection-of-obs");
    rfl.memory_kind = crate::models::MemoryKind::Reflection;
    rfl.reflection_depth = 1;
    rfl.content = "Dry-run reflection mentions the entity under test.".to_string();
    let rfl_id = db::insert(&conn, &rfl).unwrap();
    // v0.7.0 #1036 (Agent-3 #7) — test fixture seed. Bumping
    // version here is irrelevant: the test isolates a single
    // reflection row in a fresh in-memory DB; no caller observes
    // the pre-update version, so there's no concurrency contract
    // to violate. Pinned by `tests/non_version_bumping_sites_1036.rs`.
    conn.execute(
        "UPDATE memories SET mentioned_entity_id = ?1 WHERE id = ?2",
        rusqlite::params![entity_id, &rfl_id],
    )
    .unwrap();
    db::create_link(&conn, &rfl_id, &obs_id, "reflects_on").unwrap();

    let kp = crate::identity::keypair::generate("daemon").unwrap();

    let cfg = CuratorConfig {
        include_namespaces: vec!["dry-persona-ns".to_string()],
        dry_run: true,
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, Some(&kp)).unwrap();

    // Dry-run accounts the would-be generation.
    assert!(
        report.personas_generated >= 1,
        "dry-run must still count would-be persona generations, errors={:?}",
        report.errors
    );

    // But NO persona row was actually written.
    let persona = crate::persona::get_latest_persona(&conn, entity_id, "dry-persona-ns")
        .expect("get_latest_persona must not error");
    assert!(
        persona.is_none(),
        "dry-run must NOT write a persona row, got: {persona:?}"
    );
}

// -----------------------------------------------------------------
// v1.0.0 curator correctness regressions (ox-alpha review).
// -----------------------------------------------------------------

/// REGRESSION (ox-alpha #1) — `persona_sweep` must honour the
/// operator's `exclude_namespaces`. Pre-fix its scan filtered on the
/// reserved `_`-prefix ONLY, so the sweep wrote SIGNED persona rows
/// into namespaces the operator had explicitly excluded — while
/// `run_size_gc_pass` in the same file filtered correctly. The
/// in-scope namespace is asserted too, so a filter that simply
/// disabled the sweep could not pass this test.
#[test]
fn persona_sweep_honours_exclude_namespaces() {
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    seed_reflection_with_entity(&conn, "persona-kept", "entity-kept");
    seed_reflection_with_entity(&conn, "persona-dropped", "entity-dropped");

    let kp = crate::identity::keypair::generate("daemon").unwrap();
    let cfg = CuratorConfig {
        exclude_namespaces: vec!["persona-dropped".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, Some(&kp)).unwrap();

    assert!(
        crate::persona::get_latest_persona(&conn, "entity-kept", "persona-kept")
            .unwrap()
            .is_some(),
        "in-scope namespace must still get a persona, report.errors={:?}",
        report.errors
    );
    assert!(
        crate::persona::get_latest_persona(&conn, "entity-dropped", "persona-dropped")
            .unwrap()
            .is_none(),
        "excluded namespace must NEVER receive a curator-signed persona row"
    );
    assert_eq!(
        report.personas_generated, 1,
        "exactly one in-scope persona expected, errors={:?}",
        report.errors
    );
}

/// REGRESSION (ox-alpha #1, include half) — with a non-empty
/// `include_namespaces`, `persona_sweep` must touch ONLY the listed
/// namespaces.
#[test]
fn persona_sweep_honours_include_namespaces() {
    let _lineage = crate::test_support::no_lineage_dag_guard();
    let server = FakeOllama::start(FakeOllamaCfg::default());
    let llm = ollama_for(&server);
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    seed_reflection_with_entity(&conn, "persona-in", "entity-in");
    seed_reflection_with_entity(&conn, "persona-out", "entity-out");

    let kp = crate::identity::keypair::generate("daemon").unwrap();
    let cfg = CuratorConfig {
        include_namespaces: vec!["persona-in".to_string()],
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, Some(&kp)).unwrap();

    assert!(
        crate::persona::get_latest_persona(&conn, "entity-in", "persona-in")
            .unwrap()
            .is_some(),
        "included namespace must get a persona, report.errors={:?}",
        report.errors
    );
    assert!(
        crate::persona::get_latest_persona(&conn, "entity-out", "persona-out")
            .unwrap()
            .is_none(),
        "namespace outside include_namespaces must NEVER receive a persona row"
    );
}

/// The single-source namespace-scope predicate every curator pass
/// routes through.
#[test]
fn namespace_in_scope_predicate() {
    let mut cfg = CuratorConfig::default();
    assert!(namespace_in_scope("app", &cfg));
    assert!(
        !namespace_in_scope("_curator/reports", &cfg),
        "reserved namespaces are always out of scope"
    );

    cfg.include_namespaces = vec!["app".to_string()];
    assert!(namespace_in_scope("app", &cfg));
    assert!(!namespace_in_scope("other", &cfg));

    cfg.include_namespaces.clear();
    cfg.exclude_namespaces = vec!["noisy".to_string()];
    assert!(namespace_in_scope("app", &cfg));
    assert!(!namespace_in_scope("noisy", &cfg));

    // Exclude wins over include for the same namespace (fail closed).
    cfg.include_namespaces = vec!["noisy".to_string()];
    assert!(!namespace_in_scope("noisy", &cfg));
}

/// REGRESSION (ox-alpha #4) — a row whose `metadata` column holds
/// non-object JSON used to make both persist helpers a SILENT no-op:
/// they wrote the metadata back unchanged, returned `Ok(())`, and let
/// `run_once` increment `auto_tagged` / `contradictions_found`. A lost
/// write must be refused loudly, not self-reported as a success.
#[test]
fn persist_helpers_refuse_non_object_metadata() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    let mut mem = make_eligible_memory("meta-ns", "non-object-metadata");
    mem.metadata = serde_json::json!([1, 2, 3]);
    db::insert(&conn, &mem).unwrap();

    let tag_err = persist_auto_tags(&conn, &mem, &["t".to_string()])
        .expect_err("non-object metadata must be refused, not silently dropped");
    assert!(
        tag_err.to_string().contains("auto_tags"),
        "error must name the refused write: {tag_err}"
    );

    let other = make_eligible_memory("meta-ns", "contradicting-row");
    db::insert(&conn, &other).unwrap();
    let contra_err = persist_contradiction(&conn, &mem, &other)
        .expect_err("non-object metadata must be refused, not silently dropped");
    assert!(
        contra_err.to_string().contains("array"),
        "error must name the offending metadata shape: {contra_err}"
    );

    // An object-metadata row on the same path still succeeds.
    let ok_mem = make_eligible_memory("meta-ns", "object-metadata");
    db::insert(&conn, &ok_mem).unwrap();
    persist_auto_tags(&conn, &ok_mem, &["t".to_string()])
        .expect("object metadata must still persist");
}

#[test]
fn run_once_records_persist_and_adjacent_errors_without_aborting() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();

    // Two eligible rows in the same namespace with non-object metadata so both
    // persist_auto_tags and persist_contradiction fail inside run_once and get
    // recorded into report.errors.
    let mut m1 = make_eligible_memory("err-ns", "bad-meta-1");
    m1.metadata = serde_json::json!([1, 2]);
    let mut m2 = make_eligible_memory("err-ns", "bad-meta-2");
    m2.metadata = serde_json::json!([3, 4]);
    db::insert(&conn, &m1).unwrap();
    db::insert(&conn, &m2).unwrap();

    let server = FakeOllama::start(FakeOllamaCfg {
        tag_response: "alpha\nbeta".to_string(),
        contradiction_answer: "yes".to_string(),
        ..FakeOllamaCfg::default()
    });
    let llm = ollama_for(&server);
    let cfg = CuratorConfig {
        dry_run: false,
        max_ops_per_cycle: 10,
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("auto_tag persist failed")),
        "expected auto_tag persist error in {:?}",
        report.errors
    );
    assert_eq!(report.auto_tagged, 0);

    // Retry with valid tags failing only contradiction persist via trigger on
    // metadata containing "contradictions".
    let tmp2 = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn2 = db::open(tmp2.path()).unwrap();
    let mut a = make_eligible_memory("err-ns", "contra-a");
    a.content = "deployment strategy configuration alpha enabled for production cluster rollout"
        .to_string();
    let mut b = make_eligible_memory("err-ns", "contra-b");
    b.content = "deployment strategy configuration beta disabled for production cluster rollout"
        .to_string();
    db::insert(&conn2, &a).unwrap();
    db::insert(&conn2, &b).unwrap();
    conn2
        .execute_batch(
            "CREATE TRIGGER block_contra_update BEFORE UPDATE ON memories
             WHEN NEW.metadata LIKE '%contradictions%'
             BEGIN
                 SELECT RAISE(ABORT, 'synthetic contra persist failure');
             END;",
        )
        .unwrap();
    let report2 = run_once(&conn2, Some(&llm), &cfg, None).unwrap();
    assert!(
        report2
            .errors
            .iter()
            .any(|e| e.contains("contradiction persist failed")),
        "expected contradiction persist error in {:?}",
        report2.errors
    );
}

#[test]
fn run_daemon_handles_unopenable_schema_ahead_and_gc_paths() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let run_one_shot = |path: std::path::PathBuf| {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let cfg = CuratorConfig {
            interval_secs: 60,
            dry_run: true,
            ..CuratorConfig::default()
        };
        let handle = std::thread::spawn(move || {
            super::run_daemon(path, None, cfg, flag, None, false);
        });
        std::thread::sleep(Duration::from_millis(200));
        shutdown.store(true, Ordering::Relaxed);
        handle.join().expect("daemon thread exited cleanly");
    };

    // 1. Unopenable DB path (parent does not exist).
    let dir = tempfile::tempdir().unwrap();
    run_one_shot(dir.path().join("missing-parent").join("curator.db"));

    // 2. Schema-ahead DB is refused without panicking.
    let ahead_path = dir.path().join("ahead.db");
    {
        let conn = db::open(&ahead_path).unwrap();
        let future_ver = crate::storage::migrations::current_schema_version() + 1;
        conn.execute(
            "UPDATE schema_version SET version = ?1",
            rusqlite::params![future_ver],
        )
        .unwrap();
    }
    run_one_shot(ahead_path);

    // 3. Expired memory is reaped by gc_if_needed during the daemon cycle.
    let gc_path = dir.path().join("gc.db");
    {
        let conn = db::open(&gc_path).unwrap();
        let mut expired = make_eligible_memory("gc-ns", "already-expired");
        expired.tier = crate::models::Tier::Short;
        let id = db::insert(&conn, &expired).unwrap();
        conn.execute(
            "UPDATE memories SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
            [&id],
        )
        .unwrap();
        let saved_exp: Option<String> = conn
            .query_row(
                "SELECT expires_at FROM memories WHERE id = ?1",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(saved_exp.as_deref(), Some("2000-01-01T00:00:00Z"));
    }
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let cfg = CuratorConfig {
            interval_secs: 60,
            dry_run: true,
            ..CuratorConfig::default()
        };
        let path = gc_path.clone();
        let handle = std::thread::spawn(move || {
            super::run_daemon(path, None, cfg, flag, None, false);
        });
        let probe = db::open(&gc_path).unwrap();
        let mut remaining = 1i64;
        for _ in 0..50 {
            remaining = probe
                .query_row(
                    "SELECT COUNT(*) FROM memories WHERE namespace = 'gc-ns'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            if remaining == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        shutdown.store(true, Ordering::Relaxed);
        handle.join().expect("daemon thread exited cleanly");
        assert_eq!(
            remaining, 0,
            "expired row must be reaped by curator daemon GC"
        );
    }
}

#[test]
fn run_once_covers_llm_errors_and_autonomy_reserve_edges() {
    assert_eq!(autonomy_op_reserve(0), 0);
    assert_eq!(autonomy_op_reserve(1), 0);
    assert!(autonomy_op_reserve(4) >= 1);

    // 1. No LLM client configured returns early with explicit error note.
    let tmp_no_llm = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn_no_llm = db::open(tmp_no_llm.path()).unwrap();
    let no_llm_report = run_once(&conn_no_llm, None, &CuratorConfig::default(), None).unwrap();
    assert!(
        no_llm_report
            .errors
            .iter()
            .any(|e| e.contains("no LLM client configured")),
        "{no_llm_report:?}"
    );

    // 2. Fake Ollama returning HTTP 500 covers auto_tag + detect_contradiction error legs.
    let failing = FakeOllama::start(FakeOllamaCfg {
        chat_returns_error: true,
        ..FakeOllamaCfg::default()
    });
    let llm = ollama_for(&failing);
    let tmp_err = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn_err = db::open(tmp_err.path()).unwrap();
    for i in 0..2 {
        let m = make_eligible_memory("err-ns", &format!("row-{i}"));
        db::insert(&conn_err, &m).unwrap();
    }
    let cfg = CuratorConfig {
        max_ops_per_cycle: 8,
        include_namespaces: vec!["err-ns".to_string()],
        dry_run: true,
        ..CuratorConfig::default()
    };
    let report = run_once(&conn_err, Some(&llm), &cfg, None).unwrap();
    assert!(
        report.errors.iter().any(|e| e.contains("auto_tag failed")),
        "{report:?}"
    );
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("detect_contradiction failed")),
        "{report:?}"
    );
}

#[test]
fn run_once_live_cycle_persists_tags_contradictions_and_reports() {
    let server = FakeOllama::start(FakeOllamaCfg {
        contradiction_answer: "yes".to_string(),
        ..FakeOllamaCfg::default()
    });
    let llm = ollama_for(&server);
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    for i in 0..2 {
        let m = make_eligible_memory("ok-ns", &format!("mem-{i}"));
        db::insert(&conn, &m).unwrap();
    }
    let cfg = CuratorConfig {
        max_ops_per_cycle: 8,
        include_namespaces: vec!["ok-ns".to_string()],
        dry_run: false,
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).unwrap();
    assert!(report.auto_tagged >= 1, "{report:?}");
    assert!(report.contradictions_found >= 1, "{report:?}");
}

// ---------------------------------------------------------------------------
// Coverage top-up (#10779 / cov-topup-i): curator/mod.rs + transcript_classify_pass.rs
// ---------------------------------------------------------------------------

#[test]
fn cov_i_curator_run_once_no_llm_and_compaction_enabled_budget_reserve() {
    let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
    let conn = db::open(tmp.path()).unwrap();
    let cfg = CuratorConfig {
        dry_run: true,
        max_ops_per_cycle: 1,
        ..Default::default()
    };
    let report = run_once(&conn, None, &cfg, None).expect("no-llm ok");
    assert!(
        report.errors.iter().any(|e| e.contains("no LLM client")),
        "expected no LLM error in {:?}",
        report.errors
    );
    assert_eq!(autonomy_op_reserve(0), 0);
    assert_eq!(autonomy_op_reserve(1), 0);
    assert!(autonomy_op_reserve(2) >= 1);
}

#[cfg(feature = "sal")]
#[tokio::test]
async fn cov_i_transcript_classify_pass_all_branches_and_errors() {
    use crate::autonomy::AutonomyLlm;
    use crate::curator::transcript_classify_pass::run_transcript_classify_pass;
    use crate::models::{MemoryKind, Tier};
    use crate::recover::RECOVERED_FROM_TRANSCRIPT_TAG;
    use crate::store::sqlite::SqliteStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SeqLlm(AtomicUsize);
    impl AutonomyLlm for SeqLlm {
        fn auto_tag(&self, _t: &str, _c: &str) -> anyhow::Result<Vec<String>> {
            Ok(vec![])
        }
        fn detect_contradiction(&self, _a: &str, _b: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn summarize_memories(&self, _m: &[(String, String)]) -> anyhow::Result<String> {
            Ok("s".to_string())
        }
        fn classify_kind(&self, title: &str, _content: &str) -> anyhow::Result<Option<MemoryKind>> {
            let _ = self.0.fetch_add(1, Ordering::Relaxed);
            match title {
                "make-decision" | "fail-reclassify" => Ok(Some(MemoryKind::Decision)),
                "stay-obs" => Ok(Some(MemoryKind::Observation)),
                "abstain" => Ok(None),
                "llm-err" => Err(anyhow::anyhow!("synthetic classify error")),
                _ => Ok(Some(MemoryKind::Claim)),
            }
        }
    }

    let dir = tempfile::TempDir::new().expect("tempdir");
    let db_path = dir.path().join("tc.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let conn = db::open(&db_path).expect("open conn");

    let insert_row = |id: &str, ns: &str, title: &str, kind: MemoryKind, tag: &str| {
        let mut m = make_eligible_memory(ns, title);
        m.id = id.to_string();
        m.tier = Tier::Mid;
        m.memory_kind = kind;
        m.tags = vec![tag.to_string()];
        // #9220: curator reads as ordinary agent `ai:curator`; collective scope is readable.
        m.metadata = serde_json::json!({ "agent_id": "test-agent", "scope": "collective" });
        db::insert(&conn, &m).expect("insert");
    };
    insert_row(
        "r1",
        "ns-a",
        "make-decision",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r2",
        "ns-a",
        "stay-obs",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r3",
        "ns-a",
        "abstain",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r4",
        "ns-a",
        "llm-err",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r5",
        "ns-a",
        "already-claim",
        MemoryKind::Claim,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r6",
        "ns-b",
        "make-decision",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r7",
        "_internal",
        "make-decision",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );
    insert_row(
        "r8",
        "ns-err",
        "fail-reclassify",
        MemoryKind::Observation,
        RECOVERED_FROM_TRANSCRIPT_TAG,
    );

    // Block UPDATE on r8 to exercise reclassify_memory_kind Err path.
    conn.execute_batch(
        "CREATE TRIGGER block_r8 BEFORE UPDATE ON memories
         WHEN OLD.id = 'r8'
         BEGIN
             SELECT RAISE(ABORT, 'synthetic reclassify failure');
         END;",
    )
    .expect("trigger");

    let llm = SeqLlm(AtomicUsize::new(0));
    // Dry-run suppresses writes on ns-b (keeps r6 as Observation for the budget=1 cap run).
    let dr = run_transcript_classify_pass(&store, &llm, "ai:curator", Some("ns-b"), true, 10)
        .await
        .expect("dry-run ok");
    assert_eq!(dr.reclassified, 0);
    assert_eq!(dr.classified, 1);

    // Single namespace exercises all LLM arms and non-candidate skip.
    let r = run_transcript_classify_pass(&store, &llm, "ai:curator", Some("ns-a"), false, 10)
        .await
        .expect("ns-a ok");
    assert!(r.abstained >= 2);
    assert!(r.errors.iter().any(|e| e.contains("classify_kind failed")));

    // Triggered reclassify error is collected in report.errors.
    let re = run_transcript_classify_pass(&store, &llm, "ai:curator", Some("ns-err"), false, 10)
        .await
        .expect("ns-err ok");
    assert!(re.errors.iter().any(|e| e.contains("reclassify failed")));

    // All namespaces with tight budget=1 exercises namespace=None, '_' skip, and budget==0 break.
    let capped = run_transcript_classify_pass(&store, &llm, "ai:curator", None, false, 1)
        .await
        .expect("capped ok");
    assert_eq!(capped.observations_scanned, 1);

    // Drop memories table to hit list_namespaces Err and list Err.
    conn.execute_batch("DROP TABLE memories;").expect("drop");
    assert!(
        run_transcript_classify_pass(&store, &llm, "ai:curator", None, false, 0)
            .await
            .is_err()
    );
    let list_err = run_transcript_classify_pass(&store, &llm, "ai:curator", Some("ns-a"), false, 0)
        .await
        .expect("list err collected");
    assert!(list_err.errors.iter().any(|e| e.contains("list failed")));
}

#[test]
fn cov_m_run_daemon_cycle_gc_and_error_paths() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    if crate::test_support::run_env_isolated_child_or_spawn(
        "curator::tests_sweeps::cov_m_run_daemon_cycle_gc_and_error_paths",
    ) {
        return;
    }
    let (subscriber, _sink) = crate::test_support::error_debug_capture();
    tracing::subscriber::with_default(subscriber, || {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("curator-daemon.db");
        let conn = crate::storage::open(&db_path).expect("open db");
        // Seed 1 already-expired memory so gc_if_needed reaps > 0 (covers line 498).
        let mut exp = make_eligible_memory("app", "expired body");
        exp.id = "expired-1".to_string();
        crate::storage::insert(&conn, &exp).expect("insert expired");
        conn.execute(
            "UPDATE memories SET expires_at = '2020-01-01T00:00:00Z' WHERE id = 'expired-1'",
            [],
        )
        .expect("backdate expires_at");
        drop(conn);

        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            flag.store(true, Ordering::Relaxed);
        });
        super::run_daemon(
            db_path,
            None,
            CuratorConfig::default(),
            shutdown,
            None,
            false,
        );
        stopper.join().expect("stopper join");
    });
}

#[test]
fn cov_m_run_once_empty_tags_and_daemon_error_arms() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let server = FakeOllama::start(FakeOllamaCfg {
        tag_response: String::new(),
        ..FakeOllamaCfg::default()
    });
    let llm = ollama_for(&server);

    let dir = tempfile::tempdir().expect("tempdir");
    // 1. auto_tag Ok(empty) (195) + self-report/daily-rollup trigger errors (354, 369).
    let db_path = dir.path().join("curator-err.db");
    let conn = crate::storage::open(&db_path).expect("open db");
    let m = make_eligible_memory("app", "eligible body content for empty tag llm");
    crate::storage::insert(&conn, &m).expect("insert");
    conn.execute_batch(
        "CREATE TRIGGER block_curator_reports BEFORE INSERT ON memories
         WHEN NEW.namespace = '_curator'
         BEGIN
             SELECT RAISE(ABORT, 'synthetic curator report failure');
         END;",
    )
    .expect("trigger");
    let cfg = CuratorConfig {
        max_ops_per_cycle: 4,
        include_namespaces: vec!["app".to_string()],
        dry_run: false,
        ..CuratorConfig::default()
    };
    let report = run_once(&conn, Some(&llm), &cfg, None).expect("run_once ok");
    assert_eq!(report.auto_tagged, 0);

    // 2. Schema-ahead DB hits run_daemon refusal branch (454-456).
    let ahead_path = dir.path().join("schema-ahead.db");
    let ahead_conn = crate::storage::open(&ahead_path).expect("open ahead");
    ahead_conn
        .execute_batch("UPDATE schema_version SET version = 99999;")
        .expect("set schema_version ahead");
    drop(ahead_conn);
    let sd1 = Arc::new(AtomicBool::new(false));
    let f1 = Arc::clone(&sd1);
    let t1 = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(80));
        f1.store(true, Ordering::Relaxed);
    });
    super::run_daemon(ahead_path, None, CuratorConfig::default(), sd1, None, false);
    t1.join().expect("t1 join");

    // 3. Dropped memories table hits run_once Err (485).
    conn.execute_batch("DROP TABLE memories;").expect("drop");
    drop(conn);
    let sd2 = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&sd2);
    let t2 = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(80));
        f2.store(true, Ordering::Relaxed);
    });
    super::run_daemon(db_path, None, CuratorConfig::default(), sd2, None, false);
    t2.join().expect("t2 join");
}
