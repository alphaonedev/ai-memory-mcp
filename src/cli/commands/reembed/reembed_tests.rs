// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::models::{Memory, Tier};

/// v1.0.0 #2607 — the exit contract must distinguish "complete" from
/// "ran and wrote, but the corpus is only partially migrated". Pre-#2607
/// both exited 0, so a sweep that left 14.7% of rows keyword-only looked
/// exactly like a clean vector-space migration.
#[test]
fn coverage_is_partial_separates_complete_from_partial_2607() {
    let complete = ReembedOutcome {
        total: 100,
        reembedded: 100,
        skipped: 0,
    };
    assert!(
        !coverage_is_partial(&complete, 0, None, 0),
        "a full sweep with nothing left unembedded is COMPLETE"
    );

    // The #2607 reproduction: nothing was "skipped" by the loop's own
    // bookkeeping, yet storage still holds unembedded rows.
    assert!(
        coverage_is_partial(&complete, 1_155, None, 0),
        "rows still unembedded AFTER the sweep is partial coverage, however \
         clean the loop's own counters look"
    );

    // A skip is partial in every mode.
    let skipped = ReembedOutcome {
        total: 100,
        reembedded: 90,
        skipped: 10,
    };
    assert!(coverage_is_partial(&skipped, 0, None, 0));
    assert!(
        coverage_is_partial(&skipped, 0, Some(100), 0),
        "a skipped row is partial even under a consumed --max-rows budget"
    );

    // A --max-rows run that consumed its budget stopped on purpose.
    assert!(
        !coverage_is_partial(&complete, 5_000, Some(100), 0),
        "a chunked fleet run that consumed its budget is not an incomplete migration"
    );
    // ... but one that stopped SHORT of its budget did not.
    let short = ReembedOutcome {
        total: 40,
        reembedded: 40,
        skipped: 0,
    };
    assert!(
        coverage_is_partial(&short, 5_000, Some(100), 0),
        "stopping short of the budget with rows left unembedded is partial"
    );
}

/// v1.0.0 #2607 — the `--expect-skipped` RATCHET. The issue requires it
/// as the companion to the non-zero exit, so a corpus with a genuinely
/// un-embeddable population is not forever-red; a GROWING poison set must
/// still trip the gate, or the ratchet would be a mute button.
#[test]
fn expect_skipped_ratchet_absorbs_only_the_attested_population_2607() {
    let poison = ReembedOutcome {
        total: 100,
        reembedded: 97,
        skipped: 3,
    };
    // Un-attested: 3 skips + 3 rows still unembedded ⇒ partial.
    assert!(
        coverage_is_partial(&poison, 3, None, 0),
        "the default is STRICT — the ratchet must be asked for explicitly"
    );
    // Attested at exactly the poison population ⇒ complete. A poison row
    // is BOTH a skip and a remaining unembedded row, so the allowance has
    // to cover each shortfall.
    assert!(
        !coverage_is_partial(&poison, 3, None, 3),
        "an attested, stable poison set must not be forever-red"
    );
    // One MORE poison row than attested ⇒ partial again. This is the
    // property that keeps the ratchet from being a mute button.
    let grown = ReembedOutcome {
        total: 100,
        reembedded: 96,
        skipped: 4,
    };
    assert!(
        coverage_is_partial(&grown, 4, None, 3),
        "a poison set that GREW past the attestation must still trip the gate"
    );
    // The ratchet does not excuse a shortfall it was never sized for:
    // the #2607 reproduction (1,155 unembedded) survives a small ratchet.
    let clean_counters = ReembedOutcome {
        total: 7_855,
        reembedded: 6_700,
        skipped: 0,
    };
    assert!(
        coverage_is_partial(&clean_counters, 1_155, None, 10),
        "a 10-row attestation cannot absorb a 1,155-row shortfall"
    );
}

/// The exit codes must stay distinct — a partial sweep must not collide
/// with any existing outcome, or an orchestrator cannot branch on it.
#[test]
fn exit_codes_are_distinct_2607() {
    let codes = [
        0,
        EXIT_NO_EMBEDDER,
        EXIT_EMBEDDER_INIT_FAILED,
        EXIT_STAMP_REFUSED,
        EXIT_PARTIAL_COVERAGE,
    ];
    let mut sorted = codes;
    sorted.sort_unstable();
    let mut deduped = sorted.to_vec();
    deduped.dedup();
    assert_eq!(
        deduped.len(),
        codes.len(),
        "reembed exit codes must be pairwise distinct: {codes:?}"
    );
}

fn seed(conn: &rusqlite::Connection, ns: &str, title: &str, content: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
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
    };
    db::insert(conn, &mem).unwrap()
}

fn test_conn() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).unwrap()
}

/// Fixed-dim test embedder; errors on texts carrying the marker.
struct FixedDimEmbedder {
    dim: usize,
    poison_marker: Option<&'static str>,
}
impl Embed for FixedDimEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        if let Some(marker) = self.poison_marker
            && text.contains(marker)
        {
            anyhow::bail!("test: synthetic per-row embed failure");
        }
        Ok(vec![0.5_f32; self.dim])
    }
}

/// #1598 — the dry-run plan counts the (namespace-filtered) corpus
/// truthfully and carries the resolved target facts verbatim.
#[test]
fn build_plan_counts_and_namespace_filter_1598() {
    let conn = test_conn();
    let id_a = seed(&conn, "plan-a", "a-1", "content");
    seed(&conn, "plan-a", "a-2", "content");
    seed(&conn, "plan-b", "b-1", "content");
    db::set_embedding(
        &conn,
        &id_a,
        &[0.1, 0.2],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let all = build_plan(&conn, None, "model-x (8-dim, remote)", 8, "openrouter").unwrap();
    assert_eq!(
        all,
        ReembedPlan {
            total_rows: 3,
            rows_with_embeddings: 1,
            rows_missing_embeddings: 2,
            target_model: "model-x (8-dim, remote)".to_string(),
            target_dim: 8,
            backend: "openrouter".to_string(),
        }
    );

    let only_a = build_plan(&conn, Some("plan-a"), "m", 8, "b").unwrap();
    assert_eq!(only_a.total_rows, 2);
    assert_eq!(only_a.rows_with_embeddings, 1);
    assert_eq!(only_a.rows_missing_embeddings, 1);

    let none = build_plan(&conn, Some("plan-nope"), "m", 8, "b").unwrap();
    assert_eq!(none.total_rows, 0);
    assert_eq!(none.rows_missing_embeddings, 0);
}

/// #1598 — a live run REPLACES existing vectors (dim migration)
/// and embeds previously-unembedded rows; this is a re-embed, not
/// a backfill.
#[test]
fn live_run_replaces_existing_vectors_1598() {
    let mut conn = test_conn();
    let id_old = seed(&conn, "live-ns", "old", "already embedded");
    let id_new = seed(&conn, "live-ns", "new", "never embedded");
    db::set_embedding(
        &conn,
        &id_old,
        &[0.1, 0.2, 0.3, 0.4],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let emb = FixedDimEmbedder {
        dim: 8,
        poison_marker: None,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let outcome = run_reembed_live(
        &mut conn,
        &emb,
        Some("live-ns"),
        1,
        ReembedPacing::default(),
        &mut out,
    )
    .unwrap();

    assert_eq!(
        outcome,
        ReembedOutcome {
            total: 2,
            reembedded: 2,
            skipped: 0,
        }
    );
    assert_eq!(
        db::get_embedding(&conn, &id_old).unwrap().unwrap().len(),
        8,
        "existing vector replaced at the new dim"
    );
    assert_eq!(db::get_embedding(&conn, &id_new).unwrap().unwrap().len(), 8);
}

/// #1598 — the namespace filter leaves other namespaces' vectors
/// untouched.
#[test]
fn live_run_namespace_filter_leaves_others_untouched_1598() {
    let mut conn = test_conn();
    let id_in = seed(&conn, "ns-in", "in", "inside the filter");
    let id_out = seed(&conn, "ns-out", "out", "outside the filter");
    db::set_embedding(
        &conn,
        &id_out,
        &[0.9, 0.8],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let emb = FixedDimEmbedder {
        dim: 4,
        poison_marker: None,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let outcome = run_reembed_live(
        &mut conn,
        &emb,
        Some("ns-in"),
        16,
        ReembedPacing::default(),
        &mut out,
    )
    .unwrap();

    assert_eq!(outcome.total, 1);
    assert_eq!(outcome.reembedded, 1);
    assert_eq!(db::get_embedding(&conn, &id_in).unwrap().unwrap().len(), 4);
    let untouched = db::get_embedding(&conn, &id_out).unwrap().unwrap();
    assert_eq!(untouched.len(), 2, "out-of-namespace vector untouched");
}

/// #1595/#1598 — per-row fallback: a poison row is skipped with a
/// WARN naming its id, KEEPS its previous vector, and the sweep
/// continues to re-embed every other row.
#[test]
fn live_run_per_row_fallback_skips_poison_row_1598() {
    const MARKER: &str = "reembed-poison-marker";
    let mut conn = test_conn();
    let id_ok_a = seed(&conn, "fb-ns", "ok-a", "healthy");
    let id_bad = seed(&conn, "fb-ns", "bad", MARKER);
    let id_ok_b = seed(&conn, "fb-ns", "ok-b", "healthy");
    db::set_embedding(
        &conn,
        &id_bad,
        &[0.7, 0.7],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let emb = FixedDimEmbedder {
        dim: 4,
        poison_marker: Some(MARKER),
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let outcome = run_reembed_live(
        &mut conn,
        &emb,
        Some("fb-ns"),
        16,
        ReembedPacing::default(),
        &mut out,
    )
    .unwrap();

    assert_eq!(
        outcome,
        ReembedOutcome {
            total: 3,
            reembedded: 2,
            skipped: 1,
        }
    );
    assert_eq!(
        db::get_embedding(&conn, &id_ok_a).unwrap().unwrap().len(),
        4
    );
    assert_eq!(
        db::get_embedding(&conn, &id_ok_b).unwrap().unwrap().len(),
        4
    );
    assert_eq!(
        db::get_embedding(&conn, &id_bad).unwrap().unwrap().len(),
        2,
        "poison row keeps its previous vector"
    );
    let warn = String::from_utf8(stderr).unwrap();
    assert!(
        warn.contains(&id_bad) && warn.contains("skipped row"),
        "WARN must name the skipped row id, got: {warn}"
    );
}

/// #1598 — `--batch` precedence: positive flag > resolved value >
/// compiled default (degenerate zeros fall through).
#[test]
fn resolve_batch_size_precedence_1598() {
    assert_eq!(resolve_batch_size(Some(7), 100), 7);
    assert_eq!(
        resolve_batch_size(Some(0), 100),
        100,
        "0 flag falls through"
    );
    assert_eq!(resolve_batch_size(None, 100), 100);
    assert_eq!(
        resolve_batch_size(None, 0),
        crate::mcp::DEFAULT_EMBED_BACKFILL_BATCH_SIZE,
        "double-degenerate input coerces to the compiled default"
    );
}

/// #1598 — an empty corpus is a clean no-op.
#[test]
fn live_run_empty_corpus_is_noop_1598() {
    let mut conn = test_conn();
    let emb = FixedDimEmbedder {
        dim: 4,
        poison_marker: None,
    };
    let mut stdout = Vec::<u8>::new();
    let mut stderr = Vec::<u8>::new();
    let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
    let outcome = run_reembed_live(
        &mut conn,
        &emb,
        None,
        16,
        ReembedPacing::default(),
        &mut out,
    )
    .unwrap();
    assert_eq!(outcome, ReembedOutcome::default());
}

/// #2167 §7 — `--skip-current-space` skips rows ALREADY at the target
/// space and re-embeds only foreign / NULL / non-target rows.
#[test]
fn skip_current_space_only_reembeds_non_target_2167() {
    let emb = FixedDimEmbedder {
        dim: 4,
        poison_marker: None,
    };
    let target = emb.space_fingerprint();
    let foreign = crate::embeddings::embedding_space_fingerprint("some-other-model");
    let mut conn = test_conn();
    let at_target = seed(&conn, "sk", "already", "at target space");
    let at_foreign = seed(&conn, "sk", "foreign", "wrong space");
    db::set_embedding(&conn, &at_target, &[0.1, 0.2, 0.3, 0.4], &target).unwrap();
    db::set_embedding(&conn, &at_foreign, &[0.5, 0.6, 0.7, 0.8], &foreign).unwrap();

    let (mut so, mut se) = (std::io::sink(), std::io::sink());
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let pacing = ReembedPacing {
        skip_current_space: true,
        ..ReembedPacing::default()
    };
    let outcome = run_reembed_live(&mut conn, &emb, Some("sk"), 16, pacing, &mut out).unwrap();
    // Only the foreign-space row is re-embedded; the target-space row is
    // skipped from the SCAN entirely (not counted in total).
    assert_eq!(outcome.total, 1, "target-space row excluded from the scan");
    assert_eq!(outcome.reembedded, 1);
    // Both rows now carry the target space.
    let (sp, _): (Option<String>, ()) = conn
        .query_row(
            "SELECT embedding_space, 1 FROM memories WHERE id = ?1",
            rusqlite::params![at_foreign],
            |r| Ok((r.get(0)?, ())),
        )
        .unwrap();
    assert_eq!(sp.as_deref(), Some(target.as_str()));
}

/// #2167 §7 — `--max-rows` stops the sweep on the exact row budget.
#[test]
fn max_rows_caps_the_sweep_2167() {
    let emb = FixedDimEmbedder {
        dim: 4,
        poison_marker: None,
    };
    let mut conn = test_conn();
    for i in 0..5 {
        seed(&conn, "cap", &format!("row {i}"), "body");
    }
    let (mut so, mut se) = (std::io::sink(), std::io::sink());
    let mut out = CliOutput::from_std(&mut so, &mut se);
    let pacing = ReembedPacing {
        max_rows: Some(2),
        ..ReembedPacing::default()
    };
    let outcome = run_reembed_live(&mut conn, &emb, Some("cap"), 16, pacing, &mut out).unwrap();
    assert_eq!(outcome.total, 2, "sweep stops at the --max-rows budget");
    assert_eq!(outcome.reembedded, 2);
}

/// #2167 §7 — `--stamp-only` attests a homogeneous-dim NULL-space
/// population, and REFUSES a mixed-dim one (fail-closed).
#[test]
fn stamp_only_attests_homogeneous_refuses_mixed_2167() {
    let conn = test_conn();
    let fp = crate::embeddings::embedding_space_fingerprint("nomic-embed-text");
    // Two embedded NULL-space rows at the SAME dim (4).
    let a = seed(&conn, "st", "a", "aa");
    let b = seed(&conn, "st", "b", "bb");
    for id in [&a, &b] {
        db::set_embedding(&conn, id, &[0.1, 0.2, 0.3, 0.4], &fp).unwrap();
        conn.execute(
            "UPDATE memories SET embedding_space = NULL WHERE id = ?1",
            rusqlite::params![id],
        )
        .unwrap();
    }
    let ok = db::stamp_embedding_space_attested(&conn, Some("st"), &fp, 4).unwrap();
    assert_eq!(ok.stamped, 2, "homogeneous-dim NULL rows are stamped");
    assert!(ok.refused_dims.is_empty());

    // Now add a NULL-space row at a DIFFERENT dim -> refusal. Written by
    // raw SQL to bypass `set_embedding`'s per-namespace dim guard (a
    // genuinely mixed-dim NULL population is the case stamp-only refuses).
    let c = seed(&conn, "st", "c", "cc");
    let blob2 = crate::embeddings::encode_embedding_blob(&[0.9, 0.8]);
    conn.execute(
        "UPDATE memories SET embedding = ?1, embedding_dim = 2, embedding_space = NULL \
         WHERE id = ?2",
        rusqlite::params![blob2, c],
    )
    .unwrap();
    let refused = db::stamp_embedding_space_attested(&conn, Some("st"), &fp, 4).unwrap();
    assert_eq!(
        refused.stamped, 0,
        "mixed-dim population is REFUSED, nothing stamped"
    );
    assert_eq!(
        refused.refused_dims,
        vec![2],
        "the offending dim is surfaced"
    );
}
