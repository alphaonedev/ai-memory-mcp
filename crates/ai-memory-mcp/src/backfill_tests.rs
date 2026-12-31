// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1595 — regression pins for the resilient embedding-backfill sweep.

use super::*;
use crate::models::{Memory, Tier};

/// Marker that makes [`PoisonEmbedder`] reject a row, simulating
/// the live-DB failure mode (Ollama: `{"error":"the input length
/// exceeds the context length"}`).
const POISON_MARKER: &str = "poison-row-marker-1595";

fn seed(conn: &rusqlite::Connection, title: &str, content: &str) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: "bf-1595".to_string(),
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

/// Errors on any text carrying [`POISON_MARKER`]; embeds everything
/// else as a fixed 4-dim vector. `embed_batch` uses the trait
/// default (per-text loop, first error propagates), so a poison row
/// fails its whole chunk — exactly the #1595 defect shape.
struct PoisonEmbedder;
impl Embed for PoisonEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        if text.contains(POISON_MARKER) {
            anyhow::bail!("test: the input length exceeds the context length");
        }
        Ok(vec![0.5_f32; 4])
    }
}

/// Records the byte length of every text it is asked to embed, so
/// the client-side oversize guard can be proven (the oversize text
/// must never reach the backend).
struct RecordingEmbedder {
    seen_lens: std::sync::Mutex<Vec<usize>>,
}
impl Embed for RecordingEmbedder {
    fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        self.seen_lens.lock().unwrap().push(text.len());
        Ok(vec![0.5_f32; 4])
    }
}

/// A corpus with one poison row backfills every other row and
/// reports the poison row as skipped (it stays unembedded for the
/// next sweep); the sweep CONTINUES past the failing chunk instead
/// of stopping (pre-fix: 0 rows ever backfilled).
#[test]
fn backfill_skips_poison_row_and_continues_1595() {
    let mut conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for i in 0..2 {
        seed(&conn, &format!("ok-head-{i}"), "plain healthy content");
    }
    seed(&conn, "poison", POISON_MARKER);
    for i in 0..2 {
        seed(&conn, &format!("ok-tail-{i}"), "plain healthy content");
    }

    let ok = run_embedding_backfill_with_batch_size(&mut conn, &PoisonEmbedder, 2)
        .expect("sweep must not error");
    assert_eq!(ok, 4, "all healthy rows backfilled");

    let remaining = db::get_unembedded_ids(&conn).unwrap();
    assert_eq!(remaining.len(), 1, "exactly skipped=1 (the poison row)");
    assert!(
        remaining[0].2.contains(POISON_MARKER),
        "the surviving unembedded row is the poison row"
    );
}

// -----------------------------------------------------------------
// #3329 — non-blocking boot embedding backfill.
// -----------------------------------------------------------------

/// Healthy embedder: every row → a fixed 4-dim vector. Unit struct so it
/// is `Send + 'static` and can move into `spawn_boot_backfill`.
struct FixedFourDimEmbedder;
impl Embed for FixedFourDimEmbedder {
    fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
        Ok(vec![0.25_f32; 4])
    }
}

/// A deadline already in the past short-circuits at the FIRST batch
/// boundary: nothing is embedded and `deadline_hit` is set, so the boot
/// path can hand the whole backlog to the background drain and the MCP
/// `initialize` handshake is never blocked (#3329).
#[test]
fn bounded_backfill_past_deadline_short_circuits_3329() {
    let mut conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for i in 0..5 {
        seed(&conn, &format!("row-{i}"), "healthy content");
    }
    let past = std::time::Instant::now() - std::time::Duration::from_secs(1);
    let progress = run_embedding_backfill_bounded(&mut conn, &FixedFourDimEmbedder, 2, Some(past))
        .expect("bounded sweep must not error");
    assert!(
        progress.deadline_hit,
        "a past deadline must report deadline_hit"
    );
    assert_eq!(
        progress.ok, 0,
        "nothing embedded when the budget is already spent"
    );
    assert_eq!(
        db::get_unembedded_ids(&conn).unwrap().len(),
        5,
        "the whole backlog remains for the background drain"
    );
}

/// `deadline = None` reproduces the historical UNBOUNDED drain: the whole
/// backlog is embedded and `deadline_hit` is false.
#[test]
fn bounded_backfill_none_deadline_drains_all_3329() {
    let mut conn = db::open(std::path::Path::new(":memory:")).unwrap();
    for i in 0..5 {
        seed(&conn, &format!("row-{i}"), "healthy content");
    }
    let progress = run_embedding_backfill_bounded(&mut conn, &FixedFourDimEmbedder, 2, None)
        .expect("unbounded sweep must not error");
    assert!(!progress.deadline_hit, "no deadline → never deadline_hit");
    assert_eq!(progress.ok, 5, "every row embedded");
    assert!(
        db::get_unembedded_ids(&conn).unwrap().is_empty(),
        "backlog fully drained"
    );
}

/// #3344 — two consecutive MCP backfill ticks share one amortisation:
/// the second tick must not re-walk `embed_skip` (O(1) after the first).
#[test]
fn consecutive_mcp_backfill_ticks_do_not_rewalk_embed_skip_3344() {
    let mut conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed(&conn, "row-a", "healthy content long enough to embed");
    let amort = crate::storage::embed_skip::EmbedSkipAmortisation::new();
    super::run_embedding_backfill_bounded_amortised(
        &mut conn,
        &FixedFourDimEmbedder,
        8,
        None,
        &amort,
    )
    .expect("first tick");
    let walks = amort.table_walk_count();
    assert!(
        walks >= 1,
        "first MCP tick must walk embed_skip, got {walks}"
    );
    super::run_embedding_backfill_bounded_amortised(
        &mut conn,
        &FixedFourDimEmbedder,
        8,
        None,
        &amort,
    )
    .expect("second tick");
    assert_eq!(
        amort.table_walk_count(),
        walks,
        "second MCP tick within 60s must not re-walk embed_skip"
    );
}

/// The `background` boot posture: `spawn_boot_backfill` opens its OWN
/// connection and EVENTUALLY fills every vector while the caller (the
/// stdio loop, here the test thread) is never blocked. Uses a file-backed
/// DB because the background thread opens a fresh connection to `db_path`.
#[test]
fn background_backfill_eventually_fills_vectors_3329() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("bf-3329.db");
    {
        let conn = db::open(&db_path).expect("open file db");
        for i in 0..4 {
            seed(&conn, &format!("bg-row-{i}"), "healthy content");
        }
        assert_eq!(
            db::get_unembedded_ids(&conn).unwrap().len(),
            4,
            "precondition: a backlog exists"
        );
    }
    // Spawn the detached drain; the call itself returns immediately.
    super::spawn_boot_backfill(&db_path, FixedFourDimEmbedder, 2);
    // Poll (bounded ~5s) until the background drain fills every vector.
    let probe = db::open(&db_path).expect("reopen file db");
    let mut drained = false;
    for _ in 0..50 {
        if db::get_unembedded_ids(&probe).unwrap().is_empty() {
            drained = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        drained,
        "the background backfill must eventually fill every vector (#3329)"
    );
}

/// Rows whose `title + content` exceeds `EMBED_MAX_BYTES` are
/// skipped CLIENT-SIDE — the embedder never sees them (consistent
/// with `embed_with_status` store-path semantics).
#[test]
fn backfill_oversize_row_skipped_client_side_1595() {
    let mut conn = db::open(std::path::Path::new(":memory:")).unwrap();
    seed(&conn, "small-a", "fits fine");
    seed(
        &conn,
        "huge",
        &"a".repeat(crate::embeddings::EMBED_MAX_BYTES + 1),
    );
    seed(&conn, "small-b", "also fits");

    let emb = RecordingEmbedder {
        seen_lens: std::sync::Mutex::new(Vec::new()),
    };
    let ok =
        run_embedding_backfill_with_batch_size(&mut conn, &emb, 10).expect("sweep must not error");
    assert_eq!(ok, 2, "both small rows backfilled");

    let remaining = db::get_unembedded_ids(&conn).unwrap();
    assert_eq!(remaining.len(), 1, "oversize row skipped, not embedded");
    assert_eq!(remaining[0].1, "huge");

    let lens = emb.seen_lens.lock().unwrap();
    assert!(
        lens.iter()
            .all(|&l| l <= crate::embeddings::EMBED_MAX_BYTES),
        "oversize text must never be sent to the embedder, seen lens: {lens:?}"
    );
}

/// Chunk-level `embed_batch` fault → per-row fallback recovers
/// every row (no skips) when individual embeds succeed.
#[test]
fn embed_rows_with_fallback_batch_fault_recovers_per_row_1595() {
    struct BatchFailsRowsWork;
    impl Embed for BatchFailsRowsWork {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            Ok(vec![0.25_f32; 3])
        }
        fn embed_batch(&self, _texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
            anyhow::bail!("test: synthetic chunk-level failure")
        }
    }
    let rows: Vec<(String, String, String)> = (0..3)
        .map(|i| (format!("id-{i}"), format!("t-{i}"), format!("c-{i}")))
        .collect();
    let out = embed_rows_with_fallback(&BatchFailsRowsWork, &rows);
    assert_eq!(out.entries.len(), 3);
    assert!(out.skipped.is_empty());
    assert_eq!(out.entries[0].0, "id-0");
}

/// A misaligned `embed_batch` (wrong vector count) must NOT pair
/// ids with the wrong vectors — it falls back to per-row embeds.
#[test]
fn embed_rows_with_fallback_misaligned_batch_recovers_per_row_1595() {
    struct MisalignedEmbedder;
    impl Embed for MisalignedEmbedder {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            Ok(vec![0.75_f32; 3])
        }
        fn embed_batch(&self, _texts: &[&str]) -> anyhow::Result<Vec<Vec<f32>>> {
            Ok(vec![vec![0.1_f32; 3]])
        }
    }
    let rows: Vec<(String, String, String)> = (0..2)
        .map(|i| (format!("id-{i}"), format!("t-{i}"), format!("c-{i}")))
        .collect();
    let out = embed_rows_with_fallback(&MisalignedEmbedder, &rows);
    assert_eq!(out.entries.len(), 2, "per-row fallback recovers both");
    assert!(out.skipped.is_empty());
    assert!(
        out.entries.iter().all(|(_, v)| v.len() == 3),
        "vectors come from the per-row path, not the misaligned batch"
    );
}

/// Per-row fallback skips ONLY the failing rows; the rest of the
/// chunk still embeds (the heart of the #1595 fix).
#[test]
fn embed_rows_with_fallback_reports_per_row_skips_1595() {
    let rows = vec![
        ("id-ok".to_string(), "t".to_string(), "fine".to_string()),
        (
            "id-bad".to_string(),
            "t".to_string(),
            POISON_MARKER.to_string(),
        ),
    ];
    let out = embed_rows_with_fallback(&PoisonEmbedder, &rows);
    assert_eq!(out.entries.len(), 1);
    assert_eq!(out.entries[0].0, "id-ok");
    assert_eq!(out.skipped.len(), 1);
    assert_eq!(out.skipped[0].0, "id-bad");
    assert!(
        out.skipped[0].1.contains("context length"),
        "skip reason carries the embedder error: {}",
        out.skipped[0].1
    );
}

/// Empty input chunk is a structural no-op (no embedder calls).
#[test]
fn embed_rows_with_fallback_empty_rows_is_noop_1595() {
    struct PanickingEmbedder;
    impl Embed for PanickingEmbedder {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            unreachable!("must not be called for an empty chunk")
        }
    }
    let out = embed_rows_with_fallback(&PanickingEmbedder, &[]);
    assert!(out.entries.is_empty());
    assert!(out.skipped.is_empty());
}

/// Chunk-level WRITE fault (G4 namespace-dim invariant) falls back
/// to per-row writes; rows that still fail are skipped and the
/// sweep terminates cleanly with Ok.
#[test]
fn backfill_write_fault_falls_back_per_row_1595() {
    struct EightDimEmbedder;
    impl Embed for EightDimEmbedder {
        fn embed(&self, _text: &str) -> anyhow::Result<Vec<f32>> {
            Ok(vec![0.5_f32; 8])
        }
    }
    let mut conn = db::open(std::path::Path::new(":memory:")).unwrap();
    // Establish a 4-dim namespace so the 8-dim writes are refused.
    let est = seed(&conn, "established", "already embedded");
    db::set_embedding(
        &conn,
        &est,
        &[0.1, 0.2, 0.3, 0.4],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    seed(&conn, "new-a", "needs embedding");
    seed(&conn, "new-b", "needs embedding");

    let ok = run_embedding_backfill_with_batch_size(&mut conn, &EightDimEmbedder, 10)
        .expect("write faults must not propagate");
    assert_eq!(ok, 0, "dim-mismatched rows cannot land");
    assert_eq!(
        db::get_unembedded_ids(&conn).unwrap().len(),
        2,
        "both rows skipped (left for the next sweep), sweep terminated"
    );
}
