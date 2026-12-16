// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9946 — `ai-memory migrate` must copy `archived_memories` faithfully across
//! all backend pairs (SQLite -> SQLite, SQLite -> Postgres, Postgres -> SQLite,
//! Postgres -> Postgres), every namespace filter, and every page size.
//!
//! Invariant verified by this suite:
//! - After `migrate` returns with `errors` empty, every source row of
//!   `archived_memories` passing the namespace filter exists on the destination
//!   with the same `id` and byte-equal durable fields (`content`, `metadata`
//!   including `write_signature`/`attest_level`, `embedding`, `embedding_dim`,
//!   `embedding_space`, `archive_reason`, `archived_at`, original timestamps,
//!   provenance, and lifecycle fields).
//! - `archived_read == archived_written + archived_skipped`; any other outcome
//!   surfaces an error in `report.errors`.
//! - A dry run counts archive rows (`archived_read`) and writes none.
//! - A re-run is idempotent (present `id` -> `archived_skipped`, never
//!   overwritten, never duplicated).
//! - An archived row is never written into the live `memories` table.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ai_memory::embeddings::{decode_embedding_blob, encode_embedding_blob};
use ai_memory::migrate;
use ai_memory::models::{ConfidenceSource, LifecycleState, MemoryKind, Tier};
use ai_memory::store::sqlite::SqliteStore;
use ai_memory::store::{CallerContext, Filter, MemoryStore};
use chrono::{DateTime, Duration, TimeZone, Utc};
use rusqlite::{Connection, params};

#[cfg(feature = "sal-postgres")]
#[allow(unused_imports)] use crate::common;

const NS_ALPHA: &str = "ns-alpha-9946";
const NS_BETA: &str = "ns-beta-9946";
const ALPHA_COUNT: usize = 1500;
const BETA_COUNT: usize = 1050;
const TOTAL_COUNT: usize = ALPHA_COUNT + BETA_COUNT; // 2550 (> 2 pages at batch_size 1000)
const TEST_EMBED_DIM: usize = 384;
const TEST_EMBED_SPACE: &str = "test-model-9946#raw";

/// Scratch directory under `.local-runs/` (project no-`/tmp` rule).
fn scratch_dir(label: &str) -> tempfile::TempDir {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("issue-9946-migrate-archive");
    std::fs::create_dir_all(&root).expect("create .local-runs scratch root");
    tempfile::Builder::new()
        .prefix(label)
        .tempdir_in(&root)
        .expect("create scratch tempdir")
}

/// Deterministic fixture row for verifying field-by-field fidelity across
/// SQLite and PostgreSQL.
#[derive(Debug, Clone)]
struct ArchiveFixture {
    id: String,
    tier: &'static str,
    namespace: String,
    title: String,
    content: String,
    tags_json: String,
    priority: i32,
    confidence: f64,
    source: &'static str,
    access_count: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    last_accessed_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    archived_at: DateTime<Utc>,
    archive_reason: &'static str,
    metadata: serde_json::Value,
    embedding: Option<Vec<f32>>,
    embedding_space: Option<String>,
    original_tier: Option<&'static str>,
    original_expires_at: Option<DateTime<Utc>>,
    reflection_depth: i32,
    atomised_into: Option<i64>,
    atom_of: Option<String>,
    memory_kind: &'static str,
    entity_id: Option<String>,
    persona_version: Option<i32>,
    citations_json: String,
    source_uri: Option<String>,
    source_span_json: Option<String>,
    confidence_source: &'static str,
    confidence_signals_json: Option<String>,
    confidence_decayed_at: Option<String>,
    mentioned_entity_id: Option<String>,
    version: i64,
    lifecycle_state: &'static str,
    kind_provenance: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    cid: Option<String>,
}

fn deterministic_vec(seed: usize) -> Vec<f32> {
    (0..TEST_EMBED_DIM)
        .map(|j| {
            let v =
                f32::from(u16::try_from((seed * 31 + j * 17) % 1000).expect("mod 1000 fits u16"));
            (v / 1000.0) - 0.5
        })
        .collect()
}

fn make_fixture(namespace: &str, idx: usize, rich: bool) -> ArchiveFixture {
    let base = Utc
        .with_ymd_and_hms(2026, 1, 15, 10, 0, 0)
        .single()
        .expect("valid base timestamp");
    let offset_secs = i64::try_from(idx).expect("idx fits i64");
    let created_at = base + Duration::seconds(offset_secs);
    let updated_at = created_at + Duration::seconds(5);
    let archived_at = created_at + Duration::seconds(120);
    let ns_tag = if namespace == NS_ALPHA {
        "alpha"
    } else {
        "beta"
    };
    let id = format!("arch-{ns_tag}-{idx:04}");
    let archive_reason = match idx % 3 {
        0 => "ttl_expired",
        1 => "manual_forget",
        _ => "size_gc",
    };

    if rich {
        let last_accessed_at = Some(created_at + Duration::seconds(30));
        let expires_at = Some(created_at + Duration::days(30));
        let original_expires_at = Some(created_at + Duration::days(14));
        let metadata = serde_json::json!({
            "agent_id": format!("ai:agent-{ns_tag}"),
            "scope": "collective",
            "write_signature": format!("ed25519:sig-{ns_tag}-{idx:04}"),
            "attest_level": "self_signed",
            "custom": { "ordinal": idx, "tag": ns_tag }
        });
        let citations_json = serde_json::to_string(&vec![ai_memory::models::Citation {
            uri: format!("doc://{ns_tag}/{idx}"),
            accessed_at: created_at.to_rfc3339(),
            hash: Some(format!("sha256:cite-{ns_tag}-{idx:04}")),
            span: Some(ai_memory::models::SourceSpan { start: 0, end: 16 }),
        }])
        .expect("serialize citations");
        let source_span_json =
            serde_json::to_string(&ai_memory::models::SourceSpan { start: 10, end: 42 })
                .expect("serialize source_span");
        let confidence_signals_json =
            serde_json::to_string(&ai_memory::models::ConfidenceSignals {
                source_age_days: 2.5,
                atom_derivation: true,
                prior_corroboration_count: 3,
                freshness_factor: 0.9,
                baseline_per_source: 0.75,
            })
            .expect("serialize confidence_signals");
        let (embedding, embedding_space) = match idx % 3 {
            0 => (
                Some(deterministic_vec(idx)),
                Some(TEST_EMBED_SPACE.to_string()),
            ),
            // NULL embedding_space with vector present — must stay NULL, never "".
            1 => (Some(deterministic_vec(idx)), None),
            // No vector at all.
            _ => (None, None),
        };
        ArchiveFixture {
            id,
            tier: Tier::Long.as_str(),
            namespace: namespace.to_string(),
            title: format!("Rich archived title {ns_tag} #{idx}"),
            content: format!("Rich durable archived body for {ns_tag} row {idx} — UTF-8 ✓"),
            tags_json: serde_json::json!(["archive", ns_tag, format!("idx-{idx}")]).to_string(),
            priority: 7,
            confidence: 0.875,
            source: "cli",
            access_count: 42,
            created_at,
            updated_at,
            last_accessed_at,
            expires_at,
            archived_at,
            archive_reason,
            metadata,
            embedding,
            embedding_space,
            original_tier: Some(Tier::Mid.as_str()),
            original_expires_at,
            reflection_depth: 2,
            atomised_into: Some(4),
            atom_of: Some(format!("parent-{ns_tag}-{idx}")),
            memory_kind: MemoryKind::Observation.as_str(),
            entity_id: Some(format!("ent-{ns_tag}-{idx}")),
            persona_version: Some(3),
            citations_json,
            source_uri: Some(format!("https://example.invalid/{ns_tag}/{idx}")),
            source_span_json: Some(source_span_json),
            confidence_source: ConfidenceSource::CallerProvided.as_str(),
            confidence_signals_json: Some(confidence_signals_json),
            confidence_decayed_at: Some((created_at + Duration::hours(1)).to_rfc3339()),
            mentioned_entity_id: Some(format!("ment-{ns_tag}-{idx}")),
            version: 5,
            lifecycle_state: LifecycleState::Open.as_str(),
            kind_provenance: Some("operator".to_string()),
            valid_from: Some((created_at - Duration::hours(2)).to_rfc3339()),
            valid_until: Some((created_at + Duration::days(7)).to_rfc3339()),
            cid: Some(format!("b3:cid-{ns_tag}-{idx:04}")),
        }
    } else {
        ArchiveFixture {
            id,
            tier: Tier::Mid.as_str(),
            namespace: namespace.to_string(),
            title: format!("Archived {ns_tag} #{idx}"),
            content: format!("Archived content for {ns_tag} #{idx}"),
            tags_json: format!("[\"{ns_tag}\"]"),
            priority: 5,
            confidence: 1.0,
            source: "test",
            access_count: 1,
            created_at,
            updated_at,
            last_accessed_at: None,
            expires_at: None,
            archived_at,
            archive_reason,
            metadata: serde_json::json!({
                "agent_id": format!("ai:agent-{ns_tag}"),
                "scope": "collective",
                "write_signature": format!("sig-{idx:04}"),
                "attest_level": "self_signed"
            }),
            embedding: None,
            embedding_space: None,
            original_tier: Some(Tier::Short.as_str()),
            original_expires_at: None,
            reflection_depth: 0,
            atomised_into: None,
            atom_of: None,
            memory_kind: MemoryKind::Observation.as_str(),
            entity_id: None,
            persona_version: None,
            citations_json: "[]".to_string(),
            source_uri: None,
            source_span_json: None,
            confidence_source: ConfidenceSource::CallerProvided.as_str(),
            confidence_signals_json: None,
            confidence_decayed_at: None,
            mentioned_entity_id: None,
            version: 1,
            lifecycle_state: LifecycleState::Open.as_str(),
            kind_provenance: None,
            valid_from: None,
            valid_until: None,
            cid: None,
        }
    }
}

fn build_corpus() -> (Vec<ArchiveFixture>, Vec<ArchiveFixture>) {
    // Rich sentinel indices spread across page 1 (0, 1, 2), page 2 (1000, 1001, 1002),
    // and page 3 (1499 for alpha; 1049 for beta).
    let rich_alpha: BTreeSet<usize> = [0, 1, 2, 600, 1000, 1001, 1002, ALPHA_COUNT - 1]
        .into_iter()
        .collect();
    let rich_beta: BTreeSet<usize> = [0, 1, 2, 500, BETA_COUNT - 1].into_iter().collect();

    let mut rows = Vec::with_capacity(TOTAL_COUNT);
    let mut sentinels = Vec::new();
    for i in 0..ALPHA_COUNT {
        let is_rich = rich_alpha.contains(&i);
        let row = make_fixture(NS_ALPHA, i, is_rich);
        if is_rich {
            sentinels.push(row.clone());
        }
        rows.push(row);
    }
    for i in 0..BETA_COUNT {
        let is_rich = rich_beta.contains(&i);
        let row = make_fixture(NS_BETA, i, is_rich);
        if is_rich {
            sentinels.push(row.clone());
        }
        rows.push(row);
    }
    (rows, sentinels)
}

fn seed_sqlite_archived(db_path: &Path, rows: &[ArchiveFixture]) {
    let conn = Connection::open(db_path).expect("open sqlite db for seeding");
    conn.execute_batch("BEGIN IMMEDIATE;").expect("begin tx");
    {
        let mut stmt = conn
            .prepare(
                "INSERT INTO archived_memories (
                    id, tier, namespace, title, content, tags, priority, confidence,
                    source, access_count, created_at, updated_at, last_accessed_at,
                    expires_at, archived_at, archive_reason, metadata,
                    embedding, embedding_dim, embedding_space, original_tier,
                    original_expires_at, reflection_depth, atomised_into, atom_of,
                    memory_kind, entity_id, persona_version, citations, source_uri,
                    source_span, confidence_source, confidence_signals,
                    confidence_decayed_at, mentioned_entity_id, version,
                    lifecycle_state, encrypted_envelope, kind_provenance,
                    valid_from, valid_until, cid
                ) VALUES (
                    ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,
                    ?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,
                    ?33,?34,?35,?36,?37,NULL,?38,?39,?40,?41
                )",
            )
            .expect("prepare sqlite archive insert");
        for r in rows {
            let emb_blob = r.embedding.as_deref().map(encode_embedding_blob);
            let emb_dim = r
                .embedding
                .as_ref()
                .map(|v| i32::try_from(v.len()).expect("dim fits i32"));
            stmt.execute(params![
                r.id,
                r.tier,
                r.namespace,
                r.title,
                r.content,
                r.tags_json,
                r.priority,
                r.confidence,
                r.source,
                r.access_count,
                r.created_at.to_rfc3339(),
                r.updated_at.to_rfc3339(),
                r.last_accessed_at.map(|t| t.to_rfc3339()),
                r.expires_at.map(|t| t.to_rfc3339()),
                r.archived_at.to_rfc3339(),
                r.archive_reason,
                r.metadata.to_string(),
                emb_blob,
                emb_dim,
                r.embedding_space,
                r.original_tier,
                r.original_expires_at.map(|t| t.to_rfc3339()),
                r.reflection_depth,
                r.atomised_into,
                r.atom_of,
                r.memory_kind,
                r.entity_id,
                r.persona_version,
                r.citations_json,
                r.source_uri,
                r.source_span_json,
                r.confidence_source,
                r.confidence_signals_json,
                r.confidence_decayed_at,
                r.mentioned_entity_id,
                r.version,
                r.lifecycle_state,
                r.kind_provenance,
                r.valid_from,
                r.valid_until,
                r.cid,
            ])
            .expect("insert sqlite archive fixture");
        }
    }
    conn.execute_batch("COMMIT;").expect("commit seed tx");
}

fn sqlite_archived_ids(db_path: &Path) -> BTreeSet<String> {
    let conn = Connection::open(db_path).expect("open sqlite db");
    let mut stmt = conn
        .prepare("SELECT id FROM archived_memories")
        .expect("prepare id query");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query ids")
        .map(|r| r.expect("row id"))
        .collect()
}

fn sqlite_live_ids(db_path: &Path) -> BTreeSet<String> {
    let conn = Connection::open(db_path).expect("open sqlite db");
    let mut stmt = conn
        .prepare("SELECT id FROM memories")
        .expect("prepare live id query");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("query live ids")
        .map(|r| r.expect("live row id"))
        .collect()
}

fn parse_utc(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .unwrap_or_else(|e| panic!("invalid RFC3339 timestamp '{s}': {e}"))
        .with_timezone(&Utc)
}

fn assert_sqlite_sentinel_matches(db_path: &Path, expected: &ArchiveFixture) {
    let conn = Connection::open(db_path).expect("open sqlite dst");
    let row = ai_memory::portability::read::read_archived_memory(&conn, &expected.id)
        .expect("read_archived_memory")
        .unwrap_or_else(|| {
            panic!(
                "missing archived row '{}' on SQLite destination",
                expected.id
            )
        });

    assert_eq!(row.memory.id, expected.id);
    assert_eq!(row.memory.tier.as_str(), expected.tier);
    assert_eq!(row.memory.namespace, expected.namespace);
    assert_eq!(row.memory.title, expected.title);
    assert_eq!(row.memory.content, expected.content);
    let expected_tags: Vec<String> = serde_json::from_str(&expected.tags_json).unwrap();
    assert_eq!(row.memory.tags, expected_tags);
    assert_eq!(row.memory.priority, expected.priority);
    assert!((row.memory.confidence - expected.confidence).abs() < 1e-9);
    assert_eq!(row.memory.source, expected.source);
    assert_eq!(row.memory.access_count, expected.access_count);
    assert_eq!(parse_utc(&row.memory.created_at), expected.created_at);
    assert_eq!(parse_utc(&row.memory.updated_at), expected.updated_at);
    assert_eq!(
        row.memory.last_accessed_at.as_deref().map(parse_utc),
        expected.last_accessed_at
    );
    assert_eq!(
        row.memory.expires_at.as_deref().map(parse_utc),
        expected.expires_at
    );
    assert_eq!(parse_utc(&row.archived_at), expected.archived_at);
    assert_eq!(row.archive_reason, expected.archive_reason);
    assert_eq!(row.memory.metadata, expected.metadata);
    let got_vec = row
        .embedding
        .as_deref()
        .map(|b| decode_embedding_blob(b).expect("decode sqlite embedding blob"));
    assert_eq!(
        got_vec, expected.embedding,
        "embedding mismatch for {}",
        expected.id
    );
    assert_eq!(
        row.embedding_dim,
        expected
            .embedding
            .as_ref()
            .map(|v| i32::try_from(v.len()).unwrap())
    );
    assert_eq!(row.embedding_space, expected.embedding_space);
    assert_eq!(
        row.original_tier.as_ref().map(Tier::as_str),
        expected.original_tier
    );
    assert_eq!(
        row.original_expires_at.as_deref().map(parse_utc),
        expected.original_expires_at
    );
    assert_eq!(row.memory.reflection_depth, expected.reflection_depth);
    assert_eq!(row.atomised_into, expected.atomised_into);
    assert_eq!(row.atom_of, expected.atom_of);
    assert_eq!(row.memory.memory_kind.as_str(), expected.memory_kind);
    assert_eq!(row.memory.entity_id, expected.entity_id);
    assert_eq!(row.memory.persona_version, expected.persona_version);
    let exp_cites: Vec<ai_memory::models::Citation> =
        serde_json::from_str(&expected.citations_json).unwrap();
    assert_eq!(row.memory.citations, exp_cites);
    assert_eq!(row.memory.source_uri, expected.source_uri);
    let exp_span: Option<ai_memory::models::SourceSpan> = expected
        .source_span_json
        .as_deref()
        .map(|s| serde_json::from_str(s).unwrap());
    assert_eq!(row.memory.source_span, exp_span);
    assert_eq!(
        row.memory.confidence_source.as_str(),
        expected.confidence_source
    );
    let exp_signals: Option<ai_memory::models::ConfidenceSignals> = expected
        .confidence_signals_json
        .as_deref()
        .map(|s| serde_json::from_str(s).unwrap());
    assert_eq!(row.memory.confidence_signals, exp_signals);
    assert_eq!(
        row.memory.confidence_decayed_at,
        expected.confidence_decayed_at
    );
    assert_eq!(row.mentioned_entity_id, expected.mentioned_entity_id);
    assert_eq!(row.memory.version, expected.version);
    assert_eq!(
        row.memory.lifecycle_state.as_str(),
        expected.lifecycle_state
    );
    assert_eq!(row.kind_provenance, expected.kind_provenance);
    assert_eq!(row.memory.valid_from, expected.valid_from);
    assert_eq!(row.memory.valid_until, expected.valid_until);
    assert_eq!(row.memory.cid, expected.cid);
}

fn assert_report_archive_counters(
    report: &migrate::MigrationReport,
    expected_read: usize,
    expected_written: usize,
    expected_skipped: usize,
    context: &str,
) {
    assert!(
        report.errors.is_empty(),
        "#9946 ({context}): expected empty errors, got: {:?}",
        report.errors
    );
    let v = serde_json::to_value(report).expect("serialize MigrationReport");
    let got_read = v
        .get("archived_read")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            panic!("#9946 ({context}): MigrationReport missing archived_read field: {v}")
        });
    let got_written = v
        .get("archived_written")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            panic!("#9946 ({context}): MigrationReport missing archived_written field: {v}")
        });
    let got_skipped = v
        .get("archived_skipped")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| {
            panic!("#9946 ({context}): MigrationReport missing archived_skipped field: {v}")
        });
    assert_eq!(
        usize::try_from(got_read).unwrap(),
        expected_read,
        "#9946 ({context}): archived_read mismatch"
    );
    assert_eq!(
        usize::try_from(got_written).unwrap(),
        expected_written,
        "#9946 ({context}): archived_written mismatch"
    );
    assert_eq!(
        usize::try_from(got_skipped).unwrap(),
        expected_skipped,
        "#9946 ({context}): archived_skipped mismatch"
    );
    if !report.dry_run {
        assert_eq!(
            got_read,
            got_written + got_skipped,
            "#9946 ({context}): invariant archived_read == archived_written + archived_skipped violated"
        );
    }
}

#[cfg(feature = "sal-postgres")]
async fn seed_pg_archived(pg_url: &str, rows: &[ArchiveFixture]) {
    let pool = sqlx::PgPool::connect(pg_url)
        .await
        .expect("connect pg pool for seeding");
    let mut tx = pool.begin().await.expect("begin pg seed tx");
    for r in rows {
        let emb_vec = r.embedding.clone().map(pgvector::Vector::from);
        let emb_dim = r
            .embedding
            .as_ref()
            .map(|v| i32::try_from(v.len()).expect("dim fits i32"));
        let tags_val: serde_json::Value = serde_json::from_str(&r.tags_json).unwrap();
        sqlx::query(
            "INSERT INTO archived_memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, archived_at, archive_reason, metadata,
                embedding, embedding_dim, embedding_space, original_tier,
                original_expires_at, reflection_depth, atomised_into, atom_of,
                memory_kind, entity_id, persona_version, citations, source_uri,
                source_span, confidence_source, confidence_signals,
                confidence_decayed_at, mentioned_entity_id, version,
                lifecycle_state, encrypted_envelope, kind_provenance,
                valid_from, valid_until, cid
            ) VALUES (
                $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
                $18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,
                $33,$34,$35,$36,$37,NULL,$38,$39,$40,$41
            )",
        )
        .bind(&r.id)
        .bind(r.tier)
        .bind(&r.namespace)
        .bind(&r.title)
        .bind(&r.content)
        .bind(&tags_val)
        .bind(r.priority)
        .bind(r.confidence)
        .bind(r.source)
        .bind(r.access_count)
        .bind(r.created_at)
        .bind(r.updated_at)
        .bind(r.last_accessed_at)
        .bind(r.expires_at)
        .bind(r.archived_at)
        .bind(r.archive_reason)
        .bind(&r.metadata)
        .bind(emb_vec)
        .bind(emb_dim)
        .bind(&r.embedding_space)
        .bind(r.original_tier)
        .bind(r.original_expires_at)
        .bind(r.reflection_depth)
        .bind(r.atomised_into.map(|v| i32::try_from(v).unwrap()))
        .bind(&r.atom_of)
        .bind(r.memory_kind)
        .bind(&r.entity_id)
        .bind(r.persona_version)
        .bind(&r.citations_json)
        .bind(&r.source_uri)
        .bind(&r.source_span_json)
        .bind(r.confidence_source)
        .bind(&r.confidence_signals_json)
        .bind(&r.confidence_decayed_at)
        .bind(&r.mentioned_entity_id)
        .bind(r.version)
        .bind(r.lifecycle_state)
        .bind(&r.kind_provenance)
        .bind(&r.valid_from)
        .bind(&r.valid_until)
        .bind(&r.cid)
        .execute(&mut *tx)
        .await
        .expect("insert pg archive fixture");
    }
    tx.commit().await.expect("commit pg seed tx");
    pool.close().await;
}

#[cfg(feature = "sal-postgres")]
async fn pg_archived_ids(pg_url: &str) -> BTreeSet<String> {
    let pool = sqlx::PgPool::connect(pg_url).await.expect("connect pg");
    let ids: Vec<(String,)> = sqlx::query_as("SELECT id FROM archived_memories")
        .fetch_all(&pool)
        .await
        .expect("query pg archived ids");
    pool.close().await;
    ids.into_iter().map(|(id,)| id).collect()
}

#[cfg(feature = "sal-postgres")]
async fn pg_live_ids(pg_url: &str) -> BTreeSet<String> {
    let pool = sqlx::PgPool::connect(pg_url).await.expect("connect pg");
    let ids: Vec<(String,)> = sqlx::query_as("SELECT id FROM memories")
        .fetch_all(&pool)
        .await
        .expect("query pg live ids");
    pool.close().await;
    ids.into_iter().map(|(id,)| id).collect()
}

#[cfg(feature = "sal-postgres")]
async fn assert_pg_sentinel_matches(pg_url: &str, expected: &ArchiveFixture) {
    use sqlx::Row;
    let pool = sqlx::PgPool::connect(pg_url).await.expect("connect pg");
    let row = sqlx::query(
        "SELECT id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, archived_at, archive_reason, metadata,
                embedding, embedding_dim, embedding_space, original_tier,
                original_expires_at, reflection_depth, atomised_into, atom_of,
                memory_kind, entity_id, persona_version, citations, source_uri,
                source_span, confidence_source, confidence_signals,
                confidence_decayed_at, mentioned_entity_id, version,
                lifecycle_state, kind_provenance, valid_from, valid_until, cid
         FROM archived_memories WHERE id = $1",
    )
    .bind(&expected.id)
    .fetch_optional(&pool)
    .await
    .expect("select pg archived sentinel")
    .unwrap_or_else(|| {
        panic!(
            "missing archived row '{}' on Postgres destination",
            expected.id
        )
    });

    assert_eq!(row.try_get::<String, _>("id").unwrap(), expected.id);
    assert_eq!(row.try_get::<String, _>("tier").unwrap(), expected.tier);
    assert_eq!(
        row.try_get::<String, _>("namespace").unwrap(),
        expected.namespace
    );
    assert_eq!(row.try_get::<String, _>("title").unwrap(), expected.title);
    assert_eq!(
        row.try_get::<String, _>("content").unwrap(),
        expected.content
    );
    let got_tags: serde_json::Value = row.try_get("tags").unwrap();
    let exp_tags: serde_json::Value = serde_json::from_str(&expected.tags_json).unwrap();
    assert_eq!(got_tags, exp_tags);
    assert_eq!(
        row.try_get::<i32, _>("priority").unwrap(),
        expected.priority
    );
    assert!((row.try_get::<f64, _>("confidence").unwrap() - expected.confidence).abs() < 1e-9);
    assert_eq!(row.try_get::<String, _>("source").unwrap(), expected.source);
    assert_eq!(
        row.try_get::<i64, _>("access_count").unwrap(),
        expected.access_count
    );
    assert_eq!(
        row.try_get::<DateTime<Utc>, _>("created_at").unwrap(),
        expected.created_at
    );
    assert_eq!(
        row.try_get::<DateTime<Utc>, _>("updated_at").unwrap(),
        expected.updated_at
    );
    assert_eq!(
        row.try_get::<Option<DateTime<Utc>>, _>("last_accessed_at")
            .unwrap(),
        expected.last_accessed_at
    );
    assert_eq!(
        row.try_get::<Option<DateTime<Utc>>, _>("expires_at")
            .unwrap(),
        expected.expires_at
    );
    assert_eq!(
        row.try_get::<DateTime<Utc>, _>("archived_at").unwrap(),
        expected.archived_at
    );
    assert_eq!(
        row.try_get::<String, _>("archive_reason").unwrap(),
        expected.archive_reason
    );
    assert_eq!(
        row.try_get::<serde_json::Value, _>("metadata").unwrap(),
        expected.metadata
    );
    let got_vec: Option<pgvector::Vector> = row.try_get("embedding").unwrap();
    assert_eq!(
        got_vec.map(|v| v.to_vec()),
        expected.embedding,
        "pg embedding mismatch for {}",
        expected.id
    );
    assert_eq!(
        row.try_get::<Option<i32>, _>("embedding_dim").unwrap(),
        expected
            .embedding
            .as_ref()
            .map(|v| i32::try_from(v.len()).unwrap())
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("embedding_space").unwrap(),
        expected.embedding_space
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("original_tier")
            .unwrap()
            .as_deref(),
        expected.original_tier
    );
    assert_eq!(
        row.try_get::<Option<DateTime<Utc>>, _>("original_expires_at")
            .unwrap(),
        expected.original_expires_at
    );
    assert_eq!(
        row.try_get::<Option<i32>, _>("reflection_depth").unwrap(),
        Some(expected.reflection_depth)
    );
    assert_eq!(
        row.try_get::<Option<i32>, _>("atomised_into")
            .unwrap()
            .map(i64::from),
        expected.atomised_into
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("atom_of").unwrap(),
        expected.atom_of
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("memory_kind")
            .unwrap()
            .as_deref(),
        Some(expected.memory_kind)
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("entity_id").unwrap(),
        expected.entity_id
    );
    assert_eq!(
        row.try_get::<Option<i32>, _>("persona_version").unwrap(),
        expected.persona_version
    );
    let got_cites: Option<String> = row.try_get("citations").unwrap();
    let got_cites_v: serde_json::Value =
        serde_json::from_str(got_cites.as_deref().unwrap_or("[]")).unwrap();
    let exp_cites_v: serde_json::Value = serde_json::from_str(&expected.citations_json).unwrap();
    assert_eq!(got_cites_v, exp_cites_v);
    assert_eq!(
        row.try_get::<Option<String>, _>("source_uri").unwrap(),
        expected.source_uri
    );
    let got_span: Option<String> = row.try_get("source_span").unwrap();
    assert_eq!(
        got_span
            .as_deref()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap()),
        expected
            .source_span_json
            .as_deref()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap())
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("confidence_source")
            .unwrap()
            .as_deref(),
        Some(expected.confidence_source)
    );
    let got_sig: Option<String> = row.try_get("confidence_signals").unwrap();
    assert_eq!(
        got_sig
            .as_deref()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap()),
        expected
            .confidence_signals_json
            .as_deref()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap())
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("confidence_decayed_at")
            .unwrap(),
        expected.confidence_decayed_at
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("mentioned_entity_id")
            .unwrap(),
        expected.mentioned_entity_id
    );
    assert_eq!(
        row.try_get::<Option<i64>, _>("version").unwrap(),
        Some(expected.version)
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("lifecycle_state")
            .unwrap()
            .as_deref(),
        Some(expected.lifecycle_state)
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("kind_provenance").unwrap(),
        expected.kind_provenance
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("valid_from").unwrap(),
        expected.valid_from
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("valid_until").unwrap(),
        expected.valid_until
    );
    assert_eq!(
        row.try_get::<Option<String>, _>("cid").unwrap(),
        expected.cid
    );
    pool.close().await;
}

#[derive(Debug, Clone, Copy)]
enum BackendPair {
    SqliteToSqlite,
    #[cfg(feature = "sal-postgres")]
    SqliteToPostgres,
    #[cfg(feature = "sal-postgres")]
    PostgresToSqlite,
    #[cfg(feature = "sal-postgres")]
    PostgresToPostgres,
}

impl BackendPair {
    const fn label(self) -> &'static str {
        match self {
            Self::SqliteToSqlite => "sqlite->sqlite",
            #[cfg(feature = "sal-postgres")]
            Self::SqliteToPostgres => "sqlite->postgres",
            #[cfg(feature = "sal-postgres")]
            Self::PostgresToSqlite => "postgres->sqlite",
            #[cfg(feature = "sal-postgres")]
            Self::PostgresToPostgres => "postgres->postgres",
        }
    }
}

async fn run_backend_pair_matrix(pair: BackendPair) {
    let (rows, sentinels) = build_corpus();
    let expected_alpha: BTreeSet<String> = (0..ALPHA_COUNT)
        .map(|i| format!("arch-alpha-{i:04}"))
        .collect();
    let expected_all: BTreeSet<String> = rows.iter().map(|r| r.id.clone()).collect();
    let label = pair.label();

    let scratch = scratch_dir("pair-");
    let src_sqlite_path = scratch.path().join("src.db");
    let dst_sqlite_path = scratch.path().join("dst.db");

    #[cfg(feature = "sal-postgres")]
    let mut pg_envs = Vec::new();
    #[cfg(feature = "sal-postgres")]
    let mut dst_pg_url: Option<String> = None;

    let src: Box<dyn MemoryStore> = match pair {
        BackendPair::SqliteToSqlite => {
            let store = SqliteStore::open(&src_sqlite_path).expect("open src sqlite");
            seed_sqlite_archived(&src_sqlite_path, &rows);
            Box::new(store)
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres => {
            let store = SqliteStore::open(&src_sqlite_path).expect("open src sqlite");
            seed_sqlite_archived(&src_sqlite_path, &rows);
            Box::new(store)
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite | BackendPair::PostgresToPostgres => {
            let Some(env) = common::postgres_env::PostgresTestEnv::new("mig9946_src").await else {
                assert!(
                    std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_err(),
                    "AI_MEMORY_TEST_POSTGRES_REQUIRE set but AI_MEMORY_TEST_POSTGRES_URL missing"
                );
                eprintln!("skip {label}: AI_MEMORY_TEST_POSTGRES_URL not set");
                return;
            };
            let url = env.url().to_string();
            let store = ai_memory::store::postgres::PostgresStore::connect(&url)
                .await
                .expect("connect src pg");
            seed_pg_archived(&url, &rows).await;
            pg_envs.push(env);
            Box::new(store)
        }
    };

    let dst: Box<dyn MemoryStore> = match pair {
        BackendPair::SqliteToSqlite => {
            Box::new(SqliteStore::open(&dst_sqlite_path).expect("open dst sqlite"))
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite => {
            Box::new(SqliteStore::open(&dst_sqlite_path).expect("open dst sqlite"))
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres | BackendPair::PostgresToPostgres => {
            let Some(env) = common::postgres_env::PostgresTestEnv::new("mig9946_dst").await else {
                assert!(
                    std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_err(),
                    "AI_MEMORY_TEST_POSTGRES_REQUIRE set but AI_MEMORY_TEST_POSTGRES_URL missing"
                );
                eprintln!("skip {label}: AI_MEMORY_TEST_POSTGRES_URL not set");
                return;
            };
            let url = env.url().to_string();
            let store = ai_memory::store::postgres::PostgresStore::connect(&url)
                .await
                .expect("connect dst pg");
            dst_pg_url = Some(url);
            pg_envs.push(env);
            Box::new(store)
        }
    };

    // 1. Dry-run (via migrate dry_run=true AND plan): counts all 2550, writes 0.
    let dry_report = migrate::migrate(src.as_ref(), dst.as_ref(), 1000, None, true).await;
    assert!(dry_report.dry_run);
    assert_report_archive_counters(&dry_report, TOTAL_COUNT, 0, 0, &format!("{label} dry_run"));
    let plan_report = migrate::plan(src.as_ref(), 1000, Some(NS_ALPHA.to_string())).await;
    assert!(plan_report.dry_run);
    assert_report_archive_counters(
        &plan_report,
        ALPHA_COUNT,
        0,
        0,
        &format!("{label} plan ns-alpha"),
    );

    // Destination must still have 0 archived rows after dry-run.
    match pair {
        BackendPair::SqliteToSqlite => {
            assert!(sqlite_archived_ids(&dst_sqlite_path).is_empty());
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite => {
            assert!(sqlite_archived_ids(&dst_sqlite_path).is_empty());
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres | BackendPair::PostgresToPostgres => {
            assert!(
                pg_archived_ids(dst_pg_url.as_deref().unwrap())
                    .await
                    .is_empty()
            );
        }
    }

    // 2. Namespace-filtered migrate (ns-alpha only, 1500 rows across 3 pages of 600).
    let alpha_report = migrate::migrate(
        src.as_ref(),
        dst.as_ref(),
        600,
        Some(NS_ALPHA.to_string()),
        false,
    )
    .await;
    assert_report_archive_counters(
        &alpha_report,
        ALPHA_COUNT,
        ALPHA_COUNT,
        0,
        &format!("{label} ns-alpha"),
    );

    // Check exact ID set on destination after ns-alpha migrate (zero ns-beta rows).
    match pair {
        BackendPair::SqliteToSqlite => {
            assert_eq!(sqlite_archived_ids(&dst_sqlite_path), expected_alpha);
            assert!(sqlite_live_ids(&dst_sqlite_path).is_empty());
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite => {
            assert_eq!(sqlite_archived_ids(&dst_sqlite_path), expected_alpha);
            assert!(sqlite_live_ids(&dst_sqlite_path).is_empty());
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres | BackendPair::PostgresToPostgres => {
            let url = dst_pg_url.as_deref().unwrap();
            assert_eq!(pg_archived_ids(url).await, expected_alpha);
            assert!(pg_live_ids(url).await.is_empty());
        }
    }

    // 3. Full unfiltered migrate (batch_size 1000 -> 3 pages): 1500 skipped + 1050 written.
    let full_report = migrate::migrate(src.as_ref(), dst.as_ref(), 1000, None, false).await;
    assert_report_archive_counters(
        &full_report,
        TOTAL_COUNT,
        BETA_COUNT,
        ALPHA_COUNT,
        &format!("{label} full after ns-alpha"),
    );

    // 4. Idempotent re-run: all 2550 skipped, 0 written, existing destination row NOT overwritten.
    let rerun_report = migrate::migrate(src.as_ref(), dst.as_ref(), 1000, None, false).await;
    assert_report_archive_counters(
        &rerun_report,
        TOTAL_COUNT,
        0,
        TOTAL_COUNT,
        &format!("{label} idempotent rerun"),
    );

    // 5. Verify exact ID set, zero rows in live `memories`, and field-by-field byte equality
    //    on every rich sentinel across all 3 pages and both namespaces.
    let admin_ctx = CallerContext::for_admin(ai_memory::identity::sentinels::AI_MIGRATE);
    let live = dst
        .list(&admin_ctx, &Filter::default())
        .await
        .expect("list dst live memories");
    assert!(
        live.is_empty(),
        "#9946 ({label}): archived rows must NEVER land in live memories table"
    );

    match pair {
        BackendPair::SqliteToSqlite => {
            assert_eq!(sqlite_archived_ids(&dst_sqlite_path), expected_all);
            for s in &sentinels {
                assert_sqlite_sentinel_matches(&dst_sqlite_path, s);
            }
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite => {
            assert_eq!(sqlite_archived_ids(&dst_sqlite_path), expected_all);
            for s in &sentinels {
                assert_sqlite_sentinel_matches(&dst_sqlite_path, s);
            }
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres | BackendPair::PostgresToPostgres => {
            let url = dst_pg_url.as_deref().unwrap();
            assert_eq!(pg_archived_ids(url).await, expected_all);
            for s in &sentinels {
                assert_pg_sentinel_matches(url, s).await;
            }
        }
    }

    // 6. Prove present-id is NEVER overwritten on re-run: tamper one destination row's title,
    //    re-run migrate, and verify the pre-existing destination title survived untouched.
    let sentinel_id = &sentinels[0].id;
    let marker_title = "DEST-PREEXISTING-DO-NOT-OVERWRITE-9946";
    match pair {
        BackendPair::SqliteToSqlite => {
            let conn = Connection::open(&dst_sqlite_path).unwrap();
            conn.execute(
                "UPDATE archived_memories SET title = ?1 WHERE id = ?2",
                params![marker_title, sentinel_id],
            )
            .unwrap();
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite => {
            let conn = Connection::open(&dst_sqlite_path).unwrap();
            conn.execute(
                "UPDATE archived_memories SET title = ?1 WHERE id = ?2",
                params![marker_title, sentinel_id],
            )
            .unwrap();
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres | BackendPair::PostgresToPostgres => {
            let pool = sqlx::PgPool::connect(dst_pg_url.as_deref().unwrap())
                .await
                .unwrap();
            sqlx::query("UPDATE archived_memories SET title = $1 WHERE id = $2")
                .bind(marker_title)
                .bind(sentinel_id)
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        }
    }
    let no_overwrite = migrate::migrate(src.as_ref(), dst.as_ref(), 1000, None, false).await;
    assert_report_archive_counters(
        &no_overwrite,
        TOTAL_COUNT,
        0,
        TOTAL_COUNT,
        &format!("{label} no-overwrite rerun"),
    );
    match pair {
        BackendPair::SqliteToSqlite => {
            let conn = Connection::open(&dst_sqlite_path).unwrap();
            let got: String = conn
                .query_row(
                    "SELECT title FROM archived_memories WHERE id = ?1",
                    params![sentinel_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                got, marker_title,
                "re-run must never overwrite existing archive row"
            );
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::PostgresToSqlite => {
            let conn = Connection::open(&dst_sqlite_path).unwrap();
            let got: String = conn
                .query_row(
                    "SELECT title FROM archived_memories WHERE id = ?1",
                    params![sentinel_id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                got, marker_title,
                "re-run must never overwrite existing archive row"
            );
        }
        #[cfg(feature = "sal-postgres")]
        BackendPair::SqliteToPostgres | BackendPair::PostgresToPostgres => {
            let pool = sqlx::PgPool::connect(dst_pg_url.as_deref().unwrap())
                .await
                .unwrap();
            let (got,): (String,) =
                sqlx::query_as("SELECT title FROM archived_memories WHERE id = $1")
                    .bind(sentinel_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            pool.close().await;
            assert_eq!(
                got, marker_title,
                "re-run must never overwrite existing archive row"
            );
        }
    }
    #[cfg(feature = "sal-postgres")]
    drop(pg_envs);
}

#[tokio::test]
async fn migrate_copies_archived_memories_sqlite_to_sqlite_9946() {
    run_backend_pair_matrix(BackendPair::SqliteToSqlite).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn migrate_copies_archived_memories_sqlite_to_postgres_9946() {
    run_backend_pair_matrix(BackendPair::SqliteToPostgres).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn migrate_copies_archived_memories_postgres_to_sqlite_9946() {
    run_backend_pair_matrix(BackendPair::PostgresToSqlite).await;
}

#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn migrate_copies_archived_memories_postgres_to_postgres_9946() {
    run_backend_pair_matrix(BackendPair::PostgresToPostgres).await;
}

/// Issue #9946 proposed-fix scale pin: 100,000 archive rows migrate within a
/// bounded wall-clock budget (60s) with zero errors and exact counters.
#[tokio::test]
async fn migrate_copies_100k_archived_memories_within_bound_9946() {
    const ARCHIVE_SCALE_N_9946: usize = 100_000;
    let scratch = scratch_dir("scale-100k-");
    let src_path = scratch.path().join("src100k.db");
    let dst_path = scratch.path().join("dst100k.db");

    let src = SqliteStore::open(&src_path).expect("open src 100k sqlite");
    let dst = SqliteStore::open(&dst_path).expect("open dst 100k sqlite");

    {
        let conn = Connection::open(&src_path).expect("seed 100k sqlite");
        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin");
        {
            let mut stmt = conn
                .prepare(
                    "INSERT INTO archived_memories (
                        id, tier, namespace, title, content, tags, priority, confidence,
                        source, access_count, created_at, updated_at, archived_at,
                        archive_reason, metadata, version, lifecycle_state
                    ) VALUES (
                        ?1, 'mid', 'scale-9946', ?2, ?3, '[]', 5, 1.0,
                        'test', 0, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                        '2026-01-02T00:00:00+00:00', 'ttl_expired', '{}', 1, 'open'
                    )",
                )
                .expect("prepare 100k insert");
            for i in 0..ARCHIVE_SCALE_N_9946 {
                let id = format!("scale-{i:06}");
                let title = format!("t-{i}");
                let body = format!("b-{i}");
                stmt.execute(params![id, title, body])
                    .expect("insert 100k row");
            }
        }
        conn.execute_batch("COMMIT;").expect("commit 100k seed");
    }

    let start = Instant::now();
    let report = migrate::migrate(&src, &dst, 1000, None, false).await;
    let elapsed = start.elapsed();

    assert_report_archive_counters(
        &report,
        ARCHIVE_SCALE_N_9946,
        ARCHIVE_SCALE_N_9946,
        0,
        "100k sqlite->sqlite",
    );
    assert!(
        elapsed.as_secs() < 60,
        "#9946: 100k archive migration exceeded 60s bound: {elapsed:?}"
    );
    let dst_conn = Connection::open(&dst_path).expect("open dst 100k");
    let dst_count: i64 = dst_conn
        .query_row("SELECT COUNT(*) FROM archived_memories", [], |r| r.get(0))
        .expect("count dst 100k");
    assert_eq!(usize::try_from(dst_count).unwrap(), ARCHIVE_SCALE_N_9946);
}

/// #9946 — Table-coverage ratchet over a live PostgreSQL schema: every base
/// table in the connected schema must appear in `MIGRATE_COPIED_TABLES` or
/// `MIGRATE_OMITTED_TABLES_ALLOWLIST` with a non-empty reason.
#[cfg(feature = "sal-postgres")]
#[tokio::test]
async fn migrate_table_coverage_ratchet_postgres_9946() {
    use std::collections::BTreeMap;

    let Some(env) = common::postgres_env::PostgresTestEnv::new("mig9946_ratchet").await else {
        assert!(
            std::env::var("AI_MEMORY_TEST_POSTGRES_REQUIRE").is_err(),
            "AI_MEMORY_TEST_POSTGRES_REQUIRE set but AI_MEMORY_TEST_POSTGRES_URL missing"
        );
        eprintln!("skip pg ratchet: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let url = env.url().to_string();
    let _pg = ai_memory::store::postgres::PostgresStore::connect(&url)
        .await
        .expect("connect pg for ratchet");

    let copied: BTreeSet<&str> = migrate::MIGRATE_COPIED_TABLES.iter().copied().collect();
    let omitted: BTreeMap<&str, &str> = migrate::MIGRATE_OMITTED_TABLES_ALLOWLIST
        .iter()
        .copied()
        .collect();

    let pool = sqlx::PgPool::connect(&url).await.expect("connect pg pool");
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT table_name \
         FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' \
         ORDER BY table_name ASC",
    )
    .fetch_all(&pool)
    .await
    .expect("list pg tables");
    pool.close().await;

    assert!(
        !rows.is_empty(),
        "#9946 PG ratchet: initialized schema must contain base tables"
    );
    let missing: Vec<&str> = rows
        .iter()
        .map(|(t,)| t.as_str())
        .filter(|t| !copied.contains(t) && !omitted.contains_key(t))
        .collect();
    assert!(
        missing.is_empty(),
        "#9946 PG ratchet: Postgres table(s) neither copied by migrate nor on \
         MIGRATE_OMITTED_TABLES_ALLOWLIST with a reason: {missing:?}"
    );
}
