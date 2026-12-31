// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #9944 — the PostgreSQL half of the restore-fidelity matrix (GA
//! standard 4, proven restore).
//!
//! The SQLite cells live in `tests/restore_fidelity_9944.rs`; both use the one
//! shared comparison in `tests/common/restore_snapshot.rs`. A PostgreSQL store
//! has no CLI backup/restore or `export --full`: its restore paths are the
//! admin export/import (`GET /api/v1/export` walks `export_memories_page` +
//! `export_links_page`; `POST /api/v1/import` lands each row through
//! `MemoryStore::store` and each edge through `MemoryStore::link`) and the
//! archive (`archive_by_ids` then `archive_restore`). These cells drive those
//! trait calls on two scratch databases and compare EVERY table and EVERY
//! column of every non-system schema (`public` and the AGE graph schema)
//! under a per-path classification, plus the ratchet that keeps the
//! classification in step with the live schema.
//!
//! Each cell mints its own scratch databases (`common::pg_barrier::ScratchDb`,
//! dropped on unwind) and creates `age` before `vector` in each (#9930). The
//! admin URL comes from `common::pg_isolate::isolated_url()`; with
//! `AI_MEMORY_TEST_PG_ISOLATE=1` a missing URL is a failure, never a skip.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

use ai_memory::store::{MemoryStoreArchivePortability, MemoryStoreCore, MemoryStoreGovernance};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt as _;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};

use ai_memory::models::{Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, MemoryStore};
use sqlx::Row as _;

#[allow(unused_imports)]
use crate::common;
#[allow(unused_imports)]
use common::pg_barrier;

// #7232 - the shared keystore sandbox: arm before any `get_or_create_keypair`
// so sealed-row tests never touch the host's live `~/.config/ai-memory/keys/`.
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

//
#[allow(unused_imports)]
use crate::restore_snapshot;
// #10382: a self-test for every check of the comparison (no server needed).
//
#[allow(unused_imports)]
use crate::restore_harness_selftest;

use restore_snapshot::{
    Carry, Classification, ColumnEntry, MIN_SOURCE_ROWS, Row, SchemaBaseline, SchemaObject,
    SqlValue, StoreSnapshot, TableEntry, TableSnapshot, assert_restored, source_store,
};

// ── corpus constants (the same corpus as the SQLite cells) ─────────────────

/// The embedding dimension of the production embedder the issue names.
const EMBEDDING_DIM: usize = 768;
/// The same dimension as the schema bootstrap takes it.
const EMBEDDING_DIM_U32: u32 = 768;
/// The embedding space every corpus vector is stamped with.
const EMBEDDING_SPACE: &str = "fidelity-9944/model#768";
const NAMESPACE_A: &str = "fidelity-9944-alpha";
const NAMESPACE_B: &str = "fidelity-9944-beta/child";
/// The owner of every corpus row.
const CORPUS_AGENT: &str = "ai:fidelity-9944";
const UNICODE_TITLE: &str = "réstore — 復元 — استعادة — 🧠🔁";
const UNICODE_CONTENT: &str = "e\u{301} ﬁ ß 𝔘 \u{200d} 👩‍💻 — byte-exact or bust";
const EMPTY_TAGS_TITLE: &str = "empty-fields row";
/// The shortest content the validator accepts.
const MINIMAL_CONTENT: &str = "·";
const ARCHIVE_REASON: &str = "fidelity-9944";
/// Fixed future stamps, so a restamp by the restore is always visible.
const CREATED_AT: &str = "2031-04-01T10:00:00.000000+00:00";
const UPDATED_AT: &str = "2031-04-02T11:30:00.123456+00:00";
/// Scratch database prefix (`<prefix>_<unix>_<hex>`, swept by age).
const SCRATCH_PREFIX: &str = "fid9944";
/// Rows per export page: smaller than the corpus, so the walk pages.
const EXPORT_PAGE_LIMIT: usize = 2;
/// The upper bound on export pages; a walk that needs more is a defect.
const EXPORT_PAGE_CAP: usize = 64;
/// Extensions every scratch database creates, `age` first (#9930).
const EXTENSIONS: &[&str] = &["age", "vector"];
/// Schemas that hold no store data.
const SYSTEM_SCHEMAS: &[&str] = &["pg_catalog", "information_schema", "ag_catalog"];
/// The env flag under which a missing URL is a failure.
const ISOLATE_FLAG: &str = "AI_MEMORY_TEST_PG_ISOLATE";

/// One live corpus row: `(title, namespace, tier, content, tags, with_embedding)`.
type CorpusRow = (
    &'static str,
    &'static str,
    Tier,
    &'static str,
    &'static [&'static str],
    bool,
);

/// `(title, namespace, tier, content, tags, with_embedding)`.
const LIVE_ROWS: &[CorpusRow] = &[
    (
        UNICODE_TITLE,
        NAMESPACE_A,
        Tier::Long,
        UNICODE_CONTENT,
        &["unicode", "ü"],
        true,
    ),
    (
        "mid tier row",
        NAMESPACE_A,
        Tier::Mid,
        "plain ascii content",
        &["mid"],
        true,
    ),
    (
        "short tier row",
        NAMESPACE_B,
        Tier::Short,
        "short-lived content",
        &[],
        false,
    ),
    (
        EMPTY_TAGS_TITLE,
        NAMESPACE_B,
        Tier::Long,
        MINIMAL_CONTENT,
        &[],
        true,
    ),
];
const ARCHIVED_ROW: (&str, &str, Tier, &str) = (
    "archived row",
    NAMESPACE_A,
    Tier::Long,
    "archived content ✓",
);
/// The embedding seed of the archived row.
const ARCHIVED_SEED: usize = 99;

// ── raw column values the trait funnels do not write (#10014, #10015) ──────
// Every value is written out here; none is read from the code under test.

/// The title of the sealed corpus row (#10015).
const SEALED_TITLE: &str = "sealed row";
/// The plaintext the sealed row's envelope opens to.
const SEALED_PLAINTEXT: &str = "sealed plaintext — 封印 ✓";
const LAST_ACCESSED_AT: &str = "2031-04-03T08:15:00.250000+00:00";
/// The claim window in the canonical micros-`Z` rendering every write funnel
/// stores (`validate::canonical_valid_time_opt`).
const CLAIM_VALID_FROM: &str = "2031-01-01T00:00:00.000000Z";
const CLAIM_VALID_UNTIL: &str = "2099-12-31T23:59:59.000000Z";
const LINK_VALID_FROM: &str = "2031-05-01T00:00:00.000000+00:00";
const LINK_VALID_UNTIL: &str = "2097-02-01T00:00:00.000000+00:00";
/// A `ConfidenceSignals` envelope in its serialised field order.
const CONFIDENCE_SIGNALS: &str = r#"{"source_age_days":12.5,"atom_derivation":false,"prior_corroboration_count":2,"freshness_factor":0.75,"baseline_per_source":0.5}"#;
/// Canonical `WriteClock` rendering every write funnel stores (#10403).
const CONFIDENCE_DECAYED_AT: &str = "2031-04-04T00:00:00+00:00";
const PERSONA_VERSION: i32 = 4;
const ENTITY_ID: &str = "entity-fidelity-9944";
const SOURCE_URI: &str = "file:///fidelity-9944/source.md";
const SOURCE_SPAN: &str = r#"{"start":0,"end":17}"#;
const KIND_PROVENANCE: &str = "declared";
const ATOMISED_INTO: i32 = 2;
const TARGET_AGENT: &str = "ai:fidelity-9944-peer";

// ── classification of the admin export → import path ───────────────────────

const NOT_EXPORT_CLASS: &str = "by design: the admin export carries memories and links only";
/// The AGE graph (`memory_graph.*`) is a regenerable projection of
/// `memory_links`: the destination's `link()` funnel re-projects every edge
/// with graph ids of its own sequence, so the source's ids are not carried.
const GRAPH_PROJECTION: &str = "by design: the AGE graph is re-projected from memory_links by the destination link() with its own graph ids";
const ARCHIVE_NOT_EXPORTED: &str =
    "by design: the admin export walks live memories; the archive is node-local";
const VECTOR_NOT_EXPORTED: &str =
    "by design: memory vectors are regenerable artifacts the destination re-embeds from the text";
/// The lone atom column of the one-column row (vote A-6).
const ONE_COLUMN_ENTITY: &str = "entity-one-column-10034";
/// The attestation class a destination stores for an edge whose signature it
/// cannot prove (L-4, written out here, never read from the code under test).
const UNSIGNED_ATTEST_LEVEL: &str = "unsigned";
/// The admin export carries the A2A task records on its final page, but the
/// import lands memories and links only, so the tasks are dropped (#10024).
const A2A_NOT_IMPORTED: &str = "the admin import drops the a2a_tasks the export carries (#10024)";

/// The admin export page has no at-rest envelope field, so it refuses a
/// sealed row (#10033); the main cells seed none.
const SEALED_ROW_UNSEALED: &str = "the admin export page has no at-rest envelope field, so it refuses a sealed row and the main cell seeds none (#10033)";
/// The main export cells seed no sealed row (#10033); the dedicated cell
/// seeds one and asserts the refusal.
const MAIN_CELL_SEALED: Sealed = Sealed::Absent;
/// The declared vector dimension describes the vector the export does not
/// carry, so it goes with it.
const VECTOR_DIM_NOT_EXPORTED: &str = "by design: embedding_dim declares the vector the export does not carry; the destination re-embeds";
/// The four restore-only atomisation columns the `memory_atom_columns`
/// sidecar carries (#10034; 3-agent vote 71472661).
const ATOM_COLUMNS: &[&str] = &[
    "atomised_into",
    "atom_of",
    "kind_provenance",
    "mentioned_entity_id",
];
/// The top-level key of the atom-column sidecar, written out here rather
/// than taken from the code under test.
const SIDECAR_KEY: &str = "memory_atom_columns";
/// The edge cid mirrors the admin pair drops (#10035).
const LINK_CID_COLUMNS: &[&str] = &["source_cid", "target_cid"];

static EXPORT_IMPORT: Classification = Classification {
    path: "postgres admin export/import",
    tables: &[
        ("memories", Carry::Exact),
        ("memory_links", Carry::Exact),
        ("a2a_delivery_events", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("a2a_delivery_meta", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("a2a_task_memories", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("a2a_tasks", Carry::NotCarried(A2A_NOT_IMPORTED)),
        ("action_edges", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "action_transition_nonces",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("actions", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("agent_api_keys", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("agent_lineage", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "agent_pubkey_challenges",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("agent_pubkey_history", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("agent_quotas", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("agent_subkey_certs", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("archived_memories", Carry::NotCarried(ARCHIVE_NOT_EXPORTED)),
        (
            "archived_memory_links",
            Carry::NotCarried(ARCHIVE_NOT_EXPORTED),
        ),
        ("attested_write_ledger", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("audit_log", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("checkpoints", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "confidence_shadow_observations",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("embed_skip", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("entity_aliases", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "federation_nonce_claims",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("federation_push_dlq", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("forget_tombstones", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("governance_rules", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("kg_projection_outbox", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("leases", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "lineage_integrity_watermark",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("memory_graph.Memory", Carry::NotCarried(GRAPH_PROJECTION)),
        (
            "memory_graph._ag_label_edge",
            Carry::NotCarried(GRAPH_PROJECTION),
        ),
        (
            "memory_graph._ag_label_vertex",
            Carry::NotCarried(GRAPH_PROJECTION),
        ),
        (
            "memory_graph.related_to",
            Carry::NotCarried(GRAPH_PROJECTION),
        ),
        ("memory_payloads", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("memory_revisions", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "memory_transcript_links",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("memory_transcripts", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("model_attestations", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("namespace_meta", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("notify_dedup", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("offloaded_blobs", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("pending_actions", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("recall_observations", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("routine_runs", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("routines", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("row_attestations", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("schema_version", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("signals", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("signed_events", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("signed_events_dlq", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("skill_outcomes", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("skill_resources", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("skills", Carry::NotCarried(NOT_EXPORT_CLASS)),
        (
            "sovereign_clearance_consumptions",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        (
            "sovereign_clearance_grants",
            Carry::NotCarried(NOT_EXPORT_CLASS),
        ),
        ("subscription_dlq", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("subscription_events", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("subscriptions", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("sync_peer_contact", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("sync_pull_seq", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("sync_seq_counter", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("sync_state", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("token_cost_counters", Carry::NotCarried(NOT_EXPORT_CLASS)),
        ("transcript_line_dedup", Carry::NotCarried(NOT_EXPORT_CLASS)),
    ],
    lossy: &[
        ("memories", "embedding", VECTOR_NOT_EXPORTED),
        ("memories", "embedding_space", VECTOR_NOT_EXPORTED),
        ("memories", "embedding_dim", VECTOR_DIM_NOT_EXPORTED),
    ],
    rederived: &[restore_snapshot::Rederived {
        table: "memories",
        column: "sync_seq",
        reason: "node-local monotonic sync cursor (#9082 v107); each store assigns its own sequence",
        expect: restore_snapshot::Expect::PositiveInteger,
    }],
    sparse: &[],
    null_columns: &[
        ("memories", "encrypted_envelope", SEALED_ROW_UNSEALED),
        (
            "memories",
            "payload_blake3_digest",
            "v112 CV-B2 optional binary-sidecar digest (#10765/#10806); NULL for plain utf8_text corpus rows",
        ),
        (
            "memories",
            "verifier_kind",
            "v112 CV-B1 optional verifier provenance (#10765); NULL on unverified corpus rows",
        ),
        (
            "memories",
            "verifier_model_family",
            "v112 CV-B1 optional verifier model family (#10765); NULL on unverified corpus rows",
        ),
    ],
    schema: SchemaBaseline::Destination,
};

// ── scratch stores ──────────────────────────────────────────────────────────

/// The admin URL, or `None` to skip (only when isolation is not requested).
fn admin_url() -> Option<String> {
    let url = common::pg_isolate::isolated_url();
    if url.is_none() {
        assert_ne!(
            std::env::var(ISOLATE_FLAG).ok().as_deref(),
            Some("1"),
            "{ISOLATE_FLAG}=1 but no Postgres URL resolved: the PG cell must run, not skip"
        );
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
    }
    url
}

/// A scratch database with `age` then `vector`, and a store on it.
async fn scratch_store(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
    let _ = key_dir_sandbox::pin();
    let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
        .await
        .expect("create scratch database");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&db.url())
        .await
        .expect("connect scratch database");
    for ext in EXTENSIONS {
        sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
    }
    pool.close().await;
    let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM_U32)
        .await
        .expect("connect store");
    (db, store)
}

fn ctx() -> CallerContext {
    CallerContext::for_agent(CORPUS_AGENT)
}

/// A deterministic 768-dimension embedding, distinct per `seed`.
fn embedding(seed: usize) -> Vec<f32> {
    (0..EMBEDDING_DIM)
        .map(|i| {
            let x = u32::try_from((i * 31 + seed * 7919) % 10_007).expect("small");
            f32::from_bits(0x3c00_0000 | (x << 4)) - 0.5
        })
        .collect()
}

fn corpus_memory(title: &str, ns: &str, tier: Tier, content: &str, tags: &[&str]) -> Memory {
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
        priority: 7,
        confidence: 0.875,
        source: "import".to_string(),
        created_at: CREATED_AT.to_string(),
        updated_at: UPDATED_AT.to_string(),
        metadata: serde_json::json!({
            "agent_id": CORPUS_AGENT,
            "content_principal": "unknown",
            "note": "ünïcode ✓"
        }),
        ..Memory::default()
    }
}

fn edge(source_id: &str, target_id: &str) -> MemoryLink {
    MemoryLink {
        source_id: source_id.to_string(),
        target_id: target_id.to_string(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: CREATED_AT.to_string(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

/// The corpus agent's keypair, enrolled in the pinned key directory the
/// destination's re-verification reads (L-9).
fn enrolled_keypair() -> ai_memory::identity::keypair::AgentKeypair {
    let key_dir = key_dir_sandbox::pin();
    ai_memory::identity::keypair::ensure_keypair(CORPUS_AGENT, key_dir, false)
        .expect("enroll corpus keypair");
    ai_memory::identity::keypair::load(CORPUS_AGENT, key_dir).expect("load corpus keypair")
}

struct Corpus {
    live: Vec<String>,
    archived: String,
    /// The sealed live row, when the shape seeds one.
    sealed: Option<String>,
    /// Held for the life of the cell: the lineage-DAG flag is process-global
    /// and both the seed `link()` and the destination import read it.
    _dag: tokio::sync::MutexGuard<'static, ()>,
}

/// Serialises every cell that seeds a corpus over the process-global
/// lineage-DAG flag (#10386 cells flip it on).
static DAG_LOCK: Mutex<()> = Mutex::const_new(());

/// Seed the corpus through the trait funnels a postgres daemon writes with.
async fn seed(store: &PostgresStore, sealed: Sealed) -> Corpus {
    let dag = DAG_LOCK.lock().await;
    ai_memory::config::set_lineage_dag(false);
    let ctx = ctx().with_server_stamped_principal();
    let mut live = Vec::new();
    for (i, (title, ns, tier, content, tags, with_emb)) in LIVE_ROWS.iter().enumerate() {
        let mut mem = corpus_memory(title, ns, tier.clone(), content, tags);
        if i == 0 {
            // #10817 (v113): populate `review_due_at` via `metadata.review_due_at`
            // (synced into `memories.review_due_at` by the v113 trigger) so PG
            // export/import proves `review_due_at` round-trip fidelity.
            mem.metadata["review_due_at"] = serde_json::json!("2035-06-15T12:00:00Z");
        }
        let id = if *with_emb {
            store
                .store_with_embedding(&ctx, &mem, Some(&embedding(i)), Some(EMBEDDING_SPACE))
                .await
        } else {
            store.store(&ctx, &mem).await
        }
        .expect("store corpus row");
        live.push(id);
    }
    let (t, ns, tier, content) = ARCHIVED_ROW;
    let archived_mem = corpus_memory(t, ns, tier, content, &["archived"]);
    let archived = store
        .store_with_embedding(
            &ctx,
            &archived_mem,
            Some(&embedding(ARCHIVED_SEED)),
            Some(EMBEDDING_SPACE),
        )
        .await
        .expect("store archived row");
    store
        .link(&ctx, &edge(&live[0], &live[1]))
        .await
        .expect("link 0-1");
    // L-9 (3-agent vote (71472661)): the signing key is the one enrolled in
    // the shared key directory, so a destination that holds it re-proves the
    // signature and keeps the exact source attest_level.
    let keypair = enrolled_keypair();
    store
        .link_signed(&ctx, &edge(&live[1], &live[3]), Some(&keypair))
        .await
        .expect("signed link 1-3");
    store
        .link(&ctx, &edge(&live[0], &archived))
        .await
        .expect("link to archived");
    store
        .set_namespace_standard(&ctx, NAMESPACE_A, &live[0], None)
        .await
        .expect("namespace standard A");
    store
        .set_namespace_standard(&ctx, NAMESPACE_B, &live[3], Some(NAMESPACE_A))
        .await
        .expect("namespace standard B");
    let moved = store
        .archive_by_ids(&ctx, std::slice::from_ref(&archived), Some(ARCHIVE_REASON))
        .await
        .expect("archive");
    assert_eq!(moved, 1, "the archived corpus row must move to the archive");
    set_raw_columns(store, &live).await;
    let sealed = match sealed {
        Sealed::Present => Some(seed_sealed_row(store).await),
        Sealed::Absent => None,
    };
    Corpus {
        live,
        archived,
        sealed,
        _dag: dag,
    }
}

/// Whether the corpus holds a sealed live row (#10015; CBC-02: an enum, not
/// a bool). A path that loses the class seeds `Absent` in its main cell and
/// names the tracked defect; its dedicated red cell seeds `Present`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sealed {
    Present,
    Absent,
}

/// Execute one raw UPDATE on the source and require exactly `want` rows changed.
async fn raw_update(
    pool: &sqlx::PgPool,
    q: sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments>,
    what: &str,
    want: u64,
) {
    let done = q
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(done.rows_affected(), want, "{what}: rows changed");
}

/// One live row whose content is sealed (#10015): empty content and the
/// envelope in `encrypted_envelope`, as the at-rest seal funnel leaves it.
async fn seed_sealed_row(store: &PostgresStore) -> String {
    let _ = key_dir_sandbox::pin();
    let mem = corpus_memory(SEALED_TITLE, NAMESPACE_A, Tier::Long, "", &["sealed"]);
    let id = store.store(&ctx(), &mem).await.expect("store sealed row");
    let kp = ai_memory::encryption::get_or_create_keypair(CORPUS_AGENT).expect("x25519 keypair");
    let envelope =
        ai_memory::encryption::encrypt(SEALED_PLAINTEXT, &kp.public).expect("seal plaintext");
    raw_update(
        store.pool(),
        sqlx::query("UPDATE memories SET encrypted_envelope = $1 WHERE id = $2")
            .bind(envelope.to_bytes())
            .bind(&id),
        "sealed envelope",
        1,
    )
    .await;
    id
}

/// Set every optional `memories` / `memory_links` column the trait funnels
/// leave NULL, so no compared column passes vacuously (#10014).
async fn set_raw_columns(store: &PostgresStore, live: &[String]) {
    let pool = store.pool();
    raw_update(
        pool,
        sqlx::query(
            "UPDATE memories SET last_accessed_at = $1::timestamptz, valid_from = $2, \
             valid_until = $3, confidence_signals = $4, confidence_decayed_at = $5, \
             persona_version = $6, entity_id = $7, source_uri = $8, source_span = $9, \
             kind_provenance = $10, atomised_into = $11, embedding_dim = $12, \
             metadata = metadata || jsonb_build_object('target_agent_id', $13::text, \
             'kind_provenance', $10::text) \
             WHERE id = $14",
        )
        .bind(LAST_ACCESSED_AT)
        .bind(CLAIM_VALID_FROM)
        .bind(CLAIM_VALID_UNTIL)
        .bind(CONFIDENCE_SIGNALS)
        .bind(CONFIDENCE_DECAYED_AT)
        .bind(PERSONA_VERSION)
        .bind(ENTITY_ID)
        .bind(SOURCE_URI)
        .bind(SOURCE_SPAN)
        .bind(KIND_PROVENANCE)
        .bind(ATOMISED_INTO)
        .bind(i32::try_from(EMBEDDING_DIM).expect("small"))
        .bind(TARGET_AGENT)
        .bind(&live[0]),
        "memories optional columns",
        1,
    )
    .await;
    raw_update(
        pool,
        sqlx::query(
            "UPDATE memories SET atom_of = $1, \
             mentioned_entity_id = $2, \
             kind_provenance = $3, \
             metadata = metadata || jsonb_build_object('entity_id', $2::text, \
             'kind_provenance', $3::text) WHERE id = $4",
        )
        .bind(&live[0])
        .bind(ENTITY_ID)
        .bind(KIND_PROVENANCE)
        .bind(&live[1]),
        "memories atom columns",
        1,
    )
    .await;
    // Vote A-6 (3-agent vote 71472661): one live row sets exactly ONE of the
    // four atom columns, with no metadata mirror, so only the sidecar can
    // carry it.
    raw_update(
        pool,
        sqlx::query(
            "UPDATE memories SET atomised_into = NULL, atom_of = NULL, \
             kind_provenance = NULL, mentioned_entity_id = $1 WHERE id = $2",
        )
        .bind(ONE_COLUMN_ENTITY)
        .bind(&live[2]),
        "memories one atom column",
        1,
    )
    .await;
    raw_update(
        pool,
        sqlx::query(
            // The cid mirrors hold each endpoint's `memories.cid`, as the
            // lineage-DAG link funnel writes them (`models::link` source_cid).
            "UPDATE memory_links SET valid_until = $1::timestamptz, \
             valid_from = $4::timestamptz, \
             source_cid = (SELECT cid FROM memories WHERE id = $2), \
             target_cid = (SELECT cid FROM memories WHERE id = $3) \
             WHERE source_id = $2 AND target_id = $3",
        )
        .bind(LINK_VALID_UNTIL)
        .bind(&live[0])
        .bind(&live[1])
        .bind(LINK_VALID_FROM),
        "memory_links optional columns",
        1,
    )
    .await;
}

// ── typed full-store snapshot (sqlx) ────────────────────────────────────────

/// One JSON value of `to_jsonb(row)`, typed: NULL, bool, integer, real and
/// text keep their JSON kind; a nested array or object is its JSON text.
fn value_from_json(v: &serde_json::Value) -> SqlValue {
    match v {
        serde_json::Value::Null => SqlValue::Null,
        serde_json::Value::String(s) => SqlValue::text(s),
        serde_json::Value::Bool(b) => SqlValue::Bool(*b),
        // Integer, Real and Text stay distinct (#10019): `1`, `1.0` and `"1"`
        // are three different cells.
        serde_json::Value::Number(n) => n.as_i64().map_or_else(
            || {
                SqlValue::real(
                    n.as_f64()
                        .unwrap_or_else(|| panic!("json number {n} does not fit f64")),
                )
            },
            SqlValue::Integer,
        ),
        other @ (serde_json::Value::Array(_) | serde_json::Value::Object(_)) => {
            SqlValue::text(&other.to_string())
        }
    }
}

/// Every base table of every non-system schema, every column. A `public`
/// table keeps its bare name; any other schema's table is `schema.table`.
async fn snapshot(store: &PostgresStore) -> StoreSnapshot {
    let pool = store.pool();
    let current: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(pool)
        .await
        .expect("current_schema");
    let names = sqlx::query(
        "SELECT table_schema::text AS s, table_name::text AS t FROM information_schema.tables \
         WHERE table_type = 'BASE TABLE' AND table_schema <> ALL($1) \
         AND table_schema NOT LIKE 'pg_toast%' AND table_schema NOT LIKE 'pg_temp%' \
         ORDER BY 1, 2",
    )
    .bind(SYSTEM_SCHEMAS)
    .fetch_all(pool)
    .await
    .expect("list tables");
    let mut tables = BTreeMap::new();
    for r in names {
        let (schema, table): (String, String) = (r.get("s"), r.get("t"));
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT column_name::text FROM information_schema.columns \
             WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
        )
        .bind(&schema)
        .bind(&table)
        .fetch_all(pool)
        .await
        .expect("list columns");
        let quoted = format!(
            "{}.{}",
            pg_barrier::quote_ident(&schema),
            pg_barrier::quote_ident(&table)
        );
        let raw: Vec<String> =
            sqlx::query_scalar(&format!("SELECT to_jsonb(t)::text FROM {quoted} t"))
                .fetch_all(pool)
                .await
                .unwrap_or_else(|e| panic!("table {quoted} is unreadable in the snapshot: {e}"));
        let mut rows: Vec<Row> = raw
            .iter()
            .map(|j| {
                let obj: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_str(j).expect("row json");
                obj.iter()
                    .map(|(k, v)| (k.clone(), value_from_json(v)))
                    .collect()
            })
            .collect();
        rows.sort();
        let key = if schema == current {
            table
        } else {
            format!("{schema}.{table}")
        };
        tables.insert(key, TableSnapshot { columns, rows });
    }
    StoreSnapshot {
        tables,
        schema: schema_objects(pool, &current).await,
    }
}

/// The schema of the current schema (#10017): every column with its type,
/// default and nullability, every index, every non-internal trigger, and every
/// view with its definition.
async fn schema_objects(pool: &sqlx::PgPool, current: &str) -> Vec<SchemaObject> {
    let mut schema = Vec::new();
    let columns = sqlx::query(
        "SELECT table_name::text AS t, column_name::text AS c, data_type::text AS d, \
         coalesce(column_default::text, '') AS f, is_nullable::text AS n \
         FROM information_schema.columns WHERE table_schema = $1",
    )
    .bind(current)
    .fetch_all(pool)
    .await
    .expect("schema columns");
    for r in columns {
        let (table, column): (String, String) = (r.get("t"), r.get("c"));
        let (ty, default, nullable): (String, String, String) =
            (r.get("d"), r.get("f"), r.get("n"));
        schema.push(SchemaObject {
            kind: "column".to_string(),
            name: format!("{table}.{column}"),
            table,
            sql: SqlValue::text(&format!("{ty}|{default}|{nullable}")),
        });
    }
    let indexes = sqlx::query(
        "SELECT tablename::text AS t, indexname::text AS i, indexdef::text AS d \
         FROM pg_indexes WHERE schemaname = $1",
    )
    .bind(current)
    .fetch_all(pool)
    .await
    .expect("schema indexes");
    for r in indexes {
        let (table, name, def): (String, String, String) = (r.get("t"), r.get("i"), r.get("d"));
        schema.push(SchemaObject {
            kind: "index".to_string(),
            name,
            table,
            sql: SqlValue::text(&def),
        });
    }
    let triggers = sqlx::query(
        "SELECT c.relname::text AS tbl, t.tgname::text AS name, \
         pg_get_triggerdef(t.oid)::text AS def \
         FROM pg_trigger t \
         JOIN pg_class c ON c.oid = t.tgrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND NOT t.tgisinternal",
    )
    .bind(current)
    .fetch_all(pool)
    .await
    .expect("schema triggers");
    for r in triggers {
        let (table, tgname, def): (String, String, String) =
            (r.get("tbl"), r.get("name"), r.get("def"));
        schema.push(SchemaObject {
            kind: "trigger".to_string(),
            name: format!("{table}.{tgname}"),
            table,
            sql: SqlValue::text(&def),
        });
    }
    let views = sqlx::query(
        "SELECT viewname::text AS v, definition::text AS d \
         FROM pg_views WHERE schemaname = $1",
    )
    .bind(current)
    .fetch_all(pool)
    .await
    .expect("schema views");
    for r in views {
        let (view, def): (String, String) = (r.get("v"), r.get("d"));
        schema.push(SchemaObject {
            kind: "view".to_string(),
            name: view.clone(),
            table: view,
            sql: SqlValue::text(&def),
        });
    }
    schema.sort();
    schema
}

/// The corpus really holds every field class, so a green compare is never vacuous.
fn assert_corpus_is_rich(s: &StoreSnapshot) {
    for (table, min) in [
        ("memories", LIVE_ROWS.len()),
        ("memory_links", 2),
        ("namespace_meta", 2),
        ("archived_memories", 1),
    ] {
        assert!(
            s.row_count(table) >= min,
            "corpus {table} holds {} rows, want >= {min}",
            s.row_count(table)
        );
    }
}

// ── the export → import path ────────────────────────────────────────────────

/// The SAL-adapter cell: page through the `PostgresStore` export methods the
/// admin handler calls (`export_memories_page`, `export_links_page`), then
/// land every row through the adapter's `store()` and every edge through
/// `restore_link()`, the one link write the admin import makes (#10388). It
/// proves the postgres adapter pair; the shipped handlers themselves are
/// proven by `pg_router_export_then_import_reproduces_memories_and_links_9944`
/// (S3 / C3, #10016), which a handler mutant turns red.
async fn export_import(src: &PostgresStore, dst: &PostgresStore) {
    let as_of = chrono::Utc::now();
    let mut cursor = None;
    let (mut memories, mut links, mut atoms) = (Vec::new(), Vec::new(), Vec::new());
    let admin = CallerContext::for_admin(CORPUS_AGENT);
    for _ in 0..EXPORT_PAGE_CAP {
        let page = src
            .export_memories_page(cursor.as_ref(), EXPORT_PAGE_LIMIT, as_of, None)
            .await
            .expect("export page");
        assert_eq!(page.undecryptable, 0, "the corpus has no undecryptable row");
        // #10034 — the page's atomisation columns, read exactly as the admin
        // export handler reads them for the rows it carries.
        let carried: Vec<String> = page.memories.iter().map(|m| m.id.clone()).collect();
        atoms.extend(
            src.read_atom_columns(&admin, &carried)
                .await
                .expect("read the page's atom columns"),
        );
        let survivors: HashSet<String> = page.memories.iter().map(|m| m.id.clone()).collect();
        let page_links = src
            .export_links_page(&page.scope, &survivors)
            .await
            .expect("export links page");
        links.extend(page_links.links);
        memories.extend(page.memories);
        cursor.clone_from(&page.next_cursor);
        if cursor.is_none() {
            break;
        }
    }
    assert!(
        cursor.is_none(),
        "the export walk did not finish in {EXPORT_PAGE_CAP} pages"
    );
    let ctx = ctx().with_server_stamped_principal();
    // #10400/#10397 — import through the single-transaction PG admin import
    // funnel (`import_rows`, which uses `PgVersionVectorMode::PreserveSource`)
    // rather than `store()` (`LocalWrite`, which re-stamps the destination
    // node's own clock).
    let outcome = dst
        .import_rows(
            &ctx,
            ai_memory::store::AdminImportRequest {
                caller: CORPUS_AGENT.to_string(),
                memories,
                links,
                atom_entries: atoms,
                agent_lineage: Vec::new(),
                signed_events: Vec::new(),
                quarantine_unverified: false,
            },
        )
        .await
        .expect("import_rows");
    assert_eq!(
        outcome.errors,
        Vec::<String>::new(),
        "every corpus row lands without error"
    );
    assert_eq!(
        outcome.link_receipt.admission.forged_skipped, 0,
        "no corpus link is forged: {:?}",
        outcome.link_receipt.warnings
    );
}

/// #9949: `store_with_embedding` and the import's `store()` stamp the local
/// `metadata.version_vector` by the same rule, so every vector row comes
/// back with exactly the clock its source had. No column entry hides it.
#[tokio::test(flavor = "multi_thread")]
async fn pg_export_then_import_reproduces_memories_and_links_9944() {
    let Some(admin) = admin_url() else { return };
    let (_src_db, src) = scratch_store(&admin).await;
    let (_dst_db, dst) = scratch_store(&admin).await;
    let _corpus = seed(&src, MAIN_CELL_SEALED).await;
    let before = snapshot(&src).await;
    assert_corpus_is_rich(&before);
    let dst_schema = snapshot(&dst).await.schema;
    export_import(&src, &dst).await;
    assert_eq!(
        before,
        snapshot(&src).await,
        "the export changed its SOURCE store"
    );
    assert_restored(
        &EXPORT_IMPORT,
        &source_store(&EXPORT_IMPORT, before),
        &snapshot(&dst).await,
        &dst_schema,
    );
}

// ── the production router over a postgres store (the HTTP export → import) ──

/// The admin the router cells present: the corpus owner, so the import's
/// caller restamp of `metadata.agent_id` is the identity the rows already hold.
const ROUTER_ADMIN: &str = CORPUS_AGENT;
/// The admin's enrolled per-agent key, sent as `X-API-Key` (#8494).
const ROUTER_ADMIN_TOKEN: &str = "fidelity-9944-admin-token-0123456789abcdef";
const EXPORT_ROUTE: &str = "/api/v1/export";
const IMPORT_ROUTE: &str = "/api/v1/import";
/// The largest response body a corpus page may take.
const BODY_LIMIT: usize = 8 * 1024 * 1024;

fn admin_enrolled_registry() -> Arc<ai_memory::handlers::identity_binding::EnrolledAgentKeys> {
    let registry = Arc::new(ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty());
    registry.mutate(|m| {
        *m = std::collections::HashMap::from([(
            ai_memory::handlers::identity_binding::api_key_sha256_hex(ROUTER_ADMIN_TOKEN),
            ROUTER_ADMIN.to_string(),
        )]);
    });
    registry
}

/// The production router (`ai_memory::build_router`) over `store` with
/// `storage_backend = Postgres`, so the handler's postgres branch runs.
fn router_for(store: PostgresStore) -> axum::Router {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("scratch sqlite");
    let db: Db = Arc::new(Mutex::new((
        conn,
        std::path::PathBuf::from(":memory:"),
        ResolvedTtl::default(),
        true,
    )));
    let store: Arc<dyn MemoryStore> = Arc::new(store);
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Postgres,
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![ROUTER_ADMIN.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: admin_enrolled_registry(),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::clone(&app_state.enrolled_agent_keys),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

async fn send(router: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = router.clone().oneshot(req).await.expect("router call");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), BODY_LIMIT)
        .await
        .expect("response body");
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

fn admin_request(method: &str, uri: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("x-agent-id", ROUTER_ADMIN)
        .header("x-api-key", ROUTER_ADMIN_TOKEN)
}

/// Page through `GET /api/v1/export` on the source router, then post every
/// memory and link to `POST /api/v1/import` on the destination router: the
/// shipped handlers end to end, not a copy of their bodies.
async fn router_export_import(src: &PostgresStore, dst: &PostgresStore) -> Value {
    router_export_import_with(src, dst, |_| {}).await
}

/// [`router_export_import`] with `edit` applied to the import body before it
/// is posted: a hand-edited bundle. Returns the import receipt.
async fn router_export_import_with(
    src: &PostgresStore,
    dst: &PostgresStore,
    edit: impl FnOnce(&mut Value),
) -> Value {
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let (src_router, dst_router) = (router_for(src.clone()), router_for(dst.clone()));
    let first = format!("{EXPORT_ROUTE}?limit={EXPORT_PAGE_LIMIT}");
    let mut uri = first.clone();
    let (mut memories, mut links) = (Vec::new(), Vec::new());
    // Each page carries the sidecar for its own rows (#10034); the key is
    // absent on a page with no atom state.
    let mut atom_columns: Vec<Value> = Vec::new();
    let mut finished = false;
    for _ in 0..EXPORT_PAGE_CAP {
        let (status, page) = send(
            &src_router,
            admin_request("GET", &uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "export {uri}: {page}");
        for (key, sink) in [("memories", &mut memories), ("links", &mut links)] {
            let rows = page[key]
                .as_array()
                .unwrap_or_else(|| panic!("export {uri}: no {key} array: {page}"));
            sink.extend(rows.iter().cloned());
        }
        if let Some(rows) = page.get(SIDECAR_KEY).and_then(Value::as_array) {
            atom_columns.extend(rows.iter().cloned());
        }
        let Some(c) = page["next_cursor"].as_str() else {
            finished = true;
            break;
        };
        uri = format!("{first}&cursor={c}");
    }
    assert!(
        finished,
        "the router export walk did not finish in {EXPORT_PAGE_CAP} pages"
    );
    let mut body = json!({ "memories": memories, "links": links });
    if !atom_columns.is_empty() {
        body[SIDECAR_KEY] = Value::Array(atom_columns);
    }
    edit(&mut body);
    let (status, receipt) = send(
        &dst_router,
        admin_request("POST", IMPORT_ROUTE)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).expect("import body")))
            .expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "import: {receipt}");
    receipt
}

/// S3 / C3 (#10016): the shipped `/api/v1/export` and `/api/v1/import`
/// handlers on a postgres `AppState` reproduce every carried row exactly.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_export_then_import_reproduces_memories_and_links_9944() {
    let Some(admin) = admin_url() else { return };
    let (_src_db, src) = scratch_store(&admin).await;
    let (_dst_db, dst) = scratch_store(&admin).await;
    let _corpus = seed(&src, MAIN_CELL_SEALED).await;
    let before = snapshot(&src).await;
    assert_corpus_is_rich(&before);
    let dst_schema = snapshot(&dst).await.schema;
    router_export_import(&src, &dst).await;
    assert_eq!(
        before,
        snapshot(&src).await,
        "the router export changed its SOURCE store"
    );
    assert_restored(
        &EXPORT_IMPORT,
        &source_store(&EXPORT_IMPORT, before),
        &snapshot(&dst).await,
        &dst_schema,
    );
}

// ── dedicated red cells for the tracked admin-path defects ─────────────────

/// One router export → import of a corpus with the given shape: the corpus,
/// the source image and the restored image.
async fn router_run(sealed: Sealed) -> Option<(Corpus, StoreSnapshot, StoreSnapshot)> {
    let run = router_run_with(sealed, |_| {}).await?;
    Some((run.corpus, run.before, run.restored))
}

/// One router export → import run: the corpus, both images and the receipt.
struct RouterRun {
    corpus: Corpus,
    before: StoreSnapshot,
    restored: StoreSnapshot,
    receipt: Value,
}

/// [`router_run`] with `edit` applied to the import body (a hand-edited
/// bundle).
async fn router_run_with(sealed: Sealed, edit: impl FnOnce(&mut Value)) -> Option<RouterRun> {
    let admin = admin_url()?;
    let (_src_db, src) = scratch_store(&admin).await;
    let (_dst_db, dst) = scratch_store(&admin).await;
    let corpus = seed(&src, sealed).await;
    let before = snapshot(&src).await;
    assert_corpus_is_rich(&before);
    let receipt = router_export_import_with(&src, &dst, edit).await;
    let restored = snapshot(&dst).await;
    Some(RouterRun {
        corpus,
        before,
        restored,
        receipt,
    })
}

/// `table` rows keyed by `key`, projected onto `columns`.
fn keyed_columns(
    s: &StoreSnapshot,
    table: &str,
    key: &[&str],
    columns: &[&str],
) -> BTreeMap<Vec<Option<SqlValue>>, Vec<Option<SqlValue>>> {
    let pick = |r: &Row, cols: &[&str]| cols.iter().map(|c| r.get(*c).cloned()).collect();
    s.tables[table]
        .rows
        .iter()
        .map(|r| (pick(r, key), pick(r, columns)))
        .collect()
}

/// Some source row of `table` sets each of `columns` (the red cell is not
/// vacuous), and the restore keeps them row for row.
fn assert_columns_kept(
    before: &StoreSnapshot,
    restored: &StoreSnapshot,
    table: &str,
    key: &[&str],
    columns: &[&str],
    defect: &str,
) {
    let want = keyed_columns(before, table, key, columns);
    for (idx, col) in columns.iter().enumerate() {
        assert!(
            want.values()
                .any(|v| v[idx].as_ref().is_some_and(|v| !v.is_null())),
            "{table}.{col}: the corpus never sets it, so the cell would be vacuous"
        );
    }
    let got = keyed_columns(restored, table, key, columns);
    assert_eq!(got, want, "{table} {columns:?} not kept ({defect})");
}

/// The exact refusal code the admin export answers for a store with a sealed
/// row (#10033), written out here rather than taken from the code under test.
const SEALED_REFUSAL_CODE: &str = "SEALED_EXPORT_REFUSED";

/// Fail when the sealed-payload marker is in `bytes` (C-3).
fn assert_no_sealed_plaintext(bytes: &[u8], what: &str) {
    let m = SEALED_PLAINTEXT.as_bytes();
    assert!(
        !bytes.windows(m.len()).any(|w| w == m),
        "{what} holds the plaintext of a sealed payload"
    );
}

/// Every TEXT and BLOB byte of a store image, concatenated, for the marker
/// scan.
fn image_bytes(s: &StoreSnapshot) -> Vec<u8> {
    let mut out = Vec::new();
    for table in s.tables.values() {
        for row in &table.rows {
            for v in row.values() {
                if let SqlValue::Text(b) | SqlValue::Blob(b) = v {
                    out.extend_from_slice(b);
                }
            }
        }
    }
    out
}

/// Defect #10033 (3-agent vote 71472661 V3-STD4-SCOPE C-3): the admin export
/// page carries `models::Memory`, which has no field for the at-rest
/// envelope, so `GET /api/v1/export` of a store that holds a sealed row
/// answers 409 `SEALED_EXPORT_REFUSED` before any page is built. The response,
/// the source and the destination hold no plaintext of the sealed payload,
/// and the destination is never written.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_export_keeps_a_sealed_row_sealed_10033() {
    let Some(admin) = admin_url() else { return };
    let (_src_db, src) = scratch_store(&admin).await;
    let (_dst_db, dst) = scratch_store(&admin).await;
    let corpus = seed(&src, Sealed::Present).await;
    let id = corpus.sealed.expect("the shape seeds a sealed row");
    let before = snapshot(&src).await;
    assert!(
        before
            .rows_where("memories", "id", &id)
            .first()
            .and_then(|r| r.get("encrypted_envelope"))
            .is_some_and(|v| !v.is_null()),
        "the corpus sealed row holds no envelope"
    );
    let dst_before = snapshot(&dst).await;
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let src_router = router_for(src.clone());
    let uri = format!("{EXPORT_ROUTE}?limit={EXPORT_PAGE_LIMIT}");
    let (status, page) = send(
        &src_router,
        admin_request("GET", &uri)
            .body(Body::empty())
            .expect("request"),
    )
    .await;
    assert_no_sealed_plaintext(
        &serde_json::to_vec(&page).expect("response json"),
        "the export response",
    );
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the admin export of a sealed row must refuse: {page}"
    );
    assert_eq!(
        page["code"].as_str(),
        Some(SEALED_REFUSAL_CODE),
        "not the sealed-export refusal: {page}"
    );
    assert!(
        page["memories"].is_null() && page["links"].is_null(),
        "a refused export carried rows: {page}"
    );
    let dst_after = snapshot(&dst).await;
    assert_no_sealed_plaintext(&image_bytes(&dst_after), "the destination store");
    assert_eq!(
        dst_after, dst_before,
        "a refused export wrote the destination"
    );
    assert_eq!(
        before,
        snapshot(&src).await,
        "the refused export changed its SOURCE store"
    );
}

/// Defect #10034: the admin export then import must keep every atomisation,
/// kind-provenance and entity-mention column through the `memory_atom_columns`
/// sidecar (3-agent vote 71472661, A-5 and A-6). The export walk pages
/// (`EXPORT_PAGE_LIMIT` is below the corpus size), so this is also the
/// `export_memories_page` keyset-walk cell: every page must carry the sidecar
/// for its own rows.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_export_keeps_every_atomisation_column_10034() {
    let Some((corpus, before, restored)) = router_run(MAIN_CELL_SEALED).await else {
        return;
    };
    assert!(
        corpus.live.len() > EXPORT_PAGE_LIMIT,
        "the corpus must span more than one export page (vote A-5)"
    );
    let rows = keyed_columns(&before, "memories", &["id"], ATOM_COLUMNS);
    let has_one_col = rows.values().any(|v| {
        v.iter()
            .filter(|c| c.as_ref().is_some_and(|c| !c.is_null()))
            .count()
            == 1
    });
    assert!(
        has_one_col,
        "no corpus row sets exactly one atom column (vote A-6)"
    );
    assert_columns_kept(
        &before,
        &restored,
        "memories",
        &["id"],
        ATOM_COLUMNS,
        "defect #10034",
    );
}

/// Defect #10035, red until it lands: the admin export then import must keep
/// every edge's endpoint cid mirrors. `EXPORT_IMPORT` lists no lossy link
/// column, so the main cells hold the same claim.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_export_keeps_every_link_cid_mirror_10035() {
    let Some((_, before, restored)) = router_run(MAIN_CELL_SEALED).await else {
        return;
    };
    assert_columns_kept(
        &before,
        &restored,
        "memory_links",
        &["source_id", "target_id", "relation"],
        LINK_CID_COLUMNS,
        "defect #10035",
    );
}

// ── #10388 / #10386: the link columns and the attestation rule ─────────────

/// Every `memory_links` column the admin pair must restore byte for byte
/// when the destination re-proves the signature (#10388, L-9).
const LINK_RESTORED_COLUMNS: &[&str] = &[
    "created_at",
    "valid_from",
    "valid_until",
    "observed_by",
    "signature",
    "attest_level",
    "source_cid",
    "target_cid",
];
const LINK_KEY: &[&str] = &["source_id", "target_id", "relation"];
/// An agent no key directory enrols, so its claim cannot be re-proved.
const UNENROLLED_AGENT: &str = "ai:fidelity-10388-unenrolled";
/// A raised claim a bundle may carry for an edge it never proved.
const RAISED_CLAIM: &str = "self_signed";
/// A level no import can re-prove (only a federation receive grants it).
const UNPROVABLE_CLAIM: &str = "signed_by_peer";
/// Carried cid mirrors that differ from anything the destination derives.
const CARRIED_SOURCE_CID: &str = "bafy-carried-source-10386";
const CARRIED_TARGET_CID: &str = "bafy-carried-target-10386";
/// Receipt keys of the attestation rule (L-7), written out here.
const RECEIPT_LOWERED: &str = "links_attest_lowered";
const RECEIPT_FORGED: &str = "links_attest_forged_skipped";
const RECEIPT_WARNINGS: &str = "link_warnings";

fn body_links(body: &mut Value) -> &mut Vec<Value> {
    body["links"].as_array_mut().expect("import body links")
}

fn is_signed(link: &Value) -> bool {
    link.get("signature").is_some_and(|s| !s.is_null())
}

fn restored_links(s: &StoreSnapshot) -> &[Row] {
    &s.tables["memory_links"].rows
}

fn row_text(row: &Row, col: &str) -> Option<String> {
    match row.get(col) {
        Some(SqlValue::Text(b)) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    }
}

fn row_set(row: &Row, col: &str) -> bool {
    row.get(col).is_some_and(|v| !v.is_null())
}

fn receipt_count(receipt: &Value, key: &str) -> Option<u64> {
    receipt.get(key).and_then(Value::as_u64)
}

/// #10388 (L-9): a destination that holds the signer's key restores every
/// link column exactly, the attestation level included.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_export_keeps_every_link_column_10388() {
    let Some((_, before, restored)) = router_run(MAIN_CELL_SEALED).await else {
        return;
    };
    assert_columns_kept(
        &before,
        &restored,
        "memory_links",
        LINK_KEY,
        LINK_RESTORED_COLUMNS,
        "defect #10388",
    );
}

/// #10388 (L-3, L-4, L-5, L-7): a signed edge whose signer the destination
/// does not enrol is stored "unsigned", keeps its signature and `observed_by`
/// bytes, and is counted and named in the receipt.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_import_lowers_an_unprovable_signed_link_10388() {
    let Some(run) = router_run_with(MAIN_CELL_SEALED, |body| {
        for l in body_links(body).iter_mut().filter(|l| is_signed(l)) {
            l["observed_by"] = json!(UNENROLLED_AGENT);
        }
    })
    .await
    else {
        return;
    };
    let signed: Vec<&Row> = restored_links(&run.restored)
        .iter()
        .filter(|r| row_set(r, "signature"))
        .collect();
    assert_eq!(signed.len(), 1, "the signed edge did not land: {signed:?}");
    let row = signed[0];
    assert_eq!(
        row_text(row, "attest_level").as_deref(),
        Some(UNSIGNED_ATTEST_LEVEL)
    );
    assert_eq!(
        row_text(row, "observed_by").as_deref(),
        Some(UNENROLLED_AGENT)
    );
    let src_sig = restored_links(&run.before)
        .iter()
        .find(|r| row_set(r, "signature"))
        .and_then(|r| r.get("signature"))
        .cloned();
    assert_eq!(row.get("signature").cloned(), src_sig, "signature bytes");
    assert_eq!(
        receipt_count(&run.receipt, RECEIPT_LOWERED),
        Some(1),
        "{}",
        run.receipt
    );
    assert_eq!(
        receipt_count(&run.receipt, RECEIPT_FORGED),
        Some(0),
        "{}",
        run.receipt
    );
    let warnings = run.receipt[RECEIPT_WARNINGS].to_string();
    let target = row_text(row, "target_id").expect("target id");
    assert!(
        warnings.contains(&target),
        "no warning names the lowered link: {warnings}"
    );
}

/// #10388 (L-3): a hand-raised claim never lands above what the destination
/// proves: an unsigned edge claiming `self_signed`, and a verified edge
/// claiming a level no import can grant, both land "unsigned".
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_import_never_lands_a_raised_claim_10388() {
    let mut raised = 0u64;
    let Some(run) = router_run_with(MAIN_CELL_SEALED, |body| {
        for l in body_links(body).iter_mut() {
            l["attest_level"] = if is_signed(l) {
                json!(UNPROVABLE_CLAIM)
            } else {
                json!(RAISED_CLAIM)
            };
            raised += 1;
        }
    })
    .await
    else {
        return;
    };
    let links = restored_links(&run.restored);
    assert_eq!(u64::try_from(links.len()).ok(), Some(raised));
    for r in links {
        assert_eq!(
            row_text(r, "attest_level").as_deref(),
            Some(UNSIGNED_ATTEST_LEVEL),
            "a raised claim landed: {r:?}"
        );
    }
    assert!(
        links.iter().any(|r| row_set(r, "signature")),
        "the lowered signed edge lost its signature"
    );
    assert_eq!(
        receipt_count(&run.receipt, RECEIPT_LOWERED),
        Some(raised),
        "{}",
        run.receipt
    );
}

/// #10388 (L-3): a forged signature is skipped and counted; the edge never
/// lands.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_import_skips_a_forged_link_10388() {
    let Some(run) = router_run_with(MAIN_CELL_SEALED, |body| {
        for l in body_links(body).iter_mut().filter(|l| is_signed(l)) {
            let first = l["signature"][0].as_u64().expect("signature byte");
            l["signature"][0] = json!(first ^ 1);
        }
    })
    .await
    else {
        return;
    };
    assert!(
        !restored_links(&run.restored)
            .iter()
            .any(|r| row_set(r, "signature")),
        "a forged edge landed"
    );
    assert_eq!(
        receipt_count(&run.receipt, RECEIPT_FORGED),
        Some(1),
        "{}",
        run.receipt
    );
}

/// #10386 / #9487: a forged carried cid that disagrees with a present
/// endpoint's stored `memories.cid` is refused fail-closed on Postgres (both
/// DAG off and on), while matching carried cids survive regardless of DAG flag.
async fn carried_cids_win(dag_on: bool) {
    // 1. Mismatched carried cids on present endpoints are refused (#9487).
    let Some(forged_run) = router_run_with(MAIN_CELL_SEALED, |body| {
        ai_memory::config::set_lineage_dag(dag_on);
        for l in body_links(body).iter_mut() {
            l["source_cid"] = json!(CARRIED_SOURCE_CID);
            l["target_cid"] = json!(CARRIED_TARGET_CID);
        }
    })
    .await
    else {
        return;
    };
    ai_memory::config::set_lineage_dag(false);
    assert!(
        restored_links(&forged_run.restored).is_empty(),
        "dag_on={dag_on}: #9487 forged carried cids for present endpoints must not land"
    );
    assert!(
        receipt_count(&forged_run.receipt, "links_refused").unwrap_or(0) > 0,
        "dag_on={dag_on}: #9487 forged carried cids must be counted in links_refused: {}",
        forged_run.receipt
    );
    // Release the `DAG_LOCK` guard held inside `forged_run.corpus` before
    // running the second `router_run_with` cell.
    drop(forged_run);

    // 2. Unmodified matching carried cids land identically with DAG off and on (#10386).
    let Some(valid_run) = router_run_with(MAIN_CELL_SEALED, |_body| {
        ai_memory::config::set_lineage_dag(dag_on);
    })
    .await
    else {
        return;
    };
    ai_memory::config::set_lineage_dag(false);
    let links = restored_links(&valid_run.restored);
    assert!(!links.is_empty(), "dag_on={dag_on}: valid links must land");
    let want = keyed_columns(
        &valid_run.before,
        "memory_links",
        LINK_KEY,
        LINK_CID_COLUMNS,
    );
    let got = keyed_columns(
        &valid_run.restored,
        "memory_links",
        LINK_KEY,
        LINK_CID_COLUMNS,
    );
    assert_eq!(
        got.len(),
        want.len(),
        "dag_on={dag_on}: all valid links must land"
    );
    for (k, before_cids) in &want {
        let restored_cids = got
            .get(k)
            .unwrap_or_else(|| panic!("dag_on={dag_on}: missing restored link {k:?}"));
        for (before_cid, restored_cid) in before_cids.iter().zip(restored_cids.iter()) {
            let carried = before_cid.as_ref().is_some_and(|v| !v.is_null());
            if carried {
                assert_eq!(
                    restored_cid, before_cid,
                    "dag_on={dag_on}: matching carried cid must be preserved verbatim"
                );
            } else if dag_on {
                assert!(
                    restored_cid.as_ref().is_some_and(|v| !v.is_null()),
                    "dag_on=true: uncarried cid must backfill from endpoint"
                );
            } else {
                assert!(
                    restored_cid.as_ref().is_none_or(SqlValue::is_null),
                    "dag_on=false: uncarried cid must stay NULL"
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_router_import_keeps_carried_cids_dag_off_10386() {
    carried_cids_win(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_router_import_keeps_carried_cids_dag_on_10386() {
    carried_cids_win(true).await;
}

// ── the archive → restore path ──────────────────────────────────────────────

/// The one `memories` column an archive restore rewrites.
const RESTAMPED_COLUMN: &str = "updated_at";
/// Columns `archive_restore` rewrites on the restored row: `metadata`
/// (`_local_restored_at` restore epoch, #10830 `DIST-P1-3`), `updated_at`
/// (restore timestamp) and `sync_seq` (node-local monotonic sync cursor,
/// #9082 v107, so federation peers pull the restored row).
const ARCHIVE_RESTORE_RESTAMPED: &[&str] = &["metadata", "sync_seq", RESTAMPED_COLUMN];

/// The `memories` row and the `memory_links` rows touching `id`.
fn row_image(s: &StoreSnapshot, id: &str) -> (Vec<Row>, Vec<Row>) {
    let want = SqlValue::text(id);
    let mem = s.rows_where("memories", "id", id);
    let links = s.tables["memory_links"]
        .rows
        .iter()
        .filter(|r| r.get("source_id") == Some(&want) || r.get("target_id") == Some(&want))
        .cloned()
        .collect();
    (mem, links)
}

#[tokio::test(flavor = "multi_thread")]
async fn pg_archive_then_restore_reproduces_the_row_its_embedding_and_its_links_9944() {
    let Some(admin) = admin_url() else { return };
    let (_db, store) = scratch_store(&admin).await;
    let corpus = seed(&store, Sealed::Present).await;
    let ctx = ctx().with_server_stamped_principal();
    assert!(
        store
            .archive_restore(&ctx, &corpus.archived)
            .await
            .expect("restore archived")
    );
    let target = corpus.live[1].clone();
    let before = row_image(&snapshot(&store).await, &target);
    assert_eq!(
        before.0.len(),
        1,
        "the target row is live before the archive"
    );
    let moved = store
        .archive_by_ids(&ctx, std::slice::from_ref(&target), Some(ARCHIVE_REASON))
        .await
        .expect("archive target");
    assert_eq!(moved, 1, "target archived");
    assert!(
        row_image(&snapshot(&store).await, &target).0.is_empty(),
        "archived row left memories"
    );
    assert!(
        store
            .archive_restore(&ctx, &target)
            .await
            .expect("restore target")
    );
    let after = row_image(&snapshot(&store).await, &target);
    assert_eq!(after.0.len(), 1, "the restored memories row is missing");
    let differing: Vec<&str> = before.0[0]
        .keys()
        .filter(|c| before.0[0].get(*c) != after.0[0].get(*c))
        .map(String::as_str)
        .collect();
    assert_eq!(
        differing, ARCHIVE_RESTORE_RESTAMPED,
        "the restored row differs from its pre-archive image in {differing:?}\n before {:?}\n after  {:?}",
        before.0[0], after.0[0]
    );
    // #10830 (`DIST-P1-3`): `metadata` may differ ONLY by the server-stamped
    // `_local_restored_at` RFC3339 key.
    let meta_json = |rows: &[Row]| -> serde_json::Value {
        let raw = rows[0]
            .get("metadata")
            .and_then(SqlValue::as_str)
            .expect("metadata is JSON text");
        serde_json::from_str(raw).expect("parse metadata JSON")
    };
    let before_meta = meta_json(&before.0);
    let mut after_meta = meta_json(&after.0);
    let restored_at = after_meta
        .as_object_mut()
        .expect("metadata object")
        .remove(ai_memory::models::field_names::LOCAL_RESTORED_AT)
        .expect("archive_restore must stamp _local_restored_at");
    chrono::DateTime::parse_from_rfc3339(
        restored_at
            .as_str()
            .expect("_local_restored_at must be a string"),
    )
    .expect("_local_restored_at must be RFC3339");
    assert_eq!(
        after_meta, before_meta,
        "restored metadata must match pre-archive metadata after stripping _local_restored_at"
    );
    let stamp = |rows: &[Row]| match rows[0].get(RESTAMPED_COLUMN) {
        Some(v) if v.as_str().is_some() => v.as_str().unwrap_or_default().to_string(),
        other => panic!("{RESTAMPED_COLUMN} is not UTF-8 text: {other:?}"),
    };
    let restamped = stamp(&after.0);
    assert_ne!(
        restamped,
        stamp(&before.0),
        "the restore rewrites {RESTAMPED_COLUMN}"
    );
    chrono::DateTime::parse_from_rfc3339(&restamped)
        .unwrap_or_else(|e| panic!("{RESTAMPED_COLUMN} {restamped:?} is not RFC 3339: {e}"));
    let sync_seq_of = |rows: &[Row]| match rows[0].get("sync_seq") {
        Some(SqlValue::Integer(n)) => *n,
        other => panic!("sync_seq is not an integer: {other:?}"),
    };
    assert!(
        sync_seq_of(&after.0) > sync_seq_of(&before.0),
        "archive_restore must advance node-local sync_seq: before={} after={}",
        sync_seq_of(&before.0),
        sync_seq_of(&after.0)
    );
    assert_eq!(
        before.1, after.1,
        "the restored row's links differ from their pre-archive image"
    );
}

// ── the ratchet and the mutation probes ─────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn pg_every_live_table_is_classified_9944() {
    let Some(admin) = admin_url() else { return };
    let (_db, store) = scratch_store(&admin).await;
    seed(&store, Sealed::Present).await;
    let problems = EXPORT_IMPORT.ratchet(&snapshot(&store).await);
    assert!(
        problems.is_empty(),
        "classification out of step with the live postgres schema:\n  {}",
        problems.join("\n  ")
    );
}

/// Why the probe may hold sparse tables and unset columns: it tests the
/// comparison itself, so no restore path is under test.
const PROBE_REASON: &str = "by design: the mutation probe compares a store with a mutated copy of itself; no restore path is under test";

/// Every classified table as `Exact`: the probe compares a store with a
/// mutated copy of itself, so nothing may be excused. The tables and columns
/// `snap` leaves sparse or unset are listed with [`PROBE_REASON`].
fn exact_probe_class(snap: &StoreSnapshot) -> &'static Classification {
    let tables: Vec<(&'static str, Carry)> = EXPORT_IMPORT
        .tables
        .iter()
        .map(|(t, _)| (*t, Carry::Exact))
        .collect();
    let mut sparse: Vec<TableEntry> = Vec::new();
    let mut null_columns: Vec<ColumnEntry> = Vec::new();
    for (table, _) in EXPORT_IMPORT.tables {
        let Some(t) = snap.tables.get(*table) else {
            continue;
        };
        if t.rows.len() < MIN_SOURCE_ROWS {
            sparse.push((*table, PROBE_REASON));
        }
        if t.rows.is_empty() {
            continue;
        }
        for col in &t.columns {
            if t.rows
                .iter()
                .all(|r| r.get(col).is_none_or(SqlValue::is_null))
            {
                let col: &'static str = Box::leak(col.clone().into_boxed_str());
                null_columns.push((*table, col, PROBE_REASON));
            }
        }
    }
    Box::leak(Box::new(Classification {
        path: "postgres mutation probe",
        tables: Box::leak(tables.into_boxed_slice()),
        lossy: &[],
        rederived: &[],
        sparse: Box::leak(sparse.into_boxed_slice()),
        null_columns: Box::leak(null_columns.into_boxed_slice()),
        schema: SchemaBaseline::Source,
    }))
}

fn rows_mut<'a>(s: &'a mut StoreSnapshot, table: &str) -> &'a mut Vec<Row> {
    &mut s.tables.get_mut(table).expect("table").rows
}

/// The four mutation classes the issue names, applied to a copy of the seeded
/// postgres store: each must turn the comparison red with the exact difference.
#[tokio::test(flavor = "multi_thread")]
async fn pg_the_comparison_catches_every_mutation_class_9944() {
    let Some(admin) = admin_url() else { return };
    let (_db, store) = scratch_store(&admin).await;
    seed(&store, Sealed::Present).await;
    let snap = snapshot(&store).await;
    assert_corpus_is_rich(&snap);
    let class = exact_probe_class(&snap);
    let src = source_store(class, snap.clone());
    assert_eq!(
        restore_snapshot::compare(class, &src, &snap, &[]),
        Vec::<String>::new(),
        "a store compared with itself is exact"
    );
    let mutate = |name: &str, f: &dyn Fn(&mut StoreSnapshot)| {
        let mut m = snap.clone();
        f(&mut m);
        let diffs = restore_snapshot::compare(class, &src, &m, &[]);
        for d in &diffs {
            eprintln!("probe {name}: {}", d.lines().next().unwrap_or_default());
        }
        diffs
    };
    // 1. drop embeddings
    let diffs = mutate("drop-embeddings", &|s| {
        for r in rows_mut(s, "memories") {
            r.insert("embedding".to_string(), SqlValue::Null);
        }
    });
    assert!(
        diffs
            .iter()
            .any(|d| d.starts_with("memories: ") && d.contains("\n      embedding: source ")),
        "dropped embeddings: {diffs:?}"
    );
    // 2. drop namespace_meta
    let diffs = mutate("drop-namespace_meta", &|s| {
        rows_mut(s, "namespace_meta").clear();
    });
    assert!(
        diffs.iter().any(|d| d.starts_with("namespace_meta: ")),
        "dropped namespace_meta: {diffs:?}"
    );
    // 3. alter one byte of one embedding (one digit of the server's rendering)
    let diffs = mutate("alter-one-byte", &|s| {
        let row = rows_mut(s, "memories")
            .iter_mut()
            .find(|r| matches!(r.get("embedding"), Some(SqlValue::Text(_))))
            .expect("an embedded row");
        if let Some(SqlValue::Text(t)) = row.get_mut("embedding") {
            let at = t.iter().rposition(u8::is_ascii_digit).expect("a digit");
            t[at] = if t[at] == b'9' { b'0' } else { t[at] + 1 };
        }
    });
    assert_eq!(diffs.len(), 1, "one altered byte: {diffs:?}");
    let report = &diffs[0];
    let n = snap.row_count("memories");
    let head =
        format!("memories: {n} source rows, {n} restored rows, 1 source rows not reproduced");
    assert!(report.starts_with(&head), "one altered byte: {report}");
    let named: Vec<&str> = report
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| *l != "--")
        .collect();
    assert_eq!(
        named.len(),
        1,
        "one altered byte names one column: {report}"
    );
    assert!(
        named[0].starts_with("embedding: source "),
        "one altered byte: {report}"
    );
    // 4. drop one link
    let diffs = mutate("drop-one-link", &|s| {
        rows_mut(s, "memory_links").remove(0);
    });
    assert!(
        diffs.iter().any(|d| d.starts_with("memory_links: ")),
        "dropped link: {diffs:?}"
    );
}

// ── 3-agent vote (71472661) T-3 / T-5 / T-7 and the unsigned == absent pin ──

/// Stamp an explicit `"attest_level": "unsigned"` onto every unsigned link in
/// an exported bundle so the L-1 equivalence test proves an explicit
/// `"unsigned"` claim and an absent `attest_level` (now the unified export
/// shape on both SQLite and Postgres since #10409) land identical rows.
fn add_explicit_unsigned_levels(body: &mut Value) -> usize {
    let mut added = 0usize;
    for l in body_links(body).iter_mut() {
        if !is_signed(l) {
            l.as_object_mut()
                .expect("link object")
                .insert("attest_level".to_string(), json!(UNSIGNED_ATTEST_LEVEL));
            added += 1;
        }
    }
    added
}

/// Conductor ruling on L-1: the attestation rule treats an explicit
/// "unsigned" level and an absent one identically, so a bundle carrying
/// explicit `"attest_level": "unsigned"` and a native export (level omitted
/// on both SQLite and Postgres since #10409) land equal rows on Postgres.
#[tokio::test(flavor = "multi_thread")]
async fn pg_import_treats_unsigned_and_absent_levels_alike_10388() {
    let Some(admin) = admin_url() else { return };
    let (_src_db, src) = scratch_store(&admin).await;
    let (_pg_db, absent_dst) = scratch_store(&admin).await;
    let (_sq_db, explicit_dst) = scratch_store(&admin).await;
    let _corpus = seed(&src, MAIN_CELL_SEALED).await;
    let mut added = 0usize;
    router_export_import(&src, &absent_dst).await;
    router_export_import_with(&src, &explicit_dst, |body| {
        added += add_explicit_unsigned_levels(body);
    })
    .await;
    assert!(added > 0, "the corpus carries no unsigned link to stamp");
    let (a, b) = (snapshot(&absent_dst).await, snapshot(&explicit_dst).await);
    assert!(!restored_links(&a).is_empty(), "no link landed");
    assert_eq!(
        restored_links(&a),
        restored_links(&b),
        "an absent level landed differently from an explicit unsigned one"
    );
}

/// #10409 — SQLite and PostgreSQL export identical link shapes: neither
/// `export_links()` nor `GET /api/v1/export` emits `attest_level` on any link
/// (unsigned or signed), and exporting the same corpus from both backends
/// yields identical JSON key sets per link.
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_and_postgres_export_identical_link_keys_10409() {
    let Some(admin) = admin_url() else { return };
    let (_pg_db, pg_store) = scratch_store(&admin).await;
    let _corpus = seed(&pg_store, MAIN_CELL_SEALED).await;

    // Seed the exact same memories & links into a SQLite store via `migrate`.
    let dir = tempfile::TempDir::new().expect("tempdir");
    let sq_path = dir.path().join("sqlite-10409.db");
    let sq_store = ai_memory::store::sqlite::SqliteStore::open(&sq_path).expect("open sqlite");
    let report = ai_memory::migrate::migrate(&pg_store, &sq_store, 50, None, false).await;
    assert!(
        report.errors.is_empty(),
        "migrate pg->sqlite errors: {:?}",
        report.errors
    );

    // 1. Compare `MemoryStore::export_links()` shapes across both backends.
    let mut pg_links = pg_store.export_links().await.expect("pg export_links");
    let mut sq_links = sq_store.export_links().await.expect("sq export_links");
    assert!(!pg_links.is_empty(), "corpus must have links");
    assert_eq!(pg_links.len(), sq_links.len(), "same link count");
    pg_links.sort_by(|a, b| {
        (&a.source_id, &a.target_id, a.relation.as_str()).cmp(&(
            &b.source_id,
            &b.target_id,
            b.relation.as_str(),
        ))
    });
    sq_links.sort_by(|a, b| {
        (&a.source_id, &a.target_id, a.relation.as_str()).cmp(&(
            &b.source_id,
            &b.target_id,
            b.relation.as_str(),
        ))
    });
    for (pg_l, sq_l) in pg_links.iter().zip(sq_links.iter()) {
        assert_eq!(
            pg_l.attest_level, sq_l.attest_level,
            "#10409: Postgres and SQLite export_links must agree on attest_level"
        );
        assert_ne!(
            pg_l.attest_level.as_deref(),
            Some(UNSIGNED_ATTEST_LEVEL),
            "#10409: exported links must omit explicit 'unsigned' attest_level"
        );
        let pg_val = serde_json::to_value(pg_l).expect("pg json");
        let sq_val = serde_json::to_value(sq_l).expect("sq json");
        let pg_keys: std::collections::BTreeSet<&str> = pg_val
            .as_object()
            .expect("pg obj")
            .keys()
            .map(String::as_str)
            .collect();
        let sq_keys: std::collections::BTreeSet<&str> = sq_val
            .as_object()
            .expect("sq obj")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            pg_keys, sq_keys,
            "#10409: link JSON keys must match across Postgres and SQLite"
        );
    }

    // 2. Compare `GET /api/v1/export` paged export links on Postgres: unsigned
    //    links omit `attest_level`, signed links carry their attested level.
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let pg_router = router_for(pg_store.clone());
    let req = admin_request("GET", "/api/v1/export?limit=100")
        .body(Body::empty())
        .expect("export req");
    let (status, page) = send(&pg_router, req).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let page_links = page["links"].as_array().expect("links array");
    assert!(!page_links.is_empty(), "export page must carry links");
    for l in page_links {
        if is_signed(l) {
            assert!(
                l.get("attest_level").and_then(Value::as_str).is_some(),
                "#10409: signed link on GET /api/v1/export must carry its attested level: {l}"
            );
        } else {
            assert!(
                l.get("attest_level").is_none(),
                "#10409: unsigned link on GET /api/v1/export must omit attest_level: {l}"
            );
        }
    }
}

/// T-5 / T-7: the Postgres admin receipt counts every link the request
/// carried exactly once, with stable types: a forged edge, an invalid
/// self-link and the corpus links that land.
#[tokio::test(flavor = "multi_thread")]
async fn pg_admin_receipt_accounts_for_every_link_10393() {
    let mut total = 0u64;
    let Some(run) = router_run_with(MAIN_CELL_SEALED, |body| {
        let links = body_links(body);
        let mut self_link = links[0].clone();
        self_link["target_id"] = self_link["source_id"].clone();
        links.push(self_link);
        for l in links.iter_mut().filter(|l| is_signed(l)) {
            let first = l["signature"][0].as_u64().expect("signature byte");
            l["signature"][0] = json!(first ^ 1);
        }
        total = u64::try_from(links.len()).expect("small");
    })
    .await
    else {
        return;
    };
    let receipt = &run.receipt;
    let count = |key: &str| {
        receipt_count(receipt, key).unwrap_or_else(|| panic!("{key} is a count in {receipt}"))
    };
    let warnings = receipt[RECEIPT_WARNINGS]
        .as_array()
        .unwrap_or_else(|| panic!("{RECEIPT_WARNINGS} is a list in {receipt}"));
    assert!(warnings.iter().all(Value::is_string), "{receipt}");
    let (applied, lowered, forged, refused) = (
        count("links_applied"),
        count(RECEIPT_LOWERED),
        count(RECEIPT_FORGED),
        count("links_refused"),
    );
    assert_eq!((forged, refused), (1, 1), "{receipt}");
    assert_eq!(
        applied + lowered + forged + refused,
        total,
        "every link counted once: {receipt}"
    );
    assert_eq!(
        u64::try_from(restored_links(&run.restored).len()).ok(),
        Some(applied + lowered),
        "applied + lowered is what landed: {receipt}"
    );
}

/// `memory_links` whole rows keyed by [`LINK_KEY`].
fn whole_link_rows(s: &StoreSnapshot) -> BTreeMap<Vec<Option<SqlValue>>, Row> {
    restored_links(s)
        .iter()
        .map(|r| {
            (
                LINK_KEY.iter().map(|c| r.get(*c).cloned()).collect(),
                r.clone(),
            )
        })
        .collect()
}

/// #10388 / #10393 (standard 4): the operator's restore path, the shipped
/// `POST /api/v1/import` handler on a postgres store, over the main corpus
/// with the signer enrolled, lands every `memory_links` row whole and equal
/// to its source row, and its receipt counts every link as applied.
#[tokio::test(flavor = "multi_thread")]
async fn pg_router_import_restores_every_whole_link_row_10388() {
    let mut sent = 0u64;
    let Some(run) = router_run_with(MAIN_CELL_SEALED, |body| {
        sent = u64::try_from(body_links(body).len()).expect("small");
    })
    .await
    else {
        return;
    };
    let receipt = &run.receipt;
    let want = whole_link_rows(&run.before);
    assert!(
        want.values().any(|r| row_set(r, "signature")),
        "the corpus carries a signed link, so the cell is not vacuous"
    );
    assert_eq!(
        u64::try_from(want.len()).ok(),
        Some(sent),
        "the export sent every link"
    );
    assert_eq!(
        whole_link_rows(&run.restored),
        want,
        "whole link rows: {receipt}"
    );
    let count = |key: &str| receipt_count(receipt, key);
    assert_eq!(
        (
            count("links_applied"),
            count(RECEIPT_LOWERED),
            count(RECEIPT_FORGED),
            count("links_refused"),
        ),
        (Some(sent), Some(0), Some(0), Some(0)),
        "{receipt}"
    );
    assert_eq!(receipt[RECEIPT_WARNINGS], json!([]), "{receipt}");
}

/// T-3: `PostgresStore::restore_link` runs the attestation rule itself. A
/// self-declared top level with a signature that does not verify against the
/// enrolled key is skipped, and the same claim with no signature is stored
/// lowered, never at the level the caller supplied.
#[tokio::test(flavor = "multi_thread")]
async fn pg_store_restore_link_ignores_the_claimed_level_10388() {
    use ai_memory::portability::link_restore::{LinkAdmission, LinkRestoreOutcome};
    let Some(admin) = admin_url() else { return };
    let (_db, store) = scratch_store(&admin).await;
    let corpus = seed(&store, MAIN_CELL_SEALED).await;
    let top = "peer_attested";
    let claimed = |target: &str, signature: Option<Vec<u8>>| MemoryLink {
        observed_by: Some(CORPUS_AGENT.to_string()),
        signature,
        attest_level: Some(top.to_string()),
        ..edge(&corpus.live[2], target)
    };
    let forged = claimed(&corpus.live[0], Some(vec![3_u8; 64]));
    let unsigned_claim = claimed(&corpus.live[1], None);
    let mut tally = LinkAdmission::default();
    let mut warnings = Vec::new();
    let first = store
        .restore_link(
            &ctx(),
            &forged,
            ai_memory::portability::link_restore::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        )
        .await
        .expect("forged link is an outcome, not an error");
    let second = store
        .restore_link(
            &ctx(),
            &unsigned_claim,
            ai_memory::portability::link_restore::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        )
        .await
        .expect("claimed link is restored");
    assert_eq!(first, LinkRestoreOutcome::ForgedSkipped);
    assert_eq!(second, LinkRestoreOutcome::Written);
    assert_eq!(
        (tally.lowered, tally.forged_skipped),
        (1, 1),
        "warnings {warnings:?}"
    );
    let snap = snapshot(&store).await;
    let from_probe: Vec<&Row> = restored_links(&snap)
        .iter()
        .filter(|r| row_text(r, "source_id").as_deref() == Some(corpus.live[2].as_str()))
        .collect();
    assert_eq!(
        from_probe.len(),
        1,
        "only the lowered link lands: {from_probe:?}"
    );
    assert_eq!(
        row_text(from_probe[0], "target_id").as_deref(),
        Some(corpus.live[1].as_str())
    );
    assert_eq!(
        row_text(from_probe[0], "attest_level").as_deref(),
        Some(UNSIGNED_ATTEST_LEVEL),
        "the claim never raises the level"
    );
}

/// #10414 N-1 on PostgreSQL: a restored link with no `created_at` is refused
/// with the exact reason the SQLite write gives, and no row lands (the
/// fresh-write path would have stamped it "now").
#[tokio::test(flavor = "multi_thread")]
async fn pg_store_restore_link_refuses_a_link_without_created_at_10414() {
    use ai_memory::portability::link_restore::{
        LINK_NO_CREATED_AT, LinkAdmission, LinkRestoreGates, LinkRestoreOutcome,
    };
    let Some(admin) = admin_url() else { return };
    let (_db, store) = scratch_store(&admin).await;
    let corpus = seed(&store, MAIN_CELL_SEALED).await;
    let undated = MemoryLink {
        created_at: String::new(),
        ..edge(&corpus.live[2], &corpus.live[0])
    };
    let mut tally = LinkAdmission::default();
    let mut warnings = Vec::new();
    let outcome = store
        .restore_link(
            &ctx(),
            &undated,
            LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        )
        .await
        .expect("a refusal is an outcome, not an error");
    assert_eq!(outcome, LinkRestoreOutcome::Refused(LINK_NO_CREATED_AT));
    assert_eq!(
        tally.accounted(),
        0,
        "a refusal counts nothing in the tally"
    );
    let snap = snapshot(&store).await;
    let landed = restored_links(&snap)
        .iter()
        .filter(|r| {
            row_text(r, "source_id").as_deref() == Some(corpus.live[2].as_str())
                && row_text(r, "target_id").as_deref() == Some(corpus.live[0].as_str())
        })
        .count();
    assert_eq!(landed, 0, "the undated link is never stored");
}

/// #10414 M-1 / V-1 / V-3 on PostgreSQL: re-importing the identical row is
/// applied without a write; a row that differs from the stored one is counted
/// `conflict_kept`, named in the warnings, and the stored row stays
/// byte-identical (no UPDATE).
#[tokio::test(flavor = "multi_thread")]
async fn pg_store_restore_link_keeps_a_conflicting_row_untouched_10414() {
    use ai_memory::portability::link_restore::{
        LINK_CONFLICT_PHRASE, LinkAdmission, LinkRestoreGates, LinkRestoreOutcome,
    };
    let Some(admin) = admin_url() else { return };
    let (_db, store) = scratch_store(&admin).await;
    let corpus = seed(&store, MAIN_CELL_SEALED).await;
    let first = MemoryLink {
        valid_until: Some("2097-02-01T00:00:00+00:00".to_string()),
        ..edge(&corpus.live[2], &corpus.live[0])
    };
    let differing = MemoryLink {
        valid_until: Some("2098-03-01T00:00:00+00:00".to_string()),
        ..first.clone()
    };
    let probe = |snap: &StoreSnapshot| -> Vec<Row> {
        restored_links(snap)
            .iter()
            .filter(|r| {
                row_text(r, "source_id").as_deref() == Some(corpus.live[2].as_str())
                    && row_text(r, "target_id").as_deref() == Some(corpus.live[0].as_str())
            })
            .cloned()
            .collect()
    };
    let mut tally = LinkAdmission::default();
    let mut warnings = Vec::new();
    let mut outcomes = Vec::new();
    let mut before = Vec::new();
    for (step, link) in [&first, &first, &differing].into_iter().enumerate() {
        outcomes.push(
            store
                .restore_link(
                    &ctx(),
                    link,
                    LinkRestoreGates::Import,
                    &mut tally,
                    &mut warnings,
                )
                .await
                .expect("a restore outcome, not an error"),
        );
        if step == 0 {
            before = probe(&snapshot(&store).await);
        }
    }
    assert_eq!(before.len(), 1, "the first restore lands one row");
    assert_eq!(
        outcomes,
        [
            LinkRestoreOutcome::Written,
            LinkRestoreOutcome::AlreadyPresent,
            LinkRestoreOutcome::ConflictKept,
        ],
        "identical re-import applies without a write; a differing row is kept, never updated"
    );
    assert_eq!(
        (tally.applied, tally.conflict_kept, tally.accounted()),
        (2, 1, 3),
        "identical counts applied, differing counts conflict_kept: {warnings:?}"
    );
    assert_eq!(
        warnings.len(),
        1,
        "only the conflict is named: {warnings:?}"
    );
    assert!(
        warnings[0].contains(LINK_CONFLICT_PHRASE),
        "the warning names the kept conflict: {warnings:?}"
    );
    assert_eq!(
        probe(&snapshot(&store).await),
        before,
        "the stored row is byte-identical after a conflicting import"
    );
}
