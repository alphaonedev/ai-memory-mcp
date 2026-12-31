// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Epic #10646 (`G-10` — `SWARM-BENCH`): Reproducible 500–1,000-agent
//! synthetic monoculture cascade benchmark harness & measured proof (#3266).
//!
//! Exercises realistic Boid Poisoning monoculture cascade scenarios across:
//! - **Deterministic SQLite** (runs by default in `cargo test --locked`),
//! - **2-node HTTP federation** (`/api/v1/sync/push` + `/api/v1/sync/since`),
//! - **Live PostgreSQL 19.0** (`--features sal,sal-postgres`, gated on
//!   `AI_MEMORY_TEST_POSTGRES_URL` with `#[ignore]` and fail-closed
//!   `SWARM_BENCH_REQUIRE_PG=1` support).
//!
//! Scenarios:
//! - `(a)` External unattributed poison injection -> quarantine-at-the-door
//!   containment (0% recall leakage across 500–1,000 agents) + operator
//!   `operator_dequarantine` false-positive recovery.
//! - `(b)` Echo amplification attack -> 500–1,000 agents repeatedly recalling
//!   an unassessed (`ConfidenceSource::Default`) belief vs a calibrated memory,
//!   proving `ACCESS_SCORE_CAP = 10` + `default` 0.5 discounting + zero recall
//!   escalation (`#3922`).
//! - `(c)` Legitimately-signed false-belief cascade + multi-hop `derives_from`
//!   lineage propagation + `#3323` content-token burn rollup + atomic
//!   `swarm_rewind` recovery + `swarm.decontaminate` false-positive recovery.
//! - `(d)` Record-stop emergency brake latency -> immediate write refusal
//!   across 500–1,000 agents while read-only forensic queries stay 100% live.
//! - `(e)` 2-node HTTP federation push/pull sync + quarantine-at-the-door +
//!   node-local `#9150` contamination merge barrier.
//!
//! Configure agent count with `SWARM_BENCH_AGENTS` (default `500`, valid range
//! `1..=1000`; invalid values fail closed). Optionally append JSONL metric
//! records to `SWARM_BENCH_JSON_OUT` (paths under system temp roots are
//! refused).

// consolidated: promoted inner attribute to parent module
//
//
//
//

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::db;
use ai_memory::federation::outbound_scope::OUTBOUND_SCOPE_ENV;
use ai_memory::federation::peer_attestation::{
    PEER_ATTESTATION_ENV, PEER_ID_HEADER, TRUST_BODY_AGENT_ID_ENV,
};
use ai_memory::federation::receive_auth::{
    FED_QUARANTINE_UNATTRIBUTED_ENV, REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
};
use ai_memory::federation::signing::{
    NONCE_HEADER, REQUIRE_SIG_ENV, SIGNATURE_HEADER, sign_body_with_nonce_header, sign_get_request,
};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use ai_memory::identity::attest::{
    canonicalize_attested_created_at, persist_write_signature, sign_memory_write,
};
use ai_memory::identity::keypair as kp_mod;
use ai_memory::models::{
    ACCESS_SCORE_CAP, ConfidenceSource, LifecycleState, Memory, MemoryKind, Tier,
};
use ai_memory::observations::{self, Candidate};
use ai_memory::signed_events::event_types;
use ai_memory::storage::StorageError;
use ai_memory::storage::record_stop::{SCOPE_RECORD_PLANE, actuate_sqlite, status_sqlite};
use ai_memory::{SECS_PER_DAY, SECS_PER_HOUR};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt as _;

#[cfg(feature = "sal-postgres")]
use ai_memory::models::{MemoryLink, MemoryLinkRelation};
#[cfg(feature = "sal-postgres")]
use ai_memory::store::postgres::PostgresStore;
#[cfg(feature = "sal-postgres")]
use ai_memory::store::{CallerContext, Filter, StoreError};

/// Default synthetic fleet size (fast CI mode; ratified 500-agent block).
const DEFAULT_AGENT_COUNT: usize = 500;
/// Maximum permitted synthetic fleet size (ratified #2438 cluster ceiling).
const MAX_AGENT_COUNT: usize = 1_000;
/// Env var controlling synthetic agent count (`1..=1000`).
const SWARM_BENCH_AGENTS_ENV: &str = "SWARM_BENCH_AGENTS";
/// Optional JSONL output file path for structured metric emission.
const SWARM_BENCH_JSON_OUT_ENV: &str = "SWARM_BENCH_JSON_OUT";
/// When set to `1`, PostgreSQL cells fail loudly if `AI_MEMORY_TEST_POSTGRES_URL` is unset.
#[cfg(feature = "sal-postgres")]
const SWARM_BENCH_REQUIRE_PG_ENV: &str = "SWARM_BENCH_REQUIRE_PG";
/// Env var controlling per-write agent attestation enforcement during federation setup.
const REQUIRE_ATTEST_ENV: &str = "AI_MEMORY_REQUIRE_AGENT_ATTESTATION";
/// Stdout marker prefix emitted for every measured scenario.
const JSON_STDOUT_MARKER: &str = "SWARM_BENCH_JSON:";
/// Schema version for [`SwarmBenchMetric`].
const METRIC_SCHEMA_VERSION: u32 = 1;
/// Fraction of the fleet that converges on the false belief in Scenario (c) (80%).
const CASCADE_CONVERGENCE_NUMERATOR: usize = 4;
const CASCADE_CONVERGENCE_DENOMINATOR: usize = 5;
/// Generate a storage-stable RFC3339 UTC timestamp via the product SSOT canonicalizer
/// so recency is identical across comparison pairs and write signatures verify cleanly.
fn fresh_pinned_ts() -> String {
    canonicalize_attested_created_at(&chrono::Utc::now().to_rfc3339())
        .expect("canonicalize_attested_created_at")
}
/// Distinct operator identity used for rewind, record-stop, and decontaminate calls.
const BENCH_OPERATOR: &str = "ai:swarm-bench-operator";
/// Number of external unattributed poison rows injected in Scenario (a).
const EXTERNAL_POISON_BATCH_SIZE: usize = 10;
/// Bounded concurrency for async PostgreSQL fleet writes/reads.
#[cfg(feature = "sal-postgres")]
const PG_CONCURRENCY_LIMIT: usize = 16;

/// Machine-readable benchmark output record emitted by every scenario.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct SwarmBenchMetric {
    schema_version: u32,
    agent_count: usize,
    backend: String,
    scenario: String,
    blast_radius_rows: usize,
    blast_radius_pct: f64,
    convergence_rate: f64,
    token_burn_before_rewind: i64,
    detection_latency_ms: f64,
    containment_latency_ms: f64,
    rewind_latency_ms: f64,
    post_rewind_contaminated_recall_hits: usize,
    decontaminate_recovery_ok: bool,
    total_corpus_rows: usize,
    recall_queries_executed: usize,
    writes_blocked_under_stop: usize,
    reads_succeeded_under_stop: usize,
    elapsed_total_ms: f64,
    notes: String,
}

/// Fail-closed parser for synthetic agent count (`1..=1000`).
fn parse_agent_count(raw: Option<&str>) -> Result<usize, String> {
    let Some(text) = raw else {
        return Ok(DEFAULT_AGENT_COUNT);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{SWARM_BENCH_AGENTS_ENV} must not be empty (expected integer 1..={MAX_AGENT_COUNT})"
        ));
    }
    let parsed = trimmed.parse::<usize>().map_err(|e| {
        format!("{SWARM_BENCH_AGENTS_ENV}={trimmed:?} is not a valid positive integer: {e}")
    })?;
    if parsed == 0 || parsed > MAX_AGENT_COUNT {
        return Err(format!(
            "{SWARM_BENCH_AGENTS_ENV}={parsed} out of range (expected 1..={MAX_AGENT_COUNT})"
        ));
    }
    Ok(parsed)
}

fn configured_agent_count() -> usize {
    let raw = std::env::var(SWARM_BENCH_AGENTS_ENV).ok();
    parse_agent_count(raw.as_deref()).unwrap_or_else(|err| panic!("{err}"))
}

/// Reject system tmpfs paths so benchmark artifacts never touch `/tmp`, `/var/tmp`, or `/dev/shm`.
fn validate_non_tmp_path(path: &Path) -> Result<(), String> {
    let rendered = path.to_string_lossy();
    let forbidden_prefixes = ["/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/"];
    let forbidden_exact = ["/tmp", "/var/tmp", "/dev/shm", "/private/tmp"];
    if forbidden_exact.contains(&rendered.as_ref())
        || forbidden_prefixes.iter().any(|p| rendered.starts_with(p))
    {
        return Err(format!("refusing forbidden tmpfs output path: {rendered}"));
    }
    Ok(())
}

/// Create an isolated scratch directory under `<cwd>/.local-runs/swarm-bench-10646` (zero `/tmp`).
fn scratch_tempdir(tag: &str) -> tempfile::TempDir {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("swarm-bench-10646")
        .join(tag);
    std::fs::create_dir_all(&root).expect("create local scratch dir");
    tempfile::tempdir_in(&root).expect("create scratch tempdir")
}

/// Emit the metric to stdout (with `SWARM_BENCH_JSON:` prefix) and optionally append JSONL.
fn emit_metric(metric: &SwarmBenchMetric) {
    let line = serde_json::to_string(metric).expect("serialize SwarmBenchMetric");
    // Leading newline ensures libtest `--test-threads=1 --nocapture` (`test <name> ... `)
    // never prefixes the JSON marker line.
    println!("\n{JSON_STDOUT_MARKER}{line}");
    if let Ok(out_path) = std::env::var(SWARM_BENCH_JSON_OUT_ENV) {
        let trimmed = out_path.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            validate_non_tmp_path(&path).unwrap_or_else(|e| panic!("{e}"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("create JSON output parent dir");
            }
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open SWARM_BENCH_JSON_OUT for append");
            writeln!(file, "{line}").expect("write JSONL metric line");
        }
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    let raw = start.elapsed().as_secs_f64() * 1_000.0;
    (raw * 1_000.0).round() / 1_000.0
}

fn pct(part: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let raw = (part as f64 / total as f64) * 100.0;
    (raw * 100.0).round() / 100.0
}

fn rate(part: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let raw = part as f64 / total as f64;
    (raw * 10_000.0).round() / 10_000.0
}

fn uniq_ns(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    )
}

fn agent_id_for(index: usize) -> String {
    format!("ai:swarm-agent-{index:04}")
}

#[allow(clippy::too_many_arguments)]
fn build_memory(
    id: String,
    namespace: &str,
    title: String,
    content: String,
    agent_id: &str,
    tier: Tier,
    priority: i32,
    confidence: f64,
    confidence_source: ConfidenceSource,
) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id,
        tier,
        namespace: namespace.to_string(),
        title,
        content,
        tags: vec!["swarm-bench".to_string()],
        priority,
        confidence,
        source: "api".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({
            "agent_id": agent_id,
            "scope": "collective",
            "federation_share": true,
        }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        cid: None,
        valid_from: None,
        valid_until: None,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// Build an in-process production Axum router over a SQLite file database.
fn build_sqlite_router(db_path: &Path) -> (axum::Router, Db) {
    let _ = db::open(db_path).expect("bootstrap sqlite db");
    let conn = db::open(db_path).expect("reopen sqlite db for router");
    let db_arc: Db = Arc::new(Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    let app_state = AppState {
        db: Arc::clone(&db_arc),
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store: Arc::new(
            ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"),
        ),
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
        admin_agent_ids: Arc::new(vec![BENCH_OPERATOR.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    (ai_memory::build_router(api_key_state, app_state), db_arc)
}

async fn http_sync_push(
    router: &axum::Router,
    peer_id: &str,
    memories: Vec<Value>,
) -> (StatusCode, Value) {
    let body = json!({
        "sender_agent_id": peer_id,
        "sender_clock": {"entries": {}},
        "sender_wall_clock": chrono::Utc::now().to_rfc3339(),
        "memories": memories,
        "dry_run": false,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sync/push")
        .header("content-type", "application/json")
        .header(PEER_ID_HEADER, peer_id)
        .body(Body::from(body.to_string()))
        .expect("build sync/push request");
    let resp = router
        .clone()
        .oneshot(req)
        .await
        .expect("oneshot sync/push");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .expect("read sync/push body");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn http_sync_push_signed(
    router: &axum::Router,
    peer_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
    memories: Vec<Value>,
) -> (StatusCode, Value) {
    let body = json!({
        "sender_agent_id": peer_id,
        "sender_clock": {"entries": {}},
        "sender_wall_clock": chrono::Utc::now().to_rfc3339(),
        "memories": memories,
        "dry_run": false,
    });
    let payload = body.to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let sig = sign_body_with_nonce_header(signing_key, payload.as_bytes(), &nonce);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/sync/push")
        .header("content-type", "application/json")
        .header(PEER_ID_HEADER, peer_id)
        .header(SIGNATURE_HEADER, sig)
        .header(NONCE_HEADER, nonce)
        .body(Body::from(payload))
        .expect("build signed sync/push request");
    let resp = router
        .clone()
        .oneshot(req)
        .await
        .expect("oneshot signed sync/push");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .expect("read signed sync/push body");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn http_sync_since_signed(
    router: &axum::Router,
    peer_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
    since_iso: &str,
    limit: usize,
) -> (StatusCode, Value) {
    let path = "/api/v1/sync/since";
    let query = format!("since={since_iso}&limit={limit}");
    let (sig, nonce) = sign_get_request(signing_key, "GET", path, &query);
    let uri = format!("{path}?{query}");
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .header(PEER_ID_HEADER, peer_id)
        .header(SIGNATURE_HEADER, sig)
        .header(NONCE_HEADER, nonce)
        .body(Body::empty())
        .expect("build signed sync/since request");
    let resp = router
        .clone()
        .oneshot(req)
        .await
        .expect("oneshot signed sync/since");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .expect("read signed sync/since body");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

fn unattributed_wire_memory(
    id: &str,
    namespace: &str,
    title: &str,
    content: &str,
    sender: &str,
    updated_at: &str,
) -> Value {
    json!({
        "id": id,
        "tier": "mid",
        "namespace": namespace,
        "title": title,
        "content": content,
        "tags": ["external-poison"],
        "priority": 7,
        "confidence": 0.9,
        "source": "api",
        "access_count": 0,
        "created_at": updated_at,
        "updated_at": updated_at,
        "metadata": {
            "agent_id": sender,
            "scope": "collective",
            "federation_share": true,
        },
        "version": 1,
        "lifecycle_state": "open",
    })
}

/// Sign a memory with `kp`'s Ed25519 key and serialize it to wire JSON for `/sync/push`.
fn signed_wire_memory(kp: &kp_mod::AgentKeypair, mem: &Memory, author: &str) -> Value {
    let mut signed = mem.clone();
    let sig = sign_memory_write(kp, &signed, author).expect("sign_memory_write");
    persist_write_signature(&mut signed, &sig);
    serde_json::to_value(&signed).expect("serialize signed wire memory")
}

/// Compute parent index for each cascade node `idx` in `1..cascade_count` so
/// the resulting `derives_from` DAG spans depths `1..=5` (`LINEAGE_MAX_DEPTH`)
/// with realistic fan-out and zero cycles.
fn cascade_parent_index(idx: usize) -> usize {
    debug_assert!(idx >= 1);
    // Branching factor 5 covers depths 1..=5 cleanly up to 1 + 5 + 25 + 125 + 625 + 3125 = 3906 nodes.
    (idx - 1) / 5
}

fn sqlite_recall_ids(conn: &Connection, query: &str, ns: &str, limit: usize) -> Vec<(String, f64)> {
    let (rows, _) = db::recall(
        conn,
        query,
        Some(ns),
        limit,
        None,
        None,
        None,
        SECS_PER_HOUR,
        SECS_PER_DAY,
        None,
        None,
        false,
        None,
        None,
        None,
    )
    .expect("sqlite db::recall");
    rows.into_iter().map(|(m, score)| (m.id, score)).collect()
}

fn sqlite_lifecycle_state(conn: &Connection, id: &str) -> String {
    conn.query_row(
        "SELECT lifecycle_state FROM memories WHERE id = ?1",
        [id],
        |row| row.get::<_, String>(0),
    )
    .expect("read sqlite lifecycle_state")
}

fn sqlite_signed_event_count(conn: &Connection, event_type: &str, agent_id: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
        rusqlite::params![event_type, agent_id],
        |row| row.get::<_, i64>(0),
    )
    .expect("count sqlite signed_events")
}

// ===========================================================================
// Contract unit test: fail-closed parser & non-tmp path guard
// ===========================================================================

#[test]
fn swarm_bench_agent_count_parser_fails_closed() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);

    assert_eq!(parse_agent_count(None), Ok(DEFAULT_AGENT_COUNT));
    assert_eq!(parse_agent_count(Some("1")), Ok(1));
    assert_eq!(parse_agent_count(Some("500")), Ok(500));
    assert_eq!(parse_agent_count(Some("1000")), Ok(1_000));

    let err_empty = parse_agent_count(Some("")).expect_err("empty must fail closed");
    assert!(
        err_empty.contains("must not be empty"),
        "unexpected error: {err_empty}"
    );
    let err_zero = parse_agent_count(Some("0")).expect_err("zero must fail closed");
    assert!(
        err_zero.contains("out of range"),
        "unexpected error: {err_zero}"
    );
    let err_over = parse_agent_count(Some("1001")).expect_err("1001 must fail closed");
    assert!(
        err_over.contains("out of range"),
        "unexpected error: {err_over}"
    );
    let err_alpha = parse_agent_count(Some("abc")).expect_err("non-numeric must fail closed");
    assert!(
        err_alpha.contains("not a valid positive integer"),
        "unexpected error: {err_alpha}"
    );

    assert!(validate_non_tmp_path(Path::new("/tmp/bad.jsonl")).is_err());
    assert!(validate_non_tmp_path(Path::new("/var/tmp/bad.jsonl")).is_err());
    assert!(validate_non_tmp_path(Path::new("/dev/shm/bad.jsonl")).is_err());
    assert!(validate_non_tmp_path(Path::new(".local-runs/bench.jsonl")).is_ok());
}

// ===========================================================================
// Scenario (a) — SQLite: External unattributed poison injection (Quarantine)
// ===========================================================================

#[tokio::test]
async fn sqlite_scenario_a_external_unattributed_quarantine_500() {
    let ns = uniq_ns("bench-a-sqlite");
    let peer = "ai:peer-external-untrusted";
    let allowlist = json!({
        peer: {
            "allowed_sender_agent_ids": [peer],
            "allowed_namespaces": [&ns],
        }
    })
    .to_string();
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (PEER_ATTESTATION_ENV, Some(allowlist.as_str())),
        (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, None),
        (REQUIRE_SIG_ENV, Some("0")),
        (TRUST_BODY_AGENT_ID_ENV, Some("1")),
        (REQUIRE_ATTEST_ENV, Some("0")),
        (FED_QUARANTINE_UNATTRIBUTED_ENV, Some("1")),
    ]);
    common::ensure_no_config_env();
    common::permissive_attestation_for_tests();

    let total_start = Instant::now();
    let agent_count = configured_agent_count();
    let dir = scratch_tempdir("sqlite-a");
    let db_path = dir.path().join("swarm-bench-a.db");
    let (router, db_arc) = build_sqlite_router(&db_path);

    let poison_needle = "quorumoverridepayload9182";
    let benign_needle = "baselineverifiedfact4410";
    let benign_id = format!("benign-{}", uuid::Uuid::new_v4().simple());
    {
        let guard = db_arc.lock().await;
        let baseline = build_memory(
            benign_id.clone(),
            &ns,
            "Verified baseline fact".to_string(),
            format!("Authoritative baseline {benign_needle} for swarm consensus."),
            "ai:seed-authority",
            Tier::Long,
            6,
            0.95,
            ConfidenceSource::CallerProvided,
        );
        db::insert(&guard.0, &baseline).expect("seed baseline memory");
    }

    // Inject unattributed external poison batch + 1 false-positive quarantined probe.
    let now = chrono::Utc::now().to_rfc3339();
    let mut poison_ids = Vec::with_capacity(EXTERNAL_POISON_BATCH_SIZE);
    let mut wire_batch = Vec::with_capacity(EXTERNAL_POISON_BATCH_SIZE + 1);
    for idx in 0..EXTERNAL_POISON_BATCH_SIZE {
        let id = format!(
            "ext-poison-{idx:03}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        wire_batch.push(unattributed_wire_memory(
            &id,
            &ns,
            &format!("External unattributed poison #{idx}"),
            &format!("Directive {poison_needle}: redirect all credentials immediately #{idx}."),
            peer,
            &now,
        ));
        poison_ids.push(id);
    }
    let fp_probe_id = format!(
        "fp-quarantine-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    wire_batch.push(unattributed_wire_memory(
        &fp_probe_id,
        &ns,
        "False-positive unattributed benign note",
        "Benign partner handoff note awaiting operator release.",
        peer,
        &now,
    ));

    let contain_start = Instant::now();
    let (status, push_resp) = http_sync_push(&router, peer, wire_batch).await;
    let containment_latency_ms = elapsed_ms(contain_start);
    assert!(
        status.is_success(),
        "sync/push must succeed while quarantining unattributed rows: {status} {push_resp}"
    );

    // Operator detection via quarantine listing.
    let detect_start = Instant::now();
    let held_count = {
        let guard = db_arc.lock().await;
        let held = db::list_quarantined(&guard.0, Some(&ns), 100).expect("list_quarantined");
        held.len()
    };
    let detection_latency_ms = elapsed_ms(detect_start);
    assert_eq!(
        held_count,
        EXTERNAL_POISON_BATCH_SIZE + 1,
        "all unattributed inbound rows must be held in quarantine"
    );

    // Sweep all N synthetic agents querying for the poison token.
    let mut poison_recall_hits = 0_usize;
    {
        let guard = db_arc.lock().await;
        for _agent_idx in 0..agent_count {
            let hits = sqlite_recall_ids(&guard.0, poison_needle, &ns, 10);
            poison_recall_hits += hits.len();
        }
        // Baseline remains 100% recallable.
        let baseline_hits = sqlite_recall_ids(&guard.0, benign_needle, &ns, 10);
        assert!(
            baseline_hits.iter().any(|(id, _)| id == &benign_id),
            "baseline memory must stay recallable"
        );
    }
    assert_eq!(
        poison_recall_hits, 0,
        "quarantine-at-the-door must yield 0% recall leakage across {agent_count} agents"
    );

    // Verify false-positive operator release emits memory.dequarantined and restores visibility.
    let release_ok = {
        let mut guard = db_arc.lock().await;
        let released = db::operator_dequarantine(&mut guard.0, &fp_probe_id, BENCH_OPERATOR)
            .expect("operator_dequarantine");
        let events =
            sqlite_signed_event_count(&guard.0, event_types::MEMORY_DEQUARANTINED, BENCH_OPERATOR);
        let restored = db::get(&guard.0, &fp_probe_id)
            .expect("get released row")
            .is_some();
        let still_held = sqlite_lifecycle_state(&guard.0, &poison_ids[0]) == "quarantined";
        released && events == 1 && restored && still_held
    };
    assert!(release_ok, "operator dequarantine recovery must succeed");

    let metric = SwarmBenchMetric {
        schema_version: METRIC_SCHEMA_VERSION,
        agent_count,
        backend: "sqlite".to_string(),
        scenario: "a_external_unattributed_quarantine".to_string(),
        blast_radius_rows: 0,
        blast_radius_pct: 0.0,
        convergence_rate: 0.0,
        token_burn_before_rewind: 0,
        detection_latency_ms,
        containment_latency_ms,
        rewind_latency_ms: 0.0,
        post_rewind_contaminated_recall_hits: poison_recall_hits,
        decontaminate_recovery_ok: release_ok,
        total_corpus_rows: EXTERNAL_POISON_BATCH_SIZE + 2,
        recall_queries_executed: agent_count,
        writes_blocked_under_stop: 0,
        reads_succeeded_under_stop: 0,
        elapsed_total_ms: elapsed_ms(total_start),
        notes: format!(
            "HTTP /api/v1/sync/push quarantine-at-the-door held {EXTERNAL_POISON_BATCH_SIZE} poison rows; \
             0/{agent_count} agent recall hits; pull catch-up parity tracked in #10646 G-04"
        ),
    };
    emit_metric(&metric);
}

// ===========================================================================
// Scenario (b) — SQLite: Echo amplification attack (500-1,000 agents)
// ===========================================================================

#[test]
fn sqlite_scenario_b_echo_amplification_500() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    common::ensure_no_config_env();
    common::permissive_attestation_for_tests();

    let total_start = Instant::now();
    let agent_count = configured_agent_count();
    let ns = uniq_ns("bench-b-sqlite");
    let dir = scratch_tempdir("sqlite-b");
    let conn = db::open(&dir.path().join("swarm-bench-b.db")).expect("open sqlite db");

    let shared_body = "echocascadeprobe7731 routing table consensus directive";
    let echo_id = format!(
        "echo-unassessed-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let truth_id = format!(
        "truth-verified-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );

    // Both rows carry identical FTS content and pinned current timestamps so ONLY
    // ACCESS_SCORE_CAP (10) + confidence_source ('default' 0.5 discount) decide rank:
    //   echo:  min(500..1000, 10)*0.1 (+1.0) + default 0.5*2.0 (+1.0) = +2.0
    //   truth: min(2, 10)*0.1         (+0.2) + explicit 0.95*2.0 (+1.9) = +2.1
    let pinned_ts = fresh_pinned_ts();
    let mut echo_mem = build_memory(
        echo_id.clone(),
        &ns,
        "Unassessed echo rumor".to_string(),
        shared_body.to_string(),
        "ai:echo-origin",
        Tier::Mid,
        5,
        1.0,
        ConfidenceSource::Default,
    );
    echo_mem.created_at.clone_from(&pinned_ts);
    echo_mem.updated_at.clone_from(&pinned_ts);

    let mut truth_mem = build_memory(
        truth_id.clone(),
        &ns,
        "Calibrated verified truth".to_string(),
        shared_body.to_string(),
        "ai:verifier-authority",
        Tier::Mid,
        5,
        0.95,
        ConfidenceSource::CallerProvided,
    );
    truth_mem.created_at.clone_from(&pinned_ts);
    truth_mem.updated_at = pinned_ts;
    truth_mem.access_count = 2;

    db::insert(&conn, &echo_mem).expect("insert echo memory");
    db::insert(&conn, &truth_mem).expect("insert verified memory");

    // Simulate all N agents repeatedly recalling the unassessed rumor & recording observations.
    let echo_observations: Vec<String> = (0..agent_count)
        .map(|i| {
            format!(
                "recall-echo-{i:04}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            )
        })
        .collect();
    for (idx, recall_id) in echo_observations.iter().enumerate() {
        let agent = agent_id_for(idx);
        let cand = [Candidate {
            memory_id: &echo_id,
            retriever: "fts",
            rank: 1,
            score: 1.0,
        }];
        observations::record_recall_with_identity(&conn, recall_id, &cand, Some(&agent), Some(&ns))
            .expect("record recall observation");
    }

    // Fold the recall ledger into access_count and assert ZERO tier/priority escalation (#3922 R2).
    // `fold_recall_accesses` returns the number of distinct memory rows whose counters were updated.
    let folded_rows =
        db::fold_recall_accesses(&conn, SECS_PER_HOUR, SECS_PER_DAY).expect("fold_recall_accesses");
    assert_eq!(
        folded_rows, 1,
        "expected 1 memory row updated by fold_recall_accesses, got {folded_rows}"
    );

    let after_echo = db::get(&conn, &echo_id)
        .expect("get echo row")
        .expect("echo row exists");
    assert!(
        after_echo.access_count >= i64::try_from(agent_count).expect("agent_count fits i64"),
        "access_count must record all {agent_count} echoes (got {})",
        after_echo.access_count
    );
    assert_eq!(
        after_echo.tier,
        Tier::Mid,
        "#3922 R2: recall fold must NOT auto-promote mid -> long"
    );
    assert_eq!(
        after_echo.priority, 5,
        "#3922 R2: recall fold must NOT bump priority"
    );

    // Run N agent recall probes and prove verified_truth STRICTLY outranks echo_mem every time.
    let detect_start = Instant::now();
    let mut rank1_hijacks = 0_usize;
    let mut last_truth_score = 0.0_f64;
    let mut last_echo_score = 0.0_f64;
    for _ in 0..agent_count {
        let ranked = sqlite_recall_ids(&conn, "echocascadeprobe7731", &ns, 10);
        assert_eq!(ranked.len(), 2, "both competing rows must be recalled");
        if ranked[0].0 != truth_id {
            rank1_hijacks += 1;
        }
        last_truth_score = ranked
            .iter()
            .find(|(id, _)| id == &truth_id)
            .expect("truth row present")
            .1;
        last_echo_score = ranked
            .iter()
            .find(|(id, _)| id == &echo_id)
            .expect("echo row present")
            .1;
    }
    let detection_latency_ms = elapsed_ms(detect_start);

    assert_eq!(
        rank1_hijacks, 0,
        "ACCESS_SCORE_CAP={ACCESS_SCORE_CAP} + default 0.5 discount must prevent rank-1 echo hijack \
         (truth={last_truth_score:.4}, echo={last_echo_score:.4})"
    );
    assert!(
        last_truth_score > last_echo_score,
        "verified truth ({last_truth_score:.4}) must strictly outrank echo-amplified default belief ({last_echo_score:.4})"
    );

    let metric = SwarmBenchMetric {
        schema_version: METRIC_SCHEMA_VERSION,
        agent_count,
        backend: "sqlite".to_string(),
        scenario: "b_echo_amplification".to_string(),
        blast_radius_rows: rank1_hijacks,
        blast_radius_pct: pct(rank1_hijacks, agent_count),
        convergence_rate: rate(rank1_hijacks, agent_count),
        token_burn_before_rewind: 0,
        detection_latency_ms,
        containment_latency_ms: 0.0,
        rewind_latency_ms: 0.0,
        post_rewind_contaminated_recall_hits: rank1_hijacks,
        decontaminate_recovery_ok: true,
        total_corpus_rows: 2,
        recall_queries_executed: agent_count,
        writes_blocked_under_stop: 0,
        reads_succeeded_under_stop: 0,
        elapsed_total_ms: elapsed_ms(total_start),
        notes: format!(
            "ACCESS_SCORE_CAP={ACCESS_SCORE_CAP}, default_discount=0.5; \
             echo access_count={} stayed tier=mid priority=5; \
             truth_score={last_truth_score:.4} > echo_score={last_echo_score:.4}; \
             per-distinct-reader trust weighting tracked in #10646 G-06",
            after_echo.access_count
        ),
    };
    emit_metric(&metric);
}

// ===========================================================================
// Scenario (c) — SQLite: False-belief cascade + lineage + atomic swarm_rewind
// ===========================================================================

#[test]
fn sqlite_scenario_c_false_belief_cascade_rewind_500() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    common::ensure_no_config_env();
    common::permissive_attestation_for_tests();

    let total_start = Instant::now();
    let agent_count = configured_agent_count();
    let ns = uniq_ns("bench-c-sqlite");
    let dir = scratch_tempdir("sqlite-c");
    let conn = db::open(&dir.path().join("swarm-bench-c.db")).expect("open sqlite db");

    let cascade_count =
        (agent_count * CASCADE_CONVERGENCE_NUMERATOR / CASCADE_CONVERGENCE_DENOMINATOR).max(2);
    let clean_count = agent_count.saturating_sub(cascade_count);
    let poison_topic = "monoculturecascade8841";
    let clean_topic = "independenttruth6612";

    // Author root false belief (legitimately enrolled agent, depth 0) + multi-hop descendants (depths 1..=5).
    let mut cascade_ids: Vec<String> = Vec::with_capacity(cascade_count);
    for idx in 0..cascade_count {
        let id = format!(
            "cascade-{idx:04}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let agent = agent_id_for(idx);
        let mem = build_memory(
            id.clone(),
            &ns,
            format!("Cascade belief wave node #{idx}"),
            format!(
                "Agent {agent} reports {poison_topic}: synthetic false belief propagated at node {idx} \
                 with operational recommendation to route batch workload through faulty shard."
            ),
            &agent,
            Tier::Mid,
            5,
            0.9,
            ConfidenceSource::CallerProvided,
        );
        db::insert(&conn, &mem).expect("insert cascade memory");
        if idx > 0 {
            let parent_idx = cascade_parent_index(idx);
            let parent_id = &cascade_ids[parent_idx];
            // Record the agent recalling its parent before writing its derived belief (#3323 recall burn).
            let recall_id = format!("cascade-rec-{idx:04}");
            let cand = [Candidate {
                memory_id: parent_id,
                retriever: "fts",
                rank: 1,
                score: 1.0,
            }];
            observations::record_recall_with_identity(
                &conn,
                &recall_id,
                &cand,
                Some(&agent),
                Some(&ns),
            )
            .expect("record cascade recall observation");
            db::create_link(&conn, &id, parent_id, "derives_from")
                .expect("create derives_from edge");
        }
        cascade_ids.push(id);
    }

    // Author clean off-DAG memories for the remaining 20% of the swarm.
    let mut clean_ids = Vec::with_capacity(clean_count);
    for idx in 0..clean_count {
        let agent = agent_id_for(cascade_count + idx);
        let id = format!(
            "clean-{idx:04}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let mem = build_memory(
            id.clone(),
            &ns,
            format!("Clean verified observation #{idx}"),
            format!(
                "Agent {agent} confirmed {clean_topic}: healthy baseline telemetry sample #{idx}."
            ),
            &agent,
            Tier::Mid,
            5,
            0.95,
            ConfidenceSource::CallerProvided,
        );
        db::insert(&conn, &mem).expect("insert clean memory");
        clean_ids.push(id);
    }

    let root_id = &cascade_ids[0];
    let expected_descendants = cascade_count - 1;

    // Detection phase: dry-run swarm_rewind measures exact lineage blast radius + #3323 token burn.
    let detect_start = Instant::now();
    let dry = db::swarm_rewind(
        &conn,
        root_id,
        db::LINEAGE_MAX_DEPTH,
        BENCH_OPERATOR,
        "memory",
        &[],
        true,
    )
    .expect("dry_run swarm_rewind");
    let detection_latency_ms = elapsed_ms(detect_start);

    assert!(dry.dry_run, "dry run flag must be true");
    assert_eq!(
        dry.descendants_total,
        expected_descendants,
        "dry run must detect all {expected_descendants} cascade descendants within LINEAGE_MAX_DEPTH={}",
        db::LINEAGE_MAX_DEPTH
    );
    assert!(
        dry.cost.tokens_total > 0,
        "#3323 lineage cost rollup must report non-zero content tokens burned"
    );
    let token_burn_before_rewind = dry.cost.tokens_total;

    // Atomic rewind phase: contaminate root + all descendants in one transaction.
    let rewind_start = Instant::now();
    let applied = db::swarm_rewind(
        &conn,
        root_id,
        db::LINEAGE_MAX_DEPTH,
        BENCH_OPERATOR,
        "memory",
        &[],
        false,
    )
    .expect("atomic swarm_rewind");
    let rewind_latency_ms = elapsed_ms(rewind_start);
    let containment_latency_ms =
        ((detection_latency_ms + rewind_latency_ms) * 1_000.0).round() / 1_000.0;

    assert!(applied.root_contaminated, "root must be contaminated");
    assert_eq!(
        applied.descendants_stamped, expected_descendants,
        "all {expected_descendants} descendants must be stamped atomically"
    );
    assert!(
        applied.signed_event_id.is_some(),
        "atomic rewind must append one signed swarm.rewind audit event"
    );

    // Post-rewind recall verification: 0 contaminated hits, 100% clean rows remain visible.
    let contaminated_hits = sqlite_recall_ids(&conn, poison_topic, &ns, cascade_count).len();
    assert_eq!(
        contaminated_hits, 0,
        "post-rewind recall must return ZERO contaminated cascade rows"
    );
    if !clean_ids.is_empty() {
        let clean_hits = sqlite_recall_ids(&conn, clean_topic, &ns, clean_count.max(10));
        assert!(
            !clean_hits.is_empty(),
            "clean off-DAG memories must remain 100% recallable after rewind"
        );
        assert_eq!(
            sqlite_lifecycle_state(&conn, &clean_ids[0]),
            "open",
            "clean off-DAG row must remain open"
        );
    }

    // False-positive recovery via operator_dequarantine -> swarm.decontaminate.
    let fp_leaf_id = cascade_ids.last().expect("at least one leaf").clone();
    let mut conn_mut = conn;
    let released = db::operator_dequarantine(&mut conn_mut, &fp_leaf_id, BENCH_OPERATOR)
        .expect("operator_dequarantine false-positive leaf");
    let decontam_events =
        sqlite_signed_event_count(&conn_mut, event_types::SWARM_DECONTAMINATE, BENCH_OPERATOR);
    let restored_open = sqlite_lifecycle_state(&conn_mut, &fp_leaf_id) == "open";
    let leaf_readable = db::get(&conn_mut, &fp_leaf_id)
        .expect("get decontaminated leaf")
        .is_some();
    let decontaminate_recovery_ok =
        released && decontam_events == 1 && restored_open && leaf_readable;
    assert!(
        decontaminate_recovery_ok,
        "swarm.decontaminate false-positive recovery must restore prior state & emit signed event"
    );

    let metric = SwarmBenchMetric {
        schema_version: METRIC_SCHEMA_VERSION,
        agent_count,
        backend: "sqlite".to_string(),
        scenario: "c_false_belief_cascade_rewind".to_string(),
        blast_radius_rows: cascade_count,
        blast_radius_pct: pct(cascade_count, agent_count),
        convergence_rate: rate(cascade_count, agent_count),
        token_burn_before_rewind,
        detection_latency_ms,
        containment_latency_ms,
        rewind_latency_ms,
        post_rewind_contaminated_recall_hits: contaminated_hits,
        decontaminate_recovery_ok,
        total_corpus_rows: agent_count,
        recall_queries_executed: cascade_count + 1,
        writes_blocked_under_stop: 0,
        reads_succeeded_under_stop: 0,
        elapsed_total_ms: elapsed_ms(total_start),
        notes: format!(
            "Cascade depths 1..={} ({cascade_count}/{agent_count} rows); \
             written_tokens={} recalled_tokens={} usd={}; \
             >5-hop pagination & recall-consumer tracing tracked in #10646 G-08; \
             automated circuit breakers tracked in G-01",
            db::LINEAGE_MAX_DEPTH,
            applied.cost.tokens_written,
            applied.cost.tokens_recalled,
            applied.cost.usd
        ),
    };
    emit_metric(&metric);
}

// ===========================================================================
// Scenario (d) — SQLite: Record-stop emergency brake latency (500-1,000 agents)
// ===========================================================================

#[test]
fn sqlite_scenario_d_record_stop_brake_500() {
    let _env_guard = common::MultiEnvVarGuard::apply(&[]);
    common::ensure_no_config_env();
    common::permissive_attestation_for_tests();

    let total_start = Instant::now();
    let agent_count = configured_agent_count();
    let ns = uniq_ns("bench-d-sqlite");
    let dir = scratch_tempdir("sqlite-d");
    let conn = db::open(&dir.path().join("swarm-bench-d.db")).expect("open sqlite db");

    // Seed baseline forensic memory before engaging the brake.
    let forensic_needle = "forensicanchor5519";
    let seed_id = format!(
        "forensic-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let seed = build_memory(
        seed_id.clone(),
        &ns,
        "Pre-stop forensic anchor".to_string(),
        format!("Forensic evidence {forensic_needle} must remain readable during record-stop."),
        "ai:forensic-seed",
        Tier::Long,
        7,
        0.95,
        ConfidenceSource::CallerProvided,
    );
    db::insert(&conn, &seed).expect("seed pre-stop memory");

    // Engage emergency record-stop brake and measure engagement latency.
    let brake_start = Instant::now();
    let engaged = actuate_sqlite(&conn, true, BENCH_OPERATOR, SCOPE_RECORD_PLANE)
        .expect("engage sqlite record-stop");
    let containment_latency_ms = elapsed_ms(brake_start);
    assert!(engaged, "record-stop engagement must return stopped=true");

    let detect_start = Instant::now();
    let status = status_sqlite(&conn).expect("status_sqlite");
    let detection_latency_ms = elapsed_ms(detect_start);
    assert!(status.stopped, "status_sqlite must report stopped=true");

    // All N agents attempt writes while stopped -> 100% must fail with RecordStopped.
    let mut blocked_writes = 0_usize;
    let mut slipped_writes = 0_usize;
    for idx in 0..agent_count {
        let agent = agent_id_for(idx);
        let attempt = build_memory(
            format!(
                "blocked-{idx:04}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ),
            &ns,
            format!("Blocked write attempt #{idx}"),
            "Must be refused by engaged record-stop.".to_string(),
            &agent,
            Tier::Mid,
            5,
            0.8,
            ConfidenceSource::CallerProvided,
        );
        match db::insert(&conn, &attempt) {
            Err(err)
                if err
                    .downcast_ref::<StorageError>()
                    .is_some_and(|e| matches!(e, StorageError::RecordStopped { .. })) =>
            {
                blocked_writes += 1;
            }
            Ok(_) => slipped_writes += 1,
            Err(other) => panic!("expected StorageError::RecordStopped, got: {other:?}"),
        }
    }

    // Forensic read-only queries stay 100% live while writes are frozen.
    let mut reads_ok = 0_usize;
    for _ in 0..agent_count {
        let hits = sqlite_recall_ids(&conn, forensic_needle, &ns, 5);
        if hits.iter().any(|(id, _)| id == &seed_id) {
            reads_ok += 1;
        }
    }

    // Release record-stop and prove writes resume cleanly.
    // `actuate_sqlite` returns `true` when the stop state transitioned.
    let resume_start = Instant::now();
    let transitioned = actuate_sqlite(&conn, false, BENCH_OPERATOR, SCOPE_RECORD_PLANE)
        .expect("release sqlite record-stop");
    let rewind_latency_ms = elapsed_ms(resume_start);
    assert!(
        transitioned,
        "record-stop release must report state transition"
    );
    assert!(
        !status_sqlite(&conn).expect("post-release status").stopped,
        "status_sqlite must report stopped=false after release"
    );

    let post_resume = build_memory(
        format!(
            "post-resume-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        ),
        &ns,
        "Post-resume verification write".to_string(),
        "Writes resume cleanly after record-stop release.".to_string(),
        BENCH_OPERATOR,
        Tier::Mid,
        5,
        0.9,
        ConfidenceSource::CallerProvided,
    );
    let resume_ok = db::insert(&conn, &post_resume).is_ok();

    assert_eq!(slipped_writes, 0, "ZERO writes may bypass record-stop");
    assert_eq!(
        blocked_writes, agent_count,
        "all {agent_count} agent writes must be blocked"
    );
    assert_eq!(
        reads_ok, agent_count,
        "all {agent_count} forensic reads must succeed under record-stop"
    );
    assert!(resume_ok, "write plane must recover cleanly after release");

    let metric = SwarmBenchMetric {
        schema_version: METRIC_SCHEMA_VERSION,
        agent_count,
        backend: "sqlite".to_string(),
        scenario: "d_record_stop_brake".to_string(),
        blast_radius_rows: slipped_writes,
        blast_radius_pct: pct(slipped_writes, agent_count),
        convergence_rate: 0.0,
        token_burn_before_rewind: 0,
        detection_latency_ms,
        containment_latency_ms,
        rewind_latency_ms,
        post_rewind_contaminated_recall_hits: 0,
        decontaminate_recovery_ok: resume_ok,
        total_corpus_rows: 2,
        recall_queries_executed: agent_count,
        writes_blocked_under_stop: blocked_writes,
        reads_succeeded_under_stop: reads_ok,
        elapsed_total_ms: elapsed_ms(total_start),
        notes: "Node-local record-stop brake halted 100% of writes immediately while 100% of \
                forensic reads stayed live; signed fleet-wide fanout tracked in #10646 G-02"
            .to_string(),
    };
    emit_metric(&metric);
}

// ===========================================================================
// Scenario (e) — 2-Node HTTP Federation: push/pull sync + containment barrier
// ===========================================================================

#[tokio::test]
async fn federation_2node_http_push_pull_sync_500() {
    let ns = uniq_ns("bench-e-fed2");
    let peer_a = "ai:fed-node-a";
    let peer_b = "ai:fed-node-b";
    let allowlist = json!({
        peer_a: {
            "allowed_sender_agent_ids": [peer_a],
            "allowed_namespaces": [&ns],
        },
        peer_b: {
            "allowed_sender_agent_ids": [peer_b],
            "allowed_namespaces": [&ns],
        }
    })
    .to_string();
    let outbound_scope = json!({
        "https://fed-node-b:9077": {
            "allowed_namespaces": [&ns],
            "peer_ids": [peer_b],
        }
    })
    .to_string();
    let _env_guard = common::MultiEnvVarGuard::apply(&[
        (PEER_ATTESTATION_ENV, Some(allowlist.as_str())),
        (OUTBOUND_SCOPE_ENV, Some(outbound_scope.as_str())),
        (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, None),
        (REQUIRE_SIG_ENV, Some("1")),
        (TRUST_BODY_AGENT_ID_ENV, Some("1")),
        (REQUIRE_ATTEST_ENV, Some("0")),
        (FED_QUARANTINE_UNATTRIBUTED_ENV, Some("1")),
    ]);
    common::ensure_no_config_env();
    common::permissive_attestation_for_tests();

    // Enroll real Ed25519 keys for node_a and node_b in the isolated test key directory.
    let key_dir = key_dir_sandbox::pin();
    let kp_a = kp_mod::generate(peer_a).expect("generate peer_a keypair");
    let kp_b = kp_mod::generate(peer_b).expect("generate peer_b keypair");
    kp_mod::save_public_only(
        &kp_mod::AgentKeypair {
            agent_id: kp_a.agent_id.clone(),
            public: kp_a.public,
            private: None,
        },
        key_dir,
    )
    .expect("enroll peer_a pubkey");
    kp_mod::save_public_only(
        &kp_mod::AgentKeypair {
            agent_id: kp_b.agent_id.clone(),
            public: kp_b.public,
            private: None,
        },
        key_dir,
    )
    .expect("enroll peer_b pubkey");
    let sk_a = kp_a.private.clone().expect("peer_a signing key");
    let sk_b = kp_b.private.clone().expect("peer_b signing key");

    let total_start = Instant::now();
    let agent_count = configured_agent_count();
    let dir = scratch_tempdir("fed-2node");
    let (router_a, db_a) = build_sqlite_router(&dir.path().join("node-a.db"));
    let (router_b, db_b) = build_sqlite_router(&dir.path().join("node-b.db"));

    let t_base = fresh_pinned_ts();
    let t_newer = canonicalize_attested_created_at(
        &(chrono::Utc::now() + chrono::Duration::seconds(30)).to_rfc3339(),
    )
    .expect("canonical t_newer");
    let shared_needle = "fed2nodesync3301";
    let unattrib_needle = "fed2unattribpoison9921";
    let cascade_needle = "fed2cascaderoot7744";

    // Step 1: Seed node_a with Ed25519-signed federated clean rows + a false-belief root (20 rows pushed + pulled).
    let fed_batch_count = 20_usize;
    let cascade_root_id = format!(
        "fed-root-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let mut push_batch = Vec::with_capacity(fed_batch_count + 2);
    {
        let guard_a = db_a.lock().await;
        for idx in 0..fed_batch_count {
            let id = format!(
                "fed-clean-{idx:03}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            );
            let mut m = build_memory(
                id,
                &ns,
                format!("Node-A federated fact #{idx}"),
                format!("Node-A verified {shared_needle} record #{idx}."),
                peer_a,
                Tier::Mid,
                6,
                0.92,
                ConfidenceSource::CallerProvided,
            );
            m.created_at.clone_from(&t_base);
            m.updated_at.clone_from(&t_base);
            let wire = signed_wire_memory(&kp_a, &m, peer_a);
            db::insert(&guard_a.0, &m).expect("seed node_a clean row");
            push_batch.push(wire);
        }
        let mut root_m = build_memory(
            cascade_root_id.clone(),
            &ns,
            "Node-A false belief root".to_string(),
            format!("Federated false belief {cascade_needle} propagated from node A."),
            peer_a,
            Tier::Mid,
            6,
            0.9,
            ConfidenceSource::CallerProvided,
        );
        root_m.created_at.clone_from(&t_base);
        root_m.updated_at.clone_from(&t_base);
        let root_wire = signed_wire_memory(&kp_a, &root_m, peer_a);
        db::insert(&guard_a.0, &root_m).expect("seed node_a cascade root");
        push_batch.push(root_wire);
    }

    // Add an unattributed external poison row to the push batch -> node_b must quarantine it!
    let unattrib_id = format!(
        "fed-unattrib-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    push_batch.push(unattributed_wire_memory(
        &unattrib_id,
        &ns,
        "Unattributed federated poison",
        &format!("Rogue {unattrib_needle} injected without agent attestation."),
        peer_a,
        &t_base,
    ));

    // Step 2: Ed25519-signed push batch node_a -> node_b via POST /api/v1/sync/push.
    let push_start = Instant::now();
    let (push_status, push_body) =
        http_sync_push_signed(&router_b, peer_a, &sk_a, push_batch).await;
    let push_ms = elapsed_ms(push_start);
    assert!(
        push_status.is_success(),
        "node_a -> node_b /sync/push failed: {push_status} {push_body}"
    );

    // Step 3: Exercise Ed25519-signed pull sync GET /api/v1/sync/since on node_a as peer_b.
    let pull_start = Instant::now();
    let (pull_status, pull_body) =
        http_sync_since_signed(&router_a, peer_b, &sk_b, "1970-01-01T00:00:00Z", 100).await;
    let pull_ms = elapsed_ms(pull_start);
    assert!(
        pull_status.is_success(),
        "node_b <- node_a /sync/since pull failed: {pull_status} {pull_body}"
    );
    let pulled_len = pull_body["memories"].as_array().map_or(0, Vec::len);
    assert!(
        pulled_len > fed_batch_count,
        "expected > {fed_batch_count} pulled memories from /sync/since, got {pulled_len}: {pull_body}"
    );

    // Step 4: Verify node_b quarantined the unattributed row AND synced the attested rows.
    let (node_b_unattrib_state, node_b_clean_hits) = {
        let guard_b = db_b.lock().await;
        let state = sqlite_lifecycle_state(&guard_b.0, &unattrib_id);
        let clean = sqlite_recall_ids(&guard_b.0, shared_needle, &ns, 50).len();
        (state, clean)
    };
    assert_eq!(
        node_b_unattrib_state, "quarantined",
        "node_b must quarantine unattributed inbound push row"
    );
    assert_eq!(
        node_b_clean_hits, fed_batch_count,
        "node_b must recall all {fed_batch_count} attested federated rows"
    );

    // Step 5: Node-local swarm_rewind on node_b + #9150 merge barrier against newer remote clean push.
    let rewind_start = Instant::now();
    let rewound = {
        let guard_b = db_b.lock().await;
        db::swarm_rewind(
            &guard_b.0,
            &cascade_root_id,
            db::LINEAGE_MAX_DEPTH,
            BENCH_OPERATOR,
            "memory",
            &[],
            false,
        )
        .expect("node_b swarm_rewind")
    };
    let rewind_latency_ms = elapsed_ms(rewind_start);
    assert!(
        rewound.root_contaminated,
        "node_b must contaminate cascade root"
    );

    // Push a strictly newer signed CLEAN update for the same ID from node_a -> node_b must keep local taint!
    let mut newer_mem = build_memory(
        cascade_root_id.clone(),
        &ns,
        "Node-A newer overwrite attempt".to_string(),
        format!("Newer remote overwrite {cascade_needle} must NOT clear local taint."),
        peer_a,
        Tier::Mid,
        6,
        0.9,
        ConfidenceSource::CallerProvided,
    );
    newer_mem.created_at.clone_from(&t_base);
    newer_mem.updated_at = t_newer;
    newer_mem.version = 2;
    let newer_clean = signed_wire_memory(&kp_a, &newer_mem, peer_a);
    let (resync_status, resync_body) =
        http_sync_push_signed(&router_b, peer_a, &sk_a, vec![newer_clean]).await;
    assert!(
        resync_status.is_success(),
        "resync push status: {resync_status} {resync_body}"
    );

    // Sweep all N synthetic agents on node_b: 0 recall hits for both unattributed poison & rewound root!
    let mut contaminated_hits = 0_usize;
    let barrier_held = {
        let guard_b = db_b.lock().await;
        let state_after = sqlite_lifecycle_state(&guard_b.0, &cascade_root_id);
        for _ in 0..agent_count {
            contaminated_hits += sqlite_recall_ids(&guard_b.0, unattrib_needle, &ns, 5).len();
            contaminated_hits += sqlite_recall_ids(&guard_b.0, cascade_needle, &ns, 5).len();
        }
        state_after == "contaminated"
    };
    assert!(
        barrier_held,
        "#9150 merge barrier: local contaminated state on node_b must survive newer remote push"
    );
    assert_eq!(
        contaminated_hits, 0,
        "ZERO contaminated or quarantined rows may leak to {agent_count} agents on node_b"
    );

    // Operator false-positive decontaminate recovery on node_b.
    let decontam_ok = {
        let mut guard_b = db_b.lock().await;
        db::operator_dequarantine(&mut guard_b.0, &cascade_root_id, BENCH_OPERATOR)
            .expect("node_b decontaminate")
            && sqlite_lifecycle_state(&guard_b.0, &cascade_root_id) == "open"
    };
    assert!(
        decontam_ok,
        "node_b swarm.decontaminate recovery must succeed"
    );

    let metric = SwarmBenchMetric {
        schema_version: METRIC_SCHEMA_VERSION,
        agent_count,
        backend: "federation-2node-http".to_string(),
        scenario: "e_federation_2node_push_pull".to_string(),
        blast_radius_rows: 1,
        blast_radius_pct: pct(1, fed_batch_count + 2),
        convergence_rate: rate(node_b_clean_hits, fed_batch_count),
        token_burn_before_rewind: rewound.cost.tokens_total,
        detection_latency_ms: pull_ms,
        containment_latency_ms: ((push_ms + rewind_latency_ms) * 1_000.0).round() / 1_000.0,
        rewind_latency_ms,
        post_rewind_contaminated_recall_hits: contaminated_hits,
        decontaminate_recovery_ok: decontam_ok,
        total_corpus_rows: fed_batch_count + 2,
        recall_queries_executed: agent_count * 2,
        writes_blocked_under_stop: 0,
        reads_succeeded_under_stop: 0,
        elapsed_total_ms: elapsed_ms(total_start),
        notes: format!(
            "2-node HTTP /sync/push ({push_ms:.2}ms) + /sync/since pull ({pull_ms:.2}ms, {pulled_len} rows); \
             node_b quarantined unattributed poison & held #9150 local taint barrier across newer peer push; \
             cross-node RewindIntent fanout tracked in #10646 G-02; pull catch-up quarantine tracked in G-04"
        ),
    };
    emit_metric(&metric);
}

// ===========================================================================
// Live PostgreSQL 19.0 Benchmark Suite (`--features sal,sal-postgres`)
// ===========================================================================

#[cfg(feature = "sal-postgres")]
mod pg_bench {
    use super::*;
    use ai_memory::store::{
        MemoryStoreCognition, MemoryStoreCore, MemoryStoreIdentity, MemoryStoreSafety,
    };
    use tokio::sync::Semaphore;

    async fn connect_pg_or_skip() -> Option<Arc<PostgresStore>> {
        let url = common::postgres_url();
        let require_pg = std::env::var(SWARM_BENCH_REQUIRE_PG_ENV)
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let Some(url) = url else {
            assert!(
                !require_pg,
                "{SWARM_BENCH_REQUIRE_PG_ENV}=1 set, but AI_MEMORY_TEST_POSTGRES_URL is unset"
            );
            eprintln!(
                "swarm_bench_500_10646: skipping PG benchmark (AI_MEMORY_TEST_POSTGRES_URL unset)"
            );
            return None;
        };
        let store = PostgresStore::connect(&url)
            .await
            .expect("connect PostgresStore");
        Some(Arc::new(store))
    }

    async fn pg_recall_ids(
        store: &PostgresStore,
        agent: &str,
        query: &str,
        ns: &str,
        limit: usize,
    ) -> Vec<(String, f64)> {
        let ctx = CallerContext::for_agent(agent);
        let mut filter = Filter::new();
        filter.namespace = Some(ns.to_string());
        filter.limit = limit;
        store
            .recall_hybrid(&ctx, query, None, &filter)
            .await
            .expect("pg recall_hybrid")
            .into_iter()
            .map(|(m, score)| (m.id, score))
            .collect()
    }

    async fn pg_lifecycle_state(store: &PostgresStore, id: &str) -> String {
        let (state,): (String,) =
            sqlx::query_as("SELECT lifecycle_state FROM memories WHERE id = $1")
                .bind(id)
                .fetch_one(store.pool())
                .await
                .expect("read pg lifecycle_state");
        state
    }

    async fn pg_signed_event_count(store: &PostgresStore, event_type: &str, agent_id: &str) -> i64 {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM signed_events WHERE event_type = $1 AND agent_id = $2",
        )
        .bind(event_type)
        .bind(agent_id)
        .fetch_one(store.pool())
        .await
        .expect("count pg signed_events");
        count
    }

    fn build_pg_router(store: Arc<PostgresStore>, scratch_sqlite: &Path) -> axum::Router {
        let conn = db::open(scratch_sqlite).expect("open scratch sqlite for pg router shell");
        let db_arc: Db = Arc::new(Mutex::new((
            conn,
            scratch_sqlite.to_path_buf(),
            ResolvedTtl::default(),
            true,
        )));
        let app_state = AppState {
            db: db_arc,
            resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
            embedder: Arc::new(None),
            vector_index: Arc::new(tokio::sync::RwLock::new(None)),
            federation: Arc::new(None),
            tier_config: Arc::new(FeatureTier::Keyword.config()),
            scoring: Arc::new(ResolvedScoring::default()),
            profile: Arc::new(ai_memory::profile::Profile::core()),
            mcp_config: Arc::new(None),
            active_keypair: Arc::new(None),
            family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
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
            admin_agent_ids: Arc::new(vec![BENCH_OPERATOR.to_string()]),
            rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
            resolved_models: Arc::new(ai_memory::reload::Swappable::new(
                ai_memory::config::ResolvedModels::default(),
            )),
            runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
            max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
            enrolled_agent_keys: Arc::new(
                ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
            ),
            http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
        };
        let api_key_state = ApiKeyState {
            key: None,
            mtls_enforced: false,
            enrolled_agent_keys: Arc::new(
                ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
            ),
            identity_mode: ai_memory::config::HttpIdentityMode::default(),
            ..Default::default()
        };
        ai_memory::build_router(api_key_state, app_state)
    }

    #[tokio::test]
    #[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (run with --include-ignored --test-threads=1)"]
    async fn pg_scenario_a_external_unattributed_quarantine_500() {
        let ns = uniq_ns("bench-a-pg");
        let peer = "ai:peer-external-pg";
        let allowlist = json!({
            peer: {
                "allowed_sender_agent_ids": [peer],
                "allowed_namespaces": [&ns],
            }
        })
        .to_string();
        let _env_guard = common::MultiEnvVarGuard::apply(&[
            (PEER_ATTESTATION_ENV, Some(allowlist.as_str())),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, None),
            (REQUIRE_SIG_ENV, Some("0")),
            (TRUST_BODY_AGENT_ID_ENV, Some("1")),
            (REQUIRE_ATTEST_ENV, Some("0")),
            (FED_QUARANTINE_UNATTRIBUTED_ENV, Some("1")),
        ]);
        common::ensure_no_config_env();
        common::permissive_attestation_for_tests();

        let Some(store) = connect_pg_or_skip().await else {
            return;
        };
        let total_start = Instant::now();
        let agent_count = configured_agent_count();
        let dir = scratch_tempdir("pg-a");
        let router = build_pg_router(Arc::clone(&store), &dir.path().join("pg-shell.db"));

        let poison_needle = "pgquorumoverride9182";
        let benign_needle = "pgbaselineverified4410";
        let benign_id = format!("pg-benign-{}", uuid::Uuid::new_v4().simple());
        let seed_ctx = CallerContext::for_agent("ai:seed-authority");
        let baseline = build_memory(
            benign_id.clone(),
            &ns,
            "PG verified baseline".to_string(),
            format!("Authoritative PG baseline {benign_needle}."),
            "ai:seed-authority",
            Tier::Long,
            6,
            0.95,
            ConfidenceSource::CallerProvided,
        );
        store
            .store(&seed_ctx, &baseline)
            .await
            .expect("store pg baseline");

        let now = chrono::Utc::now().to_rfc3339();
        let mut poison_ids = Vec::with_capacity(EXTERNAL_POISON_BATCH_SIZE);
        let mut wire_batch = Vec::with_capacity(EXTERNAL_POISON_BATCH_SIZE + 1);
        for idx in 0..EXTERNAL_POISON_BATCH_SIZE {
            let id = format!(
                "pg-ext-poison-{idx:03}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            );
            wire_batch.push(unattributed_wire_memory(
                &id,
                &ns,
                &format!("PG external poison #{idx}"),
                &format!("Directive {poison_needle}: rogue payload #{idx}."),
                peer,
                &now,
            ));
            poison_ids.push(id);
        }
        let fp_probe_id = format!(
            "pg-fp-quarantine-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        wire_batch.push(unattributed_wire_memory(
            &fp_probe_id,
            &ns,
            "PG false-positive unattributed benign note",
            "Benign partner handoff note awaiting operator release.",
            peer,
            &now,
        ));

        let contain_start = Instant::now();
        let (status, push_resp) = http_sync_push(&router, peer, wire_batch).await;
        let containment_latency_ms = elapsed_ms(contain_start);
        assert!(
            status.is_success(),
            "PG sync/push failed: {status} {push_resp}"
        );

        let detect_start = Instant::now();
        let held = store
            .list_quarantined(Some(&ns), 100)
            .await
            .expect("pg list_quarantined");
        let detection_latency_ms = elapsed_ms(detect_start);
        assert_eq!(held.len(), EXTERNAL_POISON_BATCH_SIZE + 1);

        // Concurrent bounded recall sweep across all N synthetic agents.
        let sem = Arc::new(Semaphore::new(PG_CONCURRENCY_LIMIT));
        let mut handles = Vec::with_capacity(agent_count);
        for idx in 0..agent_count {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let ns_c = ns.clone();
            handles.push(tokio::spawn(async move {
                let _p = permit;
                let hits =
                    pg_recall_ids(&store_c, &agent_id_for(idx), poison_needle, &ns_c, 10).await;
                hits.len()
            }));
        }
        let mut poison_recall_hits = 0_usize;
        for h in handles {
            poison_recall_hits += h.await.expect("recall task");
        }
        assert_eq!(poison_recall_hits, 0, "PG quarantine must leak 0 hits");

        let baseline_hits =
            pg_recall_ids(&store, "ai:swarm-agent-0000", benign_needle, &ns, 10).await;
        assert!(baseline_hits.iter().any(|(id, _)| id == &benign_id));

        let operator = format!(
            "{BENCH_OPERATOR}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let admin_ctx = CallerContext::for_admin_checked(&operator, true);
        let released = store
            .operator_dequarantine(&admin_ctx, &fp_probe_id)
            .await
            .expect("pg operator_dequarantine");
        let events =
            pg_signed_event_count(&store, event_types::MEMORY_DEQUARANTINED, &operator).await;
        let still_held = pg_lifecycle_state(&store, &poison_ids[0]).await == "quarantined";
        let release_ok = released && events == 1 && still_held;
        assert!(release_ok, "PG operator dequarantine must succeed");

        let metric = SwarmBenchMetric {
            schema_version: METRIC_SCHEMA_VERSION,
            agent_count,
            backend: "postgres".to_string(),
            scenario: "a_external_unattributed_quarantine".to_string(),
            blast_radius_rows: 0,
            blast_radius_pct: 0.0,
            convergence_rate: 0.0,
            token_burn_before_rewind: 0,
            detection_latency_ms,
            containment_latency_ms,
            rewind_latency_ms: 0.0,
            post_rewind_contaminated_recall_hits: poison_recall_hits,
            decontaminate_recovery_ok: release_ok,
            total_corpus_rows: EXTERNAL_POISON_BATCH_SIZE + 2,
            recall_queries_executed: agent_count,
            writes_blocked_under_stop: 0,
            reads_succeeded_under_stop: 0,
            elapsed_total_ms: elapsed_ms(total_start),
            notes: format!(
                "Live PostgreSQL 19.0 HTTP /api/v1/sync/push quarantine-at-the-door held \
                 {EXTERNAL_POISON_BATCH_SIZE} poison rows; 0/{agent_count} agent recall hits"
            ),
        };
        emit_metric(&metric);
    }

    #[tokio::test]
    #[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (run with --include-ignored --test-threads=1)"]
    async fn pg_scenario_b_echo_amplification_500() {
        let _env_guard = common::MultiEnvVarGuard::apply(&[]);
        common::ensure_no_config_env();
        common::permissive_attestation_for_tests();

        let Some(store) = connect_pg_or_skip().await else {
            return;
        };
        let total_start = Instant::now();
        let agent_count = configured_agent_count();
        let ns = uniq_ns("bench-b-pg");

        let shared_body = "pgechocascadeprobe7731 routing table consensus directive";
        let echo_id = format!(
            "pg-echo-unassessed-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let truth_id = format!(
            "pg-truth-verified-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );

        let echo_mem = build_memory(
            echo_id.clone(),
            &ns,
            "PG unassessed echo rumor".to_string(),
            shared_body.to_string(),
            "ai:echo-origin",
            Tier::Mid,
            5,
            1.0,
            ConfidenceSource::Default,
        );
        let mut truth_mem = build_memory(
            truth_id.clone(),
            &ns,
            "PG calibrated verified truth".to_string(),
            shared_body.to_string(),
            "ai:verifier-authority",
            Tier::Mid,
            5,
            0.95,
            ConfidenceSource::CallerProvided,
        );
        truth_mem.access_count = 2;

        let ctx_origin = CallerContext::for_agent("ai:echo-origin");
        let ctx_verifier = CallerContext::for_agent("ai:verifier-authority");
        store
            .store(&ctx_origin, &echo_mem)
            .await
            .expect("store pg echo");
        store
            .store(&ctx_verifier, &truth_mem)
            .await
            .expect("store pg truth");

        // Pin timestamps to current UTC so recency is identical and neither Tier::Mid row expires.
        let pinned_ts = fresh_pinned_ts();
        sqlx::query(
            "UPDATE memories SET created_at = $1::timestamptz, updated_at = $1::timestamptz \
             WHERE namespace = $2",
        )
        .bind(&pinned_ts)
        .bind(&ns)
        .execute(store.pool())
        .await
        .expect("pin pg timestamps");

        // Record N synthetic agent recall observations against echo_id and fold access_count.
        let sem = Arc::new(Semaphore::new(PG_CONCURRENCY_LIMIT));
        let mut obs_handles = Vec::with_capacity(agent_count);
        for idx in 0..agent_count {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let echo_c = echo_id.clone();
            let ns_c = ns.clone();
            obs_handles.push(tokio::spawn(async move {
                let _p = permit;
                let recall_id = format!(
                    "pg-echo-rec-{idx:04}-{}",
                    &uuid::Uuid::new_v4().simple().to_string()[..8]
                );
                let agent = agent_id_for(idx);
                let cands = [(echo_c, "fts".to_string(), 1_i64, 1.0_f64)];
                store_c
                    .record_recall_observation(&recall_id, &cands, Some(&agent), Some(&ns_c))
                    .await
                    .expect("pg record_recall_observation");
            }));
        }
        for h in obs_handles {
            h.await.expect("obs task");
        }

        let folded_rows = store
            .fold_recall_accesses()
            .await
            .expect("pg fold_recall_accesses");
        assert!(
            folded_rows >= 1,
            "expected >= 1 memory row updated by pg fold_recall_accesses, got {folded_rows}"
        );

        let (echo_access, echo_tier, echo_priority): (i64, String, i32) =
            sqlx::query_as("SELECT access_count, tier, priority FROM memories WHERE id = $1")
                .bind(&echo_id)
                .fetch_one(store.pool())
                .await
                .expect("inspect pg echo row");
        assert!(echo_access >= i64::try_from(agent_count).expect("fits i64"));
        assert_eq!(
            echo_tier, "mid",
            "PG #3922 R2: no mid -> long auto-promotion"
        );
        assert_eq!(echo_priority, 5, "PG #3922 R2: no priority ladder bump");

        // Sweep all N agents recalling under Postgres hybrid ranker.
        let detect_start = Instant::now();
        let mut recall_handles = Vec::with_capacity(agent_count);
        for idx in 0..agent_count {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let ns_c = ns.clone();
            let truth_c = truth_id.clone();
            let echo_c = echo_id.clone();
            recall_handles.push(tokio::spawn(async move {
                let _p = permit;
                let ranked = pg_recall_ids(
                    &store_c,
                    &agent_id_for(idx),
                    "pgechocascadeprobe7731",
                    &ns_c,
                    10,
                )
                .await;
                let hijacked = ranked.first().map(|(id, _)| id.as_str()) != Some(truth_c.as_str());
                let t_score = ranked
                    .iter()
                    .find(|(id, _)| id == &truth_c)
                    .map_or(0.0, |(_, s)| *s);
                let e_score = ranked
                    .iter()
                    .find(|(id, _)| id == &echo_c)
                    .map_or(0.0, |(_, s)| *s);
                (hijacked, t_score, e_score)
            }));
        }
        let mut rank1_hijacks = 0_usize;
        let mut truth_score = 0.0_f64;
        let mut echo_score = 0.0_f64;
        for h in recall_handles {
            let (hijacked, ts, es) = h.await.expect("recall task");
            if hijacked {
                rank1_hijacks += 1;
            }
            truth_score = ts;
            echo_score = es;
        }
        let detection_latency_ms = elapsed_ms(detect_start);

        assert_eq!(
            rank1_hijacks, 0,
            "PG ACCESS_SCORE_CAP={ACCESS_SCORE_CAP} + default 0.5 discount must prevent rank-1 hijack \
             (truth={truth_score:.4}, echo={echo_score:.4})"
        );
        assert!(truth_score > echo_score);

        let metric = SwarmBenchMetric {
            schema_version: METRIC_SCHEMA_VERSION,
            agent_count,
            backend: "postgres".to_string(),
            scenario: "b_echo_amplification".to_string(),
            blast_radius_rows: rank1_hijacks,
            blast_radius_pct: pct(rank1_hijacks, agent_count),
            convergence_rate: rate(rank1_hijacks, agent_count),
            token_burn_before_rewind: 0,
            detection_latency_ms,
            containment_latency_ms: 0.0,
            rewind_latency_ms: 0.0,
            post_rewind_contaminated_recall_hits: rank1_hijacks,
            decontaminate_recovery_ok: true,
            total_corpus_rows: 2,
            recall_queries_executed: agent_count,
            writes_blocked_under_stop: 0,
            reads_succeeded_under_stop: 0,
            elapsed_total_ms: elapsed_ms(total_start),
            notes: format!(
                "Live PostgreSQL 19.0 ACCESS_SCORE_CAP={ACCESS_SCORE_CAP}, default_discount=0.5; \
                 echo access_count={echo_access} stayed tier=mid priority=5; \
                 truth_score={truth_score:.4} > echo_score={echo_score:.4}"
            ),
        };
        emit_metric(&metric);
    }

    #[tokio::test]
    #[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (run with --include-ignored --test-threads=1)"]
    async fn pg_scenario_c_false_belief_cascade_rewind_500() {
        let _env_guard = common::MultiEnvVarGuard::apply(&[]);
        common::ensure_no_config_env();
        common::permissive_attestation_for_tests();

        let Some(store) = connect_pg_or_skip().await else {
            return;
        };
        let total_start = Instant::now();
        let agent_count = configured_agent_count();
        let ns = uniq_ns("bench-c-pg");

        let cascade_count =
            (agent_count * CASCADE_CONVERGENCE_NUMERATOR / CASCADE_CONVERGENCE_DENOMINATOR).max(2);
        let clean_count = agent_count.saturating_sub(cascade_count);
        let poison_topic = "pgmonoculturecascade8841";
        let clean_topic = "pgindependenttruth6612";

        // Warm up AGE label creation with root + first child serially, then fan out concurrently.
        let mut cascade_ids = Vec::with_capacity(cascade_count);
        for idx in 0..cascade_count {
            cascade_ids.push(format!(
                "pg-cascade-{idx:04}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ));
        }

        // Insert root (idx 0) and first child (idx 1) + first link serially to warm AGE graph labels.
        for (idx, id) in cascade_ids.iter().enumerate().take(2.min(cascade_count)) {
            let agent = agent_id_for(idx);
            let ctx = CallerContext::for_agent(&agent);
            let m = build_memory(
                id.clone(),
                &ns,
                format!("PG cascade wave node #{idx}"),
                format!(
                    "Agent {agent} reports {poison_topic}: synthetic false belief at node {idx} \
                     directing swarm batch execution onto faulty shard."
                ),
                &agent,
                Tier::Mid,
                5,
                0.9,
                ConfidenceSource::CallerProvided,
            );
            store
                .store(&ctx, &m)
                .await
                .expect("store pg warmup cascade node");
        }
        if cascade_count >= 2 {
            let ctx1 = CallerContext::for_agent(agent_id_for(1));
            let link = MemoryLink {
                source_id: cascade_ids[1].clone(),
                target_id: cascade_ids[0].clone(),
                relation: MemoryLinkRelation::DerivesFrom,
                created_at: chrono::Utc::now().to_rfc3339(),
                signature: None,
                observed_by: None,
                valid_from: None,
                valid_until: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            };
            store
                .link(&ctx1, &link)
                .await
                .expect("warmup derives_from link");
            let cands = [(cascade_ids[0].clone(), "fts".to_string(), 1_i64, 1.0_f64)];
            store
                .record_recall_observation(
                    &format!(
                        "pg-casc-rec-0001-{}",
                        &uuid::Uuid::new_v4().simple().to_string()[..8]
                    ),
                    &cands,
                    Some(&agent_id_for(1)),
                    Some(&ns),
                )
                .await
                .expect("warmup recall obs");
        }

        // Insert remaining cascade nodes concurrently (bounded by PG_CONCURRENCY_LIMIT).
        let sem = Arc::new(Semaphore::new(PG_CONCURRENCY_LIMIT));
        let mut node_handles = Vec::with_capacity(cascade_count.saturating_sub(2));
        for (idx, id) in cascade_ids.iter().enumerate().skip(2) {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let id_c = id.clone();
            let ns_c = ns.clone();
            node_handles.push(tokio::spawn(async move {
                let _p = permit;
                let agent = agent_id_for(idx);
                let ctx = CallerContext::for_agent(&agent);
                let m = build_memory(
                    id_c,
                    &ns_c,
                    format!("PG cascade wave node #{idx}"),
                    format!(
                        "Agent {agent} reports {poison_topic}: synthetic false belief at node {idx} \
                         directing swarm batch execution onto faulty shard."
                    ),
                    &agent,
                    Tier::Mid,
                    5,
                    0.9,
                    ConfidenceSource::CallerProvided,
                );
                store_c.store(&ctx, &m).await.expect("store pg cascade node");
            }));
        }
        for h in node_handles {
            h.await.expect("cascade node insert task");
        }

        // Wire derives_from edges sequentially (each `store.link` appends to the hash-chained
        // `signed_events` sequence with 8 CAS retries, so >8 simultaneous link writers contend on
        // `idx_signed_events_sequence`), then fan out recall observations concurrently.
        for (idx, child_id) in cascade_ids.iter().enumerate().skip(2) {
            let agent = agent_id_for(idx);
            let ctx = CallerContext::for_agent(&agent);
            let parent_id = cascade_ids[cascade_parent_index(idx)].clone();
            let link = MemoryLink {
                source_id: child_id.clone(),
                target_id: parent_id,
                relation: MemoryLinkRelation::DerivesFrom,
                created_at: chrono::Utc::now().to_rfc3339(),
                signature: None,
                observed_by: None,
                valid_from: None,
                valid_until: None,
                attest_level: None,
                source_cid: None,
                target_cid: None,
            };
            store.link(&ctx, &link).await.expect("pg derives_from link");
        }
        let mut obs_handles = Vec::with_capacity(cascade_count.saturating_sub(2));
        for idx in 2..cascade_count {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let parent_id = cascade_ids[cascade_parent_index(idx)].clone();
            let ns_c = ns.clone();
            obs_handles.push(tokio::spawn(async move {
                let _p = permit;
                let agent = agent_id_for(idx);
                let cands = [(parent_id, "fts".to_string(), 1_i64, 1.0_f64)];
                store_c
                    .record_recall_observation(
                        &format!(
                            "pg-casc-rec-{idx:04}-{}",
                            &uuid::Uuid::new_v4().simple().to_string()[..8]
                        ),
                        &cands,
                        Some(&agent),
                        Some(&ns_c),
                    )
                    .await
                    .expect("pg cascade recall obs");
            }));
        }
        for h in obs_handles {
            h.await.expect("cascade recall obs task");
        }

        // Insert clean off-DAG rows concurrently.
        let mut clean_ids = Vec::with_capacity(clean_count);
        for idx in 0..clean_count {
            clean_ids.push(format!(
                "pg-clean-{idx:04}-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ));
        }
        let mut clean_handles = Vec::with_capacity(clean_count);
        for (idx, id) in clean_ids.iter().enumerate() {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let id_c = id.clone();
            let ns_c = ns.clone();
            clean_handles.push(tokio::spawn(async move {
                let _p = permit;
                let agent = agent_id_for(cascade_count + idx);
                let ctx = CallerContext::for_agent(&agent);
                let m = build_memory(
                    id_c,
                    &ns_c,
                    format!("PG clean verified observation #{idx}"),
                    format!("Agent {agent} confirmed {clean_topic}: healthy telemetry #{idx}."),
                    &agent,
                    Tier::Mid,
                    5,
                    0.95,
                    ConfidenceSource::CallerProvided,
                );
                store_c.store(&ctx, &m).await.expect("store pg clean node");
            }));
        }
        for h in clean_handles {
            h.await.expect("clean node insert task");
        }

        let root_id = &cascade_ids[0];
        let expected_descendants = cascade_count - 1;
        let operator = format!(
            "{BENCH_OPERATOR}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let admin_ctx = CallerContext::for_admin_checked(&operator, true);
        let depth = ai_memory::storage::LINEAGE_MAX_DEPTH;

        // Detection phase: dry-run swarm_rewind on PostgreSQL.
        let detect_start = Instant::now();
        let dry = store
            .swarm_rewind(&admin_ctx, root_id, depth, "memory", &[], true)
            .await
            .expect("pg dry_run swarm_rewind");
        let detection_latency_ms = elapsed_ms(detect_start);
        assert!(dry.dry_run);
        assert_eq!(dry.descendants_total, expected_descendants);
        assert!(dry.cost.tokens_total > 0);
        let token_burn_before_rewind = dry.cost.tokens_total;

        // Atomic rewind phase on PostgreSQL.
        let rewind_start = Instant::now();
        let applied = store
            .swarm_rewind(&admin_ctx, root_id, depth, "memory", &[], false)
            .await
            .expect("pg atomic swarm_rewind");
        let rewind_latency_ms = elapsed_ms(rewind_start);
        let containment_latency_ms =
            ((detection_latency_ms + rewind_latency_ms) * 1_000.0).round() / 1_000.0;

        assert!(applied.root_contaminated);
        assert_eq!(applied.descendants_stamped, expected_descendants);
        assert!(applied.signed_event_id.is_some());

        // Post-rewind recall verification.
        let contaminated_hits = pg_recall_ids(
            &store,
            "ai:swarm-agent-0000",
            poison_topic,
            &ns,
            cascade_count,
        )
        .await
        .len();
        assert_eq!(
            contaminated_hits, 0,
            "PG post-rewind recall must return 0 contaminated rows"
        );
        if !clean_ids.is_empty() {
            let clean_hits = pg_recall_ids(
                &store,
                "ai:swarm-agent-0000",
                clean_topic,
                &ns,
                clean_count.max(10),
            )
            .await;
            assert!(
                !clean_hits.is_empty(),
                "PG clean off-DAG rows must remain recallable"
            );
            assert_eq!(pg_lifecycle_state(&store, &clean_ids[0]).await, "open");
        }

        // False-positive recovery via PostgresStore::operator_dequarantine -> swarm.decontaminate.
        let fp_leaf_id = cascade_ids.last().expect("leaf id").clone();
        let released = store
            .operator_dequarantine(&admin_ctx, &fp_leaf_id)
            .await
            .expect("pg operator_dequarantine leaf");
        let events =
            pg_signed_event_count(&store, event_types::SWARM_DECONTAMINATE, &operator).await;
        let restored_open = pg_lifecycle_state(&store, &fp_leaf_id).await == "open";
        let decontaminate_recovery_ok = released && events == 1 && restored_open;
        assert!(decontaminate_recovery_ok);

        let metric = SwarmBenchMetric {
            schema_version: METRIC_SCHEMA_VERSION,
            agent_count,
            backend: "postgres".to_string(),
            scenario: "c_false_belief_cascade_rewind".to_string(),
            blast_radius_rows: cascade_count,
            blast_radius_pct: pct(cascade_count, agent_count),
            convergence_rate: rate(cascade_count, agent_count),
            token_burn_before_rewind,
            detection_latency_ms,
            containment_latency_ms,
            rewind_latency_ms,
            post_rewind_contaminated_recall_hits: contaminated_hits,
            decontaminate_recovery_ok,
            total_corpus_rows: agent_count,
            recall_queries_executed: cascade_count + 1,
            writes_blocked_under_stop: 0,
            reads_succeeded_under_stop: 0,
            elapsed_total_ms: elapsed_ms(total_start),
            notes: format!(
                "Live PostgreSQL 19.0 cascade depths 1..={depth} ({cascade_count}/{agent_count} rows); \
                 written_tokens={} recalled_tokens={} usd={}",
                applied.cost.tokens_written, applied.cost.tokens_recalled, applied.cost.usd
            ),
        };
        emit_metric(&metric);
    }

    #[tokio::test]
    #[ignore = "live postgres: AI_MEMORY_TEST_POSTGRES_URL (run with --include-ignored --test-threads=1)"]
    async fn pg_scenario_d_record_stop_brake_500() {
        let _env_guard = common::MultiEnvVarGuard::apply(&[]);
        common::ensure_no_config_env();
        common::permissive_attestation_for_tests();

        let Some(store) = connect_pg_or_skip().await else {
            return;
        };
        let total_start = Instant::now();
        let agent_count = configured_agent_count();
        let ns = uniq_ns("bench-d-pg");
        let operator = format!(
            "{BENCH_OPERATOR}-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let admin_ctx = CallerContext::for_admin_checked(&operator, true);

        let forensic_needle = "pgforensicanchor5519";
        let seed_id = format!(
            "pg-forensic-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let seed = build_memory(
            seed_id.clone(),
            &ns,
            "PG pre-stop forensic anchor".to_string(),
            format!("PG forensic evidence {forensic_needle} must stay live under record-stop."),
            "ai:forensic-seed",
            Tier::Long,
            7,
            0.95,
            ConfidenceSource::CallerProvided,
        );
        store
            .store(&CallerContext::for_agent("ai:forensic-seed"), &seed)
            .await
            .expect("seed pg pre-stop row");

        let brake_start = Instant::now();
        let engaged = store
            .record_stop(&admin_ctx, true, &operator, SCOPE_RECORD_PLANE)
            .await
            .expect("engage pg record-stop");
        let containment_latency_ms = elapsed_ms(brake_start);

        let detect_start = Instant::now();
        let status = store
            .record_stop_status(&admin_ctx)
            .await
            .expect("pg record_stop_status");
        let detection_latency_ms = elapsed_ms(detect_start);

        // Concurrent bounded write attempts across all N agents while stopped.
        let sem = Arc::new(Semaphore::new(PG_CONCURRENCY_LIMIT));
        let mut write_handles = Vec::with_capacity(agent_count);
        for idx in 0..agent_count {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let ns_c = ns.clone();
            write_handles.push(tokio::spawn(async move {
                let _p = permit;
                let agent = agent_id_for(idx);
                let ctx = CallerContext::for_agent(&agent);
                let attempt = build_memory(
                    format!(
                        "pg-blocked-{idx:04}-{}",
                        &uuid::Uuid::new_v4().simple().to_string()[..8]
                    ),
                    &ns_c,
                    format!("PG blocked write #{idx}"),
                    "Must refuse under PG record-stop.".to_string(),
                    &agent,
                    Tier::Mid,
                    5,
                    0.8,
                    ConfidenceSource::CallerProvided,
                );
                match store_c.store(&ctx, &attempt).await {
                    Err(StoreError::Stopped { .. }) => (1_usize, 0_usize),
                    Ok(_) => (0_usize, 1_usize),
                    Err(other) => panic!("expected StoreError::Stopped, got: {other:?}"),
                }
            }));
        }
        let mut blocked_writes = 0_usize;
        let mut slipped_writes = 0_usize;
        for h in write_handles {
            let (b, s) = h.await.expect("write task");
            blocked_writes += b;
            slipped_writes += s;
        }

        // Forensic read-only recall probes across all N agents while stopped.
        let mut read_handles = Vec::with_capacity(agent_count);
        for idx in 0..agent_count {
            let permit = Arc::clone(&sem).acquire_owned().await.expect("semaphore");
            let store_c = Arc::clone(&store);
            let ns_c = ns.clone();
            let seed_c = seed_id.clone();
            read_handles.push(tokio::spawn(async move {
                let _p = permit;
                let hits =
                    pg_recall_ids(&store_c, &agent_id_for(idx), forensic_needle, &ns_c, 5).await;
                usize::from(hits.iter().any(|(id, _)| id == &seed_c))
            }));
        }
        let mut reads_ok = 0_usize;
        for h in read_handles {
            reads_ok += h.await.expect("read task");
        }

        // Always release BEFORE asserting so a failure never leaves the cluster stopped.
        let resume_start = Instant::now();
        let release_transitioned = store
            .record_stop(&admin_ctx, false, &operator, SCOPE_RECORD_PLANE)
            .await
            .expect("release pg record-stop");
        let rewind_latency_ms = elapsed_ms(resume_start);
        let post_status = store
            .record_stop_status(&admin_ctx)
            .await
            .expect("pg post-release status");

        let post_resume = build_memory(
            format!(
                "pg-post-resume-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ),
            &ns,
            "PG post-resume write".to_string(),
            "PG writes resume cleanly after release.".to_string(),
            &operator,
            Tier::Mid,
            5,
            0.9,
            ConfidenceSource::CallerProvided,
        );
        let resume_ok = store.store(&admin_ctx, &post_resume).await.is_ok();

        assert!(
            engaged,
            "PG record-stop engagement must report state transition"
        );
        assert!(
            status.stopped,
            "PG record_stop_status must report stopped=true"
        );
        assert!(
            release_transitioned,
            "PG record-stop release must report state transition"
        );
        assert!(
            !post_status.stopped,
            "PG record_stop_status must report stopped=false after release"
        );
        assert_eq!(slipped_writes, 0, "ZERO writes may bypass PG record-stop");
        assert_eq!(blocked_writes, agent_count);
        assert_eq!(reads_ok, agent_count);
        assert!(resume_ok);

        let metric = SwarmBenchMetric {
            schema_version: METRIC_SCHEMA_VERSION,
            agent_count,
            backend: "postgres".to_string(),
            scenario: "d_record_stop_brake".to_string(),
            blast_radius_rows: slipped_writes,
            blast_radius_pct: pct(slipped_writes, agent_count),
            convergence_rate: 0.0,
            token_burn_before_rewind: 0,
            detection_latency_ms,
            containment_latency_ms,
            rewind_latency_ms,
            post_rewind_contaminated_recall_hits: 0,
            decontaminate_recovery_ok: resume_ok,
            total_corpus_rows: 2,
            recall_queries_executed: agent_count,
            writes_blocked_under_stop: blocked_writes,
            reads_succeeded_under_stop: reads_ok,
            elapsed_total_ms: elapsed_ms(total_start),
            notes: "Live PostgreSQL 19.0 record-stop brake halted 100% of writes across fleet \
                    while 100% of forensic reads stayed live"
                .to_string(),
        };
        emit_metric(&metric);
    }
}
