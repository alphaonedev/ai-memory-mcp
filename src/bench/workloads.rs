// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Workload runners, fixture seeders, and percentile math for `ai-memory bench`.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::time::{Duration, Instant};

use super::types::{BenchConfig, Operation, OperationResult, P95_TOLERANCE, Status};
use crate::db;
use crate::models::{ConfidenceSource, Memory, Tier};
use crate::reranker::{BatchedReranker, CrossEncoder};

/// Agent id used by the verified-path bench operations for the process-
/// lifetime signing keypair + the `SignableWrite.agent_id` field. One named
/// site so the id is not scattered as a literal across the two runners.
const BENCH_VERIFIED_AGENT_ID: &str = "bench-verified";

/// The fixed warm-up recall query the recall-family runners issue before the
/// timed loop (matches the `topic-N / category-M` corpus vocabulary).
const BENCH_WARMUP_QUERY: &str = "topic 0 category 0";

/// Build the per-iteration recall query for the recall-family runners. Named
/// helper so the `topic/category` query template lives at one site.
fn bench_topic_query(i: usize) -> String {
    let (topic, category) = (i % 50, i % 10);
    format!("topic {topic} category {category}")
}

/// #1961 (R23/R7) — the VERIFIED/attested WRITE path.
///
/// Each iteration mints the six-field `SignableWrite` envelope for a synthetic
/// memory (`agent_id + namespace + title + kind + created_at + sha256(content)`),
/// Ed25519-signs it with a process-lifetime keypair via `sign_write` (the same
/// crypto the `#626` per-write content-attestation lane runs), then persists the
/// row. The timed path is `sign_write` + `db::insert`, so the p95 gate finally
/// covers the attestation cost the plain [`run_store_no_embedding`] omits.
pub(super) fn run_verified_store(
    conn: &Connection,
    config: &BenchConfig,
) -> Result<OperationResult> {
    use sha2::{Digest, Sha256};
    // One process-lifetime signing keypair, mirroring the daemon's outbound
    // link-signing handle (built once, reused across writes).
    let keypair = crate::identity::keypair::generate(BENCH_VERIFIED_AGENT_ID)
        .context("verified bench: generate signing keypair")?;
    let total = config.warmup + config.iterations;
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..total {
        let mem = synth_memory(&config.namespace, i, "verified-store");
        let start = Instant::now();
        // Timed path = the attestation envelope + Ed25519 sign + the persist.
        let content_sha: [u8; 32] = Sha256::digest(mem.content.as_bytes()).into();
        let write = crate::identity::sign::SignableWrite {
            agent_id: BENCH_VERIFIED_AGENT_ID,
            namespace: &mem.namespace,
            title: &mem.title,
            kind: mem.memory_kind.as_str(),
            created_at: &mem.created_at,
            content_sha256: &content_sha,
        };
        let _sig =
            crate::identity::sign::sign_write(&keypair, &write).context("verified bench: sign")?;
        db::insert(conn, &mem)?;
        let elapsed = start.elapsed();
        if i >= config.warmup {
            samples.push(elapsed);
        }
    }
    Ok(percentile_summary(
        Operation::VerifiedStore,
        &samples,
        config.scale,
    ))
}

/// #1961 (R23/R7) — the VERIFIED/attested RECALL path.
///
/// Keyword recall followed by an Ed25519 `verify_write` over the signed
/// envelope of each returned candidate — the attested-read cost a plain
/// [`run_recall_hot`] never pays. A process-lifetime keypair pre-signs the
/// probe envelope so every iteration exercises a REAL signature verification
/// (`verify_write`), not a stubbed one; the target is the VERIFY STAGE COST
/// being visible to the p95 gate.
pub(super) fn run_verified_recall(
    conn: &Connection,
    config: &BenchConfig,
) -> Result<OperationResult> {
    use sha2::{Digest, Sha256};
    seed_corpus(conn, &config.namespace, "verified-recall", 200)?;
    let keypair = crate::identity::keypair::generate(BENCH_VERIFIED_AGENT_ID)
        .context("verified bench: generate signing keypair")?;
    // Pre-mint one signed envelope; each recalled candidate is verified
    // against it (a real Ed25519 `verify_strict`), so the timed stage is a
    // genuine per-candidate signature check.
    let probe_content_sha: [u8; 32] = Sha256::digest(b"verified recall probe").into();
    let now = chrono::Utc::now().to_rfc3339();
    let probe = crate::identity::sign::SignableWrite {
        agent_id: BENCH_VERIFIED_AGENT_ID,
        namespace: &config.namespace,
        title: "verified-recall-probe",
        kind: "observation",
        created_at: &now,
        content_sha256: &probe_content_sha,
    };
    let sig = crate::identity::sign::sign_write(&keypair, &probe)
        .context("verified bench: sign probe")?;
    let warmup_query = BENCH_WARMUP_QUERY;
    for _ in 0..config.warmup {
        let (results, _) = db::recall(
            conn,
            warmup_query,
            Some(&config.namespace),
            10,
            None,
            None,
            None,
            0,
            0,
            None,
            None,
            false,
            None,
            None,
            None,
        )?;
        for _ in &results {
            let _ = crate::identity::verify::verify_write(&keypair.public, &probe, &sig);
        }
    }
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..config.iterations {
        let query = bench_topic_query(i);
        let start = Instant::now();
        let (results, _) = db::recall(
            conn,
            &query,
            Some(&config.namespace),
            10,
            None,
            None,
            None,
            0,
            0,
            None,
            None,
            false,
            None,
            None,
            None,
        )?;
        // Timed path = recall + the per-candidate VERIFY stage.
        for _ in &results {
            let _ = crate::identity::verify::verify_write(&keypair.public, &probe, &sig);
        }
        samples.push(start.elapsed());
    }
    Ok(percentile_summary(
        Operation::VerifiedRecall,
        &samples,
        config.scale,
    ))
}

pub(super) fn run_store_no_embedding(
    conn: &Connection,
    config: &BenchConfig,
) -> Result<OperationResult> {
    let total = config.warmup + config.iterations;
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..total {
        let mem = synth_memory(&config.namespace, i, "store");
        let start = Instant::now();
        db::insert(conn, &mem)?;
        let elapsed = start.elapsed();
        if i >= config.warmup {
            samples.push(elapsed);
        }
    }
    Ok(percentile_summary(
        Operation::StoreNoEmbedding,
        &samples,
        config.scale,
    ))
}

pub(super) fn run_search_fts(conn: &Connection, config: &BenchConfig) -> Result<OperationResult> {
    seed_corpus(conn, &config.namespace, "search", 200)?;
    let total = config.warmup + config.iterations;
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..total {
        let query = format!("topic-{}", i % 50);
        let start = Instant::now();
        let _ = db::search(
            conn,
            &query,
            Some(&config.namespace),
            None,
            10,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            None, // #1720 — bench has no identity; trust-all
        )?;
        let elapsed = start.elapsed();
        if i >= config.warmup {
            samples.push(elapsed);
        }
    }
    Ok(percentile_summary(
        Operation::SearchFts,
        &samples,
        config.scale,
    ))
}

pub(super) fn run_recall_hot(conn: &Connection, config: &BenchConfig) -> Result<OperationResult> {
    seed_corpus(conn, &config.namespace, "recall", 200)?;
    let warmup_query = BENCH_WARMUP_QUERY;
    for _ in 0..config.warmup {
        let _ = db::recall(
            conn,
            warmup_query,
            Some(&config.namespace),
            10,
            None,
            None,
            None,
            0,
            0,
            None,
            None,
            false,
            None,
            None, // #1720 — bench has no identity; trust-all
            None,
        )?;
    }
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..config.iterations {
        let query = bench_topic_query(i);
        let start = Instant::now();
        let _ = db::recall(
            conn,
            &query,
            Some(&config.namespace),
            10,
            None,
            None,
            None,
            0,
            0,
            None,
            None,
            false,
            None,
            None, // #1720 — bench has no identity; trust-all
            None,
        )?;
        samples.push(start.elapsed());
    }
    Ok(percentile_summary(
        Operation::RecallHot,
        &samples,
        config.scale,
    ))
}

/// #1871 — recall THROUGH the handler-layer rerank stage.
///
/// The MCP/HTTP recall handler (`src/mcp/tools/recall.rs`) runs the
/// cross-encoder rerank stage ABOVE `db::recall`, so [`run_recall_hot`]
/// (which calls `db::recall` directly) can never let the Bench p95 rule
/// fire on a reranker change. This runner reproduces the handler's
/// recall→rerank sequence in-process: the SAME `db::recall` call
/// [`run_recall_hot`] times, followed by the SAME
/// [`BatchedReranker::rerank`] the handler invokes on the recalled
/// `(Memory, score)` candidates. A lexical [`CrossEncoder`] stands in for
/// the neural model — per #1871 the target is the rerank STAGE COST being
/// visible to the gate, not model quality, so no ~80 MB HF-Hub download
/// lands on the CI hot path. The reranker is built once and reused across
/// iterations, mirroring the daemon's process-lifetime handle.
pub(super) fn run_recall_rerank_hot(
    conn: &Connection,
    config: &BenchConfig,
) -> Result<OperationResult> {
    seed_corpus(conn, &config.namespace, "recall-rerank", 200)?;
    // The handler holds a `BatchedReranker` from the runtime context; a
    // lexical encoder auto-selects the direct rerank path (no worker
    // round-trip) — the same code the autonomous tier runs when its
    // neural model is unavailable / degraded.
    let reranker = BatchedReranker::new(CrossEncoder::new());
    let warmup_query = BENCH_WARMUP_QUERY;
    for _ in 0..config.warmup {
        let (results, _) = db::recall(
            conn,
            warmup_query,
            Some(&config.namespace),
            10,
            None,
            None,
            None,
            0,
            0,
            None,
            None,
            false,
            None,
            None, // #1720 — bench has no identity; trust-all
            None,
        )?;
        let _ = reranker.rerank(warmup_query, results);
    }
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..config.iterations {
        let query = bench_topic_query(i);
        let start = Instant::now();
        // Timed path = recall + the handler-layer rerank STAGE.
        let (results, _) = db::recall(
            conn,
            &query,
            Some(&config.namespace),
            10,
            None,
            None,
            None,
            0,
            0,
            None,
            None,
            false,
            None,
            None, // #1720 — bench has no identity; trust-all
            None,
        )?;
        let _ = reranker.rerank(&query, results);
        samples.push(start.elapsed());
    }
    Ok(percentile_summary(
        Operation::RecallRerankHot,
        &samples,
        config.scale,
    ))
}

/// Source memory IDs returned from [`seed_kg_fixture`]. Each source has
/// `KG_FIXTURE_LINKS_PER_SOURCE` outbound links — the bench drives both
/// `kg_query` and `kg_timeline` against the same fixture.
pub(super) const KG_FIXTURE_SOURCES: usize = 50;
pub(super) const KG_FIXTURE_LINKS_PER_SOURCE: usize = 4;

/// Linear-chain fixture geometry for the depth=3 / depth=5 runners.
/// `KG_CHAIN_FIXTURE_CHAINS` chains × `KG_CHAIN_FIXTURE_HOPS` hops yields
/// `chains * (hops + 1)` memories and `chains * hops` links — so 50 × 5
/// matches the fan-out fixture's order of magnitude (300 memories +
/// 250 links). depth=5 reaches every node in a chain; depth=3 reaches
/// the first three follow-on hops.
pub(super) const KG_CHAIN_FIXTURE_CHAINS: usize = 50;
pub(super) const KG_CHAIN_FIXTURE_HOPS: usize = 5;

pub(super) fn run_kg_query_depth1(
    conn: &Connection,
    config: &BenchConfig,
    sources: &[String],
) -> Result<OperationResult> {
    debug_assert!(
        !sources.is_empty(),
        "kg_query bench requires a seeded fixture"
    );
    let total = config.warmup + config.iterations;
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..total {
        let src = &sources[i % sources.len()];
        let start = Instant::now();
        let _ = db::kg_query(conn, src, 1, None, None, None, false)?;
        let elapsed = start.elapsed();
        if i >= config.warmup {
            samples.push(elapsed);
        }
    }
    Ok(percentile_summary(
        Operation::KgQueryDepth1,
        &samples,
        config.scale,
    ))
}

pub(super) fn run_kg_query_chain(
    conn: &Connection,
    config: &BenchConfig,
    sources: &[String],
    operation: Operation,
    max_depth: usize,
) -> Result<OperationResult> {
    debug_assert!(
        !sources.is_empty(),
        "kg_query chain bench requires a seeded fixture"
    );
    let total = config.warmup + config.iterations;
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..total {
        let src = &sources[i % sources.len()];
        let start = Instant::now();
        let _ = db::kg_query(conn, src, max_depth, None, None, None, false)?;
        let elapsed = start.elapsed();
        if i >= config.warmup {
            samples.push(elapsed);
        }
    }
    Ok(percentile_summary(operation, &samples, config.scale))
}

pub(super) fn run_kg_timeline(
    conn: &Connection,
    config: &BenchConfig,
    sources: &[String],
) -> Result<OperationResult> {
    debug_assert!(
        !sources.is_empty(),
        "kg_timeline bench requires a seeded fixture"
    );
    let total = config.warmup + config.iterations;
    let mut samples = Vec::with_capacity(config.iterations);
    for i in 0..total {
        let src = &sources[i % sources.len()];
        let start = Instant::now();
        let _ = db::kg_timeline(conn, src, None, None, None)?;
        let elapsed = start.elapsed();
        if i >= config.warmup {
            samples.push(elapsed);
        }
    }
    Ok(percentile_summary(
        Operation::KgTimeline,
        &samples,
        config.scale,
    ))
}

/// Seed the in-process KG fixture: `KG_FIXTURE_SOURCES` source memories,
/// each with `KG_FIXTURE_LINKS_PER_SOURCE` outbound links to distinct
/// targets. Every link sets `valid_from` so `kg_timeline` (which skips
/// rows with NULL `valid_from`) sees the full corpus. Returns the source
/// IDs so the runners can hand them to `kg_query` / `kg_timeline`.
pub(super) fn seed_kg_fixture(conn: &Connection, namespace: &str) -> Result<Vec<String>> {
    let mut sources = Vec::with_capacity(KG_FIXTURE_SOURCES);
    for s in 0..KG_FIXTURE_SOURCES {
        let src = synth_memory(namespace, s, "kg-src");
        // `db::insert` upserts on `(title, namespace)` and returns the
        // canonical id, which differs from `src.id` if the row already
        // exists. Use the returned id so the fixture remains correct
        // even when `run()` is invoked twice against the same conn.
        let src_id = db::insert(conn, &src)?;
        for t in 0..KG_FIXTURE_LINKS_PER_SOURCE {
            let target_idx = s * KG_FIXTURE_LINKS_PER_SOURCE + t;
            let tgt = synth_memory(namespace, target_idx, "kg-tgt");
            let tgt_id = db::insert(conn, &tgt)?;
            // `db::create_link` stamps `created_at` and `valid_from` to
            // the current wall clock — sufficient for `kg_timeline`
            // (which skips rows with NULL `valid_from`).
            db::create_link(
                conn,
                &src_id,
                &tgt_id,
                crate::models::MemoryLinkRelation::RelatedTo.as_str(),
            )?;
        }
        sources.push(src_id);
    }
    Ok(sources)
}

/// Seed the linear-chain KG fixture used by the depth=3 / depth=5
/// runners: `KG_CHAIN_FIXTURE_CHAINS` chains, each
/// `KG_CHAIN_FIXTURE_HOPS` links long. Every node and link uses titles
/// disjoint from the fan-out fixture's `kg-src` / `kg-tgt` prefixes, so
/// both fixtures coexist in the same connection without colliding on
/// the `(title, namespace)` upsert. Returns the source IDs (one per
/// chain) so the runners can drive `kg_query` against them.
pub(super) fn seed_kg_chain_fixture(conn: &Connection, namespace: &str) -> Result<Vec<String>> {
    let mut sources = Vec::with_capacity(KG_CHAIN_FIXTURE_CHAINS);
    for c in 0..KG_CHAIN_FIXTURE_CHAINS {
        let mut prev_id = {
            let head = synth_memory(namespace, c, "kg-chain-src");
            db::insert(conn, &head)?
        };
        let chain_head_id = prev_id.clone();
        for h in 0..KG_CHAIN_FIXTURE_HOPS {
            let node_idx = c * KG_CHAIN_FIXTURE_HOPS + h;
            let next = synth_memory(namespace, node_idx, "kg-chain-node");
            let next_id = db::insert(conn, &next)?;
            db::create_link(
                conn,
                &prev_id,
                &next_id,
                crate::models::MemoryLinkRelation::RelatedTo.as_str(),
            )?;
            prev_id = next_id;
        }
        sources.push(chain_head_id);
    }
    Ok(sources)
}

pub(super) fn seed_corpus(
    conn: &Connection,
    namespace: &str,
    prefix: &str,
    count: usize,
) -> Result<()> {
    for i in 0..count {
        let mem = synth_memory(namespace, i, prefix);
        db::insert(conn, &mem)?;
    }
    Ok(())
}

fn synth_memory(namespace: &str, i: usize, prefix: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: namespace.to_string(),
        title: format!("bench-{prefix}-{i}"),
        content: format!(
            "bench memory {i} content about topic {} category {} for {prefix} workload",
            i % 50,
            i % 10
        ),
        tags: vec![],
        priority: i32::try_from((i % 9) + 1).unwrap_or(5),
        confidence: 1.0,
        source: "bench".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({"agent_id": "bench"}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn percentile_summary(
    operation: Operation,
    samples: &[Duration],
    // #1579 B8 — corpus scale of this run; selects the budget bucket.
    scale: Option<usize>,
) -> OperationResult {
    debug_assert!(
        !samples.is_empty(),
        "bench operation produced no samples; iterations must be > 0"
    );
    let mut sorted: Vec<f64> = samples.iter().map(duration_ms).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50 = percentile(&sorted, 0.50);
    let p95 = percentile(&sorted, 0.95);
    let p99 = percentile(&sorted, 0.99);
    // #1579 B8 — both the reported target and the verdict budget come
    // from the scale-aware resolver; `scale == None` keeps the legacy
    // budgets byte-for-byte.
    let target = operation.target_p95_ms_at_scale(scale);
    // Per issue #1193: the pass/fail verdict uses the runner-effective
    // budget so the macOS GHA pool's higher I/O variance doesn't blow
    // a clean run. The reported `target_p95_ms` keeps the canonical
    // PERFORMANCE.md value so dashboards / baselines stay stable.
    let effective_target = operation.effective_target_p95_ms_at_scale(scale);
    let status = if p95 <= effective_target * P95_TOLERANCE {
        Status::Pass
    } else {
        Status::Fail
    };
    OperationResult {
        operation,
        label: operation.label(),
        target_p95_ms: target,
        measured_p50_ms: p50,
        measured_p95_ms: p95,
        measured_p99_ms: p99,
        samples: sorted.len(),
        status,
    }
}

fn duration_ms(d: &Duration) -> f64 {
    let secs = d.as_secs_f64();
    secs * 1000.0
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
pub(super) fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = q * (sorted.len() as f64 - 1.0);
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        return sorted[lo];
    }
    let frac = rank - lo as f64;
    sorted[lo] + (sorted[hi] - sorted[lo]) * frac
}
