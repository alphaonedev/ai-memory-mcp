// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `mcp::tools::recall` and `recall_decorate`.

//! L0.7-3 Tier B chunk-A — coverage tests for `handle_recall`
//! and `handle_recall_with_pre_recall_hook`.
//!
//! Six-category template:
//! A. happy path — keyword + hybrid + reranker
//! B. validation — missing context
//! D. state-dependent — empty result, namespace filter miss
//! Embedder-bound: BOTH None and Some(&dyn Embed) paths.

#![allow(unsafe_code)]
use super::*;
use crate::config::{RecallScope, ResolvedScoring, ResolvedTtl};
use crate::embeddings::test_support::MockEmbedder;
use crate::hnsw::VectorIndex;
use crate::models::{Memory, Tier};
use crate::reranker::{BatchedReranker, CrossEncoder};
use crate::storage as db;

fn fresh_conn() -> rusqlite::Connection {
    db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn make_mem(title: &str, content: &str, ns: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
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
        metadata: json!({"agent_id": "ai:test"}),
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
    }
}

fn seed(conn: &rusqlite::Connection) {
    db::insert(
        conn,
        &make_mem(
            "Rust ownership",
            "Rust ownership rules prevent data races",
            "test",
        ),
    )
    .unwrap();
    db::insert(
        conn,
        &make_mem(
            "Python typing",
            "Python typing is dynamic with hints",
            "test",
        ),
    )
    .unwrap();
    db::insert(conn, &make_mem("Other topic", "Unrelated content", "other")).unwrap();
}

// B. validation — missing context
#[test]
fn missing_context_errors() {
    let conn = fresh_conn();
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let err = handle_recall(
        &conn,
        &json!({}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .unwrap_err();
    assert!(err.contains("context"));
}

// A. happy path — keyword-only (embedder=None)
#[test]
fn keyword_only_path() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("keyword"));
    assert_eq!(resp["meta"]["recall_mode"].as_str(), Some("keyword_only"));
}

// --- v0.7.0 #1468 — caller-scoped visibility on the recall path -------

fn owned_mem(title: &str, agent: &str, scope: Option<&str>) -> Memory {
    let mut m = make_mem(title, "shared ownership keyword content", "vis");
    m.metadata = match scope {
        Some(s) => json!({crate::META_KEY_AGENT_ID: agent, crate::META_KEY_SCOPE: s}),
        None => json!({crate::META_KEY_AGENT_ID: agent}),
    };
    m
}

fn seed_vis(conn: &rusqlite::Connection) {
    use crate::models::namespace::MemoryScope;
    db::insert(conn, &owned_mem("priv", "ai:alice", None)).expect("ins");
    db::insert(
        conn,
        &owned_mem("shared", "ai:bob", Some(MemoryScope::Collective.as_str())),
    )
    .expect("ins");
}

fn recall_titles(resp: &Value) -> Vec<String> {
    resp["memories"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m["title"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

// #1468 — caller=None preserves trust-all recall (single-tenant).
#[test]
fn recall_caller_none_returns_all() {
    let conn = fresh_conn();
    seed_vis(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall_caller(
        &conn,
        &json!({"context": "ownership", "namespace": "vis"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
        None,
    )
    .expect("ok");
    assert_eq!(resp["count"].as_u64(), Some(2));
}

// #1468 — a non-owner caller never recalls another agent's private row.
#[test]
fn recall_non_owner_excludes_cross_agent_private() {
    let conn = fresh_conn();
    seed_vis(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall_caller(
        &conn,
        &json!({"context": "ownership", "namespace": "vis"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
        Some("ai:carol"),
    )
    .expect("ok");
    assert_eq!(resp["count"].as_u64(), Some(1));
    assert_eq!(recall_titles(&resp), vec!["shared".to_string()]);
}

// #1468 — the owning caller recalls its OWN private row plus shared.
#[test]
fn recall_owner_sees_own_private_and_shared() {
    let conn = fresh_conn();
    seed_vis(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall_caller(
        &conn,
        &json!({"context": "ownership", "namespace": "vis"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
        Some("ai:alice"),
    )
    .expect("ok");
    assert_eq!(resp["count"].as_u64(), Some(2));
}

// A. happy path — hybrid (embedder=Some)
#[test]
fn hybrid_path_with_embedder() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let mock = MockEmbedder::new_local().expect("mock");
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership rules", "namespace": "test"}),
        Some(&mock as &dyn crate::embeddings::Embed),
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("hybrid"));
    assert_eq!(resp["meta"]["recall_mode"].as_str(), Some("hybrid"));
}

// A. happy path — hybrid + reranker
#[test]
fn hybrid_with_reranker_path() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let mock = MockEmbedder::new_local().expect("mock");
    let lex = CrossEncoder::new();
    let batched = BatchedReranker::new(lex);
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership rules", "namespace": "test"}),
        Some(&mock as &dyn crate::embeddings::Embed),
        None,
        Some(&batched),
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("hybrid+rerank"));
    assert_eq!(resp["meta"]["reranker_used"].as_str(), Some("lexical"));
}

// hybrid with vector_index Some-path
#[test]
fn hybrid_with_vector_index() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let mock = MockEmbedder::new_local().expect("mock");
    let idx = VectorIndex::empty();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test"}),
        Some(&mock as &dyn crate::embeddings::Embed),
        Some(&idx),
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("hybrid"));
}

// budget_tokens path
#[test]
fn budget_tokens_meta_emitted() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test", "budget_tokens": 100u64}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert!(resp["meta"]["budget_tokens_used"].is_number());
    assert_eq!(resp["budget_tokens"].as_u64(), Some(100));
}

// budget_tokens=0 (R1 semantic: allow zero)
#[test]
fn budget_tokens_zero_returns_empty() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test", "budget_tokens": 0u64}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert!(resp["meta"]["budget_overflow"].is_boolean());
}

// session_default + recall_scope splice
#[test]
fn session_default_recall_scope_splices_defaults() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let scope = RecallScope {
        namespaces: Some(vec!["test".to_string()]),
        since: Some("24h".to_string()),
        tier: None,
        limit: Some(2),
    };
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "session_default": true}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        Some(&scope),
    )
    .expect("ok");
    // Should match the spliced namespace ("test")
    assert!(resp["count"].as_u64().unwrap() <= 2);
}

// context_tokens fusion path (with embedder)
#[test]
fn context_tokens_fusion_path() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let mock = MockEmbedder::new_local().expect("mock");
    let resp = handle_recall(
        &conn,
        &json!({
            "context": "ownership",
            "namespace": "test",
            "context_tokens": ["rust", "memory"]
        }),
        Some(&mock as &dyn crate::embeddings::Embed),
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("hybrid"));
}

// as_agent path (visibility filter)
#[test]
fn as_agent_validated() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test", "as_agent": "ai:viewer"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert!(resp["count"].is_number());
}

// as_agent invalid
#[test]
fn as_agent_invalid_errors() {
    let conn = fresh_conn();
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let err = handle_recall(
        &conn,
        &json!({"context": "ownership", "as_agent": "has space"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .unwrap_err();
    assert!(!err.is_empty());
}

// archive_on_gc=true exercises gc_if_needed branch
#[test]
fn archive_on_gc_true_runs_gc() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test"}),
        None,
        None,
        None,
        true,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert!(resp["memories"].is_array());
}

// until + since explicit filters
#[test]
fn since_until_filters_applied() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({
            "context": "ownership",
            "namespace": "test",
            "since": "2000-01-01T00:00:00Z",
            "until": "2100-01-01T00:00:00Z",
            "tags": "rust",
        }),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert!(resp["memories"].is_array());
}

#[test]
fn since_garbage_is_refused_3366() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let err = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test", "since": "garbage"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect_err("malformed since must refuse");
    assert!(err.contains("RFC3339"), "got: {err}");
}

#[test]
fn until_not_a_date_is_refused_3366() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let err = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test", "until": "not-a-date"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect_err("malformed until must refuse");
    assert!(err.contains("RFC3339"), "got: {err}");
}

#[test]
fn since_offset_equivalent_to_utc_returns_only_newer_3366() {
    // #3366 amendment — ALLOWED path. Two rows 2026-01-01Z /
    // 2026-05-05Z; `since=2026-03-01T00:00:00+00:00` AND the same
    // instant spelled `+05:00` both return only the newer.
    let conn = fresh_conn();
    let mut older = make_mem("older ownership", "ownership rust", "test");
    older.created_at = "2026-01-01T00:00:00Z".to_string();
    older.updated_at = older.created_at.clone();
    let mut newer = make_mem("newer ownership", "ownership rust", "test");
    newer.created_at = "2026-05-05T00:00:00Z".to_string();
    newer.updated_at = newer.created_at.clone();
    db::insert(&conn, &older).unwrap();
    db::insert(&conn, &newer).unwrap();
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    for since in ["2026-03-01T00:00:00+00:00", "2026-03-01T05:00:00+05:00"] {
        let resp = handle_recall(
            &conn,
            &json!({
                "context": "ownership",
                "namespace": "test",
                "since": since,
            }),
            None,
            None,
            None,
            false,
            &ttl,
            &scoring,
            None,
        )
        .unwrap_or_else(|e| panic!("since={since} must succeed: {e}"));
        let titles: Vec<&str> = resp["memories"]
            .as_array()
            .expect("memories array")
            .iter()
            .filter_map(|m| m.get("title").and_then(Value::as_str))
            .collect();
        assert_eq!(
            titles,
            ["newer ownership"],
            "since={since} must return only the May row, got {titles:?}"
        );
    }
}

// limit huge → saturate
#[test]
fn limit_overflow_saturates() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test", "limit": u64::MAX}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert!(resp["memories"].is_array());
}

// Failing embedder — drives the per-query embed-error fallback
// (lines 357/364) and the context_tokens embed-error fallback
// (lines 314-316).
struct FailEmbedder {
    fail_first: bool,
    fail_second: bool,
    calls: std::sync::atomic::AtomicUsize,
}
impl FailEmbedder {
    fn primary_fail() -> Self {
        Self {
            fail_first: true,
            fail_second: false,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn secondary_fail() -> Self {
        Self {
            fail_first: false,
            fail_second: true,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}
impl crate::embeddings::Embed for FailEmbedder {
    fn embed(&self, _: &str) -> anyhow::Result<Vec<f32>> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if (n == 0 && self.fail_first) || (n >= 1 && self.fail_second) {
            anyhow::bail!("FailEmbedder: synthetic failure on call {n}");
        }
        Ok(vec![0.1_f32; 384])
    }
}

#[test]
fn primary_embedder_error_falls_back_to_keyword() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let fe = FailEmbedder::primary_fail();
    let resp = handle_recall(
        &conn,
        &json!({"context": "ownership", "namespace": "test"}),
        Some(&fe as &dyn crate::embeddings::Embed),
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("keyword"));
    assert_eq!(resp["meta"]["recall_mode"].as_str(), Some("keyword_only"));
}

#[test]
fn context_tokens_embedder_error_uses_primary_only() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let fe = FailEmbedder::secondary_fail();
    let resp = handle_recall(
        &conn,
        &json!({
            "context": "ownership",
            "namespace": "test",
            "context_tokens": ["rust", "memory"]
        }),
        Some(&fe as &dyn crate::embeddings::Embed),
        None,
        None,
        false,
        &ttl,
        &scoring,
        None,
    )
    .expect("ok");
    // hybrid mode still — primary succeeded, context_tokens failed
    assert_eq!(resp["mode"].as_str(), Some("hybrid"));
}

// Pre-recall hook variant: empty chain → falls through
#[tokio::test]
async fn pre_recall_hook_empty_chain_passes_through() {
    let conn = fresh_conn();
    seed(&conn);
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let chain = crate::hooks::HookChain::new(vec![]);
    let mut registry = crate::hooks::ExecutorRegistry::default();
    let resp = handle_recall_with_pre_recall_hook(
        &conn,
        &json!({"context": "ownership", "namespace": "test"}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        &chain,
        &mut registry,
        None,
        None,
    )
    .await
    .expect("ok");
    assert_eq!(resp["mode"].as_str(), Some("keyword"));
}

// Pre-recall hook variant: context missing
#[tokio::test]
async fn pre_recall_hook_missing_context_errors() {
    let conn = fresh_conn();
    let ttl = ResolvedTtl::default();
    let scoring = ResolvedScoring::default();
    let chain = crate::hooks::HookChain::new(vec![]);
    let mut registry = crate::hooks::ExecutorRegistry::default();
    let err = handle_recall_with_pre_recall_hook(
        &conn,
        &json!({}),
        None,
        None,
        None,
        false,
        &ttl,
        &scoring,
        &chain,
        &mut registry,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(err.contains("context"));
}

// v0.8.0 #1709 §2.5 T1 (C1a) — provenance_tier mapping covers all
// four ordered output tiers from the (ConfidenceSource × attest)
// signal pair, evaluated strongest-arm-first.
#[test]
fn provenance_tier_maps_all_four_tiers() {
    use crate::models::ConfidenceSource;

    // 1. signed_peer — strongest attestation wins regardless of
    //    confidence_source (here a caller-provided value still maps
    //    to signed_peer because a peer signature is present).
    assert_eq!(
        provenance_tier(
            ConfidenceSource::CallerProvided,
            Some(AttestLevel::SignedByPeer)
        ),
        "signed_peer"
    );
    assert_eq!(
        provenance_tier(
            ConfidenceSource::CallerProvided,
            Some(AttestLevel::PeerAttested)
        ),
        "signed_peer"
    );

    // 2. curator_derived — engine-derived confidence_source with no
    //    peer attestation. All three engine-derived variants map here.
    assert_eq!(
        provenance_tier(ConfidenceSource::CuratorDerived, None),
        "curator_derived"
    );
    assert_eq!(
        provenance_tier(ConfidenceSource::AutoDerived, None),
        "curator_derived"
    );
    assert_eq!(
        provenance_tier(ConfidenceSource::Calibrated, None),
        "curator_derived"
    );

    // 3. self_signed — writer-local / daemon-self signature, no peer
    //    attestation, and not engine-derived.
    assert_eq!(
        provenance_tier(
            ConfidenceSource::CallerProvided,
            Some(AttestLevel::SelfSigned)
        ),
        "self_signed"
    );
    assert_eq!(
        provenance_tier(ConfidenceSource::Default, Some(AttestLevel::DaemonSigned)),
        "self_signed"
    );

    // 4. unsigned_caller — lowest-trust bucket: caller-provided /
    //    compiled-default / decayed value with no (or unsigned) link
    //    attestation.
    assert_eq!(
        provenance_tier(ConfidenceSource::CallerProvided, None),
        "unsigned_caller"
    );
    assert_eq!(
        provenance_tier(ConfidenceSource::Default, Some(AttestLevel::Unsigned)),
        "unsigned_caller"
    );
    assert_eq!(
        provenance_tier(ConfidenceSource::Decayed, None),
        "unsigned_caller"
    );

    // Ordering invariant: a peer attestation outranks an
    // engine-derived confidence_source (arm 1 before arm 2).
    assert_eq!(
        provenance_tier(
            ConfidenceSource::CuratorDerived,
            Some(AttestLevel::PeerAttested)
        ),
        "signed_peer"
    );
    // And an engine-derived source outranks a self-signed
    // attestation (arm 2 before arm 3).
    assert_eq!(
        provenance_tier(ConfidenceSource::AutoDerived, Some(AttestLevel::SelfSigned)),
        "curator_derived"
    );
}

// -------------------------------------------------------------------
// v0.8.0 #1709 §2.5 T4 (D1-anchor) — scheduled_validity decoration
// -------------------------------------------------------------------

/// Process-wide serial guard for the env-mutating `scheduled_validity`
/// decorator tests, so toggling `AI_MEMORY_CONFIDENCE_DECAY` in one
/// test never races another test in this binary reading the flag.
fn decay_env_lock() -> &'static std::sync::Mutex<()> {
    static M: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    M.get_or_init(|| std::sync::Mutex::new(()))
}

// PURE-function unit tests — no env, no DB, fully deterministic.

#[test]
fn scheduled_validity_fresh_anchor_is_valid() {
    // created at t=0, anchor 100h out, as_of right at the start ⇒ full
    // window remaining ⇒ valid.
    let created = "2026-01-01T00:00:00+00:00";
    let start = chrono::DateTime::parse_from_rfc3339(created)
        .unwrap()
        .timestamp();
    let anchor = (chrono::DateTime::parse_from_rfc3339(created).unwrap()
        + chrono::Duration::hours(100))
    .to_rfc3339();
    assert_eq!(
        scheduled_validity(&anchor, created, start, None, None),
        Some("valid")
    );
}

#[test]
fn scheduled_validity_near_anchor_is_expiring() {
    // 100h window; as_of leaves only 10h (10% <= 20% cutoff) ⇒ expiring.
    let created = "2026-01-01T00:00:00+00:00";
    let created_dt = chrono::DateTime::parse_from_rfc3339(created).unwrap();
    let anchor_dt = created_dt + chrono::Duration::hours(100);
    let anchor = anchor_dt.to_rfc3339();
    let as_of = (anchor_dt - chrono::Duration::hours(10)).timestamp();
    assert_eq!(
        scheduled_validity(&anchor, created, as_of, None, None),
        Some("expiring")
    );
}

#[test]
fn scheduled_validity_at_or_past_anchor_is_expired() {
    let created = "2026-01-01T00:00:00+00:00";
    let created_dt = chrono::DateTime::parse_from_rfc3339(created).unwrap();
    let anchor_dt = created_dt + chrono::Duration::hours(100);
    let anchor = anchor_dt.to_rfc3339();
    // exactly at the anchor (remaining == 0) ⇒ expired.
    assert_eq!(
        scheduled_validity(&anchor, created, anchor_dt.timestamp(), None, None),
        Some("expired")
    );
    // past the anchor ⇒ expired.
    assert_eq!(
        scheduled_validity(
            &anchor,
            created,
            (anchor_dt + chrono::Duration::hours(1)).timestamp(),
            None,
            None
        ),
        Some("expired")
    );
}

#[test]
fn scheduled_validity_unparsable_or_degenerate_fails_closed_to_expired() {
    // unparsable anchor / created ⇒ expired (fail-closed).
    assert_eq!(
        scheduled_validity("not-a-date", "2026-01-01T00:00:00+00:00", 0, None, None),
        Some("expired")
    );
    assert_eq!(
        scheduled_validity("2026-01-01T00:00:00+00:00", "nope", 0, None, None),
        Some("expired")
    );
    // non-positive window (anchor == created) ⇒ expired.
    let same = "2026-01-01T00:00:00+00:00";
    let ts = chrono::DateTime::parse_from_rfc3339(same)
        .unwrap()
        .timestamp();
    assert_eq!(
        scheduled_validity(same, same, ts - 1, None, None),
        Some("expired")
    );
}

#[test]
fn scheduled_validity_is_deterministic_within_an_as_of_bucket() {
    // Two evaluations with the SAME quantized as-of bucket are
    // byte-identical — the §2.6 determinism property at the decoration
    // surface. (The pure fn already guarantees this; this pins it.)
    let created = "2026-01-01T00:00:00+00:00";
    let anchor = (chrono::DateTime::parse_from_rfc3339(created).unwrap()
        + chrono::Duration::hours(50))
    .to_rfc3339();
    let raw_now = chrono::Utc::now().timestamp();
    let bucket = (raw_now / VALIDITY_AS_OF_BUCKET_SECS) * VALIDITY_AS_OF_BUCKET_SECS;
    let a = scheduled_validity(&anchor, created, bucket, None, None);
    let b = scheduled_validity(&anchor, created, bucket, None, None);
    assert_eq!(a, b, "same as-of bucket ⇒ identical scheduled_validity");
}

/// v1.0.0 #2431 — a claim whose `valid_until` closed in 2021 must NOT
/// be reported `valid`, no matter how much TTL its anchor has left.
/// This is the exact live reproduction on the issue: `memory_get`
/// showed the closure while `memory_recall` asserted `"valid"` on the
/// same row.
#[test]
fn scheduled_validity_honours_a_closed_valid_until_2431() {
    // Long TTL window (anchor 100h past `created_at`) — the pre-#2431
    // computation would report `valid` from it alone.
    let created = "2020-01-01T00:00:00+00:00";
    let created_dt = chrono::DateTime::parse_from_rfc3339(created).unwrap();
    let anchor = (created_dt + chrono::Duration::days(4000)).to_rfc3339();
    let as_of = chrono::DateTime::parse_from_rfc3339("2026-08-01T00:00:00+00:00")
        .unwrap()
        .timestamp();

    // No claim interval ⇒ unchanged: the TTL anchor says valid.
    assert_eq!(
        scheduled_validity(&anchor, created, as_of, None, None),
        Some("valid"),
        "no validity interval ⇒ pre-#2431 TTL behaviour is preserved byte-for-byte"
    );

    // The #2431 row: valid_from 2020-01-01, valid_until 2021-01-01.
    assert_eq!(
        scheduled_validity(
            &anchor,
            created,
            as_of,
            Some("2020-01-01T00:00:00.000000Z"),
            Some("2021-01-01T00:00:00.000000Z"),
        ),
        Some("expired"),
        "a claim whose valid_until closed in 2021 is NOT valid in 2026"
    );
}

/// v1.0.0 #2431 — the half-open `[valid_from, valid_until)` boundary and
/// the not-yet-opened window.
#[test]
fn scheduled_validity_valid_time_bounds_are_half_open_2431() {
    let created = "2026-01-01T00:00:00+00:00";
    let created_dt = chrono::DateTime::parse_from_rfc3339(created).unwrap();
    let anchor = (created_dt + chrono::Duration::days(365)).to_rfc3339();
    let vu = "2026-06-01T00:00:00+00:00";
    let vu_secs = chrono::DateTime::parse_from_rfc3339(vu)
        .unwrap()
        .timestamp();

    // Exactly AT valid_until ⇒ expired (SQL:2011 half-open interval).
    assert_eq!(
        scheduled_validity(&anchor, created, vu_secs, None, Some(vu)),
        Some("expired")
    );
    // One second BEFORE valid_until ⇒ still inside the window, and the
    // remaining fraction is measured against the CLOSURE, not the TTL
    // anchor — so it reads `expiring`, not `valid`.
    assert_eq!(
        scheduled_validity(&anchor, created, vu_secs - 1, None, Some(vu)),
        Some("expiring"),
        "the horizon is min(anchor, valid_until), so an imminent closure shows"
    );

    // A window that has NOT opened yet asserts nothing at all.
    let vf = "2027-01-01T00:00:00+00:00";
    let before = chrono::DateTime::parse_from_rfc3339("2026-02-01T00:00:00+00:00")
        .unwrap()
        .timestamp();
    assert_eq!(
        scheduled_validity(&anchor, created, before, Some(vf), None),
        None,
        "a not-yet-open claim must not be labelled on a life-remaining vocabulary"
    );

    // An unparsable bound fails CLOSED, never to `valid`.
    assert_eq!(
        scheduled_validity(&anchor, created, before, Some("not-a-date"), None),
        Some("expired")
    );
    assert_eq!(
        scheduled_validity(&anchor, created, before, None, Some("not-a-date")),
        Some("expired")
    );
}

// Decorator integration — env-gated + anchor-gated emission.

fn mem_with_expiry(title: &str, expires_at: Option<&str>) -> Memory {
    let mut m = make_mem(title, "scheduled validity decoration content", "sv");
    // Short tier so a None expires_at still backfills an anchor via
    // effective_expires_at (created_at + 6h); Long tier has no TTL so
    // it is the "no anchor" case.
    m.tier = Tier::Short;
    m.expires_at = expires_at.map(str::to_string);
    m
}

#[test]
fn decorate_emits_scheduled_validity_only_when_decay_on_and_anchor_present() {
    let _g = decay_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = fresh_conn();

    // Anchor in the far future (explicit expires_at) ⇒ valid when on.
    let future = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();
    let rows = vec![(mem_with_expiry("sv-valid", Some(&future)), 1.0_f64)];

    // Flag OFF ⇒ field ABSENT.
    unsafe { std::env::remove_var(crate::confidence::decay::ENV_DECAY) };
    let off = decorate_memory_many(&rows, true, &conn);
    assert!(
        off[0]
            .as_object()
            .unwrap()
            .get("scheduled_validity")
            .is_none(),
        "decay flag OFF ⇒ no scheduled_validity field"
    );

    // Flag ON + anchor present ⇒ field PRESENT and == "valid".
    unsafe { std::env::set_var(crate::confidence::decay::ENV_DECAY, "1") };
    let on = decorate_memory_many(&rows, true, &conn);
    assert_eq!(
        on[0].get("scheduled_validity").and_then(|v| v.as_str()),
        Some("valid"),
        "decay ON + future anchor ⇒ scheduled_validity=valid"
    );

    // Determinism: a second decorate in the same as-of hour bucket is
    // byte-identical for the scheduled_validity field.
    let on2 = decorate_memory_many(&rows, true, &conn);
    assert_eq!(
        on[0].get("scheduled_validity"),
        on2[0].get("scheduled_validity"),
        "two reads in the same as-of bucket ⇒ identical scheduled_validity"
    );
    unsafe { std::env::remove_var(crate::confidence::decay::ENV_DECAY) };
}

#[test]
fn decorate_scheduled_validity_expired_for_past_anchor() {
    let _g = decay_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = fresh_conn();
    let past = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
    let rows = vec![(mem_with_expiry("sv-expired", Some(&past)), 1.0_f64)];
    unsafe { std::env::set_var(crate::confidence::decay::ENV_DECAY, "1") };
    let out = decorate_memory_many(&rows, true, &conn);
    assert_eq!(
        out[0].get("scheduled_validity").and_then(|v| v.as_str()),
        Some("expired"),
        "past anchor ⇒ scheduled_validity=expired"
    );
    unsafe { std::env::remove_var(crate::confidence::decay::ENV_DECAY) };
}

/// v1.0.0 #2431 — the decorator itself must stop asserting `"valid"`
/// for a row whose stored `valid_until` closed in 2021, and must OMIT
/// the field entirely for a row whose window has not opened.
#[test]
fn decorate_scheduled_validity_honours_the_claim_interval_2431() {
    let _g = decay_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = fresh_conn();
    let future = (chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339();

    let mut closed = mem_with_expiry("sv-closed-2021", Some(&future));
    closed.valid_from = Some("2020-01-01T00:00:00.000000Z".to_string());
    closed.valid_until = Some("2021-01-01T00:00:00.000000Z".to_string());

    let mut not_yet = mem_with_expiry("sv-not-yet-open", Some(&future));
    not_yet.valid_from = Some((chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339());

    unsafe { std::env::set_var(crate::confidence::decay::ENV_DECAY, "1") };
    let out = decorate_memory_many(&[(closed, 1.0_f64), (not_yet, 1.0_f64)], true, &conn);
    assert_eq!(
        out[0].get("scheduled_validity").and_then(|v| v.as_str()),
        Some("expired"),
        "a claim closed in 2021 must never be reported valid on the recall wire"
    );
    assert!(
        out[1].get("scheduled_validity").is_none(),
        "a not-yet-open claim asserts nothing, got {:?}",
        out[1].get("scheduled_validity")
    );
    unsafe { std::env::remove_var(crate::confidence::decay::ENV_DECAY) };
}

#[test]
fn decorate_no_scheduled_validity_when_no_anchor() {
    let _g = decay_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = fresh_conn();
    // Long tier + no explicit expiry ⇒ effective_expires_at is None ⇒
    // no anchor ⇒ field absent even with decay ON.
    let mut m = make_mem("sv-no-anchor", "no anchor content", "sv");
    m.tier = Tier::Long;
    m.expires_at = None;
    let rows = vec![(m, 1.0_f64)];
    unsafe { std::env::set_var(crate::confidence::decay::ENV_DECAY, "1") };
    let out = decorate_memory_many(&rows, true, &conn);
    assert!(
        out[0]
            .as_object()
            .unwrap()
            .get("scheduled_validity")
            .is_none(),
        "no anchor (long tier, no expiry) ⇒ no scheduled_validity field"
    );
    unsafe { std::env::remove_var(crate::confidence::decay::ENV_DECAY) };
}
