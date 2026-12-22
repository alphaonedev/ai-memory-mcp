// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1691 — the cross-encoder rerank wrapper that unifies HTTP recall
//! with the MCP recall pipeline. These pin the gating + mode-flip
//! logic; the rerank reordering itself is covered by the
//! `BatchedReranker::rerank` tests in `src/reranker.rs`.
//!
//! #4089 — the wrapper runs the rerank on the blocking pool, so these
//! are `tokio::test`s awaiting it.

use super::common::maybe_apply_rerank_on_blocking_pool;
use crate::models::{Memory, RECALL_MODE_HYBRID_RERANK};
use crate::reranker::{BatchedReranker, CrossEncoder};

fn empty() -> Vec<(Memory, f64)> {
    Vec::new()
}

#[tokio::test]
async fn no_reranker_is_noop_even_on_hybrid() {
    // Non-autonomous tiers / test scaffolds install no reranker; the
    // mode must NOT flip and the candidate set is returned untouched.
    let (pairs, mode) =
        maybe_apply_rerank_on_blocking_pool(None, "hybrid", "ctx".to_string(), empty()).await;
    assert!(pairs.is_empty());
    assert_eq!(mode, "hybrid", "mode must not flip without a reranker");
}

#[tokio::test]
async fn reranker_skipped_on_keyword_mode() {
    // Keyword-only recall (no semantic component) is never reranked,
    // even when a reranker is installed.
    let r = std::sync::Arc::new(BatchedReranker::new(CrossEncoder::new()));
    let (_, mode) =
        maybe_apply_rerank_on_blocking_pool(Some(r), "keyword", "ctx".to_string(), empty()).await;
    assert_eq!(mode, "keyword", "keyword-only recall must not be reranked");
}

#[test]
fn g06_bound_ledger_reader_requires_key_or_cert_binding() {
    use super::common::bound_ledger_reader_with_keys;
    use crate::handlers::identity_binding::{
        EnrolledAgentKeys, IdentityHeaders, api_key_sha256_hex,
    };
    use axum::http::{HeaderMap, HeaderValue};

    // 1. Keyless / self-asserted X-Agent-Id -> anonymous.
    let empty = EnrolledAgentKeys::empty();
    let headers = IdentityHeaders::from(HeaderMap::new());
    assert_eq!(
        bound_ledger_reader_with_keys(&empty, &headers, "ai:spoof"),
        "anonymous"
    );

    // 2. Enrolled per-agent API key matching caller -> bound principal.
    let token = "tok-alice-g06-test";
    let mut map = std::collections::HashMap::new();
    map.insert(api_key_sha256_hex(token), "ai:alice".to_string());
    let enrolled = EnrolledAgentKeys::from_map(map);

    let mut hm = HeaderMap::new();
    hm.insert(crate::HEADER_API_KEY, HeaderValue::from_static(token));
    let bound_headers = IdentityHeaders::from(hm);
    assert_eq!(
        bound_ledger_reader_with_keys(&enrolled, &bound_headers, "ai:alice"),
        "ai:alice"
    );

    // 3. Enrolled key with mismatched caller -> anonymous.
    assert_eq!(
        bound_ledger_reader_with_keys(&enrolled, &bound_headers, "ai:bob"),
        "anonymous"
    );
}

#[tokio::test]
async fn reranker_flips_mode_on_hybrid() {
    // Hybrid path + installed reranker → the envelope advertises the
    // rerank stage via the canonical mode label, matching MCP.
    let r = std::sync::Arc::new(BatchedReranker::new(CrossEncoder::new()));
    let (_, mode) =
        maybe_apply_rerank_on_blocking_pool(Some(r), "hybrid", "ctx".to_string(), empty()).await;
    assert_eq!(mode, RECALL_MODE_HYBRID_RERANK);
}
