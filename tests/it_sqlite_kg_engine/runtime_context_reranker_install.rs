// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::runtime_context` (#10749 Phase 3c security test-ref
//! reduction): exercises `RuntimeContext::install_reranker` / `reranker`
//! against `ai_memory::reranker::{BatchedReranker, CrossEncoder}`.

use std::sync::Arc;

use ai_memory::reranker::{BatchedReranker, CrossEncoder};
use ai_memory::runtime_context::RuntimeContext;

#[test]
fn install_and_read_reranker_on_fresh_context() {
    // #1691 — the reranker slot is empty on a fresh context (every
    // non-autonomous tier + all test scaffolds), installs once, and
    // is first-writer-wins. Exercised on a FRESH instance so it never
    // pollutes the process-global singleton other tests share.
    let ctx = RuntimeContext::default();
    assert!(
        ai_memory::reranker::runtime_reranker(&ctx).is_none(),
        "fresh context has no reranker"
    );
    ai_memory::reranker::install_runtime_reranker(
        &ctx,
        Arc::new(BatchedReranker::new(CrossEncoder::new())),
    );
    assert!(
        ai_memory::reranker::runtime_reranker(&ctx).is_some(),
        "reranker present after install"
    );
    // First-writer-wins (OnceLock): a second install is ignored and
    // does not panic.
    ai_memory::reranker::install_runtime_reranker(
        &ctx,
        Arc::new(BatchedReranker::new(CrossEncoder::new())),
    );
    assert!(ai_memory::reranker::runtime_reranker(&ctx).is_some());
}
