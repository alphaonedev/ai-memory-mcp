// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn for_model_nomic_without_ollama_client_errors() {
    // NomicEmbedV15 requires an Ollama client; missing one errors.
    let res = Embedder::for_model(EmbeddingModel::NomicEmbedV15, None);
    match res {
        Err(e) => {
            let err = e.to_string();
            assert!(
                err.contains("Ollama") || err.contains("nomic"),
                "expected ollama error msg, got: {err}"
            );
        }
        Ok(_) => panic!("expected NomicEmbedV15 without client to error"),
    }
}

#[test]
fn cosine_similarity_both_zero_returns_zero() {
    let a = vec![0.0_f32; 3];
    let b = vec![0.0_f32; 3];
    let sim = Embedder::cosine_similarity(&a, &b);
    // denom is ~0 → returns 0.0 by guard.
    assert_eq!(sim, 0.0);
}

#[test]
fn cosine_similarity_negative_values() {
    let a = vec![1.0_f32, 2.0, 3.0];
    let b = vec![-1.0_f32, -2.0, -3.0];
    let sim = Embedder::cosine_similarity(&a, &b);
    assert!((sim + 1.0).abs() < 1e-6);
}

#[test]
fn cosine_similarity_empty_vectors() {
    let a: Vec<f32> = vec![];
    let b: Vec<f32> = vec![];
    let sim = Embedder::cosine_similarity(&a, &b);
    // Equal length (both 0) → no early return; norms are 0; denom guard → 0.
    assert_eq!(sim, 0.0);
}

#[test]
fn fuse_zero_weight_returns_pure_secondary() {
    let p = vec![1.0_f32, 0.0];
    let s = vec![0.0_f32, 1.0];
    let f = Embedder::fuse(&p, &s, 0.0);
    assert!((f[0] - 0.0).abs() < 1e-6);
    assert!((f[1] - 1.0).abs() < 1e-6);
}

#[test]
fn fuse_empty_vectors_returns_empty() {
    let p: Vec<f32> = vec![];
    let s: Vec<f32> = vec![];
    let f = Embedder::fuse(&p, &s, 0.5);
    assert!(f.is_empty());
}

#[test]
fn embedding_dim_constant_pinned() {
    assert_eq!(EMBEDDING_DIM, MINILM_DIM);
    assert_eq!(MINILM_DIM, 384);
    assert_eq!(NOMIC_DIM, 768);
}

#[test]
fn fuse_dimension_mismatch_secondary_longer() {
    // Inverse of the existing test — ensures the early return triggers
    // regardless of which side is shorter.
    let p = vec![1.0_f32, 2.0];
    let s = vec![3.0_f32, 4.0, 5.0]; // longer
    let f = Embedder::fuse(&p, &s, 0.5);
    assert_eq!(f, p);
}

#[test]
fn cosine_similarity_dimension_mismatch_inverse() {
    // Verify guard fires for either ordering.
    let a = vec![1.0_f32, 0.0];
    let b = vec![1.0_f32, 0.0, 0.0];
    let sim = Embedder::cosine_similarity(&a, &b);
    assert_eq!(sim, 0.0);
}

#[test]
fn pr9i_for_model_minilm_dispatches_to_new_local() {
    // Exercises the MiniLmL6V2 dispatch arm. Offline with an empty staged
    // cache (#9509/#9515): the dispatch reaches `new_local`'s no-network
    // branch and surfaces its cache-miss error. One asserted outcome, and
    // no fetch from the network.
    let msg = test_support::offline_empty_cache_error(|| {
        Embedder::for_model(EmbeddingModel::MiniLmL6V2, None)
    });
    assert!(
        msg.starts_with(test_support::OFFLINE_CACHE_MISS_PREFIX),
        "MiniLmL6V2 dispatch must reach new_local's offline branch: {msg}"
    );
}

#[test]
fn pr9i_embedder_new_alias_is_new_local() {
    // `Embedder::new()` is a thin shim over `new_local()`. Offline with an
    // empty staged cache (#9509/#9515) it surfaces `new_local`'s cache-miss
    // error: one asserted outcome, no fetch from the network.
    let msg = test_support::offline_empty_cache_error(Embedder::new);
    assert!(
        msg.starts_with(test_support::OFFLINE_CACHE_MISS_PREFIX),
        "Embedder::new must reach new_local's offline branch: {msg}"
    );
}
