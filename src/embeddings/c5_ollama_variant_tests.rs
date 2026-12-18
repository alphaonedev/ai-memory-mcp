// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]
#![allow(clippy::too_many_lines)]

use super::*;
use crate::llm::OllamaClient;
use serde_json::json;
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Stand up an in-process `OllamaClient` against a wiremock instance
/// pre-configured with the minimum routes required to construct +
/// embed. Returns the `Arc<OllamaClient>` plus the server (keep the
/// server alive in the caller's scope).
async fn ollama_with_embed_response(embedding_dim: usize) -> (Arc<OllamaClient>, MockServer) {
    let server = MockServer::start().await;
    // /api/tags — required so `OllamaClient::new_with_url` doesn't
    // fail the construct-time health check.
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    // /api/pull — for ensure_embed_model; we let it succeed.
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;
    // /api/embed — the dispatch target for `client.embed_text(...)`.
    let vec_of_floats: Vec<f32> = (0..embedding_dim).map(|i| (i as f32) * 0.001).collect();
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embeddings": [vec_of_floats],
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let client = tokio::task::spawn_blocking(move || {
        OllamaClient::new_with_url(&uri, "test-model").expect("ollama client builds")
    })
    .await
    .expect("spawn blocking completes");
    (Arc::new(client), server)
}

#[tokio::test(flavor = "multi_thread")]
async fn embedder_new_ollama_constructs_with_expected_model_name() {
    // Lines 221-226: `new_ollama` constructor path.
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    assert!(matches!(embedder, Embedder::Ollama { .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn embedder_for_model_nomic_with_client_succeeds() {
    // Lines 238-247 (Ok arm) + lines 243-246 of `for_model`:
    // `ensure_embed_model` is invoked and the Ollama variant
    // returned.
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = tokio::task::spawn_blocking(move || {
        Embedder::for_model(EmbeddingModel::NomicEmbedV15, Some(client))
            .expect("for_model NomicEmbedV15 with ollama client")
    })
    .await
    .unwrap();
    assert!(matches!(embedder, Embedder::Ollama { .. }));
    assert_eq!(embedder.dim(), NOMIC_DIM); // covers line 256
    let desc = embedder.model_description();
    assert!(desc.contains("nomic")); // covers line 264
    assert!(desc.contains("768"));
}

#[tokio::test(flavor = "multi_thread")]
async fn embedder_ollama_embed_returns_vector_from_wiremock() {
    // Line 281: dispatch arm of `Embedder::embed` for the Ollama
    // variant. We hop into `spawn_blocking` because OllamaClient's
    // HTTP calls are reqwest::blocking under the hood.
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    let v = tokio::task::spawn_blocking(move || embedder.embed("hello"))
        .await
        .unwrap()
        .expect("embed_text via wiremock");
    assert_eq!(v.len(), NOMIC_DIM);
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_with_status_skipped_on_empty_content() {
    // Lines 299-302: empty content → Skipped("empty content").
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    let (vec_opt, status) = embedder.embed_with_status("");
    assert!(vec_opt.is_none());
    assert!(matches!(status, EmbedStatus::Skipped(_)));
    assert_eq!(status.as_str(), "skipped");
    assert!(status.reason().contains("empty"));
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_with_status_skipped_on_oversized_content() {
    // Lines 303-310: content > EMBED_MAX_BYTES → Skipped(reason).
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    let big = "a".repeat(EMBED_MAX_BYTES + 1);
    let (vec_opt, status) = embedder.embed_with_status(&big);
    assert!(vec_opt.is_none());
    match status {
        EmbedStatus::Skipped(r) => {
            assert!(r.contains("exceeds embed cap"), "got: {r}");
        }
        other => panic!("expected Skipped, got: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_with_status_indexed_on_happy_path() {
    // Lines 311-316: Ok(v) where v is non-empty → Indexed.
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    let (vec_opt, status) =
        tokio::task::spawn_blocking(move || embedder.embed_with_status("hello world"))
            .await
            .unwrap();
    assert!(vec_opt.is_some());
    assert_eq!(status, EmbedStatus::Indexed);
    assert!(!status.is_degraded());
    assert_eq!(vec_opt.unwrap().len(), NOMIC_DIM);
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_with_status_failed_when_embedder_errors() {
    // Lines 317-321: Err arm — wiremock returns a 500 so the
    // OllamaClient's embed_text returns Err.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(500).set_body_string("server error"))
        .mount(&server)
        .await;
    let uri = server.uri();
    let embedder = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        Embedder::new_ollama(Arc::new(client))
    })
    .await
    .unwrap();

    let (vec_opt, status) =
        tokio::task::spawn_blocking(move || embedder.embed_with_status("hello"))
            .await
            .unwrap();
    assert!(vec_opt.is_none());
    match status {
        EmbedStatus::Failed(reason) => {
            assert!(!reason.is_empty());
        }
        other => panic!("expected Failed(_), got {other:?}"),
    }
}

#[test]
fn perf_5_embed_batch_empty_input_returns_empty_vec() {
    // PERF-5 — the batched local arm must short-circuit on
    // empty input rather than attempting `encode_batch(&[])`
    // which could error on some tokenizers crate versions.
    // Walk through MockEmbedder (the Embed trait implementor
    // that doesn't need a live Candle model). Its inherent
    // `embed_batch` is the same contract as the production
    // Embedder's PERF-5 fast-path.
    use super::test_support::MockEmbedder;
    let mock = MockEmbedder::new_local().expect("mock local");
    let result = mock.embed_batch(&[]).expect("empty batch ok");
    assert!(
        result.is_empty(),
        "PERF-5: empty input must yield empty output (got {} rows)",
        result.len(),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_batch_via_inherent_impl_returns_one_vec_per_input() {
    // Lines 370-372: `Embedder::embed_batch` inherent method.
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    let vecs = tokio::task::spawn_blocking(move || embedder.embed_batch(&["one", "two", "three"]))
        .await
        .unwrap()
        .expect("batch embed succeeds");
    assert_eq!(vecs.len(), 3);
    for v in &vecs {
        assert_eq!(v.len(), NOMIC_DIM);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_trait_for_embedder_delegates_to_inherent_impl() {
    // Lines 452-458: `impl Embed for Embedder { embed / embed_batch }`.
    let (client, _server) = ollama_with_embed_response(NOMIC_DIM).await;
    let embedder = Embedder::new_ollama(client);
    let embedder_box: Box<dyn Embed> = Box::new(embedder);
    let single = tokio::task::spawn_blocking({
        let e = embedder_box;
        move || {
            let single = e.embed("alpha").expect("single embed");
            let batch = e.embed_batch(&["beta", "gamma"]).expect("batch embed");
            (single, batch)
        }
    })
    .await
    .unwrap();
    let (single, batch) = single;
    assert_eq!(single.len(), NOMIC_DIM);
    assert_eq!(batch.len(), 2);
    for v in &batch {
        assert_eq!(v.len(), NOMIC_DIM);
    }
}

#[test]
fn embed_trait_default_batch_default_impl_runs_for_external_impls() {
    // Lines 144-146: trait default `Embed::embed_batch`. To trigger
    // the default body we need an `Embed` implementor that does NOT
    // override `embed_batch`. We define one inline.
    struct ConstEmbedder;
    impl Embed for ConstEmbedder {
        fn embed(&self, _text: &str) -> Result<Vec<f32>> {
            Ok(vec![1.0_f32, 2.0_f32, 3.0_f32])
        }
        // intentionally NOT overriding embed_batch → default impl runs
    }
    let e = ConstEmbedder;
    let batch = e.embed_batch(&["a", "b"]).expect("default batch path");
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0], vec![1.0_f32, 2.0_f32, 3.0_f32]);
    assert_eq!(batch[1], vec![1.0_f32, 2.0_f32, 3.0_f32]);
}

/// v1.0.0 #3140 — the watchdog budget this test proves is enforced, in
/// milliseconds, so every derived bound below is a plain multiple of it
/// rather than a bare wall-clock number.
const STALL_TEST_BUDGET_MS: u64 = 50;

/// v1.0.0 #3140 — the watchdog budget this test proves is enforced.
const STALL_TEST_BUDGET: std::time::Duration =
    std::time::Duration::from_millis(STALL_TEST_BUDGET_MS);

/// v1.0.0 #3140 — how long the ABANDONED closure sleeps: 100x the budget.
///
/// Was a flat 30 s. The closure is deliberately abandoned, so the test
/// process carried a detached 30-second sleeper for the rest of the run.
/// It only has to outlast [`STALL_TEST_RETURN_CEILING`] to keep the test
/// discriminating — a watchdog that wrongly JOINED the closure would take
/// at least this long, which is unconditionally over the ceiling — so 5 s
/// preserves the property at a sixth of the residue.
const STALL_TEST_SLEEP: std::time::Duration =
    std::time::Duration::from_millis(STALL_TEST_BUDGET_MS * 100);

/// v1.0.0 #3140 — ceiling on how long the watchdog itself may take to
/// return after the budget elapses: 40x the budget.
///
/// Must stay strictly below [`STALL_TEST_SLEEP`] (that separation is what
/// makes a joining watchdog fail) while leaving a correct watchdog ample
/// scheduling slack on a loaded runner.
const STALL_TEST_RETURN_CEILING: std::time::Duration =
    std::time::Duration::from_millis(STALL_TEST_BUDGET_MS * 40);

// #1487 — the download watchdog must surface an error instead of
// blocking forever when the underlying download closure stalls.
#[test]
fn download_within_times_out_on_stalled_closure() {
    let start = std::time::Instant::now();
    let res = Embedder::download_within(STALL_TEST_BUDGET, || {
        // Simulate a wedged hf-hub `.get()` that never returns within
        // the budget. The watchdog must abandon it, not join it.
        std::thread::sleep(STALL_TEST_SLEEP);
        Ok((
            std::path::PathBuf::new(),
            std::path::PathBuf::new(),
            std::path::PathBuf::new(),
        ))
    });
    let elapsed = start.elapsed();
    assert!(res.is_err(), "stalled download must error, not hang");
    assert!(
        res.unwrap_err().to_string().contains("budget"),
        "error should explain the timeout budget"
    );
    assert!(
        elapsed < STALL_TEST_RETURN_CEILING,
        "watchdog must return promptly after the {STALL_TEST_BUDGET:?} budget, \
         not wait for the closure: {elapsed:?}"
    );
}

// #1487 — a closure that completes within budget passes its result
// through unchanged (the happy path the watchdog must not disturb).
#[test]
fn download_within_passes_through_fast_result() {
    let res = Embedder::download_within(std::time::Duration::from_secs(5), || {
        Ok((
            std::path::PathBuf::from("config.json"),
            std::path::PathBuf::from("tokenizer.json"),
            std::path::PathBuf::from("model.safetensors"),
        ))
    })
    .expect("fast closure must pass through");
    assert_eq!(res.0, std::path::PathBuf::from("config.json"));
    assert_eq!(res.2, std::path::PathBuf::from("model.safetensors"));
}
