// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines, clippy::similar_names)]

// =====================================================================
// W10 — wiremock-driven HTTP integration tests for the *real* OllamaClient
//
// These exercise the blocking reqwest call paths inside `OllamaClient`
// against an in-process HTTP mock that speaks the Ollama API surface
// (`/api/tags`, `/api/chat`, `/api/embed`, `/api/pull`). No real Ollama
// daemon is started, no network egress, and the tests stay deterministic.
//
// The OllamaClient is blocking (reqwest::blocking) but wiremock is async,
// so each test uses `#[tokio::test(flavor = "multi_thread")]` and runs
// the client via `tokio::task::spawn_blocking` to avoid blocking the
// runtime that's hosting the mock server.

//
// Design notes:
//   - `OllamaClient::new_with_url` performs a `/api/tags` GET as a health
//     check before returning, so every test that constructs a client
//     first wires up a permissive `/api/tags` responder. Tests that want
//     to drive specific `/api/tags` behaviour mount the precise matcher
//     ahead of any other route so it wins the dispatch.
//   - "is_available_returns_false_on_connection_refused" finds a free
//     port by briefly binding a TcpListener, captures the address, then
//     drops the listener — there is a small race window but the
//     `is_available()` health check is wrapped in a 5s timeout so the
//     worst-case flake is a slow test, not a wrong assertion.
// =====================================================================
use super::OllamaClient;
use serde_json::json;
use std::net::TcpListener;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// v1.0.0 #3140 — outer wall-clock guard for any test that drives the
/// sync↔async bridge from the blocking pool.
///
/// The bridge itself is now bounded structurally
/// ([`super::block_on_local_bounded`]); this is the test-level backstop
/// so a future wedge fails in seconds with a message instead of burning
/// the whole CI job cap the way #3140 did (72 min on macOS). It is
/// deliberately far larger than any legitimate mock round-trip, so it can
/// never fire on a merely slow runner.
const HUNG_TEST_GUARD: std::time::Duration = std::time::Duration::from_mins(1);

/// v1.0.0 #3140 — run a blocking bridge call under [`HUNG_TEST_GUARD`].
async fn bridge_call<F, T>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::time::timeout(HUNG_TEST_GUARD, tokio::task::spawn_blocking(f))
        .await
        .expect("sync↔async bridge call must not hang past the guard (#3140)")
        .expect("bridge call task must not panic")
}

/// v1.0.0 #3140 — a bounded `reqwest` client for tests.
///
/// `reqwest::Client::new()` has NO request timeout, so a mock server that
/// accepts a connection and then never answers parks the test forever.
fn bounded_test_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(super::HEALTH_TIMEOUT)
        .connect_timeout(super::CONNECT_TIMEOUT)
        .build()
        .expect("bounded test client builds")
}

/// Mount a default permissive `/api/tags` responder so `new_with_url`'s
/// embedded `is_available()` health check succeeds.
async fn mount_tags_ok(server: &MockServer, models: serde_json::Value) {
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(models))
        .mount(server)
        .await;
}

// ---------------- #1459 response-byte cap ----------------

/// A body whose declared length exceeds the cap is rejected before
/// it is buffered.
#[tokio::test(flavor = "multi_thread")]
async fn read_capped_bytes_rejects_oversize_1459() {
    use super::read_capped_bytes_inner;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(4096)))
        .mount(&server)
        .await;
    let url = format!("{}/big", server.uri());
    let resp = bounded_test_client().get(&url).send().await.unwrap();
    let err = read_capped_bytes_inner(resp, 64)
        .await
        .expect_err("oversize body MUST be rejected by the cap");
    let msg = err.to_string();
    assert!(
        msg.contains("exceeds cap") || msg.contains("exceeded cap"),
        "rejection must name the cap: {msg}"
    );
}

/// A small JSON body under the cap parses normally.
#[tokio::test(flavor = "multi_thread")]
async fn read_capped_json_parses_small_body_1459() {
    use super::read_capped_json;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hello": "world"})))
        .mount(&server)
        .await;
    let url = format!("{}/ok", server.uri());
    let resp = bounded_test_client().get(&url).send().await.unwrap();
    let v = read_capped_json(resp).await.unwrap();
    assert_eq!(v["hello"], "world");
}

// ---------------- PERF-12 lazy-health-check ----------------

#[tokio::test(flavor = "multi_thread")]
async fn perf_12_new_with_url_no_health_check_skips_probe() {
    // PERF-12 (FX-C4-batch2, 2026-05-26): the boot-fast
    // constructor must NOT call `/api/tags`. Point it at a
    // reserved-but-closed port so any health probe at
    // construction would fail; the constructor must succeed
    // anyway. The circuit-breaker / `is_available` at first
    // use still surfaces the unreachable endpoint.
    //
    // `reqwest::blocking::Client` cannot be created inside a
    // tokio async context — the per-blocking-client runtime
    // would shadow the outer one — so the whole construction
    // path runs under `spawn_blocking`.
    let url = tokio::task::spawn_blocking(|| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    })
    .await
    .unwrap();

    let (constructed_ok, is_available_after) = tokio::task::spawn_blocking(move || {
        // Boot-fast path: succeeds despite the unreachable
        // endpoint because no probe is made at construction.
        let client = OllamaClient::new_with_url_no_health_check(&url, "test-model")
            .expect("PERF-12: new_with_url_no_health_check must not probe");
        // The lazy health check still reports false against
        // the unreachable port; first-use surfaces the gap.
        let avail = client.is_available();
        (true, avail)
    })
    .await
    .unwrap();

    assert!(constructed_ok);
    assert!(
        !is_available_after,
        "PERF-12: lazy is_available() must return false for an unreachable endpoint",
    );
}

// ---------------- is_available ----------------

#[tokio::test(flavor = "multi_thread")]
async fn test_is_available_returns_false_on_connection_refused() {
    // Reserve a free port, then drop the listener so connecting is
    // (almost certainly) refused. The 5s health-check timeout caps
    // the worst-case flake.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!("http://127.0.0.1:{port}");

    // Can't go through `new_with_url` — its constructor would error
    // out before returning. Instead, build a client by hand by going
    // through reqwest directly and asserting the health-probe path
    // returns false.
    let result = bridge_call(move || {
        // Use the same builder OllamaClient uses internally so the
        // assertion exercises the same code path semantically.
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let probe = format!("{url}/api/tags");
        client
            .get(&probe)
            .send()
            .is_ok_and(|r| r.status().is_success())
    })
    .await;

    assert!(
        !result,
        "is_available should return false when nothing is listening"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_is_available_returns_false_on_500_response() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        // Constructor will fail (since is_available returns false)
        // — verify that path explicitly.
        OllamaClient::new_with_url(&uri, "test-model")
    })
    .await;

    // Avoid `unwrap_err()` here because `OllamaClient` doesn't impl
    // Debug — match on the Result and pull the message out manually.
    let err = match result {
        Ok(_) => panic!("client construction should fail on 500"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("not running") || err.contains("not reachable"),
        "expected unreachable-style error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_is_available_returns_true_on_200_with_json_body() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;

    let uri = server.uri();
    let available = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.is_available()
    })
    .await
    .unwrap();
    assert!(available);
}

// ---------------- ensure_model (a.k.a. pull_if_missing) ----------------

#[tokio::test(flavor = "multi_thread")]
async fn test_pull_if_missing_skips_pull_if_model_already_in_tags() {
    let server = MockServer::start().await;
    // /api/tags returns the model already present.
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [
                {"name": "test-model:latest"},
            ]
        })))
        .mount(&server)
        .await;

    // No /api/pull route is mounted. If ensure_model erroneously
    // POSTed to /api/pull, wiremock would return 404 and the call
    // would fail — `expect(0)` makes that assertion explicit.
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.ensure_model()
    })
    .await;
    assert!(
        result.is_ok(),
        "ensure_model should succeed; got {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pull_if_missing_initiates_pull_if_not() {
    let server = MockServer::start().await;
    // /api/tags returns no models.
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    // /api/pull is expected to be called exactly once with our model.
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .and(body_partial_json(json!({"name": "test-model"})))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .expect(1)
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.ensure_model()
    })
    .await;
    assert!(
        result.is_ok(),
        "ensure_model should succeed; got {result:?}"
    );
    // wiremock's drop checks the .expect() invariants.
}

// ---------------- generate ----------------

#[tokio::test(flavor = "multi_thread")]
async fn test_generate_parses_success_response() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    // OllamaClient::generate hits /api/chat (Ollama's chat surface),
    // not /api/generate, and reads `message.content`.
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"role": "assistant", "content": "hello"}, "done_reason": "stop",
            "done": true,
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.generate("ping", None)
    })
    .await;

    assert_eq!(result.unwrap(), "hello");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_generate_returns_error_on_malformed_json() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{not valid json")
                .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
        )
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.generate("ping", None)
    })
    .await;

    assert!(result.is_err(), "malformed JSON should surface an error");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("parse") || err.to_lowercase().contains("json"),
        "expected a parse error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_generate_returns_error_on_500() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500).set_body_string("internal boom"))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.generate("ping", None)
    })
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("500") || err.contains("Chat generate failed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn test_generate_passes_system_prompt_when_provided() {
    // Sanity-check that providing a system prompt still hits the
    // chat surface and yields the parsed response — covers the
    // `if let Some(sys)` branch of generate().
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_partial_json(json!({
            "messages": [
                {"role": "system", "content": "be terse"},
                {"role": "user", "content": "hi"},
            ],
            "stream": false,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"role": "assistant", "content": "ok"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let out = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.generate("hi", Some("be terse"))
    })
    .await
    .unwrap();
    assert_eq!(out.unwrap(), "ok");
}

// ---------------- embed_text ----------------

#[tokio::test(flavor = "multi_thread")]
async fn test_embed_parses_embedding_array() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    // Ollama's /api/embed returns {"embeddings": [[...], ...]}.
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embeddings": [[0.1_f32, 0.2_f32, 0.3_f32]],
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let vec = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.embed_text("hello", "nomic-embed-text-v1.5")
    })
    .await
    .unwrap();

    let v = vec.unwrap();
    assert_eq!(v.len(), 3);
    assert!((v[0] - 0.1_f32).abs() < 1e-5);
    assert!((v[1] - 0.2_f32).abs() < 1e-5);
    assert!((v[2] - 0.3_f32).abs() < 1e-5);
}

/// #1595 — the Ollama-native embed payload must carry
/// `"truncate": true` so an over-context-length input is clipped by
/// the server instead of failing the whole call (the live-DB
/// failure mode: one long row 400'd its entire backfill chunk).
/// The mock matches on the key, so a regression that drops it makes
/// the POST miss the mount and the call error.
#[tokio::test(flavor = "multi_thread")]
async fn ollama_embed_payload_sets_truncate_1595() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .and(body_partial_json(json!({
            "model": "nomic-embed-text",
            "input": "hello",
            "truncate": true,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embeddings": [[0.5_f32, 0.25_f32]],
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let vec = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.embed_text("hello", "nomic-embed-text")
    })
    .await
    .unwrap();
    assert_eq!(vec.unwrap().len(), 2);
}

/// #1595 companion — `truncate` is an Ollama-native knob; the
/// OpenAI-compatible `/embeddings` wire shape must NOT grow the
/// non-standard key (strict servers reject unknown fields).
#[tokio::test(flavor = "multi_thread")]
async fn openai_embed_payload_omits_truncate_1595() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [0.5_f32, 0.25_f32]}],
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let vec = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_openai_compatible(&uri, "test-model", "fake-key").unwrap();
        client.embed_text("hello", "test-model")
    })
    .await
    .unwrap();
    assert_eq!(vec.unwrap().len(), 2);

    let requests = server
        .received_requests()
        .await
        .expect("request recording enabled");
    let embed_req = requests
        .iter()
        .find(|r| r.url.path() == "/embeddings")
        .expect("embed request recorded");
    let body: serde_json::Value = serde_json::from_slice(&embed_req.body).expect("json body");
    assert!(
        body.get("truncate").is_none(),
        "OpenAI-compatible embed payload must not carry the \
             Ollama-native truncate key, got: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_embed_returns_error_on_wrong_shape() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    // Wrong shape: top-level key is "embedding" (singular, scalar)
    // — code expects "embeddings" array-of-arrays.
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embedding": 0.5,
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.embed_text("hi", "nomic-embed-text")
    })
    .await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("Missing embeddings") || err.to_lowercase().contains("embed"),
        "expected missing-embeddings error, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_embed_returns_error_on_500() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(500).set_body_string("nope"))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.embed_text("hi", "nomic-embed-text")
    })
    .await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("500"));
}

// ---------------- higher-level helpers ----------------

#[tokio::test(flavor = "multi_thread")]
async fn test_expand_query_returns_parsed_terms_one_per_line() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            // Trailing newline + blank line should be filtered out.
            "message": {"content": "term1\nterm2\nterm3\n\n"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let terms = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.expand_query("anything")
    })
    .await
    .unwrap();
    assert_eq!(
        terms.unwrap(),
        vec![
            "term1".to_string(),
            "term2".to_string(),
            "term3".to_string()
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_auto_tag_returns_parsed_tags() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    // #1067 (2026-05-21): auto_tag now routes through the
    // provider-aware chat-shape endpoint (`/api/chat` for Ollama,
    // `/v1/chat/completions` for OpenAI-compatible vendors).
    // Pre-#1067 this was Ollama-only `/api/generate` (text-completion);
    // the legacy endpoint didn't exist on xAI / OpenAI etc. and
    // produced 404. The module still lowercases each line itself
    // so we verify casing is normalised.
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "Tag1\nTAG2\ntag3"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let tags = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.auto_tag("Title", "content", None)
    })
    .await
    .unwrap();
    assert_eq!(
        tags.unwrap(),
        vec!["tag1".to_string(), "tag2".to_string(), "tag3".to_string()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_detect_contradiction_parses_yes_no() {
    // Verify three branches in one test: "yes" → true,
    // "no" → false, garbage → false (default behaviour falls out
    // of `starts_with("yes")`).
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "yes\n"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;

    let uri_yes = server.uri();
    let yes = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri_yes, "test-model").unwrap();
        client.detect_contradiction("a", "b")
    })
    .await
    .unwrap();
    assert!(yes.unwrap(), "'yes' should be detected as contradiction");

    // Stand up a fresh server to swap the response — wiremock mounts
    // are additive and we want a single deterministic responder.
    let server_no = MockServer::start().await;
    mount_tags_ok(&server_no, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "no"}, "done_reason": "stop",
        })))
        .mount(&server_no)
        .await;
    let uri_no = server_no.uri();
    let no = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri_no, "test-model").unwrap();
        client.detect_contradiction("a", "b")
    })
    .await
    .unwrap();
    assert!(!no.unwrap(), "'no' should NOT be detected as contradiction");

    // #8945 — an unclassifiable answer is an explicit error, never a
    // default false.
    let server_garbage = MockServer::start().await;
    mount_tags_ok(&server_garbage, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "definitely-not-yes-or-no"}, "done_reason": "stop",
        })))
        .mount(&server_garbage)
        .await;
    let uri_g = server_garbage.uri();
    let garbage = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri_g, "test-model").unwrap();
        client.detect_contradiction("a", "b")
    })
    .await
    .unwrap();
    assert_eq!(
        garbage.map_err(|e| e.to_string()),
        Err(super::ERR_CONTRADICTION_UNCLASSIFIABLE.to_string()),
        "garbage answer is unclassifiable, not a default false"
    );
}

/// F-L1 — the deterministic subject-overlap pre-check GATES the LLM call.
/// With an LLM wired to ALWAYS answer "yes", a DIFFERENT-SUBJECT pair must
/// still return `false`: the pre-check short-circuits before the model is
/// ever consulted, so a weak model that cries wolf cannot fabricate the
/// edge. Proves the gate suppresses the spurious-edge class end-to-end.
#[tokio::test(flavor = "multi_thread")]
async fn detect_contradiction_precheck_gates_llm_fl1() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "yes"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.detect_contradiction(
            "The database migration completed successfully",
            "The frontend build pipeline failed",
        )
    })
    .await;
    assert!(
        !result.unwrap(),
        "different-subject pair must be suppressed by the pre-check even when the LLM says yes"
    );
}

/// F-L1 — companion of the gate test: a SHARED-SUBJECT genuine
/// contradiction MUST still reach the "yes"-answering LLM and return
/// `true`, proving the pre-check does not over-suppress real
/// contradictions (the strong-model reference path is preserved).
#[tokio::test(flavor = "multi_thread")]
async fn detect_contradiction_shared_subject_reaches_llm_fl1() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "yes"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;

    let uri = server.uri();
    let result = bridge_call(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.detect_contradiction(
            "The API endpoint returns status 200",
            "The API endpoint returns status 500",
        )
    })
    .await;
    assert!(
        result.unwrap(),
        "shared-subject genuine contradiction must reach the LLM and return true"
    );
}

// ---------------- ensure_embed_model ----------------

#[tokio::test(flavor = "multi_thread")]
async fn test_ensure_embed_model_skips_pull_if_present() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "nomic-embed-text:latest"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let uri = server.uri();
    let r = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
        client.ensure_embed_model("nomic-embed-text")
    })
    .await
    .unwrap();
    assert!(r.is_ok());
}

// ---------------- L15 — auto_tag model override + num_predict cap ------

/// v0.7.0 L15 — when the caller passes `Some(model)` as the third
/// argument, the outbound /api/generate body MUST stamp that model
/// (not the client's configured `self.model`). Closes the
/// NHI-D-autotag-empty finding: the daemon must be able to route
/// short-structured calls to a fast tag-friendly model independent
/// of the reasoning-tier `llm_model`.
#[tokio::test(flavor = "multi_thread")]
async fn auto_tag_model_override_takes_precedence_l15() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    // #1067: now routes through /api/chat (provider-aware) instead
    // of /api/generate. body_partial_json still asserts the model
    // field — if `auto_tag` forgets to honour the override the
    // matcher misses + wiremock 404s + the call fails.
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_partial_json(json!({"model": "gemma3:4b"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "alpha\nbeta\ngamma"}, "done_reason": "stop",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let uri = server.uri();
    let tags = tokio::task::spawn_blocking(move || {
        // Construct the client with a *different* model so the override
        // is the only path that produces a "gemma3:4b" body field.
        let client = OllamaClient::new_with_url(&uri, "gemma4:e2b").unwrap();
        client.auto_tag("Title", "content", Some("gemma3:4b"))
    })
    .await
    .unwrap();
    let tags = tags.expect("auto_tag with override should succeed");
    assert_eq!(
        tags,
        vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()]
    );
}

/// #1067 (2026-05-21) — the legacy L15 `options.num_predict = 64`
/// cap was Ollama-specific (`/api/generate` shape) and incompatible
/// with OpenAI-compatible vendors (which use `max_tokens` instead).
/// The cap was dropped for provider portability; chain-of-thought
/// bound is now enforced via the `take(8)` cap on the parsed lines
/// in `auto_tag`. This test pins the new shape: the body has NO
/// `options.num_predict` and the response is parsed correctly.
#[tokio::test(flavor = "multi_thread")]
async fn auto_tag_chat_shape_post_1067() {
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "one\ntwo"}, "done_reason": "stop",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let uri = server.uri();
    let tags = tokio::task::spawn_blocking(move || {
        let client = OllamaClient::new_with_url(&uri, "any-model").unwrap();
        client.auto_tag("Title", "content", None)
    })
    .await
    .unwrap();
    let tags = tags.expect("auto_tag should succeed");
    assert_eq!(tags, vec!["one".to_string(), "two".to_string()]);
}

#[test]
fn is_ollama_native_true_for_ollama_client_1143() {
    // Pure unit assertion — no network. `new_for_testing` builds
    // the Ollama-provider client without the /api/tags probe.
    let client = OllamaClient::new_for_testing("gemma4:e4b");
    assert!(
        client.is_ollama_native(),
        "#1143: Ollama-provider client must report is_ollama_native()=true"
    );
}

#[test]
fn is_ollama_native_false_for_openai_compatible_1143() {
    // OpenAI-compatible clients (xAI, OpenAI, Anthropic, …) MUST
    // report false so the MCP embed-client fallback path knows
    // not to reuse the chat client for embeddings (pre-#1143
    // semantic-recall black-hole).
    let client = OllamaClient::new_openai_compatible("https://api.x.ai/v1", "grok-4.3", "fake-key")
        .expect("openai-compatible client builds");
    assert!(
        !client.is_ollama_native(),
        "#1143: OpenAI-compatible client must report is_ollama_native()=false"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::await_holding_lock)]
async fn build_for_init_legacy_arm_when_env_unset_1143() {
    let _g = super::env_tests::lock_env_1143();
    super::env_tests::clear_llm_env_1143();

    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    let uri = server.uri();

    // No env set → legacy arm → new_with_url. Constructor probes
    // /api/tags, which the mock serves 200 OK.
    let result =
        tokio::task::spawn_blocking(move || OllamaClient::build_for_init(&uri, "gemma4:e4b"))
            .await
            .unwrap();

    let client = match result {
        Ok(Some(c)) => c,
        Ok(None) => panic!("#1143: legacy arm must yield Ok(Some(client)); got Ok(None)"),
        Err(e) => panic!("#1143: legacy arm must yield Ok(Some(client)); got Err({e})"),
    };
    assert!(
        client.is_ollama_native(),
        "#1143: legacy arm constructs an Ollama-provider client"
    );
    assert_eq!(client.model, "gemma4:e4b");
}

#[tokio::test(flavor = "multi_thread")]
async fn cov_llm_root_branches_backend_name_pinned_generate_and_budget_none() {
    // 1. `with_backend_name` non-empty and whitespace-only + `backend_name`.
    let base = OllamaClient::new_with_url_no_health_check("http://127.0.0.1:11434", "m").unwrap();
    let renamed = base.with_backend_name("openrouter");
    assert_eq!(renamed.backend_name(), "openrouter");
    let unchanged = renamed.with_backend_name("   ");
    assert_eq!(unchanged.backend_name(), "openrouter");

    // 2. `check_outbound` fallback when `base_url` is unparseable as a URL.
    let bad_url_client = OllamaClient::new_with_url_no_health_check("not a url", "m").unwrap();
    let _ = bad_url_client.check_outbound();

    // 3. `new_with_url_async_pinned` success path against a MockServer.
    let server = MockServer::start().await;
    mount_tags_ok(&server, json!({"models": []})).await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"embeddings": [[0.25, 0.75]]})),
        )
        .mount(&server)
        .await;

    let addr = *server.address();
    let pinned_url = format!("http://pinned.local:{}", addr.port());
    let pinned = OllamaClient::new_with_url_async_pinned(&pinned_url, "m", "pinned.local", &[addr])
        .await
        .expect("pinned constructor succeeds against mounted /api/tags");
    assert_eq!(pinned.provider_label(), "ollama");

    // 4. `generate_with_body_async` 500 server error marks failure.
    let gen_500 = pinned
        .generate_with_body_async(&json!({"model": "m", "prompt": "hi", "stream": false}))
        .await
        .expect_err("500 response must error");
    assert!(!gen_500.to_string().is_empty());

    // 5. `generate_with_body_async` transport error against a closed loopback port.
    let closed_port = TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local_addr")
        .port();
    let dead_client =
        OllamaClient::new_with_url_no_health_check(&format!("http://127.0.0.1:{closed_port}"), "m")
            .unwrap();
    let transport_err = dead_client
        .generate_with_body_async(&json!({"model": "m", "prompt": "hi", "stream": false}))
        .await
        .expect_err("closed port must produce transport error");
    assert!(
        transport_err
            .to_string()
            .contains("Failed to send generate request"),
        "got: {transport_err}"
    );

    // 6. `embed_text_with_budget` with `budget = None` delegates to `embed_text`.
    let uri = server.uri();
    let vec = bridge_call(move || {
        let c = OllamaClient::new_with_url_no_health_check(&uri, "m").unwrap();
        c.embed_text_with_budget("hello world", "nomic-embed-text", None)
            .expect("embed_text_with_budget(None) succeeds")
    })
    .await;
    assert_eq!(vec, vec![0.25_f32, 0.75_f32]);
}
