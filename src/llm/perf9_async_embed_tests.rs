// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines, clippy::similar_names)]

use super::OllamaClient;
use super::perf9_async_tests::PULL_BODY_SENTINEL;
use serde_json::json;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mount_tags_ok(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(server)
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_empty_vec_errors() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"embeddings": [[]]})))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client
        .embed_text_async("hello", "m")
        .await
        .expect_err("empty vector must error");
    assert!(err.to_string().contains("Empty embedding"));
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_malformed_json_errors() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{bad json")
                .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
        )
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client.embed_text_async("hi", "m").await.unwrap_err();
    assert!(err.to_string().contains("parse") || err.to_string().to_lowercase().contains("json"));
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_openai_compatible_happy_path() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"embedding": [0.5_f32, 0.6_f32]}]
        })))
        .mount(&server)
        .await;
    let client =
        OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key").unwrap();
    let v = client
        .embed_text_async("hello", "nomic-embed-text")
        .await
        .unwrap();
    assert_eq!(v.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_openai_compatible_missing_data_errors() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let client =
        OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key").unwrap();
    let err = client.embed_text_async("hi", "m").await.unwrap_err();
    assert!(err.to_string().contains("Missing 'data[0].embedding'"));
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_breaker_open_short_circuits() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    for _ in 0..super::CIRCUIT_BREAKER_THRESHOLD {
        let _ = client.embed_text_async("x", "m").await;
    }
    let err = client.embed_text_async("y", "m").await.unwrap_err();
    assert!(err.to_string().contains("circuit breaker open"));
}

// ============ ensure_embed_model_async ============

#[tokio::test(flavor = "multi_thread")]
async fn ensure_embed_model_async_noop_on_openai_compatible() {
    let client =
        OllamaClient::new_openai_compatible("http://127.0.0.1:1", "any-model", "fake-key").unwrap();
    client.ensure_embed_model_async("any").await.expect("no-op");
}

#[tokio::test(flavor = "multi_thread")]
async fn ensure_embed_model_async_skips_when_present() {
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
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    client
        .ensure_embed_model_async("nomic-embed-text")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn ensure_embed_model_async_pulls_when_missing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .and(body_partial_json(json!({"name": "nomic-embed-text"})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    client
        .ensure_embed_model_async("nomic-embed-text")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn ensure_embed_model_async_pull_failure_surfaces() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client
        .ensure_embed_model_async("nomic-embed-text")
        .await
        .unwrap_err();
    // #3648 — same bounded-provider contract as the chat pull above.
    let rendered = err.to_string();
    assert!(
        rendered.contains("http_status=500"),
        "expected the bounded provider failure; got {rendered}"
    );
    assert!(
        !rendered.contains(PULL_BODY_SENTINEL),
        "provider response body leaked into the error: {rendered}"
    );
}

// ============ expand_query_async / summarize_memories_async / auto_tag_async / detect_contradiction_async ============

#[tokio::test(flavor = "multi_thread")]
async fn expand_query_async_parses_lines() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "one\ntwo\n\nthree"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let terms = client.expand_query_async("anything").await.unwrap();
    assert_eq!(
        terms,
        vec!["one".to_string(), "two".to_string(), "three".to_string()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn summarize_memories_async_renders_prompt_and_returns_summary() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "summarized"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let s = client
        .summarize_memories_async(&[
            ("t1".to_string(), "c1".to_string()),
            ("t2".to_string(), "c2".to_string()),
        ])
        .await
        .unwrap();
    assert_eq!(s, "summarized");
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_tag_async_normalises_lines_and_caps_at_8() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    // 10 lines — must be capped at 8.
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "A\nB\nC\nD\nE\nF\nG\nH\nI\nJ"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let tags = client
        .auto_tag_async("title", "content", None)
        .await
        .unwrap();
    assert_eq!(tags.len(), 8);
    for t in &tags {
        assert_eq!(t.to_lowercase(), *t);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_tag_async_model_override_stamps_body() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_partial_json(json!({"model": "fast-model"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "a\nb\nc"}, "done_reason": "stop",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "primary-model")
        .await
        .unwrap();
    let tags = client
        .auto_tag_async("t", "c", Some("fast-model"))
        .await
        .unwrap();
    assert_eq!(
        tags,
        vec!["a".to_string(), "b".to_string(), "c".to_string()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn detect_contradiction_async_parses_yes() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "Yes."}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    assert!(client.detect_contradiction_async("a", "b").await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn detect_contradiction_async_parses_no() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "no, they don't"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    assert!(!client.detect_contradiction_async("a", "b").await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn detect_contradiction_async_propagates_generate_error() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    assert!(client.detect_contradiction_async("a", "b").await.is_err());
}

// ============ generate_with_model_override_async breaker-open arm ============

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_model_override_async_breaker_open_short_circuits() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    for _ in 0..super::CIRCUIT_BREAKER_THRESHOLD {
        let _ = client
            .generate_with_model_override_async("p", None, Some("m"))
            .await;
    }
    let err = client
        .generate_with_model_override_async("p", None, Some("m"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("circuit breaker open"));
}

// ============ sync wrapper exercised under multi-thread runtime ============

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_runs_under_block_in_place_path() {
    // The block_on_local_bounded bridge inside a multi_thread runtime
    // dispatches through block_in_place + Handle::current().block_on.
    // Drive `OllamaClient::generate` (sync) inside a multi_thread
    // tokio runtime so the production daemon's call path is
    // covered without resorting to spawn_blocking.
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "bridge ok"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let out = client.generate("p", None).expect("sync wrapper ok");
    assert_eq!(out, "bridge ok");
}

// ============ pure-unit coverage lifts ============

#[test]
fn llm_provider_debug_redacts_api_key() {
    // Cover the manual Debug impl for LlmProvider — confirm
    // OpenAiCompatible's api_key is rendered as `<redacted>`.
    let p_ollama = super::LlmProvider::Ollama;
    let p_oai = super::LlmProvider::OpenAiCompatible {
        api_key: "secret-token-do-not-leak".to_string(),
    };
    let s_ollama = format!("{p_ollama:?}");
    let s_oai = format!("{p_oai:?}");
    assert!(s_ollama.contains("Ollama"));
    assert!(s_oai.contains("OpenAiCompatible"));
    assert!(s_oai.contains("<redacted>"));
    assert!(
        !s_oai.contains("secret-token-do-not-leak"),
        "Debug impl must not leak the api_key"
    );
}

#[test]
fn model_name_returns_resolved_model() {
    let client = OllamaClient::new_for_testing("gemma-test-model");
    assert_eq!(client.model_name(), "gemma-test-model");
}

#[test]
fn llm_provider_zeroize_secrets_is_idempotent() {
    let mut p = super::LlmProvider::OpenAiCompatible {
        api_key: "abcdef".to_string(),
    };
    p.zeroize_secrets();
    let super::LlmProvider::OpenAiCompatible { api_key } = &p else {
        unreachable!()
    };
    assert!(api_key.is_empty() || api_key.bytes().all(|b| b == 0));
    p.zeroize_secrets();
}

#[test]
fn llm_provider_zeroize_secrets_noop_on_ollama() {
    let mut p = super::LlmProvider::Ollama;
    p.zeroize_secrets();
    assert!(matches!(p, super::LlmProvider::Ollama));
}

#[test]
fn breaker_state_is_open_returns_false_when_last_failure_none() {
    let s = super::BreakerState::new();
    assert!(!s.is_open(), "fresh breaker must be closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn new_convenience_constructor_routes_to_default_url() {
    // `OllamaClient::new` is a thin shim for `new_with_url`
    // against the default URL. Exercising it surfaces the
    // dead-code-allowed convenience constructor in coverage.
    let res = tokio::task::spawn_blocking(|| OllamaClient::new("test-model"))
        .await
        .unwrap();
    match res {
        Ok(_) => { /* dev box has Ollama */ }
        Err(e) => {
            let msg = e.to_string();
            assert!(
                msg.contains("not running") || msg.contains("not reachable"),
                "expected an unreachable-style error, got: {msg}"
            );
        }
    }
}

// ============ sync wrapper path — every public sync method ============

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_is_available() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    assert!(client.is_available());
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_embed_text() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embeddings": [[0.42_f32]],
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let v = client.embed_text("hi", "m").unwrap();
    assert_eq!(v.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_expand_query() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "a\nb"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let terms = client.expand_query("q").unwrap();
    assert_eq!(terms, vec!["a".to_string(), "b".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_summarize_memories() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "compacted"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let s = client
        .summarize_memories(&[("t".to_string(), "c".to_string())])
        .unwrap();
    assert_eq!(s, "compacted");
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_auto_tag() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "x\ny\nz"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let tags = client.auto_tag("t", "c", None).unwrap();
    assert_eq!(
        tags,
        vec!["x".to_string(), "y".to_string(), "z".to_string()]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_detect_contradiction() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "yes"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    assert!(client.detect_contradiction("a", "b").unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_ensure_model() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "test-model:latest"}]
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    client.ensure_model().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_wrapper_path_ensure_embed_model() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "nomic-embed-text:latest"}]
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    client.ensure_embed_model("nomic-embed-text").unwrap();
}

// ============ legacy /api/generate path (generate_with_body_async) ============

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_body_async_happy_path() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "response": "legacy text",
            "done": true,
            "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let body = json!({"model": "test-model", "prompt": "p", "stream": false});
    let out = client.generate_with_body_async(&body).await.unwrap();
    assert_eq!(out, "legacy text");
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_body_async_returns_error_on_500() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(500).set_body_string("bad"))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let body = json!({"model": "test-model"});
    let err = client.generate_with_body_async(&body).await.unwrap_err();
    assert!(err.to_string().contains("500") || err.to_string().contains("Generate failed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_body_async_returns_error_on_malformed_json() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{bad json")
                .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
        )
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let body = json!({"model": "test-model"});
    let err = client.generate_with_body_async(&body).await.unwrap_err();
    assert!(err.to_string().contains("parse") || err.to_string().to_lowercase().contains("json"));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_body_async_breaker_open_short_circuits() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let body = json!({"model": "test-model"});
    for _ in 0..super::CIRCUIT_BREAKER_THRESHOLD {
        let _ = client.generate_with_body_async(&body).await;
    }
    let err = client.generate_with_body_async(&body).await.unwrap_err();
    assert!(err.to_string().contains("circuit breaker open"));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_body_async_missing_response_field_errors() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let body = json!({});
    let err = client.generate_with_body_async(&body).await.unwrap_err();
    assert!(err.to_string().contains("Missing 'response'"));
}

// ============ no-runtime path of block_on_local_bounded ============

#[test]
fn sync_wrapper_outside_runtime_constructs_ephemeral() {
    // Stand up a wiremock server inside an explicit tokio runtime
    // (because wiremock requires async to start), but drive the
    // OllamaClient sync API from a plain `#[test]` (no #[tokio::test])
    // so `Handle::try_current()` returns Err and `block_on_local_bounded`
    // hits the ephemeral-runtime arm.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt.block_on(async {
        let s = MockServer::start().await;
        mount_tags_ok(&s).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "no-rt bridge ok"}, "done_reason": "stop",
            })))
            .mount(&s)
            .await;
        s
    });
    // Build the client through the sync constructor on a thread
    // that has no ambient runtime.
    std::thread::scope(|sc| {
        sc.spawn(|| {
            let client = OllamaClient::new_with_url(&server.uri(), "test-model")
                .expect("sync new_with_url ok");
            let out = client.generate("ping", None).expect("sync generate ok");
            assert_eq!(out, "no-rt bridge ok");
        })
        .join()
        .unwrap();
    });
}
