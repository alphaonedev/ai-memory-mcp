// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines, clippy::similar_names)]

// ---------------------------------------------------------------------------
// PERF-9 (v0.7.0 FX-C1, 2026-05-26) — async-path coverage.
//
// The pre-PERF-9 wiremock tests above drive every public surface through
// the SYNC API (which now block_on_local_bounded's into the async impl). These
// tests drive the SAME wire shapes through the `*_async` API directly,
// so the async path itself is line-covered. Every error branch is
// exercised in addition to the happy path so the operator's "maximum
// line coverage" directive holds without coverage-gaps on the
// async-only code paths.
// ---------------------------------------------------------------------------
/// #3648 — planted as the provider's response body so the assertions below
/// prove the body does NOT reach the caller-visible error. A bare
/// "does it contain the new code" check would pass even if the body leaked.
pub(super) const PULL_BODY_SENTINEL: &str = "ISSUE_3648_PULL_BODY_SENTINEL";

use super::OllamaClient;
use serde_json::json;
use std::net::TcpListener;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn mount_tags_ok(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(server)
        .await;
}

// ============ new_with_url_async ============

#[tokio::test(flavor = "multi_thread")]
async fn new_with_url_async_succeeds_against_healthy_endpoint() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .expect("constructor succeeds against healthy /api/tags");
    assert!(client.is_ollama_native());
}

#[tokio::test(flavor = "multi_thread")]
async fn new_with_url_async_errors_when_endpoint_500s() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let msg = match OllamaClient::new_with_url_async(&server.uri(), "test-model").await {
        Ok(_) => panic!("constructor must fail on 500"),
        Err(e) => e.to_string(),
    };
    assert!(
        msg.contains("not running") || msg.contains("not reachable"),
        "expected unreachable-style error, got: {msg}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn new_with_url_async_errors_when_nothing_listening() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = format!("http://127.0.0.1:{port}");
    let msg = match OllamaClient::new_with_url_async(&url, "test-model").await {
        Ok(_) => panic!("connect-refused must surface an error"),
        Err(e) => e.to_string(),
    };
    assert!(msg.contains("not running") || msg.contains("not reachable"));
}

// ============ is_available_async ============

#[tokio::test(flavor = "multi_thread")]
async fn is_available_async_true_on_200() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    assert!(client.is_available_async().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_available_async_false_on_500_after_construction() {
    let server = MockServer::start().await;
    // First mount tags-ok so construction succeeds.
    mount_tags_ok(&server).await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    // Now register a higher-priority 500 responder; new mocks
    // override earlier ones at wiremock's priority level.
    // Actually wiremock evaluates mounts in registration order;
    // simpler: stand up a fresh server with only 500.
    drop(server);
    let server500 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server500)
        .await;
    // Build a fresh client that points at the 500 server using
    // `new_for_testing` (skips the health probe) so we can
    // exercise `is_available_async` against an actively-500ing
    // endpoint.
    let mut client500 = OllamaClient::new_for_testing("test-model");
    // Stamp the right base_url on the test client.
    // (Tests under `super::` can read/write private fields.)
    client500.base_url = server500.uri().trim_end_matches('/').to_string();
    let _ = client; // keep first client alive long enough; suppress unused
    assert!(!client500.is_available_async().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_available_async_false_on_network_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut client = OllamaClient::new_for_testing("test-model");
    client.base_url = format!("http://127.0.0.1:{port}");
    assert!(!client.is_available_async().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_available_async_openai_compatible_path_hits_models() {
    let server = MockServer::start().await;
    // The OpenAI-compatible health probe hits `/models` with bearer.
    Mock::given(method("GET"))
        .and(path("/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&server)
        .await;
    let client = OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key")
        .expect("OpenAI-compat client builds");
    assert!(client.is_available_async().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn is_available_async_openai_compatible_false_on_401() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/models"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let client =
        OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key").unwrap();
    // 401 must be treated as "not available" per the strict semantics.
    assert!(!client.is_available_async().await);
}

// ============ ensure_model_async ============

#[tokio::test(flavor = "multi_thread")]
async fn ensure_model_async_noop_on_openai_compatible() {
    let server = MockServer::start().await;
    // Mount NO routes; if ensure_model_async incorrectly tries to
    // hit /api/tags or /api/pull, wiremock 404s and the call fails.
    // Drop the server entirely so any attempted connect refuses.
    drop(server);
    let client =
        OllamaClient::new_openai_compatible("http://127.0.0.1:1", "any-model", "fake-key").unwrap();
    client
        .ensure_model_async()
        .await
        .expect("OpenAI-compatible ensure_model_async is a no-op");
}

#[tokio::test(flavor = "multi_thread")]
async fn ensure_model_async_skips_pull_when_model_present() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "test-model:latest"}]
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
    client.ensure_model_async().await.expect("no pull needed");
}

#[tokio::test(flavor = "multi_thread")]
async fn ensure_model_async_pulls_when_missing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .and(body_partial_json(json!({"name": "test-model"})))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .expect(1)
        .mount(&server)
        .await;

    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    client.ensure_model_async().await.expect("pull succeeds");
}

#[tokio::test(flavor = "multi_thread")]
async fn ensure_model_async_surfaces_pull_failure() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/pull"))
        .respond_with(ResponseTemplate::new(500).set_body_string(PULL_BODY_SENTINEL))
        .mount(&server)
        .await;

    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client
        .ensure_model_async()
        .await
        .expect_err("500 on pull must surface");
    // #3648 — the tenant/caller-visible error is now the BOUNDED provider
    // diagnostic, not the interpolated response body. Assert the bounded
    // shape AND the absence of the body, so this is a redaction guard that
    // fails if the leak ever returns rather than a formatting check that
    // fails when the message is reworded.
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

#[tokio::test(flavor = "multi_thread")]
async fn ensure_model_async_errors_on_malformed_tags_response() {
    let server = MockServer::start().await;
    // /api/tags returns invalid JSON so the .json() parse fails.
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{not json")
                .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
        )
        .mount(&server)
        .await;
    let mut client = OllamaClient::new_for_testing("test-model");
    client.base_url = server.uri().trim_end_matches('/').to_string();
    let err = client
        .ensure_model_async()
        .await
        .expect_err("malformed tags must surface");
    assert!(err.to_string().contains("parse") || err.to_string().to_lowercase().contains("json"));
}

// ============ generate_async ============

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_happy_path() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"role": "assistant", "content": "hello world"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let out = client.generate_async("ping", None).await.unwrap();
    assert_eq!(out, "hello world");
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_with_system_prompt() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_partial_json(json!({
            "messages": [
                {"role": "system", "content": "be terse"},
                {"role": "user", "content": "hi"},
            ],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"content": "ok"}, "done_reason": "stop",
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let out = client.generate_async("hi", Some("be terse")).await.unwrap();
    assert_eq!(out, "ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_returns_error_on_500() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500).set_body_string(PULL_BODY_SENTINEL))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client.generate_async("ping", None).await.unwrap_err();
    assert!(err.to_string().contains("500") || err.to_string().contains("Chat generate failed"));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_returns_error_on_400() {
    // 4xx is request-shape, NOT a breaker trip. Verify the 4xx
    // path surfaces an error but does NOT bump the failure counter.
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(400).set_body_string("bad request"))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    // Issue four 400s — strictly more than CIRCUIT_BREAKER_THRESHOLD.
    // The breaker must STILL be closed because 4xx doesn't count.
    for _ in 0..(super::CIRCUIT_BREAKER_THRESHOLD + 1) {
        let _ = client.generate_async("ping", None).await;
    }
    assert!(
        !client.circuit_breaker_open(),
        "4xx must not trip the circuit breaker"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_returns_error_on_malformed_json() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{not valid json")
                .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
        )
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client.generate_async("ping", None).await.unwrap_err();
    assert!(err.to_string().contains("parse") || err.to_string().to_lowercase().contains("json"));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_errors_when_message_content_missing() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    // Valid JSON, but no message.content — the parse step must
    // surface an explicit "Missing" error.
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let err = client.generate_async("ping", None).await.unwrap_err();
    assert!(err.to_string().contains("Missing 'message.content'"));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_breaker_open_short_circuits() {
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
        let _ = client.generate_async("x", None).await;
    }
    assert!(client.circuit_breaker_open(), "breaker should be tripped");
    let err = client
        .generate_async("y", None)
        .await
        .expect_err("breaker-open path Errs");
    assert!(err.to_string().contains("circuit breaker open"));
}

// ============ generate_async — OpenAI-compatible branch ============

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_openai_compatible_happy_path() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "choices": [{"message": {"role": "assistant", "content": "hi from openai"}, "finish_reason": "stop"}]
            })))
            .mount(&server)
            .await;
    let client =
        OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key").unwrap();
    let out = client.generate_async("ping", None).await.unwrap();
    assert_eq!(out, "hi from openai");
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_async_openai_compatible_missing_choices() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": "wrong shape"})))
        .mount(&server)
        .await;
    let client =
        OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key").unwrap();
    let err = client.generate_async("ping", None).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("Missing 'choices[0].message.content'")
    );
}

// ============ #1866 (§11.5 B7-FC-1) generate_with_tools ============

/// A demo tool def used across the tool-calling tests.
fn weather_tool() -> super::ToolDef {
    super::ToolDef::new(
        "get_weather",
        "Look up the weather for a city.",
        json!({
            "type": "object",
            "properties": { "city": {"type": "string"} },
            "required": ["city"]
        }),
    )
}

#[test]
fn tool_def_to_wire_uses_openai_function_shape() {
    let wire = weather_tool().to_wire();
    assert_eq!(wire["type"], "function");
    assert_eq!(wire["function"]["name"], "get_weather");
    assert_eq!(
        wire["function"]["parameters"]["properties"]["city"]["type"],
        "string"
    );
}

#[test]
fn parse_tool_calls_object_and_string_arguments() {
    // Ollama shape — arguments is an object.
    let ollama = json!({
        "tool_calls": [{"function": {"name": "t", "arguments": {"a": 1}}}]
    });
    let calls = super::parse_tool_calls(&ollama).expect("object args parse");
    assert_eq!(calls[0].name, "t");
    assert_eq!(calls[0].arguments, json!({"a": 1}));

    // OpenAI-compatible shape — arguments is a JSON string.
    let openai = json!({
        "tool_calls": [{"function": {"name": "t", "arguments": "{\"a\":2}"}}]
    });
    let calls = super::parse_tool_calls(&openai).expect("string args parse");
    assert_eq!(calls[0].arguments, json!({"a": 2}));

    // No tool_calls at all → None (fall back to text).
    assert!(super::parse_tool_calls(&json!({"content": "hi"})).is_none());
    // Empty tool_calls array → None.
    assert!(super::parse_tool_calls(&json!({"tool_calls": []})).is_none());
    // Malformed-only entries (no name) → None.
    assert!(super::parse_tool_calls(&json!({"tool_calls": [{"function": {}}]})).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_tools_async_dispatches_structured_call() {
    // A tool-capable model returns a structured tool_calls array.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "function": {"name": "get_weather", "arguments": {"city": "London"}}
                }]
            },
            "done": true,
            "done_reason": "stop"
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_no_health_check(&server.uri(), "test-model").unwrap();
    let outcome = client
        .generate_with_tools_async("weather?", None, &[weather_tool()])
        .await
        .unwrap();
    match outcome {
        super::ChatOutcome::ToolCalls(calls) => {
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].name, "get_weather");
            assert_eq!(calls[0].arguments, json!({"city": "London"}));
        }
        super::ChatOutcome::Text(t) => panic!("expected ToolCalls, got Text({t:?})"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_tools_async_falls_back_to_text_when_model_ignores_tools() {
    // GRACEFUL DEGRADATION: a model that ignores `tools` replies with
    // prose only — we must return ChatOutcome::Text, never hard-fail.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"role": "assistant", "content": "{\"atoms\":[{\"text\":\"a\"}]}"}, "done_reason": "stop"
            })))
            .mount(&server)
            .await;
    let client = OllamaClient::new_with_url_no_health_check(&server.uri(), "test-model").unwrap();
    let outcome = client
        .generate_with_tools_async("decompose this", None, &[weather_tool()])
        .await
        .unwrap();
    assert_eq!(
        outcome,
        super::ChatOutcome::Text("{\"atoms\":[{\"text\":\"a\"}]}".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_tools_async_malformed_tool_calls_degrades_to_text() {
    // tool_calls present but every entry is malformed (no name) AND a
    // content field is present → degrade to the text path.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {
                "role": "assistant",
                "content": "fallback text",
                "tool_calls": [{"function": {}}]
            },
            "done": true,
            "done_reason": "stop"
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_no_health_check(&server.uri(), "test-model").unwrap();
    let outcome = client
        .generate_with_tools_async("q", None, &[weather_tool()])
        .await
        .unwrap();
    assert_eq!(
        outcome,
        super::ChatOutcome::Text("fallback text".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_tools_async_openai_string_arguments() {
    // OpenAI-compatible backend returns arguments as a JSON string.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{"message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"}
                }]
            }, "finish_reason": "tool_calls"}]
        })))
        .mount(&server)
        .await;
    let client =
        OllamaClient::new_openai_compatible(&server.uri(), "test-model", "fake-key").unwrap();
    let outcome = client
        .generate_with_tools_async("weather?", None, &[weather_tool()])
        .await
        .unwrap();
    match outcome {
        super::ChatOutcome::ToolCalls(calls) => {
            assert_eq!(calls[0].arguments, json!({"city": "Paris"}));
        }
        super::ChatOutcome::Text(t) => panic!("expected ToolCalls, got Text({t:?})"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_tools_async_empty_tools_is_plain_text() {
    // With no tools supplied the body carries no `tools` array and the
    // reply is returned as ChatOutcome::Text — parity with generate().
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_partial_json(json!({"stream": false})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message": {"role": "assistant", "content": "plain reply"}, "done_reason": "stop"
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_no_health_check(&server.uri(), "test-model").unwrap();
    let outcome = client
        .generate_with_tools_async("hi", None, &[])
        .await
        .unwrap();
    assert_eq!(outcome, super::ChatOutcome::Text("plain reply".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_tools_async_breaker_open_short_circuits() {
    // Circuit-breaker semantics preserved: an open breaker fast-fails.
    let client = OllamaClient::new_for_testing("test-model");
    for _ in 0..super::CIRCUIT_BREAKER_THRESHOLD {
        client.note_failure();
    }
    let err = client
        .generate_with_tools_async("hi", None, &[weather_tool()])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("circuit breaker open"));
}

// ============ embed_text_async ============

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_happy_path() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "embeddings": [[0.1_f32, 0.2_f32, 0.3_f32]],
        })))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    let v = client
        .embed_text_async("hello", "nomic-embed-text")
        .await
        .unwrap();
    assert_eq!(v.len(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_500_trips_breaker_after_threshold() {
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
        let _ = client.embed_text_async("hello", "m").await;
    }
    assert!(
        client.circuit_breaker_open(),
        "3× 5xx must trip the breaker on embed_text_async"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn embed_text_async_400_does_not_trip_breaker() {
    let server = MockServer::start().await;
    mount_tags_ok(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&server)
        .await;
    let client = OllamaClient::new_with_url_async(&server.uri(), "test-model")
        .await
        .unwrap();
    for _ in 0..(super::CIRCUIT_BREAKER_THRESHOLD + 1) {
        let _ = client.embed_text_async("hello", "m").await;
    }
    assert!(!client.circuit_breaker_open());
}
