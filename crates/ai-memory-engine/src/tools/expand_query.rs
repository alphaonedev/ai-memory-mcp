// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_expand_query` handler.
//!
//! Tier D (LLM-bound) module. The envelope below — input parsing,
//! optional-client gating, error surfacing, response shaping — is
//! deterministically tested at ≥95%. The single `llm.expand_query(...)`
//! call dispatches to `OllamaClient` and is exercised in unit tests
//! via a `wiremock`-backed real client so the parse-then-shape pipeline
//! is verified end-to-end without a running Ollama daemon. Real-LLM
//! semantic quality is validated by the LongMemEval benchmark
//! (see `benchmarks/longmemeval/`); see L0.7-5 playbook §6.

use crate::llm::OllamaClient;
use serde_json::{Value, json};
pub fn handle_expand_query(llm: Option<&OllamaClient>, params: &Value) -> Result<Value, String> {
    let llm = llm.ok_or("query expansion requires smart or autonomous tier (Ollama LLM)")?;
    let query = params["query"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(crate::errors::msg::QUERY_REQUIRED)?;
    // COVERAGE: LLM response variability. The call below produces a
    // String whose content depends on the underlying model. Envelope
    // is tested at ≥95% via wiremock-driven success / error / shape
    // cases below; real-LLM behaviour is validated end-to-end via
    // the LongMemEval benchmark (see `benchmarks/longmemeval/`).
    let terms = llm.expand_query(query).map_err(|e| {
        crate::error_text::mcp_foreign_err("expand_query", crate::error_text::llm(e))
    })?;
    Ok(json!({"original": query, (crate::models::field_names::EXPANDED_TERMS): terms}))
}

// --- D1.5 (#986): per-tool McpTool impl for memory_expand_query ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_expand_query`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ExpandQueryRequest {
    /// Query to expand.
    pub query: String,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_expand_query`.
#[allow(dead_code)]
pub struct ExpandQueryTool;

impl McpTool for ExpandQueryTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_EXPAND_QUERY
    }
    fn description() -> &'static str {
        "LLM-expand a search query into related terms (smart/autonomous tier)."
    }
    fn docs() -> &'static str {
        "LLM query expansion. Smart/autonomous tier."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<ExpandQueryRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_expand_query`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn expand_query_parity_986() {
        let derived = derived_props_for::<ExpandQueryRequest>();
        assert_property_set_parity("memory_expand_query", &derived);
        assert_descriptions_match("memory_expand_query", &derived);
    }

    #[test]
    fn expand_query_tool_metadata_986() {
        assert_eq!(ExpandQueryTool::name(), "memory_expand_query");
        assert_eq!(ExpandQueryTool::family(), "power");
    }
}

// =====================================================================
// L0.7-5 Tier D — envelope unit tests
//
// Strategy: drive the production `OllamaClient` against an in-process
// `wiremock` server that speaks the subset of Ollama's HTTP surface
// (`/api/tags` + `/api/chat`). `OllamaClient` is blocking, so each
// test uses `tokio::task::spawn_blocking` to keep the runtime free.
//
// Determinism: every wiremock response is hard-coded; no clocks, no
// retries, no real network. The 5s health-probe timeout caps the
// worst-case flake on the constructor's `is_available` check.
// =====================================================================
#[cfg(test)]
mod tests {
    use super::handle_expand_query;
    use crate::llm::OllamaClient;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Mount the permissive `/api/tags` health-check responder so
    /// `OllamaClient::new_with_url` returns Ok (it probes /api/tags as
    /// a liveness gate before returning the client).
    async fn mount_tags_ok(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
            .mount(server)
            .await;
    }

    /// Envelope (1/N): missing LLM client → typed error string. This
    /// is the keyword-tier fallthrough — the daemon constructs no
    /// client when the operator is on the keyword / semantic tier.
    #[test]
    fn rejects_when_llm_absent() {
        let err = handle_expand_query(None, &json!({"query": "anything"})).unwrap_err();
        assert!(
            err.contains("smart") || err.contains("autonomous") || err.contains("Ollama"),
            "expected tier-gating error, got: {err}"
        );
    }

    /// Envelope (2/N): missing `query` field → typed error string.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_query_missing() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_expand_query(Some(&client), &json!({}))
                .err()
                .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(err.contains("query"), "expected query-required, got: {err}");
    }

    /// Envelope (3/N): `query` field present but wrong type (not a
    /// string) → typed error. Mirrors the as_str() guard.
    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_when_query_is_not_string() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_expand_query(Some(&client), &json!({"query": 42}))
                .err()
                .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(err.contains("query"), "expected query-required, got: {err}");
    }

    /// Envelope (4/N): happy path — LLM returns three terms newline-
    /// delimited; the envelope must surface them as `expanded_terms`
    /// alongside the unchanged `original` query.
    #[tokio::test(flavor = "multi_thread")]
    async fn success_shapes_expanded_terms() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "alpha\nbeta\ngamma\n"}, "done_reason": "stop",
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let value = tokio::task::spawn_blocking(move || {
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_expand_query(Some(&client), &json!({"query": "neural networks"}))
        })
        .await
        .unwrap()
        .expect("handler should succeed");
        assert_eq!(value["original"], "neural networks");
        let terms = value["expanded_terms"].as_array().unwrap();
        assert_eq!(terms.len(), 3);
        assert_eq!(terms[0], "alpha");
        assert_eq!(terms[1], "beta");
        assert_eq!(terms[2], "gamma");
    }

    /// Envelope (5/N): LLM returns a blank-only body (normal stop, no
    /// content). #8963 — an empty reply is not an answer: the envelope
    /// refuses with the typed `ERR_REPLY_EMPTY` reason instead of
    /// reporting "no expansions" as if the model had said so.
    #[tokio::test(flavor = "multi_thread")]
    async fn blank_response_is_refused_not_empty_terms_8963() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "message": {"content": "\n\n   \n"}, "done_reason": "stop",
            })))
            .mount(&server)
            .await;

        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_expand_query(Some(&client), &json!({"query": "x"}))
        })
        .await
        .unwrap()
        .expect_err("a blank-only reply must be refused (#8963)");
        assert!(
            err.starts_with(crate::llm::ERR_REPLY_EMPTY),
            "expected the typed empty-reply refusal, got: {err}"
        );
    }

    /// Envelope (6/N): LLM 500 → error surfaces through the `?` ladder
    /// as a stringified anyhow error. Tests the `map_err(|e| e.to_string())`
    /// adapter on the LLM call line.
    #[tokio::test(flavor = "multi_thread")]
    async fn surfaces_llm_500_error_through_envelope() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;

        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_expand_query(Some(&client), &json!({"query": "q"}))
                .err()
                .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            err.contains("500") || err.contains("Chat generate failed"),
            "expected upstream error, got: {err}"
        );
    }

    /// Envelope (7/N): LLM returns malformed JSON → error string
    /// reflects the parse failure. Reaches the `parse chat response`
    /// arm in `OllamaClient::generate`.
    #[tokio::test(flavor = "multi_thread")]
    async fn surfaces_llm_malformed_json_error() {
        let server = MockServer::start().await;
        mount_tags_ok(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("{ not valid")
                    .insert_header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON),
            )
            .mount(&server)
            .await;

        let uri = server.uri();
        let err = tokio::task::spawn_blocking(move || {
            let client = OllamaClient::new_with_url(&uri, "test-model").unwrap();
            handle_expand_query(Some(&client), &json!({"query": "q"}))
                .err()
                .unwrap_or_default()
        })
        .await
        .unwrap();
        assert!(
            err.to_lowercase().contains("parse") || err.to_lowercase().contains("json"),
            "expected parse-error, got: {err}"
        );
    }
}
