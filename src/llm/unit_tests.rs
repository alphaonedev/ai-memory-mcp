// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn test_prompt_templates_have_placeholders() {
    assert!(QUERY_EXPANSION_PROMPT.contains("{query}"));
    assert!(SUMMARIZE_PROMPT.contains("{memories}"));
    assert!(AUTO_TAG_PROMPT.contains("{title}"));
    assert!(AUTO_TAG_PROMPT.contains("{content}"));
    assert!(CONTRADICTION_PROMPT.contains("{a}"));
    assert!(CONTRADICTION_PROMPT.contains("{b}"));
}

/// F-L1 — the hardened prompt must carry BOTH discriminator clauses so a
/// weak local model is instructed to answer "no" for a pure temporal
/// supersession and for a different-subject pair even when the
/// subject-overlap pre-check passes the pair through.
#[test]
fn contradiction_prompt_carries_discriminator_clauses_fl1() {
    let lowered = CONTRADICTION_PROMPT.to_lowercase();
    assert!(
        lowered.contains("temporal update"),
        "prompt must carry the temporal-update discriminator clause"
    );
    assert!(
        lowered.contains("different subjects"),
        "prompt must carry the different-subject discriminator clause"
    );
    assert!(
        lowered.contains("same subject"),
        "prompt must require same-subject for a contradiction"
    );
}

/// F-L1 — a pair about DIFFERENT subjects shares no meaningful token, so
/// the pre-check short-circuits to `false` (no LLM call). This is the
/// primary spurious-edge class the guard suppresses.
#[test]
fn shares_subject_token_fl1_different_subjects_short_circuit() {
    assert!(
        !shares_subject_token(
            "The database migration completed successfully",
            "The frontend build pipeline failed"
        ),
        "different-subject pair must NOT share a subject token"
    );
}

/// F-L1 — a temporal-update pair describes the SAME subject at different
/// times, so it DOES share a subject token and MUST pass through to the
/// LLM (which the hardened prompt then instructs to answer "no"). The
/// pre-check is lexical only; the temporal discrimination is the prompt's
/// job, so over-suppressing here would be wrong.
#[test]
fn shares_subject_token_fl1_temporal_update_passes_through() {
    assert!(
        shares_subject_token("The server was down last night", "The server is up now"),
        "temporal-update pair shares subject 'server' and must reach the LLM"
    );
}

/// F-L1 — the genuine-contradiction control MUST still pass through to the
/// LLM (the guard must not over-suppress real contradictions).
#[test]
fn shares_subject_token_fl1_genuine_contradiction_passes_through() {
    assert!(
        shares_subject_token(
            "The API endpoint returns status 200",
            "The API endpoint returns status 500"
        ),
        "genuine contradiction shares 'api'/'endpoint'/'returns' and must reach the LLM"
    );
}

/// F-L1 — overlap on stopwords/negations alone must NOT pass a pair
/// through: two unrelated statements both containing "not"/"the"/"is"
/// share no *subject*, only noise.
#[test]
fn shares_subject_token_fl1_stopword_only_overlap_suppressed() {
    assert!(
        !shares_subject_token("The cat is not here", "The dog is not there"),
        "stopword/negation overlap must not count as a shared subject"
    );
}

/// F-L1 — subject overlap is case-insensitive so a capitalised vs.
/// lowercased mention of the same subject still passes through.
#[test]
fn shares_subject_token_fl1_case_insensitive() {
    assert!(
        shares_subject_token("Postgres is fast", "postgres is slow"),
        "case-different mentions of 'postgres' must share the subject"
    );
}

/// F-L1 — degenerate inputs (no discriminating tokens on a side) must NOT
/// be suppressed: the guard leans conservative and lets the LLM decide,
/// preserving the historical behaviour for tiny/degenerate inputs (the
/// existing `detect_contradiction("a", "b")` wiremock tests rely on this).
#[test]
fn shares_subject_token_fl1_degenerate_inputs_pass_through() {
    assert!(
        shares_subject_token("a", "b"),
        "single-char inputs pass through"
    );
    assert!(
        shares_subject_token("", "the server is up"),
        "empty side passes through"
    );
    assert!(
        shares_subject_token("the is a", "server crashed"),
        "all-stopword side passes through"
    );
}

#[test]
fn test_default_url() {
    assert_eq!(DEFAULT_OLLAMA_URL, "http://localhost:11434");
}

/// #1603 — batched `/embeddings` parse: in-order, out-of-order via
/// `index`, and positional fallback when `index` is absent.
#[test]
fn parse_openai_embeddings_batch_orders_by_index_1603() {
    let body = serde_json::json!({"data": [
        {"index": 1, "embedding": [2.0, 2.0]},
        {"index": 0, "embedding": [1.0, 1.0]},
    ]});
    let out = parse_openai_embeddings_batch(&body, 2).expect("parse");
    assert_eq!(out, vec![vec![1.0, 1.0], vec![2.0, 2.0]]);

    let no_index = serde_json::json!({"data": [
        {"embedding": [1.0]},
        {"embedding": [2.0]},
    ]});
    let out = parse_openai_embeddings_batch(&no_index, 2).expect("positional parse");
    assert_eq!(out, vec![vec![1.0], vec![2.0]]);
}

/// #1603 — misaligned/malformed batched responses must fail loudly
/// (count mismatch, duplicate index, out-of-range index, missing
/// embedding, empty vector) rather than mis-pair texts and vectors.
#[test]
fn parse_openai_embeddings_batch_rejects_malformed_1603() {
    let short = serde_json::json!({"data": [{"index": 0, "embedding": [1.0]}]});
    assert!(
        parse_openai_embeddings_batch(&short, 2).is_err(),
        "count mismatch"
    );

    let dup = serde_json::json!({"data": [
        {"index": 0, "embedding": [1.0]},
        {"index": 0, "embedding": [2.0]},
    ]});
    assert!(
        parse_openai_embeddings_batch(&dup, 2).is_err(),
        "duplicate index"
    );

    let oob = serde_json::json!({"data": [
        {"index": 0, "embedding": [1.0]},
        {"index": 9, "embedding": [2.0]},
    ]});
    assert!(
        parse_openai_embeddings_batch(&oob, 2).is_err(),
        "out-of-range index"
    );

    let missing = serde_json::json!({"data": [{"index": 0}]});
    assert!(
        parse_openai_embeddings_batch(&missing, 1).is_err(),
        "missing embedding"
    );

    let empty = serde_json::json!({"data": [{"index": 0, "embedding": []}]});
    assert!(
        parse_openai_embeddings_batch(&empty, 1).is_err(),
        "empty vector"
    );

    let no_data = serde_json::json!({"object": "list"});
    assert!(
        parse_openai_embeddings_batch(&no_data, 1).is_err(),
        "missing data"
    );
}

/// v0.7.0 #1067 + #1113 — per-alias default base URL pin. Walks
/// every vendor alias the LLM client advertises and asserts
/// `default_base_url_for_alias` returns the documented host: 12
/// vendor aliases (vLLM included) plus two unrecognised controls.
#[test]
fn default_base_url_for_alias_covers_all_12_aliases_1067() {
    let cases: &[(&str, Option<&str>)] = &[
        ("openai", Some("https://api.openai.com/v1")),
        ("xai", Some("https://api.x.ai/v1")),
        ("anthropic", Some("https://api.anthropic.com/v1")),
        (
            "gemini",
            Some("https://generativelanguage.googleapis.com/v1beta/openai"),
        ),
        ("mistral", Some("https://api.mistral.ai/v1")),
        ("groq", Some("https://api.groq.com/openai/v1")),
        ("together", Some("https://api.together.xyz/v1")),
        ("cerebras", Some("https://api.cerebras.ai/v1")),
        ("openrouter", Some("https://openrouter.ai/api/v1")),
        ("fireworks", Some("https://api.fireworks.ai/inference/v1")),
        ("lmstudio", Some("http://localhost:1234/v1")),
        (BACKEND_VLLM, Some("http://localhost:8000/v1")),
        ("openai-compatible", None),
        ("totally-unknown-vendor", None),
    ];
    for (alias, expected) in cases {
        let got = default_base_url_for_alias(alias);
        assert_eq!(
            got, *expected,
            "#1067: alias `{alias}` must resolve to {expected:?}; got {got:?}"
        );
    }
}

/// v0.7.0 #1067 + #1113 — per-alias API-key env var preference list.
#[test]
fn alias_api_key_env_vars_per_alias_pins_1067() {
    let cases: &[(&str, &[&str])] = &[
        ("openai", &["OPENAI_API_KEY"]),
        ("xai", &["XAI_API_KEY"]),
        ("anthropic", &["ANTHROPIC_API_KEY"]),
        ("gemini", &["GEMINI_API_KEY", "GOOGLE_API_KEY"]),
        ("mistral", &["MISTRAL_API_KEY"]),
        ("groq", &["GROQ_API_KEY"]),
        ("together", &["TOGETHER_API_KEY"]),
        ("cerebras", &["CEREBRAS_API_KEY"]),
        ("openrouter", &["OPENROUTER_API_KEY"]),
        ("fireworks", &["FIREWORKS_API_KEY"]),
        (BACKEND_OLLAMA, &[]),
        ("lmstudio", &[]),
        (BACKEND_VLLM, &[]),
        ("openai-compatible", &[]),
        ("totally-unknown-vendor", &[]),
    ];
    for (alias, expected) in cases {
        let got = alias_api_key_env_vars(alias);
        assert_eq!(
            got, *expected,
            "#1067: alias `{alias}` env-var preference list must be {expected:?}; got {got:?}"
        );
    }
}

#[test]
fn provider_label_distinguishes_ollama_and_openai_compatible() {
    let ollama = OllamaClient::new_with_url_no_health_check("http://127.0.0.1:11434", "gemma4:e4b")
        .expect("ollama client builds");
    assert_eq!(ollama.provider_label(), BACKEND_OLLAMA);

    let compat = OllamaClient::new_openai_compatible(
        "https://api.example.invalid/v1",
        "model-test",
        "placeholder",
    )
    .expect("openai-compatible client builds");
    assert_eq!(compat.provider_label(), BACKEND_OPENAI_COMPATIBLE);
}

#[tokio::test(flavor = "multi_thread")]
async fn generate_with_body_async_covers_success_http_error_parse_error_and_breaker() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = json!({"model": "gemma4:e4b", "prompt": "hi", "stream": false});

    // 1. Happy path: 200 OK complete reply.
    let ok_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "response": "ok-reply",
            "done": true,
            "done_reason": "stop"
        })))
        .mount(&ok_server)
        .await;
    let ok_client = OllamaClient::new_with_url_no_health_check(&ok_server.uri(), "gemma4:e4b")
        .expect("client builds");
    let reply = ok_client
        .generate_with_body_async(&body)
        .await
        .expect("200 complete reply succeeds");
    assert_eq!(reply, "ok-reply");

    // 2. Invalid JSON parse error path.
    let bad_json_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{not-json"))
        .mount(&bad_json_server)
        .await;
    let bad_json_client =
        OllamaClient::new_with_url_no_health_check(&bad_json_server.uri(), "gemma4:e4b")
            .expect("client builds");
    assert!(
        bad_json_client
            .generate_with_body_async(&body)
            .await
            .is_err(),
        "malformed JSON must return Err"
    );

    // 3. HTTP 500 server-error path opens circuit breaker after threshold failures.
    let err_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/generate"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&err_server)
        .await;
    let err_client = OllamaClient::new_with_url_no_health_check(&err_server.uri(), "gemma4:e4b")
        .expect("client builds");
    for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
        assert!(
            err_client.generate_with_body_async(&body).await.is_err(),
            "HTTP 500 must return Err"
        );
    }
    let breaker_err = err_client
        .generate_with_body_async(&body)
        .await
        .expect_err("open circuit breaker must fast-fail")
        .to_string();
    assert!(
        breaker_err.contains("circuit breaker open"),
        "expected open-breaker error, got: {breaker_err}"
    );
}
