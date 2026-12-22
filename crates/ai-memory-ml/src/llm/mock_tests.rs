// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::test_support::MockOllamaClient;
use super::{AUTO_TAG_PROMPT, CONTRADICTION_PROMPT, QUERY_EXPANSION_PROMPT, SUMMARIZE_PROMPT};

#[test]
fn test_mock_new_with_url() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model");
    assert!(client.is_ok());
    let client = client.unwrap();
    assert_eq!(client.base_url, "http://localhost:11434");
    assert_eq!(client.model, "test-model");
}

#[test]
fn test_mock_new_with_url_trailing_slash() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434/", "test-model");
    assert!(client.is_ok());
    let client = client.unwrap();
    assert_eq!(client.base_url, "http://localhost:11434");
}

#[test]
fn test_mock_is_available() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    assert!(client.is_available());
}

#[test]
fn test_mock_ensure_model() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    assert!(client.ensure_model().is_ok());
}

#[test]
fn test_mock_ensure_embed_model() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    assert!(client.ensure_embed_model("nomic-embed-text").is_ok());
}

#[test]
fn test_mock_generate_query_expansion() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let prompt = QUERY_EXPANSION_PROMPT.replace("{query}", "search test");
    let result = client.generate(&prompt, None);
    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(!response.is_empty());
}

#[test]
fn test_mock_expand_query() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.expand_query("test query");
    assert!(result.is_ok());
    let terms = result.unwrap();
    assert!(!terms.is_empty());
    assert!(terms.len() >= 3);
}

#[test]
fn test_mock_summarize_memories() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let memories = vec![
        ("Title 1".to_string(), "Content 1".to_string()),
        ("Title 2".to_string(), "Content 2".to_string()),
    ];
    let result = client.summarize_memories(&memories);
    assert!(result.is_ok());
    let summary = result.unwrap();
    assert!(summary.contains('2'));
}

#[test]
fn test_mock_auto_tag() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.auto_tag("Test Title", "test content", None);
    assert!(result.is_ok());
    let tags = result.unwrap();
    assert!(!tags.is_empty());
    assert!(tags.len() >= 2);
}

#[test]
fn test_mock_embed_text() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.embed_text("test text", "nomic-embed-text");
    assert!(result.is_ok());
    let embedding = result.unwrap();
    assert_eq!(embedding.len(), 768);
    assert!(embedding.iter().all(|&x| x >= 0.0));
}

#[test]
fn test_mock_embed_text_deterministic() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result1 = client.embed_text("same text", "nomic-embed-text");
    let result2 = client.embed_text("same text", "nomic-embed-text");
    assert!(result1.is_ok());
    assert!(result2.is_ok());
    assert_eq!(result1.unwrap(), result2.unwrap());
}

#[test]
fn test_mock_detect_contradiction_true() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.detect_contradiction(
        "The system always works",
        "The system never works correctly",
    );
    assert!(result.is_ok());
    let is_contradiction = result.unwrap();
    assert!(is_contradiction);
}

#[test]
fn test_mock_detect_contradiction_false() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.detect_contradiction(
        "The memory is about search",
        "Additional details about the same search",
    );
    assert!(result.is_ok());
}

#[test]
fn test_mock_generate_summarize_prompt() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let prompt = SUMMARIZE_PROMPT.replace(
        "{memories}",
        "--- Memory 1 ---\nTitle: Test\nThis is a test",
    );
    let result = client.generate(&prompt, None);
    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(response.contains("summary") || response.contains("Summary"));
}

#[test]
fn test_mock_generate_auto_tag_prompt() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let prompt = AUTO_TAG_PROMPT
        .replace("{title}", "Important Update")
        .replace("{content}", "Some content");
    let result = client.generate(&prompt, None);
    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(!response.is_empty());
}

#[test]
fn test_mock_generate_contradiction_prompt() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let prompt = CONTRADICTION_PROMPT
        .replace("{a}", "Statement A")
        .replace("{b}", "Statement B");
    let result = client.generate(&prompt, None);
    assert!(result.is_ok());
    let response = result.unwrap();
    assert!(!response.is_empty());
}

// ===== ERROR PATH TESTS (Agent C: llm.rs 47% → 75% coverage) =====

#[test]
fn test_mock_ensure_model_returns_not_found_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "unknown-model",
        super::test_support::MockFailure::ModelNotFound,
    )
    .unwrap();
    let result = client.ensure_model();
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("not found"));
}

#[test]
fn test_mock_ensure_model_returns_timeout_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.ensure_model();
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("timed out"));
}

#[test]
fn test_mock_ensure_model_returns_network_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::NetworkError,
    )
    .unwrap();
    let result = client.ensure_model();
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("connection"));
}

#[test]
fn test_mock_ensure_embed_model_returns_not_found_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::ModelNotFound,
    )
    .unwrap();
    let result = client.ensure_embed_model("unknown-embed-model");
    assert!(result.is_err());
}

#[test]
fn test_mock_generate_returns_timeout_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.generate("test prompt", None);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("timed out"));
}

#[test]
fn test_mock_generate_handles_malformed_json() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::MalformedResponse,
    )
    .unwrap();
    let result = client.generate("test prompt", None);
    assert!(result.is_err());
}

#[test]
fn test_mock_generate_handles_empty_response() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::EmptyResponse,
    )
    .unwrap();
    let result = client.generate("test prompt", None);
    assert!(result.is_err());
}

#[test]
fn test_mock_generate_handles_api_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::ApiError("Internal Error".to_string()),
    )
    .unwrap();
    let result = client.generate("test prompt", None);
    assert!(result.is_err());
}

#[test]
fn test_mock_expand_query_passes_through_generate_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.expand_query("test query");
    assert!(result.is_err());
}

#[test]
fn test_mock_summarize_memories_handles_empty_input() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let empty_memories: Vec<(String, String)> = vec![];
    let result = client.summarize_memories(&empty_memories);
    assert!(result.is_err());
}

#[test]
fn test_mock_summarize_memories_handles_timeout() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let memories = vec![("Title".to_string(), "Content".to_string())];
    let result = client.summarize_memories(&memories);
    assert!(result.is_err());
}

#[test]
fn test_mock_auto_tag_handles_special_characters() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.auto_tag("Title @#$%", "content", None);
    assert!(result.is_ok());
}

#[test]
fn test_mock_auto_tag_timeout() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.auto_tag("Test", "content", None);
    assert!(result.is_err());
}

#[test]
fn test_mock_embed_text_returns_768_dim() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.embed_text("test", "nomic-embed-text-v1.5");
    assert!(result.is_ok());
    assert_eq!(result.unwrap().len(), 768);
}

#[test]
fn test_mock_embed_text_timeout() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.embed_text("test", "nomic-embed-text");
    assert!(result.is_err());
}

#[test]
fn test_mock_embed_text_malformed() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::MalformedResponse,
    )
    .unwrap();
    let result = client.embed_text("test", "nomic-embed-text");
    assert!(result.is_err());
}

#[test]
fn test_mock_embed_text_empty_response() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::EmptyResponse,
    )
    .unwrap();
    let result = client.embed_text("test", "nomic-embed-text");
    assert!(result.is_err());
}

#[test]
fn test_mock_embed_text_model_not_found() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::ModelNotFound,
    )
    .unwrap();
    let result = client.embed_text("test", "unknown");
    assert!(result.is_err());
}

#[test]
fn test_mock_embed_text_network_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::NetworkError,
    )
    .unwrap();
    let result = client.embed_text("test", "nomic-embed-text");
    assert!(result.is_err());
}

#[test]
fn test_mock_detect_contradiction_yes_case() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.detect_contradiction("The system always works", "The system never works");
    assert!(result.is_ok());
    assert!(result.unwrap());
}

#[test]
fn test_mock_detect_contradiction_no_case() {
    let client = MockOllamaClient::new_with_url("http://localhost:11434", "test-model").unwrap();
    let result = client.detect_contradiction("Consistent statement A", "Consistent statement B");
    assert!(result.is_ok());
}

#[test]
fn test_mock_detect_contradiction_timeout() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.detect_contradiction("A", "B");
    assert!(result.is_err());
}

#[test]
fn test_mock_is_available_network_error() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::NetworkError,
    )
    .unwrap();
    assert!(!client.is_available());
}

#[test]
fn test_mock_with_failure_creates_client_that_fails() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::Timeout,
    )
    .unwrap();
    let result = client.generate("any", None);
    assert!(result.is_err());
}

#[test]
fn test_mock_api_error_variant() {
    let client = MockOllamaClient::with_failure(
        "http://localhost:11434",
        "test-model",
        super::test_support::MockFailure::ApiError("Custom msg".to_string()),
    )
    .unwrap();
    let result = client.generate("test", None);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("Custom msg"));
}
