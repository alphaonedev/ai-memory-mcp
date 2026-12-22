// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unused_self,
    clippy::unnecessary_wraps,
    clippy::needless_pass_by_value,
    clippy::wildcard_imports,
    clippy::doc_markdown
)]
use super::*;
use serde_json::json;

/// Mock Ollama client for testing without a running Ollama daemon.
/// Returns deterministic, canned responses for each public method.
pub enum MockFailure {
    ModelNotFound,
    Timeout,
    MalformedResponse,
    ApiError(String),
    EmptyResponse,
    NetworkError,
}

pub struct MockOllamaClient {
    pub base_url: String,
    pub model: String,
    pub fail_with: Option<MockFailure>,
}

impl MockOllamaClient {
    /// Create a mock client with the given URL and model name.
    pub fn new_with_url(base_url: &str, model: &str) -> Result<Self> {
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            fail_with: None,
        })
    }

    /// Create a mock client that will fail with the specified failure mode.
    pub fn with_failure(base_url: &str, model: &str, failure: MockFailure) -> Result<Self> {
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            fail_with: Some(failure),
        })
    }

    /// Check if this client is configured to fail
    fn should_fail(&self) -> Option<&MockFailure> {
        self.fail_with.as_ref()
    }

    /// Mock health check — returns false if NetworkError, true otherwise.
    pub fn is_available(&self) -> bool {
        !matches!(self.should_fail(), Some(MockFailure::NetworkError))
    }

    /// Mock `ensure_model` — fails if ModelNotFound or Timeout.
    pub fn ensure_model(&self) -> Result<()> {
        match self.should_fail() {
            Some(MockFailure::ModelNotFound) => Err(anyhow!(
                "Model 'unknown-model' not found in Ollama registry"
            )),
            Some(MockFailure::Timeout) => {
                Err(anyhow!("Failed to list Ollama models: operation timed out"))
            }
            Some(MockFailure::ApiError(msg)) => Err(anyhow!("Ollama pull failed (404): {}", msg)),
            Some(MockFailure::NetworkError) => Err(anyhow!(
                "Failed to pull model from Ollama: connection refused"
            )),
            _ => Ok(()),
        }
    }

    /// Mock `ensure_embed_model` — similar to ensure_model.
    pub fn ensure_embed_model(&self, _model: &str) -> Result<()> {
        match self.should_fail() {
            Some(MockFailure::ModelNotFound) => Err(anyhow!("Embedding model not found")),
            Some(MockFailure::Timeout) => {
                Err(anyhow!("Failed to list Ollama models: operation timed out"))
            }
            Some(MockFailure::ApiError(msg)) => {
                Err(anyhow!("Ollama embed model pull failed (404): {}", msg))
            }
            Some(MockFailure::NetworkError) => Err(anyhow!(
                "Failed to pull embedding model from Ollama: connection refused"
            )),
            _ => Ok(()),
        }
    }

    /// Mock generate — returns errors or deterministic responses based on failure mode.
    pub fn generate(&self, prompt: &str, _system: Option<&str>) -> Result<String> {
        match self.should_fail() {
            Some(MockFailure::Timeout) => {
                return Err(anyhow!("Failed to send chat request: operation timed out"));
            }
            Some(MockFailure::MalformedResponse) => {
                return Err(anyhow!("Failed to parse chat response: invalid JSON"));
            }
            Some(MockFailure::EmptyResponse) => {
                return Err(anyhow!("Missing 'message.content' field in chat output"));
            }
            Some(MockFailure::ApiError(msg)) => {
                return Err(anyhow!("Chat generate failed (500): {}", msg));
            }
            Some(MockFailure::NetworkError) => {
                return Err(anyhow!("Failed to send chat request: connection refused"));
            }
            _ => {}
        }

        // Normal response logic
        if prompt.contains("expand") || prompt.contains("search") {
            Ok("semantic search\nquery terms\nvector retrieval\ninformation retrieval\nsimilarity matching"
                    .to_string())
        } else if prompt.contains("Summarize") {
            Ok("This is a consolidated summary of multiple memories covering key facts and decisions."
                    .to_string())
        } else if prompt.contains("tags") {
            Ok("important\nkey-fact\nstatus-update\ntechnical".to_string())
        } else if prompt.contains("contradict") {
            if prompt.contains("yes") || prompt.contains("true") {
                Ok("yes".to_string())
            } else {
                Ok("no".to_string())
            }
        } else {
            Ok("Mock response for: ".to_string() + &prompt[..prompt.floor_char_boundary(50)])
        }
    }

    /// #1866 (§11.5 B7-FC-1) — mock tool-calling generate. Scripts a
    /// deterministic [`ChatOutcome`] so curator/handler wiring can be
    /// exercised without a live Ollama:
    ///
    /// - failure modes propagate exactly like [`Self::generate`];
    /// - when `tools` is non-empty AND the prompt names a supplied
    ///   tool, returns a [`ChatOutcome::ToolCalls`] echoing that tool
    ///   with `{}` arguments (callers script richer args by prompt);
    /// - otherwise degrades to [`ChatOutcome::Text`] via
    ///   [`Self::generate`] — the no-tool-support fallback path.
    pub fn generate_with_tools(
        &self,
        prompt: &str,
        system: Option<&str>,
        tools: &[ToolDef],
    ) -> Result<ChatOutcome> {
        if let Some(tool) = tools.iter().find(|t| prompt.contains(&t.name)) {
            if self.should_fail().is_none() {
                return Ok(ChatOutcome::ToolCalls(vec![ToolCall {
                    name: tool.name.clone(),
                    arguments: json!({}),
                }]));
            }
        }
        self.generate(prompt, system).map(ChatOutcome::Text)
    }

    /// Mock `expand_query` — returns error or synthetic expansion.
    pub fn expand_query(&self, query: &str) -> Result<Vec<String>> {
        if let Some(failure) = self.should_fail() {
            return Err(match failure {
                MockFailure::Timeout => {
                    anyhow!("Failed to send chat request: operation timed out")
                }
                MockFailure::MalformedResponse => {
                    anyhow!("Failed to parse chat response: invalid JSON")
                }
                MockFailure::ApiError(msg) => anyhow!("Chat generate failed (500): {}", msg),
                _ => anyhow!("Generate failed"),
            });
        }
        let terms: Vec<String> = vec![
            format!("{}-related", query),
            format!("{}-expanded", query),
            "semantic-search".to_string(),
            "vector-expansion".to_string(),
            "query-variants".to_string(),
        ];
        Ok(terms.to_vec())
    }

    /// Mock `summarize_memories` — fails if no memories.
    pub fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
        if memories.is_empty() {
            return Err(anyhow!("Cannot summarize empty memories list"));
        }
        if let Some(failure) = self.should_fail() {
            return Err(match failure {
                MockFailure::Timeout => {
                    anyhow!("Failed to send chat request: operation timed out")
                }
                MockFailure::MalformedResponse => {
                    anyhow!("Failed to parse chat response: invalid JSON")
                }
                MockFailure::ApiError(msg) => anyhow!("Chat generate failed (500): {}", msg),
                _ => anyhow!("Generate failed"),
            });
        }
        let count = memories.len();
        Ok(format!(
            "Summary of {count} memories: consolidated facts and key decisions preserved"
        ))
    }

    /// Mock `auto_tag` — handles special characters and error modes.
    ///
    /// L15: signature mirrors the real client and accepts an optional
    /// `model_override`; the mock ignores it (no upstream call is
    /// made) but the parameter must be accepted for callsite parity.
    pub fn auto_tag(
        &self,
        title: &str,
        _content: &str,
        _model_override: Option<&str>,
    ) -> Result<Vec<String>> {
        if let Some(failure) = self.should_fail() {
            return Err(match failure {
                MockFailure::Timeout => {
                    anyhow!("Failed to send chat request: operation timed out")
                }
                MockFailure::MalformedResponse => {
                    anyhow!("Failed to parse chat response: invalid JSON")
                }
                MockFailure::ApiError(msg) => anyhow!("Chat generate failed (500): {}", msg),
                _ => anyhow!("Generate failed"),
            });
        }
        let tags: Vec<String> = vec![
            "important".to_string(),
            format!("{}-tag", title.split_whitespace().next().unwrap_or("data")),
            "memory".to_string(),
        ];
        Ok(tags)
    }

    /// Mock `embed_text` — returns 768-dim vector or error.
    pub fn embed_text(&self, text: &str, _embed_model: &str) -> Result<Vec<f32>> {
        match self.should_fail() {
            Some(MockFailure::Timeout) => {
                return Err(anyhow!(
                    "Failed to send embed request to Ollama: operation timed out"
                ));
            }
            Some(MockFailure::MalformedResponse) => {
                return Err(anyhow!(
                    "Failed to parse Ollama embed response: invalid JSON"
                ));
            }
            Some(MockFailure::EmptyResponse) => {
                return Err(anyhow!("Missing embeddings in Ollama response"));
            }
            Some(MockFailure::ApiError(msg)) => {
                return Err(anyhow!("Ollama embed failed (500): {}", msg));
            }
            Some(MockFailure::NetworkError) => {
                return Err(anyhow!(
                    "Failed to send embed request to Ollama: connection refused"
                ));
            }
            Some(MockFailure::ModelNotFound) => {
                return Err(anyhow!("Ollama embed failed (404): model not found"));
            }
            _ => {}
        }
        let base_val = (text.len() % 10) as f32 / 100.0;
        let embedding: Vec<f32> = (0..768).map(|i| base_val + (i as f32) * 0.0001).collect();
        Ok(embedding)
    }

    /// Mock `detect_contradiction` — handles yes/no variants and errors.
    pub fn detect_contradiction(&self, mem_a: &str, mem_b: &str) -> Result<bool> {
        if let Some(failure) = self.should_fail() {
            return Err(match failure {
                MockFailure::Timeout => {
                    anyhow!("Failed to send chat request: operation timed out")
                }
                MockFailure::MalformedResponse => {
                    anyhow!("Failed to parse chat response: invalid JSON")
                }
                MockFailure::ApiError(msg) => anyhow!("Chat generate failed (500): {}", msg),
                _ => anyhow!("Generate failed"),
            });
        }
        let combined = format!("{mem_a} {mem_b}").to_lowercase();
        let contradictory_keywords = &["not", "never", "always", "contradiction", "opposite"];
        let count = contradictory_keywords
            .iter()
            .filter(|&&kw| combined.contains(kw))
            .count();
        Ok(count > 1)
    }
}
