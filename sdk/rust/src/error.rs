// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for `ai-memory-sdk`.

use thiserror::Error;

/// Error returned by SDK operations.
///
/// Error messages never include API keys, bearer tokens, private key bytes, or
/// signing seeds.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Invalid client configuration or builder input.
    #[error("configuration error: {0}")]
    Config(String),

    /// Invalid caller-supplied request argument.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Transport or HTTP client error.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    /// Server returned an HTTP redirect; refused fail-closed per `#4193`.
    #[error("redirect refused (status {status})")]
    RedirectRefused {
        /// HTTP 3xx status code.
        status: u16,
        /// Redacted target scheme/host hint (query and credentials stripped).
        location: Option<String>,
    },

    /// Server returned a non-2xx HTTP error response.
    #[error("api error (HTTP {status}): {message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Optional machine-readable error code.
        code: Option<String>,
        /// Human-readable server message (truncated, safe for logging).
        message: String,
    },

    /// Ed25519 write-attestation or timestamp canonicalization failure.
    #[error("attestation error: {0}")]
    Attestation(String),

    /// Agent Card JCS canonicalization or detached JWS verification failure.
    #[error("agent card verification error: {0}")]
    AgentCard(String),

    /// JSON-RPC 2.0 error returned by the A2A endpoint.
    #[error("a2a json-rpc error ({code}): {message}")]
    JsonRpc {
        /// JSON-RPC 2.0 / A2A error code.
        code: i64,
        /// Error message.
        message: String,
        /// Optional structured error data.
        data: Option<serde_json::Value>,
    },

    /// SSE stream framing, resume cursor, or reconnect error.
    #[error("sse stream error: {0}")]
    Stream(String),

    /// JSON serialization/deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
