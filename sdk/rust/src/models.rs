// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wire DTOs shared across the Memory HTTP API, A2A v1.0.1 client, and SSE push plane.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default namespace when callers omit `namespace` on signed writes.
pub const DEFAULT_NAMESPACE: &str = "global";

/// Default memory kind when callers omit `kind` on signed writes.
pub const DEFAULT_MEMORY_KIND: &str = "observation";

/// A stored memory record returned by the HTTP API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
    /// v1.1.0 (`#10838`): first-class authority origin & sticky taint level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_origin: Option<String>,
    /// v1.1.0 (`#10835`): structured falsifiers attached to the memory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub falsifiers: Vec<Value>,
}

/// Request payload for `POST /api/v1/memories`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreRequest {
    pub title: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
    /// Pre-computed standard-base64 Ed25519 signature (mutually exclusive with `signing_key`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Canonical RFC 3339 UTC (`+00:00`, microsecond-truncated) timestamp signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// v1.1.0 (`#10838`): optional explicit authority origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_origin: Option<String>,
    /// v1.1.0 (`#10835`): optional structured falsifier list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub falsifiers: Vec<Value>,
}

/// Write receipt returned by `POST /api/v1/memories`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoreResponse {
    pub id: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Combined response envelope returned by `GET /api/v1/memories/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryDetail {
    pub memory: Memory,
    #[serde(default)]
    pub links: Vec<MemoryLink>,
}

/// Response envelope returned by `GET /api/v1/links/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LinksResponse {
    #[serde(default)]
    pub links: Vec<MemoryLink>,
}

/// Request payload for `POST /api/v1/recall` matching the live daemon `RecallBody`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecallRequest {
    pub context: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Comma-separated tag filter string matching daemon `RecallBody::tags`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_archived: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verbose_provenance: Option<bool>,
    /// v1.1.0 (`#10839`): return only retracted or superseded claims.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retracted_only: Option<bool>,
}

/// One memory item returned inside [`RecallResponse::memories`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoredMemory {
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(flatten)]
    pub memory: Memory,
}

/// Recall response envelope matching the live daemon (`{"count": N, "memories": [...]}`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RecallResponse {
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub memories: Vec<ScoredMemory>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub truncated: Option<bool>,
    /// v1.1.0 (`#10839`): blind-spot recall coverage envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recall_coverage: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Query parameters for `GET /api/v1/search`.
#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub query: String,
    pub namespace: Option<String>,
    pub limit: Option<usize>,
    pub tier: Option<String>,
}

/// Search response envelope.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    #[serde(default)]
    pub results: Vec<Memory>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Query parameters for `GET /api/v1/memories`.
#[derive(Debug, Clone, Default)]
pub struct ListQuery {
    pub namespace: Option<String>,
    pub tier: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// List response envelope.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ListResponse {
    #[serde(default)]
    pub memories: Vec<Memory>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Memory link returned by `GET /api/v1/links/{id}` and `GET /api/v1/memories/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryLink {
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub relation: Option<String>,
    #[serde(default)]
    pub weight: Option<f64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Request payload for `POST /api/v1/links`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkRequest {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<f64>,
}

/// Response from `GET /api/v1/stats`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    #[serde(default)]
    pub total_memories: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Response from `GET /api/v1/capabilities`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub storage_backend: Option<String>,
    #[serde(default)]
    pub schema_version: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Detached JWS signature entry inside A2A `AgentCard.signatures[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwsSignature {
    /// Base64url-encoded JWS protected header JSON.
    pub protected: String,
    /// Base64url-encoded Ed25519 signature bytes (no padding).
    pub signature: String,
    /// Optional unprotected header (ignored during verification; must not carry key material).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<Value>,
}

/// Google / LF A2A v1.0.1 Agent Card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentCard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Value>,
    #[serde(
        default,
        rename = "supportedInterfaces",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub supported_interfaces: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<JwsSignature>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Standard A2A v1.0.1 `TaskState` values (no custom enum drift).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskState {
    TaskStateUnspecified,
    TaskStateSubmitted,
    TaskStateWorking,
    TaskStateCompleted,
    TaskStateFailed,
    TaskStateCanceled,
    TaskStateInputRequired,
    TaskStateAuthRequired,
    TaskStateRejected,
}

/// Standard A2A v1.0.1 task payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    #[serde(default, rename = "contextId")]
    pub context_id: Option<String>,
    #[serde(default)]
    pub status: Option<Value>,
    #[serde(default)]
    pub history: Vec<Value>,
    #[serde(default)]
    pub artifacts: Vec<Value>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Serialize)]
pub struct JsonRpcRequest<P> {
    pub jsonrpc: &'static str,
    pub id: String,
    pub method: &'static str,
    pub params: P,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct JsonRpcErrorObj {
    pub code: i64,
    pub message: String,
    #[serde(default)]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<Value>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<JsonRpcErrorObj>,
}

/// Event delivered by the resumable SSE push stream (`/api/v1/a2a/stream`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseEvent {
    /// Normal message/task notification frame with monotonic `seq`.
    Message {
        seq: u64,
        event: String,
        data: String,
    },
    /// Synthetic watermark emitted when requested `Last-Event-ID` fell behind retention.
    Lagged {
        seq: Option<u64>,
        min_retained_seq: u64,
        requested_seq: Option<u64>,
        data: String,
    },
}
