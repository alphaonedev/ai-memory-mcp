// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Standalone first-party Rust SDK for `ai-memory` (`CV-A6`, `#10813`).
//!
//! Features:
//! - `#4193`-hardened HTTPS/mTLS [`Client`] (`rustls`, `.no_proxy()`, no redirects).
//! - Memory HTTP API (`store` with Ed25519 canonical CBOR attestation, `recall`,
//!   `get`, `search`, `list`, `links`, `create_link`, `stats`, `capabilities`).
//! - Google/LF A2A v1.0.1 JSON-RPC 2.0 client (`SendMessage`, `GetTask`, `ListTasks`,
//!   `CancelTask`, `SubscribeToTask`, `GetExtendedAgentCard`).
//! - Signed `/.well-known/agent-card.json` discovery with strict detached-JWS
//!   `EdDSA` verification over integer-only RFC 8785 JCS (`CV-A4`).
//! - Resumable Tier 1/3 SSE push stream subscriber with `Last-Event-ID` cursor
//!   recovery and synthetic `lagged` watermark handling (`CV-A3`).

pub mod a2a;
pub mod attestation;
pub mod client;
pub mod error;
pub mod jws;
pub mod memory;
pub mod models;
pub mod sse;

pub use a2a::{
    A2A_EXTENSIONS_HEADER, A2A_RPC_PATH, A2A_STREAM_PATH, A2A_VERSION, A2A_VERSION_HEADER,
    A2aClient, AGENT_CARD_PATH,
};
pub use attestation::{
    AgentSigningKey, DOMAIN_SEPARATION_TAG, KEY_OR_DIGEST_LEN, attestation_fields,
    canonical_cbor_write, canonicalize_created_at, content_sha256, rfc3339_now, verify_signature,
};
pub use client::{
    Client, ClientBuilder, DEFAULT_TIMEOUT, MAX_ERROR_BODY_BYTES, MAX_JSON_BODY_BYTES, SecretBytes,
    SecretString,
};
pub use error::SdkError;
pub use jws::{
    agent_card_signing_payload, jcs_canonicalize, parse_json_no_duplicate_keys,
    sign_agent_card_detached, verify_agent_card_bytes, verify_agent_card_signatures,
};
pub use models::{
    AgentCard, Capabilities, DEFAULT_MEMORY_KIND, DEFAULT_NAMESPACE, JsonRpcErrorObj,
    JsonRpcRequest, JsonRpcResponse, JwsSignature, LinkRequest, LinksResponse, ListQuery,
    ListResponse, Memory, MemoryDetail, MemoryLink, RecallRequest, RecallResponse, ScoredMemory,
    SearchQuery, SearchResponse, SseEvent, Stats, StoreRequest, StoreResponse, Task, TaskState,
};
pub use sse::{SseConfig, SseParser, SseStream};
