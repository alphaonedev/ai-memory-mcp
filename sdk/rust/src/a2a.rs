// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Google / LF A2A v1.0.1 client (JSON-RPC 2.0, signed Agent Card discovery,
//! and resumable Tier 1/3 SSE push stream subscriptions).

use std::collections::BTreeMap;

use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use uuid::Uuid;

use crate::attestation::KEY_OR_DIGEST_LEN;
use crate::client::Client;
use crate::error::SdkError;
use crate::jws::verify_agent_card_signatures;
use crate::models::{AgentCard, JsonRpcRequest, JsonRpcResponse, Task};
use crate::sse::{SseConfig, SseStream};

/// A2A protocol version header name.
pub const A2A_VERSION_HEADER: &str = "a2a-version";

/// Pinned A2A protocol version value.
pub const A2A_VERSION: &str = "1.0";

/// Optional A2A extension negotiation header name.
pub const A2A_EXTENSIONS_HEADER: &str = "a2a-extensions";

/// Well-known public Agent Card path (`CV-A4`).
pub const AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";

/// JSON-RPC 2.0 A2A endpoint path.
pub const A2A_RPC_PATH: &str = "/api/v1/a2a";

/// Resumable Tier 1/3 SSE push stream path (`CV-A3`).
pub const A2A_STREAM_PATH: &str = "/api/v1/a2a/stream";

/// Scoped client for Google/LF A2A v1.0.1 operations.
#[derive(Debug, Clone)]
pub struct A2aClient<'a> {
    client: &'a Client,
    extensions: Vec<String>,
}

impl<'a> A2aClient<'a> {
    pub(crate) const fn new(client: &'a Client) -> Self {
        Self {
            client,
            extensions: Vec::new(),
        }
    }

    /// Attach `A2A-Extensions` header values to outgoing A2A JSON-RPC calls.
    #[must_use]
    pub fn with_extensions(mut self, extensions: &[&str]) -> Self {
        self.extensions = extensions.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Fetch the public Agent Card from `GET /.well-known/agent-card.json`.
    ///
    /// Note: callers MUST prefer [`Self::fetch_and_verify_agent_card`] in production
    /// so detached JWS `EdDSA` signatures are verified fail-closed (`CV-A4`).
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, or JSON deserialization errors.
    pub async fn fetch_agent_card(&self) -> Result<AgentCard, SdkError> {
        let req = self.client.request(Method::GET, AGENT_CARD_PATH)?;
        self.client.send_json(req).await
    }

    /// Fetch `GET /.well-known/agent-card.json` and verify every detached JWS
    /// `EdDSA` signature against `trusted_keys` (`kid -> 32-byte Ed25519 pubkey`).
    ///
    /// Returns the verified card alongside the list of verified `kid` values.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::AgentCard`] on missing signatures, `alg: "none"`,
    /// non-`EdDSA` alg, embedded `jwk`/`jku`/`x5u`/`x5c`, unknown `kid`, floats,
    /// or invalid signature bytes.
    pub async fn fetch_and_verify_agent_card(
        &self,
        trusted_keys: &BTreeMap<String, [u8; KEY_OR_DIGEST_LEN]>,
    ) -> Result<(AgentCard, Vec<String>), SdkError> {
        let card = self.fetch_agent_card().await?;
        let kids = verify_agent_card_signatures(&card, trusted_keys)?;
        Ok((card, kids))
    }

    /// Invoke JSON-RPC 2.0 `GetExtendedAgentCard` on `POST /api/v1/a2a`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, JSON-RPC, or deserialization errors.
    pub async fn get_extended_agent_card(&self) -> Result<AgentCard, SdkError> {
        self.rpc("GetExtendedAgentCard", serde_json::json!({}))
            .await
    }

    /// Invoke JSON-RPC 2.0 `SendMessage` on `POST /api/v1/a2a`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, JSON-RPC, or deserialization errors.
    pub async fn send_message<P: Serialize + Sync>(&self, params: &P) -> Result<Value, SdkError> {
        self.rpc("SendMessage", params).await
    }

    /// Invoke JSON-RPC 2.0 `GetTask` on `POST /api/v1/a2a`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, JSON-RPC, or deserialization errors.
    pub async fn get_task<P: Serialize + Sync>(&self, params: &P) -> Result<Task, SdkError> {
        self.rpc("GetTask", params).await
    }

    /// Invoke JSON-RPC 2.0 `ListTasks` on `POST /api/v1/a2a`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, JSON-RPC, or deserialization errors.
    pub async fn list_tasks<P: Serialize + Sync>(&self, params: &P) -> Result<Value, SdkError> {
        self.rpc("ListTasks", params).await
    }

    /// Invoke JSON-RPC 2.0 `CancelTask` on `POST /api/v1/a2a`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, JSON-RPC, or deserialization errors.
    pub async fn cancel_task<P: Serialize + Sync>(&self, params: &P) -> Result<Task, SdkError> {
        self.rpc("CancelTask", params).await
    }

    /// Open a resumable SSE stream for JSON-RPC 2.0 `SubscribeToTask`.
    ///
    /// Sends `POST /api/v1/a2a` with `A2A-Version: 1.0`, optional `A2A-Extensions`,
    /// `Accept: text/event-stream`, and `Last-Event-ID` on reconnect.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Serialization`] if `params` fails to serialize, or
    /// transport/redirect/API errors if initial connection fails.
    pub async fn subscribe_to_task<P: Serialize>(
        &self,
        params: &P,
        config: SseConfig,
    ) -> Result<SseStream, SdkError> {
        let envelope = JsonRpcRequest {
            jsonrpc: "2.0",
            id: Uuid::new_v4().to_string(),
            method: "SubscribeToTask",
            params,
        };
        let body = serde_json::to_value(envelope)?;
        let mut headers = Vec::with_capacity(2);
        headers.push((A2A_VERSION_HEADER.to_owned(), A2A_VERSION.to_owned()));
        if !self.extensions.is_empty() {
            headers.push((A2A_EXTENSIONS_HEADER.to_owned(), self.extensions.join(",")));
        }
        SseStream::connect_post(
            self.client.clone(),
            A2A_RPC_PATH.to_owned(),
            body,
            headers,
            config,
        )
        .await
    }

    /// Open the resumable Tier 1/3 push stream at `GET /api/v1/a2a/stream`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, or API errors if initial connection fails.
    pub async fn watch_stream(&self, config: SseConfig) -> Result<SseStream, SdkError> {
        SseStream::connect(self.client.clone(), A2A_STREAM_PATH.to_owned(), config).await
    }

    /// Send a raw JSON-RPC 2.0 method call to `POST /api/v1/a2a`.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::JsonRpc`] if the response carries a JSON-RPC `error`
    /// object or omits `result`.
    pub async fn rpc<P, R>(&self, method: &'static str, params: P) -> Result<R, SdkError>
    where
        P: Serialize + Sync,
        R: DeserializeOwned,
    {
        let envelope = JsonRpcRequest {
            jsonrpc: "2.0",
            id: Uuid::new_v4().to_string(),
            method,
            params,
        };
        let mut req = self
            .client
            .request(Method::POST, A2A_RPC_PATH)?
            .header(A2A_VERSION_HEADER, A2A_VERSION);
        if !self.extensions.is_empty() {
            req = req.header(A2A_EXTENSIONS_HEADER, self.extensions.join(","));
        }
        let req = req.json(&envelope);
        let rpc_resp: JsonRpcResponse = self.client.send_json(req).await?;
        if rpc_resp.jsonrpc != "2.0" {
            return Err(SdkError::JsonRpc {
                code: -32600,
                message: format!("unexpected jsonrpc version '{}'", rpc_resp.jsonrpc),
                data: None,
            });
        }
        if let Some(err) = rpc_resp.error {
            return Err(SdkError::JsonRpc {
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }
        let result = rpc_resp.result.ok_or_else(|| SdkError::JsonRpc {
            code: -32603,
            message: "JSON-RPC response contained neither result nor error".into(),
            data: None,
        })?;
        let decoded = serde_json::from_value(result)?;
        Ok(decoded)
    }
}
