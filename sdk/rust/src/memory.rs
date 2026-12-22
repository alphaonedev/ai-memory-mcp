// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Memory HTTP API methods on [`Client`].

use reqwest::Method;
use serde::Serialize;

use crate::attestation::{AgentSigningKey, attestation_fields, canonicalize_created_at};
use crate::client::Client;
use crate::error::SdkError;
use crate::models::{
    Capabilities, DEFAULT_MEMORY_KIND, DEFAULT_NAMESPACE, LinkRequest, ListQuery, ListResponse,
    MemoryLink, RecallRequest, RecallResponse, SearchQuery, SearchResponse, Stats, StoreRequest,
    StoreResponse,
};

impl Client {
    /// Store a memory via `POST /api/v1/memories`.
    ///
    /// When `signing_key` is `Some`, computes the `#626`/`#10040` RFC 8949 §4.2.1
    /// canonical CBOR `SignableWrite` signature and canonical UTC `+00:00`
    /// microsecond-truncated `created_at`.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidInput`] if both `signing_key` and a pre-computed
    /// `signature` are supplied, if `signature` is supplied without `created_at`,
    /// or if a signed write lacks an `agent_id`.
    pub async fn store(
        &self,
        request: &StoreRequest,
        signing_key: Option<&AgentSigningKey>,
    ) -> Result<StoreResponse, SdkError> {
        let mut payload = request.clone();
        if payload.agent_id.is_none()
            && let Some(default_agent) = self.agent_id()
        {
            payload.agent_id = Some(default_agent.to_owned());
        }

        if let Some(key) = signing_key {
            if payload.signature.is_some() {
                return Err(SdkError::InvalidInput(
                    "cannot pass both signing_key and pre-computed signature".into(),
                ));
            }
            let agent_id = payload
                .agent_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    SdkError::InvalidInput(
                        "signed store requires agent_id on request or client".into(),
                    )
                })?;
            let namespace = payload.namespace.as_deref().unwrap_or(DEFAULT_NAMESPACE);
            let kind = payload.kind.as_deref().unwrap_or(DEFAULT_MEMORY_KIND);
            let (ts, sig_b64) = attestation_fields(
                key,
                agent_id,
                namespace,
                &payload.title,
                kind,
                &payload.content,
                payload.created_at.as_deref(),
            )?;
            payload.created_at = Some(ts);
            payload.signature = Some(sig_b64);
        } else if payload.signature.is_some() {
            let raw_ts = payload.created_at.as_deref().ok_or_else(|| {
                SdkError::InvalidInput(
                    "pre-computed signature requires created_at to match signed envelope".into(),
                )
            })?;
            payload.created_at = Some(canonicalize_created_at(raw_ts)?);
        }

        let req = self
            .request(Method::POST, "/api/v1/memories")?
            .json(&payload);
        self.send_json(req).await
    }

    /// Recall relevant memories via `POST /api/v1/recall`.
    ///
    /// Rejects non-finite or negative `min_score` (including `-0.0`) fail-closed
    /// before sending the request (`#10741`).
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidInput`] on invalid `min_score`, or transport/API errors.
    pub async fn recall(&self, request: &RecallRequest) -> Result<RecallResponse, SdkError> {
        if let Some(score) = request.min_score
            && (!score.is_finite() || score < 0.0 || score.to_bits() == (-0.0_f64).to_bits())
        {
            return Err(SdkError::InvalidInput(
                "min_score must be a finite non-negative number (no NaN, Inf, negative, or -0.0)"
                    .into(),
            ));
        }
        let req = self.request(Method::POST, "/api/v1/recall")?.json(request);
        self.send_json(req).await
    }

    /// Fetch a single memory and its visible links via `GET /api/v1/memories/{id}`.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidInput`] on empty/slash-containing `id`, or API/transport errors.
    pub async fn get(&self, id: &str) -> Result<crate::models::MemoryDetail, SdkError> {
        validate_path_segment("id", id)?;
        let req = self.request(Method::GET, &format!("/api/v1/memories/{id}"))?;
        self.send_json(req).await
    }

    /// Full-text search memories via `GET /api/v1/search`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, or deserialization errors.
    pub async fn search(&self, query: &SearchQuery) -> Result<SearchResponse, SdkError> {
        #[derive(Serialize)]
        struct Params<'a> {
            q: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            namespace: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            limit: Option<usize>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tier: Option<&'a str>,
        }
        let params = Params {
            q: &query.query,
            namespace: query.namespace.as_deref(),
            limit: query.limit,
            tier: query.tier.as_deref(),
        };
        let req = self.request(Method::GET, "/api/v1/search")?.query(&params);
        self.send_json(req).await
    }

    /// List memories via `GET /api/v1/memories`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, or deserialization errors.
    pub async fn list(&self, query: &ListQuery) -> Result<ListResponse, SdkError> {
        #[derive(Serialize)]
        struct Params<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            namespace: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tier: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            limit: Option<usize>,
            #[serde(skip_serializing_if = "Option::is_none")]
            offset: Option<usize>,
        }
        let params = Params {
            namespace: query.namespace.as_deref(),
            tier: query.tier.as_deref(),
            limit: query.limit,
            offset: query.offset,
        };
        let req = self
            .request(Method::GET, "/api/v1/memories")?
            .query(&params);
        self.send_json(req).await
    }

    /// Retrieve graph links for a memory via `GET /api/v1/links/{id}` (`{"links":[...]}`).
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidInput`] on invalid `id`, or API/transport errors.
    pub async fn links(&self, id: &str) -> Result<Vec<MemoryLink>, SdkError> {
        validate_path_segment("id", id)?;
        let req = self.request(Method::GET, &format!("/api/v1/links/{id}"))?;
        let resp: crate::models::LinksResponse = self.send_json(req).await?;
        Ok(resp.links)
    }

    /// Create a graph link between two memories via `POST /api/v1/links`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, or deserialization errors.
    pub async fn create_link(&self, request: &LinkRequest) -> Result<MemoryLink, SdkError> {
        let req = self.request(Method::POST, "/api/v1/links")?.json(request);
        self.send_json(req).await
    }

    /// Retrieve server statistics via `GET /api/v1/stats`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, or deserialization errors.
    pub async fn stats(&self) -> Result<Stats, SdkError> {
        let req = self.request(Method::GET, "/api/v1/stats")?;
        self.send_json(req).await
    }

    /// Retrieve server capabilities via `GET /api/v1/capabilities`.
    ///
    /// # Errors
    ///
    /// Returns transport, redirect, API, or deserialization errors.
    pub async fn capabilities(&self) -> Result<Capabilities, SdkError> {
        let req = self.request(Method::GET, "/api/v1/capabilities")?;
        self.send_json(req).await
    }
}

fn validate_path_segment(name: &str, value: &str) -> Result<(), SdkError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
    {
        return Err(SdkError::InvalidInput(format!(
            "{name} must be a single non-empty URL path segment"
        )));
    }
    Ok(())
}
