// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 3B) — thin Tier 2 gRPC client extracted from `grpc.rs`.

use ai_memory_a2a_grpc::lf::a2a::v1::a2a_service_client::A2aServiceClient;
use ai_memory_a2a_grpc::lf::a2a::v1::{
    AgentCard, GetExtendedAgentCardRequest, GetTaskRequest, SendMessageRequest,
    SendMessageResponse, StreamResponse, SubscribeToTaskRequest, Task,
};
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

use crate::a2a;

/// Thin Tier 2 gRPC client attaching `x-api-key` and optional
/// `x-a2a-attestation` metadata on every RPC.
#[derive(Clone)]
pub struct A2aGrpcClient {
    inner: A2aServiceClient<Channel>,
    api_key: String,
}

impl A2aGrpcClient {
    /// Connect to a gRPC endpoint URI (use `https://` with rustls mTLS in prod).
    ///
    /// # Errors
    ///
    /// Returns any endpoint parse or TCP/HTTP2 connect error.
    pub async fn connect(uri: String, api_key: String) -> anyhow::Result<Self> {
        let channel = Endpoint::from_shared(uri)?.connect().await?;
        Ok(Self {
            inner: A2aServiceClient::new(channel),
            api_key,
        })
    }

    fn apply_auth(&self, meta: &mut MetadataMap, attestation: Option<&str>) -> Result<(), Status> {
        let val: MetadataValue<_> = self
            .api_key
            .parse()
            .map_err(|_| Status::invalid_argument("invalid api key metadata"))?;
        meta.insert(crate::HEADER_API_KEY, val);
        if let Some(att) = attestation {
            let av: MetadataValue<_> = att
                .parse()
                .map_err(|_| Status::invalid_argument("invalid attestation metadata"))?;
            meta.insert(a2a::HEADER_A2A_ATTESTATION, av);
        }
        Ok(())
    }

    /// Send a message via gRPC `SendMessage`.
    ///
    /// # Errors
    ///
    /// Returns any gRPC `Status` error.
    pub async fn send_message(
        &mut self,
        req: SendMessageRequest,
        attestation: Option<&str>,
    ) -> Result<SendMessageResponse, Status> {
        let mut r = Request::new(req);
        self.apply_auth(r.metadata_mut(), attestation)?;
        Ok(self.inner.send_message(r).await?.into_inner())
    }

    /// Fetch a task via gRPC `GetTask`.
    ///
    /// # Errors
    ///
    /// Returns any gRPC `Status` error.
    pub async fn get_task(&mut self, id: String) -> Result<Task, Status> {
        let mut r = Request::new(GetTaskRequest {
            tenant: String::new(),
            id,
            history_length: None,
        });
        self.apply_auth(r.metadata_mut(), None)?;
        Ok(self.inner.get_task(r).await?.into_inner())
    }

    /// Subscribe to delivery updates via gRPC `SubscribeToTask`.
    ///
    /// # Errors
    ///
    /// Returns any gRPC `Status` error.
    pub async fn subscribe_to_task(
        &mut self,
        id: String,
    ) -> Result<tonic::codec::Streaming<StreamResponse>, Status> {
        let mut r = Request::new(SubscribeToTaskRequest {
            tenant: String::new(),
            id,
        });
        self.apply_auth(r.metadata_mut(), None)?;
        Ok(self.inner.subscribe_to_task(r).await?.into_inner())
    }

    /// Fetch the extended Agent Card via gRPC `GetExtendedAgentCard`.
    ///
    /// # Errors
    ///
    /// Returns any gRPC `Status` error.
    pub async fn get_extended_agent_card(&mut self) -> Result<AgentCard, Status> {
        let mut r = Request::new(GetExtendedAgentCardRequest {
            tenant: String::new(),
        });
        self.apply_auth(r.metadata_mut(), None)?;
        Ok(self.inner.get_extended_agent_card(r).await?.into_inner())
    }
}
