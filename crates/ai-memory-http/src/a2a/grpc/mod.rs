// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 3B) — optional feature-gated (`a2a-grpc`) Tier 2 gRPC
//! server and client wiring over `ai-memory-a2a-grpc`'s offline-generated
//! `lf.a2a.v1.A2AService` bindings.
//!
//! Security & parity contract:
//! * Zero `unsafe`, zero `build.rs`, zero build-time `protoc`.
//! * Enforces rustls mTLS (`WebPkiClientVerifier`, explicit `aws-lc-rs`
//!   provider) via [`build_mtls_server_config`] and [`serve_grpc_mtls`], with
//!   bounded concurrent handshakes and strict 10s per-handshake timeouts.
//! * Enforces explicit decoding/encoding message caps, HTTP/2 concurrency,
//!   keepalive, and request timeout limits on `tonic::transport::Server`.
//! * Authenticates callers via `x-api-key` and enforces CV-A2 attestation over
//!   unambiguous length-prefixed canonical bytes (`message_id`, `context_id`,
//!   `task_id`, `role`, `text`).
//! * Bridges `SendMessage`, `GetTask`, `SubscribeToTask`, and
//!   `GetExtendedAgentCard` onto the shared SAL store and broadcast push bus.

mod client;
mod convert;
mod mtls;

pub use client::{A2aGrpcClient, DEFAULT_GRPC_CONNECT_TIMEOUT, DEFAULT_GRPC_REQUEST_TIMEOUT};
pub use convert::{DeliveryGrpcStream, MAX_FLATTENED_PART_BYTES, MAX_PB_JSON_DEPTH};
pub use mtls::{
    MAX_CONCURRENT_TLS_HANDSHAKES, MtlsIo, PeerCertInfo, TLS_HANDSHAKE_TIMEOUT,
    build_mtls_client_config, build_mtls_server_config,
};

use std::sync::Arc;
use std::time::Duration;

use ai_memory_a2a_grpc::lf::a2a::v1::a2a_service_server::{A2aService, A2aServiceServer};
#[cfg(test)]
use ai_memory_a2a_grpc::lf::a2a::v1::{self as pb, TaskState, part, stream_response};
use ai_memory_a2a_grpc::lf::a2a::v1::{
    AgentCapabilities, AgentCard, AgentInterface, AgentSkill, CancelTaskRequest,
    DeleteTaskPushNotificationConfigRequest, GetExtendedAgentCardRequest,
    GetTaskPushNotificationConfigRequest, GetTaskRequest, ListTaskPushNotificationConfigsRequest,
    ListTaskPushNotificationConfigsResponse, ListTasksRequest, ListTasksResponse,
    SendMessageRequest, SendMessageResponse, SubscribeToTaskRequest, Task,
    TaskPushNotificationConfig, send_message_response,
};
#[cfg(test)]
use convert::pb_value_to_json;
use convert::{flatten_pb_parts, map_a2a_err, role_wire_string, row_to_pb_task};
#[cfg(test)]
use prost_types::{Value as PbValue, value::Kind as PbKind};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::BroadcastStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use super::super::AppState;
use super::{
    a2a_complete_message, store_ops, subscribe_delivery_events, verify_inbound_a2a_attestation,
};
use crate::a2a::{self, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, state};
use crate::storage::a2a_tasks::{A2aHistoryEntry, A2aTaskFilter, A2aTaskRow, A2aTaskUpdate};

/// Maximum decoded/encoded gRPC message frame size (4 MiB).
pub const MAX_GRPC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

const ERR_ID_REQUIRED: &str = "id is required";
const ERR_PUSH_UNSUPPORTED: &str = "push notification configs are not supported";
const ERR_TASK_NOT_FOUND: &str = "task not found";

/// Build the unambiguous length-prefixed canonical attestation preimage for a
/// gRPC `SendMessage` call (includes `message_id`, `context_id`, `task_id`,
/// `role`, and `text` so field boundaries cannot collide).
#[must_use]
pub fn canonical_grpc_attest_payload(
    message_id: &str,
    context_id: &str,
    task_id: &str,
    role: &str,
    text: &str,
) -> Vec<u8> {
    fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    let mut out = Vec::with_capacity(
        message_id.len() + context_id.len() + task_id.len() + role.len() + text.len() + 20,
    );
    push_lp(&mut out, message_id.as_bytes());
    push_lp(&mut out, context_id.as_bytes());
    push_lp(&mut out, task_id.as_bytes());
    push_lp(&mut out, role.as_bytes());
    push_lp(&mut out, text.as_bytes());
    out
}

/// Build a hardened `tonic` [`Server`] with explicit HTTP/2 concurrency,
/// keepalive, and timeout limits.
#[must_use]
pub fn configured_grpc_server_builder() -> Server {
    Server::builder()
        .concurrency_limit_per_connection(64)
        .max_concurrent_streams(Some(64))
        .http2_keepalive_interval(Some(Duration::from_secs(30)))
        .http2_keepalive_timeout(Some(Duration::from_secs(10)))
        .tcp_keepalive(Some(Duration::from_secs(60)))
        .timeout(Duration::from_secs(60))
}

/// Server implementation bridging Tier 2 A2A gRPC RPCs onto the shared SAL and
/// broadcast push plane.
#[derive(Clone)]
pub struct A2aGrpcServer {
    app: AppState,
    require_mtls: bool,
    grpc_advertised_url: String,
}

impl A2aGrpcServer {
    /// Create a new gRPC server handler backed by `app`.
    ///
    /// Set `require_mtls = true` in all non-loopback / production deployments.
    #[must_use]
    pub fn new(app: AppState, require_mtls: bool, grpc_advertised_url: String) -> Self {
        Self {
            app,
            require_mtls,
            grpc_advertised_url,
        }
    }

    /// Wrap this handler in [`A2aServiceServer`] with explicit message size caps.
    #[must_use]
    pub fn into_service(self) -> A2aServiceServer<Self> {
        A2aServiceServer::new(self)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES)
    }

    fn auth_caller<T>(&self, req: &Request<T>) -> Result<String, Status> {
        if self.require_mtls {
            let has_cert = req
                .extensions()
                .get::<PeerCertInfo>()
                .is_some_and(|info| !info.peer_certs_der.is_empty());
            if !has_cert {
                return Err(Status::unauthenticated(
                    "verified mTLS client certificate is required",
                ));
            }
        }
        let token = req
            .metadata()
            .get(crate::HEADER_API_KEY)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("x-api-key metadata is required"))?;
        let digest = super::super::identity_binding::api_key_sha256_hex(token);
        self.app
            .enrolled_agent_keys
            .snapshot()
            .get(&digest)
            .cloned()
            .ok_or_else(|| Status::unauthenticated("a per-agent api key is required"))
    }
}

#[tonic::async_trait]
impl A2aService for A2aGrpcServer {
    async fn send_message(
        &self,
        request: Request<SendMessageRequest>,
    ) -> Result<Response<SendMessageResponse>, Status> {
        let agent = self.auth_caller(&request)?;
        let raw_attest = match request.metadata().get(a2a::HEADER_A2A_ATTESTATION) {
            None => None,
            Some(v) => Some(
                v.to_str()
                    .map_err(|_| {
                        Status::permission_denied(a2a::A2aAttestationError::Malformed.to_string())
                    })?
                    .to_string(),
            ),
        };
        let inner = request.into_inner();
        if let Some(cfg) = inner.configuration.as_ref() {
            if cfg.task_push_notification_config.is_some() {
                return Err(Status::unimplemented(
                    "push notifications are not supported",
                ));
            }
            let _ = a2a::history_length(cfg.history_length).map_err(|e| map_a2a_err(&e))?;
        }
        let msg = inner
            .message
            .ok_or_else(|| Status::invalid_argument("message is required"))?;
        if msg.message_id.is_empty() || msg.message_id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument("message.message_id is required"));
        }
        if msg.task_id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument(
                "message.task_id exceeds max length",
            ));
        }
        if msg.context_id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument(
                "message.context_id exceeds max length",
            ));
        }
        let text = flatten_pb_parts(&msg.parts)?;
        crate::validate::validate_content(&text)
            .map_err(|_| Status::invalid_argument("message text is invalid or too large"))?;
        let recipient_owned: Option<String> = msg
            .metadata
            .as_ref()
            .and_then(|s| {
                s.fields
                    .get("recipient")
                    .or_else(|| s.fields.get("recipient_hint"))
            })
            .and_then(|v| match &v.kind {
                Some(prost_types::value::Kind::StringValue(s)) => {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_string())
                }
                _ => None,
            });
        let recipient = recipient_owned.as_deref().unwrap_or(&agent);
        crate::validate::validate_notify_target(recipient)
            .map_err(|_| Status::invalid_argument("message recipient is invalid"))?;

        let role = role_wire_string(msg.role);
        let att_payload = canonical_grpc_attest_payload(
            &msg.message_id,
            &msg.context_id,
            &msg.task_id,
            role,
            &text,
        );
        let outcome =
            verify_inbound_a2a_attestation(&self.app, &agent, raw_attest.as_deref(), &att_payload)
                .await
                .map_err(|e| Status::permission_denied(e.to_string()))?;

        let now = a2a::now_timestamp();
        let (task_id, context_id) = if msg.task_id.is_empty() {
            let tid = uuid::Uuid::new_v4().to_string();
            let cid = if msg.context_id.is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                msg.context_id.clone()
            };
            let row = A2aTaskRow {
                id: tid.clone(),
                context_id: cid.clone(),
                agent_id: agent.clone(),
                state: state::SUBMITTED.to_string(),
                status_timestamp: now.clone(),
                history: json!([]),
                artifacts: json!([]),
                metadata: json!({"storage": "ai-memory-inbox", "binding": "grpc"}),
                created_at: now.clone(),
                updated_at: now.clone(),
            };
            store_ops::store_insert(&self.app, &row)
                .await
                .map_err(|e| map_a2a_err(&e))?;
            (tid, cid)
        } else {
            let existing = store_ops::store_get(&self.app, &agent, &msg.task_id)
                .await
                .map_err(|e| map_a2a_err(&e))?
                .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
            if state::is_terminal(&existing.state) {
                return Err(Status::failed_precondition("task is already terminal"));
            }
            if !msg.context_id.is_empty() && msg.context_id != existing.context_id {
                return Err(Status::invalid_argument(
                    "message.context_id does not match existing task",
                ));
            }
            (msg.task_id.clone(), existing.context_id)
        };

        let working = A2aTaskUpdate {
            status_timestamp: a2a::now_timestamp(),
            ..A2aTaskUpdate::default()
        };
        let started = store_ops::store_cas(
            &self.app,
            &agent,
            &task_id,
            &state::NON_TERMINAL,
            state::WORKING,
            &working,
        )
        .await
        .map_err(|e| map_a2a_err(&e))?;
        if !started {
            let row = store_ops::store_get(&self.app, &agent, &task_id)
                .await
                .map_err(|e| map_a2a_err(&e))?
                .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
            if row.state != state::COMPLETED {
                let reason = if state::is_terminal(&row.state) {
                    "task transitioned to terminal state concurrently"
                } else {
                    "task changed concurrently"
                };
                return Err(Status::failed_precondition(reason));
            }
        }

        let mut stamp = a2a::system_stamp(&agent, role);
        if recipient != agent {
            stamp.insert("recipient_agent_id".to_string(), json!(recipient));
        }
        stamp.insert(
            a2a::META_A2A_ATTESTATION.to_string(),
            json!(outcome.label()),
        );
        stamp.insert(
            a2a::META_A2A_M13_WEIGHT.to_string(),
            json!(outcome.m13_weight()),
        );
        if let Some(kid) = outcome.kid() {
            stamp.insert(a2a::META_A2A_ATTEST_KID.to_string(), json!(kid));
        }
        if let Some(suite) = outcome.suite() {
            stamp.insert(
                a2a::META_A2A_ATTEST_SUITE.to_string(),
                json!(suite.as_str()),
            );
            stamp.insert(
                crate::models::field_names::ATTEST_LEVEL.to_string(),
                json!(crate::identity::verify::AttestLevel::AgentAttested.as_str()),
            );
        }

        let (memory_id, _pending) = match store_ops::store_message(
            &self.app, &agent, recipient, &text, &stamp,
        )
        .await
        {
            Ok(stored) => stored,
            Err(e) => {
                let failed = A2aTaskUpdate {
                    status_timestamp: a2a::now_timestamp(),
                    ..A2aTaskUpdate::default()
                };
                match store_ops::store_cas(
                    &self.app,
                    &agent,
                    &task_id,
                    &[state::WORKING],
                    state::FAILED,
                    &failed,
                )
                .await
                {
                    Ok(true) => {}
                    Ok(false) => tracing::info!(
                        target: "a2a_grpc",
                        "a2a task {task_id} left WORKING before storage error could mark it failed"
                    ),
                    Err(cas_err) => tracing::warn!(
                        target: "a2a_grpc",
                        "could not mark a2a task failed after storage error: {}",
                        cas_err.message
                    ),
                }
                return Err(map_a2a_err(&e));
            }
        };

        let entry = A2aHistoryEntry {
            message_id: msg.message_id.clone(),
            role: role.to_string(),
            context_id,
            task_id: task_id.clone(),
            memory_id,
        };
        a2a_complete_message(&self.app, &agent, &task_id, entry)
            .await
            .map_err(|e| map_a2a_err(&e))?;

        let delivery = a2a::NewA2aDeliveryEvent {
            message_id: msg.message_id,
            task_id: task_id.clone(),
            recipient_agent_id: recipient.to_string(),
            namespace: crate::inbox_namespace(recipient),
            event_kind: a2a::A2aDeliveryEventKind::MessageDelivered,
            created_at: a2a::now_timestamp(),
        };
        store_ops::record_and_publish_delivery_event(&self.app, &delivery).await;

        let final_row = store_ops::store_get(&self.app, &agent, &task_id)
            .await
            .map_err(|e| map_a2a_err(&e))?
            .ok_or_else(|| Status::internal("completed task disappeared"))?;
        Ok(Response::new(SendMessageResponse {
            payload: Some(send_message_response::Payload::Task(row_to_pb_task(
                &final_row,
            ))),
        }))
    }

    type SendStreamingMessageStream = DeliveryGrpcStream;

    async fn send_streaming_message(
        &self,
        _request: Request<SendMessageRequest>,
    ) -> Result<Response<Self::SendStreamingMessageStream>, Status> {
        Err(Status::unimplemented(
            "SendStreamingMessage is not enabled; use SendMessage + SubscribeToTask",
        ))
    }

    async fn get_task(&self, request: Request<GetTaskRequest>) -> Result<Response<Task>, Status> {
        let agent = self.auth_caller(&request)?;
        let req = request.into_inner();
        if req.id.is_empty() || req.id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument(ERR_ID_REQUIRED));
        }
        let history_len = a2a::history_length(req.history_length).map_err(|e| map_a2a_err(&e))?;
        let row = store_ops::store_get(&self.app, &agent, &req.id)
            .await
            .map_err(|e| map_a2a_err(&e))?
            .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
        let history = super::render_history(&self.app, &agent, &row, history_len)
            .await
            .map_err(|e| map_a2a_err(&e))?;
        Ok(Response::new(convert::row_to_pb_task_with_history(
            &row, history,
        )))
    }

    async fn list_tasks(
        &self,
        request: Request<ListTasksRequest>,
    ) -> Result<Response<ListTasksResponse>, Status> {
        let agent = self.auth_caller(&request)?;
        let req = request.into_inner();
        let history_len = a2a::history_length(req.history_length).map_err(|e| map_a2a_err(&e))?;
        let page_size = match req.page_size {
            None => DEFAULT_PAGE_SIZE,
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|n| *n >= 1)
                .map(|n| n.min(MAX_PAGE_SIZE))
                .ok_or_else(|| Status::invalid_argument("page_size must be at least 1"))?,
        };
        let offset = if req.page_token.is_empty() {
            0
        } else {
            req.page_token
                .parse::<usize>()
                .map_err(|_| Status::invalid_argument("page_token is invalid"))?
        };
        let status_filter = match req.status {
            0 => None,
            1 => Some(state::SUBMITTED.to_string()),
            2 => Some(state::WORKING.to_string()),
            3 => Some(state::COMPLETED.to_string()),
            4 => Some(state::FAILED.to_string()),
            5 => Some(state::CANCELED.to_string()),
            6 => Some(state::INPUT_REQUIRED.to_string()),
            7 => Some(state::REJECTED.to_string()),
            8 => Some(state::AUTH_REQUIRED.to_string()),
            _ => return Err(Status::invalid_argument("unsupported task status filter")),
        };
        let filter = A2aTaskFilter {
            context_id: (!req.context_id.is_empty()).then_some(req.context_id),
            state: status_filter,
            status_timestamp_after: None,
            offset,
            limit: page_size,
        };
        let page = store_ops::store_list(&self.app, &agent, &filter)
            .await
            .map_err(|e| map_a2a_err(&e))?;
        let next = offset.saturating_add(page.rows.len());
        let next_page_token = if next < page.total && !page.rows.is_empty() {
            next.to_string()
        } else {
            String::new()
        };
        let mut tasks = Vec::with_capacity(page.rows.len());
        for row in &page.rows {
            let history = super::render_history(&self.app, &agent, row, history_len)
                .await
                .map_err(|e| map_a2a_err(&e))?;
            tasks.push(convert::row_to_pb_task_with_history(row, history));
        }
        Ok(Response::new(ListTasksResponse {
            tasks,
            next_page_token,
            page_size: i32::try_from(page_size).unwrap_or(i32::MAX),
            total_size: i32::try_from(page.total).unwrap_or(i32::MAX),
        }))
    }

    async fn cancel_task(
        &self,
        request: Request<CancelTaskRequest>,
    ) -> Result<Response<Task>, Status> {
        let agent = self.auth_caller(&request)?;
        let req = request.into_inner();
        if req.id.is_empty() || req.id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument(ERR_ID_REQUIRED));
        }
        let row = store_ops::store_get(&self.app, &agent, &req.id)
            .await
            .map_err(|e| map_a2a_err(&e))?
            .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
        if state::is_terminal(&row.state) {
            return Err(Status::failed_precondition("task is not cancelable"));
        }
        let update = A2aTaskUpdate {
            status_timestamp: a2a::now_timestamp(),
            ..A2aTaskUpdate::default()
        };
        let won = store_ops::store_cas(
            &self.app,
            &agent,
            &req.id,
            &state::NON_TERMINAL,
            state::CANCELED,
            &update,
        )
        .await
        .map_err(|e| map_a2a_err(&e))?;
        if !won {
            return Err(Status::failed_precondition("task is not cancelable"));
        }
        let updated = store_ops::store_get(&self.app, &agent, &req.id)
            .await
            .map_err(|e| map_a2a_err(&e))?
            .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
        Ok(Response::new(row_to_pb_task(&updated)))
    }

    type SubscribeToTaskStream = DeliveryGrpcStream;

    async fn subscribe_to_task(
        &self,
        request: Request<SubscribeToTaskRequest>,
    ) -> Result<Response<Self::SubscribeToTaskStream>, Status> {
        let agent = self.auth_caller(&request)?;
        let task_id = request.into_inner().id;
        if task_id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument("id exceeds max length"));
        }
        let rx = subscribe_delivery_events();
        let task_id_filter = if task_id.is_empty() || task_id == "*" {
            None
        } else {
            let exists = store_ops::store_get(&self.app, &agent, &task_id)
                .await
                .map_err(|e| map_a2a_err(&e))?;
            if exists.is_none() {
                return Err(Status::not_found(ERR_TASK_NOT_FOUND));
            }
            Some(task_id)
        };
        Ok(Response::new(DeliveryGrpcStream {
            inner: BroadcastStream::new(rx),
            subscriber_agent: agent,
            task_id_filter,
        }))
    }

    async fn create_task_push_notification_config(
        &self,
        _request: Request<TaskPushNotificationConfig>,
    ) -> Result<Response<TaskPushNotificationConfig>, Status> {
        Err(Status::unimplemented(ERR_PUSH_UNSUPPORTED))
    }

    async fn get_task_push_notification_config(
        &self,
        _request: Request<GetTaskPushNotificationConfigRequest>,
    ) -> Result<Response<TaskPushNotificationConfig>, Status> {
        Err(Status::unimplemented(ERR_PUSH_UNSUPPORTED))
    }

    async fn list_task_push_notification_configs(
        &self,
        _request: Request<ListTaskPushNotificationConfigsRequest>,
    ) -> Result<Response<ListTaskPushNotificationConfigsResponse>, Status> {
        Err(Status::unimplemented(ERR_PUSH_UNSUPPORTED))
    }

    async fn get_extended_agent_card(
        &self,
        request: Request<GetExtendedAgentCardRequest>,
    ) -> Result<Response<AgentCard>, Status> {
        let _agent = self.auth_caller(&request)?;
        let base = a2a::card_base_url();
        let card = a2a::extended_agent_card(base, vec![super::delivery_stream_skill()])
            .map_err(|e| map_a2a_err(&e))?;
        let mut supported_interfaces: Vec<AgentInterface> = card
            .supported_interfaces
            .into_iter()
            .map(|i| AgentInterface {
                url: i.url,
                protocol_binding: i.protocol_binding,
                tenant: String::new(),
                protocol_version: i.protocol_version,
            })
            .collect();
        supported_interfaces.push(AgentInterface {
            url: self.grpc_advertised_url.clone(),
            protocol_binding: "GRPC".to_string(),
            tenant: String::new(),
            protocol_version: a2a::A2A_PROTOCOL_VERSION.to_string(),
        });
        let skills = card
            .skills
            .into_iter()
            .map(|s| AgentSkill {
                id: s.id,
                name: s.name,
                description: s.description,
                tags: s.tags,
                examples: Vec::new(),
                input_modes: Vec::new(),
                output_modes: Vec::new(),
                security_requirements: Vec::new(),
            })
            .collect();
        Ok(Response::new(AgentCard {
            name: card.name,
            description: card.description,
            supported_interfaces,
            provider: None,
            version: card.version,
            documentation_url: None,
            capabilities: Some(AgentCapabilities {
                streaming: Some(true),
                push_notifications: Some(false),
                extensions: Vec::new(),
                extended_agent_card: Some(true),
            }),
            security_schemes: Default::default(),
            security_requirements: Vec::new(),
            default_input_modes: card.default_input_modes,
            default_output_modes: card.default_output_modes,
            skills,
            signatures: Vec::new(),
            icon_url: None,
        }))
    }

    async fn delete_task_push_notification_config(
        &self,
        _request: Request<DeleteTaskPushNotificationConfigRequest>,
    ) -> Result<Response<()>, Status> {
        Err(Status::unimplemented(ERR_PUSH_UNSUPPORTED))
    }
}

/// Serve [`A2aGrpcServer`] over concurrent, bounded, timeout-enforced rustls
/// mTLS until `shutdown` completes.
///
/// # Errors
///
/// Returns any transport or server error from `tonic`.
pub async fn serve_grpc_mtls<F>(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    service: A2aGrpcServer,
    shutdown: F,
) -> Result<(), tonic::transport::Error>
where
    F: std::future::Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls_config);
    let incoming = mtls::MtlsIncoming::new(listener, acceptor);
    configured_grpc_server_builder()
        .add_service(service.into_service())
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
}

#[cfg(test)]
mod tests;
