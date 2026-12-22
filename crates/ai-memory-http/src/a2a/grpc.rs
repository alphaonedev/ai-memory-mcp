// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 3B) — optional feature-gated (`a2a-grpc`) Tier 2 gRPC
//! server and client wiring over `ai-memory-a2a-grpc`'s offline-generated
//! `lf.a2a.v1.A2AService` bindings.
//!
//! Security & parity contract:
//! * Zero `unsafe`, zero `build.rs`, zero build-time `protoc`.
//! * Enforces rustls mTLS (`WebPkiClientVerifier`) via [`build_mtls_server_config`]
//!   and [`serve_grpc_mtls`], attaching [`PeerCertInfo`] on every connection.
//!   When `require_mtls = true`, RPCs lacking a verified client certificate
//!   fail closed with `Status::unauthenticated`.
//! * Authenticates callers identically to HTTP (`x-api-key` metadata hashed and
//!   resolved via `app.enrolled_agent_keys`).
//! * Enforces CV-A2 attestation (`x-a2a-attestation` metadata header via
//!   `ai_memory_a2a::verify_request_attestation`), returning
//!   `Status::permission_denied` on forged, malformed, or missing-when-required
//!   envelopes.
//! * Bridges `SendMessage`, `GetTask`, `SubscribeToTask`, and
//!   `GetExtendedAgentCard` directly into the SAME SAL store and
//!   `tokio::sync::broadcast` push bus ([`super::stream`]) as Tier 1 SSE, so a
//!   gRPC delivery wakes SSE subscribers and vice versa.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[path = "grpc_client.rs"]
mod grpc_client;
pub use grpc_client::A2aGrpcClient;

use ai_memory_a2a_grpc::lf::a2a::v1::a2a_service_server::{A2aService, A2aServiceServer};
use ai_memory_a2a_grpc::lf::a2a::v1::{
    self as pb, AgentCapabilities, AgentCard, AgentInterface, AgentSkill, CancelTaskRequest,
    DeleteTaskPushNotificationConfigRequest, GetExtendedAgentCardRequest,
    GetTaskPushNotificationConfigRequest, GetTaskRequest, ListTaskPushNotificationConfigsRequest,
    ListTaskPushNotificationConfigsResponse, ListTasksRequest, ListTasksResponse,
    SendMessageRequest, SendMessageResponse, StreamResponse, SubscribeToTaskRequest, Task,
    TaskPushNotificationConfig, TaskState, TaskStatus, TaskStatusUpdateEvent, part,
    send_message_response, stream_response,
};
use futures_core::Stream;
use prost_types::{Struct as PbStruct, Timestamp, Value as PbValue, value::Kind as PbKind};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};

use super::super::AppState;
use super::{
    a2a_complete_message, lookup_attestation_key, publish_delivery_event,
    resolve_runtime_attestation_policy, store_ops, subscribe_delivery_events,
};
use crate::a2a::{self, A2aDeliveryEvent, state};
use crate::storage::a2a_tasks::{A2aHistoryEntry, A2aTaskRow, A2aTaskUpdate};

const ERR_ID_REQUIRED: &str = "id is required";
const ERR_PUSH_UNSUPPORTED: &str = "push notification configs are not supported";
const ERR_TASK_NOT_FOUND: &str = "task not found";

/// Verified peer client certificates extracted from a rustls mTLS handshake.
#[derive(Debug, Clone, Default)]
pub struct PeerCertInfo {
    /// DER-encoded peer certificate chain presented during mTLS.
    pub peer_certs_der: Vec<Vec<u8>>,
}

/// Wrapper implementing [`Connected`] for rustls TLS streams so `tonic`
/// exposes [`PeerCertInfo`] on every incoming RPC request.
pub struct MtlsIo {
    inner: TlsStream<tokio::net::TcpStream>,
    peer_certs: PeerCertInfo,
}

impl MtlsIo {
    /// Construct an [`MtlsIo`] capturing peer certificates from `inner`.
    #[must_use]
    pub fn new(inner: TlsStream<tokio::net::TcpStream>) -> Self {
        let (_, conn) = inner.get_ref();
        let peer_certs_der = conn
            .peer_certificates()
            .map(|chain| chain.iter().map(|c| c.as_ref().to_vec()).collect())
            .unwrap_or_default();
        Self {
            inner,
            peer_certs: PeerCertInfo { peer_certs_der },
        }
    }
}

impl Connected for MtlsIo {
    type ConnectInfo = PeerCertInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.peer_certs.clone()
    }
}

impl AsyncRead for MtlsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MtlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Build a strict rustls mTLS [`rustls::ServerConfig`] requiring client
/// certificates signed by `client_ca_roots` (ALPN `h2`).
///
/// # Errors
///
/// Returns an error if the client verifier or certificate/key chain is invalid.
pub fn build_mtls_server_config(
    server_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    server_key: rustls::pki_types::PrivateKeyDer<'static>,
    client_ca_roots: Arc<rustls::RootCertStore>,
) -> anyhow::Result<rustls::ServerConfig> {
    let verifier = rustls::server::WebPkiClientVerifier::builder(client_ca_roots)
        .build()
        .map_err(|e| anyhow::anyhow!("build mTLS client verifier: {e}"))?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| anyhow::anyhow!("build mTLS server config: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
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

    /// Wrap this handler in the generated [`A2aServiceServer`].
    #[must_use]
    pub fn into_service(self) -> A2aServiceServer<Self> {
        A2aServiceServer::new(self)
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

fn map_a2a_err(err: &a2a::A2aError) -> Status {
    match err.http_status {
        400 => Status::invalid_argument(err.message.clone()),
        401 => Status::unauthenticated(err.message.clone()),
        403 => Status::permission_denied(err.message.clone()),
        404 => Status::not_found(err.message.clone()),
        409 => Status::failed_precondition(err.message.clone()),
        _ => Status::internal(err.message.clone()),
    }
}

fn pb_value_to_json(v: &PbValue) -> Value {
    match &v.kind {
        None | Some(PbKind::NullValue(_)) => Value::Null,
        Some(PbKind::NumberValue(n)) => {
            serde_json::Number::from_f64(*n).map_or(Value::Null, Value::Number)
        }
        Some(PbKind::StringValue(s)) => Value::String(s.clone()),
        Some(PbKind::BoolValue(b)) => Value::Bool(*b),
        Some(PbKind::StructValue(s)) => {
            let mut map = serde_json::Map::with_capacity(s.fields.len());
            for (k, val) in &s.fields {
                map.insert(k.clone(), pb_value_to_json(val));
            }
            Value::Object(map)
        }
        Some(PbKind::ListValue(l)) => Value::Array(l.values.iter().map(pb_value_to_json).collect()),
    }
}

fn flatten_pb_parts(parts: &[pb::Part]) -> Result<String, Status> {
    if parts.is_empty() {
        return Err(Status::invalid_argument("message.parts must not be empty"));
    }
    let mut chunks = Vec::with_capacity(parts.len());
    for p in parts {
        match &p.content {
            Some(part::Content::Text(t)) => chunks.push(t.clone()),
            Some(part::Content::Data(d)) => chunks.push(pb_value_to_json(d).to_string()),
            Some(part::Content::Raw(_) | part::Content::Url(_)) => {
                return Err(Status::invalid_argument(
                    "file/raw/url parts are not supported",
                ));
            }
            None => return Err(Status::invalid_argument("empty part content")),
        }
    }
    Ok(chunks.concat())
}

fn role_wire_string(role: i32) -> &'static str {
    match pb::Role::try_from(role).unwrap_or(pb::Role::Unspecified) {
        pb::Role::User => "ROLE_USER",
        pb::Role::Agent => "ROLE_AGENT",
        pb::Role::Unspecified => "ROLE_UNSPECIFIED",
    }
}

fn parse_pb_timestamp(rfc3339: &str) -> Option<Timestamp> {
    let dt = chrono::DateTime::parse_from_rfc3339(rfc3339).ok()?;
    Some(Timestamp {
        seconds: dt.timestamp(),
        nanos: i32::try_from(dt.timestamp_subsec_nanos()).unwrap_or(0),
    })
}

fn state_to_pb(raw: &str) -> i32 {
    match raw {
        state::SUBMITTED => TaskState::Submitted as i32,
        state::WORKING => TaskState::Working as i32,
        state::COMPLETED => TaskState::Completed as i32,
        state::FAILED => TaskState::Failed as i32,
        state::CANCELED => TaskState::Canceled as i32,
        _ => TaskState::Unspecified as i32,
    }
}

fn row_to_pb_task(row: &A2aTaskRow) -> Task {
    Task {
        id: row.id.clone(),
        context_id: row.context_id.clone(),
        status: Some(TaskStatus {
            state: state_to_pb(&row.state),
            message: None,
            timestamp: parse_pb_timestamp(&row.status_timestamp),
        }),
        artifacts: Vec::new(),
        history: Vec::new(),
        metadata: None,
    }
}

fn delivery_event_to_stream_response(evt: &A2aDeliveryEvent) -> StreamResponse {
    let mut fields = BTreeMap::new();
    fields.insert(
        "seq".to_string(),
        PbValue {
            kind: Some(PbKind::StringValue(evt.seq.to_string())),
        },
    );
    fields.insert(
        "message_id".to_string(),
        PbValue {
            kind: Some(PbKind::StringValue(evt.message_id.clone())),
        },
    );
    fields.insert(
        "event_kind".to_string(),
        PbValue {
            kind: Some(PbKind::StringValue(evt.event_kind.clone())),
        },
    );
    fields.insert(
        "namespace".to_string(),
        PbValue {
            kind: Some(PbKind::StringValue(evt.namespace.clone())),
        },
    );
    StreamResponse {
        payload: Some(stream_response::Payload::StatusUpdate(
            TaskStatusUpdateEvent {
                task_id: evt.task_id.clone(),
                context_id: String::new(),
                status: Some(TaskStatus {
                    state: TaskState::Completed as i32,
                    message: None,
                    timestamp: parse_pb_timestamp(&evt.created_at),
                }),
                metadata: Some(PbStruct { fields }),
            },
        )),
    }
}

/// Server-streaming wrapper bridging `tokio::sync::broadcast` delivery events
/// into `tonic::Status`-framed [`StreamResponse`] items with strict recipient
/// and optional task-id filtering.
pub struct DeliveryGrpcStream {
    inner: BroadcastStream<A2aDeliveryEvent>,
    subscriber_agent: String,
    task_id_filter: Option<String>,
}

impl Stream for DeliveryGrpcStream {
    type Item = Result<StreamResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Ok(evt))) => {
                    if evt.recipient_agent_id != self.subscriber_agent {
                        continue;
                    }
                    if let Some(ref tid) = self.task_id_filter
                        && &evt.task_id != tid
                    {
                        continue;
                    }
                    return Poll::Ready(Some(Ok(delivery_event_to_stream_response(&evt))));
                }
                Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(_)))) => {
                    return Poll::Ready(Some(Err(Status::resource_exhausted(
                        "delivery stream lagged; resync via GetTask or inbox",
                    ))));
                }
            }
        }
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
        let msg = request
            .into_inner()
            .message
            .ok_or_else(|| Status::invalid_argument("message is required"))?;
        if msg.message_id.is_empty() || msg.message_id.len() > a2a::MAX_ID_LEN {
            return Err(Status::invalid_argument("message.message_id is required"));
        }
        let text = flatten_pb_parts(&msg.parts)?;
        crate::validate::validate_content(&text)
            .map_err(|_| Status::invalid_argument("message text is invalid or too large"))?;

        // Enforce CV-A2 attestation over deterministic canonical message payload.
        let att_payload = format!("{}|{}|{}", msg.message_id, msg.context_id, text);
        let env = a2a::parse_attestation_header(raw_attest.as_deref())
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        let policy = resolve_runtime_attestation_policy();
        let outcome = a2a::verify_request_attestation(
            policy,
            &agent,
            env.as_ref(),
            att_payload.as_bytes(),
            lookup_attestation_key,
        )
        .map_err(|e| Status::permission_denied(e.to_string()))?;

        let now = a2a::now_timestamp();
        let task_id = if msg.task_id.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            msg.task_id.clone()
        };
        let context_id = if msg.context_id.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            msg.context_id.clone()
        };

        if msg.task_id.is_empty() {
            let row = A2aTaskRow {
                id: task_id.clone(),
                context_id: context_id.clone(),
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
        } else {
            let existing = store_ops::store_get(&self.app, &agent, &task_id)
                .await
                .map_err(|e| map_a2a_err(&e))?
                .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
            if state::is_terminal(&existing.state) {
                return Err(Status::failed_precondition("task is already terminal"));
            }
        }

        let working = A2aTaskUpdate {
            status_timestamp: a2a::now_timestamp(),
            ..A2aTaskUpdate::default()
        };
        let _ = store_ops::store_cas(
            &self.app,
            &agent,
            &task_id,
            &state::NON_TERMINAL,
            state::WORKING,
            &working,
        )
        .await
        .map_err(|e| map_a2a_err(&e))?;

        let role = role_wire_string(msg.role);
        let mut stamp = a2a::system_stamp(&agent, role);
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

        let (memory_id, _pending) = store_ops::store_message(&self.app, &agent, &text, &stamp)
            .await
            .map_err(|e| map_a2a_err(&e))?;

        let entry = A2aHistoryEntry {
            message_id: msg.message_id.clone(),
            role: role.to_string(),
            context_id: context_id.clone(),
            task_id: task_id.clone(),
            memory_id,
        };
        a2a_complete_message(&self.app, &agent, &task_id, entry)
            .await
            .map_err(|e| map_a2a_err(&e))?;

        // Append content-free delivery event and broadcast to BOTH Tier 1 SSE and Tier 2 gRPC.
        let delivery = a2a::NewA2aDeliveryEvent {
            message_id: msg.message_id,
            task_id: task_id.clone(),
            recipient_agent_id: agent.clone(),
            namespace: crate::inbox_namespace(&agent),
            event_kind: a2a::A2aDeliveryEventKind::MessageDelivered,
            created_at: a2a::now_timestamp(),
        };
        if let Ok(evt) = store_ops::store_delivery_append(&self.app, &delivery).await {
            publish_delivery_event(&evt);
        }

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
        let row = store_ops::store_get(&self.app, &agent, &req.id)
            .await
            .map_err(|e| map_a2a_err(&e))?
            .ok_or_else(|| Status::not_found(ERR_TASK_NOT_FOUND))?;
        Ok(Response::new(row_to_pb_task(&row)))
    }

    async fn list_tasks(
        &self,
        _request: Request<ListTasksRequest>,
    ) -> Result<Response<ListTasksResponse>, Status> {
        Err(Status::unimplemented("ListTasks is served on JSON-RPC"))
    }

    async fn cancel_task(
        &self,
        _request: Request<CancelTaskRequest>,
    ) -> Result<Response<Task>, Status> {
        Err(Status::unimplemented("CancelTask is served on JSON-RPC"))
    }

    type SubscribeToTaskStream = DeliveryGrpcStream;

    async fn subscribe_to_task(
        &self,
        request: Request<SubscribeToTaskRequest>,
    ) -> Result<Response<Self::SubscribeToTaskStream>, Status> {
        let agent = self.auth_caller(&request)?;
        let task_id = request.into_inner().id;
        // Subscribe BEFORE any store read so no delivery event is missed.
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

/// Serve [`A2aGrpcServer`] over rustls mTLS until `shutdown` completes.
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
    let incoming = async_stream_incoming(listener, acceptor);
    Server::builder()
        .add_service(service.into_service())
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await
}

struct MtlsIncoming {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    in_flight: Option<Pin<Box<dyn std::future::Future<Output = std::io::Result<MtlsIo>> + Send>>>,
}

impl Stream for MtlsIncoming {
    type Item = std::io::Result<MtlsIo>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            if let Some(fut) = self.in_flight.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(res) => {
                        self.in_flight = None;
                        return Poll::Ready(Some(res));
                    }
                }
            }
            match self.listener.poll_accept(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Ok((tcp, _))) => {
                    let acceptor = self.acceptor.clone();
                    self.in_flight = Some(Box::pin(async move {
                        let tls = acceptor.accept(tcp).await?;
                        Ok(MtlsIo::new(tls))
                    }));
                }
            }
        }
    }
}

fn async_stream_incoming(listener: TcpListener, acceptor: TlsAcceptor) -> MtlsIncoming {
    MtlsIncoming {
        listener,
        acceptor,
        in_flight: None,
    }
}

#[cfg(test)]
#[path = "grpc_tests.rs"]
mod tests;
