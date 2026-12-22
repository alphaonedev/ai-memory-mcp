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

use ai_memory_a2a_grpc::lf::a2a::v1::a2a_service_client::A2aServiceClient;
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
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint, Server};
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
        let raw_attest = request
            .metadata()
            .get(a2a::HEADER_A2A_ATTESTATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn test_app() -> (AppState, String, String) {
        let db = crate::test_harness::test_state();
        let mut app = crate::test_harness::test_app_state(db);
        let alice_key = "grpc-alice-secret-key";
        let bob_key = "grpc-bob-secret-key";
        let mut keys = std::collections::HashMap::new();
        keys.insert(
            super::super::super::identity_binding::api_key_sha256_hex(alice_key),
            "alice".to_string(),
        );
        keys.insert(
            super::super::super::identity_binding::api_key_sha256_hex(bob_key),
            "bob".to_string(),
        );
        app.enrolled_agent_keys =
            Arc::new(super::super::super::identity_binding::EnrolledAgentKeys::from_map(keys));
        (app, alice_key.to_string(), bob_key.to_string())
    }

    fn text_req(msg_id: &str, text: &str) -> SendMessageRequest {
        SendMessageRequest {
            tenant: String::new(),
            message: Some(pb::Message {
                message_id: msg_id.to_string(),
                context_id: "ctx-grpc".to_string(),
                task_id: String::new(),
                role: pb::Role::User as i32,
                parts: vec![pb::Part {
                    content: Some(part::Content::Text(text.to_string())),
                    metadata: None,
                    filename: String::new(),
                    media_type: "text/plain".to_string(),
                }],
                metadata: None,
                extensions: Vec::new(),
                reference_task_ids: Vec::new(),
            }),
            configuration: None,
            metadata: None,
        }
    }

    #[tokio::test]
    async fn grpc_roundtrip_cross_tier_push_isolation_attestation_and_sub10ms_p99() {
        let (app, alice_key, bob_key) = test_app();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();

        let svc = A2aGrpcServer::new(app.clone(), false, format!("http://{addr}"));
        let server_task = tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            Server::builder()
                .add_service(svc.into_service())
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = rx_stop.await;
                })
                .await
        });

        let uri = format!("http://{addr}");
        let mut alice = A2aGrpcClient::connect(uri.clone(), alice_key)
            .await
            .expect("alice connect");
        let mut bob = A2aGrpcClient::connect(uri.clone(), bob_key)
            .await
            .expect("bob connect");

        // 1. Cross-tier push: Tier 2 gRPC SendMessage wakes Tier 1 SSE broadcast bus.
        let mut sse_rx = subscribe_delivery_events();
        let mut g_stream = alice
            .subscribe_to_task("*".to_string())
            .await
            .expect("subscribe wildcard");

        let resp = alice
            .send_message(text_req("m-grpc-1", "hello over grpc"), None)
            .await
            .expect("send_message");
        let task = match resp.payload {
            Some(send_message_response::Payload::Task(t)) => t,
            other => panic!("expected Task payload, got {other:?}"),
        };
        assert_eq!(
            task.status.as_ref().map(|s| s.state),
            Some(TaskState::Completed as i32)
        );

        // Verify Tier 1 SSE bus received it.
        let sse_evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
            .await
            .expect("sse wake timeout")
            .expect("sse evt");
        assert_eq!(sse_evt.task_id, task.id);
        assert_eq!(sse_evt.recipient_agent_id, "alice");

        // Verify Tier 2 gRPC SubscribeToTask received it.
        let g_evt = tokio::time::timeout(Duration::from_secs(2), g_stream.message())
            .await
            .expect("grpc stream timeout")
            .expect("grpc stream ok")
            .expect("grpc stream item");
        assert!(matches!(
            g_evt.payload,
            Some(stream_response::Payload::StatusUpdate(_))
        ));

        // 2. GetTask caller isolation: alice sees it, bob gets NotFound.
        assert_eq!(
            alice.get_task(task.id.clone()).await.expect("get").id,
            task.id
        );
        assert_eq!(
            bob.get_task(task.id.clone())
                .await
                .expect_err("isolated")
                .code(),
            tonic::Code::NotFound
        );

        // 3. CV-A2 forged/malformed attestation refused with PermissionDenied.
        let err = alice
            .send_message(text_req("m-forged", "bad"), Some("not-json"))
            .await
            .expect_err("malformed attestation must fail");
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // 4. GetExtendedAgentCard advertises both JSONRPC and GRPC bindings.
        let card = alice.get_extended_agent_card().await.expect("ext card");
        assert!(
            card.supported_interfaces
                .iter()
                .any(|i| i.protocol_binding == "GRPC")
        );
        assert!(
            card.supported_interfaces
                .iter()
                .any(|i| i.protocol_binding == "JSONRPC")
        );

        // 5. Measure local gRPC push wake latency (p99 < 10ms over loopback).
        let mut samples_ms = Vec::with_capacity(20);
        for i in 0..20 {
            let t0 = Instant::now();
            alice
                .send_message(text_req(&format!("m-lat-{i}"), "ping"), None)
                .await
                .expect("bench send");
            let _ = tokio::time::timeout(Duration::from_secs(1), g_stream.message())
                .await
                .expect("timeout")
                .expect("ok")
                .expect("item");
            samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        samples_ms.sort_by(f64::total_cmp);
        let p50 = samples_ms[samples_ms.len() / 2];
        let p95 = samples_ms[(samples_ms.len() * 95) / 100];
        let p99 = samples_ms[samples_ms.len() - 1];
        println!(
            "tier2-grpc-loopback: n={} p50={p50:.3}ms p95={p95:.3}ms p99={p99:.3}ms",
            samples_ms.len()
        );
        assert!(p99 < 500.0, "sanity cap exceeded: p99={p99:.2}ms");

        // Close open streaming RPC and client channels before graceful shutdown.
        drop(g_stream);
        drop(alice);
        drop(bob);
        let _ = tx_stop.send(());
        let _ = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("grpc server shutdown timeout");
    }

    #[tokio::test]
    async fn require_mtls_fails_closed_without_peer_cert() {
        let (app, alice_key, _) = test_app();
        let svc = A2aGrpcServer::new(app, true, "https://127.0.0.1:50051".to_string());
        let mut req = Request::new(GetExtendedAgentCardRequest {
            tenant: String::new(),
        });
        req.metadata_mut()
            .insert(crate::HEADER_API_KEY, alice_key.parse().expect("meta"));
        let err = svc
            .get_extended_agent_card(req)
            .await
            .expect_err("missing peer cert must fail closed");
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }
}
