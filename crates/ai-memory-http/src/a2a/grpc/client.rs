// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 3B) — hardened Tier 2 gRPC client with real rustls
//! mTLS transport, `#4193` non-loopback plaintext refusal, explicit timeouts,
//! and `Zeroizing<String>` + redacted `Debug` for `api_key`.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use ai_memory_a2a_grpc::lf::a2a::v1::a2a_service_client::A2aServiceClient;
use ai_memory_a2a_grpc::lf::a2a::v1::{
    AgentCard, CancelTaskRequest, GetExtendedAgentCardRequest, GetTaskRequest, ListTasksRequest,
    ListTasksResponse, SendMessageRequest, SendMessageResponse, StreamResponse,
    SubscribeToTaskRequest, Task,
};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::transport::{Channel, Endpoint, Uri};
use tonic::{Request, Status};
use tower::service_fn;
use zeroize::Zeroizing;

use super::MAX_GRPC_MESSAGE_BYTES;
use crate::a2a;

/// Default TCP/TLS connect timeout for Tier 2 gRPC clients.
pub const DEFAULT_GRPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default RPC timeout for unary Tier 2 gRPC calls.
pub const DEFAULT_GRPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn validate_client_uri(raw: &str, has_tls_config: bool) -> anyhow::Result<Uri> {
    let trimmed = raw.trim();
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        anyhow::bail!("gRPC URI must not contain control characters or whitespace");
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid gRPC URI: {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("");
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("gRPC URI must include a host authority"))?;
    if authority.as_str().contains('@') {
        anyhow::bail!("gRPC URI must not contain embedded userinfo");
    }
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("gRPC URI must include a host"))?;
    match scheme {
        "https" => {
            if !has_tls_config {
                anyhow::bail!("https:// gRPC URI requires connect_mtls with rustls ClientConfig");
            }
        }
        "http" => {
            // #4193: plaintext HTTP/2 is strictly restricted to loopback dev/test.
            if !is_loopback_host(host) {
                anyhow::bail!(
                    "plaintext http:// gRPC is refused for non-loopback host '{host}'; use https:// with mTLS (#4193)"
                );
            }
        }
        other => {
            anyhow::bail!("unsupported gRPC URI scheme '{other}' (expected https or loopback http)")
        }
    }
    Ok(uri)
}

/// Thin Tier 2 gRPC client attaching `x-api-key` (stored zeroized and redacted
/// in `Debug`) and optional `x-a2a-attestation` metadata on every RPC.
#[derive(Clone)]
pub struct A2aGrpcClient {
    inner: A2aServiceClient<Channel>,
    api_key: Zeroizing<String>,
}

impl fmt::Debug for A2aGrpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("A2aGrpcClient")
            .field("api_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl A2aGrpcClient {
    fn wrap(channel: Channel, api_key: String) -> Self {
        let inner = A2aServiceClient::new(channel)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        Self {
            inner,
            api_key: Zeroizing::new(api_key),
        }
    }

    /// Connect to a **loopback** plaintext `http://` gRPC endpoint (dev/test).
    ///
    /// Non-loopback plaintext `http://` and unconfigured `https://` URIs are
    /// refused fail-closed (`#4193`); use [`Self::connect_mtls`] for TLS/mTLS.
    ///
    /// # Errors
    ///
    /// Returns any URI policy, parse, or TCP/HTTP2 connect error.
    pub async fn connect(uri: String, api_key: String) -> anyhow::Result<Self> {
        let parsed = validate_client_uri(&uri, false)?;
        let channel = Endpoint::from(parsed)
            .connect_timeout(DEFAULT_GRPC_CONNECT_TIMEOUT)
            .timeout(DEFAULT_GRPC_REQUEST_TIMEOUT)
            .connect()
            .await?;
        Ok(Self::wrap(channel, api_key))
    }

    /// Connect to an `https://` Tier 2 gRPC endpoint over real `tokio-rustls`
    /// mTLS using `tls_config` (built via [`super::build_mtls_client_config`]).
    ///
    /// # Errors
    ///
    /// Returns any URI policy, DNS/TCP, TLS handshake, or HTTP/2 connect error.
    pub async fn connect_mtls(
        uri: String,
        api_key: String,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
    ) -> anyhow::Result<Self> {
        let parsed = validate_client_uri(&uri, true)?;
        if parsed.scheme_str() != Some("https") {
            anyhow::bail!("connect_mtls requires an https:// URI");
        }
        let host = parsed
            .host()
            .ok_or_else(|| anyhow::anyhow!("gRPC URI missing host"))?
            .to_string();
        let port = parsed.port_u16().unwrap_or(443);
        let addr_str = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let connector = TlsConnector::from(tls_config);
        let endpoint = Endpoint::from(parsed)
            .connect_timeout(DEFAULT_GRPC_CONNECT_TIMEOUT)
            .timeout(DEFAULT_GRPC_REQUEST_TIMEOUT);
        let channel = endpoint
            .connect_with_connector(service_fn(move |_uri: Uri| {
                let addr_str = addr_str.clone();
                let connector = connector.clone();
                let server_name = server_name.clone();
                async move {
                    let tcp = TcpStream::connect(&addr_str).await?;
                    let tls = connector.connect(server_name, tcp).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(tls))
                }
            }))
            .await?;
        Ok(Self::wrap(channel, api_key))
    }

    fn apply_auth(&self, meta: &mut MetadataMap, attestation: Option<&str>) -> Result<(), Status> {
        let val: MetadataValue<_> = self
            .api_key
            .as_str()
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

    /// List caller-owned tasks via gRPC `ListTasks`.
    ///
    /// # Errors
    ///
    /// Returns any gRPC `Status` error.
    pub async fn list_tasks(&mut self, req: ListTasksRequest) -> Result<ListTasksResponse, Status> {
        let mut r = Request::new(req);
        self.apply_auth(r.metadata_mut(), None)?;
        Ok(self.inner.list_tasks(r).await?.into_inner())
    }

    /// Cancel a non-terminal caller-owned task via gRPC `CancelTask`.
    ///
    /// # Errors
    ///
    /// Returns any gRPC `Status` error.
    pub async fn cancel_task(&mut self, id: String) -> Result<Task, Status> {
        let mut r = Request::new(CancelTaskRequest {
            tenant: String::new(),
            id,
            metadata: None,
        });
        self.apply_auth(r.metadata_mut(), None)?;
        Ok(self.inner.cancel_task(r).await?.into_inner())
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
