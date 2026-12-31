// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 3B) — rustls mTLS transport helpers for Tier 2 gRPC.
//!
//! Security contract:
//! * Explicitly resolves the active [`crate::tls::TlsProfile`]
//!   (`AI_MEMORY_TLS_PROFILE` / `[tls].profile`) and installs
//!   `crate::tls::tls_crypto_provider_for_profile(profile)` +
//!   `profile.protocol_versions()` on both [`WebPkiClientVerifier`] and
//!   `rustls::ServerConfig` / `rustls::ClientConfig` so Tier 2 gRPC mTLS
//!   strictly honors `cnsa2` (TLS 1.3 + `MLKEM1024` + `TLS_AES_256_GCM_SHA384`),
//!   `interop`, and `classical`, and never panics without a global provider.
//! * [`MtlsIncoming`] drives TLS handshakes concurrently inside a bounded
//!   `tokio::task::JoinSet` (`MAX_CONCURRENT_TLS_HANDSHAKES = 64`) with a strict
//!   per-handshake timeout (`TLS_HANDSHAKE_TIMEOUT = 10s`), absorbing and
//!   logging failed/timed-out handshakes so a slowloris peer cannot stall
//!   `poll_next`.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tonic::transport::server::Connected;

/// Hard upper bound on concurrent in-flight mTLS handshakes per gRPC listener.
pub const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 64;

/// Strict per-connection TLS handshake deadline preventing slowloris stalls.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Verified peer client certificates extracted from a rustls mTLS handshake.
#[derive(Debug, Clone, Default)]
pub struct PeerCertInfo {
    /// DER-encoded peer certificate chain presented during mTLS.
    pub peer_certs_der: Vec<Vec<u8>>,
}

/// Wrapper implementing [`Connected`] for rustls TLS streams so `tonic`
/// exposes [`PeerCertInfo`] on every incoming RPC request.
pub struct MtlsIo {
    inner: TlsStream<TcpStream>,
    peer_certs: PeerCertInfo,
}

impl MtlsIo {
    /// Construct an [`MtlsIo`] capturing peer certificates from `inner`.
    #[must_use]
    pub fn new(inner: TlsStream<TcpStream>) -> Self {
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
/// certificates signed by `client_ca_roots` (ALPN `h2`) using the active
/// [`crate::tls::TlsProfile`] resolved fail-closed via
/// [`crate::tls::resolve_tls_profile`] (never panics without a global provider).
///
/// # Errors
///
/// Returns an error if TLS profile resolution, protocol selection, the client
/// verifier, or certificate/key chain is invalid.
pub fn build_mtls_server_config(
    server_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    server_key: rustls::pki_types::PrivateKeyDer<'static>,
    client_ca_roots: Arc<rustls::RootCertStore>,
) -> anyhow::Result<rustls::ServerConfig> {
    let profile = crate::tls::resolve_tls_profile()?;
    build_mtls_server_config_with_profile(server_certs, server_key, client_ca_roots, profile)
}

/// Build a strict rustls mTLS [`rustls::ServerConfig`] pinned to an explicit
/// [`crate::tls::TlsProfile`] (ALPN `h2`).
///
/// # Errors
///
/// Returns an error if protocol selection, the client verifier, or the
/// certificate/key chain is invalid.
pub fn build_mtls_server_config_with_profile(
    server_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    server_key: rustls::pki_types::PrivateKeyDer<'static>,
    client_ca_roots: Arc<rustls::RootCertStore>,
    profile: crate::tls::TlsProfile,
) -> anyhow::Result<rustls::ServerConfig> {
    let provider = Arc::new(crate::tls::tls_crypto_provider_for_profile(profile));
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        client_ca_roots,
        provider.clone(),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("build mTLS client verifier: {e}"))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .map_err(|e| anyhow::anyhow!("select TLS protocol versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| anyhow::anyhow!("build mTLS server config: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Build a strict rustls mTLS [`rustls::ClientConfig`] verifying the server
/// against `server_ca_roots` and presenting `(client_certs, client_key)`
/// (ALPN `h2`), honoring the active [`crate::tls::TlsProfile`].
///
/// # Errors
///
/// Returns an error if TLS profile resolution, protocol selection, or client
/// cert/key material is invalid.
pub fn build_mtls_client_config(
    client_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    client_key: rustls::pki_types::PrivateKeyDer<'static>,
    server_ca_roots: Arc<rustls::RootCertStore>,
) -> anyhow::Result<rustls::ClientConfig> {
    let profile = crate::tls::resolve_tls_profile()?;
    build_mtls_client_config_with_profile(client_certs, client_key, server_ca_roots, profile)
}

/// Build a strict rustls mTLS [`rustls::ClientConfig`] pinned to an explicit
/// [`crate::tls::TlsProfile`] (ALPN `h2`).
///
/// # Errors
///
/// Returns an error if protocol selection or client cert/key material is
/// invalid.
pub fn build_mtls_client_config_with_profile(
    client_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    client_key: rustls::pki_types::PrivateKeyDer<'static>,
    server_ca_roots: Arc<rustls::RootCertStore>,
    profile: crate::tls::TlsProfile,
) -> anyhow::Result<rustls::ClientConfig> {
    let provider = Arc::new(crate::tls::tls_crypto_provider_for_profile(profile));
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .map_err(|e| anyhow::anyhow!("select TLS protocol versions: {e}"))?
        .with_root_certificates(server_ca_roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| anyhow::anyhow!("build mTLS client config: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Concurrent, bounded, timeout-enforced mTLS accept stream for `tonic`.
pub(super) struct MtlsIncoming {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    max_concurrent: usize,
    handshakes: JoinSet<Option<MtlsIo>>,
}

impl MtlsIncoming {
    pub(super) fn new(listener: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self::with_limits(
            listener,
            acceptor,
            TLS_HANDSHAKE_TIMEOUT,
            MAX_CONCURRENT_TLS_HANDSHAKES,
        )
    }

    pub(super) fn with_limits(
        listener: TcpListener,
        acceptor: TlsAcceptor,
        handshake_timeout: Duration,
        max_concurrent: usize,
    ) -> Self {
        Self {
            listener,
            acceptor,
            handshake_timeout,
            max_concurrent: max_concurrent.max(1),
            handshakes: JoinSet::new(),
        }
    }

    fn spawn_handshake(&mut self, tcp: TcpStream, peer_addr: SocketAddr) {
        let acceptor = self.acceptor.clone();
        let timeout = self.handshake_timeout;
        self.handshakes.spawn(async move {
            match tokio::time::timeout(timeout, acceptor.accept(tcp)).await {
                Ok(Ok(tls)) => Some(MtlsIo::new(tls)),
                Ok(Err(e)) => {
                    tracing::warn!(
                        target: "a2a_grpc",
                        %peer_addr,
                        "mTLS handshake failed (dropped): {e}"
                    );
                    None
                }
                Err(_) => {
                    tracing::warn!(
                        target: "a2a_grpc",
                        %peer_addr,
                        "mTLS handshake timed out after {timeout:?} (dropped)"
                    );
                    None
                }
            }
        });
    }
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}

impl Stream for MtlsIncoming {
    type Item = std::io::Result<MtlsIo>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            // 1. Always drain completed handshakes first so ready TLS sessions
            //    are delivered immediately and slots free up.
            let mut handshake_pending = false;
            while !self.handshakes.is_empty() {
                match self.handshakes.poll_join_next(cx) {
                    Poll::Ready(Some(Ok(Some(io)))) => return Poll::Ready(Some(Ok(io))),
                    Poll::Ready(Some(Ok(None))) => continue,
                    Poll::Ready(Some(Err(join_err))) => {
                        tracing::warn!(
                            target: "a2a_grpc",
                            "mTLS handshake task panicked/cancelled: {join_err}"
                        );
                        continue;
                    }
                    Poll::Ready(None) => break,
                    Poll::Pending => {
                        handshake_pending = true;
                        break;
                    }
                }
            }

            // 2. Accept new TCP connections while below the concurrency cap.
            if self.handshakes.len() < self.max_concurrent {
                match self.listener.poll_accept(cx) {
                    Poll::Ready(Ok((tcp, peer_addr))) => {
                        self.spawn_handshake(tcp, peer_addr);
                        // Loop immediately so the newly spawned task registers its waker.
                        continue;
                    }
                    Poll::Ready(Err(e)) if is_transient_accept_error(&e) => {
                        tracing::warn!(
                            target: "a2a_grpc",
                            "transient TCP accept error (ignored): {e}"
                        );
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // At concurrency cap: wait for an in-flight handshake to complete or time out.
            debug_assert!(handshake_pending);
            return Poll::Pending;
        }
    }
}
