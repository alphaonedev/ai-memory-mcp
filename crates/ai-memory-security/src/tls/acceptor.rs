// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::Arc;

use super::{CertPin, PeerBindingAcceptor, serve_rustls_acceptor};

/// Per-request extension injected by [`PeerBindingAcceptor`] on the inbound
/// mTLS `/sync/*` path (#2045 L6). Carries the operator-bound peer identity
/// resolved from the presenting client cert's SHA-256 fingerprint:
///   - `Some(peer_id)` — the fingerprint is bound to exactly this id;
///   - `None` — the fingerprint has NO binding ("legacy" cert): the
///     cross-check degrades to WARN (no `ClientCertPeerId` to enforce).
///
/// Absence of the extension entirely means the request did not arrive over
/// the peer-binding mTLS acceptor (plain HTTP / no binding map configured),
/// so the cross-check is skipped.
#[derive(Debug, Clone)]
pub struct ClientCertPeerId(pub Option<String>);

/// Compute the SHA-384 and SHA-256 DER pins of the leaf client cert on a
/// completed TLS connection and resolve its operator-bound peer-id from
/// `bindings`. `None` when the peer presented no client cert (non-mTLS), the
/// certificate carries no binding, or conflicting SHA-384 vs SHA-256 entries
/// disagree (fail-closed).
pub(super) fn resolve_bound_peer_id(
    peer_certs: Option<&[rustls::pki_types::CertificateDer<'_>]>,
    bindings: &HashMap<CertPin, String>,
) -> Option<String> {
    let leaf = peer_certs?.first()?;
    let pin384 = CertPin::sha384_of_der(leaf.as_ref());
    let pin256 = CertPin::sha256_of_der(leaf.as_ref());
    match (bindings.get(&pin384), bindings.get(&pin256)) {
        (Some(p384), Some(p256)) if p384 != p256 => {
            tracing::error!(
                target: "ai_memory::tls",
                sha384 = %pin384.hex_short(),
                sha256 = %pin256.hex_short(),
                "conflicting SHA-384 and SHA-256 cert-peer bindings for the same client certificate; failing closed"
            );
            None
        }
        (Some(p384), _) => Some(p384.clone()),
        (None, Some(p256)) => Some(p256.clone()),
        (None, None) => None,
    }
}

/// Per-connection `tower` service wrapper that inserts a [`ClientCertPeerId`]
/// extension (#2045 L6, only when a cert-peer-binding map is configured) and
/// a [`crate::mtls_agent_binding::ClientCertAgentBinding`] extension (#8357,
/// only when an agent binding table is active) into every request handled
/// on the connection.
#[derive(Clone)]
pub struct CertExtensionService<S> {
    pub(super) inner: S,
    pub(super) cert_peer_id: ClientCertPeerId,
    pub(super) insert_peer: bool,
    pub(super) cert_agent: Option<crate::mtls_agent_binding::ClientCertAgentBinding>,
}

impl<S> CertExtensionService<S> {
    /// The [`ClientCertPeerId`] this wrapper injects into every request it
    /// serves — the operator-bound peer identity [`PeerBindingAcceptor`]
    /// resolved from the presenting client cert. Read accessor so the
    /// acceptor's post-handshake resolution is assertable end-to-end.
    #[must_use]
    pub fn client_cert_peer_id(&self) -> &ClientCertPeerId {
        &self.cert_peer_id
    }

    /// The certificate-to-agent binding this wrapper injects (#8357);
    /// `None` when no agent binding table is active on the listener.
    #[must_use]
    pub fn client_cert_agent_binding(
        &self,
    ) -> Option<&crate::mtls_agent_binding::ClientCertAgentBinding> {
        self.cert_agent.as_ref()
    }
}

impl<S, B> tower_service::Service<axum::http::Request<B>> for CertExtensionService<S>
where
    S: tower_service::Service<axum::http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: axum::http::Request<B>) -> Self::Future {
        if self.insert_peer {
            req.extensions_mut().insert(self.cert_peer_id.clone());
        }
        if let Some(agent) = &self.cert_agent {
            req.extensions_mut().insert(agent.clone());
        }
        self.inner.call(req)
    }
}

/// Build a [`PeerBindingAcceptor`] carrying the #2045 cert-peer-binding map
/// and/or the #8357 certificate-to-agent binding table. Each extension is
/// injected only when its source is `Some`, so a listener with only one of
/// the two configured behaves exactly as before for the other. Verifier
/// chain + `TCP_NODELAY` are identical to [`serve_rustls_acceptor`].
#[must_use]
pub fn serve_rustls_acceptor_with_bindings(
    config: &axum_server::tls_rustls::RustlsConfig,
    peer_bindings: Option<HashMap<CertPin, String>>,
    agent_table: Option<Arc<crate::mtls_agent_binding::AgentBindingTable>>,
) -> PeerBindingAcceptor {
    PeerBindingAcceptor {
        inner: serve_rustls_acceptor(config),
        bindings: peer_bindings.map(Arc::new),
        agent_table,
    }
}
