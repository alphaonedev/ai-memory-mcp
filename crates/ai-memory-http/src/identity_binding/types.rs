// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core HTTP identity-binding types and API-key digest helper (#2044, #8590).

use sha2::{Digest, Sha256};

/// Request headers together with certificate provenance from the TLS acceptor.
///
/// #8590: plain HTTP headers cannot carry trusted certificate identity. This
/// extractor preserves the typed extension through the legacy IDOR/admin gates
/// (ERRORS-09). Constructing it from headers alone supplies no certificate proof.
#[derive(Clone, Debug, Default)]
pub struct IdentityHeaders {
    headers: axum::http::HeaderMap,
    pub(super) cert_agent: Option<String>,
}

impl From<axum::http::HeaderMap> for IdentityHeaders {
    fn from(headers: axum::http::HeaderMap) -> Self {
        Self {
            headers,
            cert_agent: None,
        }
    }
}

impl IdentityHeaders {
    /// Returns `true` when the TLS acceptor attached a verified client-cert agent binding.
    #[must_use]
    pub(crate) fn has_cert_agent(&self) -> bool {
        self.cert_agent.is_some()
    }
}

impl std::ops::Deref for IdentityHeaders {
    type Target = axum::http::HeaderMap;

    fn deref(&self) -> &Self::Target {
        &self.headers
    }
}

impl std::ops::DerefMut for IdentityHeaders {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.headers
    }
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for IdentityHeaders {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let cert_agent = parts
            .extensions
            .get::<crate::mtls_agent_binding::ClientCertAgentBinding>()
            .and_then(crate::mtls_agent_binding::ClientCertAgentBinding::effective_agent_id)
            .map(str::to_owned);
        let headers = axum::http::HeaderMap::from_request_parts(parts, state).await?;
        Ok(Self {
            headers,
            cert_agent,
        })
    }
}

/// The legacy credential-strength category for the HTTP caller's `agent_id`.
///
/// Re-derived per request by [`super::resolve_auth_level`] and consumed by the
/// IDOR/admin gates (via [`super::enforce_sensitive_identity`]). Certificate provenance
/// remains distinct in [`crate::identity::authority::Binding::ClientCert`]; this
/// legacy category records gate eligibility, not the full identity ladder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthLevel {
    /// Self-asserted `X-Agent-Id` only — proven possession of the SHARED
    /// transport credential (or a keyless bind), NOT of this principal. The
    /// spoofable level the #2044 fix distrusts on sensitive paths.
    Claimed,
    /// An active verified client-certificate binding matches this principal,
    /// or the presented `X-API-Key` is an enrolled PER-AGENT key whose
    /// `sha256(token)` resolved to this `agent_id` (`agent_api_keys` table).
    /// Cryptographic-secret possession of this principal.
    KeyAuthenticated,
    /// Reserved — a per-request Ed25519 `SignableWrite` attestation. NOT
    /// produced by this train (#1950 froze the read/mutate request envelope);
    /// the additive `ai-memory/recall-attestation/v1` lands post-v1.0.
    SignatureAttested,
}

impl AuthLevel {
    /// Lowercase wire tag for audit surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::KeyAuthenticated => "key_authenticated",
            Self::SignatureAttested => "signature_attested",
        }
    }

    /// `true` when the level proves cryptographic-secret possession of the
    /// principal (i.e. NOT merely `Claimed`). This is the bar the `enforce`
    /// posture requires on IDOR-sensitive read/mutate + admin paths.
    #[must_use]
    pub fn is_key_bound(self) -> bool {
        matches!(self, Self::KeyAuthenticated | Self::SignatureAttested)
    }
}

/// Lowercase hex `sha256` of an api-key token — the stored `agent_api_keys`
/// lookup key. The raw token is NEVER persisted (only its digest), so a DB read
/// cannot recover the bearer secret.
#[must_use]
pub fn api_key_sha256_hex(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        // `write!` into a `String` is infallible.
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_is_stable_and_hex() {
        let h = api_key_sha256_hex("hunter2");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        // Stable across calls.
        assert_eq!(h, api_key_sha256_hex("hunter2"));
        assert_ne!(h, api_key_sha256_hex("hunter3"));
    }

    #[test]
    fn auth_level_ordering_and_key_bound() {
        assert!(AuthLevel::Claimed < AuthLevel::KeyAuthenticated);
        assert!(AuthLevel::KeyAuthenticated < AuthLevel::SignatureAttested);
        assert!(!AuthLevel::Claimed.is_key_bound());
        assert!(AuthLevel::KeyAuthenticated.is_key_bound());
        assert!(AuthLevel::SignatureAttested.is_key_bound());
    }
}
