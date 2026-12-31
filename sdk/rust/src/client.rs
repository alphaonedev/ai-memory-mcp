// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTPS/mTLS HTTP client and builder enforcing `#4193` SSRF/proxy/redirect hygiene.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use futures_util::StreamExt as _;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Certificate, Identity, Method, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use url::Url;
use zeroize::ZeroizeOnDrop;

use crate::a2a::A2aClient;
use crate::error::SdkError;

/// Default per-request HTTP timeout (also used as `connect_timeout`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum error response body bytes retained in [`SdkError::Api`].
pub const MAX_ERROR_BODY_BYTES: usize = 1024;

/// Maximum 2xx JSON response body bytes buffered by streaming reads (`SDK-S5`/`C5`).
pub const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Owned secret string that is zeroized on drop and always redacted in `Debug`.
#[derive(Clone, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Wrap a secret string value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: value.into(),
        }
    }

    pub(crate) fn expose(&self) -> &str {
        &self.inner
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// Owned secret byte buffer (e.g., mTLS client identity PEM) zeroized on drop
/// and always redacted in `Debug` (`SDK-S4`/`M3`).
#[derive(Clone, ZeroizeOnDrop)]
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Wrap sensitive bytes.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            inner: bytes.into(),
        }
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.inner
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// First-party `ai-memory` HTTP client.
///
/// Always constructed via [`ClientBuilder`], which enforces:
/// - `rustls` TLS only (zero `native-tls` or `system-proxy`).
/// - `.no_proxy()` (ignores `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`).
/// - `.redirect(Policy::none())` (all 3xx responses fail closed with [`SdkError::RedirectRefused`]).
/// - HTTPS by default (`http://` permitted only for explicit loopback opt-in).
/// - `connect_timeout` only on the shared client (`SDK-S6`), so long-lived SSE
///   streams are not killed at 30 s while non-streaming requests carry per-request
///   `.timeout(timeout)`.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base_url: Url,
    api_key: Option<SecretString>,
    bearer_token: Option<SecretString>,
    agent_id: Option<String>,
    request_timeout: Duration,
    default_headers: HeaderMap,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url.as_str())
            .field("has_api_key", &self.api_key.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("agent_id", &self.agent_id)
            .field("timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Start configuring a new [`Client`] targeting `base_url`.
    #[must_use]
    pub fn builder(base_url: impl Into<String>) -> ClientBuilder {
        ClientBuilder::new(base_url)
    }

    /// Return the normalized base URL configured for this client.
    #[must_use]
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Return the default `agent_id` sent as `X-Agent-Id`, if configured.
    #[must_use]
    pub fn agent_id(&self) -> Option<&str> {
        self.agent_id.as_deref()
    }

    /// Obtain a lightweight handle for Google/LF A2A v1.0.1 and SSE stream operations.
    #[must_use]
    pub const fn a2a(&self) -> A2aClient<'_> {
        A2aClient::new(self)
    }

    /// Build a [`RequestBuilder`] rooted at `base_url` with auth and default headers attached.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::InvalidInput`] if `path` cannot be joined or escapes
    /// `base_url`'s origin or path prefix (`SDK-C4`).
    pub(crate) fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, SdkError> {
        let url = self.join_same_origin(path)?;
        let mut req = self.http.request(method, url);
        if !self.default_headers.is_empty() {
            req = req.headers(self.default_headers.clone());
        }
        if let Some(key) = &self.api_key {
            req = req.header("x-api-key", key.expose());
        }
        if let Some(token) = &self.bearer_token {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose()));
        }
        if let Some(agent_id) = &self.agent_id {
            req = req.header("x-agent-id", agent_id.as_str());
        }
        Ok(req)
    }

    fn join_same_origin(&self, path: &str) -> Result<Url, SdkError> {
        if !path.starts_with('/') {
            return Err(SdkError::InvalidInput(format!(
                "request path must start with '/': {path}"
            )));
        }
        if path.starts_with("//") {
            return Err(SdkError::InvalidInput(
                "protocol-relative request paths are forbidden".into(),
            ));
        }
        // Strip leading `/` so Url::join appends beneath any base_url path prefix
        // (e.g., `https://host/prefix/` + `api/v1/stats` -> `https://host/prefix/api/v1/stats`).
        let rel = path.trim_start_matches('/');
        let joined = self
            .base_url
            .join(rel)
            .map_err(|e| SdkError::InvalidInput(format!("invalid request path: {e}")))?;
        if joined.origin() != self.base_url.origin() {
            return Err(SdkError::InvalidInput(
                "request path escaped configured base_url origin".into(),
            ));
        }
        if !joined.path().starts_with(self.base_url.path()) {
            return Err(SdkError::InvalidInput(
                "request path escaped configured base_url path prefix".into(),
            ));
        }
        Ok(joined)
    }

    /// Send a non-streaming request with per-request `.timeout(self.timeout)`,
    /// failing closed on 3xx redirects and non-2xx statuses (reading error bodies
    /// via bounded streaming chunks, `SDK-S5`/`SDK-S6`).
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::RedirectRefused`] for any 3xx response and
    /// [`SdkError::Api`] for any other non-2xx status.
    pub(crate) async fn send_checked(&self, req: RequestBuilder) -> Result<Response, SdkError> {
        self.send_checked_inner(req.timeout(self.request_timeout)).await
    }

    /// Send a streaming request (e.g., SSE) without imposing the per-request read
    /// timeout so idle long-lived streams are not torn down after 30 s (`SDK-S6`).
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::RedirectRefused`] for any 3xx response and
    /// [`SdkError::Api`] for any other non-2xx status.
    pub(crate) async fn send_stream_checked(
        &self,
        req: RequestBuilder,
    ) -> Result<Response, SdkError> {
        self.send_checked_inner(req).await
    }

    async fn send_checked_inner(&self, req: RequestBuilder) -> Result<Response, SdkError> {
        let resp = req.send().await?;
        let status = resp.status();
        if status.is_redirection() {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(redact_redirect_location);
            return Err(SdkError::RedirectRefused {
                status: status.as_u16(),
                location,
            });
        }
        if !status.is_success() {
            let status_code = status.as_u16();
            let raw_bytes = read_error_body_truncated(resp, MAX_ERROR_BODY_BYTES).await;
            let text = String::from_utf8_lossy(&raw_bytes);
            let (code, message) = parse_api_error(&text, status_code);
            return Err(SdkError::Api {
                status: status_code,
                code,
                message,
            });
        }
        Ok(resp)
    }

    /// Send a non-streaming request, verify 2xx / non-redirect status, and read
    /// up to `max_bytes` using bounded streaming chunks (`SDK-S5`/`C5`).
    ///
    /// # Errors
    ///
    /// Propagates transport, redirect, API, or size-limit errors.
    pub(crate) async fn send_bytes_bounded(
        &self,
        req: RequestBuilder,
        max_bytes: usize,
    ) -> Result<Vec<u8>, SdkError> {
        let resp = self.send_checked(req).await?;
        read_body_bounded(resp, max_bytes).await
    }

    /// Send `req`, verify 2xx / non-redirect status, read at most
    /// [`MAX_JSON_BODY_BYTES`] via streaming chunks, and decode JSON into `T`.
    ///
    /// # Errors
    ///
    /// Propagates transport, redirect, API, size-limit, and JSON deserialization errors.
    pub(crate) async fn send_json<T: DeserializeOwned>(
        &self,
        req: RequestBuilder,
    ) -> Result<T, SdkError> {
        let bytes = self.send_bytes_bounded(req, MAX_JSON_BODY_BYTES).await?;
        let decoded = serde_json::from_slice(&bytes)?;
        Ok(decoded)
    }
}

async fn read_body_bounded(resp: Response, max_bytes: usize) -> Result<Vec<u8>, SdkError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > max_bytes)
    {
        return Err(SdkError::Stream(format!(
            "response body exceeded {max_bytes}-byte limit"
        )));
    }
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SdkError::Stream(format!(
                "response body exceeded {max_bytes}-byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn read_error_body_truncated(resp: Response, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(Ok(chunk)) = stream.next().await {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= max_bytes {
            break;
        }
    }
    out
}

/// Builder for [`Client`].
pub struct ClientBuilder {
    base_url: String,
    api_key: Option<SecretString>,
    bearer_token: Option<SecretString>,
    agent_id: Option<String>,
    ca_cert_pem: Option<Vec<u8>>,
    client_identity_pem: Option<SecretBytes>,
    request_timeout: Duration,
    allow_http_loopback: bool,
    default_headers: HeaderMap,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("base_url", &self.base_url)
            .field("has_api_key", &self.api_key.is_some())
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("agent_id", &self.agent_id)
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("has_client_identity", &self.client_identity_pem.is_some())
            .field("timeout", &self.request_timeout)
            .field("allow_http_loopback", &self.allow_http_loopback)
            .finish_non_exhaustive()
    }
}

impl ClientBuilder {
    /// Create a new builder targeting `base_url`.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: None,
            bearer_token: None,
            agent_id: None,
            ca_cert_pem: None,
            client_identity_pem: None,
            request_timeout: DEFAULT_TIMEOUT,
            allow_http_loopback: false,
            default_headers: HeaderMap::new(),
        }
    }

    /// Authenticate requests with `X-API-Key`.
    #[must_use]
    pub fn api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(SecretString::new(key));
        self
    }

    /// Authenticate requests with `Authorization: Bearer <token>`.
    #[must_use]
    pub fn bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(SecretString::new(token));
        self
    }

    /// Attach a default `X-Agent-Id` header and fallback `agent_id` for signed writes.
    #[must_use]
    pub fn agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }

    /// Pin an additional root CA certificate (PEM bytes) for HTTPS/mTLS validation.
    #[must_use]
    pub fn ca_cert_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.ca_cert_pem = Some(pem.into());
        self
    }

    /// Provide a client TLS identity (combined cert + private key PEM bytes) for mTLS.
    /// Stored inside [`SecretBytes`] so private key bytes are zeroized on drop (`SDK-S4`).
    #[must_use]
    pub fn client_identity_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_identity_pem = Some(SecretBytes::new(pem));
        self
    }

    /// Override the per-request timeout for non-streaming calls and TCP/TLS connect
    /// (defaults to 30 s). Does not cap long-lived SSE stream lifetimes (`SDK-S6`).
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Permit plaintext `http://` strictly for loopback hosts (`localhost`, `127.0.0.1`, `::1`).
    ///
    /// Non-loopback `http://` URLs are always rejected fail-closed.
    #[must_use]
    pub const fn allow_http_loopback(mut self, allow: bool) -> Self {
        self.allow_http_loopback = allow;
        self
    }

    /// Attach a validated default HTTP header to every request.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Config`] if `name` or `value` is not a valid HTTP header.
    pub fn default_header(mut self, name: &str, value: &str) -> Result<Self, SdkError> {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| SdkError::Config(format!("invalid header name '{name}'")))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|_| SdkError::Config(format!("invalid header value for '{name}'")))?;
        self.default_headers.insert(header_name, header_value);
        Ok(self)
    }

    /// Validate configuration and build a `#4193`-hardened [`Client`].
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Config`] on invalid URL, disallowed `http://` scheme,
    /// embedded URL credentials, invalid/duplicate auth headers, malformed PEM
    /// material, or TLS setup failure.
    pub fn build(self) -> Result<Client, SdkError> {
        let mut parsed = Url::parse(self.base_url.trim())
            .map_err(|e| SdkError::Config(format!("invalid base_url: {e}")))?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SdkError::Config(
                "embedded credentials in base_url are forbidden".into(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(SdkError::Config(
                "base_url must not contain query or fragment components".into(),
            ));
        }

        match parsed.scheme() {
            "https" => {}
            "http" => {
                if !self.allow_http_loopback || !is_loopback_url(&parsed) {
                    return Err(SdkError::Config(
                        "plaintext http:// is forbidden (enable allow_http_loopback only for localhost/127.0.0.1/::1)".into(),
                    ));
                }
            }
            other => {
                return Err(SdkError::Config(format!(
                    "unsupported base_url scheme '{other}'; only https:// (or loopback http://) is allowed"
                )));
            }
        }

        // Normalize trailing slash so Url::join keeps prefix paths intact.
        if !parsed.path().ends_with('/') {
            let normalized = format!("{}/", parsed.path());
            parsed.set_path(&normalized);
        }

        // SDK-M2: validate auth headers strictly at build() and forbid duplicates via default_header.
        if let Some(ref key) = self.api_key {
            if key.expose().trim().is_empty() {
                return Err(SdkError::Config("api_key must not be blank".into()));
            }
            HeaderValue::from_str(key.expose()).map_err(|_| {
                SdkError::Config("api_key contains invalid HTTP header bytes".into())
            })?;
            if self.default_headers.contains_key("x-api-key") {
                return Err(SdkError::Config(
                    "duplicate x-api-key header configured via both api_key() and default_header()"
                        .into(),
                ));
            }
        }
        if let Some(ref tok) = self.bearer_token {
            if tok.expose().trim().is_empty() {
                return Err(SdkError::Config("bearer_token must not be blank".into()));
            }
            let auth_val = format!("Bearer {}", tok.expose());
            HeaderValue::from_str(&auth_val).map_err(|_| {
                SdkError::Config("bearer_token contains invalid HTTP header bytes".into())
            })?;
            if self.default_headers.contains_key(AUTHORIZATION) {
                return Err(SdkError::Config(
                    "duplicate authorization header configured via both bearer_token() and default_header()"
                        .into(),
                ));
            }
        }
        if let Some(ref agent_id) = self.agent_id {
            HeaderValue::from_str(agent_id).map_err(|_| {
                SdkError::Config("agent_id contains invalid HTTP header bytes".into())
            })?;
            if self.default_headers.contains_key("x-agent-id") {
                return Err(SdkError::Config(
                    "duplicate x-agent-id header configured via both agent_id() and default_header()"
                        .into(),
                ));
            }
        }

        // SDK-S6: only connect_timeout is client-wide; read timeout is applied per
        // non-streaming request so SSE streams remain open indefinitely.
        let mut http_builder = reqwest::Client::builder()
            .use_rustls_tls()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(self.request_timeout);

        if let Some(ca_pem) = self.ca_cert_pem {
            let certs = Certificate::from_pem_bundle(&ca_pem)
                .map_err(|e| SdkError::Config(format!("invalid ca_cert_pem: {e}")))?;
            if certs.is_empty() {
                return Err(SdkError::Config(
                    "ca_cert_pem contained no PEM certificates".into(),
                ));
            }
            for cert in certs {
                http_builder = http_builder.add_root_certificate(cert);
            }
        }

        if let Some(identity_pem) = self.client_identity_pem {
            let identity = Identity::from_pem(identity_pem.expose())
                .map_err(|e| SdkError::Config(format!("invalid client_identity_pem: {e}")))?;
            http_builder = http_builder.identity(identity);
        }

        let http = http_builder
            .build()
            .map_err(|e| SdkError::Config(format!("failed to build HTTP client: {e}")))?;

        Ok(Client {
            http,
            base_url: parsed,
            api_key: self.api_key,
            bearer_token: self.bearer_token,
            agent_id: self.agent_id,
            request_timeout: self.request_timeout,
            default_headers: self.default_headers,
        })
    }
}

fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn redact_redirect_location(raw: &str) -> String {
    if let Ok(url) = Url::parse(raw) {
        let mut hint = format!("{}://", url.scheme());
        if let Some(host) = url.host_str() {
            hint.push_str(host);
        }
        if let Some(port) = url.port() {
            hint.push(':');
            hint.push_str(&port.to_string());
        }
        hint.push_str(url.path());
        hint
    } else {
        raw.split(['?', '#']).next().unwrap_or("").to_owned()
    }
}

fn parse_api_error(body: &str, status: u16) -> (Option<String>, String) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        let code = val
            .get("code")
            .or_else(|| val.get("error").and_then(|e| e.get("code")))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let msg = val
            .get("message")
            .or_else(|| val.get("detail"))
            .or_else(|| {
                val.get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(|_| &val["error"])
            })
            .or_else(|| val.get("error").and_then(|e| e.get("message")))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        if let Some(message) = msg {
            return (code, message);
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        (None, format!("HTTP {status}"))
    } else {
        (None, trimmed.to_owned())
    }
}
