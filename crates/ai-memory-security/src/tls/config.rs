// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};

use super::{
    CertPeerBindingMode, CertPin, CertPinAllowlistVerifier, FED_CERT_PEER_BINDING_ENV,
    FED_CERT_PEER_BINDING_MAP_ENV, FED_PEER_FINGERPRINTS_ENV, FED_REQUIRE_SERVER_VERIFY_ENV,
    TlsProfile, load_cert_peer_binding_map, load_cert_pin_allowlist, resolve_tls_profile,
    rustls_pki_pem_iter_certs, rustls_pki_pem_parse_private_key, tls_crypto_provider_for_profile,
};

/// Eagerly parse and validate a PEM-encoded X.509 certificate (or bundle)
/// before calling `reqwest::Certificate::from_pem`, because under `reqwest`
/// 0.12 + `rustls`, `Certificate::from_pem` defers decoding until
/// `ClientBuilder::build()` (#10777).
///
/// # Errors
/// Returns an error if the input lacks a `-----BEGIN ` marker, fails PEM
/// decoding, contains no `CERTIFICATE` block, or any certificate fails full
/// X.509 DER parsing.
pub fn parse_validated_ca_certificate(pem: &[u8]) -> Result<reqwest::Certificate> {
    if !pem.windows(11).any(|w| w == b"-----BEGIN ") {
        anyhow::bail!("input contains no PEM `-----BEGIN ` marker");
    }
    let certs = rustls_pki_pem_iter_certs(pem)?;
    for cert in &certs {
        let (remaining, _) = x509_parser::parse_x509_certificate(cert.as_ref())
            .map_err(|e| anyhow::anyhow!("invalid X.509 certificate DER: {e}"))?;
        if !remaining.is_empty() {
            anyhow::bail!(
                "invalid X.509 certificate DER: {} trailing byte(s)",
                remaining.len()
            );
        }
    }
    reqwest::Certificate::from_pem(pem).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Whether outbound peer server-cert verification is REQUIRED (#2448).
///
/// Uses the house default-ON federation-knob grammar: disabled only by an
/// explicit falsy token (`0`/`false`/`no`/`off`, trimmed); every other value —
/// including unset, the empty string, or an unknown word — keeps it enabled.
/// Delegates to [`crate::models::security_floor_flags::flag_value_default_on`],
/// the ONE grammar SSOT for default-ON federation knobs (#3033, shared with
/// `federation::receive_auth::env_flag_default_on`).
#[must_use]
pub fn server_verify_required() -> bool {
    if let Some(v) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_require_server_verify)
    {
        return v;
    }
    std::env::var(FED_REQUIRE_SERVER_VERIFY_ENV)
        .ok()
        .is_none_or(|v| crate::models::security_floor_flags::flag_value_default_on(&v))
}

/// #2477 → #3705 — the plaintext-peer acknowledgement is a REMOVED downgrade
/// path: nothing can open plaintext federation transport any more, loopback
/// included. A truthy [`FED_ALLOW_PLAINTEXT_PEERS_ENV`] refuses boot
/// ([`crate::transit_encryption::enforce_no_downgrade_paths`]), so this
/// resolver always answers `false`. The env name is kept so the refusal,
/// the `asi-hard` pin (which requires it unset) and the docs can name it.
#[must_use]
pub fn plaintext_peers_allowed() -> bool {
    crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_allow_plaintext_peers)
        .unwrap_or(false)
}

/// The loopback host set. SSOT shared by the daemon's inbound bind guard
/// (`daemon_runtime::host_is_loopback`, #1458/#2032 M2) and the outbound
/// federation peer-scheme guard (#2477) so the two cannot drift.
///
/// Deliberately LITERAL loopback only. A container-bridge hostname such as
/// `http://alice:9077` resolves onto an interceptable virtual NIC and is
/// NOT loopback — treating "feels local" as "is local" is exactly the
/// category error this control exists to prevent.
#[must_use]
pub fn host_is_loopback(host: &str) -> bool {
    host == "127.0.0.1"
        || host == "::1"
        || host == "localhost"
        || host == "0:0:0:0:0:0:0:1"
        || host == "[::1]"
}

/// #2477 — refuse a federation peer URL that would carry **plaintext**
/// memory content across the network.
///
/// Federation replicates memory content that is NOT end-to-end encrypted
/// (`src/encryption/mod.rs`; #1968 open), so an `http://` peer is a direct
/// content-disclosure surface for anyone on the path — and it bypassed the
/// entire four-condition opt-in ceremony #2448 built for the strictly
/// WEAKER "accept any server cert" case. Pre-#2477 neither peer-URL door
/// validated the scheme at all: `FederationConfig::build` formatted the raw
/// operator string straight into `sync_push_url`, and
/// `cli::sync::build_sync_client` applied the #2448 ceremony over whatever
/// scheme it was handed.
///
/// Disposition (#3705 — "only encrypted data in transit"):
/// * `https://` — accepted.
/// * `http://` to ANY host, loopback included — REFUSED. Loopback is shared
///   by every local process on a multi-agent host; *peer is loopback* is
///   not *peer is trusted* (the #2502 ruling). The former
///   [`FED_ALLOW_PLAINTEXT_PEERS_ENV`] acknowledgement is a removed
///   downgrade path (setting it refuses boot).
/// * anything else (`ws://`, `file://`, a scheme-less `peer.example:9077`)
///   — REFUSED. A scheme-less peer already failed at request time with an
///   opaque relative-URL error; refusing at boot is strictly clearer.
///
/// # Errors
///
/// Returns the operator-facing refusal string when `raw` would carry
/// plaintext, or does not name a usable scheme.
pub fn validate_peer_url_scheme(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    // #3705 review — refusals render the origin only (never path, query or
    // userinfo: a peer URL can carry a credential).
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
        format!(
            "federation peer URL {} is not a valid absolute URL ({e}). \
             Peers must be given as `https://host:port`.",
            crate::transit_encryption::url_origin_for_refusal(trimmed)
        )
    })?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => Err(crate::transit_encryption::plaintext_url_refusal(
            "federation peer",
            trimmed,
        )),
        other => Err(format!(
            "refusing federation peer {}: unsupported scheme {other:?}. \
             Federation peers speak HTTPS.",
            crate::transit_encryption::url_origin_for_refusal(trimmed)
        )),
    }
}

/// v0.7.0 H4 — emit a `tracing::warn!` when the on-disk TLS key file is
/// world- or group-readable. On Unix, "loose" means
/// `mode & 0o077 != 0` — any bit in the group/world triad is set.
///
/// We intentionally do **not** refuse to load. Operators may have
/// deliberately set up a shared-group keymat layout (e.g. nginx-style
/// `ssl-cert` group), and refusing here would regress those flows.
/// Warning is the right surface: loud in `journalctl`, scrapable by
/// the SIEM, but never blocks startup.
///
/// On non-Unix targets the check is a no-op (Windows ACLs are richer
/// than `st_mode` bits and would warrant a separate audit).
pub(super) fn warn_if_key_perms_loose(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    target: "ai_memory::tls",
                    path = %path.display(),
                    mode = format!("{mode:#o}"),
                    "TLS private key file is group- or world-accessible \
                     (mode {mode:#o}); recommended permissions are 0600. \
                     Loading anyway — operator may have intentional shared-group setup."
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        // Windows uses ACLs, not POSIX modes. A separate audit would be
        // needed to surface "Everyone has Read" — out of v0.7.0 scope.
        let _ = path;
    }
}

/// Load a PEM cert + PEM key (PKCS#8 or RSA) into an `axum-server`
/// rustls config using the resolved [`TlsProfile`] (`AI_MEMORY_TLS_PROFILE` /
/// `[tls].profile` / default `interop`).
pub async fn load_rustls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<axum_server::tls_rustls::RustlsConfig> {
    let profile = resolve_tls_profile()?;
    load_rustls_config_with_profile(cert_path, key_path, profile).await
}

/// Load a PEM cert + PEM key into an `axum-server` rustls config enforcing an
/// explicit [`TlsProfile`] (`#10521` Phase 1).
///
/// Uses the single authoritative `aws-lc-rs` provider factory narrowed to
/// `profile` (e.g. `MLKEM1024` + `TLS_AES_256_GCM_SHA384` + TLS 1.3 ONLY for
/// `cnsa2`; `X25519MLKEM768` preferred for `interop`; classical ECDHE for
/// `classical`).
///
/// # Errors
/// Returns an error if the PEM files cannot be read/parsed or the rustls
/// `ServerConfig` cannot be constructed for `profile`.
pub async fn load_rustls_config_with_profile(
    cert_path: &Path,
    key_path: &Path,
    profile: TlsProfile,
) -> Result<axum_server::tls_rustls::RustlsConfig> {
    warn_if_key_perms_loose(key_path);
    let cert_p = cert_path.to_path_buf();
    let key_p = key_path.to_path_buf();
    let (cert_pem, key_pem) = tokio::task::spawn_blocking(move || -> Result<_> {
        let cert_pem = super::pins::read_tls_pem_capped(&cert_p, "TLS cert")?;
        let key_pem = super::pins::read_tls_pem_capped(&key_p, "TLS key")?;
        Ok((cert_pem, key_pem))
    })
    .await
    .context("join TLS PEM read")??;

    let certs = rustls_pki_pem_iter_certs(&cert_pem)?;
    let key = rustls_pki_pem_parse_private_key(&key_pem)?;
    let provider = Arc::new(tls_crypto_provider_for_profile(profile));
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .with_context(|| {
            format!(
                "failed to configure rustls protocol versions for profile `{}`",
                profile.as_str()
            )
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context(
            "failed to build rustls ServerConfig — ensure PEM-encoded (cert may be fullchain; \
         key must be PKCS#8 or RSA)",
        )?;
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        Arc::new(server_config),
    ))
}

// ---------------------------------------------------------------------------
// Layer 2 — mTLS with SHA-256 / SHA-384 fingerprint allowlist.
// ---------------------------------------------------------------------------

/// Load a rustls server config with client-cert-fingerprint verification using
/// the resolved [`TlsProfile`].
pub async fn load_mtls_rustls_config(
    cert_path: &Path,
    key_path: &Path,
    allowlist_path: &Path,
) -> Result<axum_server::tls_rustls::RustlsConfig> {
    let profile = resolve_tls_profile()?;
    load_mtls_rustls_config_with_profile(cert_path, key_path, allowlist_path, profile).await
}

/// Load a rustls server config with client-cert-fingerprint verification
/// enforcing an explicit [`TlsProfile`] (`#10521` Phase 1).
///
/// Under [`TlsProfile::Cnsa2`], SHA-384 pins (`sha384:<96-hex>`) are required
/// and any allowlist containing no SHA-384 pins fails closed at load time.
///
/// # Errors
/// Returns an error if the allowlist is empty, lacks SHA-384 pins under
/// `cnsa2`, PEM files cannot be read/parsed, or `ServerConfig` fails to build.
pub async fn load_mtls_rustls_config_with_profile(
    cert_path: &Path,
    key_path: &Path,
    allowlist_path: &Path,
    profile: TlsProfile,
) -> Result<axum_server::tls_rustls::RustlsConfig> {
    let allowlist = load_cert_pin_allowlist(allowlist_path).await?;
    if allowlist.is_empty() {
        anyhow::bail!(
            "mTLS allowlist at {} is empty — refuse to start rather than silently accept all peers",
            allowlist_path.display()
        );
    }
    if profile.requires_sha384_pins() && !allowlist.iter().any(|pin| pin.is_sha384()) {
        anyhow::bail!(
            "mTLS allowlist at {} contains no sha384:<96-hex> pins — TLS profile `cnsa2` \
             requires SHA-384 certificate pins (fail-closed, #10521)",
            allowlist_path.display()
        );
    }

    warn_if_key_perms_loose(key_path);
    let cert_p = cert_path.to_path_buf();
    let key_p = key_path.to_path_buf();
    let (cert_pem, key_pem) = tokio::task::spawn_blocking(move || -> Result<_> {
        let cert_pem = super::pins::read_tls_pem_capped(&cert_p, "TLS cert")?;
        let key_pem = super::pins::read_tls_pem_capped(&key_p, "TLS key")?;
        Ok((cert_pem, key_pem))
    })
    .await
    .context("join mTLS PEM read")??;

    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pki_pem_iter_certs(&cert_pem)?;
    let key = rustls_pki_pem_parse_private_key(&key_pem)?;

    let verifier = Arc::new(CertPinAllowlistVerifier::new(
        allowlist,
        profile.requires_sha384_pins(),
    ));
    let provider = Arc::new(tls_crypto_provider_for_profile(profile));
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .with_context(|| {
            format!(
                "failed to configure rustls mTLS protocol versions for profile `{}`",
                profile.as_str()
            )
        })?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .context("failed to build rustls ServerConfig for mTLS")?;

    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        Arc::new(server_config),
    ))
}

/// v0.7.0 #1581 — production acceptor for the TLS / mTLS `serve` path:
/// the rustls acceptor wrapped around [`axum_server::accept::NoDelayAcceptor`]
/// so `TCP_NODELAY` is set on every accepted socket BEFORE the handshake.
///
/// # Why (the #1579 P3 fleet finding)
///
/// `serve()` used to bind via `axum_server::bind_rustls`, whose inner
/// `DefaultAcceptor` is a no-op — Nagle's algorithm stayed enabled on every
/// accepted socket. After a TLS 1.3 handshake the server flushes the
/// NewSessionTicket records as a small TCP segment ahead of the first
/// response; with Nagle on, the response segment is then held until the
/// ticket segment is ACKed, and the client kernel's delayed-ACK timer
/// (40 ms minimum on Linux) is what finally supplies that ACK. Net effect:
/// the FIRST request of every fresh mTLS connection paid a fixed ~40 ms
/// stall that no later request on the same connection repeats — measured
/// fleet-wide on all 9 intra-region do-1461 peer pairs (first-request TTFB
/// ~52–57 ms vs ~5–8 ms reused, RTT 2–3 ms) and reproduced on loopback
/// (~41 ms gap between `time_appconnect` and `time_starttransfer` vs
/// ~2 ms for a reused connection).
///
/// Setting `TCP_NODELAY` disables Nagle so the response goes out the
/// moment it's written. The client side of federation sync was never
/// affected: reqwest defaults `tcp_nodelay(true)`, as does curl ≥ 7.50.
///
/// # Security
///
/// This is a pure socket-option change ahead of the handshake. The
/// verifier chain — [`FingerprintAllowlistVerifier`], `client_auth_mandatory`,
/// the protocol-version floor — is byte-identical to what
/// `axum_server::bind_rustls` constructs. Equivalence is pinned by
/// `tests/mtls_nodelay_acceptor.rs` (allowlisted cert accepted, unknown
/// cert rejected, absent cert rejected, on BOTH acceptor shapes).
pub fn serve_rustls_acceptor(
    config: &axum_server::tls_rustls::RustlsConfig,
) -> axum_server::tls_rustls::RustlsAcceptor<axum_server::accept::NoDelayAcceptor> {
    axum_server::tls_rustls::RustlsAcceptor::new(config.clone())
        .acceptor(axum_server::accept::NoDelayAcceptor::new())
}

// ---------------------------------------------------------------------------
// #2045 L6 — mTLS client-cert ↔ X-Peer-Id cross-check.
//
// The inbound federation `/sync/*` path trusted a verbatim `X-Peer-Id`
// header: any holder of ANY allowlisted client cert could assert any peer
// identity (the deferred fix flagged in `transport.rs`). This section binds
// the presenting client cert to the peer identity it is allowed to assert.
//
// TRUST MODEL. mTLS here is fingerprint-pinning of (typically self-signed)
// peer certs (`FingerprintAllowlistVerifier`), so a certificate's own
// Subject / SAN fields are attacker-chosen and MUST NOT be trusted as the
// peer identity — an enrolled peer could mint a cert whose SAN names a
// victim. The trustworthy anchor is the operator-declared fingerprint, so
// identity is bound through an operator-authored `<sha256-hex> <peer-id>`
// map file — the same operator-declares-the-pin model as the outbound
// `load_peer_fingerprint_map` (#1678) — rather than parsing a self-asserted
// cert SAN.
// ---------------------------------------------------------------------------

/// Resolve the cross-check posture from `AI_MEMORY_FED_CERT_PEER_BINDING`
/// (default `warn`). Read per request — the env is cheap and re-reading
/// lets an operator flip posture without a restart (mirrors the other
/// direct-read federation knobs).
///
/// Missing **or unparseable** (empty / typo) values hold the documented
/// `standard` default [`CertPeerBindingMode::Warn`] rather than silently
/// tightening to Enforce (#3289 A1/A5). `asi-hard` still refuses unknown
/// tokens at boot via [`crate::security_profile`] (`meets_floor` is exact
/// `enforce` only).
#[must_use]
pub fn cert_peer_binding_mode() -> CertPeerBindingMode {
    if let Some(mode) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.fed_cert_peer_binding_mode)
    {
        return mode;
    }
    match std::env::var(FED_CERT_PEER_BINDING_ENV) {
        Err(_) => CertPeerBindingMode::Warn,
        Ok(v) => match CertPeerBindingMode::parse(&v) {
            Ok(mode) => mode,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "invalid AI_MEMORY_FED_CERT_PEER_BINDING; holding standard default warn (#3289)"
                );
                CertPeerBindingMode::Warn
            }
        },
    }
}

/// Resolve the cert-peer-binding map from
/// `AI_MEMORY_FED_CERT_PEER_BINDING_MAP`. `Ok(None)` ⇒ env unset / empty ⇒
/// no bindings (the byte-identical pre-#2045 path; the peer-binding
/// acceptor is not installed).
pub fn cert_peer_binding_map_from_env() -> Result<Option<HashMap<CertPin, String>>> {
    let Some(raw) = std::env::var_os(FED_CERT_PEER_BINDING_MAP_ENV) else {
        return Ok(None);
    };
    let path = std::path::PathBuf::from(raw);
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    Ok(Some(load_cert_peer_binding_map(&path)?))
}

/// #1794 (5-agent vote 4d3ea1c5) — the outbound TLS verification mode the CLI
/// `ai-memory sync` path selects for a peer connection. Precedence mirrors the
/// production quorum client (`federation/peer.rs`): server-cert PINNING
/// (`AI_MEMORY_FED_PEER_FINGERPRINTS`) wins; then the explicit
/// `--insecure-skip-server-verify` accept-any opt-out; otherwise the secure
/// default — normal CA validation (reqwest's bundled webpki roots, plus any
/// `--ca-cert` the operator adds for a self-signed peer). **[#2448]** the
/// accept-any arm additionally requires an explicit falsy
/// [`FED_REQUIRE_SERVER_VERIFY_ENV`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncTlsMode {
    /// `AI_MEMORY_FED_PEER_FINGERPRINTS` set → per-host server-cert pinning,
    /// fail-closed for unpinned hosts.
    Pinning,
    /// Accept ANY server cert. Reachable only when the operator supplies ALL
    /// of: `--insecure-skip-server-verify`, BOTH `--client-cert` and
    /// `--client-key` (the pre-existing mTLS gate), AND an explicit falsy
    /// [`FED_REQUIRE_SERVER_VERIFY_ENV`] (#2448). Four conditions, not one.
    AcceptAny,
    /// Secure default → CA-validate the peer server cert (bundled webpki roots
    /// + optional `--ca-cert`).
    CaValidated,
}

/// #1794 — resolve the CLI sync TLS verification mode. Pinning >
/// insecure-opt-out > CA-validate (the secure default). `--ca-cert` does NOT
/// change the mode (still `CaValidated`); it only adds an extra trusted root.
/// Pure + total so the decision is unit-testable independently of the opaque
/// rustls/reqwest config it drives.
///
/// **[#2448]** `server_verify_required` (from [`server_verify_required`], i.e.
/// [`FED_REQUIRE_SERVER_VERIFY_ENV`], default **ON**) is the fail-closed gate
/// on the accept-ANY arm. The refusal lives HERE rather than at the call site
/// so it is structural: no present or future caller can resolve
/// [`SyncTlsMode::AcceptAny`] without explicitly threading a `false` through,
/// and federation therefore cannot push plaintext memory content to an
/// unauthenticated server on a single flag. Pinning still wins outright — a
/// pinned host is verified by fingerprint, so `--insecure-skip-server-verify`
/// alongside an active pin map is a no-op, not a refusal.
///
/// # Errors
/// Returns an error when `insecure_skip_server_verify` is set, pinning is
/// inactive, and server verification is required — naming the two SECURE
/// remedies first (`--ca-cert`, `AI_MEMORY_FED_PEER_FINGERPRINTS`) and the
/// staged-rollout escape hatch last.
pub fn select_sync_tls_mode(
    insecure_skip_server_verify: bool,
    pinning_active: bool,
    server_verify_required: bool,
) -> Result<SyncTlsMode> {
    if pinning_active {
        return Ok(SyncTlsMode::Pinning);
    }
    if insecure_skip_server_verify {
        if server_verify_required {
            anyhow::bail!(
                "--insecure-skip-server-verify is refused: it disables peer SERVER-certificate \
                 verification while federation replicates PLAINTEXT memory content, so a \
                 DNS/BGP-position adversary can read everything this node pushes. Pinning our \
                 client cert on the peer side does NOT protect this direction. Fix it with \
                 `--ca-cert <peer-ca.pem>` for a self-signed / private-CA peer, or set \
                 {FED_PEER_FINGERPRINTS_ENV} to pin the peer's server cert by SHA-256 \
                 (strongest). Only if you must keep the insecure posture for a staged-rollout \
                 window, set {FED_REQUIRE_SERVER_VERIFY_ENV}=0 (refused under the asi-hard \
                 security posture). (#2448)"
            );
        }
        return Ok(SyncTlsMode::AcceptAny);
    }
    Ok(SyncTlsMode::CaValidated)
}
