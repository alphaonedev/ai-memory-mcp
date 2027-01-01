// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Named post-quantum TLS security profiles and the single authoritative
//! `aws-lc-rs` [`rustls::crypto::CryptoProvider`] factory (`#10521`, Phase 1).
//!
//! Three fail-closed profiles are supported (zero silent downgrade):
//!
//! - [`TlsProfile::Interop`] (`"interop"`, default): TLS 1.3 preferred with a
//!   TLS 1.2 floor; `aws-lc-rs` provider with hybrid `X25519MLKEM768` offered
//!   FIRST for immediate harvest-now-decrypt-later (HNDL) mitigation.
//!   **Explicitly NOT CNSA 2.0 conformant** per NSA hybrid guidance.
//! - [`TlsProfile::Cnsa2`] (`"cnsa2"`): **TLS 1.3 ONLY**, key exchange
//!   **`MLKEM1024` ONLY**, cipher suite **`TLS_AES_256_GCM_SHA384` ONLY**, and
//!   **SHA-384 certificate pins required** when certificate pinning is enabled.
//!   Fails closed on both server and client/federation peer if the peer cannot
//!   negotiate `cnsa2` (zero silent fallback). Note: `rustls 0.23.46` does not
//!   yet implement X.509 ML-DSA certificate verification; certificate
//!   authentication remains classical until upstream rustls adds ML-DSA X.509
//!   support.
//! - [`TlsProfile::Classical`] (`"classical"`): TLS 1.3 preferred with a TLS
//!   1.2 floor; `aws-lc-rs` provider restricted to classical ECDHE groups
//!   (`X25519`, `secp256r1`, `secp384r1`) for legacy middleboxes that reject
//!   post-quantum `ClientHello` key shares.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use anyhow::{Context, Result, bail};

use super::SUPPORTED_PROTOCOL_VERSIONS;
use super::config::warn_if_key_perms_loose;
use super::pins::{
    read_tls_pem_capped, rustls_pki_pem_iter_certs, rustls_pki_pem_parse_private_key,
};

/// Environment variable selecting the TLS cryptographic profile (`#10521`).
/// Accepted values (case-insensitive, trimmed): `"interop"`, `"cnsa2"`,
/// `"classical"`. Precedence: `AI_MEMORY_TLS_PROFILE` > `[tls].profile` >
/// compiled default (`interop`). Any unrecognized value fails closed.
pub const TLS_PROFILE_ENV: &str = "AI_MEMORY_TLS_PROFILE";

/// TLS 1.3 ONLY protocol-version list enforced by [`TlsProfile::Cnsa2`].
pub const CNSA2_PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13];

/// Named TLS security profile (`#10521` Phase 1, CBC-02).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum TlsProfile {
    /// Default harvest-now-decrypt-later mitigation profile: TLS 1.3 preferred
    /// (TLS 1.2 floor), `X25519MLKEM768` offered first via `aws-lc-rs`.
    /// Not CNSA 2.0 conformant per NSA hybrid guidance.
    #[default]
    Interop,
    /// Strict CNSA 2.0 transport profile: TLS 1.3 ONLY, `MLKEM1024` key
    /// exchange ONLY, `TLS_AES_256_GCM_SHA384` cipher suite ONLY, SHA-384
    /// certificate pins enforced. Zero silent downgrade.
    Cnsa2,
    /// Explicit classical compatibility profile: TLS 1.3 preferred (TLS 1.2
    /// floor), classical ECDHE groups (`X25519`, `secp256r1`, `secp384r1`) via
    /// `aws-lc-rs`.
    Classical,
}

impl TlsProfile {
    /// Exhaustive list of all [`TlsProfile`] variants for table-driven tests.
    pub const ALL: [Self; 3] = [Self::Interop, Self::Cnsa2, Self::Classical];

    /// Canonical lowercase profile token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interop => "interop",
            Self::Cnsa2 => "cnsa2",
            Self::Classical => "classical",
        }
    }

    /// Parse a profile token (case-insensitive, trimmed). Refuses empty or
    /// unrecognized tokens fail-closed.
    ///
    /// # Errors
    /// Returns an error naming the accepted values (`"interop"`, `"cnsa2"`,
    /// `"classical"`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "interop" => Ok(Self::Interop),
            "cnsa2" => Ok(Self::Cnsa2),
            "classical" => Ok(Self::Classical),
            other => bail!(
                "unrecognised {TLS_PROFILE_ENV} / [tls].profile value {other:?} \
                 (expected \"interop\", \"cnsa2\", or \"classical\")"
            ),
        }
    }

    /// Supported rustls protocol versions for this profile.
    #[must_use]
    pub const fn protocol_versions(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        match self {
            Self::Cnsa2 => CNSA2_PROTOCOL_VERSIONS,
            Self::Interop | Self::Classical => SUPPORTED_PROTOCOL_VERSIONS,
        }
    }

    const fn to_kernel_kind(self) -> ai_memory_core::trust_kernel::pqc_suite::TlsProfileKind {
        use ai_memory_core::trust_kernel::pqc_suite::TlsProfileKind;
        match self {
            Self::Interop => TlsProfileKind::Interop,
            Self::Cnsa2 => TlsProfileKind::Cnsa2,
            Self::Classical => TlsProfileKind::Classical,
        }
    }

    /// True iff this profile is [`TlsProfile::Cnsa2`].
    #[must_use]
    pub const fn is_cnsa2(self) -> bool {
        ai_memory_core::trust_kernel::pqc_suite::tls_profile_requirements(self.to_kernel_kind())
            .tls13_only
    }

    /// True iff this profile offers post-quantum key exchange (`X25519MLKEM768`
    /// or `MLKEM1024`).
    #[must_use]
    pub const fn pq_kx_enabled(self) -> bool {
        ai_memory_core::trust_kernel::pqc_suite::tls_profile_requirements(self.to_kernel_kind())
            .pq_kx_enabled
    }

    /// True iff this profile requires SHA-384 certificate pins (rejecting
    /// SHA-256-only pins fail-closed).
    #[must_use]
    pub const fn requires_sha384_pins(self) -> bool {
        ai_memory_core::trust_kernel::pqc_suite::tls_profile_requirements(self.to_kernel_kind())
            .requires_sha384_pins
    }

    /// Canonical name of the first-preference TLS key-exchange group for
    /// telemetry / capabilities / doctor reporting.
    #[must_use]
    pub const fn preferred_kx_group_name(self) -> &'static str {
        match self {
            Self::Interop => "X25519MLKEM768",
            Self::Cnsa2 => "MLKEM1024",
            Self::Classical => "X25519",
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Interop => 1,
            Self::Cnsa2 => 2,
            Self::Classical => 3,
        }
    }

    const fn from_u8(val: u8) -> Option<Self> {
        match val {
            1 => Some(Self::Interop),
            2 => Some(Self::Cnsa2),
            3 => Some(Self::Classical),
            _ => None,
        }
    }
}

impl std::fmt::Display for TlsProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TlsProfile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Process-wide snapshot of `[tls].profile` from `config.toml`, seeded at boot
/// by [`set_config_tls_profile`] without mutating the process environment.
/// `0` = unset, `1` = Interop, `2` = Cnsa2, `3` = Classical.
static CONFIG_TLS_PROFILE: AtomicU8 = AtomicU8::new(0);

/// Seed `[tls].profile` from resolved config (`apply_startup_env`). `None`
/// clears a previous seed (test isolation).
pub fn set_config_tls_profile(profile: Option<TlsProfile>) {
    let encoded = profile.map_or(0, TlsProfile::to_u8);
    CONFIG_TLS_PROFILE.store(encoded, Ordering::Relaxed);
}

/// Pure fail-closed resolver for [`TlsProfile`] given an explicit env value
/// and config seed (env > config seed > [`TlsProfile::Interop`]).
///
/// # Errors
/// Returns an error if `env_val` is `Some` and contains non-UTF-8 bytes or an
/// unrecognized profile token.
pub fn resolve_tls_profile_from(
    env_val: Option<&std::ffi::OsStr>,
    config_seed: Option<TlsProfile>,
) -> Result<TlsProfile> {
    if let Some(raw_os) = env_val {
        let raw = raw_os.to_str().ok_or_else(|| {
            anyhow::anyhow!("{TLS_PROFILE_ENV} contains non-UTF-8 bytes (fail-closed)")
        })?;
        return TlsProfile::parse(raw);
    }
    Ok(config_seed.unwrap_or(TlsProfile::Interop))
}

/// Resolve the active [`TlsProfile`] fail-closed:
/// `AI_MEMORY_TLS_PROFILE` env > `[tls].profile` boot seed > [`TlsProfile::Interop`].
///
/// # Errors
/// Returns an error if `AI_MEMORY_TLS_PROFILE` is set to an empty, non-UTF-8,
/// or unrecognized value (fail-closed: never silently falls back on typo).
pub fn resolve_tls_profile() -> Result<TlsProfile> {
    let env_val = std::env::var_os(TLS_PROFILE_ENV);
    let seeded = TlsProfile::from_u8(CONFIG_TLS_PROFILE.load(Ordering::Relaxed));
    resolve_tls_profile_from(env_val.as_deref(), seeded)
}

/// Active [`TlsProfile`] for infallible telemetry / provider-default sites.
/// When `AI_MEMORY_TLS_PROFILE` is unset, honours the `[tls].profile` seed or
/// defaults to [`TlsProfile::Interop`]. Boot and listener/client builders MUST
/// call [`resolve_tls_profile`] so invalid env values fail closed.
#[must_use]
pub fn active_tls_profile() -> TlsProfile {
    resolve_tls_profile().unwrap_or(TlsProfile::Interop)
}

/// #10521 (`PQC-P1-3`) — which rustls `CryptoProvider` backend is active.
///
/// As of `#10521` Phase 1, the unified provider factory selects `aws-lc-rs`
/// across all builds (replacing scattered `ring` installs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsCryptoBackend {
    /// Classical `ring` provider (legacy variant retained for API compatibility;
    /// no longer selected by [`active_tls_crypto_backend`]).
    Ring,
    /// Unified `aws-lc-rs` provider supporting `X25519MLKEM768` (`interop`),
    /// pure `MLKEM1024` + `TLS_AES_256_GCM_SHA384` (`cnsa2`), and classical
    /// ECDHE (`classical`).
    AwsLcRsHybridPq,
}

/// Whether the additive `pqc-tls` Cargo feature was explicitly enabled at
/// compile time (`#10521`, retained for backward compatibility and ARCH-11
/// feature-flag audit).
#[must_use]
pub const fn pqc_tls_feature_enabled() -> bool {
    #[cfg(feature = "pqc-tls")]
    {
        true
    }
    #[cfg(not(feature = "pqc-tls"))]
    {
        false
    }
}

/// Active compile-time TLS cryptographic backend (`#10521` Phase 1).
#[must_use]
pub const fn active_tls_crypto_backend() -> TlsCryptoBackend {
    TlsCryptoBackend::AwsLcRsHybridPq
}

/// Single authoritative rustls [`rustls::crypto::CryptoProvider`] factory
/// (`#10521` Phase 1), backed by `aws-lc-rs` and strictly narrowed per
/// [`TlsProfile`].
///
/// - [`TlsProfile::Interop`]: `X25519MLKEM768` offered FIRST, followed by
///   `X25519`, `secp256r1`, `secp384r1`; default TLS 1.3 + TLS 1.2 cipher
///   suites.
/// - [`TlsProfile::Cnsa2`]: **`MLKEM1024` ONLY** in `kx_groups`,
///   **`TLS13_AES_256_GCM_SHA384` ONLY** in `cipher_suites`.
/// - [`TlsProfile::Classical`]: classical ECDHE groups (`X25519`, `secp256r1`,
///   `secp384r1`) only; default TLS 1.3 + TLS 1.2 cipher suites.
#[must_use]
pub fn tls_crypto_provider_for_profile(profile: TlsProfile) -> rustls::crypto::CryptoProvider {
    use ai_memory_core::trust_kernel::pqc_suite::tls_profile_requirements;
    use rustls::crypto::aws_lc_rs;

    let reqs = tls_profile_requirements(profile.to_kernel_kind());
    let mut provider = aws_lc_rs::default_provider();
    if reqs.forbids_classical_kx_fallback && reqs.aes256_gcm_sha384_only {
        provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
        provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    } else if reqs.pq_kx_enabled {
        provider.kx_groups = vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
    } else {
        provider.kx_groups = vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
    }
    provider
}

/// Build the rustls [`rustls::crypto::CryptoProvider`] for the currently active
/// [`TlsProfile`] (`#10521` Phase 1).
#[must_use]
pub fn tls_crypto_provider() -> rustls::crypto::CryptoProvider {
    tls_crypto_provider_for_profile(active_tls_profile())
}

/// Install the unified `aws-lc-rs` [`tls_crypto_provider`] as the process-wide
/// rustls default provider (idempotent: ignores already-installed error).
pub fn install_default_tls_crypto_provider() {
    let _ = tls_crypto_provider().install_default();
}

/// Signature verification algorithms for the unified `aws-lc-rs` provider.
#[must_use]
pub fn tls_signature_verification_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms
}

/// True iff the active [`tls_crypto_provider`] advertises hybrid post-quantum
/// `X25519MLKEM768` or pure `MLKEM1024` key exchange.
#[must_use]
pub fn tls_hybrid_pq_kx_enabled() -> bool {
    tls_crypto_provider().kx_groups.iter().any(|g| {
        matches!(
            g.name(),
            rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::MLKEM1024
        )
    })
}

/// Build a CA-validated `rustls::ClientConfig` enforcing `profile` (provider,
/// KX groups, cipher suites, protocol versions), trusting Mozilla `webpki-roots`
/// plus optional extra `extra_ca_pem` and optional mTLS client cert/key
/// (`#10521` Phase 1).
///
/// # Errors
/// Returns an error if the protocol-version builder fails, extra CA PEM or
/// client cert/key PEM is invalid, or the client auth configuration fails.
pub fn build_rustls_ca_client_config_with_profile(
    profile: TlsProfile,
    extra_ca_pem: Option<&[u8]>,
    client_cert_path: Option<&Path>,
    client_key_path: Option<&Path>,
) -> Result<rustls::ClientConfig> {
    install_default_tls_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_pem) = extra_ca_pem {
        let certs = rustls_pki_pem_iter_certs(ca_pem)?;
        for der in certs {
            roots
                .add(der)
                .context("adding extra CA certificate to rustls root store")?;
        }
    }
    let provider = Arc::new(tls_crypto_provider_for_profile(profile));
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .with_context(|| {
            format!(
                "failed to configure rustls protocol versions for profile `{}`",
                profile.as_str()
            )
        })?
        .with_root_certificates(roots);
    let config = match (client_cert_path, client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            warn_if_key_perms_loose(key_path);
            let cert_pem = read_tls_pem_capped(cert_path, "client cert")?;
            let key_pem = read_tls_pem_capped(key_path, "client key")?;
            let certs = rustls_pki_pem_iter_certs(&cert_pem)?;
            let key = rustls_pki_pem_parse_private_key(&key_pem)?;
            builder
                .with_client_auth_cert(certs, key)
                .context("failed to build CA-validated rustls ClientConfig with client cert")?
        }
        _ => builder.with_no_client_auth(),
    };
    Ok(config)
}
