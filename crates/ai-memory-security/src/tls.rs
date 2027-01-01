// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! TLS / mTLS configuration and verifiers for the HTTP daemon.
//!
//! Wave 4 (v0.6.3) — extracted verbatim from `src/main.rs`. Three layers:
//!
//! 1. **Layer 1** — server-side TLS via `axum-server` + rustls.
//!    `load_rustls_config` parses a PEM cert + PEM key (PKCS#8 / RSA / SEC1)
//!    and surfaces operator-friendly errors instead of letting rustls' wrapped
//!    IO errors bubble up. TLS misconfiguration is the #1 new-deploy footgun.
//!
//! 2. **Layer 2** — mTLS with SHA-256 client-cert fingerprint allowlist.
//!    `load_mtls_rustls_config` builds a rustls `ServerConfig` that:
//!      - presents the local cert/key (same as Layer 1),
//!      - demands a client certificate on every connection,
//!      - accepts the client cert only if its SHA-256 fingerprint appears on
//!        the operator-configured allowlist. Any other cert — including ones
//!        signed by trusted CAs — is rejected. This is the fastest path to
//!        "only authorised peers can even connect" without depending on a
//!        PKI/CA ecosystem. Fingerprint pinning is a well-understood primitive
//!        (HTTP Public Key Pinning, SSH host keys).
//!
//!    The allowlist parser tolerates:
//!      - blank lines and `#` full-line comments,
//!      - trailing inline comments (issue #358),
//!      - optional `:` separators in the hex,
//!      - an optional leading `sha256:` marker (forward-compat).
//!    It rejects embedded whitespace inside the hex run (issue #338) so
//!    soft-wrap copy-paste artefacts surface a clear "unexpected character"
//!    error rather than a misleading length error further down.
//!
//! 3. **Layer 2b (client side)** — outbound peer SERVER-cert verification.
//!    [`select_sync_tls_mode`] is the single decision point: server-cert
//!    PINNING (`AI_MEMORY_FED_PEER_FINGERPRINTS`, fail-closed for unpinned
//!    hosts) wins; otherwise the secure default is normal CA validation
//!    (`SyncTlsMode::CaValidated`, #1794). The accept-ANY disposition is
//!    reachable ONLY when the operator BOTH passes
//!    `--insecure-skip-server-verify` (itself gated on an mTLS client cert)
//!    AND explicitly sets `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY` to a falsy
//!    token (#2448) — otherwise the mode selector REFUSES, so federation
//!    never pushes plaintext memory content to an unauthenticated server by
//!    default or by a single flag.
//!
//! Every public symbol below is move-extracted byte-for-byte from `main.rs`
//! at the W3 commit, with `pub` added for cross-module visibility. Behaviour
//! must remain bit-for-bit identical at the call sites.

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

/// Env var naming a host→SHA-256 server-cert pin file for OUTBOUND
/// federation TLS (#1678). When set, the outbound federation client(s)
/// pin each peer's SERVER certificate by fingerprint per SNI host — the
/// outbound mirror of the inbound `--mtls-allowlist` client-cert pinning.
/// Federation file-path knobs in this crate are env-only (cf.
/// `AI_MEMORY_FED_CRED_PATH` / `AI_MEMORY_FED_INVENTORY_PATH`); there is
/// no clap flag. Unset / empty ⇒ pinning OFF (current behaviour, byte-
/// identical path). See `load_peer_fingerprint_map`.
pub const FED_PEER_FINGERPRINTS_ENV: &str = "AI_MEMORY_FED_PEER_FINGERPRINTS";

/// Error-prefix label for the peer-fingerprint pin-file parser. Hoisted to
/// a const so the no-hardcoded-literal gate sees one named site, not the
/// same string scattered across the parser's bail arms.
const PEER_FP_LABEL: &str = "peer fingerprint file";

/// #9954 — the read cap on the peer server-cert pin file. One pin line is
/// about 80 bytes, so 64 KiB holds roughly 800 pins: far above any real
/// federation. A file larger than this is refused (fail closed), never
/// read to the end.
pub const PEER_FP_FILE_MAX_BYTES: u64 = 64 * 1024;

/// #9954 — the shared pin-file case table (loader and doctor-row tests).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod pin_file_cases;

/// **[#2448, v1.0.0]** Env var gating the outbound federation accept-ANY
/// server-cert disposition. Defaults **ON** (fail-closed): with it enabled,
/// [`select_sync_tls_mode`] REFUSES to resolve
/// [`SyncTlsMode::AcceptAny`], so `--insecure-skip-server-verify` no longer
/// suffices on its own to disable peer server-cert verification.
///
/// Federation replicates PLAINTEXT memory content and is NOT end-to-end
/// encrypted (`src/encryption/mod.rs`, #1968), so an unauthenticated server
/// on that wire is a direct content-disclosure surface for a DNS/BGP-position
/// adversary. The compensating control the accept-any posture historically
/// leaned on — the peer fingerprint-pinning OUR client cert via
/// `--mtls-allowlist` — protects the PEER from an impostor client; it does
/// not protect US from an impostor SERVER, and that is the direction that
/// governs content confidentiality.
///
/// Setting an explicit falsy token (`0`/`false`/`no`/`off`) is the
/// staged-rollout escape hatch (the `AI_MEMORY_FED_REQUIRE_WRITE_SIG` #94 /
/// `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` #125 shape). It is strictly
/// ADDITIVE to the pre-existing requirements, never a cheaper path: accept-any
/// still ALSO requires `--insecure-skip-server-verify` plus BOTH
/// `--client-cert` and `--client-key`. Under the `asi-hard` posture the knob
/// is PINNED to `1` by `security_profile::KNOBS`, so the escape hatch itself
/// is no-disable there (a falsy override refuses boot).
pub const FED_REQUIRE_SERVER_VERIFY_ENV: &str = "AI_MEMORY_FED_REQUIRE_SERVER_VERIFY";

/// The canonical falsy token for [`FED_REQUIRE_SERVER_VERIFY_ENV`] — the
/// staged-rollout escape hatch value. Named so the one place an in-tree caller
/// legitimately disables server-cert verification (the mTLS-allowlist
/// integration test, whose subject IS client-cert pinning) reads as a
/// deliberate opt-out rather than a bare `"0"`, and so a future grep for the
/// escape hatch finds every site.
pub const FED_REQUIRE_SERVER_VERIFY_OFF: &str = "0";

mod acceptor;
mod config;
mod pins;
mod profile;

#[cfg(test)]
mod pqc_phase1_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod tls_extra_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod tls_tests;

pub use acceptor::{CertExtensionService, ClientCertPeerId, serve_rustls_acceptor_with_bindings};
pub use config::{
    SyncTlsMode, load_mtls_rustls_config, load_mtls_rustls_config_with_profile, load_rustls_config,
    load_rustls_config_with_profile, serve_rustls_acceptor,
};
pub use pins::{
    CertPin, PinnedFingerprints, UnpinnedHostPolicy, hex_short, hex_short_bytes,
    load_cert_pin_allowlist, parse_cert_pin_token, parse_fingerprint_token,
    peer_fingerprint_map_from_value, peer_url_host_key, rustls_pki_pem_iter_certs,
    two_whitespace_fields,
};
pub use profile::{
    CNSA2_PROTOCOL_VERSIONS, TLS_PROFILE_ENV, TlsCryptoBackend, TlsProfile,
    active_tls_crypto_backend, active_tls_profile, build_rustls_ca_client_config_with_profile,
    install_default_tls_crypto_provider, pqc_tls_feature_enabled, resolve_tls_profile,
    resolve_tls_profile_from, set_config_tls_profile, tls_crypto_provider,
    tls_crypto_provider_for_profile, tls_hybrid_pq_kx_enabled,
    tls_signature_verification_algorithms,
};

use acceptor::resolve_bound_peer_id;
use config::warn_if_key_perms_loose;
use pins::{allowlist_contains_ct, allowlist_pins_contains_ct, server_name_host_key};

/// Forwarding wrapper; implementation lives in [`config::server_verify_required`].
pub fn server_verify_required() -> bool {
    config::server_verify_required()
}

/// Forwarding wrapper; implementation lives in [`config::plaintext_peers_allowed`].
pub fn plaintext_peers_allowed() -> bool {
    config::plaintext_peers_allowed()
}

/// Forwarding wrapper; implementation lives in [`config::host_is_loopback`].
pub fn host_is_loopback(host: &str) -> bool {
    config::host_is_loopback(host)
}

pub use config::parse_validated_ca_certificate;
pub use config::validate_peer_url_scheme;

/// Forwarding wrapper; implementation lives in [`config::cert_peer_binding_mode`].
pub fn cert_peer_binding_mode() -> CertPeerBindingMode {
    config::cert_peer_binding_mode()
}

/// Forwarding wrapper; implementation lives in [`config::cert_peer_binding_map_from_env`].
pub fn cert_peer_binding_map_from_env() -> Result<Option<HashMap<CertPin, String>>> {
    config::cert_peer_binding_map_from_env()
}

/// Forwarding wrapper; implementation lives in [`pins::load_fingerprint_allowlist`].
pub async fn load_fingerprint_allowlist(path: &Path) -> Result<HashSet<[u8; 32]>> {
    pins::load_fingerprint_allowlist(path).await
}

/// Forwarding wrapper; implementation lives in [`pins::load_peer_fingerprint_map`].
pub fn load_peer_fingerprint_map(path: &Path) -> Result<PinnedFingerprints> {
    pins::load_peer_fingerprint_map(path)
}

/// Forwarding wrapper; implementation lives in [`pins::peer_fingerprint_map_from_env`].
pub fn peer_fingerprint_map_from_env() -> Result<Option<PinnedFingerprints>> {
    pins::peer_fingerprint_map_from_env()
}

/// Forwarding wrapper; implementation lives in [`pins::rustls_pki_pem_parse_private_key`].
pub fn rustls_pki_pem_parse_private_key(
    pem: &[u8],
) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    pins::rustls_pki_pem_parse_private_key(pem)
}

/// Forwarding wrapper; implementation lives in [`config::select_sync_tls_mode`].
pub fn select_sync_tls_mode(
    insecure_skip_server_verify: bool,
    pinning_active: bool,
    server_verify_required: bool,
) -> Result<SyncTlsMode> {
    config::select_sync_tls_mode(
        insecure_skip_server_verify,
        pinning_active,
        server_verify_required,
    )
}

/// #2477 — the staged-rollout escape hatch for the plaintext-peer refusal.
///
/// PERMISSIVE knob (default OFF), the inverse shape of
/// [`FED_REQUIRE_SERVER_VERIFY_ENV`]: truthy means "I accept plaintext
/// federation transport to a NON-loopback peer". Pinned to its hard floor
/// (unset / falsy) by `security_profile::KNOBS` under `asi-hard`, so the
/// hatch itself is no-disable there.
pub const FED_ALLOW_PLAINTEXT_PEERS_ENV: &str = "AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS";

/// v0.7.0 H3 — pin the rustls protocol-version floor to TLS 1.2 with TLS 1.3
/// preferred. Listed in descending preference order; rustls negotiates the
/// highest protocol both peers support. TLS 1.0 / 1.1 are deliberately
/// omitted: they have known weaknesses (BEAST, POODLE, no AEAD) and are
/// disabled in every modern client (Chrome ≥ 84, Firefox ≥ 78, Safari ≥ 13).
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// Env var naming an operator-authored file that binds each pinned mTLS
/// client-cert SHA-256 fingerprint to the ONE `x-peer-id` that cert is
/// allowed to assert on the inbound federation `/sync/*` path (#2045 L6).
/// Unset / empty ⇒ no bindings ⇒ the peer-binding acceptor is not
/// installed and the cross-check is inert (even if the mode is `enforce`).
/// See [`load_cert_peer_binding_map`].
pub const FED_CERT_PEER_BINDING_MAP_ENV: &str = "AI_MEMORY_FED_CERT_PEER_BINDING_MAP";

/// Env var selecting the enforcement posture of the mTLS cert↔`X-Peer-Id`
/// cross-check (#2045 L6): `off` | `warn` | `enforce`. Independent of
/// `AI_MEMORY_FED_REQUIRE_SIG` — it is the compensating control for the
/// `FED_REQUIRE_SIG=0` window. Default (UNSET) `warn` — the documented
/// `standard` posture default; `asi-hard` pins to `enforce` (#3201).
/// The "one release, then `enforce`" flip of the *unset* default is
/// **not** taken here (would silently tighten `standard`).
pub const FED_CERT_PEER_BINDING_ENV: &str = "AI_MEMORY_FED_CERT_PEER_BINDING";

/// Error-prefix label for the cert-peer-binding map parser (one named site
/// for the no-hardcoded-literal gate).
const CERT_PEER_BINDING_LABEL: &str = "cert peer-binding map";

/// Enforcement posture for the mTLS cert↔`X-Peer-Id` cross-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertPeerBindingMode {
    /// Cross-check disabled — verbatim `X-Peer-Id` (pre-#2045 behaviour).
    Off,
    /// A mismatch is logged at WARN but the request proceeds (default).
    Warn,
    /// A mismatch is rejected with `401 peer_id_cert_mismatch`.
    Enforce,
}

impl CertPeerBindingMode {
    /// Parse the posture token (case-insensitive, trimmed).
    ///
    /// - `off` → [`Self::Off`]
    /// - `warn` → [`Self::Warn`]
    /// - `enforce` → [`Self::Enforce`]
    /// - anything else (typo `enforc`, empty string, unknown word) → `Err`
    ///   (fail-loud — #3289). An empty assignment is a common "leave
    ///   default" idiom and must NOT silently become Enforce (A1). A typo
    ///   must NOT be honoured as Enforce either (A5).
    ///
    /// UNSET is **not** parsed here; [`cert_peer_binding_mode`] maps a missing
    /// env var to [`Self::Warn`], which remains the documented `standard`
    /// posture default. `asi-hard` pins the env to `enforce` (#3201); it
    /// does not change the unset default.
    ///
    /// # Errors
    /// Returns an error for an unrecognised token (including empty).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "warn" => Ok(Self::Warn),
            "enforce" => Ok(Self::Enforce),
            other => bail!(
                "unrecognised {FED_CERT_PEER_BINDING_ENV} value {other:?} \
                 (expected \"off\", \"warn\", or \"enforce\")"
            ),
        }
    }
}

/// Parse an operator-authored cert-peer-binding map: one
/// `<sha256-hex|sha384:hex> <peer-id>` per line. `#` comments, blank lines
/// and inline trailing `# …` comments are tolerated (mirrors the allowlist
/// parser); the fingerprint field accepts the same pin grammar as
/// [`load_cert_pin_allowlist`] (`sha384:<96-hex>`, `sha256:<64-hex>`, or bare
/// 64-hex with optional `:` separators). Several fingerprints may bind the
/// same peer-id (cert rotation); a single fingerprint binding two DIFFERENT
/// peer-ids is a fail-closed parse error (an ambiguous binding would silently
/// weaken the check).
pub fn load_cert_peer_binding_map(path: &Path) -> Result<HashMap<CertPin, String>> {
    let text = read_pin_file_capped(path).with_context(|| {
        format!(
            "failed to read {CERT_PEER_BINDING_LABEL} from {}",
            path.display()
        )
    })?;
    let mut map: HashMap<CertPin, String> = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (fp_token, peer_id) = two_whitespace_fields(
            line,
            CERT_PEER_BINDING_LABEL,
            "`<sha256-hex|sha384:hex> <peer-id>`",
            lineno,
        )?;
        let pin = parse_cert_pin_token(fp_token, CERT_PEER_BINDING_LABEL, lineno)?;
        // Reuse the wire agent-id shape check so a binding cannot smuggle
        // CRLF / control bytes into the peer-id (same discipline as
        // `extract_peer_id`).
        if crate::validate::validate_agent_id(peer_id).is_err() {
            anyhow::bail!(
                "{CERT_PEER_BINDING_LABEL} line {lineno}: `{peer_id}` is not a valid peer-id \
                 (agent-id shape)"
            );
        }
        if let Some(existing) = map.get(&pin) {
            if existing != peer_id {
                anyhow::bail!(
                    "{CERT_PEER_BINDING_LABEL} line {lineno}: fingerprint already bound to \
                     `{existing}`, cannot re-bind to `{peer_id}`"
                );
            }
        } else {
            map.insert(pin, peer_id.to_string());
        }
    }
    Ok(map)
}

/// mTLS acceptor that, after the rustls handshake completes, resolves the
/// presenting client cert's operator-bound peer identity and injects it as
/// a [`ClientCertPeerId`] request extension (#2045 L6). Wraps the same
/// `NoDelayAcceptor`-fronted rustls acceptor as [`serve_rustls_acceptor`]
/// so the `TCP_NODELAY` fix (#1581) and the verifier chain are preserved
/// verbatim — this ONLY adds the post-handshake extension injection.
#[derive(Clone)]
pub struct PeerBindingAcceptor {
    inner: axum_server::tls_rustls::RustlsAcceptor<axum_server::accept::NoDelayAcceptor>,
    bindings: Option<Arc<HashMap<CertPin, String>>>,
    agent_table: Option<Arc<crate::mtls_agent_binding::AgentBindingTable>>,
}

impl<S> axum_server::accept::Accept<tokio::net::TcpStream, S> for PeerBindingAcceptor
where
    S: Send + 'static,
{
    type Stream = <axum_server::tls_rustls::RustlsAcceptor<
        axum_server::accept::NoDelayAcceptor,
    > as axum_server::accept::Accept<tokio::net::TcpStream, S>>::Stream;
    type Service = CertExtensionService<S>;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send,
        >,
    >;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        let inner = axum_server::accept::Accept::accept(&self.inner, stream, service);
        let bindings = self.bindings.clone();
        let agent_table = self.agent_table.clone();
        Box::pin(async move {
            let (tls_stream, service) = inner.await?;
            // `get_ref().1` is the rustls `ServerConnection`; its
            // `peer_certificates()` is the client cert the verifier already
            // fingerprint-pinned. Resolved by inference — no tokio-rustls
            // type is named.
            let peer_certs = tls_stream.get_ref().1.peer_certificates();
            let leaf_der = peer_certs.and_then(|c| c.first()).map(AsRef::as_ref);
            let bound = bindings
                .as_ref()
                .and_then(|map| resolve_bound_peer_id(peer_certs, map));
            let cert_agent = agent_table
                .as_ref()
                .map(|table| table.binding_for_der(leaf_der));
            let service = CertExtensionService {
                inner: service,
                cert_peer_id: ClientCertPeerId(bound),
                insert_peer: bindings.is_some(),
                cert_agent,
            };
            Ok((tls_stream, service))
        })
    }
}

/// Build a [`PeerBindingAcceptor`] over the production mTLS config — the
/// [`serve_rustls_acceptor`] sibling used when an operator has configured a
/// cert-peer-binding map (#2045 L6). Verifier chain + `TCP_NODELAY` are
/// identical to [`serve_rustls_acceptor`].
#[must_use]
pub fn serve_rustls_acceptor_with_peer_binding(
    config: &axum_server::tls_rustls::RustlsConfig,
    bindings: HashMap<CertPin, String>,
) -> PeerBindingAcceptor {
    serve_rustls_acceptor_with_bindings(config, Some(bindings), None)
}

/// Read the pin file through ONE open handle, refusing a non-regular file
/// and any file over [`PEER_FP_FILE_MAX_BYTES`] (#9954).
fn read_pin_file_capped(path: &Path) -> Result<String> {
    use std::io::Read as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A FIFO with no writer would block `open` forever; O_NONBLOCK makes
        // the open return so the regular-file check below refuses it.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let read_failed = || format!("failed to read {PEER_FP_LABEL} from {}", path.display());
    let file = opts.open(path).with_context(read_failed)?;
    let meta = file.metadata().with_context(read_failed)?;
    if meta.is_dir() {
        anyhow::bail!(
            "{PEER_FP_LABEL} {} is a directory, not a pin file",
            path.display()
        );
    }
    if !meta.is_file() {
        anyhow::bail!("{PEER_FP_LABEL} {} is not a regular file", path.display());
    }
    let over_cap = || {
        anyhow::anyhow!(
            "{PEER_FP_LABEL} {} exceeds the {PEER_FP_FILE_MAX_BYTES}-byte cap",
            path.display()
        )
    };
    if meta.len() > PEER_FP_FILE_MAX_BYTES {
        return Err(over_cap());
    }
    // The file may grow after `metadata`; read at most cap + 1 bytes and
    // re-check the length actually read.
    let mut bytes = Vec::new();
    file.take(PEER_FP_FILE_MAX_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(read_failed)?;
    let read_len = u64::try_from(bytes.len()).map_err(|_| over_cap())?;
    if read_len > PEER_FP_FILE_MAX_BYTES {
        return Err(over_cap());
    }
    String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("{PEER_FP_LABEL} {} is not valid UTF-8", path.display()))
}

/// Outbound mirror of [`FingerprintAllowlistVerifier`]: pins a federation
/// peer's SERVER cert by SHA-256(DER), keyed per SNI host. Pin-only for a
/// pinned host (ignores the CA chain — the pin IS the trust anchor, same
/// SSH `known_hosts` model as the inbound verifier). A host with no pin
/// entry is dispositioned by `unpinned`.
///
/// # Security — the pin is layered ON TOP of handshake-signature verification
///
/// `verify_tls12_signature` / `verify_tls13_signature` MUST delegate to the
/// real `rustls::crypto::verify_tls1{2,3}_signature` (copied verbatim from
/// [`DangerousAnyServerVerifier`]) and are NEVER stubbed. The fingerprint
/// match alone is insufficient: a MITM could replay a captured pinned cert
/// it does not hold the private key for, so the pin is an ADDITIONAL
/// identity gate, never a replacement for proving cert ownership in the
/// handshake. (#1678 — 5-agent vote 4d3ea1c5.)
#[derive(Debug)]
pub struct FingerprintPinServerVerifier {
    pins: PinnedFingerprints,
    unpinned: UnpinnedHostPolicy,
    require_sha384: bool,
}

impl FingerprintPinServerVerifier {
    #[must_use]
    pub fn new(pins: PinnedFingerprints, unpinned: UnpinnedHostPolicy) -> Self {
        Self {
            pins,
            unpinned,
            require_sha384: false,
        }
    }

    /// Profile-aware constructor (`#10521` Phase 1): enforces SHA-384 pins when
    /// `profile` is [`TlsProfile::Cnsa2`].
    #[must_use]
    pub fn new_for_profile(
        pins: PinnedFingerprints,
        unpinned: UnpinnedHostPolicy,
        profile: TlsProfile,
    ) -> Self {
        Self {
            pins,
            unpinned,
            require_sha384: profile.requires_sha384_pins(),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for FingerprintPinServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let host = server_name_host_key(server_name);
        if let Some(set) = host.as_deref().and_then(|h| self.pins.get(h)) {
            use sha2::{Digest, Sha256, Sha384};
            let fp256: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            let fp384: [u8; 48] = Sha384::digest(end_entity.as_ref()).into();
            return if allowlist_pins_contains_ct(set, &fp256, &fp384, self.require_sha384) {
                pins::verify_cert_x509_validity(end_entity, now)?;
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else if self.require_sha384 {
                Err(rustls::Error::General(format!(
                    "peer server cert sha384 fingerprint {} not pinned for host {} \
                     (cnsa2 requires sha384:<96-hex> certificate pin)",
                    hex_short_bytes(&fp384),
                    host.as_deref().unwrap_or("<unknown>")
                )))
            } else {
                Err(rustls::Error::General(format!(
                    "peer server cert fingerprint {} not pinned for host {}",
                    hex_short(&fp256),
                    host.as_deref().unwrap_or("<unknown>")
                )))
            };
        }
        match self.unpinned {
            UnpinnedHostPolicy::AcceptAny => {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            UnpinnedHostPolicy::Reject => Err(rustls::Error::General(format!(
                "peer server cert host {} is not pinned (peer-fingerprint pinning is \
                 enabled and fail-closed); add its SHA-256 or SHA-384 pin to {FED_PEER_FINGERPRINTS_ENV}",
                host.as_deref().unwrap_or("<unknown>")
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_signature_verification_algorithms().supported_schemes()
    }
}

/// Build a rustls `ClientConfig` that PINS peer server certs (#1678, #10521)
/// using the resolved [`TlsProfile`].
pub fn build_rustls_pinning_client_config(
    pins: PinnedFingerprints,
    client_cert_path: Option<&Path>,
    client_key_path: Option<&Path>,
) -> Result<rustls::ClientConfig> {
    let profile = resolve_tls_profile()?;
    build_rustls_pinning_client_config_with_profile(
        pins,
        client_cert_path,
        client_key_path,
        profile,
    )
}

/// Build a rustls `ClientConfig` that PINS peer server certs (#1678, #10521)
/// enforcing an explicit [`TlsProfile`].
///
/// Under [`TlsProfile::Cnsa2`], enforces TLS 1.3 ONLY, `MLKEM1024` ONLY,
/// `TLS_AES_256_GCM_SHA384` ONLY, and SHA-384 certificate pins ONLY (zero
/// silent downgrade).
pub fn build_rustls_pinning_client_config_with_profile(
    pins: PinnedFingerprints,
    client_cert_path: Option<&Path>,
    client_key_path: Option<&Path>,
    profile: TlsProfile,
) -> Result<rustls::ClientConfig> {
    install_default_tls_crypto_provider();
    let verifier = Arc::new(FingerprintPinServerVerifier::new_for_profile(
        pins,
        UnpinnedHostPolicy::Reject,
        profile,
    ));
    let provider = Arc::new(tls_crypto_provider_for_profile(profile));
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .with_context(|| {
            format!(
                "failed to configure pinning rustls protocol versions for profile `{}`",
                profile.as_str()
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let config = match (client_cert_path, client_key_path) {
        (Some(cert_path), Some(key_path)) => {
            warn_if_key_perms_loose(key_path);
            let cert_pem = pins::read_tls_pem_capped(cert_path, "client cert")?;
            let key_pem = pins::read_tls_pem_capped(key_path, "client key")?;
            let certs = rustls_pki_pem_iter_certs(&cert_pem)?;
            let key = rustls_pki_pem_parse_private_key(&key_pem)?;
            builder
                .with_client_auth_cert(certs, key)
                .context("failed to build pinning rustls ClientConfig with client cert")?
        }
        _ => builder.with_no_client_auth(),
    };
    Ok(config)
}

/// Custom `ClientCertVerifier` supporting both SHA-256 and SHA-384 certificate
/// pins (`#10521` Phase 1), with fail-closed SHA-384 enforcement under `cnsa2`.
#[derive(Debug)]
pub struct CertPinAllowlistVerifier {
    allowlist: HashSet<CertPin>,
    require_sha384: bool,
}

impl CertPinAllowlistVerifier {
    /// Construct a pin allowlist verifier. Set `require_sha384 = true` for
    /// [`TlsProfile::Cnsa2`].
    #[must_use]
    pub fn new(allowlist: HashSet<CertPin>, require_sha384: bool) -> Self {
        Self {
            allowlist,
            require_sha384,
        }
    }
}

impl rustls::server::danger::ClientCertVerifier for CertPinAllowlistVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256, Sha384};
        let fp256: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let fp384: [u8; 48] = Sha384::digest(end_entity.as_ref()).into();
        if allowlist_pins_contains_ct(&self.allowlist, &fp256, &fp384, self.require_sha384) {
            pins::verify_cert_x509_validity(end_entity, now)?;
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        } else if self.require_sha384 {
            Err(rustls::Error::General(format!(
                "client cert sha384 fingerprint {} not in mTLS allowlist \
                 (cnsa2 requires sha384:<96-hex> certificate pin)",
                hex_short_bytes(&fp384)
            )))
        } else {
            Err(rustls::Error::General(format!(
                "client cert fingerprint {} not in mTLS allowlist",
                hex_short(&fp256)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_signature_verification_algorithms().supported_schemes()
    }
}

/// Custom `ClientCertVerifier` that accepts only client certs whose SHA-256
/// DER fingerprint is on the allowlist. Ignores CA chain — fingerprint
/// pinning is the trust anchor here, same model as SSH `known_hosts`.
#[derive(Debug)]
pub struct FingerprintAllowlistVerifier {
    pub allowlist: HashSet<[u8; 32]>,
}

impl rustls::server::danger::ClientCertVerifier for FingerprintAllowlistVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        let fp: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if allowlist_contains_ct(&self.allowlist, &fp) {
            pins::verify_cert_x509_validity(end_entity, now)?;
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "client cert fingerprint {} not in mTLS allowlist",
                hex_short(&fp)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_signature_verification_algorithms().supported_schemes()
    }
}

/// `ServerCertVerifier` that accepts ANY peer certificate — it performs no
/// server-identity check whatsoever.
///
/// # Threat model (#224 → #1678 → #1794 → #2448)
///
/// The historical compensating argument was that the PEER fingerprint-pins
/// OUR client cert via `--mtls-allowlist`, so a spoofed server that lacks our
/// client key is filtered at the peer's `ClientCertVerifier`. **That argument
/// is directionally incomplete and no longer load-bearing** (#2448): it
/// protects the PEER from an impostor CLIENT; it does not protect US from an
/// impostor SERVER. Since federation replicates PLAINTEXT memory content
/// (NOT end-to-end encrypted — `src/encryption/mod.rs`, #1968), an adversary
/// in DNS or BGP position who presents any certificate would complete the
/// handshake and receive everything this node pushes. Confidentiality, not
/// integrity, is what breaks: inbound content is separately authenticated by
/// `AI_MEMORY_FED_REQUIRE_SIG` (#29) / `_WRITE_SIG` (#94) / nonce (#30) /
/// peer enrollment (#43).
///
/// # Current status — production-unreachable by default
///
/// - Outbound peer server-cert PINNING (`AI_MEMORY_FED_PEER_FINGERPRINTS`,
///   #1678) shipped at v0.8.0 and is the strongest control.
/// - The CLI sync path CA-validates by default (#1794).
/// - #2448 removed the last production constructor that installed this
///   verifier by default, and gated the remaining accept-any disposition
///   behind [`FED_REQUIRE_SERVER_VERIFY_ENV`] (default ON ⇒ refused).
///
/// In-tree, this type now survives for TEST harnesses that must speak to a
/// self-signed fixture server (`tests/mtls_nodelay_acceptor.rs`). **Do not
/// wire it into any production path**; the MCP / CLI / HTTP-app clients use
/// the default rustls verifier with platform roots. Removing the `Dangerous`
/// prefix from the type name would obscure the trade-off and is rejected.
/// Operator guidance lives in `docs/federation.md` §"Outbound peer
/// server-cert pinning".
#[derive(Debug)]
pub struct DangerousAnyServerVerifier;

impl rustls::client::danger::ServerCertVerifier for DangerousAnyServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &tls_signature_verification_algorithms(),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        tls_signature_verification_algorithms().supported_schemes()
    }
}

/// Shared serialization lock for any test that mutates the process-wide
/// `AI_MEMORY_FED_PEER_FINGERPRINTS` env var. `env::set_var`/`remove_var`
/// are process-global, so the `tls` unset-path test and the
/// `federation::peer` build-pinning coverage test (different modules, same
/// test binary) MUST take this lock or they race (the #5d4e3ca3 parallel-
/// global-state flake class). Poison-tolerant: a panicking test still yields
/// the guard so the next test isn't blocked.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn fed_pin_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
#[allow(unsafe_code)]
mod pinned_tests {
    use super::tls_tests::bogus_dss;
    use super::*;

    // -----------------------------------------------------------------------
    // DangerousAnyServerVerifier — the sync-daemon's client-side verifier.
    // verify_server_cert always Ok; the signature methods delegate to the
    // ring provider exactly like the server-side verifier above.
    // -----------------------------------------------------------------------

    #[test]
    fn test_dangerous_any_server_verifier_accepts_any_cert() {
        use rustls::client::danger::ServerCertVerifier;
        install_default_tls_crypto_provider();
        let verifier = DangerousAnyServerVerifier;
        let cert = rustls::pki_types::CertificateDer::from(b"any bytes here".to_vec());
        let server_name = rustls::pki_types::ServerName::try_from("example.com").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        let result = verifier.verify_server_cert(&cert, &[], &server_name, &[], now);
        assert!(
            result.is_ok(),
            "DangerousAnyServerVerifier accepts any cert (compensating mTLS control)"
        );
    }

    #[test]
    fn test_dangerous_any_server_verifier_signature_methods_run() {
        use rustls::client::danger::ServerCertVerifier;
        install_default_tls_crypto_provider();
        let verifier = DangerousAnyServerVerifier;
        let schemes = verifier.supported_verify_schemes();
        assert!(!schemes.is_empty());

        let cert = rustls::pki_types::CertificateDer::from(vec![0u8; 32]);
        let dss = bogus_dss();
        let _ = verifier.verify_tls12_signature(b"bogus message", &cert, &dss);
        let _ = verifier.verify_tls13_signature(b"bogus message", &cert, &dss);
    }

    #[test]
    fn peer_fingerprint_env_unset_returns_none() {
        let _g = super::fed_pin_env_lock();
        // SAFETY: serialised via fed_pin_env_lock(); the only other writer of
        // this var (the federation::peer build-pinning test) takes the same
        // lock, so no concurrent reader observes the transient state.
        unsafe {
            std::env::remove_var(FED_PEER_FINGERPRINTS_ENV);
        }
        assert!(peer_fingerprint_map_from_env().unwrap().is_none());
    }

    /// #2448 — the require-flag follows the house default-ON federation-knob
    /// grammar: only an explicit falsy token disables it.
    #[test]
    fn server_verify_required_default_on_grammar_2448() {
        let _guard = fed_pin_env_lock();
        // SAFETY: the process-wide env mutation is serialized by the shared
        // federation-TLS test lock taken above.
        unsafe { std::env::remove_var(FED_REQUIRE_SERVER_VERIFY_ENV) };
        assert!(server_verify_required(), "unset ⇒ required (fail-closed)");
        for falsy in ["0", "false", "no", "off", " off "] {
            unsafe { std::env::set_var(FED_REQUIRE_SERVER_VERIFY_ENV, falsy) };
            assert!(!server_verify_required(), "{falsy:?} ⇒ permissive");
        }
        for truthy in ["1", "true", "yes", "on", "", "banana"] {
            unsafe { std::env::set_var(FED_REQUIRE_SERVER_VERIFY_ENV, truthy) };
            assert!(server_verify_required(), "{truthy:?} ⇒ required");
        }
        unsafe { std::env::remove_var(FED_REQUIRE_SERVER_VERIFY_ENV) };
    }

    /// #2677 → #3705 — the scheme guard refuses EVERY http:// peer: the
    /// spoofed-loopback shapes as before, and (since the mandate) the
    /// literal loopback forms too, hatch or no hatch.
    #[test]
    fn validate_peer_url_refuses_every_http_peer_3705() {
        let _g = fed_pin_env_lock();
        // SAFETY: single-threaded unit test under process-wide pin lock.
        unsafe {
            std::env::set_var(FED_ALLOW_PLAINTEXT_PEERS_ENV, "1");
        }
        for peer in [
            "http://127.0.0.1.evil.com:9077",
            "http://localhost.evil.com:9077",
            "http://evil.com/?x=127.0.0.1",
            "http://127.0.0.2:9077",
            "http://127.0.0.1:9077",
            "http://localhost:9077",
            "http://[::1]:9077",
            "http://2130706433/",
            "http://0x7f000001/",
        ] {
            let err = validate_peer_url_scheme(peer)
                .expect_err("#3705: every http:// peer must be REFUSED, loopback included");
            assert!(
                err.contains(crate::transit_encryption::ISSUE_TAG) && err.contains("https://"),
                "{peer}: {err}"
            );
        }
        // SAFETY: as above.
        unsafe {
            std::env::remove_var(FED_ALLOW_PLAINTEXT_PEERS_ENV);
        }
        assert!(validate_peer_url_scheme("https://127.0.0.1:9077").is_ok());
        assert!(!plaintext_peers_allowed(), "the hatch is closed for good");
    }
}
