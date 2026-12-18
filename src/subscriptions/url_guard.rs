// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, Result, anyhow};

/// #8655: caller-owned display, with the parser cause retained (ERRORS-11/15).
#[derive(Debug)]
pub(super) struct WebhookUrlParseError {
    source: Box<dyn std::error::Error + Send + Sync>,
    origin: String,
}

impl std::fmt::Display for WebhookUrlParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid webhook URL: {}", self.origin)
    }
}

impl std::error::Error for WebhookUrlParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// #8655: one client-parser authority for registration and resolver pinning.
/// ERRORS-09 / PERF-15: construction requires an HTTP(S) host and nonzero port.
#[derive(Debug)]
pub(super) struct WebhookAuthority {
    pub(super) host: String,
    pub(super) port: std::num::NonZeroU16,
    pub(super) plaintext: bool,
}

// ERRORS-11/15: typed caller-owned Display preserves the original parser cause.
pub(super) fn parse_webhook_url(
    url: &str,
) -> std::result::Result<reqwest::Url, WebhookUrlParseError> {
    reqwest::Url::parse(url).map_err(|source| WebhookUrlParseError {
        source: Box::new(source),
        origin: crate::url_display::url_origin(url),
    })
}

/// #8649 on the client-parser authority (#8655): the explicit port text, when
/// any, is checked before the URL parse so every invalid form (zero, empty,
/// overflow, signed) reads one reason. Refuse-only: the host and effective
/// port still come from the parsed URL, never from this raw slice.
pub(super) fn check_raw_explicit_port(url: &str) -> Result<()> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Ok(());
    };
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    normalize_webhook_host_port(host_port, &scheme.to_ascii_lowercase()).map(|_| ())
}

impl WebhookAuthority {
    pub(super) fn parse(url: &str) -> Result<Self> {
        check_raw_explicit_port(url)?;
        let parsed = parse_webhook_url(url)?;
        let shown = crate::url_display::url_origin(url);
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(anyhow!("webhook URL scheme must be https: {shown}"));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("webhook URL has no host: {shown}"))?;
        let port = parsed
            .port_or_known_default()
            .and_then(std::num::NonZeroU16::new)
            .ok_or_else(|| anyhow!("webhook URL requires a nonzero port: {shown}"))?;
        Ok(Self {
            host: host.to_owned(),
            port,
            plaintext: parsed.scheme() == "http",
        })
    }
}

/// #3822 — append the default HTTP port (`:80`) to a bracket/colon-normalized
/// `host_port` that omits one, so `ToSocketAddrs` resolves it. Inference egress
/// instead derives its canonical host and port from `reqwest::Url` (#8650).
pub(crate) fn host_port_with_default_http_port(host_port: &str) -> String {
    format!("{host_port}:80")
}

/// #6401 / #4075: webhook pins use the scheme default when no port is explicit.
/// The inference HTTP-only helper above retains its existing contract.
fn webhook_host_port_for_scheme(host_port: &str, scheme: &str) -> String {
    const HTTPS_DEFAULT_PORT: u16 = 443;
    if scheme == "https" {
        format!("{host_port}:{HTTPS_DEFAULT_PORT}")
    } else {
        host_port_with_default_http_port(host_port)
    }
}

/// Normalize only the webhook resolver authority, retaining its original host spelling.
pub(super) fn normalize_webhook_host_port(host_port: &str, scheme: &str) -> Result<String> {
    // #8649: reject invalid explicit ports before DNS and its fail-open override.
    let explicit_port =
        if let Some(close_idx) = host_port.strip_prefix('[').and(host_port.find(']')) {
            host_port[close_idx + 1..].strip_prefix(':')
        } else {
            host_port.rsplit_once(':').map(|(_, port)| port)
        };
    if let Some(port) = explicit_port {
        port.parse::<std::num::NonZeroU16>()
            .context("webhook URL has an invalid explicit port")?;
        return Ok(host_port.to_string());
    }
    Ok(webhook_host_port_for_scheme(host_port, scheme))
}

/// `true` when the operator opted into the legacy permissive SSRF
/// posture via `AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL` (`1` / `true`).
/// Shared by the resolution-failure branch and the RFC 1035
/// hostname-shape branch so the two read the override identically.
pub(super) fn ssrf_dns_fail_open() -> bool {
    std::env::var("AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL")
        .map(|v| crate::security_profile::is_truthy(&v))
        .unwrap_or(false)
}

/// RFC 1035 §2.3.4 hostname shape check: every dot-separated label
/// must be 1..=63 octets and the whole name (sans one optional
/// trailing dot) must be <=253 octets. Returns `true` when the host
/// VIOLATES the shape.
///
/// FX-Fwin (#1053 follow-up) — `getaddrinfo(3)` is documented to
/// reject an oversized label with `EAI_*`, but Windows' resolver
/// does NOT enforce the 63-octet ceiling at the API boundary (it
/// synthesizes a hit / returns `Ok`), so the cross-platform CI
/// `Check (windows-latest)` job saw the SSRF guard pass an oversized
/// label that macOS/Linux reject. A portable SSRF guard must
/// validate the shape itself rather than delegating to libc. IP
/// literals (no oversized labels) are unaffected.
pub(super) fn hostname_shape_invalid(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 {
        return true;
    }
    name.split('.')
        .any(|label| label.is_empty() || label.len() > 63)
}

// `::a.b.c.d`, and the well-known NAT64 prefix `64:ff9b::/96`) into their
// IPv4 form before applying SSRF checks. Without this, `Ipv6Addr::is_loopback()`
// and the v6 branch of `is_private` silently miss `::ffff:127.0.0.1`,
// `::ffff:10.0.0.1`, `::ffff:169.254.1.1`, and similar bypasses.
pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            // #6687: preserve the IPv6 meanings of :: and ::1, but classify
            // IPv4-compatible and mapped addresses by the embedded IPv4 value.
            if !v6.is_unspecified()
                && !v6.is_loopback()
                && let Some(v4) = v6.to_ipv4()
            {
                return IpAddr::V4(v4);
            }
            let segs = v6.segments();
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let v4_bits = (u32::from(segs[6]) << 16) | u32::from(segs[7]);
                return IpAddr::V4(Ipv4Addr::from(v4_bits));
            }
            IpAddr::V6(v6)
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub(crate) fn is_loopback_normalized(ip: IpAddr) -> bool {
    normalize_ip(ip).is_loopback()
}

// #3822 (A4, 5-agent vote 4d3ea1c5) — `is_private` split into named
// pub(crate) sub-predicates so the internal-only inference-egress classifier
// (`src/egress.rs`) can reuse the EXACT same specificity leg. Each predicate
// takes an ALREADY-`normalize_ip`'d address (the caller normalizes once);
// `is_private` recomposes them BYTE-IDENTICALLY (the OR of the same set it
// always had). The SSRF pins are the specificity leg and stay green.

/// RFC1918 IPv4 private space (10/8, 172.16/12, 192.168/16) OR RFC4193 IPv6
/// ULA (fc00::/7). Input is `normalize_ip`'d.
pub(crate) fn is_rfc1918_or_ula(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00, // ULA fc00::/7
    }
}

/// RFC6598 CGNAT / carrier-grade-NAT space (100.64.0.0/10). IPv4-only; input
/// is `normalize_ip`'d. #1847.
pub(crate) fn is_cgnat(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 0x40
        }
        IpAddr::V6(_) => false,
    }
}

/// Link-local / multicast / broadcast / unspecified — addresses that are
/// never a legitimate off-host internal endpoint (the kernel routes
/// `0.0.0.0` / `[::]` to a local listener; link-local is unrouted). Input is
/// `normalize_ip`'d.
pub(crate) fn is_link_local_or_special(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
            // link-local fe80::/10
        }
    }
}

/// #3822 — a KNOWN cloud-metadata-service literal. NOT part of `is_private`
/// (169.254.169.254 is already link-local, fd00:ec2::254 already ULA); this
/// is a NEW predicate the internal-only egress classifier consults so a
/// metadata literal is refused even when it falls inside an otherwise-allowed
/// range — notably `100.100.100.200` (cloud provider metadata) is inside the CGNAT
/// /10, so "metadata beats CGNAT". Input is `normalize_ip`'d.
pub(crate) fn is_metadata_literal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o == [169, 254, 169, 254] || o == [100, 100, 100, 200]
        }
        // fd00:ec2::254 (AWS IMDS over IPv6).
        IpAddr::V6(v6) => v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254],
    }
}

pub(super) fn is_private(ip: IpAddr) -> bool {
    // Recompose BYTE-IDENTICALLY: the OR of exactly the same set as before,
    // over the normalized address. (`is_metadata_literal` is deliberately NOT
    // ORed in here — it is an egress-classifier concern, and every metadata
    // literal is already covered by link-local / ULA above.)
    let ip = normalize_ip(ip);
    is_rfc1918_or_ula(ip) || is_cgnat(ip) || is_link_local_or_special(ip)
}
