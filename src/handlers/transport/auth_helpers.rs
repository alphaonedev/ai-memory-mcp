// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use axum::{
    Json,
    extract::{ConnectInfo, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};

/// Constant-time byte-slice equality. Doesn't short-circuit on the
/// first mismatched byte, preventing timing-oracle leaks of secret
/// material. Used for API-key comparison (#301 hardening item 3).
///
/// v0.7.0 #1060 (Agent-2 #7) — the length-mismatch early-return at
/// the top of this function leaks `len(a) == len(b)` via timing,
/// which an attacker timing many requests with varying-length
/// `X-API-Key` headers can use to learn the configured key's exact
/// byte length, reducing the brute-force search space.
///
/// We close the leak by running the constant-time compare over
/// `max(a.len(), b.len())` bytes regardless of length match.
/// The shorter side is XORed against zero (effectively
/// `b[i] ^ 0 != 0` whenever `b[i] != 0`), and a separate
/// `len_mismatch` flag is OR'd into the diff accumulator so the
/// final `diff == 0` test fires only when both the lengths match
/// AND every byte matches. The runtime is dominated by the longer
/// of the two slices, so an attacker can't distinguish "length
/// mismatch" from "byte mismatch on the same length" via timing.
#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_a = a.len();
    let len_b = b.len();
    let max_len = len_a.max(len_b);
    let mut diff: u8 = 0;
    // OR a length-mismatch flag into the diff so a final-byte XOR
    // can't accidentally produce diff=0 when the lengths differ.
    // Cast is safe: `(len_a ^ len_b) != 0` collapses to a bool.
    diff |= u8::from(len_a != len_b);
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// #9354 — a configured shared key, non-empty after `str::trim` by
/// construction: the private field is reachable only through [`Self::new`],
/// so no compare site can hold a blank expected key (per ERRORS-09).
#[derive(Clone, Copy)]
pub(crate) struct ConfiguredKey<'a>(&'a str);

impl<'a> ConfiguredKey<'a> {
    /// `None` for a key that is empty or whitespace (Unicode `White_Space`,
    /// so U+00A0 too). A non-blank key is kept byte for byte, padding included.
    pub(crate) fn new(raw: &'a str) -> Option<Self> {
        (!raw.trim().is_empty()).then_some(Self(raw))
    }

    /// Constant-time compare of a presented credential with this key.
    pub(crate) fn matches(self, presented: &str) -> bool {
        constant_time_eq(presented.as_bytes(), self.0.as_bytes())
    }
}

/// #9354 (ruling 28907a4f) — the boot WARN for a configured `api_key` that is
/// blank. It names the remedy and never carries the configured value.
const BLANK_KEY_BOOT_WARN: &str = "#9354: api_key is configured but blank (empty or \
whitespace) and is treated as no shared key: HTTP API-key auth is off and a non-loopback bind is \
refused; remedy: set top-level `api_key = \"...\"` to a non-blank secret, or remove the blank value";

/// #9354 — the daemon boot normalizer (#1903 precedent): a blank configured
/// key is no shared key, so the keyless bind guard applies, and the operator
/// is told so with [`BLANK_KEY_BOOT_WARN`]. Decision: blank is "no key" at
/// boot (never a key that matches a blank header) because the bind guard
/// then refuses a routable bind; past boot, a blank key is refused closed.
pub(crate) fn boot_shared_key(configured: Option<&str>) -> Option<String> {
    let key = configured.and_then(ConfiguredKey::new);
    if configured.is_some() && key.is_none() {
        tracing::warn!("{BLANK_KEY_BOOT_WARN}");
    }
    key.map(|k| k.0.to_string())
}

/// #2502 — peer source for auth-failure backoff: the TCP peer IP from
/// `ConnectInfo` (wired by `into_make_service_with_connect_info` in `serve`).
/// NEVER a client header: the tree has no trusted-proxy setting, so a
/// header-derived source would let an attacker lock someone else out with a
/// forged header. `None` (a router driven without a TCP listener, as in
/// tests) passes through to normal auth with no backoff.
/// See `handlers::auth_backoff` for the policy.
pub(super) fn auth_backoff_source(req: &Request) -> Option<IpAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|peer| peer.0.ip())
}

/// #2502 — the backoff refusal: `429` + `Retry-After`, ONE closed-vocabulary
/// body. Rendered only here, so the shared-key and per-agent-key paths are
/// byte-identical and the body never says whether the key exists or which
/// path failed (uniform refusal).
pub(super) fn backoff_refusal(retry_after_secs: u64) -> Response {
    let retry = axum::http::HeaderValue::from_str(&retry_after_secs.to_string())
        .unwrap_or_else(|_| axum::http::HeaderValue::from_static("1"));
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, retry)],
        Json(json!({"error": super::super::auth_backoff::AUTH_BACKOFF_ERROR})),
    )
        .into_response()
}
