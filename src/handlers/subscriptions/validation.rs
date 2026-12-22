// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Request DTOs and pure validation helpers for subscription HTTP handlers.

use axum::{Json, http::StatusCode, response::IntoResponse};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub struct SubscribeBody {
    /// Webhook URL — required for the MCP contract, optional for the S33
    /// namespace-subscription shape.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub events: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub namespace_filter: Option<String>,
    #[serde(default)]
    pub agent_filter: Option<String>,
    /// S33 shape: caller-supplied namespace to track.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Optional explicit subscriber id.
    #[serde(default)]
    pub agent_id: Option<String>,
}

#[derive(Deserialize)]
pub struct UnsubscribeQuery {
    #[serde(default)]
    pub id: Option<String>,
    /// S33 shape: (`agent_id`, namespace) lookup.
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Deserialize)]
pub struct ListSubscriptionsQuery {
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// Resolved target URL and filters after normalizing the webhook and S33
/// `{agent_id, namespace}` request shapes.
pub(super) struct ResolvedSubscribeTarget {
    pub(super) url: String,
    #[cfg_attr(not(feature = "sal"), allow(dead_code))]
    pub(super) url_was_synthesized: bool,
    pub(super) namespace_filter: Option<String>,
    pub(super) agent_filter: Option<String>,
}

/// Backend-agnostic subscription registration input handed to the postgres
/// and sqlite storage paths after identity and HMAC gates pass.
pub(super) struct SubscribeSpec<'a> {
    pub(super) caller: &'a str,
    pub(super) events: String,
    pub(super) secret: Option<&'a str>,
    pub(super) target: ResolvedSubscribeTarget,
}

/// R3-S1.HMAC (v0.7.0 fix campaign 2026-05-13): 400 response returned when
/// neither a per-subscription secret nor a server-wide HMAC secret is present.
pub(super) fn hmac_secret_missing_response() -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "HMAC secret required: configure per-subscription `hmac_secret` or server-wide `[hooks.subscription] hmac_secret`",
            "hint": "Pass `secret: <value>` in the subscribe request body, OR set [hooks.subscription] hmac_secret in the daemon config. \
                    Unsigned subscription dispatch was disabled in v0.7.0 (fix campaign R3-S1.HMAC, 2026-05-13)."
        })),
    )
        .into_response()
}

/// Rewrite S33's `{agent_id, namespace}` body into the webhook shape, or
/// return the caller-supplied webhook URL and filters unchanged.
pub(super) fn resolve_subscribe_target(
    caller: &str,
    url: Option<String>,
    namespace: Option<String>,
    namespace_filter: Option<String>,
    agent_filter: Option<String>,
) -> Result<ResolvedSubscribeTarget, axum::response::Response> {
    if let Some(u) = url {
        return Ok(ResolvedSubscribeTarget {
            url: u,
            url_was_synthesized: false,
            namespace_filter,
            agent_filter,
        });
    }
    let Some(ns) = namespace else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "url or namespace is required"})),
        )
            .into_response());
    };
    // Synthetic loopback URL — round-trips the (agent_id, namespace)
    // pair through the wire shape. It is NOT excluded from dispatch:
    // the row is stored as an ordinary subscription with no marker,
    // and `dispatch_event_postgres` matches and enqueues it like any
    // other. Delivery to `https://localhost/...` is then refused by
    // the dispatch-time SSRF guard and recorded as a failed delivery
    // (DLQ reason `DNS_SSRF_REJECTED`), unless the operator enabled
    // `allow_loopback_webhooks`, in which case a localhost POST is
    // attempted. We mark it so the REGISTRATION-time SSRF guard can
    // skip the loopback rejection — H11's allow_loopback_webhooks knob
    // gates real callers, not internally-synthesized stubs.
    let synthetic = format!("https://localhost/_ns/{caller}/{ns}");
    Ok(ResolvedSubscribeTarget {
        url: synthetic,
        url_was_synthesized: true,
        namespace_filter: Some(ns),
        agent_filter: agent_filter.or_else(|| Some(caller.to_owned())),
    })
}

#[cfg(test)]
mod tests {
    use super::hmac_secret_missing_response;
    use axum::{body::to_bytes, http::StatusCode};

    #[tokio::test]
    async fn hmac_secret_missing_error_names_hooks_subscription_10793() {
        let resp = hmac_secret_missing_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = to_bytes(resp.into_body(), 16 * 1024).await.expect("body");
        let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let err = payload["error"].as_str().expect("error string");
        assert!(
            err.contains("[hooks.subscription] hmac_secret"),
            "expected [hooks.subscription] hmac_secret in error, got: {err}"
        );
        assert!(
            !err.contains("[security] hmac_secret"),
            "stale [security] hmac_secret reference must be gone, got: {err}"
        );
    }
}
