// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP subscription management handlers.

use crate::errors::MemoryError;
use crate::models::field_names;
use crate::param_names;
use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

// --- D1.4 (#985): per-tool McpTool impls for `memory_subscribe` and
// `memory_unsubscribe` (governance family) ---

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_subscribe`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SubscribeRequest {
    /// https URL (http only for loopback). SSRF guard rejects private IPs.
    pub url: String,

    /// Comma-list or *. Events: memory_store, memory_delete, memory_promote.
    #[serde(default)]
    pub events: Option<String>,

    /// HMAC secret. Omit for unsigned.
    #[serde(default)]
    pub secret: Option<String>,

    /// Exact namespace match.
    #[serde(default)]
    pub namespace_filter: Option<String>,

    /// agent_id filter.
    #[serde(default)]
    pub agent_filter: Option<String>,

    #[schemars(description = "#912 event-type subset.")]
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_subscribe`.
#[allow(dead_code)]
pub struct SubscribeTool;

impl McpTool for SubscribeTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_SUBSCRIBE
    }
    fn description() -> &'static str {
        "Register a webhook subscription for memory events."
    }
    fn docs() -> &'static str {
        "Webhook subscription. HMAC-SHA256 signed via X-Ai-Memory-Signature when secret supplied. https required (http only for loopback). Secret stored hashed only."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<SubscribeRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_unsubscribe`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct UnsubscribeRequest {
    pub id: String,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_unsubscribe`.
#[allow(dead_code)]
pub struct UnsubscribeTool;

impl McpTool for UnsubscribeTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_UNSUBSCRIBE
    }
    fn description() -> &'static str {
        "Delete a subscription by id."
    }
    fn docs() -> &'static str {
        "Delete subscription. DLQ rows retained for audit."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<UnsubscribeRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

pub fn handle_subscribe(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let created_by =
        crate::identity::resolve_agent_id(None, mcp_client).map_err(|e| e.to_string())?;
    handle_subscribe_as_created_by(conn, params, &created_by)
        .map_err(|e| crate::error_text::mcp_error_text(&e))
}

/// #3433: CLI has already resolved the caller via the global `--agent-id`
/// ladder. Never feed it through the MCP client-name / ambient-identity
/// ladder (that is how FX-C3 stamped `host:<hostname>` and evaluated the
/// registration gate against the wrong principal).
pub fn handle_subscribe_as_created_by(
    conn: &rusqlite::Connection,
    params: &Value,
    created_by: &str,
) -> Result<Value, MemoryError> {
    let url = params["url"]
        .as_str()
        .ok_or_else(|| MemoryError::ValidationFailed("url is required".into()))?;
    let secret = params["secret"].as_str();
    let namespace_filter = params[param_names::NAMESPACE_FILTER].as_str();
    let agent_filter = params[param_names::AGENT_FILTER].as_str();

    // R3-S1.HMAC (v0.7.0 fix campaign 2026-05-13): refuse subscription
    // registration when neither a per-subscription `secret` nor a
    // server-wide `[hooks.subscription] hmac_secret` is configured.
    // Mirrors the HTTP subscribe handler — see
    // `crate::handlers::subscribe` for the rationale.
    if secret.is_none_or(str::is_empty) && crate::config::active_hooks_hmac_secret().is_none() {
        return Err(MemoryError::ValidationFailed(
            "HMAC secret required: configure per-subscription `hmac_secret` or \
             server-wide `[hooks.subscription] hmac_secret`. Pass `secret: <value>` in the \
             tool call, OR set [hooks.subscription] hmac_secret in the daemon \
             config. Unsigned subscription dispatch was disabled in v0.7.0 \
             (fix campaign R3-S1.HMAC, 2026-05-13)."
                .into(),
        ));
    }

    // P5 (G9) + #3370: strict validation of `event_types` (reject non-array,
    // non-string elements, empty array, and unknown event names) and `events`
    // (reject non-string or unknown tokens when `event_types` is absent).
    let event_types: Option<Vec<String>> = match params.get(field_names::EVENT_TYPES) {
        None | Some(Value::Null) => None,
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err(MemoryError::ValidationFailed(format!(
                    "event_types must not be empty; valid types: {:?}",
                    crate::subscriptions::WEBHOOK_EVENT_TYPES
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    MemoryError::ValidationFailed(
                        "event_types entries must all be strings".to_string(),
                    )
                })?;
                if !crate::subscriptions::WEBHOOK_EVENT_TYPES.contains(&s) {
                    return Err(MemoryError::ValidationFailed(format!(
                        "unknown webhook event type {s:?}; valid types: {:?}",
                        crate::subscriptions::WEBHOOK_EVENT_TYPES
                    )));
                }
                out.push(s.to_string());
            }
            Some(out)
        }
        Some(_) => {
            return Err(MemoryError::ValidationFailed(
                "event_types must be an array of strings".to_string(),
            ));
        }
    };
    let effective_events: String = if let Some(ref et) = event_types {
        et.join(",")
    } else {
        match params.get("events") {
            None | Some(Value::Null) => "*".to_string(),
            Some(Value::String(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(MemoryError::ValidationFailed(
                        "events must not be empty".to_string(),
                    ));
                }
                if trimmed == "*" {
                    "*".to_string()
                } else {
                    let mut normalized = Vec::new();
                    for part in trimmed.split(',') {
                        let tok = part.trim();
                        if tok.is_empty()
                            || (tok != "*"
                                && !crate::subscriptions::WEBHOOK_EVENT_TYPES.contains(&tok))
                        {
                            return Err(MemoryError::ValidationFailed(format!(
                                "unknown webhook event type {tok:?}; valid types: {:?}",
                                crate::subscriptions::WEBHOOK_EVENT_TYPES
                            )));
                        }
                        normalized.push(tok);
                    }
                    normalized.join(",")
                }
            }
            Some(_) => {
                return Err(MemoryError::ValidationFailed(
                    "events must be a string".to_string(),
                ));
            }
        }
    };

    // Require the caller to be a registered agent (#301 item 4).
    // MCP stdio is single-tenant per process, but the same tool set is
    // exposed on the HTTP daemon where a caller might not be attested.
    // Registration in `_agents` is cheap (single memory_agent_register
    // call) and provides an audit trail; refusing unregistered
    // subscribers closes the "any MCP client owns the webhook fleet"
    // hole flagged by the v0.6.0 security review.
    let registered = crate::db::list_agents(conn)
        .map_err(|e| crate::error_text::log_foreign(crate::error_text::site::LIST_AGENTS, e))?
        .into_iter()
        .any(|a| a.agent_id == created_by);
    if !registered {
        return Err(MemoryError::ValidationFailed(format!(
            "agent {created_by:?} is not registered; call memory_agent_register before memory_subscribe"
        )));
    }

    crate::subscriptions::validate_url(url)
        .map_err(|e| MemoryError::ValidationFailed(e.to_string()))?;

    let id = crate::subscriptions::insert(
        conn,
        &crate::subscriptions::NewSubscription {
            url,
            events: &effective_events,
            secret,
            namespace_filter,
            agent_filter,
            created_by: Some(created_by),
            event_types: event_types.as_deref(),
        },
    )
    .map_err(|e| crate::error_text::log_foreign("subscription_insert", e))?;

    // `#3370` — Echo the actually stored `events` CSV (reflecting `event_types`
    // when provided) instead of the raw default `"*"`.
    let mut response = json!({
        "id": id,
        "url": url,
        "events": effective_events,
        (field_names::NAMESPACE_FILTER): namespace_filter,
        (field_names::AGENT_FILTER): agent_filter,
        (field_names::CREATED_BY): created_by,
    });
    if let Some(et) = &event_types {
        response[field_names::EVENT_TYPES] = json!(et);
    }
    Ok(response)
}

pub fn handle_unsubscribe(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    // Cross-tenant authorization (#870, security-high, 2026-05-18):
    // scope the DELETE to the caller's resolved agent_id. Without this
    // any tenant could enumerate ids (via lucky guess or by exfiltrating
    // another tenant's list output) and remove the other tenant's
    // webhook fleet. The resolution chain matches `handle_subscribe`.
    let caller = crate::identity::resolve_agent_id(None, mcp_client).map_err(|e| e.to_string())?;
    handle_unsubscribe_as_caller(conn, params, &caller)
        .map_err(|e| crate::error_text::mcp_error_text(&e))
}

/// #3433: CLI has already resolved the caller. See
/// [`handle_subscribe_as_created_by`].
pub fn handle_unsubscribe_as_caller(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: &str,
) -> Result<Value, MemoryError> {
    let id = params["id"]
        .as_str()
        .ok_or_else(|| MemoryError::ValidationFailed(crate::errors::msg::ID_REQUIRED.into()))?;
    let removed = crate::subscriptions::delete(conn, id, Some(caller))
        .map_err(|e| crate::error_text::log_foreign("delete", e))?;
    Ok(json!({"id": id, "removed": removed}))
}

pub fn handle_list_subscriptions(
    conn: &rusqlite::Connection,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    // Cross-tenant authorization (#872, security-high, 2026-05-18):
    // only return subscriptions owned by the caller. Pre-fix this
    // returned every tenant's rows.
    let caller = crate::identity::resolve_agent_id(None, mcp_client).map_err(|e| e.to_string())?;
    handle_list_subscriptions_as_caller(conn, &caller)
        .map_err(|e| crate::error_text::mcp_error_text(&e))
}

/// #3433: CLI has already resolved the caller. See
/// [`handle_subscribe_as_created_by`].
pub fn handle_list_subscriptions_as_caller(
    conn: &rusqlite::Connection,
    caller: &str,
) -> Result<Value, MemoryError> {
    let subs = crate::subscriptions::list(conn, Some(caller))
        .map_err(|e| crate::error_text::log_foreign("list", e))?;
    Ok(json!({"count": subs.len(), (field_names::SUBSCRIPTIONS): subs}))
}

/// v0.7 K7 — MCP handler for `memory_subscription_replay`. Thin
/// wrapper around [`crate::subscriptions::memory_subscription_replay`]
/// that exposes the operator/governance reliability tool over the
/// MCP wire. Family: `Power` (operator-scoped, not data-plane).
pub fn handle_subscription_replay(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let subscription_id = params[param_names::SUBSCRIPTION_ID]
        .as_str()
        .ok_or("subscription_id is required")?;
    let since = params["since"]
        .as_str()
        .ok_or("since is required (RFC3339)")?;
    // v1.0.0 #3366 — `delivered_at >= ?2` is a TEXT compare; a unix-epoch
    // digit string or other non-RFC3339 cutoff silently mis-filters.
    // After refuse, bind the fixed-width UTC form so `+05:00` of the
    // same instant matches `+00:00` / `Z`.
    crate::validate::validate_rfc3339_timestamp("since", since).map_err(|e| e.to_string())?;
    let since = crate::validate::canonical_rfc3339(since);
    // v0.7.0 #1115 (SR-1 #5, HIGH) — caller-ownership gate. Pre-#1115
    // any MCP caller could pass an arbitrary `subscription_id` and
    // replay every event_payload that subscription received, including
    // cross-tenant memory snippets + namespaces. Mirrors the #872 fix
    // on `handle_list_subscriptions`: resolve the caller, look up the
    // subscription's `created_by`, and short-circuit with the same
    // wire shape as a non-existent subscription so the existence of
    // the id is not leaked.
    let caller = crate::identity::resolve_agent_id(None, mcp_client).map_err(|e| e.to_string())?;
    let owner = crate::subscriptions::get_owner(conn, subscription_id)
        .map_err(|e| crate::error_text::mcp_foreign_err("resolve_agent_id", e))?;
    let owner_matches = owner.as_deref() == Some(caller.as_str());
    if !owner_matches {
        // Identical envelope shape to "subscription found but no
        // events since cutoff" — the caller cannot distinguish "this
        // id is owned by someone else" from "this id doesn't exist"
        // from "this id exists but no events since `since`".
        return Ok(json!({
            (field_names::SUBSCRIPTION_ID): subscription_id,
            "since": since,
            "count": 0,
            "events": Vec::<Value>::new(),
        }));
    }
    crate::subscriptions::memory_subscription_replay(conn, subscription_id, &since)
        .map_err(|e| crate::error_text::mcp_foreign_err("memory_subscription_replay", e))
}

// --- D1.5 (#986): per-tool McpTool impls for the in-scope subscribe tools ---
//
// `memory_subscribe` + `memory_unsubscribe` belong to Family::Governance
// and are migrated by the sibling D1.4 (#985) sub-agent. Only the
// `list_subscriptions` (other) and `subscription_replay` (power) tools
// land here in D1.5 scope.
//
// #985/#986 integration: imports already brought in at the top of the
// file by the D1.4 governance commit (`McpTool`, `JsonSchema`,
// `Deserialize`). Duplicate `use` statements removed during cherry-pick
// integration.

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_list_subscriptions`.
/// The legacy schema is `properties: {}` — empty struct.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ListSubscriptionsRequest {}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_list_subscriptions`.
#[allow(dead_code)]
pub struct ListSubscriptionsTool;

impl McpTool for ListSubscriptionsTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_LIST_SUBSCRIPTIONS
    }
    fn description() -> &'static str {
        "List active webhook subscriptions."
    }
    fn docs() -> &'static str {
        "List subscriptions. Secrets never returned."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<ListSubscriptionsRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_subscription_replay`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SubscriptionReplayRequest {
    /// Subscription id.
    pub subscription_id: String,

    /// RFC3339 inclusive lower bound.
    pub since: String,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_subscription_replay`.
#[allow(dead_code)]
pub struct SubscriptionReplayTool;

impl McpTool for SubscriptionReplayTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_SUBSCRIPTION_REPLAY
    }
    fn description() -> &'static str {
        "Replay subscription_events since an RFC3339 timestamp."
    }
    fn docs() -> &'static str {
        "K7: replay events ordered by delivered_at asc. Each event carries delivery_status: \
         ack | failed are terminal; pending means NO terminal status was recorded, which \
         includes a delivery that settled but whose terminal status write FAILED (#3659) — \
         so pending alone cannot distinguish in-flight from lost; a row still pending past \
         the 60 s settle window is the lost case (doctor warns; reliable write is #3735)."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<SubscriptionReplayRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for the in-scope subscribe tools.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn list_subscriptions_parity_986() {
        let derived = derived_props_for::<ListSubscriptionsRequest>();
        assert_property_set_parity("memory_list_subscriptions", &derived);
        assert_descriptions_match("memory_list_subscriptions", &derived);
    }

    #[test]
    fn list_subscriptions_tool_metadata_986() {
        assert_eq!(ListSubscriptionsTool::name(), "memory_list_subscriptions");
        assert_eq!(ListSubscriptionsTool::family(), "other");
    }

    #[test]
    fn subscription_replay_parity_986() {
        let derived = derived_props_for::<SubscriptionReplayRequest>();
        assert_property_set_parity("memory_subscription_replay", &derived);
        assert_descriptions_match("memory_subscription_replay", &derived);
    }

    #[test]
    fn subscription_replay_tool_metadata_986() {
        assert_eq!(SubscriptionReplayTool::name(), "memory_subscription_replay");
        assert_eq!(SubscriptionReplayTool::family(), "power");
    }
}

#[cfg(test)]
mod tests {
    //! Coverage C-2 — focused tests for `handle_subscribe`,
    //! `handle_unsubscribe`, `handle_list_subscriptions`, and
    //! `handle_subscription_replay`.

    use super::*;
    use crate::storage as db;
    use serde_json::json;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn register_agent(conn: &rusqlite::Connection) -> String {
        // Resolve the agent_id the handler will pick (None override, None mcp_client)
        // so `subscribe`'s registry check finds the row.
        let agent_id = crate::identity::resolve_agent_id(None, None).unwrap();
        db::register_agent(conn, &agent_id, "test", &[]).expect("register");
        agent_id
    }

    // R3-S1.HMAC: no per-subscription secret AND no server-wide secret → refusal.
    #[test]
    fn no_secret_refuses_unsigned() {
        // Belt-and-braces: ensure no global secret is set.
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let _ = register_agent(&conn);
        let err = handle_subscribe(
            &conn,
            &json!({"url": "https://example.com/hook", "events": "*"}),
            None,
        )
        .unwrap_err();
        assert!(err.contains("HMAC secret required"), "got: {err}");
        assert!(
            err.contains("[hooks.subscription] hmac_secret"),
            "expected [hooks.subscription] hmac_secret in error, got: {err}"
        );
        assert!(
            !err.contains("[security]"),
            "stale [security] reference must be gone, got: {err}"
        );
    }

    // Per-subscription secret allowed → registration proceeds.
    #[test]
    fn per_subscription_secret_accepted() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let _ = register_agent(&conn);
        let resp = handle_subscribe(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "events": "memory_store",
                "secret": "shared-secret-hex",
            }),
            None,
        )
        .expect("ok");
        assert!(resp["id"].is_string());
        assert_eq!(resp["url"].as_str(), Some("https://example.com/hook"));
        assert_eq!(resp["events"].as_str(), Some("memory_store"));
    }

    // event_types array — structured per-event-type opt-in echoed in response.
    #[test]
    fn event_types_array_propagated() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let _ = register_agent(&conn);
        let resp = handle_subscribe(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "secret": "shared-secret-hex",
                "event_types": ["memory_store", "memory_link_created"],
            }),
            None,
        )
        .expect("ok");
        let arr = resp["event_types"].as_array().expect("array");
        assert_eq!(arr.len(), 2);
    }

    // Missing url → typed error.
    #[test]
    fn missing_url_errors() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let _ = register_agent(&conn);
        let err = handle_subscribe(&conn, &json!({"secret": "s"}), None).unwrap_err();
        assert!(err.contains("url"), "got: {err}");
    }

    // Unregistered agent refused.
    #[test]
    fn unregistered_agent_refused() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        // NB: did not call register_agent
        let err = handle_subscribe(
            &conn,
            &json!({"url": "https://example.com/hook", "secret": "s"}),
            None,
        )
        .unwrap_err();
        assert!(err.contains("not registered"), "got: {err}");
    }

    // Invalid URL rejected by validate_url.
    #[test]
    fn invalid_url_rejected() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let _ = register_agent(&conn);
        let err =
            handle_subscribe(&conn, &json!({"url": "not-a-url", "secret": "s"}), None).unwrap_err();
        assert!(!err.is_empty());
    }

    // handle_unsubscribe — unknown id returns removed: false (no error).
    #[test]
    fn unsubscribe_unknown_id_returns_false() {
        let conn = fresh_conn();
        let resp = handle_unsubscribe(
            &conn,
            &json!({"id": "00000000-0000-0000-0000-000000000000"}),
            None,
        )
        .expect("ok");
        assert_eq!(resp["removed"], false);
    }

    // handle_unsubscribe — missing id errors.
    #[test]
    fn unsubscribe_missing_id_errors() {
        let conn = fresh_conn();
        let err = handle_unsubscribe(&conn, &json!({}), None).unwrap_err();
        assert!(err.contains("id"), "got: {err}");
    }

    // handle_list_subscriptions — empty DB returns count=0.
    #[test]
    fn list_subscriptions_empty() {
        let conn = fresh_conn();
        let resp = handle_list_subscriptions(&conn, None).expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(0));
    }

    // handle_subscription_replay — missing fields error.
    #[test]
    fn subscription_replay_missing_id_errors() {
        let conn = fresh_conn();
        let err =
            handle_subscription_replay(&conn, &json!({"since": "2026-01-01T00:00:00Z"}), None)
                .unwrap_err();
        assert!(err.contains("subscription_id"), "got: {err}");
    }

    #[test]
    fn subscription_replay_missing_since_errors() {
        let conn = fresh_conn();
        let err = handle_subscription_replay(&conn, &json!({"subscription_id": "sub-1"}), None)
            .unwrap_err();
        assert!(err.contains("since"), "got: {err}");
    }

    #[test]
    fn subscription_replay_unix_epoch_digits_refused_3366() {
        let conn = fresh_conn();
        for malformed in ["garbage", "not-a-date", "1725000000"] {
            let err = crate::subscriptions::replay_subscription_events(&conn, "sub-1", malformed)
                .unwrap_err();
            assert!(err.to_string().contains("RFC3339"));
        }
        let err = handle_subscription_replay(
            &conn,
            &json!({"subscription_id": "sub-1", "since": "1725000000"}),
            None,
        )
        .unwrap_err();
        assert!(err.contains("RFC3339"), "got: {err}");
    }

    #[test]
    fn subscription_replay_valid_since_filters_events_3366() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let agent_id = register_agent(&conn);
        let sid = crate::subscriptions::insert(
            &conn,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/hook",
                events: "memory_store",
                secret: Some("sek"),
                namespace_filter: None,
                agent_filter: None,
                created_by: Some(&agent_id),
                event_types: None,
            },
        )
        .expect("insert sub");
        conn.execute(
            "INSERT INTO subscription_events \
             (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
             VALUES (?1, 'c-old', 'memory_store', '{}', '2026-01-01T00:00:00Z', 'ack')",
            rusqlite::params![sid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO subscription_events \
             (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
             VALUES (?1, 'c-new', 'memory_store', '{}', '2026-05-05T00:00:00Z', 'ack')",
            rusqlite::params![sid],
        )
        .unwrap();
        let resp = handle_subscription_replay(
            &conn,
            &json!({"subscription_id": sid, "since": "2026-03-01T00:00:00Z"}),
            None,
        )
        .expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(1));
        assert_eq!(resp["events"][0]["correlation_id"], "c-new");
    }

    #[test]
    fn subscription_replay_offset_since_matches_utc_instant_3366() {
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        let agent_id = register_agent(&conn);
        let sid = crate::subscriptions::insert(
            &conn,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/hook",
                events: "memory_store",
                secret: Some("sek"),
                namespace_filter: None,
                agent_filter: None,
                created_by: Some(&agent_id),
                event_types: None,
            },
        )
        .expect("insert sub");
        conn.execute(
            "INSERT INTO subscription_events \
             (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
             VALUES (?1, 'c-old', 'memory_store', '{}', '2026-01-01T00:00:00Z', 'ack')",
            rusqlite::params![sid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO subscription_events \
             (subscription_id, correlation_id, event_type, payload, delivered_at, delivery_status) \
             VALUES (?1, 'c-new', 'memory_store', '{}', '2026-05-05T00:00:00Z', 'ack')",
            rusqlite::params![sid],
        )
        .unwrap();
        let resp = handle_subscription_replay(
            &conn,
            &json!({"subscription_id": sid, "since": "2026-03-01T05:00:00+05:00"}),
            None,
        )
        .expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(1));
        assert_eq!(resp["events"][0]["correlation_id"], "c-new");
    }

    // #1115 (SR-1 #5, HIGH) — cross-tenant replay is refused. Alice
    // owns the subscription; bob calls replay with that id and
    // receives the not-found envelope (count=0). Bob cannot
    // distinguish this from "id doesn't exist".
    #[test]
    fn subscription_replay_cross_tenant_returns_not_found_1115() {
        // #3517 — this test asserts an EXPLICIT-caller path, but the handler
        // resolves the caller from `AI_MEMORY_AGENT_ID` FIRST. A sibling test
        // installing a principal concurrently silently overrides the caller
        // passed here (`subscription_dlq_list_cross_tenant_refused_1118`
        // reproduced at 4/10 under `--test-threads=4`). Pin the unset posture
        // this test depends on — the #1874 fixture exists for exactly this.
        let _envg = crate::identity::agent_id_env_unset_guard();
        crate::config::set_active_hooks_hmac_secret(None);
        let conn = fresh_conn();
        // Seed alice's subscription with explicit created_by.
        db::register_agent(&conn, "ai:alice", "test", &[]).expect("register alice");
        let sid = crate::subscriptions::insert(
            &conn,
            &crate::subscriptions::NewSubscription {
                url: "https://example.com/alice",
                events: "memory_store",
                secret: Some("sek-alice"),
                namespace_filter: None,
                agent_filter: None,
                created_by: Some("ai:alice"),
                event_types: None,
            },
        )
        .expect("insert alice sub");

        // Bob calls replay with alice's subscription id.
        let resp = handle_subscription_replay(
            &conn,
            &json!({"subscription_id": sid, "since": "1970-01-01T00:00:00Z"}),
            Some("ai:bob-client"),
        )
        .expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(0), "bob must see empty");
        assert!(resp["events"].as_array().unwrap().is_empty());
    }
}

#[cfg(test)]
mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_subscribe` and
    //! `memory_unsubscribe`.
    use super::*;
    use crate::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_subscribe_parity_985() {
        let derived = derived_props_for::<SubscribeRequest>();
        assert_property_set_parity("memory_subscribe", &derived);
        assert_descriptions_match("memory_subscribe", &derived);
    }

    #[test]
    fn memory_subscribe_tool_metadata_985() {
        assert_eq!(SubscribeTool::name(), "memory_subscribe");
        assert_eq!(SubscribeTool::family(), "governance");
    }

    #[test]
    fn memory_unsubscribe_parity_985() {
        let derived = derived_props_for::<UnsubscribeRequest>();
        assert_property_set_parity("memory_unsubscribe", &derived);
        assert_descriptions_match("memory_unsubscribe", &derived);
    }

    #[test]
    fn memory_unsubscribe_tool_metadata_985() {
        assert_eq!(UnsubscribeTool::name(), "memory_unsubscribe");
        assert_eq!(UnsubscribeTool::family(), "governance");
    }

    #[test]
    fn subscribe_validates_event_types_and_echoes_stored_events_3370() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
        crate::db::register_agent(&conn, "ai:sub-3370", "test", &[]).expect("register agent");
        // Empty event_types rejected
        let err = handle_subscribe_as_created_by(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "secret": "sek-3370",
                "event_types": [],
            }),
            "ai:sub-3370",
        )
        .expect_err("empty event_types must fail");
        assert!(err.to_string().contains("event_types"), "got: {err}");

        // Non-array event_types rejected
        let err = handle_subscribe_as_created_by(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "secret": "sek-3370",
                "event_types": "memory_store",
            }),
            "ai:sub-3370",
        )
        .expect_err("non-array event_types must fail");
        assert!(err.to_string().contains("array"), "got: {err}");

        // Non-string element in event_types rejected
        let err = handle_subscribe_as_created_by(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "secret": "sek-3370",
                "event_types": [123],
            }),
            "ai:sub-3370",
        )
        .expect_err("non-string event_types entry must fail");
        assert!(err.to_string().contains("strings"), "got: {err}");

        // Unknown legacy events string rejected
        let err = handle_subscribe_as_created_by(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "secret": "sek-3370",
                "events": "bogus_event_name",
            }),
            "ai:sub-3370",
        )
        .expect_err("unknown events token must fail");
        assert!(
            err.to_string().contains("unknown webhook event"),
            "got: {err}"
        );

        // When event_types is supplied, response `events` echoes the actually
        // stored CSV (not unstored raw `events`).
        let ok = handle_subscribe_as_created_by(
            &conn,
            &json!({
                "url": "https://example.com/hook",
                "secret": "sek-3370",
                "events": "*",
                "event_types": ["memory_store", "memory_promote"],
            }),
            "ai:sub-3370",
        )
        .expect("valid event_types must succeed");
        assert_eq!(
            ok["events"], "memory_store,memory_promote",
            "#3370: response must echo actually stored events CSV; got: {ok}"
        );
    }
}
