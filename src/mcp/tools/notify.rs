// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_notify` and `memory_inbox` handlers.

#[path = "notify/delivery.rs"]
mod delivery;

use crate::errors::MemoryError;
use crate::mcp::param_names;
use crate::models::Tier;
use crate::models::field_names;
use crate::{db, validate};
#[cfg(feature = "sal")]
pub(crate) use delivery::notify_receipt;
pub(crate) use delivery::{DEDUP_HIT_FIELD, inbox_envelope, inbox_message};
use delivery::{NotifyInput, persist_notify};
use serde_json::Value;

/// `memory_notify` — write one message into `target_agent_id`'s inbox.
///
/// v1.0.0 #3465 — `db_path` was added so this funnel can emit the
/// `agent_notified` write event (wake bus + webhook lane) through
/// [`crate::write_events`] after the row commits. Pre-#3465 this
/// handler wrote a durable row and dispatched NOTHING, so a recipient
/// could only discover its mail by polling.
///
/// # Errors
///
/// Returns the caller-facing message when a required parameter is
/// missing, a value fails validation (`target_agent_id`, `title`,
/// `payload`), the `tier` does not parse, the sender's identity cannot
/// be resolved, or the insert is refused.
pub fn handle_notify(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    params: &Value,
    resolved_ttl: &crate::config::ResolvedTtl,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let input = parse_notify(params).map_err(|e| e.message())?;
    let sender = crate::identity::resolve_agent_id(None, mcp_client).map_err(|e| e.to_string())?;
    persist_notify(conn, db_path, input, resolved_ttl, &sender)
        .map_err(|e| crate::mcp::error_text::mcp_error_text(&e))
}

/// #3579: HTTP has already resolved and validated this sender. Never feed it
/// through the MCP client-name or ambient-identity ladder.
pub(crate) fn handle_notify_as_sender(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    params: &Value,
    resolved_ttl: &crate::config::ResolvedTtl,
    sender: &str,
) -> Result<Value, MemoryError> {
    persist_notify(conn, db_path, parse_notify(params)?, resolved_ttl, sender)
}

/// #8444: the Agent2Agent standard binding writes through this funnel so the
/// inbound message gets the SAME quota, TTL, write-event and wake handling as
/// every other notify, with `system_metadata` (the authenticated
/// `content_principal` and the untrusted `a2a_role` label) stamped onto the
/// memory AT FORMATION. `sender` is the credential-bound agent id.
pub(crate) fn handle_notify_as_sender_stamped(
    conn: &rusqlite::Connection,
    db_path: &std::path::Path,
    params: &Value,
    resolved_ttl: &crate::config::ResolvedTtl,
    sender: &str,
    system_metadata: &serde_json::Map<String, Value>,
) -> Result<Value, MemoryError> {
    let mut input = parse_notify(params)?;
    input.system_metadata = Some(system_metadata);
    persist_notify(conn, db_path, input, resolved_ttl, sender)
}

fn parse_notify(params: &Value) -> Result<NotifyInput<'_>, MemoryError> {
    let target = params[param_names::TARGET_AGENT_ID]
        .as_str()
        .ok_or_else(|| MemoryError::ValidationFailed("target_agent_id is required".into()))?;
    let title = params["title"]
        .as_str()
        .ok_or_else(|| MemoryError::ValidationFailed(crate::errors::msg::TITLE_REQUIRED.into()))?;
    let payload = params["payload"]
        .as_str()
        .ok_or_else(|| MemoryError::ValidationFailed("payload is required".into()))?;
    // B4 (R2-LOW) — clamp instead of panic on out-of-range JSON; an i64 like
    // `9_999_999_999` would have aborted the stdio MCP server before the clamp
    // ran. v1.0.0 batch-2: routed through the shared
    // `crate::models::normalize_priority` SSOT so the MCP, HTTP-sqlite and
    // HTTP-postgres surfaces cannot drift on this normalization (they had).
    // Behaviour is byte-identical to the inline expression this replaces.
    let priority = crate::models::normalize_priority(
        params["priority"]
            .as_i64()
            .unwrap_or(i64::from(crate::models::DEFAULT_PRIORITY)),
    );
    let tier_str = params["tier"].as_str().unwrap_or(Tier::Short.as_str());
    let tier = Tier::from_str(tier_str).ok_or_else(|| {
        MemoryError::ValidationFailed(crate::errors::msg::invalid("tier", tier_str))
    })?;

    validate::validate_notify_target(target)
        .map_err(|e| MemoryError::ValidationFailed(e.to_string()))?;
    // #8487 — refused before any quota charge or write; never echoes the key.
    let idempotency_key = match &params[crate::notify_dedup::IDEMPOTENCY_KEY_PARAM] {
        Value::Null => None,
        Value::String(k) => Some(
            crate::notify_dedup::validate_idempotency_key(k)
                .map_err(|e| MemoryError::ValidationFailed(e.to_string()))?,
        ),
        _ => {
            return Err(MemoryError::ValidationFailed(
                "idempotency_key must be a string".into(),
            ));
        }
    };
    validate::validate_title(title).map_err(|e| MemoryError::ValidationFailed(e.to_string()))?;
    validate::validate_content(payload)
        .map_err(|e| MemoryError::ValidationFailed(e.to_string()))?;

    Ok(NotifyInput {
        target,
        title,
        payload,
        priority,
        tier,
        why_trace: params[param_names::WHY_TRACE]
            .as_str()
            .filter(|wt| !wt.trim().is_empty()),
        system_metadata: None,
        idempotency_key,
    })
}

pub fn handle_inbox(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
    caller: Option<&str>,
) -> Result<Value, String> {
    handle_inbox_with_policy(conn, params, mcp_client, caller, true)
}

pub(crate) fn handle_inbox_with_policy(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
    caller: Option<&str>,
    single_tenant_trust_all: bool,
) -> Result<Value, String> {
    // Caller identity is the default inbox owner — agents read their own
    // inbox unless an explicit agent_id is supplied.
    let explicit = params["agent_id"].as_str();
    // #1557 — in the multi-tenant posture (a resolved visibility caller is
    // present), the inbox owner is BOUND to the caller: a caller may only read
    // its own inbox. An explicit `agent_id` that disagrees is refused — parity
    // with the HTTP `get_inbox` 403, since inbox rows are scope=private
    // agent-to-agent messages. Without this bind, `resolve_agent_id` returns
    // the caller-supplied value verbatim, letting any caller read any agent's
    // private inbox. #3356 makes that legacy trust-all branch an explicit,
    // default-off single-tenant opt-in. When the visibility caller is absent
    // because AI_MEMORY_AGENT_ID is unset, bind to the same process-derived
    // identity memory_notify stamps rather than disabling inbox access.
    let owner = match caller {
        Some(c) => {
            if let Some(requested) = explicit {
                if requested != c {
                    return Err(format!(
                        "agent_id mismatch: caller '{c}' may only read its own inbox"
                    ));
                }
            }
            c.to_string()
        }
        None => {
            if single_tenant_trust_all {
                crate::identity::resolve_agent_id(explicit, mcp_client)
                    .map_err(|e| e.to_string())?
            } else {
                let derived = crate::identity::resolve_agent_id(None, mcp_client)
                    .map_err(|e| e.to_string())?;
                if let Some(requested) = explicit
                    && requested != derived
                {
                    return Err(format!(
                        "agent_id mismatch: caller '{derived}' may only read its own inbox"
                    ));
                }
                derived
            }
        }
    };
    // #3374 — both were read with a silent fallback (`unread_only: "yes"`
    // read as `false`; `limit: -5` became the 50-row default). Refuse the
    // wrong type; ABSENT still takes the documented default, and the 500 cap
    // still applies. #3730 — `unread_only` no longer narrows (see below), but
    // a wrong TYPE is still a malformed call and is still refused.
    let unread_only =
        crate::mcp::param_guard::optional_bool(params, field_names::UNREAD_ONLY)?.unwrap_or(false);
    let limit = crate::mcp::param_guard::optional_non_negative_u64(params, param_names::LIMIT)?
        .map_or(50, |n| usize::try_from(n).unwrap_or(usize::MAX))
        .min(500);
    let namespace = crate::inbox_namespace(&owner);
    // #3730 — `unread_only` narrows NOTHING. It used to mean
    // `access_count == 0`, a TOUCH counter that no inbox operation ever
    // advanced (only a namespaced recall plus the periodic fold did), so an
    // agent draining with `inbox` then `get` never marked anything read and a
    // redelivery loop keyed on the marker re-sent the same message forever.
    // The inbox is now the PENDING set: a message leaves it when its recipient
    // deletes it (the one recipient-side mutation the product authorises on a
    // message — `caller_owns_for_mutation(.., allow_inbox = true)`), and every
    // message still listed is one nobody has declared handled. The parameter
    // is accepted (and still type-checked, #3374) for wire compatibility and
    // is echoed back; its contract is stated in the tool docs. Retiring the
    // #3463 `AND access_count = 0` pushdown dissolves the problem #3463 fixed
    // rather than reverting it: with no read rows in the inbox, a page cannot
    // be spent on them.
    let items = db::list_filtered(
        conn,
        Some(&namespace),
        None,
        limit,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
        None, // #2580 metadata_eq (no narrowing)
    )
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("metadata_eq", e))?;
    let messages = items.iter().map(inbox_message).collect();
    Ok(inbox_envelope(&owner, &namespace, unread_only, messages))
}

// --- D1.5 (#986): per-tool McpTool impls for the 2 other-family notify tools ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_notify`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct NotifyRequest {
    /// Recipient agent_id.
    pub target_agent_id: String,

    /// Subject (<=200 chars).
    pub title: String,

    /// Body.
    pub payload: String,

    /// Default 5; clamped 1..=10.
    #[serde(default)]
    pub priority: Option<i64>,

    /// short=6h, mid=7d, long=no expiry.
    #[serde(default)]
    pub tier: Option<String>,

    /// Covenant clause-1 rationale (#2122): why this notification is being
    /// sent. Required under AI_MEMORY_REQUIRE_WHY_TRACE=1 (the payload is
    /// caller content, so the substrate never stamps its own rationale).
    #[serde(default)]
    pub why_trace: Option<String>,

    /// Optional retry key (1-128 chars of A-Za-z0-9._:-): a repeat with the
    /// same content returns the first id and `dedup_hit: true`.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_notify`.
#[allow(dead_code)]
pub struct NotifyTool;

impl McpTool for NotifyTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_NOTIFY
    }
    fn description() -> &'static str {
        "Send a message from the caller to another agent's inbox."
    }
    fn docs() -> &'static str {
        "Send message to _messages/<target>. Sender = caller agent_id. Read via memory_inbox. Optional idempotency_key makes a retry return the first id (dedup_hit)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<NotifyRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_inbox`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct InboxRequest {
    /// Recipient; default caller.
    #[serde(default)]
    pub agent_id: Option<String>,

    /// Accepted for compatibility; narrows nothing (#3730). Every message
    /// still in the inbox is unhandled: drain by deleting what you handled.
    #[serde(default)]
    pub unread_only: Option<bool>,

    /// Default 50, cap 500.
    #[serde(default)]
    pub limit: Option<i64>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_inbox`.
#[allow(dead_code)]
pub struct InboxTool;

impl McpTool for InboxTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_INBOX
    }
    fn description() -> &'static str {
        "List messages sent to an agent via memory_notify."
    }
    fn docs() -> &'static str {
        // #3730 — the inbox is the PENDING set. There is no read marker:
        // `access_count` counts touches (a recall landed by the #1869 fold),
        // which no inbox operation advances and which never meant handled.
        // A recipient declares a message handled by deleting it
        // (`memory_delete` — authorised for the addressee). `unread_only`
        // is accepted for compatibility and narrows nothing; it is echoed
        // back so a caller can see what it sent. Pinned by
        // `tests/inbox_drain_not_touch_3730.rs`.
        "Read _messages/<agent_id>: the messages the recipient has not yet \
         handled. Handled = deleted by the recipient (memory_delete); reads \
         never mark anything. unread_only is accepted for compatibility and \
         narrows nothing — every listed message is unhandled. access_count \
         counts touches, not handling."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<InboxRequest>()
    }
    fn family() -> &'static str {
        // Note: `memory_inbox` lives in `Family::Power` per
        // `src/profile.rs::Family::for_tool`, not the `other` family.
        // The legacy registry tags it Power. See D1.6 (#987) for the
        // collapse — the per-tool family() tag here is the new
        // source-of-truth.
        "power"
    }
}

#[cfg(test)]
#[path = "notify/notify_tests.rs"]
mod notify_tests;

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_notify` (Family::Other)
    //! and `memory_inbox` (Family::Power) — both handlers live in
    //! `src/mcp/tools/notify.rs` so the per-tool parity tests sit here
    //! together. Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };
    use crate::models::{ConfidenceSource, Memory};
    use serde_json::json;

    #[test]
    fn notify_parity_986() {
        let derived = derived_props_for::<NotifyRequest>();
        assert_property_set_parity("memory_notify", &derived);
        assert_descriptions_match("memory_notify", &derived);
    }

    #[test]
    fn notify_validation_keeps_typed_errors_and_mcp_messages_3579() {
        let conn = rusqlite::Connection::open_in_memory().expect("unmigrated fixture");
        let path = std::path::Path::new(":memory:");
        let ttl = crate::config::ResolvedTtl::default();
        for (params, expected) in [
            (json!({}), "target_agent_id is required"),
            (
                json!({"target_agent_id": "ai:recipient"}),
                crate::errors::msg::TITLE_REQUIRED,
            ),
            (
                json!({"target_agent_id": "ai:recipient", "title": "message"}),
                "payload is required",
            ),
        ] {
            let typed = handle_notify_as_sender(&conn, path, &params, &ttl, "ai:sender")
                .expect_err("validation must precede database access");
            assert!(matches!(typed, MemoryError::ValidationFailed(_)));
            assert_eq!(typed.message(), expected);
            let wire = handle_notify(&conn, path, &params, &ttl, None)
                .expect_err("validation must precede identity resolution");
            assert_eq!(wire, expected);
        }
    }

    #[test]
    fn notify_tool_metadata_986() {
        assert_eq!(NotifyTool::name(), "memory_notify");
        assert_eq!(NotifyTool::family(), "other");
    }

    /// #3362 — the generic caller-store reservation must not block the owning
    /// notification funnel from delivering into `_messages/<target>`.
    #[test]
    fn notify_still_writes_its_owned_system_namespace_3362() {
        let conn = crate::storage::open(std::path::Path::new(":memory:"))
            .expect("open in-memory database");
        let response = handle_notify(
            &conn,
            std::path::Path::new(":memory:"),
            &json!({
                "target_agent_id": "ai:victim",
                "title": "legitimate message",
                "payload": "delivered by the notify funnel",
            }),
            &crate::config::ResolvedTtl::default(),
            Some("ai:sender"),
        )
        .expect("notify owns the canonical inbox namespace");

        assert_eq!(response["namespace"], "_inbox/ai:victim");
        let rows = db::list(
            &conn,
            Some("_inbox/ai:victim"),
            None,
            10,
            0,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("list delivered message");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source, "notify");
    }

    #[test]
    fn notify_charges_sender_rows_and_bytes_3358() {
        let _env = crate::identity::agent_id_env_unset_guard();
        let conn = db::open(std::path::Path::new(":memory:")).expect("open database");
        let ttl = crate::config::ResolvedTtl::default();
        let client = "quota-sender";
        let sender = crate::identity::resolve_agent_id(None, Some(client)).unwrap();
        let target = "ai:quota-recipient";
        let namespace = crate::inbox_namespace(target);
        for index in 0..3 {
            let params = json!({
                "target_agent_id": target,
                "title": format!("quota accounted notify {index}"),
                "payload": "caller controlled payload",
            });
            handle_notify(
                &conn,
                std::path::Path::new(":memory:"),
                &params,
                &ttl,
                Some(client),
            )
            .expect("notify under quota");
        }

        let sender_status = crate::storage::quotas_sqlite::get_status(&conn, &sender, &namespace)
            .expect("sender quota status");
        assert_eq!(sender_status.current_memories_today, 3);
        assert!(sender_status.current_storage_bytes > 0);
        let inbox_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
                [&namespace],
                |row| row.get(0),
            )
            .expect("count inbox rows");
        assert_eq!(inbox_rows, 3);
        let recipient_status =
            crate::quotas::peek_status(&conn, target, &namespace).expect("recipient quota status");
        assert_eq!(recipient_status.current_memories_today, 0);
        assert_eq!(recipient_status.current_storage_bytes, 0);
    }

    #[test]
    fn notify_refuses_sender_over_quota_without_writing_3358() {
        let _env = crate::identity::agent_id_env_unset_guard();
        let conn = db::open(std::path::Path::new(":memory:")).expect("open database");
        let ttl = crate::config::ResolvedTtl::default();
        let client = "quota-limited";
        let sender = crate::identity::resolve_agent_id(None, Some(client)).unwrap();
        let target = "ai:quota-target";
        let namespace = crate::inbox_namespace(target);
        crate::storage::quotas_sqlite::get_status(&conn, &sender, &namespace)
            .expect("seed quota row");
        conn.execute(
            "UPDATE agent_quotas SET max_memories_per_day = 0
             WHERE agent_id = ?1 AND namespace = ?2",
            rusqlite::params![sender, namespace],
        )
        .expect("tighten sender quota");
        let params = json!({
            "target_agent_id": target,
            "title": "must be refused",
            "payload": "must not reach the inbox",
        });

        let err = handle_notify(
            &conn,
            std::path::Path::new(":memory:"),
            &params,
            &ttl,
            Some(client),
        )
        .expect_err("notify over quota must fail closed");

        assert!(err.contains("QUOTA_EXCEEDED"), "unexpected error: {err}");
        let typed = handle_notify_as_sender(
            &conn,
            std::path::Path::new(":memory:"),
            &params,
            &ttl,
            &sender,
        )
        .expect_err("pre-resolved sender must hit the same quota refusal");
        // #3713 — the quota refusal now has its own typed variant (it used
        // to ride `DatabaseError` as text) and still passes through verbatim.
        assert!(matches!(typed, MemoryError::QuotaExceeded(_)));
        assert_eq!(typed.message(), err);
        let inbox_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace = ?1",
                [&namespace],
                |row| row.get(0),
            )
            .expect("count inbox rows");
        assert_eq!(inbox_rows, 0, "an over-quota notify must not materialise");
        let status = crate::storage::quotas_sqlite::get_status(&conn, &sender, &namespace)
            .expect("sender quota status");
        assert_eq!(status.current_memories_today, 0);
        assert_eq!(status.current_storage_bytes, 0);
    }

    #[test]
    fn inbox_parity_986() {
        let derived = derived_props_for::<InboxRequest>();
        assert_property_set_parity("memory_inbox", &derived);
        assert_descriptions_match("memory_inbox", &derived);
    }

    #[test]
    fn inbox_tool_metadata_986() {
        assert_eq!(InboxTool::name(), "memory_inbox");
        assert_eq!(InboxTool::family(), "power");
    }

    #[test]
    fn notify_uses_canonical_namespace_shape_and_short_default_3401() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let result = handle_notify(
            &conn,
            std::path::Path::new(":memory:"),
            &json!({
                "target_agent_id": "ai:bob",
                "title": "canonical notify",
                "payload": "backend-blind payload",
            }),
            &crate::config::ResolvedTtl::default(),
            Some("ai:alice"),
        )
        .unwrap();
        assert_eq!(result["namespace"], "_inbox/ai:bob");
        assert_eq!(result["tier"], "short");

        let id = result["id"].as_str().unwrap();
        let memory = db::get(&conn, id).unwrap().unwrap();
        assert_eq!(memory.namespace, "_inbox/ai:bob");
        assert_eq!(memory.tier, Tier::Short);
        assert_eq!(memory.tags, ["notify"]);
        assert_eq!(memory.metadata[field_names::TARGET_AGENT_ID], "ai:bob");
        assert_eq!(memory.metadata["notify"], true);
    }

    /// #1557 — seed one message into `owner`'s inbox namespace, sent by
    /// `sender`, so the owner-bind on `handle_inbox` can be exercised.
    fn seed_inbox_message(conn: &rusqlite::Connection, owner: &str, sender: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: crate::inbox_namespace(owner),
            title: format!("msg from {sender}"),
            content: format!("private payload for {owner}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": sender, "scope": "private"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        };
        db::insert(conn, &mem).unwrap()
    }

    #[test]
    fn inbox_caller_cannot_read_other_agents_inbox_1557() {
        let (owner, attacker, sender) = ("alice", "bob", "carol");
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        seed_inbox_message(&conn, owner, sender);
        // Attacker (resolved caller) explicitly asks for the owner's inbox →
        // refused, never returning the owner's private messages.
        let err = handle_inbox_with_policy(
            &conn,
            &json!({"agent_id": owner}),
            None,
            Some(attacker),
            false,
        )
        .unwrap_err();
        assert!(err.contains("may only read its own inbox"), "got: {err}");
    }

    #[test]
    fn inbox_caller_reads_own_inbox_1557() {
        let (owner, sender) = ("alice", "carol");
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        seed_inbox_message(&conn, owner, sender);
        // Owner caller, explicit matching agent_id → sees the message.
        let explicit =
            handle_inbox_with_policy(&conn, &json!({"agent_id": owner}), None, Some(owner), false)
                .unwrap();
        assert_eq!(explicit["count"].as_u64(), Some(1));
        assert_eq!(explicit["messages"][0]["from"].as_str(), Some(sender));
        // Owner caller, agent_id omitted → defaults to the caller's own inbox.
        let implied =
            handle_inbox_with_policy(&conn, &json!({}), None, Some(owner), false).unwrap();
        assert_eq!(implied["agent_id"].as_str(), Some(owner));
        assert_eq!(implied["count"].as_u64(), Some(1));
    }

    #[test]
    fn inbox_none_caller_cannot_select_foreign_inbox_by_default_3356() {
        let _env = crate::identity::agent_id_env_unset_guard();
        let client = "inbox-default-denied-3356";
        let derived = crate::identity::resolve_agent_id(None, Some(client)).unwrap();
        let foreign = "ai:foreign-inbox-owner";
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        seed_inbox_message(&conn, foreign, "ai:sender");

        let error = handle_inbox_with_policy(
            &conn,
            &json!({"agent_id": foreign}),
            Some(client),
            None,
            false,
        )
        .unwrap_err();

        assert_eq!(
            error,
            format!("agent_id mismatch: caller '{derived}' may only read its own inbox")
        );
    }

    #[test]
    fn inbox_none_caller_reads_derived_own_inbox_by_default_3356() {
        let _env = crate::identity::agent_id_env_unset_guard();
        let client = "inbox-default-allowed-3356";
        let owner = crate::identity::resolve_agent_id(None, Some(client)).unwrap();
        let sender = "ai:sender";
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        seed_inbox_message(&conn, &owner, sender);

        let implied =
            handle_inbox_with_policy(&conn, &json!({}), Some(client), None, false).unwrap();
        assert_eq!(implied["agent_id"].as_str(), Some(owner.as_str()));
        assert_eq!(implied["count"].as_u64(), Some(1));

        let explicit = handle_inbox_with_policy(
            &conn,
            &json!({"agent_id": &owner}),
            Some(client),
            None,
            false,
        )
        .unwrap();
        assert_eq!(explicit["agent_id"].as_str(), Some(owner.as_str()));
        assert_eq!(explicit["count"].as_u64(), Some(1));
    }

    #[test]
    fn inbox_none_caller_allows_explicit_single_tenant_opt_in_3356() {
        let (owner, sender) = ("alice", "carol");
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        seed_inbox_message(&conn, owner, sender);
        let response =
            handle_inbox_with_policy(&conn, &json!({"agent_id": owner}), None, None, true).unwrap();
        assert_eq!(response["count"].as_u64(), Some(1));
        assert_eq!(response["agent_id"].as_str(), Some(owner));
    }

    // ---- #3639 — a repeated subject never overwrites or re-attributes -----

    fn notify_as(
        conn: &rusqlite::Connection,
        sender: &str,
        target: &str,
        title: &str,
        body: &str,
    ) -> Value {
        handle_notify_as_sender(
            conn,
            std::path::Path::new(":memory:"),
            &json!({"target_agent_id": target, "title": title, "payload": body}),
            &crate::config::ResolvedTtl::default(),
            sender,
        )
        .expect("notify delivers")
    }

    /// On the release head both deliveries returned the SAME id, the inbox
    /// held ONE row, attributed to alice, carrying mallory's body.
    #[test]
    fn notify_repeated_title_never_overwrites_or_reattributes_3639() {
        let conn = db::open(std::path::Path::new(":memory:")).unwrap();
        let a = notify_as(
            &conn,
            "ai:alice",
            "ai:bob",
            "deploy approval",
            "ALICE: approve 42",
        );
        let b = notify_as(
            &conn,
            "ai:mallory",
            "ai:bob",
            "deploy approval",
            "MALLORY-FORGED: approve 666",
        );
        assert_ne!(a["id"], b["id"], "#3639: a second delivery is a NEW row");
        let inbox = handle_inbox_with_policy(
            &conn,
            &json!({"agent_id": "ai:bob"}),
            None,
            Some("ai:bob"),
            false,
        )
        .unwrap();
        assert_eq!(inbox["count"].as_u64(), Some(2), "{inbox}");
        assert_eq!(inbox["unread_count"].as_u64(), Some(2), "{inbox}");
        let msgs = inbox["messages"].as_array().unwrap();
        let by_id = |id: &Value| msgs.iter().find(|m| m["id"] == *id).expect("row listed");
        let ra = by_id(&a["id"]);
        let rb = by_id(&b["id"]);
        assert_eq!(ra["from"], "ai:alice");
        assert_eq!(ra["agent_id"], "ai:alice");
        assert_eq!(ra["content"], "ALICE: approve 42");
        assert_eq!(rb["from"], "ai:mallory");
        assert_eq!(rb["agent_id"], "ai:mallory");
        assert_eq!(rb["content"], "MALLORY-FORGED: approve 666");
        for r in [ra, rb] {
            // #3730 retired the read marker (no `read` field on the wire;
            // pinned by inbox_drain_not_touch_3730).
            assert!(r.get("read").is_none(), "{r}");
            assert_eq!(r["subject"], "deploy approval");
            // The consumer-facing field is the SUBJECT (review round 2): the
            // uniqueness tag is internal and never reaches a caller.
            assert_eq!(r["title"], "deploy approval");
        }
        assert_ne!(ra["id"], rb["id"], "two rows, never one overwritten");
        // The stored titles are the unique `<subject> [<id8>]` form — read
        // straight from the rows, not from the rendered listing.
        let stored_a = db::get(&conn, a["id"].as_str().unwrap()).unwrap().unwrap();
        let stored_b = db::get(&conn, b["id"].as_str().unwrap()).unwrap().unwrap();
        assert!(
            stored_a.title.starts_with("deploy approval ["),
            "{}",
            stored_a.title
        );
        assert!(
            stored_b.title.starts_with("deploy approval ["),
            "{}",
            stored_b.title
        );
        assert_ne!(stored_a.title, stored_b.title, "stored titles stay unique");
    }
}
