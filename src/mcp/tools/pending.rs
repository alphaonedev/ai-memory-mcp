// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP pending-approval handlers and decision recording.

#[path = "pending/decision.rs"]
mod decision;
#[path = "pending/dlq.rs"]
mod dlq;
#[path = "pending/schema.rs"]
mod schema;

#[allow(unused_imports)]
pub use schema::ApproverSignatureArg;
pub use schema::{
    PendingApproveRequest, PendingListRequest, PendingRejectRequest, SubscriptionDlqListRequest,
};

use crate::mcp::param_names;
use crate::mcp::tool_schema::McpTool;
use crate::{db, validate};
use serde_json::{Value, json};

// --- D1.4 (#985): per-tool McpTool impls for the three governance
// pending tools (`memory_pending_list`, `memory_pending_approve`,
// `memory_pending_reject`) ---

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_pending_list`.
#[allow(dead_code)]
pub struct PendingListTool;

impl McpTool for PendingListTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_PENDING_LIST
    }
    fn description() -> &'static str {
        "List pending governance-queued actions."
    }
    fn docs() -> &'static str {
        "Task 1.9: list governance-queued actions. Limit cap 1000. #3171: omitting `status` \
         returns EVERY status (approved/rejected/pending), NOT just pending — pass \
         status=\"pending\" for the open queue."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<PendingListRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_pending_approve`.
#[allow(dead_code)]
pub struct PendingApproveTool;

impl McpTool for PendingApproveTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_PENDING_APPROVE
    }
    fn description() -> &'static str {
        "Approve a pending action."
    }
    fn docs() -> &'static str {
        "Task 1.9 approve. decided_by = caller. remember once|session (this process); forever refused (#3394)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<PendingApproveRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_pending_reject`.
#[allow(dead_code)]
pub struct PendingRejectTool;

impl McpTool for PendingRejectTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_PENDING_REJECT
    }
    fn description() -> &'static str {
        "Reject a pending action."
    }
    fn docs() -> &'static str {
        "Task 1.9 reject. decided_by = caller. remember once|session (this process); forever refused (#3394)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<PendingRejectRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Governance.name()
    }
}

/// v0.7 K7 — MCP handler for `memory_subscription_dlq_list`. Wraps
/// [`crate::subscriptions::list_dlq`] and applies the optional
/// `limit` cap (default 100, max 1000) so an operator inspecting a
/// runaway DLQ can't blow the response size budget. Family: `Power`.

pub fn handle_subscription_dlq_list(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let caller = crate::identity::resolve_agent_id(None, mcp_client).map_err(|e| e.to_string())?;
    handle_subscription_dlq_list_for(conn, params, &caller, &crate::identity::admin_agent_ids())
        .map_err(String::from)
}

/// Caller-facing failure text of [`handle_subscription_dlq_list_for`]; the
/// message is already the redacted MCP error text.
#[derive(Debug)]
pub struct DlqListError(String);

impl From<DlqListError> for String {
    fn from(e: DlqListError) -> Self {
        e.0
    }
}

/// [`handle_subscription_dlq_list`] for an already-resolved `caller` and an
/// explicit operator allowlist. The HTTP surface passes its header-bound
/// caller and `AppState.admin_agent_ids` (#7501).
pub fn handle_subscription_dlq_list_for(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: &str,
    admin_ids: &[String],
) -> Result<Value, DlqListError> {
    let subscription_id = params[param_names::SUBSCRIPTION_ID].as_str();
    let limit = params["limit"]
        .as_u64()
        .map_or(crate::storage::PENDING_DEFAULT_PAGE_LIMIT, |v| {
            usize::try_from(v).unwrap_or(usize::MAX)
        })
        .clamp(1, crate::storage::LIST_MAX_LIMIT);
    let payload = dlq::list_dlq_for_caller(conn, subscription_id, limit, caller, admin_ids)
        .map_err(DlqListError)?;
    Ok(payload.0)
}

pub(super) fn handle_pending_list(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    let status = params["status"].as_str();
    // #3171 — `limit` is declared `integer` (i64) but was read via `as_u64`,
    // so a NEGATIVE read as ABSENT and silently took the default page size.
    let limit = crate::mcp::param_guard::optional_non_negative_u64(params, param_names::LIMIT)?
        .map_or(crate::storage::PENDING_DEFAULT_PAGE_LIMIT, |v| {
            usize::try_from(v).unwrap_or(usize::MAX)
        })
        .min(crate::storage::LIST_MAX_LIMIT);
    let items = db::list_pending_actions(conn, status, limit)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("list_pending_actions", e))?;
    Ok(json!({"count": items.len(), "pending": items}))
}

/// v0.7 K10 — parse the optional `remember` MCP param.
///
/// Defaults to `Once` when absent or an unknown value (a typo must
/// not block the underlying approve/reject). `forever` is refused
/// (#3394) because it cannot be honoured durably.
fn parse_remember_param(params: &Value) -> Result<crate::approvals::Remember, String> {
    let parsed = match params["remember"].as_str() {
        Some("session") => crate::approvals::Remember::Session,
        Some("forever") => crate::approvals::Remember::Forever,
        Some("once") | None => crate::approvals::Remember::Once,
        Some(other) => {
            tracing::warn!(
                "memory_pending_*: unknown remember value {other:?}, defaulting to once"
            );
            crate::approvals::Remember::Once
        }
    };
    crate::approvals::honourable_remember(parsed).map_err(str::to_string)
}

/// R40 (#1957) — parse the optional `approvals` array of human-key approver
/// signatures from the raw MCP params. Accepts `{pubkey, signature}` objects;
/// missing / malformed entries are dropped (the quorum verifier then reports
/// the honest shortfall). Empty when no signatures were presented.
fn parse_signed_approvals(params: &Value) -> Vec<crate::approvals::signed::SignedApproval> {
    // #2355 — one shared wire contract for presented approver signatures across
    // MCP + the HTTP branches.
    crate::approvals::signed::parse_presented_approvals(&params["approvals"])
}

pub fn handle_pending_approve(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    validate::validate_id(id).map_err(|e| e.to_string())?;
    // #3171 — the APPROVER identity is the subject of the separation-of-duties
    // gate itself: `approve_with_approver_type` refuses self-approval
    // (`approver_agent_id == requested_by`), enforces the named-approver
    // equality, and counts DISTINCT `approver_agent_id`s for
    // `ApproverType::Consensus(n)`. Reading it from the wire let one caller
    // pick a non-requester id to defeat self-approval refusal — and forge a
    // full quorum by varying the param across N calls. Bind it to the
    // enforced-read caller under the multi-tenant posture (the posture that
    // arms the gate at `storage::enforce_approver_identity_gate`); the
    // single-operator default is unchanged.
    let agent_id = crate::identity::resolve_governance_subject(
        params[param_names::AGENT_ID].as_str(),
        mcp_client,
        "approve",
    )
    .map_err(|e| {
        // #3171 — an attempt to approve AS SOMEONE ELSE is a separation-of-duties
        // attack, not an operational error, so it earns a `refuse` verdict row
        // attributed to the ENFORCED caller (never to the id the request
        // asserted). Without this it would be the one refused approval that
        // leaves no trace in the tamper-evident chain.
        decision::audit_pending_verdict(
            &crate::identity::resolve_read_visibility_caller()
                .unwrap_or_else(|| crate::identity::sentinels::ANONYMOUS_INVALID.to_string()),
            id,
            "refuse",
        );
        e.to_string()
    })?;
    let remember = parse_remember_param(params)?;
    let presented = parse_signed_approvals(params);
    Ok(decision::execute_pending_approve(conn, id, &agent_id, remember, &presented)?.0)
}

pub fn handle_pending_reject(
    conn: &rusqlite::Connection,
    params: &Value,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    validate::validate_id(id).map_err(|e| e.to_string())?;
    // #3171 — mirror the approve binding: `decided_by` is a governance-ledger
    // row, so a caller-chosen value writes a forged decider into the
    // tamper-evident record.
    let agent_id = crate::identity::resolve_governance_subject(
        params[param_names::AGENT_ID].as_str(),
        mcp_client,
        "reject",
    )
    .map_err(|e| {
        // #3388 — mirror the approve side (#3171): rejecting AS SOMEONE ELSE is
        // a separation-of-duties attack, not an operational error, so it earns
        // a `refuse` row attributed to the ENFORCED caller — never to the id
        // the request asserted. Without it, the one refused veto attempt would
        // leave no trace in the tamper-evident chain.
        decision::audit_reject_verdict(
            &crate::identity::resolve_read_visibility_caller()
                .unwrap_or_else(|| crate::identity::sentinels::ANONYMOUS_INVALID.to_string()),
            id,
        );
        e.to_string()
    })?;
    let remember = parse_remember_param(params)?;
    Ok(decision::execute_pending_reject(conn, id, &agent_id, remember)?.0)
}

// --- D1.5 (#986): per-tool McpTool impl for memory_subscription_dlq_list ---

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_subscription_dlq_list`.
#[allow(dead_code)]
pub struct SubscriptionDlqListTool;

impl McpTool for SubscriptionDlqListTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SUBSCRIPTION_DLQ_LIST
    }
    fn description() -> &'static str {
        "List subscription_dlq rows (exhausted retry ladder)."
    }
    fn docs() -> &'static str {
        "K7: DLQ inspector."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SubscriptionDlqListRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
#[path = "pending/pending_tests.rs"]
mod pending_tests;

#[cfg(test)]
mod tests {
    //! Coverage C-2 — env-mutating, env-guarded, and baseline-tracked tests
    //! for the pending-action and subscription-DLQ handlers.
    //!
    //! Hermetic: every test opens an in-memory DB. No filesystem, no
    //! network. The approval bus is process-wide so each test publishes
    //! distinct payloads; tests do not assert on cross-test ordering.
    //!
    //! #3517: the tests holding the unset-guard fixture are VICTIMS, not
    //! mutators — each depends on `AI_MEMORY_AGENT_ID` being UNSET because the
    //! handlers resolve the caller from the env first, and a sibling installing
    //! a principal concurrently otherwise steers or mismatches the call.

    use super::*;
    use crate::models::Tier;
    use crate::storage as db;
    use serde_json::json;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn queue_pending(conn: &rusqlite::Connection, requester: &str) -> String {
        db::queue_pending_action(
            conn,
            crate::models::GovernedAction::Reflect,
            "pa-ns",
            None,
            requester,
            &json!({"k": "v"}),
        )
        .expect("queue")
    }

    /// Queue a pending action with a payload that the execute step will
    /// gracefully short-circuit (no real reflect / store / etc. runs),
    /// so the happy-path approve test does not require a full
    /// reflect payload. Uses `Promote` which carries a memory_id;
    /// without a target row, `execute_pending_action` reports a
    /// not-found rather than blowing up.
    fn queue_pending_promote_unbound(conn: &rusqlite::Connection, requester: &str) -> String {
        db::queue_pending_action(
            conn,
            crate::models::GovernedAction::Promote,
            "pa-ns",
            Some("11111111-2222-3333-4444-555555555555"),
            requester,
            &json!({"target_tier": Tier::Long.as_str()}),
        )
        .expect("queue")
    }

    /// #3171 — the APPROVER identity is the SUBJECT of the
    /// separation-of-duties gate itself, so it must not be caller-chosen.
    ///
    /// `approve_with_approver_type` refuses self-approval by comparing the
    /// approver against `requested_by`, enforces the named-approver equality,
    /// and counts DISTINCT approver ids for `ApproverType::Consensus(n)`.
    /// Under the multi-tenant posture the approver is now the enforced-read
    /// caller and a disagreeing wire `agent_id` is REFUSED outright.
    #[test]
    fn pending_approve_refuses_wire_chosen_approver_under_posture_3171() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:alice");
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };

        // ai:alice queued it, so approving AS ai:bob would sidestep the
        // self-approval refusal. Refused before any decision is recorded.
        let err = handle_pending_approve(&conn, &json!({"id": id, "agent_id": "ai:bob"}), None)
            .expect_err("a wire-chosen approver must be refused");
        assert!(err.contains("agent_id mismatch"), "got: {err}");

        // The same forgery on the REJECT twin writes a forged `decided_by`
        // into the tamper-evident governance ledger.
        let err = handle_pending_reject(&conn, &json!({"id": id, "agent_id": "ai:bob"}), None)
            .expect_err("a wire-chosen decider must be refused");
        assert!(err.contains("agent_id mismatch"), "got: {err}");

        // The row is untouched by either refusal.
        let row = db::get_pending_action(&conn, &id)
            .expect("read")
            .expect("row present");
        assert_eq!(row.status, "pending", "a refused decision must not decide");
        assert!(row.decided_by.is_none(), "no decider may be recorded");

        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    }

    // handle_subscription_dlq_list — empty list, count=0, limit echoed.
    #[test]
    fn subscription_dlq_list_empty() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let resp = handle_subscription_dlq_list(&conn, &json!({}), None).expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(0));
        assert!(resp["entries"].is_array());
    }

    // handle_subscription_dlq_list — limit clamped to [1, 1000].
    #[test]
    fn subscription_dlq_list_limit_clamped() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let resp = handle_subscription_dlq_list(&conn, &json!({"limit": 0u64}), None).expect("ok");
        // limit=0 clamps to 1; 0 is below the min so it should not error.
        assert!(resp["limit"].as_u64().unwrap() >= 1);
    }

    // handle_subscription_dlq_list — subscription_id filter is propagated.
    #[test]
    fn subscription_dlq_list_with_filter() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let resp = handle_subscription_dlq_list(&conn, &json!({"subscription_id": "sub-x"}), None)
            .expect("ok");
        assert_eq!(resp["subscription_id"].as_str(), Some("sub-x"));
    }

    // #1118 (SR-1 #6, HIGH) — cross-tenant DLQ list is refused.
    // Alice's subscription has DLQ entries; bob filters on alice's
    // sub_id and receives the empty envelope.
    #[test]
    fn subscription_dlq_list_cross_tenant_refused_1118() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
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
        conn.execute(
            "INSERT INTO subscription_dlq \
             (subscription_id, correlation_id, event_type, payload, retry_count, last_error, first_failed_at, last_failed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![&sid, "alice-corr-1", "memory_store", "{\"id\":\"m1\"}", 3i64, "5xx", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"],
        ).expect("record dlq");

        // Bob hits the filter.
        let resp = handle_subscription_dlq_list(
            &conn,
            &json!({"subscription_id": sid}),
            Some("ai:bob-client"),
        )
        .expect("ok");
        assert_eq!(resp["count"].as_u64(), Some(0));
        assert!(resp["entries"].as_array().unwrap().is_empty());

        // Bob with no subscription_id filter also sees no entries —
        // the filter-by-owner branch drops the cross-tenant row.
        let resp_unfiltered =
            handle_subscription_dlq_list(&conn, &json!({}), Some("ai:bob-client")).expect("ok");
        assert_eq!(resp_unfiltered["count"].as_u64(), Some(0));
    }

    // handle_pending_list — happy + count.
    #[test]
    fn pending_list_returns_count_and_array() {
        let conn = fresh_conn();
        let _id = queue_pending(&conn, "ai:tester");
        let resp = handle_pending_list(&conn, &json!({})).expect("ok");
        assert!(resp["count"].as_u64().unwrap() >= 1);
        assert!(resp["pending"].is_array());
    }

    // handle_pending_list — status filter + limit clamp.
    #[test]
    fn pending_list_with_status_and_limit() {
        let conn = fresh_conn();
        let _id = queue_pending(&conn, "ai:tester");
        let resp = handle_pending_list(&conn, &json!({"status": "pending", "limit": 5000u64}))
            .expect("ok");
        assert!(resp["count"].as_u64().unwrap() >= 1);
    }

    // handle_pending_approve — happy path with single-vote quorum.
    #[test]
    fn pending_approve_reaches_execute_step() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let id = queue_pending_promote_unbound(&conn, "ai:tester");
        let result = handle_pending_approve(
            &conn,
            &json!({"id": id, "agent_id": "ai:approver", "remember": "session"}),
            None,
        );
        // Either Ok (memory_id was None, executed flag false) or Err with
        // a substrate "not found" — both flow through record_mcp_decision.
        match result {
            Ok(resp) => {
                assert_eq!(resp["approved"], true);
                assert_eq!(resp["remember"].as_str(), Some("session"));
            }
            Err(e) => assert!(!e.is_empty()),
        }
    }

    // handle_pending_approve — missing id errors.
    #[test]
    fn pending_approve_missing_id_errors() {
        let conn = fresh_conn();
        let err = handle_pending_approve(&conn, &json!({}), None).unwrap_err();
        assert!(err.contains("id"), "got: {err}");
    }

    // handle_pending_approve — invalid id format errors (validate_id).
    #[test]
    fn pending_approve_invalid_id_rejected() {
        let conn = fresh_conn();
        let err = handle_pending_approve(&conn, &json!({"id": "  "}), None).unwrap_err();
        assert!(!err.is_empty());
    }

    // handle_pending_approve — unknown id returns rejected.
    #[test]
    fn pending_approve_unknown_id_rejected() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let err = handle_pending_approve(
            &conn,
            &json!({"id": "00000000-0000-0000-0000-000000000000"}),
            None,
        )
        .unwrap_err();
        // #1620 — unknown id is a typed not-found.
        assert!(err.contains("pending action not found"), "got: {err}");
    }

    // handle_pending_reject — happy path with session remember label.
    #[test]
    fn pending_reject_happy_path() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:tester");
        let resp = handle_pending_reject(
            &conn,
            &json!({"id": id, "agent_id": "ai:rejecter", "remember": "session"}),
            None,
        )
        .expect("ok");
        assert_eq!(resp["rejected"], true);
        assert_eq!(resp["remember"].as_str(), Some("session"));
    }

    // handle_pending_reject — once remember default emits "once".
    #[test]
    fn pending_reject_default_remember_is_once() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:tester");
        let resp =
            handle_pending_reject(&conn, &json!({"id": id, "agent_id": "ai:rejecter"}), None)
                .expect("ok");
        assert_eq!(resp["remember"].as_str(), Some("once"));
    }

    // handle_pending_reject — missing id errors.
    #[test]
    fn pending_reject_missing_id_errors() {
        let conn = fresh_conn();
        let err = handle_pending_reject(&conn, &json!({}), None).unwrap_err();
        assert!(err.contains("id"), "got: {err}");
    }

    // handle_pending_reject — unknown id (already-decided contract).
    #[test]
    fn pending_reject_unknown_id_errors() {
        // #3517 — pin unset posture (see module doc).
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let err = handle_pending_reject(
            &conn,
            &json!({"id": "00000000-0000-0000-0000-000000000000"}),
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("not found") || err.contains("already decided"),
            "got: {err}"
        );
    }

    // =================================================================
    // v1.0.0 #3388 — `memory_pending_reject` approver gate.
    // =================================================================

    /// #3388 DENIED — the requester may not veto their own queued action
    /// under the multi-agent opt-in, exactly as approve refuses them.
    #[test]
    fn pending_reject_refuses_requester_self_veto_3388() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:alice");
        db::register_agent(&conn, "ai:alice", "test", &[]).expect("register alice");
        // SAFETY: process-global env mutation serialized on the crate-wide
        // test lock acquired above; restored before return.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };

        // Capture WITHOUT unwrapping so a failure cannot panic before the
        // env is restored and poison a sibling test's posture.
        let out = handle_pending_reject(&conn, &json!({"id": id}), None);
        let row = db::get_pending_action(&conn, &id)
            .expect("read")
            .expect("row present");
        // SAFETY: see above.
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };

        let err = out.expect_err("the requester must not be able to veto their own action");
        assert!(err.contains("reject refused"), "got: {err}");
        assert!(
            err.contains(crate::errors::msg::SELF_APPROVAL_REFUSED),
            "the refusal must carry the shared separation-of-duties reason, got: {err}"
        );
        assert_eq!(row.status, "pending", "a refused veto must not decide");
        assert!(row.decided_by.is_none(), "no decider may be recorded");
    }

    /// #3388 DENIED — a non-requester who is not a REGISTERED agent may not
    /// veto, exactly as approve refuses an unregistered approver.
    #[test]
    fn pending_reject_refuses_unregistered_approver_3388() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:alice");
        // ai:mallory is deliberately NOT registered.
        // SAFETY: serialized on the crate-wide test lock acquired above.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:mallory") };

        // Capture WITHOUT unwrapping — see the sibling test.
        let out = handle_pending_reject(&conn, &json!({"id": id}), None);
        let row = db::get_pending_action(&conn, &id)
            .expect("read")
            .expect("row present");
        // SAFETY: see above.
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };

        let err = out.expect_err("an unregistered agent must not be able to veto");
        assert!(err.contains("reject refused"), "got: {err}");
        assert!(err.contains("is not a registered agent"), "got: {err}");
        assert_eq!(row.status, "pending", "a refused veto must not decide");
        assert!(row.decided_by.is_none(), "no decider may be recorded");
    }

    /// #3388 ALLOWED — a REGISTERED, non-requester approver still vetoes.
    #[test]
    fn pending_reject_allows_registered_non_requester_3388() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:alice");
        db::register_agent(&conn, "ai:bob", "test", &[]).expect("register bob");
        // SAFETY: serialized on the crate-wide test lock acquired above.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:bob") };

        let out = handle_pending_reject(&conn, &json!({"id": id}), None);

        let row = db::get_pending_action(&conn, &id)
            .expect("read")
            .expect("row present");
        // SAFETY: see above.
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };

        let out = out.expect("a registered non-requester approver must be allowed");
        assert_eq!(out["rejected"], json!(true));
        assert_eq!(out["decided_by"], json!("ai:bob"));
        assert_eq!(row.status, "rejected");
        assert_eq!(row.decided_by.as_deref(), Some("ai:bob"));
    }

    /// #3388 ALLOWED — the single-operator trust-all default (no
    /// `AI_MEMORY_AGENT_ID`) is UNCHANGED.
    #[test]
    fn pending_reject_default_posture_not_self_locked_3388() {
        let _envg = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let id = queue_pending(&conn, "ai:alice");

        let out = handle_pending_reject(&conn, &json!({"id": id}), None)
            .expect("the lone operator must still be able to veto");
        assert_eq!(out["rejected"], json!(true));
        let row = db::get_pending_action(&conn, &id)
            .expect("read")
            .expect("row present");
        assert_eq!(row.status, "rejected");
    }

    /// #3388 PARITY — approve and reject must reach the SAME eligibility
    /// verdict for the SAME caller on the SAME action.
    #[test]
    fn pending_reject_eligibility_matches_approve_3388() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let approve_id = queue_pending(&conn, "ai:alice");
        let reject_id = queue_pending(&conn, "ai:alice");
        db::register_agent(&conn, "ai:alice", "test", &[]).expect("register alice");
        // SAFETY: serialized on the crate-wide test lock acquired above.
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };

        let approve_out = handle_pending_approve(&conn, &json!({"id": approve_id}), None);
        let reject_out = handle_pending_reject(&conn, &json!({"id": reject_id}), None);

        // SAFETY: see above.
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };

        let approve_err = approve_out.expect_err("self-approval is refused");
        let reject_err = reject_out.expect_err("self-veto must be refused too");
        let reason = crate::errors::msg::SELF_APPROVAL_REFUSED;
        assert!(approve_err.contains(reason), "approve: {approve_err}");
        assert!(
            reject_err.contains(reason),
            "reject must refuse for the SAME reason approve does, got: {reject_err}"
        );
    }
}
