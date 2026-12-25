// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use serde_json::{Value, json};

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
#[cfg(feature = "sal")]
use crate::models::field_names;
#[cfg(feature = "sal")]
const FIELD_ENFORCEMENT_STATE: &str = "enforcement_state";

#[cfg(feature = "sal")]
use super::helpers::pg_row_readable;
use super::helpers::{err_response, http_read_caller};

/// `POST /api/v1/memory_atomise` — WT-1-F atomiser. Decomposes a
/// long-form memory into atomic propositions. HTTP dispatch passes
/// `handler: None` so the substrate uses its default per-tier
/// behaviour (no live LLM curator). Operators who want the
/// LLM-curated atomisation path drive it through MCP where the daemon
/// owns the `AtomiseToolHandler`. The tier is pulled from
/// `AppState.tier_config` so HTTP and MCP agree on feature-tier
/// gating.
pub async fn handle_atomise_http(
    State(app): State<AppState>,
    _headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #3064 lane L-PGP family F5 — postgres arm. This route is STORAGE-FREE
    // on the HTTP surface (see `atomise_http_via_store`), so the postgres
    // branch answers it without touching `app.db` at all.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return atomise_http_via_store(&app, &body);
    }
    // #8753 — the sqlite arm is storage-free too: with no engine on this
    // surface the answer is the DB-free precheck (tier-locked envelope or a
    // validation error), so no source row is ever loaded and no store text
    // can reach the HTTP body.
    match crate::mcp::tools::atomise_precheck(&body, app.tier_config.tier, false) {
        Ok(crate::mcp::tools::AtomisePrecheck::TierLocked(envelope)) => {
            (StatusCode::OK, Json(envelope)).into_response()
        }
        Ok(crate::mcp::tools::AtomisePrecheck::EngineRequired(_)) => {
            // Unreachable while `handler_present = false`; fail CLOSED rather
            // than dispatching an engine this surface does not own.
            tracing::error!(
                "handle_atomise_http reached EngineRequired with no engine on the HTTP surface; refusing"
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    json!({"error": "memory_atomise engine is not available on the HTTP surface"}),
                ),
            )
                .into_response()
        }
        Err(e) => err_response(e),
    }
}

/// #3064 lane L-PGP family F5 — the postgres arm of [`handle_atomise_http`].
///
/// This route needs no SAL port because the HTTP surface has NEVER been able
/// to reach the atomisation engine: the engine lives on an
/// `AtomiseToolHandler` the daemon only owns on the MCP dispatch path, and
/// this handler's call site has always passed `handler: None`. Every HTTP
/// `memory_atomise` call therefore terminates in the tier-locked advisory
/// envelope, on EITHER backend, before any storage access — so the honest
/// answer on postgres is that same envelope, not a `501` implying the route
/// works on sqlite when it does not.
///
/// The safety is STRUCTURAL rather than a promise: `mcp::atomise_precheck` is
/// driven with `handler_present = false`, which by construction can only
/// return `TierLocked` or a validation `Err`. The `EngineRequired` arm is
/// therefore unreachable today AND fails CLOSED with the documented 501
/// envelope if a future change ever wires a real handler onto this surface —
/// it can never silently fall through to `app.db`, the empty scratch sqlite.
#[cfg(feature = "sal")]
fn atomise_http_via_store(app: &AppState, body: &Value) -> axum::response::Response {
    match crate::mcp::tools::atomise_precheck(body, app.tier_config.tier, false) {
        Ok(crate::mcp::tools::AtomisePrecheck::TierLocked(envelope)) => {
            (StatusCode::OK, Json(envelope)).into_response()
        }
        Ok(crate::mcp::tools::AtomisePrecheck::EngineRequired(_)) => {
            // Unreachable while this call site passes `handler_present = false`.
            // If it ever becomes reachable, the `rusqlite`-bound engine has NO
            // postgres implementation, so refuse loudly with the substrate's
            // own fail-closed envelope rather than running it against the
            // wrong database.
            tracing::error!(
                "atomise_http_via_store reached EngineRequired on postgres — the                  rusqlite-bound atomisation engine has no postgres implementation;                  refusing rather than dispatching against the scratch database"
            );
            crate::handlers::postgres_not_implemented(crate::handlers::routes::MEMORY_ATOMISE)
        }
        Err(e) => err_response(e),
    }
}

/// v1.0.0 #3507 — the resolved calibration principal for one HTTP request.
///
/// `principal` + `is_admin` are only read on the `sal` postgres arm (they
/// build the [`crate::store::CallerContext`] the SAL method gates on); the
/// sqlite arm consumes `audience` directly.
struct CalibrateHttpCaller {
    #[cfg_attr(not(feature = "sal"), allow(dead_code))]
    principal: String,
    #[cfg_attr(not(feature = "sal"), allow(dead_code))]
    is_admin: bool,
    audience: crate::confidence::calibrate::CalibrationAudience,
}

/// v1.0.0 #3507 — resolve WHOSE rows this request's calibration may
/// aggregate, or return the refusal response the handler short-circuits on.
///
/// The ladder, fail-closed at every rung:
///
/// 1. `X-Agent-Id` MUST be present and non-empty. Without it
///    `resolve_caller_agent_id` synthesises a per-request
///    `anonymous:req-<uuid8>` that owns no rows, so an unauthenticated
///    caller would get an aggregate over exactly the world-readable
///    namespaces — a smaller disclosure than the pre-#3507 global sweep but
///    still a cross-namespace one. Refuse instead.
/// 2. A malformed header is a `400` from the shared resolver, never the
///    `anonymous:invalid` sentinel.
/// 3. An ADMIN caller — admitted by
///    [`crate::handlers::admin_role::is_admin_caller_trusted`], which
///    requires BOTH the allow-list AND request authn (#1570) AND the #2093
///    per-agent-key attestation — keeps the GLOBAL aggregate. This is the
///    ONLY admin arm on any surface, and it reuses the existing predicate
///    rather than introducing a `for_admin` privacy-bypass construction.
/// 4. Everyone else is scoped to their own principal.
fn resolve_calibrate_http_caller(
    app: &AppState,
    headers: &IdentityHeaders,
) -> Result<CalibrateHttpCaller, axum::response::Response> {
    // #9616 — a non-UTF-8 or repeated header is the named 400, not "absent".
    let header_present = crate::handlers::caller_identity::header_agent_id(headers)
        .map_err(axum::response::IntoResponse::into_response)?
        .is_some_and(|value| !value.trim().is_empty());
    if !header_present {
        return Err(forbidden_calibrate_caller());
    }
    let principal = crate::handlers::parity::resolve_caller_agent_id(None, headers, None)
        .map_err(err_response)?;
    let is_admin = crate::handlers::admin_role::is_admin_caller_trusted(app, headers, &principal);
    let audience = if is_admin {
        crate::confidence::calibrate::CalibrationAudience::admin()
    } else {
        crate::confidence::calibrate::CalibrationAudience::for_caller(&principal)
            .map_err(|_| forbidden_calibrate_caller())?
    };
    Ok(CalibrateHttpCaller {
        principal,
        is_admin,
        audience,
    })
}

/// The `403` envelope for a calibration request with no usable caller.
fn forbidden_calibrate_caller() -> axum::response::Response {
    tracing::warn!(
        target: "handlers::route_1111",
        "memory_calibrate_confidence refused: no resolvable caller identity (#3507)"
    );
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": crate::confidence::calibrate::CALLER_REQUIRED_REFUSAL,
        })),
    )
        .into_response()
}

/// `POST /api/v1/memory_calibrate_confidence` — Form 5 calibration
/// driver. Reads `confidence_shadow_observations`, emits per-
/// (namespace, source) baselines over the window. Read-only over the
/// shadow-observations table for a caller-scoped sweep; the admin sweep
/// additionally rides the `recall_outcome` ledger backfill.
///
/// v1.0.0 #3507 — the report is a CALLER-SCOPED aggregate. The caller is
/// resolved from `X-Agent-Id` BEFORE any substrate access, on BOTH the
/// sqlite and the postgres arm, so neither backend can serve the pre-#3507
/// cross-namespace global sweep to an ordinary caller.
pub async fn handle_calibrate_confidence_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let caller = match resolve_calibrate_http_caller(&app, &headers) {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    // #3064 lane L-PGP family F3 — postgres SAL dispatch through
    // `MemoryStore::calibrate_confidence_report`. Pre-fix this route took
    // `app.db.lock()` unconditionally, so on a postgres daemon it would have
    // swept the EMPTY scratch sqlite and reported an all-zero calibration as
    // if it were the corpus's — which is why the gate refused it outright.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return calibrate_confidence_http_via_store(&app, &caller, &body).await;
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_calibrate_confidence(&lock.0, &body, &caller.audience);
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// #3064 lane L-PGP family F3 — the postgres arm of
/// [`handle_calibrate_confidence_http`].
///
/// Restates the SAME argument contract `mcp::handle_calibrate_confidence`
/// applies before it reaches the substrate, in the SAME order, so a refusal
/// carries the identical message on both backends:
///
/// * `days` defaults to `DEFAULT_WINDOW_DAYS` and must be non-negative;
/// * `days` must not exceed `validate::MAX_DURATION_DAYS` (the #3384
///   bounded-window refusal — a caller-controlled window must never reach
///   chrono's panicking duration arithmetic).
///
/// The substrate-error prefix is preserved verbatim so an operator's log
/// greps match across backends.
///
/// v1.0.0 #3507 — `caller` carries the ALREADY-RESOLVED principal + admin
/// verdict from [`resolve_calibrate_http_caller`], so this arm cannot admit
/// a caller the sqlite arm would refuse. The [`crate::store::CallerContext`]
/// is built with `for_admin_checked`, which forces the admin bool into the
/// type signature (#1062) rather than constructing a privacy bypass
/// unconditionally.
#[cfg(feature = "sal")]
async fn calibrate_confidence_http_via_store(
    app: &AppState,
    caller: &CalibrateHttpCaller,
    body: &Value,
) -> axum::response::Response {
    let days = body
        .get("days")
        .and_then(Value::as_i64)
        .unwrap_or(crate::confidence::calibrate::DEFAULT_WINDOW_DAYS);
    if days < 0 {
        return err_response("days must be non-negative".to_string());
    }
    if days > crate::validate::MAX_DURATION_DAYS {
        return err_response(format!(
            "days must not exceed {} days (got {days})",
            crate::validate::MAX_DURATION_DAYS
        ));
    }
    let ctx =
        crate::store::CallerContext::for_admin_checked(caller.principal.clone(), caller.is_admin);
    match app
        .store
        .calibrate_confidence_report(&ctx, days, chrono::Utc::now())
        .await
    {
        Ok(report) => (StatusCode::OK, Json(json!({ "report": report }))).into_response(),
        // #3707 — the route prefix belongs on the log line, not in the body.
        Err(e) => {
            tracing::error!(error = %e, "memory_calibrate_confidence substrate error");
            crate::handlers::postgres_gate::store_err_to_response(e)
        }
    }
}

/// `POST /api/v1/memory_verify` — verify a link's per-edge
/// Ed25519 signature against the bound `observed_by` public key.
/// Read-only.
pub async fn handle_verify_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #3601 — both endpoints must be readable by the caller (the MCP
    // handler's gate on the sqlite arm; its postgres twin below).
    let caller = match http_read_caller(&app, &headers) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    // #3064 — postgres SAL dispatch. `PostgresStore::verify_link` already
    // exists; the gate used to 501 this route so the sqlite MCP handler
    // never ran against the empty scratch db.
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return verify_http_via_store(&app, &body, caller.as_deref()).await;
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_verify(&lock.0, &body, caller.as_deref());
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// #3064 — postgres arm of [`handle_verify_http`]. Parses the MCP body
/// into [`crate::store::VerifyFilter`] (SAL `link_id` is
/// `source|target|relation`) and maps [`crate::store::VerifyLinkReport`]
/// onto the MCP `memory_verify` envelope. ERRORS-01: store faults go
/// through [`crate::handlers::store_err_to_response`].
#[cfg(feature = "sal")]
async fn verify_http_via_store(
    app: &AppState,
    params: &Value,
    caller: Option<&str>,
) -> axum::response::Response {
    use crate::mcp::param_names;
    use crate::store::{StoreError, VerifyFilter};

    let parsed: Result<(String, String, String), String> =
        if let Some(lid) = params.get(param_names::LINK_ID).and_then(Value::as_str) {
            // MCP composite is `source--relation-->target` (not the SAL
            // `source|target|relation` form `verify_link` uses).
            match lid.split_once("-->").and_then(|(left, target)| {
                left.split_once("--")
                    .map(|(source, relation)| (source, target, relation))
            }) {
                Some((source, target, relation))
                    if !source.is_empty() && !target.is_empty() && !relation.is_empty() =>
                {
                    Ok((source.to_string(), target.to_string(), relation.to_string()))
                }
                _ => Err(format!(
                    "link_id '{lid}' is not in the expected form \
                     'source_id--relation-->target_id'"
                )),
            }
        } else {
            let src = params.get(param_names::SOURCE_ID).and_then(Value::as_str);
            let dst = params.get(param_names::TARGET_ID).and_then(Value::as_str);
            match (src, dst) {
                (Some(s), Some(d)) => {
                    let rel = params
                        .get(param_names::RELATION)
                        .and_then(Value::as_str)
                        .unwrap_or(crate::models::MemoryLinkRelation::RelatedTo.as_str());
                    Ok((s.to_string(), d.to_string(), rel.to_string()))
                }
                _ => Err(crate::errors::msg::MEMORY_VERIFY_ARGS_REQUIRED.to_string()),
            }
        };
    let (source_id, target_id, relation) = match parsed {
        Ok(t) => t,
        Err(e) => return err_response(e),
    };
    if let Err(e) =
        crate::validate::RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
    {
        return err_response(e.to_string());
    }
    // #3601 — a hidden endpoint answers the SAME not-found text the store's
    // missing-link arm below renders, so the route is not an existence
    // oracle over edges between rows the caller cannot read.
    let sal_link_id = format!("{source_id}|{target_id}|{relation}");
    for id in [source_id.as_str(), target_id.as_str()] {
        if !pg_row_readable(app, caller, id).await {
            return err_response(format!("link not found: {sal_link_id}"));
        }
    }
    let filter = VerifyFilter {
        source_id: None,
        target_id: None,
        link_id: Some(sal_link_id),
    };
    match app.store.verify_link(filter).await {
        Ok(report) => {
            // SAL `verified` is true for structurally-valid UNSIGNED
            // rows (LINKS_VERIFY / cert harness). MCP `memory_verify`
            // reports `signature_verified=false` on that path — map
            // here so postgres HTTP matches sqlite MCP (ERRORS-09:
            // don't conflate the two verdicts).
            let signature_verified = report.verified && report.signature_present;
            let signed_by = if signature_verified {
                report.observed_by.map_or(Value::Null, Value::String)
            } else {
                Value::Null
            };
            let signed_at = if signature_verified {
                report.signed_at.map_or(Value::Null, Value::String)
            } else {
                Value::Null
            };
            Json(json!({
                "signature_verified": signature_verified,
                (field_names::ATTEST_LEVEL): report.attest_level,
                "signed_by": signed_by,
                "signed_at": signed_at,
            }))
            .into_response()
        }
        Err(StoreError::NotFound { id }) => err_response(format!("link not found: {id}")),
        Err(e) => crate::handlers::store_err_to_response(e),
    }
}

/// `POST /api/v1/memory_rule_list` — list the substrate-level
/// agent-action governance rules. Read-only.
pub async fn handle_rule_list_http(
    State(app): State<AppState>,
    _headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return rule_list_http_via_store(&app, &body).await;
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::handle_rule_list(&lock.0, &body);
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}

/// PostgreSQL SAL path for `POST /api/v1/memory_rule_list` (`#10830` `ARCH-03`).
#[cfg(feature = "sal")]
async fn rule_list_http_via_store(app: &AppState, body: &Value) -> axum::response::Response {
    use base64::Engine as _;
    let kind_filter: Option<String> =
        match crate::param_guard::optional_enum(body, crate::mcp::param_names::KIND, |s| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }) {
            Ok(v) => v,
            Err(e) => return err_response(e),
        };
    let enabled_only = match crate::param_guard::optional_bool(body, "enabled_only") {
        Ok(v) => v.unwrap_or(false),
        Err(e) => return err_response(e),
    };
    let rules = match app
        .store
        .list_governance_rules(kind_filter.as_deref(), enabled_only)
        .await
    {
        Ok(r) => r,
        Err(e) => return crate::handlers::store_err_to_response(e),
    };
    let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
    let mut out = Vec::with_capacity(rules.len());
    for r in &rules {
        let sig_b64 = r
            .signature
            .as_ref()
            .map(|b| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b));
        let enforcement =
            crate::governance::rules_store::enforcement_state(r, operator_pubkey.as_ref());
        out.push(json!({
            "id": r.id,
            "kind": r.kind,
            "matcher": r.matcher,
            "severity": r.severity,
            "reason": r.reason,
            "namespace": r.namespace,
            (field_names::CREATED_BY): r.created_by,
            (field_names::CREATED_AT): r.created_at,
            "enabled": r.enabled,
            (field_names::SIGNATURE_B64): sig_b64,
            (field_names::ATTEST_LEVEL): r.attest_level,
            "inert": crate::governance::agent_action::rule_matcher_is_inert(r),
            "enforced": enforcement.is_enforced(),
            (FIELD_ENFORCEMENT_STATE): enforcement.as_str(),
        }));
    }
    (
        StatusCode::OK,
        Json(json!({
            "count": out.len(),
            "rules": out,
        })),
    )
        .into_response()
}

/// `POST /api/v1/memory_check_agent_action` — dry-run an agent
/// action against the substrate rules table. Read-only over the rules
/// table; writes a `governance.check` audit row (audit emit failure
/// surfaces as 500 via the substrate primitive).
pub async fn handle_check_agent_action_http(
    State(app): State<AppState>,
    headers: IdentityHeaders,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    // #10789 — derive and enforce the caller from HTTP identity headers
    // instead of discarding `_headers` and letting a self-asserted
    // `body.agent_id` select the governance/audit subject.
    let caller = match crate::handlers::identity_binding::admit_idor_identity(
        &app.enrolled_agent_keys,
        app.http_identity_mode,
        &headers,
        "check_agent_action",
    ) {
        Ok(caller) => caller,
        Err(refusal) => return refusal,
    };
    if let Some(body_agent) = body
        .get(crate::mcp::param_names::AGENT_ID)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Err(e) = crate::validate::validate_agent_id(body_agent) {
            return err_response(crate::errors::msg::invalid("agent_id", e));
        }
        if body_agent != caller {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": crate::errors::msg::AGENT_ID_BODY_MISMATCH})),
            )
                .into_response();
        }
    }
    let Some(kind) = body
        .get(crate::mcp::param_names::KIND)
        .and_then(Value::as_str)
    else {
        return err_response("kind is required".to_string());
    };
    let action = match crate::mcp::tools::check_agent_action::build_action(kind, &body) {
        Ok(action) => action,
        Err(e) => return err_response(e),
    };
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        if let Err(e) = crate::mcp::governance_gates::consult_pre_governance_decision_gate(
            "", kind, &caller, None,
        ) {
            return err_response(e);
        }
        return match app.store.check_agent_action(&caller, &action).await {
            Ok(decision) => (
                StatusCode::OK,
                Json(json!({
                    "decision": decision,
                    "kind": kind,
                    "agent_id": caller,
                })),
            )
                .into_response(),
            Err(e) => crate::handlers::store_err_to_response(e),
        };
    }
    let lock = app.db.lock().await;
    let result = crate::mcp::tools::check_agent_action::run_check(&lock.0, &caller, kind, &action);
    drop(lock);
    match result {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => err_response(e),
    }
}
