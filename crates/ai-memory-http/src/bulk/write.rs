// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use chrono::Utc;
use serde_json::json;

use crate::mcp::param_names::ON_CONFLICT;
use crate::mcp::tools::OnConflictMode;
use crate::models::CreateMemory;
use crate::validate;

use crate::handlers::AppState;
#[cfg(feature = "sal")]
use crate::handlers::StorageBackend;
use crate::handlers::create::{
    build_create_memory, resolve_create_caller, resolve_create_metadata,
};
use crate::handlers::errors::BulkRowErrorClass;

use super::ledger::{BulkLedger, PreparedRow};
use super::post_commit::embed_bulk_rows;
#[cfg(feature = "sal")]
use super::postgres::bulk_create_postgres;
use super::sqlite::bulk_create_sqlite;

pub async fn bulk_create(
    State(app): State<AppState>,
    headers: crate::handlers::identity_binding::IdentityHeaders,
    Json(bodies): Json<Vec<CreateMemory>>,
) -> impl IntoResponse {
    let response = bulk_create_write(State(app.clone()), headers, Json(bodies))
        .await
        .into_response();
    crate::handlers::write_receipt::complete(
        &app,
        response,
        crate::handlers::write_receipt::WriterConnection::Legacy,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn bulk_create_write(
    State(app): State<AppState>,
    headers: crate::handlers::identity_binding::IdentityHeaders,
    Json(bodies): Json<Vec<CreateMemory>>,
) -> impl IntoResponse {
    if bodies.len() > app.max_page_size {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error": format!("bulk operations limited to {} items", app.max_page_size)}),
            ),
        )
            .into_response();
    }
    let now = Utc::now();
    let mut ledger = BulkLedger::new(bodies.len());

    // #910 SAL-level — resolve the caller ONCE so the per-row metadata stamp
    // matches the authenticated principal. Header-only authentication;
    // anonymous callers stamp `anonymous:req-<uuid>`.
    let caller =
        resolve_create_caller(&headers).unwrap_or_else(|_| crate::identity::anonymous_request_id());

    // #3071 — mirror single-create's screen-BEFORE-attest ordering. On
    // `POST /memories`, `validate_create` runs the caller-origin secret screen
    // (`validate_content` -> `screen_for_caller`) BEFORE the agent-attestation
    // gate (`src/handlers/create.rs`), so a row carrying credential material is
    // refused with the 400 secret-screen class, never 403 ATTESTATION_FAILED.
    // The bulk path used to consult the whole-batch attestation presence gate
    // FIRST, so the SAME secret returned a different refusal class (403) purely
    // because the write arrived in a batch. Screen every row here, AHEAD of the
    // attestation gate:
    //   * a secret-bearing row is refused NOW with the 400 secret-screen class
    //     (signed or not — matching single-create, which never reaches
    //     attestation once content is refused),
    //   * it is EXCLUDED from the whole-batch attestation presence gate below so
    //     it can never be re-refused as 403, and
    //   * it is SKIPPED in the Stage-1 revalidation loop (it is already
    //     rejected) so it is never double-counted.
    // Fail-closed is preserved: the row is refused and never persisted. A
    // NON-secret unsigned row still fails the attestation gate (403). When the
    // secret screen is not in `refuse` mode, `screen_for_caller` returns `Ok`
    // for every row, so this pass is inert and nothing changes.
    let mut secret_refused: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for (index, body) in bodies.iter().enumerate() {
        // #3327 (Sec-F3) — screen BOTH title and content, matching single-create,
        // which runs `validate_title` -> `screen_for_caller(trimmed)` AND
        // `validate_content` -> `screen_for_caller(content)` ahead of the
        // attestation gate. Screening content only let a TITLE-ONLY secret in an
        // unsigned row slip past to the 403 ATTESTATION_FAILED class instead of
        // the 400 secret-screen class it gets on single-create. Title is screened
        // on its trimmed form, exactly as `validate_title` does; the `SecretRefusal`
        // Display names only detector kinds, never the secret value.
        if let Err(refusal) = crate::secret_screen::screen_for_caller(body.title.trim())
            .and_then(|()| crate::secret_screen::screen_for_caller(&body.content))
        {
            let has_sig = body
                .signature
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let daemon_mode = crate::secret_screen::screen_mode();
            if has_sig
                && daemon_mode == crate::secret_screen::SecretScreenMode::Refuse
                && let Some(signer_mode) =
                    crate::identity::signed_store_policy::parse_signer_screen_mode(&headers)
                && signer_mode.strictness() < daemon_mode.strictness()
            {
                let msg = crate::identity::signed_store_policy::format_screen_mode_mismatch_refusal(
                    signer_mode,
                    daemon_mode,
                );
                ledger.reject_class(
                    index,
                    "signature",
                    BulkRowErrorClass {
                        code: crate::errors::error_codes::SECRET_SCREEN_MODE_MISMATCH,
                        label: "forbidden: secret_screen_mode mismatch between signer and daemon",
                        status: StatusCode::FORBIDDEN,
                        retryable: false,
                    },
                    &msg,
                );
            } else {
                ledger.reject_class(
                    index,
                    "create",
                    BulkRowErrorClass {
                        code: crate::errors::error_codes::VALIDATION_FAILED,
                        label: crate::handlers::errors::VALIDATION_FAILED_LABEL,
                        status: StatusCode::BAD_REQUEST,
                        retryable: false,
                    },
                    &refusal.to_string(),
                );
            }
            secret_refused.insert(index);
        }
    }

    // #1919 (CWE-288 / CWE-345) — bulk_create MUST enforce the SAME
    // required-agent-attestation gate (#1751) that single-create enforces.
    // Fail the WHOLE batch (403 ATTESTATION_FAILED, BEFORE any persistence or
    // fanout) when required-attestation is on and ANY row is unsigned. Per-row
    // signature VERIFICATION is applied inside each backend loop below.
    // #1985 — `/memories/bulk` is an HTTP direct-write endpoint, so it
    // classifies as `WriteSurface::HttpDirect`: required by default.
    let require_attest = crate::identity::attest::require_agent_attestation_for(
        crate::identity::attest::WriteSurface::HttpDirect,
    );
    if require_attest
        && bodies.iter().enumerate().any(|(index, b)| {
            // #3071 — a row already refused by the pre-attestation secret screen
            // does NOT participate in the whole-batch attestation gate: on
            // single-create the secret refusal (400) precedes attestation, so a
            // secret-bearing row must not be re-refused as 403 here.
            !secret_refused.contains(&index)
                && b.signature
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
        })
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "code": crate::errors::error_codes::ATTESTATION_FAILED,
                "error": "bulk_create requires every row to carry an agent-attestation \
                          signature when AI_MEMORY_REQUIRE_AGENT_ATTESTATION is set",
            })),
        )
            .into_response();
    }

    // N8 (#2389, CWE-288) — consult the PRE-STORE enforcement gate ONCE for the
    // whole batch BEFORE any write, so `[hooks].enforce_mode = enforce` +
    // `required_events = ["pre_store"]` with no enabled hook DENIES the bulk
    // write (503) exactly as it does on the single-create path (#1924) and the
    // MCP path (#1885). The gate is a content-invariant PRESENCE check, so ONE
    // per-request consult is exact parity with single-create.
    // #2390 (N9) — every distinct namespace in the batch contributes so a hook
    // scoped to ANY of them fires. INERT for default (enforce-off) deployments.
    let mut bulk_namespaces: Vec<String> = Vec::new();
    for b in &bodies {
        if !bulk_namespaces.contains(&b.namespace) {
            bulk_namespaces.push(b.namespace.clone());
        }
    }
    if let Some(resp) = crate::handlers::create::http_pre_event_gate(
        crate::hooks::HookEvent::PreStore,
        bulk_namespaces.clone(),
        json!({
            "agent_id": caller,
            "bulk": true,
            "count": bodies.len(),
        }),
    ) {
        return resp;
    }

    // v0.9.0 G10.1 (#1827) — edge-parse the optional `X-AI-Memory-Capability`
    // header ONCE; the same token gates every row in the batch.
    let capability = match crate::handlers::capability_from_headers(&headers, &caller) {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    // #10646 G-01 / #10830 (`SEC-P1-4`) — automated swarm circuit breaker gate
    // AFTER authn/authz & validation, deduplicated per namespace with exact
    // per-namespace batch counts so a `HalfOpen` namespace refuses multi-item
    // bulk bypasses (> 1 item) without consuming its single-probe slot.
    let mut ns_counts: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::with_capacity(bulk_namespaces.len());
    for b in &bodies {
        *ns_counts.entry(b.namespace.as_str()).or_insert(0) += 1;
    }
    let guard_samples: Vec<(String, u64)> = bodies
        .iter()
        .map(|b| {
            (
                b.namespace.clone(),
                crate::swarm_guard::estimate_tokens(b.title.len() + b.content.len()),
            )
        })
        .collect();
    let mut probe_guards = Vec::with_capacity(bulk_namespaces.len());
    for ns in &bulk_namespaces {
        let count = ns_counts.get(ns.as_str()).copied().unwrap_or(1);
        match crate::swarm_guard::global_guard().acquire_write_probe_for_batch(ns, count) {
            Ok(probe) => probe_guards.push(probe),
            Err(snap) => {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(crate::swarm_guard::tripped_http_error_body(&snap)),
                )
                    .into_response();
            }
        }
    }

    let response = bulk_create_write_admitted(
        app.clone(),
        headers,
        bodies,
        now,
        ledger,
        caller,
        secret_refused,
        capability,
    )
    .await;
    if response.status().is_success() {
        for probe in &mut probe_guards {
            probe.disarm();
        }
        // `#10830` (`SEC-P1-4`) — never `break` early on the first tripped
        // namespace; record every item in the batch so sibling namespaces are
        // still accounted for and `HalfOpen` probes transition cleanly.
        let mut audited_trips = std::collections::HashSet::new();
        for (ns, tok) in &guard_samples {
            if let Some(snap) = crate::swarm_guard::global_guard().record_write(ns, *tok)
                && audited_trips.insert(snap.namespace.clone())
            {
                crate::handlers::create::sqlite_stages::emit_swarm_guard_trip_audit(&app, snap)
                    .await;
            }
        }
    }
    response
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn bulk_create_write_admitted(
    app: AppState,
    headers: crate::handlers::identity_binding::IdentityHeaders,
    bodies: Vec<CreateMemory>,
    now: chrono::DateTime<Utc>,
    mut ledger: BulkLedger,
    caller: String,
    secret_refused: std::collections::HashSet<usize>,
    capability: Option<crate::governance::capability::CapabilityToken>,
) -> axum::response::Response {
    // ---- Stage 1 (NO DB LOCK) — validate + project every row. --------------
    //
    // #2550 — the projection routes through the SHARED create funnel, so
    // `scope`, `kind_provenance` and every other field resolve exactly as they
    // do on `POST /memories`.
    // #1911 / `#10830` (`PERF-P1-2`) — read `ResolvedTtl` directly from
    // `AppState::resolved_ttl` with zero SQLite mutex acquisition on either
    // backend.
    let resolved_ttl = std::sync::Arc::clone(&app.resolved_ttl);
    let mut prepared: Vec<PreparedRow> = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        // #3071 — a row already refused by the pre-attestation secret screen
        // must not be revalidated: `validate_create` would re-run the same
        // screen and reject it a second time, double-counting the row.
        if secret_refused.contains(&index) {
            continue;
        }
        if let Err(e) = validate::RequestValidator::validate_create(body) {
            // #3427 — a `validate_create` failure IS a validation failure by
            // construction: classify it as VALIDATION_FAILED (400) instead of
            // text-matching the message (an `invalid kind '…'` refusal used
            // to fall through to INTERNAL_ERROR).
            ledger.reject_class(
                index,
                &e.field,
                crate::handlers::errors::BulkRowErrorClass {
                    code: crate::errors::error_codes::VALIDATION_FAILED,
                    label: crate::handlers::errors::VALIDATION_FAILED_LABEL,
                    status: StatusCode::BAD_REQUEST,
                    retryable: false,
                },
                &e.to_string(),
            );
            continue;
        }
        // #2725 (CB-23) — parse the per-row `on_conflict` disposition up front,
        // sharing the single-create SSOT (`error` | `merge` | `version`,
        // default `error`). An unknown token rejects the row (single-create
        // returns 400 for the same input) rather than silently defaulting.
        let on_conflict =
            match OnConflictMode::parse(body.on_conflict.as_deref().unwrap_or("error")) {
                Ok(m) => m,
                Err(msg) => {
                    // #3427 — an unknown `on_conflict` token is a validation
                    // failure, never an internal error.
                    ledger.reject_class(
                        index,
                        ON_CONFLICT,
                        crate::handlers::errors::BulkRowErrorClass {
                            code: crate::errors::error_codes::VALIDATION_FAILED,
                            label: crate::handlers::errors::VALIDATION_FAILED_LABEL,
                            status: StatusCode::BAD_REQUEST,
                            retryable: false,
                        },
                        &msg,
                    );
                    continue;
                }
            };
        let metadata = match resolve_create_metadata(&caller, body) {
            Ok(m) => m,
            Err(e) => {
                ledger.reject_class(index, e.field, e.as_bulk_class(), &e.message);
                continue;
            }
        };
        let expiry_base = if body
            .signature
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
            && body.expires_at.is_none()
            && body.ttl_secs.is_none()
        {
            body.created_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map_or(now, |dt| dt.with_timezone(&chrono::Utc))
        } else {
            now
        };
        let expires_at = crate::handlers::parity::resolve_create_expires_at(
            expiry_base,
            // v1.0.0 #2399 — the long-tier permanence gate lives in the SSOT.
            &body.tier,
            body.expires_at.clone(),
            body.ttl_secs,
            resolved_ttl.ttl_for_tier(&body.tier),
        );
        let mut mem = build_create_memory(
            body,
            metadata,
            body.title.clone(),
            body.tags.clone(),
            expires_at,
            &now,
        );
        // #10646 G-03b — non-operator write caps & initial `asserted` corroboration stamp.
        let is_operator =
            crate::handlers::admin_role::is_admin_caller_trusted(&app, &headers, &caller);
        // v1.1.0 (#10838) — fail-closed privilege check on OperatorDirective.
        if let Err(reason) =
            crate::models::validate_authority_origin_write(mem.authority_origin, is_operator)
        {
            ledger.reject_class(
                index,
                crate::models::field_names::AUTHORITY_ORIGIN,
                crate::handlers::errors::BulkRowErrorClass {
                    code: crate::errors::error_codes::GOVERNANCE_REFUSED,
                    label: "authority_origin_forbidden",
                    status: StatusCode::FORBIDDEN,
                    retryable: false,
                },
                &reason,
            );
            continue;
        }
        let _ = crate::corroboration::apply_create_corroboration_policy(
            &mut mem,
            &caller,
            is_operator,
            crate::corroboration::active_corroboration_config(),
            resolved_ttl.ttl_for_tier(&crate::models::Tier::Mid),
            &now,
        );
        prepared.push(PreparedRow {
            index,
            mem,
            signature: body.signature.clone(),
            signed_created_at: body.created_at.clone(),
            embedding: None,
            on_conflict,
        });
    }

    // ---- Stage 2 (NO DB LOCK) — embed (#2594, #219 embed-before-lock). -----
    // #4089: each chunk embeds on the blocking pool (see `embed_bulk_rows`).
    let embedding_space = embed_bulk_rows(&app, &mut prepared, &mut ledger).await;

    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        return bulk_create_postgres(
            &app,
            &headers,
            &caller,
            capability.as_ref(),
            prepared,
            embedding_space,
            ledger,
        )
        .await;
    }

    bulk_create_sqlite(
        &app,
        &headers,
        &caller,
        capability.as_ref(),
        prepared,
        embedding_space,
        ledger,
    )
    .await
}
