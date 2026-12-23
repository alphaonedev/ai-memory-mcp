// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

use crate::handlers::identity_binding::IdentityHeaders;
use axum::{Json, http::StatusCode, response::IntoResponse};
use serde_json::json;

use crate::handlers::AppState;

/// Build the `Bad Request` envelope used by every #1111 handler when
/// the substrate primitive returns `Err(String)`. Kept as a free
/// function so the 14 handlers below stay 3-5 line wrappers.
pub(super) fn err_response(e: String) -> axum::response::Response {
    tracing::warn!(error = %e, "HTTP route #1111 substrate refusal");
    (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response()
}

/// v1.0.0 #3599 / #3600 / #3601 — the read-visibility caller for the read
/// routes in this module that forward to a gated MCP handler: the #947 /
/// #3232 HTTP disposition (the header-asserted id, anonymous when absent —
/// the #3549 authority layer has already refused a malformed assertion
/// before this runs), with an enrolled admin reading trust-all (`None`).
///
/// # Errors
/// The #9616 named `400` when the `X-Agent-Id` header is unusable.
pub(super) fn http_read_caller(
    app: &AppState,
    headers: &IdentityHeaders,
) -> Result<Option<String>, axum::response::Response> {
    let caller = crate::handlers::caller_identity::http_caller(headers)?;
    if crate::handlers::admin_role::is_admin_caller_trusted(app, headers, &caller) {
        Ok(None)
    } else {
        Ok(Some(caller))
    }
}

/// v1.0.0 #3599 / #3600 / #3601 — postgres twin of the sqlite handlers'
/// per-row gate: `true` iff `id` is readable by `caller`. `None` (an admin /
/// trust-all caller) reads everything; otherwise the row is fetched under
/// the caller's OWN context and re-checked through the shared predicate
/// naming its own namespace. An unfetchable row is HIDDEN (fail closed —
/// `MemoryStore::get` under a non-admin ctx already maps an invisible row to
/// `NotFound`, the #3232 disposition).
#[cfg(feature = "sal")]
pub(super) async fn pg_row_readable(app: &AppState, caller: Option<&str>, id: &str) -> bool {
    let Some(c) = caller else {
        return true;
    };
    // The gate reads the row UNFILTERED (the #3270 authz-read rule) so it is
    // lifecycle-NEUTRAL: the trait `get` folds tombstoned / contaminated rows
    // into `NotFound`, and a gate built on it hid exactly the `contaminated`
    // dependents the #3324 `supersedes` path stamps before the curator lists
    // them. `PostgresStore::get_any` is reached through the concrete store
    // (the #2587 downcast hatch); a store that is not postgres keeps the
    // trait read (this arm only runs under `StorageBackend::Postgres`).
    #[cfg(feature = "sal-postgres")]
    {
        if let Some(pg) = app
            .store
            .as_any()
            .downcast_ref::<crate::store::postgres::PostgresStore>()
        {
            return match pg.get_any(id).await {
                Ok(Some(mem)) => crate::visibility::is_readable_on_query(
                    &mem,
                    caller,
                    Some(mem.namespace.as_str()),
                ),
                Ok(None) | Err(_) => false,
            };
        }
    }
    let ctx = crate::store::CallerContext::for_agent(c);
    match app.store.get(&ctx, id).await {
        Ok(mem) => {
            crate::visibility::is_readable_on_query(&mem, caller, Some(mem.namespace.as_str()))
        }
        Err(_) => false,
    }
}
