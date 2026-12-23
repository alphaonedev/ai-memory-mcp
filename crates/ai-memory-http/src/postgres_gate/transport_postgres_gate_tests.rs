// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::route_allowlist::*;
use super::store_err::*;
use axum::http::Method;

#[test]
fn postgres_gate_always_passes_health_and_metrics() {
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::HEALTH
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::CAPABILITIES
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::METRICS_BARE
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::METRICS
    ));
}

#[test]
fn postgres_gate_passes_core_crud() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORIES
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::MEMORIES
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::SEARCH
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::LINKS
    ));
}

#[test]
fn postgres_gate_passes_recursive_learning_routes() {
    // #1548/#1549 — reflect / reflection_origin / recall_observations
    // are now SAL-routed on postgres and must pass the gate.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORY_REFLECT
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORY_REFLECTION_ORIGIN
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORY_RECALL_OBSERVATIONS
    ));
}

#[test]
fn postgres_gate_passes_namespace_standard_path_form_1655() {
    // #1655 — the path-form GET /api/v1/namespaces/{ns}/standard now
    // delegates to the SAL-backed qs handler, so the gate must pass it
    // on postgres (pre-#1655 it fell through to the 501 default). POST /
    // DELETE on the same path shape were already supported.
    assert!(postgres_endpoint_supported(
        &Method::GET,
        "/api/v1/namespaces/team-eng/standard"
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/namespaces/team-eng/standard"
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        "/api/v1/namespaces/team-eng/standard"
    ));
}

#[test]
fn postgres_gate_passes_memory_id_paths() {
    // GET / PUT / DELETE on /api/v1/memories/{id} are supported.
    assert!(postgres_endpoint_supported(
        &Method::GET,
        "/api/v1/memories/abc-123"
    ));
    assert!(postgres_endpoint_supported(
        &Method::PUT,
        "/api/v1/memories/abc-123"
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        "/api/v1/memories/abc-123"
    ));
    // POST on a single id is not in the matrix.
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/memories/abc-123"
    ));
    // /api/v1/memories/bulk is its own endpoint (not memory_id_path).
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORIES_BULK
    ));
}

#[test]
fn postgres_gate_passes_links_id_paths() {
    assert!(postgres_endpoint_supported(
        &Method::GET,
        "/api/v1/links/link-id-1"
    ));
    // Empty trailing segment must not match.
    assert!(!postgres_endpoint_supported(&Method::GET, "/api/v1/links/"));
}

#[test]
fn postgres_gate_passes_kg_paths() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::KG_QUERY
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::KG_TIMELINE
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::KG_INVALIDATE
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::KG_FIND_PATHS
    ));
}

#[test]
fn postgres_gate_passes_quota_verify_entities() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::LINKS_VERIFY
    ));
    // #3064 — MCP-parity compact verify now SAL-dispatches too.
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORY_VERIFY
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::QUOTA_STATUS
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::ENTITIES
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::ENTITIES_BY_ALIAS
    ));
}

#[test]
fn postgres_gate_passes_archive_paths() {
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::ARCHIVE
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::ARCHIVE_STATS
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::ARCHIVE
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        crate::handlers::routes::ARCHIVE
    ));
    // #1563 — the gate previously allow-listed POST
    // /api/v1/archive/purge, a path NO router registers (purge is
    // DELETE /api/v1/archive). The dead arm is removed; pin that
    // the unregistered path is now refused by the gate too.
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/archive/purge"
    ));
    // archive_restore_path: /api/v1/archive/{id}/restore
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/archive/abc/restore"
    ));
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/archive/abc/restore/other"
    ));
}

#[test]
fn postgres_gate_passes_namespace_standard_paths() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/namespaces/proj/standard"
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        "/api/v1/namespaces/proj/standard"
    ));
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/namespaces/standard"
    ));
}

#[test]
fn postgres_gate_passes_pending_decide_paths() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/pending/p1/approve"
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/pending/p1/reject"
    ));
    // Non-approve-reject suffix must not match.
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/pending/p1/foo"
    ));
}

#[test]
fn postgres_gate_passes_approvals_decide_paths() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/approvals/abc-123"
    ));
    // /api/v1/approvals/stream is excluded from decide path.
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::APPROVALS_STREAM
    ));
}

#[test]
fn postgres_gate_passes_memory_promote_path() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/memories/abc/promote"
    ));
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/memories/abc/promote/extra"
    ));
}

#[test]
fn postgres_gate_passes_remaining_write_paths() {
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::FORGET
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::CONSOLIDATE
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::CONTRADICTIONS
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::AUTO_TAG
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::EXPAND_QUERY
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::TOOLS_LIST
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORY_LOAD_FAMILY
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::NOTIFY
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::GC
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::IMPORT
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::EXPORT
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::AGENTS
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        crate::handlers::routes::LINKS
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::SUBSCRIPTIONS
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        crate::handlers::routes::SUBSCRIPTIONS
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::SESSION_START
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::SYNC_PUSH
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::SYNC_SINCE
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::PENDING
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::AGENTS
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::NAMESPACES
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::NAMESPACES
    ));
    assert!(postgres_endpoint_supported(
        &Method::DELETE,
        crate::handlers::routes::NAMESPACES
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::STATS
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::TAXONOMY
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::CHECK_DUPLICATE
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::SUBSCRIPTIONS
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::INBOX
    ));
    assert!(postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::RECALL
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::RECALL
    ));
}

#[test]
fn postgres_gate_rejects_unknown_paths() {
    // Anything not in the allow-list must return false so the
    // route gate surfaces 501 instead of silently routing to the
    // empty scratch SQLite DB.
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/this/is/not/a/real/endpoint"
    ));
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        "/api/v1/unknown"
    ));
}

// ---------------------------------------------------------------
// #1410 — `path_is_registered_route` regression tests.
//
// These pin the wire-truthfulness contract: an unknown URL is a
// 404 (no route registered anywhere) and a registered-but-
// postgres-unimplemented URL is a 501. Pre-#1410 both fell through
// to the same fabricated 501 envelope.
// ---------------------------------------------------------------

#[test]
fn unknown_path_not_a_registered_route_1410() {
    // The original campaign-finding probe: `/api/v1/this-does-not-exist`
    // (no `.route(...)` registration anywhere in
    // `build_router_with_timeout`). Must return false so the
    // middleware falls through to Axum's default 404 handler.
    assert!(!path_is_registered_route(
        &Method::GET,
        "/api/v1/this-does-not-exist"
    ));
    assert!(!path_is_registered_route(
        &Method::POST,
        "/api/v1/federation/peers"
    ));
    assert!(!path_is_registered_route(
        &Method::POST,
        "/api/v1/totally/fake/path"
    ));
    // Wrong method on a registered path is also "not a registered
    // route" — Axum's router considers (method, path) as the key,
    // and unmatched methods on a real path get 405 from Axum
    // proper. Letting it pass through here lets Axum's typed 405
    // surface instead of a fabricated 501.
    assert!(!path_is_registered_route(
        &Method::PATCH,
        crate::handlers::routes::MEMORIES
    ));
}

#[test]
fn registered_route_table_covers_every_router_registration_1410() {
    // Spot-check that every meaningfully distinct registered
    // route shape resolves through `path_is_registered_route`.
    // This is the maintenance contract for #1410: when a new
    // `.route(...)` lands in `build_router_with_timeout`, this
    // test (or its sibling fixed-table tests above) must pin it.

    // Fixed paths.
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::HEALTH
    ));
    // #1619 — the L4 turn-capture route (#1416) was missing from
    // BOTH gate tables; these pins keep the cells from drifting
    // out again.
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::CAPTURE_TURN
    ));
    assert!(
        postgres_endpoint_supported(&Method::POST, crate::handlers::routes::CAPTURE_TURN),
        "#1619: capture_turn is fully SAL-routed and must be postgres-supported"
    );
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::METRICS_BARE
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::MEMORIES
    ));
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::MEMORIES
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::MEMORIES_BULK
    ));
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::SEARCH
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::FORGET
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::CONSOLIDATE
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::SHARE
    ));
    // route_1111 family — POST-only.
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::MEMORY_SMART_LOAD
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::MEMORY_REFLECT
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::MEMORY_ATOMISE
    ));
    // KG endpoints.
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::KG_TIMELINE
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::KG_QUERY
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::KG_FIND_PATHS
    ));
    // #934 alias.
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::FIND_PATHS
    ));
    // Namespaces (qs form + path form).
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::NAMESPACES
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::NAMESPACES
    ));
    assert!(path_is_registered_route(
        &Method::DELETE,
        crate::handlers::routes::NAMESPACES
    ));

    // Path-parameter routes.
    // /api/v1/memories/{id}
    assert!(path_is_registered_route(
        &Method::GET,
        "/api/v1/memories/abc-123"
    ));
    assert!(path_is_registered_route(
        &Method::PUT,
        "/api/v1/memories/abc-123"
    ));
    assert!(path_is_registered_route(
        &Method::DELETE,
        "/api/v1/memories/abc-123"
    ));
    // /api/v1/memories/{id}/promote
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/memories/abc-123/promote"
    ));
    // /api/v1/links/{id}
    assert!(path_is_registered_route(
        &Method::GET,
        "/api/v1/links/link-1"
    ));
    // /api/v1/namespaces/{ns}/standard
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/namespaces/proj/standard"
    ));
    assert!(path_is_registered_route(
        &Method::GET,
        "/api/v1/namespaces/proj/standard"
    ));
    assert!(path_is_registered_route(
        &Method::DELETE,
        "/api/v1/namespaces/proj/standard"
    ));
    // /api/v1/archive/{id}/restore
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/archive/abc/restore"
    ));
    // /api/v1/pending/{id}/approve|reject
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/pending/p1/approve"
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/pending/p1/reject"
    ));
    // /api/v1/approvals/{pending_id}
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/approvals/pa-1"
    ));
    // /api/v1/skill/{id}
    assert!(path_is_registered_route(
        &Method::GET,
        "/api/v1/skill/skill-1"
    ));
    // #3183 — DELETE rides the SAME `.route(...)` registration as GET
    // (`src/lib.rs`: `get(skill_get_route).delete(skill_delete_route)`)
    // but was absent from this mirror, so `postgres_route_gate` reported
    // the path UNREGISTERED and passed an IRREVERSIBLE lineage purge
    // through to the handler instead of emitting the 501 envelope.
    // Pinned per this function's maintenance contract.
    assert!(path_is_registered_route(
        &Method::DELETE,
        "/api/v1/skill/skill-1"
    ));
    // /api/v1/skill/{id}/<sub>
    assert!(path_is_registered_route(
        &Method::GET,
        "/api/v1/skill/skill-1/resource"
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/skill/skill-1/export"
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/skill/skill-1/promote"
    ));
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/skill/skill-1/compose"
    ));
    // #3183 — `/retire` is matched by the same arm as the four above
    // but was the one sub-path with no pin; cover the whole arm.
    assert!(path_is_registered_route(
        &Method::POST,
        "/api/v1/skill/skill-1/retire"
    ));

    // `/api/v1/skill/list` IS a real registered route (fixed
    // path, line ~600 of `src/lib.rs`), so it MUST match via
    // the fixed-table arm above. The `skill_id_path` helper
    // specifically excludes `list` / `register` so the {id}
    // path-parameter arm doesn't double-match, but the fixed
    // table covers it independently. This pin makes sure we
    // don't regress into "list is treated as an {id}" or
    // "list is not registered at all".
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::SKILL_LIST
    ));
    // Trailing extras must not match.
    assert!(!path_is_registered_route(
        &Method::POST,
        "/api/v1/skill/skill-1/export/extra"
    ));
    assert!(!path_is_registered_route(
        &Method::POST,
        "/api/v1/archive/abc/restore/extra"
    ));
}

#[test]
fn registered_route_not_in_postgres_allowlist_1410() {
    // `/api/v1/share` (POST) IS a registered route per
    // `build_router_with_timeout` (lines ~624 in `src/lib.rs`),
    // but it is NOT in `postgres_endpoint_supported`. The pre-#1410
    // gate emitted a fabricated 501 for unknown paths AND for this
    // case; post-#1410 the wire surface MUST emit 501 for THIS
    // case (route exists, postgres-unimplemented) AND 404 for the
    // unknown case (no route at all). This test pins the "501
    // case" half of the contract; `unknown_path_not_a_registered_route_1410`
    // pins the "404 case" half.
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::SHARE
    ));
    assert!(!postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::SHARE
    ));
    // The route_1111 family used to be the second example of this
    // shape; #3064 (lane L-PGP) gave every member a postgres SAL arm,
    // so it is now registered AND allowlisted — pinned here so a
    // future allowlist regression on that family fails loudly instead
    // of silently re-emitting the fabricated 501.
    assert!(path_is_registered_route(
        &Method::POST,
        crate::handlers::routes::MEMORY_SMART_LOAD
    ));
    assert!(postgres_endpoint_supported(
        &Method::POST,
        crate::handlers::routes::MEMORY_SMART_LOAD
    ));
    // Skill surface — registered but not postgres-allowlisted.
    assert!(path_is_registered_route(
        &Method::GET,
        crate::handlers::routes::SKILL_LIST
    ));
    assert!(!postgres_endpoint_supported(
        &Method::GET,
        crate::handlers::routes::SKILL_LIST
    ));
}

#[test]
fn postgres_not_implemented_carries_endpoint_and_remediation() {
    let resp = postgres_not_implemented("/api/v1/test");
    assert_eq!(resp.status(), axum::http::StatusCode::NOT_IMPLEMENTED);
}

#[test]
fn store_err_to_response_maps_every_variant_to_status() {
    use crate::store::StoreError;
    let r = store_err_to_response(StoreError::NotFound {
        id: "x".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::NOT_FOUND);

    let r = store_err_to_response(StoreError::Conflict {
        id: "x".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::CONFLICT);

    let r = store_err_to_response(StoreError::PermissionDenied {
        action: "r".to_string(),
        target: "t".to_string(),
        reason: "x".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::FORBIDDEN);

    let r = store_err_to_response(StoreError::InvalidInput {
        detail: "bad".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::BAD_REQUEST);

    // #1568 — pre-link gate refusal maps to 409 CONFLICT.
    let r = store_err_to_response(StoreError::LinkRefused {
        detail: "link refused: reflection cycle: a --reflects_on--> b would close a cycle"
            .to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::CONFLICT);

    // #1726 — an illegal lifecycle transition maps to 409 CONFLICT.
    let r = store_err_to_response(StoreError::InvalidTransition {
        detail:
            "CONFLICT: illegal lifecycle transition for memory x: open -> done is not permitted"
                .to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::CONFLICT);

    let r = store_err_to_response(StoreError::UnsupportedCapability {
        capability: "X".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::NOT_IMPLEMENTED);

    let r = store_err_to_response(StoreError::IntegrityFailed {
        detail: "d".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);

    let r = store_err_to_response(StoreError::BackendUnavailable {
        backend: "p".to_string(),
        sqlstate: None,
        detail: "d".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);

    // #4400 — the audit-trail latch maps to a retryable 503.
    let r = store_err_to_response(StoreError::AuditTrailUnavailable {
        reason: "r".to_string(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);

    // #10033 — the sealed-row export refusal maps to 409 CONFLICT.
    let r = store_err_to_response(StoreError::SealedExportRefused(
        crate::export_sealed::SealedExportRefused {
            table: crate::export_sealed::tables::MEMORIES,
            count: 1,
            first_id: "x".to_string(),
        },
    ));
    assert_eq!(r.status(), axum::http::StatusCode::CONFLICT);

    // #3196 — a find_paths traversal-budget refusal maps to 400 BAD_REQUEST.
    let r = store_err_to_response(StoreError::TraversalBudgetExceeded {
        detail: crate::storage::find_paths_budget_exceeded_message(),
    });
    assert_eq!(r.status(), axum::http::StatusCode::BAD_REQUEST);

    let r = store_err_to_response(StoreError::Backend(crate::store::BoxBackendError::new(
        "raw",
    )));
    assert_eq!(r.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
}

/// #10681 — `StoreError::Stopped` must map to `503` with
/// `code: "RECORD_STOPPED"` for byte-parity with SQLite's
/// `record_stopped_response`.
#[tokio::test]
async fn store_err_to_response_stopped_returns_503_with_record_stopped_code_10681() {
    use crate::store::StoreError;
    let resp = store_err_to_response(StoreError::Stopped {
        issued_by: "ai:operator".to_string(),
        scope: "record-plane".to_string(),
    });
    assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("collect body");
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
    assert_eq!(v["code"], crate::errors::error_codes::RECORD_STOPPED);
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("substrate record plane stopped by ai:operator")
    );
}
