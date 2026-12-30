// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::too_many_lines)]

#[cfg(feature = "sal")]
use crate::models::field_names;
#[cfg(feature = "sal")]
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
#[cfg(feature = "sal")]
use serde_json::json;

#[cfg(feature = "sal")]
use crate::handlers::{AppState, StorageBackend};

/// v0.7.0 Wave-3 — uniform 501 NOT IMPLEMENTED response for handlers
/// that have not yet migrated to the [`crate::store::MemoryStore`]
/// trait dispatch path on Postgres-backed daemons.
///
/// Returns a stable, machine-parseable JSON envelope so operator
/// scripts can recognise the v0.7.0 Wave-3 schism without parsing
/// free-form strings:
///
/// ```json
/// {
///   "error": "endpoint not yet implemented for postgres-backed daemon",
///   "endpoint": "<route>",
///   "storage_backend": "postgres",
///   "remediation": "use sqlite-backed daemon or wait for v0.7.x trait coverage"
/// }
/// ```
///
/// Wired into the un-migrated handlers below so a postgres-backed
/// daemon never silently falls back to the empty in-memory SQLite
/// scratch DB and corrupts the operator's mental model of where
/// their data lives. As handlers migrate to the trait this call
/// site count goes to zero.
#[cfg(feature = "sal")]
#[must_use]
pub fn postgres_not_implemented(endpoint: &'static str) -> Response {
    // #934 (Track C, 2026-05-20; comment corrected #3070/#3073, v1.0.0;
    // corrected again #3064 lane L-PGP family F1, 2026-09-05) — for
    // `/api/v1/find_paths` callers who hit this fallback, point at the
    // canonical `/api/v1/kg/find_paths` so the remediation hint is actually
    // actionable.
    //
    // NOTE (#3064 F1): the bare `/find_paths` path NO LONGER reaches this
    // gate on a postgres-backed daemon — `postgres_endpoint_supported` now
    // allow-lists it alongside `KG_FIND_PATHS`, because `src/lib.rs` wires
    // BOTH paths to the same `handlers::kg_find_paths`. The prior revision of
    // this comment said the opposite and was correct at the time; leaving it
    // would now be the exact prose-rot class the repo's doc gates block. The
    // branch is RETAINED rather than deleted: `postgres_not_implemented` is a
    // general fallback that a future narrowing of the allow-list (or a caller
    // reaching it by another route) can still hit, and when it does, handing
    // back the canonical path beats a bare "feature missing" message.
    let remediation = if endpoint == crate::handlers::routes::FIND_PATHS {
        "POST /api/v1/kg/find_paths instead (same handler; the bare /find_paths path is now an alias on v0.7.0+ binaries). Accepts both `source_id`/`target_id` and `from_id`/`to_id` body fields."
    } else {
        "use sqlite-backed daemon or wait for v0.7.x trait coverage"
    };
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": "endpoint not yet implemented for postgres-backed daemon",
            "endpoint": endpoint,
            (field_names::STORAGE_BACKEND): "postgres",
            "remediation": remediation,
        })),
    )
        .into_response()
}

/// v0.7.0 Wave-3 Continuation — postgres-supported endpoint allow-list.
///
/// Returns `true` if the given (method, path) tuple has a handler that
/// has been migrated to dispatch through the [`crate::store::MemoryStore`]
/// trait when the daemon is postgres-backed. Anything not in this list
/// is shielded by [`postgres_route_gate`] middleware which surfaces
/// 501 NOT IMPLEMENTED rather than letting the un-migrated handler
/// silently fall through to the empty in-memory scratch SQLite database
/// that `bootstrap_serve` opens for the postgres-backed `app.db` field.
///
/// The matching is path-pattern aware:
/// - exact equality for fixed paths (e.g. `/api/v1/memories`)
/// - prefix match for sub-resources (e.g. `/api/v1/memories/{id}`)
///
/// As handlers migrate they get added here. Pre-existing CRUD entries
/// match what Wave-3 phase 3 already wired through `app.store`.
#[cfg(feature = "sal")]
#[must_use]
pub fn postgres_endpoint_supported(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;

    // Health and metadata always pass through — they don't touch user data.
    if path == crate::handlers::routes::MONITORING_STATUS
        || path == crate::handlers::routes::MONITORING_METRICS
        || path == crate::handlers::routes::HEALTH
        || path == crate::handlers::routes::CAPABILITIES
        || path == crate::handlers::routes::METRICS_BARE
        || path == crate::handlers::routes::METRICS
    {
        return true;
    }

    // Approval SSE stream — read-only metadata stream, not user-data.
    if path == crate::handlers::routes::APPROVALS_STREAM && method == Method::GET {
        return true;
    }

    // v1.0.0 #3465 — inbox wake SSE stream. Backend-blind: it reads
    // nothing from the store, it fans out the in-process
    // `inbox_wake` broadcast bus, which both SAL adapters publish to.
    if path == crate::handlers::routes::INBOX_STREAM && method == Method::GET {
        return true;
    }
    // #10813 (v1.1.0, CV-A3): A2A delivery SSE stream rides SAL `a2a_delivery_*`.
    if path == crate::handlers::routes::A2A_STREAM && method == Method::GET {
        return true;
    }

    match (method.as_str(), path) {
        // Wave-3 phase 3 — core CRUD (commit c049500).
        ("POST", crate::handlers::routes::MEMORIES)
        | ("GET", crate::handlers::routes::MEMORIES) => true,
        ("GET" | "PUT" | "DELETE", p) if memory_id_path(p) => true,
        // v0.9.0 G13-mem (#1859) — lineage walk rides the SAL
        // `lineage_ancestors`/`lineage_descendants` trait methods on postgres.
        ("GET", p) if memory_lineage_path(p) => true,
        // #10646 G-03b — multi-writer corroboration rides `MemoryStore::corroborate_memory`.
        ("POST", p) if memory_corroborate_path(p) => true,
        // #10765 / #10806 (v1.1.0 P0-6) — CV-B2 typed/tensor payload sidecar,
        // D7 skill outcome recording, CV-B6 forward-only v3 skill rollback,
        // and D11/D12 sovereign verification surfaces (all PG-backed).
        ("POST" | "GET", p) if memory_payload_path(p) => true,
        ("POST", p) if skills_outcomes_path(p) => true,
        ("POST", p) if skills_rollback_path(p) => true,
        ("POST", crate::handlers::routes::SOVEREIGN_AGREEMENTS_VERIFY) => true,
        ("POST", crate::handlers::routes::SOVEREIGN_ERASE_RECEIPTS_VERIFY) => true,
        ("GET", crate::handlers::routes::SEARCH) => true,
        ("POST", crate::handlers::routes::LINKS) => true,
        ("POST", crate::handlers::routes::MEMORIES_RESOLVE) => true,
        ("GET", p) if links_id_path(p) => true,
        // Wave-3 continuation — list_pending (read-only).
        ("GET", crate::handlers::routes::PENDING) => true,
        // Wave-3 continuation — list_agents (read-only).
        ("GET", crate::handlers::routes::AGENTS) => true,
        // #1539 — attestation pubkey bind routes through the SAL
        // `MemoryStore::bind_agent_pubkey`, implemented on postgres.
        ("PUT", p) if agents_pubkey_path(p) => true,
        // v1.0.0 #3464 — the proof-of-possession bind CHALLENGE. Supported on
        // postgres because both stores durably persist it. A shared-store
        // replica can therefore consume a challenge issued by another
        // replica; there is no `app.db` scratch-read hazard.
        ("POST", p) if agents_pubkey_challenge_path(p) => true,
        // v1.0.0 #3474 — the admin per-agent api-key enrolment pair. Supported
        // on postgres because every store touch (bind / revoke / list /
        // queue-pending / approve / resolve-policy) rides a `MemoryStore`
        // trait method both adapters implement; there is no `app.db` scratch
        // read on this lane.
        ("POST", p) if agents_api_key_path(p) || agents_api_key_revoke_path(p) => true,
        // Wave-3 continuation — list_namespaces (read-only).
        ("GET", crate::handlers::routes::NAMESPACES) => {
            // GET /api/v1/namespaces with no query string lists namespaces.
            // The same path with ?namespace=... fetches a standard which is
            // also gated through SAL via get_namespace_standard_qs.
            true
        }
        // Wave-3 continuation — KG endpoints (postgres adapter has impls).
        ("POST", crate::handlers::routes::KG_QUERY)
        | ("GET", crate::handlers::routes::KG_TIMELINE)
        | ("POST", crate::handlers::routes::KG_INVALIDATE) => true,
        // Continuation 6 — three new HTTP endpoints (S52, S61, S65).
        ("POST", crate::handlers::routes::KG_FIND_PATHS)
        | ("POST", crate::handlers::routes::LINKS_RAISE_ATTEST)
        | ("POST", crate::handlers::routes::LINKS_VERIFY)
        | ("POST", crate::handlers::routes::QUOTA_STATUS) => true,
        // #3064 family F1 — the bare `/api/v1/find_paths` alias. `src/lib.rs`
        // wires BOTH this path and `routes::KG_FIND_PATHS` to the SAME handler
        // (`handlers::kg_find_paths`), which already dispatches through the SAL
        // `MemoryStore::find_paths` on postgres and never `app.db.lock()`. The
        // alias 501'd purely because it was missing from this allow-list, so a
        // postgres operator hitting the legacy path got a refusal for a route
        // that is byte-for-byte the supported one. No new SAL surface.
        ("POST", crate::handlers::routes::FIND_PATHS) => true,
        // Wave-3 continuation — entity registry.
        ("POST", crate::handlers::routes::ENTITIES)
        | ("GET", crate::handlers::routes::ENTITIES_BY_ALIAS) => true,
        // Wave-3 continuation — stats (basic count).
        ("GET", crate::handlers::routes::STATS) => true,
        // v1.0.0 #3323 (G-12) — live cost observability (dispatches directly
        // to `crate::cost::postgres` against `PostgresStore::pool()`).
        ("GET", crate::handlers::routes::COST) => true,
        // Wave-3 continuation — bulk write.
        ("POST", crate::handlers::routes::MEMORIES_BULK) => true,
        // Wave-3 continuation — recall fallback (keyword via search).
        ("GET" | "POST", crate::handlers::routes::RECALL) => true,
        // Wave-3 continuation — archive list/stats (read-only).
        ("GET", crate::handlers::routes::ARCHIVE) => true,
        ("GET", crate::handlers::routes::ARCHIVE_STATS) => true,
        // Wave-3 continuation — taxonomy and check_duplicate.
        ("GET", crate::handlers::routes::TAXONOMY) => true,
        ("POST", crate::handlers::routes::CHECK_DUPLICATE) => true,
        // Wave-3 continuation — list_subscriptions, inbox.
        ("GET", crate::handlers::routes::SUBSCRIPTIONS) => true,
        ("GET", crate::handlers::routes::INBOX) => true,
        // Wave-3 Continuation 2 — federation push/pull (Phase 8).
        ("POST", crate::handlers::routes::SYNC_PUSH) => true,
        ("GET", crate::handlers::routes::SYNC_SINCE) => true,
        // #1718 — coordination action-transition write surface. Routes through
        // the SAL trait on postgres (`action_get` + `action_transition_cas`),
        // so the gate permits it to reach the handler's postgres path.
        ("POST", p) if actions_transition_path(p) => true,
        // #1718 — signal send write surface (SAL `signal_send` on postgres).
        ("POST", crate::handlers::routes::SIGNALS) => true,
        // #2391 — commit-checkpoint resolve write surface. Routes through the
        // SAL trait on postgres (`checkpoint_resolve`, implemented by
        // `PostgresStore`), so the gate permits it to reach the handler's
        // postgres path. The federation fanout sits ABOVE the backend split in
        // `handlers::resolve_checkpoint`, so a postgres-backed daemon federates
        // checkpoint resolutions identically to sqlite — the #1552 lesson
        // (postgres branches silently skipping quorum broadcast) does not
        // recur here.
        ("POST", p) if checkpoints_resolve_path(p) => true,
        // Wave-3 Continuation 2 — governance write paths (Phase 11).
        ("POST", p) if pending_decide_path(p) => true,
        ("POST", p) if namespace_standard_post_path(p) => true,
        ("DELETE", p) if namespace_standard_delete_path(p) => true,
        // #1655 — path-form GET /api/v1/namespaces/{ns}/standard is now
        // SAL-backed (delegates to get_namespace_standard_qs → the postgres
        // `get_namespace_standard` arm), so it no longer 501s on postgres.
        // Same path shape as the POST/DELETE arms above.
        ("GET", p) if namespace_standard_post_path(p) => true,
        ("POST", crate::handlers::routes::NAMESPACES) => true,
        ("DELETE", crate::handlers::routes::NAMESPACES) => true,
        // Wave-3 Continuation 3 — lifecycle write paths (Phase 13/14/16/17/18/19).
        ("POST", crate::handlers::routes::FORGET) => true,
        ("POST", crate::handlers::routes::CONSOLIDATE) => true,
        ("GET", crate::handlers::routes::CONTRADICTIONS) => true,
        ("POST", crate::handlers::routes::DETECT_CONTRADICTION) => true,
        // v0.7.0 L6 — S51 autonomous-tier endpoints. Both are
        // LLM-only (no DB access for the request body itself) so the
        // postgres gate just needs to pass them through to the
        // handler, which handles the 503 fallback when no LLM is
        // wired.
        ("POST", crate::handlers::routes::AUTO_TAG) => true,
        ("POST", crate::handlers::routes::EXPAND_QUERY) => true,
        // v0.7.0 L9 / L10 — HTTP parity for `tools/list` and
        // `memory_load_family`. `tools/list` is pure config
        // enumeration (no DB); `memory_load_family` reads through the
        // SAL trait on the postgres path.
        ("GET", crate::handlers::routes::TOOLS_LIST) => true,
        ("POST", crate::handlers::routes::MEMORY_LOAD_FAMILY) => true,
        // Boids item 3 (#3266) — rewind dispatches to `MemoryStore::swarm_rewind`.
        ("POST", crate::handlers::routes::MEMORY_SWARM_REWIND) => true,
        ("POST", crate::handlers::routes::NOTIFY) => true,
        // #8444 - Agent2Agent standard binding; the handlers dispatch to
        // `MemoryStore` a2a_task_* and `notify_stamped` on Postgres.
        ("POST", crate::handlers::routes::A2A) => true,
        ("GET", crate::handlers::routes::AGENT_CARD) => true,
        ("POST", crate::handlers::routes::GC) => true,
        ("POST", crate::handlers::routes::IMPORT) => true,
        ("GET", crate::handlers::routes::EXPORT) => true,
        ("POST", crate::handlers::routes::ARCHIVE) => true,
        ("DELETE", crate::handlers::routes::ARCHIVE) => true,
        ("POST", p) if archive_restore_path(p) => true,
        // Wave-3 Continuation 3 — remaining write paths the sqlite path
        // already wires through `app.store` in their handlers (these
        // were soft-routed by the legacy db:: free-functions before
        // Continuation 3, so the gate now allow-lists them so the gate
        // doesn't 501 a working sqlite-routed handler on a postgres
        // daemon. Each handler internally enforces postgres-vs-sqlite
        // dispatch, so the gate's job is just to permit the request to
        // reach the handler).
        ("POST", crate::handlers::routes::AGENTS) => true,
        ("DELETE", crate::handlers::routes::LINKS) => true,
        ("POST", crate::handlers::routes::SUBSCRIPTIONS)
        | ("DELETE", crate::handlers::routes::SUBSCRIPTIONS) => true,
        ("POST", crate::handlers::routes::SESSION_START) => true,
        ("POST", p) if memory_promote_path(p) => true,
        ("POST", p) if approvals_decide_path(p) => true,
        // #1548/#1549 — recursive-learning surfaces now routed through
        // the SAL trait on postgres (`MemoryStore::reflect` /
        // `get_reflection_origin` / `list_recall_observations`), so the
        // gate permits them to reach the handler's postgres branch.
        ("POST", crate::handlers::routes::MEMORY_REFLECT) => true,
        ("POST", crate::handlers::routes::MEMORY_REFLECTION_ORIGIN) => true,
        // #1619 — the #1416 L4 turn-capture route is fully SAL-routed
        // (`app.store.capture_turn_idempotent`) but was missing from
        // BOTH gate tables, working on postgres only by double-miss.
        ("POST", crate::handlers::routes::CAPTURE_TURN) => true,
        ("POST", crate::handlers::routes::MEMORY_RECALL_OBSERVATIONS) => true,
        // #3064 — `POST /api/v1/memory_verify` dispatches to
        // `MemoryStore::verify_link` (implemented on PostgresStore).
        // Never `app.db.lock()`. MCP `signed_at` is `VerifyLinkReport::signed_at`
        // (link `valid_from`).
        ("POST", crate::handlers::routes::MEMORY_VERIFY) => true,
        // #3064 lane L-PGP family F2 — `POST /api/v1/memory_smart_load`. The
        // family PICK is pure Rust (`mcp::pick_family_for_intent`) and the
        // family-tagged READ rides the SAME `app.store.list` +
        // `Filter::metadata_eq` path `MEMORY_LOAD_FAMILY` (allow-listed above)
        // already uses on postgres, via the shared
        // `power_consolidation::load_family_rows_via_store`. Never
        // `app.db.lock()`.
        ("POST", crate::handlers::routes::MEMORY_SMART_LOAD) => true,
        // #3064 lane L-PGP family F3 — `POST /api/v1/memory_calibrate_confidence`
        // dispatches to `MemoryStore::calibrate_confidence_report`, whose
        // postgres impl sweeps the pg `confidence_shadow_observations` table
        // (+ the read-only `LEFT JOIN memories` access-count evidence). Never
        // `app.db.lock()` — which mattered here more than most: the empty
        // scratch sqlite ALSO carries that table, so an ungated handler would
        // have reported a plausible all-zero calibration rather than failing.
        ("POST", crate::handlers::routes::MEMORY_CALIBRATE_CONFIDENCE) => true,
        // #3064 lane L-PGP family F5 — `POST /api/v1/memory_atomise`. This
        // route is STORAGE-FREE on the HTTP surface: the atomisation engine
        // lives on an `AtomiseToolHandler` the daemon owns only on the MCP
        // dispatch path, and this handler's call site has always passed
        // `handler: None`, so every HTTP call terminates in the tier-locked
        // advisory envelope BEFORE any storage access — identically on both
        // backends. Refusing it on postgres implied the route works on sqlite,
        // which it does not. The postgres branch drives the shared
        // `mcp::atomise_precheck` with `handler_present = false`, which by
        // construction cannot reach the engine, and fails CLOSED with this
        // module's own 501 envelope if that ever changes.
        ("POST", crate::handlers::routes::MEMORY_ATOMISE) => true,
        // #3064 batch B — inbound `reflects_on` dependents + optional
        // `lineage_descendants` for `transitive`. Never `app.db.lock()`.
        ("POST", crate::handlers::routes::MEMORY_DEPENDENTS_OF_INVALIDATED) => true,
        // #3064 batch C — export a reflection via SAL get +
        // `list_outbound_reflects_on`. Never `app.db.lock()`.
        ("POST", crate::handlers::routes::MEMORY_EXPORT_REFLECTION) => true,
        // #3064 batch D — I4 transcript replay via SAL
        // `replay_transcript_union` + `fetch_transcript_content`.
        // Never `app.db.lock()`.
        ("POST", crate::handlers::routes::MEMORY_REPLAY) => true,
        // v1.0.0 #2402 — the operator quarantine route-OUT. Both handlers
        // dispatch through `app.store` on postgres
        // (`MemoryStore::list_quarantined` / `operator_dequarantine`, both
        // implemented by `PostgresStore`) and never `app.db.lock()`, so the
        // BINDING SAFETY INVARIANT holds: a postgres-backed daemon reads and
        // releases from the postgres corpus, not the empty scratch sqlite. The
        // release lands its `memory.dequarantined` signed-chain row in the SAME
        // transaction as the state change on that backend (the #1552
        // SAL-port-fanout requirement), so pg support here is audited support.
        ("GET", crate::handlers::routes::ADMIN_QUARANTINE) => true,
        ("POST", p) if admin_quarantine_release_path(p) => true,
        // #10646 G-13b — atomic subtree decontamination, SAL-backed on postgres.
        ("POST", p) if admin_quarantine_release_subtree_path(p) => true,
        // #10646 (G-02 Wave 2A) — admin-gated record-stop (+ read-freeze + fleet) on both backends.
        ("GET" | "POST", crate::handlers::routes::ADMIN_RECORD_STOP) => true,
        // #10830 (`ARCH-03`) — 5 remaining non-skill routes ported to SAL on PG +
        // HTTP surfaces for already-implemented PG `action_frontier` and `lease_*`.
        ("POST", crate::handlers::routes::SHARE) => true,
        ("POST", crate::handlers::routes::MEMORY_RULE_LIST) => true,
        ("POST", crate::handlers::routes::MEMORY_CHECK_AGENT_ACTION) => true,
        ("POST", crate::handlers::routes::MEMORY_SUBSCRIPTION_DLQ_LIST) => true,
        ("POST", crate::handlers::routes::MEMORY_SUBSCRIPTION_REPLAY) => true,
        ("GET", crate::handlers::routes::ACTIONS_FRONTIER) => true,
        ("POST", crate::handlers::routes::LEASES) => true,
        ("POST", crate::handlers::routes::LEASES_RENEW) => true,
        ("POST", crate::handlers::routes::LEASES_RELEASE) => true,
        ("GET", p) if leases_id_path(p) => true,
        // #2804 (#2803) — all 8 /api/v1/skill/* HTTP routes natively backed by
        // PostgreSQL v112 `skills` + `skill_resources` (`PostgresStore::pg_skill_*`).
        ("POST", crate::handlers::routes::SKILL_REGISTER) => true,
        ("GET", crate::handlers::routes::SKILL_LIST) => true,
        ("GET" | "DELETE", p) if skill_id_path(p) => true,
        ("GET", p) if skill_id_sub_path(p, "resource") => true,
        ("POST", p)
            if skill_id_sub_path(p, "export")
                || skill_id_sub_path(p, "promote")
                || skill_id_sub_path(p, "compose")
                || skill_id_sub_path(p, "retire") =>
        {
            true
        }
        _ => false,
    }
}

/// v1.0.0 #2402 — `/api/v1/admin/quarantine/{id}/release` shape check.
/// Mirrors [`checkpoints_resolve_path`] exactly.
#[cfg(feature = "sal")]
pub(super) fn admin_quarantine_release_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/admin/quarantine/") else {
        return false;
    };
    rest.strip_suffix("/release")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// Epic #10646 (`G-13b`) — `/api/v1/admin/quarantine/{id}/release-subtree` shape check.
#[cfg(feature = "sal")]
pub(super) fn admin_quarantine_release_subtree_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/admin/quarantine/") else {
        return false;
    };
    rest.strip_suffix("/release-subtree")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// Path matcher for `/api/v1/memories/{id}/promote`.
#[cfg(feature = "sal")]
pub(super) fn memory_promote_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.ends_with("/promote") && rest.split('/').count() == 2
}

/// Path matcher for `POST /api/v1/approvals/{pending_id}` (HMAC-gated).
#[cfg(feature = "sal")]
pub(super) fn approvals_decide_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/approvals/") else {
        return false;
    };
    !rest.is_empty() && rest != "stream" && !rest.contains('/')
}

/// Path matcher for `/api/v1/archive/{id}/restore`.
#[cfg(feature = "sal")]
pub(super) fn archive_restore_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/archive/") else {
        return false;
    };
    rest.ends_with("/restore") && rest.split('/').count() == 2
}

/// Path matcher for `/api/v1/pending/{id}/approve|reject`.
#[cfg(feature = "sal")]
pub(super) fn pending_decide_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/pending/") else {
        return false;
    };
    matches!(rest.split_once('/'), Some((_, "approve" | "reject")))
}

/// Path matcher for `POST /api/v1/namespaces/{ns}/standard`.
#[cfg(feature = "sal")]
pub(super) fn namespace_standard_post_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/namespaces/") else {
        return false;
    };
    rest.ends_with("/standard") && rest.split('/').count() == 2
}

/// Path matcher for `DELETE /api/v1/namespaces/{ns}/standard`.
#[cfg(feature = "sal")]
pub(super) fn namespace_standard_delete_path(p: &str) -> bool {
    namespace_standard_post_path(p)
}

/// Path matcher for `/api/v1/memories/{id}` (no further sub-segment).
/// Shared `/api/v1/memories/{id}…` path prefix for the sub-resource
/// matchers below (single spelling; pm-v3.1 literal gate).
#[cfg(feature = "sal")]
const MEMORIES_ID_PREFIX: &str = "/api/v1/memories/";

#[cfg(feature = "sal")]
pub(super) fn memory_id_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    // Reject the bulk path and any further sub-segments.
    if rest == "bulk" {
        return false;
    }
    !rest.contains('/')
}

/// v0.9.0 G13-mem (#1859) — path matcher for
/// `/api/v1/memories/{id}/lineage`.
#[cfg(feature = "sal")]
pub(super) fn memory_lineage_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.ends_with("/lineage") && rest.split('/').count() == 2
}

/// `#10646` `G-03b` — path matcher for `/api/v1/memories/{id}/corroborate`.
#[cfg(feature = "sal")]
pub(super) fn memory_corroborate_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.ends_with("/corroborate") && rest.split('/').count() == 2
}

/// `#10765` `CV-B2` — path matcher for `/api/v1/memories/{id}/payload`.
#[cfg(feature = "sal")]
pub(super) fn memory_payload_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.strip_suffix("/payload")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// `#10806` `D7` — path matcher for `/api/v1/skills/{id}/outcomes`.
#[cfg(feature = "sal")]
pub(super) fn skills_outcomes_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/skills/") else {
        return false;
    };
    rest.strip_suffix("/outcomes")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// `#10806` `CV-B6` — path matcher for `/api/v1/skills/{id}/rollback`.
#[cfg(feature = "sal")]
pub(super) fn skills_rollback_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/skills/") else {
        return false;
    };
    rest.strip_suffix("/rollback")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// v1.0.0 #3474 — the ONE spelling of the agents collection prefix every
/// `/api/v1/agents/{id}/...` matcher below strips. Four matchers shared the
/// literal; a fifth would have made a typo in one of them a silent
/// never-matches, which on this gate reads as "route not supported on
/// postgres".
#[cfg(feature = "sal")]
const AGENTS_PATH_PREFIX: &str = "/api/v1/agents/";

/// Path matcher for `/api/v1/links/{id}`.
#[cfg(feature = "sal")]
pub(super) fn links_id_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/links/") else {
        return false;
    };
    !rest.is_empty() && !rest.contains('/')
}

/// #1539 — `PUT /api/v1/agents/{id}/pubkey` (attestation pubkey bind).
#[cfg(feature = "sal")]
pub(super) fn agents_pubkey_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(AGENTS_PATH_PREFIX) else {
        return false;
    };
    rest.strip_suffix("/pubkey")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// v1.0.0 #3464 — matches `POST /api/v1/agents/{id}/pubkey/challenge` (the
/// proof-of-possession bind challenge), where `{id}` is a single non-empty,
/// non-slash path segment. DISTINCT from [`agents_pubkey_path`], which
/// suffix-matches `/pubkey` exactly and therefore never matches this path.
///
/// `sal`-gated like every sibling matcher here: the only caller is
/// `postgres_endpoint_supported`, which is itself behind that feature, so
/// without the gate this is dead code on the default / vectorlite legs.
#[cfg(feature = "sal")]
pub(super) fn agents_pubkey_challenge_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(AGENTS_PATH_PREFIX) else {
        return false;
    };
    rest.strip_suffix("/pubkey/challenge")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// v1.0.0 #3474 — matches `POST /api/v1/agents/{id}/api-key` (the admin
/// per-agent api-key MINT/BIND surface), where `{id}` is a single non-empty,
/// non-slash path segment. Suffix-matches `/api-key` EXACTLY, so it never
/// matches the sibling `/api-key/revoke` path.
#[cfg(feature = "sal")]
pub(super) fn agents_api_key_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(AGENTS_PATH_PREFIX) else {
        return false;
    };
    rest.strip_suffix("/api-key")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// v1.0.0 #3474 — matches `POST /api/v1/agents/{id}/api-key/revoke` (the admin
/// per-agent api-key REVOKE surface). DISTINCT from [`agents_api_key_path`]
/// for the same reason `agents_pubkey_challenge_path` is distinct from
/// `agents_pubkey_path`.
#[cfg(feature = "sal")]
pub(super) fn agents_api_key_revoke_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(AGENTS_PATH_PREFIX) else {
        return false;
    };
    rest.strip_suffix("/api-key/revoke")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// #1718 — matches `POST /api/v1/actions/{id}/transition` (the coordination
/// action-transition write surface), where `{id}` is a single non-empty,
/// non-slash path segment.
#[cfg(feature = "sal")]
pub(super) fn actions_transition_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/actions/") else {
        return false;
    };
    rest.strip_suffix("/transition")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// #10830 (`ARCH-03`) — `/api/v1/leases/{action_id}` shape check (excludes
/// fixed POST sub-routes `/renew` and `/release`).
#[cfg(feature = "sal")]
pub(super) fn leases_id_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/leases/") else {
        return false;
    };
    !rest.is_empty() && rest != "renew" && rest != "release" && !rest.contains('/')
}

/// #2391 — `/api/v1/checkpoints/{id}/resolve` shape check. Mirrors
/// [`actions_transition_path`] exactly.
#[cfg(feature = "sal")]
pub(super) fn checkpoints_resolve_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/checkpoints/") else {
        return false;
    };
    rest.strip_suffix("/resolve")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// v0.7.0 #1410 — registered-route table.
///
/// Returns `true` if the given (method, path) tuple has a
/// corresponding `.route(...)` registration in
/// [`crate::build_router_with_timeout`]. Used by
/// [`postgres_route_gate`] to distinguish "no such route" (let Axum
/// fire its default 404) from "route exists but postgres-unimplemented"
/// (emit the 501 envelope).
///
/// **Why this exists.** The postgres route-gate middleware runs
/// BEFORE Axum's router resolves the request to a handler. Without
/// this table the middleware can't tell `GET /api/v1/nope` (no route
/// registered anywhere) from `GET /api/v1/some_postgres_unsupported_path`
/// (route exists but the postgres adapter has no impl). Pre-#1410 both
/// fell through to the same 501 "not yet implemented" envelope which
/// is a wire-truthfulness violation — a 501 implies a planned-but-pending
/// impl; an unknown URL is a typo or a wrong-version client and must
/// be a 404 per the #1052 wire-truthfulness contract.
///
/// **Maintenance contract.** Every `.route(<path>, get|post|put|delete(...))`
/// registration in [`crate::build_router_with_timeout`] (currently
/// `src/lib.rs` lines ~442-686) MUST have a corresponding entry below.
/// When adding a new route to `build_router_with_timeout`, add an
/// entry here AND extend the matching test under the
/// `transport_postgres_gate_tests` module so the table stays in lockstep
/// with the router. The static `&'static [(&str, &[Method])]` slice for
/// fixed paths is constant-time scanned; path-parameter routes
/// (`/{id}` style) reuse the existing `memory_id_path()` /
/// `links_id_path()` / etc. helpers that already underpin the
/// postgres-supported allowlist.
#[cfg(feature = "sal")]
#[must_use]
pub fn path_is_registered_route(method: &axum::http::Method, path: &str) -> bool {
    // Fixed-path routes — exact (method, path) equality. Order mirrors
    // `crate::build_router_with_timeout` for easy line-by-line
    // verification when a new route lands.
    #[allow(clippy::match_same_arms)]
    let fixed_match = match (method.as_str(), path) {
        // Core health + metadata.
        ("GET", crate::handlers::routes::HEALTH) => true,
        ("GET", crate::handlers::routes::MONITORING_STATUS) => true,
        ("GET", crate::handlers::routes::MONITORING_METRICS) => true,
        ("GET", crate::handlers::routes::METRICS_BARE) => true,
        ("GET", crate::handlers::routes::METRICS) => true,
        ("GET", crate::handlers::routes::CAPABILITIES) => true,
        // Memories CRUD + bulk.
        ("GET", crate::handlers::routes::MEMORIES) => true,
        ("POST", crate::handlers::routes::MEMORIES) => true,
        ("POST", crate::handlers::routes::MEMORIES_BULK) => true,
        // Search + recall.
        ("GET", crate::handlers::routes::SEARCH) => true,
        ("GET", crate::handlers::routes::RECALL) => true,
        ("POST", crate::handlers::routes::RECALL) => true,
        // Lifecycle.
        ("POST", crate::handlers::routes::FORGET) => true,
        ("POST", crate::handlers::routes::CONSOLIDATE) => true,
        ("GET", crate::handlers::routes::CONTRADICTIONS) => true,
        ("POST", crate::handlers::routes::DETECT_CONTRADICTION) => true,
        // L6 autonomous-tier.
        ("POST", crate::handlers::routes::AUTO_TAG) => true,
        ("POST", crate::handlers::routes::EXPAND_QUERY) => true,
        // #1619 — L4 turn-capture registered route (the #1416 omission).
        ("POST", crate::handlers::routes::CAPTURE_TURN) => true,
        // L9 / L10 — tools/list + load_family.
        ("GET", crate::handlers::routes::TOOLS_LIST) => true,
        ("POST", crate::handlers::routes::MEMORY_LOAD_FAMILY) => true,
        // Boids item 3 (#3266) — cascade rewind.
        ("POST", crate::handlers::routes::MEMORY_SWARM_REWIND) => true,
        // Links.
        ("POST", crate::handlers::routes::LINKS) => true,
        ("POST", crate::handlers::routes::MEMORIES_RESOLVE) => true,
        ("DELETE", crate::handlers::routes::LINKS) => true,
        // Namespaces (qs form).
        ("GET", crate::handlers::routes::NAMESPACES) => true,
        ("POST", crate::handlers::routes::NAMESPACES) => true,
        ("DELETE", crate::handlers::routes::NAMESPACES) => true,
        // Pillar 1 / Stream A — taxonomy.
        ("GET", crate::handlers::routes::TAXONOMY) => true,
        // Pillar 2 / Stream D — check_duplicate.
        ("POST", crate::handlers::routes::CHECK_DUPLICATE) => true,
        // Pillar 2 / Stream B — entities.
        ("POST", crate::handlers::routes::ENTITIES) => true,
        ("GET", crate::handlers::routes::ENTITIES_BY_ALIAS) => true,
        // Pillar 2 / Stream C — KG endpoints.
        ("GET", crate::handlers::routes::KG_TIMELINE) => true,
        ("POST", crate::handlers::routes::KG_INVALIDATE) => true,
        ("POST", crate::handlers::routes::KG_QUERY) => true,
        ("POST", crate::handlers::routes::KG_FIND_PATHS) => true,
        // #934 — bare /find_paths alias.
        ("POST", crate::handlers::routes::FIND_PATHS) => true,
        // Continuation 6 — link verify + quota status + #10410 link raise-attest.
        ("POST", crate::handlers::routes::LINKS_RAISE_ATTEST) => true,
        ("POST", crate::handlers::routes::LINKS_VERIFY) => true,
        ("POST", crate::handlers::routes::QUOTA_STATUS) => true,
        // Admin / stats / GC.
        ("GET", crate::handlers::routes::STATS) => true,
        ("GET", crate::handlers::routes::COST) => true,
        ("POST", crate::handlers::routes::GC) => true,
        ("GET", crate::handlers::routes::EXPORT) => true,
        ("POST", crate::handlers::routes::IMPORT) => true,
        // Archive surface.
        ("GET", crate::handlers::routes::ARCHIVE) => true,
        ("POST", crate::handlers::routes::ARCHIVE) => true,
        ("DELETE", crate::handlers::routes::ARCHIVE) => true,
        ("GET", crate::handlers::routes::ARCHIVE_STATS) => true,
        // Agents.
        ("GET", crate::handlers::routes::AGENTS) => true,
        ("POST", crate::handlers::routes::AGENTS) => true,
        // #1539 — attestation pubkey bind.
        ("PUT", p) if agents_pubkey_path(p) => true,
        // v1.0.0 #3464 — the proof-of-possession bind challenge. Registered
        // here as well as in `postgres_endpoint_supported`: the two registries
        // must agree that the route EXISTS, or a future narrowing of the pg
        // allowlist would make the middleware answer 404 for a route the router
        // really does serve, instead of the truthful 501 (#1410 / #1052).
        ("POST", p) if agents_pubkey_challenge_path(p) => true,
        // v1.0.0 #3474 — the admin per-agent api-key enrolment pair, for the
        // same two-registries-must-agree reason as the challenge above.
        ("POST", p) if agents_api_key_path(p) || agents_api_key_revoke_path(p) => true,
        // Pending governance.
        ("GET", crate::handlers::routes::PENDING) => true,
        // Approvals SSE stream (path form not parameterised).
        ("GET", crate::handlers::routes::APPROVALS_STREAM) => true,
        // #3465 — inbox wake SSE stream (path form not parameterised).
        ("GET", crate::handlers::routes::INBOX_STREAM) => true,
        // Federation sync.
        ("POST", crate::handlers::routes::SYNC_PUSH) => true,
        ("GET", crate::handlers::routes::SYNC_SINCE) => true,
        // Notify / inbox / subscriptions.
        ("POST", crate::handlers::routes::NOTIFY) => true,
        ("POST", crate::handlers::routes::A2A) => true,
        ("GET", crate::handlers::routes::A2A_STREAM) => true,
        ("GET", crate::handlers::routes::AGENT_CARD) => true,
        ("GET", crate::handlers::routes::INBOX) => true,
        ("POST", crate::handlers::routes::SUBSCRIPTIONS) => true,
        ("DELETE", crate::handlers::routes::SUBSCRIPTIONS) => true,
        ("GET", crate::handlers::routes::SUBSCRIPTIONS) => true,
        ("POST", crate::handlers::routes::SESSION_START) => true,
        // #1718 — Commit-C2 signal send-path (was missing from this
        // router mirror even though the route is registered + pg-supported;
        // the omission was masked because a pg-supported route never
        // reaches the 404-vs-501 branch this table feeds — caught by the
        // Phase-1 anti-regression gate `pg_supported_route_inventory_gate`).
        ("POST", crate::handlers::routes::SIGNALS) => true,
        // #10830 (`ARCH-03`) — action frontier + lease management routes.
        ("GET", crate::handlers::routes::ACTIONS_FRONTIER) => true,
        ("POST", crate::handlers::routes::LEASES) => true,
        ("POST", crate::handlers::routes::LEASES_RENEW) => true,
        ("POST", crate::handlers::routes::LEASES_RELEASE) => true,
        // Cluster E API-2 — Agent Skills (parameterless variants).
        ("POST", crate::handlers::routes::SKILL_REGISTER) => true,
        ("GET", crate::handlers::routes::SKILL_LIST) => true,
        // #1095 — share.
        ("POST", crate::handlers::routes::SHARE) => true,
        // #1111 — 14 MCP-tool parity routes.
        ("POST", crate::handlers::routes::MEMORY_SMART_LOAD) => true,
        ("POST", crate::handlers::routes::MEMORY_REFLECT) => true,
        ("POST", crate::handlers::routes::MEMORY_RECALL_OBSERVATIONS) => true,
        ("POST", crate::handlers::routes::MEMORY_REFLECTION_ORIGIN) => true,
        ("POST", crate::handlers::routes::MEMORY_DEPENDENTS_OF_INVALIDATED) => true,
        ("POST", crate::handlers::routes::MEMORY_EXPORT_REFLECTION) => true,
        ("POST", crate::handlers::routes::MEMORY_ATOMISE) => true,
        ("POST", crate::handlers::routes::MEMORY_CALIBRATE_CONFIDENCE) => true,
        ("POST", crate::handlers::routes::MEMORY_VERIFY) => true,
        ("POST", crate::handlers::routes::MEMORY_REPLAY) => true,
        ("POST", crate::handlers::routes::MEMORY_SUBSCRIPTION_REPLAY) => true,
        ("POST", crate::handlers::routes::MEMORY_SUBSCRIPTION_DLQ_LIST) => true,
        ("POST", crate::handlers::routes::MEMORY_RULE_LIST) => true,
        ("POST", crate::handlers::routes::MEMORY_CHECK_AGENT_ACTION) => true,
        // v1.0.0 #2402 — operator quarantine inspect (the release half is a
        // path-parameter route, matched in the parameterised table below).
        ("GET", crate::handlers::routes::ADMIN_QUARANTINE) => true,
        ("GET" | "POST", crate::handlers::routes::ADMIN_RECORD_STOP) => true,
        ("POST", crate::handlers::routes::SOVEREIGN_AGREEMENTS_VERIFY) => true,
        ("POST", crate::handlers::routes::SOVEREIGN_ERASE_RECEIPTS_VERIFY) => true,
        _ => false,
    };

    if fixed_match {
        return true;
    }

    // Path-parameter routes — reuse the helpers that already power the
    // postgres-supported allowlist (memory_id_path, links_id_path, etc.)
    // so the two tables can't drift on the {id} shape.
    match (method.as_str(), path) {
        // /api/v1/memories/{id}
        ("GET" | "PUT" | "DELETE", p) if memory_id_path(p) => true,
        // /api/v1/memories/{id}/promote
        ("POST", p) if memory_promote_path(p) => true,
        // /api/v1/memories/{id}/lineage (#1859)
        ("GET", p) if memory_lineage_path(p) => true,
        // /api/v1/memories/{id}/corroborate (#10646 G-03b)
        ("POST", p) if memory_corroborate_path(p) => true,
        // /api/v1/memories/{id}/payload (#10765 CV-B2)
        ("POST" | "GET", p) if memory_payload_path(p) => true,
        // /api/v1/skills/{id}/outcomes & /rollback (#10806 D7 / CV-B6)
        ("POST", p) if skills_outcomes_path(p) => true,
        ("POST", p) if skills_rollback_path(p) => true,
        // /api/v1/links/{id}
        ("GET", p) if links_id_path(p) => true,
        // /api/v1/namespaces/{ns}/standard (GET/POST/DELETE all registered)
        ("GET" | "POST" | "DELETE", p) if namespace_standard_post_path(p) => true,
        // /api/v1/archive/{id}/restore
        ("POST", p) if archive_restore_path(p) => true,
        // /api/v1/pending/{id}/approve|reject
        ("POST", p) if pending_decide_path(p) => true,
        // /api/v1/actions/{id}/transition (#1718) + /api/v1/checkpoints/{id}/resolve
        // (#2391) — registered + pg-supported, previously absent from this
        // router mirror (Phase-1 anti-regression-gate finding).
        ("POST", p) if actions_transition_path(p) => true,
        ("GET", p) if leases_id_path(p) => true,
        ("POST", p) if checkpoints_resolve_path(p) => true,
        // /api/v1/admin/quarantine/{id}/release (#2402) + release-subtree (#10646 G-13b)
        ("POST", p) if admin_quarantine_release_path(p) => true,
        ("POST", p) if admin_quarantine_release_subtree_path(p) => true,
        // /api/v1/approvals/{pending_id}
        ("POST", p) if approvals_decide_path(p) => true,
        // /api/v1/skill/{id} (GET + DELETE).
        //
        // #3183 — DELETE was missing from this router mirror even though
        // `skill_delete_route` IS registered in `build_router_with_timeout`.
        // Same omission class as the #1718 finding above, but with teeth: a
        // pg-unsupported path that this mirror reports as UNREGISTERED falls
        // through `postgres_route_gate` to Axum instead of 501-ing, so on a
        // postgres daemon `DELETE /api/v1/skill/{id}` reached the handler and
        // hard-purged a skill lineage out of the node-local scratch sqlite
        // file. (`handlers::skills` now also refuses independently, so the
        // two controls agree instead of relying on either alone.)
        ("GET" | "DELETE", p) if skill_id_path(p) => true,
        // /api/v1/skill/{id}/resource (GET)
        ("GET", p) if skill_id_sub_path(p, "resource") => true,
        // /api/v1/skill/{id}/export | /promote | /compose | /retire (POST)
        ("POST", p)
            if skill_id_sub_path(p, "export")
                || skill_id_sub_path(p, "promote")
                || skill_id_sub_path(p, "compose")
                || skill_id_sub_path(p, "retire") =>
        {
            true
        }
        _ => false,
    }
}

/// Path matcher for `/api/v1/skill/{id}` (no further sub-segment).
#[cfg(feature = "sal")]
pub(super) fn skill_id_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/skill/") else {
        return false;
    };
    // Reject the bare list path and any further sub-segments.
    if rest == "list" || rest == "register" || rest.is_empty() {
        return false;
    }
    !rest.contains('/')
}

/// Path matcher for `/api/v1/skill/{id}/<suffix>` (exactly two segments).
#[cfg(feature = "sal")]
pub(super) fn skill_id_sub_path(p: &str, suffix: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/skill/") else {
        return false;
    };
    let Some((id, tail)) = rest.split_once('/') else {
        return false;
    };
    !id.is_empty() && tail == suffix
}

/// v0.7.0 Wave-3 Continuation — middleware that gates un-migrated
/// handlers when the daemon is postgres-backed.
///
/// Sits in the request pipeline after `api_key_auth` so authn still
/// applies, then short-circuits any (method, path) tuple not in
/// [`postgres_endpoint_supported`] with a structured 501 response.
///
/// On sqlite-backed daemons this is a pure pass-through — every path
/// is supported because the legacy `db::*` free-function code path is
/// the active path and `app.db` is the real on-disk database.
///
/// This is the load-bearing correctness fix for postgres-backed
/// daemons: without it, any un-migrated handler would silently use
/// the empty in-memory scratch SQLite database that `bootstrap_serve`
/// opens against the `--db` path (which is unused on postgres) and
/// either return empty results (read paths) or write to the wrong
/// database (write paths). The gate makes that impossible.
///
/// **#1410 (2026-05-29) — wire-truthfulness fix.** Pre-#1410 this
/// middleware emitted 501 NOT IMPLEMENTED for ANY (method, path) tuple
/// not in the [`postgres_endpoint_supported`] allowlist — including
/// paths that have no `.route(...)` registration anywhere in
/// [`crate::build_router_with_timeout`]. That fabricated a "deferred
/// implementation" wire signal for typos and wrong-version clients,
/// violating the #1052 wire-truthfulness contract (a 501 implies
/// "planned but pending"; an unknown URL must be a 404). Post-#1410
/// the middleware first consults [`path_is_registered_route`]: if the
/// path has no route registration at all, the request falls through
/// to Axum's default handler (which returns 404); only if the route
/// IS registered but is NOT in the postgres allowlist does the 501
/// envelope land.
#[cfg(feature = "sal")]
pub async fn postgres_route_gate(
    State(app): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if !matches!(app.storage_backend, StorageBackend::Postgres) {
        return next.run(req).await;
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if postgres_endpoint_supported(&method, &path) {
        return next.run(req).await;
    }

    // #1410 — distinguish "no route registered" (404) from "route
    // registered but postgres-unimplemented" (501). Pre-#1410 the
    // middleware fabricated a 501 for both, which is a wire-truthfulness
    // violation per the #1052 contract. When the path has no route
    // registration anywhere in the router, fall through so Axum's
    // default 404 fires.
    if !path_is_registered_route(&method, &path) {
        tracing::debug!(
            method = %method,
            path = %path,
            "postgres-backed daemon: passing unrouted path to Axum 404 handler (#1410)"
        );
        return next.run(req).await;
    }

    tracing::debug!(
        method = %method,
        path = %path,
        "postgres-backed daemon: 501 for un-migrated endpoint"
    );

    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({
            "error": "endpoint not yet implemented for postgres-backed daemon",
            "endpoint": path,
            "method": method.as_str(),
            (field_names::STORAGE_BACKEND): "postgres",
            "remediation": "use sqlite-backed daemon or wait for v0.7.x trait coverage; \
                            see docs/postgres-age-guide.md for the supported endpoint inventory",
        })),
    )
        .into_response()
}
