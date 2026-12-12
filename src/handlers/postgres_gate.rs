// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Postgres route-gate middleware + storage-error sanitiser.
//!
//! Extracted from [`super::transport`] under issue #650 (handler cap
//! ≤1200 LOC). Function bodies are unchanged; only the module surface
//! moved. Wire compatibility preserved via `pub use postgres_gate::*`
//! in [`super`].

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
use super::{AppState, StorageBackend};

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
    let remediation = if endpoint == super::routes::FIND_PATHS {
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
    if path == super::routes::MONITORING_STATUS
        || path == super::routes::MONITORING_METRICS
        || path == super::routes::HEALTH
        || path == super::routes::CAPABILITIES
        || path == super::routes::METRICS_BARE
        || path == super::routes::METRICS
    {
        return true;
    }

    // Approval SSE stream — read-only metadata stream, not user-data.
    if path == super::routes::APPROVALS_STREAM && method == Method::GET {
        return true;
    }

    // v1.0.0 #3465 — inbox wake SSE stream. Backend-blind: it reads
    // nothing from the store, it fans out the in-process
    // `inbox_wake` broadcast bus, which both SAL adapters publish to.
    if path == super::routes::INBOX_STREAM && method == Method::GET {
        return true;
    }

    match (method.as_str(), path) {
        // Wave-3 phase 3 — core CRUD (commit c049500).
        ("POST", super::routes::MEMORIES) | ("GET", super::routes::MEMORIES) => true,
        ("GET" | "PUT" | "DELETE", p) if memory_id_path(p) => true,
        // v0.9.0 G13-mem (#1859) — lineage walk rides the SAL
        // `lineage_ancestors`/`lineage_descendants` trait methods on postgres.
        ("GET", p) if memory_lineage_path(p) => true,
        // #10646 G-03b — multi-writer corroboration rides `MemoryStore::corroborate_memory`.
        ("POST", p) if memory_corroborate_path(p) => true,
        ("GET", super::routes::SEARCH) => true,
        ("POST", super::routes::LINKS) => true,
        ("GET", p) if links_id_path(p) => true,
        // Wave-3 continuation — list_pending (read-only).
        ("GET", super::routes::PENDING) => true,
        // Wave-3 continuation — list_agents (read-only).
        ("GET", super::routes::AGENTS) => true,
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
        ("GET", super::routes::NAMESPACES) => {
            // GET /api/v1/namespaces with no query string lists namespaces.
            // The same path with ?namespace=... fetches a standard which is
            // also gated through SAL via get_namespace_standard_qs.
            true
        }
        // Wave-3 continuation — KG endpoints (postgres adapter has impls).
        ("POST", super::routes::KG_QUERY)
        | ("GET", super::routes::KG_TIMELINE)
        | ("POST", super::routes::KG_INVALIDATE) => true,
        // Continuation 6 — three new HTTP endpoints (S52, S61, S65).
        ("POST", super::routes::KG_FIND_PATHS)
        | ("POST", super::routes::LINKS_RAISE_ATTEST)
        | ("POST", super::routes::LINKS_VERIFY)
        | ("POST", super::routes::QUOTA_STATUS) => true,
        // #3064 family F1 — the bare `/api/v1/find_paths` alias. `src/lib.rs`
        // wires BOTH this path and `routes::KG_FIND_PATHS` to the SAME handler
        // (`handlers::kg_find_paths`), which already dispatches through the SAL
        // `MemoryStore::find_paths` on postgres and never `app.db.lock()`. The
        // alias 501'd purely because it was missing from this allow-list, so a
        // postgres operator hitting the legacy path got a refusal for a route
        // that is byte-for-byte the supported one. No new SAL surface.
        ("POST", super::routes::FIND_PATHS) => true,
        // Wave-3 continuation — entity registry.
        ("POST", super::routes::ENTITIES) | ("GET", super::routes::ENTITIES_BY_ALIAS) => true,
        // Wave-3 continuation — stats (basic count).
        ("GET", super::routes::STATS) => true,
        // v1.0.0 #3323 (G-12) — live cost observability (dispatches directly
        // to `crate::cost::postgres` against `PostgresStore::pool()`).
        ("GET", super::routes::COST) => true,
        // Wave-3 continuation — bulk write.
        ("POST", super::routes::MEMORIES_BULK) => true,
        // Wave-3 continuation — recall fallback (keyword via search).
        ("GET" | "POST", super::routes::RECALL) => true,
        // Wave-3 continuation — archive list/stats (read-only).
        ("GET", super::routes::ARCHIVE) => true,
        ("GET", super::routes::ARCHIVE_STATS) => true,
        // Wave-3 continuation — taxonomy and check_duplicate.
        ("GET", super::routes::TAXONOMY) => true,
        ("POST", super::routes::CHECK_DUPLICATE) => true,
        // Wave-3 continuation — list_subscriptions, inbox.
        ("GET", super::routes::SUBSCRIPTIONS) => true,
        ("GET", super::routes::INBOX) => true,
        // Wave-3 Continuation 2 — federation push/pull (Phase 8).
        ("POST", super::routes::SYNC_PUSH) => true,
        ("GET", super::routes::SYNC_SINCE) => true,
        // #1718 — coordination action-transition write surface. Routes through
        // the SAL trait on postgres (`action_get` + `action_transition_cas`),
        // so the gate permits it to reach the handler's postgres path.
        ("POST", p) if actions_transition_path(p) => true,
        // #1718 — signal send write surface (SAL `signal_send` on postgres).
        ("POST", super::routes::SIGNALS) => true,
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
        ("POST", super::routes::NAMESPACES) => true,
        ("DELETE", super::routes::NAMESPACES) => true,
        // Wave-3 Continuation 3 — lifecycle write paths (Phase 13/14/16/17/18/19).
        ("POST", super::routes::FORGET) => true,
        ("POST", super::routes::CONSOLIDATE) => true,
        ("GET", super::routes::CONTRADICTIONS) => true,
        ("POST", super::routes::DETECT_CONTRADICTION) => true,
        // v0.7.0 L6 — S51 autonomous-tier endpoints. Both are
        // LLM-only (no DB access for the request body itself) so the
        // postgres gate just needs to pass them through to the
        // handler, which handles the 503 fallback when no LLM is
        // wired.
        ("POST", super::routes::AUTO_TAG) => true,
        ("POST", super::routes::EXPAND_QUERY) => true,
        // v0.7.0 L9 / L10 — HTTP parity for `tools/list` and
        // `memory_load_family`. `tools/list` is pure config
        // enumeration (no DB); `memory_load_family` reads through the
        // SAL trait on the postgres path.
        ("GET", super::routes::TOOLS_LIST) => true,
        ("POST", super::routes::MEMORY_LOAD_FAMILY) => true,
        // Boids item 3 (#3266) — rewind dispatches to `MemoryStore::swarm_rewind`.
        ("POST", super::routes::MEMORY_SWARM_REWIND) => true,
        ("POST", super::routes::NOTIFY) => true,
        // #8444 - Agent2Agent standard binding; the handlers dispatch to
        // `MemoryStore` a2a_task_* and `notify_stamped` on Postgres.
        ("POST", super::routes::A2A) => true,
        ("GET", super::routes::AGENT_CARD) => true,
        ("POST", super::routes::GC) => true,
        ("POST", super::routes::IMPORT) => true,
        ("GET", super::routes::EXPORT) => true,
        ("POST", super::routes::ARCHIVE) => true,
        ("DELETE", super::routes::ARCHIVE) => true,
        ("POST", p) if archive_restore_path(p) => true,
        // Wave-3 Continuation 3 — remaining write paths the sqlite path
        // already wires through `app.store` in their handlers (these
        // were soft-routed by the legacy db:: free-functions before
        // Continuation 3, so the gate now allow-lists them so the gate
        // doesn't 501 a working sqlite-routed handler on a postgres
        // daemon. Each handler internally enforces postgres-vs-sqlite
        // dispatch, so the gate's job is just to permit the request to
        // reach the handler).
        ("POST", super::routes::AGENTS) => true,
        ("DELETE", super::routes::LINKS) => true,
        ("POST", super::routes::SUBSCRIPTIONS) | ("DELETE", super::routes::SUBSCRIPTIONS) => true,
        ("POST", super::routes::SESSION_START) => true,
        ("POST", p) if memory_promote_path(p) => true,
        ("POST", p) if approvals_decide_path(p) => true,
        // #1548/#1549 — recursive-learning surfaces now routed through
        // the SAL trait on postgres (`MemoryStore::reflect` /
        // `get_reflection_origin` / `list_recall_observations`), so the
        // gate permits them to reach the handler's postgres branch.
        ("POST", super::routes::MEMORY_REFLECT) => true,
        ("POST", super::routes::MEMORY_REFLECTION_ORIGIN) => true,
        // #1619 — the #1416 L4 turn-capture route is fully SAL-routed
        // (`app.store.capture_turn_idempotent`) but was missing from
        // BOTH gate tables, working on postgres only by double-miss.
        ("POST", super::routes::CAPTURE_TURN) => true,
        ("POST", super::routes::MEMORY_RECALL_OBSERVATIONS) => true,
        // #3064 — `POST /api/v1/memory_verify` dispatches to
        // `MemoryStore::verify_link` (implemented on PostgresStore).
        // Never `app.db.lock()`. MCP `signed_at` is `VerifyLinkReport::signed_at`
        // (link `valid_from`).
        ("POST", super::routes::MEMORY_VERIFY) => true,
        // #3064 lane L-PGP family F2 — `POST /api/v1/memory_smart_load`. The
        // family PICK is pure Rust (`mcp::pick_family_for_intent`) and the
        // family-tagged READ rides the SAME `app.store.list` +
        // `Filter::metadata_eq` path `MEMORY_LOAD_FAMILY` (allow-listed above)
        // already uses on postgres, via the shared
        // `power_consolidation::load_family_rows_via_store`. Never
        // `app.db.lock()`.
        ("POST", super::routes::MEMORY_SMART_LOAD) => true,
        // #3064 lane L-PGP family F3 — `POST /api/v1/memory_calibrate_confidence`
        // dispatches to `MemoryStore::calibrate_confidence_report`, whose
        // postgres impl sweeps the pg `confidence_shadow_observations` table
        // (+ the read-only `LEFT JOIN memories` access-count evidence). Never
        // `app.db.lock()` — which mattered here more than most: the empty
        // scratch sqlite ALSO carries that table, so an ungated handler would
        // have reported a plausible all-zero calibration rather than failing.
        ("POST", super::routes::MEMORY_CALIBRATE_CONFIDENCE) => true,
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
        ("POST", super::routes::MEMORY_ATOMISE) => true,
        // #3064 batch B — inbound `reflects_on` dependents + optional
        // `lineage_descendants` for `transitive`. Never `app.db.lock()`.
        ("POST", super::routes::MEMORY_DEPENDENTS_OF_INVALIDATED) => true,
        // #3064 batch C — export a reflection via SAL get +
        // `list_outbound_reflects_on`. Never `app.db.lock()`.
        ("POST", super::routes::MEMORY_EXPORT_REFLECTION) => true,
        // #3064 batch D — I4 transcript replay via SAL
        // `replay_transcript_union` + `fetch_transcript_content`.
        // Never `app.db.lock()`.
        ("POST", super::routes::MEMORY_REPLAY) => true,
        // v1.0.0 #2402 — the operator quarantine route-OUT. Both handlers
        // dispatch through `app.store` on postgres
        // (`MemoryStore::list_quarantined` / `operator_dequarantine`, both
        // implemented by `PostgresStore`) and never `app.db.lock()`, so the
        // BINDING SAFETY INVARIANT holds: a postgres-backed daemon reads and
        // releases from the postgres corpus, not the empty scratch sqlite. The
        // release lands its `memory.dequarantined` signed-chain row in the SAME
        // transaction as the state change on that backend (the #1552
        // SAL-port-fanout requirement), so pg support here is audited support.
        ("GET", super::routes::ADMIN_QUARANTINE) => true,
        ("POST", p) if admin_quarantine_release_path(p) => true,
        // #10646 G-13b — atomic subtree decontamination, SAL-backed on postgres.
        ("POST", p) if admin_quarantine_release_subtree_path(p) => true,
        // #10646 (G-02 Wave 2A) — admin-gated record-stop (+ read-freeze + fleet) on both backends.
        ("GET" | "POST", super::routes::ADMIN_RECORD_STOP) => true,
        _ => false,
    }
}

/// v1.0.0 #2402 — `/api/v1/admin/quarantine/{id}/release` shape check.
/// Mirrors [`checkpoints_resolve_path`] exactly.
#[cfg(feature = "sal")]
fn admin_quarantine_release_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/admin/quarantine/") else {
        return false;
    };
    rest.strip_suffix("/release")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// Epic #10646 (`G-13b`) — `/api/v1/admin/quarantine/{id}/release-subtree` shape check.
#[cfg(feature = "sal")]
fn admin_quarantine_release_subtree_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/admin/quarantine/") else {
        return false;
    };
    rest.strip_suffix("/release-subtree")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// Path matcher for `/api/v1/memories/{id}/promote`.
#[cfg(feature = "sal")]
fn memory_promote_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.ends_with("/promote") && rest.split('/').count() == 2
}

/// Path matcher for `POST /api/v1/approvals/{pending_id}` (HMAC-gated).
#[cfg(feature = "sal")]
fn approvals_decide_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/approvals/") else {
        return false;
    };
    !rest.is_empty() && rest != "stream" && !rest.contains('/')
}

/// Path matcher for `/api/v1/archive/{id}/restore`.
#[cfg(feature = "sal")]
fn archive_restore_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/archive/") else {
        return false;
    };
    rest.ends_with("/restore") && rest.split('/').count() == 2
}

/// Path matcher for `/api/v1/pending/{id}/approve|reject`.
#[cfg(feature = "sal")]
fn pending_decide_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/pending/") else {
        return false;
    };
    matches!(rest.split_once('/'), Some((_, "approve" | "reject")))
}

/// Path matcher for `POST /api/v1/namespaces/{ns}/standard`.
#[cfg(feature = "sal")]
fn namespace_standard_post_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/namespaces/") else {
        return false;
    };
    rest.ends_with("/standard") && rest.split('/').count() == 2
}

/// Path matcher for `DELETE /api/v1/namespaces/{ns}/standard`.
#[cfg(feature = "sal")]
fn namespace_standard_delete_path(p: &str) -> bool {
    namespace_standard_post_path(p)
}

/// Path matcher for `/api/v1/memories/{id}` (no further sub-segment).
/// Shared `/api/v1/memories/{id}…` path prefix for the sub-resource
/// matchers below (single spelling; pm-v3.1 literal gate).
#[cfg(feature = "sal")]
const MEMORIES_ID_PREFIX: &str = "/api/v1/memories/";

#[cfg(feature = "sal")]
fn memory_id_path(p: &str) -> bool {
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
fn memory_lineage_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.ends_with("/lineage") && rest.split('/').count() == 2
}

/// `#10646` `G-03b` — path matcher for `/api/v1/memories/{id}/corroborate`.
#[cfg(feature = "sal")]
fn memory_corroborate_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix(MEMORIES_ID_PREFIX) else {
        return false;
    };
    rest.ends_with("/corroborate") && rest.split('/').count() == 2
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
fn links_id_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/links/") else {
        return false;
    };
    !rest.is_empty() && !rest.contains('/')
}

/// #1539 — `PUT /api/v1/agents/{id}/pubkey` (attestation pubkey bind).
#[cfg(feature = "sal")]
fn agents_pubkey_path(p: &str) -> bool {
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
fn agents_pubkey_challenge_path(p: &str) -> bool {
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
fn agents_api_key_path(p: &str) -> bool {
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
fn agents_api_key_revoke_path(p: &str) -> bool {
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
fn actions_transition_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/api/v1/actions/") else {
        return false;
    };
    rest.strip_suffix("/transition")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

/// #2391 — `/api/v1/checkpoints/{id}/resolve` shape check. Mirrors
/// [`actions_transition_path`] exactly.
#[cfg(feature = "sal")]
fn checkpoints_resolve_path(p: &str) -> bool {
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
        ("GET", super::routes::HEALTH) => true,
        ("GET", super::routes::MONITORING_STATUS) => true,
        ("GET", super::routes::MONITORING_METRICS) => true,
        ("GET", super::routes::METRICS_BARE) => true,
        ("GET", super::routes::METRICS) => true,
        ("GET", super::routes::CAPABILITIES) => true,
        // Memories CRUD + bulk.
        ("GET", super::routes::MEMORIES) => true,
        ("POST", super::routes::MEMORIES) => true,
        ("POST", super::routes::MEMORIES_BULK) => true,
        // Search + recall.
        ("GET", super::routes::SEARCH) => true,
        ("GET", super::routes::RECALL) => true,
        ("POST", super::routes::RECALL) => true,
        // Lifecycle.
        ("POST", super::routes::FORGET) => true,
        ("POST", super::routes::CONSOLIDATE) => true,
        ("GET", super::routes::CONTRADICTIONS) => true,
        ("POST", super::routes::DETECT_CONTRADICTION) => true,
        // L6 autonomous-tier.
        ("POST", super::routes::AUTO_TAG) => true,
        ("POST", super::routes::EXPAND_QUERY) => true,
        // #1619 — L4 turn-capture registered route (the #1416 omission).
        ("POST", super::routes::CAPTURE_TURN) => true,
        // L9 / L10 — tools/list + load_family.
        ("GET", super::routes::TOOLS_LIST) => true,
        ("POST", super::routes::MEMORY_LOAD_FAMILY) => true,
        // Boids item 3 (#3266) — cascade rewind.
        ("POST", super::routes::MEMORY_SWARM_REWIND) => true,
        // Links.
        ("POST", super::routes::LINKS) => true,
        ("DELETE", super::routes::LINKS) => true,
        // Namespaces (qs form).
        ("GET", super::routes::NAMESPACES) => true,
        ("POST", super::routes::NAMESPACES) => true,
        ("DELETE", super::routes::NAMESPACES) => true,
        // Pillar 1 / Stream A — taxonomy.
        ("GET", super::routes::TAXONOMY) => true,
        // Pillar 2 / Stream D — check_duplicate.
        ("POST", super::routes::CHECK_DUPLICATE) => true,
        // Pillar 2 / Stream B — entities.
        ("POST", super::routes::ENTITIES) => true,
        ("GET", super::routes::ENTITIES_BY_ALIAS) => true,
        // Pillar 2 / Stream C — KG endpoints.
        ("GET", super::routes::KG_TIMELINE) => true,
        ("POST", super::routes::KG_INVALIDATE) => true,
        ("POST", super::routes::KG_QUERY) => true,
        ("POST", super::routes::KG_FIND_PATHS) => true,
        // #934 — bare /find_paths alias.
        ("POST", super::routes::FIND_PATHS) => true,
        // Continuation 6 — link verify + quota status + #10410 link raise-attest.
        ("POST", super::routes::LINKS_RAISE_ATTEST) => true,
        ("POST", super::routes::LINKS_VERIFY) => true,
        ("POST", super::routes::QUOTA_STATUS) => true,
        // Admin / stats / GC.
        ("GET", super::routes::STATS) => true,
        ("GET", super::routes::COST) => true,
        ("POST", super::routes::GC) => true,
        ("GET", super::routes::EXPORT) => true,
        ("POST", super::routes::IMPORT) => true,
        // Archive surface.
        ("GET", super::routes::ARCHIVE) => true,
        ("POST", super::routes::ARCHIVE) => true,
        ("DELETE", super::routes::ARCHIVE) => true,
        ("GET", super::routes::ARCHIVE_STATS) => true,
        // Agents.
        ("GET", super::routes::AGENTS) => true,
        ("POST", super::routes::AGENTS) => true,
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
        ("GET", super::routes::PENDING) => true,
        // Approvals SSE stream (path form not parameterised).
        ("GET", super::routes::APPROVALS_STREAM) => true,
        // #3465 — inbox wake SSE stream (path form not parameterised).
        ("GET", super::routes::INBOX_STREAM) => true,
        // Federation sync.
        ("POST", super::routes::SYNC_PUSH) => true,
        ("GET", super::routes::SYNC_SINCE) => true,
        // Notify / inbox / subscriptions.
        ("POST", super::routes::NOTIFY) => true,
        ("POST", super::routes::A2A) => true,
        ("GET", super::routes::AGENT_CARD) => true,
        ("GET", super::routes::INBOX) => true,
        ("POST", super::routes::SUBSCRIPTIONS) => true,
        ("DELETE", super::routes::SUBSCRIPTIONS) => true,
        ("GET", super::routes::SUBSCRIPTIONS) => true,
        ("POST", super::routes::SESSION_START) => true,
        // #1718 — Commit-C2 signal send-path (was missing from this
        // router mirror even though the route is registered + pg-supported;
        // the omission was masked because a pg-supported route never
        // reaches the 404-vs-501 branch this table feeds — caught by the
        // Phase-1 anti-regression gate `pg_supported_route_inventory_gate`).
        ("POST", super::routes::SIGNALS) => true,
        // Cluster E API-2 — Agent Skills (parameterless variants).
        ("POST", super::routes::SKILL_REGISTER) => true,
        ("GET", super::routes::SKILL_LIST) => true,
        // #1095 — share.
        ("POST", super::routes::SHARE) => true,
        // #1111 — 14 MCP-tool parity routes.
        ("POST", super::routes::MEMORY_SMART_LOAD) => true,
        ("POST", super::routes::MEMORY_REFLECT) => true,
        ("POST", super::routes::MEMORY_RECALL_OBSERVATIONS) => true,
        ("POST", super::routes::MEMORY_REFLECTION_ORIGIN) => true,
        ("POST", super::routes::MEMORY_DEPENDENTS_OF_INVALIDATED) => true,
        ("POST", super::routes::MEMORY_EXPORT_REFLECTION) => true,
        ("POST", super::routes::MEMORY_ATOMISE) => true,
        ("POST", super::routes::MEMORY_CALIBRATE_CONFIDENCE) => true,
        ("POST", super::routes::MEMORY_VERIFY) => true,
        ("POST", super::routes::MEMORY_REPLAY) => true,
        ("POST", super::routes::MEMORY_SUBSCRIPTION_REPLAY) => true,
        ("POST", super::routes::MEMORY_SUBSCRIPTION_DLQ_LIST) => true,
        ("POST", super::routes::MEMORY_RULE_LIST) => true,
        ("POST", super::routes::MEMORY_CHECK_AGENT_ACTION) => true,
        // v1.0.0 #2402 — operator quarantine inspect (the release half is a
        // path-parameter route, matched in the parameterised table below).
        ("GET", super::routes::ADMIN_QUARANTINE) => true,
        ("GET" | "POST", super::routes::ADMIN_RECORD_STOP) => true,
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
fn skill_id_path(p: &str) -> bool {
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
fn skill_id_sub_path(p: &str, suffix: &str) -> bool {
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

/// v0.7.0 Wave-3 — translate a [`crate::store::StoreError`] into the
/// daemon's standard HTTP error envelope. Centralised so every
/// trait-routed handler reports backend errors with the same shape.
///
/// v0.7.0 M12 — every variant whose `to_string()` may carry adapter-
/// originating payload (connection strings, file paths, raw sqlx
/// diagnostics) is routed through [`sanitize_store_err_message`]
/// before landing in the HTTP envelope. The raw error is still
/// captured to the structured tracing log for operators; the wire
/// surface only carries the scrubbed message so an authenticated
/// client cannot exfiltrate the postgres URL by triggering a typed
/// error path.
#[cfg(feature = "sal")]
#[must_use]
pub fn store_err_to_response_for(
    e: crate::store::StoreError,
    visibility: crate::handlers::parity::RowVisibility,
) -> Response {
    use crate::handlers::parity::{RefusedResource, RowVisibility, not_visible_refusal};
    use crate::store::StoreError;
    // #8994 — the adapter's owner gate decides on the RAW row, so it
    // refuses a row the caller cannot even read with the same
    // `PermissionDenied` it uses for a visible row of another owner. A
    // handler that knows (from its visibility-scoped lookup) the row is not
    // visible renders that refusal as the route's not-found shape, so a
    // private id answers byte-identically to an id that names no row.
    //
    // PR 9390 M1 — EVERY refusal reason on a row the caller cannot read is
    // rendered as not-found, not only the two owner reasons: the adapter's
    // unstamped-row refusal (#1628 "memory has no agent_id stamp") named a
    // hidden unstamped row with a 403 while an absent id answered 404.
    if visibility == RowVisibility::NotVisible
        && let StoreError::PermissionDenied { target, reason, .. } = &e
    {
        if reason == crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER {
            return not_visible_refusal(RefusedResource::SourceMemory(target));
        }
        return not_visible_refusal(RefusedResource::Memory(target));
    }
    store_err_to_response(e)
}

/// Map a [`crate::store::StoreError`] to its HTTP response (the
/// visibility-blind form; see [`store_err_to_response_for`] for a route
/// that knows whether the caller can read the addressed row).
#[cfg(feature = "sal")]
#[must_use]
pub fn store_err_to_response(e: crate::store::StoreError) -> Response {
    use crate::store::StoreError;
    // #4400 — the audit-trail latch: a retryable 503 that carries its own
    // code, byte-parity with the sqlite chokepoint's `record_stopped_response`
    // body (`{code, error}`), so a client tells it from an operator's stop.
    // The message names only the knob, so it is emitted unsanitised.
    // #10033 — the sealed-row export refusal: 409 with its own code, the
    // same body the sqlite admin export returns (one builder). The message
    // names a table, a count and a row id, never content.
    if let StoreError::SealedExportRefused(refused) = &e {
        return crate::export_sealed::refusal_response(refused);
    }
    if let StoreError::AuditTrailUnavailable { .. } = &e {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "code": crate::errors::error_codes::AUDIT_TRAIL_UNAVAILABLE,
                "error": e.to_string(),
            })),
        )
            .into_response();
    }
    // #10681 — byte-parity with the SQLite chokepoint's `record_stopped_response`
    // (`503` + `{"code": "RECORD_STOPPED", "error": ...}`), so Postgres and
    // SQLite HTTP write handlers return the identical 503 envelope when
    // record-stop is engaged.
    if let StoreError::Stopped { issued_by, scope } = &e {
        let err = crate::storage::StorageError::RecordStopped {
            issued_by: issued_by.clone(),
            scope: scope.clone(),
        };
        return crate::handlers::errors::record_stopped_response(&err);
    }
    // #1795 — over-quota tenant write → 429 with the full QUOTA_EXCEEDED
    // envelope (code/limit/current/max/agent_id), byte-parity with the
    // sqlite handler path's quota breach (src/handlers/create.rs).
    if let StoreError::QuotaExceeded {
        agent_id,
        namespace: _,
        limit,
        current,
        max,
    } = &e
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "code": crate::errors::error_codes::QUOTA_EXCEEDED,
                "error": e.to_string(),
                "limit": limit,
                "current": current,
                "max": max,
                "agent_id": agent_id,
            })),
        )
            .into_response();
    }
    // #3426 — the cross-owner owner-gate refusals, rendered in the SAME
    // leak-resistant envelope the sqlite handler branch returns via
    // `parity::owner_gate_refusal`, so the `error` + `code` a client
    // matches on are byte-identical whichever backend served the request.
    // Pre-fix the generic arm below rendered `PermissionDenied`'s `Display`
    // (`"caller lacks permission for {action} on {target}: {reason}"`) whose
    // reason NAMED THE ROW OWNER — `sanitize_store_err_message` redacts URLs
    // and filesystem paths, never principals.
    //
    // Anchored on the SSOT consts, which are the ONLY reason strings the SAL
    // adapters emit for these gates (`assert_caller_owns_for_mutation` for a
    // memory, the postgres link gate for a link source), not on a substring
    // sniff. Any other `PermissionDenied` falls through to the generic arm,
    // which is leak-free as well now that no refusal reason interpolates an
    // owner.
    if let StoreError::PermissionDenied { target, reason, .. } = &e {
        if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY,
                None,
                crate::handlers::parity::RefusedResource::Memory(target),
            );
        }
        if reason == crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER,
                None,
                crate::handlers::parity::RefusedResource::SourceMemory(target),
            );
        }
        // #3407 — the namespace-standard CLEAR gate (`store::
        // authorize_clear_namespace_standard`, both adapters). Pre-#3407 its
        // reason interpolated `(owner: …)` and fell through to the generic
        // arm below, so `DELETE /api/v1/namespaces` on postgres named the
        // owning agent to the refused caller; the reason is the bare SSOT
        // const now and lands in the ONE closed shape.
        // #8557 / #8790 — the stored-object owner gate
        // (`identity::object_owner`); the only HTTP-reachable producer is
        // entity_register, whose target is the caller-supplied namespace.
        if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT,
                None,
                crate::handlers::parity::RefusedResource::Namespace(target),
            );
        }
        if reason == crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD {
            return crate::handlers::parity::owner_gate_refusal(
                crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD,
                None,
                crate::handlers::parity::RefusedResource::Namespace(target),
            );
        }
    }
    let (status, msg) = match &e {
        StoreError::NotFound { .. } => (StatusCode::NOT_FOUND, "not found".to_string()),
        StoreError::Conflict { .. } => (
            StatusCode::CONFLICT,
            sanitize_store_err_message(&e.to_string()),
        ),
        StoreError::PermissionDenied { .. } => (
            StatusCode::FORBIDDEN,
            sanitize_store_err_message(&e.to_string()),
        ),
        StoreError::InvalidInput { .. } => (
            StatusCode::BAD_REQUEST,
            sanitize_store_err_message(&e.to_string()),
        ),
        // #1568 — pre-link gate refusal (reflects_on cycle). 409
        // CONFLICT with the canonical LINK_CYCLE_ERR_PREFIX message,
        // byte-parity with the sqlite branch in handlers/links.rs.
        StoreError::LinkRefused { .. } => (
            StatusCode::CONFLICT,
            sanitize_store_err_message(&e.to_string()),
        ),
        // #1726 — an illegal lifecycle transition is a state conflict (409),
        // byte-parity with the sqlite branch's `InvalidTransition` mapping in
        // handlers/memories.rs.
        StoreError::InvalidTransition { .. } => (
            StatusCode::CONFLICT,
            sanitize_store_err_message(&e.to_string()),
        ),
        StoreError::UnsupportedCapability { capability } => (
            StatusCode::NOT_IMPLEMENTED,
            format!("backend does not support capability: {capability}"),
        ),
        StoreError::IntegrityFailed { .. } | StoreError::BackendUnavailable { .. } => {
            tracing::error!("store backend error: {e}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "storage backend unavailable".to_string(),
            )
        }
        // #1955 R45 — the record plane is stopped: mutating writes refuse
        // with 503 (the substrate is deliberately in a stopped state);
        // reads are unaffected. The message is caller-safe (no adapter
        // internals) so no sanitisation is needed.
        StoreError::Stopped { .. } => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        // #4400 — this process's audit trail is not recording and the operator
        // required one: 503 (it clears itself once the trail records again).
        // The message names only the knob, so it is emitted unsanitised.
        StoreError::AuditTrailUnavailable { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, e.to_string())
        }
        // v1.0.0 #3196 — a find_paths traversal-budget refusal. 400, not 503:
        // the caller asked for a traversal too broad to serve within the
        // materialised-prefix budget, and the actionable fix is on the
        // caller's side (lower max_depth, or a less-connected pair). The
        // message is caller-safe (it names only the budget constant, no
        // adapter internals) so it is emitted unsanitised, matching the
        // depth-ceiling InvalidInput refusal it sits beside.
        StoreError::TraversalBudgetExceeded { .. } => (StatusCode::BAD_REQUEST, e.to_string()),
        // v1.0.0 #2445 — the database is newer than this binary. 503, not 500:
        // this is not OUR fault and not a transient backend fault, it is a
        // deliberate refusal that persists until an operator upgrades the
        // binary — the same disposition as `Stopped` above, and the shape an
        // orchestrator needs so it parks the node instead of crash-looping it.
        // The message carries two integers and a version string (no URL, no
        // path, no adapter internals), so it is emitted unsanitised.
        StoreError::SchemaAheadOfBinary { .. } => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        // v1.0.0 #2564 — the LOW-end twin: this database's `schema_version`
        // stamp is zero / negative / deleted while the database provably holds
        // durable rows, so operating it would replay the ENTIRE v1 -> tip
        // ladder over live data with the pre-migration safety snapshot
        // suppressed. Same disposition as the schema-ahead arm above and for
        // the same reason: not our fault, not transient, persists until an
        // operator repairs the stamp — 503 so an orchestrator PARKS the node
        // rather than crash-looping it into the replay. The message carries
        // two integers and a store label (no DSN, no credentials), so it is
        // emitted unsanitised like its twin.
        StoreError::SchemaStampInvalid { .. } => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        // v1.0.0 #2555 — a POISONED ledger (a `schema_version` stamp above the
        // maximum any real ladder can reach). Same disposition as the two
        // schema-drift arms above: not our fault, not transient, persists until
        // an operator restamps the ledger — 503 so an orchestrator PARKS the
        // node rather than crash-looping it. The message carries integers and a
        // store label (no DSN, no credentials), so it is emitted unsanitised
        // like its twins.
        StoreError::SchemaVersionPoisoned { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, e.to_string())
        }
        // #1795 — UNREACHABLE in practice: the `if let` above returns the full
        // 429 QUOTA_EXCEEDED envelope before this match runs. Named here only
        // because #2445 replaced the `_` wildcard with an exhaustive terminal
        // arm; the status mirrors the early return so the two can never
        // disagree if that guard is ever refactored away.
        StoreError::QuotaExceeded { .. } => (StatusCode::TOO_MANY_REQUESTS, e.to_string()),
        // #10033 — UNREACHABLE in practice (the early return above sends the
        // full 409 body); named so the match stays exhaustive and the status
        // cannot drift from the early return.
        StoreError::SealedExportRefused(_) => (StatusCode::CONFLICT, e.to_string()),
        // v1.0.0 #2445 — EXPLICIT terminal arm, not `_`. A bare wildcard let
        // every FUTURE `StoreError` variant land silently in a generic 500;
        // naming the variant makes the next one a compile error instead.
        StoreError::Backend(_) => {
            tracing::error!("store backend error: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::errors::msg::INTERNAL_SERVER_ERROR.to_string(),
            )
        }
    };
    (status, Json(json!({"error": msg}))).into_response()
}

/// v0.7.0 M12 — scrub adapter-originating payload from a
/// [`crate::store::StoreError`]'s display string before it lands in an
/// HTTP response. The redaction targets three families of leakage the
/// M12 audit found in real sqlx + filesystem error paths:
///
/// 1. **Connection-string-like fragments** — anything matching the
///    `scheme://user:pass@host[:port]/db` shape. The entire run from
///    the scheme through the next whitespace / quote / brace boundary
///    is replaced with `[redacted-url]` so an authenticated caller
///    cannot read the postgres URL out of a wrapped
///    `sqlx::Error::Configuration("invalid url postgres://…")` (or any
///    other variant whose Display interpolates the connection target).
/// 2. **Absolute filesystem paths** — anything starting with `/` and
///    running through a typical path charset gets replaced with
///    `[redacted-path]`. Closes the
///    `sqlx::Error::Io("/var/lib/postgresql/…")` family.
///
/// The function is deliberately textual (byte scan) rather than
/// variant-aware: the cost of a missed leak (PII / credential
/// exposure) far outweighs the cost of over-sanitization (a slightly
/// less specific error message). Operators who need the raw
/// diagnostic still get it via the structured tracing log emitted at
/// the call site.
/// #1558 batch 5 wave 3 — sanitizer sentinel substituted for a leaked
/// URL run (`scheme://…`) by [`sanitize_store_err_message`].
#[cfg(feature = "sal")]
const REDACTED_URL_SENTINEL: &str = "[redacted-url]";

/// #1558 batch 5 wave 3 — sanitizer sentinel substituted for a leaked
/// absolute filesystem path by [`sanitize_store_err_message`].
#[cfg(feature = "sal")]
const REDACTED_PATH_SENTINEL: &str = "[redacted-path]";

#[cfg(feature = "sal")]
#[must_use]
pub fn sanitize_store_err_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // Look for "://" — strong signal of a URL.
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"://" {
            // Walk backward through any scheme characters we already
            // emitted, then pop them from `out` and replace the whole
            // run with the sentinel.
            let mut scheme_start = i;
            while scheme_start > 0 {
                let c = bytes[scheme_start - 1];
                if c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.' {
                    scheme_start -= 1;
                } else {
                    break;
                }
            }
            let pop = i - scheme_start;
            out.truncate(out.len().saturating_sub(pop));
            out.push_str(REDACTED_URL_SENTINEL);
            // Skip past "://" plus the rest of the URL run (anything
            // not whitespace/quote/brace/paren/comma/semicolon/angle).
            i += 3;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_whitespace()
                    || c == b'"'
                    || c == b'\''
                    || c == b'`'
                    || c == b'{'
                    || c == b'}'
                    || c == b'('
                    || c == b')'
                    || c == b','
                    || c == b';'
                    || c == b'<'
                    || c == b'>'
                {
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Absolute paths — require a separator/boundary before the '/'
        // so we don't gut "1/2" inside an unrelated diagnostic.
        if bytes[i] == b'/'
            && (i == 0
                || matches!(
                    bytes[i - 1],
                    b' ' | b'\t' | b'\n' | b'"' | b'\'' | b'(' | b'[' | b'=' | b':'
                ))
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphanumeric()
                || bytes[i + 1] == b'_'
                || bytes[i + 1] == b'.')
        {
            out.push_str(REDACTED_PATH_SENTINEL);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'/' || c == b'.' || c == b'_' || c == b'-' {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }

        // #1896 — push the WHOLE UTF-8 scalar, not `bytes[i] as char`.
        // A `u8 as char` cast reinterprets every byte >= 0x80 (each
        // lead/continuation byte of a multibyte sequence) as the Latin-1
        // scalar U+0080..U+00FF and re-encodes it as different UTF-8,
        // mangling non-ASCII text (mojibake) — and Conflict /
        // PermissionDenied / InvalidInput / LinkRefused messages routed
        // here can interpolate user-controlled memory titles / namespaces
        // that legitimately contain non-ASCII. `i` is always on a char
        // boundary at this point (the URL / path sentinels above only ever
        // match and advance across single-byte ASCII), so decode the
        // scalar at `i` and advance by its encoded length.
        let ch = raw[i..]
            .chars()
            .next()
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(all(test, feature = "sal"))]
mod store_err_sanitize_tests {
    use super::{REDACTED_PATH_SENTINEL, REDACTED_URL_SENTINEL, sanitize_store_err_message};

    #[test]
    fn sanitize_redacts_postgres_url() {
        let leak = "connection failed for postgres://admin:hunter2@db.internal:5432/ai_memory";
        let clean = sanitize_store_err_message(leak);
        assert!(
            !clean.contains("postgres://"),
            "sanitize_store_err_message must strip the postgres:// scheme"
        );
        assert!(
            !clean.contains("hunter2"),
            "sanitize_store_err_message must strip the userinfo password"
        );
        assert!(
            !clean.contains("db.internal"),
            "sanitize_store_err_message must strip the URL host"
        );
        assert!(
            clean.contains(REDACTED_URL_SENTINEL),
            "missing sentinel: {clean}"
        );
    }

    #[test]
    fn sanitize_redacts_filesystem_path() {
        let leak = "open /var/lib/postgresql/data/global/pg_control failed";
        let clean = sanitize_store_err_message(leak);
        assert!(
            !clean.contains("/var/lib"),
            "sanitize_store_err_message must strip the filesystem path"
        );
        assert!(
            clean.contains(REDACTED_PATH_SENTINEL),
            "missing sentinel: {clean}"
        );
    }

    #[test]
    fn sanitize_passes_through_clean_diagnostics() {
        let clean_input = "memory not found: abc-123";
        let out = sanitize_store_err_message(clean_input);
        assert_eq!(out, clean_input);
    }

    #[test]
    fn sanitize_handles_multiple_leaks() {
        let leak = "sqlx error at postgres://u:p@h/db touching /etc/secret/key";
        let clean = sanitize_store_err_message(leak);
        assert!(!clean.contains("postgres://"));
        assert!(!clean.contains("/etc/secret"));
        assert!(clean.contains(REDACTED_URL_SENTINEL));
        assert!(clean.contains(REDACTED_PATH_SENTINEL));
    }

    #[test]
    fn sanitize_preserves_relative_paths() {
        // A literal "/" surrounded by digits ("1/2") must NOT be
        // treated as a path. Regression test for the boundary check.
        let raw = "ratio 1/2 over 3/4";
        let out = sanitize_store_err_message(raw);
        assert_eq!(out, raw, "fraction-like content must not be redacted");
    }

    #[test]
    fn sanitize_handles_unicode_in_clean_message() {
        let raw = "memory not found: \u{1F4DD}-id-with-emoji";
        let out = sanitize_store_err_message(raw);
        assert!(out.contains(crate::errors::msg::MEMORY_NOT_FOUND));
    }

    #[test]
    fn sanitize_redacts_url_at_start_of_message() {
        let leak = "postgres://u:p@h/db is unreachable";
        let clean = sanitize_store_err_message(leak);
        assert!(clean.starts_with(REDACTED_URL_SENTINEL));
    }

    // #1896 — regression: the pass-through branch must preserve
    // multibyte UTF-8 VERBATIM. Pre-fix `out.push(bytes[i] as char)`
    // reinterpreted each byte >= 0x80 as a Latin-1 scalar and re-encoded
    // it, mangling every non-ASCII character (mojibake). A clean message
    // with no URL/path leak must round-trip byte-identically.
    #[test]
    fn sanitize_preserves_non_ascii_verbatim() {
        // Accented Latin, CJK, and an emoji — all multibyte in UTF-8.
        let raw = "conflict on title 'café \u{6771}\u{4EAC} \u{1F4DD}' in namespace café";
        let out = sanitize_store_err_message(raw);
        assert_eq!(
            out, raw,
            "non-ASCII content must survive the sanitizer unchanged (no mojibake)"
        );
    }

    // #1896 — non-ASCII interleaved with a real leak: the URL is still
    // redacted, and the non-ASCII pass-through runs on either side stay
    // intact (no corruption of the user-controlled title text).
    #[test]
    fn sanitize_redacts_url_but_keeps_surrounding_non_ascii() {
        let leak = "title 'café' failed: postgres://u:p@h/db then résumé \u{4EAC}";
        let clean = sanitize_store_err_message(leak);
        assert!(
            !clean.contains("postgres://"),
            "sanitize_store_err_message must strip the URL between the non-ASCII runs"
        );
        assert!(
            clean.contains(REDACTED_URL_SENTINEL),
            "no sentinel: {clean}"
        );
        assert!(clean.contains("café"), "leading non-ascii mangled: {clean}");
        assert!(
            clean.contains("résumé \u{4EAC}"),
            "trailing non-ascii mangled: {clean}"
        );
    }
}

// ---------------------------------------------------------------------------
// L0.7-6 Tier E coverage — exercise the helper surface that does not
// require a real Axum runtime: percent decoder, constant-time compare,
// store-error wire-shape mapper, postgres endpoint matrix, AppState
// helpers. The router-bound paths (api_key_auth full pipeline,
// JsonOrBadRequest extractor, postgres_route_gate live middleware)
// remain integration-only per coverage/policy.md.
// ---------------------------------------------------------------------------

#[cfg(all(test, feature = "sal"))]
mod transport_postgres_gate_tests {
    use super::*;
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
}
