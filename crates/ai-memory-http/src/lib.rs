// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP handler module index. Per-domain handler code lives in the
//! sibling sub-modules; this file is the public-facing re-export
//! surface plus the inline test scaffolding.
//!
//! Issue #650 history: the original `src/handlers.rs` was an 18 574-line
//! monolith. The first split (commit `7f3f676`) carved off
//! `federation_receive`, `hook_subscribers`, `http`, and `transport`.
//! The follow-up split (2026-05-18) closed the remaining ≤1200 LOC cap
//! by extracting per-domain modules for the four still-oversize files
//! (`http`, `transport`, `federation_receive`, `hook_subscribers`,
//! `power`) into focused siblings.
//!
//! Sub-modules:
//!
//! - [`transport`]   — `AppState`, `Db`, `JsonOrBadRequest`, auth
//!   middleware, shared constants (`MAX_BULK_SIZE`,
//!   `BULK_FANOUT_CONCURRENCY`), low-level helpers, health, metrics.
//! - [`postgres_gate`] — `#[cfg(feature = "sal")]` postgres
//!   route-matrix + middleware + `store_err_to_response` sanitiser.
//! - [`http`]        — `auto_tag_eligible` + `try_enqueue_auto_tag` +
//!   `maybe_detect_conflicts` + `ConflictReport` (the LLM hooks the
//!   create path consumes; `auto_tag` itself runs on the bounded
//!   background worker, `crate::background::auto_tag_worker`, #2587).
//! - [`create`]      — `POST /api/v1/memories` create-path orchestrator
//!   + six stage helpers + postgres branch.
//! - [`memories`]    — memory CRUD (`get`/`update`/`delete`/`promote`).
//! - [`memories_query`] — list / search / forget / bulk_create.
//! - [`federation_receive`] — federation receive-side `sync_push` body +
//!   helpers (clock skew, quota attribution, peer-id extraction).
//! - [`federation_signing_check`] — `#[cfg(feature = "sal")]`
//!   `sync_push_via_store` postgres-receive branch + per-message
//!   Ed25519 signature verification (#791).
//! - [`federation_sync_since`] — federation `/sync/since` GET pull.
//! - [`hook_subscribers`]   — inbox + namespace standard handlers +
//!   session-start.
//! - [`subscriptions`] — notify + subscribe + unsubscribe +
//!   list_subscriptions.
//! - [`power`]       — taxonomy / contradictions / list_namespaces /
//!   check_duplicate (non-LLM power-tier reads).
//! - [`power_consolidation`] — consolidate + auto_tag + expand_query +
//!   load_family (LLM-backed power-tier writes).
//! - [`errors`]      — issue #851 HTTP error-sanitization helpers.
//! - [`system`]      — `/api/v1/capabilities` and system reads.
//! - [`parity`]      — cross-cutting HTTP-parity helpers.
//! - [`approvals`]   — v0.7.0 K10 approval API.

#![recursion_limit = "512"]
#![deny(unsafe_code)]
#![deny(clippy::disallowed_methods)]
// #10749 Wave 6b — narrow legacy lint allowances inherited from `src/lib.rs`
// prior to crate extraction (do NOT re-introduce blanket `clippy::all`).
// Correctness/hygiene lints such as `duplicate_mod`, `duplicated_attributes`,
// `assertions_on_constants`, `new_without_default`, `clone_on_copy`,
// `for_kv_map`, `len_zero`, `let_and_return`, `manual_contains`,
// `needless_lifetimes`, `cloned_ref_to_slice_refs`, and
// `useless_borrows_in_formatting` remain enforced.
#![allow(clippy::pedantic)]
#![allow(
    clippy::await_holding_lock,       // test-only std::sync::MutexGuard across .await
    clippy::collapsible_if,           // legacy nested guards (incl. cert-watched federation_*)
    clippy::doc_lazy_continuation,    // legacy rustdoc prose wrapping
    clippy::doc_overindented_list_items,
    clippy::err_expect,               // legacy cert-watched federation_signing_check tests
    clippy::items_after_test_module,  // pre-existing inline #[cfg(test)] block in errors.rs
    clippy::large_enum_variant,       // fed_fanout enum layout
    clippy::needless_borrow,          // legacy cert-watched federation_receive refs
    clippy::needless_option_as_deref, // legacy cert-watched federation_receive/push_memories
    clippy::question_mark,            // legacy early-return style
    clippy::result_large_err,         // axum::response::Response error type across 67 handlers
    clippy::too_many_arguments,       // legacy internal signatures (incl. verify.rs)
    clippy::type_complexity,          // axum extractor / handler helper tuples
)]

// Shared L0/L1/L2/L3 constants re-exported under crate::.
pub(crate) const HEADER_API_KEY: &str = "x-api-key";
pub(crate) const SCORE_DISPLAY_ROUND_FACTOR: f64 = 1000.0;
#[cfg(any(test, feature = "sal"))]
pub(crate) const META_KEY_FAMILY: &str = "family";
#[cfg(any(test, feature = "sal"))]
pub(crate) use ai_memory_core::META_KEY_GOVERNANCE;
#[cfg(test)]
pub(crate) use ai_memory_core::SECS_PER_HOUR;
pub(crate) use ai_memory_core::{
    DEFAULT_NAMESPACE, HEADER_AI_MEMORY_SIGNATURE, HEADER_AI_MEMORY_TIMESTAMP, META_KEY_AGENT_ID,
    OP_CLEAR_NAMESPACE_STANDARD, OP_KG_TIMELINE, inbox_namespace,
};
#[cfg(any(test, feature = "test-support"))]
pub(crate) use ai_memory_ml::HEADER_CONTENT_TYPE;
pub(crate) use ai_memory_ml::MIME_JSON;
pub(crate) use ai_memory_security::{HEADER_AGENT_ID, PKG_VERSION};

// Re-export L0 modules under crate::.
pub(crate) use ai_memory_core::errors;
pub(crate) use ai_memory_core::models;
#[cfg(test)]
pub(crate) use ai_memory_core::models::workspace_paths;
pub(crate) use ai_memory_core::notify_dedup;
pub(crate) use ai_memory_core::profile;
pub(crate) use ai_memory_core::replication;
pub(crate) use ai_memory_core::toon;
pub(crate) use ai_memory_core::validate;
pub(crate) use ai_memory_core::visibility;
pub(crate) use ai_memory_core::write_receipt;

// Re-export L1 modules under crate::.
#[cfg(test)]
pub(crate) use ai_memory_core::META_KEY_TARGET_AGENT_ID;
pub(crate) use ai_memory_security::approvals;
pub(crate) use ai_memory_security::audit;
pub(crate) use ai_memory_security::config;
pub(crate) use ai_memory_security::coordination_guard;
pub(crate) use ai_memory_security::cost;
pub(crate) use ai_memory_security::export_paging;
pub(crate) use ai_memory_security::export_scope;
pub(crate) use ai_memory_security::export_sealed;
pub(crate) use ai_memory_security::export_taxonomy;
pub(crate) use ai_memory_security::governance;
pub(crate) use ai_memory_security::governance as permissions;
pub(crate) use ai_memory_security::identity;
pub(crate) use ai_memory_security::metrics;
pub(crate) use ai_memory_security::mtls_agent_binding;
pub(crate) use ai_memory_security::ns_standard_ancestor;
pub(crate) use ai_memory_security::quotas;
pub(crate) use ai_memory_security::role_grounding;
pub(crate) use ai_memory_security::runtime_context;
pub(crate) use ai_memory_security::secret_screen;
pub(crate) use ai_memory_security::security_profile;
pub(crate) use ai_memory_security::signed_events;
pub(crate) use ai_memory_security::swarm_guard;
pub(crate) use ai_memory_security::tls;
#[cfg(test)]
pub(crate) const TEST_BODY_READ_CAP: usize = 2 * 1024 * 1024;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use ai_memory_security::test_support;
#[cfg(any(test, all(feature = "sal", feature = "test-support")))]
pub(crate) use ai_memory_test_support::tmp_retain as test_tmp_retain;

// Re-export L2 modules under crate::.
pub(crate) use ai_memory_ml::embeddings;
pub(crate) use ai_memory_ml::hnsw;
pub(crate) use ai_memory_ml::llm;
pub(crate) use ai_memory_ml::reranker;

// Re-export L3a + L3b modules under crate::.
pub(crate) use ai_memory_store_sqlite::actions;
pub(crate) use ai_memory_store_sqlite::checkpoints;
pub(crate) use ai_memory_store_sqlite::confidence;
pub(crate) use ai_memory_store_sqlite::corroboration;
pub(crate) use ai_memory_store_sqlite::observations;
pub(crate) use ai_memory_store_sqlite::signals;
pub(crate) use ai_memory_store_sqlite::storage;
pub(crate) use ai_memory_store_sqlite::storage as db;

// Re-export L4 engine + federation + L5 mcp modules under crate::.
/// System metadata stamped onto an inbound A2A inbox memory at formation:
/// `content_principal` is the AUTHENTICATED agent id (from the credential,
/// never a header or the body), validated and stamped via #8443
/// [`crate::role_grounding`], and `a2a_role` is the remote-chosen role label.
#[must_use]
pub(crate) fn a2a_system_stamp(
    authenticated_agent: &str,
    role: &str,
) -> serde_json::Map<String, serde_json::Value> {
    let mut metadata = serde_json::Value::Object(serde_json::Map::new());
    let principal =
        crate::role_grounding::ContentPrincipal::from_agent_id_or_unknown(authenticated_agent);
    crate::role_grounding::stamp_content_principal(&mut metadata, &principal);
    let mut m = match metadata {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    m.insert(
        ai_memory_a2a::META_A2A_ROLE.to_string(),
        serde_json::Value::String(role.to_string()),
    );
    m
}

pub(crate) mod a2a {
    pub(crate) use crate::a2a_system_stamp as system_stamp;
    pub use ai_memory_a2a::*;
}
pub(crate) use ai_memory_engine::background;
#[cfg(any(test, feature = "sal"))]
pub(crate) use ai_memory_engine::boot_cluster;
pub(crate) use ai_memory_engine::decision;
pub(crate) use ai_memory_engine::hooks;
pub(crate) use ai_memory_engine::inbox_wake;
pub(crate) use ai_memory_engine::portability;
pub(crate) use ai_memory_engine::reload;
pub(crate) use ai_memory_engine::subscriptions;
#[cfg(any(test, feature = "sal"))]
pub(crate) use ai_memory_engine::transcripts;
pub(crate) use ai_memory_engine::write_events;
pub(crate) mod federation {
    pub use ai_memory_federation::identity_fed as identity;
    pub use ai_memory_federation::*;
}
#[cfg(any(test, feature = "sal"))]
pub(crate) use ai_memory_engine::param_guard;
pub(crate) use ai_memory_engine::tool_services as mcp;

pub mod router;
#[cfg(feature = "sal")]
pub mod store_embed_cas;
pub use router::{
    HTTP_BODY_LIMIT_BYTES, HTTP_SPAN_TARGET, HTTP_SPAN_UNMATCHED_ROUTE, build_router,
    build_router_with_timeout, max_inflight_requests, set_max_inflight_requests,
};

pub(crate) mod store {
    #[cfg(feature = "sal")]
    pub use crate::store_embed_cas as embed_cas;
    pub use ai_memory_sal::*;
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    pub use ai_memory_store_postgres::postgres;
    #[cfg(all(feature = "sal", any(test, feature = "test-support")))]
    pub use ai_memory_store_sqlite::sqlite;
}

/// Tracing target for HTTP-layer authorization (ownership-gate /
/// caller-resolution) denials, shared across the handler sub-modules
/// (#1558 tracing-target SSOT).
pub use crate::models::layer_consts::AUTHZ_TRACE_TARGET;

/// `tracing` target for HTTP authentication events (`api_key_auth` middleware,
/// #2044 per-agent-key boot-seed). One SSOT const per the pm-v3.1 no-hardcoded-
/// literal gate.
pub const HTTP_AUTH_TRACE_TARGET: &str = "http::auth";

/// #1558 batch 5 wave 3 — `quota_refused` count field on the
/// federation `/sync/push` response envelope (sqlite + postgres
/// arms, quota-413 + success shapes). One spelling across the four
/// production emit sites in `federation_receive` /
/// `federation_signing_check`.
pub const QUOTA_REFUSED_FIELD: &str = "quota_refused";

/// #2341 (W1A2-01/02) — `skipped` count field on the federation
/// `/sync/push` response envelope (sqlite + postgres arms). Shared with
/// the sender-side ack classifier
/// (`crate::federation::sync::success_report_non_ack_reason`) so the
/// receiver report and the quorum/DLQ ack decision cannot drift apart.
pub use crate::federation::wire_consts::SKIPPED_FIELD;

/// #9147 C5 — `merge_barrier_dropped` count field on the federation
/// `/sync/push` response envelope (sqlite + postgres arms, success and
/// quota-429 shapes): inbound memories the receiver merge barrier dropped
/// (tombstoned / archived / held target; nothing written). Disjoint from
/// `applied`, which counts only rows actually written. Not folded into
/// `skipped`: a drop is a terminal, idempotent answer the sender must ack,
/// whereas `skipped` makes the sender's ack classifier DLQ the push.
pub const MERGE_BARRIER_DROPPED_FIELD: &str = "merge_barrier_dropped";

/// Per-memory attestation refusals in both federation push response paths (#3502).
pub const ATTESTATION_REJECTIONS_FIELD: &str = "attestation_rejections";

/// #2341 (W1A2-01/02) — `unsupported_on_postgres` count field on the
/// postgres federation `/sync/push` response envelope (the FED-RQ-01
/// honest count of subcollections the pg receiver cannot apply). Shared
/// with the sender-side ack classifier for the same no-drift reason as
/// [`SKIPPED_FIELD`].
pub use crate::federation::wire_consts::UNSUPPORTED_ON_POSTGRES_FIELD;

/// #1789 — ONE shared test lock serialising every test that mutates the
/// federation peer-enrollment env vars
/// (`AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT`,
/// `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS`). Both the strict enrollment
/// tests in [`federation_signing_check`] and the permissive-opt-back
/// guard used by the `tests` module's `http_sync_*` handler tests
/// acquire THIS lock, so a parallel Check-matrix run can never leak the
/// flipped secure-default (#1789 default-ON enrollment) across the two
/// test sets. Promoted to `pub(crate)` from the former module-private
/// `federation_signing_check::verify_arm_tests::env_lock()` so there is
/// a single serialisation point, not two independent locks.
#[cfg(any(test, feature = "test-support"))]
pub fn fed_env_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[path = "a2a.rs"]
pub mod a2a_http;
pub mod accept_provenance;
pub mod ack_barrier;
pub mod admin;
pub mod admin_role;
pub mod advisory_identity_report;
pub mod agent_api_key;
#[path = "approvals.rs"]
pub mod approvals_http;
pub mod archive;
pub mod auth_backoff;
/// v1.0.0 #3549 — the HTTP caller-authority chokepoint (one middleware beneath
/// `api_key_auth`; every route registration sits under it).
pub mod authority;
pub mod bulk;
pub mod caller_identity;
pub mod capture_turn;
pub mod consolidate_federation;
pub mod coordination;
pub mod corroborate;
/// v1.0.0 #3323 (G-12) — live cost observability (`GET /api/v1/cost`).
#[path = "cost.rs"]
pub mod cost_http;
pub mod create;
pub mod detect_contradiction_http;
pub mod embed_offload;
#[path = "errors.rs"]
pub mod errors_http;
pub mod fed_fanout;
pub mod federation_receive;
pub mod federation_signing_check;
pub mod federation_sync_since;
pub mod federation_wire_notes;
#[path = "governance.rs"]
pub mod governance_http;
pub mod hook_subscribers;
pub mod http;
pub mod identity_binding;
/// v1.0.0 #3465 — `GET /api/v1/inbox/stream`, the agent-facing SSE
/// wake stream for `memory_notify` (identity-bound to the caller's own
/// inbox, fed from the in-process wake bus, never the webhook lane).
pub mod inbox_stream;
/// #3343 — bounded projections for GET /api/v1/stats and /namespaces.
pub mod inventory;
#[path = "kg/mod.rs"]
pub mod kg_http;
pub mod links;
pub mod memories;
pub mod memories_query;
/// Authenticated health-only API and transport scope boundary (#3646).
pub mod monitoring;
pub mod parity;
pub mod postgres_gate;
pub mod power;
pub mod power_consolidation;
/// v1.0.0 #2402 — admin-gated operator quarantine inspect/release surface.
pub mod quarantine;
/// #1580 — WAL read-pool for the HTTP SQLite read path.
pub mod read_pool;
pub mod recall;
/// `#10830` (`PERF-P1-4`) — bounded async `recall_observations` batcher.
pub mod recall_obs_batcher;
pub mod record_stop_http;
/// v0.7.0 #1111 — 14 missing HTTP routes for the MCP-only tools the
/// SR-4 three-surface-parity audit flagged. Each handler is a thin
/// wrapper around the existing `crate::mcp::handle_<name>` substrate
/// primitive; wire envelopes are byte-equal across the two surfaces.
pub mod route_1111;
/// #1558 batch 4 — HTTP route-path SSOT: one named const per
/// production route; registration (lib.rs) and match sites
/// (postgres_gate, federation receive, CLI doctor) share them.
pub mod routes;
pub mod share;
pub mod skills;
#[path = "subscriptions.rs"]
pub mod subscriptions_http;
pub mod swarm_rewind_http;
pub mod system;
pub mod transport;
/// v1.1.0 (#10765, #10806) — outer-loop HTTP surfaces (CV-B2, D7, CV-B6, D11, D12).
pub mod v110_surfaces;
#[path = "write_receipt.rs"]
pub mod write_receipt_http;
// #1579 B4 — HTTP response-format negotiation (json | toon |
// toon_compact) for the recall/search surfaces.
pub mod wire_format;

// Re-export the public-facing handler surface so external callers
// (router wiring in `src/lib.rs`, integration tests) can still
// reference `handlers::<name>` without knowing which sub-module the
// item came from. Wire compatibility is preserved verbatim.
pub use a2a_http::*;
pub use admin::*;
pub use admin_role::*;
pub use approvals_http::*;
pub use archive::*;
pub use bulk::*;
pub use capture_turn::*;
pub use coordination::*;
pub use corroborate::*;
pub use cost_http::*;
pub use create::*;
pub use errors_http::*;
pub use federation_receive::*;
pub use federation_sync_since::*;
pub use governance_http::*;
pub use hook_subscribers::*;
pub use http::*;
pub use inbox_stream::*;
pub use kg_http::*;
pub use links::*;
pub use memories::*;
pub use memories_query::*;
pub use parity::*;
#[cfg(feature = "sal")]
pub use postgres_gate::*;
pub use power::*;
pub use power_consolidation::*;
pub use quarantine::*;
pub use recall::*;
pub use route_1111::*;
pub use share::*;
pub use skills::*;
pub use subscriptions_http::*;
pub use system::*;
pub use transport::*;

/// v0.9.0 G10.1 (#1827) — parse the optional `X-AI-Memory-Capability`
/// header ONCE at the HTTP edge into a macaroon capability token. Inert
/// (`Ok(None)`, zero audit bytes) when the header is absent or
/// `[capabilities].enabled = false`.
///
/// FAIL-CLOSED (behaviour change): a PRESENTED-but-unparseable header is
/// now `Err(403 GOVERNANCE_REFUSED)` instead of being downgraded to `None`
/// / "the bare ACL decides". Omitting the header is unchanged.
///
/// # Errors
///
/// Returns a ready-to-return `403 FORBIDDEN` [`axum::response::Response`]
/// when a non-blank `X-AI-Memory-Capability` header failed to parse.
pub fn capability_from_headers(
    headers: &axum::http::HeaderMap,
    actor: &str,
) -> std::result::Result<
    Option<crate::governance::capability::CapabilityToken>,
    axum::response::Response,
> {
    use axum::response::IntoResponse as _;
    let presented = match headers.get(crate::governance::capability::HTTP_CAPABILITY_HEADER) {
        None => None,
        Some(v) => match v.to_str() {
            Ok(s) => Some(s),
            Err(_) => {
                // Fable HIGH (#3133): a PRESENTED non-UTF-8 header used to
                // collapse via `to_str().ok()` to `None` = absent = bare ACL
                // — the exact fail-open `parse_presented_token` closed for
                // unparseable tokens. A garbled credential is never
                // "omitted"; refuse 403. The `enabled=false` short-circuit
                // applies to a decodeable-but-ignored credential, not to an
                // undecodable one.
                tracing::warn!(
                    target: crate::governance::GOVERNANCE_TRACE_TARGET,
                    actor = %actor,
                    "capability header presented but is not valid UTF-8; \
                     REFUSING (fail-closed: a presented-but-unusable \
                     credential is never downgraded to anonymous)"
                );
                crate::governance::audit::record_decision(
                    actor,
                    "deny",
                    crate::governance::capability::AUDIT_KIND_REJECT,
                    crate::governance::capability::CapReject::Malformed.code(),
                    crate::governance::audit::ForensicPayload::new()
                        .label("stage", "edge-parse")
                        .label("cause", "non-utf8-header"),
                );
                return Err((
                    axum::http::StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                        "error": crate::governance::capability::edge_reject_message(
                            &crate::governance::capability::CapReject::Malformed,
                        ),
                    })),
                )
                    .into_response());
            }
        },
    };
    crate::governance::capability::parse_presented_token(presented, actor).map_err(|rej| {
        (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "code": crate::errors::error_codes::GOVERNANCE_REFUSED,
                "error": crate::governance::capability::edge_reject_message(&rej),
            })),
        )
            .into_response()
    })
}

#[cfg(test)]
mod capability_from_headers_tests {
    use super::capability_from_headers;
    use crate::governance::capability::{CapabilityConfig, HTTP_CAPABILITY_HEADER};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use std::collections::BTreeMap;

    fn headers_with(value: HeaderValue) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HTTP_CAPABILITY_HEADER, value);
        headers
    }

    fn enabled_cfg() -> CapabilityConfig {
        CapabilityConfig {
            enabled: true,
            issuers: BTreeMap::new(),
        }
    }

    fn disabled_cfg() -> CapabilityConfig {
        CapabilityConfig {
            enabled: false,
            issuers: BTreeMap::new(),
        }
    }

    /// Fable HIGH (#3133): a PRESENTED non-UTF-8 capability header must
    /// 403, never collapse to "absent = bare ACL".
    #[test]
    fn presented_non_utf8_capability_header_is_403() {
        // #6119: this test appends to the process-global forensic sink; it holds
        // only the forensic sink lock. It never reads capability config, so no
        // capability-config lock is taken.
        let _sink = crate::governance::audit::forensic_sink_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let headers =
            headers_with(HeaderValue::from_bytes(&[0x80, 0x81]).expect("raw header bytes"));
        let err = capability_from_headers(&headers, "test-actor")
            .expect_err("non-UTF-8 presented credential must FAIL CLOSED");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    /// Omitted header is the documented inert path (`Ok(None)`), even when
    /// the master switch is on — a capability-LESS caller stays on the
    /// bare ACL (R9 #1960 additive-only).
    #[test]
    fn absent_header_is_ok_none() {
        let _cap = crate::config::lock_capability_config_for_test();
        crate::config::set_active_capability_config(enabled_cfg());
        let got = capability_from_headers(&HeaderMap::new(), "test-actor")
            .expect("omitted header must not refuse");
        assert!(got.is_none(), "absent header must stay Ok(None)");
        crate::config::clear_capability_config_for_test();
    }

    /// Whitespace-only UTF-8 is equivalent to omitted (trim+empty filter
    /// in `parse_presented_token`); never a 403.
    #[test]
    fn blank_utf8_header_is_ok_none() {
        let _cap = crate::config::lock_capability_config_for_test();
        crate::config::set_active_capability_config(enabled_cfg());
        let got =
            capability_from_headers(&headers_with(HeaderValue::from_static("   ")), "test-actor")
                .expect("whitespace-only header is equivalent to omitted");
        assert!(got.is_none());
        crate::config::clear_capability_config_for_test();
    }

    /// `[capabilities].enabled = false` short-circuits BEFORE parse, so a
    /// presented-but-garbage UTF-8 token stays `Ok(None)` (zero behavioural
    /// delta while the feature is off).
    #[test]
    fn presented_utf8_garbage_is_inert_when_capabilities_disabled() {
        let _cap = crate::config::lock_capability_config_for_test();
        crate::config::set_active_capability_config(disabled_cfg());
        let got = capability_from_headers(
            &headers_with(HeaderValue::from_static("cap1:!!!garbage")),
            "test-actor",
        )
        .expect("disabled master switch must not parse");
        assert!(got.is_none());
        crate::config::clear_capability_config_for_test();
    }

    /// Enabled + PRESENTED UTF-8 that `from_wire` rejects must 403 via
    /// the `map_err` arm — never downgrade to anonymous/bare ACL.
    #[test]
    fn presented_utf8_garbage_is_403_when_capabilities_enabled() {
        // #6119: this test appends to the process-global forensic sink; hold the
        // sink lock FIRST, then the capability-config lock (order: forensic -> cap).
        let _sink = crate::governance::audit::forensic_sink_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cap = crate::config::lock_capability_config_for_test();
        crate::config::set_active_capability_config(enabled_cfg());
        let err = capability_from_headers(
            &headers_with(HeaderValue::from_static("cap1:!!!garbage")),
            "test-actor",
        )
        .expect_err("presented-but-unparseable credential must FAIL CLOSED");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        crate::config::clear_capability_config_for_test();
    }

    /// A well-formed-looking but wrong-version envelope is also a
    /// presented-but-unusable credential (not "omitted").
    #[test]
    fn presented_wrong_version_envelope_is_403_when_enabled() {
        // #6119: this test appends to the process-global forensic sink; hold the
        // sink lock FIRST, then the capability-config lock (order: forensic -> cap).
        let _sink = crate::governance::audit::forensic_sink_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _cap = crate::config::lock_capability_config_for_test();
        crate::config::set_active_capability_config(enabled_cfg());
        let err = capability_from_headers(
            &headers_with(HeaderValue::from_static("cap9:aGk=")),
            "test-actor",
        )
        .expect_err("wrong-version envelope must FAIL CLOSED");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        crate::config::clear_capability_config_for_test();
    }
}

// Inline test scaffold (`#[cfg(test)] mod tests`) preserved verbatim
// from the pre-split mod.rs body. Tracked for future per-domain
// decomposition into `tests/handlers_<domain>.rs` integration test
// crates; the move-out is gated on exposing a stable `AppState`
// constructor helper from production code so tests outside the crate
// can build it without re-inventing fixture wiring (see #650 follow-up).
#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(any(test, feature = "test-support"))]
#[path = "tests/harness.rs"]
pub mod test_harness;

/// Internal alias hub so extracted files' `crate::handlers::*` references
/// resolve unchanged with zero mass edits.
pub(crate) mod handlers {
    pub use crate::approvals_http as approvals;
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::capture_turn;
    pub use crate::errors_http as errors;
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) use crate::fed_env_test_lock;
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::links::*;
    #[cfg(feature = "sal")]
    pub use crate::postgres_gate::*;
    #[cfg(any(test, feature = "sal"))]
    pub use crate::subscriptions_http as subscriptions;
    #[cfg(any(test, feature = "sal"))]
    pub use crate::subscriptions_http::*;
    #[cfg(test)]
    pub(crate) use crate::tests;
    pub use crate::write_receipt_http as write_receipt;
    pub use crate::{
        ATTESTATION_REJECTIONS_FIELD, AUTHZ_TRACE_TARGET, HTTP_AUTH_TRACE_TARGET,
        MERGE_BARRIER_DROPPED_FIELD, QUOTA_REFUSED_FIELD, SKIPPED_FIELD,
        UNSUPPORTED_ON_POSTGRES_FIELD, accept_provenance, admin_role, agent_api_key, authority,
        caller_identity, capability_from_headers, consolidate_federation, create, embed_offload,
        fed_fanout, federation_signing_check, federation_wire_notes, identity_binding, inventory,
        monitoring, parity, power, read_pool, record_stop_http, routes, transport, wire_format,
    };
    #[cfg(test)]
    pub use crate::{
        admin::*, archive::*, bulk::*, create::*, federation_receive::*, federation_sync_since::*,
        governance_http::*, hook_subscribers::*, kg_http::*, memories::*, memories_query::*,
        power::*, power_consolidation::*, recall::*, route_1111::*, system::*,
    };
    pub use crate::{approvals_http::*, errors_http::*, http::*, parity::*, transport::*};
    #[cfg(any(test, feature = "sal"))]
    pub use crate::{federation_receive, http, postgres_gate, power_consolidation};
}
