// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP `axum::Router` construction, admission control, diagnostic spans,
//! per-request timeout, and RED metrics middleware (`ARCH-10`, moved from
//! root `src/lib.rs` into L5 `ai-memory-http`).

use crate as handlers;
use crate::{config, metrics};

/// F-B6 — Axum production request-body cap (2 MiB).
pub const HTTP_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;

/// #1733 (Pillar-4 4.A) — process-wide HTTP admission-control concurrency
/// cap, seeded once at daemon boot from the resolved `[limits]`
/// configuration (`AI_MEMORY_MAX_INFLIGHT_REQUESTS` > `[limits]` >
/// compiled default). `0` = disabled. Read by [`build_router_with_timeout`]
/// at router-build time to decide whether to compose the inflight layer.
static MAX_INFLIGHT_REQUESTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(config::DEFAULT_MAX_INFLIGHT_REQUESTS);

/// Seed the process-wide HTTP admission-control in-flight cap (#1733).
/// Called once at daemon boot from the resolved `[limits]` config. `0`
/// disables admission control (no layer composed).
pub fn set_max_inflight_requests(cap: usize) {
    MAX_INFLIGHT_REQUESTS.store(cap, std::sync::atomic::Ordering::Relaxed);
}

/// Current process-wide HTTP admission-control in-flight cap (#1733).
/// `0` means disabled. Consumed by [`build_router_with_timeout`].
#[must_use]
pub fn max_inflight_requests() -> usize {
    MAX_INFLIGHT_REQUESTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// #1733 (Pillar-4 4.A) — sample rate for the admission-shed `WARN` log.
const ADMISSION_WARN_SAMPLE: u64 = 256;

/// Build the daemon's HTTP `axum::Router` with the default per-request
/// wall-clock timeout ([`config::DEFAULT_REQUEST_TIMEOUT_SECS`]).
pub fn build_router(
    api_key_state: handlers::ApiKeyState,
    app_state: handlers::AppState,
) -> axum::Router {
    build_router_with_timeout(
        api_key_state,
        app_state,
        std::time::Duration::from_secs(config::DEFAULT_REQUEST_TIMEOUT_SECS),
    )
}

/// v0.7.0 H7 (round-2) — variant of [`build_router`] that takes an
/// explicit per-request wall-clock timeout. Composes a per-request
/// timeout middleware so a slow-POST (slowloris-style) attacker
/// cannot keep a handler scope alive indefinitely. Requests that
/// exceed the timeout get a `504 Gateway Timeout` response with a
/// `{"error":"request timed out"}` body.
#[allow(clippy::too_many_lines)]
pub fn build_router_with_timeout(
    api_key_state: handlers::ApiKeyState,
    app_state: handlers::AppState,
    request_timeout: std::time::Duration,
) -> axum::Router {
    crate::write_events::ensure_store_notify_hooks_installed();
    handlers::record_stop_http::init_app_record_stop_flag(&app_state);
    let monitoring_state = handlers::monitoring::AccessState::new(api_key_state.clone());
    use axum::{
        extract::DefaultBodyLimit,
        routing::{delete, get, post, put},
    };
    use tower_http::{cors::CorsLayer, trace::TraceLayer};

    let timeout = request_timeout;
    let timeout_layer = axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| async move {
            use axum::response::IntoResponse;
            match tokio::time::timeout(timeout, next.run(req)).await {
                Ok(resp) => resp,
                Err(_) => {
                    metrics::record_http_timeout();
                    tracing::warn!(
                        timeout_secs = timeout.as_secs(),
                        "H7: request exceeded per-request wall-clock timeout — returning 504"
                    );
                    (
                        axum::http::StatusCode::GATEWAY_TIMEOUT,
                        axum::Json(serde_json::json!({"error": "request timed out"})),
                    )
                        .into_response()
                }
            }
        },
    );

    // #10830 (SRE-P1-2) — per-route HTTP RED metrics middleware. Reads the
    // bounded `MatchedPath` route template (never raw URI path/query) and
    // records Rate, Errors, and Duration for every request including 504
    // timeouts and auth/gate refusals.
    let http_red_layer = axum::middleware::from_fn(
        |req: axum::extract::Request, next: axum::middleware::Next| async move {
            let started = std::time::Instant::now();
            let method = req.method().as_str().to_owned();
            let route = req
                .extensions()
                .get::<axum::extract::MatchedPath>()
                .map_or(
                    HTTP_SPAN_UNMATCHED_ROUTE,
                    axum::extract::MatchedPath::as_str,
                )
                .to_owned();
            let resp = next.run(req).await;
            metrics::record_http_request(
                &method,
                &route,
                resp.status().as_str(),
                started.elapsed().as_secs_f64(),
            );
            resp
        },
    );

    let router = axum::Router::new()
        .route(handlers::routes::HEALTH, get(handlers::health))
        .route(
            handlers::routes::MONITORING_STATUS,
            get(handlers::monitoring::status),
        )
        .route(
            handlers::routes::MONITORING_METRICS,
            get(handlers::monitoring::metrics),
        )
        .route(
            handlers::routes::METRICS_BARE,
            get(handlers::prometheus_metrics),
        )
        .route(handlers::routes::METRICS, get(handlers::prometheus_metrics))
        .route(handlers::routes::MEMORIES, get(handlers::list_memories))
        .route(handlers::routes::MEMORIES, post(handlers::create_memory))
        // #10830 (`ARCH-03`) — HTTP surfaces for coordination action frontier & leases.
        .route(
            handlers::routes::ACTIONS_FRONTIER,
            get(handlers::action_frontier),
        )
        // #1718 v0.8.0 Pillar-1 — coordination action-transition write surface.
        .route(
            handlers::routes::ACTIONS_ID_TRANSITION,
            post(handlers::transition_action),
        )
        .route(handlers::routes::LEASES, post(handlers::lease_acquire))
        .route(handlers::routes::LEASES_RENEW, post(handlers::lease_renew))
        .route(
            handlers::routes::LEASES_RELEASE,
            post(handlers::lease_release),
        )
        .route(handlers::routes::LEASES_ID, get(handlers::lease_get))
        .route(handlers::routes::SIGNALS, post(handlers::send_signal))
        .route(
            handlers::routes::CHECKPOINTS_ID_RESOLVE,
            post(handlers::resolve_checkpoint),
        )
        .route(handlers::routes::MEMORIES_BULK, post(handlers::bulk_create))
        .route(handlers::routes::MEMORIES_ID, get(handlers::get_memory))
        .route(handlers::routes::MEMORIES_ID, put(handlers::update_memory))
        .route(
            handlers::routes::MEMORIES_ID,
            delete(handlers::delete_memory),
        )
        .route(
            handlers::routes::MEMORIES_ID_PROMOTE,
            post(handlers::promote_memory),
        )
        .route(
            handlers::routes::MEMORIES_ID_CORROBORATE,
            post(handlers::corroborate_memory),
        )
        // v1.1.0 (#10765, #10806) — CV-B2 typed/tensor payload sidecar,
        // D7 skill outcome recording, CV-B6 forward-only v3 skill rollback,
        // and D11/D12 sovereign verification surfaces.
        .route(
            handlers::routes::MEMORIES_ID_PAYLOAD,
            post(handlers::v110_surfaces::store_memory_payload_http),
        )
        .route(
            handlers::routes::MEMORIES_ID_PAYLOAD,
            get(handlers::v110_surfaces::get_memory_payload_http),
        )
        .route(
            handlers::routes::SKILLS_ID_OUTCOMES,
            post(handlers::v110_surfaces::record_skill_outcome_http),
        )
        .route(
            handlers::routes::SKILLS_ID_ROLLBACK,
            post(handlers::v110_surfaces::rollback_skill_v3_http),
        )
        .route(
            handlers::routes::SOVEREIGN_AGREEMENTS_VERIFY,
            post(handlers::v110_surfaces::verify_d11_agreement_http),
        )
        .route(
            handlers::routes::SOVEREIGN_ERASE_RECEIPTS_VERIFY,
            post(handlers::v110_surfaces::verify_d12_receipt_http),
        )
        .route(handlers::routes::CAPTURE_TURN, post(handlers::capture_turn))
        .route(handlers::routes::SEARCH, get(handlers::search_memories))
        .route(handlers::routes::RECALL, get(handlers::recall_memories_get))
        .route(
            handlers::routes::RECALL,
            post(handlers::recall_memories_post),
        )
        .route(handlers::routes::FORGET, post(handlers::forget_memories))
        .route(
            handlers::routes::CONSOLIDATE,
            post(handlers::consolidate_memories),
        )
        .route(
            handlers::routes::CONTRADICTIONS,
            get(handlers::detect_contradictions),
        )
        .route(
            handlers::routes::DETECT_CONTRADICTION,
            post(handlers::detect_contradiction_http::detect_contradiction_http),
        )
        .route(handlers::routes::AUTO_TAG, post(handlers::auto_tag_handler))
        .route(
            handlers::routes::EXPAND_QUERY,
            post(handlers::expand_query_handler),
        )
        .route(handlers::routes::TOOLS_LIST, get(handlers::tools_list))
        .route(
            handlers::routes::MEMORY_LOAD_FAMILY,
            post(handlers::load_family_handler),
        )
        .route(handlers::routes::LINKS, post(handlers::create_link))
        .route(
            handlers::routes::MEMORIES_RESOLVE,
            post(handlers::resolve_memory),
        )
        .route(handlers::routes::LINKS, delete(handlers::delete_link))
        .route(handlers::routes::LINKS_ID, get(handlers::get_links))
        .route(
            handlers::routes::MEMORIES_ID_LINEAGE,
            get(handlers::get_lineage),
        )
        .route(
            handlers::routes::NAMESPACES,
            get(handlers::get_namespace_standard_qs),
        )
        .route(
            handlers::routes::NAMESPACES,
            post(handlers::set_namespace_standard_qs),
        )
        .route(
            handlers::routes::NAMESPACES,
            delete(handlers::clear_namespace_standard_qs),
        )
        .route(
            handlers::routes::NAMESPACES_NS_STANDARD,
            post(handlers::set_namespace_standard),
        )
        .route(
            handlers::routes::NAMESPACES_NS_STANDARD,
            get(handlers::get_namespace_standard),
        )
        .route(
            handlers::routes::NAMESPACES_NS_STANDARD,
            delete(handlers::clear_namespace_standard),
        )
        .route(handlers::routes::TAXONOMY, get(handlers::get_taxonomy))
        .route(
            handlers::routes::CHECK_DUPLICATE,
            post(handlers::check_duplicate),
        )
        .route(handlers::routes::ENTITIES, post(handlers::entity_register))
        .route(
            handlers::routes::ENTITIES_BY_ALIAS,
            get(handlers::entity_get_by_alias),
        )
        .route(handlers::routes::KG_TIMELINE, get(handlers::kg_timeline))
        .route(
            handlers::routes::KG_INVALIDATE,
            post(handlers::kg_invalidate),
        )
        .route(handlers::routes::KG_QUERY, post(handlers::kg_query))
        .route(
            handlers::routes::KG_FIND_PATHS,
            post(handlers::kg_find_paths),
        )
        .route(handlers::routes::FIND_PATHS, post(handlers::kg_find_paths))
        .route(
            handlers::routes::LINKS_VERIFY,
            post(handlers::verify_link_handler),
        )
        .route(
            handlers::routes::LINKS_RAISE_ATTEST,
            post(handlers::raise_link_attest_handler),
        )
        .route(
            handlers::routes::QUOTA_STATUS,
            post(handlers::quota_status_handler),
        )
        .route(
            handlers::routes::ADMIN_QUARANTINE,
            get(handlers::list_quarantined),
        )
        .route(
            handlers::routes::ADMIN_QUARANTINE_ID_RELEASE,
            post(handlers::release_quarantined),
        )
        .route(
            handlers::routes::ADMIN_QUARANTINE_SUBTREE,
            post(handlers::release_quarantined_subtree),
        )
        .route(handlers::routes::STATS, get(handlers::get_stats))
        .route(handlers::routes::COST, get(handlers::get_cost))
        .route(handlers::routes::GC, post(handlers::run_gc))
        .route(handlers::routes::EXPORT, get(handlers::export_memories))
        .route(handlers::routes::IMPORT, post(handlers::import_memories))
        .route(handlers::routes::ARCHIVE, get(handlers::list_archive))
        .route(handlers::routes::ARCHIVE, post(handlers::archive_by_ids))
        .route(handlers::routes::ARCHIVE, delete(handlers::purge_archive))
        .route(
            handlers::routes::ARCHIVE_ID_RESTORE,
            post(handlers::restore_archive),
        )
        .route(
            handlers::routes::ARCHIVE_STATS,
            get(handlers::archive_stats),
        )
        .route(handlers::routes::AGENTS, get(handlers::list_agents))
        .route(handlers::routes::AGENTS, post(handlers::register_agent))
        .route(
            handlers::routes::AGENTS_ID_PUBKEY,
            axum::routing::put(handlers::bind_agent_pubkey),
        )
        .route(
            handlers::routes::AGENTS_ID_PUBKEY_CHALLENGE,
            post(handlers::bind_agent_pubkey_challenge),
        )
        .route(
            handlers::routes::AGENTS_ID_API_KEY,
            post(handlers::agent_api_key::mint_agent_api_key),
        )
        .route(
            handlers::routes::AGENTS_ID_API_KEY_REVOKE,
            post(handlers::agent_api_key::revoke_agent_api_key),
        )
        .route(handlers::routes::PENDING, get(handlers::list_pending))
        .route(
            handlers::routes::PENDING_ID_APPROVE,
            post(handlers::approve_pending),
        )
        .route(
            handlers::routes::PENDING_ID_REJECT,
            post(handlers::reject_pending),
        )
        .route(
            handlers::routes::APPROVALS_PENDING_ID,
            post(handlers::approval_decide),
        )
        .route(
            handlers::routes::APPROVALS_STREAM,
            get(handlers::approvals_sse),
        )
        .route(handlers::routes::SYNC_PUSH, post(handlers::sync_push))
        .route(handlers::routes::SYNC_SINCE, get(handlers::sync_since))
        .route(
            handlers::routes::CAPABILITIES,
            get(handlers::get_capabilities),
        )
        .route(handlers::routes::NOTIFY, post(handlers::notify))
        .route(handlers::routes::A2A, post(handlers::a2a_rpc))
        .route(handlers::routes::A2A_STREAM, get(handlers::a2a_stream_sse))
        .route(handlers::routes::AGENT_CARD, get(handlers::agent_card))
        .route(handlers::routes::INBOX, get(handlers::get_inbox))
        .route(handlers::routes::INBOX_STREAM, get(handlers::inbox_sse))
        .route(handlers::routes::SUBSCRIPTIONS, post(handlers::subscribe))
        .route(
            handlers::routes::SUBSCRIPTIONS,
            delete(handlers::unsubscribe),
        )
        .route(
            handlers::routes::SUBSCRIPTIONS,
            get(handlers::list_subscriptions),
        )
        .route(
            handlers::routes::SESSION_START,
            post(handlers::session_start),
        )
        .route(
            handlers::routes::SKILL_REGISTER,
            post(handlers::skill_register_route),
        )
        .route(
            handlers::routes::SKILL_LIST,
            get(handlers::skill_list_route),
        )
        .route(
            handlers::routes::SKILL_ID,
            get(handlers::skill_get_route).delete(handlers::skill_delete_route),
        )
        .route(
            handlers::routes::SKILL_ID_RESOURCE,
            get(handlers::skill_resource_route),
        )
        .route(
            handlers::routes::SKILL_ID_EXPORT,
            post(handlers::skill_export_route),
        )
        .route(
            handlers::routes::SKILL_ID_PROMOTE,
            post(handlers::skill_promote_route),
        )
        .route(
            handlers::routes::SKILL_ID_COMPOSE,
            post(handlers::skill_compose_route),
        )
        .route(
            handlers::routes::SKILL_ID_RETIRE,
            post(handlers::skill_retire_route),
        )
        .route(handlers::routes::SHARE, post(handlers::share_memory))
        .route(
            handlers::routes::MEMORY_SMART_LOAD,
            post(handlers::route_1111::handle_smart_load_http),
        )
        .route(
            handlers::routes::MEMORY_REFLECT,
            post(handlers::route_1111::handle_reflect_http),
        )
        .route(
            handlers::routes::MEMORY_RECALL_OBSERVATIONS,
            post(handlers::route_1111::handle_recall_observations_http),
        )
        .route(
            handlers::routes::MEMORY_REFLECTION_ORIGIN,
            post(handlers::route_1111::handle_reflection_origin_http),
        )
        .route(
            handlers::routes::MEMORY_DEPENDENTS_OF_INVALIDATED,
            post(handlers::route_1111::handle_dependents_of_invalidated_http),
        )
        .route(
            handlers::routes::MEMORY_EXPORT_REFLECTION,
            post(handlers::route_1111::handle_export_reflection_http),
        )
        .route(
            handlers::routes::MEMORY_ATOMISE,
            post(handlers::route_1111::handle_atomise_http),
        )
        .route(
            handlers::routes::MEMORY_CALIBRATE_CONFIDENCE,
            post(handlers::route_1111::handle_calibrate_confidence_http),
        )
        .route(
            handlers::routes::MEMORY_SWARM_REWIND,
            post(handlers::swarm_rewind_http::handle_swarm_rewind_http),
        )
        .route(
            handlers::routes::ADMIN_RECORD_STOP,
            post(handlers::record_stop_http::handle_record_stop_http)
                .get(handlers::record_stop_http::handle_record_stop_status_http),
        )
        .route(
            handlers::routes::MEMORY_VERIFY,
            post(handlers::route_1111::handle_verify_http),
        )
        .route(
            handlers::routes::MEMORY_REPLAY,
            post(handlers::route_1111::handle_replay_http),
        )
        .route(
            handlers::routes::MEMORY_SUBSCRIPTION_REPLAY,
            post(handlers::route_1111::handle_subscription_replay_http),
        )
        .route(
            handlers::routes::MEMORY_SUBSCRIPTION_DLQ_LIST,
            post(handlers::route_1111::handle_subscription_dlq_list_http),
        )
        .route(
            handlers::routes::MEMORY_RULE_LIST,
            post(handlers::route_1111::handle_rule_list_http),
        )
        .route(
            handlers::routes::MEMORY_CHECK_AGENT_ACTION,
            post(handlers::route_1111::handle_check_agent_action_http),
        )
        // #10830 (`SEC-P1-5` + `PERF-P1-1`) — central read-freeze middleware.
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            handlers::record_stop_http::record_stop_read_freeze_layer,
        ))
        // v1.0.0 #3549 — THE HTTP caller-authority chokepoint.
        .layer(axum::middleware::from_fn_with_state(
            handlers::authority::AuthorityLayerState {
                app: app_state.clone(),
            },
            handlers::authority::authority_layer,
        ))
        .layer(axum::middleware::from_fn_with_state(
            api_key_state,
            handlers::api_key_auth,
        ))
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            postgres_route_gate_layer,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(http_diagnostic_span))
        .layer(DefaultBodyLimit::max(HTTP_BODY_LIMIT_BYTES))
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(CorsLayer::new())
        .layer(axum::middleware::from_fn(
            handlers::ack_barrier::ack_barrier_layer,
        ))
        .layer(timeout_layer)
        .layer(http_red_layer)
        .with_state(app_state);

    compose_admission_control(router, max_inflight_requests()).layer(
        axum::middleware::from_fn_with_state(monitoring_state, handlers::monitoring::access),
    )
}

/// Route label recorded on the HTTP diagnostic span when the request matched
/// no registered route (it reached the router fallback).
pub const HTTP_SPAN_UNMATCHED_ROUTE: &str = "<unmatched>";

/// Tracing target of the HTTP diagnostic span.
pub const HTTP_SPAN_TARGET: &str = "tower_http::trace::make_span";

/// Build the per-request diagnostic span for the HTTP router (#3649).
fn http_diagnostic_span(request: &axum::extract::Request) -> tracing::Span {
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or(
            HTTP_SPAN_UNMATCHED_ROUTE,
            axum::extract::MatchedPath::as_str,
        );
    tracing::debug_span!(
        target: HTTP_SPAN_TARGET,
        "request",
        method = %request.method(),
        route,
        version = ?request.version(),
    )
}

struct AdmissionInflightGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AdmissionInflightGuard {
    fn new(permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        metrics::registry().admission_inflight.inc();
        Self { _permit: permit }
    }
}

impl Drop for AdmissionInflightGuard {
    fn drop(&mut self) {
        metrics::registry().admission_inflight.dec();
    }
}

fn compose_admission_control(router: axum::Router, cap: usize) -> axum::Router {
    if cap == 0 {
        return router;
    }
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(cap));
    let warn_sampler = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let semaphore = std::sync::Arc::clone(&semaphore);
            let warn_sampler = std::sync::Arc::clone(&warn_sampler);
            async move {
                use axum::response::IntoResponse;
                let path = req.uri().path();
                if handlers::monitoring::is_health_path(path)
                    || path == handlers::routes::HEALTH
                    || path == handlers::routes::METRICS
                    || path == handlers::routes::METRICS_BARE
                {
                    return next.run(req).await;
                }
                match semaphore.try_acquire_owned() {
                    Ok(permit) => {
                        let _guard = AdmissionInflightGuard::new(permit);
                        next.run(req).await
                    }
                    Err(_) => {
                        metrics::registry().admission_shed_total.inc();
                        let n = warn_sampler.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n.is_multiple_of(ADMISSION_WARN_SAMPLE) {
                            tracing::warn!(
                                max_inflight = cap,
                                "admission control: in-flight request cap reached \
                                 — shedding request with 503 (log sampled 1/{ADMISSION_WARN_SAMPLE})"
                            );
                        }
                        (
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                            [("Retry-After", "1")],
                            axum::Json(serde_json::json!({
                                "error": "server_overloaded",
                                "code": "OVERLOADED",
                                "max_inflight": cap,
                            })),
                        )
                            .into_response()
                    }
                }
            }
        },
    ))
}

#[cfg(feature = "sal")]
async fn postgres_route_gate_layer(
    state: axum::extract::State<handlers::AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    handlers::postgres_route_gate(state, req, next).await
}

#[cfg(not(feature = "sal"))]
async fn postgres_route_gate_layer(
    _state: axum::extract::State<handlers::AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    next.run(req).await
}

// ---------------------------------------------------------------------------
// #1733 (Pillar-4 4.A) — HTTP admission-control tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod admission_control_1733_tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::Body,
        extract::State,
        http::{Request, StatusCode},
        routing::get,
    };
    use tokio::sync::Semaphore;
    use tower::ServiceExt as _;

    type Gate = (Arc<Semaphore>, Arc<Semaphore>);

    fn admission_router(cap: usize, entered: Arc<Semaphore>, release: Arc<Semaphore>) -> Router {
        async fn slow(State((entered, release)): State<Gate>) -> StatusCode {
            entered.add_permits(1);
            release
                .acquire()
                .await
                .expect("release sem closed")
                .forget();
            StatusCode::OK
        }
        async fn health() -> StatusCode {
            StatusCode::OK
        }
        let inner = Router::new()
            .route("/slow", get(slow))
            .route(crate::routes::HEALTH, get(health))
            .with_state((entered, release));
        super::compose_admission_control(inner, cap)
    }

    fn get_req(path: &str) -> Request<Body> {
        Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("build request")
    }

    async fn await_entered(entered: &Arc<Semaphore>) {
        entered
            .acquire()
            .await
            .expect("entered sem closed")
            .forget();
    }

    #[tokio::test]
    async fn second_request_over_cap_is_shed_with_typed_503() {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let app = admission_router(1, entered.clone(), release.clone());

        let app1 = app.clone();
        let h1 = tokio::spawn(async move { app1.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await;

        let resp2 = app.clone().oneshot(get_req("/slow")).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp2.headers().get("Retry-After").unwrap(),
            "1",
            "shed response must carry Retry-After",
        );
        let bytes = axum::body::to_bytes(resp2.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "server_overloaded");
        assert_eq!(v["code"], "OVERLOADED");
        assert_eq!(v["max_inflight"], 1);

        release.add_permits(1);
        assert_eq!(h1.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn health_is_exempt_even_when_cap_is_saturated() {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let app = admission_router(1, entered.clone(), release.clone());

        let app1 = app.clone();
        let h1 = tokio::spawn(async move { app1.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await;

        let health = app
            .clone()
            .oneshot(get_req(crate::routes::HEALTH))
            .await
            .unwrap();
        assert_eq!(
            health.status(),
            StatusCode::OK,
            "/health must be exempt from admission control",
        );

        release.add_permits(1);
        assert_eq!(h1.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cap_zero_disables_admission_control() {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let app = admission_router(0, entered.clone(), release.clone());

        let app1 = app.clone();
        let h1 = tokio::spawn(async move { app1.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await;

        let app2 = app.clone();
        let h2 = tokio::spawn(async move { app2.oneshot(get_req("/slow")).await.unwrap() });
        await_entered(&entered).await;

        release.add_permits(2);
        assert_eq!(h1.await.unwrap().status(), StatusCode::OK);
        assert_eq!(h2.await.unwrap().status(), StatusCode::OK);
    }
}

// ---------------------------------------------------------------------------
// H7 (v0.7.0 round-2) — per-request HTTP timeout tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod h7_timeout_tests {
    use std::time::Duration;

    use axum::{Router, body::Body, http::Request, response::IntoResponse, routing::post};
    use tower::ServiceExt as _;

    fn timeout_router(timeout: Duration, handler_sleep: Duration) -> Router {
        async fn slow_handler(_body: axum::body::Bytes) -> impl IntoResponse {
            axum::http::StatusCode::OK
        }
        let timeout_layer = axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| async move {
                match tokio::time::timeout(timeout, next.run(req)).await {
                    Ok(resp) => resp,
                    Err(_) => (
                        axum::http::StatusCode::GATEWAY_TIMEOUT,
                        axum::Json(serde_json::json!({"error": "request timed out"})),
                    )
                        .into_response(),
                }
            },
        );
        Router::new()
            .route(
                "/slow",
                post(move |_b: axum::body::Bytes| async move {
                    tokio::time::sleep(handler_sleep).await;
                    slow_handler(axum::body::Bytes::new()).await
                }),
            )
            .layer(timeout_layer)
    }

    #[tokio::test]
    async fn slow_handler_returns_504_when_timeout_fires() {
        let router = timeout_router(Duration::from_millis(50), Duration::from_millis(500));
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/slow")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            resp.status() == axum::http::StatusCode::GATEWAY_TIMEOUT
                || resp.status() == axum::http::StatusCode::REQUEST_TIMEOUT
                || resp.status() == axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "expected a timeout-style response code, got {}",
            resp.status()
        );
    }

    #[tokio::test]
    async fn fast_handler_passes_through_when_timeout_does_not_fire() {
        let router = timeout_router(Duration::from_secs(1), Duration::from_millis(10));
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/slow")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }
}
