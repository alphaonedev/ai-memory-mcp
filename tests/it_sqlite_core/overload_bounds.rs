// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//! Campaign P: exercise the production router, not a copy of its middleware.
//! Opt in with `cargo test --release --test overload_bounds -- --ignored`.

use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
use ai_memory::handlers::{ApiKeyState, AppState, Db, StorageBackend};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tower::ServiceExt as _;

#[allow(unused_imports)]
use crate::common;

const CAP: usize = 4;
const CLIENTS: usize = 64;
const TIMEOUT: Duration = Duration::from_secs(5);
const WATCHDOG: Duration = Duration::from_secs(30);
const AGENT: &str = "ai:campaign-p-7028";

/// A body that signals actual handler entry, then waits for the router timeout.
struct SlowBody(Option<Arc<Semaphore>>);

impl futures_core::Stream for SlowBody {
    type Item = Result<axum::body::Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(entered) = self.0.take() {
            entered.add_permits(1);
        }
        Poll::Pending
    }
}

fn request(body: Body) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/recall")
        .header("content-type", "application/json")
        .header("x-agent-id", AGENT)
        .body(body)
        .expect("request")
}

#[tokio::test]
#[ignore = "explicit campaign P release-build gate"]
async fn bounded_admission_timeout_body_and_permit_recovery_7028() {
    tokio::time::timeout(WATCHDOG, exercise())
        .await
        .expect("campaign watchdog");
}

async fn exercise() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/overload");
    std::fs::create_dir_all(&root).expect("scratch root");
    let dir = tempfile::Builder::new()
        .prefix("bounds-")
        .tempdir_in(&root)
        .expect("scratch db");
    let app = sqlite_app_state(&dir.path().join("bounds.db"));
    // Production boot resolves AI_MEMORY_MAX_INFLIGHT_REQUESTS into this setter.
    // No process environment mutation in an async test (CONCURRENCY-20).
    ai_memory::set_max_inflight_requests(CAP);
    let router = ai_memory::build_router_with_timeout(ApiKeyState::default(), app, TIMEOUT);
    let entered = Arc::new(Semaphore::new(0));
    let before = ai_memory::metrics::registry().admission_shed_total.get();
    let mut admitted = tokio::task::JoinSet::new();
    for _ in 0..CAP {
        let app = router.clone();
        let body = Body::from_stream(SlowBody(Some(Arc::clone(&entered))));
        admitted.spawn(async move { app.oneshot(request(body)).await.expect("slow response") });
    }
    entered
        .acquire_many(u32::try_from(CAP).expect("small cap"))
        .await
        .expect("all four bodies entered")
        .forget();
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        i64::try_from(CAP).expect("small cap"),
        "#8625: admission_inflight gauge must reflect active permits during saturation"
    );
    let mut excess = tokio::task::JoinSet::new();
    for _ in CAP..CLIENTS {
        let app = router.clone();
        excess.spawn(async move {
            app.oneshot(request(Body::from("{}")))
                .await
                .expect("excess")
        });
    }
    while let Some(response) = excess.join_next().await {
        let response = response.expect("join excess");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "1");
        let bytes = axum::body::to_bytes(response.into_body(), ai_memory::HTTP_BODY_LIMIT_BYTES)
            .await
            .expect("bounded refusal");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("refusal JSON");
        assert_eq!(body["code"], "OVERLOADED");
        assert_eq!(body["max_inflight"], CAP);
    }
    while let Some(response) = admitted.join_next().await {
        assert_eq!(
            response.expect("join admitted").status(),
            StatusCode::GATEWAY_TIMEOUT
        );
    }
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        0,
        "#8625: admission_inflight must drain to 0 after timeouts"
    );
    let after = ai_memory::metrics::registry().admission_shed_total.get();
    assert_eq!(
        after - before,
        u64::try_from(CLIENTS - CAP).expect("small count")
    );
    let probe = router
        .clone()
        .oneshot(request(Body::from(r#"{"context":"campaign probe"}"#)))
        .await
        .expect("post-burst probe");
    assert_eq!(
        probe.status(),
        StatusCode::OK,
        "non-exempt route recovers after timeouts"
    );
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        0,
        "#8625: admission_inflight must drain to 0 after normal completion"
    );
    let body = Body::from(" ".repeat(ai_memory::HTTP_BODY_LIMIT_BYTES + 1));
    let response = router
        .oneshot(request(body))
        .await
        .expect("body limit response");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        ai_memory::metrics::registry().admission_shed_total.get(),
        after
    );
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        0,
        "#8625: admission_inflight must drain to 0 after 413 body refusal"
    );
}

/// #8625 — pin `ai_memory_admission_inflight` RAII release on normal
/// completion and explicit future cancellation (runs in default CI too).
#[tokio::test]
async fn admission_inflight_gauge_drains_on_normal_and_cancel_8625() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/overload");
    std::fs::create_dir_all(&root).expect("scratch root");
    let dir = tempfile::Builder::new()
        .prefix("inflight-8625-")
        .tempdir_in(&root)
        .expect("scratch db");
    let app = sqlite_app_state(&dir.path().join("inflight.db"));
    ai_memory::set_max_inflight_requests(2);
    let router =
        ai_memory::build_router_with_timeout(ApiKeyState::default(), app, Duration::from_secs(30));
    let before = ai_memory::metrics::registry().admission_inflight.get();
    // Normal completion increments then returns to baseline.
    let ok = router
        .clone()
        .oneshot(request(Body::from(r#"{"context":"ok"}"#)))
        .await
        .expect("ok");
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        before,
        "normal completion must release inflight gauge"
    );
    // Cancellation: spawn a slow request, wait for entry, abort the task,
    // and assert RAII drop decrements the gauge back to baseline.
    let entered = Arc::new(Semaphore::new(0));
    let slow_body = Body::from_stream(SlowBody(Some(Arc::clone(&entered))));
    let task = tokio::spawn({
        let router = router.clone();
        async move { router.oneshot(request(slow_body)).await }
    });
    entered.acquire().await.expect("entered").forget();
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        before + 1,
        "in-flight request must hold +1 on admission_inflight"
    );
    task.abort();
    let _ = task.await;
    assert_eq!(
        ai_memory::metrics::registry().admission_inflight.get(),
        before,
        "cancelled request must release inflight gauge via RAII drop"
    );
}

/// #7028 Campaign P cell P3 — subscriber fan-out and webhook DLQ under
/// contention (#6054 family): dispatch semaphore cap holds, terminal failures
/// land in `subscription_dlq` without unbounded queue growth, and all permits
/// drain back to the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit campaign P3 release-build gate"]
async fn subscriber_fanout_and_webhook_dlq_contention_p3_7028() {
    use ai_memory::config::set_allow_loopback_webhooks;
    use ai_memory::subscriptions::{
        self, NewSubscription, dispatch_semaphore_available_permits,
        override_dispatch_concurrency_for_tests,
    };
    use common::tls_receiver::{Respond, TlsReceiver};

    const P3_BOUND: usize = 4;
    const P3_SUBSCRIBERS: usize = 12;

    let _ = override_dispatch_concurrency_for_tests(P3_BOUND);
    set_allow_loopback_webhooks(true);

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/overload");
    std::fs::create_dir_all(&root).expect("scratch root");
    let dir = tempfile::Builder::new()
        .prefix("p3-fanout-")
        .tempdir_in(&root)
        .expect("scratch p3 dir");
    let tls = common::tls_receiver::dispatch_tls(dir.path());
    // 400 is a terminal 4xx refusal: holds each worker 60 ms to create real
    // semaphore contention, then records straight into subscription_dlq.
    let server =
        TlsReceiver::start(tls, Respond::status(400).delay(Duration::from_millis(60))).await;
    let db_path = dir.path().join("p3.db");
    let conn = ai_memory::db::open(&db_path).expect("open p3 sqlite db");
    let receiver_url = format!("{}/hook", server.uri());
    let event_types = vec!["memory_delete".to_string()];
    for i in 0..P3_SUBSCRIBERS {
        let secret = format!("p3-secret-{i:04}-0123456789abcdef");
        subscriptions::insert(
            &conn,
            &NewSubscription {
                url: &receiver_url,
                events: "memory_delete",
                secret: Some(&secret),
                namespace_filter: Some("p3-contention"),
                agent_filter: None,
                created_by: None,
                event_types: Some(&event_types),
            },
        )
        .expect("insert p3 subscriber");
    }

    let bound = dispatch_semaphore_available_permits();
    let peak = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = tokio::spawn({
        let peak = Arc::clone(&peak);
        let done = Arc::clone(&done);
        async move {
            while !done.load(Ordering::Relaxed) {
                let avail = dispatch_semaphore_available_permits();
                let inflight = bound.saturating_sub(avail);
                peak.fetch_max(inflight, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    });

    subscriptions::dispatch_event(
        &conn,
        "memory_delete",
        "mem-p3-1",
        "p3-contention",
        Some("ai:p3-trigger"),
        &db_path,
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while dispatch_semaphore_available_permits() < bound
        || server.received_count().await < P3_SUBSCRIBERS
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "P3 fan-out did not drain within 60s (avail={}, bound={}, received={})",
            dispatch_semaphore_available_permits(),
            bound,
            server.received_count().await,
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    done.store(true, Ordering::Relaxed);
    let _ = sampler.await;

    let observed_peak = peak.load(Ordering::Relaxed);
    assert!(
        observed_peak <= bound,
        "P3 dispatch in-flight peak {observed_peak} exceeded semaphore bound {bound}"
    );
    assert_eq!(
        dispatch_semaphore_available_permits(),
        bound,
        "P3 dispatch semaphore permits did not drain back to {bound}"
    );
    let dlq_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM subscription_dlq", [], |r| r.get(0))
        .expect("count subscription_dlq");
    assert_eq!(
        usize::try_from(dlq_rows).expect("non-negative"),
        P3_SUBSCRIBERS,
        "every terminally refused delivery must land once in subscription_dlq"
    );
}

#[cfg_attr(
    not(feature = "sal"),
    expect(
        clippy::needless_pass_by_value,
        reason = "`SalStore` is a ZST without `sal`, but under `sal` its inner \
                  `Arc<dyn MemoryStore>` is MOVED into the struct literal below; \
                  one signature keeps both feature legs building identically."
    )
)]
fn app_state_with(db: Db, backend: StorageBackend, store: SalStore) -> AppState {
    let _ = &store;
    AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(RwLock::new(Some(Vec::new()))),
        storage_backend: backend,
        #[cfg(feature = "sal")]
        store: store.0,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: std::time::Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(Vec::new()),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    }
}

/// The SAL handle, present only under `feature = "sal"`. Wrapping it in a
/// newtype keeps `app_state_with`'s signature identical across feature legs
/// (the default-feature build has no `MemoryStore` trait at all).
#[cfg(feature = "sal")]
struct SalStore(Arc<dyn ai_memory::store::MemoryStore>);
#[cfg(not(feature = "sal"))]
struct SalStore(());

/// Build a sqlite-backed `AppState` over a real on-disk DB. Under `sal` the
/// `SqliteStore` is opened against the SAME file as `app.db`, so both views
/// see the same rows (exactly what `bootstrap_serve` does).
fn sqlite_app_state(path: &std::path::Path) -> AppState {
    let conn = ai_memory::db::open(path).expect("open sqlite fixture db");
    let db: Db = Arc::new(Mutex::new((
        conn,
        path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store = SalStore(Arc::new(
        ai_memory::store::sqlite::SqliteStore::open(path.to_path_buf()).expect("open SqliteStore"),
    ));
    #[cfg(not(feature = "sal"))]
    let store = SalStore(());
    app_state_with(db, StorageBackend::Sqlite, store)
}
