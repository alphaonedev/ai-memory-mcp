// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ai_memory_sdk::{
    AgentCard, AgentSigningKey, Client, LinkRequest, ListQuery, RecallRequest, SdkError,
    SearchQuery, SseConfig, SseEvent, StoreRequest, canonical_cbor_write, content_sha256,
    sign_agent_card_detached, verify_signature,
};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::stream;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

struct MockState {
    expected_pk: [u8; 32],
    last_headers: Mutex<Vec<(String, String)>>,
    last_sse_ids: Mutex<Vec<Option<String>>>,
    sse_attempt: AtomicUsize,
    sub_attempt: AtomicUsize,
    card_payload: Mutex<AgentCard>,
    redirect_target: String,
    ssrf_hit: AtomicBool,
}

async fn spawn_router(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

fn record_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
        .collect()
}

async fn handle_store(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    *state.last_headers.lock().await = record_headers(&headers);
    if let Some(sig_b64) = body.get("signature").and_then(Value::as_str) {
        let agent_id = body["agent_id"].as_str().unwrap_or("");
        let ns = body["namespace"].as_str().unwrap_or("global");
        let title = body["title"].as_str().unwrap_or("");
        let kind = body["kind"].as_str().unwrap_or("observation");
        let ts = body["created_at"].as_str().unwrap_or("");
        let content = body["content"].as_str().unwrap_or("");
        let cbor = canonical_cbor_write(agent_id, ns, title, kind, ts, &content_sha256(content));
        let sig_bytes: [u8; 64] = STANDARD
            .decode(sig_b64)
            .expect("b64")
            .try_into()
            .expect("64 bytes");
        if verify_signature(&state.expected_pk, &cbor, &sig_bytes).is_err() {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "code": "ATTESTATION_FAILED", "message": "bad signature" })),
            )
                .into_response();
        }
    }
    Json(json!({
        "id": "mem-1",
        "namespace": body.get("namespace").and_then(Value::as_str).unwrap_or("global"),
        "title": body["title"],
        "agent_id": body.get("agent_id"),
        "version": 1
    }))
    .into_response()
}

async fn handle_get_memory(Path(id): Path<String>) -> Response {
    if id == "missing" {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "code": "NOT_FOUND", "message": "memory not found" })),
        )
            .into_response();
    }
    if id == "empty-err" {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if id == "plain-err" {
        return (StatusCode::BAD_GATEWAY, "upstream down").into_response();
    }
    Json(json!({ "id": id, "title": "t", "content": "c", "namespace": "global" })).into_response()
}

async fn handle_list() -> Json<Value> {
    Json(json!({
        "memories": [{ "id": "mem-1", "title": "t", "content": "c", "namespace": "global" }],
        "total": 1
    }))
}

async fn handle_recall(Json(body): Json<Value>) -> Json<Value> {
    Json(json!({
        "results": [{ "id": "mem-1", "query": body["query"] }],
        "format": body.get("format"),
        "truncated": false
    }))
}

async fn handle_search() -> Json<Value> {
    Json(json!({
        "results": [{ "id": "mem-1", "title": "match", "content": "c", "namespace": "global" }]
    }))
}

async fn handle_links(Path(id): Path<String>) -> Json<Value> {
    Json(json!([{ "source_id": id, "target_id": "mem-2", "relation": "supports", "weight": 1.0 }]))
}

async fn handle_create_link(Json(body): Json<Value>) -> Json<Value> {
    Json(json!({
        "source_id": body["source_id"],
        "target_id": body["target_id"],
        "relation": body["relation"],
        "weight": body.get("weight")
    }))
}

async fn handle_stats() -> Json<Value> {
    Json(json!({ "total_memories": 42 }))
}

async fn handle_capabilities() -> Json<Value> {
    Json(json!({ "version": "1.1.0", "storage_backend": "sqlite", "schema_version": 109 }))
}

async fn handle_redirect(State(state): State<Arc<MockState>>) -> Response {
    (
        StatusCode::FOUND,
        [(
            "location",
            format!("{}/metadata?token=top-secret", state.redirect_target),
        )],
    )
        .into_response()
}

async fn handle_agent_card(State(state): State<Arc<MockState>>) -> Json<AgentCard> {
    Json(state.card_payload.lock().await.clone())
}

async fn handle_a2a_rpc(
    State(state): State<Arc<MockState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    *state.last_headers.lock().await = record_headers(&headers);
    let method = body["method"].as_str().unwrap_or("");
    let id = body["id"].clone();
    match method {
        "SendMessage" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "task": { "id": "task-1" } }
        }))
        .into_response(),
        "GetTask" | "CancelTask" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "id": body["params"]["id"].as_str().unwrap_or("task-1"),
                "contextId": "ctx-1"
            }
        }))
        .into_response(),
        "ListTasks" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tasks": [{ "id": "task-1" }] }
        }))
        .into_response(),
        "GetExtendedAgentCard" => {
            let card = state.card_payload.lock().await.clone();
            Json(json!({ "jsonrpc": "2.0", "id": id, "result": card })).into_response()
        }
        "SubscribeToTask" => {
            let attempt = state.sub_attempt.fetch_add(1, Ordering::SeqCst);
            let last_id = headers
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            state.last_sse_ids.lock().await.push(last_id);
            let events: Vec<Result<Event, std::convert::Infallible>> = if attempt == 0 {
                vec![Ok(Event::default()
                    .id("10")
                    .data("{\"state\":\"working\"}"))]
            } else {
                vec![Ok(Event::default()
                    .id("11")
                    .data("{\"state\":\"completed\"}"))]
            };
            Sse::new(stream::iter(events))
                .keep_alive(KeepAlive::default())
                .into_response()
        }
        "BadVersion" => Json(json!({ "jsonrpc": "1.0", "id": id, "result": {} })).into_response(),
        "EmptyResult" => Json(json!({ "jsonrpc": "2.0", "id": id })).into_response(),
        _ => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": "method not found" }
        }))
        .into_response(),
    }
}

async fn handle_sse(State(state): State<Arc<MockState>>, headers: HeaderMap) -> Response {
    let attempt = state.sse_attempt.fetch_add(1, Ordering::SeqCst);
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    state.last_sse_ids.lock().await.push(last_id);

    let events: Vec<Result<Event, std::convert::Infallible>> = match attempt {
        0 => vec![
            Ok(Event::default().id("1").event("task").data("one")),
            Ok(Event::default().id("2").event("task").data("two")),
        ],
        1 => vec![
            Ok(Event::default()
                .id("50")
                .event("lagged")
                .data("{\"min_retained_seq\":50,\"requested_seq\":2}")),
            Ok(Event::default().id("51").event("task").data("fifty-one")),
        ],
        _ => Vec::new(),
    };
    Sse::new(stream::iter(events)).into_response()
}

async fn setup() -> (Arc<MockState>, String, AgentSigningKey) {
    let key = AgentSigningKey::from_seed([0x77; 32]);
    let ssrf_hit = Arc::new(AtomicBool::new(false));
    let ssrf_hit_clone = Arc::clone(&ssrf_hit);
    let redirect_target = spawn_router(Router::new().route(
        "/metadata",
        get(move || {
            ssrf_hit_clone.store(true, Ordering::SeqCst);
            async { "secret-metadata" }
        }),
    ))
    .await;

    let mut card = AgentCard {
        name: Some("mock-node".into()),
        description: None,
        version: Some("1.1.0".into()),
        capabilities: Some(json!({ "streaming": true })),
        supported_interfaces: Vec::new(),
        skills: Vec::new(),
        signatures: Vec::new(),
        extra: BTreeMap::new(),
    };
    let sig = sign_agent_card_detached(&card, "k1", &key).expect("sign card");
    card.signatures.push(sig);

    let state = Arc::new(MockState {
        expected_pk: key.verifying_key().to_bytes(),
        last_headers: Mutex::new(Vec::new()),
        last_sse_ids: Mutex::new(Vec::new()),
        sse_attempt: AtomicUsize::new(0),
        sub_attempt: AtomicUsize::new(0),
        card_payload: Mutex::new(card),
        redirect_target,
        ssrf_hit: AtomicBool::new(false),
    });
    let _ = ssrf_hit;

    let router = Router::new()
        .route("/api/v1/memories", post(handle_store).get(handle_list))
        .route("/api/v1/memories/{id}", get(handle_get_memory))
        .route("/api/v1/recall", post(handle_recall))
        .route("/api/v1/search", get(handle_search))
        .route("/api/v1/links/{id}", get(handle_links))
        .route("/api/v1/links", post(handle_create_link))
        .route("/api/v1/stats", get(handle_stats))
        .route("/api/v1/capabilities", get(handle_capabilities))
        .route("/redirect", get(handle_redirect))
        .route("/.well-known/agent-card.json", get(handle_agent_card))
        .route("/api/v1/a2a", post(handle_a2a_rpc))
        .route("/api/v1/a2a/stream", get(handle_sse))
        .with_state(Arc::clone(&state));
    let url = spawn_router(router).await;
    (state, url, key)
}

#[test]
fn builder_enforces_https_loopback_and_hygiene() {
    assert!(Client::builder("http://example.com").build().is_err());
    assert!(
        Client::builder("http://example.com")
            .allow_http_loopback(true)
            .build()
            .is_err()
    );
    assert!(Client::builder("http://127.0.0.1:8080").build().is_err());
    assert!(
        Client::builder("http://127.0.0.1:8080")
            .allow_http_loopback(true)
            .build()
            .is_ok()
    );
    assert!(
        Client::builder("http://localhost:8080")
            .allow_http_loopback(true)
            .build()
            .is_ok()
    );
    assert!(
        Client::builder("http://[::1]:8080")
            .allow_http_loopback(true)
            .build()
            .is_ok()
    );
    assert!(
        Client::builder("https://user:pass@example.com")
            .build()
            .is_err()
    );
    assert!(Client::builder("https://example.com?a=1").build().is_err());
    assert!(Client::builder("ftp://example.com").build().is_err());
    assert!(
        Client::builder("https://example.com")
            .api_key("  ")
            .build()
            .is_err()
    );
    assert!(
        Client::builder("https://example.com")
            .bearer_token("")
            .build()
            .is_err()
    );
    assert!(
        Client::builder("https://example.com")
            .ca_cert_pem(b"not-a-pem")
            .build()
            .is_err()
    );
    assert!(
        Client::builder("https://example.com")
            .client_identity_pem(b"not-a-pem")
            .build()
            .is_err()
    );
    assert!(
        Client::builder("https://example.com")
            .default_header("bad header", "v")
            .is_err()
    );

    let builder = Client::builder("https://example.com")
        .api_key("secret-api-key")
        .bearer_token("secret-bearer")
        .agent_id("ai:demo")
        .timeout(Duration::from_secs(5))
        .default_header("x-custom", "1")
        .expect("hdr");
    let b_dbg = format!("{builder:?}");
    assert!(!b_dbg.contains("secret-api-key"));
    assert!(!b_dbg.contains("secret-bearer"));
    let client = builder.build().expect("https client");
    let c_dbg = format!("{client:?}");
    assert!(!c_dbg.contains("secret-api-key"));
    assert!(!c_dbg.contains("secret-bearer"));
    assert_eq!(client.base_url().as_str(), "https://example.com/");
}

#[tokio::test]
async fn memory_apis_auth_errors_and_ssrf_redirect_refusal() {
    let (state, url, key) = setup().await;
    let client = Client::builder(&url)
        .allow_http_loopback(true)
        .api_key("k-secret")
        .bearer_token("b-secret")
        .agent_id("ai:sdk@example")
        .default_header("x-trace", "t1")
        .expect("hdr")
        .build()
        .expect("client");

    // Signed store verifies Ed25519 CBOR signature server-side.
    let resp = client
        .store(
            &StoreRequest {
                title: "decision".into(),
                content: "use rustls".into(),
                namespace: Some("team/alpha".into()),
                kind: Some("decision".into()),
                ..Default::default()
            },
            Some(&key),
        )
        .await
        .expect("signed store");
    assert_eq!(resp.id, "mem-1");

    let headers = state.last_headers.lock().await.clone();
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-api-key" && v == "k-secret")
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer b-secret")
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "x-agent-id" && v == "ai:sdk@example")
    );
    assert!(headers.iter().any(|(k, v)| k == "x-trace" && v == "t1"));

    // Mutual-exclusion and validation errors on store.
    assert!(
        client
            .store(
                &StoreRequest {
                    title: "x".into(),
                    content: "y".into(),
                    signature: Some("AAAA".into()),
                    ..Default::default()
                },
                Some(&key),
            )
            .await
            .is_err()
    );
    assert!(
        client
            .store(
                &StoreRequest {
                    title: "x".into(),
                    content: "y".into(),
                    signature: Some("AAAA".into()),
                    ..Default::default()
                },
                None,
            )
            .await
            .is_err()
    );
    let anon = Client::builder(&url)
        .allow_http_loopback(true)
        .build()
        .expect("anon");
    assert!(
        anon.store(
            &StoreRequest {
                title: "x".into(),
                content: "y".into(),
                ..Default::default()
            },
            Some(&key),
        )
        .await
        .is_err()
    );

    // Pre-computed valid signature passes with non-canonical timestamp.
    let cbor = canonical_cbor_write(
        "ai:sdk@example",
        "global",
        "pre",
        "observation",
        "2026-07-28T12:00:00+00:00",
        &content_sha256("body"),
    );
    let pre = client
        .store(
            &StoreRequest {
                title: "pre".into(),
                content: "body".into(),
                signature: Some(key.sign_base64(&cbor)),
                created_at: Some("2026-07-28T12:00:00Z".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("pre-signed store");
    assert_eq!(pre.id, "mem-1");

    // All remaining Memory APIs.
    let rec = client
        .recall(&RecallRequest {
            query: "rustls".into(),
            format: Some("toon_compact".into()),
            min_score: Some(0.2),
            ..Default::default()
        })
        .await
        .expect("recall");
    assert_eq!(rec.results.len(), 1);
    for bad in [f64::NAN, f64::INFINITY, -0.1, -0.0] {
        assert!(
            client
                .recall(&RecallRequest {
                    query: "q".into(),
                    min_score: Some(bad),
                    ..Default::default()
                })
                .await
                .is_err()
        );
    }

    assert_eq!(client.get("mem-1").await.expect("get").id, "mem-1");
    assert!(client.get("../secret").await.is_err());
    assert!(matches!(
        client.get("missing").await,
        Err(SdkError::Api { status: 404, .. })
    ));
    assert!(matches!(
        client.get("empty-err").await,
        Err(SdkError::Api { status: 500, .. })
    ));
    assert!(matches!(
        client.get("plain-err").await,
        Err(SdkError::Api { status: 502, .. })
    ));

    assert_eq!(
        client
            .search(&SearchQuery {
                query: "match".into(),
                namespace: Some("global".into()),
                limit: Some(5),
                tier: None,
            })
            .await
            .expect("search")
            .results
            .len(),
        1
    );
    assert_eq!(
        client
            .list(&ListQuery {
                namespace: Some("global".into()),
                limit: Some(10),
                ..Default::default()
            })
            .await
            .expect("list")
            .memories
            .len(),
        1
    );
    assert_eq!(client.links("mem-1").await.expect("links").len(), 1);
    assert_eq!(
        client
            .create_link(&LinkRequest {
                source_id: "mem-1".into(),
                target_id: "mem-2".into(),
                relation: "supports".into(),
                weight: Some(1.0),
            })
            .await
            .expect("create_link")
            .relation
            .as_deref(),
        Some("supports")
    );
    assert_eq!(
        client.stats().await.expect("stats").total_memories,
        Some(42)
    );
    assert_eq!(
        client
            .capabilities()
            .await
            .expect("capabilities")
            .schema_version,
        Some(109)
    );

    // SSRF redirect refusal: query string stripped from location, target never fetched.
    let err = client.get("unused").await.expect("sanity");
    let _ = err;
    let redir_err = client.a2a().rpc::<_, Value>("__unused__", json!({})).await;
    assert!(matches!(
        redir_err,
        Err(SdkError::JsonRpc { code: -32601, .. })
    ));

    // Use a separate listener router specifically to assert redirect refusal.
    let target_hit = Arc::new(AtomicBool::new(false));
    let target_hit_c = Arc::clone(&target_hit);
    let target_url = spawn_router(Router::new().route(
        "/latest/meta-data",
        get(move || {
            target_hit_c.store(true, Ordering::SeqCst);
            async { "IAM_CREDS" }
        }),
    ))
    .await;
    let redir_url = spawn_router(Router::new().route(
        "/api/v1/stats",
        get(move || {
            let loc = format!("{target_url}/latest/meta-data?secret=leak");
            async move { (StatusCode::FOUND, [("location", loc)]) }
        }),
    ))
    .await;
    let redir_client = Client::builder(&redir_url)
        .allow_http_loopback(true)
        .build()
        .expect("redir client");
    match redir_client.stats().await {
        Err(SdkError::RedirectRefused { status, location }) => {
            assert_eq!(status, 302);
            let loc = location.expect("location hint");
            assert!(!loc.contains("secret=leak"));
            assert!(loc.ends_with("/latest/meta-data"));
        }
        other => panic!("expected RedirectRefused, got {other:?}"),
    }
    assert!(!target_hit.load(Ordering::SeqCst));
    assert!(!state.ssrf_hit.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a2a_rpc_signed_agent_card_and_resumable_sse() {
    let (state, url, key) = setup().await;
    let client = Client::builder(&url)
        .allow_http_loopback(true)
        .bearer_token("a2a-tok")
        .build()
        .expect("client");
    let a2a = client.a2a().with_extensions(&["urn:ai-memory:ext:v1"]);

    let mut trusted = BTreeMap::new();
    trusted.insert("k1".into(), key.verifying_key().to_bytes());
    let (card, kids) = a2a
        .fetch_and_verify_agent_card(&trusted)
        .await
        .expect("verified agent card");
    assert_eq!(card.name.as_deref(), Some("mock-node"));
    assert_eq!(kids, vec!["k1"]);

    // Tampered card served over HTTP must be rejected fail-closed.
    state.card_payload.lock().await.name = Some("tampered".into());
    assert!(matches!(
        a2a.fetch_and_verify_agent_card(&trusted).await,
        Err(SdkError::AgentCard(_))
    ));

    // JSON-RPC 2.0 calls + A2A-Version / A2A-Extensions headers.
    let send = a2a
        .send_message(&json!({ "message": { "role": "user" } }))
        .await
        .expect("SendMessage");
    assert_eq!(send["task"]["id"], "task-1");
    let hdrs = state.last_headers.lock().await.clone();
    assert!(hdrs.iter().any(|(k, v)| k == "a2a-version" && v == "1.0"));
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "a2a-extensions" && v == "urn:ai-memory:ext:v1")
    );
    assert_eq!(
        a2a.get_task(&json!({ "id": "t-9" }))
            .await
            .expect("GetTask")
            .id,
        "t-9"
    );
    assert_eq!(
        a2a.list_tasks(&json!({})).await.expect("ListTasks")["tasks"][0]["id"],
        "task-1"
    );
    assert_eq!(
        a2a.cancel_task(&json!({ "id": "t-9" }))
            .await
            .expect("CancelTask")
            .id,
        "t-9"
    );
    assert_eq!(
        a2a.get_extended_agent_card()
            .await
            .expect("GetExtendedAgentCard")
            .name
            .as_deref(),
        Some("tampered")
    );
    assert!(matches!(
        a2a.rpc::<_, Value>("BadVersion", json!({})).await,
        Err(SdkError::JsonRpc { code: -32600, .. })
    ));
    assert!(matches!(
        a2a.rpc::<_, Value>("EmptyResult", json!({})).await,
        Err(SdkError::JsonRpc { code: -32603, .. })
    ));

    // Resumable GET /api/v1/a2a/stream with Last-Event-ID + lagged watermark.
    let mut stream = a2a
        .watch_stream(SseConfig {
            last_event_id: None,
            max_reconnects: 2,
            base_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            max_frame_bytes: 4096,
        })
        .await
        .expect("watch_stream");
    assert!(matches!(
        stream.next_event().await.expect("ev1"),
        Some(SseEvent::Message { seq: 1, .. })
    ));
    assert!(matches!(
        stream.next_event().await.expect("ev2"),
        Some(SseEvent::Message { seq: 2, .. })
    ));
    assert!(matches!(
        stream.next_event().await.expect("lagged"),
        Some(SseEvent::Lagged {
            min_retained_seq: 50,
            requested_seq: Some(2),
            ..
        })
    ));
    assert_eq!(stream.last_seq(), Some(50));
    assert!(matches!(
        stream.next_event().await.expect("ev51"),
        Some(SseEvent::Message { seq: 51, .. })
    ));
    assert_eq!(stream.last_seq(), Some(51));
    assert_eq!(stream.next_event().await.expect("eof"), None);

    let seen_ids = state.last_sse_ids.lock().await.clone();
    assert_eq!(seen_ids[0], None);
    assert_eq!(seen_ids[1].as_deref(), Some("2"));
    assert_eq!(seen_ids[2].as_deref(), Some("51"));

    // SubscribeToTask POST SSE reconnect sends Last-Event-ID: 10.
    state.last_sse_ids.lock().await.clear();
    let mut sub = a2a
        .subscribe_to_task(
            &json!({ "id": "task-1" }),
            SseConfig {
                last_event_id: None,
                max_reconnects: 1,
                base_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(10),
                max_frame_bytes: 4096,
            },
        )
        .await
        .expect("subscribe_to_task");
    assert!(matches!(
        sub.next_event().await.expect("sub1"),
        Some(SseEvent::Message { seq: 10, .. })
    ));
    assert!(matches!(
        sub.next_event().await.expect("sub2"),
        Some(SseEvent::Message { seq: 11, .. })
    ));
    assert_eq!(sub.next_event().await.expect("sub eof"), None);
    let sub_ids = state.last_sse_ids.lock().await.clone();
    assert_eq!(sub_ids[0], None);
    assert_eq!(sub_ids[1].as_deref(), Some("10"));
}
