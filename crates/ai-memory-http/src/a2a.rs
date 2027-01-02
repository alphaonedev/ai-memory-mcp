// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8444 - HTTP handlers for the Google Agent2Agent (A2A 1.0) standard
//! binding: the Agent Card and the ONE JSON-RPC 2.0 endpoint. Protocol shapes
//! live in [`crate::a2a`]; this module owns authentication, storage and
//! dispatch.
//!
//! # Posture P1 (strict, fail-closed)
//!
//! Both routes sit behind the existing [`super::api_key_auth`] middleware (no
//! exemption is added). On top of that, every JSON-RPC method requires a
//! credential-bound principal: the `x-api-key` is hashed and looked up in the
//! enrolled per-agent key registry, and the agent id found there is the ONLY
//! identity the binding uses. `X-Agent-Id` and every id inside the request body
//! are never consulted, so a remote caller cannot choose who its content is
//! attributed to. A shared-key-only or keyless caller has no credential-bound
//! principal and is refused with `401` on JSON-RPC methods.
//!
//! Tasks are owned by that principal; an unknown id and another caller's id
//! are the same `-32001` / `404`.

#[path = "a2a/store_ops.rs"]
mod store_ops;
#[path = "a2a/stream.rs"]
pub mod stream;
pub(crate) use store_ops::record_and_publish_delivery_event;
pub use stream::{a2a_stream_sse, publish_delivery_event, subscribe_delivery_events};
#[cfg(feature = "a2a-grpc")]
#[path = "a2a/grpc/mod.rs"]
pub mod grpc;

use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::AppState;
use crate::a2a::wire::{
    AgentSkill, CancelTaskRequest, GetTaskRequest, JsonRpcId, ListTasksRequest, ListTasksResponse,
    SendMessageResponse, TaskState,
};
use crate::a2a::{
    self, A2aAttestationError, A2aAttestationOutcome, A2aAttestationPolicy, A2aError,
    DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, Method, RpcRequest, SendInput, state,
};
use crate::storage::a2a_tasks::{A2aHistoryEntry, A2aTaskFilter, A2aTaskRow, A2aTaskUpdate};
#[cfg(feature = "sal")]
use store_ops::{is_postgres, store_failure};
use store_ops::{sqlite_failure, store_cas, store_get, store_insert, store_list, store_message};

type A2aResult<T> = Result<T, A2aError>;

/// Env flag forcing `required = true` for cross-org sovereign A2A attestation.
pub const ENV_A2A_CROSS_ORG_SOVEREIGN: &str = "AI_MEMORY_A2A_CROSS_ORG_SOVEREIGN";
/// Default per-second per-IP rate cap on the public `/.well-known/agent-card.json` route.
pub const PUBLIC_CARD_RATE_LIMIT_PER_SEC: u32 = 60;
/// Hard upper bound on tracked per-IP rate-limiter buckets to prevent memory exhaustion.
const MAX_CARD_RATE_BUCKETS: usize = 4096;

static PUBLIC_AGENT_CARD_ENABLED: ::std::sync::atomic::AtomicBool =
    ::std::sync::atomic::AtomicBool::new(true);

struct CardSigningState {
    kid: String,
    signing_key: ed25519_dalek::SigningKey,
}

struct CardPqSigningState {
    kid: String,
    keypair: std::sync::Arc<crate::identity::mldsa87::MlDsa87Keypair>,
}

type CardCacheEntry = (String, Option<String>, Option<String>, Value);

static CARD_SIGNING_KEY: OnceLock<RwLock<Option<CardSigningState>>> = OnceLock::new();
static CARD_PQ_SIGNING_KEY: OnceLock<RwLock<Option<CardPqSigningState>>> = OnceLock::new();
static CARD_CACHE: OnceLock<RwLock<Option<CardCacheEntry>>> = OnceLock::new();
static CARD_RATE_LIMITER: OnceLock<Mutex<std::collections::HashMap<String, (Instant, u32)>>> =
    OnceLock::new();
static ATTEST_KEYS: OnceLock<
    RwLock<std::collections::HashMap<(String, String), ed25519_dalek::VerifyingKey>>,
> = OnceLock::new();
static ATTEST_PQ_KEYS: OnceLock<RwLock<std::collections::HashMap<(String, String), Vec<u8>>>> =
    OnceLock::new();

fn card_signing_slot() -> &'static RwLock<Option<CardSigningState>> {
    CARD_SIGNING_KEY.get_or_init(|| RwLock::new(None))
}

fn card_pq_signing_slot() -> &'static RwLock<Option<CardPqSigningState>> {
    CARD_PQ_SIGNING_KEY.get_or_init(|| RwLock::new(None))
}

fn card_cache_slot() -> &'static RwLock<Option<CardCacheEntry>> {
    CARD_CACHE.get_or_init(|| RwLock::new(None))
}

fn attest_keys_slot()
-> &'static RwLock<std::collections::HashMap<(String, String), ed25519_dalek::VerifyingKey>> {
    ATTEST_KEYS.get_or_init(|| RwLock::new(std::collections::HashMap::new()))
}

fn attest_pq_keys_slot() -> &'static RwLock<std::collections::HashMap<(String, String), Vec<u8>>> {
    ATTEST_PQ_KEYS.get_or_init(|| RwLock::new(std::collections::HashMap::new()))
}

/// Toggle public `GET /.well-known/agent-card.json` (`[a2a].public_agent_card`).
/// When `false`, the route returns `404 Not Found`.
pub fn set_public_agent_card_enabled(enabled: bool) {
    PUBLIC_AGENT_CARD_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Whether public `GET /.well-known/agent-card.json` is enabled (default `true`).
#[must_use]
pub fn public_agent_card_enabled() -> bool {
    PUBLIC_AGENT_CARD_ENABLED.load(Ordering::Relaxed)
}

/// Install the enrolled daemon Ed25519 key used to JCS+JWS sign the public Agent Card.
pub fn set_agent_card_signing_key(kid: String, signing_key: ed25519_dalek::SigningKey) {
    if let Ok(mut guard) = card_signing_slot().write() {
        *guard = Some(CardSigningState { kid, signing_key });
    }
    if let Ok(mut cache) = card_cache_slot().write() {
        *cache = None;
    }
}

/// Install the enrolled daemon FIPS 204 ML-DSA-87 keypair used to attach a
/// post-quantum `alg = "ML-DSA-87"` detached JWS signature to the public Agent Card (`#10881`).
pub fn set_agent_card_pq_signing_key(
    kid: String,
    keypair: std::sync::Arc<crate::identity::mldsa87::MlDsa87Keypair>,
) {
    if let Ok(mut guard) = card_pq_signing_slot().write() {
        *guard = Some(CardPqSigningState { kid, keypair });
    }
    if let Ok(mut cache) = card_cache_slot().write() {
        *cache = None;
    }
}

/// Enroll a verifying key id bound strictly to `agent_id` for CV-A2 A2A attestation.
pub fn enroll_attestation_verifying_key(
    agent_id: String,
    kid: String,
    vk: ed25519_dalek::VerifyingKey,
) {
    if let Ok(mut guard) = attest_keys_slot().write() {
        guard.insert((agent_id, kid), vk);
    }
}

/// Enroll a raw 2,592-byte FIPS 204 ML-DSA-87 verifying key bound strictly to
/// `agent_id` and `kid` for PQC A2A attestation (`#10881`).
pub fn enroll_attestation_pq_verifying_key(agent_id: String, kid: String, pk: Vec<u8>) {
    if pk.len() == a2a::A2A_MLDSA87_PUBLIC_KEY_LEN
        && let Ok(mut guard) = attest_pq_keys_slot().write()
    {
        guard.insert((agent_id, kid), pk);
    }
}

pub(super) fn lookup_attestation_key(
    agent_id: &str,
    kid: &str,
) -> Option<ed25519_dalek::VerifyingKey> {
    attest_keys_slot()
        .read()
        .ok()
        .and_then(|g| g.get(&(agent_id.to_string(), kid.to_string())).copied())
}

pub(super) fn lookup_attestation_pq_key(agent_id: &str, kid: &str) -> Option<Vec<u8>> {
    attest_pq_keys_slot()
        .read()
        .ok()
        .and_then(|g| g.get(&(agent_id.to_string(), kid.to_string())).cloned())
}

/// Resolve the active CV-A2 attestation policy from `asi-hard` and cross-org flags.
#[must_use]
pub fn resolve_runtime_attestation_policy() -> A2aAttestationPolicy {
    let asi_hard = ai_memory_security::security_profile::is_asi_hard();
    let cross_org = std::env::var(ENV_A2A_CROSS_ORG_SOVEREIGN)
        .is_ok_and(|v| ai_memory_security::security_profile::is_truthy(&v));
    A2aAttestationPolicy::resolve(asi_hard, cross_org)
}

/// Resolve the active deployment minimum A2A signature suite from
/// `AI_MEMORY_SIGNATURE_SUITE` (`SuiteId`), giving A2A exact PQC parity with
/// `ai-memory v1.1.0` (`#10881`).
#[must_use]
pub fn resolve_runtime_min_attestation_suite() -> a2a::A2aAttestationSuite {
    match crate::identity::suite::active_signature_suite() {
        crate::identity::suite::SuiteId::Ed25519Sha256 => a2a::A2aAttestationSuite::Ed25519,
        crate::identity::suite::SuiteId::HybridEd25519MlDsa87 => {
            a2a::A2aAttestationSuite::HybridEd25519MlDsa87
        }
        crate::identity::suite::SuiteId::MlDsa87 => a2a::A2aAttestationSuite::MlDsa87,
        _ => a2a::A2aAttestationSuite::MlDsa87,
    }
}

/// Shared fail-closed inbound A2A attestation verifier used by both HTTP
/// JSON-RPC (`POST /api/v1/a2a`) and Tier 2 gRPC (`SendMessage`) (`#10881`).
pub(super) async fn verify_inbound_a2a_attestation(
    app: &AppState,
    agent: &str,
    raw_hdr: Option<&str>,
    payload: &[u8],
) -> Result<A2aAttestationOutcome, A2aAttestationError> {
    let env = a2a::parse_attestation_header(raw_hdr)?;
    let policy = resolve_runtime_attestation_policy();
    let min_suite = resolve_runtime_min_attestation_suite();
    let resolved_keys = match env.as_ref() {
        Some(parsed) => {
            match store_ops::resolve_a2a_attestation_keys(app, agent, &parsed.kid).await {
                Ok(keys) => keys,
                Err(e) => {
                    tracing::warn!(
                        target: "a2a",
                        agent_id = agent,
                        "a2a attestation key resolution failed closed: {}",
                        e.message
                    );
                    return Err(A2aAttestationError::UnknownKey);
                }
            }
        }
        None => None,
    };
    a2a::verify_request_attestation_pqc(
        policy,
        min_suite,
        agent,
        env.as_ref(),
        payload,
        |_, _| resolved_keys,
        |pk, msg, sig| crate::identity::mldsa87::verify_mldsa87(pk, msg, sig).is_ok(),
    )
}

/// Fail-closed boot check for CV-A2 A2A attestation policy.
///
/// # Errors
///
/// Returns [`A2aAttestationError::MissingVerifyingKeys`] under `asi-hard` or
/// cross-org sovereign mode when no verifying keys are enrolled.
pub fn validate_a2a_attestation_startup() -> Result<(), A2aAttestationError> {
    let policy = resolve_runtime_attestation_policy();
    let has_ed = attest_keys_slot().read().is_ok_and(|g| !g.is_empty());
    let has_pq = attest_pq_keys_slot().read().is_ok_and(|g| !g.is_empty());
    let has_keys = match resolve_runtime_min_attestation_suite() {
        a2a::A2aAttestationSuite::Ed25519 => has_ed || has_pq,
        a2a::A2aAttestationSuite::HybridEd25519MlDsa87 => has_ed && has_pq,
        a2a::A2aAttestationSuite::MlDsa87 => has_pq,
    };
    a2a::validate_startup_policy(policy, has_keys)
}

fn check_public_card_rate_limit(bucket: &str, limit_per_sec: u32) -> bool {
    let limiter = CARD_RATE_LIMITER.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let Ok(mut state) = limiter.lock() else {
        return false;
    };
    let now = Instant::now();
    let window = Duration::from_secs(1);
    if state.len() >= MAX_CARD_RATE_BUCKETS && !state.contains_key(bucket) {
        state.retain(|_, (started, _)| now.duration_since(*started) < window);
        if state.len() >= MAX_CARD_RATE_BUCKETS {
            // Bounded fail-closed cap when all buckets are active in the current 1s window.
            return false;
        }
    }
    let entry = state.entry(bucket.to_string()).or_insert((now, 0));
    if now.duration_since(entry.0) >= window {
        *entry = (now, 1);
        return true;
    }
    if entry.1 >= limit_per_sec {
        return false;
    }
    entry.1 = entry.1.saturating_add(1);
    true
}

fn version_header() -> (HeaderName, HeaderValue) {
    (
        HeaderName::from_static("a2a-version"),
        HeaderValue::from_static(a2a::A2A_PROTOCOL_VERSION),
    )
}

fn with_version(status: StatusCode, body: Value) -> Response {
    let (name, value) = version_header();
    (status, [(name, value)], Json(body)).into_response()
}

fn error_response(id: &JsonRpcId, err: &A2aError) -> Response {
    let status = StatusCode::from_u16(err.http_status).unwrap_or(StatusCode::BAD_REQUEST);
    with_version(status, a2a::error_envelope(id, err))
}

fn attestation_forbidden_response(err: &A2aAttestationError) -> Response {
    with_version(StatusCode::FORBIDDEN, json!({ "error": err.to_string() }))
}

/// The credential-bound principal of this request: the agent id enrolled for
/// the presented `x-api-key`. `None` for a shared-key or keyless caller.
pub(super) fn authenticated_agent(app: &AppState, headers: &HeaderMap) -> Option<String> {
    let token = headers.get(crate::HEADER_API_KEY)?.to_str().ok()?;
    let digest = super::identity_binding::api_key_sha256_hex(token);
    app.enrolled_agent_keys.snapshot().get(&digest).cloned()
}

fn unauthenticated_response() -> Response {
    with_version(
        StatusCode::UNAUTHORIZED,
        json!({"error": "a per-agent api key is required"}),
    )
}

fn build_public_card_json(base_url: &str) -> A2aResult<Value> {
    let sig_guard = card_signing_slot().read().ok();
    let pq_guard = card_pq_signing_slot().read().ok();
    let current_kid = sig_guard
        .as_ref()
        .and_then(|g| g.as_ref().map(|s| s.kid.clone()));
    let current_pq_kid = pq_guard
        .as_ref()
        .and_then(|g| g.as_ref().map(|s| s.kid.clone()));

    if let Ok(cache) = card_cache_slot().read()
        && let Some((cached_base, cached_kid, cached_pq_kid, cached_val)) = cache.as_ref()
        && cached_base == base_url
        && cached_kid == &current_kid
        && cached_pq_kid == &current_pq_kid
    {
        return Ok(cached_val.clone());
    }

    let mut card = a2a::public_agent_card(base_url).map_err(|e| {
        tracing::warn!(target: "a2a", "public agent card build failed: {e:?}");
        A2aError::internal()
    })?;
    if let Some(sign_state) = sig_guard.as_deref().and_then(Option::as_ref) {
        a2a::attach_agent_card_signature(&mut card, &sign_state.kid, &sign_state.signing_key)
            .map_err(|e| {
                tracing::warn!(target: "a2a", "public agent card EdDSA signing failed: {e}");
                A2aError::internal()
            })?;
    }
    if let Some(pq_state) = pq_guard.as_deref().and_then(Option::as_ref) {
        a2a::attach_agent_card_signature_mldsa87(&mut card, &pq_state.kid, |input| {
            pq_state.keypair.sign(input).map_err(|e| e.to_string())
        })
        .map_err(|e| {
            tracing::warn!(target: "a2a", "public agent card ML-DSA-87 signing failed: {e}");
            A2aError::internal()
        })?;
    }
    let val = a2a::to_value(&card)?;
    if let Ok(mut cache) = card_cache_slot().write() {
        *cache = Some((
            base_url.to_string(),
            current_kid,
            current_pq_kid,
            val.clone(),
        ));
    }
    Ok(val)
}

/// `GET /.well-known/agent-card.json` — leak-free public Agent Card (CV-A4 Option B).
///
/// * Returns `404` when `[a2a].public_agent_card = false`.
/// * Rate-limited (`429`) and cached in-memory.
/// * Signed with RFC 8785 JCS + detached JWS (`EdDSA`) when a daemon card
///   signing key is enrolled.
/// * Never consults `Host` or `X-Forwarded-Proto`.
pub async fn agent_card(State(_app): State<AppState>, req: axum::extract::Request) -> Response {
    if !public_agent_card_enabled() {
        return with_version(
            StatusCode::NOT_FOUND,
            json!({ "error": "public agent card disabled" }),
        );
    }
    let bucket = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map_or_else(|| "global".to_string(), |ci| ci.0.ip().to_string());
    if !check_public_card_rate_limit(&bucket, PUBLIC_CARD_RATE_LIMIT_PER_SEC) {
        return with_version(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": "agent card rate limit exceeded" }),
        );
    }
    match build_public_card_json(a2a::card_base_url()) {
        Ok(body) => {
            let mut resp = with_version(StatusCode::OK, body);
            resp.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            resp
        }
        Err(e) => error_response(&JsonRpcId::Null, &e),
    }
}

fn delivery_stream_skill() -> AgentSkill {
    AgentSkill {
        id: "delivery-stream".to_string(),
        name: "A2A delivery stream".to_string(),
        description: "Authenticated SSE push plane with Last-Event-ID cursor replay.".to_string(),
        tags: vec!["a2a".to_string(), "sse".to_string(), "stream".to_string()],
        examples: None,
        input_modes: None,
        output_modes: None,
        security_requirements: None,
    }
}

fn get_extended_agent_card() -> A2aResult<Value> {
    let card = a2a::extended_agent_card(a2a::card_base_url(), vec![delivery_stream_skill()])
        .map_err(|e| {
            tracing::warn!(target: "a2a", "extended agent card build failed: {e:?}");
            A2aError::internal()
        })?;
    a2a::to_value(&a2a::ExtendedAgentCardResponse { card })
}

/// `POST /api/v1/a2a` - the JSON-RPC 2.0 endpoint.
pub async fn a2a_rpc(State(app): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(agent) = authenticated_agent(&app, &headers) else {
        return unauthenticated_response();
    };
    if !is_json_content_type(&headers) {
        return error_response(&JsonRpcId::Null, &A2aError::content_type_not_supported());
    }
    let version = headers
        .get(a2a::HEADER_A2A_VERSION)
        .map(|v| v.to_str().unwrap_or("?"));
    if let Err(e) = a2a::check_version(version) {
        return error_response(&JsonRpcId::Null, &e);
    }
    let req = match a2a::parse_rpc(&body) {
        Ok(r) => r,
        Err((id, e)) => return error_response(&id, &e),
    };
    let method = match a2a::classify_method(&req.method) {
        Ok(m) => m,
        Err(e) => return error_response(&req.id, &e),
    };
    let attestation = if method == Method::SendMessage {
        let raw_hdr = match headers.get(a2a::HEADER_A2A_ATTESTATION) {
            None => None,
            Some(v) => match v.to_str() {
                Ok(s) => Some(s),
                Err(_) => return attestation_forbidden_response(&A2aAttestationError::Malformed),
            },
        };
        match verify_inbound_a2a_attestation(&app, &agent, raw_hdr, &body).await {
            Ok(outcome) => Some(outcome),
            Err(e) => return attestation_forbidden_response(&e),
        }
    } else {
        None
    };
    match dispatch(&app, &agent, method, &req, attestation.as_ref()).await {
        Ok(result) => with_version(StatusCode::OK, a2a::result_envelope(&req.id, result)),
        Err(e) => error_response(&req.id, &e),
    }
}

/// Whether the request declares a JSON media type: `application/json` or any
/// `+json` suffix type, parameters ignored, case-insensitive (conformance 270).
fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let essence = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    essence == crate::MIME_JSON || essence.ends_with("+json")
}

async fn dispatch(
    app: &AppState,
    agent: &str,
    method: Method,
    req: &RpcRequest,
    attestation: Option<&A2aAttestationOutcome>,
) -> A2aResult<Value> {
    match method {
        Method::SendMessage => send_message(app, agent, &req.params, attestation).await,
        Method::GetTask => get_task(app, agent, &req.params).await,
        Method::ListTasks => list_tasks(app, agent, &req.params).await,
        Method::CancelTask => cancel_task(app, agent, &req.params).await,
        Method::GetExtendedAgentCard => get_extended_agent_card(),
    }
}

fn checked_id(id: &str) -> A2aResult<()> {
    if id.is_empty() || id.len() > a2a::MAX_ID_LEN {
        return Err(A2aError::invalid_params("id is required"));
    }
    Ok(())
}

async fn get_task(app: &AppState, agent: &str, params: &Value) -> A2aResult<Value> {
    let req: GetTaskRequest = a2a::parse_params(params)?;
    checked_id(&req.id)?;
    let history_length = a2a::history_length(req.history_length)?;
    let row = store_get(app, agent, &req.id)
        .await?
        .ok_or_else(A2aError::task_not_found)?;
    let history = render_history(app, agent, &row, history_length).await?;
    a2a::to_value(&a2a::task_from_row(&row, history, true)?)
}

/// Render the task history for a response: the content-free entries are
/// windowed to `history_length`, and each entry's text is read from its inbox
/// memory through the normal memory read path. An entry whose memory is gone
/// (erased, deleted or garbage-collected) is skipped, so erasure removes the
/// content from every task view.
async fn render_history(
    app: &AppState,
    agent: &str,
    row: &A2aTaskRow,
    history_length: Option<usize>,
) -> A2aResult<Vec<crate::a2a::wire::Message>> {
    let entries = a2a::history_window(a2a::history_entries(row)?, history_length);
    let mut out = Vec::with_capacity(entries.len());
    for entry in &entries {
        if let Some(content) = read_memory_content(app, agent, &entry.memory_id).await? {
            out.push(a2a::message_from_entry(entry, &content));
        }
    }
    Ok(out)
}

/// The content of one inbox memory, `None` when it no longer exists.
async fn read_memory_content(
    app: &AppState,
    agent: &str,
    memory_id: &str,
) -> A2aResult<Option<String>> {
    #[cfg(feature = "sal")]
    if is_postgres(app) {
        let ctx = crate::store::CallerContext::for_agent(agent);
        return match app.store.get(&ctx, memory_id).await {
            Ok(mem) => Ok(Some(mem.content)),
            Err(crate::store::StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(store_failure(&e)),
        };
    }
    // The same caller-scoped visibility the PostgreSQL `store.get` applies: a
    // memory the caller can no longer read renders as absent on both backends.
    let memory_id_owned = memory_id.to_string();
    let mem = super::transport::flatten_db_op(
        super::read_pool::db_read_op(app.db.clone(), move |conn| {
            crate::db::get(conn, &memory_id_owned)
        })
        .await,
    )
    .map_err(|e| sqlite_failure(&e))?;
    Ok(mem
        .filter(|m| {
            m.lifecycle_state.is_recall_visible()
                && crate::visibility::is_readable_on_query(
                    m,
                    Some(agent),
                    Some(m.namespace.as_str()),
                )
        })
        .map(|m| m.content))
}

async fn cancel_task(app: &AppState, agent: &str, params: &Value) -> A2aResult<Value> {
    let req: CancelTaskRequest = a2a::parse_params(params)?;
    checked_id(&req.id)?;
    let id = req.id;
    let row = store_get(app, agent, &id)
        .await?
        .ok_or_else(A2aError::task_not_found)?;
    if state::is_terminal(&row.state) {
        return Err(A2aError::task_not_cancelable());
    }
    let update = A2aTaskUpdate {
        status_timestamp: a2a::now_timestamp(),
        ..A2aTaskUpdate::default()
    };
    let won = store_cas(
        app,
        agent,
        &id,
        &state::NON_TERMINAL,
        state::CANCELED,
        &update,
    )
    .await?;
    if !won {
        // Lost the compare-and-set: a concurrent completion (or cancel) made
        // the task terminal first.
        return Err(A2aError::task_not_cancelable());
    }
    current_task_value(app, agent, &id).await
}

/// The caller's task as the bare `Task` JSON (no history), for CancelTask.
async fn current_task_value(app: &AppState, agent: &str, id: &str) -> A2aResult<Value> {
    let row = store_get(app, agent, id)
        .await?
        .ok_or_else(A2aError::task_not_found)?;
    let history = render_history(app, agent, &row, None).await?;
    a2a::to_value(&a2a::task_from_row(&row, history, true)?)
}

async fn list_tasks(app: &AppState, agent: &str, params: &Value) -> A2aResult<Value> {
    let req: ListTasksRequest = a2a::parse_params(params)?;
    let page_size = match req.page_size {
        None => DEFAULT_PAGE_SIZE,
        // Below 1 is invalid; above the cap is clamped to `MAX_PAGE_SIZE`.
        Some(n) => usize::try_from(n)
            .ok()
            .filter(|n| *n >= 1)
            .map(|n| n.min(MAX_PAGE_SIZE))
            .ok_or_else(|| A2aError::invalid_params("pageSize must be at least 1"))?,
    };
    let offset = match req.page_token.as_deref() {
        None | Some("") => 0,
        Some(t) => t
            .parse::<usize>()
            .map_err(|_| A2aError::invalid_params("pageToken is invalid"))?,
    };
    // `TASK_STATE_UNSPECIFIED` is the proto default: no filter.
    let status = match req.status {
        None | Some(TaskState::Unspecified) => None,
        Some(s) => match a2a::to_value(&s)? {
            Value::String(text) => Some(text),
            _ => return Err(A2aError::internal()),
        },
    };
    let history_length = a2a::history_length(req.history_length)?;
    let include_artifacts = req.include_artifacts.unwrap_or(false);
    let filter = A2aTaskFilter {
        context_id: req.context_id,
        state: status,
        status_timestamp_after: req.status_timestamp_after.map(a2a::format_timestamp),
        offset,
        limit: page_size,
    };
    let page = store_list(app, agent, &filter).await?;
    let next = offset.saturating_add(page.rows.len());
    let next_token = if next < page.total && !page.rows.is_empty() {
        next.to_string()
    } else {
        String::new()
    };
    let mut tasks = Vec::with_capacity(page.rows.len());
    for r in &page.rows {
        let history = render_history(app, agent, r, history_length).await?;
        tasks.push(a2a::task_from_row(r, history, include_artifacts)?);
    }
    a2a::to_value(&ListTasksResponse {
        tasks,
        next_page_token: next_token,
        page_size: i32::try_from(page_size).map_err(|_| A2aError::internal())?,
        total_size: i32::try_from(page.total).map_err(|_| A2aError::internal())?,
    })
}

async fn send_message(
    app: &AppState,
    agent: &str,
    params: &Value,
    attestation: Option<&A2aAttestationOutcome>,
) -> A2aResult<Value> {
    let input = a2a::parse_send_message(params)?;
    let recipient = input.recipient.as_deref().unwrap_or(agent);
    crate::validate::validate_notify_target(recipient)
        .map_err(|_| A2aError::invalid_params("message recipient is invalid"))?;
    crate::validate::validate_content(&input.text)
        .map_err(|_| A2aError::invalid_params("message text is invalid or too large"))?;
    let opened = open_task(app, agent, &input).await?;
    let task_id = opened.task_id.clone();
    // SUBMITTED -> WORKING. Losing this CAS means another request moved the
    // task after it was opened (see `start_lost`).
    let working = A2aTaskUpdate {
        status_timestamp: a2a::now_timestamp(),
        ..A2aTaskUpdate::default()
    };
    let started = store_cas(
        app,
        agent,
        &task_id,
        &state::NON_TERMINAL,
        state::WORKING,
        &working,
    )
    .await?;
    if !started {
        start_lost(app, agent, &task_id).await?;
    }
    let mut stamp = a2a::system_stamp(agent, &input.role);
    if recipient != agent {
        stamp.insert("recipient_agent_id".to_string(), json!(recipient));
    }
    if let Some(outcome) = attestation {
        stamp.insert(
            a2a::META_A2A_ATTESTATION.to_string(),
            json!(outcome.label()),
        );
        stamp.insert(
            a2a::META_A2A_M13_WEIGHT.to_string(),
            json!(outcome.m13_weight()),
        );
        if let Some(kid) = outcome.kid() {
            stamp.insert(a2a::META_A2A_ATTEST_KID.to_string(), json!(kid));
        }
        if let Some(suite) = outcome.suite() {
            stamp.insert(
                a2a::META_A2A_ATTEST_SUITE.to_string(),
                json!(suite.as_str()),
            );
            stamp.insert(
                crate::models::field_names::ATTEST_LEVEL.to_string(),
                json!(crate::identity::verify::AttestLevel::AgentAttested.as_str()),
            );
        }
    }
    let (memory_id, pending) = match store_message(app, agent, recipient, &input.text, &stamp).await
    {
        Ok(stored) => stored,
        Err(e) => {
            let failed = A2aTaskUpdate {
                status_timestamp: a2a::now_timestamp(),
                ..A2aTaskUpdate::default()
            };
            // The original error is what the caller sees; a failed or lost
            // transition is logged, never silently dropped (ERRORS-19).
            match store_cas(
                app,
                agent,
                &task_id,
                &[state::WORKING],
                state::FAILED,
                &failed,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => tracing::info!(
                    target: "a2a",
                    "a2a task {task_id} left WORKING before a storage error could mark it failed"
                ),
                Err(cas_err) => tracing::warn!(
                    target: "a2a",
                    "could not mark a2a task failed after a storage error: {}",
                    cas_err.message
                ),
            }
            return Err(e);
        }
    };
    // The history entry is content-free: ids and the inbox memory id only. The
    // message text lives in that memory alone, so erase, delete and GC of the
    // memory also remove it from every task view.
    let entry = A2aHistoryEntry {
        message_id: input.message.message_id.clone(),
        role: a2a::to_value(&input.message.role)?
            .as_str()
            .unwrap_or_default()
            .to_string(),
        context_id: opened.context_id.clone(),
        task_id: task_id.clone(),
        memory_id,
    };
    a2a_complete_message(app, agent, &task_id, entry).await?;
    // #10813 (v1.1.0, CV-A3 Option B): append content-free delivery event and
    // wake live SSE subscribers on `/api/v1/a2a/stream` for `recipient`.
    let delivery = a2a::NewA2aDeliveryEvent {
        message_id: input.message.message_id.clone(),
        task_id: task_id.clone(),
        recipient_agent_id: recipient.to_string(),
        namespace: crate::inbox_namespace(recipient),
        event_kind: a2a::A2aDeliveryEventKind::MessageDelivered,
        created_at: a2a::now_timestamp(),
    };
    record_and_publish_delivery_event(app, &delivery).await;
    current_task(app, agent, &task_id, pending).await
}

/// The start CAS of an opened message lost: a concurrent request moved the
/// task in between. A task another continuation already COMPLETED still
/// accepts this message (the completion CAS takes a COMPLETED source, so the
/// entry is appended, never dropped); any other terminal state refuses it
/// with `-32004`, and a task still moving is `-32004` "changed concurrently".
/// Nothing is stored on a refusal.
async fn start_lost(app: &AppState, agent: &str, task_id: &str) -> A2aResult<()> {
    let row = store_get(app, agent, task_id)
        .await?
        .ok_or_else(A2aError::task_not_found)?;
    if row.state == state::COMPLETED {
        return Ok(());
    }
    Err(if state::is_terminal(&row.state) {
        A2aError::task_terminal(&row.state)
    } else {
        A2aError::task_changed_concurrently()
    })
}

/// Append one admitted message's history entry and receipt to its task. The
/// append is atomic with the state compare-and-set, and its outcome is never
/// ignored (ERRORS-19, CONCURRENCY-23): a WORKING or COMPLETED task moves to
/// COMPLETED with the entry; a task a concurrent continuation re-opened
/// (SUBMITTED) takes the entry and stays SUBMITTED, so that continuation owns
/// the completion; any other terminal state is `-32004` naming it. Success is
/// answered only once the entry is stored.
///
/// decision: loop over two compare-and-sets over moving a SUBMITTED task to
/// COMPLETED because that would make the re-opening continuation's own start
/// compare-and-set lose.
///
/// decision: keep the bounded loop with its exhaustion branch as the
/// fail-closed catch-all over an early refuse of INPUT_REQUIRED,
/// AUTH_REQUIRED and UNSPECIFIED because the early refuse widens the
/// behaviour change for states this server never writes.
///
/// Test-only `pub`: `#[doc(hidden)]` so the integration tests can drive the
/// race deterministically, the same pattern as the test hook
/// `approvals::clear_synthetic_rules_for_test`; production code calls it
/// only from `send_message`.
///
/// # Errors
///
/// `-32004` when the task ended in a state other than COMPLETED, or kept
/// moving for [`a2a::A2A_COMPLETION_CAS_ATTEMPTS`] attempts (the exhaustion
/// message never says retry); `-32603` on a storage failure or a task that
/// vanished. On any refusal the inbox memory is already stored and stays
/// unlinked from the task (its id is logged at info, once, here).
///
/// decision: single outer log on every refusal over per-path logs because a
/// new `?` exit in the inner function cannot bypass the log (code r5 INFO-A).
#[doc(hidden)]
pub async fn a2a_complete_message(
    app: &AppState,
    agent: &str,
    task_id: &str,
    entry: A2aHistoryEntry,
) -> Result<(), A2aError> {
    let memory_id = entry.memory_id.clone();
    let result = complete_message_inner(app, agent, task_id, entry).await;
    if result.is_err() {
        tracing::info!(
            target: "a2a",
            "a2a task {task_id}: completion refused; inbox memory {memory_id} stays unlinked"
        );
    }
    result
}

/// The CAS loop of [`a2a_complete_message`]; it logs nothing about the
/// unlinked memory, the wrapper does.
async fn complete_message_inner(
    app: &AppState,
    agent: &str,
    task_id: &str,
    entry: A2aHistoryEntry,
) -> Result<(), A2aError> {
    let receipt = a2a::to_value(&a2a::receipt_artifact(&entry.memory_id))?;
    for _ in 0..a2a::A2A_COMPLETION_CAS_ATTEMPTS {
        let done = A2aTaskUpdate {
            status_timestamp: a2a::now_timestamp(),
            history_append: Some(entry.clone()),
            artifact_append: Some(receipt.clone()),
        };
        if store_cas(
            app,
            agent,
            task_id,
            &[state::WORKING, state::COMPLETED],
            state::COMPLETED,
            &done,
        )
        .await?
        {
            return Ok(());
        }
        if store_cas(
            app,
            agent,
            task_id,
            &[state::SUBMITTED],
            state::SUBMITTED,
            &done,
        )
        .await?
        {
            return Ok(());
        }
        let row = store_get(app, agent, task_id)
            .await?
            .ok_or_else(A2aError::internal)?;
        if state::is_terminal(&row.state) && row.state != state::COMPLETED {
            return Err(A2aError::task_terminal(&row.state));
        }
    }
    tracing::warn!(
        target: "a2a",
        "a2a task {task_id} kept moving; completion gave up after {} attempts",
        a2a::A2A_COMPLETION_CAS_ATTEMPTS
    );
    Err(A2aError::task_completion_exhausted())
}

/// The SendMessage reply: the current task, whose status carries the agent's
/// replication-pending message when `pending` (the message is stored locally
/// but missed federation quorum). The pending message is per-reply: only this
/// SendMessage reply carries it, it is not persisted and GetTask never shows
/// it; [`a2a::replication_pending_total`] is the durable signal.
async fn current_task(app: &AppState, agent: &str, id: &str, pending: bool) -> A2aResult<Value> {
    let row = store_get(app, agent, id)
        .await?
        .ok_or_else(A2aError::internal)?;
    let history = render_history(app, agent, &row, None).await?;
    let mut task = a2a::task_from_row(&row, history, true)?;
    if pending {
        task.status.message = Some(a2a::replication_pending_message(&row.id, &row.context_id));
    }
    a2a::to_value(&SendMessageResponse::Task(task))
}

/// The task a message was opened against.
struct OpenedTask {
    task_id: String,
    context_id: String,
}

/// Create the task for a new message, or continue the caller's non-terminal
/// task when the message names one.
async fn open_task(app: &AppState, agent: &str, input: &SendInput) -> A2aResult<OpenedTask> {
    let now = a2a::now_timestamp();
    if let Some(task_id) = input.message.task_id.as_deref() {
        let row = store_get(app, agent, task_id)
            .await?
            .ok_or_else(A2aError::task_not_found)?;
        // A task the caller owns that has ended is a defined, spec-visible
        // condition (-32004 naming the state); -32001 is only for an id that
        // is missing or belongs to someone else.
        if state::is_terminal(&row.state) {
            return Err(A2aError::task_terminal(&row.state));
        }
        if input
            .message
            .context_id
            .as_deref()
            .is_some_and(|c| c != row.context_id)
        {
            return Err(A2aError::invalid_params(
                "contextId does not match the task",
            ));
        }
        // Re-open the task through the same CAS used for every other
        // transition. History is appended atomically at completion, so a
        // concurrent continuation can never overwrite another's entry.
        let update = A2aTaskUpdate {
            status_timestamp: now,
            ..A2aTaskUpdate::default()
        };
        let moved = store_cas(
            app,
            agent,
            task_id,
            &state::NON_TERMINAL,
            state::SUBMITTED,
            &update,
        )
        .await?;
        if !moved {
            // Lost the compare-and-set: re-read to say why.
            let now_row = store_get(app, agent, task_id)
                .await?
                .ok_or_else(A2aError::task_not_found)?;
            return Err(if state::is_terminal(&now_row.state) {
                A2aError::task_terminal(&now_row.state)
            } else {
                A2aError::task_changed_concurrently()
            });
        }
        return Ok(OpenedTask {
            task_id: task_id.to_string(),
            context_id: row.context_id,
        });
    }
    let id = uuid::Uuid::new_v4().to_string();
    let context_id = input
        .message
        .context_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let row = A2aTaskRow {
        id: id.clone(),
        context_id: context_id.clone(),
        agent_id: agent.to_string(),
        state: state::SUBMITTED.to_string(),
        status_timestamp: now.clone(),
        history: json!([]),
        artifacts: json!([]),
        metadata: json!({"storage": "ai-memory-inbox"}),
        created_at: now.clone(),
        updated_at: now,
    };
    store_insert(app, &row).await?;
    Ok(OpenedTask {
        task_id: id,
        context_id,
    })
}

#[cfg(test)]
#[path = "a2a/w2_tests.rs"]
mod w2_tests;
