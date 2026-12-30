// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

mod app_state;
mod auth_helpers;
mod db_op;
mod json_extractor;
#[cfg(test)]
mod tests_helpers;

pub use app_state::{AppState, StorageBackend, family_descriptors};
pub use auth_helpers::boot_shared_key;
pub(crate) use auth_helpers::{ConfiguredKey, constant_time_eq};
use auth_helpers::{auth_backoff_source, backoff_refusal};
pub(crate) use db_op::{DB_OP_TRACE_TARGET, panic_payload_detail};
pub use db_op::{DbOpError, db_op, flatten_db_op};
pub use json_extractor::JsonOrBadRequest;

use axum::{
    Json,
    extract::{FromRef, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::db;
use crate::embeddings::Embedder;
use crate::profile::Family;

pub use crate::federation::db_handle::Db;

impl AppState {
    /// v0.7.0 B3 — embed `intent` and return the family-descriptor
    /// with the highest cosine similarity, paired with its score.
    /// Returns `None` if the cache is not yet populated (the
    /// asynchronous precompute task has not finished, or the
    /// embedder is unavailable so the cache will never populate) or
    /// if the embedder is unavailable now. This is the entry point
    /// B2's `memory_smart_load(intent)` uses to pick which family to
    /// load.
    ///
    /// Uses `try_read()` so a slow concurrent writer (the boot-time
    /// precompute task still finalising its write) cannot block the
    /// caller — on contention we degrade to `None` and the smart
    /// loader's non-embedding fallback path takes over.
    #[must_use]
    pub fn best_family_match(&self, intent: &str) -> Option<(Family, f32)> {
        let guard = self.family_embeddings.try_read().ok()?;
        let cache = guard.as_ref()?;
        if cache.is_empty() {
            return None;
        }
        let embedder = self.embedder.as_ref().as_ref()?;
        // v1.0.0 #2577 — bounded funnel; see the MCP twin in
        // `mcp/tools/load_family.rs`. `None` already meant "use the
        // non-embedding family match".
        let intent_vec = crate::embeddings::recall_query_embedding_shared(embedder, intent)?;
        let mut best: Option<(Family, f32)> = None;
        for (family, descriptor_vec) in cache.iter() {
            let score = Embedder::cosine_similarity(&intent_vec, descriptor_vec);
            match best {
                Some((_, prev)) if prev >= score => {}
                _ => best = Some((*family, score)),
            }
        }
        best
    }
}

impl FromRef<AppState> for Db {
    fn from_ref(app: &AppState) -> Self {
        app.db.clone()
    }
}

/// Compiled-default per-request page / bulk-materialization cap.
///
/// This is the fallback value for the operator-tunable
/// [`AppState::max_page_size`] knob (`[limits].max_page_size` /
/// `AI_MEMORY_MAX_PAGE_SIZE`). It bounds how many rows a single
/// list / search page and a single bulk-create / federation-sync
/// request may materialize in memory at once — it is NOT a rate
/// limit. Exposed `pub` so integration-test `AppState` scaffolds
/// can seed `max_page_size` from the same named constant instead of
/// a magic literal.
pub use crate::models::config_defaults::MAX_BULK_SIZE;

/// v0.6.2 (S40): maximum number of per-row `broadcast_store_quorum` fanouts
/// in flight at once during `bulk_create`. Replaces the prior sequential
/// for-loop (which paid 100ms × N rows of wall time and blew past the
/// testbook's 20s settle on N=500) with bounded concurrency. The bound
/// balances speedup against peer-side `SQLite` Mutex contention and the
/// leader-side reqwest connection-pool / ephemeral-port envelope. See the
/// comment above the loop in `bulk_create` for the full rationale.
pub(crate) const BULK_FANOUT_CONCURRENCY: usize = 8;

/// Shared state for API key authentication middleware.
///
/// v0.7.0 fold-A2A1.4 (#702) — `mtls_enforced` carries whether the
/// listener this state is mounted on enforces mTLS at the rustls layer
/// (i.e. `--tls-cert + --tls-key + --mtls-allowlist`). When true, the
/// federation endpoints (`/api/v1/sync/*`) are allowed without an
/// `x-api-key` header because the rustls server has already verified
/// the client cert against the operator-pinned allowlist — adding an
/// api-key check on top would force every peer to also carry the
/// shared api-key secret, which is exactly the auth-matrix gap
/// procurement deployments hit (a peer with valid mTLS but no
/// `x-api-key` got 401 and quorum never converged across hosts).
/// Non-federation paths still demand the api-key when configured.
#[derive(Clone, Default)]
pub struct ApiKeyState {
    pub key: Option<String>,
    pub mtls_enforced: bool,
    /// #2044 (v1.0.0, #2032-A / H1 IDOR + M1 admin spoof) — the boot-seeded
    /// per-agent api-key principal map: `sha256(token)` (lowercase hex) →
    /// `agent_id`. Populated ONCE at daemon boot from the `agent_api_keys`
    /// table (schema v83) so the hot-path middleware resolves a key-derived
    /// principal with a pure in-memory lookup — no per-request DB hit (respects
    /// the #2032 M3/L2 expensive-verify-DoS layering: this is a map get, not a
    /// signature verify). Empty for a single-operator deployment that enrolled
    /// no per-agent keys → the binding logic is inert (zero WARN).
    /// v1.0.0 #3418 — the LIVE registry, not a boot photograph. A refresh
    /// installs a new snapshot in place, so enrollment AND revocation take
    /// effect without a daemon restart.
    pub enrolled_agent_keys: Arc<crate::handlers::identity_binding::EnrolledAgentKeys>,
    /// #2044 — the resolved [`crate::config::HttpIdentityMode`]
    /// (`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY`, default `advisory`).
    /// Governs whether a presented per-agent key BINDS `X-Agent-Id` and whether
    /// a self-asserted-header/key mismatch is a `403`.
    pub identity_mode: crate::config::HttpIdentityMode,
    /// #2502 — per-source auth-failure backoff policy (the ONE predicate,
    /// `handlers::auth_backoff::AuthFailurePolicy`). `Clone` shares the table,
    /// so every middleware copy decides from the same counters. Defaults to
    /// the production bounded-LRU policy.
    pub auth_backoff: super::auth_backoff::AuthFailurePolicy,
}

impl ApiKeyState {
    /// #9354 — the configured shared key, `None` when unset or blank. The one
    /// read of the raw `key` field for a credential compare.
    pub(crate) fn configured_key(&self) -> Option<ConfiguredKey<'_>> {
        self.key.as_deref().and_then(ConfiguredKey::new)
    }
}

/// #2502 — record one transport-auth failure for `source` and render the
/// verdict: `Admit` keeps the pre-existing `401` (until the threshold);
/// `Refuse` becomes the uniform `429`. A `None` source skips the counter.
/// A broken counter admits (fail-open inside the policy) and lands on the
/// `401` arm — degrade, never deny.
fn record_auth_failure(auth: &ApiKeyState, source: Option<IpAddr>, now: Instant) -> Response {
    if let Some(ip) = source
        && let super::auth_backoff::AuthDecision::Refuse { retry_after_secs } =
            auth.auth_backoff.on_failure(ip, now)
    {
        return backoff_refusal(retry_after_secs);
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": super::errors_http::API_KEY_REFUSED_ERROR})),
    )
        .into_response()
}

/// Middleware: reject requests with 401 if `api_key` is configured and the
/// request doesn't provide a matching `X-API-Key` header. The
/// `/api/v1/health` endpoint is exempt.
///
/// #2032 L1 (v1.0.0) — the legacy `?api_key=` QUERY-STRING credential is NO
/// LONGER honored. A credential in the URL query string leaks into access /
/// proxy / Referer logs (OWASP A07/A09), so it is header-only now. The
/// query form soaked a `?api_key=` deprecation WARN since v0.7.0 (#1574);
/// v1.0.0 completes the deprecation. Callers MUST send the `x-api-key`
/// request header.
pub async fn api_key_auth(
    State(auth): State<ApiKeyState>,
    mut req: Request,
    next: Next,
) -> impl IntoResponse {
    // #8357 — bind the presenting mTLS client certificate to its mapped
    // agent BEFORE any early return (no api key, health, the sync bypass):
    // a differing `X-Agent-Id` is refused (enforce) or rewritten (warn),
    // and an unmapped certificate on `/api/v1/sync/*` is refused (enforce).
    if let Err(resp) = crate::mtls_agent_binding::bind_request(&mut req) {
        return resp;
    }
    // No API key configured AND no per-agent keys enrolled (known empty) —
    // allow all requests. #9354 — a key that is present but blank is NOT
    // "no key": it falls through and is refused closed below. #10830 SEC-P1-2 —
    // when per-agent keys ARE enrolled (or the registry failed to load at boot,
    // `!is_known_empty()`), never bypass `api_key_auth`, `auth_backoff`, or
    // `#8555` per-agent-key / mTLS certificate reconciliation.
    if auth.key.is_none() && auth.enrolled_agent_keys.is_known_empty() {
        return next.run(req).await.into_response();
    }

    // Exempt health endpoint and public A2A Agent Card discovery (CV-A4 Option B;
    // the handler itself returns 404 when `[a2a].public_agent_card = false`).
    if req.uri().path() == super::routes::HEALTH
        || super::monitoring::is_health_path(req.uri().path())
        || (req.method() == axum::http::Method::GET
            && req.uri().path() == super::routes::AGENT_CARD)
    {
        return next.run(req).await.into_response();
    }

    // v0.7.0 fold-A2A1.4 (#702) — mTLS bypass for federation endpoints.
    //
    // The federation peer mesh authenticates via mTLS cert-fingerprint
    // pinning (see `tls::FingerprintAllowlistVerifier` — rustls rejects
    // any TLS connect whose client cert isn't on the operator's
    // allowlist). When that's enforced, a request reaching this
    // middleware has already cleared a stronger authentication step
    // than `x-api-key`. Demanding the api-key on top forces every peer
    // to ALSO carry the shared secret, which causes the cross-host
    // quorum gap procurement-grade deployments hit (the peer's
    // outbound forgets the header → 401 → quorum_not_met). The
    // bypass is scoped to `/api/v1/sync/*` so non-federation surfaces
    // still require the api-key when configured (defense in depth).
    //
    // v0.7.0 #1040 (Agent-5 #7) — the bypass is signature-gated
    // downstream:
    //
    //   - `/api/v1/sync/push` requires `X-Memory-Sig` over the body
    //     under `AI_MEMORY_FED_REQUIRE_SIG=1` (#791 default).
    //   - `/api/v1/sync/since` requires `X-Memory-Sig` over canonical
    //     GET bytes (`method || path || query`) under the same env
    //     gate (#1031, v0.7.0).
    //
    // So with the v0.7.0 secure defaults (`AI_MEMORY_FED_REQUIRE_SIG=1`),
    // an mTLS peer cannot spoof `X-Peer-Id` because the signed-message
    // gate downstream verifies the sig against the claimed peer-id's
    // enrolled key — the claim is bound to a cryptographic identity
    // separate from the cert fingerprint.
    //
    // #2045 L6 (v1.0.0) — the compensating control for the
    // `AI_MEMORY_FED_REQUIRE_SIG=0` window is now LANDED: the
    // `tls::PeerBindingAcceptor` binds the presenting client cert (by
    // operator-declared SHA-256 fingerprint) to the ONE `x-peer-id` it may
    // assert, injects it as a `ClientCertPeerId` request extension, and the
    // `/sync/{push,since}` handlers cross-check it via
    // `federation_receive::enforce_cert_peer_binding`
    // (`AI_MEMORY_FED_CERT_PEER_BINDING = off|warn|enforce`). Because the
    // mTLS trust model here is fingerprint-pinning of self-signed peer certs,
    // a cert's own Subject CN / SAN is attacker-chosen and is deliberately
    // NOT used as the identity anchor; the operator-declared fingerprint is.
    // The axum peer-cert-in-extensions plumbing this comment once said was
    // "unlanded" is what the acceptor now provides.
    let path = req.uri().path();
    if auth.mtls_enforced && path.starts_with(super::authority::SYNC_PREFIX) {
        return next.run(req).await.into_response();
    }

    // #2502 — per-source auth-failure backoff, consulted BEFORE the presented
    // key is compared: a backed-off source is refused with `429` even for a
    // correct key, so the refusal is not a key oracle. Each refusal ALSO
    // records (the backoff escalates while the source keeps guessing); a
    // broken counter admits (fail-open). The `/health` + keyless + mTLS
    // bypasses above return before this point and are never counted.
    let source = auth_backoff_source(&req);
    let now = Instant::now();
    if let Some(ip) = source
        && let super::auth_backoff::AuthDecision::Refuse { .. } =
            auth.auth_backoff.pre_check(ip, now)
    {
        return record_auth_failure(&auth, source, now);
    }

    // #2044 — resolve the presented credential (header only, since #2032 L1
    // removed the `?api_key=` query form). We keep the raw token so we can BOTH
    // transport-authenticate it (constant-time) AND, when it is an ENROLLED
    // per-agent key, derive its bound principal.
    let mut presented: Option<String> = None;
    if let Some(header_val) = req.headers().get(crate::HEADER_API_KEY)
        && let Ok(val) = header_val.to_str()
    {
        presented = Some(val.to_string());
    }

    // #2032 L1 (v1.0.0) — the legacy `?api_key=` QUERY-STRING credential is
    // NO LONGER accepted (header-only). URL-embedded credentials leak into
    // access / proxy / Referer logs (OWASP A07/A09); the deprecation WARN
    // soaked since v0.7.0 (#1574). If an api_key still rides in the query
    // string, emit a once-per-process operator-visible WARN naming the
    // header alternative so a stale caller's 401 is diagnosable, then fall
    // through to the 401 below.
    if req
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|pair| pair.starts_with("api_key=")))
    {
        static QUERY_KEY_REJECT_WARN_ONCE: std::sync::Once = std::sync::Once::new();
        QUERY_KEY_REJECT_WARN_ONCE.call_once(|| {
            tracing::warn!(
                target: "http::auth",
                "a request presented an `?api_key=` query parameter; the query-string \
                 credential form was REMOVED in v1.0.0 (#2032 L1) because URL-embedded \
                 credentials leak into access logs, Referer headers, and proxy logs. \
                 Send the credential in the `x-api-key` request header instead — the \
                 query form is rejected (401)."
            );
        });
    }

    let Some(token) = presented else {
        return record_auth_failure(&auth, source, now);
    };

    // Transport auth: accept the SHARED global key OR any ENROLLED per-agent
    // key (schema v83 `agent_api_keys`). #3418 — read the LIVE registry rather
    // than a boot photograph, so a key REVOKED a moment ago stops authenticating
    // now instead of at the next restart. That is the security half: an
    // enrollment that lags is an inconvenience, a revocation that lags is a
    // credential an operator believes is dead.
    // #9354 — the typed key: a blank configured key is `None`, never a match.
    let is_global = auth.configured_key().is_some_and(|k| k.matches(&token));
    let token_hash = super::identity_binding::api_key_sha256_hex(&token);
    let per_agent: Option<String> = if is_global {
        None
    } else {
        auth.enrolled_agent_keys
            .snapshot()
            .get(&token_hash)
            .cloned()
    };
    if !is_global && per_agent.is_none() {
        return record_auth_failure(&auth, source, now);
    }

    // #2502 — a success resets the source's failure budget (ruling 2). The
    // `403` identity-mismatch arm below is NOT a failure: the key was valid.
    if let Some(ip) = source {
        auth.auth_backoff.on_success(ip);
    }

    // #2044 (#2032-A / H1 IDOR + M1 admin spoof) — per-agent-key PRINCIPAL
    // BINDING. When the presented key is an enrolled per-agent key AND binding
    // is not disabled, the key-derived `agent_id` is AUTHORITATIVE: it must
    // equal the self-asserted `X-Agent-Id` header (or the header is corrected to
    // it), so a caller can no longer act as / read another agent's data (H1) or
    // assert a spoofed admin identity (M1). The bound principal is also injected
    // into the request extensions so the downstream IDOR/admin gates can consume
    // the `AuthLevel`. Keyed to a server-held secret, NEVER a header.
    // #8357 (review r1 sec F2) — a certificate bound to another agent wins
    // over the per-agent key whatever the identity mode: refused (enforce)
    // or kept as the certificate's agent (warn), never silently rebound.
    let cert_governs = match per_agent.as_deref() {
        Some(key_agent) => {
            match crate::mtls_agent_binding::reconcile_per_agent_key(&req, key_agent) {
                Ok(governs) => governs,
                Err(resp) => return resp,
            }
        }
        None => false,
    };
    if let Some(agent_id) = per_agent.filter(|_| !cert_governs)
        && auth.identity_mode != crate::config::HttpIdentityMode::Off
    {
        // #9616 — the header through the one reader, BEFORE the bind below
        // overwrites it: a non-UTF-8 or repeated header is the named 400,
        // never silently collapsed into the key-derived principal.
        let header_id = match crate::handlers::caller_identity::header_agent_id(req.headers()) {
            Ok(header) => header.map(str::to_string),
            Err(refusal) => return refusal.into_response(),
        };
        if let Some(ref hid) = header_id
            && !hid.is_empty()
            && *hid != agent_id
        {
            match auth.identity_mode {
                crate::config::HttpIdentityMode::Enforce => {
                    tracing::warn!(
                        target: super::AUTHZ_TRACE_TARGET,
                        "#2044 enforce: X-Agent-Id {hid:?} does not match the \
                         principal bound to the presented per-agent api-key \
                         {agent_id:?}; refusing"
                    );
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "error": super::errors_http::IDENTITY_BINDING_MISMATCH_ERROR,
                            "message": "X-Agent-Id must match the agent bound to the \
                                        presented per-agent api-key",
                        })),
                    )
                        .into_response();
                }
                crate::config::HttpIdentityMode::Advisory => {
                    tracing::warn!(
                        target: super::AUTHZ_TRACE_TARGET,
                        "#2044 advisory: X-Agent-Id {hid:?} does not match the \
                         principal bound to the presented per-agent api-key \
                         {agent_id:?}; correcting the request to the key-derived \
                         identity (set AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=\
                         enforce to refuse instead)"
                    );
                }
                crate::config::HttpIdentityMode::Off => {}
            }
        }
        // BIND: overwrite `X-Agent-Id` with the key-derived principal so every
        // downstream handler's header-based resolution honors the attested id.
        // The IDOR/admin gates re-derive the `AuthLevel` self-containedly from
        // the enrolled map + presented `X-API-Key`
        // (`identity_binding::resolve_auth_level`), so no request-extension
        // principal is injected here — it would be dead weight nothing reads.
        if let Ok(hv) = axum::http::HeaderValue::from_str(&agent_id) {
            req.headers_mut().insert(crate::HEADER_AGENT_ID, hv);
        }
    }

    next.run(req).await.into_response()
}

/// `checks.*` value for a probe that answered.
pub const PROBE_OK: &str = "ok";
/// `checks.fts_index` value: the FTS5 index answered a bounded MATCH.
/// REACHABLE, not VERIFIED — the deep verdict is `fts_integrity`.
pub const PROBE_REACHABLE: &str = "reachable";
/// `checks.*` value for a probe that errored.
pub const PROBE_ERROR: &str = "error";
/// `checks.fts_index` on a postgres-backed daemon: there is no FTS5 index
/// (postgres uses a stored `tsvector` + GIN), so the probe does not apply.
pub const PROBE_NOT_APPLICABLE: &str = "not_applicable";

/// v1.0.0 #2579 — the pure `/health` status mapping, hoisted so the
/// posture is unit-testable without a daemon.
///
/// `live` is the O(1) liveness result (the connection answers AND the FTS5
/// index is reachable). `verdict` is the CACHED deep-integrity verdict.
/// Only a CONFIRMED corruption adds a failure — `Pending` / `Stale` /
/// `Disabled` are "no assertion", not "failed assertion", and 503-ing on
/// those would deadlock a rolling fleet restart before any node had
/// completed its first background check.
#[must_use]
pub fn health_status_code(
    live: bool,
    verdict: crate::background::fts_integrity::Verdict,
) -> StatusCode {
    if live && !verdict.is_unhealthy() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// `GET /api/v1/health` — the LIVENESS probe.
///
/// v1.0.0 #2579: this endpoint used to run a full FTS5 integrity check on
/// every request (`db::health_check`), which is O(corpus) — 69.6 ms at 7.9k
/// rows, seconds at 1M — while holding the daemon's single
/// `Arc<Mutex<Connection>>` AND the WAL write lock (the FTS5 command is
/// prepared as a writer). A liveness probe whose cost grows with the corpus
/// eventually exceeds its orchestrator timeout and gets HEALTHY pods killed
/// on exactly the largest, most valuable nodes.
///
/// **What it proves now.** That the connection answers SQL, and that the
/// FTS5 index is REACHABLE (module registered, shadow tables readable) via
/// a bounded MATCH. Both are constant-time.
///
/// **What it no longer proves per-request, and where that signal lives.**
/// That the FTS5 index AGREES with the `memories` table. That check now runs
/// on a paced, jittered background cadence
/// ([`crate::background::fts_integrity`]) on its own connection, and this
/// endpoint renders its CACHED verdict under `fts_integrity` — including
/// `checked_at`, so the age of the assertion is visible rather than implied.
/// A cached `failed` verdict still answers `503`: the pre-#2579 fail-closed
/// contract is preserved, sourced from a completed check instead of a
/// per-probe scan. `ai-memory doctor` runs the same deep check on demand.
/// #3659 — `/health` key of the webhook delivery-audit signal object
/// (matches the #3646 monitoring surface's field name).
pub const HEALTH_KEY_WEBHOOK_AUDIT_DELIVERY: &str = "webhook_audit_delivery";

pub async fn health(State(app): State<AppState>) -> impl IntoResponse {
    // v0.7.0 ARCH-2 followup (FX-C2-batch3) — Postgres-backed daemons
    // ride the `MemoryStore::health_check` trait method which is natively
    // async (sqlx round-trip), so we skip the blocking pool for that path.
    // SQLite-backed daemons stay on the `db_op` blocking-pool route per
    // PERF-1 (FX-3).
    #[cfg(feature = "sal-postgres")]
    let (connection_ok, fts_state) = if matches!(app.storage_backend, StorageBackend::Postgres) {
        (
            app.store.health_check().await.unwrap_or(false),
            PROBE_NOT_APPLICABLE,
        )
    } else {
        sqlite_liveness(&app).await
    };
    #[cfg(not(feature = "sal-postgres"))]
    let (connection_ok, fts_state) = sqlite_liveness(&app).await;

    let now = chrono::Utc::now();
    let verdict = app.runtime.fts_integrity.verdict_at(now.timestamp());
    let live = connection_ok && fts_state != PROBE_ERROR;
    let code = health_status_code(live, verdict);
    let ok = code == StatusCode::OK;

    let checked_at = app
        .runtime
        .fts_integrity
        .checked_at_unix()
        .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
        .map(|d| d.to_rfc3339());

    // v0.6.2 (#327): expose embedder status so operators can tell from
    // /health alone whether semantic recall is wired up on this node.
    (
        code,
        Json(json!({
            "status": if ok { PROBE_OK } else { PROBE_ERROR },
            "service": "ai-memory",
            "version": crate::PKG_VERSION,
            "embedder_ready": app.embedder.as_ref().is_some(),
            "federation_enabled": app.federation.as_ref().is_some(),
            // #2579 — state WHAT this probe verified, so a shallow pass can
            // never be mistaken for a deep one (#2444/#2445).
            "checks": {
                "connection": if connection_ok { PROBE_OK } else { PROBE_ERROR },
                "fts_index": fts_state,
            },
            // #3659 — webhook delivery-audit persistence evidence as a #3646
            // signal object (process-wide atomics; no identity inside).
            HEALTH_KEY_WEBHOOK_AUDIT_DELIVERY:
                crate::subscriptions::audit_status::delivery().to_signal_json(),
            // #2579 — the deep verdict, with its age. `pending` = no check
            // has completed yet; `stale` = the checker stopped running.
            "fts_integrity": {
                "status": verdict.as_str(),
                "checked_at": checked_at,
                "interval_secs": app.runtime.fts_integrity.interval_secs(),
            },
        })),
    )
        .into_response()
}

/// The sqlite half of [`health`]: one blocking-pool hop, two fixed
/// statements, no write lock.
pub(super) async fn sqlite_liveness(app: &AppState) -> (bool, &'static str) {
    // #3164 — a dispatch failure IS a liveness failure: the writer connection
    // could not be reached (or is wedged inside a transaction it will not
    // leave), which is exactly what `/health` exists to report.
    db_op(app.db.clone(), |guard| {
        if db::ping(&guard.0).is_err() {
            return (false, PROBE_ERROR);
        }
        if db::fts_probe(&guard.0).is_err() {
            return (true, PROBE_ERROR);
        }
        (true, PROBE_REACHABLE)
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(
            target: DB_OP_TRACE_TARGET,
            error = %e,
            "health: sqlite liveness probe could not be dispatched"
        );
        (false, PROBE_ERROR)
    })
}

/// v0.6.0.0 — Prometheus scrape endpoint.
///
/// v1.0.0 #2583: this used to call `db::stats` on EVERY scrape and use
/// exactly ONE of the ten fields it computes. `db::stats` issues eight
/// statements — three `COUNT`s over `memories`, two full `GROUP BY`
/// aggregations, an expiring-soon `COUNT`, a `COUNT` over `memory_links`,
/// and `dim_violations`, which walks every row's `embedding` BLOB. Measured
/// ~15 ms at 8k rows and ~130 ms at 130k, of which `dim_violations` alone
/// was 11 ms and 98 ms — all discarded except the first count. It ran while
/// holding the daemon's single `Arc<Mutex<Connection>>`, and `/metrics` is
/// EXEMPT from admission control, so scrape rate (which the daemon does not
/// control) multiplied a corpus-proportional mutex hold.
///
/// The corpus count is now published by the paced
/// [`crate::background::memories_gauge`] refresher and this path renders
/// pre-computed values: zero database work, zero mutex acquisition, cost
/// independent of both corpus size and scrape rate. `ai_memory_memories` is
/// a gauge Prometheus already samples at 15-60 s, so bounded staleness costs
/// nothing an operator did not already have — and
/// `ai_memory_memories_refreshed_at_seconds` makes that staleness alertable
/// rather than invisible.
///
/// The one exception is a COLD prime: a process whose refresher never ran
/// (a router built without the daemon loop, or an operator who disabled the
/// cadence) would otherwise serve a gauge of `0` that is indistinguishable
/// from an empty corpus. The first scrape in such a process pays ONE
/// `COUNT`; every subsequent scrape is free.
///
/// v1.0.0 #2621 — the handler takes `State<AppState>` (not `State<Db>`) so
/// the cold prime dispatches on the ACTIVE backend: a postgres-backed daemon
/// counts its served pg corpus through the SAL trait, NOT the local sqlite
/// sidecar that `State<Db>` always resolves to regardless of backend (which
/// published `0` for a populated postgres corpus).
/// `#10830` (`SRE-P2-6`) — singleflight locks for `/metrics` cold-prime so a
/// thundering herd of concurrent cold Prometheus scrapes executes at most ONE
/// `COUNT(*)` / cost refresh query per gauge instead of N parallel scans.
fn memories_cold_prime_lock() -> &'static tokio::sync::Mutex<()> {
    static MEMORIES_COLD_PRIME_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    MEMORIES_COLD_PRIME_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn cost_cold_prime_lock() -> &'static tokio::sync::Mutex<()> {
    static COST_COLD_PRIME_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();
    COST_COLD_PRIME_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub async fn prometheus_metrics(State(app): State<AppState>) -> impl IntoResponse {
    if crate::metrics::registry().memories_gauge_refreshed_at.get() == 0 {
        let _guard = memories_cold_prime_lock().lock().await;
        if crate::metrics::registry().memories_gauge_refreshed_at.get() == 0 {
            cold_prime_memories_gauge(&app).await;
        }
    }
    if crate::metrics::registry().cost_gauge_refreshed_at.get() == 0 {
        let _guard = cost_cold_prime_lock().lock().await;
        if crate::metrics::registry().cost_gauge_refreshed_at.get() == 0 {
            cold_prime_cost_gauges(&app).await;
        }
    }
    let body = crate::metrics::render();
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// #3323 (G-12) — cold-prime the scalar cost gauges from the ACTIVE backend
/// once per process (subsequent scrapes stay O(1) and constant-cost).
async fn cold_prime_cost_gauges(app: &AppState) {
    let now = chrono::Utc::now().timestamp();
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        let _ = app
            .store
            .refresh_cost_metrics(crate::metrics::registry(), now)
            .await;
        return;
    }
    let db = app.db.clone();
    if let Err(e) = db_op(db, move |guard| {
        let _ = crate::cost::refresh_metrics_sqlite(&guard.0, now);
    })
    .await
    {
        tracing::error!(
            target: DB_OP_TRACE_TARGET,
            error = %e,
            "metrics: cold-prime of the cost gauges could not be dispatched"
        );
    }
}

/// v1.0.0 #2621 — cold-prime the corpus-size gauge from the ACTIVE backend.
///
/// On a postgres-backed daemon the count comes from the served corpus via
/// the SAL trait (`app.store`, the same store every other stat routes
/// through), NOT the local sqlite `Db` sidecar. On sqlite it takes the cheap
/// single-`COUNT` path against the shared connection. Backends other than
/// postgres (and every non-`sal` build) fall through to the sqlite path.
async fn cold_prime_memories_gauge(app: &AppState) {
    let now = chrono::Utc::now().timestamp();
    #[cfg(feature = "sal")]
    if matches!(app.storage_backend, StorageBackend::Postgres) {
        crate::background::memories_gauge::refresh_once_sal(app.store.as_ref(), now).await;
        return;
    }
    let db = app.db.clone();
    // #3164 — the gauge is an observability convenience; a dispatch failure is
    // logged and the stale value is served rather than failing the scrape.
    if let Err(e) = db_op(db, move |guard| {
        crate::background::memories_gauge::refresh_once(&guard.0, now);
    })
    .await
    {
        tracing::error!(
            target: DB_OP_TRACE_TARGET,
            error = %e,
            "metrics: cold-prime of the corpus gauge could not be dispatched"
        );
    }
}

#[cfg(test)]
mod transport_helpers_tests {
    use super::*;
    use crate::config::ResolvedTtl;
    use tokio::sync::Mutex;

    // ---------------------------------------------------------------
    // v1.0.0 #3163 / #3164 — db_op writer-lane integrity
    // ---------------------------------------------------------------

    /// A minimal shared writer `Db`: one table, the real
    /// `Arc<tokio::sync::Mutex<..>>` shape every handler uses.
    fn txn_test_db() -> Db {
        let conn = rusqlite::Connection::open_in_memory().expect("open in-memory");
        conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY)")
            .expect("create t");
        Arc::new(Mutex::new((
            conn,
            std::path::PathBuf::new(),
            ResolvedTtl::default(),
            false,
        )))
    }

    async fn db_row_count(db: &Db) -> i64 {
        let guard = db.lock().await;
        guard
            .0
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .expect("count")
    }

    async fn db_is_autocommit(db: &Db) -> bool {
        db.lock().await.0.is_autocommit()
    }

    /// THE #3163 regression, end to end on the real shared writer: a panic
    /// between BEGIN and COMMIT must leave (a) no partial write visible,
    /// (b) a writer the next request can still use, and (c) a connection back
    /// in autocommit. Pre-fix the `tokio::sync::Mutex` (which does not poison)
    /// released a connection still inside `BEGIN IMMEDIATE`, and #3164's
    /// `.expect()` on the `JoinError` re-panicked the request task on top.
    #[tokio::test]
    async fn db_op_panic_between_begin_and_commit_leaves_a_usable_writer_3163() {
        let db = txn_test_db();

        // `::<(), _>` pins the closure's return type, which panic-only bodies
        // cannot infer (and `|guard| -> ()` would trip `clippy::unused_unit`).
        let err = db_op::<(), _>(db.clone(), |guard| {
            let _write_txn = crate::storage::connection::WriteTxn::begin(&guard.0).expect("begin");
            guard
                .0
                .execute("INSERT INTO t (id) VALUES (1)", [])
                .expect("partial write");
            panic!("#3163: injected panic between BEGIN and COMMIT");
        })
        .await
        .expect_err("#3164: db_op must REPORT the panic, not re-panic the caller");
        assert!(
            matches!(err, DbOpError::ClosurePanicked(_)),
            "expected a contained closure panic, got {err:?}"
        );

        // (c) the writer is back in autocommit …
        assert!(
            db_is_autocommit(&db).await,
            "#3163: the shared writer must not stay inside a transaction"
        );
        // (a) … the partial write is NOT visible …
        assert_eq!(
            db_row_count(&db).await,
            0,
            "#3163: partial write must be rolled back"
        );
        // (b) … and the NEXT write on the same `Db` succeeds.
        db_op(db.clone(), |guard| {
            let write_txn = crate::storage::connection::WriteTxn::begin(&guard.0)?;
            guard.0.execute("INSERT INTO t (id) VALUES (2)", [])?;
            write_txn.commit()
        })
        .await
        .expect("#3163: the next db_op must dispatch")
        .expect("#3163: the next write on the same Db must succeed");
        assert_eq!(
            db_row_count(&db).await,
            1,
            "the post-unwind write must persist"
        );
    }

    /// The defense-in-depth half of #3163: even a transaction opened WITHOUT
    /// the `WriteTxn` guard — a future call site, or code this crate does not
    /// own — cannot be handed to the next writer. The post-closure sweep rolls
    /// it back at the mutex boundary.
    #[tokio::test]
    async fn db_op_sweeps_an_unguarded_open_transaction_3163() {
        let db = txn_test_db();

        let err = db_op::<(), _>(db.clone(), |guard| {
            guard
                .0
                .execute_batch(crate::storage::connection::SQL_BEGIN_IMMEDIATE)
                .expect("raw BEGIN, deliberately unguarded");
            guard
                .0
                .execute("INSERT INTO t (id) VALUES (1)", [])
                .expect("partial write");
            panic!("#3163: unguarded transaction abandoned by an unwind");
        })
        .await
        .expect_err("the panic must be contained");
        assert!(matches!(err, DbOpError::ClosurePanicked(_)), "got {err:?}");

        assert!(
            db_is_autocommit(&db).await,
            "#3163: the mutex-boundary sweep must clear an unguarded transaction"
        );
        assert_eq!(
            db_row_count(&db).await,
            0,
            "the unguarded write must be rolled back"
        );
    }

    /// A closure that returns NORMALLY while leaving a transaction open used
    /// to report success for writes that the next caller's rollback would
    /// erase. The sweep rolls them back and the request fails CLOSED, because
    /// a wrong result is never an acceptable degradation.
    #[tokio::test]
    async fn db_op_fails_closed_when_a_closure_returns_with_an_open_transaction_3163() {
        let db = txn_test_db();

        let err = db_op(db.clone(), |guard| {
            guard
                .0
                .execute_batch(crate::storage::connection::SQL_BEGIN_IMMEDIATE)
                .expect("raw BEGIN");
            guard
                .0
                .execute("INSERT INTO t (id) VALUES (1)", [])
                .expect("write");
            // Returns Ok WITHOUT committing.
        })
        .await
        .expect_err("#3163: an orphaned transaction must fail the request closed");
        assert_eq!(err, DbOpError::OrphanedTransaction);
        assert!(db_is_autocommit(&db).await);
        assert_eq!(
            db_row_count(&db).await,
            0,
            "the uncommitted write must be gone"
        );
    }

    /// The happy path must be untouched: `Ok(value)` through, connection
    /// clean, PERF-1 dispatch shape unchanged.
    #[tokio::test]
    async fn db_op_happy_path_returns_the_closure_value() {
        let db = txn_test_db();
        let got = db_op(db.clone(), |guard| {
            guard
                .0
                .execute("INSERT INTO t (id) VALUES (7)", [])
                .expect("write");
            42_u32
        })
        .await
        .expect("dispatch");
        assert_eq!(got, 42);
        assert_eq!(db_row_count(&db).await, 1);
        assert!(db_is_autocommit(&db).await);
    }

    /// #9354 — a blank key cannot be constructed, so it can never be the
    /// expected key of a compare; a non-blank key is kept byte for byte.
    #[test]
    fn configured_key_refuses_blank_by_construction_9354() {
        const BLANK: [&str; 5] = ["", " ", "\t", " \n ", "\u{00a0}"];
        const PADDED: &str = "  k9354  ";
        for blank in BLANK {
            assert!(
                ConfiguredKey::new(blank).is_none(),
                "{blank:?} must be refused"
            );
            let state = ApiKeyState {
                key: Some(blank.to_string()),
                ..Default::default()
            };
            assert!(state.configured_key().is_none(), "{blank:?} is no key");
        }
        let padded = ConfiguredKey::new(PADDED).expect("non-blank key");
        assert!(padded.matches(PADDED));
        assert!(!padded.matches(PADDED.trim()));
        assert!(!padded.matches(""));
        assert!(ApiKeyState::default().configured_key().is_none());
    }

    #[tokio::test]
    async fn app_state_from_ref_empty_family_cache_and_cold_prime_cost_gauges() {
        let db = txn_test_db();
        let app = super::super::tests::test_app_state(db.clone());
        let extracted = Db::from_ref(&app);
        assert!(Arc::ptr_eq(&db, &extracted));

        // Populate an empty family-embeddings cache so `best_family_match`
        // takes the `cache.is_empty()` early-return branch cleanly.
        {
            let mut guard = app.family_embeddings.write().await;
            *guard = Some(Vec::new());
        }
        assert!(app.best_family_match("any intent").is_none());

        // Exercise the SQLite cold-prime cost gauge dispatch path.
        cold_prime_cost_gauges(&app).await;
    }
}
