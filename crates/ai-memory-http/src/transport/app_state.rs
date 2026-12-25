// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

use crate::config::{ResolvedTtl, TierConfig};
use crate::embeddings::{Embed, Embedder};
use crate::hnsw::VectorSearchIndex;
use crate::profile::Family;

/// v0.7.0 Wave-3 — declared storage backend for the daemon.
///
/// Surfaced through the `/capabilities` payload so operators and clients
/// can detect whether the daemon is backed by the bundled SQLite path
/// (the historical default) or by the SAL-routed Postgres adapter.
///
/// The variant resolves once at `serve()` startup from the
/// `--store-url` flag (when set) or the `--db` path (when absent), and
/// is stable across the process lifetime.
pub use crate::models::runtime_types::StorageBackend;

/// Composite daemon state (issue #219/v0.7 prep).
///
/// Previously the Axum router held only `Db`. Closing the HTTP embedding gap
/// (semantic recall silently missed HTTP-stored memories because the daemon
/// never generated embeddings) requires the embedder and the in-memory HNSW
/// index to be reachable from write handlers. We introduce `AppState` and
/// use `FromRef` so every existing `State<Db>` handler keeps working
/// unchanged — only the write paths opt into `State<AppState>` to pick up
/// the embedder and vector index.
#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<(rusqlite::Connection, std::path::PathBuf, ResolvedTtl, bool)>>,
    /// `#10830` (`PERF-P1-2`) — resolved per-tier TTL defaults stored directly
    /// on `AppState` so PostgreSQL write paths never acquire the dummy SQLite
    /// `db` mutex just to read immutable TTL configuration.
    pub resolved_ttl: Arc<ResolvedTtl>,
    pub embedder: Arc<Option<Embedder>>,
    /// v0.9 #1005 + `#10830` (`PERF-P1-4`) — the swappable vector-search seam
    /// behind an async [`RwLock`] so concurrent recalls acquire shared read
    /// locks in parallel instead of serializing on an exclusive `Mutex`.
    pub vector_index: Arc<RwLock<Option<Box<dyn VectorSearchIndex>>>>,
    /// v0.7 federation config — `Some` when `--quorum-writes N` +
    /// `--quorum-peers` are configured at serve time. Writes fan out
    /// to peers via `FederationConfig::broadcast_store_quorum` when
    /// this is `Some`.
    pub federation: Arc<Option<crate::federation::FederationConfig>>,
    /// Resolved [`TierConfig`] for this daemon. Exposed so HTTP
    /// endpoints that mirror MCP tools (notably `/capabilities`) can
    /// reuse the MCP-side report builder without re-parsing config.
    pub tier_config: Arc<TierConfig>,
    /// v0.6.2 (S18): resolved recall scoring config — tier half-lives,
    /// legacy-scoring toggle. Exposed so `recall_memories_get` /
    /// `recall_memories_post` can call `db::recall_hybrid` (semantic
    /// blend) when the embedder is loaded, mirroring how the MCP
    /// `memory_recall` handler already wires it (crate::mcp::handle_recall).
    /// Prior to this, HTTP recall was keyword-only regardless of
    /// embedder availability — scenario-18 surfaced the gap.
    pub scoring: Arc<crate::config::ResolvedScoring>,
    /// v0.7.0 A5 — resolved tool [`Profile`] for this daemon. The
    /// HTTP `/capabilities` endpoint needs it to compute the v3
    /// `summary` / `to_describe_to_user` / `tools[].callable_now`
    /// fields, which reflect the profile the running server actually
    /// advertises in `tools/list`. Mirrors the MCP-dispatch threading
    /// at `crate::mcp::handle_search`.
    pub profile: Arc<crate::profile::Profile>,
    /// v0.7.0 A5 — resolved [`McpConfig`] for this daemon. Carries
    /// the optional `[mcp.allowlist]` table that v3's per-tool
    /// `callable_now` and top-level `agent_permitted_families` honor.
    /// `Arc<Option<...>>` rather than `Option<Arc<...>>` so cloning
    /// the AppState stays cheap; absent allowlist (the v0.6.4 default)
    /// shows up as `Arc<None>`.
    pub mcp_config: Arc<Option<crate::config::McpConfig>>,
    /// v0.7 Track H — H2 outbound link signing. The keypair loaded at
    /// daemon startup (or `None` when the operator hasn't generated
    /// one yet). When `Some`, every `db::create_link_signed` call from
    /// HTTP handlers signs the link with this key and stamps
    /// `attest_level = "self_signed"`; when `None`, links go in
    /// unsigned, preserving v0.6.4 behaviour for unmigrated deployments.
    /// H3 will reuse this handle for outbound writes that need to
    /// carry the same signing identity.
    pub active_keypair: Arc<Option<crate::identity::keypair::AgentKeypair>>,
    /// v0.7.0 B3 — pre-computed embeddings for each [`Family`]
    /// descriptor. Filled asynchronously after boot from
    /// [`family_descriptors`] and reused by B2's
    /// `memory_smart_load(intent)` to do a fast cosine match between
    /// an intent string and the eight family descriptors.
    ///
    /// **CI fix (v0.7 B3-fix)**: held behind `RwLock<Option<…>>` and
    /// filled by a detached `tokio::spawn` task launched from
    /// `bootstrap_serve` rather than synchronously on the serve
    /// startup path. The original synchronous precompute would block
    /// HTTP `/health` past the integration suite's 5 s
    /// `wait_for_health` budget on CI runners without a pre-warmed
    /// `hf-hub` model cache. `None` means "not yet populated"; an
    /// empty inner `Vec` means "embedder unavailable, will never be
    /// populated"; either case makes `best_family_match` return
    /// `None` and B2's smart loader degrades to its non-embedding
    /// match path.
    pub family_embeddings: Arc<RwLock<Option<Vec<(Family, Vec<f32>)>>>>,

    // ----- v0.7.0 Wave-3 — adapter selection ------------------------
    /// v0.7.0 Wave-3 — declared storage backend for this daemon.
    ///
    /// Resolved once from `--store-url` (or `--db` fallback) at
    /// `serve()` startup; stable across the process lifetime.
    /// Surfaced through `/api/v1/capabilities.storage_backend` and
    /// consulted by trait-eligible handlers to decide whether to
    /// dispatch through `app.store` or fall back to the legacy
    /// `db::*` free-function code path.
    pub storage_backend: StorageBackend,

    /// v0.7.0 Wave-3 — polymorphic [`MemoryStore`] handle.
    ///
    /// Always populated. For [`StorageBackend::Sqlite`] it wraps a
    /// `SqliteStore` opened against the same on-disk database as the
    /// [`AppState::db`] connection (the two views see the same rows).
    /// For [`StorageBackend::Postgres`] it wraps a `PostgresStore`
    /// connected to the operator-supplied URL.
    ///
    /// Only available under `--features sal`. Standard builds keep
    /// the legacy `db::*` free-function path verbatim.
    ///
    /// [`MemoryStore`]: crate::store::MemoryStore
    #[cfg(feature = "sal")]
    pub store: Arc<dyn crate::store::MemoryStore>,

    // ----- v0.7.0 L5 — LLM client for autonomy hooks ----------------
    /// v0.7.0 L5 — optional LLM client used by the HTTP `create_memory`
    /// handler to fire the `auto_tag` autonomy hook on stores, matching
    /// the behaviour the MCP `handle_store` path has provided since
    /// v0.6.0.0 (`crate::mcp::handle_store` (auto-tag block)). `None` when the daemon's
    /// configured [`FeatureTier`] does not request an LLM (keyword /
    /// semantic) or when Ollama is unreachable at startup; in either
    /// case the create_memory handler silently skips the hook so the
    /// store still succeeds.
    /// v1.0.0 #2166 — held behind [`crate::reload::SwappableLlm`] so a
    /// `SIGHUP` config reload can atomically hot-swap the `[llm]` client
    /// (model/provider change) WITHOUT a daemon restart. Every read site
    /// resolves the CURRENT client via `app.llm.current()` (clones a cheap
    /// `Arc` under a read lock, dropping the guard before any `.await` —
    /// `anti-lock-across-await`). `None`-current is the LLM-absent posture.
    pub llm: Arc<crate::reload::SwappableLlm>,

    /// v0.7.0 L15 — dedicated model id for `auto_tag` (and other short
    /// structured-output LLM calls). When `Some`, the background
    /// `auto_tag` worker (`crate::background::auto_tag_worker`, #2587)
    /// passes the value as `OllamaClient::auto_tag(.., Some(model))` so
    /// the call hits a fast tag-friendly model (default config recommends
    /// `gemma3:4b`, ~0.7s p50) instead of the reasoning-tier `llm_model`
    /// (Gemma 4 thinking can take 15s to emit a 5-tag list). When `None`
    /// the call falls back to the client's configured model. Wrapped in
    /// `Arc<Option<...>>` so cloning the AppState stays cheap and the
    /// absent case (the v0.7.0.0 default) is a cheap `Arc<None>`.
    pub auto_tag_model: Arc<Option<String>>,

    /// v0.7.0 H8 (round-2) — per-LLM-call wall-clock timeout. Wraps
    /// every `tokio::task::spawn_blocking` invocation of an Ollama
    /// call (`auto_tag`, `expand_query`, `summarize_memories`, ...)
    /// in `tokio::time::timeout`. On timeout the handler logs at
    /// `warn` and continues on the LLM-absent fallback path
    /// (already exists per L5/L7). Resolved at boot from
    /// `AppConfig::effective_llm_call_timeout_secs` (default 30s).
    pub llm_call_timeout: std::time::Duration,

    /// v0.7.0 H5 (round-2) — bounded in-memory LRU keyed on
    /// `(link_id, signature, verification_nonce)`. Consulted by
    /// [`verify_link_handler`] to reject exact-repeat verify
    /// requests with 409 Conflict. See
    /// [`crate::identity::replay::ReplayCache`] for the memory bound
    /// (~512 KB at the 10 000-entry capacity) + threat model.
    pub replay_cache: Arc<crate::identity::replay::ReplayCache>,

    /// v0.7.0 H5 (round-2) — strict mode for the verify replay
    /// guard. When `true`, every `POST /api/v1/links/verify` request
    /// body MUST include a `verification_nonce` field; missing or
    /// empty nonces produce 400 Bad Request. Default `false` keeps
    /// the v0.6.x verify-anytime semantics and logs a deprecation
    /// WARN on the missing-nonce path instead. Operators opt into
    /// strict mode via `[verify] require_nonce = true` in
    /// `config.toml`.
    pub verify_require_nonce: bool,

    /// v0.7.0 #922 — per-peer LRU keyed on `(peer_id, X-Memory-Nonce)`.
    pub federation_nonce_cache: Arc<crate::identity::replay::FederationNonceCache>,

    /// v0.7.0 (issue #519) — resolved `autonomous_hooks` flag (from
    /// config.toml + `AI_MEMORY_AUTONOMOUS_HOOKS` env). Consulted by
    /// the HTTP `create_memory` path's [`maybe_detect_conflicts`]
    /// helper as the global default when a request omits the per-call
    /// `detect_conflicts` override. `false` preserves the v0.6.x
    /// post-hoc-only contradiction surface.
    pub autonomous_hooks: bool,

    /// #2587 — bounded producer handle for the async `auto_tag` worker
    /// (`crate::background::auto_tag_worker`). The HTTP `create_memory`
    /// handlers (both sqlite and postgres branches) `try_send` a job here
    /// AFTER the durable insert — never awaiting the LLM, never blocking
    /// the response, never failing the write on a full or absent queue.
    /// `Some` when `bootstrap_serve` spawned the worker (always, in
    /// production); `None` in test scaffolds that don't need live
    /// background tagging — `try_enqueue_auto_tag` degrades honestly
    /// (counts + logs, response omits `auto_tagging`) when this is
    /// `None`. `Sender` is cheap to clone (internally `Arc`-backed), so
    /// this field keeps `AppState::clone()` cheap like every other field.
    pub auto_tag_queue:
        Option<tokio::sync::mpsc::Sender<crate::background::auto_tag_worker::AutoTagJob>>,

    /// #2984/#2986 — bounded producer handle for the single-consumer
    /// auto-atomise worker (`crate::background::atomise_worker`). The HTTP
    /// `create_memory` sqlite branch `try_enqueue`s a job here AFTER the
    /// durable insert — never awaiting the curator LLM, never blocking the
    /// response, never failing the write on a full or absent queue.
    ///
    /// `Some` when `bootstrap_serve` spawned the worker on a SQLITE-backed
    /// daemon. Deliberately `None` on a postgres-backed daemon: the
    /// atomiser is `rusqlite::Connection`-bound, so the enqueue site
    /// reports `skipped_backend_unsupported` rather than ever falling
    /// through to a sqlite handle — atoms landing in a different store than
    /// their source would be mixed-state corruption.
    ///
    /// `AtomiseQueue` wraps a `SyncSender` (cheap to clone), so this field
    /// keeps `AppState::clone()` cheap like every other field.
    pub atomise_queue: Option<crate::background::atomise_worker::AtomiseQueue>,

    /// `#10830` (`PERF-P1-4`) — bounded asynchronous batcher for
    /// `recall_observations` ledger appends, drained cooperatively via
    /// `self.runtime.background_tasks` + `self.runtime.shutdown_token`.
    /// `Some` on `bootstrap_serve` daemons; `None` in minimal test scaffolds
    /// (which fall back to synchronous `db_op` / SAL recording).
    pub recall_obs_queue: Option<crate::recall_obs_batcher::RecallObsQueue>,

    /// v0.7.0 (issue #518) — resolved
    /// `[agents.defaults.recall_scope]` block. `Some` carries the
    /// session-default namespace / since / tier / limit filters
    /// spliced into recall requests that pass `session_default=true`
    /// and omit one or more filter fields. `None` (the default for
    /// existing single-tenant deployments) preserves v0.6.x recall
    /// semantics — every cross-session recall must spell its filters
    /// out explicitly.
    ///
    /// Wrapped in `Arc<Option<...>>` so cloning the AppState stays
    /// cheap and the absent case (every deployment that hasn't
    /// opted in yet) is a single `Arc<None>`.
    pub recall_scope: Arc<Option<crate::config::RecallScope>>,

    /// v0.7.0 Policy-Engine Item 3 (2026-05-14) — deferred-audit
    /// queue handle. Captures every `governance.refusal` event
    /// from the storage `GOVERNANCE_PRE_WRITE` hook and submits it
    /// to a background drainer task that chain-logs the refusal to
    /// `signed_events` on a FRESH `Connection` (separate from the
    /// substrate writer's connection — closes the re-entrant-deadlock
    /// gap the old `_no_audit` variant traded the chain-log property
    /// for).
    ///
    /// The queue is `Clone` (cheap `Arc` semantics over an mpsc
    /// sender) so each callsite (storage hook closure, future MCP
    /// `governance_state` tool, future Prometheus scrape) can hold
    /// its own producer handle without contention.
    ///
    /// Always present on `bootstrap_serve` — the drainer is spawned
    /// unconditionally before the storage hook installs. The
    /// `Option<...>` shape lets tests inject `None` in scaffolds
    /// that don't need the audit chain.
    pub deferred_audit_queue: Arc<Option<crate::governance::deferred_audit::DeferredAuditQueue>>,

    /// v0.7.0 SHIP cluster (#946 / #957 / #960 / #961, 2026-05-20) —
    /// resolved `[admin].agent_ids` allowlist from `config.toml`. The
    /// shared admin-role gate (see [`crate::handlers::admin_role`])
    /// consults this list before any admin-class endpoint
    /// (`/api/v1/export`, `/api/v1/agents`, `/api/v1/stats`, the
    /// `/api/v1/quota/status` list path) honors the request.
    ///
    /// Default-empty closes those endpoints to all callers, matching
    /// the `pm-v3` safe-by-default posture. Operators opt callers in
    /// via `[admin] agent_ids = [...]` in `config.toml`.
    ///
    /// `Arc<Vec<String>>` rather than `Arc<HashSet<String>>` so the
    /// shape stays cheap to clone (per the AppState contract) and the
    /// list is short by design — admin-role allowlists are
    /// operator-curated, typically <10 entries.
    pub admin_agent_ids: Arc<Vec<String>>,

    /// v0.7.0 #991 — per-instance enabled-rule cache. Owned by this
    /// `AppState`; cloned by reference (`Arc<RuleCache>`) into the
    /// substrate `GOVERNANCE_PRE_WRITE` storage hook closure and the
    /// `wire_check::GOVERNANCE_PRE_ACTION` action hook closure so
    /// every governance read on the hot write path (and every action
    /// wire-point in the daemon) shares ONE cache for the lifetime of
    /// this daemon. The cache is per-instance (not a process-wide
    /// singleton) so multi-`AppState` test fixtures don't cross-pollute
    /// — same isolation contract that the post-#990 revert restored
    /// in the test suite. See `governance/rule_cache.rs` for the
    /// design rationale + the cross-instance isolation regression
    /// pinning.
    pub rule_cache: Arc<crate::governance::rule_cache::RuleCache>,

    /// v0.7.x (issue #1168) — operator-resolved LLM / embeddings /
    /// reranker triple. Threaded into the HTTP `/api/v1/capabilities`
    /// handler so the wire-reported `models.*` block mirrors the
    /// running daemon's actual model wiring (matching the boot banner)
    /// instead of the compiled tier preset. Built once at
    /// `bootstrap_serve` via [`crate::config::AppConfig::resolve_models`]
    /// and reused for every request — the resolver folds CLI / env /
    /// `[llm]` / legacy / compiled-default precedence, so the resulting
    /// triple is process-stable EXCEPT the `[llm]` slice, which a #2166
    /// `SIGHUP` reload refreshes in lockstep with the client swap (held
    /// behind [`crate::reload::Swappable`] so `memory_capabilities` does
    /// not lie about the active model post-swap). Read via
    /// `app.resolved_models.current()`.
    pub resolved_models: Arc<crate::reload::Swappable<crate::config::ResolvedModels>>,

    /// v0.7.x (issue #1174 follow-up #1192 / #1196) — cross-surface
    /// [`crate::runtime_context::RuntimeContext`] handle. Holds the
    /// process-wide K7 HMAC override, I1 decompression cap, V-4 audit
    /// chain state, session-recall tracker, and X25519 keypair cache
    /// — i.e. every substrate static that the HTTP daemon, MCP stdio
    /// binary, and CLI need to observe identically.
    ///
    /// Always populated. Cloned by reference (`Arc::clone`) so storing
    /// it on `AppState` is cheap and the wire / chain / cache
    /// semantics across surfaces stay byte-equivalent: every accessor
    /// (`crate::config::active_hooks_hmac_secret`, `crate::audit::emit`,
    /// `crate::reranker::global_session_recall_tracker`,
    /// `crate::encryption::get_or_create_keypair`) delegates to the
    /// same `RuntimeContext::global()` singleton.
    pub runtime: Arc<crate::runtime_context::RuntimeContext>,

    /// Operator-resolved per-request page-size / bulk-materialization cap
    /// (the `[limits].max_page_size` knob, env `AI_MEMORY_MAX_PAGE_SIZE`).
    /// Bounds how many rows a single list / search response page and a
    /// single bulk-create / federation-sync request may materialize in
    /// memory at once — it is NOT a rate limit. Resolved once at
    /// `bootstrap_serve` from [`crate::config::AppConfig::resolve_limits`];
    /// falls back to the compiled [`crate::handlers::transport::MAX_BULK_SIZE`] default when unset.
    /// Operators with genuinely large per-request payloads raise this
    /// knob, but the correct tool for large datasets is pagination
    /// (`offset` / `since`), not an unbounded page size — a single
    /// unbounded request would materialize the whole result set in RAM.
    pub max_page_size: usize,

    /// #2044 (v1.0.0, #2032-A / H1 IDOR + M1 admin spoof) — the boot-seeded
    /// per-agent api-key principal map (`sha256(token)` → `agent_id`), SHARED
    /// (same `Arc`) with [`crate::handlers::transport::ApiKeyState::enrolled_agent_keys`]. The IDOR/admin
    /// gates ([`crate::handlers::identity_binding::resolve_auth_level`]) re-derive
    /// the caller's [`crate::handlers::identity_binding::AuthLevel`] from this
    /// map + the presented `X-API-Key`, so the enforcement is self-contained per
    /// gate (no extension threading through the ~20 `require_admin` callers) and
    /// keyed to a server-held secret, never a header. Empty for a single-operator
    /// deployment → the gates are inert.
    /// v1.0.0 #3418 — the LIVE registry, not a boot photograph. A refresh
    /// installs a new snapshot in place, so enrollment AND revocation take
    /// effect without a daemon restart.
    pub enrolled_agent_keys: Arc<crate::handlers::identity_binding::EnrolledAgentKeys>,

    /// #2044 — the resolved [`crate::config::HttpIdentityMode`]
    /// (`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY`, default `advisory`) consumed
    /// by the IDOR/admin gates.
    pub http_identity_mode: crate::config::HttpIdentityMode,
}

/// v0.7.0 B3 — canonical 1-2 sentence English descriptors for each
/// [`Family`]. Used at boot to pre-compute embeddings that B2's
/// `memory_smart_load(intent)` cosine-matches against an intent
/// string. Order tracks [`Family::all()`] (declaration order) so the
/// returned slice is stable across releases. Wording is chosen to
/// reflect the *user-facing* purpose of each family, not its tool
/// names — the embedder needs natural-language signal, not enum
/// labels, for the cosine match to be meaningful.
#[must_use]
pub fn family_descriptors() -> &'static [(Family, &'static str)] {
    &[
        (
            Family::Core,
            "Store, recall, list, get, and search memories. The basic \
             read and write operations for saving facts and looking \
             them up later.",
        ),
        (
            Family::Lifecycle,
            "Update, delete, forget, garbage-collect, and promote \
             memories. Operations that change a memory's state, tier, \
             or visibility over time.",
        ),
        (
            Family::Graph,
            "Knowledge-graph queries, timelines, links between \
             memories, entity registration, taxonomy lookup, and \
             replay or verification of stored relationships.",
        ),
        (
            Family::Governance,
            "Approval workflows, namespace standards, and \
             subscriptions. Operations that gate or shape what other \
             agents are allowed to write or see.",
        ),
        (
            Family::Power,
            "Advanced reasoning helpers: consolidate duplicates, \
             detect contradictions, check for duplicates, auto-tag, \
             expand a query, and inspect the inbox.",
        ),
        (
            Family::Meta,
            "Server capabilities, agent registration and listing, \
             session bootstrap, and aggregate stats. Operations that \
             describe the memory system itself rather than its \
             contents.",
        ),
        (
            Family::Archive,
            "List, restore, purge, and report stats on archived \
             memories. The cold-storage tier where forgotten or aged-out \
             memories live until they are pruned.",
        ),
        (
            Family::Other,
            "Subscription listing and out-of-band notifications. \
             Auxiliary operations that don't fit the other families.",
        ),
    ]
}

impl AppState {
    /// `#10830` (`SEC-P1-5` + `PERF-P1-1`) — cached lock-free `Arc<RecordStopFlag>`
    /// for this daemon instance (zero SQLite writer mutex on HTTP reads).
    #[must_use]
    pub fn record_stop_flag(
        &self,
    ) -> Option<&Arc<crate::signed_events::record_stop_gate::RecordStopFlag>> {
        self.rule_cache.record_stop_flag()
    }

    /// `#10830` (`SEC-P1-5` + `PERF-P1-1`) — seed the per-instance lock-free
    /// `Arc<RecordStopFlag>` once at startup or first check.
    pub fn set_record_stop_flag(
        &self,
        flag: Arc<crate::signed_events::record_stop_gate::RecordStopFlag>,
    ) {
        self.rule_cache.set_record_stop_flag(flag);
    }

    /// v0.7.0 B3 — pre-compute the family-descriptor embedding cache.
    /// Iterates the eight descriptors from [`family_descriptors`] and
    /// runs each through the embedder once. Returns an empty vector
    /// when the embedder is `None` (keyword-only deployments) or when
    /// any single descriptor fails to embed — the latter is logged at
    /// `warn` and the cache is still returned empty so boot stays
    /// fault-tolerant. The returned vector is intended to be wrapped
    /// in `Arc::new(...)` and stored in [`AppState::family_embeddings`].
    #[must_use]
    pub fn precompute_family_embeddings(embedder: Option<&dyn Embed>) -> Vec<(Family, Vec<f32>)> {
        let Some(embedder) = embedder else {
            return Vec::new();
        };
        let descriptors = family_descriptors();
        let mut out: Vec<(Family, Vec<f32>)> = Vec::with_capacity(descriptors.len());
        for (family, descriptor) in descriptors {
            match embedder.embed(descriptor) {
                Ok(v) => out.push((*family, v)),
                Err(e) => {
                    tracing::warn!(
                        family = family.name(),
                        error = %e,
                        "B3: failed to embed family descriptor; \
                         family_embeddings will be empty",
                    );
                    return Vec::new();
                }
            }
        }
        out
    }
}

impl crate::background::auto_tag_worker::AutoTagRuntime for AppState {
    fn llm(&self) -> &crate::reload::SwappableLlm {
        &self.llm
    }

    fn auto_tag_model(&self) -> &Arc<Option<String>> {
        &self.auto_tag_model
    }

    fn llm_call_timeout(&self) -> std::time::Duration {
        self.llm_call_timeout
    }

    fn is_postgres(&self) -> bool {
        #[cfg(feature = "sal")]
        {
            matches!(self.storage_backend, StorageBackend::Postgres)
        }
        #[cfg(not(feature = "sal"))]
        {
            false
        }
    }

    fn db(&self) -> &Arc<Mutex<(rusqlite::Connection, std::path::PathBuf, ResolvedTtl, bool)>> {
        &self.db
    }

    #[cfg(feature = "sal")]
    fn store(&self) -> &Arc<dyn crate::store::MemoryStore> {
        &self.store
    }
}
