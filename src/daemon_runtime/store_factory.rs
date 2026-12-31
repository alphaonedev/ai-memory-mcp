// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Daemon keypair loading, SAL store construction, and cross-encoder installation extracted from `src/daemon_runtime.rs`.

#[cfg(feature = "sal")]
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "sal")]
use anyhow::Context;
use anyhow::Result;

use crate::config::AppConfig;
#[cfg(feature = "sal")]
use crate::store_url::resolve_store_url;

#[cfg(feature = "sal")]
use super::builders::resolve_boot_embedder_model;

// Round-3 F12 — the daemon's fixed signing-key label. Canonical const
// (with the full F12 rationale) now lives at
// `crate::identity::keypair::DAEMON_KEYPAIR_LABEL` (#1558).
use crate::identity::keypair::DAEMON_KEYPAIR_LABEL;

/// Round-3 F12 — ensure the daemon's signing keypair exists on disk and
/// load it for the serve [`AppState`]. Returns the in-memory keypair
/// (if any) plus the lifecycle outcome (Generated/AlreadyExists/
/// SkippedDisabled/None) so the startup banner can surface the
/// auto-gen line.
///
/// Resolution:
///   1. Resolve the default key directory
///      ([`crate::identity::keypair::default_key_dir`]).
///   2. Call [`crate::identity::keypair::ensure_keypair`] under the
///      stable [`DAEMON_KEYPAIR_LABEL`]. Idempotent: a daemon restart
///      never overwrites an existing keypair (which would silently
///      invalidate every prior signed link).
///   3. Load the keypair from disk and return it.
///
/// Failure at any step degrades the daemon to unsigned-link mode (the
/// pre-v0.7 posture) without aborting startup — except under `asi-hard`,
/// which refuses every no-signing-identity arm. Log lines describe
/// which path was taken so an operator inspecting daemon logs sees
/// the cause.
///
/// # #3147 — the cases that abort instead of degrading
///
/// A key directory holding `daemon.pub` with NO `daemon.priv` is not a
/// transient failure: the daemon can verify but can never sign, it cannot
/// self-heal (a private key is not derivable from a public one, and
/// regenerating would mint a different identity), and before #3147 it was
/// reported at INFO and re-entered silently on every restart. Under
/// `asi-hard` — whose entire contract is that no security control may be
/// silently disabled — that is a disabled control, so boot REFUSES via
/// [`crate::identity::keypair::public_only_refusal`]. The same posture
/// also refuses when the key directory is unusable (#3198), when
/// `ensure_keypair` errors, or when `load` fails — every arm that would
/// otherwise leave the daemon signing nothing
/// ([`crate::identity::keypair::no_signing_identity_refusal`]). Under
/// every other posture those arms stay a degraded-but-running WARN,
/// unchanged.
///
/// # Errors
///
/// The `asi-hard` no-signing-identity refusals above. Every other failure
/// still degrades to unsigned-link mode and returns `Ok`.
///
/// #8863 — the body is the shared
/// [`crate::identity::keypair::ensure_and_load_label_keypair_in`], so the
/// curator (`--once`, `--reflect`) resolves the SAME one identity.
pub(super) fn ensure_and_load_daemon_keypair() -> Result<(
    Option<crate::identity::keypair::AgentKeypair>,
    Option<crate::identity::keypair::EnsureOutcome>,
)> {
    crate::identity::keypair::ensure_and_load_label_keypair_in(
        crate::identity::keypair::default_key_dir(),
        DAEMON_KEYPAIR_LABEL,
        crate::security_profile::is_asi_hard(),
    )
}

#[cfg(feature = "sal")]
#[must_use]
pub(super) fn resolve_configured_embedding_dim(
    app_config: &crate::config::AppConfig,
    tier_config: &crate::config::TierConfig,
) -> Option<crate::store::embedding_dim_policy::EmbeddingDimIntent> {
    use crate::store::embedding_dim_policy as policy;
    let resolved = app_config.resolve_embeddings();
    if crate::config::is_api_embed_backend(&resolved.backend) {
        // API backend: gated by the tier preset (Some/None), dim from the
        // resolver (explicit override or canonical lookup).
        let chosen = policy::api_dim_is_configured(resolved.dim_source);
        let dim = tier_config.embedding_model.and(resolved.embedding_dim);
        return dim.map(|d| policy::intent_for(d, chosen));
    }
    // Ollama backend: the produced dim is whatever `resolve_boot_embedder_model`
    // — the SAME precedence `build_embedder` loads — resolves to.
    let boot = resolve_boot_embedder_model(tier_config, app_config);
    let chosen =
        boot.unhonoured_config_model.is_none() && policy::config_names_embedder_model(app_config);
    let dim = boot.model.and_then(|m| u32::try_from(m.dim()).ok());
    dim.map(|d| policy::intent_for(d, chosen))
}

/// #8259 — numeric configured embedder dimension resolved through the exact
/// same ladder [`resolve_configured_embedding_dim`] uses at daemon startup,
/// for `ai-memory doctor`'s SQLite & PostgreSQL corpus-dimension diagnostics.
#[cfg(feature = "sal")]
#[must_use]
pub(crate) fn resolve_configured_embedding_dim_value(
    app_config: &crate::config::AppConfig,
    tier_config: &crate::config::TierConfig,
) -> Option<u32> {
    resolve_configured_embedding_dim(app_config, tier_config).map(|intent| intent.dim())
}

/// v0.7.0 #1548 — resolve the curator's SAL store handle from the same
/// URL-scheme dispatch the HTTP `serve` path uses. When `store_url` is
/// `Some`, the adapter is bound to the URL-resolved backend (SQLite *or*
/// Postgres); when `None`, it falls through to a SQLite store at the
/// `--db` path. The embedder dim + Postgres pool sizing are resolved
/// from `app_config` exactly as in `serve` so a postgres-backed curator
/// bootstraps an identically-shaped schema/pool to the HTTP daemon
/// pointed at the same federated store.
///
/// Returns only the `Arc<dyn MemoryStore>` — the curator passes do not
/// need the [`crate::handlers::StorageBackend`] tag the HTTP daemon
/// threads into its `AppState`.
#[cfg(feature = "sal")]
pub(crate) async fn build_curator_store(
    store_url: Option<&str>,
    db_path: &Path,
    app_config: &crate::config::AppConfig,
) -> Result<Arc<dyn crate::store::MemoryStore>> {
    let tier_config = app_config.effective_tier(None).config();
    let configured_embedding_dim = resolve_configured_embedding_dim(app_config, &tier_config);
    let (_backend, store) = build_store_handle(
        store_url,
        db_path,
        app_config.postgres_statement_timeout_secs,
        configured_embedding_dim,
        // #2567 — `build_curator_store` constructs NO embedder, so pass
        // `false`: fail closed. It must never trigger the destructive #877
        // auto-migrate (which would NULL every stored embedding with no way
        // to regenerate them). A serve / schema-init boot that DOES build an
        // embedder performs any legitimate dim migration; the curator opening
        // a dim-mismatched corpus preserves the vectors and degrades to
        // keyword rather than destroying recoverable derived state.
        false,
        app_config.resolve_pg_pool(),
    )
    .await
    .context("build SAL store handle for curator")?;
    Ok(store)
}

#[cfg(feature = "sal")]
pub(super) type ConfiguredEmbeddingDim =
    Option<crate::store::embedding_dim_policy::EmbeddingDimIntent>;

#[cfg(feature = "sal")]
pub(super) struct BuiltStoreHandle {
    pub(super) backend: crate::handlers::StorageBackend,
    pub(super) store: Arc<dyn crate::store::MemoryStore>,
    #[cfg(feature = "sal-postgres")]
    pub(super) postgres: Option<Arc<crate::store::postgres::PostgresStore>>,
}

#[cfg(feature = "sal")]
pub(super) async fn build_store_handle(
    store_url: Option<&str>,
    db_path: &Path,
    postgres_statement_timeout_secs: Option<u64>,
    configured_embedding_dim: ConfiguredEmbeddingDim,
    embedder_available: bool,
    pool: crate::store::PoolConfig,
) -> Result<(
    crate::handlers::StorageBackend,
    Arc<dyn crate::store::MemoryStore>,
)> {
    let built = build_store_handle_for_serve(
        store_url,
        db_path,
        postgres_statement_timeout_secs,
        configured_embedding_dim,
        embedder_available,
        pool,
        None,
    )
    .await?;
    Ok((built.backend, built.store))
}

#[cfg(feature = "sal")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn build_store_handle_for_serve(
    store_url: Option<&str>,
    db_path: &Path,
    postgres_statement_timeout_secs: Option<u64>,
    configured_embedding_dim: ConfiguredEmbeddingDim,
    embedder_available: bool,
    pool: crate::store::PoolConfig,
    vector_index: Option<crate::store::sqlite::SharedVectorIndex>,
) -> Result<BuiltStoreHandle> {
    build_store_handle_with_shared_sqlite(
        store_url,
        db_path,
        postgres_statement_timeout_secs,
        configured_embedding_dim,
        embedder_available,
        pool,
        vector_index,
        None,
    )
    .await
}

/// #10830 (`DATA-P2-13`) — same as [`build_store_handle_with_vector_index`]
/// while optionally reusing the daemon's single HTTP SQLite writer handle
/// (`shared_sqlite_db`) when the resolved backend targets the same SQLite DB
/// file, eliminating dual SQLite writer contention in `ai-memory serve`.
#[cfg(feature = "sal")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn build_store_handle_with_shared_sqlite(
    store_url: Option<&str>,
    db_path: &Path,
    postgres_statement_timeout_secs: Option<u64>,
    // Issue #877 / #9933: the embedder dim and its source. `None` keeps
    // `DEFAULT_EMBEDDING_DIM` (keyword-only). `Some(intent)` takes the
    // auto-migrate path: an EMPTY column at another dim is converted, a
    // populated one refuses the boot (never NULLed).
    configured_embedding_dim: ConfiguredEmbeddingDim,
    // #2567 — the caller's TRUTHFUL runtime embedder-constructibility
    // signal (in `serve` this is `build_embedder(...).is_some()`), NOT the
    // config-derived `configured_embedding_dim.is_some()` proxy. Only when
    // this is `true` may the postgres `#877` auto-migrate NULL the stored
    // embeddings, because only then can a live embedder regenerate them
    // from the durable text. When `false` (keyword tier / egress-denied /
    // embedder build failed) the destructive migrate is skipped and the
    // stored vectors are preserved. Callers that build no embedder
    // (`build_curator_store`, one-shot CLI verbs) pass `false` — fail
    // closed: never destroy without a proven regeneration path. Inert on
    // the sqlite path (sqlite has no destructive dim-migrate).
    embedder_available: bool,
    // Resolved Postgres connection-pool sizing (`AI_MEMORY_PG_POOL_MAX` /
    // `_MIN` / `_ACQUIRE_TIMEOUT_SECS` > config.toml > compiled default),
    // produced by `AppConfig::resolve_pg_pool`. Threaded into the sqlx
    // `PgPoolOptions` build; inert on the sqlite path.
    pool: crate::store::PoolConfig,
    // #10749 — shared daemon vector index handle wired into `SqliteStore` so
    // `SqliteStore::recall_hybrid` uses the ANN index instead of linear scan.
    vector_index: Option<crate::store::sqlite::SharedVectorIndex>,
    // #10830 (`DATA-P2-13`) — unified daemon HTTP SQLite writer handle.
    shared_sqlite_db: Option<crate::handlers::Db>,
) -> Result<BuiltStoreHandle> {
    use crate::handlers::StorageBackend;

    // #1927 (CWE-214) — prefer a non-argv credential channel
    // (AI_MEMORY_STORE_URL_FILE / AI_MEMORY_STORE_URL) over the world-readable
    // `--store-url` argv when one is supplied. Shadows the borrowed param with
    // the resolved owned URL so every downstream arm is unchanged.
    let resolved_store_url = resolve_store_url(store_url)?;
    let store_url = resolved_store_url.as_deref();

    match store_url {
        Some(url) => {
            let lowered = url.to_ascii_lowercase();
            if crate::migrate::is_postgres_url(&lowered) {
                #[cfg(feature = "sal-postgres")]
                {
                    let timeout = postgres_statement_timeout_secs
                        .unwrap_or(crate::store::postgres::DEFAULT_STATEMENT_TIMEOUT_SECS);
                    // Issue #877: route through the auto-migrate entry
                    // point when the daemon resolved a configured
                    // embedder dim. Bootstrap goes via `connect_with_dim`
                    // so the *fresh* schema lands `vector(<dim>)` from
                    // the very first INIT; the auto-migrate then handles
                    // the pre-existing-schema-at-wrong-dim case.
                    // #1579 A3 (SECURITY) — log the password-redacted
                    // URL. Pre-fix this line shipped the full
                    // `--store-url` (credential included) to journald
                    // at INFO.
                    let display_url = crate::url_display::store_url_display(url);
                    let store = if let Some(intent) = configured_embedding_dim {
                        let dim = intent.dim();
                        tracing::info!(
                            "Wave-3 (issue #877): opening Postgres SAL store at {display_url} \
                             (statement_timeout={timeout}s, embedding_dim={dim}, auto_migrate=on, \
                             pool_max={}, pool_min={}, acquire_timeout={}s)",
                            pool.max_connections,
                            pool.min_connections,
                            pool.acquire_timeout_secs
                        );
                        crate::store::postgres::PostgresStore::connect_with_dim_and_timeout_auto_migrate(
                            url, intent, timeout, pool, embedder_available,
                        )
                        .await
                        .context("connect postgres adapter (auto-migrate dim)")?
                    } else {
                        tracing::info!(
                            "Wave-3: opening Postgres SAL store at {display_url} \
                             (statement_timeout={timeout}s, no embedder configured, \
                             pool_max={}, pool_min={}, acquire_timeout={}s)",
                            pool.max_connections,
                            pool.min_connections,
                            pool.acquire_timeout_secs
                        );
                        crate::store::postgres::PostgresStore::connect_with_dim_and_timeout(
                            url,
                            crate::store::postgres::DEFAULT_EMBEDDING_DIM,
                            timeout,
                            pool,
                        )
                        .await
                        .context(crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER)?
                    };
                    // S3-P0-4 (#10830) — arm PostgreSQL row_attestations at boot
                    // when AI_MEMORY_MCP_SIGNING_KEY_FILE is configured (clean
                    // no-op when unset; fails closed on unanchored/invalid key).
                    let pg_session_agent = crate::identity::resolve_mcp_read_visibility_caller()?;
                    store
                        .arm_row_attestations_from_env(pg_session_agent.as_deref())
                        .await
                        .context("arm PostgreSQL row_attestations (S3-P0-4)")?;
                    let pg_arc = Arc::new(store);
                    Ok(BuiltStoreHandle {
                        backend: StorageBackend::Postgres,
                        store: Arc::clone(&pg_arc) as Arc<dyn crate::store::MemoryStore>,
                        postgres: Some(pg_arc),
                    })
                }
                #[cfg(not(feature = "sal-postgres"))]
                {
                    let _ = url;
                    let _ = postgres_statement_timeout_secs;
                    let _ = configured_embedding_dim;
                    let _ = embedder_available;
                    let _ = pool;
                    anyhow::bail!(
                        "--store-url postgres:// requires the binary to be built with \
                         --features sal-postgres; this binary was built with --features sal only"
                    );
                }
            } else if let Some(path) = url
                .strip_prefix("sqlite://")
                .or_else(|| url.strip_prefix("SQLITE://"))
            {
                let clean = path
                    .strip_prefix('/')
                    .map_or(path, |p| if p.starts_with('/') { p } else { path });
                tracing::info!("Wave-3: opening SQLite SAL store at {clean} (--store-url)");
                let clean_path = Path::new(clean);
                let same_as_db = std::fs::canonicalize(clean_path)
                    .ok()
                    .zip(std::fs::canonicalize(db_path).ok())
                    .is_some_and(|(a, b)| a == b)
                    || clean_path == db_path;
                let mut store = match (same_as_db, shared_sqlite_db) {
                    (true, Some(shared_db)) => {
                        crate::store::sqlite::SqliteStore::from_shared_db(shared_db)
                            .await
                            .map_err(|e| anyhow::anyhow!("bind shared sqlite adapter: {e}"))?
                    }
                    _ => crate::store::sqlite::SqliteStore::open(clean)
                        .map_err(|e| anyhow::anyhow!("open sqlite adapter: {e}"))?,
                };
                if let Some(vi) = vector_index {
                    store = store.with_vector_index(vi);
                }
                Ok(BuiltStoreHandle {
                    backend: StorageBackend::Sqlite,
                    store: Arc::new(store),
                    #[cfg(feature = "sal-postgres")]
                    postgres: None,
                })
            } else {
                // #1579 A3 (SECURITY) — a mistyped scheme can still
                // carry credentials; redact before echoing.
                anyhow::bail!(
                    "unrecognised --store-url: {} (expected sqlite:///path or postgres://...)",
                    crate::url_display::store_url_display(url)
                )
            }
        }
        None => {
            let _ = postgres_statement_timeout_secs;
            let _ = configured_embedding_dim;
            let _ = embedder_available;
            let _ = pool;
            tracing::debug!("Wave-3: --store-url absent; opening SQLite SAL store at --db path");
            let mut store = if let Some(shared_db) = shared_sqlite_db {
                crate::store::sqlite::SqliteStore::from_shared_db(shared_db)
                    .await
                    .map_err(|e| anyhow::anyhow!("bind shared sqlite adapter: {e}"))?
            } else {
                crate::store::sqlite::SqliteStore::open(db_path)
                    .map_err(|e| anyhow::anyhow!("open sqlite adapter: {e}"))?
            };
            if let Some(vi) = vector_index {
                store = store.with_vector_index(vi);
            }
            Ok(BuiltStoreHandle {
                backend: StorageBackend::Sqlite,
                store: Arc::new(store),
                #[cfg(feature = "sal-postgres")]
                postgres: None,
            })
        }
    }
}

/// #1691 / #2576 — build and install the HTTP neural cross-encoder reranker
/// into [`crate::runtime_context::RuntimeContext::global`] when both the
/// resolved tier enables it and an embedder is live.
///
/// Kept in `src/daemon_runtime/store_factory.rs` so the HF-cache staging pin
/// (`scripts/ci/tests/test_hf_cache_staging_pin_9509.py`) continues to audit
/// the production `CrossEncoder::new_neural()` site at its canonical path.
pub(super) fn maybe_install_cross_encoder(
    cross_encoder_enabled: bool,
    embedder_available: bool,
    app_config: &AppConfig,
) {
    if crate::reranker::should_build_cross_encoder(cross_encoder_enabled, embedder_available) {
        tracing::info!("serve: loading neural cross-encoder (#1691 HTTP recall rerank)");
        let ce = crate::reranker::CrossEncoder::new_neural();
        if ce.is_neural() {
            tracing::info!("serve: neural cross-encoder ready (batched)");
        } else {
            tracing::warn!("serve: neural cross-encoder unavailable, using lexical fallback");
        }
        // #1691/n14 — apply the operator-configured score floor
        // (env > [reranker].score_floor > Off) on the HTTP recall reranker
        // too, matching the MCP build site.
        let reranker = Arc::new(crate::reranker::BatchedReranker::with_score_floor(
            ce,
            app_config.resolve_reranker_score_floor(),
        ));
        // v1.0.0 #2576 — warm the forward path OFF the request thread so
        // the first user recall does not pay the cold-start cliff. Detached:
        // it must never gate the listener coming up.
        let warm = Arc::clone(&reranker);
        std::thread::spawn(move || warm.encoder().warm_up());
        crate::reranker::install_runtime_reranker(
            crate::runtime_context::RuntimeContext::global(),
            reranker,
        );
    } else if cross_encoder_enabled {
        tracing::warn!(
            "serve: tier enables the cross-encoder but no embedder is available — \
             skipping cross-encoder load (#2576). Recall degrades to keyword, so the \
             rerank stage is unreachable and its model load + resident memory would \
             be paid for nothing. Restore the embedder (`ai-memory doctor`) to \
             re-enable neural reranking."
        );
    }
}

#[cfg(all(test, feature = "sal"))]
pub(super) use crate::store::embedding_dim_policy::EmbeddingDimIntent as Edi;
