// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg_attr(test, allow(unsafe_code))]
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Resolved-config shapes (#1146)
//
// Every surface that needs LLM / embedder / reranker / storage config
// consumes one of the `Resolved*` shapes below. The resolver methods on
// `AppConfig` (`resolve_llm` / `resolve_embeddings` / `resolve_reranker`
// / `resolve_storage`) produce them by applying the uniform precedence
// ladder:
//
//   CLI flag  >  AI_MEMORY_* env var  >  config.toml section
//             >  legacy flat fields (with deprecation WARN once)
//             >  compiled default (CompiledDefault arm, WARN once)
//
// Resolvers are PURE (no network I/O). File reads for `api_key_file`
// happen at resolve time and surface errors via the `KeySource::Error`
// variant rather than panicking, so the daemon can boot and report the
// problem via the doctor reachability probe rather than failing at
// load time.
// ---------------------------------------------------------------------------

/// Provenance tag for a resolved `Resolved*` field's value, surfaced by
/// the boot banner and `ai-memory doctor` so operators can see WHICH
/// source won the precedence ladder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// CLI flag (highest precedence).
    Cli,
    /// `AI_MEMORY_*` process environment variable.
    Env,
    /// `[llm]` / `[embeddings]` / `[reranker]` / `[storage]` section
    /// in `~/.config/ai-memory/config.toml`.
    Config,
    /// Legacy flat field in `~/.config/ai-memory/config.toml` (e.g.
    /// `llm_model = "gemma4:e4b"`). Triggers a one-shot deprecation
    /// WARN on `Config::load`.
    Legacy,
    /// Compiled-in default (no operator configuration). Triggers a
    /// one-shot WARN at resolve time so silent misconfigurations are
    /// loud.
    CompiledDefault,
}

impl ConfigSource {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Env => "env",
            Self::Config => "config",
            Self::Legacy => "legacy",
            Self::CompiledDefault => "compiled-default",
        }
    }
}

/// Provenance tag for a resolved API-key value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// `AI_MEMORY_LLM_API_KEY` process env var (highest precedence).
    ProcessEnv,
    /// Per-vendor process env-var fallback (`XAI_API_KEY`,
    /// `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, etc.). The string field
    /// carries the name of the var that won (for observability).
    AliasFallback(String),
    /// `[llm].api_key_env` config-pointed env var. The string field
    /// carries the resolved env-var name.
    ConfigEnvVar(String),
    /// `[llm].api_key_file` config-pointed file path. The string field
    /// carries the resolved (tilde-expanded) path.
    ConfigFile(String),
    /// No API key resolved. Correct for `backend = "ollama"`
    /// (no auth); a misconfiguration for OpenAI-compatible vendors.
    None,
    /// Error reading the resolved key source. The string carries the
    /// human-readable error for the doctor probe to surface.
    Error(String),
}

impl KeySource {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProcessEnv => "process-env",
            Self::AliasFallback(_) => "alias-fallback",
            Self::ConfigEnvVar(_) => "config-env-var",
            Self::ConfigFile(_) => "config-file",
            Self::None => "none",
            Self::Error(_) => "error",
        }
    }

    /// True when the key was resolved from any source.
    #[must_use]
    pub fn is_present(&self) -> bool {
        !matches!(self, Self::None | Self::Error(_))
    }
}

/// Env override for `[limits].max_memories_per_day`.
pub const ENV_MAX_MEMORIES_PER_DAY: &str = "AI_MEMORY_MAX_MEMORIES_PER_DAY";
/// Env override for `[limits].max_storage_bytes`.
pub const ENV_MAX_STORAGE_BYTES: &str = "AI_MEMORY_MAX_STORAGE_BYTES";
/// Env override for `[limits].max_links_per_day`.
pub const ENV_MAX_LINKS_PER_DAY: &str = "AI_MEMORY_MAX_LINKS_PER_DAY";
/// Env override for `[limits].max_page_size`.
pub const ENV_MAX_PAGE_SIZE: &str = "AI_MEMORY_MAX_PAGE_SIZE";
/// `#10830` (`STD5-P2-12`) — SSOT env var requiring an HTTP API key on every
/// bind address (including loopback); pinned to `1` under `asi-hard`.
pub const ENV_REQUIRE_API_KEY: &str = "AI_MEMORY_REQUIRE_API_KEY";

/// #1733 (Pillar-4 4.A) — env override for `[limits].max_inflight_requests`,
/// the global HTTP admission-control concurrency cap.
pub const ENV_MAX_INFLIGHT_REQUESTS: &str = "AI_MEMORY_MAX_INFLIGHT_REQUESTS";
/// #1733 (Pillar-4 4.A) — the **explicit-disable sentinel** for the HTTP
/// admission-control in-flight-request cap, and the pre-boot seed for the
/// [`crate::max_inflight_requests`] atomic. `0` means **disabled** (the layer
/// is not composed at all, so the daemon's concurrency behaviour is
/// byte-identical to a build without admission control).
///
/// #2032 M3 (class-a, 5-agent vote `4d3ea1c5`) — this is NO LONGER the value
/// an *unset* knob resolves to. The T3 fail-open→fail-closed flip made the
/// resolved default for an UNSET knob the CPU-scaled
/// [`crate::config::resolve_default_max_inflight_requests`] (floor 256, ceiling 4096) so a
/// single authenticated caller can no longer saturate the single
/// `Arc<Mutex<Connection>>` for a DoS. An operator who genuinely wants
/// admission control OFF now sets `AI_MEMORY_MAX_INFLIGHT_REQUESTS=0` (or
/// `[limits].max_inflight_requests = 0`) — the tri-state resolver honours the
/// explicit `0` as disabled, distinct from unset.
pub const DEFAULT_MAX_INFLIGHT_REQUESTS: usize = 0;

/// #2032 M3 — per-core multiplier for the CPU-scaled admission-control
/// default. Modelled on [`crate::reranker::resolve_reranker_pool_size`]'s
/// `available_parallelism()`-driven sizing.
pub const MAX_INFLIGHT_PER_CORE: usize = 64;
/// #2032 M3 — floor for the CPU-scaled admission-control default. Even a
/// 1-core host admits at least this many concurrent in-flight requests
/// before shedding, so the default never throttles a low-core box below a
/// usable working set.
pub const MAX_INFLIGHT_FLOOR: usize = 256;
/// #2032 M3 — ceiling for the CPU-scaled admission-control default. Bounds
/// the permit pool on very-high-core hosts so the cap stays a meaningful DoS
/// guard rather than effectively unbounded.
pub const MAX_INFLIGHT_CEILING: usize = 4096;

/// v0.9 #1005 (G2) — env override for `[limits].vector_index_capacity`,
/// the in-memory vector-index residency cap (entries). Positive
/// integer; non-positive / unparseable falls through the ladder to the
/// section then the compiled [`crate::hnsw::DEFAULT_MAX_ENTRIES`].
pub const ENV_VECTOR_INDEX_CAPACITY: &str = "AI_MEMORY_VECTOR_INDEX_CAPACITY";
/// v0.9 #1005 (G2) — env override for
/// `[limits].vector_index_hard_fail_at_cap` (truthy `1`/`true`, falsy
/// `0`/`false`; anything else falls through to the section then the
/// compiled default `false`). When ON, the vector index REJECTS
/// inserts at capacity instead of evicting the oldest entries.
pub const ENV_VECTOR_INDEX_HARD_FAIL: &str = "AI_MEMORY_VECTOR_INDEX_HARD_FAIL";

/// #1579 B7 — env override for the sqlite `PRAGMA mmap_size`
/// (`[storage].db_mmap_size_bytes`), in whole bytes. `0` disables
/// memory-mapped I/O; negative / unparseable values fall through to
/// the `[storage]` section, then to the compiled 256 MiB default
/// (`crate::storage::DEFAULT_DB_MMAP_SIZE_BYTES`).
pub const ENV_DB_MMAP_SIZE: &str = "AI_MEMORY_DB_MMAP_SIZE";
/// #1735 (Pillar-4 4.C) — env override for `[storage].age_projection_mode`
/// (`sync` | `deferred`). Selects whether postgres link writes run the
/// inline AGE MERGE synchronously (default) or defer it to the cold-path
/// projection drainer via `kg_projection_outbox`.
pub const ENV_AGE_PROJECTION_MODE: &str = "AI_MEMORY_AGE_PROJECTION_MODE";

/// v0.9.0 G6 (#1823) — env override for the append-only spine flag
/// (`[storage].append_only`). Truthy (`1`/`true`) or falsy (`0`/`false`)
/// wins over config; anything else falls through to the config field then
/// the compiled default `false` (OFF). When ON, the (step 2+) write paths
/// route memory mutations through the signed `memory_revisions` ledger
/// instead of mutating rows in place. Default-OFF is the opt-in posture.
pub const ENV_APPEND_ONLY: &str = "AI_MEMORY_APPEND_ONLY";

/// v0.9.0 G13-mem (#1859) — env override for the lineage-DAG master flag
/// (`[storage].lineage_dag`). Truthy (`1`/`true`) or falsy (`0`/`false`);
/// the compiled default is ON. `false` restores byte-identical legacy
/// behavior (no cid mirror on edges, no P-wide acyclicity guard, no
/// lineage query surface).
pub const ENV_LINEAGE_DAG: &str = "AI_MEMORY_LINEAGE_DAG";

/// v0.9.0 G13-mem (#1859) — env override for the consolidate-tombstone-
/// sources sub-flag (`[storage].consolidate_tombstone_sources`).
/// Truthy/falsy; the compiled default tracks [`ENV_LINEAGE_DAG`] (ON when
/// the lineage-DAG is on). OFF restores the legacy consolidation
/// hard-DELETE (GDPR-erasure deployments opt out here).
pub const ENV_CONSOLIDATE_TOMBSTONE_SOURCES: &str = "AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES";

/// #1463 Tier 1 — env override for the operational-log sink destination
/// (`[logging].sink`). Highest layer of the `env > [logging].sink > file`
/// ladder; see [`crate::config::resolve_log_sink`] / [`crate::config::LogSink`].
pub const ENV_LOG_SINK: &str = "AI_MEMORY_LOG_SINK";

/// #1765 Tier 2 — env override for the remote syslog collector address
/// (`host:port`, e.g. `logs.example.com:6514`). Highest layer of the
/// `env > [logging].syslog_address` ladder; consulted only when the resolved
/// [`crate::config::LogSink`] is [`crate::config::LogSink::Syslog`]. Read by the `syslog`-feature sink
/// builder in `src/logging.rs`.
pub const ENV_LOG_SYSLOG_ADDRESS: &str = "AI_MEMORY_LOG_SYSLOG_ADDRESS";

/// #1765 Tier 2 — env override for the syslog transport: `tls` (RFC 5425, the
/// norm for any routable collector) or `tcp` (plaintext; intended only for a
/// loopback / sidecar forwarder). `env > [logging].syslog_transport > tls`.
pub const ENV_LOG_SYSLOG_TRANSPORT: &str = "AI_MEMORY_LOG_SYSLOG_TRANSPORT";

/// #1765 Tier 2 — env override for the PEM file holding the collector's CA (or
/// self-signed leaf) used to verify the TLS server certificate. Required when
/// the syslog transport is `tls` (the dep-free trust anchor — no public-roots
/// dependency). `env > [logging].syslog_tls_ca_file`.
pub const ENV_LOG_SYSLOG_TLS_CA_FILE: &str = "AI_MEMORY_LOG_SYSLOG_TLS_CA_FILE";

/// #1604 — env override for the tokenized length of rerank inputs
/// (`[reranker].max_seq_tokens`), in tokens. Values that are zero,
/// unparseable, or above the model ceiling
/// (`crate::reranker::CROSS_ENCODER_MAX_SEQ`) fall through to the
/// `[reranker]` section, then to the compiled default
/// (`crate::reranker::RERANK_MAX_SEQ_DEFAULT`).
pub const ENV_RERANK_MAX_SEQ: &str = "AI_MEMORY_RERANK_MAX_SEQ";

/// #1691/n14 — env override for the recall-reranker score floor.
/// Value grammar (case-insensitive): `off` | `absolute:<f>` |
/// `relative:<f>` (see [`crate::reranker::RerankerScoreFloor::parse`]).
/// Highest-precedence layer of the score-floor ladder
/// (env > `[reranker].score_floor` > compiled default
/// [`crate::reranker::RerankerScoreFloor::Off`]). Unparseable values
/// fall through to the next layer.
pub const ENV_RERANK_SCORE_FLOOR: &str = "AI_MEMORY_RERANK_SCORE_FLOOR";

/// #1867 B7-RR-2 (G7-step2) — env override for the neural cross-encoder
/// worker-pool size (the number of batcher threads that run BERT forward
/// passes over the shared `Arc<BertModel>`). Highest-precedence layer of
/// the pool-size ladder (env > detected available parallelism); the
/// resolved value is clamped to `1..=crate::reranker::RERANK_POOL_MAX`.
/// Zero / unparseable values fall through to the detected default. See
/// [`crate::reranker::resolve_reranker_pool_size`].
pub const ENV_RERANK_POOL_SIZE: &str = "AI_MEMORY_RERANK_POOL_SIZE";

/// v0.8.0 #1749 — env override for `[curator.compaction].enabled`. Truthy
/// (`1`/`true`) or falsy (`0`/`false`) wins over config; anything else falls
/// through to the config field then the compiled default `false`.
pub const ENV_COMPACTION_ENABLED: &str = "AI_MEMORY_COMPACTION_ENABLED";

/// #1393 sub-unit 2 — env override for the transcript-classify pass
/// activation (`[curator].transcript_classify_enabled`). Uniform ladder:
/// this env > config field > compiled `false`. See
/// [`crate::config::AppConfig::resolve_transcript_classify_enabled`].
pub const ENV_TRANSCRIPT_CLASSIFY_ENABLED: &str = "AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED";

/// v0.8.0 #1750 — env override for `[curator.compaction].cosine_threshold`.
/// A parseable `f32` in `(0.0, 1.0]` wins over config; an unparseable or
/// out-of-range value falls through to the config field then the compiled
/// default (`0.75`, `crate::curator::cluster::DEFAULT_COSINE_THRESHOLD`).
pub const ENV_COMPACTION_COSINE_THRESHOLD: &str = "AI_MEMORY_COMPACTION_COSINE_THRESHOLD";

/// v0.8.1 W1 (#1821 / gap G29) — env override for
/// `[security].secret_screen_mode`. A valid `off` / `redact` / `refuse`
/// token wins; an unparseable value falls through to the config field then
/// the compiled default [`crate::secret_screen::SecretScreenMode::Refuse`].
pub const ENV_SECRET_SCREEN_MODE: &str = "AI_MEMORY_SECRET_SCREEN_MODE";

/// v0.9.0 G8 (#1825) — content-id (cid) enforcement posture. When set to
/// a truthy token (`1` / `true` / `yes` / `on`, case-insensitive) the
/// verify + federation-receive paths LOG a `WARN` on a cid mismatch under
/// the `cid.enforce` target instead of the default `INFO`/detect-only
/// posture. Enforcement is DETECT-AND-LOG only — it NEVER refuses a
/// federated write (a receive-time refusal would break CRDT convergence /
/// capture-first, the same posture as secret-screen REDACT). Unset /
/// unparseable → detect-and-log default.
pub const ENV_CID_ENFORCE: &str = "AI_MEMORY_CID_ENFORCE";

/// v1.0.0 (#3113) — env knob turning the migration core-relation report
/// into a REFUSAL.
///
/// Several sqlite ladder arms are gated on an existence probe and SKIP when
/// the relation is absent (a legitimate test-fixture / archive-less shape),
/// but the tail of `migrate` then stamps the tip anyway — so a POPULATED
/// database that LOST a core relation upgrades "successfully" with the
/// integrity controls that version implies never applied. See
/// [`crate::storage::schema_integrity`].
///
/// Unset / falsy (the default) = report only: a loud structured WARN plus a
/// `doctor` signal, behaviour otherwise byte-identical to pre-#3113 — apart
/// from a `sqlite_master` probe read error, which FAILS CLOSED: it propagates
/// and rolls the ladder back rather than being coerced into "nothing missing"
/// (the #2445 tri-state-stamp-read precedent). That is the one behavioural
/// difference the default posture can produce, and it is deliberate. Truthy
/// (`1` / `true` / `yes` / `on`, case-insensitive) = the migration REFUSES to
/// stamp, rolling back with the database unchanged and still readable at its
/// current version.
///
/// Default-off is deliberate: defaulting to refuse would turn every existing
/// high-stamp fixture and archive-less deployment into a hard boot failure —
/// a fleet-wide availability regression for no data-integrity gain, since the
/// check mutates nothing. Reporting is unconditional; enforcement is a fleet
/// decision.
pub const ENV_MIGRATION_REQUIRE_CORE_TABLES: &str = "AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES";

/// v1.0.0 (#3172) — operator ACKNOWLEDGEMENT for a detected append-only
/// lineage-relation regression (the SCHEMA-masks-data-loss class).
///
/// Unlike [`ENV_MIGRATION_REQUIRE_CORE_TABLES`] (which is opt-IN to REFUSE,
/// because a missing ladder-only relation is AMBIGUOUS with a benign empty
/// fixture), the lineage high-water gate FAILS CLOSED by DEFAULT: a live
/// `agent_lineage` count that fell BELOW a mark this database previously
/// recorded is unambiguous loss (the relation is append-only), so refusing it
/// can never brick a genuinely fresh or archive-less deployment — their mark is
/// absent or zero. This knob is therefore the reverse polarity: it is the
/// explicit-intent OVERRIDE an operator sets to acknowledge a real loss (e.g. a
/// deliberate purge) and proceed, which RESETS the high-water mark to the
/// current count and is not reversible. See
/// [`crate::storage::schema_integrity::enforce_lineage_watermarks`].
pub const ENV_ALLOW_LINEAGE_REGRESSION: &str = "AI_MEMORY_ALLOW_LINEAGE_REGRESSION";

/// `#1055` / `#10830` (`STD5-P1-5`) — escape hatch allowing group/world-readable
/// TLS key passphrase files; refused under `asi-hard`.
pub const ENV_PASSPHRASE_FILE_ALLOW_LAX_PERMS: &str = "AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS";

/// `#1053` / `#10830` (`STD5-P1-5`) — escape hatch allowing SSRF URL guard
/// DNS-resolution fail-open; refused under `asi-hard`.
pub const ENV_SSRF_GUARD_ALLOW_DNS_FAIL: &str = "AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL";

/// v0.8.0 #1734 (PE-1) — env override for `[hooks].enforce_mode`. A valid
/// `off` / `advisory` / `enforce` token (case-insensitive) wins over config;
/// anything else falls through to the config field then the compiled default
/// [`crate::hooks::HookEnforceMode::Off`].
pub const ENV_HOOKS_ENFORCE_MODE: &str = "AI_MEMORY_HOOKS_ENFORCE_MODE";

/// v0.8.0 #1764 — env-only knob for the reflection-corpus DECORRELATION
/// VISIBILITY probe (DeepMind From-AGI-to-ASI audit rec #1; 5-agent vote
/// `4d3ea1c5`). A valid `off` / `advisory` / `enforce` token (case-insensitive)
/// selects the mode; anything else (incl. unset) falls through to the compiled
/// default [`crate::config::ReflectDecorrelationMode::Advisory`] (**v1.0.0**, #1952 — the probe
/// runs + WARNs by default; set `=off` to opt out). Env-only direct-read (no
/// `[curator]` field, mirroring #1718/#1765) — no `config_precedence` entry.
/// `enforce` is the opt-in write-time attested-monoculture REFUSAL (shipped
/// D3-021/#1767, v0.9.0); enforce-**as-default** is the tracked v1.x lane
/// (D3-021 → D3-031 → D3-060). See [`crate::config::reflect_decorrelation_mode`].
pub const ENV_REFLECT_DECORRELATION_MODE: &str = "AI_MEMORY_REFLECT_DECORRELATION_MODE";

/// #2044 (v1.0.0, #2032-A / H1+M1) — env-only tri-state for the HTTP-surface
/// per-agent-key principal-binding gate (`off` / `advisory` / `enforce`). Env >
/// compiled default [`crate::config::HttpIdentityMode::Advisory`]. A recognised token wins;
/// anything else (incl. unset) yields the v1.0.0 default `advisory` (rides the
/// existing ownership-filtering switch → inert + zero WARN for a single-operator
/// deployment that has enrolled no per-agent keys). See
/// [`crate::config::http_attested_identity_mode`]. Direct-read knob (not clap-bound / not a
/// `[section]` field), so no `config_precedence` `[limits]`-style entry — the
/// precedence test lives alongside the resolver (mirrors #1718/#1765).
pub const ENV_HTTP_ATTESTED_IDENTITY: &str = "AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY";

/// v0.8.0 #1764 — env-only override for the producer-dominance threshold above
/// which the decorrelation probe emits an advisory (a parseable `f64` in
/// `(0.0, 1.0]` wins; unparseable / out-of-range falls through to the compiled
/// default [`crate::curator::decorrelation_probe::DEFAULT_DOMINANCE_THRESHOLD`]
/// = `0.8`). See [`crate::config::reflect_decorrelation_dominance_threshold`].
pub const ENV_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD: &str =
    "AI_MEMORY_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD";

/// v0.7.0 (a) — env override for the postgres pool ceiling
/// (`postgres_pool_max_connections`). Byte-matches the name documented
/// in `docs/enterprise-deployment.md §5.6`.
pub const ENV_PG_POOL_MAX: &str = "AI_MEMORY_PG_POOL_MAX";
/// v0.7.0 (a) — env override for the postgres pool floor
/// (`postgres_pool_min_connections`). Byte-matches the name documented
/// in `docs/enterprise-deployment.md §5.6`.
pub const ENV_PG_POOL_MIN: &str = "AI_MEMORY_PG_POOL_MIN";
/// v0.7.0 (a) — env override for the pool acquire-timeout
/// (`postgres_acquire_timeout_secs`), in whole seconds.
pub const ENV_PG_ACQUIRE_TIMEOUT_SECS: &str = "AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS";

/// #1067 — env carrying the LLM Bearer-auth secret; highest-precedence
/// layer of the `[llm]` API-key resolution ladder ([`KeySource`]).
pub const ENV_LLM_API_KEY: &str = "AI_MEMORY_LLM_API_KEY";

/// #1598 — env override for the embedding backend selector
/// (`[embeddings].backend`). Same accepted values as the section
/// field: `ollama`, any #1067 alias, or `openai-compatible`.
pub const ENV_EMBED_BACKEND: &str = "AI_MEMORY_EMBED_BACKEND";
/// #1598 — env override for the embedding endpoint base URL
/// (`[embeddings].base_url` / `[embeddings].url`).
pub const ENV_EMBED_BASE_URL: &str = "AI_MEMORY_EMBED_BASE_URL";
/// #1598 — env override for the embedding model id
/// (`[embeddings].model`).
pub const ENV_EMBED_MODEL: &str = "AI_MEMORY_EMBED_MODEL";
/// #1598 — env carrying the embedding Bearer-auth secret;
/// highest-precedence layer of the `[embeddings]` API-key resolution
/// ladder (mirrors [`ENV_LLM_API_KEY`]).
pub const ENV_EMBED_API_KEY: &str = "AI_MEMORY_EMBED_API_KEY";
/// #38 — env override for the embedding backfill batch size
/// (`[embeddings].backfill_batch`). Hoisted from a raw literal in the
/// resolver per the no-hardcoded-literals discipline (#1598).
pub const ENV_EMBED_BACKFILL_BATCH: &str = "AI_MEMORY_EMBED_BACKFILL_BATCH";

/// #3329 — env override for the boot embedding-backfill posture
/// (`[embeddings].backfill_on_boot`). Values (case-insensitive):
/// `background` (default) | `blocking` | `off`. See [`crate::config::BackfillOnBoot`] and
/// [`crate::config::AppConfig::resolve_embed_backfill_on_boot`].
pub const ENV_EMBED_BACKFILL_ON_BOOT: &str = "AI_MEMORY_EMBED_BACKFILL_ON_BOOT";

/// v1.0.0 [#2626] — env override for the embedding vector DIMENSION
/// (`[embeddings].dim`).
///
/// # Why this exists
///
/// Every other embeddings knob had an env form (`AI_MEMORY_EMBED_BACKEND`,
/// `_MODEL`, `_BASE_URL`, `_API_KEY`) and the dim did not, so an
/// env-configured deployment — containers, systemd, CI, i.e. the most
/// natural deployment path — could not express it AT ALL. One model id
/// therefore resolved to two different widths depending on which
/// configuration path an operator used: `google/gemini-embedding-2` is
/// 3072 from the compiled [`crate::config::KNOWN_EMBEDDING_DIMS`] table (its NATIVE width)
/// but 768 on a fleet that pins `[embeddings].dim = 768` to match its
/// pgvector `vector(768)` columns. The surprising value was the DEFAULT, the
/// deliberate one was unreachable, and both nodes logged a successful
/// embedder load. Downstream that converts into the re-type-and-NULL path
/// (#2567): the durable memory TEXT survives, but a fleet silently discards
/// its vectors and degrades to keyword recall.
///
/// # Semantics
///
/// Same meaning as `[embeddings].dim` and strictly higher precedence
/// (env > config file > compiled table), so a container can reproduce a
/// file-configured fleet's vector space exactly. For Matryoshka-capable API
/// models it is sent as the wire `dimensions` param, so the vendor returns a
/// truncated vector at exactly this width
/// ([`crate::config::ResolvedEmbeddings::requested_dim`]).
///
/// A value that is not a POSITIVE integer FAILS CLOSED: the resolved dim
/// becomes UNKNOWN rather than falling through to the compiled table. Falling
/// through would resolve the model's native width — the very value the
/// operator was trying to override — so a typo would silently produce the
/// wrong vector space, which is the class this knob exists to remove.
/// See [`crate::config::resolve_embed_dim_pin`].
///
/// [#2626]: https://github.com/alphaonedev/ai-memory-mcp/issues/2626
pub const ENV_EMBED_DIM: &str = "AI_MEMORY_EMBED_DIM";

/// v0.9.0 P0-1 (#1869) — cadence (whole seconds) of the dedicated
/// recall-access FOLD loop. Default `60`. `0` disables the dedicated
/// loop — the fold then rides the gc tick only (every
/// `GC_INTERVAL_SECS` = 30 min), so access-count freshness degrades
/// to that cadence. Invalid / unparseable values fall back to the
/// default.
pub const ENV_ACCESS_FOLD_INTERVAL_SECS: &str = "AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS";

/// Compiled-default fold-loop cadence in seconds (see
/// [`ENV_ACCESS_FOLD_INTERVAL_SECS`]).
pub const DEFAULT_ACCESS_FOLD_INTERVAL_SECS: u64 = 60;

/// One-shot latch primitive backing the v0.10.0 WARN-carrier release
/// (Gate-1', #1972): the secure-default-flip WARNs for the federation
/// fed-sig defaults (#1954) and the decorrelation advisory (#1952).
/// (The #1953 `AI_MEMORY_RECALL_TOUCH_SYNC` deprecation WARN this
/// latch also carried was removed at v1.0.0 along with the knob
/// itself — recall is now unconditionally pure.)
///
/// Returns `true` on the FIRST call for a given `latch` and `false` on
/// every subsequent call, so a WARN fires once per process rather than
/// once per invocation. Relaxed ordering is sufficient: the only
/// invariant is "emit at most once", with no happens-before relation
/// to any other state.
pub fn one_shot_latch_take(latch: &std::sync::atomic::AtomicBool) -> bool {
    !latch.swap(true, std::sync::atomic::Ordering::Relaxed)
}

/// Compiled-default embedding model id (the v0.7.0 autonomous-tier
/// nomic default), shared by the resolver and its precedence tests.
pub(crate) const DEFAULT_EMBED_MODEL: &str = "nomic-embed-text-v1.5";
/// Compiled-default embedding backfill batch size.
pub(crate) const DEFAULT_EMBED_BACKFILL_BATCH: u32 = 100;

/// Generic "planned but not implemented" marker used by v2 capability
/// fields whose underlying subsystem is on the roadmap but not in this
/// build. Operators reading the JSON can distinguish "disabled but
/// available" from "not in this build" by inspecting `planned`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedFeature {
    /// `true` when the feature exists only on the roadmap.
    pub planned: bool,
    /// Earliest release that is expected to ship the feature, e.g.
    /// `"v0.7+"` or `"v0.8+"`. Free-form string; clients should treat
    /// it as advisory.
    pub version: String,
    /// `true` only when the feature is built **and** turned on in this
    /// daemon. Always `false` when `planned == true`.
    pub enabled: bool,
}

impl PlannedFeature {
    /// A planned-not-yet-shipped feature. `enabled = false`.
    #[must_use]
    pub fn planned(version: &str) -> Self {
        Self {
            planned: true,
            version: version.to_string(),
            enabled: false,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(super) fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// v1.0.0 #3385 — compiled default for `archive_on_gc`: archive expired
/// memories into `archived_memories` BEFORE the TTL sweep deletes them, so
/// eviction stays reversible. The unsafe value is `false` (permanent
/// hard-delete, no rollback) and it is never the default — an operator has
/// to ask for it, and [`AppConfig::warn_if_archive_on_gc_disabled`] says so
/// at boot when they do.
pub(super) const DEFAULT_ARCHIVE_ON_GC: bool = true;

/// Application sub-directory under the platform config root
/// ([`dirs::config_dir`]). Kept in lockstep with the identity key dir
/// (`dirs::config_dir().join("ai-memory/keys")`, `src/identity/keypair.rs`)
/// and the hooks resolver (`dirs::config_dir().join("ai-memory/hooks.toml")`,
/// `src/hooks/config.rs`) so `config.toml` never splits off from the keys /
/// hooks root on a host that sets `XDG_CONFIG_HOME` (#3002).
pub(super) const CONFIG_APP_DIR: &str = "ai-memory";

/// The PRE-#3002 config location, relative to `$HOME`:
/// `~/.config/ai-memory/config.toml`. Retained ONLY as a read-side
/// compatibility fallback (see [`AppConfig::config_path`]) so the #3002 move
/// to `dirs::config_dir()` cannot orphan a config an operator already has on
/// a host that sets `XDG_CONFIG_HOME` to something other than `~/.config`.
pub(super) const LEGACY_CONFIG_DIR: &str = ".config/ai-memory";
pub(super) const CONFIG_FILE: &str = "config.toml";

/// The HuggingFace hub cache directory-name segment: `$HOME/.cache/`**`huggingface`**`/hub`
/// (or `$HF_HOME/hub`). Named here so `src/embeddings.rs` — outside the
/// vendor-literal allowlist — reads it as `crate::config::HF_CACHE_DIR_NAME`
/// instead of an inline `"huggingface"` literal (#3820 / pm-v3.1 vendor-monoculture).
pub const HF_CACHE_DIR_NAME: &str = "huggingface";

/// `sysexits.h` `EX_CONFIG` — the process exit code this binary uses for
/// "the operator's configuration is unusable; nothing was started".
///
/// Single-sourced here (#3166) so the boot-refusal call sites in
/// `src/main.rs` cannot drift from one another or re-spell the literal.
pub const EX_CONFIG: i32 = 78;

/// Thin wrapper around `std::env::var` so dynamic env-key lookups stay
/// centralized in one module (census #10286).
#[must_use]
pub(super) fn read_env_var(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(name)
}

#[cfg(test)]
pub(super) fn test_pid() -> u32 {
    std::process::id()
}

/// Remove a slice of test environment variables while holding the crate-wide
/// env lock.
#[cfg(test)]
pub(super) fn remove_env_vars(keys: &[&str]) {
    for key in keys {
        // SAFETY: callers hold env_var_lock() (crate-wide test_env_mutex).
        unsafe { std::env::remove_var(key) };
    }
}
