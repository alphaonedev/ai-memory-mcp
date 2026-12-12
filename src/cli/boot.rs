// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory boot` — universal session-boot context primitive (issue #487).
//!
//! Every AI-agent integration recipe (Claude Code SessionStart hook, Cursor
//! `.cursorrules` boot directive, Cline / Continue / Windsurf system-message,
//! Codex CLI / Claude Agent SDK / OpenAI Apps SDK programmatic prepend,
//! OpenClaw built-in, local models via LM Studio / Ollama / vLLM) calls this
//! same subcommand and consumes its stdout as the agent's first-turn context.
//!
//! Boot deliberately does **not** load the embedder. It returns the
//! most-recently-accessed memories in the inferred namespace, falls back to
//! the most-recently-accessed memories globally if the namespace is empty,
//! clusters near-duplicates (#3352) so a `--limit` budget prefers distinct
//! facts, and clamps output to a token budget so a misconfigured agent
//! can't bloat its first turn.
//!
//! Failure modes are graceful by default:
//! - DB unavailable + `--quiet`: exit 0, empty stdout (a hook that fails
//!   here would otherwise wedge the agent's session).
//! - DB unavailable + no `--quiet`: write the error to stderr, emit only
//!   the header on stdout, still exit 0.
//! - No memories found: emit the header (or nothing with `--no-header`),
//!   exit 0.
//!
//! ## Diagnostic manifest (PR-4 of #487)
//!
//! Boot's header is a transparent, multi-field manifest — never a black box.
//! Every field reflects a fact about *this* invocation so agents and humans
//! always know exactly what was loaded and what's configured. Fields:
//!
//! - `version`     — binary version (`CARGO_PKG_VERSION` at compile time)
//! - `db`          — resolved DB path + schema version + total live memories
//! - `tier`        — active feature tier and *configured* (not loaded)
//!                   embedder / reranker / llm models
//! - `latency`     — wall-clock from `run()` entry to header emit
//! - `namespace`   — resolved namespace + how many memories matched

use crate::boot_cluster::{
    BOOT_PAYLOAD_LIST_CAP, ClusteredMemory, cluster_payload, memory_json_with_similar,
    overfetch_limit,
};
use crate::cli::CliOutput;
use crate::cli::helpers::{human_age, id_short};
use crate::config::AppConfig;
use crate::models::field_names;
use crate::{db, models, toon};
use anyhow::Result;
use clap::Args;
use models::Tier;
use std::path::Path;
use std::time::Instant;

/// Lower bound of the DB-schema range this binary supports. Below this
/// we emit a `warn-schema-unsupported` manifest header so the user
/// knows their `ai-memory` binary is too new for an old DB. Set to the
/// v0.6.3 baseline (16) — older schemas won't have the columns the
/// recall pipeline expects. v0.6.3.1 (PR-9h / issue #487 PR #497 req #72).
pub const MIN_SUPPORTED_SCHEMA: u32 = 16;

/// Upper bound of the DB-schema range this binary supports.
///
/// Derived from the schema-version SSOT
/// [`crate::storage::migrations::current_schema_version()`] — NOT a
/// hand-maintained literal. A binary supports DBs up to the schema its
/// own migration ladder produces; the next schema bump therefore moves
/// this bound automatically with no edit here. Both the sqlite and
/// postgres ladders land at the same version in lockstep — see
/// `docs/MIGRATION_v0.7.md` for the per-version column inventory and
/// `migrations/{sqlite,postgres}/` for the SQL.
///
/// **Current value: tracks `current_schema_version()` (v57 at v0.7.0
/// release).** The const auto-resolves from the SSOT at
/// `crate::storage::migrations::CURRENT_SCHEMA_VERSION`; this docstring
/// names the v0.7.0-release tip for narrative continuity but the value
/// will move on every schema bump WITHOUT requiring a docstring edit.
/// For the canonical current value at any HEAD, run
/// `ai-memory --version` (boot manifest prints the resolved schema)
/// or grep `CURRENT_SCHEMA_VERSION` in `src/storage/migrations.rs`. The
/// `scripts/check-docs-vs-ssot.sh` drift gate keeps narrative anchors
/// honest across operator-facing docs.
///
/// v0.7.0 ladder summary (v48 → v53):
/// v48 added `federation_push_dlq` (#933); v49 added 14 nullable
/// `archived_memories` columns (#1025); v50 extended `agent_quotas`
/// PK with `namespace` (#1156); v51 added `federation_nonce_cache` (#1255
/// / PR #1296); v52 added `transcript_line_dedup` backing #1389
/// L4/RFC-0001 capture_turn; v53 scoped the `memories_au` FTS5 trigger
/// to `(title, content, tags)` only (R5.F5.2 / #1418).
///
/// When a DB's `schema_version` exceeds this, the binary is too old
/// for a newer DB and we surface a `warn-schema-unsupported` manifest
/// header so the user knows to upgrade. v0.6.3.1 (PR-9h / issue #487
/// PR #497 req #72).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub const MAX_SUPPORTED_SCHEMA: u32 = crate::storage::migrations::current_schema_version() as u32;

/// Pure boundary check: `true` when `v` lies within
/// `[MIN_SUPPORTED_SCHEMA, MAX_SUPPORTED_SCHEMA]`. Extracted so the
/// boundary semantics (inclusive both ends) can be unit-tested without
/// needing a synthetic DB whose `schema_version` lies outside the
/// migration ladder's reach. v0.6.3.1 (PR-9h / issue #487 PR #497 req
/// #72).
#[must_use]
pub fn schema_in_supported_range(v: u32) -> bool {
    v >= MIN_SUPPORTED_SCHEMA && v <= MAX_SUPPORTED_SCHEMA
}

/// Default budget — large enough for ~10 toon-compact rows, small enough that
/// a misconfigured hook can't wedge the first turn with megabytes of context.
const DEFAULT_BUDGET_TOKENS: usize = 4096;

/// Approximate tokens-per-character for cl100k_base / English text. Used for
/// the cheap budget clamp. Real tokenization happens elsewhere (recall_hybrid);
/// boot's budget is advisory and only needs to be in the right order of
/// magnitude to bound output cost.
const TOKENS_PER_CHAR: f32 = 0.25;

/// Sentinel used in manifest fields that couldn't be resolved on this
/// invocation — most often because the DB itself is unreachable, so
/// schema/total/etc. simply don't have an answer.
const UNAVAILABLE: &str = "<unavailable>";

/// Output formats supported by `ai-memory boot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootFormat {
    /// Human-readable bulleted list (the default — works in any agent's
    /// system message and is easiest to scan).
    Text,
    /// JSON object: `{namespace, count, memories: [...]}`. For programmatic
    /// integrations (Claude Agent SDK, Apps SDK, Codex CLI prepend).
    Json,
    /// TOON-compact (the canonical token-efficient memory format).
    /// Mirrors the wire shape `memory_recall` returns over MCP.
    Toon,
}

impl BootFormat {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "toon" | "toon-compact" | crate::toon::FORMAT_TOON_COMPACT => Ok(Self::Toon),
            other => Err(anyhow::anyhow!(
                "unknown --format value: {other} (expected: text | json | toon)"
            )),
        }
    }
}

/// Args for `ai-memory boot`. Every field has a defaulted value so the
/// subcommand is safe to invoke with no arguments — that is the contract
/// every integration recipe relies on.
#[derive(Args, Debug)]
pub struct BootArgs {
    /// Override the inferred namespace. Default: derived from the current
    /// working directory via the same `auto_namespace` helper used by
    /// `ai-memory store` (git remote name → cwd basename → "global").
    #[arg(long)]
    pub namespace: Option<String>,
    /// Maximum number of memories to return. Clamped to `[1, 50]`.
    #[arg(long, default_value_t = 10)]
    pub limit: usize,
    /// Approximate token budget for the rendered output. Cumulative
    /// character count divided by 4 ≈ tokens; boot stops adding rows
    /// when the next row would exceed the budget. Set to 0 to disable.
    #[arg(long, default_value_t = DEFAULT_BUDGET_TOKENS)]
    pub budget_tokens: usize,
    /// Output format: `text` (default), `json`, or `toon`.
    #[arg(long, default_value = "text")]
    pub format: String,
    /// Suppress the `# ai-memory boot context (...)` header line.
    /// Useful when the integration recipe wraps boot output inside
    /// its own framing.
    #[arg(long, default_value_t = false)]
    pub no_header: bool,
    /// Exit 0 with empty stdout if the DB is unavailable or no memories
    /// are found. Without this flag, errors land on stderr and stdout
    /// gets the header only. Hooks should pass `--quiet` so a failed
    /// boot never wedges the agent's first turn.
    #[arg(long, default_value_t = false)]
    pub quiet: bool,
    /// Override `auto_namespace`'s working-directory inference. Useful
    /// when the hook fires before the agent has chdir'd into the
    /// project root.
    #[arg(long, value_name = "PATH")]
    pub cwd: Option<std::path::PathBuf>,
}

/// Resolve the boot namespace. Explicit `--namespace` wins; otherwise
/// `auto_namespace` runs against the optional `--cwd` (or the current
/// process's CWD if unset).
fn resolve_namespace(args: &BootArgs) -> String {
    if let Some(ref ns) = args.namespace {
        return ns.clone();
    }
    if let Some(ref cwd) = args.cwd {
        let _ = std::env::set_current_dir(cwd);
    }
    // #1590 — configured [storage].default_namespace beats the git/cwd
    // inference; unconfigured deployments keep the historical ladder.
    crate::cli::helpers::resolve_namespace(None)
}

/// Pull the boot set from the DB. Two-stage:
///   1. List most-recently-accessed memories in the resolved namespace.
///   2. If empty, fall back to the most-recently-accessed memories at
///      tier=Long globally (cross-project context for greenfield checkouts).
fn fetch_boot_memories(
    conn: &rusqlite::Connection,
    namespace: &str,
    limit: usize,
) -> Result<(Vec<models::Memory>, String)> {
    // Stage 1: namespace-scoped list.
    let primary = db::list(
        conn,
        Some(namespace),
        None,
        limit,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )?;
    // v1.0.0 #3348 — `ai-memory boot` had NO visibility filter at all: on a
    // shared store it listed other agents' `_messages/*` inbox mail and the
    // `_agents` registry as boot context. Routed through the visibility SSOT,
    // which withholds substrate namespaces unless the request names one and
    // applies the canonical owner/inbox predicate when an identity resolves.
    let vis_caller = crate::identity::resolve_read_visibility_caller();
    let primary = filter_boot_visible(primary, vis_caller.as_deref(), Some(namespace));
    if !primary.is_empty() {
        return Ok((primary, namespace.to_string()));
    }
    // Stage 2: global tier=Long fallback. The "" sentinel signals
    // "no namespace match found; surfacing global context" to the
    // formatter so it can flag the divergence in the header.
    let fallback = db::list(
        conn,
        None,
        Some(&Tier::Long),
        limit,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )?;
    // Stage 2 is UNSCOPED by construction (the global fallback), so no
    // substrate row is eligible here at all.
    let fallback = filter_boot_visible(fallback, vis_caller.as_deref(), None);
    Ok((fallback, String::new()))
}

/// v1.0.0 #3348 — the one place `boot` applies the visibility SSOT, so the two
/// stages cannot drift apart.
fn filter_boot_visible(
    mems: Vec<models::Memory>,
    caller: Option<&str>,
    requested_namespace: Option<&str>,
) -> Vec<models::Memory> {
    mems.into_iter()
        .filter(|m| crate::visibility::is_readable_on_query(m, caller, requested_namespace))
        .collect()
}

/// Cumulative character → approximate-tokens budget clamp over clustered
/// boot rows. Always keeps the first memory (R1 always-return-at-least-one
/// parity with `memory_recall`). Preserves #3352 `similar_count`.
fn clamp_clustered(mems: Vec<ClusteredMemory>, budget_tokens: usize) -> Vec<ClusteredMemory> {
    if budget_tokens == 0 || mems.is_empty() {
        return mems;
    }
    let mut chars_so_far: usize = 0;
    let mut out = Vec::with_capacity(mems.len());
    for (idx, item) in mems.into_iter().enumerate() {
        let row_chars = item.memory.title.len() + item.memory.namespace.len() + 80;
        let projected_tokens =
            ((chars_so_far + row_chars) as f32 * TOKENS_PER_CHAR).ceil() as usize;
        if idx > 0 && projected_tokens > budget_tokens {
            break;
        }
        chars_so_far += row_chars;
        out.push(item);
    }
    out
}

/// Boot status — encodes the diagnostic the agent (and the human running
/// it) sees on every invocation. End users asked for an always-visible
/// signal so a missing memory context is a known state, not a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootStatus {
    /// Found memories in the requested namespace. Normal happy path.
    OkLoaded,
    /// Requested namespace had no memories; falling back to global Long tier.
    InfoFallback,
    /// Both the requested namespace and the global fallback were empty.
    /// First-run condition for greenfield checkouts. Not an error.
    InfoEmpty,
    /// Requested DB path does not exist or could not be opened. With
    /// `--quiet` stdout is empty (hooks); without it the header surfaces
    /// the warning so
    /// the agent can say "I would have loaded context but couldn't" rather
    /// than silently appearing memory-less.
    WarnDbUnavailable,
    /// DB opened cleanly but its `schema_version` falls outside the
    /// `[MIN_SUPPORTED_SCHEMA, MAX_SUPPORTED_SCHEMA]` range this binary
    /// implements. We still proceed (boot exits 0 — never wedge the
    /// agent's first turn) but the manifest tells the user to run
    /// `ai-memory doctor` and consider upgrading. v0.6.3.1 (PR-9h /
    /// issue #487 PR #497 req #72).
    WarnSchemaUnsupported { db_schema: u32 },
    /// #2445 / #8683 - `db::open` refused because the database is AHEAD of
    /// this binary. The note is the one shared `schema_guard` refusal text
    /// every entry path prints, not a boot-private string.
    WarnSchemaAhead { observed: i64, supported: i64 },
    /// v1.0.0 #2564 — `db::open` refused because the recorded schema
    /// stamp is zero / negative / deleted on a database that holds
    /// durable rows. Distinct from [`Self::WarnSchemaUnsupported`]:
    /// that one says "install a newer (or older) binary"; this one
    /// says "your stamp row was destroyed — snapshot first, then
    /// restore the stamp". Mapping the two together printed the
    /// opposite remedy (`consider upgrading`) for a database whose
    /// binary is already the right one.
    WarnSchemaStampInvalid { observed: i64 },
    /// v1.0.0 #2555 — `db::open` refused because the recorded schema stamp is
    /// ABOVE the maximum any real migration ladder can reach (a fabricated /
    /// corrupted `schema_version`, an unconstrained-integer kill-switch).
    /// Distinct from [`Self::WarnSchemaUnsupported`] (a plausible newer schema
    /// → "install a newer binary") and [`Self::WarnSchemaStampInvalid`] (a
    /// destroyed stamp): this one names the repair verb, because no binary ever
    /// wrote the observed version.
    WarnSchemaVersionPoisoned { observed: i64 },
    /// v1.0.0 #3411 / #3434 — `open_existing_read_only` refused because the
    /// recorded schema stamp is strictly BEHIND this binary. Distinct from
    /// [`Self::WarnSchemaUnsupported`] (ahead → "install a newer binary"):
    /// this one names the repair clause of `schema_behind_repair_clause`,
    /// because the binary is already the right one and the database needs
    /// the writer funnel.
    WarnSchemaBehind { observed: i64, supported: i64 },
}

impl BootStatus {
    fn label(self) -> &'static str {
        match self {
            Self::OkLoaded => "ok",
            Self::InfoFallback | Self::InfoEmpty => "info",
            Self::WarnDbUnavailable
            | Self::WarnSchemaUnsupported { .. }
            | Self::WarnSchemaAhead { .. }
            | Self::WarnSchemaStampInvalid { .. }
            | Self::WarnSchemaVersionPoisoned { .. }
            | Self::WarnSchemaBehind { .. } => "warn",
        }
    }
}

/// Read the schema version from the DB's `schema_version` table.
/// Returns the formatted display string (`vN` or `<unavailable>`) and,
/// when the table read succeeded, the parsed integer for in-range checks
/// against `[MIN_SUPPORTED_SCHEMA, MAX_SUPPORTED_SCHEMA]`. The manifest
/// is best-effort: a query error degrades to the sentinel rather than
/// failing boot.
fn read_schema_version(conn: &rusqlite::Connection) -> (String, Option<u32>) {
    match conn.query_row(
        crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
        [],
        |r| r.get::<_, i64>(0),
    ) {
        Ok(v) => {
            let display = format!("v{v}");
            // Negative or absurdly-large values fall back to the
            // sentinel — schema_version is monotonically increasing
            // u32-ish in practice.
            let numeric = u32::try_from(v).ok();
            (display, numeric)
        }
        Err(_) => (UNAVAILABLE.to_string(), None),
    }
}

/// Cheap COUNT of live (non-expired) memories. Same expiry semantics as
/// the recall pipeline: NULL `expires_at` is permanent, otherwise must be
/// in the future. Errors degrade to the sentinel rather than fail boot.
fn count_live_memories(conn: &rusqlite::Connection) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE expires_at IS NULL OR expires_at > ?1",
        rusqlite::params![now],
        |r| r.get::<_, i64>(0),
    )
    .map_or_else(|_| UNAVAILABLE.to_string(), |v| v.to_string())
}

/// Diagnostic manifest assembled before each header emit. Every field is
/// a string so the same struct can carry both real values and the
/// `<unavailable>` sentinel without branching downstream.
///
/// Field semantics:
/// - `version`         — `crate::PKG_VERSION` at compile time
/// - `db_path`         — resolved path the boot ran against
/// - `schema_version`  — `vN` from the DB's `schema_version` table
/// - `total_memories`  — count of live (non-expired) rows
/// - `tier`            — active feature tier name
/// - `embedder`        — *configured* embedder (boot does NOT load it)
/// - `reranker`        — *configured* cross-encoder (or "none")
/// - `llm`             — *configured* LLM model id (or "none")
/// - `latency_ms`      — wall-clock from `run()` entry to emit
/// - `namespace`       — the namespace the body actually came from
/// - `count`           — number of memories included in the body
struct BootManifest {
    version: String,
    db_path: String,
    schema_version: String,
    total_memories: String,
    tier: String,
    embedder: String,
    reranker: String,
    llm: String,
    latency_ms: u128,
    namespace: String,
    count: usize,
    // The status note, used by JSON `note` and (for InfoEmpty / Warn) the
    // multi-line text/toon header expansion.
    note: String,
    status: BootStatus,
    /// PR-9h (#487 PR #497 req #72) — `true` when the DB's
    /// `schema_version` lies within `[MIN_SUPPORTED_SCHEMA,
    /// MAX_SUPPORTED_SCHEMA]`. Surfaced as a top-level JSON field
    /// (`schema_supported`) so SIEMs / fleet dashboards can alert on
    /// schema drift without parsing the free-text status note. `false`
    /// when the DB couldn't be opened or the schema falls outside the
    /// supported range.
    schema_supported: bool,
}

impl BootManifest {
    fn build(
        status: BootStatus,
        namespace: &str,
        count: usize,
        db_path: &Path,
        app_config: &AppConfig,
        schema_version: String,
        total_memories: String,
        latency_ms: u128,
        schema_supported: bool,
    ) -> Self {
        // v0.7.x (#1146) — Boot reports the SAME resolved configuration
        // that the live MCP / HTTP / CLI surfaces will use, instead of
        // the compiled tier preset. The resolver folds CLI flags (none
        // at boot time), AI_MEMORY_LLM_* env vars, the `[llm]` /
        // `[embeddings]` / `[reranker]` config sections, the legacy
        // flat fields, and the compiled fallback through the uniform
        // precedence ladder. The banner emits `backend:model` so the
        // operator can verify wiring at a glance (`llm=xai:grok-4.3`
        // vs `llm=ollama:gemma3:4b` vs `llm=ollama:none`).
        let feature_tier = app_config.effective_tier(None);
        let resolved_llm = app_config.resolve_llm(None, None, None);
        let resolved_emb = app_config.resolve_embeddings();
        let resolved_rer = app_config.resolve_reranker();

        // Embedder: report the resolver's view UNLESS the tier preset
        // disables embeddings entirely (keyword tier), in which case
        // we keep the historical "none" string so existing scrapers
        // continue to recognise a tier-disabled embedder posture.
        let embedder = if feature_tier.config().embedding_model.is_none() {
            "none".to_string()
        } else {
            resolved_emb.model.clone()
        };

        // LLM: `backend:model` provenance. On the Ollama-native wire
        // shape we emit just the model (legacy banner shape) so
        // existing grep'ing tools that match `llm=gemma3:4b` continue
        // to work; on any OpenAI-compatible vendor the full
        // `xai:grok-4.3` shape is emitted so the operator-facing
        // disambiguation is loud. The vendor-literal check lives on
        // `ResolvedLlm` (issue #1174 PR4 — substrate-vendor cleanup)
        // so the banner code never re-names the backend.
        let llm = if resolved_llm.is_ollama_native() {
            resolved_llm.model.clone()
        } else {
            resolved_llm.display_label()
        };

        // Reranker: respect the resolver (which folds `[reranker]` +
        // legacy `cross_encoder`); fall back to tier preset only when
        // neither configured the field.
        let reranker = if resolved_rer.enabled || feature_tier.config().cross_encoder {
            resolved_rer.model.clone()
        } else {
            "none".to_string()
        };

        let note = match status {
            BootStatus::OkLoaded => format!(
                "loaded {count} memor{plural} from ns={namespace}",
                plural = if count == 1 { "y" } else { "ies" }
            ),
            BootStatus::InfoFallback => format!(
                "namespace empty; loaded {count} memor{plural} from global Long tier fallback",
                plural = if count == 1 { "y" } else { "ies" }
            ),
            BootStatus::InfoEmpty => format!(
                "namespace '{namespace}' is empty and no global Long-tier fallback found — \
                 nothing to load (this is normal on a fresh install)"
            ),
            BootStatus::WarnDbUnavailable => format!(
                "db unavailable at {} — proceeding without memory context. \
                 Run `ai-memory doctor` to diagnose. \
                 See https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/integrations/README.md",
                db_path.display()
            ),
            BootStatus::WarnSchemaUnsupported { db_schema } => format!(
                "db schema v{db_schema} unsupported by binary {bin_ver} \
                 (supports v{min}..v{max}); proceeding with degraded context. \
                 Run `ai-memory doctor` and consider upgrading.",
                bin_ver = crate::PKG_VERSION,
                min = MIN_SUPPORTED_SCHEMA,
                max = MAX_SUPPORTED_SCHEMA,
            ),
            BootStatus::WarnSchemaAhead {
                observed,
                supported,
            } => crate::storage::schema_guard::render(
                observed,
                supported,
                crate::storage::schema_guard::BACKEND_SQLITE,
                &db_path.display().to_string(),
            ),
            BootStatus::WarnSchemaStampInvalid { observed } => format!(
                "db schema stamp invalid (observed {observed}) — the version \
                 row is zero, negative or deleted while the database holds \
                 durable rows. Migrating from a zero stamp would replay the \
                 entire ladder over live data with the pre-migration safety \
                 snapshot suppressed. Snapshot first with `ai-memory backup`, \
                 then restore the `schema_version` row (the version this \
                 database was last migrated to). Run `ai-memory doctor` for \
                 the full diagnosis."
            ),
            BootStatus::WarnSchemaVersionPoisoned { observed } => format!(
                "db schema stamp POISONED (observed {observed}) — above the \
                 maximum any real migration ladder can reach. No ai-memory \
                 binary wrote this; it is a fabricated / corrupted \
                 `schema_version` value, so upgrading cannot fix it. Snapshot \
                 first with `ai-memory backup`, then restamp with \
                 `ai-memory doctor --repair-schema-version <N>`. Run \
                 `ai-memory doctor` for the full diagnosis."
            ),
            BootStatus::WarnSchemaBehind {
                observed,
                supported,
            } => format!(
                "db schema v{observed} is behind this binary (v{supported}); \
                 this read-only verb will not migrate. {repair}. \
                 Run `ai-memory doctor`.",
                repair = crate::storage::schema_guard::schema_behind_repair_clause(
                    crate::storage::schema_guard::BACKEND_SQLITE
                ),
            ),
        };

        Self {
            version: crate::PKG_VERSION.to_string(),
            db_path: db_path.display().to_string(),
            schema_version,
            total_memories,
            tier: feature_tier.as_str().to_string(),
            embedder,
            reranker,
            llm,
            latency_ms,
            namespace: namespace.to_string(),
            count,
            note,
            status,
            schema_supported,
        }
    }
}

/// `ai-memory boot` entry point.
#[allow(clippy::too_many_lines)]
pub fn run(
    db_path: &Path,
    args: &BootArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let start = Instant::now();

    // PR-9h (#487 PR #497 req #73) — privacy kill-switch. When the
    // operator sets `[boot] enabled = false` (or
    // `AI_MEMORY_BOOT_ENABLED=0`), boot exits 0 with empty stdout AND
    // empty stderr. The hook injects nothing — true silence for
    // privacy-sensitive hosts. This MUST run before any other side
    // effect (file open, env probe, etc.) so the contract is "boot
    // produces zero output."
    let boot_cfg = app_config.effective_boot();
    if !boot_cfg.effective_enabled() {
        return Ok(());
    }
    let redact_titles = boot_cfg.effective_redact_titles();

    let format = BootFormat::parse(&args.format)?;
    let limit = args.limit.clamp(1, BOOT_PAYLOAD_LIST_CAP);
    let namespace = resolve_namespace(args);

    // Open the DB read-only. A missing path is a refusal, never a
    // create-and-migrate (#3411). On failure, honour `--quiet` as
    // empty stdout (clap + module docs + CLI_REFERENCE): a hook that
    // cannot load context must not inject a warn header into the
    // agent's first turn.
    let conn = match db::open_existing_read_only(db_path) {
        Ok(c) => c,
        Err(e) => {
            if args.quiet {
                return Ok(());
            }
            writeln!(
                out.stderr,
                "ai-memory boot: db unavailable at {}: {e}",
                db_path.display()
            )?;
            if !args.no_header {
                // v1.0.0 #2445 — a schema-AHEAD refusal is reported as the
                // schema-drift warn it actually is, NOT as "db unavailable".
                // `boot` is one of the two verbs an operator reaches for to
                // find out WHY a downgraded node will not start; degrading it
                // to an opaque unavailability message would take the answer
                // away at the exact moment it is needed.
                //
                // v1.0.0 #2564 — the LOW-end twin is a DISTINCT status.
                // `WarnSchemaUnsupported` tells the operator to upgrade
                // (or roll back) the binary; a destroyed stamp needs the
                // opposite action (backup first, then restore the stamp).
                // Mapping the two together printed "consider upgrading"
                // for a database whose binary is already the right one.
                // `observed` is the raw i64 so a negative stamp cannot
                // be reported as schema v0-of-a-too-new-binary.
                let ahead = crate::storage::schema_guard::schema_ahead_of(&e);
                let status = ahead
                    .map(|ahead| BootStatus::WarnSchemaAhead {
                        observed: ahead.observed,
                        supported: ahead.supported,
                    })
                    .or_else(|| {
                        crate::storage::schema_guard::schema_stamp_zeroed(&e).map(|zeroed| {
                            BootStatus::WarnSchemaStampInvalid {
                                observed: zeroed.observed,
                            }
                        })
                    })
                    // v1.0.0 #2555 — a POISONED ledger gets its OWN status so
                    // the manifest names the repair verb, not "consider
                    // upgrading" (no newer binary wrote a fabricated version).
                    .or_else(|| {
                        crate::storage::schema_guard::schema_version_poisoned(&e).map(|poisoned| {
                            BootStatus::WarnSchemaVersionPoisoned {
                                observed: poisoned.observed,
                            }
                        })
                    })
                    .or_else(|| {
                        crate::storage::schema_guard::schema_behind_read_only(&e).map(|behind| {
                            BootStatus::WarnSchemaBehind {
                                observed: behind.observed,
                                supported: behind.supported,
                            }
                        })
                    })
                    .unwrap_or(BootStatus::WarnDbUnavailable);
                let mut manifest = BootManifest::build(
                    status,
                    &namespace,
                    0,
                    db_path,
                    app_config,
                    UNAVAILABLE.to_string(),
                    UNAVAILABLE.to_string(),
                    start.elapsed().as_millis(),
                    false, // schema_supported: DB unavailable → unknown → false
                );
                // #8683: the refusal's own detail (it also covers the
                // hatch-mismatch wording) is the note, verbatim.
                if let Some(ahead) = ahead {
                    manifest.note.clone_from(&ahead.detail);
                }
                emit_status_header(out, &manifest, format)?;
            }
            return Ok(());
        }
    };

    // Cheap diagnostic lookups. Both degrade to the sentinel rather than
    // fail the boot — the manifest is best-effort.
    let (schema_version, schema_int) = read_schema_version(&conn);
    let total_memories = count_live_memories(&conn);

    // PR-9h (#487 PR #497 req #72) — version-drift detection. If the
    // DB's schema lies outside `[MIN, MAX]`, surface a warn-schema
    // header. Boot still exits 0 (consistent with WarnDbUnavailable —
    // never wedge the agent's first turn). When schema_int is None
    // (parse failure / unreadable table) we treat schema as unsupported
    // for SIEM purposes but otherwise carry on with the existing
    // status flow.
    let schema_supported = schema_int.is_some_and(schema_in_supported_range);
    if let Some(v) = schema_int
        && !schema_in_supported_range(v)
    {
        if !args.no_header {
            let manifest = BootManifest::build(
                BootStatus::WarnSchemaUnsupported { db_schema: v },
                &namespace,
                0,
                db_path,
                app_config,
                schema_version,
                total_memories,
                start.elapsed().as_millis(),
                false,
            );
            emit_status_header(out, &manifest, format)?;
        }
        return Ok(());
    }

    // #9645 — map query/fetch errors cleanly to the existing warn-DB-unavailable
    // header and exit 0 (honouring `--quiet` and `--no-header`), matching the
    // open-failure path so a runtime DB query error never wedges an agent's
    // first turn.
    let (mems, used_namespace) =
        match fetch_boot_memories(&conn, &namespace, overfetch_limit(limit)) {
            Ok(res) => res,
            Err(e) => {
                if args.quiet {
                    return Ok(());
                }
                writeln!(
                    out.stderr,
                    "ai-memory boot: db query failed at {}: {e}",
                    db_path.display()
                )?;
                if !args.no_header {
                    let manifest = BootManifest::build(
                        BootStatus::WarnDbUnavailable,
                        &namespace,
                        0,
                        db_path,
                        app_config,
                        schema_version,
                        total_memories,
                        start.elapsed().as_millis(),
                        schema_supported,
                    );
                    emit_status_header(out, &manifest, format)?;
                }
                return Ok(());
            }
        };
    let mems = clamp_clustered(cluster_payload(mems, limit, None), args.budget_tokens);
    let fell_back = !mems.is_empty() && used_namespace.is_empty();

    if mems.is_empty() {
        if !args.no_header {
            let manifest = BootManifest::build(
                BootStatus::InfoEmpty,
                &namespace,
                0,
                db_path,
                app_config,
                schema_version,
                total_memories,
                start.elapsed().as_millis(),
                schema_supported,
            );
            emit_status_header(out, &manifest, format)?;
        }
        return Ok(());
    }

    let displayed_ns = if fell_back {
        crate::DEFAULT_NAMESPACE
    } else {
        &namespace
    };
    let status = if fell_back {
        BootStatus::InfoFallback
    } else {
        BootStatus::OkLoaded
    };

    match format {
        BootFormat::Json => {
            // JSON output is one object: header fields + memories together.
            // `--no-header` is meaningless for JSON (the JSON IS the
            // boundary) but we honor it as "skip the diagnostic JSON" by
            // emitting only the memories array, for advanced wrappers.
            if args.no_header {
                writeln!(
                    out.stdout,
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "memories": render_clustered_for_emit(&mems, redact_titles)
                    }))?
                )?;
            } else {
                let manifest = BootManifest::build(
                    status,
                    displayed_ns,
                    mems.len(),
                    db_path,
                    app_config,
                    schema_version,
                    total_memories,
                    start.elapsed().as_millis(),
                    schema_supported,
                );
                emit_json_with_status(out, &manifest, &mems, fell_back, redact_titles)?;
            }
        }
        BootFormat::Text => {
            if !args.no_header {
                let manifest = BootManifest::build(
                    status,
                    displayed_ns,
                    mems.len(),
                    db_path,
                    app_config,
                    schema_version,
                    total_memories,
                    start.elapsed().as_millis(),
                    schema_supported,
                );
                emit_status_header(out, &manifest, format)?;
            }
            emit_text(out, &mems, redact_titles)?;
        }
        BootFormat::Toon => {
            if !args.no_header {
                let manifest = BootManifest::build(
                    status,
                    displayed_ns,
                    mems.len(),
                    db_path,
                    app_config,
                    schema_version,
                    total_memories,
                    start.elapsed().as_millis(),
                    schema_supported,
                );
                emit_status_header(out, &manifest, format)?;
            }
            emit_toon(
                out,
                &mems,
                redact_titles,
                crate::identity::resolve_read_visibility_caller().as_deref(),
            )?;
        }
    }

    Ok(())
}

/// Sentinel substituted for `memory.title` (and, since #1892, `content`
/// / `tags` / `metadata` — see [`REDACTED_CONTENT`]) when `[boot]
/// redact_titles = true`. Identical to the `redact_content` placeholder
/// pattern used by the audit subsystem (PR-5). v0.6.3.1 (PR-9h / issue
/// #487 PR #497 req #73).
const REDACTED_TITLE: &str = "<redacted>";

/// Sentinel for `memory.content` under the same `[boot] redact_titles =
/// true` kill-switch. References [`REDACTED_TITLE`] rather than a fresh
/// string literal so both fields render the identical redaction marker
/// without duplicating the literal. #1892 — `content` is the actual
/// subject-revealing payload; redacting only `title` left it shipping
/// verbatim in `--format json` / `--format toon` output.
const REDACTED_CONTENT: &str = REDACTED_TITLE;

/// Apply the `[boot] redact_titles = true` privacy kill-switch to a
/// slice of memories, returning a freshly owned `Vec` with `title`,
/// `content`, `tags`, and `metadata` scrubbed when the operator opted
/// in. #1892 — the guarantee MUST be format-independent: `emit_text`
/// only ever prints non-subject fields (tier/id_short/namespace/
/// priority/age), but `emit_json_with_status` / `emit_toon` serialize
/// the whole (cloned) `Memory` via `serde_json::json!`, so every
/// subject-revealing field has to be scrubbed here — redacting only
/// `title` left `content` (and `tags`/`metadata`, which can equally
/// carry the subject) shipping unredacted whenever an operator/agent
/// requested JSON or TOON output despite explicitly opting into
/// redaction for compliance reasons. The no-redact path returns a
/// clone — the cost is one Vec allocation per boot, which is dwarfed
/// by the SQL list call.
fn render_memories_for_emit(mems: &[models::Memory], redact_titles: bool) -> Vec<models::Memory> {
    if !redact_titles {
        return mems.to_vec();
    }
    mems.iter()
        .map(|m| {
            let mut redacted = m.clone();
            redacted.title = REDACTED_TITLE.to_string();
            redacted.content = REDACTED_CONTENT.to_string();
            redacted.tags = Vec::new();
            redacted.metadata = serde_json::json!({});
            redacted
        })
        .collect()
}

/// JSON/TOON emit of clustered boot rows. Applies the redact kill-switch
/// then stamps `similar_count` on non-singleton clusters (#3352).
fn render_clustered_for_emit(
    mems: &[ClusteredMemory],
    redact_titles: bool,
) -> Vec<serde_json::Value> {
    let owned: Vec<models::Memory> = mems.iter().map(|c| c.memory.clone()).collect();
    let rendered = render_memories_for_emit(&owned, redact_titles);
    rendered
        .iter()
        .zip(mems.iter())
        .map(|(m, c)| memory_json_with_similar(m, c.similar_count))
        .collect()
}

/// Always-visible diagnostic header. Agents see this in their session log
/// even when the body is empty, so the absence of memory context is a
/// surfaced signal rather than a silent failure.
///
/// **Format (text/toon)** — multi-line manifest, every field labelled:
/// ```text
/// # ai-memory boot: ok
/// #   version:    <crate version>
/// #   db:         /home/u/.claude/ai-memory.db (schema=v<db schema_version>, 161 memories)
/// #   tier:       autonomous (embedder=..., reranker=..., llm=...)
/// #   latency:    12ms
/// #   namespace:  ns-x (loaded 3 memories)
/// ```
///
/// **Format (json)** — single JSON object with every manifest field as a
/// top-level key (`version`, `db_path`, `schema_version`, `total_memories`,
/// `tier`, `embedder`, `reranker`, `llm`, `latency_ms`, `namespace`,
/// `count`, `status`, `note`).
fn emit_status_header(
    out: &mut CliOutput<'_>,
    manifest: &BootManifest,
    format: BootFormat,
) -> Result<()> {
    match format {
        BootFormat::Json => {
            writeln!(
                out.stdout,
                "{}",
                serde_json::json!({
                    "status": manifest.status.label(),
                    "version": manifest.version,
                    "db_path": manifest.db_path,
                    (field_names::SCHEMA_VERSION): manifest.schema_version,
                    "schema_supported": manifest.schema_supported,
                    (field_names::TOTAL_MEMORIES): manifest.total_memories,
                    "tier": manifest.tier,
                    "embedder": manifest.embedder,
                    "reranker": manifest.reranker,
                    "llm": manifest.llm,
                    (field_names::LATENCY_MS): manifest.latency_ms,
                    "namespace": manifest.namespace,
                    "count": manifest.count,
                    "note": manifest.note,
                })
            )?;
        }
        _ => {
            // Multi-line transparent manifest. Each field is on its own
            // line so a grep / log scrape can pick them out individually,
            // and the human reader sees a top-down summary.
            writeln!(out.stdout, "# ai-memory boot: {}", manifest.status.label())?;
            writeln!(out.stdout, "#   version:    {}", manifest.version)?;
            writeln!(
                out.stdout,
                "#   db:         {} (schema={}, {} memories)",
                manifest.db_path, manifest.schema_version, manifest.total_memories
            )?;
            writeln!(
                out.stdout,
                "#   tier:       {} (embedder={}, reranker={}, llm={})",
                manifest.tier, manifest.embedder, manifest.reranker, manifest.llm
            )?;
            writeln!(out.stdout, "#   latency:    {}ms", manifest.latency_ms)?;
            // Namespace line carries the same status-specific note the
            // single-line PR-1 header used to carry — so a reader can see
            // *why* a particular count showed up.
            match manifest.status {
                BootStatus::OkLoaded => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (loaded {} memor{})",
                        manifest.namespace,
                        manifest.count,
                        if manifest.count == 1 { "y" } else { "ies" }
                    )?;
                }
                BootStatus::InfoFallback => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (fallback: loaded {} memor{} from global Long tier)",
                        manifest.namespace,
                        manifest.count,
                        if manifest.count == 1 { "y" } else { "ies" }
                    )?;
                }
                BootStatus::InfoEmpty => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (empty — nothing to load; this is normal on a fresh install)",
                        manifest.namespace
                    )?;
                }
                BootStatus::WarnDbUnavailable => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (db unavailable — see `ai-memory doctor`)",
                        manifest.namespace
                    )?;
                }
                BootStatus::WarnSchemaUnsupported { db_schema } => {
                    // PR-9h (#487 PR #497 req #72) — full warn-schema
                    // message: `db schema vN unsupported by binary
                    // X.Y.Z (supports v{MIN}..v{MAX}); proceeding with
                    // degraded context. Run \`ai-memory doctor\` and
                    // consider upgrading.`
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (db schema v{} unsupported by binary {} \
                         (supports v{}..v{}); proceeding with degraded context. \
                         Run `ai-memory doctor` and consider upgrading.)",
                        manifest.namespace,
                        db_schema,
                        manifest.version,
                        MIN_SUPPORTED_SCHEMA,
                        MAX_SUPPORTED_SCHEMA,
                    )?;
                }
                BootStatus::WarnSchemaAhead { .. } => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} ({})",
                        manifest.namespace, manifest.note
                    )?;
                }
                BootStatus::WarnSchemaStampInvalid { observed } => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (db schema stamp invalid \
                         (observed {}); snapshot first with `ai-memory backup`, \
                         then restore the `schema_version` row. \
                         Run `ai-memory doctor` for the full diagnosis.)",
                        manifest.namespace, observed,
                    )?;
                }
                BootStatus::WarnSchemaVersionPoisoned { observed } => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (db schema stamp POISONED \
                         (observed {}) — above the max any real ladder can reach; \
                         no binary wrote it. Snapshot first with `ai-memory backup`, \
                         then restamp with `ai-memory doctor --repair-schema-version <N>`. \
                         Run `ai-memory doctor` for the full diagnosis.)",
                        manifest.namespace, observed,
                    )?;
                }
                BootStatus::WarnSchemaBehind {
                    observed,
                    supported,
                } => {
                    writeln!(
                        out.stdout,
                        "#   namespace:  {} (db schema v{} is behind this binary \
                         (v{}); this read-only verb will not migrate. {}.)",
                        manifest.namespace,
                        observed,
                        supported,
                        crate::storage::schema_guard::schema_behind_repair_clause(
                            crate::storage::schema_guard::BACKEND_SQLITE
                        ),
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn emit_text(out: &mut CliOutput<'_>, mems: &[ClusteredMemory], redact_titles: bool) -> Result<()> {
    for item in mems {
        let mem = &item.memory;
        let age = human_age(&mem.updated_at);
        // PR-9h (#487 PR #497 req #73) — when `[boot] redact_titles =
        // true`, replace the title field with the redaction sentinel.
        // Every other row field (tier, id_short, namespace, priority,
        // age) still surfaces so the operator retains the audit-trail
        // signal of "boot ran with N memories" without exposing
        // memory subjects.
        let title: &str = if redact_titles {
            REDACTED_TITLE
        } else {
            &mem.title
        };
        // #3352 — note folded near-duplicates so the slot budget's
        // compression is visible instead of silent.
        let similar = if item.similar_count > 0 {
            format!(", {} similar", item.similar_count)
        } else {
            String::new()
        };
        writeln!(
            out.stdout,
            "- [{}/{}] {} (ns={}, p={}, {}{similar})",
            mem.tier,
            id_short(&mem.id),
            title,
            mem.namespace,
            mem.priority,
            age
        )?;
    }
    Ok(())
}

fn emit_json_with_status(
    out: &mut CliOutput<'_>,
    manifest: &BootManifest,
    mems: &[ClusteredMemory],
    fell_back: bool,
    redact_titles: bool,
) -> Result<()> {
    // Same shape as `emit_status_header` JSON path, plus `memories` and
    // `fell_back_to_global`. Agents that ingest JSON get every manifest
    // field as a top-level key so they can reason about the runtime
    // without parsing a free-text header.
    let rendered = render_clustered_for_emit(mems, redact_titles);
    let body = serde_json::json!({
        "status": manifest.status.label(),
        "version": manifest.version,
        "db_path": manifest.db_path,
        (field_names::SCHEMA_VERSION): manifest.schema_version,
        "schema_supported": manifest.schema_supported,
        (field_names::TOTAL_MEMORIES): manifest.total_memories,
        "tier": manifest.tier,
        "embedder": manifest.embedder,
        "reranker": manifest.reranker,
        "llm": manifest.llm,
        (field_names::LATENCY_MS): manifest.latency_ms,
        "namespace": manifest.namespace,
        "count": manifest.count,
        "note": manifest.note,
        "fell_back_to_global": fell_back,
        "memories": rendered,
    });
    writeln!(out.stdout, "{}", serde_json::to_string(&body)?)?;
    Ok(())
}

fn emit_toon(
    out: &mut CliOutput<'_>,
    mems: &[ClusteredMemory],
    redact_titles: bool,
    reader: Option<&str>,
) -> Result<()> {
    // Reuse the canonical TOON serializer used by `memory_recall` so boot
    // output is byte-identical to a recall response on the wire format.
    // `memories_to_toon` takes the `{memories: [...], count: N}` shape.
    let rendered = render_clustered_for_emit(mems, redact_titles);
    let body = serde_json::json!({
        "memories": rendered,
        "count": rendered.len(),
    });
    let toon_str = toon::memories_to_toon_for(&body, true, reader);
    writeln!(out.stdout, "{toon_str}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_utils::{TestEnv, materialize_empty_schema, seed_memory};

    // ---- #3348 — substrate namespaces on the `ai-memory boot` funnel -----
    //
    // `boot` had NO visibility filter at all: on a shared store it listed
    // other agents' `_messages/*` inbox mail and the `_agents` registry as
    // boot context. Both assertions below fail against the pre-#3348 code.

    #[test]
    fn boot_fetch_withholds_substrate_rows_3348() {
        let env = TestEnv::fresh();
        seed_memory(&env.db_path, "proj", "own", "ordinary context");
        seed_memory(&env.db_path, "_messages/ai:carol", "mail", "a2a traffic");
        seed_memory(&env.db_path, "_agents", "registry", "registry row");

        let conn = crate::db::open(&env.db_path).expect("open");
        // Stage 1 names an ordinary namespace; stage 2 (the global fallback)
        // is unscoped by construction. Neither may serve substrate rows.
        let (primary, _) = fetch_boot_memories(&conn, "proj", 50).expect("fetch");
        let namespaces: Vec<&str> = primary.iter().map(|m| m.namespace.as_str()).collect();
        assert!(
            namespaces.contains(&"proj"),
            "#3348 must not hide ordinary boot context; got {namespaces:?}"
        );

        // Force the stage-2 global fallback by asking for an empty namespace.
        let (fallback, used) = fetch_boot_memories(&conn, "no-such-ns-3348", 50).expect("fetch");
        assert!(used.is_empty(), "precondition: the global fallback ran");
        let fallback_ns: Vec<&str> = fallback.iter().map(|m| m.namespace.as_str()).collect();
        for ns in &fallback_ns {
            assert!(
                !ns.starts_with("_messages/") && *ns != "_agents",
                "#3348: the UNSCOPED boot fallback must not serve substrate \
                 bookkeeping as context; got {fallback_ns:?}"
            );
        }
    }

    /// Naming the namespace is the opt-in — stage 1 with an explicit inbox
    /// namespace still reaches it (subject to the owner/inbox predicate).
    #[test]
    fn boot_fetch_honours_an_explicit_inbox_namespace_3348() {
        let env = TestEnv::fresh();
        seed_memory(&env.db_path, "_messages/ai:carol", "mail", "a2a traffic");
        let conn = crate::db::open(&env.db_path).expect("open");
        let (rows, used) = fetch_boot_memories(&conn, "_messages/ai:carol", 50).expect("fetch");
        assert_eq!(
            used, "_messages/ai:carol",
            "precondition: stage 1 matched the named namespace"
        );
        assert_eq!(
            rows.len(),
            1,
            "#3348: the fix withholds substrate rows from UNSCOPED reads; it does \
             not make them unreachable by name"
        );
    }

    fn default_args() -> BootArgs {
        BootArgs {
            namespace: None,
            limit: 10,
            budget_tokens: DEFAULT_BUDGET_TOKENS,
            format: "text".to_string(),
            no_header: false,
            quiet: false,
            cwd: None,
        }
    }

    fn default_config() -> AppConfig {
        AppConfig::default()
    }

    /// Process-wide guard for the boot-test suite. `BootConfig::
    /// effective_enabled` reads `AI_MEMORY_BOOT_ENABLED` on every
    /// invocation — to avoid parallel tests observing the env-var
    /// override fired by [`boot_disabled_via_env_var_overrides_config`],
    /// every test that calls [`run`] takes this guard. Cheap (one
    /// `Mutex` lock) and bullet-proof.
    fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        use std::sync::{Mutex, OnceLock};
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn boot_format_parse_accepts_aliases() {
        assert_eq!(BootFormat::parse("text").unwrap(), BootFormat::Text);
        assert_eq!(BootFormat::parse("json").unwrap(), BootFormat::Json);
        assert_eq!(BootFormat::parse("toon").unwrap(), BootFormat::Toon);
        assert_eq!(BootFormat::parse("toon-compact").unwrap(), BootFormat::Toon);
        assert_eq!(BootFormat::parse("toon_compact").unwrap(), BootFormat::Toon);
        assert!(BootFormat::parse("yaml").is_err());
    }

    #[test]
    fn boot_emits_ok_header_with_loaded_memories() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-x", "first", "content one");
        seed_memory(&env.db_path, "ns-x", "second", "content two");
        seed_memory(&env.db_path, "ns-y", "elsewhere", "content three");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-x".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // Status line + every manifest field appears.
        assert!(
            stdout.contains("# ai-memory boot: ok"),
            "expected ok status header, got: {stdout}"
        );
        assert!(
            stdout.contains("#   version:"),
            "manifest missing version line: {stdout}"
        );
        assert!(
            stdout.contains("#   db:"),
            "manifest missing db line: {stdout}"
        );
        assert!(
            stdout.contains("#   tier:"),
            "manifest missing tier line: {stdout}"
        );
        assert!(
            stdout.contains("#   latency:"),
            "manifest missing latency line: {stdout}"
        );
        assert!(
            stdout.contains("#   namespace:") && stdout.contains("ns-x"),
            "namespace line should contain ns-x: {stdout}"
        );
        assert!(stdout.contains("loaded 2 memories"));
        assert!(stdout.contains("first"));
        assert!(stdout.contains("second"));
        assert!(!stdout.contains("elsewhere"));
    }

    /// #3352 — 5 near-duplicates of one fact + 5 distinct facts under
    /// `--limit 10` must occupy 6 body lines, not 10. The collapsed
    /// cluster notes `N similar`.
    #[test]
    fn boot_clusters_near_duplicates_into_six_lines_3352() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let body = "The Grok A2A channel wiring check requires the inbox \
                    poller to sort messages by created_at rather than priority \
                    so that P10 crowding cannot hide a P9 mail about the same \
                    channel fact.";
        for i in 1..=5 {
            seed_memory(
                &env.db_path,
                "ns-dedupe",
                &format!("Grok A2A channel wiring {i}"),
                body,
            );
        }
        let distinct = [
            (
                "Rust ownership aliasing",
                "OWNERSHIP-10 many shared references xor one exclusive mutable borrow at a time.",
            ),
            (
                "Postgres pool sizing",
                "Read-path GET links p95 dropped after the handler stopped taking the writer lock.",
            ),
            (
                "Schema ladder v96",
                "embed_skip durable skip markers land as sqlite 0080 and postgres 0053 after v95.",
            ),
            (
                "TLS listener 9077",
                "Do not restart the live mTLS endpoint; tests must never point at production PG 5445.",
            ),
            (
                "Cargo slot flock",
                "Wrap every clippy and test invocation in cargo-slot.sh with CARGO_BUILD_JOBS set.",
            ),
        ];
        for (title, content) in distinct {
            seed_memory(&env.db_path, "ns-dedupe", title, content);
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-dedupe".to_string());
        args.limit = 10;
        args.no_header = true;
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let body_lines: Vec<&str> = stdout.lines().filter(|l| l.starts_with("- [")).collect();
        assert_eq!(
            body_lines.len(),
            6,
            "5 near-dupes + 5 distinct must yield 6 boot lines, got {}: {stdout}",
            body_lines.len()
        );
        assert!(
            stdout.contains("similar"),
            "collapsed cluster must note N similar: {stdout}"
        );
    }

    #[test]
    fn boot_header_includes_version() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-v", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-v".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // CARGO_PKG_VERSION is "0.6.3+patch.1" or similar; assert the
        // crate constant surfaces verbatim, not a hardcoded string.
        let version = env!("CARGO_PKG_VERSION");
        assert!(
            stdout.contains(version),
            "expected version `{version}` in header: {stdout}"
        );
    }

    #[test]
    fn boot_header_includes_db_path() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-d", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-d".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let db_str = db_path.display().to_string();
        assert!(
            stdout.contains(&db_str),
            "expected db path `{db_str}` in header: {stdout}"
        );
    }

    #[test]
    fn boot_header_includes_schema_version() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-s", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-s".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("schema=v"),
            "expected `schema=vN` in header: {stdout}"
        );
    }

    #[test]
    fn boot_header_includes_latency_ms() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-lat", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-lat".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // Latency line must exist; the value must end with `ms` and be
        // numeric (we don't pin a value because wall-clock varies).
        let latency_line = stdout
            .lines()
            .find(|l| l.contains("latency:"))
            .expect("latency line must exist in manifest");
        let suffix = latency_line.split("latency:").nth(1).unwrap().trim();
        assert!(
            suffix.ends_with("ms"),
            "latency value should end with `ms`: {suffix}"
        );
        let num_str = suffix.trim_end_matches("ms");
        assert!(
            num_str.parse::<u128>().is_ok(),
            "latency must parse as integer ms: {num_str}"
        );
    }

    #[test]
    fn boot_json_includes_all_manifest_fields() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-jm", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-jm".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        // Status fields (PR-1 contract preserved).
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["namespace"], "ns-jm");
        assert_eq!(parsed["count"], 1);
        assert_eq!(parsed["fell_back_to_global"], false);
        assert!(parsed["memories"].is_array());
        // PR-4 manifest fields.
        for key in [
            "version",
            "db_path",
            "schema_version",
            "total_memories",
            "tier",
            "embedder",
            "reranker",
            "llm",
            "latency_ms",
            "note",
        ] {
            assert!(
                parsed.get(key).is_some(),
                "json output missing manifest field `{key}`: {stdout}"
            );
        }
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
        assert!(parsed["latency_ms"].is_number());
        assert!(
            parsed["schema_version"]
                .as_str()
                .unwrap_or("")
                .starts_with('v'),
            "schema_version should be `vN` form"
        );
    }

    #[test]
    fn boot_respects_limit() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        for i in 0..5 {
            seed_memory(&env.db_path, "ns-l", &format!("m{i}"), "x");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-l".to_string());
        args.limit = 2;
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(stdout.contains("loaded 2 memories"));
        let row_count = stdout.lines().filter(|l| l.starts_with("- [")).count();
        assert_eq!(row_count, 2, "expected 2 rows, got {row_count}: {stdout}");
    }

    #[test]
    fn boot_no_header_with_flag_suppresses_status() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-h", "row-one", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-h".to_string());
        args.no_header = true;
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(!stdout.contains("# ai-memory boot"));
        assert!(stdout.contains("row-one"));
    }

    #[test]
    fn boot_json_format_emits_status_and_memories() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-j", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-j".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["namespace"], "ns-j");
        assert_eq!(parsed["count"], 1);
        assert_eq!(parsed["fell_back_to_global"], false);
        assert!(parsed["memories"].is_array());
    }

    #[test]
    fn boot_quiet_with_unreachable_db_is_silent_3411() {
        // Clap + module docs + CLI_REFERENCE: `--quiet` + missing DB
        // exits 0 with empty stdout (a hook must not inject a warn
        // header into the agent's first turn). #3411.
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let bad_path = env
            .db_path
            .parent()
            .unwrap()
            .join("subdir/that/does/not/exist/db.sqlite");
        let cfg = default_config();
        let mut args = default_args();
        args.quiet = true;
        let mut out = env.output();
        run(&bad_path, &args, &cfg, &mut out).unwrap();
        assert!(
            env.stdout.is_empty(),
            "--quiet must yield empty stdout: {}",
            String::from_utf8_lossy(&env.stdout)
        );
        assert!(
            env.stderr.is_empty(),
            "stderr should be silent under --quiet"
        );
    }

    #[test]
    fn boot_missing_file_in_existing_dir_is_not_created_3411() {
        // The pre-fix funnel used `db::open` → `Connection::open`, which
        // CREATES a missing file in an existing parent and then migrates
        // it. A parent-missing path already failed; this is the path
        // that lied about "read-only".
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let missing = env.db_path.parent().unwrap().join("no-such-boot.db");
        assert!(!missing.exists());
        let cfg = default_config();
        let args = default_args();
        let mut out = env.output();
        run(&missing, &args, &cfg, &mut out).unwrap();
        assert!(!missing.exists(), "boot must not create a missing --db");
        let stderr = std::str::from_utf8(&env.stderr).unwrap();
        assert!(
            stderr.contains(crate::db::MISSING_DATABASE_REFUSAL),
            "refusal must name the read-only contract: {stderr}"
        );
    }

    #[test]
    fn boot_db_unavailable_without_quiet_writes_to_stderr() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let bad_path = env
            .db_path
            .parent()
            .unwrap()
            .join("subdir/that/does/not/exist/db.sqlite");
        let cfg = default_config();
        let args = default_args();
        // quiet = false (default) — error goes to stderr too.
        let mut out = env.output();
        run(&bad_path, &args, &cfg, &mut out).unwrap();
        let stderr = std::str::from_utf8(&env.stderr).unwrap();
        assert!(
            stderr.contains("ai-memory boot: db unavailable"),
            "stderr should carry the diagnostic without --quiet: {stderr}"
        );
    }

    #[test]
    fn boot_quiet_with_no_header_silent_for_legacy_wrappers() {
        // Wrappers that frame their own context can opt out of both the
        // diagnostic header AND any error output by combining flags.
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let bad_path = env
            .db_path
            .parent()
            .unwrap()
            .join("subdir/that/does/not/exist/db.sqlite");
        let cfg = default_config();
        let mut args = default_args();
        args.quiet = true;
        args.no_header = true;
        let mut out = env.output();
        run(&bad_path, &args, &cfg, &mut out).unwrap();
        assert!(env.stdout.is_empty());
        assert!(env.stderr.is_empty());
    }

    #[test]
    fn boot_falls_back_to_long_tier_when_namespace_empty() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let id = seed_memory(&env.db_path, "other", "long-tier-row", "x");
        let conn = db::open(&env.db_path).unwrap();
        // v0.7.0 #1036 (Agent-3 #7) — test fixture seed. The seed
        // helper produces a default-tier row; this UPDATE flips it
        // to long-tier so the boot fallback fires. Non-version-
        // bumping is correct here because the test isolates a
        // single freshly-seeded row in a fresh DB. Pinned by
        // `tests/non_version_bumping_sites_1036.rs`.
        conn.execute(
            "UPDATE memories SET tier='long' WHERE id=?1",
            rusqlite::params![id],
        )
        .unwrap();
        drop(conn);
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("nonexistent-ns".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: info") && stdout.contains("fallback"),
            "expected info/fallback status: {stdout}"
        );
        assert!(stdout.contains("long-tier-row"));
    }

    #[test]
    fn boot_empty_namespace_emits_info_empty_status() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        materialize_empty_schema(&env.db_path);
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("nothing-here".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: info")
                && stdout.contains("nothing-here")
                && stdout.contains("empty"),
            "info/empty header expected: {stdout}"
        );
    }

    #[test]
    fn boot_budget_tokens_clamps_output() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        for i in 0..20 {
            seed_memory(
                &env.db_path,
                "ns-budget",
                &format!("memory number {i} with a moderate-length title"),
                "x",
            );
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-budget".to_string());
        args.limit = 50;
        args.budget_tokens = 100;
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let row_count = stdout.lines().filter(|l| l.starts_with("- [")).count();
        assert!(
            row_count >= 1 && row_count < 20,
            "budget_tokens=100 should clamp to fewer than 20 rows; got {row_count}\noutput:\n{stdout}"
        );
    }

    #[test]
    fn boot_json_warn_status_when_db_unavailable() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        let bad_path = env
            .db_path
            .parent()
            .unwrap()
            .join("subdir/that/does/not/exist/db.sqlite");
        let cfg = default_config();
        let mut args = default_args();
        args.format = "json".to_string();
        let mut out = env.output();
        run(&bad_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["status"], "warn");
        assert_eq!(parsed["count"], 0);
        assert!(parsed["note"].as_str().unwrap().contains("db unavailable"));
        // PR-4: warn JSON variant carries the manifest with sentinels in
        // slots that need a live DB.
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(parsed["schema_version"], UNAVAILABLE);
        assert_eq!(parsed["total_memories"], UNAVAILABLE);
        // PR-9h (req #72): schema_supported is `false` when DB unavailable.
        assert_eq!(parsed["schema_supported"], false);
    }

    // -----------------------------------------------------------------
    // PR-9h Part 1 — version-drift detection (#487 PR #497 req #72)
    // -----------------------------------------------------------------

    /// Force-set the on-disk schema_version row to a synthetic value
    /// AFTER a previous `db::open` (via `seed_memory`) has run the
    /// migration ladder up to `CURRENT_SCHEMA_VERSION` (== MAX). Used
    /// to drive the ABOVE-MAX path. Uses a raw `rusqlite::Connection`
    /// so we don't trigger another round of migrations that would
    /// re-bump the version. The BELOW-MIN path is unreachable by this
    /// technique (the migration ladder ratchets any sub-MAX version
    /// back to MAX); see [`schema_below_min_is_unsupported`] for the
    /// pure-function unit test that covers the lower-bound semantics.
    fn override_schema_version(db_path: &std::path::Path, v: i64) {
        let conn = rusqlite::Connection::open(db_path).expect("rusqlite::open");
        conn.execute("DELETE FROM schema_version", []).unwrap();
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![v],
        )
        .unwrap();
    }

    /// v1.0.0 #2445 — the schema-drift warn now arrives via the DOWNGRADE
    /// GUARD rather than via a successful open followed by a version read:
    /// `db::open` REFUSES an above-MAX database, and `run` downcasts that
    /// typed refusal back into `WarnSchemaUnsupported`. Without that downcast
    /// `BootStatus::WarnSchemaUnsupported` becomes structurally unreachable
    /// (below-MIN is documented unreachable by
    /// `boot_warns_on_schema_below_min`), so this test is what keeps the
    /// operator's "why won't my downgraded node start?" answer alive.
    #[test]
    fn boot_warns_on_schema_above_max() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-drift", "row", "x");
        // Bump schema beyond MAX_SUPPORTED_SCHEMA. Cast through i64 to
        // sidestep the migration ladder which would force MAX on
        // re-open.
        override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-drift".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected warn header for schema drift: {stdout}"
        );
        assert!(
            stdout.contains("database schema is AHEAD of this binary"),
            "expected the shared schema-ahead refusal text: {stdout}"
        );
        assert!(
            stdout.contains("upgrade ai-memory to the build that wrote this database"),
            "expected the shared remediation: {stdout}"
        );
    }

    /// #8679 / #8683 - invariant 1: the boot hook is an entry path that
    /// reaches a schema-ahead refusal, so it prints the single
    /// `schema_guard` refusal text (the same bytes `db::open` returns), in the
    /// text header and in the JSON `note`, not a boot-private string.
    #[test]
    fn boot_schema_ahead_prints_the_shared_refusal_text_8683() {
        let _g = test_lock();
        crate::storage::schema_guard::with_hatch(None, || {
            let cfg = default_config();
            let mut env = TestEnv::fresh();
            seed_memory(&env.db_path, "ns-ahead", "row", "x");
            override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
            let expected = crate::storage::schema_guard::schema_ahead_of(
                &db::open(&env.db_path).expect_err("an ahead database is refused"),
            )
            .expect("typed refusal")
            .detail
            .clone();
            let db_path = env.db_path.clone();
            let mut args = default_args();
            args.namespace = Some("ns-ahead".to_string());
            let mut out = env.output();
            run(&db_path, &args, &cfg, &mut out).unwrap();
            let stdout = std::str::from_utf8(&env.stdout).unwrap().to_string();
            assert!(stdout.contains("# ai-memory boot: warn"), "{stdout}");
            assert!(
                stdout.contains(&expected),
                "text header must carry the shared refusal text verbatim: {stdout}"
            );
            assert!(
                !stdout.contains("unsupported by binary"),
                "the boot-private string must be gone"
            );

            let mut env = TestEnv::fresh();
            seed_memory(&env.db_path, "ns-ahead", "row", "x");
            override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
            let json_db = env.db_path.clone();
            let mut json_args = default_args();
            json_args.namespace = Some("ns-ahead".to_string());
            json_args.format = "json".to_string();
            let mut out = env.output();
            run(&json_db, &json_args, &cfg, &mut out).unwrap();
            let json: serde_json::Value =
                serde_json::from_str(std::str::from_utf8(&env.stdout).unwrap().trim()).unwrap();
            let note = json["note"].as_str().expect("note");
            assert!(
                note.contains("database schema is AHEAD of this binary"),
                "JSON note must be the shared refusal text: {note}"
            );
            assert!(note.contains("upgrade ai-memory to the build that wrote this database"));
        });
    }

    /// v1.0.0 #2564 — a destroyed stamp must NOT reuse the
    /// `WarnSchemaUnsupported` "consider upgrading" copy. The binary is
    /// already the right one; the operator needs backup-first / restore-the-
    /// stamp. Pins both the text header and the JSON `note` so a regression
    /// that remaps `schema_stamp_zeroed` onto `WarnSchemaUnsupported` cannot
    /// pass by matching `status=warn` alone (`WarnDbUnavailable` is also warn).
    #[test]
    fn boot_warns_on_schema_stamp_invalid() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-stamp", "row", "x");
        {
            let conn = rusqlite::Connection::open(&env.db_path).expect("rusqlite::open");
            conn.execute("DELETE FROM schema_version", [])
                .expect("zero the stamp");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-stamp".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected warn header for an invalid stamp: {stdout}"
        );
        assert!(
            stdout.contains("schema stamp invalid"),
            "expected the invalid-stamp diagnosis, not generic unavailability: {stdout}"
        );
        assert!(
            stdout.contains("ai-memory backup"),
            "expected backup-first remedy: {stdout}"
        );
        assert!(
            stdout.contains("schema_version"),
            "expected restore-the-stamp remedy: {stdout}"
        );
        assert!(
            !stdout.contains("unsupported by binary"),
            "must not print the schema-ahead upgrade remedy for a destroyed stamp"
        );
        assert!(
            !stdout.contains("consider upgrading"),
            "must not tell the operator to upgrade a binary that is already current"
        );
    }

    /// v1.0.0 #2555 — a POISONED stamp (above the ceiling) warns by NAME and
    /// names the repair verb, never "consider upgrading" (no binary wrote it).
    #[test]
    fn boot_warns_on_schema_version_poisoned_2555() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-poison", "row", "x");
        {
            // The migrated table carries the bounding CHECK, so plant the poison
            // on a legacy CHECK-less table (the #2555 pre-migration shape).
            let conn = rusqlite::Connection::open(&env.db_path).expect("rusqlite::open");
            conn.execute_batch(
                "DROP TABLE schema_version; \
                 CREATE TABLE schema_version (version INTEGER NOT NULL);",
            )
            .expect("recreate legacy check-less schema_version");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (2147483647)",
                [],
            )
            .expect("plant the poison stamp");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-poison".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected warn header for a poisoned stamp: {stdout}"
        );
        assert!(
            stdout.to_lowercase().contains("poison"),
            "expected the poisoned-stamp diagnosis by name: {stdout}"
        );
        assert!(
            stdout.contains("--repair-schema-version"),
            "expected the repair verb remedy: {stdout}"
        );
        assert!(
            !stdout.contains("consider upgrading"),
            "must not tell the operator to upgrade — no binary wrote this version"
        );
    }

    #[test]
    fn boot_json_schema_stamp_invalid_does_not_recommend_upgrade() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-stamp-json", "row", "x");
        {
            let conn = rusqlite::Connection::open(&env.db_path).expect("rusqlite::open");
            conn.execute("DELETE FROM schema_version", [])
                .expect("zero the stamp");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-stamp-json".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["status"], "warn");
        assert_eq!(parsed["schema_supported"], false);
        let note = parsed["note"].as_str().unwrap_or_default();
        assert!(
            note.contains("schema stamp invalid"),
            "JSON note must name the invalid stamp, got: {note}"
        );
        assert!(
            note.contains("ai-memory backup"),
            "JSON note must lead with backup, got: {note}"
        );
        assert!(
            !note.contains("unsupported by binary") && !note.contains("consider upgrading"),
            "JSON note must not print the schema-ahead upgrade remedy"
        );
    }

    #[test]
    fn boot_warns_on_schema_below_min() {
        // The maintainer's #72 directive lists this as a required test.
        // BELOW-MIN drift is unreachable via a synthetic DB because the
        // migration ladder in `db::open` ratchets any sub-MAX version
        // back to `CURRENT_SCHEMA_VERSION`. We therefore exercise the
        // lower-bound semantics through the pure boundary helper.
        // See [`schema_below_min_is_unsupported`] for the exhaustive
        // boundary table; this test is the directive-named smoke
        // check.
        assert!(
            !schema_in_supported_range(MIN_SUPPORTED_SCHEMA - 1),
            "schemas below MIN must be reported as unsupported"
        );
    }

    #[test]
    fn schema_below_min_is_unsupported() {
        // Exhaustive boundary table for the inclusive [MIN, MAX]
        // window. Pure-function — no DB, no env, no test_lock needed.
        assert!(!schema_in_supported_range(0));
        assert!(!schema_in_supported_range(MIN_SUPPORTED_SCHEMA - 1));
        assert!(schema_in_supported_range(MIN_SUPPORTED_SCHEMA));
        assert!(schema_in_supported_range(MAX_SUPPORTED_SCHEMA));
        assert!(!schema_in_supported_range(MAX_SUPPORTED_SCHEMA + 1));
        assert!(!schema_in_supported_range(u32::MAX));
    }

    #[test]
    fn boot_ok_for_schema_at_min() {
        // After #3411 the read-only funnel no longer migrates, so planting
        // `MIN_SUPPORTED_SCHEMA` on a CURRENT database is the schema-behind
        // refusal (`boot_warns_on_schema_behind_read_only_3411`). This test
        // keeps the supported-range happy path: a fully-migrated (CURRENT)
        // stamp still boots ok. The MIN-range helper is
        // `schema_below_min_is_unsupported`.
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-min", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-min".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: ok"),
            "CURRENT stamp should be supported (not warn): {stdout}"
        );
    }

    /// #3411 — a stamp of CURRENT-1 must be a typed schema-behind refusal
    /// (warn header, both versions, repair verb), and the file must not
    /// be migrated.
    #[test]
    fn boot_warns_on_schema_behind_read_only_3411() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-behind", "row", "x");
        let supported = crate::storage::migrations::current_schema_version();
        let behind = supported - 1;
        override_schema_version(&env.db_path, behind);
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-behind".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected schema-drift warn header: {stdout}"
        );
        assert!(
            stdout.contains(&format!("v{behind}")) && stdout.contains(&format!("v{supported}")),
            "expected both versions in the warn: {stdout}"
        );
        assert!(
            stdout.contains(&crate::storage::schema_guard::schema_behind_repair_clause(
                crate::storage::schema_guard::BACKEND_SQLITE
            )),
            "expected the repair verb: {stdout}"
        );
        assert!(
            !stdout.contains("consider upgrading"),
            "must not print the schema-ahead upgrade remedy for a behind stamp"
        );
        let still: i64 = rusqlite::Connection::open(&db_path)
            .expect("raw reopen")
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("stamp readable");
        assert_eq!(still, behind, "boot must not migrate a behind stamp");
    }

    #[test]
    fn boot_ok_for_schema_at_max() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-max", "row", "x");
        override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA));
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-max".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: ok"),
            "MAX boundary should be supported (not warn): {stdout}"
        );
    }

    #[test]
    fn boot_json_includes_schema_supported_flag() {
        // Happy path — schema in range → schema_supported = true.
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-ssj", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-ssj".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(
            parsed["schema_supported"], true,
            "happy path → schema_supported=true: {stdout}"
        );

        // Drift path — schema beyond MAX → schema_supported = false.
        let mut env2 = TestEnv::fresh();
        seed_memory(&env2.db_path, "ns-ssj2", "row", "x");
        override_schema_version(&env2.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
        let expected_ahead = crate::storage::schema_guard::schema_ahead_of(
            &db::open(&env2.db_path).expect_err("an ahead database is refused"),
        )
        .expect("typed refusal")
        .detail
        .clone();
        let db_path2 = env2.db_path.clone();
        let mut args2 = default_args();
        args2.namespace = Some("ns-ssj2".to_string());
        args2.format = "json".to_string();
        let mut out2 = env2.output();
        run(&db_path2, &args2, &cfg, &mut out2).unwrap();
        let stdout2 = std::str::from_utf8(&env2.stdout).unwrap();
        let parsed2: serde_json::Value = serde_json::from_str(stdout2.trim()).unwrap();
        assert_eq!(
            parsed2["schema_supported"], false,
            "drift path → schema_supported=false: {stdout2}"
        );
        assert_eq!(parsed2["status"], "warn");
        // v1.0.0 #2445 — this assertion is why the test is not vacuous:
        // `WarnDbUnavailable` ALSO yields status=warn + schema_supported=false,
        // so without pinning the NOTE the drift path and the "db is gone" path
        // are indistinguishable and a regression in the typed downcast would
        // pass silently.
        // #8679 / #8683 - the note is the shared `schema_guard` refusal text,
        // derived from the same refusal `db::open` returns for this database.
        assert_eq!(
            parsed2["note"].as_str().unwrap_or_default(),
            expected_ahead,
            "drift path must report SCHEMA drift, not generic unavailability: {stdout2}"
        );
    }

    // -----------------------------------------------------------------
    // PR-9h Part 2 — `[boot]` privacy controls (#487 PR #497 req #73)
    // -----------------------------------------------------------------

    fn config_with_boot(enabled: Option<bool>, redact_titles: Option<bool>) -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.boot = Some(crate::config::BootConfig {
            enabled,
            redact_titles,
        });
        cfg
    }

    #[test]
    fn boot_disabled_emits_nothing_at_all() {
        // `[boot] enabled = false` → empty stdout AND empty stderr,
        // exit 0. This is the privacy-sensitive escape hatch.
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-silent", "private-title", "secret");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(false), None);
        let args = default_args();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        assert!(
            env.stdout.is_empty(),
            "stdout must be empty when boot is disabled: {:?}",
            std::str::from_utf8(&env.stdout)
        );
        assert!(
            env.stderr.is_empty(),
            "stderr must be empty when boot is disabled: {:?}",
            std::str::from_utf8(&env.stderr)
        );
    }

    #[test]
    fn boot_disabled_via_env_var_overrides_config() {
        // Config says enabled=true (default), but env var forces disabled.
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::set_var("AI_MEMORY_BOOT_ENABLED", "0");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-envoff", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), None);
        let args = default_args();
        let mut out = env.output();
        let result = run(&db_path, &args, &cfg, &mut out);
        // Always restore the env var before assertions so a panic
        // doesn't poison subsequent tests.
        // SAFETY: process-wide env mutation; serialized by `_guard`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        result.unwrap();
        assert!(
            env.stdout.is_empty(),
            "env-var off must override config: stdout={:?}",
            std::str::from_utf8(&env.stdout)
        );
        assert!(env.stderr.is_empty());
    }

    #[test]
    fn boot_redact_titles_replaces_titles_in_body() {
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-redact", "secret-subject-alpha", "x");
        seed_memory(&env.db_path, "ns-redact", "secret-subject-beta", "y");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-redact".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // Manifest still appears (audit-trail signal preserved).
        assert!(
            stdout.contains("# ai-memory boot: ok"),
            "manifest header should still appear when only redacting titles: {stdout}"
        );
        // Body rows replace title with `<redacted>`.
        let row_count = stdout.lines().filter(|l| l.starts_with("- [")).count();
        assert_eq!(row_count, 2, "expected 2 body rows: {stdout}");
        assert!(
            stdout.contains(REDACTED_TITLE),
            "expected redacted sentinel in body: {stdout}"
        );
        // The original distinctive titles MUST NOT leak.
        assert!(
            !stdout.contains("secret-subject-alpha"),
            "title leaked despite redact_titles=true"
        );
        assert!(
            !stdout.contains("secret-subject-beta"),
            "title leaked despite redact_titles=true"
        );
    }

    #[test]
    fn boot_redact_titles_keeps_other_fields() {
        // Redacting titles MUST NOT redact namespace, tier, id_short,
        // priority, or age — those are non-PII operational signal.
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-redact-keep", "private-title", "x");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-redact-keep".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // namespace surfaces.
        assert!(
            stdout.contains("ns-redact-keep"),
            "namespace must still surface under redact_titles: {stdout}"
        );
        // Find the body row line.
        let row_line = stdout
            .lines()
            .find(|l| l.starts_with("- ["))
            .expect("body row must exist");
        // Tier prefix `[mid/...]` (test_utils seeds Tier::Mid).
        assert!(
            row_line.starts_with("- [mid/"),
            "tier + id_short prefix must remain: {row_line}"
        );
        // Priority + age suffix appears.
        assert!(row_line.contains("p=5"), "priority must remain: {row_line}");
        // The redaction sentinel sits in the title slot.
        assert!(
            row_line.contains(REDACTED_TITLE),
            "title slot must carry the redaction sentinel: {row_line}"
        );
        // The original title MUST NOT leak anywhere.
        assert!(!stdout.contains("private-title"), "raw title must not leak");
    }

    #[test]
    fn boot_default_config_unchanged_behavior() {
        // Sanity: no [boot] section in config → behaves identically to
        // the PR-1 / PR-4 baseline (manifest + body, titles surfaced
        // verbatim).
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-default", "visible-title", "x");
        let db_path = env.db_path.clone();
        let cfg = AppConfig::default(); // boot = None
        let mut args = default_args();
        args.namespace = Some("ns-default".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: ok"),
            "default config → manifest header: {stdout}"
        );
        assert!(
            stdout.contains("visible-title"),
            "default config → title surfaces verbatim: {stdout}"
        );
        assert!(
            !stdout.contains(REDACTED_TITLE),
            "default config must NOT redact"
        );
    }

    // ---------- E1 coverage uplift -----------------------------------
    // Targets: toon format (emit_toon + status header toon branch),
    // --no-header + --format json (memories-only JSON path),
    // resolve_namespace with --cwd override.

    #[test]
    fn boot_toon_format_emits_compact_body_with_header() {
        // Drives emit_toon (lines 840-852) + the BootFormat::Toon arm
        // (lines 609-625).
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-toon", "toon-row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-toon".to_string());
        args.format = "toon".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // Header should still appear (it's text/toon format).
        assert!(stdout.contains("# ai-memory boot: ok"));
        // The body is toon-encoded; the title field should still surface.
        assert!(stdout.contains("toon-row"));
    }

    #[test]
    fn boot_toon_format_no_header_emits_body_only() {
        // Drives BootFormat::Toon + no_header=true (skips manifest emit).
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-toon-nh", "row-x", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-toon-nh".to_string());
        args.format = "toon".to_string();
        args.no_header = true;
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(!stdout.contains("# ai-memory boot"));
        // Body still emits the title.
        assert!(stdout.contains("row-x"));
    }

    #[test]
    fn boot_json_no_header_emits_memories_only() {
        // Drives the args.no_header arm inside the JSON format branch
        // (lines 569-576).
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-json-nh", "json-nh-row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-json-nh".to_string());
        args.format = "json".to_string();
        args.no_header = true;
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        // Only the `memories` key — no status, no manifest fields.
        assert!(parsed.get("memories").is_some());
        assert!(parsed.get("status").is_none());
        assert!(parsed.get("version").is_none());
    }

    #[test]
    fn boot_resolve_namespace_with_cwd_override() {
        // Hits resolve_namespace's `set_current_dir(cwd)` branch
        // (line 178). The override doesn't have to land on a git repo —
        // the resolver swallows the result.
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut env = TestEnv::fresh();
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.cwd = Some(tmp.path().to_path_buf());
        // namespace is None so resolve_namespace falls into the cwd branch.
        let saved_cwd = std::env::current_dir().unwrap();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        // Restore so subsequent tests aren't perturbed.
        std::env::set_current_dir(&saved_cwd).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        // The header surfaces *some* namespace; we don't pin which.
        assert!(stdout.contains("# ai-memory boot"));
    }

    #[test]
    fn boot_redact_titles_json_output_replaces_titles() {
        // Drives render_memories_for_emit's redact-clone arm (lines
        // 646-652) under the JSON format path.
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-rj", "private-jt", "x");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-rj".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        let memories = parsed["memories"].as_array().expect("memories array");
        assert_eq!(memories.len(), 1);
        assert_eq!(memories[0]["title"].as_str().unwrap(), REDACTED_TITLE);
    }

    #[test]
    fn boot_redact_titles_json_output_redacts_content_tags_and_metadata() {
        // #1892 — `[boot] redact_titles = true` must be format-
        // independent: the JSON body serializes the whole `Memory`
        // (not just the fields `emit_text` prints), so `content`,
        // `tags`, and `metadata` must be scrubbed exactly like `title`.
        // Before the fix, `render_memories_for_emit` only overwrote
        // `title`, so `content` (the actual subject payload) shipped
        // verbatim in `--format json`.
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(
            &env.db_path,
            "ns-rc",
            "private-title",
            "super-secret-memory-subject-content",
        );
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-rc".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        let memories = parsed["memories"].as_array().expect("memories array");
        assert_eq!(memories.len(), 1);
        assert_eq!(memories[0]["title"].as_str().unwrap(), REDACTED_TITLE);
        assert_eq!(memories[0]["content"].as_str().unwrap(), REDACTED_CONTENT);
        assert!(
            memories[0]["tags"].as_array().unwrap().is_empty(),
            "tags should be scrubbed: {stdout}"
        );
        assert_eq!(
            memories[0]["metadata"],
            serde_json::json!({}),
            "metadata should be scrubbed: {stdout}"
        );
        // The raw subject payload must not leak anywhere in stdout.
        assert!(
            !stdout.contains("super-secret-memory-subject-content"),
            "content leaked despite redact_titles=true"
        );
    }

    #[test]
    fn boot_redact_titles_toon_output_redacts_content() {
        // Same guarantee via the TOON path (emit_toon), which also
        // serializes the whole cloned `Memory`.
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(
            &env.db_path,
            "ns-rt-toon",
            "toon-private-title",
            "toon-secret-subject-payload",
        );
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-rt-toon".to_string());
        args.format = "toon".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            !stdout.contains("toon-secret-subject-payload"),
            "content leaked in toon output despite redact_titles=true"
        );
        assert!(
            !stdout.contains("toon-private-title"),
            "title leaked in toon output despite redact_titles=true"
        );
    }

    #[test]
    fn boot_format_parse_unknown_value_propagates() {
        // Drives BootFormat::parse's error arm.
        let _g = test_lock();
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.format = "xml".to_string();
        let mut out = env.output();
        let res = run(&db_path, &args, &cfg, &mut out);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("unknown --format"));
    }
}
