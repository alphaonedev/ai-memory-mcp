// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory doctor` (Phase P7 / R7) — operator-visible health dashboard.
//!
//! The doctor reads three v0.6.3.1 surfaces — Capabilities v2 (P1), data
//! integrity (P2), and recall observability (P3) — plus the v0.6.3 stats /
//! governance / subscription tables, and produces a human-readable health
//! report with severity tagging. It also has a `--json` mode for CI usage
//! and a `--remote <url>` mode that becomes the **fleet doctor** at T3+.
//!
//! Exit codes:
//!   - `0` — healthy (no warnings or critical findings).
//!   - `1` — at least one warning (and `--fail-on-warn` was passed; without
//!     the flag, warnings still keep exit 0).
//!   - `2` — at least one critical finding.
//!
//! ## Severity rules (initial)
//!
//! - **Critical:** dim_violations > 0; pending_actions older than 24h;
//!   a sync peer whose last answered pull is older than the shared #3654
//!   reachability window (3 × its catch-up cadence), a peer clock leading
//!   this one beyond the pull-cursor bound, or an unreadable `sync_state`
//!   (#3655);
//!   HNSW evictions > 0.
//! - **Warning:** silent-degrade flag from Capabilities v2
//!   (recall_mode != "hybrid" on capable tiers); subscription delivery
//!   success < 95% over the lifetime of the subscription.
//! - **Info:** anything else worth reporting.
//!
//! ## What is stubbed pending P1/P2/P3
//!
//! - **dim_violations** (P2): pre-P2 schemas have no `embedding_dim` column.
//!   `db::doctor_dim_violations` returns `Ok(None)` and the doctor renders
//!   "not yet observed (pre-P2 schema)".
//! - **HNSW evictions** (P3): the eviction counter has no SQL surface today.
//!   The doctor reports the value as 0 from a NOT_AVAILABLE-tagged section
//!   until P3 lands the in-memory counter.
//! - **recall_mode / reranker_used distribution** (P3): no rolling window
//!   has been wired yet. The doctor consults the Capabilities response
//!   for the *active* mode at this instant and reports it as the only
//!   data point.
//! - **Sync mesh** (T3+, #3655): every `sync_state` row is aged against the
//!   probe time (`contact` = `sync_peer_contact.last_contact_at`, the
//!   reachability signal; `advanced` = `last_pulled_at`, the data-watermark
//!   stamp; `data` = `last_seen_at`; `pushed` = `last_pushed_at`); an empty
//!   table is NOT_AVAILABLE, an unreadable one is Critical, a malformed row
//!   is Warning, a row with no recorded contact is Warning (unknown), and a
//!   row whose contact is older than the #3654 window is Critical.
//!
//! ## Anti-goals (per spec)
//!
//! - Do NOT add new monitoring infrastructure (no Prometheus, OTel exporters).
//! - Do NOT make doctor create, migrate or change the DB: it never changes a
//!   memory, the schema or the file set. Its one write is the signed
//!   `egress.inference_refused` row a probe the inference-egress posture
//!   refuses appends to the EXISTING database (#4121, #9175);
//!   `--repair-schema-version` is the separate repair mode (#2555).
//! - Do NOT make doctor block the database. Indexed `COUNT(*)` queries only.

use crate::cli::CliOutput;
use crate::db;
use crate::models::field_names;
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

// ── #1558 batch 6 — repeated doctor fact / section labels ──────────────
/// #3166 — the resolved `config.toml` path, reported by both the `--hooks`
/// JSON payload and the `Configuration` report section. One name, one spelling.
const FACT_CONFIG_PATH: &str = "config_path";
/// #2555 — schema-refusal fact labels, shared by the schema-ahead / zeroed /
/// poisoned / behind Storage-Critical arms so the four refusals report one spelling.
const FACT_DB_SCHEMA: &str = "db_schema";
const FACT_BINARY_SUPPORTS_SCHEMA: &str = "binary_supports_schema";
const FACT_SCHEMA_STAMP: &str = "schema_stamp";
const FACT_DIM_VIOLATIONS: &str = "dim_violations";
/// #4024 — `action_transition_nonces` row count (Storage fact / pg section).
const FACT_ACTION_TRANSITION_NONCES: &str = "action_transition_nonces";

/// v1.0.0 (#3113) — `doctor` fact naming the core-relation integrity state
/// (see [`crate::storage::schema_integrity`]).
const FACT_CORE_RELATIONS: &str = "core_relations";
/// v1.0.0 #3553 — the LIVE `PRAGMA synchronous` of the doctor's own
/// connection (per-connection; every open funnel applies the resolved level,
/// so this is the funnel's output, never a running daemon's connection).
const FACT_SYNCHRONOUS: &str = "synchronous";
/// v1.0.0 #3553 — the level `storage::resolved_synchronous` resolves for THIS
/// process plus the ladder rung that produced it (env / compiled default).
const FACT_SYNCHRONOUS_RESOLVED: &str = "synchronous_resolved";
/// v1.0.0 #3553 — standard §0.2 durability class (always `local-only` for a
/// single-node SQLite store) with the fsync cadence the level buys inside it.
const FACT_DURABILITY_CLASS: &str = "durability_class";
/// v1.0.0 #3553 — what an acknowledged write may lose on a POWER LOSS (not a
/// process crash) at the live level.
const FACT_RPO_ON_POWER_LOSS: &str = "rpo_on_power_loss";
/// #4199 — the forensic log's chain tail (a hash prefix, `empty`, or
/// `UNAVAILABLE`).
const FACT_CHAIN_TAIL: &str = "chain_tail";
/// v1.0.0 #3385 — provenance of the reported `archive_on_gc` fact:
/// `config` (`[storage].archive_on_gc`), `legacy` (the deprecated flat key),
/// or `compiled-default`. The value alone cannot tell an operator whether a
/// `[storage]` key they wrote is the one actually governing GC, which is the
/// exact confusion #3385 was filed over.
const FACT_ARCHIVE_ON_GC_SOURCE: &str = "archive_on_gc_source";
const FACT_MAX_SKEW_SECS: &str = "max_skew_secs";
/// #3655 — the Sync section's fact keys. Per-peer facts are
/// `peer::<agent>/<peer>::<suffix>`.
const FACT_PEER_COUNT: &str = "peer_count";
const FACT_PROBED_AT: &str = "probed_at";
const FACT_INVALID_ROWS: &str = "invalid_rows";
/// Peers whose last answered pull is older than the #3654 reachability window.
const FACT_STALE_PEERS: &str = "stale_peers";
/// Peers with no recorded contact (or no recorded cadence): reachability
/// unknown, which is neither healthy nor stale.
const FACT_UNKNOWN_PEERS: &str = "unknown_peers";
const FACT_MAX_CONTACT_AGE_SECS: &str = "max_contact_age_secs";
const FACT_MAX_ADVANCED_AGE_SECS: &str = "max_advanced_age_secs";
const FACT_MAX_DATA_AGE_SECS: &str = "max_data_age_secs";
const PEER_FACT_PREFIX: &str = "peer::";
/// `reachable`, or `unknown:<reason>` with a #3654 reason.
const PEER_FACT_REACHABILITY: &str = "reachability";
const PEER_FACT_CONTACT_AGE: &str = "contact_age_secs";
const PEER_FACT_CATCHUP_INTERVAL: &str = "catchup_interval_secs";
const PEER_FACT_ADVANCED_AGE: &str = "advanced_age_secs";
const PEER_FACT_DATA_AGE: &str = "data_age_secs";
/// The one spelling for "this was not measured" in the Sync section.
const NOT_OBSERVED: &str = "not_observed";
/// The one spelling for a peer whose last answered pull is inside the window.
const REACHABLE: &str = "reachable";
/// A contact-only peer: it has answered pulls but never delivered data, so
/// it has no `sync_state` row and no data cursors (v3 review).
const PEER_NEVER_PULLED: &str = "never_pulled";
const PEER_FACT_PUSHED_AGE: &str = "pushed_age_secs";
const PEER_FACT_CLOCK_LEAD: &str = "clock_lead_secs";
const PEER_FACT_INVALID: &str = "invalid";
const PEER_NEVER_PUSHED: &str = "never_pushed";
const SYNC_STATE_UNREADABLE: &str = "unreadable";
const FACT_RECALL_MODE_ACTIVE: &str = "recall_mode_active";
const FACT_RERANKER_ACTIVE: &str = "reranker_active";
/// #3582 — remote capabilities key and doctor fact for federation posture.
const FACT_FEDERATION_SECURITY: &str = "federation_security";
const SECTION_LLM_REACHABILITY: &str = "LLM Reachability (#1146)";
const SECTION_EMBEDDINGS_REACHABILITY: &str = "Embeddings Reachability (#1598)";
/// #3147 / #3155 — operator-visible identity health. Named to match the
/// daemon WARN "See `ai-memory doctor` -> Identity".
const SECTION_IDENTITY: &str = "Identity";
/// v1.0.0 #3700 — the deployment-shape DETECTOR section, right after the
/// declared shape (#3714) and before any database work: the signals this
/// configuration shows versus the shape it declares, so a node configured
/// like a fleet but declared `singleton` is reported unprompted, at the top.
/// This is the pre-upgrade detector; it never re-postures.
pub const SECTION_DEPLOYMENT_SHAPE_DETECTOR: &str = "Deployment shape detector (#3700)";
/// The `refuses` entry for a store URL whose sslmode the connect would refuse.
const REFUSE_STORE_URL_SSLMODE: &str = "store URL sslmode";
/// v1.0.0 #3705 — the transit-encryption section, THIRD in the default
/// report (after the deployment shape), so every surface that would refuse
/// under the "only encrypted data in transit" mandate is reported unprompted
/// before the upgrade that enforces it. Doctor never refuses.
pub const SECTION_TRANSIT_ENCRYPTION: &str = "Transit encryption (#3705)";
/// v1.0.0 #3717 — the key-posture section: every key role the declared
/// shape needs, its typed state, and the command that fixes a finding.
pub const SECTION_KEY_POSTURE: &str = "Key posture (#3717)";
/// v1.0.0 #2972 — doctor fact naming the model this binary will ACTUALLY
/// load, emitted only when it differs from the configured `model` fact.
const EFFECTIVE_MODEL_FACT: &str = "effective_model";
const MSG_RAW_SQL_DB_MODE: &str = "raw SQL section — only available in --db mode";
/// #1598 literal-dedup — shared probe-client failure fact prefix for
/// the LLM + Embeddings reachability sections.
const MSG_HTTP_CLIENT_BUILD_FAILED: &str = "http client build failed";

/// #1558 batch 5 wave 3 — placeholder fact value rendered when the
/// probed capabilities payload does not carry the requested feature
/// key (older daemons).
const NOT_IN_RESPONSE: &str = "not_in_response";

/// #1558 batch 5 wave 3 — placeholder fact value for the recall-mode /
/// reranker distribution rows, which need the P3 rolling counter that
/// has not landed yet.
const NOT_OBSERVED_PRE_P3: &str = "not_observed (pre-P3 rolling counter)";

/// v1.0.0 (#3264) — operator-visible PostgreSQL extension health. Rendered
/// only when the RESOLVED store is a `postgres://` DSN; a SQLite
/// deployment has no extension catalog and the section is omitted
/// entirely (so a fresh-DB doctor report is unchanged).
#[cfg(feature = "sal-postgres")]
const SECTION_POSTGRES_EXTENSIONS: &str = "Postgres extensions (#3264)";
/// v1.0.0 #3124 — the unstamped-owner census row (both backends).
const SECTION_UNSTAMPED_OWNERS: &str = "Unstamped owners (#3124)";
/// #4285 — corrupt governance standards (resolved as SEVERED, Owner floor).
const SECTION_CORRUPT_GOVERNANCE: &str = "Corrupt governance standards (#4285)";

/// #4715 — the over-depth governance chain finding. A child module (private
/// items of this file are visible to it) kept in its own file beside `keys.rs`.
#[path = "over_depth_4715.rs"]
mod over_depth_4715;

/// #10121 — the hardened-fixture ratchet and the check #23 negative.
#[cfg(test)]
#[path = "doctor_posture_fixture_10121_tests.rs"]
mod doctor_posture_fixture_10121_tests;

/// #4024 — the postgres-only transition-identity count section.
#[cfg(feature = "sal-postgres")]
const SECTION_TRANSITION_IDENTITIES: &str = "Action transition identities (#4024)";

/// #3264 — anyhow context when the ephemeral probe runtime cannot be built.
#[cfg(feature = "sal-postgres")]
const MSG_PG_PROBE_RUNTIME: &str = "build ephemeral runtime for the postgres extension probe";

/// #3264 — the probe thread panicked (the future itself panicked).
#[cfg(feature = "sal-postgres")]
const MSG_PG_PROBE_PANIC: &str = "postgres extension probe thread panicked";

/// #3264 review fix (B4) — wall-clock budget for the ENTIRE postgres
/// extension probe: connect, the preflight statement and the two version
/// reads. `doctor` is the tool an operator reaches for when the store is
/// already misbehaving, so an unbounded probe against a wedged server is
/// exactly the case that must NOT hang it forever. Doubles as the pool's
/// `acquire_timeout` (which alone bounds only connection checkout).
#[cfg(feature = "sal-postgres")]
pub(crate) const PG_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// #3264 review fix (B4) — the probe exceeded [`PG_PROBE_TIMEOUT`].
/// Reported as a CRITICAL section, not a silent omission: a store the
/// daemon cannot reach in time is the fault it would hit at boot.
#[cfg(feature = "sal-postgres")]
pub(crate) const MSG_PG_PROBE_TIMEOUT: &str =
    "postgres extension probe exceeded its timeout — the configured store did not answer";

/// #3264 review fix (S2) — the configured store URL could not be resolved
/// at all (e.g. the #1927 refusal of a group/world-readable
/// `AI_MEMORY_STORE_URL_FILE`). Surfaced instead of silently dropping the
/// section, because `serve` would refuse to start on the same fault.
#[cfg(feature = "sal-postgres")]
const MSG_PG_STORE_URL_UNRESOLVED: &str = "the configured store URL could not be resolved — \
     `ai-memory serve` refuses to start on this same fault, so no backend health could be \
     probed";

/// #3264 — rendered for an extension that is not installed in the
/// probed database.
#[cfg(feature = "sal-postgres")]
const PG_EXT_NOT_INSTALLED: &str = "not installed";

/// #3264 — fact key for the AGE-absent explanatory line.
#[cfg(feature = "sal-postgres")]
const KG_BACKEND_NOTE_KEY: &str = "kg_backend_note";
/// #3756 — fact key carrying the AGE-version comparator's verdict.
#[cfg(feature = "sal-postgres")]
const FACT_AGE_VERSION_VERDICT: &str = "age_version_verdict";

/// #3264 — AGE is opt-in; its absence is a legitimate deployment, so the
/// row stays INFO and simply says what the KG will do instead.
#[cfg(feature = "sal-postgres")]
const MSG_AGE_NOT_INSTALLED: &str =
    "Apache AGE not installed — knowledge-graph reads use the recursive-CTE route";

/// #3264 — WARN note when Apache AGE IS installed but the connecting role
/// cannot reach `ag_catalog`. This is the silent-degrade shape the row
/// exists to surface: the AGE projection is skipped while `kg_backend`
/// still advertises `age`.
#[cfg(feature = "sal-postgres")]
const MSG_AGE_CATALOG_USAGE_MISSING: &str = "Apache AGE is installed but the connecting role \
     has no USAGE on schema `ag_catalog`: the AGE projection is SKIPPED while `kg_backend` \
     still reports `age`, so graph reads silently fall back to the CTE route. Fix: \
     `GRANT USAGE ON SCHEMA ag_catalog TO <role>;` (see docs/postgres-age-guide.md, \
     \"Database setup\").";

/// Severity bucket attached to every doctor finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
    /// The section couldn't be queried in this mode (e.g. raw SQL section
    /// in remote mode, or P2-dependent section on pre-P2 schema).
    NotAvailable,
}

impl Severity {
    fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "WARN",
            Severity::Critical => "CRIT",
            Severity::NotAvailable => "N/A ",
        }
    }
}

/// One section of the report. `facts` is a list of human-readable
/// `(key, value)` lines so the JSON output stays structured and the text
/// output stays scannable.
#[derive(Debug, Serialize)]
pub struct ReportSection {
    pub name: String,
    pub severity: Severity,
    pub facts: Vec<(String, String)>,
    /// Optional one-line explanation when severity != Info.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The full doctor report.
#[derive(Debug, Serialize)]
pub struct Report {
    pub mode: String,
    pub source: String,
    pub generated_at: String,
    pub sections: Vec<ReportSection>,
    pub overall: Severity,
}

impl Report {
    /// Compute the overall severity as the max across sections (CRIT > WARN > INFO > N/A).
    fn rank(s: Severity) -> u8 {
        match s {
            Severity::NotAvailable => 0,
            Severity::Info => 1,
            Severity::Warning => 2,
            Severity::Critical => 3,
        }
    }

    fn compute_overall(&mut self) {
        self.overall = self
            .sections
            .iter()
            .map(|s| s.severity)
            .max_by_key(|s| Self::rank(*s))
            .unwrap_or(Severity::Info);
    }
}

/// Args from the CLI clap struct. Kept separate so `cli::doctor::run` can
/// be called directly from tests without going through clap.
///
/// v1.0.0 #2815 — the transport-auth knobs are NOT optional polish. `doctor
/// --remote` was the disclosed remediation for #2810 ("postgres deployments
/// already reach doctor via `--remote`"), but on the CERTIFIED enterprise
/// posture (TLS + mandatory client-cert mTLS + top-level `api_key`) it could
/// not complete a single request, so a certified Postgres deployment had NO
/// working first-party `doctor` path at all. These mirror the flag names the
/// sibling fleet-facing verbs already use (`sync-daemon --client-cert` /
/// `--client-key` / `--ca-cert` / `--api-key`).
#[derive(Default)]
pub struct DoctorArgs {
    pub remote: Option<String>,
    pub json: bool,
    pub fail_on_warn: bool,
    /// #2815 — PEM CA to trust for the remote daemon's server certificate
    /// (private-CA / self-signed deployments). Precedent: `sync --ca-cert`,
    /// `serve --quorum-ca-cert`.
    pub ca_cert: Option<PathBuf>,
    /// #2815 — client-cert PEM presented when the remote daemon demands mTLS.
    /// Pairs with [`Self::client_key`].
    pub client_cert: Option<PathBuf>,
    /// #2815 — client-key PEM. Must pair with [`Self::client_cert`].
    pub client_key: Option<PathBuf>,
    /// #2815 — `X-API-Key` presented to an api-key-protected daemon. Resolved
    /// by [`resolve_doctor_api_key`], which prefers the non-argv
    /// [`Self::api_key_file`] (#1927: a key on argv is world-readable via
    /// `/proc/<pid>/cmdline`).
    pub api_key: Option<String>,
    /// #2815 — path to a file holding the api-key token (the
    /// `--db-passphrase-file` precedent for keeping a secret off argv).
    /// Takes precedence over [`Self::api_key`].
    pub api_key_file: Option<PathBuf>,
    /// #3434 — resolved CLI caller id for Identity signing facts.
    /// `None` falls through [`crate::identity::resolve_agent_id`].
    pub agent_id: Option<String>,
}

/// #2815 — the transport posture `doctor --remote` presents to the daemon.
/// Built once per run and threaded into every remote section so the three
/// probes cannot drift into different credentials.
#[derive(Default, Clone)]
pub(crate) struct RemoteAuth {
    ca_cert: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    api_key: Option<String>,
}

/// #2815 / #1927 — resolve the api-key WITHOUT putting it on argv when the
/// operator supplied a file. `--api-key-file` wins over `--api-key`; the file
/// contents are trimmed (a trailing newline is the common shape).
///
/// # Errors
///
/// Returns `Err` when `--api-key-file` names an unreadable path — a silent
/// fallback to "no api key" would surface as an opaque 401 instead of naming
/// the real fault.
pub(crate) fn resolve_doctor_api_key(args: &DoctorArgs) -> Result<Option<String>> {
    if let Some(path) = args.api_key_file.as_deref() {
        // #1790 / #3205 — open ONCE, fstat that handle, read the same
        // handle. A path-then-read pair lets a decoy pass the mode gate
        // and a lax-mode secret be read in its place.
        let mut f = std::fs::File::open(path)
            .with_context(|| format!("read --api-key-file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = f.metadata().with_context(|| {
                format!(
                    "stat --api-key-file {} for permission check (#1790)",
                    path.display()
                )
            })?;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "--api-key-file {} has lax permissions (mode {:o}, group/world bits set); \
                     tighten with `chmod 0600 {}`",
                    path.display(),
                    mode & 0o777,
                    path.display()
                );
            }
        }
        let mut raw = String::new();
        {
            use std::io::Read as _;
            f.read_to_string(&mut raw)
                .with_context(|| format!("read --api-key-file {}", path.display()))?;
        }
        let token = raw.trim().to_string();
        if token.is_empty() {
            anyhow::bail!("--api-key-file {} is empty", path.display());
        }
        return Ok(Some(token));
    }
    Ok(args.api_key.clone())
}

/// v0.6.4-004 — Args for `ai-memory doctor --tokens`. Routes to
/// [`run_tokens`] instead of the regular health pass.
#[derive(Debug, Default)]
pub struct TokensArgs {
    /// Emit structured JSON instead of human-readable.
    pub json: bool,
    /// Dump the full per-tool size table (implies `json`).
    pub raw_table: bool,
    /// Hypothetical profile to evaluate (defaults to `core` —
    /// the v0.6.4 default).
    pub profile: Option<String>,
    /// v0.7-G3 — also append the hook-executor metrics block.
    /// Operators running `--tokens --hooks` see both surfaces in
    /// one pass.
    pub hooks: bool,
}

/// v0.7-G3 — Args for `ai-memory doctor --hooks` (standalone).
/// Routes to [`run_hooks`].
#[derive(Debug, Default)]
pub struct HooksReportArgs {
    /// Emit structured JSON instead of human-readable.
    pub json: bool,
}

/// `schema_version` of every `doctor --tokens --json` / `--raw-table`
/// document, the hooks-refusal form (#9637) included.
const TOKENS_SCHEMA_VERSION: &str = "v0.6.4-tokens-1";

/// v0.6.4-004 — token-cost report.
///
/// Walks `crate::sizes::tool_sizes()`, groups by family via
/// `crate::profile::Family::for_tool`, rolls up per-profile totals,
/// and emits either a human-readable table or a JSON document.
///
/// Returns 0 on success. Errors when the `--profile` flag is malformed
/// (the doctor's job is to surface the same diagnostic the MCP server
/// would, not to crash with a stack trace) — those exit code 2.
pub fn run_tokens(args: TokensArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    use crate::profile::{Family, Profile};
    use crate::sizes;

    // Resolve the hypothetical profile. Default to `core` since that
    // is what v0.6.4 ships and what the operator wants to see savings
    // *against*.
    let profile = match Profile::parse(args.profile.as_deref().unwrap_or("core")) {
        Ok(p) => p,
        Err(e) => {
            writeln!(out.stderr, "ai-memory doctor --tokens: {e}")?;
            return Ok(2);
        }
    };

    let table = sizes::tool_sizes();
    let trimmed_table = sizes::trimmed_tool_sizes();
    let full_total: usize = table.iter().map(|t| t.total_tokens).sum();
    let active_total: usize = table
        .iter()
        .filter(|t| profile.loads(&t.name))
        .map(|t| t.total_tokens)
        .sum();
    // v0.7 C4 — also report the trimmed (default `tools/list`) cost
    // because that's what an MCP host actually pays per request unless
    // it opts into `memory_capabilities { verbose=true }`.
    let trimmed_full_total: usize = trimmed_table.iter().map(|t| t.total_tokens).sum();
    let trimmed_active_total: usize = trimmed_table
        .iter()
        .filter(|t| profile.loads(&t.name))
        .map(|t| t.total_tokens)
        .sum();
    let savings = full_total.saturating_sub(active_total);
    let pct = if full_total == 0 {
        0.0
    } else {
        (f64::from(u32::try_from(savings).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(full_total).unwrap_or(u32::MAX)))
            * 100.0
    };

    // Per-family rollup. Includes "always-on" pseudo bucket for tools
    // that load regardless of profile (today: just memory_capabilities).
    let mut family_totals: Vec<(String, usize, usize)> = Family::all()
        .iter()
        .map(|f| {
            let mut tool_count = 0usize;
            let mut sum = 0usize;
            for entry in table {
                if Family::for_tool(&entry.name) == Some(*f) {
                    tool_count += 1;
                    sum += entry.total_tokens;
                }
            }
            (f.name().to_string(), tool_count, sum)
        })
        .collect();
    family_totals.sort_by_key(|(_, _, sum)| std::cmp::Reverse(*sum));

    if args.json || args.raw_table {
        // #9637: with `--hooks` the hooks file is loaded before any
        // machine-readable output; a file that cannot be loaded is an
        // error (exit 2) in this form too, with the reason in the JSON.
        if args.hooks {
            let path_opt = crate::hooks::config::HookConfig::default_path();
            if let Err(e) = hooks_for_doctor(path_opt.as_deref()) {
                writeln!(out.stderr, "ai-memory doctor --hooks: {e}")?;
                let payload = serde_json::json!({
                    (field_names::SCHEMA_VERSION): TOKENS_SCHEMA_VERSION,
                    "hooks_error": e.to_string(),
                });
                writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
                return Ok(2);
            }
        }
        // Always include the full per-tool table when --raw-table is
        // set; --json gives the rolled-up view.
        let payload = serde_json::json!({
            (field_names::SCHEMA_VERSION): TOKENS_SCHEMA_VERSION,
            "tokenizer": "cl100k_base",
            "active_profile": profile.families().iter().map(|f| f.name()).collect::<Vec<_>>(),
            "active_total_tokens": active_total,
            "full_profile_total_tokens": full_total,
            // v0.7 C4 — actually-paid cost on the default tools/list path.
            "trimmed_active_total_tokens": trimmed_active_total,
            "trimmed_full_profile_total_tokens": trimmed_full_total,
            "savings_tokens": savings,
            "savings_pct": format!("{pct:.1}"),
            "families": family_totals.iter().map(|(name, count, sum)| {
                // Resolve family enum from the name to ask whether
                // it is loaded under the active profile.
                let fam = Family::all()
                    .iter()
                    .find(|f| f.name() == name)
                    .copied()
                    .unwrap_or(Family::Other);
                serde_json::json!({
                    "name": name,
                    "tool_count": count,
                    "tokens": sum,
                    "loaded": profile.includes(fam),
                })
            }).collect::<Vec<_>>(),
            "tools": if args.raw_table {
                serde_json::Value::Array(
                    table.iter().map(|t| serde_json::json!({
                        "name": t.name,
                        "tokens": t.total_tokens,
                        "family": Family::for_tool(&t.name).map(|f| f.name()),
                        "loaded_under_active_profile": profile.loads(&t.name),
                    })).collect()
                )
            } else {
                serde_json::Value::Null
            },
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
        return Ok(0);
    }

    // Human-readable.
    writeln!(out.stdout, "ai-memory doctor --tokens")?;
    writeln!(
        out.stdout,
        "  Tokenizer: cl100k_base (Claude / GPT input accounting)"
    )?;
    writeln!(
        out.stdout,
        "  Active profile: {}",
        profile
            .families()
            .iter()
            .map(|f| f.name())
            .collect::<Vec<_>>()
            .join(",")
    )?;
    writeln!(out.stdout)?;
    writeln!(out.stdout, "  Tool surface cost (verbose schema, ceiling):")?;
    writeln!(
        out.stdout,
        "    Active ({:>2} tools loaded): {:>6} tokens",
        table.iter().filter(|t| profile.loads(&t.name)).count(),
        active_total
    )?;
    writeln!(
        out.stdout,
        "    Full   ({:>2} tools loaded): {:>6} tokens",
        table.len(),
        full_total
    )?;
    writeln!(
        out.stdout,
        "    Savings vs full:           {:>6} tokens ({pct:.1}%)",
        savings
    )?;
    // v0.7 C4 — the bottom line an MCP host actually pays per request.
    writeln!(out.stdout)?;
    writeln!(
        out.stdout,
        "  Tools/list payload (v0.7 C4 + #859 trim — properties exposed, prose stripped):"
    )?;
    writeln!(
        out.stdout,
        "    Active                     {:>6} tokens",
        trimmed_active_total
    )?;
    writeln!(
        out.stdout,
        "    Full                       {:>6} tokens",
        trimmed_full_total
    )?;
    writeln!(out.stdout)?;
    writeln!(out.stdout, "  Per-family breakdown (sorted by total cost):")?;
    for (name, count, sum) in &family_totals {
        writeln!(
            out.stdout,
            "    {name:<12} {count:>2} tools  {sum:>6} tokens",
        )?;
    }
    if args.hooks {
        writeln!(out.stdout)?;
        if !render_hooks_human(out)? {
            return Ok(2);
        }
    }
    Ok(0)
}

/// v0.7-G3 — `ai-memory doctor --hooks` entry point. Renders the
/// loaded `hooks.toml` shape plus zeroed metric placeholders.
///
/// The CLI process is *not* the running daemon — it can't reach the
/// in-process `ExecutorRegistry`. Until G7-G11 wires the executor
/// into the actual memory operation points, this surface reports
/// the loaded config + a zeroed metrics row per hook so operators
/// can sanity-check their `hooks.toml` (and so the doctor JSON
/// schema stabilizes for the dashboard work that lands alongside).
pub fn run_hooks(args: HooksReportArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    use crate::hooks::config::HookConfig;

    let path_opt = HookConfig::default_path();
    // #9637: the fail-closed door; an existing file that cannot be loaded is an error (exit 2).
    let Some(hooks) = load_hooks_for_doctor(path_opt.as_deref(), out)? else {
        return Ok(2);
    };

    // #1734 PE-1 — resolve the mandatory-hook enforcement posture + the
    // required-event pre-flight ("PreStore: REQUIRED but NO enabled hook →
    // WILL DENY") so operators can verify enforcement before relying on it.
    let app_config = crate::config::AppConfig::load();
    let enforce_mode = app_config.resolve_hooks_enforce_mode();
    let required_events = app_config.resolve_required_events();
    let preflight = crate::hooks::preflight_report(&hooks, enforce_mode, &required_events);

    if args.json {
        let payload = serde_json::json!({
            (field_names::SCHEMA_VERSION): "v0.7-hooks-1",
            (FACT_CONFIG_PATH): path_opt.as_ref().map(|p| p.display().to_string()),
            "hooks_loaded": hooks.len(),
            // #1734 PE-1 — enforcement posture + pre-flight.
            "enforce_mode": enforce_mode.as_str(),
            "required_events": required_events
                .iter()
                .map(|e| crate::hooks::enforce::event_wire(*e))
                .collect::<Vec<_>>(),
            "enforce_preflight": preflight,
            "executors": hooks.iter().map(|h| serde_json::json!({
                "event": h.event,
                "command": h.command.display().to_string(),
                "mode": h.mode,
                "namespace": h.namespace,
                "priority": h.priority,
                "timeout_ms": h.timeout_ms,
                "enabled": h.enabled,
                "metrics": {
                    "events_fired": 0,
                    "events_dropped": 0,
                    "mean_latency_us": 0,
                },
            })).collect::<Vec<_>>(),
            // G6 — process-wide chain-deadline trip count. Bumped
            // by `HookChain::fire` every time a class deadline
            // expired (either before a hook even ran, or because
            // the chain-shrunk per-hook timeout fired). Surfaced
            // here so operators can spot a chronically over-budget
            // chain without grepping logs.
            "timeout_violations": crate::hooks::timeouts::timeout_violations_total(),
            "note": "metrics placeholders until G7-G11 wires the executor into the daemon",
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
        return Ok(0);
    }

    render_hooks_human_with(out, path_opt.as_deref(), &hooks)?;
    // #1734 PE-1 — enforcement pre-flight block.
    if preflight.is_empty() {
        writeln!(
            out.stdout,
            "  PE-1 hook enforcement: {} (no required events declared)",
            enforce_mode.as_str()
        )?;
    } else {
        writeln!(
            out.stdout,
            "  PE-1 hook enforcement: {}",
            enforce_mode.as_str()
        )?;
        for line in &preflight {
            writeln!(out.stdout, "    - {line}")?;
        }
    }
    Ok(0)
}

/// Human-readable hooks block. Used by `--hooks` standalone *and*
/// by the appended block when the operator combines `--tokens --hooks`.
/// Returns `false` when the hooks file exists but cannot be loaded
/// (#9637); the error is on stderr and the caller exits 2.
fn render_hooks_human(out: &mut CliOutput<'_>) -> Result<bool> {
    use crate::hooks::config::HookConfig;
    let path_opt = HookConfig::default_path();
    let Some(hooks) = load_hooks_for_doctor(path_opt.as_deref(), out)? else {
        return Ok(false);
    };
    render_hooks_human_with(out, path_opt.as_deref(), &hooks)?;
    Ok(true)
}

/// #9637 — doctor's use of the fail-closed door. `Ok(None)` means the
/// file exists but cannot be loaded; the refusal (path and reason) is
/// already on stderr.
fn load_hooks_for_doctor(
    path: Option<&Path>,
    out: &mut CliOutput<'_>,
) -> Result<Option<Vec<crate::hooks::config::HookConfig>>> {
    match hooks_for_doctor(path) {
        Ok(hooks) => Ok(Some(hooks)),
        Err(e) => {
            writeln!(out.stderr, "ai-memory doctor --hooks: {e}")?;
            Ok(None)
        }
    }
}

/// #9637 — the hooks doctor reports on: none without a config dir or
/// a file, the file's hooks when it loads, its refusal otherwise.
fn hooks_for_doctor(
    path: Option<&Path>,
) -> std::result::Result<Vec<crate::hooks::config::HookConfig>, crate::hooks::config::HooksFileError>
{
    let Some(p) = path else {
        return Ok(Vec::new());
    };
    Ok(crate::hooks::config::HookConfig::try_load_from_optional(p)?.unwrap_or_default())
}

fn render_hooks_human_with(
    out: &mut CliOutput<'_>,
    path: Option<&Path>,
    hooks: &[crate::hooks::config::HookConfig],
) -> Result<()> {
    writeln!(out.stdout, "ai-memory doctor --hooks")?;
    if let Some(p) = path {
        writeln!(out.stdout, "  Config path: {}", p.display())?;
    }
    writeln!(out.stdout, "  Hooks loaded: {}", hooks.len())?;
    if hooks.is_empty() {
        writeln!(
            out.stdout,
            "  (no hooks configured — drop a hooks.toml at the path above to enable)"
        )?;
        return Ok(());
    }
    writeln!(out.stdout)?;
    writeln!(
        out.stdout,
        "  {:<26} {:<8} {:<22} fired dropped mean_us",
        "event", "mode", "command"
    )?;
    for h in hooks {
        let event = format!("{:?}", h.event);
        let mode = format!("{:?}", h.mode);
        let cmd = h
            .command
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| h.command.display().to_string());
        let cmd_truncated: String = cmd.chars().take(22).collect();
        writeln!(
            out.stdout,
            "  {event:<26} {mode:<8} {cmd_truncated:<22} {:>5} {:>7} {:>7}",
            0, 0, 0,
        )?;
    }
    writeln!(out.stdout)?;
    writeln!(
        out.stdout,
        "  Chain class-deadline violations: {}",
        crate::hooks::timeouts::timeout_violations_total()
    )?;
    writeln!(
        out.stdout,
        "  note: live metrics land when G7-G11 wires the executor into the daemon."
    )?;
    Ok(())
}

/// Entry point. Returns the process exit code as a `i32` (0/1/2). The
/// caller (daemon_runtime) must `std::process::exit(code)` after the WAL
/// checkpoint has been skipped (doctor never migrates; its one write is the
/// #4121 refused-probe audit row, appended to the existing file).
///
/// # Errors
///
/// Returns `Err` only when the report itself cannot be written to the
/// output stream — DB / HTTP errors are folded into NOT_AVAILABLE
/// sections so a partial report still renders.
pub fn run(db_path: &Path, args: &DoctorArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    let mut report = if let Some(url) = &args.remote {
        // #2815 — resolve the transport posture ONCE. A malformed
        // `--api-key-file` fails LOUD here rather than degrading into an
        // unauthenticated probe that renders a misleading `critical`.
        let auth = RemoteAuth {
            ca_cert: args.ca_cert.clone(),
            client_cert: args.client_cert.clone(),
            client_key: args.client_key.clone(),
            api_key: resolve_doctor_api_key(args)?,
        };
        run_remote(url, db_path, &auth)
    } else {
        run_local(db_path, args.agent_id.as_deref())
    };
    report.compute_overall();

    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        render_text(&report, out)?;
    }

    let code = match report.overall {
        Severity::Critical => 2,
        Severity::Warning if args.fail_on_warn => 1,
        _ => 0,
    };
    Ok(code)
}

/// v1.0.0 §5.3 (3x7 cutline ruling, 2026-08-01,
/// `docs/audit/3x7-v1-cutline-ruling-2026-08-01.md`) —
/// `ai-memory doctor --posture <NAME>`. Bypasses the regular health
/// pass entirely (same short-circuit shape as [`run_tokens`] /
/// [`run_hooks`]): never opens the DB, machine-checks the RESOLVED
/// process configuration (env + build features + parsed peer config)
/// against a named certified posture via
/// [`crate::enterprise_federation_posture::evaluate`], and renders
/// PASS/FAIL per requirement with the exact remediation.
///
/// Exit codes: `0` when every requirement passes, `2` on ANY deviation
/// (§5.4(2): "exits non-zero on any deviation of the running process")
/// or an unrecognised posture name.
///
/// # Errors
/// Returns `Err` only when the report cannot be written to `out`.
///
/// #3553 — `db_path` is the ONE store touch this verb makes: when given, the
/// live `PRAGMA synchronous` is read on a read-only connection opened HERE
/// (`db::open_existing_read_only`, never a create-and-migrate) and handed to
/// [`crate::enterprise_federation_posture::evaluate_with_live`] so check #21
/// corroborates the resolved level against a connection this binary opened.
/// A store that cannot be opened is reported on stderr and the row renders
/// "not observed" — never a green invented from the resolver alone being
/// mistaken for a live read. `evaluate` itself stays database-free.
pub fn run_posture(
    name: &str,
    json: bool,
    db_path: Option<&Path>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if name != crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION {
        writeln!(
            out.stderr,
            "ai-memory doctor --posture: unrecognised posture {name:?} (expected \"{}\")",
            crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION
        )?;
        return Ok(2);
    }

    let resolved_store_url = crate::store_url::resolve_store_url(None).ok().flatten();
    let backend_is_postgres = resolved_store_url
        .as_deref()
        .is_some_and(crate::store_url::is_postgres_url);

    let live_synchronous = if backend_is_postgres {
        None
    } else {
        match db_path {
            None => None,
            Some(path) => match db::open_existing_read_only(path)
                .and_then(|conn| crate::storage::live_synchronous(&conn))
            {
                Ok(level) => Some(level),
                Err(e) => {
                    writeln!(
                        out.stderr,
                        "ai-memory doctor --posture: live PRAGMA synchronous not observed on {}: {e:#}",
                        crate::url_display::db_path_display(path)
                    )?;
                    None
                }
            },
        }
    };

    #[cfg(feature = "sal-postgres")]
    let live_pg = if backend_is_postgres {
        resolved_store_url
            .as_deref()
            .map(crate::enterprise_federation_posture::pg_data_tier::probe_live_pg_data_tier)
    } else {
        None
    };
    #[cfg(not(feature = "sal-postgres"))]
    let live_pg: Option<crate::enterprise_federation_posture::LivePgDataTierObservation> = None;

    let app_config = crate::config::AppConfig::load();
    let checks = crate::enterprise_federation_posture::evaluate_with_live_observations(
        &app_config,
        live_synchronous,
        live_pg.as_ref(),
    );
    let overall_pass = crate::enterprise_federation_posture::all_pass(&checks);

    if json {
        let payload = serde_json::json!({
            "posture": name,
            "pass": overall_pass,
            "checks": checks,
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(out.stdout, "ai-memory doctor --posture {name}")?;
        writeln!(
            out.stdout,
            "  (v1.0.0 3x7 cutline ruling §5.3 — docs/audit/3x7-v1-cutline-ruling-2026-08-01.md)"
        )?;
        writeln!(out.stdout)?;
        for c in &checks {
            let label = if c.pass { "PASS" } else { "FAIL" };
            writeln!(out.stdout, "  [{label}] {}", c.control)?;
            writeln!(out.stdout, "         required: {}", c.required)?;
            writeln!(out.stdout, "         actual:   {}", c.actual)?;
            if !c.pass {
                writeln!(out.stdout, "         fix:      {}", c.remediation)?;
            }
        }
        writeln!(out.stdout)?;
        writeln!(
            out.stdout,
            "overall: {}",
            if overall_pass { "PASS" } else { "FAIL" }
        )?;
    }

    Ok(if overall_pass { 0 } else { 2 })
}

/// v1.0.0 #2555 — `ai-memory doctor --repair-schema-version <N>`, the
/// operator-gated, SNAPSHOT-FIRST recovery the #2445 schema-ahead DENY lacks.
///
/// A poisoned `schema_version` ledger (a stamp above
/// [`crate::storage::migrations::MAX_SCHEMA_VERSION`] — the unconstrained-
/// integer kill-switch #2555 closes going forward with a CHECK) locks every
/// daemon out with no in-product recovery: the DENY's remediations ("run the
/// binary that wrote this" / "restore a snapshot") cannot recover a FABRICATED
/// version. This verb restamps the ledger to a correct, in-band value.
///
/// It is the ONE doctor path that writes the database, a deliberate exception
/// to this module's read-only rule, and it is gated three ways:
/// * OPERATOR-GATED — a local CLI verb (no HTTP/MCP surface) run by an operator
///   who already holds filesystem access to the database.
/// * SNAPSHOT-FIRST — a sibling `VACUUM INTO` backup is written BEFORE the
///   stamp is touched; a snapshot failure REFUSES the repair (never restamp
///   without a recoverable copy).
/// * POSTGRES-REFUSED — on a served postgres store it refuses via
///   [`crate::cli::backup::refuse_pg_store`] (#2572: the CLI never writes the
///   served store, so restamping the local sqlite sidecar would be a phantom
///   write). The postgres recovery is the admin `DELETE` the poison message
///   names.
///
/// Opens through [`db::open_unmigrated`] (no guard, no ladder) so a database
/// the ordinary [`db::open`] refuses can still be restamped.
///
/// Exit codes: `0` on a successful restamp; `2` on a bad target, a missing
/// database, or a postgres store.
///
/// # Errors
///
/// Returns `Err` when the database cannot be opened, the snapshot cannot be
/// written, or the restamp write fails — never after a partial restamp (the
/// two statements run in one `IMMEDIATE` transaction).
pub fn run_repair_schema_version(
    db_path: &Path,
    target: i64,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    const VERB: &str = "doctor --repair-schema-version";

    // #2572 — refuse a served postgres store rather than phantom-restamp the
    // local sqlite sidecar. Returns the resolved sqlite path otherwise.
    let resolved = crate::cli::backup::refuse_pg_store(db_path, VERB, out)?;

    let supported = crate::storage::migrations::current_schema_version();
    // Validate the target: an operator restamps to the version the database was
    // LAST MIGRATED TO, which is a real in-band version and cannot exceed this
    // binary's tip (a higher value would just re-arm the schema-ahead DENY).
    // Refuse anything else rather than write a fresh bad stamp.
    if !(1..=supported).contains(&target) {
        writeln!(
            out.stderr,
            "ai-memory {VERB}: target {target} is out of range — it must be between 1 and \
             {supported} (the schema this binary understands). Restamp to the version this \
             database was last migrated to."
        )?;
        return Ok(2);
    }

    if !resolved.exists() {
        writeln!(
            out.stderr,
            "ai-memory {VERB}: no database at {}",
            resolved.display()
        )?;
        return Ok(2);
    }

    let conn = db::open_unmigrated(&resolved).context("open database for schema-version repair")?;

    let observed: i64 = conn
        .query_row(
            crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
            [],
            |r| r.get(0),
        )
        .context("read current schema_version")?;

    // SNAPSHOT-FIRST — a sibling backup BEFORE any mutation. A failure here
    // REFUSES the repair; the `?` propagates it so the stamp is never touched
    // without a recoverable copy.
    let snapshot = snapshot_before_repair(&conn, &resolved, observed, target)
        .context("snapshot-first backup before restamping schema_version")?;

    // Restamp atomically: DELETE the (poisoned) rows, INSERT the correct
    // version, in ONE transaction so a mid-failure leaves the ledger exactly as
    // found.
    {
        // BEGIN IMMEDIATE (#5084): write-first, but one rule for every write
        // path (a DEFERRED upgrade can fail with SQLITE_BUSY_SNAPSHOT).
        let tx = crate::storage::connection::WriteTxn::begin(&conn)
            .context("begin schema-version restamp transaction")?;
        conn.execute("DELETE FROM schema_version", [])
            .context("clear schema_version")?;
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![target],
        )
        .context("write the repaired schema_version")?;
        tx.commit().context("commit schema-version restamp")?;
    }

    writeln!(
        out.stdout,
        "ai-memory {VERB}: restamped {path}\n  observed schema_version: {observed}\n  \
         repaired schema_version: {target}\n  snapshot: {snap}\n  next: run `ai-memory boot` \
         (or `ai-memory doctor`) to confirm the database now opens; the next open applies the \
         pending migration ladder.",
        path = resolved.display(),
        snap = snapshot.as_deref().map_or_else(
            || "(in-memory — none)".to_string(),
            |p| p.display().to_string()
        ),
    )?;
    Ok(0)
}

/// v1.0.0 #2555 — write a `VACUUM INTO` sibling snapshot before a schema-version
/// restamp. `None` when the connection has no on-disk file (an in-memory DB).
///
/// `VACUUM INTO` (not a raw file copy) produces a transactionally-consistent,
/// openable image that folds in any pending WAL frames and inherits the
/// source connection's SQLCipher keying — the same choice
/// `snapshot_before_migration` makes.
///
/// # Errors
///
/// Propagates a `VACUUM INTO` failure so the caller REFUSES the restamp — a
/// repair that could not be backed up must not proceed.
pub(crate) fn snapshot_before_repair(
    conn: &rusqlite::Connection,
    db_path: &Path,
    observed: i64,
    target: i64,
) -> Result<Option<PathBuf>> {
    let file_name = db_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if file_name.is_empty() {
        return Ok(None);
    }
    let parent = db_path.parent().map(PathBuf::from).unwrap_or_default();
    let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let snapshot_name =
        format!("{file_name}.pre-repair-schema-version-v{observed}-to-v{target}-{stamp}.sqlite");
    let snapshot_path = parent.join(snapshot_name);
    // v1.0.0 #8950 — staged privately and published by a link that never
    // follows or replaces an entry planted at the snapshot name.
    let stage = crate::storage::snapshot_file::stage_beside(&snapshot_path, "repair snapshot")?;
    #[cfg(test)]
    crate::storage::snapshot_file::seam::fire(
        crate::storage::snapshot_file::seam::Point::Fill,
        &snapshot_path,
    );
    // Single-quote-escape the target for the SQL string literal (crate-derived
    // path, but doubling quotes is the correct hygiene).
    let escaped = stage.path().to_string_lossy().replace('\'', "''");
    conn.execute(&format!("VACUUM INTO '{escaped}'"), [])
        .with_context(|| {
            format!(
                "snapshot before schema-version restamp failed; refusing to touch the stamp \
                 without a recoverable backup at {}",
                snapshot_path.display()
            )
        })?;
    stage
        .file()
        .sync_all()
        .with_context(|| format!("fsync the repair snapshot {}", snapshot_path.display()))?;
    // #10214: a snapshot whose directory fsync failed IS written (it stays
    // for the operator) but is no proven recovery point, so the restamp is
    // refused with the "written, not confirmed durable" error.
    let (file, durability) = stage.publish()?;
    drop(file);
    crate::storage::snapshot_file::require_durable(durability)?;
    Ok(Some(snapshot_path))
}

// ---------------------------------------------------------------------------
// Local (--db) mode
// ---------------------------------------------------------------------------

/// v1.0.0 #3700 — the deployment-shape DETECTOR.
///
/// Read-only: observes the argv-free shape signals (env + config, and the
/// agent registry when `registered_agents` is known), compares their floor
/// with the DECLARED `[deployment] shape` (#3714) and reports the boot
/// verdict that comparison implies. Promotion is an operator act — the
/// daemon WARNS (and records) an undeclared promotion, it never re-postures
/// — so the one thing this section must never do is claim a posture the
/// node does not run. A hardened DECLARED shape with knobs below its floor
/// is the refusal case. Doctor itself never refuses.
fn section_deployment_shape_detector_3700(registered_agents: Option<usize>) -> ReportSection {
    use crate::config::shape::detector::{self, ISSUE_TAG};
    use crate::security_profile::SecurityPosture;
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    let mut observed = detector::observe(Some(&app_config), None);
    if let Some(n) = registered_agents {
        observed = observed.with_registry(n);
    }
    let assessment = match detector::assess(&app_config, observed) {
        Ok(a) => a,
        Err(e) => {
            return ReportSection {
                name: SECTION_DEPLOYMENT_SHAPE_DETECTOR.into(),
                severity: Severity::Critical,
                facts: vec![
                    ("posture".into(), "unresolvable".into()),
                    ("error".into(), e.to_string()),
                ],
                note: Some(format!(
                    "{ISSUE_TAG}: the posture selector carries an unrecognised token; the \
                     daemon refuses to boot on it (fail-loud). Set it to `standard` or \
                     `asi-hard`, or unset it so the declared shape's floor applies."
                )),
            };
        }
    };
    let list = |names: Vec<&str>| {
        if names.is_empty() {
            "none".to_string()
        } else {
            names.join(", ")
        }
    };
    let below = crate::security_profile::asi_hard_below_floor();
    let mut off: Vec<&str> = below.iter().map(|(env, _, _)| *env).collect();
    if assessment.posture() == SecurityPosture::Standard {
        off.extend(
            crate::security_profile::pinned_knobs()
                .into_iter()
                .filter(|(env, _)| std::env::var_os(env).is_none())
                .map(|(env, _)| env),
        );
    }
    let line = assessment.promotion_line();
    let hardened_below = assessment.declared.is_hardened() && !below.is_empty();
    let (verdict, severity) = if hardened_below {
        (
            "REFUSES at next boot (hardened declared shape with knobs below floor)".to_string(),
            Severity::Critical,
        )
    } else if assessment.unprotected_fleet() {
        (
            format!(
                "boots UNPROTECTED — configuration looks like {}; declare {line}",
                assessment.observed.observed_floor
            ),
            Severity::Critical,
        )
    } else if assessment.undeclared_promotion {
        (
            format!("boots — signals exceed the declared shape (declare {line})"),
            Severity::Warning,
        )
    } else {
        ("boots".to_string(), Severity::Info)
    };
    let facts = vec![
        ("declared_shape".into(), assessment.declared.as_str().into()),
        (
            "observed_floor".into(),
            assessment.observed.observed_floor.as_str().into(),
        ),
        (
            "signals_present".into(),
            list(assessment.observed.present()),
        ),
        (
            "signals_unobservable".into(),
            list(assessment.observed.unobservable()),
        ),
        (
            "registered_agents".into(),
            assessment.observed.registered_agents.map_or_else(
                || {
                    crate::config::shape::detector::SignalState::Unobservable
                        .as_str()
                        .to_string()
                },
                |n| n.to_string(),
            ),
        ),
        (
            "undeclared_promotion".into(),
            assessment.undeclared_promotion.to_string(),
        ),
        (
            "promotion_line".into(),
            if assessment.undeclared_promotion {
                line.clone()
            } else {
                "none".to_string()
            },
        ),
        ("posture".into(), assessment.posture.clone()),
        ("posture_origin".into(), assessment.origin.as_str().into()),
        ("protections_off".into(), off.len().to_string()),
        ("protections_off_list".into(), list(off)),
        ("boot_verdict".into(), verdict),
    ];
    let note = match severity {
        Severity::Info => None,
        _ if hardened_below => Some(format!(
            "{ISSUE_TAG}: {} declares a shape whose floor is asi-hard, and {} protection(s) \
             are set BELOW that floor ({}); the daemon refuses to boot until each is raised \
             or unset (so the shape pins it). `ai-memory doctor` is the pre-upgrade \
             detector.",
            assessment.declared.config_line(),
            below.len(),
            below
                .iter()
                .map(|(env, _, _)| *env)
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => Some(format!(
            "{ISSUE_TAG}: this node declares `{}` but its configuration looks like `{}` \
             (signals: {}). Promotion is an operator act: nothing is re-postured; declare \
             {line} to run it as what it is (the shape then pins the hardened posture). \
             `ai-memory doctor` is the pre-upgrade detector.",
            assessment.declared,
            assessment.observed.observed_floor,
            list(assessment.observed.present())
        )),
    };
    ReportSection {
        name: SECTION_DEPLOYMENT_SHAPE_DETECTOR.into(),
        severity,
        facts,
        note,
    }
}

/// The `mcp_federation_forward_url` posture line: the fact text and whether
/// the next boot REFUSES on it. #3863 — decided by the SAME parse-then-
/// allowlist classifier the boot gate uses, so a spelling the gate refuses
/// (`http:/peer`, `http:peer`, `http:\\peer`, a non-http scheme, an empty
/// value) can never be attested here as `https`. Origin only — a forward
/// URL can carry a token; never echo it.
fn forward_url_posture(url: Option<&str>) -> (String, bool) {
    use crate::transit_encryption::{self, OutboundUrlClass};
    match url {
        None => ("unset".to_string(), false),
        Some(u) => match transit_encryption::classify_outbound_url(u) {
            OutboundUrlClass::Https => (
                format!("https ({})", transit_encryption::url_origin_for_refusal(u)),
                false,
            ),
            OutboundUrlClass::PlaintextHttp => ("PLAINTEXT http — REFUSES boot".to_string(), true),
            OutboundUrlClass::OtherScheme(scheme) => (
                format!("unsupported scheme {scheme:?} — REFUSES boot"),
                true,
            ),
            OutboundUrlClass::Unparseable => {
                ("not a valid absolute URL — REFUSES boot".to_string(), true)
            }
        },
    }
}

/// #9367 V-5 — whether the MCP forwarder's per-agent key variable
/// (`AI_MEMORY_AGENT_API_KEY_FILE`) is set, reported only when a forward URL is
/// configured: `set` or `unset`, never the path and never the file content.
/// An empty value is `unset`, as the forwarder and `bind-api-key` read it.
fn forward_agent_key_file_fact(
    forward_url: Option<&str>,
    env_value: Option<&std::ffi::OsStr>,
) -> Option<String> {
    forward_url?;
    let set = env_value.is_some_and(|v| !v.is_empty());
    Some(if set { "set" } else { "unset" }.to_string())
}

/// v1.0.0 #3705 — every transit surface versus the mandate.
///
/// Read-only. The daemon's own listener is argv-only (`--tls-cert` /
/// `--tls-key`) and therefore unobservable from doctor; what IS observable
/// is everything that decides a boot before a socket exists: the
/// `AI_MEMORY_REQUIRE_TLS` token (one grammar; falsy or unrecognised
/// refuses), the removed downgrade paths (a truthy value refuses), the MCP
/// forward URL scheme, the PostgreSQL DSN `sslmode` floor, and — once the
/// store is open — the webhook subscriptions whose target is plaintext
/// (refused at dispatch and at create). LLM / embedding egress URLs are
/// DETECTED only: they carry prompt and memory content, but their
/// refusal is the open item the operator has not ruled on yet.
#[allow(deprecated)] // the legacy flat `ollama_url` is still a live egress URL
fn section_transit_encryption_3705(conn: Option<&rusqlite::Connection>) -> ReportSection {
    use crate::transit_encryption::{
        self, ENV_REQUIRE_TLS, ISSUE_TAG, MANDATE, PG_SSLMODE_FLOOR, RequireTls,
    };
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    // Everything that will REFUSE the next boot / connect, by name.
    let mut refuses: Vec<String> = Vec::new();
    let token = match transit_encryption::require_tls_token() {
        RequireTls::Floor => "unset (floor)".to_string(),
        RequireTls::Affirmed => "affirmed".to_string(),
        RequireTls::DowngradeRequested(t) => {
            refuses.push(format!("{ENV_REQUIRE_TLS}={t:?}"));
            format!("downgrade requested: {t:?} — REFUSES boot")
        }
        RequireTls::Unrecognised(t) => {
            refuses.push(format!("{ENV_REQUIRE_TLS}={t:?}"));
            format!("unrecognised: {t:?} — REFUSES boot")
        }
    };
    let armed = transit_encryption::armed_downgrade_paths();
    let downgrade_paths = if armed.is_empty() {
        "none".to_string()
    } else {
        refuses.extend(armed.iter().map(|s| (*s).to_string()));
        format!("{} — REFUSES boot", armed.join(", "))
    };
    let (forward_url, forward_refuses) =
        forward_url_posture(app_config.mcp_federation_forward_url.as_deref());
    if forward_refuses {
        refuses.push(crate::config::shape::detector::SIGNAL_MCP_FEDERATION_FORWARD.to_string());
    }
    let store_url_sslmode = match crate::store_url::resolve_store_url(None) {
        Ok(None) => "sqlite (no store URL)".to_string(),
        Ok(Some(dsn))
            if !dsn
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("postgres") =>
        {
            "sqlite (store URL is not postgres)".to_string()
        }
        // #3866 — the transport is rendered, never inferred from the query
        // string: a Unix-socket DSN is refused at connect whatever it says.
        Ok(Some(dsn)) => match transit_encryption::dsn_floor_verdict(&dsn) {
            transit_encryption::SslmodeFloor::Pinned { host } => {
                format!("postgres over TCP ({host}): sslmode={PG_SSLMODE_FLOOR} pinned")
            }
            transit_encryption::SslmodeFloor::NotPinned { host } => {
                refuses.push(REFUSE_STORE_URL_SSLMODE.to_string());
                format!(
                    "postgres over TCP ({host}): sslmode={PG_SSLMODE_FLOOR} NOT pinned — REFUSES at connect"
                )
            }
            transit_encryption::SslmodeFloor::UnixSocket { dir } => {
                refuses.push("store URL transport".to_string());
                format!(
                    "postgres over a Unix-domain socket (host={dir}): sslmode does not apply on this transport — REFUSES at connect (#3866)"
                )
            }
            transit_encryption::SslmodeFloor::Unparseable => {
                refuses.push("store URL".to_string());
                "postgres: DSN not parseable by the driver — REFUSES at connect (#3866)".to_string()
            }
            // #4434 — the driver dials a different host than the text names.
            transit_encryption::SslmodeFloor::DriverHost { named, dialed } => {
                refuses.push("store URL host".to_string());
                format!(
                    "postgres over TCP: the URL names host {named} but the driver will dial {dialed} — REFUSES at connect (#4434)"
                )
            }
            // #4434 — a build without sal-postgres cannot resolve the
            // driver's sslmode and refuses a postgres store at boot (#2679).
            // Critical (it WILL refuse), never a claim of "pinned".
            transit_encryption::SslmodeFloor::Unverifiable { host } => {
                refuses.push(REFUSE_STORE_URL_SSLMODE.to_string());
                format!(
                    "postgres over TCP ({host}): sslmode UNVERIFIABLE in this build (no sal-postgres driver; the daemon refuses a postgres store, #2679) — REFUSES at boot (#4434)"
                )
            }
            // #4434 — the driver resolves a weaker sslmode than the text
            // shows; this is the SAME verdict the connect funnel enforces.
            transit_encryption::SslmodeFloor::DriverResolved { host, resolved } => {
                refuses.push(REFUSE_STORE_URL_SSLMODE.to_string());
                format!(
                    "postgres over TCP ({host}): the driver resolves sslmode={resolved}, not {PG_SSLMODE_FLOOR} — REFUSES at connect (#4434)"
                )
            }
        },
        Err(e) => format!("unresolvable: {e:#}"),
    };
    let (webhook_targets, webhook_plaintext) = match conn {
        None => (
            crate::config::shape::detector::SignalState::Unobservable
                .as_str()
                .to_string(),
            0_i64,
        ),
        Some(c) => match c.query_row(
            "SELECT COUNT(*) FROM subscriptions WHERE lower(substr(url, 1, 7)) = 'http://'",
            [],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(n) => (format!("{n} (refused at dispatch and at create)"), n),
            Err(e) => (format!("unreadable: {e}"), 0_i64),
        },
    };
    // DETECT ONLY — the operator's ruling on model-server egress is open.
    let mut egress: Vec<&str> = Vec::new();
    if app_config
        .llm
        .as_ref()
        .and_then(|l| l.base_url.as_deref())
        .is_some_and(transit_encryption::url_is_plaintext_http)
    {
        egress.push("[llm].base_url");
    }
    if app_config
        .embeddings
        .as_ref()
        .and_then(|e| e.url.as_deref().or(e.base_url.as_deref()))
        .is_some_and(transit_encryption::url_is_plaintext_http)
    {
        egress.push(crate::config::config_keys::EMBEDDINGS_URL);
    }
    if app_config.ollama_url.is_some()
        && transit_encryption::url_is_plaintext_http(app_config.effective_ollama_url())
    {
        egress.push("ollama_url (legacy)");
    }
    let llm_egress = if egress.is_empty() {
        "none configured (the compiled Ollama default is plaintext http://localhost:11434 \
         when a local model server is used — detected, not enforced)"
            .to_string()
    } else {
        format!(
            "{} — PLAINTEXT model-server egress carries prompt and memory content \
             (detected only; refusal awaits the operator's ruling)",
            egress.join(", ")
        )
    };
    // v1.0.0 #3709 item 1 — the zero-config local certificate under
    // `<key_dir>/tls/`: absent (first boot generates it), present with its
    // expiry and SANs, inside the renewal window (renews at next boot or by
    // the daily in-daemon task), expired (refuses), or unreadable (a corrupt
    // artefact is reported, never treated as absent).
    // 3x7 audit ruling (#3709): zero-config local-CA minting is for the
    // SINGLETON shape only — an unmanaged CA on a fleet-shaped estate is an
    // audit finding, so a fleet must bring enterprise PKI. The shape is the
    // operator's DECLARATION (`[deployment] shape`, absent = singleton) —
    // never the observed signals: the #3700 detector may warn about an
    // undeclared promotion, it may not re-posture (promotion is an operator
    // act), and this section follows the same rule.
    let declared = app_config.effective_shape();
    let key_dir = crate::identity::keypair::resolved_default_key_dir_path();
    // #3709 review F2 (rule (s)) — the leaf line RENDERS the ONE listener
    // verdict (`tls_bootstrap::listener_verdict`, the predicate `serve`
    // refuses or serves by and `tls status` renders); doctor adds nothing
    // of its own to the decision, only the facts around it.
    let mut leaf_warning = false;
    let local_tls_material = match key_dir
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|dir| crate::tls_bootstrap::leaf_status(dir).map_err(|e| format!("{e:#}")))
    {
        Ok(status) => {
            use crate::tls_bootstrap::ListenerVerdict;
            let verdict = crate::tls_bootstrap::listener_verdict(&status, declared);
            match &verdict {
                ListenerVerdict::RefusesOperatorExpired { .. } => {
                    refuses.push("operator-supplied TLS certificate expired".to_string());
                }
                ListenerVerdict::RefusesFleetNeedsPki { .. } => {
                    refuses.push("declared non-singleton shape without enterprise PKI".to_string());
                }
                ListenerVerdict::RefusesCertWithoutKey => {
                    refuses.push(
                        "installed TLS certificate has no matching private key (#3709)".to_string(),
                    );
                }
                ListenerVerdict::RefusesKeyWithoutCert => {
                    refuses.push(
                        "installed TLS private key has no matching certificate (#3709)".to_string(),
                    );
                }
                ListenerVerdict::RenewsLocal { .. } => leaf_warning = true,
                ListenerVerdict::MintsLocal
                | ListenerVerdict::ServesLocal { .. }
                | ListenerVerdict::ServesOperator { .. } => {}
            }
            if status.present {
                format!(
                    "present ({}, issuer {:?}, SANs: {}) — {}",
                    verdict.source(),
                    status.issuer,
                    crate::tls_bootstrap::render_sans(&status.subject_alt_names),
                    verdict.render(declared)
                )
            } else {
                format!("absent — {}", verdict.render(declared))
            }
        }
        Err(e) => {
            refuses.push("installed TLS certificate unreadable".to_string());
            format!("unreadable — REFUSES at next boot: {e}")
        }
    };
    let listener_tls = format!(
        "operator --tls-cert/--tls-key (unobservable from this process) or the local \
         certificate in {}/{}; a bind without either is refused, loopback included",
        key_dir
            .as_ref()
            .map_or_else(|_| "<key_dir>".to_string(), |d| d.display().to_string()),
        crate::tls_bootstrap::TLS_SUBDIR
    );
    let verdict = if refuses.is_empty() {
        "boots with in-process TLS only (a plaintext listener is refused)".to_string()
    } else {
        format!("REFUSES at next boot: {}", refuses.join(", "))
    };
    let severity = if !refuses.is_empty() || webhook_plaintext > 0 {
        Severity::Critical
    } else if !egress.is_empty() || leaf_warning {
        Severity::Warning
    } else {
        Severity::Info
    };
    // #9367 V-5 — with a forward URL configured, whether the forwarder will
    // send a per-agent key: set / unset only (never the path or the key).
    let forward_key_file = forward_agent_key_file_fact(
        app_config.mcp_federation_forward_url.as_deref(),
        std::env::var_os(crate::agent_key_file::AGENT_API_KEY_FILE_ENV).as_deref(),
    );
    let mut facts = vec![
        ("mandate".into(), MANDATE.to_string()),
        ("listener_tls".into(), listener_tls),
        ("local_tls_material".into(), local_tls_material),
        ("require_tls_token".into(), token),
        ("downgrade_paths_armed".into(), downgrade_paths),
        (
            crate::config::shape::detector::SIGNAL_MCP_FEDERATION_FORWARD.into(),
            forward_url,
        ),
    ];
    if let Some(fact) = forward_key_file {
        facts.push(("mcp_forward_agent_key_file".into(), fact));
    }
    facts.extend([
        ("store_url_sslmode".into(), store_url_sslmode),
        ("webhook_plaintext_targets".into(), webhook_targets),
        ("llm_egress_plaintext".into(), llm_egress),
        ("boot_verdict".into(), verdict),
    ]);
    let note = (severity != Severity::Info).then(|| {
        format!(
            "{ISSUE_TAG}: {MANDATE} — a plaintext listener, peer, webhook target, MCP forward \
             URL or PostgreSQL socket is refused, loopback included; provide --tls-cert / \
             --tls-key, https:// targets and sslmode={PG_SSLMODE_FLOOR}. `ai-memory doctor` \
             is the pre-upgrade detector: run it BEFORE upgrading to learn what will refuse."
        )
    });
    ReportSection {
        name: SECTION_TRANSIT_ENCRYPTION.into(),
        severity,
        facts,
        note,
    }
}

fn section_peer_allowlist_3582(report: &crate::federation::peer_posture::Report) -> ReportSection {
    use crate::federation::peer_posture::Verdict;
    let severity = match report.verdict {
        Verdict::Refused => Severity::Critical,
        Verdict::Warning => Severity::Warning,
        Verdict::Unobservable => Severity::NotAvailable,
        Verdict::Allowed | Verdict::NoPeersObserved => Severity::Info,
    };
    let severity = if report.refuses_boot() {
        Severity::Critical
    } else if report.observation_errors.is_empty() {
        severity
    } else {
        severity_max(severity, Severity::Warning)
    };
    let mut facts = vec![
        ("security_posture".into(), report.security_posture.clone()),
        (
            "outbound_peers".into(),
            report.outbound_peers.as_str().into(),
        ),
        (
            "inbound_bindings".into(),
            report.inbound_bindings.as_str().into(),
        ),
        (
            "inbound_enrollment".into(),
            report.inbound_enrollment.as_str().into(),
        ),
        ("listener_mtls".into(), report.listener_mtls.as_str().into()),
        (
            "peer_allowlist".into(),
            format!("{:?}", report.peer_allowlist),
        ),
        (
            "key_enrollment_required".into(),
            report.key_enrollment_required.to_string(),
        ),
        (
            "require_push_namespace_scope".into(),
            report.require_push_namespace_scope.to_string(),
        ),
    ];
    facts.extend(
        report
            .observation_errors
            .iter()
            .map(|e| ("observation_error".into(), e.clone())),
    );
    // #9996 (vote V2-9996 C-5/C-6) — one row per configured peer's outbound
    // scope and per filtered series; an unscoped peer fails under every posture.
    // #10026 M1 — filtered per-namespace counts are read directly here for the
    // local operator `doctor` report rather than carried on the unprivileged
    // capabilities `peer_posture::Report`.
    let outbound_scope_filtered = crate::federation::outbound_scope::filtered_series();
    let (scope_facts, alarm) = crate::federation::outbound_scope::doctor_facts(
        &report.outbound_scope,
        &outbound_scope_filtered,
    );
    facts.extend(scope_facts);
    let severity = match alarm {
        crate::federation::outbound_scope::ScopeAlarm::Unscoped => Severity::Critical,
        crate::federation::outbound_scope::ScopeAlarm::AllNamespaces => {
            severity_max(severity, Severity::Warning)
        }
        crate::federation::outbound_scope::ScopeAlarm::Clear => severity,
    };
    // #9996 (review #10026 C-F3) — one row per peer whose push-DLQ enqueues
    // the per-peer cap refused; any refusal warns (the write reaches that peer
    // only through its `/sync/since` catch-up).
    facts.extend(report.push_dlq_cap_refused.iter().map(|r| {
        (
            format!("push_dlq_cap_refused.{}", r.peer_id),
            r.count.to_string(),
        )
    }));
    let severity = if report.push_dlq_cap_refused.is_empty() {
        severity
    } else {
        severity_max(severity, Severity::Warning)
    };
    let scope_note = crate::federation::outbound_scope::doctor_note(alarm);
    let note = match report.verdict {
        Verdict::Refused | Verdict::Warning => Some(
            "#3582: peer authorization needs attention or shared key enrollment is present/unobservable. \
             Configure AI_MEMORY_FED_PEER_ATTESTATION for federation; {} declares no peers. \
             Key enrollment establishes identity, not namespace authorization, and only warns \
             in either posture. Missing scope with explicit peers or invalid federation \
             configuration refuses asi-hard boot; Standard warns."
                .into(),
        ),
        Verdict::Unobservable => Some(
            "Outbound peer lists and listener mTLS argv are unobservable from this process; \
             use remote doctor for the daemon's boot evaluation."
                .into(),
        ),
        Verdict::Allowed | Verdict::NoPeersObserved => None,
    };
    let note = match (note, scope_note) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    };
    ReportSection {
        name: "Federation peer authorization".into(),
        severity,
        facts,
        note,
    }
}

fn run_local(db_path: &Path, caller_agent_id: Option<&str>) -> Report {
    let mut sections = Vec::with_capacity(7);

    // #3166 — FIRST, and BEFORE the database open, because the two faults are
    // causally linked: an unusable `config.toml` resolves `db` to the relative
    // `ai-memory.db` in `$PWD`, so the very next step ("could not open
    // database") is a SYMPTOM whose cause would otherwise never be printed.
    sections.push(section_config_health_3166());
    if let Some(section) = section_deployment_shape_3714() {
        sections.push(section);
    }
    // v1.0.0 #3700 — the DETECTOR, immediately after the declared shape
    // (#3714) and before the database open: the signals this configuration
    // shows versus the shape it declares. Detection warns, never
    // re-postures. The registry signal is folded in once the connection is
    // open (below); until then it is reported as unobservable, never absent.
    sections.push(section_deployment_shape_detector_3700(None));
    // v1.0.0 #3705 — THIRD, before the database open: every transit surface
    // versus the "only encrypted data in transit" mandate. The webhook
    // census is folded in once the connection is open (below); until then
    // it is reported as unobservable, never as zero.
    sections.push(section_transit_encryption_3705(None));
    // #3651 — the log sink is initialised before any command runs; a sink
    // that cannot be built refuses every command but this one.
    sections.push(section_logging_pipeline_3651(
        &crate::logging::log_pipeline_status(),
    ));
    // #3975 — the flat audit trail of THIS process, right after the log
    // sink: both are write-only records whose loss is otherwise silent.
    sections.push(section_audit_trail_3975(
        &crate::audit::audit_trail_status(),
        audit_configured_enabled_3975(),
    ));
    sections.push(section_peer_allowlist_3582(
        &crate::federation::peer_posture::observe(None),
    ));
    // #4199 / #4203 — the forensic governance log, inspected exactly as boot
    // does: an unavailable chain tail (the sink is OFF) or a future-dated
    // file is Critical. Filesystem only; no database needed.
    sections.push(section_forensic_log_4199(
        &crate::governance::audit::inspect_forensic_tail(&forensic_dir_for_doctor()),
    ));

    // v1.0.0 (#3264) — Postgres extension health, BEFORE the SQLite open for
    // the same reason `section_config_health_3166` is: on a `postgres://`
    // deployment the local SQLite path is not the real store, so the open
    // below may legitimately fail and short-circuit the rest of the report.
    // Omitted entirely on a SQLite deployment (and on a build without the
    // `sal-postgres` feature, which already refuses a `postgres://` store
    // URL outright).
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = section_postgres_extensions_3264() {
        sections.push(pg);
    }
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = section_postgres_unstamped_owners_3124() {
        sections.push(pg);
    }
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = section_postgres_corrupt_governance_4285() {
        sections.push(pg);
    }
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = over_depth_4715::section_postgres() {
        sections.push(pg);
    }
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = section_postgres_transition_identities_4024() {
        sections.push(pg);
    }
    #[cfg(feature = "sal-postgres")]
    if let Some(pg) = super::doctor_effect_marker_4345::postgres_section() {
        sections.push(pg);
    }

    // Open the connection once, READ-ONLY. A missing path is a refusal,
    // never a create-and-migrate (#3434 — clap advertises "never changes a
    // memory, the schema or the file set"; the one write is the #4121
    // refused-probe audit row, through its own existing-file open).
    // Failures bubble into a single Critical section and the rest of the
    // report is N/A. Identity still renders (the keystore is independent
    // of the database).
    let conn = match db::open_existing_read_only(db_path) {
        Ok(c) => c,
        Err(e) => {
            // v1.0.0 #2445 — name the schema-AHEAD refusal explicitly. `doctor`
            // is the other verb (with `boot`) an operator reaches for when a
            // downgraded node will not start, so the one diagnosis it must not
            // flatten into "could not open database" is the one that says
            // exactly which binary version to install.
            //
            // v1.0.0 #2564 — the LOW-end refusal gets the SAME treatment for
            // the same reason. It is the harder incident to diagnose of the
            // two: a destroyed `schema_version` row leaves a database that
            // looks perfectly healthy from the outside, so flattening it into
            // "could not open database" would hide the single fact the
            // operator needs (the stamp, not the data, is what is wrong) at
            // the exact moment it is needed.
            let ahead = crate::storage::schema_guard::schema_ahead_of(&e);
            let zeroed = crate::storage::schema_guard::schema_stamp_zeroed(&e);
            // v1.0.0 #2555 — the POISONED-ledger refusal gets the same
            // by-name treatment: it is the incident whose remedy differs most
            // from the others (no binary wrote the observed version, so
            // "upgrade" is a dead end — the repair verb is the recovery), so
            // flattening it into "could not open database" would hide the one
            // fact the operator needs.
            let poisoned = crate::storage::schema_guard::schema_version_poisoned(&e);
            let behind = crate::storage::schema_guard::schema_behind_read_only(&e);
            let mut facts = vec![("error".into(), e.to_string())];
            if let Some(a) = ahead {
                facts.push((FACT_DB_SCHEMA.into(), a.observed.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), a.supported.to_string()));
            }
            if let Some(z) = zeroed {
                facts.push((FACT_DB_SCHEMA.into(), z.observed.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), z.supported.to_string()));
                facts.push((FACT_SCHEMA_STAMP.into(), "invalid".into()));
            }
            if let Some(p) = poisoned {
                facts.push((FACT_DB_SCHEMA.into(), p.observed.to_string()));
                facts.push(("max_schema_version".into(), p.max.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), p.supported.to_string()));
                facts.push((FACT_SCHEMA_STAMP.into(), "poisoned".into()));
            }
            if let Some(b) = behind {
                facts.push((FACT_DB_SCHEMA.into(), b.observed.to_string()));
                facts.push((FACT_BINARY_SUPPORTS_SCHEMA.into(), b.supported.to_string()));
                facts.push((FACT_SCHEMA_STAMP.into(), "behind".into()));
            }
            sections.push(section_identity_3147(None, db_path, caller_agent_id));
            sections.push(section_key_posture_3717(caller_agent_id));
            sections.push(ReportSection {
                name: "Storage".into(),
                severity: Severity::Critical,
                facts,
                note: Some(if ahead.is_some() {
                    format!(
                        "database at {} is on a schema NEWER than this binary — refusing \
                         to operate it. Every other section is N/A. `ai-memory backup` \
                         still works against this database.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else if zeroed.is_some() {
                    format!(
                        "database at {} records an INVALID schema version (zero, negative \
                         or deleted) while holding durable rows — refusing to operate it, \
                         because migrating from a zero stamp would replay the entire \
                         migration ladder over live data with the pre-migration safety \
                         snapshot suppressed. Every other section is N/A. `ai-memory \
                         backup` still works against this database: snapshot it BEFORE \
                         repairing the `schema_version` row.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else if poisoned.is_some() {
                    format!(
                        "database at {} records a POISONED schema version (above the \
                         maximum any real migration ladder can reach) — refusing to \
                         operate it. No ai-memory binary wrote this value, so upgrading \
                         cannot fix it. Every other section is N/A. `ai-memory backup` \
                         still works against this database: snapshot it, then restamp \
                         with `ai-memory doctor --repair-schema-version <N>`.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else if let Some(b) = behind {
                    format!(
                        "database at {} is on schema v{}, behind this binary (v{}) — \
                         refusing to operate it (read-only; {}). {}. \
                         Every other section is N/A.",
                        crate::url_display::db_path_display(db_path),
                        b.observed,
                        b.supported,
                        crate::storage::schema_guard::SCHEMA_BEHIND_READ_ONLY_REFUSAL,
                        crate::storage::schema_guard::schema_behind_repair_clause(
                            crate::storage::schema_guard::BACKEND_SQLITE
                        ),
                    )
                } else if e.to_string().contains(db::MISSING_DATABASE_REFUSAL) {
                    format!(
                        "database at {} does not exist — refusing to create it \
                         (doctor never creates the database). Every other section is N/A.",
                        crate::url_display::db_path_display(db_path)
                    )
                } else {
                    format!(
                        "could not open database at {} — every other section is N/A",
                        crate::url_display::db_path_display(db_path)
                    )
                }),
            });
            return Report {
                mode: "local".into(),
                source: crate::url_display::db_path_display(db_path),
                generated_at: chrono::Utc::now().to_rfc3339(),
                sections,
                overall: Severity::Critical,
            };
        }
    };

    // v1.0.0 #3700 — fold the store-derived registry signal into the shape
    // section at index 1 (a fleet by registry alone is invisible pre-open).
    // A registry that cannot be read stays `unobservable` in the section
    // rather than being reported as an empty registry.
    if let Some(slot) = sections
        .iter_mut()
        .find(|s| s.name == SECTION_DEPLOYMENT_SHAPE_DETECTOR)
    {
        *slot =
            section_deployment_shape_detector_3700(db::list_agents(&conn).ok().map(|a| a.len()));
    }
    // v1.0.0 #3705 — fold the subscriptions census into the transit section
    // at index 2 (plaintext webhook targets are invisible pre-open).
    if let Some(slot) = sections
        .iter_mut()
        .find(|s| s.name == SECTION_TRANSIT_ENCRYPTION)
    {
        *slot = section_transit_encryption_3705(Some(&conn));
    }
    sections.push(section_identity_3147(Some(&conn), db_path, caller_agent_id));
    // v1.0.0 #3717 — every key ROLE the declared shape needs, from the same
    // table `keys init` / `keys status` consume, each finding naming the
    // command that fixes it. Filesystem only; no key material is read.
    sections.push(section_key_posture_3717(caller_agent_id));
    sections.push(section_storage(&conn, db_path));
    sections.push(section_index(&conn));
    sections.push(section_embedding_space_census_2167(&conn));
    sections.push(section_recall_index_coverage_1964(&conn));
    sections.push(section_corpus_lifecycle_1965(&conn));
    sections.push(section_unstamped_owners_3124(
        crate::identity::owner_stamp::sqlite_census(&conn).map_err(anyhow::Error::from),
        crate::identity::owner_stamp::BACKEND_LABEL_SQLITE,
    ));
    sections.push(section_recall_local());
    sections.push(section_governance(&conn));
    sections.push(section_corrupt_governance_4285(
        crate::storage::list_corrupt_governance_standards(&conn),
        crate::storage::CORRUPT_STANDARD_BACKEND_SQLITE,
    ));
    sections.push(section_sync(&conn));
    sections.push(section_webhook(&conn));
    sections.push(section_capabilities_local());
    sections.push(section_reflection_health(&conn));
    sections.push(section_atomisation_curator_2985(&conn));
    // #4121 / #4122 — a refused probe appends one signed EGRESS_INFERENCE_REFUSED
    // row to this database (proved present at the current schema above).
    sections.push(section_llm_reachability_1146(Some(db_path)));
    sections.push(section_embeddings_reachability_1598(Some(db_path)));
    // v1.0.0 #3471 — the wake-hub posture. Filesystem + `getrlimit` only: the
    // hub opens no store, so this section cannot be affected by (or affect)
    // the database connection above.
    sections.push(crate::cli::doctor_wake_hub::section_wake_hub_3471(
        &crate::config::AppConfig::load(),
    ));

    Report {
        mode: "local".into(),
        source: crate::url_display::db_path_display(db_path),
        generated_at: chrono::Utc::now().to_rfc3339(),
        sections,
        overall: Severity::Info,
    }
}

/// v1.0.0 (#3113) — read the recorded schema stamp and report every core
/// relation that stamp implies but the database does not contain.
///
/// # Errors
///
/// Propagates a failed stamp read or `sqlite_master` probe. A read failure is
/// NOT flattened into "complete": reporting integrity as intact on the
/// strength of a failed read is the fail-open shape this whole check exists
/// to remove.
fn core_relation_status(
    conn: &rusqlite::Connection,
) -> anyhow::Result<(i64, Vec<crate::storage::schema_integrity::CoreTable>)> {
    let stamped = crate::storage::connection::probe_schema_stamp(conn)?.version();
    let missing = crate::storage::schema_integrity::missing_core_tables(conn, stamped)?;
    Ok((stamped, missing))
}

/// v1.0.0 (#3264) — run one async probe closure on a dedicated OS thread
/// driving its own current-thread runtime.
///
/// `doctor` runs inside `tokio::task::spawn_blocking` (see
/// `daemon_runtime`), and the rest of this module reaches the network with
/// `reqwest::blocking`. sqlx has no blocking client, so the probe needs a
/// runtime; spawning a FRESH thread guarantees there is no ambient tokio
/// context to re-enter, which is the one shape that can never panic.
///
/// # Errors
///
/// Returns `Err` when the runtime cannot be built or the probe panicked.
#[cfg(feature = "sal-postgres")]
pub(crate) fn run_pg_probe<F, Fut, T>(make_fut: F) -> Result<T>
where
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = T>,
    T: Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> Result<T> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context(MSG_PG_PROBE_RUNTIME)?;
                Ok(rt.block_on(make_fut()))
            })
            .join()
            .map_err(|payload| {
                // ERRORS-15 — carry the panic's own message instead of
                // collapsing it. `std` panics carry `&str` (a literal
                // `panic!`) or `String` (a formatted one); anything else
                // is genuinely opaque and degrades to the bare label.
                let detail = payload
                    .downcast_ref::<&'static str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned());
                match detail {
                    Some(d) => anyhow::anyhow!("{MSG_PG_PROBE_PANIC}: {d}"),
                    None => anyhow::anyhow!(MSG_PG_PROBE_PANIC),
                }
            })?
    })
}

/// v1.0.0 #3124 — render the unstamped-owner census for one backend.
///
/// Severity contract (vote constraint 2): `Info` when both live counts are 0;
/// `Warning` when unstamped / malformed rows exist under the default
/// `AI_MEMORY_UNSTAMPED_MUTATION=warn`; `Critical` when they exist under
/// `refuse` (every caller-scoped mutation of those rows is now refused). A
/// census that could not be read is `Critical` — never reported as 0.
fn section_unstamped_owners_3124(
    census: Result<crate::identity::owner_stamp::UnstampedCensus>,
    backend: &str,
) -> ReportSection {
    use crate::identity::owner_stamp::{CENSUS_REMEDY, ENV_UNSTAMPED_MUTATION, mode};
    let posture = mode();
    let raw_env = std::env::var(ENV_UNSTAMPED_MUTATION).ok();
    let mut facts = vec![
        ("backend".into(), backend.to_string()),
        (
            "unstamped_mutation_mode".into(),
            posture.as_str().to_string(),
        ),
    ];
    if let Some(raw) = raw_env.as_deref()
        && !crate::identity::owner_stamp::is_recognised_token(raw)
    {
        facts.push((
            "unrecognised_value".into(),
            format!("{raw:?} (boot refuses this value; accepted: warn | refuse)"),
        ));
    }
    let c = match census {
        Ok(c) => c,
        Err(e) => {
            facts.push(("error".into(), format!("{e:#}")));
            return ReportSection {
                name: SECTION_UNSTAMPED_OWNERS.into(),
                severity: Severity::Critical,
                facts,
                note: Some("the unstamped-owner census could not be read".into()),
            };
        }
    };
    facts.push(("unstamped_rows".into(), c.unstamped.to_string()));
    facts.push(("malformed_owner_rows".into(), c.malformed.to_string()));
    facts.push((
        "archived_unstamped_rows".into(),
        c.archived_unstamped.to_string(),
    ));
    let affected = c.unstamped.saturating_add(c.malformed);
    let (severity, note) = if affected == 0 {
        (Severity::Info, None)
    } else if posture.refuses() {
        (
            Severity::Critical,
            Some(format!(
                "{affected} live row(s) carry no provable owner and every caller-scoped \
                 mutation of them is REFUSED under {ENV_UNSTAMPED_MUTATION}=refuse — {CENSUS_REMEDY}"
            )),
        )
    } else {
        (
            Severity::Warning,
            Some(format!(
                "{affected} live row(s) carry no provable owner; under the default \
                 {ENV_UNSTAMPED_MUTATION}=warn any caller may mutate the unstamped ones \
                 (each admission WARNs) — {CENSUS_REMEDY}"
            )),
        )
    };
    ReportSection {
        name: SECTION_UNSTAMPED_OWNERS.into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #3124 — the postgres twin of the unstamped-owner census. `None`
/// on a SQLite deployment (no `postgres://` store URL), like
/// [`section_postgres_extensions_3264`].
#[cfg(feature = "sal-postgres")]
fn section_postgres_unstamped_owners_3124() -> Option<ReportSection> {
    let url = match crate::store_url::resolve_store_url(None) {
        Ok(Some(url)) if crate::store_url::is_postgres_url(&url) => url,
        // No postgres store (or an unresolvable one — the extensions
        // section already reports that as Critical).
        _ => return None,
    };
    // #4333 — the SAME #3705 sslmode floor as the store funnel: a DSN below
    // it is refused here and reported as the section's fact; no socket opens.
    let census: Result<crate::identity::owner_stamp::UnstampedCensus> =
        match crate::store::postgres::dsn::floored_connect_options(&url) {
            Err(refused) => Err(anyhow::Error::new(refused)),
            Ok(options) => run_pg_probe(move || async move {
                let probe = async {
                    let pool = sqlx::postgres::PgPoolOptions::new()
                        .max_connections(1)
                        .acquire_timeout(PG_PROBE_TIMEOUT)
                        .connect_with(options)
                        .await?;
                    let (unstamped, malformed, archived): (i64, i64, i64) =
                        sqlx::query_as(crate::identity::owner_stamp::PG_CENSUS_SQL)
                            .fetch_one(&pool)
                            .await?;
                    pool.close().await;
                    Ok::<_, sqlx::Error>(crate::identity::owner_stamp::UnstampedCensus {
                        unstamped: u64::try_from(unstamped).unwrap_or(0),
                        malformed: u64::try_from(malformed).unwrap_or(0),
                        archived_unstamped: u64::try_from(archived).unwrap_or(0),
                    })
                };
                tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
                    .await
                    .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
                    .map_err(anyhow::Error::from)
            })
            .and_then(|inner| inner),
        };
    Some(section_unstamped_owners_3124(
        census,
        crate::identity::owner_stamp::BACKEND_LABEL_POSTGRES,
    ))
}

/// #4285 — render the corrupt-governance-standard census for one backend.
/// `Info` when none; `Critical` listing EVERY corrupt standard otherwise (each
/// resolves as SEVERED: the Owner floor, which can only ever TIGHTEN — a policy
/// that meant stricter than Owner is degraded to Owner until repaired). A
/// census that could not be read is `Critical`, never reported as none.
fn section_corrupt_governance_4285(
    census: Result<Vec<crate::storage::CorruptStandard>>,
    backend: &str,
) -> ReportSection {
    let mut facts = vec![("backend".into(), backend.to_string())];
    let corrupt = match census {
        Ok(c) => c,
        Err(e) => {
            facts.push(("error".into(), format!("{e:#}")));
            return ReportSection {
                name: SECTION_CORRUPT_GOVERNANCE.into(),
                severity: Severity::Critical,
                facts,
                note: Some("the corrupt governance standard census could not be read".into()),
            };
        }
    };
    facts.push(("corrupt_standards".into(), corrupt.len().to_string()));
    if corrupt.is_empty() {
        return ReportSection {
            name: SECTION_CORRUPT_GOVERNANCE.into(),
            severity: Severity::Info,
            facts,
            note: None,
        };
    }
    for c in &corrupt {
        facts.push((
            format!("corrupt::{}", c.namespace),
            format!("standard {}: {}", c.standard_id, c.error),
        ));
    }
    ReportSection {
        name: SECTION_CORRUPT_GOVERNANCE.into(),
        severity: Severity::Critical,
        facts,
        note: Some(format!(
            "{} namespace governance standard(s) carry a metadata.governance blob that does not \
             deserialize; each resolves as SEVERED (write/promote/delete floored to Owner, \
             #2503/#4285) — a policy that meant stricter than Owner (approve/consensus) is \
             degraded to Owner until repaired. Re-run `memory_namespace_set_standard` for each.",
            corrupt.len()
        )),
    }
}

/// #4285 — the postgres twin of [`section_corrupt_governance_4285`]; `None` on
/// a SQLite deployment.
#[cfg(feature = "sal-postgres")]
fn section_postgres_corrupt_governance_4285() -> Option<ReportSection> {
    let url = match crate::store_url::resolve_store_url(None) {
        Ok(Some(url)) if crate::store_url::is_postgres_url(&url) => url,
        _ => return None,
    };
    // #4333 — the SAME #3705 sslmode floor as the store funnel, applied before
    // any socket opens; a refusal is the section's Critical fact (mirrors
    // `section_postgres_extensions_3264`).
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(ReportSection {
                name: SECTION_CORRUPT_GOVERNANCE.into(),
                severity: Severity::Critical,
                facts: vec![
                    (
                        "backend".into(),
                        crate::storage::CORRUPT_STANDARD_BACKEND_POSTGRES.into(),
                    ),
                    ("error".into(), refused.to_string()),
                ],
                note: Some(
                    "the configured postgres store is below the transit-encryption floor \
                     (#3705): doctor REFUSED to connect — the daemon refuses the same DSN"
                        .into(),
                ),
            });
        }
    };
    let census: Result<Vec<crate::storage::CorruptStandard>> = run_pg_probe(move || async move {
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            let out = crate::store::postgres::list_corrupt_governance_standards_pg(&pool).await;
            pool.close().await;
            out
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
            .map_err(anyhow::Error::from)
    })
    .and_then(|inner| inner);
    Some(section_corrupt_governance_4285(
        census,
        crate::storage::CORRUPT_STANDARD_BACKEND_POSTGRES,
    ))
}

/// v1.0.0 #4024 — the postgres twin of the Storage section's
/// `action_transition_nonces` fact: the durable federated-transition identity
/// row count (never pruned below the replay window). `None` on a SQLite
/// deployment (the sqlite count is a fact in the Storage section). A count that
/// could not be read is `Critical`, never reported as 0.
#[cfg(feature = "sal-postgres")]
fn section_postgres_transition_identities_4024() -> Option<ReportSection> {
    let url = match crate::store_url::resolve_store_url(None) {
        Ok(Some(url)) if crate::store_url::is_postgres_url(&url) => url,
        _ => return None,
    };
    // #4333 — the SAME #3705 sslmode floor as the store funnel, applied before
    // any socket opens; a refusal is the section's Critical fact.
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(ReportSection {
                name: SECTION_TRANSITION_IDENTITIES.into(),
                severity: Severity::Critical,
                facts: vec![
                    ("backend".into(), "postgres".to_string()),
                    ("error".into(), refused.to_string()),
                ],
                note: Some(
                    "the configured postgres store is below the transit-encryption floor \
                     (#3705): doctor REFUSED to connect — the daemon refuses the same DSN"
                        .into(),
                ),
            });
        }
    };
    let count: Result<i64> = run_pg_probe(move || async move {
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            let n: i64 =
                sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM action_transition_nonces")
                    .fetch_one(&pool)
                    .await?;
            pool.close().await;
            Ok::<_, sqlx::Error>(n)
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
            .map_err(anyhow::Error::from)
    })
    .and_then(|inner| inner);
    Some(transition_identities_section_4024(count))
}

/// #4024 - render the postgres transition-identity count (pure, unit-tested):
/// `Info` with the count, or `Critical` when it could not be read - never 0.
#[cfg(feature = "sal-postgres")]
fn transition_identities_section_4024(count: Result<i64>) -> ReportSection {
    let mut facts = vec![("backend".into(), "postgres".to_string())];
    let (severity, note) = match count {
        Ok(n) => {
            facts.push((FACT_ACTION_TRANSITION_NONCES.into(), n.to_string()));
            (Severity::Info, None)
        }
        Err(e) => {
            facts.push(("error".into(), format!("{e:#}")));
            (
                Severity::Critical,
                Some("the action_transition_nonces row count could not be read".to_string()),
            )
        }
    };
    ReportSection {
        name: SECTION_TRANSITION_IDENTITIES.into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 (#3264) — "Postgres extensions" report row(s).
///
/// Returns `None` when the resolved store is not a `postgres://` DSN, so a
/// SQLite deployment's report is byte-identical to the pre-#3264 one.
///
/// Severity contract:
/// - **Critical** when pgvector is not installed AND this role could not
///   create it (the daemon's bootstrap `CREATE EXTENSION` would abort —
///   the note carries the SAME classified remedy the abort prints).
/// - **Warning** when Apache AGE is installed but the role has no `USAGE`
///   on `ag_catalog` (the AGE projection is skipped while `kg_backend`
///   still reports `age`).
/// - **Critical** when the DSN cannot be reached at all: the daemon would
///   not be able to reach it either.
#[cfg(feature = "sal-postgres")]
fn section_postgres_extensions_3264() -> Option<ReportSection> {
    use crate::store::postgres::{
        AGE_EXTENSION_NAME, PGVECTOR_EXTENSION_NAME, PgvectorPreflightFacts,
        probe_extension_version, probe_pgvector_preflight,
    };

    // #3264 review fix (S2) — a resolver ERROR is a finding, not a reason
    // to drop the section. `resolve_store_url` refuses a group/world-
    // readable `AI_MEMORY_STORE_URL_FILE` (#1927), and `serve` refuses to
    // start on exactly that; swallowing it made `doctor` report a clean
    // bill of health for a daemon that cannot boot.
    let url = match crate::store_url::resolve_store_url(None) {
        Ok(Some(url)) => url,
        // No configured store URL at all: this is a SQLite deployment and
        // the section is legitimately absent (the pre-#3264 report).
        Ok(None) => return None,
        Err(e) => {
            return Some(ReportSection {
                name: SECTION_POSTGRES_EXTENSIONS.into(),
                severity: Severity::Critical,
                facts: vec![("error".into(), format!("{e:#}"))],
                note: Some(MSG_PG_STORE_URL_UNRESOLVED.into()),
            });
        }
    };
    if !crate::store_url::is_postgres_url(&url) {
        return None;
    }
    // Never echo the DSN credential into a report an operator pastes into a
    // ticket (#1893 / #1579 A3 discipline).
    let redacted = crate::url_display::store_url_display(&url);

    type Probe = (
        PgvectorPreflightFacts,
        Option<String>,
        Option<String>,
        Option<bool>,
    );
    // #4333 — the SAME #3705 sslmode floor as the store funnel, applied
    // before any socket opens; a refusal is the section's fact.
    let options = match crate::store::postgres::dsn::floored_connect_options(&url) {
        Ok(o) => o,
        Err(refused) => {
            return Some(ReportSection {
                name: SECTION_POSTGRES_EXTENSIONS.into(),
                severity: Severity::Critical,
                facts: vec![
                    ("store".into(), redacted),
                    ("error".into(), refused.to_string()),
                ],
                note: Some(
                    "the configured postgres store is below the transit-encryption floor \
                     (#3705): doctor REFUSED to connect — the daemon refuses the same DSN"
                        .into(),
                ),
            });
        }
    };
    let probed: Result<Probe> = run_pg_probe(move || async move {
        // #3264 review fix (B4) — the whole probe runs inside ONE
        // wall-clock envelope. `acquire_timeout` bounds only the pool
        // checkout; the connect and the three catalog reads were
        // unbounded, so a server that accepts a connection and then never
        // answers hung `ai-memory doctor` indefinitely.
        let probe = async {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(PG_PROBE_TIMEOUT)
                .connect_with(options)
                .await?;
            let facts = probe_pgvector_preflight(&pool).await?;
            let vector_version = probe_extension_version(&pool, PGVECTOR_EXTENSION_NAME).await?;
            let age_version = probe_extension_version(&pool, AGE_EXTENSION_NAME).await?;
            // #3883 A5 — is the `memory_graph` registered in ag_catalog.ag_graph?
            // Only meaningful when AGE is installed; a probe error (e.g. the
            // catalog absent) degrades to None ("n/a"), never a doctor failure.
            let ag_graph_registered = if age_version.is_some() {
                crate::store::postgres::age_graph_registry_present_pool(&pool)
                    .await
                    .ok()
            } else {
                None
            };
            pool.close().await;
            Ok::<Probe, sqlx::Error>((facts, vector_version, age_version, ag_graph_registered))
        };
        tokio::time::timeout(PG_PROBE_TIMEOUT, probe)
            .await
            .map_err(|_elapsed| anyhow::anyhow!(MSG_PG_PROBE_TIMEOUT))?
            .map_err(anyhow::Error::from)
    })
    .and_then(|inner| inner);

    let (facts, vector_version, age_version, ag_graph_registered) = match probed {
        Ok(v) => v,
        Err(e) => {
            return Some(ReportSection {
                name: SECTION_POSTGRES_EXTENSIONS.into(),
                severity: Severity::Critical,
                facts: vec![
                    ("store".into(), redacted),
                    ("error".into(), format!("{e:#}")),
                ],
                note: Some(
                    "could not probe the configured postgres store for pgvector / AGE — the \
                     daemon connects to the same DSN, so this is the fault it would hit at \
                     boot"
                        .into(),
                ),
            });
        }
    };

    let verdict = facts.verdict();
    let mut report_facts = vec![
        ("store".into(), redacted),
        // #3264 review fix (S1) — the database NAME is server-supplied and
        // lands in a report an operator pastes into a terminal or a
        // ticket; escape anything outside `[A-Za-z0-9_]` so it cannot
        // forge lines or emit ANSI.
        (
            "database".into(),
            crate::store::postgres::render_database_for_operator(&facts.database),
        ),
        ("pgvector_available".into(), facts.available.to_string()),
        ("pgvector_installed".into(), facts.installed.to_string()),
        (
            "pgvector_version".into(),
            vector_version.unwrap_or_else(|| PG_EXT_NOT_INSTALLED.to_string()),
        ),
        (
            "role_is_superuser".into(),
            facts.role_is_superuser.to_string(),
        ),
        ("age_installed".into(), age_version.is_some().to_string()),
        (
            "age_version".into(),
            age_version
                .clone()
                .unwrap_or_else(|| PG_EXT_NOT_INSTALLED.to_string()),
        ),
        (
            "ag_catalog_usage".into(),
            facts.age_catalog_usage.to_string(),
        ),
        // #3883 A5 — the ag_catalog.ag_graph registry-row presence. "n/a" when
        // AGE is not installed or the probe could not run; "false" is the
        // ORPHAN signal (schema present, registry row absent).
        (
            "ag_graph_registered".into(),
            ag_graph_registered.map_or_else(|| "n/a".to_string(), |b| b.to_string()),
        ),
        ("pgvector_verdict".into(), verdict.label().to_string()),
        // #3756 — the comparator's verdict on the installed version
        // (`canonical` / `tested_alternate` / `below_floor` / `unparseable`;
        // `not installed` when AGE is absent), so the operator sees the
        // judgement next to the number it judged.
        (
            FACT_AGE_VERSION_VERDICT.into(),
            age_version.as_deref().map_or_else(
                || PG_EXT_NOT_INSTALLED.to_string(),
                |v| {
                    crate::store::postgres::age_version::age_version_verdict(v)
                        .label()
                        .to_string()
                },
            ),
        ),
    ];

    // The CRITICAL arm carries the EXACT remedy text the bootstrap abort
    // prints — one SSOT for both surfaces.
    let (severity, note) = pg_extensions_verdict_3264(
        verdict,
        &facts.database,
        age_version.as_deref(),
        facts.age_catalog_usage,
    );

    if age_version.is_none() {
        // AGE is opt-in: absence is a legitimate, documented deployment
        // (the KG falls back to the CTE route). INFO, not WARN.
        report_facts.push((KG_BACKEND_NOTE_KEY.into(), MSG_AGE_NOT_INSTALLED.into()));
    }

    Some(ReportSection {
        name: SECTION_POSTGRES_EXTENSIONS.into(),
        severity,
        facts: report_facts,
        note,
    })
}

/// v1.0.0 (#3264) — the PURE severity table behind
/// [`section_postgres_extensions_3264`], split out so every arm is
/// unit-testable without a live PostgreSQL (in particular the AGE
/// `ag_catalog`-USAGE WARN, which needs a bespoke role to reproduce).
///
/// - **CRITICAL** exactly when the daemon's bootstrap would REFUSE before
///   it even attempts the DDL (`PgvectorPreflight::preemptive_refusal_detail`
///   — the `0A000` no-`vector.so` image), carrying that same remedy
///   verbatim.
/// - **WARNING** for `AvailableNeedsSuperuserCreate`. #3264 review fix
///   (B5): this is NOT critical. `pg_roles.rolsuper` is not the privilege
///   oracle on managed PostgreSQL — `rds_superuser`, `cloudsqlsuperuser`
///   and `azure_pg_admin` all create extensions without it — so the daemon
///   ATTEMPTS `CREATE EXTENSION vector` on this shape and usually
///   succeeds. Reporting CRITICAL (and exiting 2) for a backend that boots
///   fine would train operators to ignore the exit code.
/// - **WARNING** when AGE is installed but the role has no `USAGE` on
///   `ag_catalog` — the silent-degrade pairing.
/// - Everything else is `INFO`.
#[cfg(feature = "sal-postgres")]
fn pg_extensions_verdict_3264(
    verdict: crate::store::postgres::PgvectorPreflight,
    database: &str,
    age_version: Option<&str>,
    age_catalog_usage: bool,
) -> (Severity, Option<String>) {
    use crate::store::postgres::age_version::{
        AgeVersionVerdict, age_version_remedy, age_version_verdict,
    };
    use crate::store::postgres::{MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE, PgvectorPreflight};
    let age_installed = age_version.is_some();

    if let Some(detail) = verdict.preemptive_refusal_detail(database) {
        return (Severity::Critical, Some(detail));
    }
    // v1.0.0 #3756 — JUDGE the installed AGE version instead of displaying
    // it. Below the tested floor (or unparseable) is CRITICAL with the named
    // remedy: on such a substrate the graph projection drops edge validity
    // and kg_timeline omits edges kg_query returns — two answers from one
    // store behind a green doctor. It ranks below the pgvector CRITICAL
    // (the daemon cannot boot at all) and above every WARN.
    let age = age_version.map(|v| (v, age_version_verdict(v)));
    if let Some((v, verdict_age)) = age
        && verdict_age.is_red()
    {
        return (Severity::Critical, age_version_remedy(v, verdict_age));
    }
    if verdict == PgvectorPreflight::AvailableNeedsSuperuserCreate {
        return (
            Severity::Warning,
            Some(MSG_PGVECTOR_MAY_NEED_ADMIN_CREATE.to_string()),
        );
    }
    if age_installed && !age_catalog_usage {
        return (
            Severity::Warning,
            Some(MSG_AGE_CATALOG_USAGE_MISSING.to_string()),
        );
    }
    // #3756 — the tested alternate (or any above-floor non-canonical
    // version) is YELLOW: bootable and tested, not the certified pin.
    if let Some((v, AgeVersionVerdict::TestedAlternate)) = age {
        return (
            Severity::Warning,
            age_version_remedy(v, AgeVersionVerdict::TestedAlternate),
        );
    }
    (Severity::Info, None)
}

/// #3166 — config-health section.
///
/// `doctor` is one of the few subcommands deliberately allowed to keep running
/// on compiled defaults when `config.toml` cannot be honoured (see
/// `config_tolerant_command` in `src/main.rs`) — precisely so that it can NAME
/// the fault instead of hiding it. This section re-resolves the config through
/// the same PROPAGATING `AppConfig::load_for_boot` the daemon boot uses and
/// reports the error verbatim, so an operator staring at an unexpectedly empty
/// corpus learns that `ai-memory serve` would have refused, and why.
///
/// v1.0.0 #3385 — also reports the EFFECTIVE `archive_on_gc` policy and the
/// layer that supplied it ([`FACT_ARCHIVE_ON_GC_SOURCE`]). That single flag
/// decides whether TTL expiry is reversible (archive-then-delete) or a
/// permanent hard delete, and it is resolved from two keys of differing
/// precedence, so "which value is actually in force, and who set it" is not
/// something an operator can read off `config.toml` by eye. An UNUSABLE
/// config reports the load error instead: no config was resolved, so there is
/// no honest effective value to print.
fn section_config_health_3166() -> ReportSection {
    const NAME: &str = "Configuration";
    let config_path = crate::config::AppConfig::config_path().map_or_else(
        || "(unresolved — $HOME unset)".to_string(),
        |p| p.display().to_string(),
    );
    if crate::config::skip_config() {
        return ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![
                (FACT_CONFIG_PATH.into(), config_path),
                (
                    "status".into(),
                    "skipped (AI_MEMORY_NO_CONFIG is truthy)".into(),
                ),
                (
                    crate::config::config_keys::ARCHIVE_ON_GC.into(),
                    crate::config::AppConfig::default()
                        .effective_archive_on_gc()
                        .to_string(),
                ),
                (
                    FACT_ARCHIVE_ON_GC_SOURCE.into(),
                    crate::config::AppConfig::default()
                        .archive_on_gc_source()
                        .as_str()
                        .into(),
                ),
            ],
            note: None,
        };
    }
    match crate::config::AppConfig::load_for_boot() {
        Ok(config) => ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![
                (FACT_CONFIG_PATH.into(), config_path),
                ("status".into(), "ok (or absent — compiled defaults)".into()),
                (
                    crate::config::config_keys::ARCHIVE_ON_GC.into(),
                    config.effective_archive_on_gc().to_string(),
                ),
                (
                    FACT_ARCHIVE_ON_GC_SOURCE.into(),
                    config.archive_on_gc_source().as_str().into(),
                ),
            ],
            note: None,
        },
        Err(e) => ReportSection {
            name: NAME.into(),
            severity: Severity::Critical,
            facts: vec![
                (FACT_CONFIG_PATH.into(), config_path),
                ("status".into(), "UNUSABLE".into()),
                ("error".into(), format!("{e:#}")),
            ],
            note: Some(
                "config.toml exists but cannot be honoured — `ai-memory serve` REFUSES \
                 to boot on it (exit 78, #3166) rather than silently opening the \
                 relative `ai-memory.db` in the current directory. Every section below \
                 reflects COMPILED DEFAULTS, not your configuration."
                    .into(),
            ),
        },
    }
}

/// #3714 — the deployment shape and the two floors v1.0.0 enforces from
/// it (posture, at-rest), rendered with their markers so an operator sees
/// what the shape requires versus suggests. `None` when the config could
/// not be loaded (the Configuration section above already reports that)
/// or when config loading is skipped.
fn section_deployment_shape_3714() -> Option<ReportSection> {
    const NAME: &str = "Deployment shape (#3714)";
    if crate::config::skip_config() {
        return None;
    }
    let config = crate::config::AppConfig::load_for_boot().ok()?;
    let shape = config.effective_shape();
    let derived = shape.derive();
    let mut facts: Vec<(String, String)> = vec![(
        crate::models::field_names::SHAPE.into(),
        shape.as_str().into(),
    )];
    for row in derived.rows() {
        let [setting, marker, value, _enforced_by] = row;
        facts.push((setting, format!("{value} ({marker})")));
    }
    let env = std::env::var(crate::security_profile::ENV_SECURITY_PROFILE).ok();
    match crate::config::shape::evaluate_boot(&config, env.as_deref()) {
        Ok((report, pin)) => {
            let mut severity = Severity::Info;
            let mut notes = Vec::new();
            if let Some(value) = pin {
                facts.push((
                    "security_posture_at_boot".into(),
                    format!("pinned to {value} by the shape (env unset)"),
                ));
            }
            if report.at_rest_pending_escrow {
                severity = severity_max(severity, Severity::Warning);
                facts.push((
                    "at_rest_status".into(),
                    "required, NOT enabled by the shape (escrow gate #3717 S4)".into(),
                ));
                notes.push(crate::config::shape::at_rest_pending_escrow_warning(shape));
            }
            if report.at_rest_on_without_escrow {
                severity = severity_max(severity, Severity::Warning);
                facts.push((
                    "at_rest_status".into(),
                    "enabled ahead of the shape-driven escrow gate (#3717 S4)".into(),
                ));
                notes.push(
                    "see \"Key posture (#3717)\": an at-rest key without its recovery escrow \
                     loses `content` when it is lost"
                        .into(),
                );
            }
            Some(ReportSection {
                name: NAME.into(),
                severity,
                facts,
                note: (!notes.is_empty()).then(|| notes.join(" ")),
            })
        }
        Err(e) => {
            facts.push(("boot".into(), "REFUSED".into()));
            Some(ReportSection {
                name: NAME.into(),
                severity: Severity::Critical,
                facts,
                note: Some(format!("{e:#}")),
            })
        }
    }
}

/// The one "could not resolve" fact value (two #3147 sites, one #3717 site;
/// pm-v3.1 hardcoded-literal gate).
fn unresolved_fact(e: &anyhow::Error) -> String {
    format!("unresolved: {e:#}")
}

/// v1.0.0 #3717 — the key posture in plain language: for every role the
/// declared shape needs, its typed state (present / MISSING / PARTIAL
/// recoverable / PARTIAL private-half-lost / unreadable / operator-supplied),
/// the TLS leaf's expiry, and the command that fixes it — from the SAME
/// table `keys init` and `keys status` consume. Reads no key material.
fn section_key_posture_3717(caller_agent_id: Option<&str>) -> ReportSection {
    use crate::keys::roles::{self, Need, Partial, RoleState};
    let mut facts = Vec::new();
    let mut note: Option<String> = None;
    let unresolved = |what: &str, e: &anyhow::Error, severity: Severity| ReportSection {
        name: SECTION_KEY_POSTURE.into(),
        severity,
        facts: vec![(what.into(), unresolved_fact(e))],
        note: None,
    };
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    let shape = app_config.effective_shape();
    let agent_id = match crate::identity::resolve_agent_id(caller_agent_id, None) {
        Ok(id) => id,
        Err(e) => return unresolved("agent_id", &e, Severity::Warning),
    };
    let dir = match crate::identity::keypair::resolved_default_key_dir_path() {
        Ok(dir) => dir,
        Err(e) => return unresolved("key_dir", &e, Severity::Warning),
    };
    let posture = match roles::observe(&dir, &agent_id, shape, &app_config) {
        Ok(p) => p,
        Err(e) => return unresolved("key_posture", &e, Severity::Critical),
    };
    let plan = roles::plan(&posture, &roles::PlanOptions::default());
    facts.push(("key_dir".into(), dir.display().to_string()));
    facts.push(("agent_id".into(), agent_id));
    facts.push((
        crate::models::field_names::SHAPE.into(),
        shape.config_line(),
    ));
    facts.push((
        roles::FIELD_RECOVERY_ENROLLED.into(),
        if posture.recovery_enrolled {
            "yes"
        } else {
            "no"
        }
        .into(),
    ));
    let mut severity = Severity::Info;
    for (r, step) in posture.roles.iter().zip(&plan.steps) {
        let word = super::keys::state_word(r);
        match r.state {
            RoleState::Complete | RoleState::OperatorSupplied => {}
            RoleState::Absent if r.need == Need::NotRequired => {}
            RoleState::Absent | RoleState::Partial(Partial::Recoverable) => {
                severity = severity_max(severity, Severity::Warning);
                append_note(
                    &mut note,
                    &format!(
                        "{} is {word} ({}) — fix: {}",
                        r.id.label(),
                        r.why,
                        match step.action {
                            roles::Action::CannotMint => step.reason.clone(),
                            _ => r
                                .mint_command
                                .clone()
                                .unwrap_or_else(|| step.reason.clone()),
                        }
                    ),
                );
            }
            RoleState::Partial(Partial::LostPrivate | Partial::Unreadable) => {
                severity = severity_max(severity, Severity::Critical);
                append_note(&mut note, &format!("{} {word}: {}", r.id.label(), r.detail));
            }
        }
        if let Some(days) = r.expires_in_days.filter(|d| *d < 0) {
            severity = severity_max(severity, Severity::Critical);
            append_note(
                &mut note,
                &format!(
                    "tls certificate EXPIRED {} day(s) ago — the next boot REFUSES; fix: {}",
                    -days,
                    crate::transit_encryption::REMEDY_TLS_RENEW
                ),
            );
        } else if let Some(days) = r
            .expires_in_days
            .filter(|d| *d <= crate::tls_bootstrap::RENEWAL_WINDOW_DAYS)
        {
            severity = severity_max(severity, Severity::Warning);
            append_note(
                &mut note,
                &format!(
                    "tls certificate expires in {days} day(s) — a locally minted leaf renews \
                     at the next boot; operator material: {}",
                    crate::transit_encryption::REMEDY_TLS_RENEW
                ),
            );
        }
        facts.push((r.id.label().into(), format!("{word} — {}", r.purpose)));
    }
    if let Some(text) = roles::loose_text(&posture) {
        severity = severity_max(severity, Severity::Critical);
        append_note(&mut note, &text.replace('\n', " "));
    }
    ReportSection {
        name: SECTION_KEY_POSTURE.into(),
        severity,
        facts,
        note,
    }
}

/// #4199 — the doctor section name for the forensic governance log.
pub const SECTION_FORENSIC_LOG: &str = "Forensic audit log (#4199)";

/// The forensic directory boot uses: the parent of the resolved audit path.
fn forensic_dir_for_doctor() -> PathBuf {
    let audit_cfg = crate::config::AppConfig::load().effective_audit();
    let log_path = crate::audit::resolve_audit_path(&audit_cfg);
    log_path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// #4199 / #4203 — the forensic governance log. Critical when its chain tail
/// cannot be established (every process then runs WITHOUT the forensic sink,
/// or refuses under `AI_MEMORY_REQUIRE_FORENSIC_SINK`) or when a file is dated
/// after today (never the tail, left in place as evidence).
fn section_forensic_log_4199(
    report: &crate::governance::audit::ForensicTailReport,
) -> ReportSection {
    use crate::governance::audit::{REQUIRE_FORENSIC_SINK_ENV, require_forensic_sink_enabled};
    let require = require_forensic_sink_enabled();
    let mut facts = vec![
        ("directory".to_string(), report.dir.display().to_string()),
        (
            "require_mode".to_string(),
            format!(
                "{REQUIRE_FORENSIC_SINK_ENV}={}",
                if require { "on" } else { "off" }
            ),
        ),
    ];
    let mut notes: Vec<String> = Vec::new();
    match &report.tail {
        Ok(None) => facts.push((
            FACT_CHAIN_TAIL.into(),
            "empty (the next row starts the chain)".into(),
        )),
        Ok(Some(hash)) => facts.push((
            FACT_CHAIN_TAIL.into(),
            hash.chars().take(16).collect::<String>(),
        )),
        Err(cause) => {
            facts.push((FACT_CHAIN_TAIL.into(), "UNAVAILABLE".into()));
            facts.push(("cause".into(), cause.clone()));
            notes.push(if require {
                "every command but `doctor` REFUSES to start (require-mode). Repair or move the \
                 named file."
                    .to_string()
            } else {
                format!(
                    "every process runs WITHOUT the forensic sink (no forensic rows are written; \
                     the chain is not forked). Repair or move the named file; set \
                     {REQUIRE_FORENSIC_SINK_ENV}=1 to refuse boot instead."
                )
            });
        }
    }
    // #4302 — a sink that cannot append drops every row. That used to show
    // up only as a trace line from the background writer.
    match &report.not_writable {
        None => facts.push(("writable".into(), "yes".into())),
        Some(cause) => {
            facts.push(("writable".into(), "NO".into()));
            facts.push(("write_cause".into(), cause.clone()));
            notes.push(if require {
                "the forensic log cannot be appended to: every command but `doctor` REFUSES to \
                 start (require-mode). Make the directory and today's file writable."
                    .to_string()
            } else {
                "the forensic log cannot be appended to: every process runs WITHOUT the \
                 forensic sink. Make the directory and today's file writable."
                    .to_string()
            });
        }
    }
    if !report.future_dated.is_empty() {
        facts.push((
            "future_dated_files".into(),
            report
                .future_dated
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
        ));
        notes.push(
            "files dated after today are never the chain tail and are left in place as \
             evidence (#4203): find out who wrote them."
                .to_string(),
        );
    }
    let critical =
        report.tail.is_err() || report.not_writable.is_some() || !report.future_dated.is_empty();
    ReportSection {
        name: SECTION_FORENSIC_LOG.into(),
        severity: if critical {
            Severity::Critical
        } else {
            Severity::Info
        },
        facts,
        note: (!notes.is_empty()).then(|| notes.join(" ")),
    }
}

/// #3651 — the operational log pipeline of THIS process. It answers whether
/// the configured sink can be initialised, which is what decides whether
/// every other command starts; a running daemon's live delivery counters are
/// the `ai_memory_log_*` metrics on its `/metrics` endpoint.
fn section_logging_pipeline_3651(status: &crate::logging::LogPipelineStatus) -> ReportSection {
    use crate::logging::LogPipelineState;
    const NAME: &str = "Logging pipeline (#3651)";
    let sink = status.sink.map_or("none", crate::config::LogSink::as_str);
    match status.state {
        LogPipelineState::NotConfigured => ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![(
                "state".into(),
                "not configured ([logging].enabled is off)".into(),
            )],
            note: None,
        },
        LogPipelineState::Active => {
            let failures = status.write_failures.unwrap_or(0);
            let dropped = status.queue_dropped.unwrap_or(0);
            let last = status
                .last_delivery_unix_ms
                .and_then(|ms| i64::try_from(ms).ok())
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map_or_else(|| "none yet".to_string(), |at| at.to_rfc3339());
            let lossy = failures > 0 || dropped > 0;
            ReportSection {
                name: NAME.into(),
                severity: if lossy {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                facts: vec![
                    ("state".into(), "active".into()),
                    ("sink".into(), sink.into()),
                    (
                        "records_delivered".into(),
                        status.records_delivered.unwrap_or(0).to_string(),
                    ),
                    ("write_failures".into(), failures.to_string()),
                    ("queue_dropped".into(), dropped.to_string()),
                    ("last_delivery".into(), last),
                    (
                        "scope".into(),
                        "this doctor process; a daemon reports ai_memory_log_* on /metrics".into(),
                    ),
                ],
                note: lossy.then(|| {
                    "the sink lost records in this process; stderr carries the \
                     rate-limited reason"
                        .into()
                }),
            }
        }
        LogPipelineState::Failed => ReportSection {
            name: NAME.into(),
            severity: Severity::Critical,
            facts: vec![
                ("state".into(), "FAILED".into()),
                ("sink".into(), sink.into()),
                ("error".into(), status.failure.clone().unwrap_or_default()),
            ],
            note: Some(
                "every other ai-memory command refuses to start (exit 78) until the sink \
                 is fixed, another sink is selected, or [logging].enabled = false"
                    .into(),
            ),
        },
    }
}

/// #3975 — whether `[audit].enabled` is set in the configuration this
/// process would boot with (`false` under `AI_MEMORY_NO_CONFIG`).
fn audit_configured_enabled_3975() -> bool {
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    app_config.effective_audit().enabled.unwrap_or(false)
}

/// #3975 — the flat audit trail of THIS process. Critical when events were
/// lost (a write or flush failed) or when auditing is configured on but no
/// trail is recording; `doctor` is the one command that boots past a refused
/// trail (#3651), so it is where that state is visible. A running daemon's
/// live counters are the `ai_memory_audit_*` metrics on its `/metrics`.
fn section_audit_trail_3975(
    status: &crate::audit::AuditTrailStatus,
    configured_enabled: bool,
) -> ReportSection {
    use crate::audit::AuditTrailState;
    const NAME: &str = "Audit trail (#3975)";
    const SCOPE: &str = "this doctor process; a daemon reports ai_memory_audit_* on /metrics";
    match status.state {
        // #4454 (s4400 F2) — the fail-closed knob is set but there is no trail
        // for it to guard: writes go ahead with nothing recorded, while an
        // operator reading "REQUIRE" may believe they are protected.
        AuditTrailState::NotActive if !configured_enabled && status.fail_closed => ReportSection {
            name: NAME.into(),
            severity: Severity::Warning,
            facts: vec![
                (
                    "state".into(),
                    "not configured ([audit].enabled is off)".into(),
                ),
                (
                    "fail_closed".into(),
                    format!(
                        "{} is set but has no effect: there is no trail to guard",
                        crate::audit::REQUIRE_AUDIT_TRAIL_ENV
                    ),
                ),
            ],
            note: Some(format!(
                "{} only refuses writes when the flat audit trail is on; set \
                 [audit].enabled = true, or unset the knob (#4454)",
                crate::audit::REQUIRE_AUDIT_TRAIL_ENV
            )),
        },
        AuditTrailState::NotActive if !configured_enabled => ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![(
                "state".into(),
                "not configured ([audit].enabled is off)".into(),
            )],
            note: None,
        },
        AuditTrailState::NotActive => ReportSection {
            name: NAME.into(),
            severity: Severity::Critical,
            facts: vec![
                ("state".into(), "NOT RECORDING".into()),
                ("configured".into(), "[audit].enabled = true".into()),
            ],
            note: Some(
                "auditing is configured on but no trail is recording in this process; \
                 every other ai-memory command refuses to start (exit 78) until the \
                 cause printed on stderr is fixed or [audit].enabled = false"
                    .into(),
            ),
        },
        AuditTrailState::Active => {
            let failures = status.write_failures.unwrap_or(0);
            let last = status
                .last_write_unix_ms
                .and_then(|ms| i64::try_from(ms).ok())
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map_or_else(|| "none yet".to_string(), |at| at.to_rfc3339());
            let note = if status.latched {
                Some(format!(
                    "the trail failed and {} is set: this process REFUSES mutating \
                     operations (reads stay live) until the trail records again; the \
                     next write retries it (#4400)",
                    crate::audit::REQUIRE_AUDIT_TRAIL_ENV
                ))
            } else {
                (failures > 0).then(|| {
                    "audit events may have been LOST in this process (a write or \
                     flush failed); run `ai-memory audit verify` for the actual \
                     gaps; stderr carries the rate-limited reason"
                        .into()
                })
            };
            ReportSection {
                name: NAME.into(),
                severity: if failures > 0 || status.latched {
                    Severity::Critical
                } else {
                    Severity::Info
                },
                facts: vec![
                    ("state".into(), "active".into()),
                    (
                        "records_written".into(),
                        status.records_written.unwrap_or(0).to_string(),
                    ),
                    ("write_failures".into(), failures.to_string()),
                    ("last_write".into(), last),
                    (
                        "fail_closed".into(),
                        fail_closed_fact(status.fail_closed, status.latched).into(),
                    ),
                    ("scope".into(), SCOPE.into()),
                ],
                note,
            }
        }
    }
}

/// #4400 — the `fail_closed` fact of the audit-trail section.
fn fail_closed_fact(fail_closed: bool, latched: bool) -> &'static str {
    match (fail_closed, latched) {
        (false, _) => "off (lost events are counted; writes proceed)",
        (true, false) => "on (a failed audit write refuses later mutations)",
        (true, true) => "on, LATCHED (mutating operations are refused)",
    }
}

/// Accumulator for the Identity doctor section.
type IdentityAcc = (Vec<(String, String)>, Severity, Vec<String>);

/// Filesystem half of [`section_identity_3147`]: key-dir posture + daemon
/// pub/priv presence. Never generates a key and never rewrites modes.
fn identity_keystore_facts() -> IdentityAcc {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes = Vec::new();
    match crate::identity::keypair::resolved_default_key_dir_path() {
        Ok(dir) => {
            facts.push(("key_dir".into(), dir.display().to_string()));
            identity_dir_mode_facts(&dir, &mut facts, &mut severity, &mut notes);
            identity_signing_facts(&dir, &mut facts, &mut severity, &mut notes);
        }
        Err(e) => {
            severity = severity_max(severity, Severity::Warning);
            facts.push(("key_dir".into(), unresolved_fact(&e)));
        }
    }
    (facts, severity, notes)
}

fn identity_dir_mode_facts(
    dir: &Path,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
) {
    if !dir.exists() {
        facts.push((
            crate::keys::roles::FIELD_KEY_DIR_MODE.into(),
            "missing (will be created 0700)".into(),
        ));
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        match std::fs::metadata(dir) {
            Ok(md) => {
                let mode = md.permissions().mode() & 0o7777;
                facts.push((
                    crate::keys::roles::FIELD_KEY_DIR_MODE.into(),
                    format!("{mode:o}"),
                ));
                // SAFETY: geteuid has no preconditions (UNSAFE-01).
                let euid = unsafe { libc::geteuid() };
                let uid = md.uid();
                let owner = if uid == euid {
                    "self"
                } else if uid == 0 {
                    "root"
                } else {
                    "other"
                };
                facts.push(("key_dir_owner".into(), format!("{owner} (uid {uid})")));
                if mode & 0o022 != 0 {
                    *severity = severity_max(*severity, Severity::Critical);
                    notes.push(format!(
                        "key directory is group- or world-writable (mode {mode:o}); \
                         another local UID can swap daemon.priv. Restore with: \
                         chmod 0700 {} (#3198)",
                        dir.display()
                    ));
                }
                if !crate::identity::keypair::key_dir_owner_ok(uid, euid) {
                    *severity = severity_max(*severity, Severity::Critical);
                    notes.push(format!(
                        "key directory is owned by uid {uid}, not this process \
                         (euid {euid}) or root. Restore with: chown {euid} {} \
                         && chmod 0700 {} (#3198)",
                        dir.display(),
                        dir.display()
                    ));
                }
            }
            Err(e) => {
                *severity = severity_max(*severity, Severity::Warning);
                facts.push(("key_dir_stat".into(), format!("failed: {e}")));
            }
        }
    }
}

fn identity_signing_facts(
    dir: &Path,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
) {
    let label = crate::identity::keypair::DAEMON_KEYPAIR_LABEL;
    let pub_exists = dir.join(format!("{label}.pub")).exists();
    let priv_exists = dir.join(format!("{label}.priv")).exists();
    facts.push((
        "daemon_pub".into(),
        if pub_exists { "present" } else { "absent" }.into(),
    ));
    facts.push((
        "daemon_priv".into(),
        if priv_exists { "present" } else { "absent" }.into(),
    ));
    let signing = match (pub_exists, priv_exists) {
        (true, true) => "ready",
        (false, true) => "priv-only (public half re-derivable on next boot)",
        (true, false) => {
            *severity = severity_max(*severity, Severity::Warning);
            notes.push(
                "daemon.pub exists but daemon.priv does not — this process can \
                 verify but can NEVER sign. Restore daemon.priv from backup, or \
                 remove daemon.pub to accept a fresh identity (#3147)."
                    .into(),
            );
            "public-only (cannot sign)"
        }
        (false, false) => "none (first boot will generate)",
    };
    facts.push(("daemon_signing".into(), signing.into()));
}

/// #3434 — report the CALLER id this process would sign as, and whether
/// a key for THAT id is enrolled. Distinct from the daemon.* inventory:
/// `load_daemon_signing_key(resolved_agent_id)` is what actually signs
/// (`#3354`). A key dir that holds `daemon.priv` while the CLI resolves
/// `host:<hostname>` is UNSIGNED, not "ready".
fn identity_caller_signing_facts(
    explicit: Option<&str>,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
    key_dir: Option<&Path>,
) {
    let caller = match crate::identity::resolve_agent_id(explicit, None) {
        Ok(id) => id,
        Err(e) => {
            *severity = severity_max(*severity, Severity::Warning);
            facts.push(("caller_agent_id".into(), unresolved_fact(&e)));
            facts.push(("signing".into(), "UNSIGNED — caller id unresolved".into()));
            return;
        }
    };
    facts.push(("caller_agent_id".into(), caller.clone()));
    let dir = match key_dir {
        Some(p) => p.to_path_buf(),
        None => match crate::identity::keypair::resolved_default_key_dir_path() {
            Ok(d) => d,
            Err(e) => {
                *severity = severity_max(*severity, Severity::Warning);
                facts.push((
                    "signing".into(),
                    format!("UNSIGNED — no key for {caller}; key dir unresolved: {e:#}"),
                ));
                notes.push(format!(
                    "no signing key for {caller}; run `ai-memory keygen --agent-id {caller}` (#3434)"
                ));
                return;
            }
        },
    };
    let priv_exists = dir.join(format!("{caller}.priv")).exists();
    let pub_exists = dir.join(format!("{caller}.pub")).exists();
    let signing = match (pub_exists, priv_exists) {
        (_, true) => format!("ready ({caller})"),
        (true, false) => {
            *severity = severity_max(*severity, Severity::Warning);
            notes.push(format!(
                "{caller}.pub exists but {caller}.priv does not — this process can \
                 verify as {caller} but can NEVER sign. Restore the private half, \
                 or run `ai-memory keygen --agent-id {caller}` (#3434)."
            ));
            format!("UNSIGNED — no private key for {caller}")
        }
        (false, false) => {
            *severity = severity_max(*severity, Severity::Warning);
            notes.push(format!(
                "no signing key for {caller}; run `ai-memory keygen --agent-id {caller}` \
                 (#3434 / #3354)"
            ));
            format!("UNSIGNED — no key for {caller}")
        }
    };
    facts.push(("signing".into(), signing));
}

/// #9947 — single-source-of-truth header-trust boot-gate check for `doctor`.
/// Delegates directly to [`crate::handlers::admin_role::admin_header_trust_boot_refusal`]
/// so `doctor` and `serve` boot can never disagree on permitted topologies.
fn identity_admin_header_trust_refusal_9947(
    posture_engaged: bool,
    header_trust_enabled: bool,
    mtls_allowlist_len: usize,
    mode: crate::config::HttpIdentityMode,
    enrolled: usize,
) -> Option<String> {
    crate::handlers::admin_role::admin_header_trust_boot_refusal(
        crate::handlers::admin_role::AdminHeaderTrustBootInputs {
            posture_engaged,
            header_trust_enabled,
            mtls_allowlist_len,
            attested_identity_enforced: mode == crate::config::HttpIdentityMode::Enforce,
            agent_api_key_count: enrolled,
        },
    )
}

/// #3147 / #3155 / #3434 — Identity section. Read-only: never generates a
/// key, never rewrites modes. Surfaces the daemon keypair half-state, the
/// #3198 key-dir posture, the CALLER id this process would sign as
/// (#3434 / #3354), and whether `HTTP_REQUIRE_ATTESTED_IDENTITY=enforce`
/// is inert with zero enrolled keys.
fn section_identity_3147(
    conn: Option<&rusqlite::Connection>,
    db_path: &Path,
    caller_agent_id: Option<&str>,
) -> ReportSection {
    let (mut facts, mut severity, mut notes) = identity_keystore_facts();
    identity_caller_signing_facts(caller_agent_id, &mut facts, &mut severity, &mut notes, None);
    let inventory = crate::identity::keypair::resolved_default_key_dir_path()
        .and_then(|dir| super::keys::inventory(db_path, None, &dir, false, false, caller_agent_id));
    match inventory {
        Ok(inventory) => {
            facts.push((
                "orphan_key_files".into(),
                inventory.orphan_files.len().to_string(),
            ));
            facts.push((
                "key_symlinks_skipped".into(),
                inventory.skipped_symlinks.len().to_string(),
            ));
            facts.push((
                "enrolled_public_keys".into(),
                inventory.enrolled_public_keys.len().to_string(),
            ));
            if !inventory.enrolled_public_keys.is_empty() {
                notes.push(format!(
                    "enrolled public keys — peer/guardian verification material, not pruned: {}",
                    inventory.enrolled_public_keys.join(", ")
                ));
            }
            if !inventory.orphan_files.is_empty() {
                severity = severity_max(severity, Severity::Warning);
                notes.push(format!("key files name no registered agent: {}; review with `ai-memory keys prune --dry-run` using the same --db or store URL and key directory", inventory.orphan_files.join(", ")));
            }
        }
        Err(e) => {
            severity = severity_max(severity, Severity::Warning);
            facts.push(("orphan_key_files".into(), "unknown".into()));
            facts.push(("enrolled_public_keys".into(), "unknown".into()));
            notes.push(format!("key registry inspection failed: {e:#}"));
        }
    }
    let mode = crate::config::http_attested_identity_mode();
    facts.push(("http_identity_mode".into(), mode.as_str().into()));
    let enrolled = conn.map_or(0, |c| {
        db::list_agent_api_keys(c)
            .map(|rows| rows.len())
            .unwrap_or(0)
    });
    facts.push(("enrolled_api_keys".into(), enrolled.to_string()));

    // v1.0.0 #3418 — say WHERE that count came from, and how long a revoked
    // key stays live.
    //
    // The count above is read from the local sqlite `conn`. On a postgres data
    // tier the enrolled keys live in postgres, so reporting a confident `0`
    // here is not merely incomplete — it is WRONG, and it is wrong in the
    // reassuring direction (an operator reads "no keys enrolled, gate inert"
    // for a tier that may have hundreds). Doctor reports the provenance and
    // WARNs rather than answering for a backend it did not read.
    let configured_pg = crate::store_url::resolve_store_url(None)
        .ok()
        .flatten()
        .is_some_and(|u| crate::store_url::is_postgres_url(&u));
    if configured_pg {
        facts.push((
            "enrolled_api_keys_source".into(),
            "local sqlite — NOT the configured postgres tier".into(),
        ));
        severity = severity_max(severity, Severity::Warning);
        notes.push(
            "a postgres store-url is configured, so `enrolled_api_keys` above counts the \
             LOCAL sqlite file and not the tier the daemon actually serves; run \
             `ai-memory agents bind-api-key --store-url <url>` to enroll there and read \
             the daemon's own boot line for its enrolled count (#3418)"
                .to_string(),
        );
    } else {
        facts.push(("enrolled_api_keys_source".into(), "local sqlite".into()));
    }

    let refresh = crate::handlers::identity_binding::resolve_agent_key_refresh_interval();
    facts.push((
        "agent_key_refresh".into(),
        match refresh {
            Some(d) => format!("{}s", d.as_secs()),
            None => "disabled (restart required)".into(),
        },
    ));
    if refresh.is_none() && enrolled > 0 {
        // Enrolled keys + no refresh = a revocation that never takes effect
        // until someone restarts the daemon. That is a credential control the
        // operator believes they have.
        severity = severity_max(severity, Severity::Warning);
        notes.push(crate::handlers::identity_binding::refresh_posture_note(
            None,
        ));
    }

    if let Some(reason) =
        crate::handlers::identity_binding::inert_enforce_boot_reason(mode, enrolled)
    {
        severity = severity_max(severity, Severity::Warning);
        facts.push(("inert_enforce".into(), "yes".into()));
        notes.push(reason);
    } else {
        facts.push(("inert_enforce".into(), "no".into()));
    }

    // #9947: route doctor's identity section through the exact same pure
    // `admin_header_trust_boot_refusal` predicate that `serve` boot enforces
    // (zero duplicated boolean logic; keeps `ef_checks=25`). `doctor` inspects
    // env + store without `serve`'s `--mtls-allowlist` flag, so `mtls_allowlist_len`
    // is `0` here (fail-closed unless posture is off, header trust is off, or
    // `HTTP_REQUIRE_ATTESTED_IDENTITY=enforce`).
    let posture_engaged = crate::security_profile::is_asi_hard()
        || crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()
            .unwrap_or(true);
    let header_trust_enabled = crate::handlers::admin_role::admin_header_trust_enabled();
    if let Some(reason) = identity_admin_header_trust_refusal_9947(
        posture_engaged,
        header_trust_enabled,
        0,
        mode,
        enrolled,
    ) {
        severity = severity_max(severity, Severity::Warning);
        facts.push(("admin_header_trust_boot_gate".into(), "refuse".into()));
        notes.push(reason);
    } else {
        facts.push(("admin_header_trust_boot_gate".into(), "permit".into()));
    }
    ReportSection {
        name: SECTION_IDENTITY.into(),
        severity,
        facts,
        note: if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        },
    }
}

/// v1.0.0 #3553 — the Storage section's durability escalation, as a PURE
/// decision so it is testable without touching the process environment
/// (the #3475 / #3523 env-mutation ratchets). `Some(note)` means CRITICAL:
/// either the live pragma disagrees with the level the open funnel was
/// meant to apply (a funnel defect regardless of posture), or a hardened /
/// certified posture is engaged while the level sits below the certified
/// `FULL` floor. `None` under `standard` — `NORMAL` IS inside the envelope
/// as `local-only` with its RPO declared (standard §0.1).
fn synchronous_escalation(
    live: crate::storage::SynchronousLevel,
    resolved: crate::storage::SynchronousLevel,
    certified_posture: bool,
) -> Option<String> {
    if live != resolved {
        return Some(format!(
            "live PRAGMA synchronous={live} DISAGREES with the resolved level {resolved} — the \
             open funnel did not apply it (defect; report it)"
        ));
    }
    if certified_posture && !live.meets_certified_floor() {
        return Some(format!(
            "hardened / certified posture engaged but synchronous={live} is below the \
             certified floor (FULL): acknowledged commits are durable only to the last WAL \
             checkpoint on power loss. Set {}=FULL (asi-hard pins it); see PERFORMANCE.md, \
             Power-loss durability",
            crate::storage::ENV_DB_SYNCHRONOUS
        ));
    }
    None
}

fn section_storage(conn: &rusqlite::Connection, db_path: &Path) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    match db::stats(conn, db_path) {
        Ok(stats) => {
            facts.push((field_names::TOTAL_MEMORIES.into(), stats.total.to_string()));
            facts.push(("expiring_within_1h".into(), stats.expiring_soon.to_string()));
            facts.push(("links".into(), stats.links_count.to_string()));
            facts.push(("db_size_bytes".into(), stats.db_size_bytes.to_string()));
            // #4024 — durable federated-transition identities; never pruned
            // below the replay window, so the count is the growth signal.
            facts.push((
                FACT_ACTION_TRANSITION_NONCES.into(),
                stats.action_transition_nonces.to_string(),
            ));
            for tc in &stats.by_tier {
                facts.push((format!("tier::{}", tc.tier), tc.count.to_string()));
            }
            for nc in stats.by_namespace.iter().take(10) {
                facts.push((format!("ns::{}", nc.namespace), nc.count.to_string()));
            }
        }
        Err(e) => {
            severity = Severity::Warning;
            facts.push(("stats_error".into(), e.to_string()));
        }
    }

    // dim_violations (P2 surface). Pre-P2: Ok(None) -> render N/A line, no severity bump.
    match db::doctor_dim_violations(conn) {
        Ok(Some(0)) => {
            facts.push((FACT_DIM_VIOLATIONS.into(), "0".into()));
        }
        Ok(Some(n)) => {
            facts.push((FACT_DIM_VIOLATIONS.into(), n.to_string()));
            severity = Severity::Critical;
            note = Some(format!(
                "{n} memories have an embedding dim that disagrees with their namespace's modal dim"
            ));
        }
        Ok(None) => {
            facts.push((
                FACT_DIM_VIOLATIONS.into(),
                "not_observed (pre-P2 schema)".into(),
            ));
        }
        Err(e) => {
            facts.push(("dim_violations_error".into(), e.to_string()));
        }
    }

    // v1.0.0 (#3113) — CORE-RELATION INTEGRITY. The migration ladder's
    // existence-probe arms SKIP a relation that is absent and the tail stamps
    // the tip regardless, so a database can claim a schema version whose
    // integrity controls were never applied. `migrate` warns at the moment it
    // happens; this is the standing operator-facing signal, readable at any
    // time and independent of who ran that migration or when.
    match core_relation_status(conn) {
        Ok((stamped, missing)) if missing.is_empty() => {
            facts.push((FACT_CORE_RELATIONS.into(), format!("complete (v{stamped})")));
        }
        Ok((stamped, missing)) => {
            facts.push((
                FACT_CORE_RELATIONS.into(),
                crate::storage::schema_integrity::describe(&missing),
            ));
            severity = Severity::Critical;
            let core_note = format!(
                "{} core relation(s) required at schema v{stamped} are ABSENT — the ladder \
                 arms that create them were skipped, so the integrity controls this stamp \
                 implies are NOT in force. On a populated database this indicates relation \
                 LOSS (corruption / partial restore), not a fresh install: restore from a \
                 backup containing them. Set {env}=1 to \
                 make the migration refuse to stamp rather than warn.",
                missing.len(),
                env = crate::config::ENV_MIGRATION_REQUIRE_CORE_TABLES,
            );
            // COMPOSE, never overwrite: the dim-violation branch above may
            // already have set a note, and dropping an operator diagnostic to
            // make room for this one would be its own small data loss.
            note = Some(note.take().map_or_else(
                || core_note.clone(),
                |existing| format!("{existing} | {core_note}"),
            ));
        }
        Err(e) => {
            // A failed probe means the integrity claim is UNVERIFIED, which is
            // not the same as verified-good. Surface it rather than letting a
            // read failure read as a clean bill of health — but never downgrade
            // a Critical already raised above.
            facts.push((format!("{FACT_CORE_RELATIONS}_error"), e.to_string()));
            if severity == Severity::Info {
                severity = Severity::Warning;
            }
        }
    }

    // v1.0.0 #3553 — DURABILITY POSTURE. The compiled default is
    // `synchronous=NORMAL` (#1579 B7): under WAL that fsyncs per CHECKPOINT,
    // so a power loss can drop acknowledged commits — a `local-only` node
    // whose RPO must be DECLARED, not assumed (standard §0.1 / §0.2). Nothing
    // in the report named the level before this block, so a buyer running
    // defaults could not tell whether they were inside the envelope. The
    // live value is read on THIS connection: every open funnel (including
    // the read-only one `doctor` uses) applies the resolved level, so it is
    // the funnel's output and a disagreement is a funnel defect — never a
    // statement about a running daemon's connection (`PRAGMA synchronous`
    // is per-connection and not persisted). Severity: Info under `standard`
    // (`NORMAL` IS inside the envelope as `local-only`); Critical when the
    // hardened / certified posture is engaged and the level is below FULL.
    let resolved = crate::storage::resolved_synchronous();
    facts.push((
        FACT_SYNCHRONOUS_RESOLVED.into(),
        format!("{} ({})", resolved.level, resolved.source.as_str()),
    ));
    let certified_posture = crate::security_profile::is_asi_hard()
        || crate::enterprise_federation_posture::enterprise_federation_posture_required();
    match crate::storage::live_synchronous(conn) {
        Ok(live) => {
            facts.push((FACT_SYNCHRONOUS.into(), live.as_str().into()));
            facts.push((
                FACT_DURABILITY_CLASS.into(),
                format!(
                    "{} (fsync {})",
                    crate::storage::DURABILITY_CLASS_LOCAL_ONLY,
                    live.fsync_cadence()
                ),
            ));
            facts.push((
                FACT_RPO_ON_POWER_LOSS.into(),
                live.rpo_on_power_loss().into(),
            ));
            if let Some(escalation) =
                synchronous_escalation(live, resolved.level, certified_posture)
            {
                severity = Severity::Critical;
                append_note(&mut note, &escalation);
            }
        }
        Err(e) => {
            // Unobserved is NOT verified-good: surface it, but never
            // downgrade a Critical already raised above.
            facts.push((format!("{FACT_SYNCHRONOUS}_error"), e.to_string()));
            if severity == Severity::Info {
                severity = Severity::Warning;
            }
        }
    }

    // Wave-1 S1 / Wave-2 B3 — standalone default is plaintext at rest.
    // WARN so a small-business operator cannot miss it. Fail-closed boot
    // (passphrase on a non-sqlcipher binary) is the `open()` path.
    // ENCRYPT_AT_REST / `[encryption].at_rest` engages app-level ChaCha
    // and must AGREE with serve boot (healthy, not a refuse).
    let sqlcipher = crate::build_features::has_feature("sqlcipher");
    let encrypt_at_rest = crate::encryption::encryption_enabled(None);
    if !sqlcipher && !encrypt_at_rest {
        facts.push((
            "at_rest".into(),
            "plaintext (no sqlcipher; content encryption off)".into(),
        ));
        if severity == Severity::Info {
            severity = Severity::Warning;
        }
        let at_rest_note = "standalone is running unencrypted at rest. Build --features sqlcipher \
             and provide a passphrase (whole-DB), or set AI_MEMORY_ENCRYPT_AT_REST=1 / \
             [encryption].at_rest = true (content encryption), if this node holds secrets.";
        note = Some(note.take().map_or_else(
            || at_rest_note.to_string(),
            |existing| format!("{existing} | {at_rest_note}"),
        ));
    } else if sqlcipher {
        facts.push(("at_rest".into(), "sqlcipher".into()));
    } else {
        facts.push(("at_rest".into(), "ENCRYPT_AT_REST".into()));
    }

    ReportSection {
        name: "Storage".into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #2579 — COMPOSE a section note instead of replacing it.
///
/// A `ReportSection` has ONE note slot but a section can surface several
/// independent findings (the HNSW-cap advisory and the FTS-integrity verdict
/// both live in `Index`). A bare `note = Some(..)` silently erases whatever
/// an earlier probe reported — the second finding hides the first, and which
/// one survives depends on source order rather than on severity.
fn append_note(note: &mut Option<String>, extra: &str) {
    match note {
        Some(existing) => {
            existing.push_str(" | ");
            existing.push_str(extra);
        }
        None => *note = Some(extra.to_string()),
    }
}

/// FTS5 `'integrity-check'` is issued as an INSERT, so SQLite prepares
/// it as a writer. `doctor` opens `query_only` (#3434) and must not
/// run it — a Warning here would be a false "check could not complete"
/// on every healthy read-only report.
const FTS_INTEGRITY_READ_ONLY: &str =
    "not_observed (read-only; FTS integrity-check is a SQLite writer)";

fn pragma_is_query_only(conn: &rusqlite::Connection) -> bool {
    conn.pragma_query_value(None, "query_only", |row| row.get::<_, i64>(0))
        .map(|v| v != 0)
        .unwrap_or(false)
}

fn section_index(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    // HNSW size proxy: count of memories with an embedding (the in-memory
    // index is rebuilt from this on startup).
    let hnsw_size: i64 = conn
        .query_row(crate::SQL_COUNT_EMBEDDED_MEMORIES, [], |r| r.get(0))
        .unwrap_or(0);
    facts.push(("hnsw_size_estimate".into(), hnsw_size.to_string()));

    // Cold-start cost: rough estimate of the time to rebuild HNSW on
    // daemon restart, derived from the canonical-workload measured rate
    // (~50k inserts/sec). Surfaced as a sanity-check signal, not a budget.
    let cold_start_secs = (hnsw_size as f64) / 50_000.0;
    facts.push((
        "cold_start_rebuild_secs_estimate".into(),
        format!("{cold_start_secs:.2}"),
    ));

    // Eviction counter (P3). Until P3 wires the in-memory counter into a
    // queryable surface, render NOT_AVAILABLE without a severity bump.
    facts.push((
        "index_evictions_total".into(),
        "not_observed (pre-P3 surface)".into(),
    ));

    // P3-aware path: when MAX_ENTRIES (100_000) is approached, advise the
    // operator. This is a forward-leaning hint that becomes accurate once
    // P3 lands the counter.
    if hnsw_size >= 95_000 {
        severity = Severity::Warning;
        note = Some(format!(
            "HNSW is at {hnsw_size} embeddings, within 5% of the 100k MAX_ENTRIES cap; \
             P3 will start emitting eviction events"
        ));
    }

    // v1.0.0 #2579 — the FULL FTS5 integrity check, on the explicit
    // operator-invoked surface. `/health` used to run this on every probe,
    // which is O(corpus) and holds the WAL write lock; `doctor` is the verb
    // an operator reaches for on demand, and this section is already
    // corpus-proportional (the census aggregations below), so the cost is
    // the point rather than a surprise. The daemon runs the same check on a
    // paced background cadence and surfaces its cached verdict at
    // `/api/v1/health.fts_integrity`.
    //
    // Before this landed, `doctor` did NOT check the FTS index at all — so
    // making `/health` cheap without adding it here would have deleted the
    // codebase's only integrity signal (#2444: a control that reports
    // success while doing nothing is worse than no control).
    // The Corrupt-vs-Unavailable split is the SAME discipline the background
    // checker applies, and for the same reason: "the index disagrees with its
    // content" and "the check could not be completed" are different findings,
    // and reporting the second as the first manufactures a corruption alarm out
    // of (say) lock contention or a connection this process could not use.
    // The three dispositions differ in VALUE, severity and note — not in which
    // fact they report — so the key is written ONCE and the match yields the
    // value. Pushing the same fact in three arms would scatter the key across
    // three sites (the pm-v3.1 duplication the hardcoded-literal ratchet
    // blocks) for no gain.
    let fts_verdict = if pragma_is_query_only(conn) {
        FTS_INTEGRITY_READ_ONLY.to_string()
    } else {
        match crate::db::fts_integrity_check(conn) {
            Ok(()) => "verified (index agrees with the memories table)".to_string(),
            Err(e) => match crate::background::fts_integrity::classify_error(&e) {
                crate::background::fts_integrity::Outcome::Corrupt => {
                    severity = Severity::Critical;
                    append_note(
                        &mut note,
                        "the FTS5 index disagrees with the memories table — keyword recall will \
                         silently return FEWER rows than it should. The durable memory TEXT is \
                         intact; the index is derived and regenerable. Rebuild it with: \
                         sqlite3 <db> \"INSERT INTO memories_fts(memories_fts) VALUES('rebuild');\"",
                    );
                    format!("FAILED: {e}")
                }
                _ => {
                    // NOT a corruption verdict — do not escalate past Warning, and
                    // never downgrade a Critical some earlier probe already set.
                    if severity != Severity::Critical {
                        severity = Severity::Warning;
                    }
                    append_note(
                        &mut note,
                        "the FTS5 integrity check could not COMPLETE — this is NOT a corruption \
                         verdict and says nothing about whether the index agrees with the \
                         memories table. Re-run `ai-memory doctor` when the database is not \
                         under a concurrent write.",
                    );
                    format!("not verified (check could not complete): {e}")
                }
            },
        }
    };
    facts.push(("fts_index_integrity".into(), fts_verdict));

    ReportSection {
        name: "Index".into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #2167 §6 — embedding-space census (#2169 fleet-manageability
/// primitive). Renders the per-space `GROUP BY embedding_space` breakdown of
/// the embedded corpus so an operator sees whether recall is scoring a single
/// homogeneous space (healthy) or a heterogeneous mix (a same-dim model swap /
/// partial reembed / federation import), which recall gates out until
/// `ai-memory reembed` regenerates the vectors from the durable text.
///
/// `reembed_pending` = embedded rows whose space is NULL (unverified) or does
/// NOT equal the process-wide active space; a non-zero value under >1 distinct
/// space is a loud WARN naming the heal commands. When no active space is
/// resolved in the `doctor` process (it builds no embedder), the pending count
/// falls back to "distinct spaces > 1 OR any NULL" and the active space renders
/// as "not resolved (run under serve/mcp for the live gate)".
fn section_embedding_space_census_2167(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let active = crate::embeddings::active_embedding_space();
    facts.push((
        "active_space".into(),
        active
            .clone()
            .unwrap_or_else(|| "not resolved (run under serve/mcp for the live gate)".into()),
    ));
    facts.push((
        "strict_model_match".into(),
        crate::hnsw::strict_embed_model_match_enabled().to_string(),
    ));

    match db::distinct_embedding_spaces(conn, None) {
        Ok(census) => {
            let mut distinct_non_null = 0u64;
            let mut unverified = 0u64;
            let mut reembed_pending = 0u64;
            for (space, count) in &census {
                let label = space.clone().unwrap_or_else(|| "NULL (unverified)".into());
                facts.push((format!("space[{label}]"), count.to_string()));
                match space {
                    None => {
                        unverified = unverified.saturating_add(*count);
                        reembed_pending = reembed_pending.saturating_add(*count);
                    }
                    Some(s) => {
                        distinct_non_null += 1;
                        if active.as_deref().is_some_and(|a| a != s.as_str()) {
                            reembed_pending = reembed_pending.saturating_add(*count);
                        }
                    }
                }
            }
            facts.push((
                "distinct_non_null_spaces".into(),
                distinct_non_null.to_string(),
            ));
            facts.push(("unverified_rows".into(), unverified.to_string()));
            facts.push(("reembed_pending".into(), reembed_pending.to_string()));

            let heterogeneous = distinct_non_null > 1 || unverified > 0;
            if heterogeneous {
                severity = Severity::Warning;
                note = Some(format!(
                    "embedding-space census is HETEROGENEOUS ({distinct_non_null} distinct \
                     space(s) + {unverified} unverified row(s)); recall scores ONLY the active \
                     space and excludes the rest (degraded-not-wrong). Heal with \
                     `ai-memory reembed` (re-derive from text) or `ai-memory reembed \
                     --stamp-only` (attest already-active vectors)."
                ));
            }
        }
        Err(e) => {
            facts.push(("census_error".into(), e.to_string()));
        }
    }

    ReportSection {
        name: "Embedding Space Census (#2167)".into(),
        severity,
        facts,
        note,
    }
}

/// #1964 [P1][D14] — recall-completeness index-coverage reconciliation.
///
/// Reconciles what the recall INDEXES (FTS5 keyword, ANN semantic) cover
/// against the `memories` table and surfaces the coverage fractions
/// HONESTLY so a partially-indexed corpus is visible rather than silently
/// serving incomplete recall. ANN coverage below 100 % is EXPECTED
/// (keyword-tier / oversize rows never embed) → INFO with an honest note;
/// an FTS shortfall is a genuine index desync / tamper signal → WARN.
fn section_recall_index_coverage_1964(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    match crate::storage::index_coverage::recall_index_coverage(conn) {
        Ok(cov) => {
            facts.push((
                field_names::TOTAL_MEMORIES.into(),
                cov.total_rows.to_string(),
            ));
            facts.push(("ann_indexed_rows".into(), cov.ann_indexed_rows.to_string()));
            facts.push((
                "ann_coverage_fraction".into(),
                format!("{:.4}", cov.ann_coverage_fraction()),
            ));
            facts.push((
                "ann_unindexed_rows".into(),
                cov.ann_unindexed_rows().to_string(),
            ));
            match (cov.fts_indexed_rows, cov.fts_coverage_fraction()) {
                (Some(n), Some(frac)) => {
                    facts.push(("fts_indexed_rows".into(), n.to_string()));
                    facts.push(("fts_coverage_fraction".into(), format!("{frac:.4}")));
                }
                _ => {
                    facts.push(("fts_indexed_rows".into(), "not_observable".into()));
                }
            }

            // ANN < 100% is legitimate — semantic recall simply cannot reach
            // the un-embedded rows; surface it honestly without alarming.
            if cov.ann_unindexed_rows() > 0 {
                note = Some(format!(
                    "{} of {} rows are NOT vector-indexed — semantic recall cannot reach them \
                     (keyword recall still can)",
                    cov.ann_unindexed_rows(),
                    cov.total_rows
                ));
            }
            // FTS < 100% means rows are missing from keyword recall — a real
            // index desync / tamper signal.
            if !cov.fts_fully_covered() {
                severity = Severity::Warning;
                let missing = cov.fts_unindexed_rows().unwrap_or(0);
                note = Some(format!(
                    "{missing} of {} rows are MISSING from the FTS index — keyword recall silently \
                     skips them (index desync/tamper)",
                    cov.total_rows
                ));
            }
        }
        Err(e) => {
            severity = Severity::Warning;
            facts.push(("coverage_error".into(), e.to_string()));
        }
    }

    ReportSection {
        name: "Recall Index Coverage (#1964)".into(),
        severity,
        facts,
        note,
    }
}

/// #1965 [P1] — corpus-lifecycle EXPIRE / EVICT / DISTILL pressure.
///
/// Surfaces the bounded-growth pressure the three-transition contract
/// (`docs/corpus-lifecycle.md`) governs, so unbounded-corpus-by-default is
/// visible: the EXPIRE backlog (rows past TTL awaiting the next gc sweep),
/// the largest-namespace live corpus bytes (the EVICT / byte-cap pressure
/// indicator), and the DISTILL driver (curator consolidation). The
/// transition slugs come from [`crate::storage::lifecycle::LifecycleTransition`].
fn section_corpus_lifecycle_1965(conn: &rusqlite::Connection) -> ReportSection {
    use crate::storage::lifecycle::LifecycleTransition;

    let mut facts = Vec::new();
    let mut note: Option<String> = None;
    let now = chrono::Utc::now().to_rfc3339();

    // EXPIRE pressure — rows whose TTL has elapsed but gc has not yet reaped
    // (mirrors the `gc` predicate `expires_at IS NOT NULL AND expires_at < now`).
    let expire_backlog: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories WHERE expires_at IS NOT NULL AND expires_at < ?1",
            [now.as_str()],
            |r| r.get(0),
        )
        .unwrap_or(0);
    facts.push((
        format!("{}_backlog", LifecycleTransition::Expire.as_str()),
        expire_backlog.to_string(),
    ));

    // EVICT pressure indicator — the largest namespace's live corpus bytes
    // (the `size_gc` byte metric). The byte cap is not operator-exposed by
    // default, so this is a growth signal, not an eviction-eligibility count.
    let largest: Option<(String, i64)> = conn
        .query_row(
            "SELECT namespace, \
             SUM(length(title) + length(content) + length(metadata)) AS bytes \
             FROM memories GROUP BY namespace ORDER BY bytes DESC LIMIT 1",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .ok();
    if let Some((ns, bytes)) = largest {
        facts.push((
            format!("{}_largest_namespace", LifecycleTransition::Evict.as_str()),
            ns,
        ));
        facts.push((
            format!(
                "{}_largest_namespace_bytes",
                LifecycleTransition::Evict.as_str()
            ),
            bytes.to_string(),
        ));
    }

    // DISTILL is curator-driven (consolidation) and needs embedding
    // comparison; it is not measured at the DB level here.
    facts.push((
        format!("{}_driver", LifecycleTransition::Distill.as_str()),
        "curator_consolidation".into(),
    ));

    if expire_backlog > 0 {
        note = Some(format!(
            "{expire_backlog} rows past TTL awaiting the next gc sweep (EXPIRE) — \
             see docs/corpus-lifecycle.md"
        ));
    }

    ReportSection {
        name: "Corpus Lifecycle (#1965)".into(),
        severity: Severity::Info,
        facts,
        note,
    }
}

fn section_recall_local() -> ReportSection {
    // Without P3's rolling window, the local doctor can only report the
    // tier configuration that *would* drive recall today. The remote
    // doctor (--remote) gets the live `recall_mode_active` from the v2
    // capabilities endpoint when P1 lands.
    ReportSection {
        name: "Recall".into(),
        severity: Severity::Info,
        facts: vec![
            (
                "recall_mode_distribution".into(),
                NOT_OBSERVED_PRE_P3.into(),
            ),
            (
                "reranker_used_distribution".into(),
                NOT_OBSERVED_PRE_P3.into(),
            ),
            (
                "hint".into(),
                "use --remote to read the live capabilities endpoint".into(),
            ),
        ],
        note: None,
    }
}

fn section_governance(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    // v0.7.0 K3 — surface the active permissions.mode + per-mode
    // decision counts so operators can verify the gate is wired and
    // observe drift between advertised and enforced policy.
    let mode = crate::config::active_permissions_mode();
    facts.push(("permissions_mode".into(), mode.as_str().to_string()));
    let counts = crate::config::permissions_decision_counts();
    facts.push(("decisions::enforce".into(), counts.enforce.to_string()));
    facts.push(("decisions::advisory".into(), counts.advisory.to_string()));
    facts.push(("decisions::off".into(), counts.off.to_string()));

    // v0.9.0 G10.1 (#1827) — capability-token posture: master switch +
    // issuer-allowlist size, so an operator can see at a glance whether
    // the macaroon grant layer is live and how many issuers can mint.
    let cap = crate::config::active_capability_config();
    facts.push(("capabilities_enabled".into(), cap.enabled.to_string()));
    facts.push(("capability_issuers".into(), cap.issuer_count().to_string()));

    // #4715 — surface a coverage read fault instead of reporting 0/0.
    // The fault is reported as `unreadable`, never a healthy-looking 0 (ERRORS-19).
    let coverage = match db::doctor_governance_coverage(conn) {
        Ok(c) => Some(c),
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("governance_coverage_error".into(), format!("{e:#}")));
            append_note(
                &mut note,
                "the namespace governance coverage could not be read (#4715)",
            );
            None
        }
    };
    let count_fact = |n: Option<usize>| {
        n.map_or_else(
            || over_depth_4715::UNREADABLE.to_string(),
            |n| n.to_string(),
        )
    };
    facts.push((
        "namespaces_with_policy".into(),
        count_fact(coverage.map(|c| c.0)),
    ));
    facts.push((
        "namespaces_without_policy".into(),
        count_fact(coverage.map(|c| c.1)),
    ));
    let without = coverage.map_or(0, |c| c.1);

    // v1.0.0 fail-open remediation — the OPT-IN strict admission posture
    // (`AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE`). Reported right
    // beside `namespaces_without_policy` because the two together ARE the
    // blast radius: with the posture engaged under `mode = enforce`, a
    // `store`/`delete`/`promote` into any of those namespaces is refused.
    // Default OFF; flipping that default is deferred to #3125.
    let strict_admission = crate::governance::require_governed_namespace();
    facts.push((
        "require_governed_namespace".into(),
        strict_admission.to_string(),
    ));
    if strict_admission && mode == crate::config::PermissionsMode::Enforce && without > 0 {
        if !matches!(severity, Severity::Critical) {
            severity = Severity::Warning;
        }
        append_note(
            &mut note,
            &format!(
                "strict admission posture is engaged under mode=enforce and {without} namespace(s) \
                 resolve no governance policy — writes into them are refused. Declare a \
                 substrate-wide default on the '*' namespace, or unset \
                 {}.",
                crate::governance::ENV_REQUIRE_GOVERNED_NAMESPACE,
            ),
        );
    }

    // #4715 — a read fault is a Critical finding, never an empty histogram.
    let dist = match db::doctor_governance_depth_distribution(conn) {
        Ok(d) => Some(d),
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("inheritance_depth_error".into(), format!("{e:#}")));
            append_note(
                &mut note,
                "the namespace inheritance depth histogram could not be read (#4715)",
            );
            None
        }
    };
    over_depth_4715::apply(
        db::doctor_over_depth_chains(conn),
        &mut facts,
        &mut severity,
        &mut note,
    );
    let depth_summary = dist.map(|dist| {
        dist.iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .map(|(d, n)| format!("d{d}={n}"))
            .collect::<Vec<_>>()
            .join(",")
    });
    facts.push((
        "inheritance_depth".into(),
        match depth_summary {
            None => over_depth_4715::UNREADABLE.into(),
            Some(summary) if summary.is_empty() => "empty".into(),
            Some(summary) => summary,
        },
    ));

    match db::doctor_oldest_pending_age_secs(conn) {
        Ok(Some(age)) => {
            facts.push(("oldest_pending_age_secs".into(), age.to_string()));
            if age > crate::SECS_PER_DAY {
                severity = Severity::Critical;
                // Fable HIGH (#3133): compose, do not overwrite the
                // strict-admission warning that may already occupy `note`.
                append_note(
                    &mut note,
                    &format!(
                        "oldest pending action is {age}s old (>{} threshold = 24h)",
                        crate::SECS_PER_DAY,
                    ),
                );
            }
        }
        Ok(None) => {
            facts.push(("oldest_pending_age_secs".into(), "queue_empty".into()));
        }
        Err(e) => {
            facts.push(("pending_query_error".into(), e.to_string()));
        }
    }

    let pending_count = db::count_pending_actions_by_status(conn, "pending").unwrap_or(0);
    facts.push(("pending_actions_total".into(), pending_count.to_string()));

    // #4345 — `approved` rows with no execution marker: an approval whose
    // effect cannot be proven landed (legacy rows, failed local executes).
    match crate::storage::count_approved_without_effect_marker(conn) {
        Ok(n) => {
            facts.push(("approved_without_marker".into(), n.to_string()));
            if let Some(warn) = super::doctor_effect_marker_4345::warning_note(n) {
                if severity == Severity::Info {
                    severity = Severity::Warning;
                }
                append_note(&mut note, &warn);
            }
        }
        Err(e) => facts.push(("approved_without_marker_error".into(), e.to_string())),
    }

    // v1.0.0 #3430 — the REAL agent-action rule posture. `enabled = 1`
    // is NOT the enforcement state: once an operator pubkey is resolved
    // the L1-6 load gate silently drops every enabled row that is not
    // operator-signed, or whose signature no longer verifies over the
    // row's canonical bytes (the `install-defaults` raw-UPDATE shape,
    // which left the documented seed ceremony with four rules reported
    // active and enforcing nothing). Doctor reports what the ENGINE
    // does, derived from the same predicate.
    let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
    facts.push((
        "l1_6_attest_active".into(),
        operator_pubkey.is_some().to_string(),
    ));
    match crate::governance::rules_store::list(conn) {
        Ok(rules) => {
            let enabled: Vec<_> = rules.iter().filter(|r| r.enabled).collect();
            let inert: Vec<String> = enabled
                .iter()
                .filter_map(|r| {
                    let state = crate::governance::rules_store::enforcement_state(
                        r,
                        operator_pubkey.as_ref(),
                    );
                    (!state.is_enforced()).then(|| format!("{}({})", r.id, state.as_str()))
                })
                .collect();
            facts.push(("rules_total".into(), rules.len().to_string()));
            facts.push(("rules_enabled".into(), enabled.len().to_string()));
            facts.push((
                "rules_enforced".into(),
                (enabled.len() - inert.len()).to_string(),
            ));
            if inert.is_empty() {
                facts.push(("rules_enabled_but_inert".into(), "none".into()));
            } else {
                facts.push(("rules_enabled_but_inert".into(), inert.join(",")));
                if !matches!(severity, Severity::Critical) {
                    severity = Severity::Warning;
                }
                append_note(
                    &mut note,
                    &format!(
                        "{} agent-action rule(s) are enabled but the L1-6 load gate DROPS them \
                         — they enforce nothing ({}). Re-sign with \
                         `ai-memory rules sign-seed --key <path>` (or re-run \
                         `ai-memory governance install-defaults`, which now re-signs the \
                         post-state) using the key whose public half this node resolves.",
                        inert.len(),
                        inert.join(", "),
                    ),
                );
            }
        }
        Err(e) => {
            facts.push(("rules_query_error".into(), e.to_string()));
        }
    }

    // v0.9.0 §25.3 S4 (F-41, #1853) — surface the monotonic policy
    // version + the ADVISORY digest-reconciliation check. A drift (live
    // enabled-rule digest != the digest committed by the last signed
    // `governance.policy_version_advanced` event) means a rule was
    // mutated outside the signed path. In v0.9 this is advisory ONLY —
    // it is reported here but never fails the daemon; fail-closed refusal
    // is the v1.0 cross-node gate.
    if let Ok(pv) = crate::governance::policy_version::current_policy_version(conn) {
        facts.push(("policy_version_seq".into(), pv.seq.to_string()));
        facts.push(("policy_digest".into(), pv.digest_hex()));
    }
    match crate::governance::policy_version::verify_policy_digest_advisory(conn) {
        Ok(true) => {
            facts.push(("policy_digest_reconciled".into(), "true".into()));
        }
        Ok(false) => {
            facts.push(("policy_digest_reconciled".into(), "false (advisory)".into()));
            if !matches!(severity, Severity::Critical) {
                severity = Severity::Warning;
            }
            append_note(
                &mut note,
                "governance policy digest drifted from the last signed policy \
                 advance (advisory in v0.9; a rule was likely mutated outside the \
                 signed path)",
            );
        }
        Err(_) => {}
    }

    ReportSection {
        name: "Governance".into(),
        severity,
        facts,
        note,
    }
}

fn section_sync(conn: &rusqlite::Connection) -> ReportSection {
    section_sync_at(conn, chrono::Utc::now())
}

/// #3655 — what the doctor concluded about one peer's reachability.
enum ReachVerdict {
    /// The last answered pull is inside the #3654 window.
    Reachable,
    /// The last answered pull is older than the window (seconds given).
    Stale { window_secs: i64 },
    /// No contact or no cadence was recorded: nothing can be concluded.
    Unknown,
}

/// #3655 — a peer's reachability verdict plus its rendered label
/// (`reachable` or `unknown:<#3654 reason>`).
struct PeerReach {
    label: String,
    verdict: ReachVerdict,
}

/// #3655 — apply the ONE reachability definition the live daemon uses
/// (`federation::freshness::reachability`, #3654) to the durable contact
/// stamp: a pull observation older than
/// `REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS` × the recorded cadence no
/// longer says anything about the peer. The offline doctor has the stamp and
/// the cadence, not the in-process failure streak, so its "stale" is the
/// registry's `pull_observation_stale` and its "no contact" is the
/// registry's `no_pull_observation` — same reason strings, same window.
fn peer_reachability(peer: &db::SyncPeerWatermark) -> PeerReach {
    use crate::federation::freshness::{
        REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS, UNKNOWN_NO_CATCHUP_LOOP,
        UNKNOWN_NO_PULL_OBSERVATION, UNKNOWN_PULL_OBSERVATION_STALE,
    };
    let Some(contact_age) = peer.contact_age_secs else {
        return PeerReach {
            label: format!("unknown:{UNKNOWN_NO_PULL_OBSERVATION}"),
            verdict: ReachVerdict::Unknown,
        };
    };
    let Some(cadence) = peer.catchup_interval_secs else {
        return PeerReach {
            label: format!("unknown:{UNKNOWN_NO_CATCHUP_LOOP}"),
            verdict: ReachVerdict::Unknown,
        };
    };
    let window_secs = i64::try_from(
        cadence.saturating_mul(u64::from(REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS)),
    )
    .unwrap_or(i64::MAX);
    if contact_age > window_secs {
        PeerReach {
            label: format!("unknown:{UNKNOWN_PULL_OBSERVATION_STALE}"),
            verdict: ReachVerdict::Stale { window_secs },
        }
    } else {
        PeerReach {
            label: REACHABLE.to_string(),
            verdict: ReachVerdict::Reachable,
        }
    }
}

/// v1.0.0 #3655 — the Sync section, aged against an explicit probe time.
///
/// Four states, kept distinct because each is a different operator action:
/// - **unreadable** (`sync_state` cannot be queried) → **Critical**. The
///   pre-#3655 section turned this into `peer_count = 0` and called the node
///   a singleton.
/// - **empty** (no rows) → **N/A**, the single-node case.
/// - **invalid** rows (NULL / non-RFC 3339 cursors) → **Warning**, counted
///   and named; never silently skipped.
/// - **valid** rows → each cursor is aged against `now`. Reachability uses
///   the ONE definition the live daemon uses (#3654): a peer whose last
///   ANSWERED pull (`sync_peer_contact`, stamped even on an empty window) is
///   older than `REACHABILITY_STALE_AFTER_CATCHUP_INTERVALS` × its recorded
///   catch-up cadence is `unknown:pull_observation_stale` → **Critical** (the
///   "equal but old" case the old `|seen - pulled|` skew could never see); a
///   row with no recorded contact or cadence is `unknown:<reason>` →
///   **Warning** (absent is not zero, and not stale either); a peer whose
///   data is stamped further into this node's future than the daemon's own
///   pull-cursor bound is **Critical** (clocks disagree; its cursors will be
///   refused). A quiet peer — old data watermark, recent contact — is
///   **Info**: that is what an empty window looks like.
fn section_sync_at(
    conn: &rusqlite::Connection,
    now: chrono::DateTime<chrono::Utc>,
) -> ReportSection {
    use crate::daemon_runtime::PULL_CURSOR_FUTURE_SKEW_SECS;

    let mut facts: Vec<(String, String)> = vec![(FACT_PROBED_AT.into(), now.to_rfc3339())];
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let watermarks = match db::doctor_sync_peer_watermarks(conn, now) {
        Ok(w) => w,
        Err(e) => {
            facts.push(("sync_state".into(), SYNC_STATE_UNREADABLE.into()));
            facts.push(("sync_query_error".into(), e.to_string()));
            return ReportSection {
                name: "Sync".into(),
                severity: Severity::Critical,
                facts,
                note: Some(
                    "the sync_state table could not be read — peer health is UNKNOWN; this is \
                     not a single-node deployment until the table can be read"
                        .into(),
                ),
            };
        }
    };

    facts.push((FACT_PEER_COUNT.into(), watermarks.row_count().to_string()));
    if watermarks.row_count() == 0 {
        facts.push((
            FACT_MAX_SKEW_SECS.into(),
            format!("{NOT_OBSERVED} (no peers registered)"),
        ));
        return ReportSection {
            name: "Sync".into(),
            severity: Severity::NotAvailable,
            facts,
            note: Some("no sync_state rows — single-node deployment or T3+ not yet enabled".into()),
        };
    }

    facts.push((
        FACT_INVALID_ROWS.into(),
        watermarks.invalid.len().to_string(),
    ));
    for (label, reason) in &watermarks.invalid {
        facts.push((
            format!("{PEER_FACT_PREFIX}{label}::{PEER_FACT_INVALID}"),
            reason.clone(),
        ));
    }
    if !watermarks.invalid.is_empty() {
        severity = Severity::Warning;
        append_note(
            &mut note,
            &format!(
                "{} sync_state row(s) have cursors that cannot be read — they are not \
                 counted as healthy peers",
                watermarks.invalid.len()
            ),
        );
    }

    let mut stale_peers = 0usize;
    let mut unknown_peers = 0usize;
    let mut max_contact: Option<i64> = None;
    let mut max_advanced: Option<i64> = None;
    let mut max_data: Option<i64> = None;
    let mut max_lead_abs: Option<i64> = None;
    for peer in &watermarks.peers {
        let key = |suffix: &str| {
            format!(
                "{PEER_FACT_PREFIX}{}/{}::{suffix}",
                peer.agent_id, peer.peer_id
            )
        };
        let reach = peer_reachability(peer);
        facts.push((key(PEER_FACT_REACHABILITY), reach.label.clone()));
        facts.push((
            key(PEER_FACT_CONTACT_AGE),
            peer.contact_age_secs
                .map_or_else(|| NOT_OBSERVED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_CATCHUP_INTERVAL),
            peer.catchup_interval_secs
                .map_or_else(|| NOT_OBSERVED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_ADVANCED_AGE),
            peer.advanced_age_secs
                .map_or_else(|| PEER_NEVER_PULLED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_DATA_AGE),
            peer.data_age_secs
                .map_or_else(|| PEER_NEVER_PULLED.to_string(), |a| a.to_string()),
        ));
        match reach.verdict {
            ReachVerdict::Reachable => {}
            ReachVerdict::Stale { window_secs } => {
                stale_peers = stale_peers.saturating_add(1);
                severity = Severity::Critical;
                append_note(
                    &mut note,
                    &format!(
                        "peer {} last answered a pull {}s ago, beyond the {window_secs}s \
                         reachability window (3 × its {}s catch-up cadence, the same rule the \
                         live daemon applies) — reachability unknown; the mesh is not \
                         converging through this node",
                        peer.peer_id,
                        peer.contact_age_secs.unwrap_or_default(),
                        peer.catchup_interval_secs.unwrap_or_default(),
                    ),
                );
            }
            ReachVerdict::Unknown => {
                unknown_peers = unknown_peers.saturating_add(1);
                if severity != Severity::Critical {
                    severity = Severity::Warning;
                }
                append_note(
                    &mut note,
                    &format!(
                        "peer {} has no recorded contact ({}) — it is neither healthy nor \
                         stale: the sync daemon has not answered a pull for it since this \
                         database gained contact tracking, or is not running",
                        peer.peer_id, reach.label
                    ),
                );
            }
        }
        if let Some(c) = peer.contact_age_secs {
            max_contact = Some(max_contact.map_or(c, |m| m.max(c)));
        }
        facts.push((
            key(PEER_FACT_PUSHED_AGE),
            peer.pushed_age_secs
                .map_or_else(|| PEER_NEVER_PUSHED.to_string(), |a| a.to_string()),
        ));
        facts.push((
            key(PEER_FACT_CLOCK_LEAD),
            peer.clock_lead_secs
                .map_or_else(|| PEER_NEVER_PULLED.to_string(), |a| a.to_string()),
        ));
        if let Some(adv) = peer.advanced_age_secs {
            max_advanced = Some(max_advanced.map_or(adv, |m| m.max(adv)));
        }
        if let Some(dat) = peer.data_age_secs {
            max_data = Some(max_data.map_or(dat, |m| m.max(dat)));
        }
        if let Some(lead) = peer.clock_lead_secs {
            let lead_abs = lead.saturating_abs();
            max_lead_abs = Some(max_lead_abs.map_or(lead_abs, |m| m.max(lead_abs)));
            if lead > PULL_CURSOR_FUTURE_SKEW_SECS {
                severity = Severity::Critical;
                append_note(
                    &mut note,
                    &format!(
                        "peer {} stamps data {lead}s ahead of this clock \
                         (>{PULL_CURSOR_FUTURE_SKEW_SECS}s pull-cursor bound) — clocks disagree \
                         and its cursors will be refused",
                        peer.peer_id
                    ),
                );
            }
        }
    }
    facts.push((FACT_STALE_PEERS.into(), stale_peers.to_string()));
    facts.push((FACT_UNKNOWN_PEERS.into(), unknown_peers.to_string()));
    // Summary ages are MEASURED maxima over valid rows; with no valid row
    // (or no recorded contact) there is nothing to summarise and the facts
    // say so.
    let render_max = |m: Option<i64>| m.map_or_else(|| NOT_OBSERVED.to_string(), |v| v.to_string());
    facts.push((FACT_MAX_CONTACT_AGE_SECS.into(), render_max(max_contact)));
    facts.push((FACT_MAX_ADVANCED_AGE_SECS.into(), render_max(max_advanced)));
    facts.push((FACT_MAX_DATA_AGE_SECS.into(), render_max(max_data)));
    // Kept for existing consumers: the largest |seen - pulled| over valid
    // rows. It no longer drives severity — see `clock_lead_secs`.
    facts.push((FACT_MAX_SKEW_SECS.into(), render_max(max_lead_abs)));

    ReportSection {
        name: "Sync".into(),
        severity,
        facts,
        note,
    }
}

fn section_webhook(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let sub_count = db::count_subscriptions(conn).unwrap_or(0);
    facts.push(("subscription_count".into(), sub_count.to_string()));

    let (dispatched, failed) = db::doctor_webhook_delivery_totals(conn).unwrap_or((0, 0));
    facts.push(("dispatched_total".into(), dispatched.to_string()));
    facts.push(("failed_total".into(), failed.to_string()));

    if dispatched > 0 {
        let success_rate = ((dispatched.saturating_sub(failed)) as f64 / dispatched as f64) * 100.0;
        facts.push(("success_rate_pct".into(), format!("{success_rate:.2}")));
        // 95% lifetime success threshold. P5 will refine this to a
        // rolling-1h window when the dispatch table grows a timestamp
        // log; for now we use the lifetime totals already present in
        // `subscriptions.dispatch_count` / `failure_count`.
        if success_rate < 95.0 {
            severity = Severity::Warning;
            note = Some(format!(
                "lifetime delivery success {success_rate:.2}% < 95% threshold"
            ));
        }
    } else {
        facts.push(("success_rate_pct".into(), "no_deliveries_yet".into()));
    }

    // #3659 — the persisted delivery history is only as good as the status
    // transitions that reached it. A row still `pending` past the settle
    // window is a delivery whose ack/failed UPDATE was lost (or never
    // attempted), so the totals above are known to be incomplete. Measured
    // from the table; the live per-stage failure counters are on the
    // daemon's /health `webhook_audit_delivery` and /metrics.
    let cutoff = (chrono::Utc::now() - chrono::Duration::seconds(db::WEBHOOK_AUDIT_SETTLE_SECS))
        .to_rfc3339();
    match db::doctor_webhook_audit_pending(conn, &cutoff) {
        Ok((pending, stale)) => {
            facts.push(("audit_rows_pending".into(), pending.to_string()));
            facts.push(("audit_rows_pending_stale".into(), stale.to_string()));
            if stale > 0 {
                severity = Severity::Warning;
                let msg = format!(
                    "{stale} delivery audit row(s) still `pending` after {} s: their \
                     ack/failed status update never landed, so dispatched/failed totals \
                     understate reality (#3659)",
                    db::WEBHOOK_AUDIT_SETTLE_SECS
                );
                note = Some(match note.take() {
                    Some(prev) => format!("{prev}; {msg}"),
                    None => msg,
                });
            }
        }
        Err(e) => {
            facts.push(("audit_rows_pending".into(), format!("unavailable ({e})")));
        }
    }

    ReportSection {
        name: "Webhook".into(),
        severity,
        facts,
        note,
    }
}

fn section_capabilities_local() -> ReportSection {
    // The local doctor doesn't construct a TierConfig (would require
    // loading user config). Surface the capability state via the remote
    // mode against `--remote http://localhost:9077` instead. This local
    // section just documents the gap.
    ReportSection {
        name: "Capabilities".into(),
        severity: Severity::NotAvailable,
        facts: vec![(
            field_names::CAPABILITIES.into(),
            "use --remote <url> to query the live capabilities endpoint".into(),
        )],
        note: None,
    }
}

/// v0.7.x (#1146) — LLM reachability probe.
///
/// Resolves the canonical LLM configuration via
/// [`crate::config::AppConfig::resolve_llm`] (the same path used by
/// MCP, HTTP daemon, atomise, curator, and the boot banner) and
/// fires a lightweight HTTP probe at the resolved `base_url`. Maps
/// the response to a Severity per the #1146 spec:
///
/// | Status   | HTTP outcomes                          |
/// |----------|----------------------------------------|
/// | INFO     | 200 (vendor reachable + auth OK)       |
/// | WARN     | 401 / 403 (auth issue; URL reachable)  |
/// | WARN     | 429 (rate-limited; reachable)          |
/// | WARN     | 5xx (vendor outage; reachable)         |
/// | CRIT     | 4xx other (likely wrong base_url)      |
/// | CRIT     | network/DNS/connect-refused/TLS error  |
///
/// Probe endpoint per backend:
/// - `ollama` → `GET <base_url>/api/tags` (no auth)
/// - any OpenAI-compatible → `GET <base_url>/models` (Bearer auth)
///
/// The section's `facts` carry the resolver's full provenance
/// (`backend`, `model`, `base_url`, `config_source`, `key_source`)
/// plus the HTTP status code + observed latency, so operators can
/// see WHERE the wiring came from and WHY the probe lands where it
/// does.
///
/// `audit_db` is the store a refused probe records its signed refusal in
/// (#4122 parity with boot and `reembed`); `None` records nothing.
fn section_llm_reachability_1146(audit_db: Option<&Path>) -> ReportSection {
    let app_config = crate::config::AppConfig::load();
    let resolved = app_config.resolve_llm(None, None, None);
    section_llm_reachability_from_resolved(&resolved, audit_db)
}

/// #4121 — timeout for each inference reachability probe.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// #4121 — the section a reachability probe returns when the
/// inference-egress posture refused its target. Nothing was sent: the
/// admission ran before any client existed. With an `audit_db` the refusal
/// is recorded through
/// [`crate::egress::refuse_inference_egress_audited_existing`]: the same
/// signed row boot and `reembed` append (#4122), on the existing file only
/// (no create, no migration, refused on a schema stamp ahead of or behind
/// the binary, #9175 D-M1); the row carries a hash of the target, never the
/// URL. When the row could not be appended, the exact NOT-recorded line is
/// appended to the note, because doctor installs no tracing subscriber
/// (#9175 D-L2).
fn probe_refused_section(
    name: &str,
    noun: &str,
    mut facts: Vec<(String, String)>,
    base_url: &str,
    mode: crate::egress::InferenceEgressMode,
    reason: String,
    audit: (crate::egress::EgressClass, Option<&Path>),
) -> ReportSection {
    let unrecorded = match audit {
        (class, Some(db)) => {
            crate::egress::refuse_inference_egress_audited_existing(db, class, base_url, &reason)
        }
        (_, None) => None,
    };
    let mut note = format!(
        "probe NOT sent (#4121): inference-plane egress refused the {noun} target {} under \
         {}={}; no connection was opened and no API key left the process. {reason}",
        crate::url_display::url_origin(base_url),
        crate::egress::ENV_INFERENCE_EGRESS,
        mode.as_str(),
    );
    if let Some(line) = unrecorded {
        note.push(' ');
        note.push_str(&line);
    }
    facts.push(("inference_egress".into(), reason));
    facts.push(("inference_egress_mode".into(), mode.as_str().to_string()));
    ReportSection {
        name: name.into(),
        severity: Severity::Warning,
        facts,
        note: Some(note),
    }
}

fn section_llm_reachability_from_resolved(
    resolved: &crate::config::ResolvedLlm,
    audit_db: Option<&Path>,
) -> ReportSection {
    use crate::config::{ConfigSource, KeySource};

    let mut facts = vec![
        ("backend".into(), resolved.backend.clone()),
        ("model".into(), resolved.model.clone()),
        // #3667/#3711 — a doctor fact is a sink (text, --json, pasted reports):
        // the endpoint an operator needs is the origin; the userinfo/query a
        // base URL routinely carries is the credential.
        (
            "base_url".into(),
            crate::url_display::url_origin(&resolved.base_url),
        ),
        ("config_source".into(), resolved.source.as_str().to_string()),
        (
            field_names::KEY_SOURCE.into(),
            resolved.api_key_source.as_str().to_string(),
        ),
    ];

    // #3811/#3860: enforce the same selector gate as both LLM builders
    // before any credential or request is attached, even when the operator
    // supplied an explicit URL (#4121: the client itself comes from the
    // inference-egress admission funnel below).
    if !crate::config::is_recognized_llm_backend(&resolved.backend) {
        return ReportSection {
            name: SECTION_LLM_REACHABILITY.into(),
            severity: Severity::Critical,
            facts,
            note: Some(
                crate::config::unrecognized_llm_backend_error(&resolved.backend).to_string(),
            ),
        };
    }
    if resolved.base_url.trim().is_empty() {
        return ReportSection {
            name: SECTION_LLM_REACHABILITY.into(),
            severity: Severity::Critical,
            facts,
            note: Some(
                "LLM backend has no default URL; configure [llm].base_url before probing".into(),
            ),
        };
    }

    // If the key resolution surfaced an error during resolve (file
    // perms / missing env / etc.), call it out — but still try the
    // probe so the operator sees if the URL is at least reachable.
    if let KeySource::Error(reason) = &resolved.api_key_source {
        facts.push(("key_error".into(), reason.clone()));
    }

    // Compiled-default — operator has no LLM configuration anywhere
    // (a fresh install or a keyword-tier-only deployment). This is a
    // legitimate state, not a misconfiguration: emit INFO with a
    // pointer at how to enable LLM features rather than WARN (which
    // would break the "fresh-DB doctor report = all INFO" invariant
    // pinned by `tests/doctor_cli.rs::doctor_reports_clean_on_fresh_db`).
    if matches!(resolved.source, ConfigSource::CompiledDefault) {
        return ReportSection {
            name: SECTION_LLM_REACHABILITY.into(),
            severity: Severity::Info,
            facts,
            note: Some(
                "no operator LLM configuration found (CLI / env / [llm] section / \
                 legacy flat fields all absent); LLM-powered features will be \
                 inactive. To enable, set AI_MEMORY_LLM_BACKEND in the process \
                 env or write a [llm] section in config.toml. See \
                 docs/CONFIG_SCHEMA.md for the canonical schema."
                    .into(),
            ),
        };
    }

    // Build the probe URL.
    let (probe_url, bearer) = if resolved.is_ollama_native() {
        (crate::llm::ollama_tags_url(&resolved.base_url), None)
    } else {
        (
            format!("{}/models", resolved.base_url),
            resolved.api_key().map(str::to_string),
        )
    };
    facts.push((
        "probe_url".into(),
        crate::url_display::url_origin_and_path(&probe_url),
    ));

    let started = std::time::Instant::now();
    // #4121 — admission and the endpoint pin run BEFORE the client exists:
    // a refused posture opens no connection and attaches no key.
    let client = match crate::egress::admitted_blocking_client(
        crate::egress::EgressClass::InferenceLlm,
        &resolved.base_url,
        PROBE_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(crate::egress::AdmittedClientError::Refused { mode, reason }) => {
            return probe_refused_section(
                SECTION_LLM_REACHABILITY,
                "LLM",
                facts,
                &resolved.base_url,
                mode,
                reason,
                (crate::egress::EgressClass::InferenceLlm, audit_db),
            );
        }
        Err(crate::egress::AdmittedClientError::Build(e)) => {
            facts.push((
                "error".into(),
                format!("{MSG_HTTP_CLIENT_BUILD_FAILED}: {e}"),
            ));
            return ReportSection {
                name: SECTION_LLM_REACHABILITY.into(),
                severity: Severity::Critical,
                facts,
                note: Some("could not build HTTP client for probe".into()),
            };
        }
    };

    let mut req = client.get(&probe_url);
    if let Some(k) = bearer {
        req = req.bearer_auth(k);
    }

    let (severity, note) = match req.send() {
        Ok(resp) => {
            let status = resp.status();
            let elapsed_ms = started.elapsed().as_millis();
            facts.push(("http_status".into(), status.as_u16().to_string()));
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));

            if status.is_success() {
                (Severity::Info, None)
            } else if status.as_u16() == 401 || status.as_u16() == 403 {
                (
                    Severity::Warning,
                    Some(format!(
                        "auth failed (status {}); URL is reachable but the \
                         resolved API key was rejected — check [llm].api_key_env / \
                         [llm].api_key_file / process env",
                        status.as_u16()
                    )),
                )
            } else if status.as_u16() == 429 {
                (
                    Severity::Warning,
                    Some("rate-limited (status 429); vendor reachable but throttling".into()),
                )
            } else if status.is_server_error() {
                (
                    Severity::Warning,
                    Some(format!(
                        "vendor 5xx (status {}); reachable but currently degraded",
                        status.as_u16()
                    )),
                )
            } else {
                (
                    Severity::Critical,
                    Some(format!(
                        "unexpected status {} from {} — verify base_url + endpoint shape",
                        status.as_u16(),
                        crate::url_display::url_origin_and_path(&probe_url)
                    )),
                )
            }
        }
        Err(e) => {
            let elapsed_ms = started.elapsed().as_millis();
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));
            // #3667/#3711 — a doctor fact and note are sinks (text, `--json`,
            // every pasted report). `reqwest::Error`'s Display appends the
            // request URL — userinfo stripped, query VERBATIM — so the fact
            // carries the failure CLASS, and the note names the probe from
            // the allowlist (origin + path), never the raw URL.
            let failure = crate::url_display::TransportFailure::classify(&e);
            facts.push(("error".into(), crate::url_display::network_failure(&e)));
            (
                Severity::Critical,
                Some(format!(
                    "network/{failure} error contacting {} — verify \
                     base_url and connectivity",
                    crate::url_display::url_origin_and_path(&probe_url)
                )),
            )
        }
    };

    ReportSection {
        name: SECTION_LLM_REACHABILITY.into(),
        severity,
        facts,
        note,
    }
}

/// #1598 — should the operator GPU-policy WARN fire? Pure predicate
/// (unit-testable without probing the host): the warn applies when the
/// resolved embedding backend is the local Ollama wire shape on a host
/// with no compatible GPU — operator policy prefers API embeddings on
/// CPU-only nodes.
fn gpu_policy_warn_applicable(backend: &str, gpu_detected: bool) -> bool {
    !crate::config::is_api_embed_backend(backend) && !gpu_detected
}

/// #1598 — best-effort NVIDIA GPU detection: `nvidia-smi -L` on PATH
/// returning success. Any failure (binary missing, driver absent,
/// non-zero exit) is treated as no-GPU. Deliberately simple — the
/// GPU-policy WARN is advisory, not load-bearing.
#[expect(
    clippy::disallowed_methods,
    reason = "audited #1937 spawn of the system tool nvidia-smi, a binary not built from this repo, so outside the #10176 isolation gate"
)]
fn nvidia_gpu_detected() -> bool {
    // #1937 V08-PE-3 — audited chokepoint: emits a signed `process.spawn_audited`
    // row (argv0 + caller) before the best-effort `nvidia-smi` probe spawns.
    crate::spawn_audit::audited_command("nvidia-smi", crate::spawn_audit::CALLER_CLI_DOCTOR_GPU)
        .arg("-L")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// #1598 — Embeddings Reachability section. Mirrors
/// [`section_llm_reachability_1146`] for the embedding endpoint:
///
/// Resolves the canonical embeddings configuration via
/// [`crate::config::AppConfig::resolve_embeddings`] (the same ladder
/// the MCP stdio init + daemon `build_embedder` consume per #1598)
/// and fires a lightweight probe at the resolved URL:
///
/// - `ollama` backend → `GET <url>/api/tags` (no auth)
/// - API backends → `POST <url>/embeddings` with a 1-char input +
///   the resolved Bearer key
///
/// Severity mapping matches the LLM section: INFO on 2xx; WARN on
/// 401/403/429/5xx (reachable but degraded/auth issue); CRIT on
/// other 4xx / network / DNS errors. The section facts carry the
/// resolver's full provenance (backend / model / base_url /
/// config_source / key_source — NEVER the key itself).
///
/// Additionally emits the operator GPU-policy WARN
/// ([`gpu_policy_warn_applicable`]) when the resolved backend is
/// `ollama` on a host with no detectable NVIDIA GPU.
fn section_embeddings_reachability_1598(audit_db: Option<&Path>) -> ReportSection {
    use crate::config::{AppConfig, ConfigSource, KeySource};

    let app_config = AppConfig::load();
    let resolved = app_config.resolve_embeddings();

    let mut facts = vec![
        ("backend".into(), resolved.backend.clone()),
        ("model".into(), resolved.model.clone()),
        (
            "base_url".into(),
            crate::url_display::url_origin(&resolved.url),
        ),
        ("config_source".into(), resolved.source.as_str().to_string()),
        (
            field_names::KEY_SOURCE.into(),
            resolved.key_source.as_str().to_string(),
        ),
    ];

    // If the key resolution surfaced an error during resolve (file
    // perms / missing env / etc.), call it out — but still try the
    // probe so the operator sees if the URL is at least reachable.
    if let KeySource::Error(reason) = &resolved.key_source {
        facts.push(("key_error".into(), reason.clone()));
    }

    // Compiled-default — operator has no embeddings configuration
    // anywhere (a fresh install; the tier preset governs). Legitimate
    // state, not a misconfiguration: emit INFO without probing so the
    // "fresh-DB doctor report = all INFO" invariant holds (mirrors
    // the LLM section's early return).
    if matches!(resolved.source, ConfigSource::CompiledDefault) {
        return ReportSection {
            name: SECTION_EMBEDDINGS_REACHABILITY.into(),
            severity: Severity::Info,
            facts,
            note: Some(
                "no operator embeddings configuration found (env / [embeddings] \
                 section / legacy flat fields all absent); the tier preset \
                 governs the embedder. To wire an API embedding backend, set \
                 AI_MEMORY_EMBED_BACKEND or write an [embeddings] section in \
                 config.toml (#1598)."
                    .into(),
            ),
        };
    }

    let is_api = crate::config::is_api_embed_backend(&resolved.backend);
    // v1.0.0 #2972 — the model this binary will LOAD (the tier preset when the
    // configured id is not constructible); the same resolver `reembed` uses.
    let boot_model = crate::daemon_runtime::resolve_boot_embedder_model(
        &app_config.effective_tier(None).config(),
        &app_config,
    );

    // #3933 / #4121 — gate on TRANSPORT like boot and `reembed`: a lane that
    // opens no socket (ollama + the local in-process MiniLM embedder) has no
    // endpoint to probe, so nothing is admitted, refused or sent.
    if !crate::config::embed_lane_egresses(&resolved.backend, boot_model.model) {
        facts.push((EMBED_LANE_FACT.into(), EMBED_LANE_LOCAL.into()));
        return finish_embeddings_section(
            &resolved,
            &boot_model,
            facts,
            Severity::Info,
            Some(EMBED_LANE_LOCAL_NOTE.into()),
        );
    }

    let started = std::time::Instant::now();
    // #4121 — admission and the endpoint pin run BEFORE the client exists:
    // a refused posture opens no connection and attaches no key.
    let client = match crate::egress::admitted_blocking_client(
        crate::egress::EgressClass::InferenceEmbedding,
        &resolved.url,
        PROBE_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(crate::egress::AdmittedClientError::Refused { mode, reason }) => {
            return probe_refused_section(
                SECTION_EMBEDDINGS_REACHABILITY,
                crate::config::config_keys::SECTION_EMBEDDINGS,
                facts,
                &resolved.url,
                mode,
                reason,
                (crate::egress::EgressClass::InferenceEmbedding, audit_db),
            );
        }
        Err(crate::egress::AdmittedClientError::Build(e)) => {
            facts.push((
                "error".into(),
                format!("{MSG_HTTP_CLIENT_BUILD_FAILED}: {e}"),
            ));
            return ReportSection {
                name: SECTION_EMBEDDINGS_REACHABILITY.into(),
                severity: Severity::Critical,
                facts,
                note: Some("could not build HTTP client for probe".into()),
            };
        }
    };

    // Build the probe request: a no-auth model listing for the
    // Ollama wire shape, a minimal 1-char embed for API backends.
    let (probe_url, req) = if is_api {
        let url = format!(
            "{}{}",
            resolved.url,
            crate::llm::OPENAI_COMPAT_EMBEDDINGS_PATH
        );
        let mut req = client
            .post(&url)
            .json(&serde_json::json!({ "model": resolved.model, "input": "a" }));
        if let Some(key) = resolved.api_key() {
            req = req.bearer_auth(key);
        }
        (url, req)
    } else {
        let url = crate::llm::ollama_tags_url(&resolved.url);
        let req = client.get(&url);
        (url, req)
    };
    facts.push((
        "probe_url".into(),
        crate::url_display::url_origin_and_path(&probe_url),
    ));

    let (severity, note) = match req.send() {
        Ok(resp) => {
            let status = resp.status();
            let elapsed_ms = started.elapsed().as_millis();
            facts.push(("http_status".into(), status.as_u16().to_string()));
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));

            if status.is_success() {
                (Severity::Info, None)
            } else if status.as_u16() == 401 || status.as_u16() == 403 {
                (
                    Severity::Warning,
                    Some(format!(
                        "auth failed (status {}); URL is reachable but the \
                         resolved embedding API key was rejected — check \
                         [embeddings].api_key_env / [embeddings].api_key_file / process env",
                        status.as_u16()
                    )),
                )
            } else if status.as_u16() == 429 {
                (
                    Severity::Warning,
                    Some("rate-limited (status 429); vendor reachable but throttling".into()),
                )
            } else if status.is_server_error() {
                (
                    Severity::Warning,
                    Some(format!(
                        "vendor 5xx (status {}); reachable but currently degraded",
                        status.as_u16()
                    )),
                )
            } else {
                (
                    Severity::Critical,
                    Some(format!(
                        "unexpected status {} from {} — verify base_url + endpoint shape",
                        status.as_u16(),
                        crate::url_display::url_origin_and_path(&probe_url)
                    )),
                )
            }
        }
        Err(e) => {
            let elapsed_ms = started.elapsed().as_millis();
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));
            // #3667/#3711 — a doctor fact and note are sinks (text, `--json`,
            // every pasted report). `reqwest::Error`'s Display appends the
            // request URL — userinfo stripped, query VERBATIM — so the fact
            // carries the failure CLASS, and the note names the probe from
            // the allowlist (origin + path), never the raw URL.
            let failure = crate::url_display::TransportFailure::classify(&e);
            facts.push(("error".into(), crate::url_display::network_failure(&e)));
            (
                Severity::Critical,
                Some(format!(
                    "network/{failure} error contacting {} — verify \
                     base_url and connectivity",
                    crate::url_display::url_origin_and_path(&probe_url)
                )),
            )
        }
    };

    finish_embeddings_section(&resolved, &boot_model, facts, severity, note)
}

/// #4121 — the embeddings section facts key naming the lane transport.
const EMBED_LANE_FACT: &str = "embed_lane";
/// #3933 — the lane value for the local in-process embedder.
const EMBED_LANE_LOCAL: &str = "local";
/// #3933 / #4121 — the note for a lane that opens no socket.
const EMBED_LANE_LOCAL_NOTE: &str = "probe not needed: the embed lane is the local in-process \
     embedder, which opens no network connection (#3933); nothing was sent";

/// The model-honoured and GPU-policy findings every embeddings section
/// carries, whether or not a probe ran.
fn finish_embeddings_section(
    resolved: &crate::config::ResolvedEmbeddings,
    boot_model: &crate::daemon_runtime::BootEmbedderModel,
    mut facts: Vec<(String, String)>,
    mut severity: Severity,
    mut note: Option<String>,
) -> ReportSection {
    // v1.0.0 #2972 — the `model` fact above is the CONFIGURED id, not
    // necessarily the one this binary will LOAD. On a non-API backend
    // `Embedder::from_resolved` constructs only from the compiled
    // `EmbeddingModel` families, so any other id is silently swapped for the
    // tier preset behind a `tracing::warn!` a CLI one-shot renders nowhere.
    // That is exactly how the #2972 reporter came to believe `doctor` and
    // `reembed` disagreed: `doctor` echoed `unlisted-embedder:4b` while the
    // daemon (and `reembed`) used `all-MiniLM-L6-v2`. Report the EFFECTIVE
    // model whenever it differs from the configured one — a doctor that
    // states a model the binary will not load is a false claim, not a
    // cosmetic gap.
    if let Some(raw) = boot_model.unhonoured_config_model.as_deref() {
        let effective = boot_model.model.map_or_else(
            || "(none — keyword-only tier)".to_string(),
            |m| m.hf_model_id().to_string(),
        );
        severity = severity_max(severity, Severity::Warning);
        let model_note = format!(
            "configured [embeddings].model {raw:?} is NOT constructible by this binary \
             (backend '{}' builds only the compiled families); the EFFECTIVE model is \
             {effective}. `ai-memory reembed` REFUSES rather than rewriting every vector \
             under the substitute (#2972) — set a supported model id, or use an API \
             backend, whose model id is wired verbatim",
            resolved.backend
        );
        facts.push((EFFECTIVE_MODEL_FACT.into(), effective));
        facts.push(("model_honoured".into(), "false".into()));
        note = Some(match note {
            Some(existing) => format!("{existing}; {model_note}"),
            None => model_note,
        });
    }

    // Operator GPU-policy WARN (#1598): local-Ollama embeddings on a
    // CPU-only host — operator policy prefers API embeddings there.
    if gpu_policy_warn_applicable(&resolved.backend, nvidia_gpu_detected()) {
        severity = severity_max(severity, Severity::Warning);
        let gpu_note = format!(
            "embeddings backend '{}' on a host with no compatible GPU — \
             operator policy prefers API embeddings on CPU-only nodes (#1598)",
            resolved.backend
        );
        facts.push(("gpu_policy".into(), gpu_note.clone()));
        note = Some(match note {
            Some(existing) => format!("{existing}; {gpu_note}"),
            None => gpu_note,
        });
    }

    ReportSection {
        name: SECTION_EMBEDDINGS_REACHABILITY.into(),
        severity,
        facts,
        note,
    }
}

/// L1-4 — Reflection Health section.
///
/// Reports:
/// - depth distribution per namespace (depth-0 / depth-1 / depth-2 / depth-3+)
/// - reflection totals last 24h, 7d, all-time per namespace
/// - depth-limit refusals in the last 24h (from `signed_events`)
/// - average + max reflection chain depth per namespace (informational)
///
/// Severity rules:
/// - INFO: any reflection activity (at least one reflected memory exists)
/// - WARN: depth-limit refusals > 0 last 24h
/// - WARN: any namespace where `max_depth` is within 1 of the compiled
///   default cap (max_reflection_depth = 3, i.e. max_depth >= 2)
///
/// An empty namespace set renders as INFO with a "no reflections" note.
fn section_reflection_health(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes: Vec<String> = Vec::new();

    // ── depth-distribution per namespace ─────────────────────────────
    let dist_rows = db::doctor_reflection_depth_distribution(conn).unwrap_or_default();

    if dist_rows.is_empty() {
        facts.push(("reflections_observed".into(), "none".into()));
    } else {
        // Per-namespace breakdown.
        for row in &dist_rows {
            facts.push((
                format!("ns::{}::dist", row.namespace),
                format!(
                    "depth-0={} depth-1={} depth-2={} depth-3+={} avg={:.2} max={}",
                    row.depth0,
                    row.depth1,
                    row.depth2,
                    row.depth3_plus,
                    row.avg_depth,
                    row.max_depth
                ),
            ));
            // WARN when max_depth approaches the compiled cap (cap=3, warn at >=2).
            // The cap value is the `GovernancePolicy` compiled-in default; namespaces
            // with a custom cap resolved via governance are out of scope here (we'd
            // need to query every namespace's policy chain, which is expensive).
            const WARN_DEPTH_THRESHOLD: i64 = 2;
            if row.max_depth >= WARN_DEPTH_THRESHOLD {
                severity = severity_max(severity, Severity::Warning);
                notes.push(format!(
                    "namespace '{}' max_depth={} approaches default cap (max_reflection_depth=3)",
                    row.namespace, row.max_depth
                ));
            }
        }
    }

    // ── per-namespace totals (24h / 7d / all-time) ───────────────────
    let totals = db::doctor_reflection_totals_by_namespace(conn).unwrap_or_default();
    for (ns, last_24h, last_7d, all_time) in &totals {
        facts.push((
            format!("ns::{}::totals", ns),
            format!("24h={last_24h} 7d={last_7d} all_time={all_time}"),
        ));
    }

    // ── depth-limit refusals last 24h ────────────────────────────────
    let last_day_cutoff = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
    let refusals_24h =
        db::doctor_reflection_depth_exceeded_count(conn, &last_day_cutoff).unwrap_or(0);
    facts.push(("depth_limit_refusals_24h".into(), refusals_24h.to_string()));

    if refusals_24h > 0 {
        severity = severity_max(severity, Severity::Warning);
        notes.push(format!(
            "{refusals_24h} depth-limit refusal(s) in the last 24h \
             (event_type='reflection.depth_exceeded' in signed_events)"
        ));
    }

    // All-time refusals as an informational counter.
    let refusals_all =
        db::doctor_reflection_depth_exceeded_count(conn, "1970-01-01T00:00:00Z").unwrap_or(0);
    facts.push((
        "depth_limit_refusals_all_time".into(),
        refusals_all.to_string(),
    ));

    let note = if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    };

    ReportSection {
        name: "Reflection Health".into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #2985 — the Batman auto-atomisation curator readiness section.
///
/// `LlmCurator` is the ONLY production `Curator` impl, so a daemon with
/// no `[llm]` backend (or with `AI_MEMORY_INFERENCE_EGRESS` refusing the
/// resolved target) structurally CANNOT atomise — and until v1.0.0 no
/// surface said so: `auto_atomise: true` on a namespace standard was a
/// dead knob that reported nothing. This section names the condition on
/// demand; the boot path emits the same diagnosis as a WARN, and the
/// write path reports the distinct `skipped_no_curator` outcome token.
///
/// The unanimous half of the Q3 verdict is what this section replaces: a
/// deterministic splitter must NEVER be a silent fallback, because
/// `atomise_sync` ARCHIVES the parent (`atomised_into`, and
/// `AlreadyAtomised` makes the first split the last), so a heuristic
/// substitute is the unintentional-data-loss class. Visibility is the
/// remedy, not a fallback.
///
/// Deliberately NOT a check in `src/enterprise_federation_posture.rs`: a
/// FAIL-capable addition there flips certified deployments to exit 2, so it is
/// reserved for DELIBERATE, ratified re-certs only (e.g. #2954 raised
/// `ENTERPRISE_FEDERATION_CHECK_COUNT` 18 → 19 for the append-only-audit-spine
/// pairing) — this atomisation-curator report is NOT such a case.
fn section_atomisation_curator_2985(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let requesting = crate::hooks::pre_store::namespaces_requesting_auto_atomise(conn);
    facts.push((
        "namespaces_requesting_auto_atomise".into(),
        requesting.len().to_string(),
    ));
    if !requesting.is_empty() {
        facts.push(("auto_atomise_namespaces".into(), requesting.join(", ")));
    }

    // Resolve the SAME `[llm]` ladder every production curator build site
    // consumes, so this section cannot disagree with what the daemon does.
    let app_config = crate::config::AppConfig::load();
    let resolved = app_config.resolve_llm(None, None, None);
    let curator_backend = resolved.backend.clone();
    let curator_model = resolved.model.clone();
    // A curator exists only when the resolved client would actually be
    // constructed: an LLM must be configured AND the #1963 inference-egress
    // gate must permit the resolved target.
    // #3822 (A2) — under `internal-only` this RESOLVES the target (a doctor
    // diagnostic probe) so the reported availability matches what the daemon
    // would admit; the returned decision drives the fact below.
    let egress = match crate::egress::admit_inference_target(
        crate::egress::resolve_inference_egress_mode(),
        crate::egress::EgressClass::InferenceLlm,
        &resolved.base_url,
    ) {
        Ok(_) => crate::egress::EgressDecision::Allow,
        Err(decision) => decision,
    };
    let curator_available = !curator_model.trim().is_empty() && !egress.is_refused();

    facts.push(("curator_impl".into(), "LlmCurator".into()));
    facts.push(("llm_backend".into(), curator_backend));
    facts.push(("llm_model".into(), curator_model));
    facts.push(("curator_available".into(), curator_available.to_string()));
    if let crate::egress::EgressDecision::Refuse { reason, .. } = &egress {
        facts.push(("inference_egress".into(), reason.clone()));
    }

    if !requesting.is_empty() && !curator_available {
        severity = severity_max(severity, Severity::Warning);
        note = Some(format!(
            "{} namespace standard(s) request auto_atomise but this daemon has NO curator — \
             Batman atomisation CANNOT run and those writes land whole with \
             atomise_outcome=skipped_no_curator. auto_atomise REQUIRES a wired curator; a \
             loopback Ollama satisfies the certified loopback-only egress posture \
             (AI_MEMORY_INFERENCE_EGRESS=loopback-only). Either wire an [llm] backend or \
             clear auto_atomise on those standards.",
            requesting.len()
        ));
    } else if !requesting.is_empty() {
        note = Some(
            "auto_atomise is opted in and a curator is wired. Form-2 \
             atoms-before-the-response is an MCP-stdio + sqlite property at v1.0.0; the HTTP \
             create funnel always runs DEFERRED (bounded worker), and a postgres-backed \
             daemon reports skipped_backend_unsupported."
                .to_string(),
        );
    }

    ReportSection {
        name: "Atomisation Curator".into(),
        severity,
        facts,
        note,
    }
}

/// Return the higher-severity value of `a` and `b`.
/// Defined pub(super) so the reflection-health helpers in this module
/// can share the ordering logic without duplicating the `rank` table.
pub(super) fn severity_max(a: Severity, b: Severity) -> Severity {
    if Report::rank(b) > Report::rank(a) {
        b
    } else {
        a
    }
}

// ---------------------------------------------------------------------------
// Remote (--remote) mode
// ---------------------------------------------------------------------------

/// The `--remote` URL for every doctor sink (the report source, a section
/// note, an error string): `scheme://host[:port]/path`, never the userinfo,
/// query or fragment (#6586). An ambiguous authority (#6096) renders
/// `scheme://<redacted-authority>`, because its parsed host and path are
/// credential bytes.
fn remote_url_display(url: &str) -> String {
    if crate::url_display::store_url_is_ambiguous(url) {
        crate::url_display::store_url_display(url)
    } else {
        crate::url_display::url_origin_and_path(url)
    }
}

fn run_remote(url: &str, db_path: &Path, auth: &RemoteAuth) -> Report {
    let mut sections = Vec::with_capacity(2);

    let base = url.trim_end_matches('/');
    let cap_url = format!("{base}{}", crate::handlers::routes::CAPABILITIES);
    let stats_url = format!("{base}{}", crate::handlers::routes::STATS);

    sections.push(section_capabilities_remote(&cap_url, auth));
    sections.push(section_recall_remote(&cap_url, auth));
    sections.push(section_storage_remote(&stats_url, auth));
    sections.push(ReportSection {
        name: "Index".into(),
        severity: Severity::NotAvailable,
        facts: vec![("hint".into(), MSG_RAW_SQL_DB_MODE.into())],
        note: None,
    });
    sections.push(ReportSection {
        name: "Governance".into(),
        severity: Severity::NotAvailable,
        facts: vec![("hint".into(), MSG_RAW_SQL_DB_MODE.into())],
        note: None,
    });
    sections.push(ReportSection {
        name: "Sync".into(),
        severity: Severity::NotAvailable,
        facts: vec![("hint".into(), MSG_RAW_SQL_DB_MODE.into())],
        note: None,
    });
    sections.push(ReportSection {
        name: "Webhook".into(),
        severity: Severity::NotAvailable,
        facts: vec![("hint".into(), MSG_RAW_SQL_DB_MODE.into())],
        note: None,
    });

    Report {
        mode: "remote".into(),
        source: format!(
            "{} (local db reference: {})",
            remote_url_display(base),
            crate::url_display::db_path_display(db_path)
        ),
        generated_at: chrono::Utc::now().to_rfc3339(),
        sections,
        overall: Severity::Info,
    }
}

/// Fetch a JSON document from `url` with a short timeout, presenting the
/// #2815 transport posture (private-CA root, mTLS client identity, api-key
/// header). Returns `Err` on transport failure or non-2xx status.
///
/// The TLS pieces reuse the sync client's builders
/// (`cli::sync::parse_ca_certificate` / `cli::sync::sync_client_identity`) so
/// the fleet verbs and the doctor cannot disagree about what a `--ca-cert` or
/// a `--client-cert` pair means. The secure default is unchanged: with no
/// flags this is byte-for-byte the pre-#2815 client (public webpki roots, no
/// client identity, no header) — nothing is loosened, a capability is added.
fn http_get_json(url: &str, auth: &RemoteAuth) -> Result<Value> {
    let mut builder = reqwest::blocking::Client::builder().timeout(Duration::from_secs(5));
    if let Some(ca_path) = auth.ca_cert.as_deref() {
        let ca_pem = std::fs::read(ca_path)
            .with_context(|| format!("read --ca-cert {}", ca_path.display()))?;
        builder =
            builder.add_root_certificate(crate::cli::sync::parse_ca_certificate(&ca_pem, ca_path)?);
    } else if let Some(local_ca) = crate::tls_bootstrap::local_ca_certificate()? {
        // v1.0.0 #3709 item 5 — same-installation trust only: the bundled
        // remote doctor trusts THIS installation's zero-config local CA so
        // `doctor --remote https://127.0.0.1:9077` works with no flag. Never a
        // peer's certificate (peer trust stays explicit, #2448); a CA file
        // that exists but does not parse is an error, never ignored.
        builder = builder.add_root_certificate(local_ca);
    }
    if let Some(identity) = crate::cli::sync::sync_client_identity(
        auth.client_cert.as_deref(),
        auth.client_key.as_deref(),
    )? {
        builder = builder.identity(identity);
    }
    let client = builder.build().context("constructing HTTP client")?;
    let mut req = client.get(url);
    if let Some(key) = auth.api_key.as_deref() {
        req = req.header(crate::HEADER_API_KEY, key);
    }
    let resp = req.send().context("HTTP GET")?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("HTTP {status} from {}", remote_url_display(url));
    }
    resp.json::<Value>().context("decoding JSON response")
}

fn section_capabilities_remote(url: &str, auth: &RemoteAuth) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    match http_get_json(url, auth) {
        Ok(v) => {
            if let Some(value) = v.get(FACT_FEDERATION_SECURITY) {
                match serde_json::from_value::<crate::federation::peer_posture::Report>(
                    value.clone(),
                ) {
                    Ok(report) => {
                        let section = section_peer_allowlist_3582(&report);
                        severity = severity_max(severity, section.severity);
                        facts.extend(section.facts);
                        if let Some(message) = section.note {
                            append_note(&mut note, &message);
                        }
                    }
                    Err(_) => {
                        severity = Severity::Warning;
                        facts.push((
                            FACT_FEDERATION_SECURITY.into(),
                            "unreadable daemon evaluation".into(),
                        ));
                    }
                }
            } else {
                facts.push((FACT_FEDERATION_SECURITY.into(), NOT_IN_RESPONSE.into()));
            }
            // schema_version: "1" (legacy v0.6.3) or "2" (post-P1).
            let schema = v
                .get(field_names::SCHEMA_VERSION)
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            facts.push((field_names::SCHEMA_VERSION.into(), schema.to_string()));

            // P1 v2 fields — best-effort lookup. The legacy v1 shape
            // doesn't carry these; we render the missing ones as
            // "not_in_response" rather than failing.
            let recall_mode = v
                .get("features")
                .and_then(|f| f.get(FACT_RECALL_MODE_ACTIVE))
                .and_then(Value::as_str)
                .unwrap_or(NOT_IN_RESPONSE);
            facts.push((FACT_RECALL_MODE_ACTIVE.into(), recall_mode.to_string()));

            let reranker = v
                .get("features")
                .and_then(|f| f.get(FACT_RERANKER_ACTIVE))
                .and_then(Value::as_str)
                .unwrap_or(NOT_IN_RESPONSE);
            facts.push((FACT_RERANKER_ACTIVE.into(), reranker.to_string()));

            // Severity hints. recall_mode in {"degraded", "disabled",
            // "keyword_only"} bumps to Warning when the tier is supposed
            // to support hybrid (semantic / smart / autonomous).
            if matches!(recall_mode, "degraded" | "disabled" | "keyword_only") {
                let tier = v.get("feature_tier").and_then(Value::as_str).unwrap_or("");
                if [
                    crate::config::FeatureTier::Semantic.as_str(),
                    crate::config::FeatureTier::Smart.as_str(),
                    crate::config::FeatureTier::Autonomous.as_str(),
                ]
                .contains(&tier)
                {
                    severity = severity_max(severity, Severity::Warning);
                    append_note(
                        &mut note,
                        &format!(
                            "tier={tier} but recall_mode_active={recall_mode} — silent degradation"
                        ),
                    );
                }
            }
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("error".into(), e.to_string()));
            note = Some(format!("could not reach {}", remote_url_display(url)));
        }
    }

    ReportSection {
        name: "Capabilities".into(),
        severity,
        facts,
        note,
    }
}

fn section_recall_remote(cap_url: &str, auth: &RemoteAuth) -> ReportSection {
    let mut facts = Vec::new();
    let severity = Severity::Info;

    if let Ok(v) = http_get_json(cap_url, auth) {
        let recall_mode = v
            .get("features")
            .and_then(|f| f.get(FACT_RECALL_MODE_ACTIVE))
            .and_then(Value::as_str)
            .unwrap_or(NOT_IN_RESPONSE);
        facts.push(("active_recall_mode".into(), recall_mode.to_string()));
        let reranker = v
            .get("features")
            .and_then(|f| f.get(FACT_RERANKER_ACTIVE))
            .and_then(Value::as_str)
            .unwrap_or(NOT_IN_RESPONSE);
        facts.push(("active_reranker".into(), reranker.to_string()));
        facts.push((
            "recall_mode_distribution".into(),
            NOT_OBSERVED_PRE_P3.into(),
        ));
    } else {
        facts.push(("error".into(), "could not fetch capabilities".into()));
    }

    ReportSection {
        name: "Recall".into(),
        severity,
        facts,
        note: None,
    }
}

fn section_storage_remote(stats_url: &str, auth: &RemoteAuth) -> ReportSection {
    let mut facts = Vec::new();
    let severity = Severity::Info;

    match http_get_json(stats_url, auth) {
        Ok(v) => {
            if let Some(total) = v.get("total").and_then(Value::as_u64) {
                facts.push((field_names::TOTAL_MEMORIES.into(), total.to_string()));
            }
            if let Some(exp) = v.get("expiring_soon").and_then(Value::as_u64) {
                facts.push(("expiring_within_1h".into(), exp.to_string()));
            }
            if let Some(links) = v.get("links_count").and_then(Value::as_u64) {
                facts.push(("links".into(), links.to_string()));
            }
            if let Some(n) = v.get(FACT_ACTION_TRANSITION_NONCES).and_then(Value::as_u64) {
                facts.push((FACT_ACTION_TRANSITION_NONCES.into(), n.to_string()));
            }
            facts.push((
                FACT_DIM_VIOLATIONS.into(),
                "not_in_remote_response (P2 surface lands at /api/v1/stats)".into(),
            ));
        }
        Err(e) => {
            facts.push(("error".into(), e.to_string()));
        }
    }

    ReportSection {
        name: "Storage".into(),
        severity,
        facts,
        note: None,
    }
}

// ---------------------------------------------------------------------------
// Text rendering
// ---------------------------------------------------------------------------

fn render_text(report: &Report, out: &mut CliOutput<'_>) -> Result<()> {
    writeln!(out.stdout, "ai-memory doctor — {} mode", report.mode)?;
    writeln!(out.stdout, "  source:       {}", report.source)?;
    writeln!(out.stdout, "  generated_at: {}", report.generated_at)?;
    writeln!(out.stdout, "  overall:      {}", report.overall.label())?;
    writeln!(out.stdout)?;
    for section in &report.sections {
        writeln!(
            out.stdout,
            "[{}] {}",
            section.severity.label(),
            section.name
        )?;
        for (k, v) in &section.facts {
            writeln!(out.stdout, "    {k:<32} {v}")?;
        }
        if let Some(note) = &section.note {
            writeln!(out.stdout, "    note: {note}")?;
        }
        writeln!(out.stdout)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests (unit-level — full integration tests live in tests/doctor_cli.rs)
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::similar_names)]
mod tests {
    use super::*;
    use crate::cli::CliOutput;
    use crate::cli::test_utils::{TestEnv, materialize_empty_schema, seed_memory};
    use rusqlite::params;

    /// #9996 (review #10026 C-F3): a push-DLQ cap refusal is a doctor row
    /// per peer and raises the section to Warning; no refusal adds no row.
    #[test]
    fn push_dlq_cap_refusals_are_rows_and_warn_9996() {
        use crate::federation::peer_posture::{Allowlist, Observation, evaluate};
        let mut report = evaluate(
            crate::security_profile::SecurityPosture::Standard,
            Observation::Absent,
            Observation::Absent,
            Observation::Absent,
            Observation::Absent,
            Allowlist::Configured,
        );
        let clear = section_peer_allowlist_3582(&report);
        assert_eq!(clear.severity, Severity::Info);
        assert!(
            !clear
                .facts
                .iter()
                .any(|(k, _)| k.starts_with("push_dlq_cap_refused."))
        );
        report.push_dlq_cap_refused = vec![crate::federation::push_dlq_cap::CapRefusals {
            peer_id: "peer-cap-9996".into(),
            count: 3,
        }];
        let refused = section_peer_allowlist_3582(&report);
        assert_eq!(refused.severity, Severity::Warning);
        assert!(
            refused
                .facts
                .iter()
                .any(|(k, v)| k == "push_dlq_cap_refused.peer-cap-9996" && v == "3"),
            "{:?}",
            refused.facts
        );
    }

    // -------------------------------------------------------------------
    // Severity / Report helpers (pure, no DB)
    // -------------------------------------------------------------------

    #[test]
    fn severity_rank_orders_critical_highest() {
        assert!(Report::rank(Severity::Critical) > Report::rank(Severity::Warning));
        assert!(Report::rank(Severity::Warning) > Report::rank(Severity::Info));
        assert!(Report::rank(Severity::Info) > Report::rank(Severity::NotAvailable));
    }

    #[test]
    fn severity_label_renders_for_every_variant() {
        assert_eq!(Severity::Info.label(), "INFO");
        assert_eq!(Severity::Warning.label(), "WARN");
        assert_eq!(Severity::Critical.label(), "CRIT");
        assert_eq!(Severity::NotAvailable.label(), "N/A ");
    }

    #[test]
    fn severity_serializes_lowercase_and_round_trips() {
        // The Serialize derive uses `rename_all = "lowercase"`. We don't
        // derive Deserialize, so we round-trip via the JSON Value form.
        let s = serde_json::to_value(Severity::Critical).unwrap();
        assert_eq!(s, serde_json::Value::String("critical".into()));
        let s = serde_json::to_value(Severity::NotAvailable).unwrap();
        assert_eq!(s, serde_json::Value::String("notavailable".into()));
    }

    fn mk_section(name: &str, severity: Severity) -> ReportSection {
        ReportSection {
            name: name.into(),
            severity,
            facts: vec![("k".into(), "v".into())],
            note: None,
        }
    }

    fn mk_report(sections: Vec<ReportSection>) -> Report {
        Report {
            mode: "local".into(),
            source: ":memory:".into(),
            generated_at: "now".into(),
            sections,
            overall: Severity::Info,
        }
    }

    #[test]
    fn compute_overall_picks_critical_when_present() {
        let mut r = mk_report(vec![
            mk_section("A", Severity::Info),
            mk_section("B", Severity::Critical),
            mk_section("C", Severity::Warning),
        ]);
        r.compute_overall();
        assert_eq!(r.overall, Severity::Critical);
    }

    #[test]
    fn compute_overall_picks_warning_when_no_critical() {
        let mut r = mk_report(vec![
            mk_section("A", Severity::Info),
            mk_section("B", Severity::Warning),
        ]);
        r.compute_overall();
        assert_eq!(r.overall, Severity::Warning);
    }

    #[test]
    fn compute_overall_picks_info_when_no_warnings_or_critical() {
        let mut r = mk_report(vec![
            mk_section("A", Severity::NotAvailable),
            mk_section("B", Severity::Info),
        ]);
        r.compute_overall();
        assert_eq!(r.overall, Severity::Info);
    }

    #[test]
    fn compute_overall_handles_empty_sections() {
        let mut r = mk_report(vec![]);
        r.compute_overall();
        // unwrap_or fallback path — empty iterator collapses to Info.
        assert_eq!(r.overall, Severity::Info);
    }

    #[test]
    fn compute_overall_only_n_a_yields_n_a() {
        let mut r = mk_report(vec![
            mk_section("A", Severity::NotAvailable),
            mk_section("B", Severity::NotAvailable),
        ]);
        r.compute_overall();
        assert_eq!(r.overall, Severity::NotAvailable);
    }

    // -------------------------------------------------------------------
    // ReportSection / Report serde shape
    // -------------------------------------------------------------------

    #[test]
    fn report_section_serializes_with_expected_keys() {
        let section = ReportSection {
            name: "Storage".into(),
            severity: Severity::Warning,
            facts: vec![("total".into(), "5".into())],
            note: Some("hello".into()),
        };
        let v = serde_json::to_value(&section).unwrap();
        assert_eq!(v["name"], "Storage");
        assert_eq!(v["severity"], "warning");
        // Facts is a list of 2-tuples encoded as JSON arrays.
        assert!(v["facts"].is_array());
        assert_eq!(v["facts"][0][0], "total");
        assert_eq!(v["facts"][0][1], "5");
        assert_eq!(v["note"], "hello");
    }

    #[test]
    fn report_section_skips_note_when_none() {
        let section = ReportSection {
            name: "Recall".into(),
            severity: Severity::Info,
            facts: vec![],
            note: None,
        };
        let v = serde_json::to_value(&section).unwrap();
        assert!(
            v.get("note").is_none(),
            "note=None must be skipped per #[serde(skip_serializing_if)]"
        );
    }

    #[test]
    fn report_top_level_serialization_has_all_fields() {
        let r = mk_report(vec![mk_section("S", Severity::Info)]);
        let v = serde_json::to_value(&r).unwrap();
        for k in ["mode", "source", "generated_at", "sections", "overall"] {
            assert!(v.get(k).is_some(), "expected key {k} in JSON");
        }
        assert_eq!(v["sections"].as_array().unwrap().len(), 1);
    }

    // -------------------------------------------------------------------
    // Local-DB mode — basic happy path
    // -------------------------------------------------------------------

    /// #3264 review fix (B3) — every `run_local` in these tests goes
    /// through here, under the SHARED store-url env lock and with the
    /// store-url channels cleared.
    ///
    /// `run_local` now calls `section_postgres_extensions_3264`, which
    /// resolves the PROCESS-GLOBAL `AI_MEMORY_STORE_URL` /
    /// `AI_MEMORY_STORE_URL_FILE`. `src/store_url.rs`'s own tests set that
    /// variable to `postgres://u:hunter2@db.internal/mem` in-process under
    /// `StoreUrlEnvGuard`. Without taking the SAME lock here, a
    /// `cargo test` interleaving would have these tests attempt a real
    /// outbound Postgres connection and grow a 17th section — the #2905
    /// deterministic-env-leak class, not a flake. Taking the lock (and
    /// clearing the vars while we hold it) makes the SQLite report
    /// independent of test ordering.
    fn run_local_collect(db_path: &Path) -> Report {
        let outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        run_local_collect_under(&outer_env, db_path)
    }

    /// #8168 R3-3: `run_local_collect` for a caller that already holds the
    /// crate-wide env lock (`outer_env`): the store-url lock is taken second,
    /// through the proof type, never first.
    fn run_local_collect_under(
        outer_env: &crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard<
            'static,
        >,
        db_path: &Path,
    ) -> Report {
        let _guard = crate::store_url::StoreUrlEnvGuard::acquire(outer_env);
        // SAFETY: the `StoreUrlEnvGuard` lock is the process-global mutex EVERY
        // reader/mutator of these two variables takes, and it is held for
        // the whole of `run_local` below, so no concurrent thread observes
        // or races the mutation.
        unsafe {
            std::env::remove_var(crate::store_url::STORE_URL_ENV);
            std::env::remove_var(crate::store_url::STORE_URL_FILE_ENV);
        }
        // #3411/#3434 — doctor no longer create-on-open. Tests that want
        // a healthy empty store materialize the schema first; an EXISTING
        // unreadable file (the garbage-fixture test) is left alone so the
        // open-failure path stays load-bearing.
        if !db_path.exists() {
            materialize_empty_schema(db_path);
        }
        let mut report = run_local(db_path, None);
        report.compute_overall();
        report
    }

    fn find<'a>(report: &'a Report, name: &str) -> &'a ReportSection {
        report
            .sections
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("section {name} not found"))
    }

    fn fact<'a>(section: &'a ReportSection, key: &str) -> &'a str {
        section
            .facts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .unwrap_or_else(|| panic!("fact {key} not found in section {}", section.name))
    }

    #[test]
    fn local_run_on_empty_db_produces_nineteen_sections_3582_3124() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        assert_eq!(report.mode, "local");
        // L1-4 added "Reflection Health"; #1146 added
        // "LLM Reachability (#1146)"; #1598 added
        // "Embeddings Reachability (#1598)"; #1964 added
        // "Recall Index Coverage (#1964)"; #1965 added
        // "Corpus Lifecycle (#1965)"; #2167 added
        // "Embedding Space Census (#2167)"; #2985 added
        // "Atomisation Curator"; #3166 prepended "Configuration";
        // #3147/#3155 inserted "Identity" after Configuration — total is
        // now 16; #3471 appended "Wake hub (#3471)"; #3582 added
        // "Federation peer authorization" before the database open and
        // Identity — total is now 18; #3124 added the unconditional
        // "Unstamped owners (#3124)" census after "Corpus Lifecycle (#1965)"
        // — total is now 19; #3700 inserted "Deployment shape detector
        // (#3700)" after Configuration (the #3714 declared-shape section
        // that precedes it is CONDITIONAL and absent under skip_config, which
        // `run_local_collect` sets) — total is now 20; #3705
        // inserted "Transit encryption (#3705)" after the detector (every
        // transit surface versus the mandate, the pre-upgrade detector) —
        // total is now 21.
        // #3651 inserted "Logging pipeline (#3651)" after the transit section
        // (the log sink is initialised before any command runs) — total is
        // now 23. #3975 inserted "Audit trail (#3975)" right after it — total
        // is now 24.
        //
        // #3264 note: "Postgres extensions (#3264)" is an additional CONDITIONAL
        // section — emitted only when `store_url::resolve_store_url(None)`
        // yields a `postgres://` DSN, or errors. #3264 review fix (B3):
        // `run_local_collect` holds a `StoreUrlEnvGuard` and CLEARS both
        // store-url channels, which is what actually guarantees "no store
        // URL in the process env" here. It is NOT true that every test
        // setting one is subprocess-isolated — `src/store_url.rs`'s own
        // in-process tests set `AI_MEMORY_STORE_URL` to a `postgres://`
        // DSN under that same lock. The count stays at the pinned total on a
        // SQLite deployment, which is the invariant this test pins.
        //
        // #3471 note: "Wake hub (#3471)" is UNCONDITIONAL — it reads only the
        // filesystem and this process's own RLIMIT_NOFILE, so it costs nothing
        // on a host with no hub and reports `configured = no` there.
        // #4199 — "Forensic audit log (#4199)" renders before the database open.
        // #4285 note: "Corrupt governance standards (#4285)" is UNCONDITIONAL
        // (a sqlite census right after "Governance"; a postgres twin is added
        // only on a `postgres://` deployment), so the sqlite count is 26.
        assert_eq!(report.sections.len(), 26);
        let names: Vec<&str> = report.sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Configuration",
                SECTION_DEPLOYMENT_SHAPE_DETECTOR,
                SECTION_TRANSIT_ENCRYPTION,
                "Logging pipeline (#3651)",
                "Audit trail (#3975)",
                "Federation peer authorization",
                SECTION_FORENSIC_LOG,
                "Identity",
                SECTION_KEY_POSTURE,
                "Storage",
                "Index",
                "Embedding Space Census (#2167)",
                "Recall Index Coverage (#1964)",
                "Corpus Lifecycle (#1965)",
                SECTION_UNSTAMPED_OWNERS,
                "Recall",
                "Governance",
                SECTION_CORRUPT_GOVERNANCE,
                "Sync",
                "Webhook",
                "Capabilities",
                "Reflection Health",
                "Atomisation Curator",
                "LLM Reachability (#1146)",
                "Embeddings Reachability (#1598)",
                crate::cli::doctor_wake_hub::SECTION_WAKE_HUB,
            ]
        );
        let identity = find(&report, SECTION_IDENTITY);
        assert!(
            identity.facts.iter().any(|(k, _)| k == "signing"),
            "Identity section must report caller signing state: {:?}",
            identity.facts
        );
        assert!(
            identity.facts.iter().any(|(k, _)| k == "caller_agent_id"),
            "Identity section must report the caller agent id: {:?}",
            identity.facts
        );
        assert!(
            identity
                .facts
                .iter()
                .any(|(k, _)| k == "http_identity_mode"),
            "Identity section must report HTTP identity mode: {:?}",
            identity.facts
        );
    }

    // -------------------------------------------------------------------
    // #1598 — Embeddings Reachability section
    // -------------------------------------------------------------------

    #[test]
    fn gpu_policy_warn_applies_only_to_local_backend_without_gpu_1598() {
        // ollama + no GPU → warn fires.
        assert!(gpu_policy_warn_applicable(
            crate::llm::BACKEND_OLLAMA,
            false
        ));
        // ollama + GPU present → no warn.
        assert!(!gpu_policy_warn_applicable(
            crate::llm::BACKEND_OLLAMA,
            true
        ));
        // API backends never trigger the warn, GPU or not.
        assert!(!gpu_policy_warn_applicable("openrouter", false));
        assert!(!gpu_policy_warn_applicable("openai-compatible", false));
        assert!(!gpu_policy_warn_applicable("openrouter", true));
    }

    #[test]
    fn embeddings_reachability_section_present_with_provenance_facts_1598() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let emb = find(&report, SECTION_EMBEDDINGS_REACHABILITY);
        // Provenance facts are always present, regardless of whether
        // the probe ran (compiled-default short-circuits pre-probe).
        for key in [
            "backend",
            "model",
            "base_url",
            "config_source",
            "key_source",
        ] {
            assert!(
                emb.facts.iter().any(|(k, _)| k == key),
                "missing fact {key} in {:?}",
                emb.facts
            );
        }
        // The resolved key value itself must NEVER appear as a fact key.
        assert!(emb.facts.iter().all(|(k, _)| k != "api_key"));
    }

    /// v1.0.0 #3705 — the transit-encryption section renders THIRD, carries
    /// the ordered fact keys, reports the selector as the floor when unset,
    /// folds the webhook census in once the store is open, and never
    /// refuses (doctor is the detector).
    #[test]
    fn local_run_transit_encryption_section_is_third_3705() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        assert_eq!(report.sections[2].name, SECTION_TRANSIT_ENCRYPTION);
        let transit = find(&report, SECTION_TRANSIT_ENCRYPTION);
        let keys: Vec<&str> = transit.facts.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "mandate",
                "listener_tls",
                "local_tls_material",
                "require_tls_token",
                "downgrade_paths_armed",
                "mcp_federation_forward_url",
                "store_url_sslmode",
                "webhook_plaintext_targets",
                "llm_egress_plaintext",
                "boot_verdict",
            ]
        );
        assert_eq!(
            fact(transit, "mandate"),
            crate::transit_encryption::MANDATE,
            "the mandate is stated verbatim"
        );
        assert_eq!(fact(transit, "require_tls_token"), "unset (floor)");
        assert_eq!(fact(transit, "downgrade_paths_armed"), "none");
        assert_eq!(fact(transit, "store_url_sslmode"), "sqlite (no store URL)");
        assert_eq!(
            fact(transit, "webhook_plaintext_targets"),
            "0 (refused at dispatch and at create)",
            "an open store with no subscriptions reports an observed zero"
        );
        assert!(
            fact(transit, "boot_verdict").starts_with("boots with in-process TLS only"),
            "{:?}",
            fact(transit, "boot_verdict")
        );
        assert!(
            fact(transit, "listener_tls").contains("unobservable"),
            "the daemon's argv is unobservable from doctor"
        );
        assert!(
            fact(transit, "local_tls_material").starts_with("absent")
                || fact(transit, "local_tls_material").starts_with("present"),
            "#3709: the local certificate is reported absent or present, never invented: {:?}",
            fact(transit, "local_tls_material")
        );
        assert!(
            !fact(transit, "local_tls_material").contains("enterprise PKI required"),
            "a singleton (fresh store, no fleet signal) may mint its local certificate: \
             the local_tls_material fact must not demand enterprise PKI"
        );
    }

    /// #3863 — doctor must never render a forward URL the boot gate refuses as
    /// `https`. The three `http:` spellings that parse (WHATWG, the grammar
    /// reqwest uses) to a cleartext `http://` request, the non-http schemes
    /// and an empty value all render as REFUSES, and the line agrees with the
    /// gate itself.
    #[test]
    fn doctor_never_renders_a_bypassing_forward_url_as_https_3863() {
        for raw in [
            "http:/peer:9077",
            "http:peer:9077",
            r"http:\\evil/x",
            "http://peer:9077",
            "ws://h:9077",
            "httpx://h",
            "peer.example:9077",
            "",
        ] {
            let (text, refuses) = forward_url_posture(Some(raw));
            assert!(
                !text.starts_with("https"),
                "{raw:?} rendered as {text:?} — a false attestation"
            );
            assert!(refuses, "{raw:?}: the line must say the next boot refuses");
            assert!(text.contains("REFUSES boot"), "{raw:?}: {text:?}");
            let cfg = crate::config::AppConfig {
                mcp_federation_forward_url: Some(raw.to_string()),
                ..Default::default()
            };
            assert!(
                crate::transit_encryption::enforce_config_urls(&cfg).is_err(),
                "{raw:?}: doctor says REFUSES, so the gate must refuse"
            );
        }
        let (text, refuses) = forward_url_posture(Some("https://user:tok@peer:9077/api?k=v"));
        assert_eq!(
            text, "https (https://peer:9077)",
            "origin only, never the token"
        );
        assert!(!refuses);
        assert_eq!(forward_url_posture(None), ("unset".to_string(), false));
    }

    /// #9367 V-5 — with a forward URL configured, doctor says whether
    /// `AI_MEMORY_AGENT_API_KEY_FILE` is set: `set` or `unset` only, never the
    /// path or the file content; with no forward URL there is no such fact.
    /// The transit section builds the fact from this one function.
    #[test]
    fn doctor_reports_the_forward_key_variable_set_or_unset_only_9367() {
        use std::ffi::OsStr;
        const URL: &str = "https://peer:9077";
        const PATH: &str = "/srv/agent-9367/agent.token";
        assert_eq!(forward_agent_key_file_fact(None, None), None);
        assert_eq!(
            forward_agent_key_file_fact(None, Some(OsStr::new(PATH))),
            None
        );
        assert_eq!(
            forward_agent_key_file_fact(Some(URL), None).as_deref(),
            Some("unset")
        );
        assert_eq!(
            forward_agent_key_file_fact(Some(URL), Some(OsStr::new(""))).as_deref(),
            Some("unset"),
            "an empty value is unset, as the forwarder and bind-api-key read it"
        );
        let set = forward_agent_key_file_fact(Some(URL), Some(OsStr::new(PATH)));
        assert_eq!(set.as_deref(), Some("set"));
        // The production text is every line outside the file's test modules
        // (the ONE resolver, #9367): a production fn may carry a test-only
        // seam statement, and production after a test module still counts.
        let production = crate::test_resolver::cfg_test_modules::strip_cfg_test_inline_mods(
            include_str!("doctor.rs"),
        );
        assert_eq!(
            production.matches("forward_agent_key_file_fact(").count(),
            2,
            "the definition plus the one transit-section call"
        );
        assert!(
            production.contains("\"mcp_forward_agent_key_file\""),
            "the transit section names the fact"
        );
    }

    /// v1.0.0 #3700 — the detector section renders right after Configuration
    /// (the #3714 declared-shape section is absent under skip_config),
    /// carries the store-derived registry count once the store is open, and
    /// keeps the argv-only signals `unobservable` (doctor cannot see the
    /// daemon's command line) rather than reporting them absent.
    #[test]
    fn local_run_deployment_shape_detector_is_second_and_registry_aware_3700() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        assert_eq!(report.sections[1].name, SECTION_DEPLOYMENT_SHAPE_DETECTOR);
        let shape = find(&report, SECTION_DEPLOYMENT_SHAPE_DETECTOR);
        let keys: Vec<&str> = shape.facts.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "declared_shape",
                "observed_floor",
                "signals_present",
                "signals_unobservable",
                "registered_agents",
                "undeclared_promotion",
                "promotion_line",
                "posture",
                "posture_origin",
                "protections_off",
                "protections_off_list",
                "boot_verdict",
            ]
        );
        assert_eq!(fact(shape, "registered_agents"), "0");
        let unobservable = fact(shape, "signals_unobservable");
        for argv_only in [
            crate::config::shape::detector::SIGNAL_OUTBOUND_PEERS,
            crate::config::shape::detector::SIGNAL_LISTENER_MTLS,
        ] {
            assert!(
                unobservable.contains(argv_only),
                "{argv_only} must be unobservable from doctor, got {unobservable:?}"
            );
        }
        assert!(
            !fact(shape, "signals_present")
                .contains(crate::config::shape::detector::SIGNAL_AGENT_REGISTRY),
            "an empty registry is not a fleet signal"
        );
    }

    #[test]
    fn local_run_empty_db_storage_section_is_info() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let storage = find(&report, "Storage");
        // Wave-1 S1: default non-sqlcipher standalone is plaintext at rest
        // → Storage WARNs. sqlcipher builds stay Info here.
        if crate::build_features::has_feature("sqlcipher") {
            assert_eq!(storage.severity, Severity::Info);
        } else {
            assert_eq!(storage.severity, Severity::Warning);
            assert!(
                fact(storage, "at_rest").contains("plaintext"),
                "S1 doctor WARN must name plaintext at_rest"
            );
        }
        assert_eq!(fact(storage, "total_memories"), "0");
        // Pre-P2 schema (current release) has no `embedding_dim` column —
        // `db::doctor_dim_violations` returns Ok(None), rendered as
        // "not_observed (pre-P2 schema)".
        let dim = fact(storage, "dim_violations");
        assert!(
            dim.contains("not_observed") || dim == "0",
            "unexpected dim_violations value: {dim}"
        );
    }

    /// Wave-2 B3 — doctor must AGREE with serve: ENCRYPT_AT_REST on a
    /// default (non-sqlcipher) build is healthy ChaCha, not a refuse.
    #[cfg(not(feature = "sqlcipher"))]
    #[test]
    fn encrypt_at_rest_storage_section_agrees_with_serve_boot_b3() {
        if crate::config::run_env_isolated_child_or_spawn(
            "cli::doctor::tests::encrypt_at_rest_storage_section_agrees_with_serve_boot_b3",
        ) {
            return;
        }
        let lock =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let guard = crate::test_support::EnvGuard::capture(crate::encryption::ENV_ENCRYPT_AT_REST);
        guard.set("1");
        crate::encryption::set_config_at_rest(false);
        let env = TestEnv::fresh();
        let report = run_local_collect_under(&lock, &env.db_path);
        let storage = find(&report, "Storage");
        assert_eq!(
            fact(storage, "at_rest"),
            "ENCRYPT_AT_REST",
            "doctor must agree with serve: ENCRYPT_AT_REST on default build is healthy ChaCha"
        );
        assert_eq!(storage.severity, Severity::Info);
        crate::encryption::set_config_at_rest(false);
    }

    /// v1.0.0 #3553 — plain `doctor` NAMES the durability posture. The test
    /// process never sets `AI_MEMORY_DB_SYNCHRONOUS`, so the live pragma on
    /// the read-only doctor connection must be the compiled `NORMAL`
    /// (proving the read-only funnel mirrors the resolver — before #3553 it
    /// answered SQLite's compiled `FULL`), the class is `local-only` with
    /// per-checkpoint fsync, and under `standard` the section does NOT
    /// escalate for it (NORMAL is inside the envelope as local-only).
    #[test]
    fn storage_section_names_synchronous_and_durability_class_3553() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let storage = find(&report, "Storage");
        assert_eq!(fact(storage, FACT_SYNCHRONOUS), "NORMAL");
        let resolved = fact(storage, FACT_SYNCHRONOUS_RESOLVED);
        assert!(resolved.starts_with("NORMAL ("), "{resolved}");
        assert!(resolved.contains("compiled default"), "{resolved}");
        assert_eq!(
            fact(storage, FACT_DURABILITY_CLASS),
            format!(
                "{} (fsync per-checkpoint)",
                crate::storage::DURABILITY_CLASS_LOCAL_ONLY
            )
        );
        assert!(
            fact(storage, FACT_RPO_ON_POWER_LOSS).contains("last WAL checkpoint"),
            "{}",
            fact(storage, FACT_RPO_ON_POWER_LOSS)
        );
        assert_ne!(
            storage.severity,
            Severity::Critical,
            "NORMAL under `standard` is inside the envelope: {:?}",
            storage.facts
        );
    }

    /// v1.0.0 #3553 — the escalation decision, exercised as a pure function
    /// (no env mutation): a funnel disagreement is CRITICAL under any
    /// posture; below-floor is CRITICAL only when a hardened / certified
    /// posture is engaged and names the knob; NORMAL under `standard` is not
    /// escalated. (A BOOTED asi-hard daemon cannot occupy the below-floor
    /// state — `enforce_at_boot` pins FULL — but `doctor` is an observer and
    /// must report a drifted process honestly.)
    #[test]
    fn synchronous_escalation_matrix_3553() {
        use crate::storage::SynchronousLevel as L;
        assert_eq!(synchronous_escalation(L::Normal, L::Normal, false), None);
        assert_eq!(synchronous_escalation(L::Full, L::Full, true), None);
        assert_eq!(synchronous_escalation(L::Extra, L::Extra, true), None);
        let below = synchronous_escalation(L::Normal, L::Normal, true).expect("critical");
        assert!(below.contains("below"), "{below}");
        assert!(
            below.contains(crate::storage::ENV_DB_SYNCHRONOUS),
            "{below}"
        );
        let drift = synchronous_escalation(L::Full, L::Normal, false).expect("critical");
        assert!(drift.contains("DISAGREES"), "{drift}");
        let drift_hard = synchronous_escalation(L::Normal, L::Full, true).expect("critical");
        assert!(drift_hard.contains("DISAGREES"), "{drift_hard}");
    }

    #[test]
    fn local_run_with_seeded_memory_reports_total() {
        let env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-a", "title-1", "content one");
        seed_memory(&env.db_path, "ns-a", "title-2", "content two");
        seed_memory(&env.db_path, "ns-b", "title-3", "content three");
        let report = run_local_collect(&env.db_path);
        let storage = find(&report, "Storage");
        assert_eq!(fact(storage, "total_memories"), "3");
        // Tier breakdown — seed_memory inserts at tier=mid.
        let tier_mid = storage
            .facts
            .iter()
            .find(|(k, _)| k == "tier::mid")
            .map(|(_, v)| v.as_str());
        assert_eq!(tier_mid, Some("3"));
        // Namespace breakdown caps at 10 entries; 2 namespaces fit.
        let ns_a = storage
            .facts
            .iter()
            .find(|(k, _)| k == "ns::ns-a")
            .map(|(_, v)| v.as_str());
        let ns_b = storage
            .facts
            .iter()
            .find(|(k, _)| k == "ns::ns-b")
            .map(|(_, v)| v.as_str());
        assert_eq!(ns_a, Some("2"));
        assert_eq!(ns_b, Some("1"));
    }

    #[test]
    fn local_run_index_section_reports_hnsw_estimate() {
        let env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns", "t1", "c1");
        let report = run_local_collect(&env.db_path);
        let index = find(&report, "Index");
        // seed_memory does not write an embedding so hnsw_size_estimate=0.
        assert_eq!(fact(index, "hnsw_size_estimate"), "0");
        // Cold-start estimate is rendered with two decimals.
        let cs = fact(index, "cold_start_rebuild_secs_estimate");
        assert!(
            cs.contains('.'),
            "cold_start_secs_estimate should be float-like, got {cs}"
        );
        assert_eq!(index.severity, Severity::Info);
    }

    #[test]
    fn local_run_index_skips_writer_fts_check_on_read_only_3434() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let index = find(&report, "Index");
        assert_eq!(index.severity, Severity::Info);
        assert_eq!(fact(index, "fts_index_integrity"), FTS_INTEGRITY_READ_ONLY);
    }

    #[test]
    fn local_run_recall_section_documents_pre_p3_state() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let recall = find(&report, "Recall");
        assert_eq!(recall.severity, Severity::Info);
        assert!(fact(recall, "recall_mode_distribution").contains("pre-P3"));
        assert!(fact(recall, "reranker_used_distribution").contains("pre-P3"));
        // Hint nudges the operator toward --remote for the live feed.
        assert!(fact(recall, "hint").contains("--remote"));
    }

    #[test]
    fn local_run_sync_section_n_a_when_no_peers() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let sync = find(&report, "Sync");
        // Empty sync_state => NotAvailable + note.
        assert_eq!(sync.severity, Severity::NotAvailable);
        assert_eq!(fact(sync, "peer_count"), "0");
        assert!(sync.note.is_some());
    }

    #[test]
    fn local_run_capabilities_local_section_n_a() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::NotAvailable);
        assert!(fact(cap, "capabilities").contains("--remote"));
    }

    #[test]
    fn local_run_governance_section_empty_is_info() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let gov = find(&report, "Governance");
        assert_eq!(gov.severity, Severity::Info);
        assert_eq!(fact(gov, "namespaces_with_policy"), "0");
        assert_eq!(fact(gov, "namespaces_without_policy"), "0");
        assert_eq!(fact(gov, "inheritance_depth"), "empty");
        assert_eq!(fact(gov, "oldest_pending_age_secs"), "queue_empty");
        assert_eq!(fact(gov, "pending_actions_total"), "0");
    }

    /// v1.0.0 #3430 — doctor's Governance section reports the REAL
    /// agent-action rule posture. A seed row that was signed and then
    /// had `enabled` flipped beneath the signature (the pre-#3430
    /// `install-defaults` shape) is enabled on disk yet dropped by the
    /// L1-6 load gate: doctor must surface it, not count it as live.
    #[test]
    fn governance_section_flags_enabled_but_inert_rules_3430() {
        use base64::Engine as _;
        use ed25519_dalek::Signer;
        use rand_core::OsRng;

        let env = TestEnv::fresh();
        let conn = crate::db::open(&env.db_path).expect("open db");

        let mut signing_csprng = OsRng;
        let signing = ed25519_dalek::SigningKey::generate(&mut signing_csprng);
        let pk = signing.verifying_key();

        // Sign R001 in its shipped (disabled) state, then raw-flip
        // `enabled` — the signature now commits to the wrong state.
        let mut rule = crate::governance::rules_store::get(&conn, "R001")
            .expect("get R001")
            .expect("R001 seeded by migration");
        rule.attest_level = "operator_signed".into();
        let canonical =
            crate::governance::rules_store::canonical_bytes_for_signing(&rule).expect("canonical");
        crate::governance::rules_store::update_signature(
            &conn,
            "R001",
            &signing.sign(&canonical).to_bytes(),
            "operator_signed",
        )
        .expect("update_signature");
        conn.execute(
            "UPDATE governance_rules SET enabled = 1 WHERE id = 'R001'",
            [],
        )
        .expect("raw enable");

        // Resolve the pubkey through the env ladder so `section_governance`
        // sees the L1-6-active posture.
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _guard = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        let prior = std::env::var_os("AI_MEMORY_OPERATOR_PUBKEY");
        // SAFETY: serialised by the process-global env lock held above.
        unsafe {
            std::env::set_var(
                "AI_MEMORY_OPERATOR_PUBKEY",
                base64::engine::general_purpose::STANDARD.encode(pk.to_bytes()),
            );
        }
        let section = section_governance(&conn);
        // SAFETY: same lock scope.
        unsafe {
            match prior {
                Some(v) => std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v),
                None => std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY"),
            }
        }

        assert_eq!(fact(&section, "l1_6_attest_active"), "true");
        assert_eq!(fact(&section, "rules_enabled"), "1");
        assert_eq!(
            fact(&section, "rules_enforced"),
            "0",
            "#3430: an enabled-but-unverifiable rule enforces nothing"
        );
        assert_eq!(
            fact(&section, "rules_enabled_but_inert"),
            "R001(skipped_signature_invalid)"
        );
        assert_eq!(section.severity, Severity::Warning);
        assert!(
            section
                .note
                .as_deref()
                .is_some_and(|n| n.contains("enforce nothing")),
            "note must tell the operator the rules are dead: {:?}",
            section.note
        );
    }

    /// v1.0.0 #3430 — the ALLOWED path for the same surface: a
    /// correctly-signed enabled rule is reported as enforced with no
    /// warning.
    #[test]
    fn governance_section_reports_a_correctly_signed_rule_as_enforced_3430() {
        use base64::Engine as _;
        use ed25519_dalek::Signer;
        use rand_core::OsRng;

        let env = TestEnv::fresh();
        let conn = crate::db::open(&env.db_path).expect("open db");

        let mut signing_csprng = OsRng;
        let signing = ed25519_dalek::SigningKey::generate(&mut signing_csprng);
        let pk = signing.verifying_key();

        // Enable FIRST, then sign the post-state — what
        // `set_enabled_signed` does inside one transaction.
        conn.execute(
            "UPDATE governance_rules SET enabled = 1 WHERE id = 'R001'",
            [],
        )
        .expect("enable");
        let mut rule = crate::governance::rules_store::get(&conn, "R001")
            .expect("get")
            .expect("seeded");
        rule.attest_level = "operator_signed".into();
        let canonical =
            crate::governance::rules_store::canonical_bytes_for_signing(&rule).expect("canonical");
        crate::governance::rules_store::update_signature(
            &conn,
            "R001",
            &signing.sign(&canonical).to_bytes(),
            "operator_signed",
        )
        .expect("update_signature");

        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _guard = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        let prior = std::env::var_os("AI_MEMORY_OPERATOR_PUBKEY");
        // SAFETY: serialised by the process-global env lock held above.
        unsafe {
            std::env::set_var(
                "AI_MEMORY_OPERATOR_PUBKEY",
                base64::engine::general_purpose::STANDARD.encode(pk.to_bytes()),
            );
        }
        let section = section_governance(&conn);
        // SAFETY: same lock scope.
        unsafe {
            match prior {
                Some(v) => std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v),
                None => std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY"),
            }
        }

        assert_eq!(fact(&section, "rules_enabled"), "1");
        assert_eq!(fact(&section, "rules_enforced"), "1");
        assert_eq!(fact(&section, "rules_enabled_but_inert"), "none");
        assert_eq!(section.severity, Severity::Info);
    }

    #[test]
    fn local_run_webhook_section_empty_no_deliveries() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let wh = find(&report, "Webhook");
        assert_eq!(wh.severity, Severity::Info);
        assert_eq!(fact(wh, "subscription_count"), "0");
        assert_eq!(fact(wh, "dispatched_total"), "0");
        assert_eq!(fact(wh, "failed_total"), "0");
        assert_eq!(fact(wh, "success_rate_pct"), "no_deliveries_yet");
        // #3659 — an empty audit table is measured as zero pending, not
        // "unavailable".
        assert_eq!(fact(wh, "audit_rows_pending"), "0");
        assert_eq!(fact(wh, "audit_rows_pending_stale"), "0");
    }

    #[test]
    fn local_run_webhook_section_warns_on_stale_pending_audit_rows_3659() {
        let env = TestEnv::fresh();
        {
            // `db::open` runs the migrations so `subscription_events` exists.
            let conn = crate::db::open(&env.db_path).expect("open + migrate");
            // A fresh pending row (inside the settle window) and a stale one.
            let now = chrono::Utc::now().to_rfc3339();
            let old = (chrono::Utc::now() - chrono::Duration::seconds(3_600)).to_rfc3339();
            for (cid, at) in [("cid-fresh", now.as_str()), ("cid-stale", old.as_str())] {
                conn.execute(
                    "INSERT INTO subscription_events \
                     (subscription_id, correlation_id, event_type, payload, delivered_at, \
                      delivery_status) VALUES ('sub-3659', ?1, 'memory_store', '{}', ?2, 'pending')",
                    rusqlite::params![cid, at],
                )
                .expect("seed");
            }
        }
        let report = run_local_collect(&env.db_path);
        let wh = find(&report, "Webhook");
        assert_eq!(fact(wh, "audit_rows_pending"), "2");
        assert_eq!(fact(wh, "audit_rows_pending_stale"), "1");
        assert_eq!(wh.severity, Severity::Warning);
        assert!(
            wh.note.as_deref().is_some_and(|n| n.contains("#3659")),
            "note must name the lost status update: {:?}",
            wh.note
        );
    }

    // -------------------------------------------------------------------
    // Severity rule cases — DB-backed
    // -------------------------------------------------------------------

    #[test]
    fn corrupt_governance_section_is_critical_and_lists_every_standard_4285() {
        use crate::storage::CorruptStandard;
        let none = section_corrupt_governance_4285(Ok(Vec::new()), "sqlite");
        assert!(matches!(none.severity, Severity::Info));
        let two = section_corrupt_governance_4285(
            Ok(vec![
                CorruptStandard {
                    namespace: "a".into(),
                    standard_id: "s1".into(),
                    error: "e1".into(),
                },
                CorruptStandard {
                    namespace: "b".into(),
                    standard_id: "s2".into(),
                    error: "e2".into(),
                },
            ]),
            "postgres",
        );
        assert!(matches!(two.severity, Severity::Critical));
        assert!(two.facts.iter().any(|(k, _)| k == "corrupt::a"));
        assert!(two.facts.iter().any(|(k, _)| k == "corrupt::b"));
        assert!(two.note.as_deref().unwrap_or("").contains("Owner"));
        let unread = section_corrupt_governance_4285(Err(anyhow::anyhow!("boom")), "sqlite");
        assert!(matches!(unread.severity, Severity::Critical));
    }

    #[test]
    fn governance_section_critical_when_pending_older_than_24h() {
        let env = TestEnv::fresh();
        // Open the DB once to materialize schema, then write a pending row.
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let twenty_five_hours_ago =
                (chrono::Utc::now() - chrono::Duration::hours(25)).to_rfc3339();
            conn.execute(
                "INSERT INTO pending_actions \
                 (id, action_type, namespace, payload, requested_by, requested_at, status) \
                 VALUES ('p1', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
                params![twenty_five_hours_ago],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let gov = find(&report, "Governance");
        assert_eq!(gov.severity, Severity::Critical);
        assert!(gov.note.as_ref().unwrap().contains("24h"));
        // pending_actions_total reflects the row.
        assert_eq!(fact(gov, "pending_actions_total"), "1");
        // overall picks the Critical from Governance.
        assert_eq!(report.overall, Severity::Critical);
    }

    #[test]
    fn governance_section_info_when_pending_younger_than_24h() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let one_hour_ago = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
            conn.execute(
                "INSERT INTO pending_actions \
                 (id, action_type, namespace, payload, requested_by, requested_at, status) \
                 VALUES ('p2', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
                params![one_hour_ago],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let gov = find(&report, "Governance");
        // 1h pending — under the 24h threshold; Info, no critical bump.
        assert_eq!(gov.severity, Severity::Info);
        assert_eq!(fact(gov, "pending_actions_total"), "1");
        // The age fact is set to a numeric string, not "queue_empty".
        let age_str = fact(gov, "oldest_pending_age_secs");
        assert!(
            age_str.parse::<i64>().is_ok(),
            "expected numeric age, got {age_str}"
        );
    }

    #[test]
    fn governance_section_warns_on_approved_without_marker_4345() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO pending_actions \
                 (id, action_type, namespace, payload, requested_by, requested_at, status) \
                 VALUES ('p4345', 'store', 'ns', '{}', 'agent', ?1, 'approved')",
                params![now],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let gov = find(&report, "Governance");
        assert_eq!(fact(gov, "approved_without_marker"), "1");
        assert_eq!(gov.severity, Severity::Warning, "{gov:?}");
    }

    #[test]
    fn sync_section_critical_when_skew_exceeds_600s() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            // last_seen_at = now, last_pulled_at = 1 hour ago → 3600s skew.
            let now = chrono::Utc::now();
            let now_s = now.to_rfc3339();
            let earlier = (now - chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'peer-1', ?1, ?2)",
                params![now_s, earlier],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let sync = find(&report, "Sync");
        assert_eq!(sync.severity, Severity::Critical);
        assert!(sync.note.as_ref().unwrap().contains("600s"));
        assert_eq!(fact(sync, "peer_count"), "1");
        assert_eq!(report.overall, Severity::Critical);
    }

    /// #3655 review rework RE-PIN: fresh data cursors with NO recorded contact
    /// are no longer `Info`. `last_pulled_at` is a data-watermark stamp, not a
    /// contact time, so this row's reachability is UNKNOWN
    /// (`unknown:no_pull_observation`) — a Warning, per the #3646/#3654
    /// standard that a missing observation is never a healthy claim. The
    /// numeric-skew rendering this test originally pinned still holds.
    #[test]
    fn sync_section_info_when_skew_under_threshold() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let now = chrono::Utc::now();
            let now_s = now.to_rfc3339();
            let close = (now - chrono::Duration::seconds(60)).to_rfc3339();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'peer-1', ?1, ?2)",
                params![now_s, close],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let sync = find(&report, "Sync");
        assert_eq!(sync.severity, Severity::Warning, "{sync:?}");
        assert_eq!(
            fact(sync, "peer::me/peer-1::reachability"),
            format!(
                "unknown:{}",
                crate::federation::freshness::UNKNOWN_NO_PULL_OBSERVATION
            )
        );
        // peer_count=1, skew column rendered as a numeric string.
        assert_eq!(fact(sync, "peer_count"), "1");
        let skew = fact(sync, "max_skew_secs");
        assert!(
            skew.parse::<i64>().is_ok(),
            "expected numeric skew, got {skew}"
        );
    }

    #[test]
    fn webhook_section_warning_when_success_rate_below_95() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            // 100 dispatches, 10 failures = 90% success → < 95% threshold.
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO subscriptions \
                 (id, url, events, created_at, dispatch_count, failure_count) \
                 VALUES ('s1', 'http://example/x', '*', ?1, 100, 10)",
                params![now],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let wh = find(&report, "Webhook");
        assert_eq!(wh.severity, Severity::Warning);
        assert!(wh.note.as_ref().unwrap().contains("95%"));
        assert_eq!(fact(wh, "subscription_count"), "1");
        assert_eq!(fact(wh, "dispatched_total"), "100");
        assert_eq!(fact(wh, "failed_total"), "10");
        assert_eq!(fact(wh, "success_rate_pct"), "90.00");
    }

    #[test]
    fn webhook_section_info_when_success_rate_at_or_above_95() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            // 100 dispatches, 3 failures = 97% success.
            conn.execute(
                "INSERT INTO subscriptions \
                 (id, url, events, created_at, dispatch_count, failure_count) \
                 VALUES ('s1', 'http://example/x', '*', ?1, 100, 3)",
                params![now],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let wh = find(&report, "Webhook");
        assert_eq!(wh.severity, Severity::Info);
        assert!(wh.note.is_none());
        assert_eq!(fact(wh, "success_rate_pct"), "97.00");
    }

    #[test]
    fn governance_section_with_namespace_chain_reports_depths() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            for (ns, parent) in [
                ("root", None::<&str>),
                ("a", Some("root")),
                ("a/b", Some("a")),
            ] {
                conn.execute(
                    "INSERT INTO namespace_meta (namespace, parent_namespace, updated_at) \
                     VALUES (?1, ?2, ?3)",
                    params![ns, parent, now],
                )
                .unwrap();
            }
        }
        let report = run_local_collect(&env.db_path);
        let gov = find(&report, "Governance");
        assert_eq!(gov.severity, Severity::Info);
        let depth = fact(gov, "inheritance_depth");
        assert!(depth.contains("d0=") && depth.contains("d1=") && depth.contains("d2="));
        assert_eq!(fact(gov, "namespaces_without_policy"), "3");
    }

    // -------------------------------------------------------------------
    // L1-4 — Reflection Health section tests
    // -------------------------------------------------------------------

    /// Helper: insert a memory with a specific `reflection_depth` directly.
    fn seed_reflection(conn: &rusqlite::Connection, namespace: &str, depth: i32, title: &str) {
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO memories \
             (id, tier, namespace, title, content, tags, priority, confidence, source, \
              access_count, created_at, updated_at, metadata, reflection_depth) \
             VALUES (?, 'mid', ?, ?, 'content', '[]', 5, 1.0, 'test', 0, ?, ?, '{}', ?)",
            rusqlite::params![
                uuid::Uuid::new_v4().to_string(),
                namespace,
                title,
                now,
                now,
                depth
            ],
        )
        .unwrap();
    }

    /// Helper: insert a `reflection.depth_exceeded` signed event.
    fn seed_depth_exceeded_event(conn: &rusqlite::Connection, timestamp: &str) {
        // Route through `append_signed_event` so the cross-row chain
        // (v34, #698 V-4 closeout) is populated correctly. The
        // helper used a raw INSERT before v34 because there was no
        // chain to populate; v34's UNIQUE INDEX on `sequence`
        // tolerates the raw NULL-sequence shape but the seeded
        // events would not chain-verify, which complicates any
        // downstream doctor probe that walks the chain.
        let event = crate::signed_events::SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "test-agent".to_string(),
            event_type: crate::signed_events::event_types::REFLECTION_DEPTH_EXCEEDED.to_string(),
            payload_hash: vec![0xaa],
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: timestamp.to_string(),
            ..crate::signed_events::SignedEvent::default()
        };
        crate::signed_events::append_signed_event(conn, &event).unwrap();
    }

    #[test]
    fn reflection_health_section_empty_db_is_info_no_reflections() {
        let env = TestEnv::fresh();
        let report = run_local_collect(&env.db_path);
        let rh = find(&report, "Reflection Health");
        assert_eq!(rh.severity, Severity::Info);
        assert_eq!(fact(rh, "reflections_observed"), "none");
        assert_eq!(fact(rh, "depth_limit_refusals_24h"), "0");
        assert_eq!(fact(rh, "depth_limit_refusals_all_time"), "0");
    }

    #[test]
    fn reflection_health_section_depth_distribution_counts() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            // ns-alpha: 3 depth-0, 2 depth-1, 1 depth-2
            seed_reflection(&conn, "ns-alpha", 0, "base-1");
            seed_reflection(&conn, "ns-alpha", 0, "base-2");
            seed_reflection(&conn, "ns-alpha", 0, "base-3");
            seed_reflection(&conn, "ns-alpha", 1, "refl-1");
            seed_reflection(&conn, "ns-alpha", 1, "refl-2");
            seed_reflection(&conn, "ns-alpha", 2, "refl-3");
            // ns-beta: 1 depth-1
            seed_reflection(&conn, "ns-beta", 1, "beta-refl-1");
        }
        let report = run_local_collect(&env.db_path);
        let rh = find(&report, "Reflection Health");
        // Both namespaces have reflected memories, so no "none" entry.
        assert!(
            rh.facts.iter().all(|(k, _)| k != "reflections_observed"),
            "reflections_observed key should be absent when reflections exist"
        );
        // ns-alpha dist fact should be present.
        let alpha_dist = rh
            .facts
            .iter()
            .find(|(k, _)| k == "ns::ns-alpha::dist")
            .map(|(_, v)| v.as_str());
        assert!(alpha_dist.is_some(), "ns::ns-alpha::dist fact missing");
        let alpha_str = alpha_dist.unwrap();
        assert!(
            alpha_str.contains("depth-0=3"),
            "expected depth-0=3 in '{alpha_str}'"
        );
        assert!(
            alpha_str.contains("depth-1=2"),
            "expected depth-1=2 in '{alpha_str}'"
        );
        assert!(
            alpha_str.contains("depth-2=1"),
            "expected depth-2=1 in '{alpha_str}'"
        );
        assert!(
            alpha_str.contains("depth-3+=0"),
            "expected depth-3+=0 in '{alpha_str}'"
        );
        // ns-beta dist fact.
        let beta_dist = rh
            .facts
            .iter()
            .find(|(k, _)| k == "ns::ns-beta::dist")
            .map(|(_, v)| v.as_str());
        assert!(beta_dist.is_some(), "ns::ns-beta::dist fact missing");
        let beta_str = beta_dist.unwrap();
        assert!(
            beta_str.contains("depth-1=1"),
            "expected depth-1=1 in '{beta_str}'"
        );
    }

    #[test]
    fn reflection_health_warn_when_max_depth_approaches_cap() {
        // max_depth = 2 triggers WARN (cap=3, warn threshold >=2).
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            seed_reflection(&conn, "deep-ns", 2, "depth2-refl");
        }
        let report = run_local_collect(&env.db_path);
        let rh = find(&report, "Reflection Health");
        assert_eq!(rh.severity, Severity::Warning);
        let note = rh
            .note
            .as_ref()
            .expect("expected a note when depth approaches cap");
        assert!(
            note.contains("deep-ns"),
            "note should name the namespace, got: {note}"
        );
        assert!(note.contains("cap"), "note should mention cap, got: {note}");
    }

    #[test]
    fn reflection_health_warn_on_depth_limit_refusals_24h() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            // One refusal 1h ago → within 24h window.
            let one_hour_ago = (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
            seed_depth_exceeded_event(&conn, &one_hour_ago);
        }
        let report = run_local_collect(&env.db_path);
        let rh = find(&report, "Reflection Health");
        assert_eq!(rh.severity, Severity::Warning);
        assert_eq!(fact(rh, "depth_limit_refusals_24h"), "1");
        assert_eq!(fact(rh, "depth_limit_refusals_all_time"), "1");
        let note = rh.note.as_ref().expect("expected note on refusals");
        assert!(
            note.contains("refusal"),
            "note should mention refusal, got: {note}"
        );
    }

    #[test]
    fn reflection_health_old_refusals_do_not_trigger_24h_warn() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            // Refusal 48h ago — outside 24h window.
            let old = (chrono::Utc::now() - chrono::Duration::hours(48)).to_rfc3339();
            seed_depth_exceeded_event(&conn, &old);
        }
        let report = run_local_collect(&env.db_path);
        let rh = find(&report, "Reflection Health");
        // 24h count should be 0, no WARN.
        assert_eq!(fact(rh, "depth_limit_refusals_24h"), "0");
        // All-time counter still sees it.
        assert_eq!(fact(rh, "depth_limit_refusals_all_time"), "1");
        // No 24h refusal → severity stays Info (unless depth approaches cap).
        assert_eq!(rh.severity, Severity::Info);
    }

    #[test]
    fn reflection_health_totals_per_namespace() {
        let env = TestEnv::fresh();
        let recent = (chrono::Utc::now() - chrono::Duration::minutes(30)).to_rfc3339();
        let old = (chrono::Utc::now() - chrono::Duration::days(10)).to_rfc3339();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            // ns-new: one reflection created 30 min ago (24h + 7d + all_time)
            conn.execute(
                "INSERT INTO memories \
                 (id, tier, namespace, title, content, tags, priority, confidence, source, \
                  access_count, created_at, updated_at, metadata, reflection_depth) \
                 VALUES (?, 'mid', 'ns-new', 'new-refl', 'c', '[]', 5, 1.0, 'test', 0, ?, ?, '{}', 1)",
                rusqlite::params![uuid::Uuid::new_v4().to_string(), recent, recent],
            )
            .unwrap();
            // ns-old: one reflection created 10 days ago (all_time only)
            conn.execute(
                "INSERT INTO memories \
                 (id, tier, namespace, title, content, tags, priority, confidence, source, \
                  access_count, created_at, updated_at, metadata, reflection_depth) \
                 VALUES (?, 'mid', 'ns-old', 'old-refl', 'c', '[]', 5, 1.0, 'test', 0, ?, ?, '{}', 1)",
                rusqlite::params![uuid::Uuid::new_v4().to_string(), old, old],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let rh = find(&report, "Reflection Health");
        // ns-new: 24h=1, 7d=1, all_time=1
        let new_totals = rh
            .facts
            .iter()
            .find(|(k, _)| k == "ns::ns-new::totals")
            .map(|(_, v)| v.as_str())
            .expect("ns::ns-new::totals fact missing");
        assert!(
            new_totals.contains("24h=1"),
            "expected 24h=1 in '{new_totals}'"
        );
        assert!(
            new_totals.contains("7d=1"),
            "expected 7d=1 in '{new_totals}'"
        );
        assert!(
            new_totals.contains("all_time=1"),
            "expected all_time=1 in '{new_totals}'"
        );
        // ns-old: 24h=0, 7d=0, all_time=1
        let old_totals = rh
            .facts
            .iter()
            .find(|(k, _)| k == "ns::ns-old::totals")
            .map(|(_, v)| v.as_str())
            .expect("ns::ns-old::totals fact missing");
        assert!(
            old_totals.contains("24h=0"),
            "expected 24h=0 in '{old_totals}'"
        );
        assert!(
            old_totals.contains("7d=0"),
            "expected 7d=0 in '{old_totals}'"
        );
        assert!(
            old_totals.contains("all_time=1"),
            "expected all_time=1 in '{old_totals}'"
        );
    }

    #[test]
    fn reflection_health_json_output_parseable_and_has_section() {
        let mut env = TestEnv::fresh();
        // Seed one reflection so the section has content.
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            seed_reflection(&conn, "ns-json", 1, "json-refl");
        }
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: true,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        // A depth-1 reflection does not warn (threshold is >=2).
        assert_eq!(exit, 0);
        let v: serde_json::Value = serde_json::from_str(env.stdout_str()).expect("JSON must parse");
        let sections = v["sections"].as_array().expect("sections is array");
        let rh_section = sections
            .iter()
            .find(|s| s["name"] == "Reflection Health")
            .expect("Reflection Health section must be in JSON output");
        assert_eq!(rh_section["severity"], "info");
        assert!(rh_section["facts"].is_array(), "facts must be a JSON array");
    }

    // -------------------------------------------------------------------
    // run() entry point — JSON / text / exit code branches
    // -------------------------------------------------------------------

    #[test]
    fn run_emits_json_when_json_flag_set() {
        let mut env = TestEnv::fresh();
        materialize_empty_schema(&env.db_path);
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: true,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        // Healthy fresh DB → exit 0.
        assert_eq!(exit, 0);
        let s = env.stdout_str();
        let v: serde_json::Value = serde_json::from_str(s).expect("JSON output must parse");
        assert_eq!(v["mode"], "local");
        assert!(v["sections"].is_array());
        assert!(v["overall"].is_string());
    }

    #[test]
    fn run_emits_text_by_default() {
        let mut env = TestEnv::fresh();
        materialize_empty_schema(&env.db_path);
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: false,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 0);
        let s = env.stdout_str();
        // Header + section labels.
        assert!(s.contains("ai-memory doctor — local mode"));
        if crate::build_features::has_feature("sqlcipher") {
            assert!(s.contains("[INFO] Storage"));
        } else {
            assert!(s.contains("[WARN] Storage"));
            assert!(s.contains("unencrypted at rest"));
        }
        assert!(s.contains("[INFO] Index"));
        assert!(s.contains("[N/A ] Capabilities"));
        // The label-prefixed fact key column is left-padded to 32 chars
        // (smoke check that the format string compiles).
        assert!(s.contains("total_memories"));
    }

    #[test]
    fn run_returns_exit_2_on_critical() {
        let mut env = TestEnv::fresh();
        // Inject a 25h-old pending action → Governance CRIT → overall CRIT.
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let twenty_five_hours_ago =
                (chrono::Utc::now() - chrono::Duration::hours(25)).to_rfc3339();
            conn.execute(
                "INSERT INTO pending_actions \
                 (id, action_type, namespace, payload, requested_by, requested_at, status) \
                 VALUES ('p1', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
                params![twenty_five_hours_ago],
            )
            .unwrap();
        }
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: true,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 2);
        // JSON overall is "critical".
        let v: serde_json::Value = serde_json::from_str(env.stdout_str()).unwrap();
        assert_eq!(v["overall"], "critical");
    }

    #[test]
    fn run_warning_keeps_exit_0_without_fail_on_warn() {
        let mut env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO subscriptions \
                 (id, url, events, created_at, dispatch_count, failure_count) \
                 VALUES ('s1', 'https://x', '*', ?1, 10, 5)",
                params![now],
            )
            .unwrap();
        }
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: false,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 0, "warning without --fail-on-warn must keep exit 0");
        assert!(env.stdout_str().contains("[WARN] Webhook"));
    }

    #[test]
    fn run_warning_returns_exit_1_with_fail_on_warn() {
        let mut env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let now = chrono::Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO subscriptions \
                 (id, url, events, created_at, dispatch_count, failure_count) \
                 VALUES ('s1', 'https://x', '*', ?1, 10, 5)",
                params![now],
            )
            .unwrap();
        }
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: false,
                fail_on_warn: true,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 1, "--fail-on-warn must promote warning to exit 1");
    }

    #[test]
    fn run_critical_is_exit_2_even_without_fail_on_warn() {
        let mut env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let twenty_five_hours_ago =
                (chrono::Utc::now() - chrono::Duration::hours(25)).to_rfc3339();
            conn.execute(
                "INSERT INTO pending_actions \
                 (id, action_type, namespace, payload, requested_by, requested_at, status) \
                 VALUES ('p1', 'store', 'ns', '{}', 'agent', ?1, 'pending')",
                params![twenty_five_hours_ago],
            )
            .unwrap();
        }
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let exit = run(
            &db_path,
            &DoctorArgs {
                remote: None,
                json: false,
                fail_on_warn: false,
                ..DoctorArgs::default()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 2);
    }

    // -------------------------------------------------------------------
    // run() — corrupt DB path: db::open() fails → CRITICAL Storage section.
    // -------------------------------------------------------------------

    #[test]
    fn local_run_on_unopenable_db_preserves_independent_sections_3582() {
        let tmp = tempfile::tempdir().unwrap();
        let bad = tmp.path().join("not-a-db.db");
        // Write garbage so SQLite refuses to open it.
        std::fs::write(&bad, b"this is not a sqlite database, it's just text").unwrap();
        let report = run_local_collect(&bad);
        // #3166 — Configuration always renders; #3147 — Identity still
        // renders (the keystore is independent of the database); #3582
        // peer authorization renders before the database open and Identity;
        // #3700 the deployment-shape detector renders second (the #3714
        // declared-shape section is absent under skip_config), with the
        // registry signal left `unobservable` because the store never opened;
        // #3705 the transit section renders third, with the webhook census
        // left `unobservable` for the same reason; #3651 the logging
        // pipeline renders fourth (it is independent of the database too);
        // #3975 the audit trail renders fifth, for the same reason.
        // Storage is the Critical failure.
        // #4199 — the forensic log section is filesystem-only and renders
        // before the database open too.
        assert_eq!(report.sections.len(), 10);
        assert_eq!(report.sections[0].name, "Configuration");
        assert_eq!(report.sections[1].name, SECTION_DEPLOYMENT_SHAPE_DETECTOR);
        assert_eq!(
            fact(&report.sections[1], "registered_agents"),
            "unobservable",
            "#3700: an unopened store is unobservable, never an empty registry"
        );
        assert_eq!(report.sections[2].name, SECTION_TRANSIT_ENCRYPTION);
        assert_eq!(
            fact(&report.sections[2], "webhook_plaintext_targets"),
            "unobservable",
            "#3705: an unopened store is unobservable, never zero plaintext targets"
        );
        assert_eq!(report.sections[3].name, "Logging pipeline (#3651)");
        assert_eq!(report.sections[4].name, "Audit trail (#3975)");
        assert_eq!(report.sections[5].name, "Federation peer authorization");
        assert_eq!(report.sections[6].name, SECTION_FORENSIC_LOG);
        assert_eq!(report.sections[7].name, SECTION_IDENTITY);
        // #3717 — the key posture is filesystem-only and renders even when
        // the database will not open.
        assert_eq!(report.sections[8].name, SECTION_KEY_POSTURE);
        let storage = &report.sections[9];
        assert_eq!(storage.name, "Storage");
        assert_eq!(storage.severity, Severity::Critical);
        // overall is computed from the sections; Storage is Critical.
        assert_eq!(report.overall, Severity::Critical);
        assert!(storage.note.as_ref().unwrap().contains("could not open"));
    }

    // -------------------------------------------------------------------
    // #4199 / #4203 — forensic log section
    // -------------------------------------------------------------------

    fn forensic_report(
        tail: std::result::Result<Option<String>, String>,
        future: &[&str],
    ) -> crate::governance::audit::ForensicTailReport {
        crate::governance::audit::ForensicTailReport {
            dir: PathBuf::from("/var/lib/ai-memory/audit"),
            tail,
            future_dated: future.iter().map(PathBuf::from).collect(),
            not_writable: None,
        }
    }

    /// #4302 — a sink that cannot append is Critical, with the cause named.
    #[test]
    fn forensic_section_is_critical_when_the_log_is_not_writable_4302() {
        let mut report = forensic_report(Ok(Some("ef".repeat(32))), &[]);
        report.not_writable = Some("the forensic directory is not writable: EACCES".into());
        let s = section_forensic_log_4199(&report);
        assert_eq!(s.severity, Severity::Critical);
        assert_eq!(fact(&s, "writable"), "NO");
        assert!(fact(&s, "write_cause").contains("EACCES"));
    }

    #[test]
    fn forensic_section_is_info_for_a_healthy_or_empty_chain_4199() {
        for tail in [Ok(None), Ok(Some("ab".repeat(32)))] {
            let s = section_forensic_log_4199(&forensic_report(tail, &[]));
            assert_eq!(s.name, SECTION_FORENSIC_LOG);
            assert_eq!(s.severity, Severity::Info);
        }
    }

    #[test]
    fn forensic_section_is_critical_and_names_the_cause_when_unavailable_4199() {
        let s = section_forensic_log_4199(&forensic_report(Err("disk read failed".into()), &[]));
        assert_eq!(s.severity, Severity::Critical);
        assert_eq!(fact(&s, FACT_CHAIN_TAIL), "UNAVAILABLE");
        assert_eq!(fact(&s, "cause"), "disk read failed");
    }

    #[test]
    fn forensic_section_is_critical_for_a_future_dated_file_4203() {
        let s = section_forensic_log_4199(&forensic_report(
            Ok(Some("cd".repeat(32))),
            &["/var/lib/ai-memory/audit/forensic-2099-01-01.jsonl"],
        ));
        assert_eq!(s.severity, Severity::Critical);
        assert!(fact(&s, "future_dated_files").contains("forensic-2099-01-01.jsonl"));
    }

    // -------------------------------------------------------------------
    // #3651 — logging pipeline section
    // -------------------------------------------------------------------

    fn pipeline_status(
        state: crate::logging::LogPipelineState,
    ) -> crate::logging::LogPipelineStatus {
        crate::logging::LogPipelineStatus {
            state,
            sink: None,
            records_delivered: None,
            write_failures: None,
            queue_dropped: None,
            last_delivery_unix_ms: None,
            failure: None,
        }
    }

    #[test]
    fn audit_section_severity_follows_the_trail_3975() {
        use crate::audit::{AuditTrailState, AuditTrailStatus};
        let off = AuditTrailStatus {
            state: AuditTrailState::NotActive,
            records_written: None,
            write_failures: None,
            last_write_unix_ms: None,
            fail_closed: false,
            latched: false,
        };
        assert_eq!(
            section_audit_trail_3975(&off, false).severity,
            Severity::Info
        );
        let refused = section_audit_trail_3975(&off, true);
        assert_eq!(
            refused.severity,
            Severity::Critical,
            "enabled but not recording"
        );
        assert_eq!(fact(&refused, "state"), "NOT RECORDING");
        let healthy = AuditTrailStatus {
            state: AuditTrailState::Active,
            records_written: Some(7),
            write_failures: Some(0),
            last_write_unix_ms: Some(1_757_000_000_000),
            fail_closed: false,
            latched: false,
        };
        let s = section_audit_trail_3975(&healthy, true);
        assert_eq!(s.severity, Severity::Info);
        assert_eq!(fact(&s, "records_written"), "7");
        let lossy = AuditTrailStatus {
            write_failures: Some(2),
            ..healthy
        };
        let s = section_audit_trail_3975(&lossy, true);
        assert_eq!(
            s.severity,
            Severity::Critical,
            "a lost event is a gap in the trail"
        );
        assert_eq!(fact(&s, "write_failures"), "2");
        assert!(s.note.as_deref().unwrap_or("").contains("LOST"));
        // #4400 — the latch is Critical on its own and says writes are refused.
        let latched = AuditTrailStatus {
            fail_closed: true,
            latched: true,
            ..healthy
        };
        let s = section_audit_trail_3975(&latched, true);
        assert_eq!(
            s.severity,
            Severity::Critical,
            "a latched trail refuses writes"
        );
        assert!(fact(&s, "fail_closed").contains("LATCHED"));
        assert!(s.note.as_deref().unwrap_or("").contains("REFUSES"));
        // #4454 — the knob without a trail is a Warning that names the knob.
        let knob_without_trail = AuditTrailStatus {
            fail_closed: true,
            ..off
        };
        let s = section_audit_trail_3975(&knob_without_trail, false);
        assert_eq!(s.severity, Severity::Warning, "the knob guards nothing");
        assert!(fact(&s, "fail_closed").contains(crate::audit::REQUIRE_AUDIT_TRAIL_ENV));
        assert!(s.note.as_deref().unwrap_or("").contains("[audit].enabled"));
        let armed = AuditTrailStatus {
            fail_closed: true,
            ..healthy
        };
        let s = section_audit_trail_3975(&armed, true);
        assert_eq!(s.severity, Severity::Info, "armed but healthy");
        assert!(fact(&s, "fail_closed").starts_with("on"));
    }

    #[test]
    fn logging_section_is_info_when_not_configured_3651() {
        let s = section_logging_pipeline_3651(&pipeline_status(
            crate::logging::LogPipelineState::NotConfigured,
        ));
        assert_eq!(s.severity, Severity::Info);
        assert!(s.note.is_none());
    }

    #[test]
    fn logging_section_is_critical_and_names_the_error_when_failed_3651() {
        let mut status = pipeline_status(crate::logging::LogPipelineState::Failed);
        status.sink = Some(crate::config::LogSink::Syslog);
        status.failure = Some("requires a build with `--features syslog`".into());
        let s = section_logging_pipeline_3651(&status);
        assert_eq!(s.severity, Severity::Critical);
        assert!(s.facts.contains(&("sink".into(), "syslog".into())));
        assert!(
            s.facts
                .iter()
                .any(|(k, v)| k == "error" && v.contains("--features syslog"))
        );
        assert!(s.note.as_deref().is_some_and(|n| n.contains("exit 78")));
    }

    #[test]
    fn logging_section_warns_when_an_active_sink_lost_records_3651() {
        let mut status = pipeline_status(crate::logging::LogPipelineState::Active);
        status.sink = Some(crate::config::LogSink::File);
        status.records_delivered = Some(10);
        status.write_failures = Some(0);
        status.queue_dropped = Some(0);
        status.last_delivery_unix_ms = Some(1_700_000_000_000);
        let clean = section_logging_pipeline_3651(&status);
        assert_eq!(clean.severity, Severity::Info);
        assert!(
            clean
                .facts
                .contains(&("records_delivered".into(), "10".into()))
        );

        status.queue_dropped = Some(3);
        let lossy = section_logging_pipeline_3651(&status);
        assert_eq!(lossy.severity, Severity::Warning);
        assert!(lossy.facts.contains(&("queue_dropped".into(), "3".into())));
    }

    // -------------------------------------------------------------------
    // Render helpers
    // -------------------------------------------------------------------

    #[test]
    fn render_text_emits_section_note_when_present() {
        let r = mk_report(vec![ReportSection {
            name: "Sync".into(),
            severity: Severity::Critical,
            facts: vec![("max_skew_secs".into(), "9999".into())],
            note: Some("peer mesh is drifting".into()),
        }]);
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        render_text(&r, &mut out).unwrap();
        let s = String::from_utf8(stdout).unwrap();
        assert!(s.contains("[CRIT] Sync"));
        assert!(s.contains("note: peer mesh is drifting"));
        assert!(s.contains("max_skew_secs"));
        assert!(s.contains("9999"));
    }

    // -------------------------------------------------------------------
    // Remote (--remote) mode — wiremock-driven HTTP fixtures
    // -------------------------------------------------------------------

    /// Helper: run `run_remote` from a multi-thread tokio test by spawning
    /// the blocking reqwest call onto the spawn_blocking pool.
    async fn run_remote_in_blocking(url: String, db_path: PathBuf) -> Report {
        tokio::task::spawn_blocking(move || {
            let mut r = run_remote(&url, &db_path, &RemoteAuth::default());
            r.compute_overall();
            r
        })
        .await
        .unwrap()
    }

    use std::path::PathBuf;

    // ---- #2815 — doctor --remote transport auth -------------------------

    /// The certified posture gates on `X-API-Key`. Pre-#2815 `doctor
    /// --remote` had no way to present one, so the probe 401'd and every
    /// section rendered `critical` — a certified Postgres deployment had NO
    /// working first-party doctor path. The mock below only answers a
    /// request that carries the header, so a regression re-breaks this test.
    #[tokio::test(flavor = "multi_thread")]
    async fn remote_presents_api_key_header_2815() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .and(header(crate::HEADER_API_KEY, "s3cret-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "feature_tier": "keyword",
                "features": { "recall_mode_active": "keyword_only" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/stats"))
            .and(header(crate::HEADER_API_KEY, "s3cret-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"total": 7})))
            .mount(&server)
            .await;

        let env = TestEnv::fresh();
        let url = server.uri();
        let db_path = env.db_path.clone();
        let report = tokio::task::spawn_blocking(move || {
            let auth = RemoteAuth {
                api_key: Some("s3cret-token".to_string()),
                ..RemoteAuth::default()
            };
            let mut r = run_remote(&url, &db_path, &auth);
            r.compute_overall();
            r
        })
        .await
        .expect("join");

        let cap = find(&report, "Capabilities");
        assert_ne!(
            cap.severity,
            Severity::Critical,
            "an api-key-gated daemon must be reachable: {cap:?}"
        );
        assert_eq!(fact(cap, "schema_version"), "2");
        assert_eq!(fact(find(&report, "Storage"), "total_memories"), "7");
    }

    /// Without the key the SAME daemon is unreachable — proving the header,
    /// not something else, is what made the test above pass.
    #[tokio::test(flavor = "multi_thread")]
    async fn remote_without_api_key_stays_critical_2815() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .and(header(crate::HEADER_API_KEY, "s3cret-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Critical);
        assert!(
            cap.note
                .as_deref()
                .unwrap_or_default()
                .contains("could not reach"),
            "must fail LOUD, naming the URL: {cap:?}"
        );
    }

    #[test]
    fn api_key_file_wins_over_argv_key_2815() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let key_path = dir.path().join("api.key");
        // A trailing newline is the common shape of a key file.
        std::fs::write(&key_path, "from-file\n").expect("write key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 test api-key file");
        }
        let args = DoctorArgs {
            api_key: Some("from-argv".to_string()),
            api_key_file: Some(key_path),
            ..DoctorArgs::default()
        };
        assert_eq!(
            resolve_doctor_api_key(&args).expect("resolve"),
            Some("from-file".to_string())
        );
    }

    #[test]
    fn api_key_file_missing_or_empty_fails_loud_2815() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let missing = DoctorArgs {
            api_key_file: Some(dir.path().join("nope.key")),
            ..DoctorArgs::default()
        };
        // A silent fallback to "no api key" would surface as an opaque
        // unreachable-daemon `critical` instead of naming the real fault.
        assert!(resolve_doctor_api_key(&missing).is_err());

        let empty_path = dir.path().join("empty.key");
        std::fs::write(&empty_path, "   \n").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&empty_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 empty api-key file");
        }
        let empty = DoctorArgs {
            api_key_file: Some(empty_path),
            ..DoctorArgs::default()
        };
        assert!(resolve_doctor_api_key(&empty).is_err());
    }

    #[test]
    fn no_transport_flags_resolves_to_no_api_key_2815() {
        // The secure default is unchanged: with no flags the client is the
        // pre-#2815 one.
        assert_eq!(
            resolve_doctor_api_key(&DoctorArgs::default()).expect("resolve"),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_section_capabilities_parses_v2_fields() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "feature_tier": "smart",
                "features": {
                    "recall_mode_active": "hybrid",
                    "reranker_active": "cross_encoder"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/stats"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total": 42,
                "expiring_soon": 1,
                "links_count": 3
            })))
            .mount(&server)
            .await;

        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
        assert_eq!(report.mode, "remote");
        assert!(report.source.starts_with(&server.uri()));
        // Sections: 7 total — Capabilities, Recall, Storage, Index, Governance, Sync, Webhook.
        assert_eq!(report.sections.len(), 7);

        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Info);
        assert_eq!(fact(cap, "schema_version"), "2");
        assert_eq!(fact(cap, "recall_mode_active"), "hybrid");
        assert_eq!(fact(cap, "reranker_active"), "cross_encoder");

        let recall = find(&report, "Recall");
        assert_eq!(fact(recall, "active_recall_mode"), "hybrid");
        assert_eq!(fact(recall, "active_reranker"), "cross_encoder");

        let storage = find(&report, "Storage");
        assert_eq!(fact(storage, "total_memories"), "42");
        assert_eq!(fact(storage, "expiring_within_1h"), "1");
        assert_eq!(fact(storage, "links"), "3");

        // Raw-SQL sections must be NotAvailable in remote mode.
        for raw in ["Index", "Governance", "Sync", "Webhook"] {
            let s = find(&report, raw);
            assert_eq!(s.severity, Severity::NotAvailable);
            assert!(fact(s, "hint").contains("--db mode"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_capabilities_silent_degrade_warns_on_capable_tier() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "feature_tier": "semantic",
                "features": {
                    "recall_mode_active": "keyword_only",
                    "reranker_active": "none"
                }
            })))
            .mount(&server)
            .await;
        // /api/v1/stats not mocked → 404 → Storage carries an error fact
        // but no severity bump (severity stays Info per the code path).
        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Warning);
        assert!(cap.note.as_ref().unwrap().contains("silent degradation"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_capabilities_degraded_on_keyword_tier_does_not_warn() {
        // recall_mode=degraded but feature_tier=keyword → no silent-degrade
        // (keyword tier was never expected to run hybrid in the first place).
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "feature_tier": "keyword",
                "features": {
                    "recall_mode_active": "keyword_only",
                    "reranker_active": "none"
                }
            })))
            .mount(&server)
            .await;
        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Info);
        assert!(cap.note.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_capabilities_unreachable_endpoint_is_critical() {
        // Reserve a free port and immediately drop the listener so the
        // connection refusal is deterministic. Doctor's HTTP timeout is
        // 5s; the kernel rejects almost immediately so the test stays
        // well under the per-test timeout.
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!("http://127.0.0.1:{port}");

        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(url, env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Critical);
        assert!(cap.note.as_ref().unwrap().contains("could not reach"));
        assert_eq!(report.overall, Severity::Critical);
    }

    /// #6586 canaries: a `--remote` URL's userinfo and query are credential
    /// channels and must reach no doctor sink.
    const REMOTE_USER_CANARY_6586: &str = "REMOTEUSERCANARY6586";
    const REMOTE_PASS_CANARY_6586: &str = "REMOTEPASSCANARY6586";
    const REMOTE_QUERY_CANARY_6586: &str = "REMOTEQUERYCANARY6586";

    /// Every string a doctor report carries (source, notes, facts), joined.
    fn report_strings_6586(report: &Report) -> String {
        let mut all = vec![report.source.clone()];
        for s in &report.sections {
            all.extend(s.note.clone());
            for (k, v) in &s.facts {
                all.push(format!("{k}={v}"));
            }
        }
        all.join("\n")
    }

    fn assert_no_remote_canary_6586(report: &Report) {
        let all = report_strings_6586(report);
        for (case_idx, canary) in [
            REMOTE_USER_CANARY_6586,
            REMOTE_PASS_CANARY_6586,
            REMOTE_QUERY_CANARY_6586,
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !all.contains(canary),
                "#6586: remote canary #{case_idx} reached a doctor sink"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_unreachable_note_and_source_never_render_credentials_6586() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let url = format!(
            "http://{REMOTE_USER_CANARY_6586}:{REMOTE_PASS_CANARY_6586}@127.0.0.1:{port}/p\
             ?token={REMOTE_QUERY_CANARY_6586}"
        );

        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(url, env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Critical);
        assert_eq!(
            cap.note.as_deref(),
            Some(format!("could not reach http://127.0.0.1:{port}/p").as_str())
        );
        assert_eq!(
            report.source,
            format!(
                "http://127.0.0.1:{port}/p (local db reference: {})",
                env.db_path.display()
            )
        );
        assert_no_remote_canary_6586(&report);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_http_error_fact_never_renders_credentials_6586() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let origin = server.uri();
        let host_port = origin.trim_start_matches("http://");
        let url = format!("http://{REMOTE_USER_CANARY_6586}:{REMOTE_PASS_CANARY_6586}@{host_port}");

        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(url, env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Critical);
        let error = cap
            .facts
            .iter()
            .find(|(k, _)| k == "error")
            .map(|(_, v)| v.as_str());
        assert_eq!(
            error,
            Some(
                format!("HTTP 500 Internal Server Error from {origin}/api/v1/capabilities")
                    .as_str()
            )
        );
        assert_eq!(
            cap.note.as_deref(),
            Some(format!("could not reach {origin}/api/v1/capabilities").as_str())
        );
        assert_no_remote_canary_6586(&report);
    }

    #[test]
    fn remote_url_display_strips_every_credential_channel_6586() {
        let cases = [
            ("https://peer.example:8443/m", "https://peer.example:8443/m"),
            (
                "https://REMOTEUSERCANARY6586:REMOTEPASSCANARY6586@peer.example/m",
                "https://peer.example/m",
            ),
            (
                "https://peer.example/m?token=REMOTEQUERYCANARY6586",
                "https://peer.example/m",
            ),
            (
                "https://peer.example/m#REMOTEQUERYCANARY6586",
                "https://peer.example/m",
            ),
            // #6096 ambiguous authority: the parsed host is credential bytes.
            (
                "http://REMOTEUSERCANARY6586@REMOTEPASSCANARY6586/x@real.example/",
                "http://<redacted-authority>",
            ),
        ];
        for (case_idx, (input, expected)) in cases.iter().enumerate() {
            assert_eq!(
                remote_url_display(input),
                *expected,
                "#6586 remote_url_display case #{case_idx}"
            );
        }
    }

    /// Canary carried by the edge rows; only the documented path-token row
    /// may render it (a peer path is operator config, #3675).
    const REMOTE_EDGE_CANARY_8180: &str = "REMOTECANARY8180";

    /// #8180 / #9307 X-5 - `(input, exact remote_url_display rendering)`:
    /// IPv6, percent-encoded userinfo, `@` and `:` in the password, no
    /// scheme (`user:pass@host`), scp-like, empty, whitespace, a path token
    /// and an opaque `word:REST`.
    const REMOTE_URL_EDGE_ROWS_8180: &[(&str, &str)] = &[
        ("https://[::1]:8443/m", "https://[::1]:8443/m"),
        (
            "https://u:REMOTECANARY8180@[::1]:8443/m",
            "https://[::1]:8443/m",
        ),
        (
            "https://u%40x:p%3AREMOTECANARY8180@peer.example/m",
            "https://peer.example/m",
        ),
        (
            "https://u:p@REMOTECANARY8180@peer.example/m",
            "https://peer.example/m",
        ),
        (
            "https://u:p:REMOTECANARY8180@peer.example/m",
            "https://peer.example/m",
        ),
        (
            "svc:REMOTECANARY8180@peer.example:8080/m",
            "<no scheme>://<unparseable>",
        ),
        (
            "git@peer.example:REMOTECANARY8180.git",
            "<no scheme>://<unparseable>",
        ),
        ("", "<no scheme>://<unparseable>"),
        ("  \t ", "<no scheme>://<unparseable>"),
        (
            "https://peer.example/hook/REMOTECANARY8180",
            "https://peer.example/hook/REMOTECANARY8180",
        ),
        ("word:REMOTECANARY8180", "<no scheme>://<unparseable>"),
    ];

    /// Index of the one row whose rendering keeps a path token by design.
    const REMOTE_PATH_TOKEN_ROW_8180: usize = 9;

    #[test]
    fn remote_url_display_edge_rows_render_exactly_8180() {
        let mut wrong = Vec::new();
        for (row, (input, expected)) in REMOTE_URL_EDGE_ROWS_8180.iter().enumerate() {
            let rendered = remote_url_display(input);
            if row != REMOTE_PATH_TOKEN_ROW_8180 && rendered.contains(REMOTE_EDGE_CANARY_8180) {
                wrong.push(format!("row {row}: the rendering holds the canary"));
            } else if rendered != *expected {
                wrong.push(format!("row {row}: got {rendered:?}, want {expected:?}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "remote_url_display edge rows:\n{}",
            wrong.join("\n")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_capabilities_legacy_v1_renders_not_in_response() {
        // Legacy v0.6.3 capabilities responses don't carry the v2 fields.
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "1"
            })))
            .mount(&server)
            .await;
        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        // Legacy v1 → no severity bump, but missing fields are rendered.
        assert_eq!(cap.severity, Severity::Info);
        assert_eq!(fact(cap, "schema_version"), "1");
        assert_eq!(fact(cap, "recall_mode_active"), "not_in_response");
        assert_eq!(fact(cap, "reranker_active"), "not_in_response");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_doctor_preserves_daemon_peer_finding_3582() {
        use crate::federation::peer_posture::{Allowlist, Observation, evaluate};
        use crate::security_profile::SecurityPosture;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for posture in [SecurityPosture::Standard, SecurityPosture::AsiHard] {
            let daemon_report = evaluate(
                posture,
                Observation::Present,
                Observation::Absent,
                Observation::Absent,
                Observation::Absent,
                Allowlist::Absent,
            );
            let mut caps = crate::config::FeatureTier::Keyword.config().capabilities();
            caps.federation_security = Some(daemon_report);
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/api/v1/capabilities"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&caps))
                .expect(1)
                .mount(&server)
                .await;
            let url = format!("{}/api/v1/capabilities", server.uri());
            let section = tokio::task::spawn_blocking(move || {
                section_capabilities_remote(&url, &RemoteAuth::default())
            })
            .await
            .unwrap();
            assert_eq!(
                section.severity,
                if posture == SecurityPosture::AsiHard {
                    Severity::Critical
                } else {
                    Severity::Warning
                }
            );
            assert_eq!(fact(&section, "outbound_peers"), "present");
            assert_eq!(fact(&section, "inbound_bindings"), "absent");
            assert_eq!(fact(&section, "inbound_enrollment"), "absent");
            assert!(section.note.as_ref().unwrap().contains("#3582"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_run_via_run_entry_uses_remote_mode_string() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "feature_tier": "semantic",
                "features": {
                    "recall_mode_active": "hybrid",
                    "reranker_active": "none"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/stats"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total": 0
            })))
            .mount(&server)
            .await;

        let env_db = TestEnv::fresh().db_path;
        let url = server.uri();
        let (exit, stdout) = tokio::task::spawn_blocking(move || {
            let mut stdout = Vec::<u8>::new();
            let mut stderr = Vec::<u8>::new();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let exit = run(
                &env_db,
                &DoctorArgs {
                    remote: Some(url),
                    json: true,
                    fail_on_warn: false,
                    ..DoctorArgs::default()
                },
                &mut out,
            )
            .unwrap();
            (exit, stdout)
        })
        .await
        .unwrap();
        assert_eq!(exit, 0);
        let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(v["mode"], "remote");
        // Trailing slash on the URL must be normalized.
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_url_trailing_slash_is_trimmed() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "features": {}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/stats"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let env = TestEnv::fresh();
        // Append a trailing slash; format!("{base}/api/v1/...") would
        // otherwise produce a `//api/v1/` path that wiremock would 404.
        let report =
            run_remote_in_blocking(format!("{}/", server.uri()), env.db_path.clone()).await;
        let cap = find(&report, "Capabilities");
        assert_eq!(cap.severity, Severity::Info);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_storage_500_renders_error_without_severity_bump() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/capabilities"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "schema_version": "2",
                "features": {}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/stats"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let env = TestEnv::fresh();
        let report = run_remote_in_blocking(server.uri(), env.db_path.clone()).await;
        let storage = find(&report, "Storage");
        // Storage section preserves Info severity even on 5xx — by spec
        // (remote storage is best-effort; sql truth is the local mode).
        assert_eq!(storage.severity, Severity::Info);
        let err = fact(storage, "error");
        assert!(
            err.contains("HTTP 500"),
            "expected HTTP 500 message, got {err}"
        );
    }

    // ---- v0.6.4-004 — `--tokens` reporter ----

    fn run_tokens_capture(args: TokensArgs) -> (i32, String, String) {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let exit;
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            exit = run_tokens(args, &mut out).expect("run_tokens");
        }
        (
            exit,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    #[test]
    fn run_tokens_human_default_profile_is_core() {
        let (exit, stdout, _stderr) = run_tokens_capture(TokensArgs::default());
        assert_eq!(exit, 0);
        assert!(
            stdout.contains("Active profile: core"),
            "default profile should be core; got: {stdout}"
        );
        // v0.7.0 refactor PR-2 (#793) — tool-count SSOT. The "Full (NN
        // tools loaded)" string is generated from
        // `Profile::full().expected_tool_count()`, so anchor the
        // expected substring on the same constant.
        let n = crate::profile::Profile::full().expected_tool_count();
        let needle = format!("Full   ({n} tools loaded)");
        assert!(
            stdout.contains(&needle),
            "report should include full-profile baseline `{needle}` (canonical \
             from Profile::full().expected_tool_count()); got: {stdout}"
        );
        assert!(
            stdout.contains("Tokenizer: cl100k_base"),
            "report should call out the tokenizer"
        );
    }

    #[test]
    fn run_tokens_json_emits_structured_payload() {
        let args = TokensArgs {
            json: true,
            raw_table: false,
            profile: Some("graph".to_string()),
            hooks: false,
        };
        let (exit, stdout, _) = run_tokens_capture(args);
        assert_eq!(exit, 0);
        let v: serde_json::Value =
            serde_json::from_str(&stdout).expect("--json must emit valid JSON");
        assert_eq!(v["schema_version"], "v0.6.4-tokens-1");
        assert_eq!(v["tokenizer"], "cl100k_base");
        // Token count grows as schemas evolve. Assert the honest
        // cl100k_base range from sizes.rs (5K-22K post-#987 D1.6, upper
        // bound raised 17K->18K->20K->22K across the v0.8.0 #1709 Pillar-1
        // memory_action_* + memory_lease_* + memory_routine_* tools — see
        // `tests/token_budget_guard.rs` for the load-bearing ceilings).
        // The exact-figure invariant lives in
        // `sizes::tests::full_profile_total_in_honest_measured_range`.
        let total = v["full_profile_total_tokens"].as_u64().unwrap();
        let ceiling = u64::try_from(crate::sizes::VERBOSE_FULL_PROFILE_CEILING_TOKENS)
            .expect("verbose ceiling fits u64");
        assert!(
            (5_000..=ceiling).contains(&total),
            "full_profile_total_tokens out of honest range: {total}"
        );
        assert!(v["active_total_tokens"].as_u64().unwrap() > 0);
        // graph profile loads core + graph; both flags true on those rows.
        let families = v["families"].as_array().unwrap();
        let core_row = families.iter().find(|r| r["name"] == "core").unwrap();
        assert_eq!(core_row["loaded"], true);
        let graph_row = families.iter().find(|r| r["name"] == "graph").unwrap();
        assert_eq!(graph_row["loaded"], true);
        let archive_row = families.iter().find(|r| r["name"] == "archive").unwrap();
        assert_eq!(archive_row["loaded"], false);
    }

    #[test]
    fn run_tokens_raw_table_includes_per_tool_rows() {
        let args = TokensArgs {
            json: false,
            raw_table: true,
            profile: None,
            hooks: false,
        };
        let (exit, stdout, _) = run_tokens_capture(args);
        assert_eq!(exit, 0);
        let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        let tools = v["tools"].as_array().unwrap();
        assert_eq!(
            tools.len(),
            crate::profile::Profile::full().expected_tool_count(),
            "raw_table must include every tool — canonical count is the \
             SSOT `Profile::full().expected_tool_count()` (derived from \
             the per-Family `tool_names` slices); no literal is restated"
        );
        // memory_store is in core and must be loaded under the default
        // (core) profile.
        let store = tools
            .iter()
            .find(|t| t["name"] == "memory_store")
            .expect("memory_store row");
        assert_eq!(store["family"], "core");
        assert_eq!(store["loaded_under_active_profile"], true);
    }

    #[test]
    fn run_tokens_invalid_profile_exits_2_with_diagnostic() {
        let args = TokensArgs {
            json: false,
            raw_table: false,
            profile: Some("Core".to_string()),
            hooks: false,
        };
        let (exit, _stdout, stderr) = run_tokens_capture(args);
        assert_eq!(exit, 2, "malformed profile must exit 2");
        assert!(
            stderr.contains("case-sensitive lowercase"),
            "diagnostic should mention case rule; got: {stderr}"
        );
    }

    // ---------- E1 coverage uplift -----------------------------------
    // Targets: run_hooks (json + human), render_hooks_human (config
    // present + missing), --tokens --hooks combo.

    fn run_hooks_capture(args: HooksReportArgs) -> (i32, String, String) {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let exit;
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            exit = run_hooks(args, &mut out).expect("run_hooks");
        }
        (
            exit,
            String::from_utf8(stdout).unwrap(),
            String::from_utf8(stderr).unwrap(),
        )
    }

    /// Builds an in-memory `HookConfig` row for the render tests (the
    /// G3 doctor block renders config shape + zeroed metric
    /// placeholders, so any valid event/mode pair exercises the row
    /// renderer).
    fn mk_hook(command: &str) -> crate::hooks::config::HookConfig {
        crate::hooks::config::HookConfig {
            event: crate::hooks::HookEvent::PostStore,
            command: std::path::PathBuf::from(command),
            priority: 10,
            timeout_ms: 1_000,
            mode: crate::hooks::config::HookMode::Exec,
            enabled: true,
            namespace: "*".to_string(),
            fail_mode: crate::hooks::config::FailMode::Open,
        }
    }

    #[test]
    fn run_hooks_human_default_no_config_lists_zero() {
        // Default path: HookConfig::default_path() may or may not exist
        // on this system, but the loader either returns an empty list
        // (file absent) or whatever is present. With or without, the
        // human-mode header line surfaces.
        let (exit, stdout, _stderr) = run_hooks_capture(HooksReportArgs { json: false });
        assert_eq!(exit, 0);
        assert!(stdout.contains("ai-memory doctor --hooks"));
        assert!(stdout.contains("Hooks loaded:"));
    }

    #[test]
    fn run_hooks_json_emits_schema_versioned_payload() {
        let (exit, stdout, _) = run_hooks_capture(HooksReportArgs { json: true });
        assert_eq!(exit, 0);
        let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(v["schema_version"], "v0.7-hooks-1");
        assert!(v["hooks_loaded"].is_number());
        assert!(v["executors"].is_array());
        assert!(v["timeout_violations"].is_number());
    }

    #[test]
    fn run_tokens_with_hooks_flag_appends_block() {
        // Drives the `args.hooks` arm inside run_tokens (lines 329-331).
        let args = TokensArgs {
            json: false,
            raw_table: false,
            profile: None,
            hooks: true,
        };
        let (exit, stdout, _stderr) = run_tokens_capture(args);
        assert_eq!(exit, 0);
        // Token report + appended hooks block.
        assert!(stdout.contains("ai-memory doctor --tokens"));
        assert!(stdout.contains("ai-memory doctor --hooks"));
    }

    // The `run_hooks` paths that depend on a loaded `hooks.toml` at the
    // operator's real `~/Library/Application Support/ai-memory/hooks.toml`
    // would violate the hermetic-test contract. We instead exercise the
    // inner renderer (`render_hooks_human_with`) directly via the
    // `HookConfig::load_from_str` API — no env mutation, no disk
    // writes to user-owned paths.

    #[test]
    fn render_hooks_human_with_synthetic_hook_renders_row() {
        // Drives render_hooks_human_with lines 414-444 + 446-454 — the
        // hooks-present branch.
        let toml_src = r#"
[[hook]]
event = "post_store"
command = "/usr/local/bin/echo-something-long"
mode = "exec"
namespace = "*"
priority = 5
timeout_ms = 1000
enabled = true
"#;
        let hooks = crate::hooks::config::HookConfig::load_from_str(toml_src).expect("parse hooks");
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let synthetic_path = std::path::PathBuf::from("/tmp/synthetic/hooks.toml");
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            render_hooks_human_with(&mut out, Some(&synthetic_path), &hooks).unwrap();
        }
        let s = String::from_utf8(stdout).unwrap();
        assert!(s.contains("ai-memory doctor --hooks"));
        assert!(s.contains("Config path:"));
        assert!(s.contains("Hooks loaded: 1"));
        // Row carries the truncated file_name.
        assert!(s.contains("echo-something-long") || s.contains("event"));
        assert!(s.contains("Chain class-deadline violations"));
        assert!(s.contains("note: live metrics land"));
    }

    #[test]
    fn render_hooks_human_with_no_hooks_emits_helpful_note() {
        // Drives render_hooks_human_with's hooks.is_empty() branch
        // (lines 418-424) + the path-Some line (lines 414-416).
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let synthetic_path = std::path::PathBuf::from("/some/path/hooks.toml");
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            render_hooks_human_with(&mut out, Some(&synthetic_path), &[]).unwrap();
        }
        let s = String::from_utf8(stdout).unwrap();
        assert!(s.contains("ai-memory doctor --hooks"));
        assert!(s.contains("Config path:"));
        assert!(s.contains("Hooks loaded: 0"));
        assert!(s.contains("(no hooks configured"));
    }

    #[test]
    fn render_hooks_human_with_command_no_filename_falls_back_to_display() {
        // Drives the `.unwrap_or_else(|| h.command.display().to_string())`
        // arm (line 438) — fires when command.file_name() returns None.
        let toml_src = r#"
[[hook]]
event = "post_store"
command = "/"
mode = "exec"
namespace = "*"
priority = 1
timeout_ms = 500
enabled = true
"#;
        // `command = "/"` has no `file_name()`; the fallback uses
        // `display()`.
        let hooks = crate::hooks::config::HookConfig::load_from_str(toml_src).expect("parse hooks");
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            render_hooks_human_with(&mut out, None, &hooks).unwrap();
        }
        let s = String::from_utf8(stdout).unwrap();
        // No `Config path` line because path is None.
        assert!(!s.contains("Config path:"));
        assert!(s.contains("Hooks loaded: 1"));
    }

    /// The happy-path complement of the `/`-fallback test above: a
    /// hook whose command HAS a `file_name()` renders by basename.
    /// (Also the call site that keeps `mk_hook` honest — the three
    /// section tests below were nested inside the previous test fn by
    /// the ee00d8bb coverage lift, so rustc flagged them unnameable
    /// and `mk_hook` dead; this test + the un-nesting restore them.)
    #[test]
    fn render_hooks_human_with_rows_renders_each_hook() {
        let hooks = vec![mk_hook("/usr/local/bin/notify-hook.sh")];
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            render_hooks_human_with(&mut out, None, &hooks).unwrap();
        }
        let s = String::from_utf8(stdout).unwrap();
        assert!(s.contains("Hooks loaded: 1"), "got: {s}");
        assert!(s.contains("notify-hook.sh"), "got: {s}");
    }

    /// #4024 S3 - the postgres transition-identity section renders the count
    /// (Info) and never reports an unreadable count as 0 (Critical).
    #[cfg(feature = "sal-postgres")]
    #[test]
    fn postgres_transition_identities_section_renders_count_and_error_4024() {
        let ok = transition_identities_section_4024(Ok(42));
        assert_eq!(ok.name, SECTION_TRANSITION_IDENTITIES);
        assert_eq!(ok.severity, Severity::Info);
        assert!(
            ok.facts
                .iter()
                .any(|(k, v)| k == FACT_ACTION_TRANSITION_NONCES && v == "42"),
            "facts: {:?}",
            ok.facts
        );
        let bad = transition_identities_section_4024(Err(anyhow::anyhow!("pg down")));
        assert_eq!(bad.severity, Severity::Critical);
        assert!(
            !bad.facts
                .iter()
                .any(|(k, _)| k == FACT_ACTION_TRANSITION_NONCES),
            "an unreadable count must not be rendered as a number: {:?}",
            bad.facts
        );
        assert!(
            bad.facts
                .iter()
                .any(|(k, v)| k == "error" && v.contains("pg down"))
        );
    }

    /// #4024 (vote 4d3ea1c5 item 3) — the Storage section reports the
    /// `action_transition_nonces` row count: 0 on a fresh v101 database and the
    /// real count once an identity is recorded.
    #[test]
    fn storage_section_reports_action_transition_nonce_count_4024() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("doctor-4024.db");
        let conn = crate::db::open(&path).expect("open");
        let fact_of = |c: &rusqlite::Connection| {
            section_storage(c, &path)
                .facts
                .into_iter()
                .find(|(k, _)| k == FACT_ACTION_TRANSITION_NONCES)
                .map(|(_, v)| v)
        };
        assert_eq!(fact_of(&conn).as_deref(), Some("0"), "fresh db: 0 rows");
        conn.execute(
            "INSERT INTO actions (id, namespace, kind, state, title, payload, priority, \
             vector_clock, metadata, created_at, updated_at) \
             VALUES ('a-4024', 'ns', 'k', 'pending', 't', '{}', 5, '{}', '{}', 1, 1)",
            [],
        )
        .expect("seed action");
        conn.execute(
            "INSERT INTO action_transition_nonces \
             (action_id, nonce, from_state, to_state, recorded_at, op_digest, claimed_by) \
             VALUES ('a-4024', x'01', 'pending', 'claimed', 1, x'02', 'ai:doctor')",
            [],
        )
        .expect("seed identity");
        assert_eq!(fact_of(&conn).as_deref(), Some("1"), "one identity row");
    }

    /// #3113 — a healthy, fully-migrated database reports its core relations
    /// complete and does NOT raise the Storage section.
    #[test]
    fn storage_section_reports_core_relations_complete_on_a_healthy_db() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("doctor-3113-ok.db");
        let conn = crate::db::open(&path).expect("open");
        let section = section_storage(&conn, &path);
        assert!(
            section
                .facts
                .iter()
                .any(|(k, v)| k == FACT_CORE_RELATIONS && v.starts_with("complete")),
            "facts: {:?}",
            section.facts
        );
        assert_ne!(
            section.severity,
            Severity::Critical,
            "a healthy database must not raise Storage to Critical"
        );
    }

    /// #3113 — the standing operator signal. A database that LOST a
    /// ladder-only core relation while keeping a high stamp must raise Storage
    /// to Critical and NAME the relation, so the fail-open migration is
    /// visible long after the migration that skipped it.
    #[test]
    fn storage_section_is_critical_when_a_core_relation_was_lost() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("doctor-3113-lost.db");
        drop(crate::db::open(&path).expect("open"));
        let raw = rusqlite::Connection::open(&path).expect("reopen");
        raw.execute_batch(&format!(
            "DROP TABLE IF EXISTS {};",
            crate::storage::schema_integrity::TABLE_GOVERNANCE_RULES
        ))
        .expect("drop core relation");

        let section = section_storage(&raw, &path);
        assert_eq!(
            section.severity,
            Severity::Critical,
            "a lost core relation must raise Storage to Critical: {:?}",
            section.facts
        );
        assert!(
            section.facts.iter().any(|(k, v)| k == FACT_CORE_RELATIONS
                && v.contains(crate::storage::schema_integrity::TABLE_GOVERNANCE_RULES)),
            "the fact must NAME the missing relation: {:?}",
            section.facts
        );
        assert!(
            section.note.as_ref().is_some_and(|n| n.contains("ABSENT")),
            "note: {:?}",
            section.note
        );
    }

    /// A connection with no schema at all: `db::stats` fails, the
    /// Storage section must downgrade to WARN with a `stats_error`
    /// fact, and `dim_violations` renders the pre-P2 `not_observed`
    /// line (prepare on the missing table fails → `Ok(None)`).
    #[test]
    fn storage_section_warns_with_stats_error_on_missing_schema() {
        let conn = rusqlite::Connection::open_in_memory().expect("open_in_memory");
        // #3553 — the fixture models "a FUNNELLED connection whose schema is
        // missing", so it applies the resolved `PRAGMA synchronous` exactly
        // as every `db::open*` funnel does. A raw `open_in_memory` answers
        // SQLite's compiled default (FULL) and the Storage section would —
        // correctly — escalate that funnel drift to Critical; that arm is
        // pinned by `storage_section_flags_unfunnelled_synchronous_drift_3553`
        // below, not by this WARN-shape test.
        conn.pragma_update(
            None,
            crate::storage::connection::PRAGMA_SYNCHRONOUS,
            crate::storage::resolved_synchronous().level.as_str(),
        )
        .expect("mirror the funnel's synchronous level");
        let section = section_storage(&conn, Path::new("/nonexistent/doctor.db"));
        assert_eq!(section.severity, Severity::Warning, "{:?}", section.facts);
        assert!(
            section.facts.iter().any(|(k, _)| k == "stats_error"),
            "facts: {:?}",
            section.facts
        );
        assert!(
            section
                .facts
                .iter()
                .any(|(k, v)| k == "dim_violations" && v.contains("not_observed")),
            "facts: {:?}",
            section.facts
        );
    }

    /// #3553 — a connection this binary did NOT open through a `db::open*`
    /// funnel answers a `PRAGMA synchronous` that DISAGREES with the resolved
    /// level; the Storage section must escalate that to Critical, name both
    /// levels, and say DISAGREES (an open funnel that did not apply the
    /// resolved level is a defect, never a green). Pure in-process: no env
    /// mutation, the drift is planted on the fixture connection itself.
    #[test]
    fn storage_section_flags_unfunnelled_synchronous_drift_3553() {
        use crate::storage::SynchronousLevel;
        let conn = rusqlite::Connection::open_in_memory().expect("open_in_memory");
        let resolved = crate::storage::resolved_synchronous().level;
        let planted = if resolved == SynchronousLevel::Full {
            SynchronousLevel::Normal
        } else {
            SynchronousLevel::Full
        };
        conn.pragma_update(
            None,
            crate::storage::connection::PRAGMA_SYNCHRONOUS,
            planted.as_str(),
        )
        .expect("plant a level that disagrees with the resolved one");
        let section = section_storage(&conn, Path::new("/nonexistent/doctor.db"));
        assert_eq!(
            section.severity,
            Severity::Critical,
            "funnel drift must be Critical: {:?}",
            section.facts
        );
        assert!(
            section
                .facts
                .iter()
                .any(|(k, v)| k == FACT_SYNCHRONOUS && v == planted.as_str()),
            "the live fact must name the planted level: {:?}",
            section.facts
        );
        assert!(
            section
                .note
                .as_ref()
                .is_some_and(|n| n.contains("DISAGREES")),
            "note: {:?}",
            section.note
        );
    }

    /// Index section near-capacity arm: ≥95k embedded rows must WARN
    /// with the MAX_ENTRIES note. The section only counts
    /// `embedding IS NOT NULL`, so a minimal single-column table keeps
    /// the fixture cheap (one recursive-CTE insert, no full schema).
    /// #2167 §6 — the census section WARNs on a heterogeneous corpus and
    /// reports the reembed-pending / unverified counts.
    #[test]
    fn embedding_space_census_warns_on_heterogeneous_corpus_2167() {
        let dir = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".local-runs")
            .join("doctor-census-2167");
        std::fs::create_dir_all(&dir).ok();
        let path = dir.join(format!("{}.db", uuid::Uuid::new_v4()));
        let conn = db::open(&path).expect("open db");

        // NOTE: deliberately does NOT touch the process-wide active-space
        // global (parallel lib tests share it) — the heterogeneity WARN fires
        // on `distinct_non_null > 1 OR any NULL` independent of the active fp,
        // and unverified NULL rows are always reembed-pending.
        let active = crate::embeddings::embedding_space_fingerprint("nomic-embed-text");
        let foreign = crate::embeddings::embedding_space_fingerprint("granite-embedding");

        let mk = |title: &str| crate::models::Memory {
            id: uuid::Uuid::new_v4().to_string(),
            namespace: "test".into(),
            title: title.into(),
            content: "body".into(),
            created_at: chrono::Utc::now().to_rfc3339(),
            updated_at: chrono::Utc::now().to_rfc3339(),
            version: 1,
            ..crate::models::Memory::default()
        };
        let a = db::insert(&conn, &mk("a")).unwrap();
        let f = db::insert(&conn, &mk("f")).unwrap();
        let n = db::insert(&conn, &mk("n")).unwrap();
        db::set_embedding(&conn, &a, &[1.0, 0.0, 0.0, 0.0], &active).unwrap();
        db::set_embedding(&conn, &f, &[0.0, 1.0, 0.0, 0.0], &foreign).unwrap();
        db::set_embedding(&conn, &n, &[0.0, 0.0, 1.0, 0.0], &active).unwrap();
        conn.execute(
            "UPDATE memories SET embedding_space = NULL WHERE id = ?1",
            rusqlite::params![n],
        )
        .unwrap();

        let section = section_embedding_space_census_2167(&conn);
        assert_eq!(
            section.severity,
            Severity::Warning,
            "2 distinct non-null spaces + 1 unverified row = heterogeneous"
        );
        let facts: std::collections::HashMap<_, _> = section.facts.iter().cloned().collect();
        assert_eq!(
            facts.get("distinct_non_null_spaces").map(String::as_str),
            Some("2")
        );
        assert_eq!(facts.get("unverified_rows").map(String::as_str), Some("1"));
        // The NULL (unverified) row is always reembed-pending regardless of the
        // active space; the note names the heal commands.
        assert_eq!(facts.get("reembed_pending").map(String::as_str), Some("1"));
        assert!(
            section
                .note
                .as_deref()
                .unwrap_or_default()
                .contains("reembed")
        );
    }

    #[test]
    fn index_section_warns_when_hnsw_within_5pct_of_cap() {
        let conn = rusqlite::Connection::open_in_memory().expect("open_in_memory");
        conn.execute_batch(
            "CREATE TABLE memories(embedding BLOB);
             INSERT INTO memories(embedding)
             WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 95000)
             SELECT x FROM c;",
        )
        .expect("seed 95k embedded rows");
        let section = section_index(&conn);
        assert_eq!(section.severity, Severity::Warning);
        let note = section.note.as_deref().expect("note must explain the cap");
        assert!(note.contains("within 5%"), "note: {note}");
        assert!(
            section
                .facts
                .iter()
                .any(|(k, v)| k == "hnsw_size_estimate" && v == "95000"),
            "facts: {:?}",
            section.facts
        );
    }

    /// #3655 — a row whose cursor cannot be read is an INVALID row: counted,
    /// named with the offending column, and a Warning. It was previously
    /// skipped by the probe and the section stayed Info ("not_observed").
    #[test]
    fn sync_section_warns_on_malformed_cursor_3655() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'peer-1', '2026-01-01T00:00:00Z', 'not-a-timestamp')",
                [],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let sync = find(&report, "Sync");
        assert_eq!(sync.severity, Severity::Warning, "{sync:?}");
        assert_eq!(fact(sync, FACT_PEER_COUNT), "1");
        assert_eq!(fact(sync, FACT_INVALID_ROWS), "1");
        assert!(fact(sync, "peer::me/peer-1::invalid").contains("last_pulled_at"));
        assert_eq!(fact(sync, FACT_STALE_PEERS), "0");
        assert_eq!(fact(sync, FACT_MAX_SKEW_SECS), "not_observed");
        assert!(
            sync.note
                .as_deref()
                .unwrap_or_default()
                .contains("cannot be read")
        );
    }

    /// #3655 — an unreadable `sync_state` is a FAILED probe: Critical, and
    /// never reported as a single-node deployment. Pre-fix the COUNT error
    /// became `peer_count = 0` → N/A with the single-node note.
    #[test]
    fn sync_section_critical_when_sync_state_unreadable_3655() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            conn.execute_batch("DROP TABLE sync_state;").unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let sync = find(&report, "Sync");
        assert_eq!(sync.severity, Severity::Critical, "{sync:?}");
        assert_eq!(fact(sync, "sync_state"), SYNC_STATE_UNREADABLE);
        assert!(fact(sync, "sync_query_error").contains("sync_state"));
        assert!(
            sync.facts.iter().all(|(k, _)| k != FACT_PEER_COUNT),
            "{sync:?}"
        );
        assert!(
            !sync
                .note
                .as_deref()
                .unwrap_or_default()
                .contains("single-node deployment or")
        );
        assert_eq!(report.overall, Severity::Critical);
    }

    /// #3655 — the audit's headline case: both cursors EQUAL but hours old.
    /// The old `|seen - pulled|` skew was 0 → Info; aged against the probe
    /// time the peer has not been observed for two hours → Critical.
    #[test]
    fn sync_section_critical_when_peer_cursors_equal_but_old_3655() {
        let env = TestEnv::fresh();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let old = (chrono::Utc::now() - chrono::Duration::seconds(2 * crate::SECS_PER_HOUR))
                .to_rfc3339();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'peer-1', ?1, ?1)",
                params![old],
            )
            .unwrap();
            // Review rework: the finding is about CONTACT, not the data
            // watermark — the last answered pull is also two hours old, far
            // beyond 3 × a 60 s cadence.
            conn.execute(
                "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, \
                 catchup_interval_secs) VALUES ('me', 'peer-1', ?1, 60)",
                params![old],
            )
            .unwrap();
        }
        let report = run_local_collect(&env.db_path);
        let sync = find(&report, "Sync");
        assert_eq!(sync.severity, Severity::Critical, "{sync:?}");
        assert_eq!(fact(sync, FACT_STALE_PEERS), "1");
        assert_eq!(fact(sync, FACT_UNKNOWN_PEERS), "0");
        assert_eq!(fact(sync, "peer::me/peer-1::clock_lead_secs"), "0");
        assert_eq!(
            fact(sync, "peer::me/peer-1::reachability"),
            format!(
                "unknown:{}",
                crate::federation::freshness::UNKNOWN_PULL_OBSERVATION_STALE
            )
        );
        assert!(
            fact(sync, "peer::me/peer-1::contact_age_secs")
                .parse::<i64>()
                .unwrap()
                >= 2 * crate::SECS_PER_HOUR
        );
        assert!(
            sync.note
                .as_deref()
                .unwrap_or_default()
                .contains("last answered a pull")
        );
    }

    /// #3655 (review rework) — the EMPTY-WINDOW case: both data cursors are
    /// hours old because nothing new has replicated, but the peer answered a
    /// pull seconds ago. That peer is reachable and healthy; the data
    /// watermark is not a liveness signal. Pre-rework this rendered Critical
    /// ("last observed 7200s ago") from `last_pulled_at` alone.
    #[test]
    fn sync_section_fresh_contact_with_old_cursors_is_reachable_3655() {
        let env = TestEnv::fresh();
        let now = chrono::Utc::now();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let old = (now - chrono::Duration::seconds(2 * crate::SECS_PER_HOUR)).to_rfc3339();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'quiet', ?1, ?1)",
                params![old],
            )
            .unwrap();
            let contact = (now - chrono::Duration::seconds(5)).to_rfc3339();
            conn.execute(
                "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, \
                 catchup_interval_secs) VALUES ('me', 'quiet', ?1, 60)",
                params![contact],
            )
            .unwrap();
            let section = section_sync_at(&conn, now);
            assert_eq!(section.severity, Severity::Info, "{section:?}");
            assert_eq!(fact(&section, "peer::me/quiet::reachability"), REACHABLE);
            assert_eq!(fact(&section, "peer::me/quiet::contact_age_secs"), "5");
            assert_eq!(
                fact(&section, "peer::me/quiet::catchup_interval_secs"),
                "60"
            );
            assert_eq!(
                fact(&section, "peer::me/quiet::advanced_age_secs"),
                (2 * crate::SECS_PER_HOUR).to_string()
            );
            assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
            assert_eq!(fact(&section, FACT_UNKNOWN_PEERS), "0");
            assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), "5");
            assert!(section.note.is_none(), "{section:?}");
        }
    }

    /// #3655 v3 review — a peer that has only ever answered EMPTY windows has
    /// a contact row and NO `sync_state` row. It must be VISIBLE (enumerated
    /// from the union), reachable, with its data cursors reported as
    /// never-pulled — never as an age of 0 and never as invalid. A URL-shaped
    /// peer id with embedded credentials is redacted in every fact.
    #[test]
    fn sync_section_contact_only_peer_is_visible_and_redacted_3655() {
        let env = TestEnv::fresh();
        let now = chrono::Utc::now();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let contact = (now - chrono::Duration::seconds(4)).to_rfc3339();
            conn.execute(
                "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, \
                 catchup_interval_secs) VALUES ('me', 'https://alice:hunter2@peer.example/api', ?1, 30)",
                params![contact],
            )
            .unwrap();
            let section = section_sync_at(&conn, now);
            assert_eq!(section.severity, Severity::Info, "{section:?}");
            assert_eq!(fact(&section, FACT_PEER_COUNT), "1");
            assert_eq!(fact(&section, FACT_INVALID_ROWS), "0");
            // #3711 — the fact key is built by the ALLOWLIST renderer, not the
            // userinfo redactor. Pin BOTH halves on the same sink: the secret
            // is absent AND the host+path that identify the peer are present,
            // so this cannot pass by the key collapsing to an empty string.
            let redacted = crate::url_display::url_origin_and_path(
                "https://alice:hunter2@peer.example/api?token=s3cr3t",
            );
            assert!(
                !redacted.contains("hunter2"),
                "the output must not contain the forbidden text"
            );
            assert!(!redacted.contains("s3cr3t"), "query token must not survive");
            assert!(
                redacted.contains("peer.example"),
                "the peer must stay identifiable: {redacted}"
            );
            let key = |suffix: &str| format!("peer::me/{redacted}::{suffix}");
            assert_eq!(fact(&section, &key("reachability")), REACHABLE);
            assert_eq!(fact(&section, &key("contact_age_secs")), "4");
            assert_eq!(fact(&section, &key("advanced_age_secs")), PEER_NEVER_PULLED);
            assert_eq!(fact(&section, &key("data_age_secs")), PEER_NEVER_PULLED);
            assert_eq!(fact(&section, &key("clock_lead_secs")), PEER_NEVER_PULLED);
            assert_eq!(fact(&section, FACT_MAX_ADVANCED_AGE_SECS), NOT_OBSERVED);
            assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), "4");
            assert!(
                !format!("{section:?}").contains("hunter2"),
                "the credential must not appear anywhere in the section"
            );
        }
    }

    /// #3655 (review rework) — a row with NO recorded contact is UNKNOWN:
    /// Warning, named with the #3654 reason, and counted apart from stale.
    /// Absent is not zero, and it is not "stale" either.
    #[test]
    fn sync_section_no_recorded_contact_is_unknown_not_stale_3655() {
        let env = TestEnv::fresh();
        let now = chrono::Utc::now();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'peer-1', ?1, ?1)",
                params![now.to_rfc3339()],
            )
            .unwrap();
            let section = section_sync_at(&conn, now);
            assert_eq!(section.severity, Severity::Warning, "{section:?}");
            assert_eq!(
                fact(&section, "peer::me/peer-1::reachability"),
                format!(
                    "unknown:{}",
                    crate::federation::freshness::UNKNOWN_NO_PULL_OBSERVATION
                )
            );
            assert_eq!(
                fact(&section, "peer::me/peer-1::contact_age_secs"),
                NOT_OBSERVED
            );
            assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
            assert_eq!(fact(&section, FACT_UNKNOWN_PEERS), "1");
            assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), NOT_OBSERVED);
            // A contact WITHOUT a cadence is also unknown (the window cannot be
            // computed), with the registry's other reason.
            conn.execute(
                "INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at) \
                 VALUES ('me', 'peer-1', ?1)",
                params![now.to_rfc3339()],
            )
            .unwrap();
            let section = section_sync_at(&conn, now);
            assert_eq!(section.severity, Severity::Warning, "{section:?}");
            assert_eq!(
                fact(&section, "peer::me/peer-1::reachability"),
                format!(
                    "unknown:{}",
                    crate::federation::freshness::UNKNOWN_NO_CATCHUP_LOOP
                )
            );
            assert_eq!(fact(&section, "peer::me/peer-1::contact_age_secs"), "0");
        }
    }

    /// #3655 — per-peer ages against a pinned probe time, the probe time
    /// itself, a never-pushed peer, and a quiet peer (old data, recent
    /// observation) that is NOT a finding. The old probe called the quiet
    /// peer Critical (|seen - pulled| = 2 h) — a false alarm.
    #[test]
    fn sync_section_reports_per_peer_ages_against_probe_time_3655() {
        let env = TestEnv::fresh();
        let now = chrono::Utc::now();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let t = |secs_ago: i64| (now - chrono::Duration::seconds(secs_ago)).to_rfc3339();
            conn.execute_batch(&format!(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at, last_pushed_at) VALUES \
                 ('me', 'quiet', '{}', '{}', NULL), \
                 ('me', 'fresh', '{}', '{}', '{}'); \
                 INSERT INTO sync_peer_contact (agent_id, peer_id, last_contact_at, catchup_interval_secs) VALUES \
                 ('me', 'quiet', '{}', 2), \
                 ('me', 'fresh', '{}', 2);",
                t(2 * crate::SECS_PER_HOUR),
                t(30),
                t(10),
                t(10),
                t(5),
                t(3),
                t(1),
            ))
            .unwrap();
            let section = section_sync_at(&conn, now);
            assert_eq!(section.severity, Severity::Info, "{section:?}");
            assert_eq!(fact(&section, FACT_PROBED_AT), now.to_rfc3339());
            assert_eq!(fact(&section, FACT_PEER_COUNT), "2");
            assert_eq!(fact(&section, FACT_INVALID_ROWS), "0");
            assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
            assert_eq!(fact(&section, FACT_UNKNOWN_PEERS), "0");
            assert_eq!(fact(&section, "peer::me/quiet::reachability"), REACHABLE);
            assert_eq!(fact(&section, "peer::me/quiet::contact_age_secs"), "3");
            assert_eq!(fact(&section, "peer::me/fresh::contact_age_secs"), "1");
            assert_eq!(fact(&section, FACT_MAX_CONTACT_AGE_SECS), "3");
            assert_eq!(fact(&section, "peer::me/quiet::advanced_age_secs"), "30");
            assert_eq!(
                fact(&section, "peer::me/quiet::data_age_secs"),
                (2 * crate::SECS_PER_HOUR).to_string()
            );
            assert_eq!(
                fact(&section, "peer::me/quiet::pushed_age_secs"),
                PEER_NEVER_PUSHED
            );
            // Quiet peer: data older than the observation → NEGATIVE lead, no finding.
            assert_eq!(
                fact(&section, "peer::me/quiet::clock_lead_secs"),
                (30 - 2 * crate::SECS_PER_HOUR).to_string()
            );
            assert_eq!(fact(&section, "peer::me/fresh::pushed_age_secs"), "5");
            assert_eq!(fact(&section, FACT_MAX_ADVANCED_AGE_SECS), "30");
            assert_eq!(
                fact(&section, FACT_MAX_DATA_AGE_SECS),
                (2 * crate::SECS_PER_HOUR).to_string()
            );
            assert_eq!(
                fact(&section, FACT_MAX_SKEW_SECS),
                (2 * crate::SECS_PER_HOUR - 30).to_string()
            );
        }
    }

    /// #3655 — a peer whose data is stamped beyond the daemon's own
    /// pull-cursor future bound is a clock disagreement: Critical, named.
    #[test]
    fn sync_section_critical_when_peer_clock_leads_beyond_bound_3655() {
        let env = TestEnv::fresh();
        let now = chrono::Utc::now();
        {
            let conn = crate::db::open(&env.db_path).unwrap();
            let ahead = (now + chrono::Duration::seconds(crate::SECS_PER_HOUR)).to_rfc3339();
            conn.execute(
                "INSERT INTO sync_state (agent_id, peer_id, last_seen_at, last_pulled_at) \
                 VALUES ('me', 'peer-1', ?1, ?2)",
                params![ahead, now.to_rfc3339()],
            )
            .unwrap();
            let section = section_sync_at(&conn, now);
            assert_eq!(section.severity, Severity::Critical, "{section:?}");
            assert_eq!(fact(&section, FACT_STALE_PEERS), "0");
            assert_eq!(
                fact(&section, "peer::me/peer-1::clock_lead_secs"),
                crate::SECS_PER_HOUR.to_string()
            );
            assert!(
                section
                    .note
                    .as_deref()
                    .unwrap_or_default()
                    .contains("clocks disagree")
            );
        }
    }

    // ---------------------------------------------------------------
    // #1146 / #1598 reachability probes + #1598 GPU policy — coverage
    // lift (GA push). Driven by wiremock + spawn_blocking (the
    // reachability sections use reqwest::blocking) with the resolver
    // env vars serialised on the crate-wide env lock: every env writer
    // below takes its proof `&EnvLockGuard` (#10124 N1). Mirrors the
    // remote-section test idiom above.
    // ---------------------------------------------------------------

    type EnvLockProof =
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard<'static>;

    /// RAII env setter scoped to a test; restores prior values on drop.
    ///
    /// Borrows the crate-wide env lock guard for its entire lifetime so an
    /// `EnvScope` cannot outlive the guard that serialises env mutations
    /// (#10124 R3-1).
    struct EnvScope<'a> {
        _lock: &'a EnvLockProof,
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }
    impl<'a> EnvScope<'a> {
        fn set(lock: &'a EnvLockProof, pairs: &[(&'static str, &str)]) -> Self {
            let mut prev = Vec::new();
            for (k, v) in pairs {
                prev.push((*k, std::env::var_os(k)));
                // SAFETY: `lock` is a live `EnvLockGuard`, so the crate-wide
                // env lock is held: it serialises the writers that take this
                // lock. Readers and writers that do not take it are not
                // excluded by it.
                unsafe { std::env::set_var(k, v) };
            }
            // AI_MEMORY_NO_CONFIG keeps AppConfig::load off any on-disk
            // config.toml so the probe sees ONLY our env.
            prev.push((
                "AI_MEMORY_NO_CONFIG",
                std::env::var_os("AI_MEMORY_NO_CONFIG"),
            ));
            // SAFETY: same proof as above (the lock is held, which
            // serialises only the writers that take it); `lock` is still
            // borrowed here.
            unsafe { std::env::set_var("AI_MEMORY_NO_CONFIG", "1") };
            Self {
                _lock: lock,
                saved: prev,
            }
        }
    }
    impl Drop for EnvScope<'_> {
        fn drop(&mut self) {
            // Reverse order: the first-saved value of a key is the one that
            // must win, so a key saved twice ends at its original value
            // (decision: reverse restore over refusing duplicate keys
            // because it is exact for every `pairs` input with no change to
            // the constructor's shape; #10151 S1).
            for (k, v) in self.saved.iter().rev() {
                match v {
                    // SAFETY: `self._lock` borrows a live `EnvLockGuard` for
                    // the whole lifetime of `self` (guaranteed by rustc, which
                    // refuses a scope that outlives its guard). The lock
                    // serialises the writers that take it; readers and
                    // writers that do not take it are not excluded.
                    Some(val) => unsafe { std::env::set_var(k, val) },
                    // SAFETY: as the arm above.
                    None => unsafe { std::env::remove_var(k) },
                }
            }
        }
    }

    fn clear_llm_embed_env(_lock: &EnvLockProof) {
        for k in [
            "AI_MEMORY_LLM_BACKEND",
            "AI_MEMORY_LLM_BASE_URL",
            "AI_MEMORY_LLM_API_KEY",
            "AI_MEMORY_LLM_MODEL",
            "AI_MEMORY_EMBED_BACKEND",
            "AI_MEMORY_EMBED_BASE_URL",
            "AI_MEMORY_EMBED_API_KEY",
            "AI_MEMORY_EMBED_MODEL",
        ] {
            // SAFETY: `_lock` is a live `EnvLockGuard`, so the crate-wide env
            // lock is held for the whole call; it serialises the writers
            // that take it and does not exclude readers or writers that do
            // not.
            unsafe { std::env::remove_var(k) };
        }
    }

    #[test]
    fn gpu_policy_warn_applicable_matrix_1598() {
        // API embed backend → never the GPU warn (GPU irrelevant).
        assert!(!gpu_policy_warn_applicable("openai", true));
        assert!(!gpu_policy_warn_applicable("openai", false));
        // ollama + no GPU → warn applies; ollama + GPU → no warn.
        assert!(gpu_policy_warn_applicable("ollama", false));
        assert!(!gpu_policy_warn_applicable("ollama", true));
    }

    /// #10124 R3-1: the red probe of the previous commit (an `EnvScope`
    /// dropped after its guard) no longer compiles: rustc refuses it with
    /// E0597 (`g` does not live long enough). A compile-fail body cannot sit
    /// in a passing test, so this pin holds the property at the type level:
    /// `bind` hands out a scope typed `EnvScope<'a>` for the guard borrow
    /// `'a`. It stops compiling (E0107) if `EnvScope` loses its lifetime
    /// parameter, the first step of re-opening the defect.
    #[test]
    fn envscope_is_bound_to_its_lock_guard_10124_r31() {
        fn bind<'a>(g: &'a EnvLockProof) -> EnvScope<'a> {
            EnvScope::set(g, &[("AI_MEMORY_R31_PROBE_10124", "1")])
        }
        let g = posture_env_lock();
        let scope = bind(&g);
        assert_eq!(
            std::env::var("AI_MEMORY_R31_PROBE_10124").as_deref(),
            Ok("1")
        );
        // S2: the scope holds THIS guard, not merely some lifetime. A mutant
        // that swaps the borrow for `PhantomData` (an unbound scope) has no
        // `_lock` reference to compare, so this stops compiling.
        assert!(std::ptr::eq(scope._lock, &g));
        drop(scope);
        assert!(std::env::var_os("AI_MEMORY_R31_PROBE_10124").is_none());
    }

    /// #10151 S1 (UNSAFE-04): `EnvScope` restores the process environment
    /// exactly for every `pairs` input, including a key given twice and
    /// `AI_MEMORY_NO_CONFIG` itself. Expected values are written out, never
    /// computed from the scope under test.
    #[test]
    fn envscope_restores_exactly_for_repeated_and_no_config_keys_10151_s1() {
        const DUP_KEY: &str = "AI_MEMORY_S1_DUP_PROBE_10151";
        const NO_CONFIG: &str = "AI_MEMORY_NO_CONFIG";
        let g = posture_env_lock();

        // Case 1: a key given twice, unset before: unset after.
        assert!(std::env::var_os(DUP_KEY).is_none());
        {
            let _s = EnvScope::set(&g, &[(DUP_KEY, "a"), (DUP_KEY, "b")]);
            assert_eq!(std::env::var(DUP_KEY).as_deref(), Ok("b"));
        }
        assert_eq!(std::env::var_os(DUP_KEY), None, "duplicate key, unset case");

        // Case 2: a key given twice, set before: the original value after.
        // Driven via an outer `EnvScope` (no raw `set_var`/`remove_var` in the
        // test body, preserving Arm (d) baseline at 13/13).
        {
            let _outer = EnvScope::set(&g, &[(DUP_KEY, "orig")]);
            {
                let _s = EnvScope::set(&g, &[(DUP_KEY, "a"), (DUP_KEY, "b")]);
                assert_eq!(std::env::var(DUP_KEY).as_deref(), Ok("b"));
            }
            assert_eq!(
                std::env::var(DUP_KEY).as_deref(),
                Ok("orig"),
                "duplicate key, set case"
            );
        }
        assert_eq!(std::env::var_os(DUP_KEY), None, "outer scope cleanup");

        // Case 3: NO_CONFIG passed in `pairs`, in both the ambient starting
        // state and a known set starting state ("1" via outer `EnvScope`).
        let before = std::env::var_os(NO_CONFIG);
        {
            let _s = EnvScope::set(&g, &[(NO_CONFIG, "0")]);
            assert_eq!(std::env::var(NO_CONFIG).as_deref(), Ok("1"));
        }
        assert_eq!(
            std::env::var_os(NO_CONFIG),
            before,
            "NO_CONFIG in pairs, ambient start"
        );
        {
            let _outer = EnvScope::set(&g, &[]);
            assert_eq!(std::env::var(NO_CONFIG).as_deref(), Ok("1"));
            {
                let _s = EnvScope::set(&g, &[(NO_CONFIG, "0")]);
                assert_eq!(std::env::var(NO_CONFIG).as_deref(), Ok("1"));
            }
            assert_eq!(
                std::env::var(NO_CONFIG).as_deref(),
                Ok("1"),
                "NO_CONFIG in pairs, set start"
            );
        }
        assert_eq!(
            std::env::var_os(NO_CONFIG),
            before,
            "NO_CONFIG restored after outer scope"
        );
    }
    #[tokio::test(flavor = "multi_thread")]
    async fn llm_reachability_compiled_default_is_info_1146() {
        let g = posture_env_lock();
        clear_llm_embed_env(&g);
        let _scope = EnvScope::set(&g, &[]);
        let section = tokio::task::spawn_blocking(|| section_llm_reachability_1146(None))
            .await
            .unwrap();
        assert_eq!(section.severity, Severity::Info);
        assert!(
            section
                .note
                .as_deref()
                .unwrap_or("")
                .contains("no operator LLM configuration"),
            "compiled-default note expected; got {:?}",
            section.note
        );
    }

    const SELECTOR_FIXTURE_KEY_7071: &str = "fixture-key-3860";

    #[tokio::test(flavor = "multi_thread")]
    async fn llm_reachability_selector_gate_blocks_credentials_3860() {
        const EXACT_TEST: &str =
            "cli::doctor::tests::llm_reachability_selector_gate_blocks_credentials_3860";
        const CHILD_ROLE: &str = "AI_MEMORY_TEST_DOCTOR_SELECTOR_7071";
        if std::env::var(CHILD_ROLE).as_deref() != Ok("child") {
            let sandbox = crate::test_support::TestSandbox::new();
            let output = crate::test_support::SandboxedTestChild::new(
                "doctor::selector_gate_7071",
                &sandbox,
            )
            .args(["--exact", EXACT_TEST, "--test-threads=1", "--nocapture"])
            .env("AI_MEMORY_LLM_API_KEY", SELECTOR_FIXTURE_KEY_7071)
            .env(CHILD_ROLE, "child")
            .run_bounded(
                crate::test_support::TEST_CHILD_TIMEOUT,
                "doctor::selector_gate_7071",
            )
            .expect("spawn selector test child");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "selector child failed:\n{stdout}\n{stderr}"
            );
            assert!(
                stdout.contains("1 passed") && !stdout.contains("0 passed"),
                "selector child must run exactly one test:\n{stdout}"
            );
            return;
        }

        // Positive contamination control: the delayed request actually reaches
        // the next pooled fixture. Exact-process isolation makes reuse
        // deterministic even when the surrounding library suite is parallel.
        let mut delayed = delayed_selector_connection_7071().await;
        let pooled = wiremock::MockServer::start().await;
        finish_delayed_selector_request_7071(&mut delayed).await;
        assert_eq!(
            pooled.received_requests().await.unwrap().len(),
            1,
            "the adversarial client must contaminate a pooled fixture"
        );
        drop(pooled);
        assert_selector_gate_cases_7071().await;
    }

    async fn delayed_selector_connection_7071() -> tokio::net::TcpStream {
        let previous = wiremock::MockServer::start().await;
        let connection = tokio::net::TcpStream::connect(previous.address())
            .await
            .expect("connect to previous pooled fixture");
        drop(previous);
        connection
    }

    async fn finish_delayed_selector_request_7071(connection: &mut tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const REQUEST: &[u8] =
            b"GET /foreign-request-7071 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
        let response = tokio::time::timeout(RESPONSE_TIMEOUT, async {
            connection
                .write_all(REQUEST)
                .await
                .expect("write delayed request");
            let mut response = Vec::new();
            connection
                .read_to_end(&mut response)
                .await
                .expect("read delayed response");
            response
        })
        .await
        .expect("delayed request completes before counts are checked");
        assert!(
            response.starts_with(b"HTTP/1.1 404"),
            "delayed request was served"
        );
    }

    async fn assert_selector_gate_cases_7071() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (backend, explicit_url, allowed) in [
            ("opena1", false, false),
            ("opena1", true, false),
            (crate::llm::BACKEND_OPENAI_COMPATIBLE, false, false),
            (crate::llm::BACKEND_OPENAI_COMPATIBLE, true, true),
            (crate::llm::BACKEND_VLLM, true, true),
        ] {
            let mut delayed = delayed_selector_connection_7071().await;
            // Own the listener: a pooled socket can deliver an old fixture's
            // delayed request into a new fixture's counts (#7071).
            let server = MockServer::builder().start().await;
            finish_delayed_selector_request_7071(&mut delayed).await;
            Mock::given(method("GET"))
                .and(path("/models"))
                .and(header("authorization", "Bearer fixture-key-3860"))
                .respond_with(ResponseTemplate::new(200))
                .expect(u64::from(allowed))
                .mount(&server)
                .await;
            // The exact-test child receives its fixture environment at spawn:
            // no process-env writes or blocking locks across await (UNSAFE-01/04,
            // CONCURRENCY-20).
            let resolved = crate::config::AppConfig::default().resolve_llm(
                Some(backend),
                Some("fixture-model"),
                explicit_url.then_some(server.uri()).as_deref(),
            );
            assert!(
                resolved.api_key() == Some(SELECTOR_FIXTURE_KEY_7071),
                "resolved api_key must match selector fixture"
            );
            if !explicit_url {
                assert!(resolved.base_url.is_empty());
            }
            let section = tokio::task::spawn_blocking(move || {
                section_llm_reachability_from_resolved(&resolved, None)
            })
            .await
            .unwrap();
            assert_eq!(
                section.severity,
                if allowed {
                    Severity::Info
                } else {
                    Severity::Critical
                }
            );
            let requests = server.received_requests().await.unwrap();
            assert_eq!(
                requests.len(),
                usize::from(allowed),
                "all requests: backend={backend}, explicit_url={explicit_url}, allowed={allowed}"
            );
            if !allowed {
                let reason = if backend == crate::llm::BACKEND_OPENAI_COMPATIBLE {
                    "no default URL"
                } else {
                    "not a recognized backend alias"
                };
                assert!(section.note.as_deref().unwrap().contains(reason));
                assert!(!section.facts.iter().any(|(key, _)| key == "probe_url"));
            }
            server.verify().await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn llm_reachability_probe_arms_1146() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for (code, want) in [
            (200u16, Severity::Info),
            (401, Severity::Warning),
            (503, Severity::Warning),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/models"))
                .respond_with(ResponseTemplate::new(code))
                .mount(&server)
                .await;
            let uri = server.uri();
            let section = {
                let g = posture_env_lock();
                clear_llm_embed_env(&g);
                let _scope = EnvScope::set(
                    &g,
                    &[
                        ("AI_MEMORY_LLM_BACKEND", "openai-compatible"),
                        ("AI_MEMORY_LLM_BASE_URL", &uri),
                        ("AI_MEMORY_LLM_API_KEY", "probe-key"),
                        ("AI_MEMORY_LLM_MODEL", "probe-model"),
                    ],
                );
                tokio::task::spawn_blocking(|| section_llm_reachability_1146(None))
                    .await
                    .unwrap()
            };
            assert_eq!(section.severity, want, "LLM probe status {code}");
            assert_eq!(fact(&section, "http_status"), code.to_string());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn embeddings_reachability_compiled_default_is_info_1598() {
        let g = posture_env_lock();
        clear_llm_embed_env(&g);
        let _scope = EnvScope::set(&g, &[]);
        let section = tokio::task::spawn_blocking(|| section_embeddings_reachability_1598(None))
            .await
            .unwrap();
        assert_eq!(section.severity, Severity::Info);
        assert!(
            section
                .note
                .as_deref()
                .unwrap_or("")
                .contains("no operator embeddings configuration"),
            "compiled-default note expected; got {:?}",
            section.note
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn embeddings_reachability_api_probe_arms_1598() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for (code, want) in [
            (200u16, Severity::Info),
            (401, Severity::Warning),
            (500, Severity::Warning),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/embeddings"))
                .respond_with(
                    ResponseTemplate::new(code).set_body_json(serde_json::json!({"data": []})),
                )
                .mount(&server)
                .await;
            let uri = server.uri();
            let section = {
                let g = posture_env_lock();
                clear_llm_embed_env(&g);
                let _scope = EnvScope::set(
                    &g,
                    &[
                        ("AI_MEMORY_EMBED_BACKEND", "openai-compatible"),
                        ("AI_MEMORY_EMBED_BASE_URL", &uri),
                        ("AI_MEMORY_EMBED_API_KEY", "probe-key"),
                        ("AI_MEMORY_EMBED_MODEL", "probe-embed-model"),
                    ],
                );
                tokio::task::spawn_blocking(|| section_embeddings_reachability_1598(None))
                    .await
                    .unwrap()
            };
            assert_eq!(section.severity, want, "embed probe status {code}");
            assert_eq!(fact(&section, "http_status"), code.to_string());
        }
    }

    // ---------------------------------------------------------------
    // v1.0.0 §5.3 — `doctor --posture enterprise-federation`.
    // Isolated via the crate-wide `test_env_lock` (a module-local lock
    // would only serialise within THIS module — the posture env vars
    // are shared with `enterprise_federation_posture::tests` and
    // `security_profile::tests`, see the #2159 lesson documented there).
    // The reachability tests above take the same lock (#10124 N1).
    // ---------------------------------------------------------------

    fn posture_env_lock()
    -> crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard<'static> {
        crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire()
    }

    #[test]
    fn run_posture_unrecognised_name_exits_2() {
        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let exit = run_posture("not-a-real-posture", false, None, &mut out).unwrap();
        assert_eq!(exit, 2);
        let stderr_str = String::from_utf8(stderr).unwrap();
        assert!(stderr_str.contains("not-a-real-posture"));
        assert!(stderr_str.contains("enterprise-federation"));
    }

    /// v1.0.0 #3553 — `doctor --posture` with a store path reads the live
    /// `PRAGMA synchronous` on its OWN read-only connection and the row
    /// reports that the live value AGREES with the resolved level; a missing
    /// store is reported on stderr and the row says "not observed" instead
    /// of inventing a green. Env-only otherwise (bare env → still exit 2).
    #[test]
    fn run_posture_reports_live_synchronous_from_the_store_3553() {
        if crate::config::run_env_isolated_child_or_spawn(
            "cli::doctor::tests::run_posture_reports_live_synchronous_from_the_store_3553",
        ) {
            return;
        }
        let _g = posture_env_lock();
        let _env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::bare(&_g);

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("posture-3553.db");
        drop(crate::db::open(&path).expect("create"));

        let row_for = |db: Option<&Path>| -> (serde_json::Value, String) {
            let mut stdout = Vec::<u8>::new();
            let mut stderr = Vec::<u8>::new();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let exit = run_posture(
                crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
                true,
                db,
                &mut out,
            )
            .unwrap();
            assert_eq!(exit, 2, "a bare env must still exit non-zero");
            let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            let row = v["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| {
                    c["control"]
                        .as_str()
                        .unwrap()
                        .starts_with("PRAGMA synchronous")
                })
                .cloned()
                .expect("synchronous row present");
            (row, String::from_utf8(stderr).unwrap())
        };

        let (row, stderr) = row_for(Some(&path));
        assert_eq!(row["pass"], false, "bare env resolves NORMAL: {row}");
        let actual = row["actual"].as_str().unwrap();
        assert!(actual.starts_with("NORMAL"), "{actual}");
        assert!(
            actual.contains("agrees"),
            "live read must corroborate: {actual}"
        );
        assert!(
            !stderr.contains("not observed"),
            "the output must not contain the forbidden text"
        );

        let missing = tmp.path().join("no-such.db");
        let (row, stderr) = row_for(Some(&missing));
        assert!(
            row["actual"].as_str().unwrap().contains("not observed"),
            "{row}"
        );
        assert!(stderr.contains("not observed"), "{stderr}");
        assert!(!missing.exists(), "must not create the missing store");
    }

    /// A near-empty environment (no `AI_MEMORY_SECURITY_PROFILE`, no
    /// federation config) must FAIL, exit non-zero, and the report must
    /// NAME the missing controls (§5.4(2) "exits non-zero on any
    /// deviation" + the task's "FAILS naming the missing control").
    /// Every individual check's exact per-requirement PASS/FAIL logic
    /// is exhaustively pinned by `enterprise_federation_posture::tests`
    /// (one test per missing requirement) — this test proves the
    /// `doctor --posture` DISPATCH surfaces that verdict correctly.
    #[test]
    fn run_posture_enterprise_federation_fails_on_bare_env_naming_missing_controls() {
        if crate::config::run_env_isolated_child_or_spawn(
            "cli::doctor::tests::run_posture_enterprise_federation_fails_on_bare_env_naming_missing_controls",
        ) {
            return;
        }
        let _g = posture_env_lock();
        let _env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::bare(&_g);

        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let exit = run_posture(
            crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
            true,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 2, "a bare env must exit non-zero (§5.4(2))");

        let v: serde_json::Value =
            serde_json::from_slice(&stdout).expect("--posture --json must emit parseable JSON");
        assert_eq!(v["pass"], false);
        let checks = v["checks"].as_array().expect("checks array");
        assert!(!checks.is_empty());
        let asi_hard_row = checks
            .iter()
            .find(|c| c["control"] == "AI_MEMORY_SECURITY_PROFILE")
            .expect("asi-hard-engaged check must be present");
        assert_eq!(asi_hard_row["pass"], false);
        assert!(
            asi_hard_row["remediation"]
                .as_str()
                .unwrap()
                .contains("asi-hard"),
            "remediation must name the exact fix: {asi_hard_row}"
        );
        let trust_domain_row = checks
            .iter()
            .find(|c| c["control"] == crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV)
            .expect("trust-domain check must be present");
        assert_eq!(trust_domain_row["pass"], false);
        assert!(
            trust_domain_row["remediation"]
                .as_str()
                .unwrap()
                .contains("AI_MEMORY_FED_TRUST_DOMAIN")
        );
        // #2911 item 1: doctor --posture must FAIL when the boot-refusal
        // env is unset — that is the whole self-attestation check.
        let boot_gate_row = checks
            .iter()
            .find(|c| {
                c["control"]
                    == crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
            })
            .expect("boot-refusal self-attestation check must be present");
        assert_eq!(boot_gate_row["pass"], false);
        assert_eq!(
            checks.len(),
            crate::enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT
        );
    }

    /// Text (non-JSON) renderer of `doctor --posture`. The JSON tests
    /// above never enter the `else` arm that prints `[FAIL]` / `fix:` /
    /// `overall: FAIL`. After #3267 grew this file, Per-Module Coverage
    /// on #3239 measured 89.87% < the 90% floor; this pins the operator
    /// path so the floor holds (TEST-01/02, ERRORS-24).
    #[test]
    fn run_posture_enterprise_federation_text_report_names_fail_and_fix() {
        if crate::config::run_env_isolated_child_or_spawn(
            "cli::doctor::tests::run_posture_enterprise_federation_text_report_names_fail_and_fix",
        ) {
            return;
        }
        let _g = posture_env_lock();
        let _env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::bare(&_g);

        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let exit = run_posture(
            crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
            false,
            None,
            &mut out,
        )
        .unwrap();
        assert_eq!(exit, 2, "a bare env must exit non-zero (§5.4(2))");
        let stdout_str = String::from_utf8(stdout).unwrap();
        assert!(
            stdout_str.contains("[FAIL]"),
            "text report must name FAIL rows: {stdout_str}"
        );
        assert!(
            stdout_str.contains("fix:"),
            "text report must carry remediation: {stdout_str}"
        );
        assert!(
            stdout_str.contains("overall: FAIL"),
            "text report must close with overall FAIL: {stdout_str}"
        );
        drop(stderr);
    }

    /// PASSES on a fully-hardened env (asi-hard engaged + every
    /// federation-specific §5.3 addition satisfied). Skips only the
    /// at-rest-encryption row when this test binary was not compiled
    /// with `--features sqlcipher` — that row's own FAIL-vs-PASS
    /// disposition on both build legs is pinned by
    /// `enterprise_federation_posture::tests::fully_hardened_env_passes_every_check_except_possibly_sqlcipher_build`.
    #[test]
    fn run_posture_enterprise_federation_passes_on_fully_hardened_env() {
        if crate::config::run_env_isolated_child_or_spawn(
            "cli::doctor::tests::run_posture_enterprise_federation_passes_on_fully_hardened_env",
        ) {
            return;
        }
        let _g = posture_env_lock();
        // #10121 — the ONE hardened fixture (check #23's anchor key included).
        let _env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::PostureEnv::fully_hardened(
                &_g,
            );

        let mut stdout = Vec::<u8>::new();
        let mut stderr = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let exit = run_posture(
            crate::enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION,
            true,
            None,
            &mut out,
        )
        .unwrap();

        let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let checks = v["checks"].as_array().expect("checks array");
        let sqlcipher_compiled = crate::build_features::has_feature("sqlcipher");
        for c in checks {
            let is_sqlcipher_row = c["control"] == crate::encryption::ENV_ENCRYPT_AT_REST;
            if is_sqlcipher_row && !sqlcipher_compiled {
                assert_eq!(c["pass"], false, "row: {c}");
            } else {
                assert_eq!(c["pass"], true, "row: {c}");
            }
        }
        assert_eq!(v["pass"], sqlcipher_compiled);
        assert_eq!(exit, i32::from(!sqlcipher_compiled) * 2);

        drop(stderr);
    }
}

// ── v1.0.0 #3264 — "Postgres extensions" severity-table unit tests ─────
//
// Placed at EOF (after the main `mod tests`) so the
// `scripts/check-hardcoded-literals.sh` test boundary is not moved.
#[cfg(all(test, feature = "sal-postgres"))]
mod pg_extensions_verdict_tests_3264 {
    use super::{MSG_AGE_CATALOG_USAGE_MISSING, Severity, pg_extensions_verdict_3264};
    use crate::store::postgres::PgvectorPreflight;
    use crate::store::postgres::age_version::{AGE_VERSION_CANONICAL, AGE_VERSION_FLOOR};

    const DB: &str = "aimemory";

    /// #3756 — the doctor JUDGES the AGE version through the probe seam
    /// (no live cluster): below the floor is CRITICAL (RED, doctor exit 2)
    /// and the note is the named remedy — the version, the floor and the
    /// canonical pin all appear, so the operator knows what to install.
    #[test]
    fn age_below_floor_is_critical_with_the_named_remedy_3756() {
        for age_usage in [false, true] {
            let (sev, note) = pg_extensions_verdict_3264(
                PgvectorPreflight::Installed,
                DB,
                Some("1.5.0"),
                age_usage,
            );
            assert_eq!(
                sev,
                Severity::Critical,
                "AGE 1.5.0 is an unsupported substrate"
            );
            let note = note.expect("RED carries the remedy");
            for needle in ["1.5.0", AGE_VERSION_FLOOR, AGE_VERSION_CANONICAL, "#3756"] {
                assert!(
                    note.contains(needle),
                    "the remedy must name {needle:?}: {note}"
                );
            }
        }
    }

    /// #3756 — an `extversion` the comparator cannot parse is RED too: a
    /// version nobody can read is a version nobody can vouch for.
    #[test]
    fn age_unparseable_version_is_critical_3756() {
        let (sev, note) =
            pg_extensions_verdict_3264(PgvectorPreflight::Installed, DB, Some("garbage"), true);
        assert_eq!(sev, Severity::Critical, "garbage extversion is RED");
        let note = note.expect("RED carries a note");
        assert!(
            note.contains("\"garbage\""),
            "the note quotes the raw value: {note}"
        );
        assert!(
            note.contains(AGE_VERSION_CANONICAL),
            "the note names the canonical pin: {note}"
        );
    }

    /// #3756 — the tested alternate (the floor itself) is YELLOW: bootable,
    /// tested, not the certified pin.
    #[test]
    fn age_tested_alternate_is_warning_3756() {
        let (sev, note) = pg_extensions_verdict_3264(
            PgvectorPreflight::Installed,
            DB,
            Some(AGE_VERSION_FLOOR),
            true,
        );
        assert_eq!(
            sev,
            Severity::Warning,
            "AGE {AGE_VERSION_FLOOR} is the tested alternate"
        );
        let note = note.expect("YELLOW carries a note");
        assert!(
            note.contains(AGE_VERSION_CANONICAL),
            "names the canonical pin: {note}"
        );
    }

    /// #3756 present half — the canonical pin stays GREEN (INFO, no note).
    #[test]
    fn age_canonical_stays_info_3756() {
        assert_eq!(
            pg_extensions_verdict_3264(
                PgvectorPreflight::Installed,
                DB,
                Some(AGE_VERSION_CANONICAL),
                true
            ),
            (Severity::Info, None)
        );
    }

    /// #3756 — the pgvector CRITICAL still outranks an AGE RED (the daemon
    /// cannot boot at all), and an AGE RED outranks the pgvector
    /// needs-admin WARN and the `ag_catalog` WARN.
    #[test]
    fn age_red_ranks_below_pgvector_critical_and_above_the_warns_3756() {
        let remedy = PgvectorPreflight::NotAvailableOnServer
            .preemptive_refusal_detail(DB)
            .expect("the 0A000 class refuses bootstrap");
        let (sev, note) = pg_extensions_verdict_3264(
            PgvectorPreflight::NotAvailableOnServer,
            DB,
            Some("1.5.0"),
            true,
        );
        assert_eq!(
            (sev, note.as_deref()),
            (Severity::Critical, Some(remedy.as_str()))
        );
        let (sev, note) = pg_extensions_verdict_3264(
            PgvectorPreflight::AvailableNeedsSuperuserCreate,
            DB,
            Some("1.5.0"),
            false,
        );
        assert_eq!(
            sev,
            Severity::Critical,
            "AGE RED outranks the pgvector needs-admin WARN"
        );
        assert!(
            note.is_some_and(|n| n.contains("#3756")),
            "and carries the AGE remedy"
        );
    }

    /// The one bootstrap-blocking pgvector verdict (`0A000` — the server
    /// image ships no `vector.so`) is CRITICAL (doctor exit 2) and carries
    /// the SAME remedy text the daemon's abort prints; the operator must
    /// not have to correlate two different messages.
    #[test]
    fn unavailable_pgvector_is_critical_and_reuses_the_bootstrap_remedy() {
        let remedy = PgvectorPreflight::NotAvailableOnServer
            .preemptive_refusal_detail(DB)
            .expect("the 0A000 class refuses bootstrap");
        for age_usage in [false, true] {
            // CRITICAL outranks the AGE WARN: the daemon cannot boot at
            // all, so the graph-projection nuance is not the headline.
            let (sev, note) = pg_extensions_verdict_3264(
                PgvectorPreflight::NotAvailableOnServer,
                DB,
                Some(AGE_VERSION_CANONICAL),
                age_usage,
            );
            assert_eq!(sev, Severity::Critical);
            assert_eq!(note.as_deref(), Some(remedy.as_str()));
        }
    }

    /// #3264 review fix (B5) — `rolsuper = false` with pgvector absent is
    /// a WARNING, never CRITICAL. Managed PostgreSQL delegates extension
    /// creation to non-`rolsuper` admin roles, so the daemon ATTEMPTS the
    /// `CREATE EXTENSION` and usually succeeds; exiting 2 on a backend
    /// that boots fine would train operators to ignore the exit code.
    #[test]
    fn needs_admin_create_warns_rather_than_failing_a_bootable_backend() {
        let (sev, note) = pg_extensions_verdict_3264(
            PgvectorPreflight::AvailableNeedsSuperuserCreate,
            DB,
            None,
            false,
        );
        assert_eq!(
            sev,
            Severity::Warning,
            "a non-rolsuper managed role must not be CRITICAL"
        );
        let note = note.expect("WARN must carry a note");
        assert!(
            note.contains("rds_superuser"),
            "the WARN must say why rolsuper is not the oracle: {note}"
        );
        assert!(
            note.contains("42501"),
            "the WARN must name what a genuine refusal looks like: {note}"
        );
    }

    /// AGE installed but no `USAGE` on `ag_catalog` is the silent-degrade
    /// pairing (`age_projection` skipped while `kg_backend` still reports
    /// `age`) — WARN, with the `GRANT` in the note.
    #[test]
    fn age_installed_without_ag_catalog_usage_warns() {
        let (sev, note) = pg_extensions_verdict_3264(
            PgvectorPreflight::Installed,
            DB,
            Some(AGE_VERSION_CANONICAL),
            false,
        );
        assert_eq!(sev, Severity::Warning);
        let note = note.expect("WARN must carry a note");
        assert_eq!(note, MSG_AGE_CATALOG_USAGE_MISSING);
        assert!(
            note.contains("GRANT USAGE ON SCHEMA ag_catalog"),
            "the WARN must name the fix: {note}"
        );
    }

    /// AGE absent is a legitimate, documented deployment (CTE fallback),
    /// and a healthy pgvector + reachable AGE is plain INFO. Neither may
    /// bump the doctor exit code.
    #[test]
    fn healthy_and_age_less_backends_stay_info() {
        for verdict in [
            PgvectorPreflight::Installed,
            PgvectorPreflight::AvailableCreatableProceed,
        ] {
            for (age_version, age_usage) in [
                (None, false),
                (None, true),
                (Some(AGE_VERSION_CANONICAL), true),
            ] {
                assert_eq!(
                    pg_extensions_verdict_3264(verdict, DB, age_version, age_usage),
                    (Severity::Info, None),
                    "{verdict:?} / age={age_version:?} usage={age_usage}"
                );
            }
        }
    }
}

/// #3521 — `ai-memory doctor` Identity-section posture arms (per-module
/// coverage floor).
///
/// Both arms below are the ones that tell an operator their substrate can
/// no longer SIGN — the loudest thing doctor says short of a corrupt
/// corpus, and the two that had no direct test:
///
/// * a key directory another local UID can write is a swap-the-key hazard
///   (#3198): the daemon would keep signing with a key it does not
///   control. That must be CRITICAL, with the exact `chmod` to fix it.
/// * `daemon.pub` present with no `daemon.priv` (#3147) is not transient
///   and cannot self-heal — a private key is not derivable from a public
///   one, and regenerating would mint a DIFFERENT identity, orphaning
///   every signature already in the corpus. Doctor must say "cannot
///   sign", not "ready".
#[cfg(test)]
mod cov_doctor_identity_posture_3521 {
    use super::{
        DoctorArgs, Severity, identity_caller_signing_facts, identity_dir_mode_facts,
        identity_signing_facts, run,
    };
    use std::path::Path;

    fn run_dir_mode(dir: &Path) -> (Vec<(String, String)>, Severity, Vec<String>) {
        let mut facts = Vec::new();
        let mut severity = Severity::Info;
        let mut notes = Vec::new();
        identity_dir_mode_facts(dir, &mut facts, &mut severity, &mut notes);
        (facts, severity, notes)
    }

    fn run_signing(dir: &Path) -> (Vec<(String, String)>, Severity, Vec<String>) {
        let mut facts = Vec::new();
        let mut severity = Severity::Info;
        let mut notes = Vec::new();
        identity_signing_facts(dir, &mut facts, &mut severity, &mut notes);
        (facts, severity, notes)
    }

    /// A group- or world-writable key directory is CRITICAL and the note
    /// carries the remediation verbatim.
    #[cfg(unix)]
    #[test]
    fn group_writable_key_dir_is_critical_and_names_the_fix() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("keys-3521");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).expect("chmod");

        let (facts, severity, notes) = run_dir_mode(&dir);
        assert_eq!(
            severity,
            Severity::Critical,
            "a writable-by-others key store must be CRITICAL, not a warning"
        );
        assert!(
            notes.iter().any(|n| n.contains("chmod 0700")),
            "the note must carry the remediation; notes were: {notes:?}"
        );
        assert!(
            facts.iter().any(|(k, _)| k == "key_dir_mode"),
            "the mode must be reported as a fact; facts were: {facts:?}"
        );
    }

    /// A key directory that does not exist yet is NOT a fault — first boot
    /// creates it `0700`.
    #[test]
    fn absent_key_dir_is_not_a_fault() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (facts, severity, notes) = run_dir_mode(&tmp.path().join("does-not-exist"));
        assert_eq!(severity, Severity::Info, "an absent key dir is not a fault");
        assert!(notes.is_empty(), "no remediation is due; notes: {notes:?}");
        assert!(
            facts
                .iter()
                .any(|(k, v)| k == "key_dir_mode" && v.contains("missing")),
            "facts must say the directory is missing: {facts:?}"
        );
    }

    /// `daemon.pub` with no `daemon.priv`: doctor must report that this
    /// process can verify but can NEVER sign, and warn.
    #[test]
    fn public_key_without_private_key_reports_cannot_sign() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let label = crate::identity::keypair::DAEMON_KEYPAIR_LABEL;
        std::fs::write(tmp.path().join(format!("{label}.pub")), b"public-half\n")
            .expect("write daemon.pub");

        let (facts, severity, notes) = run_signing(tmp.path());
        assert_eq!(
            severity,
            Severity::Warning,
            "a can-never-sign identity must be surfaced, not silent"
        );
        assert!(
            notes.iter().any(|n| n.contains("can NEVER sign")),
            "the note must say signing is impossible; notes: {notes:?}"
        );
        assert!(
            facts
                .iter()
                .any(|(k, v)| k == "daemon_signing" && v.contains("cannot sign")),
            "the daemon_signing fact must say it cannot sign: {facts:?}"
        );
    }

    /// The both-halves-absent case is a clean first boot, not a fault.
    #[test]
    fn absent_identity_is_a_clean_first_boot() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (facts, severity, notes) = run_signing(tmp.path());
        assert_eq!(severity, Severity::Info, "first boot is not a fault");
        assert!(notes.is_empty(), "no remediation is due; notes: {notes:?}");
        assert!(
            facts
                .iter()
                .any(|(k, v)| k == "daemon_signing" && v.contains("first boot")),
            "facts must name the first-boot path: {facts:?}"
        );
    }

    #[test]
    fn caller_without_key_is_unsigned_not_first_boot_3434() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut facts = Vec::new();
        let mut severity = Severity::Info;
        let mut notes = Vec::new();
        identity_caller_signing_facts(
            Some("ai:grok-3411-3434-test-caller"),
            &mut facts,
            &mut severity,
            &mut notes,
            Some(tmp.path()),
        );
        assert!(
            facts
                .iter()
                .any(|(k, v)| k == "caller_agent_id" && v == "ai:grok-3411-3434-test-caller"),
            "must name the caller: {facts:?}"
        );
        assert!(
            facts.iter().any(|(k, v)| k == "signing"
                && v.contains("UNSIGNED")
                && v.contains("ai:grok-3411-3434-test-caller")),
            "signing must be UNSIGNED for the caller, not daemon first-boot: {facts:?}"
        );
        assert_eq!(severity, Severity::Warning);
        assert!(
            notes.iter().any(|n| n.contains("keygen")),
            "must name the repair verb: {notes:?}"
        );
    }

    #[test]
    fn caller_priv_present_reports_ready_3434() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let caller = "ai:grok-3411-ready";
        std::fs::write(tmp.path().join(format!("{caller}.priv")), b"placeholder\n")
            .expect("write caller.priv");
        let mut facts = Vec::new();
        let mut severity = Severity::Info;
        let mut notes = Vec::new();
        identity_caller_signing_facts(
            Some(caller),
            &mut facts,
            &mut severity,
            &mut notes,
            Some(tmp.path()),
        );
        assert!(
            facts
                .iter()
                .any(|(k, v)| k == "signing" && v == &format!("ready ({caller})")),
            "signing must be ready for the caller: {facts:?}"
        );
        assert_eq!(severity, Severity::Info);
    }

    #[test]
    fn doctor_missing_file_in_existing_dir_is_not_created_3434() {
        let mut env = crate::cli::test_utils::TestEnv::fresh();
        let missing = env.db_path.parent().unwrap().join("no-such-doctor.db");
        assert!(!missing.exists());
        let mut out = env.output();
        let code = run(&missing, &DoctorArgs::default(), &mut out).unwrap();
        assert_eq!(code, 2, "a missing database is Critical");
        assert!(!missing.exists(), "doctor must not create a missing --db");
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("refusing to create")
                || stdout.contains(crate::db::MISSING_DATABASE_REFUSAL),
            "report must name the read-only refusal: {stdout}"
        );
    }

    /// #3434 — a stamp of CURRENT-1 is Critical Storage naming the repair
    /// verb, and the file is not migrated.
    #[test]
    fn doctor_schema_behind_is_critical_storage_3434() {
        let mut env = crate::cli::test_utils::TestEnv::fresh();
        drop(crate::db::open(&env.db_path).expect("create"));
        let supported = crate::storage::migrations::current_schema_version();
        let behind = supported - 1;
        {
            let conn = rusqlite::Connection::open(&env.db_path).expect("raw reopen");
            conn.execute("DELETE FROM schema_version", [])
                .expect("clear stamp");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                rusqlite::params![behind],
            )
            .expect("plant CURRENT-1");
        }
        let db_path = env.db_path.clone();
        let mut out = env.output();
        let code = run(&db_path, &DoctorArgs::default(), &mut out).unwrap();
        assert_eq!(code, 2, "a behind schema is Critical");
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("Storage") && stdout.contains("CRIT"),
            "expected Critical Storage: {stdout}"
        );
        assert!(
            stdout.contains(crate::storage::schema_guard::SCHEMA_BEHIND_READ_ONLY_REFUSAL)
                || stdout.contains("behind this binary"),
            "expected the typed behind refusal: {stdout}"
        );
        assert!(
            stdout.contains(&crate::storage::schema_guard::schema_behind_repair_clause(
                crate::storage::schema_guard::BACKEND_SQLITE
            )),
            "expected the repair verb: {stdout}"
        );
        let still: i64 = rusqlite::Connection::open(&db_path)
            .expect("raw reopen after refusal")
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("stamp readable");
        assert_eq!(still, behind, "doctor must not migrate a behind stamp");
    }
}

/// PR #9175 r2 D-L2 — a refused probe whose signed refusal could NOT be
/// recorded says so on doctor's own output (the report), because doctor
/// installs no tracing subscriber and a `tracing::warn!` alone is lost.
#[cfg(test)]
mod audit_unrecorded_9175 {
    use super::probe_refused_section;
    use crate::egress::{EgressClass, InferenceEgressMode};

    #[test]
    fn refused_probe_reports_an_unrecorded_refusal_in_the_note_9175() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs")
            .join(format!(
                "doctor-audit-unrecorded-9175-{}",
                uuid::Uuid::new_v4()
            ));
        std::fs::create_dir_all(&dir).expect("mkdir scratch");
        let missing = dir.join("vanished.db");
        let target = "https://llm.example.invalid/v1";
        let section = probe_refused_section(
            "llm_reachability",
            "LLM",
            Vec::new(),
            target,
            InferenceEgressMode::Deny,
            "posture refused (#9175 fixture)".to_string(),
            (EgressClass::InferenceLlm, Some(&missing)),
        );
        let expected = format!(
            "inference-egress signed refusal NOT recorded (db open failed) for {} target={}: \
             {}: {}",
            EgressClass::InferenceLlm.as_str(),
            crate::url_display::url_origin(target),
            crate::storage::MISSING_DATABASE_REFUSAL,
            missing.display(),
        );
        let note = section.note.expect("a refused probe carries a note");
        assert!(
            note.ends_with(&format!(" {expected}")),
            "#9175 D-L2: the unrecorded refusal is on doctor's report, exact text: {note}"
        );
        assert!(!missing.exists(), "#9175: the audit open creates no file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_identity_shares_admin_header_trust_boot_refusal_9947() {
        use super::identity_admin_header_trust_refusal_9947;
        use crate::config::HttpIdentityMode;
        use crate::handlers::admin_role::{
            AdminHeaderTrustBootInputs, admin_header_trust_boot_refusal,
        };

        for posture_engaged in [false, true] {
            for header_trust_enabled in [false, true] {
                for mode in [
                    HttpIdentityMode::Off,
                    HttpIdentityMode::Advisory,
                    HttpIdentityMode::Enforce,
                ] {
                    for mtls_allowlist_len in [0usize, 1, 2, 16] {
                        for enrolled in [0usize, 1, 100] {
                            let doctor_verdict = identity_admin_header_trust_refusal_9947(
                                posture_engaged,
                                header_trust_enabled,
                                mtls_allowlist_len,
                                mode,
                                enrolled,
                            );
                            let boot_verdict =
                                admin_header_trust_boot_refusal(AdminHeaderTrustBootInputs {
                                    posture_engaged,
                                    header_trust_enabled,
                                    mtls_allowlist_len,
                                    attested_identity_enforced: mode == HttpIdentityMode::Enforce,
                                    agent_api_key_count: enrolled,
                                });
                            assert_eq!(
                                doctor_verdict, boot_verdict,
                                "#9947 doctor/boot parity mismatch for posture={posture_engaged} \
                                 trust={header_trust_enabled} mode={mode:?} \
                                 allowlist={mtls_allowlist_len} enrolled={enrolled}"
                            );
                        }
                    }
                }
            }
        }
    }
}
