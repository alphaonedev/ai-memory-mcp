// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Leaf types, [`DiagnosticProbe`] trait, shared constants, and severity
//! helpers for `ai-memory doctor` (#7265).
//!
//! This module is strictly a leaf: it never imports from `super::` items
//! defined in `doctor.rs` or any sibling `sections_*` module.

use serde::Serialize;
use std::path::PathBuf;
#[cfg(feature = "sal-postgres")]
use std::time::Duration;

// ── #1558 batch 6 — repeated doctor fact / section labels ──────────────
/// #3166 — the resolved `config.toml` path, reported by both the `--hooks`
/// JSON payload and the `Configuration` report section. One name, one spelling.
pub(super) const FACT_CONFIG_PATH: &str = "config_path";
/// #2555 — schema-refusal fact labels, shared by the schema-ahead / zeroed /
/// poisoned / behind Storage-Critical arms so the four refusals report one spelling.
pub(super) const FACT_DB_SCHEMA: &str = "db_schema";
pub(super) const FACT_BINARY_SUPPORTS_SCHEMA: &str = "binary_supports_schema";
pub(super) const FACT_SCHEMA_STAMP: &str = "schema_stamp";
pub(super) const FACT_DIM_VIOLATIONS: &str = "dim_violations";
/// #8259 — corpus embedding-dimension parity probe facts (SQLite + PostgreSQL).
pub(super) const FACT_EMBEDDING_DIMENSION_STORED: &str = "embedding_dimension_stored";
pub(super) const FACT_EMBEDDING_DIMENSION_MISMATCH: &str = "embedding_dimension_mismatch";
pub(super) const FACT_EMBEDDINGS_AT_RISK: &str = "embeddings_at_risk";
/// #4024 — `action_transition_nonces` row count (Storage fact / pg section).
pub(super) const FACT_ACTION_TRANSITION_NONCES: &str = "action_transition_nonces";

/// v1.0.0 (#3113) — `doctor` fact naming the core-relation integrity state
/// (see [`crate::storage::schema_integrity`]).
pub(super) const FACT_CORE_RELATIONS: &str = "core_relations";
/// v1.0.0 #3553 — the LIVE `PRAGMA synchronous` of the doctor's own
/// connection (per-connection; every open funnel applies the resolved level,
/// so this is the funnel's output, never a running daemon's connection).
pub(super) const FACT_SYNCHRONOUS: &str = "synchronous";
/// v1.0.0 #3553 — the level `storage::resolved_synchronous` resolves for THIS
/// process plus the ladder rung that produced it (env / compiled default).
pub(super) const FACT_SYNCHRONOUS_RESOLVED: &str = "synchronous_resolved";
/// v1.0.0 #3553 — standard §0.2 durability class (always `local-only` for a
/// single-node SQLite store) with the fsync cadence the level buys inside it.
pub(super) const FACT_DURABILITY_CLASS: &str = "durability_class";
/// v1.0.0 #3553 — what an acknowledged write may lose on a POWER LOSS (not a
/// process crash) at the live level.
pub(super) const FACT_RPO_ON_POWER_LOSS: &str = "rpo_on_power_loss";
/// #4199 — the forensic log's chain tail (a hash prefix, `empty`, or
/// `UNAVAILABLE`).
pub(super) const FACT_CHAIN_TAIL: &str = "chain_tail";
/// v1.0.0 #3385 — provenance of the reported `archive_on_gc` fact:
/// `config` (`[storage].archive_on_gc`), `legacy` (the deprecated flat key),
/// or `compiled-default`. The value alone cannot tell an operator whether a
/// `[storage]` key they wrote is the one actually governing GC, which is the
/// exact confusion #3385 was filed over.
pub(super) const FACT_ARCHIVE_ON_GC_SOURCE: &str = "archive_on_gc_source";
pub(super) const FACT_MAX_SKEW_SECS: &str = "max_skew_secs";
/// #3655 — the Sync section's fact keys. Per-peer facts are
/// `peer::<agent>/<peer>::<suffix>`.
pub(super) const FACT_PEER_COUNT: &str = "peer_count";
pub(super) const FACT_PROBED_AT: &str = "probed_at";
pub(super) const FACT_INVALID_ROWS: &str = "invalid_rows";
/// Peers whose last answered pull is older than the #3654 reachability window.
pub(super) const FACT_STALE_PEERS: &str = "stale_peers";
/// Peers with no recorded contact (or no recorded cadence): reachability
/// unknown, which is neither healthy nor stale.
pub(super) const FACT_UNKNOWN_PEERS: &str = "unknown_peers";
pub(super) const FACT_MAX_CONTACT_AGE_SECS: &str = "max_contact_age_secs";
pub(super) const FACT_MAX_ADVANCED_AGE_SECS: &str = "max_advanced_age_secs";
pub(super) const FACT_MAX_DATA_AGE_SECS: &str = "max_data_age_secs";
pub(super) const PEER_FACT_PREFIX: &str = "peer::";
/// `reachable`, or `unknown:<reason>` with a #3654 reason.
pub(super) const PEER_FACT_REACHABILITY: &str = "reachability";
pub(super) const PEER_FACT_CONTACT_AGE: &str = "contact_age_secs";
pub(super) const PEER_FACT_CATCHUP_INTERVAL: &str = "catchup_interval_secs";
pub(super) const PEER_FACT_ADVANCED_AGE: &str = "advanced_age_secs";
pub(super) const PEER_FACT_DATA_AGE: &str = "data_age_secs";
/// The one spelling for "this was not measured" in the Sync section.
pub(super) const NOT_OBSERVED: &str = "not_observed";
/// The one spelling for a peer whose last answered pull is inside the window.
pub(super) const REACHABLE: &str = "reachable";
/// A contact-only peer: it has answered pulls but never delivered data, so
/// it has no `sync_state` row and no data cursors (v3 review).
pub(super) const PEER_NEVER_PULLED: &str = "never_pulled";
pub(super) const PEER_FACT_PUSHED_AGE: &str = "pushed_age_secs";
pub(super) const PEER_FACT_CLOCK_LEAD: &str = "clock_lead_secs";
pub(super) const PEER_FACT_INVALID: &str = "invalid";
pub(super) const PEER_NEVER_PUSHED: &str = "never_pushed";
pub(super) const SYNC_STATE_UNREADABLE: &str = "unreadable";
pub(super) const FACT_RECALL_MODE_ACTIVE: &str = "recall_mode_active";
pub(super) const FACT_RERANKER_ACTIVE: &str = "reranker_active";
/// #3582 — remote capabilities key and doctor fact for federation posture.
pub(super) const FACT_FEDERATION_SECURITY: &str = "federation_security";
pub(super) const SECTION_LLM_REACHABILITY: &str = "LLM Reachability (#1146)";
pub(super) const SECTION_EMBEDDINGS_REACHABILITY: &str = "Embeddings Reachability (#1598)";
/// #3147 / #3155 — operator-visible identity health. Named to match the
/// daemon WARN "See `ai-memory doctor` -> Identity".
pub(super) const SECTION_IDENTITY: &str = "Identity";
/// v1.0.0 #3700 — the deployment-shape DETECTOR section, right after the
/// declared shape (#3714) and before any database work: the signals this
/// configuration shows versus the shape it declares, so a node configured
/// like a fleet but declared `singleton` is reported unprompted, at the top.
/// This is the pre-upgrade detector; it never re-postures.
pub const SECTION_DEPLOYMENT_SHAPE_DETECTOR: &str = "Deployment shape detector (#3700)";
/// The `refuses` entry for a store URL whose sslmode the connect would refuse.
pub(super) const REFUSE_STORE_URL_SSLMODE: &str = "store URL sslmode";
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
pub(super) const EFFECTIVE_MODEL_FACT: &str = "effective_model";
pub(super) const MSG_RAW_SQL_DB_MODE: &str = "raw SQL section — only available in --db mode";
/// #1598 literal-dedup — shared probe-client failure fact prefix for
/// the LLM + Embeddings reachability sections.
pub(super) const MSG_HTTP_CLIENT_BUILD_FAILED: &str = "http client build failed";

/// #1558 batch 5 wave 3 — placeholder fact value rendered when the
/// probed capabilities payload does not carry the requested feature
/// key (older daemons).
pub(super) const NOT_IN_RESPONSE: &str = "not_in_response";

/// #1558 batch 5 wave 3 — placeholder fact value for the recall-mode /
/// reranker distribution rows, which need the P3 rolling counter that
/// has not landed yet.
pub(super) const NOT_OBSERVED_PRE_P3: &str = "not_observed (pre-P3 rolling counter)";

/// v1.0.0 (#3264) — operator-visible PostgreSQL extension health. Rendered
/// only when the RESOLVED store is a `postgres://` DSN; a SQLite
/// deployment has no extension catalog and the section is omitted
/// entirely (so a fresh-DB doctor report is unchanged).
#[cfg(feature = "sal-postgres")]
pub(super) const SECTION_POSTGRES_EXTENSIONS: &str = "Postgres extensions (#3264)";
/// v1.0.0 #3124 — the unstamped-owner census row (both backends).
pub(super) const SECTION_UNSTAMPED_OWNERS: &str = "Unstamped owners (#3124)";
/// #4285 — corrupt governance standards (resolved as SEVERED, Owner floor).
pub(super) const SECTION_CORRUPT_GOVERNANCE: &str = "Corrupt governance standards (#4285)";
/// v1.1.0 #10765 (`M-13`, `CV-B1`) — anti-echo corroboration quorum posture.
pub const SECTION_M13_ANTI_ECHO: &str = "Anti-echo corroboration (M-13)";

/// #4024 — the postgres-only transition-identity count section.
#[cfg(feature = "sal-postgres")]
pub(super) const SECTION_TRANSITION_IDENTITIES: &str = "Action transition identities (#4024)";

/// #8259 — operator-visible PostgreSQL embedding dimension corpus check.
/// Rendered only when the resolved store is a `postgres://` DSN.
#[cfg(feature = "sal-postgres")]
pub const SECTION_POSTGRES_EMBEDDING_DIM: &str = "Postgres embedding dimension (#8259)";

/// #3264 — anyhow context when the ephemeral probe runtime cannot be built.
#[cfg(feature = "sal-postgres")]
pub(super) const MSG_PG_PROBE_RUNTIME: &str =
    "build ephemeral runtime for the postgres extension probe";

/// #3264 — the probe thread panicked (the future itself panicked).
#[cfg(feature = "sal-postgres")]
pub(super) const MSG_PG_PROBE_PANIC: &str = "postgres extension probe thread panicked";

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
pub(super) const MSG_PG_STORE_URL_UNRESOLVED: &str = "the configured store URL could not be resolved — \
     `ai-memory serve` refuses to start on this same fault, so no backend health could be \
     probed";

/// #3264 — rendered for an extension that is not installed in the
/// probed database.
#[cfg(feature = "sal-postgres")]
pub(super) const PG_EXT_NOT_INSTALLED: &str = "not installed";

/// #3264 — fact key for the AGE-absent explanatory line.
#[cfg(feature = "sal-postgres")]
pub(super) const KG_BACKEND_NOTE_KEY: &str = "kg_backend_note";
/// #3756 — fact key carrying the AGE-version comparator's verdict.
#[cfg(feature = "sal-postgres")]
pub(super) const FACT_AGE_VERSION_VERDICT: &str = "age_version_verdict";

/// #3264 — AGE is opt-in; its absence is a legitimate deployment, so the
/// row stays INFO and simply says what the KG will do instead.
#[cfg(feature = "sal-postgres")]
pub(super) const MSG_AGE_NOT_INSTALLED: &str =
    "Apache AGE not installed — knowledge-graph reads use the recursive-CTE route";

/// #3264 — WARN note when Apache AGE IS installed but the connecting role
/// cannot reach `ag_catalog`. This is the silent-degrade shape the row
/// exists to surface: the AGE projection is skipped while `kg_backend`
/// still advertises `age`.
#[cfg(feature = "sal-postgres")]
pub(super) const MSG_AGE_CATALOG_USAGE_MISSING: &str = "Apache AGE is installed but the connecting role \
     has no USAGE on schema `ag_catalog`: the AGE projection is SKIPPED while `kg_backend` \
     still reports `age`, so graph reads silently fall back to the CTE route. Fix: \
     `GRANT USAGE ON SCHEMA ag_catalog TO <role>;` (see docs/postgres-age-guide.md, \
     \"Database setup\").";

/// #4199 — the doctor section name for the forensic governance log.
pub const SECTION_FORENSIC_LOG: &str = "Forensic audit log (#4199)";

/// FTS5 `'integrity-check'` is issued as an INSERT, so SQLite prepares
/// it as a writer. `doctor` opens `query_only` (#3434) and must not
/// run it — a Warning here would be a false "check could not complete"
/// on every healthy read-only report.
pub(super) const FTS_INTEGRITY_READ_ONLY: &str =
    "not_observed (read-only; FTS integrity-check is a SQLite writer)";

/// #4121 — timeout for each inference reachability probe.
pub(super) const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// #4121 — the embeddings section facts key naming the lane transport.
pub(super) const EMBED_LANE_FACT: &str = "embed_lane";
/// #3933 — the lane value for the local in-process embedder.
pub(super) const EMBED_LANE_LOCAL: &str = "local";
/// #3933 / #4121 — the note for a lane that opens no socket.
pub(super) const EMBED_LANE_LOCAL_NOTE: &str = "probe not needed: the embed lane is the local in-process \
     embedder, which opens no network connection (#3933); nothing was sent";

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
    pub(super) fn label(self) -> &'static str {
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
    pub(super) fn rank(s: Severity) -> u8 {
        match s {
            Severity::NotAvailable => 0,
            Severity::Info => 1,
            Severity::Warning => 2,
            Severity::Critical => 3,
        }
    }

    pub(super) fn compute_overall(&mut self) {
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
    /// by `resolve_doctor_api_key`, which prefers the non-argv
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
    /// `#2810` — optional store URL (`postgres://...` or `sqlite://...`)
    /// threaded into the regular `ai-memory doctor` health pass.
    pub store_url: Option<String>,
}

/// #2815 — the transport posture `doctor --remote` presents to the daemon.
/// Built once per run and threaded into every remote section so the three
/// probes cannot drift into different credentials.
#[derive(Default, Clone)]
pub(crate) struct RemoteAuth {
    pub(super) ca_cert: Option<PathBuf>,
    pub(super) client_cert: Option<PathBuf>,
    pub(super) client_key: Option<PathBuf>,
    pub(super) api_key: Option<String>,
}

/// v0.6.4-004 — Args for `ai-memory doctor --tokens`. Routes to
/// [`super::run_tokens`] instead of the regular health pass.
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
/// Routes to [`super::run_hooks`].
#[derive(Debug, Default)]
pub struct HooksReportArgs {
    /// Emit structured JSON instead of human-readable.
    pub json: bool,
}

/// `schema_version` of every `doctor --tokens --json` / `--raw-table`
/// document, the hooks-refusal form (#9637) included.
pub(super) const TOKENS_SCHEMA_VERSION: &str = "v0.6.4-tokens-1";

/// One cohesive diagnostic probe evaluated by `ai-memory doctor` (#7265).
///
/// Each domain submodule (`sections_config`, `sections_storage`,
/// `sections_security`, `sections_identity_governance`, `sections_federation`,
/// `sections_reachability`) implements `DiagnosticProbe` so
/// `local::run_local_with_hooks` orchestrates a uniform probe pipeline while
/// keeping every domain's checks isolated in its own leaf module with zero
/// circular imports.
pub(super) trait DiagnosticProbe {
    /// Evaluate this probe and return its [`ReportSection`].
    fn run(&self) -> ReportSection;
}

/// Evaluate an ordered slice of [`DiagnosticProbe`] trait objects and append
/// their sections to `out` in deterministic declaration order.
pub(super) fn run_probes(probes: &[&dyn DiagnosticProbe], out: &mut Vec<ReportSection>) {
    for probe in probes {
        out.push(probe.run());
    }
}

/// The one "could not resolve" fact value (two #3147 sites, one #3717 site;
/// pm-v3.1 hardcoded-literal gate).
pub(super) fn unresolved_fact(e: &anyhow::Error) -> String {
    format!("unresolved: {e:#}")
}

/// Canonical `"unavailable ({e})"` fact value when a storage probe query fails.
pub(super) fn unavailable_fact(e: impl std::fmt::Display) -> String {
    format!("unavailable ({e})")
}

/// v1.0.0 #2579 — COMPOSE a section note instead of replacing it.
///
/// A `ReportSection` has ONE note slot but a section can surface several
/// independent findings (the HNSW-cap advisory and the FTS-integrity verdict
/// both live in `Index`). A bare `note = Some(..)` silently erases whatever
/// an earlier probe reported — the second finding hides the first, and which
/// one survives depends on source order rather than on severity.
pub(super) fn append_note(note: &mut Option<String>, extra: &str) {
    match note {
        Some(existing) => {
            existing.push_str(" | ");
            existing.push_str(extra);
        }
        None => *note = Some(extra.to_string()),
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
