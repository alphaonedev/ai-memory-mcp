// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Diagnostic status, manifest assembly, schema/count probes, and
//! read-only open-error classification for `ai-memory boot`.

use super::types::{MAX_SUPPORTED_SCHEMA, MIN_SUPPORTED_SCHEMA, UNAVAILABLE};
use crate::config::AppConfig;
use std::path::Path;

/// Boot status — encodes the diagnostic the agent (and the human running
/// it) sees on every invocation. End users asked for an always-visible
/// signal so a missing memory context is a known state, not a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BootStatus {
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
    pub(super) fn label(self) -> &'static str {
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

/// Classify a read-only open error into its typed [`BootStatus`] and an
/// optional verbatim `schema_guard` detail note override (#2445 / #2564 /
/// #2555 / #3411 / #8683).
pub(super) fn classify_open_error(err: &anyhow::Error) -> (BootStatus, Option<String>) {
    // v1.0.0 #2445 — a schema-AHEAD refusal is reported as the schema-drift
    // warn it actually is, NOT as "db unavailable". `boot` is one of the two
    // verbs an operator reaches for to find out WHY a downgraded node will not
    // start; degrading it to an opaque unavailability message would take the
    // answer away at the exact moment it is needed.
    //
    // v1.0.0 #2564 — the LOW-end twin is a DISTINCT status.
    // `WarnSchemaUnsupported` tells the operator to upgrade (or roll back) the
    // binary; a destroyed stamp needs the opposite action (backup first, then
    // restore the stamp). Mapping the two together printed "consider upgrading"
    // for a database whose binary is already the right one. `observed` is the
    // raw i64 so a negative stamp cannot be reported as schema v0-of-a-too-new-binary.
    let ahead = crate::storage::schema_guard::schema_ahead_of(err);
    let status = ahead
        .map(|a| BootStatus::WarnSchemaAhead {
            observed: a.observed,
            supported: a.supported,
        })
        .or_else(|| {
            crate::storage::schema_guard::schema_stamp_zeroed(err).map(|zeroed| {
                BootStatus::WarnSchemaStampInvalid {
                    observed: zeroed.observed,
                }
            })
        })
        // v1.0.0 #2555 — a POISONED ledger gets its OWN status so the manifest
        // names the repair verb, not "consider upgrading" (no newer binary
        // wrote a fabricated version).
        .or_else(|| {
            crate::storage::schema_guard::schema_version_poisoned(err).map(|poisoned| {
                BootStatus::WarnSchemaVersionPoisoned {
                    observed: poisoned.observed,
                }
            })
        })
        .or_else(|| {
            crate::storage::schema_guard::schema_behind_read_only(err).map(|behind| {
                BootStatus::WarnSchemaBehind {
                    observed: behind.observed,
                    supported: behind.supported,
                }
            })
        })
        .unwrap_or(BootStatus::WarnDbUnavailable);
    // #8683: the refusal's own detail (it also covers the hatch-mismatch
    // wording) is the note, verbatim.
    let note_override = ahead.map(|a| a.detail.clone());
    (status, note_override)
}

/// Read the schema version from the DB's `schema_version` table.
/// Returns the formatted display string (`vN` or `<unavailable>`) and,
/// when the table read succeeded, the parsed integer for in-range checks
/// against `[MIN_SUPPORTED_SCHEMA, MAX_SUPPORTED_SCHEMA]`. The manifest
/// is best-effort: a query error degrades to the sentinel rather than
/// failing boot.
pub(super) fn read_schema_version(conn: &rusqlite::Connection) -> (String, Option<u32>) {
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
pub(super) fn count_live_memories(conn: &rusqlite::Connection) -> String {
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
pub(super) struct BootManifest {
    pub(super) version: String,
    pub(super) db_path: String,
    pub(super) schema_version: String,
    pub(super) total_memories: String,
    pub(super) tier: String,
    pub(super) embedder: String,
    pub(super) reranker: String,
    pub(super) llm: String,
    pub(super) latency_ms: u128,
    pub(super) namespace: String,
    pub(super) count: usize,
    // The status note, used by JSON `note` and (for InfoEmpty / Warn) the
    // multi-line text/toon header expansion.
    pub(super) note: String,
    pub(super) status: BootStatus,
    /// PR-9h (#487 PR #497 req #72) — `true` when the DB's
    /// `schema_version` lies within `[MIN_SUPPORTED_SCHEMA,
    /// MAX_SUPPORTED_SCHEMA]`. Surfaced as a top-level JSON field
    /// (`schema_supported`) so SIEMs / fleet dashboards can alert on
    /// schema drift without parsing the free-text status note. `false`
    /// when the DB couldn't be opened or the schema falls outside the
    /// supported range.
    pub(super) schema_supported: bool,
}

impl BootManifest {
    pub(super) fn build(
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
