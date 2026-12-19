// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Status-header, text, and JSON output rendering (plus redaction) for
//! `ai-memory boot`.

use super::manifest::{BootManifest, BootStatus};
use super::types::{
    BootFormat, MAX_SUPPORTED_SCHEMA, MIN_SUPPORTED_SCHEMA, REDACTED_CONTENT, REDACTED_TITLE,
};
use crate::boot_cluster::{ClusteredMemory, memory_json_with_similar};
use crate::cli::CliOutput;
use crate::cli::helpers::{human_age, id_short};
use crate::models::{self, field_names};
use anyhow::Result;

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
pub(super) fn render_clustered_for_emit(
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
pub(super) fn emit_status_header(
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

pub(super) fn emit_text(
    out: &mut CliOutput<'_>,
    mems: &[ClusteredMemory],
    redact_titles: bool,
) -> Result<()> {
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

/// Emit the `--format json --no-header` body (only the `memories` array).
pub(super) fn emit_json_memories_only(
    out: &mut CliOutput<'_>,
    mems: &[ClusteredMemory],
    redact_titles: bool,
) -> Result<()> {
    writeln!(
        out.stdout,
        "{}",
        serde_json::to_string(&serde_json::json!({
            "memories": render_clustered_for_emit(mems, redact_titles)
        }))?
    )?;
    Ok(())
}

pub(super) fn emit_json_with_status(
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
