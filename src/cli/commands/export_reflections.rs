// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 QW-1 — file-backed reflection chain export.
//!
//! Ships the `ai-memory export-reflections` CLI subcommand so an
//! operator can `cat ~/.ai-memory/reflections/<namespace>/<id>.md`
//! and read what the substrate has synthesised without learning SQL.
//!
//! # Wire shape
//!
//! ```bash
//! ai-memory export-reflections \
//!     --namespace team/alpha \
//!     --out-dir ~/.ai-memory/reflections \
//!     --format md \
//!     --since 2026-05-01T00:00:00Z \
//!     --quiet
//! ```
//!
//! The substrate is the source of truth: the SQL row is authoritative,
//! the file on disk is a derived artefact. Operators may freely
//! delete / regenerate the directory at any time.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::Utc;
use clap::Args;
use serde::Serialize;

use crate::cli::CliOutput;
use crate::db;
use crate::models::{Memory, MemoryKind};
use crate::yaml_frontmatter::{YamlScalarKind, yaml_scalar};

pub(crate) mod private_file;
use private_file::PrivateExportDir;

/// Reflection-export subdirectory under `~/.ai-memory` — shared with the
/// post-reflect auto-export hook (#1558 batch 6).
pub(crate) const REFLECTIONS_SUBDIR: &str = "reflections";

/// Maximum input characters included per stored value in export messages.
const EXPORT_DIAGNOSTIC_MAX_CHARS: usize = 128;

/// Bound allocation before Debug escaping, preserving UTF-8 boundaries.
fn export_diagnostic(value: &str) -> String {
    let prefix: String = value.chars().take(EXPORT_DIAGNOSTIC_MAX_CHARS).collect();
    if prefix.len() < value.len() {
        format!("{prefix:?} [truncated; original_bytes={}]", value.len())
    } else {
        format!("{prefix:?}")
    }
}

/// Refuse an invalid durable ID before a filesystem export creates anything.
/// ERRORS-02/15: retain the validation cause; OWNERSHIP-05/15: borrow inputs
/// and reuse the bounded, character-safe diagnostic formatter from #8605.
pub(crate) fn validate_export_id(id: &str, namespace: &str) -> Result<()> {
    crate::validate::validate_id(id).with_context(|| {
        format!(
            "memory {} namespace {}: refusing export id",
            export_diagnostic(id),
            export_diagnostic(namespace)
        )
    })
}

/// CLI args for `ai-memory export-reflections`.
#[derive(Args, Debug, Clone)]
pub struct ExportReflectionsArgs {
    /// Restrict the export to reflections under this namespace.
    /// When omitted, every reflection memory is exported (one
    /// subdirectory per namespace under `--out-dir`).
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,

    /// Output directory root. Defaults to `~/.ai-memory/reflections/`.
    /// Created with mode 0700; existing directories must already be private.
    #[arg(long, value_name = "PATH")]
    pub out_dir: Option<PathBuf>,

    /// Export format. `md` (default) writes a YAML-frontmatter
    /// markdown file per reflection. `json` writes a structured
    /// JSON envelope per reflection.
    #[arg(long, default_value = "md", value_name = "FMT")]
    pub format: String,

    /// Only export reflections created at or after this RFC3339
    /// instant. Pre-existing reflections are skipped.
    #[arg(long, value_name = "RFC3339")]
    pub since: Option<String>,

    /// Suppress per-file output; only emit the final count line.
    #[arg(long, default_value_t = false)]
    pub quiet: bool,
}

/// Result of one export-reflections run — returned so unit tests can
/// assert on counts without re-parsing stdout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportSummary {
    /// Reflections written to disk.
    pub written: usize,
    /// Reflections matched but skipped (already present, etc.).
    pub skipped: usize,
}

/// The "json" format envelope. Mirrors the fields surfaced in the
/// markdown frontmatter so the two outputs carry the same provenance.
#[derive(Debug, Serialize)]
struct JsonEnvelope<'a> {
    memory_id: &'a str,
    namespace: &'a str,
    title: &'a str,
    reflection_depth: i32,
    attest_level: &'a str,
    created_at: &'a str,
    agent_id: &'a str,
    reflects_on: Vec<String>,
    content: &'a str,
}

/// Dispatch entry-point called from `daemon_runtime::run`.
///
/// # Errors
///
/// Propagates DB / I/O errors. Returns `Ok(0)` on success, `Ok(non-zero)`
/// for non-fatal anomalies (e.g. unsupported format) so the harness can
/// map the exit code without `Err` unwinding tripping the post-run
/// WAL checkpoint.
pub fn run(db_path: &Path, args: &ExportReflectionsArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    let format = parse_format(&args.format)?;
    let out_dir = resolve_out_dir(args.out_dir.as_deref())?;
    let conn = db::open(db_path)?;
    let mut summary = ExportSummary::default();

    let reflections = collect_reflections(&conn, args.namespace.as_deref(), args.since.as_deref())?;
    // ERRORS-02: validate the whole batch before creating directories or files.
    // OWNERSHIP-05: borrow each row and retain its validated namespace path.
    let mut relatives = HashMap::with_capacity(reflections.len());
    for mem in &reflections {
        validate_export_id(&mem.id, &mem.namespace)?;
        let relative = sanitise_namespace_for_path(&mem.namespace).with_context(|| {
            format!(
                "memory {} namespace {}: refusing export path",
                export_diagnostic(&mem.id),
                export_diagnostic(&mem.namespace)
            )
        })?;
        relatives.insert(mem.id.clone(), relative);
    }
    // #9606 — the export taxonomy screen (forbidden-class drop + signed
    // refusal, then secret redaction) runs BEFORE any path is opened, so a
    // dropped row never reaches render or the filesystem.
    let (screened, ledger) =
        crate::export_taxonomy::screen_memories_for_export_audited(reflections, Some(&conn));
    let private_root = PrivateExportDir::open(&out_dir)
        .with_context(|| format!("opening private out-dir {}", out_dir.display()))?;
    let mut swept_directories = HashSet::new();
    for mem in &screened {
        // The screen only drops and redacts rows; ids are unchanged.
        let relative = relatives.remove(&mem.id).with_context(|| {
            format!(
                "memory {}: screened row has no validated path",
                export_diagnostic(&mem.id)
            )
        })?;
        let edges = collect_outbound_reflects_on(&conn, &mem.id)?;
        let attest_level = summarise_attest_level(&edges);
        let payload = render_payload(mem, &edges, attest_level, format);

        let namespace = private_root
            .namespace(&relative)
            .with_context(|| private_file::namespace_context(&out_dir.join(&relative)))?;
        if swept_directories.insert(relative.clone()) {
            namespace.sweep_stale_staging();
        }
        let ns_dir = out_dir.join(relative);
        let filename = format!("{}.{}", mem.id, format.extension());
        let escaped_id = export_diagnostic(&mem.id);
        // OWNERSHIP-05/15: compare borrowed, bounded output; keep clean paths exact.
        let unquoted = escaped_id
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'));
        let printed_id = if unquoted == Some(mem.id.as_str()) {
            mem.id.as_str()
        } else {
            &escaped_id
        };
        let diagnostic_path = ns_dir.join(format!("{printed_id}.{}", format.extension()));
        namespace
            .write(&filename, payload.as_bytes())
            .with_context(|| crate::errors::msg::writing(diagnostic_path.display()))?;
        summary.written += 1;
        if !args.quiet {
            writeln!(out.stdout, "wrote {}", diagnostic_path.display())?;
        }
    }
    writeln!(
        out.stdout,
        "exported {} reflection(s) to {}",
        summary.written,
        out_dir.display()
    )?;
    let _ = summary.skipped; // reserved for future "skip-existing" mode.
    finish_screen_report(&ledger, db_path, summary.written, out)
}

/// #9606 — report what the export taxonomy screen withheld or redacted on
/// the operator channel, copying the `export` precedent
/// (`cli::io::finish_export_report`): the structured `export_report` line
/// whenever the run is partial or redacted, and exit
/// [`crate::export_scope::EXIT_EXPORT_INCOMPLETE`] when a row was withheld,
/// so a scripted export cannot mistake a partial tree for a complete one.
fn finish_screen_report(
    ledger: &crate::export_scope::ExportWithholdLedger,
    source_db: &Path,
    exported: usize,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if ledger.is_partial() || ledger.redacted_total() > 0 {
        writeln!(
            out.stderr,
            "{}",
            ledger.stderr_report_line(&source_db.to_string_lossy(), exported)
        )?;
    }
    let withheld = ledger.withheld_total();
    if withheld == 0 {
        return Ok(0);
    }
    writeln!(
        out.stderr,
        "ERROR: export-reflections is INCOMPLETE — {withheld} reflection(s) withheld by the \
         export confidentiality boundary; the other files WERE written. Exiting {} (#9606).",
        crate::export_scope::EXIT_EXPORT_INCOMPLETE
    )?;
    Ok(crate::export_scope::EXIT_EXPORT_INCOMPLETE)
}

/// One outbound `reflects_on` edge — the substrate-side projection that
/// drives both the markdown body and the JSON envelope.
#[derive(Debug, Clone)]
pub(crate) struct ReflectsOnEdge {
    pub target_id: String,
    pub attest_level: String,
    pub created_at: String,
}

/// Visible-for-testing: parse `--format` into the enum.
pub(crate) fn parse_format(spec: &str) -> Result<ExportFormat> {
    match spec.to_lowercase().as_str() {
        "md" | "markdown" => Ok(ExportFormat::Markdown),
        "json" => Ok(ExportFormat::Json),
        other => anyhow::bail!("{}", crate::errors::msg::unsupported_export_format(other)),
    }
}

/// Supported export formats. `pub` because the substrate-side hook
/// at `crate::hooks::post_reflect::auto_export` carries an
/// `AutoExportConfig.format: ExportFormat` field, and Rust requires
/// the type to be at least as public as the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Markdown,
    Json,
}

impl ExportFormat {
    pub(crate) fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }
}

/// Resolve `--out-dir` (or the canonical default) to an absolute path.
///
/// Default = `${HOME}/.ai-memory/reflections/`. Falls back to
/// `./.ai-memory/reflections/` (relative to CWD) when `HOME` is
/// unavailable — typical in CI containers and the test harness, where
/// writing to a project-local relative path is the only valid choice.
pub(crate) fn resolve_out_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home)
            .join(crate::AI_MEMORY_HOME_DIR_NAME)
            .join(REFLECTIONS_SUBDIR));
    }
    Ok(PathBuf::from(crate::AI_MEMORY_HOME_DIR_NAME).join(REFLECTIONS_SUBDIR))
}

/// Namespace → safe filesystem path component. Slashes are preserved
/// (so `team/alpha` becomes nested subdirs), every other "weird"
/// character is replaced with `_`. Dot-only components are refused before
/// joining, never rewritten. This is deliberately stricter than
/// `validate_namespace`, which rejects only exact `.` and `..` components.
/// The broader refusal is defence in depth against Windows trailing-dot
/// normalisation and other platform-specific handling, as required by #8591.
///
/// # Errors
///
/// Returns an error for any non-empty component consisting only of dots.
pub(crate) fn sanitise_namespace_for_path(ns: &str) -> Result<PathBuf> {
    let mut buf = PathBuf::new();
    for component in ns.split('/') {
        if !component.is_empty() && component.chars().all(|c| c == '.') {
            anyhow::bail!("namespace path cannot contain dot-only components");
        }
        let cleaned: String = component
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if !cleaned.is_empty() {
            buf.push(cleaned);
        }
    }
    if buf.as_os_str().is_empty() {
        buf.push("_unnamed");
    }
    Ok(buf)
}

/// #10061 — the exact error a reflection export gives when the classified
/// read and the independent count of the same scope disagree.
pub(crate) fn reflection_count_mismatch(collected: usize, counted: i64) -> String {
    format!(
        "incomplete reflection export: read {collected} reflection(s) but the \
         independent count of the same scope is {counted}; refusing to write"
    )
}

/// #10061 — refuse one memory with `SEALED_EXPORT_REFUSED` when its row is
/// sealed at rest (non-NULL envelope). A missing row is not this check's
/// answer; the caller's own read reports it.
///
/// # Errors
///
/// The typed [`crate::export_sealed::SealedExportRefused`] for a sealed row,
/// or the store read error.
pub(crate) fn refuse_if_sealed(conn: &rusqlite::Connection, id: &str) -> Result<()> {
    use rusqlite::OptionalExtension as _;
    let sealed: Option<bool> = conn
        .query_row(
            &format!(
                "SELECT {} IS NOT NULL FROM memories WHERE id = ?1",
                crate::export_sealed::ENVELOPE_COLUMN
            ),
            rusqlite::params![id],
            |r| r.get(0),
        )
        .optional()?;
    if sealed == Some(true) {
        return Err(anyhow::Error::new(
            crate::export_sealed::SealedExportRefused {
                table: crate::export_sealed::tables::MEMORIES,
                count: 1,
                first_id: id.to_owned(),
            },
        ));
    }
    Ok(())
}

/// One row of the reflection scan: a row of another kind is passed over
/// without being projected (so never decrypted); a reflection row is
/// classified on its at-rest envelope before any projection.
enum ReflectionScan {
    OtherKind,
    Reflection(crate::export_sealed::ExportRow<Memory>),
}

/// Read every reflection-kind memory matching the supplied filters.
///
/// The query is the substrate's `list` shape (namespace, since, expiry and
/// lifecycle filters from [`crate::storage::build_list_query`]), but each row
/// is CLASSIFIED before it is projected (#10061): a reflection sealed at
/// rest refuses the whole export with `SEALED_EXPORT_REFUSED` (no format
/// carries the envelope) instead of being decrypted into a plaintext file
/// or silently skipped. The rows read are then checked against an
/// independent `COUNT(*)` of the same scope.
fn collect_reflections(
    conn: &rusqlite::Connection,
    namespace: Option<&str>,
    since: Option<&str>,
) -> Result<Vec<Memory>> {
    let now = Utc::now().to_rfc3339();
    let (sql, params_vec) = crate::storage::build_list_query(
        namespace,
        None,
        None,
        &now,
        since,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
        None,
        i32::MAX as usize,
        0,
    );
    let params_refs: Vec<&dyn rusqlite::types::ToSql> =
        params_vec.iter().map(std::convert::AsRef::as_ref).collect();
    let reflection = MemoryKind::Reflection.as_str();
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_refs.as_slice(), |row| {
        let kind: Option<String> = row.get(crate::models::field_names::MEMORY_KIND)?;
        if kind.as_deref() != Some(reflection) {
            return Ok(ReflectionScan::OtherKind);
        }
        crate::export_sealed::classify_sqlite_row(row, crate::storage::row_to_memory)
            .map(ReflectionScan::Reflection)
    })?;
    let mut guard =
        crate::export_sealed::SealedRowGuard::new(crate::export_sealed::tables::MEMORIES);
    let mut reflections = Vec::new();
    for row in rows {
        if let ReflectionScan::Reflection(classified) = row?
            && let Some(mem) = guard.take(classified)
        {
            reflections.push(mem);
        }
    }
    guard.finish().map_err(anyhow::Error::new)?;
    // The independent count runs the same scope as a second query.
    let counted: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM ({sql}) WHERE memory_kind = ?"),
        rusqlite::params_from_iter(
            params_refs
                .iter()
                .copied()
                .chain(std::iter::once(&reflection as &dyn rusqlite::types::ToSql)),
        ),
        |r| r.get(0),
    )?;
    if i64::try_from(reflections.len()).ok() != Some(counted) {
        anyhow::bail!(reflection_count_mismatch(reflections.len(), counted));
    }
    Ok(reflections)
}

/// Read all `reflects_on` outbound edges (this memory → its sources)
/// with their attestation level.
fn collect_outbound_reflects_on(
    conn: &rusqlite::Connection,
    memory_id: &str,
) -> Result<Vec<ReflectsOnEdge>> {
    let mut stmt = conn.prepare(
        "SELECT target_id, COALESCE(attest_level, 'unsigned'), created_at \
         FROM memory_links \
         WHERE source_id = ?1 AND relation = 'reflects_on' \
         ORDER BY created_at ASC",
    )?;
    let rows = stmt.query_map(rusqlite::params![memory_id], |row| {
        Ok(ReflectsOnEdge {
            target_id: row.get(0)?,
            attest_level: row.get(1)?,
            created_at: row.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Summarise the per-edge attestation into one row-level label for
/// the frontmatter. Promotion order: `signed > peer_attested >
/// self_signed > unsigned`. No outbound edges → `"unsigned"`.
pub(crate) fn summarise_attest_level(edges: &[ReflectsOnEdge]) -> &'static str {
    let mut best = 0u8;
    for e in edges {
        let rank: u8 = match e.attest_level.as_str() {
            "signed" => 3,
            s if s == crate::models::AttestLevel::PeerAttested.as_str() => 2,
            s if s == crate::models::AttestLevel::SelfSigned.as_str() => 1,
            _ => 0,
        };
        if rank > best {
            best = rank;
        }
    }
    match best {
        3 => "signed",
        2 => crate::models::AttestLevel::PeerAttested.as_str(),
        1 => crate::models::AttestLevel::SelfSigned.as_str(),
        _ => crate::models::AttestLevel::Unsigned.as_str(),
    }
}

/// Read `metadata.agent_id` off a reflection memory. Returns the empty
/// string when the field is missing — the canonical "unknown" shape
/// for downstream readers (`grep -v "^agent_id: $"` still finds rows).
pub(crate) fn agent_id_of(mem: &Memory) -> &str {
    mem.metadata
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

/// Render the export payload (md or json) as a UTF-8 `String`.
pub(crate) fn render_payload(
    mem: &Memory,
    edges: &[ReflectsOnEdge],
    attest_level: &str,
    format: ExportFormat,
) -> String {
    match format {
        ExportFormat::Markdown => render_markdown(mem, edges, attest_level),
        ExportFormat::Json => render_json(mem, edges, attest_level),
    }
}

/// Render the YAML-frontmatter markdown body. Frontmatter fields are
/// emitted in a stable order (memory_id, namespace, title, reflection_depth,
/// attest_level, created_at, agent_id) followed by a sequence of
/// `reflects_on` edges. Every stored string uses the shared YAML encoder.
/// Both `created_at` fields retain reader-safe plain RFC3339 timestamp scalars;
/// `reflection_depth` remains an integer, matching its schema.
/// The body of the reflection follows after a
/// blank line, exactly as it was stored.
fn render_markdown(mem: &Memory, edges: &[ReflectsOnEdge], attest_level: &str) -> String {
    use YamlScalarKind::{StoredString, Timestamp};
    let agent_id = agent_id_of(mem);
    let mut out = String::with_capacity(256 + mem.content.len());
    out.push_str("---\n");
    out.push_str(&format!(
        "memory_id: {}\n",
        yaml_scalar(&mem.id, StoredString)
    ));
    out.push_str(&format!(
        "namespace: {}\n",
        yaml_scalar(&mem.namespace, StoredString)
    ));
    out.push_str(&format!(
        "title: {}\n",
        yaml_scalar(&mem.title, StoredString)
    ));
    out.push_str(&format!("reflection_depth: {}\n", mem.reflection_depth));
    out.push_str(&format!(
        "attest_level: {}\n",
        yaml_scalar(attest_level, StoredString)
    ));
    out.push_str(&format!(
        "created_at: {}\n",
        yaml_scalar(&mem.created_at, Timestamp)
    ));
    out.push_str(&format!(
        "agent_id: {}\n",
        yaml_scalar(agent_id, StoredString)
    ));
    out.push_str("reflects_on:\n");
    if edges.is_empty() {
        out.push_str("  []\n");
    } else {
        for e in edges {
            out.push_str(&format!(
                "  - target_id: {}\n    attest_level: {}\n    created_at: {}\n",
                yaml_scalar(&e.target_id, StoredString),
                yaml_scalar(&e.attest_level, StoredString),
                yaml_scalar(&e.created_at, Timestamp),
            ));
        }
    }
    out.push_str("---\n\n");
    out.push_str(&mem.content);
    if !mem.content.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Render the JSON envelope.
fn render_json(mem: &Memory, edges: &[ReflectsOnEdge], attest_level: &str) -> String {
    let agent_id = agent_id_of(mem);
    let env = JsonEnvelope {
        memory_id: &mem.id,
        namespace: &mem.namespace,
        title: &mem.title,
        reflection_depth: mem.reflection_depth,
        attest_level,
        created_at: &mem.created_at,
        agent_id,
        reflects_on: edges.iter().map(|e| e.target_id.clone()).collect(),
        content: &mem.content,
    };
    // `to_string_pretty` keeps the JSON human-readable when the
    // operator inspects it; `to_string` would land everything on one
    // line, which is hostile to `git diff` and to `cat`.
    serde_json::to_string_pretty(&env).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Tier;
    use crate::yaml_frontmatter::YAML_SCHEMA_FORMS_8605_R7;
    use chrono::Utc;
    use tempfile::TempDir;

    fn fresh_db() -> (rusqlite::Connection, TempDir) {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("ai-memory.db");
        let conn = db::open(&path).expect("db::open");
        (conn, dir)
    }

    fn make_reflection(ns: &str, depth: i32, title: &str, body: &str, agent_id: &str) -> Memory {
        let now = Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: body.to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({"agent_id": agent_id}),
            reflection_depth: depth,
            memory_kind: MemoryKind::Reflection,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    const YAML_ORACLE_PREFIX_8605_R7: &str = "YAML_ORACLE_8605_R7 ";

    #[test]
    fn yaml_schema_table_8605_r7() {
        let mut failures = Vec::new();
        for &(value, plain_string, timestamp) in YAML_SCHEMA_FORMS_8605_R7 {
            let mut mem = make_reflection(value, 0, value, "body\n", value);
            mem.id = value.into();
            mem.created_at = value.into();
            let edges = [ReflectsOnEdge {
                target_id: value.into(),
                attest_level: value.into(),
                created_at: value.into(),
            }];
            let document = render_markdown(&mem, &edges, value);
            let header = document
                .strip_prefix("---\n")
                .unwrap()
                .split_once("\n---\n")
                .unwrap()
                .0;
            // The YAML 1.1 proof consumes these exact renderer bytes, not a second encoder.
            println!(
                "{YAML_ORACLE_PREFIX_8605_R7}{}",
                serde_json::json!({
                    "value": value, "plain_string": plain_string,
                    "timestamp": timestamp, "header": header,
                })
            );
            let Ok(parsed) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(header) else {
                failures.push(format!("parser rejected {value:?}"));
                continue;
            };
            let edge = &parsed["reflects_on"][0];
            for (prefix, stored, timestamp_site) in [
                ("memory_id: ", &parsed["memory_id"], false),
                ("namespace: ", &parsed["namespace"], false),
                ("title: ", &parsed["title"], false),
                ("attest_level: ", &parsed["attest_level"], false),
                ("created_at: ", &parsed["created_at"], true),
                ("agent_id: ", &parsed["agent_id"], false),
                ("  - target_id: ", &edge["target_id"], false),
                ("    attest_level: ", &edge["attest_level"], false),
                ("    created_at: ", &edge["created_at"], true),
            ] {
                let scalar = header
                    .lines()
                    .find_map(|line| line.strip_prefix(prefix))
                    .unwrap();
                let expected_plain = plain_string || (timestamp && timestamp_site);
                if stored.as_str() != Some(value) || scalar.starts_with('"') == expected_plain {
                    failures.push(format!("{prefix}{value:?}"));
                }
            }
            assert_eq!(parsed["reflection_depth"].as_i64(), Some(0));
        }
        assert!(failures.is_empty(), "YAML schema table: {failures:?}");
    }

    #[test]
    fn parse_format_accepts_md_and_json() {
        assert_eq!(parse_format("md").unwrap(), ExportFormat::Markdown);
        assert_eq!(parse_format("markdown").unwrap(), ExportFormat::Markdown);
        assert_eq!(parse_format("MD").unwrap(), ExportFormat::Markdown);
        assert_eq!(parse_format("json").unwrap(), ExportFormat::Json);
        assert!(parse_format("yaml").is_err());
    }

    #[test]
    fn sanitise_namespace_handles_slashes_and_weird_chars() {
        let p = sanitise_namespace_for_path("team/alpha").unwrap();
        assert_eq!(p, PathBuf::from("team").join("alpha"));
        let p2 = sanitise_namespace_for_path("evil:ns?with*bits").unwrap();
        assert_eq!(p2, PathBuf::from("evil_ns_with_bits"));
        let p3 = sanitise_namespace_for_path("").unwrap();
        assert_eq!(p3, PathBuf::from("_unnamed"));
    }

    #[test]
    fn sanitise_namespace_path_8591_refuses_every_dot_only_component() {
        for namespace in [
            ".",
            "..",
            "...",
            "....",
            "team/./member",
            "team/../member",
            "team/.../member",
            "team/../../escaped",
        ] {
            let error = sanitise_namespace_for_path(namespace).unwrap_err();
            assert_eq!(
                error.to_string(),
                "namespace path cannot contain dot-only components"
            );
        }
    }

    #[test]
    fn sanitise_namespace_path_8591_preserves_dotted_names_and_empty_fallback() {
        for (namespace, expected) in [
            ("team.v1/member.name", "team.v1/member.name"),
            (".hidden/team..name", ".hidden/team..name"),
            ("...named/trailing.", "...named/trailing."),
            ("team//member/", "team/member"),
            ("/", "_unnamed"),
        ] {
            assert_eq!(
                sanitise_namespace_for_path(namespace).unwrap(),
                PathBuf::from(expected)
            );
        }
    }

    #[test]
    fn summarise_attest_level_promotes_to_highest() {
        let mk = |s: &str| ReflectsOnEdge {
            target_id: "x".into(),
            attest_level: s.into(),
            created_at: "2026-01-01".into(),
        };
        assert_eq!(summarise_attest_level(&[]), "unsigned");
        assert_eq!(
            summarise_attest_level(&[mk("unsigned"), mk("unsigned")]),
            "unsigned"
        );
        assert_eq!(
            summarise_attest_level(&[mk("unsigned"), mk("self_signed")]),
            "self_signed"
        );
        assert_eq!(
            summarise_attest_level(&[mk("self_signed"), mk("peer_attested")]),
            "peer_attested"
        );
        assert_eq!(
            summarise_attest_level(&[mk("peer_attested"), mk("signed")]),
            "signed"
        );
    }

    #[test]
    fn render_markdown_carries_frontmatter_and_edges() {
        let mut mem = make_reflection(
            "team/alpha",
            2,
            "What's next?",
            "Body line.\n",
            "agent-without-colon",
        );
        mem.id = "123e4567-e89b-42d3-a456-426614174000".into();
        mem.created_at = "2026-01-03T00:00:00Z".into();
        let edges = vec![
            ReflectsOnEdge {
                target_id: "src-1".into(),
                attest_level: "unsigned".into(),
                created_at: "2026-01-01T00:00:00Z".into(),
            },
            ReflectsOnEdge {
                target_id: "src-2".into(),
                attest_level: "signed".into(),
                created_at: "2026-01-02T00:00:00Z".into(),
            },
        ];
        let s = render_markdown(&mem, &edges, "signed");
        // TEST-02: pin real identifier bytes and the approved free-text quoting.
        assert_eq!(
            s,
            concat!(
                "---\n",
                "memory_id: 123e4567-e89b-42d3-a456-426614174000\n",
                "namespace: team/alpha\n",
                "title: \"What's next?\"\n",
                "reflection_depth: 2\n",
                "attest_level: signed\n",
                "created_at: 2026-01-03T00:00:00Z\n",
                "agent_id: agent-without-colon\n",
                "reflects_on:\n",
                "  - target_id: src-1\n",
                "    attest_level: unsigned\n",
                "    created_at: 2026-01-01T00:00:00Z\n",
                "  - target_id: src-2\n",
                "    attest_level: signed\n",
                "    created_at: 2026-01-02T00:00:00Z\n",
                "---\n\nBody line.\n",
            )
        );
    }

    #[test]
    fn render_markdown_quotes_agent_id_with_colon() {
        // `ai:test` style ids contain a `:` and must be quoted on the
        // YAML wire so a downstream YAML parser doesn't misread the
        // remainder as a nested mapping value.
        let mem = make_reflection("ns", 1, "t", "body", "ai:bot");
        let s = render_markdown(&mem, &[], "unsigned");
        assert!(s.contains("agent_id: \"ai:bot\"\n"));
    }

    #[test]
    fn render_markdown_quotes_yaml_unsafe_strings() {
        let mut mem = make_reflection("global", 1, "weird: title", "body", "");
        mem.namespace = "weird:ns".into();
        let s = render_markdown(&mem, &[], "unsigned");
        // Title carries a colon — must be quoted.
        assert!(s.contains("title: \"weird: title\"\n"));
        // Namespace carries a colon — quoted on the frontmatter row,
        // even though `sanitise_namespace_for_path` would replace it
        // on disk.
        assert!(s.contains("namespace: \"weird:ns\"\n"));
        // Empty agent_id quoted as "" (so grep finds the row).
        assert!(s.contains("agent_id: \"\"\n"));
        // No edges → bracket form.
        assert!(s.contains("reflects_on:\n  []\n"));
    }

    #[test]
    fn render_json_emits_pretty_envelope() {
        let mem = make_reflection("ns", 1, "t", "body content\n", "ai:bot");
        let edges = vec![ReflectsOnEdge {
            target_id: "src".into(),
            attest_level: "self_signed".into(),
            created_at: "2026-01-01".into(),
        }];
        let s = render_json(&mem, &edges, "self_signed");
        let parsed: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(parsed["memory_id"].as_str().unwrap(), mem.id);
        assert_eq!(parsed["namespace"].as_str().unwrap(), "ns");
        assert_eq!(parsed["reflection_depth"].as_i64().unwrap(), 1);
        assert_eq!(parsed["attest_level"].as_str().unwrap(), "self_signed");
        assert_eq!(parsed["agent_id"].as_str().unwrap(), "ai:bot");
        assert_eq!(parsed["reflects_on"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["reflects_on"][0].as_str().unwrap(), "src");
        assert!(parsed["content"].as_str().unwrap().contains("body content"));
    }

    #[test]
    fn resolve_out_dir_explicit_overrides_default() {
        let p = resolve_out_dir(Some(Path::new("/tmp/some-path"))).unwrap();
        assert_eq!(p, PathBuf::from("/tmp/some-path"));
    }

    #[test]
    fn collect_reflections_filters_observations() {
        let (conn, _g) = fresh_db();
        // Reflection
        let r = make_reflection("ns-r", 1, "rfl", "rfl body", "ai:a");
        db::insert(&conn, &r).unwrap();
        // Observation (same namespace)
        let mut obs = make_reflection("ns-r", 0, "obs", "obs body", "ai:a");
        obs.memory_kind = MemoryKind::Observation;
        obs.reflection_depth = 0;
        db::insert(&conn, &obs).unwrap();

        let collected = collect_reflections(&conn, Some("ns-r"), None).unwrap();
        assert_eq!(collected.len(), 1);
        assert!(matches!(collected[0].memory_kind, MemoryKind::Reflection));
    }

    #[test]
    fn agent_id_of_returns_empty_when_absent() {
        let mut mem = make_reflection("n", 1, "t", "c", "");
        mem.metadata = serde_json::json!({});
        assert_eq!(agent_id_of(&mem), "");
    }

    /// #10061 — the independent-count mismatch refusal is a contract string:
    /// pin its exact text (the walk and the count run on one connection, so
    /// the injected behaviour cell is the migrate census twin).
    #[test]
    fn reflection_count_mismatch_text_is_exact_10061() {
        assert_eq!(
            reflection_count_mismatch(2, 3),
            "incomplete reflection export: read 2 reflection(s) but the independent count of \
             the same scope is 3; refusing to write"
        );
    }
}
