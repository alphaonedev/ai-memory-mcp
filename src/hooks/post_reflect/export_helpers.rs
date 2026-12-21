// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared reflection-export constants, DTOs, path sanitisers, and payload
//! renderers lifted from `src/cli/commands/export_reflections.rs` so
//! `hooks::post_reflect` (L4) does not depend upward on `cli` (L5).
//!
//! `src/cli/commands/export_reflections.rs` retains `pub use` / `pub(crate) use`
//! compat shims for CLI, MCP, and HTTP callers.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::models::Memory;
use crate::yaml_frontmatter::{YamlScalarKind, yaml_scalar};

/// Reflection-export subdirectory under `~/.ai-memory` — shared with the
/// post-reflect auto-export hook (#1558 batch 6).
pub(crate) const REFLECTIONS_SUBDIR: &str = "reflections";

/// Maximum input characters included per stored value in export messages.
const EXPORT_DIAGNOSTIC_MAX_CHARS: usize = 128;

/// Bound allocation before Debug escaping, preserving UTF-8 boundaries.
pub(crate) fn export_diagnostic(value: &str) -> String {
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

/// One outbound `reflects_on` edge — the substrate-side projection that
/// drives both the markdown body and the JSON envelope.
#[derive(Debug, Clone)]
pub(crate) struct ReflectsOnEdge {
    pub target_id: String,
    pub attest_level: String,
    pub created_at: String,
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
pub(crate) fn render_markdown(
    mem: &Memory,
    edges: &[ReflectsOnEdge],
    attest_level: &str,
) -> String {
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
pub(crate) fn render_json(mem: &Memory, edges: &[ReflectsOnEdge], attest_level: &str) -> String {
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
