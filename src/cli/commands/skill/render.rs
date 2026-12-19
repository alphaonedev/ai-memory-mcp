// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Error-message mapping and stdout/stderr rendering for `ai-memory skill`.

use std::path::Path;

use anyhow::Result;
use serde_json::Value;

use crate::cli::CliOutput;
use crate::models::field_names;

/// #3414 — CLI-boundary mapping of MCP tool/param names onto clap flags.
/// `retire`/`delete` share selector grammar (`--id` OR `--name`+`--namespace`);
/// `get`/`resource`/… require `--id`. Distinct via the `verb` prefix the
/// caller prints (`ai-memory skill retire:` vs `ai-memory skill delete:`).
pub(super) const SKILL_SELECTOR_REQUIRED: &str = "requires --id or both --namespace and --name";
pub(super) const SKILL_ID_FLAG_REQUIRED: &str = "requires --id";

pub(super) fn map_skill_mcp_err(verb: &str, e: &str) -> String {
    if matches!(verb, "retire" | "delete")
        && (e.contains("requires either") || e.contains("requires skill_id"))
    {
        return SKILL_SELECTOR_REQUIRED.to_string();
    }
    if e.contains("requires 'skill_id'") || e.contains("requires skill_id") {
        return SKILL_ID_FLAG_REQUIRED.to_string();
    }
    let stripped = match verb {
        "retire" => e.strip_prefix("memory_skill_retire "),
        "delete" => e.strip_prefix("memory_skill_delete "),
        "resource" => e.strip_prefix("memory_skill_resource "),
        "get" => e.strip_prefix("memory_skill_get "),
        "export" => e.strip_prefix("memory_skill_export "),
        "list" => e.strip_prefix("memory_skill_list "),
        "register" => e.strip_prefix("memory_skill_register "),
        "promote" => e.strip_prefix("memory_skill_promote_from_reflection "),
        "compose" => e.strip_prefix("memory_skill_compositional_context "),
        _ => None,
    };
    stripped
        .unwrap_or(e)
        .replace("'skill_id'", "--id")
        .replace("skill_id", "--id")
}

pub(super) fn handler_err_exit(out: &mut CliOutput<'_>, verb: &str, e: &str) -> Result<i32> {
    writeln!(
        out.stderr,
        "ai-memory skill {verb}: {}",
        map_skill_mcp_err(verb, e)
    )?;
    Ok(2)
}

pub(super) fn emit_json(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    let s = serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string());
    writeln!(out.stdout, "{s}")?;
    Ok(())
}

pub(super) fn render_register_human(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    let id = v["id"].as_str().unwrap_or("");
    let ns = v["namespace"].as_str().unwrap_or("");
    let name = v["name"].as_str().unwrap_or("");
    let digest = v["digest"].as_str().unwrap_or("");
    let signed = v["signed"].as_bool().unwrap_or(false);
    let version = v["version"].as_i64().unwrap_or(1);
    writeln!(
        out.stdout,
        "registered skill {ns}/{name} id={id} digest={} signed={signed} version={version}",
        &digest[..digest.len().min(16)],
    )?;
    if let Some(prev) = v.get(field_names::SUPERSEDED_ID).and_then(Value::as_str) {
        writeln!(out.stdout, "  superseded previous id={prev}")?;
    }
    Ok(())
}

pub(super) fn render_list_human(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    let empty: Vec<Value> = Vec::new();
    let arr = v["skills"].as_array().unwrap_or(&empty);
    writeln!(out.stdout, "{} skills", arr.len())?;
    for s in arr {
        let ns = s["namespace"].as_str().unwrap_or("");
        let name = s["name"].as_str().unwrap_or("");
        let id = s["id"].as_str().unwrap_or("");
        let desc = s[field_names::DESCRIPTION].as_str().unwrap_or("");
        writeln!(out.stdout, "  {ns}/{name} ({id})\n    {desc}")?;
    }
    Ok(())
}

pub(super) fn render_get_human(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    let ns = v["namespace"].as_str().unwrap_or("");
    let name = v["name"].as_str().unwrap_or("");
    let body = v["body"].as_str().unwrap_or("");
    writeln!(out.stdout, "# {ns}/{name}\n\n{body}")?;
    Ok(())
}

pub(super) fn render_resource_human(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    if let Some(content) = v["content"].as_str() {
        writeln!(out.stdout, "{content}")?;
    } else {
        emit_json(out, v)?;
    }
    Ok(())
}

pub(super) fn render_export_human(
    out: &mut CliOutput<'_>,
    skill_id: &str,
    fallback_output: &Path,
    v: &Value,
) -> Result<()> {
    let fallback_folder = fallback_output.to_string_lossy();
    let folder = v[field_names::TARGET_FOLDER]
        .as_str()
        .unwrap_or(&fallback_folder);
    writeln!(out.stdout, "exported skill {skill_id} → {folder}")?;
    Ok(())
}

pub(super) fn render_promote_human(
    out: &mut CliOutput<'_>,
    reflection_id: &str,
    v: &Value,
) -> Result<()> {
    let id = v["skill_id"]
        .as_str()
        .or_else(|| v["id"].as_str())
        .unwrap_or("");
    writeln!(
        out.stdout,
        "promoted reflection {reflection_id} → skill {id}"
    )?;
    Ok(())
}

pub(super) fn render_retire_human(
    out: &mut CliOutput<'_>,
    unretire: bool,
    v: &Value,
) -> Result<()> {
    let verb = if unretire { "unretired" } else { "retired" };
    let affected = v["affected"].as_u64().unwrap_or(0);
    let ns = v["namespace"].as_str().unwrap_or("");
    let nm = v["name"].as_str().unwrap_or("");
    writeln!(out.stdout, "{verb} {ns}/{nm} ({affected} row(s) affected)")?;
    Ok(())
}

pub(super) fn render_delete_human(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    let affected = v["affected"].as_u64().unwrap_or(0);
    let ns = v["namespace"].as_str().unwrap_or("");
    let nm = v["name"].as_str().unwrap_or("");
    writeln!(
        out.stdout,
        "purged {ns}/{nm} ({affected} version(s) deleted)"
    )?;
    Ok(())
}
