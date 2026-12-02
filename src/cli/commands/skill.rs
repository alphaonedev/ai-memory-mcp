// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 Cluster E API-2 (issue #767) — `ai-memory skill <subcommand>`
//! CLI surface.
//!
//! Closes the CLI/HTTP parity gap surfaced by the v0.7.0 6-reviewer audit:
//! the L1-5 Agent Skills substrate landed with seven MCP tools
//! (`memory_skill_*`) but zero CLI subcommands and zero HTTP routes, so
//! HTTP-daemon operators and shell-driven workflows could not interact
//! with skills at all. This module adds the CLI surface; the matching
//! HTTP routes live in `src/handlers/http.rs`.
//!
//! Each subcommand delegates to the **same** substrate handler the MCP
//! dispatch already uses (re-exported as `crate::mcp::handle_skill_*`).
//! No business logic is re-implemented here — the CLI is a clap-shaped
//! thin client over the existing handlers, so MCP / CLI / HTTP share a
//! single source of truth for skill semantics.
//!
//! Verb mapping (CLI → MCP tool name):
//!
//!   * `ai-memory skill register`    → `memory_skill_register`
//!   * `ai-memory skill list`        → `memory_skill_list`
//!   * `ai-memory skill get`         → `memory_skill_get`
//!   * `ai-memory skill resource`    → `memory_skill_resource`
//!   * `ai-memory skill export`      → `memory_skill_export`
//!   * `ai-memory skill promote`     → `memory_skill_promote_from_reflection`
//!   * `ai-memory skill compose`     → `memory_skill_compositional_context`
//!
//! All seven mirror the MCP tool surface 1:1. No new MCP tools land
//! here — the MCP surface stays at whatever
//! `Profile::full().expected_tool_count()` reports (canonical SSOT in
//! `src/profile.rs`; pinned by `profile_full_matches_registry_all`).

use crate::models::field_names;
use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::cli::CliOutput;
use crate::db;

/// Top-level `ai-memory skill <subcommand>` argument struct.
#[derive(Args, Debug, Clone)]
pub struct SkillArgs {
    #[command(subcommand)]
    pub action: SkillAction,
}

/// `ai-memory skill ...` sub-subcommands. One per MCP `memory_skill_*`
/// tool so the CLI surface is parity-checkable by name.
#[derive(Subcommand, Debug, Clone)]
pub enum SkillAction {
    /// Register a SKILL.md skill from a folder or inline manifest text.
    Register(RegisterArgs),
    /// List current (non-superseded) skills — discovery payload only.
    List(ListArgs),
    /// Fetch the full activation payload for a skill (body included).
    Get(GetArgs),
    /// Fetch the decompressed content of a single skill resource and
    /// verify its SHA-256 digest.
    Resource(ResourceArgs),
    /// Export a skill back to a folder as a round-trip-stable SKILL.md.
    Export(ExportArgs),
    /// Promote a Reflection-kind memory into a reusable Agent Skill.
    Promote(PromoteArgs),
    /// Load a skill body together with the reflections declared in its
    /// `composes_with_reflections` frontmatter list.
    Compose(ComposeArgs),
    /// #2024 — retire (hide + block re-register) or unretire a skill
    /// lineage / single version.
    Retire(RetireArgs),
    /// #2024 — hard-purge an ENTIRE skill lineage (irreversible). Requires
    /// the lineage to be retired first, or `--confirm` to force.
    Delete(DeleteArgs),
}

// ---------------------------------------------------------------------------
// Per-verb argument structs
// ---------------------------------------------------------------------------

/// `ai-memory skill register` — accepts EITHER `--manifest <folder-or-file>`
/// OR `--inline <text>`.
#[derive(Args, Debug, Clone)]
pub struct RegisterArgs {
    /// Path to a directory containing `SKILL.md` (and an optional
    /// `resources/` sub-directory), OR a path to a SKILL.md file
    /// directly (the parent directory is then treated as the folder).
    /// Mirrors the MCP `folder_path` parameter.
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<PathBuf>,

    /// Raw SKILL.md text including YAML frontmatter and markdown body.
    /// Mirrors the MCP `inline_skill` parameter. Mutually exclusive
    /// with `--manifest` at the substrate level — passing both surfaces
    /// the substrate's "either / or" error.
    #[arg(long, value_name = "TEXT", conflicts_with = "manifest")]
    pub inline: Option<String>,

    /// v0.9.0 §11.5 B7-SKILL (#1865) — optional path to a JSON file
    /// containing the skill's invocation-parameters JSON schema.
    /// Mirrors the MCP `parameters_schema` parameter: structurally
    /// validated and REJECTED (fail-closed) at register time when
    /// malformed. Same flag shape as `skill promote --parameters-schema`.
    #[arg(long, value_name = "PATH")]
    pub parameters_schema: Option<PathBuf>,

    /// Emit a structured JSON envelope instead of a human summary line.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill list`
#[derive(Args, Debug, Clone)]
pub struct ListArgs {
    /// Filter to this namespace. Omit (or pass `%`) for all namespaces.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,

    /// Optional substring filter applied to name and description.
    #[arg(long, value_name = "TEXT")]
    pub filter: Option<String>,

    /// #2024 — include RETIRED skills in the listing (default hides them).
    #[arg(long, default_value_t = false)]
    pub include_retired: bool,

    /// Emit a structured JSON envelope instead of a human table.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill get`
#[derive(Args, Debug, Clone)]
pub struct GetArgs {
    /// The UUID of the skill to retrieve. Mirrors MCP `skill_id`.
    #[arg(long, value_name = "ID")]
    pub id: String,

    /// Emit a structured JSON envelope; default is a brief summary.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill resource`
#[derive(Args, Debug, Clone)]
pub struct ResourceArgs {
    /// The UUID of the parent skill.
    #[arg(long, value_name = "ID")]
    pub id: String,

    /// Relative path of the resource (e.g. `scripts/run.sh`).
    #[arg(long, value_name = "PATH")]
    pub path: String,

    /// Emit a structured JSON envelope.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill export`
#[derive(Args, Debug, Clone)]
pub struct ExportArgs {
    /// The UUID of the skill to export.
    #[arg(long, value_name = "ID")]
    pub id: String,

    /// Destination directory. Created if absent. Re-registering the
    /// exported folder via `ai-memory skill register --manifest <dir>`
    /// produces the IDENTICAL SHA-256 digest (round-trip guarantee).
    #[arg(long, value_name = "PATH")]
    pub output: PathBuf,

    /// Emit a structured JSON envelope.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill promote`
#[derive(Args, Debug, Clone)]
pub struct PromoteArgs {
    /// The UUID of a Reflection-kind memory (created via `memory_reflect`).
    /// Mirrors MCP `reflection_id`.
    #[arg(long, value_name = "ID")]
    pub id: String,

    /// agentskills.io §3.1-compliant skill name (`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`,
    /// 1–64 chars).
    #[arg(long, value_name = "NAME")]
    pub name: String,

    /// 1–1024 char description for the promoted skill.
    #[arg(long, value_name = "TEXT")]
    pub description: String,

    /// Optional path to a JSON file containing the skill's parameters
    /// JSON-schema. Spliced into the SKILL.md body verbatim.
    #[arg(long, value_name = "PATH")]
    pub parameters_schema: Option<PathBuf>,

    /// Emit a structured JSON envelope.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill compose`
#[derive(Args, Debug, Clone)]
pub struct ComposeArgs {
    /// The UUID of the skill to load with composed reflections.
    #[arg(long, value_name = "ID")]
    pub id: String,

    /// Optional token cap on the cumulative reflection content (skill
    /// body is NOT counted). Default 4000 inside the substrate; hard-
    /// clamped to 32000.
    #[arg(long, value_name = "N")]
    pub budget_tokens: Option<u64>,

    /// Emit a structured JSON envelope (default).
    #[arg(long, default_value_t = true)]
    pub json: bool,
}

/// `ai-memory skill retire`
#[derive(Args, Debug, Clone)]
pub struct RetireArgs {
    /// Target a SINGLE version by its skill UUID. Mutually exclusive with
    /// `--name` at the substrate level (skill_id wins). Mirrors MCP
    /// `skill_id`.
    #[arg(long, value_name = "ID")]
    pub id: Option<String>,

    /// Target the whole `(namespace, name)` lineage by name. Mirrors MCP
    /// `name`; pair with `--namespace`.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Namespace of the lineage named by `--name`. Mirrors MCP `namespace`.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,

    /// UNRETIRE (reverse a prior retire) instead of retiring.
    #[arg(long, default_value_t = false)]
    pub unretire: bool,

    /// Optional free-form reason recorded on the retired rows + audit.
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,

    /// Emit a structured JSON envelope instead of a human summary line.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `ai-memory skill delete` — irreversible hard purge of a lineage.
#[derive(Args, Debug, Clone)]
pub struct DeleteArgs {
    /// A skill UUID whose WHOLE lineage is purged. Mirrors MCP `skill_id`.
    #[arg(long, value_name = "ID")]
    pub id: Option<String>,

    /// Purge the `(namespace, name)` lineage by name. Mirrors MCP `name`;
    /// pair with `--namespace`.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Namespace of the lineage named by `--name`. Mirrors MCP `namespace`.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,

    /// Bypass the retire-first safety gate and purge an active lineage
    /// (maps to MCP `force = true`). Without it, the lineage must already
    /// be retired.
    #[arg(long, default_value_t = false)]
    pub confirm: bool,

    /// Emit a structured JSON envelope instead of a human summary line.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

/// Verb label for read verbs that enforce [`cli_read_caller`] (#8832, #10122).
/// Exhaustive match so any new `SkillAction` variant forces an explicit choice
/// (CBC-04).
const fn read_verb_name(action: &SkillAction) -> Option<&'static str> {
    match action {
        SkillAction::List(_) => Some("list"),
        SkillAction::Get(_) => Some("get"),
        SkillAction::Resource(_) => Some("resource"),
        SkillAction::Export(_) => Some("export"),
        SkillAction::Compose(_) => Some("compose"),
        SkillAction::Register(_)
        | SkillAction::Promote(_)
        | SkillAction::Retire(_)
        | SkillAction::Delete(_) => None,
    }
}

/// Dispatch entry-point called from `daemon_runtime::run`.
///
/// Loads the active keypair (when configured) so register / export /
/// promote can sign their output, matching the MCP-side wiring.
///
/// # Errors
///
/// Read verbs (`list`, `get`, `resource`, `export`, `compose`) refuse an empty,
/// non-Unicode, or shape-invalid `AI_MEMORY_AGENT_ID` with exit code 2 before
/// the database is opened (#10122). Surfaces DB-open errors verbatim.
/// Substrate-handler failures bubble up as exit codes (non-zero) with the
/// substrate's error string printed to stderr.
pub fn run(
    db_path: &Path,
    args: &SkillArgs,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // #10122 / #8832: validate the read-visibility caller BEFORE opening the
    // database (`db::open` runs migrations and `scan_head_anchor_log`) so a
    // shape-invalid `AI_MEMORY_AGENT_ID` fails closed immediately with exit 2
    // and zero DB or custody-log I/O (CBC-06: parse once at the boundary).
    let vis_caller = if let Some(verb) = read_verb_name(&args.action) {
        match cli_read_caller(out, verb)? {
            Ok(caller) => caller,
            Err(code) => return Ok(code),
        }
    } else {
        None
    };
    let conn = db::open(db_path)?;
    match &args.action {
        SkillAction::Register(a) => run_register(&conn, a, active_keypair, out),
        SkillAction::List(a) => run_list(&conn, a, vis_caller.as_deref(), out),
        SkillAction::Get(a) => run_get(&conn, a, vis_caller.as_deref(), out),
        SkillAction::Resource(a) => run_resource(&conn, a, vis_caller.as_deref(), out),
        SkillAction::Export(a) => run_export(
            &conn,
            db_path,
            a,
            active_keypair,
            vis_caller.as_deref(),
            out,
        ),
        SkillAction::Promote(a) => run_promote(&conn, a, active_keypair, out),
        SkillAction::Compose(a) => run_compose(&conn, a, vis_caller.as_deref(), out),
        SkillAction::Retire(a) => run_retire(&conn, a, active_keypair, out),
        SkillAction::Delete(a) => run_delete(&conn, a, active_keypair, out),
    }
}

/// #3414 — CLI-boundary mapping of MCP tool/param names onto clap flags.
/// `retire`/`delete` share selector grammar (`--id` OR `--name`+`--namespace`);
/// `get`/`resource`/… require `--id`. Distinct via the `verb` prefix the
/// caller prints (`ai-memory skill retire:` vs `ai-memory skill delete:`).
const SKILL_SELECTOR_REQUIRED: &str = "requires --id or both --namespace and --name";
const SKILL_ID_FLAG_REQUIRED: &str = "requires --id";

fn map_skill_mcp_err(verb: &str, e: &str) -> String {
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

fn handler_err_exit(out: &mut CliOutput<'_>, verb: &str, e: &str) -> Result<i32> {
    writeln!(
        out.stderr,
        "ai-memory skill {verb}: {}",
        map_skill_mcp_err(verb, e)
    )?;
    Ok(2)
}

/// #8832 (security L3) — the skill read verbs' visibility caller. An unset
/// `AI_MEMORY_AGENT_ID` is the explicit local-operator posture (`None`); an
/// empty, non-Unicode or shape-invalid value is configuration that cannot be
/// a principal, so the verb refuses (exit 2) instead of widening the read to
/// trust-all. Same resolver as the MCP read path (#3356).
fn cli_read_caller(
    out: &mut CliOutput<'_>,
    verb: &str,
) -> Result<std::result::Result<Option<String>, i32>> {
    match crate::identity::resolve_mcp_read_visibility_caller() {
        Ok(caller) => Ok(Ok(caller)),
        Err(e) => {
            writeln!(out.stderr, "ai-memory skill {verb}: {e}")?;
            Ok(Err(2))
        }
    }
}

fn emit_json(out: &mut CliOutput<'_>, v: &Value) -> Result<()> {
    let s = serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string());
    writeln!(out.stdout, "{s}")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// register
// ---------------------------------------------------------------------------

fn run_register(
    conn: &rusqlite::Connection,
    args: &RegisterArgs,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    // Normalise --manifest: accept either a directory OR a SKILL.md
    // file path (in which case we hand the substrate the parent dir).
    let folder_path: Option<String> = args.manifest.as_ref().map(|p| {
        if p.is_file() {
            p.parent().map_or_else(
                || p.to_string_lossy().into_owned(),
                |d| d.to_string_lossy().into_owned(),
            )
        } else {
            p.to_string_lossy().into_owned()
        }
    });

    let mut params = json!({});
    if let Some(ref fp) = folder_path {
        params["folder_path"] = json!(fp);
    }
    if let Some(ref inl) = args.inline {
        params["inline_skill"] = json!(inl);
    }
    // v0.9.0 §11.5 B7-SKILL (#1865) — mirrors `run_promote`'s file-read
    // shape below. The substrate does the actual structural fail-closed
    // validation; a read/parse error here is a plain CLI-boundary error
    // (bad path / non-JSON file), distinct from a malformed-schema
    // rejection (which surfaces from `handle_skill_register` itself).
    if let Some(ref p) = args.parameters_schema {
        let raw = std::fs::read_to_string(p)
            .map_err(|e| anyhow::anyhow!("read parameters_schema {}: {e}", p.display()))?;
        let v: Value = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("parse parameters_schema {}: {e}", p.display()))?;
        params[field_names::PARAMETERS_SCHEMA] = v;
    }

    match crate::mcp::handle_skill_register(
        conn,
        &params,
        active_keypair,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    ) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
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
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "register", &e),
    }
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

fn run_list(
    conn: &rusqlite::Connection,
    args: &ListArgs,
    vis_caller: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let mut params = json!({});
    if let Some(ref ns) = args.namespace {
        params["namespace"] = json!(ns);
    }
    if let Some(ref f) = args.filter {
        params["filter"] = json!(f);
    }
    if args.include_retired {
        params[field_names::INCLUDE_RETIRED] = json!(true);
    }
    match crate::mcp::handle_skill_list(conn, &params, vis_caller) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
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
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "list", &e),
    }
}

// ---------------------------------------------------------------------------
// get
// ---------------------------------------------------------------------------

fn run_get(
    conn: &rusqlite::Connection,
    args: &GetArgs,
    vis_caller: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let params = json!({ "skill_id": args.id });
    match crate::mcp::handle_skill_get(conn, &params, vis_caller) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
                let ns = v["namespace"].as_str().unwrap_or("");
                let name = v["name"].as_str().unwrap_or("");
                let body = v["body"].as_str().unwrap_or("");
                writeln!(out.stdout, "# {ns}/{name}\n\n{body}")?;
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "get", &e),
    }
}

// ---------------------------------------------------------------------------
// resource
// ---------------------------------------------------------------------------

fn run_resource(
    conn: &rusqlite::Connection,
    args: &ResourceArgs,
    vis_caller: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let params = json!({
        "skill_id": args.id,
        (field_names::RESOURCE_PATH): args.path,
    });
    match crate::mcp::handle_skill_resource(conn, &params, vis_caller) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else if let Some(content) = v["content"].as_str() {
                writeln!(out.stdout, "{content}")?;
            } else {
                emit_json(out, &v)?;
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "resource", &e),
    }
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

fn run_export(
    conn: &rusqlite::Connection,
    db_path: &Path,
    args: &ExportArgs,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    vis_caller: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let params = json!({
        "skill_id": args.id,
        (field_names::TARGET_FOLDER): args.output.to_string_lossy(),
    });
    // #3357 — the store path anchors the default export jail root
    // (`<db parent>/skills-export`); an operator exporting elsewhere sets
    // AI_MEMORY_SKILLS_EXPORT_ROOT.
    match crate::mcp::handle_skill_export(conn, db_path, &params, active_keypair, vis_caller) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
                let fallback_folder = args.output.to_string_lossy();
                let folder = v[field_names::TARGET_FOLDER]
                    .as_str()
                    .unwrap_or(&fallback_folder);
                writeln!(out.stdout, "exported skill {} → {folder}", args.id)?;
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "export", &e),
    }
}

// ---------------------------------------------------------------------------
// promote
// ---------------------------------------------------------------------------

fn run_promote(
    conn: &rusqlite::Connection,
    args: &PromoteArgs,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let mut params = json!({
        (field_names::REFLECTION_ID): args.id,
        (field_names::SKILL_NAME): args.name,
        (field_names::SKILL_DESCRIPTION): args.description,
    });
    if let Some(ref p) = args.parameters_schema {
        let raw = std::fs::read_to_string(p)
            .map_err(|e| anyhow::anyhow!("read parameters_schema {}: {e}", p.display()))?;
        let v: Value = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("parse parameters_schema {}: {e}", p.display()))?;
        params[field_names::PARAMETERS_SCHEMA] = v;
    }
    match crate::mcp::handle_skill_promote_from_reflection(conn, &params, active_keypair) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
                let id = v["skill_id"]
                    .as_str()
                    .or_else(|| v["id"].as_str())
                    .unwrap_or("");
                writeln!(out.stdout, "promoted reflection {} → skill {id}", args.id)?;
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "promote", &e),
    }
}

// ---------------------------------------------------------------------------
// compose
// ---------------------------------------------------------------------------

fn run_compose(
    conn: &rusqlite::Connection,
    args: &ComposeArgs,
    vis_caller: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let mut params = json!({ "skill_id": args.id });
    if let Some(b) = args.budget_tokens {
        params[field_names::BUDGET_TOKENS] = json!(b);
    }
    match crate::mcp::handle_skill_compositional_context(conn, &params, vis_caller) {
        Ok(v) => {
            emit_json(out, &v)?;
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "compose", &e),
    }
}

// ---------------------------------------------------------------------------
// retire (#2024)
// ---------------------------------------------------------------------------

fn run_retire(
    conn: &rusqlite::Connection,
    args: &RetireArgs,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let mut params = json!({ "unretire": args.unretire });
    if let Some(ref id) = args.id {
        params["skill_id"] = json!(id);
    }
    if let Some(ref nm) = args.name {
        params["name"] = json!(nm);
    }
    if let Some(ref ns) = args.namespace {
        params["namespace"] = json!(ns);
    }
    if let Some(ref r) = args.reason {
        params["reason"] = json!(r);
    }
    match crate::mcp::handle_skill_retire(
        conn,
        &params,
        active_keypair,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    ) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
                let verb = if args.unretire {
                    "unretired"
                } else {
                    "retired"
                };
                let affected = v["affected"].as_u64().unwrap_or(0);
                let ns = v["namespace"].as_str().unwrap_or("");
                let nm = v["name"].as_str().unwrap_or("");
                writeln!(out.stdout, "{verb} {ns}/{nm} ({affected} row(s) affected)")?;
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "retire", &e),
    }
}

// ---------------------------------------------------------------------------
// delete / purge (#2024)
// ---------------------------------------------------------------------------

fn run_delete(
    conn: &rusqlite::Connection,
    args: &DeleteArgs,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let mut params = json!({ "force": args.confirm });
    if let Some(ref id) = args.id {
        params["skill_id"] = json!(id);
    }
    if let Some(ref nm) = args.name {
        params["name"] = json!(nm);
    }
    if let Some(ref ns) = args.namespace {
        params["namespace"] = json!(ns);
    }
    match crate::mcp::handle_skill_delete(
        conn,
        &params,
        active_keypair,
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    ) {
        Ok(v) => {
            if args.json {
                emit_json(out, &v)?;
            } else {
                let affected = v["affected"].as_u64().unwrap_or(0);
                let ns = v["namespace"].as_str().unwrap_or("");
                let nm = v["name"].as_str().unwrap_or("");
                writeln!(
                    out.stdout,
                    "purged {ns}/{nm} ({affected} version(s) deleted)"
                )?;
            }
            Ok(0)
        }
        Err(e) => handler_err_exit(out, "delete", &e),
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::drop_non_drop)] // explicit borrow-release of CliOutput; see file-level note above.
mod tests {
    use super::*;
    use crate::cli::CliOutput;
    use tempfile::TempDir;

    fn fresh_db() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ai-memory.db");
        let _conn = db::open(&path).unwrap();
        (dir, path)
    }

    fn minimal_skill_md(name: &str) -> String {
        format!("---\nnamespace: testns\nname: {name}\ndescription: A demo skill.\n---\n\nBody.\n")
    }

    #[test]
    fn cli_skill_register_inline_smoke() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Register(RegisterArgs {
                manifest: None,
                inline: Some(minimal_skill_md("cli-register")),
                parameters_schema: None,
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains("\"registered\""));
        assert!(text.contains("cli-register"));
    }

    #[test]
    fn cli_skill_list_smoke() {
        let (_dir, db_path) = fresh_db();
        // Seed a skill via the register handler so list has something to find.
        let conn = db::open(&db_path).unwrap();
        let _ = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-list")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        drop(conn);

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::List(ListArgs {
                namespace: Some("testns".to_string()),
                filter: None,
                include_retired: false,
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains("cli-list"));
    }

    #[test]
    fn cli_skill_get_smoke() {
        let (_dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let reg = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-get")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = reg["id"].as_str().unwrap().to_string();
        drop(conn);

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Get(GetArgs {
                id: id.clone(),
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains(&id));
        assert!(text.contains("cli-get"));
    }

    #[test]
    fn cli_skill_export_smoke() {
        let (dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let reg = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-export")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = reg["id"].as_str().unwrap().to_string();
        drop(conn);

        // #3357 — export INTO the default jail root (`<db parent>/skills-export`,
        // created 0700 on first export). `fresh_db()` puts the store at
        // `<dir>/ai-memory.db`, so the CLI now exercises the shipped default
        // with nothing configured.
        let target = dir
            .path()
            .join(crate::mcp::DEFAULT_EXPORT_DIR_NAME)
            .join("export-out");

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Export(ExportArgs {
                id: id.clone(),
                output: target.clone(),
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        // SKILL.md must exist in the output folder.
        assert!(target.join("SKILL.md").exists());
    }

    #[test]
    fn cli_skill_get_missing_id_exits_nonzero() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Get(GetArgs {
                id: "no-such-skill".to_string(),
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 2);
        drop(out);
        let err = String::from_utf8(stderr).unwrap();
        assert!(err.contains(crate::errors::msg::SKILL_NOT_FOUND));
    }

    #[test]
    fn cli_skill_compose_smoke() {
        let (_dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let reg = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-compose")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = reg["id"].as_str().unwrap().to_string();
        drop(conn);

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Compose(ComposeArgs {
                id: id.clone(),
                budget_tokens: Some(1000),
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        // A skill with no `composes_with_reflections` declaration still
        // returns body and an empty reflections list — pin that.
        assert!(text.contains(&id) || text.contains("\"body\""));
    }

    // ------------------------------------------------------------------
    // Coverage-uplift block (2026-05-19): exercise the non-JSON (human-
    // render) paths for every skill verb so the `if args.json { ... }
    // else { ... writeln!(...) }` else-arms are not dead from a test-
    // coverage standpoint.
    // ------------------------------------------------------------------

    #[test]
    fn cli_skill_register_human_render_emits_summary_line() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Register(RegisterArgs {
                manifest: None,
                inline: Some(minimal_skill_md("cli-register-human")),
                parameters_schema: None,
                json: false,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        // The human-render path emits "registered skill {ns}/{name} ..."
        assert!(
            text.starts_with("registered skill "),
            "expected human-render summary line, got: {text}"
        );
        assert!(text.contains("cli-register-human"));
        assert!(text.contains("digest="));
        assert!(text.contains("signed="));
    }

    #[test]
    fn cli_skill_list_human_render_emits_table() {
        let (_dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let _ = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-list-human")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        drop(conn);

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::List(ListArgs {
                namespace: Some("testns".to_string()),
                filter: Some("cli-list-human".to_string()),
                include_retired: false,
                json: false,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        // Human render prints "{N} skills" + per-skill indented lines.
        assert!(
            text.contains(" skills"),
            "expected count header, got: {text}"
        );
        assert!(text.contains("cli-list-human"));
    }

    #[test]
    fn cli_skill_get_human_render_emits_markdown_header_and_body() {
        let (_dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let reg = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-get-human")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = reg["id"].as_str().unwrap().to_string();
        drop(conn);

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Get(GetArgs { id, json: false }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        // Human render prints "# {ns}/{name}\n\n{body}"
        assert!(text.starts_with("# testns/cli-get-human"));
        assert!(text.contains("Body."));
    }

    #[test]
    fn cli_skill_export_human_render_emits_path_line() {
        let (dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let reg = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-export-human")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = reg["id"].as_str().unwrap().to_string();
        drop(conn);

        // #3357 — see `cli_skill_export_smoke`: the default jail root.
        let target = dir
            .path()
            .join(crate::mcp::DEFAULT_EXPORT_DIR_NAME)
            .join("export-human-out");
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Export(ExportArgs {
                id: id.clone(),
                output: target.clone(),
                json: false,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        assert!(target.join("SKILL.md").exists());
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        // Human render prints "exported skill {id} → {folder}"
        assert!(text.starts_with("exported skill "));
        assert!(text.contains(&id));
    }

    #[test]
    fn cli_skill_register_handler_error_writes_to_stderr_and_returns_2() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        // Pass neither --manifest nor --inline — substrate returns the
        // "either/or" error string. Exits 2 with stderr text.
        let args = SkillArgs {
            action: SkillAction::Register(RegisterArgs {
                manifest: None,
                inline: None,
                parameters_schema: None,
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 2);
        drop(out);
        let err = String::from_utf8(stderr).unwrap();
        assert!(
            err.starts_with("ai-memory skill register:"),
            "expected stderr prefix, got: {err}"
        );
    }

    #[test]
    fn cli_skill_resource_returns_2_on_missing_skill() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Resource(ResourceArgs {
                id: "no-such-skill-id".to_string(),
                path: "doesnt-matter.txt".to_string(),
                json: false,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 2);
        drop(out);
        let err = String::from_utf8(stderr).unwrap();
        assert!(err.starts_with("ai-memory skill resource:"));
    }

    #[test]
    fn cli_skill_promote_returns_2_on_missing_reflection() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Promote(PromoteArgs {
                id: "no-such-reflection".to_string(),
                name: "demo-skill".to_string(),
                description: "Promoted from missing reflection.".to_string(),
                parameters_schema: None,
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 2);
        drop(out);
        let err = String::from_utf8(stderr).unwrap();
        assert!(err.starts_with("ai-memory skill promote:"));
    }

    #[test]
    fn cli_skill_compose_returns_2_on_missing_skill() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Compose(ComposeArgs {
                id: "no-such-skill".to_string(),
                budget_tokens: None,
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 2);
        drop(out);
        let err = String::from_utf8(stderr).unwrap();
        assert!(err.starts_with("ai-memory skill compose:"));
    }

    #[test]
    fn cli_skill_register_manifest_file_path_normalised_to_parent_dir() {
        // The run_register branch at lines 260-269: if --manifest points
        // to a FILE (not a directory), the parent dir is handed to the
        // substrate. Build a real folder with SKILL.md and pass the file
        // path to exercise the is_file() → parent-dir branch.
        let (dir, db_path) = fresh_db();
        let folder = dir.path().join("skill-folder");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join("SKILL.md"),
            minimal_skill_md("cli-manifest-file"),
        )
        .unwrap();

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Register(RegisterArgs {
                manifest: Some(folder.join("SKILL.md")),
                inline: None,
                parameters_schema: None,
                json: true,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0);
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains("cli-manifest-file"));
    }

    #[test]
    fn map_skill_mcp_err_retire_selector_uses_cli_flags_3414() {
        let mapped = map_skill_mcp_err(
            "retire",
            "memory_skill_retire requires either 'skill_id' or both 'namespace' and 'name'",
        );
        assert_eq!(mapped, SKILL_SELECTOR_REQUIRED);
        assert!(!mapped.contains("memory_skill_retire"));
        assert!(!mapped.contains("skill_id"));
    }

    #[test]
    fn map_skill_mcp_err_delete_selector_uses_cli_flags_3414() {
        let mapped = map_skill_mcp_err(
            "delete",
            "memory_skill_delete requires either 'skill_id' or both 'namespace' and 'name'",
        );
        assert_eq!(mapped, SKILL_SELECTOR_REQUIRED);
        assert!(!mapped.contains("memory_skill_delete"));
    }

    #[test]
    fn map_skill_mcp_err_resource_requires_id_flag_3414() {
        let mapped = map_skill_mcp_err("resource", "memory_skill_resource requires 'skill_id'");
        assert_eq!(mapped, SKILL_ID_FLAG_REQUIRED);
        assert!(!mapped.contains("skill_id"));
    }

    #[test]
    fn cli_skill_retire_missing_selector_maps_cli_flags_3414() {
        let (_dir, db_path) = fresh_db();
        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Retire(RetireArgs {
                id: None,
                name: None,
                namespace: None,
                unretire: false,
                reason: None,
                json: false,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 2);
        drop(out);
        let err = String::from_utf8(stderr).unwrap();
        assert!(err.contains("ai-memory skill retire:"), "got: {err}");
        assert!(err.contains(SKILL_SELECTOR_REQUIRED), "got: {err}");
        assert!(!err.contains("memory_skill_retire"), "MCP tool");
        assert!(!err.contains("skill_id"), "MCP param");
        assert!(stdout.is_empty());
    }

    #[test]
    fn cli_skill_retire_by_id_allowed_3414() {
        let (_dir, db_path) = fresh_db();
        let conn = db::open(&db_path).unwrap();
        let reg = crate::mcp::handle_skill_register(
            &conn,
            &json!({"inline_skill": minimal_skill_md("cli-retire")}),
            None,
            &crate::identity::object_owner::MutationPrincipal::from_process_env(),
        )
        .unwrap();
        let id = reg["id"].as_str().unwrap().to_string();
        drop(conn);

        let mut stdout: Vec<u8> = Vec::new();
        let mut stderr: Vec<u8> = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let args = SkillArgs {
            action: SkillAction::Retire(RetireArgs {
                id: Some(id),
                name: None,
                namespace: None,
                unretire: false,
                reason: None,
                json: false,
            }),
        };
        let code = run(&db_path, &args, None, &mut out).unwrap();
        assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
        drop(out);
        let text = String::from_utf8(stdout).unwrap();
        assert!(text.contains("retired"), "got: {text}");
        assert!(text.contains("cli-retire"), "got: {text}");
    }

    /// #8832 (security L3) — a configured but shape-invalid
    /// `AI_MEMORY_AGENT_ID` is refused by every skill read verb (exit 2 with
    /// the resolver's exact text), never widened to the trust-all posture.
    ///
    /// The body runs in a clean-environment child of this test binary that
    /// receives `AI_MEMORY_AGENT_ID` on its `Command` (the #3152 / #3523
    /// shape): writing this process's environment would race every
    /// concurrently running lib test that reads it (test-env-lock arm (d)).
    /// The child writes a done-marker only after the body returns, because a
    /// filter that matched nothing exits 0 too. No re-exec helper exists off
    /// unix, and no CI runner either.
    #[cfg(unix)]
    #[test]
    fn skill_read_verbs_refuse_a_shape_invalid_agent_id_8832() {
        use crate::recover::in_tx_fault::{
            CHILD_MARKER_ENV, CHILD_ROLE_ENV, child_role_is, child_var,
        };
        const TEST: &str = "skill_read_verbs_refuse_a_shape_invalid_agent_id_8832";
        const BAD: &str = "not a valid id";
        if child_role_is(TEST) {
            assert_read_verbs_refuse_bad_agent_id(BAD);
            std::fs::write(child_var(CHILD_MARKER_ENV), TEST).expect("write the #8832 done marker");
            return;
        }
        let sandbox = crate::test_support::TestSandbox::new();
        let marker = sandbox.work().join("done-8832");
        let out = crate::test_support::spawn_test_child(
            &sandbox,
            &format!("cli::commands::skill::tests::{TEST}"),
            &[
                ("AI_MEMORY_AGENT_ID", BAD),
                (CHILD_ROLE_ENV, TEST),
                (CHILD_MARKER_ENV, &marker.to_string_lossy()),
            ],
        );
        let detail = format!(
            "status={:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "the {TEST} child failed: {detail}");
        assert_eq!(
            std::fs::read_to_string(&marker).ok().as_deref(),
            Some(TEST),
            "the child must have run {TEST}: {detail}"
        );
    }

    /// The #8832 child body: `AI_MEMORY_AGENT_ID` is `bad` in this process.
    #[cfg(unix)]
    fn assert_read_verbs_refuse_bad_agent_id(bad: &str) {
        let (_dir, db_path) = fresh_db();
        let want_reason = format!(
            "AI_MEMORY_AGENT_ID is invalid: {}",
            crate::validate::validate_agent_id_shape(bad).expect_err("BAD must be shape-invalid")
        );
        let verbs = [
            (
                "list",
                SkillAction::List(ListArgs {
                    namespace: None,
                    filter: None,
                    include_retired: false,
                    json: true,
                }),
            ),
            (
                "get",
                SkillAction::Get(GetArgs {
                    id: "sk-any".to_string(),
                    json: true,
                }),
            ),
        ];
        let mut results = Vec::new();
        for (verb, action) in verbs {
            let mut stdout: Vec<u8> = Vec::new();
            let mut stderr: Vec<u8> = Vec::new();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let code = run(&db_path, &SkillArgs { action }, None, &mut out).unwrap();
            drop(out);
            results.push((verb, code, stdout, String::from_utf8(stderr).unwrap()));
        }
        for (verb, code, stdout, stderr) in results {
            assert_eq!(code, 2, "verb={verb}");
            assert!(stdout.is_empty(), "verb={verb} served output");
            assert_eq!(
                stderr,
                format!("ai-memory skill {verb}: {want_reason}\n"),
                "verb={verb}"
            );
        }
    }

    /// #10122 — all five skill read verbs (`list`, `get`, `resource`, `export`,
    /// `compose`) MUST refuse a shape-invalid `AI_MEMORY_AGENT_ID` BEFORE
    /// opening the database (`db::open` runs migrations and
    /// `scan_head_anchor_log`). Using a path whose parent is a regular file
    /// proves `db::open` is never reached on a refused agent id.
    #[test]
    fn skill_read_verbs_refuse_invalid_agent_id_before_db_open_10122() {
        const BAD: &str = "not a valid id";
        let _guard = crate::identity::test_agent_id::AgentIdOverride::set(BAD);
        let dir = TempDir::new().unwrap();
        let blocker = dir.path().join("not-a-directory");
        let durability = crate::storage::snapshot_file::write_replacing(
            &blocker,
            "skill read blocker",
            b"blocker",
        )
        .unwrap();
        crate::storage::snapshot_file::require_durable(durability).unwrap();
        let unopenable_db = blocker.join("ai-memory.db");
        let want_reason = format!(
            "AI_MEMORY_AGENT_ID is invalid: {}",
            crate::validate::validate_agent_id_shape(BAD).expect_err("BAD must be shape-invalid")
        );
        let verbs = [
            (
                "list",
                SkillAction::List(ListArgs {
                    namespace: None,
                    filter: None,
                    include_retired: false,
                    json: true,
                }),
            ),
            (
                "get",
                SkillAction::Get(GetArgs {
                    id: "sk-any".to_string(),
                    json: true,
                }),
            ),
            (
                "resource",
                SkillAction::Resource(ResourceArgs {
                    id: "sk-any".to_string(),
                    path: "scripts/run.py".to_string(),
                    json: true,
                }),
            ),
            (
                "export",
                SkillAction::Export(ExportArgs {
                    id: "sk-any".to_string(),
                    output: dir.path().join("export-out"),
                    json: true,
                }),
            ),
            (
                "compose",
                SkillAction::Compose(ComposeArgs {
                    id: "sk-any".to_string(),
                    budget_tokens: None,
                    json: true,
                }),
            ),
        ];
        for (verb, action) in verbs {
            let mut stdout: Vec<u8> = Vec::new();
            let mut stderr: Vec<u8> = Vec::new();
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            let code = run(&unopenable_db, &SkillArgs { action }, None, &mut out)
                .unwrap_or_else(|e| panic!("verb={verb} opened db before refusing bad id: {e:#}"));
            drop(out);
            assert_eq!(code, 2, "verb={verb}");
            assert!(stdout.is_empty(), "verb={verb} must not write stdout");
            assert_eq!(
                String::from_utf8(stderr).unwrap(),
                format!("ai-memory skill {verb}: {want_reason}\n"),
                "verb={verb}"
            );
        }
    }
}
