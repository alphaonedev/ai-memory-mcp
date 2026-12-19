// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Clap argument definitions for `ai-memory skill <subcommand>`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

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
