// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI argument types, target enums, and managed-block constants for `ai-memory install`.

use clap::{Args, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};

// ── #1558 batch 6 — repeated `.expect` labels on just-built JSON nodes ──
pub(super) const EXPECT_JUST_INSERTED_OBJECT: &str = "just-inserted object";
pub(super) const EXPECT_JUST_INSERTED_ARRAY: &str = "just-inserted array";

/// Sentinel key that marks the start of a managed block. Used by both
/// install (to recognise an existing block) and uninstall (to find the
/// block to remove).
pub(super) const MARKER_START_KEY: &str = "// ai-memory:managed-block:start";
pub(super) const MARKER_END_KEY: &str = "// ai-memory:managed-block:end";

/// Marker payload — the human-readable note bundled with the start key.
/// Updating this string is a no-op on installs already in the wild
/// because the recognition predicate keys off `MARKER_START_KEY` only.
pub(super) const MARKER_PAYLOAD: &str = "Do not edit. Managed by `ai-memory install`. https://github.com/alphaonedev/ai-memory-mcp/issues/487";

/// Sibling-key list each target stamps inside the managed block. We track
/// this list so uninstall removes exactly the keys we wrote and leaves
/// any user-added siblings alone (defence-in-depth against a user
/// editing `// ai-memory:managed-block:end` out of the file).
pub(super) const MANAGED_KEYS_PROPERTY: &str = "// ai-memory:managed-keys";

// --- Harness config key names (#1558) --------------------------------------

/// Agent-target key for the Claude Code harness (`Target::ClaudeCode`
/// display name + managed-keys metadata).
pub(super) const AGENT_TARGET_CLAUDE_CODE: &str = "claude-code";

/// File name of Claude Desktop's MCP config under its OS-specific
/// application-support directory. Only referenced on the macOS
/// auto-discovery arm (Linux requires `--config`).
#[cfg(target_os = "macos")]
pub(super) const CLAUDE_DESKTOP_CONFIG_FILENAME: &str = "claude_desktop_config.json";

/// MCP-spec camelCase servers key used by every JSON-config harness.
/// `pub(crate)` because the `config migrate --also-clean-claude-json`
/// rewriter in `src/cli/commands/config.rs` strips `env` blocks from
/// entries under the same key.
pub(crate) const KEY_MCP_SERVERS: &str = "mcpServers";

/// Continue's wrapper key — its MCP block lives under
/// `experimental.modelContextProtocolServers`.
pub(super) const KEY_EXPERIMENTAL: &str = "experimental";

/// Continue's MCP server-list key under [`KEY_EXPERIMENTAL`].
pub(super) const KEY_MODEL_CONTEXT_PROTOCOL_SERVERS: &str = "modelContextProtocolServers";

/// Claude Code hook-event key for the boot (memory-rehydration) hook.
pub(super) const HOOK_EVENT_SESSION_START: &str = "SessionStart";

/// Claude Code hook-event key for the policy-engine tool-call hook.
pub(super) const HOOK_EVENT_PRE_TOOL_USE: &str = "PreToolUse";

/// Args for `ai-memory install`.
#[derive(Args, Debug)]
pub struct InstallArgs {
    /// The agent target to install into.
    #[command(subcommand)]
    pub target: TargetCmd,
}

/// Per-target subcommand. Each variant carries the same shared option
/// set (`--apply`, `--uninstall`, `--config <path>`) — clap-derive
/// renders one subcommand per target so users get tab-completion on
/// the agent name and per-target `--help`.
#[derive(Subcommand, Debug)]
pub enum TargetCmd {
    /// Claude Code SessionStart hook. Writes `~/.claude/settings.json`.
    ClaudeCode(TargetArgs),
    /// OpenClaw MCP servers. Path documented at
    /// <https://docs.openclaw.ai/cli/mcp>; pass `--config <path>` if your
    /// install puts it elsewhere.
    Openclaw(TargetArgs),
    /// Cursor MCP servers. Writes `~/.cursor/mcp.json`.
    Cursor(TargetArgs),
    /// Cline MCP settings. Path varies by Cline version; pass
    /// `--config <path>` to override.
    Cline(TargetArgs),
    /// Continue MCP servers. Writes `~/.continue/config.json`.
    Continue(TargetArgs),
    /// Windsurf (Codeium) MCP servers. Writes
    /// `~/.codeium/windsurf/mcp_config.json`.
    Windsurf(TargetArgs),

    // ---- v0.6.4-010 — cross-harness install profiles ----
    /// Claude Desktop MCP servers (writes the macOS/Windows config;
    /// pass `--config <path>` on Linux). Args include
    /// `--profile core` (the v0.6.4 default).
    ClaudeDesktop(TargetArgs),
    /// OpenAI Codex CLI MCP servers. Pass `--config <path>` since the
    /// canonical Codex config path varies by Codex version. Args
    /// include `--profile core`.
    Codex(TargetArgs),
    /// xAI Grok CLI MCP servers. Pass `--config <path>` since the
    /// Grok CLI config path varies by version. Args include
    /// `--profile core`.
    GrokCli(TargetArgs),
    /// Google Gemini CLI MCP servers. Pass `--config <path>` since the
    /// Gemini CLI config path varies by version. Args include
    /// `--profile core`.
    GeminiCli(TargetArgs),
}

/// Shared per-target args. Constructed identically for every target so
/// the dispatch table can pull them out generically.
#[derive(Args, Debug, Default, Clone)]
pub struct TargetArgs {
    /// Override the default config path (the home-dir resolution).
    /// REQUIRED for tests so they never touch `~/.claude/settings.json`
    /// on the host machine.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Actually write the file. Without `--apply`, the installer
    /// runs in dry-run mode (the default) and prints what would change.
    /// Mutually exclusive with `--dry-run`. Combine with `--uninstall`
    /// to actually remove the managed block.
    #[arg(long, default_value_t = false, conflicts_with = "dry_run")]
    pub apply: bool,

    /// Force dry-run mode. This is the default, so the flag is mostly
    /// useful in scripts that want to make the no-write contract
    /// explicit. Mutually exclusive with `--apply`.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Remove the managed block instead of installing it. Default mode
    /// is dry-run; pair with `--apply` to actually delete the block.
    #[arg(long, default_value_t = false)]
    pub uninstall: bool,

    /// Override the resolved `ai-memory` binary path written into the
    /// generated config's `command` field. By default the installer
    /// uses the binary's own `current_exe()` if `ai-memory` is not on
    /// `$PATH`, otherwise the bare string `ai-memory`.
    #[arg(long, value_name = "PATH")]
    pub binary: Option<PathBuf>,

    /// Install a harness-side hook variant in place of the default
    /// managed block. Supported value: `pretool` — installs Claude
    /// Code's `PreToolUse` hook routing every Bash / Edit / Write tool
    /// call through `memory_check_agent_action` (v0.7.0 policy-engine
    /// item 2, issue #691).
    ///
    /// Only meaningful for `claude-code`; other targets reject this
    /// flag with a clear error.
    #[arg(long, value_name = "KIND")]
    pub hook: Option<HookKind>,

    /// When installing a hook (`--hook`), overwrite any pre-existing
    /// entry whose `matcher` / `tool` shape conflicts with ours.
    /// Without `--force`, the installer refuses to clobber a
    /// differing-but-similar config and points the operator at this
    /// flag in the stderr warning.
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

/// Harness-side hook variant selectable via `--hook <kind>`.
/// `Pretool` is the Claude Code policy-engine gate; `Capture` is the
/// v1.0.0 #3587 U4 Claude Code `Stop` hook that volunteers each
/// finished assistant turn to `ai-memory capture-turn` (the L4
/// layered-capture plane).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookKind {
    /// Claude Code's `PreToolUse` hook. Routes every Bash / Edit /
    /// Write tool call through `memory_check_agent_action` so the
    /// substrate-rules engine can refuse or warn before the action
    /// dispatches.
    Pretool,
    /// Claude Code's `Stop` hook. Pipes the `Stop` payload (which
    /// carries `last_assistant_message` on stdin) into
    /// `ai-memory capture-turn --quiet`, capturing each finished
    /// assistant turn at the protocol layer.
    Capture,
}

/// Concrete target enum used internally. `TargetCmd` carries clap
/// metadata; `Target` is a stable tag for the dispatch table and
/// derives `ValueEnum` for completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Target {
    ClaudeCode,
    Openclaw,
    Cursor,
    Cline,
    Continue,
    Windsurf,
    // v0.6.4-010 — additional MCP harnesses.
    ClaudeDesktop,
    Codex,
    GrokCli,
    GeminiCli,
}

impl Target {
    /// Display name used in stdout and managed-keys metadata.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => AGENT_TARGET_CLAUDE_CODE,
            Self::Openclaw => "openclaw",
            Self::Cursor => "cursor",
            Self::Cline => "cline",
            Self::Continue => "continue",
            Self::Windsurf => "windsurf",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Codex => "codex",
            Self::GrokCli => "grok-cli",
            Self::GeminiCli => "gemini-cli",
        }
    }
}

impl TargetCmd {
    pub(super) fn target(&self) -> Target {
        match self {
            Self::ClaudeCode(_) => Target::ClaudeCode,
            Self::Openclaw(_) => Target::Openclaw,
            Self::Cursor(_) => Target::Cursor,
            Self::Cline(_) => Target::Cline,
            Self::Continue(_) => Target::Continue,
            Self::Windsurf(_) => Target::Windsurf,
            Self::ClaudeDesktop(_) => Target::ClaudeDesktop,
            Self::Codex(_) => Target::Codex,
            Self::GrokCli(_) => Target::GrokCli,
            Self::GeminiCli(_) => Target::GeminiCli,
        }
    }

    pub(super) fn args(&self) -> &TargetArgs {
        match self {
            Self::ClaudeCode(a)
            | Self::Openclaw(a)
            | Self::Cursor(a)
            | Self::Cline(a)
            | Self::Continue(a)
            | Self::Windsurf(a)
            | Self::ClaudeDesktop(a)
            | Self::Codex(a)
            | Self::GrokCli(a)
            | Self::GeminiCli(a) => a,
        }
    }
}

// ---------------------------------------------------------------------------
// Read / parse
// ---------------------------------------------------------------------------

/// v0.7.0 #1378 — config-file format discriminator. Real-world Codex
/// CLI configs are TOML (`~/.codex/config.toml`); the other MCP-
/// standard harnesses (claude-desktop, grok-cli, gemini-cli, plus the
/// IDE plugins) use JSON. The installer routes through the right
/// parser based on the file extension to surface a TOML-shaped error
/// message when an operator passes a TOML file to a JSON-only target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigFormat {
    Json,
    Toml,
}

impl ConfigFormat {
    /// Detect format from the file extension. `.toml` → TOML; anything
    /// else → JSON (the historical default + every other MCP-standard
    /// surface).
    pub(super) fn detect(path: &Path) -> Self {
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        {
            Self::Toml
        } else {
            Self::Json
        }
    }
}
