// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! System-prompt snippet generation, config-path resolution, config I/O, and diff rendering.

#[cfg(target_os = "macos")]
use super::types::CLAUDE_DESKTOP_CONFIG_FILENAME;
use super::types::{ConfigFormat, MARKER_START_KEY, Target, TargetArgs};
use crate::cli::CliOutput;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// v0.7-D3 — install-time system-prompt snippet
// ---------------------------------------------------------------------------
//
// Each harness gets a small (≤200 tokens) Markdown snippet operators can
// paste into the harness's system-prompt slot. Content teaches the agent
// the four anchors the v0.7 surface needs: capability discovery
// (`memory_capabilities`), pre-load (`memory_load_family`), R5 hook
// auto-extraction, and signed-link `attest_level`.
//
// Snippet bodies are static — no templating beyond `<harness>` literal
// substitution — so they are safe to embed verbatim in tests as anchor
// strings. The snippet is keyed by `Target` so the wording can mention
// harness-specific UX cues (e.g. claude-code's `ToolSearch`).
//
// The snippet path defaults to
// `<config_dir>/ai-memory/system-prompt-<harness>.md` (Linux:
// `~/.config/ai-memory/...`, macOS:
// `~/Library/Application Support/ai-memory/...`). Tests override the base
// directory via the `AI_MEMORY_SYSTEM_PROMPT_DIR` env var so they never
// touch the operator's real config tree.

/// Generate the system-prompt snippet body for `target`.
///
/// Bodies are crafted to stay ≤200 tokens (≈800 chars) while covering all
/// four required anchors: `memory_capabilities`, `memory_load_family`,
/// the R5 transcript hook, and `attest_level` on signed links.
pub(super) fn snippet_body(target: Target) -> String {
    let harness = target.name();
    // The narrow, harness-specific bullet sits at the top so the four
    // shared anchors below are identical across variants. This keeps
    // snippet maintenance to one place when the v0.7 surface evolves.
    let harness_hint: &str = match target {
        Target::ClaudeCode => {
            "Claude Code supports deferred-tool registration via ToolSearch \
             — new tools surface mid-session."
        }
        Target::Cursor => {
            "Cursor eager-loads tools; call this in your first turn so its \
             tools are visible."
        }
        Target::Cline | Target::Continue => {
            "VS Code MCP clients eager-load tools; call this in your first turn."
        }
        Target::Codex => "Codex CLI eager-loads tools; call this in your first turn.",
        Target::Windsurf | Target::GrokCli | Target::GeminiCli | Target::ClaudeDesktop => {
            "This harness eager-loads tools; call this in your first turn."
        }
        Target::Openclaw => "OpenClaw eager-loads tools; call this in your first turn.",
    };

    format!(
        "# ai-memory system prompt — {harness}\n\
         \n\
         You have persistent memory via the `ai-memory` MCP server.\n\
         \n\
         1. Call `memory_capabilities` first. It returns the live tool \
         surface and a pre-computed `to_describe_to_user` summary. Trust \
         it over any cached belief.\n\
         2. Use `memory_load_family` to pre-load the context family you \
         need (`core`, `lifecycle`, `graph`, `governance`). {harness_hint}\n\
         3. Transcripts auto-extract via the R5 hook after each turn — \
         do not call `memory_store` for chat history; extract only \
         durable insights.\n\
         4. Signed links carry `attest_level` \
         (`unsigned`/`self_attested`/`peer_verified`). Treat anything \
         below `peer_verified` as advisory.\n",
    )
}

/// Resolve the snippet base directory. Tests override via
/// `AI_MEMORY_SYSTEM_PROMPT_DIR`; production uses
/// `dirs::config_dir().join("ai-memory")`. Under `cfg(test)` the default
/// also routes to a per-process tempdir so unit tests calling `run()` in
/// apply mode do not write to the operator's real config tree.
pub(super) fn snippet_base_dir() -> Result<PathBuf> {
    if let Ok(v) = std::env::var("AI_MEMORY_SYSTEM_PROMPT_DIR")
        && !v.is_empty()
    {
        return Ok(PathBuf::from(v));
    }
    #[cfg(test)]
    {
        return Ok(test_default_snippet_dir());
    }
    #[cfg(not(test))]
    {
        let base = dirs::config_dir().ok_or_else(|| {
            anyhow!(
                "OS did not advertise a config directory; \
                 set AI_MEMORY_SYSTEM_PROMPT_DIR to choose where the snippet is written"
            )
        })?;
        Ok(base.join("ai-memory"))
    }
}

/// `cfg(test)`-only: per-process tempdir backing the default snippet
/// path so tests never write into `~/.config/ai-memory/`.
#[cfg(test)]
pub(super) fn test_default_snippet_dir() -> PathBuf {
    use std::sync::OnceLock;
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let tmp = tempfile::tempdir().expect("tempdir for snippet test default");
        let p = tmp.path().to_path_buf();
        // Leak the TempDir handle: we want this path to live for the
        // entire test binary's lifetime, not be cleaned up between
        // tests. The OS sweeps `/tmp` on reboot.
        crate::test_tmp_retain::retain(tmp);
        p
    })
    .clone()
}

/// Write the system-prompt snippet for `target` to disk and return the
/// path. Creates parent directories as needed; overwrites any existing
/// file (snippet bodies are deterministic, so this is idempotent).
///
/// Production callers use [`write_system_prompt_snippet`] which resolves
/// the base dir via [`snippet_base_dir`] (env var + cfg(test) fallback);
/// tests should pass an explicit `dir` to [`write_system_prompt_snippet_to`]
/// to avoid the global env-var dance that historically flaked under
/// `--test-threads > 1`.
pub(super) fn write_system_prompt_snippet_to(
    target: Target,
    dir: &std::path::Path,
) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating snippet directory {}", dir.display()))?;
    let path = dir.join(format!("system-prompt-{}.md", target.name()));
    let body = snippet_body(target);
    // v1.0.0 #8950 — replaced by a rename; a symlink at the name is refused.
    // #10214: a snippet not confirmed durable is reported as such (it is in
    // place); an `Err` from the funnel means it was not written.
    let durability =
        crate::storage::snapshot_file::write_replacing(&path, "snippet", body.as_bytes())
            .with_context(|| format!("writing snippet to {}", path.display()))?;
    crate::storage::snapshot_file::require_durable(durability)?;
    Ok(path)
}

pub(super) fn write_system_prompt_snippet(target: Target) -> Result<PathBuf> {
    let dir = snippet_base_dir()?;
    write_system_prompt_snippet_to(target, &dir)
}

// ---------------------------------------------------------------------------
// Config-path resolution
// ---------------------------------------------------------------------------

pub(super) fn resolve_config_path(target: Target, args: &TargetArgs) -> Result<PathBuf> {
    if let Some(ref p) = args.config {
        return Ok(p.clone());
    }
    let home = dirs::home_dir()
        .ok_or_else(|| anyhow!("could not resolve home directory; pass --config <path>"))?;
    let p = match target {
        Target::ClaudeCode => home.join(".claude").join("settings.json"),
        Target::Openclaw => {
            // OpenClaw's documented MCP config path is not stable across
            // versions; the canonical location is documented at
            // https://docs.openclaw.ai/cli/mcp. We require --config for
            // OpenClaw to avoid guessing and writing to the wrong file.
            // TODO(#487): once OpenClaw publishes a stable canonical path,
            // wire it in here.
            bail!(
                "openclaw config path is not auto-discovered yet; pass --config <path>. \
                 See https://docs.openclaw.ai/cli/mcp for the canonical location."
            );
        }
        Target::Cursor => home.join(".cursor").join("mcp.json"),
        Target::Cline => {
            // Cline's config path varies by version (mcp_settings.json
            // location moved between releases). Require explicit --config
            // until upstream stabilises.
            // TODO(#487): once Cline pins a canonical path, wire it.
            bail!(
                "cline config path varies by version; pass --config <path> \
                 (typically ~/.cline/mcp_settings.json or under the VS Code \
                 extension data dir)."
            );
        }
        Target::Continue => home.join(".continue").join("config.json"),
        Target::Windsurf => home
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
        // v0.6.4-010 — claude-desktop has documented OS-specific paths.
        // Linux is unstable (depends on AppImage / Flatpak distribution),
        // so require --config there.
        Target::ClaudeDesktop => {
            #[cfg(target_os = "macos")]
            {
                home.join("Library")
                    .join("Application Support")
                    .join("Claude")
                    .join(CLAUDE_DESKTOP_CONFIG_FILENAME)
            }
            #[cfg(not(target_os = "macos"))]
            {
                bail!(
                    "claude-desktop config path is OS-specific and not auto-discovered \
                     on Linux; pass --config <path>. Common location: \
                     ~/.config/Claude/claude_desktop_config.json"
                );
            }
        }
        // v0.6.4-010 — codex, grok-cli, gemini-cli configs vary by version.
        // Mirror the openclaw/cline pattern: require --config explicitly
        // to avoid writing to the wrong file.
        Target::Codex => {
            bail!(
                "codex config path varies by version; pass --config <path>. \
                 Common location: ~/.codex/config.json or ~/.config/codex/mcp.json"
            );
        }
        Target::GrokCli => {
            bail!(
                "grok-cli config path varies by version; pass --config <path>. \
                 Common location: ~/.grok/mcp.json"
            );
        }
        Target::GeminiCli => {
            bail!(
                "gemini-cli config path varies by version; pass --config <path>. \
                 Common location: ~/.gemini/mcp.json"
            );
        }
    };
    Ok(p)
}

pub(super) fn which_ai_memory() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("ai-memory");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Read `path` and parse as JSON OR TOML depending on the file
/// extension. Returns `("", {})` if the file does not exist (a fresh
/// install on a host that's never run the agent). Errors clearly when
/// the file exists but is not valid in the expected format.
///
/// v0.7.0 #1378 — TOML branch added for Codex CLI parity. The TOML
/// content is parsed into a `toml::Value` then converted into a
/// `serde_json::Value` for downstream mutation; the canonical
/// MCP-standard shape (`mcpServers.<name>.{command,args,env}`)
/// round-trips cleanly across both formats.
pub(super) fn read_config_or_empty(path: &Path) -> Result<(String, Value)> {
    if !path.exists() {
        return Ok((String::new(), Value::Object(Map::new())));
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| crate::errors::msg::reading(path.display()))?;
    if text.trim().is_empty() {
        return Ok((text, Value::Object(Map::new())));
    }
    match ConfigFormat::detect(path) {
        ConfigFormat::Json => {
            let value: Value = serde_json::from_str(&text).map_err(|e| {
                anyhow!(
                    "existing config at {} is not valid JSON ({e}). \
                     Refusing to overwrite — fix the file by hand or remove it, \
                     then re-run `ai-memory install`.",
                    path.display()
                )
            })?;
            Ok((text, value))
        }
        ConfigFormat::Toml => {
            // Parse TOML → toml::Value, then serialize through serde
            // into serde_json::Value. The MCP-standard shape (string
            // maps + arrays of strings) round-trips cleanly; TOML
            // datetimes / heterogeneous arrays would NOT round-trip
            // (those don't appear in the MCP shape).
            let toml_value: toml::Value = toml::from_str(&text).map_err(|e| {
                anyhow!(
                    "existing config at {} is not valid TOML ({e}). \
                     Refusing to overwrite — fix the file by hand or remove it, \
                     then re-run `ai-memory install`.",
                    path.display()
                )
            })?;
            let value: Value = serde_json::to_value(&toml_value).map_err(|e| {
                anyhow!(
                    "existing TOML at {} contains a shape that cannot \
                     round-trip through JSON ({e}). Refusing to overwrite.",
                    path.display()
                )
            })?;
            // Ensure the top-level is an object (the MCP-standard
            // mutation routines assume `Value::Object`).
            let value = if value.is_object() {
                value
            } else {
                anyhow::bail!(
                    "existing TOML at {} top-level must be a table; \
                     got {value:?}",
                    path.display()
                );
            };
            Ok((text, value))
        }
    }
}

// ---------------------------------------------------------------------------
// Marker recognition
// ---------------------------------------------------------------------------

/// Returns true when `v` is a JSON object carrying our managed-block
/// start sentinel. Used to recognise an existing managed block so
/// install can replace it precisely and uninstall can remove it.
pub(super) fn is_managed_value(v: &Value) -> bool {
    v.as_object()
        .and_then(|o| o.get(MARKER_START_KEY))
        .is_some()
}

// ---------------------------------------------------------------------------
// Diff emission
// ---------------------------------------------------------------------------

/// Write a minimal unified-style diff between `before` and `after` to
/// `out.stdout`. We avoid pulling a real diff crate; the implementation
/// is intentionally simple — line-by-line, no LCS — because the diff is
/// *advisory* (the caller can still inspect after with `--apply`).
pub(super) fn emit_diff(out: &mut CliOutput<'_>, before: &str, after: &str) -> Result<()> {
    // v1.0.0 #3432 — this diff is CONFIG CONTENT: the MCP client config it
    // renders carries `mcpServers.<x>.env` blocks holding vendor API keys
    // (the very blocks `config migrate --also-clean-claude-json` exists to
    // delete). Every emitted line therefore goes through the shared
    // redaction funnel, the same one `config migrate --dry-run` renders
    // through. DISPLAY-ONLY: `after_text` is written to disk unredacted by
    // the `--apply` path above, because a masked key written back would be
    // silent credential destruction.
    use crate::config_redact::redact_config_line;
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let max_len = before_lines.len().max(after_lines.len());
    for i in 0..max_len {
        let b = before_lines.get(i).copied();
        let a = after_lines.get(i).copied();
        match (b, a) {
            (Some(bl), Some(al)) if bl == al => {
                writeln!(out.stdout, " {}", redact_config_line(bl))?;
            }
            (Some(bl), Some(al)) => {
                writeln!(out.stdout, "-{}", redact_config_line(bl))?;
                writeln!(out.stdout, "+{}", redact_config_line(al))?;
            }
            (Some(bl), None) => writeln!(out.stdout, "-{}", redact_config_line(bl))?,
            (None, Some(al)) => writeln!(out.stdout, "+{}", redact_config_line(al))?,
            (None, None) => {}
        }
    }
    Ok(())
}
