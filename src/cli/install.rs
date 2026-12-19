// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory install <agent>` — wire `ai-memory boot` and the
//! `ai-memory-mcp` server into AI agents' config files (issue #487 PR-2/3).
//!
//! Each target writes a precisely-marked **managed block** so re-running
//! `install` is a no-op and `--uninstall` removes the block surgically
//! without disturbing user-added keys.
//!
//! ## Behavior summary
//!
//! - **Default `--dry-run`**: prints the diff (pretty before/after JSON,
//!   plus a unified diff over the JSON serialization) and writes nothing.
//! - **`--apply`**: writes the modified config; backs up the original to
//!   `<config>.bak.<timestamp>` first.
//! - **`--uninstall`**: removes the managed block, leaving any unrelated
//!   keys the user added intact.
//!
//! ## Idempotent marker
//!
//! Every managed block has a sentinel key:
//!
//! ```text
//! "// ai-memory:managed-block:start": "Do not edit. Managed by `ai-memory install`. https://github.com/alphaonedev/ai-memory-mcp/issues/487"
//! ```
//!
//! plus an `// ai-memory:managed-block:end` sibling. When present, the
//! installer recognises the existing block and:
//!
//! - On install: replaces it with the freshly-rendered block (so config
//!   bumps in future ai-memory releases land cleanly).
//! - On uninstall: removes both sentinel keys and any siblings the
//!   installer originally inserted.
//!
//! ## Targets
//!
//! See [`Target`] for the full list. Each target's specifics
//! (config path discovery, JSON shape) live in `apply_target_*` helpers.

use crate::cli::CliOutput;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

mod snippets;
mod targets;
mod types;

pub(crate) use types::KEY_MCP_SERVERS;
pub use types::{HookKind, InstallArgs, Target, TargetArgs, TargetCmd};

use snippets::{
    emit_diff, read_config_or_empty, resolve_config_path, which_ai_memory,
    write_system_prompt_snippet,
};
use targets::{apply_hook_block, apply_managed_block, remove_hook_block, remove_managed_block};
use types::ConfigFormat;

/// `ai-memory install <agent>` entry point.
///
/// # Errors
///
/// Returns an error when the existing config is not valid JSON, when the
/// resolved config path can't be determined (and `--config` was not
/// passed), or when an `--apply` write fails (permission denied,
/// disk full, etc.).
pub fn run(args: &InstallArgs, cli_agent_id: Option<&str>, out: &mut CliOutput<'_>) -> Result<()> {
    let target = args.target.target();
    let t_args = args.target.args();

    // --hook is meaningful for claude-code only; reject loudly on other
    // targets so operators don't silently lose the flag.
    if let Some(kind) = t_args.hook
        && target != Target::ClaudeCode
    {
        // v1.0.0 #3587 U4 / operator ruling — verified Codex leg. The
        // current Codex CLI (0.153.3, 2026-09; docs
        // https://learn.chatgpt.com/docs/hooks) DOES deliver the finished
        // turn text on stdin via its `Stop` event
        // (`codex-rs/hooks/src/events/stop.rs::StopRequest.last_assistant_message`),
        // BUT every non-managed command hook is trust-gated: discovery
        // registers a handler only when `trust_status` is Managed/Trusted,
        // and an installer-written user hook is `HookTrustStatus::Untrusted`
        // unless the operator trusts it in `/hooks` or launches Codex with
        // `--dangerously-bypass-hook-trust`. Writing that hook would install
        // a dead entry (and pointing the operator at a "DANGEROUS" bypass
        // flag is not an acceptable installer default), so Codex turns are
        // captured through the already-shipped, trust-free transcript
        // source over Codex's session log instead.
        if kind == HookKind::Capture && target == Target::Codex {
            bail!(
                "--hook capture is not supported for `codex`: Codex trust-gates user command \
                 hooks (an installer-written hook stays untrusted and never runs), so capture \
                 Codex turns from its session log with the documented transcript source: \
                 `ai-memory watch --host codex`."
            );
        }
        bail!(
            "--hook {kind:?} is only supported for `claude-code` today; \
             other harnesses do not expose a PreToolUse-equivalent hook surface.",
            kind = kind,
        );
    }

    // A capture hook embeds the resolved agent id in the generated
    // command (the hook process inherits no shell environment).
    let hook_agent_id = match t_args.hook {
        Some(HookKind::Capture) => Some(
            crate::identity::resolve_agent_id(cli_agent_id, None).map_err(|e| anyhow!("{e}"))?,
        ),
        _ => None,
    };

    let config_path = resolve_config_path(target, t_args)?;
    let binary = resolve_binary(t_args.binary.as_deref());

    // Read existing config (if any) and parse. If absent, treat as `{}`.
    // If present and malformed, error out — never overwrite a malformed
    // config (the user might have made a typo we can help them fix).
    let (before_text, before_value) = read_config_or_empty(&config_path)?;

    // v0.7.0 #1378 — config format detected early so the
    // apply/remove paths can use the right MCP-servers key shape
    // (`mcpServers` camelCase for JSON, `mcp_servers` snake_case for
    // TOML per Codex convention) AND so the eventual serializer
    // matches the input format.
    let config_format = ConfigFormat::detect(&config_path);

    // Compute the desired after-state.
    let after_value = if let Some(hook_kind) = t_args.hook {
        if t_args.uninstall {
            remove_hook_block(target, hook_kind, before_value.clone())?
        } else {
            apply_hook_block(
                target,
                hook_kind,
                before_value.clone(),
                &binary,
                hook_agent_id.as_deref().unwrap_or(""),
                t_args.force,
                out,
            )?
        }
    } else if t_args.uninstall {
        remove_managed_block(target, before_value.clone(), config_format)?
    } else {
        apply_managed_block(target, before_value.clone(), &binary, config_format)?
    };

    // v0.7.0 #1378 — pretty-print in the format the input file used.
    // Codex config is TOML at ~/.codex/config.toml; other MCP-standard
    // harnesses use JSON. The format-aware serializer keeps the wire
    // shape canonical to the surface.
    let config_format = ConfigFormat::detect(&config_path);
    let after_text = match config_format {
        ConfigFormat::Json => serde_json::to_string_pretty(&after_value)? + "\n",
        ConfigFormat::Toml => {
            // Round-trip through toml::Value via serde so the TOML
            // emitter can render. The toml crate's `to_string_pretty`
            // emits table-with-named-keys shape.
            let toml_value: toml::Value = toml::Value::try_from(&after_value).map_err(|e| {
                anyhow!("internal error: cannot convert JSON Value into toml::Value ({e})")
            })?;
            toml::to_string_pretty(&toml_value)
                .map_err(|e| anyhow!("internal error: cannot serialize TOML Value: {e}"))?
        }
    };

    // Round-trip check: re-parse what we serialized so we never write
    // bytes we couldn't read back.
    match config_format {
        ConfigFormat::Json => {
            let _: Value = serde_json::from_str(&after_text).context(
                "internal error: serialised config did not round-trip through JSON parser",
            )?;
        }
        ConfigFormat::Toml => {
            let _: toml::Value = toml::from_str(&after_text).context(
                "internal error: serialised config did not round-trip through TOML parser",
            )?;
        }
    }

    let action_label = if t_args.uninstall {
        "uninstall"
    } else {
        "install"
    };

    if before_text.trim() == after_text.trim() {
        writeln!(
            out.stdout,
            "ai-memory install: {target} {action} is a no-op (managed block already in desired state)",
            target = target.name(),
            action = action_label,
        )?;
        return Ok(());
    }

    if !t_args.apply {
        // Dry-run mode (the default). Emit a unified-style diff so the
        // caller can scrutinise the change before opting in to write.
        writeln!(
            out.stdout,
            "ai-memory install: dry-run for {target} {action} at {path}",
            target = target.name(),
            action = action_label,
            path = config_path.display(),
        )?;
        writeln!(out.stdout, "--- before")?;
        writeln!(out.stdout, "+++ after")?;
        emit_diff(out, &before_text, &after_text)?;
        writeln!(
            out.stdout,
            "ai-memory install: re-run with --apply to write the changes"
        )?;
        return Ok(());
    }

    // Apply mode. Refuse a planted symlink at `config_path` before touching
    // disk (#8950/#10355), write a durable owner-only backup first, then
    // atomically replace `config_path` preserving its existing mode.
    crate::storage::snapshot_file::refuse_symlink(&config_path)?;
    let backup_path = if config_path.exists() {
        let ts = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ").to_string();
        let backup = config_path.with_extension(format!(
            "{ext}bak.{ts}",
            ext = match config_path.extension().and_then(|e| e.to_str()) {
                Some(existing) => format!("{existing}."),
                None => String::new(),
            }
        ));
        // v1.0.0 #8950 — the backup is a NEW owner-only file: a symlink
        // planted at the timestamped name is refused, never written through;
        // a backup already taken in the same millisecond keeps its copy and
        // this one takes the next numbered name.
        let original = std::fs::read(&config_path)
            .with_context(|| format!("reading {} to back it up", config_path.display()))?;
        let (written, durability) = crate::storage::snapshot_file::write_new_private_unique(
            &backup,
            "install backup",
            &original,
        )
        .with_context(|| {
            format!(
                "backing up {} to {}",
                config_path.display(),
                backup.display()
            )
        })?;
        // #10214: a backup not confirmed durable is no safety net, so the
        // config is not rewritten (it is untouched); the backup stays.
        match durability {
            crate::storage::snapshot_file::Durability::Durable => {}
            crate::storage::snapshot_file::Durability::NotDurable(not_durable) => anyhow::bail!(
                "{not_durable}; refusing to write {} until its backup is durable (it is untouched)",
                config_path.display()
            ),
        }
        Some(written)
    } else {
        None
    };

    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }

    // #10355 — atomic staged write + fsync + rename + parent-dir fsync,
    // preserving the host config's existing file mode when present.
    let durability = crate::storage::snapshot_file::write_replacing_preserving_mode(
        &config_path,
        "agent config",
        after_text.as_bytes(),
    )
    .with_context(|| crate::errors::msg::writing(config_path.display()))?;
    crate::storage::snapshot_file::require_durable(durability)?;

    writeln!(
        out.stdout,
        "ai-memory install: {action} applied to {path}",
        action = action_label,
        path = config_path.display(),
    )?;

    // v0.7.0 policy-engine item 2: when `--hook pretool` was the trigger,
    // emit the operator-readable confirmation line documented in the
    // installer contract (`installed PreToolUse hook -> <path>`).
    if let Some(hook_kind) = t_args.hook
        && !t_args.uninstall
    {
        match hook_kind {
            HookKind::Pretool => {
                writeln!(
                    out.stdout,
                    "installed PreToolUse hook -> {}",
                    config_path.display(),
                )?;
            }
            HookKind::Capture => {
                writeln!(
                    out.stdout,
                    "installed Stop capture hook -> {}",
                    config_path.display(),
                )?;
            }
        }
    }
    if let Some(b) = backup_path {
        writeln!(out.stdout, "ai-memory install: backup at {}", b.display())?;
    }

    // v0.7-D3: emit the install-time system-prompt snippet alongside the
    // managed-block write. Skip on uninstall — there is nothing to teach
    // the agent once the server is gone. Failures here are surfaced as
    // a stderr warning, not a hard error: the install itself succeeded
    // and operators can re-derive the snippet from the docs.
    // For the `--hook pretool` variant the system-prompt snippet is
    // unrelated (the hook is the load-bearing mechanism), so we skip it
    // there too.
    if !t_args.uninstall && t_args.hook.is_none() {
        match write_system_prompt_snippet(target) {
            Ok(snippet_path) => {
                writeln!(
                    out.stderr,
                    "ai-memory install: wrote system-prompt snippet to {}. \
                     Paste into your {} system instructions.",
                    snippet_path.display(),
                    target.name(),
                )?;
            }
            Err(e) => {
                writeln!(
                    out.stderr,
                    "ai-memory install: warning — could not write system-prompt snippet: {e}"
                )?;
            }
        }
    }

    Ok(())
}

/// Resolve the `ai-memory` binary path for the generated config's
/// `command` field. If the user passes `--binary`, use that. Otherwise:
///
/// 1. If `ai-memory` is on `$PATH`, use the bare string `ai-memory` so
///    the config stays portable across machines that have it linked to
///    different absolute paths.
/// 2. Otherwise, use the running binary's `current_exe()` so the
///    generated config is at least functional on the host.
fn resolve_binary(override_path: Option<&Path>) -> String {
    if let Some(p) = override_path {
        return p.display().to_string();
    }
    if which_ai_memory().is_some() {
        return "ai-memory".to_string();
    }
    if let Ok(exe) = std::env::current_exe() {
        return exe.display().to_string();
    }
    "ai-memory".to_string()
}

#[cfg(test)]
#[path = "install/apply_tests.rs"]
mod apply_tests;
#[cfg(test)]
#[path = "install/hooks_tests.rs"]
mod hooks_tests;
#[cfg(test)]
#[path = "install/targets_snippet_tests.rs"]
mod targets_snippet_tests;

// #10355 — durable atomic replace preserving existing file mode.
#[cfg(test)]
#[path = "install_durable_10355_tests.rs"]
mod durable_10355_tests;
