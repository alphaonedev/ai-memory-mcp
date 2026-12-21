// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Output renderers and standalone diagnostic sub-modes (`--tokens`,
//! `--hooks`, human-readable report formatting) for `ai-memory doctor`.

use super::probe::{FACT_CONFIG_PATH, HooksReportArgs, Report, TOKENS_SCHEMA_VERSION, TokensArgs};
use crate::cli::CliOutput;
use crate::models::field_names;
use anyhow::Result;
use std::path::Path;

/// v0.6.4-004 — token-cost report.
///
/// Walks `crate::sizes::tool_sizes()`, groups by family via
/// `crate::profile::Family::for_tool`, rolls up per-profile totals,
/// and emits either a human-readable table or a JSON document.
///
/// Returns 0 on success. Errors when the `--profile` flag is malformed
/// (the doctor's job is to surface the same diagnostic the MCP server
/// would, not to crash with a stack trace) — those exit code 2.
pub fn run_tokens(args: TokensArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    use crate::mcp::tool_sizes as sizes;
    use crate::profile::{Family, Profile};

    // Resolve the hypothetical profile. Default to `core` since that
    // is what v0.6.4 ships and what the operator wants to see savings
    // *against*.
    let profile = match Profile::parse(args.profile.as_deref().unwrap_or("core")) {
        Ok(p) => p,
        Err(e) => {
            writeln!(out.stderr, "ai-memory doctor --tokens: {e}")?;
            return Ok(2);
        }
    };

    let table = sizes::tool_sizes();
    let trimmed_table = sizes::trimmed_tool_sizes();
    let full_total: usize = table.iter().map(|t| t.total_tokens).sum();
    let active_total: usize = table
        .iter()
        .filter(|t| profile.loads(&t.name))
        .map(|t| t.total_tokens)
        .sum();
    // v0.7 C4 — also report the trimmed (default `tools/list`) cost
    // because that's what an MCP host actually pays per request unless
    // it opts into `memory_capabilities { verbose=true }`.
    let trimmed_full_total: usize = trimmed_table.iter().map(|t| t.total_tokens).sum();
    let trimmed_active_total: usize = trimmed_table
        .iter()
        .filter(|t| profile.loads(&t.name))
        .map(|t| t.total_tokens)
        .sum();
    let savings = full_total.saturating_sub(active_total);
    let pct = if full_total == 0 {
        0.0
    } else {
        (f64::from(u32::try_from(savings).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(full_total).unwrap_or(u32::MAX)))
            * 100.0
    };

    // Per-family rollup. Includes "always-on" pseudo bucket for tools
    // that load regardless of profile (today: just memory_capabilities).
    let mut family_totals: Vec<(String, usize, usize)> = Family::all()
        .iter()
        .map(|f| {
            let mut tool_count = 0usize;
            let mut sum = 0usize;
            for entry in table {
                if Family::for_tool(&entry.name) == Some(*f) {
                    tool_count += 1;
                    sum += entry.total_tokens;
                }
            }
            (f.name().to_string(), tool_count, sum)
        })
        .collect();
    family_totals.sort_by_key(|(_, _, sum)| std::cmp::Reverse(*sum));

    if args.json || args.raw_table {
        // #9637: with `--hooks` the hooks file is loaded before any
        // machine-readable output; a file that cannot be loaded is an
        // error (exit 2) in this form too, with the reason in the JSON.
        if args.hooks {
            let path_opt = crate::hooks::config::HookConfig::default_path();
            if let Err(e) = hooks_for_doctor(path_opt.as_deref()) {
                writeln!(out.stderr, "ai-memory doctor --hooks: {e}")?;
                let payload = serde_json::json!({
                    (field_names::SCHEMA_VERSION): TOKENS_SCHEMA_VERSION,
                    "hooks_error": e.to_string(),
                });
                writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
                return Ok(2);
            }
        }
        // Always include the full per-tool table when --raw-table is
        // set; --json gives the rolled-up view.
        let payload = serde_json::json!({
            (field_names::SCHEMA_VERSION): TOKENS_SCHEMA_VERSION,
            "tokenizer": "cl100k_base",
            "active_profile": profile.families().iter().map(|f| f.name()).collect::<Vec<_>>(),
            "active_total_tokens": active_total,
            "full_profile_total_tokens": full_total,
            // v0.7 C4 — actually-paid cost on the default tools/list path.
            "trimmed_active_total_tokens": trimmed_active_total,
            "trimmed_full_profile_total_tokens": trimmed_full_total,
            "savings_tokens": savings,
            "savings_pct": format!("{pct:.1}"),
            "families": family_totals.iter().map(|(name, count, sum)| {
                // Resolve family enum from the name to ask whether
                // it is loaded under the active profile.
                let fam = Family::all()
                    .iter()
                    .find(|f| f.name() == name)
                    .copied()
                    .unwrap_or(Family::Other);
                serde_json::json!({
                    "name": name,
                    "tool_count": count,
                    "tokens": sum,
                    "loaded": profile.includes(fam),
                })
            }).collect::<Vec<_>>(),
            "tools": if args.raw_table {
                serde_json::Value::Array(
                    table.iter().map(|t| serde_json::json!({
                        "name": t.name,
                        "tokens": t.total_tokens,
                        "family": Family::for_tool(&t.name).map(|f| f.name()),
                        "loaded_under_active_profile": profile.loads(&t.name),
                    })).collect()
                )
            } else {
                serde_json::Value::Null
            },
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
        return Ok(0);
    }

    // Human-readable.
    writeln!(out.stdout, "ai-memory doctor --tokens")?;
    writeln!(
        out.stdout,
        "  Tokenizer: cl100k_base (Claude / GPT input accounting)"
    )?;
    writeln!(
        out.stdout,
        "  Active profile: {}",
        profile
            .families()
            .iter()
            .map(|f| f.name())
            .collect::<Vec<_>>()
            .join(",")
    )?;
    writeln!(out.stdout)?;
    writeln!(out.stdout, "  Tool surface cost (verbose schema, ceiling):")?;
    writeln!(
        out.stdout,
        "    Active ({:>2} tools loaded): {:>6} tokens",
        table.iter().filter(|t| profile.loads(&t.name)).count(),
        active_total
    )?;
    writeln!(
        out.stdout,
        "    Full   ({:>2} tools loaded): {:>6} tokens",
        table.len(),
        full_total
    )?;
    writeln!(
        out.stdout,
        "    Savings vs full:           {:>6} tokens ({pct:.1}%)",
        savings
    )?;
    // v0.7 C4 — the bottom line an MCP host actually pays per request.
    writeln!(out.stdout)?;
    writeln!(
        out.stdout,
        "  Tools/list payload (v0.7 C4 + #859 trim — properties exposed, prose stripped):"
    )?;
    writeln!(
        out.stdout,
        "    Active                     {:>6} tokens",
        trimmed_active_total
    )?;
    writeln!(
        out.stdout,
        "    Full                       {:>6} tokens",
        trimmed_full_total
    )?;
    writeln!(out.stdout)?;
    writeln!(out.stdout, "  Per-family breakdown (sorted by total cost):")?;
    for (name, count, sum) in &family_totals {
        writeln!(
            out.stdout,
            "    {name:<12} {count:>2} tools  {sum:>6} tokens",
        )?;
    }
    if args.hooks {
        writeln!(out.stdout)?;
        if !render_hooks_human(out)? {
            return Ok(2);
        }
    }
    Ok(0)
}

/// v0.7-G3 — `ai-memory doctor --hooks` entry point. Renders the
/// loaded `hooks.toml` shape plus zeroed metric placeholders.
///
/// The CLI process is *not* the running daemon — it can't reach the
/// in-process `ExecutorRegistry`. Until G7-G11 wires the executor
/// into the actual memory operation points, this surface reports
/// the loaded config + a zeroed metrics row per hook so operators
/// can sanity-check their `hooks.toml` (and so the doctor JSON
/// schema stabilizes for the dashboard work that lands alongside).
pub fn run_hooks(args: HooksReportArgs, out: &mut CliOutput<'_>) -> Result<i32> {
    use crate::hooks::config::HookConfig;

    let path_opt = HookConfig::default_path();
    // #9637: the fail-closed door; an existing file that cannot be loaded is an error (exit 2).
    let Some(hooks) = load_hooks_for_doctor(path_opt.as_deref(), out)? else {
        return Ok(2);
    };

    // #1734 PE-1 — resolve the mandatory-hook enforcement posture + the
    // required-event pre-flight ("PreStore: REQUIRED but NO enabled hook →
    // WILL DENY") so operators can verify enforcement before relying on it.
    let app_config = crate::config::AppConfig::load();
    let enforce_mode = app_config.resolve_hooks_enforce_mode();
    let required_events = app_config.resolve_required_events();
    let preflight = crate::hooks::preflight_report(&hooks, enforce_mode, &required_events);

    if args.json {
        let payload = serde_json::json!({
            (field_names::SCHEMA_VERSION): "v0.7-hooks-1",
            (FACT_CONFIG_PATH): path_opt.as_ref().map(|p| p.display().to_string()),
            "hooks_loaded": hooks.len(),
            // #1734 PE-1 — enforcement posture + pre-flight.
            "enforce_mode": enforce_mode.as_str(),
            "required_events": required_events
                .iter()
                .map(|e| crate::hooks::enforce::event_wire(*e))
                .collect::<Vec<_>>(),
            "enforce_preflight": preflight,
            "executors": hooks.iter().map(|h| serde_json::json!({
                "event": h.event,
                "command": h.command.display().to_string(),
                "mode": h.mode,
                "namespace": h.namespace,
                "priority": h.priority,
                "timeout_ms": h.timeout_ms,
                "enabled": h.enabled,
                "metrics": {
                    "events_fired": 0,
                    "events_dropped": 0,
                    "mean_latency_us": 0,
                },
            })).collect::<Vec<_>>(),
            // G6 — process-wide chain-deadline trip count. Bumped
            // by `HookChain::fire` every time a class deadline
            // expired (either before a hook even ran, or because
            // the chain-shrunk per-hook timeout fired). Surfaced
            // here so operators can spot a chronically over-budget
            // chain without grepping logs.
            "timeout_violations": crate::hooks::timeouts::timeout_violations_total(),
            "note": "metrics placeholders until G7-G11 wires the executor into the daemon",
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&payload)?)?;
        return Ok(0);
    }

    render_hooks_human_with(out, path_opt.as_deref(), &hooks)?;
    // #1734 PE-1 — enforcement pre-flight block.
    if preflight.is_empty() {
        writeln!(
            out.stdout,
            "  PE-1 hook enforcement: {} (no required events declared)",
            enforce_mode.as_str()
        )?;
    } else {
        writeln!(
            out.stdout,
            "  PE-1 hook enforcement: {}",
            enforce_mode.as_str()
        )?;
        for line in &preflight {
            writeln!(out.stdout, "    - {line}")?;
        }
    }
    Ok(0)
}

/// Human-readable hooks block. Used by `--hooks` standalone *and*
/// by the appended block when the operator combines `--tokens --hooks`.
/// Returns `false` when the hooks file exists but cannot be loaded
/// (#9637); the error is on stderr and the caller exits 2.
pub(super) fn render_hooks_human(out: &mut CliOutput<'_>) -> Result<bool> {
    use crate::hooks::config::HookConfig;
    let path_opt = HookConfig::default_path();
    let Some(hooks) = load_hooks_for_doctor(path_opt.as_deref(), out)? else {
        return Ok(false);
    };
    render_hooks_human_with(out, path_opt.as_deref(), &hooks)?;
    Ok(true)
}

/// #9637 — doctor's use of the fail-closed door. `Ok(None)` means the
/// file exists but cannot be loaded; the refusal (path and reason) is
/// already on stderr.
pub(super) fn load_hooks_for_doctor(
    path: Option<&Path>,
    out: &mut CliOutput<'_>,
) -> Result<Option<Vec<crate::hooks::config::HookConfig>>> {
    match hooks_for_doctor(path) {
        Ok(hooks) => Ok(Some(hooks)),
        Err(e) => {
            writeln!(out.stderr, "ai-memory doctor --hooks: {e}")?;
            Ok(None)
        }
    }
}

/// #9637 — the hooks doctor reports on: none without a config dir or
/// a file, the file's hooks when it loads, its refusal otherwise.
pub(super) fn hooks_for_doctor(
    path: Option<&Path>,
) -> std::result::Result<Vec<crate::hooks::config::HookConfig>, crate::hooks::config::HooksFileError>
{
    let Some(p) = path else {
        return Ok(Vec::new());
    };
    Ok(crate::hooks::config::HookConfig::try_load_from_optional(p)?.unwrap_or_default())
}

pub(super) fn render_hooks_human_with(
    out: &mut CliOutput<'_>,
    path: Option<&Path>,
    hooks: &[crate::hooks::config::HookConfig],
) -> Result<()> {
    writeln!(out.stdout, "ai-memory doctor --hooks")?;
    if let Some(p) = path {
        writeln!(out.stdout, "  Config path: {}", p.display())?;
    }
    writeln!(out.stdout, "  Hooks loaded: {}", hooks.len())?;
    if hooks.is_empty() {
        writeln!(
            out.stdout,
            "  (no hooks configured — drop a hooks.toml at the path above to enable)"
        )?;
        return Ok(());
    }
    writeln!(out.stdout)?;
    writeln!(
        out.stdout,
        "  {:<26} {:<8} {:<22} fired dropped mean_us",
        "event", "mode", "command"
    )?;
    for h in hooks {
        let event = format!("{:?}", h.event);
        let mode = format!("{:?}", h.mode);
        let cmd = h
            .command
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| h.command.display().to_string());
        let cmd_truncated: String = cmd.chars().take(22).collect();
        writeln!(
            out.stdout,
            "  {event:<26} {mode:<8} {cmd_truncated:<22} {:>5} {:>7} {:>7}",
            0, 0, 0,
        )?;
    }
    writeln!(out.stdout)?;
    writeln!(
        out.stdout,
        "  Chain class-deadline violations: {}",
        crate::hooks::timeouts::timeout_violations_total()
    )?;
    writeln!(
        out.stdout,
        "  note: live metrics land when G7-G11 wires the executor into the daemon."
    )?;
    Ok(())
}

pub(super) fn render_text(report: &Report, out: &mut CliOutput<'_>) -> Result<()> {
    writeln!(out.stdout, "ai-memory doctor — {} mode", report.mode)?;
    writeln!(out.stdout, "  source:       {}", report.source)?;
    writeln!(out.stdout, "  generated_at: {}", report.generated_at)?;
    writeln!(out.stdout, "  overall:      {}", report.overall.label())?;
    writeln!(out.stdout)?;
    for section in &report.sections {
        writeln!(
            out.stdout,
            "[{}] {}",
            section.severity.label(),
            section.name
        )?;
        for (k, v) in &section.facts {
            writeln!(out.stdout, "    {k:<32} {v}")?;
        }
        if let Some(note) = &section.note {
            writeln!(out.stdout, "    note: {note}")?;
        }
        writeln!(out.stdout)?;
    }
    Ok(())
}
