// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-target managed-block and hook mutations for `ai-memory install`.

use super::snippets::is_managed_value;
use super::types::{
    AGENT_TARGET_CLAUDE_CODE, ConfigFormat, EXPECT_JUST_INSERTED_ARRAY,
    EXPECT_JUST_INSERTED_OBJECT, HOOK_EVENT_PRE_TOOL_USE, HOOK_EVENT_SESSION_START, HookKind,
    KEY_EXPERIMENTAL, KEY_MCP_SERVERS, KEY_MODEL_CONTEXT_PROTOCOL_SERVERS, MANAGED_KEYS_PROPERTY,
    MARKER_END_KEY, MARKER_PAYLOAD, MARKER_START_KEY, Target,
};
use crate::cli::CliOutput;
use anyhow::{Result, bail};
use serde_json::{Map, Value};

// ---------------------------------------------------------------------------
// Apply / remove managed block
// ---------------------------------------------------------------------------

/// Insert or replace the managed block for `target` inside `cfg`.
///
/// v0.7.0 #1378 — `format` parameter routes Codex TOML configs to the
/// snake_case `mcp_servers` key; everything else uses the camelCase
/// `mcpServers` key per MCP-spec JSON convention.
pub(super) fn apply_managed_block(
    target: Target,
    mut cfg: Value,
    binary: &str,
    format: ConfigFormat,
) -> Result<Value> {
    let obj = ensure_object(&mut cfg)?;
    match target {
        Target::ClaudeCode => apply_claude_code(obj, binary),
        Target::Openclaw => apply_openclaw(obj, binary),
        Target::Cursor => apply_cursor(obj, binary),
        Target::Cline => apply_cline(obj, binary),
        Target::Continue => apply_continue(obj, binary),
        Target::Windsurf => apply_windsurf(obj, binary),
        // v0.6.4-010 — these four harnesses use the canonical
        // `mcpServers.ai-memory.{command, args, env}` shape.
        Target::ClaudeDesktop | Target::Codex | Target::GrokCli | Target::GeminiCli => {
            apply_mcp_standard(obj, binary, mcp_servers_key(target, format));
        }
    }
    Ok(cfg)
}

/// v0.7.0 #1378 — resolve the MCP-servers key name for the given
/// target × format combination. Codex TOML uses snake_case
/// `mcp_servers`; every other surface uses the MCP-spec camelCase
/// `mcpServers`. Centralised here so the apply/remove paths agree on
/// the key.
pub(super) fn mcp_servers_key(target: Target, format: ConfigFormat) -> &'static str {
    match (target, format) {
        (Target::Codex, ConfigFormat::Toml) => "mcp_servers",
        _ => KEY_MCP_SERVERS,
    }
}

/// Remove the managed block for `target` from `cfg` (if present).
///
/// v0.7.0 #1378 — `format` parameter routes Codex TOML to the
/// snake_case `mcp_servers` key; every other surface uses
/// `mcpServers`. See [`mcp_servers_key`].
pub(super) fn remove_managed_block(
    target: Target,
    mut cfg: Value,
    format: ConfigFormat,
) -> Result<Value> {
    let obj = match cfg.as_object_mut() {
        Some(o) => o,
        None => return Ok(cfg),
    };
    match target {
        Target::ClaudeCode => remove_claude_code(obj),
        Target::Openclaw => remove_openclaw(obj),
        Target::Cursor => remove_cursor(obj),
        Target::Cline => remove_cline(obj),
        Target::Continue => remove_continue(obj),
        Target::Windsurf => remove_windsurf(obj),
        // v0.6.4-010 — shared mcpServers.ai-memory shape (claude-desktop,
        // codex, grok-cli, gemini-cli).
        Target::ClaudeDesktop | Target::Codex | Target::GrokCli | Target::GeminiCli => {
            remove_mcp_standard(obj, mcp_servers_key(target, format));
        }
    }
    Ok(cfg)
}

// --- v0.6.4-010 shared MCP-standard writer --------------------------------
//
// claude-desktop, codex, grok-cli, and gemini-cli all consume the
// canonical `mcpServers.<name>.{command,args,env}` shape — the
// MCP-spec-defined server-config form. `apply_mcp_standard` writes the
// ai-memory entry with `--profile core` baked into the args (the v0.6.4
// default). Operators who want the v0.6.3 surface 1:1 can hand-edit the
// args to `["mcp", "--profile", "full"]`; the install dry-run + diff
// makes that change visible before they apply it.

pub(super) fn apply_mcp_standard(obj: &mut Map<String, Value>, binary: &str, mcp_key: &str) {
    let mcp_servers = obj
        .entry(mcp_key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !mcp_servers.is_object() {
        *mcp_servers = Value::Object(Map::new());
    }
    let mcp_obj = mcp_servers
        .as_object_mut()
        .expect(EXPECT_JUST_INSERTED_OBJECT);
    mcp_obj.insert(
        "ai-memory".to_string(),
        serde_json::json!({
            MARKER_START_KEY: MARKER_PAYLOAD,
            MANAGED_KEYS_PROPERTY: ["command", "args", "env"],
            "command": binary,
            // v0.6.4-010 — explicitly request the v0.6.4 default surface.
            // The runtime would default to `core` anyway via
            // effective_profile(), but having it written here makes the
            // selection self-documenting in the user's config file.
            "args": ["mcp", "--profile", "core"],
            "env": {},
            MARKER_END_KEY: MARKER_PAYLOAD,
        }),
    );
}

pub(super) fn remove_mcp_standard(obj: &mut Map<String, Value>, mcp_key: &str) {
    if let Some(mcp_servers) = obj.get_mut(mcp_key).and_then(|v| v.as_object_mut()) {
        mcp_servers.remove("ai-memory");
        if mcp_servers.is_empty() {
            obj.remove(mcp_key);
        }
    }
}

pub(super) fn ensure_object(v: &mut Value) -> Result<&mut Map<String, Value>> {
    if !v.is_object() {
        bail!("existing config root is not a JSON object; refusing to clobber");
    }
    Ok(v.as_object_mut().expect("checked is_object"))
}

// --- Claude Code ----------------------------------------------------------

/// Hook command stored in claude-code's SessionStart entry. Mirrors the
/// recipe documented in `docs/integrations/claude-code.md`.
pub(super) fn claude_code_hook_command(binary: &str) -> String {
    format!("{binary} boot --quiet --limit 10 --budget-tokens 4096")
}

pub(super) fn apply_claude_code(obj: &mut Map<String, Value>, binary: &str) {
    // Build the desired SessionStart entry under the marker.
    let cmd = claude_code_hook_command(binary);
    let entry = serde_json::json!({
        MARKER_START_KEY: MARKER_PAYLOAD,
        MANAGED_KEYS_PROPERTY: ["matcher", "hooks"],
        "matcher": "*",
        "hooks": [
            { "type": "command", "command": cmd }
        ],
        MARKER_END_KEY: MARKER_PAYLOAD,
    });

    // Drop into hooks.SessionStart, removing any existing managed entry,
    // then prepend ours.
    let hooks = obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        *hooks = Value::Object(Map::new());
    }
    let hooks_obj = hooks.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    let session_start = hooks_obj
        .entry(HOOK_EVENT_SESSION_START.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !session_start.is_array() {
        *session_start = Value::Array(Vec::new());
    }
    let arr = session_start
        .as_array_mut()
        .expect(EXPECT_JUST_INSERTED_ARRAY);
    arr.retain(|v| !is_managed_value(v));
    arr.insert(0, entry);
}

pub(super) fn remove_claude_code(obj: &mut Map<String, Value>) {
    if let Some(hooks) = obj.get_mut("hooks").and_then(|h| h.as_object_mut())
        && let Some(arr) = hooks
            .get_mut(HOOK_EVENT_SESSION_START)
            .and_then(|s| s.as_array_mut())
    {
        arr.retain(|v| !is_managed_value(v));
        if arr.is_empty() {
            hooks.remove(HOOK_EVENT_SESSION_START);
        }
    }
    // Don't strip an empty hooks object if the user had one — leave their
    // structure exactly as we found it minus our block.
    if let Some(hooks) = obj.get("hooks").and_then(|h| h.as_object())
        && hooks.is_empty()
    {
        obj.remove("hooks");
    }
}

// --- v0.7.0 policy-engine item 2 — Claude Code PreToolUse hook ------------
//
// Wires the substrate-rules engine into every Bash / Edit / Write tool
// call Claude Code proposes. The hook's `type=mcp_tool` form invokes
// `memory_check_agent_action` and honors the Allow / Refuse / Warn
// decision before the tool dispatches. The MCP tool itself already
// exists (issue #691 L1-6 A); the installer is the missing turnkey.
//
// Design choices:
//
// - The PreToolUse entry lives under a separate managed block (different
//   `MANAGED_KEYS_PROPERTY` payload) so a future operator can install
//   SessionStart and PreToolUse independently — uninstalling one does
//   not strip the other.
// - We APPEND to an existing `PreToolUse` array, preserving operator-
//   authored entries' order. The substrate-check is positioned LAST so
//   the operator's earlier hooks still run; this matches the
//   "defence-in-depth" guidance in docs/governance/agent-action-rules.md.
// - Conflict detection: if an existing entry already names
//   `memory_check_agent_action` but with a DIFFERENT `matcher`, we
//   refuse to overwrite without `--force`. Operators sometimes
//   intentionally scope the hook to a subset of tools; clobbering that
//   would silently change their policy.

/// Reference name for the MCP tool the PreToolUse hook invokes.
///
/// v0.7.x (issue #1174 PR1 — pm-v3.1 MCP tool name sweep): routes
/// through the canonical [`crate::mcp::registry::tool_names`] const,
/// so renaming a tool is one edit (the const value) and the installer
/// follows automatically.
pub(super) const PRETOOL_HOOK_TOOL_NAME: &str =
    crate::mcp::registry::tool_names::MEMORY_CHECK_AGENT_ACTION;

/// Tool-name matcher for the PreToolUse hook.
///
/// Scoped to the agent-external action surface the substrate rule
/// engine actually models — `AgentAction` is `bash | filesystem_write
/// | network_request | process_spawn | custom`
/// (`crate::governance::agent_action::action_kinds`), and the harness
/// only synthesizes a `kind` for Bash / Edit / Write tool dispatches.
/// The Claude Code matcher is a regex, so `Edit` also covers
/// `MultiEdit` / `NotebookEdit` by substring.
///
/// A bare `"*"` here (the pre-#1667 value) fired the hook on EVERY
/// tool, including `mcp_tool` / read dispatches like
/// `mcp__memory__memory_get`, for which the harness builds no
/// `AgentAction` and therefore supplies no `kind` — tripping the
/// `memory_check_agent_action` `required: ["kind"]` schema on every
/// memory MCP call. See issue #1667.
pub(super) const PRETOOL_HOOK_MATCHER: &str = "Bash|Edit|Write";

/// Shell command stored in claude-code's PreToolUse `type:command` hook.
/// Routes the proposed Bash / Edit / Write through the substrate rules
/// engine via the `--from-pretool-stdin` wrapper, which reads the
/// PreToolUse event off stdin and emits the Claude Code decision.
pub(super) fn claude_code_pretool_command(binary: &str) -> String {
    format!("{binary} governance check-action --from-pretool-stdin")
}

/// Build the PreToolUse entry the installer writes.
///
/// #1811 — uses the `type=command` form (NOT `type=mcp_tool`). A
/// `type=mcp_tool` hook CANNOT enforce: per the Claude Code hooks
/// contract an mcp_tool hook whose tool returns `isError:true` (the old
/// "kind is required" failure) "produces a non-blocking error and
/// execution continues", and a tool response that is not the CC decision
/// JSON is "shown as plain text" — so `memory_check_agent_action`'s
/// `{"decision":{"decision":"refuse"}}` never blocked the tool. The
/// `--from-pretool-stdin` wrapper (`src/cli/governance_check_action.rs`)
/// owns the harness contract in-binary and emits
/// `hookSpecificOutput.permissionDecision=deny` on a Refuse, so the gate
/// actually blocks. One entry suffices because the wrapper self-maps the
/// tool name to the action kind (Bash→bash, Edit/Write→filesystem_write).
/// Trade-off accepted (5-agent vote `4d3ea1c5`): a shell fork + PATH
/// dependence on `ai-memory`, in exchange for an enforcing, testable gate.
pub(super) fn claude_code_pretool_entry(binary: &str) -> Value {
    serde_json::json!({
        MARKER_START_KEY: MARKER_PAYLOAD,
        MANAGED_KEYS_PROPERTY: ["matcher", "hooks"],
        "matcher": PRETOOL_HOOK_MATCHER,
        "hooks": [
            { "type": "command", "command": claude_code_pretool_command(binary) }
        ],
        MARKER_END_KEY: MARKER_PAYLOAD,
    })
}

/// Predicate: does `v` look like a non-managed PreToolUse entry that
/// *also* points at our MCP tool (so installing on top would silently
/// shadow operator intent)? Returns the matcher string if so.
pub(super) fn pretool_conflict_matcher(v: &Value) -> Option<String> {
    let obj = v.as_object()?;
    if obj.contains_key(MARKER_START_KEY) {
        return None;
    }
    let matcher = obj.get("matcher").and_then(Value::as_str)?;
    let hooks = obj.get("hooks").and_then(Value::as_array)?;
    for h in hooks {
        let h_obj = h.as_object()?;
        if h_obj.get("type").and_then(Value::as_str) == Some("mcp_tool")
            && h_obj.get("tool").and_then(Value::as_str) == Some(PRETOOL_HOOK_TOOL_NAME)
        {
            return Some(matcher.to_string());
        }
    }
    None
}

/// Apply the PreToolUse managed block. APPENDS the entry to the existing
/// `hooks.PreToolUse` array so any operator-authored hooks earlier in
/// the list still run. Returns `bail!` on a conflict-without-force.
pub(super) fn apply_claude_code_pretool(
    obj: &mut Map<String, Value>,
    binary: &str,
    force: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let entry = claude_code_pretool_entry(binary);

    let hooks = obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        *hooks = Value::Object(Map::new());
    }
    let hooks_obj = hooks.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    let pretool = hooks_obj
        .entry(HOOK_EVENT_PRE_TOOL_USE.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !pretool.is_array() {
        *pretool = Value::Array(Vec::new());
    }
    let arr = pretool.as_array_mut().expect(EXPECT_JUST_INSERTED_ARRAY);

    // Detect any operator-authored entry that points at the same MCP
    // tool with a different `matcher`. That's the conflict path —
    // refuse without --force.
    let conflicting: Vec<String> = arr
        .iter()
        .filter_map(pretool_conflict_matcher)
        .filter(|m| m != PRETOOL_HOOK_MATCHER)
        .collect();
    if !conflicting.is_empty() && !force {
        writeln!(
            out.stderr,
            "ai-memory install: warning — existing PreToolUse entry(s) already invoke \
             `{tool}` with matcher(s) {conflicts:?}. Pass --force to overwrite, or \
             remove the existing entries by hand if you want to keep your scoping.",
            tool = PRETOOL_HOOK_TOOL_NAME,
            conflicts = conflicting,
        )?;
        bail!(
            "refusing to overwrite a differing-but-similar PreToolUse hook \
             without --force; existing matcher(s): {conflicting:?}"
        );
    }

    // Drop any previous managed entry (idempotent re-runs) AND any
    // conflicting entries when --force is set. Operator-authored entries
    // that don't touch our tool are left untouched.
    arr.retain(|v| {
        if is_managed_value(v) {
            return false;
        }
        if force && pretool_conflict_matcher(v).is_some() {
            return false;
        }
        true
    });
    arr.push(entry);
    Ok(())
}

/// Remove the PreToolUse managed block (the inverse of
/// [`apply_claude_code_pretool`]). Idempotent on a clean config.
pub(super) fn remove_claude_code_pretool(obj: &mut Map<String, Value>) {
    if let Some(hooks) = obj.get_mut("hooks").and_then(|h| h.as_object_mut())
        && let Some(arr) = hooks
            .get_mut(HOOK_EVENT_PRE_TOOL_USE)
            .and_then(|s| s.as_array_mut())
    {
        arr.retain(|v| !is_managed_value(v));
        if arr.is_empty() {
            hooks.remove(HOOK_EVENT_PRE_TOOL_USE);
        }
    }
    if let Some(hooks) = obj.get("hooks").and_then(|h| h.as_object())
        && hooks.is_empty()
    {
        obj.remove("hooks");
    }
}

// --- Claude Code Stop capture hook (v1.0.0 #3587 U4) ----------------------

/// `ai-memory` subcommand the Stop hook shells into.
pub(super) const CAPTURE_HOOK_SUBCOMMAND: &str = "capture-turn";

/// Claude Code `Stop` event key, single-sourced from the CLI mapper so
/// the installer and the payload reader cannot drift.
pub(super) const HOOK_EVENT_STOP: &str = crate::cli::commands::capture_turn::HOOK_EVENT_STOP;

/// Shell command stored in claude-code's `Stop` `type:command` hook.
///
/// Reads the Stop payload off stdin (which carries
/// `last_assistant_message`), maps it in `ai-memory capture-turn`, and
/// exits 0 on every path (`--quiet`) so the hook can never block the
/// operator's turn. `--agent-id` is embedded explicitly because the
/// spawned hook process does not inherit the installing shell's
/// environment.
pub(super) fn claude_code_capture_command(binary: &str, agent_id: &str) -> String {
    format!(
        "{binary} {CAPTURE_HOOK_SUBCOMMAND} --host-kind {AGENT_TARGET_CLAUDE_CODE} \
         --quiet --agent-id {agent_id}"
    )
}

/// Build the `Stop` entry the installer writes. `async: true` keeps the
/// capture off the host's critical path (audit-3587 F11): the hook must
/// never stall the turn, and a capture error is a stderr line + exit 0.
pub(super) fn claude_code_capture_entry(binary: &str, agent_id: &str) -> Value {
    serde_json::json!({
        MARKER_START_KEY: MARKER_PAYLOAD,
        MANAGED_KEYS_PROPERTY: ["hooks"],
        "hooks": [
            {
                "type": "command",
                "command": claude_code_capture_command(binary, agent_id),
                "async": true,
            }
        ],
        MARKER_END_KEY: MARKER_PAYLOAD,
    })
}

/// Apply the Claude Code `Stop` capture managed block. APPENDS to an
/// existing `hooks.Stop` array so operator-authored Stop hooks survive;
/// an idempotent re-run replaces only our own managed entry.
pub(super) fn apply_claude_code_capture(
    obj: &mut Map<String, Value>,
    binary: &str,
    agent_id: &str,
) -> Result<()> {
    let entry = claude_code_capture_entry(binary, agent_id);

    let hooks = obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks.is_object() {
        *hooks = Value::Object(Map::new());
    }
    let hooks_obj = hooks.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    let stop = hooks_obj
        .entry(HOOK_EVENT_STOP.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !stop.is_array() {
        *stop = Value::Array(Vec::new());
    }
    let arr = stop.as_array_mut().expect(EXPECT_JUST_INSERTED_ARRAY);

    arr.retain(|v| !is_managed_value(v));
    arr.push(entry);
    Ok(())
}

/// Remove the Claude Code `Stop` capture managed block (the inverse of
/// [`apply_claude_code_capture`]). Idempotent on a clean config and
/// NEVER touches operator-authored Stop entries.
pub(super) fn remove_claude_code_capture(obj: &mut Map<String, Value>) {
    if let Some(hooks) = obj.get_mut("hooks").and_then(|h| h.as_object_mut())
        && let Some(arr) = hooks
            .get_mut(HOOK_EVENT_STOP)
            .and_then(|s| s.as_array_mut())
    {
        arr.retain(|v| !is_managed_value(v));
        if arr.is_empty() {
            hooks.remove(HOOK_EVENT_STOP);
        }
    }
    if let Some(hooks) = obj.get("hooks").and_then(|h| h.as_object())
        && hooks.is_empty()
    {
        obj.remove("hooks");
    }
}

/// Apply the requested hook variant. `--hook pretool` and
/// `--hook capture` for claude-code are wired; unsupported
/// (target, kind) pairs are rejected upstream in `run`.
pub(super) fn apply_hook_block(
    target: Target,
    kind: HookKind,
    mut cfg: Value,
    binary: &str,
    agent_id: &str,
    force: bool,
    out: &mut CliOutput<'_>,
) -> Result<Value> {
    let obj = ensure_object(&mut cfg)?;
    match (target, kind) {
        (Target::ClaudeCode, HookKind::Pretool) => {
            apply_claude_code_pretool(obj, binary, force, out)?;
        }
        (Target::ClaudeCode, HookKind::Capture) => {
            apply_claude_code_capture(obj, binary, agent_id)?;
        }
        // Other (target, kind) pairs are rejected upstream in `run` so
        // this match is exhaustive in practice. Keep the explicit
        // `_` arm to document the design intent.
        _ => bail!(
            "internal error: unsupported (target, hook) combination ({:?}, {:?})",
            target,
            kind
        ),
    }
    Ok(cfg)
}

/// Remove the requested hook variant (the inverse of
/// [`apply_hook_block`]). Idempotent on a clean config.
pub(super) fn remove_hook_block(target: Target, kind: HookKind, mut cfg: Value) -> Result<Value> {
    let obj = match cfg.as_object_mut() {
        Some(o) => o,
        None => return Ok(cfg),
    };
    match (target, kind) {
        (Target::ClaudeCode, HookKind::Pretool) => {
            remove_claude_code_pretool(obj);
        }
        (Target::ClaudeCode, HookKind::Capture) => {
            remove_claude_code_capture(obj);
        }
        _ => {
            // Same rationale as `apply_hook_block` — surface internal
            // errors loudly rather than silently no-op.
            bail!(
                "internal error: unsupported (target, hook) combination ({:?}, {:?})",
                target,
                kind
            );
        }
    }
    Ok(cfg)
}

// --- OpenClaw -------------------------------------------------------------

pub(super) fn ai_memory_server_value(binary: &str) -> Value {
    serde_json::json!({
        MARKER_START_KEY: MARKER_PAYLOAD,
        MANAGED_KEYS_PROPERTY: ["command", "args"],
        "command": binary,
        "args": ["mcp"],
        MARKER_END_KEY: MARKER_PAYLOAD,
    })
}

pub(super) fn apply_openclaw(obj: &mut Map<String, Value>, binary: &str) {
    let mcp = obj
        .entry("mcp".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !mcp.is_object() {
        *mcp = Value::Object(Map::new());
    }
    let mcp_obj = mcp.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    let servers = mcp_obj
        .entry("servers".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !servers.is_object() {
        *servers = Value::Object(Map::new());
    }
    let servers_obj = servers.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    servers_obj.insert("ai-memory".to_string(), ai_memory_server_value(binary));
}

pub(super) fn remove_openclaw(obj: &mut Map<String, Value>) {
    if let Some(mcp) = obj.get_mut("mcp").and_then(|v| v.as_object_mut())
        && let Some(servers) = mcp.get_mut("servers").and_then(|v| v.as_object_mut())
    {
        if let Some(v) = servers.get("ai-memory") {
            if is_managed_value(v) {
                servers.remove("ai-memory");
            }
        }
        if servers.is_empty() {
            mcp.remove("servers");
        }
        if mcp.is_empty() {
            obj.remove("mcp");
        }
    }
}

// --- Cursor ---------------------------------------------------------------

pub(super) fn apply_cursor(obj: &mut Map<String, Value>, binary: &str) {
    let servers = obj
        .entry(KEY_MCP_SERVERS.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !servers.is_object() {
        *servers = Value::Object(Map::new());
    }
    let servers_obj = servers.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    servers_obj.insert("ai-memory".to_string(), ai_memory_server_value(binary));
}

pub(super) fn remove_cursor(obj: &mut Map<String, Value>) {
    if let Some(servers) = obj.get_mut(KEY_MCP_SERVERS).and_then(|v| v.as_object_mut()) {
        if let Some(v) = servers.get("ai-memory") {
            if is_managed_value(v) {
                servers.remove("ai-memory");
            }
        }
        if servers.is_empty() {
            obj.remove(KEY_MCP_SERVERS);
        }
    }
}

// --- Cline ----------------------------------------------------------------

pub(super) fn apply_cline(obj: &mut Map<String, Value>, binary: &str) {
    // Cline shape mirrors Cursor (mcpServers).
    apply_cursor(obj, binary);
}

pub(super) fn remove_cline(obj: &mut Map<String, Value>) {
    remove_cursor(obj);
}

// --- Continue -------------------------------------------------------------

pub(super) fn apply_continue(obj: &mut Map<String, Value>, binary: &str) {
    // Continue's MCP config lives under experimental.modelContextProtocolServers
    // (an array of transport entries).
    let exp = obj
        .entry(KEY_EXPERIMENTAL.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !exp.is_object() {
        *exp = Value::Object(Map::new());
    }
    let exp_obj = exp.as_object_mut().expect(EXPECT_JUST_INSERTED_OBJECT);
    let arr = exp_obj
        .entry(KEY_MODEL_CONTEXT_PROTOCOL_SERVERS.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !arr.is_array() {
        *arr = Value::Array(Vec::new());
    }
    let arr = arr.as_array_mut().expect(EXPECT_JUST_INSERTED_ARRAY);
    arr.retain(|v| !is_managed_value(v));
    let entry = serde_json::json!({
        MARKER_START_KEY: MARKER_PAYLOAD,
        MANAGED_KEYS_PROPERTY: ["transport"],
        "transport": {
            "type": "stdio",
            "command": binary,
            "args": ["mcp"],
        },
        MARKER_END_KEY: MARKER_PAYLOAD,
    });
    arr.insert(0, entry);
}

pub(super) fn remove_continue(obj: &mut Map<String, Value>) {
    if let Some(exp) = obj
        .get_mut(KEY_EXPERIMENTAL)
        .and_then(|v| v.as_object_mut())
    {
        if let Some(arr) = exp
            .get_mut(KEY_MODEL_CONTEXT_PROTOCOL_SERVERS)
            .and_then(|v| v.as_array_mut())
        {
            arr.retain(|v| !is_managed_value(v));
            if arr.is_empty() {
                exp.remove(KEY_MODEL_CONTEXT_PROTOCOL_SERVERS);
            }
        }
        if exp.is_empty() {
            obj.remove(KEY_EXPERIMENTAL);
        }
    }
}

// --- Windsurf -------------------------------------------------------------

pub(super) fn apply_windsurf(obj: &mut Map<String, Value>, binary: &str) {
    apply_cursor(obj, binary);
}

pub(super) fn remove_windsurf(obj: &mut Map<String, Value>) {
    remove_cursor(obj);
}
