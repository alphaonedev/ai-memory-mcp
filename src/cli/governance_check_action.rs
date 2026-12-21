// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 issue #863 — `ai-memory governance check-action` CLI
//! subcommand. Shell-side parity surface for the MCP tool
//! `memory_check_agent_action`. Operators can dry-run any substrate
//! agent-action rule (R001-R004 plus any operator-added rule) from
//! a terminal without driving JSON-RPC over stdio.
//!
//! ## Wire shape
//!
//! ```text
//! ai-memory governance check-action \
//!     --kind <bash|filesystem_write|network_request|process_spawn|custom> \
//!     [--command <str>]   (bash)
//!     [--path <str>]      (filesystem_write)
//!     [--host <str>]      (network_request)
//!     [--binary <str>]    (process_spawn)
//!     [--custom-kind <str>] (custom)
//!     [--agent-id <str>]
//!     [--json]
//! ```
//!
//! Defaults `agent_id` to the same `anonymous:mcp` sentinel the MCP
//! handler uses so the audit trail is symmetric across surfaces.
//!
//! ## Output
//!
//! - Human (default): one line per outcome
//!   `Allow` / `Refuse: <rule_id> — <reason>` / `Warn: <rule_id> — <reason>`.
//! - `--json`: the wire envelope from
//!   [`crate::mcp::tools::check_agent_action::run_check`] unchanged
//!   (`{"decision":{...},"kind":"...","agent_id":"..."}`).
//!
//! ## DRY contract
//!
//! Every per-kind validation and the rule-engine call route through
//! [`crate::mcp::tools::check_agent_action::build_action`] and
//! [`crate::mcp::tools::check_agent_action::run_check`]. No business
//! logic lives here — this module is a clap arg-parser plus an output
//! formatter.

use anyhow::{Context, Result};
use clap::Args;
use serde_json::Value;

use crate::cli::CliOutput;
use crate::mcp::tools::check_agent_action::{
    DEFAULT_AGENT_ID, build_action as build_agent_action, run_check,
};

/// CLI args for `ai-memory governance check-action`. The per-kind
/// fields are optional at the clap layer; the substrate shared helper
/// validates which fields are required for the supplied `--kind`.
#[derive(Args, Debug, Clone)]
pub struct CheckActionArgs {
    /// AgentAction kind — one of `bash`, `filesystem_write`,
    /// `network_request`, `process_spawn`, `custom`. Mirrors the
    /// `governance_rules.kind` enum. Required UNLESS
    /// `--from-pretool-stdin` (#1811), which derives the kind from the
    /// Claude Code PreToolUse event read off stdin.
    #[arg(
        long,
        value_name = "KIND",
        required_unless_present = "from_pretool_stdin"
    )]
    pub kind: Option<String>,

    /// Shell command (required when `--kind bash`).
    #[arg(long, value_name = "COMMAND")]
    pub command: Option<String>,

    /// Filesystem path (required when `--kind filesystem_write`).
    #[arg(long, value_name = "PATH")]
    pub path: Option<String>,

    /// Host (required when `--kind network_request`).
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,

    /// Resolved binary name (required when `--kind process_spawn`).
    #[arg(long, value_name = "BINARY")]
    pub binary: Option<String>,

    /// Inner custom kind (required when `--kind custom`).
    #[arg(long = "custom-kind", value_name = "KIND")]
    pub custom_kind: Option<String>,

    /// Optional agent id stamped into the audit row. Defaults to the
    /// same `anonymous:mcp` sentinel the MCP handler uses.
    #[arg(long = "agent-id", value_name = "ID")]
    pub agent_id: Option<String>,

    /// Emit the raw JSON envelope (same shape as the MCP tool) instead
    /// of the human-readable verdict line.
    #[arg(long)]
    pub json: bool,

    /// #1811 — read a Claude Code PreToolUse hook event JSON object from
    /// stdin (`tool_name` + `tool_input`), map the proposed tool to a
    /// substrate `AgentAction` (Bash → `bash`/`command`;
    /// Edit/Write/MultiEdit/NotebookEdit → `filesystem_write`/`path`),
    /// evaluate the rules, and emit the Claude Code PreToolUse decision
    /// contract on stdout (`hookSpecificOutput.permissionDecision = deny`
    /// on Refuse/Escalate, `ask` on Warn, nothing on Allow). This is the
    /// form the installed `type:command` governance hook invokes — it
    /// owns the harness-contract translation in-binary so a Refuse
    /// actually BLOCKS the tool (a `type:mcp_tool` hook cannot: an MCP
    /// tool's `isError`/non-decision response is non-blocking per the
    /// Claude Code hooks contract). Mutually exclusive with the per-kind
    /// flags. See 5-agent vote `4d3ea1c5`.
    #[arg(
        long = "from-pretool-stdin",
        conflicts_with_all = ["kind", "command", "path", "host", "binary", "custom_kind"]
    )]
    pub from_pretool_stdin: bool,
}

impl CheckActionArgs {
    /// Convert the CLI arg-bag into the JSON object shape the shared
    /// [`build_agent_action`] helper expects.
    fn to_arguments(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "kind".to_string(),
            Value::String(self.kind.clone().unwrap_or_default()),
        );
        if let Some(v) = &self.command {
            obj.insert("command".to_string(), Value::String(v.clone()));
        }
        if let Some(v) = &self.path {
            obj.insert("path".to_string(), Value::String(v.clone()));
        }
        if let Some(v) = &self.host {
            obj.insert("host".to_string(), Value::String(v.clone()));
        }
        if let Some(v) = &self.binary {
            obj.insert("binary".to_string(), Value::String(v.clone()));
        }
        if let Some(v) = &self.custom_kind {
            obj.insert(
                crate::models::field_names::CUSTOM_KIND.to_string(),
                Value::String(v.clone()),
            );
        }
        Value::Object(obj)
    }
}

/// Dispatch entry called from the daemon-runtime `GovernanceAction`
/// match arm.
///
/// # Errors
///
/// - The rules DB at `db_path` cannot be opened.
/// - The shared `build_action` rejects the supplied kind / fields
///   (e.g. `--kind filesystem_write` without `--path`).
/// - The shared `run_check` call returns an error (rules-table SQL
///   failure, audit emit failure).
/// - `--json` mode and `serde_json` cannot serialise the envelope
///   (in practice never happens with the shapes used here).
pub fn run(
    db_path: &std::path::Path,
    args: &CheckActionArgs,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // #1811 — Claude Code PreToolUse `type:command` hook entry point.
    if args.from_pretool_stdin {
        return run_from_pretool_stdin(db_path, args, out);
    }

    let conn = crate::storage::open_armed(db_path)
        .with_context(|| format!("governance check-action: open db at {}", db_path.display()))?;
    // v1.0.0 #2445 — this funnel does NOT cross `db::open`, and it WRITES (the
    // rule check appends a signed `signed_events` row). Appending to the audit
    // spine of a database whose schema this binary does not understand is the
    // exact corruption the downgrade guard exists to prevent, so the guard is
    // applied directly here. One indexed read; see `schema_guard`.
    crate::storage::assert_schema_not_ahead(&conn, &db_path.display().to_string())?;

    // `--kind` is `required_unless_present = "from_pretool_stdin"`, so it is
    // always `Some` on this (non-stdin) path; the `bail!` is a belt-and-
    // suspenders guard if the clap contract ever changes.
    let kind = args
        .kind
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("governance check-action: --kind is required"))?;

    let arguments = args.to_arguments();
    let action = build_agent_action(kind, &arguments)
        .map_err(|e| anyhow::anyhow!("governance check-action: {e}"))?;
    let agent_id = args
        .agent_id
        .clone()
        .unwrap_or_else(|| DEFAULT_AGENT_ID.to_string());

    let envelope = run_check(&conn, &agent_id, kind, &action)
        .map_err(|e| anyhow::anyhow!("governance check-action: {e}"))?;

    if args.json {
        // v0.7.0 #1103 — structured Deny envelope. When the resolved
        // decision is `refuse`, lift `rule_id` + `reason` to the top
        // level and tag the payload with `error: "GOVERNANCE_REFUSED"`
        // (uppercase, matching the HTTP error-envelope tag for
        // governance refusals so MCP / HTTP / CLI surfaces are
        // byte-equal under JSON parsing). Allow / warn keep emitting
        // the unchanged envelope so existing consumers don't break.
        let decision_obj = envelope.get("decision").cloned().unwrap_or(Value::Null);
        let verdict = decision_obj
            .get("decision")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let payload = if verdict == "refuse" {
            let rule_id = decision_obj
                .get("rule_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let reason = decision_obj
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("");
            serde_json::json!({
                "error": crate::errors::error_codes::GOVERNANCE_REFUSED,
                "decision": "deny",
                "rule_id": rule_id,
                "reason": reason,
                "kind": kind,
                "agent_id": agent_id,
            })
        } else {
            envelope.clone()
        };
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string(&payload)
                .context("governance check-action: serialise JSON envelope")?
        )?;
        return Ok(());
    }

    // Human-readable verdict line. The `decision` sub-object follows the
    // serde-tagged shape from `governance::agent_action::Decision`:
    // {"decision": "allow"} / {"decision": "refuse", "rule_id": "...", "reason": "..."}
    let decision = envelope.get("decision").cloned().unwrap_or(Value::Null);
    let verdict = decision
        .get("decision")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match verdict {
        "allow" => writeln!(out.stdout, "Allow")?,
        "refuse" => {
            let rule_id = decision
                .get("rule_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let reason = decision
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("?");
            writeln!(out.stdout, "Refuse: {rule_id} — {reason}")?;
        }
        "warn" => {
            let rule_id = decision
                .get("rule_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let reason = decision
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("?");
            writeln!(out.stdout, "Warn: {rule_id} — {reason}")?;
        }
        "escalate" => {
            // §22 PE-5 — human-escalation verdict. Fails closed
            // (the action is blocked pending human review).
            let rule_id = decision
                .get("rule_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let reason = decision
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("?");
            writeln!(out.stdout, "Escalate: {rule_id} — {reason}")?;
        }
        other => writeln!(out.stdout, "Unknown verdict: {other}")?,
    }
    Ok(())
}

// --- #1811 Claude Code PreToolUse `type:command` hook wrapper -------------
//
// The installer wires `ai-memory governance check-action --from-pretool-stdin`
// as a Claude Code `type:command` PreToolUse hook (matcher `Bash|Edit|Write`).
// This wrapper OWNS the Claude Code hook contract in-binary, which a
// `type:mcp_tool` hook structurally cannot deliver: per the Claude Code hooks
// spec an mcp_tool hook whose tool returns `isError:true` (e.g. the old
// "kind is required" failure) "produces a non-blocking error and execution
// continues", and a tool whose text content is not the CC decision JSON is
// "shown as plain text" — so a substrate Refuse never actually blocked the
// tool. Reading the PreToolUse event here and emitting the documented
// `hookSpecificOutput.permissionDecision` lets a Refuse BLOCK. (5-agent vote
// `4d3ea1c5`.)

/// Decision the wrapper emits back to Claude Code, or `None` to allow the
/// tool to proceed (the wrapper writes nothing and exits 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PretoolDecision {
    /// Claude Code `permissionDecision` — `"deny"` (Refuse/Escalate) or
    /// `"ask"` (Warn — surface to the human).
    permission: &'static str,
    /// Human-facing `permissionDecisionReason` (`<rule_id> — <reason>`).
    reason: String,
    /// v0.9.0 G9 (#1826) — ADVISORY / FORENSIC stopper signature (url-safe-
    /// no-pad base64 of the stopper-signed `GovernanceEnforcement` resolution),
    /// present ONLY on a `deny` when a stopper key is enrolled. This is NOT the
    /// enforcement: the `deny` above is produced BEFORE and INDEPENDENT of any
    /// stopper signing (C5), so an unsigned `deny` still blocks. `None` →
    /// `to_cc_json` is byte-identical to the legacy output (opt-in).
    stopper_sig: Option<String>,
}

impl PretoolDecision {
    /// Render the Claude Code PreToolUse `hookSpecificOutput` JSON that, on
    /// stdout with exit 0, drives the harness decision.
    fn to_cc_json(&self) -> Value {
        let mut hook = serde_json::json!({
            "hookEventName": "PreToolUse",
            "permissionDecision": self.permission,
            "permissionDecisionReason": self.reason,
        });
        // Additive: the advisory stopper signature is attached only when a
        // stopper key is enrolled; when absent the object is byte-identical to
        // the legacy three-key shape (#1826 opt-in).
        if let Some(sig) = &self.stopper_sig {
            hook["stopperSig"] = Value::String(sig.clone());
        }
        serde_json::json!({ "hookSpecificOutput": hook })
    }
}

/// Map a Claude Code tool name + `tool_input` to a substrate `AgentAction`
/// arg-bag, or `None` when the tool is not a governed action surface (the
/// hook then allows it). Bash → `bash`/`command`; Edit/Write/MultiEdit →
/// `filesystem_write`/`path` (`file_path`); NotebookEdit →
/// `filesystem_write`/`path` (`notebook_path`). A governed tool whose
/// expected field is absent also yields `None` (degenerate event → allow,
/// never brick a tool on a malformed payload).
fn map_tool_to_action(tool_name: &str, tool_input: &Value) -> Option<(&'static str, Value)> {
    use crate::governance::agent_action::action_kinds as ak;
    match tool_name {
        "Bash" => {
            let command = tool_input.get("command").and_then(Value::as_str)?;
            let mut bag = serde_json::Map::new();
            bag.insert("kind".into(), Value::String(ak::BASH.into()));
            bag.insert("command".into(), Value::String(command.into()));
            if let Some(cwd) = tool_input.get("cwd").and_then(Value::as_str) {
                bag.insert("cwd".into(), Value::String(cwd.into()));
            }
            Some((ak::BASH, Value::Object(bag)))
        }
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
            // NotebookEdit carries `notebook_path`; the rest carry `file_path`.
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("notebook_path"))
                .and_then(Value::as_str)?;
            let mut bag = serde_json::Map::new();
            bag.insert("kind".into(), Value::String(ak::FILESYSTEM_WRITE.into()));
            bag.insert("path".into(), Value::String(path.into()));
            Some((ak::FILESYSTEM_WRITE, Value::Object(bag)))
        }
        // Any other tool the matcher happened to route here is ungoverned.
        _ => None,
    }
}

/// Core, stdin/stdout-free decision logic so it is unit-testable without a
/// live hook. Evaluates a parsed Claude Code PreToolUse `event` against the
/// substrate rules on `conn` and returns the decision to emit, or `None` to
/// allow.
///
/// # Errors
///
/// Propagates a [`run_check`] failure (DB / SQL / audit-emit error) so the
/// caller can apply the configured fail-open / fail-closed posture.
pub(crate) fn decide_pretool_event(
    conn: &rusqlite::Connection,
    agent_id: &str,
    event: &Value,
) -> Result<Option<PretoolDecision>, String> {
    let tool_name = event.get("tool_name").and_then(Value::as_str).unwrap_or("");
    let tool_input = event.get("tool_input").cloned().unwrap_or(Value::Null);

    let Some((kind, arguments)) = map_tool_to_action(tool_name, &tool_input) else {
        return Ok(None); // ungoverned tool / degenerate event → allow
    };
    let action = match build_agent_action(kind, &arguments) {
        Ok(a) => a,
        // A governed tool missing its required field is a malformed event,
        // not a policy violation — allow rather than brick the tool.
        Err(_) => return Ok(None),
    };

    // #4044 — keep the policy version that EVALUATED the verdict; the stopper
    // anchor below binds it instead of re-reading a possibly newer one.
    let (envelope, evaluated_policy) =
        crate::mcp::tools::check_agent_action::run_check_attributed(conn, agent_id, kind, &action)?;
    let decision = envelope.get("decision").cloned().unwrap_or(Value::Null);
    let verdict = decision
        .get("decision")
        .and_then(Value::as_str)
        .unwrap_or("allow");
    let rule_id = decision
        .get("rule_id")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let reason = decision
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("?");

    let mut mapped = match verdict {
        // Refuse + Escalate both block the action (Escalate fails closed
        // pending human review; the harness "deny" is the closest contract).
        "refuse" | "escalate" => Some(PretoolDecision {
            permission: "deny",
            reason: format!("{rule_id} — {reason}"),
            stopper_sig: None,
        }),
        // Warn surfaces to the human via the harness "ask" decision.
        "warn" => Some(PretoolDecision {
            permission: "ask",
            reason: format!("{rule_id} — {reason}"),
            stopper_sig: None,
        }),
        // Allow (and any unknown verdict) → pass through.
        _ => None,
    };
    // v0.9.0 G9 (#1826), C5 — the `deny` above is FULLY FORMED and returned
    // regardless of what follows: the stopper enforcement anchor + advisory
    // signature are a strictly-additive, best-effort side effect that NEVER
    // suppresses the deny. Both are gated on stopper enrollment, so the wire
    // JSON is byte-identical to legacy when no stopper key is enrolled.
    if let Some(d) = mapped.as_mut() {
        if d.permission == "deny" {
            d.stopper_sig = emit_stopper_enforcement(
                conn,
                agent_id,
                kind,
                &action,
                rule_id,
                reason,
                &evaluated_policy,
            );
        }
    }
    Ok(mapped)
}

/// v0.9.0 G9 (#1826) — emit a stopper-signed `GovernanceEnforcement`
/// checkpoint for a dispatched `deny` and return the advisory/forensic
/// signature (url-safe-no-pad base64) to embed as `stopperSig`. Returns `None`
/// when no stopper key is enrolled OR on any failure — the caller's `deny` is
/// already fully formed and is NEVER suppressed by this (C5). Best-effort: a
/// checkpoint-insert failure is logged and swallowed.
fn emit_stopper_enforcement(
    conn: &rusqlite::Connection,
    agent_id: &str,
    kind: &str,
    action: &crate::governance::agent_action::AgentAction,
    rule_id: &str,
    reason: &str,
    pv: &crate::governance::policy_version::PolicyVersion,
) -> Option<String> {
    use base64::Engine as _;
    let keypair = crate::governance::audit::load_stopper_signing_key()
        .ok()
        .flatten()?;
    let action_bytes = action.canonical_bytes().ok()?;
    let action_hash = crate::governance::audit::action_hash_hex(&action_bytes);
    let now = chrono::Utc::now().timestamp();
    // v0.9.0 §25.3 S4 (F-41) — bind the governance policy version that
    // EVALUATED the deny (#4044: read in the same snapshot as the rules, never
    // re-read here; sqlite governance DB is the source of truth on all backends).
    let cp = crate::governance::audit::build_signed_enforcement_checkpoint(
        agent_id,
        kind,
        &action_hash,
        "deny",
        rule_id,
        reason,
        pv.seq,
        &pv.digest_hex(),
        now,
        &keypair,
    )
    .ok()?;
    let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&cp.signature);
    if let Err(e) = crate::checkpoints::insert(conn, &cp) {
        // Advisory anchor only — the deny already stands (C5).
        tracing::warn!("stopper enforcement checkpoint insert failed (swallowed): {e:#}");
    }
    Some(sig_b64)
}

/// `--from-pretool-stdin` entry: read the PreToolUse event off stdin, decide,
/// and emit the Claude Code contract. Availability-first error handling: a
/// malformed/empty stdin payload allows the tool (never brick a session on a
/// bad hook payload); a deeper rule-check failure honors the documented
/// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` posture (default fail-CLOSED →
/// emit `deny`).
fn run_from_pretool_stdin(
    db_path: &std::path::Path,
    args: &CheckActionArgs,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    use std::io::Read as _;

    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .context("governance check-action: read PreToolUse stdin")?;

    // Empty or unparseable payload → not a governable event; allow.
    let event: Value = match serde_json::from_str(buf.trim()) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };

    let conn = crate::storage::open_armed(db_path)
        .with_context(|| format!("governance check-action: open db at {}", db_path.display()))?;
    // Tolerate brief write-lock contention with the curator/MCP writers
    // (the rule check emits a signed audit row).
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
    // v1.0.0 #2445 — the PreToolUse hook path: the highest-frequency write
    // surface in the product, and it never crosses `db::open`. The guard runs
    // AFTER `busy_timeout` is set so contention with the curator is retried
    // rather than misread as damage.
    crate::storage::assert_schema_not_ahead(&conn, &db_path.display().to_string())?;

    let agent_id = args
        .agent_id
        .clone()
        .unwrap_or_else(|| DEFAULT_AGENT_ID.to_string());

    match decide_pretool_event(&conn, &agent_id, &event) {
        Ok(Some(decision)) => {
            writeln!(
                out.stdout,
                "{}",
                serde_json::to_string(&decision.to_cc_json())?
            )?;
        }
        Ok(None) => { /* allow: emit nothing, exit 0 */ }
        Err(e) => {
            // Deeper failure (DB/SQL/audit). The inner rule-consultation
            // path already applied AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR;
            // reaching here means infra failed. Honor the same knob.
            writeln!(out.stderr, "ai-memory governance hook: {e}")?;
            if !crate::daemon_runtime::governance_fail_open_on_error() {
                let deny = PretoolDecision {
                    permission: "deny",
                    reason: format!(
                        "governance subsystem error (fail-closed); set \
                         AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 to allow on error: {e}"
                    ),
                    // Infra-error fail-closed deny — no DB/conn to sign an
                    // enforcement anchor against; the deny stands unsigned (C5).
                    stopper_sig: None,
                };
                writeln!(out.stdout, "{}", serde_json::to_string(&deny.to_cc_json())?)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::test_tmp_retain::SidecarTempFile;
    use rusqlite::params;

    pub(super) fn seed_rules_db() -> SidecarTempFile {
        let tmp = SidecarTempFile::new().unwrap();
        let conn = rusqlite::Connection::open(tmp.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE governance_rules (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 matcher TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 namespace TEXT NOT NULL DEFAULT '_global',
                 created_by TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 signature BLOB,
                 attest_level TEXT NOT NULL DEFAULT 'unsigned'
             );
             CREATE TABLE signed_events (
                 id TEXT PRIMARY KEY,
                 agent_id TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 payload_hash BLOB NOT NULL,
                 signature BLOB,
                 attest_level TEXT NOT NULL DEFAULT 'unsigned',
                 timestamp TEXT NOT NULL,
                 prev_hash BLOB,
                 sequence INTEGER, cause_hash BLOB
             );",
        )
        .unwrap();
        // Seed R001-style filesystem_write rule (enabled = 1, no signature
        // required because tests force_no_operator_pubkey_for_test below).
        conn.execute(
            "INSERT INTO governance_rules (id, kind, matcher, severity, reason, \
             namespace, created_by, created_at, enabled, signature, attest_level) \
             VALUES (?1, ?2, ?3, 'refuse', ?4, '_global', 'test', 0, 1, NULL, 'unsigned')",
            params![
                "R001",
                "filesystem_write",
                r#"{"glob":"/tmp/**"}"#,
                "no /tmp writes",
            ],
        )
        .unwrap();
        tmp
    }

    pub(super) fn open_seeded_conn(tmp: &SidecarTempFile) -> rusqlite::Connection {
        rusqlite::Connection::open(tmp.path()).unwrap()
    }
}

#[cfg(test)]
mod governance_check_action_tests;
