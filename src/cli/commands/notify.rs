// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory notify` CLI subcommand.
//!
//! Closes the three-surface-parity gap on `memory_notify`. The MCP
//! tool ([`crate::mcp::handle_notify`]) and the HTTP route landed
//! previously; this module wires the CLI surface so operators can
//! send an inter-agent inbox message from a terminal.
//!
//! ## DRY contract
//!
//! No business logic lives here — validation, namespace resolution
//! (`_inbox/<target>/`), and the per-tier expiry computation live
//! in [`crate::mcp::handle_notify`]. The MCP, HTTP, and CLI surfaces
//! share that one implementation.

use crate::models::field_names;
use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};

use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::storage as db;

/// CLI args for `ai-memory notify`.
#[derive(Args, Debug, Clone)]
pub struct NotifyArgs {
    /// Recipient agent_id.
    #[arg(long = "target-agent-id", value_name = "AGENT_ID")]
    pub target_agent_id: String,

    /// Subject (<= 200 chars).
    #[arg(long, value_name = "TEXT")]
    pub title: String,

    /// Message body.
    #[arg(long, value_name = "TEXT")]
    pub payload: String,

    /// Default 5; clamped 1..=10.
    #[arg(long, value_name = "N")]
    pub priority: Option<i64>,

    /// Tier: short=6h, mid=7d (default), long=no expiry.
    #[arg(long, value_name = "TIER")]
    pub tier: Option<String>,

    /// Covenant clause-1 rationale (#2122): why this notification is
    /// being sent. Required under AI_MEMORY_REQUIRE_WHY_TRACE=1.
    #[arg(long = "why-trace", value_name = "TEXT")]
    pub why_trace: Option<String>,

    /// Optional retry key (#8487; 1-128 chars of A-Za-z0-9._:-): a repeat
    /// with the same content returns the first id and `dedup_hit: true`.
    #[arg(long = "idempotency-key", value_name = "KEY")]
    pub idempotency_key: Option<String>,

    /// Emit the raw JSON envelope.
    #[arg(long)]
    pub json: bool,
}

/// `ai-memory notify` dispatch entry.
///
/// `cli_agent_id` is the global `--agent-id` flag (clap also folds
/// `AI_MEMORY_AGENT_ID` into that slot). The sender stamped on the
/// inbox row is that resolved caller — never the host fallback while
/// an explicit identity is set (#3433).
///
/// # Errors
///
/// - The DB at `db_path` cannot be opened.
/// - The substrate refuses the notify (validation, tier parse, etc.).
/// - `serde_json::to_string` cannot serialise the envelope.
pub fn cmd_notify(
    db_path: &std::path::Path,
    args: &NotifyArgs,
    app_config: &AppConfig,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // #3730 (#2572 class) — REFUSE on a Postgres store BEFORE opening the local
    // sqlite: a notify written here lands in a sidecar the served store never
    // reads — reported as delivered while the recipient never sees it.
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "notify", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    let resolved_ttl = app_config.effective_ttl();
    let sender = crate::identity::resolve_agent_id(cli_agent_id, None)
        .map_err(|e| anyhow::anyhow!(crate::errors::msg::notify(e)))?;

    let mut params = json!({
        (field_names::TARGET_AGENT_ID): args.target_agent_id,
        "title": args.title,
        "payload": args.payload,
    });
    if let Some(p) = args.priority {
        params["priority"] = json!(p);
    }
    if let Some(t) = &args.tier {
        params["tier"] = json!(t);
    }
    // #2122 — thread the caller's covenant clause-1 rationale (three-surface
    // parity with the MCP param + HTTP body field).
    if let Some(wt) = &args.why_trace {
        params[db::META_KEY_WHY_TRACE] = json!(wt);
    }
    // #8487 — three-surface parity with the MCP param + HTTP body field.
    if let Some(k) = &args.idempotency_key {
        params[crate::notify_dedup::IDEMPOTENCY_KEY_PARAM] = json!(k);
    }

    let envelope =
        crate::mcp::handle_notify_as_sender(&conn, db_path, &params, &resolved_ttl, &sender)
            .map_err(|e| anyhow::anyhow!(crate::errors::msg::notify(e.message())))?;

    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string(&envelope)?)?;
        return Ok(());
    }

    let id = envelope.get("id").and_then(Value::as_str).unwrap_or("?");
    let to = envelope.get("to").and_then(Value::as_str).unwrap_or("?");
    let hit = if envelope[crate::mcp::DEDUP_HIT_FIELD] == json!(true) {
        "  dedup_hit=true"
    } else {
        ""
    };
    writeln!(out.stdout, "notify: id={id}  to={to}{hit}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_utils::TestEnv;

    #[test]
    fn notify_cli_invalid_target_returns_err() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            target_agent_id: "bad agent with spaces".into(),
            title: "subject".into(),
            payload: "body".into(),
            priority: None,
            tier: None,
            why_trace: None,
            idempotency_key: None,
            json: true,
        };
        let mut out = env.output();
        let err = cmd_notify(&db, &args, &cfg, None, &mut out).expect_err("must fail");
        assert!(err.to_string().contains("notify"), "got: {err}");
    }

    #[test]
    fn notify_cli_happy_path_writes_envelope() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            target_agent_id: "ai:bob".into(),
            title: "subject".into(),
            payload: "body".into(),
            priority: Some(7),
            tier: Some("mid".into()),
            why_trace: None,
            idempotency_key: None,
            json: true,
        };
        {
            let mut out = env.output();
            cmd_notify(&db, &args, &cfg, None, &mut out).expect("notify ok");
        }
        let stdout = env.stdout_str();
        let envelope: Value = serde_json::from_str(stdout.trim()).expect("parse envelope");
        assert_eq!(envelope["to"].as_str(), Some("ai:bob"));
    }

    /// ALLOWED (#3433): global `--agent-id` is the sender, not `host:<hostname>`.
    #[test]
    fn notify_cli_global_agent_id_stamps_sender_3433() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            target_agent_id: "ai:bob".into(),
            title: "subject".into(),
            payload: "body".into(),
            priority: None,
            tier: None,
            why_trace: None,
            idempotency_key: None,
            json: true,
        };
        {
            let mut out = env.output();
            cmd_notify(&db, &args, &cfg, Some("ai:alice"), &mut out).expect("notify ok");
        }
        let envelope: Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
        assert_eq!(envelope["from"].as_str(), Some("ai:alice"));
        assert_eq!(envelope["to"].as_str(), Some("ai:bob"));
    }

    /// DENIED (#3433): an invalid global `--agent-id` is refused before write.
    #[test]
    fn notify_cli_invalid_global_agent_id_refused_3433() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            target_agent_id: "ai:bob".into(),
            title: "subject".into(),
            payload: "body".into(),
            priority: None,
            tier: None,
            why_trace: None,
            idempotency_key: None,
            json: true,
        };
        let mut out = env.output();
        let err = cmd_notify(&db, &args, &cfg, Some("bad agent with spaces"), &mut out)
            .expect_err("must fail");
        assert!(err.to_string().contains("notify"), "got: {err}");
        assert!(
            env.stdout_str().trim().is_empty(),
            "must not write an envelope on refusal"
        );
    }
}
