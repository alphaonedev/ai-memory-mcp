// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory subscribe` CLI subcommand.
//!
//! Closes the three-surface-parity gap on `memory_subscribe`. The MCP
//! tool ([`crate::mcp::handle_subscribe`]) and the HTTP route landed
//! previously; this module wires the CLI surface so operators can
//! register a webhook subscription from a terminal.
//!
//! ## DRY contract
//!
//! No business logic lives here — the URL validation, HMAC secret
//! requirement (R3-S1.HMAC v0.7.0), and registered-agent gate live in
//! [`crate::mcp::handle_subscribe`]. The MCP, HTTP, and CLI surfaces
//! share that one implementation.

use crate::models::field_names;
use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::PathBuf;

use crate::cli::CliOutput;
use crate::cli::helpers::{SecretChannelSpec, resolve_optional_secret};
use crate::storage as db;

/// Environment variable fallback for `ai-memory subscribe`'s HMAC secret
/// (#10791). Read only when neither `--secret-file` nor `--secret` is given.
pub const SUBSCRIBE_SECRET_ENV: &str = "AI_MEMORY_SUBSCRIBE_SECRET";

const SUBSCRIBE_SECRET_SPEC: SecretChannelSpec<'static> = SecretChannelSpec {
    verb: "subscribe",
    argv_flag: "--secret",
    file_flag: "--secret-file",
    env_name: SUBSCRIBE_SECRET_ENV,
};

/// CLI args for `ai-memory subscribe`. Mirrors the MCP
/// `memory_subscribe` `input_schema` shape.
#[derive(Args, Debug, Clone)]
pub struct SubscribeArgs {
    /// Webhook URL the daemon will POST events to.
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Comma-separated event-name filter, or "*" for all. Default "*".
    #[arg(long, value_name = "CSV")]
    pub events: Option<String>,

    /// HMAC secret (deprecated argv form: readable via `/proc/<pid>/cmdline`
    /// and `ps`). Prefer `--secret-file` or `AI_MEMORY_SUBSCRIBE_SECRET`
    /// (#10791). Required when no server-wide `[hooks.subscription]
    /// hmac_secret` is configured.
    #[arg(long, value_name = "SECRET", conflicts_with = "secret_file")]
    pub secret: Option<String>,

    /// Path to a regular, non-symlink `0600` file holding the HMAC secret
    /// (#10791). Contents are trimmed. Conflicts with `--secret`.
    #[arg(long = "secret-file", value_name = "PATH", conflicts_with = "secret")]
    pub secret_file: Option<PathBuf>,

    /// Optional namespace filter.
    #[arg(long = "namespace-filter", value_name = "NS")]
    pub namespace_filter: Option<String>,

    /// Optional agent_id filter.
    #[arg(long = "agent-filter", value_name = "AGENT_ID")]
    pub agent_filter: Option<String>,

    /// Optional structured per-event-type opt-in (comma-separated).
    #[arg(long = "event-types", value_name = "CSV", value_delimiter = ',')]
    pub event_types: Vec<String>,

    /// Emit the raw JSON envelope (the same shape MCP / HTTP return).
    #[arg(long)]
    pub json: bool,
}

fn resolve_subscribe_secret_from(
    args: &SubscribeArgs,
    env_val: Option<OsString>,
) -> Result<Option<String>> {
    resolve_optional_secret(
        &SUBSCRIBE_SECRET_SPEC,
        args.secret.as_deref(),
        args.secret_file.as_deref(),
        env_val,
    )
}

/// `ai-memory subscribe` dispatch entry.
///
/// `cli_agent_id` is the global `--agent-id` flag. The registration
/// gate and `created_by` stamp use that resolved caller (#3433).
///
/// # Errors
///
/// - Both `--secret` and `--secret-file` were supplied, `--secret-file` failed
///   validation (missing, symlink, non-regular, lax mode, oversized, invalid
///   UTF-8, or empty), or `AI_MEMORY_SUBSCRIBE_SECRET` contains invalid UTF-8.
/// - The DB at `db_path` cannot be opened.
/// - The substrate refuses the registration (missing HMAC secret,
///   unregistered agent, malformed URL, etc.).
/// - `serde_json::to_string` cannot serialise the envelope.
pub fn cmd_subscribe(
    db_path: &std::path::Path,
    args: &SubscribeArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    cmd_subscribe_with_env(
        db_path,
        args,
        cli_agent_id,
        std::env::var_os(SUBSCRIBE_SECRET_ENV),
        out,
    )
}

fn cmd_subscribe_with_env(
    db_path: &std::path::Path,
    args: &SubscribeArgs,
    cli_agent_id: Option<&str>,
    env_secret: Option<OsString>,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let secret = resolve_subscribe_secret_from(args, env_secret)?;
    let conn = db::open(db_path)?;
    let caller = crate::identity::resolve_agent_id(cli_agent_id, None)
        .map_err(|e| anyhow::anyhow!(crate::errors::msg::subscribe(e)))?;

    let mut params = json!({"url": args.url});
    if let Some(e) = &args.events {
        params["events"] = json!(e);
    }
    if let Some(s) = secret {
        params["secret"] = json!(s);
    }
    if let Some(ns) = &args.namespace_filter {
        params[field_names::NAMESPACE_FILTER] = json!(ns);
    }
    if let Some(a) = &args.agent_filter {
        params[field_names::AGENT_FILTER] = json!(a);
    }
    if !args.event_types.is_empty() {
        params[field_names::EVENT_TYPES] = json!(args.event_types);
    }

    let envelope = crate::mcp::handle_subscribe_as_created_by(&conn, &params, &caller)
        .map_err(|e| anyhow::anyhow!(crate::errors::msg::subscribe(e.message())))?;

    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string(&envelope)?)?;
        return Ok(());
    }

    let id = envelope.get("id").and_then(Value::as_str).unwrap_or("?");
    let url = envelope.get("url").and_then(Value::as_str).unwrap_or("?");
    writeln!(out.stdout, "subscribe: id={id}  url={url}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_utils::TestEnv;
    use clap::Parser;
    use std::path::Path;

    #[derive(Parser, Debug)]
    struct TestCli {
        #[command(flatten)]
        args: SubscribeArgs,
    }

    fn base_args(url: &str) -> SubscribeArgs {
        SubscribeArgs {
            url: url.into(),
            events: None,
            secret: None,
            secret_file: None,
            namespace_filter: None,
            agent_filter: None,
            event_types: vec![],
            json: true,
        }
    }

    fn write_test_mode(path: &Path, content: &str, mode: u32) {
        use std::io::Write as _;
        let mut file =
            crate::storage::snapshot_file::open_new_private_io(path).expect("create secret file");
        file.write_all(content.as_bytes())
            .expect("write secret file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .expect("chmod on open handle");
        }
        #[cfg(not(unix))]
        let _ = mode;
        file.sync_all().expect("sync secret file");
    }

    fn write_mode_600(path: &Path, content: &str) {
        write_test_mode(path, content, 0o600);
    }

    #[test]
    fn subscribe_cli_unregistered_agent_returns_err() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let args = SubscribeArgs {
            secret: Some("topsecret".into()),
            ..base_args("https://example.com/hook")
        };
        let mut out = env.output();
        // The CLI dispatcher caller is not registered in `_agents` →
        // substrate refuses with the registration-required error.
        let err = cmd_subscribe(&db, &args, None, &mut out).expect_err("must fail");
        assert!(
            err.to_string().contains("subscribe") || err.to_string().contains("register"),
            "got: {err}"
        );
    }

    /// Register the CLI-resolved agent so the success path (envelope
    /// shaping) is exercised. Drives both json + text output and every
    /// optional param arm.
    #[test]
    fn subscribe_cli_success_json_with_all_params() {
        crate::config::set_active_hooks_hmac_secret(None);
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let conn = db::open(&db).unwrap();
            let agent_id = crate::identity::resolve_agent_id(None, None).unwrap();
            db::register_agent(&conn, &agent_id, "test", &[]).expect("register");
        }
        let args = SubscribeArgs {
            events: Some("memory_store,memory_link_created".into()),
            secret: Some("topsecret".into()),
            namespace_filter: Some("ns".into()),
            agent_filter: Some("ai:other".into()),
            event_types: vec!["memory_store".into()],
            ..base_args("https://example.com/hook")
        };
        {
            let mut out = env.output();
            cmd_subscribe(&db, &args, None, &mut out).expect("subscribe ok");
        }
        let envelope: Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
        assert!(envelope["id"].is_string());
        assert_eq!(envelope["url"], "https://example.com/hook");
    }

    #[test]
    fn subscribe_cli_success_text_output() {
        crate::config::set_active_hooks_hmac_secret(None);
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let conn = db::open(&db).unwrap();
            let agent_id = crate::identity::resolve_agent_id(None, None).unwrap();
            db::register_agent(&conn, &agent_id, "test", &[]).expect("register");
        }
        let args = SubscribeArgs {
            secret: Some("topsecret".into()),
            json: false,
            ..base_args("https://example.com/hook2")
        };
        {
            let mut out = env.output();
            cmd_subscribe(&db, &args, None, &mut out).expect("subscribe ok");
        }
        let stdout = env.stdout_str();
        assert!(stdout.contains("subscribe: id="), "got: {stdout}");
        assert!(
            stdout.contains("url=https://example.com/hook2"),
            "got: {stdout}"
        );
    }

    /// DENIED (#3433): `--agent-id alice` is the principal the registration
    /// gate evaluates — not `host:<hostname>`.
    #[test]
    fn subscribe_cli_unregistered_global_agent_id_refused_3433() {
        crate::config::set_active_hooks_hmac_secret(None);
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let args = SubscribeArgs {
            secret: Some("topsecret".into()),
            ..base_args("https://example.com/hook")
        };
        let mut out = env.output();
        let err = cmd_subscribe(&db, &args, Some("ai:alice"), &mut out).expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("ai:alice"), "got: {msg}");
        assert!(msg.contains("not registered"), "got: {msg}");
    }

    /// ALLOWED (#3433): registered `--agent-id alice` is `created_by`.
    #[test]
    fn subscribe_cli_global_agent_id_is_created_by_3433() {
        crate::config::set_active_hooks_hmac_secret(None);
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        {
            let conn = db::open(&db).unwrap();
            db::register_agent(&conn, "ai:alice", "test", &[]).expect("register");
        }
        let args = SubscribeArgs {
            secret: Some("topsecret".into()),
            ..base_args("https://example.com/hook-alice")
        };
        {
            let mut out = env.output();
            cmd_subscribe(&db, &args, Some("ai:alice"), &mut out).expect("subscribe ok");
        }
        let envelope: Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
        assert_eq!(envelope[field_names::CREATED_BY].as_str(), Some("ai:alice"));
        assert_eq!(envelope["url"], "https://example.com/hook-alice");
    }

    #[test]
    fn subscribe_cli_secret_file_conflicts_with_argv_secret_10791() {
        let err = TestCli::try_parse_from([
            "test",
            "--url",
            "https://example.com/hook",
            "--secret",
            "argv-secret",
            "--secret-file",
            "hmac.key",
        ])
        .expect_err("conflict must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("--secret") && msg.contains("--secret-file"),
            "got: {msg}"
        );

        let parsed = TestCli::try_parse_from([
            "test",
            "--url",
            "https://example.com/hook",
            "--secret-file",
            "hmac.key",
        ])
        .expect("secret-file parses cleanly");
        assert_eq!(
            parsed.args.secret_file.as_deref(),
            Some(Path::new("hmac.key"))
        );
        assert!(parsed.args.secret.is_none());
    }

    #[test]
    fn subscribe_cli_secret_file_and_env_fallback_10791() {
        crate::config::set_active_hooks_hmac_secret(None);
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let secret_path = db.parent().expect("db parent").join("hmac.key");
        write_mode_600(&secret_path, "  file-secret-10791\n");
        {
            let conn = db::open(&db).unwrap();
            db::register_agent(&conn, "ai:alice", "test", &[]).expect("register");
        }

        let file_args = SubscribeArgs {
            secret_file: Some(secret_path),
            ..base_args("https://example.com/hook-file")
        };
        {
            let mut out = env.output();
            cmd_subscribe_with_env(
                &db,
                &file_args,
                Some("ai:alice"),
                Some(OsString::from("env-ignored")),
                &mut out,
            )
            .expect("secret-file ok");
        }
        assert_eq!(
            resolve_subscribe_secret_from(&file_args, Some(OsString::from("env-ignored")))
                .expect("resolve")
                .as_deref(),
            Some("file-secret-10791")
        );

        let env_args = base_args("https://example.com/hook-env");
        {
            let mut out = env.output();
            cmd_subscribe_with_env(
                &db,
                &env_args,
                Some("ai:alice"),
                Some(OsString::from("  env-secret-10791 \n")),
                &mut out,
            )
            .expect("env fallback ok");
        }
        assert_eq!(
            resolve_subscribe_secret_from(&env_args, Some(OsString::from("  env-secret-10791 \n")))
                .expect("resolve")
                .as_deref(),
            Some("env-secret-10791")
        );
        assert!(
            resolve_subscribe_secret_from(&env_args, Some(OsString::from("   ")))
                .expect("blank env")
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn subscribe_cli_secret_file_refuses_lax_perms_symlink_and_bad_env_10791() {
        use std::os::unix::ffi::OsStringExt as _;

        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let dir = db.parent().expect("db parent");

        let lax = dir.join("lax.key");
        write_test_mode(&lax, "CANARY_SECRET_10791", 0o644);
        let err = cmd_subscribe_with_env(
            &db,
            &SubscribeArgs {
                secret_file: Some(lax.clone()),
                ..base_args("https://example.com/hook")
            },
            Some("ai:alice"),
            None,
            &mut env.output(),
        )
        .expect_err("lax perms must fail");
        let msg = err.to_string();
        assert!(msg.contains("lax permissions"), "got: {msg}");
        assert!(!msg.contains("CANARY_SECRET_10791"), "must not leak secret");

        let real = dir.join("real.key");
        write_mode_600(&real, "CANARY_SYMLINK_10791");
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = cmd_subscribe_with_env(
            &db,
            &SubscribeArgs {
                secret_file: Some(link),
                ..base_args("https://example.com/hook")
            },
            Some("ai:alice"),
            None,
            &mut env.output(),
        )
        .expect_err("symlink must fail");
        assert!(err.to_string().contains("symlink"), "got: {err}");

        let empty = dir.join("empty.key");
        write_mode_600(&empty, "   \n");
        let err = resolve_subscribe_secret_from(
            &SubscribeArgs {
                secret_file: Some(empty),
                ..base_args("https://example.com/hook")
            },
            None,
        )
        .expect_err("empty file must fail");
        assert!(err.to_string().contains("empty"), "got: {err}");

        let bad_env = OsString::from_vec(vec![0xff, 0xfe]);
        let err =
            resolve_subscribe_secret_from(&base_args("https://example.com/hook"), Some(bad_env))
                .expect_err("non-UTF-8 env must fail closed");
        assert!(err.to_string().contains(SUBSCRIBE_SECRET_ENV), "got: {err}");
        assert!(!db.exists(), "secret validation must happen before DB open");
    }
}
