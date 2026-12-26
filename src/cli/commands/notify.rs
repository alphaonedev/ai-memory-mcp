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
use clap::{ArgGroup, Args};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use crate::cli::CliOutput;
use crate::cli::helpers::{open_regular_nofollow, read_bounded_utf8};
use crate::config::AppConfig;
use crate::storage as db;

/// CLI args for `ai-memory notify`.
#[derive(Args, Debug, Clone)]
#[command(group(
    ArgGroup::new("body_source")
        .required(true)
        .args(["payload", "body_file", "stdin"])
))]
pub struct NotifyArgs {
    /// Recipient agent_id.
    #[arg(long = "target-agent-id", value_name = "AGENT_ID")]
    pub target_agent_id: String,

    /// Subject (<= 200 chars).
    #[arg(long, value_name = "TEXT")]
    pub title: String,

    /// Message body. Prefer `--body-file` or `--stdin`: a payload passed on
    /// argv is readable by other local users via `/proc/<pid>/cmdline` and `ps`
    /// (#10797). Mutually exclusive with `--body-file` and `--stdin`.
    #[arg(
        long,
        value_name = "TEXT",
        conflicts_with_all = ["body_file", "stdin"]
    )]
    pub payload: Option<String>,

    /// Read the message body from a regular, non-symlink file (bounded to
    /// `MAX_CONTENT_SIZE` bytes, valid UTF-8). Mutually exclusive with
    /// `--payload` and `--stdin` (#10797).
    #[arg(
        long = "body-file",
        value_name = "PATH",
        conflicts_with_all = ["payload", "stdin"]
    )]
    pub body_file: Option<PathBuf>,

    /// Read the message body from stdin (bounded to `MAX_CONTENT_SIZE` bytes,
    /// valid UTF-8). Mutually exclusive with `--payload` and `--body-file`
    /// (#10797).
    #[arg(long, conflicts_with_all = ["payload", "body_file"])]
    pub stdin: bool,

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

fn read_body_file(path: &Path) -> Result<String> {
    let max_bytes = crate::models::MAX_CONTENT_SIZE;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let file = open_regular_nofollow(path, "--body-file")?;
    let meta = file.metadata().map_err(|e| {
        anyhow::Error::new(e).context(format!("stat --body-file {}", path.display()))
    })?;
    if meta.len() > max_u64 {
        anyhow::bail!(
            "--body-file: {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        );
    }
    read_bounded_utf8(file, max_bytes, "--body-file")
}

fn resolve_notify_payload(args: &NotifyArgs, stdin_reader: impl std::io::Read) -> Result<String> {
    let sources = usize::from(args.payload.is_some())
        + usize::from(args.body_file.is_some())
        + usize::from(args.stdin);
    if sources == 0 {
        anyhow::bail!("notify: one of --payload, --body-file, or --stdin is required");
    }
    if sources > 1 {
        anyhow::bail!("notify: --payload, --body-file, and --stdin are mutually exclusive");
    }
    if let Some(body) = &args.payload {
        tracing::warn!(
            "notify: --payload places the message body on argv, readable via \
             /proc/<pid>/cmdline and `ps`; prefer --body-file or --stdin (#10797)"
        );
        return Ok(body.clone());
    }
    if let Some(path) = &args.body_file {
        return read_body_file(path);
    }
    read_bounded_utf8(stdin_reader, crate::models::MAX_CONTENT_SIZE, "--stdin")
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
/// - No body source or multiple body sources were supplied.
/// - `--body-file` is missing, a symlink, non-regular, over-cap, or invalid UTF-8.
/// - `--stdin` is over-cap or invalid UTF-8.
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
    cmd_notify_with_stdin(
        db_path,
        args,
        app_config,
        cli_agent_id,
        std::io::stdin(),
        out,
    )
}

fn cmd_notify_with_stdin(
    db_path: &std::path::Path,
    args: &NotifyArgs,
    app_config: &AppConfig,
    cli_agent_id: Option<&str>,
    stdin_reader: impl std::io::Read,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    // #3730 (#2572 class) — REFUSE on a Postgres store BEFORE opening the local
    // sqlite: a notify written here lands in a sidecar the served store never
    // reads — reported as delivered while the recipient never sees it.
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "notify", out)?;
    let db_path = db_path.as_path();
    // #10797 — resolve and bound the body BEFORE opening the DB or writing.
    let payload = resolve_notify_payload(args, stdin_reader)?;
    let conn = db::open(db_path)?;
    let resolved_ttl = app_config.effective_ttl();
    let sender = crate::identity::resolve_agent_id(cli_agent_id, None)
        .map_err(|e| anyhow::anyhow!(crate::errors::msg::notify(e)))?;

    let mut params = json!({
        (field_names::TARGET_AGENT_ID): args.target_agent_id,
        "title": args.title,
        "payload": payload,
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
#[allow(clippy::iter_cloned_collect)]
mod tests {
    use super::*;
    use crate::cli::test_utils::TestEnv;
    use clap::Parser;

    #[derive(Parser, Debug)]
    struct TestCli {
        #[command(flatten)]
        args: NotifyArgs,
    }

    fn base_args() -> NotifyArgs {
        NotifyArgs {
            target_agent_id: "ai:bob".into(),
            title: "subject".into(),
            payload: None,
            body_file: None,
            stdin: false,
            priority: None,
            tier: None,
            why_trace: None,
            idempotency_key: None,
            json: true,
        }
    }

    #[test]
    fn notify_cli_invalid_target_returns_err() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            target_agent_id: "bad agent with spaces".into(),
            payload: Some("body".into()),
            ..base_args()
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
            payload: Some("body".into()),
            priority: Some(7),
            tier: Some("mid".into()),
            ..base_args()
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
            payload: Some("body".into()),
            ..base_args()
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
            payload: Some("body".into()),
            ..base_args()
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

    #[test]
    fn notify_cli_clap_group_requires_one_and_rejects_conflicts_10797() {
        let base = ["test", "--target-agent-id", "ai:bob", "--title", "hi"];
        assert!(
            TestCli::try_parse_from(base).is_err(),
            "missing body source"
        );

        let ok_payload = TestCli::try_parse_from([
            "test",
            "--target-agent-id",
            "ai:bob",
            "--title",
            "hi",
            "--payload",
            "hello",
        ])
        .expect("payload ok");
        assert_eq!(ok_payload.args.payload.as_deref(), Some("hello"));

        let ok_file = TestCli::try_parse_from([
            "test",
            "--target-agent-id",
            "ai:bob",
            "--title",
            "hi",
            "--body-file",
            "msg.txt",
        ])
        .expect("body-file ok");
        assert_eq!(
            ok_file.args.body_file.as_deref(),
            Some(Path::new("msg.txt"))
        );

        let ok_stdin = TestCli::try_parse_from([
            "test",
            "--target-agent-id",
            "ai:bob",
            "--title",
            "hi",
            "--stdin",
        ])
        .expect("stdin ok");
        assert!(ok_stdin.args.stdin);

        for conflict in [
            vec!["--payload", "a", "--body-file", "f"],
            vec!["--payload", "a", "--stdin"],
            vec!["--body-file", "f", "--stdin"],
            vec!["--payload", "a", "--body-file", "f", "--stdin"],
        ] {
            let mut argv = base.iter().copied().collect::<Vec<_>>();
            argv.extend(conflict);
            assert!(
                TestCli::try_parse_from(&argv).is_err(),
                "expected conflict for {argv:?}"
            );
        }
    }

    fn write_test_file(path: &Path, content: &str) {
        use std::io::Write as _;
        let mut file =
            crate::storage::snapshot_file::open_new_private_io(path).expect("create test file");
        file.write_all(content.as_bytes()).expect("write test file");
        file.sync_all().expect("sync test file");
    }

    #[test]
    fn notify_cli_body_file_happy_path_writes_envelope_10797() {
        let _guard = crate::identity::agent_id_env_test_lock();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let body_path = db.parent().expect("db parent").join("body.txt");
        let secret_body = "message body from file 10797";
        write_test_file(&body_path, secret_body);
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            body_file: Some(body_path),
            ..base_args()
        };
        {
            let mut out = env.output();
            cmd_notify(&db, &args, &cfg, Some("ai:alice"), &mut out).expect("notify ok");
        }
        let envelope: Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
        assert_eq!(envelope["to"].as_str(), Some("ai:bob"));
        let conn = db::open(&db).expect("open db");
        let inbox =
            crate::mcp::handle_inbox(&conn, &json!({"agent_id": "ai:bob"}), None, Some("ai:bob"))
                .expect("read inbox");
        assert!(
            inbox["messages"][0]["payload"].as_str() == Some(secret_body),
            "inbox payload must match body file content"
        );
    }

    #[test]
    fn notify_cli_stdin_happy_path_writes_envelope_10797() {
        let _guard = crate::identity::agent_id_env_test_lock();
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let args = NotifyArgs {
            stdin: true,
            ..base_args()
        };
        let body = "message body from stdin 10797";
        {
            let mut out = env.output();
            cmd_notify_with_stdin(
                &db,
                &args,
                &cfg,
                Some("ai:alice"),
                body.as_bytes(),
                &mut out,
            )
            .expect("notify stdin ok");
        }
        let envelope: Value = serde_json::from_str(env.stdout_str().trim()).expect("json");
        assert_eq!(envelope["to"].as_str(), Some("ai:bob"));
        let conn = db::open(&db).expect("open db");
        let inbox =
            crate::mcp::handle_inbox(&conn, &json!({"agent_id": "ai:bob"}), None, Some("ai:bob"))
                .expect("read inbox");
        assert_eq!(inbox["messages"][0]["payload"].as_str(), Some(body));
    }

    #[test]
    fn notify_cli_over_cap_file_and_stdin_refused_before_write_10797() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let max = crate::models::MAX_CONTENT_SIZE;
        let sentinel = "CANARY_SECRET_BODY_10797";
        let mut oversized = String::from(sentinel);
        oversized.push_str(&"x".repeat(max + 1 - sentinel.len()));

        let body_path = db.parent().expect("db parent").join("oversized.txt");
        write_test_file(&body_path, &oversized);
        let file_args = NotifyArgs {
            body_file: Some(body_path),
            ..base_args()
        };
        {
            let mut out = env.output();
            let err = cmd_notify_with_stdin(
                &db,
                &file_args,
                &cfg,
                Some("ai:alice"),
                std::io::empty(),
                &mut out,
            )
            .expect_err("oversized file must fail");
            let msg = err.to_string();
            assert!(msg.contains("exceeds maximum size"), "got: {msg}");
            assert!(
                !msg.contains(sentinel),
                "over-cap refusal must not leak body content"
            );
        }

        let stdin_args = NotifyArgs {
            stdin: true,
            ..base_args()
        };
        {
            let mut out = env.output();
            let err = cmd_notify_with_stdin(
                &db,
                &stdin_args,
                &cfg,
                Some("ai:alice"),
                oversized.as_bytes(),
                &mut out,
            )
            .expect_err("oversized stdin must fail");
            let msg = err.to_string();
            assert!(msg.contains("exceeds maximum size"), "got: {msg}");
            assert!(
                !msg.contains(sentinel),
                "over-cap refusal must not leak body content"
            );
        }
        assert!(
            !db.exists(),
            "over-cap refusal must occur before opening/creating the DB"
        );
    }

    #[cfg(unix)]
    #[test]
    fn notify_cli_body_file_refuses_symlink_10797() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let dir = db.parent().expect("db parent");
        let real = dir.join("real-body.txt");
        let link = dir.join("link-body.txt");
        write_test_file(&real, "secret-via-symlink");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let args = NotifyArgs {
            body_file: Some(link),
            ..base_args()
        };
        let mut out = env.output();
        let err = cmd_notify(
            &db,
            &args,
            &AppConfig::default(),
            Some("ai:alice"),
            &mut out,
        )
        .expect_err("symlink must fail");
        let msg = err.to_string();
        assert!(msg.contains("symlink"), "got: {msg}");
        assert!(!msg.contains("secret-via-symlink"), "must not leak body");
        assert!(!db.exists(), "symlink refusal must occur before DB open");
    }

    #[test]
    fn notify_cli_body_file_refuses_directory_10797() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let dir = db.parent().expect("db parent").to_path_buf();
        let args = NotifyArgs {
            body_file: Some(dir),
            ..base_args()
        };
        let mut out = env.output();
        let err = cmd_notify(
            &db,
            &args,
            &AppConfig::default(),
            Some("ai:alice"),
            &mut out,
        )
        .expect_err("directory must fail");
        assert!(err.to_string().contains("not a regular file"), "got: {err}");
        assert!(!db.exists(), "directory refusal must occur before DB open");
    }

    #[test]
    fn notify_cli_invalid_utf8_refused_without_leaking_body_10797() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let args = NotifyArgs {
            stdin: true,
            ..base_args()
        };
        let mut bytes = b"CANARY_UTF8_10797".to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        let mut out = env.output();
        let err = cmd_notify_with_stdin(
            &db,
            &args,
            &AppConfig::default(),
            Some("ai:alice"),
            bytes.as_slice(),
            &mut out,
        )
        .expect_err("invalid UTF-8 must fail");
        let msg = err.to_string();
        assert!(msg.contains("not valid UTF-8"), "got: {msg}");
        assert!(!msg.contains("CANARY_UTF8_10797"), "must not leak body");
        assert!(
            !db.exists(),
            "invalid UTF-8 refusal must occur before DB open"
        );
    }

    #[test]
    fn notify_cli_direct_struct_missing_and_conflict_refused_10797() {
        let mut env = TestEnv::fresh();
        let db = env.db_path.clone();
        let cfg = AppConfig::default();
        let missing = base_args();
        let err = cmd_notify(&db, &missing, &cfg, None, &mut env.output())
            .expect_err("missing body source must fail");
        assert!(err.to_string().contains("required"), "got: {err}");

        let both = NotifyArgs {
            payload: Some("a".into()),
            stdin: true,
            ..base_args()
        };
        let err = cmd_notify(&db, &both, &cfg, None, &mut env.output())
            .expect_err("conflicting body sources must fail");
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
        assert!(!db.exists(), "source conflict must occur before DB open");
    }
}
