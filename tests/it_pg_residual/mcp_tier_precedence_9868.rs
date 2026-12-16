// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9868 — `ai-memory mcp` must honor `tier` from `config.toml` when `--tier`
//! is omitted, override `config.toml` when `--tier` is passed explicitly, and
//! default to `semantic` only when unset in both CLI and `config.toml`.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

//
#[allow(unused_imports)]
use crate::common::child_stdin_report;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
//
#[allow(unused_imports)]
use crate::mcp_stdio_child;
//
#[allow(unused_imports)]
use crate::mcp_wait;

use std::fmt::Write as _;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use tempfile::TempDir;

const TIER_LOG_MARKER: &str = "requested tier = ";
const STARTUP_BUDGET: Duration = Duration::from_secs(60);

fn scratch_dir() -> TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".local-runs")
        .join("mcp-tier-precedence-9868");
    std::fs::create_dir_all(&root).expect("create scratch root");
    tempfile::tempdir_in(&root).expect("tempdir in scratch root")
}

fn run_mcp_and_capture_tier_line(config_tier: Option<&str>, cli_tier: Option<&str>) -> String {
    let tmp = scratch_dir();
    let sandbox = tmp.path();
    let cfg_root = sandbox.join("home").join(".config");
    let cfg_dir = cfg_root.join("ai-memory");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir config dir");
    let mut toml = String::from("schema_version = 2\n");
    if let Some(t) = config_tier {
        let _ = writeln!(toml, "tier = \"{t}\"");
    }
    let _ = write!(
        toml,
        "\n[audit]\nenabled = false\npath = \"{}\"\n",
        sandbox.join("audit").display()
    );
    std::fs::write(cfg_dir.join("config.toml"), toml).expect("write config.toml");

    key_dir_sandbox::mkdir_0700(&sandbox.join("keys"));

    let mut cmd = mcp_stdio_child::command(sandbox, &sandbox.join("mcp.db"));
    cmd.env("XDG_CONFIG_HOME", &cfg_root)
        .env_remove("AI_MEMORY_NO_CONFIG")
        .env("AI_MEMORY_INFERENCE_EGRESS", "deny")
        .env("RUST_LOG", "info")
        .current_dir(sandbox)
        .arg("mcp");
    if let Some(t) = cli_tier {
        cmd.args(["--tier", t]);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ai-memory mcp");

    // Close stdin after initialize so the process exits cleanly once startup finishes.
    let init = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test-9868\",\"version\":\"1.0\"}}}\n";
    child_stdin_report::send_and_close(&mut child, "initialize request", init.as_bytes());

    let stderr = child.stderr.take().expect("stderr piped");
    let reader = BufReader::new(stderr);
    let mut collected = String::new();
    let deadline = Instant::now() + STARTUP_BUDGET;
    for line_res in reader.lines() {
        if Instant::now() >= deadline {
            break;
        }
        let Ok(line) = line_res else {
            break;
        };
        collected.push_str(&line);
        collected.push('\n');
        if line.contains(TIER_LOG_MARKER) {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    collected
}

/// #9868 RED-FIRST: `config.toml` `tier = "keyword"` with NO `--tier` flag must
/// start `ai-memory mcp` at the keyword tier (`requested tier = keyword`).
#[test]
fn mcp_omitted_tier_honors_config_toml_keyword_9868() {
    let stderr = run_mcp_and_capture_tier_line(Some("keyword"), None);
    assert!(
        stderr.contains("requested tier = keyword"),
        "omitting --tier must honor config.toml tier=keyword; stderr:\n{stderr}"
    );
}

/// #9868: explicit CLI `--tier autonomous` overrides `config.toml` `tier = "keyword"`.
#[test]
fn mcp_explicit_cli_tier_overrides_config_toml_9868() {
    let stderr = run_mcp_and_capture_tier_line(Some("keyword"), Some("autonomous"));
    assert!(
        stderr.contains("requested tier = autonomous"),
        "explicit --tier autonomous must override config.toml; stderr:\n{stderr}"
    );
}

/// #9868: when unset in both CLI and `config.toml`, default remains `semantic`.
#[test]
fn mcp_unset_cli_and_config_defaults_to_semantic_9868() {
    let stderr = run_mcp_and_capture_tier_line(None, None);
    assert!(
        stderr.contains("requested tier = semantic"),
        "unset tier in both CLI and config must default to semantic; stderr:\n{stderr}"
    );
}
