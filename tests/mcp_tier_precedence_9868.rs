// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9868 — `ai-memory mcp` must honor `tier` from `config.toml` when `--tier`
//! is omitted, override `config.toml` when `--tier` is passed explicitly, and
//! default to `semantic` only when unset in both CLI and `config.toml`.

#![cfg(unix)]
#![allow(clippy::missing_panics_doc)]

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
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

#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn run_mcp_and_capture_tier_line(config_tier: Option<&str>, cli_tier: Option<&str>) -> String {
    let tmp = scratch_dir();
    let home = tmp.path();
    let xdg = home.join(".config");
    let cfg_dir = xdg.join("ai-memory");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir config dir");
    let mut toml = String::from("schema_version = 2\n");
    if let Some(t) = config_tier {
        toml.push_str(&format!("tier = \"{t}\"\n"));
    }
    toml.push_str(&format!(
        "\n[audit]\nenabled = false\npath = \"{}\"\n",
        home.join("audit").display()
    ));
    std::fs::write(cfg_dir.join("config.toml"), toml).expect("write config.toml");

    let key_dir = home.join("keys");
    std::fs::create_dir_all(&key_dir).expect("mkdir key dir");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 key dir");
    }

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ai-memory"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", &xdg)
        .env("AI_MEMORY_KEY_DIR", &key_dir)
        .env("AI_MEMORY_EMBED_OFFLINE", "1")
        .env("AI_MEMORY_INFERENCE_EGRESS", "deny")
        .env("RUST_LOG", "info")
        .current_dir(home)
        .arg("--db")
        .arg(home.join("mcp.db"))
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
    if let Some(mut stdin) = child.stdin.take() {
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test-9868","version":"1.0"}}}"#;
        let _ = writeln!(stdin, "{init}");
        let _ = stdin.flush();
    }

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
