// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wave 7 / I7 — MCP stdio handshake regression guards.
//!
//! These tests spawn `ai-memory mcp --tier keyword` (the cheapest tier
//! that doesn't try to load `MiniLM` / nomic-embed) as a child process,
//! write JSON-RPC requests to its stdin, and assert the responses on
//! stdout. They guard the binary's stdio framing — newline-delimited
//! JSON-RPC 2.0 — which the in-process unit tests in `mcp.rs` can't
//! exercise (those drive the dispatcher directly with `RpcRequest`
//! struct values, not the line reader / writer wrapping it).
//!
//! All reads use a worker thread with a bounded timeout so a hung
//! response surfaces as a test failure rather than a CI hang.

use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;

use tempfile::TempDir;

// #2525 — the per-response bound comes from the shared elastic helper
// (base x `AI_MEMORY_TEST_TIMING_BUDGET_MULT`, with fail-fast child-death
// detection) instead of the fixed 10s constant this file used to carry
// (and that `tests/issue_1317_cli_reflect_wire_layer_preserves_caller_
// metadata.rs` copied verbatim before it flaked on PR #2522).
//
#[allow(unused_imports)] use crate::common::child_stdin_report;
//
#[allow(unused_imports)] use crate::mcp_wait;

/// RAII guard for the MCP child. Drops kill the child so a failed
/// assertion doesn't leak the process.
struct McpChild {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stderr: Option<child_stdin_report::StderrCapture>,
}

impl McpChild {
    /// Write one request line; a failed write reaps the child and fails with
    /// its exit status and stderr (#8734).
    fn write_line(&mut self, what: &str, line: &str) {
        let (Some(stdin), Some(child)) = (self.stdin.as_mut(), self.child.as_mut()) else {
            panic!("{what}: the MCP child is already closed");
        };
        child_stdin_report::write_line_or_report(stdin, child, self.stderr.as_ref(), what, line);
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        // Closing stdin ends the MCP server's read loop cleanly.
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// #1751 — pin this test binary (and any spawned `ai-memory` child, which
/// inherits the process env) to the explicit permissive agent-attestation
/// opt-out. The v0.9 store-path default is REQUIRED and would reject this
/// suite's unsigned store fixtures; the required default itself is pinned
/// in `tests/agent_attestation_integrity.rs` + `tests/config_precedence.rs`.
fn permissive_attestation_for_tests() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    // SAFETY: `Once`-gated process-global env write, one stable value for
    // the process lifetime, set before the caller issues any gated store.
    ONCE.call_once(|| unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0") });
}

/// Spawn `ai-memory mcp --tier keyword` and return the child + a worker
/// thread reading stdout line-by-line into an mpsc channel. The caller
/// can pop responses with a bounded `recv_timeout`.
#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn spawn_mcp(db: &std::path::Path) -> (McpChild, mpsc::Receiver<String>) {
    permissive_attestation_for_tests();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ai-memory"))
        .env(
            ai_memory::identity::test_key_dir::TEST_WITNESS_GUARD_ENV,
            "1",
        )
        .env("AI_MEMORY_NO_CONFIG", "1")
        // v0.6.4-002: tests written against the v0.6.3 full surface
        // (43 tools, now 45 with v0.7.0 I4 memory_replay + v0.7 H4 memory_verify) — pin
        // --profile full so the v0.6.4 default flip (--profile core,
        // 6 tools) doesn't shrink what these tests can exercise. Tests for the new family-scoped behavior live
        // in src/mcp.rs::tests + tests/webhook_http_parity.rs.
        .args([
            "--db",
            db.to_str().unwrap(),
            "mcp",
            "--profile",
            "full",
            "--tier",
            "keyword",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ai-memory mcp");

    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child
        .stderr
        .take()
        .map(child_stdin_report::StderrCapture::drain);

    let (tx, rx) = mpsc::channel();
    spawn_stdout_reader(stdout, tx);
    (
        McpChild {
            child: Some(child),
            stdin: Some(stdin),
            stderr,
        },
        rx,
    )
}

fn spawn_stdout_reader(stdout: ChildStdout, tx: mpsc::Sender<String>) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(line) if !line.trim().is_empty() => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Ok(_) => {} // skip blanks
                Err(_) => break,
            }
        }
    });
}

/// Send a JSON-RPC request line to the MCP child's stdin, then wait up
/// to `READ_TIMEOUT` for the next response line.
fn send_and_recv(
    stdin: &mut McpChild,
    rx: &mpsc::Receiver<String>,
    payload: &serde_json::Value,
) -> serde_json::Value {
    let line = serde_json::to_string(payload).unwrap();
    let ctx = payload["method"].as_str().unwrap_or("<unknown method>");
    stdin.write_line("MCP request", &line);
    let resp = mcp_wait::recv_mcp_response(rx, ctx);
    serde_json::from_str(&resp).unwrap_or_else(|e| panic!("parse mcp response: {e}: {resp}"))
}

#[test]
fn mcp_initialize_handshake_succeeds() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("mcp.db");
    let (mut guard, rx) = spawn_mcp(&db);
    let stdin = &mut guard;

    let resp = send_and_recv(
        stdin,
        &rx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        }),
    );
    assert_eq!(resp["jsonrpc"], "2.0");
    assert_eq!(resp["id"], 1);
    assert!(resp["result"].is_object(), "result missing: {resp}");
    assert_eq!(resp["result"]["serverInfo"]["name"], "ai-memory");
}

#[test]
fn mcp_list_tools_returns_expected_count() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("mcp.db");
    let (mut guard, rx) = spawn_mcp(&db);
    let stdin = &mut guard;

    // initialize first
    let _ = send_and_recv(
        stdin,
        &rx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        }),
    );

    let resp = send_and_recv(
        stdin,
        &rx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let tools = resp["result"]["tools"]
        .as_array()
        .expect("tools array missing");
    // The lib tests assert exactly 45 (v0.6.3 baseline 43 + v0.7.0 I4
    // memory_replay + v0.7 H4 memory_verify) in
    // `tool_definitions_returns_45_tools`. We assert a
    // lower bound so this test doesn't regress every time a new tool
    // ships, while still catching an empty/missing list.
    assert!(
        tools.len() >= 40,
        "expected >=40 tools, got {} ({})",
        tools.len(),
        resp
    );
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"memory_store"));
    assert!(names.contains(&"memory_recall"));
}

#[test]
fn mcp_call_memory_store_then_memory_recall_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("mcp.db");
    let (mut guard, rx) = spawn_mcp(&db);
    let stdin = &mut guard;

    // initialize
    let _ = send_and_recv(
        stdin,
        &rx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            }
        }),
    );

    // tools/call memory_store
    let resp = send_and_recv(
        stdin,
        &rx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "memory_store",
                "arguments": {
                    "title": "mcp-roundtrip",
                    "content": "uniquemcptoken keyword content",
                    "tier": "mid",
                    "namespace": "mcp-test"
                }
            }
        }),
    );
    assert_eq!(resp["id"], 2);
    let content = &resp["result"]["content"][0]["text"];
    assert!(content.is_string(), "expected text content, got: {resp}");
    let body = content.as_str().unwrap();
    assert!(
        body.contains("\"id\"") || body.contains("id"),
        "store response missing id: {body}"
    );

    // tools/call memory_recall — keyword tier so this is a pure FTS hit.
    let resp = send_and_recv(
        stdin,
        &rx,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "memory_recall",
                "arguments": {
                    "context": "uniquemcptoken",
                    "namespace": "mcp-test"
                }
            }
        }),
    );
    assert_eq!(resp["id"], 3);
    let recall_text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("recall content text")
        .to_string();
    assert!(
        recall_text.contains("uniquemcptoken") || recall_text.contains("mcp-roundtrip"),
        "recall didn't return the stored memory: {recall_text}"
    );
}
