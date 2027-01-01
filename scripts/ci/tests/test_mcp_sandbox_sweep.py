#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/mcp_sandbox_sweep.py (#10845).

Drives the live JSON-RPC 2.0 stdio sweep against a stdlib-only mock MCP server
in `.local-runs/` (zero `/tmp` writes, zero Cargo builds) and proves:
- 107-tool compliant server passes and emits JSON + Markdown reports,
- tool count drift fails closed,
- 32-char chopped descriptions fail closed,
- invalid inputSchema fails closed,
- failing tool calls fail closed,
- `/tmp` scratch/report paths are refused fail-closed.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "mcp_sandbox_sweep.py"
SCRATCH_DIR = REPO_ROOT / ".local-runs" / "test-mcp-sweep-10845"

sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))
import mcp_sandbox_sweep as sweep  # noqa: E402


def _write_mock_server(path: pathlib.Path) -> pathlib.Path:
    """Write a minimal executable stdlib mock MCP stdio server into scratch."""
    required_names = list(dict.fromkeys(spec["name"] for spec in sweep.SWEEP_TOOL_CALLS))
    code = f"""#!{sys.executable} -I
import json, os, sys

REQUIRED = {required_names!r}
COUNT = int(os.environ.get("MOCK_TOOL_COUNT", "107"))
CHOP_TOOL = os.environ.get("MOCK_CHOP_TOOL", "")
BAD_SCHEMA_TOOL = os.environ.get("MOCK_BAD_SCHEMA_TOOL", "")
FAIL_CALL_TOOL = os.environ.get("MOCK_FAIL_CALL_TOOL", "")

def build_tools():
    tools = []
    names = list(REQUIRED)
    idx = 0
    while len(names) < COUNT:
        cand = f"memory_synthetic_{{idx:03d}}"
        if cand not in names:
            names.append(cand)
        idx += 1
    for name in names[:COUNT]:
        desc = f"Compact tool summary for {{name}}"[:32].rstrip(" -_")
        if len(desc) < 10:
            desc = "Compact tool summary"
        if name == CHOP_TOOL:
            desc = "Too short"  # < 10 chars
        if name == os.environ.get("MOCK_DANGLING_TOOL", ""):
            desc = "Check action vs"
        if name == os.environ.get("MOCK_UNBALANCED_TOOL", ""):
            desc = "Register an entity (canonical"
        schema = {{"type": "object", "properties": {{"namespace": {{"type": "string"}}}}}}
        if name == BAD_SCHEMA_TOOL:
            schema = {{"type": "string"}}
        tools.append({{"name": name, "description": desc, "inputSchema": schema}})
    return tools

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "notifications/initialized":
        continue
    if method == "initialize":
        resp = {{
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {{
                "protocolVersion": "2024-11-05",
                "capabilities": {{"tools": {{}}}},
                "serverInfo": {{"name": "ai-memory-mock", "version": "1.1.0"}},
            }},
        }}
    elif method == "tools/list":
        resp = {{"jsonrpc": "2.0", "id": req_id, "result": {{"tools": build_tools()}}}}
    elif method == "tools/call":
        name = (msg.get("params") or {{}}).get("name", "")
        if name == FAIL_CALL_TOOL:
            resp = {{"jsonrpc": "2.0", "id": req_id, "result": {{"isError": True, "content": [{{"type": "text", "text": "injected failure"}}]}}}}
        else:
            resp = {{"jsonrpc": "2.0", "id": req_id, "result": {{"isError": False, "content": [{{"type": "text", "text": "ok"}}]}}}}
    else:
        resp = {{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": "method not found"}}}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""
    path.write_text(code, encoding="utf-8")
    path.chmod(0o755)
    return path


class TestMcpSandboxSweep(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
        self.mock_bin = _write_mock_server(SCRATCH_DIR / "mock_ai_memory.py")

    def tearDown(self) -> None:
        if SCRATCH_DIR.exists():
            shutil.rmtree(SCRATCH_DIR)

    def _run_cli(self, extra_env: dict[str, str] | None = None, scratch: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        target_scratch = scratch or (SCRATCH_DIR / "run")
        return subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--bin",
                str(self.mock_bin),
                "--scratch-dir",
                str(target_scratch),
                "--expected-tools",
                "107",
                "--timeout",
                "10",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_compliant_107_tool_sweep_passes_and_writes_reports(self) -> None:
        run_dir = SCRATCH_DIR / "pass-run"
        proc = self._run_cli(scratch=run_dir)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        json_report = run_dir / "mcp-sandbox-sweep.json"
        md_report = run_dir / "mcp-sandbox-sweep.md"
        self.assertTrue(json_report.is_file())
        self.assertTrue(md_report.is_file())
        data = json.loads(json_report.read_text(encoding="utf-8"))
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["observed_tools"], 107)
        self.assertEqual(data["violations"], [])
        families = {r["family"] for r in data["exercised_tools"]}
        self.assertEqual(families, {"core", "continuity", "governance"})
        self.assertIn("`PASS`", md_report.read_text(encoding="utf-8"))

    def test_tool_count_drift_fails_closed(self) -> None:
        proc = self._run_cli(
            extra_env={"MOCK_TOOL_COUNT": "106"},
            scratch=SCRATCH_DIR / "drift-run",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("tool_count_mismatch", proc.stderr)

    def test_32_char_chopped_description_fails_closed(self) -> None:
        proc = self._run_cli(
            extra_env={"MOCK_CHOP_TOOL": "memory_store"},
            scratch=SCRATCH_DIR / "chop-run",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("chopped_description", proc.stderr)

    def test_dangling_and_unbalanced_descriptions_fail_closed(self) -> None:
        proc = self._run_cli(
            extra_env={"MOCK_DANGLING_TOOL": "memory_store"},
            scratch=SCRATCH_DIR / "dangling-run",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("dangling_description", proc.stderr)

        proc2 = self._run_cli(
            extra_env={"MOCK_UNBALANCED_TOOL": "memory_recall"},
            scratch=SCRATCH_DIR / "unbalanced-run",
        )
        self.assertEqual(proc2.returncode, 1)
        self.assertIn("unbalanced_parentheses", proc2.stderr)

    def test_invalid_schema_fails_closed(self) -> None:
        proc = self._run_cli(
            extra_env={"MOCK_BAD_SCHEMA_TOOL": "memory_recall"},
            scratch=SCRATCH_DIR / "schema-run",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("invalid_schema_type", proc.stderr)

    def test_failing_tool_call_fails_closed(self) -> None:
        proc = self._run_cli(
            extra_env={"MOCK_FAIL_CALL_TOOL": "memory_verify"},
            scratch=SCRATCH_DIR / "call-fail-run",
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("tool_call_is_error", proc.stderr)

    def test_rejects_tmpfs_scratch_dir(self) -> None:
        proc = self._run_cli(scratch=pathlib.Path("/tmp/forbidden-mcp-sweep-10845"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("forbidden tmpfs/tmp root", proc.stderr)


if __name__ == "__main__":
    unittest.main()
