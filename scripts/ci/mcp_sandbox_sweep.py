#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Automated 107-tool live MCP sandbox sweep RC gate (#10845).

Stdlib-only Python 3.12+. Spawns an isolated ``ai-memory`` MCP stdio server
against a disk-backed ``--scratch-dir`` (zero ``/tmp`` or ``tmpfs``), performs:

1. JSON-RPC 2.0 ``initialize`` + ``notifications/initialized`` handshake.
2. Full ``tools/list`` sweep asserting:
   - exact advertised tool count (default: ``107`` at ``--profile full``),
   - unique non-empty tool names and valid JSON Schema ``inputSchema`` objects,
   - valid compact descriptions aligned with ``registry_wire.rs``
     (``10 <= len <= 80``, balanced parentheses, zero dangling connectors or
     truncated ellipses).
3. Representative live ``tools/call`` smoke checks spanning **core**,
   **continuity**, and **governance** tool families.
4. Deterministic JSON + Markdown RC gate report written under ``--scratch-dir``
   (or explicit ``--report-json`` / ``--report-md`` paths).

Fail-closed: exits non-zero (1) on any tool count drift, schema violation,
chopped description, failed tool invocation, timeout, or forbidden ``/tmp``
scratch/report path.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import select
import subprocess
import sys
import time
from typing import Any


# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399


SIBLING_PROG = "mcp_sandbox_sweep"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("out", "err")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


DEFAULT_EXPECTED_TOOLS = 107
# Aligned with crates/ai-memory-engine/src/registry_wire.rs:
# compact descriptions target <= 32 chars (COMPACT_DESCRIPTION_MAX) to fit
# under the 8,450 cl100k_base token budget, extending up to 80 chars
# (COMPACT_DESCRIPTION_EXTEND_MAX) only when avoiding a dangling cut.
MIN_DESC_LEN = 10
MAX_COMPACT_DESC_LEN = 80
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

DANGLING_LAST_TOKENS: frozenset[str] = frozenset(
    {
        "+",
        "-",
        "/",
        "to",
        "for",
        "of",
        "with",
        "from",
        "a",
        "an",
        "the",
        "and",
        "or",
        "per",
        "by",
        "in",
        "on",
        "at",
        "as",
        "into",
        "onto",
        "between",
        "over",
        "under",
        "via",
        "vs",
    }
)

FORBIDDEN_TMP_PREFIXES: tuple[str, ...] = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/run",
)

# Representative smoke calls across core, continuity, and governance families.
# Calls with "$id1" / "$id2" placeholders are substituted at runtime from the
# two seeded memory_store responses (falling back to mock IDs for unit tests).
SWEEP_TOOL_CALLS: tuple[dict[str, Any], ...] = (
    {
        "family": "core",
        "name": "memory_capabilities",
        "arguments": {"family": "core"},
    },
    {
        "family": "core",
        "name": "memory_stats",
        "arguments": {},
    },
    {
        "family": "core",
        "name": "memory_store",
        "capture_id": "id1",
        "arguments": {
            "title": "RC Gate Sweep Probe",
            "content": "Automated 107-tool live MCP sandbox sweep verification record.",
            "namespace": "rc-sweep",
            "tags": ["rc-sweep", "v1.1.0"],
        },
    },
    {
        "family": "core",
        "name": "memory_store",
        "capture_id": "id2",
        "arguments": {
            "title": "RC Gate Sweep Probe Target",
            "content": "Secondary verification record for memory_link and memory_verify.",
            "namespace": "rc-sweep",
            "tags": ["rc-sweep", "v1.1.0"],
        },
    },
    {
        "family": "core",
        "name": "memory_search",
        "arguments": {"query": "RC Gate Sweep Probe", "namespace": "rc-sweep"},
    },
    {
        "family": "core",
        "name": "memory_recall",
        "arguments": {"context": "sandbox sweep verification", "namespace": "rc-sweep"},
    },
    {
        "family": "core",
        "name": "memory_link",
        "arguments": {
            "source_id": "$id1",
            "target_id": "$id2",
            "relation": "related_to",
        },
    },
    {
        "family": "continuity",
        "name": "memory_session_start",
        "arguments": {"namespace": "rc-sweep"},
    },
    {
        "family": "continuity",
        "name": "memory_verify",
        "arguments": {
            "source_id": "$id1",
            "target_id": "$id2",
        },
    },
    {
        "family": "governance",
        "name": "memory_rule_list",
        "arguments": {},
    },
    {
        "family": "governance",
        "name": "memory_quota_status",
        "arguments": {},
    },
    {
        "family": "governance",
        "name": "memory_pending_list",
        "arguments": {},
    },
)


class SweepError(RuntimeError):
    """Fail-closed error raised when the live MCP sandbox sweep violates an invariant."""


def _reject_tmp_path(path: pathlib.Path, label: str) -> str | None:
    raw = str(path)
    resolved = str(path.resolve(strict=False))
    for candidate in (raw, resolved):
        for prefix in FORBIDDEN_TMP_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return f"refused: {label} under forbidden tmpfs/tmp root ({prefix}): {path}"
    return None


def _last_token(text: str) -> str:
    trimmed = text.rstrip(" \t\r\n.;,:)(—-")
    if not trimmed:
        return ""
    for sep in (" ", "\t", "—"):
        if sep in trimmed:
            trimmed = trimmed.rsplit(sep, 1)[-1]
    return trimmed.lower()


def validate_tools_catalog(
    tools: list[dict[str, Any]],
    *,
    expected_tools: int = DEFAULT_EXPECTED_TOOLS,
    min_desc_len: int = MIN_DESC_LEN,
    max_desc_len: int = MAX_COMPACT_DESC_LEN,
) -> list[str]:
    """Validate tools/list entries for exact count, valid schemas, and clean compact descriptions."""
    violations: list[str] = []
    if len(tools) != expected_tools:
        violations.append(
            f"tool_count_mismatch: expected {expected_tools} advertised tools, got {len(tools)}"
        )

    seen_names: set[str] = set()
    for idx, tool in enumerate(tools):
        if not isinstance(tool, dict):
            violations.append(f"tool[{idx}]: entry is not an object")
            continue
        name = tool.get("name")
        if not isinstance(name, str) or not name.strip():
            violations.append(f"tool[{idx}]: missing or empty name")
            continue
        if name in seen_names:
            violations.append(f"duplicate_tool_name: {name}")
        seen_names.add(name)

        desc = tool.get("description")
        if not isinstance(desc, str) or not desc.strip():
            violations.append(f"missing_description: {name}")
        else:
            stripped = desc.strip()
            if len(stripped) < min_desc_len:
                violations.append(
                    f"chopped_description: {name} description length={len(stripped)} "
                    f"(must be >= {min_desc_len}): {stripped!r}"
                )
            elif len(stripped) > max_desc_len:
                violations.append(
                    f"oversized_description: {name} description length={len(stripped)} "
                    f"(must be <= {max_desc_len}): {stripped!r}"
                )
            if stripped.endswith("...") or stripped.endswith("\u2026"):
                violations.append(
                    f"chopped_description_ellipsis: {name} ends with truncated ellipsis "
                    f"at length={len(stripped)}"
                )
            if stripped.count("(") != stripped.count(")"):
                violations.append(
                    f"unbalanced_parentheses: {name} description has unbalanced parens: {stripped!r}"
                )
            if stripped.endswith(",") or stripped.endswith(":"):
                violations.append(
                    f"dangling_punctuation: {name} description ends with trailing punctuation: {stripped!r}"
                )
            if _last_token(stripped) in DANGLING_LAST_TOKENS:
                violations.append(
                    f"dangling_description: {name} ends with dangling token {_last_token(stripped)!r}: {stripped!r}"
                )

        schema = tool.get("inputSchema")
        if not isinstance(schema, dict):
            violations.append(f"invalid_schema: {name} inputSchema must be a JSON object")
        else:
            if schema.get("type") != "object":
                violations.append(
                    f"invalid_schema_type: {name} inputSchema.type={schema.get('type')!r}, expected 'object'"
                )
            props = schema.get("properties")
            if props is not None and not isinstance(props, dict):
                violations.append(f"invalid_schema_properties: {name} inputSchema.properties must be an object")

    return violations


class _McpStdioClient:
    """Line-delimited JSON-RPC 2.0 client over subprocess stdin/stdout."""

    def __init__(self, argv: list[str], env: dict[str, str], timeout: float) -> None:
        self._timeout = timeout
        self._next_id = 1
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=False,
            bufsize=0,
        )

    def _read_line_with_timeout(self) -> bytes:
        assert self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        deadline = time.monotonic() + self._timeout
        buf = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SweepError(f"timed out after {self._timeout:.1f}s waiting for MCP response")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise SweepError(f"timed out after {self._timeout:.1f}s waiting for MCP response")
            chunk = os.read(fd, 1)
            if not chunk:
                if buf:
                    return bytes(buf)
                stderr_tail = ""
                if self._proc.stderr is not None:
                    try:
                        stderr_tail = self._proc.stderr.read().decode("utf-8", "replace")[-400:]
                    except OSError:
                        stderr_tail = ""
                raise SweepError(
                    f"MCP server closed stdout unexpectedly (rc={self._proc.poll()}): {stderr_tail}"
                )
            if chunk == b"\n":
                return bytes(buf)
            buf.extend(chunk)

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc.stdin is not None
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        self._proc.stdin.write(wire)
        self._proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self._proc.stdin is not None
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        self._proc.stdin.write(wire)
        self._proc.stdin.flush()

        while True:
            raw_line = self._read_line_with_timeout()
            text = raw_line.decode("utf-8", "strict").strip()
            if not text:
                continue
            msg = json.loads(text)
            if not isinstance(msg, dict):
                raise SweepError(f"non-object JSON-RPC message: {text[:120]}")
            if msg.get("id") != req_id:
                # Ignore asynchronous server notifications if any arrive mid-call.
                if "id" not in msg:
                    continue
                raise SweepError(f"mismatched JSON-RPC response id: expected {req_id}, got {msg.get('id')}")
            return msg

    def close(self) -> None:
        if self._proc.stdin is not None:
            try:
                self._proc.stdin.close()
            except OSError as exc:
                wa.err(f"mcp_sandbox_sweep: child stdin close error: {exc}")
        try:
            self._proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2.0)
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError as exc:
                    wa.err(f"mcp_sandbox_sweep: child stream close error: {exc}")


def _extract_stored_id(result_obj: dict[str, Any]) -> str | None:
    content = result_obj.get("content")
    if not isinstance(content, list):
        return None
    for item in content:
        if not isinstance(item, dict):
            continue
        text = item.get("text")
        if not isinstance(text, str):
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("id"), str) and parsed["id"].strip():
            return parsed["id"].strip()
    return None


def _resolve_sweep_args(arguments: dict[str, Any], captured: dict[str, str]) -> dict[str, Any]:
    resolved: dict[str, Any] = {}
    for key, val in arguments.items():
        if isinstance(val, str) and val.startswith("$") and val[1:] in captured:
            resolved[key] = captured[val[1:]]
        else:
            resolved[key] = val
    return resolved


def run_sweep(
    *,
    server_argv: list[str],
    scratch_dir: pathlib.Path,
    expected_tools: int = DEFAULT_EXPECTED_TOOLS,
    min_desc_len: int = MIN_DESC_LEN,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run the full 107-tool MCP sandbox sweep and return the structured report."""
    scratch_dir.mkdir(parents=True, exist_ok=True)
    tmp_sub = scratch_dir / "tmp"
    data_sub = scratch_dir / "data"
    tmp_sub.mkdir(parents=True, exist_ok=True)
    data_sub.mkdir(parents=True, exist_ok=True)

    child_env = dict(os.environ)
    child_env.update(
        {
            "AI_MEMORY_NO_CONFIG": "1",
            "AI_MEMORY_DATA_DIR": str(data_sub),
            "AI_MEMORY_TOOL_PROFILE": "full",
            "AI_MEMORY_EMBED_OFFLINE": "1",
            "TMPDIR": str(tmp_sub),
        }
    )

    violations: list[str] = []
    tools: list[dict[str, Any]] = []
    call_results: list[dict[str, Any]] = []
    init_info: dict[str, Any] = {}

    client = _McpStdioClient(server_argv, env=child_env, timeout=timeout)
    try:
        # 1. Initialize handshake.
        t0 = time.monotonic()
        init_resp = client.request(
            "initialize",
            {
                "protocolVersion": DEFAULT_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "ai-memory-rc-sweep", "version": "1.1.0"},
            },
        )
        if "error" in init_resp:
            violations.append(f"initialize_failed: {init_resp['error']}")
        else:
            init_info = init_resp.get("result") or {}
            init_info["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        client.send_notification("notifications/initialized")

        # 2. Full tools/list enumeration (with pagination support).
        cursor: str | None = None
        seen_cursors: set[str] = set()
        while True:
            params = {"cursor": cursor} if cursor is not None else {}
            list_resp = client.request("tools/list", params)
            if "error" in list_resp:
                violations.append(f"tools_list_failed: {list_resp['error']}")
                break
            res = list_resp.get("result") or {}
            batch = res.get("tools")
            if not isinstance(batch, list):
                violations.append("tools_list_invalid: result.tools is not a list")
                break
            tools.extend(batch)
            next_cursor = res.get("nextCursor")
            if not next_cursor:
                break
            if next_cursor in seen_cursors:
                violations.append(f"tools_list_cursor_loop: {next_cursor}")
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        violations.extend(
            validate_tools_catalog(
                tools, expected_tools=expected_tools, min_desc_len=min_desc_len
            )
        )

        # 3. Exercise core, continuity, and governance tools.
        advertised_names = {t.get("name") for t in tools if isinstance(t, dict)}
        captured_ids: dict[str, str] = {"id1": "mock-sweep-id-1", "id2": "mock-sweep-id-2"}
        for spec in SWEEP_TOOL_CALLS:
            tool_name = spec["name"]
            family = spec["family"]
            if tool_name not in advertised_names:
                violations.append(f"required_sweep_tool_missing ({family}): {tool_name}")
                call_results.append(
                    {"family": family, "tool": tool_name, "status": "FAIL", "reason": "missing_from_tools_list"}
                )
                continue
            call_args = _resolve_sweep_args(spec["arguments"], captured_ids)
            call_t0 = time.monotonic()
            resp = client.request(
                "tools/call",
                {"name": tool_name, "arguments": call_args},
            )
            elapsed_ms = round((time.monotonic() - call_t0) * 1000.0, 2)
            if "error" in resp:
                violations.append(f"tool_call_rpc_error ({family}/{tool_name}): {resp['error']}")
                call_results.append(
                    {
                        "family": family,
                        "tool": tool_name,
                        "status": "FAIL",
                        "latency_ms": elapsed_ms,
                        "reason": f"rpc_error: {resp['error']}",
                    }
                )
                continue
            result_obj = resp.get("result") or {}
            if result_obj.get("isError") is True:
                violations.append(f"tool_call_is_error ({family}/{tool_name})")
                call_results.append(
                    {
                        "family": family,
                        "tool": tool_name,
                        "status": "FAIL",
                        "latency_ms": elapsed_ms,
                        "reason": "result.isError=true",
                    }
                )
            else:
                capture_key = spec.get("capture_id")
                if isinstance(capture_key, str):
                    extracted = _extract_stored_id(result_obj)
                    if extracted is not None:
                        captured_ids[capture_key] = extracted
                call_results.append(
                    {
                        "family": family,
                        "tool": tool_name,
                        "status": "PASS",
                        "latency_ms": elapsed_ms,
                    }
                )
    except SweepError as exc:
        violations.append(f"sweep_runtime_error: {exc}")
    finally:
        client.close()

    return {
        "issue": "#10845",
        "status": "PASS" if not violations else "FAIL",
        "expected_tools": expected_tools,
        "observed_tools": len(tools),
        "initialize": {
            "protocolVersion": init_info.get("protocolVersion"),
            "serverInfo": init_info.get("serverInfo"),
            "latency_ms": init_info.get("latency_ms"),
        },
        "exercised_tools": call_results,
        "violations": violations,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise deterministic Markdown RC gate report."""
    lines = [
        "# MCP Sandbox Sweep RC Gate Report (`#10845`)",
        "",
        f"- **Status:** `{report['status']}`",
        f"- **Advertised Tools:** `{report['observed_tools']}` / `{report['expected_tools']}` expected",
        f"- **Protocol Version:** `{report['initialize'].get('protocolVersion')}`",
        "",
        "## Exercised Tool Families (Core / Continuity / Governance)",
        "",
        "| Family | Tool | Status | Latency (ms) |",
        "|---|---|---|---:|",
    ]
    for row in report.get("exercised_tools", []):
        lines.append(
            f"| `{row['family']}` | `{row['tool']}` | `{row['status']}` | {row.get('latency_ms', '-')} |"
        )
    if report.get("violations"):
        lines.extend(["", "## Violations", ""])
        for v in report["violations"]:
            lines.append(f"- {v}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Automated 107-tool live MCP sandbox sweep RC gate (#10845)."
    )
    parser.add_argument(
        "--bin",
        dest="binary",
        type=pathlib.Path,
        required=True,
        help="Path to the ai-memory binary (or test server executable).",
    )
    parser.add_argument(
        "--scratch-dir",
        type=pathlib.Path,
        required=True,
        help="Disk-backed scratch directory for isolated DB & reports (never under /tmp).",
    )
    parser.add_argument(
        "--server-arg",
        action="append",
        default=None,
        help="Override default argv passed after --bin (repeatable; defaults to: mcp --profile full --db <scratch>/sweep.db).",
    )
    parser.add_argument(
        "--expected-tools",
        type=int,
        default=DEFAULT_EXPECTED_TOOLS,
        help=f"Expected tools/list count (default: {DEFAULT_EXPECTED_TOOLS}).",
    )
    parser.add_argument(
        "--min-desc-len",
        type=int,
        default=MIN_DESC_LEN,
        help=f"Minimum non-chopped tool description length (default: {MIN_DESC_LEN}).",
    )
    parser.add_argument(
        "--report-json",
        type=pathlib.Path,
        default=None,
        help="Output path for JSON report (default: <scratch-dir>/mcp-sandbox-sweep.json).",
    )
    parser.add_argument(
        "--report-md",
        type=pathlib.Path,
        default=None,
        help="Output path for Markdown report (default: <scratch-dir>/mcp-sandbox-sweep.md).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-RPC timeout in seconds (default: 30.0).",
    )
    args = parser.parse_args(argv)

    for label, path in (
        ("--scratch-dir", args.scratch_dir),
        ("--report-json", args.report_json),
        ("--report-md", args.report_md),
    ):
        if path is not None:
            tmp_err = _reject_tmp_path(path, label)
            if tmp_err is not None:
                wa.err(f"mcp_sandbox_sweep: {tmp_err}")
                return 1

    if not args.binary.is_file():
        wa.err(f"mcp_sandbox_sweep: binary not found: {args.binary}")
        return 1

    if args.server_arg is not None:
        server_argv = [str(args.binary), *args.server_arg]
    else:
        db_path = args.scratch_dir / "data" / "sweep.db"
        server_argv = [
            str(args.binary),
            "mcp",
            "--profile",
            "full",
            "--db",
            str(db_path),
        ]

    report = run_sweep(
        server_argv=server_argv,
        scratch_dir=args.scratch_dir,
        expected_tools=args.expected_tools,
        min_desc_len=args.min_desc_len,
        timeout=args.timeout,
    )

    report_json_path = args.report_json or (args.scratch_dir / "mcp-sandbox-sweep.json")
    report_md_path = args.report_md or (args.scratch_dir / "mcp-sandbox-sweep.md")
    report_json_path.parent.mkdir(parents=True, exist_ok=True)
    report_md_path.parent.mkdir(parents=True, exist_ok=True)
    report_json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_text = render_markdown_report(report)
    report_md_path.write_text(md_text, encoding="utf-8")

    wa.out(
        f"mcp_sandbox_sweep: {report['status']} "
        f"(tools={report['observed_tools']}/{report['expected_tools']}, "
        f"exercised={len(report['exercised_tools'])}, "
        f"violations={len(report['violations'])})"
    )
    if report["status"] != "PASS":
        for v in report["violations"]:
            wa.err(f"mcp_sandbox_sweep FAIL: {v}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
