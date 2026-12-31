#!/usr/bin/env python3
"""PreCompact harness hook for lossless chat-compaction anchor continuity (#10842).

Reads a bounded JSON hook payload from stdin (Claude Code / Antigravity / OpenClaw
PreCompact contract), resolves active session/namespace context without touching
any `/tmp` or `tmpfs` path, and emits a structured JSON hook directive instructing
the agent to persist a signed `compaction_snapshot` via `memory_checkpoint_create`
and verify continuity fail-closed on resume via `memory_session_start`.

Exit codes:
  0 — directive emitted cleanly
  2 — invalid CLI arguments or malformed oversized stdin payload
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
from typing import Any


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


WA_PROG = "pre_compact_anchor"
WA_RELATIVE_PATH = "../ci/workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 3
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=pre_compact_anchor refused::pre_compact_anchor: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

MAX_STDIN_BYTES = 256 * 1024
DEFAULT_NAMESPACE = "global"
DEFAULT_SESSION_ID = "unknown-session"
ENV_AI_MEMORY_BIN = "AI_MEMORY_BIN"
ENV_AI_MEMORY_DB = "AI_MEMORY_DB"
ENV_AI_MEMORY_NAMESPACE = "AI_MEMORY_NAMESPACE"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emit PreCompact lossless compaction-anchor directive (#10842)."
    )
    parser.add_argument(
        "--namespace",
        default=None,
        help="Override target memory namespace (defaults to payload or AI_MEMORY_NAMESPACE).",
    )
    parser.add_argument(
        "--session-id",
        default=None,
        help="Override session identifier (defaults to hook stdin payload).",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Optional SQLite DB path for read-only availability verification.",
    )
    return parser.parse_args(argv)


def read_bounded_stdin(stream: Any = None) -> dict[str, Any]:
    src = sys.stdin if stream is None else stream
    if src is sys.stdin and src.isatty():
        return {}
    raw = src.read(MAX_STDIN_BYTES + 1)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    if len(raw.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ValueError(f"stdin payload exceeds {MAX_STDIN_BYTES} byte limit")
    stripped = raw.strip()
    if not stripped:
        return {}
    parsed = json.loads(stripped)
    if not isinstance(parsed, dict):
        raise ValueError("hook stdin payload must be a JSON object")
    return parsed


def sanitize_token(raw: Any, fallback: str, max_len: int = 128) -> str:
    if not isinstance(raw, str):
        return fallback
    cleaned = "".join(ch for ch in raw.strip() if ch.isprintable() and ch not in "\r\n\t")
    if not cleaned:
        return fallback
    return cleaned[:max_len]


def resolve_ai_memory_binary() -> str | None:
    override = os.environ.get(ENV_AI_MEMORY_BIN, "").strip()
    if override:
        candidate = pathlib.Path(override)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return None
    return shutil.which("ai-memory")


def probe_binary_version(binary: str) -> str | None:
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    line = proc.stdout.strip().splitlines()
    return line[0].strip() if line else None


def build_pre_compact_directive(
    session_id: str,
    namespace: str,
    binary: str | None,
    version: str | None,
    db_path: str | None,
) -> dict[str, Any]:
    instruction = (
        f"PRE-COMPACTION ANCHOR PROTOCOL (#10842) for session '{session_id}' "
        f"(namespace='{namespace}'): "
        "1) Before window compression, call `memory_checkpoint_create` with "
        "`compaction_snapshot` populated with exact_ids, paths, decisions, approvals, "
        "active_limits, and open_obligations. "
        "2) Copy the returned `compaction_anchor_ref` verbatim into the compaction summary. "
        "3) On resume, call `memory_session_start(restore_anchor_id=\"<anchor_id>\")` and "
        "fail closed if `compaction_restore.fail_closed == true`."
    )
    return {
        "hookEventName": "PreCompact",
        "protocol": "ai-memory/compaction-anchor/v1",
        "session_id": session_id,
        "namespace": namespace,
        "ai_memory_bin": binary,
        "ai_memory_version": version,
        "db_path": db_path,
        "additionalContext": instruction,
    }


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        payload = read_bounded_stdin()
    except (ValueError, json.JSONDecodeError) as exc:
        wa.err(f"pre_compact_anchor: invalid stdin payload: {exc}")
        return 2

    session_id = sanitize_token(
        args.session_id or payload.get("session_id") or payload.get("conversation_id"),
        DEFAULT_SESSION_ID,
    )
    namespace = sanitize_token(
        args.namespace or payload.get("namespace") or os.environ.get(ENV_AI_MEMORY_NAMESPACE),
        DEFAULT_NAMESPACE,
    )
    db_raw = args.db or payload.get("db") or os.environ.get(ENV_AI_MEMORY_DB)
    db_path = sanitize_token(db_raw, "", max_len=512) or None

    binary = resolve_ai_memory_binary()
    version = probe_binary_version(binary) if binary else None
    directive = build_pre_compact_directive(
        session_id=session_id,
        namespace=namespace,
        binary=binary,
        version=version,
        db_path=db_path,
    )
    wa.out(json.dumps(directive, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
