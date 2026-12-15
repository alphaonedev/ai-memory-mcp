#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Official DolphinBench (dolphinbench.ai/run/) Adapter for ai-memory v1.0.0 GA (#10728).

Implements `AiMemoryDolphinBenchHarness` conforming to `mem0ai/dolphinbench`'s
`docs/DRIVER_CONTRACT.md` & `examples/harness_template.py` 5-method contract:
  1. `__init__(self, options, work_dir)` — pure local init (zero LLM/DB/secret reads).
  2. `identity(self) -> dict` — local-only, secret-free, home-path-free provenance dict.
  3. `run_interaction(self, request)` / `async run_agent(self, request, tools, call_app)`
     — isolated per-persona ai-memory store, strict phase separation (`ingestion` writable,
     `tests` verified read-only against frozen checkpoint), append-only durable cost ledger.
  4. `freeze(self, persona) -> dict` — quiesce, hot backup, SHA-256 + `verify-audit-trail`,
     sanitized `checkpoint.json`.
  5. `verify_checkpoint(self, persona, checkpoint) -> None` — fail-closed SHA-256 and
     audit-chain verification.
  6. `total_cost_usd(self, phase) -> float` — durable JSONL ledger reader, fail-closed on
     missing/empty/unpriced records (never silently returns 0.0, never re-runs the agent).

Pure Python 3.12+ standard library only; zero `/tmp` or tmpfs writes.
"""

from __future__ import annotations

import argparse
import asyncio
import atexit
import dataclasses
import http.client
import inspect
import json
import math
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.parse
import uuid
import weakref
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

try:
    from harness.adapter import InteractionRecord as _UpstreamInteractionRecord  # type: ignore[import-not-found]
except Exception:
    _UpstreamInteractionRecord = None

ADAPTER_NAME = "ai-memory-dolphinbench"
ADAPTER_VERSION = "1.0.0-ga-r1"
DEFAULT_MODEL_ID = "openai/gpt-4o-mini"
DEFAULT_ENDPOINT_URL = "https://openrouter.ai/api/v1/chat/completions"
DEFAULT_TEMPERATURE = 0.0
DEFAULT_MAX_TOOL_ROUNDS = 12
DEFAULT_LLM_TIMEOUT_SECS = 120.0
CLI_TIMEOUT_SECS = 60.0

VALID_PHASES = frozenset({"ingestion", "tests"})
SAFE_PERSONA_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
SAFE_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
ALLOWED_LINK_RELATIONS = frozenset(
    {"related_to", "supersedes", "contradicts", "derived_from", "reflects_on"}
)
WIRE_MESSAGE_KEYS = frozenset({"role", "content", "tool_calls", "tool_call_id", "name"})

MEMORY_WRITE_TOOLS = frozenset({"memory_store", "memory_update", "memory_link"})
MEMORY_READ_TOOLS = frozenset({"memory_recall", "memory_kg_query", "memory_persona"})
ALL_MEMORY_TOOLS = MEMORY_WRITE_TOOLS | MEMORY_READ_TOOLS

DOLPHINBENCH_ENV_PATH_VARS = (
    "DOLPHINBENCH_STATE_PATH",
    "DOLPHINBENCH_LOG_PATH",
    "TMPDIR",
)

# Explicit per-1M-token USD rate table for common pinned evaluation models.
# Unknown models are NEVER silently costed at 0.0; callers must either pass
# explicit `options["token_rates"]` or receive API-reported `usage.cost`.
KNOWN_MODEL_RATES_USD_PER_1M: dict[str, dict[str, float]] = {
    "openai/gpt-4o-mini": {"input_per_1m_usd": 0.15, "output_per_1m_usd": 0.60},
    "gpt-4o-mini": {"input_per_1m_usd": 0.15, "output_per_1m_usd": 0.60},
    "openai/gpt-4.1-mini": {"input_per_1m_usd": 0.40, "output_per_1m_usd": 1.60},
    "gpt-4.1-mini": {"input_per_1m_usd": 0.40, "output_per_1m_usd": 1.60},
    "openai/gpt-4.1-nano": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.40},
    "gpt-4.1-nano": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.40},
    "openai/gpt-5-mini": {"input_per_1m_usd": 0.25, "output_per_1m_usd": 2.00},
    "gpt-5-mini": {"input_per_1m_usd": 0.25, "output_per_1m_usd": 2.00},
    "openai/gpt-5-nano": {"input_per_1m_usd": 0.05, "output_per_1m_usd": 0.40},
    "gpt-5-nano": {"input_per_1m_usd": 0.05, "output_per_1m_usd": 0.40},
    "openai/gpt-5.6-luna": {"input_per_1m_usd": 0.20, "output_per_1m_usd": 1.20},
    "gpt-5.6-luna": {"input_per_1m_usd": 0.20, "output_per_1m_usd": 1.20},
    "openai/gpt-5.6-luna-pro": {"input_per_1m_usd": 0.20, "output_per_1m_usd": 1.20},
    "openai/gpt-6-luna": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.50},
    "gpt-6-luna": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.50},
    "openai/gpt-6-luna-pro": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.50},
    "openai/gpt-4o": {"input_per_1m_usd": 2.50, "output_per_1m_usd": 10.00},
    "gpt-4o": {"input_per_1m_usd": 2.50, "output_per_1m_usd": 10.00},
    "anthropic/claude-sonnet-4": {"input_per_1m_usd": 3.00, "output_per_1m_usd": 15.00},
    "anthropic/claude-3.5-sonnet": {"input_per_1m_usd": 3.00, "output_per_1m_usd": 15.00},
    "google/gemini-2.5-flash": {"input_per_1m_usd": 0.15, "output_per_1m_usd": 0.60},
    "mock/deterministic-v1": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.20},
}

DATE_PREFIX_RE = re.compile(r"^\[([^\]]+)\]\s*")

SYSTEM_PROMPT_INGESTION = (
    "You are an assistant backed by ai-memory. During ingestion, the ai-memory PostTurn "
    "capture hook automatically persists every dated user message verbatim, so focus on "
    "executing any explicitly requested application actions accurately and responding "
    "concisely. Only call memory_store or memory_link if you need to add an explicit "
    "structured relation beyond the user message."
)
SYSTEM_PROMPT_TESTS = (
    "You are an assistant backed by a frozen read-only ai-memory snapshot spanning years "
    "of user history. An initial top-K slice pre-recalled by the ai-memory "
    "UserPromptSubmit hook appears below in chronological order (oldest to newest — when "
    "preferences, plans, policies, URLs, contacts, or facts changed over time, the LATEST "
    "dated entry supersedes earlier ones). IMPORTANT: the pre-recalled slice is only an "
    "initial pass and may omit relevant memories. If ANY required detail (specific shop/"
    "vendor name, exact policy rule, dollar limit, notice period, formatting rule, "
    "recipient/CC requirement, or calendar owner) is NOT explicitly confirmed in the "
    "pre-recalled memories below, you MUST call memory_recall with 1-3 short, focused "
    "keyword queries (2-5 words each, e.g. topic nouns, people, or policies) BEFORE "
    "invoking any application tool or replying. Never guess placeholders or fabricate "
    "policies, and never attempt to mutate memory during the tests phase."
)

EXPORT_SUBMISSION_CMD = (
    "python -m harness.export_submission --release . --check submission-compact.zip"
)


if _UpstreamInteractionRecord is not None:
    InteractionRecord = _UpstreamInteractionRecord
else:

    @dataclasses.dataclass
    class InteractionRecord:  # type: ignore[no-redef]
        """Stdlib fallback structurally matching `harness.adapter.InteractionRecord`."""

        settings: dict[str, Any]
        messages: list[dict[str, Any]]

        def to_dict(self) -> dict[str, Any]:
            return {"settings": self.settings, "messages": self.messages}


def _validate_persona(persona: str) -> str:
    clean = str(persona).strip()
    if not SAFE_PERSONA_RE.match(clean):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"invalid persona identifier: {persona!r}",
        )
    return clean


def _validate_phase(phase: str) -> str:
    clean = str(phase).strip().lower()
    if clean not in VALID_PHASES:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"invalid DolphinBench phase {phase!r}; expected 'ingestion' or 'tests'",
        )
    return clean


def _validate_endpoint_url(url: str) -> tuple[str, str]:
    """Strictly validate an HTTPS endpoint URL: reject http://, userinfo, query, fragment, controls."""
    if not isinstance(url, str) or not url:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "LLM endpoint URL must be a non-empty string"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in " \t\r\n" for ch in url):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "LLM endpoint URL must not contain whitespace or control characters",
        )
    if "?" in url or "#" in url:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"LLM endpoint URL must not contain query parameters or fragments: {common.redact_secrets(url)}",
        )
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"LLM endpoint URL must use https:// with a valid host: {common.redact_secrets(url)}",
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"LLM endpoint URL must not contain embedded credentials: {common.redact_secrets(url)}",
        )
    if parsed.query or parsed.fragment:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"LLM endpoint URL must not contain query or fragment: {common.redact_secrets(url)}",
        )
    return url, parsed.hostname


def _extract_endpoint_host(url: str) -> str:
    """Return ONLY the hostname of a validated HTTPS endpoint URL."""
    _, host = _validate_endpoint_url(url)
    return host


def _validate_entity_id(raw: Any) -> str:
    """Strictly validate persona entity_id against CLI flag injection (CWE-88)."""
    if not isinstance(raw, str) or not raw:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "entity_id must be a non-empty string"
        )
    if raw.startswith("-"):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"entity_id must not start with '-': {raw!r}",
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "entity_id must not contain whitespace or control characters",
        )
    if not SAFE_ENTITY_ID_RE.match(raw):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"entity_id contains disallowed characters: {raw!r}",
        )
    return raw


def _validate_model_id(raw: Any) -> str:
    """Reject empty model identifiers or control/newline characters (CWE-74)."""
    if not isinstance(raw, str) or not raw.strip():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "model identifier must be a non-empty string"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "model identifier must not contain control or newline characters",
        )
    return raw.strip()


def _sanitize_wire_messages(messages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Copy messages keeping only OpenAI wire fields (stripping internal `usage`, etc.)."""
    sanitized: list[dict[str, Any]] = []
    for msg in messages:
        clean = {k: v for k, v in msg.items() if k in WIRE_MESSAGE_KEYS}
        sanitized.append(clean)
    return sanitized


def _parse_bounded_int(
    raw: Any, *, default: int, min_val: int, max_val: int, field_name: str
) -> int:
    """Parse an integer tool argument, rejecting booleans, non-ints, and out-of-range values."""
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{field_name} must be an integer in {min_val}..={max_val}, got {raw!r}",
        )
    if raw < min_val or raw > max_val:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{field_name} out of range {min_val}..={max_val}, got {raw}",
        )
    return raw


def _atexit_close_harness(ref: weakref.ReferenceType[AiMemoryDolphinBenchHarness]) -> None:
    """Best-effort cleanup hook for non-context-manager callers."""
    harness = ref()
    if harness is not None:
        try:
            harness.close()
        except Exception:
            pass


def _req_attr(request: Any, key: str, default: Any = None) -> Any:
    if isinstance(request, Mapping):
        return request.get(key, default)
    return getattr(request, key, default)


def memory_tool_schemas(*, read_only: bool) -> list[dict[str, Any]]:
    """Return OpenAI-compatible function-tool schemas for ai-memory tools."""
    read_schemas: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "memory_recall",
                "description": "Recall relevant memories for the active persona.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "context": {"type": "string", "description": "Search query or context."},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                    "required": ["context"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "memory_kg_query",
                "description": "Traverse multi-hop knowledge-graph links from a memory ID.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source_id": {"type": "string"},
                        "max_depth": {"type": "integer", "minimum": 1, "maximum": 5},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                    "required": ["source_id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "memory_persona",
                "description": "Fetch the persona summary and top traits for the active persona.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "entity_id": {"type": "string"},
                    },
                    "required": [],
                },
            },
        },
    ]
    if read_only:
        return read_schemas

    write_schemas: list[dict[str, Any]] = [
        {
            "type": "function",
            "function": {
                "name": "memory_store",
                "description": "Store a durable memory for the active persona.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "content": {"type": "string"},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "priority": {"type": "integer", "minimum": 1, "maximum": 10},
                    },
                    "required": ["title", "content"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "memory_update",
                "description": "Update an existing memory by ID.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "title": {"type": "string"},
                        "content": {"type": "string"},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "priority": {"type": "integer", "minimum": 1, "maximum": 10},
                    },
                    "required": ["id"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "memory_link",
                "description": "Create a typed knowledge-graph link between two memory IDs.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source_id": {"type": "string"},
                        "target_id": {"type": "string"},
                        "relation": {
                            "type": "string",
                            "enum": sorted(ALLOWED_LINK_RELATIONS),
                        },
                    },
                    "required": ["source_id", "target_id"],
                },
            },
        },
    ]
    return write_schemas + read_schemas


@dataclasses.dataclass(frozen=True)
class LlmTurnResult:
    """Normalized single assistant turn from a live or mock LLM client."""

    content: str | None
    tool_calls: list[dict[str, Any]]
    input_tokens: int
    output_tokens: int
    api_cost_usd: float | None = None


class OpenAICompatibleLlmClient:
    """Stdlib HTTPS OpenAI-compatible / OpenRouter chat-completions client.

    Reads credentials strictly at call time from `OPENROUTER_API_KEY` or
    `OPENAI_API_KEY` (never in `__init__`, never logged, never on argv).
    """

    def __init__(
        self,
        *,
        model_id: str,
        endpoint_url: str = DEFAULT_ENDPOINT_URL,
        temperature: float = DEFAULT_TEMPERATURE,
        timeout_secs: float = DEFAULT_LLM_TIMEOUT_SECS,
    ) -> None:
        clean_url, _ = _validate_endpoint_url(endpoint_url)
        self.model_id = model_id
        self.endpoint_url = clean_url
        self.temperature = temperature
        self.timeout_secs = timeout_secs

    def _resolve_endpoint_and_key(self) -> tuple[str, str]:
        base_override = os.environ.get("OPENAI_BASE_URL", "").strip()
        url = self.endpoint_url
        if base_override and self.endpoint_url == DEFAULT_ENDPOINT_URL:
            clean_base, _ = _validate_endpoint_url(base_override)
            stripped = clean_base.rstrip("/")
            if stripped.endswith("/chat/completions"):
                url = stripped
            else:
                url = stripped + "/chat/completions"
        clean_url, host = _validate_endpoint_url(url)
        host_lower = host.lower()
        openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
        openrouter_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
        if host_lower == "api.openai.com" or host_lower.endswith(".openai.com"):
            api_key = openai_key or openrouter_key
        elif host_lower == "openrouter.ai" or host_lower.endswith(".openrouter.ai"):
            api_key = openrouter_key or openai_key
        else:
            api_key = openrouter_key or openai_key
        if not api_key:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "live LLM call requires OPENROUTER_API_KEY or OPENAI_API_KEY in environment",
            )
        return clean_url, api_key

    def complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LlmTurnResult:
        url, api_key = self._resolve_endpoint_and_key()
        parsed = urllib.parse.urlsplit(url)
        assert parsed.hostname is not None
        path = parsed.path or "/v1/chat/completions"

        payload: dict[str, Any] = {
            "model": self.model_id,
            "messages": _sanitize_wire_messages(messages),
        }
        bare_model = self.model_id.rsplit("/", 1)[-1].lower()
        if not bare_model.startswith(("gpt-5", "gpt-6", "o1", "o3", "o4")):
            payload["temperature"] = self.temperature
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "authorization": f"Bearer {api_key}",
            "content-type": "application/json",
            "accept": "application/json",
        }
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        status = 0
        raw = b""
        last_exc: Exception | None = None
        for attempt in range(4):
            conn = http.client.HTTPSConnection(
                parsed.hostname,
                parsed.port or 443,
                timeout=self.timeout_secs,
                context=ctx,
            )
            try:
                conn.request("POST", path, body=body_bytes, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
                last_exc = None
            except (http.client.HTTPException, OSError) as exc:
                last_exc = exc
                status = 0
            finally:
                conn.close()
            if last_exc is None and status not in (429, 500, 502, 503, 504):
                break
            if attempt < 3:
                time.sleep(2.0 * (2**attempt))

        if last_exc is not None:
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"LLM HTTPS request failed: {common.redact_secrets(str(last_exc))}",
            ) from last_exc

        text = raw.decode("utf-8", errors="replace")
        if not (200 <= status < 300):
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"LLM HTTP {status}: {common.redact_secrets(text[:400])}",
            )
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"LLM returned malformed JSON: {exc}",
            ) from exc

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED, "LLM response contained no choices"
            )
        msg = choices[0].get("message", {})
        usage = data.get("usage")
        if not isinstance(usage, dict):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                "LLM response omitted required usage token counts (fail-closed)",
            )
        in_tok = (
            usage["input_tokens"]
            if usage.get("input_tokens") is not None
            else usage.get("prompt_tokens")
        )
        out_tok = (
            usage["output_tokens"]
            if usage.get("output_tokens") is not None
            else usage.get("completion_tokens")
        )
        if (
            isinstance(in_tok, bool)
            or isinstance(out_tok, bool)
            or not isinstance(in_tok, int)
            or not isinstance(out_tok, int)
            or in_tok < 0
            or out_tok < 0
        ):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"LLM response returned invalid usage tokens: {usage!r}",
            )
        api_cost: float | None = None
        raw_cost = usage.get("cost")
        if raw_cost is not None:
            if (
                isinstance(raw_cost, bool)
                or not isinstance(raw_cost, (int, float))
                or not math.isfinite(float(raw_cost))
                or float(raw_cost) < 0.0
            ):
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"LLM response returned invalid usage cost: {raw_cost!r}",
                )
            api_cost = float(raw_cost)

        raw_tcs = msg.get("tool_calls") or []
        tool_calls = [tc for tc in raw_tcs if isinstance(tc, dict)]
        content = msg.get("content")
        return LlmTurnResult(
            content=str(content) if content is not None else None,
            tool_calls=tool_calls,
            input_tokens=in_tok,
            output_tokens=out_tok,
            api_cost_usd=api_cost,
        )


class DeterministicMockLlmClient:
    """Offline deterministic mock LLM client for $0.00 end-to-end harness testing."""

    def __init__(
        self,
        handler: Callable[[list[dict[str, Any]], list[dict[str, Any]]], LlmTurnResult],
    ) -> None:
        self._handler = handler
        self.calls: int = 0

    def complete(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LlmTurnResult:
        self.calls += 1
        return self._handler(messages, tools)


def compute_turn_cost_usd(
    *,
    model_id: str,
    input_tokens: int,
    output_tokens: int,
    api_cost_usd: float | None,
    rate_table: Mapping[str, Mapping[str, float]],
) -> tuple[float | None, str]:
    """Compute exact USD cost for one LLM turn; never silently default unknown models to 0.0."""
    if (
        isinstance(input_tokens, bool)
        or isinstance(output_tokens, bool)
        or not isinstance(input_tokens, int)
        or not isinstance(output_tokens, int)
        or input_tokens < 0
        or output_tokens < 0
    ):
        raise common.BenchError(
            common.ExitCode.GATE_FAILED,
            f"invalid token counts: input_tokens={input_tokens!r}, output_tokens={output_tokens!r}",
        )
    if api_cost_usd is not None:
        if (
            isinstance(api_cost_usd, bool)
            or not isinstance(api_cost_usd, (int, float))
            or not math.isfinite(float(api_cost_usd))
            or float(api_cost_usd) < 0.0
        ):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED, f"invalid API-reported cost: {api_cost_usd!r}"
            )
        return round(float(api_cost_usd), 8), "api_reported"

    rates = rate_table.get(model_id)
    if isinstance(rates, Mapping):
        in_rate = rates.get("input_per_1m_usd")
        out_rate = rates.get("output_per_1m_usd")
        if (
            not isinstance(in_rate, bool)
            and not isinstance(out_rate, bool)
            and isinstance(in_rate, (int, float))
            and isinstance(out_rate, (int, float))
            and math.isfinite(float(in_rate))
            and math.isfinite(float(out_rate))
            and float(in_rate) >= 0.0
            and float(out_rate) >= 0.0
        ):
            cost = (input_tokens * float(in_rate) + output_tokens * float(out_rate)) / 1_000_000.0
            return round(cost, 8), "rate_table"
    return None, "unrated"


class AiMemoryDolphinBenchHarness:
    """DolphinBench DRIVER_CONTRACT.md adapter backed by real `ai-memory` v1.0.0 GA."""

    def __init__(self, options: Mapping[str, Any] | None, work_dir: Path | str) -> None:
        # Pure local construction: ZERO model calls, ZERO DB calls, ZERO credential reads.
        opts = dict(options or {})
        self.work_dir = common.ensure_disk_backed_path(Path(work_dir))

        # Fail closed if DolphinBench env/option scratch paths point to /tmp or tmpfs.
        for env_key in DOLPHINBENCH_ENV_PATH_VARS:
            raw_val = opts.get(env_key.lower()) or os.environ.get(env_key)
            if raw_val:
                common.ensure_disk_backed_path(Path(str(raw_val)))

        self._binary = str(opts.get("binary") or common.DEFAULT_BINARY_PATH)
        self._backend = common.BackendKind(str(opts.get("backend", "sqlite")).lower())
        self._retrieval_mode = common.RetrievalMode(
            str(opts.get("retrieval_mode", "keyword")).lower()
        )
        self._batman_mode = bool(opts.get("batman_mode", False))
        self._model_id = _validate_model_id(opts.get("model") or DEFAULT_MODEL_ID)
        self._endpoint_url, self._endpoint_host = _validate_endpoint_url(
            str(opts.get("endpoint_url") or DEFAULT_ENDPOINT_URL)
        )
        raw_temp = opts.get("temperature", DEFAULT_TEMPERATURE)
        if (
            isinstance(raw_temp, bool)
            or not isinstance(raw_temp, (int, float))
            or not math.isfinite(float(raw_temp))
        ):
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"temperature must be a finite number, got {raw_temp!r}",
            )
        self._temperature = float(raw_temp)
        raw_rounds = opts.get("max_tool_rounds", DEFAULT_MAX_TOOL_ROUNDS)
        if isinstance(raw_rounds, bool) or not isinstance(raw_rounds, int) or raw_rounds < 1:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"max_tool_rounds must be an integer >= 1, got {raw_rounds!r}",
            )
        self._max_tool_rounds = raw_rounds
        self._post_turn_capture = bool(opts.get("post_turn_capture", True))
        self._recall_first_hook = bool(opts.get("recall_first_hook", True))
        self._secret_screen_mode = str(opts.get("secret_screen_mode", "redact")).strip().lower()
        if self._secret_screen_mode not in ("block", "redact", "off"):
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"invalid secret_screen_mode: {self._secret_screen_mode!r}",
            )
        self._recall_first_limit = _parse_bounded_int(
            opts.get("recall_first_limit"),
            default=25,
            min_val=1,
            max_val=50,
            field_name="recall_first_limit",
        )
        self._recall_first_budget_tokens = _parse_bounded_int(
            opts.get("recall_first_budget_tokens"),
            default=12000,
            min_val=256,
            max_val=32000,
            field_name="recall_first_budget_tokens",
        )

        self._pg_url_file = Path(str(opts["pg_url_file"])) if opts.get("pg_url_file") else None
        if self._pg_url_file is not None:
            common.ensure_disk_backed_path(self._pg_url_file)
        self._pg_ca_cert = str(opts["pg_ca_cert"]) if opts.get("pg_ca_cert") else None

        self._rate_table: dict[str, dict[str, float]] = {
            k: dict(v) for k, v in KNOWN_MODEL_RATES_USD_PER_1M.items()
        }
        custom_rates = opts.get("token_rates")
        if isinstance(custom_rates, Mapping):
            for model_key, rate_map in custom_rates.items():
                if isinstance(rate_map, Mapping):
                    in_r = rate_map.get("input_per_1m_usd")
                    out_r = rate_map.get("output_per_1m_usd")
                    if (
                        isinstance(in_r, bool)
                        or isinstance(out_r, bool)
                        or not isinstance(in_r, (int, float))
                        or not isinstance(out_r, (int, float))
                        or not math.isfinite(float(in_r))
                        or not math.isfinite(float(out_r))
                        or float(in_r) < 0.0
                        or float(out_r) < 0.0
                    ):
                        raise common.BenchError(
                            common.ExitCode.USAGE_ERROR,
                            f"invalid token_rates entry for {model_key!r}: {rate_map!r}",
                        )
                    self._rate_table[str(model_key)] = {
                        "input_per_1m_usd": float(in_r),
                        "output_per_1m_usd": float(out_r),
                    }

        self._llm_client: Any = opts.get("llm_client")
        self._active_daemons: dict[str, common.AiMemoryDaemon] = {}
        self._active_pg_dbs: dict[str, common.EphemeralPostgresDb] = {}
        atexit.register(_atexit_close_harness, weakref.ref(self))

    def _stores_dir(self) -> Path:
        return common.ensure_disk_backed_path(self.work_dir / "stores")

    def _checkpoints_dir(self) -> Path:
        return common.ensure_disk_backed_path(self.work_dir / "checkpoints")

    def _scratch_dir(self) -> Path:
        return common.ensure_disk_backed_path(self.work_dir / "scratch")

    def _persona_db_path(self, persona: str) -> Path:
        p = _validate_persona(persona)
        d = common.ensure_disk_backed_path(self._stores_dir() / p)
        d.mkdir(parents=True, exist_ok=True)
        return d / "memory.db"

    def _checkpoint_dir_for(self, persona: str) -> Path:
        p = _validate_persona(persona)
        return common.ensure_disk_backed_path(self._checkpoints_dir() / p)

    def _ledger_path(self, phase: str) -> Path:
        ph = _validate_phase(phase)
        return common.ensure_disk_backed_path(self.work_dir / f"usage_ledger_{ph}.jsonl")

    def _isolated_cli_env(self, base_dir: Path) -> dict[str, str]:
        tmp_dir = common.ensure_disk_backed_path(base_dir / "tmp")
        state_dir = common.ensure_disk_backed_path(base_dir / "state")
        key_dir = common.ensure_disk_backed_path(base_dir / "keys")
        tmp_dir.mkdir(parents=True, exist_ok=True)
        state_dir.mkdir(parents=True, exist_ok=True)
        key_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(key_dir, 0o700)
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(base_dir),
            "XDG_STATE_HOME": str(state_dir),
            "AI_MEMORY_NO_CONFIG": "1",
            "AI_MEMORY_KEY_DIR": str(key_dir),
            "TMPDIR": str(tmp_dir),
            "DOLPHINBENCH_STATE_PATH": str(state_dir),
            "DOLPHINBENCH_LOG_PATH": str(base_dir / "logs"),
        }

    def identity(self) -> dict[str, Any]:
        """Return local-only, secret-free, home-path-free adapter provenance."""
        binary = common.resolve_binary(self._binary)
        return {
            "adapter_name": ADAPTER_NAME,
            "adapter_version": ADAPTER_VERSION,
            "ai_memory_binary": common.sanitize_binary_path_for_report(binary),
            "ai_memory_version": common._capture_first_line([binary, "--version"]),
            "ai_memory_features": common._read_binary_features(binary),
            "backend": self._backend.value,
            "retrieval_mode": self._retrieval_mode.value,
            "batman_mode": self._batman_mode,
            "post_turn_capture": self._post_turn_capture,
            "recall_first_hook": self._recall_first_hook,
            "model_id": self._model_id,
            "endpoint_host": self._endpoint_host,
            "temperature": self._temperature,
            "python_version": platform.python_version(),
        }

    def _get_llm_client(self) -> Any:
        if self._llm_client is not None:
            return self._llm_client
        return OpenAICompatibleLlmClient(
            model_id=self._model_id,
            endpoint_url=self._endpoint_url,
            temperature=self._temperature,
        )

    def _ensure_ingestion_daemon(self, persona: str) -> common.AiMemoryDaemon:
        p = _validate_persona(persona)
        existing = self._active_daemons.get(p)
        if existing is not None:
            return existing

        scratch = self._scratch_dir()
        scratch.mkdir(parents=True, exist_ok=True)
        binary = common.resolve_binary(self._binary)
        tier = self._retrieval_mode.config_tier()
        enable_reranker = self._retrieval_mode is common.RetrievalMode.HYBRID_RERANK
        security_profile = "asi-hard" if self._batman_mode else None

        if self._backend is common.BackendKind.SQLITE:
            db_path = self._persona_db_path(p)
            daemon = common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                db_path=db_path,
                security_profile=security_profile,
                require_attestation=False,
                extra_env={"AI_MEMORY_SECRET_SCREEN_MODE": self._secret_screen_mode},
            )
            daemon.__enter__()
            self._active_daemons[p] = daemon
            return daemon

        pg_db = common.EphemeralPostgresDb(
            pg_url_file=self._pg_url_file,
            pg_ca_cert=self._pg_ca_cert,
        )
        pg_db.__enter__()
        try:
            daemon = common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                store_url=pg_db.store_url,
                security_profile=security_profile,
                require_attestation=False,
                extra_env={"AI_MEMORY_SECRET_SCREEN_MODE": self._secret_screen_mode},
            )
            daemon.__enter__()
        except BaseException:
            pg_db.__exit__(None, None, None)
            raise
        self._active_pg_dbs[p] = pg_db
        self._active_daemons[p] = daemon
        return daemon

    def close_persona(self, persona: str) -> None:
        """Stop and clean up any active ingestion daemon for `persona`."""
        p = _validate_persona(persona)
        daemon = self._active_daemons.pop(p, None)
        if daemon is not None:
            daemon.__exit__(None, None, None)

    def close(self) -> None:
        """Stop all active daemons and drop any ephemeral Postgres databases."""
        for persona in list(self._active_daemons.keys()):
            try:
                self.close_persona(persona)
            except Exception:
                pass
        for persona in list(self._active_pg_dbs.keys()):
            pg_db = self._active_pg_dbs.pop(persona, None)
            if pg_db is not None:
                try:
                    pg_db.__exit__(None, None, None)
                except Exception:
                    pass

    def __enter__(self) -> AiMemoryDolphinBenchHarness:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _run_verify_audit_trail(
        self,
        *,
        db_path: Path | None = None,
        store_url: str | None = None,
        work_base: Path,
    ) -> dict[str, Any]:
        """Run `ai-memory verify-audit-trail --json` (using 0600 URL file for Postgres)."""
        binary = common.resolve_binary(self._binary)
        env = self._isolated_cli_env(work_base)
        cmd = [binary, "verify-audit-trail", "--json"]
        url_file: Path | None = None
        if db_path is not None:
            cmd.extend(["--db", str(db_path)])
        elif store_url is not None:
            url_file = common._write_secret_file_0600(
                Path(env["AI_MEMORY_KEY_DIR"]) / "verify_store.url",
                store_url + "\n",
            )
            env["AI_MEMORY_STORE_URL_FILE"] = str(url_file)
        else:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "verify-audit-trail requires db_path or store_url",
            )
        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=CLI_TIMEOUT_SECS,
                check=False,
            )
        finally:
            if url_file is not None and url_file.exists():
                url_file.unlink()

        parsed: dict[str, Any] = {}
        for line in reversed(proc.stdout.splitlines()):
            s = line.strip()
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        parsed = obj
                except json.JSONDecodeError:
                    pass
                break
        return {
            "returncode": proc.returncode,
            "ok": proc.returncode == 0,
            "detail": common.redact_secrets(proc.stderr.strip()[:300]) if proc.returncode != 0 else "",
            "report": parsed,
        }

    def freeze(self, persona: str) -> dict[str, Any]:
        """Quiesce persona store, snapshot via `ai-memory backup`, hash, and audit-verify."""
        p = _validate_persona(persona)
        self.close_persona(p)

        cp_dir = self._checkpoint_dir_for(p)
        cp_dir.mkdir(parents=True, exist_ok=True)
        binary = common.resolve_binary(self._binary)

        if self._backend is common.BackendKind.SQLITE:
            db_path = self._persona_db_path(p)
            if not db_path.is_file():
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"cannot freeze persona {p!r}: database file does not exist",
                )
            backup_scratch = common.ensure_disk_backed_path(self._scratch_dir() / f"freeze-{p}-{uuid.uuid4().hex[:8]}")
            backup_scratch.mkdir(parents=True, exist_ok=True)
            try:
                env = self._isolated_cli_env(backup_scratch)
                raw_backup_dir = common.ensure_disk_backed_path(backup_scratch / "backups")
                raw_backup_dir.mkdir(parents=True, exist_ok=True)
                proc = subprocess.run(
                    [binary, "--db", str(db_path), "backup", "--to", str(raw_backup_dir), "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=CLI_TIMEOUT_SECS,
                    check=False,
                )
                if proc.returncode != 0:
                    raise common.BenchError(
                        common.ExitCode.EXEC_FAILED,
                        f"ai-memory backup failed during freeze({p!r}) (rc={proc.returncode}): "
                        f"{common.redact_secrets(proc.stderr.strip())}",
                    )
                snapshots = sorted(raw_backup_dir.glob("*.db"))
                if not snapshots:
                    raise common.BenchError(
                        common.ExitCode.EXEC_FAILED,
                        f"ai-memory backup produced no .db snapshot during freeze({p!r})",
                    )
                snapshot_name = f"{p}-frozen.db"
                target_snapshot = common.ensure_disk_backed_path(cp_dir / snapshot_name)
                shutil.copy2(snapshots[-1], target_snapshot)

                # Verify audit trail on a throwaway copy so SQLite never mutates target_snapshot.
                verify_copy = common.ensure_disk_backed_path(backup_scratch / "verify_copy.db")
                shutil.copy2(target_snapshot, verify_copy)
                verify_res = self._run_verify_audit_trail(
                    db_path=verify_copy, work_base=backup_scratch
                )
                if not verify_res["ok"]:
                    raise common.BenchError(
                        common.ExitCode.GATE_FAILED,
                        f"ai-memory verify-audit-trail failed during freeze({p!r}): "
                        f"{verify_res['detail']}",
                    )
                snapshot_sha256 = common.sha256_file(target_snapshot)
            finally:
                common.safe_rmtree_under_scratch(backup_scratch, self._scratch_dir())

            checkpoint: dict[str, Any] = {
                "schema_version": common.SCHEMA_VERSION,
                "persona": p,
                "backend": self._backend.value,
                "frozen_at_utc": common.utc_now_iso(),
                "snapshot_filename": snapshot_name,
                "checkpoint_relpath": f"checkpoints/{p}/{snapshot_name}",
                "snapshot_bytes": target_snapshot.stat().st_size,
                "snapshot_sha256": snapshot_sha256,
                "audit_verify_ok": True,
                "audit_verify_rc": verify_res["returncode"],
            }
        else:
            pg_db = self._active_pg_dbs.get(p)
            if pg_db is None or not pg_db.store_url or not pg_db.db_name:
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"cannot freeze Postgres persona {p!r}: no active ephemeral database",
                )
            pg_scratch = common.ensure_disk_backed_path(self._scratch_dir() / f"freeze-pg-{p}-{uuid.uuid4().hex[:8]}")
            pg_scratch.mkdir(parents=True, exist_ok=True)
            try:
                verify_res = self._run_verify_audit_trail(
                    store_url=pg_db.store_url, work_base=pg_scratch
                )
                if not verify_res["ok"]:
                    raise common.BenchError(
                        common.ExitCode.GATE_FAILED,
                        f"ai-memory verify-audit-trail failed for PG persona {p!r}: "
                        f"{verify_res['detail']}",
                    )
                snapshot_name = f"{p}-frozen.pgdump"
                target_snapshot = common.ensure_disk_backed_path(cp_dir / snapshot_name)
                pg_env = common.psql_env_from_url(pg_db.store_url, self._pg_ca_cert)
                dump_proc = subprocess.run(
                    ["pg_dump", "-Fc", "-f", str(target_snapshot), pg_db.db_name],
                    env=pg_env,
                    capture_output=True,
                    text=True,
                    timeout=CLI_TIMEOUT_SECS,
                    check=False,
                )
                if dump_proc.returncode != 0:
                    raise common.BenchError(
                        common.ExitCode.EXEC_FAILED,
                        f"pg_dump failed during freeze({p!r}): "
                        f"{common.redact_secrets(dump_proc.stderr.strip())}",
                    )
                snapshot_sha256 = common.sha256_file(target_snapshot)
            finally:
                common.safe_rmtree_under_scratch(pg_scratch, self._scratch_dir())

            checkpoint = {
                "schema_version": common.SCHEMA_VERSION,
                "persona": p,
                "backend": self._backend.value,
                "frozen_at_utc": common.utc_now_iso(),
                "snapshot_filename": snapshot_name,
                "checkpoint_relpath": f"checkpoints/{p}/{snapshot_name}",
                "snapshot_bytes": target_snapshot.stat().st_size,
                "snapshot_sha256": snapshot_sha256,
                "audit_verify_ok": True,
                "audit_verify_rc": verify_res["returncode"],
            }

        common.write_json_report(cp_dir / "checkpoint.json", checkpoint)
        return checkpoint

    def _load_checkpoint_file(self, persona: str) -> dict[str, Any]:
        p = _validate_persona(persona)
        cp_file = self._checkpoint_dir_for(p) / "checkpoint.json"
        if not cp_file.is_file():
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"frozen checkpoint missing for persona {p!r}: expected checkpoint.json",
            )
        try:
            data = json.loads(cp_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"corrupt checkpoint.json for persona {p!r}: {exc}",
            ) from exc
        if not isinstance(data, dict):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"invalid checkpoint.json object for persona {p!r}",
            )
        return data

    def verify_checkpoint(self, persona: str, checkpoint: Mapping[str, Any]) -> None:
        """Fail closed if frozen snapshot is missing, empty, tampered, or fails audit check."""
        p = _validate_persona(persona)
        if not isinstance(checkpoint, Mapping):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED, f"checkpoint for {p!r} must be a mapping"
            )
        if checkpoint.get("persona") != p:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint persona mismatch: expected {p!r}, got {checkpoint.get('persona')!r}",
            )
        if checkpoint.get("backend") != self._backend.value:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint backend mismatch: expected {self._backend.value!r}, "
                f"got {checkpoint.get('backend')!r}",
            )
        filename = checkpoint.get("snapshot_filename")
        expected_sha = checkpoint.get("snapshot_sha256")
        if not isinstance(filename, str) or not SAFE_BASENAME_RE.match(filename):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"invalid checkpoint snapshot_filename: {filename!r}",
            )
        if not isinstance(expected_sha, str) or not common.SHA256_HEX_RE.match(
            expected_sha.strip()
        ):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint has missing or malformed snapshot_sha256 for persona {p!r}: "
                f"{expected_sha!r}",
            )

        cp_dir = self._checkpoint_dir_for(p).resolve()
        snapshot_path = common.ensure_disk_backed_path(cp_dir / filename)
        if snapshot_path.is_symlink():
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"refusing symlink checkpoint snapshot: {filename}",
            )
        if not snapshot_path.is_file():
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint snapshot missing for persona {p!r}: {filename}",
            )
        if snapshot_path.stat().st_size <= 0:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint snapshot is empty for persona {p!r}: {filename}",
            )
        if cp_dir not in snapshot_path.resolve().parents:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint snapshot escapes checkpoint directory: {filename}",
            )

        # Fail-closed SHA-256 verification (raises ExitCode.GATE_FAILED on mismatch).
        common.verify_dataset_sha256(snapshot_path, expected_sha.strip())

        if self._backend is common.BackendKind.SQLITE:
            verify_scratch = common.ensure_disk_backed_path(
                self._scratch_dir() / f"verify-{p}-{uuid.uuid4().hex[:8]}"
            )
            verify_scratch.mkdir(parents=True, exist_ok=True)
            try:
                verify_copy = common.ensure_disk_backed_path(verify_scratch / "verify_copy.db")
                shutil.copy2(snapshot_path, verify_copy)
                res = self._run_verify_audit_trail(
                    db_path=verify_copy, work_base=verify_scratch
                )
                if not res["ok"]:
                    raise common.BenchError(
                        common.ExitCode.GATE_FAILED,
                        f"checkpoint audit-trail verification failed for {p!r}: {res['detail']}",
                    )
            finally:
                common.safe_rmtree_under_scratch(verify_scratch, self._scratch_dir())

    def _append_usage_ledger(
        self,
        *,
        phase: str,
        persona: str,
        task_id: str,
        turn_index: int,
        input_tokens: int,
        output_tokens: int,
        llm_cost_usd: float | None,
        rate_source: str,
    ) -> None:
        ledger = self._ledger_path(phase)
        ledger.parent.mkdir(parents=True, exist_ok=True)
        memory_service_llm_cost = 0.0
        total_turn = (
            round(llm_cost_usd + memory_service_llm_cost, 8)
            if llm_cost_usd is not None
            else None
        )
        record = {
            "ts_utc": common.utc_now_iso(),
            "phase": phase,
            "persona": persona,
            "task_id": task_id,
            "turn_index": turn_index,
            "model_id": self._model_id,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "llm_cost_usd": llm_cost_usd,
            "memory_service_llm_cost_usd": memory_service_llm_cost,
            "total_turn_cost_usd": total_turn,
            "rate_source": rate_source,
        }
        line = json.dumps(record, sort_keys=True) + "\n"
        with ledger.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())

    def total_cost_usd(self, phase: str) -> float:
        """Sum exact USD cost from durable `<work_dir>/usage_ledger_<phase>.jsonl`.

        Fail-closed per DRIVER_CONTRACT.md: raises BenchError(ExitCode.GATE_FAILED)
        if the ledger is missing, empty, corrupt, or contains any unpriced turn.
        """
        ph = _validate_phase(phase)
        ledger = self._ledger_path(ph)
        if not ledger.is_file():
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"cost ledger missing for phase {ph!r}: {ledger.name} (refusing 0.0 fallback)",
            )
        raw_lines = [
            ln.strip() for ln in ledger.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        if not raw_lines:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"cost ledger is empty for phase {ph!r}: {ledger.name} (refusing 0.0 fallback)",
            )
        total = 0.0
        for idx, raw in enumerate(raw_lines, start=1):
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"malformed JSON in {ledger.name}:{idx}: {exc}",
                ) from exc
            if not isinstance(rec, dict):
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"non-object record in {ledger.name}:{idx}",
                )
            if rec.get("rate_source") == "unrated":
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"unrated LLM turn in {ledger.name}:{idx} for model {rec.get('model_id')!r} "
                    "(configure explicit token_rates or API cost reporting)",
                )
            turn_cost = rec.get("total_turn_cost_usd")
            if (
                not isinstance(turn_cost, (int, float))
                or isinstance(turn_cost, bool)
                or not math.isfinite(float(turn_cost))
                or float(turn_cost) < 0.0
            ):
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"missing or invalid total_turn_cost_usd in {ledger.name}:{idx}: {turn_cost!r}",
                )
            total += float(turn_cost)
        return round(total, 8)

    def _execute_memory_tool(
        self,
        *,
        name: str,
        arguments: dict[str, Any],
        client: common.AiMemoryHttpClient,
        persona: str,
        phase: str,
        db_path_for_persona_cli: Path | None,
    ) -> dict[str, Any]:
        """Dispatch one `memory_*` tool call with strict read-only enforcement in `tests`."""
        ns = f"dolphinbench_{persona}"
        if phase == "tests" and name not in MEMORY_READ_TOOLS:
            return {
                "refused": True,
                "error": "READ_ONLY_TESTS_PHASE",
                "detail": f"tool {name!r} is blocked during read-only 'tests' phase",
            }

        try:
            match name:
                case "memory_store":
                    title = str(arguments.get("title", "")).strip()
                    content = str(arguments.get("content", "")).strip()
                    if not title or not content:
                        return {"error": "memory_store requires non-empty title and content"}
                    tags = arguments.get("tags")
                    clean_tags = [str(t) for t in tags] if isinstance(tags, list) else []
                    if f"persona:{persona}" not in clean_tags:
                        clean_tags.append(f"persona:{persona}")
                    priority = _parse_bounded_int(
                        arguments.get("priority"),
                        default=5,
                        min_val=1,
                        max_val=10,
                        field_name="priority",
                    )
                    return client.store(
                        title=title,
                        content=content,
                        namespace=ns,
                        tags=clean_tags,
                        priority=priority,
                        force=True,
                    )
                case "memory_update":
                    mid = str(arguments.get("id", "")).strip()
                    if not mid:
                        return {"error": "memory_update requires non-empty id"}
                    raw_prio = arguments.get("priority")
                    priority = (
                        _parse_bounded_int(
                            raw_prio,
                            default=5,
                            min_val=1,
                            max_val=10,
                            field_name="priority",
                        )
                        if raw_prio is not None
                        else None
                    )
                    return client.update(
                        mid,
                        title=arguments.get("title"),
                        content=arguments.get("content"),
                        tags=arguments.get("tags"),
                        priority=priority,
                    )
                case "memory_link":
                    src = str(arguments.get("source_id", "")).strip()
                    tgt = str(arguments.get("target_id", "")).strip()
                    if not src or not tgt:
                        return {"error": "memory_link requires non-empty source_id and target_id"}
                    rel = str(arguments.get("relation", "related_to")).strip()
                    if rel not in ALLOWED_LINK_RELATIONS:
                        return {"error": f"invalid link relation: {rel!r}"}
                    return client.link(src, tgt, relation=rel)
                case "memory_recall":
                    context = str(arguments.get("context") or arguments.get("query") or "").strip()
                    if not context:
                        return {"error": "memory_recall requires non-empty context"}
                    limit = _parse_bounded_int(
                        arguments.get("limit"),
                        default=15,
                        min_val=1,
                        max_val=50,
                        field_name="limit",
                    )
                    recalled = client.recall(
                        context, namespace=ns, limit=limit, budget_tokens=8000
                    )
                    if isinstance(recalled, dict) and isinstance(recalled.get("memories"), list):
                        recalled = dict(recalled)
                        recalled["memories"] = sorted(
                            recalled["memories"], key=self._memory_date_sort_key
                        )
                    return recalled
                case "memory_kg_query":
                    src = str(arguments.get("source_id", "")).strip()
                    if not src:
                        return {"error": "memory_kg_query requires non-empty source_id"}
                    max_depth = _parse_bounded_int(
                        arguments.get("max_depth"),
                        default=3,
                        min_val=1,
                        max_val=5,
                        field_name="max_depth",
                    )
                    limit = _parse_bounded_int(
                        arguments.get("limit"),
                        default=20,
                        min_val=1,
                        max_val=50,
                        field_name="limit",
                    )
                    return client.kg_query(
                        src,
                        max_depth=max_depth,
                        namespace=ns,
                        limit=limit,
                    )
                case "memory_persona":
                    raw_entity = (
                        persona if arguments.get("entity_id") is None else arguments.get("entity_id")
                    )
                    try:
                        entity_id = _validate_entity_id(raw_entity)
                    except common.BenchError as exc:
                        return {
                            "error": "INVALID_ENTITY_ID",
                            "detail": exc.message,
                        }
                    # Attempt CLI persona lookup if SQLite path is available, falling back to recall
                    if db_path_for_persona_cli is not None and db_path_for_persona_cli.is_file():
                        cli_scratch = common.ensure_disk_backed_path(
                            self._scratch_dir() / f"persona-cli-{uuid.uuid4().hex[:8]}"
                        )
                        cli_scratch.mkdir(parents=True, exist_ok=True)
                        try:
                            env = self._isolated_cli_env(cli_scratch)
                            proc = subprocess.run(
                                [
                                    common.resolve_binary(self._binary),
                                    "--db",
                                    str(db_path_for_persona_cli),
                                    "persona",
                                    "--namespace",
                                    ns,
                                    "--json",
                                    "--",
                                    entity_id,
                                ],
                                env=env,
                                capture_output=True,
                                text=True,
                                timeout=CLI_TIMEOUT_SECS,
                                check=False,
                            )
                            if proc.returncode == 0 and proc.stdout.strip():
                                for line in reversed(proc.stdout.splitlines()):
                                    s = line.strip()
                                    if s.startswith("{"):
                                        try:
                                            parsed_cli = json.loads(s)
                                        except json.JSONDecodeError as exc:
                                            return {
                                                "error": "INVALID_PERSONA_CLI_JSON",
                                                "detail": f"ai-memory persona returned malformed JSON: {exc}",
                                            }
                                        if not isinstance(parsed_cli, dict):
                                            return {
                                                "error": "INVALID_PERSONA_CLI_JSON",
                                                "detail": "ai-memory persona returned non-object JSON",
                                            }
                                        return parsed_cli
                        finally:
                            common.safe_rmtree_under_scratch(cli_scratch, self._scratch_dir())
                    recalled = client.recall(
                        f"{entity_id} persona preferences traits", namespace=ns, limit=10
                    )
                    return {
                        "entity_id": entity_id,
                        "source": "recall_fallback",
                        "memories": common.extract_recalled_memories(recalled),
                    }
                case _:
                    return {"error": f"unknown memory tool: {name!r}"}
        except common.HttpApiError as exc:
            return {
                "error": "HTTP_API_ERROR",
                "status": exc.status,
                "detail": common.redact_secrets(exc.message),
            }
        except common.BenchError as exc:
            return {
                "error": "TOOL_ERROR",
                "detail": common.redact_secrets(exc.message),
            }

    async def _invoke_call_app(
        self, call_app: Callable[..., Any], name: str, arguments: dict[str, Any]
    ) -> Any:
        result = call_app(name, arguments)
        if inspect.isawaitable(result):
            return await result
        return result

    @staticmethod
    def _extract_date_and_body(request: Any, dated_message: str) -> tuple[str, str]:
        """Extract narrative timestamp and un-prefixed message body from request."""
        narrative = _req_attr(request, "narrative_time")
        raw_msg = _req_attr(request, "message")
        match = DATE_PREFIX_RE.match(dated_message)
        date_str = str(narrative).strip() if narrative else (match.group(1).strip() if match else "")
        if isinstance(raw_msg, str) and raw_msg.strip():
            body = raw_msg.strip()
        elif match:
            body = dated_message[match.end() :].strip()
        else:
            body = dated_message.strip()
        return date_str, body

    @staticmethod
    def _memory_date_sort_key(mem: Mapping[str, Any]) -> str:
        """Sort key placing earlier [YYYY-MM-DD...] memories first and latest memories last."""
        for field in ("title", "content"):
            val = mem.get(field)
            if isinstance(val, str):
                m = DATE_PREFIX_RE.match(val.strip())
                if m:
                    return m.group(1).strip()
        return str(mem.get("created_at") or "")

    def _build_recall_first_context(
        self,
        *,
        client: common.AiMemoryHttpClient,
        persona: str,
        query: str,
    ) -> str:
        """Read-only UserPromptSubmit recall-first hook formatting memories chronologically."""
        ns = f"dolphinbench_{persona}"
        recalled = client.recall(
            query,
            namespace=ns,
            limit=self._recall_first_limit,
            budget_tokens=self._recall_first_budget_tokens,
        )
        items = common.extract_recalled_memories(recalled)
        if not items:
            return ""
        ordered = sorted(items, key=self._memory_date_sort_key)
        lines = [
            "",
            "## Retrieved User Memories (Chronological: Oldest -> Newest)",
        ]
        for idx, mem in enumerate(ordered, start=1):
            title = str(mem.get("title") or f"memory-{idx}").strip()
            content = str(mem.get("content") or "").strip()
            if not content:
                continue
            lines.append(f"{idx}. [{title}] {content}")
        return "\n".join(lines)

    async def run_agent(
        self,
        request: Any,
        tools: Sequence[dict[str, Any]],
        call_app: Callable[[str, dict[str, Any]], Awaitable[Any] | Any],
    ) -> InteractionRecord:
        """Execute one DolphinBench interaction with strict phase isolation and cost accounting."""
        persona = _validate_persona(_req_attr(request, "persona", ""))
        phase = _validate_phase(_req_attr(request, "phase", ""))
        dated_message = _req_attr(request, "dated_message")
        if not isinstance(dated_message, str) or not dated_message:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR, "request.dated_message must be a non-empty string"
            )
        task_id = str(
            _req_attr(request, "task_id")
            or _req_attr(request, "interaction_id")
            or f"{phase}-{persona}-{uuid.uuid4().hex[:8]}"
        )
        date_str, clean_body = self._extract_date_and_body(request, dated_message)

        # Prepare persona store / daemon according to phase isolation rules.
        ephemeral_test_dir: Path | None = None
        ephemeral_test_daemon: common.AiMemoryDaemon | None = None
        verified_checkpoint: dict[str, Any] | None = None
        db_for_cli: Path | None = None
        succeeded = False

        try:
            if phase == "ingestion":
                daemon = self._ensure_ingestion_daemon(persona)
                if self._backend is common.BackendKind.SQLITE:
                    db_for_cli = self._persona_db_path(persona)
            else:
                # CRITICAL DolphinBench rule: verify frozen checkpoint FIRST, never mutate it.
                verified_checkpoint = _req_attr(
                    request, "checkpoint"
                ) or self._load_checkpoint_file(persona)
                self.verify_checkpoint(persona, verified_checkpoint)
                if self._backend is not common.BackendKind.SQLITE:
                    raise common.BenchError(
                        common.ExitCode.EXEC_FAILED,
                        "read-only tests-phase snapshot replay on Postgres requires pg_restore clone support",
                    )
                snapshot_src = (
                    self._checkpoint_dir_for(persona)
                    / str(verified_checkpoint["snapshot_filename"])
                )
                ephemeral_test_dir = common.ensure_disk_backed_path(
                    self._scratch_dir() / f"test-ro-{persona}-{uuid.uuid4().hex[:8]}"
                )
                ephemeral_test_dir.mkdir(parents=True, exist_ok=True)
                ephemeral_db = ephemeral_test_dir / "frozen_copy.db"
                shutil.copy2(snapshot_src, ephemeral_db)
                db_for_cli = ephemeral_db

                ephemeral_test_daemon = common.AiMemoryDaemon(
                    binary=common.resolve_binary(self._binary),
                    scratch_root=self._scratch_dir(),
                    tier=self._retrieval_mode.config_tier(),
                    enable_reranker=(self._retrieval_mode is common.RetrievalMode.HYBRID_RERANK),
                    db_path=ephemeral_db,
                    security_profile="asi-hard" if self._batman_mode else None,
                    require_attestation=False,
                    extra_env={"AI_MEMORY_SECRET_SCREEN_MODE": self._secret_screen_mode},
                )
                ephemeral_test_daemon.__enter__()
                daemon = ephemeral_test_daemon

            system_prompt = SYSTEM_PROMPT_INGESTION if phase == "ingestion" else SYSTEM_PROMPT_TESTS
            combined_tools = list(tools) + memory_tool_schemas(read_only=(phase == "tests"))
            llm = self._get_llm_client()
            write_blocked_count = 0

            with daemon.client(agent_id=f"dolphinbench-{persona}") as mem_client:
                # UserPromptSubmit recall-first hook (strictly read-only during tests phase).
                if phase == "tests" and self._recall_first_hook and clean_body:
                    recalled_block = self._build_recall_first_context(
                        client=mem_client, persona=persona, query=clean_body
                    )
                    if recalled_block:
                        system_prompt = system_prompt + "\n" + recalled_block

                messages: list[dict[str, Any]] = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": dated_message},
                ]
                for turn_idx in range(self._max_tool_rounds):
                    turn: LlmTurnResult = llm.complete(messages=messages, tools=combined_tools)
                    llm_cost, rate_source = compute_turn_cost_usd(
                        model_id=self._model_id,
                        input_tokens=turn.input_tokens,
                        output_tokens=turn.output_tokens,
                        api_cost_usd=turn.api_cost_usd,
                        rate_table=self._rate_table,
                    )
                    self._append_usage_ledger(
                        phase=phase,
                        persona=persona,
                        task_id=task_id,
                        turn_index=turn_idx,
                        input_tokens=turn.input_tokens,
                        output_tokens=turn.output_tokens,
                        llm_cost_usd=llm_cost,
                        rate_source=rate_source,
                    )

                    assistant_content = turn.content
                    if not turn.tool_calls and (
                        assistant_content is None or not str(assistant_content).strip()
                    ):
                        assistant_content = "Noted."
                    assistant_msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": assistant_content,
                        "usage": {
                            "input_tokens": turn.input_tokens,
                            "output_tokens": turn.output_tokens,
                        },
                    }
                    if turn.tool_calls:
                        assistant_msg["tool_calls"] = turn.tool_calls
                    messages.append(assistant_msg)

                    if not turn.tool_calls:
                        break

                    for tc in turn.tool_calls:
                        tc_id = str(tc.get("id") or f"call_{turn_idx}_{uuid.uuid4().hex[:6]}")
                        fn_obj = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                        fn_name = str(fn_obj.get("name") or tc.get("name") or "")
                        raw_args = fn_obj.get("arguments", tc.get("arguments", "{}"))
                        if isinstance(raw_args, str):
                            try:
                                parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                            except json.JSONDecodeError:
                                parsed_args = {"_raw": raw_args}
                        elif isinstance(raw_args, dict):
                            parsed_args = raw_args
                        else:
                            parsed_args = {}

                        if fn_name.startswith("memory_"):
                            tool_out = self._execute_memory_tool(
                                name=fn_name,
                                arguments=parsed_args,
                                client=mem_client,
                                persona=persona,
                                phase=phase,
                                db_path_for_persona_cli=db_for_cli,
                            )
                            if isinstance(tool_out, dict) and tool_out.get("refused") is True:
                                write_blocked_count += 1
                        else:
                            tool_out = await self._invoke_call_app(call_app, fn_name, parsed_args)

                        tool_text = (
                            tool_out
                            if isinstance(tool_out, str)
                            else json.dumps(tool_out, sort_keys=True)
                        )
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc_id,
                                "name": fn_name,
                                "content": tool_text,
                            }
                        )

                # Ensure every interaction ends with a final assistant message without dangling tool_calls
                # even if the agent hit max_tool_rounds on a tool-calling turn.
                if messages[-1].get("role") == "tool":
                    final_turn: LlmTurnResult = llm.complete(messages=messages, tools=[])
                    final_cost, final_rate_source = compute_turn_cost_usd(
                        model_id=self._model_id,
                        input_tokens=final_turn.input_tokens,
                        output_tokens=final_turn.output_tokens,
                        api_cost_usd=final_turn.api_cost_usd,
                        rate_table=self._rate_table,
                    )
                    self._append_usage_ledger(
                        phase=phase,
                        persona=persona,
                        task_id=task_id,
                        turn_index=self._max_tool_rounds,
                        input_tokens=final_turn.input_tokens,
                        output_tokens=final_turn.output_tokens,
                        llm_cost_usd=final_cost,
                        rate_source=final_rate_source,
                    )
                    messages.append(
                        {
                            "role": "assistant",
                            "content": final_turn.content or "Done.",
                            "usage": {
                                "input_tokens": final_turn.input_tokens,
                                "output_tokens": final_turn.output_tokens,
                            },
                        }
                    )

                # PostTurn deterministic capture hook (strictly ingestion-only; NEVER in tests).
                if phase == "ingestion" and self._post_turn_capture:
                    date_prefix = f"[{date_str}] " if date_str else ""
                    capture_tags = [f"persona:{persona}", "hook:post_turn"]
                    if date_str:
                        capture_tags.append(f"date:{date_str[:10]}")
                    try:
                        mem_client.store(
                            title=f"{date_prefix}{persona} session {task_id}",
                            content=dated_message,
                            namespace=f"dolphinbench_{persona}",
                            tags=capture_tags,
                            priority=6,
                            force=True,
                        )
                    except common.HttpApiError as exc:
                        # Idempotent resume: if an earlier interrupted run already persisted
                        # this exact session title before saving the transcript JSON, keep going.
                        if exc.status != 409:
                            raise

            settings = {
                "adapter_name": ADAPTER_NAME,
                "adapter_version": ADAPTER_VERSION,
                "persona": persona,
                "phase": phase,
                "task_id": task_id,
                "backend": self._backend.value,
                "retrieval_mode": self._retrieval_mode.value,
                "batman_mode": self._batman_mode,
                "model_id": self._model_id,
                "temperature": self._temperature,
                "read_only_write_blocks": write_blocked_count,
            }
            succeeded = True
            return InteractionRecord(settings=settings, messages=messages)
        finally:
            cleanup_errors: list[BaseException] = []
            if ephemeral_test_daemon is not None:
                try:
                    ephemeral_test_daemon.__exit__(None, None, None)
                except BaseException as exc:
                    cleanup_errors.append(exc)
            if ephemeral_test_dir is not None and ephemeral_test_dir.exists():
                try:
                    common.safe_rmtree_under_scratch(ephemeral_test_dir, self._scratch_dir())
                except BaseException as exc:
                    cleanup_errors.append(exc)
            if succeeded:
                if verified_checkpoint is not None:
                    # Prove frozen snapshot remained byte-identical after test execution.
                    self.verify_checkpoint(persona, verified_checkpoint)
                if cleanup_errors:
                    raise cleanup_errors[0]

    def run_interaction(
        self,
        request: Any,
        *,
        tools: Sequence[dict[str, Any]] | None = None,
        call_app: Callable[[str, dict[str, Any]], Awaitable[Any] | Any] | None = None,
    ) -> InteractionRecord:
        """Synchronous DRIVER_CONTRACT.md entrypoint wiring MCP apps when inside DolphinBench."""
        if tools is not None and call_app is not None:
            return asyncio.run(self.run_agent(request, tools, call_app))

        apps = _req_attr(request, "apps")
        try:
            from examples.mcp_connection import connect_apps  # type: ignore[import-not-found]
        except Exception as exc:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "run_interaction requires either explicit (tools, call_app) or "
                "mem0ai/dolphinbench's `examples.mcp_connection.connect_apps` on PYTHONPATH",
            ) from exc

        async def _drive_with_mcp_apps() -> InteractionRecord:
            async with connect_apps(apps) as conn:
                if isinstance(conn, tuple) and len(conn) == 2:
                    mcp_tools, mcp_call_app = conn
                    return await self.run_agent(request, mcp_tools, mcp_call_app)
                # Upstream mem0ai/dolphinbench connect_apps yields an initialized mcp.ClientSession.
                listed = await conn.list_tools()
                mcp_tools = [
                    {
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": getattr(t, "description", "") or "",
                            "parameters": getattr(t, "inputSchema", None)
                            or {"type": "object", "properties": {}},
                        },
                    }
                    for t in listed.tools
                ]

                async def _mcp_call_app(tool_name: str, tool_args: dict[str, Any]) -> Any:
                    res = await conn.call_tool(tool_name, tool_args)
                    blocks = getattr(res, "content", None) or []
                    parts = [
                        getattr(b, "text", str(b))
                        for b in blocks
                        if getattr(b, "text", None) is not None or b is not None
                    ]
                    text = "\n".join(parts)
                    try:
                        return json.loads(text)
                    except Exception:
                        return text

                return await self.run_agent(request, mcp_tools, _mcp_call_app)

        return asyncio.run(_drive_with_mcp_apps())


def generate_run_yaml(
    *,
    out_dir: Path,
    model: str,
    backend: common.BackendKind = common.BackendKind.SQLITE,
    retrieval_mode: common.RetrievalMode = common.RetrievalMode.KEYWORD,
    batman_mode: bool = False,
    endpoint_url: str = DEFAULT_ENDPOINT_URL,
) -> tuple[Path, str]:
    """Emit a ready-to-run disk-backed DolphinBench `run.yaml` with zero `/tmp` paths."""
    clean_model = _validate_model_id(model)
    clean_endpoint_url, endpoint_host = _validate_endpoint_url(endpoint_url)
    target_dir = common.ensure_disk_backed_path(out_dir.resolve())
    target_dir.mkdir(parents=True, exist_ok=True)
    work_dir = common.ensure_disk_backed_path(target_dir / "work")
    output_dir = common.ensure_disk_backed_path(target_dir / "results")
    state_dir = common.ensure_disk_backed_path(target_dir / "state")
    log_dir = common.ensure_disk_backed_path(target_dir / "logs")

    yaml_text = "\n".join(
        [
            "# Auto-generated DolphinBench run configuration for ai-memory v1.0.0 GA (#10728)",
            "# Disk-backed paths only (zero /tmp or tmpfs). Set OPENROUTER_API_KEY or",
            "# OPENAI_API_KEY in the runtime environment before launching DolphinBench.",
            "driver:",
            f"  class: {json.dumps('benchmarks/v1.0.0-ga/dolphinbench_adapter.py:AiMemoryDolphinBenchHarness')}",
            f"  work_dir: {json.dumps(str(work_dir))}",
            f"  output_dir: {json.dumps(str(output_dir))}",
            f"  state_path: {json.dumps(str(state_dir))}",
            f"  log_path: {json.dumps(str(log_dir))}",
            "  options:",
            f"    binary: {json.dumps(common.DEFAULT_BINARY_PATH)}",
            f"    backend: {json.dumps(backend.value)}",
            f"    retrieval_mode: {json.dumps(retrieval_mode.value)}",
            f"    batman_mode: {'true' if batman_mode else 'false'}",
            f"    model: {json.dumps(clean_model)}",
            f"    endpoint_url: {json.dumps(clean_endpoint_url)}",
            f"    endpoint_host: {json.dumps(endpoint_host)}",
            f"    temperature: {DEFAULT_TEMPERATURE}",
            f"    max_tool_rounds: {DEFAULT_MAX_TOOL_ROUNDS}",
            "",
        ]
    )
    run_yaml_path = common.ensure_disk_backed_path(target_dir / "run.yaml")
    run_yaml_path.write_text(yaml_text, encoding="utf-8")
    return run_yaml_path, yaml_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DolphinBench DRIVER_CONTRACT.md adapter & config generator for ai-memory v1.0.0 GA."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser(
        "generate-config",
        help="Emit a disk-backed run.yaml and print the DolphinBench submission export command.",
    )
    gen.add_argument("--out-dir", required=True, help="Disk-backed output directory (non-/tmp).")
    gen.add_argument("--model", required=True, help="Pinned model identifier (e.g. openai/gpt-4o-mini).")
    gen.add_argument(
        "--backend",
        choices=[b.value for b in common.BackendKind],
        default=common.BackendKind.SQLITE.value,
    )
    gen.add_argument(
        "--retrieval-mode",
        choices=[m.value for m in common.RetrievalMode],
        default=common.RetrievalMode.KEYWORD.value,
    )
    gen.add_argument("--batman-mode", action="store_true")
    gen.add_argument("--endpoint-url", default=DEFAULT_ENDPOINT_URL)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate-config":
            yaml_path, _ = generate_run_yaml(
                out_dir=Path(args.out_dir),
                model=args.model,
                backend=common.BackendKind(args.backend),
                retrieval_mode=common.RetrievalMode(args.retrieval_mode),
                batman_mode=args.batman_mode,
                endpoint_url=args.endpoint_url,
            )
            print(f"dolphinbench_adapter OK: wrote {yaml_path}")
            print(f"submission export command: {EXPORT_SUBMISSION_CMD}")
            return int(common.ExitCode.OK)
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"unsupported command: {args.command}"
        )
    except common.BenchError as exc:
        print(f"dolphinbench_adapter: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
