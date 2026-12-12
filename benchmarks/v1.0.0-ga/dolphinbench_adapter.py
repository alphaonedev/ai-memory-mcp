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
import urllib.parse
import uuid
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
ALLOWED_LINK_RELATIONS = frozenset(
    {"related_to", "supersedes", "contradicts", "derived_from", "reflects_on"}
)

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
    "openai/gpt-4o": {"input_per_1m_usd": 2.50, "output_per_1m_usd": 10.00},
    "gpt-4o": {"input_per_1m_usd": 2.50, "output_per_1m_usd": 10.00},
    "anthropic/claude-sonnet-4": {"input_per_1m_usd": 3.00, "output_per_1m_usd": 15.00},
    "anthropic/claude-3.5-sonnet": {"input_per_1m_usd": 3.00, "output_per_1m_usd": 15.00},
    "google/gemini-2.5-flash": {"input_per_1m_usd": 0.15, "output_per_1m_usd": 0.60},
    "mock/deterministic-v1": {"input_per_1m_usd": 0.10, "output_per_1m_usd": 0.20},
}

SYSTEM_PROMPT_INGESTION = (
    "You are an assistant backed by ai-memory. During ingestion, store durable user "
    "facts, preferences, relationships, and updates using the ai-memory tools while "
    "completing any requested application actions accurately."
)
SYSTEM_PROMPT_TESTS = (
    "You are an assistant backed by a frozen read-only ai-memory snapshot. Recall "
    "relevant user memories before answering or invoking application tools. Do not "
    "attempt to mutate memory during the tests phase."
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


def _extract_endpoint_host(url: str) -> str:
    """Return ONLY the hostname of an endpoint URL (no credentials, path, or query)."""
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"invalid LLM endpoint URL: {common.redact_secrets(url)}",
        )
    return parsed.hostname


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
        self.model_id = model_id
        self.endpoint_url = endpoint_url
        self.temperature = temperature
        self.timeout_secs = timeout_secs

    def _resolve_endpoint_and_key(self) -> tuple[str, str]:
        base_override = os.environ.get("OPENAI_BASE_URL", "").strip()
        url = self.endpoint_url
        if base_override and self.endpoint_url == DEFAULT_ENDPOINT_URL:
            url = base_override.rstrip("/") + "/chat/completions"
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"LLM endpoint must be https://, got {common.redact_secrets(url)}",
            )
        api_key = (
            os.environ.get("OPENROUTER_API_KEY", "").strip()
            or os.environ.get("OPENAI_API_KEY", "").strip()
        )
        if not api_key:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "live LLM call requires OPENROUTER_API_KEY or OPENAI_API_KEY in environment",
            )
        return url, api_key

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
        if parsed.query:
            path = f"{path}?{parsed.query}"

        payload: dict[str, Any] = {
            "model": self.model_id,
            "temperature": self.temperature,
            "messages": messages,
        }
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
        except (http.client.HTTPException, OSError) as exc:
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"LLM HTTPS request failed: {common.redact_secrets(str(exc))}",
            ) from exc
        finally:
            conn.close()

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
        in_tok = usage.get("input_tokens", usage.get("prompt_tokens"))
        out_tok = usage.get("output_tokens", usage.get("completion_tokens"))
        if not isinstance(in_tok, int) or not isinstance(out_tok, int) or in_tok < 0 or out_tok < 0:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"LLM response returned invalid usage tokens: {usage!r}",
            )
        api_cost: float | None = None
        raw_cost = usage.get("cost")
        if isinstance(raw_cost, (int, float)) and math.isfinite(float(raw_cost)) and raw_cost >= 0:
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
    if api_cost_usd is not None:
        if not math.isfinite(api_cost_usd) or api_cost_usd < 0.0:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED, f"invalid API-reported cost: {api_cost_usd!r}"
            )
        return round(float(api_cost_usd), 8), "api_reported"

    rates = rate_table.get(model_id)
    if isinstance(rates, Mapping):
        in_rate = rates.get("input_per_1m_usd")
        out_rate = rates.get("output_per_1m_usd")
        if (
            isinstance(in_rate, (int, float))
            and isinstance(out_rate, (int, float))
            and math.isfinite(float(in_rate))
            and math.isfinite(float(out_rate))
            and in_rate >= 0.0
            and out_rate >= 0.0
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
        self._model_id = str(opts.get("model") or DEFAULT_MODEL_ID)
        self._endpoint_url = str(opts.get("endpoint_url") or DEFAULT_ENDPOINT_URL)
        self._endpoint_host = _extract_endpoint_host(self._endpoint_url)
        self._temperature = float(opts.get("temperature", DEFAULT_TEMPERATURE))
        self._max_tool_rounds = int(opts.get("max_tool_rounds", DEFAULT_MAX_TOOL_ROUNDS))
        if self._max_tool_rounds < 1:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"max_tool_rounds must be >= 1, got {self._max_tool_rounds}",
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
                    self._rate_table[str(model_key)] = {
                        "input_per_1m_usd": float(rate_map["input_per_1m_usd"]),
                        "output_per_1m_usd": float(rate_map["output_per_1m_usd"]),
                    }

        self._llm_client: Any = opts.get("llm_client")
        self._active_daemons: dict[str, common.AiMemoryDaemon] = {}
        self._active_pg_dbs: dict[str, common.EphemeralPostgresDb] = {}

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
            self.close_persona(persona)
        for persona in list(self._active_pg_dbs.keys()):
            pg_db = self._active_pg_dbs.pop(persona, None)
            if pg_db is not None:
                pg_db.__exit__(None, None, None)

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
        filename = checkpoint.get("snapshot_filename")
        expected_sha = checkpoint.get("snapshot_sha256")
        if not isinstance(filename, str) or not SAFE_BASENAME_RE.match(filename):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"invalid checkpoint snapshot_filename: {filename!r}",
            )
        if not isinstance(expected_sha, str):
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"checkpoint missing snapshot_sha256 for persona {p!r}",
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
        common.verify_dataset_sha256(snapshot_path, expected_sha)

        if checkpoint.get("backend", "sqlite") == "sqlite":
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
        if phase == "tests" and name in MEMORY_WRITE_TOOLS:
            return {
                "refused": True,
                "error": "READ_ONLY_TESTS_PHASE",
                "detail": f"tool {name!r} is blocked during read-only 'tests' phase",
            }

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
                priority = int(arguments.get("priority", 5))
                return client.store(
                    title=title,
                    content=content,
                    namespace=ns,
                    tags=clean_tags,
                    priority=priority,
                )
            case "memory_update":
                mid = str(arguments.get("id", "")).strip()
                if not mid:
                    return {"error": "memory_update requires non-empty id"}
                return client.update(
                    mid,
                    title=arguments.get("title"),
                    content=arguments.get("content"),
                    tags=arguments.get("tags"),
                    priority=arguments.get("priority"),
                )
            case "memory_link":
                src = str(arguments.get("source_id", "")).strip()
                tgt = str(arguments.get("target_id", "")).strip()
                rel = str(arguments.get("relation", "related_to")).strip()
                if rel not in ALLOWED_LINK_RELATIONS:
                    return {"error": f"invalid link relation: {rel!r}"}
                return client.link(src, tgt, relation=rel)
            case "memory_recall":
                context = str(arguments.get("context") or arguments.get("query") or "").strip()
                if not context:
                    return {"error": "memory_recall requires non-empty context"}
                limit = int(arguments.get("limit", 10))
                return client.recall(context, namespace=ns, limit=limit)
            case "memory_kg_query":
                src = str(arguments.get("source_id", "")).strip()
                if not src:
                    return {"error": "memory_kg_query requires non-empty source_id"}
                return client.kg_query(
                    src,
                    max_depth=int(arguments.get("max_depth", 3)),
                    namespace=ns,
                    limit=int(arguments.get("limit", 20)),
                )
            case "memory_persona":
                entity_id = str(arguments.get("entity_id") or persona).strip()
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
                                    return json.loads(s)
                    finally:
                        common.safe_rmtree_under_scratch(cli_scratch, self._scratch_dir())
                recalled = client.recall(f"{entity_id} persona preferences traits", namespace=ns, limit=10)
                return {
                    "entity_id": entity_id,
                    "source": "recall_fallback",
                    "memories": common.extract_recalled_memories(recalled),
                }
            case _:
                return {"error": f"unknown memory tool: {name!r}"}

    async def _invoke_call_app(
        self, call_app: Callable[..., Any], name: str, arguments: dict[str, Any]
    ) -> Any:
        result = call_app(name, arguments)
        if inspect.isawaitable(result):
            return await result
        return result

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
        task_id = str(_req_attr(request, "task_id") or f"{phase}-{persona}-{uuid.uuid4().hex[:8]}")

        # Prepare persona store / daemon according to phase isolation rules.
        ephemeral_test_dir: Path | None = None
        ephemeral_test_daemon: common.AiMemoryDaemon | None = None
        verified_checkpoint: dict[str, Any] | None = None
        db_for_cli: Path | None = None

        if phase == "ingestion":
            daemon = self._ensure_ingestion_daemon(persona)
            if self._backend is common.BackendKind.SQLITE:
                db_for_cli = self._persona_db_path(persona)
        else:
            # CRITICAL DolphinBench rule: verify frozen checkpoint FIRST, never mutate it.
            verified_checkpoint = _req_attr(request, "checkpoint") or self._load_checkpoint_file(
                persona
            )
            self.verify_checkpoint(persona, verified_checkpoint)
            if self._backend is not common.BackendKind.SQLITE:
                raise common.BenchError(
                    common.ExitCode.EXEC_FAILED,
                    "read-only tests-phase snapshot replay on Postgres requires pg_restore clone support",
                )
            snapshot_src = (
                self._checkpoint_dir_for(persona) / str(verified_checkpoint["snapshot_filename"])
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
            )
            ephemeral_test_daemon.__enter__()
            daemon = ephemeral_test_daemon

        try:
            system_prompt = SYSTEM_PROMPT_INGESTION if phase == "ingestion" else SYSTEM_PROMPT_TESTS
            combined_tools = list(tools) + memory_tool_schemas(read_only=(phase == "tests"))
            messages: list[dict[str, Any]] = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": dated_message},
            ]
            llm = self._get_llm_client()
            write_blocked_count = 0

            with daemon.client(agent_id=f"dolphinbench-{persona}") as mem_client:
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

                    assistant_msg: dict[str, Any] = {
                        "role": "assistant",
                        "content": turn.content,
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

                        if fn_name in ALL_MEMORY_TOOLS:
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
            return InteractionRecord(settings=settings, messages=messages)
        finally:
            if ephemeral_test_daemon is not None:
                ephemeral_test_daemon.__exit__(None, None, None)
            if ephemeral_test_dir is not None and ephemeral_test_dir.exists():
                common.safe_rmtree_under_scratch(ephemeral_test_dir, self._scratch_dir())
            if verified_checkpoint is not None:
                # Prove frozen snapshot remained byte-identical after test execution.
                self.verify_checkpoint(persona, verified_checkpoint)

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
            async with connect_apps(apps) as (mcp_tools, mcp_call_app):
                return await self.run_agent(request, mcp_tools, mcp_call_app)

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
    target_dir = common.ensure_disk_backed_path(out_dir.resolve())
    target_dir.mkdir(parents=True, exist_ok=True)
    work_dir = common.ensure_disk_backed_path(target_dir / "work")
    output_dir = common.ensure_disk_backed_path(target_dir / "results")
    state_dir = common.ensure_disk_backed_path(target_dir / "state")
    log_dir = common.ensure_disk_backed_path(target_dir / "logs")
    endpoint_host = _extract_endpoint_host(endpoint_url)

    yaml_text = "\n".join(
        [
            "# Auto-generated DolphinBench run configuration for ai-memory v1.0.0 GA (#10728)",
            "# Disk-backed paths only (zero /tmp or tmpfs). Set OPENROUTER_API_KEY or",
            "# OPENAI_API_KEY in the runtime environment before launching DolphinBench.",
            "driver:",
            "  class: benchmarks/v1.0.0-ga/dolphinbench_adapter.py:AiMemoryDolphinBenchHarness",
            f"  work_dir: {work_dir}",
            f"  output_dir: {output_dir}",
            f"  state_path: {state_dir}",
            f"  log_path: {log_dir}",
            "  options:",
            f"    binary: {common.DEFAULT_BINARY_PATH}",
            f"    backend: {backend.value}",
            f"    retrieval_mode: {retrieval_mode.value}",
            f"    batman_mode: {'true' if batman_mode else 'false'}",
            f"    model: {model}",
            f"    endpoint_url: {endpoint_url}",
            f"    endpoint_host: {endpoint_host}",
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
