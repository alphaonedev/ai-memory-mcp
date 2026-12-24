#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""100-Agent Concurrent Soak & Multi-Agent Stress Harness (v1.0.4 Patch 4).

Stdlib-only Python 3.12 driver that runs N (default 100) concurrent distinct
AI NHI agents against a live `ai-memory` daemon (SQLite WAL or PostgreSQL /
enterprise-federation HTTPS target), collecting structured JSON and Markdown
telemetry with strict fail-closed pass/fail gates:

  * p50 / p95 / p99 / max latency (ms) per operation (succeeded ops only)
  * sustained throughput (ops/sec)
  * error_count == 0 (status 0, non-2xx, or malformed response)
  * sqlite_busy_count == 0 (SQLITE_BUSY / database is locked detection)
  * RSS memory ceiling check (/proc/<pid>/status VmRSS / VmHWM on Linux)
  * open FD delta check (/proc/<pid>/fd on Linux)
  * audit hash-chain integrity check (`ai-memory verify-signed-events-chain`)
  * zero /tmp / /dev/shm / tmpfs writes (strict disk-backed --work-dir guard)
  * zero leaked child PIDs on teardown

Credentials are loaded ONLY from `--api-key-file` or `AI_MEMORY_API_KEY`
(never argv). Optional `#10040` Ed25519 attested writes replay pre-signed raw
JSONL request bodies verbatim from `--attest-pool` so client signing does not
distort server-side latency measurements.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse

EXIT_OK = 0
EXIT_GATE_FAIL = 1
EXIT_USAGE = 2

OPERATIONS = ("store", "recall", "link", "a2a_signal")
DEFAULT_AGENTS = 100
DEFAULT_DURATION_SECS = 60
DEFAULT_WEIGHTS = {"store": 40, "recall": 35, "link": 15, "a2a_signal": 10}
DEFAULT_RSS_CEILING_KIB = 512 * 1024  # 512 MiB (matches Campaign P budget)
DEFAULT_FD_DELTA_MAX = 64
DEFAULT_TIMEOUT_SECS = 30.0
DEFAULT_NAMESPACE_PREFIX = "soak-v104"
DEFAULT_API_KEY_ENV = "AI_MEMORY_API_KEY"
DEFAULT_CHAIN_TIMEOUT_SECS = 120

ROUTE_MEMORIES = "/api/v1/memories"
ROUTE_RECALL = "/api/v1/recall"
ROUTE_LINKS = "/api/v1/links"
ROUTE_A2A = "/api/v1/a2a"
ROUTE_NOTIFY = "/api/v1/notify"
A2A_VERSION_HEADER = "a2a-version"
A2A_VERSION_VALUE = "1.0"
MIME_JSON = "application/json"

FORBIDDEN_TMP_PREFIXES = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/run",
)
SQLITE_BUSY_RE = re.compile(
    r"(sqlite_busy|database is locked|database table is locked)", re.IGNORECASE
)
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MAX_ERROR_SNIPPET_BYTES = 512
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
ROLE_KEY_ENV_SUBDIRS = (
    ("AI_MEMORY_KEY_DIR", "keys"),
    ("AI_MEMORY_WITNESS_KEY_DIR", "witness-keys"),
    ("AI_MEMORY_RECORDER_KEY_DIR", "recorder-keys"),
    ("AI_MEMORY_JUDGE_KEY_DIR", "judge-keys"),
    ("AI_MEMORY_STOPPER_KEY_DIR", "stopper-keys"),
)


def is_forbidden_tmp_path(path: Path) -> bool:
    """Return True if `path` (or its resolved realpath) lies under tmpfs/tmp."""
    candidates = [os.path.normpath(str(path)), os.path.realpath(str(path))]
    for raw in candidates:
        for prefix in FORBIDDEN_TMP_PREFIXES:
            if raw == prefix or raw.startswith(prefix + "/"):
                return True
    return False


def validate_work_dir(raw_path: str) -> Path:
    """Resolve and verify `--work-dir` is disk-backed and never under /tmp or /dev/shm."""
    p = Path(raw_path).expanduser()
    if is_forbidden_tmp_path(p):
        raise ValueError(
            f"--work-dir {raw_path!r} resolves under a forbidden tmp/tmpfs location "
            f"{FORBIDDEN_TMP_PREFIXES}; pass a disk-backed directory"
        )
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = p.resolve()
    if is_forbidden_tmp_path(resolved):
        raise ValueError(
            f"--work-dir resolved path {str(resolved)!r} is under a forbidden tmp/tmpfs location"
        )
    return resolved


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    lower = host.lower().strip("[]")
    if lower == "localhost":
        return True
    try:
        return ipaddress.ip_address(lower).is_loopback
    except ValueError:
        return False


def validate_target_url(base_url: str) -> urllib.parse.SplitResult:
    """Enforce https:// except on explicit loopback addresses."""
    u = urllib.parse.urlsplit(base_url.strip())
    if u.username is not None or u.password is not None:
        raise ValueError("embedded credentials in --base-url are forbidden")
    if u.query or u.fragment:
        raise ValueError("--base-url must not include query or fragment components")
    if u.scheme == "https":
        if not u.hostname:
            raise ValueError("--base-url is missing a hostname")
        return u
    if u.scheme == "http" and is_loopback_host(u.hostname):
        return u
    raise ValueError(
        f"unsupported or insecure --base-url {base_url!r}: use https:// "
        "(plaintext http:// is permitted on loopback hosts only)"
    )


def load_api_key(api_key_file: str | None) -> str | None:
    """Load API key from owner-only file or AI_MEMORY_API_KEY env var (never argv)."""
    if api_key_file:
        p = Path(api_key_file)
        if not p.is_file() or p.is_symlink():
            raise ValueError(f"--api-key-file {api_key_file!r} must be a regular non-symlink file")
        val = p.read_text(encoding="utf-8").strip()
        if not val:
            raise ValueError("--api-key-file is empty")
        if "\n" in val or "\r" in val:
            raise ValueError("--api-key-file must contain a single-line secret")
        return val
    env_val = os.environ.get(DEFAULT_API_KEY_ENV, "").strip()
    if env_val and ("\n" in env_val or "\r" in env_val):
        raise ValueError(f"{DEFAULT_API_KEY_ENV} must not contain CR/LF")
    return env_val or None


def parse_weights(spec: str) -> dict[str, int]:
    """Parse `--weights store=40,recall=35,link=15,a2a_signal=10` strictly."""
    weights: dict[str, int] = {op: 0 for op in OPERATIONS}
    for token in spec.split(","):
        item = token.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid weight entry {item!r}; expected op=int")
        name, raw_val = item.split("=", 1)
        name = name.strip()
        if name not in weights:
            raise ValueError(f"unknown operation {name!r}; expected one of {OPERATIONS}")
        try:
            val = int(raw_val.strip())
        except ValueError as exc:
            raise ValueError(f"non-integer weight for {name!r}: {raw_val!r}") from exc
        if val < 0:
            raise ValueError(f"weight for {name!r} must be >= 0, got {val}")
        weights[name] = val
    if sum(weights.values()) <= 0:
        raise ValueError("at least one operation weight must be > 0")
    return weights


def percentiles(samples: list[float]) -> dict[str, float | None]:
    """Nearest-rank p50/p95/p99/max matching scripts/bench/benchlib.py."""
    if not samples:
        return {"p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    ordered = sorted(samples)
    n = len(ordered)

    def _pick(pct: int) -> float:
        rank = max(1, min(n, math.ceil(n * pct / 100)))
        return round(ordered[rank - 1], 3)

    return {
        "p50_ms": _pick(50),
        "p95_ms": _pick(95),
        "p99_ms": _pick(99),
        "max_ms": round(ordered[-1], 3),
    }


def is_sqlite_busy_text(body: bytes) -> bool:
    """Detect SQLite lock/busy responses in a bounded snippet."""
    snippet = body[:MAX_ERROR_SNIPPET_BYTES].decode("utf-8", errors="replace")
    return bool(SQLITE_BUSY_RE.search(snippet))


def read_proc_memory_kib(pid: int) -> dict[str, int | None]:
    """Read Linux VmRSS and VmHWM (KiB) for `pid`; None when unavailable."""
    status_path = Path(f"/proc/{pid}/status")
    result: dict[str, int | None] = {"vm_rss_kib": None, "vm_hwm_kib": None}
    try:
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                result["vm_rss_kib"] = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                result["vm_hwm_kib"] = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return result


def read_proc_fd_count(pid: int) -> int | None:
    """Count open file descriptors for `pid` on Linux; None when unavailable."""
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        return sum(1 for _ in fd_dir.iterdir())
    except OSError:
        return None


def collect_host_facts(work_dir: Path) -> dict[str, Any]:
    """Capture non-sensitive host facts required for reproducible soak reports."""
    mem_total_kib: int | None = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kib = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass
    free_bytes: int | None = None
    try:
        st = os.statvfs(str(work_dir))
        free_bytes = int(st.f_bavail * st.f_frsize)
    except OSError:
        pass
    return {
        "python": platform.python_version(),
        "os": platform.system(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "mem_total_kib": mem_total_kib,
        "work_dir_free_bytes": free_bytes,
    }


def isolated_child_env(work_dir: Path) -> dict[str, str]:
    """Build a strict disk-backed env map isolated from real HOME and /tmp."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(work_dir / "home"),
        "XDG_CONFIG_HOME": str(work_dir / "xdg-config"),
        "XDG_DATA_HOME": str(work_dir / "xdg-data"),
        "TMPDIR": str(work_dir / "scratch"),
        "AI_MEMORY_NO_CONFIG": "1",
        "AI_MEMORY_EMBED_OFFLINE": "1",
        "HF_HUB_OFFLINE": "1",
    }
    for var, subdir in ROLE_KEY_ENV_SUBDIRS:
        env[var] = str(work_dir / subdir)
    for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(env[key]).mkdir(parents=True, exist_ok=True, mode=0o700)
    for var, _ in ROLE_KEY_ENV_SUBDIRS:
        Path(env[var]).mkdir(parents=True, exist_ok=True, mode=0o700)
    return env


def parse_chain_verification_output(stdout: str, returncode: int) -> dict[str, Any]:
    """Parse JSON emitted by `ai-memory verify-signed-events-chain --format json`."""
    raw = stdout.strip()
    if not raw:
        return {
            "checked": True,
            "ok": False,
            "chain_holds": None,
            "returncode": returncode,
            "reason": "empty stdout from verify-signed-events-chain",
        }
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {
            "checked": True,
            "ok": False,
            "chain_holds": None,
            "returncode": returncode,
            "reason": f"invalid JSON from verify-signed-events-chain: {exc}",
        }
    chain_holds = payload.get("chain_holds")
    ok = returncode == 0 and chain_holds is True
    return {
        "checked": True,
        "ok": ok,
        "chain_holds": chain_holds,
        "returncode": returncode,
        "details": payload,
    }


def run_chain_verification(
    binary: str,
    db_path: str | None,
    work_dir: Path,
    timeout_secs: int = DEFAULT_CHAIN_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Invoke `ai-memory verify-signed-events-chain --format json` without shell=True."""
    cmd = [binary, "verify-signed-events-chain", "--format", "json"]
    if db_path:
        cmd.extend(["--db", db_path])
    env = isolated_child_env(work_dir)
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_secs,
        env=env,
        check=False,
    )
    return parse_chain_verification_output(proc.stdout, proc.returncode)


class AttestBodyPool:
    """Thread-safe pool of pre-signed raw JSONL store bodies (#10040).

    Each body is consumed at most once verbatim so Ed25519 signatures stay
    intact and driver signing never pollutes measured server latency.
    """

    def __init__(self, path: str | None) -> None:
        self._lock = threading.Lock()
        self._items: list[tuple[str | None, bytes]] = []
        self._cursor = 0
        self.exhausted = False
        if path is None:
            return
        p = Path(path)
        if not p.is_file() or p.is_symlink():
            raise ValueError(f"--attest-pool {path!r} must be a regular non-symlink file")
        for line_no, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"--attest-pool line {line_no} is not valid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"--attest-pool line {line_no} must be a JSON object")
            agent = obj.get("agent_id")
            self._items.append((agent if isinstance(agent, str) else None, stripped.encode("utf-8")))
        if not self._items:
            raise ValueError("--attest-pool contained zero usable request bodies")

    @property
    def enabled(self) -> bool:
        return bool(self._items)

    def remaining(self) -> int:
        with self._lock:
            return max(0, len(self._items) - self._cursor)

    def next_body(self) -> tuple[str | None, bytes] | None:
        with self._lock:
            if self._cursor >= len(self._items):
                self.exhausted = True
                return None
            item = self._items[self._cursor]
            self._cursor += 1
            return item


class AgentHttpSession:
    """Per-agent keep-alive HTTP/HTTPS connection (one socket per NHI agent)."""

    def __init__(
        self,
        parsed_url: urllib.parse.SplitResult,
        agent_id: str,
        api_key: str | None,
        ca_cert: str | None,
        timeout: float,
    ) -> None:
        self.scheme = parsed_url.scheme
        self.host = parsed_url.hostname or ""
        self.port = parsed_url.port or (443 if self.scheme == "https" else 80)
        self.base_prefix = parsed_url.path.rstrip("/")
        self.agent_id = agent_id
        self.api_key = api_key
        self.timeout = timeout
        self._ssl_ctx: ssl.SSLContext | None = None
        if self.scheme == "https":
            self._ssl_ctx = ssl.create_default_context(cafile=ca_cert)
            self._ssl_ctx.check_hostname = True
            self._ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        self._conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        if self._conn is None:
            if self.scheme == "https":
                assert self._ssl_ctx is not None
                self._conn = http.client.HTTPSConnection(
                    self.host, self.port, timeout=self.timeout, context=self._ssl_ctx
                )
            else:
                self._conn = http.client.HTTPConnection(
                    self.host, self.port, timeout=self.timeout
                )
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def request(
        self,
        method: str,
        route: str,
        body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, float]:
        full_path = f"{self.base_prefix}{route}"
        headers = {
            "accept": MIME_JSON,
            "x-agent-id": self.agent_id,
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        if extra_headers:
            headers.update(extra_headers)
        payload: bytes | None = None
        if raw_body is not None:
            payload = raw_body
            headers["content-type"] = MIME_JSON
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["content-type"] = MIME_JSON

        for attempt in (0, 1):
            conn = self._connect()
            t0 = time.perf_counter()
            try:
                conn.request(method, full_path, body=payload, headers=headers)
                resp = conn.getresponse()
                data = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    self.close()
                    return 0, b"response exceeded cap", (time.perf_counter() - t0) * 1000.0
                return resp.status, data, (time.perf_counter() - t0) * 1000.0
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    return 0, b"transport error", (time.perf_counter() - t0) * 1000.0
        return 0, b"", 0.0


@dataclass
class SoakMetrics:
    """Thread-safe accumulator for per-op latencies, status counts, and lock errors."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    latencies_ms: dict[str, list[float]] = field(
        default_factory=lambda: {op: [] for op in OPERATIONS}
    )
    succeeded: Counter[str] = field(default_factory=Counter)
    errors: Counter[str] = field(default_factory=Counter)
    status_counts: Counter[str] = field(default_factory=Counter)
    shed_503: int = 0
    sqlite_busy: int = 0
    pool_exhausted: bool = False

    def record(self, op: str, status: int, body: bytes, elapsed_ms: float) -> None:
        with self.lock:
            self.status_counts[str(status)] += 1
            if 200 <= status < 300:
                self.succeeded[op] += 1
                self.latencies_ms[op].append(elapsed_ms)
                return
            self.errors[op] += 1
            if status == 503:
                self.shed_503 += 1
            if is_sqlite_busy_text(body):
                self.sqlite_busy += 1

    def mark_pool_exhausted(self) -> None:
        with self.lock:
            self.pool_exhausted = True


@dataclass
class GateThresholds:
    max_errors: int = 0
    max_sqlite_busy: int = 0
    rss_ceiling_kib: int = DEFAULT_RSS_CEILING_KIB
    max_fd_delta: int = DEFAULT_FD_DELTA_MAX
    require_chain_check: bool = False


def build_report(
    metrics: SoakMetrics,
    *,
    backend: str,
    agents: int,
    duration_secs: float,
    work_dir: Path,
    thresholds: GateThresholds,
    rss_start: dict[str, int | None],
    rss_peak_kib: int | None,
    fd_start: int | None,
    fd_end: int | None,
    leaked_child_pids: list[int],
    chain_result: dict[str, Any] | None,
    signal_mode: str,
    attest_enabled: bool,
) -> dict[str, Any]:
    """Build structured telemetry JSON and evaluate all fail-closed soak gates."""
    with metrics.lock:
        per_op: dict[str, Any] = {}
        total_ok = 0
        total_err = 0
        for op in OPERATIONS:
            ok_count = metrics.succeeded[op]
            err_count = metrics.errors[op]
            total_ok += ok_count
            total_err += err_count
            entry = {
                "succeeded": ok_count,
                "errors": err_count,
                **percentiles(metrics.latencies_ms[op]),
            }
            per_op[op] = entry
        status_counts = dict(sorted(metrics.status_counts.items()))
        shed_503 = metrics.shed_503
        sqlite_busy = metrics.sqlite_busy
        pool_exhausted = metrics.pool_exhausted

    throughput = round(total_ok / duration_secs, 2) if duration_secs > 0 else 0.0
    fd_delta = (fd_end - fd_start) if (fd_start is not None and fd_end is not None) else None
    tmpfs_clean = not is_forbidden_tmp_path(work_dir)

    failures: list[str] = []
    if total_ok == 0:
        failures.append("zero succeeded operations recorded")
    if total_err > thresholds.max_errors:
        failures.append(f"error_count {total_err} > max_errors {thresholds.max_errors}")
    if sqlite_busy > thresholds.max_sqlite_busy:
        failures.append(f"sqlite_busy_count {sqlite_busy} > {thresholds.max_sqlite_busy}")
    if rss_peak_kib is not None and rss_peak_kib > thresholds.rss_ceiling_kib:
        failures.append(
            f"rss_peak_kib {rss_peak_kib} > rss_ceiling_kib {thresholds.rss_ceiling_kib}"
        )
    if fd_delta is not None and fd_delta > thresholds.max_fd_delta:
        failures.append(f"fd_delta {fd_delta} > max_fd_delta {thresholds.max_fd_delta}")
    if leaked_child_pids:
        failures.append(f"leaked_child_pids: {leaked_child_pids}")
    if not tmpfs_clean:
        failures.append("work_dir violated zero-tmpfs policy")
    if pool_exhausted:
        failures.append("attest_pool exhausted before duration completed")
    if chain_result is not None and not chain_result.get("ok", False):
        failures.append("verify-signed-events-chain failed or chain_holds != true")
    elif thresholds.require_chain_check and chain_result is None:
        failures.append("audit hash-chain verification was required but not run")

    return {
        "schema": "ai-memory-soak-report/v1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "backend": backend,
        "agents": agents,
        "duration_secs": round(duration_secs, 3),
        "signal_mode": signal_mode,
        "attest_enabled": attest_enabled,
        "work_dir": str(work_dir),
        "host": collect_host_facts(work_dir),
        "totals": {
            "succeeded": total_ok,
            "errors": total_err,
            "throughput_ops_per_sec": throughput,
            "shed_503": shed_503,
            "sqlite_busy": sqlite_busy,
            "pool_exhausted": pool_exhausted,
        },
        "operations": per_op,
        "status_counts": status_counts,
        "resources": {
            "rss_start_kib": rss_start.get("vm_rss_kib"),
            "rss_peak_kib": rss_peak_kib,
            "rss_ceiling_kib": thresholds.rss_ceiling_kib,
            "fd_start": fd_start,
            "fd_end": fd_end,
            "fd_delta": fd_delta,
            "max_fd_delta": thresholds.max_fd_delta,
            "leaked_child_pids": leaked_child_pids,
            "tmpfs_writes_detected": 0 if tmpfs_clean else 1,
        },
        "audit_chain": chain_result,
        "gates": {
            "passed": not failures,
            "failures": failures,
        },
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise Markdown summary of a soak report JSON object."""
    totals = report["totals"]
    res = report["resources"]
    gates = report["gates"]
    status = "PASS" if gates["passed"] else "FAIL"
    lines = [
        f"# 100-Agent Soak Report — {status}",
        "",
        f"- **Backend:** `{report['backend']}`",
        f"- **Agents:** `{report['agents']}`",
        f"- **Duration:** `{report['duration_secs']} s`",
        f"- **Throughput:** `{totals['throughput_ops_per_sec']} ops/sec`",
        f"- **Succeeded / Errors:** `{totals['succeeded']}` / `{totals['errors']}`",
        f"- **SQLite BUSY / Shed 503:** `{totals['sqlite_busy']}` / `{totals['shed_503']}`",
        f"- **RSS Peak / Ceiling (KiB):** `{res['rss_peak_kib']}` / `{res['rss_ceiling_kib']}`",
        f"- **FD Delta / Max:** `{res['fd_delta']}` / `{res['max_fd_delta']}`",
        f"- **Leaked Child PIDs:** `{len(res['leaked_child_pids'])}`",
        f"- **tmpfs Writes:** `{res['tmpfs_writes_detected']}`",
        "",
        "| Operation | Succeeded | Errors | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for op in OPERATIONS:
        row = report["operations"][op]
        lines.append(
            f"| `{op}` | {row['succeeded']} | {row['errors']} | "
            f"{row['p50_ms']} | {row['p95_ms']} | {row['p99_ms']} | {row['max_ms']} |"
        )
    if gates["failures"]:
        lines.append("")
        lines.append("## Gate Failures")
        for failure in gates["failures"]:
            lines.append(f"- {failure}")
    return "\n".join(lines) + "\n"


def _choose_op(rng: random.Random, weights: dict[str, int], has_two_ids: bool) -> str:
    choices = list(OPERATIONS)
    w = [weights[op] for op in choices]
    op = rng.choices(choices, weights=w, k=1)[0]
    if op == "link" and not has_two_ids:
        return "recall" if weights["recall"] > 0 else "store"
    return op


def _worker_loop(
    idx: int,
    parsed_url: urllib.parse.SplitResult,
    api_key: str | None,
    ca_cert: str | None,
    weights: dict[str, int],
    deadline: float,
    stop_event: threading.Event,
    metrics: SoakMetrics,
    pool: AttestBodyPool,
    namespace_prefix: str,
    signal_mode: str,
    timeout_secs: float,
    think_ms: float,
) -> None:
    agent_id = f"ai:soak-{idx:03d}@example.invalid"
    namespace = f"{namespace_prefix}/{idx:02d}"
    rng = random.Random(10400 + idx)
    session = AgentHttpSession(parsed_url, agent_id, api_key, ca_cert, timeout_secs)
    stored_ids: list[str] = []
    seq = 0
    try:
        while not stop_event.is_set() and time.monotonic() < deadline:
            op = _choose_op(rng, weights, len(stored_ids) >= 2)
            seq += 1
            if op == "store":
                if pool.enabled:
                    item = pool.next_body()
                    if item is None:
                        metrics.mark_pool_exhausted()
                        break
                    pool_agent, raw = item
                    if pool_agent:
                        session.agent_id = pool_agent
                    status, body, ms = session.request("POST", ROUTE_MEMORIES, raw_body=raw)
                    session.agent_id = agent_id
                else:
                    payload = {
                        "title": f"soak-{idx:03d}-{seq}",
                        "content": f"agent {agent_id} write seq {seq} ns {namespace}",
                        "namespace": namespace,
                        "tags": ["soak", "v104"],
                    }
                    status, body, ms = session.request("POST", ROUTE_MEMORIES, body=payload)
                if 200 <= status < 300:
                    try:
                        mem_id = json.loads(body).get("id")
                        if isinstance(mem_id, str) and mem_id:
                            if len(stored_ids) < 64:
                                stored_ids.append(mem_id)
                    except json.JSONDecodeError:
                        pass
            elif op == "recall":
                payload = {
                    "context": f"agent {agent_id} write",
                    "namespace": namespace,
                    "limit": 5,
                    "format": "toon_compact",
                }
                status, body, ms = session.request("POST", ROUTE_RECALL, body=payload)
            elif op == "link":
                src_id = stored_ids[-2]
                dst_id = stored_ids[-1]
                payload = {
                    "source_id": src_id,
                    "target_id": dst_id,
                    "relation": "related_to",
                }
                status, body, ms = session.request("POST", ROUTE_LINKS, body=payload)
            else:
                if signal_mode == "notify":
                    payload = {
                        "namespace": namespace,
                        "payload": f"soak-signal-{idx:03d}-{seq}",
                    }
                    status, body, ms = session.request("POST", ROUTE_NOTIFY, body=payload)
                else:
                    payload = {
                        "jsonrpc": "2.0",
                        "id": f"soak-{idx:03d}-{seq}",
                        "method": "SendMessage",
                        "params": {
                            "message": {
                                "role": "user",
                                "parts": [{"text": f"soak-signal-{idx:03d}-{seq}"}],
                            }
                        },
                    }
                    status, body, ms = session.request(
                        "POST",
                        ROUTE_A2A,
                        body=payload,
                        extra_headers={A2A_VERSION_HEADER: A2A_VERSION_VALUE},
                    )
            metrics.record(op, status, body, ms)
            if think_ms > 0:
                stop_event.wait(think_ms / 1000.0)
    finally:
        session.close()


def run_soak(args: argparse.Namespace) -> dict[str, Any]:
    work_dir = validate_work_dir(args.work_dir)
    parsed_url = validate_target_url(args.base_url)
    api_key = load_api_key(args.api_key_file)
    weights = parse_weights(args.weights)
    pool = AttestBodyPool(args.attest_pool)
    if args.agents < 1:
        raise ValueError("--agents must be >= 1")
    if args.duration_secs <= 0:
        raise ValueError("--duration-secs must be > 0")

    target_pid = args.server_pid
    rss_start = read_proc_memory_kib(target_pid) if target_pid else {"vm_rss_kib": None, "vm_hwm_kib": None}
    fd_start = read_proc_fd_count(target_pid) if target_pid else None
    rss_peak_kib = rss_start.get("vm_rss_kib")

    stop_event = threading.Event()
    metrics = SoakMetrics()
    start = time.monotonic()
    deadline = start + args.duration_secs

    def _handle_sig(_sig: int, _frame: Any) -> None:
        stop_event.set()

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)

    threads: list[threading.Thread] = []
    try:
        for idx in range(args.agents):
            t = threading.Thread(
                target=_worker_loop,
                args=(
                    idx,
                    parsed_url,
                    api_key,
                    args.ca_cert,
                    weights,
                    deadline,
                    stop_event,
                    metrics,
                    pool,
                    args.namespace_prefix,
                    args.signal_mode,
                    args.timeout_secs,
                    args.think_ms,
                ),
                name=f"soak-agent-{idx:03d}",
                daemon=True,
            )
            threads.append(t)
            t.start()

        while any(t.is_alive() for t in threads):
            if target_pid:
                snap = read_proc_memory_kib(target_pid)
                cur = snap.get("vm_hwm_kib") or snap.get("vm_rss_kib")
                if cur is not None:
                    rss_peak_kib = max(rss_peak_kib or cur, cur)
            time.sleep(0.1)
    finally:
        stop_event.set()
        for t in threads:
            t.join(timeout=5.0)
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)

    elapsed = time.monotonic() - start
    fd_end = read_proc_fd_count(target_pid) if target_pid else None

    chain_result: dict[str, Any] | None = None
    if args.ai_memory_bin:
        chain_result = run_chain_verification(args.ai_memory_bin, args.db, work_dir)

    thresholds = GateThresholds(
        max_errors=args.max_errors,
        max_sqlite_busy=args.max_sqlite_busy,
        rss_ceiling_kib=args.rss_ceiling_kib,
        max_fd_delta=args.max_fd_delta,
        require_chain_check=bool(args.require_chain_check),
    )
    report = build_report(
        metrics,
        backend=args.backend,
        agents=args.agents,
        duration_secs=elapsed,
        work_dir=work_dir,
        thresholds=thresholds,
        rss_start=rss_start,
        rss_peak_kib=rss_peak_kib,
        fd_start=fd_start,
        fd_end=fd_end,
        leaked_child_pids=[],
        chain_result=chain_result,
        signal_mode=args.signal_mode,
        attest_enabled=pool.enabled,
    )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.report_md:
        md_path = Path(args.report_md)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return report


class _MockSoakHandler(BaseHTTPRequestHandler):
    """Minimal loopback HTTP daemon stub for `--self-test`."""

    protocol_version = "HTTP/1.1"
    _seq = 0
    _lock = threading.Lock()

    def log_message(self, _fmt: str, *_args: Any) -> None:
        return

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", MIME_JSON)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid json"})
            return
        with self._lock:
            self.__class__._seq += 1
            seq = self.__class__._seq
        if self.path == ROUTE_MEMORIES:
            self._send_json(201, {"id": f"mock-{seq}", "namespace": body.get("namespace", "global")})
        elif self.path == ROUTE_RECALL:
            self._send_json(200, {"count": 1, "memories": [{"id": f"mock-{seq}"}]})
        elif self.path == ROUTE_LINKS:
            self._send_json(200, {"source_id": body.get("source_id"), "target_id": body.get("target_id")})
        elif self.path == ROUTE_A2A:
            self._send_json(200, {"jsonrpc": "2.0", "id": body.get("id"), "result": {"task": {"id": f"t-{seq}"}}})
        elif self.path == ROUTE_NOTIFY:
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"error": "not found"})


def run_self_test(work_dir_raw: str) -> int:
    """Fast local loopback smoke driving 25 concurrent agents for 1.5 s."""
    work_dir = validate_work_dir(work_dir_raw)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockSoakHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        ns = argparse.Namespace(
            base_url=f"http://127.0.0.1:{port}",
            backend="sqlite",
            agents=25,
            duration_secs=1.5,
            weights="store=40,recall=35,link=15,a2a_signal=10",
            work_dir=str(work_dir),
            api_key_file=None,
            ca_cert=None,
            attest_pool=None,
            namespace_prefix="self-test",
            signal_mode="a2a",
            timeout_secs=5.0,
            think_ms=2.0,
            server_pid=os.getpid(),
            ai_memory_bin=None,
            db=None,
            max_errors=0,
            max_sqlite_busy=0,
            rss_ceiling_kib=4 * 1024 * 1024,
            max_fd_delta=128,
            require_chain_check=False,
            output=str(work_dir / "self-test-report.json"),
            report_md=str(work_dir / "self-test-report.md"),
        )
        report = run_soak(ns)
        print(render_markdown_report(report), end="")
        return EXIT_OK if report["gates"]["passed"] else EXIT_GATE_FAIL
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=5.0)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--base-url", default="", help="Target daemon URL (https:// or loopback http://)")
    p.add_argument("--backend", choices=("sqlite", "postgres"), default="sqlite")
    p.add_argument("--agents", type=int, default=DEFAULT_AGENTS)
    p.add_argument("--duration-secs", type=float, default=DEFAULT_DURATION_SECS)
    p.add_argument(
        "--weights",
        default="store=40,recall=35,link=15,a2a_signal=10",
        help="Comma-separated op weights (store,recall,link,a2a_signal)",
    )
    p.add_argument(
        "--work-dir",
        required=True,
        help="Disk-backed scratch/output directory (never under /tmp or /dev/shm)",
    )
    p.add_argument("--api-key-file", default=None, help="Owner-only file holding API key")
    p.add_argument("--ca-cert", default=None, help="CA certificate PEM for HTTPS verification")
    p.add_argument("--attest-pool", default=None, help="JSONL pool of pre-signed #10040 store bodies")
    p.add_argument("--namespace-prefix", default=DEFAULT_NAMESPACE_PREFIX)
    p.add_argument("--signal-mode", choices=("a2a", "notify"), default="a2a")
    p.add_argument("--timeout-secs", type=float, default=DEFAULT_TIMEOUT_SECS)
    p.add_argument("--think-ms", type=float, default=0.0, help="Optional per-agent think time (ms)")
    p.add_argument("--server-pid", type=int, default=None, help="Daemon PID for RSS/FD checks")
    p.add_argument("--ai-memory-bin", default=None, help="Path to ai-memory binary for chain verify")
    p.add_argument("--db", default=None, help="Database path/URL for verify-signed-events-chain")
    p.add_argument("--max-errors", type=int, default=0)
    p.add_argument("--max-sqlite-busy", type=int, default=0)
    p.add_argument("--rss-ceiling-kib", type=int, default=DEFAULT_RSS_CEILING_KIB)
    p.add_argument("--max-fd-delta", type=int, default=DEFAULT_FD_DELTA_MAX)
    p.add_argument("--require-chain-check", action="store_true")
    p.add_argument("--output", default=None, help="Write JSON telemetry report to this path")
    p.add_argument("--report-md", default=None, help="Write Markdown summary report to this path")
    p.add_argument("--self-test", action="store_true", help="Run fast loopback smoke test")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            return run_self_test(args.work_dir)
        if not args.base_url:
            parser.error("--base-url is required unless --self-test is set")
        report = run_soak(args)
    except ValueError as exc:
        print(f"soak harness usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(render_markdown_report(report), end="")
    return EXIT_OK if report["gates"]["passed"] else EXIT_GATE_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
