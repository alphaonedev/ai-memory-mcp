#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Shared infrastructure for the ai-memory v1.0.0 GA Tier-1 benchmark suite.

Provides binary-faithful, zero-/tmp, Python 3.12+ stdlib-only primitives:
- Hardware, OS, toolchain, and host-load provenance manifest collection.
- Fail-closed quiet-host gate (load1 < 2.0 for latency runs, with explicit
  --allow-busy override recorded loudly for non-canonical smoke runs).
- Disk and RAM preflight checks enforcing standing operator floors.
- Ephemeral SQLite and PostgreSQL 19.0 (+ AGE + pgvector) DB mint/drop
  helpers that read credentials from env/file and never print secrets.
- Persistent `ai-memory serve` HTTPS daemon manager and keep-alive REST client
  (supporting both unsigned and Ed25519-attested writes).
- Streaming SHA-256 dataset verifier (fail-closed) and 64-bit deterministic RNG.
- Exact deterministic IR and latency metrics (zero LLM judge).
"""

from __future__ import annotations

import datetime
import enum
import hashlib
import http.client
import json
import math
import os
import platform
import random
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import uuid
from collections.abc import Sequence, Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
BENCHMARK_SUITE_VERSION = "1.0.0-ga"

DEFAULT_BINARY_PATH = "/usr/local/bin/ai-memory"
DEFAULT_SCRATCH_RELPATH = Path(".local-runs") / "bench-v100"
DEFAULT_QUIET_LOAD1_MAX = 2.0
DEFAULT_SEED_64 = 0xA1_1000_0001_2026_01
MAX_SEED_64 = (1 << 64) - 1

MIN_ROOT_FREE_GIB = 100.0
MIN_EXTRA_DISK_FREE_GIB = 60.0
MIN_PG_VOL_FREE_GIB = 1.0
MIN_RAM_AVAIL_GIB = 12.0
ENV_EXTRA_DISK_PATH = "AI_MEMORY_BENCH_EXTRA_DISK"
ENV_PG_VOL_PATH = "AI_MEMORY_BENCH_PG_VOL"

BYTES_PER_GIB = 1024.0**3
KIB_PER_GIB = 1024.0**2
SHA256_CHUNK_BYTES = 65536
SHA256_HEX_LEN = 64

DAEMON_HOST = "127.0.0.1"
DAEMON_BOOT_TIMEOUT_SECS = 30.0
DAEMON_STOP_TIMEOUT_SECS = 10.0
DAEMON_HEALTH_POLL_SECS = 0.15
DEFAULT_HTTP_TIMEOUT_SECS = 60.0
DEFAULT_CLIENT_AGENT_ID = "bench-v100-client"
SUBPROCESS_DEFAULT_TIMEOUT_SECS = 30.0
PSQL_TIMEOUT_SECS = 60.0

EPHEMERAL_PG_PREFIX = "ai_memory_bench_v100"
SHARED_DB_FORBIDDEN = "ai_memory" + "_test"
DEFAULT_WRITE_KIND = "observation"
TOKEN_WORDS_TO_SUBWORD_RATIO = 1.33

FORBIDDEN_TMP_EXACT = frozenset({
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/run",
})
FORBIDDEN_TMP_PREFIXES = (
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
    "/dev/shm/",
    "/run/",
)

URL_CREDENTIAL_RE = re.compile(r"://[^@\s/]+@")
BEARER_SECRET_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAFE_PG_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
WORD_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)

NON_APPLICABLE_BENCHMARKS: tuple[dict[str, str], ...] = (
    {
        "benchmark": "ATM-Bench",
        "category": "Multimodal (photos, videos, emails)",
        "verdict": "Not Applicable (Multimodal Image/Video)",
        "rationale": (
            "ai-memory v1.0.0 is a text, structured-JSON, temporal-KG, and vector "
            "memory substrate without a vision/video encoder; adding an external VLM "
            "captioner would benchmark the VLM rather than ai-memory. Text-only email "
            "and conversational recall is covered by LongMemEval-S and LoCoMo."
        ),
    },
    {
        "benchmark": "ViDoRe V3",
        "category": "Visual Document Retrieval (charts, PDFs, slides)",
        "verdict": "Not Applicable (Visual Document Retrieval)",
        "rationale": (
            "Evaluates ColPali / VLM page-image visual embeddings over rendered PDFs "
            "and slide decks, outside ai-memory's text and structured memory modality."
        ),
    },
    {
        "benchmark": "MIRACL-Vision",
        "category": "Multilingual Visual-Textual Layout",
        "verdict": "Not Applicable (Visual-Textual Layout)",
        "rationale": (
            "Evaluates multimodal image-layout encoders on scanned visual document "
            "pages rather than an agent memory substrate."
        ),
    },
)


class ExitCode(enum.IntEnum):
    """Explicit process exit codes for benchmark runners."""

    OK = 0
    GATE_FAILED = 1
    USAGE_ERROR = 2
    EXEC_FAILED = 3


class BackendKind(enum.Enum):
    """Supported storage backends for v1.0.0 GA parity runs."""

    SQLITE = "sqlite"
    POSTGRES = "postgres"


class RetrievalMode(enum.Enum):
    """Supported retrieval tiers/modes."""

    KEYWORD = "keyword"
    SEMANTIC = "semantic"
    HYBRID_RERANK = "hybrid+rerank"

    def config_tier(self) -> str:
        """Return the config.toml `tier` setting matching this retrieval mode."""
        match self:
            case RetrievalMode.KEYWORD:
                return "keyword"
            case RetrievalMode.SEMANTIC:
                return "semantic"
            case RetrievalMode.HYBRID_RERANK:
                return "semantic"
            case _:
                raise BenchError(ExitCode.USAGE_ERROR, f"unsupported retrieval mode: {self}")


class BenchError(Exception):
    """Fail-closed benchmark error with an explicit exit code."""

    def __init__(self, code: int | ExitCode, message: str) -> None:
        clean = redact_secrets(message)
        super().__init__(clean)
        self.code = int(code)
        self.message = clean


class HttpApiError(BenchError):
    """HTTP error raised by AiMemoryHttpClient on non-2xx responses."""

    def __init__(self, status: int, path: str, body: Any) -> None:
        body_text = body if isinstance(body, str) else json.dumps(body, sort_keys=True)
        truncated = body_text[:400]
        super().__init__(
            ExitCode.EXEC_FAILED,
            f"HTTP {status} on {path}: {redact_secrets(truncated)}",
        )
        self.status = status
        self.path = path
        self.body = body


def redact_secrets(text: str) -> str:
    """Strip embedded URL credentials, bearer tokens, and PEM key blocks."""
    out = PRIVATE_KEY_BLOCK_RE.sub("<redacted-private-key>", text)
    out = URL_CREDENTIAL_RE.sub("://<redacted>@", out)
    out = BEARER_SECRET_RE.sub(r"\1<redacted>", out)
    return out


def utc_now_iso() -> str:
    """Return the current UTC timestamp in RFC3339 seconds precision."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_rfc3339_offset() -> str:
    """Return UTC timestamp with explicit +00:00 offset for attestation envelopes."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def default_repo_root() -> Path:
    """Resolve repository root from benchmarks/v1.0.0-ga/common.py."""
    return Path(__file__).resolve().parents[2]


def validate_non_tmp_path(path: Path) -> Path:
    """Fail closed if a lexical or resolved path points into /tmp or tmpfs."""
    candidates = [os.path.normpath(str(path))]
    try:
        candidates.append(str(path.resolve(strict=False)))
    except OSError:
        pass
    for candidate in candidates:
        if candidate in FORBIDDEN_TMP_EXACT or any(
            candidate.startswith(prefix) for prefix in FORBIDDEN_TMP_PREFIXES
        ):
            raise BenchError(
                ExitCode.USAGE_ERROR,
                f"refusing forbidden tmp/tmpfs path: {path}",
            )
    return path


def ensure_disk_backed_path(path: Path | str) -> Path:
    """Validate that `path` is disk-backed (not under /tmp or any tmpfs)."""
    return validate_non_tmp_path(Path(path))


def ensure_scratch_dir(repo_root: Path, subdir: str | None = None) -> Path:
    """Create and return a verified disk-backed scratch directory under .local-runs/."""
    base = validate_non_tmp_path(repo_root.resolve() / DEFAULT_SCRATCH_RELPATH)
    target = base if not subdir else validate_non_tmp_path(base / subdir)
    target.mkdir(parents=True, exist_ok=True)
    return target


def safe_rmtree_under_scratch(path: Path, scratch_root: Path) -> None:
    """Remove a directory only after proving it resides strictly beneath scratch_root."""
    resolved_root = validate_non_tmp_path(scratch_root.resolve())
    resolved_path = validate_non_tmp_path(path.resolve())
    if resolved_path == resolved_root or resolved_root not in resolved_path.parents:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"refusing to delete path outside scratch root: {resolved_path}",
        )
    if resolved_path.exists():
        shutil.rmtree(resolved_path)


def resolve_binary(binary: str | None = None) -> str:
    """Resolve and validate the ai-memory binary path (fail-closed)."""
    candidate = binary or os.environ.get("AI_MEMORY_BENCH_BINARY") or DEFAULT_BINARY_PATH
    path = Path(candidate)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"ai-memory binary not found or not executable: {candidate}",
        )
    return str(path)


def parse_seed64(raw: int | str) -> int:
    """Parse and validate a pinned unsigned 64-bit integer seed."""
    if isinstance(raw, bool):
        raise BenchError(ExitCode.USAGE_ERROR, "seed must be an integer, not bool")
    if isinstance(raw, int):
        value = raw
    else:
        text = raw.strip()
        if not text:
            raise BenchError(ExitCode.USAGE_ERROR, "seed must not be empty")
        try:
            value = int(text, 0)
        except ValueError as exc:
            raise BenchError(
                ExitCode.USAGE_ERROR, f"invalid 64-bit integer seed: {raw!r}"
            ) from exc
    if value < 0 or value > MAX_SEED_64:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"seed {value} out of unsigned 64-bit range 0..={MAX_SEED_64}",
        )
    return value


def make_rng(seed: int, salt: str = "") -> random.Random:
    """Create an isolated deterministic Random instance from (seed, salt)."""
    validated = parse_seed64(seed)
    digest = hashlib.sha256(f"{validated:016x}:{salt}".encode("utf-8")).digest()
    derived = int.from_bytes(digest[:8], "big")
    return random.Random(derived)


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest of a regular, non-symlink file."""
    validate_non_tmp_path(path)
    if path.is_symlink():
        raise BenchError(ExitCode.USAGE_ERROR, f"refusing symlink dataset path: {path}")
    if not path.is_file():
        raise BenchError(ExitCode.USAGE_ERROR, f"dataset file not found: {path}")
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(SHA256_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_dataset_sha256(path: Path, expected_sha256: str) -> str:
    """Verify a dataset file matches its pinned 64-hex SHA-256 checksum (fail-closed)."""
    expected = expected_sha256.strip().lower()
    if not SHA256_HEX_RE.match(expected):
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"expected SHA-256 must be {SHA256_HEX_LEN} hex characters, got {expected_sha256!r}",
        )
    actual = sha256_file(path)
    if actual != expected:
        raise BenchError(
            ExitCode.GATE_FAILED,
            f"dataset SHA-256 mismatch for {path}: expected {expected}, got {actual}",
        )
    return actual


def _probe_subprocess_env() -> dict[str, str]:
    """Build minimal env for read-only CLI probes without creating `./.local` in cwd."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "AI_MEMORY_NO_CONFIG": "1",
    }
    home = os.environ.get("HOME")
    if home:
        env["HOME"] = home
    xdg_state = os.environ.get("XDG_STATE_HOME")
    if xdg_state:
        env["XDG_STATE_HOME"] = xdg_state
    tmpdir = os.environ.get("TMPDIR")
    if tmpdir:
        env["TMPDIR"] = tmpdir
    return env


def _capture_first_line(cmd: list[str], cwd: Path | None = None) -> str:
    """Run a quick read-only command and return its first stdout line or 'unknown'."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=_probe_subprocess_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return lines[0] if lines else "unknown"


def _read_binary_features(binary: str) -> list[str]:
    """Query `ai-memory features --json` on the target binary."""
    try:
        proc = subprocess.run(
            [binary, "features", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env=_probe_subprocess_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    for line in reversed(proc.stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                return []
            feats = parsed.get("features")
            if isinstance(feats, list):
                return [str(x) for x in feats]
    return []


def read_memory_gib() -> tuple[float | None, float | None]:
    """Read (total_gib, available_gib) RAM from /proc/meminfo on Linux."""
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None, None
    total_kib: int | None = None
    avail_kib: int | None = None
    for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                total_kib = int(parts[1])
        elif line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                avail_kib = int(parts[1])
    total_gib = round(total_kib / KIB_PER_GIB, 2) if total_kib is not None else None
    avail_gib = round(avail_kib / KIB_PER_GIB, 2) if avail_kib is not None else None
    return total_gib, avail_gib


def read_cpu_model() -> str:
    """Return human-readable CPU model name."""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                _, _, rhs = line.partition(":")
                if rhs.strip():
                    return rhs.strip()
    return platform.processor() or platform.machine() or "unknown"


def read_loadavg() -> tuple[float, float, float]:
    """Return (load1, load5, load15) from os.getloadavg()."""
    l1, l5, l15 = os.getloadavg()
    return round(l1, 3), round(l5, 3), round(l15, 3)


def check_quiet_host(
    *,
    max_load1: float = DEFAULT_QUIET_LOAD1_MAX,
    allow_busy: bool = False,
    load1_override: float | None = None,
) -> dict[str, Any]:
    """Enforce the quiet-host latency gate (load1 < max_load1).

    Fails closed when load1 >= max_load1 unless allow_busy is explicitly True
    (for non-canonical smoke runs), in which case status records the override.
    """
    if max_load1 <= 0 or not math.isfinite(max_load1):
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"max_load1 must be finite and positive, got {max_load1!r}",
        )
    if load1_override is not None:
        if not math.isfinite(load1_override) or load1_override < 0:
            raise BenchError(
                ExitCode.USAGE_ERROR,
                f"load1_override must be finite and non-negative, got {load1_override!r}",
            )
        load1 = round(load1_override, 3)
    else:
        load1, _, _ = read_loadavg()

    passed = load1 < max_load1
    if not passed and not allow_busy:
        raise BenchError(
            ExitCode.GATE_FAILED,
            f"quiet-host gate refused latency run: load1={load1:.2f} >= {max_load1:.2f} "
            "(pass --allow-busy for non-canonical smoke tests only)",
        )
    return {
        "gate": "quiet_host",
        "max_load1": max_load1,
        "observed_load1": load1,
        "quiet_passed": passed,
        "allow_busy_override": bool(allow_busy and not passed),
        "canonical_timing_valid": passed,
    }


def check_host_resources(
    *,
    min_root_free_gib: float = MIN_ROOT_FREE_GIB,
    min_extra_disk_free_gib: float = MIN_EXTRA_DISK_FREE_GIB,
    min_pg_vol_free_gib: float = MIN_PG_VOL_FREE_GIB,
    min_ram_avail_gib: float = MIN_RAM_AVAIL_GIB,
    extra_disk_path: str | None = None,
    pg_vol_path: str | None = None,
    require_pg_vol: bool = False,
    disk_overrides: dict[str, float] | None = None,
    ram_avail_override: float | None = None,
) -> dict[str, Any]:
    """Verify host disk & RAM floors before heavy benchmark legs (fail-closed).

    `/` (>= 100 GiB), optional external/worktree disk (`AI_MEMORY_BENCH_EXTRA_DISK`,
    >= 60 GiB when set or present), and available RAM (>= 12 GiB) are hard gates.
    An optional PostgreSQL volume (`AI_MEMORY_BENCH_PG_VOL`, >= 1 GiB) is reported
    and enforced as a hard gate whenever `require_pg_vol` is True.
    """
    resolved_extra = (extra_disk_path or os.environ.get(ENV_EXTRA_DISK_PATH, "")).strip() or None
    resolved_pg_vol = (pg_vol_path or os.environ.get(ENV_PG_VOL_PATH, "")).strip() or None

    mount_floors: list[tuple[str, float, bool, bool]] = [
        ("/", min_root_free_gib, True, True),
    ]
    if resolved_extra:
        mount_floors.append((resolved_extra, min_extra_disk_free_gib, False, True))
    if resolved_pg_vol:
        mount_floors.append((resolved_pg_vol, min_pg_vol_free_gib, False, require_pg_vol))

    disk_report: dict[str, dict[str, Any]] = {}
    failures: list[str] = []

    for mount, floor_gib, required_mount, enforce_floor in mount_floors:
        if disk_overrides is not None and mount in disk_overrides:
            free_gib = round(float(disk_overrides[mount]), 2)
        elif Path(mount).exists():
            usage = shutil.disk_usage(mount)
            free_gib = round(usage.free / BYTES_PER_GIB, 2)
        elif required_mount:
            failures.append(f"required mount missing: {mount}")
            continue
        else:
            continue
        ok = free_gib >= floor_gib
        disk_report[mount] = {
            "free_gib": free_gib,
            "floor_gib": floor_gib,
            "enforced": enforce_floor,
            "ok": ok,
        }
        if not ok and enforce_floor:
            failures.append(f"disk {mount} free={free_gib:.2f} GiB < floor {floor_gib:.2f} GiB")

    if ram_avail_override is not None:
        ram_total_gib, ram_avail_gib = None, round(float(ram_avail_override), 2)
    else:
        ram_total_gib, ram_avail_gib = read_memory_gib()

    ram_ok = True
    if ram_avail_gib is not None:
        ram_ok = ram_avail_gib >= min_ram_avail_gib
        if not ram_ok:
            failures.append(
                f"available RAM={ram_avail_gib:.2f} GiB < floor {min_ram_avail_gib:.2f} GiB"
            )

    if failures:
        raise BenchError(
            ExitCode.GATE_FAILED,
            "host resource preflight refused run: " + "; ".join(failures),
        )
    return {
        "disk": disk_report,
        "ram_total_gib": ram_total_gib,
        "ram_avail_gib": ram_avail_gib,
        "ram_floor_gib": min_ram_avail_gib,
        "ram_ok": ram_ok,
    }


def sanitize_binary_path_for_report(binary: str) -> str:
    """Avoid leaking operator home directories (/home/<user>, /Users/<user>) in JSON reports."""
    norm = os.path.normpath(binary)
    if norm.startswith(("/home/", "/Users/")):
        return Path(norm).name
    return norm


def collect_manifest(
    repo_root: Path,
    binary: str,
    *,
    backend: str,
    tier: str,
    seed: int | None = None,
    pg_version: str | None = None,
    quiet_gate: dict[str, Any] | None = None,
    resources: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect reproducible hardware, OS, toolchain, binary, and host-load manifest."""
    ram_total_gib, ram_avail_gib = read_memory_gib()
    load1, load5, load15 = read_loadavg()
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "suite_version": BENCHMARK_SUITE_VERSION,
        "generated_at_utc": utc_now_iso(),
        "git_sha": _capture_first_line(["git", "rev-parse", "HEAD"], cwd=repo_root),
        "binary_path": sanitize_binary_path_for_report(binary),
        "binary_version": _capture_first_line([binary, "--version"]),
        "binary_features": _read_binary_features(binary),
        "rustc_version": _capture_first_line(["rustc", "--version"], cwd=repo_root),
        "python_version": platform.python_version(),
        "os": platform.system(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_model": read_cpu_model(),
        "logical_cores": os.cpu_count() or 0,
        "ram_total_gib": ram_total_gib,
        "ram_avail_gib": ram_avail_gib,
        "load_avg": {"load1": load1, "load5": load5, "load15": load15},
        "backend": backend,
        "tier": tier,
        "postgres_server_version": pg_version,
        "seed_u64": f"0x{seed:016x}" if seed is not None else None,
        "quiet_host_gate": quiet_gate,
        "resource_preflight": resources,
    }
    if extra:
        manifest.update(extra)
    return manifest


# ---------------------------------------------------------------------------
# Ephemeral SQLite and PostgreSQL 19.0 database lifecycle helpers
# ---------------------------------------------------------------------------


def make_ephemeral_pg_name(now_unix: int | None = None) -> str:
    """Mint a unique ephemeral Postgres database name under EPHEMERAL_PG_PREFIX."""
    ts = int(time.time()) if now_unix is None else now_unix
    suffix = uuid.uuid4().hex[:8]
    name = f"{EPHEMERAL_PG_PREFIX}_{ts:010d}_{suffix}"
    if not SAFE_PG_IDENT_RE.match(name):
        raise BenchError(ExitCode.USAGE_ERROR, f"generated invalid PG identifier: {name}")
    return name


def replace_pg_url_database(raw_url: str, new_db: str) -> str:
    """Swap only the database path segment of a Postgres URL, preserving query params."""
    if new_db.lower() == SHARED_DB_FORBIDDEN:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"refusing forbidden shared database name: {new_db}",
        )
    if not SAFE_PG_IDENT_RE.match(new_db):
        raise BenchError(ExitCode.USAGE_ERROR, f"invalid Postgres database name: {new_db!r}")
    parts = urllib.parse.urlsplit(raw_url.strip())
    if parts.scheme not in ("postgres", "postgresql") or not parts.hostname:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"invalid Postgres URL scheme or host: {redact_secrets(raw_url)}",
        )
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, f"/{new_db}", parts.query, parts.fragment)
    )


def load_pg_base_url(pg_url_file: Path | None = None) -> str:
    """Load base Postgres URL from --pg-url-file or env without echoing secrets."""
    if pg_url_file is not None:
        validate_non_tmp_path(pg_url_file)
        if not pg_url_file.is_file():
            raise BenchError(ExitCode.USAGE_ERROR, f"Postgres URL file not found: {pg_url_file}")
        raw = pg_url_file.read_text(encoding="utf-8").strip()
    else:
        raw = (
            os.environ.get("AI_MEMORY_TEST_POSTGRES_URL")
            or os.environ.get("DATABASE_URL")
            or ""
        ).strip()
    if not raw:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            "Postgres backend requires --pg-url-file, AI_MEMORY_TEST_POSTGRES_URL, or DATABASE_URL",
        )
    parts = urllib.parse.urlsplit(raw)
    if parts.scheme not in ("postgres", "postgresql") or not parts.hostname:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"invalid Postgres URL: {redact_secrets(raw)}",
        )
    return raw


def psql_env_from_url(raw_url: str, ca_cert: str | None = None) -> dict[str, str]:
    """Build libpq environment variables without placing credentials on argv."""
    parts = urllib.parse.urlsplit(raw_url.strip())
    if parts.scheme not in ("postgres", "postgresql") or not parts.hostname:
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"invalid Postgres URL: {redact_secrets(raw_url)}",
        )
    query = urllib.parse.parse_qs(parts.query)
    env = dict(os.environ)
    env["PGHOST"] = parts.hostname
    if parts.port is not None:
        env["PGPORT"] = str(parts.port)
    if parts.username is not None:
        env["PGUSER"] = urllib.parse.unquote(parts.username)
    if parts.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parts.password)
    env["PGSSLMODE"] = query.get("sslmode", ["verify-full"])[0]
    rootcert = ca_cert or query.get("sslrootcert", [""])[0]
    if rootcert:
        env["PGSSLROOTCERT"] = rootcert
    return env


def _run_psql(env: dict[str, str], database: str, sql: str) -> str:
    """Execute one SQL statement via psql using libpq env vars only."""
    proc = subprocess.run(
        ["psql", "-d", database, "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql],
        env=env,
        capture_output=True,
        text=True,
        timeout=PSQL_TIMEOUT_SECS,
        check=False,
    )
    if proc.returncode != 0:
        raise BenchError(
            ExitCode.EXEC_FAILED,
            f"psql failed (rc={proc.returncode}): {redact_secrets(proc.stderr.strip())}",
        )
    return proc.stdout.strip()


def drop_ephemeral_pg_db(env: dict[str, str], db_name: str) -> None:
    """Atomically terminate active sessions and drop an ephemeral benchmark database."""
    if not db_name.startswith(f"{EPHEMERAL_PG_PREFIX}_") or not SAFE_PG_IDENT_RE.match(db_name):
        raise BenchError(
            ExitCode.USAGE_ERROR,
            f"refusing to drop non-ephemeral database: {db_name!r}",
        )
    _run_psql(env, "postgres", f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE);')


class EphemeralSqliteDb:
    """Context manager for an isolated SQLite database under .local-runs/bench-v100/."""

    def __init__(self, scratch_root: Path, label: str = "sqlite", *, keep: bool = False) -> None:
        self._scratch_root = validate_non_tmp_path(scratch_root)
        self._label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)[:32]
        self._keep = keep
        self.work_dir: Path | None = None
        self.db_path: Path | None = None

    def __enter__(self) -> Path:
        run_id = f"{self._label}-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        self.work_dir = validate_non_tmp_path(self._scratch_root / run_id)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.work_dir / "bench.db"
        return self.db_path

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._keep and self.work_dir is not None:
            safe_rmtree_under_scratch(self.work_dir, self._scratch_root)


class EphemeralPostgresDb:
    """Context manager minting and dropping an isolated PG 19.0 (+ AGE + pgvector) DB."""

    def __init__(
        self,
        *,
        pg_url_file: Path | None = None,
        pg_ca_cert: str | None = None,
        keep: bool = False,
    ) -> None:
        self._pg_url_file = pg_url_file
        self._pg_ca_cert = pg_ca_cert
        self._keep = keep
        self.db_name: str | None = None
        self.store_url: str | None = None
        self.pg_version: str | None = None
        self._psql_env: dict[str, str] | None = None

    def __enter__(self) -> EphemeralPostgresDb:
        base_url = load_pg_base_url(self._pg_url_file)
        self._psql_env = psql_env_from_url(base_url, self._pg_ca_cert)
        db_name = make_ephemeral_pg_name()
        ephemeral_url = replace_pg_url_database(base_url, db_name)
        _run_psql(self._psql_env, "postgres", f'CREATE DATABASE "{db_name}"')
        try:
            _run_psql(
                self._psql_env,
                db_name,
                "CREATE EXTENSION IF NOT EXISTS age; CREATE EXTENSION IF NOT EXISTS vector;",
            )
            self.pg_version = _run_psql(self._psql_env, db_name, "SHOW server_version;")
        except BaseException:
            drop_ephemeral_pg_db(self._psql_env, db_name)
            raise
        self.db_name = db_name
        self.store_url = ephemeral_url
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._keep and self.db_name is not None and self._psql_env is not None:
            drop_ephemeral_pg_db(self._psql_env, self.db_name)


# ---------------------------------------------------------------------------
# Persistent `ai-memory serve` HTTPS daemon + keep-alive REST client
# ---------------------------------------------------------------------------


def pick_free_loopback_port() -> int:
    """Bind an ephemeral loopback port to reserve a free port number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((DAEMON_HOST, 0))
        return int(sock.getsockname()[1])


@dataclass(frozen=True)
class AttestationConfig:
    """Configuration for Ed25519 write attestation via attest_sign_ts.py / attest_sign."""

    agent_id: str
    agent_priv_file: Path
    attest_sign_bin: Path


class AiMemoryHttpClient:
    """Persistent keep-alive HTTPS REST client for `ai-memory serve`."""

    def __init__(
        self,
        base_url: str,
        *,
        ca_cert: Path | None = None,
        client_cert: Path | None = None,
        client_key: Path | None = None,
        agent_id: str | None = None,
        api_key: str | None = None,
        attestation: AttestationConfig | None = None,
        timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url.strip())
        if parsed.scheme != "https" or not parsed.hostname:
            raise BenchError(
                ExitCode.USAGE_ERROR,
                f"AiMemoryHttpClient requires https:// URL, got {redact_secrets(base_url)}",
            )
        self.base_url = base_url.rstrip("/")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.agent_id = agent_id
        self.api_key = api_key
        self.attestation = attestation
        self.timeout_secs = timeout_secs

        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        if ca_cert is not None:
            ctx.load_verify_locations(cafile=str(ca_cert))
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
        if client_cert is not None and client_key is not None:
            ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
        self._ssl_ctx = ctx
        self._conn: http.client.HTTPSConnection | None = None

    def close(self) -> None:
        """Close the persistent HTTPS connection cleanly."""
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def __enter__(self) -> AiMemoryHttpClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ensure_conn(self) -> http.client.HTTPSConnection:
        if self._conn is None:
            self._conn = http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=self.timeout_secs,
                context=self._ssl_ctx,
            )
        return self._conn

    def request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        """Issue one HTTPS JSON request over the persistent connection."""
        full_path = path
        if query:
            clean_q = {k: v for k, v in query.items() if v is not None}
            if clean_q:
                full_path = f"{path}?{urllib.parse.urlencode(clean_q)}"

        headers = {"accept": "application/json", "connection": "keep-alive"}
        if self.agent_id:
            headers["x-agent-id"] = self.agent_id
        if self.api_key:
            headers["x-api-key"] = self.api_key
        if extra_headers:
            headers.update(extra_headers)

        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"

        last_exc: Exception | None = None
        for attempt in range(2):
            conn = self._ensure_conn()
            try:
                conn.request(method, full_path, body=payload, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                status = resp.status
                break
            except (http.client.HTTPException, OSError) as exc:
                self.close()
                last_exc = exc
                if attempt == 1:
                    raise BenchError(
                        ExitCode.EXEC_FAILED,
                        f"HTTPS request {method} {path} failed: {redact_secrets(str(exc))}",
                    ) from exc
        else:  # pragma: no cover - defensive
            raise BenchError(ExitCode.EXEC_FAILED, f"HTTPS request failed: {last_exc}")

        text = raw.decode("utf-8", errors="replace")
        try:
            parsed: Any = json.loads(text) if text else None
        except json.JSONDecodeError:
            parsed = text
        if not (200 <= status < 300):
            raise HttpApiError(status, path, parsed)
        return parsed

    def _sign_write(
        self,
        attest: AttestationConfig,
        *,
        namespace: str,
        title: str,
        content: str,
        created_at: str,
    ) -> str:
        """Invoke the configured first-party attest_sign helper for Ed25519 signature."""
        cmd = [
            str(attest.attest_sign_bin),
            "--agent-id",
            attest.agent_id,
            "--namespace",
            namespace,
            "--title",
            title,
            "--kind",
            DEFAULT_WRITE_KIND,
            "--created-at",
            created_at,
            "--content-file",
            "-",
            "--priv-file",
            str(attest.agent_priv_file),
        ]
        proc = subprocess.run(
            cmd,
            input=content.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=self.timeout_secs,
            check=False,
        )
        if proc.returncode != 0:
            err = redact_secrets(proc.stderr.decode("utf-8", errors="replace").strip())
            raise BenchError(
                ExitCode.EXEC_FAILED,
                f"attest_sign failed (rc={proc.returncode}): {err}",
            )
        sig = proc.stdout.decode("utf-8", errors="replace").strip()
        if not sig:
            raise BenchError(ExitCode.EXEC_FAILED, "attest_sign returned empty signature")
        return sig

    def health(self) -> dict[str, Any]:
        return self.request("GET", "/api/v1/health")

    def capabilities(self) -> dict[str, Any]:
        return self.request("GET", "/api/v1/capabilities")

    def stats(self) -> dict[str, Any]:
        return self.request("GET", "/api/v1/stats")

    def store(
        self,
        *,
        title: str,
        content: str,
        namespace: str = "bench",
        tier: str = "long",
        tags: list[str] | None = None,
        priority: int = 5,
        source: str = "import",
        metadata: dict[str, Any] | None = None,
        force: bool = False,
        signed: bool = False,
        attestation: AttestationConfig | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "title": title,
            "content": content,
            "namespace": namespace,
            "tier": tier,
            "priority": priority,
            "source": source,
        }
        if tags is not None:
            body["tags"] = tags
        if metadata is not None:
            body["metadata"] = metadata
        if force:
            body["force"] = True
        if signed:
            cfg = attestation or self.attestation
            if cfg is None:
                raise BenchError(
                    ExitCode.USAGE_ERROR,
                    "signed=True requires AttestationConfig on call or client",
                )
            created_at = utc_now_rfc3339_offset()
            sig = self._sign_write(
                cfg,
                namespace=namespace,
                title=title,
                content=content,
                created_at=created_at,
            )
            body["agent_id"] = cfg.agent_id
            body["signature"] = sig
            body["created_at"] = created_at
        return self.request("POST", "/api/v1/memories", body=body)

    def update(
        self,
        memory_id: str,
        *,
        title: str | None = None,
        content: str | None = None,
        tags: list[str] | None = None,
        priority: int | None = None,
        tier: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if title is not None:
            body["title"] = title
        if content is not None:
            body["content"] = content
        if tags is not None:
            body["tags"] = tags
        if priority is not None:
            body["priority"] = priority
        if tier is not None:
            body["tier"] = tier
        if metadata is not None:
            body["metadata"] = metadata
        quoted = urllib.parse.quote(memory_id, safe="")
        return self.request("PUT", f"/api/v1/memories/{quoted}", body=body)

    def get(self, memory_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(memory_id, safe="")
        return self.request("GET", f"/api/v1/memories/{quoted}")

    def recall(
        self,
        context: str,
        *,
        namespace: str | None = None,
        limit: int = 10,
        tags: str | None = None,
        budget_tokens: int | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"context": context, "limit": limit}
        if namespace is not None:
            body["namespace"] = namespace
        if tags is not None:
            body["tags"] = tags
        if budget_tokens is not None:
            body["budget_tokens"] = budget_tokens
        if since is not None:
            body["since"] = since
        if until is not None:
            body["until"] = until
        return self.request("POST", "/api/v1/recall", body=body)

    def link(
        self,
        source_id: str,
        target_id: str,
        *,
        relation: str = "related_to",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "source_id": source_id,
            "target_id": target_id,
            "relation": relation,
        }
        return self.request("POST", "/api/v1/links", body=body)

    def consolidate(
        self,
        ids: list[str],
        *,
        title: str,
        summary: str,
        namespace: str = "bench",
        tier: str = "long",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "ids": ids,
            "title": title,
            "summary": summary,
            "namespace": namespace,
            "tier": tier,
        }
        return self.request("POST", "/api/v1/consolidate", body=body)

    def reflect(
        self,
        source_ids: list[str],
        *,
        title: str,
        content: str,
        namespace: str = "bench",
        tier: str = "long",
        tags: list[str] | None = None,
        priority: int = 6,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "source_ids": source_ids,
            "title": title,
            "content": content,
            "namespace": namespace,
            "tier": tier,
            "priority": priority,
        }
        if tags is not None:
            body["tags"] = tags
        return self.request("POST", "/api/v1/memory_reflect", body=body)

    def kg_query(
        self,
        source_id: str,
        *,
        max_depth: int = 3,
        namespace: str | None = None,
        limit: int = 20,
        include_invalidated: bool = False,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "source_id": source_id,
            "max_depth": max_depth,
            "limit": limit,
            "include_invalidated": include_invalidated,
        }
        if namespace is not None:
            body["namespace"] = namespace
        return self.request("POST", "/api/v1/kg/query", body=body)

    def find_paths(
        self,
        source_id: str,
        target_id: str,
        *,
        max_depth: int = 4,
        max_results: int = 10,
    ) -> dict[str, Any]:
        body = {
            "source_id": source_id,
            "target_id": target_id,
            "max_depth": max_depth,
            "max_results": max_results,
        }
        return self.request("POST", "/api/v1/kg/find_paths", body=body)

    def kg_timeline(
        self,
        source_id: str,
        *,
        since: str | None = None,
        until: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        query: dict[str, Any] = {"source_id": source_id, "limit": limit}
        if since is not None:
            query["since"] = since
        if until is not None:
            query["until"] = until
        return self.request("GET", "/api/v1/kg/timeline", query=query)

    def detect_contradictions(
        self,
        *,
        namespace: str | None = None,
        topic: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        query: dict[str, Any] = {"limit": limit}
        if namespace is not None:
            query["namespace"] = namespace
        if topic is not None:
            query["topic"] = topic
        return self.request("GET", "/api/v1/contradictions", query=query)

    def detect_contradiction_pair(
        self, id_a: str, id_b: str, *, conserve: bool = False
    ) -> dict[str, Any]:
        return self.request(
            "POST",
            "/api/v1/memories/detect-contradiction",
            body={"id_a": id_a, "id_b": id_b, "conserve": conserve},
        )


def render_daemon_config_toml(tier: str, *, enable_reranker: bool = False) -> str:
    """Render minimal isolated config.toml for `ai-memory serve`."""
    lines = [f'tier = "{tier}"']
    if enable_reranker:
        lines.extend(["", "[reranker]", "enabled = true"])
    return "\n".join(lines) + "\n"


def verify_reranker_capability(caps: Any) -> None:
    """Fail closed if hybrid+rerank was requested but /api/v1/capabilities shows reranker inactive."""
    if not isinstance(caps, dict):
        raise BenchError(
            ExitCode.GATE_FAILED,
            "hybrid+rerank requested but /api/v1/capabilities returned non-object response",
        )
    features = caps.get("features")
    if not isinstance(features, dict):
        raise BenchError(
            ExitCode.GATE_FAILED,
            "hybrid+rerank requested but /api/v1/capabilities omitted 'features' block",
        )
    reranker_active = features.get("reranker_active")
    cross_encoder = features.get("cross_encoder_reranking")
    if reranker_active != "neural" or cross_encoder is not True:
        raise BenchError(
            ExitCode.GATE_FAILED,
            "hybrid+rerank requested but /api/v1/capabilities reported inactive/degraded reranker: "
            f"reranker_active={reranker_active!r}, cross_encoder_reranking={cross_encoder!r}",
        )


def _write_secret_file_0600(path: Path, content: str) -> Path:
    """Create a secret file atomically with mode 0600 (never world/group-readable)."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(fd, 0o600)
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    return path


class AiMemoryDaemon:
    """Context manager launching an isolated HTTPS `ai-memory serve` daemon."""

    def __init__(
        self,
        *,
        binary: str,
        scratch_root: Path,
        tier: str = "keyword",
        enable_reranker: bool = False,
        db_path: Path | None = None,
        store_url: str | None = None,
        security_profile: str | None = None,
        require_attestation: bool = False,
        extra_env: dict[str, str] | None = None,
        keep_workdir: bool = False,
    ) -> None:
        if (db_path is None) == (store_url is None):
            raise BenchError(
                ExitCode.USAGE_ERROR,
                "AiMemoryDaemon requires exactly one of db_path or store_url",
            )
        self.binary = resolve_binary(binary)
        self._scratch_root = validate_non_tmp_path(scratch_root)
        self.tier = tier
        self.enable_reranker = enable_reranker
        self.db_path = validate_non_tmp_path(db_path) if db_path is not None else None
        self.store_url = store_url
        self.security_profile = security_profile
        self.require_attestation = require_attestation
        self._extra_env = dict(extra_env) if extra_env else {}
        self._keep_workdir = keep_workdir

        self.work_dir: Path | None = None
        self.key_dir: Path | None = None
        self.store_url_file: Path | None = None
        self.ca_cert_path: Path | None = None
        self.port: int | None = None
        self.base_url: str | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._log_file: Any = None

    def _build_env(self, work_dir: Path, key_dir: Path, xdg_config: Path) -> dict[str, str]:
        tmp_dir = work_dir / "tmp"
        state_dir = work_dir / "state"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        state_dir.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(work_dir),
            "XDG_CONFIG_HOME": str(xdg_config),
            "XDG_STATE_HOME": str(state_dir),
            "AI_MEMORY_KEY_DIR": str(key_dir),
            "AI_MEMORY_MAX_MEMORIES_PER_DAY": "10000000",
            "AI_MEMORY_MAX_STORAGE_BYTES": "10737418240",
            "AI_MEMORY_MAX_LINKS_PER_DAY": "10000000",
            "TMPDIR": str(tmp_dir),
        }
        if not self.require_attestation and self.security_profile != "asi-hard":
            env["AI_MEMORY_REQUIRE_AGENT_ATTESTATION"] = "0"
        if self.security_profile:
            env["AI_MEMORY_SECURITY_PROFILE"] = self.security_profile
        if self.tier != "keyword" or self.enable_reranker:
            # Reuse already-cached local HuggingFace embedding/reranker models offline
            # even though HOME is isolated to work_dir.
            host_cache = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
            host_hf = Path(os.environ.get("HF_HOME") or (host_cache / "huggingface"))
            if host_hf.is_dir():
                env["HF_HOME"] = str(host_hf)
                env["XDG_CACHE_HOME"] = str(host_cache)
                env["HF_HUB_OFFLINE"] = os.environ.get("HF_HUB_OFFLINE", "1")
        env.update(self._extra_env)
        return env

    def _init_tls(self, key_dir: Path, env: dict[str, str]) -> tuple[Path, Path, Path]:
        tls_env = dict(env)
        tls_env["AI_MEMORY_NO_CONFIG"] = "1"
        proc = subprocess.run(
            [
                self.binary,
                "tls",
                "init",
                "--host",
                DAEMON_HOST,
                "--key-dir",
                str(key_dir),
                "--json",
            ],
            env=tls_env,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_DEFAULT_TIMEOUT_SECS,
            check=False,
        )
        if proc.returncode != 0:
            raise BenchError(
                ExitCode.EXEC_FAILED,
                f"ai-memory tls init failed (rc={proc.returncode}): "
                f"{redact_secrets(proc.stderr.strip())}",
            )
        parsed: dict[str, Any] | None = None
        for line in reversed(proc.stdout.splitlines()):
            s = line.strip()
            if s.startswith("{"):
                parsed = json.loads(s)
                break
        if not parsed or not all(
            k in parsed for k in ("ca_cert_path", "cert_path", "key_path")
        ):
            raise BenchError(
                ExitCode.EXEC_FAILED,
                f"unexpected ai-memory tls init output: {proc.stdout.strip()[:200]}",
            )
        return (
            Path(parsed["ca_cert_path"]),
            Path(parsed["cert_path"]),
            Path(parsed["key_path"]),
        )

    def __enter__(self) -> AiMemoryDaemon:
        run_id = f"daemon-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        work_dir = validate_non_tmp_path(self._scratch_root / run_id)
        work_dir.mkdir(parents=True, exist_ok=True)
        self.work_dir = work_dir

        try:
            key_dir = work_dir / "keys"
            xdg_config = work_dir / "xdg_config"
            cfg_dir = xdg_config / "ai-memory"
            key_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(key_dir, 0o700)
            cfg_dir.mkdir(parents=True, exist_ok=True)
            self.key_dir = key_dir

            cfg_text = render_daemon_config_toml(self.tier, enable_reranker=self.enable_reranker)
            (cfg_dir / "config.toml").write_text(cfg_text, encoding="utf-8")
            mac_cfg_dir = work_dir / ".config" / "ai-memory"
            mac_cfg_dir.mkdir(parents=True, exist_ok=True)
            (mac_cfg_dir / "config.toml").write_text(cfg_text, encoding="utf-8")
            env = self._build_env(work_dir, key_dir, xdg_config)
            ca_cert, cert_path, key_path = self._init_tls(key_dir, env)
            self.ca_cert_path = ca_cert

            port = pick_free_loopback_port()
            self.port = port
            self.base_url = f"https://{DAEMON_HOST}:{port}"

            cmd = [
                self.binary,
                "serve",
                "--host",
                DAEMON_HOST,
                "--port",
                str(port),
                "--tls-cert",
                str(cert_path),
                "--tls-key",
                str(key_path),
            ]
            if self.db_path is not None:
                cmd.extend(["--db", str(self.db_path)])
            else:
                assert self.store_url is not None
                # CWE-214 / #1927: never place PG DSN credentials on process argv.
                url_file = _write_secret_file_0600(key_dir / "store.url", self.store_url + "\n")
                self.store_url_file = url_file
                env["AI_MEMORY_STORE_URL_FILE"] = str(url_file)

            log_path = work_dir / "daemon.log"
            self._log_file = log_path.open("wb")
            self._proc = subprocess.Popen(
                cmd,
                env=env,
                stdout=self._log_file,
                stderr=subprocess.STDOUT,
            )

            deadline = time.monotonic() + DAEMON_BOOT_TIMEOUT_SECS
            last_err = "daemon did not answer health check"
            healthy = False
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    self._cleanup_process()
                    tail = ""
                    if log_path.is_file():
                        tail = redact_secrets(
                            log_path.read_text(encoding="utf-8", errors="replace")[-600:]
                        )
                    raise BenchError(
                        ExitCode.EXEC_FAILED,
                        f"ai-memory serve exited early (rc={self._proc.returncode}): {tail}",
                    )
                try:
                    with self.client(timeout_secs=2.0) as cli:
                        cli.health()
                    healthy = True
                    break
                except BenchError as exc:
                    last_err = exc.message
                    time.sleep(DAEMON_HEALTH_POLL_SECS)

            if not healthy:
                self._cleanup_process()
                tail = ""
                if log_path.is_file():
                    tail = redact_secrets(
                        log_path.read_text(encoding="utf-8", errors="replace")[-600:]
                    )
                raise BenchError(
                    ExitCode.EXEC_FAILED,
                    f"ai-memory serve failed to become healthy within {DAEMON_BOOT_TIMEOUT_SECS}s: "
                    f"{last_err}; log tail: {tail}",
                )

            if self.enable_reranker:
                with self.client(timeout_secs=10.0) as cli:
                    caps = cli.capabilities()
                verify_reranker_capability(caps)

            return self
        except BaseException:
            self._cleanup_process()
            if not self._keep_workdir and self.work_dir is not None:
                safe_rmtree_under_scratch(self.work_dir, self._scratch_root)
            raise

    def _cleanup_process(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.send_signal(signal.SIGTERM)
                self._proc.wait(timeout=DAEMON_STOP_TIMEOUT_SECS)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
        if self._log_file is not None:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None

    def rss_kib(self) -> int | None:
        """Read current resident set size (VmRSS) in KiB of the daemon on Linux."""
        if self._proc is None or self._proc.poll() is not None:
            return None
        status_path = Path(f"/proc/{self._proc.pid}/status")
        if not status_path.is_file():
            return None
        for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1])
        return None

    def client(
        self,
        *,
        agent_id: str | None = DEFAULT_CLIENT_AGENT_ID,
        api_key: str | None = None,
        attestation: AttestationConfig | None = None,
        timeout_secs: float = DEFAULT_HTTP_TIMEOUT_SECS,
    ) -> AiMemoryHttpClient:
        if self.base_url is None or self.ca_cert_path is None:
            raise BenchError(ExitCode.EXEC_FAILED, "daemon is not running")
        return AiMemoryHttpClient(
            self.base_url,
            ca_cert=self.ca_cert_path,
            agent_id=agent_id,
            api_key=api_key,
            attestation=attestation,
            timeout_secs=timeout_secs,
        )

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._cleanup_process()
        if not self._keep_workdir and self.work_dir is not None:
            safe_rmtree_under_scratch(self.work_dir, self._scratch_root)


# ---------------------------------------------------------------------------
# Pure deterministic IR, latency, and token metrics (zero LLM judge)
# ---------------------------------------------------------------------------


def percentile(values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0 <= pct <= 100) over non-empty values."""
    if not values:
        raise BenchError(ExitCode.USAGE_ERROR, "cannot compute percentile of empty sequence")
    if not math.isfinite(pct) or pct < 0.0 or pct > 100.0:
        raise BenchError(
            ExitCode.USAGE_ERROR, f"percentile must be in [0, 100], got {pct!r}"
        )
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    weight = rank - lo
    return ordered[lo] * (1.0 - weight) + ordered[hi] * weight


def latency_summary(latencies_ms: Sequence[float]) -> dict[str, Any]:
    """Summarize wall-clock latencies in milliseconds with P50/P95/P99 and QPS."""
    if not latencies_ms:
        raise BenchError(ExitCode.USAGE_ERROR, "cannot summarize empty latency series")
    for val in latencies_ms:
        if not math.isfinite(val) or val < 0.0:
            raise BenchError(ExitCode.USAGE_ERROR, f"invalid latency sample: {val!r}")
    total_ms = sum(latencies_ms)
    mean_ms = total_ms / len(latencies_ms)
    qps = (len(latencies_ms) / (total_ms / 1000.0)) if total_ms > 0.0 else 0.0
    return {
        "count": len(latencies_ms),
        "min_ms": round(min(latencies_ms), 3),
        "mean_ms": round(mean_ms, 3),
        "p50_ms": round(percentile(latencies_ms, 50.0), 3),
        "p95_ms": round(percentile(latencies_ms, 95.0), 3),
        "p99_ms": round(percentile(latencies_ms, 99.0), 3),
        "max_ms": round(max(latencies_ms), 3),
        "qps": round(qps, 2),
    }


def estimate_tokens(text: str, *, use_tiktoken: bool = False) -> tuple[int, str]:
    """Count tokens deterministically with stdlib by default (optional tiktoken opt-in)."""
    if not text:
        return 0, "stdlib_word_1.33x"
    if use_tiktoken:
        try:
            import tiktoken  # type: ignore[import-not-found]

            enc = tiktoken.get_encoding("cl100k_base")
            return len(enc.encode(text)), "tiktoken_cl100k_base"
        except Exception:
            pass
    words = WORD_TOKEN_RE.findall(text)
    return max(1, int(math.ceil(len(words) * TOKEN_WORDS_TO_SUBWORD_RATIO))), "stdlib_word_1.33x"


def dedup_preserve_order(items: Sequence[str]) -> list[str]:
    """Deduplicate IDs while preserving first-seen rank order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def recall_hit_at_k(retrieved_ids: Sequence[str], gold_ids: AbstractSet[str], k: int) -> float:
    """Binary Recall@K hit indicator (1.0 if any gold ID appears in top-K, else 0.0)."""
    if k <= 0:
        raise BenchError(ExitCode.USAGE_ERROR, f"k must be positive, got {k}")
    if not gold_ids:
        return 1.0 if not retrieved_ids[:k] else 0.0
    top_k = set(dedup_preserve_order(retrieved_ids)[:k])
    return 1.0 if bool(top_k & gold_ids) else 0.0


def set_recall_at_k(retrieved_ids: Sequence[str], gold_ids: AbstractSet[str], k: int) -> float:
    """Fractional Recall@K = |top_k ∩ gold| / |gold|."""
    if k <= 0:
        raise BenchError(ExitCode.USAGE_ERROR, f"k must be positive, got {k}")
    if not gold_ids:
        return 1.0 if not retrieved_ids[:k] else 0.0
    top_k = set(dedup_preserve_order(retrieved_ids)[:k])
    return len(top_k & gold_ids) / len(gold_ids)


def precision_at_k(retrieved_ids: Sequence[str], gold_ids: AbstractSet[str], k: int) -> float:
    """Precision@K = |top_k ∩ gold| / k (strictly penalizes missing or noisy slots)."""
    if k <= 0:
        raise BenchError(ExitCode.USAGE_ERROR, f"k must be positive, got {k}")
    top_k = dedup_preserve_order(retrieved_ids)[:k]
    if not top_k:
        return 0.0
    hits = sum(1 for item in top_k if item in gold_ids)
    return hits / k


def exact_set_metrics(
    retrieved_ids: Sequence[str], gold_ids: AbstractSet[str], *, cutoff: int | None = None
) -> dict[str, Any]:
    """Compute exact-set Precision, Recall, F1, Noise Rate, and Exact-Set Match."""
    deduped = dedup_preserve_order(retrieved_ids)
    predicted = deduped[:cutoff] if cutoff is not None else deduped
    pred_set = set(predicted)
    gold_set = set(gold_ids)

    tp = len(pred_set & gold_set)
    fp = len(pred_set - gold_set)
    fn = len(gold_set - pred_set)

    if not pred_set and not gold_set:
        precision = 1.0
        recall = 1.0
        f1 = 1.0
        noise_rate = 0.0
    else:
        precision = (tp / len(pred_set)) if pred_set else 0.0
        recall = (tp / len(gold_set)) if gold_set else 0.0
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
        noise_rate = (fp / len(pred_set)) if pred_set else 0.0

    return {
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "noise_rate": round(noise_rate, 6),
        "exact_match": pred_set == gold_set,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
    }


def mrr_score(retrieved_ids: Sequence[str], gold_ids: AbstractSet[str]) -> float:
    """Mean Reciprocal Rank for a single query (1/rank of first gold hit, else 0.0)."""
    if not gold_ids:
        return 0.0
    for idx, item in enumerate(dedup_preserve_order(retrieved_ids), start=1):
        if item in gold_ids:
            return 1.0 / idx
    return 0.0


def ndcg_at_k(retrieved_ids: Sequence[str], gold_ids: AbstractSet[str], k: int) -> float:
    """Binary-relevance NDCG@K over deduplicated top-K retrieved IDs."""
    if k <= 0:
        raise BenchError(ExitCode.USAGE_ERROR, f"k must be positive, got {k}")
    if not gold_ids:
        return 0.0
    top_k = dedup_preserve_order(retrieved_ids)[:k]
    dcg = 0.0
    for idx, item in enumerate(top_k, start=1):
        if item in gold_ids:
            dcg += 1.0 / math.log2(idx + 1.0)
    ideal_hits = min(len(gold_ids), k)
    idcg = sum(1.0 / math.log2(idx + 1.0) for idx in range(1, ideal_hits + 1))
    return (dcg / idcg) if idcg > 0.0 else 0.0


def extract_recalled_memories(response: Any) -> list[dict[str, Any]]:
    """Extract the list of memory dicts from a POST /api/v1/recall JSON response."""
    if isinstance(response, list):
        return [m for m in response if isinstance(m, dict)]
    if isinstance(response, dict):
        for key in ("memories", "results"):
            items = response.get(key)
            if isinstance(items, list):
                return [m for m in items if isinstance(m, dict)]
    return []


def extract_tag_value(memory: dict[str, Any], prefix: str) -> str | None:
    """Extract the first tag matching `<prefix><value>` from a memory dict."""
    raw_tags = memory.get("tags")
    if isinstance(raw_tags, str):
        tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
    elif isinstance(raw_tags, list):
        tags = [str(t).strip() for t in raw_tags if str(t).strip()]
    else:
        return None
    for tag in tags:
        if tag.startswith(prefix):
            return tag[len(prefix) :]
    return None


def write_json_report(output_path: Path, payload: dict[str, Any]) -> Path:
    """Write a UTF-8 JSON report to a validated non-tmpfs path."""
    target = validate_non_tmp_path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    target.write_text(rendered, encoding="utf-8")
    return target
