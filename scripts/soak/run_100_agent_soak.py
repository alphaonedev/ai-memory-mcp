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
  * error_count == 0 (status 0, non-2xx, malformed JSON, or JSON-RPC error)
  * sqlite_busy_count == 0 (SQLITE_BUSY / database is locked detection)
  * RSS memory ceiling check (/proc/<pid>/status VmRSS / VmHWM on Linux)
  * open FD delta check (/proc/<pid>/fd on Linux)
  * audit hash-chain integrity check (`ai-memory verify-signed-events-chain`,
    requiring chain_holds=true, signature_failures=[], fully_verified=true)
  * zero /tmp / /dev/shm / tmpfs / ramfs writes (mountinfo + statfs + prefix)
  * zero leaked child PIDs (tracked subprocesses + /proc/<pid>/task/*/children)

Credentials are loaded ONLY from owner-only `--api-key-file` (mode & 0o077 == 0)
or `AI_MEMORY_API_KEY` (never argv). Optional `#10040` Ed25519 attested writes
replay pre-signed raw JSONL request bodies verbatim from `--attest-pool` so
client signing does not distort server-side latency measurements.
"""

from __future__ import annotations

import argparse
from collections import Counter, deque
import ctypes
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
import ssl
import stat
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse
import uuid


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


WA_PROG = "run_100_agent_soak"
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
    print("::error title=run_100_agent_soak refused::run_100_agent_soak: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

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
DEFAULT_AUDIT_PUBKEY_ENV = "AI_MEMORY_AUDIT_PUBKEY"
DEFAULT_CHAIN_TIMEOUT_SECS = 120
STORED_IDS_RING_LEN = 64

ROUTE_MEMORIES = "/api/v1/memories"
ROUTE_RECALL = "/api/v1/recall"
ROUTE_LINKS = "/api/v1/links"
ROUTE_A2A = "/api/v1/a2a"
ROUTE_NOTIFY = "/api/v1/notify"
A2A_VERSION_HEADER = "A2A-Version"
A2A_VERSION_VALUE = "1.0"
A2A_ROLE_USER = "ROLE_USER"
MIME_JSON = "application/json"

FORBIDDEN_TMP_PREFIXES = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/run",
)
FORBIDDEN_FS_TYPES = frozenset({"tmpfs", "ramfs"})
TMPFS_MAGIC = 0x01021994
RAMFS_MAGIC = 0x858458F6
SQLITE_BUSY_RE = re.compile(
    r"(sqlite_busy|database is locked|database table is locked)", re.IGNORECASE
)
PG_URL_RE = re.compile(r"^postgres(ql)?://", re.IGNORECASE)
MAX_ERROR_SNIPPET_BYTES = 512
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
ROLE_KEY_ENV_SUBDIRS = (
    ("AI_MEMORY_KEY_DIR", "keys"),
    ("AI_MEMORY_WITNESS_KEY_DIR", "witness-keys"),
    ("AI_MEMORY_RECORDER_KEY_DIR", "recorder-keys"),
    ("AI_MEMORY_JUDGE_KEY_DIR", "judge-keys"),
    ("AI_MEMORY_STOPPER_KEY_DIR", "stopper-keys"),
)

_LIBC_STATFS = None
if platform.system() == "Linux":
    try:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
        _LIBC_STATFS = _libc.statfs
        _LIBC_STATFS.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        _LIBC_STATFS.restype = ctypes.c_int
    except OSError:
        _LIBC_STATFS = None


def _unescape_mountinfo_path(raw: str) -> str:
    return (
        raw.replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", "\\")
    )


def _mountinfo_fstype(target_path: str) -> str | None:
    """Return the Linux filesystem type backing `target_path` from mountinfo."""
    mountinfo = Path("/proc/self/mountinfo")
    try:
        lines = mountinfo.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    best_len = -1
    best_fs: str | None = None
    norm = os.path.normpath(target_path)
    for line in lines:
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_parts = left.split()
        right_parts = right.split()
        if len(left_parts) < 5 or not right_parts:
            continue
        mp = _unescape_mountinfo_path(left_parts[4])
        fstype = right_parts[0]
        if norm == mp or (mp == "/" and norm.startswith("/")) or norm.startswith(mp + "/"):
            if len(mp) > best_len:
                best_len = len(mp)
                best_fs = fstype
    return best_fs


def _statfs_magic(target_path: str) -> int | None:
    """Return Linux f_type magic for the nearest existing ancestor of `target_path`."""
    if _LIBC_STATFS is None:
        return None
    probe = Path(target_path)
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if not probe.exists():
        return None
    # struct statfs on 64-bit Linux starts with f_type (c_long).
    buf = ctypes.create_string_buffer(128)
    rc = _LIBC_STATFS(os.fsencode(str(probe)), buf)
    if rc != 0:
        return None
    return int(ctypes.c_long.from_buffer(buf).value)


def is_forbidden_tmp_path(path: Path) -> bool:
    """Return True if `path` (or realpath) is under tmp/tmpfs/ramfs."""
    candidates = [os.path.normpath(str(path)), os.path.realpath(str(path))]
    for raw in candidates:
        for prefix in FORBIDDEN_TMP_PREFIXES:
            if raw == prefix or raw.startswith(prefix + "/"):
                return True
        fstype = _mountinfo_fstype(raw)
        if fstype in FORBIDDEN_FS_TYPES:
            return True
        magic = _statfs_magic(raw)
        if magic in (TMPFS_MAGIC, RAMFS_MAGIC):
            return True
    return False


def validate_non_tmp_path(raw_path: str, flag_name: str, *, must_exist: bool = False) -> Path:
    """Verify a caller-supplied path is non-tmpfs and never symlinks into /tmp."""
    p = Path(raw_path).expanduser()
    if p.is_symlink():
        target = os.path.realpath(str(p))
        if is_forbidden_tmp_path(Path(target)):
            raise ValueError(f"{flag_name} {raw_path!r} symlinks into forbidden tmp/tmpfs")
    if is_forbidden_tmp_path(p):
        raise ValueError(
            f"{flag_name} {raw_path!r} resolves under a forbidden tmp/tmpfs/ramfs location; "
            "pass a disk-backed path"
        )
    if must_exist and not p.exists():
        raise ValueError(f"{flag_name} {raw_path!r} does not exist")
    return Path(os.path.realpath(str(p)))


def validate_work_dir(raw_path: str) -> Path:
    """Resolve and verify `--work-dir` is disk-backed and never under tmpfs/ramfs."""
    p = Path(raw_path).expanduser()
    if is_forbidden_tmp_path(p):
        raise ValueError(
            f"--work-dir {raw_path!r} resolves under a forbidden tmp/tmpfs/ramfs location "
            f"{FORBIDDEN_TMP_PREFIXES}; pass a disk-backed directory"
        )
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = p.resolve()
    if is_forbidden_tmp_path(resolved):
        raise ValueError(
            f"--work-dir resolved path {str(resolved)!r} is under a forbidden tmp/tmpfs/ramfs location"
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


def _check_owner_only_file(path: Path, flag_name: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"{flag_name} {str(path)!r} cannot be stat'd: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{flag_name} {str(path)!r} must be a regular non-symlink file")
    if (st.st_mode & 0o077) != 0:
        raise ValueError(
            f"{flag_name} {str(path)!r} permissions are too open "
            f"({oct(stat.S_IMODE(st.st_mode))}); require owner-only (0600 or stricter)"
        )


def load_api_key(api_key_file: str | None) -> str | None:
    """Load API key from owner-only file (mode & 0o077 == 0) or AI_MEMORY_API_KEY."""
    if api_key_file:
        p = Path(api_key_file)
        if is_forbidden_tmp_path(p):
            raise ValueError(f"--api-key-file {api_key_file!r} must not reside on tmp/tmpfs")
        _check_owner_only_file(p, "--api-key-file")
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


def build_ssl_context(
    ca_cert: str | None,
    client_cert: str | None = None,
    client_key: str | None = None,
) -> ssl.SSLContext:
    """Build a TLS 1.2+ verified SSLContext, optionally with mTLS client identity."""
    if bool(client_cert) != bool(client_key):
        raise ValueError("--client-cert and --client-key must be supplied together")
    resolved_ca: str | None = None
    if ca_cert:
        ca_path = validate_non_tmp_path(ca_cert, "--ca-cert", must_exist=True)
        if not ca_path.is_file() or Path(ca_cert).is_symlink():
            raise ValueError(f"--ca-cert {ca_cert!r} must be a regular non-symlink file")
        resolved_ca = str(ca_path)
    try:
        ctx = ssl.create_default_context(cafile=resolved_ca)
    except (OSError, ssl.SSLError) as exc:
        raise ValueError(f"failed to load --ca-cert {ca_cert!r}: {exc}") from exc
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if client_cert and client_key:
        cert_path = validate_non_tmp_path(client_cert, "--client-cert", must_exist=True)
        key_path = Path(client_key).expanduser()
        if is_forbidden_tmp_path(key_path):
            raise ValueError(f"--client-key {client_key!r} must not reside on tmp/tmpfs")
        _check_owner_only_file(key_path, "--client-key")
        if not cert_path.is_file() or Path(client_cert).is_symlink():
            raise ValueError(f"--client-cert {client_cert!r} must be a regular non-symlink file")
        try:
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        except (OSError, ssl.SSLError) as exc:
            raise ValueError(f"failed to load mTLS client cert/key: {exc}") from exc
    return ctx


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
        # /proc/<pid>/status is Linux-only and may vanish if the daemon exits; leave fields as None.
        pass
    return result


def read_proc_fd_count(pid: int) -> int | None:
    """Count open file descriptors for `pid` on Linux; None when unavailable."""
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        return sum(1 for _ in fd_dir.iterdir())
    except OSError:
        return None


def scan_child_pids(pid: int) -> list[int]:
    """Return live child PIDs found under `/proc/<pid>/task/*/children`."""
    children: set[int] = set()
    task_dir = Path(f"/proc/{pid}/task")
    try:
        for entry in task_dir.iterdir():
            ch_file = entry / "children"
            try:
                raw = ch_file.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            for tok in raw.split():
                try:
                    children.add(int(tok))
                except ValueError:
                    continue
    except OSError:
        return []
    return sorted(children)


class ChildProcessTracker:
    """Track spawned subprocess PIDs and combine with live `/proc` child scan."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._spawned: set[int] = set()

    def register(self, pid: int) -> None:
        with self._lock:
            self._spawned.add(pid)

    def unregister(self, pid: int) -> None:
        with self._lock:
            self._spawned.discard(pid)

    def find_leaked(self, owner_pid: int | None = None) -> list[int]:
        pid = owner_pid if owner_pid is not None else os.getpid()
        leaked = set(scan_child_pids(pid))
        with self._lock:
            for spawned_pid in self._spawned:
                try:
                    os.kill(spawned_pid, 0)
                    leaked.add(spawned_pid)
                except OSError:
                    continue
        return sorted(leaked)


def collect_host_facts(work_dir: Path) -> dict[str, Any]:
    """Capture non-sensitive host facts required for reproducible soak reports."""
    mem_total_kib: int | None = None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kib = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        # /proc/meminfo is unavailable on non-Linux hosts; report None.
        pass
    free_bytes: int | None = None
    try:
        st = os.statvfs(str(work_dir))
        free_bytes = int(st.f_bavail * st.f_frsize)
    except OSError:
        # Leave work_dir_free_bytes as None when statvfs is unavailable.
        pass
    return {
        "python": platform.python_version(),
        "os": platform.system(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "mem_total_kib": mem_total_kib,
        "work_dir_free_bytes": free_bytes,
    }


def isolated_child_env(
    work_dir: Path,
    *,
    key_dir: Path | None = None,
    audit_pubkey: str | None = None,
) -> dict[str, str]:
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
        if var == "AI_MEMORY_KEY_DIR" and key_dir is not None:
            env[var] = str(key_dir)
        else:
            env[var] = str(work_dir / subdir)
    for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(env[key]).mkdir(parents=True, exist_ok=True, mode=0o700)
    for var, _ in ROLE_KEY_ENV_SUBDIRS:
        if var == "AI_MEMORY_KEY_DIR" and key_dir is not None:
            continue
        Path(env[var]).mkdir(parents=True, exist_ok=True, mode=0o700)
    if audit_pubkey:
        env[DEFAULT_AUDIT_PUBKEY_ENV] = audit_pubkey
    return env


def parse_chain_verification_output(stdout: str, returncode: int) -> dict[str, Any]:
    """Parse JSON emitted by `ai-memory verify-signed-events-chain --format json`."""
    raw = stdout.strip()
    if not raw:
        return {
            "checked": True,
            "ok": False,
            "chain_holds": None,
            "signature_failures": None,
            "fully_verified": False,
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
            "signature_failures": None,
            "fully_verified": False,
            "returncode": returncode,
            "reason": f"invalid JSON from verify-signed-events-chain: {exc}",
        }
    if not isinstance(payload, dict):
        return {
            "checked": True,
            "ok": False,
            "chain_holds": None,
            "signature_failures": None,
            "fully_verified": False,
            "returncode": returncode,
            "reason": "verify-signed-events-chain JSON must be an object",
        }
    chain_holds = payload.get("chain_holds")
    sig_failures = payload.get("signature_failures")
    fully_verified = payload.get("fully_verified")
    sig_clean = isinstance(sig_failures, list) and len(sig_failures) == 0
    ok = (
        returncode == 0
        and chain_holds is True
        and sig_clean
        and fully_verified is True
    )
    return {
        "checked": True,
        "ok": ok,
        "chain_holds": chain_holds,
        "signature_failures": sig_failures,
        "fully_verified": fully_verified,
        "returncode": returncode,
        "details": payload,
    }


def run_chain_verification(
    binary: str,
    db_path: str | None,
    work_dir: Path,
    *,
    key_dir: Path | None = None,
    audit_pubkey: str | None = None,
    tracker: ChildProcessTracker | None = None,
    timeout_secs: int = DEFAULT_CHAIN_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Invoke `ai-memory verify-signed-events-chain --format json` fail-closed.

    Never passes PostgreSQL URLs on child argv.
    """
    cmd = [binary, "verify-signed-events-chain", "--format", "json"]
    if db_path:
        if PG_URL_RE.match(db_path.strip()):
            return {
                "checked": True,
                "ok": False,
                "chain_holds": None,
                "signature_failures": None,
                "fully_verified": False,
                "returncode": None,
                "reason": "refusing to pass postgres URL on child argv; verify PG via verify-audit-trail",
            }
        validated_db = validate_non_tmp_path(db_path, "--db", must_exist=True)
        if not validated_db.is_file() or Path(db_path).is_symlink():
            return {
                "checked": True,
                "ok": False,
                "chain_holds": None,
                "signature_failures": None,
                "fully_verified": False,
                "returncode": None,
                "reason": f"--db {db_path!r} must be a regular non-symlink local SQLite file",
            }
        cmd.extend(["--db", str(validated_db)])

    env = isolated_child_env(work_dir, key_dir=key_dir, audit_pubkey=audit_pubkey)
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        if tracker is not None:
            tracker.register(proc.pid)
        stdout, _stderr = proc.communicate(timeout=timeout_secs)
        return parse_chain_verification_output(stdout, proc.returncode)
    except subprocess.TimeoutExpired:
        if proc is not None:
            proc.kill()
            proc.communicate()
        return {
            "checked": True,
            "ok": False,
            "chain_holds": None,
            "signature_failures": None,
            "fully_verified": False,
            "returncode": None,
            "reason": f"verify-signed-events-chain timed out after {timeout_secs}s",
        }
    except OSError as exc:
        return {
            "checked": True,
            "ok": False,
            "chain_holds": None,
            "signature_failures": None,
            "fully_verified": False,
            "returncode": None,
            "reason": f"failed to execute verify-signed-events-chain: {exc}",
        }
    finally:
        if proc is not None and tracker is not None:
            tracker.unregister(proc.pid)


def _extract_attest_agent_id(obj: dict[str, Any]) -> str | None:
    top = obj.get("agent_id")
    if isinstance(top, str) and top.strip():
        return top.strip()
    meta = obj.get("metadata")
    if isinstance(meta, dict):
        nested = meta.get("agent_id")
        if isinstance(nested, str) and nested.strip():
            return nested.strip()
    return None


class AttestBodyPool:
    """Thread-safe pool of pre-signed raw JSONL store bodies (#10040).

    Each body must carry `signature`, `created_at`, and `agent_id` (top-level
    or under `metadata.agent_id`), and is consumed at most once verbatim.
    """

    def __init__(self, path: str | None) -> None:
        self._lock = threading.Lock()
        self._items: list[tuple[str, bytes]] = []
        self._cursor = 0
        self.exhausted = False
        if path is None:
            return
        p = Path(path)
        if is_forbidden_tmp_path(p):
            raise ValueError(f"--attest-pool {path!r} must not reside on tmp/tmpfs")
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
            sig = obj.get("signature")
            created_at = obj.get("created_at")
            agent = _extract_attest_agent_id(obj)
            if not isinstance(sig, str) or not sig.strip():
                raise ValueError(f"--attest-pool line {line_no} missing non-empty 'signature'")
            if not isinstance(created_at, str) or not created_at.strip():
                raise ValueError(f"--attest-pool line {line_no} missing non-empty 'created_at'")
            if not agent:
                raise ValueError(
                    f"--attest-pool line {line_no} missing non-empty 'agent_id' "
                    "(top-level or metadata.agent_id)"
                )
            self._items.append((agent, stripped.encode("utf-8")))
        if not self._items:
            raise ValueError("--attest-pool contained zero usable request bodies")

    @property
    def enabled(self) -> bool:
        return bool(self._items)

    def remaining(self) -> int:
        with self._lock:
            return max(0, len(self._items) - self._cursor)

    def next_body(self) -> tuple[str, bytes] | None:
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
        ssl_ctx: ssl.SSLContext | None,
        timeout: float,
    ) -> None:
        self.scheme = parsed_url.scheme
        self.host = parsed_url.hostname or ""
        self.port = parsed_url.port or (443 if self.scheme == "https" else 80)
        self.base_prefix = parsed_url.path.rstrip("/")
        self.agent_id = agent_id
        self.api_key = api_key
        self.timeout = timeout
        self._ssl_ctx = ssl_ctx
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
        *,
        idempotent: bool = False,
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

        is_signed_post = method == "POST" and raw_body is not None
        for attempt in (0, 1):
            conn = self._connect()
            t0 = time.perf_counter()
            response_started = False
            try:
                conn.request(method, full_path, body=payload, headers=headers)
                response_started = True
                resp = conn.getresponse()
                data = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    self.close()
                    return 0, b"response exceeded cap", (time.perf_counter() - t0) * 1000.0
                return resp.status, data, (time.perf_counter() - t0) * 1000.0
            except http.client.RemoteDisconnected:
                self.close()
                # Retry non-signed POST only on pre-send RemoteDisconnected (or idempotent ops).
                can_retry = attempt == 0 and (
                    idempotent or (not is_signed_post and not response_started)
                )
                if can_retry:
                    continue
                return 0, b"remote disconnected", (time.perf_counter() - t0) * 1000.0
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 0 and idempotent:
                    continue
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
        is_ok = False
        if 200 <= status < 300:
            try:
                decoded = json.loads(body.decode("utf-8", errors="strict"))
                if isinstance(decoded, dict) and decoded.get("error") is None:
                    is_ok = True
            except (UnicodeDecodeError, json.JSONDecodeError):
                is_ok = False
        with self.lock:
            self.status_counts[str(status)] += 1
            if is_ok:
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
            per_op[op] = {
                "succeeded": ok_count,
                "errors": err_count,
                **percentiles(metrics.latencies_ms[op]),
            }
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
        failures.append("verify-signed-events-chain failed or not fully verified")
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


def _pick_distinct_link_pair(
    stored: deque[tuple[str, str]],
) -> tuple[str, str, str] | None:
    """Pick two distinct (mem_id, owner_agent) entries, preferring shared owner."""
    items = list(stored)
    if len(items) < 2:
        return None
    for i in range(len(items) - 1, -1, -1):
        src_id, src_owner = items[i]
        for j in range(i - 1, -1, -1):
            dst_id, dst_owner = items[j]
            if dst_id != src_id and dst_owner == src_owner:
                return src_id, dst_id, src_owner
    dst_id, _ = items[-2]
    src_id, src_owner = items[-1]
    if src_id == dst_id:
        return None
    return src_id, dst_id, src_owner


def _choose_op(rng: random.Random, weights: dict[str, int], can_link: bool) -> str:
    choices = list(OPERATIONS)
    w = [weights[op] for op in choices]
    op = rng.choices(choices, weights=w, k=1)[0]
    if op == "link" and not can_link:
        return "recall" if weights["recall"] > 0 else "store"
    return op


def _worker_loop(
    idx: int,
    total_agents: int,
    parsed_url: urllib.parse.SplitResult,
    api_key: str | None,
    ssl_ctx: ssl.SSLContext | None,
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
    agent_id = f"soak-nhi-{idx:03d}"
    peer_id = f"soak-nhi-{(idx + 1) % max(1, total_agents):03d}"
    namespace = f"{namespace_prefix}/{idx:02d}"
    rng = random.Random(10400 + idx)
    session = AgentHttpSession(parsed_url, agent_id, api_key, ssl_ctx, timeout_secs)
    stored_ids: deque[tuple[str, str]] = deque(maxlen=STORED_IDS_RING_LEN)
    seq = 0
    try:
        while not stop_event.is_set() and time.monotonic() < deadline:
            link_pair = _pick_distinct_link_pair(stored_ids)
            op = _choose_op(rng, weights, link_pair is not None)
            seq += 1
            if op == "store":
                if pool.enabled:
                    item = pool.next_body()
                    if item is None:
                        metrics.mark_pool_exhausted()
                        break
                    pool_agent, raw = item
                    try:
                        session.agent_id = pool_agent
                        status, body, ms = session.request("POST", ROUTE_MEMORIES, raw_body=raw)
                    finally:
                        session.agent_id = agent_id
                    owner = pool_agent
                else:
                    payload = {
                        "title": f"soak-{idx:03d}-{seq}",
                        "content": f"agent {agent_id} write seq {seq} ns {namespace}",
                        "namespace": namespace,
                        "tags": ["soak", "v104"],
                        "force": True,
                    }
                    status, body, ms = session.request("POST", ROUTE_MEMORIES, body=payload)
                    owner = agent_id
                if 200 <= status < 300:
                    try:
                        mem_id = json.loads(body).get("id")
                        if isinstance(mem_id, str) and mem_id:
                            stored_ids.append((mem_id, owner))
                    except json.JSONDecodeError:
                        # metrics.record() below classifies malformed JSON as an error.
                        pass
            elif op == "recall":
                payload = {
                    "context": f"agent {agent_id} write",
                    "namespace": namespace,
                    "limit": 5,
                }
                status, body, ms = session.request(
                    "POST", ROUTE_RECALL, body=payload, idempotent=True
                )
            elif op == "link" and link_pair is not None:
                src_id, dst_id, owner = link_pair
                payload = {
                    "source_id": src_id,
                    "target_id": dst_id,
                    "relation": "related_to",
                }
                try:
                    session.agent_id = owner
                    status, body, ms = session.request("POST", ROUTE_LINKS, body=payload)
                finally:
                    session.agent_id = agent_id
            else:
                if signal_mode == "notify":
                    payload = {
                        "target_agent_id": peer_id,
                        "title": f"soak-notify-{idx:03d}-{seq}",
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
                                "messageId": str(uuid.uuid4()),
                                "role": A2A_ROLE_USER,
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
    if args.output:
        out_path: Path | None = validate_non_tmp_path(args.output, "--output")
    else:
        out_path = None
    if args.report_md:
        md_path: Path | None = validate_non_tmp_path(args.report_md, "--report-md")
    else:
        md_path = None

    parsed_url = validate_target_url(args.base_url)
    api_key = load_api_key(args.api_key_file)
    weights = parse_weights(args.weights)
    pool = AttestBodyPool(args.attest_pool)
    if args.agents < 1:
        raise ValueError("--agents must be >= 1")
    if args.duration_secs <= 0:
        raise ValueError("--duration-secs must be > 0")

    ssl_ctx: ssl.SSLContext | None = None
    if parsed_url.scheme == "https" or args.ca_cert or args.client_cert or args.client_key:
        ssl_ctx = build_ssl_context(args.ca_cert, args.client_cert, args.client_key)

    key_dir: Path | None = None
    if getattr(args, "key_dir", None):
        kd = validate_non_tmp_path(args.key_dir, "--key-dir", must_exist=True)
        if not kd.is_dir():
            raise ValueError(f"--key-dir {args.key_dir!r} must be a directory")
        key_dir = kd

    target_pid = args.server_pid
    rss_start = (
        read_proc_memory_kib(target_pid)
        if target_pid
        else {"vm_rss_kib": None, "vm_hwm_kib": None}
    )
    fd_start = read_proc_fd_count(target_pid) if target_pid else None
    rss_peak_kib = rss_start.get("vm_rss_kib")

    tracker = ChildProcessTracker()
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
                    args.agents,
                    parsed_url,
                    api_key,
                    ssl_ctx,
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
    if target_pid:
        # Allow server keep-alive sockets closed by worker teardown to drain before sampling FDs.
        time.sleep(0.5)
    fd_end = read_proc_fd_count(target_pid) if target_pid else None

    chain_result: dict[str, Any] | None = None
    if args.ai_memory_bin:
        chain_result = run_chain_verification(
            args.ai_memory_bin,
            args.db,
            work_dir,
            key_dir=key_dir,
            audit_pubkey=getattr(args, "audit_pubkey", None),
            tracker=tracker,
        )

    leaked_pids = tracker.find_leaked()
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
        leaked_child_pids=leaked_pids,
        chain_result=chain_result,
        signal_mode=args.signal_mode,
        attest_enabled=pool.enabled,
    )
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return report


class _MockSoakHandler(BaseHTTPRequestHandler):
    """Minimal loopback HTTP daemon stub for `--self-test` validating live contracts."""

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
            self._send_json(
                201, {"id": f"mock-{seq}", "namespace": body.get("namespace", "global")}
            )
        elif self.path == ROUTE_RECALL:
            if body.get("format") == "toon_compact":
                raw_toon = b"count:1|mode:hybrid+rerank|tokens_used:0\nmemories[id]:\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw_toon)))
                self.end_headers()
                self.wfile.write(raw_toon)
                return
            self._send_json(200, {"count": 1, "memories": [{"id": f"mock-{seq}"}]})
        elif self.path == ROUTE_LINKS:
            if body.get("source_id") == body.get("target_id"):
                self._send_json(400, {"error": "self-link rejected"})
                return
            self._send_json(
                200,
                {"source_id": body.get("source_id"), "target_id": body.get("target_id")},
            )
        elif self.path == ROUTE_A2A:
            msg = (body.get("params") or {}).get("message") or {}
            if not msg.get("messageId") or msg.get("role") != A2A_ROLE_USER:
                self._send_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": body.get("id"),
                        "error": {"code": -32602, "message": "missing messageId or role"},
                    },
                )
                return
            self._send_json(
                200,
                {"jsonrpc": "2.0", "id": body.get("id"), "result": {"task": {"id": f"t-{seq}"}}},
            )
        elif self.path == ROUTE_NOTIFY:
            if not body.get("target_agent_id") or not body.get("title") or not isinstance(
                body.get("payload"), str
            ):
                self._send_json(400, {"error": "invalid NotifyBody"})
                return
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"error": "not found"})


def run_self_test(work_dir_raw: str) -> int:
    """Fast local loopback smoke driving 25 concurrent agents for 1.5 s."""
    work_dir = validate_work_dir(work_dir_raw)

    class _BacklogServer(ThreadingHTTPServer):
        request_queue_size = 128

    server = _BacklogServer(("127.0.0.1", 0), _MockSoakHandler)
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
            client_cert=None,
            client_key=None,
            attest_pool=None,
            namespace_prefix="self-test",
            signal_mode="a2a",
            timeout_secs=5.0,
            think_ms=2.0,
            server_pid=os.getpid(),
            ai_memory_bin=None,
            db=None,
            key_dir=None,
            audit_pubkey=None,
            max_errors=0,
            max_sqlite_busy=0,
            rss_ceiling_kib=4 * 1024 * 1024,
            max_fd_delta=128,
            require_chain_check=False,
            output=str(work_dir / "self-test-report.json"),
            report_md=str(work_dir / "self-test-report.md"),
        )
        report = run_soak(ns)
        wa.out(render_markdown_report(report), end="")
        return EXIT_OK if report["gates"]["passed"] else EXIT_GATE_FAIL
    finally:
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=5.0)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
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
        help="Disk-backed scratch/output directory (never tmpfs/ramfs)",
    )
    p.add_argument("--api-key-file", default=None, help="Owner-only (0600) file holding API key")
    p.add_argument("--ca-cert", default=None, help="CA certificate PEM for HTTPS verification")
    p.add_argument("--client-cert", default=None, help="Optional mTLS client certificate PEM")
    p.add_argument("--client-key", default=None, help="Optional owner-only mTLS client key PEM")
    p.add_argument(
        "--attest-pool", default=None, help="JSONL pool of pre-signed #10040 store bodies"
    )
    p.add_argument("--namespace-prefix", default=DEFAULT_NAMESPACE_PREFIX)
    p.add_argument("--signal-mode", choices=("a2a", "notify"), default="a2a")
    p.add_argument("--timeout-secs", type=float, default=DEFAULT_TIMEOUT_SECS)
    p.add_argument("--think-ms", type=float, default=0.0, help="Optional per-agent think time (ms)")
    p.add_argument("--server-pid", type=int, default=None, help="Daemon PID for RSS/FD checks")
    p.add_argument(
        "--ai-memory-bin", default=None, help="Path to ai-memory binary for chain verify"
    )
    p.add_argument(
        "--db", default=None, help="Local SQLite DB path for verify-signed-events-chain (no PG URLs)"
    )
    p.add_argument("--key-dir", default=None, help="Daemon key dir passed via AI_MEMORY_KEY_DIR")
    p.add_argument(
        "--audit-pubkey",
        default=None,
        help="Base64 Ed25519 audit pubkey passed via AI_MEMORY_AUDIT_PUBKEY",
    )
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
        wa.err(f"soak harness usage error: {exc}")
        return EXIT_USAGE
    wa.out(render_markdown_report(report), end="")
    return EXIT_OK if report["gates"]["passed"] else EXIT_GATE_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
