#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Run SAL-postgres cross-adapter parity tests against the LAN-parity PG+AGE container (#7086).

Replaces the legacy ``run-parity-tests.sh`` with a Python 3 stdlib driver:
- Pass 1 (default suite, serialized with ``--test-threads=1``) runs against an
  ephemeral ``ai_memory_test_p1_<run_id>`` database (never the shared maintenance DB).
- Pass 2 (``#[ignore]``-gated live-pg tests, serialized, per-binary isolated)
  gives each binary with ``>= 1`` ignored test its own ephemeral
  ``ai_memory_test_p2_<run_id>_<idx>`` database with ``age`` and ``vector``.
- Failure in Pass 1 never suppresses Pass 2; aggregate exit is non-zero if
  Pass 1, Pass 2, binary/ignored discovery, or owned-DB cleanup fails.
- Only databases whose ``CREATE DATABASE`` succeeded are owned and dropped,
  using ordinary ``DROP DATABASE IF EXISTS`` (never ``WITH (FORCE)``).
- ``sslrootcert`` is URL-encoded with ``urllib.parse.urlencode`` so paths
  containing ``&`` or spaces are preserved cleanly.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Sequence, TextIO, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
PG_P1_PREFIX = "ai_memory_test_p1_"
PG_P2_PREFIX = "ai_memory_test_p2_"
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
SLUG_HASH_RE = re.compile(r"-[0-9a-f]{8,}$")
DROP_RETRIES = 5
DROP_RETRY_SLEEP_SECS = 0.25


class ParityError(RuntimeError):
    """Unrecoverable preflight or configuration error."""


def quote_ident(name: str) -> str:
    if not IDENT_RE.fullmatch(name):
        raise ParityError(f"unsafe PostgreSQL identifier: {name!r}")
    return f'"{name}"'


def build_dsn(
    host: str,
    port: str,
    user: str,
    password: str,
    database: str,
    ca_path: Path,
) -> str:
    query = urllib.parse.urlencode(
        {"sslmode": "verify-full", "sslrootcert": str(ca_path)}
    )
    user_enc = urllib.parse.quote(user, safe="")
    pass_enc = urllib.parse.quote(password, safe="")
    db_enc = urllib.parse.quote(database, safe="")
    return f"postgres://{user_enc}:{pass_enc}@{host}:{port}/{db_enc}?{query}"


def redact_dsn(dsn: str, password: str) -> str:
    if not password:
        return dsn
    pass_enc = urllib.parse.quote(password, safe="")
    return dsn.replace(f":{pass_enc}@", ":<redacted>@").replace(
        f":{password}@", ":<redacted>@"
    )


def pg_env(
    base_env: Dict[str, str],
    password: str,
    ca_path: Path,
) -> Dict[str, str]:
    env = dict(base_env)
    env["PGPASSWORD"] = password
    env["PGSSLMODE"] = "verify-full"
    env["PGSSLROOTCERT"] = str(ca_path)
    return env


def run_psql(
    host: str,
    port: str,
    user: str,
    database: str,
    sql: str,
    env: Dict[str, str],
    *,
    tuples_only: bool = False,
) -> subprocess.CompletedProcess:
    cmd = [
        "psql",
        "-h",
        host,
        "-p",
        port,
        "-U",
        user,
        "-d",
        database,
        "-v",
        "ON_ERROR_STOP=1",
        "-q",
    ]
    if tuples_only:
        cmd.append("-tA")
    cmd.extend(["-c", sql])
    return subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)


def log_line(msg: str, log_fh: Optional[TextIO] = None, *, stderr: bool = False) -> None:
    stream = sys.stderr if stderr else sys.stdout
    print(msg, file=stream, flush=True)
    if log_fh is not None:
        log_fh.write(msg + "\n")
        log_fh.flush()


def drop_owned_db(
    host: str,
    port: str,
    user: str,
    maint_db: str,
    db_name: str,
    env: Dict[str, str],
    log_fh: Optional[TextIO] = None,
) -> bool:
    """Drop an owned database using ordinary DROP DATABASE IF EXISTS (never FORCE)."""
    sql = f"DROP DATABASE IF EXISTS {quote_ident(db_name)};"
    last_err = ""
    for attempt in range(DROP_RETRIES):
        res = run_psql(host, port, user, maint_db, sql, env)
        if res.returncode == 0:
            return True
        last_err = (res.stderr or res.stdout or "").strip()
        if attempt + 1 < DROP_RETRIES:
            time.sleep(DROP_RETRY_SLEEP_SECS)
    log_line(
        f"[lan-parity] ERROR: failed to drop owned DB '{db_name}': {last_err}",
        log_fh,
        stderr=True,
    )
    return False


def reap_stale_dbs(
    host: str,
    port: str,
    user: str,
    maint_db: str,
    env: Dict[str, str],
    log_fh: Optional[TextIO] = None,
) -> None:
    """Reap idle stale Pass-1 and Pass-2 probe DBs (0 active sessions, ordinary DROP)."""
    sql = (
        "SELECT d.datname FROM pg_database d "
        f"WHERE (d.datname LIKE '{PG_P1_PREFIX}%' OR d.datname LIKE '{PG_P2_PREFIX}%') "
        "AND NOT EXISTS ("
        "  SELECT 1 FROM pg_stat_activity a "
        "  WHERE a.datname = d.datname AND a.pid <> pg_backend_pid()"
        ");"
    )
    res = run_psql(host, port, user, maint_db, sql, env, tuples_only=True)
    if res.returncode != 0:
        return
    for raw in res.stdout.splitlines():
        db = raw.strip()
        if not db or not IDENT_RE.fullmatch(db):
            continue
        log_line(f"[lan-parity]   reaping idle stale DB: {db}", log_fh)
        run_psql(
            host,
            port,
            user,
            maint_db,
            f"DROP DATABASE IF EXISTS {quote_ident(db)};",
            env,
        )


def create_ephemeral_db(
    host: str,
    port: str,
    user: str,
    maint_db: str,
    db_name: str,
    env: Dict[str, str],
    owned_dbs: List[str],
    log_fh: Optional[TextIO] = None,
) -> bool:
    """Create db_name and install age + vector. Records ownership ONLY after CREATE succeeds."""
    res = run_psql(
        host,
        port,
        user,
        maint_db,
        f"CREATE DATABASE {quote_ident(db_name)};",
        env,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        log_line(
            f"[lan-parity] ERROR: could not CREATE DB '{db_name}': {err}",
            log_fh,
            stderr=True,
        )
        return False
    owned_dbs.append(db_name)
    for ext in ("age", "vector"):
        ext_res = run_psql(
            host,
            port,
            user,
            db_name,
            f"CREATE EXTENSION IF NOT EXISTS {ext};",
            env,
        )
        if ext_res.returncode != 0:
            err = (ext_res.stderr or ext_res.stdout or "").strip()
            log_line(
                f"[lan-parity] ERROR: could not create extension '{ext}' in '{db_name}': {err}",
                log_fh,
                stderr=True,
            )
            return False
    return True


def enumerate_test_binaries(
    repo_root: Path,
    base_env: Dict[str, str],
    log_fh: TextIO,
) -> Tuple[int, List[str]]:
    env = dict(base_env)
    env["AI_MEMORY_NO_CONFIG"] = "1"
    cmd = [
        "cargo",
        "test",
        "--locked",
        "--features",
        "sal,sal-postgres",
        "--release",
        "--no-run",
        "--message-format=json",
    ]
    res = subprocess.run(
        cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, check=False
    )
    if res.stderr:
        log_fh.write(res.stderr)
        log_fh.flush()
    if res.returncode != 0:
        return res.returncode, []
    binaries: List[str] = []
    for raw in res.stdout.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        exe = msg.get("executable")
        prof = msg.get("profile") or {}
        if exe and prof.get("test"):
            binaries.append(str(exe))
    return 0, binaries


def count_ignored_tests(binary: str, env: Dict[str, str]) -> Tuple[int, int]:
    """Return (returncode, ignored_test_count). Non-zero returncode is a discovery error."""
    res = subprocess.run(
        [binary, "--list", "--ignored", "--format", "terse"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return res.returncode, 0
    count = sum(1 for ln in res.stdout.splitlines() if ln.endswith(": test"))
    return 0, count


def run_streaming(
    cmd: Sequence[str],
    cwd: Path,
    env: Dict[str, str],
    log_fh: TextIO,
) -> int:
    res = subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if res.stdout:
        sys.stdout.write(res.stdout)
        sys.stdout.flush()
        log_fh.write(res.stdout)
        log_fh.flush()
    return res.returncode


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run SAL-postgres cross-adapter parity tests (Pass 1 + Pass 2)."
    )
    parser.add_argument("--host", default=os.environ.get("PG_HOST", "127.0.0.1"))
    parser.add_argument("--port", default=os.environ.get("PG_PORT", "15432"))
    parser.add_argument("--user", default=os.environ.get("PG_USER", "ai_memory"))
    parser.add_argument(
        "--password",
        default=os.environ.get("PG_PASS", "ai_memory_test"),
    )
    parser.add_argument(
        "--maint-db",
        default=os.environ.get("PG_MAINT_DB", "ai_memory_test"),
    )
    parser.add_argument(
        "--ca",
        default=os.environ.get(
            "PG_CA", str(REPO_ROOT / ".local-runs" / "lan-parity-ca.pem")
        ),
    )
    parser.add_argument("--log", default="")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    ca_path = Path(args.ca)
    if not ca_path.is_file() or ca_path.stat().st_size == 0:
        print(
            f"[lan-parity] ERROR: fleet CA not found at {ca_path} (#3705: the pg DSN must pin "
            "sslmode=verify-full&sslrootcert=<ca>).",
            file=sys.stderr,
        )
        return 2

    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H-%M-%SZ"
    )
    log_path = (
        Path(args.log)
        if args.log
        else repo_root / ".local-runs" / f"lan-parity-{timestamp}.log"
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)

    run_id = uuid.uuid4().hex[:8]
    p1_db = f"{PG_P1_PREFIX}{run_id}"
    p1_url = build_dsn(args.host, args.port, args.user, args.password, p1_db, ca_path)
    base_env = pg_env(dict(os.environ), args.password, ca_path)

    owned_dbs: List[str] = []
    cleanup_failed = False
    interrupted_sig: Optional[int] = None

    def _on_signal(signum: int, _frame: object) -> None:
        nonlocal interrupted_sig
        interrupted_sig = signum
        raise KeyboardInterrupt(f"signal {signum}")

    prev_term = signal.signal(signal.SIGTERM, _on_signal)
    prev_int = signal.signal(signal.SIGINT, _on_signal)

    exit_default = 0
    exit_ignored = 0

    with log_path.open("w", encoding="utf-8") as log_fh:
        try:
            log_line(
                f"[lan-parity] PG URL (Pass 1): {redact_dsn(p1_url, args.password)}",
                log_fh,
            )
            log_line(f"[lan-parity] PG CA:  {ca_path}", log_fh)
            log_line(f"[lan-parity] Log:    {log_path}", log_fh)
            log_line(
                "[lan-parity] Pre-flight PG reach check (TLS, verify-full)...", log_fh
            )
            reach = run_psql(
                args.host,
                args.port,
                args.user,
                args.maint_db,
                "SELECT 'pg+age reachable' AS status;",
                base_env,
            )
            if reach.returncode != 0:
                log_line(
                    f"[lan-parity] ERROR: PG preflight failed: {(reach.stderr or reach.stdout).strip()}",
                    log_fh,
                    stderr=True,
                )
                return 1

            reap_stale_dbs(
                args.host, args.port, args.user, args.maint_db, base_env, log_fh
            )

            # Pass 1 — default suite against ephemeral p1 DB
            log_line(
                f"[lan-parity] Pass 1/2: default suite (serialized, DB '{p1_db}')...",
                log_fh,
            )
            if not create_ephemeral_db(
                args.host,
                args.port,
                args.user,
                args.maint_db,
                p1_db,
                base_env,
                owned_dbs,
                log_fh,
            ):
                exit_default = 1
            else:
                p1_env = dict(base_env)
                p1_env["AI_MEMORY_TEST_POSTGRES_URL"] = p1_url
                p1_env["AI_MEMORY_NO_CONFIG"] = "1"
                exit_default = run_streaming(
                    [
                        "cargo",
                        "test",
                        "--locked",
                        "--features",
                        "sal,sal-postgres",
                        "--release",
                        "--",
                        "--test-threads=1",
                    ],
                    repo_root,
                    p1_env,
                    log_fh,
                )
                if drop_owned_db(
                    args.host,
                    args.port,
                    args.user,
                    args.maint_db,
                    p1_db,
                    base_env,
                    log_fh,
                ):
                    owned_dbs.remove(p1_db)
                else:
                    cleanup_failed = True
            log_line(f"[lan-parity] Pass 1/2 cargo exit code: {exit_default}", log_fh)

            # Pass 2 — #[ignore]-gated live-pg tests, per-binary isolated
            log_line(
                "[lan-parity] Pass 2/2: #[ignore]-gated live-pg tests (per-binary DB isolation)...",
                log_fh,
            )
            enum_rc, binaries = enumerate_test_binaries(repo_root, base_env, log_fh)
            if enum_rc != 0 or not binaries:
                log_line(
                    f"[lan-parity] ERROR: test binary enumeration failed (rc={enum_rc}, count={len(binaries)}).",
                    log_fh,
                    stderr=True,
                )
                exit_ignored = enum_rc if enum_rc != 0 else 1
            else:
                probe_idx = 0
                for binary in binaries:
                    bin_path = Path(binary)
                    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
                        continue
                    list_rc, ignored_count = count_ignored_tests(binary, base_env)
                    if list_rc != 0:
                        log_line(
                            f"[lan-parity] ERROR: '{binary} --list --ignored' failed (exit {list_rc}).",
                            log_fh,
                            stderr=True,
                        )
                        exit_ignored = list_rc
                        continue
                    if ignored_count == 0:
                        continue
                    slug = SLUG_HASH_RE.sub("", bin_path.name)
                    probe_db = f"{PG_P2_PREFIX}{run_id}_{probe_idx}"
                    probe_idx += 1
                    log_line(
                        f"[lan-parity]   binary '{slug}' -> DB '{probe_db}' ({ignored_count} ignored tests)",
                        log_fh,
                    )
                    if not create_ephemeral_db(
                        args.host,
                        args.port,
                        args.user,
                        args.maint_db,
                        probe_db,
                        base_env,
                        owned_dbs,
                        log_fh,
                    ):
                        exit_ignored = 1
                        if probe_db in owned_dbs:
                            if drop_owned_db(
                                args.host,
                                args.port,
                                args.user,
                                args.maint_db,
                                probe_db,
                                base_env,
                                log_fh,
                            ):
                                owned_dbs.remove(probe_db)
                            else:
                                cleanup_failed = True
                        continue
                    probe_url = build_dsn(
                        args.host, args.port, args.user, args.password, probe_db, ca_path
                    )
                    p2_env = dict(base_env)
                    p2_env["AI_MEMORY_TEST_POSTGRES_URL"] = probe_url
                    p2_env["AI_MEMORY_NO_CONFIG"] = "1"
                    rc = run_streaming(
                        [binary, "--include-ignored", "--test-threads=1"],
                        repo_root,
                        p2_env,
                        log_fh,
                    )
                    if rc != 0:
                        log_line(
                            f"[lan-parity]   binary '{slug}' FAILED (exit {rc})",
                            log_fh,
                        )
                        exit_ignored = rc
                    if drop_owned_db(
                        args.host,
                        args.port,
                        args.user,
                        args.maint_db,
                        probe_db,
                        base_env,
                        log_fh,
                    ):
                        owned_dbs.remove(probe_db)
                    else:
                        cleanup_failed = True

            log_line(
                f"[lan-parity] Pass 2/2 aggregate exit code: {exit_ignored}", log_fh
            )
        except KeyboardInterrupt:
            log_line(
                f"[lan-parity] Interrupted (signal={interrupted_sig}); cleaning up owned DBs...",
                log_fh,
                stderr=True,
            )
        finally:
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
            for db in list(owned_dbs):
                if drop_owned_db(
                    args.host,
                    args.port,
                    args.user,
                    args.maint_db,
                    db,
                    base_env,
                    log_fh,
                ):
                    owned_dbs.remove(db)
                else:
                    cleanup_failed = True

    if interrupted_sig is not None:
        return 128 + interrupted_sig
    if exit_default != 0:
        return exit_default
    if exit_ignored != 0:
        return exit_ignored
    if cleanup_failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
