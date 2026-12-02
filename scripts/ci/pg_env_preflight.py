#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Hosted-runner PostgreSQL preflight for CI (issue #9235).

A PostgreSQL server whose binary and library packages do not match (for
example `apt-get install postgresql-16-pgvector` upgrading `postgresql-16`
underneath a running postmaster) cannot load `plpgsql.so`; every
Postgres-backed test then panics with `BackendUnavailable` and the job
dies with an unreadable exit 101.  This script runs BEFORE the coverage
step, so the red names the environment.

What it does:
  1. Prints the runner `ImageVersion` and the installed `postgresql-16*`
     package versions (inside the container when `--container` is given).
  2. With `--restart`, restarts the container so the postmaster that
     serves the tests is the binary the installed packages ship (the
     repair), then waits for the server to accept connections.
  3. Probes: server reachable, `DO $$ BEGIN END $$ LANGUAGE plpgsql;`,
     `CREATE EXTENSION IF NOT EXISTS vector;`, `CREATE EXTENSION IF NOT
     EXISTS age;`.
  4. On the first failure prints exactly one class line
     `::error::[<label>] PG-ENV <reason>` and exits 3.  Never a silent
     skip, never exit 0 on a failed probe.  A shared workflow_annotation.py
     next to this file that cannot be loaded is the same exit 3, with one
     fixed `::error` line built without it (#9365).

Connection data comes from libpq environment variables (PGHOST, PGPORT,
PGUSER, PGDATABASE, PGPASSWORD, PGSSLMODE, PGSSLROOTCERT); nothing
connection-related is accepted on argv or printed.
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
import time
from collections.abc import Callable, Sequence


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


EXIT_OK = 0
EXIT_PG_ENV = 3

# The one shared-module load shape of scripts/ (#9365, ruling bcd0a15c; LoaderShape pins it).
WA_PROG = "pg_env_preflight"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "log_line", "out")
WA_EXIT_LOAD_REFUSED = EXIT_PG_ENV  # the gate's own refusal code, unchanged
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=pg_env_preflight refused::pg_env_preflight: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

DEFAULT_LABEL = "coverage-pg"
DEFAULT_PSQL = "psql"
DEFAULT_PKG_GLOB = "postgresql-16*"
IMAGE_VERSION_ENV = "ImageVersion"
PROBE_TIMEOUT_SECS = 60
DOCKER_TIMEOUT_SECS = 180
DEFAULT_WAIT_SECS = 120
WAIT_INTERVAL_SECS = 2
DETAIL_MAX_CHARS = 300

REASON_PSQL_MISSING = "psql not found on the runner"
REASON_UNREACHABLE = "postgres server unreachable"
REASON_PLPGSQL = "plpgsql.so cannot load (server binary and library packages do not match)"
REASON_VECTOR = "CREATE EXTENSION vector failed"
REASON_AGE = "CREATE EXTENSION age failed"
REASON_RESTART = "postgres container restart failed"

SQL_CONNECT = "SHOW server_version;"
SQL_PLPGSQL = "DO $$ BEGIN END $$ LANGUAGE plpgsql;"
SQL_VECTOR = "CREATE EXTENSION IF NOT EXISTS vector;"
SQL_AGE = "CREATE EXTENSION IF NOT EXISTS age;"

# (name, sql, reason) in probe order; the first failing probe decides.
PROBES: tuple[tuple[str, str, str], ...] = (
    ("plpgsql", SQL_PLPGSQL, REASON_PLPGSQL),
    ("vector", SQL_VECTOR, REASON_VECTOR),
    ("age", SQL_AGE, REASON_AGE),
)

SECRET_REDACT_NAME = "secret_redact.py"
DETAIL_WITHHELD = "<detail withheld: redaction funnel unavailable>"
_SECRET: list = []

Runner = Callable[[Sequence[str]], subprocess.CompletedProcess]


class PsqlMissingError(Exception):
    """The psql executable is not present."""


def default_runner(argv: Sequence[str]) -> subprocess.CompletedProcess:
    """Run one program with an argument list; environment is inherited."""
    return subprocess.run(  # noqa: S603 - argument list, no shell
        list(argv),
        capture_output=True,
        text=True,
        check=False,
        timeout=DOCKER_TIMEOUT_SECS if argv and argv[0] == "docker" else PROBE_TIMEOUT_SECS,
    )


def class_line(label: str, reason: str) -> str:
    """The single, machine-readable failure line."""
    return wa.annotation("error", f"[{label}] PG-ENV {reason}")


def _secret_redact():
    """The redaction funnel next to this file, by real path (#9750); None when it cannot be loaded."""
    if not _SECRET:
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), SECRET_REDACT_NAME)
        try:
            spec = importlib.util.spec_from_file_location("pg_secret_redact", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _SECRET.append(module if callable(getattr(module, "redact", None)) else None)
        except (Exception, SystemExit):
            _SECRET.append(None)
    return _SECRET[0]


def _detail(proc: subprocess.CompletedProcess) -> str:
    """The first stderr line, every credential form redacted (#9750); withheld whole without the funnel."""
    text = (proc.stderr or "").strip().splitlines()
    first = text[0] if text else ""
    funnel = _secret_redact()
    if funnel is None:
        return DETAIL_WITHHELD
    return funnel.redact(first, "<redacted>")[:DETAIL_MAX_CHARS]


def run_psql(runner: Runner, psql: str, sql: str) -> tuple[bool, str, str]:
    """Run one SQL statement. Returns (ok, stdout, detail); raises PsqlMissingError."""
    argv = [psql, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql]
    try:
        proc = runner(argv)
    except FileNotFoundError as exc:
        raise PsqlMissingError(psql) from exc
    except subprocess.TimeoutExpired:
        return False, "", "psql timed out"
    if proc.returncode == 0:
        return True, (proc.stdout or "").strip(), ""
    return False, "", _detail(proc)


def print_environment(runner: Runner, container: str | None, pkg_glob: str) -> None:
    """Print the runner image version and installed postgresql-16* versions."""
    wa.out(wa.log_line(f"runner {IMAGE_VERSION_ENV}={os.environ.get(IMAGE_VERSION_ENV, 'unset')}"))
    dpkg = ["dpkg-query", "-W", "-f", "${Package} ${Version}\\n", pkg_glob]
    argv = ["docker", "exec", container, *dpkg] if container else dpkg
    try:
        proc = runner(argv)
        ok = proc.returncode == 0
        out = (proc.stdout or "").strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        ok, out = False, ""
    where = f"container {container}" if container else "runner"
    if not ok or not out:
        wa.out(wa.log_line(f"pkg ({where}): unavailable"))
        return
    for line in out.splitlines():
        wa.out(wa.log_line(f"pkg ({where}): {line}"))


def restart_container(runner: Runner, container: str) -> bool:
    """Restart the container so the running server matches the installed packages."""
    try:
        proc = runner(["docker", "restart", container])
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def wait_for_server(
    runner: Runner,
    psql: str,
    wait_secs: int,
    sleep: Callable[[float], None],
) -> tuple[bool, str, str]:
    """Poll `SHOW server_version` until it answers or the attempts run out."""
    attempts = max(1, math.ceil(wait_secs / WAIT_INTERVAL_SECS))
    detail = ""
    for attempt in range(attempts):
        ok, out, detail = run_psql(runner, psql, SQL_CONNECT)
        if ok:
            return True, out, ""
        if attempt + 1 < attempts:
            sleep(WAIT_INTERVAL_SECS)
    return False, "", detail


def preflight(
    *,
    label: str,
    psql: str,
    container: str | None,
    restart: bool,
    wait_secs: int,
    runner: Runner,
    sleep: Callable[[float], None],
) -> int:
    """Run the whole preflight; return the process exit code."""
    print_environment(runner, container, DEFAULT_PKG_GLOB)

    def fail(reason: str, detail: str = "") -> int:
        if detail:
            wa.out(wa.log_line(f"detail: {detail}"))
        wa.out(class_line(label, reason))
        return EXIT_PG_ENV

    try:
        if restart:
            if container is None:
                return fail(REASON_RESTART, "--restart needs --container")
            if not restart_container(runner, container):
                return fail(REASON_RESTART)
            reachable, version, detail = wait_for_server(runner, psql, wait_secs, sleep)
        else:
            reachable, version, detail = run_psql(runner, psql, SQL_CONNECT)
        if not reachable:
            return fail(REASON_UNREACHABLE, detail)
        wa.out(wa.log_line(f"server_version={version}"))
        for name, sql, reason in PROBES:
            ok, _out, detail = run_psql(runner, psql, sql)
            if not ok:
                return fail(reason, detail)
            wa.out(wa.log_line(f"probe {name}: ok"))
    except PsqlMissingError:
        return fail(REASON_PSQL_MISSING)
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    runner: Runner = default_runner,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    parser.add_argument("--label", default=DEFAULT_LABEL, help="class-line label")
    parser.add_argument("--psql", default=DEFAULT_PSQL, help="psql executable")
    parser.add_argument("--container", help="docker container running the server")
    parser.add_argument(
        "--restart",
        action="store_true",
        help="restart --container first so the server matches the installed packages",
    )
    parser.add_argument("--wait-seconds", type=int, default=DEFAULT_WAIT_SECS)
    args = parser.parse_args(argv)
    return preflight(
        label=args.label,
        psql=args.psql,
        container=args.container,
        restart=args.restart,
        wait_secs=args.wait_seconds,
        runner=runner,
        sleep=sleep,
    )


if __name__ == "__main__":
    sys.exit(main())
