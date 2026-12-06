#!/usr/bin/env python3
"""SWARM-BENCH (#10646 G-10): Reproducible 500-1,000-agent synthetic monoculture
cascade benchmark runner & JSON report emitter.

Runs the compiled Rust integration benchmark binary (`tests/swarm_bench_500_10646.rs`)
against deterministic SQLite, 2-node HTTP federation, and/or live PostgreSQL 19.0
(minting and cleanly dropping an ephemeral database when `--pg-url-file` is given),
extracts the machine-readable `SWARM_BENCH_JSON:` records emitted by the binary,
validates every required metric invariant fail-closed, and writes a path-scrubbed,
secret-free JSON report.
"""

from __future__ import annotations

import argparse
import datetime
import enum
import json
import os
import platform
import re
import subprocess
import sys
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

BENCHMARK_NAME = "SWARM-BENCH (#10646 G-10)"
REPORT_SCHEMA_VERSION = 1
DEFAULT_AGENT_COUNT = 500
MIN_AGENT_COUNT = 1
MAX_AGENT_COUNT = 1000
TEST_TARGET_NAME = "swarm_bench_500_10646"
JSON_STDOUT_MARKER = "SWARM_BENCH_JSON:"
EPHEMERAL_DB_PREFIX = "ai_memory_swarm_bench"
SUBPROCESS_TIMEOUT_SECS = 1200
PSQL_TIMEOUT_SECS = 60

EXIT_OK = 0
EXIT_VALIDATION_FAILED = 1
EXIT_USAGE_OR_ENV_ERROR = 2
EXIT_BENCH_EXEC_FAILED = 3

FORBIDDEN_TMP_EXACT = frozenset({"/tmp", "/var/tmp", "/dev/shm", "/private/tmp"})
FORBIDDEN_TMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/")
URL_CREDENTIAL_RE = re.compile(r"://[^@\s/]+@")
SHARED_DB_FORBIDDEN = "ai_memory" + "_test"

REQUIRED_METRIC_KEYS = (
    "agent_count",
    "backend",
    "scenario",
    "blast_radius_rows",
    "blast_radius_pct",
    "convergence_rate",
    "token_burn_before_rewind",
    "detection_latency_ms",
    "containment_latency_ms",
    "rewind_latency_ms",
    "post_rewind_contaminated_recall_hits",
    "decontaminate_recovery_ok",
)

SQLITE_TEST_FILTER = "sqlite_scenario_"
FEDERATION_TEST_FILTER = "federation_2node_"
POSTGRES_TEST_FILTER = "pg_scenario_"


class BackendMode(enum.Enum):
    """Supported benchmark execution backends."""

    SQLITE = "sqlite"
    FEDERATION = "federation"
    POSTGRES = "postgres"
    ALL = "all"


class BenchError(Exception):
    """Fail-closed error carrying an explicit process exit code."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def redact_secrets(text: str) -> str:
    """Strip any embedded URL credentials before printing or raising."""
    return URL_CREDENTIAL_RE.sub("://<redacted>@", text)


def parse_agent_count(raw: str | int) -> int:
    """Validate synthetic agent count in the ratified range 1..=1000."""
    text = str(raw).strip()
    if not text:
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"agent count must not be empty (expected {MIN_AGENT_COUNT}..={MAX_AGENT_COUNT})",
        )
    try:
        value = int(text)
    except ValueError as exc:
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"agent count {text!r} is not a valid integer",
        ) from exc
    if value < MIN_AGENT_COUNT or value > MAX_AGENT_COUNT:
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"agent count {value} out of range (expected {MIN_AGENT_COUNT}..={MAX_AGENT_COUNT})",
        )
    return value


def validate_non_tmp_path(path: Path) -> Path:
    """Refuse system tmpfs paths so benchmark outputs never touch /tmp or /dev/shm."""
    rendered = str(path)
    if rendered in FORBIDDEN_TMP_EXACT or any(
        rendered.startswith(prefix) for prefix in FORBIDDEN_TMP_PREFIXES
    ):
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"refusing forbidden tmpfs path: {rendered}",
        )
    return path


def make_ephemeral_db_name(now_unix: int | None = None) -> str:
    """Mint a unique ephemeral Postgres DB name matching `<prefix>_<10d>_<8hex>`."""
    ts = int(time.time()) if now_unix is None else now_unix
    suffix = uuid.uuid4().hex[:8]
    return f"{EPHEMERAL_DB_PREFIX}_{ts:010d}_{suffix}"


def replace_url_database(raw_url: str, new_db: str) -> str:
    """Swap only the database path segment of a Postgres URL, preserving TLS query params."""
    if new_db.lower() == SHARED_DB_FORBIDDEN:
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"refusing forbidden shared database name: {new_db}",
        )
    parts = urllib.parse.urlsplit(raw_url.strip())
    if parts.scheme not in ("postgres", "postgresql") or not parts.hostname:
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"invalid Postgres URL scheme or host: {redact_secrets(raw_url)}",
        )
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, f"/{new_db}", parts.query, parts.fragment)
    )


def _psql_env_from_url(raw_url: str, ca_cert: str | None) -> dict[str, str]:
    """Build libpq environment variables without placing credentials on argv."""
    parts = urllib.parse.urlsplit(raw_url.strip())
    if parts.scheme not in ("postgres", "postgresql") or not parts.hostname:
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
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
    sslmode = query.get("sslmode", ["verify-full"])[0]
    env["PGSSLMODE"] = sslmode
    rootcert = ca_cert or query.get("sslrootcert", [""])[0]
    if rootcert:
        env["PGSSLROOTCERT"] = rootcert
    return env


def _run_psql(env: dict[str, str], database: str, sql: str) -> str:
    """Execute a single SQL statement via psql using libpq env vars only."""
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
            EXIT_BENCH_EXEC_FAILED,
            f"psql failed (rc={proc.returncode}): {redact_secrets(proc.stderr.strip())}",
        )
    return proc.stdout.strip()


def mint_ephemeral_pg_db(base_url: str, ca_cert: str | None) -> tuple[str, str, dict[str, str]]:
    """Create an ephemeral Postgres database with age + vector extensions."""
    db_name = make_ephemeral_db_name()
    env = _psql_env_from_url(base_url, ca_cert)
    _run_psql(env, "postgres", f'CREATE DATABASE "{db_name}"')
    try:
        _run_psql(
            env,
            db_name,
            "CREATE EXTENSION IF NOT EXISTS age; CREATE EXTENSION IF NOT EXISTS vector;",
        )
        pg_version = _run_psql(env, db_name, "SHOW server_version;")
    except Exception:
        drop_ephemeral_pg_db(env, db_name)
        raise
    ephemeral_url = replace_url_database(base_url, db_name)
    return db_name, ephemeral_url, {"pg_version": pg_version}


def drop_ephemeral_pg_db(env: dict[str, str], db_name: str) -> None:
    """Terminate idle connections and drop an ephemeral benchmark database cleanly."""
    if not db_name.startswith(f"{EPHEMERAL_DB_PREFIX}_"):
        raise BenchError(
            EXIT_USAGE_OR_ENV_ERROR,
            f"refusing to drop non-ephemeral database: {db_name}",
        )
    _run_psql(
        env,
        "postgres",
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        f"WHERE datname = '{db_name}' AND pid <> pg_backend_pid();",
    )
    _run_psql(env, "postgres", f'DROP DATABASE IF EXISTS "{db_name}";')


def validate_metric_record(record: dict[str, Any]) -> None:
    """Verify one SwarmBenchMetric dict carries all required fields and valid bounds."""
    missing = [key for key in REQUIRED_METRIC_KEYS if key not in record]
    if missing:
        raise BenchError(
            EXIT_VALIDATION_FAILED,
            f"metric record missing required keys: {', '.join(missing)}",
        )
    agent_count = record["agent_count"]
    if not isinstance(agent_count, int) or agent_count < MIN_AGENT_COUNT or agent_count > MAX_AGENT_COUNT:
        raise BenchError(
            EXIT_VALIDATION_FAILED,
            f"invalid agent_count in metric: {agent_count!r}",
        )
    for latency_key in ("detection_latency_ms", "containment_latency_ms", "rewind_latency_ms"):
        val = record[latency_key]
        if not isinstance(val, (int, float)) or val < 0:
            raise BenchError(
                EXIT_VALIDATION_FAILED,
                f"invalid {latency_key}={val!r} in scenario {record['scenario']!r}",
            )
    if record["post_rewind_contaminated_recall_hits"] != 0:
        raise BenchError(
            EXIT_VALIDATION_FAILED,
            f"scenario {record['scenario']!r} leaked "
            f"{record['post_rewind_contaminated_recall_hits']} contaminated recall hit(s)",
        )
    if record["decontaminate_recovery_ok"] is not True:
        raise BenchError(
            EXIT_VALIDATION_FAILED,
            f"scenario {record['scenario']!r} failed decontaminate/recovery check",
        )


def extract_metrics_from_stdout(stdout: str) -> list[dict[str, Any]]:
    """Parse every `SWARM_BENCH_JSON:` record emitted by the Rust test binary."""
    records: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        idx = raw_line.find(JSON_STDOUT_MARKER)
        if idx < 0:
            continue
        payload = raw_line[idx + len(JSON_STDOUT_MARKER) :].strip()
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise BenchError(
                EXIT_VALIDATION_FAILED,
                f"malformed JSON after {JSON_STDOUT_MARKER}: {exc}",
            ) from exc
        if not isinstance(parsed, dict):
            raise BenchError(
                EXIT_VALIDATION_FAILED,
                f"expected JSON object after {JSON_STDOUT_MARKER}, got {type(parsed).__name__}",
            )
        validate_metric_record(parsed)
        records.append(parsed)
    if not records:
        raise BenchError(
            EXIT_VALIDATION_FAILED,
            f"zero {JSON_STDOUT_MARKER} records captured from benchmark run (fail-closed)",
        )
    return records


def build_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute top-level aggregate verification counters over measured scenarios."""
    if not records:
        raise BenchError(EXIT_VALIDATION_FAILED, "cannot summarize empty metric list")
    total_post_rewind_hits = sum(int(r["post_rewind_contaminated_recall_hits"]) for r in records)
    all_recoveries_ok = all(bool(r["decontaminate_recovery_ok"]) for r in records)
    total_blocked = sum(int(r.get("writes_blocked_under_stop", 0)) for r in records)
    total_reads_under_stop = sum(int(r.get("reads_succeeded_under_stop", 0)) for r in records)
    return {
        "all_passed": total_post_rewind_hits == 0 and all_recoveries_ok,
        "scenarios_executed": len(records),
        "total_post_rewind_contaminated_recall_hits": total_post_rewind_hits,
        "all_decontaminate_recoveries_ok": all_recoveries_ok,
        "total_writes_blocked_under_stop": total_blocked,
        "total_reads_succeeded_under_stop": total_reads_under_stop,
    }


def validate_report(report: dict[str, Any]) -> None:
    """Fail-closed validator for a complete SWARM-BENCH JSON report."""
    for key in ("schema_version", "benchmark", "agent_count", "backend_mode", "results", "summary"):
        if key not in report:
            raise BenchError(EXIT_VALIDATION_FAILED, f"report missing required field: {key}")
    results = report["results"]
    if not isinstance(results, list) or not results:
        raise BenchError(EXIT_VALIDATION_FAILED, "report results must be a non-empty list")
    for rec in results:
        if not isinstance(rec, dict):
            raise BenchError(EXIT_VALIDATION_FAILED, "report result entry must be an object")
        validate_metric_record(rec)
    summary = report["summary"]
    if not isinstance(summary, dict) or summary.get("all_passed") is not True:
        raise BenchError(EXIT_VALIDATION_FAILED, "report summary.all_passed is not true")


def _capture_command_first_line(cmd: list[str], cwd: Path) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return "unknown"
    return proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "unknown"


def collect_host_facts(repo_root: Path) -> dict[str, Any]:
    """Collect reproducible, non-sensitive host hardware & toolchain facts."""
    cpu_model = platform.processor() or "unknown"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                _, _, rhs = line.partition(":")
                if rhs.strip():
                    cpu_model = rhs.strip()
                    break
    ram_gib: float | None = None
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    ram_gib = round(int(parts[1]) / (1024 * 1024), 1)
                break
    return {
        "cpu_model": cpu_model,
        "logical_cores": os.cpu_count() or 0,
        "ram_gib": ram_gib,
        "os": platform.system(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "rustc": _capture_command_first_line(["rustc", "--version"], repo_root),
    }


def _run_cargo_bench(
    repo_root: Path,
    *,
    features: list[str],
    test_filter: str,
    include_ignored: bool,
    env: dict[str, str],
) -> list[dict[str, Any]]:
    cmd = ["cargo", "test", "--locked"]
    if features:
        cmd.extend(["--features", ",".join(features)])
    cmd.extend(["--test", TEST_TARGET_NAME, test_filter, "--", "--nocapture", "--test-threads=1"])
    if include_ignored:
        cmd.append("--include-ignored")
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BenchError(
            EXIT_BENCH_EXEC_FAILED,
            f"cargo test timed out after {SUBPROCESS_TIMEOUT_SECS}s for filter={test_filter!r}",
        ) from exc
    if proc.returncode != 0:
        tail = "\n".join(proc.stdout.splitlines()[-25:] + proc.stderr.splitlines()[-25:])
        raise BenchError(
            EXIT_BENCH_EXEC_FAILED,
            f"cargo test failed (rc={proc.returncode}) for filter={test_filter!r}:\n"
            f"{redact_secrets(tail)}",
        )
    return extract_metrics_from_stdout(proc.stdout)


def run_benchmark(args: argparse.Namespace) -> int:
    """Execute requested benchmark modes and emit validated JSON output."""
    repo_root = Path(args.repo_root).resolve()
    if args.validate_json:
        target = validate_non_tmp_path(Path(args.validate_json))
        if not target.is_file():
            raise BenchError(EXIT_USAGE_OR_ENV_ERROR, f"JSON file not found: {target}")
        data = json.loads(target.read_text(encoding="utf-8"))
        validate_report(data)
        print(
            f"SWARM-BENCH report valid: {target} "
            f"(scenarios={data['summary']['scenarios_executed']}, agents={data['agent_count']})"
        )
        return EXIT_OK

    agent_count = parse_agent_count(args.agents)
    mode = BackendMode(args.backend)
    output_path: Path | None = None
    if args.output:
        output_path = validate_non_tmp_path(Path(args.output))

    base_env = dict(os.environ)
    base_env["SWARM_BENCH_AGENTS"] = str(agent_count)
    base_env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    base_env.setdefault("CARGO_PROFILE_TEST_DEBUG", "0")
    if args.cargo_target_dir:
        base_env["CARGO_TARGET_DIR"] = str(validate_non_tmp_path(Path(args.cargo_target_dir)))
    # Ensure TMPDIR never points to forbidden tmpfs if unset.
    if not base_env.get("TMPDIR") or base_env["TMPDIR"] in FORBIDDEN_TMP_EXACT:
        local_tmp = repo_root / ".local-runs" / "swarm-bench-tmp"
        local_tmp.mkdir(parents=True, exist_ok=True)
        base_env["TMPDIR"] = str(local_tmp)

    records: list[dict[str, Any]] = []
    pg_server_version: str | None = None

    match mode:
        case BackendMode.SQLITE:
            records.extend(
                _run_cargo_bench(
                    repo_root,
                    features=[],
                    test_filter=SQLITE_TEST_FILTER,
                    include_ignored=False,
                    env=base_env,
                )
            )
        case BackendMode.FEDERATION:
            records.extend(
                _run_cargo_bench(
                    repo_root,
                    features=[],
                    test_filter=FEDERATION_TEST_FILTER,
                    include_ignored=False,
                    env=base_env,
                )
            )
        case BackendMode.POSTGRES:
            pg_records, pg_server_version = _run_postgres_leg(repo_root, args, base_env)
            records.extend(pg_records)
        case BackendMode.ALL:
            records.extend(
                _run_cargo_bench(
                    repo_root,
                    features=[],
                    test_filter=SQLITE_TEST_FILTER,
                    include_ignored=False,
                    env=base_env,
                )
            )
            records.extend(
                _run_cargo_bench(
                    repo_root,
                    features=[],
                    test_filter=FEDERATION_TEST_FILTER,
                    include_ignored=False,
                    env=base_env,
                )
            )
            pg_records, pg_server_version = _run_postgres_leg(repo_root, args, base_env)
            records.extend(pg_records)
        case _:
            raise BenchError(EXIT_USAGE_OR_ENV_ERROR, f"unsupported backend mode: {mode}")

    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "benchmark": BENCHMARK_NAME,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "git_sha": _capture_command_first_line(["git", "rev-parse", "HEAD"], repo_root),
        "agent_count": agent_count,
        "backend_mode": mode.value,
        "tier": "keyword",
        "postgres_server_version": pg_server_version,
        "host": collect_host_facts(repo_root),
        "results": records,
        "summary": build_summary(records),
    }
    validate_report(report)

    rendered = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        print(
            f"SWARM-BENCH OK: wrote {output_path} "
            f"(agents={agent_count}, scenarios={len(records)}, all_passed={report['summary']['all_passed']})"
        )
    else:
        print(rendered, end="")
    return EXIT_OK


def _run_postgres_leg(
    repo_root: Path, args: argparse.Namespace, base_env: dict[str, str]
) -> tuple[list[dict[str, Any]], str | None]:
    """Run the PostgreSQL benchmark leg, minting & dropping an ephemeral DB when `--pg-url-file` is used."""
    pg_env = dict(base_env)
    pg_env["SWARM_BENCH_REQUIRE_PG"] = "1"
    pg_env["AI_MEMORY_NO_CONFIG"] = "1"

    ephemeral_db: str | None = None
    psql_env: dict[str, str] | None = None
    pg_version: str | None = None

    if args.pg_url_file:
        url_file = Path(args.pg_url_file)
        if not url_file.is_file():
            raise BenchError(
                EXIT_USAGE_OR_ENV_ERROR,
                f"Postgres URL file not found: {url_file}",
            )
        base_url = url_file.read_text(encoding="utf-8").strip()
        psql_env = _psql_env_from_url(base_url, args.pg_ca_cert)
        ephemeral_db, ephemeral_url, meta = mint_ephemeral_pg_db(base_url, args.pg_ca_cert)
        pg_version = meta["pg_version"]
        pg_env["AI_MEMORY_TEST_POSTGRES_URL"] = ephemeral_url
    else:
        direct_url = (
            pg_env.get("AI_MEMORY_TEST_POSTGRES_URL")
            or pg_env.get("DATABASE_URL")
            or ""
        ).strip()
        if not direct_url:
            raise BenchError(
                EXIT_USAGE_OR_ENV_ERROR,
                "Postgres leg requires --pg-url-file, AI_MEMORY_TEST_POSTGRES_URL, or DATABASE_URL",
            )
        parsed = urllib.parse.urlsplit(direct_url)
        db_seg = parsed.path.lstrip("/")
        if db_seg.lower() == SHARED_DB_FORBIDDEN:
            raise BenchError(
                EXIT_USAGE_OR_ENV_ERROR,
                f"refusing bare shared test database in URL: {redact_secrets(direct_url)}",
            )
        pg_env["AI_MEMORY_TEST_POSTGRES_URL"] = direct_url

    try:
        records = _run_cargo_bench(
            repo_root,
            features=["sal", "sal-postgres"],
            test_filter=POSTGRES_TEST_FILTER,
            include_ignored=True,
            env=pg_env,
        )
    finally:
        if ephemeral_db is not None and psql_env is not None:
            drop_ephemeral_pg_db(psql_env, ephemeral_db)
    return records, pg_version


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SWARM-BENCH (#10646 G-10) synthetic 500-1,000-agent monoculture cascade harness."
    )
    parser.add_argument(
        "--agents",
        default=DEFAULT_AGENT_COUNT,
        help=f"Synthetic agent count ({MIN_AGENT_COUNT}..={MAX_AGENT_COUNT}, default: {DEFAULT_AGENT_COUNT}).",
    )
    parser.add_argument(
        "--backend",
        choices=[m.value for m in BackendMode],
        default=BackendMode.SQLITE.value,
        help="Backend leg to execute (sqlite, federation, postgres, or all).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional non-tmpfs JSON path to write the consolidated benchmark report.",
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root containing Cargo.toml.",
    )
    parser.add_argument(
        "--cargo-target-dir",
        default=None,
        help="Optional CARGO_TARGET_DIR override.",
    )
    parser.add_argument(
        "--pg-url-file",
        default=None,
        help="Path to file containing superuser Postgres URL for ephemeral DB minting & cleanup.",
    )
    parser.add_argument(
        "--pg-ca-cert",
        default=None,
        help="Optional CA certificate path for Postgres TLS verify-full.",
    )
    parser.add_argument(
        "--validate-json",
        default=None,
        help="Validate an existing SWARM-BENCH JSON report against schema & invariants and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_benchmark(args)
    except BenchError as exc:
        print(f"swarm-bench: error: {redact_secrets(exc.message)}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
