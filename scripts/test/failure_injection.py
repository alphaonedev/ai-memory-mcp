#!/usr/bin/env python3
"""Campaign F (#7029): fault-injection orchestrator for all 14 cells (SQLite + PG).

Creates bounded ext4 loop-file quota directories strictly under
`<repo>/.local-runs/failure-injection/` (NEVER `/tmp` or `tmpfs`), provisions a
PostgreSQL quota tablespace (`AI_MEMORY_TEST_PG_QUOTA_TABLESPACE`, H4) when
`AI_MEMORY_TEST_POSTGRES_URL` is configured (passing credentials strictly via
child `PG*` env vars, never on `psql` argv), executes all 14 Campaign F cells
(lib-test H1/H2 cells F1e/F1f/F3a/F3b + `--ignored` integration cells
F1a-F1d/F2a-F2b/F4a-F4b/F5a-F5b), and tears down all mounts, loop files, and
tablespaces unconditionally in `finally`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import parse_qs, unquote, urlparse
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


WA_PROG = "failure_injection"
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
    print("::error title=failure_injection refused::failure_injection: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)


ROOT = Path(__file__).resolve().parents[2]
SCRATCH = ROOT / ".local-runs" / "failure-injection"
TMPDIR_PATH = ROOT / ".local-runs" / "tmp"


@dataclass(frozen=True)
class Cell:
    cell_id: str
    backend: str
    kind: str  # "lib" or "test"
    target: str
    filter_name: str
    needs_sqlite_quota: bool = False
    needs_pg_quota: bool = False


CELLS: tuple[Cell, ...] = (
    Cell("F1a", "sqlite", "test", "failure_injection_enospc", "f1a_store_enospc_sqlite", needs_sqlite_quota=True),
    Cell("F1b", "postgres", "test", "failure_injection_enospc", "f1b_store_enospc_postgres", needs_pg_quota=True),
    Cell("F1c", "sqlite", "test", "failure_injection_enospc", "f1c_wal_checkpoint_enospc_sqlite", needs_sqlite_quota=True),
    Cell("F1d", "postgres", "test", "failure_injection_enospc", "f1d_wal_checkpoint_enospc_postgres", needs_pg_quota=True),
    Cell("F1e", "sqlite", "lib", "", "failure_hook_tests::campaign_f_cells::f1e_signed_commit_enospc_sqlite"),
    Cell("F1f", "postgres", "lib", "", "failure_hook_tests::campaign_f_cells::f1f_signed_commit_enospc_postgres"),
    Cell("F2a", "sqlite", "test", "failure_injection_sigkill", "f2a_sigkill_mid_batch_sqlite"),
    Cell("F2b", "postgres", "test", "failure_injection_sigkill", "f2b_sigkill_mid_batch_postgres"),
    Cell("F3a", "sqlite", "lib", "", "failure_hook_tests::campaign_f_cells::f3a_clock_skew_1h_1d_sqlite"),
    Cell("F3b", "postgres", "lib", "", "failure_hook_tests::campaign_f_cells::f3b_clock_skew_1h_1d_postgres"),
    Cell("F4a", "sqlite", "test", "failure_injection_backend_unreachable", "f4a_sqlite_locked_fails_closed"),
    Cell("F4b", "postgres", "test", "failure_injection_backend_unreachable", "f4b_postgres_drop_fails_closed"),
    Cell("F5a", "sqlite", "test", "failure_injection_corruption", "f5a_corrupted_state_refused_sqlite"),
    Cell("F5b", "postgres", "test", "failure_injection_corruption", "f5b_corrupted_state_refused_postgres"),
)


def run_cmd(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, env=env, text=True, capture_output=True, check=check)


def psql_env(base_env: dict[str, str], pg_url: str) -> dict[str, str]:
    """Build a child env for `psql` from `pg_url` with zero credentials on argv (#4577/#4869)."""
    parsed = urlparse(pg_url)
    child = base_env.copy()
    if parsed.hostname:
        child["PGHOST"] = parsed.hostname
    if parsed.port:
        child["PGPORT"] = str(parsed.port)
    if parsed.username:
        child["PGUSER"] = unquote(parsed.username)
    if parsed.password is not None:
        child["PGPASSWORD"] = unquote(parsed.password)
    db_name = parsed.path.lstrip("/")
    if db_name:
        child["PGDATABASE"] = unquote(db_name)
    qs = parse_qs(parsed.query)
    if "sslmode" in qs and qs["sslmode"]:
        child["PGSSLMODE"] = qs["sslmode"][0]
    if "sslrootcert" in qs and qs["sslrootcert"]:
        child["PGSSLROOTCERT"] = qs["sslrootcert"][0]
    return child


def run_psql(base_env: dict[str, str], pg_url: str, sql: str, *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-c", sql],
        env=psql_env(base_env, pg_url),
        check=check,
    )


class LoopMount:
    """Bounded ext4 loop mount strictly under `.local-runs/` (never `/tmp`)."""

    def __init__(self, img_path: Path, mnt_path: Path, size_mib: int) -> None:
        self.img_path = img_path
        self.mnt_path = mnt_path
        self.size_mib = size_mib
        self.mounted = False

    def setup(self, owner: str) -> Path:
        self.img_path.parent.mkdir(parents=True, exist_ok=True)
        self.mnt_path.mkdir(parents=True, exist_ok=True)
        run_cmd(["fallocate", "-l", f"{self.size_mib}M", str(self.img_path)])
        run_cmd(["mkfs.ext4", "-m", "0", "-F", "-q", str(self.img_path)])
        run_cmd(["sudo", "-n", "mount", "-o", "loop", str(self.img_path), str(self.mnt_path)])
        self.mounted = True
        run_cmd(["sudo", "-n", "chown", owner, str(self.mnt_path)])
        return self.mnt_path

    def teardown(self) -> None:
        if self.mounted:
            run_cmd(["sudo", "-n", "umount", str(self.mnt_path)], check=False)
            self.mounted = False
        if self.img_path.exists():
            self.img_path.unlink(missing_ok=True)
        if self.mnt_path.exists():
            shutil.rmtree(self.mnt_path, ignore_errors=True)


def run_cell(cell: Cell, base_env: dict[str, str], features: str) -> dict[str, object]:
    if cell.kind == "lib":
        cmd = [
            "cargo", "test", "--locked", "--no-default-features",
            "--features", features, "--lib", cell.filter_name, "--", "--exact", "--nocapture",
        ]
    else:
        cmd = [
            "cargo", "test", "--locked", "--no-default-features",
            "--features", features, "--test", cell.target, cell.filter_name,
            "--", "--exact", "--ignored", "--nocapture",
        ]
    started = datetime.now(timezone.utc)
    proc = run_cmd(cmd, env=base_env, check=False)
    elapsed = (datetime.now(timezone.utc) - started).total_seconds()
    return {
        "cell": cell.cell_id,
        "backend": cell.backend,
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "elapsed_secs": round(elapsed, 2),
        "stdout_tail": "\n".join(proc.stdout.splitlines()[-20:]),
        "stderr_tail": "\n".join(proc.stderr.splitlines()[-20:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Campaign F (#7029) fault-injection runner")
    parser.add_argument("--cells", nargs="*", help="Subset of cell IDs (default: all 14)")
    parser.add_argument("--report", type=Path, help="Optional JSON report path")
    args = parser.parse_args()

    selected = [c for c in CELLS if not args.cells or c.cell_id in args.cells]
    if not selected:
        wa.err("No matching cells selected")
        return 2

    TMPDIR_PATH.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex[:8]
    run_dir = SCRATCH / f"run-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["TMPDIR"] = str(TMPDIR_PATH)
    pg_url = env.get("AI_MEMORY_TEST_POSTGRES_URL", "").strip()

    sqlite_mount: LoopMount | None = None
    pg_mount: LoopMount | None = None
    pg_ts_name: str | None = None
    results: list[dict[str, object]] = []

    try:
        if any(c.needs_sqlite_quota for c in selected):
            sqlite_mount = LoopMount(run_dir / "sqlite.img", run_dir / "sqlite_mnt", 16)
            mnt = sqlite_mount.setup(f"{os.getuid()}:{os.getgid()}")
            env["AI_MEMORY_TEST_QUOTA_DIR"] = str(mnt)

        if any(c.needs_pg_quota for c in selected) and pg_url:
            pg_mount = LoopMount(run_dir / "pg.img", run_dir / "pg_mnt", 16)
            mnt = pg_mount.setup("postgres:postgres")
            ts_dir = mnt / "ts"
            run_cmd(["sudo", "-n", "-u", "postgres", "mkdir", "-p", str(ts_dir)])
            run_cmd(["sudo", "-n", "-u", "postgres", "chmod", "700", str(ts_dir)])
            pg_ts_name = f"fi_quota_{run_id}"
            run_psql(env, pg_url, f'CREATE TABLESPACE "{pg_ts_name}" LOCATION \'{ts_dir}\';')
            env["AI_MEMORY_TEST_PG_QUOTA_TABLESPACE"] = pg_ts_name

        features = "sal,sal-postgres" if pg_url else "sal"
        for cell in selected:
            res = run_cell(cell, env, features)
            results.append(res)
            status = "PASS" if res["passed"] else "FAIL"
            wa.out(f"[{status}] {cell.cell_id} ({cell.backend}) in {res['elapsed_secs']}s")
            if not res["passed"]:
                wa.err(str(res["stdout_tail"]))
                wa.err(str(res["stderr_tail"]))
    finally:
        if pg_ts_name and pg_url:
            run_psql(env, pg_url, f'DROP TABLESPACE IF EXISTS "{pg_ts_name}";', check=False)
        if pg_mount is not None:
            pg_mount.teardown()
        if sqlite_mount is not None:
            sqlite_mount.teardown()
        shutil.rmtree(run_dir, ignore_errors=True)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "passed": sum(1 for r in results if r["passed"]),
        "total": len(results),
        "results": results,
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    wa.out(f"Campaign F summary: {summary['passed']}/{summary['total']} PASS")
    return 0 if summary["passed"] == summary["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
