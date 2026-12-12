#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Hindsight Internal Operation Evals + Native N3 Batman Mode Overhead.

Isolates wall-clock P50/P95/P99 latency, QPS, and peak RSS across every
ai-memory v1.0.0 GA lifecycle primitive:
- `store_unsigned` vs. `store_attested` (Ed25519 write attestation overhead)
- `recall_keyword` (and optional `recall_hybrid` when `--include-hybrid` is set)
- `consolidate` (`POST /api/v1/consolidate`)
- `reflect` (`POST /api/v1/memory_reflect`, depths 1..=3)
- `kg_query` (`POST /api/v1/kg/query` multi-hop traversal)
- `backup_restore` (`ai-memory backup` + `ai-memory restore --yes` round-trip)
- Native N3 Batman Mode (`asi-hard`) overhead delta against plain baseline.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

BENCHMARK_ID = "hindsight-lifecycle-and-n3-batman"
DEFAULT_ITERATIONS = 30
ATTEST_SIGN_RELPATH = Path(".local") / "share" / "ai-memory-dogfood" / "attest_sign_ts.py"
LIFECYCLE_AGENT_ID = "bench-lifecycle-agent"
CLI_TIMEOUT_SECS = 60.0


def _resolve_attest_sign_bin(explicit: str | None) -> Path | None:
    """Locate the first-party attest_sign helper if available."""
    if explicit:
        p = Path(explicit)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"attest_sign binary not found or not executable: {explicit}",
            )
        return p
    env_bin = os.environ.get("AI_MEMORY_ATTEST_SIGN_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file() and os.access(p, os.X_OK):
            return p
    candidates: list[Path] = [Path.home() / ATTEST_SIGN_RELPATH]
    try:
        pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        candidates.append(pw_home / ATTEST_SIGN_RELPATH)
    except KeyError:
        pass
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def _provision_attested_agent(
    binary: str,
    key_dir: Path,
    agent_id: str,
    scratch_tmp: Path,
    *,
    db_path: Path | None = None,
) -> Path:
    """Mint Ed25519 keypair and bind its pubkey to `agent_id` in the SQLite DB."""
    os.chmod(key_dir, 0o700)
    state_dir = scratch_tmp / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(scratch_tmp),
        "XDG_STATE_HOME": str(state_dir),
        "AI_MEMORY_NO_CONFIG": "1",
        "AI_MEMORY_KEY_DIR": str(key_dir),
        "TMPDIR": str(scratch_tmp),
    }
    proc = subprocess.run(
        [binary, "identity", "generate", "--agent-id", agent_id, "--key-dir", str(key_dir), "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=CLI_TIMEOUT_SECS,
        check=False,
    )
    if proc.returncode != 0:
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"ai-memory identity generate failed (rc={proc.returncode}): "
            f"{common.redact_secrets(proc.stderr.strip())}",
        )

    priv_path: Path | None = None
    for line in reversed(proc.stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith("{"):
            parsed = json.loads(stripped)
            for key in ("private_key_path", "priv_path", "key_path"):
                if key in parsed and Path(parsed[key]).is_file():
                    priv_path = Path(parsed[key])
                    break
    if priv_path is None:
        for pattern in (f"*{agent_id}*.priv", "*.priv", f"*{agent_id}*.key"):
            matches = sorted(key_dir.rglob(pattern))
            if matches:
                priv_path = matches[0]
                break
    if priv_path is None:
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"could not locate generated Ed25519 private key in {key_dir}",
        )

    if db_path is not None:
        pub_proc = subprocess.run(
            [binary, "identity", "export-pub", "--agent-id", agent_id, "--key-dir", str(key_dir)],
            env=env,
            capture_output=True,
            text=True,
            timeout=CLI_TIMEOUT_SECS,
            check=False,
        )
        if pub_proc.returncode != 0 or not pub_proc.stdout.strip():
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"ai-memory identity export-pub failed (rc={pub_proc.returncode}): "
                f"{common.redact_secrets(pub_proc.stderr.strip())}",
            )
        pubkey_b64 = pub_proc.stdout.strip().splitlines()[-1].strip()

        reg_proc = subprocess.run(
            [
                binary,
                "--db",
                str(db_path),
                "agents",
                "register",
                "--agent-id",
                agent_id,
                "--agent-type",
                "ai:bench-harness",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=CLI_TIMEOUT_SECS,
            check=False,
        )
        if reg_proc.returncode != 0:
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"ai-memory agents register failed (rc={reg_proc.returncode}): "
                f"{common.redact_secrets(reg_proc.stderr.strip())}",
            )

        bind_proc = subprocess.run(
            [
                binary,
                "--db",
                str(db_path),
                "agents",
                "bind-key",
                "--agent-id",
                agent_id,
                "--pubkey",
                pubkey_b64,
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=CLI_TIMEOUT_SECS,
            check=False,
        )
        if bind_proc.returncode != 0:
            raise common.BenchError(
                common.ExitCode.EXEC_FAILED,
                f"ai-memory agents bind-key failed (rc={bind_proc.returncode}): "
                f"{common.redact_secrets(bind_proc.stderr.strip())}",
            )
    return priv_path


def _measure_backup_restore_sqlite(
    binary: str, db_path: Path, scratch_dir: Path
) -> dict[str, Any]:
    """Measure hot `ai-memory backup` and `ai-memory restore --yes` round-trip on SQLite."""
    backup_dir = common.validate_non_tmp_path(scratch_dir / "backups")
    backup_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = common.validate_non_tmp_path(scratch_dir / "backup-tmp")
    tmp_dir.mkdir(parents=True, exist_ok=True)
    state_dir = common.validate_non_tmp_path(scratch_dir / "backup-state")
    state_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(scratch_dir),
        "XDG_STATE_HOME": str(state_dir),
        "AI_MEMORY_NO_CONFIG": "1",
        "AI_MEMORY_KEY_DIR": str(scratch_dir / "backup-keys"),
        "TMPDIR": str(tmp_dir),
    }
    backup_keys = scratch_dir / "backup-keys"
    backup_keys.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_keys, 0o700)

    t0 = time.perf_counter()
    bproc = subprocess.run(
        [binary, "--db", str(db_path), "backup", "--to", str(backup_dir), "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=CLI_TIMEOUT_SECS,
        check=False,
    )
    backup_ms = (time.perf_counter() - t0) * 1000.0
    if bproc.returncode != 0:
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"ai-memory backup failed (rc={bproc.returncode}): "
            f"{common.redact_secrets(bproc.stderr.strip())}",
        )

    snapshots = sorted(backup_dir.glob("*.db"))
    if not snapshots:
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"ai-memory backup produced no .db snapshot in {backup_dir}",
        )
    snapshot = snapshots[-1]

    restored_db = common.validate_non_tmp_path(scratch_dir / "restored.db")
    t1 = time.perf_counter()
    rproc = subprocess.run(
        [
            binary,
            "--db",
            str(restored_db),
            "restore",
            "--from",
            str(snapshot),
            "--allow-unsigned-manifest",
            "--yes",
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=CLI_TIMEOUT_SECS,
        check=False,
    )
    restore_ms = (time.perf_counter() - t1) * 1000.0
    if rproc.returncode != 0:
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"ai-memory restore failed (rc={rproc.returncode}): "
            f"{common.redact_secrets(rproc.stderr.strip())}",
        )

    # Verify restored DB answers stats cleanly
    sproc = subprocess.run(
        [binary, "--db", str(restored_db), "stats", "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=CLI_TIMEOUT_SECS,
        check=False,
    )
    restored_ok = sproc.returncode == 0
    return {
        "status": "ok" if restored_ok else "verify_failed",
        "backup_ms": round(backup_ms, 3),
        "restore_ms": round(restore_ms, 3),
        "total_roundtrip_ms": round(backup_ms + restore_ms, 3),
        "snapshot_bytes": snapshot.stat().st_size,
        "restored_stats_ok": restored_ok,
    }


def _run_core_primitives(
    daemon: common.AiMemoryDaemon,
    *,
    binary: str,
    iterations: int,
    attest_sign_bin: Path | None,
    namespace: str,
    label: str,
    strict_attestation: bool = False,
) -> dict[str, Any]:
    """Measure isolated store (unsigned + attested), recall, consolidate, reflect, kg_query."""
    results: dict[str, Any] = {}
    stored_ids: list[str] = []

    with daemon.client(agent_id=LIFECYCLE_AGENT_ID) as client:
        # 1) store_unsigned (or verify strict 403 refusal under Batman/attested posture)
        if strict_attestation:
            unsigned_refused_403 = False
            observed_status: int | None = None
            try:
                client.store(
                    title=f"Lifecycle {label} unsigned probe",
                    content="Unsigned write probe that must be refused under strict attestation.",
                    namespace=namespace,
                    tags=["lc:unsigned_probe"],
                    priority=5,
                    signed=False,
                )
            except common.HttpApiError as exc:
                observed_status = exc.status
                unsigned_refused_403 = exc.status == 403
            if not unsigned_refused_403:
                raise common.BenchError(
                    common.ExitCode.GATE_FAILED,
                    f"strict_attestation leg '{label}' failed closed: unsigned POST /api/v1/memories "
                    f"was not refused with HTTP 403 (observed status={observed_status!r})",
                )
            results["unsigned_write_refused_403"] = True
        else:
            unsigned_ms: list[float] = []
            for idx in range(iterations):
                t0 = time.perf_counter()
                resp = client.store(
                    title=f"Lifecycle {label} unsigned #{idx:04d}",
                    content=(
                        f"Lifecycle benchmark entry {idx:04d} for {label}: "
                        f"verifying latency isolation on topic alpha_{idx % 7}."
                    ),
                    namespace=namespace,
                    tags=[f"lc:{idx}", f"topic:alpha_{idx % 7}"],
                    priority=5,
                    signed=False,
                )
                unsigned_ms.append((time.perf_counter() - t0) * 1000.0)
                mem_id = resp.get("id")
                if isinstance(mem_id, str) and mem_id:
                    stored_ids.append(mem_id)
            results["store_unsigned"] = common.latency_summary(unsigned_ms)

        # 2) store_attested (real Ed25519 signature via attest_sign helper + bound pubkey)
        if (
            attest_sign_bin is not None
            and daemon.key_dir is not None
            and daemon.work_dir is not None
            and daemon.db_path is not None
        ):
            priv_file = _provision_attested_agent(
                binary,
                daemon.key_dir,
                LIFECYCLE_AGENT_ID,
                daemon.work_dir / "tmp",
                db_path=daemon.db_path,
            )
            attest_cfg = common.AttestationConfig(
                agent_id=LIFECYCLE_AGENT_ID,
                agent_priv_file=priv_file,
                attest_sign_bin=attest_sign_bin,
            )
            attested_ms: list[float] = []
            for idx in range(iterations):
                t0 = time.perf_counter()
                resp = client.store(
                    title=f"Lifecycle {label} attested #{idx:04d}",
                    content=(
                        f"Ed25519 attested entry {idx:04d} for {label}: "
                        f"cryptographic provenance benchmark payload on topic alpha_{idx % 7}."
                    ),
                    namespace=namespace,
                    tags=[f"lc_attested:{idx}", f"topic:alpha_{idx % 7}"],
                    priority=6,
                    signed=True,
                    attestation=attest_cfg,
                )
                attested_ms.append((time.perf_counter() - t0) * 1000.0)
                mem_id = resp.get("id")
                if isinstance(mem_id, str) and mem_id:
                    stored_ids.append(mem_id)
            attested_summary = common.latency_summary(attested_ms)
            results["store_attested"] = attested_summary
            if "store_unsigned" in results:
                results["attestation_overhead_ms"] = {
                    "p50_delta_ms": round(
                        attested_summary["p50_ms"] - results["store_unsigned"]["p50_ms"], 3
                    ),
                    "p95_delta_ms": round(
                        attested_summary["p95_ms"] - results["store_unsigned"]["p95_ms"], 3
                    ),
                    "mean_delta_ms": round(
                        attested_summary["mean_ms"] - results["store_unsigned"]["mean_ms"], 3
                    ),
                }
        elif attest_sign_bin is not None and daemon.db_path is None:
            results["store_attested"] = {
                "status": "skipped_postgres_provisioning_unsupported",
                "note": "ai-memory CLI `agents register` / `bind-key` is SQLite-only; Postgres attested provisioning requires out-of-band key binding",
            }
        else:
            results["store_attested"] = {
                "status": "skipped_no_attest_sign_bin",
                "note": "pass --attest-sign-bin or set AI_MEMORY_ATTEST_SIGN_BIN to measure Ed25519 signing",
            }

        # 3) recall
        recall_ms: list[float] = []
        for idx in range(iterations):
            t0 = time.perf_counter()
            client.recall(
                f"Lifecycle benchmark entry latency isolation topic alpha_{idx % 7}",
                namespace=namespace,
                limit=10,
            )
            recall_ms.append((time.perf_counter() - t0) * 1000.0)
        results["recall"] = common.latency_summary(recall_ms)

        # 4) kg links + kg_query (3-hop chain)
        chain_len = min(len(stored_ids), max(4, min(iterations, 12)))
        chain_ids = stored_ids[:chain_len]
        for a, b in zip(chain_ids, chain_ids[1:]):
            client.link(a, b, relation="related_to")

        kg_ms: list[float] = []
        if chain_ids:
            for _ in range(max(5, iterations // 2)):
                t0 = time.perf_counter()
                client.kg_query(chain_ids[0], max_depth=3, namespace=namespace, limit=20)
                kg_ms.append((time.perf_counter() - t0) * 1000.0)
            results["kg_query"] = common.latency_summary(kg_ms)

        # 5) reflect (depth 1 -> depth 2 -> depth 3) BEFORE consolidate archives sources
        reflect_by_depth: dict[str, Any] = {}
        if len(stored_ids) >= 2:
            parent_ids = stored_ids[:2]
            for depth in (1, 2, 3):
                t0 = time.perf_counter()
                try:
                    r_resp = client.reflect(
                        parent_ids,
                        title=f"Reflection depth-{depth} {label}",
                        content=f"Recursive synthesis at depth {depth} over {len(parent_ids)} sources.",
                        namespace=namespace,
                        tags=[f"reflect_depth:{depth}"],
                    )
                except common.HttpApiError as exc:
                    if strict_attestation and exc.status in (400, 403):
                        reflect_by_depth[f"depth_{depth}"] = {
                            "status": "refused_by_strict_attestation",
                            "http_status": exc.status,
                        }
                        break
                    raise
                elapsed = (time.perf_counter() - t0) * 1000.0
                new_id: str | None = None
                if isinstance(r_resp, dict):
                    for id_key in ("id", "reflection_id", "memory_id"):
                        if isinstance(r_resp.get(id_key), str) and r_resp[id_key]:
                            new_id = r_resp[id_key]
                            break
                    if new_id is None and isinstance(r_resp.get("memory"), dict):
                        mid = r_resp["memory"].get("id")
                        if isinstance(mid, str) and mid:
                            new_id = mid
                reflect_by_depth[f"depth_{depth}"] = {
                    "latency_ms": round(elapsed, 3),
                    "reflection_id": new_id,
                }
                if new_id:
                    parent_ids = [new_id]
                else:
                    break
        results["reflect"] = reflect_by_depth

        # 6) consolidate (groups of 3 stored memories; runs after reflect since consolidate archives sources)
        consolidate_ms: list[float] = []
        consolidate_refused: dict[str, Any] | None = None
        group_count = min(max(1, iterations // 5), len(stored_ids) // 3)
        for g_idx in range(group_count):
            group = stored_ids[g_idx * 3 : (g_idx + 1) * 3]
            t0 = time.perf_counter()
            try:
                client.consolidate(
                    group,
                    title=f"Consolidated lifecycle summary {label} #{g_idx}",
                    summary=f"Deterministic consolidation of {len(group)} lifecycle memories.",
                    namespace=namespace,
                )
            except common.HttpApiError as exc:
                if strict_attestation and exc.status in (400, 403):
                    consolidate_refused = {
                        "status": "refused_by_strict_attestation",
                        "http_status": exc.status,
                    }
                    break
                raise
            consolidate_ms.append((time.perf_counter() - t0) * 1000.0)
        if consolidate_ms:
            results["consolidate"] = common.latency_summary(consolidate_ms)
        elif consolidate_refused is not None:
            results["consolidate"] = consolidate_refused

    rss_kib = daemon.rss_kib()
    results["daemon_rss_mib"] = round(rss_kib / 1024.0, 2) if rss_kib is not None else None
    return results


def run_lifecycle_eval(
    *,
    repo_root: Path,
    binary: str,
    backend: common.BackendKind,
    iterations: int = DEFAULT_ITERATIONS,
    include_hybrid: bool = False,
    include_batman: bool = True,
    attest_sign_bin: str | None = None,
    allow_busy: bool = False,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Execute Hindsight lifecycle micro-benchmarks + Native N3 Batman overhead."""
    if iterations < 3:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"--iterations must be >= 3, got {iterations}"
        )
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)
    scratch = common.ensure_scratch_dir(repo_root, "lifecycle")
    signer = _resolve_attest_sign_bin(attest_sign_bin)

    pg_version: str | None = None
    legs: dict[str, Any] = {}

    def _run_leg(
        leg_name: str,
        tier: str,
        security_profile: str | None,
        run_backup: bool,
        strict_attestation: bool = False,
    ) -> dict[str, Any]:
        nonlocal pg_version
        if backend is common.BackendKind.SQLITE:
            with common.EphemeralSqliteDb(scratch, f"lc-{leg_name}") as db_path:
                with common.AiMemoryDaemon(
                    binary=binary,
                    scratch_root=scratch,
                    tier=tier,
                    db_path=db_path,
                    security_profile=security_profile,
                    require_attestation=strict_attestation,
                ) as daemon:
                    res = _run_core_primitives(
                        daemon,
                        binary=binary,
                        iterations=iterations,
                        attest_sign_bin=signer,
                        namespace=f"lc_{leg_name}",
                        label=leg_name,
                        strict_attestation=strict_attestation,
                    )
                    if run_backup:
                        res["backup_restore"] = _measure_backup_restore_sqlite(
                            binary, db_path, db_path.parent
                        )
                    return res
        else:
            with common.EphemeralPostgresDb(
                pg_url_file=pg_url_file, pg_ca_cert=pg_ca_cert
            ) as pg_db:
                pg_version = pg_db.pg_version
                with common.AiMemoryDaemon(
                    binary=binary,
                    scratch_root=scratch,
                    tier=tier,
                    store_url=pg_db.store_url,
                    security_profile=security_profile,
                    require_attestation=strict_attestation,
                ) as daemon:
                    res = _run_core_primitives(
                        daemon,
                        binary=binary,
                        iterations=iterations,
                        attest_sign_bin=signer,
                        namespace=f"lc_{leg_name}",
                        label=leg_name,
                        strict_attestation=strict_attestation,
                    )
                    res["backup_restore"] = {
                        "status": "sqlite_only_cli_backup",
                        "note": "PG backup/restore uses pg_dump/pg_restore outside sqlite VACUUM INTO",
                    }
                    return res

    legs["baseline_keyword"] = _run_leg("baseline_keyword", "keyword", None, run_backup=True)

    if include_hybrid:
        legs["hybrid_semantic"] = _run_leg("hybrid_semantic", "semantic", None, run_backup=False)

    batman_overhead: dict[str, Any] | None = None
    if include_batman:
        strict_batman = signer is not None and backend is common.BackendKind.SQLITE
        legs["batman_asi_hard"] = _run_leg(
            "batman_asi_hard",
            "keyword",
            "asi-hard",
            run_backup=False,
            strict_attestation=strict_batman,
        )
        base_store = legs["baseline_keyword"]["store_unsigned"]
        hard_leg = legs["batman_asi_hard"]
        if strict_batman:
            attested_hard = hard_leg.get("store_attested")
            if not isinstance(attested_hard, dict) or "p50_ms" not in attested_hard:
                raise common.BenchError(
                    common.ExitCode.EXEC_FAILED,
                    "batman_asi_hard strict leg produced no attested latency summary: "
                    f"{attested_hard!r}",
                )
            hard_store = attested_hard
        else:
            unsigned_hard = hard_leg.get("store_unsigned")
            if not isinstance(unsigned_hard, dict) or "p50_ms" not in unsigned_hard:
                raise common.BenchError(
                    common.ExitCode.EXEC_FAILED,
                    f"batman_asi_hard leg produced no unsigned latency summary: {unsigned_hard!r}",
                )
            hard_store = unsigned_hard
        base_recall = legs["baseline_keyword"]["recall"]
        hard_recall = hard_leg["recall"]
        batman_overhead = {
            "batman_store_mode": (
                "ed25519_attested_asi_hard"
                if strict_batman
                else (
                    "unsigned_asi_hard_pg_attest_skipped"
                    if backend is common.BackendKind.POSTGRES
                    else "unsigned_asi_hard"
                )
            ),
            "unsigned_write_refused_403": hard_leg.get("unsigned_write_refused_403"),
            "store_p50_delta_ms": round(hard_store["p50_ms"] - base_store["p50_ms"], 3),
            "store_p95_delta_ms": round(hard_store["p95_ms"] - base_store["p95_ms"], 3),
            "recall_p50_delta_ms": round(hard_recall["p50_ms"] - base_recall["p50_ms"], 3),
            "recall_p95_delta_ms": round(hard_recall["p95_ms"] - base_recall["p95_ms"], 3),
            "baseline_attestation_overhead_ms": legs["baseline_keyword"].get(
                "attestation_overhead_ms"
            ),
        }

    manifest = common.collect_manifest(
        repo_root,
        binary,
        backend=backend.value,
        tier="semantic" if include_hybrid else "keyword",
        pg_version=pg_version,
        quiet_gate=quiet_gate,
        resources=resources,
    )
    return {
        "benchmark": BENCHMARK_ID,
        "canonical": bool(quiet_gate["canonical_timing_valid"]),
        "scoring_mode": "deterministic_zero_llm_judge",
        "manifest": manifest,
        "config": {
            "iterations": iterations,
            "include_hybrid": include_hybrid,
            "include_batman": include_batman,
            "attest_sign_configured": signer is not None,
            "attest_sign_name": signer.name if signer is not None else None,
        },
        "legs": legs,
        "n3_batman_overhead": batman_overhead,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Hindsight Lifecycle Evals + Native N3 Batman Mode Overhead."
    )
    parser.add_argument("--binary", default=common.DEFAULT_BINARY_PATH)
    parser.add_argument("--repo-root", default=str(common.default_repo_root()))
    parser.add_argument(
        "--backend",
        choices=[b.value for b in common.BackendKind],
        default=common.BackendKind.SQLITE.value,
    )
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    parser.add_argument("--include-hybrid", action="store_true")
    parser.add_argument("--no-batman", action="store_true")
    parser.add_argument("--attest-sign-bin", default=None)
    parser.add_argument(
        "--allow-busy",
        action="store_true",
        help="Override quiet-host load1 < 2.0 gate for non-canonical smoke tests only.",
    )
    parser.add_argument("--pg-url-file", default=None)
    parser.add_argument("--pg-ca-cert", default=None)
    parser.add_argument("--output", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_lifecycle_eval(
            repo_root=Path(args.repo_root),
            binary=common.resolve_binary(args.binary),
            backend=common.BackendKind(args.backend),
            iterations=args.iterations,
            include_hybrid=args.include_hybrid,
            include_batman=not args.no_batman,
            attest_sign_bin=args.attest_sign_bin,
            allow_busy=args.allow_busy,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if args.output:
            out = common.write_json_report(Path(args.output), report)
            print(f"eval_lifecycle OK: wrote {out}")
        else:
            print(json.dumps(report, indent=2))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_lifecycle: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
