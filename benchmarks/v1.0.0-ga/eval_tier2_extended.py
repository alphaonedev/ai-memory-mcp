#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Tier-2 Extended Benchmark Suite Runner for ai-memory v1.0.0 GA (#10728).

Unified binary-faithful runner executing all 5 Applicable Tier-2 Extended
Benchmarks against a persistent `ai-memory serve` HTTPS REST daemon across
SQLite WAL and PostgreSQL 19.0 (+ Apache AGE 1.7.0 + pgvector 0.8.7), with
100% deterministic zero-LLM-judge grading:

  1. `beam`            — BEAM long-context needle-in-a-haystack (100K/1M tokens;
                         configurable `--scale-tokens`, smoke default 8K).
  2. `state_bench`     — STATE-Bench multi-turn stateful workflow transitions
                         (450 workflows default; smoke default 12).
  3. `lifebench`       — LifeBench longitudinal multi-year timelines, routine
                         supersession, and temporal ordering.
  4. `legalbench_rag`  — LegalBench-RAG dense contract clause citation retrieval
                         and overlapping-terminology distractor rejection.
  5. `browsecomp_plus` — BrowseComp-Plus frozen offline 3-hop linked corpus
                         synthesis via `recall` + `links` / `kg/find_paths`.

Pure Python 3.12+ standard library only; zero paid API calls; zero `/tmp` or
`tmpfs` writes; zero `--store-url` on argv (always `0600` store URL file via
`common.AiMemoryDaemon`).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import re
import resource
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

BENCHMARK_ID = "tier2_extended"
ALL_TIER2_SUITES: tuple[str, ...] = (
    "beam",
    "state_bench",
    "lifebench",
    "legalbench_rag",
    "browsecomp_plus",
)

DEFAULT_TIER2_SEED = 0x54494552325F3031  # "TIER2_01"
DEFAULT_BEAM_SCALE_TOKENS = 100_000
SMOKE_BEAM_SCALE_TOKENS = 8_000
DEFAULT_BEAM_NEEDLES = 12
SMOKE_BEAM_NEEDLES = 4
BEAM_LARGE_SCALE_RESOURCE_GATE = 100_000
BEAM_CHUNK_TARGET_TOKENS = 128

DEFAULT_STATE_WORKFLOWS = 450
SMOKE_STATE_WORKFLOWS = 12

DEFAULT_LIFEBENCH_TIMELINES = 24
SMOKE_LIFEBENCH_TIMELINES = 6

DEFAULT_LEGALBENCH_CONTRACTS = 40
SMOKE_LEGALBENCH_CONTRACTS = 8

DEFAULT_BROWSECOMP_CHAINS = 30
SMOKE_BROWSECOMP_CHAINS = 6
NEUTRAL_PRIORITY = 5

_HOME_PATH_RE = re.compile(r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)")
_BOOL_STRINGS = frozenset({"true", "false"})


def _sanitize_text(text: str) -> str:
    """Redact secrets and strip /home/<user> or /Users/<user> path prefixes."""
    return _HOME_PATH_RE.sub("<redacted-home>", common.redact_secrets(str(text)))


def _reject_nonfinite_json(token: str) -> Any:
    raise common.BenchError(
        common.ExitCode.USAGE_ERROR,
        f"non-finite JSON constant rejected (fail-closed): {token!r}",
    )


def _validate_disk_output_path(path: Path, *, label: str) -> Path:
    """Reject symlinks and `/tmp`/`tmpfs` output paths BEFORE and AFTER `.resolve()`."""
    if path.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink {label} path: {_sanitize_text(str(path))}",
        )
    common.ensure_disk_backed_path(path)
    resolved = path.resolve()
    if resolved.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink resolved {label} path: {_sanitize_text(str(resolved))}",
        )
    common.ensure_disk_backed_path(resolved)
    return resolved


def _validate_disk_input_path(path: Path, *, label: str) -> Path:
    """Reject symlinks and `/tmp`/`tmpfs` input paths BEFORE and AFTER `.resolve()`."""
    if path.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink {label} path: {_sanitize_text(str(path))}",
        )
    common.ensure_disk_backed_path(path)
    resolved = path.resolve()
    if resolved.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink resolved {label} path: {_sanitize_text(str(resolved))}",
        )
    common.ensure_disk_backed_path(resolved)
    if not resolved.is_file():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{label} file not found: {_sanitize_text(path.name)}",
        )
    return resolved


def _write_strict_json(path: Path, payload: Mapping[str, Any], *, label: str) -> Path:
    """Write strict RFC-8259 JSON (`allow_nan=False`) atomically refusing symlinks (`O_NOFOLLOW`)."""
    target = _validate_disk_output_path(path, label=label)
    target.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, sort_keys=False, allow_nan=False) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags, 0o644)
    except OSError as exc:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing unsafe {label} output path ({_sanitize_text(target.name)}): {exc}",
        ) from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    return target


def _require_mapping_list(
    container: Mapping[str, Any],
    key: str,
    *,
    required_keys: Sequence[str],
    suite_name: str,
) -> list[Mapping[str, Any]]:
    """Validate that `container[key]` is a non-empty list of mappings with required keys."""
    raw = container.get(key)
    if not isinstance(raw, list) or not raw:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{suite_name} dataset field {key!r} must be a non-empty list",
        )
    validated: list[Mapping[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"{suite_name} dataset {key}[{idx}] must be an object, got {type(item).__name__}",
            )
        missing = [rk for rk in required_keys if rk not in item]
        if missing:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"{suite_name} dataset {key}[{idx}] missing required keys: {', '.join(missing)}",
            )
        validated.append(item)
    return validated


def _require_store_id(resp: Any, *, context: str) -> str:
    """Fail closed if `POST /api/v1/memories` omits a non-empty memory `id`."""
    if not isinstance(resp, Mapping):
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"{context}: store response must be a JSON object",
        )
    mid = resp.get("id")
    if not isinstance(mid, str) or not mid.strip():
        raise common.BenchError(
            common.ExitCode.EXEC_FAILED,
            f"{context}: store response omitted memory id",
        )
    return mid.strip()


def _load_verified_dataset(dataset_path: Path, dataset_sha256: str | None) -> tuple[dict[str, Any], str, str]:
    """Verify SHA-256 and parse an external JSON dataset (fail-closed)."""
    if not dataset_sha256:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "--dataset requires --dataset-sha256 for fail-closed provenance",
        )
    safe_path = _validate_disk_input_path(dataset_path, label="dataset")
    verified_sha = common.verify_dataset_sha256(safe_path, dataset_sha256)
    try:
        parsed = json.loads(
            safe_path.read_text(encoding="utf-8"),
            parse_constant=_reject_nonfinite_json,
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"failed to parse dataset JSON ({safe_path.name}): {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"dataset JSON must be an object, got {type(parsed).__name__}",
        )
    return parsed, safe_path.name, verified_sha


def require_positive_int(raw: Any, *, name: str, min_val: int = 1, max_val: int | None = None) -> int:
    """Parse and validate a strictly positive integer, rejecting booleans and non-ints."""
    if isinstance(raw, bool):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{name} must be an integer >= {min_val}, got bool {raw!r}",
        )
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped.lower() in _BOOL_STRINGS:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"{name} must be an integer >= {min_val}, got boolean string {raw!r}",
            )
        try:
            val = int(stripped, 10)
        except ValueError as exc:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"{name} must be an integer >= {min_val}, got {raw!r}",
            ) from exc
    elif isinstance(raw, int):
        val = raw
    else:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{name} must be an integer >= {min_val}, got {raw!r}",
        )
    if val < min_val or (max_val is not None and val > max_val):
        bound = f"{min_val}..={max_val}" if max_val is not None else f">= {min_val}"
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"{name} must be {bound}, got {val}"
        )
    return val


def parse_seed_64(raw: Any) -> int:
    """Parse a pinned 64-bit unsigned integer seed (rejecting booleans and negative values)."""
    if isinstance(raw, bool):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"seed must be a 64-bit integer, got bool {raw!r}"
        )
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped or stripped.lower() in _BOOL_STRINGS:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR, f"seed must be a 64-bit integer, got {raw!r}"
            )
        try:
            val = int(stripped, 0)
        except ValueError as exc:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR, f"seed must be a 64-bit integer, got {raw!r}"
            ) from exc
    elif isinstance(raw, int):
        val = raw
    else:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"seed must be a 64-bit integer, got {raw!r}"
        )
    if val < 0 or val >= (1 << 64):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"seed must be in 0..2^64-1, got {val}"
        )
    return val


def _read_daemon_peak_rss_mib(daemon: common.AiMemoryDaemon) -> float | None:
    """Read peak RSS (`VmHWM`, fallback `VmRSS`) of the live daemon process in MiB."""
    proc = getattr(daemon, "_proc", None)
    if proc is not None and proc.poll() is None:
        status_path = Path(f"/proc/{proc.pid}/status")
        if status_path.is_file():
            vm_hwm: int | None = None
            vm_rss: int | None = None
            for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmHWM:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        vm_hwm = int(parts[1])
                elif line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        vm_rss = int(parts[1])
            chosen = vm_hwm if vm_hwm is not None else vm_rss
            if chosen is not None:
                return round(chosen / 1024.0, 2)
    rss_kib = daemon.rss_kib()
    return round(rss_kib / 1024.0, 2) if rss_kib is not None else None


def _runner_peak_rss_mib() -> float:
    """Read current Python runner peak RSS via `resource.getrusage` in MiB."""
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports KiB; macOS reports bytes.
    if sys.platform == "darwin":
        return round(raw / (1024.0 * 1024.0), 2)
    return round(raw / 1024.0, 2)


def _run_with_backend(
    *,
    binary: str,
    scratch: Path,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    tag_prefix: str,
    pg_url_file: Path | None,
    pg_ca_cert: str | None,
    fn: Callable[[common.AiMemoryDaemon], dict[str, Any]],
) -> tuple[dict[str, Any], str | None]:
    """Launch an isolated ephemeral DB + persistent HTTPS `ai-memory serve` daemon with leak-proof cleanup."""
    tier = retrieval_mode.config_tier()
    enable_reranker = retrieval_mode is common.RetrievalMode.HYBRID_RERANK
    if backend is common.BackendKind.SQLITE:
        with common.EphemeralSqliteDb(scratch, tag_prefix) as db_path:
            with common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                db_path=db_path,
            ) as daemon:
                return fn(daemon), None

    with common.EphemeralPostgresDb(pg_url_file=pg_url_file, pg_ca_cert=pg_ca_cert) as pg_db:
        with common.AiMemoryDaemon(
            binary=binary,
            scratch_root=scratch,
            tier=tier,
            enable_reranker=enable_reranker,
            store_url=pg_db.store_url,
        ) as daemon:
            return fn(daemon), pg_db.pg_version


# ---------------------------------------------------------------------------
# 1. BEAM — Ultra-Long Context Needle-in-a-Haystack (100K / 1M tokens)
# ---------------------------------------------------------------------------

_BEAM_FILLER_TOPICS = (
    "telemetry pipeline throughput metrics and buffered ring allocation across worker threads",
    "regional warehouse inventory reconciliation ledger for quarterly logistics scheduling",
    "oceanographic buoy salinity sensor drift calibration over subtropical currents",
    "municipal transit timetable synchronization for commuter rail signal blocks",
    "botanical greenhouse humidity controller calibration and soil conductivity logs",
    "satellite ground-station downlink framing checksums and orbital ephemeris tables",
)


def generate_beam_corpus(
    *,
    scale_tokens: int = DEFAULT_BEAM_SCALE_TOKENS,
    num_needles: int = DEFAULT_BEAM_NEEDLES,
    seed: int = DEFAULT_TIER2_SEED,
) -> dict[str, Any]:
    """Generate a deterministic BEAM haystack + spaced needle corpus at `scale_tokens`."""
    scale_tokens = require_positive_int(scale_tokens, name="scale_tokens", min_val=512)
    num_needles = require_positive_int(num_needles, name="num_needles", min_val=1, max_val=256)
    seed = parse_seed_64(seed)
    rng = random.Random(seed ^ 0x4245414D)

    est_chunks = max(num_needles * 2, math.ceil(scale_tokens / BEAM_CHUNK_TARGET_TOKENS))
    needle_positions = {
        int(((i + 0.5) / num_needles) * est_chunks): i for i in range(num_needles)
    }

    records: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    total_tokens = 0
    chunk_idx = 0

    while total_tokens < scale_tokens or len(queries) < num_needles:
        if chunk_idx in needle_positions:
            n_idx = needle_positions[chunk_idx]
            needle_id = f"beam_n{n_idx:03d}"
            anchor = f"beamtok_{seed & 0xFFFF:04x}_{n_idx:03d}"
            passcode = f"vault_{rng.randrange(100_000, 999_999)}"
            title = f"BEAM Needle {needle_id} ({anchor})"
            content = (
                f"Authoritative long-context checkpoint {anchor}: the verified release "
                f"authorization code for sector {needle_id} is {passcode}, confirmed on "
                f"2026-06-{(n_idx % 28) + 1:02d}."
            )
            toks, _ = common.estimate_tokens(title + " " + content)
            records.append(
                {
                    "title": title,
                    "content": content,
                    "tags": [f"needle:{needle_id}", "kind:beam_needle"],
                    "priority": NEUTRAL_PRIORITY,
                    "tokens": toks,
                }
            )
            queries.append(
                {
                    "needle_id": needle_id,
                    "query": f"verified release authorization code for {anchor} sector {needle_id}",
                    "expected_passcode": passcode,
                    "depth_fraction": round(chunk_idx / max(1, est_chunks), 4),
                }
            )
            total_tokens += toks
        else:
            topic = _BEAM_FILLER_TOPICS[rng.randrange(len(_BEAM_FILLER_TOPICS))]
            batch_no = rng.randrange(1000, 9999)
            body_parts = [
                f"Log segment {chunk_idx:05d}-{j:02d} batch-{batch_no}: routine observation on {topic}."
                for j in range(6)
            ]
            title = f"BEAM Haystack Segment {chunk_idx:05d}"
            content = " ".join(body_parts)
            toks, _ = common.estimate_tokens(title + " " + content)
            records.append(
                {
                    "title": title,
                    "content": content,
                    "tags": [f"haystack:{chunk_idx:05d}", "kind:beam_filler"],
                    "priority": NEUTRAL_PRIORITY,
                    "tokens": toks,
                }
            )
            total_tokens += toks
        chunk_idx += 1
        if chunk_idx > est_chunks + num_needles + 64 and len(queries) >= num_needles:
            break

    return {
        "benchmark": "beam",
        "seed": seed,
        "target_tokens": scale_tokens,
        "actual_tokens": total_tokens,
        "records": records,
        "queries": queries,
    }


def run_beam_eval(
    *,
    binary: str,
    scratch: Path,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    scale_tokens: int,
    num_needles: int,
    seed: int,
    dataset: Mapping[str, Any] | None,
    pg_url_file: Path | None,
    pg_ca_cert: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Execute BEAM long-context needle-in-a-haystack evaluation."""
    if scale_tokens >= BEAM_LARGE_SCALE_RESOURCE_GATE:
        common.check_host_resources(require_pg_vol=(backend is common.BackendKind.POSTGRES))
    corpus = (
        dict(dataset)
        if dataset is not None
        else generate_beam_corpus(scale_tokens=scale_tokens, num_needles=num_needles, seed=seed)
    )
    records = _require_mapping_list(
        corpus, "records", required_keys=("title", "content"), suite_name="BEAM"
    )
    queries = _require_mapping_list(
        corpus, "queries", required_keys=("needle_id", "query"), suite_name="BEAM"
    )
    raw_actual = corpus.get("actual_tokens")
    if raw_actual is not None:
        actual_tokens = require_positive_int(raw_actual, name="actual_tokens", min_val=1)
    else:
        actual_tokens = sum(
            require_positive_int(r.get("tokens", 1), name="record.tokens", min_val=1)
            for r in records
        )

    def _exec(daemon: common.AiMemoryDaemon) -> dict[str, Any]:
        ns = f"tier2_beam_{scale_tokens}"
        t0 = time.perf_counter()
        with daemon.client() as client:
            for idx, rec in enumerate(records):
                prio = require_positive_int(
                    rec.get("priority", NEUTRAL_PRIORITY),
                    name="record.priority",
                    min_val=1,
                    max_val=10,
                )
                raw_tags = rec.get("tags", [])
                if not isinstance(raw_tags, list):
                    raise common.BenchError(
                        common.ExitCode.USAGE_ERROR,
                        f"BEAM records[{idx}].tags must be a list",
                    )
                resp = client.store(
                    title=str(rec["title"]),
                    content=str(rec["content"]),
                    namespace=ns,
                    tags=[str(t) for t in raw_tags],
                    priority=prio,
                )
                _require_store_id(resp, context=f"BEAM store records[{idx}]")
            ingest_wall = max(1e-6, time.perf_counter() - t0)
            peak_daemon_rss = _read_daemon_peak_rss_mib(daemon)

            lat_ms: list[float] = []
            r1 = r5 = r10 = 0
            mrr_sum = 0.0
            for q in queries:
                qt0 = time.perf_counter()
                resp = client.recall(str(q["query"]), namespace=ns, limit=10)
                lat_ms.append((time.perf_counter() - qt0) * 1000.0)
                mems = common.extract_recalled_memories(resp)
                recalled_ids = [
                    nid
                    for mem in mems
                    if (nid := common.extract_tag_value(mem, "needle:")) is not None
                ]
                gold = {str(q["needle_id"])}
                top = common.dedup_preserve_order(recalled_ids)
                if top[:1] and top[0] in gold:
                    r1 += 1
                if set(top[:5]) & gold:
                    r5 += 1
                if set(top[:10]) & gold:
                    r10 += 1
                mrr_sum += common.mrr_score(top, gold)

        n_q = len(queries)
        return {
            "target_tokens": scale_tokens,
            "actual_tokens": actual_tokens,
            "memories_ingested": len(records),
            "needles_evaluated": n_q,
            "ingest_wall_secs": round(ingest_wall, 3),
            "ingest_tokens_per_sec": round(actual_tokens / ingest_wall, 2),
            "ingest_memories_per_sec": round(len(records) / ingest_wall, 2),
            "daemon_peak_rss_mib": peak_daemon_rss,
            "runner_peak_rss_mib": _runner_peak_rss_mib(),
            "recall_at_1": round(r1 / n_q, 4),
            "recall_at_5": round(r5 / n_q, 4),
            "recall_at_10": round(r10 / n_q, 4),
            "mrr": round(mrr_sum / n_q, 4),
            "recall_latency": common.latency_summary(lat_ms),
        }

    return _run_with_backend(
        binary=binary,
        scratch=scratch,
        backend=backend,
        retrieval_mode=retrieval_mode,
        tag_prefix="t2-beam",
        pg_url_file=pg_url_file,
        pg_ca_cert=pg_ca_cert,
        fn=_exec,
    )


# ---------------------------------------------------------------------------
# 2. STATE-Bench — Multi-Turn Stateful Workflows (450 default / 12 smoke)
# ---------------------------------------------------------------------------

_WORKFLOW_DOMAINS = (
    ("incident_triage", ("open", "investigating", "mitigated", "resolved_verified")),
    ("release_gate", ("queued", "canary", "soak_pass", "promoted_prod")),
    ("access_review", ("requested", "manager_ok", "sec_audit", "granted_scoped")),
    ("data_migration", ("planned", "backfilling", "dual_write", "cutover_complete")),
)


def generate_state_bench_workflows(
    *,
    num_workflows: int = DEFAULT_STATE_WORKFLOWS,
    seed: int = DEFAULT_TIER2_SEED,
) -> dict[str, Any]:
    """Generate deterministic multi-turn stateful workflow transitions."""
    num_workflows = require_positive_int(num_workflows, name="num_workflows", min_val=1, max_val=2000)
    seed = parse_seed_64(seed)
    rng = random.Random(seed ^ 0x53544154)

    workflows: list[dict[str, Any]] = []
    for idx in range(num_workflows):
        domain, states = _WORKFLOW_DOMAINS[idx % len(_WORKFLOW_DOMAINS)]
        wf_id = f"wf_{seed & 0xFFFF:04x}_{idx:04d}"
        owner = f"eng_{rng.randrange(100, 999)}"
        workflows.append(
            {
                "workflow_id": wf_id,
                "domain": domain,
                "owner": owner,
                "transitions": list(states),
                "stale_states": list(states[:-1]),
                "final_state": states[-1],
                "query": f"current final workflow state for {wf_id} {domain} owner {owner}",
            }
        )
    return {"benchmark": "state_bench", "seed": seed, "workflows": workflows}


def _memory_belongs_to_workflow(mem: Mapping[str, Any], wf_id: str) -> bool:
    """Return True iff `mem` is explicitly bound to workflow `wf_id` by tag or content."""
    if common.extract_tag_value(dict(mem), "wf:") == wf_id:
        return True
    if common.extract_tag_value(dict(mem), "wf_cp:") == wf_id:
        return True
    return wf_id in str(mem.get("content", ""))


def grade_state_bench_recall(
    *,
    wf_id: str,
    final_state: str,
    stale_states: Sequence[str],
    recalled_memories: Sequence[Mapping[str, Any]],
) -> tuple[bool, bool]:
    """Grade top-3 recalled memories strictly bound to `wf_id`: `(has_final, leaked_stale)`."""
    wf_mems = [m for m in recalled_memories[:3] if _memory_belongs_to_workflow(m, wf_id)]
    wf_contents = [str(m.get("content", "")) for m in wf_mems]
    has_final = any(final_state in txt for txt in wf_contents)
    leaked_stale = any(
        any(f"state={st}" in txt or f"current_state={st}" in txt for st in stale_states)
        for txt in wf_contents
    )
    return has_final, leaked_stale


def run_state_bench_eval(
    *,
    binary: str,
    scratch: Path,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    num_workflows: int,
    seed: int,
    dataset: Mapping[str, Any] | None,
    pg_url_file: Path | None,
    pg_ca_cert: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Execute STATE-Bench multi-turn stateful transition evaluation."""
    data = (
        dict(dataset)
        if dataset is not None
        else generate_state_bench_workflows(num_workflows=num_workflows, seed=seed)
    )
    workflows = _require_mapping_list(
        data,
        "workflows",
        required_keys=(
            "workflow_id",
            "domain",
            "owner",
            "transitions",
            "stale_states",
            "final_state",
            "query",
        ),
        suite_name="STATE-Bench",
    )
    for idx, wf in enumerate(workflows):
        if not isinstance(wf["transitions"], list) or not wf["transitions"]:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"STATE-Bench workflows[{idx}].transitions must be a non-empty list",
            )
        if not isinstance(wf["stale_states"], list):
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"STATE-Bench workflows[{idx}].stale_states must be a list",
            )

    def _exec(daemon: common.AiMemoryDaemon) -> dict[str, Any]:
        ns = "tier2_state_bench"
        turn_latencies_ms: list[float] = []
        state_assertions_ok = 0
        completed_ok = 0
        stale_leaks = 0

        with daemon.client() as client:
            for wf in workflows:
                wf_id = str(wf["workflow_id"])
                domain = str(wf["domain"])
                owner = str(wf["owner"])
                transitions = [str(s) for s in wf["transitions"]]
                final_state = str(wf["final_state"])
                stale_states = [str(s) for s in wf["stale_states"]]

                # Turn 1: create initial workflow state memory
                t0 = time.perf_counter()
                created = client.store(
                    title=f"Workflow {wf_id} ({domain})",
                    content=f"Workflow {wf_id} domain={domain} owner={owner} state={transitions[0]}",
                    namespace=ns,
                    tags=[f"wf:{wf_id}", f"state:{transitions[0]}"],
                    priority=NEUTRAL_PRIORITY,
                )
                turn_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                mem_id = _require_store_id(created, context=f"STATE-Bench store {wf_id}")

                # Intermediate & final state transitions via PUT /api/v1/memories/{id}
                for step_idx, next_state in enumerate(transitions[1:], start=2):
                    is_final = step_idx == len(transitions)
                    t_upd = time.perf_counter()
                    client.update(
                        mem_id,
                        title=f"Workflow {wf_id} ({domain}) [{next_state}]",
                        content=(
                            f"Workflow {wf_id} domain={domain} owner={owner} "
                            f"current_state={next_state} turn={step_idx}"
                        ),
                        tags=[
                            f"wf:{wf_id}",
                            f"state:{next_state}",
                            "state_phase:final" if is_final else "state_phase:active",
                        ],
                        priority=NEUTRAL_PRIORITY,
                    )
                    turn_latencies_ms.append((time.perf_counter() - t_upd) * 1000.0)

                # Record linked final-state checkpoint transition
                t_cp = time.perf_counter()
                cp_mem = client.store(
                    title=f"Checkpoint {wf_id} committed {final_state}",
                    content=(
                        f"Committed checkpoint for {wf_id}: verified terminal state {final_state} "
                        f"by owner {owner}."
                    ),
                    namespace=ns,
                    tags=[f"wf_cp:{wf_id}", f"state:{final_state}"],
                    priority=NEUTRAL_PRIORITY,
                )
                cp_id = _require_store_id(cp_mem, context=f"STATE-Bench checkpoint store {wf_id}")
                client.link(cp_id, mem_id, relation="related_to")
                turn_latencies_ms.append((time.perf_counter() - t_cp) * 1000.0)

                # Deterministic final-state assertion (zero LLM judge)
                fetched = client.get(mem_id)
                mem_obj = (
                    fetched["memory"]
                    if isinstance(fetched, Mapping) and isinstance(fetched.get("memory"), Mapping)
                    else fetched
                )
                fetched_content = (
                    str(mem_obj.get("content", "")) if isinstance(mem_obj, Mapping) else ""
                )
                authoritative_ok = (
                    f"current_state={final_state}" in fetched_content
                    and not any(f"state={st}" in fetched_content for st in stale_states)
                )
                if authoritative_ok:
                    state_assertions_ok += 1

                t_rec = time.perf_counter()
                recalled = client.recall(str(wf["query"]), namespace=ns, limit=5)
                turn_latencies_ms.append((time.perf_counter() - t_rec) * 1000.0)
                mems = common.extract_recalled_memories(recalled)
                has_final, leaked_stale = grade_state_bench_recall(
                    wf_id=wf_id,
                    final_state=final_state,
                    stale_states=stale_states,
                    recalled_memories=mems,
                )
                if leaked_stale:
                    stale_leaks += 1
                if authoritative_ok and has_final and not leaked_stale:
                    completed_ok += 1

        n = len(workflows)
        return {
            "workflows_evaluated": n,
            "workflow_completion_rate": round(completed_ok / n, 4),
            "state_assertion_accuracy": round(state_assertions_ok / n, 4),
            "stale_state_leak_rate": round(stale_leaks / n, 4),
            "turn_latency": common.latency_summary(turn_latencies_ms),
        }

    return _run_with_backend(
        binary=binary,
        scratch=scratch,
        backend=backend,
        retrieval_mode=retrieval_mode,
        tag_prefix="t2-state",
        pg_url_file=pg_url_file,
        pg_ca_cert=pg_ca_cert,
        fn=_exec,
    )


# ---------------------------------------------------------------------------
# 3. LifeBench — Longitudinal Multi-Year Timelines & Routine Supersession
# ---------------------------------------------------------------------------


def generate_lifebench_timelines(
    *,
    num_timelines: int = DEFAULT_LIFEBENCH_TIMELINES,
    seed: int = DEFAULT_TIER2_SEED,
) -> dict[str, Any]:
    """Generate deterministic multi-year longitudinal personal timelines."""
    num_timelines = require_positive_int(num_timelines, name="num_timelines", min_val=1, max_val=500)
    seed = parse_seed_64(seed)
    rng = random.Random(seed ^ 0x4C494645)

    cities = ("Portland", "Zurich", "Kyoto", "Austin", "Oslo", "Vancouver")
    routines = (
        ("06:00 morning run 5km", "07:15 lap swimming 2km"),
        ("Tuesday piano practice", "Thursday cello rehearsal"),
        ("Friday French tutoring", "Saturday Japanese kanji study"),
    )

    timelines: list[dict[str, Any]] = []
    for idx in range(num_timelines):
        person = f"life_{seed & 0xFFFF:04x}_{idx:03d}"
        city_a = cities[idx % len(cities)]
        city_b = cities[(idx + 2) % len(cities)]
        old_routine, new_routine = routines[idx % len(routines)]
        award = f"award_{rng.randrange(1000, 9999)}"
        milestones = [
            {
                "event_id": f"{person}_m1",
                "valid_from": "2024-03-10",
                "valid_until": "2024-12-31",
                "title": f"{person} 2024 relocation to {city_a}",
                "content": f"[2024-03-10] {person} relocated to {city_a} and started architecture studio.",
            },
            {
                "event_id": f"{person}_m2",
                "valid_from": "2025-06-18",
                "valid_until": "2025-12-31",
                "title": f"{person} 2025 milestone {award}",
                "content": f"[2025-06-18] {person} won civic design prize {award} in {city_a}.",
            },
            {
                "event_id": f"{person}_m3",
                "valid_from": "2026-02-05",
                "valid_until": None,
                "title": f"{person} 2026 relocation to {city_b}",
                "content": f"[2026-02-05] {person} moved permanently to {city_b} to lead climate lab.",
            },
        ]
        timelines.append(
            {
                "person_id": person,
                "milestones": milestones,
                "old_routine": old_routine,
                "new_routine": new_routine,
                "milestone_query": f"which civic design prize did {person} win in 2025",
                "target_milestone_id": f"{person}_m2",
                "routine_query": f"what is {person} current weekly personal routine",
            }
        )
    return {"benchmark": "lifebench", "seed": seed, "timelines": timelines}


def run_lifebench_eval(
    *,
    binary: str,
    scratch: Path,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    num_timelines: int,
    seed: int,
    dataset: Mapping[str, Any] | None,
    pg_url_file: Path | None,
    pg_ca_cert: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Execute LifeBench longitudinal milestones, routine supersession, and temporal ordering."""
    data = (
        dict(dataset)
        if dataset is not None
        else generate_lifebench_timelines(num_timelines=num_timelines, seed=seed)
    )
    timelines = _require_mapping_list(
        data,
        "timelines",
        required_keys=(
            "person_id",
            "milestones",
            "old_routine",
            "new_routine",
            "milestone_query",
            "target_milestone_id",
            "routine_query",
        ),
        suite_name="LifeBench",
    )
    for idx, tl in enumerate(timelines):
        _require_mapping_list(
            tl,
            "milestones",
            required_keys=("event_id", "valid_from", "title", "content"),
            suite_name=f"LifeBench timelines[{idx}]",
        )

    def _exec(daemon: common.AiMemoryDaemon) -> dict[str, Any]:
        lat_ms: list[float] = []
        r1 = r5 = r10 = 0
        mrr_sum = 0.0
        routine_ok = 0
        temporal_ok = 0

        with daemon.client() as client:
            for tl in timelines:
                person = str(tl["person_id"])
                ns = f"tier2_life_{person}"
                ev_to_mem: dict[str, str] = {}
                mem_to_ev: dict[str, str] = {}
                ordered_ev_ids: list[str] = []

                for ms in tl["milestones"]:
                    ev_id = str(ms["event_id"])
                    ordered_ev_ids.append(ev_id)
                    resp = client.store(
                        title=str(ms["title"]),
                        content=str(ms["content"]),
                        namespace=ns,
                        tags=[f"ev:{ev_id}", f"valid_from:{ms['valid_from']}"],
                        priority=NEUTRAL_PRIORITY,
                        metadata={
                            "valid_from": ms["valid_from"],
                            "valid_until": ms.get("valid_until"),
                        },
                    )
                    mid = _require_store_id(resp, context=f"LifeBench milestone store {ev_id}")
                    ev_to_mem[ev_id] = mid
                    mem_to_ev[mid] = ev_id

                # Link anchor milestone chronologically to subsequent milestones
                if len(ordered_ev_ids) >= 3:
                    anchor_id = ev_to_mem.get(ordered_ev_ids[0])
                    for follow_ev in ordered_ev_ids[1:]:
                        tgt_id = ev_to_mem.get(follow_ev)
                        if anchor_id and tgt_id:
                            client.link(anchor_id, tgt_id, relation="related_to")

                # Routine stored then superseded via PUT update
                r_created = client.store(
                    title=f"{person} personal routine",
                    content=f"[2024-04-01] {person} weekly routine: {tl['old_routine']}",
                    namespace=ns,
                    tags=[f"routine:{person}", "routine_state:initial"],
                    priority=NEUTRAL_PRIORITY,
                )
                r_mid = _require_store_id(r_created, context=f"LifeBench routine store {person}")
                client.update(
                    r_mid,
                    title=f"{person} current weekly personal routine",
                    content=(
                        f"[2026-03-01] {person} current weekly personal routine: "
                        f"{tl['new_routine']}"
                    ),
                    tags=[f"routine:{person}", "routine_state:current"],
                    priority=NEUTRAL_PRIORITY,
                )

                # 1) Longitudinal milestone recall
                t0 = time.perf_counter()
                m_resp = client.recall(str(tl["milestone_query"]), namespace=ns, limit=10)
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                recalled_evs = [
                    ev
                    for m in common.extract_recalled_memories(m_resp)
                    if (ev := common.extract_tag_value(m, "ev:")) is not None
                ]
                gold_ev = {str(tl["target_milestone_id"])}
                top_evs = common.dedup_preserve_order(recalled_evs)
                if top_evs[:1] and top_evs[0] in gold_ev:
                    r1 += 1
                if set(top_evs[:5]) & gold_ev:
                    r5 += 1
                if set(top_evs[:10]) & gold_ev:
                    r10 += 1
                mrr_sum += common.mrr_score(top_evs, gold_ev)

                # 2) Routine supersession check
                r_resp = client.recall(str(tl["routine_query"]), namespace=ns, limit=5)
                r_mems = common.extract_recalled_memories(r_resp)
                top_r_txt = str(r_mems[0].get("content", "")) if r_mems else ""
                if str(tl["new_routine"]) in top_r_txt and str(tl["old_routine"]) not in top_r_txt:
                    routine_ok += 1

                # 3) Temporal KG timeline order check
                anchor_id = ev_to_mem.get(ordered_ev_ids[0]) if ordered_ev_ids else None
                if anchor_id:
                    tl_resp = client.kg_timeline(anchor_id, limit=20)
                    entries: list[Any] = []
                    if isinstance(tl_resp, dict):
                        entries = (
                            tl_resp.get("events")
                            or tl_resp.get("timeline")
                            or tl_resp.get("links")
                            or tl_resp.get("edges")
                            or []
                        )
                    elif isinstance(tl_resp, list):
                        entries = tl_resp
                    observed_evs = [
                        mem_to_ev[tid]
                        for edge in entries
                        if isinstance(edge, dict)
                        and isinstance(tid := (edge.get("target_id") or edge.get("to_id")), str)
                        and tid in mem_to_ev
                    ]
                    expected_follow = ordered_ev_ids[1:]
                    pos = 0
                    for obs in observed_evs:
                        if pos < len(expected_follow) and obs == expected_follow[pos]:
                            pos += 1
                    if pos == len(expected_follow):
                        temporal_ok += 1

        n = len(timelines)
        return {
            "timelines_evaluated": n,
            "milestone_recall_at_1": round(r1 / n, 4),
            "milestone_recall_at_5": round(r5 / n, 4),
            "milestone_recall_at_10": round(r10 / n, 4),
            "milestone_mrr": round(mrr_sum / n, 4),
            "routine_supersession_accuracy": round(routine_ok / n, 4),
            "temporal_order_accuracy": round(temporal_ok / n, 4),
            "recall_latency": common.latency_summary(lat_ms),
        }

    return _run_with_backend(
        binary=binary,
        scratch=scratch,
        backend=backend,
        retrieval_mode=retrieval_mode,
        tag_prefix="t2-life",
        pg_url_file=pg_url_file,
        pg_ca_cert=pg_ca_cert,
        fn=_exec,
    )


# ---------------------------------------------------------------------------
# 4. LegalBench-RAG — Dense Legal Contracts & Compliance Clauses (Text-Only)
# ---------------------------------------------------------------------------

_LEGAL_CLAUSE_TYPES = (
    ("indemnification_cap", "Section 8.2 Indemnification Liability Cap"),
    ("breach_notice_sla", "Section 11.4 Security Breach Notification Window"),
    ("termination_notice", "Section 14.1 Termination For Convenience Notice"),
    ("governing_venue", "Section 18.3 Governing Law And Exclusive Venue"),
)


def generate_legalbench_corpus(
    *,
    num_contracts: int = DEFAULT_LEGALBENCH_CONTRACTS,
    seed: int = DEFAULT_TIER2_SEED,
) -> dict[str, Any]:
    """Generate deterministic dense legal contract clauses with high-overlap distractors."""
    num_contracts = require_positive_int(num_contracts, name="num_contracts", min_val=1, max_val=500)
    seed = parse_seed_64(seed)
    rng = random.Random(seed ^ 0x4C454741)

    jurisdictions = ("Delaware", "New York", "England and Wales", "Zurich", "Singapore")
    clauses: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []

    for idx in range(num_contracts):
        contract_code = f"MSA-{seed & 0xFFFF:04X}-{idx:03d}"
        counterparty = f"Counterparty_{idx:03d}_Holdings"
        clause_kind, section_hdr = _LEGAL_CLAUSE_TYPES[idx % len(_LEGAL_CLAUSE_TYPES)]
        jur = jurisdictions[idx % len(jurisdictions)]
        hours_or_days = rng.choice((24, 36, 48, 72, 90))
        cap_mult = rng.choice((1, 2, 3, 5))

        gold_cid = f"{contract_code}_{clause_kind}_gold"
        dist_cid = f"{contract_code}_{clause_kind}_dist"

        clauses.append(
            {
                "clause_id": gold_cid,
                "is_distractor": False,
                "priority": NEUTRAL_PRIORITY,
                "title": f"{contract_code} {section_hdr} ({counterparty})",
                "content": (
                    f"Master Services Agreement {contract_code} with {counterparty}: "
                    f"under {section_hdr}, aggregate liability cap equals {cap_mult}x annual fees, "
                    f"mandatory breach notice within {hours_or_days} hours, governed by {jur}."
                ),
            }
        )
        # Overlapping-terminology distractor clause from a superseded draft schedule
        clauses.append(
            {
                "clause_id": dist_cid,
                "is_distractor": True,
                "priority": NEUTRAL_PRIORITY,
                "title": f"{contract_code} Appendix Z Boilerplate Definitions",
                "content": (
                    f"General definitions appendix referencing {counterparty} standard terms, "
                    f"indemnification concepts, breach terminology, and venue disclaimers without "
                    f"operative numeric caps or notice periods."
                ),
            }
        )
        queries.append(
            {
                "query_id": f"lq_{idx:03d}",
                "query": f"{contract_code} {counterparty} {section_hdr} cap notice governed by {jur}",
                "gold_clause_id": gold_cid,
                "distractor_clause_id": dist_cid,
            }
        )

    return {"benchmark": "legalbench_rag", "seed": seed, "clauses": clauses, "queries": queries}


def run_legalbench_rag_eval(
    *,
    binary: str,
    scratch: Path,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    num_contracts: int,
    seed: int,
    dataset: Mapping[str, Any] | None,
    pg_url_file: Path | None,
    pg_ca_cert: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Execute LegalBench-RAG dense contract clause citation retrieval evaluation."""
    data = (
        dict(dataset)
        if dataset is not None
        else generate_legalbench_corpus(num_contracts=num_contracts, seed=seed)
    )
    clauses = _require_mapping_list(
        data,
        "clauses",
        required_keys=("clause_id", "title", "content"),
        suite_name="LegalBench-RAG",
    )
    queries = _require_mapping_list(
        data,
        "queries",
        required_keys=("query", "gold_clause_id", "distractor_clause_id"),
        suite_name="LegalBench-RAG",
    )

    def _exec(daemon: common.AiMemoryDaemon) -> dict[str, Any]:
        ns = "tier2_legalbench_rag"
        lat_ms: list[float] = []
        r1 = r5 = r10 = 0
        p1_sum = p5_sum = mrr_sum = 0.0
        distractor_rejected = 0

        with daemon.client() as client:
            for cl in clauses:
                resp = client.store(
                    title=str(cl["title"]),
                    content=str(cl["content"]),
                    namespace=ns,
                    tags=[
                        f"clause:{cl['clause_id']}",
                        "role:distractor" if cl.get("is_distractor") else "role:operative",
                    ],
                    priority=NEUTRAL_PRIORITY,
                )
                _require_store_id(resp, context=f"LegalBench-RAG clause store {cl['clause_id']}")

            for q in queries:
                t0 = time.perf_counter()
                resp = client.recall(str(q["query"]), namespace=ns, limit=10)
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                cids = [
                    cid
                    for m in common.extract_recalled_memories(resp)
                    if (cid := common.extract_tag_value(m, "clause:")) is not None
                ]
                top = common.dedup_preserve_order(cids)
                gold = {str(q["gold_clause_id"])}
                dist_id = str(q["distractor_clause_id"])

                if top[:1] and top[0] in gold:
                    r1 += 1
                if set(top[:5]) & gold:
                    r5 += 1
                if set(top[:10]) & gold:
                    r10 += 1
                p1_sum += common.precision_at_k(top, gold, 1)
                p5_sum += common.precision_at_k(top, gold, 5)
                mrr_sum += common.mrr_score(top, gold)

                g_pos = next((i for i, cid in enumerate(top) if cid in gold), None)
                d_pos = next((i for i, cid in enumerate(top) if cid == dist_id), None)
                if g_pos is not None and (d_pos is None or g_pos < d_pos):
                    distractor_rejected += 1

        n = len(queries)
        return {
            "clauses_indexed": len(clauses),
            "queries_evaluated": n,
            "recall_at_1": round(r1 / n, 4),
            "recall_at_5": round(r5 / n, 4),
            "recall_at_10": round(r10 / n, 4),
            "precision_at_1": round(p1_sum / n, 4),
            "precision_at_5": round(p5_sum / n, 4),
            "mrr": round(mrr_sum / n, 4),
            "distractor_rejection_rate": round(distractor_rejected / n, 4),
            "recall_latency": common.latency_summary(lat_ms),
        }

    return _run_with_backend(
        binary=binary,
        scratch=scratch,
        backend=backend,
        retrieval_mode=retrieval_mode,
        tag_prefix="t2-legal",
        pg_url_file=pg_url_file,
        pg_ca_cert=pg_ca_cert,
        fn=_exec,
    )


# ---------------------------------------------------------------------------
# 5. BrowseComp-Plus — Frozen Offline Multi-Step Linked Corpus Subset
# ---------------------------------------------------------------------------


def generate_browsecomp_chains(
    *,
    num_chains: int = DEFAULT_BROWSECOMP_CHAINS,
    seed: int = DEFAULT_TIER2_SEED,
) -> dict[str, Any]:
    """Generate frozen offline 3-hop linked document chains (zero live web scraping)."""
    num_chains = require_positive_int(num_chains, name="num_chains", min_val=1, max_val=500)
    seed = parse_seed_64(seed)
    rng = random.Random(seed ^ 0x42524F57)

    chains: list[dict[str, Any]] = []
    for idx in range(num_chains):
        cid = f"bc_{seed & 0xFFFF:04x}_{idx:03d}"
        org = f"ProjectHelios_{idx:03d}"
        lead = f"Dr_Kira_{idx:03d}_{rng.randrange(100, 999)}"
        lab = f"Observatory_{idx:03d}_{rng.randrange(100, 999)}"
        instrument = f"Spectrometer_{rng.randrange(1000, 9999)}"
        docs = [
            {
                "doc_id": f"{cid}_hop1",
                "title": f"{org} Charter Summary",
                "content": f"Frozen archive doc {cid}_hop1: {org} research initiative is led by {lead}.",
            },
            {
                "doc_id": f"{cid}_hop2",
                "title": f"{lead} Facility Affiliation",
                "content": f"Frozen archive doc {cid}_hop2: {lead} directs instrumentation at {lab}.",
            },
            {
                "doc_id": f"{cid}_hop3",
                "title": f"{lab} Primary Hardware Registry",
                "content": f"Frozen archive doc {cid}_hop3: {lab} operates primary sensor {instrument}.",
            },
        ]
        chains.append(
            {
                "chain_id": cid,
                "docs": docs,
                "seed_doc_id": f"{cid}_hop1",
                "target_doc_id": f"{cid}_hop3",
                "expected_hops": [f"{cid}_hop1", f"{cid}_hop2", f"{cid}_hop3"],
                "hop1_query": f"{org} research initiative lead charter",
                "bridge_queries": [
                    f"{lead} facility affiliation directs instrumentation",
                    f"{lab} primary hardware registry sensor",
                ],
            }
        )
    return {"benchmark": "browsecomp_plus", "seed": seed, "chains": chains}


def run_browsecomp_plus_eval(
    *,
    binary: str,
    scratch: Path,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    num_chains: int,
    seed: int,
    dataset: Mapping[str, Any] | None,
    pg_url_file: Path | None,
    pg_ca_cert: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Execute BrowseComp-Plus frozen offline 3-hop retrieval + KG path synthesis."""
    data = (
        dict(dataset)
        if dataset is not None
        else generate_browsecomp_chains(num_chains=num_chains, seed=seed)
    )
    chains = _require_mapping_list(
        data,
        "chains",
        required_keys=(
            "chain_id",
            "docs",
            "seed_doc_id",
            "target_doc_id",
            "expected_hops",
            "hop1_query",
        ),
        suite_name="BrowseComp-Plus",
    )
    for idx, ch in enumerate(chains):
        _require_mapping_list(
            ch,
            "docs",
            required_keys=("doc_id", "title", "content"),
            suite_name=f"BrowseComp-Plus chains[{idx}]",
        )
        if not isinstance(ch["expected_hops"], list) or not ch["expected_hops"]:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"BrowseComp-Plus chains[{idx}].expected_hops must be a non-empty list",
            )

    def _exec(daemon: common.AiMemoryDaemon) -> dict[str, Any]:
        ns = "tier2_browsecomp_plus"
        doc_to_mem: dict[str, str] = {}
        mem_to_doc: dict[str, str] = {}
        lat_ms: list[float] = []
        hop_cov_sum = 0.0
        full_chain_hits = 0
        kg_path_hits = 0

        with daemon.client() as client:
            for ch in chains:
                for doc in ch["docs"]:
                    did = str(doc["doc_id"])
                    resp = client.store(
                        title=str(doc["title"]),
                        content=str(doc["content"]),
                        namespace=ns,
                        tags=[f"doc:{did}", f"chain:{ch['chain_id']}"],
                        priority=NEUTRAL_PRIORITY,
                    )
                    mid = _require_store_id(resp, context=f"BrowseComp-Plus doc store {did}")
                    doc_to_mem[did] = mid
                    mem_to_doc[mid] = did

                hops = [str(h) for h in ch["expected_hops"]]
                for src_d, tgt_d in zip(hops, hops[1:]):
                    s_id = doc_to_mem.get(src_d)
                    t_id = doc_to_mem.get(tgt_d)
                    if s_id and t_id:
                        client.link(s_id, t_id, relation="related_to")

            for ch in chains:
                expected_set = {str(h) for h in ch["expected_hops"]}
                found_docs: set[str] = set()
                t0 = time.perf_counter()

                # Hop 1 recall
                r1 = client.recall(str(ch["hop1_query"]), namespace=ns, limit=5)
                for m in common.extract_recalled_memories(r1):
                    d = common.extract_tag_value(m, "doc:")
                    if d:
                        found_docs.add(d)

                # KG multi-hop expansion + path synthesis from seed doc
                seed_mid = doc_to_mem.get(str(ch["seed_doc_id"]))
                target_mid = doc_to_mem.get(str(ch["target_doc_id"]))
                if seed_mid:
                    kg_res = client.kg_query(seed_mid, max_depth=3, namespace=ns, limit=10)
                    if isinstance(kg_res, dict):
                        for key in ("nodes", "memories", "results", "edges", "links"):
                            items = kg_res.get(key)
                            if isinstance(items, list):
                                for item in items:
                                    if isinstance(item, dict):
                                        for id_k in ("id", "memory_id", "source_id", "target_id", "to_id"):
                                            val = item.get(id_k)
                                            if isinstance(val, str) and val in mem_to_doc:
                                                found_docs.add(mem_to_doc[val])
                if seed_mid and target_mid:
                    fp = client.find_paths(seed_mid, target_mid, max_depth=4, max_results=5)
                    paths = fp.get("paths", []) if isinstance(fp, dict) else []
                    if paths:
                        kg_path_hits += 1
                        for path_row in paths:
                            if isinstance(path_row, list):
                                for node in path_row:
                                    nid = node.get("id") if isinstance(node, dict) else node
                                    if isinstance(nid, str) and nid in mem_to_doc:
                                        found_docs.add(mem_to_doc[nid])

                # Bridge hop recalls for full synthesis verification
                for bq in ch.get("bridge_queries", []):
                    br = client.recall(str(bq), namespace=ns, limit=5)
                    for m in common.extract_recalled_memories(br):
                        d = common.extract_tag_value(m, "doc:")
                        if d:
                            found_docs.add(d)

                lat_ms.append((time.perf_counter() - t0) * 1000.0)
                covered = len(expected_set & found_docs) / max(1, len(expected_set))
                hop_cov_sum += covered
                if expected_set.issubset(found_docs):
                    full_chain_hits += 1

        n = len(chains)
        return {
            "chains_evaluated": n,
            "hop_coverage_rate": round(hop_cov_sum / n, 4),
            "full_chain_recall": round(full_chain_hits / n, 4),
            "kg_path_hit_rate": round(kg_path_hits / n, 4),
            "multi_hop_latency": common.latency_summary(lat_ms),
        }

    return _run_with_backend(
        binary=binary,
        scratch=scratch,
        backend=backend,
        retrieval_mode=retrieval_mode,
        tag_prefix="t2-browse",
        pg_url_file=pg_url_file,
        pg_ca_cert=pg_ca_cert,
        fn=_exec,
    )


# ---------------------------------------------------------------------------
# Unified Orchestrator & CLI
# ---------------------------------------------------------------------------


def run_tier2_extended(
    *,
    repo_root: Path,
    binary: str,
    suite: str = "all",
    backend: common.BackendKind = common.BackendKind.SQLITE,
    retrieval_mode: common.RetrievalMode = common.RetrievalMode.KEYWORD,
    smoke: bool = False,
    allow_busy: bool = False,
    seed: int = DEFAULT_TIER2_SEED,
    scale_tokens: int | None = None,
    num_needles: int | None = None,
    num_workflows: int | None = None,
    num_timelines: int | None = None,
    num_contracts: int | None = None,
    num_chains: int | None = None,
    dataset_path: Path | None = None,
    dataset_sha256: str | None = None,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Run one or all 5 Tier-2 extended benchmarks with fail-closed gates and clean manifest."""
    clean_suite = str(suite).strip().lower()
    if clean_suite == "all":
        selected = list(ALL_TIER2_SUITES)
    elif clean_suite in ALL_TIER2_SUITES:
        selected = [clean_suite]
    else:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"unknown Tier-2 suite {suite!r}; expected 'all' or one of {', '.join(ALL_TIER2_SUITES)}",
        )

    if dataset_path is not None and clean_suite == "all":
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "--dataset requires a single named --suite (cannot combine with --suite all)",
        )

    validated_seed = parse_seed_64(seed)
    eff_scale_tokens = require_positive_int(
        scale_tokens if scale_tokens is not None else (SMOKE_BEAM_SCALE_TOKENS if smoke else DEFAULT_BEAM_SCALE_TOKENS),
        name="scale_tokens",
        min_val=512,
    )
    eff_needles = require_positive_int(
        num_needles if num_needles is not None else (SMOKE_BEAM_NEEDLES if smoke else DEFAULT_BEAM_NEEDLES),
        name="num_needles",
        min_val=1,
        max_val=256,
    )
    eff_workflows = require_positive_int(
        num_workflows if num_workflows is not None else (SMOKE_STATE_WORKFLOWS if smoke else DEFAULT_STATE_WORKFLOWS),
        name="num_workflows",
        min_val=1,
        max_val=2000,
    )
    eff_timelines = require_positive_int(
        num_timelines if num_timelines is not None else (SMOKE_LIFEBENCH_TIMELINES if smoke else DEFAULT_LIFEBENCH_TIMELINES),
        name="num_timelines",
        min_val=1,
        max_val=500,
    )
    eff_contracts = require_positive_int(
        num_contracts if num_contracts is not None else (SMOKE_LEGALBENCH_CONTRACTS if smoke else DEFAULT_LEGALBENCH_CONTRACTS),
        name="num_contracts",
        min_val=1,
        max_val=500,
    )
    eff_chains = require_positive_int(
        num_chains if num_chains is not None else (SMOKE_BROWSECOMP_CHAINS if smoke else DEFAULT_BROWSECOMP_CHAINS),
        name="num_chains",
        min_val=1,
        max_val=500,
    )

    if pg_url_file is not None:
        _validate_disk_input_path(pg_url_file, label="pg_url_file")
    if pg_ca_cert is not None:
        _validate_disk_input_path(Path(pg_ca_cert), label="pg_ca_cert")

    # Fail-closed host resource + quiet-host gates BEFORE spawning any daemon.
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)

    loaded_dataset: dict[str, Any] | None = None
    dataset_name = f"synthetic_seed_0x{validated_seed:016x}"
    verified_sha256: str | None = None
    if dataset_path is not None:
        loaded_dataset, dataset_name, verified_sha256 = _load_verified_dataset(
            dataset_path, dataset_sha256
        )

    resolved_bin = common.resolve_binary(binary)
    scratch = common.ensure_scratch_dir(repo_root, "tier2-extended")

    suite_results: dict[str, dict[str, Any]] = {}
    pg_version: str | None = None

    for s_name in selected:
        match s_name:
            case "beam":
                res, pg_v = run_beam_eval(
                    binary=resolved_bin,
                    scratch=scratch,
                    backend=backend,
                    retrieval_mode=retrieval_mode,
                    scale_tokens=eff_scale_tokens,
                    num_needles=eff_needles,
                    seed=validated_seed,
                    dataset=loaded_dataset,
                    pg_url_file=pg_url_file,
                    pg_ca_cert=pg_ca_cert,
                )
            case "state_bench":
                res, pg_v = run_state_bench_eval(
                    binary=resolved_bin,
                    scratch=scratch,
                    backend=backend,
                    retrieval_mode=retrieval_mode,
                    num_workflows=eff_workflows,
                    seed=validated_seed,
                    dataset=loaded_dataset,
                    pg_url_file=pg_url_file,
                    pg_ca_cert=pg_ca_cert,
                )
            case "lifebench":
                res, pg_v = run_lifebench_eval(
                    binary=resolved_bin,
                    scratch=scratch,
                    backend=backend,
                    retrieval_mode=retrieval_mode,
                    num_timelines=eff_timelines,
                    seed=validated_seed,
                    dataset=loaded_dataset,
                    pg_url_file=pg_url_file,
                    pg_ca_cert=pg_ca_cert,
                )
            case "legalbench_rag":
                res, pg_v = run_legalbench_rag_eval(
                    binary=resolved_bin,
                    scratch=scratch,
                    backend=backend,
                    retrieval_mode=retrieval_mode,
                    num_contracts=eff_contracts,
                    seed=validated_seed,
                    dataset=loaded_dataset,
                    pg_url_file=pg_url_file,
                    pg_ca_cert=pg_ca_cert,
                )
            case "browsecomp_plus":
                res, pg_v = run_browsecomp_plus_eval(
                    binary=resolved_bin,
                    scratch=scratch,
                    backend=backend,
                    retrieval_mode=retrieval_mode,
                    num_chains=eff_chains,
                    seed=validated_seed,
                    dataset=loaded_dataset,
                    pg_url_file=pg_url_file,
                    pg_ca_cert=pg_ca_cert,
                )
            case _:  # pragma: no cover - guarded above
                raise common.BenchError(
                    common.ExitCode.USAGE_ERROR, f"unsupported suite: {s_name}"
                )
        if pg_v is not None:
            pg_version = pg_v
        suite_results[s_name] = res

    is_canonical = bool(quiet_gate["canonical_timing_valid"] and not smoke and not allow_busy)
    run_mode = (
        "smoke_non_canonical"
        if smoke
        else (
            "busy_host_override"
            if (allow_busy or not quiet_gate["canonical_timing_valid"])
            else "canonical_quiet_host"
        )
    )
    manifest = common.collect_manifest(
        repo_root,
        resolved_bin,
        backend=backend.value,
        tier=retrieval_mode.value,
        seed=validated_seed if dataset_path is None else None,
        pg_version=pg_version,
        quiet_gate=quiet_gate,
        resources=resources,
        extra={
            "dataset_name": dataset_name,
            "dataset_sha256": verified_sha256,
            "suites_executed": selected,
            "transport": "persistent_https_rest",
        },
    )
    return {
        "schema_version": common.SCHEMA_VERSION,
        "benchmark": BENCHMARK_ID,
        "canonical": is_canonical,
        "run_mode": run_mode,
        "scoring_mode": "deterministic_zero_llm_judge",
        "manifest": manifest,
        "config": {
            "suite": clean_suite,
            "backend": backend.value,
            "retrieval_mode": retrieval_mode.value,
            "smoke": bool(smoke),
            "allow_busy": bool(allow_busy),
            "seed": validated_seed,
            "scale_tokens": eff_scale_tokens,
            "num_needles": eff_needles,
            "num_workflows": eff_workflows,
            "num_timelines": eff_timelines,
            "num_contracts": eff_contracts,
            "num_chains": eff_chains,
        },
        "suites": suite_results,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Tier-2 Extended Benchmark Runner (BEAM, STATE-Bench, LifeBench, LegalBench-RAG, BrowseComp-Plus)."
    )
    parser.add_argument(
        "--suite",
        choices=("all", *ALL_TIER2_SUITES),
        default="all",
        help="Tier-2 suite to run ('all' or one of the 5 named suites).",
    )
    parser.add_argument(
        "--backend",
        choices=[b.value for b in common.BackendKind],
        default=common.BackendKind.SQLITE.value,
    )
    parser.add_argument(
        "--retrieval-mode",
        choices=[m.value for m in common.RetrievalMode],
        default=common.RetrievalMode.KEYWORD.value,
    )
    parser.add_argument("--binary", default=common.DEFAULT_BINARY_PATH)
    parser.add_argument("--repo-root", default=str(common.default_repo_root()))
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Quick non-canonical smoke preset (8K BEAM tokens, 12 workflows, etc.).",
    )
    parser.add_argument(
        "--allow-busy",
        action="store_true",
        help="Override quiet-host load1 < 2.0 gate (forces canonical: false).",
    )
    parser.add_argument(
        "--seed",
        default=hex(DEFAULT_TIER2_SEED),
        help="Pinned 64-bit integer seed (decimal or 0x hex).",
    )
    parser.add_argument("--scale-tokens", default=None, help="BEAM target token scale (default 100000; smoke 8000).")
    parser.add_argument("--num-needles", default=None, help="BEAM needle count.")
    parser.add_argument("--num-workflows", default=None, help="STATE-Bench workflow count (default 450; smoke 12).")
    parser.add_argument("--num-timelines", default=None, help="LifeBench timeline count.")
    parser.add_argument("--num-contracts", default=None, help="LegalBench-RAG contract count.")
    parser.add_argument("--num-chains", default=None, help="BrowseComp-Plus chain count.")
    parser.add_argument("--dataset", default=None, help="Optional external JSON dataset file (requires --dataset-sha256).")
    parser.add_argument("--dataset-sha256", default=None, help="Pinned 64-hex SHA-256 checksum for --dataset.")
    parser.add_argument("--pg-url-file", default=None, help="0600 file containing Postgres DSN URL.")
    parser.add_argument("--pg-ca-cert", default=None, help="Path to Postgres CA certificate.")
    parser.add_argument("--out", default=None, help="Disk-backed JSON output file path (non-/tmp, non-symlink).")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        # Validate --out BEFORE running any benchmark so /tmp or symlink outputs fail immediately.
        out_path: Path | None = None
        if args.out is not None:
            out_path = _validate_disk_output_path(Path(args.out), label="--out")

        report = run_tier2_extended(
            repo_root=Path(args.repo_root),
            binary=args.binary,
            suite=args.suite,
            backend=common.BackendKind(args.backend),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            smoke=bool(args.smoke),
            allow_busy=bool(args.allow_busy),
            seed=parse_seed_64(args.seed),
            scale_tokens=require_positive_int(args.scale_tokens, name="scale_tokens", min_val=512)
            if args.scale_tokens is not None
            else None,
            num_needles=require_positive_int(args.num_needles, name="num_needles", min_val=1, max_val=256)
            if args.num_needles is not None
            else None,
            num_workflows=require_positive_int(args.num_workflows, name="num_workflows", min_val=1, max_val=2000)
            if args.num_workflows is not None
            else None,
            num_timelines=require_positive_int(args.num_timelines, name="num_timelines", min_val=1, max_val=500)
            if args.num_timelines is not None
            else None,
            num_contracts=require_positive_int(args.num_contracts, name="num_contracts", min_val=1, max_val=500)
            if args.num_contracts is not None
            else None,
            num_chains=require_positive_int(args.num_chains, name="num_chains", min_val=1, max_val=500)
            if args.num_chains is not None
            else None,
            dataset_path=Path(args.dataset) if args.dataset else None,
            dataset_sha256=args.dataset_sha256,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if out_path is not None:
            written = _write_strict_json(Path(args.out), report, label="--out")
            print(
                f"eval_tier2_extended OK: wrote {written} "
                f"(suites={','.join(report['suites'].keys())}, canonical={report['canonical']})"
            )
        else:
            print(json.dumps(report, indent=2, sort_keys=False, allow_nan=False))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_tier2_extended: error: {exc.message}", file=sys.stderr)
        return int(exc.code)


if __name__ == "__main__":
    sys.exit(main())
