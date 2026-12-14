#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Mem0 Efficiency Evals for ai-memory v1.0.0 GA.

Measures end-to-end P50/P95/P99 store (`add`) and recall (`search`) latency,
QPS, Recall@1/5/10, peak daemon RSS, and average tokens injected per query
across configurable corpus scales (default: 1K, 10K, 50K, 100K memories) on
persistent `ai-memory serve` HTTP REST (SQLite WAL or PostgreSQL 19.0).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import time
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

BENCHMARK_ID = "mem0-efficiency"
DEFAULT_SCALES = (1000, 10000, 50000, 100000)
DEFAULT_QUERY_COUNT = 50
DEFAULT_ADD_SAMPLE_COUNT = 50
DEFAULT_BUDGET_TOKENS = 1024
DEFAULT_RECALL_LIMIT = 10
DEFAULT_CONCURRENCY = 1
MIN_SCALE = 1
MAX_SCALE = 200000
EFFICIENCY_SEED_SALT = "mem0-efficiency-v100"

DOMAINS = (
    "distributed_storage",
    "federation_tls",
    "query_planner",
    "incident_postmortem",
    "deployment_topology",
    "schema_migration",
    "attestation_policy",
    "capacity_forecast",
)
REGIONS = ("us-east-1", "eu-central-1", "ap-northeast-1", "us-west-2")
COMPONENTS = ("wal-engine", "hnsw-index", "age-graph", "sync-daemon", "audit-log", "reranker")


def parse_scales(raw: str) -> list[int]:
    """Parse comma-separated positive integer corpus scales (fail-closed)."""
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    if not parts:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "--scales must specify at least one integer scale"
        )
    scales: list[int] = []
    for part in parts:
        try:
            val = int(part)
        except ValueError as exc:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR, f"invalid scale value: {part!r}"
            ) from exc
        if val < MIN_SCALE or val > MAX_SCALE:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"scale {val} out of range {MIN_SCALE}..={MAX_SCALE}",
            )
        scales.append(val)
    return sorted(set(scales))


def generate_efficiency_corpus(
    scale: int, query_count: int, seed: int
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministically generate `scale` corpus records and `query_count` needle queries."""
    rng = common.make_rng(seed, f"{EFFICIENCY_SEED_SALT}:{scale}")
    actual_queries = min(query_count, scale)
    needle_indices = sorted(rng.sample(range(scale), actual_queries))
    needle_set = set(needle_indices)

    records: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    for idx in range(scale):
        domain = DOMAINS[idx % len(DOMAINS)]
        region = REGIONS[rng.randrange(len(REGIONS))]
        comp = COMPONENTS[rng.randrange(len(COMPONENTS))]
        code = f"EFF{scale:06d}K{idx:06d}"
        if idx in needle_set:
            codename = f"codename_{domain}_{idx:06d}_{rng.randrange(10000, 99999)}"
            title = f"Efficiency needle {code} {domain}"
            content = (
                f"Operational milestone {code} in {region} for {comp}: "
                f"codename {codename} recorded p99 latency target {10 + (idx % 90)}ms "
                f"under {domain} workload verification."
            )
            queries.append(
                {
                    "query": f"{codename} {domain} {comp} latency target",
                    "gold_tag": f"eff:{code}",
                }
            )
        else:
            title = f"Background telemetry {code} {domain}"
            content = (
                f"Routine telemetry sample {code} from {region} component {comp}: "
                f"checkpoint {rng.randrange(1000, 9999)} completed nominal {domain} sweep "
                f"with queue depth {rng.randrange(1, 64)}."
            )
        records.append(
            {
                "title": title,
                "content": content,
                "tags": [f"eff:{code}", f"domain:{domain}", f"scale:{scale}"],
                "priority": 5,
            }
        )
    return records, queries


def _measure_recall_batch(
    daemon: common.AiMemoryDaemon,
    queries: list[dict[str, Any]],
    *,
    namespace: str,
    limit: int,
    budget_tokens: int,
    concurrency: int,
) -> dict[str, Any]:
    """Run recall queries with 1 or N concurrent persistent HTTPS clients."""

    def _run_slice(slice_queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with daemon.client() as client:
            for item in slice_queries:
                t0 = time.perf_counter()
                resp = client.recall(
                    item["query"],
                    namespace=namespace,
                    limit=limit,
                    budget_tokens=budget_tokens,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                memories = common.extract_recalled_memories(resp)
                retrieved_tags: list[str] = []
                injected_text_parts: list[str] = []
                for mem in memories:
                    tag = common.extract_tag_value(mem, "eff:")
                    if tag:
                        retrieved_tags.append(f"eff:{tag}")
                    injected_text_parts.append(
                        f"{mem.get('title', '')}\n{mem.get('content', '')}"
                    )
                tok_count, tokenizer = common.estimate_tokens("\n".join(injected_text_parts))
                api_tokens = resp.get("tokens_used") if isinstance(resp, dict) else None
                out.append(
                    {
                        "latency_ms": elapsed_ms,
                        "gold": item["gold_tag"],
                        "retrieved": retrieved_tags,
                        "injected_tokens": tok_count,
                        "tokenizer": tokenizer,
                        "api_tokens_used": api_tokens if isinstance(api_tokens, int) else None,
                        "returned_count": len(memories),
                    }
                )
        return out

    workers = max(1, min(concurrency, len(queries)))
    t_wall_start = time.perf_counter()
    if workers == 1:
        samples = _run_slice(queries)
    else:
        buckets: list[list[dict[str, Any]]] = [[] for _ in range(workers)]
        for i, q in enumerate(queries):
            buckets[i % workers].append(q)
        samples = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_run_slice, bucket) for bucket in buckets if bucket]
            for fut in futs:
                samples.extend(fut.result())
    wall_secs = time.perf_counter() - t_wall_start

    latencies = [s["latency_ms"] for s in samples]
    r1 = sum(common.recall_hit_at_k(s["retrieved"], {s["gold"]}, 1) for s in samples) / len(samples)
    r5 = sum(common.recall_hit_at_k(s["retrieved"], {s["gold"]}, 5) for s in samples) / len(samples)
    r10 = sum(common.recall_hit_at_k(s["retrieved"], {s["gold"]}, 10) for s in samples) / len(
        samples
    )
    mrr = sum(common.mrr_score(s["retrieved"], {s["gold"]}) for s in samples) / len(samples)
    avg_tokens = sum(s["injected_tokens"] for s in samples) / len(samples)
    avg_returned = sum(s["returned_count"] for s in samples) / len(samples)
    tokenizer_name = samples[0]["tokenizer"] if samples else "unknown"

    summary = common.latency_summary(latencies)
    summary["wall_qps"] = round(len(samples) / wall_secs, 2) if wall_secs > 0 else 0.0
    return {
        "concurrency": workers,
        "budget_tokens": budget_tokens,
        "limit": limit,
        "tokenizer": tokenizer_name,
        "latency": summary,
        "avg_tokens_injected": round(avg_tokens, 2),
        "max_tokens_injected": max(s["injected_tokens"] for s in samples),
        "avg_memories_returned": round(avg_returned, 2),
        "recall_at_1": round(r1, 4),
        "recall_at_5": round(r5, 4),
        "recall_at_10": round(r10, 4),
        "mrr": round(mrr, 4),
    }


def run_efficiency_eval(
    *,
    repo_root: Path,
    binary: str,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    scales: list[int],
    query_count: int = DEFAULT_QUERY_COUNT,
    add_sample_count: int = DEFAULT_ADD_SAMPLE_COUNT,
    budget_tokens: int = DEFAULT_BUDGET_TOKENS,
    recall_limit: int = DEFAULT_RECALL_LIMIT,
    concurrency: int = DEFAULT_CONCURRENCY,
    seed: int = common.DEFAULT_SEED_64,
    allow_busy: bool = False,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Execute Mem0 Efficiency Evals across all requested corpus scales."""
    for name, val in (
        ("query_count", query_count),
        ("add_sample_count", add_sample_count),
        ("budget_tokens", budget_tokens),
        ("recall_limit", recall_limit),
        ("concurrency", concurrency),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"{name} must be a positive integer (>= 1), got {val!r}",
            )
    if not scales:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "scales must contain at least one positive integer",
        )
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)
    scratch = common.ensure_scratch_dir(repo_root, "efficiency")
    tier = retrieval_mode.config_tier()
    enable_reranker = retrieval_mode is common.RetrievalMode.HYBRID_RERANK

    scale_results: list[dict[str, Any]] = []
    pg_version: str | None = None

    for scale in scales:
        records, queries = generate_efficiency_corpus(scale, query_count, seed)
        namespace = f"eff_s{scale}"

        def _execute_on_daemon(daemon: common.AiMemoryDaemon) -> dict[str, Any]:
            add_latencies_ms: list[float] = []
            t_ingest_start = time.perf_counter()
            with daemon.client() as client:
                for rec in records:
                    t0 = time.perf_counter()
                    client.store(
                        title=rec["title"],
                        content=rec["content"],
                        namespace=namespace,
                        tags=rec["tags"],
                        priority=rec["priority"],
                    )
                    add_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

                # Post-scale steady-state add latency sample at full corpus size
                steady_add_ms: list[float] = []
                n_probe = min(add_sample_count, max(1, scale))
                for probe_idx in range(n_probe):
                    t0 = time.perf_counter()
                    client.store(
                        title=f"Steady add probe s{scale} #{probe_idx}",
                        content=f"Steady-state write probe {probe_idx} at corpus scale {scale}.",
                        namespace=namespace,
                        tags=[f"probe:{scale}:{probe_idx}"],
                        priority=5,
                    )
                    steady_add_ms.append((time.perf_counter() - t0) * 1000.0)
            ingest_wall_secs = time.perf_counter() - t_ingest_start

            recall_metrics = _measure_recall_batch(
                daemon,
                queries,
                namespace=namespace,
                limit=recall_limit,
                budget_tokens=budget_tokens,
                concurrency=concurrency,
            )
            rss_kib = daemon.rss_kib()
            return {
                "scale": scale,
                "ingest_wall_secs": round(ingest_wall_secs, 3),
                "ingest_add_latency": common.latency_summary(add_latencies_ms),
                "steady_state_add_latency": common.latency_summary(steady_add_ms),
                "recall": recall_metrics,
                "daemon_rss_mib": round(rss_kib / 1024.0, 2) if rss_kib is not None else None,
            }

        if backend is common.BackendKind.SQLITE:
            with common.EphemeralSqliteDb(scratch, f"eff-{scale}") as db_path:
                with common.AiMemoryDaemon(
                    binary=binary,
                    scratch_root=scratch,
                    tier=tier,
                    enable_reranker=enable_reranker,
                    db_path=db_path,
                ) as daemon:
                    scale_results.append(_execute_on_daemon(daemon))
        else:
            with common.EphemeralPostgresDb(
                pg_url_file=pg_url_file, pg_ca_cert=pg_ca_cert
            ) as pg_db:
                pg_version = pg_db.pg_version
                with common.AiMemoryDaemon(
                    binary=binary,
                    scratch_root=scratch,
                    tier=tier,
                    enable_reranker=enable_reranker,
                    store_url=pg_db.store_url,
                ) as daemon:
                    scale_results.append(_execute_on_daemon(daemon))

    manifest = common.collect_manifest(
        repo_root,
        binary,
        backend=backend.value,
        tier=retrieval_mode.value,
        seed=seed,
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
            "scales": scales,
            "query_count": query_count,
            "add_sample_count": add_sample_count,
            "budget_tokens": budget_tokens,
            "recall_limit": recall_limit,
            "concurrency": concurrency,
        },
        "scales": scale_results,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Mem0 Efficiency Evals (P50/P95/P99 latency + token budget) on ai-memory."
    )
    parser.add_argument("--binary", default=common.DEFAULT_BINARY_PATH)
    parser.add_argument(
        "--repo-root", default=str(common.default_repo_root())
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
    parser.add_argument(
        "--scales",
        default=",".join(str(s) for s in DEFAULT_SCALES),
        help="Comma-separated corpus sizes (default: 1000,10000,50000,100000).",
    )
    parser.add_argument("--queries", type=int, default=DEFAULT_QUERY_COUNT)
    parser.add_argument("--add-samples", type=int, default=DEFAULT_ADD_SAMPLE_COUNT)
    parser.add_argument("--budget-tokens", type=int, default=DEFAULT_BUDGET_TOKENS)
    parser.add_argument("--limit", type=int, default=DEFAULT_RECALL_LIMIT)
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    parser.add_argument("--seed", default=hex(common.DEFAULT_SEED_64))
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
        report = run_efficiency_eval(
            repo_root=Path(args.repo_root),
            binary=common.resolve_binary(args.binary),
            backend=common.BackendKind(args.backend),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            scales=parse_scales(args.scales),
            query_count=args.queries,
            add_sample_count=args.add_samples,
            budget_tokens=args.budget_tokens,
            recall_limit=args.limit,
            concurrency=args.concurrency,
            seed=common.parse_seed64(args.seed),
            allow_busy=args.allow_busy,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if args.output:
            out = common.write_json_report(Path(args.output), report)
            print(f"eval_efficiency OK: wrote {out}")
        else:
            print(json.dumps(report, indent=2))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_efficiency: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
