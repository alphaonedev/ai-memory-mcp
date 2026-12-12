#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""PrecisionMemBench (Hindsight-style, Strict Zero-LLM-Judge) for ai-memory v1.0.0 GA.

Evaluates exact belief-ID-set retrieval without any LLM generator or LLM judge.
Strictly penalizes noisy or adversarial distractor chunks via:
- Precision@1 / Precision@3 / Precision@5 / Precision@10
- Recall@1 / Recall@3 / Recall@5 / Recall@10
- Exact-Set F1 (both at |gold| cutoff and at k=5)
- Noise Rate & False-Positive Contamination Rate
- MRR & NDCG@10

Supports deterministic pinned-64-bit-seed corpus generation or an external
SHA-256-verified dataset JSON file.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

BENCHMARK_ID = "precision-mem-bench"
DEFAULT_PRECISION_SEED = 0x50_5245_4349_5349_01
DEFAULT_NUM_TOPICS = 40
DEFAULT_GOLD_PER_TOPIC = 2
DEFAULT_DISTRACTORS_PER_TOPIC = 6
DEFAULT_K_VALUES = (1, 3, 5, 10)
PRECISION_SEED_SALT = "precision-mem-bench-v100"

PROJECTS = (
    "aurora",
    "bastion",
    "cobalt",
    "drifter",
    "equinox",
    "falcon",
    "granite",
    "helios",
    "iridium",
    "juniper",
)
SUBSYSTEMS = (
    "raft-consensus",
    "tls-handshaker",
    "pgvector-index",
    "age-cypher",
    "wal-compactor",
    "rate-limiter",
    "audit-chain",
    "key-rotator",
)
ATTRIBUTES = (
    "quorum_threshold",
    "cipher_suite",
    "flush_interval_ms",
    "retention_days",
    "max_batch_rows",
    "retry_backoff_ms",
)


def generate_precision_dataset(
    *,
    num_topics: int = DEFAULT_NUM_TOPICS,
    gold_per_topic: int = DEFAULT_GOLD_PER_TOPIC,
    distractors_per_topic: int = DEFAULT_DISTRACTORS_PER_TOPIC,
    seed: int = DEFAULT_PRECISION_SEED,
) -> dict[str, Any]:
    """Generate a 100% deterministic PrecisionMemBench dataset with adversarial distractors."""
    if num_topics < 1 or gold_per_topic < 1 or distractors_per_topic < 0:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "num_topics >= 1, gold_per_topic >= 1, distractors_per_topic >= 0 required",
        )
    rng = common.make_rng(seed, f"{PRECISION_SEED_SALT}:{num_topics}:{gold_per_topic}")
    beliefs: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []

    for topic_idx in range(num_topics):
        proj = PROJECTS[topic_idx % len(PROJECTS)]
        sub = SUBSYSTEMS[(topic_idx // len(PROJECTS) + topic_idx) % len(SUBSYSTEMS)]
        attr = ATTRIBUTES[topic_idx % len(ATTRIBUTES)]
        anchor = f"PMB{topic_idx:04d}_{proj}_{sub}"
        gold_ids: list[str] = []
        distractor_ids: list[str] = []

        for g_idx in range(gold_per_topic):
            bid = f"belief-{topic_idx:04d}-g{g_idx}"
            gold_ids.append(bid)
            val = rng.randrange(100, 9999)
            beliefs.append(
                {
                    "belief_id": bid,
                    "title": f"Authoritative {anchor} {attr} spec #{g_idx}",
                    "content": (
                        f"Production specification for {anchor}: authoritative {attr} "
                        f"clause {g_idx} sets verified value {val} on {proj}/{sub}."
                    ),
                    "tags": [f"bid:{bid}", f"topic:{topic_idx}", "role:gold"],
                    "is_distractor": False,
                }
            )

        # Adversarial near-miss distractors share project + subsystem tokens but cover
        # unrelated deprecated notes / archival logs that must NOT pollute the exact set.
        for d_idx in range(distractors_per_topic):
            bid = f"belief-{topic_idx:04d}-d{d_idx}"
            distractor_ids.append(bid)
            other_attr = ATTRIBUTES[(topic_idx + d_idx + 1) % len(ATTRIBUTES)]
            beliefs.append(
                {
                    "belief_id": bid,
                    "title": f"Legacy chatter {proj} {sub} note #{d_idx}",
                    "content": (
                        f"Informal meeting note mentioning {proj} and {sub} regarding "
                        f"deprecated {other_attr} placeholder {rng.randrange(10, 99)}; "
                        f"unrelated to authoritative specification."
                    ),
                    "tags": [f"bid:{bid}", f"topic:{topic_idx}", "role:distractor"],
                    "is_distractor": True,
                }
            )

        queries.append(
            {
                "query_id": f"q-{topic_idx:04d}",
                "query": f"Authoritative {anchor} {attr} production specification",
                "gold_belief_ids": gold_ids,
                "distractor_belief_ids": distractor_ids,
            }
        )

    rng.shuffle(beliefs)
    return {
        "schema_version": common.SCHEMA_VERSION,
        "seed_u64": f"0x{seed:016x}",
        "beliefs": beliefs,
        "queries": queries,
    }


def load_verified_precision_dataset(
    dataset_path: Path, expected_sha256: str
) -> tuple[dict[str, Any], str]:
    """Verify SHA-256 checksum and load an external PrecisionMemBench JSON file."""
    digest = common.verify_dataset_sha256(dataset_path, expected_sha256)
    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "beliefs" not in data or "queries" not in data:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"invalid PrecisionMemBench dataset shape in {dataset_path}",
        )
    return data, digest


def grade_precision_predictions(
    predictions: list[dict[str, Any]], k_values: tuple[int, ...] = DEFAULT_K_VALUES
) -> dict[str, Any]:
    """Strictly grade exact belief-ID sets (zero LLM judge)."""
    if not predictions:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "cannot grade empty PrecisionMemBench predictions"
        )
    n = len(predictions)
    p_at_k: dict[str, float] = {}
    r_at_k: dict[str, float] = {}
    for k in k_values:
        p_sum = sum(
            common.precision_at_k(row["retrieved_ids"], set(row["gold_ids"]), k)
            for row in predictions
        )
        r_sum = sum(
            common.set_recall_at_k(row["retrieved_ids"], set(row["gold_ids"]), k)
            for row in predictions
        )
        p_at_k[f"P@{k}"] = round(p_sum / n, 4)
        r_at_k[f"R@{k}"] = round(r_sum / n, 4)

    exact_f1_at_gold_sum = 0.0
    exact_match_at_gold_sum = 0
    noise_at_gold_sum = 0.0
    exact_f1_at_5_sum = 0.0
    noise_at_5_sum = 0.0
    fp_contamination_at_5 = 0
    mrr_sum = 0.0
    ndcg10_sum = 0.0

    for row in predictions:
        retrieved = row["retrieved_ids"]
        gold = set(row["gold_ids"])
        distractors = set(row.get("distractor_ids", ()))
        gold_k = max(1, len(gold))

        m_gold = common.exact_set_metrics(retrieved, gold, cutoff=gold_k)
        exact_f1_at_gold_sum += m_gold["f1"]
        exact_match_at_gold_sum += 1 if m_gold["exact_match"] else 0
        noise_at_gold_sum += m_gold["noise_rate"]

        m_5 = common.exact_set_metrics(retrieved, gold, cutoff=5)
        exact_f1_at_5_sum += m_5["f1"]
        noise_at_5_sum += m_5["noise_rate"]

        top5 = set(common.dedup_preserve_order(retrieved)[:5])
        if distractors and bool(top5 & distractors):
            fp_contamination_at_5 += 1
        elif not distractors and bool(top5 - gold):
            fp_contamination_at_5 += 1

        mrr_sum += common.mrr_score(retrieved, gold)
        ndcg10_sum += common.ndcg_at_k(retrieved, gold, 10)

    return {
        "queries_evaluated": n,
        "precision_at_k": p_at_k,
        "recall_at_k": r_at_k,
        "exact_set_f1_at_gold_k": round(exact_f1_at_gold_sum / n, 4),
        "exact_set_match_rate_at_gold_k": round(exact_match_at_gold_sum / n, 4),
        "noise_rate_at_gold_k": round(noise_at_gold_sum / n, 4),
        "exact_set_f1_at_5": round(exact_f1_at_5_sum / n, 4),
        "noise_rate_at_5": round(noise_at_5_sum / n, 4),
        "fp_contamination_rate_at_5": round(fp_contamination_at_5 / n, 4),
        "mrr": round(mrr_sum / n, 4),
        "ndcg_at_10": round(ndcg10_sum / n, 4),
    }


def run_precision_mem_eval(
    *,
    repo_root: Path,
    binary: str,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    seed: int = DEFAULT_PRECISION_SEED,
    num_topics: int = DEFAULT_NUM_TOPICS,
    gold_per_topic: int = DEFAULT_GOLD_PER_TOPIC,
    distractors_per_topic: int = DEFAULT_DISTRACTORS_PER_TOPIC,
    dataset_path: Path | None = None,
    dataset_sha256: str | None = None,
    allow_busy: bool = False,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Execute PrecisionMemBench against live `ai-memory serve` HTTP REST."""
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)
    scratch = common.ensure_scratch_dir(repo_root, "precision-mem")
    tier = retrieval_mode.config_tier()
    enable_reranker = retrieval_mode is common.RetrievalMode.HYBRID_RERANK

    verified_sha256: str | None = None
    if dataset_path is not None:
        if not dataset_sha256:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "--dataset requires --dataset-sha256 for fail-closed provenance",
            )
        dataset, verified_sha256 = load_verified_precision_dataset(dataset_path, dataset_sha256)
        dataset_name = dataset_path.name
    else:
        dataset = generate_precision_dataset(
            num_topics=num_topics,
            gold_per_topic=gold_per_topic,
            distractors_per_topic=distractors_per_topic,
            seed=seed,
        )
        dataset_name = f"synthetic_seed_0x{seed:016x}"

    namespace = "precision_mem_v100"
    pg_version: str | None = None

    def _run_on_daemon(daemon: common.AiMemoryDaemon) -> tuple[dict[str, Any], dict[str, Any]]:
        predictions: list[dict[str, Any]] = []
        latencies_ms: list[float] = []
        max_k = max(DEFAULT_K_VALUES)

        with daemon.client() as client:
            for belief in dataset["beliefs"]:
                tags = list(belief.get("tags", []))
                bid_tag = f"bid:{belief['belief_id']}"
                if bid_tag not in tags:
                    tags.append(bid_tag)
                client.store(
                    title=belief["title"],
                    content=belief["content"],
                    namespace=namespace,
                    tags=tags,
                    priority=5,
                )

            for q in dataset["queries"]:
                t0 = time.perf_counter()
                resp = client.recall(q["query"], namespace=namespace, limit=max_k)
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                memories = common.extract_recalled_memories(resp)
                retrieved_ids: list[str] = []
                for mem in memories:
                    bid = common.extract_tag_value(mem, "bid:")
                    if bid:
                        retrieved_ids.append(bid)
                predictions.append(
                    {
                        "query_id": q["query_id"],
                        "retrieved_ids": retrieved_ids,
                        "gold_ids": q["gold_belief_ids"],
                        "distractor_ids": q.get("distractor_belief_ids", []),
                    }
                )
        return grade_precision_predictions(predictions), common.latency_summary(latencies_ms)

    if backend is common.BackendKind.SQLITE:
        with common.EphemeralSqliteDb(scratch, "precision") as db_path:
            with common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                db_path=db_path,
            ) as daemon:
                metrics, latency = _run_on_daemon(daemon)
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
                metrics, latency = _run_on_daemon(daemon)

    manifest = common.collect_manifest(
        repo_root,
        binary,
        backend=backend.value,
        tier=retrieval_mode.value,
        seed=seed if dataset_path is None else None,
        pg_version=pg_version,
        quiet_gate=quiet_gate,
        resources=resources,
        extra={
            "dataset_name": dataset_name,
            "dataset_sha256": verified_sha256,
            "corpus_beliefs": len(dataset["beliefs"]),
        },
    )
    return {
        "benchmark": BENCHMARK_ID,
        "canonical": bool(quiet_gate["canonical_timing_valid"]),
        "scoring_mode": "deterministic_zero_llm_judge_exact_belief_id_set",
        "manifest": manifest,
        "metrics": metrics,
        "recall_latency": latency,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run PrecisionMemBench (strict zero-LLM-judge exact belief-ID grading)."
    )
    parser.add_argument("--binary", default=common.DEFAULT_BINARY_PATH)
    parser.add_argument("--repo-root", default=str(common.default_repo_root()))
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
    parser.add_argument("--seed", default=hex(DEFAULT_PRECISION_SEED))
    parser.add_argument("--num-topics", type=int, default=DEFAULT_NUM_TOPICS)
    parser.add_argument("--gold-per-topic", type=int, default=DEFAULT_GOLD_PER_TOPIC)
    parser.add_argument("--distractors-per-topic", type=int, default=DEFAULT_DISTRACTORS_PER_TOPIC)
    parser.add_argument("--dataset", default=None)
    parser.add_argument("--dataset-sha256", default=None)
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
        report = run_precision_mem_eval(
            repo_root=Path(args.repo_root),
            binary=common.resolve_binary(args.binary),
            backend=common.BackendKind(args.backend),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            seed=common.parse_seed64(args.seed),
            num_topics=args.num_topics,
            gold_per_topic=args.gold_per_topic,
            distractors_per_topic=args.distractors_per_topic,
            dataset_path=Path(args.dataset) if args.dataset else None,
            dataset_sha256=args.dataset_sha256,
            allow_busy=args.allow_busy,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if args.output:
            out = common.write_json_report(Path(args.output), report)
            print(f"eval_precision_mem OK: wrote {out}")
        else:
            print(json.dumps(report, indent=2))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_precision_mem: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
