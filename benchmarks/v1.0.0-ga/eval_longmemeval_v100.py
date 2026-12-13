#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""LongMemEval-S (500q) Dual-Backend HTTP REST Adapter for ai-memory v1.0.0 GA.

Upgrades `benchmarks/longmemeval/harness.py` to binary-faithful persistent
`ai-memory serve` HTTP REST across both:
- SQLite (WAL)
- Enterprise Federation PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7

Supports `keyword`, `semantic`, and `hybrid+rerank` retrieval modes.
Track A (deterministic, zero LLM judge) grades exact gold-session `R@1`,
`R@5`, `R@10`, `R@20`, `MRR`, and `NDCG@10` overall and per LongMemEval
question category (`single-session-user`, `single-session-assistant`,
`single-session-preference`, `multi-session`, `temporal-reasoning`,
`knowledge-update`, `abstention`).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

BENCHMARK_ID = "longmemeval-s-v100"
DEFAULT_LONGMEMEVAL_SEED = 0x4C_4D45_5631_3030_53
DEFAULT_K_VALUES = (1, 5, 10, 20)
DEFAULT_SYNTHETIC_QUESTIONS = 12
MAX_SESSION_CONTENT_CHARS = 65000
LONGMEMEVAL_SEED_SALT = "longmemeval-s-v100"

SYNTHETIC_CATEGORIES = (
    "single-session-user",
    "single-session-assistant",
    "single-session-preference",
    "multi-session",
    "temporal-reasoning",
    "knowledge-update",
)


def generate_synthetic_longmemeval(
    *, num_questions: int = DEFAULT_SYNTHETIC_QUESTIONS, seed: int = DEFAULT_LONGMEMEVAL_SEED
) -> list[dict[str, Any]]:
    """Generate a deterministic LongMemEval-S schema fixture for offline/smoke verification."""
    if num_questions < 1:
        raise common.BenchError(common.ExitCode.USAGE_ERROR, "num_questions must be >= 1")
    rng = common.make_rng(seed, f"{LONGMEMEVAL_SEED_SALT}:{num_questions}")
    instances: list[dict[str, Any]] = []

    for q_idx in range(num_questions):
        qtype = SYNTHETIC_CATEGORIES[q_idx % len(SYNTHETIC_CATEGORIES)]
        qid = f"syn_lme_{q_idx:04d}"
        anchor = f"LME{q_idx:04d}_{rng.randrange(10000, 99999)}"
        gold_sid = f"sess_{q_idx:04d}_gold"
        haystack_sessions: list[list[dict[str, str]]] = []
        haystack_sids: list[str] = []

        for d_idx in range(5):
            sid = f"sess_{q_idx:04d}_bg_{d_idx}"
            haystack_sids.append(sid)
            haystack_sessions.append(
                [
                    {
                        "role": "user",
                        "content": (
                            f"Background conversation #{d_idx} about general weekly errands "
                            f"and travel itinerary code BG{rng.randrange(100, 999)}."
                        ),
                    },
                    {
                        "role": "assistant",
                        "content": f"Noted routine background item #{d_idx} for your planner.",
                    },
                ]
            )

        insert_pos = rng.randrange(len(haystack_sessions) + 1)
        haystack_sids.insert(insert_pos, gold_sid)
        haystack_sessions.insert(
            insert_pos,
            [
                {
                    "role": "user",
                    "content": (
                        f"Important {qtype} milestone {anchor}: our release artifact "
                        f"target checksum pin is VERIFIED_{anchor}."
                    ),
                },
                {
                    "role": "assistant",
                    "content": f"Recorded {qtype} pin VERIFIED_{anchor} for session {gold_sid}.",
                },
            ],
        )

        instances.append(
            {
                "question_id": qid,
                "question_type": qtype,
                "question": f"What is the {qtype} milestone {anchor} release checksum pin?",
                "haystack_session_ids": haystack_sids,
                "haystack_sessions": haystack_sessions,
                "answer_session_ids": [gold_sid],
            }
        )
    return instances


def load_verified_longmemeval(
    dataset_path: Path, expected_sha256: str, *, max_questions: int | None = None
) -> tuple[list[dict[str, Any]], str]:
    """Verify SHA-256 and load LongMemEval-S JSON array."""
    digest = common.verify_dataset_sha256(dataset_path, expected_sha256)
    data = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or not data:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"LongMemEval dataset must be a non-empty JSON list: {dataset_path}",
        )
    if max_questions is not None:
        if max_questions < 1:
            raise common.BenchError(common.ExitCode.USAGE_ERROR, "--max-questions must be >= 1")
        data = data[:max_questions]
    return data, digest


def normalize_lme_category(question_type: str) -> str:
    """Group LongMemEval question_type, routing `_abs` suffixes to `abstention`."""
    if question_type.endswith("_abs"):
        return "abstention"
    return question_type


def grade_longmemeval_rows(
    rows: list[dict[str, Any]], k_values: tuple[int, ...] = DEFAULT_K_VALUES
) -> dict[str, Any]:
    """Compute Track-A zero-LLM-judge Recall@K, MRR, and NDCG@10 overall and by category."""
    if not rows:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "cannot grade empty LongMemEval rows"
        )
    by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_cat[row["category"]].append(row)

    def _summarize(subset: list[dict[str, Any]]) -> dict[str, Any]:
        n = len(subset)
        r_at_k = {
            f"R@{k}": round(
                sum(
                    common.recall_hit_at_k(r["retrieved_sids"], set(r["gold_sids"]), k)
                    for r in subset
                )
                / n,
                4,
            )
            for k in k_values
        }
        mrr = round(
            sum(common.mrr_score(r["retrieved_sids"], set(r["gold_sids"])) for r in subset) / n,
            4,
        )
        ndcg10 = round(
            sum(common.ndcg_at_k(r["retrieved_sids"], set(r["gold_sids"]), 10) for r in subset)
            / n,
            4,
        )
        return {"questions": n, "recall_at_k": r_at_k, "mrr": mrr, "ndcg_at_10": ndcg10}

    return {
        "overall": _summarize(rows),
        "by_category": {cat: _summarize(subset) for cat, subset in sorted(by_cat.items())},
    }


def _ingest_instance_http(
    client: common.AiMemoryHttpClient,
    instance: dict[str, Any],
    *,
    namespace: str,
    per_turn: bool,
) -> None:
    """Ingest all haystack sessions of one LongMemEval question via persistent HTTP REST."""
    sessions = instance["haystack_sessions"]
    session_ids = instance["haystack_session_ids"]

    for s_idx, (session, sid) in enumerate(zip(sessions, session_ids)):
        sid_str = str(sid)
        if per_turn:
            for t_idx, turn in enumerate(session):
                role = str(turn.get("role", "unknown"))
                content = str(turn.get("content", "")).strip()
                if not content:
                    continue
                if len(content) > MAX_SESSION_CONTENT_CHARS:
                    content = content[:MAX_SESSION_CONTENT_CHARS]
                title = f"{sid_str} t{t_idx}: {content[:80]}"
                client.store(
                    title=title,
                    content=f"[{role}]: {content}",
                    namespace=namespace,
                    tags=[f"sid:{sid_str}"],
                    priority=5,
                )
        else:
            lines = [
                f"[{turn.get('role', 'unknown')}]: {turn.get('content', '')}" for turn in session
            ]
            full_content = "\n".join(lines)[:MAX_SESSION_CONTENT_CHARS]
            title = f"Session {sid_str} #{s_idx}"
            for turn in session:
                if turn.get("role") == "user" and str(turn.get("content", "")).strip():
                    title = f"{sid_str}: {str(turn['content']).strip()[:80]}"
                    break
            client.store(
                title=title,
                content=full_content,
                namespace=namespace,
                tags=[f"sid:{sid_str}"],
                priority=5,
            )


def run_longmemeval_v100(
    *,
    repo_root: Path,
    binary: str,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    dataset_path: Path | None = None,
    dataset_sha256: str | None = None,
    max_questions: int | None = None,
    per_turn: bool = False,
    synthetic_questions: int = DEFAULT_SYNTHETIC_QUESTIONS,
    seed: int = DEFAULT_LONGMEMEVAL_SEED,
    allow_busy: bool = False,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Run LongMemEval-S Track A over persistent HTTPS `ai-memory serve`."""
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)
    scratch = common.ensure_scratch_dir(repo_root, "longmemeval")
    tier = retrieval_mode.config_tier()
    enable_reranker = retrieval_mode is common.RetrievalMode.HYBRID_RERANK

    verified_sha256: str | None = None
    if dataset_path is not None:
        if not dataset_sha256:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "--dataset requires --dataset-sha256 for fail-closed provenance",
            )
        dataset, verified_sha256 = load_verified_longmemeval(
            dataset_path, dataset_sha256, max_questions=max_questions
        )
        dataset_name = dataset_path.name
    else:
        dataset = generate_synthetic_longmemeval(
            num_questions=synthetic_questions, seed=seed
        )
        dataset_name = f"synthetic_seed_0x{seed:016x}"

    pg_version: str | None = None
    max_k = max(DEFAULT_K_VALUES)

    def _run_on_daemon(
        daemon: common.AiMemoryDaemon,
    ) -> tuple[dict[str, Any], dict[str, Any], float]:
        eval_rows: list[dict[str, Any]] = []
        latencies_ms: list[float] = []
        t_wall_start = time.perf_counter()

        with daemon.client() as client:
            for idx, instance in enumerate(dataset):
                qid = str(instance["question_id"])
                ns = f"lme_{idx:04d}_{qid}"[:60]
                _ingest_instance_http(client, instance, namespace=ns, per_turn=per_turn)

                t0 = time.perf_counter()
                resp = client.recall(
                    str(instance["question"]), namespace=ns, limit=max_k
                )
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)

                memories = common.extract_recalled_memories(resp)
                recalled_sids: list[str] = []
                for mem in memories:
                    sid = common.extract_tag_value(mem, "sid:")
                    if sid:
                        recalled_sids.append(sid)

                eval_rows.append(
                    {
                        "question_id": qid,
                        "category": normalize_lme_category(str(instance["question_type"])),
                        "retrieved_sids": recalled_sids,
                        "gold_sids": [str(s) for s in instance["answer_session_ids"]],
                    }
                )

        wall_secs = time.perf_counter() - t_wall_start
        return grade_longmemeval_rows(eval_rows), common.latency_summary(latencies_ms), wall_secs

    if backend is common.BackendKind.SQLITE:
        with common.EphemeralSqliteDb(scratch, "longmemeval") as db_path:
            with common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                db_path=db_path,
            ) as daemon:
                metrics, latency, wall_secs = _run_on_daemon(daemon)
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
                metrics, latency, wall_secs = _run_on_daemon(daemon)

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
            "per_turn": per_turn,
            "transport": "persistent_https_rest",
        },
    )
    return {
        "benchmark": BENCHMARK_ID,
        "canonical": bool(quiet_gate["canonical_timing_valid"]),
        "scoring_mode": "track_a_deterministic_zero_llm_judge",
        "manifest": manifest,
        "track_a_retrieval": metrics,
        "track_b_llm_qa": None,
        "recall_latency": latency,
        "end_to_end_wall_secs": round(wall_secs, 3),
        "end_to_end_qps": round(len(dataset) / wall_secs, 2) if wall_secs > 0 else 0.0,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run LongMemEval-S v1.0.0 GA dual-backend HTTPS REST adapter."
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
    parser.add_argument("--dataset", default=None)
    parser.add_argument("--dataset-sha256", default=None)
    parser.add_argument("--max-questions", type=int, default=None)
    parser.add_argument("--per-turn", action="store_true")
    parser.add_argument("--synthetic-questions", type=int, default=DEFAULT_SYNTHETIC_QUESTIONS)
    parser.add_argument("--seed", default=hex(DEFAULT_LONGMEMEVAL_SEED))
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
        report = run_longmemeval_v100(
            repo_root=Path(args.repo_root),
            binary=common.resolve_binary(args.binary),
            backend=common.BackendKind(args.backend),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            dataset_path=Path(args.dataset) if args.dataset else None,
            dataset_sha256=args.dataset_sha256,
            max_questions=args.max_questions,
            per_turn=args.per_turn,
            synthetic_questions=args.synthetic_questions,
            seed=common.parse_seed64(args.seed),
            allow_busy=args.allow_busy,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if args.output:
            out = common.write_json_report(Path(args.output), report)
            print(f"eval_longmemeval_v100 OK: wrote {out}")
        else:
            print(json.dumps(report, indent=2))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_longmemeval_v100: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
