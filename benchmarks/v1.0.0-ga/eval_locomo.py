#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""LoCoMo (#8461) Benchmark Adapter for ai-memory v1.0.0 GA.

Evaluates multi-session conversational recall across LoCoMo categories:
- `single_hop`: direct turn/session retrieval (`POST /api/v1/recall`)
- `multi_hop`: cross-session chained retrieval exercising KG links
  (`POST /api/v1/links`, `POST /api/v1/kg/query`, `POST /api/v1/kg/find_paths`)
- `temporal_ordering`: chronological sequence retrieval exercising
  `GET /api/v1/kg/timeline`
- `open_domain` / `adversarial`

Strict `#8461` separation rule: deterministic retrieval metrics (`R@1/5/10/20`,
`MRR`, `NDCG@10`, `kg_path_hit_rate`, `temporal_order_accuracy`) are computed
with ZERO LLM judge and kept strictly separate from `qa_metrics` (which stays
`null` unless an optional external QA track is explicitly run).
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

BENCHMARK_ID = "locomo-8461"
DEFAULT_LOCOMO_SEED = 0x4C_4F43_4F4D_4F01
DEFAULT_K_VALUES = (1, 5, 10, 20)
DEFAULT_SYNTHETIC_DIALOGUES = 8
LOCOMO_SEED_SALT = "locomo-8461-v100"

LOCOMO_CATEGORY_MAP: dict[int | str, str] = {
    1: "single_hop",
    2: "temporal_ordering",
    3: "multi_hop",
    4: "open_domain",
    5: "adversarial",
    "1": "single_hop",
    "2": "temporal_ordering",
    "3": "multi_hop",
    "4": "open_domain",
    "5": "adversarial",
    "single_hop": "single_hop",
    "temporal": "temporal_ordering",
    "temporal_ordering": "temporal_ordering",
    "multi_hop": "multi_hop",
    "open_domain": "open_domain",
    "adversarial": "adversarial",
}


def normalize_locomo_category(raw: int | str) -> str:
    """Normalize numeric or string LoCoMo category into canonical bucket name."""
    if raw in LOCOMO_CATEGORY_MAP:
        return LOCOMO_CATEGORY_MAP[raw]
    key = str(raw).strip().lower().replace("-", "_").replace(" ", "_")
    return LOCOMO_CATEGORY_MAP.get(key, "other")


def generate_synthetic_locomo_dataset(
    *, num_dialogues: int = DEFAULT_SYNTHETIC_DIALOGUES, seed: int = DEFAULT_LOCOMO_SEED
) -> list[dict[str, Any]]:
    """Generate a deterministic LoCoMo-schema dataset exercising all reasoning legs."""
    if num_dialogues < 1:
        raise common.BenchError(common.ExitCode.USAGE_ERROR, "num_dialogues must be >= 1")
    rng = common.make_rng(seed, f"{LOCOMO_SEED_SALT}:{num_dialogues}")
    cities = ("Kyoto", "Zurich", "Lisbon", "Montreal", "Oslo", "Reykjavik", "Vienna", "Bergen")
    artifacts = ("astrolabe", "chronometer", "sextant", "barometer", "compass", "theodolite")

    dialogues: list[dict[str, Any]] = []
    for d_idx in range(num_dialogues):
        did = f"locomo_dlg_{d_idx:03d}"
        city = cities[d_idx % len(cities)]
        artifact = artifacts[d_idx % len(artifacts)]
        tag_code = f"LCM{d_idx:03d}_{rng.randrange(1000, 9999)}"
        s1_id = f"{did}_s1"
        s2_id = f"{did}_s2"
        s3_id = f"{did}_s3"
        s4_id = f"{did}_s4"

        turns = [
            {
                "dia_id": f"{s1_id}:1",
                "session_id": s1_id,
                "timestamp": f"2026-01-{10 + d_idx:02d}T09:00:00Z",
                "speaker": "Alice",
                "text": (
                    f"In January I acquired the brass {artifact} ({tag_code}) at the "
                    f"{city} estate auction."
                ),
            },
            {
                "dia_id": f"{s2_id}:1",
                "session_id": s2_id,
                "timestamp": f"2026-03-{10 + d_idx:02d}T14:30:00Z",
                "speaker": "Alice",
                "text": (
                    f"In March I sent the {tag_code} {artifact} to restorer Dr. Vane "
                    f"in workshop North-{d_idx} for gear calibration."
                ),
            },
            {
                "dia_id": f"{s3_id}:1",
                "session_id": s3_id,
                "timestamp": f"2026-06-{10 + d_idx:02d}T18:15:00Z",
                "speaker": "Alice",
                "text": (
                    f"In June Dr. Vane shipped the calibrated {tag_code} instrument "
                    f"to the Maritime Museum vault B-{d_idx}."
                ),
            },
            {
                "dia_id": f"{s4_id}:1",
                "session_id": s4_id,
                "timestamp": f"2026-07-{10 + d_idx:02d}T11:00:00Z",
                "speaker": "Bob",
                "text": (
                    f"Completely unrelated lunch conversation about sourdough bread "
                    f"recipe #{rng.randrange(100, 999)}."
                ),
            },
        ]

        qa_items = [
            {
                "question_id": f"{did}_q_single",
                "category": "single_hop",
                "question": f"Where did Alice acquire the brass {artifact} {tag_code}?",
                "evidence": [f"{s1_id}:1"],
                "expected_hops": [f"{s1_id}:1"],
            },
            {
                "question_id": f"{did}_q_multihop",
                "category": "multi_hop",
                "question": (
                    f"Trace the {tag_code} {artifact} from the {city} auction "
                    f"through Dr. Vane to the Maritime Museum vault."
                ),
                "evidence": [f"{s1_id}:1", f"{s2_id}:1", f"{s3_id}:1"],
                "hop_source": f"{s1_id}:1",
                "hop_target": f"{s3_id}:1",
            },
            {
                "question_id": f"{did}_q_temporal",
                "category": "temporal_ordering",
                "question": (
                    f"In what chronological order did {tag_code} move from {city} "
                    f"to Dr. Vane and the Maritime Museum?"
                ),
                "evidence": [f"{s1_id}:1", f"{s2_id}:1", f"{s3_id}:1"],
                "chronological_source": f"{s1_id}:1",
                "expected_order": [f"{s2_id}:1", f"{s3_id}:1"],
            },
        ]
        dialogues.append(
            {
                "sample_id": did,
                "turns": turns,
                "links": [
                    (f"{s1_id}:1", f"{s2_id}:1", "related_to"),
                    (f"{s2_id}:1", f"{s3_id}:1", "related_to"),
                    (f"{s1_id}:1", f"{s3_id}:1", "related_to"),
                ],
                "qa": qa_items,
            }
        )
    return dialogues


def _normalize_official_locomo(raw_data: Any) -> list[dict[str, Any]]:
    """Normalize official LoCoMo JSON format into the adapter's canonical turn/qa structure."""
    if not isinstance(raw_data, list):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "LoCoMo dataset root must be a JSON array"
        )
    if raw_data and "turns" in raw_data[0]:
        return raw_data

    normalized: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_data):
        if not isinstance(entry, dict):
            continue
        did = str(entry.get("sample_id") or f"locomo_{idx:03d}")
        conv = entry.get("conversation", {})
        turns: list[dict[str, Any]] = []
        if isinstance(conv, dict):
            session_nums = sorted(
                int(k.split("_")[1])
                for k in conv.keys()
                if k.startswith("session_") and k.split("_")[1].isdigit()
            )
            for snum in session_nums:
                skey = f"session_{snum}"
                dt_str = str(conv.get(f"{skey}_date_time", ""))
                for turn in conv.get(skey, []):
                    if not isinstance(turn, dict):
                        continue
                    dia_id = str(turn.get("dia_id") or f"{skey}:{len(turns)}")
                    turns.append(
                        {
                            "dia_id": dia_id,
                            "session_id": skey,
                            "timestamp": dt_str,
                            "speaker": str(turn.get("speaker", "unknown")),
                            "text": str(turn.get("text", "")),
                        }
                    )
        qa_list: list[dict[str, Any]] = []
        for q_idx, q in enumerate(entry.get("qa", [])):
            if not isinstance(q, dict):
                continue
            ev = q.get("evidence", [])
            ev_ids = [str(e) for e in ev] if isinstance(ev, list) else []
            qa_list.append(
                {
                    "question_id": f"{did}_q{q_idx}",
                    "category": normalize_locomo_category(q.get("category", "other")),
                    "question": str(q.get("question", "")),
                    "evidence": ev_ids,
                }
            )
        normalized.append({"sample_id": did, "turns": turns, "links": [], "qa": qa_list})
    return normalized


def grade_locomo_retrieval(
    rows: list[dict[str, Any]], k_values: tuple[int, ...] = DEFAULT_K_VALUES
) -> dict[str, Any]:
    """Compute strictly deterministic retrieval metrics (separate from QA)."""
    if not rows:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "cannot grade empty LoCoMo retrieval rows"
        )
    by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_cat[row["category"]].append(row)

    def _summarize(subset: list[dict[str, Any]]) -> dict[str, Any]:
        n = len(subset)
        r_hit: dict[str, float] = {}
        r_full: dict[str, float] = {}
        for k in k_values:
            r_hit[f"R@{k}"] = round(
                sum(
                    common.recall_hit_at_k(r["retrieved_ids"], set(r["gold_ids"]), k)
                    for r in subset
                )
                / n,
                4,
            )
            r_full[f"FullSetR@{k}"] = round(
                sum(
                    common.set_recall_at_k(r["retrieved_ids"], set(r["gold_ids"]), k)
                    for r in subset
                )
                / n,
                4,
            )
        mrr = round(
            sum(common.mrr_score(r["retrieved_ids"], set(r["gold_ids"])) for r in subset) / n,
            4,
        )
        ndcg10 = round(
            sum(common.ndcg_at_k(r["retrieved_ids"], set(r["gold_ids"]), 10) for r in subset)
            / n,
            4,
        )
        return {
            "questions": n,
            "recall_hit_at_k": r_hit,
            "recall_full_set_at_k": r_full,
            "mrr": mrr,
            "ndcg_at_10": ndcg10,
        }

    kg_checked = [r for r in rows if r.get("kg_path_found") is not None]
    temp_checked = [r for r in rows if r.get("temporal_order_ok") is not None]

    return {
        "overall": _summarize(rows),
        "by_category": {cat: _summarize(subset) for cat, subset in sorted(by_cat.items())},
        "kg_multi_hop": {
            "checked": len(kg_checked),
            "path_hit_rate": (
                round(sum(1 for r in kg_checked if r["kg_path_found"]) / len(kg_checked), 4)
                if kg_checked
                else None
            ),
        },
        "temporal_timeline": {
            "checked": len(temp_checked),
            "order_accuracy": (
                round(
                    sum(1 for r in temp_checked if r["temporal_order_ok"]) / len(temp_checked),
                    4,
                )
                if temp_checked
                else None
            ),
        },
    }


def run_locomo_eval(
    *,
    repo_root: Path,
    binary: str,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    dataset_path: Path | None = None,
    dataset_sha256: str | None = None,
    synthetic_dialogues: int = DEFAULT_SYNTHETIC_DIALOGUES,
    seed: int = DEFAULT_LOCOMO_SEED,
    allow_busy: bool = False,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Execute LoCoMo (#8461) retrieval evaluation against live `ai-memory serve`."""
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)
    scratch = common.ensure_scratch_dir(repo_root, "locomo")
    tier = retrieval_mode.config_tier()
    enable_reranker = retrieval_mode is common.RetrievalMode.HYBRID_RERANK

    verified_sha256: str | None = None
    if dataset_path is not None:
        if not dataset_sha256:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "--dataset requires --dataset-sha256 for fail-closed provenance",
            )
        verified_sha256 = common.verify_dataset_sha256(dataset_path, dataset_sha256)
        raw = json.loads(dataset_path.read_text(encoding="utf-8"))
        dialogues = _normalize_official_locomo(raw)
        dataset_name = dataset_path.name
    else:
        dialogues = generate_synthetic_locomo_dataset(
            num_dialogues=synthetic_dialogues, seed=seed
        )
        dataset_name = f"synthetic_seed_0x{seed:016x}"

    pg_version: str | None = None
    max_k = max(DEFAULT_K_VALUES)

    def _run_on_daemon(daemon: common.AiMemoryDaemon) -> tuple[dict[str, Any], dict[str, Any]]:
        eval_rows: list[dict[str, Any]] = []
        latencies_ms: list[float] = []

        with daemon.client() as client:
            for dlg in dialogues:
                ns = f"locomo_{dlg['sample_id']}"
                dia_to_mem_id: dict[str, str] = {}
                mem_to_dia_id: dict[str, str] = {}

                for turn in dlg["turns"]:
                    dia_id = str(turn["dia_id"])
                    ts_prefix = f"[{turn['timestamp']}] " if turn.get("timestamp") else ""
                    content = f"{ts_prefix}{turn['speaker']}: {turn['text']}"
                    resp = client.store(
                        title=f"{dlg['sample_id']} {dia_id}",
                        content=content,
                        namespace=ns,
                        tags=[f"dia:{dia_id}", f"sid:{turn.get('session_id', '')}"],
                        priority=5,
                    )
                    mem_id = str(resp["id"])
                    dia_to_mem_id[dia_id] = mem_id
                    mem_to_dia_id[mem_id] = dia_id

                # Wire explicit KG temporal/causal links in chronological order
                for link_spec in dlg.get("links", []):
                    src_dia, tgt_dia, rel = link_spec[:3]
                    if src_dia in dia_to_mem_id and tgt_dia in dia_to_mem_id:
                        client.link(
                            dia_to_mem_id[src_dia],
                            dia_to_mem_id[tgt_dia],
                            relation=rel,
                        )

                for qa in dlg["qa"]:
                    t0 = time.perf_counter()
                    resp = client.recall(qa["question"], namespace=ns, limit=max_k)
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    memories = common.extract_recalled_memories(resp)
                    retrieved_dias: list[str] = []
                    for mem in memories:
                        dia = common.extract_tag_value(mem, "dia:")
                        if dia:
                            retrieved_dias.append(dia)

                    kg_path_found: bool | None = None
                    if qa.get("hop_source") and qa.get("hop_target"):
                        s_id = dia_to_mem_id.get(qa["hop_source"])
                        t_id = dia_to_mem_id.get(qa["hop_target"])
                        if s_id and t_id:
                            fp = client.find_paths(s_id, t_id, max_depth=4, max_results=5)
                            paths = fp.get("paths", []) if isinstance(fp, dict) else []
                            kg_path_found = bool(paths)
                            # Augment multi-hop recall diagnostic check via kg_query
                            client.kg_query(s_id, max_depth=3, namespace=ns, limit=10)

                    temporal_order_ok: bool | None = None
                    if qa.get("chronological_source") and qa.get("expected_order"):
                        s_id = dia_to_mem_id.get(qa["chronological_source"])
                        if s_id:
                            tl = client.kg_timeline(s_id, limit=20)
                            entries = []
                            if isinstance(tl, dict):
                                entries = (
                                    tl.get("events")
                                    or tl.get("timeline")
                                    or tl.get("links")
                                    or tl.get("edges")
                                    or []
                                )
                            elif isinstance(tl, list):
                                entries = tl
                            observed_targets: list[str] = []
                            for edge in entries:
                                if not isinstance(edge, dict):
                                    continue
                                tid = edge.get("target_id") or edge.get("to_id")
                                if isinstance(tid, str) and tid in mem_to_dia_id:
                                    observed_targets.append(mem_to_dia_id[tid])
                            expected = list(qa["expected_order"])
                            # Verify expected sequence appears in chronological order
                            pos = 0
                            for obs in observed_targets:
                                if pos < len(expected) and obs == expected[pos]:
                                    pos += 1
                            temporal_order_ok = pos == len(expected)

                    eval_rows.append(
                        {
                            "question_id": qa["question_id"],
                            "category": normalize_locomo_category(qa["category"]),
                            "retrieved_ids": retrieved_dias,
                            "gold_ids": qa["evidence"],
                            "kg_path_found": kg_path_found,
                            "temporal_order_ok": temporal_order_ok,
                        }
                    )

        return grade_locomo_retrieval(eval_rows), common.latency_summary(latencies_ms)

    if backend is common.BackendKind.SQLITE:
        with common.EphemeralSqliteDb(scratch, "locomo") as db_path:
            with common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                db_path=db_path,
            ) as daemon:
                retrieval_metrics, latency = _run_on_daemon(daemon)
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
                retrieval_metrics, latency = _run_on_daemon(daemon)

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
            "dialogues_evaluated": len(dialogues),
        },
    )
    return {
        "benchmark": BENCHMARK_ID,
        "canonical": bool(quiet_gate["canonical_timing_valid"]),
        "scoring_mode": "deterministic_zero_llm_judge_retrieval_strictly_separate_from_qa",
        "manifest": manifest,
        "retrieval_metrics": retrieval_metrics,
        "qa_metrics": None,
        "recall_latency": latency,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run LoCoMo (#8461) retrieval adapter (R@k strictly separate from QA)."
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
    parser.add_argument("--synthetic-dialogues", type=int, default=DEFAULT_SYNTHETIC_DIALOGUES)
    parser.add_argument("--seed", default=hex(DEFAULT_LOCOMO_SEED))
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
        report = run_locomo_eval(
            repo_root=Path(args.repo_root),
            binary=common.resolve_binary(args.binary),
            backend=common.BackendKind(args.backend),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            dataset_path=Path(args.dataset) if args.dataset else None,
            dataset_sha256=args.dataset_sha256,
            synthetic_dialogues=args.synthetic_dialogues,
            seed=common.parse_seed64(args.seed),
            allow_busy=args.allow_busy,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if args.output:
            out = common.write_json_report(Path(args.output), report)
            print(f"eval_locomo OK: wrote {out}")
        else:
            print(json.dumps(report, indent=2))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_locomo: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
