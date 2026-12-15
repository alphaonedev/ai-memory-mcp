#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unified one-command peer-review replay CLI for the ai-memory v1.0.0 GA Tier-1 suite.

Runs any subset or all 6 Tier-1 benchmarks (+ Native N3 Batman overhead)
serially across SQLite and/or PostgreSQL 19.0, enforces host disk/RAM and
quiet-host latency gates, and emits:
1. Machine-readable consolidated JSON report (`v1.0.0-ga-results.json`).
2. Peer-review Markdown summary (`v1.0.0-ga-summary.md`) including hardware/load
   manifest, zero-LLM-judge deterministic metrics tables, and the transparent
   "Scope & Non-Applicable Benchmarks" table.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402
import eval_efficiency  # noqa: E402
import eval_lifecycle  # noqa: E402
import eval_locomo  # noqa: E402
import eval_longmemeval_v100  # noqa: E402
import eval_personamem  # noqa: E402
import eval_precision_mem  # noqa: E402

ALL_SUITES = (
    "efficiency",
    "lifecycle",
    "precision_mem",
    "personamem",
    "locomo",
    "longmemeval",
)
JSON_FILENAME = "v1.0.0-ga-results.json"
MARKDOWN_FILENAME = "v1.0.0-ga-summary.md"


def parse_suite_selection(raw: str) -> list[str]:
    """Parse `--suites all` or comma-separated suite names (fail-closed)."""
    stripped = raw.strip().lower()
    if not stripped:
        raise common.BenchError(common.ExitCode.USAGE_ERROR, "--suites must not be empty")
    if stripped == "all":
        return list(ALL_SUITES)
    selected: list[str] = []
    for part in stripped.split(","):
        name = part.strip()
        if not name:
            continue
        if name not in ALL_SUITES:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"unknown suite {name!r}; expected one of {', '.join(ALL_SUITES)} or 'all'",
            )
        if name not in selected:
            selected.append(name)
    if not selected:
        raise common.BenchError(common.ExitCode.USAGE_ERROR, "--suites resolved to empty list")
    return selected


def parse_backends(raw: str) -> list[common.BackendKind]:
    """Parse comma-separated backend names (`sqlite`, `postgres`)."""
    out: list[common.BackendKind] = []
    for part in raw.split(","):
        name = part.strip().lower()
        if not name:
            continue
        try:
            kind = common.BackendKind(name)
        except ValueError as exc:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"unknown backend {name!r}; expected sqlite and/or postgres",
            ) from exc
        if kind not in out:
            out.append(kind)
    if not out:
        raise common.BenchError(common.ExitCode.USAGE_ERROR, "--backends must not be empty")
    return out


def render_markdown_summary(consolidated: dict[str, Any]) -> str:
    """Render deterministic peer-review Markdown summary tables + non-applicable table."""
    manifest = consolidated["manifest"]
    run_mode = consolidated["run_mode"]
    lines: list[str] = [
        "# ai-memory v1.0.0 GA — Tier-1 Benchmark Suite Summary",
        "",
        f"> **Run mode:** `{run_mode}`  ",
        f"> **Generated (UTC):** `{manifest['generated_at_utc']}`  ",
        f"> **Binary:** `{manifest['binary_version']}` (`{manifest['binary_path']}`)  ",
        f"> **Git SHA:** `{manifest['git_sha']}`  ",
        f"> **Features:** `{', '.join(manifest.get('binary_features', [])) or 'default'}`  ",
        f"> **Host:** `{manifest['cpu_model']}` ({manifest['logical_cores']} cores, "
        f"{manifest['ram_total_gib']} GiB RAM, {manifest['os']} {manifest['kernel']}, "
        f"load1={manifest['load_avg']['load1']})",
        "",
        "## Tier-1 Deterministic (Zero-LLM-Judge) Results",
        "",
        "| Suite | Backend | Retrieval Mode | Key Deterministic Metrics |",
        "|---|---|---|---|",
    ]

    for entry in consolidated["runs"]:
        suite = entry["suite"]
        backend = entry["backend"]
        result = entry["result"]
        tier = result.get("manifest", {}).get("tier", "keyword")
        summary_cell = _format_suite_metric_cell(suite, result)
        lines.append(f"| `{suite}` | `{backend}` | `{tier}` | {summary_cell} |")

    lines.extend(
        [
            "",
            "## Scope & Non-Applicable Benchmarks",
            "",
            "The following benchmarks from the broader 15-benchmark survey are explicitly "
            "out of modality for `ai-memory v1.0.0` (text, structured-JSON, temporal-KG, "
            "and vector memory substrate) and are documented transparently for peer review:",
            "",
            "| Benchmark | Category | Verdict | Honest Technical Rationale |",
            "|---|---|---|---|",
        ]
    )
    for item in consolidated["non_applicable_benchmarks"]:
        lines.append(
            f"| **{item['benchmark']}** | {item['category']} | {item['verdict']} | "
            f"{item['rationale']} |"
        )
    lines.append("")
    return "\n".join(lines)


def _format_suite_metric_cell(suite: str, result: dict[str, Any]) -> str:
    """Format one compact deterministic metric cell for the Markdown summary table."""
    match suite:
        case "efficiency":
            scales = result.get("scales", [])
            if not scales:
                return "no scales"
            last = scales[-1]
            add_p95 = last["steady_state_add_latency"]["p95_ms"]
            rec_p95 = last["recall"]["latency"]["p95_ms"]
            r5 = last["recall"]["recall_at_5"] * 100.0
            tok = last["recall"]["avg_tokens_injected"]
            return (
                f"scale={last['scale']}: add P95={add_p95}ms, recall P95={rec_p95}ms, "
                f"R@5={r5:.1f}%, avg_tok={tok}"
            )
        case "lifecycle":
            base = result["legs"]["baseline_keyword"]
            u_p50 = base["store_unsigned"]["p50_ms"]
            r_p50 = base["recall"]["p50_ms"]
            br = base.get("backup_restore", {})
            br_str = (
                f"backup+restore={br['total_roundtrip_ms']}ms"
                if "total_roundtrip_ms" in br
                else f"backup={br.get('status', 'n/a')}"
            )
            n3 = result.get("n3_batman_overhead")
            n3_str = (
                f", N3 store delta P50={n3['store_p50_delta_ms']}ms ({n3['batman_store_mode']})"
                if isinstance(n3, dict)
                else ""
            )
            return f"store P50={u_p50}ms, recall P50={r_p50}ms, {br_str}{n3_str}"
        case "precision_mem":
            m = result["metrics"]
            return (
                f"P@1={m['precision_at_k']['P@1']*100:.1f}%, "
                f"R@5={m['recall_at_k']['R@5']*100:.1f}%, "
                f"ExactSet-F1={m['exact_set_f1_at_gold_k']*100:.1f}%, "
                f"Noise@5={m['noise_rate_at_5']*100:.1f}%"
            )
        case "personamem":
            m = result["metrics"]
            return (
                f"Current R@1={m['current_trait_recall_at_1']*100:.1f}%, "
                f"R@5={m['current_trait_recall_at_5']*100:.1f}%, "
                f"Stale-Suppression={m['stale_fact_suppression_rate']*100:.1f}%"
            )
        case "locomo":
            ov = result["retrieval_metrics"]["overall"]
            kg = result["retrieval_metrics"]["kg_multi_hop"]["path_hit_rate"]
            tm = result["retrieval_metrics"]["temporal_timeline"]["order_accuracy"]
            kg_s = f", KG-path={kg*100:.1f}%" if kg is not None else ""
            tm_s = f", Temporal={tm*100:.1f}%" if tm is not None else ""
            return (
                f"R@1={ov['recall_hit_at_k']['R@1']*100:.1f}%, "
                f"R@5={ov['recall_hit_at_k']['R@5']*100:.1f}%, "
                f"MRR={ov['mrr']:.4f}{kg_s}{tm_s} (QA strictly separate)"
            )
        case "longmemeval":
            ov = result["track_a_retrieval"]["overall"]
            return (
                f"R@1={ov['recall_at_k']['R@1']*100:.1f}%, "
                f"R@5={ov['recall_at_k']['R@5']*100:.1f}%, "
                f"R@10={ov['recall_at_k']['R@10']*100:.1f}%, "
                f"MRR={ov['mrr']:.4f}"
            )
        case _:
            return "completed"


def run_all_suites(
    *,
    repo_root: Path,
    binary: str,
    suites: list[str],
    backends: list[common.BackendKind],
    retrieval_mode: common.RetrievalMode,
    output_dir: Path,
    smoke: bool = False,
    allow_busy: bool = False,
    seed: int = common.DEFAULT_SEED_64,
    efficiency_scales: list[int] | None = None,
    attest_sign_bin: str | None = None,
    locomo_dataset: Path | None = None,
    locomo_sha256: str | None = None,
    longmemeval_dataset: Path | None = None,
    longmemeval_sha256: str | None = None,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> tuple[dict[str, Any], Path, Path]:
    """Execute selected Tier-1 benchmarks serially and write JSON + Markdown outputs."""
    out_dir = common.validate_non_tmp_path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    effective_allow_busy = allow_busy or smoke
    resources = common.check_host_resources(
        require_pg_vol=(common.BackendKind.POSTGRES in backends)
    )
    quiet_gate = common.check_quiet_host(allow_busy=effective_allow_busy)

    runs: list[dict[str, Any]] = []
    for backend in backends:
        for suite in suites:
            match suite:
                case "efficiency":
                    scales = efficiency_scales or ([12] if smoke else list(eval_efficiency.DEFAULT_SCALES))
                    res = eval_efficiency.run_efficiency_eval(
                        repo_root=repo_root,
                        binary=binary,
                        backend=backend,
                        retrieval_mode=retrieval_mode,
                        scales=scales,
                        query_count=5 if smoke else eval_efficiency.DEFAULT_QUERY_COUNT,
                        add_sample_count=5 if smoke else eval_efficiency.DEFAULT_ADD_SAMPLE_COUNT,
                        seed=seed,
                        allow_busy=effective_allow_busy,
                        pg_url_file=pg_url_file,
                        pg_ca_cert=pg_ca_cert,
                    )
                case "lifecycle":
                    res = eval_lifecycle.run_lifecycle_eval(
                        repo_root=repo_root,
                        binary=binary,
                        backend=backend,
                        iterations=4 if smoke else eval_lifecycle.DEFAULT_ITERATIONS,
                        include_hybrid=False,
                        include_batman=(backend is common.BackendKind.SQLITE),
                        attest_sign_bin=attest_sign_bin,
                        allow_busy=effective_allow_busy,
                        pg_url_file=pg_url_file,
                        pg_ca_cert=pg_ca_cert,
                    )
                case "precision_mem":
                    res = eval_precision_mem.run_precision_mem_eval(
                        repo_root=repo_root,
                        binary=binary,
                        backend=backend,
                        retrieval_mode=retrieval_mode,
                        seed=seed,
                        num_topics=4 if smoke else eval_precision_mem.DEFAULT_NUM_TOPICS,
                        gold_per_topic=2,
                        distractors_per_topic=2 if smoke else eval_precision_mem.DEFAULT_DISTRACTORS_PER_TOPIC,
                        allow_busy=effective_allow_busy,
                        pg_url_file=pg_url_file,
                        pg_ca_cert=pg_ca_cert,
                    )
                case "personamem":
                    res = eval_personamem.run_personamem_eval(
                        repo_root=repo_root,
                        binary=binary,
                        backend=backend,
                        retrieval_mode=retrieval_mode,
                        seed=seed,
                        num_personas=2 if smoke else eval_personamem.DEFAULT_NUM_PERSONAS,
                        traits_per_persona=2 if smoke else eval_personamem.DEFAULT_TRAITS_PER_PERSONA,
                        filler_turns_per_persona=2 if smoke else eval_personamem.DEFAULT_FILLER_TURNS,
                        allow_busy=effective_allow_busy,
                        pg_url_file=pg_url_file,
                        pg_ca_cert=pg_ca_cert,
                    )
                case "locomo":
                    res = eval_locomo.run_locomo_eval(
                        repo_root=repo_root,
                        binary=binary,
                        backend=backend,
                        retrieval_mode=retrieval_mode,
                        dataset_path=locomo_dataset,
                        dataset_sha256=locomo_sha256,
                        synthetic_dialogues=2 if smoke else eval_locomo.DEFAULT_SYNTHETIC_DIALOGUES,
                        seed=seed,
                        allow_busy=effective_allow_busy,
                        pg_url_file=pg_url_file,
                        pg_ca_cert=pg_ca_cert,
                    )
                case "longmemeval":
                    res = eval_longmemeval_v100.run_longmemeval_v100(
                        repo_root=repo_root,
                        binary=binary,
                        backend=backend,
                        retrieval_mode=retrieval_mode,
                        dataset_path=longmemeval_dataset,
                        dataset_sha256=longmemeval_sha256,
                        synthetic_questions=3 if smoke else eval_longmemeval_v100.DEFAULT_SYNTHETIC_QUESTIONS,
                        seed=seed,
                        allow_busy=effective_allow_busy,
                        pg_url_file=pg_url_file,
                        pg_ca_cert=pg_ca_cert,
                    )
                case _:
                    raise common.BenchError(
                        common.ExitCode.USAGE_ERROR, f"unsupported suite: {suite}"
                    )
            runs.append({"suite": suite, "backend": backend.value, "result": res})

    manifest = common.collect_manifest(
        repo_root,
        binary,
        backend=",".join(b.value for b in backends),
        tier=retrieval_mode.value,
        seed=seed,
        quiet_gate=quiet_gate,
        resources=resources,
    )
    run_mode = (
        "smoke_non_canonical"
        if smoke
        else ("canonical_quiet_host" if quiet_gate["canonical_timing_valid"] else "busy_host_override")
    )
    is_canonical = bool(quiet_gate["canonical_timing_valid"] and not smoke)
    consolidated: dict[str, Any] = {
        "schema_version": common.SCHEMA_VERSION,
        "suite": "ai-memory-v1.0.0-ga-tier1",
        "canonical": is_canonical,
        "run_mode": run_mode,
        "manifest": manifest,
        "runs": runs,
        "non_applicable_benchmarks": list(common.NON_APPLICABLE_BENCHMARKS),
    }

    json_path = common.write_json_report(out_dir / JSON_FILENAME, consolidated)
    md_path = common.validate_non_tmp_path(out_dir / MARKDOWN_FILENAME)
    md_path.write_text(render_markdown_summary(consolidated), encoding="utf-8")
    return consolidated, json_path, md_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified one-command peer-review replay CLI for ai-memory v1.0.0 GA Tier-1 benchmarks."
    )
    parser.add_argument("--binary", default=common.DEFAULT_BINARY_PATH)
    parser.add_argument("--repo-root", default=str(common.default_repo_root()))
    parser.add_argument(
        "--suites",
        default="all",
        help=f"Comma-separated suites ({', '.join(ALL_SUITES)}) or 'all'.",
    )
    parser.add_argument(
        "--backends",
        default="sqlite",
        help="Comma-separated backends: sqlite, postgres (default: sqlite).",
    )
    parser.add_argument(
        "--retrieval-mode",
        choices=[m.value for m in common.RetrievalMode],
        default=common.RetrievalMode.KEYWORD.value,
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Non-tmpfs directory for JSON + Markdown outputs (default: .local-runs/bench-v100/results).",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Quick non-canonical smoke preset (small scales + --allow-busy).",
    )
    parser.add_argument(
        "--allow-busy",
        action="store_true",
        help="Override quiet-host load1 < 2.0 gate for non-canonical smoke tests only.",
    )
    parser.add_argument("--seed", default=hex(common.DEFAULT_SEED_64))
    parser.add_argument("--efficiency-scales", default=None)
    parser.add_argument("--attest-sign-bin", default=None)
    parser.add_argument("--locomo-dataset", default=None)
    parser.add_argument("--locomo-sha256", default=None)
    parser.add_argument("--longmemeval-dataset", default=None)
    parser.add_argument("--longmemeval-sha256", default=None)
    parser.add_argument("--pg-url-file", default=None)
    parser.add_argument("--pg-ca-cert", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        repo_root = Path(args.repo_root).resolve()
        output_dir = (
            Path(args.output_dir)
            if args.output_dir
            else common.ensure_scratch_dir(repo_root, "results")
        )
        eff_scales = (
            eval_efficiency.parse_scales(args.efficiency_scales)
            if args.efficiency_scales
            else None
        )
        _, json_path, md_path = run_all_suites(
            repo_root=repo_root,
            binary=common.resolve_binary(args.binary),
            suites=parse_suite_selection(args.suites),
            backends=parse_backends(args.backends),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            output_dir=output_dir,
            smoke=args.smoke,
            allow_busy=args.allow_busy,
            seed=common.parse_seed64(args.seed),
            efficiency_scales=eff_scales,
            attest_sign_bin=args.attest_sign_bin,
            locomo_dataset=Path(args.locomo_dataset) if args.locomo_dataset else None,
            locomo_sha256=args.locomo_sha256,
            longmemeval_dataset=Path(args.longmemeval_dataset) if args.longmemeval_dataset else None,
            longmemeval_sha256=args.longmemeval_sha256,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        print(f"run_all OK: json={json_path} markdown={md_path}")
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"run_all: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
