#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Closed-Loop Performance Triage & Peer-Review Report Engine (#10728).

Pure Python 3.12+ stdlib CLI providing two subcommands:

1. `triage` — Evaluates consolidated `run_all.py` JSON (plus optional
   DolphinBench and SWARM-BENCH JSON artifacts) against explicit, configurable
   thresholds across all 6 Objective Performance Defect Classes:
     1) `tail_latency_and_batman`
     2) `backend_parity` (PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7 vs SQLite WAL)
     3) `retrieval_quality`
     4) `scaling_and_rss`
     5) `token_and_pareto`
     6) `concurrency_and_swarm`
   Emits `<out-dir>/triage_report.json` (`exit_gate_passed: true` iff 0 findings)
   and 1:1 ready-to-file GitHub issue drafts under `<out-dir>/issue_drafts/*.md`
   for milestone `v1.0.1 (Patch 1)` cross-linking `#10728` & `#10719`. With
   `--strict`, exits `ExitCode.GATE_FAILED` (1) when any finding is open.

2. `render` — Generates 100% data-driven, truthful peer-review Markdown and
   standalone GitHub Pages HTML (matching `docs/index.html` dark/light aesthetic
   with zero external CDN requests and strict `html.escape` sanitization),
   including non-canonical watermarks, `v1.0.0 GA` vs `v1.0.1 (Patch 1)` deltas,
   explicit `"not measured in this artifact"` cells for absent suites (zero
   fabrication), the Scope & Non-Applicable Benchmarks table, and peer-review
   one-command replay instructions.

Zero `/tmp` or `tmpfs` writes; zero external packages; zero secrets or home paths.
"""

from __future__ import annotations

import argparse
import copy
import html
import json
import math
import re
import shlex
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

REPORT_SCHEMA_VERSION = "1.0.0"
MILESTONE_TARGET = "v1.0.1 (Patch 1)"
NOT_MEASURED_LABEL = "not measured in this artifact"

ALL_TIER1_SUITES: tuple[str, ...] = (
    "efficiency",
    "lifecycle",
    "precision_mem",
    "personamem",
    "locomo",
    "longmemeval",
)

DEFECT_CLASSES: tuple[str, ...] = (
    "tail_latency_and_batman",
    "backend_parity",
    "retrieval_quality",
    "scaling_and_rss",
    "token_and_pareto",
    "concurrency_and_swarm",
)

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Explicit, documented, configurable default thresholds for all 6 objective
# performance defect classes. Override via `--thresholds <file.json>` or
# repeatable `--set <defect_class>.<metric_key>=<float>`.
DEFAULT_THRESHOLDS: dict[str, dict[str, float]] = {
    "tail_latency_and_batman": {
        "store_p95_ms_max": 25.0,
        "store_p99_ms_max": 60.0,
        "recall_p95_ms_max": 40.0,
        "recall_p99_ms_max": 100.0,
        "consolidate_p95_ms_max": 150.0,
        "reflect_max_ms": 150.0,
        "kg_query_p95_ms_max": 50.0,
        "batman_store_p95_delta_ms_max": 15.0,
        "batman_recall_p95_delta_ms_max": 10.0,
    },
    "backend_parity": {
        "pg_to_sqlite_p95_ratio_max": 3.0,
        "recall_delta_max": 0.03,
    },
    "retrieval_quality": {
        "longmemeval_r1_min": 0.60,
        "longmemeval_r5_min": 0.85,
        "longmemeval_r10_min": 0.90,
        "locomo_r1_min": 0.60,
        "locomo_r5_min": 0.80,
        "precision_mem_p1_min": 0.80,
        "precision_mem_exact_set_f1_min": 0.80,
        "precision_mem_noise_rate_at_5_max": 0.25,
        "precision_mem_fp_contamination_at_5_max": 0.15,
        "personamem_current_r1_min": 0.75,
        "personamem_current_r5_min": 0.90,
        "personamem_stale_suppression_min": 0.85,
    },
    "scaling_and_rss": {
        "latency_growth_exponent_max": 1.35,
        "recall_p95_scale_ratio_max": 5.0,
        "peak_daemon_rss_mib_max": 512.0,
    },
    "token_and_pareto": {
        "avg_tokens_injected_max": 2000.0,
        "dolphinbench_accuracy_min": 0.70,
        "dolphinbench_total_cost_usd_max": 25.0,
        "dolphinbench_median_latency_ms_max": 5000.0,
    },
    "concurrency_and_swarm": {
        "concurrent_qps_min": 50.0,
        "concurrent_qps_drop_ratio_max": 0.40,
        "swarm_detection_latency_ms_max": 500.0,
        "swarm_containment_latency_ms_max": 1000.0,
        "swarm_rewind_latency_ms_max": 2000.0,
        "swarm_contaminated_hits_max": 0.0,
    },
}

_HOME_PATH_RE = re.compile(r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)")
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _sanitize_text(text: str) -> str:
    """Redact secrets and strip /home/<user> or /Users/<user> prefixes."""
    redacted = common.redact_secrets(str(text))
    return _HOME_PATH_RE.sub("<redacted-home>", redacted)


def _md_cell(text: str) -> str:
    """Escape pipes and collapse newlines so values cannot break Markdown tables."""
    clean = _sanitize_text(text).replace("\r", " ").replace("\n", " ")
    return clean.replace("|", "\\|")


def _slugify(raw: str, max_len: int = 48) -> str:
    slug = _SLUG_RE.sub("-", raw.strip().lower()).strip("-_")
    if not slug:
        slug = "item"
    return slug[:max_len].rstrip("-_") or "item"


def _as_finite_float(value: Any) -> float | None:
    """Return finite float if value is int/float (never bool), else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    return f if math.isfinite(f) else None


def _reject_nonfinite_json(token: str) -> Any:
    """Fail closed when JSON contains non-standard NaN / Infinity / -Infinity constants."""
    raise common.BenchError(
        common.ExitCode.USAGE_ERROR,
        f"non-finite JSON constant rejected (fail-closed): {token!r}",
    )


def _validate_disk_output_path(path: Path, *, label: str) -> Path:
    """Reject symlinks and `/tmp`/`tmpfs` paths BEFORE and AFTER resolution."""
    if path.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink {label} path: {_sanitize_text(str(path))}",
        )
    # Validate raw lexical path BEFORE .resolve() so `/tmp` symlinks cannot bypass the guard.
    common.ensure_disk_backed_path(path)
    resolved = path.resolve()
    if resolved.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink resolved {label} path: {_sanitize_text(str(resolved))}",
        )
    common.ensure_disk_backed_path(resolved)
    return resolved


def _write_strict_json(path: Path, payload: Mapping[str, Any], *, label: str) -> Path:
    """Write strict RFC-8259 JSON (`allow_nan=False`) to a validated non-symlink disk path."""
    target = _validate_disk_output_path(path, label=label)
    target.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, sort_keys=False, allow_nan=False) + "\n"
    target.write_text(rendered, encoding="utf-8")
    return target


def _get_nested(obj: Any, *keys: str) -> Any:
    cur = obj
    for key in keys:
        if not isinstance(cur, Mapping):
            return None
        cur = cur.get(key)
    return cur


def _load_json_object(path: Path, *, label: str) -> dict[str, Any]:
    """Read and parse a JSON object file (fail-closed on missing, malformed, or NaN/Inf input)."""
    if not path.is_file():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"{label} JSON file not found: {_sanitize_text(str(path))}"
        )
    try:
        parsed = json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=_reject_nonfinite_json,
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"failed to parse {label} JSON ({_sanitize_text(path.name)}): {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"{label} JSON must be a top-level object, got {type(parsed).__name__}",
        )
    return parsed


def load_thresholds(
    *,
    thresholds_file: Path | None = None,
    cli_overrides: Sequence[str] = (),
) -> dict[str, dict[str, float]]:
    """Build validated threshold table from defaults + optional JSON file + `--set` overrides."""
    merged = copy.deepcopy(DEFAULT_THRESHOLDS)

    if thresholds_file is not None:
        raw_cfg = _load_json_object(thresholds_file, label="thresholds")
        for defect_cls, section in raw_cfg.items():
            if defect_cls not in merged:
                raise common.BenchError(
                    common.ExitCode.USAGE_ERROR,
                    f"unknown defect class in thresholds file: {defect_cls!r}",
                )
            if not isinstance(section, Mapping):
                raise common.BenchError(
                    common.ExitCode.USAGE_ERROR,
                    f"thresholds section {defect_cls!r} must be a JSON object",
                )
            for key, raw_val in section.items():
                if key not in merged[defect_cls]:
                    raise common.BenchError(
                        common.ExitCode.USAGE_ERROR,
                        f"unknown threshold key {defect_cls}.{key!r}",
                    )
                val = _as_finite_float(raw_val)
                if val is None or val < 0.0:
                    raise common.BenchError(
                        common.ExitCode.USAGE_ERROR,
                        f"threshold {defect_cls}.{key} must be a non-negative finite number, got {raw_val!r}",
                    )
                merged[defect_cls][key] = val

    for expr in cli_overrides:
        if "=" not in expr or "." not in expr.split("=", 1)[0]:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"invalid --set override {expr!r}; expected <defect_class>.<key>=<number>",
            )
        lhs, rhs = expr.split("=", 1)
        defect_cls, key = lhs.split(".", 1)
        defect_cls = defect_cls.strip()
        key = key.strip()
        if defect_cls not in merged or key not in merged[defect_cls]:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"unknown threshold override target: {defect_cls}.{key}",
            )
        try:
            parsed_val = float(rhs.strip())
        except ValueError as exc:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"threshold override {expr!r} requires a numeric value",
            ) from exc
        if not math.isfinite(parsed_val) or parsed_val < 0.0:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"threshold override {expr!r} must be a non-negative finite number",
            )
        merged[defect_cls][key] = parsed_val

    return merged


def _index_runs(consolidated: Mapping[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    """Index consolidated `run_all.py` entries by `(suite, backend)`."""
    indexed: dict[tuple[str, str], dict[str, Any]] = {}
    runs = consolidated.get("runs")
    if isinstance(runs, list):
        for entry in runs:
            if not isinstance(entry, Mapping):
                continue
            suite = str(entry.get("suite") or "").strip().lower()
            backend = str(entry.get("backend") or "sqlite").strip().lower()
            result = entry.get("result")
            if suite and isinstance(result, dict):
                indexed[(suite, backend)] = result
    return indexed


def _sanitize_cli_token(raw: str, *, fallback: str = "sqlite") -> str:
    """Strip control/newline characters, redact secrets/home paths, and shell-quote."""
    clean = _CTRL_CHARS_RE.sub("", _sanitize_text(raw)).strip()
    return shlex.quote(clean or fallback)


def _default_repro_cmd(suite: str, backend: str) -> str:
    quoted_backend = _sanitize_cli_token(backend, fallback="sqlite")
    suite_map = {
        "efficiency": f"python3 benchmarks/v1.0.0-ga/eval_efficiency.py --backend {quoted_backend}",
        "lifecycle": f"python3 benchmarks/v1.0.0-ga/eval_lifecycle.py --backend {quoted_backend}",
        "precision_mem": f"python3 benchmarks/v1.0.0-ga/eval_precision_mem.py --backend {quoted_backend}",
        "personamem": f"python3 benchmarks/v1.0.0-ga/eval_personamem.py --backend {quoted_backend}",
        "locomo": f"python3 benchmarks/v1.0.0-ga/eval_locomo.py --backend {quoted_backend}",
        "longmemeval": f"python3 benchmarks/v1.0.0-ga/eval_longmemeval_v100.py --backend {quoted_backend}",
        "dolphinbench": (
            "python3 benchmarks/v1.0.0-ga/dolphinbench_adapter.py generate-config "
            "--out-dir .local-runs/bench-v100/dolphinbench --model openai/gpt-4o-mini"
        ),
        "swarm_bench": (
            f"python3 benchmarks/swarm_bench/run_swarm_bench.py --backend {quoted_backend} "
            "--output .local-runs/bench-v100/swarm_bench.json"
        ),
    }
    return suite_map.get(
        suite,
        f"python3 benchmarks/v1.0.0-ga/run_all.py --suites all --backends {quoted_backend}",
    )


def _severity_for_breach(observed: float, threshold: float, *, higher_is_worse: bool) -> str:
    """Assign deterministic severity based on breach magnitude."""
    if higher_is_worse:
        if threshold <= 0.0:
            return "critical"
        ratio = observed / threshold
        if ratio >= 2.0:
            return "critical"
        if ratio >= 1.25:
            return "high"
        return "medium"
    # Lower is worse (e.g., recall / accuracy / QPS floor)
    if threshold <= 0.0:
        return "medium"
    deficit = (threshold - observed) / threshold
    if deficit >= 0.25:
        return "critical"
    if deficit >= 0.10:
        return "high"
    return "medium"


def _add_invalid_metric_finding(
    findings: list[dict[str, Any]],
    *,
    defect_class: str,
    suite: str,
    backend: str,
    metric: str,
    raw_val: Any,
    threshold: float,
    comparator: str,
    detail: str | None = None,
    repro_cmd: str | None = None,
) -> None:
    """Fail closed with a `critical` finding whenever a present metric is bool/non-numeric/non-finite."""
    obs_label = _sanitize_text(f"invalid({type(raw_val).__name__}:{raw_val!r})")
    msg = detail or (
        f"Invalid or non-finite metric {metric} (got {obs_label}) on {backend}; "
        "triage gate fails closed."
    )
    findings.append(
        {
            "defect_class": defect_class,
            "severity": "critical",
            "suite": _sanitize_text(suite),
            "backend": _sanitize_text(backend),
            "metric": _sanitize_text(metric),
            "observed": obs_label,
            "threshold": round(threshold, 6),
            "comparator": comparator,
            "detail": _sanitize_text(msg),
            "repro_cmd": _sanitize_text(repro_cmd or _default_repro_cmd(suite, backend)),
        }
    )


def _add_finding(
    findings: list[dict[str, Any]],
    *,
    defect_class: str,
    suite: str,
    backend: str,
    metric: str,
    observed: float,
    threshold: float,
    comparator: str,
    detail: str,
    severity: str | None = None,
    repro_cmd: str | None = None,
) -> None:
    if not math.isfinite(observed) or not math.isfinite(threshold):
        _add_invalid_metric_finding(
            findings,
            defect_class=defect_class,
            suite=suite,
            backend=backend,
            metric=metric,
            raw_val=observed,
            threshold=threshold if math.isfinite(threshold) else 0.0,
            comparator=comparator,
            repro_cmd=repro_cmd,
        )
        return
    higher_is_worse = comparator in ("<=", "<", "==")
    sev = severity or _severity_for_breach(observed, threshold, higher_is_worse=higher_is_worse)
    findings.append(
        {
            "defect_class": defect_class,
            "severity": sev,
            "suite": _sanitize_text(suite),
            "backend": _sanitize_text(backend),
            "metric": _sanitize_text(metric),
            "observed": round(observed, 6),
            "threshold": round(threshold, 6),
            "comparator": comparator,
            "detail": _sanitize_text(detail),
            "repro_cmd": _sanitize_text(repro_cmd or _default_repro_cmd(suite, backend)),
        }
    )


def _check_metric_bound(
    findings: list[dict[str, Any]],
    *,
    defect_class: str,
    suite: str,
    backend: str,
    metric: str,
    raw_val: Any,
    threshold: float,
    comparator: str,
    detail_fn: Any,
    severity: str | None = None,
    repro_cmd: str | None = None,
) -> float | None:
    """Validate and check one present metric against its threshold; fail closed on invalid types/NaN/Inf."""
    if raw_val is None:
        return None
    val = _as_finite_float(raw_val)
    if val is None:
        _add_invalid_metric_finding(
            findings,
            defect_class=defect_class,
            suite=suite,
            backend=backend,
            metric=metric,
            raw_val=raw_val,
            threshold=threshold,
            comparator=comparator,
            repro_cmd=repro_cmd,
        )
        return None
    breached = (val > threshold) if comparator == "<=" else (val < threshold)
    if breached:
        _add_finding(
            findings,
            defect_class=defect_class,
            suite=suite,
            backend=backend,
            metric=metric,
            observed=val,
            threshold=threshold,
            comparator=comparator,
            detail=detail_fn(val),
            severity=severity,
            repro_cmd=repro_cmd,
        )
    return val


def _triage_tail_latency_and_batman(
    indexed: Mapping[tuple[str, str], dict[str, Any]],
    th: Mapping[str, float],
    findings: list[dict[str, Any]],
) -> None:
    for (suite, backend), result in sorted(indexed.items()):
        if suite == "lifecycle":
            base = _get_nested(result, "legs", "baseline_keyword")
            if isinstance(base, Mapping):
                checks = (
                    ("baseline_keyword.store_unsigned.p95_ms", _get_nested(base, "store_unsigned", "p95_ms"), th["store_p95_ms_max"]),
                    ("baseline_keyword.store_unsigned.p99_ms", _get_nested(base, "store_unsigned", "p99_ms"), th["store_p99_ms_max"]),
                    ("baseline_keyword.recall.p95_ms", _get_nested(base, "recall", "p95_ms"), th["recall_p95_ms_max"]),
                    ("baseline_keyword.recall.p99_ms", _get_nested(base, "recall", "p99_ms"), th["recall_p99_ms_max"]),
                    ("baseline_keyword.consolidate.p95_ms", _get_nested(base, "consolidate", "p95_ms"), th["consolidate_p95_ms_max"]),
                    ("baseline_keyword.kg_query.p95_ms", _get_nested(base, "kg_query", "p95_ms"), th["kg_query_p95_ms_max"]),
                )
                for metric_name, raw_val, limit in checks:
                    _check_metric_bound(
                        findings,
                        defect_class="tail_latency_and_batman",
                        suite=suite,
                        backend=backend,
                        metric=metric_name,
                        raw_val=raw_val,
                        threshold=limit,
                        comparator="<=",
                        detail_fn=lambda v, mn=metric_name, lim=limit, be=backend: (
                            f"Lifecycle {mn} observed {v:.3f} ms exceeds ceiling {lim:.3f} ms on {be}."
                        ),
                    )
                reflect_map = base.get("reflect")
                if isinstance(reflect_map, Mapping):
                    for depth_key, entry in sorted(reflect_map.items()):
                        _check_metric_bound(
                            findings,
                            defect_class="tail_latency_and_batman",
                            suite=suite,
                            backend=backend,
                            metric=f"baseline_keyword.reflect.{depth_key}.latency_ms",
                            raw_val=_get_nested(entry, "latency_ms"),
                            threshold=th["reflect_max_ms"],
                            comparator="<=",
                            detail_fn=lambda v, dk=depth_key, lim=th["reflect_max_ms"], be=backend: (
                                f"Lifecycle reflect {dk} latency {v:.3f} ms exceeds ceiling {lim:.3f} ms on {be}."
                            ),
                        )

            n3 = result.get("n3_batman_overhead")
            if isinstance(n3, Mapping):
                _check_metric_bound(
                    findings,
                    defect_class="tail_latency_and_batman",
                    suite=suite,
                    backend=backend,
                    metric="n3_batman_overhead.store_p95_delta_ms",
                    raw_val=n3.get("store_p95_delta_ms"),
                    threshold=th["batman_store_p95_delta_ms_max"],
                    comparator="<=",
                    detail_fn=lambda v, lim=th["batman_store_p95_delta_ms_max"], be=backend: (
                        f"Batman Mode (asi-hard) store P95 overhead delta {v:.3f} ms "
                        f"exceeds ceiling {lim:.3f} ms on {be}."
                    ),
                )
                _check_metric_bound(
                    findings,
                    defect_class="tail_latency_and_batman",
                    suite=suite,
                    backend=backend,
                    metric="n3_batman_overhead.recall_p95_delta_ms",
                    raw_val=n3.get("recall_p95_delta_ms"),
                    threshold=th["batman_recall_p95_delta_ms_max"],
                    comparator="<=",
                    detail_fn=lambda v, lim=th["batman_recall_p95_delta_ms_max"], be=backend: (
                        f"Batman Mode (asi-hard) recall P95 overhead delta {v:.3f} ms "
                        f"exceeds ceiling {lim:.3f} ms on {be}."
                    ),
                )

        elif suite == "efficiency":
            scales = result.get("scales")
            if isinstance(scales, list) and scales:
                last = scales[-1]
                if isinstance(last, Mapping):
                    scale_lbl = last.get("scale", "last")
                    checks = (
                        (f"scale_{scale_lbl}.steady_state_add.p95_ms", _get_nested(last, "steady_state_add_latency", "p95_ms"), th["store_p95_ms_max"]),
                        (f"scale_{scale_lbl}.steady_state_add.p99_ms", _get_nested(last, "steady_state_add_latency", "p99_ms"), th["store_p99_ms_max"]),
                        (f"scale_{scale_lbl}.recall.p95_ms", _get_nested(last, "recall", "latency", "p95_ms"), th["recall_p95_ms_max"]),
                        (f"scale_{scale_lbl}.recall.p99_ms", _get_nested(last, "recall", "latency", "p99_ms"), th["recall_p99_ms_max"]),
                    )
                    for metric_name, raw_val, limit in checks:
                        _check_metric_bound(
                            findings,
                            defect_class="tail_latency_and_batman",
                            suite=suite,
                            backend=backend,
                            metric=metric_name,
                            raw_val=raw_val,
                            threshold=limit,
                            comparator="<=",
                            detail_fn=lambda v, mn=metric_name, lim=limit, be=backend: (
                                f"Efficiency {mn} observed {v:.3f} ms exceeds ceiling {lim:.3f} ms on {be}."
                            ),
                        )

        elif suite in ("longmemeval", "locomo"):
            for p_key, lim_key in (("p95_ms", "recall_p95_ms_max"), ("p99_ms", "recall_p99_ms_max")):
                _check_metric_bound(
                    findings,
                    defect_class="tail_latency_and_batman",
                    suite=suite,
                    backend=backend,
                    metric=f"recall_latency.{p_key}",
                    raw_val=_get_nested(result, "recall_latency", p_key),
                    threshold=th[lim_key],
                    comparator="<=",
                    detail_fn=lambda v, s=suite, pk=p_key, lim=th[lim_key], be=backend: (
                        f"{s} recall_latency.{pk} observed {v:.3f} ms exceeds ceiling {lim:.3f} ms on {be}."
                    ),
                )


def _extract_raw_p95_for_parity(suite: str, result: Mapping[str, Any]) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if suite == "efficiency":
        scales = result.get("scales")
        if isinstance(scales, list) and scales and isinstance(scales[-1], Mapping):
            last = scales[-1]
            v = _get_nested(last, "recall", "latency", "p95_ms")
            if v is not None:
                out.append(("recall.p95_ms", v))
            s = _get_nested(last, "steady_state_add_latency", "p95_ms")
            if s is not None:
                out.append(("steady_state_add.p95_ms", s))
    elif suite == "lifecycle":
        for op in ("store_unsigned", "recall", "kg_query"):
            v = _get_nested(result, "legs", "baseline_keyword", op, "p95_ms")
            if v is not None:
                out.append((f"{op}.p95_ms", v))
    elif suite in ("longmemeval", "locomo"):
        v = _get_nested(result, "recall_latency", "p95_ms")
        if v is not None:
            out.append(("recall_latency.p95_ms", v))
    return out


def _extract_raw_quality_for_parity(suite: str, result: Mapping[str, Any]) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if suite == "longmemeval":
        for k in ("R@1", "R@5", "R@10"):
            v = _get_nested(result, "track_a_retrieval", "overall", "recall_at_k", k)
            if v is not None:
                out.append((f"track_a.{k}", v))
    elif suite == "locomo":
        for k in ("R@1", "R@5"):
            v = _get_nested(result, "retrieval_metrics", "overall", "recall_hit_at_k", k)
            if v is not None:
                out.append((f"retrieval.{k}", v))
    elif suite == "precision_mem":
        v = _get_nested(result, "metrics", "exact_set_f1_at_gold_k")
        if v is not None:
            out.append(("exact_set_f1_at_gold_k", v))
    elif suite == "personamem":
        v = _get_nested(result, "metrics", "current_trait_recall_at_5")
        if v is not None:
            out.append(("current_trait_recall_at_5", v))
    elif suite == "efficiency":
        scales = result.get("scales")
        if isinstance(scales, list) and scales and isinstance(scales[-1], Mapping):
            v = _get_nested(scales[-1], "recall", "recall_at_5")
            if v is not None:
                out.append(("recall_at_5", v))
    return out


def _triage_backend_parity(
    indexed: Mapping[tuple[str, str], dict[str, Any]],
    th: Mapping[str, float],
    findings: list[dict[str, Any]],
) -> None:
    suites_present = sorted({suite for suite, _ in indexed.keys()})
    for suite in suites_present:
        sq = indexed.get((suite, "sqlite"))
        pg = indexed.get((suite, "postgres"))
        if sq is None or pg is None:
            continue
        repro = (
            f"python3 benchmarks/v1.0.0-ga/run_all.py --suites {_sanitize_cli_token(suite, fallback='all')} "
            "--backends sqlite,postgres"
        )

        sq_lat = dict(_extract_raw_p95_for_parity(suite, sq))
        pg_lat = dict(_extract_raw_p95_for_parity(suite, pg))
        for metric_name in sorted(set(sq_lat) & set(pg_lat)):
            s_raw = sq_lat[metric_name]
            p_raw = pg_lat[metric_name]
            s_val = _as_finite_float(s_raw)
            p_val = _as_finite_float(p_raw)
            if s_val is None or p_val is None:
                _add_invalid_metric_finding(
                    findings,
                    defect_class="backend_parity",
                    suite=suite,
                    backend="postgres_vs_sqlite",
                    metric=f"pg_to_sqlite_p95_ratio:{metric_name}",
                    raw_val=(p_raw if p_val is None else s_raw),
                    threshold=th["pg_to_sqlite_p95_ratio_max"],
                    comparator="<=",
                    repro_cmd=repro,
                )
                continue
            if s_val > 0.0:
                try:
                    ratio = p_val / s_val
                except (OverflowError, ZeroDivisionError):
                    ratio = math.inf
                if not math.isfinite(ratio):
                    _add_invalid_metric_finding(
                        findings,
                        defect_class="backend_parity",
                        suite=suite,
                        backend="postgres_vs_sqlite",
                        metric=f"pg_to_sqlite_p95_ratio:{metric_name}",
                        raw_val=ratio,
                        threshold=th["pg_to_sqlite_p95_ratio_max"],
                        comparator="<=",
                        repro_cmd=repro,
                    )
                elif ratio > th["pg_to_sqlite_p95_ratio_max"]:
                    _add_finding(
                        findings,
                        defect_class="backend_parity",
                        suite=suite,
                        backend="postgres_vs_sqlite",
                        metric=f"pg_to_sqlite_p95_ratio:{metric_name}",
                        observed=ratio,
                        threshold=th["pg_to_sqlite_p95_ratio_max"],
                        comparator="<=",
                        detail=(
                            f"PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7 vs SQLite WAL "
                            f"{metric_name} ratio {ratio:.2f}x (PG={p_val:.3f} ms, SQLite={s_val:.3f} ms) "
                            f"exceeds ceiling {th['pg_to_sqlite_p95_ratio_max']:.2f}x."
                        ),
                        repro_cmd=repro,
                    )

        sq_q = dict(_extract_raw_quality_for_parity(suite, sq))
        pg_q = dict(_extract_raw_quality_for_parity(suite, pg))
        for metric_name in sorted(set(sq_q) & set(pg_q)):
            s_raw = sq_q[metric_name]
            p_raw = pg_q[metric_name]
            s_val = _as_finite_float(s_raw)
            p_val = _as_finite_float(p_raw)
            if s_val is None or p_val is None:
                _add_invalid_metric_finding(
                    findings,
                    defect_class="backend_parity",
                    suite=suite,
                    backend="postgres_vs_sqlite",
                    metric=f"recall_delta:{metric_name}",
                    raw_val=(p_raw if p_val is None else s_raw),
                    threshold=th["recall_delta_max"],
                    comparator="<=",
                    repro_cmd=repro,
                )
                continue
            delta = abs(p_val - s_val)
            if not math.isfinite(delta):
                _add_invalid_metric_finding(
                    findings,
                    defect_class="backend_parity",
                    suite=suite,
                    backend="postgres_vs_sqlite",
                    metric=f"recall_delta:{metric_name}",
                    raw_val=delta,
                    threshold=th["recall_delta_max"],
                    comparator="<=",
                    repro_cmd=repro,
                )
            elif delta > th["recall_delta_max"]:
                _add_finding(
                    findings,
                    defect_class="backend_parity",
                    suite=suite,
                    backend="postgres_vs_sqlite",
                    metric=f"recall_delta:{metric_name}",
                    observed=delta,
                    threshold=th["recall_delta_max"],
                    comparator="<=",
                    detail=(
                        f"PostgreSQL 19.0 vs SQLite WAL quality drift on {metric_name}: "
                        f"PG={p_val:.4f}, SQLite={s_val:.4f}, "
                        f"delta={delta:.4f} exceeds ceiling {th['recall_delta_max']:.4f}."
                    ),
                    repro_cmd=repro,
                )


def _triage_retrieval_quality(
    indexed: Mapping[tuple[str, str], dict[str, Any]],
    th: Mapping[str, float],
    findings: list[dict[str, Any]],
) -> None:
    for (suite, backend), result in sorted(indexed.items()):
        if suite == "longmemeval":
            ov = _get_nested(result, "track_a_retrieval", "overall", "recall_at_k")
            if isinstance(ov, Mapping):
                for k, lim_key in (
                    ("R@1", "longmemeval_r1_min"),
                    ("R@5", "longmemeval_r5_min"),
                    ("R@10", "longmemeval_r10_min"),
                ):
                    _check_metric_bound(
                        findings,
                        defect_class="retrieval_quality",
                        suite=suite,
                        backend=backend,
                        metric=f"track_a_retrieval.overall.{k}",
                        raw_val=ov.get(k),
                        threshold=th[lim_key],
                        comparator=">=",
                        detail_fn=lambda v, kk=k, lim=th[lim_key], be=backend: (
                            f"LongMemEval-S {kk} observed {v:.4f} below floor {lim:.4f} on {be}."
                        ),
                    )

        elif suite == "locomo":
            ov = _get_nested(result, "retrieval_metrics", "overall", "recall_hit_at_k")
            if isinstance(ov, Mapping):
                for k, lim_key in (("R@1", "locomo_r1_min"), ("R@5", "locomo_r5_min")):
                    _check_metric_bound(
                        findings,
                        defect_class="retrieval_quality",
                        suite=suite,
                        backend=backend,
                        metric=f"retrieval_metrics.overall.{k}",
                        raw_val=ov.get(k),
                        threshold=th[lim_key],
                        comparator=">=",
                        detail_fn=lambda v, kk=k, lim=th[lim_key], be=backend: (
                            f"LoCoMo {kk} observed {v:.4f} below floor {lim:.4f} on {be}."
                        ),
                    )

        elif suite == "precision_mem":
            m = result.get("metrics")
            if isinstance(m, Mapping):
                _check_metric_bound(
                    findings,
                    defect_class="retrieval_quality",
                    suite=suite,
                    backend=backend,
                    metric="metrics.precision_at_k.P@1",
                    raw_val=_get_nested(m, "precision_at_k", "P@1"),
                    threshold=th["precision_mem_p1_min"],
                    comparator=">=",
                    detail_fn=lambda v, lim=th["precision_mem_p1_min"], be=backend: (
                        f"PrecisionMemBench P@1 observed {v:.4f} below floor {lim:.4f} on {be}."
                    ),
                )
                _check_metric_bound(
                    findings,
                    defect_class="retrieval_quality",
                    suite=suite,
                    backend=backend,
                    metric="metrics.exact_set_f1_at_gold_k",
                    raw_val=m.get("exact_set_f1_at_gold_k"),
                    threshold=th["precision_mem_exact_set_f1_min"],
                    comparator=">=",
                    detail_fn=lambda v, lim=th["precision_mem_exact_set_f1_min"], be=backend: (
                        f"PrecisionMemBench Exact-Set F1 observed {v:.4f} below floor {lim:.4f} on {be}."
                    ),
                )
                _check_metric_bound(
                    findings,
                    defect_class="retrieval_quality",
                    suite=suite,
                    backend=backend,
                    metric="metrics.noise_rate_at_5",
                    raw_val=m.get("noise_rate_at_5"),
                    threshold=th["precision_mem_noise_rate_at_5_max"],
                    comparator="<=",
                    detail_fn=lambda v, lim=th["precision_mem_noise_rate_at_5_max"], be=backend: (
                        f"PrecisionMemBench Noise@5 observed {v:.4f} exceeds ceiling {lim:.4f} on {be}."
                    ),
                )
                _check_metric_bound(
                    findings,
                    defect_class="retrieval_quality",
                    suite=suite,
                    backend=backend,
                    metric="metrics.fp_contamination_rate_at_5",
                    raw_val=m.get("fp_contamination_rate_at_5"),
                    threshold=th["precision_mem_fp_contamination_at_5_max"],
                    comparator="<=",
                    detail_fn=lambda v, lim=th["precision_mem_fp_contamination_at_5_max"], be=backend: (
                        f"PrecisionMemBench FP Contamination@5 observed {v:.4f} exceeds ceiling {lim:.4f} on {be}."
                    ),
                )

        elif suite == "personamem":
            m = result.get("metrics")
            if isinstance(m, Mapping):
                for m_key, lim_key in (
                    ("current_trait_recall_at_1", "personamem_current_r1_min"),
                    ("current_trait_recall_at_5", "personamem_current_r5_min"),
                    ("stale_fact_suppression_rate", "personamem_stale_suppression_min"),
                ):
                    _check_metric_bound(
                        findings,
                        defect_class="retrieval_quality",
                        suite=suite,
                        backend=backend,
                        metric=f"metrics.{m_key}",
                        raw_val=m.get(m_key),
                        threshold=th[lim_key],
                        comparator=">=",
                        detail_fn=lambda v, mk=m_key, lim=th[lim_key], be=backend: (
                            f"PersonaMem {mk} observed {v:.4f} below floor {lim:.4f} on {be}."
                        ),
                    )


def _triage_scaling_and_rss(
    indexed: Mapping[tuple[str, str], dict[str, Any]],
    th: Mapping[str, float],
    findings: list[dict[str, Any]],
) -> None:
    for (suite, backend), result in sorted(indexed.items()):
        if suite == "efficiency":
            scales = result.get("scales")
            if not isinstance(scales, list):
                continue
            valid_points: list[tuple[int, float]] = []
            for entry in scales:
                if not isinstance(entry, Mapping):
                    continue
                scale_raw = entry.get("scale")
                raw_p95 = _get_nested(entry, "recall", "latency", "p95_ms")
                if not isinstance(scale_raw, bool) and isinstance(scale_raw, int) and scale_raw > 0:
                    if raw_p95 is not None:
                        p95 = _as_finite_float(raw_p95)
                        if p95 is None:
                            _add_invalid_metric_finding(
                                findings,
                                defect_class="scaling_and_rss",
                                suite=suite,
                                backend=backend,
                                metric=f"scale_{scale_raw}.recall.p95_ms",
                                raw_val=raw_p95,
                                threshold=th["recall_p95_scale_ratio_max"],
                                comparator="<=",
                            )
                        elif p95 > 0.0:
                            valid_points.append((scale_raw, p95))
                _check_metric_bound(
                    findings,
                    defect_class="scaling_and_rss",
                    suite=suite,
                    backend=backend,
                    metric=f"scale_{scale_raw}.daemon_rss_mib",
                    raw_val=entry.get("daemon_rss_mib"),
                    threshold=th["peak_daemon_rss_mib_max"],
                    comparator="<=",
                    detail_fn=lambda v, sr=scale_raw, lim=th["peak_daemon_rss_mib_max"], be=backend: (
                        f"Efficiency daemon RSS at scale={sr} observed {v:.2f} MiB "
                        f"exceeds ceiling {lim:.2f} MiB on {be}."
                    ),
                )
            valid_points.sort(key=lambda pair: pair[0])
            if len(valid_points) >= 2:
                s_lo, lat_lo = valid_points[0]
                s_hi, lat_hi = valid_points[-1]
                if s_hi > s_lo and lat_lo > 0.0 and lat_hi > 0.0:
                    try:
                        scale_ratio = lat_hi / lat_lo
                        exponent = math.log(scale_ratio) / math.log(s_hi / s_lo)
                    except (OverflowError, ValueError, ZeroDivisionError):
                        scale_ratio = math.inf
                        exponent = math.inf
                    if not math.isfinite(exponent):
                        _add_invalid_metric_finding(
                            findings,
                            defect_class="scaling_and_rss",
                            suite=suite,
                            backend=backend,
                            metric=f"recall_p95_growth_exponent_{s_lo}_to_{s_hi}",
                            raw_val=exponent,
                            threshold=th["latency_growth_exponent_max"],
                            comparator="<=",
                        )
                    elif exponent > th["latency_growth_exponent_max"]:
                        _add_finding(
                            findings,
                            defect_class="scaling_and_rss",
                            suite=suite,
                            backend=backend,
                            metric=f"recall_p95_growth_exponent_{s_lo}_to_{s_hi}",
                            observed=exponent,
                            threshold=th["latency_growth_exponent_max"],
                            comparator="<=",
                            detail=(
                                f"Super-linear recall P95 latency growth from scale {s_lo} "
                                f"({lat_lo:.3f} ms) to {s_hi} ({lat_hi:.3f} ms): exponent "
                                f"{exponent:.3f} exceeds ceiling {th['latency_growth_exponent_max']:.3f}."
                            ),
                        )
                    if not math.isfinite(scale_ratio):
                        _add_invalid_metric_finding(
                            findings,
                            defect_class="scaling_and_rss",
                            suite=suite,
                            backend=backend,
                            metric=f"recall_p95_scale_ratio_{s_lo}_to_{s_hi}",
                            raw_val=scale_ratio,
                            threshold=th["recall_p95_scale_ratio_max"],
                            comparator="<=",
                        )
                    elif scale_ratio > th["recall_p95_scale_ratio_max"]:
                        _add_finding(
                            findings,
                            defect_class="scaling_and_rss",
                            suite=suite,
                            backend=backend,
                            metric=f"recall_p95_scale_ratio_{s_lo}_to_{s_hi}",
                            observed=scale_ratio,
                            threshold=th["recall_p95_scale_ratio_max"],
                            comparator="<=",
                            detail=(
                                f"Recall P95 latency ratio from scale {s_lo} ({lat_lo:.3f} ms) "
                                f"to {s_hi} ({lat_hi:.3f} ms) is {scale_ratio:.2f}x, exceeding "
                                f"ceiling {th['recall_p95_scale_ratio_max']:.2f}x."
                            ),
                        )

        elif suite == "lifecycle":
            legs = result.get("legs")
            if isinstance(legs, Mapping):
                for leg_name, leg_data in sorted(legs.items()):
                    _check_metric_bound(
                        findings,
                        defect_class="scaling_and_rss",
                        suite=suite,
                        backend=backend,
                        metric=f"legs.{leg_name}.daemon_rss_mib",
                        raw_val=_get_nested(leg_data, "daemon_rss_mib"),
                        threshold=th["peak_daemon_rss_mib_max"],
                        comparator="<=",
                        detail_fn=lambda v, ln=leg_name, lim=th["peak_daemon_rss_mib_max"], be=backend: (
                            f"Lifecycle {ln} daemon RSS observed {v:.2f} MiB exceeds "
                            f"ceiling {lim:.2f} MiB on {be}."
                        ),
                    )


def _extract_dolphinbench_raw(db: Mapping[str, Any]) -> dict[str, tuple[Any, bool]]:
    """Return raw present values for `(accuracy, is_pct)`, `total_cost_usd`, `median_latency_ms`."""
    acc_raw: Any = None
    acc_is_pct = False
    if db.get("accuracy") is not None:
        acc_raw = db.get("accuracy")
    elif db.get("accuracy_pct") is not None:
        acc_raw = db.get("accuracy_pct")
        acc_is_pct = True
    elif _get_nested(db, "summary", "accuracy") is not None:
        acc_raw = _get_nested(db, "summary", "accuracy")
    elif _get_nested(db, "summary", "accuracy_pct") is not None:
        acc_raw = _get_nested(db, "summary", "accuracy_pct")
        acc_is_pct = True

    cost_raw: Any = None
    if db.get("total_cost_usd") is not None:
        cost_raw = db.get("total_cost_usd")
    elif _get_nested(db, "summary", "total_cost_usd") is not None:
        cost_raw = _get_nested(db, "summary", "total_cost_usd")
    elif db.get("ingestion_cost_usd") is not None or db.get("tests_cost_usd") is not None:
        ing_raw = db.get("ingestion_cost_usd")
        tst_raw = db.get("tests_cost_usd")
        ing_f = _as_finite_float(ing_raw)
        tst_f = _as_finite_float(tst_raw)
        if ing_f is not None and tst_f is not None:
            cost_raw = ing_f + tst_f
        elif ing_raw is not None and ing_f is None:
            cost_raw = ing_raw
        elif tst_raw is not None and tst_f is None:
            cost_raw = tst_raw

    lat_raw: Any = None
    if db.get("median_latency_ms") is not None:
        lat_raw = db.get("median_latency_ms")
    elif _get_nested(db, "latency", "p50_ms") is not None:
        lat_raw = _get_nested(db, "latency", "p50_ms")
    elif _get_nested(db, "summary", "median_latency_ms") is not None:
        lat_raw = _get_nested(db, "summary", "median_latency_ms")

    return {
        "accuracy": (acc_raw, acc_is_pct),
        "total_cost_usd": (cost_raw, False),
        "median_latency_ms": (lat_raw, False),
    }


def _extract_dolphinbench_summary(db: Mapping[str, Any]) -> dict[str, float | None]:
    """Extract normalized accuracy (0..1), total_cost_usd, and median_latency_ms."""
    raw = _extract_dolphinbench_raw(db)
    acc_raw, acc_is_pct = raw["accuracy"]
    acc_val = _as_finite_float(acc_raw)
    if acc_val is not None:
        if acc_is_pct or acc_val > 1.0:
            acc_val = acc_val / 100.0
    return {
        "accuracy": acc_val,
        "total_cost_usd": _as_finite_float(raw["total_cost_usd"][0]),
        "median_latency_ms": _as_finite_float(raw["median_latency_ms"][0]),
    }


def _triage_token_and_pareto(
    indexed: Mapping[tuple[str, str], dict[str, Any]],
    dolphinbench: Mapping[str, Any] | None,
    th: Mapping[str, float],
    findings: list[dict[str, Any]],
) -> None:
    for (suite, backend), result in sorted(indexed.items()):
        if suite != "efficiency":
            continue
        scales = result.get("scales")
        if not isinstance(scales, list):
            continue
        for entry in scales:
            if not isinstance(entry, Mapping):
                continue
            scale_lbl = entry.get("scale", "unknown")
            _check_metric_bound(
                findings,
                defect_class="token_and_pareto",
                suite=suite,
                backend=backend,
                metric=f"scale_{scale_lbl}.recall.avg_tokens_injected",
                raw_val=_get_nested(entry, "recall", "avg_tokens_injected"),
                threshold=th["avg_tokens_injected_max"],
                comparator="<=",
                detail_fn=lambda v, sl=scale_lbl, lim=th["avg_tokens_injected_max"]: (
                    f"Mem0 Efficiency avg_tokens_injected at scale={sl} observed "
                    f"{v:.2f} tokens, exceeding ceiling {lim:.2f}."
                ),
            )

    if dolphinbench is not None:
        backend = str(dolphinbench.get("backend") or _get_nested(dolphinbench, "identity", "backend") or "sqlite")
        raw = _extract_dolphinbench_raw(dolphinbench)
        acc_raw, acc_is_pct = raw["accuracy"]
        if acc_raw is not None:
            acc_f = _as_finite_float(acc_raw)
            if acc_f is None:
                _add_invalid_metric_finding(
                    findings,
                    defect_class="token_and_pareto",
                    suite="dolphinbench",
                    backend=backend,
                    metric="dolphinbench.accuracy",
                    raw_val=acc_raw,
                    threshold=th["dolphinbench_accuracy_min"],
                    comparator=">=",
                )
            else:
                acc_norm = acc_f / 100.0 if (acc_is_pct or acc_f > 1.0) else acc_f
                _check_metric_bound(
                    findings,
                    defect_class="token_and_pareto",
                    suite="dolphinbench",
                    backend=backend,
                    metric="dolphinbench.accuracy",
                    raw_val=acc_norm,
                    threshold=th["dolphinbench_accuracy_min"],
                    comparator=">=",
                    detail_fn=lambda v, lim=th["dolphinbench_accuracy_min"]: (
                        f"DolphinBench accuracy observed {v*100:.2f}% below Pareto floor {lim*100:.2f}%."
                    ),
                )
        _check_metric_bound(
            findings,
            defect_class="token_and_pareto",
            suite="dolphinbench",
            backend=backend,
            metric="dolphinbench.total_cost_usd",
            raw_val=raw["total_cost_usd"][0],
            threshold=th["dolphinbench_total_cost_usd_max"],
            comparator="<=",
            detail_fn=lambda v, lim=th["dolphinbench_total_cost_usd_max"]: (
                f"DolphinBench total cost observed ${v:.4f} exceeds Pareto ceiling ${lim:.4f}."
            ),
        )
        _check_metric_bound(
            findings,
            defect_class="token_and_pareto",
            suite="dolphinbench",
            backend=backend,
            metric="dolphinbench.median_latency_ms",
            raw_val=raw["median_latency_ms"][0],
            threshold=th["dolphinbench_median_latency_ms_max"],
            comparator="<=",
            detail_fn=lambda v, lim=th["dolphinbench_median_latency_ms_max"]: (
                f"DolphinBench median latency observed {v:.2f} ms exceeds Pareto ceiling {lim:.2f} ms."
            ),
        )


def _triage_concurrency_and_swarm(
    indexed: Mapping[tuple[str, str], dict[str, Any]],
    swarm: Mapping[str, Any] | None,
    th: Mapping[str, float],
    findings: list[dict[str, Any]],
) -> None:
    for (suite, backend), result in sorted(indexed.items()):
        if suite != "efficiency":
            continue
        scales = result.get("scales")
        if not isinstance(scales, list):
            continue
        for entry in scales:
            if not isinstance(entry, Mapping):
                continue
            scale_lbl = entry.get("scale", "unknown")
            conc = _get_nested(entry, "recall", "concurrency")
            if not isinstance(conc, bool) and isinstance(conc, int) and conc >= 8:
                _check_metric_bound(
                    findings,
                    defect_class="concurrency_and_swarm",
                    suite=suite,
                    backend=backend,
                    metric=f"scale_{scale_lbl}.recall.c{conc}_wall_qps",
                    raw_val=_get_nested(entry, "recall", "latency", "wall_qps"),
                    threshold=th["concurrent_qps_min"],
                    comparator=">=",
                    detail_fn=lambda v, c=conc, sl=scale_lbl, lim=th["concurrent_qps_min"], be=backend: (
                        f"{c}-way concurrent recall QPS at scale={sl} observed "
                        f"{v:.2f} QPS, below floor {lim:.2f} QPS on {be}."
                    ),
                )
            _check_metric_bound(
                findings,
                defect_class="concurrency_and_swarm",
                suite=suite,
                backend=backend,
                metric=f"scale_{scale_lbl}.concurrency_qps_drop_ratio",
                raw_val=_get_nested(entry, "concurrency_qps_drop_ratio"),
                threshold=th["concurrent_qps_drop_ratio_max"],
                comparator="<=",
                detail_fn=lambda v, sl=scale_lbl, lim=th["concurrent_qps_drop_ratio_max"]: (
                    f"8-way concurrent QPS drop ratio at scale={sl} observed "
                    f"{v*100:.1f}%, exceeding ceiling {lim*100:.1f}%."
                ),
            )

    if swarm is not None:
        backend_mode = str(swarm.get("backend_mode") or "sqlite")
        records = swarm.get("results")
        if isinstance(records, list):
            for rec in records:
                if not isinstance(rec, Mapping):
                    continue
                scenario = str(rec.get("scenario") or "unknown")
                rec_backend = str(rec.get("backend") or backend_mode)
                for key, lim_key in (
                    ("detection_latency_ms", "swarm_detection_latency_ms_max"),
                    ("containment_latency_ms", "swarm_containment_latency_ms_max"),
                    ("rewind_latency_ms", "swarm_rewind_latency_ms_max"),
                ):
                    _check_metric_bound(
                        findings,
                        defect_class="concurrency_and_swarm",
                        suite="swarm_bench",
                        backend=rec_backend,
                        metric=f"{scenario}.{key}",
                        raw_val=rec.get(key),
                        threshold=th[lim_key],
                        comparator="<=",
                        detail_fn=lambda v, sc=scenario, k=key, lim=th[lim_key], be=rec_backend: (
                            f"SWARM-BENCH scenario {sc!r} {k} observed {v:.2f} ms, "
                            f"exceeding ceiling {lim:.2f} ms on {be}."
                        ),
                    )
                _check_metric_bound(
                    findings,
                    defect_class="concurrency_and_swarm",
                    suite="swarm_bench",
                    backend=rec_backend,
                    metric=f"{scenario}.post_rewind_contaminated_recall_hits",
                    raw_val=rec.get("post_rewind_contaminated_recall_hits"),
                    threshold=th["swarm_contaminated_hits_max"],
                    comparator="<=",
                    severity="critical",
                    detail_fn=lambda v, sc=scenario, be=rec_backend: (
                        f"SWARM-BENCH scenario {sc!r} leaked {int(v)} contaminated "
                        f"recall hit(s) after rewind on {be}."
                    ),
                )
                raw_recov = rec.get("decontaminate_recovery_ok")
                if raw_recov is not None:
                    if not isinstance(raw_recov, bool):
                        _add_invalid_metric_finding(
                            findings,
                            defect_class="concurrency_and_swarm",
                            suite="swarm_bench",
                            backend=rec_backend,
                            metric=f"{scenario}.decontaminate_recovery_ok",
                            raw_val=raw_recov,
                            threshold=1.0,
                            comparator=">=",
                        )
                    elif raw_recov is False:
                        _add_finding(
                            findings,
                            defect_class="concurrency_and_swarm",
                            suite="swarm_bench",
                            backend=rec_backend,
                            metric=f"{scenario}.decontaminate_recovery_ok",
                            observed=0.0,
                            threshold=1.0,
                            comparator=">=",
                            severity="critical",
                            detail=(
                                f"SWARM-BENCH scenario {scenario!r} failed decontamination recovery "
                                f"check on {rec_backend}."
                            ),
                        )


def _render_issue_draft_markdown(finding: Mapping[str, Any]) -> str:
    """Render one ready-to-file GitHub issue draft for milestone `v1.0.1 (Patch 1)`."""
    title = (
        f"[Perf Triage] {finding['defect_class']}: {finding['suite']} "
        f"({finding['backend']}) `{finding['metric']}`"
    )
    lines = [
        f"# {_sanitize_text(title)}",
        "",
        f"- **Milestone:** `{MILESTONE_TARGET}`",
        f"- **Severity:** `{finding['severity'].upper()}`",
        f"- **Defect Class:** `{finding['defect_class']}`",
        f"- **Suite / Backend:** `{finding['suite']}` / `{finding['backend']}`",
        "- **Cross-Links:** Refs #10728, #10719",
        "",
        "## Objective Measurement",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Metric | `{_md_cell(str(finding['metric']))}` |",
        f"| Observed | `{finding['observed']}` |",
        f"| Required Gate | `{finding['comparator']} {finding['threshold']}` |",
        "",
        "## Detail",
        "",
        _sanitize_text(str(finding["detail"])),
        "",
        "## Reproduction",
        "",
        "```bash",
        _sanitize_text(str(finding["repro_cmd"])),
        "```",
        "",
        "## Exit Gate (Closed-Loop Verification)",
        "",
        "Re-run the benchmark suite on a quiet host (`load1 < 2.0`) and execute:",
        "",
        "```bash",
        "python3 benchmarks/v1.0.0-ga/triage_and_report.py triage \\",
        "  --baseline .local-runs/bench-v100/results/v1.0.0-ga-results.json \\",
        "  --out-dir .local-runs/bench-v100/triage --strict",
        "```",
        "",
        "This issue closes only when `exit_gate_passed` is `true` (`0` open findings) "
        "and the finding no longer reproduces on both SQLite WAL and PostgreSQL 19.0 "
        "(+ Apache AGE 1.7.0 + pgvector 0.8.7) where applicable.",
        "",
    ]
    return "\n".join(lines)


def evaluate_triage(
    *,
    baseline: Mapping[str, Any],
    dolphinbench: Mapping[str, Any] | None = None,
    swarm: Mapping[str, Any] | None = None,
    thresholds: Mapping[str, Mapping[str, float]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, float]]]:
    """Evaluate in-memory benchmark artifacts against all 6 defect classes (fail-closed)."""
    th = {k: dict(v) for k, v in (thresholds or DEFAULT_THRESHOLDS).items()}
    indexed = _index_runs(baseline)
    recognized = {suite for suite, _ in indexed.keys() if suite in ALL_TIER1_SUITES}
    if not indexed or not recognized:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "baseline artifact contains zero recognized Tier-1 suite runs "
            f"(expected at least one of: {', '.join(ALL_TIER1_SUITES)})",
        )

    findings: list[dict[str, Any]] = []
    _triage_tail_latency_and_batman(indexed, th["tail_latency_and_batman"], findings)
    _triage_backend_parity(indexed, th["backend_parity"], findings)
    _triage_retrieval_quality(indexed, th["retrieval_quality"], findings)
    _triage_scaling_and_rss(indexed, th["scaling_and_rss"], findings)
    _triage_token_and_pareto(indexed, dolphinbench, th["token_and_pareto"], findings)
    _triage_concurrency_and_swarm(indexed, swarm, th["concurrency_and_swarm"], findings)

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(str(f["severity"]), 99),
            str(f["defect_class"]),
            str(f["suite"]),
            str(f["backend"]),
            str(f["metric"]),
        )
    )
    return findings, th


def run_triage(
    *,
    baseline_path: Path,
    out_dir: Path,
    dolphinbench_path: Path | None = None,
    swarm_path: Path | None = None,
    thresholds: Mapping[str, Mapping[str, float]] | None = None,
) -> tuple[dict[str, Any], Path, list[Path]]:
    """Evaluate benchmark artifacts against all 6 defect classes and write report + issue drafts."""
    safe_out = _validate_disk_output_path(out_dir, label="out_dir")
    raw_drafts_dir = safe_out / "issue_drafts"
    if raw_drafts_dir.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink issue_drafts directory: {_sanitize_text(str(raw_drafts_dir))}",
        )
    drafts_dir = _validate_disk_output_path(raw_drafts_dir, label="issue_drafts")
    if drafts_dir != safe_out / "issue_drafts":
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing issue_drafts directory outside out_dir: {_sanitize_text(str(drafts_dir))}",
        )
    raw_report_file = safe_out / "triage_report.json"
    if raw_report_file.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink triage_report.json path: {_sanitize_text(str(raw_report_file))}",
        )
    _validate_disk_output_path(raw_report_file, label="triage_report.json")

    baseline = _load_json_object(baseline_path, label="baseline")
    dolphinbench = (
        _load_json_object(dolphinbench_path, label="dolphinbench")
        if dolphinbench_path is not None
        else None
    )
    swarm = _load_json_object(swarm_path, label="swarm") if swarm_path is not None else None

    findings, th = evaluate_triage(
        baseline=baseline,
        dolphinbench=dolphinbench,
        swarm=swarm,
        thresholds=thresholds,
    )

    safe_out.mkdir(parents=True, exist_ok=True)
    if raw_drafts_dir.is_symlink():
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing symlink issue_drafts directory: {_sanitize_text(str(raw_drafts_dir))}",
        )
    drafts_dir.mkdir(parents=True, exist_ok=True)
    if drafts_dir.resolve() != safe_out / "issue_drafts":
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            f"refusing issue_drafts directory outside out_dir: {_sanitize_text(str(drafts_dir))}",
        )

    # Clear any stale drafts inside drafts_dir before writing fresh 1:1 drafts.
    for old_md in drafts_dir.glob("*.md"):
        if old_md.is_symlink():
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                f"refusing symlink inside issue_drafts: {_sanitize_text(old_md.name)}",
            )
        if old_md.is_file() and old_md.resolve().parent == drafts_dir:
            old_md.unlink()

    written_drafts: list[Path] = []
    counts_by_class: dict[str, int] = {cls: 0 for cls in DEFECT_CLASSES}
    counts_by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for idx, finding in enumerate(findings, start=1):
        fid = (
            f"perf-{idx:03d}-{_slugify(finding['defect_class'], 28)}-"
            f"{_slugify(finding['suite'], 18)}"
        )
        filename = (
            f"{idx:03d}-{_slugify(finding['defect_class'], 28)}-"
            f"{_slugify(finding['suite'], 16)}-{_slugify(finding['backend'], 18)}.md"
        )
        raw_draft = drafts_dir / filename
        draft_path = _validate_disk_output_path(raw_draft, label="issue draft")
        if draft_path.parent != drafts_dir:
            raise common.BenchError(
                common.ExitCode.GATE_FAILED,
                f"refusing issue draft path escape: {filename}",
            )
        finding["finding_id"] = fid
        finding["issue_draft_filename"] = filename
        draft_path.write_text(_render_issue_draft_markdown(finding), encoding="utf-8")
        written_drafts.append(draft_path)

        counts_by_class[finding["defect_class"]] = counts_by_class.get(finding["defect_class"], 0) + 1
        counts_by_severity[finding["severity"]] = counts_by_severity.get(finding["severity"], 0) + 1

    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at_utc": common.utc_now_iso(),
        "milestone_target": MILESTONE_TARGET,
        "baseline_canonical": bool(baseline.get("canonical") is True),
        "baseline_run_mode": _sanitize_text(str(baseline.get("run_mode", "unknown"))),
        "thresholds": th,
        "finding_count": len(findings),
        "counts_by_class": counts_by_class,
        "counts_by_severity": counts_by_severity,
        "exit_gate_passed": len(findings) == 0,
        "findings": findings,
    }
    report_path = _write_strict_json(raw_report_file, report, label="triage_report.json")
    return report, report_path, written_drafts


# ---------------------------------------------------------------------------
# Data-Driven Peer-Review Markdown & Standalone GitHub Pages HTML Renderer
# ---------------------------------------------------------------------------


def _extract_suite_key_metrics(suite: str, result: Mapping[str, Any]) -> list[tuple[str, float, str, bool]]:
    """Return `(metric_label, numeric_value, unit, lower_is_better)` rows for a suite."""
    rows: list[tuple[str, float, str, bool]] = []
    if suite == "efficiency":
        scales = result.get("scales")
        if isinstance(scales, list) and scales:
            last = scales[-1]
            if isinstance(last, Mapping):
                scale_lbl = _sanitize_text(str(last.get("scale", "?")))
                for label, val, unit, low_good in (
                    (f"Add P95 (scale={scale_lbl})", _get_nested(last, "steady_state_add_latency", "p95_ms"), "ms", True),
                    (f"Recall P95 (scale={scale_lbl})", _get_nested(last, "recall", "latency", "p95_ms"), "ms", True),
                    (f"Recall R@5 (scale={scale_lbl})", _get_nested(last, "recall", "recall_at_5"), "pct", False),
                    (f"Avg Tokens Injected (scale={scale_lbl})", _get_nested(last, "recall", "avg_tokens_injected"), "tok", True),
                    (f"Daemon RSS (scale={scale_lbl})", last.get("daemon_rss_mib"), "MiB", True),
                ):
                    fv = _as_finite_float(val)
                    if fv is not None:
                        rows.append((label, fv, unit, low_good))
    elif suite == "lifecycle":
        base = _get_nested(result, "legs", "baseline_keyword")
        n3 = result.get("n3_batman_overhead")
        for label, val, unit, low_good in (
            ("Store Unsigned P50", _get_nested(base, "store_unsigned", "p50_ms"), "ms", True),
            ("Store Unsigned P95", _get_nested(base, "store_unsigned", "p95_ms"), "ms", True),
            ("Recall P50", _get_nested(base, "recall", "p50_ms"), "ms", True),
            ("Recall P95", _get_nested(base, "recall", "p95_ms"), "ms", True),
            ("KG Query P95", _get_nested(base, "kg_query", "p95_ms"), "ms", True),
            ("Consolidate P95", _get_nested(base, "consolidate", "p95_ms"), "ms", True),
            ("Batman Store P95 Delta", _get_nested(n3, "store_p95_delta_ms"), "ms", True),
            ("Batman Recall P95 Delta", _get_nested(n3, "recall_p95_delta_ms"), "ms", True),
        ):
            fv = _as_finite_float(val)
            if fv is not None:
                rows.append((label, fv, unit, low_good))
    elif suite == "precision_mem":
        m = result.get("metrics")
        for label, val, unit, low_good in (
            ("P@1", _get_nested(m, "precision_at_k", "P@1"), "pct", False),
            ("R@5", _get_nested(m, "recall_at_k", "R@5"), "pct", False),
            ("Exact-Set F1@gold_k", _get_nested(m, "exact_set_f1_at_gold_k"), "pct", False),
            ("Noise@5", _get_nested(m, "noise_rate_at_5"), "pct", True),
            ("FP Contamination@5", _get_nested(m, "fp_contamination_rate_at_5"), "pct", True),
        ):
            fv = _as_finite_float(val)
            if fv is not None:
                rows.append((label, fv, unit, low_good))
    elif suite == "personamem":
        m = result.get("metrics")
        for label, val, unit, low_good in (
            ("Current Trait R@1", _get_nested(m, "current_trait_recall_at_1"), "pct", False),
            ("Current Trait R@5", _get_nested(m, "current_trait_recall_at_5"), "pct", False),
            ("Stale-Fact Suppression", _get_nested(m, "stale_fact_suppression_rate"), "pct", False),
            ("Supersession Inversion", _get_nested(m, "supersession_inversion_rate"), "pct", True),
        ):
            fv = _as_finite_float(val)
            if fv is not None:
                rows.append((label, fv, unit, low_good))
    elif suite == "locomo":
        ov = _get_nested(result, "retrieval_metrics", "overall")
        for label, val, unit, low_good in (
            ("Retrieval R@1", _get_nested(ov, "recall_hit_at_k", "R@1"), "pct", False),
            ("Retrieval R@5", _get_nested(ov, "recall_hit_at_k", "R@5"), "pct", False),
            ("MRR", _get_nested(ov, "mrr"), "score", False),
            ("KG Multi-Hop Path Hit", _get_nested(result, "retrieval_metrics", "kg_multi_hop", "path_hit_rate"), "pct", False),
            ("Temporal Order Accuracy", _get_nested(result, "retrieval_metrics", "temporal_timeline", "order_accuracy"), "pct", False),
            ("Recall P95", _get_nested(result, "recall_latency", "p95_ms"), "ms", True),
        ):
            fv = _as_finite_float(val)
            if fv is not None:
                rows.append((label, fv, unit, low_good))
    elif suite == "longmemeval":
        ov = _get_nested(result, "track_a_retrieval", "overall")
        for label, val, unit, low_good in (
            ("Track-A R@1", _get_nested(ov, "recall_at_k", "R@1"), "pct", False),
            ("Track-A R@5", _get_nested(ov, "recall_at_k", "R@5"), "pct", False),
            ("Track-A R@10", _get_nested(ov, "recall_at_k", "R@10"), "pct", False),
            ("MRR", _get_nested(ov, "mrr"), "score", False),
            ("Recall P95", _get_nested(result, "recall_latency", "p95_ms"), "ms", True),
        ):
            fv = _as_finite_float(val)
            if fv is not None:
                rows.append((label, fv, unit, low_good))
    return rows


def _format_value(val: float | None, unit: str) -> str:
    if val is None:
        return NOT_MEASURED_LABEL
    if unit == "pct":
        return f"{val * 100.0:.2f}%"
    if unit == "ms":
        return f"{val:.3f} ms"
    if unit == "usd":
        return f"${val:.4f}"
    if unit == "tok":
        return f"{val:.1f} tok"
    if unit == "MiB":
        return f"{val:.2f} MiB"
    return f"{val:.4f}"


def _format_delta(
    base_val: float | None, cand_val: float | None, unit: str, lower_is_better: bool
) -> tuple[str, str]:
    """Return `(formatted_delta, css_status)` where css_status is 'good'|'bad'|'neutral'."""
    if base_val is None or cand_val is None:
        return NOT_MEASURED_LABEL, "neutral"
    diff = cand_val - base_val
    if abs(diff) < 1e-9:
        return "0.00 (no change)", "neutral"
    improved = (diff < 0.0) if lower_is_better else (diff > 0.0)
    css = "good" if improved else "bad"
    sign = "+" if diff > 0 else ""
    if unit == "pct":
        return f"{sign}{diff * 100.0:.2f} pp", css
    if unit == "ms":
        pct = f" ({sign}{(diff / base_val) * 100.0:.1f}%)" if base_val > 0 else ""
        return f"{sign}{diff:.3f} ms{pct}", css
    if unit == "usd":
        usd_sign = "+" if diff > 0 else "-"
        return f"{usd_sign}${abs(diff):.4f}", css
    if unit == "tok":
        return f"{sign}{diff:.1f} tok", css
    if unit == "MiB":
        return f"{sign}{diff:.2f} MiB", css
    return f"{sign}{diff:.4f}", css


def _collect_comparison_rows(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any] | None,
    dolphinbench_baseline: Mapping[str, Any] | None,
    dolphinbench_candidate: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Build truthful comparison rows across all Tier-1 suites + optional DolphinBench."""
    base_idx = _index_runs(baseline)
    cand_idx = _index_runs(candidate) if candidate is not None else {}

    backends = sorted({b for _, b in base_idx.keys()} | {b for _, b in cand_idx.keys()})
    if not backends:
        backends = ["sqlite"]

    rows: list[dict[str, Any]] = []
    for suite in ALL_TIER1_SUITES:
        suite_has_any = False
        for backend in backends:
            b_res = base_idx.get((suite, backend))
            c_res = cand_idx.get((suite, backend))
            if b_res is None and c_res is None:
                continue
            suite_has_any = True
            b_metrics = (
                {lbl: (val, unit, low) for lbl, val, unit, low in _extract_suite_key_metrics(suite, b_res)}
                if b_res is not None
                else {}
            )
            c_metrics = (
                {lbl: (val, unit, low) for lbl, val, unit, low in _extract_suite_key_metrics(suite, c_res)}
                if c_res is not None
                else {}
            )
            seen_order: list[str] = list(b_metrics.keys()) + [
                k for k in c_metrics.keys() if k not in b_metrics
            ]
            for lbl in seen_order:
                b_entry = b_metrics.get(lbl)
                c_entry = c_metrics.get(lbl)
                unit = (b_entry or c_entry or (0.0, "score", False))[1]
                low_good = (b_entry or c_entry or (0.0, "score", False))[2]
                b_val = b_entry[0] if b_entry is not None else None
                c_val = c_entry[0] if c_entry is not None else None
                delta_str, css = _format_delta(b_val, c_val, unit, low_good)
                rows.append(
                    {
                        "suite": _sanitize_text(suite),
                        "backend": _sanitize_text(backend),
                        "metric": _sanitize_text(lbl),
                        "baseline_str": _format_value(b_val, unit),
                        "candidate_str": _format_value(c_val, unit) if candidate is not None else None,
                        "delta_str": delta_str if candidate is not None else None,
                        "status": css,
                    }
                )
        if not suite_has_any:
            rows.append(
                {
                    "suite": suite,
                    "backend": "—",
                    "metric": "all metrics",
                    "baseline_str": NOT_MEASURED_LABEL,
                    "candidate_str": NOT_MEASURED_LABEL if candidate is not None else None,
                    "delta_str": NOT_MEASURED_LABEL if candidate is not None else None,
                    "status": "neutral",
                }
            )

    if dolphinbench_baseline is not None or dolphinbench_candidate is not None:
        b_db = _extract_dolphinbench_summary(dolphinbench_baseline) if dolphinbench_baseline else {}
        c_db = _extract_dolphinbench_summary(dolphinbench_candidate) if dolphinbench_candidate else {}
        for key, lbl, unit, low_good in (
            ("accuracy", "Accuracy", "pct", False),
            ("total_cost_usd", "Total Cost (USD)", "usd", True),
            ("median_latency_ms", "Median Latency", "ms", True),
        ):
            b_val = b_db.get(key)
            c_val = c_db.get(key)
            delta_str, css = _format_delta(b_val, c_val, unit, low_good)
            rows.append(
                {
                    "suite": "dolphinbench",
                    "backend": _sanitize_text(
                        str(
                            (dolphinbench_baseline or dolphinbench_candidate or {}).get(
                                "backend", "sqlite"
                            )
                        )
                    ),
                    "metric": _sanitize_text(lbl),
                    "baseline_str": _format_value(b_val, unit),
                    "candidate_str": (
                        _format_value(c_val, unit)
                        if (candidate is not None or dolphinbench_candidate is not None)
                        else None
                    ),
                    "delta_str": (
                        delta_str
                        if (candidate is not None or dolphinbench_candidate is not None)
                        else None
                    ),
                    "status": css,
                }
            )
    else:
        rows.append(
            {
                "suite": "dolphinbench",
                "backend": "—",
                "metric": "Accuracy / Total Cost / Median Latency",
                "baseline_str": NOT_MEASURED_LABEL,
                "candidate_str": NOT_MEASURED_LABEL if candidate is not None else None,
                "delta_str": NOT_MEASURED_LABEL if candidate is not None else None,
                "status": "neutral",
            }
        )

    return rows


def _sanitize_manifest_for_display(artifact: Mapping[str, Any]) -> dict[str, str]:
    manifest = artifact.get("manifest") if isinstance(artifact.get("manifest"), Mapping) else {}
    load_avg = manifest.get("load_avg") if isinstance(manifest.get("load_avg"), Mapping) else {}
    features = manifest.get("binary_features")
    feat_str = ", ".join(str(x) for x in features) if isinstance(features, list) and features else "default"
    return {
        "canonical": "CANONICAL (quiet host)" if artifact.get("canonical") is True else "NON-CANONICAL (smoke / busy-host override)",
        "run_mode": _sanitize_text(str(artifact.get("run_mode", "unknown"))),
        "generated_at_utc": _sanitize_text(str(manifest.get("generated_at_utc", "unknown"))),
        "binary_version": _sanitize_text(str(manifest.get("binary_version", "unknown"))),
        "binary_path": _sanitize_text(str(manifest.get("binary_path", "unknown"))),
        "git_sha": _sanitize_text(str(manifest.get("git_sha", "unknown"))),
        "binary_features": _sanitize_text(feat_str),
        "cpu_model": _sanitize_text(str(manifest.get("cpu_model", "unknown"))),
        "logical_cores": _sanitize_text(str(manifest.get("logical_cores", "unknown"))),
        "ram_total_gib": _sanitize_text(str(manifest.get("ram_total_gib", "unknown"))),
        "os_kernel": _sanitize_text(f"{manifest.get('os', 'unknown')} {manifest.get('kernel', '')}".strip()),
        "load1": _sanitize_text(str(load_avg.get("load1", "unknown"))),
    }


def _non_applicable_rows(baseline: Mapping[str, Any]) -> list[dict[str, str]]:
    raw = baseline.get("non_applicable_benchmarks")
    items = raw if isinstance(raw, list) and raw else list(common.NON_APPLICABLE_BENCHMARKS)
    out: list[dict[str, str]] = []
    for item in items:
        if isinstance(item, Mapping):
            out.append(
                {
                    "benchmark": _sanitize_text(str(item.get("benchmark", ""))),
                    "category": _sanitize_text(str(item.get("category", ""))),
                    "verdict": _sanitize_text(str(item.get("verdict", ""))),
                    "rationale": _sanitize_text(str(item.get("rationale", ""))),
                }
            )
    return out


def render_peer_review_markdown(
    *,
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any] | None = None,
    dolphinbench_baseline: Mapping[str, Any] | None = None,
    dolphinbench_candidate: Mapping[str, Any] | None = None,
) -> str:
    """Render truthful peer-review Markdown (`docs/benchmarks/v1.0.0-ga-benchmark-suite.md`)."""
    has_cand = candidate is not None or dolphinbench_candidate is not None
    b_meta = _sanitize_manifest_for_display(baseline)
    c_meta = _sanitize_manifest_for_display(candidate) if candidate is not None else None
    is_canonical = (
        baseline.get("canonical") is True
        and (candidate is None or candidate.get("canonical") is True)
        and (dolphinbench_baseline is None or dolphinbench_baseline.get("canonical", True) is True)
        and (
            dolphinbench_candidate is None
            or dolphinbench_candidate.get("canonical", True) is True
        )
    )
    rows = _collect_comparison_rows(
        baseline, candidate, dolphinbench_baseline, dolphinbench_candidate
    )
    non_app = _non_applicable_rows(baseline)

    lines: list[str] = [
        "# ai-memory v1.0.0 GA — Peer-Review Benchmark Suite Report",
        "",
    ]
    if not is_canonical:
        lines.extend(
            [
                "> **WARNING — NON-CANONICAL RUN:** One or more input artifacts were produced "
                "with `--smoke` or `--allow-busy` (`canonical: false`). Do NOT publish these "
                "numbers as canonical leaderboard claims; re-run on a quiet host (`load1 < 2.0`).",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "> **PROVENANCE BADGE:** `CANONICAL` — executed on a quiet host (`load1 < 2.0`) "
                "with deterministic zero-LLM-judge scoring.",
                "",
            ]
        )

    lines.extend(
        [
            "## Hardware, OS, Toolchain & Load Manifest",
            "",
            "| Field | v1.0.0 GA Baseline |" + (" v1.0.1 (Patch 1) Candidate |" if c_meta else ""),
            "|---|---|" + ("---|" if c_meta else ""),
        ]
    )
    for label, key in (
        ("Canonical Status", "canonical"),
        ("Run Mode", "run_mode"),
        ("Generated (UTC)", "generated_at_utc"),
        ("Binary Version", "binary_version"),
        ("Binary Path", "binary_path"),
        ("Git SHA", "git_sha"),
        ("Features", "binary_features"),
        ("CPU", "cpu_model"),
        ("Logical Cores", "logical_cores"),
        ("Total RAM (GiB)", "ram_total_gib"),
        ("OS / Kernel", "os_kernel"),
        ("Host Load (1m)", "load1"),
    ):
        row = f"| {label} | `{_md_cell(b_meta[key])}` |"
        if c_meta is not None:
            row += f" `{_md_cell(c_meta[key])}` |"
        lines.append(row)

    lines.extend(
        [
            "",
            "## Benchmark Results"
            + (" (`v1.0.0 GA` vs `v1.0.1 (Patch 1)`)" if has_cand else " (`v1.0.0 GA`)"),
            "",
            "Every cell below is populated strictly from the input JSON artifact(s). Suites not "
            f"present in an artifact are marked `{NOT_MEASURED_LABEL}` (zero extrapolation).",
            "",
        ]
    )
    if has_cand:
        lines.extend(
            [
                "| Suite | Backend | Metric | v1.0.0 GA | v1.0.1 (Patch 1) | Delta |",
                "|---|---|---|---|---|---|",
            ]
        )
        for r in rows:
            lines.append(
                f"| `{_md_cell(r['suite'])}` | `{_md_cell(r['backend'])}` | {_md_cell(r['metric'])} | "
                f"{_md_cell(r['baseline_str'])} | {_md_cell(r['candidate_str'] or NOT_MEASURED_LABEL)} | "
                f"{_md_cell(r['delta_str'] or NOT_MEASURED_LABEL)} |"
            )
    else:
        lines.extend(
            [
                "| Suite | Backend | Metric | v1.0.0 GA |",
                "|---|---|---|---|",
            ]
        )
        for r in rows:
            lines.append(
                f"| `{_md_cell(r['suite'])}` | `{_md_cell(r['backend'])}` | {_md_cell(r['metric'])} | {_md_cell(r['baseline_str'])} |"
            )

    lines.extend(
        [
            "",
            "## Scope & Non-Applicable Benchmarks",
            "",
            "The benchmarks below require vision/multimodal document rendering or audio/video "
            "pipelines outside `ai-memory`'s text, structured-JSON, temporal-KG, and vector "
            "memory substrate (SQLite WAL and PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7):",
            "",
            "| Benchmark | Category | Verdict | Honest Technical Rationale |",
            "|---|---|---|---|",
        ]
    )
    for item in non_app:
        lines.append(
            f"| **{_md_cell(item['benchmark'])}** | {_md_cell(item['category'])} | "
            f"{_md_cell(item['verdict'])} | {_md_cell(item['rationale'])} |"
        )

    lines.extend(
        [
            "",
            "## Peer-Review One-Command Replay",
            "",
            "```bash",
            "# 1. Run full Tier-1 deterministic benchmark suite (zero LLM judge)",
            "python3 benchmarks/v1.0.0-ga/run_all.py \\",
            "  --suites all --backends sqlite,postgres \\",
            "  --output-dir .local-runs/bench-v100/results",
            "",
            "# 2. Run closed-loop triage gate (exits non-zero if any defect class breaches)",
            "python3 benchmarks/v1.0.0-ga/triage_and_report.py triage \\",
            "  --baseline .local-runs/bench-v100/results/v1.0.0-ga-results.json \\",
            "  --out-dir .local-runs/bench-v100/triage --strict",
            "",
            "# 3. Re-render Markdown + standalone GitHub Pages HTML",
            "python3 benchmarks/v1.0.0-ga/triage_and_report.py render \\",
            "  --baseline .local-runs/bench-v100/results/v1.0.0-ga-results.json \\",
            "  --md-out .local-runs/bench-v100/report/v1.0.0-ga-benchmark-suite.md \\",
            "  --html-out .local-runs/bench-v100/report/benchmarks.html",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def render_github_pages_html(
    *,
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any] | None = None,
    dolphinbench_baseline: Mapping[str, Any] | None = None,
    dolphinbench_candidate: Mapping[str, Any] | None = None,
) -> str:
    """Render standalone GitHub Pages HTML (`docs/benchmarks.html`) with zero external CDNs."""
    esc = lambda s: html.escape(str(s), quote=True)  # noqa: E731
    has_cand = candidate is not None or dolphinbench_candidate is not None
    b_meta = _sanitize_manifest_for_display(baseline)
    c_meta = _sanitize_manifest_for_display(candidate) if candidate is not None else None
    is_canonical = (
        baseline.get("canonical") is True
        and (candidate is None or candidate.get("canonical") is True)
        and (dolphinbench_baseline is None or dolphinbench_baseline.get("canonical", True) is True)
        and (
            dolphinbench_candidate is None
            or dolphinbench_candidate.get("canonical", True) is True
        )
    )
    rows = _collect_comparison_rows(
        baseline, candidate, dolphinbench_baseline, dolphinbench_candidate
    )
    non_app = _non_applicable_rows(baseline)

    badge_cls = "badge-canonical" if is_canonical else "badge-noncanonical"
    badge_text = (
        "CANONICAL — QUIET HOST VERIFIED"
        if is_canonical
        else "NON-CANONICAL / SMOKE ARTIFACT — DO NOT PUBLISH AS CANONICAL"
    )
    watermark_html = ""
    if not is_canonical:
        watermark_html = (
            '<div class="watermark" role="alert">'
            "<strong>NON-CANONICAL WATERMARK:</strong> One or more input artifacts were generated "
            "under smoke or busy-host override mode (<code>canonical: false</code>). "
            "Re-run on a quiet host (<code>load1 &lt; 2.0</code>) for canonical publication."
            "</div>"
        )

    manifest_rows_html: list[str] = []
    for label, key in (
        ("Canonical Status", "canonical"),
        ("Run Mode", "run_mode"),
        ("Generated (UTC)", "generated_at_utc"),
        ("Binary Version", "binary_version"),
        ("Binary Path", "binary_path"),
        ("Git SHA", "git_sha"),
        ("Features", "binary_features"),
        ("CPU", "cpu_model"),
        ("Logical Cores", "logical_cores"),
        ("Total RAM (GiB)", "ram_total_gib"),
        ("OS / Kernel", "os_kernel"),
        ("Host Load (1m)", "load1"),
    ):
        cand_td = f"<td><code>{esc(c_meta[key])}</code></td>" if c_meta is not None else ""
        manifest_rows_html.append(
            f"<tr><td>{esc(label)}</td><td><code>{esc(b_meta[key])}</code></td>{cand_td}</tr>"
        )

    bench_rows_html: list[str] = []
    for r in rows:
        if has_cand:
            delta_cls = (
                "delta-good"
                if r["status"] == "good"
                else ("delta-bad" if r["status"] == "bad" else "delta-neutral")
            )
            bench_rows_html.append(
                "<tr>"
                f"<td><code>{esc(r['suite'])}</code></td>"
                f"<td><code>{esc(r['backend'])}</code></td>"
                f"<td>{esc(r['metric'])}</td>"
                f"<td class=\"mono\">{esc(r['baseline_str'])}</td>"
                f"<td class=\"mono\">{esc(r['candidate_str'] or NOT_MEASURED_LABEL)}</td>"
                f"<td class=\"mono {delta_cls}\">{esc(r['delta_str'] or NOT_MEASURED_LABEL)}</td>"
                "</tr>"
            )
        else:
            bench_rows_html.append(
                "<tr>"
                f"<td><code>{esc(r['suite'])}</code></td>"
                f"<td><code>{esc(r['backend'])}</code></td>"
                f"<td>{esc(r['metric'])}</td>"
                f"<td class=\"mono\">{esc(r['baseline_str'])}</td>"
                "</tr>"
            )

    non_app_html = [
        "<tr>"
        f"<td><strong>{esc(item['benchmark'])}</strong></td>"
        f"<td>{esc(item['category'])}</td>"
        f"<td><code>{esc(item['verdict'])}</code></td>"
        f"<td>{esc(item['rationale'])}</td>"
        "</tr>"
        for item in non_app
    ]

    manifest_head_cand = "<th>v1.0.1 (Patch 1) Candidate</th>" if c_meta is not None else ""
    bench_head_cand = (
        "<th>v1.0.1 (Patch 1)</th><th>Delta</th>" if has_cand else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>ai-memory v1.0.0 GA — Peer-Review Benchmark Suite</title>
<meta name="description" content="Data-driven peer-review benchmarks for ai-memory v1.0.0 GA on SQLite WAL and PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7.">
<meta name="theme-color" content="#0c0b08">
<style>
:root{{
  --bg:#0c0b08; --bg2:#120f0a; --panel:#15130e; --raise:#191610;
  --ink:#f3eee3; --ink-soft:#988f7f; --ink-mid:#bdb2a0; --line:#2a2619;
  --accent:#e3ad33; --accent-soft:#241c0c; --accent-ink:#f2c968;
  --teal:#3d7565; --teal-soft:#12251f; --teal-ink:#8fd0bd;
  --good:#4cba86; --good-soft:#12251f;
  --critical:#f0607d; --critical-soft:#2c1017;
  --sans:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  --mono:ui-monospace,'SFMono-Regular',Menlo,Consolas,monospace;
}}
@media (prefers-color-scheme:light){{:root{{
  --bg:#f4f0e8; --bg2:#ebe4d6; --panel:#fcf9f3; --raise:#f8f4ec;
  --ink:#1a1712; --ink-soft:#7a7161; --ink-mid:#544b3d; --line:#ddd4c2;
  --accent:#b07d10; --accent-soft:#f2e8cf; --accent-ink:#6e4f0f;
  --teal:#1c5245; --teal-soft:#dfeae3; --teal-ink:#134034;
  --good:#1f6547; --good-soft:#dbeee5;
  --critical:#c5344c; --critical-soft:#f7dee3;
}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);line-height:1.6}}
.wrap{{max-width:1120px;margin:0 auto;padding:0 24px}}
header{{padding:48px 0 32px;border-bottom:1px solid var(--line);background:radial-gradient(80% 70% at 85% 0,var(--accent-soft),transparent 65%)}}
h1{{margin:14px 0 10px;font-size:clamp(28px,4.5vw,48px);line-height:1.08;letter-spacing:-.025em}}
h2{{margin:0 0 14px;font-size:clamp(20px,2.8vw,28px);letter-spacing:-.02em}}
.eyebrow{{font-family:var(--mono);font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--accent-ink);font-weight:700}}
.subtitle{{color:var(--ink-mid);max-width:74ch;margin:0}}
.badge{{display:inline-block;margin-top:16px;padding:6px 14px;border-radius:999px;font-family:var(--mono);font-size:12px;font-weight:700;letter-spacing:.04em}}
.badge-canonical{{background:var(--good-soft);color:var(--good);border:1px solid var(--good)}}
.badge-noncanonical{{background:var(--critical-soft);color:var(--critical);border:1px solid var(--critical)}}
.watermark{{margin:20px 0 0;padding:14px 18px;border-radius:12px;background:var(--critical-soft);border:1px solid var(--critical);color:var(--ink);font-size:14px}}
section{{padding:38px 0;border-bottom:1px solid var(--line)}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:14px}}
th,td{{padding:11px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
th{{font-family:var(--mono);font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--ink-soft);background:var(--bg2)}}
tr:last-child td{{border-bottom:0}}
code,.mono{{font-family:var(--mono);font-size:13px}}
.delta-good{{color:var(--good);font-weight:700}}
.delta-bad{{color:var(--critical);font-weight:700}}
.delta-neutral{{color:var(--ink-soft)}}
pre{{margin:0;padding:18px;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow-x:auto;font-family:var(--mono);font-size:13px;line-height:1.55}}
footer{{padding:28px 0 44px;color:var(--ink-soft);font-family:var(--mono);font-size:12px}}
</style>
</head>
<body>
<header>
  <div class="wrap">
    <div class="eyebrow">ai-memory &middot; Peer-Review Benchmark Suite (#10728)</div>
    <h1>v1.0.0 GA Deterministic Benchmark Report</h1>
    <p class="subtitle">Data-driven benchmark evidence for <strong>ai-memory</strong> across SQLite WAL and PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7. Every value is populated strictly from recorded JSON artifacts with zero extrapolation.</p>
    <div class="badge {badge_cls}">{esc(badge_text)}</div>
    {watermark_html}
  </div>
</header>
<main class="wrap">
  <section id="manifest">
    <h2>Hardware, OS, Toolchain &amp; Load Manifest</h2>
    <div class="card">
      <table>
        <thead><tr><th>Field</th><th>v1.0.0 GA Baseline</th>{manifest_head_cand}</tr></thead>
        <tbody>
          {"".join(manifest_rows_html)}
        </tbody>
      </table>
    </div>
  </section>
  <section id="results">
    <h2>Benchmark Results{" (v1.0.0 GA vs v1.0.1 Patch 1)" if has_cand else " (v1.0.0 GA)"}</h2>
    <div class="card">
      <table>
        <thead><tr><th>Suite</th><th>Backend</th><th>Metric</th><th>v1.0.0 GA</th>{bench_head_cand}</tr></thead>
        <tbody>
          {"".join(bench_rows_html)}
        </tbody>
      </table>
    </div>
  </section>
  <section id="scope">
    <h2>Scope &amp; Non-Applicable Benchmarks</h2>
    <div class="card">
      <table>
        <thead><tr><th>Benchmark</th><th>Category</th><th>Verdict</th><th>Honest Technical Rationale</th></tr></thead>
        <tbody>
          {"".join(non_app_html)}
        </tbody>
      </table>
    </div>
  </section>
  <section id="replay">
    <h2>Peer-Review One-Command Replay</h2>
    <pre><code># 1. Run full Tier-1 deterministic benchmark suite (zero LLM judge)
python3 benchmarks/v1.0.0-ga/run_all.py \\
  --suites all --backends sqlite,postgres \\
  --output-dir .local-runs/bench-v100/results

# 2. Run closed-loop triage gate (non-zero exit when any defect class breaches)
python3 benchmarks/v1.0.0-ga/triage_and_report.py triage \\
  --baseline .local-runs/bench-v100/results/v1.0.0-ga-results.json \\
  --out-dir .local-runs/bench-v100/triage --strict</code></pre>
  </section>
</main>
<footer>
  <div class="wrap">Generated by benchmarks/v1.0.0-ga/triage_and_report.py &middot; Schema v{esc(REPORT_SCHEMA_VERSION)} &middot; Zero external CDN assets</div>
</footer>
</body>
</html>
"""


def run_render(
    *,
    baseline_path: Path,
    md_out: Path,
    html_out: Path,
    candidate_path: Path | None = None,
    dolphinbench_baseline_path: Path | None = None,
    dolphinbench_candidate_path: Path | None = None,
) -> tuple[Path, Path]:
    """Render both peer-review Markdown and standalone GitHub Pages HTML to disk-backed paths."""
    safe_md = _validate_disk_output_path(md_out, label="Markdown output")
    safe_html = _validate_disk_output_path(html_out, label="HTML output")

    baseline = _load_json_object(baseline_path, label="baseline")
    candidate = (
        _load_json_object(candidate_path, label="candidate")
        if candidate_path is not None
        else None
    )
    db_base = (
        _load_json_object(dolphinbench_baseline_path, label="dolphinbench-baseline")
        if dolphinbench_baseline_path is not None
        else None
    )
    db_cand = (
        _load_json_object(dolphinbench_candidate_path, label="dolphinbench-candidate")
        if dolphinbench_candidate_path is not None
        else None
    )

    md_text = render_peer_review_markdown(
        baseline=baseline,
        candidate=candidate,
        dolphinbench_baseline=db_base,
        dolphinbench_candidate=db_cand,
    )
    html_text = render_github_pages_html(
        baseline=baseline,
        candidate=candidate,
        dolphinbench_baseline=db_base,
        dolphinbench_candidate=db_cand,
    )

    safe_md.parent.mkdir(parents=True, exist_ok=True)
    safe_html.parent.mkdir(parents=True, exist_ok=True)
    safe_md.write_text(md_text, encoding="utf-8")
    safe_html.write_text(html_text, encoding="utf-8")
    return safe_md, safe_html


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Closed-Loop Performance Triage & Peer-Review Report Engine (#10728)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    triage_p = sub.add_parser(
        "triage",
        help="Evaluate benchmark JSONs across all 6 defect classes and emit triage_report.json + issue_drafts/*.md.",
    )
    triage_p.add_argument("--baseline", required=True, help="Path to run_all.py consolidated JSON.")
    triage_p.add_argument("--dolphinbench", default=None, help="Optional DolphinBench summary JSON.")
    triage_p.add_argument("--swarm", default=None, help="Optional SWARM-BENCH JSON.")
    triage_p.add_argument(
        "--out-dir",
        required=True,
        help="Disk-backed output directory for triage_report.json and issue_drafts/*.md.",
    )
    triage_p.add_argument(
        "--thresholds",
        default=None,
        help="Optional JSON file overriding default defect-class thresholds.",
    )
    triage_p.add_argument(
        "--set",
        dest="overrides",
        action="append",
        default=[],
        help="Repeatable threshold override in <defect_class>.<key>=<value> form.",
    )
    triage_p.add_argument(
        "--strict",
        action="store_true",
        help="Fail closed (exit code 1 / GATE_FAILED) when finding_count > 0.",
    )

    render_p = sub.add_parser(
        "render",
        help="Render truthful peer-review Markdown and standalone GitHub Pages HTML.",
    )
    render_p.add_argument("--baseline", required=True, help="v1.0.0 GA consolidated run_all JSON.")
    render_p.add_argument("--candidate", default=None, help="Optional v1.0.1 Patch 1 consolidated JSON.")
    render_p.add_argument("--dolphinbench-baseline", default=None, help="Optional v1.0.0 DolphinBench JSON.")
    render_p.add_argument("--dolphinbench-candidate", default=None, help="Optional v1.0.1 DolphinBench JSON.")
    render_p.add_argument("--md-out", required=True, help="Disk-backed Markdown output path.")
    render_p.add_argument("--html-out", required=True, help="Disk-backed HTML output path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "triage":
            thresholds = load_thresholds(
                thresholds_file=Path(args.thresholds) if args.thresholds else None,
                cli_overrides=args.overrides,
            )
            report, report_path, drafts = run_triage(
                baseline_path=Path(args.baseline),
                out_dir=Path(args.out_dir),
                dolphinbench_path=Path(args.dolphinbench) if args.dolphinbench else None,
                swarm_path=Path(args.swarm) if args.swarm else None,
                thresholds=thresholds,
            )
            print(
                f"triage_and_report OK: wrote {report_path} "
                f"(findings={report['finding_count']}, drafts={len(drafts)}, "
                f"exit_gate_passed={report['exit_gate_passed']})"
            )
            if args.strict and not report["exit_gate_passed"]:
                return int(common.ExitCode.GATE_FAILED)
            return int(common.ExitCode.OK)

        if args.command == "render":
            md_path, html_path = run_render(
                baseline_path=Path(args.baseline),
                candidate_path=Path(args.candidate) if args.candidate else None,
                dolphinbench_baseline_path=(
                    Path(args.dolphinbench_baseline) if args.dolphinbench_baseline else None
                ),
                dolphinbench_candidate_path=(
                    Path(args.dolphinbench_candidate) if args.dolphinbench_candidate else None
                ),
                md_out=Path(args.md_out),
                html_out=Path(args.html_out),
            )
            print(f"triage_and_report OK: rendered {md_path} and {html_path}")
            return int(common.ExitCode.OK)

        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, f"unsupported command: {args.command}"
        )
    except common.BenchError as exc:
        print(f"triage_and_report: error: {exc.message}", file=sys.stderr)
        return int(exc.code)


if __name__ == "__main__":
    sys.exit(main())
