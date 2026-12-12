#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unittest suite for triage_and_report.py (#10728).

Invocation:
    python3 benchmarks/v1.0.0-ga/tests/test_triage_and_report.py -v
    python3 -m unittest discover -s benchmarks/v1.0.0-ga/tests -p 'test_*.py' -v

Runs 100% offline with Python 3.12+ stdlib only, zero Cargo builds, zero paid
API calls, and zero `/tmp` or `tmpfs` writes.
"""

from __future__ import annotations

import io
import json
import sys
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parents[1])
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402
import triage_and_report as tar  # noqa: E402

REPO_ROOT = common.default_repo_root()


def _make_healthy_run_all(*, canonical: bool = True, include_postgres: bool = True) -> dict[str, Any]:
    """Build a synthetic consolidated run_all.py artifact passing all 6 defect-class gates."""
    runs: list[dict[str, Any]] = [
        {
            "suite": "efficiency",
            "backend": "sqlite",
            "result": {
                "scales": [
                    {
                        "scale": 1000,
                        "steady_state_add_latency": {"p50_ms": 2.0, "p95_ms": 5.0, "p99_ms": 9.0},
                        "recall": {
                            "concurrency": 8,
                            "latency": {"p50_ms": 3.0, "p95_ms": 6.0, "p99_ms": 12.0, "wall_qps": 420.0},
                            "avg_tokens_injected": 620.0,
                            "recall_at_5": 0.96,
                        },
                        "concurrency_qps_drop_ratio": 0.08,
                        "daemon_rss_mib": 48.0,
                    },
                    {
                        "scale": 100000,
                        "steady_state_add_latency": {"p50_ms": 3.5, "p95_ms": 9.5, "p99_ms": 18.0},
                        "recall": {
                            "concurrency": 8,
                            "latency": {"p50_ms": 6.0, "p95_ms": 14.0, "p99_ms": 25.0, "wall_qps": 280.0},
                            "avg_tokens_injected": 740.0,
                            "recall_at_5": 0.94,
                        },
                        "concurrency_qps_drop_ratio": 0.12,
                        "daemon_rss_mib": 145.0,
                    },
                ]
            },
        },
        {
            "suite": "lifecycle",
            "backend": "sqlite",
            "result": {
                "legs": {
                    "baseline_keyword": {
                        "store_unsigned": {"p50_ms": 2.1, "p95_ms": 6.2, "p99_ms": 12.0},
                        "recall": {"p50_ms": 3.0, "p95_ms": 8.0, "p99_ms": 15.0},
                        "consolidate": {"p50_ms": 12.0, "p95_ms": 30.0, "p99_ms": 45.0},
                        "kg_query": {"p50_ms": 4.0, "p95_ms": 11.0, "p99_ms": 18.0},
                        "reflect": {
                            "depth_1": {"latency_ms": 15.0},
                            "depth_2": {"latency_ms": 22.0},
                        },
                        "daemon_rss_mib": 64.0,
                    }
                },
                "n3_batman_overhead": {
                    "batman_store_mode": "ed25519_attested_asi_hard",
                    "store_p50_delta_ms": 2.0,
                    "store_p95_delta_ms": 4.5,
                    "recall_p50_delta_ms": 0.5,
                    "recall_p95_delta_ms": 1.2,
                },
            },
        },
        {
            "suite": "precision_mem",
            "backend": "sqlite",
            "result": {
                "metrics": {
                    "precision_at_k": {"P@1": 0.94, "P@5": 0.88},
                    "recall_at_k": {"R@5": 0.95},
                    "exact_set_f1_at_gold_k": 0.92,
                    "noise_rate_at_5": 0.10,
                    "fp_contamination_rate_at_5": 0.05,
                }
            },
        },
        {
            "suite": "personamem",
            "backend": "sqlite",
            "result": {
                "metrics": {
                    "current_trait_recall_at_1": 0.90,
                    "current_trait_recall_at_5": 0.97,
                    "stale_fact_suppression_rate": 0.94,
                    "supersession_inversion_rate": 0.03,
                }
            },
        },
        {
            "suite": "locomo",
            "backend": "sqlite",
            "result": {
                "retrieval_metrics": {
                    "overall": {"recall_hit_at_k": {"R@1": 0.78, "R@5": 0.91}, "mrr": 0.835},
                    "kg_multi_hop": {"path_hit_rate": 0.88},
                    "temporal_timeline": {"order_accuracy": 0.92},
                },
                "recall_latency": {"p50_ms": 5.0, "p95_ms": 12.0, "p99_ms": 20.0},
            },
        },
        {
            "suite": "longmemeval",
            "backend": "sqlite",
            "result": {
                "track_a_retrieval": {
                    "overall": {
                        "recall_at_k": {"R@1": 0.72, "R@5": 0.91, "R@10": 0.95},
                        "mrr": 0.812,
                    }
                },
                "recall_latency": {"p50_ms": 6.5, "p95_ms": 15.0, "p99_ms": 26.0},
            },
        },
    ]

    if include_postgres:
        runs.append(
            {
                "suite": "longmemeval",
                "backend": "postgres",
                "result": {
                    "track_a_retrieval": {
                        "overall": {
                            "recall_at_k": {"R@1": 0.71, "R@5": 0.90, "R@10": 0.94},
                            "mrr": 0.805,
                        }
                    },
                    "recall_latency": {"p50_ms": 11.0, "p95_ms": 24.0, "p99_ms": 40.0},
                },
            }
        )

    return {
        "schema_version": "1.0.0",
        "suite": "ai-memory-v1.0.0-ga-tier1",
        "canonical": canonical,
        "run_mode": "canonical_quiet_host" if canonical else "smoke_non_canonical",
        "manifest": {
            "generated_at_utc": "2026-12-12T20:00:00Z",
            "binary_version": "ai-memory 1.0.0",
            "binary_path": "/usr/local/bin/ai-memory",
            "git_sha": "90dd1b49f0000000000000000000000000000000",
            "binary_features": ["sal", "sal-postgres"],
            "cpu_model": "AMD Ryzen 9 9950X",
            "logical_cores": 32,
            "ram_total_gib": 96.0,
            "os": "Linux",
            "kernel": "6.14",
            "load_avg": {"load1": 0.42, "load5": 0.35, "load15": 0.30},
        },
        "runs": runs,
        "non_applicable_benchmarks": list(common.NON_APPLICABLE_BENCHMARKS),
    }


def _make_healthy_dolphinbench() -> dict[str, Any]:
    return {
        "backend": "sqlite",
        "accuracy": 0.84,
        "total_cost_usd": 4.25,
        "median_latency_ms": 1250.0,
    }


def _make_healthy_swarm() -> dict[str, Any]:
    return {
        "backend_mode": "sqlite",
        "results": [
            {
                "scenario": "quarantine_and_rewind",
                "backend": "sqlite",
                "detection_latency_ms": 45.0,
                "containment_latency_ms": 120.0,
                "rewind_latency_ms": 210.0,
                "post_rewind_contaminated_recall_hits": 0,
                "decontaminate_recovery_ok": True,
            }
        ],
    }


class TestTriageAndReportEngine(unittest.TestCase):
    """Tests for closed-loop triage (all 6 defect classes) and Markdown/HTML rendering."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "triage-unit")
        self.work_dir = self.scratch / f"case-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def _write_json(self, name: str, payload: dict[str, Any]) -> Path:
        p = self.work_dir / name
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return p

    def test_triage_all_healthy_passes_strict_gate_with_zero_drafts(self) -> None:
        base_p = self._write_json("healthy.json", _make_healthy_run_all())
        db_p = self._write_json("db_healthy.json", _make_healthy_dolphinbench())
        sw_p = self._write_json("sw_healthy.json", _make_healthy_swarm())
        out_dir = self.work_dir / "triage-ok"
        stale_dir = out_dir / "issue_drafts"
        stale_dir.mkdir(parents=True, exist_ok=True)
        (stale_dir / "stale-old-draft.md").write_text("stale", encoding="utf-8")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--dolphinbench",
                    str(db_p),
                    "--swarm",
                    str(sw_p),
                    "--out-dir",
                    str(out_dir),
                    "--strict",
                ]
            )
        self.assertEqual(rc, int(common.ExitCode.OK))
        report = json.loads((out_dir / "triage_report.json").read_text(encoding="utf-8"))
        self.assertTrue(report["exit_gate_passed"])
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(list(stale_dir.glob("*.md")), [])

    def test_triage_triggers_all_six_defect_classes_and_strict_fails_closed(self) -> None:
        bad = _make_healthy_run_all(canonical=True, include_postgres=True)
        # 1) tail_latency_and_batman breach: lifecycle store P95 + Batman delta
        lc_res = [r for r in bad["runs"] if r["suite"] == "lifecycle"][0]["result"]
        lc_res["legs"]["baseline_keyword"]["store_unsigned"]["p95_ms"] = 80.0
        lc_res["n3_batman_overhead"]["store_p95_delta_ms"] = 25.0

        # 2) backend_parity breach: PG recall latency ratio 5x + recall drift 0.15
        pg_lme = [r for r in bad["runs"] if r["suite"] == "longmemeval" and r["backend"] == "postgres"][0]["result"]
        pg_lme["recall_latency"]["p95_ms"] = 90.0
        pg_lme["track_a_retrieval"]["overall"]["recall_at_k"]["R@5"] = 0.72

        # 3) retrieval_quality breach: precision_mem noise + personamem stale suppression
        pm_res = [r for r in bad["runs"] if r["suite"] == "precision_mem"][0]["result"]
        pm_res["metrics"]["noise_rate_at_5"] = 0.45
        pers_res = [r for r in bad["runs"] if r["suite"] == "personamem"][0]["result"]
        pers_res["metrics"]["stale_fact_suppression_rate"] = 0.60

        # 4) scaling_and_rss breach: super-linear recall P95 growth + RSS > 512 MiB
        eff_res = [r for r in bad["runs"] if r["suite"] == "efficiency"][0]["result"]
        eff_res["scales"][0]["recall"]["latency"]["p95_ms"] = 2.0
        eff_res["scales"][1]["recall"]["latency"]["p95_ms"] = 2500.0
        eff_res["scales"][1]["daemon_rss_mib"] = 900.0

        # 5) token_and_pareto breach: avg_tokens_injected > 2000 + DolphinBench accuracy/cost/latency
        eff_res["scales"][1]["recall"]["avg_tokens_injected"] = 3500.0
        bad_db = {
            "backend": "sqlite",
            "accuracy": 0.55,
            "total_cost_usd": 42.0,
            "median_latency_ms": 8200.0,
        }

        # 6) concurrency_and_swarm breach: 8-way QPS drop + SWARM quarantine latency & contaminated hits
        eff_res["scales"][1]["recall"]["latency"]["wall_qps"] = 12.0
        bad_swarm = {
            "backend_mode": "sqlite",
            "results": [
                {
                    "scenario": "quarantine_brake",
                    "backend": "sqlite",
                    "detection_latency_ms": 850.0,
                    "containment_latency_ms": 1800.0,
                    "rewind_latency_ms": 3100.0,
                    "post_rewind_contaminated_recall_hits": 2,
                    "decontaminate_recovery_ok": False,
                }
            ],
        }

        base_p = self._write_json("bad_baseline.json", bad)
        db_p = self._write_json("bad_db.json", bad_db)
        sw_p = self._write_json("bad_swarm.json", bad_swarm)
        out_dir = self.work_dir / "triage-fail"

        # Non-strict mode returns OK (0) while setting exit_gate_passed=False
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_nonstrict = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--dolphinbench",
                    str(db_p),
                    "--swarm",
                    str(sw_p),
                    "--out-dir",
                    str(out_dir),
                ]
            )
        self.assertEqual(rc_nonstrict, int(common.ExitCode.OK))

        # Strict mode MUST return ExitCode.GATE_FAILED (1)
        with redirect_stdout(io.StringIO()):
            rc_strict = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--dolphinbench",
                    str(db_p),
                    "--swarm",
                    str(sw_p),
                    "--out-dir",
                    str(out_dir),
                    "--strict",
                ]
            )
        self.assertEqual(rc_strict, int(common.ExitCode.GATE_FAILED))
        self.assertEqual(rc_strict, 1)

        report = json.loads((out_dir / "triage_report.json").read_text(encoding="utf-8"))
        self.assertFalse(report["exit_gate_passed"])
        self.assertGreaterEqual(report["finding_count"], 6)
        triggered_classes = {f["defect_class"] for f in report["findings"]}
        self.assertEqual(triggered_classes, set(tar.DEFECT_CLASSES))

        # Verify 1:1 issue drafts, cross-links (#10728, #10719), milestone, and zero home paths
        drafts_dir = out_dir / "issue_drafts"
        draft_files = sorted(drafts_dir.glob("*.md"))
        self.assertEqual(len(draft_files), report["finding_count"])
        for df in draft_files:
            body = df.read_text(encoding="utf-8")
            self.assertIn("v1.0.1 (Patch 1)", body)
            self.assertIn("#10728", body)
            self.assertIn("#10719", body)
            self.assertNotIn("/home/", body)
            self.assertNotIn("/Users/", body)

    def test_thresholds_override_validation_and_bool_metric_rejection(self) -> None:
        healthy = _make_healthy_run_all()
        # Inject bool metrics that must NOT coerce to 1.0 / 0.0
        lc_res = [r for r in healthy["runs"] if r["suite"] == "lifecycle"][0]["result"]
        lc_res["legs"]["baseline_keyword"]["store_unsigned"]["p99_ms"] = True
        base_p = self._write_json("bool_metric.json", healthy)
        out_dir = self.work_dir / "triage-override"

        # Tighten store_p95_ms_max to 3.0 via --set so observed 6.2 ms breaches
        with redirect_stdout(io.StringIO()):
            rc = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--out-dir",
                    str(out_dir),
                    "--set",
                    "tail_latency_and_batman.store_p95_ms_max=3.0",
                    "--strict",
                ]
            )
        self.assertEqual(rc, int(common.ExitCode.GATE_FAILED))
        rep = json.loads((out_dir / "triage_report.json").read_text(encoding="utf-8"))
        self.assertTrue(
            any(f["metric"] == "baseline_keyword.store_unsigned.p95_ms" for f in rep["findings"])
        )
        # Bool metric p99_ms=True MUST also produce a critical finding (never silently skipped)
        self.assertTrue(
            any(
                f["metric"] == "baseline_keyword.store_unsigned.p99_ms"
                and f["severity"] == "critical"
                for f in rep["findings"]
            )
        )

        # Invalid threshold file with bool or unknown key fails closed with USAGE_ERROR
        bad_th_file = self._write_json(
            "bad_th.json", {"tail_latency_and_batman": {"store_p95_ms_max": True}}
        )
        with redirect_stderr(io.StringIO()):
            rc_bad = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--out-dir",
                    str(out_dir),
                    "--thresholds",
                    str(bad_th_file),
                ]
            )
        self.assertEqual(rc_bad, int(common.ExitCode.USAGE_ERROR))

        with redirect_stderr(io.StringIO()):
            rc_unknown = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--out-dir",
                    str(out_dir),
                    "--set",
                    "unknown_class.foo=1.0",
                ]
            )
        self.assertEqual(rc_unknown, int(common.ExitCode.USAGE_ERROR))

    def test_render_markdown_and_html_deltas_watermark_not_measured_and_xss_escape(self) -> None:
        # Baseline is NON-CANONICAL and intentionally omits `locomo` and `personamem`
        base = _make_healthy_run_all(canonical=False, include_postgres=False)
        base["runs"] = [r for r in base["runs"] if r["suite"] not in ("locomo", "personamem")]
        # Inject XSS payload + /home/ path to prove HTML escaping and home-path redaction
        base["manifest"]["cpu_model"] = '<script>alert("xss")</script> Ryzen'
        base["manifest"]["binary_path"] = "/home/operator/.local/bin/ai-memory"

        # Candidate v1.0.1 improves lifecycle store P95 (6.2 -> 3.1 ms) and longmemeval R@5 (0.91 -> 0.96)
        cand = _make_healthy_run_all(canonical=True, include_postgres=False)
        cand["runs"] = [r for r in cand["runs"] if r["suite"] not in ("locomo", "personamem")]
        cand["manifest"]["binary_version"] = "ai-memory 1.0.1"
        lc_cand = [r for r in cand["runs"] if r["suite"] == "lifecycle"][0]["result"]
        lc_cand["legs"]["baseline_keyword"]["store_unsigned"]["p95_ms"] = 3.1
        lme_cand = [r for r in cand["runs"] if r["suite"] == "longmemeval"][0]["result"]
        lme_cand["track_a_retrieval"]["overall"]["recall_at_k"]["R@5"] = 0.96

        db_base = {"backend": "sqlite", "accuracy": 0.78, "total_cost_usd": 6.50, "median_latency_ms": 1800.0}
        db_cand = {"backend": "sqlite", "accuracy": 0.86, "total_cost_usd": 4.10, "median_latency_ms": 1200.0}

        base_p = self._write_json("v100.json", base)
        cand_p = self._write_json("v101.json", cand)
        dbb_p = self._write_json("db100.json", db_base)
        dbc_p = self._write_json("db101.json", db_cand)

        md_out = self.work_dir / "out" / "v1.0.0-ga-benchmark-suite.md"
        html_out = self.work_dir / "out" / "benchmarks.html"

        with redirect_stdout(io.StringIO()):
            rc = tar.main(
                [
                    "render",
                    "--baseline",
                    str(base_p),
                    "--candidate",
                    str(cand_p),
                    "--dolphinbench-baseline",
                    str(dbb_p),
                    "--dolphinbench-candidate",
                    str(dbc_p),
                    "--md-out",
                    str(md_out),
                    "--html-out",
                    str(html_out),
                ]
            )
        self.assertEqual(rc, int(common.ExitCode.OK))
        self.assertTrue(md_out.is_file())
        self.assertTrue(html_out.is_file())

        md_text = md_out.read_text(encoding="utf-8")
        html_text = html_out.read_text(encoding="utf-8")

        # 1) Non-canonical watermark present in BOTH Markdown and HTML
        self.assertIn("NON-CANONICAL", md_text)
        self.assertIn("NON-CANONICAL WATERMARK", html_text)

        # 2) Absent suites explicitly marked "not measured in this artifact" (zero fabrication)
        self.assertIn("`locomo` | `—` | all metrics | not measured in this artifact", md_text)
        self.assertIn("`personamem` | `—` | all metrics | not measured in this artifact", md_text)
        self.assertIn("not measured in this artifact", html_text)

        # 3) Explicit v1.0.0 vs v1.0.1 deltas rendered
        self.assertIn("-3.100 ms (-50.0%)", md_text)
        self.assertIn("+5.00 pp", md_text)
        self.assertIn("+8.00 pp", md_text)
        self.assertIn("-$2.4000", md_text)
        self.assertIn("-3.100 ms (-50.0%)", html_text)
        self.assertIn("delta-good", html_text)

        # 4) Scope & Non-Applicable Benchmarks table present (ATM-Bench, ViDoRe V3, MIRACL-Vision)
        for non_app in ("ATM-Bench", "ViDoRe V3", "MIRACL-Vision"):
            self.assertIn(non_app, md_text)
            self.assertIn(non_app, html_text)

        # 5) Zero raw XSS tags, zero external CDN links, zero /home/ paths
        self.assertNotIn('<script>alert("xss")</script>', html_text)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_text)
        self.assertNotIn("fonts.googleapis.com", html_text)
        self.assertNotIn("cdn.", html_text)
        self.assertNotIn("/home/", md_text)
        self.assertNotIn("/home/", html_text)
        self.assertNotIn("/Users/", md_text)
        self.assertNotIn("/Users/", html_text)

    def test_tmp_and_tmpfs_output_paths_rejected_fail_closed(self) -> None:
        base_p = self._write_json("tmp_check.json", _make_healthy_run_all())

        for bad_dir in ("/tmp/triage-bad", "/dev/shm/triage-bad", "/var/tmp/triage-bad"):
            with redirect_stderr(io.StringIO()):
                rc = tar.main(
                    ["triage", "--baseline", str(base_p), "--out-dir", bad_dir]
                )
            self.assertEqual(rc, int(common.ExitCode.USAGE_ERROR))

        with redirect_stderr(io.StringIO()):
            rc_md = tar.main(
                [
                    "render",
                    "--baseline",
                    str(base_p),
                    "--md-out",
                    "/tmp/bad.md",
                    "--html-out",
                    str(self.work_dir / "ok.html"),
                ]
            )
        self.assertEqual(rc_md, int(common.ExitCode.USAGE_ERROR))

        with redirect_stderr(io.StringIO()):
            rc_html = tar.main(
                [
                    "render",
                    "--baseline",
                    str(base_p),
                    "--md-out",
                    str(self.work_dir / "ok.md"),
                    "--html-out",
                    "/dev/shm/bad.html",
                ]
            )
        self.assertEqual(rc_html, int(common.ExitCode.USAGE_ERROR))

    def test_finding1_nonfinite_json_and_in_memory_nan_inf_bool_fail_closed(self) -> None:
        # 1) Raw JSON containing NaN / Infinity / -Infinity rejected at load time (USAGE_ERROR)
        for token in ("NaN", "Infinity", "-Infinity"):
            bad_json = self.work_dir / f"nonfinite_{token.replace('-', 'neg')}.json"
            bad_json.write_text(
                '{"runs": [{"suite": "lifecycle", "backend": "sqlite", "result": '
                '{"legs": {"baseline_keyword": {"store_unsigned": {"p95_ms": ' + token + "}}}}}]}",
                encoding="utf-8",
            )
            with redirect_stderr(io.StringIO()):
                rc = tar.main(
                    [
                        "triage",
                        "--baseline",
                        str(bad_json),
                        "--out-dir",
                        str(self.work_dir / "out-nonfinite"),
                        "--strict",
                    ]
                )
            self.assertEqual(rc, int(common.ExitCode.USAGE_ERROR), f"token {token} was not rejected")

        # 2) In-memory NaN / +inf / -inf / True / False metrics on BOTH upper and lower bounds fail closed
        for bad_val in (float("nan"), float("inf"), float("-inf"), True, False):
            # Upper-bounded latency metric
            art_upper = _make_healthy_run_all()
            lc = [r for r in art_upper["runs"] if r["suite"] == "lifecycle"][0]["result"]
            lc["legs"]["baseline_keyword"]["store_unsigned"]["p99_ms"] = bad_val
            findings_u, _ = tar.evaluate_triage(baseline=art_upper)
            self.assertTrue(
                any(
                    f["metric"] == "baseline_keyword.store_unsigned.p99_ms"
                    and f["severity"] == "critical"
                    for f in findings_u
                ),
                f"upper-bounded invalid metric {bad_val!r} bypassed triage",
            )

            # Lower-bounded retrieval quality metric
            art_lower = _make_healthy_run_all()
            lme = [
                r
                for r in art_lower["runs"]
                if r["suite"] == "longmemeval" and r["backend"] == "sqlite"
            ][0]["result"]
            lme["track_a_retrieval"]["overall"]["recall_at_k"]["R@5"] = bad_val
            findings_l, _ = tar.evaluate_triage(baseline=art_lower)
            self.assertTrue(
                any(
                    f["metric"] == "track_a_retrieval.overall.R@5"
                    and f["severity"] == "critical"
                    for f in findings_l
                ),
                f"lower-bounded invalid metric {bad_val!r} bypassed triage",
            )

        # 3) End-to-end strict CLI fails with GATE_FAILED (1) when bool metrics are present
        bool_art = _make_healthy_run_all()
        lc = [r for r in bool_art["runs"] if r["suite"] == "lifecycle"][0]["result"]
        lc["legs"]["baseline_keyword"]["store_unsigned"]["p99_ms"] = True
        lme = [
            r for r in bool_art["runs"] if r["suite"] == "longmemeval" and r["backend"] == "sqlite"
        ][0]["result"]
        lme["track_a_retrieval"]["overall"]["recall_at_k"]["R@5"] = False
        bool_p = self._write_json("bool_strict.json", bool_art)
        out_bool = self.work_dir / "out-bool-strict"
        with redirect_stdout(io.StringIO()):
            rc_bool = tar.main(
                ["triage", "--baseline", str(bool_p), "--out-dir", str(out_bool), "--strict"]
            )
        self.assertEqual(rc_bool, int(common.ExitCode.GATE_FAILED))
        rep_bool = json.loads((out_bool / "triage_report.json").read_text(encoding="utf-8"))
        self.assertFalse(rep_bool["exit_gate_passed"])
        self.assertGreaterEqual(rep_bool["finding_count"], 2)

    def test_finding2_symlink_protection_for_triage_and_render_outputs(self) -> None:
        base_p = self._write_json("sym_base.json", _make_healthy_run_all())

        # 1) Symlinked out_dir refused
        real_out = self.work_dir / "real_out"
        real_out.mkdir(parents=True, exist_ok=True)
        sym_out = self.work_dir / "sym_out"
        sym_out.symlink_to(real_out)
        with redirect_stderr(io.StringIO()):
            rc_sym_out = tar.main(["triage", "--baseline", str(base_p), "--out-dir", str(sym_out)])
        self.assertEqual(rc_sym_out, int(common.ExitCode.USAGE_ERROR))

        # 2) Symlinked issue_drafts refused and victim *.md inside target dir NEVER deleted
        victim_dir = self.work_dir / "victim_dir"
        victim_dir.mkdir(parents=True, exist_ok=True)
        victim_md = victim_dir / "precious.md"
        victim_md.write_text("DO NOT DELETE\n", encoding="utf-8")

        out_with_sym_drafts = self.work_dir / "out_sym_drafts"
        out_with_sym_drafts.mkdir(parents=True, exist_ok=True)
        (out_with_sym_drafts / "issue_drafts").symlink_to(victim_dir)
        with redirect_stderr(io.StringIO()):
            rc_sym_drafts = tar.main(
                ["triage", "--baseline", str(base_p), "--out-dir", str(out_with_sym_drafts)]
            )
        self.assertEqual(rc_sym_drafts, int(common.ExitCode.USAGE_ERROR))
        self.assertTrue(victim_md.is_file(), "symlink target .md file was deleted!")
        self.assertEqual(victim_md.read_text(encoding="utf-8"), "DO NOT DELETE\n")

        # 3) Symlinked triage_report.json refused and target untouched
        victim_json = self.work_dir / "victim.json"
        victim_json.write_text('{"keep": true}\n', encoding="utf-8")
        out_sym_rep = self.work_dir / "out_sym_rep"
        out_sym_rep.mkdir(parents=True, exist_ok=True)
        (out_sym_rep / "triage_report.json").symlink_to(victim_json)
        with redirect_stderr(io.StringIO()):
            rc_sym_rep = tar.main(
                ["triage", "--baseline", str(base_p), "--out-dir", str(out_sym_rep)]
            )
        self.assertEqual(rc_sym_rep, int(common.ExitCode.USAGE_ERROR))
        self.assertEqual(victim_json.read_text(encoding="utf-8"), '{"keep": true}\n')

        # 4) Symlinked md_out and html_out refused
        victim_doc = self.work_dir / "victim_doc.txt"
        victim_doc.write_text("keep\n", encoding="utf-8")
        sym_md = self.work_dir / "sym.md"
        sym_md.symlink_to(victim_doc)
        with redirect_stderr(io.StringIO()):
            rc_md = tar.main(
                [
                    "render",
                    "--baseline",
                    str(base_p),
                    "--md-out",
                    str(sym_md),
                    "--html-out",
                    str(self.work_dir / "ok.html"),
                ]
            )
        self.assertEqual(rc_md, int(common.ExitCode.USAGE_ERROR))
        self.assertEqual(victim_doc.read_text(encoding="utf-8"), "keep\n")

        sym_html = self.work_dir / "sym.html"
        sym_html.symlink_to(victim_doc)
        with redirect_stderr(io.StringIO()):
            rc_html = tar.main(
                [
                    "render",
                    "--baseline",
                    str(base_p),
                    "--md-out",
                    str(self.work_dir / "ok.md"),
                    "--html-out",
                    str(sym_html),
                ]
            )
        self.assertEqual(rc_html, int(common.ExitCode.USAGE_ERROR))
        self.assertEqual(victim_doc.read_text(encoding="utf-8"), "keep\n")

    def test_finding3_empty_or_unrecognized_baseline_fails_closed(self) -> None:
        for name, payload in (
            ("empty_obj.json", {}),
            ("empty_runs.json", {"runs": []}),
            (
                "unknown_suite.json",
                {"runs": [{"suite": "not_a_real_suite", "backend": "sqlite", "result": {}}]},
            ),
        ):
            p = self._write_json(name, payload)
            with redirect_stderr(io.StringIO()):
                rc = tar.main(
                    [
                        "triage",
                        "--baseline",
                        str(p),
                        "--out-dir",
                        str(self.work_dir / f"out-{name}"),
                        "--strict",
                    ]
                )
            self.assertEqual(
                rc, int(common.ExitCode.USAGE_ERROR), f"{name} unexpectedly succeeded"
            )

    def test_finding5_resilience_summary_accuracy_and_output_sanitization(self) -> None:
        # 5a: scales=["not-a-dict"] must not crash _extract_suite_key_metrics / render
        weird_base = _make_healthy_run_all(canonical=True, include_postgres=False)
        eff_run = [r for r in weird_base["runs"] if r["suite"] == "efficiency"][0]
        eff_run["result"]["scales"] = ["not-a-dict"]
        # 5c: /home/ path and shell metachars/newline in backend
        lme_run = [r for r in weird_base["runs"] if r["suite"] == "longmemeval"][0]
        lme_run["backend"] = "/home/alice/sqlite\n; echo pwned"
        lme_run["result"]["recall_latency"]["p95_ms"] = 120.0  # force finding for repro_cmd check

        # 5b: summary.accuracy = 85.0 normalizes to 0.85 (passes >= 0.70, renders 85.00%)
        db_pct = {
            "backend": "/home/bob/sqlite",
            "summary": {"accuracy": 85.0, "total_cost_usd": 3.0, "median_latency_ms": 900.0},
        }
        summary = tar._extract_dolphinbench_summary(db_pct)
        self.assertAlmostEqual(summary["accuracy"] or 0.0, 0.85, places=6)

        base_p = self._write_json("r2_edge.json", weird_base)
        db_p = self._write_json("r2_db.json", db_pct)

        # Triage check: summary.accuracy=85.0 passes, repro_cmd has no raw newline & quotes backend
        out_t = self.work_dir / "triage-edge"
        with redirect_stdout(io.StringIO()):
            rc_t = tar.main(
                [
                    "triage",
                    "--baseline",
                    str(base_p),
                    "--dolphinbench",
                    str(db_p),
                    "--out-dir",
                    str(out_t),
                ]
            )
        self.assertEqual(rc_t, int(common.ExitCode.OK))
        rep = json.loads((out_t / "triage_report.json").read_text(encoding="utf-8"))
        self.assertFalse(any(f["suite"] == "dolphinbench" for f in rep["findings"]))
        lme_findings = [f for f in rep["findings"] if f["suite"] == "longmemeval"]
        self.assertTrue(lme_findings)
        repro_cmd = lme_findings[0]["repro_cmd"]
        self.assertNotIn("\n", repro_cmd)
        self.assertNotIn("/home/", repro_cmd)
        self.assertIn("'<redacted-home>/sqlite; echo pwned'", repro_cmd)

        # Render check: no AttributeError on scales=["not-a-dict"], 85.00% rendered, zero /home/
        md_out = self.work_dir / "edge.md"
        html_out = self.work_dir / "edge.html"
        with redirect_stdout(io.StringIO()):
            rc_r = tar.main(
                [
                    "render",
                    "--baseline",
                    str(base_p),
                    "--dolphinbench-baseline",
                    str(db_p),
                    "--md-out",
                    str(md_out),
                    "--html-out",
                    str(html_out),
                ]
            )
        self.assertEqual(rc_r, int(common.ExitCode.OK))
        html_text = html_out.read_text(encoding="utf-8")
        md_text = md_out.read_text(encoding="utf-8")
        self.assertIn("85.00%", html_text)
        self.assertNotIn("8500.00%", html_text)
        self.assertNotIn("/home/", html_text)
        self.assertNotIn("/home/", md_text)
        self.assertIn("&lt;redacted-home&gt;", html_text)


if __name__ == "__main__":
    unittest.main()
