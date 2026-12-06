#!/usr/bin/env python3
"""Unit tests for benchmarks/swarm_bench/run_swarm_bench.py (#10646 G-10)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import run_swarm_bench as bench  # noqa: E402


def _sample_metric(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema_version": 1,
        "agent_count": 500,
        "backend": "sqlite",
        "scenario": "c_false_belief_cascade_rewind",
        "blast_radius_rows": 400,
        "blast_radius_pct": 80.0,
        "convergence_rate": 0.8,
        "token_burn_before_rewind": 16200,
        "detection_latency_ms": 2.4,
        "containment_latency_ms": 8.9,
        "rewind_latency_ms": 6.5,
        "post_rewind_contaminated_recall_hits": 0,
        "decontaminate_recovery_ok": True,
        "total_corpus_rows": 500,
        "recall_queries_executed": 401,
        "writes_blocked_under_stop": 0,
        "reads_succeeded_under_stop": 0,
        "elapsed_total_ms": 410.2,
        "notes": "sample",
    }
    base.update(overrides)
    return base


class SwarmBenchRunnerTests(unittest.TestCase):
    def test_parse_agent_count_boundaries_fail_closed(self) -> None:
        self.assertEqual(bench.parse_agent_count(1), 1)
        self.assertEqual(bench.parse_agent_count("500"), 500)
        self.assertEqual(bench.parse_agent_count("1000"), 1000)
        for bad, expected in (
            ("", "must not be empty"),
            ("   ", "must not be empty"),
            ("0", "out of range"),
            ("1001", "out of range"),
            ("-1", "out of range"),
            ("five-hundred", "not a valid integer"),
        ):
            with self.assertRaises(bench.BenchError) as ctx:
                bench.parse_agent_count(bad)
            self.assertEqual(ctx.exception.code, bench.EXIT_USAGE_OR_ENV_ERROR)
            self.assertIn(expected, ctx.exception.message)

    def test_validate_non_tmp_path_refuses_tmpfs(self) -> None:
        for bad in ("/tmp", "/tmp/out.json", "/var/tmp/out.json", "/dev/shm/x", "/private/tmp/y"):
            with self.assertRaises(bench.BenchError) as ctx:
                bench.validate_non_tmp_path(Path(bad))
            self.assertIn("forbidden tmpfs path", ctx.exception.message)
        good = Path(".local-runs/swarm-bench/report.json")
        self.assertEqual(bench.validate_non_tmp_path(good), good)

    def test_extract_metrics_parses_valid_and_fails_closed_on_empty_or_leak(self) -> None:
        rec = _sample_metric()
        stdout = (
            f"running 1 test\n"
            f"test sqlite_scenario_c ... {bench.JSON_STDOUT_MARKER}{json.dumps(rec)}\n"
            f"ok\n"
        )
        parsed = bench.extract_metrics_from_stdout(stdout)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["agent_count"], 500)

        with self.assertRaises(bench.BenchError) as empty_ctx:
            bench.extract_metrics_from_stdout("running 1 test\ntest ok\n")
        self.assertIn("fail-closed", empty_ctx.exception.message)

        leaked = _sample_metric(post_rewind_contaminated_recall_hits=3)
        with self.assertRaises(bench.BenchError) as leak_ctx:
            bench.extract_metrics_from_stdout(f"{bench.JSON_STDOUT_MARKER}{json.dumps(leaked)}\n")
        self.assertIn("leaked 3 contaminated recall hit", leak_ctx.exception.message)

        bad_rec = _sample_metric(decontaminate_recovery_ok=False)
        with self.assertRaises(bench.BenchError) as rec_ctx:
            bench.validate_metric_record(bad_rec)
        self.assertIn("failed decontaminate/recovery check", rec_ctx.exception.message)

    def test_ephemeral_db_and_redaction(self) -> None:
        name = bench.make_ephemeral_db_name(now_unix=1765027200)
        self.assertTrue(name.startswith(f"{bench.EPHEMERAL_DB_PREFIX}_1765027200_"))
        self.assertEqual(len(name.rsplit("_", 1)[1]), 8)

        canary = "super-secret-canary-token-999"
        raw_url = f"postgres://admin:{canary}@127.0.0.1:5445/postgres?sslmode=verify-full"
        redacted = bench.redact_secrets(raw_url)
        self.assertNotIn(canary, redacted)
        self.assertIn("://<redacted>@127.0.0.1:5445/", redacted)

        swapped = bench.replace_url_database(raw_url, name)
        self.assertIn(f"/{name}?sslmode=verify-full", swapped)

        with self.assertRaises(bench.BenchError) as shared_ctx:
            bench.replace_url_database(raw_url, bench.SHARED_DB_FORBIDDEN)
        self.assertIn("refusing forbidden shared database name", shared_ctx.exception.message)

    def test_validate_report_requires_passing_summary(self) -> None:
        rec = _sample_metric()
        report = {
            "schema_version": 1,
            "benchmark": bench.BENCHMARK_NAME,
            "agent_count": 500,
            "backend_mode": "sqlite",
            "results": [rec],
            "summary": bench.build_summary([rec]),
        }
        bench.validate_report(report)

        report["summary"]["all_passed"] = False
        with self.assertRaises(bench.BenchError) as ctx:
            bench.validate_report(report)
        self.assertIn("all_passed is not true", ctx.exception.message)


if __name__ == "__main__":
    unittest.main()
