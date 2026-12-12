#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unittest suite for the ai-memory v1.0.0 GA Tier-1 benchmark suite.

Invocation:
    python3 benchmarks/v1.0.0-ga/tests/test_bench_v100_harness.py -v
    python3 -m unittest discover -s benchmarks/v1.0.0-ga/tests -v

Covers:
1. Pure IR, latency, percentile, deterministic stdlib token-estimation, and grading math.
2. Quiet-host gate (load1 < 2.0 fail-closed + --allow-busy override + top-level canonical bool).
3. Disk/RAM preflight checks, zero-/tmp path guard, secret redaction, and home-path sanitization.
4. CWE-214 PG store URL 0600-file handoff (never on argv) + BaseException cleanup + DROP WITH (FORCE).
5. Hybrid+rerank config generation and fail-closed /api/v1/capabilities verification.
6. Lifecycle strict_attestation 403 fail-closed guard, PG unsupported status, and efficiency bounds.
7. Streaming SHA-256 dataset verifier (pass, mismatch, bad hex, symlink, missing).
8. Deterministic pinned-64-bit-seed PrecisionMemBench, PersonaMem, LoCoMo,
   LongMemEval, and Efficiency generators.
9. End-to-end live smoke test exercising all 6 Tier-1 suites + Native N3 Batman
   mode against `/usr/local/bin/ai-memory` v1.0.0 on ephemeral SQLite under
   `<repo>/.local-runs/bench-v100/`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import sys
import unittest
from unittest import mock
import uuid
from pathlib import Path

_SUITE_DIR = str(Path(__file__).resolve().parents[1])
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402
import eval_efficiency  # noqa: E402
import eval_lifecycle  # noqa: E402
import eval_locomo  # noqa: E402
import eval_longmemeval_v100  # noqa: E402
import eval_personamem  # noqa: E402
import eval_precision_mem  # noqa: E402
import run_all  # noqa: E402

REPO_ROOT = common.default_repo_root()


class TestMetricsMath(unittest.TestCase):
    """Exact verification of deterministic latency and IR metrics."""

    def test_percentile_exact_and_interpolated(self) -> None:
        self.assertAlmostEqual(common.percentile([42.0], 50.0), 42.0)
        self.assertAlmostEqual(common.percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50.0), 30.0)
        self.assertAlmostEqual(common.percentile([10.0, 20.0, 30.0, 40.0], 50.0), 25.0)
        self.assertAlmostEqual(common.percentile([1.0, 2.0, 3.0, 4.0, 5.0], 95.0), 4.8)
        self.assertAlmostEqual(common.percentile([5.0, 1.0, 4.0, 2.0, 3.0], 0.0), 1.0)
        self.assertAlmostEqual(common.percentile([5.0, 1.0, 4.0, 2.0, 3.0], 100.0), 5.0)

    def test_percentile_rejects_empty_and_invalid_bounds(self) -> None:
        with self.assertRaises(common.BenchError) as ctx:
            common.percentile([], 50.0)
        self.assertEqual(ctx.exception.code, int(common.ExitCode.USAGE_ERROR))
        self.assertIn("empty sequence", ctx.exception.message)

        for bad_pct in (-1.0, 100.1, float("nan"), float("inf")):
            with self.assertRaises(common.BenchError) as ctx2:
                common.percentile([1.0, 2.0], bad_pct)
            self.assertEqual(ctx2.exception.code, int(common.ExitCode.USAGE_ERROR))

    def test_latency_summary_values_and_refusals(self) -> None:
        summary = common.latency_summary([10.0, 20.0, 30.0, 40.0])
        self.assertEqual(summary["count"], 4)
        self.assertAlmostEqual(summary["min_ms"], 10.0)
        self.assertAlmostEqual(summary["mean_ms"], 25.0)
        self.assertAlmostEqual(summary["p50_ms"], 25.0)
        self.assertAlmostEqual(summary["max_ms"], 40.0)
        self.assertAlmostEqual(summary["qps"], 40.0)

        with self.assertRaises(common.BenchError) as ctx:
            common.latency_summary([1.0, -0.5])
        self.assertEqual(ctx.exception.code, int(common.ExitCode.USAGE_ERROR))
        self.assertIn("invalid latency sample", ctx.exception.message)

    def test_precision_recall_mrr_ndcg_and_dedup(self) -> None:
        # Duplicate gold ID must NOT be double-counted in P@k or R@k
        retrieved = ["g1", "g1", "n1", "g2", "n2"]
        gold = {"g1", "g2"}
        # Deduplicated top-4 is ["g1", "n1", "g2", "n2"]
        self.assertAlmostEqual(common.precision_at_k(retrieved, gold, 4), 0.5)
        self.assertAlmostEqual(common.set_recall_at_k(retrieved, gold, 4), 1.0)
        self.assertAlmostEqual(common.recall_hit_at_k(retrieved, gold, 1), 1.0)
        self.assertAlmostEqual(common.recall_hit_at_k(["n1", "n2"], gold, 2), 0.0)
        self.assertAlmostEqual(common.mrr_score(["n1", "g2", "g1"], gold), 0.5)
        self.assertAlmostEqual(common.mrr_score(["n1", "n2"], gold), 0.0)

        # Exact hand-calculated NDCG@3 for ["n1", "g1", "g2"] with 2 gold items:
        # DCG = 1/log2(3) + 1/log2(4) ; IDCG = 1/log2(2) + 1/log2(3)
        expected_ndcg = (1.0 / math.log2(3.0) + 1.0 / math.log2(4.0)) / (
            1.0 / math.log2(2.0) + 1.0 / math.log2(3.0)
        )
        self.assertAlmostEqual(
            common.ndcg_at_k(["n1", "g1", "g2"], gold, 3), expected_ndcg, places=6
        )

    def test_exact_set_metrics_all_cases(self) -> None:
        exact = common.exact_set_metrics(["g1", "g2", "n1"], {"g1", "g2"}, cutoff=2)
        self.assertTrue(exact["exact_match"])
        self.assertAlmostEqual(exact["precision"], 1.0)
        self.assertAlmostEqual(exact["recall"], 1.0)
        self.assertAlmostEqual(exact["f1"], 1.0)
        self.assertAlmostEqual(exact["noise_rate"], 0.0)

        noisy = common.exact_set_metrics(["g1", "n1", "n2", "n3"], {"g1", "g2"}, cutoff=4)
        self.assertFalse(noisy["exact_match"])
        self.assertAlmostEqual(noisy["precision"], 0.25)
        self.assertAlmostEqual(noisy["recall"], 0.5)
        self.assertAlmostEqual(noisy["f1"], 1.0 / 3.0, places=5)
        self.assertAlmostEqual(noisy["noise_rate"], 0.75)

    def test_personamem_grading_suppression_vs_inversion(self) -> None:
        rows = [
            {
                "evolution_mode": "in_place_update",
                "ranked_states": ["current", "filler"],
            },
            {
                "evolution_mode": "superseding_memory",
                "ranked_states": ["stale", "current", "filler"],
            },
        ]
        metrics = eval_personamem.grade_personamem_rows(rows)
        self.assertAlmostEqual(metrics["current_trait_recall_at_1"], 0.5)
        self.assertAlmostEqual(metrics["current_trait_recall_at_5"], 1.0)
        self.assertAlmostEqual(metrics["stale_fact_suppression_rate"], 0.5)
        self.assertAlmostEqual(metrics["supersession_inversion_rate"], 0.5)

    def test_longmemeval_abstention_normalization(self) -> None:
        self.assertEqual(
            eval_longmemeval_v100.normalize_lme_category("single-session-user_abs"),
            "abstention",
        )
        self.assertEqual(
            eval_longmemeval_v100.normalize_lme_category("temporal-reasoning"),
            "temporal-reasoning",
        )

    def test_estimate_tokens_defaults_to_stdlib_deterministic(self) -> None:
        tok0, name0 = common.estimate_tokens("")
        self.assertEqual(tok0, 0)
        self.assertEqual(name0, "stdlib_word_1.33x")
        tok1, name1 = common.estimate_tokens("alpha beta gamma delta")
        self.assertGreater(tok1, 0)
        self.assertEqual(name1, "stdlib_word_1.33x")
        self.assertEqual(common.estimate_tokens("alpha beta gamma delta"), (tok1, name1))


class TestHostGatesAndSecurity(unittest.TestCase):
    """Verify quiet-host gate, resource floors, zero-/tmp guard, and redaction."""

    def test_quiet_host_gate_fail_closed_and_override(self) -> None:
        ok = common.check_quiet_host(max_load1=2.0, allow_busy=False, load1_override=1.25)
        self.assertTrue(ok["quiet_passed"])
        self.assertTrue(ok["canonical_timing_valid"])
        self.assertFalse(ok["allow_busy_override"])

        # Exact boundary 2.0 must fail closed (strictly < 2.0)
        with self.assertRaises(common.BenchError) as ctx_eq:
            common.check_quiet_host(max_load1=2.0, allow_busy=False, load1_override=2.0)
        self.assertEqual(ctx_eq.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("quiet-host gate refused latency run", ctx_eq.exception.message)

        with self.assertRaises(common.BenchError) as ctx_hi:
            common.check_quiet_host(max_load1=2.0, allow_busy=False, load1_override=8.5)
        self.assertEqual(ctx_hi.exception.code, int(common.ExitCode.GATE_FAILED))

        bypass = common.check_quiet_host(max_load1=2.0, allow_busy=True, load1_override=8.5)
        self.assertFalse(bypass["quiet_passed"])
        self.assertFalse(bypass["canonical_timing_valid"])
        self.assertTrue(bypass["allow_busy_override"])

    def test_resource_preflight_floors(self) -> None:
        extra_mnt = "/mnt/bench-ssd"
        pg_mnt = "/srv/pg-vol"
        ok = common.check_host_resources(
            extra_disk_path=extra_mnt,
            pg_vol_path=pg_mnt,
            disk_overrides={"/": 250.0, extra_mnt: 150.0, pg_mnt: 2.0},
            ram_avail_override=48.0,
        )
        self.assertTrue(ok["ram_ok"])
        self.assertTrue(ok["disk"]["/"]["ok"])
        self.assertTrue(ok["disk"][extra_mnt]["ok"])

        with self.assertRaises(common.BenchError) as ctx_disk:
            common.check_host_resources(
                extra_disk_path=extra_mnt,
                pg_vol_path=pg_mnt,
                disk_overrides={"/": 50.0, extra_mnt: 150.0, pg_mnt: 2.0},
                ram_avail_override=48.0,
            )
        self.assertEqual(ctx_disk.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("disk / free=50.00 GiB < floor 100.00 GiB", ctx_disk.exception.message)

        with self.assertRaises(common.BenchError) as ctx_extra:
            common.check_host_resources(
                extra_disk_path=extra_mnt,
                disk_overrides={"/": 250.0, extra_mnt: 40.0},
                ram_avail_override=48.0,
            )
        self.assertEqual(ctx_extra.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn(f"disk {extra_mnt} free=40.00 GiB < floor 60.00 GiB", ctx_extra.exception.message)

        with self.assertRaises(common.BenchError) as ctx_ram:
            common.check_host_resources(
                extra_disk_path=extra_mnt,
                pg_vol_path=pg_mnt,
                disk_overrides={"/": 250.0, extra_mnt: 150.0, pg_mnt: 2.0},
                ram_avail_override=8.0,
            )
        self.assertEqual(ctx_ram.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("available RAM=8.00 GiB < floor 12.00 GiB", ctx_ram.exception.message)

        # PG volume below 1 GiB fails closed when require_pg_vol=True, reported only for SQLite
        with self.assertRaises(common.BenchError) as ctx_pgvol:
            common.check_host_resources(
                extra_disk_path=extra_mnt,
                pg_vol_path=pg_mnt,
                require_pg_vol=True,
                disk_overrides={"/": 250.0, extra_mnt: 150.0, pg_mnt: 0.5},
                ram_avail_override=48.0,
            )
        self.assertEqual(ctx_pgvol.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn(f"disk {pg_mnt} free=0.50 GiB < floor 1.00 GiB", ctx_pgvol.exception.message)

        sqlite_telemetry = common.check_host_resources(
            extra_disk_path=extra_mnt,
            pg_vol_path=pg_mnt,
            require_pg_vol=False,
            disk_overrides={"/": 250.0, extra_mnt: 150.0, pg_mnt: 0.5},
            ram_avail_override=48.0,
        )
        self.assertFalse(sqlite_telemetry["disk"][pg_mnt]["ok"])
        self.assertFalse(sqlite_telemetry["disk"][pg_mnt]["enforced"])

    def test_forbidden_tmp_paths_refused(self) -> None:
        for bad in ("/tmp", "/tmp/bench.db", "/var/tmp/x", "/private/tmp/x", "/dev/shm/x", "/run/x"):
            with self.assertRaises(common.BenchError) as ctx:
                common.validate_non_tmp_path(Path(bad))
            self.assertEqual(ctx.exception.code, int(common.ExitCode.USAGE_ERROR))
            self.assertIn("refusing forbidden tmp/tmpfs path", ctx.exception.message)

    def test_secret_redaction_and_pg_url_safety(self) -> None:
        pem_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pem_ftr = "-----END " + "PRIVATE KEY-----"
        raw = (
            "connect postgres://admin:s3cr3tP4ss@127.0.0.1:5433/db "
            "Authorization: Bearer tok_supersecret9999 "
            f"{pem_hdr}\nabc123\n{pem_ftr}"
        )
        redacted = common.redact_secrets(raw)
        self.assertNotIn("s3cr3tP4ss", redacted)
        self.assertNotIn("tok_supersecret9999", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertIn("://<redacted>@127.0.0.1:5433/db", redacted)

        swapped = common.replace_pg_url_database(
            "postgresql://u:p@127.0.0.1:5433/postgres?sslmode=verify-full",
            "ai_memory_bench_v100_1700000000_abcd1234",
        )
        self.assertTrue(
            swapped.endswith("/ai_memory_bench_v100_1700000000_abcd1234?sslmode=verify-full")
        )

        with self.assertRaises(common.BenchError) as ctx_shared:
            common.replace_pg_url_database(
                "postgresql://u:p@127.0.0.1:5433/postgres", common.SHARED_DB_FORBIDDEN
            )
        self.assertEqual(ctx_shared.exception.code, int(common.ExitCode.USAGE_ERROR))
        self.assertIn("refusing forbidden shared database name", ctx_shared.exception.message)

        with self.assertRaises(common.BenchError) as ctx_drop:
            common.drop_ephemeral_pg_db({}, "postgres")
        self.assertEqual(ctx_drop.exception.code, int(common.ExitCode.USAGE_ERROR))
        self.assertIn("refusing to drop non-ephemeral database", ctx_drop.exception.message)

    def test_daemon_store_url_uses_0600_file_not_argv(self) -> None:
        scratch = common.ensure_scratch_dir(REPO_ROOT, "unit-store-url-file")
        captured: dict[str, object] = {}
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.returncode = 0

        def _fake_popen(cmd, env=None, stdout=None, stderr=None):
            captured["cmd"] = list(cmd)
            captured["env"] = dict(env or {})
            url_path = Path(captured["env"]["AI_MEMORY_STORE_URL_FILE"])
            captured["url_file_exists_during_spawn"] = url_path.is_file()
            captured["url_file_mode"] = stat.S_IMODE(url_path.stat().st_mode)
            captured["url_file_text"] = url_path.read_text(encoding="utf-8").strip()
            return fake_proc

        fake_client = mock.MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.health.return_value = {"status": "ok"}

        dsn = "postgresql://bench_user:superSecretPass@127.0.0.1:5433/ai_memory_bench_v100_0000000001_deadbeef"
        with (
            mock.patch.object(
                common.AiMemoryDaemon,
                "_init_tls",
                return_value=(Path("/dev/null"), Path("/dev/null"), Path("/dev/null")),
            ),
            mock.patch("subprocess.Popen", side_effect=_fake_popen),
            mock.patch.object(common.AiMemoryDaemon, "client", return_value=fake_client),
        ):
            with common.AiMemoryDaemon(
                binary=common.DEFAULT_BINARY_PATH,
                scratch_root=scratch,
                tier="keyword",
                store_url=dsn,
            ) as daemon:
                url_file = daemon.store_url_file
                self.assertIsNotNone(url_file)
                self.assertTrue(url_file.is_file())
                work_dir = daemon.work_dir

        self.assertNotIn("--store-url", captured["cmd"])
        self.assertTrue(all("superSecretPass" not in str(arg) for arg in captured["cmd"]))
        self.assertTrue(captured["url_file_exists_during_spawn"])
        self.assertEqual(captured["url_file_mode"], 0o600)
        self.assertEqual(captured["url_file_text"], dsn)
        self.assertIsNotNone(work_dir)
        self.assertFalse(work_dir.exists())

    def test_daemon_enter_cleans_workdir_on_interrupt(self) -> None:
        scratch = common.ensure_scratch_dir(REPO_ROOT, "unit-daemon-cleanup")
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None

        daemon = common.AiMemoryDaemon(
            binary=common.DEFAULT_BINARY_PATH,
            scratch_root=scratch,
            tier="keyword",
            db_path=scratch / "dummy.db",
        )
        with (
            mock.patch.object(
                common.AiMemoryDaemon,
                "_init_tls",
                return_value=(Path("/dev/null"), Path("/dev/null"), Path("/dev/null")),
            ),
            mock.patch("subprocess.Popen", return_value=fake_proc),
            mock.patch.object(
                common.AiMemoryDaemon, "client", side_effect=KeyboardInterrupt("simulated interrupt")
            ),
        ):
            with self.assertRaises(KeyboardInterrupt):
                daemon.__enter__()

        self.assertIsNotNone(daemon.work_dir)
        self.assertFalse(daemon.work_dir.exists())
        fake_proc.send_signal.assert_called_once()

    def test_ephemeral_pg_db_drops_with_force_on_interrupt(self) -> None:
        executed_sql: list[tuple[str, str]] = []

        def _fake_run_psql(env, database, sql):
            executed_sql.append((database, sql))
            if "CREATE EXTENSION" in sql:
                raise KeyboardInterrupt("simulated ctrl-c")
            return ""

        pg_ctx = common.EphemeralPostgresDb()
        with (
            mock.patch.object(
                common,
                "load_pg_base_url",
                return_value="postgresql://u:p@127.0.0.1:5433/postgres?sslmode=verify-full",
            ),
            mock.patch.object(common, "_run_psql", side_effect=_fake_run_psql),
        ):
            with self.assertRaises(KeyboardInterrupt):
                pg_ctx.__enter__()

        self.assertTrue(any("CREATE DATABASE" in sql for _, sql in executed_sql))
        self.assertTrue(
            any("DROP DATABASE IF EXISTS" in sql and "WITH (FORCE)" in sql for _, sql in executed_sql)
        )

    def test_reranker_config_toml_and_capability_fail_closed(self) -> None:
        kw_cfg = common.render_daemon_config_toml("keyword", enable_reranker=False)
        self.assertIn('tier = "keyword"', kw_cfg)
        self.assertNotIn("[reranker]", kw_cfg)

        rr_cfg = common.render_daemon_config_toml("semantic", enable_reranker=True)
        self.assertIn('tier = "semantic"', rr_cfg)
        self.assertIn("[reranker]\nenabled = true", rr_cfg)

        # Valid active neural reranker passes
        common.verify_reranker_capability(
            {"features": {"reranker_active": "neural", "cross_encoder_reranking": True}}
        )

        # Inactive, degraded fallback, missing features, or false flag all fail closed
        for bad_caps in (
            {"features": {"reranker_active": "off", "cross_encoder_reranking": False}},
            {"features": {"reranker_active": "lexical_fallback", "cross_encoder_reranking": False}},
            {"features": {"reranker_active": "neural", "cross_encoder_reranking": False}},
            {},
            "not-a-dict",
        ):
            with self.assertRaises(common.BenchError) as ctx:
                common.verify_reranker_capability(bad_caps)
            self.assertEqual(ctx.exception.code, int(common.ExitCode.GATE_FAILED))
            self.assertIn("hybrid+rerank requested", ctx.exception.message)

    def test_lifecycle_strict_attestation_fails_closed_if_unsigned_not_403(self) -> None:
        fake_client = mock.MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.store.return_value = {"id": "unexpected-accepted-write"}

        fake_daemon = mock.MagicMock()
        fake_daemon.client.return_value = fake_client
        fake_daemon.db_path = None
        fake_daemon.key_dir = None
        fake_daemon.work_dir = None

        with self.assertRaises(common.BenchError) as ctx:
            eval_lifecycle._run_core_primitives(
                fake_daemon,
                binary=common.DEFAULT_BINARY_PATH,
                iterations=3,
                attest_sign_bin=None,
                namespace="lc_test",
                label="batman_asi_hard",
                strict_attestation=True,
            )
        self.assertEqual(ctx.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("was not refused with HTTP 403", ctx.exception.message)

    def test_lifecycle_pg_reports_explicit_unsupported_attest_status(self) -> None:
        fake_client = mock.MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.store.return_value = {"id": "mem-1"}
        fake_client.recall.return_value = {"memories": []}
        fake_client.reflect.return_value = {"id": "ref-1"}

        fake_daemon = mock.MagicMock()
        fake_daemon.client.return_value = fake_client
        fake_daemon.db_path = None  # Postgres backend
        fake_daemon.key_dir = Path("/dev/null")
        fake_daemon.work_dir = Path("/dev/null")
        fake_daemon.rss_kib.return_value = 10240

        res = eval_lifecycle._run_core_primitives(
            fake_daemon,
            binary=common.DEFAULT_BINARY_PATH,
            iterations=3,
            attest_sign_bin=Path("/usr/local/bin/attest_sign_ts.py"),
            namespace="lc_pg",
            label="pg_test",
            strict_attestation=False,
        )
        self.assertEqual(
            res["store_attested"]["status"],
            "skipped_postgres_provisioning_unsupported",
        )

    def test_sanitize_binary_path_and_efficiency_positive_bounds(self) -> None:
        self.assertEqual(
            common.sanitize_binary_path_for_report("/home/alice/.local/bin/ai-memory"),
            "ai-memory",
        )
        self.assertEqual(
            common.sanitize_binary_path_for_report("/Users/bob/bin/ai-memory"),
            "ai-memory",
        )
        self.assertEqual(
            common.sanitize_binary_path_for_report("/usr/local/bin/ai-memory"),
            "/usr/local/bin/ai-memory",
        )

        # Finding #8: positive-bound validation in eval_efficiency
        self.assertEqual(
            eval_efficiency.main(["--queries", "0", "--allow-busy"]),
            int(common.ExitCode.USAGE_ERROR),
        )
        for bad_kw in (
            {"query_count": 0},
            {"add_sample_count": 0},
            {"budget_tokens": 0},
            {"recall_limit": 0},
            {"concurrency": 0},
        ):
            with self.assertRaises(common.BenchError) as ctx:
                eval_efficiency.run_efficiency_eval(
                    repo_root=REPO_ROOT,
                    binary=common.DEFAULT_BINARY_PATH,
                    backend=common.BackendKind.SQLITE,
                    retrieval_mode=common.RetrievalMode.KEYWORD,
                    scales=[10],
                    allow_busy=True,
                    **bad_kw,
                )
            self.assertEqual(ctx.exception.code, int(common.ExitCode.USAGE_ERROR))
            self.assertIn("must be a positive integer", ctx.exception.message)

    def test_all_evals_refuse_busy_host_without_allow_busy(self) -> None:
        with mock.patch.object(common, "read_loadavg", return_value=(9.5, 8.0, 7.0)):
            for fn in (
                lambda: eval_precision_mem.run_precision_mem_eval(
                    repo_root=REPO_ROOT,
                    binary=common.DEFAULT_BINARY_PATH,
                    backend=common.BackendKind.SQLITE,
                    retrieval_mode=common.RetrievalMode.KEYWORD,
                    allow_busy=False,
                ),
                lambda: eval_personamem.run_personamem_eval(
                    repo_root=REPO_ROOT,
                    binary=common.DEFAULT_BINARY_PATH,
                    backend=common.BackendKind.SQLITE,
                    retrieval_mode=common.RetrievalMode.KEYWORD,
                    allow_busy=False,
                ),
                lambda: eval_locomo.run_locomo_eval(
                    repo_root=REPO_ROOT,
                    binary=common.DEFAULT_BINARY_PATH,
                    backend=common.BackendKind.SQLITE,
                    retrieval_mode=common.RetrievalMode.KEYWORD,
                    allow_busy=False,
                ),
                lambda: eval_longmemeval_v100.run_longmemeval_v100(
                    repo_root=REPO_ROOT,
                    binary=common.DEFAULT_BINARY_PATH,
                    backend=common.BackendKind.SQLITE,
                    retrieval_mode=common.RetrievalMode.KEYWORD,
                    allow_busy=False,
                ),
            ):
                with self.assertRaises(common.BenchError) as ctx:
                    fn()
                self.assertEqual(ctx.exception.code, int(common.ExitCode.GATE_FAILED))
                self.assertIn("quiet-host gate refused latency run", ctx.exception.message)


class TestSha256VerifierAndGenerators(unittest.TestCase):
    """Verify SHA-256 checksum enforcement and 64-bit deterministic generators."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "unit-tests")
        self.case_dir = self.scratch / f"case-{uuid.uuid4().hex[:8]}"
        self.case_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        common.safe_rmtree_under_scratch(self.case_dir, self.scratch)

    def test_sha256_verifier_pass_mismatch_symlink_and_bad_hex(self) -> None:
        sample = self.case_dir / "dataset.json"
        payload = b'{"hello": "world"}\n'
        sample.write_bytes(payload)
        expected = hashlib.sha256(payload).hexdigest()

        self.assertEqual(common.verify_dataset_sha256(sample, expected), expected)
        self.assertEqual(common.verify_dataset_sha256(sample, expected.upper()), expected)

        wrong = "0" * 64
        with self.assertRaises(common.BenchError) as ctx_mis:
            common.verify_dataset_sha256(sample, wrong)
        self.assertEqual(ctx_mis.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("dataset SHA-256 mismatch", ctx_mis.exception.message)

        with self.assertRaises(common.BenchError) as ctx_hex:
            common.verify_dataset_sha256(sample, "not-a-sha")
        self.assertEqual(ctx_hex.exception.code, int(common.ExitCode.USAGE_ERROR))

        link = self.case_dir / "symlink.json"
        link.symlink_to(sample)
        with self.assertRaises(common.BenchError) as ctx_sym:
            common.verify_dataset_sha256(link, expected)
        self.assertEqual(ctx_sym.exception.code, int(common.ExitCode.USAGE_ERROR))
        self.assertIn("refusing symlink dataset path", ctx_sym.exception.message)

    def test_deterministic_generators_reproducible_and_seed_sensitive(self) -> None:
        seed_a = common.parse_seed64("0x1122334455667788")
        seed_b = common.parse_seed64("0x8877665544332211")

        # PrecisionMemBench
        p1 = eval_precision_mem.generate_precision_dataset(
            num_topics=5, gold_per_topic=2, distractors_per_topic=3, seed=seed_a
        )
        p2 = eval_precision_mem.generate_precision_dataset(
            num_topics=5, gold_per_topic=2, distractors_per_topic=3, seed=seed_a
        )
        p3 = eval_precision_mem.generate_precision_dataset(
            num_topics=5, gold_per_topic=2, distractors_per_topic=3, seed=seed_b
        )
        self.assertEqual(p1, p2)
        self.assertNotEqual(p1, p3)
        self.assertEqual(len(p1["beliefs"]), 25)
        self.assertEqual(len(p1["queries"]), 5)

        # PersonaMem
        pm1 = eval_personamem.generate_personamem_dataset(
            num_personas=3, traits_per_persona=2, filler_turns_per_persona=4, seed=seed_a
        )
        pm2 = eval_personamem.generate_personamem_dataset(
            num_personas=3, traits_per_persona=2, filler_turns_per_persona=4, seed=seed_a
        )
        pm3 = eval_personamem.generate_personamem_dataset(
            num_personas=3, traits_per_persona=2, filler_turns_per_persona=4, seed=seed_b
        )
        self.assertEqual(pm1, pm2)
        self.assertNotEqual(pm1, pm3)
        self.assertGreater(pm1["estimated_total_tokens"], 0)

        # LoCoMo & LongMemEval & Efficiency
        self.assertEqual(
            eval_locomo.generate_synthetic_locomo_dataset(num_dialogues=2, seed=seed_a),
            eval_locomo.generate_synthetic_locomo_dataset(num_dialogues=2, seed=seed_a),
        )
        self.assertEqual(
            eval_longmemeval_v100.generate_synthetic_longmemeval(num_questions=3, seed=seed_a),
            eval_longmemeval_v100.generate_synthetic_longmemeval(num_questions=3, seed=seed_a),
        )
        self.assertEqual(
            eval_efficiency.generate_efficiency_corpus(15, 5, seed_a),
            eval_efficiency.generate_efficiency_corpus(15, 5, seed_a),
        )

    def test_cli_parsers_fail_closed(self) -> None:
        self.assertEqual(eval_efficiency.parse_scales("50,10,50"), [10, 50])
        with self.assertRaises(common.BenchError):
            eval_efficiency.parse_scales("0")
        self.assertEqual(run_all.parse_suite_selection("all"), list(run_all.ALL_SUITES))
        with self.assertRaises(common.BenchError):
            run_all.parse_suite_selection("bogus_suite")
        self.assertEqual(
            run_all.parse_backends("sqlite,postgres"),
            [common.BackendKind.SQLITE, common.BackendKind.POSTGRES],
        )
        with self.assertRaises(common.BenchError):
            run_all.parse_backends("mysql")


class TestLiveAiMemorySmoke(unittest.TestCase):
    """End-to-end live smoke test against shipped /usr/local/bin/ai-memory v1.0.0."""

    def test_end_to_end_run_all_smoke_on_ephemeral_sqlite(self) -> None:
        binary = common.resolve_binary(common.DEFAULT_BINARY_PATH)
        scratch = common.ensure_scratch_dir(REPO_ROOT, "smoke-test-outputs")
        out_dir = scratch / f"run-{uuid.uuid4().hex[:8]}"
        try:
            consolidated, json_path, md_path = run_all.run_all_suites(
                repo_root=REPO_ROOT,
                binary=binary,
                suites=list(run_all.ALL_SUITES),
                backends=[common.BackendKind.SQLITE],
                retrieval_mode=common.RetrievalMode.KEYWORD,
                output_dir=out_dir,
                smoke=True,
                allow_busy=True,
                seed=common.DEFAULT_SEED_64,
            )
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            self.assertEqual(consolidated["run_mode"], "smoke_non_canonical")
            self.assertEqual(len(consolidated["runs"]), len(run_all.ALL_SUITES))

            # Verify parsed JSON round-trip & required fields across every suite
            raw_json_text = json_path.read_text(encoding="utf-8")
            self.assertNotIn("/home/", raw_json_text)
            self.assertNotIn("/Users/", raw_json_text)
            reloaded = json.loads(raw_json_text)
            self.assertIs(reloaded["canonical"], False)
            by_suite = {row["suite"]: row["result"] for row in reloaded["runs"]}
            self.assertEqual(set(by_suite.keys()), set(run_all.ALL_SUITES))
            for suite_name, suite_res in by_suite.items():
                self.assertIn("canonical", suite_res, f"missing canonical bool on {suite_name}")
                self.assertIsInstance(suite_res["canonical"], bool)

            # 1) Efficiency
            eff = by_suite["efficiency"]
            self.assertEqual(len(eff["scales"]), 1)
            self.assertGreater(eff["scales"][0]["recall"]["recall_at_5"], 0.0)
            self.assertGreater(eff["scales"][0]["recall"]["avg_tokens_injected"], 0.0)
            self.assertEqual(eff["scales"][0]["recall"]["tokenizer"], "stdlib_word_1.33x")

            # 2) Lifecycle + N3 Batman overhead
            lc = by_suite["lifecycle"]
            self.assertIn("attest_sign_configured", lc["config"])
            self.assertIn("attest_sign_name", lc["config"])
            self.assertNotIn("attest_sign_bin", lc["config"])
            base_leg = lc["legs"]["baseline_keyword"]
            self.assertGreater(base_leg["store_unsigned"]["count"], 0)
            self.assertGreater(base_leg["recall"]["count"], 0)
            self.assertGreater(base_leg["kg_query"]["count"], 0)
            self.assertIn("depth_1", base_leg["reflect"])
            self.assertTrue(base_leg["backup_restore"]["restored_stats_ok"])
            self.assertIsNotNone(lc["n3_batman_overhead"])
            self.assertIn("batman_asi_hard", lc["legs"])
            if lc["config"]["attest_sign_configured"]:
                self.assertIs(lc["legs"]["batman_asi_hard"]["unsigned_write_refused_403"], True)
                self.assertIs(lc["n3_batman_overhead"]["unsigned_write_refused_403"], True)
                self.assertGreater(lc["legs"]["batman_asi_hard"]["store_attested"]["count"], 0)
                self.assertIn("p50_ms", lc["legs"]["batman_asi_hard"]["store_attested"])

            # 3) PrecisionMemBench
            pm = by_suite["precision_mem"]
            self.assertGreater(pm["metrics"]["exact_set_f1_at_gold_k"], 0.0)
            self.assertGreater(pm["metrics"]["recall_at_k"]["R@5"], 0.0)

            # 4) PersonaMem
            pers = by_suite["personamem"]
            self.assertGreater(pers["metrics"]["current_trait_recall_at_5"], 0.0)
            self.assertGreater(pers["metrics"]["stale_fact_suppression_rate"], 0.0)

            # 5) LoCoMo (#8461 strict R@k vs QA separation)
            loc = by_suite["locomo"]
            self.assertIsNone(loc["qa_metrics"])
            self.assertGreater(loc["retrieval_metrics"]["overall"]["recall_hit_at_k"]["R@5"], 0.0)
            self.assertEqual(loc["retrieval_metrics"]["kg_multi_hop"]["path_hit_rate"], 1.0)
            self.assertEqual(loc["retrieval_metrics"]["temporal_timeline"]["order_accuracy"], 1.0)

            # 6) LongMemEval v100
            lme = by_suite["longmemeval"]
            self.assertIsNone(lme["track_b_llm_qa"])
            self.assertGreater(lme["track_a_retrieval"]["overall"]["recall_at_k"]["R@5"], 0.0)

            # Markdown summary includes Scope & Non-Applicable Benchmarks table
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("## Scope & Non-Applicable Benchmarks", md_text)
            for name in ("ATM-Bench", "ViDoRe V3", "MIRACL-Vision"):
                self.assertIn(name, md_text)
            self.assertFalse(
                (REPO_ROOT / ".local").exists(),
                "benchmark execution must never create untracked .local/ in repo root",
            )
        finally:
            if out_dir.exists():
                common.safe_rmtree_under_scratch(out_dir, scratch)


if __name__ == "__main__":
    unittest.main()
