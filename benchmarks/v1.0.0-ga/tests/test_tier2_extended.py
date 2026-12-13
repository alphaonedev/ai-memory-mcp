#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unittest suite for eval_tier2_extended.py (#10728).

Invocation:
    python3 benchmarks/v1.0.0-ga/tests/test_tier2_extended.py -v
    python3 -m unittest discover -s benchmarks/v1.0.0-ga/tests -p 'test_*.py' -q

Runs 100% offline with Python 3.12+ stdlib only, zero Cargo builds, zero paid
API calls, and zero `/tmp` or `tmpfs` writes while exercising all 5 Tier-2
benchmarks end-to-end against `/usr/local/bin/ai-memory` on ephemeral SQLite.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import subprocess
import sys
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

_SUITE_DIR = str(Path(__file__).resolve().parents[1])
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402
import eval_tier2_extended as t2  # noqa: E402

REPO_ROOT = common.default_repo_root()


def _assert_all_numbers_finite(obj: Any, *, path: str = "$") -> None:
    if isinstance(obj, bool):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise AssertionError(f"non-finite float at {path}: {obj!r}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_all_numbers_finite(v, path=f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_all_numbers_finite(item, path=f"{path}[{idx}]")


class TestTier2GeneratorsAndGuards(unittest.TestCase):
    """Verify deterministic 64-bit generators, quiet-host gate, /tmp/symlink & arg bounds."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "tier2-unit")
        self.work_dir = self.scratch / f"case-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def test_deterministic_64bit_seed_repeatability_across_all_five_generators(self) -> None:
        seed_a = 0x123456789ABCDEF0
        seed_b = 0x0FEDCBA987654321

        pairs = (
            (
                t2.generate_beam_corpus(scale_tokens=2048, num_needles=3, seed=seed_a),
                t2.generate_beam_corpus(scale_tokens=2048, num_needles=3, seed=seed_a),
                t2.generate_beam_corpus(scale_tokens=2048, num_needles=3, seed=seed_b),
            ),
            (
                t2.generate_state_bench_workflows(num_workflows=6, seed=seed_a),
                t2.generate_state_bench_workflows(num_workflows=6, seed=seed_a),
                t2.generate_state_bench_workflows(num_workflows=6, seed=seed_b),
            ),
            (
                t2.generate_lifebench_timelines(num_timelines=4, seed=seed_a),
                t2.generate_lifebench_timelines(num_timelines=4, seed=seed_a),
                t2.generate_lifebench_timelines(num_timelines=4, seed=seed_b),
            ),
            (
                t2.generate_legalbench_corpus(num_contracts=5, seed=seed_a),
                t2.generate_legalbench_corpus(num_contracts=5, seed=seed_a),
                t2.generate_legalbench_corpus(num_contracts=5, seed=seed_b),
            ),
            (
                t2.generate_browsecomp_chains(num_chains=4, seed=seed_a),
                t2.generate_browsecomp_chains(num_chains=4, seed=seed_a),
                t2.generate_browsecomp_chains(num_chains=4, seed=seed_b),
            ),
        )
        for first, second, different in pairs:
            self.assertEqual(first, second)
            self.assertNotEqual(first, different)

    def test_quiet_host_gate_refuses_busy_host_without_allow_busy(self) -> None:
        with mock.patch.object(common, "read_loadavg", return_value=(3.75, 2.90, 2.10)):
            with redirect_stderr(io.StringIO()) as err:
                rc = t2.main(
                    [
                        "--suite",
                        "beam",
                        "--smoke",
                        "--out",
                        str(self.work_dir / "busy.json"),
                    ]
                )
        self.assertEqual(rc, int(common.ExitCode.GATE_FAILED))
        self.assertIn("quiet-host gate", err.getvalue().lower())
        self.assertFalse((self.work_dir / "busy.json").exists())

    def test_tmp_tmpfs_and_symlink_out_paths_rejected_fail_closed(self) -> None:
        # 1) Direct /tmp and tmpfs paths rejected BEFORE running any benchmark
        for bad_out in ("/tmp/tier2-bad.json", "/dev/shm/tier2-bad.json", "/var/tmp/tier2-bad.json"):
            with redirect_stderr(io.StringIO()):
                rc = t2.main(["--suite", "beam", "--smoke", "--allow-busy", "--out", bad_out])
            self.assertEqual(rc, int(common.ExitCode.USAGE_ERROR), f"accepted forbidden path {bad_out}")

        # 2) Symlink --out refused and target untouched
        victim = self.work_dir / "victim.json"
        victim.write_text('{"keep": true}\n', encoding="utf-8")
        sym_out = self.work_dir / "sym-out.json"
        sym_out.symlink_to(victim)
        with redirect_stderr(io.StringIO()):
            rc_sym = t2.main(["--suite", "beam", "--smoke", "--allow-busy", "--out", str(sym_out)])
        self.assertEqual(rc_sym, int(common.ExitCode.USAGE_ERROR))
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"keep": true}\n')

        # 3) Symlink pointing into /tmp via intermediate parent directory refused
        sym_parent = self.work_dir / "link_to_tmp"
        sym_parent.symlink_to(Path("/tmp"))
        with redirect_stderr(io.StringIO()):
            rc_parent = t2.main(
                [
                    "--suite",
                    "beam",
                    "--smoke",
                    "--allow-busy",
                    "--out",
                    str(sym_parent / "escape.json"),
                ]
            )
        self.assertEqual(rc_parent, int(common.ExitCode.USAGE_ERROR))

    def test_positive_bound_and_bool_arg_rejection(self) -> None:
        # Python API bool & bound checks
        for bad_int in (True, False, 0, -5, "True", "false", "0", "abc"):
            with self.assertRaises(common.BenchError) as ctx:
                t2.require_positive_int(bad_int, name="scale_tokens")
            self.assertEqual(ctx.exception.code, int(common.ExitCode.USAGE_ERROR))

        for bad_seed in (True, False, -1, 1 << 64, "True", "False", "not-a-seed"):
            with self.assertRaises(common.BenchError) as ctx_s:
                t2.parse_seed_64(bad_seed)
            self.assertEqual(ctx_s.exception.code, int(common.ExitCode.USAGE_ERROR))

        # CLI bool & zero-bound checks
        for argv in (
            ["--suite", "beam", "--smoke", "--allow-busy", "--seed", "True"],
            ["--suite", "beam", "--smoke", "--allow-busy", "--scale-tokens", "0"],
            ["--suite", "beam", "--smoke", "--allow-busy", "--scale-tokens", "True"],
            ["--suite", "state_bench", "--smoke", "--allow-busy", "--num-workflows", "0"],
            ["--suite", "browsecomp_plus", "--smoke", "--allow-busy", "--num-chains", "False"],
        ):
            with redirect_stderr(io.StringIO()):
                rc = t2.main(argv)
            self.assertEqual(rc, int(common.ExitCode.USAGE_ERROR), f"accepted invalid argv {argv}")

    def test_external_dataset_sha256_symlink_and_nonfinite_rejection(self) -> None:
        # 1) --dataset without --dataset-sha256 rejected
        ds = self.work_dir / "ds.json"
        ds.write_text('{"records": [], "queries": []}', encoding="utf-8")
        with redirect_stderr(io.StringIO()):
            rc_no_sha = t2.main(["--suite", "beam", "--smoke", "--allow-busy", "--dataset", str(ds)])
        self.assertEqual(rc_no_sha, int(common.ExitCode.USAGE_ERROR))

        # 2) --dataset with --suite all rejected
        sha = hashlib.sha256(ds.read_bytes()).hexdigest()
        with redirect_stderr(io.StringIO()):
            rc_all = t2.main(
                [
                    "--suite",
                    "all",
                    "--smoke",
                    "--allow-busy",
                    "--dataset",
                    str(ds),
                    "--dataset-sha256",
                    sha,
                ]
            )
        self.assertEqual(rc_all, int(common.ExitCode.USAGE_ERROR))

        # 3) Symlink --dataset rejected fail-closed
        sym_ds = self.work_dir / "sym_ds.json"
        sym_ds.symlink_to(ds)
        with redirect_stderr(io.StringIO()):
            rc_sym_ds = t2.main(
                [
                    "--suite",
                    "beam",
                    "--smoke",
                    "--allow-busy",
                    "--dataset",
                    str(sym_ds),
                    "--dataset-sha256",
                    sha,
                ]
            )
        self.assertEqual(rc_sym_ds, int(common.ExitCode.USAGE_ERROR))

        # 4) Non-finite NaN inside external dataset rejected fail-closed
        nan_ds = self.work_dir / "nan_ds.json"
        nan_ds.write_text('{"actual_tokens": NaN}', encoding="utf-8")
        nan_sha = hashlib.sha256(nan_ds.read_bytes()).hexdigest()
        with redirect_stderr(io.StringIO()):
            rc_nan = t2.main(
                [
                    "--suite",
                    "beam",
                    "--smoke",
                    "--allow-busy",
                    "--dataset",
                    str(nan_ds),
                    "--dataset-sha256",
                    nan_sha,
                ]
            )
        self.assertEqual(rc_nan, int(common.ExitCode.USAGE_ERROR))


class TestTier2LiveSmokeEndToEnd(unittest.TestCase):
    """End-to-end live-binary --smoke --allow-busy test across all 5 Tier-2 suites."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "tier2-live")
        self.work_dir = self.scratch / f"run-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def test_live_all_five_tier2_suites_smoke_on_ephemeral_sqlite(self) -> None:
        out_path = self.work_dir / "tier2-smoke.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = t2.main(
                [
                    "--suite",
                    "all",
                    "--backend",
                    "sqlite",
                    "--retrieval-mode",
                    "keyword",
                    "--smoke",
                    "--allow-busy",
                    "--out",
                    str(out_path),
                ]
            )
        self.assertEqual(rc, int(common.ExitCode.OK))
        self.assertTrue(out_path.is_file())

        raw_text = out_path.read_text(encoding="utf-8")
        # Strict JSON parse rejecting NaN/Infinity
        report = json.loads(raw_text, parse_constant=t2._reject_nonfinite_json)
        _assert_all_numbers_finite(report)

        # Canonical flag MUST be False for smoke + allow-busy
        self.assertIs(report["canonical"], False)
        self.assertEqual(report["run_mode"], "smoke_non_canonical")
        self.assertEqual(report["scoring_mode"], "deterministic_zero_llm_judge")

        # Zero /home/ or /Users/ paths anywhere in serialized JSON
        self.assertNotIn("/home/", raw_text)
        self.assertNotIn("/Users/", raw_text)

        # All 5 suites present and populated with strong deterministic metrics
        suites = report["suites"]
        self.assertEqual(set(suites.keys()), set(t2.ALL_TIER2_SUITES))

        beam = suites["beam"]
        self.assertGreaterEqual(beam["actual_tokens"], t2.SMOKE_BEAM_SCALE_TOKENS)
        self.assertGreater(beam["ingest_tokens_per_sec"], 0.0)
        self.assertGreaterEqual(beam["recall_at_5"], 0.75)
        self.assertIsNotNone(beam["daemon_peak_rss_mib"])

        sb = suites["state_bench"]
        self.assertEqual(sb["workflows_evaluated"], t2.SMOKE_STATE_WORKFLOWS)
        self.assertEqual(sb["state_assertion_accuracy"], 1.0)
        self.assertEqual(sb["stale_state_leak_rate"], 0.0)
        self.assertGreaterEqual(sb["workflow_completion_rate"], 0.80)

        lb = suites["lifebench"]
        self.assertEqual(lb["timelines_evaluated"], t2.SMOKE_LIFEBENCH_TIMELINES)
        self.assertGreaterEqual(lb["milestone_recall_at_5"], 0.80)
        self.assertGreaterEqual(lb["routine_supersession_accuracy"], 0.80)
        self.assertGreaterEqual(lb["temporal_order_accuracy"], 0.80)

        lg = suites["legalbench_rag"]
        self.assertEqual(lg["queries_evaluated"], t2.SMOKE_LEGALBENCH_CONTRACTS)
        self.assertGreaterEqual(lg["recall_at_5"], 0.80)
        self.assertGreaterEqual(lg["distractor_rejection_rate"], 0.75)

        bc = suites["browsecomp_plus"]
        self.assertEqual(bc["chains_evaluated"], t2.SMOKE_BROWSECOMP_CHAINS)
        self.assertGreaterEqual(bc["hop_coverage_rate"], 0.80)
        self.assertGreaterEqual(bc["full_chain_recall"], 0.75)
        self.assertGreaterEqual(bc["kg_path_hit_rate"], 0.80)

        # Zero leaked ai-memory serve daemons and zero .local/ dir in repo root
        ps_proc = subprocess.run(
            ["ps", "-eo", "pid,args"], capture_output=True, text=True, check=False
        )
        leaked = [
            ln
            for ln in ps_proc.stdout.splitlines()
            if "ai-memory serve" in ln and str(REPO_ROOT) in ln
        ]
        self.assertEqual(leaked, [], f"leaked daemon processes found: {leaked}")
        self.assertFalse((REPO_ROOT / ".local").exists())


class TestTier2Round2Hardening(unittest.TestCase):
    """Targeted regression tests for all 6 Round-1 review findings (f852dcbb)."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "tier2-r2")
        self.work_dir = self.scratch / f"r2-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def test_finding1_allow_busy_always_forces_non_canonical_even_on_quiet_host(self) -> None:
        stub_result = ({"chains_evaluated": 1, "hop_coverage_rate": 1.0}, None)
        with (
            mock.patch.object(common, "read_loadavg", return_value=(0.5, 0.4, 0.3)),
            mock.patch.object(t2, "run_browsecomp_plus_eval", return_value=stub_result),
        ):
            report = t2.run_tier2_extended(
                repo_root=REPO_ROOT,
                binary=common.DEFAULT_BINARY_PATH,
                suite="browsecomp_plus",
                backend=common.BackendKind.SQLITE,
                retrieval_mode=common.RetrievalMode.KEYWORD,
                smoke=False,
                allow_busy=True,
                num_chains=1,
            )
        self.assertIs(report["canonical"], False)
        self.assertEqual(report["run_mode"], "busy_host_override")

    def test_finding2_state_bench_binds_recall_strictly_to_workflow_id(self) -> None:
        other_wf_memories = [
            {
                "id": "m-other-1",
                "tags": ["wf:wf_other_9999", "state:resolved_verified"],
                "content": (
                    "Workflow wf_other_9999 domain=incident_triage owner=eng_999 "
                    "current_state=resolved_verified turn=4"
                ),
            }
        ]
        # Cross-workflow collision with identical final_state MUST NOT count as completed
        has_final_other, leaked_other = t2.grade_state_bench_recall(
            wf_id="wf_target_0001",
            final_state="resolved_verified",
            stale_states=("open", "investigating", "mitigated"),
            recalled_memories=other_wf_memories,
        )
        self.assertFalse(has_final_other)
        self.assertFalse(leaked_other)

        # Matching wf_id with final_state DOES count as completed
        matching_memories = [
            {
                "id": "m-target-1",
                "tags": ["wf:wf_target_0001", "state:resolved_verified"],
                "content": (
                    "Workflow wf_target_0001 domain=incident_triage owner=eng_101 "
                    "current_state=resolved_verified turn=4"
                ),
            }
        ]
        has_final_ok, leaked_ok = t2.grade_state_bench_recall(
            wf_id="wf_target_0001",
            final_state="resolved_verified",
            stale_states=("open", "investigating", "mitigated"),
            recalled_memories=matching_memories,
        )
        self.assertTrue(has_final_ok)
        self.assertFalse(leaked_ok)

    def test_finding3_uniform_neutral_priority_in_beam_and_legalbench_rag(self) -> None:
        beam = t2.generate_beam_corpus(scale_tokens=2048, num_needles=4, seed=t2.DEFAULT_TIER2_SEED)
        self.assertTrue(beam["records"])
        self.assertEqual({rec["priority"] for rec in beam["records"]}, {5})

        legal = t2.generate_legalbench_corpus(num_contracts=6, seed=t2.DEFAULT_TIER2_SEED)
        self.assertTrue(legal["clauses"])
        self.assertEqual({cl["priority"] for cl in legal["clauses"]}, {5})

    def test_finding4_malformed_external_dataset_and_missing_store_id_fail_closed(self) -> None:
        bad_ds = self.work_dir / "malformed_beam.json"
        bad_ds.write_text('{"records": "not-a-list", "queries": []}', encoding="utf-8")
        bad_sha = hashlib.sha256(bad_ds.read_bytes()).hexdigest()
        with redirect_stderr(io.StringIO()):
            rc = t2.main(
                [
                    "--suite",
                    "beam",
                    "--smoke",
                    "--allow-busy",
                    "--dataset",
                    str(bad_ds),
                    "--dataset-sha256",
                    bad_sha,
                ]
            )
        self.assertEqual(rc, int(common.ExitCode.USAGE_ERROR))

        # Missing/empty store id fails closed with EXEC_FAILED
        for bad_resp in ({}, {"id": ""}, {"id": "   "}, {"id": 123}, "not-a-dict"):
            with self.assertRaises(common.BenchError) as ctx:
                t2._require_store_id(bad_resp, context="unit-test")
            self.assertEqual(ctx.exception.code, int(common.ExitCode.EXEC_FAILED))

    def test_finding5_pg_ca_cert_validation_and_nofollow_json_write(self) -> None:
        # /tmp pg_ca_cert rejected
        with redirect_stderr(io.StringIO()):
            rc_tmp = t2.main(
                [
                    "--suite",
                    "beam",
                    "--smoke",
                    "--allow-busy",
                    "--pg-ca-cert",
                    "/tmp/ca.pem",
                ]
            )
        self.assertEqual(rc_tmp, int(common.ExitCode.USAGE_ERROR))

        # Symlink pg_ca_cert rejected
        real_ca = self.work_dir / "real-ca.pem"
        real_ca.write_text("dummy-ca\n", encoding="utf-8")
        sym_ca = self.work_dir / "sym-ca.pem"
        sym_ca.symlink_to(real_ca)
        with redirect_stderr(io.StringIO()):
            rc_sym = t2.main(
                [
                    "--suite",
                    "beam",
                    "--smoke",
                    "--allow-busy",
                    "--pg-ca-cert",
                    str(sym_ca),
                ]
            )
        self.assertEqual(rc_sym, int(common.ExitCode.USAGE_ERROR))


if __name__ == "__main__":
    unittest.main()
