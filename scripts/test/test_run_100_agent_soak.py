#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit and loopback smoke tests for scripts/soak/run_100_agent_soak.py."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "soak" / "run_100_agent_soak.py"
SCRATCH_ROOT = REPO_ROOT / ".local-runs" / "soak-unit-tests"


def _load_soak_module():
    spec = importlib.util.spec_from_file_location("run_100_agent_soak", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


soak = _load_soak_module()


class TestSoakHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.work_dir = SCRATCH_ROOT / self._testMethodName
        if self.work_dir.exists():
            shutil.rmtree(self.work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            shutil.rmtree(self.work_dir)
        if SCRATCH_ROOT.exists() and not any(SCRATCH_ROOT.iterdir()):
            SCRATCH_ROOT.rmdir()

    def test_forbidden_tmp_paths_refused(self) -> None:
        for bad in ("/tmp", "/tmp/sub", "/var/tmp/x", "/private/tmp/y", "/dev/shm/z", "/run/a"):
            self.assertTrue(soak.is_forbidden_tmp_path(Path(bad)), bad)
            with self.assertRaises(ValueError):
                soak.validate_work_dir(bad)

        ok_dir = soak.validate_work_dir(str(self.work_dir / "disk-backed"))
        self.assertTrue(ok_dir.is_dir())
        self.assertFalse(soak.is_forbidden_tmp_path(ok_dir))

    def test_validate_work_dir_refuses_symlink_into_tmp(self) -> None:
        link = self.work_dir / "tmp-link"
        link.symlink_to("/tmp")
        with self.assertRaises(ValueError):
            soak.validate_work_dir(str(link))

    def test_validate_target_url(self) -> None:
        self.assertEqual(soak.validate_target_url("https://memory.example.invalid:8443").scheme, "https")
        for loopback in (
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ):
            self.assertEqual(soak.validate_target_url(loopback).scheme, "http")

        for bad in (
            "http://example.invalid:8080",
            "ftp://127.0.0.1:21",
            "https://user:redacted@example.invalid:8443",
            "https://memory.example.invalid:8443?foo=bar",
            "https://memory.example.invalid:8443#frag",
            "https://",
        ):
            with self.assertRaises(ValueError, msg=bad):
                soak.validate_target_url(bad)

    def test_load_api_key_file_and_env(self) -> None:
        key_file = self.work_dir / "api.key"
        key_file.write_text("sk-test-token-value\n", encoding="utf-8")
        self.assertEqual(soak.load_api_key(str(key_file)), "sk-test-token-value")

        empty_file = self.work_dir / "empty.key"
        empty_file.write_text("   \n", encoding="utf-8")
        with self.assertRaises(ValueError):
            soak.load_api_key(str(empty_file))

        multi_file = self.work_dir / "multi.key"
        multi_file.write_text("line1\nline2\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            soak.load_api_key(str(multi_file))

        link = self.work_dir / "link.key"
        link.symlink_to(key_file)
        with self.assertRaises(ValueError):
            soak.load_api_key(str(link))

        prev = os.environ.get("AI_MEMORY_API_KEY")
        try:
            os.environ["AI_MEMORY_API_KEY"] = "env-secret-value"
            self.assertEqual(soak.load_api_key(None), "env-secret-value")
            os.environ["AI_MEMORY_API_KEY"] = "bad\nvalue"
            with self.assertRaises(ValueError):
                soak.load_api_key(None)
        finally:
            if prev is None:
                os.environ.pop("AI_MEMORY_API_KEY", None)
            else:
                os.environ["AI_MEMORY_API_KEY"] = prev

    def test_parse_weights(self) -> None:
        parsed = soak.parse_weights("store=50,recall=30,link=10,a2a_signal=10")
        self.assertEqual(parsed, {"store": 50, "recall": 30, "link": 10, "a2a_signal": 10})
        for bad in (
            "unknown=10",
            "store=-1",
            "store=0,recall=0",
            "store=abc",
            "store_only",
        ):
            with self.assertRaises(ValueError, msg=bad):
                soak.parse_weights(bad)

    def test_percentiles_nearest_rank(self) -> None:
        self.assertEqual(
            soak.percentiles([]),
            {"p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None},
        )
        self.assertEqual(
            soak.percentiles([7.25]),
            {"p50_ms": 7.25, "p95_ms": 7.25, "p99_ms": 7.25, "max_ms": 7.25},
        )
        samples = [float(i) for i in range(1, 101)]
        self.assertEqual(
            soak.percentiles(samples),
            {"p50_ms": 50.0, "p95_ms": 95.0, "p99_ms": 99.0, "max_ms": 100.0},
        )

    def test_is_sqlite_busy_text(self) -> None:
        self.assertTrue(soak.is_sqlite_busy_text(b'{"error":"SQLITE_BUSY"}'))
        self.assertTrue(soak.is_sqlite_busy_text(b"database is locked"))
        self.assertTrue(soak.is_sqlite_busy_text(b"Database table is locked"))
        self.assertFalse(soak.is_sqlite_busy_text(b'{"error":"not found"}'))

    def test_parse_chain_verification_output(self) -> None:
        good = soak.parse_chain_verification_output(json.dumps({"chain_holds": True, "events": 42}), 0)
        self.assertTrue(good["ok"])
        self.assertTrue(good["chain_holds"])

        broken = soak.parse_chain_verification_output(json.dumps({"chain_holds": False}), 0)
        self.assertFalse(broken["ok"])
        self.assertFalse(broken["chain_holds"])

        nz = soak.parse_chain_verification_output(json.dumps({"chain_holds": True}), 2)
        self.assertFalse(nz["ok"])

        empty = soak.parse_chain_verification_output("   ", 0)
        self.assertFalse(empty["ok"])

        bad_json = soak.parse_chain_verification_output("{not-json", 0)
        self.assertFalse(bad_json["ok"])

    def test_attest_body_pool(self) -> None:
        pool_file = self.work_dir / "pool.jsonl"
        line1 = '{"agent_id":"ai:soak-000@example.invalid","title":"t1","content":"c1"}'
        line2 = '{"title":"t2","content":"c2"}'
        pool_file.write_text(f"\n{line1}\n{line2}\n", encoding="utf-8")

        pool = soak.AttestBodyPool(str(pool_file))
        self.assertTrue(pool.enabled)
        self.assertEqual(pool.remaining(), 2)
        self.assertEqual(pool.next_body(), ("ai:soak-000@example.invalid", line1.encode("utf-8")))
        self.assertEqual(pool.next_body(), (None, line2.encode("utf-8")))
        self.assertIsNone(pool.next_body())
        self.assertTrue(pool.exhausted)

        link = self.work_dir / "pool-link.jsonl"
        link.symlink_to(pool_file)
        with self.assertRaises(ValueError):
            soak.AttestBodyPool(str(link))

        empty_pool = self.work_dir / "empty.jsonl"
        empty_pool.write_text("\n\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            soak.AttestBodyPool(str(empty_pool))

        bad_obj = self.work_dir / "array.jsonl"
        bad_obj.write_text("[1,2,3]\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            soak.AttestBodyPool(str(bad_obj))

        bad_json = self.work_dir / "bad.jsonl"
        bad_json.write_text("{oops\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            soak.AttestBodyPool(str(bad_json))

    def _base_metrics(self) -> object:
        m = soak.SoakMetrics()
        m.record("store", 201, b'{"id":"1"}', 2.0)
        m.record("recall", 200, b'{"memories":[]}', 3.0)
        return m

    def test_build_report_pass_and_markdown(self) -> None:
        report = soak.build_report(
            self._base_metrics(),
            backend="sqlite",
            agents=100,
            duration_secs=2.0,
            work_dir=self.work_dir,
            thresholds=soak.GateThresholds(require_chain_check=True),
            rss_start={"vm_rss_kib": 1000, "vm_hwm_kib": 1000},
            rss_peak_kib=2000,
            fd_start=10,
            fd_end=12,
            leaked_child_pids=[],
            chain_result={"checked": True, "ok": True, "chain_holds": True},
            signal_mode="a2a",
            attest_enabled=False,
        )
        self.assertEqual(report["schema"], "ai-memory-soak-report/v1")
        self.assertTrue(report["gates"]["passed"])
        self.assertEqual(report["totals"]["throughput_ops_per_sec"], 1.0)
        self.assertEqual(report["resources"]["fd_delta"], 2)
        self.assertEqual(report["resources"]["tmpfs_writes_detected"], 0)
        md = soak.render_markdown_report(report)
        self.assertIn("# 100-Agent Soak Report — PASS", md)
        self.assertIn("`store`", md)

    def test_build_report_fail_closed_gates(self) -> None:
        cases = [
            ("zero_ops", soak.SoakMetrics(), {}, soak.GateThresholds(), None, []),
            (
                "error_nonzero",
                self._metrics_with_error(500, b"boom"),
                {},
                soak.GateThresholds(),
                None,
                [],
            ),
            (
                "sqlite_busy",
                self._metrics_with_error(503, b"SQLITE_BUSY: database is locked"),
                {},
                soak.GateThresholds(max_errors=10, max_sqlite_busy=0),
                None,
                [],
            ),
            (
                "rss_exceeded",
                self._base_metrics(),
                {"rss_peak_kib": 9999},
                soak.GateThresholds(rss_ceiling_kib=1024),
                None,
                [],
            ),
            (
                "fd_delta_exceeded",
                self._base_metrics(),
                {"fd_start": 10, "fd_end": 100},
                soak.GateThresholds(max_fd_delta=10),
                None,
                [],
            ),
            (
                "leaked_pid",
                self._base_metrics(),
                {},
                soak.GateThresholds(),
                None,
                [4242],
            ),
            (
                "pool_exhausted",
                self._metrics_exhausted(),
                {},
                soak.GateThresholds(),
                None,
                [],
            ),
            (
                "chain_broken",
                self._base_metrics(),
                {},
                soak.GateThresholds(),
                {"checked": True, "ok": False, "chain_holds": False},
                [],
            ),
            (
                "chain_required_missing",
                self._base_metrics(),
                {},
                soak.GateThresholds(require_chain_check=True),
                None,
                [],
            ),
        ]
        for label, metrics, extra, thresholds, chain_res, leaked in cases:
            with self.subTest(label=label):
                report = soak.build_report(
                    metrics,
                    backend="sqlite",
                    agents=10,
                    duration_secs=1.0,
                    work_dir=self.work_dir,
                    thresholds=thresholds,
                    rss_start={"vm_rss_kib": 100, "vm_hwm_kib": 100},
                    rss_peak_kib=extra.get("rss_peak_kib", 200),
                    fd_start=extra.get("fd_start", 10),
                    fd_end=extra.get("fd_end", 10),
                    leaked_child_pids=leaked,
                    chain_result=chain_res,
                    signal_mode="a2a",
                    attest_enabled=False,
                )
                self.assertFalse(report["gates"]["passed"], label)
                self.assertTrue(report["gates"]["failures"], label)
                md = soak.render_markdown_report(report)
                self.assertIn("# 100-Agent Soak Report — FAIL", md)
                self.assertIn("## Gate Failures", md)

    def _metrics_with_error(self, status: int, body: bytes) -> object:
        m = self._base_metrics()
        m.record("store", status, body, 10.0)
        return m

    def _metrics_exhausted(self) -> object:
        m = self._base_metrics()
        m.mark_pool_exhausted()
        return m

    def test_self_test_end_to_end(self) -> None:
        rc = soak.main(["--self-test", "--work-dir", str(self.work_dir)])
        self.assertEqual(rc, soak.EXIT_OK)
        json_path = self.work_dir / "self-test-report.json"
        md_path = self.work_dir / "self-test-report.md"
        self.assertTrue(json_path.is_file())
        self.assertTrue(md_path.is_file())
        report = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "ai-memory-soak-report/v1")
        self.assertTrue(report["gates"]["passed"])
        self.assertGreater(report["totals"]["succeeded"], 0)
        self.assertEqual(report["totals"]["errors"], 0)
        self.assertEqual(report["totals"]["sqlite_busy"], 0)
        self.assertEqual(report["resources"]["tmpfs_writes_detected"], 0)

    def test_run_soak_notify_mode_loopback(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), soak._MockSoakHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ns = argparse.Namespace(
                base_url=f"http://127.0.0.1:{port}",
                backend="sqlite",
                agents=4,
                duration_secs=0.4,
                weights="store=20,recall=0,link=0,a2a_signal=80",
                work_dir=str(self.work_dir),
                api_key_file=None,
                ca_cert=None,
                attest_pool=None,
                namespace_prefix="notify-test",
                signal_mode="notify",
                timeout_secs=5.0,
                think_ms=2.0,
                server_pid=None,
                ai_memory_bin=None,
                db=None,
                max_errors=0,
                max_sqlite_busy=0,
                rss_ceiling_kib=soak.DEFAULT_RSS_CEILING_KIB,
                max_fd_delta=soak.DEFAULT_FD_DELTA_MAX,
                require_chain_check=False,
                output=None,
                report_md=None,
            )
            report = soak.run_soak(ns)
            self.assertTrue(report["gates"]["passed"])
            self.assertGreater(report["operations"]["a2a_signal"]["succeeded"], 0)
            self.assertEqual(report["totals"]["errors"], 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
