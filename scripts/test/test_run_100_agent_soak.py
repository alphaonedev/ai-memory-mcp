#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit and loopback smoke tests for scripts/soak/run_100_agent_soak.py."""

from __future__ import annotations

import argparse
from collections import deque
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import threading
import unittest
import unittest.mock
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

    def test_forbidden_tmp_paths_and_mountinfo_tmpfs(self) -> None:
        for bad in ("/tmp", "/tmp/sub", "/var/tmp/x", "/private/tmp/y", "/dev/shm/z", "/run/a"):
            self.assertTrue(soak.is_forbidden_tmp_path(Path(bad)), bad)
            with self.assertRaises(ValueError):
                soak.validate_work_dir(bad)

        ok_dir = soak.validate_work_dir(str(self.work_dir / "disk-backed"))
        self.assertTrue(ok_dir.is_dir())
        self.assertFalse(soak.is_forbidden_tmp_path(ok_dir))

        # Verify mountinfo tmpfs/ramfs detection fires even outside the 5 prefixes.
        with unittest.mock.patch.object(soak, "_mountinfo_fstype", return_value="tmpfs"):
            self.assertTrue(soak.is_forbidden_tmp_path(self.work_dir / "fake-tmpfs"))
        with unittest.mock.patch.object(soak, "_mountinfo_fstype", return_value="ext4"):
            with unittest.mock.patch.object(soak, "_statfs_magic", return_value=soak.RAMFS_MAGIC):
                self.assertTrue(soak.is_forbidden_tmp_path(self.work_dir / "fake-ramfs"))

    def test_validate_non_tmp_path_refuses_symlink_into_tmp(self) -> None:
        link = self.work_dir / "tmp-link"
        link.symlink_to("/tmp")
        with self.assertRaises(ValueError):
            soak.validate_work_dir(str(link))
        with self.assertRaises(ValueError):
            soak.validate_non_tmp_path(str(link), "--output")

    def test_validate_target_url(self) -> None:
        self.assertEqual(
            soak.validate_target_url("https://memory.local.test:8443").scheme, "https"
        )
        for loopback in (
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ):
            self.assertEqual(soak.validate_target_url(loopback).scheme, "http")

        for bad in (
            "http://remote.local.test:8080",
            "ftp://127.0.0.1:21",
            "https://user:redacted@local.test:8443",
            "https://memory.local.test:8443?foo=bar",
            "https://memory.local.test:8443#frag",
            "https://",
        ):
            with self.assertRaises(ValueError, msg=bad):
                soak.validate_target_url(bad)

    def test_load_api_key_owner_only_and_env(self) -> None:
        key_file = self.work_dir / "api.key"
        key_file.write_text("sample-key-alpha\n", encoding="utf-8")
        os.chmod(key_file, 0o600)
        self.assertEqual(soak.load_api_key(str(key_file)), "sample-key-alpha")

        # Non-owner-only (group-readable) key file must be refused fail-closed.
        # Patch lstat rather than calling chmod with permissive bits on disk.
        real_st = os.lstat(key_file)
        fake_st = os.stat_result(
            (stat.S_IFREG | 0o640,) + tuple(real_st[1:])
        )
        with unittest.mock.patch("os.lstat", return_value=fake_st):
            with self.assertRaises(ValueError):
                soak.load_api_key(str(key_file))

        empty_file = self.work_dir / "empty.key"
        empty_file.write_text("   \n", encoding="utf-8")
        os.chmod(empty_file, 0o600)
        with self.assertRaises(ValueError):
            soak.load_api_key(str(empty_file))

        multi_file = self.work_dir / "multi.key"
        multi_file.write_text("line1\nline2\n", encoding="utf-8")
        os.chmod(multi_file, 0o600)
        with self.assertRaises(ValueError):
            soak.load_api_key(str(multi_file))

        link = self.work_dir / "link.key"
        link.symlink_to(key_file)
        with self.assertRaises(ValueError):
            soak.load_api_key(str(link))

        prev = os.environ.get("AI_MEMORY_API_KEY")
        try:
            os.environ["AI_MEMORY_API_KEY"] = "sample-env-beta"
            self.assertEqual(soak.load_api_key(None), "sample-env-beta")
            os.environ["AI_MEMORY_API_KEY"] = "bad\nvalue"
            with self.assertRaises(ValueError):
                soak.load_api_key(None)
        finally:
            if prev is None:
                os.environ.pop("AI_MEMORY_API_KEY", None)
            else:
                os.environ["AI_MEMORY_API_KEY"] = prev

    def test_build_ssl_context_tls12_and_prevalidation(self) -> None:
        ctx = soak.build_ssl_context(None)
        self.assertEqual(ctx.minimum_version, soak.ssl.TLSVersion.TLSv1_2)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, soak.ssl.CERT_REQUIRED)

        with self.assertRaises(ValueError):
            soak.build_ssl_context(None, client_cert="/no/such/cert.pem", client_key=None)
        with self.assertRaises(ValueError):
            soak.build_ssl_context("/tmp/ca.pem")
        bad_ca = self.work_dir / "bad-ca.pem"
        bad_ca.write_text("not a pem", encoding="utf-8")
        with self.assertRaises(ValueError):
            soak.build_ssl_context(str(bad_ca))

    def test_parse_weights(self) -> None:
        parsed = soak.parse_weights("store=50,recall=30,link=10,a2a_signal=10")
        self.assertEqual(parsed, {"store": 50, "recall": 30, "link": 10, "a2a_signal": 10})
        for bad in ("unknown=10", "store=-1", "store=0,recall=0", "store=abc", "store_only"):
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

    def test_metrics_rejects_malformed_2xx_and_jsonrpc_error(self) -> None:
        m = soak.SoakMetrics()
        m.record("a2a_signal", 200, b'{"jsonrpc":"2.0","error":{"code":-32602,"message":"bad"}}', 1.0)
        m.record("store", 201, b"not-json", 1.0)
        m.record("recall", 200, b"[1,2,3]", 1.0)
        m.record("store", 201, b'{"id":"ok-1"}', 2.0)
        self.assertEqual(m.succeeded["store"], 1)
        self.assertEqual(m.errors["a2a_signal"], 1)
        self.assertEqual(m.errors["store"], 1)
        self.assertEqual(m.errors["recall"], 1)

    def test_parse_chain_verification_output_strict(self) -> None:
        good = soak.parse_chain_verification_output(
            json.dumps(
                {"chain_holds": True, "signature_failures": [], "fully_verified": True}
            ),
            0,
        )
        self.assertTrue(good["ok"])

        for bad_payload in (
            {"chain_holds": False, "signature_failures": [], "fully_verified": True},
            {"chain_holds": True, "signature_failures": [1], "fully_verified": False},
            {"chain_holds": True, "signature_failures": [], "fully_verified": False},
            {"chain_holds": True},
        ):
            res = soak.parse_chain_verification_output(json.dumps(bad_payload), 0)
            self.assertFalse(res["ok"], bad_payload)

        nz = soak.parse_chain_verification_output(
            json.dumps({"chain_holds": True, "signature_failures": [], "fully_verified": True}),
            2,
        )
        self.assertFalse(nz["ok"])
        self.assertFalse(soak.parse_chain_verification_output("   ", 0)["ok"])
        self.assertFalse(soak.parse_chain_verification_output("{not-json", 0)["ok"])

    def test_run_chain_verification_refuses_pg_url_and_handles_timeout(self) -> None:
        pg_res = soak.run_chain_verification(
            "ai-memory", "postgres://db.local.test/app", self.work_dir
        )
        self.assertFalse(pg_res["ok"])
        self.assertIn("postgres URL", pg_res["reason"])

        with unittest.mock.patch("subprocess.Popen", side_effect=OSError("missing bin")):
            os_res = soak.run_chain_verification("missing-bin", None, self.work_dir)
            self.assertFalse(os_res["ok"])

        fake_proc = unittest.mock.MagicMock()
        fake_proc.pid = 999999
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="ai-memory", timeout=1),
            ("", ""),
        ]
        with unittest.mock.patch("subprocess.Popen", return_value=fake_proc):
            to_res = soak.run_chain_verification(
                "ai-memory", None, self.work_dir, timeout_secs=1
            )
            self.assertFalse(to_res["ok"])
            self.assertIn("timed out", to_res["reason"])
            fake_proc.kill.assert_called_once()

    def test_attest_body_pool_validation(self) -> None:
        pool_file = self.work_dir / "pool.jsonl"
        line1 = json.dumps(
            {
                "agent_id": "soak-nhi-000",
                "signature": "sig-1",
                "created_at": "2026-12-22T00:00:00+00:00",
                "title": "t1",
                "content": "c1",
            }
        )
        line2 = json.dumps(
            {
                "metadata": {"agent_id": "soak-nhi-001"},
                "signature": "sig-2",
                "created_at": "2026-12-22T00:00:01+00:00",
                "title": "t2",
                "content": "c2",
            }
        )
        pool_file.write_text(f"\n{line1}\n{line2}\n", encoding="utf-8")

        pool = soak.AttestBodyPool(str(pool_file))
        self.assertTrue(pool.enabled)
        self.assertEqual(pool.remaining(), 2)
        self.assertEqual(pool.next_body(), ("soak-nhi-000", line1.encode("utf-8")))
        self.assertEqual(pool.next_body(), ("soak-nhi-001", line2.encode("utf-8")))
        self.assertIsNone(pool.next_body())
        self.assertTrue(pool.exhausted)

        # Missing signature / created_at / agent_id must fail closed.
        for bad in (
            {"agent_id": "a", "created_at": "2026-01-01T00:00:00Z"},
            {"agent_id": "a", "signature": "s"},
            {"signature": "s", "created_at": "2026-01-01T00:00:00Z"},
        ):
            bad_file = self.work_dir / "missing.jsonl"
            bad_file.write_text(json.dumps(bad) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                soak.AttestBodyPool(str(bad_file))

        link = self.work_dir / "pool-link.jsonl"
        link.symlink_to(pool_file)
        with self.assertRaises(ValueError):
            soak.AttestBodyPool(str(link))

    def test_pick_distinct_link_pair_prefers_same_owner(self) -> None:
        buf: deque[tuple[str, str]] = deque(maxlen=4)
        self.assertIsNone(soak._pick_distinct_link_pair(buf))
        buf.append(("id-1", "a"))
        buf.append(("id-1", "a"))
        self.assertIsNone(soak._pick_distinct_link_pair(buf))
        buf.append(("id-2", "b"))
        buf.append(("id-3", "a"))
        self.assertEqual(soak._pick_distinct_link_pair(buf), ("id-3", "id-1", "a"))

    def test_child_process_tracker_detects_live_spawn(self) -> None:
        tracker = soak.ChildProcessTracker()
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            tracker.register(proc.pid)
            self.assertIn(proc.pid, tracker.find_leaked())
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            tracker.unregister(proc.pid)
        self.assertNotIn(proc.pid, tracker.find_leaked())

    def test_build_report_pass_and_fail_closed_gates(self) -> None:
        def _base_metrics():
            m = soak.SoakMetrics()
            m.record("store", 201, b'{"id":"1"}', 2.0)
            m.record("recall", 200, b'{"memories":[]}', 3.0)
            return m

        good = soak.build_report(
            _base_metrics(),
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
            chain_result={
                "checked": True,
                "ok": True,
                "chain_holds": True,
                "signature_failures": [],
                "fully_verified": True,
            },
            signal_mode="a2a",
            attest_enabled=False,
        )
        self.assertTrue(good["gates"]["passed"])
        self.assertIn("# 100-Agent Soak Report — PASS", soak.render_markdown_report(good))

        err_m = _base_metrics()
        err_m.record("store", 503, b"SQLITE_BUSY: database is locked", 10.0)
        ex_m = _base_metrics()
        ex_m.mark_pool_exhausted()

        for label, metrics, extra, thresholds, chain_res, leaked in [
            ("zero_ops", soak.SoakMetrics(), {}, soak.GateThresholds(), None, []),
            ("sqlite_busy", err_m, {}, soak.GateThresholds(max_errors=10), None, []),
            ("rss", _base_metrics(), {"rss_peak_kib": 9999}, soak.GateThresholds(rss_ceiling_kib=1024), None, []),
            ("fd", _base_metrics(), {"fd_start": 10, "fd_end": 100}, soak.GateThresholds(max_fd_delta=10), None, []),
            ("pid", _base_metrics(), {}, soak.GateThresholds(), None, [4242]),
            ("pool", ex_m, {}, soak.GateThresholds(), None, []),
            ("chain_bad", _base_metrics(), {}, soak.GateThresholds(), {"checked": True, "ok": False}, []),
            ("chain_missing", _base_metrics(), {}, soak.GateThresholds(require_chain_check=True), None, []),
        ]:
            with self.subTest(label=label):
                rep = soak.build_report(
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
                self.assertFalse(rep["gates"]["passed"], label)

    def test_self_test_end_to_end(self) -> None:
        rc = soak.main(["--self-test", "--work-dir", str(self.work_dir)])
        self.assertEqual(rc, soak.EXIT_OK)
        report = json.loads((self.work_dir / "self-test-report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "ai-memory-soak-report/v1")
        self.assertTrue(report["gates"]["passed"])
        self.assertGreater(report["operations"]["a2a_signal"]["succeeded"], 0)
        self.assertEqual(report["totals"]["errors"], 0)
        self.assertEqual(report["totals"]["sqlite_busy"], 0)
        self.assertEqual(report["resources"]["leaked_child_pids"], [])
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
                client_cert=None,
                client_key=None,
                attest_pool=None,
                namespace_prefix="notify-test",
                signal_mode="notify",
                timeout_secs=5.0,
                think_ms=2.0,
                server_pid=None,
                ai_memory_bin=None,
                db=None,
                key_dir=None,
                audit_pubkey=None,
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
