#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for infra/lan-parity-test/run-parity-tests.py (#7086)."""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "infra" / "lan-parity-test" / "run-parity-tests.py"
SCRATCH_ROOT = REPO / ".local-runs" / "parity-7086-tests"

SPEC = importlib.util.spec_from_file_location("run_parity_tests_7086", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["run_parity_tests_7086"] = MOD
SPEC.loader.exec_module(MOD)


def _ok(stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["mock"], 0, stdout=stdout, stderr=stderr)


def _fail(rc: int = 1, stdout: str = "", stderr: str = "boom") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["mock"], rc, stdout=stdout, stderr=stderr)


class RunParityTests7086(unittest.TestCase):
    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="p7086-", dir=str(SCRATCH_ROOT))
        self.root = Path(self._tmp.name)
        self.ca = self.root / "ca.pem"
        self.ca.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")
        self.log = self.root / "run.log"
        self.fake_bin = self.root / "fake_test_bin-deadbeef"
        self.fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.fake_bin.chmod(0o755)
        self.artifact_json = json.dumps(
            {"reason": "compiler-artifact", "executable": str(self.fake_bin), "profile": {"test": True}}
        ) + "\n"
        self._env_patch = mock.patch.dict(os.environ, {"PG_PASS": "secret_pw_val"})
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        self._tmp.cleanup()

    def _base_argv(self, ca: Path | None = None) -> list[str]:
        return [
            "--host", "127.0.0.1",
            "--port", "15432",
            "--user", "ai_memory",
            "--maint-db", "maint_fixture_db",
            "--ca", str(ca or self.ca),
            "--log", str(self.log),
            "--repo-root", str(self.root),
        ]

    def test_password_cli_flag_is_refused(self):
        with self.assertRaises(SystemExit) as ctx:
            MOD.parse_args(self._base_argv() + ["--password", "should_fail"])
        self.assertEqual(ctx.exception.code, 2)

    def test_no_with_force_anywhere_in_script(self):
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("DROP DATABASE IF EXISTS \"", src)
        self.assertNotIn("WITH (FORCE)", src.replace("never ``WITH (FORCE)``", "").replace("never FORCE", ""))

    def test_ca_path_with_ampersand_is_url_encoded(self):
        amp_ca = self.root / "ca&test.pem"
        amp_ca.write_text("CERT\n", encoding="utf-8")
        dsn = MOD.build_dsn("127.0.0.1", "15432", "ai_memory", "pw", "db1", amp_ca)
        self.assertIn("sslmode=verify-full", dsn)
        self.assertIn("%26", dsn)
        self.assertNotIn("ca&test.pem", dsn)
        self.assertNotIn("pw@", MOD.redact_dsn(dsn, "pw"))
        self.assertIn(":<redacted>@", MOD.redact_dsn(dsn, "pw"))

    def test_missing_ca_exits_2(self):
        rc = MOD.main(self._base_argv(ca=self.root / "missing.pem"))
        self.assertEqual(rc, 2)

    def test_pass1_failure_still_runs_pass2_and_exits_nonzero(self):
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[0] == "psql":
                return _ok()
            if cmd[:2] == ["cargo", "test"] and "--no-run" in cmd:
                return _ok(stdout=self.artifact_json)
            if cmd[:2] == ["cargo", "test"]:
                return _fail(rc=101, stdout="pass1 failed\n")
            if cmd[0] == str(self.fake_bin) and "--list" in cmd:
                return _ok(stdout="live_one: test\n")
            if cmd[0] == str(self.fake_bin):
                return _ok(stdout="pass2 ok\n")
            return _ok()

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            rc = MOD.main(self._base_argv())

        self.assertEqual(rc, 101)
        self.assertTrue(
            any(c[0] == str(self.fake_bin) and "--include-ignored" in c for c in calls),
            "Pass 2 must still execute when Pass 1 fails",
        )
        log_text = self.log.read_text(encoding="utf-8")
        self.assertNotIn("secret_pw_val", log_text)

    def test_failed_create_does_not_drop_unowned_db(self):
        sqls: list[str] = []

        def fake_run(cmd, **kwargs):
            if cmd[0] == "psql":
                sql = cmd[-1]
                sqls.append(sql)
                if sql.startswith("CREATE DATABASE "):
                    return _fail(rc=1, stderr="already exists")
                return _ok()
            if cmd[:2] == ["cargo", "test"] and "--no-run" in cmd:
                return _ok(stdout=self.artifact_json)
            if cmd[0] == str(self.fake_bin) and "--list" in cmd:
                return _ok(stdout="live_one: test\n")
            return _ok()

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            rc = MOD.main(self._base_argv())

        self.assertEqual(rc, 1)
        drops = [s for s in sqls if s.startswith("DROP DATABASE ")]
        self.assertEqual(drops, [], f"failed CREATE must never trigger DROP: {drops}")

    def test_cleanup_drop_failure_returns_nonzero(self):
        def fake_run(cmd, **kwargs):
            if cmd[0] == "psql":
                sql = cmd[-1]
                if sql.startswith("DROP DATABASE "):
                    return _fail(rc=1, stderr="database is being accessed")
                return _ok()
            if cmd[:2] == ["cargo", "test"] and "--no-run" in cmd:
                return _ok(stdout=self.artifact_json)
            if cmd[0] == str(self.fake_bin) and "--list" in cmd:
                return _ok(stdout="")
            return _ok()

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(MOD.time, "sleep", return_value=None):
            rc = MOD.main(self._base_argv())

        self.assertEqual(rc, 1)

    def test_failed_ignored_list_is_error_not_zero_coverage(self):
        def fake_run(cmd, **kwargs):
            if cmd[0] == "psql":
                return _ok()
            if cmd[:2] == ["cargo", "test"] and "--no-run" in cmd:
                return _ok(stdout=self.artifact_json)
            if cmd[0] == str(self.fake_bin) and "--list" in cmd:
                return _fail(rc=127, stderr="missing shared lib")
            return _ok()

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            rc = MOD.main(self._base_argv())

        self.assertEqual(rc, 127)

    def test_sigterm_drops_owned_db_and_exits_143(self):
        sqls: list[str] = []

        def fake_run(cmd, **kwargs):
            if cmd[0] == "psql":
                sqls.append(cmd[-1])
                return _ok()
            if cmd[:2] == ["cargo", "test"]:
                os.kill(os.getpid(), signal.SIGTERM)
                return _ok()
            return _ok()

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            rc = MOD.main(self._base_argv())

        self.assertEqual(rc, 128 + signal.SIGTERM)
        creates = [s for s in sqls if s.startswith("CREATE DATABASE ")]
        drops = [s for s in sqls if s.startswith("DROP DATABASE ")]
        self.assertEqual(len(creates), 1)
        self.assertEqual(len(drops), 1)


if __name__ == "__main__":
    unittest.main()
