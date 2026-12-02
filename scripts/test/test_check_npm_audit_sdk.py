#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit test for scripts/check-npm-audit-sdk.py (#7084). No network."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-npm-audit-sdk.py"
SCRATCH_ROOT = Path(os.environ.get("TMPDIR") or ROOT / ".local-runs")


def run(argv, env=None):
    """Run the gate in a subprocess; returns (rc, stdout)."""
    import subprocess
    proc = subprocess.run([sys.executable, "-I", str(SCRIPT)] + argv,
                          capture_output=True, text=True, env=env, check=False)
    return proc.returncode, proc.stdout + proc.stderr


class NpmAuditGate(unittest.TestCase):
    def directory(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=SCRATCH_ROOT)
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    def write(self, text):
        p = self.directory() / "audit.json"
        p.write_text(text, encoding="utf-8")
        return str(p)

    def test_high_finding_exits_1(self):
        rep = {"metadata": {"vulnerabilities": {"info": 0, "low": 0, "moderate": 0,
                                                "high": 1, "critical": 0, "total": 1}},
               "vulnerabilities": {"undici": {"severity": "high", "range": "<6.28.1"}}}
        rc, out = run(["--json-file", self.write(json.dumps(rep))])
        self.assertEqual(rc, 1, out)
        self.assertIn("undici", out)
        self.assertIn("<6.28.1", out)

    def test_clean_exits_0(self):
        rep = {"metadata": {"vulnerabilities": {"info": 0, "low": 1, "moderate": 2,
                                                "high": 0, "critical": 0, "total": 3}},
               "vulnerabilities": {"low-fixture": {"severity": "low"},
                                   "moderate-one": {"severity": "moderate"},
                                   "moderate-two": {"severity": "moderate"}}}
        rc, out = run(["--json-file", self.write(json.dumps(rep))])
        self.assertEqual(rc, 0, out)

    def test_malformed_exits_2(self):
        for bad in ("not json", "{}", '{"metadata": {"vulnerabilities": 5}}'):
            rc, out = run(["--json-file", self.write(bad)])
            self.assertEqual(rc, 2, out)
            self.assertIn("check-npm-audit-sdk:", out)
            self.assertNotIn("can't open file", out)
            self.assertNotIn("Traceback", out)

    def test_missing_file_exits_2(self):
        rc, out = run(["--json-file", str(ROOT / ".local-runs" / "absent.json")])
        self.assertEqual(rc, 2, out)
        self.assertIn("check-npm-audit-sdk:", out)
        self.assertNotIn("can't open file", out)
        self.assertNotIn("Traceback", out)

    def test_npm_absent_exits_0_with_notice(self):
        env = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS")}
        env["PATH"] = str(self.directory())
        rc, out = run([], env=env)
        self.assertEqual(rc, 0, out)
        self.assertIn("::notice::", out)

    def test_npm_absent_under_ci_fails_closed_exits_2(self):
        for var in ("CI", "GITHUB_ACTIONS"):
            with self.subTest(var=var):
                env = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS")}
                env["PATH"] = str(self.directory())
                env[var] = "true"
                rc, out = run([], env=env)
                self.assertEqual(rc, 2, out)
                self.assertIn("::error::", out)
                self.assertNotIn("::notice::", out)

    def test_omit_dev_passes_flag_to_npm(self):
        bin_dir = self.directory()
        args_file = bin_dir / "argv.json"
        shim = bin_dir / "npm"
        report = json.dumps({
            "metadata": {"vulnerabilities": {"info": 0, "low": 0, "moderate": 0,
                                             "high": 0, "critical": 0, "total": 0}},
            "vulnerabilities": {},
        })
        shim.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            f"pathlib.Path({str(args_file)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
            f"print({report!r})\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        env = dict(os.environ, PATH=str(bin_dir))
        rc, out = run(["--omit-dev"], env=env)
        self.assertEqual(rc, 0, out)
        self.assertIn("--omit=dev", json.loads(args_file.read_text(encoding="utf-8")))
        rc, out = run([], env=env)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("--omit=dev", json.loads(args_file.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
