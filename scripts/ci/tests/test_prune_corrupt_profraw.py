#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/prune_corrupt_profraw.py (fail-closed profraw pruning)."""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "ci" / "prune_corrupt_profraw.py"
SCRATCH_BASE = ROOT / ".local-runs" / "test-prune-corrupt-profraw"

STUB_PROFDATA = """#!/usr/bin/env python3
import sys
from pathlib import Path

args = sys.argv[1:]
list_idx = args.index("-f") + 1
out_idx = args.index("-o") + 1
list_path = Path(args[list_idx])
out_path = Path(args[out_idx])

bad = []
files = [Path(line.strip()) for line in list_path.read_text(encoding="utf-8").splitlines() if line.strip()]
for f in files:
    data = f.read_bytes()
    if not data or data.startswith(b"CORRUPT"):
        bad.append(f)
        print(f"warning: {f}: invalid instrumentation profile data (file header is corrupt)", file=sys.stderr)

if bad:
    print("error: no profile can be merged", file=sys.stderr)
    sys.exit(1)

out_path.write_bytes(b"MERGED_OK")
sys.exit(0)
"""


class PruneCorruptProfrawTests(unittest.TestCase):
    def setUp(self) -> None:
        self.work = SCRATCH_BASE / self._testMethodName
        if self.work.exists():
            shutil.rmtree(self.work)
        self.profraw_dir = self.work / "profraw"
        self.scratch_dir = self.work / "scratch"
        self.profraw_dir.mkdir(parents=True, exist_ok=True)
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self.stub = self.work / "llvm-profdata"
        self.stub.write_text(STUB_PROFDATA, encoding="utf-8")
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IXUSR)

    def tearDown(self) -> None:
        if self.work.exists():
            shutil.rmtree(self.work)

    def _seed(self, valid_count: int, corrupt_count: int, zero_count: int = 0) -> None:
        for i in range(valid_count):
            (self.profraw_dir / f"valid-{i:03d}.profraw").write_bytes(b"VALID_PROFRAW_HEADER")
        for i in range(corrupt_count):
            (self.profraw_dir / f"corrupt-{i:03d}.profraw").write_bytes(b"CORRUPT_HEADER")
        for i in range(zero_count):
            (self.profraw_dir / f"empty-{i:03d}.profraw").write_bytes(b"")

    def _run(self, *extra: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["RUNNER_TEMP"] = str(self.scratch_dir)
        return subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT),
                "--dir",
                str(self.profraw_dir),
                "--llvm-profdata",
                str(self.stub),
                "--scratch-dir",
                str(self.scratch_dir),
                *extra,
            ],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_valid_passthrough(self) -> None:
        self._seed(valid_count=50, corrupt_count=0)
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("50 profraw files valid, 0 pruned", res.stdout)
        self.assertEqual(len(list(self.profraw_dir.glob("*.profraw"))), 50)

    def test_two_corrupt_pruned_and_merge_succeeds(self) -> None:
        self._seed(valid_count=50, corrupt_count=2)
        res = self._run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("::warning::prune_corrupt_profraw: removed corrupt profraw corrupt-000.profraw", res.stdout)
        self.assertIn("::warning::prune_corrupt_profraw: removed corrupt profraw corrupt-001.profraw", res.stdout)
        self.assertIn("pruned 2 corrupt profraw file(s); 50 valid remain", res.stdout)
        remaining = sorted(p.name for p in self.profraw_dir.glob("*.profraw"))
        self.assertEqual(len(remaining), 50)
        self.assertFalse(any(name.startswith("corrupt-") for name in remaining))

    def test_refuses_when_exceeds_five_percent(self) -> None:
        # 2 corrupt out of 40 total = exactly 5.0% -> must refuse (strict < 5%).
        self._seed(valid_count=38, corrupt_count=2)
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(">= 5 percent threshold", res.stderr)
        # Fail-closed: nothing deleted.
        self.assertEqual(len(list(self.profraw_dir.glob("*.profraw"))), 40)

    def test_refuses_when_exceeds_max_bad_cap(self) -> None:
        # 21 corrupt out of 500 total (< 5%) -> exceeds default cap of 20.
        self._seed(valid_count=479, corrupt_count=21)
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("exceeds cap 20", res.stderr)
        self.assertEqual(len(list(self.profraw_dir.glob("*.profraw"))), 500)

    def test_refuses_when_zero_valid_remain(self) -> None:
        self._seed(valid_count=0, corrupt_count=2)
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("0 valid remain", res.stderr)
        self.assertEqual(len(list(self.profraw_dir.glob("*.profraw"))), 2)

    def test_refuses_empty_directory(self) -> None:
        res = self._run()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no *.profraw files found", res.stderr)


if __name__ == "__main__":
    unittest.main()
