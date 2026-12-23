#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for coverage/check-thresholds.sh exact-first + fallback aggregation (#10749)."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_SRC = REPO_ROOT / "coverage" / "check-thresholds.sh"


def _scratch_root() -> Path:
    base = os.environ.get("TMPDIR") or str(REPO_ROOT / ".local-runs" / "tmp")
    path = Path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _cov_entry(rel_path: str, covered: int, count: int) -> dict:
    pct = (100.0 * covered / count) if count > 0 else 0.0
    return {
        "filename": f"/workspace/repo/src/{rel_path}",
        "summary": {
            "lines": {
                "covered": covered,
                "count": count,
                "percent": pct,
            }
        },
    }


def _run_gate(
    thresholds_lines: list[str],
    entries: list[dict],
    disk_files: list[str] | None = None,
    global_pct: float = 95.0,
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(dir=_scratch_root()) as td:
        root = Path(td)
        cov_dir = root / "coverage"
        cov_dir.mkdir(parents=True)
        script = cov_dir / "check-thresholds.sh"
        shutil.copy2(SCRIPT_SRC, script)

        for rel in disk_files or []:
            fp = root / "src" / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text("// fixture\n", encoding="utf-8")

        thresholds = cov_dir / "thresholds.toml"
        thresholds.write_text(
            "min_line_coverage = 90.0\n[modules]\n" + "\n".join(thresholds_lines) + "\n",
            encoding="utf-8",
        )
        cov_json = cov_dir / "cov.json"
        payload = {
            "data": [
                {
                    "totals": {"lines": {"percent": global_pct}},
                    "files": entries,
                }
            ]
        }
        cov_json.write_text(json.dumps(payload), encoding="utf-8")
        return subprocess.run(
            ["bash", str(script), str(thresholds), str(cov_json)],
            capture_output=True,
            text=True,
            check=False,
        )


class SplitModuleAggregationTests(unittest.TestCase):
    """Verify exact-first matching with descendant-excluded fallback aggregation."""

    def test_a_monolith_file_only(self) -> None:
        res = _run_gate(
            ['"alpha.rs" = 90'],
            [_cov_entry("alpha.rs", 92, 100)],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 1 pass, 0 fail, 0 warn", res.stdout)

    def test_b_exact_match_does_not_sweep_untracked_siblings(self) -> None:
        # Instrumented `handlers/mod.rs` and `cli/backup.rs` keep their exact
        # measurement instead of sweeping unrelated untracked files under `dir/`.
        res = _run_gate(
            ['"handlers/mod.rs" = 90', '"cli/backup.rs" = 89'],
            [
                _cov_entry("handlers/mod.rs", 95, 100),
                _cov_entry("handlers/unrelated_low.rs", 0, 500),
                _cov_entry("cli/backup.rs", 91, 100),
                _cov_entry("cli/backup/pg_native.rs", 0, 500),
            ],
            disk_files=["handlers/mod.rs", "cli/backup.rs", "cli/backup/pg_native.rs"],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 2 pass, 0 fail, 0 warn", res.stdout)

    def test_c_pure_reexport_mod_rs_omitted_uses_submodules(self) -> None:
        res = _run_gate(
            ['"beta.rs" = 90'],
            [
                _cov_entry("beta/bar.rs", 19, 20),
                _cov_entry("beta/sub/baz.rs", 45, 50),
            ],
            disk_files=["beta/mod.rs", "beta/bar.rs", "beta/sub/baz.rs"],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 1 pass, 0 fail, 0 warn", res.stdout)

        # Verify exact line-weighted math on fallback: (88 + 0) / (100 + 10) = 80.00% < 81%.
        res_fail = _run_gate(
            ['"beta.rs" = 81'],
            [
                _cov_entry("beta/bar.rs", 88, 100),
                _cov_entry("beta/baz.rs", 0, 10),
            ],
        )
        self.assertEqual(res_fail.returncode, 1, res_fail.stdout + res_fail.stderr)
        self.assertIn("measured 80.00% < threshold 81%", res_fail.stdout)

    def test_d_fail_closed_zero_count_when_mod_rs_on_disk(self) -> None:
        res = _run_gate(
            ['"gamma.rs" = 90'],
            [_cov_entry("gamma/empty.rs", 0, 0)],
            disk_files=["gamma/mod.rs"],
        )
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("gamma.rs", res.stdout)
        self.assertIn("0 instrumented lines (fail-closed)", res.stdout)

        res_omitted = _run_gate(
            ['"gamma/mod.rs" = 90'],
            [],
            disk_files=["gamma/mod.rs"],
        )
        self.assertEqual(res_omitted.returncode, 1, res_omitted.stdout + res_omitted.stderr)
        self.assertIn("0 instrumented lines (fail-closed)", res_omitted.stdout)

    def test_e_omitted_dir_mod_rs_aggregates_dir_tree_excluding_tracked(self) -> None:
        # Pure re-export federation/mod.rs omitted from JSON enforces 90% over
        # untracked federation/**/*.rs (91/100 = 91%), excluding tracked
        # federation/receive.rs + federation/receive/** and nested sub/mod.rs.
        res = _run_gate(
            [
                '"federation/mod.rs" = 90',
                '"federation/receive.rs" = 80',
                '"federation/sub/mod.rs" = 70',
            ],
            [
                _cov_entry("federation/helper.rs", 91, 100),
                _cov_entry("federation/receive/sal.rs", 0, 1000),
                _cov_entry("federation/sub/inner.rs", 0, 1000),
            ],
            disk_files=["federation/mod.rs", "federation/helper.rs"],
        )
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 1 pass, 2 fail, 0 warn", res.stdout)
        self.assertNotIn("FAIL: federation/mod.rs", res.stdout)
        self.assertNotIn("WARN: federation/mod.rs", res.stdout)

    def test_f_is_rs_fallback_excludes_tracked_descendants_symmetrically(self) -> None:
        # LOW L1 symmetry: omitted non-mod.rs `pkg.rs` excludes tracked `pkg/child.rs`
        # and `pkg/child/**`; `pkg/child.rs` stays exact at 55% >= 50%.
        res = _run_gate(
            ['"pkg.rs" = 90', '"pkg/child.rs" = 50'],
            [
                _cov_entry("pkg/base.rs", 92, 100),
                _cov_entry("pkg/child.rs", 55, 100),
                _cov_entry("pkg/child/detail.rs", 0, 500),
            ],
            disk_files=["pkg/mod.rs"],
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 2 pass, 0 fail, 0 warn", res.stdout)

    def test_g_prefix_collision_is_ignored(self) -> None:
        res_rs = _run_gate(
            ['"foo.rs" = 90'],
            [
                _cov_entry("foo/a.rs", 95, 100),
                _cov_entry("foobar/baz.rs", 0, 1000),
            ],
            disk_files=["foo/mod.rs"],
        )
        self.assertEqual(res_rs.returncode, 0, res_rs.stdout + res_rs.stderr)
        self.assertIn("PER-MODULE: 1 pass, 0 fail, 0 warn", res_rs.stdout)

        res_mod = _run_gate(
            ['"foo/mod.rs" = 90'],
            [
                _cov_entry("foo/a.rs", 95, 100),
                _cov_entry("foo_extra/bar.rs", 0, 1000),
            ],
            disk_files=["foo/mod.rs"],
        )
        self.assertEqual(res_mod.returncode, 0, res_mod.stdout + res_mod.stderr)
        self.assertIn("PER-MODULE: 1 pass, 0 fail, 0 warn", res_mod.stdout)

    def test_h_workspace_crate_lib_rs_aggregates_crate_src_excluding_tracked(self) -> None:
        # Pure re-export workspace crate root `crates/<crate>/src/lib.rs` behaves
        # identically to `*/mod.rs`: aggregates untracked files under
        # `crates/<crate>/src/**/*.rs` while excluding tracked descendants.
        with tempfile.TemporaryDirectory(dir=_scratch_root()) as td:
            root = Path(td)
            cov_dir = root / "coverage"
            cov_dir.mkdir(parents=True)
            script = cov_dir / "check-thresholds.sh"
            shutil.copy2(SCRIPT_SRC, script)

            lib_rs = root / "crates" / "ai-memory-fed" / "src" / "lib.rs"
            lib_rs.parent.mkdir(parents=True, exist_ok=True)
            lib_rs.write_text("pub mod peer;\npub mod helper;\n", encoding="utf-8")

            thresholds = cov_dir / "thresholds.toml"
            thresholds.write_text(
                'min_line_coverage = 90.0\n[modules]\n'
                '"crates/ai-memory-fed/src/lib.rs" = 90\n'
                '"crates/ai-memory-fed/src/peer.rs" = 90\n',
                encoding="utf-8",
            )
            cov_json = cov_dir / "cov.json"
            payload = {
                "data": [
                    {
                        "totals": {"lines": {"percent": 95.0}},
                        "files": [
                            {
                                "filename": str(root / "crates/ai-memory-fed/src/helper.rs"),
                                "summary": {"lines": {"covered": 92, "count": 100, "percent": 92.0}},
                            },
                            {
                                "filename": str(root / "crates/ai-memory-fed/src/peer.rs"),
                                "summary": {"lines": {"covered": 95, "count": 100, "percent": 95.0}},
                            },
                        ],
                    }
                ]
            }
            cov_json.write_text(json.dumps(payload), encoding="utf-8")
            res = subprocess.run(
                ["bash", str(script), str(thresholds), str(cov_json)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("PER-MODULE: 2 pass, 0 fail, 0 warn", res.stdout)


if __name__ == "__main__":
    unittest.main()
