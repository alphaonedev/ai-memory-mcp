# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests for workspace-ready coverage/check-thresholds.sh.

Exercises legacy single-crate resolution, workspace repo-root-relative keys,
cross-crate collision fail-closed guards, decomposed directory aggregation,
and missing-file fail-closed handling using synthetic llvm-cov JSON fixtures
under a disk-backed temporary directory (never /tmp).

Run:
    python3 -B -I -m unittest scripts/ci/tests/test_coverage_check_thresholds_ws.py
"""

import json
import os
import posixpath
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "coverage" / "check-thresholds.sh"
SRC = "src"


def _scratch_root():
    env_tmp = os.environ.get("TMPDIR")
    if env_tmp:
        root = Path(env_tmp)
        root.mkdir(parents=True, exist_ok=True)
        return str(root)
    fallback = REPO_ROOT / ".local-runs" / "tmp"
    fallback.mkdir(parents=True, exist_ok=True)
    return str(fallback)


def _cov_entry(filename, pct, covered, count):
    return {
        "filename": filename,
        "summary": {
            "lines": {
                "percent": pct,
                "covered": covered,
                "count": count,
            }
        },
    }


def _cov_doc(files, total_pct=95.0):
    return {
        "data": [
            {
                "files": files,
                "totals": {
                    "lines": {
                        "percent": total_pct,
                    }
                },
            }
        ]
    }


class CoverageCheckThresholdsWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cov-thresh-ws.", dir=_scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def _run_checker(self, toml_text, cov_obj):
        toml_path = self.tmp / "thresholds.toml"
        cov_path = self.tmp / "cov.json"
        toml_path.write_text(toml_text, encoding="utf-8")
        cov_path.write_text(json.dumps(cov_obj), encoding="utf-8")
        return subprocess.run(
            ["bash", str(SCRIPT), str(toml_path), str(cov_path)],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_legacy_single_crate_pass_and_canary(self):
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            '"config.rs" = 90\n'
            '"models/memory.rs" = 95\n'
            '"legacy_absent.rs" = 90\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join(str(REPO_ROOT), SRC, "config.rs"), 96.0, 96, 100),
            _cov_entry(posixpath.join("/other/ci/runner", SRC, "models/memory.rs"), 95.2, 476, 500),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GLOBAL: 95.00% >= 90.00%  PASS", res.stdout)
        self.assertIn("CANARY: models/memory.rs", res.stdout)
        self.assertIn("WARN: legacy_absent.rs", res.stdout)
        self.assertIn("All per-module thresholds: PASS", res.stdout)

    def test_legacy_single_crate_threshold_breach_fails(self):
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            '"config.rs" = 95\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join(str(REPO_ROOT), SRC, "config.rs"), 91.5, 183, 200),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAIL: config.rs", res.stdout)
        self.assertIn("91.50% < threshold 95%", res.stdout)

    def test_multi_crate_repo_relative_keys_exact_no_collision(self):
        core_lib = posixpath.join("crates/ai-memory-core", SRC, "lib.rs")
        http_lib = posixpath.join("crates/ai-memory-http", SRC, "lib.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            f'"{core_lib}" = 95\n'
            f'"{http_lib}" = 90\n'
        )
        # Include a foreign checkout root whose own path contains `/src/` to verify
        # `crates/<crate>/src/` is anchored before the generic root source segment.
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/src/repo", core_lib), 97.0, 97, 100),
            _cov_entry(posixpath.join(str(REPO_ROOT), http_lib), 92.0, 92, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 2 pass, 0 fail, 0 warn", res.stdout)

    def test_multi_crate_repo_relative_threshold_breach_isolated(self):
        core_lib = posixpath.join("crates/ai-memory-core", SRC, "lib.rs")
        http_lib = posixpath.join("crates/ai-memory-http", SRC, "lib.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            f'"{core_lib}" = 95\n'
            f'"{http_lib}" = 95\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", core_lib), 98.0, 98, 100),
            _cov_entry(posixpath.join("/ci/runner", http_lib), 88.0, 88, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(f"FAIL: {http_lib}", res.stdout)
        self.assertNotIn(f"FAIL: {core_lib}", res.stdout)
        self.assertIn("PER-MODULE: 1 pass, 1 fail, 0 warn", res.stdout)

    def test_ambiguous_legacy_key_across_crates_fails_closed(self):
        core_lib = posixpath.join("crates/ai-memory-core", SRC, "lib.rs")
        http_lib = posixpath.join("crates/ai-memory-http", SRC, "lib.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            '"lib.rs" = 90\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", core_lib), 99.0, 99, 100),
            _cov_entry(posixpath.join("/ci/runner", http_lib), 99.0, 99, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAIL: lib.rs", res.stdout)
        self.assertIn("ambiguous legacy key", res.stdout)
        self.assertIn(core_lib, res.stdout)
        self.assertIn(http_lib, res.stdout)

    def test_ambiguous_legacy_key_across_root_and_crate_fails_closed(self):
        root_cfg = posixpath.join(SRC, "config.rs")
        crate_cfg = posixpath.join("crates/ai-memory-security", SRC, "config.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            '"config.rs" = 90\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", root_cfg), 99.0, 99, 100),
            _cov_entry(posixpath.join("/ci/runner", crate_cfg), 99.0, 99, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("ambiguous legacy key", res.stdout)
        self.assertIn(root_cfg, res.stdout)
        self.assertIn(crate_cfg, res.stdout)

    def test_ambiguous_legacy_decomposed_dir_fails_closed(self):
        core_a = posixpath.join("crates/ai-memory-core", SRC, "errors/a.rs")
        http_a = posixpath.join("crates/ai-memory-http", SRC, "errors/a.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            '"errors.rs" = 90\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", core_a), 95.0, 95, 100),
            _cov_entry(posixpath.join("/ci/runner", http_a), 95.0, 95, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAIL: errors.rs", res.stdout)
        self.assertIn("ambiguous legacy key", res.stdout)

    def test_missing_repo_relative_key_fails_closed(self):
        missing_crate = posixpath.join("crates/ai-memory-core", SRC, "missing.rs")
        missing_root = posixpath.join(SRC, "missing.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            f'"{missing_crate}" = 90\n'
            f'"{missing_root}" = 90\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", SRC, "other.rs"), 99.0, 99, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn(f"FAIL: {missing_crate}", res.stdout)
        self.assertIn("not in coverage report (fail-closed)", res.stdout)
        self.assertIn(f"FAIL: {missing_root}", res.stdout)

    def test_repo_relative_decomposed_module_aggregates_weighted(self):
        key = posixpath.join("crates/ai-memory-core", SRC, "models.rs")
        sub_a = posixpath.join("crates/ai-memory-core", SRC, "models/a.rs")
        sub_b = posixpath.join("crates/ai-memory-core", SRC, "models/b.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 90.0\n"
            "[modules]\n"
            f'"{key}" = 92\n'
        )
        # Weighted average: (90 + 190) / (100 + 200) = 280 / 300 = 93.333333%
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", sub_a), 90.0, 90, 100),
            _cov_entry(posixpath.join("/ci/runner", sub_b), 95.0, 190, 200),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PER-MODULE: 1 pass, 0 fail, 0 warn", res.stdout)

        # Zero-count decomposed module fails closed.
        cov_zero = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", sub_a), 0.0, 0, 0),
        ])
        res_zero = self._run_checker(toml, cov_zero)
        self.assertEqual(res_zero.returncode, 1, res_zero.stdout + res_zero.stderr)
        self.assertIn("0 instrumented lines (fail-closed)", res_zero.stdout)

    def test_in_repo_vendor_src_does_not_shadow_root_src(self):
        root_lib = posixpath.join(SRC, "lib.rs")
        vendor_lib = posixpath.join("vendor/paste", SRC, "lib.rs")
        # Both repo-relative and legacy keys must evaluate the real root library (50%),
        # never vendor/paste's library (100%).
        for key in (root_lib, "lib.rs"):
            with self.subTest(key=key):
                toml = (
                    "[global]\n"
                    "min_line_coverage = 50.0\n"
                    "[modules]\n"
                    f'"{key}" = 90\n'
                )
                cov = _cov_doc([
                    _cov_entry(posixpath.join(str(REPO_ROOT), vendor_lib), 100.0, 100, 100),
                    _cov_entry(posixpath.join(str(REPO_ROOT), root_lib), 50.0, 50, 100),
                ])
                res = self._run_checker(toml, cov)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn(f"FAIL: {key}", res.stdout)
                self.assertIn("50.00% < threshold 90%", res.stdout)

    def test_foreign_root_duplicate_normalized_entries_fail_closed(self):
        root_lib = posixpath.join(SRC, "lib.rs")
        vendor_raw = posixpath.join("/other/runner/vendor/paste", SRC, "lib.rs")
        root_raw = posixpath.join("/other/runner", root_lib)
        # When two distinct raw foreign-root entries normalize to the same key,
        # fail closed instead of silently accepting the first row.
        for key in (root_lib, "lib.rs"):
            with self.subTest(key=key):
                toml = (
                    "[global]\n"
                    "min_line_coverage = 50.0\n"
                    "[modules]\n"
                    f'"{key}" = 90\n'
                )
                cov = _cov_doc([
                    _cov_entry(vendor_raw, 100.0, 100, 100),
                    _cov_entry(root_raw, 50.0, 50, 100),
                ])
                res = self._run_checker(toml, cov)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn(f"FAIL: {key}", res.stdout)
                self.assertIn(vendor_raw, res.stdout)
                self.assertIn(root_raw, res.stdout)
                self.assertIn("fail-closed", res.stdout)

    def test_cross_crate_exact_vs_decomposed_collision_both_directions(self):
        # Direction 1: root decomposed dir (10%) vs crate exact file (99%).
        other_cfg = posixpath.join("crates/ai-memory-other", SRC, "config.rs")
        root_cfg_sub = posixpath.join(SRC, "config/sub.rs")
        toml_cfg = (
            "[global]\n"
            "min_line_coverage = 50.0\n"
            "[modules]\n"
            '"config.rs" = 90\n'
        )
        cov_cfg = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", root_cfg_sub), 10.0, 10, 100),
            _cov_entry(posixpath.join("/ci/runner", other_cfg), 99.0, 99, 100),
        ])
        res_cfg = self._run_checker(toml_cfg, cov_cfg)
        self.assertEqual(res_cfg.returncode, 1, res_cfg.stdout + res_cfg.stderr)
        self.assertIn("ambiguous legacy key", res_cfg.stdout)
        self.assertIn(other_cfg, res_cfg.stdout)
        self.assertIn(posixpath.join(SRC, "config/"), res_cfg.stdout)

        # Direction 2: root exact file (99%) vs crate decomposed dir (10%).
        root_foo = posixpath.join(SRC, "foo.rs")
        other_foo_sub = posixpath.join("crates/ai-memory-other", SRC, "foo/sub.rs")
        toml_foo = (
            "[global]\n"
            "min_line_coverage = 50.0\n"
            "[modules]\n"
            '"foo.rs" = 90\n'
        )
        cov_foo = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", root_foo), 99.0, 99, 100),
            _cov_entry(posixpath.join("/ci/runner", other_foo_sub), 10.0, 10, 100),
        ])
        res_foo = self._run_checker(toml_foo, cov_foo)
        self.assertEqual(res_foo.returncode, 1, res_foo.stdout + res_foo.stderr)
        self.assertIn("ambiguous legacy key", res_foo.stdout)
        self.assertIn(root_foo, res_foo.stdout)
        self.assertIn(posixpath.join("crates/ai-memory-other", SRC, "foo/"), res_foo.stdout)

        # Same-root Rust 2018+ foo.rs + foo/sub.rs continues to select exact foo.rs.
        same_foo_sub = posixpath.join(SRC, "foo/sub.rs")
        cov_same = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", root_foo), 95.0, 95, 100),
            _cov_entry(posixpath.join("/ci/runner", same_foo_sub), 10.0, 10, 100),
        ])
        res_same = self._run_checker(toml_foo, cov_same)
        self.assertEqual(res_same.returncode, 0, res_same.stdout + res_same.stderr)
        self.assertIn("PER-MODULE: 1 pass, 0 fail, 0 warn", res_same.stdout)

    def test_cross_crate_exact_vs_on_disk_mod_rs_collision(self):
        # Sibling-crate exact vs decomposed directory fails closed.
        a_err = posixpath.join("crates/a", SRC, "errors.rs")
        b_err_sub = posixpath.join("crates/b", SRC, "errors/sub.rs")
        toml = (
            "[global]\n"
            "min_line_coverage = 50.0\n"
            "[modules]\n"
            '"errors.rs" = 90\n'
        )
        cov = _cov_doc([
            _cov_entry(posixpath.join("/ci/runner", a_err), 95.0, 95, 100),
            _cov_entry(posixpath.join("/ci/runner", b_err_sub), 50.0, 50, 100),
        ])
        res = self._run_checker(toml, cov)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("ambiguous legacy key", res.stdout)
        self.assertIn(a_err, res.stdout)
        self.assertIn(posixpath.join("crates/b", SRC, "errors/"), res.stdout)

        # On-disk root <stem>/mod.rs (even with no instrumented submodules)
        # collides with crates/a's <stem>.rs for legacy key "<stem>.rs".
        fake_repo = self.tmp / "fake-repo"
        fake_script = fake_repo / "coverage" / "check-thresholds.sh"
        fake_script.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SCRIPT, fake_script)
        (fake_repo / SRC / "ghost" / "mod.rs").parent.mkdir(parents=True, exist_ok=True)
        (fake_repo / SRC / "ghost" / "mod.rs").write_text("pub mod sub;\n", encoding="utf-8")
        toml_disk = (
            "[global]\n"
            "min_line_coverage = 50.0\n"
            "[modules]\n"
            '"ghost.rs" = 90\n'
        )
        crate_ghost = posixpath.join("crates/a", SRC, "ghost.rs")
        toml_path = self.tmp / "disk_thresholds.toml"
        cov_path = self.tmp / "disk_cov.json"
        toml_path.write_text(toml_disk, encoding="utf-8")
        cov_path.write_text(
            json.dumps(_cov_doc([_cov_entry(posixpath.join("/ci/runner", crate_ghost), 99.0, 99, 100)])),
            encoding="utf-8",
        )
        res_disk = subprocess.run(
            ["bash", str(fake_script), str(toml_path), str(cov_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_disk.returncode, 1, res_disk.stdout + res_disk.stderr)
        self.assertIn("ambiguous legacy key", res_disk.stdout)
        self.assertIn(crate_ghost, res_disk.stdout)
        self.assertIn(posixpath.join(SRC, "ghost/"), res_disk.stdout)


if __name__ == "__main__":
    unittest.main()
