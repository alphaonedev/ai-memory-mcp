#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/consolidate_tests_codemod.py (#10749 Phase 2.2).

Run: python3 -m unittest scripts/ci/tests/test_consolidate_tests_codemod.py
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "ci" / "consolidate_tests_codemod.py"
SCRATCH = REPO / ".local-runs" / "test-consolidate-tests-codemod"

SPEC = importlib.util.spec_from_file_location("consolidate_tests_codemod", SCRIPT)
cm = importlib.util.module_from_spec(SPEC)
sys.modules["consolidate_tests_codemod"] = cm
SPEC.loader.exec_module(cm)

LARGE_SOURCE_LINES = 5000
LARGE_CEILING_SECS = 2.0


class MaskRustTests(unittest.TestCase):
    def test_masks_comments_and_raw_strings_preserving_length_and_newlines(self):
        src = (
            '// #![cfg(feature = "comment_only")]\n'
            '/* nested /* #![allow(x)] */ */\n'
            'const RAW: &str = r#"#![cfg(nope)] { mod fake; }"#;\n'
            '#![cfg(feature = "sal")]\n'
        )
        code, shape = cm.mask_rust(src)
        self.assertEqual(len(code), len(src))
        self.assertEqual(len(shape), len(src))
        self.assertEqual(code.count("\n"), src.count("\n"))
        self.assertNotIn("comment_only", code)
        self.assertNotIn("nope", shape)
        self.assertNotIn("fake", shape)
        self.assertIn('#![cfg(feature = "sal")]', code)
        self.assertIn("#![cfg(", shape)

    def test_linear_time_on_large_input(self):
        body = 'fn helper() { let s = "tests/foo.rs"; }\n' * LARGE_SOURCE_LINES
        self.assertGreater(len(body), 100_000)
        t0 = time.monotonic()
        code, shape = cm.mask_rust(body)
        elapsed = time.monotonic() - t0
        self.assertEqual(len(code), len(body))
        self.assertEqual(len(shape), len(body))
        self.assertLess(elapsed, LARGE_CEILING_SECS)


class TransformSourceTests(unittest.TestCase):
    def setUp(self):
        self.file_map = {
            "alpha": {
                "new_bin": "it_sqlite_core",
                "mod_prefix": "alpha",
                "old_path": "tests/alpha.rs",
                "new_path": "tests/it_sqlite_core/alpha.rs",
                "execution_class": "sqlite_parallel",
            },
            "beta": {
                "new_bin": "it_sqlite_core",
                "mod_prefix": "beta",
                "old_path": "tests/beta.rs",
                "new_path": "tests/it_sqlite_core/beta.rs",
                "execution_class": "sqlite_parallel",
            },
            "gamma_pg": {
                "new_bin": "it_pg_pool_core",
                "mod_prefix": "gamma_pg",
                "old_path": "tests/gamma_pg.rs",
                "new_path": "tests/it_pg_pool_core/gamma_pg.rs",
                "execution_class": "pg_pool",
            },
        }

    def test_promotes_depth0_inner_attrs_preserves_line_count_and_keeps_proptest_config(self):
        src = (
            "// header\n"
            '#![cfg(feature = "sal")]\n'
            "#![allow(\n"
            "    clippy::too_many_lines,\n"
            "    clippy::doc_markdown,\n"
            ")]\n"
            "//! module doc comment\n"
            "proptest! {\n"
            "    #![proptest_config(ProptestConfig::with_cases(16))]\n"
            "    #[test]\n"
            "    fn prop_a(x in 0..10u32) { assert!(x < 10); }\n"
            "}\n"
        )
        new_src, meta = cm.transform_test_source(
            stem="alpha",
            src=src,
            target_bin="it_sqlite_core",
            file_map=self.file_map,
            moved_subdirs={},
            own_moved_subdirs=set(),
            bin_uses_common=True,
        )
        self.assertEqual(new_src.count("\n"), src.count("\n"))
        self.assertEqual(meta["cfg_preds"], ('feature = "sal"',))
        self.assertEqual(len(meta["outer_attrs"]), 2)
        self.assertEqual(meta["outer_attrs"][0], '#[cfg(feature = "sal")]')
        self.assertTrue(meta["outer_attrs"][1].startswith("#[allow("))
        self.assertNotIn('#![cfg(feature = "sal")]', new_src)
        self.assertIn("#![proptest_config(ProptestConfig::with_cases(16))]", new_src)

    def test_hoists_common_and_rewrites_paths_and_includes_and_literals(self):
        src = (
            "mod common;\n"
            '#[path = "common/tmp_retain.rs"]\n'
            "mod tmp_retain;\n"
            '#[path = "common/key_dir_sandbox.rs"]\n'
            "mod key_dir_sandbox;\n"
            '#[path = "common/census_config_10301.rs"]\n'
            "mod census_config;\n"
            'const SRC: &str = include_str!("../migrations/sqlite/0001.sql");\n'
            'const FIX: &str = include_str!("fixtures/sample.json");\n'
            'const SAME_BIN: &str = include_str!("beta.rs");\n'
            'const OTHER_BIN: &str = include_str!("gamma_pg.rs");\n'
            'const SELF_REF: &str = "tests/alpha.rs";\n'
            'const SYNTHETIC: &str = "tests/x.rs";\n'
        )
        new_src, meta = cm.transform_test_source(
            stem="alpha",
            src=src,
            target_bin="it_sqlite_core",
            file_map=self.file_map,
            moved_subdirs={},
            own_moved_subdirs=set(),
            bin_uses_common=True,
        )
        # Rustfmt-compliant `#[allow(unused_imports)]\nuse crate::common;` adds 1 line for bare `mod common;`.
        self.assertEqual(new_src.count("\n"), src.count("\n") + 1)
        self.assertIn("#[allow(unused_imports)]\nuse crate::common;", new_src)
        self.assertTrue(meta["uses_common"])
        self.assertIn("tmp_retain", meta["common_submods"])
        self.assertIn("common/key_dir_sandbox.rs", meta["hoisted_helpers"])
        self.assertNotIn("common/census_config_10301.rs", meta["hoisted_helpers"])
        self.assertIn("use crate::common;", new_src)
        self.assertIn("use crate::common::tmp_retain;", new_src)
        self.assertIn("use crate::key_dir_sandbox;", new_src)
        self.assertIn('#[path = "../common/census_config_10301.rs"]', new_src)
        self.assertIn('include_str!("../../migrations/sqlite/0001.sql")', new_src)
        self.assertIn('include_str!("../fixtures/sample.json")', new_src)
        self.assertIn('include_str!("beta.rs")', new_src)
        self.assertIn('include_str!("../it_pg_pool_core/gamma_pg.rs")', new_src)
        self.assertIn('"tests/it_sqlite_core/alpha.rs"', new_src)
        self.assertIn('"tests/x.rs"', new_src)


class RenderMainAndConfigsTests(unittest.TestCase):
    def test_cfg_union_simplification(self):
        self.assertIsNone(cm._simplify_cfg_union([()]))
        self.assertIsNone(cm._simplify_cfg_union([('feature = "sal"',), ()]))
        self.assertEqual(
            cm._simplify_cfg_union([('feature = "sal-postgres"',), ('feature = "sal-postgres"',)]),
            'feature = "sal-postgres"',
        )
        self.assertEqual(
            cm._simplify_cfg_union([('feature = "sal"',), ('feature = "sal-postgres"',)]),
            'any(feature = "sal", feature = "sal-postgres")',
        )

    def test_render_main_emits_single_common_and_cfg_gated_hoisted_helper(self):
        members = [
            (
                "pg_a",
                {
                    "outer_attrs": ['#[cfg(feature = "sal-postgres")]'],
                    "cfg_preds": ('feature = "sal-postgres"',),
                    "uses_common": True,
                    "common_submods": {"pg_barrier"},
                    "hoisted_helpers": {"common/pg_bind_wait.rs": {"pg_bind_wait"}},
                },
            ),
        ]
        rendered = cm.render_binary_main_rs("it_pg_pool_core", "pg_pool", members, bin_uses_common=True)
        self.assertEqual(rendered.count('#[path = "../common/mod.rs"]'), 1)
        self.assertIn('#[cfg(feature = "sal-postgres")]\n#[allow(unused_imports)]\npub(crate) use common::pg_barrier;', rendered)
        self.assertIn(
            '#[cfg(feature = "sal-postgres")]\n#[allow(dead_code, unused_imports)]\n#[path = "../common/pg_bind_wait.rs"]\nmod pg_bind_wait;',
            rendered,
        )
        self.assertIn('#[cfg(feature = "sal-postgres")]\nmod pg_a;', rendered)

    def test_remap_allowlist_text_and_update_cargo_toml(self):
        allow = (
            "# header\n"
            "3 tests/alpha.rs\n"
            "1 tests/common/mod.rs\n"
        )
        remapped = cm.remap_allowlist_text(allow, {"tests/alpha.rs": "tests/it_sqlite_core/alpha.rs"})
        self.assertIn("3 tests/it_sqlite_core/alpha.rs\n", remapped)
        self.assertIn("1 tests/common/mod.rs\n", remapped)

        cargo = (
            "[[test]]\n"
            'name = "acceptance_nhi_sqlite"\n'
            'path = "tests/acceptance/acceptance_nhi_sqlite.rs"\n'
            "\n"
            "# #3344 — durable embed-skip DENIED/ALLOWED coverage.\n"
            "# second comment\n"
            "[[test]]\n"
            'name = "embed_skip_undecryptable_3344"\n'
            'required-features = ["sal"]\n'
            "\n"
            "[[bench]]\n"
            'name = "recall"\n'
        )
        updated = cm.update_cargo_toml(cargo)
        self.assertIn('name = "acceptance_nhi_sqlite"', updated)
        self.assertNotIn('name = "embed_skip_undecryptable_3344"', updated)
        # Idempotent second call
        self.assertEqual(cm.update_cargo_toml(updated), updated)


class SyntheticRepoIdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.root = SCRATCH / self.id().rsplit(".", 1)[-1]
        if self.root.exists():
            shutil.rmtree(self.root)
        (self.root / "tests" / "common").mkdir(parents=True)
        (self.root / "scripts" / "ci").mkdir(parents=True)
        (self.root / ".config").mkdir(parents=True)
        (self.root / "coverage").mkdir(parents=True)

        # Copy sibling classifier scripts into synthetic repo
        for name in ("partition_test_binaries.py", "workflow_annotation.py", "pg_isolate_cluster_audit.py"):
            shutil.copy2(REPO / "scripts" / "ci" / name, self.root / "scripts" / "ci" / name)

        (self.root / "tests" / "common" / "mod.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
        (self.root / "tests" / "issue_800_batman_mode.rs").write_text("#[test] fn batman() {}\n", encoding="utf-8")
        (self.root / "tests" / "handlers_concurrent_http_no_block.rs").write_text("#[test] fn timing() {}\n", encoding="utf-8")
        (self.root / "tests" / "integration.rs").write_text("mod common;\n#[test] fn integ() {}\n", encoding="utf-8")
        (self.root / "tests" / "row_attestations_10040.rs").write_text("#[test] fn row_att() {}\n", encoding="utf-8")
        (self.root / "tests" / "pg_foo_test.rs").write_text(
            '#! [cfg(feature = "sal-postgres")]\nmod common;\n#[test] fn pg_t() { let _ = "AI_MEMORY_TEST_POSTGRES_URL"; }\n',
            encoding="utf-8",
        )
        (self.root / "tests" / "sqlite_recall_test.rs").write_text(
            "mod common;\n#[test] fn sq_t() { assert!(common::ok()); }\n",
            encoding="utf-8",
        )
        (self.root / "scripts" / "ci" / "pg_isolate_serial_residual.txt").write_text(
            "row_attestations_10040\n", encoding="utf-8"
        )
        (self.root / ".config" / "nextest.toml").write_text(
            "[[profile.ci.overrides]]\nfilter = 'binary(handlers_concurrent_http_no_block)'\nthreads-required = 'num-cpus'\n",
            encoding="utf-8",
        )
        (self.root / "coverage" / "nextest-cov.toml").write_text("", encoding="utf-8")

    def tearDown(self):
        if self.root.exists():
            shutil.rmtree(self.root)

    def test_apply_then_check_and_idempotent_rerun(self):
        rc1 = cm.main(["--root", str(self.root), "--apply"])
        self.assertEqual(rc1, cm.EXIT_OK)

        # Standalone kept at top level; consolidated binaries created under tests/it_*/main.rs
        top_rs = sorted(p.name for p in (self.root / "tests").glob("*.rs"))
        self.assertEqual(top_rs, ["issue_800_batman_mode.rs"])
        self.assertTrue((self.root / "tests" / "it_timing_exclusive" / "main.rs").is_file())
        self.assertTrue((self.root / "tests" / "it_pg_residual" / "main.rs").is_file())
        self.assertTrue((self.root / "tests" / "it_pg_pool_core" / "main.rs").is_file())
        self.assertTrue((self.root / "tests" / "it_sqlite_core" / "main.rs").is_file())

        # Check mode passes
        rc_check = cm.main(["--root", str(self.root), "--check"])
        self.assertEqual(rc_check, cm.EXIT_OK)

        # Snapshot all files and run --apply a second time -> byte-identical idempotency
        snap_before = {
            str(p.relative_to(self.root)): p.read_bytes()
            for p in sorted(self.root.rglob("*"))
            if p.is_file()
        }
        rc2 = cm.main(["--root", str(self.root), "--apply"])
        self.assertEqual(rc2, cm.EXIT_OK)
        snap_after = {
            str(p.relative_to(self.root)): p.read_bytes()
            for p in sorted(self.root.rglob("*"))
            if p.is_file()
        }
        self.assertEqual(snap_before, snap_after)

        # Verify map schema
        data = json.loads((self.root / cm.MAP_FILE_REL).read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["files"]["sqlite_recall_test"]["execution_class"], "sqlite_parallel")
        self.assertEqual(data["files"]["pg_foo_test"]["execution_class"], "pg_pool")
        self.assertEqual(data["files"]["row_attestations_10040"]["execution_class"], "pg_residual")

    def test_outer_attrs_deduplicates_synthetic_and_inner_cfg(self):
        src = '#![cfg(feature = "sal")]\n#[test] fn t() {}\n'
        _, meta = cm.transform_test_source(
            stem="embed_skip_undecryptable_3344",
            src=src,
            target_bin="it_pg_pool_core",
            file_map={},
            moved_subdirs={},
            own_moved_subdirs=set(),
            bin_uses_common=False,
        )
        self.assertEqual(meta["outer_attrs"].count('#[cfg(feature = "sal")]'), 1)

    def test_check_refuses_symlink_and_path_traversal_and_missing_mod_and_unmapped_file(self):
        rc1 = cm.main(["--root", str(self.root), "--apply"])
        self.assertEqual(rc1, cm.EXIT_OK)

        # 1. Path traversal in consolidation map -> refused
        map_path = self.root / cm.MAP_FILE_REL
        orig_map = map_path.read_text(encoding="utf-8")
        bad_trav = json.loads(orig_map)
        bad_trav["files"]["sqlite_recall_test"]["new_path"] = "tests/../outside.rs"
        map_path.write_text(json.dumps(bad_trav), encoding="utf-8")
        self.assertEqual(cm.main(["--root", str(self.root), "--check"]), cm.EXIT_DRIFT)
        map_path.write_text(orig_map, encoding="utf-8")

        # 2. Symlink inside tests/<bin>/ -> refused
        outside = self.root / "outside_secret.rs"
        outside.write_text("#[test] fn evil() {}\n", encoding="utf-8")
        target = self.root / "tests" / "it_sqlite_core" / "sqlite_recall_test.rs"
        saved_target = target.read_text(encoding="utf-8")
        target.unlink()
        os.symlink(outside, target)
        try:
            self.assertEqual(cm.main(["--root", str(self.root), "--check"]), cm.EXIT_DRIFT)
        finally:
            target.unlink()
            target.write_text(saved_target, encoding="utf-8")
            outside.unlink()

        # 3. Missing `mod <stem>;` in tests/<bin>/main.rs -> refused
        main_rs = self.root / "tests" / "it_sqlite_core" / "main.rs"
        saved_main = main_rs.read_text(encoding="utf-8")
        main_rs.write_text(saved_main.replace("mod sqlite_recall_test;", ""), encoding="utf-8")
        self.assertEqual(cm.main(["--root", str(self.root), "--check"]), cm.EXIT_DRIFT)
        main_rs.write_text(saved_main, encoding="utf-8")

        # 4. Unmapped extra .rs inside tests/<bin>/ -> refused
        orphan = self.root / "tests" / "it_sqlite_core" / "orphan_unmapped.rs"
        orphan.write_text("#[test] fn orphan() {}\n", encoding="utf-8")
        try:
            self.assertEqual(cm.main(["--root", str(self.root), "--check"]), cm.EXIT_DRIFT)
        finally:
            orphan.unlink()

        # Back to clean state
        self.assertEqual(cm.main(["--root", str(self.root), "--check"]), cm.EXIT_OK)

    def test_remap_rust_const_table_paths_remaps_and_sorts(self):
        sample = (
            'const VERIFY_COLLECT_SITES_10116: &[(&str, [usize; 4])] = &[\n'
            '    ("crate_mod/row_attest/tests.rs", [1, 1, 2, 0]),\n'
            '    ("tests/alpha_test.rs", [3, 0, 0, 0]),\n'
            '    ("tests/zeta_test.rs", [0, 6, 0, 0]),\n'
            '];\n'
        )
        remapped = cm.remap_rust_const_table_paths(
            sample,
            "VERIFY_COLLECT_SITES_10116",
            {
                "tests/alpha_test.rs": "tests/it_sqlite_auth_identity/alpha_test.rs",
                "tests/zeta_test.rs": "tests/it_pg_pool_governance/zeta_test.rs",
            },
        )
        idx_pg = remapped.index("tests/it_pg_pool_governance/zeta_test.rs")
        idx_sq = remapped.index("tests/it_sqlite_auth_identity/alpha_test.rs")
        self.assertLess(idx_pg, idx_sq)
        self.assertNotIn('"tests/alpha_test.rs"', remapped)
        self.assertNotIn('"tests/zeta_test.rs"', remapped)


class WorkflowTestTargetPinTests(unittest.TestCase):
    def test_every_literal_workflow_test_flag_resolves_to_live_cargo_test_target(self):
        proc = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            cwd=REPO,
            capture_output=True,
            text=True,
            check=True,
        )
        meta = json.loads(proc.stdout)
        live_targets: set[str] = set()
        for pkg in meta.get("packages", []):
            for tgt in pkg.get("targets", []):
                if "test" in tgt.get("kind", []):
                    live_targets.add(tgt["name"])
        self.assertGreaterEqual(len(live_targets), 18)
        self.assertLessEqual(len(live_targets), 25)

        wf_dir = REPO / ".github" / "workflows"
        pat = re.compile(r"(?:^|[\s'\"])--test\s+([A-Za-z_][A-Za-z0-9_-]*)")
        missing: list[str] = []
        for wf in sorted(wf_dir.glob("*.yml")):
            for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("#") or stripped.startswith(('echo "::', "echo '::")):
                    continue
                for m in pat.finditer(line):
                    name = m.group(1)
                    if name not in live_targets:
                        missing.append(f"{wf.name}:{lineno}: --test {name}")
        self.assertEqual(
            missing,
            [],
            f"Workflow --test targets missing from cargo metadata: {missing}",
        )

    def test_every_literal_workflow_path_trigger_test_rs_exists(self):
        wf_dir = REPO / ".github" / "workflows"
        pat = re.compile(r"^\s*-\s*['\"]?(tests/[A-Za-z0-9_/-]+\.rs)['\"]?\s*$")
        missing: list[str] = []
        for wf in sorted(wf_dir.glob("*.yml")):
            for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                m = pat.match(line)
                if m and not (REPO / m.group(1)).is_file():
                    missing.append(f"{wf.name}:{lineno}: {m.group(1)}")
        self.assertEqual(
            missing,
            [],
            f"Workflow paths: trigger references missing test file(s): {missing}",
        )


if __name__ == "__main__":
    unittest.main()
