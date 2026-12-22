# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the doc-symbol-anchors gate (#8171).

The gate must verify cited paths under scripts/ (and tests/, docs/, .github/),
not only src/ paths. Set DOC_ANCHOR_GATE to run an alternative gate (used to
prove the red result against the former shell gate).
"""

import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GATE = Path(os.environ.get("DOC_ANCHOR_GATE") or ROOT / "scripts" / "check-doc-symbol-anchors.py")
SCRATCH = ROOT / ".local-runs"

CLEAN = (
    "See `src/mcp/tools/recall.rs::decorate_memory_many` for the decorator.\n"
    "Module doc: [`recall`](src/mcp/tools/recall.rs).\n"
)


class DocAnchors8171Tests(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(exist_ok=True)
        self.fix = SCRATCH / ("test-doc-anchors-%d-%s" % (os.getpid(), self.id().split(".")[-1]))
        shutil.rmtree(str(self.fix), ignore_errors=True)
        for d in ("src/mcp/tools", "docs/reference", "scripts/ci", "scripts/qc-allowlists"):
            (self.fix / d).mkdir(parents=True)
        ref = self.fix / "docs" / "reference"
        (ref / "ARCHITECTURE_REFERENCE.md").write_text("# Arch (fixture)\nBody line.\n")
        (ref / "CODE_STYLE.md").write_text("# Style (fixture)\nBody line.\n")
        (self.fix / "src/mcp/tools/recall.rs").write_text(
            "pub struct RecallTool;\npub fn decorate_memory_many() {}\n")
        (self.fix / "scripts/ci/real_tool.py").write_text("# fixture\n")
        (self.fix / "scripts/qc-allowlists/doc-symbol-anchors-allow.txt").write_text("")
        self.addCleanup(shutil.rmtree, str(self.fix), True)

    def run_gate(self, readme_extra):
        (self.fix / "README.md").write_text(CLEAN + readme_extra)
        cmd = ["bash", str(GATE)] if GATE.suffix == ".sh" else [sys.executable, str(GATE)]
        env = dict(os.environ, AI_MEMORY_SYMBOL_GATE_ROOT=str(self.fix))
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True)
        return p.returncode, p.stdout

    def test_8171_missing_scripts_path_fails(self):
        rc, out = self.run_gate("Run `scripts/ci/check_test_env_mutation.py` first.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("scripts/ci/check_test_env_mutation.py", out)
        self.assertIn("README.md:3", out)

    def test_8171_existing_scripts_path_passes(self):
        rc, out = self.run_gate("Run `scripts/ci/real_tool.py` first.\n")
        self.assertEqual(rc, 0, out)

    def test_8171_src_behaviour_unchanged(self):
        rc, out = self.run_gate("")
        self.assertEqual(rc, 0, out)
        rc, out = self.run_gate("Old: `src/mcp/tools/recall.rs::decorate_memory`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("decorate_memory", out)
        rc, out = self.run_gate("Old: `src/handlers.rs` lives.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("src/handlers.rs", out)

    def test_8171_src_missing_path_not_exempted_by_unrelated_planned(self):
        rc, out = self.run_gate("Feature X is (planned).\nHandlers live in `src/handlers.rs`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("src/handlers.rs", out)

    def test_8171_same_line_planned_marker_after_scripts_path_passes(self):
        rc, out = self.run_gate("Needs `scripts/ci/not_yet.py` (planned) later.\n")
        self.assertEqual(rc, 0, out)

    def test_8171_planned_on_line_above_does_not_exempt(self):
        rc, out = self.run_gate("Work is (planned).\nRun `scripts/ci/not_yet.py` now.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("scripts/ci/not_yet.py", out)

    def test_8171_broad_absent_word_does_not_exempt_new_rule(self):
        rc, out = self.run_gate("Run `scripts/ci/not_yet.py` now.\nThe list is split below.\n")
        self.assertNotEqual(rc, 0, out)

    def test_8171_dotdot_segment_rejected_even_if_target_exists(self):
        (self.fix / "Cargo.toml").write_text("[package]\n")
        rc, out = self.run_gate("See `scripts/../Cargo.toml`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("scripts/../Cargo.toml", out)

    def test_8171_absolute_path_rejected(self):
        rc, out = self.run_gate("See `/scripts/ci/real_tool.py`.\n")
        self.assertNotEqual(rc, 0, out)

    def test_8171_symlink_treated_as_missing(self):
        outside = self.fix.parent / (self.fix.name + "-outside.py")
        outside.write_text("# outside\n")
        self.addCleanup(outside.unlink)
        (self.fix / "scripts/ci/link.py").symlink_to(outside)
        rc, out = self.run_gate("See `scripts/ci/link.py`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("scripts/ci/link.py", out)

    def test_8171_command_form_citation_checks_the_path(self):
        rc, out = self.run_gate("Run `scripts/ci/no_such.py --flag` now.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("scripts/ci/no_such.py", out)
        rc, out = self.run_gate("Run `scripts/ci/real_tool.py --flag` now.\n")
        self.assertEqual(rc, 0, out)

    def test_8171_root_readme_leading_dotdot_is_missing(self):
        rc, out = self.run_gate("See `../scripts/ci/real_tool.py`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("../scripts/ci/real_tool.py", out)

    def test_8171_docs_leading_dotdot_resolves_against_citing_doc(self):
        (self.fix / "docs" / "foo.md").write_text("See `../scripts/ci/real_tool.py`.\n")
        rc, out = self.run_gate("")
        self.assertEqual(rc, 0, out)
        (self.fix / "docs" / "foo.md").write_text("See `../scripts/ci/no_such.py`.\n")
        rc, out = self.run_gate("")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("docs/foo.md:1", out)

    def test_8171_docs_double_dotdot_climbs_above_root(self):
        (self.fix / "docs" / "foo.md").write_text("See `../../scripts/ci/real_tool.py`.\n")
        rc, out = self.run_gate("")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("../../scripts/ci/real_tool.py", out)

    def test_10749_consolidation_map_resolves_moved_tests_fail_closed(self):
        import json

        (self.fix / "tests" / "it_sqlite_core" / "transcripts").mkdir(parents=True)
        (self.fix / "tests" / "it_sqlite_core" / "moved_ok.rs").write_text("#[test] fn t() {}\n")
        (self.fix / "tests" / "it_sqlite_core" / "transcripts" / "replay.rs").write_text(
            "#[test] fn r() {}\n"
        )
        map_path = self.fix / "scripts" / "ci" / "tests_consolidation_map.json"
        map_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "files": {
                        "moved_ok": {
                            "old_path": "tests/moved_ok.rs",
                            "new_path": "tests/it_sqlite_core/moved_ok.rs",
                            "new_bin": "it_sqlite_core",
                        },
                        "transcripts": {
                            "old_path": "tests/transcripts.rs",
                            "new_path": "tests/it_sqlite_core/transcripts.rs",
                            "new_bin": "it_sqlite_core",
                        },
                        "missing_target": {
                            "old_path": "tests/missing_target.rs",
                            "new_path": "tests/it_sqlite_core/missing_target.rs",
                            "new_bin": "it_sqlite_core",
                        },
                        "bad_traversal": {
                            "old_path": "tests/bad_traversal.rs",
                            "new_path": "tests/../scripts/ci/real_tool.py",
                            "new_bin": "it_sqlite_core",
                        },
                    },
                }
            )
        )
        # Valid consolidated top-level and subdir citations PASS.
        rc, out = self.run_gate(
            "See `tests/moved_ok.rs` and `tests/transcripts/replay.rs`.\n"
        )
        self.assertEqual(rc, 0, out)
        # Mapped target that does NOT exist on disk still FAILS CLOSED.
        rc, out = self.run_gate("See `tests/missing_target.rs`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("tests/missing_target.rs", out)
        # Mapped traversal path still FAILS CLOSED.
        rc, out = self.run_gate("See `tests/bad_traversal.rs`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("tests/bad_traversal.rs", out)

    def test_10749_crates_src_anchors_valid_and_broken(self):
        crate_rs = self.fix / "crates" / "ai-memory-core" / "src" / "engine.rs"
        crate_rs.parent.mkdir(parents=True)
        crate_rs.write_text("pub struct CoreEngine;\npub fn core_run() {}\n")
        # Valid PATH, LINE, QUAL (plain + brace), and MDLINK pass.
        rc, out = self.run_gate(
            "See `crates/ai-memory-core/src/engine.rs` and "
            "`crates/ai-memory-core/src/engine.rs:2` and "
            "`crates/ai-memory-core/src/engine.rs::core_run` and "
            "`crates/ai-memory-core/src/engine.rs::{CoreEngine, core_run}` and "
            "[`core_run`](crates/ai-memory-core/src/engine.rs).\n"
        )
        self.assertEqual(rc, 0, out)
        # Missing PATH fails.
        rc, out = self.run_gate("See `crates/ai-memory-core/src/missing.rs`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("[PATH]", out)
        # Out-of-range LINE fails.
        rc, out = self.run_gate("See `crates/ai-memory-core/src/engine.rs:99`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("[LINE]", out)
        # Missing QUAL symbol fails.
        rc, out = self.run_gate("See `crates/ai-memory-core/src/engine.rs::renamed_fn`.\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("[QUAL]", out)
        # Broken MDLINK fails.
        rc, out = self.run_gate("See [`renamed_fn`](crates/ai-memory-core/src/engine.rs).\n")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("[MDLINK]", out)
        # Dot and dotdot crate names fail closed.
        for bad in ("crates/../" + "s" + "rc/mcp/tools/recall.rs", "crates/./" + "s" + "rc/mcp/tools/recall.rs"):
            with self.subTest(bad=bad):
                rc, out = self.run_gate(f"See `{bad}`.\n")
                self.assertNotEqual(rc, 0, out)
        # Symlinked crate entry fails closed (exit 2).
        (self.fix / "crates" / ".sym").symlink_to("ai-memory-core")
        rc, out = self.run_gate("")
        (self.fix / "crates" / ".sym").unlink()
        self.assertEqual(rc, 2, out)
        self.assertIn("symlink refused", out)

    def test_10749_ladder_tip_ambiguity_nested_spoof_and_unreadable_crate(self):
        # Enable ladder_tip() by planting scripts/check-migration-ladder.sh.
        (self.fix / "scripts" / "check-migration-ladder.sh").write_text(
            "read_current_schema_version() {\n  echo 88\n}\n"
        )
        # Nested crates/a/src/nested/src/store/postgres.rs must NOT hijack ladder_tip.
        nested_pg = self.fix / "crates" / "a" / "src" / "nested" / "src" / "store" / "postgres.rs"
        nested_pg.parent.mkdir(parents=True)
        nested_pg.write_text("pub const CURRENT_SCHEMA_VERSION: i64 = 1;\n")
        rc, out = self.run_gate("The ladder tip is `migrate_v88`.\n")
        self.assertEqual(rc, 0, out)
        # Single canonical crates/a/src/store/postgres.rs sets ladder_tip cleanly.
        pg_a = self.fix / "crates" / "a" / "src" / "store" / "postgres.rs"
        pg_a.parent.mkdir(parents=True)
        pg_a.write_text("pub const CURRENT_SCHEMA_VERSION: i64 = 88;\n")
        rc, out = self.run_gate("The ladder tip is `migrate_v88`.\n")
        self.assertEqual(rc, 0, out)
        rc, out = self.run_gate("The ladder tip is `migrate_v1`.\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("LADDER_TIP", out)
        # Duplicate crates/{a,b}/src/store/postgres.rs fails closed with EngineError (rc=2).
        pg_b = self.fix / "crates" / "b" / "src" / "store" / "postgres.rs"
        pg_b.parent.mkdir(parents=True)
        pg_b.write_text("pub const CURRENT_SCHEMA_VERSION: i64 = 89;\n")
        rc, out = self.run_gate("The ladder tip is `migrate_v88`.\n")
        self.assertEqual(rc, 2, out)
        self.assertIn("ambiguous", out)
        pg_b.unlink()
        # Coexistence of root + crate store/postgres.rs also fails closed (rc=2).
        root_pg = self.fix / "src" / "store" / "postgres.rs"
        root_pg.parent.mkdir(parents=True, exist_ok=True)
        root_pg.write_text("pub const CURRENT_SCHEMA_VERSION: i64 = 88;\n")
        rc, out = self.run_gate("The ladder tip is `migrate_v88`.\n")
        self.assertEqual(rc, 2, out)
        self.assertIn("ambiguous", out)
        root_pg.unlink()
        # Unreadable (chmod 000) crate member and non-searchable (chmod 444) subdir raise EngineError (rc=2).
        if os.getuid() != 0:
            crate_c = self.fix / "crates" / "c"
            (crate_c / "src").mkdir(parents=True)
            (crate_c / "src" / "lib.rs").write_text("pub fn c() {}\n")
            crate_c.chmod(0)
            try:
                rc, out = self.run_gate("")
                self.assertEqual(rc, 2, out)
                self.assertIn("cannot read", out)
                self.assertNotIn("Traceback", out)
            finally:
                crate_c.chmod(0o700)
            sub_444 = crate_c / "src" / "nonexec"
            sub_444.mkdir(parents=True)
            (sub_444 / "hidden.rs").write_text("pub fn h() {}\n")
            sub_444.chmod(0o444)
            try:
                rc, out = self.run_gate("")
                self.assertEqual(rc, 2, out)
                self.assertNotIn("Traceback", out)
            finally:
                sub_444.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
