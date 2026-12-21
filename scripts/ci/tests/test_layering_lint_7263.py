#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit, mutation, adversarial, and performance tests for
`scripts/ci/layering_lint.py` (Issue #7263 / Epic #10749).
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "layering_lint.py"
CONFIG_PATH = REPO_ROOT / "scripts" / "ci" / "layering.toml"
BASELINE_PATH = REPO_ROOT / "scripts" / "ci" / "layering-baseline.json"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "c8-precheck.yml"

FORBIDDEN_TMP_PREFIXES = ("/tmp", "/var/tmp", "/private/tmp", "/dev/shm", "/run")
PERF_LINE_COUNT = 100_000
PERF_BUDGET_SECONDS = 2.0


def _load_linter_module():
    spec = importlib.util.spec_from_file_location("layering_lint", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


LINT = _load_linter_module()


def _disk_scratch_parent() -> Path:
    """Return a disk-backed scratch parent directory (never /tmp or tmpfs)."""
    env_tmp = os.environ.get("TMPDIR", "").strip()
    if env_tmp:
        resolved = str(Path(env_tmp).resolve())
        if not any(
            resolved == pref or resolved.startswith(pref + "/")
            for pref in FORBIDDEN_TMP_PREFIXES
        ):
            p = Path(resolved)
            p.mkdir(parents=True, exist_ok=True)
            return p
    fallback = REPO_ROOT / ".local-runs" / "layering-lint-tests"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


MINIMAL_TOML = """\
version = 1
target_upward_edges = 0

[aliases]
db = "storage"

[path_owners]

[test_only]
modules = []

[[layers]]
rank = 0
name = "L0"
crate_group = "ai-memory-core"
modules = ["models", "validate"]

[[layers]]
rank = 1
name = "L1"
crate_group = "ai-memory-security"
modules = ["identity", "config"]

[[layers]]
rank = 2
name = "L2"
crate_group = "ai-memory-ml"
modules = ["embeddings"]

[[layers]]
rank = 3
name = "L3"
crate_group = "ai-memory-store"
modules = ["storage", "store"]

[[layers]]
rank = 4
name = "L4"
crate_group = "ai-memory-engine"
modules = ["federation"]

[[layers]]
rank = 5
name = "L5"
crate_group = "ai-memory-surface"
modules = ["mcp", "handlers", "lib"]
"""


class SyntheticRepoMixin:
    """Helper mixin for building isolated synthetic Rust repositories on disk."""

    def make_repo(
        self,
        files: dict[str, str],
        baseline_edges: dict[str, int] | None = None,
        toml_text: str = MINIMAL_TOML,
    ) -> Path:
        root = Path(tempfile.mkdtemp(prefix="layering_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, root, True)

        cfg = root / "scripts" / "ci" / "layering.toml"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(toml_text, encoding="utf-8")

        src = root / "src"
        src.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            fpath = src / rel
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8")

        if baseline_edges is not None:
            bpath = root / "scripts" / "ci" / "layering-baseline.json"
            payload = {
                "version": 1,
                "target_upward_edges": 0,
                "total_upward_refs": sum(baseline_edges.values()),
                "upward_pair_count": len(baseline_edges),
                "upward_edges": dict(sorted(baseline_edges.items())),
            }
            bpath.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        return root

    def run_cli(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--repo-root",
                str(repo_root),
                *extra_args,
            ],
            capture_output=True,
            text=True,
            check=False,
        )


class TestRealRepository(unittest.TestCase):
    """Verify the real repository passes against its committed baseline."""

    def test_real_repo_passes_and_matches_baseline(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-I", str(SCRIPT_PATH), "--check", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"expected exit 0 on real repo, got {proc.returncode}: {proc.stderr}\n{proc.stdout}",
        )
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "pass")
        self.assertEqual(data["target_upward_edges"], 0)
        self.assertEqual(data["current_total"], data["baseline_total"])
        self.assertEqual(data["violations"], [])
        self.assertGreaterEqual(data["mapped_modules"], 114)
        self.assertGreater(data["downward_refs"], data["current_total"] * 10)

    def test_baseline_json_is_sorted_and_consistent(self) -> None:
        raw = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(raw["version"], 1)
        self.assertEqual(raw["target_upward_edges"], 0)
        keys = list(raw["upward_edges"].keys())
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(sum(raw["upward_edges"].values()), raw["total_upward_refs"])
        self.assertEqual(len(raw["upward_edges"]), raw["upward_pair_count"])


class TestMutationsAndRatchet(SyntheticRepoMixin, unittest.TestCase):
    """Red-first mutation tests and downward-only ratchet semantics."""

    def test_downward_same_layer_and_self_refs_pass(self) -> None:
        repo = self.make_repo(
            {
                "lib.rs": "pub mod models; pub mod identity; pub mod mcp;\n",
                "models.rs": "use crate::models::Item; pub struct Item;\n",
                "validate.rs": "use crate::models::Item;\n",
                "identity.rs": "use crate::models::Item; use crate::config::Cfg;\n",
                "config.rs": "pub struct Cfg;\n",
                "mcp.rs": "use crate::identity; use crate::models::Item; use crate::handlers;\n",
                "handlers.rs": "pub fn ok() {}\n",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["current_total"], 0)
        self.assertGreaterEqual(data["downward_refs"], 3)
        self.assertGreaterEqual(data["same_layer_refs"], 2)

    def test_new_upward_use_fails_naming_pair(self) -> None:
        repo = self.make_repo(
            {
                "models.rs": "use crate::mcp::Tool;\n",
                "mcp.rs": "pub struct Tool;\n",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        kinds = {(v["kind"], v.get("pair")) for v in data["violations"]}
        self.assertIn(("new_upward_edge", "models->mcp"), kinds)

    def test_grouped_use_catches_multiple_upward_pairs(self) -> None:
        repo = self.make_repo(
            {
                "models.rs": (
                    "pub(crate) use crate::{\n"
                    "    self,\n"
                    "    mcp::Tool,\n"
                    "    handlers::{ApiKey, sub::Route},\n"
                    "    db::open,\n"
                    "};\n"
                ),
                "mcp.rs": "pub struct Tool;\n",
                "handlers.rs": "pub struct ApiKey;\n",
                "storage.rs": "pub fn open() {}\n",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        pairs = {v.get("pair") for v in data["violations"] if v["kind"] == "new_upward_edge"}
        self.assertEqual(pairs, {"models->mcp", "models->handlers", "models->storage"})

    def test_inline_and_multiline_crate_paths_caught(self) -> None:
        repo = self.make_repo(
            {
                "models.rs": (
                    "pub fn f() {\n"
                    "    let _ = crate::mcp::dispatch();\n"
                    "    let _ = crate ::\n"
                    "        handlers::serve();\n"
                    "}\n"
                ),
                "mcp.rs": "pub fn dispatch() {}\n",
                "handlers.rs": "pub fn serve() {}\n",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        pairs = {v.get("pair") for v in data["violations"] if v["kind"] == "new_upward_edge"}
        self.assertEqual(pairs, {"models->mcp", "models->handlers"})

    def test_bumping_existing_baseline_edge_fails(self) -> None:
        repo = self.make_repo(
            {
                "identity.rs": "use crate::storage::a;\nuse crate::storage::b;\n",
                "storage.rs": "pub fn a() {} pub fn b() {}\n",
            },
            baseline_edges={"identity->storage": 1},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        v = [x for x in data["violations"] if x["kind"] == "increased_upward_edge"]
        self.assertEqual(len(v), 1)
        self.assertEqual(v[0]["pair"], "identity->storage")
        self.assertEqual(v[0]["baseline"], 1)
        self.assertEqual(v[0]["current"], 2)

    def test_shrinking_baseline_edge_passes_and_updates(self) -> None:
        repo = self.make_repo(
            {
                "identity.rs": "use crate::storage::a;\n",
                "storage.rs": "pub fn a() {}\n",
            },
            baseline_edges={"identity->storage": 3, "models->mcp": 1},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["baseline_total"], 4)
        self.assertEqual(data["current_total"], 1)
        self.assertEqual(data["shrunk_refs"], 3)
        self.assertEqual(data["shrunk_pairs"], 2)
        self.assertEqual(data["removed_pairs"], 1)

        # --update-baseline ratchets baseline down
        upd = self.run_cli(repo, "--update-baseline")
        self.assertEqual(upd.returncode, 0, upd.stderr)
        recheck = self.run_cli(repo, "--check", "--json")
        self.assertEqual(recheck.returncode, 0, recheck.stderr)
        rdata = json.loads(recheck.stdout)
        self.assertEqual(rdata["baseline_total"], 1)
        self.assertEqual(rdata["current_total"], 1)


class TestLexerAndCfgTestAdversarial(SyntheticRepoMixin, unittest.TestCase):
    """Adversarial lexer, string, comment, lifetime, and #[cfg(test)] tests."""

    def test_comments_strings_raw_strings_and_lifetimes_ignored(self) -> None:
        rust_src = r'''
// use crate::mcp::line_comment;
/* outer comment
   /* nested use crate::mcp::nested_block; */
   still in outer comment: crate::handlers::outer_block;
*/
pub fn clean<'a, 'static>(x: &'a str) -> &'a str {
    let s1 = "use crate::mcp::in_string;";
    let s2 = "escaped \" quote crate::mcp::after_escaped_quote";
    let b1 = b"crate::mcp::byte_string";
    let c1 = c"crate::mcp::c_string";
    let r0 = r"crate::mcp::raw0";
    let r1 = r#" " crate::mcp::raw1 "#;
    let r2 = r##" "# crate::mcp::raw2 "##;
    let br1 = br#"crate::mcp::byte_raw1"#;
    let cr2 = cr##"crate::mcp::c_raw2"##;
    let ch1 = '"';
    let ch2 = '\'';
    let bch = b'"';
    let _ = (s1, s2, b1, c1, r0, r1, r2, br1, cr2, ch1, ch2, bch);
    x
}
'''
        repo = self.make_repo(
            {"models.rs": rust_src, "mcp.rs": "", "handlers.rs": ""},
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["current_total"], 0)

    def test_real_edge_after_lifetimes_and_char_literals_is_caught(self) -> None:
        rust_src = (
            "pub fn f<'a>(s: &'a str) -> char {\n"
            "    let q = '\"';\n"
            "    let _ = crate::mcp::leak(s);\n"
            "    q\n"
            "}\n"
        )
        repo = self.make_repo({"models.rs": rust_src, "mcp.rs": ""}, baseline_edges={})
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {v.get("pair") for v in json.loads(proc.stdout)["violations"]}
        self.assertIn("models->mcp", pairs)

    def test_cfg_test_blocks_items_and_external_submods_ignored(self) -> None:
        models_rs = (
            "#[cfg(test)]\n"
            "use crate::mcp::{a, b};\n\n"
            "#[cfg(test)]\n"
            "const FIXTURE: Foo = Foo { x: crate::handlers::BAR };\n\n"
            "#[cfg(test)]\n"
            "fn helper() { crate::mcp::call(); }\n\n"
            "#[allow(dead_code)]\n"
            "#[cfg(all(test, unix))]\n"
            "mod inline_tests {\n"
            "    use crate::mcp::inline_use;\n"
            "    fn t() { let s = \"}\"; let _ = (s, crate::handlers::h()); }\n"
            "}\n\n"
            "#[cfg(any(test, feature = \"test-support\"))]\n"
            "mod support_tests { use crate::mcp::sup; }\n\n"
            "#[cfg(test)]\n"
            "mod extra_tests;\n\n"
            "#[cfg(test)]\n"
            "#[path = \"custom_path_tests.rs\"]\n"
            "mod custom_path;\n"
        )
        repo = self.make_repo(
            {
                "models/mod.rs": models_rs,
                "models/extra_tests.rs": "use crate::mcp::from_extra;\n",
                "models/custom_path_tests.rs": "use crate::handlers::from_custom;\n",
                "validate.rs": "#![cfg(test)]\nuse crate::mcp::whole_file_test;\n",
                "mcp.rs": "",
                "handlers.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["current_total"], 0)

    def test_cfg_not_test_and_cfg_any_prod_are_not_skipped(self) -> None:
        # Anti-bypass: #[cfg(not(test))], #[cfg(any(test, unix))],
        # #[cfg(any(feature = "sal", test))], and commented-out // #[cfg(test)]
        # MUST all be scanned as production code!
        models_rs = (
            "#[cfg(not(test))]\n"
            "use crate::mcp::not_test_ref;\n\n"
            "#[cfg(any(test, unix))]\n"
            "use crate::handlers::any_unix_ref;\n\n"
            "#[cfg(any(feature = \"sal\", test))]\n"
            "use crate::federation::any_sal_ref;\n\n"
            "// #[cfg(test)]\n"
            "use crate::storage::after_commented_cfg;\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "mcp.rs": "",
                "handlers.rs": "",
                "federation.rs": "",
                "storage.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {"models->mcp", "models->handlers", "models->federation", "models->storage"},
        )


class TestFailClosedHardening(SyntheticRepoMixin, unittest.TestCase):
    """Fail-closed checks for unmapped modules, corrupt configs/baselines, symlinks."""

    def test_unmapped_top_level_module_fails(self) -> None:
        repo = self.make_repo(
            {"models.rs": "", "mystery_mod.rs": "pub fn x() {}\n"},
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        unmapped = [v["module"] for v in data["violations"] if v["kind"] == "unmapped_module"]
        self.assertEqual(unmapped, ["mystery_mod"])

    def test_unproven_test_only_module_fails_closed(self) -> None:
        bad_toml = MINIMAL_TOML.replace(
            'modules = []',
            'modules = ["smuggled_prod"]',
        )
        repo = self.make_repo(
            {"models.rs": "", "smuggled_prod.rs": "use crate::mcp::bad;\n", "mcp.rs": ""},
            baseline_edges={},
            toml_text=bad_toml,
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        unproven = [
            v["module"] for v in data["violations"] if v["kind"] == "unproven_test_only"
        ]
        self.assertEqual(unproven, ["smuggled_prod"])

    def test_corrupt_toml_and_nonzero_target_fail_closed(self) -> None:
        repo_corrupt = self.make_repo(
            {"models.rs": ""},
            baseline_edges={},
            toml_text="version = [not valid toml",
        )
        self.assertEqual(self.run_cli(repo_corrupt, "--check").returncode, LINT.EXIT_ERROR)

        repo_nonzero = self.make_repo(
            {"models.rs": ""},
            baseline_edges={},
            toml_text=MINIMAL_TOML.replace("target_upward_edges = 0", "target_upward_edges = 5"),
        )
        proc = self.run_cli(repo_nonzero, "--check")
        self.assertEqual(proc.returncode, LINT.EXIT_ERROR)
        self.assertIn("target_upward_edges", proc.stderr)

    def test_corrupt_missing_or_tampered_baseline_fails_closed(self) -> None:
        # Missing baseline
        repo_missing = self.make_repo({"models.rs": ""}, baseline_edges=None)
        self.assertEqual(self.run_cli(repo_missing, "--check").returncode, LINT.EXIT_ERROR)

        # Corrupt JSON
        repo_bad = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_bad / "scripts/ci/layering-baseline.json").write_text("{bad json", encoding="utf-8")
        self.assertEqual(self.run_cli(repo_bad, "--check").returncode, LINT.EXIT_ERROR)

        # Non-zero target_upward_edges
        repo_nz = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_nz / "scripts/ci/layering-baseline.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "target_upward_edges": 1,
                    "total_upward_refs": 0,
                    "upward_edges": {},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_nz, "--check").returncode, LINT.EXIT_ERROR)

        # Sum mismatch
        repo_mismatch = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_mismatch / "scripts/ci/layering-baseline.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "target_upward_edges": 0,
                    "total_upward_refs": 99,
                    "upward_edges": {"models->mcp": 1},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_mismatch, "--check").returncode, LINT.EXIT_ERROR)

        # Boolean masquerading as int
        repo_bool = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_bool / "scripts/ci/layering-baseline.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "target_upward_edges": False,
                    "total_upward_refs": 0,
                    "upward_edges": {},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_bool, "--check").returncode, LINT.EXIT_ERROR)

    def test_symlink_escape_outside_repo_fails_closed(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="layering_outside_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, outside_dir, True)
        outside_file = outside_dir / "escaped.rs"
        outside_file.write_text("pub fn secret() {}\n", encoding="utf-8")

        repo = self.make_repo({"models.rs": ""}, baseline_edges={})
        escape_link = repo / "src" / "validate.rs"
        escape_link.symlink_to(outside_file)

        proc = self.run_cli(repo, "--check")
        self.assertEqual(proc.returncode, LINT.EXIT_ERROR)
        self.assertIn("symlink", proc.stderr.lower())


class TestLinearTimePerformance(SyntheticRepoMixin, unittest.TestCase):
    """Prove O(n) single-pass performance on 100K-line & adversarial inputs."""

    def test_100k_line_synthetic_rust_file_under_2s(self) -> None:
        lines: list[str] = []
        block = [
            "// comment mentioning crate::mcp::fake",
            "/* outer /* nested crate::mcp::nested */ tail crate::handlers::fake */",
            'let s: &\'static str = r###" "# crate::mcp::raw "## "###;',
            "let c: char = '\\'';",
            "#[allow(dead_code)]",
            "pub fn f<'a>(v: &'a str) -> &'a str { v }",
            "#[cfg(test)] mod t { use crate::mcp::ignored; }",
            "let _ = crate::models::SelfItem;",
            "",
            "",
        ]
        # 10 lines per block * 10,000 blocks = 100,000 lines
        for _ in range(PERF_LINE_COUNT // len(block)):
            lines.extend(block)
        # Plant one genuine upward edge on the final line to prove full scan
        lines.append("use crate::mcp::final_line_violation;")
        big_src = "\n".join(lines) + "\n"
        self.assertGreaterEqual(big_src.count("\n"), PERF_LINE_COUNT)

        t0 = time.monotonic()
        prod_code, is_test, _, _, _ = LINT.strip_cfg_test_prod_code(big_src, Path("src", "models.rs"))
        refs = LINT.extract_crate_refs(prod_code, frozenset({"models", "mcp", "handlers"}), {})
        elapsed = time.monotonic() - t0

        self.assertFalse(is_test)
        mcp_refs = [r for r in refs if r[0] == "mcp"]
        self.assertEqual(len(mcp_refs), 1)
        self.assertEqual(mcp_refs[0][1], PERF_LINE_COUNT + 1)
        self.assertLess(
            elapsed,
            PERF_BUDGET_SECONDS,
            f"100K-line scan took {elapsed:.3f}s (budget {PERF_BUDGET_SECONDS}s)",
        )

    def test_pathological_adversarial_inputs_stay_linear(self) -> None:
        # Stacked attributes + unclosed/near-miss raw hashes + raw idents
        adversarial = (
            ("#[allow(dead_code)]\n" * 20_000)
            + 'let r = r######"'
            + ('"#####' * 10_000)
            + '"######;\n'
            + ("let r#type = 1;\n" * 10_000)
            + "use crate::mcp::caught;\n"
        )
        t0 = time.monotonic()
        prod_code, _, _, _, _ = LINT.strip_cfg_test_prod_code(adversarial, Path("src", "models.rs"))
        refs = LINT.extract_crate_refs(prod_code, frozenset({"models", "mcp"}), {})
        elapsed = time.monotonic() - t0

        self.assertEqual([r[0] for r in refs], ["mcp"])
        self.assertLess(
            elapsed,
            PERF_BUDGET_SECONDS,
            f"adversarial scan took {elapsed:.3f}s (budget {PERF_BUDGET_SECONDS}s)",
        )


class TestRound1AdversarialRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for every Round-1 code and security review finding."""

    def test_nested_inner_cfg_test_does_not_wipe_enclosing_file(self) -> None:
        models_rs = (
            "pub fn before() { crate::mcp::before(); }\n"
            "mod inline_tests {\n"
            "    #![cfg(test)]\n"
            "    use crate::storage::ignored_inside_mod;\n"
            "}\n"
            "pub fn after() { crate::handlers::after(); }\n"
        )
        repo = self.make_repo(
            {"models.rs": models_rs, "mcp.rs": "", "handlers.rs": "", "storage.rs": ""},
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(pairs, {"models->mcp", "models->handlers"})

    def test_header_inner_cfg_test_after_inner_allow_still_excludes_file(self) -> None:
        repo = self.make_repo(
            {
                "models.rs": "#![allow(dead_code)]\n#![cfg(test)]\nuse crate::mcp::only_test;\n",
                "mcp.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["current_total"], 0)

    def test_unclosed_inner_attr_dos_stays_linear(self) -> None:
        t0 = time.monotonic()
        LINT.strip_cfg_test_prod_code("#![" * 4000, Path("src", "models.rs"))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, f"4000x unclosed #![ took {elapsed:.4f}s")

    def test_cfg_test_comma_delimited_targets_preserve_prod_code(self) -> None:
        models_rs = (
            "pub fn hook_fn(\n"
            "    #[cfg(test)] control: usize,\n"
            "    x: u32,\n"
            ") {\n"
            "    let _ = crate::mcp::in_fn_body(x);\n"
            "}\n"
            "pub struct Config {\n"
            "    #[cfg(test)] pub hook: usize,\n"
            "    pub real_dep: crate::handlers::Api,\n"
            "}\n"
            "pub enum Mode {\n"
            "    #[cfg(test)] TestOnly,\n"
            "    Prod(crate::storage::Row),\n"
            "}\n"
            "pub fn matcher(x: u8) {\n"
            "    match x {\n"
            "        #[cfg(test)] WriteOp::Append { path, line } => crate::store::ignored(path, line),\n"
            "        #[cfg(test)] 1 => { crate::store::ignored_block(); }\n"
            "        _ => crate::federation::prod_arm(),\n"
            "    }\n"
            "    let _arr = [#[cfg(test)] 1, crate::embeddings::in_array()];\n"
            "    let _tup = (#[cfg(test)] 1, crate::identity::in_tuple());\n"
            "}\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "store.rs": "",
                "federation.rs": "",
                "embeddings.rs": "",
                "identity.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {
                "models->mcp",
                "models->handlers",
                "models->storage",
                "models->federation",
                "models->embeddings",
                "models->identity",
            },
        )

    def test_cfg_test_extern_5kw_fn_and_macro_blocks_do_not_swallow_prod(self) -> None:
        models_rs = (
            '#[cfg(test)] extern "C" { fn dummy(); }\n'
            "use crate::mcp::after_extern_block;\n"
            '#[cfg(test)] pub unsafe extern "C" fn dummy_fn() {}\n'
            "use crate::handlers::after_extern_fn;\n"
            "#[cfg(test)] pub(crate) const unsafe async fn five_kw() {}\n"
            "use crate::storage::after_5kw_fn;\n"
            "#[cfg(test)] extern crate foo;\n"
            "use crate::store::after_extern_crate;\n"
            "#[cfg(test)] thread_local! { static X: u8 = 0; }\n"
            "use crate::federation::after_thread_local;\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "store.rs": "",
                "federation.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {
                "models->mcp",
                "models->handlers",
                "models->storage",
                "models->store",
                "models->federation",
            },
        )

    def test_raw_strings_and_chars_inside_attributes_cannot_spoof_or_desync(self) -> None:
        models_rs = (
            '#[doc = r#""] #[cfg(test)] "#]\n'
            "use crate::mcp::after_spoof_doc;\n"
            '#[cfg(test)]\n#[doc = r#"\\"#]\nfn t1() {}\n'
            "use crate::handlers::after_backslash_raw;\n"
            '#[cfg(test)]\n#[doc = r#"a " b"#]\nfn t2() {}\n'
            "use crate::storage::after_quote_raw;\n"
            "#[cfg(test)]\n#[my_attr('\"')]\nfn t3() {}\n"
            "use crate::federation::after_char_quote;\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "federation.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {"models->mcp", "models->handlers", "models->storage", "models->federation"},
        )

    def test_rust_2024_colon_raw_ident_double_brace_and_super_paths(self) -> None:
        repo = self.make_repo(
            {
                "models/mod.rs": (
                    "pub mod sub;\n"
                    "pub fn f<T>(x:crate::mcp::Tool) where T:crate::handlers::Trait {}\n"
                    "use crate::r#storage::Row;\n"
                    "use crate::{{store::Sal, self as root, {r#federation::Peer}}};\n"
                    "use super::embeddings::Vec3;\n"
                    "mod inner { use super::super::identity::Key; }\n"
                ),
                "models/sub.rs": (
                    "use super::models_helper::Ok;\n"
                    "use super::super::config::AppCfg;\n"
                ),
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "store.rs": "",
                "federation.rs": "",
                "embeddings.rs": "",
                "identity.rs": "",
                "config.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {
                "models->mcp",
                "models->handlers",
                "models->storage",
                "models->store",
                "models->federation",
                "models->embeddings",
                "models->identity",
                "models->config",
            },
        )

    def test_dual_cfg_mod_and_cross_module_cfg_test_path_cannot_exclude_prod(self) -> None:
        repo = self.make_repo(
            {
                "lib.rs": (
                    "#[cfg(not(test))]\npub mod models;\n"
                    "#[cfg(test)]\npub mod models;\n"
                    "pub mod validate;\npub mod mcp;\n"
                ),
                "models/mod.rs": "pub mod sub;\nuse crate::mcp::Direct;\n",
                "models/sub.rs": "use crate::handlers::FromSub;\n",
                "validate.rs": '#[cfg(test)]\n#[path = "models/mod.rs"]\nmod mirror;\n',
                "mcp.rs": "",
                "handlers.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(pairs, {"models->mcp", "models->handlers"})

    def test_test_only_dir_without_mod_rs_and_stale_entry_fail_closed(self) -> None:
        toml_dir = MINIMAL_TOML.replace("modules = []", 'modules = ["smug"]')
        repo = self.make_repo(
            {
                "models.rs": '#[path = "smug/sub.rs"]\nmod sub;\n',
                "smug/sub.rs": "use crate::mcp::Sneaky;\n",
                "mcp.rs": "",
            },
            baseline_edges={},
            toml_text=toml_dir,
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        unproven = [
            v["module"]
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "unproven_test_only"
        ]
        self.assertEqual(unproven, ["smug"])

        # Stale [test_only] entry with no files under source root
        toml_stale = MINIMAL_TOML.replace("modules = []", 'modules = ["ghost_tests"]')
        repo_stale = self.make_repo({"models.rs": ""}, baseline_edges={}, toml_text=toml_stale)
        proc_stale = self.run_cli(repo_stale, "--check", "--json")
        self.assertEqual(proc_stale.returncode, LINT.EXIT_VIOLATION)
        unproven_stale = [
            v["module"]
            for v in json.loads(proc_stale.stdout)["violations"]
            if v["kind"] == "unproven_test_only"
        ]
        self.assertEqual(unproven_stale, ["ghost_tests"])

    def test_rust_2018_sibling_test_submod_directory_excluded(self) -> None:
        repo = self.make_repo(
            {
                "models/mod.rs": "#[cfg(test)]\nmod extra_tests;\n",
                "models/extra_tests.rs": "mod helper;\nuse crate::mcp::InExtra;\n",
                "models/extra_tests/helper.rs": "use crate::handlers::InSiblingHelper;\n",
                "mcp.rs": "",
                "handlers.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["current_total"], 0)

    def test_in_repo_symlink_dir_and_dot_rs_file_fail_closed(self) -> None:
        # In-repo symlinked directory under source root
        repo_sym = self.make_repo({"models/mod.rs": "pub mod sub;\n", "mcp.rs": ""}, baseline_edges={})
        hidden_dir = repo_sym / "hidden_code"
        hidden_dir.mkdir()
        (hidden_dir / "mod.rs").write_text("use crate::mcp::Smuggled;\n", encoding="utf-8")
        (repo_sym / "src" / "models" / "sub").symlink_to(hidden_dir)
        proc_sym = self.run_cli(repo_sym, "--check")
        self.assertEqual(proc_sym.returncode, LINT.EXIT_ERROR)
        self.assertIn("symlink", proc_sym.stderr.lower())

        # Dot-prefixed .rs file under source root
        repo_dot = self.make_repo(
            {
                "models.rs": '#[path = ".hidden.rs"]\nmod hidden;\n',
                ".hidden.rs": "use crate::mcp::SmuggledHidden;\n",
                "mcp.rs": "",
            },
            baseline_edges={},
        )
        proc_dot = self.run_cli(repo_dot, "--check", "--json")
        self.assertEqual(proc_dot.returncode, LINT.EXIT_VIOLATION)
        unmapped = [
            v["module"]
            for v in json.loads(proc_dot.stdout)["violations"]
            if v["kind"] == "unmapped_module"
        ]
        self.assertEqual(unmapped, [".hidden"])

    def test_update_baseline_refuses_symlink_target(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="layering_victim_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, outside_dir, True)
        victim = outside_dir / "victim.txt"
        victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")

        repo = self.make_repo({"models.rs": ""}, baseline_edges=None)
        bpath = repo / "scripts" / "ci" / "layering-baseline.json"
        bpath.symlink_to(victim)

        proc = self.run_cli(repo, "--update-baseline", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_ERROR)
        self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")

    def test_deep_nested_cfg_does_not_crash_and_fails_closed(self) -> None:
        deep_src = "#[cfg(" + ("all(" * 1500) + "test" + (")" * 1500) + ")]\nuse crate::mcp::Deep;\n"
        repo = self.make_repo({"models.rs": deep_src, "mcp.rs": ""}, baseline_edges={})
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        pairs = {v.get("pair") for v in data["violations"] if v["kind"] == "new_upward_edge"}
        self.assertIn("models->mcp", pairs)

    def test_strict_baseline_rejects_dup_keys_unknown_keys_and_non_upward_edges(self) -> None:
        # Duplicate JSON key
        repo_dup = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_dup / "scripts/ci/layering-baseline.json").write_text(
            '{"version":1,"target_upward_edges":0,"total_upward_refs":2,"upward_pair_count":1,'
            '"upward_edges":{"models->mcp":1,"models->mcp":2}}',
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_dup, "--check").returncode, LINT.EXIT_ERROR)

        # Unknown top-level key
        repo_unk = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_unk / "scripts/ci/layering-baseline.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "target_upward_edges": 0,
                    "total_upward_refs": 0,
                    "upward_pair_count": 0,
                    "extra_key": 123,
                    "upward_edges": {},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_unk, "--check").returncode, LINT.EXIT_ERROR)

        # Bogus negative upward_pair_count
        repo_cnt = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_cnt / "scripts/ci/layering-baseline.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "target_upward_edges": 0,
                    "total_upward_refs": 0,
                    "upward_pair_count": -999,
                    "upward_edges": {},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_cnt, "--check").returncode, LINT.EXIT_ERROR)

        # Downward edge masquerading in upward_edges
        repo_down = self.make_repo({"models.rs": ""}, baseline_edges={})
        (repo_down / "scripts/ci/layering-baseline.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "target_upward_edges": 0,
                    "total_upward_refs": 5,
                    "upward_pair_count": 1,
                    "upward_edges": {"mcp->models": 5},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli(repo_down, "--check").returncode, LINT.EXIT_ERROR)


class TestRound2ClassFixRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for all 5 Round-2 structural class fixes and sibling forms."""

    def test_raw_string_path_and_cfg_attr_path_outside_src_fail_closed(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="layering_out_r2_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, outside_dir, True)
        outside_rs = outside_dir / "outside.rs"
        outside_rs.write_text("pub fn bad() { crate::mcp::Tool; }\n", encoding="utf-8")

        cases = [
            ('raw_r', f'#[path = r"{outside_rs}"]\npub mod sneaky;\n'),
            ('raw_r_hash', f'#[path = r#"{outside_rs}"#]\npub mod sneaky;\n'),
            ('cfg_attr_all', f'#[cfg_attr(all(), path = "{outside_rs}")]\npub mod sneaky;\n'),
            (
                'nested_cfg_attr_raw',
                f'#[cfg_attr(all(), cfg_attr(all(), path = r#"{outside_rs}"#))]\npub mod sneaky;\n',
            ),
            ('unparseable_path', '#[path = some_macro!()]\npub mod sneaky;\n'),
        ]
        for label, models_src in cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_src, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_ERROR,
                    f"case {label} expected EXIT_ERROR, got {proc.returncode}: {proc.stdout}\n{proc.stderr}",
                )

    def test_raw_string_path_protects_prod_and_catches_test_only_mount(self) -> None:
        # 4b2: raw-string #[path] prod mount vs cross-module #[cfg(test)] #[path]
        repo = self.make_repo(
            {
                "lib.rs": "pub mod models; pub mod validate; pub mod mcp;\n",
                "models.rs": '#[path = r"models/leaf.rs"]\npub mod renamed_leaf;\n',
                "models/leaf.rs": "pub fn bad() { crate::mcp::Tool; }\n",
                "validate.rs": '#[cfg(test)]\n#[path = "models/leaf.rs"]\nmod mirror;\n',
                "mcp.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertIn("models->mcp", pairs)

        # 4c: [test_only] sibling mounted via raw-string #[path] from prod module
        toml_t = MINIMAL_TOML.replace("modules = []", 'modules = ["t"]')
        repo_t = self.make_repo(
            {
                "lib.rs": "#[cfg(test)]\nmod t;\npub mod models;\npub mod mcp;\n",
                "t.rs": "pub mod sub;\n",
                "t/sub.rs": "pub fn bad() { crate::mcp::Tool; }\n",
                "models.rs": '#[path = r"t/sub.rs"]\npub mod s;\n',
                "mcp.rs": "",
            },
            baseline_edges={},
            toml_text=toml_t,
        )
        proc_t = self.run_cli(repo_t, "--check", "--json")
        self.assertEqual(proc_t.returncode, LINT.EXIT_VIOLATION)
        unproven = [
            v["module"]
            for v in json.loads(proc_t.stdout)["violations"]
            if v["kind"] == "unproven_test_only"
        ]
        self.assertEqual(unproven, ["t"])

    def test_inline_mod_prod_submod_and_cross_module_exclusion_blocked(self) -> None:
        # 4a + 4d + same-module #[cfg(test)] alias of inline-mounted prod submodule
        repo = self.make_repo(
            {
                "lib.rs": "pub mod models; pub mod validate; pub mod mcp; pub mod handlers;\n",
                "models/mod.rs": (
                    "pub mod ns {\n"
                    "    pub mod leaf;\n"
                    "    pub mod sub;\n"
                    "}\n"
                    '#[cfg(test)]\n#[path = "ns/leaf.rs"]\nmod same_mod_alias;\n'
                ),
                "models/ns/leaf.rs": "pub fn bad1() { crate::mcp::Tool; }\n",
                "models/ns/sub/mod.rs": "pub mod child;\n",
                "models/ns/sub/child.rs": "pub fn bad2() { crate::handlers::Api; }\n",
                "validate.rs": (
                    '#[cfg(test)]\n#[path = "models/ns/leaf.rs"]\nmod mirror1;\n'
                    '#[cfg(test)]\n#[path = "models/ns/sub/mod.rs"]\nmod mirror2;\n'
                ),
                "mcp.rs": "",
                "handlers.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(pairs, {"models->mcp", "models->handlers"})

    def test_cfg_test_leading_colon_raw_macro_labeled_blocks_and_union_field(self) -> None:
        models_rs = (
            "pub mod inner1 {\n"
            "    #[cfg(test)]\n"
            "    ::std::thread_local! { static X: u32 = 0; }\n"
            "    pub fn bad() { let _ = crate::mcp::Tool; }\n"
            "}\n"
            "pub mod inner2 {\n"
            "    #[cfg(test)]\n"
            "    r#box! { static Y: u32 = 0; }\n"
            "    pub fn bad() { let _ = crate::handlers::Api; }\n"
            "}\n"
            "pub fn labeled_loop() {\n"
            "    #[cfg(test)]\n"
            "    'lbl: loop { break 'lbl; }\n"
            "    let _ = crate::storage::Row;\n"
            "}\n"
            "pub fn labeled_block() {\n"
            "    #[cfg(test)]\n"
            "    'lbl: { break 'lbl; }\n"
            "    let _ = crate::store::Sal;\n"
            "}\n"
            "pub struct S {\n"
            "    #[cfg(test)] pub union: u32,\n"
            "    pub bad: crate::federation::Peer,\n"
            "}\n"
            "pub enum E {\n"
            "    #[cfg(test)] union,\n"
            "    Bad(crate::embeddings::Vec3),\n"
            "}\n"
            "pub fn match_union(x: u8) {\n"
            "    match x {\n"
            "        #[cfg(test)] union if union == 0 => (),\n"
            "        _ => { let _ = crate::identity::Key; }\n"
            "    }\n"
            "}\n"
            "pub fn if_else_chain(c: bool) {\n"
            "    #[cfg(test)]\n"
            "    if c { let _ = crate::mcp::ignored1(); } else { let _ = crate::mcp::ignored2(); }\n"
            "    let _ = crate::config::AppCfg;\n"
            "}\n"
            "pub fn struct_lit_scan() {\n"
            "    let _ = crate::validate::Holder { field: crate::mcp::in_struct_lit() };\n"
            "}\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "validate.rs": "",
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "store.rs": "",
                "federation.rs": "",
                "embeddings.rs": "",
                "identity.rs": "",
                "config.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        data = json.loads(proc.stdout)
        by_pair = {
            v["pair"]: v["current"]
            for v in data["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            by_pair,
            {
                "models->mcp": 2,  # inner1 + struct_lit_scan; ignored1 & ignored2 skipped
                "models->handlers": 1,
                "models->storage": 1,
                "models->store": 1,
                "models->federation": 1,
                "models->embeddings": 1,
                "models->identity": 1,
                "models->config": 1,
            },
        )

    def test_grouped_super_use_trees_in_submods_inline_mods_and_3_levels(self) -> None:
        repo = self.make_repo(
            {
                "models/mod.rs": (
                    "pub mod sub;\n"
                    "pub mod a;\n"
                    "pub mod inner { use super::{super::handlers::Api}; }\n"
                ),
                "models/sub.rs": "use super::{local::X, super::mcp::Tool};\n",
                "models/a/mod.rs": "pub mod b;\n",
                "models/a/b.rs": (
                    "use super::mcp::NotCrateRoot;\n"
                    "use super::super::{super::federation::Peer, super::{r#storage::Row, store::Sal}};\n"
                ),
                "mcp.rs": "",
                "handlers.rs": "",
                "federation.rs": "",
                "storage.rs": "",
                "store.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        by_pair = {
            v["pair"]: v["current"]
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            by_pair,
            {
                "models->mcp": 1,  # Only models/sub.rs; models/a/b.rs super::mcp is NOT crate root
                "models->handlers": 1,
                "models->federation": 1,
                "models->storage": 1,
                "models->store": 1,
            },
        )

    def test_write_baseline_refuses_ancestor_symlink_clobber(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="layering_anc_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, outside_dir, True)
        outside_ci = outside_dir / "ci"
        outside_ci.mkdir(parents=True, exist_ok=True)
        (outside_ci / "layering.toml").write_text(MINIMAL_TOML, encoding="utf-8")
        victim = outside_ci / "layering-baseline.json"
        victim.write_text("DO_NOT_TOUCH", encoding="utf-8")

        repo = Path(tempfile.mkdtemp(prefix="layering_repo_anc_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, repo, True)
        (repo / "src").mkdir()
        (repo / "src" / "models.rs").write_text("pub struct M;\n", encoding="utf-8")
        (repo / "scripts").symlink_to(outside_dir)

        proc = self.run_cli(repo, "--update-baseline", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_ERROR)
        self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_TOUCH")


class TestRound3FailClosedRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for all 4 Round-3 fail-closed findings."""

    def test_deep_use_tree_exceeding_cap_fails_closed(self) -> None:
        depth = LINT.MAX_USE_TREE_DEPTH + 1
        crate_deep = "use crate::" + ("{" * depth) + "mcp::Tool" + ("}" * depth) + ";\n"
        repo_c = self.make_repo({"models.rs": crate_deep, "mcp.rs": ""}, baseline_edges={})
        proc_c = self.run_cli(repo_c, "--check", "--json")
        self.assertEqual(proc_c.returncode, LINT.EXIT_ERROR)
        data_c = json.loads(proc_c.stdout)
        self.assertEqual(data_c["status"], "error")
        self.assertIn("depth", data_c["error"].lower())

        super_deep = "use super::" + ("{" * depth) + "super::mcp::Tool" + ("}" * depth) + ";\n"
        repo_s = self.make_repo(
            {"models/mod.rs": "pub mod sub;\n", "models/sub.rs": super_deep, "mcp.rs": ""},
            baseline_edges={},
        )
        proc_s = self.run_cli(repo_s, "--check", "--json")
        self.assertEqual(proc_s.returncode, LINT.EXIT_ERROR)
        data_s = json.loads(proc_s.stdout)
        self.assertEqual(data_s["status"], "error")
        self.assertIn("depth", data_s["error"].lower())

    def test_struct_literal_shorthand_and_long_headers_preserve_prod(self) -> None:
        long_where = " + ".join(["Send"] * 60)
        long_scrutinee = " + ".join(["x"] * 120)
        models_rs = (
            "pub struct Local { #[cfg(test)] pub a: u32, pub b: u32 }\n"
            "pub fn f1(a: u32) -> Local {\n"
            "    Local { #[cfg(test)] a, b: { let _ = crate::mcp::Tool; 1 } }\n"
            "}\n"
            "pub struct RawS { #[cfg(test)] pub r#type: u32, pub b: u32 }\n"
            "pub fn f2(r#type: u32) -> RawS {\n"
            "    RawS { #[cfg(test)] r#type, b: { let _ = crate::handlers::Api; 1 } }\n"
            "}\n"
            f"pub enum LongEnum<T> where T: {long_where} {{\n"
            "    #[cfg(test)] union,\n"
            "    Bad(crate::storage::Row, core::marker::PhantomData<T>),\n"
            "}\n"
            "pub fn long_match(x: u32) {\n"
            f"    match ({long_scrutinee}) {{\n"
            "        #[cfg(test)] union if union == 0 => (),\n"
            "        _ => { let _ = crate::federation::Peer; }\n"
            "    }\n"
            "}\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "federation.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {"models->mcp", "models->handlers", "models->storage", "models->federation"},
        )

    def test_inline_mod_with_path_and_lib_cross_module_test_alias_blocked(self) -> None:
        # S2a + S2c + E12: #[path] on inline `mod ns`, #[path] on external `mod leaf`
        # inside inline `mod ns`, AND `lib.rs` #[cfg(test)] #[path = "models/..."] alias.
        repo = self.make_repo(
            {
                "lib.rs": (
                    "pub mod models; pub mod mcp; pub mod handlers;\n"
                    '#[cfg(test)]\n#[path = "models/custom/leaf.rs"]\nmod lib_mirror;\n'
                ),
                "models/mod.rs": (
                    '#[path = "custom"]\npub mod ns { pub mod leaf; }\n'
                    "pub mod ns2 {\n"
                    '    #[path = "alt_leaf.rs"]\n'
                    "    pub mod leaf2;\n"
                    "}\n"
                    '#[cfg(test)]\n#[path = "custom/leaf.rs"]\nmod same_alias1;\n'
                    '#[cfg(test)]\n#[path = "ns2/alt_leaf.rs"]\nmod same_alias2;\n'
                ),
                "models/custom/leaf.rs": "pub fn bad1() { crate::mcp::Tool; }\n",
                "models/ns2/alt_leaf.rs": "pub fn bad2() { crate::handlers::Api; }\n",
                "mcp.rs": "",
                "handlers.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(pairs, {"models->mcp", "models->handlers"})

    def test_update_baseline_refuses_dotdot_through_symlink(self) -> None:
        outside_dir = Path(tempfile.mkdtemp(prefix="layering_dotdot_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, outside_dir, True)
        outside_sub = outside_dir / "sub"
        outside_sub.mkdir()
        victim = outside_dir / "victim.json"
        victim.write_text("DO_NOT_TOUCH", encoding="utf-8")

        repo = self.make_repo({"models.rs": ""}, baseline_edges=None)
        ci_dir = repo / "scripts" / "ci"
        # Move layering.toml to outside_sub so repo/scripts/ci can be a symlink
        shutil.copy2(ci_dir / "layering.toml", outside_sub / "layering.toml")
        shutil.rmtree(ci_dir)
        ci_dir.symlink_to(outside_sub)

        bad_baseline = repo / "scripts" / "ci" / ".." / "victim.json"
        proc = self.run_cli(repo, "--update-baseline", "--baseline", str(bad_baseline), "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_ERROR)
        self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_TOUCH")


class TestRound4ScopeAndKeywordRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for both Round-4 findings (all generic/where/comparison/wrapped-match
    scope_stack cases and contextual keywords default/macro_rules in struct literals)."""

    def test_generics_where_comparisons_and_wrapped_match_headers(self) -> None:
        cases = [
            (
                "enum_default_generic",
                "pub enum E<T = u32> {\n"
                "    #[cfg(test)] Var(T),\n"
                "    Bad(crate::mcp::Tool, core::marker::PhantomData<T>),\n"
                "}\n",
            ),
            (
                "enum_where_assoc_eq",
                "pub enum E<T> where T: Iterator<Item = u32> {\n"
                "    #[cfg(test)] Var(T),\n"
                "    Bad(crate::mcp::Tool, core::marker::PhantomData<T>),\n"
                "}\n",
            ),
            (
                "enum_two_generics",
                "pub enum E<A, B> {\n"
                "    #[cfg(test)] Var(A),\n"
                "    Bad(crate::mcp::Tool, core::marker::PhantomData<(A, B)>),\n"
                "}\n",
            ),
            (
                "enum_where_two_bounds",
                "pub enum E<T, U> where T: Send, U: Sync {\n"
                "    #[cfg(test)] Var(T),\n"
                "    Bad(crate::mcp::Tool, core::marker::PhantomData<(T, U)>),\n"
                "}\n",
            ),
            (
                "enum_const_generic_default",
                "pub enum E<const N: usize = 1> {\n"
                "    #[cfg(test)] V([u8; N]),\n"
                "    Bad(crate::mcp::Tool),\n"
                "}\n",
            ),
            (
                "match_le_scrutinee",
                "pub fn f(x: u32) { match x <= 1 { #[cfg(test)] true => (), _ => { let _ = crate::mcp::Tool; } } }\n",
            ),
            (
                "match_eq_scrutinee",
                "pub fn f(x: u32) { match x == 0 { #[cfg(test)] true => (), _ => { let _ = crate::mcp::Tool; } } }\n",
            ),
            (
                "match_ne_scrutinee",
                "pub fn f(x: u32) { match x != 0 { #[cfg(test)] true => (), _ => { let _ = crate::mcp::Tool; } } }\n",
            ),
            (
                "match_ge_scrutinee",
                "pub fn f(x: u32) { match x >= 1 { #[cfg(test)] true => (), _ => { let _ = crate::mcp::Tool; } } }\n",
            ),
            (
                "match_bitand_eq_scrutinee",
                "pub fn f(x: u32) { match x & 1 == 0 { #[cfg(test)] true => (), _ => { let _ = crate::mcp::Tool; } } }\n",
            ),
            (
                "match_in_call_parens",
                "pub fn sink(_: ()) {}\n"
                "pub fn f(x: u32) { sink(match x { #[cfg(test)] 0 => (), _ => { let _ = crate::mcp::Tool; } }); }\n",
            ),
            (
                "match_in_array_brackets",
                "pub fn f(x: u32) { let _ = [match x { #[cfg(test)] 0 => (), _ => { let _ = crate::mcp::Tool; } }]; }\n",
            ),
            (
                "match_after_union_arm_arrow",
                "pub fn f(x: u32, y: u32) { match x { union => match y { #[cfg(test)] 0 => (), _ => { let _ = crate::mcp::Tool; } } } }\n",
            ),
        ]
        for label, models_rs in cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"case {label} failed: {proc.stdout}\n{proc.stderr}",
                )
                pairs = {
                    v.get("pair")
                    for v in json.loads(proc.stdout)["violations"]
                    if v["kind"] == "new_upward_edge"
                }
                self.assertIn("models->mcp", pairs, f"case {label} missed models->mcp")

    def test_contextual_keywords_default_and_macro_rules_in_struct_literals(self) -> None:
        models_rs = (
            "pub struct S1 { #[cfg(test)] pub default: u32, pub b: u32 }\n"
            "pub fn f1(default: u32) -> S1 { S1 { #[cfg(test)] default, b: { let _ = crate::mcp::Tool; 1 } } }\n"
            "pub fn f2() -> S1 { S1 { #[cfg(test)] default: 1, b: { let _ = crate::handlers::Api; 1 } } }\n"
            "pub struct S2 { #[cfg(test)] pub macro_rules: u32, pub b: u32 }\n"
            "pub fn f3(macro_rules: u32) -> S2 { S2 { #[cfg(test)] macro_rules, b: { let _ = crate::storage::Row; 1 } } }\n"
            "pub fn f4() -> S2 { S2 { #[cfg(test)] macro_rules: 1, b: { let _ = crate::federation::Peer; 1 } } }\n"
        )
        repo = self.make_repo(
            {
                "models.rs": models_rs,
                "mcp.rs": "",
                "handlers.rs": "",
                "storage.rs": "",
                "federation.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            pairs,
            {"models->mcp", "models->handlers", "models->storage", "models->federation"},
        )


class TestRound5LocalLookaheadRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for Round-5 architectural simplification: local lookahead + fail-closed
    comma_or_expr default (no scope_stack/angle_d), atomic r#<ident> emission, and braced match RHS."""

    def test_less_than_braced_const_generics_braced_scrutinees_and_long_match_prefixes(self) -> None:
        cases = [
            # A1-A7: `<` comparison before `match` (previously broke angle_d)
            (
                "A1_tuple_lt_before_match",
                "pub fn f(x: u32, y: u32, z: u32) {\n"
                "    let _ = (x < y, match z { #[cfg(test)] union => 0, _ => crate::mcp::CONST });\n"
                "}\n",
            ),
            (
                "A2_call_lt_before_match",
                "pub fn sink(_: bool, _: u32) {}\n"
                "pub fn f(x: u32, y: u32, z: u32) {\n"
                "    sink(x < y, match z { #[cfg(test)] union => 0, _ => crate::mcp::CONST });\n"
                "}\n",
            ),
            (
                "A3_match_guard_lt_before_inner_match",
                "pub fn f(x: u32, y: u32, z: u32) -> u32 {\n"
                "    match x { a if a < y => match z { #[cfg(test)] union => 0, _ => crate::mcp::CONST }, _ => 0 }\n"
                "}\n",
            ),
            (
                "A4_and_lt_before_match",
                "pub fn f(x: u32, y: u32, z: u32) -> bool {\n"
                "    x < y && match z { #[cfg(test)] union => true, _ => crate::mcp::FLAG }\n"
                "}\n",
            ),
            (
                "A5_struct_lit_lt_before_match",
                "pub struct S { a: bool, b: u32 }\n"
                "pub fn f(x: u32, y: u32, z: u32) -> S {\n"
                "    S { a: x < y, b: match z { #[cfg(test)] union => 0, _ => crate::mcp::CONST } }\n"
                "}\n",
            ),
            (
                "A6_if_cond_lt_before_match",
                "pub fn f(x: u32, y: u32, z: u32) {\n"
                "    if x < y && match z { #[cfg(test)] union => true, _ => crate::mcp::FLAG } {}\n"
                "}\n",
            ),
            (
                "A7_array_lt_before_match",
                "pub fn f(x: u32, y: u32, z: u32) {\n"
                "    let _ = [x < y, match z { #[cfg(test)] union => true, _ => crate::mcp::FLAG }];\n"
                "}\n",
            ),
            # C1-C4: braced const-generic defaults & braced match scrutinees
            (
                "C1_enum_const_generic_braced_default",
                "pub enum E<const N: usize = { 1 }> {\n"
                "    #[cfg(test)] A([u8; N]),\n"
                "    B(crate::mcp::Tool),\n"
                "}\n",
            ),
            (
                "C2_struct_const_generic_braced_default_pub_field",
                "pub struct S<const N: usize = { 1 }> {\n"
                "    #[cfg(test)] pub a: [u8; N],\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "C3_match_braced_block_scrutinee",
                "pub fn f(x: u32) -> u32 {\n"
                "    match { x } { #[cfg(test)] union => 0, _ => crate::mcp::CONST }\n"
                "}\n",
            ),
            (
                "C4_match_if_else_scrutinee",
                "pub fn f(c: bool) -> u32 {\n"
                "    match if c { 0 } else { 1 } { #[cfg(test)] union => 0, _ => crate::mcp::CONST }\n"
                "}\n",
            ),
            # D1: >12 identifiers before `match`
            (
                "D1_long_expr_before_match",
                "pub fn f(a: u32) -> u32 {\n"
                "    let x = a + a + a + a + a + a + a + a + a + a + a + a + a + a\n"
                "        + match a { #[cfg(test)] union => 0, _ => crate::mcp::CONST };\n"
                "    x\n"
                "}\n",
            ),
            # B5-B7: atomic raw identifier `r#match` before block containing `#[cfg(test)] fn`
            (
                "B5_if_raw_match_with_cfg_test_fn",
                "pub fn f(r#match: bool) -> u32 {\n"
                "    if r#match { #[cfg(test)] fn h() {} crate::mcp::CONST } else { 0 }\n"
                "}\n",
            ),
            (
                "B6_while_raw_match_with_cfg_test_fn",
                "pub fn f(r#match: bool) {\n"
                "    while r#match { #[cfg(test)] fn h() {} let _ = crate::mcp::CONST; break; }\n"
                "}\n",
            ),
            (
                "B7_for_raw_match_with_cfg_test_fn",
                "pub fn f(r#match: [u32; 1]) {\n"
                "    for _ in r#match { #[cfg(test)] fn h() {} let _ = crate::mcp::CONST; }\n"
                "}\n",
            ),
            # E4-E5: `mut`/`ref`/`ref mut` struct-pattern bindings
            (
                "E4_struct_pattern_mut_binding",
                "pub struct S { #[cfg(test)] a: u32, b: u32 }\n"
                "pub fn f(s: S) -> u32 {\n"
                "    match s { S { #[cfg(test)] mut a, b: crate::mcp::CONST } => 1, _ => 0 }\n"
                "}\n",
            ),
            (
                "E5_struct_pattern_ref_and_ref_mut_binding",
                "pub struct S { #[cfg(test)] a: u32, b: u32 }\n"
                "pub fn f(s: S) -> u32 {\n"
                "    match s { S { #[cfg(test)] ref a, b: crate::mcp::CONST } => 1, _ => 0 }\n"
                "}\n"
                "pub fn g(s: S) -> u32 {\n"
                "    match s { S { #[cfg(test)] ref mut a, b: 0 } => 1, _ => 0 }\n"
                "}\n",
            ),
            # Extra adversarial siblings: braced/attr/control-flow match arm RHS without commas,
            # union guard pattern, tuple struct fn-pointer type field
            (
                "extra_match_arm_match_rhs_no_comma",
                "pub fn f(x: u32, z: u32) -> u32 {\n"
                "    match x { #[cfg(test)] 0 => match z { 0 => 1, _ => 2 } _ => crate::mcp::CONST }\n"
                "}\n",
            ),
            (
                "extra_match_arm_if_else_rhs_no_comma",
                "pub fn f(x: u32, c: bool) -> u32 {\n"
                "    match x { #[cfg(test)] 0 => if c { 1 } else { 2 } _ => crate::mcp::CONST }\n"
                "}\n",
            ),
            (
                "extra_match_arm_attr_block_rhs_no_comma",
                "pub fn f(x: u32) -> u32 {\n"
                "    match x { #[cfg(test)] 0 => #[allow(unused)] { 1 } _ => crate::mcp::CONST }\n"
                "}\n",
            ),
            (
                "extra_match_arm_union_if_guard",
                "pub fn f(x: u32) -> u32 {\n"
                "    match x { #[cfg(test)] union if union < 5 => 0, _ => crate::mcp::CONST }\n"
                "}\n",
            ),
            (
                "extra_tuple_struct_fn_ptr_field",
                "pub struct T(#[cfg(test)] pub(crate) fn(u32) -> u32, pub crate::mcp::Tool);\n",
            ),
        ]
        for label, models_rs in cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"case {label} failed: {proc.stdout}\n{proc.stderr}",
                )
                pairs = {
                    v.get("pair")
                    for v in json.loads(proc.stdout)["violations"]
                    if v["kind"] == "new_upward_edge"
                }
                self.assertIn("models->mcp", pairs, f"case {label} missed models->mcp")

    def test_raw_mod_ident_does_not_corrupt_inline_mod_tracking(self) -> None:
        repo = self.make_repo(
            {
                "models.rs": (
                    "pub fn uses_raw_mod() { let r#mod = 1; let _ = r#mod; }\n"
                    "pub mod ns {\n"
                    "    pub mod leaf;\n"
                    "}\n"
                ),
                "models/ns/leaf.rs": "pub fn leak() { let _ = crate::mcp::Tool; }\n",
                "mcp.rs": "",
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertIn("models->mcp", pairs)


class TestRound6HrtbGenericAndMacroPatRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for Round-6 findings: HRTB `for<'a>`/`for<>`, generic parameter
    `#[cfg(test)]` lists (`const N`, `T`, `'a`, bounds, defaults), and match-arm macro patterns."""

    def test_hrtb_for_binder_types_in_tuple_structs_variants_and_fn_aliases(self) -> None:
        cases = [
            (
                "NEW_P7_hrtb_for_tuple_struct",
                "pub struct S(#[cfg(test)] for<'a> fn(&'a u32), pub crate::mcp::Tool);\n",
            ),
            (
                "NEW_P8_hrtb_for_enum_variant",
                "pub enum E { V(#[cfg(test)] for<'a> fn(&'a u32), crate::mcp::Tool) }\n",
            ),
            (
                "NEW_P9_hrtb_for_unsafe_fn",
                "pub struct S(#[cfg(test)] for<'a> unsafe fn(&'a u32), pub crate::mcp::Tool);\n",
            ),
            (
                "NEW_P10_hrtb_for_extern_fn",
                'pub struct S(#[cfg(test)] for<\'a> extern "C" fn(&\'a u32), pub crate::mcp::Tool);\n',
            ),
            (
                "NEW_P26_fn_ptr_param_hrtb",
                "pub type F = fn(#[cfg(test)] for<'a> fn(&'a u32), crate::mcp::Tool);\n",
            ),
            (
                "G9_for_empty_binder_tuple_struct",
                "pub struct S(#[cfg(test)] for<> fn(u32), pub crate::mcp::Tool);\n",
            ),
            (
                "G10_for_lifetime_in_fn_type_alias",
                "pub type F = fn(#[cfg(test)] for<> fn(u32), crate::mcp::Tool);\n",
            ),
            (
                "pub_hrtb_tuple_struct",
                "pub struct S(#[cfg(test)] pub for<'a> fn(&'a u32), pub crate::mcp::Tool);\n",
            ),
        ]
        for label, models_rs in cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"case {label} failed: {proc.stdout}\n{proc.stderr}",
                )
                pairs = {
                    v.get("pair")
                    for v in json.loads(proc.stdout)["violations"]
                    if v["kind"] == "new_upward_edge"
                }
                self.assertIn("models->mcp", pairs, f"case {label} missed models->mcp")

    def test_cfg_test_generic_params_across_all_item_kinds(self) -> None:
        cases = [
            (
                "G12_type_param_swallows_next_fn",
                "pub struct S<#[cfg(test)] T> { pub x: u32 }\n"
                "pub fn leak() { let _ = crate::mcp::Tool; }\n",
            ),
            (
                "NEW_P1_const_generic_struct_braced",
                "pub struct S<#[cfg(test)] const N: usize> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "NEW_P2_const_generic_struct_tuple",
                "pub struct S<#[cfg(test)] const N: usize, T = crate::mcp::Tool>(pub T);\n",
            ),
            (
                "NEW_P3_const_generic_fn",
                "pub fn f<#[cfg(test)] const N: usize>(_x: crate::mcp::Tool) {}\n",
            ),
            (
                "NEW_P4_const_generic_enum",
                "pub enum E<#[cfg(test)] const N: usize> { A(crate::mcp::Tool) }\n",
            ),
            (
                "NEW_P5_const_generic_trait",
                "pub trait Tr<#[cfg(test)] const N: usize> { fn g() -> crate::mcp::Tool; }\n",
            ),
            (
                "NEW_P6_const_generic_default",
                "pub struct S<#[cfg(test)] const N: usize = 1> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "NEW_P28_const_generic_impl",
                "pub struct S<const N: usize>;\n"
                "impl<#[cfg(test)] const M: usize> S<1> { pub fn g() { let _ = crate::mcp::Tool; } }\n",
            ),
            (
                "NEW_P29_const_generic_type_alias",
                "pub type A<#[cfg(test)] const N: usize> = crate::mcp::Tool;\n",
            ),
            (
                "NEW_P30_const_generic_swallows_next_fn",
                "pub struct S<#[cfg(test)] const N: usize> { pub x: u32 }\n"
                "pub fn leak() { let _ = crate::mcp::Tool; }\n",
            ),
            (
                "G1_type_param_no_comma_struct",
                "pub struct S<#[cfg(test)] T> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "G2_lifetime_param_no_comma_struct",
                "pub struct S<#[cfg(test)] 'a> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "G3_type_param_default_no_comma",
                "pub struct S<#[cfg(test)] T = u32> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "G4_type_param_bound_no_comma",
                "pub struct S<#[cfg(test)] T: Copy> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "G5_type_param_last_of_two",
                "pub struct S<A, #[cfg(test)] T> { pub a: A, pub b: crate::mcp::Tool }\n",
            ),
            (
                "G6_fn_type_param_no_comma",
                "pub fn f<#[cfg(test)] T>() { let _ = crate::mcp::Tool; }\n",
            ),
            (
                "G7_fn_lifetime_param_no_comma",
                "pub fn f<#[cfg(test)] 'a>() { let _ = crate::mcp::Tool; }\n",
            ),
            (
                "G8_enum_type_param_no_comma",
                "pub enum E<#[cfg(test)] T> { A(crate::mcp::Tool) }\n",
            ),
            (
                "G11_const_param_last_of_two",
                "pub struct S<A, #[cfg(test)] const N: usize> { pub a: A, pub b: crate::mcp::Tool }\n",
            ),
            (
                "nested_angle_bound_and_default_with_arrow",
                "pub struct S<A: Fn() -> u32, #[cfg(test)] T: Into<u32> = Option<Vec<u32>>> {\n"
                "    pub a: A,\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "const_generic_braced_default_with_gt",
                "pub struct S<#[cfg(test)] const N: usize = { if 2 > 1 { 1 } else { 0 } }> {\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "raw_ident_struct_with_generic_param",
                "pub struct r#type<#[cfg(test)] T> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "hrtb_cfg_test_lifetime_param",
                "pub type F = for<#[cfg(test)] 'a> fn(crate::mcp::Tool);\n",
            ),
            (
                "two_consecutive_cfg_test_generic_params",
                "pub struct S<#[cfg(test)] A, #[cfg(test)] const N: usize = { 1 }> {\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
        ]
        for label, models_rs in cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"case {label} failed: {proc.stdout}\n{proc.stderr}",
                )
                pairs = {
                    v.get("pair")
                    for v in json.loads(proc.stdout)["violations"]
                    if v["kind"] == "new_upward_edge"
                }
                self.assertIn("models->mcp", pairs, f"case {label} missed models->mcp")

    def test_non_generic_gt_and_match_arm_macro_patterns_do_not_false_positive(self) -> None:
        models_rs = (
            "macro_rules! z { () => { 0 }; }\n"
            "pub fn f(x: u32, y: u32, a: u32, b: u32) -> u32 {\n"
            "    let _ = (x < y, #[cfg(test)] (a > b && crate::mcp::FLAG));\n"
            "    let _ = match x {\n"
            "        0 => 1,\n"
            "        #[cfg(test)] a if a > 0 => crate::mcp::CONST,\n"
            "        #[cfg(test)] z!() => crate::mcp::CONST,\n"
            "        #[cfg(test)] z!() | 2 => crate::mcp::CONST,\n"
            "        #[cfg(test)] z!() if x > 3 => { crate::mcp::CONST }\n"
            "        #[cfg(test)] z! { 0 } => crate::mcp::CONST,\n"
            "        _ => 0,\n"
            "    };\n"
            "    0\n"
            "}\n"
        )
        repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_OK, f"false positive: {proc.stdout}")

    def test_alternating_comma_cfg_test_args_stay_linear(self) -> None:
        args = ", ".join("x, #[cfg(test)] y" for _ in range(2000))
        models_rs = f"pub fn f(x: u32, y: u32) {{ let _ = ({args}); }}\n"
        t0 = time.monotonic()
        prod, whole_test, _, _, _ = LINT.strip_cfg_test_prod_code(
            models_rs, Path("src", "models.rs")
        )
        elapsed = time.monotonic() - t0
        self.assertFalse(whole_test)
        self.assertNotIn("y,", prod)
        self.assertLess(elapsed, 0.5, f"generic backward scan not linear: {elapsed:.3f}s")


class TestRound7MemoAndSpaceLessGenericRegressions(SyntheticRepoMixin, unittest.TestCase):
    """Regression tests for Round-7 findings: exact boundary-keyed dict memo (no cross-delimiter
    poisoning in either direction + O(n) interleaved runtime) and space-less generic `>=` defaults."""

    def test_memo_false_to_true_and_true_to_false_across_closed_delimiters(self) -> None:
        violation_cases = [
            (
                "MEMO_F2T_2_const_braced_cfg_arg_then_cfg_const",
                "const fn sink(_a: u32) -> usize { 1 }\n"
                "pub struct S<const A: usize = { sink(1, #[cfg(test)] 2) }, #[cfg(test)] const N: usize,> {\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "MEMO_F2T_4_fn_ptr_default_cfg_param_then_cfg_const",
                "pub struct S<T = fn(u32, #[cfg(test)] u32), #[cfg(test)] const N: usize,> {\n"
                "    pub x: T,\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "MEMO_F2T_7_fn_ptr_bound_in_fn_then_cfg_const",
                "pub fn f<T: Into<fn(u32, #[cfg(test)] u32)>, #[cfg(test)] const N: usize,>(_x: T, _y: crate::mcp::Tool) {}\n",
            ),
            (
                "MEMO_F2T_8_array_const_braced_cfg_then_cfg_const",
                "pub struct S<T = [u8; { let _ = [1, #[cfg(test)] 2]; 1 }], #[cfg(test)] const N: usize,> {\n"
                "    pub x: T,\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "MEMO_F2T_9_enum_fn_ptr_default_then_cfg_const",
                "pub enum E<T = fn(u32, #[cfg(test)] u32), #[cfg(test)] const N: usize,> {\n"
                "    A(T, crate::mcp::Tool),\n"
                "}\n",
            ),
            (
                "MEMO_F2T_nocomma_type_param",
                "pub struct S<T = fn(u32, #[cfg(test)] u32), #[cfg(test)] U = u32> {\n"
                "    pub x: T,\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "MEMO_F2T_nocomma_type_param_swallows_next_fn",
                "pub struct S<T = fn(u32, #[cfg(test)] u32), #[cfg(test)] U = u32> { pub x: T }\n"
                "pub fn leak() { let _ = crate::mcp::Tool; }\n",
            ),
            (
                "MEMO_F2T_nocomma_const_braced_type_param",
                "const fn sink(_a: u32) -> usize { 1 }\n"
                "pub struct S<const A: usize = { sink(1, #[cfg(test)] 2) }, #[cfg(test)] U = u32> {\n"
                "    pub b: crate::mcp::Tool,\n"
                "}\n",
            ),
            (
                "MEMO_T2F_4_hrtb_in_call_arg_then_cfg_if_lt_block",
                "fn dummy(_: u32) {}\n"
                "fn take(_a: fn(u32), _b: u32) {}\n"
                "pub fn f(x: u32, y: u32) {\n"
                "    take(dummy as for<#[cfg(test)] 'a> fn(u32), #[cfg(test)] if x < y { 1 } else { 2 }, crate::mcp::CONST);\n"
                "}\n",
            ),
            (
                "MEMO_T2F_call_arg_match_lt_after_hrtb",
                "fn dummy(_: u32) {}\n"
                "fn take(_a: fn(u32), _b: u32) {}\n"
                "pub fn f(x: u32, y: u32) {\n"
                "    take(dummy as for<#[cfg(test)] 'a> fn(u32), #[cfg(test)] match x < y { true => 1, false => 2 }, crate::mcp::CONST);\n"
                "}\n",
            ),
        ]
        for label, models_rs in violation_cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"case {label} failed: {proc.stdout}\n{proc.stderr}",
                )
                pairs = {
                    v.get("pair")
                    for v in json.loads(proc.stdout)["violations"]
                    if v["kind"] == "new_upward_edge"
                }
                self.assertIn("models->mcp", pairs, f"case {label} missed models->mcp")

        # True -> False negative check (no false positive on test-only `if x > y { crate::mcp::CONST }`)
        fp_models_rs = (
            "fn dummy(_: u32) {}\n"
            "fn take(_a: fn(u32), _b: u32) {}\n"
            "pub fn f(x: u32, y: u32) {\n"
            "    take(dummy as for<#[cfg(test)] 'a> fn(u32), #[cfg(test)] if x > y { crate::mcp::CONST } else { 2 }, 0);\n"
            "}\n"
        )
        repo = self.make_repo({"models.rs": fp_models_rs, "mcp.rs": ""}, baseline_edges={})
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_OK, f"MEMO_T2F_5 FP: {proc.stdout}")

    def test_spaceless_generic_bound_default_ge_split(self) -> None:
        cases = [
            (
                "GE_SPLIT_1_generic_bound_eq_no_space",
                "pub struct S<#[cfg(test)] T: Into<u32>=u32> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "GE_SPLIT_2_generic_bound_eq_no_space_with_comma",
                "pub struct S<#[cfg(test)] T: Into<u32>=u32, U = crate::mcp::Tool>(pub U);\n",
            ),
            (
                "GE_SPLIT_3_generic_bound_eq_no_space_swallows_next_fn",
                "pub struct S<#[cfg(test)] T: Into<u32>=u32> { pub x: u32 }\n"
                "pub fn leak() { let _ = crate::mcp::Tool; }\n",
            ),
            (
                "GE_SPLIT_4_nested_generic_bound_eq_no_space",
                "pub struct S<#[cfg(test)] T: Into<Option<u32>>=Option<u32>> { pub b: crate::mcp::Tool }\n",
            ),
            (
                "GE_SPLIT_5_fn_arrow_then_ge",
                "pub struct S<#[cfg(test)] T: Fn() -> Option<u32>=fn() -> Option<u32>> { pub b: crate::mcp::Tool }\n",
            ),
        ]
        for label, models_rs in cases:
            with self.subTest(case=label):
                repo = self.make_repo({"models.rs": models_rs, "mcp.rs": ""}, baseline_edges={})
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"case {label} failed: {proc.stdout}\n{proc.stderr}",
                )
                pairs = {
                    v.get("pair")
                    for v in json.loads(proc.stdout)["violations"]
                    if v["kind"] == "new_upward_edge"
                }
                self.assertIn("models->mcp", pairs, f"case {label} missed models->mcp")

    def test_interleaved_inner_outer_cfg_test_args_stay_linear(self) -> None:
        args = ", ".join("g(1, #[cfg(test)] 2), #[cfg(test)] y" for _ in range(2000))
        models_rs = f"pub fn f(y: u32) {{ let _ = ({args}); }}\n"
        t0 = time.monotonic()
        prod, whole_test, _, _, _ = LINT.strip_cfg_test_prod_code(
            models_rs, Path("src", "models.rs")
        )
        elapsed = time.monotonic() - t0
        self.assertFalse(whole_test)
        self.assertNotIn("y,", prod)
        self.assertLess(elapsed, 0.5, f"interleaved memo scan not linear: {elapsed:.3f}s")

    def test_nested_closed_delimiters_50kb_and_zero_body_stay_linear_with_jump_parity(self) -> None:
        # Zero-body nested tuples depth=2000
        d_zero = 2000
        zero_body = (
            "pub fn f() { let _ = "
            + "(" * d_zero
            + "0, #[cfg(test)] 1"
            + "), #[cfg(test)] 1" * (d_zero - 1)
            + "); }\n"
        )
        t0 = time.monotonic()
        _, whole_test, _, _, _ = LINT.strip_cfg_test_prod_code(
            zero_body, Path("src", "models.rs")
        )
        elapsed = time.monotonic() - t0
        self.assertFalse(whole_test)
        self.assertLess(elapsed, 0.5, f"zero-body depth=2000 too slow: {elapsed:.3f}s")

        # 50 KB inner block wrapped by parens (800), brackets (400), braces (400), for<> (400)
        pad = "let _x = 0;\n" * 4200
        inner_block = "{ " + pad + " 0 }"
        nested_cases = [
            (
                "parens_800",
                "pub fn f() { let _ = "
                + "(" * 800
                + inner_block
                + ", #[cfg(test)] 1"
                + "), #[cfg(test)] 1" * 799
                + "); }\n",
            ),
            (
                "brackets_400",
                "pub fn f() { let _ = "
                + "[" * 400
                + inner_block
                + ", #[cfg(test)] 1"
                + "], #[cfg(test)] 1" * 399
                + "]; }\n",
            ),
            (
                "braces_400",
                "pub fn f() { "
                + "{ " * 400
                + inner_block
                + ", #[cfg(test)] 1"
                + " }, #[cfg(test)] 1" * 399
                + " }; }\n",
            ),
            (
                "for_angles_400",
                "pub type F = "
                + "for<" * 400
                + "A = for<T = [u8; { "
                + pad
                + " 1 }]>, #[cfg(test)] 'a"
                + ">, #[cfg(test)] 'b" * 399
                + "> fn();\n",
            ),
        ]
        for label, src in nested_cases:
            with self.subTest(case=label):
                t0 = time.monotonic()
                _, wt, _, _, _ = LINT.strip_cfg_test_prod_code(src, Path("src", "models.rs"))
                dt = time.monotonic() - t0
                self.assertFalse(wt)
                self.assertLess(dt, 0.5, f"{label} took {dt:.3f}s (>= 0.5s)")

        # Exact parity check: memoized+jumped results match unmemoized scans on complex shapes
        orig_fn = LINT._in_generic_param_list
        mismatches: list[tuple[bool, bool]] = []

        def checked(
            out: list[str],
            memo: dict[int, bool],
            dj: dict[tuple[int, int], tuple[object, ...] | str] | None = None,
            aj: dict[tuple[int, int], tuple[int, int] | None] | None = None,
            last_nonws_char: str | None = None,
        ) -> bool:
            got = orig_fn(out, memo, dj, aj, last_nonws_char)
            exp = orig_fn(out, {}, {}, {}, None)
            if got != exp:
                mismatches.append((got, exp))
            return got

        LINT._in_generic_param_list = checked
        try:
            parity_inputs = [
                "pub struct S<T = fn(u32, #[cfg(test)] u32), #[cfg(test)] const N: usize, #[cfg(test)] U = Vec<Option<u32>>> { pub b: crate::mcp::Tool }\n",
                "pub struct S<A = (((0, #[cfg(test)] 1), #[cfg(test)] 1)), #[cfg(test)] B = for<#[cfg(test)] 'a> fn(u32), #[cfg(test)] const N: usize> { pub b: crate::mcp::Tool }\n",
                "pub fn f() { let _ = (([0, #[cfg(test)] 1)], #[cfg(test)] 2)); }\n",
                "pub struct S<A = ([0, #[cfg(test)] 1)], #[cfg(test)] B> { pub b: crate::mcp::Tool }\n",
                "pub fn f(x: u32, y: u32) { take(dummy as for<#[cfg(test)] 'a> fn(u32), #[cfg(test)] if x < y { 1 } else { 2 }, #[cfg(test)] if x > y { crate::mcp::CONST } else { 0 }); }\n",
            ]
            for s in parity_inputs:
                LINT.strip_cfg_test_prod_code(s, Path("src", "models.rs"))
        finally:
            LINT._in_generic_param_list = orig_fn
        self.assertEqual(mismatches, [], f"jump/memo parity mismatches: {mismatches}")

    def test_dead_closer_caching_gt_comparisons_cross_nested_and_unmatched_delims(self) -> None:
        pad50 = "let _x = 0;\n" * 4200
        pad_nosemi = "a + b + " * 6000
        pad100 = "let _y = 1 + 2 + 3 + 4 + 5; " * 3
        dos_cases = [
            (
                "valid_gt_array_2000",
                "pub fn f(a: i32, b: i32) { let _ = ["
                + "a > b, #[cfg(test)] true, " * 2000
                + "false]; }\n",
            ),
            (
                "50kb_prefix_gt_400",
                "pub fn f(a: i32, b: i32) { "
                + pad50
                + " let _ = ["
                + "a > b, #[cfg(test)] true, " * 400
                + "false]; }\n",
            ),
            (
                "unmatched_gt_pad_800",
                "pub fn f(a: i32, b: i32) { let _ = ("
                + ("{ " + pad100 + "a > b }, a > b, #[cfg(test)] true, ") * 800
                + "false); }\n",
            ),
            (
                "cross_nested_50kb_400",
                "pub fn f() { let _ = "
                + "(" * 400
                + "{ ([)] "
                + pad50
                + " 0 }, #[cfg(test)] 1"
                + "), #[cfg(test)] 1" * 399
                + "); }\n",
            ),
            (
                "bof_unmatched_rparen_400",
                pad_nosemi + "), #[cfg(test)] 1" * 400 + "\n",
            ),
            (
                "unmatched_rbracket_inside_lparen_400",
                "pub fn f() { let _ = ("
                + pad_nosemi
                + "], #[cfg(test)] 1, " * 400
                + "); }\n",
            ),
        ]
        for label, src in dos_cases:
            with self.subTest(case=label):
                t0 = time.monotonic()
                _, wt, _, _, _ = LINT.strip_cfg_test_prod_code(src, Path("src", "models.rs"))
                dt = time.monotonic() - t0
                self.assertFalse(wt)
                self.assertLess(dt, 0.5, f"{label} took {dt:.3f}s (>= 0.5s)")

        # Exact parity check on repeated `a > b`, BOF unmatched closers, and cross-nested shapes
        orig_fn = LINT._in_generic_param_list
        mismatches: list[tuple[bool, bool]] = []

        def checked(
            out: list[str],
            memo: dict[int, bool],
            dj: dict[tuple[int, int], tuple[object, ...] | str] | None = None,
            aj: dict[tuple[int, int], tuple[int, int] | None] | None = None,
            last_nonws_char: str | None = None,
        ) -> bool:
            got = orig_fn(out, memo, dj, aj, last_nonws_char)
            exp = orig_fn(out, {}, {}, {}, None)
            if got != exp:
                mismatches.append((got, exp))
            return got

        LINT._in_generic_param_list = checked
        try:
            for s in (
                "pub fn f(a: i32, b: i32) { let _ = [a > b, #[cfg(test)] true, a > b, #[cfg(test)] false]; }\n",
                "pub fn f() { let _ = (a ], #[cfg(test)] 1, b ], #[cfg(test)] 2); }\n",
                "))) , #[cfg(test)] 1, ), #[cfg(test)] 2\n",
                "pub struct S<A = ([0, #[cfg(test)] 1)], #[cfg(test)] B, C = { ( [ ) ] 0 }, #[cfg(test)] const N: usize> { pub x: u32 }\n",
            ):
                LINT.strip_cfg_test_prod_code(s, Path("src", "models.rs"))
        finally:
            LINT._in_generic_param_list = orig_fn
        self.assertEqual(mismatches, [], f"dead-closer parity mismatches: {mismatches}")

    def test_consecutive_cfg_test_items_and_wrapped_imbalanced_delims_stay_linear(self) -> None:
        pad50 = "let _x = 0;\n" * 4200
        pad800 = "let _x = 0;\n" * 4000
        dos_cases = [
            (
                "consecutive_cfg_test_fns_4000",
                "pub fn f() {}\n"
                + "".join(f"#[cfg(test)] fn t{i}() {{}}\n" for i in range(4000)),
            ),
            (
                "consecutive_cfg_test_arr_2000",
                "pub fn f() {\n    let _ = [\n        0,\n"
                + "        #[cfg(test)]\n        1,\n" * 2000
                + "    ];\n}\n",
            ),
            (
                "valid_match_bare_gt_2000",
                "pub fn f(x: i32, a: i32, b: i32) { match x { 0 => a > b, "
                + "#[cfg(test)] 1 => a > b, " * 2000
                + "_ => false }; }\n",
            ),
            (
                "wrapped_rbracket_parens_400",
                "pub fn f() { let _ = "
                + "(" * 400
                + pad50
                + "], #[cfg(test)] 1"
                + "), #[cfg(test)] 1" * 399
                + "); }\n",
            ),
            (
                "wrapped_rbrace_parens_400",
                "pub fn f() { let _ = "
                + "(" * 400
                + pad50
                + "}, #[cfg(test)] 1"
                + "), #[cfg(test)] 1" * 399
                + "); }\n",
            ),
            (
                "wrapped_brace_rbracket_parens_400",
                "pub fn f() { let _ = "
                + "(" * 400
                + "{ "
                + pad50
                + " ] 0 }, #[cfg(test)] 1"
                + "), #[cfg(test)] 1" * 399
                + "); }\n",
            ),
            (
                "quad_scale_800",
                "pub fn f() { let _ = "
                + "(" * 800
                + pad800
                + "], #[cfg(test)] 1"
                + "), #[cfg(test)] 1" * 799
                + "); }\n",
            ),
        ]
        for label, src in dos_cases:
            with self.subTest(case=label):
                t0 = time.monotonic()
                _, wt, _, _, _ = LINT.strip_cfg_test_prod_code(src, Path("src", "models.rs"))
                dt = time.monotonic() - t0
                self.assertFalse(wt)
                self.assertLess(dt, 0.5, f"{label} took {dt:.3f}s (>= 0.5s)")

        # Exact unmemoized parity on wrapped imbalanced closers and consecutive #[cfg(test)]
        orig_fn = LINT._in_generic_param_list
        mismatches: list[tuple[bool, bool]] = []

        def checked(
            out: list[str],
            memo: dict[int, bool],
            dj: dict[tuple[int, int], tuple[object, ...] | str] | None = None,
            aj: dict[tuple[int, int], tuple[int, int] | None] | None = None,
            last_nonws_char: str | None = None,
        ) -> bool:
            got = orig_fn(out, memo, dj, aj, last_nonws_char)
            exp = orig_fn(out, {}, {}, {}, None)
            if got != exp:
                mismatches.append((got, exp))
            return got

        LINT._in_generic_param_list = checked
        try:
            for s in (
                "pub fn f() { let _ = (((a ], #[cfg(test)] 1), #[cfg(test)] 2), #[cfg(test)] 3); }\n",
                "pub fn f() { let _ = ((({ a ] 0 }, #[cfg(test)] 1), #[cfg(test)] 2), #[cfg(test)] 3); }\n",
                "pub struct S<#[cfg(test)] A, #[cfg(test)] B, #[cfg(test)] const N: usize> { pub x: u32 }\n",
                "pub fn f() {}\n#[cfg(test)] fn a() {}\n#[cfg(test)] fn b() {}\n",
            ):
                LINT.strip_cfg_test_prod_code(s, Path("src", "models.rs"))
        finally:
            LINT._in_generic_param_list = orig_fn
        self.assertEqual(mismatches, [], f"r10 jump/memo parity mismatches: {mismatches}")


class TestWorkspaceAndCrossCrateLayering(SyntheticRepoMixin, unittest.TestCase):
    """Cross-crate `ai_memory_<crate>::` resolution and workspace `crates/<crate>` guard."""

    def make_workspace_repo(
        self,
        repo_files: dict[str, str],
        baseline_edges: dict[str, int] | None = None,
        toml_text: str = MINIMAL_TOML,
    ) -> Path:
        root = Path(tempfile.mkdtemp(prefix="layering_ws_", dir=_disk_scratch_parent()))
        self.addCleanup(shutil.rmtree, root, True)

        cfg = root / "scripts" / "ci" / "layering.toml"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(toml_text, encoding="utf-8")

        for rel, content in repo_files.items():
            fpath = root / rel
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_text(content, encoding="utf-8")

        if baseline_edges is not None:
            bpath = root / "scripts" / "ci" / "layering-baseline.json"
            payload = {
                "version": 1,
                "target_upward_edges": 0,
                "total_upward_refs": sum(baseline_edges.values()),
                "upward_pair_count": len(baseline_edges),
                "upward_edges": dict(sorted(baseline_edges.items())),
            }
            bpath.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

        return root

    def test_extract_cross_crate_paths_use_trees_leading_colons_and_fallbacks(self) -> None:
        known_modules = frozenset({"models", "storage", "store", "federation", "handlers", "mcp"})
        known_crates = frozenset({"ai_memory_core", "ai_memory_store", "ai_memory_engine", "ai_memory_surface"})
        aliases = {"db": "storage"}
        src = (
            "use ai_memory_http::{handlers, mcp};\n"
            "use ::ai_memory_store::storage::SqliteStore;\n"
            "use ai_memory_federation::SyncEngine;\n"
            "use ai_memory_store::*;\n"
            "use ai_memory_core::{self, Memory};\n"
            "use ai_memory_store::db::open;\n"
            "pub fn f() -> ::ai_memory_store::Store {\n"
            "    let _ = ai_memory_core::Memory { id: ai_memory_store::storage::next() };\n"
            "    return ::ai_memory_surface::App::new();\n"
            "}\n"
        )
        refs = LINT.extract_crate_refs(
            src,
            known_modules,
            aliases,
            file_mod_depth=0,
            known_crates=known_crates,
        )
        targets = [t for t, _ in refs]
        self.assertEqual(
            targets,
            [
                "handlers",
                "mcp",
                "storage",
                "federation",
                "ai_memory_store",
                "ai_memory_core",
                "ai_memory_core",
                "storage",
                "ai_memory_store",
                "ai_memory_core",
                "storage",
                "ai_memory_surface",
            ],
        )

    def test_extract_cross_crate_rejects_non_root_prefixes_and_substrings(self) -> None:
        known_modules = frozenset({"models", "storage", "mcp"})
        known_crates = frozenset({"ai_memory_core", "ai_memory_store"})
        src = (
            "use foo::ai_memory_core::models::X;\n"
            "use foo::r#ai_memory_core::models::X2;\n"
            "use foo::{ai_memory_core as c};\n"
            "use my_ai_memory_core::models::Y;\n"
            "use ai_memory::models::RootCrate;\n"
            "pub fn f() {\n"
            "    let ai_memory_store = 1;\n"
            "    let _ = { ai_memory_store };\n"
            "    let _ = obj.ai_memory_store::storage::call();\n"
            "    let _ = obj.r#ai_memory_store::storage::call();\n"
            "    let _ = Vec::<u8>::ai_memory_store::storage::assoc();\n"
            "    let _ = Foo<T>::ai_memory_core::models::X;\n"
            "    let _ = Vec<Option<T>>::ai_memory_core::models::X;\n"
            "    let _ = foo()::ai_memory_store::storage::call();\n"
            "    let _ = r#use::ai_memory_store::storage::raw_kw();\n"
            "}\n"
        )
        refs = LINT.extract_crate_refs(
            src,
            known_modules,
            {},
            file_mod_depth=1,
            known_crates=known_crates,
        )
        self.assertEqual(refs, [])

    def test_extract_cross_crate_respects_cfg_test_stripping(self) -> None:
        repo = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": (
                    "pub struct CoreType;\n"
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    use ai_memory_store::storage::SqliteStore;\n"
                    "    use ai_memory_http::{handlers, mcp};\n"
                    "}\n"
                ),
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["current_total"], 0)
        self.assertEqual(data["violations"], [])

    def test_workspace_crate_lib_rs_never_treated_as_l5_lib(self) -> None:
        repo = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": (
                    "use ai_memory_store::storage::SqliteStore;\n"
                    "use ai_memory_store::Store;\n"
                    "use ai_memory_http::{handlers, mcp};\n"
                    "use ai_memory_federation::SyncEngine;\n"
                ),
                "crates/ai-memory-store/src/lib.rs": (
                    "use ai_memory_core::models::Memory;\n"
                    "use ai_memory_core::Memory as CoreMem;\n"
                ),
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        by_pair = {v["pair"]: v for v in data["violations"] if v["kind"] == "new_upward_edge"}
        self.assertEqual(
            set(by_pair.keys()),
            {
                "ai_memory_core->storage",
                "ai_memory_core->ai_memory_store",
                "ai_memory_core->handlers",
                "ai_memory_core->mcp",
                "ai_memory_core->federation",
            },
        )
        self.assertEqual(by_pair["ai_memory_core->storage"]["from_layer"], "L0")
        self.assertEqual(by_pair["ai_memory_core->storage"]["to_layer"], "L3")
        self.assertEqual(by_pair["ai_memory_core->ai_memory_store"]["from_layer"], "L0")
        self.assertEqual(by_pair["ai_memory_core->ai_memory_store"]["to_layer"], "L3")
        self.assertEqual(by_pair["ai_memory_core->federation"]["from_layer"], "L0")
        self.assertEqual(by_pair["ai_memory_core->federation"]["to_layer"], "L4")
        # Downward cross-crate refs from ai-memory-store (L3) -> ai-memory-core (L0) are allowed
        self.assertEqual(data["downward_refs"], 2)

    def test_workspace_downward_cross_crate_refs_allowed(self) -> None:
        repo = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": "pub mod models;\npub struct Core;\n",
                "crates/ai-memory-core/src/models.rs": "pub struct Memory;\n",
                "crates/ai-memory-store/src/lib.rs": (
                    "use ai_memory_core::models::Memory;\n"
                    "use ::ai_memory_core::Core;\n"
                ),
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["current_total"], 0)
        self.assertEqual(data["downward_refs"], 2)
        self.assertEqual(data["violations"], [])

    def test_workspace_crates_symlink_and_path_escape_fail_closed(self) -> None:
        # Symlink inside crates/<crate> source tree fails closed
        repo_sym = self.make_workspace_repo(
            {"crates/ai-memory-core/src/lib.rs": "pub struct Core;\n"},
            baseline_edges={},
        )
        target_file = repo_sym / "README.md"
        target_file.write_text("hi\n", encoding="utf-8")
        (repo_sym / "crates" / "ai-memory-core" / "src" / "leak.rs").symlink_to(target_file)
        proc_sym = self.run_cli(repo_sym, "--check", "--json")
        self.assertEqual(proc_sym.returncode, LINT.EXIT_ERROR, proc_sym.stdout + proc_sym.stderr)

        # Production #[path] escaping crates/<crate> source root fails closed
        repo_esc = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": '#[path = "../../outside.rs"]\nmod outside;\n',
                "crates/outside.rs": "use ai_memory_surface::mcp;\n",
            },
            baseline_edges={},
        )
        proc_esc = self.run_cli(repo_esc, "--check", "--json")
        self.assertEqual(proc_esc.returncode, LINT.EXIT_ERROR, proc_esc.stdout + proc_esc.stderr)

        # Unmapped workspace crate fails closed
        repo_unmapped = self.make_workspace_repo(
            {"crates/unknown-crate/src/lib.rs": "pub struct X;\n"},
            baseline_edges={},
        )
        proc_unmapped = self.run_cli(repo_unmapped, "--check", "--json")
        self.assertEqual(
            proc_unmapped.returncode, LINT.EXIT_VIOLATION, proc_unmapped.stdout + proc_unmapped.stderr
        )
        v_kinds = {v["kind"] for v in json.loads(proc_unmapped.stdout)["violations"]}
        self.assertIn("unmapped_module", v_kinds)

    def test_cross_crate_submodule_never_downgrades_target_layer_or_escalates_lib_main(self) -> None:
        # Higher-layer crate exposing L0-named submodules (models/validate) must NEVER downgrade L0 -> L3/L4/L5.
        repo = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": (
                    "use ai_memory_surface::models::SurfaceModel;\n"
                    "use ai_memory_store::models::StoreModel;\n"
                    "use ai_memory_engine::validate::EngineCheck;\n"
                    "use ai_memory_federation::models::FedModel;\n"
                ),
                "crates/ai-memory-store/src/lib.rs": (
                    "use ai_memory_core::lib::Helper;\n"
                    "use ai_memory_core::main::Entry;\n"
                ),
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        by_pair = {v["pair"]: v for v in data["violations"] if v["kind"] == "new_upward_edge"}
        self.assertEqual(
            set(by_pair.keys()),
            {
                "ai_memory_core->ai_memory_surface",
                "ai_memory_core->ai_memory_store",
                "ai_memory_core->ai_memory_engine",
                "ai_memory_core->federation",
            },
        )
        self.assertEqual(by_pair["ai_memory_core->ai_memory_surface"]["to_layer"], "L5")
        self.assertEqual(by_pair["ai_memory_core->ai_memory_store"]["to_layer"], "L3")
        self.assertEqual(by_pair["ai_memory_core->ai_memory_engine"]["to_layer"], "L4")
        self.assertEqual(by_pair["ai_memory_core->federation"]["to_layer"], "L4")
        # ai_memory_core::lib::Helper and ai_memory_core::main::Entry resolve to L0 ai_memory_core (downward from L3)
        self.assertEqual(data["downward_refs"], 2)

    def test_workspace_hack_clean_stub_passes_and_prod_refs_fail_closed(self) -> None:
        # Clean hakari stub passes with zero unmapped_module errors.
        repo_clean = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": "pub struct Core;\n",
                "crates/ai-memory-workspace-hack/src/lib.rs": (
                    "// This file is generated by cargo hakari.\n"
                ),
            },
            baseline_edges={},
        )
        proc_clean = self.run_cli(repo_clean, "--check", "--json")
        self.assertEqual(proc_clean.returncode, 0, proc_clean.stdout + proc_clean.stderr)
        data_clean = json.loads(proc_clean.stdout)
        self.assertEqual(data_clean["violations"], [])
        self.assertEqual(data_clean["current_total"], 0)

        # Any production ref to a mapped crate/module inside workspace-hack fails closed as upward violation.
        repo_bad = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": "pub struct Core;\n",
                "crates/ai-memory-workspace-hack/src/lib.rs": (
                    "use ai_memory_core::models::Memory;\n"
                    "use ai_memory_store::Store;\n"
                ),
            },
            baseline_edges={},
        )
        proc_bad = self.run_cli(repo_bad, "--check", "--json")
        self.assertEqual(proc_bad.returncode, LINT.EXIT_VIOLATION, proc_bad.stdout + proc_bad.stderr)
        by_pair = {
            v["pair"]: v
            for v in json.loads(proc_bad.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertEqual(
            set(by_pair.keys()),
            {"ai_memory_workspace_hack->models", "ai_memory_workspace_hack->ai_memory_store"},
        )
        self.assertEqual(by_pair["ai_memory_workspace_hack->models"]["from_layer"], "workspace-hack")

        # Even an unmapped local crate:: reference inside workspace-hack fails closed.
        repo_local = self.make_workspace_repo(
            {
                "crates/ai-memory-workspace-hack/src/lib.rs": (
                    "mod internal { pub fn x() {} }\n"
                    "pub fn f() { crate::internal::x(); }\n"
                ),
            },
            baseline_edges={},
        )
        proc_local = self.run_cli(repo_local, "--check", "--json")
        self.assertEqual(proc_local.returncode, LINT.EXIT_ERROR, proc_local.stdout + proc_local.stderr)

    def test_cross_crate_bare_aliased_raw_ident_and_leading_colon_forms_caught(self) -> None:
        cases = (
            ("bare_use", "pub use ai_memory_store;\n"),
            ("use_as", "use ai_memory_store as s;\npub fn f() { s::storage::call(); }\n"),
            ("use_leading_as", "use ::ai_memory_store as s;\n"),
            ("use_brace_as", "use {ai_memory_store as s};\n"),
            ("use_leading_brace_as", "use ::{ai_memory_store as s};\n"),
            ("extern_crate", "extern crate ai_memory_store;\n"),
            ("extern_crate_as", "extern crate ai_memory_store as s;\n"),
            ("extern_crate_raw", "extern crate r#ai_memory_store;\n"),
            ("use_raw_as", "use r#ai_memory_store as s;\n"),
            ("use_raw_path", "use r#ai_memory_store::storage::call;\n"),
            ("use_leading_raw_path", "use ::r#ai_memory_store::storage::call;\n"),
            ("attr_leading", "pub fn f() -> u32 { #[allow(unused)] ::ai_memory_store::storage::call() }\n"),
            ("pub_leading", "pub struct S(pub ::ai_memory_store::Store);\n"),
            ("pub_crate_leading", "pub struct S2(pub(crate) ::ai_memory_store::Store);\n"),
            ("lifetime_leading", "pub fn f<'a>(x: &'a ::ai_memory_store::Store) {}\n"),
            ("static_lifetime_leading", "pub fn f(x: &'static ::ai_memory_store::Store) {}\n"),
            ("hrtb_leading", "pub fn g<T>() where T: for<'a> ::ai_memory_store::Trait<'a> {}\n"),
            ("impl_generic_leading", "impl<T> ::ai_memory_store::Trait for T {}\n"),
            ("impl_lifetime_leading", "impl<'a> ::ai_memory_store::Trait for &'a () {}\n"),
            ("let_pattern_leading", "pub fn f(x: u32) { let ::ai_memory_store::S = x; }\n"),
            ("if_let_leading", "pub fn f(x: u32) { if let ::ai_memory_store::E::A = x {} }\n"),
            ("while_let_leading", "pub fn f(x: u32) { while let ::ai_memory_store::E::A = x {} }\n"),
            ("gt_cmp_leading", "pub fn f<T>(x: usize) -> bool { x > ::ai_memory_store::LIMIT }\n"),
            ("shr_op_leading", "pub fn f(x: usize) -> usize { x >> ::ai_memory_store::SHIFT }\n"),
            ("range_leading", "pub fn f() { let _ = 0..::ai_memory_store::LIMIT; }\n"),
            ("range_open_leading", "pub fn f() { let _ = ..::ai_memory_store::LIMIT; }\n"),
            ("range_bare", "pub fn f() { let _ = 0..ai_memory_store::LIMIT; }\n"),
        )
        for label, body in cases:
            with self.subTest(case=label):
                repo = self.make_workspace_repo(
                    {"crates/ai-memory-core/src/lib.rs": body},
                    baseline_edges={},
                )
                proc = self.run_cli(repo, "--check", "--json")
                self.assertEqual(
                    proc.returncode,
                    LINT.EXIT_VIOLATION,
                    f"{label} failed to trip upward violation: {proc.stdout}\n{proc.stderr}",
                )
                data = json.loads(proc.stdout)
                self.assertGreaterEqual(data["current_total"], 1, f"{label}: {data}")

    def test_nested_glob_inside_cross_crate_use_tree_no_double_count(self) -> None:
        known_modules = frozenset({"storage", "store"})
        known_crates = frozenset({"ai_memory_store"})
        refs = LINT.extract_crate_refs(
            "use ai_memory_store::{storage::*, self as st};\n",
            known_modules,
            {"db": "storage"},
            file_mod_depth=0,
            known_crates=known_crates,
            node_layers={"storage": 3, "store": 3, "ai_memory_store": 3},
        )
        self.assertEqual(refs, [("storage", 1), ("ai_memory_store", 1)])

    def test_cross_crate_cfg_test_path_cannot_poison_other_root_test_only(self) -> None:
        toml_with_test_only = MINIMAL_TOML.replace(
            "modules = []",
            'modules = ["test_support"]',
            1,
        )
        repo = self.make_workspace_repo(
            {
                f"{LINT.SRC_DIR_NAME}/lib.rs": "pub mod test_support;\n",
                f"{LINT.SRC_DIR_NAME}/test_support.rs": "use crate::mcp::Tool;\n",
                "crates/ai-memory-core/src/lib.rs": (
                    "#[cfg(test)]\n"
                    f'#[path = "../../../{LINT.SRC_DIR_NAME}/test_support.rs"]\n'
                    "mod poison;\n"
                ),
            },
            baseline_edges={},
            toml_text=toml_with_test_only,
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION, proc.stdout + proc.stderr)
        kinds = {v["kind"] for v in json.loads(proc.stdout)["violations"]}
        self.assertIn("unproven_test_only", kinds)

    def test_workspace_bin_targets_seeded_as_prod_roots(self) -> None:
        repo = self.make_workspace_repo(
            {
                "crates/ai-memory-core/src/lib.rs": "pub struct Core;\n",
                "crates/ai-memory-core/src/bin/server.rs": (
                    '#[path = "helper.rs"]\n'
                    "mod helper;\n"
                    "pub fn main() { helper::run(); }\n"
                ),
                "crates/ai-memory-core/src/bin/other.rs": (
                    "#[cfg(test)]\n"
                    '#[path = "helper.rs"]\n'
                    "mod helper;\n"
                    "pub fn main() {}\n"
                ),
                "crates/ai-memory-core/src/bin/helper.rs": (
                    "use ai_memory_store::storage::SqliteStore;\n"
                    "pub fn run() { let _ = SqliteStore; }\n"
                ),
            },
            baseline_edges={},
        )
        proc = self.run_cli(repo, "--check", "--json")
        self.assertEqual(proc.returncode, LINT.EXIT_VIOLATION, proc.stdout + proc.stderr)
        pairs = {
            v.get("pair")
            for v in json.loads(proc.stdout)["violations"]
            if v["kind"] == "new_upward_edge"
        }
        self.assertIn("ai_memory_core->storage", pairs)


class TestWorkflowWiring(unittest.TestCase):
    """Verify `.github/workflows/c8-precheck.yml` wires the layering lint gate."""

    def test_c8_precheck_invokes_layering_lint_with_python_isolated(self) -> None:
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("python3 -I scripts/ci/layering_lint.py --check", wf_text)
        self.assertIn(
            "python3 -I scripts/ci/tests/test_layering_lint_7263.py -v",
            wf_text,
        )


if __name__ == "__main__":
    unittest.main()
