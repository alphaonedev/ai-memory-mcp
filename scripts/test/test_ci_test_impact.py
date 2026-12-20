#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real selector and CI classifier against committed fixture diffs."""

import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SELECTOR_REL = "scripts/ci/test_impact.py"
CI_DIR = ROOT / "scripts/ci"
IMPACT_DIR = ROOT / "scripts/ci/impact"
IMPACT_FILES = ("__init__.py", "common.py", "cargo_skip.py", "answer_shape.py", "rules.json")


class TestCiTestImpact(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="ci-impact-3503-")
        self.addCleanup(self.scratch.cleanup)
        self.repo = Path(self.scratch.name)
        self.env = {
            **os.environ,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "Selector fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Selector fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GITHUB_OUTPUT": str(self.repo / "output"),
        }
        self.run_command("git", "init", "-q")
        # Token overlap would miss this explicitly named acceptance target.
        self.commit({
            ".gitignore": "output\noutput-impact\nci-test-impact.out\nci-test-impact.log\ntest-impact.out\ncargo-skip.out\nimpact-trusted/\n.local-runs\n",
            "Cargo.toml": '[[test]]\nname = "acceptance_nhi_sqlite"\n'
                          'path = "tests/acceptance/acceptance_nhi_sqlite.rs"\n',
            "tests/acceptance/acceptance_nhi_sqlite.rs": "// fixture\n",
            "tests/cli_subcommand_count_invariant.rs": "// fixture\n",
            **{"scripts/ci/" + p.name: p.read_text(encoding="utf-8")
               for p in sorted(CI_DIR.glob("*.py"))},
            # #8322: the cls block calls the real cargo_skip classifier.
            **{"scripts/ci/impact/" + name: (IMPACT_DIR / name).read_text()
               for name in IMPACT_FILES},
        })
        self.base = self.run_command("git", "rev-parse", "HEAD").strip()

    def run_command(self, *args, env=None):
        return subprocess.run(
            args, cwd=self.repo, env=env or self.env, check=True,
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout

    def commit(self, files):
        for name, content in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        self.run_command("git", "add", ".")
        self.run_command("git", "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")

    def select(self, *args):
        output = self.repo / "output"
        output.unlink(missing_ok=True)
        self.run_command(sys.executable, "-I", str(self.repo / SELECTOR_REL), *args)
        return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def test_pubkey_bind_diff_runs_full_suite_including_acceptance(self):
        self.commit({"src/identity/pubkey_bind.rs": "// binding change\n"})
        result = self.select(self.base, "HEAD")
        self.assertEqual(result["test_impact"], "__ALL__")
        self.assertEqual(result["test_impact_count"], "ALL")

    def test_every_security_surface_runs_full_suite(self):
        identity_binding = "src/handlers/identity_binding"
        paths = (
            "src/identity/nested/proof.rs", "src/handlers/admin.rs",
            f"{identity_binding}.rs", f"{identity_binding}/registry.rs",
            f"{identity_binding}/types.rs", "src/storage/pubkey_history.rs",
            "src/federation/sync.rs", "src/federation/identity/proof.rs",
            "src/store/mod.rs", "src/store/sqlite.rs", "src/store/postgres.rs",
            "src/store/nested/adapter.rs", "src/storage/migrations.rs",
            "migrations/nested/schema.sql", "src/visibility.rs",
            "scripts/qc-codegraph-allowlists/caller-context-literals.txt",
            "scripts/qc-codegraph-allowlists/for-admin-bypass.txt",
        )
        for path in paths:
            with self.subTest(path=path):
                base = self.run_command("git", "rev-parse", "HEAD").strip()
                self.commit({path: "// security change\n"})
                result = self.select(base, "HEAD")
                self.assertEqual(result["test_impact"], "__ALL__")
                self.assertEqual(result["test_impact_reason"], f"foundational:{path}")

    def test_extracted_mcp_core_modules_run_full_suite(self):
        tree = ast.parse((ROOT / SELECTOR_REL).read_text(encoding="utf-8"))
        consts = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("MCP_DIR", "MCP_CORE_FILES"):
                    consts[node.targets[0].id] = ast.literal_eval(node.value)
        mcp_dir = consts["MCP_DIR"]
        mcp_core_files = consts["MCP_CORE_FILES"]
        self.assertGreaterEqual(len(mcp_core_files), 19)
        for name in (*mcp_core_files, "dispatch_wrappers/governance.rs"):
            path = f"{mcp_dir}/{name}"
            with self.subTest(path=path):
                base = self.run_command("git", "rev-parse", "HEAD").strip()
                self.commit({path: "// core mcp change\n"})
                result = self.select(base, "HEAD")
                self.assertEqual(result["test_impact"], "__ALL__")
                self.assertEqual(result["test_impact_reason"], f"foundational:{path}")
        leaf = f"{mcp_dir}/tools/recall.rs"
        base = self.run_command("git", "rev-parse", "HEAD").strip()
        self.commit({leaf: "// leaf tool change\n"})
        result = self.select(base, "HEAD")
        self.assertNotEqual(result["test_impact"], "__ALL__")

    def test_docs_only_still_short_circuits(self):
        self.commit({"docs/guide.txt": "docs\n", "README.md": "docs\n"})
        result = self.select(self.base, "HEAD")
        self.assertEqual(result["test_impact"], "__SKIP__")
        self.assertEqual(result["test_impact_count"], "0")
        self.assertEqual(result["test_impact_reason"], "docs-only")

    def test_nonsecurity_diff_still_selects_tests(self):
        self.commit({"src/handlers/memories.rs": "// ordinary change\n"})
        result = self.select(self.base, "HEAD")
        self.assertEqual(result["test_impact"], "cli_subcommand_count_invariant")
        self.assertEqual(result["test_impact_count"], "1")

    def test_unreachable_foundational_base_fails_closed(self):
        self.commit({"src/handlers/memories.rs": "// ordinary change\n"})
        result = self.select(self.base, "HEAD", "missing-base")
        self.assertEqual(result["test_impact"], "__ALL__")
        self.assertEqual(result["test_impact_reason"], "foundational-diff-failed")

    def test_incremental_security_revert_runs_full_suite(self):
        self.commit({"src/identity/pubkey_bind.rs": "// binding change\n"})
        previous = self.run_command("git", "rev-parse", "HEAD").strip()
        self.run_command("git", "rm", "src/identity/pubkey_bind.rs")
        self.commit({"scripts/ordinary-helper.sh": "# unrelated follow-up\n"})
        result = self.select(previous, "HEAD", self.base)
        self.assertEqual(result["test_impact"], "__ALL__")

    def test_rename_out_of_security_directory_runs_full_suite(self):
        self.commit({"src/identity/pubkey_bind.rs": "// binding change\n"})
        previous = self.run_command("git", "rev-parse", "HEAD").strip()
        self.base = previous
        (self.repo / "docs").mkdir()
        self.run_command("git", "mv", "src/identity/pubkey_bind.rs", "docs/proof.md")
        self.commit({})
        result = self.select(previous, "HEAD")
        self.assertEqual(result["test_impact"], "__ALL__")
        result = self.classify(previous)
        self.assertEqual(result["docs_only"], "false")
        self.assertEqual(result["test_impact"], "__ALL__")

    def test_workflow_retains_full_suite_after_incremental_followup(self):
        self.commit({"src/identity/pubkey_bind.rs": "// binding change\n"})
        previous = self.run_command("git", "rev-parse", "HEAD").strip()
        self.commit({"scripts/ordinary-helper.sh": "# unrelated follow-up\n"})
        result = self.classify(previous)
        self.assertEqual(result["docs_only"], "false")
        self.assertEqual(result["test_impact"], "__ALL__")

    def test_workflow_docs_only_still_short_circuits(self):
        self.commit({"docs/guide.md": "docs\n"})
        result = self.classify(self.base)
        self.assertEqual(result["docs_only"], "true")
        self.assertEqual(result["test_impact"], "__SKIP__")

    def test_workflow_nonsecurity_followup_still_selects_tests(self):
        self.commit({"src/handlers/memories.rs": "// ordinary change\n"})
        previous = self.run_command("git", "rev-parse", "HEAD").strip()
        self.commit({"scripts/ordinary-helper.sh": "# unrelated follow-up\n"})
        result = self.classify(previous)
        self.assertEqual(result["docs_only"], "false")
        self.assertEqual(result["test_impact"], "cli_subcommand_count_invariant")

    def step_body(self, step_id):
        """Return the dedented run body of a classify-job step of ci.yml."""
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        step = workflow.split("      - id: %s\n" % step_id, 1)[1]
        body = step.split("        run: |\n", 1)[1]
        lines = []
        for line in body.splitlines():
            if line and not line.startswith("          "):
                break
            lines.append(line[10:])
        self.assertTrue(lines, "%s extraction must not be vacuous" % step_id)
        return "\n".join(lines)

    @staticmethod
    def parse(path):
        return dict(line.split("=", 1) for line in path.read_text().splitlines())

    def classify(self, previous):
        """Run the cls step, then the impact step it feeds (#8328 round 3)."""
        (self.repo / "output").unlink(missing_ok=True)
        (self.repo / "output-impact").unlink(missing_ok=True)
        self.run_command("bash", "-e", "-o", "pipefail", "-c", self.step_body("cls"), env={
            **self.env, "EVENT_NAME": "pull_request", "PR_ACTION": "synchronize",
            "PR_BEFORE": previous, "PR_BASE_SHA": self.base,
            "RUNNER_TEMP": str(self.repo),
        })
        verdict = self.parse(self.repo / "output")
        self.assertNotIn("test_impact", verdict, "cls must not emit selector keys")
        self.run_command("bash", "-e", "-o", "pipefail", "-c", self.step_body("impact"), env={
            **self.env, "GITHUB_OUTPUT": str(self.repo / "output-impact"),
            "CLS_BASE": verdict.get("cls_base", ""), "IMPACT_BASE": verdict.get("impact_base", ""),
            "DOCS_ONLY": verdict["docs_only"],
            "IMPACT_FORCED_REASON": verdict.get("impact_forced_reason", ""),
            "RUNNER_TEMP": str(self.repo),
        })
        return {**verdict, **self.parse(self.repo / "output-impact")}


if __name__ == "__main__":
    unittest.main(verbosity=2)
