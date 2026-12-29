#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/check_dockerfile_inputs.py (#10845 Win #3)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "check_dockerfile_inputs.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_dockerfile_inputs_10845", SCRIPT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class CheckDockerfileInputsTests(unittest.TestCase):
    def test_non_pr_and_release_base_always_run_full_build(self):
        for ev in ("push", "merge_group", "workflow_dispatch", "schedule", ""):
            changed, _ = MOD.evaluate_paths(ev, "main", ["docs/a.md"])
            self.assertTrue(changed, ev)
        changed, _ = MOD.evaluate_paths("pull_request", "release/v1.1.0", ["docs/a.md"])
        self.assertTrue(changed)

    def test_unreadable_or_empty_diff_fails_closed(self):
        self.assertTrue(MOD.evaluate_paths("pull_request", "main", None)[0])
        self.assertTrue(MOD.evaluate_paths("pull_request", "main", [])[0])

    def test_dockerfile_inputs_trigger_build(self):
        for p in (
            "Dockerfile",
            ".dockerignore",
            "Cargo.toml",
            "Cargo.lock",
            ".cargo/config.toml",
            MOD.ROOT_SRC_DIR + "/main.rs",
            "crates/ai-memory-http/src/lib.rs",
            "migrations/postgres/0001_init.sql",
            "vendor/paste/Cargo.toml",
            "tests/it_sqlite_core/main.rs",
            "scripts/release-features.sh",
            "scripts/assert-compiled-features.sh",
        ):
            with self.subTest(path=p):
                changed, reason = MOD.evaluate_paths("pull_request", "main", [p])
                self.assertTrue(changed)
                self.assertEqual(reason, "dockerfile-input-touched")

    def test_non_image_paths_short_circuit_cleanly(self):
        changed, reason = MOD.evaluate_paths(
            "pull_request",
            "main",
            [
                ".github/workflows/ci.yml",
                "scripts/preflight-fast.sh",
                "scripts/ci/pg19_container_tier.py",
                "docker/ci-pg19/Dockerfile",
                "docs/ARCHITECTURE_REFERENCE.md",
                "sdk/python/ai_memory/client.py",
                "clients/openai-shim-py/README.md",
            ],
        )
        self.assertFalse(changed)
        self.assertEqual(reason, "dockerfile-inputs-untouched")


if __name__ == "__main__":
    unittest.main()
