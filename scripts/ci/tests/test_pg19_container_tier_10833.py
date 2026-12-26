#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/pg19_container_tier.py and #10833 GHCR PG19 wiring."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci" / "pg19_container_tier.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("pg19_container_tier_10833", SCRIPT_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()
VALID_DIGEST = "a" * 64
VALID_REF = "ghcr.io/alphaonedev/pg19-age17-pgvec10@sha256:" + VALID_DIGEST


class Pg19ContainerTierTests(unittest.TestCase):
    def test_valid_digest_ref_accepted(self):
        self.assertIsNone(MOD.validate_image_ref(VALID_REF))

    def test_floating_tag_and_bad_refs_rejected(self):
        bad_refs = [
            "",
            "   ",
            "ghcr.io/alphaonedev/pg19-age17-pgvec10:latest",
            "ghcr.io/alphaonedev/pg19-age17-pgvec10:pg19.0-age1.7.0-pgv1.0.0",
            "docker.io/alphaonedev/pg19-age17-pgvec10@sha256:" + VALID_DIGEST,
            "ghcr.io/alphaonedev/other-image@sha256:" + VALID_DIGEST,
            "ghcr.io/alphaonedev/pg19-age17-pgvec10@sha256:" + ("A" * 64),
            "ghcr.io/alphaonedev/pg19-age17-pgvec10@sha256:" + ("a" * 63),
            VALID_REF + " ",
            VALID_REF + ";id",
        ]
        for ref in bad_refs:
            with self.subTest(ref=ref):
                self.assertIsNotNone(MOD.validate_image_ref(ref))

    def test_tls_dir_rejects_tmpfs_prefixes(self):
        for bad in ("/tmp/x", "/var/tmp/x", "/dev/shm/x", "/run/x"):
            with self.subTest(bad=bad):
                self.assertIsNotNone(MOD.validate_tls_dir(Path(bad)))
        self.assertIsNone(MOD.validate_tls_dir(REPO_ROOT / ".local-runs" / "pg19-tls-test"))

    def test_derive_identifiers_valid_and_deterministic(self):
        ids1 = MOD.derive_identifiers("123456_1", "linux_fed")
        ids2 = MOD.derive_identifiers("123456_1", "linux_fed")
        self.assertEqual(ids1, ids2)
        self.assertRegex(ids1["db_name"], MOD.PG_IDENT_RE)
        self.assertRegex(ids1["container"], MOD.CONTAINER_NAME_RE)
        port = int(ids1["port"])
        self.assertGreaterEqual(port, MOD.PORT_BASE)
        self.assertLess(port, MOD.PORT_BASE + MOD.PORT_SPAN)
        self.assertLessEqual(len(ids1["db_name"]), 59)

    def test_ci_pg19_dockerfile_and_workflow_exist(self):
        self.assertTrue((REPO_ROOT / "docker" / "ci-pg19" / "Dockerfile").is_file())
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "ci-pg19-image.yml").is_file())
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "ci-enterprise-fed-sharded.yml").is_file())


if __name__ == "__main__":
    unittest.main()
