#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/pg19_container_tier.py and #10833 GHCR PG19 wiring."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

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

    def test_ci_yml_passes_pool_slots_to_pg19_start(self):
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn(
            'pg19_container_tier.py start --image-ref "$PG19_IMAGE_REF" '
            '--run-id "${GITHUB_RUN_ID}_${GITHUB_RUN_ATTEMPT}" --shard "linux_fed" '
            '--pool-slots 10 --tls-dir "${GITHUB_WORKSPACE}/.ci/pg19-tls" --env-file "$GITHUB_ENV"',
            ci_text,
        )

    def test_sharded_workflow_pins_ci_nextest_version_and_pool_config(self):
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        m = re.search(r'(?m)^  NEXTEST_VERSION: "(\d+\.\d+\.\d+)"$', ci_text)
        self.assertIsNotNone(m)
        nextest_ver = m.group(1)
        sharded = (REPO_ROOT / ".github" / "workflows" / "ci-enterprise-fed-sharded.yml").read_text(encoding="utf-8")
        self.assertIn(f"tool: cargo-nextest@{nextest_ver}", sharded)
        self.assertIn("--config-file coverage/nextest-cov.toml", sharded)
        self.assertIn("scripts/ci/setup_mold.py", sharded)

    def test_start_rejects_bad_pool_slots_and_missing_env_file(self):
        scratch = REPO_ROOT / ".local-runs"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=str(scratch)) as tmpdir:
            for bad_slots in (-1, 65):
                args = MOD.parse_args([
                    "start", "--image-ref", VALID_REF, "--run-id", "123_1",
                    "--shard", "linux_fed", "--tls-dir", tmpdir,
                    "--env-file", str(Path(tmpdir) / "env"), "--pool-slots", str(bad_slots),
                ])
                self.assertEqual(MOD.cmd_start(args), MOD.EXIT_USAGE)
            args_no_env = MOD.parse_args([
                "start", "--image-ref", VALID_REF, "--run-id", "123_1",
                "--shard", "linux_fed", "--tls-dir", tmpdir, "--pool-slots", "10",
            ])
            self.assertEqual(MOD.cmd_start(args_no_env), MOD.EXIT_USAGE)

    def test_start_with_pool_slots_bootstraps_via_env_only_and_cleans_up_on_failure(self):
        scratch = REPO_ROOT / ".local-runs"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=str(scratch)) as tmpdir:
            tls_dir = Path(tmpdir) / "tls"
            env_file = Path(tmpdir) / "gh.env"
            env_file.write_text("", encoding="utf-8")
            seen_cmds = []

            def make_fake_run(boot_rc):
                def _fake_run(cmd, *, env=None, timeout=120):
                    seen_cmds.append((list(cmd), dict(env or {})))
                    if cmd[0] == "docker" and "run" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout="cid\n", stderr="")
                    if cmd[0] == "docker" and "pg_isready" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, stdout="accepting\n", stderr="")
                    if cmd[0] == "psql":
                        sql = cmd[-1]
                        if "pg_stat_ssl" in sql:
                            return subprocess.CompletedProcess(cmd, 0, stdout="t\n", stderr="")
                        if "server_version" in sql:
                            return subprocess.CompletedProcess(cmd, 0, stdout=MOD.EXPECTED_PG_VERSION + "\n", stderr="")
                        if "extname='age'" in sql:
                            return subprocess.CompletedProcess(cmd, 0, stdout=MOD.EXPECTED_AGE_VERSION + "\n", stderr="")
                        if "extname='vector'" in sql:
                            return subprocess.CompletedProcess(cmd, 0, stdout=MOD.EXPECTED_PGVECTOR_VERSION + "\n", stderr="")
                        return subprocess.CompletedProcess(cmd, 0, stdout="\n", stderr="")
                    if len(cmd) >= 3 and str(cmd[2]).endswith("pg_pool_bootstrap.py"):
                        return subprocess.CompletedProcess(
                            cmd, boot_rc,
                            stdout="pg_pool_bootstrap setup ok: slots=10\n" if boot_rc == 0 else "",
                            stderr="" if boot_rc == 0 else "boom",
                        )
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                return _fake_run

            ca_path = tls_dir / "ca.crt"
            tls_dir.mkdir(parents=True, exist_ok=True)
            ca_path.write_text("dummy-ca", encoding="utf-8")
            fake_certs = {"ca_crt": ca_path, "srv_crt": ca_path, "srv_key": ca_path, "tls_conf": ca_path}

            args = MOD.parse_args([
                "start", "--image-ref", VALID_REF, "--run-id", "999_1",
                "--shard", "linux_fed", "--tls-dir", str(tls_dir),
                "--env-file", str(env_file), "--pool-slots", "10",
            ])
            with mock.patch.object(MOD, "mint_ephemeral_tls", return_value=fake_certs), \
                 mock.patch.object(MOD, "_run", side_effect=make_fake_run(0)):
                self.assertEqual(MOD.cmd_start(args), MOD.EXIT_OK)

            boot_calls = [(c, e) for c, e in seen_cmds if len(c) >= 3 and str(c[2]).endswith("pg_pool_bootstrap.py")]
            self.assertEqual(len(boot_calls), 1)
            b_cmd, b_env = boot_calls[0]
            self.assertIn("--slots", b_cmd)
            self.assertIn("10", b_cmd)
            self.assertNotIn("postgres://", " ".join(b_cmd))
            self.assertTrue(b_env.get("AI_MEMORY_TEST_POSTGRES_URL", "").startswith("postgres://"))

            seen_cmds.clear()
            with mock.patch.object(MOD, "mint_ephemeral_tls", return_value=fake_certs), \
                 mock.patch.object(MOD, "_run", side_effect=make_fake_run(1)):
                self.assertEqual(MOD.cmd_start(args), MOD.EXIT_FAIL)
            self.assertTrue(any(c[:3] == ["docker", "rm", "-f"] for c, _ in seen_cmds[-2:]))


if __name__ == "__main__":
    unittest.main()
