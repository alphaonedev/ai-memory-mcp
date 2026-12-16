#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/pg_pool_bootstrap.py (#10749 Phase 2.3).

Run: python3 -m unittest scripts/ci/tests/test_pg_pool_bootstrap.py
"""

from __future__ import annotations

import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "pg_pool_bootstrap", REPO / "scripts" / "ci" / "pg_pool_bootstrap.py"
)
assert SPEC is not None and SPEC.loader is not None
boot = importlib.util.module_from_spec(SPEC)
sys.modules["pg_pool_bootstrap"] = boot
SPEC.loader.exec_module(boot)

TEST_CRED_MARKER = "example-test-pw-" + "998877"
SAMPLE_URL = (
    f"postgres://ai_memory:{TEST_CRED_MARKER}@127.0.0.1:5445/"
    "ai_memory_lane?sslmode=verify-full&sslrootcert=/etc/ca.crt"
)


class NamingAndValidationTests(unittest.TestCase):
    def test_sanitize_run_id_normalizes_and_bounds(self) -> None:
        self.assertEqual(boot.sanitize_run_id("Run-123/Attempt.2"), "run_123_attempt_2")
        self.assertEqual(len(boot.sanitize_run_id("a" * 50)), 24)

    def test_sanitize_run_id_refuses_empty_or_punctuation_only(self) -> None:
        for bad in ("", "   ", "---", "///"):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.sanitize_run_id(bad)
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)

    def test_validate_slots_boundaries(self) -> None:
        self.assertEqual(boot.validate_slots(1), 1)
        self.assertEqual(boot.validate_slots(10), 10)
        self.assertEqual(boot.validate_slots(64), 64)
        for bad in (0, -1, 65, True, False):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.validate_slots(bad)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)

    def test_validate_prefix_accepts_default_and_scoped_and_refuses_bad(self) -> None:
        self.assertEqual(boot.validate_prefix("ai_memory"), "ai_memory")
        self.assertEqual(boot.validate_prefix("ai_memory_p_12345_1"), "ai_memory_p_12345_1")
        for bad in ("", "postgres", "other_prefix", "ai_memory;DROP", "AI_MEMORY", "ai_memory_" + "a" * 60):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.validate_prefix(bad)
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)

    def test_managed_db_name_refuses_operator_and_shared_live_store(self) -> None:
        for bad in ("ai_memory", boot.SHARED_LIVE_STORE_DB, "postgres", "template1", "other_db", "a" * 64):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.validate_managed_db_name(bad, "test", port=5445)
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)
        # Valid slot and template names pass.
        self.assertEqual(boot.template_db_name("12345_1"), "ai_memory_tpl_12345_1")
        self.assertEqual(boot.slot_db_name("ai_memory", 0), "ai_memory_slot_0")
        self.assertEqual(boot.slot_db_name("ai_memory_p_r1", 9), "ai_memory_p_r1_slot_9")

    def test_is_ddl_clone_for_prefix_exact_shape(self) -> None:
        self.assertTrue(boot.is_ddl_clone_for_prefix("ai_memory_p_r1", "ai_memory_p_r1_ddl_1700000000_deadbeef"))
        self.assertFalse(boot.is_ddl_clone_for_prefix("ai_memory_p_r1", "ai_memory_p_r1_slot_0"))
        self.assertFalse(boot.is_ddl_clone_for_prefix("ai_memory_p_r1", "ai_memory_p_r1_ddl_1700000000_DEADBEEF"))
        self.assertFalse(boot.is_ddl_clone_for_prefix("ai_memory_p_r1", "ai_memory_p_r1_ddl_123_deadbeef"))
        self.assertFalse(boot.is_ddl_clone_for_prefix("ai_memory_p_r1", "ai_memory_p_r2_ddl_1700000000_deadbeef"))


class UrlAndCredentialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir=str(REPO / "scripts" / "ci" / "tests"))
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_parse_pg_url_and_with_database_preserve_query(self) -> None:
        params = boot.parse_pg_url(SAMPLE_URL)
        self.assertEqual(params.host, "127.0.0.1")
        self.assertEqual(params.port, 5445)
        self.assertEqual(params.user, "ai_memory")
        self.assertEqual(params.password, TEST_CRED_MARKER)
        self.assertEqual(params.database, "ai_memory_lane")
        swapped = boot.with_database(SAMPLE_URL, "ai_memory_slot_3")
        self.assertTrue(swapped.endswith("/ai_memory_slot_3?sslmode=verify-full&sslrootcert=/etc/ca.crt"))

    def test_parse_pg_url_refuses_bad_schemes_and_control_chars(self) -> None:
        for bad in ("", "http://u:p@h/db", "postgres://u:p@h/db\n", "postgres://u:p@h/"):
            with self.assertRaises(boot.BootstrapError):
                boot.parse_pg_url(bad)

    def test_build_libpq_env_sets_libpq_vars_and_clears_pgoptions(self) -> None:
        params = boot.parse_pg_url(SAMPLE_URL)
        env = boot.build_libpq_env(
            params,
            "ai_memory_slot_2",
            base_env={"PATH": "/usr/bin", "PGOPTIONS": "-c search_path=bad"},
        )
        self.assertEqual(env["PGHOST"], "127.0.0.1")
        self.assertEqual(env["PGPORT"], "5445")
        self.assertEqual(env["PGUSER"], "ai_memory")
        self.assertEqual(env["PGPASSWORD"], TEST_CRED_MARKER)
        self.assertEqual(env["PGDATABASE"], "ai_memory_slot_2")
        self.assertEqual(env["PGSSLMODE"], "verify-full")
        self.assertEqual(env["PGSSLROOTCERT"], "/etc/ca.crt")
        self.assertNotIn("PGOPTIONS", env)

    def test_load_url_rejects_world_readable_file_and_unset_env(self) -> None:
        url_file = self.root / "url.txt"
        url_file.write_text(SAMPLE_URL + "\n", encoding="utf-8")
        os.chmod(url_file, 0o644)
        with self.assertRaises(boot.BootstrapError) as ctx:
            boot.load_url(url_file, env={})
        self.assertIn("insecure mode", str(ctx.exception))
        self.assertNotIn(TEST_CRED_MARKER, str(ctx.exception))

        os.chmod(url_file, 0o600)
        loaded = boot.load_url(url_file, env={})
        self.assertEqual(loaded.database, "ai_memory_lane")

        with self.assertRaises(boot.BootstrapError):
            boot.load_url(None, env={})

    def test_redact_text_strips_canary_secret(self) -> None:
        msg = f"connect failed to {SAMPLE_URL}"
        redacted = boot.redact_text(msg)
        self.assertNotIn(TEST_CRED_MARKER, redacted)
        self.assertIn("://<redacted>@127.0.0.1:5445/", redacted)

    def test_normalize_migration_sql_removes_concurrently(self) -> None:
        src = (
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_a ON memories(id);\n"
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_b ON memories(cid);\n"
        )
        out = boot.normalize_migration_sql(src)
        self.assertNotIn("CONCURRENTLY", out)
        self.assertIn("CREATE INDEX IF NOT EXISTS idx_a", out)
        self.assertIn("CREATE UNIQUE INDEX IF NOT EXISTS idx_b", out)


class SetupAndTeardownFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir=str(REPO / "scripts" / "ci" / "tests"))
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_setup_emits_non_secret_env_and_never_puts_secret_on_argv(self) -> None:
        calls: list[tuple[list[str], str, dict[str, str]]] = []

        def fake_run(cmd, input=None, text=None, capture_output=None, env=None, timeout=None, check=None):
            calls.append((list(cmd), input or "", dict(env or {})))
            # Budget check returns active|max
            if "max_connections" in (input or ""):
                return subprocess.CompletedProcess(cmd, 0, stdout="5|200\n", stderr="")
            if "SELECT conname FROM pg_constraint" in (input or ""):
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="memories_metadata_is_object\nschema_version_bounded\n", stderr=""
                )
            if "SELECT COALESCE(MAX(version), 0)" in (input or "") or "SELECT 0;" in (input or ""):
                return subprocess.CompletedProcess(cmd, 0, stdout="109\n2\n1\n1\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        gh_env = self.root / "github_env"
        gh_env.write_text("", encoding="utf-8")
        stdout = io.StringIO()
        with (
            mock.patch.dict(
                os.environ,
                {boot.ENV_POSTGRES_URL: SAMPLE_URL, boot.ENV_GITHUB_ENV: str(gh_env)},
                clear=False,
            ),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
            mock.patch.object(sys, "stdout", stdout),
        ):
            rc = boot.main(
                [
                    "setup",
                    "--run-id",
                    "unit42",
                    "--slots",
                    "3",
                    "--prefix",
                    "ai_memory",
                    "--emit-env",
                    "--github-env",
                ]
            )
        self.assertEqual(rc, boot.EXIT_OK)
        emitted = stdout.getvalue()
        self.assertIn("AI_MEMORY_PG_POOL_PREFIX=ai_memory\n", emitted)
        self.assertIn("AI_MEMORY_PG_POOL_SLOTS=3\n", emitted)
        self.assertIn("AI_MEMORY_PG_POOL_TEMPLATE=ai_memory_tpl_unit42\n", emitted)
        self.assertIn("AI_MEMORY_PG_POOL_RUN_ID=unit42\n", emitted)
        self.assertNotIn(TEST_CRED_MARKER, emitted)
        self.assertNotIn(TEST_CRED_MARKER, gh_env.read_text(encoding="utf-8"))
        # Zero secrets on argv in any subprocess call.
        for cmd, _sql, _env in calls:
            for arg in cmd:
                self.assertNotIn(TEST_CRED_MARKER, arg)
                self.assertNotIn("postgres://", arg)

    def test_teardown_drops_slots_ddl_clones_and_template(self) -> None:
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, text=None, capture_output=None, env=None, timeout=None, check=None):
            sql = input or ""
            sql_seen.append(sql)
            if "SELECT datname FROM pg_database" in sql:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=(
                        "ai_memory_p_u9_slot_0\n"
                        "ai_memory_p_u9_ddl_1700000000_abcdef01\n"
                        "ai_memory_unrelated_db\n"
                    ),
                    stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
        ):
            rc = boot.main(["teardown", "--run-id", "u9", "--slots", "2"])
        self.assertEqual(rc, boot.EXIT_OK)
        joined = "\n".join(sql_seen)
        self.assertIn('DROP DATABASE IF EXISTS "ai_memory_p_u9_slot_0";', joined)
        self.assertIn('DROP DATABASE IF EXISTS "ai_memory_p_u9_slot_1";', joined)
        self.assertIn('DROP DATABASE IF EXISTS "ai_memory_p_u9_ddl_1700000000_abcdef01";', joined)
        self.assertIn('DROP DATABASE IF EXISTS "ai_memory_tpl_u9";', joined)
        self.assertNotIn("ai_memory_unrelated_db", joined)


SPEC_EXEC = importlib.util.spec_from_file_location(
    "pg_pool_slot_exec", REPO / "scripts" / "ci" / "pg_pool_slot_exec.py"
)
assert SPEC_EXEC is not None and SPEC_EXEC.loader is not None
slot_exec = importlib.util.module_from_spec(SPEC_EXEC)
sys.modules["pg_pool_slot_exec"] = slot_exec
SPEC_EXEC.loader.exec_module(slot_exec)


class SlotExecTests(unittest.TestCase):
    def test_passthrough_when_pool_prefix_unset(self) -> None:
        env = {boot.ENV_POSTGRES_URL: SAMPLE_URL, "NEXTEST_TEST_GLOBAL_SLOT": "2"}
        self.assertIsNone(slot_exec.resolve_slot_env(env))
        self.assertEqual(env[boot.ENV_POSTGRES_URL], SAMPLE_URL)

    def test_rewrites_postgres_and_age_urls_using_group_slot_first(self) -> None:
        env = {
            boot.ENV_POSTGRES_URL: SAMPLE_URL,
            slot_exec.ENV_AGE_URL: SAMPLE_URL,
            boot.ENV_POOL_PREFIX: "ai_memory_p_r7",
            boot.ENV_POOL_SLOTS: "6",
            slot_exec.ENV_NEXTEST_GROUP_SLOT: "5",
            slot_exec.ENV_NEXTEST_GLOBAL_SLOT: "1",
        }
        resolved = slot_exec.resolve_slot_env(env)
        self.assertIsNotNone(resolved)
        assert resolved is not None
        slot_db, slot_url = resolved
        self.assertEqual(slot_db, "ai_memory_p_r7_slot_5")
        self.assertTrue(slot_url.endswith("/ai_memory_p_r7_slot_5?sslmode=verify-full&sslrootcert=/etc/ca.crt"))
        self.assertEqual(env[boot.ENV_POSTGRES_URL], slot_url)
        self.assertEqual(env[slot_exec.ENV_AGE_URL], slot_url)

    def test_falls_back_to_global_slot_modulo_n(self) -> None:
        env = {
            boot.ENV_POSTGRES_URL: SAMPLE_URL,
            boot.ENV_POOL_PREFIX: "ai_memory",
            boot.ENV_POOL_SLOTS: "6",
            slot_exec.ENV_NEXTEST_GLOBAL_SLOT: "14",
        }
        resolved = slot_exec.resolve_slot_env(env)
        assert resolved is not None
        self.assertEqual(resolved[0], "ai_memory_slot_2")


if __name__ == "__main__":
    unittest.main()
