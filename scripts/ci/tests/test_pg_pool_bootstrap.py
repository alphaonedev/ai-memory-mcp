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

    def test_managed_db_name_refuses_operator_live_dogfood_and_shared_store(self) -> None:
        for bad in (
            "ai_memory",
            boot.SHARED_LIVE_STORE_DB,
            "ai_memory_dogfood",
            "ai_memory_prod",
            "ai_memory_live",
            "ai_memory_coder_l1",
            "postgres",
            "template0",
            "template1",
            "other_db",
            "a" * 64,
        ):
            for port in (None, 5432, 5445, 15432):
                with self.assertRaises(boot.BootstrapError) as ctx:
                    boot.validate_managed_db_name(bad, "test", port=port)
                self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)
        # Valid managed shapes pass.
        self.assertEqual(boot.template_db_name("12345_1"), "ai_memory_tpl_12345_1")
        self.assertEqual(boot.slot_db_name("ai_memory", 0), "ai_memory_slot_0")
        self.assertEqual(boot.slot_db_name("ai_memory_p_r1", 9), "ai_memory_p_r1_slot_9")
        self.assertEqual(
            boot.validate_managed_db_name("ai_memory_p_r1_ddl_1700000000_deadbeef", "ddl", kind="ddl"),
            "ai_memory_p_r1_ddl_1700000000_deadbeef",
        )
        # Template kind refuses slot/ddl/dogfood names.
        for bad_tpl in ("ai_memory_dogfood", "ai_memory_slot_0", "ai_memory_p_r1_ddl_1700000000_deadbeef"):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.validate_managed_db_name(bad_tpl, "template", kind="template")
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)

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

    def test_build_libpq_env_strips_all_steering_vars(self) -> None:
        params = boot.parse_pg_url(SAMPLE_URL)
        env = boot.build_libpq_env(
            params,
            "ai_memory_slot_2",
            base_env={
                "PATH": "/usr/bin",
                "PGOPTIONS": "-c search_path=bad",
                "PGHOSTADDR": "192.0.2.1",
                "PGSERVICE": "prod",
                "PGSERVICEFILE": "/etc/pg_service.conf",
                "PGPASSFILE": "/etc/pgpass",
            },
        )
        self.assertEqual(env["PGHOST"], "127.0.0.1")
        self.assertEqual(env["PGPORT"], "5445")
        self.assertEqual(env["PGUSER"], "ai_memory")
        self.assertEqual(env["PGPASSWORD"], TEST_CRED_MARKER)
        self.assertEqual(env["PGDATABASE"], "ai_memory_slot_2")
        self.assertEqual(env["PGSSLMODE"], "verify-full")
        self.assertEqual(env["PGSSLROOTCERT"], "/etc/ca.crt")
        for stripped in ("PGOPTIONS", "PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGPASSFILE"):
            self.assertNotIn(stripped, env)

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

    def test_redact_text_strips_authority_empty_user_and_query_credentials(self) -> None:
        msg = f"connect failed to {SAMPLE_URL}"
        redacted = boot.redact_text(msg)
        self.assertNotIn(TEST_CRED_MARKER, redacted)
        self.assertIn("://<redacted>@127.0.0.1:5445/", redacted)

        q_url = f"postgres://ai_memory@127.0.0.1:5445/db?sslmode=verify-full&password={TEST_CRED_MARKER}&pwd=altval"
        q_red = boot.redact_text(q_url)
        self.assertNotIn(TEST_CRED_MARKER, q_red)
        self.assertNotIn("altval", q_red)
        self.assertIn("&password=<redacted>&pwd=<redacted>", q_red)

        empty_u = f"postgres://:{TEST_CRED_MARKER}@127.0.0.1:5445/db"
        self.assertNotIn(TEST_CRED_MARKER, boot.redact_text(empty_u))
        self.assertNotIn(TEST_CRED_MARKER, slot_exec.redact_text(empty_u))
        self.assertNotIn(TEST_CRED_MARKER, slot_exec.redact_text(q_url))

    def test_load_url_refuses_symlink_url_file(self) -> None:
        real_f = self.root / "real_url.txt"
        real_f.write_text(SAMPLE_URL + "\n", encoding="utf-8")
        os.chmod(real_f, 0o600)
        link_f = self.root / "link_url.txt"
        link_f.symlink_to(real_f)
        with self.assertRaises(boot.BootstrapError) as ctx:
            boot.load_url(link_f, env={})
        self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)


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
                    "--env-file",
                    str(gh_env),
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

    def test_teardown_refuses_non_template_db_and_invalid_env_slots(self) -> None:
        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run") as run_mock,
        ):
            rc = boot.main(["teardown", "--run-id", "r1", "--slots", "1", "--template", "ai_memory_dogfood", "--force"])
        self.assertEqual(rc, boot.EXIT_USAGE)
        run_mock.assert_not_called()

        with (
            mock.patch.dict(
                os.environ,
                {boot.ENV_POSTGRES_URL: SAMPLE_URL, boot.ENV_POOL_SLOTS: "not_an_int"},
                clear=False,
            ),
            mock.patch.object(subprocess, "run") as run_mock,
        ):
            rc = boot.main(["teardown", "--run-id", "r1"])
        self.assertEqual(rc, boot.EXIT_USAGE)
        run_mock.assert_not_called()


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

    def test_slot_exec_preserves_raw_non_utf8_bytes_unmangled(self) -> None:
        script = "import sys; sys.stdout.buffer.write(b'raw bytes \\xff\\xfe\\n::error::literal\\n')"
        proc = subprocess.run(
            [sys.executable, "-I", str(REPO / "scripts" / "ci" / "pg_pool_slot_exec.py"), "--", sys.executable, "-c", script],
            env={k: v for k, v in os.environ.items() if k != boot.ENV_POOL_PREFIX},
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"raw bytes \xff\xfe\n::error::literal\n")

    def test_serial_base_strips_pool_env_and_keeps_base_url(self) -> None:
        env = dict(os.environ)
        env.update(
            {
                boot.ENV_POSTGRES_URL: SAMPLE_URL,
                boot.ENV_POOL_PREFIX: "ai_memory",
                boot.ENV_POOL_SLOTS: "6",
                boot.ENV_POOL_TEMPLATE: "ai_memory_tpl_r1",
                boot.ENV_POOL_RUN_ID: "r1",
                slot_exec.ENV_PRE_RESET: "1",
                slot_exec.ENV_NEXTEST_GROUP_SLOT: "0",
            }
        )
        script = (
            "import json, os; print(json.dumps({"
            "'url': os.environ.get('AI_MEMORY_TEST_POSTGRES_URL'),"
            "'prefix': os.environ.get('AI_MEMORY_PG_POOL_PREFIX'),"
            "'slots': os.environ.get('AI_MEMORY_PG_POOL_SLOTS'),"
            "'tpl': os.environ.get('AI_MEMORY_PG_POOL_TEMPLATE'),"
            "'run_id': os.environ.get('AI_MEMORY_PG_POOL_RUN_ID'),"
            "'pre': os.environ.get('AI_MEMORY_PG_POOL_PRE_RESET')"
            "}))"
        )
        proc = subprocess.run(
            [sys.executable, "-I", str(REPO / "scripts" / "ci" / "pg_pool_slot_exec.py"), "--serial-base", "--", sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        import json as _json
        payload = _json.loads(proc.stdout)
        self.assertEqual(payload["url"], SAMPLE_URL)
        self.assertIsNone(payload["prefix"])
        self.assertIsNone(payload["slots"])
        self.assertIsNone(payload["tpl"])
        self.assertIsNone(payload["run_id"])
        self.assertIsNone(payload["pre"])

    def test_serial_base_and_reset_are_mutually_exclusive(self) -> None:
        rc = slot_exec.main(["--reset", "--serial-base", "--", "true"])
        self.assertEqual(rc, slot_exec.EXIT_USAGE)


SPEC_STEP = importlib.util.spec_from_file_location(
    "pg_isolate_serial_step_for_pool_test", REPO / "scripts" / "ci" / "pg_isolate_serial_step.py"
)
assert SPEC_STEP is not None and SPEC_STEP.loader is not None
serial_step = importlib.util.module_from_spec(SPEC_STEP)
sys.modules["pg_isolate_serial_step_for_pool_test"] = serial_step
SPEC_STEP.loader.exec_module(serial_step)


class SerialStepPgPoolSplitTests(unittest.TestCase):
    def test_run_pg_pool_uses_static_residual_not_legacy_iso_residual(self) -> None:
        recorded: list[tuple[list[str], dict[str, str]]] = []

        class FakeHost:
            def now(self) -> float:
                return 100.0

            def run(self, argv: list[str], env: dict[str, str]) -> int:
                recorded.append((list(argv), dict(env)))
                return 0

        scratch_base = Path(os.environ.get("TMPDIR") or (REPO / ".local-runs" / "tmp"))
        scratch_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch_base) as td:
            temp = Path(td)
            targets = ["it_pg_pool_core", "it_pg_pool_protocol", "it_pg_residual"]
            # Legacy iso_residual.txt erroneously flagged all 3 via PORT_RE; _run_pg_pool must
            # still pool it_pg_pool_* and serialize only static pg_isolate_serial_residual.txt.
            legacy_residual = set(targets)
            selection = [part for name in targets for part in ("--test", name)]
            env = {
                "AI_MEMORY_TEST_PG_ISOLATE": "1",
                "AI_MEMORY_PG_POOL_PREFIX": "ai_memory_p_r9",
                "AI_MEMORY_PG_POOL_SLOTS": "10",
            }
            rc = serial_step._run_pg_pool(
                FakeHost(), env, temp, targets, legacy_residual, selection, ["timeout", "--signal=TERM", "--kill-after=60", "3600"]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(len(recorded), 3)  # prebuild + ci-pg-pool + residual
            pool_argv, pool_env = recorded[1]
            res_argv, res_env = recorded[2]
            self.assertIn("ci-pg-pool", pool_argv)
            self.assertIn("it_pg_pool_core", pool_argv)
            self.assertIn("it_pg_pool_protocol", pool_argv)
            self.assertNotIn("it_pg_residual", pool_argv)
            self.assertEqual(pool_env["AI_MEMORY_PG_POOL_PREFIX"], "ai_memory_p_r9")
            self.assertIn("--test-threads", res_argv)
            self.assertIn("it_pg_residual", res_argv)
            self.assertNotIn("it_pg_pool_core", res_argv)
            self.assertNotIn("AI_MEMORY_PG_POOL_PREFIX", res_env)
            ledger = (temp / serial_step.PG_POOL_LEDGER_FILE).read_text(encoding="utf-8")
            self.assertIn("binary it_pg_pool_core mode=pg-pool", ledger)
            self.assertIn("binary it_pg_residual mode=residual", ledger)
            self.assertIn("complete binaries=3", ledger)


if __name__ == "__main__":
    unittest.main()
