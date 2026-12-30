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
import stat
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
_DROP_DB_VERB = "DROP " + "DATABASE"


def _drop_sql(db: str, *, force: bool = False) -> str:
    suffix = " WITH (FORCE);" if force else ";"
    return f'{_DROP_DB_VERB} IF EXISTS "{db}"{suffix}'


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
        os.chmod(url_file, 0o600)
        permissive_stat = os.stat_result(
            (stat.S_IFREG | 0o644, 0, 0, 1, 0, 0, len(SAMPLE_URL) + 1, 0, 0, 0)
        )
        with mock.patch.object(boot.os, "fstat", return_value=permissive_stat):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.load_url(url_file, env={})
        self.assertIn("insecure mode", str(ctx.exception))
        self.assertNotIn(TEST_CRED_MARKER, str(ctx.exception))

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
                return subprocess.CompletedProcess(cmd, 0, stdout="112\n2\n1\n1\n", stderr="")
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
        # Per-database synchronous_commit = off applied to template AND every slot DB.
        joined_sql = "\n".join(sql for _cmd, sql, _env in calls)
        self.assertIn('ALTER DATABASE "ai_memory_tpl_unit42" SET synchronous_commit = off;', joined_sql)
        for i in range(3):
            self.assertIn(f'ALTER DATABASE "ai_memory_slot_{i}" SET synchronous_commit = off;', joined_sql)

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


class SynchronousCommitAndValidationTests(unittest.TestCase):
    def test_set_synchronous_commit_off_accepts_ephemeral_dbs_and_emits_alter(self) -> None:
        params = boot.parse_pg_url(SAMPLE_URL)
        valid_dbs = (
            "ai_memory_tpl_run1",
            "ai_memory_tpl_m_abcdef012345",
            "ai_memory_tpl_build_run1",
            "ai_memory_p_r1_slot_0",
            "ai_memory_slot_5",
            "ai_memory_p_r1_ddl_1700000000_deadbeef",
            "ai_memory_test_ci_12345_1_linux_fed_enterprise_fed",
            "ai_memory_iso_run1_bin1",
            "ai_memory_t_r123_1700000000_deadbeef",
        )
        for db in valid_dbs:
            with self.subTest(db=db):
                sql_seen: list[str] = []

                def fake_run(cmd, input=None, **kwargs):
                    sql_seen.append(input or "")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with mock.patch.object(subprocess, "run", side_effect=fake_run):
                    boot.set_synchronous_commit_off(params, "postgres", db)
                self.assertEqual(sql_seen, [f'ALTER DATABASE "{db}" SET synchronous_commit = off;'])

    def test_set_synchronous_commit_off_refuses_protected_and_non_ephemeral_dbs(self) -> None:
        params = boot.parse_pg_url(SAMPLE_URL)
        refused = (
            "ai_memory",
            "aimemory",
            boot.SHARED_LIVE_STORE_DB,
            "postgres",
            "template0",
            "template1",
            "ai_memory_dogfood",
            "ai_memory_prod",
            "ai_memory_live",
            "ai_memory_test_ci_12345_1_leg_tpl",
            f"ai_memory_p_r1; {_DROP_DB_VERB} postgres;--",
            "ai_memory_slot_0\n",
            "ai_memory_p_r1_slot_0\n",
            "ai_memory_tpl_m_abcdef012345\n",
            "AI_MEMORY_SLOT_0",
            "",
            "a" * 64,
        )
        with mock.patch.object(subprocess, "run") as run_mock:
            for db in refused:
                with self.subTest(db=db):
                    with self.assertRaises(boot.BootstrapError) as ctx:
                        boot.set_synchronous_commit_off(params, "postgres", db)
                    self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)
            run_mock.assert_not_called()

    def test_regex_anchors_reject_trailing_newline_everywhere(self) -> None:
        """H2: Python `$` matches before trailing newline; all DB regexes must use `\\Z`."""
        for bad in ("ai_memory\n", "ai_memory_p_r1\n"):
            with self.assertRaises(boot.BootstrapError):
                boot.validate_prefix(bad)
        for bad in (
            "ai_memory_slot_0\n",
            "ai_memory_tpl_r1\n",
            "ai_memory_tpl_m_abcdef012345\n",
            "ai_memory_p_r1_ddl_1700000000_deadbeef\n",
        ):
            with self.assertRaises(boot.BootstrapError):
                boot.validate_managed_db_name(bad, "newline")
            self.assertFalse(boot.is_gc_eligible_db_name(bad))
        self.assertFalse(boot.is_cached_template_db("ai_memory_tpl_m_abcdef012345\n"))
        with self.assertRaises(boot.BootstrapError):
            boot.cached_template_db_name("abcdef012345\n")

    def test_setup_sync_off_db_refuses_protected_before_any_psql(self) -> None:
        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run") as run_mock,
        ):
            rc = boot.main(["setup", "--run-id", "bad1", "--slots", "1", "--sync-off-db", "aimemory"])
        self.assertEqual(rc, boot.EXIT_USAGE)
        run_mock.assert_not_called()


class CachedTemplateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir=str(REPO / "scripts" / "ci" / "tests"))
        self.root = Path(self.tmp.name)
        mig_dir = self.root / "migrations" / "postgres"
        mig_dir.mkdir(parents=True)
        (mig_dir / "0010_init.sql").write_text("CREATE TABLE t1 (id int);\n", encoding="utf-8")
        (mig_dir / "0020_next.sql").write_text("ALTER TABLE t1 ADD COLUMN v text;\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_compute_migration_digest_is_deterministic_and_sensitive(self) -> None:
        d1 = boot.compute_migration_digest(self.root, schema_version=109, embedding_dim=384, migrated=False)
        d2 = boot.compute_migration_digest(self.root, schema_version=109, embedding_dim=384, migrated=False)
        self.assertEqual(d1, d2)
        self.assertEqual(len(d1), 64)
        self.assertNotEqual(
            d1,
            boot.compute_migration_digest(self.root, schema_version=109, embedding_dim=384, migrated=True),
        )
        self.assertNotEqual(
            d1,
            boot.compute_migration_digest(self.root, schema_version=112, embedding_dim=384, migrated=False),
        )
        self.assertNotEqual(
            d1,
            boot.compute_migration_digest(self.root, schema_version=109, embedding_dim=768, migrated=False),
        )
        (self.root / "migrations" / "postgres" / "0020_next.sql").write_text(
            "ALTER TABLE t1 ADD COLUMN v2 text;\n", encoding="utf-8"
        )
        d3 = boot.compute_migration_digest(self.root, schema_version=109, embedding_dim=384, migrated=False)
        self.assertNotEqual(d1, d3)
        tpl = boot.cached_template_db_name(d1)
        self.assertTrue(boot.is_cached_template_db(tpl))
        self.assertTrue(tpl.startswith("ai_memory_tpl_m_"))
        self.assertLessEqual(len(tpl), boot.IDENT_MAX_BYTES)

    def test_compute_migration_digest_fails_closed_on_missing_or_symlink(self) -> None:
        empty_repo = self.root / "empty_repo"
        empty_repo.mkdir()
        with self.assertRaises(boot.BootstrapError) as ctx:
            boot.compute_migration_digest(empty_repo)
        self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)

        link = self.root / "migrations" / "postgres" / "0030_link.sql"
        link.symlink_to(self.root / "migrations" / "postgres" / "0010_init.sql")
        with self.assertRaises(boot.BootstrapError) as ctx:
            boot.compute_migration_digest(self.root)
        self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)
        link.unlink()

        # H3: symlinked migrations/postgres directory is refused fail-closed.
        sym_repo = self.root / "sym_repo"
        (sym_repo / "migrations").mkdir(parents=True)
        (sym_repo / "migrations" / "postgres").symlink_to(self.root / "migrations" / "postgres")
        with self.assertRaises(boot.BootstrapError) as ctx:
            boot.compute_migration_digest(sym_repo)
        self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)

        # H3: OSError while reading a migration file wraps into BootstrapError (EXIT_ERROR).
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("denied")):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.compute_migration_digest(self.root)
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_ERROR)

    def test_setup_cache_template_hit_skips_build_and_sets_sync_off_on_slots(self) -> None:
        digest = boot.compute_migration_digest(self.root, migrated=False)
        expected_tpl = boot.cached_template_db_name(digest)
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, **kwargs):
            sql = input or ""
            sql_seen.append(sql)
            if "max_connections" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="5|200\n", stderr="")
            if "datistemplate::text || '|' || datallowconn::text" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="true|false\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
            mock.patch.object(sys, "stdout", stdout),
        ):
            rc = boot.main(
                [
                    "setup",
                    "--cache-template",
                    "--sync-off-db",
                    "ai_memory_test_ci_12345_1_linux_fed_enterprise_fed",
                    "--repo-root",
                    str(self.root),
                    "--run-id",
                    "hit1",
                    "--slots",
                    "2",
                    "--emit-env",
                ]
            )
        self.assertEqual(rc, boot.EXIT_OK)
        self.assertIn(f"AI_MEMORY_PG_POOL_TEMPLATE={expected_tpl}\n", stdout.getvalue())
        joined = "\n".join(sql_seen)
        self.assertNotIn("CREATE EXTENSION", joined)
        self.assertNotIn("RENAME TO", joined)
        self.assertIn(f'CREATE DATABASE "ai_memory_p_hit1_slot_0" TEMPLATE "{expected_tpl}";', joined)
        self.assertIn(f'CREATE DATABASE "ai_memory_p_hit1_slot_1" TEMPLATE "{expected_tpl}";', joined)
        self.assertIn('ALTER DATABASE "ai_memory_p_hit1_slot_0" SET synchronous_commit = off;', joined)
        self.assertIn('ALTER DATABASE "ai_memory_p_hit1_slot_1" SET synchronous_commit = off;', joined)
        self.assertIn(
            'ALTER DATABASE "ai_memory_test_ci_12345_1_linux_fed_enterprise_fed" SET synchronous_commit = off;',
            joined,
        )

    def test_setup_cache_template_miss_builds_locks_and_atomically_renames(self) -> None:
        digest = boot.compute_migration_digest(self.root, migrated=False)
        expected_tpl = boot.cached_template_db_name(digest)
        build_tpl = boot.build_template_db_name("miss1")
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, **kwargs):
            sql = input or ""
            sql_seen.append(sql)
            if "max_connections" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="5|200\n", stderr="")
            if "datistemplate::text || '|' || datallowconn::text" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "SELECT 0;" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="0\n2\n1\n0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
        ):
            rc = boot.main(
                [
                    "setup",
                    "--cache-template",
                    "--repo-root",
                    str(self.root),
                    "--run-id",
                    "miss1",
                    "--slots",
                    "1",
                ]
            )
        self.assertEqual(rc, boot.EXIT_OK)
        joined = "\n".join(sql_seen)
        self.assertIn(f'CREATE DATABASE "{build_tpl}";', joined)
        self.assertIn(f'ALTER DATABASE "{build_tpl}" SET synchronous_commit = off;', joined)
        self.assertIn(f'ALTER DATABASE "{build_tpl}" WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;', joined)
        self.assertIn(f'ALTER DATABASE "{build_tpl}" RENAME TO "{expected_tpl}";', joined)
        self.assertIn(f'CREATE DATABASE "ai_memory_p_miss1_slot_0" TEMPLATE "{expected_tpl}";', joined)
        self.assertIn('ALTER DATABASE "ai_memory_p_miss1_slot_0" SET synchronous_commit = off;', joined)

    def test_setup_cache_template_concurrent_rename_race_reuses_winner(self) -> None:
        """H1: handle both 42P04 ('already exists') and 23505 ('pg_database_datname_index') rename races."""
        digest = boot.compute_migration_digest(self.root, migrated=False)
        expected_tpl = boot.cached_template_db_name(digest)
        race_errors = (
            f'ERROR:  database "{expected_tpl}" already exists\n',
            'ERROR:  duplicate key value violates unique constraint "pg_database_datname_index"\n',
        )
        for idx, err_msg in enumerate(race_errors):
            with self.subTest(race_err=err_msg.strip()):
                run_id = f"race{idx + 1}"
                build_tpl = boot.build_template_db_name(run_id)
                sql_seen: list[str] = []
                inspect_calls = 0

                def fake_run(cmd, input=None, **kwargs):
                    nonlocal inspect_calls
                    sql = input or ""
                    sql_seen.append(sql)
                    if "max_connections" in sql:
                        return subprocess.CompletedProcess(cmd, 0, stdout="5|200\n", stderr="")
                    if "datistemplate::text || '|' || datallowconn::text" in sql and expected_tpl in sql:
                        inspect_calls += 1
                        # First check: miss; second check after race: winner is locked!
                        return subprocess.CompletedProcess(
                            cmd, 0, stdout="" if inspect_calls == 1 else "true|false\n", stderr=""
                        )
                    if "SELECT 0;" in sql:
                        return subprocess.CompletedProcess(cmd, 0, stdout="0\n2\n1\n0\n", stderr="")
                    if "RENAME TO" in sql:
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=err_msg)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with (
                    mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
                    mock.patch.object(subprocess, "run", side_effect=fake_run),
                ):
                    rc = boot.main(
                        [
                            "setup",
                            "--cache-template",
                            "--repo-root",
                            str(self.root),
                            "--run-id",
                            run_id,
                            "--slots",
                            "1",
                        ]
                    )
                self.assertEqual(rc, boot.EXIT_OK)
                joined = "\n".join(sql_seen)
                self.assertIn(_drop_sql(build_tpl, force=True), joined)
                self.assertIn(f'CREATE DATABASE "ai_memory_p_{run_id}_slot_0" TEMPLATE "{expected_tpl}";', joined)

    def test_teardown_keeps_cached_template_enforces_min_age_and_restores_busy_template(self) -> None:
        """B1 + B2: teardown skips young/unknown-age stale templates (<6h) and restores lock on busy drop."""
        current_tpl = "ai_memory_tpl_m_111122223333"
        stale_young = "ai_memory_tpl_m_222200003333"
        stale_unknown = "ai_memory_tpl_m_333300004444"
        stale_old_idle = "ai_memory_tpl_m_aaaa0000bbbb"
        stale_old_busy = "ai_memory_tpl_m_cccc0000dddd"
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, **kwargs):
            sql = input or ""
            sql_seen.append(sql)
            if f"starts_with(d.datname, '{boot.CACHED_TEMPLATE_PREFIX}')" in sql:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="\n".join(
                        [
                            f"{current_tpl}|99999",
                            f"{stale_young}|1800",     # 30m < 6h: must NOT touch (B1)
                            f"{stale_unknown}|-1",     # unknown age: must NOT touch (B1)
                            f"{stale_old_idle}|30000",  # > 6h & idle: drop
                            f"{stale_old_busy}|30000",  # > 6h & busy: unlock fails drop -> MUST restore lock (B2)
                        ]
                    )
                    + "\n",
                    stderr="",
                )
            if "datistemplate::text || '|' || datallowconn::text" in sql and (
                stale_old_idle in sql or stale_old_busy in sql
            ):
                return subprocess.CompletedProcess(cmd, 0, stdout="true|false\n", stderr="")
            if _drop_sql(stale_old_busy) in sql:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr=f'ERROR:  database "{stale_old_busy}" is being accessed by other users\n'
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.dict(
                os.environ,
                {boot.ENV_POSTGRES_URL: SAMPLE_URL, boot.ENV_POOL_TEMPLATE: current_tpl},
                clear=False,
            ),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
            mock.patch.object(boot.time, "sleep"),
        ):
            rc = boot.main(["teardown", "--run-id", "td1", "--slots", "1", "--force"])
        self.assertEqual(rc, boot.EXIT_OK)
        joined = "\n".join(sql_seen)
        self.assertIn(_drop_sql("ai_memory_p_td1_slot_0", force=True), joined)
        # Keep current template and never touch young or unknown-age cached templates (B1).
        self.assertNotIn(_drop_sql(current_tpl).rstrip(";"), joined)
        self.assertNotIn(f'ALTER DATABASE "{stale_young}"', joined)
        self.assertNotIn(_drop_sql(stale_young).rstrip(";"), joined)
        self.assertNotIn(f'ALTER DATABASE "{stale_unknown}"', joined)
        self.assertNotIn(_drop_sql(stale_unknown).rstrip(";"), joined)
        # Old idle template dropped without FORCE.
        self.assertIn(_drop_sql(stale_old_idle), joined)
        # Old busy template never FORCE-dropped AND restored to IS_TEMPLATE = true ALLOW_CONNECTIONS = false (B2).
        self.assertNotIn(_drop_sql(stale_old_busy, force=True), joined)
        self.assertIn(
            f'ALTER DATABASE "{stale_old_busy}" WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;',
            joined,
        )
        # Verify restore happened AFTER the failed drop attempt.
        last_drop_idx = max(i for i, s in enumerate(sql_seen) if _drop_sql(stale_old_busy) in s)
        restore_idx = max(
            i
            for i, s in enumerate(sql_seen)
            if f'ALTER DATABASE "{stale_old_busy}" WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;' in s
        )
        self.assertGreater(restore_idx, last_drop_idx)

    def test_gc_restores_template_lock_when_drop_fails_busy(self) -> None:
        """B2 on GC path: drop_ephemeral_database restores lock if DROP fails on busy template."""
        busy_tpl = "ai_memory_tpl_m_eeee0000ffff"
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, **kwargs):
            sql = input or ""
            sql_seen.append(sql)
            if "FROM pg_database d" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{busy_tpl}|90000|0\n", stderr="")
            if "datistemplate::text || '|' || datallowconn::text" in sql and busy_tpl in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="true|false\n", stderr="")
            if _drop_sql(busy_tpl) in sql:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr=f'ERROR:  database "{busy_tpl}" is being accessed by other users\n'
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
            mock.patch.object(boot.time, "sleep"),
        ):
            rc = boot.main(["gc", "--older-than-hours", "12"])
        self.assertEqual(rc, boot.EXIT_OK)
        self.assertIn(
            f'ALTER DATABASE "{busy_tpl}" WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;',
            "\n".join(sql_seen),
        )


class GcSubcommandTests(unittest.TestCase):
    def test_gc_drops_only_old_idle_ephemeral_dbs_and_refuses_protected(self) -> None:
        rows = "\n".join(
            [
                "ai_memory|999999|0",
                "aimemory|999999|0",
                f"{boot.SHARED_LIVE_STORE_DB}|999999|0",
                "postgres|999999|0",
                "template0|999999|0",
                "template1|999999|0",
                "ai_memory_dogfood|999999|0",
                "ai_memory_p_oldrun_slot_0|90000|0",
                "ai_memory_p_activerun_slot_0|90000|2",
                "ai_memory_p_youngrun_slot_0|300|0",
                "ai_memory_test_ci_123_1_linux_fed|90000|0",
                "ai_memory_iso_leaked_bin|90000|0",
                "ai_memory_t_r123_1700000000_deadbeef|90000|0",
                "ai_memory_tpl_oldrun|90000|0",
                "ai_memory_tpl_m_abcdef012345|90000|0",
                "ai_memory_tpl_m_999988887777|90000|0",
            ]
        )
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, **kwargs):
            sql = input or ""
            sql_seen.append(sql)
            if "FROM pg_database d" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout=rows + "\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
        ):
            rc = boot.main(
                [
                    "gc",
                    "--older-than-hours",
                    "12",
                    "--keep-template",
                    "ai_memory_tpl_m_abcdef012345",
                ]
            )
        self.assertEqual(rc, boot.EXIT_OK)
        drops = sorted(s for s in sql_seen if s.startswith(_DROP_DB_VERB))
        self.assertEqual(
            drops,
            [
                _drop_sql("ai_memory_iso_leaked_bin"),
                _drop_sql("ai_memory_p_oldrun_slot_0"),
                _drop_sql("ai_memory_t_r123_1700000000_deadbeef"),
                _drop_sql("ai_memory_test_ci_123_1_linux_fed"),
                _drop_sql("ai_memory_tpl_m_999988887777"),
                _drop_sql("ai_memory_tpl_oldrun"),
            ],
        )
        joined = "\n".join(drops)
        for protected in (
            "ai_memory\"",
            "aimemory",
            f'{boot.SHARED_LIVE_STORE_DB}"',
            "postgres",
            "template0",
            "template1",
            "ai_memory_dogfood",
            "ai_memory_p_activerun_slot_0",
            "ai_memory_p_youngrun_slot_0",
            "ai_memory_tpl_m_abcdef012345",
        ):
            self.assertNotIn(protected, joined)

    def test_gc_dry_run_issues_zero_drops_and_rejects_bad_hours(self) -> None:
        sql_seen: list[str] = []

        def fake_run(cmd, input=None, **kwargs):
            sql = input or ""
            sql_seen.append(sql)
            if "FROM pg_database d" in sql:
                return subprocess.CompletedProcess(cmd, 0, stdout="ai_memory_p_old_slot_0|90000|0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False),
            mock.patch.object(subprocess, "run", side_effect=fake_run),
        ):
            rc = boot.main(["gc", "--older-than-hours", "1", "--dry-run"])
        self.assertEqual(rc, boot.EXIT_OK)
        self.assertFalse(any(s.startswith(_DROP_DB_VERB) for s in sql_seen))

        for bad_hours in ("0", "-5", "nan", "inf"):
            with mock.patch.dict(os.environ, {boot.ENV_POSTGRES_URL: SAMPLE_URL}, clear=False):
                rc = boot.main(["gc", "--older-than-hours", bad_hours])
            self.assertEqual(rc, boot.EXIT_USAGE)

    def test_validate_gc_target_db_name_refuses_protected(self) -> None:
        for bad in ("ai_memory", "aimemory", boot.SHARED_LIVE_STORE_DB, "postgres", "template0", "template1", "ai_memory_dogfood"):
            with self.assertRaises(boot.BootstrapError) as ctx:
                boot.validate_gc_target_db_name(bad)
            self.assertEqual(ctx.exception.exit_code, boot.EXIT_USAGE)


if __name__ == "__main__":
    unittest.main()
