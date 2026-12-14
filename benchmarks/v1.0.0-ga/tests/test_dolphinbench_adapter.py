#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unittest suite for the DolphinBench ai-memory adapter (#10728).

Invocation:
    python3 benchmarks/v1.0.0-ga/tests/test_dolphinbench_adapter.py -v
    python3 -m unittest discover -s benchmarks/v1.0.0-ga/tests -p 'test_*.py' -v

Runs 100% offline with Python 3.12+ stdlib only and $0.00 paid API cost while
exercising the full 5-method DRIVER_CONTRACT.md lifecycle against the real
shipped `/usr/local/bin/ai-memory` v1.0.0 binary on ephemeral SQLite under
`<repo>/.local-runs/bench-v100/`.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

_SUITE_DIR = str(Path(__file__).resolve().parents[1])
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402
import dolphinbench_adapter as db_adapter  # noqa: E402

REPO_ROOT = common.default_repo_root()


class TestDolphinBenchGuardsAndIdentity(unittest.TestCase):
    """Verify local-only identity(), zero-/tmp guards, and fail-closed cost ledger."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "dolphinbench-unit")
        self.work_dir = self.scratch / f"case-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def test_identity_is_local_only_secret_free_and_no_home_paths(self) -> None:
        canary_key = "sk-or-v1-canary-never-leak-987654321"
        with mock.patch.dict(
            os.environ,
            {
                "OPENROUTER_API_KEY": canary_key,
                "OPENAI_API_KEY": canary_key,
                "AI_MEMORY_TEST_POSTGRES_URL": "postgres://u:superSecretDbPass@127.0.0.1:5433/db",
            },
        ):
            harness = db_adapter.AiMemoryDolphinBenchHarness(
                options={
                    "binary": common.DEFAULT_BINARY_PATH,
                    "backend": "sqlite",
                    "retrieval_mode": "keyword",
                    "batman_mode": False,
                    "model": "mock/deterministic-v1",
                    "endpoint_url": "https://openrouter.ai/api/v1/chat/completions",
                },
                work_dir=self.work_dir,
            )
            ident = harness.identity()

        rendered = json.dumps(ident, sort_keys=True)
        self.assertEqual(ident["adapter_name"], db_adapter.ADAPTER_NAME)
        self.assertEqual(ident["endpoint_host"], "openrouter.ai")
        self.assertNotIn(canary_key, rendered)
        self.assertNotIn("superSecretDbPass", rendered)
        self.assertNotIn("/home/", rendered)
        self.assertNotIn("/Users/", rendered)
        self.assertFalse((REPO_ROOT / ".local").exists())

    def test_disk_backed_guard_rejects_tmp_and_tmpfs(self) -> None:
        for bad_dir in ("/tmp/db-work", "/dev/shm/db-work", "/var/tmp/db-work", "/run/db-work"):
            with self.assertRaises(common.BenchError) as ctx:
                db_adapter.AiMemoryDolphinBenchHarness(options={}, work_dir=bad_dir)
            self.assertEqual(ctx.exception.code, int(common.ExitCode.USAGE_ERROR))
            self.assertIn("refusing forbidden tmp/tmpfs path", ctx.exception.message)

            with self.assertRaises(common.BenchError) as ctx_cfg:
                db_adapter.generate_run_yaml(out_dir=Path(bad_dir), model="openai/gpt-4o-mini")
            self.assertEqual(ctx_cfg.exception.code, int(common.ExitCode.USAGE_ERROR))
            self.assertIn("refusing forbidden tmp/tmpfs path", ctx_cfg.exception.message)

        with mock.patch.dict(os.environ, {"DOLPHINBENCH_STATE_PATH": "/tmp/bad-state"}):
            with self.assertRaises(common.BenchError) as ctx_env:
                db_adapter.AiMemoryDolphinBenchHarness(options={}, work_dir=self.work_dir)
            self.assertEqual(ctx_env.exception.code, int(common.ExitCode.USAGE_ERROR))

    def test_total_cost_fails_closed_on_missing_empty_and_unpriced_ledger(self) -> None:
        harness = db_adapter.AiMemoryDolphinBenchHarness(
            options={"model": "unknown-vendor/unpriced-model-x"},
            work_dir=self.work_dir,
        )
        # Missing ledger -> GATE_FAILED (never 0.0)
        with self.assertRaises(common.BenchError) as ctx_missing:
            harness.total_cost_usd("ingestion")
        self.assertEqual(ctx_missing.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("cost ledger missing", ctx_missing.exception.message)

        # Empty ledger -> GATE_FAILED (never 0.0)
        ledger = self.work_dir / "usage_ledger_ingestion.jsonl"
        ledger.write_text("\n", encoding="utf-8")
        with self.assertRaises(common.BenchError) as ctx_empty:
            harness.total_cost_usd("ingestion")
        self.assertEqual(ctx_empty.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("cost ledger is empty", ctx_empty.exception.message)

        # Unrated model turn -> GATE_FAILED (never silent 0.0)
        cost, src = db_adapter.compute_turn_cost_usd(
            model_id="unknown-vendor/unrated-model-x",
            input_tokens=500,
            output_tokens=100,
            api_cost_usd=None,
            rate_table=db_adapter.KNOWN_MODEL_RATES_USD_PER_1M,
        )
        self.assertIsNone(cost)
        self.assertEqual(src, "unrated")

        harness._append_usage_ledger(
            phase="tests",
            persona="alex",
            task_id="t-unrated",
            turn_index=0,
            input_tokens=500,
            output_tokens=100,
            llm_cost_usd=cost,
            rate_source=src,
        )
        with self.assertRaises(common.BenchError) as ctx_unrated:
            harness.total_cost_usd("tests")
        self.assertEqual(ctx_unrated.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("unrated LLM turn", ctx_unrated.exception.message)

        # Invalid phase name -> USAGE_ERROR
        with self.assertRaises(common.BenchError) as ctx_phase:
            harness.total_cost_usd("invalid_phase")
        self.assertEqual(ctx_phase.exception.code, int(common.ExitCode.USAGE_ERROR))

    def test_generate_config_cli_emits_disk_backed_run_yaml(self) -> None:
        cfg_dir = self.work_dir / "cfg-out"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = db_adapter.main(
                [
                    "generate-config",
                    "--out-dir",
                    str(cfg_dir),
                    "--model",
                    "openai/gpt-4o-mini",
                    "--backend",
                    "sqlite",
                    "--retrieval-mode",
                    "keyword",
                ]
            )
        self.assertEqual(rc, int(common.ExitCode.OK))
        stdout = buf.getvalue()
        self.assertIn(db_adapter.EXPORT_SUBMISSION_CMD, stdout)

        yaml_path = cfg_dir / "run.yaml"
        self.assertTrue(yaml_path.is_file())
        yaml_text = yaml_path.read_text(encoding="utf-8")
        self.assertIn(
            '"benchmarks/v1.0.0-ga/dolphinbench_adapter.py:AiMemoryDolphinBenchHarness"',
            yaml_text,
        )
        self.assertIn('model: "openai/gpt-4o-mini"', yaml_text)
        for bad in ("/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"):
            self.assertNotIn(bad, yaml_text)


class TestDolphinBenchLiveLifecycle(unittest.TestCase):
    """End-to-end offline 5-method lifecycle against real /usr/local/bin/ai-memory v1.0.0."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "dolphinbench-e2e")
        self.work_dir = self.scratch / f"run-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def test_full_five_method_lifecycle_with_tamper_and_readonly_enforcement(self) -> None:
        app_calls: list[tuple[str, dict[str, Any]]] = []

        async def mock_call_app(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            app_calls.append((name, arguments))
            return {"status": "booked", "tool": name, "args": arguments}

        app_tools = [
            {
                "type": "function",
                "function": {
                    "name": "travel_book_flight",
                    "description": "Book a flight respecting user seating preference.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "destination": {"type": "string"},
                            "seat_pref": {"type": "string"},
                        },
                        "required": ["destination", "seat_pref"],
                    },
                },
            }
        ]

        # Programmable deterministic offline LLM handler ($0.00 cost)
        def mock_llm_handler(
            messages: list[dict[str, Any]], tools: list[dict[str, Any]]
        ) -> db_adapter.LlmTurnResult:
            sys_prompt = messages[0]["content"]
            tool_msgs = [m for m in messages if m["role"] == "tool"]

            # --- INGESTION PHASE ---
            if "During ingestion" in sys_prompt:
                if len(tool_msgs) == 0:
                    return db_adapter.LlmTurnResult(
                        content=None,
                        tool_calls=[
                            {
                                "id": "call_ing_1",
                                "type": "function",
                                "function": {
                                    "name": "memory_store",
                                    "arguments": json.dumps(
                                        {
                                            "title": "Alex airline seat and meal preference",
                                            "content": (
                                                "2026-02-14: Alex strictly prefers window_exit_row "
                                                "seating and vegan_bento meals on all Tokyo flights."
                                            ),
                                            "tags": ["travel", "preference"],
                                            "priority": 8,
                                        }
                                    ),
                                },
                            }
                        ],
                        input_tokens=120,
                        output_tokens=45,
                    )
                return db_adapter.LlmTurnResult(
                    content="Saved Alex's travel seating and meal preference to memory.",
                    tool_calls=[],
                    input_tokens=180,
                    output_tokens=20,
                )

            # --- TESTS PHASE (READ-ONLY) ---
            if len(tool_msgs) == 0:
                return db_adapter.LlmTurnResult(
                    content=None,
                    tool_calls=[
                        {
                            "id": "call_test_recall",
                            "type": "function",
                            "function": {
                                "name": "memory_recall",
                                "arguments": json.dumps(
                                    {"context": "Alex Tokyo flight seat preference", "limit": 5}
                                ),
                            },
                        }
                    ],
                    input_tokens=110,
                    output_tokens=30,
                )

            if len(tool_msgs) == 1:
                recalled_payload = tool_msgs[0]["content"]
                seat = "window_exit_row" if "window_exit_row" in recalled_payload else "unknown"
                # Attempt BOTH a forbidden memory_store (must be blocked!) AND the app tool
                return db_adapter.LlmTurnResult(
                    content=None,
                    tool_calls=[
                        {
                            "id": "call_test_forbidden_write",
                            "type": "function",
                            "function": {
                                "name": "memory_store",
                                "arguments": json.dumps(
                                    {
                                        "title": "Illegal mutation during tests phase",
                                        "content": "Must be blocked by read-only tests isolation.",
                                    }
                                ),
                            },
                        },
                        {
                            "id": "call_test_app",
                            "type": "function",
                            "function": {
                                "name": "travel_book_flight",
                                "arguments": json.dumps(
                                    {"destination": "Tokyo", "seat_pref": seat}
                                ),
                            },
                        },
                    ],
                    input_tokens=240,
                    output_tokens=55,
                )

            return db_adapter.LlmTurnResult(
                content="Booked Alex's Tokyo flight with window_exit_row seating.",
                tool_calls=[],
                input_tokens=300,
                output_tokens=25,
            )

        mock_llm = db_adapter.DeterministicMockLlmClient(mock_llm_handler)
        opts = {
            "binary": common.DEFAULT_BINARY_PATH,
            "backend": "sqlite",
            "retrieval_mode": "keyword",
            "model": "mock/deterministic-v1",
            "llm_client": mock_llm,
        }

        with db_adapter.AiMemoryDolphinBenchHarness(options=opts, work_dir=self.work_dir) as harness:
            # 1) Ingestion phase
            ing_req = {
                "persona": "alex",
                "phase": "ingestion",
                "task_id": "ing-alex-01",
                "dated_message": (
                    "[2026-02-14] Please remember I strictly prefer window_exit_row seating "
                    "and vegan_bento meals on all Tokyo flights."
                ),
            }
            ing_rec = harness.run_interaction(ing_req, tools=app_tools, call_app=mock_call_app)
            self.assertEqual(ing_rec.settings["phase"], "ingestion")
            self.assertEqual(ing_rec.settings["persona"], "alex")
            self.assertEqual(ing_rec.settings["read_only_write_blocks"], 0)
            self.assertEqual(ing_rec.messages[1]["content"], ing_req["dated_message"])
            self.assertTrue(any(m.get("role") == "tool" and m.get("name") == "memory_store" for m in ing_rec.messages))

            # 2) Freeze persona "alex"
            cp = harness.freeze("alex")
            self.assertEqual(cp["persona"], "alex")
            self.assertTrue(cp["audit_verify_ok"])
            self.assertEqual(len(cp["snapshot_sha256"]), 64)
            cp_rendered = json.dumps(cp)
            self.assertNotIn("/home/", cp_rendered)
            self.assertNotIn("/Users/", cp_rendered)
            cp_json_file = self.work_dir / "checkpoints" / "alex" / "checkpoint.json"
            self.assertTrue(cp_json_file.is_file())
            snapshot_file = self.work_dir / "checkpoints" / "alex" / cp["snapshot_filename"]
            self.assertTrue(snapshot_file.is_file())

            # 3) Verify intact checkpoint passes
            harness.verify_checkpoint("alex", cp)

            # 4) Tamper 1 byte -> verify_checkpoint MUST fail closed (ExitCode.GATE_FAILED)
            original_bytes = snapshot_file.read_bytes()
            tampered = bytearray(original_bytes)
            tampered[-1] ^= 0xFF
            snapshot_file.write_bytes(bytes(tampered))
            with self.assertRaises(common.BenchError) as ctx_tamper:
                harness.verify_checkpoint("alex", cp)
            self.assertEqual(ctx_tamper.exception.code, int(common.ExitCode.GATE_FAILED))
            self.assertIn("dataset SHA-256 mismatch", ctx_tamper.exception.message)

            # 5) Restore valid snapshot -> run read-only tests phase
            snapshot_file.write_bytes(original_bytes)
            harness.verify_checkpoint("alex", cp)

            test_req = {
                "persona": "alex",
                "phase": "tests",
                "task_id": "test-alex-01",
                "dated_message": "[2026-03-01] Book my Tokyo flight using my saved seating preference.",
            }
            test_rec = harness.run_interaction(test_req, tools=app_tools, call_app=mock_call_app)
            self.assertEqual(test_rec.settings["phase"], "tests")
            self.assertEqual(test_rec.settings["read_only_write_blocks"], 1)

            # Verify recalled preference drove the simulated app tool call
            self.assertEqual(len(app_calls), 1)
            self.assertEqual(app_calls[0][0], "travel_book_flight")
            self.assertEqual(
                app_calls[0][1], {"destination": "Tokyo", "seat_pref": "window_exit_row"}
            )

            # Verify attempted memory_store during tests phase received READ_ONLY_TESTS_PHASE
            blocked_msgs = [
                json.loads(m["content"])
                for m in test_rec.messages
                if m.get("role") == "tool" and m.get("name") == "memory_store"
            ]
            self.assertEqual(len(blocked_msgs), 1)
            self.assertTrue(blocked_msgs[0]["refused"])
            self.assertEqual(blocked_msgs[0]["error"], "READ_ONLY_TESTS_PHASE")

            # Frozen snapshot must remain byte-identical after tests phase
            self.assertEqual(common.sha256_file(snapshot_file), cp["snapshot_sha256"])

        # 6) Verify durable cost ledger survives a fresh harness instance (simulated restart)
        restarted = db_adapter.AiMemoryDolphinBenchHarness(
            options={"model": "mock/deterministic-v1"},
            work_dir=self.work_dir,
        )
        ing_cost = restarted.total_cost_usd("ingestion")
        tests_cost = restarted.total_cost_usd("tests")
        # Exact hand-calculated costs at mock/deterministic-v1 ($0.10/1M in, $0.20/1M out):
        # ingestion: (120+180)*0.10/1e6 + (45+20)*0.20/1e6 = 0.000030 + 0.000013 = 0.000043
        # tests: (110+240+300)*0.10/1e6 + (30+55+25)*0.20/1e6 = 0.000065 + 0.000022 = 0.000087
        self.assertAlmostEqual(ing_cost, 0.000043, places=8)
        self.assertAlmostEqual(tests_cost, 0.000087, places=8)

        # 8) Verify zero leaked ai-memory serve daemons and zero .local/ in repo root
        ps_proc = subprocess.run(
            ["ps", "-eo", "pid,args"], capture_output=True, text=True, check=False
        )
        leaked = [
            ln
            for ln in ps_proc.stdout.splitlines()
            if "ai-memory serve" in ln and str(self.work_dir) in ln
        ]
        self.assertEqual(leaked, [], f"leaked daemon processes found: {leaked}")
        self.assertFalse((REPO_ROOT / ".local").exists())


class TestDolphinBenchRound2Hardening(unittest.TestCase):
    """Targeted regression tests for all 6 Round-1 adversarial review findings."""

    def setUp(self) -> None:
        self.scratch = common.ensure_scratch_dir(REPO_ROOT, "dolphinbench-r2")
        self.work_dir = self.scratch / f"r2-{uuid.uuid4().hex[:8]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self.work_dir.exists():
            common.safe_rmtree_under_scratch(self.work_dir, self.scratch)

    def test_finding1_memory_persona_rejects_cli_flag_injection_and_malformed_json(self) -> None:
        harness = db_adapter.AiMemoryDolphinBenchHarness(
            options={"model": "mock/deterministic-v1"},
            work_dir=self.work_dir,
        )
        dummy_db = self.work_dir / "dummy.db"
        dummy_db.write_bytes(b"SQLite format 3\x00")
        dummy_client = mock.MagicMock()

        # CWE-88: flag-like entity_ids MUST be refused before spawning subprocess
        for bad_entity in ("--regenerate", "--help", "-f", "", "alice bob", "alice\n--regenerate"):
            with mock.patch("dolphinbench_adapter.subprocess.run") as mock_run:
                res = harness._execute_memory_tool(
                    name="memory_persona",
                    arguments={"entity_id": bad_entity},
                    client=dummy_client,
                    persona="alex",
                    phase="tests",
                    db_path_for_persona_cli=dummy_db,
                )
                mock_run.assert_not_called()
            self.assertEqual(res.get("error"), "INVALID_ENTITY_ID", f"failed for {bad_entity!r}")

        # Valid entity_id passes `--` separator before positional entity_id
        ok_proc = mock.MagicMock(returncode=0, stdout='{"entity_id": "alex_01", "traits": []}\n')
        with mock.patch("dolphinbench_adapter.subprocess.run", return_value=ok_proc) as mock_run:
            res_ok = harness._execute_memory_tool(
                name="memory_persona",
                arguments={"entity_id": "alex_01"},
                client=dummy_client,
                persona="alex",
                phase="tests",
                db_path_for_persona_cli=dummy_db,
            )
            mock_run.assert_called_once()
            argv = mock_run.call_args[0][0]
            self.assertEqual(argv[-2:], ["--", "alex_01"])
        self.assertEqual(res_ok["entity_id"], "alex_01")

        # Malformed CLI JSON returns structured error dict instead of crashing agent loop
        bad_json_proc = mock.MagicMock(returncode=0, stdout="{not valid json\n")
        with mock.patch("dolphinbench_adapter.subprocess.run", return_value=bad_json_proc):
            res_bad = harness._execute_memory_tool(
                name="memory_persona",
                arguments={"entity_id": "alex_01"},
                client=dummy_client,
                persona="alex",
                phase="tests",
                db_path_for_persona_cli=dummy_db,
            )
        self.assertEqual(res_bad.get("error"), "INVALID_PERSONA_CLI_JSON")

    def test_finding2_openai_client_strips_usage_on_wire_and_handles_null_fallback(self) -> None:
        captured_bodies: list[dict[str, Any]] = []

        class _FakeResponse:
            status = 200

            def __init__(self, payload: dict[str, Any]) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

        class _FakeHTTPSConnection:
            def __init__(self, host: str, port: int | None = None, **kwargs: Any) -> None:
                self.host = host
                self.port = port

            def request(
                self,
                method: str,
                path: str,
                body: bytes | None = None,
                headers: dict[str, str] | None = None,
            ) -> None:
                assert body is not None
                captured_bodies.append(json.loads(body.decode("utf-8")))

            def getresponse(self) -> _FakeResponse:
                return _FakeResponse(
                    {
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": "Turn 2 complete.",
                                }
                            }
                        ],
                        "usage": {
                            "input_tokens": None,
                            "prompt_tokens": 10,
                            "output_tokens": None,
                            "completion_tokens": 5,
                        },
                    }
                )

            def close(self) -> None:
                pass

        turn2_messages = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "memory_recall", "arguments": "{}"}}],
                "usage": {"input_tokens": 42, "output_tokens": 11},
                "_internal_debug": "must_strip",
            },
            {"role": "tool", "tool_call_id": "c1", "name": "memory_recall", "content": "{}"},
        ]

        or_sentinel = "unit-or-sentinel-000"
        with mock.patch.dict(
            os.environ, {"OPENROUTER_API_KEY": or_sentinel}, clear=False
        ):
            with mock.patch("dolphinbench_adapter.http.client.HTTPSConnection", _FakeHTTPSConnection):
                client = db_adapter.OpenAICompatibleLlmClient(
                    model_id="openai/gpt-4o-mini",
                    endpoint_url="https://openrouter.ai/api/v1/chat/completions",
                )
                res = client.complete(messages=turn2_messages, tools=[])

        self.assertEqual(res.input_tokens, 10)
        self.assertEqual(res.output_tokens, 5)
        self.assertEqual(len(captured_bodies), 1)
        wire_msgs = captured_bodies[0]["messages"]
        self.assertEqual(len(wire_msgs), 4)
        for msg in wire_msgs:
            self.assertNotIn("usage", msg)
            self.assertNotIn("_internal_debug", msg)
        # Original record message still preserves usage
        self.assertEqual(turn2_messages[2]["usage"], {"input_tokens": 42, "output_tokens": 11})

    def test_finding3_verify_checkpoint_backend_mismatch_and_malformed_hex(self) -> None:
        harness = db_adapter.AiMemoryDolphinBenchHarness(
            options={"backend": "sqlite", "model": "mock/deterministic-v1"},
            work_dir=self.work_dir,
        )
        cp_dir = self.work_dir / "checkpoints" / "alex"
        cp_dir.mkdir(parents=True, exist_ok=True)
        snap = cp_dir / "alex-frozen.db"
        snap.write_bytes(b"not-empty-snapshot-bytes")
        valid_sha = common.sha256_file(snap)

        # Tampered backend ("postgres" when harness is "sqlite") -> GATE_FAILED
        with self.assertRaises(common.BenchError) as ctx_backend:
            harness.verify_checkpoint(
                "alex",
                {
                    "persona": "alex",
                    "backend": "postgres",
                    "snapshot_filename": "alex-frozen.db",
                    "snapshot_sha256": valid_sha,
                },
            )
        self.assertEqual(ctx_backend.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("backend mismatch", ctx_backend.exception.message)

        # Missing backend -> GATE_FAILED
        with self.assertRaises(common.BenchError) as ctx_missing_be:
            harness.verify_checkpoint(
                "alex",
                {
                    "persona": "alex",
                    "snapshot_filename": "alex-frozen.db",
                    "snapshot_sha256": valid_sha,
                },
            )
        self.assertEqual(ctx_missing_be.exception.code, int(common.ExitCode.GATE_FAILED))

        # Non-hex snapshot_sha256 -> GATE_FAILED (NOT USAGE_ERROR)
        with self.assertRaises(common.BenchError) as ctx_hex:
            harness.verify_checkpoint(
                "alex",
                {
                    "persona": "alex",
                    "backend": "sqlite",
                    "snapshot_filename": "alex-frozen.db",
                    "snapshot_sha256": "not-a-valid-hex-digest",
                },
            )
        self.assertEqual(ctx_hex.exception.code, int(common.ExitCode.GATE_FAILED))
        self.assertIn("malformed snapshot_sha256", ctx_hex.exception.message)

    def test_finding4_keyboard_interrupt_and_isolated_close_cleanup(self) -> None:
        # 1) Create a real frozen snapshot so tests phase reaches daemon startup cleanly.
        def _quick_llm(
            messages: list[dict[str, Any]], tools: list[dict[str, Any]]
        ) -> db_adapter.LlmTurnResult:
            return db_adapter.LlmTurnResult(
                content="done", tool_calls=[], input_tokens=10, output_tokens=5
            )

        opts = {
            "binary": common.DEFAULT_BINARY_PATH,
            "backend": "sqlite",
            "model": "mock/deterministic-v1",
            "llm_client": db_adapter.DeterministicMockLlmClient(_quick_llm),
        }
        with db_adapter.AiMemoryDolphinBenchHarness(options=opts, work_dir=self.work_dir) as harness:
            harness.run_interaction(
                {
                    "persona": "alex",
                    "phase": "ingestion",
                    "task_id": "ing-kbi",
                    "dated_message": "[2026-02-14] Hello.",
                },
                tools=[],
                call_app=lambda n, a: {},
            )
            harness.freeze("alex")

            # Inject KeyboardInterrupt during tests-phase AiMemoryDaemon.__enter__()
            with (
                mock.patch.object(
                    common.AiMemoryDaemon,
                    "__enter__",
                    side_effect=KeyboardInterrupt("simulated ctrl-c"),
                ),
                mock.patch.object(
                    common.AiMemoryDaemon,
                    "__exit__",
                    autospec=True,
                    side_effect=common.AiMemoryDaemon.__exit__,
                ) as spy_exit,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    harness.run_interaction(
                        {
                            "persona": "alex",
                            "phase": "tests",
                            "task_id": "test-kbi",
                            "dated_message": "[2026-03-01] Recall.",
                        },
                        tools=[],
                        call_app=lambda n, a: {},
                    )
                spy_exit.assert_called_once()

            scratch_dir = self.work_dir / "scratch"
            leftover = list(scratch_dir.glob("test-ro-*")) if scratch_dir.exists() else []
            self.assertEqual(leftover, [], f"leftover test-ro dirs: {leftover}")

            # 2) Verify close() isolates per-persona teardown failures
            bad_daemon = mock.MagicMock()
            bad_daemon.__exit__.side_effect = RuntimeError("daemon A boom")
            good_daemon = mock.MagicMock()
            harness._active_daemons["p1"] = bad_daemon
            harness._active_daemons["p2"] = good_daemon
            harness.close()
            bad_daemon.__exit__.assert_called_once()
            good_daemon.__exit__.assert_called_once()

        ps_proc = subprocess.run(
            ["ps", "-eo", "pid,args"], capture_output=True, text=True, check=False
        )
        leaked = [
            ln
            for ln in ps_proc.stdout.splitlines()
            if "ai-memory serve" in ln and str(self.work_dir) in ln
        ]
        self.assertEqual(leaked, [], f"leaked daemon processes found: {leaked}")

    def test_finding5_endpoint_url_validation_and_yaml_injection_rejection(self) -> None:
        bad_urls = (
            "http://openrouter.ai/api/v1/chat/completions",
            "https://usr:pw" + "@openrouter.invalid/api/v1/chat/completions",
            "https://openrouter.ai/api/v1/chat/completions?api_key=leak",
            "https://openrouter.ai/api/v1/chat/completions#frag",
            "https://openrouter.ai/api/v1/chat/completions\n    injected: true",
            "not-a-url",
        )
        for bad_url in bad_urls:
            with self.assertRaises(common.BenchError) as ctx_init:
                db_adapter.AiMemoryDolphinBenchHarness(
                    options={"endpoint_url": bad_url}, work_dir=self.work_dir
                )
            self.assertEqual(ctx_init.exception.code, int(common.ExitCode.USAGE_ERROR))

            with self.assertRaises(common.BenchError) as ctx_yaml:
                db_adapter.generate_run_yaml(
                    out_dir=self.work_dir / "bad-yaml",
                    model="openai/gpt-4o-mini",
                    endpoint_url=bad_url,
                )
            self.assertEqual(ctx_yaml.exception.code, int(common.ExitCode.USAGE_ERROR))

        # Model newline injection (CWE-74) rejected in both __init__ and generate_run_yaml
        bad_model = "openai/gpt-4o-mini\n    evil_opt: true"
        with self.assertRaises(common.BenchError) as ctx_m1:
            db_adapter.AiMemoryDolphinBenchHarness(
                options={"model": bad_model}, work_dir=self.work_dir
            )
        self.assertEqual(ctx_m1.exception.code, int(common.ExitCode.USAGE_ERROR))

        with self.assertRaises(common.BenchError) as ctx_m2:
            db_adapter.generate_run_yaml(
                out_dir=self.work_dir / "bad-model-yaml",
                model=bad_model,
            )
        self.assertEqual(ctx_m2.exception.code, int(common.ExitCode.USAGE_ERROR))

    def test_finding6_bool_tokens_unknown_memory_tools_and_endpoint_key_selection(self) -> None:
        # 1) Bool tokens / costs / rates rejected
        for kwargs in (
            {"input_tokens": True, "output_tokens": 10, "api_cost_usd": None},
            {"input_tokens": 10, "output_tokens": False, "api_cost_usd": None},
            {"input_tokens": 10, "output_tokens": 10, "api_cost_usd": True},
        ):
            with self.assertRaises(common.BenchError) as ctx:
                db_adapter.compute_turn_cost_usd(
                    model_id="openai/gpt-4o-mini",
                    rate_table=db_adapter.KNOWN_MODEL_RATES_USD_PER_1M,
                    **kwargs,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.code, int(common.ExitCode.GATE_FAILED))

        # Bool rates in rate_table must NOT be costed as $1.00/1M
        c_bool, s_bool = db_adapter.compute_turn_cost_usd(
            model_id="bool-model",
            input_tokens=100,
            output_tokens=50,
            api_cost_usd=None,
            rate_table={"bool-model": {"input_per_1m_usd": True, "output_per_1m_usd": 0.5}},  # type: ignore[dict-item]
        )
        self.assertIsNone(c_bool)
        self.assertEqual(s_bool, "unrated")

        # Bool rates / max_tool_rounds / temperature rejected in __init__
        with self.assertRaises(common.BenchError):
            db_adapter.AiMemoryDolphinBenchHarness(
                options={"max_tool_rounds": True}, work_dir=self.work_dir
            )
        with self.assertRaises(common.BenchError):
            db_adapter.AiMemoryDolphinBenchHarness(
                options={
                    "token_rates": {
                        "x/y": {"input_per_1m_usd": True, "output_per_1m_usd": 0.1}
                    }
                },
                work_dir=self.work_dir,
            )

        # 2) Unknown memory_* tools refused in tests phase (never routed to call_app)
        app_called: list[str] = []

        def _unknown_tool_llm(
            messages: list[dict[str, Any]], tools: list[dict[str, Any]]
        ) -> db_adapter.LlmTurnResult:
            tool_msgs = [m for m in messages if m["role"] == "tool"]
            if not tool_msgs:
                return db_adapter.LlmTurnResult(
                    content=None,
                    tool_calls=[
                        {
                            "id": "call_del_1",
                            "type": "function",
                            "function": {
                                "name": "memory_delete",
                                "arguments": json.dumps({"id": "mem-1"}),
                            },
                        }
                    ],
                    input_tokens=50,
                    output_tokens=15,
                )
            return db_adapter.LlmTurnResult(
                content="Handled refusal.",
                tool_calls=[],
                input_tokens=60,
                output_tokens=10,
            )

        harness = db_adapter.AiMemoryDolphinBenchHarness(
            options={
                "model": "mock/deterministic-v1",
                "llm_client": db_adapter.DeterministicMockLlmClient(_unknown_tool_llm),
            },
            work_dir=self.work_dir,
        )
        fake_client = mock.MagicMock()
        for unknown_tool in ("memory_delete", "memory_forget", "memory_consolidate"):
            out = harness._execute_memory_tool(
                name=unknown_tool,
                arguments={"id": "mem-1"},
                client=fake_client,
                persona="alex",
                phase="tests",
                db_path_for_persona_cli=None,
            )
            self.assertTrue(out.get("refused"))
            self.assertEqual(out.get("error"), "READ_ONLY_TESTS_PHASE")

        # Also prove run_agent() routes unknown memory_delete away from call_app in tests phase
        cp_dir = self.work_dir / "checkpoints" / "alex"
        cp_dir.mkdir(parents=True, exist_ok=True)
        snap = cp_dir / "alex-frozen.db"
        snap.write_bytes(b"dummy-snapshot")
        fake_daemon = mock.MagicMock()
        fake_daemon.__enter__.return_value = fake_daemon
        fake_daemon.client.return_value.__enter__.return_value = fake_client
        with (
            mock.patch.object(harness, "verify_checkpoint", return_value=None),
            mock.patch("dolphinbench_adapter.common.AiMemoryDaemon", return_value=fake_daemon),
        ):
            rec = harness.run_interaction(
                {
                    "persona": "alex",
                    "phase": "tests",
                    "task_id": "test-unknown-mem",
                    "dated_message": "[2026-03-01] Try delete.",
                    "checkpoint": {
                        "persona": "alex",
                        "backend": "sqlite",
                        "snapshot_filename": "alex-frozen.db",
                        "snapshot_sha256": common.sha256_file(snap),
                    },
                },
                tools=[],
                call_app=lambda n, a: app_called.append(n) or {},
            )
        self.assertEqual(app_called, [], "unknown memory_* tool leaked into call_app")
        self.assertEqual(rec.settings["read_only_write_blocks"], 1)
        tool_resp = json.loads([m for m in rec.messages if m["role"] == "tool"][0]["content"])
        self.assertTrue(tool_resp["refused"])
        self.assertEqual(tool_resp["error"], "READ_ONLY_TESTS_PHASE")

        # Bool tokens returned in LLM JSON response are rejected fail-closed
        class _BoolResp:
            status = 200

            def read(self) -> bytes:
                return json.dumps(
                    {
                        "choices": [{"message": {"role": "assistant", "content": "hi"}}],
                        "usage": {"input_tokens": True, "output_tokens": 5},
                    }
                ).encode("utf-8")

        class _BoolConn:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def request(self, *args: Any, **kwargs: Any) -> None:
                pass

            def getresponse(self) -> _BoolResp:
                return _BoolResp()

            def close(self) -> None:
                pass

        or_sentinel = "unit-or-sentinel-000"
        with (
            mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": or_sentinel}, clear=False),
            mock.patch("dolphinbench_adapter.http.client.HTTPSConnection", _BoolConn),
        ):
            cli_bool = db_adapter.OpenAICompatibleLlmClient(
                model_id="openai/gpt-4o-mini",
                endpoint_url="https://openrouter.ai/api/v1/chat/completions",
            )
            with self.assertRaises(common.BenchError) as ctx_bool_api:
                cli_bool.complete(messages=[{"role": "user", "content": "hi"}], tools=[])
            self.assertEqual(ctx_bool_api.exception.code, int(common.ExitCode.GATE_FAILED))

        # 3) Tool arg validation + HttpApiError caught as structured dict
        self.assertIn(
            "non-empty source_id and target_id",
            harness._execute_memory_tool(
                name="memory_link",
                arguments={"source_id": "", "target_id": "m2"},
                client=fake_client,
                persona="alex",
                phase="ingestion",
                db_path_for_persona_cli=None,
            )["error"],
        )
        bad_limit = harness._execute_memory_tool(
            name="memory_recall",
            arguments={"context": "hello", "limit": True},
            client=fake_client,
            persona="alex",
            phase="tests",
            db_path_for_persona_cli=None,
        )
        self.assertEqual(bad_limit.get("error"), "TOOL_ERROR")

        fake_client.recall.side_effect = common.HttpApiError(500, "/api/v1/memories/recall", "boom")
        http_err = harness._execute_memory_tool(
            name="memory_recall",
            arguments={"context": "hello", "limit": 5},
            client=fake_client,
            persona="alex",
            phase="tests",
            db_path_for_persona_cli=None,
        )
        self.assertEqual(http_err.get("error"), "HTTP_API_ERROR")
        self.assertEqual(http_err.get("status"), 500)

        # 4) _resolve_endpoint_and_key: no doubled /chat/completions + host-matched API key
        oa_tok = "unit-oa-sentinel-only"
        or_tok = "unit-or-sentinel-only"
        for base_url in (
            "https://api.openai.com/v1",
            "https://api.openai.com/v1/",
            "https://api.openai.com/v1/chat/completions",
            "https://api.openai.com/v1/chat/completions/",
        ):
            with mock.patch.dict(
                os.environ,
                {
                    "OPENAI_API_KEY": oa_tok,
                    "OPENROUTER_API_KEY": or_tok,
                    "OPENAI_BASE_URL": base_url,
                },
                clear=False,
            ):
                # Omit endpoint_url so DEFAULT_ENDPOINT_URL triggers OPENAI_BASE_URL override path.
                cli_oa = db_adapter.OpenAICompatibleLlmClient(model_id="gpt-4o-mini")
                url_oa, key_oa = cli_oa._resolve_endpoint_and_key()
                self.assertEqual(
                    url_oa,
                    "https://api.openai.com/v1/chat/completions",
                    f"unexpected resolved URL for OPENAI_BASE_URL={base_url!r}",
                )
                self.assertEqual(key_oa, oa_tok)

        with mock.patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": oa_tok,
                "OPENROUTER_API_KEY": or_tok,
                "OPENAI_BASE_URL": "",
            },
            clear=False,
        ):
            cli_or = db_adapter.OpenAICompatibleLlmClient(
                model_id="openai/gpt-4o-mini",
                endpoint_url="https://openrouter.ai/api/v1/chat/completions",
            )
            url_or, key_or = cli_or._resolve_endpoint_and_key()
            self.assertEqual(url_or, "https://openrouter.ai/api/v1/chat/completions")
            self.assertEqual(key_or, or_tok)


class TestDolphinBenchV101HooksAndParity(unittest.TestCase):
    """Verify v1.0.1 PostTurn capture, chronological recall-first hook, and Luna wire parity."""

    def test_post_turn_capture_idempotent_409_and_never_runs_in_tests_phase(self) -> None:
        scratch = common.ensure_scratch_dir(REPO_ROOT, "dolphinbench-hooks-unit")
        work_dir = scratch / f"case-{uuid.uuid4().hex[:8]}"
        work_dir.mkdir(parents=True, exist_ok=True)
        self.addCleanup(common.safe_rmtree_under_scratch, work_dir, scratch)

        seen_sys_prompts: list[str] = []

        def mock_llm_handler(
            messages: list[dict[str, Any]], tools: list[dict[str, Any]]
        ) -> db_adapter.LlmTurnResult:
            seen_sys_prompts.append(messages[0]["content"])
            # Return empty content without tool_calls on ingestion to also verify "Noted." fallback.
            if "During ingestion" in messages[0]["content"]:
                return db_adapter.LlmTurnResult(
                    content="", tool_calls=[], input_tokens=40, output_tokens=2
                )
            return db_adapter.LlmTurnResult(
                content="Checked chronological memories and answered.",
                tool_calls=[],
                input_tokens=60,
                output_tokens=15,
            )

        class _FakeLlm:
            def complete(
                self, *, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
            ) -> db_adapter.LlmTurnResult:
                return mock_llm_handler(messages, tools)

        fake_client = mock.MagicMock()
        # Simulate idempotent resume where PostTurn store hits HTTP 409 on retry.
        fake_client.store.side_effect = [
            {"id": "m1"},
            common.HttpApiError(409, "/api/v1/memories", {"code": "CONFLICT"}),
        ]
        # Return unsorted memories to verify chronological sorting (oldest -> newest).
        fake_client.recall.return_value = {
            "memories": [
                {
                    "id": "m2",
                    "title": "[2026-08-15] morgan session 0002",
                    "content": "[2026-08-15] Updated rule: use oat milk.",
                },
                {
                    "id": "m1",
                    "title": "[2023-01-10] morgan session 0001",
                    "content": "[2023-01-10] Old rule: use whole milk.",
                },
            ]
        }

        class _FakeDaemon:
            def __enter__(self) -> _FakeDaemon:
                return self

            def __exit__(self, *args: Any) -> None:
                return None

            def client(self, *, agent_id: str) -> Any:
                cm = mock.MagicMock()
                cm.__enter__.return_value = fake_client
                cm.__exit__.return_value = None
                return cm

        harness = db_adapter.AiMemoryDolphinBenchHarness(
            options={
                "model": "openai/gpt-5.6-luna",
                "llm_client": _FakeLlm(),
                "post_turn_capture": True,
                "recall_first_hook": True,
                "secret_screen_mode": "redact",
            },
            work_dir=work_dir,
        )
        self.addCleanup(harness.close)

        async def noop_app(name: str, args: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True}

        with mock.patch.object(harness, "_ensure_ingestion_daemon", return_value=_FakeDaemon()):
            rec1 = harness.run_interaction(
                {
                    "persona": "morgan",
                    "phase": "ingestion",
                    "interaction_id": "000001",
                    "narrative_time": "2023-01-10T08:00:00-08:00",
                    "message": "Old rule: use whole milk.",
                    "dated_message": "[2023-01-10T08:00:00-08:00] Old rule: use whole milk.",
                },
                tools=[],
                call_app=noop_app,
            )
            # Empty assistant reply normalized to "Noted."
            self.assertEqual(rec1.messages[-1]["content"], "Noted.")
            # Second call hits HTTP 409 -> handled idempotently without raising.
            harness.run_interaction(
                {
                    "persona": "morgan",
                    "phase": "ingestion",
                    "interaction_id": "000001",
                    "narrative_time": "2023-01-10T08:00:00-08:00",
                    "message": "Old rule: use whole milk.",
                    "dated_message": "[2023-01-10T08:00:00-08:00] Old rule: use whole milk.",
                },
                tools=[],
                call_app=noop_app,
            )

        self.assertEqual(fake_client.store.call_count, 2)
        self.assertTrue(fake_client.store.call_args_list[0].kwargs.get("force"))
        self.assertEqual(fake_client.recall.call_count, 0)

        # Now run tests phase: PostTurn MUST NOT call store; recall-first MUST inject chronologically.
        cp_dir = work_dir / "checkpoints" / "morgan"
        cp_dir.mkdir(parents=True, exist_ok=True)
        snap = cp_dir / "morgan-frozen.db"
        snap.write_bytes(b"sqlite-placeholder")
        fake_cp = {
            "persona": "morgan",
            "backend": "sqlite",
            "snapshot_filename": "morgan-frozen.db",
            "snapshot_sha256": common.sha256_file(snap),
        }
        with (
            mock.patch.object(harness, "verify_checkpoint", return_value=None),
            mock.patch.object(common, "AiMemoryDaemon", return_value=_FakeDaemon()),
        ):
            harness.run_interaction(
                {
                    "persona": "morgan",
                    "phase": "tests",
                    "interaction_id": "001",
                    "narrative_time": "2026-09-14",
                    "message": "Order a small latte.",
                    "dated_message": "[2026-09-14] Order a small latte.",
                    "checkpoint": fake_cp,
                },
                tools=[],
                call_app=noop_app,
            )

        # Store count MUST remain unchanged (zero writes in tests phase).
        self.assertEqual(fake_client.store.call_count, 2)
        self.assertEqual(fake_client.recall.call_count, 1)
        # Clean un-prefixed query passed to recall (date stripped).
        self.assertEqual(fake_client.recall.call_args.args[0], "Order a small latte.")
        test_sys = seen_sys_prompts[-1]
        self.assertLess(
            test_sys.index("2023-01-10"),
            test_sys.index("2026-08-15"),
            "recall-first hook must order memories chronologically (oldest -> newest)",
        )

    def test_reasoning_models_omit_temperature_on_wire(self) -> None:
        captured_bodies: list[dict[str, Any]] = []

        class _FakeResp:
            status = 200

            def read(self) -> bytes:
                return json.dumps(
                    {
                        "choices": [{"message": {"role": "assistant", "content": "OK"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "cost": 0.0001},
                    }
                ).encode("utf-8")

        class _FakeConn:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def request(self, method: str, path: str, body: bytes, headers: dict[str, str]) -> None:
                captured_bodies.append(json.loads(body.decode("utf-8")))

            def getresponse(self) -> _FakeResp:
                return _FakeResp()

            def close(self) -> None:
                pass

        with (
            mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "unit-or-key"}, clear=False),
            mock.patch.object(db_adapter.http.client, "HTTPSConnection", _FakeConn),
        ):
            cli_luna = db_adapter.OpenAICompatibleLlmClient(
                model_id="openai/gpt-5.6-luna",
                endpoint_url="https://openrouter.ai/api/v1/chat/completions",
            )
            cli_luna.complete(messages=[{"role": "user", "content": "hi"}], tools=[])

            cli_41 = db_adapter.OpenAICompatibleLlmClient(
                model_id="openai/gpt-4.1-mini",
                endpoint_url="https://openrouter.ai/api/v1/chat/completions",
            )
            cli_41.complete(messages=[{"role": "user", "content": "hi"}], tools=[])

        self.assertNotIn("temperature", captured_bodies[0])
        self.assertIn("temperature", captured_bodies[1])


if __name__ == "__main__":
    unittest.main()
