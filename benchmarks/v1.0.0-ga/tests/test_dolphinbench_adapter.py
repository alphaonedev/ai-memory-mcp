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
                    "endpoint_url": "https://openrouter.ai/api/v1/chat/completions?debug=1",
                },
                work_dir=self.work_dir,
            )
            ident = harness.identity()

        rendered = json.dumps(ident, sort_keys=True)
        self.assertEqual(ident["adapter_name"], db_adapter.ADAPTER_NAME)
        self.assertEqual(ident["endpoint_host"], "openrouter.ai")
        self.assertNotIn("debug=1", rendered)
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
        self.assertIn("benchmarks/v1.0.0-ga/dolphinbench_adapter.py:AiMemoryDolphinBenchHarness", yaml_text)
        self.assertIn("model: openai/gpt-4o-mini", yaml_text)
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


if __name__ == "__main__":
    unittest.main()
