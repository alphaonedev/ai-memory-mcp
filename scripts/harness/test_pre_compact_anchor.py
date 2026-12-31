#!/usr/bin/env python3
"""Unit tests for scripts/harness/pre_compact_anchor.py (#10842)."""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "pre_compact_anchor.py"


def _load_pre_compact_anchor():
    spec = importlib.util.spec_from_file_location("pre_compact_anchor", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


pre_compact_anchor = _load_pre_compact_anchor()


class PreCompactAnchorTests(unittest.TestCase):
    def test_emits_structured_directive_from_stdin_payload(self) -> None:
        payload = json.dumps(
            {"session_id": "sess-10842", "namespace": "ops/v110", "trigger": "auto"}
        )
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=payload,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["hookEventName"], "PreCompact")
        self.assertEqual(data["session_id"], "sess-10842")
        self.assertEqual(data["namespace"], "ops/v110")
        self.assertIn("memory_checkpoint_create", data["additionalContext"])
        self.assertIn("compaction_anchor_ref", data["additionalContext"])
        self.assertIn("restore_anchor_id", data["additionalContext"])

    def test_rejects_oversized_or_non_object_stdin_with_exit_2(self) -> None:
        oversized = "x" * (pre_compact_anchor.MAX_STDIN_BYTES + 16)
        with self.assertRaises(ValueError):
            pre_compact_anchor.read_bounded_stdin(io.StringIO(oversized))

        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input="[1, 2, 3]",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("JSON object", proc.stderr)

    def test_strips_control_characters_from_session_and_namespace(self) -> None:
        cleaned = pre_compact_anchor.sanitize_token("sess\x1b[31m\n10842\t", "fallback")
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\t", cleaned)


if __name__ == "__main__":
    unittest.main()
