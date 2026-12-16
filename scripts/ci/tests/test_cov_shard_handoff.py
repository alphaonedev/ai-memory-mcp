#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/cov_shard_handoff.py (#10749 Phase 2.4).

Run: python3 -I scripts/ci/tests/test_cov_shard_handoff.py -v
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "cov_shard_handoff", REPO / "scripts" / "ci" / "cov_shard_handoff.py"
)
assert SPEC is not None and SPEC.loader is not None
handoff = importlib.util.module_from_spec(SPEC)
sys.modules["cov_shard_handoff"] = handoff
SPEC.loader.exec_module(handoff)


class CovShardHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(dir=str(REPO / "scripts" / "ci" / "tests"))
        self.root = Path(self.tmp.name)
        self.cache_root = self.root / "cache"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_publish_collect_and_cleanup_two_shards(self) -> None:
        for shard in (1, 2):
            src = self.root / f"src_{shard}"
            src.mkdir()
            (src / f"ai-memory-s{shard}-0.profraw").write_bytes(b"PROFRAW_FAKE_DATA_" + str(shard).encode())
            (src / "empty.profraw").write_bytes(b"")
            art = self.root / f"art_{shard}.tar.gz"
            rc = handoff.main([
                "publish",
                "--run-id", "99001",
                "--attempt", "1",
                "--shard", str(shard),
                "--shards", "2",
                "--profraw-dir", str(src),
                "--artifact-out", str(art),
                "--cache-root", str(self.cache_root),
            ])
            self.assertEqual(rc, handoff.EXIT_OK)
            self.assertTrue(art.is_file())

        dest = self.root / "merged"
        rc = handoff.main([
            "collect",
            "--run-id", "99001",
            "--attempt", "1",
            "--shards", "2",
            "--dest-dir", str(dest),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)
        extracted = sorted(p.name for p in dest.glob("*.profraw"))
        self.assertEqual(extracted, ["s1_ai-memory-s1-0.profraw", "s2_ai-memory-s2-0.profraw"])

        rc = handoff.main([
            "cleanup",
            "--run-id", "99001",
            "--attempt", "1",
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)
        self.assertFalse((self.cache_root / "99001_1").exists())

    def test_collect_fails_closed_when_shard_missing_or_tampered(self) -> None:
        src = self.root / "src_1"
        src.mkdir()
        (src / "a.profraw").write_bytes(b"DATA1")
        art = self.root / "art_1.tar.gz"
        self.assertEqual(
            handoff.main([
                "publish", "--run-id", "99002", "--attempt", "1", "--shard", "1",
                "--shards", "2", "--profraw-dir", str(src), "--artifact-out", str(art),
                "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_OK,
        )
        # Shard 2 missing -> fail closed.
        dest = self.root / "merged_missing"
        self.assertEqual(
            handoff.main([
                "collect", "--run-id", "99002", "--attempt", "1", "--shards", "2",
                "--dest-dir", str(dest), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        # Tampered digest -> fail closed.
        sha_file = self.cache_root / "99002_1" / "shard-1.sha256"
        sha_file.write_text("0" * 64 + "\n", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "collect", "--run-id", "99002", "--attempt", "1", "--shards", "1",
                "--dest-dir", str(dest), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

    def test_extract_refuses_path_traversal_and_non_profraw(self) -> None:
        bad_tar = self.root / "evil.tar.gz"
        payload = self.root / "x.profraw"
        payload.write_bytes(b"PAYLOAD")
        with tarfile.open(bad_tar, "w:gz") as tar:
            tar.add(payload, arcname="../escape.profraw")
        digest = handoff.sha256_file(bad_tar)
        with self.assertRaises(handoff.HandoffError):
            handoff.extract_profraw_archive(bad_tar, digest, self.root / "out")

    def test_run_token_validation_refuses_traversal(self) -> None:
        with self.assertRaises(handoff.HandoffError) as ctx:
            handoff.validate_run_token("../evil", "run_id")
        self.assertEqual(ctx.exception.exit_code, handoff.EXIT_USAGE)


if __name__ == "__main__":
    unittest.main()
