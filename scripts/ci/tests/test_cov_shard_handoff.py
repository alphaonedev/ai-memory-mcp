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

    def test_extract_atomically_replaces_preexisting_symlink_without_touching_target(self) -> None:
        src = self.root / "src_sym"
        src.mkdir()
        (src / "a.profraw").write_bytes(b"SAFE_PROFRAW_BYTES")
        archive = self.root / "shard.tar.gz"
        digest, _, _ = handoff.write_profraw_archive([src / "a.profraw"], archive, shard=1)

        victim = self.root / "victim.txt"
        victim.write_bytes(b"ORIGINAL_VICTIM")
        dest = self.root / "dest_sym"
        dest.mkdir()
        (dest / "s1_a.profraw").symlink_to(victim)

        extracted = handoff.extract_profraw_archive(archive, digest, dest)
        self.assertEqual(len(extracted), 1)
        self.assertEqual(victim.read_bytes(), b"ORIGINAL_VICTIM")
        self.assertFalse((dest / "s1_a.profraw").is_symlink())
        self.assertEqual((dest / "s1_a.profraw").read_bytes(), b"SAFE_PROFRAW_BYTES")

    def test_collect_refuses_symlinked_archive_sha_and_run_dir(self) -> None:
        src = self.root / "src_s"
        src.mkdir()
        (src / "a.profraw").write_bytes(b"DATA")
        real_arc = self.root / "outside.tar.gz"
        digest, _, _ = handoff.write_profraw_archive([src / "a.profraw"], real_arc, shard=1)
        real_sha = self.root / "outside.sha256"
        real_sha.write_text(digest + "\n", encoding="utf-8")

        run_dir = self.cache_root / "99010_1"
        run_dir.mkdir(parents=True)
        (run_dir / "shard-1.tar.gz").symlink_to(real_arc)
        (run_dir / "shard-1.sha256").symlink_to(real_sha)
        rc = handoff.main([
            "collect", "--run-id", "99010", "--attempt", "1", "--shards", "1",
            "--dest-dir", str(self.root / "out_sym"), "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_ERROR)

    def test_extract_enforces_sha_format_and_streaming_size_caps(self) -> None:
        src = self.root / "src_cap"
        src.mkdir()
        (src / "big.profraw").write_bytes(b"X" * 2048)
        archive = self.root / "cap.tar.gz"
        digest, _, _ = handoff.write_profraw_archive([src / "big.profraw"], archive, shard=1)

        # Malformed SHA (uppercase / short) refused before hashing.
        for bad_sha in ("ABC", digest.upper(), "z" * 64):
            with self.assertRaises(handoff.HandoffError):
                handoff.extract_profraw_archive(archive, bad_sha, self.root / "out_sha")

        # Streaming member byte cap refused.
        with self.assertRaises(handoff.HandoffError):
            handoff.extract_profraw_archive(archive, digest, self.root / "out_m", max_member_bytes=512)

        # Total extracted byte cap refused.
        with self.assertRaises(handoff.HandoffError):
            handoff.extract_profraw_archive(archive, digest, self.root / "out_t", max_total_bytes=1024)

        # Member count cap refused.
        with self.assertRaises(handoff.HandoffError):
            handoff.extract_profraw_archive(archive, digest, self.root / "out_c", max_members=0)

        # Archive size cap refused.
        with self.assertRaises(handoff.HandoffError):
            handoff.extract_profraw_archive(archive, digest, self.root / "out_a", max_archive_bytes=10)


if __name__ == "__main__":
    unittest.main()
