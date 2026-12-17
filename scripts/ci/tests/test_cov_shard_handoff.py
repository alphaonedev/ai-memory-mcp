#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/cov_shard_handoff.py (#10749 Phase 2.4).

Run: python3 -I scripts/ci/tests/test_cov_shard_handoff.py -v
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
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

    def test_normalize_source_path_across_runner_workspaces(self) -> None:
        p2 = "/home/runner/actions-runner-2/_work/ai-memory-mcp/ai-memory-mcp/src/store/postgres.rs"
        p3 = "/home/runner/actions-runner-3/_work/ai-memory-mcp/ai-memory-mcp/src/store/postgres.rs"
        p4 = "/Users/runner/work/ai-memory-mcp/ai-memory-mcp/src/store/postgres.rs"
        self.assertEqual(handoff.normalize_source_path(p2), "/src/store/postgres.rs")
        self.assertEqual(handoff.normalize_source_path(p2), handoff.normalize_source_path(p3))
        self.assertEqual(handoff.normalize_source_path(p2), handoff.normalize_source_path(p4))
        c2 = "/home/runner/actions-runner-2/_work/repo/repo/crates/sub/src/lib.rs"
        c3 = "/home/runner/actions-runner-3/_work/repo/repo/crates/sub/src/lib.rs"
        self.assertEqual(handoff.normalize_source_path(c2), "/crates/sub/src/lib.rs")
        self.assertEqual(handoff.normalize_source_path(c2), handoff.normalize_source_path(c3))

    def test_publish_json_and_merge_json_sums_disjoint_and_overlapping_shards(self) -> None:
        s1_doc = {
            "type": "llvm.coverage.json.export",
            "version": "3.1.0",
            "data": [{
                "files": [
                    {
                        "filename": "/home/runner/actions-runner-2/_work/ai-memory-mcp/ai-memory-mcp/src/alpha.rs",
                        "segments": [],
                        "summary": {"lines": {"count": 4, "covered": 2, "percent": 50.0}},
                    },
                    {
                        "filename": "/home/runner/actions-runner-2/_work/ai-memory-mcp/ai-memory-mcp/src/only_s1.rs",
                        "segments": [],
                        "summary": {"lines": {"count": 1, "covered": 1, "percent": 100.0}},
                    },
                ],
                "functions": [
                    {
                        "name": "_RNvCs1234567890_9ai_memory5alpha1f",
                        "filenames": ["/home/runner/actions-runner-2/_work/ai-memory-mcp/ai-memory-mcp/src/alpha.rs"],
                        "regions": [
                            [1, 1, 2, 10, 3, 0, 0, 0],
                            [3, 1, 4, 10, 0, 0, 0, 0],
                        ],
                    },
                    {
                        "name": "_RNvCs1234567890_9ai_memory7only_s11g",
                        "filenames": ["/home/runner/actions-runner-2/_work/ai-memory-mcp/ai-memory-mcp/src/only_s1.rs"],
                        "regions": [[1, 1, 1, 10, 1, 0, 0, 0]],
                    },
                ],
                "totals": {"lines": {"count": 5, "covered": 3, "percent": 60.0}},
            }],
        }
        s2_doc = {
            "type": "llvm.coverage.json.export",
            "version": "3.1.0",
            "data": [{
                "files": [
                    {
                        "filename": "/home/runner/actions-runner-3/_work/ai-memory-mcp/ai-memory-mcp/src/alpha.rs",
                        "segments": [],
                        "summary": {"lines": {"count": 4, "covered": 2, "percent": 50.0}},
                    },
                ],
                "functions": [
                    {
                        "name": "_RNvCs9876543210_9ai_memory5alpha1f",
                        "filenames": ["/home/runner/actions-runner-3/_work/ai-memory-mcp/ai-memory-mcp/src/alpha.rs"],
                        "regions": [
                            [1, 1, 2, 10, 0, 0, 0, 0],
                            [3, 1, 4, 10, 5, 0, 0, 0],
                        ],
                    },
                ],
                "totals": {"lines": {"count": 4, "covered": 2, "percent": 50.0}},
            }],
        }
        for shard, doc in ((1, s1_doc), (2, s2_doc)):
            jpath = self.root / f"cov-s{shard}.json"
            jpath.write_text(json.dumps(doc), encoding="utf-8")
            art = self.root / f"cov-s{shard}.json.gz"
            rc = handoff.main([
                "publish-json",
                "--run-id", "99100",
                "--attempt", "1",
                "--shard", str(shard),
                "--shards", "2",
                "--json-in", str(jpath),
                "--artifact-out", str(art),
                "--cache-root", str(self.cache_root),
            ])
            self.assertEqual(rc, handoff.EXIT_OK)
            self.assertTrue(art.is_file())

        merged_out = self.root / "current.json"
        rc = handoff.main([
            "merge-json",
            "--run-id", "99100",
            "--attempt", "1",
            "--shards", "2",
            "--out", str(merged_out),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)
        merged = json.loads(merged_out.read_text(encoding="utf-8"))
        self.assertEqual(merged["type"], "llvm.coverage.json.export")
        totals = merged["data"][0]["totals"]["lines"]
        self.assertEqual((totals["count"], totals["covered"]), (5, 5))
        self.assertAlmostEqual(totals["percent"], 100.0)
        by_name = {f["filename"]: f["summary"]["lines"] for f in merged["data"][0]["files"]}
        self.assertEqual(by_name["/src/alpha.rs"]["covered"], 4)
        self.assertEqual(by_name["/src/alpha.rs"]["count"], 4)
        self.assertEqual(by_name["/src/only_s1.rs"]["covered"], 1)

    def test_merge_json_segments_fallback_when_functions_omitted(self) -> None:
        s1 = {
            "type": "llvm.coverage.json.export",
            "version": "3.1.0",
            "data": [{
                "files": [{
                    "filename": "/home/a/_work/r/r/src/seg.rs",
                    "segments": [
                        [1, 1, 1, True, True, False],
                        [1, 10, 0, False, False, False],
                        [2, 1, 0, True, True, False],
                        [2, 10, 0, False, False, False],
                    ],
                }],
            }],
        }
        s2 = {
            "type": "llvm.coverage.json.export",
            "version": "3.1.0",
            "data": [{
                "files": [{
                    "filename": "/home/b/_work/r/r/src/seg.rs",
                    "segments": [
                        [1, 1, 0, True, True, False],
                        [1, 10, 0, False, False, False],
                        [2, 1, 2, True, True, False],
                        [2, 10, 0, False, False, False],
                    ],
                }],
            }],
        }
        merged = handoff.merge_coverage_exports([s1, s2])
        lines = merged["data"][0]["totals"]["lines"]
        self.assertEqual((lines["count"], lines["covered"]), (2, 2))
        self.assertAlmostEqual(lines["percent"], 100.0)

    def test_publish_json_and_merge_json_fail_closed_on_bad_inputs_and_symlinks(self) -> None:
        # Malformed JSON refused.
        bad = self.root / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "publish-json", "--run-id", "99101", "--attempt", "1", "--shard", "1",
                "--shards", "1", "--json-in", str(bad), "--artifact-out", str(self.root / "bad.json.gz"),
                "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        # Wrong export type refused.
        wrong = self.root / "wrong.json"
        wrong.write_text(json.dumps({"type": "other", "data": []}), encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "publish-json", "--run-id", "99101", "--attempt", "1", "--shard", "1",
                "--shards", "1", "--json-in", str(wrong), "--artifact-out", str(self.root / "wrong.json.gz"),
                "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        # Symlinked input JSON refused.
        good_doc = {
            "type": "llvm.coverage.json.export",
            "version": "3.1.0",
            "data": [{"files": [{"filename": "/src/x.rs", "segments": [[1, 1, 1, True, True, False]]}]}],
        }
        real_json = self.root / "real.json"
        real_json.write_text(json.dumps(good_doc), encoding="utf-8")
        sym_json = self.root / "sym.json"
        sym_json.symlink_to(real_json)
        self.assertEqual(
            handoff.main([
                "publish-json", "--run-id", "99101", "--attempt", "1", "--shard", "1",
                "--shards", "1", "--json-in", str(sym_json), "--artifact-out", str(self.root / "sym.json.gz"),
                "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        # Publish valid shard 1, then verify missing shard 2 + tampered SHA + streaming cap all fail closed.
        art = self.root / "good.json.gz"
        self.assertEqual(
            handoff.main([
                "publish-json", "--run-id", "99102", "--attempt", "1", "--shard", "1",
                "--shards", "2", "--json-in", str(real_json), "--artifact-out", str(art),
                "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_OK,
        )
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "99102", "--attempt", "1", "--shards", "2",
                "--out", str(self.root / "out_missing.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        gz_staged = self.cache_root / "99102_1" / "shard-1.json.gz"
        sha_staged = self.cache_root / "99102_1" / "shard-1.json.gz.sha256"
        good_sha = sha_staged.read_text(encoding="utf-8").strip()
        with self.assertRaises(handoff.HandoffError):
            handoff.read_verified_coverage_json_gz(gz_staged, good_sha, max_raw_bytes=16)
        sha_staged.write_text("0" * 64 + "\n", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "99102", "--attempt", "1", "--shards", "1",
                "--out", str(self.root / "out_bad_sha.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

    def test_cross_runner_real_rustc_llvm_cov_parity(self) -> None:
        """Compile identical Rust code in two distinct runner paths and prove exact llvm-cov parity."""
        if not shutil.which("rustc"):
            self.skipTest("rustc not on PATH")
        try:
            profdata = handoff.locate_llvm_profdata()
        except handoff.HandoffError:
            self.skipTest("llvm-profdata not installed")
        llvm_cov = profdata.with_name("llvm-cov")
        if not llvm_cov.is_file():
            self.skipTest("llvm-cov not installed")

        src_code = (
            "fn generic_add<T: std::ops::Add<Output = T> + Copy>(a: T, b: T, flag: bool) -> T {\n"
            "    if flag {\n"
            "        a + b\n"
            "    } else {\n"
            "        a\n"
            "    }\n"
            "}\n"
            "fn multiline(a: i32, b: i32) -> i32 {\n"
            "    let x = if a > 0 {\n"
            "        a\n"
            "            + b\n"
            "    } else {\n"
            "        a - b\n"
            "    };\n"
            "    let f = |v: i32| if v == 0 { 0 } else { v + 1 };\n"
            "    f(x)\n"
            "}\n"
            "fn main() {\n"
            "    let arg = std::env::args().nth(1).unwrap_or_default();\n"
            "    if arg == \"s1\" {\n"
            "        assert_eq!(generic_add(1i32, 2i32, true), 3);\n"
            "        assert_eq!(multiline(5, 1), 7);\n"
            "    } else {\n"
            "        assert_eq!(generic_add(1i32, 2i32, false), 1);\n"
            "        assert_eq!(multiline(-2, 2), -3);\n"
            "        assert_eq!(multiline(0, 0), 0);\n"
            "    }\n"
            "}\n"
        )
        r2 = self.root / "actions-runner-2" / "_work" / "repo" / "repo" / "src"
        r3 = self.root / "actions-runner-3" / "_work" / "repo" / "repo" / "src"
        r2.mkdir(parents=True)
        r3.mkdir(parents=True)
        (r2 / "probe.rs").write_text(src_code, encoding="utf-8")
        (r3 / "probe.rs").write_text(src_code, encoding="utf-8")
        bin2 = self.root / "bin2"
        bin3 = self.root / "bin3"
        subprocess.run(
            ["rustc", "-C", "instrument-coverage", str(r2 / "probe.rs"), "-o", str(bin2)],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ["rustc", "-C", "instrument-coverage", str(r3 / "probe.rs"), "-o", str(bin3)],
            check=True,
            capture_output=True,
        )

        p1 = self.root / "s1.profraw"
        p2 = self.root / "s2.profraw"
        pr1 = self.root / "ref1.profraw"
        pr2 = self.root / "ref2.profraw"
        subprocess.run([str(bin2), "s1"], env={"LLVM_PROFILE_FILE": str(p1)}, check=True, capture_output=True)
        subprocess.run([str(bin3), "s2"], env={"LLVM_PROFILE_FILE": str(p2)}, check=True, capture_output=True)
        subprocess.run([str(bin2), "s1"], env={"LLVM_PROFILE_FILE": str(pr1)}, check=True, capture_output=True)
        subprocess.run([str(bin2), "s2"], env={"LLVM_PROFILE_FILE": str(pr2)}, check=True, capture_output=True)

        d1 = self.root / "s1.profdata"
        d2 = self.root / "s2.profdata"
        dref = self.root / "ref.profdata"
        subprocess.run([str(profdata), "merge", "-sparse", str(p1), "-o", str(d1)], check=True, capture_output=True)
        subprocess.run([str(profdata), "merge", "-sparse", str(p2), "-o", str(d2)], check=True, capture_output=True)
        subprocess.run(
            [str(profdata), "merge", "-sparse", str(pr1), str(pr2), "-o", str(dref)],
            check=True,
            capture_output=True,
        )

        j1 = json.loads(subprocess.check_output([str(llvm_cov), "export", "-format=text", f"-instr-profile={d1}", str(bin2)], text=True))
        j2 = json.loads(subprocess.check_output([str(llvm_cov), "export", "-format=text", f"-instr-profile={d2}", str(bin3)], text=True))
        jref = json.loads(subprocess.check_output([str(llvm_cov), "export", "-format=text", f"-instr-profile={dref}", str(bin2)], text=True))

        merged = handoff.merge_coverage_exports([j1, j2])
        got_tot = merged["data"][0]["totals"]["lines"]
        ref_tot = jref["data"][0]["totals"]["lines"]
        self.assertEqual((got_tot["count"], got_tot["covered"]), (ref_tot["count"], ref_tot["covered"]))
        self.assertAlmostEqual(got_tot["percent"], ref_tot["percent"], places=6)


if __name__ == "__main__":
    unittest.main()
