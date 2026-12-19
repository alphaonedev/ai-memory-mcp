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
        profdata = None
        try:
            profdata = handoff.locate_llvm_profdata()
        except handoff.HandoffError:
            self.skipTest("llvm-profdata not installed")
        if profdata is None:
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

    def _make_cov_doc(self, rel_path: str, covered: bool) -> dict[str, object]:
        cnt = 1 if covered else 0
        return {
            "type": "llvm.coverage.json.export",
            "version": "3.1.0",
            "data": [{
                "files": [{
                    "filename": f"/home/runner/actions-runner-2/_work/repo/repo{rel_path}",
                    "segments": [[1, 1, cnt, True, True, False]],
                    "summary": {"lines": {"count": 1, "covered": cnt, "percent": 100.0 if covered else 0.0}},
                }],
                "functions": [{
                    "name": f"_RNvCs1234567890_4test{len(rel_path)}",
                    "filenames": [f"/home/runner/actions-runner-2/_work/repo/repo{rel_path}"],
                    "regions": [[1, 1, 1, 10, cnt, 0, 0, 0]],
                }],
                "totals": {"lines": {"count": 1, "covered": cnt, "percent": 100.0 if covered else 0.0}},
            }],
        }

    def _publish_json_shard(
        self, run_id: str, attempt: str, shard: int, shards: int, doc: dict[str, object]
    ) -> None:
        jpath = self.root / f"j_{run_id}_{attempt}_{shard}.json"
        jpath.write_text(json.dumps(doc), encoding="utf-8")
        art = self.root / f"a_{run_id}_{attempt}_{shard}.json.gz"
        rc = handoff.main([
            "publish-json",
            "--run-id", run_id,
            "--attempt", attempt,
            "--shard", str(shard),
            "--shards", str(shards),
            "--json-in", str(jpath),
            "--artifact-out", str(art),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)

    def _publish_profraw_shard(
        self, run_id: str, attempt: str, shard: int, shards: int, payload: bytes
    ) -> None:
        src = self.root / f"p_{run_id}_{attempt}_{shard}"
        src.mkdir(exist_ok=True)
        (src / f"s{shard}.profraw").write_bytes(payload)
        art = self.root / f"p_{run_id}_{attempt}_{shard}.tar.gz"
        rc = handoff.main([
            "publish",
            "--run-id", run_id,
            "--attempt", attempt,
            "--shard", str(shard),
            "--shards", str(shards),
            "--profraw-dir", str(src),
            "--artifact-out", str(art),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)

    def test_merge_json_falls_back_to_prior_attempt_for_missing_shard_only(self) -> None:
        # Attempt 1: shard 1 passed, shard 2 failed.
        self._publish_json_shard("50001", "1", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        # Attempt 2: only shard 2 reran and passed.
        self._publish_json_shard("50001", "2", 2, 2, self._make_cov_doc("/src/s2.rs", True))

        out = self.root / "merged_fallback.json"
        rc = handoff.main([
            "merge-json",
            "--run-id", "50001",
            "--attempt", "2",
            "--shards", "2",
            "--out", str(out),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)
        merged = json.loads(out.read_text(encoding="utf-8"))
        by_file = {f["filename"]: f["summary"]["lines"]["covered"] for f in merged["data"][0]["files"]}
        self.assertEqual(by_file, {"/src/s1.rs": 1, "/src/s2.rs": 1})

        # Multi-hop: attempt 3 has no dir yet (merge-only rerun); shard 1 comes from attempt 1,
        # shard 2 comes from attempt 2 (skipping attempt 2 for shard 1).
        out3 = self.root / "merged_multihop.json"
        rc3 = handoff.main([
            "merge-json",
            "--run-id", "50001",
            "--attempt", "3",
            "--shards", "2",
            "--out", str(out3),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc3, handoff.EXIT_OK)
        merged3 = json.loads(out3.read_text(encoding="utf-8"))
        by_file3 = {f["filename"]: f["summary"]["lines"]["covered"] for f in merged3["data"][0]["files"]}
        self.assertEqual(by_file3, {"/src/s1.rs": 1, "/src/s2.rs": 1})

    def test_merge_json_same_attempt_and_highest_prior_attempt_win(self) -> None:
        # Attempt 1: shard 1 uncovered.
        self._publish_json_shard("50002", "1", 1, 2, self._make_cov_doc("/src/s1.rs", False))
        # Attempt 2: shard 1 covered, shard 2 uncovered.
        self._publish_json_shard("50002", "2", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("50002", "2", 2, 2, self._make_cov_doc("/src/s2.rs", False))
        # Attempt 3: shard 2 covered -> shard 1 MUST come from attempt 2 (covered), not attempt 1.
        self._publish_json_shard("50002", "3", 2, 2, self._make_cov_doc("/src/s2.rs", True))

        out = self.root / "merged_highest.json"
        rc = handoff.main([
            "merge-json",
            "--run-id", "50002",
            "--attempt", "3",
            "--shards", "2",
            "--out", str(out),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)
        merged = json.loads(out.read_text(encoding="utf-8"))
        by_file = {f["filename"]: f["summary"]["lines"]["covered"] for f in merged["data"][0]["files"]}
        self.assertEqual(by_file, {"/src/s1.rs": 1, "/src/s2.rs": 1})

        # Now publish shard 1 in attempt 3 as uncovered -> current attempt 3 MUST win over attempt 2.
        self._publish_json_shard("50002", "3", 1, 2, self._make_cov_doc("/src/s1.rs", False))
        out_cur = self.root / "merged_current_wins.json"
        rc_cur = handoff.main([
            "merge-json",
            "--run-id", "50002",
            "--attempt", "3",
            "--shards", "2",
            "--out", str(out_cur),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc_cur, handoff.EXIT_OK)
        merged_cur = json.loads(out_cur.read_text(encoding="utf-8"))
        by_file_cur = {f["filename"]: f["summary"]["lines"]["covered"] for f in merged_cur["data"][0]["files"]}
        self.assertEqual(by_file_cur, {"/src/s1.rs": 0, "/src/s2.rs": 1})

    def test_fallback_refuses_tampered_current_or_highest_prior_attempt(self) -> None:
        self._publish_json_shard("50003", "1", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("50003", "2", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("50003", "3", 2, 2, self._make_cov_doc("/src/s2.rs", True))

        # Tamper attempt 2's shard-1 checksum -> attempt 3 MUST fail closed, never downgrade to attempt 1.
        sha2 = self.cache_root / "50003_2" / "shard-1.json.gz.sha256"
        sha2.write_text("0" * 64 + "\n", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "50003", "--attempt", "3", "--shards", "2",
                "--out", str(self.root / "bad_prior_sha.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

        # Restore attempt 2, then plant a tampered current-attempt shard-1 in attempt 3 -> MUST NOT fall back!
        self._publish_json_shard("50003", "2", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("50003", "3", 1, 2, self._make_cov_doc("/src/s1.rs", False))
        sha3 = self.cache_root / "50003_3" / "shard-1.json.gz.sha256"
        sha3.write_text("f" * 64 + "\n", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "50003", "--attempt", "3", "--shards", "2",
                "--out", str(self.root / "bad_cur_sha.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

        # Dangling symlink in current attempt also blocks fallback (strictly authoritative).
        gz3 = self.cache_root / "50003_3" / "shard-1.json.gz"
        gz3.unlink()
        sha3.unlink()
        gz3.symlink_to(self.root / "does_not_exist.json.gz")
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "50003", "--attempt", "3", "--shards", "2",
                "--out", str(self.root / "dangling_cur.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

    def test_fallback_refuses_different_run_id_and_bad_metadata(self) -> None:
        # Shard 1 exists only under run_id 60001 attempt 1; run_id 60002 attempt 2 MUST fail closed.
        self._publish_json_shard("60001", "1", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("60002", "2", 2, 2, self._make_cov_doc("/src/s2.rs", True))
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "60002", "--attempt", "2", "--shards", "2",
                "--out", str(self.root / "cross_run.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

        # Copying run 60001's shard 1 into 60002_1/ MUST still fail closed via metadata run_id check.
        spoof_dir = self.cache_root / "60002_1"
        shutil.copytree(self.cache_root / "60001_1", spoof_dir)
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "60002", "--attempt", "2", "--shards", "2",
                "--out", str(self.root / "spoof_run.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

        # Missing metadata on fallback MUST fail closed.
        meta_path = spoof_dir / "shard-1.meta.json"
        meta_obj = json.loads(meta_path.read_text(encoding="utf-8"))
        meta_path.unlink()
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "60002", "--attempt", "2", "--shards", "2",
                "--out", str(self.root / "missing_meta.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

        # Mismatched attempt / shard / shards / sha256 / format MUST each fail closed.
        for key, bad_val in (
            ("attempt", "99"),
            ("shard", 2),
            ("shards", 3),
            ("sha256", "a" * 64),
            ("format", "other"),
        ):
            bad_meta = dict(meta_obj)
            bad_meta["run_id"] = "60002"
            bad_meta[key] = bad_val
            meta_path.write_text(json.dumps(bad_meta), encoding="utf-8")
            self.assertEqual(
                handoff.main([
                    "merge-json", "--run-id", "60002", "--attempt", "2", "--shards", "2",
                    "--out", str(self.root / f"bad_meta_{key}.json"), "--cache-root", str(self.cache_root),
                ]),
                handoff.EXIT_ERROR,
                f"expected EXIT_ERROR for mismatched metadata field {key}",
            )

    def test_fallback_refuses_symlinks_in_prior_attempt(self) -> None:
        self._publish_json_shard("70001", "1", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("70001", "2", 2, 2, self._make_cov_doc("/src/s2.rs", True))
        prior_dir = self.cache_root / "70001_1"
        real_dir = self.root / "real_prior_70001_1"
        shutil.move(str(prior_dir), str(real_dir))

        # 1. Symlinked prior-attempt directory -> refused.
        prior_dir.symlink_to(real_dir)
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "70001", "--attempt", "2", "--shards", "2",
                "--out", str(self.root / "sym_dir.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        prior_dir.unlink()

        # 2. Symlinked fallback payload, checksum, or metadata -> each refused.
        for name in ("shard-1.json.gz", "shard-1.json.gz.sha256", "shard-1.meta.json"):
            prior_dir.mkdir()
            for f in ("shard-1.json.gz", "shard-1.json.gz.sha256", "shard-1.meta.json"):
                if f == name:
                    (prior_dir / f).symlink_to(real_dir / f)
                else:
                    shutil.copy2(real_dir / f, prior_dir / f)
            self.assertEqual(
                handoff.main([
                    "merge-json", "--run-id", "70001", "--attempt", "2", "--shards", "2",
                    "--out", str(self.root / f"sym_{name}.json"), "--cache-root", str(self.cache_root),
                ]),
                handoff.EXIT_ERROR,
                f"expected EXIT_ERROR for symlinked {name}",
            )
            shutil.rmtree(prior_dir)

    def test_collect_falls_back_to_prior_attempt_and_non_numeric_does_not(self) -> None:
        self._publish_profraw_shard("80001", "1", 1, 2, b"PROFRAW_ATTEMPT_1")
        self._publish_profraw_shard("80001", "2", 2, 2, b"PROFRAW_ATTEMPT_2")

        dest = self.root / "collect_fallback"
        rc = handoff.main([
            "collect",
            "--run-id", "80001",
            "--attempt", "2",
            "--shards", "2",
            "--dest-dir", str(dest),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)
        self.assertEqual((dest / "s1_s1.profraw").read_bytes(), b"PROFRAW_ATTEMPT_1")
        self.assertEqual((dest / "s2_s2.profraw").read_bytes(), b"PROFRAW_ATTEMPT_2")

        # Non-numeric attempt token does NOT fall back to numeric prior attempts.
        self._publish_profraw_shard("80001", "retry", 2, 2, b"PROFRAW_RETRY")
        rc_nonnum = handoff.main([
            "collect",
            "--run-id", "80001",
            "--attempt", "retry",
            "--shards", "2",
            "--dest-dir", str(self.root / "collect_nonnum"),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc_nonnum, handoff.EXIT_ERROR)

    def test_orphan_meta_blocks_fallback_and_leading_zero_attempt_refused(self) -> None:
        self._publish_json_shard("81001", "1", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("81001", "2", 2, 2, self._make_cov_doc("/src/s2.rs", True))

        # Orphan .meta.json in current attempt (no payload/checksum) blocks fallback.
        orphan_meta = self.cache_root / "81001_2" / "shard-1.meta.json"
        orphan_meta.write_text("{}\n", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "81001", "--attempt", "2", "--shards", "2",
                "--out", str(self.root / "orphan_cur_meta.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )
        orphan_meta.unlink()

        # Orphan .meta.json in attempt 2 blocks downgrade to attempt 1 from attempt 3.
        self._publish_json_shard("81001", "3", 2, 2, self._make_cov_doc("/src/s2.rs", True))
        orphan_meta.write_text("{}\n", encoding="utf-8")
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "81001", "--attempt", "3", "--shards", "2",
                "--out", str(self.root / "orphan_prior_meta.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

        # Non-canonical leading-zero attempt "02" does not fall back to attempt 1.
        self._publish_json_shard("81001", "02", 2, 2, self._make_cov_doc("/src/s2.rs", True))
        self.assertEqual(
            handoff.main([
                "merge-json", "--run-id", "81001", "--attempt", "02", "--shards", "2",
                "--out", str(self.root / "leading_zero.json"), "--cache-root", str(self.cache_root),
            ]),
            handoff.EXIT_ERROR,
        )

    def test_huge_attempt_number_uses_scandir_and_invalid_utf8_sha_returns_handoff_error(self) -> None:
        self._publish_json_shard("82001", "1", 1, 2, self._make_cov_doc("/src/s1.rs", True))
        self._publish_json_shard("82001", "999999999999", 2, 2, self._make_cov_doc("/src/s2.rs", True))

        out = self.root / "huge_attempt.json"
        rc = handoff.main([
            "merge-json",
            "--run-id", "82001",
            "--attempt", "999999999999",
            "--shards", "2",
            "--out", str(out),
            "--cache-root", str(self.cache_root),
        ])
        self.assertEqual(rc, handoff.EXIT_OK)

        # Invalid UTF-8 bytes in checksum file fail cleanly with HandoffError (EXIT_ERROR).
        sha_path = self.cache_root / "82001_999999999999" / "shard-2.json.gz.sha256"
        sha_path.write_bytes(b"\xff\xfe\x00bad")
        with self.assertRaises(handoff.HandoffError) as ctx:
            handoff._read_expected_sha(sha_path, 2)
        self.assertEqual(ctx.exception.exit_code, handoff.EXIT_ERROR)
        self.assertIn("UTF-8", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
