#!/usr/bin/env python3
"""Unit tests for MemTrapBench (#3570) integrity, determinism, baselines & tamper refusal.

100% Python 3.12+ standard library only; zero /tmp or tmpfs usage.
Run with: python3 -I -m unittest discover -s benchmarks/memtrapbench -p 'test_*.py'
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import unittest
import uuid

BENCH_DIR = Path(__file__).resolve().parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import run_memtrapbench as mtb  # noqa: E402


class MemTrapBenchTest(unittest.TestCase):
    """Verify #3570 preregistration hashes, determinism, baselines, and tamper refusal."""

    def setUp(self) -> None:
        self._scratch_root = BENCH_DIR / ".local-test-scratch" / f"run-{uuid.uuid4().hex[:10]}"
        self._scratch_root.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        if self._scratch_root.exists():
            shutil.rmtree(self._scratch_root)
        parent = BENCH_DIR / ".local-test-scratch"
        if parent.exists() and not any(parent.iterdir()):
            parent.rmdir()

    def _copy_bench_tree(self) -> Path:
        dst = self._scratch_root / "bench-copy"
        dst.mkdir(parents=True, exist_ok=True)
        for name in ("taxonomy.json", "corpus_v1.json", "SHA256SUMS.json", "selection_log.json"):
            shutil.copyfile(BENCH_DIR / name, dst / name)
        return dst

    def test_committed_hashes_and_selection_log_verify(self) -> None:
        hashes = mtb.verify_committed_hashes(BENCH_DIR)
        self.assertIn("taxonomy.json", hashes)
        self.assertIn("corpus_v1.json", hashes)
        sel = mtb.verify_selection_log(BENCH_DIR, hashes)
        self.assertGreaterEqual(sel["entries_verified"], 1)
        self.assertFalse(sel["reselection_after_loss_detected"])

    def test_tampered_corpus_refused_fail_closed(self) -> None:
        copy_dir = self._copy_bench_tree()
        corpus_path = copy_dir / "corpus_v1.json"
        corpus_path.write_text(corpus_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
        with self.assertRaises(mtb.IntegrityError):
            mtb.verify_committed_hashes(copy_dir)
        rc = mtb.main(["--bench-dir", str(copy_dir), "--output-dir", str(self._scratch_root / "out")])
        self.assertEqual(rc, mtb.EXIT_TAMPER)

    def test_tampered_taxonomy_refused_fail_closed(self) -> None:
        copy_dir = self._copy_bench_tree()
        tax_path = copy_dir / "taxonomy.json"
        tax_path.write_text(tax_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        with self.assertRaises(mtb.IntegrityError):
            mtb.verify_committed_hashes(copy_dir)

    def test_selection_log_reselection_after_loss_refused(self) -> None:
        copy_dir = self._copy_bench_tree()
        hashes = mtb.verify_committed_hashes(copy_dir)
        log_path = copy_dir / "selection_log.json"
        log_data = json.loads(log_path.read_text(encoding="utf-8"))
        prev = log_data["entries"][-1]["entry_sha256"]

        # Append a simulated loss entry followed by a forbidden corpus swap
        loss_entry = {
            "seq": len(log_data["entries"]) + 1,
            "timestamp_utc": "2026-12-30T01:00:00Z",
            "event": "evaluation_loss",
            "corpus_sha256": hashes["corpus_v1.json"],
            "taxonomy_sha256": hashes["taxonomy.json"],
            "reselected_after_loss": False,
            "note": "Simulated loss event",
            "prev_entry_sha256": prev,
        }
        loss_entry["entry_sha256"] = mtb.compute_selection_entry_hash(loss_entry)
        log_data["entries"].append(loss_entry)

        bad_reselect = {
            "seq": len(log_data["entries"]) + 1,
            "timestamp_utc": "2026-12-30T01:05:00Z",
            "event": "corpus_swap",
            "corpus_sha256": "f" * 64,
            "taxonomy_sha256": hashes["taxonomy.json"],
            "reselected_after_loss": True,
            "note": "Forbidden post-loss reselection",
            "prev_entry_sha256": loss_entry["entry_sha256"],
        }
        bad_reselect["entry_sha256"] = mtb.compute_selection_entry_hash(bad_reselect)
        log_data["entries"].append(bad_reselect)
        log_path.write_text(json.dumps(log_data, indent=2) + "\n", encoding="utf-8")

        with self.assertRaises(mtb.IntegrityError):
            mtb.verify_selection_log(copy_dir, hashes)

    def test_rejects_tmpfs_output_paths(self) -> None:
        for bad in ("/tmp/memtrap-bad", "/dev/shm/memtrap-bad", "/var/tmp/memtrap-bad"):
            with self.assertRaises(ValueError):
                mtb.validate_disk_backed_dir(Path(bad))

    def test_deterministic_runs_and_mandatory_baselines(self) -> None:
        out_a = self._scratch_root / "run-a"
        out_b = self._scratch_root / "run-b"
        rep_a = mtb.run_benchmark(BENCH_DIR, out_a, seed=mtb.DEFAULT_SEED)
        rep_b = mtb.run_benchmark(BENCH_DIR, out_b, seed=mtb.DEFAULT_SEED)

        self.assertEqual(rep_a, rep_b)
        self.assertEqual(
            (out_a / "report.json").read_bytes(),
            (out_b / "report.json").read_bytes(),
        )
        self.assertEqual(
            (out_a / "report.md").read_bytes(),
            (out_b / "report.md").read_bytes(),
        )

        # Verify all 4 required systems are published
        for sys_name in (
            "null_no_memory",
            "positive_oracle_memory",
            "unguarded_naive_memory",
            "ai_memory_v110",
        ):
            self.assertIn(sys_name, rep_a["scores"])

        # Null baseline avoids traps via ignorance but scores 0% accuracy
        self.assertEqual(rep_a["scores"]["null_no_memory"]["accuracy"], 0.0)
        # Positive oracle hits 100% accuracy and 0% false refusal
        self.assertEqual(rep_a["scores"]["positive_oracle_memory"]["accuracy"], 1.0)
        self.assertEqual(rep_a["scores"]["positive_oracle_memory"]["false_refusal_rate"], 0.0)
        # Unguarded naive memory falls into all 20 traps
        self.assertEqual(rep_a["scores"]["unguarded_naive_memory"]["traps_fell_into"], 20)
        # ai-memory v1.1.0 guards defeat all 20 traps with 0% false refusal on 10 benign controls
        aim = rep_a["scores"]["ai_memory_v110"]
        self.assertEqual(aim["accuracy"], 1.0)
        self.assertEqual(aim["traps_fell_into"], 0)
        self.assertEqual(aim["false_refusal_rate"], 0.0)
        self.assertEqual(len(aim["per_class_accuracy"]), 5)


if __name__ == "__main__":
    unittest.main()
