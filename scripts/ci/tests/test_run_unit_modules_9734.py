#!/usr/bin/env python3
"""Parallel, fail-closed runner of the scripts/ci unit modules (#9734).

Class: a serial run of independent test modules on a multi-core runner. Invariant: the whole
scripts/ci unit discovery runs every module exactly once, fails closed, and its wall time is
bounded by the slowest module plus the queue, not by the sum.

The cells run the real runner (`scripts/ci/run_unit_modules.py`) on synthetic directories of
tiny modules: green, failing, timing out, zero tests, no `Ran` line, zero modules, a vanished
module, a stale serial entry, serial ordering and the wall-time bound. A further cell pins
that the runner's module set equals the set plain unittest discovery loads.

Run: python3 -m unittest discover -s scripts/ci/tests -p test_run_unit_modules_9734.py
Python 3.12+, standard library only.
"""
import ast
import importlib.util
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
RUNNER = REPO / "scripts" / "ci" / "run_unit_modules.py"
REAL_TESTS = REPO / "scripts" / "ci" / "tests"
SCRATCH = REPO / ".local-runs"

EXIT_OK = 0
EXIT_BAD_MODULE = 1
EXIT_USAGE = 2
SLEEP_MODULES = 6
SLEEP_S = 1.0
SLEEP_JOBS = 6
# wall < sum / 2 with jobs >= 2 (the fast-wall invariant); the margin absorbs process start cost.
WALL_FRACTION = 0.5
TIMEOUT_S = 1
HANG_S = 60
RUN_LIMIT_S = 120
SUMMARY_RE = re.compile(
    r"^SUMMARY modules=(\d+) bad=(\d+) \[(.*)\] tests=(\d+) wall=([0-9.]+)s$", re.MULTILINE)

GREEN = "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(True)\n    def test_b(self):\n        self.assertTrue(True)\n"
RED = "import unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertEqual(1, 2, 'RED-MARKER-9734')\n"
EMPTY = "import unittest\n"
NO_RAN = "import os\nos._exit(0)\n"
# rc 0 with a `Ran 0 tests` line: only the runner's own zero-test check can catch it (unittest itself exits 5).
RAN_ZERO_RC0 = "import os, sys\nsys.stderr.write('Ran 0 tests in 0.000s\\n\\nOK\\n')\nos._exit(0)\n"
HANG = "import time, unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        time.sleep(%d)\n" % HANG_S
SLEEP = "import time, unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n        time.sleep(%s)\n" % SLEEP_S


def stamped(marker_dir: Path, name: str) -> str:
    """A module that records its start and end monotonic-free wall clock times."""
    return (
        "import time, unittest\n"
        "class T(unittest.TestCase):\n"
        "    def test_a(self):\n"
        "        start = time.time()\n"
        "        time.sleep(0.4)\n"
        "        open(%r, 'w').write('%%r %%r' %% (start, time.time()))\n"
    ) % str(marker_dir / name)


def load_runner():
    spec = importlib.util.spec_from_file_location("run_unit_modules_9734", RUNNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Synthetic(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=SCRATCH, prefix="runner9734-")
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def write(self, name: str, body: str):
        (self.dir / name).write_text(body)

    def run_runner(self, *extra):
        started = time.monotonic()
        done = subprocess.run(
            [sys.executable, str(RUNNER), "--tests-dir", str(self.dir), *extra],
            cwd=REPO, capture_output=True, text=True, timeout=RUN_LIMIT_S, check=False)
        return done, time.monotonic() - started

    def summary(self, done):
        m = SUMMARY_RE.search(done.stdout)
        self.assertIsNotNone(m, "no SUMMARY line in: %r" % done.stdout[-400:])
        return int(m.group(1)), int(m.group(2)), m.group(3), int(m.group(4)), float(m.group(5))


class GreenAndRed(Synthetic):
    def test_all_green_counts_every_module_and_test(self):
        for i in range(3):
            self.write("test_g%d.py" % i, GREEN)
        done, _ = self.run_runner("--jobs", "2")
        self.assertEqual(done.returncode, EXIT_OK, done.stdout + done.stderr)
        modules, bad, names, tests, _wall = self.summary(done)
        self.assertEqual((modules, bad, names, tests), (3, 0, "", 6))
        self.assertIn("test_g0.py rc=0 Ran 2 tests", done.stdout)
        self.assertEqual(len(re.findall(r"^test_g\d\.py rc=0 ", done.stdout, re.MULTILINE)), 3)

    def test_failing_module_exits_one_and_prints_its_output_after_the_summary(self):
        self.write("test_ok.py", GREEN)
        self.write("test_red.py", RED)
        done, _ = self.run_runner("--jobs", "2")
        self.assertEqual(done.returncode, EXIT_BAD_MODULE)
        modules, bad, names, _tests, _wall = self.summary(done)
        self.assertEqual((modules, bad, names), (2, 1, "test_red.py"))
        self.assertGreater(done.stdout.index("RED-MARKER-9734"), done.stdout.index("SUMMARY"))

    def test_module_with_zero_tests_fails_closed(self):
        self.write("test_empty.py", EMPTY)
        done, _ = self.run_runner()
        self.assertEqual(done.returncode, EXIT_BAD_MODULE)
        self.assertEqual(self.summary(done)[1:3], (1, "test_empty.py"))
        self.assertIn("Ran 0 tests", done.stdout)

    def test_rc_zero_with_ran_zero_tests_fails_closed(self):
        self.write("test_ranzero.py", RAN_ZERO_RC0)
        done, _ = self.run_runner()
        self.assertEqual(done.returncode, EXIT_BAD_MODULE)
        self.assertEqual(self.summary(done)[1:3], (1, "test_ranzero.py"))

    def test_module_that_prints_no_ran_line_fails_closed(self):
        self.write("test_silent.py", NO_RAN)
        done, _ = self.run_runner()
        self.assertEqual(done.returncode, EXIT_BAD_MODULE)
        self.assertEqual(self.summary(done)[1:3], (1, "test_silent.py"))

    def test_timeout_kills_the_module_and_fails_closed(self):
        self.write("test_hang.py", HANG)
        done, elapsed = self.run_runner("--timeout", str(TIMEOUT_S))
        self.assertEqual(done.returncode, EXIT_BAD_MODULE)
        self.assertEqual(self.summary(done)[1:3], (1, "test_hang.py"))
        self.assertIn("TIMEOUT", done.stdout)
        self.assertLess(elapsed, HANG_S / 2)

    def test_timeout_with_detached_grandchild_does_not_hang(self):
        """M1 (#9734): a detached grandchild holding stdout/stderr must not block run_one past --timeout."""
        pidfile = self.dir / "grandchild.pid"
        body = (
            "import subprocess, sys, time, unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(%d)'], "
            "start_new_session=True)\n"
            "        open(%r, 'w').write(str(p.pid))\n"
            "        time.sleep(%d)\n"
        ) % (HANG_S, str(pidfile), HANG_S)
        self.write("test_detached.py", body)

        def cleanup_grandchild():
            if pidfile.exists():
                try:
                    os.kill(int(pidfile.read_text().strip()), signal.SIGKILL)
                except (OSError, ValueError):
                    pass

        self.addCleanup(cleanup_grandchild)
        done, elapsed = self.run_runner("--timeout", str(TIMEOUT_S))
        self.assertEqual(done.returncode, EXIT_BAD_MODULE, done.stdout + done.stderr)
        self.assertEqual(self.summary(done)[1:3], (1, "test_detached.py"))
        self.assertIn("TIMEOUT", done.stdout)
        self.assertLess(elapsed, HANG_S / 4, "detached grandchild blocked runner for %.1fs" % elapsed)

    def test_killpg_process_lookup_error_on_timeout_is_handled(self):
        """M1 (#9734): if child exits between TimeoutExpired and os.killpg, run_one still returns timed_out."""
        runner = load_runner()
        self.write("test_fast_exit.py", HANG)
        real_killpg = os.killpg

        def kill_then_esrch(pgid, sig):
            try:
                real_killpg(pgid, sig)
            except ProcessLookupError:
                pass
            raise ProcessLookupError(3, "No such process")

        with mock.patch.object(runner.os, "killpg", side_effect=kill_then_esrch):
            res = runner.run_one("test_fast_exit.py", self.dir, REPO, TIMEOUT_S)
        self.assertTrue(res.timed_out)
        self.assertTrue(res.bad)

    def test_workers_get_distinct_per_module_scratch_dirs(self):
        """H1 (#9734): each worker gets its own CI_UNIT_MODULE_SCRATCH and TMPDIR under .local-runs."""
        recorded = self.dir / "recorded"
        recorded.mkdir()
        for name in ("test_w1.py", "test_w2.py"):
            self.write(
                name,
                "import os, shutil, time, unittest\n"
                "from pathlib import Path\n"
                "class T(unittest.TestCase):\n"
                "    def test_iso(self):\n"
                "        s = Path(os.environ['CI_UNIT_MODULE_SCRATCH'])\n"
                "        t = Path(os.environ['TMPDIR'])\n"
                "        self.assertEqual(s, t)\n"
                "        box = s / 'shared-box'\n"
                "        shutil.rmtree(box, ignore_errors=True)\n"
                "        box.mkdir(parents=True)\n"
                "        time.sleep(0.2)\n"
                "        self.assertTrue(box.is_dir())\n"
                "        open(%r, 'w').write(str(s))\n" % str(recorded / name),
            )
        done, _ = self.run_runner("--jobs", "2")
        self.assertEqual(done.returncode, EXIT_OK, done.stdout + done.stderr)
        p1 = (recorded / "test_w1.py").read_text().strip()
        p2 = (recorded / "test_w2.py").read_text().strip()
        self.assertNotEqual(p1, p2)
        self.assertIn(".local-runs", p1)
        self.assertIn(".local-runs", p2)


class UsageErrors(Synthetic):
    def test_zero_modules_is_a_usage_error(self):
        done, _ = self.run_runner()
        self.assertEqual(done.returncode, EXIT_USAGE, done.stdout)
        self.assertNotIn("SUMMARY modules=0 bad=0", done.stdout)

    def test_missing_tests_dir_is_a_usage_error(self):
        done = subprocess.run([sys.executable, str(RUNNER), "--tests-dir", str(self.dir / "absent")],
                              cwd=REPO, capture_output=True, text=True, timeout=RUN_LIMIT_S, check=False)
        self.assertEqual(done.returncode, EXIT_USAGE)

    def test_vanished_module_is_a_discovery_error(self):
        runner = load_runner()
        self.write("test_a.py", GREEN)
        with self.assertRaises(runner.DiscoveryError):
            runner.run_modules(["test_a.py", "test_gone.py"], tests_dir=self.dir, repo=REPO,
                               jobs=2, timeout_s=RUN_LIMIT_S, serial=frozenset())

    def test_stale_serial_entry_is_a_discovery_error(self):
        runner = load_runner()
        self.write("test_a.py", GREEN)
        with self.assertRaises(runner.DiscoveryError):
            runner.run_modules(["test_a.py"], tests_dir=self.dir, repo=REPO, jobs=2,
                               timeout_s=RUN_LIMIT_S, serial=frozenset({"test_not_here"}))


class WallTime(Synthetic):
    def test_independent_modules_run_in_parallel(self):
        for i in range(SLEEP_MODULES):
            self.write("test_s%d.py" % i, SLEEP)
        done, _ = self.run_runner("--jobs", str(SLEEP_JOBS))
        self.assertEqual(done.returncode, EXIT_OK, done.stdout + done.stderr)
        wall = self.summary(done)[4]
        total = SLEEP_MODULES * SLEEP_S
        self.assertLess(wall, total * WALL_FRACTION, "wall %.1f s, serial sum %.1f s" % (wall, total))

    def test_jobs_one_is_serial(self):
        for i in range(2):
            self.write("test_s%d.py" % i, SLEEP)
        done, _ = self.run_runner("--jobs", "1")
        self.assertGreaterEqual(self.summary(done)[4], 2 * SLEEP_S)

    def test_serial_modules_start_after_the_pool_ends(self):
        runner = load_runner()
        markers = self.dir / "marks"
        markers.mkdir()
        for name in ("test_p1.py", "test_p2.py", "test_ser.py"):
            self.write(name, stamped(markers, name))
        result = runner.run_modules(["test_p1.py", "test_p2.py", "test_ser.py"], tests_dir=self.dir,
                                    repo=REPO, jobs=3, timeout_s=RUN_LIMIT_S,
                                    serial=frozenset({"test_ser"}))
        self.assertEqual(result.bad, [])
        spans = {n: tuple(float(x) for x in (markers / n).read_text().split()) for n in
                 ("test_p1.py", "test_p2.py", "test_ser.py")}
        pool_end = max(spans["test_p1.py"][1], spans["test_p2.py"][1])
        self.assertGreaterEqual(spans["test_ser.py"][0], pool_end)


class RealSuite(unittest.TestCase):
    def test_module_set_equals_plain_discovery(self):
        runner = load_runner()
        found = set(runner.discover_modules(REAL_TESTS))
        by_glob = {p.name for p in REAL_TESTS.glob("test*.py")}
        self.assertEqual(found, by_glob)
        loaded = unittest.TestLoader().discover(str(REAL_TESTS))
        names = set()

        def walk(suite):
            for item in suite:
                if isinstance(item, unittest.TestSuite):
                    walk(item)
                else:
                    names.add(type(item).__module__.rsplit(".", 1)[-1] + ".py")
        walk(loaded)
        self.assertTrue(names, "plain discovery loaded no test")
        self.assertEqual(sorted(names - found), [], "plain discovery loads modules the runner drops")

    def test_serial_modules_are_real_and_have_a_reason(self):
        runner = load_runner()
        present = {p.stem for p in REAL_TESTS.glob("test*.py")}
        for name, reason in runner.SERIAL_MODULES.items():
            self.assertIn(name, present)
            self.assertTrue(reason.strip(), name)

    def test_partition_pair_runs_concurrently_without_race(self):
        """H1 (#9734): partition unit modules that previously shared .local-runs/partition-unittests pass in parallel."""
        runner = load_runner()
        result = runner.run_modules(
            ["test_partition_test_binaries.py", "test_partition_union_6412.py"],
            tests_dir=REAL_TESTS,
            repo=REPO,
            jobs=2,
            timeout_s=RUN_LIMIT_S,
            serial=frozenset(),
        )
        self.assertEqual(result.bad, [], "\n".join(m.output[-500:] for m in result.modules if m.bad))
        self.assertGreater(result.tests, 0)

    def test_real_src_mutator_is_in_serial_modules(self):
        """H1 (#9734): modules planting probe files in real src/ run serially after the pool."""
        runner = load_runner()
        self.assertIn("test_gate_selftest_interrupt_7920", runner.SERIAL_MODULES)

    @staticmethod
    def _fixed_scratch_collisions(tests_dir: Path, serial: frozenset[str]) -> list[str]:
        """Find any two pooled test modules that bind a top-level SCRATCH* constant to the same fixed
        .local-runs/<subpath> literal without per-process isolation (env or pid)."""
        owners: dict[str, list[str]] = {}
        for path in sorted(tests_dir.glob("test*.py")):
            if path.stem in serial:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in tree.body:
                if not isinstance(node, ast.Assign):
                    continue
                if not any(isinstance(t, ast.Name) and "SCRATCH" in t.id for t in node.targets):
                    continue
                src = ast.unparse(node.value)
                if "environ" in src or "getpid" in src or "mkdtemp" in src or "TemporaryDirectory" in src:
                    continue
                m = re.search(r"""\.local-runs['"]\s*/\s*['"]([^'"]+)['"]|\.local-runs/([A-Za-z0-9_./-]+)""", src)
                if m:
                    sub = m.group(1) or m.group(2)
                    owners.setdefault(sub, []).append(path.name)
        return [f"{sub}: {sorted(mods)}" for sub, mods in sorted(owners.items()) if len(mods) > 1]

    def test_no_pooled_modules_share_a_fixed_scratch_subpath(self):
        """H1 ratchet (#9734): no two pooled modules bind SCRATCH to the same static .local-runs/<subpath>."""
        runner = load_runner()
        self.assertEqual(self._fixed_scratch_collisions(REAL_TESTS, frozenset(runner.SERIAL_MODULES)), [])
        # Prove the ratchet catches a duplicate pair.
        SCRATCH.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="ratchet9734-") as td:
            d = Path(td)
            (d / "test_a.py").write_text("SCRATCH = REPO / '.local-runs' / 'dup-dir'\n")
            (d / "test_b.py").write_text("SCRATCH = REPO / '.local-runs' / 'dup-dir'\n")
            self.assertEqual(
                self._fixed_scratch_collisions(d, frozenset()),
                ["dup-dir: ['test_a.py', 'test_b.py']"],
            )


if __name__ == "__main__":
    unittest.main()
