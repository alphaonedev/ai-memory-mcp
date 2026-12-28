#!/usr/bin/env python3
"""Campaign P report and refusal ratchets; stdlib, no server or stress workers."""

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399

SIBLING_PROG = "test_overload_campaign_7028"
SIBLING_EXIT_LOAD_REFUSED = 3
MODULE = Path(__file__).with_name("overload_campaign.py")
try:
    CAMPAIGN = _load_sibling("overload_campaign.py", "overload_campaign")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "overload_campaign.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)
SCRATCH = MODULE.parents[2] / ".local-runs" / "overload"


def fixture():
    """Recorded-shaped observations, explicitly synthetic (not campaign evidence)."""
    samples = {kind: {"histogram": Counter({1: 100}), "status": Counter({"200": 100})}
               for kind in CAMPAIGN.OPERATIONS}
    return {"backend": "sqlite", "clients": 50, "duration_seconds": 30,
            "operations": CAMPAIGN.summarize(samples), "late_successes": {},
            "shed_delta": 0, "integrity": {"ok": True}, "probe_status": 200,
            "probe_ms": 2, "shed_stable": True, "inflight_after": 0,
            "fd_peak": 100, "fd_limit": 1024,
            "rss_peak_kib": 32000, "cleanup_ok": True}


class Reports(unittest.TestCase):
    def test_nearest_rank_upper_buckets(self):
        self.assertEqual(CAMPAIGN.quantile(Counter({1: 95, 8: 4, 20: 1}), 99), 8)
        self.assertEqual(CAMPAIGN.quantile(Counter({1: 95, 8: 4, 20: 1}), 50), 1)
        self.assertIsNone(CAMPAIGN.quantile(Counter(), 99))

    def test_all_documented_bounds_pass_honestly(self):
        result = CAMPAIGN.evaluate(fixture())
        self.assertTrue(result["all_bounds_hold"])
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["cells"], {"P2a": "PASS", "P2c": "PASS", "P2e": "PASS", "P2g": "PASS"})

    def test_postgres_backend_maps_to_pg_cells(self):
        report = fixture()
        report["backend"] = "postgres"
        result = CAMPAIGN.evaluate(report)
        self.assertTrue(result["all_bounds_hold"])
        self.assertEqual(result["cells"], {"P2b": "PASS", "P2d": "PASS", "P2f": "PASS", "P2h": "PASS"})

    def test_subscribe_p99_and_rss_and_inflight_ceilings_fail_closed(self):
        report = fixture()
        report["operations"]["subscribe"]["latency_ms_upper"]["p99"] = 150
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")
        report = fixture()
        report["rss_peak_kib"] = CAMPAIGN.RSS_LIMIT_KIB
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")
        for bad_inflight in (None, 1):
            report = fixture()
            report["inflight_after"] = bad_inflight
            res = CAMPAIGN.evaluate(report)
            self.assertEqual(res["verdict"], "FINDING")
            self.assertEqual(res["cells"]["P2e"], "FINDING")

    def test_reconcile_postgres_verifies_receipts_and_catches_phantom_or_refused(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="pg-rec-") as td:
            d = Path(td)
            acks = d / "acks.jsonl"
            refused = d / "refused.jsonl"
            content = "hello pg"
            sha = hashlib.sha256(content.encode()).hexdigest()
            acks.write_text(json.dumps({"id": "id-1", "title": "t-1", "sha256": sha}) + "\n")
            refused.write_text(json.dumps({"title": "t-refused"}) + "\n")
            t_b64 = base64.b64encode(b"t-1").decode()
            c_b64 = base64.b64encode(content.encode()).decode()
            with patch.object(CAMPAIGN, "_pg_query", return_value=(0, f"id-1\t{t_b64}\t{c_b64}\n")):
                ok = CAMPAIGN.reconcile_postgres(d / "pg.url", acks, "ns", refused)
                self.assertTrue(ok["ok"], ok)
            ref_b64 = base64.b64encode(b"t-refused").decode()
            with patch.object(CAMPAIGN, "_pg_query",
                              return_value=(0, f"id-1\t{t_b64}\t{c_b64}\nid-2\t{ref_b64}\t{c_b64}\n")):
                bad = CAMPAIGN.reconcile_postgres(d / "pg.url", acks, "ns", refused)
                self.assertFalse(bad["ok"])
                self.assertEqual(bad["phantom_rows"], 1)
                self.assertEqual(bad["refused_but_present"], 1)

    def test_one_shed_cannot_excuse_slow_successes(self):
        report = fixture()
        report["shed_delta"] = 1
        report["operations"]["store"]["latency_ms_upper"]["p99"] = 500
        report["late_successes"]["store"] = 20
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")

    def test_silent_queue_fails_even_without_late_success_count(self):
        report = fixture()
        report["operations"]["recall"]["latency_ms_upper"]["p99"] = 500
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")

    def test_refusals_are_distinct_from_unexpected_responses(self):
        report = fixture()
        report["shed_delta"] = 100
        report["operations"]["store"]["status"] = {"503": 100}
        self.assertEqual(CAMPAIGN.evaluate(report)["faults"], [])
        report["operations"]["store"]["status"] = {"other": 100}
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")

    def test_no_traffic_is_not_success(self):
        report = fixture()
        report["operations"]["store"]["count"] = 0
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")

    def test_missing_and_exceeded_resources_fail(self):
        for name, value in (("fd_peak", None), ("fd_peak", 1024), ("rss_peak_kib", None)):
            with self.subTest(name=name, value=value):
                report = fixture()
                report[name] = value
                result = CAMPAIGN.evaluate(report)
                self.assertEqual(result["verdict"], "FINDING")
                self.assertEqual(result["cells"]["P2g"], "FINDING")

    def test_recovery_requires_non_exempt_success_and_stable_counter(self):
        for name, value in (("probe_status", 503), ("shed_stable", False), ("probe_ms", 60000)):
            report = fixture()
            report[name] = value
            self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")

    def test_cleanup_must_be_proven(self):
        report = fixture()
        report["cleanup_ok"] = False
        self.assertEqual(CAMPAIGN.evaluate(report)["verdict"], "FINDING")

    def test_markdown_carries_observations_and_sources(self):
        result = CAMPAIGN.markdown(fixture())
        self.assertIn("PERFORMANCE.md:69", result)
        self.assertIn("Clients: 50", result)
        self.assertIn("'p99': 1", result)

    def test_first_wave_preserves_mix_at_every_tier(self):
        mix = (60, 30, 10)
        for clients in CAMPAIGN.TIERS:
            with self.subTest(clients=clients):
                actual = Counter(CAMPAIGN.operation_for(i, 0, clients, mix)
                                 for i in range(clients))
                expected = dict(zip(CAMPAIGN.OPERATIONS,
                                    (clients * share // 100 for share in mix)))
                self.assertEqual(actual, expected)

    def test_each_client_rotates_all_operations(self):
        mix = (60, 30, 10)
        for index in (0, 14, 49):
            actual = Counter(CAMPAIGN.operation_for(index, sequence, 50, mix)
                             for sequence in range(100))
            self.assertEqual(actual, dict(zip(CAMPAIGN.OPERATIONS, mix)))

    def test_mix_validation(self):
        self.assertEqual(CAMPAIGN.parse_mix("60/30/10"), (60, 30, 10))
        with self.assertRaises(argparse.ArgumentTypeError):
            CAMPAIGN.parse_mix("60/30/0")

    def test_isolated_environment_writes_keyword_tier_config(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="iso-env-") as td:
            d = Path(td)
            env = CAMPAIGN.isolated_environment(d, "sqlite", d / "campaign.db")
            self.assertNotIn("AI_MEMORY_NO_CONFIG", env)
            self.assertEqual(env["HOME"], str(d / "home"))
            self.assertEqual(env["XDG_CONFIG_HOME"], str(d / "home" / ".config"))
            cfg = d / "home" / ".config" / "ai-memory" / "config.toml"
            self.assertEqual(
                cfg.read_text(encoding="utf-8"),
                'tier = "keyword"\n\n[limits]\nmax_memories_per_day = 10000000\n',
            )
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)

    def test_workload_store_sets_force_true(self):
        self.assertIn('"force": True', MODULE.read_text(encoding="utf-8"))


class Cleanup(unittest.TestCase):
    def test_workers_share_term_and_kill_deadlines(self):
        with patch.object(CAMPAIGN.atexit, "register"):
            group = CAMPAIGN.Children()
        children = [MagicMock(pid=n) for n in (111, 222)]
        for child in children:
            child.poll.return_value = None
            child.wait.side_effect = [subprocess.TimeoutExpired("fixture", 10), 0]
        with patch.object(CAMPAIGN.os, "killpg") as kill, patch.object(
                CAMPAIGN.time, "monotonic", side_effect=[0, 1, 10, 10, 11, 15]):
            group.stop_group(children)
        self.assertEqual(children[0].wait.call_args_list[0].kwargs["timeout"], 9)
        self.assertEqual(children[1].wait.call_args_list[0].kwargs["timeout"], 0)
        self.assertEqual(children[0].wait.call_args_list[1].kwargs["timeout"], 4)
        self.assertEqual(children[1].wait.call_args_list[1].kwargs["timeout"], 0)
        self.assertEqual(kill.call_count, 4)
        self.assertEqual(group.forced, [111, 222])

    def test_term_exit_race_is_reaped(self):
        with patch.object(CAMPAIGN.atexit, "register"):
            group = CAMPAIGN.Children()
        child = MagicMock(pid=111)
        child.poll.return_value = None
        child.wait.return_value = 0
        with patch.object(CAMPAIGN.os, "killpg", side_effect=ProcessLookupError):
            group.stop_group([child])
        child.wait.assert_called_once()
        self.assertEqual(group.forced, [])


class Integrity(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "test.db"
        self.acks = Path(self.temp.name) / "ack.jsonl"
        self.acks.write_text(json.dumps({"id": "row", "title": "title",
            "sha256": hashlib.sha256(b"payload").hexdigest()}) + "\n")
        with sqlite3.connect(self.db) as connection:
            connection.execute("CREATE TABLE memories("
                               "id TEXT, namespace TEXT, title TEXT, content TEXT)")
            connection.execute("INSERT INTO memories VALUES (?, ?, ?, ?)",
                               ("row", "campaign", "title", "payload"))
            connection.execute("INSERT INTO memories VALUES (?, ?, ?, ?)",
                               ("agent", "_agents", "agent", "system row"))

    def test_exact_acknowledged_rows_ignore_system_namespace(self):
        self.assertTrue(CAMPAIGN.reconcile(self.db, self.acks, "campaign")["ok"])

    def test_lost_write_fails(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute("DELETE FROM memories WHERE id=?", ("row",))
        self.assertFalse(CAMPAIGN.reconcile(self.db, self.acks, "campaign")["ok"])

    def test_phantom_write_fails(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute("INSERT INTO memories VALUES (?, ?, ?, ?)",
                               ("phantom", "campaign", "title", "payload"))
        self.assertFalse(CAMPAIGN.reconcile(self.db, self.acks, "campaign")["ok"])

    def test_mutated_payload_fails(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute("UPDATE memories SET content=? WHERE id=?", ("different", "row"))
        self.assertFalse(CAMPAIGN.reconcile(self.db, self.acks, "campaign")["ok"])

    def test_duplicate_ack_fails(self):
        self.acks.write_text(self.acks.read_text() * 2)
        self.assertFalse(CAMPAIGN.reconcile(self.db, self.acks, "campaign")["ok"])

    def test_refused_receipt_must_be_absent(self):
        refused = Path(self.temp.name) / "refused.jsonl"
        refused.write_text(json.dumps({"title": "refused", "status": 503,
                                      "sha256": hashlib.sha256(b"payload").hexdigest()}) + "\n")
        result = CAMPAIGN.reconcile(self.db, self.acks, "campaign", refused)
        self.assertEqual(result["refused_but_present"], 0)
        self.assertEqual(result["refused_checked"], 1)
        self.assertTrue(result["ok"])

    def test_refused_store_that_committed_is_a_finding(self):
        refused = Path(self.temp.name) / "refused.jsonl"
        for status in (503, 504):
            with self.subTest(status=status):
                refused.write_text(json.dumps({"title": "title", "status": status}) + "\n")
                result = CAMPAIGN.reconcile(self.db, self.acks, "campaign", refused)
                self.assertEqual(result["refused_but_present"], 1)
                self.assertFalse(result["ok"])

    def test_phantom_count_and_read_only_query_results_are_explicit(self):
        with sqlite3.connect(self.db) as connection:
            connection.execute("INSERT INTO memories VALUES (?, ?, ?, ?)",
                               ("phantom", "campaign", "extra", "payload"))
        result = CAMPAIGN.reconcile(self.db, self.acks, "campaign")
        self.assertEqual(result["phantom_rows"], 1)
        self.assertEqual(result["queries"][0]["sql"], "PRAGMA integrity_check")
        self.assertEqual(result["queries"][0]["rc"], 0)
        self.assertEqual(result["queries"][1]["rows"], [])

    def test_empty_workload_fails(self):
        self.acks.write_text("")
        with sqlite3.connect(self.db) as connection:
            connection.execute("DELETE FROM memories WHERE namespace=?", ("campaign",))
        self.assertFalse(CAMPAIGN.reconcile(self.db, self.acks, "campaign")["ok"])


class SignedProofs(unittest.TestCase):
    def setUp(self):
        Integrity.setUp(self)
        with sqlite3.connect(self.db) as connection:
            connection.execute("CREATE TABLE signed_events(id TEXT)")

    def run_proofs(self, rows, verifier_rc=0, mcp_response=None):
        with sqlite3.connect(self.db) as connection:
            connection.executemany("INSERT INTO signed_events VALUES (?)", [(str(n),)
                                                                                for n in range(rows)])
        directory = Path(self.temp.name)
        (directory / "acknowledged.jsonl").write_text(self.acks.read_text())
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            if "mcp" in command:
                request = json.loads(kwargs["input"].splitlines()[-1])
                self.assertEqual(request["params"]["arguments"]["link_id"], "row")
                response = mcp_response or {"jsonrpc": "2.0", "id": 2,
                                            "result": {"isError": True, "content": [{"type": "text",
                                            "text": "link_id row is not in the expected form"}]}}
                return subprocess.CompletedProcess(command, 0, json.dumps(response) + "\n", "")
            return subprocess.CompletedProcess(command, verifier_rc, "{}\n", "")

        with patch.object(CAMPAIGN.subprocess, "run", side_effect=run):
            proof = CAMPAIGN.post_run_proofs(Path("fixture-binary"), self.db, {}, directory)
        return proof, calls

    def test_zero_rows_skip_cli_but_keep_negative_control(self):
        proof, calls = self.run_proofs(0)
        self.assertTrue(proof["ok"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(proof["count_rc"], 0)
        self.assertEqual(proof["verifiers"][0]["state"], "SKIP: zero rows")
        self.assertTrue(proof["negative_control"]["observed"])

    def test_rows_require_both_cli_verifiers(self):
        proof, calls = self.run_proofs(1)
        self.assertTrue(proof["ok"])
        self.assertEqual(len(calls), 3)
        self.assertEqual([row["rc"] for row in proof["verifiers"]], [0, 0])

    def test_verifier_error_prevents_passing_proof(self):
        proof, _ = self.run_proofs(1, verifier_rc=1)
        self.assertFalse(proof["ok"])

    def test_missing_negative_control_response_prevents_pass(self):
        proof, _ = self.run_proofs(0, mcp_response={"jsonrpc": "2.0", "id": 1, "result": {}})
        self.assertFalse(proof["ok"])


class Admission(unittest.TestCase):
    def admission(self, runs, load=1, command_rc=0, disk_gib=200, memory_gib=80):
        def command(argv, **_kwargs):
            out = json.dumps(runs) if argv[0] == "gh" else "recorded fixture\n"
            return subprocess.CompletedProcess(argv, command_rc, out, "")

        memory = f"MemAvailable: {memory_gib * 1024**2} kB\n"
        disk = SimpleNamespace(f_bavail=disk_gib * 1024**3, f_frsize=1)
        with patch.object(CAMPAIGN.subprocess, "run", side_effect=command), \
                patch.object(CAMPAIGN.os, "getloadavg", return_value=(load, 1, 1)), \
                patch.object(CAMPAIGN.os, "statvfs", return_value=disk), \
                patch.object(Path, "read_text", return_value=memory):
            return CAMPAIGN.host_admission()

    def test_quiet_host_admits(self):
        self.assertTrue(self.admission([])["admitted"])

    def test_ci_and_coverage_hold(self):
        for workflow in ("CI", "Per-Module Coverage Thresholds"):
            result = self.admission([{"databaseId": 1, "name": workflow,
                                      "workflowName": workflow}])
            self.assertFalse(result["admitted"])

    def test_load_disk_memory_and_query_errors_hold(self):
        for override in ({"load": 8}, {"disk_gib": 99}, {"memory_gib": 39},
                         {"command_rc": 1}):
            with self.subTest(override=override):
                self.assertFalse(self.admission([], **override)["admitted"])

    def test_full_page_holds_in_case_ci_is_hidden(self):
        runs = [{"databaseId": n, "name": "Other", "workflowName": "Other"}
                for n in range(20)]
        self.assertFalse(self.admission(runs)["admitted"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_known_args()
    unittest.main()
