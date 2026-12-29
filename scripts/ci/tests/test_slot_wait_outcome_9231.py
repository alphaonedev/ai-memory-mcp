#!/usr/bin/env python3
"""Class invariant for #9231: a host-slot wait never ends as a red TEST failure, and the wrapper names its outcome.

The CI failure-classifier class for that outcome is tracked in #9833; this file does not test it.

Defect class pinned here: an outcome label decided from text or an exit code that something
else can also produce, and a rule held by a test that does not go red when the rule breaks.

Invariants, each a table with expected values written out by hand (none computed from the code under test):
  1. No slot ends as the named outcome infra-no-slot: one error annotation whose MESSAGE carries the token
     (a job log shows `##[error]<message>` with no title), exit code 82, a title without colon or comma.
     A runner outside host_slots.json ends as infra-unknown-runner (83). A command that itself exits with
     82, 83, 84 or 85 is reported as 84; every other code, 75 of the product binary included, passes through.
  2. The wait bound, the slot counts and the serving runners are read from the PARSED workflow and
     configuration: a decoy comment, another quoting or a second definition cannot widen them.
  3. host_slots_check.py: one error line and exit 2 on a malformed file; .yaml files, composite actions and
     `--name` in any position are covered; every call has exactly one --max-wait-secs and run text never
     writes HOST_SEMAPHORE_MAX_WAIT_SECS.
  4. R2-C, by construction: whatever the source of the wait (the flag, a repeated flag, the env key), the
     wrapper refuses a value above IDLE_SEAT_CEILING_SECS (900 s, one literal in host_slot_limits.py, read
     by both scripts), 0, negative, empty or not a plain decimal integer with exit 85, before any slot or
     command; 85 is reserved, so a refusal is never a child's exit code.
  5. #9883: both readers of host_slots.json refuse a text that nests deeper than SLOT_CONFIG_NESTING_MAX (32,
     one literal in host_slot_limits.py) with one fixed reason, by a linear scan before the JSON read, so the
     reason and the exit code are the same on Python 3.12, 3.13 and 3.14; a RecursionError maps to that reason.

Run: python3 -m unittest discover -s scripts/ci/tests
"""
import ast
import collections
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CI_DIR = REPO / 'scripts' / 'ci'
sys.path.insert(0, str(CI_DIR))
import host_semaphore as hs  # noqa: E402
import host_slots_check as hsc  # noqa: E402

SCRATCH_ROOT = REPO / '.local-runs'
CI_YML = REPO / '.github' / 'workflows' / 'ci.yml'
CONFIG = CI_DIR / 'host_slots.json'

# Written out, not read from the code under test.
EXIT_NO_SLOT = 82
EXIT_UNKNOWN_RUNNER = 83
EXIT_CHILD_RESERVED = 84
EXIT_WAIT_REFUSED = 85
EXIT_BAD_ARGUMENTS = 2
EXPECTED_WAIT_SECS = 600
IDLE_SEAT_CEILING_SECS = 900
WAIT_ENV_KEY = 'HOST_SEMAPHORE_MAX_WAIT_SECS'
# #9883: the one nesting bound of host_slots.json, decided by the readers and never by an interpreter limit
SLOT_CONFIG_NESTING_MAX = 32
NESTING_REASON = 'the slot configuration nests deeper than 32 levels'
DEEP_NESTING = 100_000  # deeper than any recursion limit; 3.12 raises RecursionError on it, 3.14 does not
SCAN_CHARS = 2_000_000  # the linear-time input of the nesting scan
SCAN_CEILING_SECS = 5.0  # wall-clock ceiling for one scan of SCAN_CHARS (about 0.3 s measured on f2)
LIMITS_MODULE = CI_DIR / 'host_slot_limits.py'
# Every producer of an exit code this wrapper's callers can see. None may use 82, 83, 84 or 85.
EXIT_CODE_PRODUCERS = {
    0: 'success', 1: 'general failure, this wrapper bad config', 2: 'bad arguments, shell misuse, host_slots_check malformed',
    3: 'load_gate refusal', 4: 'EXIT_LOAD_REFUSED of the wrappers',
    64: 'sysexits EX_USAGE', 65: 'EX_DATAERR', 66: 'EX_NOINPUT', 69: 'EX_UNAVAILABLE', 70: 'EX_SOFTWARE',
    71: 'EX_OSERR', 73: 'EX_CANTCREAT', 74: 'EX_IOERR',
    75: 'product binary src/main.rs EX_TEMPFAIL and scripts/evidence/run_cert.py',
    78: 'product binary EX_CONFIG', 86: 'test stub exit', 87: 'test stub exit',
    100: 'nextest test failure', 101: 'cargo test failure or panic', 102: 'nextest no tests',
    124: 'timeout', 125: 'docker or timeout internal', 126: 'not executable', 127: 'not found',
    130: 'SIGINT', 134: 'SIGABRT', 137: 'SIGKILL', 139: 'SIGSEGV', 143: 'SIGTERM',
}


def scratch():
    SCRATCH_ROOT.mkdir(exist_ok=True)
    return tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT))


def need(test, module, name):
    """MODULE.NAME, or an assertion failure naming it (a missing name is a red assertion, never an error)."""
    value = getattr(module, name, None)
    test.assertIsNotNone(value, '%s has no %s' % (module.__name__, name))
    return value


# The files a copy of scripts/ci needs to run host_semaphore.py and host_slots_check.py on its own.
COPIED_CI_FILES = ('host_semaphore.py', 'host_slots_check.py', 'host_slot_limits.py', 'taint_boundary.py',
                   'workflow_annotation.py', 'host_slots.json')


def copy_repo(td, replace=None, extra=None):
    """A minimal repository under TD: COPIED_CI_FILES, ci.yml and EXTRA {repo path: text}; REPLACE {file: text}."""
    repo = Path(td) / 'repo'
    (repo / 'scripts' / 'ci').mkdir(parents=True)
    (repo / '.github' / 'workflows').mkdir(parents=True)
    for name in COPIED_CI_FILES:
        if (CI_DIR / name).exists():
            (repo / 'scripts' / 'ci' / name).write_text((CI_DIR / name).read_text())
    (repo / '.github' / 'workflows' / 'ci.yml').write_text(CI_YML.read_text())
    for name, text in (replace or {}).items():
        target = repo / 'scripts' / 'ci' / name
        if text is None:
            target.unlink(missing_ok=True)
        else:
            target.write_text(text)
    for rel, text in (extra or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    return repo


HOLDER = (
    'import fcntl, os, sys, time\n'
    'fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n'
    'fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n'
    'print("held", flush=True)\n'
    'time.sleep(120)\n'
)
# The shortest wait the wrapper accepts (0 is refused since R2-C): one poll of one second.
WAIT_ONE_SEC = ('--max-wait-secs', '1', '--poll-secs', '1')


class Wrapper:
    """Runs scripts/ci/host_semaphore.py as a subprocess; independent processes hold the slot flocks."""

    def __init__(self, test, runners, slots_in_file=2, gate='linux-fed-tests', registered=None):
        self.test = test
        self.td = scratch()
        self.root = Path(self.td.name) / 'locks'
        self.gate = gate
        self.holders = []
        self.config = Path(self.td.name) / 'host_slots.json'
        cfg = {'registered_runners': registered or list(runners),
               'gates': {gate: {'slots': slots_in_file, 'label': 'x', 'serving_runners': list(runners)}}}
        self.config.write_text(json.dumps(cfg))

    def hold(self, count):
        slot_dir = self.root / self.gate
        slot_dir.mkdir(parents=True, exist_ok=True)
        for i in range(count):
            p = subprocess.Popen([sys.executable, '-I', '-c', HOLDER, str(slot_dir / ('slot-%d.lock' % i))],
                                 stdout=subprocess.PIPE, text=True)
            self.holders.append(p)
            self.test.assertEqual(p.stdout.readline().strip(), 'held')

    def run(self, slots, child, runner=None, gate=None, use_config=True, wait=WAIT_ONE_SEC, env_wait=None):
        env = {k: v for k, v in os.environ.items() if k not in ('RUNNER_NAME', WAIT_ENV_KEY)}
        if runner is not None:
            env['RUNNER_NAME'] = runner
        if env_wait is not None:
            env[WAIT_ENV_KEY] = env_wait
        cmd = [sys.executable, '-I', str(CI_DIR / 'host_semaphore.py'), '--name', gate or self.gate,
               '--slots', str(slots), *wait, '--root', str(self.root), '--label', 'T']
        if use_config:
            cmd += ['--config', str(self.config)]
        done = subprocess.run(cmd + ['--'] + child, capture_output=True, text=True, env=env, timeout=60)
        return done.returncode, done.stdout

    def close(self):
        for p in self.holders:
            p.kill()
            p.wait()
            p.stdout.close()
        self.td.cleanup()


def wrapper(test, *args, **kwargs):
    w = Wrapper(test, *args, **kwargs)
    test.addCleanup(w.close)
    return w


CHILD_OK = [sys.executable, '-c', 'print("CHILD-RAN")']


def child_exit(code):
    return [sys.executable, '-c', 'print("CHILD-RAN"); raise SystemExit(%d)' % code]


def error_lines(out):
    return [ln for ln in out.splitlines() if ln.startswith('::error')]


# #9846: the one refusal of a --name that names no gate of the loaded slot configuration, written out by hand
U_REFUSED = ("::error title=infra unknown-runner::[#7914 semaphore] 'T': infra-unknown-runner: %s; "
             "no slot taken, no command ran; exit 83")
U_GATE = U_REFUSED % "'%s' is not a gate of the slot configuration"


class WrapperOutcome(unittest.TestCase):
    # (slots held and asked for, serving runners listed, expected "N serving runners" text)
    NO_SLOT_TABLE = [(1, ['a'], 1), (2, ['a', 'b'], 2), (3, ['a', 'b'], 2), (4, ['a', 'b'], 2), (2, ['a', 'b', 'c', 'd'], 4)]

    def test_no_slot_table_pins_the_whole_line_and_the_runner_count(self):
        for slots, runners, expected_runners in self.NO_SLOT_TABLE:
            with self.subTest(slots=slots, runners=len(runners)):
                w = wrapper(self, runners, slots_in_file=slots)
                w.hold(slots)
                rc, out = w.run(slots, CHILD_OK)
                self.assertEqual(rc, 82, out)
                self.assertNotIn('CHILD-RAN', out)
                self.assertEqual(error_lines(out), [
                    "::error title=infra no-slot::[#7914 semaphore] 'T': infra-no-slot: no slot free after 1s "
                    "(all %d slots busy on this host, %d serving runners); no test ran, this is an "
                    "infrastructure outcome, not a test failure; exit 82" % (slots, expected_runners)])

    def test_title_has_no_colon_or_comma_so_no_property_escape_reaches_the_ui(self):
        w = wrapper(self, ['a'], slots_in_file=1)
        w.hold(1)
        _, out = w.run(1, CHILD_OK)
        title = re.match(r'::error title=([^:]*)::', error_lines(out)[0])
        self.assertIsNotNone(title, out)
        self.assertEqual(title.group(1), 'infra no-slot')
        self.assertNotIn('\\x3a', out.split('::', 2)[1])
        self.assertNotIn('%3A', out)

    def test_unconfigured_gate_is_refused_before_the_wait(self):
        # #9846: was exit 82 after a wait with "unknown serving runners"; an unknown gate never waits for a slot
        w = wrapper(self, ['a'], slots_in_file=1)
        w.gate = 'not-in-the-config'
        w.hold(1)
        rc, out = w.run(1, CHILD_OK)
        self.assertEqual(rc, 83, out)
        self.assertEqual(error_lines(out), [U_GATE % 'not-in-the-config'])

    def test_a_free_slot_runs_the_command_after_one_marker_line(self):
        for slots, held in ((1, 0), (2, 1), (3, 2), (4, 3)):
            with self.subTest(slots=slots):
                w = wrapper(self, ['a'], slots_in_file=slots)
                w.hold(held)
                rc, out = w.run(slots, CHILD_OK)
                self.assertEqual(rc, 0, out)
                self.assertEqual(error_lines(out), [])
                marker = "[#7914 semaphore] 'T': slot-acquired"
                lines = out.splitlines()
                self.assertEqual(lines.count(marker), 1, out)
                self.assertLess(lines.index(marker), lines.index('CHILD-RAN'))

    def test_child_code_75_of_the_product_binary_passes_through_unchanged(self):
        w = wrapper(self, ['a'], slots_in_file=1)
        rc, out = w.run(1, child_exit(75))
        self.assertEqual(rc, 75, out)
        self.assertEqual(error_lines(out), [])

    def test_child_codes_that_are_not_reserved_pass_through(self):
        for code in (1, 2, 3, 7, 81, 86, 88, 101, 130):
            with self.subTest(code=code):
                w = wrapper(self, ['a'], slots_in_file=1)
                rc, out = w.run(1, child_exit(code))
                self.assertEqual(rc, code, out)

    def test_child_exiting_with_a_reserved_code_is_reported_as_84_with_an_annotation(self):
        for code in (82, 83, 84, 85):
            with self.subTest(code=code):
                w = wrapper(self, ['a'], slots_in_file=1)
                rc, out = w.run(1, child_exit(code))
                self.assertEqual(rc, 84, out)
                self.assertEqual(error_lines(out), [
                    "::error title=infra reserved-code::[#7914 semaphore] 'T': infra-reserved-code: the command "
                    "exited with %d, a code reserved for wrapper outcomes; reported as 84" % code])

    def test_unlisted_runner_ends_as_unknown_runner_and_never_runs_the_command(self):
        w = wrapper(self, ['f2-linux-fed', 'f2-linux-fed-2'], slots_in_file=2)
        rc, out = w.run(2, CHILD_OK, runner='rogue-runner')
        self.assertEqual(rc, 83, out)
        self.assertNotIn('CHILD-RAN', out)
        self.assertEqual(error_lines(out), [
            "::error title=infra unknown-runner::[#7914 semaphore] 'T': infra-unknown-runner: runner "
            "'rogue-runner' is not a serving runner of gate 'linux-fed-tests' in host_slots.json; "
            "no test ran; exit 83"])

    def test_registered_but_not_serving_runner_is_refused_too(self):
        w = wrapper(self, ['f2-linux-fed'], slots_in_file=1, registered=['f2-linux-fed', 'f2-linux-fed-3'])
        rc, out = w.run(1, CHILD_OK, runner='f2-linux-fed-3')
        self.assertEqual(rc, 83, out)

    def test_listed_runner_and_unset_runner_name_run_the_command(self):
        for runner in ('f2-linux-fed-2', None):
            with self.subTest(runner=runner):
                w = wrapper(self, ['f2-linux-fed', 'f2-linux-fed-2'], slots_in_file=2)
                rc, out = w.run(2, CHILD_OK, runner=runner)
                self.assertEqual(rc, 0, out)
                self.assertIn('CHILD-RAN', out)

    def test_an_unconfigured_gate_is_refused_whatever_the_runner(self):
        # #9846: was exit 0 (the runner check was skipped and the command ran under a gate no config holds)
        for runner in ('anything', 'a', None):
            with self.subTest(runner=runner):
                w = wrapper(self, ['a'], slots_in_file=1)
                w.gate = 'not-in-the-config'
                rc, out = w.run(1, CHILD_OK, runner=runner)
                self.assertEqual(rc, 83, out)
                self.assertNotIn('CHILD-RAN', out)
                self.assertFalse((w.root / 'not-in-the-config').exists())

    def test_the_shipped_config_lists_the_runner_seen_in_the_real_no_slot_job(self):
        cfg = json.loads(CONFIG.read_text())
        self.assertIn('f2-linux-fed-4', cfg['registered_runners'])  # run 44292743356 job 134771214198
        # #9846: gate_runners is the one loader of the configuration; it refuses, never reports "unknown"
        self.assertEqual(hs.gate_runners(['linux-fed-tests']), (['f2-linux-fed', 'f2-linux-fed-2'], None))
        self.assertFalse(hasattr(hs, 'serving_runners'))


class UnknownGateRefused(unittest.TestCase):
    """#9846: --name must be one gate of the loaded host_slots.json; otherwise exit 83 before any slot or command.

    Every row asserts the exact one error line, exit 83, no lock root created, no command run and no traceback.
    """
    GOOD = {'registered_runners': ['a'], 'gates': {'g': {'slots': 1, 'label': 'x', 'serving_runners': ['a']}}}
    # (row id, config bytes or None for no file, a directory, the --name values, expected reason): by hand
    ROWS = [
        ('absent name', GOOD, ['bogus'], "'bogus' is not a gate of the slot configuration"),
        ('absent name, case differs', GOOD, ['G'], "'G' is not a gate of the slot configuration"),
        ('missing config', None, ['g'], 'the slot configuration cannot be read (FileNotFoundError)'),
        ('config is a directory', 'DIR', ['g'], 'the slot configuration cannot be read (IsADirectoryError)'),
        ('not json', b'{"gates": ', ['g'], 'the slot configuration is not valid UTF-8 JSON'),
        ('not utf-8', b'\xff\xfe{}', ['g'], 'the slot configuration is not valid UTF-8 JSON'),
        # #9883: the nesting bound decides, the same on 3.12, 3.13 and 3.14 (no RecursionError is relied on)
        ('nesting at the bound', b'[' * 32 + b']' * 32, ['g'], 'the slot configuration has no gates object'),
        ('nesting one past the bound', b'[' * 33 + b']' * 33, ['g'], NESTING_REASON),
        ('object nesting one past the bound', b'{"a": ' * 33 + b'1' + b'}' * 33, ['g'], NESTING_REASON),
        ('mixed nesting one past the bound', b'{"gates": ' + b'[' * 32 + b']' * 32 + b'}', ['g'], NESTING_REASON),
        ('nesting 100000 levels', b'[' * DEEP_NESTING + b']' * DEEP_NESTING, ['g'], NESTING_REASON),
        ('nesting 100000 levels, never closed', b'[' * DEEP_NESTING, ['g'], NESTING_REASON),
        ('brackets inside a string do not nest', b'{"gates": "' + b'[' * 100 + b'"}', ['g'],
         'the slot configuration has no gates object'),
        ('an escaped quote does not end the string', b'{"gates": "\\"' + b'[' * 100 + b'"}', ['g'],
         'the slot configuration has no gates object'),
        ('an escaped backslash ends before the quote', b'{"gates": "\\\\", "x": ' + b'[' * 33 + b']' * 33 + b'}',
         ['g'], NESTING_REASON),
        ('not utf-8 and deep', b'\xff' + b'[' * 33, ['g'], 'the slot configuration is not valid UTF-8 JSON'),
        ('siblings do not add depth', b'[' + b','.join([b'[]'] * 40) + b']', ['g'], 'the slot configuration has no gates object'),
        ('top level is a list', b'[]', ['g'], 'the slot configuration has no gates object'),
        ('no gates key', b'{"registered_runners": []}', ['g'], 'the slot configuration has no gates object'),
        ('gates is a list', b'{"gates": ["g"]}', ['g'], 'the slot configuration has no gates object'),
        ('gate is not an object', b'{"gates": {"g": 1}}', ['g'],
         "gate 'g' has no serving_runners list of strings in the slot configuration"),
        ('serving_runners is a string', b'{"gates": {"g": {"serving_runners": "a"}}}', ['g'],
         "gate 'g' has no serving_runners list of strings in the slot configuration"),
        ('serving_runners missing', b'{"gates": {"g": {"slots": 1}}}', ['g'],
         "gate 'g' has no serving_runners list of strings in the slot configuration"),
        ('repeated --name, last unknown', GOOD, ['g', 'bogus'], '--name is given 2 times; give it once'),
        ('repeated --name, first unknown', GOOD, ['bogus', 'g'], '--name is given 2 times; give it once'),
        ('repeated --name, equal values', GOOD, ['g', 'g'], '--name is given 2 times; give it once'),
        ('three --name', GOOD, ['g', 'g', 'g'], '--name is given 3 times; give it once'),
        # #9851 L3: a repeated key is a refusal, never "the last one wins"
        ('duplicate gate key', b'{"gates": {"g": {"serving_runners": []}, "g": {"serving_runners": ["a"]}}}', ['g'],
         'the slot configuration has a duplicate key'),
        ('duplicate top-level key', b'{"gates": {}, "gates": {"g": {"serving_runners": ["a"]}}}', ['g'],
         'the slot configuration has a duplicate key'),
        ('duplicate nested key', b'{"gates": {"g": {"serving_runners": [], "serving_runners": ["a"]}}}', ['g'],
         'the slot configuration has a duplicate key'),
        # #9851 L4: a malformed --name is an unknown gate too (exit 83, fixed reason, the name never echoed)
        ('name with a path', GOOD, ['../x'], '--name is not a plain gate name'),
        ('second name malformed', GOOD, ['g', '../x'], '--name is not a plain gate name'),
        ('name with a newline', GOOD, ['x\n'], '--name is not a plain gate name'),
    ]

    def run_wrapper(self, td, config, names, runner=None, script=None):
        cfg = Path(td) / 'cfg.json'
        if config == 'DIR':
            cfg.mkdir()
        elif isinstance(config, dict):
            cfg.write_text(json.dumps(config))
        elif config is not None:
            cfg.write_bytes(config)
        root = Path(td) / 'locks'
        marker = Path(td) / 'child-started'
        env = {k: v for k, v in os.environ.items() if k not in ('RUNNER_NAME', WAIT_ENV_KEY)}
        if runner is not None:
            env['RUNNER_NAME'] = runner
        name_args = [arg for name in names for arg in ('--name', name)]
        done = subprocess.run([sys.executable, '-I', str(script or CI_DIR / 'host_semaphore.py'), *name_args,
                               '--max-wait-secs', '1', '--poll-secs', '1', '--root', str(root), '--label', 'T',
                               '--config', str(cfg), '--', sys.executable, '-c', MARKER_CHILD, str(marker)],
                              capture_output=True, text=True, env=env, timeout=60)
        return done, root, marker

    def assert_refused(self, done, root, marker, reason):
        self.assertEqual((done.returncode, error_lines(done.stdout)), (83, [U_REFUSED % reason]),
                         done.stdout + done.stderr)
        self.assertNotIn('Traceback', done.stdout + done.stderr)
        self.assertFalse(root.exists(), 'a lock root was created')
        self.assertFalse(marker.exists(), 'the command ran')

    def test_every_row_is_refused_with_its_exact_reason(self):
        for row, config, names, reason in self.ROWS:
            for runner in (None, 'a'):
                with self.subTest(row=row, runner=runner), scratch() as td:
                    self.assert_refused(*self.run_wrapper(td, config, names, runner), reason)

    def test_a_configured_gate_still_runs_the_command(self):
        for runner in (None, 'a'):
            with self.subTest(runner=runner), scratch() as td:
                done, root, marker = self.run_wrapper(td, self.GOOD, ['g'], runner)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(error_lines(done.stdout), [])
                self.assertTrue(marker.exists())

    def test_the_refusal_comes_after_the_wait_check(self):
        # a refused wait is still exit 85 for an unknown gate: the wait is the first check (#9231 R2-C)
        with scratch() as td:
            done, root, marker = self.run_wrapper(td, None, ['bogus'])
            self.assertEqual(done.returncode, 83)
            env = {k: v for k, v in os.environ.items() if k not in ('RUNNER_NAME', WAIT_ENV_KEY)}
            env[WAIT_ENV_KEY] = '3600'
            done = subprocess.run([sys.executable, '-I', str(CI_DIR / 'host_semaphore.py'), '--name', 'bogus',
                                   '--root', str(root), '--label', 'T', '--config', str(Path(td) / 'none.json'),
                                   '--', 'true'], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual((done.returncode, done.stdout.splitlines()),
                             (85, [refused('HOST_SEMAPHORE_MAX_WAIT_SECS is above the 900 s idle seat ceiling')]))

    def test_a_bad_name_is_refused_with_83_and_never_echoed(self):
        for names in (['../x'], ['g', '../x'], ['x\n']):
            with self.subTest(names=names), scratch() as td:
                done, root, marker = self.run_wrapper(td, self.GOOD, names)
                self.assertEqual(done.returncode, EXIT_UNKNOWN_RUNNER, done.stdout + done.stderr)
                self.assertNotIn('../x', done.stdout + done.stderr)
                self.assertFalse(root.exists())

    HS, LIM = 'host_semaphore.py', 'host_slot_limits.py'
    BOUND_REMOVED = (HS, '    if _limits.nesting_exceeds(text, _limits.SLOT_CONFIG_NESTING_MAX):\n', '    if False:\n')
    # (mutant id, ((file, old text, new text), ...), a row id that goes red on 3.12, 3.13 and 3.14): each breaks one check
    MUTANTS = [
        ('name-in-gates check dropped', ((HS, '    if name not in gates:\n', '    if False:\n'),), 'absent name'),
        ('OSError tolerated', ((HS, '    except OSError as exc:\n        return',
                                '    except OSError as exc:\n        return [], None\n        return'),), 'missing config'),
        ('undecodable tolerated', ((HS, '    except UnicodeDecodeError:\n        return',
                                    '    except UnicodeDecodeError:\n        return [], None\n        return'),),
         'not utf-8'),
        ('ValueError tolerated', ((HS, '    except ValueError:\n        return',
                                   '    except ValueError:\n        return [], None\n        return'),), 'not json'),
        ('first --name checked', ((HS, '    runners, problem = gate_runners(args.name, args.config)\n',
                                   '    runners, problem = gate_runners(args.name[:1], args.config)\n'),),
         'repeated --name, last unknown'),
        # #9883: the bound decides on every interpreter; RecursionError is only the second line of defence
        ('nesting bound removed', (BOUND_REMOVED,), 'nesting one past the bound'),
        ('bound removed and RecursionError not caught',
         (BOUND_REMOVED, (HS, '    except RecursionError:\n', '    except ZeroDivisionError:\n')), 'nesting 100000 levels'),
        ('bound removed and RecursionError mapped to another reason',
         (BOUND_REMOVED, (HS, '    except RecursionError:\n        return None, NESTING_REFUSED_REASON\n',
                          '    except RecursionError:\n        return None, CONFIG_NOT_JSON_REASON\n')),
         'nesting 100000 levels'),
        ('bound raised by one', ((LIM, 'SLOT_CONFIG_NESTING_MAX = 32\n', 'SLOT_CONFIG_NESTING_MAX = 33\n'),),
         'nesting one past the bound'),
        ('bound lowered by one', ((LIM, 'SLOT_CONFIG_NESTING_MAX = 32\n', 'SLOT_CONFIG_NESTING_MAX = 31\n'),),
         'nesting at the bound'),
        ('scan off by one', ((LIM, '            if depth > bound:\n', '            if depth > bound + 1:\n'),),
         'nesting one past the bound'),
        ('objects not counted', ((LIM, "        elif ch in '[{':\n", "        elif ch in '[':\n"),),
         'object nesting one past the bound'),
        ('closers not counted', ((LIM, '            depth -= 1\n', '            depth -= 0\n'),),
         'siblings do not add depth'),
        ('strings not skipped', ((LIM, "        elif ch == '\"':\n            in_string = True\n",
                                  "        elif False:\n            in_string = True\n"),),
         'brackets inside a string do not nest'),
        ('escape not honoured', ((LIM, "            elif ch == '\\\\':\n                escaped = True\n",
                                  "            elif False:\n                escaped = True\n"),),
         'an escaped quote does not end the string'),
        ('escape never cleared', ((LIM, '            if escaped:\n                escaped = False\n',
                                   '            if escaped:\n                pass\n'),),
         'an escaped backslash ends before the quote'),
        ('gates type not checked', ((HS, '    if not isinstance(gates, dict):\n', '    if gates is None:\n'),),
         'gates is a list'),
        ('repeat check dropped', ((HS, '    if len(names) > 1:\n', '    if False:\n'),), 'repeated --name, last unknown'),
        ('runner list not checked', ((HS, '    if not (isinstance(runners, list)',
                                      '    if not (True or isinstance(runners, list)'),), 'serving_runners is a string'),
        ('duplicate keys tolerated', ((HS, "object_pairs_hook=_limits.no_duplicate_keys)", ')'),), 'duplicate gate key'),
        ('a malformed name is a bad argument', ((HS, '        return EXIT_UNKNOWN_RUNNER\n    # The gate is refused',
                                                  '        return 2\n    # The gate is refused'),), 'name with a path'),
    ]

    def test_each_mutant_of_the_check_goes_red(self):
        rows = {row: (config, names, reason) for row, config, names, reason in self.ROWS}
        for mutant, edits, row in self.MUTANTS:
            with self.subTest(mutant=mutant), scratch() as td:
                texts = {}
                for name, old, new in edits:
                    text = texts.get(name, (CI_DIR / name).read_text())
                    self.assertEqual(text.count(old), 1, 'mutant anchor %r' % old)
                    texts[name] = text.replace(old, new)
                repo = copy_repo(td, replace=texts)
                config, names, reason = rows[row]
                done, root, marker = self.run_wrapper(td, config, names,
                                                      script=repo / 'scripts' / 'ci' / 'host_semaphore.py')
                self.assertNotEqual((done.returncode, error_lines(done.stdout)), (83, [U_REFUSED % reason]),
                                    'mutant %s survived' % mutant)


class NestingBound(unittest.TestCase):
    """#9883: one named nesting bound of host_slots.json decides, never an interpreter's recursion limit.

    The invariant: for every input the refusal reason and the exit code are the same on Python 3.12, 3.13 and 3.14.
    """
    # (input text, expected nesting_exceeds at bound 32): written by hand
    TABLE = [
        ('', False),
        ('{}', False),
        ('[' * 32 + ']' * 32, False),
        ('[' * 33 + ']' * 33, True),
        ('[' * 33, True),  # never closed: the scan still stops at the opener past the bound
        ('{"a": ' * 32 + '1' + '}' * 32, False),
        ('{"a": ' * 33 + '1' + '}' * 33, True),
        ('[{' * 16 + '}]' * 16, False),
        ('[{' * 16 + '[' + ']' + '}]' * 16, True),
        ('[' + '[]' * 1000 + ']', False),
        ('"' + '[' * 100 + '"', False),
        ('"\\"' + '[' * 100 + '"', False),  # the escaped quote keeps the string open
        ('"\\\\"' + '[' * 33, True),  # an escaped backslash: the next quote ends the string
        ('"\\u005b' + '[' * 40 + '"', False),
        (']' * 10 + '[' * 33, False),  # a closer before an opener: the reader refuses this text as not JSON
        ('é[' * 33, True),  # non-ASCII text between the brackets
    ]

    def test_the_bound_and_the_reason_are_the_written_values(self):
        self.assertEqual(need(self, hs._limits, 'SLOT_CONFIG_NESTING_MAX'), SLOT_CONFIG_NESTING_MAX)
        self.assertEqual(need(self, hs, 'NESTING_REFUSED_REASON'), NESTING_REASON)
        self.assertEqual(need(self, hsc, 'NESTING_REFUSED_REASON'), 'host_slots.json nests deeper than 32 levels')

    def test_every_table_input_has_its_written_result(self):
        scan = need(self, hs._limits, 'nesting_exceeds')
        for text, expected in self.TABLE:
            with self.subTest(text=text[:40]):
                self.assertIs(scan(text, SLOT_CONFIG_NESTING_MAX), expected)

    def test_the_scan_is_linear_on_inputs_of_two_million_characters(self):
        scan = need(self, hs._limits, 'nesting_exceeds')
        # (shape, text of SCAN_CHARS characters, expected): the first three are scanned to the end
        shapes = [
            ('flat siblings', '[]' * (SCAN_CHARS // 2), False),
            ('one long string', '"' + 'x' * (SCAN_CHARS - 2) + '"', False),
            ('escapes in a string', '"' + '\\"' * ((SCAN_CHARS - 2) // 2) + '"', False),
            ('openers only', '[' * SCAN_CHARS, True),
        ]
        for shape, text, expected in shapes:
            with self.subTest(shape=shape):
                self.assertGreaterEqual(len(text), SCAN_CHARS - 2)
                start = time.monotonic()
                self.assertIs(scan(text, SLOT_CONFIG_NESTING_MAX), expected)
                self.assertLess(time.monotonic() - start, SCAN_CEILING_SECS)

    def test_a_recursion_error_of_the_reader_maps_to_the_bound_reason(self):
        from unittest import mock
        with scratch() as td:
            path = Path(td) / 'host_slots.json'
            path.write_text('{"gates": {}}')
            with mock.patch.object(hs.json, 'loads', side_effect=RecursionError('deep')):
                self.assertEqual(hs.gate_runners(['g'], str(path)), (None, NESTING_REASON))
                with self.assertRaises(hsc.ConfigError) as ctx:
                    hsc.load_config(path)
            self.assertEqual(str(ctx.exception), 'host_slots.json nests deeper than 32 levels')

    def test_a_configured_gate_nested_at_the_bound_still_runs_the_command(self):
        gate = b'{"slots": 1, "label": "x", "serving_runners": ["a"], "deep": ' + b'[' * 29 + b']' * 29 + b'}'
        config = b'{"registered_runners": ["a"], "gates": {"g": ' + gate + b'}}'
        for runner in (None, 'a'):
            with self.subTest(runner=runner), scratch() as td:
                done, root, marker = UnknownGateRefused.run_wrapper(self, td, config, ['g'], runner)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertTrue(marker.exists())


class ExitCodeCollisionTable(unittest.TestCase):
    def test_reserved_codes_are_the_written_values(self):
        self.assertEqual((getattr(hs, 'EXIT_NO_SLOT', None), getattr(hs, 'EXIT_UNKNOWN_RUNNER', None),
                          getattr(hs, 'EXIT_CHILD_RESERVED', None), getattr(hs, 'EXIT_WAIT_REFUSED', None)),
                         (82, 83, 84, 85))
        self.assertEqual(hs.RESERVED_EXIT_CODES, frozenset((82, 83, 84, 85)))

    def test_no_producer_in_the_table_uses_a_reserved_code(self):
        for code, who in EXIT_CODE_PRODUCERS.items():
            with self.subTest(code=code, who=who):
                self.assertNotIn(code, hs.RESERVED_EXIT_CODES)

    def test_reserved_codes_are_not_a_signal_code(self):
        self.assertTrue(all(0 < c < 128 for c in hs.RESERVED_EXIT_CODES))


def run_block(*lines, key='run'):
    """A workflow text whose one `KEY: |` literal block holds LINES (each a call line of the wrapper)."""
    return '%s: |\n' % key + ''.join('  %s\n' % line for line in lines)


class RunnerSlotTie(unittest.TestCase):
    # (registered, serving, slots, expected violation lines): written by hand
    CONFIG_TABLE = [
        (['a', 'b'], ['a', 'b'], 2, []),
        (['a', 'b'], ['a'], 2, []),
        (['a', 'b'], ['a', 'b'], 1, ['g: 2 serving runners for 1 slots']),
        (['a', 'b', 'c'], ['a', 'b', 'c'], 2, ['g: 3 serving runners for 2 slots']),
        (['a', 'b'], ['a', 'a'], 2, ['g: a serving runner is listed twice']),  # M9
        (['a', 'b'], ['a', 'z'], 2, ['g: serving runner z is not a registered runner']),
        (['a', 'a'], ['a'], 1, ['registered_runners: a runner is listed twice']),
    ]

    def cfg(self, registered, serving, slots):
        return {'registered_runners': registered,
                'gates': {'g': {'slots': slots, 'label': 'x', 'serving_runners': serving}}}

    def test_config_table(self):
        for registered, serving, slots, expected in self.CONFIG_TABLE:
            with self.subTest(registered=registered, serving=serving, slots=slots):
                self.assertEqual(hsc.config_violations(self.cfg(registered, serving, slots)), expected)

    def test_duplicate_serving_runner_is_reported_even_within_the_slot_count(self):  # M9 killer
        got = hsc.config_violations(self.cfg(['a', 'b', 'c'], ['a', 'a'], 3))
        self.assertEqual(got, ['g: a serving runner is listed twice'])

    CALL = 'exec python3 -I scripts/ci/host_semaphore.py %s --max-wait-secs 600 -- bash'
    NO_FLAG = 'workflows/w.yml: a host_semaphore.py call without exactly one --max-wait-secs'
    # #9851: --slots is required and equals the configured slot count (1 for the gate g of these rows)
    SLOTS = 'workflows/w.yml: a host_semaphore.py call whose --slots is not the configured slot count'

    def test_call_site_table(self):
        cfg = self.cfg(['a'], ['a'], 1)
        gated = {'workflows/w.yml': run_block(self.CALL % '--name g --slots 1')}
        x_gated = run_block(self.CALL % '--name g --slots 1')
        rows = [
            ('configured gate called', gated, []),
            ('--name after another flag', {'workflows/w.yml': run_block(self.CALL % '--slots 1 --name g')}, []),
            ('--name=value form', {'workflows/w.yml': run_block(self.CALL % '--slots=1 --name=g')}, []),
            ('unconfigured gate called (M11)', {'workflows/w.yml': run_block(self.CALL % '--name other --slots 1')},
             ['workflows/w.yml: calls the unconfigured gate other', 'g: configured but no workflow calls it']),
            ('configured gate never called (M12)', {'workflows/w.yml': 'run: echo hi\n'},
             ['g: configured but no workflow calls it']),
            ('a second unconfigured call beside the configured one',
             {'workflows/w.yml': run_block(self.CALL % '--name g --slots 1', self.CALL % '--slots 1 --name other')},
             ['workflows/w.yml: calls the unconfigured gate other']),
            ('.yaml workflow', {'workflows/w.yaml': run_block(self.CALL % '--name other --slots 1'),
                                'workflows/x.yml': x_gated},
             ['workflows/w.yaml: calls the unconfigured gate other']),
            ('composite action', {'actions/c/action.yml': run_block(self.CALL % '--name other --slots 1'),
                                  'workflows/x.yml': x_gated},
             ['actions/c/action.yml: calls the unconfigured gate other']),
            ('no --name', {'workflows/w.yml': run_block(self.CALL % '--slots 1'), 'workflows/x.yml': x_gated},
             ['workflows/w.yml: a host_semaphore.py call without exactly one plain --name']),
            ('variable --name', {'workflows/w.yml': run_block(self.CALL % '--name "$GATE" --slots 1'),
                                 'workflows/x.yml': x_gated},
             ['workflows/w.yml: a host_semaphore line with the character U+0022, outside the canonical call '
              'characters (letters, digits, space and _ . / = : , -)']),
            ('--name of the wrapped command is not the gate',
             {'workflows/w.yml': run_block('exec python3 scripts/ci/host_semaphore.py --name g --slots 1 '
                                           '--max-wait-secs 600 -- tool --name zz')},
             []),
            # F1 (round 1 of PR 9837), #9851: a commented call is not a call; a comment line is outside the block
            ('commented call is not a call', {'workflows/w.yml': '# python3 scripts/ci/host_semaphore.py --name other\n'
                                              + run_block(self.CALL % '--name g --slots 1')},
             ['workflows/w.yml: a host_semaphore reference outside a run: | literal block']),
            ('reference that is not a python call', {'workflows/w.yml': run_block(
                'cat scripts/ci/host_semaphore.py', self.CALL % '--name g --slots 1')},
             ['workflows/w.yml: a host_semaphore.py reference that is not a python3 call']),
            ('continued line', {'workflows/w.yml': run_block('exec python3 -I scripts/ci/host_semaphore.py \\',
                                                             '  --slots 1 --name g --max-wait-secs 600 -- x')},
             ['workflows/w.yml: a host_semaphore line with the character U+005C, outside the canonical call '
              'characters (letters, digits, space and _ . / = : , -)',
              # #9847: the shell runs the joined line, so the join is its own finding
              'workflows/w.yml: a host_semaphore line joined from two or more lines by a backslash-newline '
              'continuation (the shell runs the joined line, which is never a canonical call)',
              'g: configured but no workflow calls it']),
            # R2-C: exactly one --max-wait-secs per call (the wrapper refuses a repeat at run time too)
            ('W6 a second --max-wait-secs 3600 at the call site',
             {'workflows/w.yml': run_block(self.CALL % '--name g --slots 1 --max-wait-secs 3600')}, [self.NO_FLAG]),
            ('W6 the second one in = form',
             {'workflows/w.yml': run_block(self.CALL % '--name g --slots 1 --max-wait-secs=3600')}, [self.NO_FLAG]),
            ('no --max-wait-secs at all',
             {'workflows/w.yml': run_block('exec python3 scripts/ci/host_semaphore.py --name g --slots 1 -- bash')},
             [self.NO_FLAG]),
            ('--max-wait-secs of the wrapped command is not counted',
             {'workflows/w.yml': run_block('exec python3 scripts/ci/host_semaphore.py --name g --slots 1 '
                                           '--max-wait-secs 600 -- t --max-wait-secs 5')}, []),
            ('the only --max-wait-secs is after -- (the wrapped command)',
             {'workflows/w.yml': run_block('exec python3 scripts/ci/host_semaphore.py --name g --slots 1 '
                                           '-- t --max-wait-secs 5')}, [self.NO_FLAG]),
            # #9851: the literal --slots is the configured count; another count or none at all is a finding
            ('another --slots', {'workflows/w.yml': run_block(self.CALL % '--name g --slots 2')}, [self.SLOTS]),
            ('no --slots', {'workflows/w.yml': run_block(self.CALL % '--name g')}, [self.SLOTS]),
            ('--slots 01', {'workflows/w.yml': run_block(self.CALL % '--name g --slots 01')}, [self.SLOTS]),
        ]
        for name, texts, expected in rows:
            with self.subTest(name):
                self.assertEqual(hsc.call_site_violations(cfg, texts), expected)
        self.assertEqual(hsc.call_site_violations(cfg, gated), [])

    KEY_USE = ('%s: HOST_SEMAPHORE_MAX_WAIT_SECS is used other than as its env mapping key or a plain $ read; '
               'set it only in the one env mapping')
    EXEC = '          exec python3 -I scripts/ci/host_semaphore.py --name g --max-wait-secs "$HOST_SEMAPHORE_MAX_WAIT_SECS" -- b\n'

    def test_wait_key_in_run_text_table(self):
        """R2-C (c): the key is written only as its env mapping key or read as $KEY / ${KEY}; any other use refused."""
        w_use = self.KEY_USE % 'workflows/w.yml'
        rows = [
            ('the env mapping and a plain read', "        env:\n          HOST_SEMAPHORE_MAX_WAIT_SECS: '600'\n" + self.EXEC,
             []),
            ('the braced read', '          exec x --max-wait-secs "${HOST_SEMAPHORE_MAX_WAIT_SECS}" -- b\n', []),
            ('a comment line is not run text', '          # HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n' + self.EXEC, []),
            ('a longer name is another variable', '          HOST_SEMAPHORE_MAX_WAIT_SECS_NOTE=1\n', []),
            ('W7 assignment before the exec', '          HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n' + self.EXEC, [w_use]),
            ('export', '          export HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n', [w_use]),
            ('export of the bare name', '          export HOST_SEMAPHORE_MAX_WAIT_SECS\n', [w_use]),
            ('declare -x', '          declare -x HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n', [w_use]),
            ('readonly', '          readonly HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n', [w_use]),
            ('local', '          local HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n', [w_use]),
            ('after a semicolon', '          true; HOST_SEMAPHORE_MAX_WAIT_SECS=3600; exec x\n', [w_use]),
            ('after &&', '          true&&HOST_SEMAPHORE_MAX_WAIT_SECS=3600 exec x\n', [w_use]),
            ('append', '          HOST_SEMAPHORE_MAX_WAIT_SECS+=0\n', [w_use]),
            ('env prefix of a command', '          env HOST_SEMAPHORE_MAX_WAIT_SECS=3600 python3 x\n', [w_use]),
            ('run: one-liner', '      - run: HOST_SEMAPHORE_MAX_WAIT_SECS=3600 bash x\n', [w_use]),
            ('default-assigning expansion', '          exec x --max-wait-secs "${HOST_SEMAPHORE_MAX_WAIT_SECS:=3600}" -- b\n',
             [w_use]),
            ('read builtin', '          read HOST_SEMAPHORE_MAX_WAIT_SECS < f\n', [w_use]),
            ('printf -v', '          printf -v HOST_SEMAPHORE_MAX_WAIT_SECS 3600\n', [w_use]),
            ('unset', '          unset HOST_SEMAPHORE_MAX_WAIT_SECS\n', [w_use]),
            ('eval text', "          eval 'HOST_SEMAPHORE_MAX_WAIT_SECS=3600'\n", [w_use]),
            ('expression read', '          x: ${{ env.HOST_SEMAPHORE_MAX_WAIT_SECS }}\n', [w_use]),
            ('inline comment after code', '          true  # HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n', [w_use]),
            ('continued line', '          true \\\n            HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n', [w_use]),
            ('two uses on two lines', '          HOST_SEMAPHORE_MAX_WAIT_SECS=1\n          export HOST_SEMAPHORE_MAX_WAIT_SECS\n',
             [w_use, w_use]),
        ]
        for name, text, expected in rows:
            with self.subTest(name):
                self.assertEqual(need(self, hsc, 'wait_key_violations')({'workflows/w.yml': text}), expected)
        for rel in ('workflows/w.yaml', 'actions/c/action.yml', 'actions/c/action.yaml'):
            with self.subTest(file=rel):
                self.assertEqual(need(self, hsc, 'wait_key_violations')({rel:'          HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n' + self.EXEC}),
                                 [self.KEY_USE % rel])

    def test_wait_key_scan_is_linear_on_a_large_text(self):
        text = ('          echo "$HOST_SEMAPHORE_MAX_WAIT_SECS" ' + 'x' * 200 + '\n') * 1000
        text += '          HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n'
        self.assertGreater(len(text), 100000)
        start = time.monotonic()
        got = need(self, hsc, 'wait_key_violations')({'workflows/w.yml': text})
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertEqual(got, [self.KEY_USE % 'workflows/w.yml'])

    def test_github_texts_reads_yml_yaml_and_composite_actions(self):
        with scratch() as td:
            gh_dir = Path(td) / '.github'
            for rel in ('workflows/a.yml', 'workflows/b.yaml', 'actions/c/action.yml', 'actions/d/action.yaml'):
                (gh_dir / rel).parent.mkdir(parents=True, exist_ok=True)
                (gh_dir / rel).write_text('x: 1\n')
            (gh_dir / 'workflows' / 'note.md').write_text('no\n')
            self.assertEqual(sorted(hsc.github_texts(gh_dir)), [
                'actions/c/action.yml', 'actions/d/action.yaml', 'workflows/a.yml', 'workflows/b.yaml'])

    def test_shipped_config_and_workflows_hold(self):
        cfg = hsc.load_config()
        texts = hsc.github_texts()
        workflows = {k: v for k, v in texts.items() if k.startswith('workflows/')}
        self.assertEqual(hsc.config_violations(cfg), [])
        self.assertEqual(hsc.call_site_violations(cfg, texts), [])
        self.assertEqual(hsc.bound_violations(cfg, workflows), [])
        self.assertEqual(hsc.bound_violations(cfg, texts), [])
        self.assertEqual(need(self, hsc, 'wait_key_violations')(texts), [])

    def test_shipped_runner_to_slot_values_are_the_written_ones(self):
        cfg = json.loads(CONFIG.read_text())
        self.assertEqual(sorted(cfg['registered_runners']), [
            'f1-macos-fed', 'f1-macos-fed-2', 'f1-macos-fed-3', 'f1-macos-fed-4', 'f1-macos-fed-5',
            'f2-linux-fed', 'f2-linux-fed-2', 'f2-linux-fed-3', 'f2-linux-fed-4'])
        self.assertEqual(cfg['gates'], {'linux-fed-tests': {
            'slots': 2, 'label': 'linux-fed', 'serving_runners': ['f2-linux-fed', 'f2-linux-fed-2']}})

    def test_script_exits_zero_on_the_repository(self):
        done = subprocess.run([sys.executable, '-I', str(CI_DIR / 'host_slots_check.py')],
                              capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (0, ''))


class MalformedConfig(unittest.TestCase):
    BAD = [
        ('not json', '{nope', 'is unreadable or not JSON'),
        ('top level list', '[]', 'top level must be an object'),
        ('no registered', '{"gates": {"g": {}}}', 'registered_runners must be a list of non-empty strings'),
        ('registered not strings', '{"registered_runners": [1], "gates": {}}',
         'registered_runners must be a list of non-empty strings'),
        ('no gates', '{"registered_runners": ["a"], "gates": {}}', 'gates must be a non-empty object'),
        ('gate not object', '{"registered_runners": ["a"], "gates": {"g": 3}}', 'gate g must be an object'),
        ('slots string', '{"registered_runners": ["a"], "gates": {"g": {"slots": "2"}}}',
         'gate g: slots must be an integer from 1 to 64'),
        ('slots bool', '{"registered_runners": ["a"], "gates": {"g": {"slots": true}}}',
         'gate g: slots must be an integer from 1 to 64'),
        ('slots zero', '{"registered_runners": ["a"], "gates": {"g": {"slots": 0}}}',
         'gate g: slots must be an integer from 1 to 64'),
        ('slots huge', '{"registered_runners": ["a"], "gates": {"g": {"slots": 65}}}',
         'gate g: slots must be an integer from 1 to 64'),
        ('label missing', '{"registered_runners": ["a"], "gates": {"g": {"slots": 1}}}',
         'gate g: label must be a non-empty string'),
        ('serving not list', '{"registered_runners": ["a"], "gates": {"g": {"slots": 1, "label": "x", "serving_runners": "a"}}}',
         'gate g: serving_runners must be a list of non-empty strings'),
        ('bad gate name', '{"registered_runners": ["a"], "gates": {"g h": {}}}', "gate name 'g h' is not a plain name"),
        # #9883: the shared nesting bound decides; 3.12 raised an uncaught RecursionError here, 3.14 parsed the list
        ('nesting at the bound', '[' * 32 + ']' * 32, 'top level must be an object'),
        ('nesting one past the bound', '[' * 33 + ']' * 33, 'host_slots.json nests deeper than 32 levels'),
        ('nesting 100000 levels', '[' * DEEP_NESTING + ']' * DEEP_NESTING, 'host_slots.json nests deeper than 32 levels'),
        # #9851 L3: a key given twice in one object is malformed, never "the last one wins"
        ('duplicate top-level key', '{"registered_runners": ["a"], "registered_runners": ["a"], "gates": {}}',
         'has a duplicate key'),
        ('duplicate gate', '{"registered_runners": ["a"], "gates": {"g": {"slots": 9}, "g": {"slots": 1, "label": "x",'
                           ' "serving_runners": ["a"]}}}', 'has a duplicate key'),
    ]

    def test_each_malformed_file_is_one_named_violation_never_a_traceback(self):
        for name, text, message in self.BAD:
            with self.subTest(name), scratch() as td:
                path = Path(td) / 'host_slots.json'
                path.write_text(text)
                with self.assertRaises(hsc.ConfigError) as ctx:
                    hsc.load_config(path)
                self.assertIn(message, str(ctx.exception))

    def test_script_prints_one_line_and_exits_2_on_a_malformed_file(self):
        with scratch() as td:
            repo = Path(td) / 'repo'
            (repo / 'scripts' / 'ci').mkdir(parents=True)
            for name in ('host_slots_check.py', 'host_slot_limits.py', 'taint_boundary.py', 'workflow_annotation.py'):
                if (CI_DIR / name).exists():
                    (repo / 'scripts' / 'ci' / name).write_text((CI_DIR / name).read_text())
            (repo / 'scripts' / 'ci' / 'host_slots.json').write_text('{"registered_runners": "x", "gates": 3}')
            (repo / '.github' / 'workflows').mkdir(parents=True)
            done = subprocess.run([sys.executable, '-I', str(repo / 'scripts' / 'ci' / 'host_slots_check.py')],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 2, done.stderr)
            self.assertEqual(done.stdout.splitlines(),
                             ['host_slots_check: malformed: registered_runners must be a list of non-empty strings'])
            self.assertEqual(done.stderr, '')


class WaitBound(unittest.TestCase):
    """Invariant 2: read from the parsed workflow, so a decoy comment or other quoting cannot widen it."""

    CI = CI_YML.read_text()
    LINE = "          HOST_SEMAPHORE_MAX_WAIT_SECS: '600'\n"

    def violations(self, text, extra=None):
        texts = {'workflows/ci.yml': text}
        texts.update(extra or {})
        return hsc.bound_violations(hsc.load_config(), texts)

    def test_the_shipped_bound_is_one_definition_of_600(self):
        defs = hsc.parsed_env_values({'ci.yml': self.CI}, 'HOST_SEMAPHORE_MAX_WAIT_SECS')
        self.assertEqual(defs, [('ci.yml', '600')])
        self.assertEqual(hs.SEMAPHORE_MAX_WAIT_SECS_DEFAULT, EXPECTED_WAIT_SECS)
        self.assertLessEqual(EXPECTED_WAIT_SECS, IDLE_SEAT_CEILING_SECS)
        self.assertEqual(hsc.IDLE_SEAT_CEILING_SECS, IDLE_SEAT_CEILING_SECS)

    def test_reviewer_mutant_decoy_comment_double_quotes_3600_goes_red(self):
        self.assertIn(self.LINE, self.CI)
        mutant = self.CI.replace(
            self.LINE, "          # HOST_SEMAPHORE_MAX_WAIT_SECS: '600'\n          HOST_SEMAPHORE_MAX_WAIT_SECS: \"3600\"\n")
        self.assertEqual(self.violations(mutant), [
            'workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS 3600 is above the 900 s idle seat ceiling'])

    def test_every_quoting_form_is_read_as_its_value(self):
        for quoted, expected in (("'3600'", 3600), ('"3600"', 3600), ('3600', 3600)):
            with self.subTest(form=quoted):
                mutant = self.CI.replace(self.LINE, "          HOST_SEMAPHORE_MAX_WAIT_SECS: %s\n" % quoted)
                got = hsc.parsed_env_values({'ci.yml': mutant}, 'HOST_SEMAPHORE_MAX_WAIT_SECS')
                self.assertEqual([(f, str(v)) for f, v in got], [('ci.yml', str(expected))])
                self.assertEqual(len(self.violations(mutant)), 1)

    def test_a_second_definition_in_any_workflow_file_goes_red(self):
        other = 'name: x\njobs:\n  j:\n    runs-on: x\n    env:\n      HOST_SEMAPHORE_MAX_WAIT_SECS: "60"\n    steps: []\n'
        for fname in ('workflows/other.yml', 'workflows/other.yaml'):
            with self.subTest(file=fname):
                self.assertEqual(self.violations(self.CI, {fname: other}),
                                 ['HOST_SEMAPHORE_MAX_WAIT_SECS must be defined exactly once, found 2'])

    def test_a_missing_definition_and_a_non_integer_go_red(self):
        removed = self.CI.replace(self.LINE, '')
        self.assertEqual(self.violations(removed), ['HOST_SEMAPHORE_MAX_WAIT_SECS must be defined exactly once, found 0'])
        text = self.CI.replace(self.LINE, "          HOST_SEMAPHORE_MAX_WAIT_SECS: ${{ vars.WAIT }}\n")
        self.assertEqual(self.violations(text), [
            "workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain integer ('${{ vars.WAIT }}')"])

    def test_slot_count_in_the_workflow_must_match_the_config(self):
        mutant = self.CI.replace("&& '2' || '0'", "&& '4' || '0'")
        self.assertNotEqual(mutant, self.CI)
        got = self.violations(mutant)
        self.assertEqual(len(got), 1, got)
        self.assertIn('matches no configured slot count [2]', got[0])

    def test_workflow_slots_value_is_two(self):
        defs = hsc.parsed_env_values({'ci.yml': self.CI}, 'HOST_SEMAPHORE_SLOTS')
        self.assertEqual(len(defs), 1)
        self.assertEqual(re.findall(r"&& '(\d+)' \|\| '0'", defs[0][1]), ['2'])


def refused(reason):
    """The one stdout line of a refused wait, written out by hand."""
    return ("::error title=infra wait-refused::[#7914 semaphore] 'T': infra-wait-refused: %s; "
            "no slot taken, no command ran; exit 85" % reason)


F_ABOVE = refused('--max-wait-secs is above the 900 s idle seat ceiling')
F_ZERO = refused('--max-wait-secs is 0; the wait is at least 1 s')
F_NEGATIVE = refused('--max-wait-secs is negative')
F_NOT_INT = refused('--max-wait-secs is not a plain decimal integer')
F_EMPTY = refused('--max-wait-secs is empty')
E_ABOVE = refused('HOST_SEMAPHORE_MAX_WAIT_SECS is above the 900 s idle seat ceiling')
E_ZERO = refused('HOST_SEMAPHORE_MAX_WAIT_SECS is 0; the wait is at least 1 s')
E_NEGATIVE = refused('HOST_SEMAPHORE_MAX_WAIT_SECS is negative')
E_NOT_INT = refused('HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain decimal integer')
E_EMPTY = refused('HOST_SEMAPHORE_MAX_WAIT_SECS is empty')
MARKER_CHILD = 'import sys; open(sys.argv[1], "w").close(); print("CHILD-RAN")'


class RunTimeCeiling(unittest.TestCase):
    """R2-C (b): the wrapper refuses every effective wait above the ceiling, whatever its source, before any slot or
    child; the refusal has its own code 85, so it is never mistaken for a child that exits 2."""

    # (--max-wait-secs values, HOST_SEMAPHORE_MAX_WAIT_SECS or None for unset, exit code, error lines): by hand
    TABLE = [
        (['901'], None, 85, [F_ABOVE]),
        (['3600'], None, 85, [F_ABOVE]),
        (['0'], None, 85, [F_ZERO]),
        (['-1'], None, 85, [F_NEGATIVE]),
        (['abc'], None, 85, [F_NOT_INT]),
        ([''], None, 85, [F_EMPTY]),
        (['900 '], None, 85, [F_NOT_INT]),
        ([' 900'], None, 85, [F_NOT_INT]),
        (['0900'], None, 85, [F_NOT_INT]),
        (['+5'], None, 85, [F_NOT_INT]),
        (['1e3'], None, 85, [F_NOT_INT]),
        (['6.5'], None, 85, [F_NOT_INT]),
        (['०९'], None, 85, [F_NOT_INT]),  # Devanagari digits: int() takes them, the wrapper does not
        (['9' * 100000], None, 85, [F_ABOVE]),  # above the ceiling by length, never converted
        (['900'], None, 0, []),
        (['600'], None, 0, []),
        (['1'], None, 0, []),
        (['600', '3600'], None, 85, [refused('--max-wait-secs is given 2 times; give it once')]),
        (['600', '600'], None, 85, [refused('--max-wait-secs is given 2 times; give it once')]),
        (['1', '2', '3'], None, 85, [refused('--max-wait-secs is given 3 times; give it once')]),
        ([], '3600', 85, [E_ABOVE]),
        ([], '901', 85, [E_ABOVE]),
        ([], '', 85, [E_EMPTY]),
        ([], '0', 85, [E_ZERO]),
        ([], '-5', 85, [E_NEGATIVE]),
        ([], 'x', 85, [E_NOT_INT]),
        ([], '600 ', 85, [E_NOT_INT]),
        ([], '600', 0, []),
        ([], '900', 0, []),
        ([], None, 0, []),  # neither: the 600 s default
        (['600'], '600', 0, []),
        (['600'], '300', 85, [refused('--max-wait-secs 600 differs from HOST_SEMAPHORE_MAX_WAIT_SECS 300')]),
        (['600'], '3600', 85, [E_ABOVE]),
        (['3600'], '600', 85, [F_ABOVE]),
        (['abc'], '3600', 85, [F_NOT_INT]),
        (['600', '700'], '3600', 85, [refused('--max-wait-secs is given 2 times; give it once')]),
    ]

    def run_row(self, values, env_value, runner=None):
        w = wrapper(self, ['a'], slots_in_file=1)
        marker = Path(w.td.name) / 'child-started'
        wait = [arg for value in values for arg in ('--max-wait-secs', value)] + ['--poll-secs', '1']
        rc, out = w.run(1, [sys.executable, '-c', MARKER_CHILD, str(marker)], wait=wait, env_wait=env_value, runner=runner)
        return w, marker, rc, out

    def test_refusal_table(self):
        for values, env_value, code, expected in self.TABLE:
            with self.subTest(flags=[v[:12] for v in values], env=env_value):
                w, marker, rc, out = self.run_row(values, env_value)
                self.assertEqual(rc, code, out[:500])
                self.assertEqual(error_lines(out), expected)
                if code == EXIT_WAIT_REFUSED:
                    # the child is NOT started, no slot directory is made and the refusal is the only output line
                    self.assertFalse(marker.exists())
                    self.assertFalse(w.root.exists())
                    self.assertEqual(out.splitlines(), expected)
                else:
                    self.assertTrue(marker.exists(), out)

    def test_refusal_comes_before_the_runner_check(self):
        w, marker, rc, out = self.run_row(['3600'], None, runner='rogue-runner')
        self.assertEqual((rc, out.splitlines()), (85, [F_ABOVE]))
        self.assertFalse(marker.exists())

    def test_an_abbreviated_flag_is_a_bad_argument_not_a_second_spelling(self):
        w = wrapper(self, ['a'], slots_in_file=1)
        marker = Path(w.td.name) / 'child-started'
        rc, out = w.run(1, [sys.executable, '-c', MARKER_CHILD, str(marker)], wait=['--max-wait', '3600'])
        self.assertEqual(rc, EXIT_BAD_ARGUMENTS, out)
        self.assertFalse(marker.exists())

    def test_main_called_in_process_refuses_too(self):
        import contextlib
        import io
        with scratch() as td:
            buf = io.StringIO()
            saved = os.environ.pop(WAIT_ENV_KEY, None)
            try:
                with contextlib.redirect_stdout(buf):
                    rc = hs.main(['--name', 'g', '--max-wait-secs', '3600', '--root', str(Path(td) / 'locks'),
                                  '--label', 'T', '--', 'true'])
            finally:
                if saved is not None:
                    os.environ[WAIT_ENV_KEY] = saved
            self.assertEqual((rc, buf.getvalue().splitlines()), (85, [F_ABOVE]))
            self.assertFalse((Path(td) / 'locks').exists())


class OneConstant(unittest.TestCase):
    """R2-C (a): IDLE_SEAT_CEILING_SECS is one literal in host_slot_limits.py, read by both scripts."""

    def test_limits_module_holds_the_one_literal_900(self):
        self.assertTrue(LIMITS_MODULE.is_file(), LIMITS_MODULE)
        tree = ast.parse(LIMITS_MODULE.read_text())
        values = [node.value.value for node in ast.walk(tree) if isinstance(node, ast.Assign)
                  and [getattr(t, 'id', None) for t in node.targets] == ['IDLE_SEAT_CEILING_SECS']
                  and isinstance(node.value, ast.Constant)]
        self.assertEqual(values, [900])

    def test_both_scripts_carry_the_written_value(self):
        self.assertEqual(need(self, hs, 'IDLE_SEAT_CEILING_SECS'), IDLE_SEAT_CEILING_SECS)
        self.assertEqual(need(self, hsc, 'IDLE_SEAT_CEILING_SECS'), IDLE_SEAT_CEILING_SECS)

    # Exact non-slot-limit constants in production scripts that legitimately equal 900.
    UNRELATED_900_ASSIGN = {
        ('scripts/ci/stage_hf_cache.py', 'FETCH_TIMEOUT_SECONDS'),
    }

    def test_no_other_script_holds_the_value_or_binds_the_name(self):
        """Allowlist over every .py under scripts/ outside a test/tests directory: only host_slot_limits.py."""
        offenders = []
        for path in sorted((REPO / 'scripts').rglob('*.py')):
            rel = path.relative_to(REPO).as_posix()
            parts = path.relative_to(REPO).parts
            if 'tests' in parts or 'test' in parts or path == LIMITS_MODULE:
                continue
            try:
                tree = ast.parse(path.read_text(encoding='utf-8'))
            except (SyntaxError, UnicodeDecodeError, ValueError) as exc:
                offenders.append('%s: unparsable (%s)' % (rel, type(exc).__name__))
                continue
            allowed_900_nodes = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                    names = [getattr(t, 'id', None) for t in node.targets]
                    if len(names) == 1 and (rel, names[0]) in self.UNRELATED_900_ASSIGN:
                        allowed_900_nodes.add(id(node.value))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Constant) and type(node.value) in (int, float)
                        and node.value == IDLE_SEAT_CEILING_SECS
                        and id(node) not in allowed_900_nodes):
                    offenders.append('%s:%d: the value %r' % (rel, node.lineno, node.value))
                targets = []
                if isinstance(node, ast.Assign):
                    targets = node.targets
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                    targets = [node.target]
                for target in targets:
                    if getattr(target, 'id', None) == 'IDLE_SEAT_CEILING_SECS' and not (
                            isinstance(node, ast.Assign) and isinstance(node.value, ast.Attribute)
                            and node.value.attr == 'IDLE_SEAT_CEILING_SECS'):
                        offenders.append('%s:%d: binds IDLE_SEAT_CEILING_SECS to its own value' % (rel, node.lineno))
                if isinstance(node, ast.ImportFrom) and node.module != 'host_slot_limits' and any(
                        alias.name == 'IDLE_SEAT_CEILING_SECS' for alias in node.names):
                    offenders.append('%s:%d: imports IDLE_SEAT_CEILING_SECS from %s' % (rel, node.lineno, node.module))
        self.assertEqual(offenders, [])

    def test_a_changed_limits_module_moves_both_checks(self):
        self.assertTrue(LIMITS_MODULE.is_file(), LIMITS_MODULE)
        text = LIMITS_MODULE.read_text()
        lowered = text.replace('IDLE_SEAT_CEILING_SECS = 900', 'IDLE_SEAT_CEILING_SECS = 300')
        self.assertNotEqual(lowered, text)
        with scratch() as td:
            repo = copy_repo(td, replace={'host_slot_limits.py': lowered})
            env = {k: v for k, v in os.environ.items() if k not in ('RUNNER_NAME', WAIT_ENV_KEY)}
            done = subprocess.run([sys.executable, '-I', str(repo / 'scripts' / 'ci' / 'host_semaphore.py'), '--name', 'g',
                                   '--max-wait-secs', '400', '--root', str(repo / 'locks'), '--label', 'T', '--', 'true'],
                                  capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual((done.returncode, done.stdout.splitlines()),
                             (85, [refused('--max-wait-secs is above the 300 s idle seat ceiling')]))
            done = subprocess.run([sys.executable, '-I', str(repo / 'scripts' / 'ci' / 'host_slots_check.py')],
                                  capture_output=True, text=True, timeout=60)
            # #9851 / #9592: both literal call values (Run tests + Serial shard isolated binaries) and the env definition
            # are checked against the one ceiling
            self.assertEqual((done.returncode, done.stdout.splitlines()), (1, [
                'host_slots_check: workflows/ci.yml: a host_semaphore.py call whose --max-wait-secs is above the 300 s '
                'idle seat ceiling',
                'host_slots_check: workflows/ci.yml: a host_semaphore.py call whose --max-wait-secs is above the 300 s '
                'idle seat ceiling',
                'host_slots_check: workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS 600 is above the 300 s idle seat ceiling']))

    # every name the loader checked before #9883, valid
    BASE_LIMITS = ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '0'\nno_duplicate_keys = dict\n"
                   "DuplicateKeyError = ValueError\n")
    # (host_slot_limits.py text or None for absent, the cause named on stderr): by hand
    BAD_LIMITS = [
        (None, 'FileNotFoundError'),
        ('IDLE_SEAT_CEILING_SECS = "900"\n', 'TypeError'),
        ('IDLE_SEAT_CEILING_SECS = True\n', 'TypeError'),
        ('IDLE_SEAT_CEILING_SECS = 900.0\n', 'TypeError'),
        ('IDLE_SEAT_CEILING_SECS = 0\n', 'ValueError'),
        ('IDLE_SEAT_CEILING_SECS = -900\n', 'ValueError'),
        ('OTHER = 900\n', 'AttributeError'),
        ('raise RuntimeError("boom")\n', 'RuntimeError'),
        ('IDLE_SEAT_CEILING_SECS = (\n', 'SyntaxError'),
        ('class OddLoadError(Exception):\n    pass\nraise OddLoadError()\n', 'Exception'),  # an unlisted class
        # F2 (round 1 of PR 9837): the one wait grammar is loaded from the same module and checked the same way
        ('IDLE_SEAT_CEILING_SECS = 900\n', 'AttributeError'),
        ('IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = 7\n', 'TypeError'),
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = b'0|[1-9][0-9]*'\n", 'TypeError'),
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '[0-9'\n", 'ValueError'),
        # #9851 L3: the one duplicate-key hook is loaded from the same module and checked the same way
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '0'\n", 'AttributeError'),
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '0'\nno_duplicate_keys = 1\n", 'TypeError'),
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '0'\nno_duplicate_keys = dict\n", 'AttributeError'),
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '0'\nno_duplicate_keys = dict\n"
         "DuplicateKeyError = KeyError\n", 'TypeError'),
        ("IDLE_SEAT_CEILING_SECS = 900\nPLAIN_DECIMAL_PATTERN = '0'\nno_duplicate_keys = dict\n"
         "DuplicateKeyError = 'x'\n", 'TypeError'),
        # #9883: the one nesting bound and its scan are loaded from the same module and checked the same way
        (BASE_LIMITS, 'AttributeError'),
        (BASE_LIMITS + 'SLOT_CONFIG_NESTING_MAX = True\n', 'TypeError'),
        (BASE_LIMITS + 'SLOT_CONFIG_NESTING_MAX = 32.0\n', 'TypeError'),
        (BASE_LIMITS + 'SLOT_CONFIG_NESTING_MAX = 0\n', 'ValueError'),
        (BASE_LIMITS + 'SLOT_CONFIG_NESTING_MAX = 32\n', 'AttributeError'),
        (BASE_LIMITS + 'SLOT_CONFIG_NESTING_MAX = 32\nnesting_exceeds = 1\n', 'TypeError'),
    ]

    def test_an_unloadable_limits_module_refuses_with_exit_4_before_any_command(self):
        for text, cause in self.BAD_LIMITS:
            with self.subTest(cause=cause, text=text), scratch() as td:
                repo = copy_repo(td, replace={'host_slot_limits.py': text})
                marker = Path(td) / 'child-started'
                env = {k: v for k, v in os.environ.items() if k not in ('RUNNER_NAME', WAIT_ENV_KEY)}
                done = subprocess.run([sys.executable, '-I', str(repo / 'scripts' / 'ci' / 'host_semaphore.py'),
                                       '--name', 'g', '--max-wait-secs', '1', '--root', str(repo / 'locks'), '--label', 'T',
                                       '--', sys.executable, '-c', MARKER_CHILD, str(marker)],
                                      capture_output=True, text=True, env=env, timeout=60)
                self.assertEqual(done.returncode, 4, done.stdout + done.stderr)
                self.assertEqual(done.stdout.splitlines(), [
                    '::error title=host_semaphore refused::host_semaphore: refused: host_slot_limits.py next to the script '
                    'cannot be loaded'])
                self.assertEqual(done.stderr.splitlines(), [
                    'host_semaphore: refused: host_slot_limits.py next to the script cannot be loaded (%s)' % cause])
                self.assertFalse(marker.exists())


class MainReadsEveryGithubText(unittest.TestCase):
    """R2-C (c), sibling: the bound and the key check read composite actions too, not only workflows."""

    ACTION = ('name: c\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      env:\n'
              "        HOST_SEMAPHORE_MAX_WAIT_SECS: '3600'\n      run: echo hi\n")

    def run_check(self, extra):
        with scratch() as td:
            repo = copy_repo(td, extra=extra)
            done = subprocess.run([sys.executable, '-I', str(repo / 'scripts' / 'ci' / 'host_slots_check.py')],
                                  capture_output=True, text=True, timeout=60)
            return done.returncode, done.stdout.splitlines()

    def test_a_composite_action_definition_counts(self):
        self.assertEqual(self.run_check({'.github/actions/c/action.yml': self.ACTION}), (1, [
            'host_slots_check: HOST_SEMAPHORE_MAX_WAIT_SECS must be defined exactly once, found 2',
            'host_slots_check: actions/c/action.yml: HOST_SEMAPHORE_MAX_WAIT_SECS 3600 is above the 900 s idle seat ceiling']))

    def test_w7_in_a_workflow_run_script_is_reported_by_the_script(self):
        text = CI_YML.read_text()
        anchor = '            exec python3 -I scripts/ci/host_semaphore.py --name linux-fed-tests'
        self.assertIn(anchor, text)
        mutant = text.replace(anchor, '            HOST_SEMAPHORE_MAX_WAIT_SECS=3600\n' + anchor, 1)
        self.assertEqual(self.run_check({'.github/workflows/ci.yml': mutant}), (1, [
            'host_slots_check: workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is used other than as its env mapping key '
            'or a plain $ read; set it only in the one env mapping']))

    def test_w6_in_the_workflow_call_is_reported_by_the_script(self):
        text = CI_YML.read_text()
        anchor = ' --max-wait-secs 600 --label linux-fed/enterprise-fed -- '
        self.assertEqual(text.count(anchor), 1)
        mutant = text.replace(anchor, ' --max-wait-secs 600 --max-wait-secs 3600' + anchor[len(' --max-wait-secs 600'):])
        self.assertEqual(self.run_check({'.github/workflows/ci.yml': mutant}), (1, [
            'host_slots_check: workflows/ci.yml: a host_semaphore.py call without exactly one --max-wait-secs']))


SCAN_W = 'workflows/w.yml'
CALL_HEAD = 'python3 -I scripts/ci/host_semaphore.py'
SCAN_GOOD = CALL_HEAD + ' --name g --slots 1 --max-wait-secs 600 -- bash'
SCAN_OTHER = CALL_HEAD + ' --name other --slots 1 --max-wait-secs 600 -- bash'
SCAN_NO_WAIT = CALL_HEAD + ' --name g --slots 1 -- bash'
# Every expected reason is written out by hand (never taken from host_slots_check.py).
S_OTHER = 'workflows/w.yml: calls the unconfigured gate other'
S_NO_WAIT = 'workflows/w.yml: a host_semaphore.py call without exactly one --max-wait-secs'
S_NO_NAME = 'workflows/w.yml: a host_semaphore.py call without exactly one plain --name'
S_NOT_CALL = 'workflows/w.yml: a host_semaphore.py reference that is not a python3 call'
S_NOT_PLAIN = 'workflows/w.yml: a host_semaphore.py call whose --max-wait-secs is not a plain decimal integer'
S_ZERO = 'workflows/w.yml: a host_semaphore.py call whose --max-wait-secs is 0; the wait is at least 1 s'
S_ABOVE = 'workflows/w.yml: a host_semaphore.py call whose --max-wait-secs is above the 900 s idle seat ceiling'
S_NEVER = 'g: configured but no workflow calls it'
S_OUTSIDE = 'workflows/w.yml: a host_semaphore reference outside a run: | literal block'
S_DECODED = 'workflows/w.yml: the host_semaphore lines of the parsed run values differ from its run: | block lines'
S_TOKEN_AGAIN = 'workflows/w.yml: a host_semaphore.py call line that names host_semaphore again'
S_NO_COMMAND = 'workflows/w.yml: a host_semaphore.py call without a -- followed by a command'
S_NOT_YAML = '%s: a host_semaphore reference in a file that is not a .yml or .yaml workflow'
S_POSITIONAL = ('workflows/w.yml: a host_semaphore.py call with a word before its -- that is neither a wrapper '
                'flag nor its value (the wrapper would run it as the command)')


def s_char(code, wf=SCAN_W):
    """The charset finding for the character with the code point CODE (written as U+XXXX)."""
    return ('%s: a host_semaphore line with the character %s, outside the canonical call characters '
            '(letters, digits, space and _ . / = : , -)' % (wf, code))


def scan_wait(value):
    return run_block(CALL_HEAD + ' --name g --slots 1 --max-wait-secs %s -- bash' % value)


class TokenScanFailsClosed(unittest.TestCase):
    """F1 + L1 (round 1 of PR 9837), #9851: every host_semaphore token site is a canonical call or a finding."""

    CFG = {'registered_runners': ['a'], 'gates': {'g': {'slots': 1, 'label': 'x', 'serving_runners': ['a']}}}
    # (name, text of workflows/w.yml, expected findings); a row that needs the gate g called holds SCAN_GOOD too
    TABLE = [
        # the forms that must stay clean
        ('one call', run_block(SCAN_GOOD), []),
        ('./ path', run_block('python3 ./scripts/ci/host_semaphore.py --name g --slots 1 --max-wait-secs 600 -- b'), []),
        ('several no-argument flags', run_block('exec python3 -I -u -B scripts/ci/host_semaphore.py --name g '
                                                '--slots 1 --max-wait-secs 600 -- bash'), []),
        ('the = forms', run_block('python3 scripts/ci/host_semaphore.py --name=g --slots=1 --max-wait-secs=600 -- b'),
         []),
        ('the ceiling itself', scan_wait('900'), []),
        ('one second', scan_wait('1'), []),
        ('listed env names', 'env:\n  HOST_SEMAPHORE_SLOTS: 2\n  HOST_SEMAPHORE_HELD: 1\n' + run_block(SCAN_GOOD), []),
        ('a flag after the wrapped command', run_block(SCAN_GOOD + ' --max-wait-secs 5 --name zz'), []),
        ('double spaces', run_block(SCAN_GOOD.replace(' ', '  ')), []),
        ('a step list entry', 'steps:\n  - run: |\n      %s\n' % SCAN_GOOD, []),
        ('other lines in the block', run_block('echo "a; b"', SCAN_GOOD, 'echo $X'), []),
        # #9851: any character outside the canonical set is a finding naming its code point (the shell
        # operators, quotes, expansions, globs, comments and escapes the old segment code tried to read)
        ('second call after ;', run_block(SCAN_GOOD + '; ' + SCAN_OTHER), [s_char('U+003B'), S_NEVER]),
        ('second call after &&', run_block(SCAN_GOOD + ' && ' + SCAN_NO_WAIT), [s_char('U+0026'), S_NEVER]),
        ('second call after ||', run_block(SCAN_GOOD + ' || ' + SCAN_OTHER), [s_char('U+007C'), S_NEVER]),
        ('in a subshell', run_block('(%s)' % SCAN_GOOD), [s_char('U+0028'), S_NEVER]),
        ('a backtick', run_block(SCAN_GOOD + ' `id`'), [s_char('U+0060'), S_NEVER]),
        ('a variable', run_block(SCAN_GOOD.replace('600', '$W')), [s_char('U+0024'), S_NEVER]),
        ('glob *', run_block('python3 scripts/*/host_semaphore.py --name g'), [s_char('U+002A'), S_NEVER]),
        ('glob ?', run_block('python3 scripts/ci/host_semaphore.p? --name g'), [s_char('U+003F'), S_NEVER]),
        ('bracket glob', run_block('python3 scripts/ci/host_semaphore.[p]y'), [s_char('U+005B'), S_NEVER]),
        ('a trailing comment', run_block(SCAN_GOOD + '  # waits for a slot'), [s_char('U+0023'), S_NEVER]),
        ('a comment line in the block', run_block('# see scripts/ci/host_semaphore.py', SCAN_GOOD),
         [s_char('U+0023')]),
        ('a double quote', run_block(SCAN_GOOD.replace('600', '"600"')), [s_char('U+0022'), S_NEVER]),
        ('a single quote', run_block(SCAN_GOOD.replace('600', "'600'")), [s_char('U+0027'), S_NEVER]),
        ('a backslash', run_block('python3 scripts/ci/host_sema\\phore.py'), [s_char('U+005C'), S_NEVER]),
        ('a tab', run_block(SCAN_GOOD.replace(' --slots', '\t--slots')), [s_char('U+0009'), S_NEVER]),
        ('a redirect', run_block(SCAN_GOOD + ' >x'), [s_char('U+003E'), S_NEVER]),
        ('a brace', run_block(SCAN_GOOD + ' {a,b}'), [s_char('U+007B'), S_NEVER]),
        ('a sign', scan_wait('+600'), [s_char('U+002B'), S_NEVER]),
        ('Arabic-Indic digits', scan_wait('٦٠٠'), [s_char('U+0666'), S_NEVER]),
        ('Devanagari digits', scan_wait('०९'), [s_char('U+0966'), S_NEVER]),
        ('fullwidth digits', scan_wait('６００'), [s_char('U+FF16'), S_NEVER]),
        ('superscript digit', scan_wait('6²'), [s_char('U+00B2'), S_NEVER]),
        # the wait grammar
        ('leading zero', scan_wait('0600'), [S_NOT_PLAIN]),
        ('two zeros', scan_wait('00'), [S_NOT_PLAIN]),
        ('underscore digits', scan_wait('6_00'), [S_NOT_PLAIN]),
        ('zero', scan_wait('0'), [S_ZERO]),
        ('above the ceiling', scan_wait('901'), [S_ABOVE]),
        ('a huge value', scan_wait('9' * 100000), [S_ABOVE]),
        # a word that starts with - is never a value (argparse reads it as an option or a number)
        ('negative', scan_wait('-5'), [S_POSITIONAL, S_NO_WAIT]),
        ('empty before --', run_block(CALL_HEAD + ' --name g --slots 1 --max-wait-secs -- bash'), [S_NO_WAIT]),
        ('no wait', run_block(SCAN_NO_WAIT), [S_NO_WAIT]),
        ('no command after --', run_block(CALL_HEAD + ' --name g --slots 1 --max-wait-secs 600 --'), [S_NO_COMMAND]),
        ('no -- at all', run_block(CALL_HEAD + ' --name g --slots 1 --max-wait-secs 600'), [S_NO_COMMAND]),
        ('the token again after --', run_block(SCAN_GOOD + ' scripts/ci/host_semaphore.py'),
         [S_TOKEN_AGAIN, S_NEVER]),
        # references that are not calls
        ('-m module form', run_block('python3 -m scripts.ci.host_semaphore --name g --slots 1 --max-wait-secs 600 -- b'),
         [S_NOT_CALL, S_NEVER]),
        ('-m joined', run_block('python3 -mhost_semaphore --name g -- bash'), [S_NOT_CALL, S_NEVER]),
        ('cat of the script', run_block('cat scripts/ci/host_semaphore.py', SCAN_GOOD), [S_NOT_CALL]),
        ('upper case script name', run_block('python3 scripts/ci/HOST_SEMAPHORE.PY --name g --max-wait-secs 600 -- b'),
         [S_NOT_CALL, S_NEVER]),
        ('python, not python3', run_block('python scripts/ci/host_semaphore.py --name g --max-wait-secs 600 -- b'),
         [S_NOT_CALL, S_NEVER]),
        ('a flag that takes an argument', run_block('python3 -X dev scripts/ci/host_semaphore.py --name g '
                                                    '--max-wait-secs 600 -- b'), [S_NOT_CALL, S_NEVER]),
        ('another directory', run_block('python3 tools/host_semaphore.py --name g --max-wait-secs 600 -- b'),
         [S_NOT_CALL, S_NEVER]),
        ('two tokens in one word', run_block('echo host_semaphore/host_semaphore', SCAN_GOOD), [S_NOT_CALL]),
        ('an unlisted environment name', 'env:\n  HOST_SEMAPHORE_OTHER: 1\n' + run_block(SCAN_GOOD),
         ['workflows/w.yml: HOST_SEMAPHORE_OTHER is not a listed HOST_SEMAPHORE_ environment name']),
        # #9851: the token only inside a `run: |` literal block
        ('a comment-only line', '# host_semaphore.py runs here\n' + run_block(SCAN_GOOD), [S_OUTSIDE]),
        # a run value in another style: the line is outside a block, and the parsed run value holds a call line
        # the block scan did not read
        ('a plain run scalar', 'run: %s\n' % SCAN_GOOD, [S_OUTSIDE, S_DECODED, S_NEVER]),
        ('a folded run scalar', 'run: >\n  %s\n' % SCAN_GOOD, [S_OUTSIDE, S_DECODED, S_NEVER]),
        ('a single-quoted run scalar', "run: '%s'\n" % SCAN_GOOD, [S_OUTSIDE, S_DECODED, S_NEVER]),
        ('a path split by quotes', run_block('python3 scripts/ci/host_"sema"phore.py --name g'),
         [s_char('U+0022'), S_NEVER]),
        ('a path split by an empty quote', run_block("python3 scripts/ci/host_sema''phore.py --name g"),
         [s_char('U+0027'), S_NEVER]),
        ('a key', 'host_semaphore: 1\n' + run_block(SCAN_GOOD), [S_OUTSIDE]),
        ('a literal block under another key', run_block(SCAN_GOOD, key='script'), [S_OUTSIDE, S_NEVER]),
        # the parsed document disagrees with the line scan: a `run: |` line inside another block scalar
        ('a run block inside another block scalar', 'script: |\n  run: |\n    %s\n' % SCAN_GOOD, [S_DECODED]),
    ]

    def test_scan_table(self):
        for name, text, expected in self.TABLE:
            with self.subTest(name):
                self.assertEqual(hsc.call_site_violations(self.CFG, {SCAN_W: text}), expected)

    def test_every_file_kind_under_github_is_scanned(self):
        rows = [
            ({'CODEOWNERS': 'scripts/ci/host_semaphore.py @x\n'}, [S_NOT_YAML % 'CODEOWNERS']),
            ({'workflows/notes.md': 'run python3 -m host_semaphore\n'}, [S_NOT_YAML % 'workflows/notes.md']),
            ({'bin.dat': None}, ['bin.dat: not UTF-8 text, so the host_semaphore token scan cannot read it']),
        ]
        for extra, expected in rows:
            with self.subTest(sorted(extra)):
                texts = {'workflows/x.yml': run_block(SCAN_GOOD)}
                texts.update(extra)
                self.assertEqual(hsc.call_site_violations(self.CFG, texts), expected)

    def test_github_all_texts_reads_every_file(self):
        with scratch() as td:
            gh_dir = Path(td) / '.github'
            (gh_dir / 'workflows').mkdir(parents=True)
            (gh_dir / 'workflows' / 'a.yml').write_text('x: 1\n')
            (gh_dir / 'CODEOWNERS').write_text('* @x\n')
            (gh_dir / 'Dockerfile.ci').write_text('FROM x\n')
            (gh_dir / 'bin.dat').write_bytes(b'\xff\xfe')
            self.assertEqual(need(self, hsc, 'github_all_texts')(gh_dir), {
                'CODEOWNERS': '* @x\n', 'Dockerfile.ci': 'FROM x\n', 'bin.dat': None, 'workflows/a.yml': 'x: 1\n'})

    def test_the_listed_env_names_are_exact_and_no_comment_site_is_listed(self):
        """#9851: no comment line is an allowed token site any more; only these environment names are."""
        self.assertFalse(hasattr(hsc, 'COMMENT_SITES'))
        self.assertEqual(need(self, hsc, 'ENV_NAMES'),
                         ('HOST_SEMAPHORE_SLOTS', 'HOST_SEMAPHORE_MAX_WAIT_SECS', 'HOST_SEMAPHORE_HELD'))

    def test_the_shipped_github_tree_is_clean_and_every_token_site_is_accounted(self):
        cfg = hsc.load_config()
        self.assertEqual(hsc.call_site_violations(cfg, need(self, hsc, 'github_all_texts')()), [])

    def test_scan_is_linear_on_large_inputs(self):
        texts = {
            'workflows/a.yml': run_block(*['host_semaphore'] * 100000),
            'workflows/b.yml': run_block('python3 ' * 100000 + 'scripts/ci/host_semaphore.py'),
            'workflows/c.yml': run_block((SCAN_GOOD + ' ') * 20000),
            'workflows/d.yml': run_block('host_semaphore ' + '#' * 200000),
        }
        self.assertGreater(sum(len(t) for t in texts.values()), 1000000)
        start = time.monotonic()
        got = hsc.call_site_violations(self.CFG, texts)
        self.assertLess(time.monotonic() - start, 10.0)
        self.assertEqual(collections.Counter(got), collections.Counter({
            'workflows/a.yml: a host_semaphore.py reference that is not a python3 call': 100000,
            'workflows/b.yml: a host_semaphore.py reference that is not a python3 call': 1,
            'workflows/c.yml: a host_semaphore.py call line that names host_semaphore again': 1,
            s_char('U+0023', 'workflows/d.yml'): 1,
            S_NEVER: 1}))


def scan_call(args):
    return run_block(CALL_HEAD + ' %s -- bash' % args)


S_ENV_OTHER = 'workflows/w.yml: HOST_SEMAPHORE_OTHER is not a listed HOST_SEMAPHORE_ environment name'
S_FLAG_LIST = 'which is not one of --name, --max-wait-secs, --slots, --label, --poll-secs'
S_UNKNOWN = 'workflows/w.yml: a host_semaphore.py call with the flag %s, ' + S_FLAG_LIST
S_SLOTS = 'workflows/w.yml: a host_semaphore.py call whose --slots is not the configured slot count'
S_POLL = 'workflows/w.yml: a host_semaphore.py call whose --poll-secs is not a plain decimal integer'
S_NO_VALUE = 'workflows/w.yml: a host_semaphore.py call whose %s has no value'
S_REPEATED = 'workflows/w.yml: a host_semaphore.py call that gives %s more than once'
CI_CALL_ARGS = '--name g --slots 1 --max-wait-secs 600 --label linux-fed/enterprise-fed'
CI_CALL_TAIL = ' -- bash --noprofile --norc -eo pipefail .local-runs/semaphore-step'


def load_checker(source):
    """The checker module built from SOURCE, as if it were scripts/ci/host_slots_check.py (for a mutant)."""
    module = types.ModuleType('host_slots_check_mutant')
    module.__file__ = str(CI_DIR / 'host_slots_check.py')
    exec(compile(source, module.__file__, 'exec'), module.__dict__)  # noqa: S102 - the repository's own file
    return module


class ScanSegmentAndFlags(unittest.TestCase):
    """#9844, #9847 and #9851: the canonical call admits only the five wrapper flags, each with one word as its
    value; every other word before its -- is a finding, and each rule of the scan has a mutant that goes red."""

    CFG = TokenScanFailsClosed.CFG
    # (row id, text of workflows/w.yml, expected findings); every expected reason is written out by hand
    TABLE = [
        ('the CI call shape', scan_call(CI_CALL_ARGS), []),
        ('a literal poll', scan_call('--name g --slots 1 --max-wait-secs 600 --poll-secs 5'), []),
        ('a label of every canonical punctuation', scan_call('--name g --slots 1 --max-wait-secs 600 --label a:b,c.d=e'),
         []),
        ('a label with = and a one-dash value', scan_call('--name g --slots 1 --max-wait-secs 600 --label=-x'), []),
        # #9844 D1 to D3 and the reviewer repros: each is now a character outside the set
        ('a ; in a label', scan_call('--name g --slots 1 --max-wait-secs 600 --label a;b --name bogus'),
         [s_char('U+003B'), S_NEVER]),
        ('a quoted -- in a label', scan_call('--name g --slots 1 --max-wait-secs 600 --label "a -- b" --name bogus'),
         [s_char('U+0022'), S_NEVER]),
        ('$( ) in a label', scan_call('--name g --slots 1 --max-wait-secs 600 --label=$(pwd) --root /x'),
         [s_char('U+0024'), S_NEVER]),
        ('an ANSI-C quote', scan_call("--name g --slots 1 --max-wait-secs 600 --label $'a\\'' --config /evil"),
         [s_char('U+0024'), S_NEVER]),
        ('a # inside a word', scan_call('--name g --slots 1 --max-wait-secs 600 --label a#b'),
         [s_char('U+0023'), S_NEVER]),
        ('a subshell around the separator', scan_call('--name g --slots 1 --max-wait-secs 600 ( HEAD -- c )'),
         [s_char('U+0028'), S_NEVER]),
        ('an unlisted env name', 'env:\n  HOST_SEMAPHORE_OTHER: 1\n' + scan_call(CI_CALL_ARGS), [S_ENV_OTHER]),
        ('a plain run scalar', 'run: %s\n' % SCAN_GOOD, [S_OUTSIDE, S_DECODED, S_NEVER]),
        ('a run block inside another block scalar', 'script: |\n  run: |\n    %s\n' % SCAN_GOOD, [S_DECODED]),
        ('the token again after --', run_block(SCAN_GOOD + ' scripts/ci/host_semaphore.py'),
         [S_TOKEN_AGAIN, S_NEVER]),
        ('no command', run_block(CALL_HEAD + ' --name g --slots 1 --max-wait-secs 600 --'), [S_NO_COMMAND]),
        # #9847: only the five wrapper flags
        ('--config', scan_call('--name g --slots 1 --max-wait-secs 600 --config x.json'), [S_UNKNOWN % '--config']),
        ('--root', scan_call('--name g --slots 1 --max-wait-secs 600 --root /x'), [S_UNKNOWN % '--root']),
        ('--root=', scan_call('--name g --slots 1 --max-wait-secs 600 --root=/x'), [S_UNKNOWN % '--root']),
        ('an unknown flag', scan_call('--name g --slots 1 --max-wait-secs 600 --x'), [S_UNKNOWN % '--x']),
        ('an abbreviation', scan_call('--name g --slots 1 --max-wait-secs 600 --lab x'), [S_UNKNOWN % '--lab']),
        ('-h', scan_call('--name g --slots 1 --max-wait-secs 600 -h'), [S_POSITIONAL]),
        ('a long unknown flag is cut', scan_call('--name g --slots 1 --max-wait-secs 600 --' + 'y' * 100000),
         [S_UNKNOWN % ('--' + 'y' * 62)]),
        # the values
        ('--slots 99', scan_call('--name g --slots 99 --max-wait-secs 600'), [S_SLOTS]),
        ('--slots 01', scan_call('--name g --slots 01 --max-wait-secs 600'), [S_SLOTS]),
        ('no --slots', scan_call('--name g --max-wait-secs 600'), [S_SLOTS]),
        ('--slots twice', scan_call('--name g --slots 1 --slots 1 --max-wait-secs 600'), [S_REPEATED % '--slots']),
        ('--label twice', scan_call('--name g --slots 1 --max-wait-secs 600 --label a --label b'),
         [S_REPEATED % '--label']),
        ('--poll-secs twice', scan_call('--name g --slots 1 --max-wait-secs 600 --poll-secs 5 --poll-secs 5'),
         [S_REPEATED % '--poll-secs']),
        ('--name twice', scan_call('--name g --name g --slots 1 --max-wait-secs 600'), [S_NO_NAME, S_NEVER]),
        ('--max-wait-secs twice', scan_call('--name g --slots 1 --max-wait-secs 600 --max-wait-secs 600'),
         [S_NO_WAIT]),
        ('--poll-secs word', scan_call('--name g --slots 1 --max-wait-secs 600 --poll-secs x'), [S_POLL]),
        ('--poll-secs 05', scan_call('--name g --slots 1 --max-wait-secs 600 --poll-secs 05'), [S_POLL]),
        ('a gate name with a dot', scan_call('--name g.x --slots 1 --max-wait-secs 600'), [S_NO_NAME, S_NEVER]),
        ('an empty --name=', scan_call('--name= --slots 1 --max-wait-secs 600'), [S_NO_NAME, S_NEVER]),
        ('an unconfigured gate', scan_call('--name other --slots 1 --max-wait-secs 600'), [S_OTHER, S_NEVER]),
        # one finding per stray word
        ('a stray word', scan_call('--name g foo --slots 1 --max-wait-secs 600'), [S_POSITIONAL]),
        ('a label followed by a flag', scan_call('--label --name g --slots 1 --max-wait-secs 600'),
         [S_NO_VALUE % '--label']),
        ('a label without a value', scan_call('--name g --slots 1 --max-wait-secs 600 --label'),
         [S_NO_VALUE % '--label']),
        ('an empty --label=', scan_call('--name g --slots 1 --max-wait-secs 600 --label='), [S_NO_VALUE % '--label']),
        ('a value starting with one dash', scan_call('--name g --slots 1 --max-wait-secs 600 --label -x'),
         [S_NO_VALUE % '--label', S_POSITIONAL]),
    ]

    def test_scan_table(self):
        for row, text, expected in self.TABLE:
            with self.subTest(row):
                self.assertEqual(hsc.call_site_violations(self.CFG, {SCAN_W: text}), expected)

    def test_the_shipped_ci_call_is_clean(self):
        call = [line.strip() for line in CI_YML.read_text().splitlines() if 'scripts/ci/host_semaphore.py' in line]
        self.assertEqual(call, [
            'exec python3 -I scripts/ci/host_semaphore.py '
            + CI_CALL_ARGS.replace('--name g --slots 1', '--name linux-fed-tests --slots 2')
            + CI_CALL_TAIL,
            'python3 -I scripts/ci/host_semaphore.py --name linux-fed-tests --slots 2 --max-wait-secs 600 '
            '--label linux-fed/enterprise-fed/iso -- python3 -I scripts/ci/pg_isolate_serial_step.py run',
        ])
        self.assertEqual(hsc.call_site_violations(hsc.load_config(), hsc.github_all_texts()), [])

    def test_a_long_call_line_is_linear(self):
        texts = {SCAN_W: scan_call('--name g --slots 1 --max-wait-secs 600 ' + '--label a ' * 100000)}
        self.assertGreater(len(texts[SCAN_W]), 1000000)
        start = time.monotonic()
        self.assertEqual(hsc.call_site_violations(self.CFG, texts), [S_REPEATED % '--label'])
        self.assertLess(time.monotonic() - start, 5.0)

    # (mutant id, (old text, new text) in host_slots_check.py, a row id that goes red): one per rule of the scan
    MUTANTS = [
        ('the charset dropped', ('    bad = NON_CANONICAL_RE.search(line)', '    bad = None'), 'a ; in a label'),
        ('a token outside a block admitted', ('if reason is None and not in_block:', 'if False:'),
         'a plain run scalar'),
        ('the decoded cross-check dropped',
         ('found.extend(_decoded_findings(wf, text, block_lines, outside))', 'pass'),
         'a run block inside another block scalar'),
        ('the env-name check dropped', ('    if unlisted and not TOKEN_RE', '    if False and not TOKEN_RE'),
         'an unlisted env name'),
        ('the token after the script admitted', ("    if _holds_token(' '.join(words[index:])):", '    if False:'),
         'the token again after --'),
        ('no command admitted', ('    if index + 1 >= len(words):', '    if False:'), 'no command'),
        ('an unknown flag admitted', ('found.append(F_UNKNOWN_FLAG', '0 and found.append(F_UNKNOWN_FLAG'), '--config'),
        ('a stray word admitted', ('found.append(F_POSITIONAL', '0 and found.append(F_POSITIONAL'), 'a stray word'),
        ('a flag taken as a value', ("not words[index].startswith('-')", 'True'), 'a label followed by a flag'),
        ('a one-dash word taken as a value', ("not words[index].startswith('-')", "not words[index].startswith('--')"),
         'a value starting with one dash'),
        ('an empty value admitted', ('found.append(F_FLAG_NO_VALUE', '0 and found.append(F_FLAG_NO_VALUE'),
         'an empty --label='),
        ('any --slots value admitted',
         ("    if not slots or (gate is not None and slots[0] != str(gate['slots'])):", '    if False:'), '--slots 99'),
        ('a missing --slots admitted', ("    if not slots or (gate is not None and slots[0] != str(gate['slots'])):",
                                        "    if slots and gate is not None and slots[0] != str(gate['slots']):"),
         'no --slots'),
        ('a repeat admitted', ('        if len(values[flag]) > 1:', '        if False:'), '--label twice'),
        ('any --poll-secs value admitted', ('    if polls and not PLAIN_DECIMAL_RE.fullmatch(polls[0]):', '    if False:'),
         '--poll-secs word'),
        ('a non-plain gate name admitted', ('not GATE_NAME_RE.fullmatch(names[0])', 'False'), 'a gate name with a dot'),
        ('an unconfigured gate admitted', ('            found.append(F_UNCONFIGURED', '            0 and found.append('
                                           'F_UNCONFIGURED'), 'an unconfigured gate'),
    ]

    def test_each_mutant_of_the_scan_goes_red(self):
        source = (CI_DIR / 'host_slots_check.py').read_text()
        rows = {row: (text, expected) for row, text, expected in self.TABLE}
        for mutant, (old, new), row in self.MUTANTS:
            with self.subTest(mutant=mutant):
                self.assertEqual(source.count(old), 1, 'mutant anchor %r' % old)
                text, expected = rows[row]
                self.assertEqual(hsc.call_site_violations(self.CFG, {SCAN_W: text}), expected)
                got = load_checker(source.replace(old, new)).call_site_violations(self.CFG, {SCAN_W: text})
                self.assertNotEqual(got, expected, 'mutant %s survived' % mutant)


class WaitGrammarParity(unittest.TestCase):
    """F2 (round 1 of PR 9837): one plain decimal grammar; the scan and the wrapper agree on every value."""

    # (value, accepted): written by hand
    CORPUS = [
        ('1', True), ('9', True), ('60', True), ('600', True), ('899', True), ('900', True),
        ('901', False), ('1000', False), ('9' * 100000, False), ('0', False), ('00', False), ('0900', False),
        ('007', False), ('+5', False), ('-5', False), ('6_00', False), ('1e3', False), ('0x10', False),
        ('٦٠٠', False), ('०९', False), ('６', False), ('²', False),
        ('6²', False), ('⁹', False), ('๙', False), ('6.0', False), ('six', False),
    ]

    def test_the_wrapper_scan_and_bound_give_the_same_answer(self):
        for value, accepted in self.CORPUS:
            with self.subTest(value=value[:12]):
                wrapper_ok = hs.wait_value_problem('--max-wait-secs', value) is None
                scan_ok = hsc.call_site_violations(TokenScanFailsClosed.CFG, {SCAN_W: scan_wait(value)}) == []
                bound = hsc.bound_violations(TokenScanFailsClosed.CFG, {'workflows/ci.yml': (
                    "env:\n  HOST_SEMAPHORE_SLOTS: ${{ x && '1' || '0' }}\n"
                    "  HOST_SEMAPHORE_MAX_WAIT_SECS: '%s'\n" % value)})
                self.assertEqual((wrapper_ok, scan_ok, bound == []), (accepted, accepted, accepted), bound[:2])

    def test_bound_reasons_are_exact_and_never_a_traceback(self):
        rows = [
            ("'0900'", "workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain integer ('0900')"),
            ('007', "workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain integer ('007')"),
            ("'²'", "workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain integer ('²')"),
            ("'०'", "workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain integer ('०')"),
            ("'0'", 'workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is 0; the wait is at least 1 s'),
            ('0', 'workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is 0; the wait is at least 1 s'),
            ("'901'", 'workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS 901 is above the 900 s idle seat ceiling'),
            ("'%s'" % ('9' * 100000), 'workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS %s... is above the 900 s idle '
             'seat ceiling' % ('9' * 64)),
            ("'%s'" % ('x' * 100000), "workflows/ci.yml: HOST_SEMAPHORE_MAX_WAIT_SECS is not a plain integer ('%s...)"
             % ('x' * 63)),
        ]
        for value, message in rows:
            with self.subTest(value=value[:12]):
                text = "env:\n  HOST_SEMAPHORE_SLOTS: ${{ x && '1' || '0' }}\n  HOST_SEMAPHORE_MAX_WAIT_SECS: %s\n" % value
                self.assertEqual(hsc.bound_violations(TokenScanFailsClosed.CFG, {'workflows/ci.yml': text}), [message])

    def test_both_scripts_use_the_one_named_pattern(self):
        limits = (CI_DIR / 'host_slot_limits.py').read_text()
        self.assertEqual(re.findall(r'^PLAIN_DECIMAL_PATTERN = (.*)$', limits, re.M), ["'0|[1-9][0-9]*'"])
        for name in ('host_semaphore.py', 'host_slots_check.py'):
            source = (CI_DIR / name).read_text()
            with self.subTest(name):
                self.assertNotIn('isdigit', source)
                self.assertNotIn('isdecimal', source)
                self.assertNotIn('[1-9][0-9]*', source)
                self.assertNotIn(r'\d', source.replace(r'\\d', ''))
        self.assertIs(hs.PLAIN_DECIMAL_RE.pattern, hs._limits.PLAIN_DECIMAL_PATTERN)
        self.assertEqual(hsc.PLAIN_DECIMAL_RE.pattern, hs._limits.PLAIN_DECIMAL_PATTERN)


class NoTestPathInProduction(unittest.TestCase):
    """F0 (round 1 of PR 9837): a production file the impact scanner follows never names a scripts/ci/tests path.

    The allowlist covers every tracked file under scripts/ and .github/ outside scripts/ci/tests/: a file that
    names such a path is a finding unless it is listed here with its reason.
    """

    TEST_PATH = 'scripts/ci/tests/'
    ALLOWED = {
        '.github/workflows/c8-precheck.yml': 'a workflow step runs the named tests',
        '.github/workflows/ci.yml': 'a workflow step runs the named tests',
        '.github/workflows/coverage.yml': 'a workflow step runs the named tests',
        'scripts/check-docs-no-argv-secrets.py': 'carve-out table naming a test file under scripts/ci/tests/',
        'scripts/check_cert_expiry.py': 'names its corpus test; classified by the cargo_skip guard tests',
        'scripts/ci/impact/cargo_skip.py': 'defines the skippable test directory',
        'scripts/ci/impact/read_set.py': 'defines the skippable test directory',
        'scripts/ci/impact/rules.json': 'impact rules for the test directory',
        'scripts/qc-allowlists/cert-expiry-corpus-manifest.txt': 'allowlist data that lists test paths',
        'scripts/qc-allowlists/exec-secret-argv-allow.txt': 'allowlist data that lists test paths',
        'scripts/qc-allowlists/exec-secret-argv-pending.txt': 'allowlist data that lists test paths',
        'scripts/qc-allowlists/shared-test-db-allow.txt': 'allowlist data that lists test paths',
        'scripts/qc-allowlists/src-path-literals-baseline.txt': 'allowlist data that lists test paths',
        'scripts/ci/pg_isolate_serial_residual.txt': 'residual binary allowlist naming test paths',
        'scripts/ci/preflight_fast.py': 'runs the local fast preflight suite including scripts/ci/tests/ unit suites',
        'scripts/qc-allowlists/docs-shell-paste-baseline-8311.txt': 'allowlist data that lists test paths',
        'scripts/test/test-ci-workflow-invariants.sh': 'a test script, not production',
        'scripts/test/test_check_shared_test_db_refs_7031.py': 'a test script, not production',
    }

    def test_only_listed_files_name_a_test_path(self):
        done = subprocess.run(['git', '-C', str(REPO), 'grep', '-lI', '-F', self.TEST_PATH, '--', 'scripts',
                               '.github', ':!scripts/ci/tests'], capture_output=True, text=True, timeout=120)
        self.assertIn(done.returncode, (0, 1), done.stderr)
        self.assertEqual(sorted(set(done.stdout.split()) - set(self.ALLOWED)), [])

    def test_the_9231_scripts_name_no_test_path(self):
        for name in ('host_semaphore.py', 'host_slot_limits.py', 'host_slots_check.py', 'host_slots.json'):
            with self.subTest(name):
                self.assertNotIn(self.TEST_PATH, (CI_DIR / name).read_text())
                self.assertNotIn('test_slot_wait_outcome', (CI_DIR / name).read_text())


class StaleExitCodeText(unittest.TestCase):
    """R2-D: the docstring and comments name the codes the wrapper uses (82-85), never the old 75 outcome."""

    SOURCE = (CI_DIR / 'host_semaphore.py').read_text()

    def test_docstring_names_every_wrapper_code(self):
        doc = ' '.join(hs.__doc__.split())
        for fragment in ('82 infra-no-slot', '``::error title=infra no-slot::``', '83 infra-unknown-runner',
                         '84 the child itself ended with 82, 83, 84 or 85', '85 infra-wait-refused', 'Python 3.12+'):
            with self.subTest(fragment):
                self.assertIn(fragment, doc)

    def test_no_stale_75_outcome_text(self):
        flat = ' '.join(self.SOURCE.split())
        for stale in ('75 no slot', '75 = no slot', 'title=infra: no slot', 'Python 3.9'):
            with self.subTest(stale):
                self.assertNotIn(stale, flat)
        for number, line in enumerate(self.SOURCE.splitlines(), 1):
            if re.search(r'\b75\b', line):
                with self.subTest(line=number):
                    self.assertIn('product binary', line)

    def test_load_refused_comment_lists_the_wrapper_codes(self):
        lines = [ln for ln in self.SOURCE.splitlines() if ln.startswith('EXIT_LOAD_REFUSED = ')]
        self.assertEqual(lines, ["EXIT_LOAD_REFUSED = 4  # a shared module cannot be loaded "
                                 "(2 = bad arguments, 82-85 = wrapper outcomes, else the child's)"])


class ChangelogAndDocs(unittest.TestCase):
    def test_changelog_fragment_exists(self):
        text = (REPO / 'changelog.d' / '9231.fixed.md').read_text()
        self.assertIn('infra-no-slot', text)

    def test_changelog_and_gate_doc_name_the_refusal_and_the_tracking_issue(self):
        changelog = ' '.join((REPO / 'changelog.d' / '9231.fixed.md').read_text().split())
        gates = ' '.join((REPO / 'docs' / 'ci' / 'CARRIER-BRANCH-GATES.md').read_text().split())
        for text, fragments in ((changelog, ('infra-wait-refused', 'exit code 85', '900 s', 'tracked in #9833')),
                                (gates, ('infra-wait-refused', '85', '900 s'))):
            for fragment in fragments:
                with self.subTest(fragment):
                    self.assertIn(fragment, text)


if __name__ == '__main__':
    unittest.main()
