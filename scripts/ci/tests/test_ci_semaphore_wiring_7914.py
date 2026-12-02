#!/usr/bin/env python3
"""Workflow wiring invariants for the #7914 host-local semaphore.

Pins: the `Run tests (impact-aware)` step re-runs itself under
scripts/ci/host_semaphore.py only when HOST_SEMAPHORE_SLOTS is above 0; that
variable is 2 for the linux-fed enterprise-fed leg and 0 elsewhere; the slots
value equals the helper's default; only the linux-fed enterprise-fed leg has
the 300 min cap while the macos-fed and hosted caps are unchanged.

Run: python3 -m unittest discover -s scripts/ci/tests
Python 3.9+, standard library only (the workflow is read as text).
"""
import importlib.util
import os
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CI_PATH = Path(os.environ.get('WORKFLOW_UNDER_TEST') or REPO / '.github' / 'workflows' / 'ci.yml')
CI = CI_PATH.read_text()
sys.path.insert(0, str(REPO / 'scripts' / 'ci'))
import host_semaphore  # noqa: E402
import host_slots_check  # noqa: E402

_SPEC = importlib.util.spec_from_file_location('suite_budget_7914', str(REPO / 'scripts' / 'ci' / 'suite_budget.py'))
suite_budget = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(suite_budget)

# The leg's own `timeout:` key, anchored on its whole line so no other key ending in `timeout` matches (#9852).
LEG_TIMEOUT_RE = r'- leg: (\S+)\n(?:(?!\n          - leg:).)*?\n            timeout: (\d+)\n'


# Measured on the 4-runner linux-fed host (#7914 attempt-2 evidence comment, run
# 39686450440 attempt 2): a cold compile took ~4100 s and the serial shard alone ~7800 s.
COLD_COMPILE_SECS = 4100
SERIAL_SHARD_SECS = 7800
# #9511: the contended compile measured in job 136315786439 (run 44742248080); the build
# phase timeout must stay above it so a real build is never killed by it.
CONTENDED_COMPILE_SECS = 6466


def step_text(name):
    start = CI.index('      - name: %s\n' % name)
    nxt = CI.find('\n      - name: ', start + 1)
    return CI[start:nxt]


class SemaphoreWiring(unittest.TestCase):
    def test_slots_expression_names_linux_fed_enterprise_fed_only(self):
        step = step_text('Run tests (impact-aware)')
        m = re.search(r"HOST_SEMAPHORE_SLOTS: \$\{\{ (.+?) \}\}", step)
        self.assertIsNotNone(m, step[:400])
        expr = m.group(1)
        self.assertIn("matrix.node == 'linux-fed'", expr)
        self.assertIn("matrix.tier == 'enterprise-fed'", expr)
        self.assertIn("'%d'" % host_semaphore.SEMAPHORE_SLOTS_DEFAULT, expr)
        self.assertTrue(expr.endswith("|| '0'"), expr)

    def test_step_reruns_itself_under_the_helper(self):
        step = step_text('Run tests (impact-aware)')
        self.assertIn('[ "${HOST_SEMAPHORE_SLOTS:-0}" -gt 0 ]', step)
        self.assertIn('[ -z "${HOST_SEMAPHORE_HELD:-}" ]', step)
        self.assertIn('export HOST_SEMAPHORE_HELD=1 CI_SHARD_PHASE=run', step)
        # #9851: the call line is canonical (no quote or expansion), so the script is copied to a fixed path
        self.assertIn('cp -- "$0" .local-runs/semaphore-step', step)
        self.assertIn('exec python3 -I scripts/ci/host_semaphore.py --name linux-fed-tests --slots 2 '
                      '--max-wait-secs 600 --label linux-fed/enterprise-fed '
                      '-- bash --noprofile --norc -eo pipefail .local-runs/semaphore-step', step)
        self.assertLess(step.index('cp -- "$0" .local-runs/semaphore-step'),
                        step.index('exec python3 -I scripts/ci/host_semaphore.py'))
        # the literal slot count is the one the env expression gives this leg
        self.assertIn("matrix.tier == 'enterprise-fed' && '2' || '0'", step)
        # the guard runs before JOB_T0 handling and before any cargo call
        guard = step.index('exec python3 -I scripts/ci/host_semaphore.py')
        self.assertLess(guard, step.index('JOB_T0_VALID=0'))
        self.assertLess(guard, step.index('cargo test'))

    def test_load_gate_stays_the_pre_check(self):
        self.assertLess(CI.index('- name: Load gate (#6795)'),
                        CI.index('- name: Run tests (impact-aware)'))

    def test_no_concurrency_group_was_added_for_it(self):
        self.assertNotIn('linux-fed-tests', re.sub(r'--name linux-fed-tests', '', CI))

    def test_job_cap_covers_every_wait_plus_the_serial_shard_7928(self):
        """The test step deadline (the one source, #9852), every wait (#9231, #9511, #9733) and the safety."""
        caps = dict(re.findall(LEG_TIMEOUT_RE, CI, re.S))
        cap_secs = suite_budget.test_step_deadline_secs(CI, 'check', 'linux-fed', 'enterprise-fed')
        self.assertEqual(cap_secs, int(caps['linux-fed,enterprise-fed']) * 60
                         - suite_budget.POST_STEP_MARGIN_MIN * 60)
        # #9733: the gate wait is one named constant of the gate step, per leg (#9879: env-indirected)
        gate = re.search(r"LOAD_GATE_MAX_WAIT_SECS: \$\{\{ matrix\.node == 'linux-fed' && "
                         r"matrix\.tier == 'enterprise-fed' && '(\d+)' \|\| '(\d+)' \}\}", CI)
        self.assertIsNotNone(gate, 'the load-gate wait must be one named env constant')
        self.assertIn('load_gate.py --label "$LOAD_GATE_LABEL" --job-timeout-minutes "$LOAD_GATE_TIMEOUT_MIN" '
                      '--min-suite-secs "$LOAD_GATE_MIN_SUITE_SECS" --max-wait-secs "$LOAD_GATE_MAX_WAIT_SECS"', CI)
        gate_wait = int(gate.group(1))
        build = re.search(r"BUILD_SEMAPHORE_MAX_WAIT_SECS: '(\d+)'", CI)
        self.assertIsNotNone(build, 'the build-lock wait must be one named env constant')
        build_wait = int(build.group(1))
        self.assertIn('--max-wait-secs "$BUILD_SEMAPHORE_MAX_WAIT_SECS"', CI)
        build_timeout = re.search(r"BUILD_PHASE_TIMEOUT_SECS: '(\d+)'", CI)
        self.assertIsNotNone(build_timeout)
        self.assertGreater(int(build_timeout.group(1)), CONTENDED_COMPILE_SECS)
        # #9231: the value is read from the parsed workflows (comments and quoting ignored), exactly once.
        defs = host_slots_check.parsed_env_values(
            {p.name: p.read_text() for p in (REPO / '.github' / 'workflows').glob('*.yml')},
            'HOST_SEMAPHORE_MAX_WAIT_SECS')
        self.assertEqual(len(defs), 1, 'the semaphore wait must be one named env constant: %r' % defs)
        semaphore_wait = int(defs[0][1])
        self.assertLessEqual(semaphore_wait, host_slots_check.IDLE_SEAT_CEILING_SECS,
                             'the wait bound must stay within the idle seat ceiling (#9231)')
        # #9851: the call gives the env constant's value as a literal
        self.assertIn('--max-wait-secs %d --label' % semaphore_wait, CI)
        safety = re.search(r'JOB_T0\) - (\d+) \)\)', CI)
        self.assertIsNotNone(safety)
        safety_secs = int(safety.group(1))
        slack = cap_secs - gate_wait - build_wait - semaphore_wait - COLD_COMPILE_SECS - safety_secs
        self.assertGreaterEqual(
            slack, SERIAL_SHARD_SECS,
            'cap %d - gate %d - build %d - semaphore %d - compile %d - safety %d = %d < serial shard %d'
            % (cap_secs, gate_wait, build_wait, semaphore_wait, COLD_COMPILE_SECS, safety_secs, slack,
               SERIAL_SHARD_SECS))
        total = gate_wait + build_wait + COLD_COMPILE_SECS + semaphore_wait + safety_secs + SERIAL_SHARD_SECS
        self.assertIn('step deadline %d s (cap 18000 - post-step margin 720) >= load-gate wait %d '
                      '+ build-semaphore wait %d + cold compile %d + semaphore wait %d + safety %d '
                      '+ serial shard %d (= %d s)'
                      % (cap_secs, gate_wait, build_wait, COLD_COMPILE_SECS, semaphore_wait, safety_secs,
                         SERIAL_SHARD_SECS, total), CI)

    def test_only_the_linux_fed_enterprise_leg_has_300(self):
        rows = re.findall(LEG_TIMEOUT_RE, CI, re.S)
        caps = dict(rows)
        self.assertEqual(caps['linux-fed,enterprise-fed'], '300')
        self.assertEqual(caps['macos-fed,enterprise-fed'], '160')
        self.assertEqual(caps['macos-fed,sqlite'], '87')
        self.assertEqual(caps['ubuntu-latest,sqlite'], '95')

    def test_job_left_still_derives_from_job_t0(self):
        body = step_text('Run tests (impact-aware)')
        self.assertIn('TEST_STEP_DEADLINE_MIN * 60 - ($(date +%s) - JOB_T0)', body)


if __name__ == '__main__':
    unittest.main()
