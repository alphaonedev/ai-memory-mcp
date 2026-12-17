#!/usr/bin/env python3
"""Invariants of the sharded enterprise-fed test step in .github/workflows/ci.yml (#6344).

Pins what review r1 (B3, B4, B5, B6) found unpinned: the shard watchdog and job
cap derived for the shards, three shard invocations each waited on separately
with every exit code propagated, quoted target arrays, the partition call, the
shard-log upload on failure, and the docs marking the old serial budget as
superseded.

Run: python3 -m unittest discover -s scripts/ci/tests
Python 3.9+, standard library only (the workflow is read as text).
"""
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CI = REPO / '.github' / 'workflows' / 'ci.yml'
DOC = REPO / 'docs' / 'ci' / 'CARRIER-BRANCH-GATES.md'
UPLOAD_PIN = 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'

# Longest shard estimate (serial, scripts/ci/partition_test_binaries.py on the
# 1,006-executable target list with the run-6160 contended weights).
SHARD_ESTIMATE_SECS = 3913
SHARD_WATCHDOG_SECS = 7800
JOB_TIMEOUT_MIN = 160
# #7914: the self-hosted linux-fed leg waits for a host-local semaphore slot
# (counted against the cap) and is 300; the macOS leg keeps JOB_TIMEOUT_MIN.
JOB_TIMEOUT_MIN_BY_LEG = {'linux-fed,enterprise-fed': 300, 'macos-fed,enterprise-fed': JOB_TIMEOUT_MIN}
# #6411: compile + database setup measured at about 28 min in review r2; this
# runs before the per-shard watchdog starts, so the job cap must cover it plus
# a 2 min teardown/upload margin on top of the watchdog.
PRE_WATCHDOG_MIN = 28
TEARDOWN_MARGIN_MIN = 2


def ci_text():
    return CI.read_text()


def function_body(text, name):
    """Body of a bash function `name() {` ... matching closing brace line."""
    m = re.search(r'^(\s*)%s\(\) \{\n' % re.escape(name), text, re.M)
    if not m:
        raise AssertionError('function %s() not found in ci.yml' % name)
    indent = m.group(1)
    end = text.index('\n%s}\n' % indent, m.end())
    return text[m.end():end]


def enterprise_fed_watchdog(text):
    m = re.search(r'if \[ "\$\{TIER:-sqlite\}" = "enterprise-fed" \]; then\n(.*?)\n\s*else\n', text, re.S)
    if not m:
        raise AssertionError('enterprise-fed tier block not found')
    vals = re.findall(r'^\s*WATCHDOG_SECS=(\d+)\s*$', m.group(1), re.M)
    if len(vals) != 1:
        raise AssertionError('expected exactly one WATCHDOG_SECS in the enterprise-fed block, got %r' % vals)
    return int(vals[0]), m.group(1)


def enterprise_fed_timeouts(text):
    out = {}
    for m in re.finditer(r'- leg: ([^\n]+)\n(.*?)\n\s*timeout: (\d+)\n', text, re.S):
        if 'tier: enterprise-fed' in m.group(2):
            out[m.group(1).strip()] = int(m.group(3))
    return out


class ShardBudgetTests(unittest.TestCase):
    """B3: watchdog and job cap re-derived for the shards."""

    def test_shard_watchdog_is_7800_and_covers_the_longest_shard(self):
        secs, block = enterprise_fed_watchdog(ci_text())
        self.assertEqual(secs, SHARD_WATCHDOG_SECS)
        self.assertGreaterEqual(secs, int(SHARD_ESTIMATE_SECS * 1.9))  # review r2 F1: budget = 2x the estimate
        self.assertIn('3,9', block, 'the derivation (longest shard ~3,900 s) must be in the comment')
        for needle in ('56 %', '2x', 'unmeasured', 'first green'):
            self.assertIn(needle, block, 'the F1 derivation must say: ' + needle)

    def test_enterprise_fed_leg_caps_keep_the_ratio_rule_160_macos_300_linux(self):
        text = ci_text()
        secs, _ = enterprise_fed_watchdog(text)
        caps = enterprise_fed_timeouts(text)
        self.assertEqual(sorted(caps), ['linux-fed,enterprise-fed', 'macos-fed,enterprise-fed'])
        for leg, cap in caps.items():
            self.assertEqual(cap, JOB_TIMEOUT_MIN_BY_LEG[leg], leg)
            self.assertGreaterEqual(cap, secs // 60 + 15, '%s: job limit >= watchdog + 15 min (#6202)' % leg)
            self.assertGreaterEqual(
                cap, secs // 60 + PRE_WATCHDOG_MIN + TEARDOWN_MARGIN_MIN,
                '%s: job cap must outlast the pre-watchdog compile/DB phase so the named watchdog fires first (#6411)' % leg)

    def test_shards_share_one_budget_each(self):
        body = function_body(ci_text(), 'run_shard')
        self.assertIn('remaining=$(shard_left "$t0")', body)
        # Five watchdogged call sites in run_shard (#10749 Phase 2.3): lib,
        # PgTestPool branch (poolable PG binaries + serial residual binaries),
        # non-pool binaries fallback, and doc tests. The isolated binaries
        # left the shard for their own step in #9592 (3-agent vote (71472661)),
        # which takes its own watchdog from the job time left.
        self.assertEqual(body.count('WATCHDOG_SECS="$remaining"'), 5)
        self.assertIn('WATCHDOG_SECS="$remaining" run_pg_pool_tests', body)
        self.assertNotIn('run_isolated_lane', ci_text())

    def test_7000_exhaustion_diagnostics_report_the_actual_shard_budget(self):
        body = function_body(ci_text(), 'run_shard')
        messages = re.findall(
            r'echo "::error::\[#[0-9]+ shard\] \$\{name\}: '
            r'\$\{([^}]+)\}s shard budget exhausted before ([^"\n]+)"', body)
        stages = ('the lib run', 'the binaries run', 'the doc tests')
        self.assertEqual(messages, [('SHARD_BUDGET', stage) for stage in stages])


class ShardWiringTests(unittest.TestCase):
    """B6: three shards, separate waits, OR'd exit codes, quoted arrays."""

    def setUp(self):
        self.body = function_body(ci_text(), 'run_sharded')

    def test_three_backgrounded_shards_with_logs(self):
        calls = re.findall(r'\( run_shard (\w+) "\$sd" (\d) (pg|skip) ("\$with_doc"|0) \) > "\$sd/(\w+)\.log" 2>&1 &',
                           self.body)
        self.assertEqual([(c[0], c[1], c[2], c[4]) for c in calls],
                         [('serial', '1', 'pg', 'serial'), ('parallel_1', '3', 'skip', 'parallel_1'),
                          ('parallel_2', '3', 'skip', 'parallel_2')])
        self.assertEqual(calls[0][3], '"$with_doc"', 'doc tests run in the serial shard only')

    def test_each_pid_is_waited_on_and_every_rc_propagates(self):
        for v in ('s', '1', '2'):
            self.assertIn('wait "$pid_%s" || rc_%s=$?' % (v, v), self.body)
        self.assertNotRegex(self.body, r'^\s*wait\s*$', 'a bare wait discards exit codes')
        # #9511: the doc tests' code from the build phase is folded in with every shard's
        self.assertIn('for n in "$doc_rc" "$rc_s" "$rc_1" "$rc_2"; do', self.body)
        self.assertIn('if [ "$n" -ne 0 ]; then rc="$n"; fi', self.body)
        self.assertTrue(self.body.rstrip().endswith('return "$rc"'))

    def test_partition_runs_with_the_doc_flag_and_fails_closed(self):
        self.assertRegex(self.body, r'python3 -I scripts/ci/partition_test_binaries\.py --build-json "\$sd/build\.jsonl"'
                                    r' --repo-root \. --out-dir "\$sd" --with-doc "\$with_doc" \|\| return "\$\?"')

    def test_watchdog_is_on_every_shard_run(self):
        text = ci_text()
        run_tests = function_body(text, 'run_tests')
        # #7259: the timed run is cargo nextest run --locked --profile ci (the prebuild stays cargo test).
        self.assertIn('"$TIMEOUT_BIN" --signal=TERM --kill-after=60 "$WATCHDOG_SECS" '
                      'cargo nextest run --locked --profile ci --no-fail-fast', run_tests)
        run_pg_pool = function_body(text, 'run_pg_pool_tests')
        self.assertIn('"$TIMEOUT_BIN" --signal=TERM --kill-after=60 "$WATCHDOG_SECS" '
                      'cargo nextest run --locked --profile ci-pg-pool --no-fail-fast', run_pg_pool)
        self.assertIn('"$TIMEOUT_BIN" --signal=TERM --kill-after=60 "$WATCHDOG_SECS" '
                      'cargo nextest run --locked --profile ci-pg-pool-macos --no-fail-fast', run_pg_pool)
        shard = function_body(text, 'run_shard')
        # lib + residual binaries + fallback test binaries + doc tests (4) plus
        # run_pg_pool_tests (1) = all 5 WATCHDOG_SECS="$remaining" sites.
        self.assertEqual(len(re.findall(r'run_(?:doc_)?tests "\[\$\{name\}\]', shard)), 4)
        self.assertEqual(len(re.findall(r'WATCHDOG_SECS="\$remaining" run_pg_pool_tests\b', shard)), 1)

    def test_no_unquoted_array_expansion(self):
        text = ci_text()
        self.assertNotRegex(text, r'\+=\(\$\w+\)', 'unquoted word-split into an array (SC2206)')
        shard = function_body(text, 'run_shard')
        self.assertIn('read -r tflag tname <<< "$l"', shard)
        self.assertIn('itargs+=("$tflag" "$tname")', shard)


class ShardLogUploadTests(unittest.TestCase):
    """B5: shard logs survive a red, cancelled or capped job."""

    def test_shard_logs_are_uploaded_always_with_the_pinned_action(self):
        text = ci_text()
        m = re.search(r'- name: Upload shard logs \(#6344\)\n(.*?)(?=\n      - |\n  \w|\Z)', text, re.S)
        self.assertIsNotNone(m, 'shard-log upload step missing')
        step = m.group(1)
        self.assertRegex(step, r"if: .*always\(\)")
        self.assertIn("matrix.tier == 'enterprise-fed'", step)
        self.assertIn('uses: %s # v4' % UPLOAD_PIN, step)
        for pat in ('ci-shard/*.log', 'ci-shard/*.txt', 'ci-shard/manifest.json'):
            self.assertIn('${{ runner.temp }}/' + pat, step)
        self.assertNotIn('build.jsonl', step)
        self.assertIn('if-no-files-found: ignore', step)
        self.assertEqual(text.count('actions/upload-artifact@'), text.count(UPLOAD_PIN))

    def test_shard_dir_is_the_uploaded_dir(self):
        self.assertIn('local sd="${RUNNER_TEMP:-$PWD/.local-runs}/ci-shard"', function_body(ci_text(), 'run_sharded'))


class ShardDocsTests(unittest.TestCase):
    """B4: one consistent set of numbers; the serial budget is marked superseded."""

    def test_serial_budget_is_marked_superseded_by_the_shard_section(self):
        doc = DOC.read_text()
        self.assertIn('## Sharded enterprise-fed suite (#6344)', doc)
        self.assertIn('Superseded by [Sharded enterprise-fed suite (#6344)]', doc)
        row = [l for l in doc.splitlines() if l.startswith('| `linux-fed,enterprise-fed`')]
        self.assertEqual(len(row), 1)
        self.assertIn('7800 s (130 min)', row[0])
        self.assertIn('| 300 (#7914) |', row[0])

    def test_docs_and_workflow_agree_on_the_shard_budget(self):
        doc = DOC.read_text()
        shard = doc[doc.index('## Sharded enterprise-fed suite (#6344)'):]
        for needle in ('7800 s', '160 min', '3,913 s', '56 %', '2x'):
            self.assertIn(needle, shard)


if __name__ == '__main__':
    unittest.main()
