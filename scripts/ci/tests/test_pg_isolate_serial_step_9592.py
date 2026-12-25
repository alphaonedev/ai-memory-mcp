#!/usr/bin/env python3
"""Unit tests for scripts/ci/pg_isolate_serial_step.py (#9592, vote 71472661 I-2 / I-5 / I-6 / I-9 / I-11).

Run: python3 -m unittest scripts/ci/tests/test_pg_isolate_serial_step_9592.py

The entry is the only logic of the "serial shard isolated binaries" step of the
linux-fed enterprise-fed leg. Every side effect goes through a fake host, so
each fail-closed exit is proven with its exact reason and no database.
"""
import importlib.util
import io
import shutil
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / 'scripts' / 'ci' / 'pg_isolate_serial_step.py'
SCRATCH = REPO / '.local-runs' / 'test-pg-isolate-serial-step-9592'

# A fixture URL (fake credential, single-label host) whose text must never reach output or argv.
SECRET_URL = 'postgresql://ci_user:canarypw9592@pgfixture:5445/ai_memory_ci_fed_9592'
SHARED_DB = 'ai_memory_ci_fed_9592'
TEMPLATE = SHARED_DB + '_tpl'
TARGETS = ('alpha_9592', 'beta_9592', 'resid_9592')
RESIDUAL = ('resid_9592',)
JOB_T0 = 1_000_000
NOW = JOB_T0 + 600


def load():
    spec = importlib.util.spec_from_file_location('pg_isolate_serial_step', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules['pg_isolate_serial_step'] = mod
    spec.loader.exec_module(mod)
    return mod


def good_log(name, db, mode, tests=2, extra=''):
    lines = ['# [pg_isolated_binary] current_database=%s mode=%s' % (db, mode),
             '     Running tests/%s.rs (target/debug/deps/%s-0123456789abcdef)' % (name, name),
             'running %d tests' % tests]
    lines += ['test t%d ... ok' % i for i in range(tests)]
    if extra:
        lines.append(extra)
    lines.append('test result: ok. %d passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; '
                 'finished in 0.01s' % tests)
    return '\n'.join(lines) + '\n'


class FakeHost:
    """Records every call; ``run_rc`` scripts the exit of argv containing a key."""

    def __init__(self, entry, run_rc=None, setup_out=None, leftovers=(0, 0), write_logs=None, list_out=None):
        self.entry = entry
        self.list_out = list_out or {}
        self.calls = []
        self.env_lines = []
        self.run_rc = run_rc or {}
        self.setup_out = setup_out
        self.left = leftovers
        self.write_logs = write_logs
        self.leftover_checks = 0

    def now(self):
        return NOW

    def which(self, name):
        return '/usr/bin/' + name if name == 'timeout' else None

    def append_env(self, line):
        self.env_lines.append(line)

    def capture(self, argv, env):
        self.calls.append(('capture', list(argv), dict(env)))
        if '--list' in argv:
            # C-L3: ``<test exe> --list --ignored``; keyed by binary name, default: none ignored.
            name = Path(argv[0]).name.rsplit('-', 1)[0]
            return self.list_out.get(name, (0, ''))
        if self.setup_out is not None:
            return self.setup_out
        run_id = argv[argv.index('--run-id') + 1]
        return 0, 'AI_MEMORY_TEST_PG_TEMPLATE=%s\nAI_MEMORY_TEST_PG_RUN_ID=%s\n' % (TEMPLATE, run_id)

    def run(self, argv, env):
        self.calls.append(('run', list(argv), dict(env)))
        if 'pg_isolated_binary.py' in ' '.join(argv) and 'run' in argv and self.write_logs:
            log_dir = Path(argv[argv.index('--log-dir') + 1])
            run_id = argv[argv.index('--run-id') + 1]
            self.write_logs(log_dir, run_id)
        for key, rc in self.run_rc.items():
            if key in argv:
                return rc
        return 0

    def leftovers(self, env, db, run_id):
        self.leftover_checks += 1
        return self.left


def ledger_text(names, run_id, tests=2):
    rows = ['binary %s tests=%d ignored=0 mode=%s db=%s' % (n, tests, 'residual' if n in RESIDUAL else 'isolated',
                                                           SHARED_DB if n in RESIDUAL else 'ai_memory_t_%s_1_%08x' % (run_id, i))
            for i, n in enumerate(names)]
    return '\n'.join(rows + ['complete binaries=%d run_id=%s' % (len(names), run_id)]) + '\n'


def all_good(log_dir, run_id):
    log_dir.mkdir(parents=True, exist_ok=True)
    for i, name in enumerate(TARGETS):
        if name in RESIDUAL:
            text = good_log(name, SHARED_DB, 'residual')
        else:
            text = good_log(name, 'ai_memory_t_%s_1700000000_%08x' % (run_id, i), 'isolated')
        (log_dir / (name + '.log')).write_text(text)


class Base(unittest.TestCase):
    def setUp(self):
        self.e = load()
        self.root = SCRATCH / self.id().rsplit('.', 1)[-1]
        if self.root.exists():
            shutil.rmtree(self.root)
        self.shard = self.root / 'ci-shard'
        self.shard.mkdir(parents=True)
        (self.shard / 'iso_targets.txt').write_text(''.join('--test %s\n' % t for t in TARGETS))
        (self.shard / 'iso_residual.txt').write_text(''.join('%s\n' % t for t in RESIDUAL))
        (self.root / 'ci-iso-mode.txt').write_text('deferred\n')
        self.env = {'RUNNER_TEMP': str(self.root), 'AI_MEMORY_TEST_POSTGRES_URL': SECRET_URL,
                    'AI_MEMORY_TEST_PG_ISOLATE': '1', 'CI_FED_DB': SHARED_DB, 'TEST_STEP_DEADLINE_MIN': '150',
                    'JOB_T0': str(JOB_T0), 'PATH': '/usr/bin', 'CI_PG_ISOLATE_OFF': ''}

    def step(self, host, **env_over):
        env = dict(self.env, **env_over)
        env = {k: v for k, v in env.items() if v is not None}
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.run_step(host, env)
        out = buf.getvalue()
        self.assertNotIn(SECRET_URL, out)
        for _kind, argv, _env in host.calls:
            self.assertNotIn(SECRET_URL, ' '.join(argv))
        return rc, out

    def wrapper_runs(self, host):
        return [argv for kind, argv, _ in host.calls
                if kind == 'run' and 'pg_isolated_binary.py' in ' '.join(argv) and 'run' in argv]


class IsolatedPath(Base):
    def test_all_good_exits_zero_and_tears_down(self):
        host = FakeHost(self.e, write_logs=all_good)
        rc, out = self.step(host)
        self.assertEqual(rc, 0, out)
        self.assertIn('[#9592] serial shard isolated binaries ok: binaries=3 isolated=2 residual=1', out)
        self.assertEqual(host.leftover_checks, 1)
        teardown = [argv for kind, argv, _ in host.calls if 'teardown' in argv]
        self.assertEqual(len(teardown), 1)

    def test_run_id_reaches_github_env_before_setup(self):
        host = FakeHost(self.e, write_logs=all_good)
        self.step(host)
        self.assertTrue(host.env_lines[0].startswith('AI_MEMORY_TEST_PG_RUN_ID='))
        self.assertTrue(host.env_lines[1].startswith('AI_MEMORY_TEST_PG_TEMPLATE='))

    def test_wrapper_run_argv_shape(self):
        host = FakeHost(self.e, write_logs=all_good)
        self.step(host)
        (argv,) = self.wrapper_runs(host)
        self.assertEqual(argv[:5], ['/usr/bin/timeout', '--signal=TERM', '--kill-after=60', str(150 * 60 - 600 - 300)
                                    if 150 * 60 - 600 - 300 < 7800 else '7800', sys.executable])
        tail = argv[argv.index('--'):]
        self.assertEqual(tail, ['--', 'cargo', 'test', '--no-fail-fast', '--features', 'sal-postgres'])
        self.assertIn('--test-arg=--test-threads=1', argv)
        self.assertIn('--test-arg=--show-output', argv)
        self.assertNotIn('--url', argv)

    def test_teardown_passes_template_run_id_and_the_url_database(self):
        # PR 9686 dependency: teardown refuses without an explicit template and
        # checks --db against the URL database; the entry never parses refusal text.
        host = FakeHost(self.e, write_logs=all_good)
        self.step(host)
        ((argv, env),) = [(a, e) for kind, a, e in host.calls if 'teardown' in a]
        run_id = host.env_lines[0].split('=', 1)[1]
        self.assertEqual(argv[argv.index('--db') + 1], SHARED_DB)
        self.assertEqual(argv[argv.index('--run-id') + 1], run_id)
        self.assertEqual(env['AI_MEMORY_TEST_PG_TEMPLATE'], TEMPLATE)
        self.assertEqual(env['AI_MEMORY_TEST_PG_RUN_ID'], run_id)
        self.assertEqual(env['AI_MEMORY_TEST_POSTGRES_URL'], SECRET_URL)

    def test_teardown_after_a_failed_setup_still_names_the_template(self):
        host = FakeHost(self.e, setup_out=(3, ''), write_logs=all_good)
        self.step(host)
        ((_argv, env),) = [(a, e) for kind, a, e in host.calls if 'teardown' in a]
        self.assertEqual(env['AI_MEMORY_TEST_PG_TEMPLATE'], TEMPLATE)

    def test_db_that_is_not_the_url_database_fails_before_setup(self):
        host = FakeHost(self.e, write_logs=all_good)
        rc, out = self.step(host, CI_FED_DB='ai_memory_other_9592')
        self.assertEqual(rc, 1)
        self.assertIn('CI_FED_DB does not name the database of AI_MEMORY_TEST_POSTGRES_URL', out)
        self.assertEqual(host.calls, [])

    def test_setup_naming_another_template_fails_closed(self):
        host = FakeHost(self.e, setup_out=(0, 'AI_MEMORY_TEST_PG_TEMPLATE=other_tpl\n'), write_logs=all_good)
        self.assert_red(host, 'setup template is not %s' % TEMPLATE)

    def test_prebuild_builds_only_the_selection(self):
        host = FakeHost(self.e, write_logs=all_good)
        self.step(host)
        prebuild = [argv for kind, argv, _ in host.calls if '--no-run' in argv]
        self.assertEqual(prebuild, [['cargo', 'test', '--locked', '--no-run', '--features', 'sal-postgres',
                                     '--test', 'alpha_9592', '--test', 'beta_9592', '--test', 'resid_9592']])

    def assert_red(self, host, reason):
        rc, out = self.step(host)
        self.assertEqual(rc, 1, out)
        self.assertIn(reason, out)
        self.assertEqual(host.leftover_checks, 1, 'teardown and the leftover check always run')
        return out

    def test_wrapper_exit_two_fails_closed(self):
        self.assert_red(FakeHost(self.e, run_rc={'--targets-file': 2}, write_logs=all_good),
                        'wrapper error (exit 2)')

    def test_wrapper_exit_three_fails_closed(self):
        self.assert_red(FakeHost(self.e, run_rc={'--targets-file': 3}, write_logs=all_good),
                        'clone mint/hold failure (exit 3)')

    def test_watchdog_exit_fails_closed(self):
        self.assert_red(FakeHost(self.e, run_rc={'--targets-file': 124}, write_logs=all_good),
                        'watchdog expired (exit 124)')

    def test_terminated_still_tears_down(self):
        self.assert_red(FakeHost(self.e, run_rc={'--targets-file': 143}, write_logs=all_good),
                        'terminated (exit 143)')

    def test_test_failures_fail(self):
        self.assert_red(FakeHost(self.e, run_rc={'--targets-file': 101}, write_logs=all_good),
                        'test failures (exit 101)')

    def test_missing_log_fails_closed(self):
        def missing(log_dir, run_id):
            all_good(log_dir, run_id)
            (log_dir / 'beta_9592.log').unlink()
        self.assert_red(FakeHost(self.e, write_logs=missing), 'missing log: beta_9592')

    def test_zero_test_binary_fails_closed(self):
        def zero(log_dir, run_id):
            all_good(log_dir, run_id)
            (log_dir / 'beta_9592.log').write_text(
                good_log('beta_9592', 'ai_memory_t_%s_1700000000_000000ff' % run_id, 'isolated', tests=0))
        self.assert_red(FakeHost(self.e, write_logs=zero), 'zero tests: beta_9592')

    def test_log_without_result_line_fails_closed(self):
        def no_result(log_dir, run_id):
            all_good(log_dir, run_id)
            (log_dir / 'beta_9592.log').write_text(
                '# [pg_isolated_binary] current_database=ai_memory_t_%s_1700000000_000000ff mode=isolated\n'
                'error: linking failed\n' % run_id)
        self.assert_red(FakeHost(self.e, write_logs=no_result), 'no test result line: beta_9592')

    def test_leftover_clone_after_teardown_fails_closed(self):
        self.assert_red(FakeHost(self.e, leftovers=(1, 0), write_logs=all_good),
                        'leftover clones after teardown: clones=1 template=0')

    def test_leftover_template_after_teardown_fails_closed(self):
        self.assert_red(FakeHost(self.e, leftovers=(0, 1), write_logs=all_good),
                        'leftover clones after teardown: clones=0 template=1')

    def test_teardown_failure_fails_closed(self):
        self.assert_red(FakeHost(self.e, run_rc={'teardown': 1}, write_logs=all_good),
                        'wrapper teardown failed (exit 1)')

    def test_setup_without_template_fails_closed(self):
        host = FakeHost(self.e, setup_out=(0, 'AI_MEMORY_TEST_PG_RUN_ID=r0\n'), write_logs=all_good)
        self.assert_red(host, 'setup emitted no AI_MEMORY_TEST_PG_TEMPLATE')
        self.assertEqual(self.wrapper_runs(host)[:1], [])

    def test_setup_failure_fails_closed(self):
        host = FakeHost(self.e, setup_out=(3, ''), write_logs=all_good)
        self.assert_red(host, 'wrapper setup failed (exit 3)')

    def test_binary_not_on_a_clone_of_this_run_fails(self):
        def foreign(log_dir, run_id):
            all_good(log_dir, run_id)
            (log_dir / 'beta_9592.log').write_text(good_log('beta_9592', SHARED_DB, 'isolated'))
        self.assert_red(FakeHost(self.e, write_logs=foreign),
                        'not on a clone of this run: beta_9592 (current_database=%s)' % SHARED_DB)

    def test_two_binaries_on_one_clone_fail(self):
        def shared(log_dir, run_id):
            all_good(log_dir, run_id)
            text = (log_dir / 'alpha_9592.log').read_text().replace('alpha_9592', 'beta_9592')
            (log_dir / 'beta_9592.log').write_text(text)
        self.assert_red(FakeHost(self.e, write_logs=shared), 'duplicate database: alpha_9592 and beta_9592 share')

    def test_residual_off_the_shared_database_fails(self):
        def moved(log_dir, run_id):
            all_good(log_dir, run_id)
            (log_dir / 'resid_9592.log').write_text(
                good_log('resid_9592', 'ai_memory_t_%s_1700000000_000000aa' % run_id, 'isolated'))
        self.assert_red(FakeHost(self.e, write_logs=moved),
                        'residual not on the shared database: resid_9592')

    def test_missing_evidence_line_fails(self):
        def bare(log_dir, run_id):
            all_good(log_dir, run_id)
            text = (log_dir / 'beta_9592.log').read_text().split('\n', 1)[1]
            (log_dir / 'beta_9592.log').write_text(text)
        self.assert_red(FakeHost(self.e, write_logs=bare), 'no current_database evidence line: beta_9592')

    def test_self_skipped_pg_test_fails(self):
        def skipped(log_dir, run_id):
            all_good(log_dir, run_id)
            (log_dir / 'beta_9592.log').write_text(
                good_log('beta_9592', 'ai_memory_t_%s_1700000000_000000bb' % run_id, 'isolated',
                         extra='skip: AI_MEMORY_TEST_POSTGRES_URL not set'))
        self.assert_red(FakeHost(self.e, write_logs=skipped),
                        'self-skipped PG test in beta_9592: skip: AI_MEMORY_TEST_POSTGRES_URL not set')


class Inputs(Base):
    def test_mode_none_with_deferred_binaries_listed_fails_closed(self):
        # SA / C-M1: Run tests split the binaries out but the mode stayed none (mutant S20).
        (self.root / 'ci-iso-mode.txt').write_text('none\n')
        host = FakeHost(self.e)
        rc, out = self.step(host)
        self.assertEqual(rc, 1)
        self.assertIn('serial shard step FAIL: mode none but iso_targets.txt lists binaries', out)
        self.assertEqual(host.calls, [])

    def test_mode_none_is_a_notice_and_zero(self):
        (self.root / 'ci-iso-mode.txt').write_text('none\n')
        (self.shard / 'iso_targets.txt').unlink()
        host = FakeHost(self.e)
        rc, out = self.step(host)
        self.assertEqual(rc, 0)
        self.assertIn('[#9592] no serial-shard binaries were deferred to this step', out)
        self.assertEqual(host.calls, [])

    def test_missing_mode_file_fails_closed(self):
        (self.root / 'ci-iso-mode.txt').unlink()
        rc, out = self.step(FakeHost(self.e))
        self.assertEqual(rc, 1)
        self.assertIn('cannot read the isolation mode file', out)

    def test_unknown_mode_fails_closed(self):
        (self.root / 'ci-iso-mode.txt').write_text('maybe\n')
        rc, out = self.step(FakeHost(self.e))
        self.assertEqual(rc, 1)
        self.assertIn("unknown isolation mode 'maybe'", out)

    def test_deferred_with_no_targets_fails_closed(self):
        (self.shard / 'iso_targets.txt').write_text('')
        rc, out = self.step(FakeHost(self.e))
        self.assertEqual(rc, 1)
        self.assertIn('deferred mode but iso_targets.txt lists no binary', out)

    def test_flag_not_set_fails_closed(self):
        rc, out = self.step(FakeHost(self.e), AI_MEMORY_TEST_PG_ISOLATE=None)
        self.assertEqual(rc, 1)
        self.assertIn('the step env does not set AI_MEMORY_TEST_PG_ISOLATE=1', out)

    def test_no_job_time_left_fails_closed(self):
        rc, out = self.step(FakeHost(self.e), TEST_STEP_DEADLINE_MIN='15')
        self.assertEqual(rc, 1)
        self.assertIn('no job time left for the serial shard step', out)

    def test_watchdog_is_capped(self):
        self.assertEqual(self.e.watchdog_secs({'TEST_STEP_DEADLINE_MIN': '600', 'JOB_T0': str(JOB_T0)}, NOW),
                         self.e.WATCHDOG_CAP_SECS)
        self.assertEqual(self.e.watchdog_secs({'TEST_STEP_DEADLINE_MIN': '60', 'JOB_T0': str(JOB_T0)}, NOW),
                         60 * 60 - 600 - self.e.WATCHDOG_MARGIN_SECS)
        self.assertEqual(self.e.watchdog_secs({'JOB_T0': '0123'}, NOW), self.e.WATCHDOG_CAP_SECS)


class KillSwitch(Base):
    """SF / C-L2: with the kill switch on, Run tests ran the binaries serially itself (mode killswitch)."""

    def test_kill_switch_on_with_mode_killswitch_is_a_notice_and_zero(self):
        (self.root / 'ci-iso-mode.txt').write_text('killswitch\n')
        (self.shard / 'iso_targets.txt').unlink()
        host = FakeHost(self.e)
        rc, out = self.step(host, CI_PG_ISOLATE_OFF='1')
        self.assertEqual(rc, 0, out)
        self.assertIn('[#9592] per-binary Postgres isolation disabled by CI_PG_ISOLATE_OFF: '
                      'Run tests ran the serial-shard binaries itself', out)
        self.assertEqual(host.calls, [])

    def test_kill_switch_on_but_binaries_deferred_fails_closed(self):
        # The two steps disagree (mutant K1): Run tests deferred, the step sees the switch on.
        rc, out = self.step(FakeHost(self.e), CI_PG_ISOLATE_OFF='1')
        self.assertEqual(rc, 1)
        self.assertIn('serial shard step FAIL: the kill switch is on but the mode file says deferred', out)


class SelfSkip(Base):
    def test_detector_forms(self):
        hits = self.e.self_skip_lines('\n'.join([
            'skip: AI_MEMORY_TEST_POSTGRES_URL not set',
            'skipping: AI_MEMORY_TEST_POSTGRES_URL unset',
            'test skipped: PostgresStore::connect failed: refused',
            'skip: cannot reach AI_MEMORY_TEST_POSTGRES_URL: ' + SECRET_URL,
            'skip: no AI_MEMORY_TEST_POSTGRES_URL',
            'skip: AI_MEMORY_TEST_AGE_URL not set',
            'skipping: openssl not available on PATH',
            'test t0 ... ok',
            '# [pg_isolated_binary] skip connect failed',
        ]))
        # SE: any skip print is red, whatever the marker (b29 205/723, justin 130 in 47 binaries).
        self.assertEqual(hits, ['skip: AI_MEMORY_TEST_POSTGRES_URL not set',
                                'skipping: AI_MEMORY_TEST_POSTGRES_URL unset',
                                'test skipped: PostgresStore::connect failed: refused',
                                'skip: cannot reach AI_MEMORY_TEST_POSTGRES_URL: <redacted-url>',
                                'skip: no AI_MEMORY_TEST_POSTGRES_URL',
                                'skip: AI_MEMORY_TEST_AGE_URL not set',
                                'skipping: openssl not available on PATH'])

    def test_detector_bounds_long_lines(self):
        hits = self.e.self_skip_lines('skip: connect failed ' + 'x' * 100_000)
        self.assertEqual(len(hits), 1)
        self.assertLessEqual(len(hits[0]), self.e.SKIP_LINE_MAX)


class Leftovers(Base):
    def test_leftovers_command(self):
        host = FakeHost(self.e, leftovers=(2, 1))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_leftovers(host, dict(self.env, AI_MEMORY_TEST_PG_RUN_ID='rabc'))
        self.assertEqual(rc, 1)
        self.assertIn('[#9592] isolation leftovers after teardown: clones=2 template=1', buf.getvalue())

    def test_leftovers_clean(self):
        host = FakeHost(self.e)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_leftovers(host, dict(self.env, AI_MEMORY_TEST_PG_RUN_ID='rabc'))
        self.assertEqual(rc, 0)
        self.assertIn('[#9592] isolation leftovers after teardown: clones=0 template=0', buf.getvalue())

    def test_leftovers_without_a_run_id_fails_closed(self):
        # SB: an unset run id is red, never "nothing to check".
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_leftovers(FakeHost(self.e), self.env)
        self.assertEqual(rc, 1)
        self.assertIn('serial shard step FAIL: no isolation run id (AI_MEMORY_TEST_PG_RUN_ID or ci-iso-run.txt)',
                      buf.getvalue())

    def test_leftovers_reads_the_run_file(self):
        (self.root / 'ci-iso-run.txt').write_text('AI_MEMORY_TEST_PG_RUN_ID=rabc\n')
        host = FakeHost(self.e, leftovers=(1, 0))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_leftovers(host, self.env)
        self.assertEqual(rc, 1)
        self.assertIn('[#9592] isolation leftovers after teardown: clones=1 template=0', buf.getvalue())


class Cleanup(Base):
    """I-11: the always() Cleanup step tears this run down again, then proves nothing is left."""

    def setUp(self):
        super().setUp()
        (self.root / 'ci-iso-run.txt').write_text('AI_MEMORY_TEST_PG_RUN_ID=rabc\n')
        (self.root / 'ci-iso-ledger.txt').write_text(ledger_text(TARGETS, 'rabc'))

    def cleanup(self, host, **env_over):
        env = dict(self.env, AI_MEMORY_TEST_PG_RUN_ID='rabc')
        env.update(env_over)
        env = {k: v for k, v in env.items() if v is not None}
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_cleanup(host, env)
        out = buf.getvalue()
        self.assertNotIn(SECRET_URL, out)
        return rc, out

    def test_cleanup_tears_down_with_explicit_template_and_url_database(self):
        host = FakeHost(self.e)
        rc, out = self.cleanup(host)
        self.assertEqual(rc, 0, out)
        ((argv, env),) = [(a, e) for kind, a, e in host.calls if 'teardown' in a]
        self.assertEqual(argv[argv.index('--db') + 1], SHARED_DB)
        self.assertEqual(argv[argv.index('--run-id') + 1], 'rabc')
        self.assertNotIn('--url', argv)
        self.assertEqual(env['AI_MEMORY_TEST_PG_TEMPLATE'], TEMPLATE)
        self.assertEqual(host.leftover_checks, 1)
        self.assertIn('[#9592] isolation leftovers after teardown: clones=0 template=0', out)

    def test_cleanup_reports_leftovers(self):
        rc, out = self.cleanup(FakeHost(self.e, leftovers=(1, 1)))
        self.assertEqual(rc, 1)
        self.assertIn('[#9592] isolation leftovers after teardown: clones=1 template=1', out)

    def test_cleanup_teardown_failure_fails(self):
        host = FakeHost(self.e, run_rc={'teardown': 2})
        rc, out = self.cleanup(host)
        self.assertEqual(rc, 1)
        self.assertIn('wrapper teardown failed (exit 2)', out)
        self.assertEqual(host.leftover_checks, 1)

    def test_cleanup_deferred_without_a_run_file_fails_closed(self):
        # SB: mode deferred and no run id is red (the step was killed before it wrote one, or never ran).
        (self.root / 'ci-iso-run.txt').unlink()
        host = FakeHost(self.e)
        rc, out = self.cleanup(host, AI_MEMORY_TEST_PG_RUN_ID=None)
        self.assertEqual(rc, 1)
        self.assertIn('serial shard step FAIL: cannot read ci-iso-run.txt: the isolated step never started', out)
        self.assertEqual(host.calls, [])

    def test_cleanup_uses_the_run_file_id_without_the_env(self):
        host = FakeHost(self.e)
        rc, out = self.cleanup(host, AI_MEMORY_TEST_PG_RUN_ID=None)
        self.assertEqual(rc, 0, out)
        ((argv, _env),) = [(a, e) for kind, a, e in host.calls if 'teardown' in a]
        self.assertEqual(argv[argv.index('--run-id') + 1], 'rabc')

    def test_cleanup_refuses_a_db_that_is_not_the_url_database(self):
        host = FakeHost(self.e)
        rc, out = self.cleanup(host, CI_FED_DB='ai_memory_other_9592')
        self.assertEqual(rc, 1)
        self.assertIn('CI_FED_DB does not name the database of AI_MEMORY_TEST_POSTGRES_URL', out)
        self.assertEqual(host.calls, [])


# #9753: run ids the run-file pattern admits (1..63 characters) but the wrapper refuses (over 20), and the
# longest id the wrapper accepts. Written by hand, not taken from the code under test.
RUN_ID_ACCEPTED_9753 = 'r' + 'a' * 19
RUN_IDS_REFUSED_9753 = ('r' + 'a' * 20, 'r' + 'b' * 62)
OTHER_TEMPLATE_9753 = 'ai_memory_other_9592_tpl'
# #9753 (V16): a keyword value the funnel redacts to a longer text; a whole line of them grows past the cap.
EXPANDING_UNIT_9753 = 'password=x '


class StepGuards9753(Base):
    """#9753: one killing test per guard of the serial step that no test pinned (V12, V14, V15, V16, V22)."""

    def cleanup(self, host, **env_over):
        env = dict(self.env, **env_over)
        env = {k: v for k, v in env.items() if v is not None}
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_cleanup(host, env)
        out = buf.getvalue()
        self.assertNotIn(SECRET_URL, out)
        return rc, out

    def leftovers(self, host):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = self.e.cmd_leftovers(host, self.env)
        return rc, buf.getvalue()

    def test_a_run_file_id_the_wrapper_refuses_is_malformed_in_cleanup_and_leftovers(self):
        # V12: the run-file pattern admits up to 63 characters; the wrapper admits 20. Both readers refuse.
        (self.root / 'ci-iso-ledger.txt').write_text(ledger_text(TARGETS, 'rabc'))
        for run_id in RUN_IDS_REFUSED_9753:
            with self.subTest(length=len(run_id)):
                (self.root / 'ci-iso-run.txt').write_text('AI_MEMORY_TEST_PG_RUN_ID=%s\n' % run_id)
                host = FakeHost(self.e)
                rc, out = self.cleanup(host)
                self.assertEqual(rc, 1)
                self.assertIn('serial shard step FAIL: ci-iso-run.txt is malformed', out)
                self.assertEqual(host.calls, [])
                host = FakeHost(self.e)
                rc, out = self.leftovers(host)
                self.assertEqual(rc, 1)
                self.assertIn('serial shard step FAIL: ci-iso-run.txt is malformed', out)
                self.assertEqual(host.leftover_checks, 0)

    def test_the_longest_run_id_the_wrapper_accepts_is_read(self):
        (self.root / 'ci-iso-run.txt').write_text('AI_MEMORY_TEST_PG_RUN_ID=%s\n' % RUN_ID_ACCEPTED_9753)
        self.assertEqual(self.e._read_run_file(self.root), RUN_ID_ACCEPTED_9753)

    def test_mode_none_or_killswitch_with_a_run_file_or_a_ledger_is_red(self):
        # V14: either file alone is a sign the isolated step ran on a leg whose mode says it did not.
        (self.shard / 'iso_targets.txt').write_text('')
        for mode in ('none', 'killswitch'):
            for present in (('ci-iso-run.txt',), ('ci-iso-ledger.txt',), ('ci-iso-run.txt', 'ci-iso-ledger.txt')):
                with self.subTest(mode=mode, present=present):
                    (self.root / 'ci-iso-mode.txt').write_text(mode + '\n')
                    for name in ('ci-iso-run.txt', 'ci-iso-ledger.txt'):
                        (self.root / name).unlink(missing_ok=True)
                    for name in present:
                        (self.root / name).write_text('AI_MEMORY_TEST_PG_RUN_ID=rabc\n')
                    host = FakeHost(self.e)
                    rc, out = self.cleanup(host)
                    self.assertEqual(rc, 1)
                    self.assertIn('serial shard step FAIL: mode %s but ci-iso-run.txt or ci-iso-ledger.txt exists'
                                  % mode, out)
                    self.assertEqual(host.calls, [])

    def test_mode_none_with_neither_file_is_green(self):
        (self.shard / 'iso_targets.txt').write_text('')
        (self.root / 'ci-iso-mode.txt').write_text('none\n')
        rc, out = self.cleanup(FakeHost(self.e))
        self.assertEqual(rc, 0, out)
        self.assertIn('mode none: this leg created no clones', out)

    def test_a_log_directory_that_already_holds_logs_refuses_the_step(self):
        # V15: logs of an earlier run would be read as this run's evidence.
        log_dir = self.shard / 'iso-logs'
        log_dir.mkdir()
        (log_dir / 'alpha_9592.log').write_text(good_log('alpha_9592', SHARED_DB, 'isolated'))
        host = FakeHost(self.e, write_logs=all_good)
        rc, out = self.step(host)
        self.assertEqual(rc, 1)
        self.assertIn('serial shard step FAIL: the log directory already holds logs: %s' % log_dir, out)
        self.assertEqual(host.calls, [])
        self.assertFalse((self.root / 'ci-iso-run.txt').exists())

    def test_an_empty_log_directory_is_allowed(self):
        (self.shard / 'iso-logs').mkdir()
        rc, out = self.step(FakeHost(self.e, write_logs=all_good))
        self.assertEqual(rc, 0, out)

    def test_a_line_that_redaction_grows_past_the_cap_is_cut_and_marked(self):
        # V16: a line under the byte cap whose redacted text is longer than the cap is still bounded.
        cap = self.e.STREAM_LINE_MAX
        units = (cap - 1) // len(EXPANDING_UNIT_9753)
        raw = EXPANDING_UNIT_9753 * units
        self.assertLess(len(raw) + 1, cap)
        self.assertGreater(len(self.e.redact(raw)), cap, 'the fixture must grow past the cap')
        emitted = []
        self.e.redact_lines(io.BytesIO(raw.encode() + b'\n').readline, emitted.append)
        self.assertEqual(len(emitted), 1)
        self.assertTrue(emitted[0].endswith(self.e.TRUNCATED_MARK))
        self.assertEqual(len(emitted[0]), cap + len(self.e.TRUNCATED_MARK))
        self.assertNotIn('password=x', emitted[0])

    def test_a_line_redaction_keeps_under_the_cap_is_not_marked(self):
        emitted = []
        self.e.redact_lines(io.BytesIO(b'password=x tail\n').readline, emitted.append)
        self.assertEqual(emitted, ['password=<redacted> tail'])

    def test_cleanup_refuses_a_template_that_is_not_the_url_databases(self):
        # V22: a template from another run or database is never torn down or checked by this leg.
        (self.root / 'ci-iso-run.txt').write_text('AI_MEMORY_TEST_PG_RUN_ID=rabc\n')
        (self.root / 'ci-iso-ledger.txt').write_text(ledger_text(TARGETS, 'rabc'))
        host = FakeHost(self.e)
        rc, out = self.cleanup(host, AI_MEMORY_TEST_PG_TEMPLATE=OTHER_TEMPLATE_9753)
        self.assertEqual(rc, 1)
        self.assertIn('serial shard step FAIL: AI_MEMORY_TEST_PG_TEMPLATE is not %s' % TEMPLATE, out)
        self.assertEqual(host.calls, [])
        for same in ('', TEMPLATE):
            with self.subTest(template=same):
                rc, out = self.cleanup(FakeHost(self.e), AI_MEMORY_TEST_PG_TEMPLATE=same)
                self.assertEqual(rc, 0, out)


class Termination(Base):
    """I-11: a TERM while the wrapper runs still tears down and checks for leftovers."""

    def test_sigterm_during_the_run_still_tears_down(self):
        e = self.e

        class Cancelled(FakeHost):
            def run(self, argv, env):
                if 'pg_isolated_binary.py' in ' '.join(argv) and 'run' in argv:
                    self.calls.append(('run', list(argv), dict(env)))
                    raise e.StepCancelled(15)
                return super().run(argv, env)
        host = Cancelled(e, write_logs=all_good)
        rc, out = self.step(host)
        self.assertEqual(rc, 1)
        self.assertIn('cancelled by signal 15', out)
        self.assertEqual(len([a for kind, a, _ in host.calls if 'teardown' in a]), 1)
        self.assertEqual(host.leftover_checks, 1)


class ConcurrentPgPool(Base):
    """#10749: PgTestPool runs poolable and residual concurrently, isolating budget test solo."""

    def test_poolable_and_residual_run_concurrently_with_budget_test_solo(self):
        import os
        e = self.e
        events = []

        class PoolHost(FakeHost):
            def run_parallel(self, jobs):
                events.append(('parallel', [(label, list(argv), dict(env)) for label, argv, env in jobs]))
                return [0 for _ in jobs]

            def run(self, argv, env):
                events.append(('solo', list(argv), dict(env)))
                return 0

        env = dict(os.environ)
        env.update(self.env)
        env['AI_MEMORY_PG_POOL_PREFIX'] = 'ai_memory_p_test'
        env['AI_MEMORY_PG_POOL_SLOTS'] = '10'
        env['CI_PG_POOL_OFF'] = '0'
        env['AI_MEMORY_TEST_PG_ISOLATE'] = '1'
        host = PoolHost(e)
        rc = e._run_pg_pool(
            host, env, self.root,
            ['it_pg_pool_federation', 'it_pg_residual'],
            set(),
            ['--test', 'it_pg_pool_federation', '--test', 'it_pg_residual'],
            ['timeout', '--signal=TERM', '--kill-after=60', '1800'],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(events), 4)  # prebuild (solo), concurrent triple, residual budget (solo), pool budget (solo)
        self.assertEqual(events[0][0], 'solo')
        self.assertIn('--no-run', events[0][1])
        self.assertEqual(events[1][0], 'parallel')
        labels = [j[0] for j in events[1][1]]
        self.assertEqual(labels, ['pg-pool', 'residual', 'residual-non-pg'])
        pool_argv, pool_env = events[1][1][0][1], events[1][1][0][2]
        res_argv, res_env = events[1][1][1][1], events[1][1][1][2]
        non_pg_argv, non_pg_env = events[1][1][2][1], events[1][1][2][2]
        self.assertIn('ci-pg-pool', pool_argv)
        self.assertEqual(pool_env['AI_MEMORY_TEST_PG_ISOLATE'], '0')
        self.assertIn('-E', pool_argv)
        self.assertIn('not test(=federation_nonce_claims_9192::store_cells::pg::hundred_thousand_claims_stay_bounded_pg_9192)', pool_argv)
        self.assertNotIn('AI_MEMORY_PG_POOL_PREFIX', res_env)
        self.assertIn('-E', res_argv)
        res_expr = res_argv[res_argv.index('-E') + 1]
        self.assertIn('not test(=row_attestations_10040::operational_tables_supersede_and_stay_in_budget_10040)', res_expr)
        self.assertEqual(res_argv[res_argv.index('--test-threads') + 1], '1')
        self.assertNotIn('AI_MEMORY_PG_POOL_PREFIX', non_pg_env)
        self.assertEqual(non_pg_argv[non_pg_argv.index('--test-threads') + 1], str(e.NON_PG_RESIDUAL_THREADS))
        non_pg_expr = non_pg_argv[non_pg_argv.index('-E') + 1]
        self.assertIn('not (%s)' % non_pg_expr, res_expr)
        for mod in e.NON_PG_PARALLEL_RESIDUAL_MODULES:
            self.assertIn('test(/^%s::/)' % mod, non_pg_expr)
        self.assertEqual(events[2][0], 'solo')
        self.assertIn('test(=row_attestations_10040::operational_tables_supersede_and_stay_in_budget_10040)', events[2][1])
        self.assertEqual(events[3][0], 'solo')
        self.assertIn('ci-pg-pool', events[3][1])
        self.assertIn('test(=federation_nonce_claims_9192::store_cells::pg::hundred_thousand_claims_stay_bounded_pg_9192)', events[3][1])

    def test_non_pg_parallel_residual_modules_are_valid_non_pg_and_zero_audit_hits(self):
        import re
        e = self.e
        audit_spec = importlib.util.spec_from_file_location(
            'pg_isolate_cluster_audit_check', REPO / 'scripts' / 'ci' / 'pg_isolate_cluster_audit.py'
        )
        audit = importlib.util.module_from_spec(audit_spec)
        audit_spec.loader.exec_module(audit)

        main_rs = (REPO / 'tests' / 'it_pg_residual' / 'main.rs').read_text(encoding='utf-8')
        declared = set(re.findall(r'^\s*mod\s+([A-Za-z0-9_]+);', main_rs, re.M))
        pg_pat = re.compile(
            r'AI_MEMORY_TEST_POSTGRES_URL|PostgresStore|sal-postgres|pg_barrier|'
            r'postgres_env|AI_MEMORY_TEST_AGE_URL|PgTestPool|5445|postgres://|postgresql://|live_pg|postgres_url'
        )
        self.assertEqual(len(e.NON_PG_PARALLEL_RESIDUAL_MODULES), len(set(e.NON_PG_PARALLEL_RESIDUAL_MODULES)))
        for mod in e.NON_PG_PARALLEL_RESIDUAL_MODULES:
            with self.subTest(module=mod):
                self.assertIn(mod, declared)
                for budget_test in e.BUDGET_ISOLATED_RESIDUAL_TESTS:
                    self.assertFalse(budget_test.startswith(mod + '::'))
                p_file = REPO / 'tests' / 'it_pg_residual' / f'{mod}.rs'
                p_dir = REPO / 'tests' / 'it_pg_residual' / mod
                files = ([p_file] if p_file.is_file() else []) + (sorted(p_dir.rglob('*.rs')) if p_dir.is_dir() else [])
                self.assertTrue(files, f'no source files for {mod}')
                for src_path in files:
                    txt = src_path.read_text(encoding='utf-8', errors='replace')
                    self.assertIsNone(pg_pat.search(txt), f'{src_path} references Postgres')
                    self.assertEqual(list(audit.audit_text(txt)), [], f'{src_path} has cluster/load audit hits')

    def test_host_run_parallel_streams_both_children(self):
        import os
        host = self.e.Host()
        rcs = host.run_parallel([
            ('a', [sys.executable, '-c', 'print("hello-a")'], dict(os.environ)),
            ('b', [sys.executable, '-c', 'import sys; sys.exit(7)'], dict(os.environ)),
        ])
        self.assertEqual(rcs, [0, 7])

    def test_host_run_parallel_cleans_first_child_when_second_popen_fails(self):
        import os
        from unittest.mock import patch
        host = self.e.Host()
        spawned = []
        real_popen = self.e.subprocess.Popen

        def fake_popen(argv, **kwargs):
            if len(spawned) == 1:
                raise FileNotFoundError('missing second binary')
            proc = real_popen(argv, **kwargs)
            spawned.append(proc)
            return proc

        with patch.object(self.e.subprocess, 'Popen', side_effect=fake_popen):
            with self.assertRaises(FileNotFoundError):
                host.run_parallel([
                    ('sleep', [sys.executable, '-c', 'import time; time.sleep(30)'], dict(os.environ)),
                    ('missing', ['no-such-binary-9592'], dict(os.environ)),
                ])
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll())


if __name__ == '__main__':
    unittest.main()
