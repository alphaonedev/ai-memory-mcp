#!/usr/bin/env python3
"""Unit tests for the verified consolidation parity map in scripts/ci/compare_test_sets.py (#10749).

Run: python3 -I -m unittest discover -s scripts/ci/tests -p test_compare_test_sets_consolidation_map_10749.py -v
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / 'scripts' / 'ci' / 'compare_test_sets.py'
SPEC = importlib.util.spec_from_file_location('compare_test_sets_10749', SCRIPT)
cts = importlib.util.module_from_spec(SPEC)
sys.modules['compare_test_sets_10749'] = cts
SPEC.loader.exec_module(cts)

SCRATCH_ROOT = REPO / '.local-runs' / 'cts-consolidation-10749'
LIB_SOURCE = '/'.join(('s' + 'rc', 'lib.rs'))
MAIN_SOURCE = '/'.join(('s' + 'rc', 'main.rs'))

BASELINE_CARGO_LOG = (
    '   Compiling ai-memory v1.0.1 (/w)\n'
    f'     Running unittests {LIB_SOURCE} (target/debug/deps/ai_memory-0123456789abcdef)\n\n'
    'running 2 tests\n'
    'test store::sqlite::tests::alpha ... ok\n'
    'test store::sqlite::tests::beta ... FAILED\n\n'
    'test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n'
    f'     Running unittests {MAIN_SOURCE} (target/debug/deps/ai_memory-fedcba9876543210)\n\n'
    'running 1 test\n'
    'test cli::tests::parse ... ok\n\n'
    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\n'
    '     Running tests/recall_basic.rs (target/debug/deps/recall_basic-aaaaaaaaaaaaaaaa)\n\n'
    'running 3 tests\n'
    'test recall_one ... ok\n'
    'test sub::nested_two ... ok\n'
    'test sub::deep::three ... FAILED\n\n'
    'test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n\n'
    '     Running tests/lifecycle-gc.rs (target/debug/deps/lifecycle_gc-bbbbbbbbbbbbbbbb)\n\n'
    'running 2 tests\n'
    'test gc_clean ... ok\n'
    'test nested::gc_prune ... ok\n\n'
    'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s\n\n'
    '     Running tests/issue_800_batman_mode.rs (target/debug/deps/issue_800_batman_mode-cccccccccccccccc)\n\n'
    'running 1 test\n'
    'test batman_stays_standalone ... ok\n\n'
    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s\n'
)

CONSOLIDATED_NEXTEST_LOG = (
    '    Starting 9 tests across 4 binaries\n'
    '        PASS [   0.011s] ai-memory store::sqlite::tests::alpha\n'
    '        FAIL [   0.012s] ai-memory store::sqlite::tests::beta\n'
    '        PASS [   0.004s] ai-memory::bin/ai-memory cli::tests::parse\n'
    '        PASS [   0.020s] ai-memory::it_sqlite_core recall_basic::recall_one\n'
    '        PASS [   0.021s] ai-memory::it_sqlite_core recall_basic::sub::nested_two\n'
    '        FAIL [   0.022s] ai-memory::it_sqlite_core recall_basic::sub::deep::three\n'
    '        PASS [   0.015s] ai-memory::it_sqlite_core storage::lifecycle_gc::gc_clean\n'
    '        PASS [   0.016s] ai-memory::it_sqlite_core storage::lifecycle_gc::nested::gc_prune\n'
    '        PASS [   0.010s] ai-memory::issue_800_batman_mode batman_stays_standalone\n'
    '------------\n'
    '     Summary [   0.100s] 9 tests run: 7 passed, 2 failed, 0 skipped\n'
)

CONSOLIDATED_JUNIT_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="9" failures="2">
  <testsuite name="ai-memory" tests="2" failures="1">
    <testcase name="store::sqlite::tests::alpha" classname="ai-memory" time="0.011"/>
    <testcase name="store::sqlite::tests::beta" classname="ai-memory" time="0.012">
      <failure message="boom"/>
    </testcase>
  </testsuite>
  <testsuite name="ai-memory::bin/ai-memory" tests="1" failures="0">
    <testcase name="cli::tests::parse" classname="ai-memory::bin/ai-memory" time="0.004"/>
  </testsuite>
  <testsuite name="ai-memory::it_sqlite_core" tests="5" failures="1">
    <testcase name="recall_basic::recall_one" classname="ai-memory::it_sqlite_core" time="0.02"/>
    <testcase name="recall_basic::sub::nested_two" classname="ai-memory::it_sqlite_core" time="0.02"/>
    <testcase name="recall_basic::sub::deep::three" classname="ai-memory::it_sqlite_core" time="0.02">
      <failure message="boom"/>
    </testcase>
    <testcase name="storage::lifecycle_gc::gc_clean" classname="ai-memory::it_sqlite_core" time="0.01"/>
    <testcase name="storage::lifecycle_gc::nested::gc_prune" classname="ai-memory::it_sqlite_core" time="0.01"/>
  </testsuite>
  <testsuite name="ai-memory::issue_800_batman_mode" tests="1" failures="0">
    <testcase name="batman_stays_standalone" classname="ai-memory::issue_800_batman_mode" time="0.01"/>
  </testsuite>
</testsuites>
"""

VALID_MAP = {
    'version': 1,
    'mappings': {
        'recall_basic': {
            'new_bin': 'it_sqlite_core',
            'mod_prefix': 'recall_basic',
        },
        'lifecycle-gc': {
            'new_bin': 'it-sqlite-core',
            'mod_prefix': 'storage::lifecycle_gc',
        },
    },
}


class ConsolidationMapValidation(unittest.TestCase):
    """Fail-closed validation of consolidation parity map schema and invariants."""

    def test_valid_map_normalizes_hyphens_and_accepts_nested_mod_prefix(self):
        parsed = cts.parse_consolidation_map(json.dumps(VALID_MAP))
        self.assertEqual(parsed, {
            'recall_basic': ('it_sqlite_core', 'recall_basic'),
            'lifecycle_gc': ('it_sqlite_core', 'storage::lifecycle_gc'),
        })

    def test_rejects_malformed_json_and_non_object_root(self):
        for bad in ('{not json', '', '[]', 'null', '"str"', '123'):
            with self.subTest(bad=bad):
                with self.assertRaises(cts.ParseError):
                    cts.parse_consolidation_map(bad)

    def test_rejects_missing_or_unsupported_version(self):
        for payload in (
            {'mappings': {}},
            {'version': 2, 'mappings': {}},
            {'version': 0, 'mappings': {}},
            {'version': '1', 'mappings': {}},
            {'version': True, 'mappings': {}},
            {'version': None, 'mappings': {}},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(cts.ParseError) as ctx:
                    cts.parse_consolidation_map(json.dumps(payload))
                self.assertIn('version', str(ctx.exception))

    def test_rejects_unexpected_top_level_key(self):
        payload = {'version': 1, 'mappings': {}, 'mapping': {}}
        with self.assertRaises(cts.ParseError) as ctx:
            cts.parse_consolidation_map(json.dumps(payload))
        self.assertIn('unexpected top-level key', str(ctx.exception))

    def test_rejects_non_object_mappings_or_entries(self):
        for payload in (
            {'version': 1},
            {'version': 1, 'mappings': []},
            {'version': 1, 'mappings': None},
            {'version': 1, 'mappings': {'a': 'not-an-object'}},
            {'version': 1, 'mappings': {'a': {'new_bin': 'it_a'}}},
            {'version': 1, 'mappings': {'a': {'new_bin': 'it_a', 'mod_prefix': 'a', 'extra': 1}}},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(cts.ParseError):
                    cts.parse_consolidation_map(json.dumps(payload))

    def test_rejects_invalid_old_bin_new_bin_and_mod_prefix(self):
        bad_bins = ['', '123bad', 'bin/a', 'a::b', 'a b', 'lib', 'a.rs', 'lib\n', 'old_a\n', 'it_core\n', 42]
        for bad in bad_bins:
            with self.subTest(old_bin=bad):
                if isinstance(bad, str):
                    payload = {'version': 1, 'mappings': {bad: {'new_bin': 'it_x', 'mod_prefix': 'm'}}}
                    with self.assertRaises(cts.ParseError):
                        cts.parse_consolidation_map(json.dumps(payload))
            with self.subTest(new_bin=bad):
                payload = {'version': 1, 'mappings': {'old_a': {'new_bin': bad, 'mod_prefix': 'm'}}}
                with self.assertRaises(cts.ParseError):
                    cts.parse_consolidation_map(json.dumps(payload))

        bad_prefixes = ['', '123bad', '::leading', 'trailing::', 'a:::b', 'a-b', 'a/b', 'a b', 'a::123', 'm\n', 'm::sub\n', 99]
        for bad in bad_prefixes:
            with self.subTest(mod_prefix=bad):
                payload = {'version': 1, 'mappings': {'old_a': {'new_bin': 'it_x', 'mod_prefix': bad}}}
                with self.assertRaises(cts.ParseError) as ctx:
                    cts.parse_consolidation_map(json.dumps(payload))
                self.assertIn('mod_prefix', str(ctx.exception))

    def test_rejects_duplicate_json_keys_at_all_levels(self):
        cases = (
            ('dup version', '{"version": 2, "version": 1, "mappings": {}}'),
            ('dup mappings', '{"version": 1, "mappings": {"a": {"new_bin": "b1", "mod_prefix": "m1"}}, "mappings": {}}'),
            ('dup old_bin', '{"version": 1, "mappings": {"old_a": {"new_bin": "it_one", "mod_prefix": "m1"}, "old_a": {"new_bin": "it_two", "mod_prefix": "m2"}}}'),
            ('dup entry key', '{"version": 1, "mappings": {"old_a": {"new_bin": "it_one", "new_bin": "it_two", "mod_prefix": "m1"}}}'),
        )
        for label, raw in cases:
            with self.subTest(label=label):
                with self.assertRaises(cts.ParseError) as ctx:
                    cts.parse_consolidation_map(raw)
                self.assertIn('duplicate JSON key', str(ctx.exception))

    def test_validates_optional_comment_is_string(self):
        self.assertEqual(
            cts.parse_consolidation_map(json.dumps({'version': 1, '_comment': 'ok note', 'mappings': {}})),
            {},
        )
        for bad in ({'evil': 1}, ['a'], 123, True, None):
            with self.subTest(comment=bad):
                with self.assertRaises(cts.ParseError) as ctx:
                    cts.parse_consolidation_map(json.dumps({'version': 1, '_comment': bad, 'mappings': {}}))
                self.assertIn('_comment', str(ctx.exception))

    def test_rejects_duplicate_target_collision_in_map(self):
        payload = {
            'version': 1,
            'mappings': {
                'old_a': {'new_bin': 'it_sqlite_core', 'mod_prefix': 'shared_mod'},
                'old_b': {'new_bin': 'it-sqlite-core', 'mod_prefix': 'shared_mod'},
            },
        }
        with self.assertRaises(cts.ParseError) as ctx:
            cts.parse_consolidation_map(json.dumps(payload))
        self.assertIn('duplicate target', str(ctx.exception))

    def test_rejects_duplicate_old_bin_after_hyphen_normalization(self):
        payload = {
            'version': 1,
            'mappings': {
                'old-a': {'new_bin': 'it_sqlite_core', 'mod_prefix': 'mod_one'},
                'old_a': {'new_bin': 'it_sqlite_core', 'mod_prefix': 'mod_two'},
            },
        }
        with self.assertRaises(cts.ParseError) as ctx:
            cts.parse_consolidation_map(json.dumps(payload))
        self.assertIn('duplicate old_bin', str(ctx.exception))

    def test_rejects_runtime_collision_between_mapped_and_unmapped_baseline_tests(self):
        baseline = {
            ('old_a', 'test_one'): cts.PASS,
            ('it_sqlite_core', 'old_a::test_one'): cts.PASS,
        }
        mapping = {'old_a': ('it_sqlite_core', 'old_a')}
        with self.assertRaises(cts.ParseError) as ctx:
            cts.apply_consolidation_map(baseline, mapping)
        self.assertIn('collision', str(ctx.exception))

    def test_rejects_runtime_collision_between_nested_prefixes(self):
        baseline = {
            ('bin_a', 'sub::t1'): cts.PASS,
            ('bin_b', 't1'): cts.PASS,
        }
        mapping = {
            'bin_a': ('it_core', 'alpha'),
            'bin_b': ('it_core', 'alpha::sub'),
        }
        with self.assertRaises(cts.ParseError) as ctx:
            cts.apply_consolidation_map(baseline, mapping)
        self.assertIn('collision', str(ctx.exception))

    def test_strict_mode_rejects_unused_map_entries(self):
        baseline = {('old_a', 't1'): cts.PASS}
        mapping = {
            'old_a': ('it_core', 'old_a'),
            'stale_bin': ('it_core', 'stale_bin'),
        }
        res = cts.apply_consolidation_map(baseline, mapping, strict=False)
        self.assertEqual(res.unused_bins, ['stale_bin'])
        with self.assertRaises(cts.ParseError) as ctx:
            cts.apply_consolidation_map(baseline, mapping, strict=True)
        self.assertIn('stale_bin', str(ctx.exception))


class ConsolidationMapCli(unittest.TestCase):
    """End-to-end CLI parity verification with --consolidation-map."""

    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix='cts10749-', dir=str(SCRATCH_ROOT)))
        self.cargo = self.work / 'cargo.log'
        self.nextest = self.work / 'nextest.log'
        self.junit = self.work / 'junit.xml'
        self.map_path = self.work / 'map.json'
        self.cargo.write_text(BASELINE_CARGO_LOG, encoding='utf-8')
        self.nextest.write_text(CONSOLIDATED_NEXTEST_LOG, encoding='utf-8')
        self.junit.write_text(CONSOLIDATED_JUNIT_XML, encoding='utf-8')
        self.map_path.write_text(json.dumps(VALID_MAP), encoding='utf-8')

    def tearDown(self):
        shutil.rmtree(str(self.work), ignore_errors=True)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, '-I', str(SCRIPT)] + list(args),
            capture_output=True, text=True, timeout=60,
        )

    def test_consolidated_nextest_log_passes_with_100_percent_bijective_parity(self):
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.map_path),
            '--strict-consolidation-map',
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('RESULT: IDENTICAL', done.stdout)
        self.assertIn('consolidation map: 5 baseline tests remapped across 2 of 2 mapped binaries (0 unused)',
                      done.stdout)
        self.assertIn('totals: cargo 9 of 9, nextest 9 of 9', done.stdout)

    def test_consolidated_junit_candidate_passes(self):
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-junit', str(self.junit),
            '--consolidation-map', str(self.map_path),
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('RESULT: IDENTICAL', done.stdout)

    def test_single_dropped_test_inside_consolidated_binary_fails(self):
        dropped = (
            CONSOLIDATED_NEXTEST_LOG
            .replace('        PASS [   0.021s] ai-memory::it_sqlite_core recall_basic::sub::nested_two\n', '')
            .replace('9 tests run: 7 passed', '8 tests run: 6 passed')
        )
        self.nextest.write_text(dropped, encoding='utf-8')
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.map_path),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('RESULT: DIFFERENT', done.stdout)
        self.assertIn('it_sqlite_core recall_basic::sub::nested_two', done.stdout)

    def test_mis_prefixed_or_renamed_test_fails(self):
        renamed = CONSOLIDATED_NEXTEST_LOG.replace(
            'storage::lifecycle_gc::gc_clean',
            'wrong_prefix::lifecycle_gc::gc_clean',
        )
        self.nextest.write_text(renamed, encoding='utf-8')
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.map_path),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('RESULT: DIFFERENT', done.stdout)
        self.assertIn('storage::lifecycle_gc::gc_clean', done.stdout)
        self.assertIn('wrong_prefix::lifecycle_gc::gc_clean', done.stdout)

    def test_wrong_new_bin_fails(self):
        wrong_bin = CONSOLIDATED_NEXTEST_LOG.replace(
            'ai-memory::it_sqlite_core recall_basic::recall_one',
            'ai-memory::it_other_bin recall_basic::recall_one',
        )
        self.nextest.write_text(wrong_bin, encoding='utf-8')
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.map_path),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('RESULT: DIFFERENT', done.stdout)
        self.assertIn('it_other_bin recall_basic::recall_one', done.stdout)

    def test_extra_unexpected_test_in_candidate_fails(self):
        extra = (
            CONSOLIDATED_NEXTEST_LOG
            .replace('------------\n', '        PASS [   0.001s] ai-memory::it_sqlite_core extra_test\n------------\n')
            .replace('9 tests run: 7 passed', '10 tests run: 8 passed')
        )
        self.nextest.write_text(extra, encoding='utf-8')
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.map_path),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('RESULT: DIFFERENT', done.stdout)
        self.assertIn('it_sqlite_core extra_test', done.stdout)

    def test_outcome_flip_on_remapped_test_fails(self):
        flipped = (
            CONSOLIDATED_NEXTEST_LOG
            .replace('        FAIL [   0.022s] ai-memory::it_sqlite_core recall_basic::sub::deep::three',
                     '        PASS [   0.022s] ai-memory::it_sqlite_core recall_basic::sub::deep::three')
            .replace('7 passed, 2 failed', '8 passed, 1 failed')
        )
        self.nextest.write_text(flipped, encoding='utf-8')
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.map_path),
        )
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn('it_sqlite_core recall_basic::sub::deep::three: fail -> pass', done.stdout)

    def test_missing_directory_and_escaping_symlink_map_fail_closed_exit_two(self):
        # Missing file
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(self.work / 'no-such-map.json'),
        )
        self.assertEqual(done.returncode, 2)

        # Directory instead of regular file
        dir_map = self.work / 'dir_map'
        dir_map.mkdir()
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(dir_map),
        )
        self.assertEqual(done.returncode, 2)
        self.assertIn('not a regular file', done.stderr)

        # Intra-directory symlink is also refused fail-closed (no O_NOFOLLOW TOCTOU)
        intra_link = self.work / 'intra.json'
        os.symlink(str(self.map_path), str(intra_link))
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--consolidation-map', str(intra_link),
        )
        self.assertEqual(done.returncode, 2)
        self.assertIn('symlink', done.stderr)

        # Symlink escaping its parent directory
        outer = Path(tempfile.mkdtemp(prefix='cts10749-outer-', dir=str(SCRATCH_ROOT)))
        try:
            outside_file = outer / 'outside.json'
            outside_file.write_text(json.dumps(VALID_MAP), encoding='utf-8')
            escape_link = self.work / 'escape.json'
            os.symlink(str(outside_file), str(escape_link))
            done = self.run_cli(
                '--cargo-log', str(self.cargo),
                '--nextest-log', str(self.nextest),
                '--consolidation-map', str(escape_link),
            )
            self.assertEqual(done.returncode, 2)
            self.assertIn('symlink escapes', done.stderr)
        finally:
            shutil.rmtree(str(outer), ignore_errors=True)

    def test_empty_consolidation_map_flag_fails_closed_exit_two(self):
        plain_nextest = (
            '        PASS [   0.011s] ai-memory store::sqlite::tests::alpha\n'
            '        FAIL [   0.012s] ai-memory store::sqlite::tests::beta\n'
            '        PASS [   0.004s] ai-memory::bin/ai-memory cli::tests::parse\n'
            '        PASS [   0.020s] ai-memory::recall_basic recall_one\n'
            '        PASS [   0.021s] ai-memory::recall_basic sub::nested_two\n'
            '        FAIL [   0.022s] ai-memory::recall_basic sub::deep::three\n'
            '        PASS [   0.015s] ai-memory::lifecycle_gc gc_clean\n'
            '        PASS [   0.016s] ai-memory::lifecycle_gc nested::gc_prune\n'
            '        PASS [   0.010s] ai-memory::issue_800_batman_mode batman_stays_standalone\n'
            '     Summary [   0.100s] 9 tests run: 7 passed, 2 failed, 0 skipped\n'
        )
        self.nextest.write_text(plain_nextest, encoding='utf-8')
        for bad_arg in ('', '   '):
            with self.subTest(bad_arg=bad_arg):
                done = self.run_cli(
                    '--cargo-log', str(self.cargo),
                    '--nextest-log', str(self.nextest),
                    '--consolidation-map', bad_arg,
                )
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertIn('non-empty', done.stderr)

    def test_strict_flag_without_consolidation_map_exits_two(self):
        done = self.run_cli(
            '--cargo-log', str(self.cargo),
            '--nextest-log', str(self.nextest),
            '--strict-consolidation-map',
        )
        self.assertEqual(done.returncode, 2)
        self.assertIn('--strict-consolidation-map requires --consolidation-map', done.stderr)

    def test_backward_compatible_when_consolidation_map_omitted(self):
        plain_nextest = (
            '        PASS [   0.011s] ai-memory store::sqlite::tests::alpha\n'
            '        FAIL [   0.012s] ai-memory store::sqlite::tests::beta\n'
            '        PASS [   0.004s] ai-memory::bin/ai-memory cli::tests::parse\n'
            '        PASS [   0.020s] ai-memory::recall_basic recall_one\n'
            '        PASS [   0.021s] ai-memory::recall_basic sub::nested_two\n'
            '        FAIL [   0.022s] ai-memory::recall_basic sub::deep::three\n'
            '        PASS [   0.015s] ai-memory::lifecycle_gc gc_clean\n'
            '        PASS [   0.016s] ai-memory::lifecycle_gc nested::gc_prune\n'
            '        PASS [   0.010s] ai-memory::issue_800_batman_mode batman_stays_standalone\n'
            '     Summary [   0.100s] 9 tests run: 7 passed, 2 failed, 0 skipped\n'
        )
        self.nextest.write_text(plain_nextest, encoding='utf-8')
        done = self.run_cli('--cargo-log', str(self.cargo), '--nextest-log', str(self.nextest))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('RESULT: IDENTICAL', done.stdout)
        self.assertNotIn('consolidation map:', done.stdout)


if __name__ == '__main__':
    unittest.main()
