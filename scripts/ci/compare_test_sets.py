#!/usr/bin/env python3
"""Compare the tests two runners executed, and how each one ended (#7259).

Proves a runner swap (``cargo test`` -> ``cargo nextest run``) ran the same
tests with the same outcomes. The baseline is a ``cargo test`` log (libtest
``test <name> ... ok|FAILED|ignored`` lines grouped under their ``Running``
header). The candidate is a nextest run: its status lines
(``PASS [ 0.011s] <binary id> <name>``) and/or its JUnit XML. Every status word is mapped by its whole
name from nextest 0.9.146's status table and an unknown word exits 2. A retried test is its final
non-``TRY`` line (``PASS``, ``FAIL``, ``FLAKY n/m``, ...); a test that fails every attempt has only
``TRY n FAIL`` lines, so a test with only ``TRY`` lines is what its LAST attempt said.
A test nextest prints as ``TRY n PASS`` followed by the line ``- test configured to fail if flaky``
(``flaky-result = "fail"``) is a FAILURE: nextest-runner 0.124.0 prints the marker in src/reporter/displayer/imp.rs
:1675-1690 (``write_status_line``, ``StatusLineKind::Intermediate`` + ``FlakyResult::Fail``) and counts the test as
failed in src/reporter/events.rs; snapshot ``status_line_all_variants``), whatever its last status word says.
The marker binds ONLY to the immediately preceding ``TRY n PASS`` line (any other status line in between clears
the binding; non-status lines such as child output do not) and is matched at the END of the cleaned line, so a
stderr fragment glued in front of it does not hide it. A marker with no such predecessor is refused (exit 2, naming
the line) rather than guessed, and so are the two shapes nextest never prints: a marker on the same line as a status
word, and text after the marker on its line.
``SETUP ...`` script lines and ``TRY n TRMNTG`` / ``TRY n START`` markers are not results.

Both sides are reduced to ``{(binary, test name): "pass" | "fail"}``. Ignored
and skipped tests are not executed tests and are left out of both sides; doc
tests are left out too (nextest does not run them, they stay on
``cargo test --doc``). Binary names are normalised so ``ai-memory`` (the lib),
``ai-memory::bin/ai-memory`` and ``ai-memory::recall_basic`` line up with the
``Running unittests src/lib.rs`` / ``src/main.rs`` / ``tests/recall_basic.rs``
headers.

Usage::

    compare_test_sets.py --cargo-log A.log [B.log ...] \\
        (--nextest-log C.log [...] | --nextest-junit junit.xml [...])

Totals reconciliation (#7298 F2). Each log also carries its runner's own total, and the
tool refuses (exit 2) a log whose parsed per-test lines disagree with it, so a line lost
the same way on both sides can never read as IDENTICAL:

* cargo: the sum of ``passed`` + ``failed`` of the LAST top-level ``test result: ok|FAILED.
  N passed; M failed; ...`` line of each non-doc-test binary (ignored tests are not
  executed tests; doc tests are not parsed; a test that re-executes its own test binary
  prints child ``running 1 test`` / ``test result:`` blocks into the parent's log before the
  parent's closing line, so earlier result lines of the same binary are not its total).
* nextest: the sum of ``N`` over ``Summary [ ... ] N tests run: P passed, ...`` lines.

The unique (binary, test) keys parsed from a side must equal its total. A log with no totals
line at all (an older format, a truncated log) is refused with a message naming the missing
total. A JUnit-only candidate has no totals line and is not reconciled. The step log prints
``totals: cargo N of N, nextest N of N`` when both agree.

Exit codes: 0 identical sets AND identical outcomes, 1 they differ (a readable
diff is printed), 2 unusable input: an empty, missing, unparseable or
total-inconsistent file is a failure, never a pass (fail closed). Standard
library only, Python 3.9+.
"""
import argparse
import json
import os
import re
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Set, Tuple


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


WA_PROG = "compare_test_sets"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 2
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=compare_test_sets refused::compare_test_sets: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

EXIT_IDENTICAL = 0
EXIT_DIFFERENT = 1
EXIT_UNUSABLE = 2
PASS = 'pass'
FAIL = 'fail'
LIB_KEY = 'lib'
BIN_PREFIX = 'bin/'
EXAMPLE_PREFIX = 'example/'
EXAMPLE_SRC_PREFIX = 'examples/'
DEFAULT_MAX_LIST = 40
CONSOLIDATION_MAP_VERSION = 1
MAX_CONSOLIDATION_MAP_BYTES = 10_000_000
_CONSOLIDATION_TOP_KEYS = frozenset(('version', 'mappings', '_comment'))
_CONSOLIDATION_ENTRY_KEYS = frozenset(('new_bin', 'mod_prefix'))
_BIN_NAME_RE = re.compile(r'\A[A-Za-z_][A-Za-z0-9_-]*\Z')
_MOD_PREFIX_RE = re.compile(r'\A[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\Z')

# ESC, or the two characters ^[ that `gh run view --log` prints in its place.
_ANSI_RE = re.compile(r'(?:\x1b|\^\[)\[[0-9;]*[A-Za-z]')
# GitHub inserts a byte-order mark at log-chunk boundaries, anywhere in a line.
_BOM = '\ufeff'
_STAMP_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T[\d:.]+Z ?')
# `gh run view --log` puts `<job>\t<step>\t` in front of every line's timestamp (#7298 F1); a tab pair is
# only a prefix when a timestamp follows it, so tabs inside ordinary test output are left alone.
_GH_PREFIX_RE = re.compile(r'^[^\t]*\t[^\t]*\t(?=\d{4}-\d{2}-\d{2}T[\d:.]+Z)')
_RUNNING_RE = re.compile(r'^\s*Running (?:(?P<unit>unittests) )?(?P<src>\S+)(?: \((?P<exe>[^)]+)\))?\s*$')
_DOCTEST_RE = re.compile(r'^\s*Doc-tests\b')
# libtest prints ``test <name> - should panic ... ok`` for #[should_panic] tests; the suffix is
# not part of the name nextest reports. A test that logs mid-line leaves the verdict either glued
# to the noise (``ok<noise>``) or alone on a later line (``test <name> ... <noise>`` then ``ok``).
# Another thread's unterminated stderr write can land in front of a result line (#7299), so the
# result is searched for anywhere in the line; a non-blank prefix is counted as a spliced line.
_CARGO_TEST_RE = re.compile(
    r'test (?P<name>\S+)(?: - should panic)? \.\.\. (?P<res>ok|FAILED|ignored)(?![A-Za-z])')
_CARGO_OPEN_RE = re.compile(r'^test (?P<name>.+?)(?: - should panic)? \.\.\.(?: |$)')
_CARGO_VERDICT_RE = re.compile(r'^(?P<res>ok|FAILED|ignored)(?![A-Za-z])')
_HASH_RE = re.compile(r'-[0-9a-f]{16}$')
# A test that spawns its own libtest child prints a nested `running N test(s)` block (inline after
# `test <name> ... ` or on its own line) that ends with its own `test result:` line.
_NESTED_START_RE = re.compile(r'(?:^|\s)running \d+ tests?$')
_RESULT_RE = re.compile(r'^test result: ')
_TOTAL_RE = re.compile(r'^test result: (?:ok|FAILED)\. (?P<passed>\d+) passed; (?P<failed>\d+) failed;')
_SUMMARY_RE = re.compile(r'Summary \[[^\]]*\]\s+(?P<run>\d+) tests? run:')
# nextest 0.9.146 (nextest-runner 0.124.0) status vocabulary, read from src/reporter/displayer/imp.rs:
# `write_status_line_prefix` (:1694-1830: SLOW / SLOW + LEAK / SLOW+TMPASS finals :1707-1728, FLAKY n/m
# :1778-1790, FLKY-FL n/m :1792-1804, `TRY n <short>` for a failed attempt after the first :1810-1826),
# `write_skip_line` (:1556, SKIP), `status_str` (:2573-2623, the full names), `short_status_str`
# (:2625-2672, the names after ``TRY n``), `TRY n TRMNTG` (:866-875) and `TRY n START` (:978-990); the
# ``SETUP <status>`` script lines (:743, :1578-1593) are not tests and are skipped as whole lines, and the signal names of `signal_str` (helpers.rs:881-899).
# Every status word is mapped explicitly, by exact name (no partial matching). A word the table does not
# list is unusable input: the tool exits 2 naming the line (#7298 S1, fail closed).
_SIGNALS = ('HUP', 'INT', 'QUIT', 'ILL', 'TRAP', 'ABRT', 'FPE', 'KILL', 'SEGV', 'PIPE', 'ALRM', 'TERM')
_SKIP = 'skip'  # not a result: a marker line or a skipped test
# ``N/M`` stands for ``\d+/\d+`` and a trailing ``SIG N`` for an unnamed signal number.
_STATUS_FULL: Dict[str, str] = {
    'PASS': PASS, 'LEAK': PASS, 'TIMEOUT-PASS': PASS, 'SLOW + LEAK': PASS, 'SLOW+TMPASS': PASS, 'FLAKY N/M': PASS,
    'FAIL': FAIL, 'FAIL + LEAK': FAIL, 'LEAK-FAIL': FAIL, 'TIMEOUT': FAIL, 'XFAIL': FAIL, 'ABORT': FAIL,
    'ABORT SIG N': FAIL, 'FLKY-FL N/M': FAIL,
    'SLOW': _SKIP, 'SKIP': _SKIP, 'START': _SKIP, 'TERMINATING': _SKIP, 'DELAY N/M': _SKIP,
}
_STATUS_FULL.update({'SIG' + name: FAIL for name in _SIGNALS})
# The words that follow ``TRY n`` (one attempt of a retried test).
_STATUS_TRY: Dict[str, str] = {
    'PASS': PASS, 'LEAK': PASS, 'TMPASS': PASS,
    'FAIL': FAIL, 'FL+LK': FAIL, 'LKFAIL': FAIL, 'TMT': FAIL, 'XFAIL': FAIL, 'ABORT': FAIL, 'SIG N': FAIL,
    'SLOW': _SKIP,
    # `TRY n TRMNTG`: a slow test being terminated while retries remain (displayer/imp.rs:866-875, TestSlow);
    # `TRY n START`: a retry attempt starting, printed with --no-capture or verbose (imp.rs:978-990,
    # TestRetryStarted). Neither carries a result.
    'TRMNTG': _SKIP, 'START': _SKIP,
}
_STATUS_TRY.update({name: FAIL for name in _SIGNALS})


def _word_pattern(word: str) -> str:
    return re.escape(word).replace('N/M', r'\d+/\d+').replace(r'SIG\ N', r'SIG\ \d+')


def _status_pattern(words: 'set[str]') -> str:
    return '|'.join(_word_pattern(w) for w in sorted(words, key=len, reverse=True))


_NEXTEST_RE = re.compile(
    # The status is a whole token: no word character, ``+`` or ``-`` is joined in front of it, it is not the
    # tail of ``FAIL + LEAK`` / ``SLOW + LEAK``, and the timing column follows it (``[ 0.010s]``, ``[> 60.000s]``,
    # blank for SKIP), then the optional ``(12/34)`` / ``(---)`` counter, the binary id and the test name.
    r'(?<![A-Za-z0-9_+\-])(?<!\+ )(?P<st>%s)\s+\[[^\]]*\]\s+(?:\([^)]*\)\s+)?(?P<bin>\S+)\s+(?P<name>.+?)\s*$'
    % _status_pattern(set(_STATUS_FULL) | set(_STATUS_TRY)))
# A line SHAPED like a status line at its start (uppercase word(s), a timing column, a binary id and a name)
# whose word the table does not know fails closed: a new nextest status must be mapped above, never guessed.
_NEXTEST_SHAPE_RE = re.compile(
    r'^\s*(?P<st>[A-Z][A-Z0-9]*(?:(?: \+ |[ +\-/])[A-Z0-9]+)*)\s+\[[ >0-9.smh]*\]\s+\S+\s+\S')
# A retry prints each attempt as ``TRY n <status> [..] <bin> <name>`` (a failed attempt after the first; the counter
# is ``(---)`` until the test is final): the text in front of the matched status ends in ``TRY n`` for those, and
# the status is then read from the short table. The check is made on the recovered tail, so an attempt glued with
# no space behind a stderr fragment is still an attempt. The result of a retried test is its final non-TRY line
# (PASS / FAIL / FLAKY n/m / LEAK ...); nextest 0.9.146 prints the final line of a test that fails every attempt as
# ``TRY n FAIL`` with no plain FAIL line (displayer/imp.rs:1810-1826), so a test with only TRY lines is what its
# LAST attempt said (#7298 R2).
# With ``flaky-result = "fail"`` nextest prints ``TRY n PASS`` and, on the next line, this marker, and counts the test
# as failed (nextest-runner 0.124.0 src/reporter/displayer/imp.rs:1675-1690 ``write_status_line``,
# ``StatusLineKind::Intermediate`` + ``FlakyResult::Fail``, format ``"{:>12} test configured to {} if flaky"``; the
# failed count is in src/reporter/events.rs; displayer snapshot status_line_all_variants). Without the marker rule a final-status-level of ``none`` would read it as a pass (#7298 S4).
# The marker binds only to the immediately preceding ``TRY n PASS`` line and is matched at the end of the cleaned
# line (#7298 R7-1); a marker on the same line as a status word, or with text after it, exits 2 (#7298 R8-1).
_FLAKY_FAIL_MARKER = '- test configured to fail if flaky'
_NEXTEST_TRY_RE = re.compile(r'TRY\s+\d+\s*$')
_TRY_PREFIX_RE = re.compile(r'^TRY\s+\d+\s+')
_NUMBERS_RE = re.compile(r'\d+/\d+')
_SIGNUM_RE = re.compile(r'SIG \d+$')


def _classify(status: str, attempt: bool) -> Optional[str]:
    """pass | fail | skip for one status word, or None when the table does not list it."""
    key = _SIGNUM_RE.sub('SIG N', _NUMBERS_RE.sub('N/M', status))
    return (_STATUS_TRY if attempt else _STATUS_FULL).get(key)


Key = Tuple[str, str]
Outcomes = Dict[Key, str]
ConsolidationTarget = Tuple[str, str]  # (normalized new_bin, mod_prefix)
ConsolidationMap = Dict[str, ConsolidationTarget]  # normalized old_bin -> (new_bin, mod_prefix)


class RemapResult(NamedTuple):
    """Outcome of remapping baseline keys through a consolidation parity map."""
    outcomes: Outcomes
    remapped_tests: int
    matched_bins: List[str]
    unused_bins: List[str]


class ParseError(Exception):
    """Unusable input: empty, unparseable or contradictory (fail closed)."""


class Scan(NamedTuple):
    """One log parsed: the outcomes, how many result lines carried a spliced prefix (#7299), the
    unique per-test keys parsed, and the runner's own total (summed) with the number of totals lines."""
    outcomes: Outcomes
    spliced: int
    parsed: int
    total: int
    total_lines: int


class Report(NamedTuple):
    baseline: Outcomes
    candidate: Outcomes
    only_baseline: List[Key]
    only_candidate: List[Key]
    outcome_diffs: List[Tuple[Key, str, str]]

    @property
    def identical(self) -> bool:
        return not (self.only_baseline or self.only_candidate or self.outcome_diffs)


def _clean(line: str) -> str:
    return _STAMP_RE.sub('', _GH_PREFIX_RE.sub('', _ANSI_RE.sub('', line.replace(_BOM, '')))).rstrip()


def _is_runner_notice(line: str) -> bool:
    """GitHub workflow commands (``##[notice]``, ``::notice::``): the watchdog's progress mirror repeats
    the tail of in-flight ``test ... ok`` lines, which are not results of their own."""
    return line.startswith(('##[', '::'))


def _spliced(line: str, found: 're.Match[str]') -> bool:
    """True when non-blank text was glued in front of the matched result."""
    return bool(line[:found.start()].strip())


def _norm(name: str) -> str:
    return name.replace('-', '_')


def _merge(into: Outcomes, key: Key, outcome: str) -> None:
    if into.get(key) == FAIL:
        return  # a failure is never overwritten by a later pass
    into[key] = outcome


def _cargo_binary(match: 're.Match[str]') -> str:
    exe = (match.group('exe') or match.group('src')).strip()
    stem = _norm(_HASH_RE.sub('', Path(exe).name))
    if match.group('unit'):
        src = match.group('src').strip()
        if src.endswith('lib.rs'):
            return LIB_KEY
        if src.startswith(EXAMPLE_SRC_PREFIX):
            return EXAMPLE_PREFIX + stem  # nextest id `<package>::example/<name>`
        return BIN_PREFIX + stem
    return stem


def parse_cargo_log(text: str) -> Outcomes:
    """``cargo test`` log -> ``{(binary, test): pass|fail}`` (ignored tests and doc tests excluded)."""
    return scan_cargo_log(text).outcomes


def _close_section(total: int, total_lines: int, section_total: Optional[int]) -> Tuple[int, int]:
    """Add the finished binary's own total (if it printed one) to the running sums."""
    if section_total is None:
        return total, total_lines
    return total + section_total, total_lines + 1


def scan_cargo_log(text: str) -> Scan:
    """``parse_cargo_log`` plus the count of result lines that carried a spliced prefix."""
    out: Outcomes = {}
    spliced = total = total_lines = 0
    section_total: Optional[int] = None  # passed + failed of the last top-level result of this binary
    current: Optional[str] = None
    pending: Optional[str] = None
    parents: List[Optional[str]] = []  # parent verdicts waiting while a nested child block runs
    in_doc = False
    for raw in text.splitlines():
        line = _clean(raw)
        if _is_runner_notice(line):
            continue
        running = _RUNNING_RE.match(line)
        if running and (running.group('src').endswith('.rs') or '/deps/' in running.group('src')):
            total, total_lines = _close_section(total, total_lines, section_total)
            section_total = None
            current, in_doc, pending, parents = _cargo_binary(running), False, None, []
            continue
        if _DOCTEST_RE.match(line):
            total, total_lines = _close_section(total, total_lines, section_total)
            section_total = None
            current, in_doc, pending, parents = None, True, None, []
            continue
        if parents or (pending and _NESTED_START_RE.search(line)):
            # inside a child libtest block: its lines are not tests of this binary
            if _NESTED_START_RE.search(line):
                parents.append(pending)
                pending = None
            elif _RESULT_RE.match(line):
                pending = parents.pop()
            continue
        totals = _TOTAL_RE.match(line)
        if totals:
            pending = None
            if not in_doc:
                section_total = int(totals.group('passed')) + int(totals.group('failed'))
            continue
        found = _CARGO_TEST_RE.search(line)
        if found:
            name, res, pending = found.group('name'), found.group('res'), None
            spliced += _spliced(line, found)
        else:
            verdict = _CARGO_VERDICT_RE.match(line) if pending else None
            if verdict:
                name, res, pending = pending, verdict.group('res'), None
            else:
                opened = _CARGO_OPEN_RE.match(line)
                if opened:
                    pending = opened.group('name')
                    if _NESTED_START_RE.search(line):  # child block opens on the same line
                        parents.append(pending)
                        pending = None
                continue
        if in_doc or res == 'ignored':
            continue
        if current is None:
            raise ParseError('cargo log: test line %r before any "Running" header' % line[:80])
        _merge(out, (current, name), PASS if res == 'ok' else FAIL)
    total, total_lines = _close_section(total, total_lines, section_total)
    if not out:
        raise ParseError('cargo log: no executed tests found')
    return Scan(out, spliced, len(out), total, total_lines)


def _nextest_binary(binary_id: str) -> str:
    rest = binary_id.split('::', 1)[1] if '::' in binary_id else ''
    return _norm(rest) if rest else LIB_KEY


def parse_nextest_log(text: str) -> Outcomes:
    """nextest status lines -> ``{(binary, test): pass|fail}`` (skips excluded; a retried test is its final line, else its last attempt)."""
    return scan_nextest_log(text).outcomes


def scan_nextest_log(text: str) -> Scan:
    """``parse_nextest_log`` plus the count of status lines that carried a spliced prefix."""
    out: Outcomes = {}
    attempts: Outcomes = {}  # the last ``TRY n <status>`` line of each test (#7298 R2)
    flaky_fail = set()  # tests nextest says are configured to fail if flaky (#7298 S4)
    last_try_pass = None  # key of the previous result line, only when that line was a ``TRY n PASS`` (#7298 R7-1)
    spliced = total = total_lines = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _clean(raw)
        if _is_runner_notice(line):
            continue
        if _FLAKY_FAIL_MARKER in line and not line.endswith(_FLAKY_FAIL_MARKER):
            raise ParseError('nextest log: line %d: text after the marker %r on the same line (nextest ends the line '
                             'with it): %r' % (lineno, _FLAKY_FAIL_MARKER, line[:120]))
        if line.endswith(_FLAKY_FAIL_MARKER) and (_NEXTEST_RE.search(line[:-len(_FLAKY_FAIL_MARKER)])
                                                  or _SUMMARY_RE.search(line[:-len(_FLAKY_FAIL_MARKER)])):
            raise ParseError('nextest log: line %d: a status word or Summary line on the same line as the marker %r '
                             '(nextest prints the marker on its own line): %r' % (lineno, _FLAKY_FAIL_MARKER, line[:120]))
        summary = _SUMMARY_RE.search(line)
        if summary:
            total += int(summary.group('run'))
            total_lines += 1
            continue
        if line.endswith(_FLAKY_FAIL_MARKER):
            if last_try_pass is None:
                raise ParseError('nextest log: line %d: %r has no immediately preceding "TRY n PASS" result line '
                                 '(flaky-result = "fail" prints it right after the passing attempt)'
                                 % (lineno, _FLAKY_FAIL_MARKER))
            flaky_fail.add(last_try_pass)  # the PASS attempt above it is a failure by configuration
            last_try_pass = None
            continue
        shape = _NEXTEST_SHAPE_RE.match(line)
        if shape and shape.group('st').startswith('SETUP '):
            last_try_pass = None
            continue  # a setup-script line (SETUP SLOW / PASS / LEAK / LKFAIL / <status>): a script, not a test
        if shape:
            word = _TRY_PREFIX_RE.sub('', shape.group('st'))
            if _classify(word, _TRY_PREFIX_RE.match(shape.group('st')) is not None) is None:
                raise ParseError('nextest log: status %r is not in the nextest 0.9.146 status table; map it in '
                                 'compare_test_sets.py (line: %r)' % (shape.group('st'), line[:120]))
        found = _NEXTEST_RE.search(line)
        if not found:
            continue
        prefix = line[:found.start()]
        attempt = _NEXTEST_TRY_RE.search(prefix)
        kind = _classify(found.group('st'), attempt is not None)
        if kind is None:
            raise ParseError('nextest log: status %r is not valid in this position (nextest 0.9.146 status table); '
                             'line: %r' % (found.group('st'), line[:120]))
        last_try_pass = None  # any other result line clears the binding
        if kind == _SKIP:
            continue  # a marker or a skipped test: not a result
        key = (_nextest_binary(found.group('bin')), found.group('name'))
        if attempt:
            attempts[key] = kind  # last attempt wins; never counted as a spliced line
            if kind == PASS:
                last_try_pass = key
            continue
        spliced += _spliced(line, found)
        _merge(out, key, kind)
    for key in flaky_fail:
        out[key] = FAIL
    for key, kind in attempts.items():
        out.setdefault(key, kind)  # no final PASS/FAIL/FLAKY line: the test is what its last attempt said
    if not out:
        raise ParseError('nextest log: no PASS/FAIL result lines found')
    return Scan(out, spliced, len(out), total, total_lines)


def check_totals(label: str, scan: Scan) -> None:
    """Refuse a side whose parsed per-test lines disagree with its runner's own total (#7298 F2)."""
    missing = {'cargo': "no top-level 'test result: ok|FAILED. N passed; M failed' totals line",
               'nextest': "no 'Summary [ ... ] N tests run:' totals line"}[label]
    if not scan.total_lines:
        raise ParseError('%s log: %s found, so the %d parsed test lines cannot be reconciled with the '
                         "runner's own total" % (label, missing, scan.parsed))
    if scan.parsed != scan.total:
        raise ParseError("%s log: parsed %d per-test lines but the runner reports %d executed tests "
                         "(%d totals lines); a result line was lost or merged" %
                         (label, scan.parsed, scan.total, scan.total_lines))


def parse_junit(text: str) -> Outcomes:
    """nextest JUnit XML -> ``{(binary, test): pass|fail}`` (skipped cases excluded)."""
    if '<!DOCTYPE' in text.upper():
        raise ParseError('junit: DOCTYPE is refused')
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError('junit: not well-formed XML: %s' % exc)
    out: Outcomes = {}
    for suite in root.iter('testsuite'):
        for case in suite.iter('testcase'):
            tags = {child.tag for child in case}
            if 'skipped' in tags:
                continue
            binary = _nextest_binary(case.get('classname') or suite.get('name') or '')
            failed = bool(tags & {'failure', 'error'})  # flakyFailure = a retried attempt, the final result passed
            _merge(out, (binary, case.get('name') or ''), FAIL if failed else PASS)
    if not out:
        raise ParseError('junit: no executed test cases found')
    return out


def _reject_duplicate_json_keys(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    """json.loads object_pairs_hook that fails closed on any duplicate key in a JSON object."""
    obj: Dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON key %r' % key)
        obj[key] = value
    return obj


def _read_regular_file_bounded(path: str, label: str, max_bytes: int) -> str:
    """Read a regular UTF-8 file without following symlinks and within a byte cap."""
    if not path or not path.strip():
        raise ParseError('%s path must be non-empty' % label)
    raw_path = os.path.abspath(path)
    parent_real = os.path.realpath(os.path.dirname(raw_path))
    target_real = os.path.realpath(raw_path)
    try:
        inside_parent = os.path.commonpath([parent_real, target_real]) == parent_real
    except ValueError:
        inside_parent = False
    if os.path.islink(raw_path) and not inside_parent:
        raise ParseError('%s %s: symlink escapes its parent directory' % (label, path))
    if os.path.islink(raw_path):
        raise ParseError('%s %s: refused symlink (regular file required)' % (label, path))
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        raise ParseError('cannot read %s %s: %s' % (label, path, exc))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ParseError('%s %s: not a regular file' % (label, path))
        if st.st_size > max_bytes:
            raise ParseError('%s %s: exceeds maximum size of %d bytes' % (label, path, max_bytes))
        chunks = []
        total_read = 0
        while total_read <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total_read))
            if not chunk:
                break
            chunks.append(chunk)
            total_read += len(chunk)
        data = b''.join(chunks)
    except OSError as exc:
        raise ParseError('cannot read %s %s: %s' % (label, path, exc))
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise ParseError('%s %s: exceeds maximum size of %d bytes' % (label, path, max_bytes))
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ParseError('%s %s: invalid UTF-8: %s' % (label, path, exc))


def parse_consolidation_map(text: str, source: str = '<consolidation-map>') -> ConsolidationMap:
    """Parse and validate a consolidation parity map JSON document (fail closed)."""
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except (ValueError, TypeError) as exc:
        raise ParseError('consolidation map %s: malformed JSON: %s' % (source, exc))
    if not isinstance(data, dict):
        raise ParseError('consolidation map %s: root must be a JSON object' % source)
    if 'schema_version' in data and 'version' not in data:
        # Phase 2.2 codemod map schema (tests_consolidation_map.json): strict bijection.
        sv = data.get('schema_version')
        if type(sv) is not int or sv != CONSOLIDATION_MAP_VERSION:
            raise ParseError('consolidation map %s: unsupported schema_version %r (expected %d)'
                             % (source, sv, CONSOLIDATION_MAP_VERSION))
        files = data.get('files')
        if not isinstance(files, dict) or not files:
            raise ParseError('consolidation map %s: expected non-empty "files" map' % source)
        parsed: ConsolidationMap = {}
        raw_by_norm: Dict[str, str] = {}
        targets: Dict[ConsolidationTarget, str] = {}
        bin_prefix_modes: Dict[str, bool] = {}
        for old_bin, entry in files.items():
            if not isinstance(old_bin, str) or not old_bin or not _BIN_NAME_RE.fullmatch(old_bin):
                raise ParseError('consolidation map %s: invalid old_bin %r' % (source, old_bin))
            old_key = _norm(old_bin)
            if old_key == LIB_KEY:
                raise ParseError('consolidation map %s: old_bin %r is reserved (%s)' % (source, old_bin, LIB_KEY))
            if old_key in raw_by_norm:
                raise ParseError('consolidation map %s: duplicate old_bin after normalization: %r and %r'
                                 % (source, raw_by_norm[old_key], old_bin))
            raw_by_norm[old_key] = old_bin
            if not isinstance(entry, dict):
                raise ParseError('consolidation map %s: malformed entry for %r' % (source, old_bin))
            new_bin = entry.get('new_bin')
            mod_prefix = entry.get('mod_prefix')
            if not isinstance(new_bin, str) or not new_bin or not _BIN_NAME_RE.fullmatch(new_bin):
                raise ParseError('consolidation map %s: entry for %r has invalid new_bin %r'
                                 % (source, old_bin, new_bin))
            new_key = _norm(new_bin)
            if new_key == LIB_KEY:
                raise ParseError('consolidation map %s: entry for %r targets reserved binary %r'
                                 % (source, old_bin, LIB_KEY))
            if not isinstance(mod_prefix, str):
                raise ParseError('consolidation map %s: entry for %r missing mod_prefix' % (source, old_bin))
            if mod_prefix == '':
                if new_key != old_key:
                    raise ParseError(
                        'consolidation map %s: empty mod_prefix is allowed only for standalone identity (%r -> %r)'
                        % (source, old_key, new_key)
                    )
            else:
                if not _SINGLE_MOD_IDENT_RE.fullmatch(mod_prefix):
                    raise ParseError(
                        'consolidation map %s: invalid mod_prefix %r for %r (must be a single Rust identifier)'
                        % (source, mod_prefix, old_key)
                    )
            has_prefix = bool(mod_prefix)
            prev_mode = bin_prefix_modes.get(new_key)
            if prev_mode is not None and prev_mode != has_prefix:
                raise ParseError(
                    'consolidation map %s: binary %r mixes empty and non-empty mod_prefix entries'
                    % (source, new_key)
                )
            bin_prefix_modes[new_key] = has_prefix
            target = (new_key, mod_prefix)
            if target in targets:
                raise ParseError('consolidation map %s: duplicate target (%s, %s) claimed by both %r and %r'
                                 % (source, new_key, mod_prefix, targets[target], old_bin))
            targets[target] = old_bin
            parsed[old_key] = target
        return parsed
    unknown_top = sorted(set(data) - _CONSOLIDATION_TOP_KEYS)
    if unknown_top:
        raise ParseError('consolidation map %s: unexpected top-level key(s): %s' % (source, ', '.join(unknown_top)))
    if '_comment' in data and not isinstance(data['_comment'], str):
        raise ParseError('consolidation map %s: optional "_comment" field must be a string' % source)
    if 'version' not in data:
        raise ParseError('consolidation map %s: missing required "version" field' % source)
    version = data['version']
    if type(version) is not int or version != CONSOLIDATION_MAP_VERSION:
        raise ParseError('consolidation map %s: unsupported version %r (expected %d)'
                         % (source, version, CONSOLIDATION_MAP_VERSION))
    if 'mappings' not in data or not isinstance(data['mappings'], dict):
        raise ParseError('consolidation map %s: "mappings" must be a JSON object' % source)
    parsed: ConsolidationMap = {}
    raw_by_norm: Dict[str, str] = {}
    targets: Dict[ConsolidationTarget, str] = {}
    for old_bin, entry in data['mappings'].items():
        if not isinstance(old_bin, str) or not old_bin or not _BIN_NAME_RE.fullmatch(old_bin):
            raise ParseError('consolidation map %s: invalid old_bin %r' % (source, old_bin))
        old_key = _norm(old_bin)
        if old_key == LIB_KEY:
            raise ParseError('consolidation map %s: old_bin %r is reserved (%s)' % (source, old_bin, LIB_KEY))
        if old_key in raw_by_norm:
            raise ParseError('consolidation map %s: duplicate old_bin after normalization: %r and %r'
                             % (source, raw_by_norm[old_key], old_bin))
        raw_by_norm[old_key] = old_bin
        if not isinstance(entry, dict):
            raise ParseError('consolidation map %s: entry for %r must be a JSON object' % (source, old_bin))
        if set(entry) != _CONSOLIDATION_ENTRY_KEYS:
            raise ParseError('consolidation map %s: entry for %r must have exact keys "new_bin" and "mod_prefix"'
                             % (source, old_bin))
        new_bin = entry['new_bin']
        mod_prefix = entry['mod_prefix']
        if not isinstance(new_bin, str) or not new_bin or not _BIN_NAME_RE.fullmatch(new_bin):
            raise ParseError('consolidation map %s: entry for %r has invalid new_bin %r'
                             % (source, old_bin, new_bin))
        new_key = _norm(new_bin)
        if new_key == LIB_KEY:
            raise ParseError('consolidation map %s: entry for %r targets reserved binary %r'
                             % (source, old_bin, LIB_KEY))
        if not isinstance(mod_prefix, str) or not mod_prefix or not _MOD_PREFIX_RE.fullmatch(mod_prefix):
            raise ParseError('consolidation map %s: entry for %r has invalid mod_prefix %r'
                             % (source, old_bin, mod_prefix))
        target = (new_key, mod_prefix)
        if target in targets:
            raise ParseError('consolidation map %s: duplicate target (%s, %s) claimed by both %r and %r'
                             % (source, new_key, mod_prefix, targets[target], old_bin))
        targets[target] = old_bin
        parsed[old_key] = target
    return parsed


def load_consolidation_map(path: str) -> ConsolidationMap:
    """Load and validate a consolidation parity map JSON file from disk."""
    text = _read_regular_file_bounded(path, 'consolidation map', MAX_CONSOLIDATION_MAP_BYTES)
    return parse_consolidation_map(text, source=path)


def apply_consolidation_map(baseline: Outcomes, mapping: ConsolidationMap,
                            strict: bool = False) -> RemapResult:
    """Remap baseline ``(old_bin, test_name)`` keys to ``(new_bin, mod_prefix::test_name)`` bijectively.

    Fail closed on any collision where two distinct baseline tests map to the same canonical target key,
    and (when ``strict`` is True) on any map entry that matched zero baseline tests.
    """
    remapped: Outcomes = {}
    origin: Dict[Key, Key] = {}
    matched_bins: Set[str] = set()
    remapped_tests = 0
    for key, outcome in baseline.items():
        binary, test_name = key
        if binary in mapping:
            new_bin, mod_prefix = mapping[binary]
            new_name = ('%s::%s' % (mod_prefix, test_name)) if mod_prefix else test_name
            target_key = (new_bin, new_name)
            matched_bins.add(binary)
            remapped_tests += 1
        else:
            target_key = key
        if target_key in origin:
            raise ParseError('consolidation map collision: baseline tests %r and %r both map to %r'
                             % (origin[target_key], key, target_key))
        origin[target_key] = key
        remapped[target_key] = outcome
    if len(remapped) != len(baseline):
        raise ParseError('consolidation map: cardinality loss during remap (%d -> %d)'
                         % (len(baseline), len(remapped)))
    unused_bins = sorted(set(mapping) - matched_bins)
    if strict and unused_bins:
        preview = ', '.join(unused_bins[:10])
        suffix = ' (+%d more)' % (len(unused_bins) - 10) if len(unused_bins) > 10 else ''
        raise ParseError('consolidation map has %d unused entr%s not present in baseline: %s%s'
                         % (len(unused_bins), 'y' if len(unused_bins) == 1 else 'ies', preview, suffix))
    return RemapResult(remapped, remapped_tests, sorted(matched_bins), unused_bins)


_SINGLE_MOD_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def remap_outcomes(outcomes: Outcomes, mapping: ConsolidationMap) -> Outcomes:
    """Project pre-consolidation ``(old_bin, test)`` keys to ``(new_bin, mod_prefix::test)`` (strict 1:1 injection)."""
    return apply_consolidation_map(outcomes, mapping, strict=False).outcomes


def compare(baseline: Outcomes, candidate: Outcomes) -> Report:
    """Set and outcome difference; an empty side is refused."""
    if not baseline or not candidate:
        raise ParseError('refusing to compare an empty test set (baseline=%d candidate=%d)'
                         % (len(baseline), len(candidate)))
    only_base = sorted(set(baseline) - set(candidate))
    only_cand = sorted(set(candidate) - set(baseline))
    diffs = [(k, baseline[k], candidate[k]) for k in sorted(set(baseline) & set(candidate))
             if baseline[k] != candidate[k]]
    return Report(baseline, candidate, only_base, only_cand, diffs)


def _count(outcomes: Outcomes, which: str) -> int:
    return sum(1 for v in outcomes.values() if v == which)


def _section(title: str, rows: List[str], max_list: int) -> List[str]:
    lines = ['%s: %d' % (title, len(rows))]
    lines += ['  ' + r for r in rows[:max_list]]
    if len(rows) > max_list:
        lines.append('  ... and %d more' % (len(rows) - max_list))
    return lines


def render(report: Report, max_list: int = DEFAULT_MAX_LIST) -> str:
    """Readable summary and diff."""
    b, c = report.baseline, report.candidate
    lines = ['executed tests: baseline=%d candidate=%d' % (len(b), len(c)),
             'outcomes: baseline pass=%d fail=%d | candidate pass=%d fail=%d'
             % (_count(b, PASS), _count(b, FAIL), _count(c, PASS), _count(c, FAIL))]
    lines += _section('only in baseline (cargo test)', ['%s %s' % k for k in report.only_baseline], max_list)
    lines += _section('only in candidate (nextest)', ['%s %s' % k for k in report.only_candidate], max_list)
    lines += _section('outcome differences', ['%s %s: %s -> %s' % (k[0], k[1], was, now)
                                              for k, was, now in report.outcome_diffs], max_list)
    lines.append('RESULT: %s' % ('IDENTICAL (same executed set, same outcomes)' if report.identical else 'DIFFERENT'))
    return '\n'.join(lines)


def _read(paths: List[str]) -> List[str]:
    texts = []
    for path in paths:
        try:
            texts.append(Path(path).read_text(encoding='utf-8', errors='replace'))
        except OSError as exc:
            raise ParseError('cannot read %s: %s' % (path, exc))
    return texts


def _load(scanner, paths: List[str]) -> Scan:
    """Merge every log of one side: outcomes merged, counters and totals summed over the logs."""
    merged: Outcomes = {}
    spliced = parsed = total = total_lines = 0
    for text in _read(paths):
        scan = scanner(text)
        spliced += scan.spliced
        parsed += scan.parsed
        total += scan.total
        total_lines += scan.total_lines
        for key, outcome in scan.outcomes.items():
            _merge(merged, key, outcome)
    return Scan(merged, spliced, parsed, total, total_lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--cargo-log', nargs='+', required=True, metavar='FILE', help='baseline: cargo test log(s)')
    parser.add_argument('--nextest-log', nargs='+', default=[], metavar='FILE', help='candidate: nextest output log(s); a TRY n PASS immediately preceding "- test configured to '
                        'fail if flaky" (flaky-result = fail) counts as a failure (the marker binds only to that line, is '
                        'matched at the end of the line, and a marker with no such predecessor exits 2, as does a marker on the '
                        'same line as a status word and text after the marker), SETUP script lines are not tests')
    parser.add_argument('--nextest-junit', nargs='+', default=[], metavar='FILE', help='candidate: nextest JUnit XML')
    parser.add_argument('--consolidation-map', default=None, metavar='JSON',
                        help='optional JSON map remapping baseline old_bin -> {new_bin, mod_prefix} for test binary consolidation parity')
    parser.add_argument('--strict-consolidation-map', action='store_true',
                        help='with --consolidation-map, exit 2 if any mapped old_bin is absent from the baseline')
    parser.add_argument('--max-list', type=int, default=DEFAULT_MAX_LIST, help='rows printed per difference list')
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_UNUSABLE
    try:
        if not (args.nextest_log or args.nextest_junit):
            raise ParseError('a candidate is required: --nextest-log and/or --nextest-junit')
        if args.strict_consolidation_map and args.consolidation_map is None:
            raise ParseError('--strict-consolidation-map requires --consolidation-map')
        consolidation_map = (load_consolidation_map(args.consolidation_map)
                             if args.consolidation_map is not None else None)
        base_scan = _load(scan_cargo_log, args.cargo_log)
        cand_scan = _load(scan_nextest_log, args.nextest_log)
        check_totals('cargo', base_scan)
        if args.nextest_log:
            check_totals('nextest', cand_scan)
        baseline, candidate = base_scan.outcomes, cand_scan.outcomes
        remap_result: Optional[RemapResult] = None
        if consolidation_map is not None:
            remap_result = apply_consolidation_map(baseline, consolidation_map, strict=args.strict_consolidation_map)
            baseline = remap_result.outcomes
        for text in _read(args.nextest_junit):
            for key, outcome in parse_junit(text).items():
                _merge(candidate, key, outcome)
        report = compare(baseline, candidate)
    except ParseError as exc:
        wa.err('compare_test_sets: %s' % exc)
        return EXIT_UNUSABLE
    wa.out(render(report, max(args.max_list, 0)))
    if remap_result is not None:
        wa.out('consolidation map: %d baseline tests remapped across %d of %d mapped binaries (%d unused)'
               % (remap_result.remapped_tests, len(remap_result.matched_bins),
                  len(remap_result.matched_bins) + len(remap_result.unused_bins), len(remap_result.unused_bins)))
    wa.out('totals: cargo %d of %d, nextest %s (parsed per-test lines of the runners\' own totals)'
           % (base_scan.parsed, base_scan.total,
              ('%d of %d' % (cand_scan.parsed, cand_scan.total)) if args.nextest_log else 'junit only, no totals'))
    wa.out('spliced result lines (stderr glued in front, still counted): baseline=%d candidate=%d'
           % (base_scan.spliced, cand_scan.spliced))
    return EXIT_IDENTICAL if report.identical else EXIT_DIFFERENT


if __name__ == '__main__':
    sys.exit(main())
