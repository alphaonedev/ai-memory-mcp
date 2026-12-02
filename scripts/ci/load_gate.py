#!/usr/bin/env python3
"""Per-runner host load gate for the self-hosted CI legs (#6795).

Waits (bounded) while the 1-minute load average exceeds ``ratio x cores``, then
proceeds. It NEVER fails on load alone: after ``--max-wait-secs`` it prints a
``::warning::`` and exits 0, so a busy host delays a leg but never turns it red.
With a budget, exit 3 refuses admission below the configured suite reserve
(including on an idle host). Exit 2 is reserved for bad arguments. Exit 3 also
covers a broken checkout where workflow_annotation.py next to this file cannot
be loaded (one ``::error`` line, #9365).

Usage: python3 scripts/ci/load_gate.py --label "<os>/<tier>" [--max-ratio 1.5]
       [--max-wait-secs 1200] [--poll-secs 30]

Python 3.9+, standard library only.
"""
import argparse
import math
import os
import sys
import time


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


EXIT_LOAD_REFUSED = 3  # the shared module cannot be loaded (0 = proceed, 2 = bad arguments)

# The one shared-module load shape of scripts/ (#9365, ruling bcd0a15c; LoaderShape pins it).
WA_PROG = "load_gate"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "err", "log_line", "out")
WA_EXIT_LOAD_REFUSED = EXIT_LOAD_REFUSED  # the gate's own refusal code, unchanged
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=load_gate refused::load_gate: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

TAG = '[#6795 load gate]'
SECONDS_PER_MINUTE = 60
TEARDOWN_RESERVE_SECS = 300
BUDGET_REFUSED = 3
SUMMARY_HEADER = '| gate | label | waited s | ended by |\n|---|---|---|---|\n'
SUMMARY_LABEL_MAX = 80
OUTCOME_CONDITION = 'condition'
OUTCOME_TIMEOUT = 'timeout'
OUTCOME_UNREADABLE = 'unreadable'
OUTCOME_BUDGET_REFUSED = 'budget-refused'


def summary_cell(text):
    """One table cell: printable ASCII only, no pipe, at most SUMMARY_LABEL_MAX chars."""
    return ''.join(c if ' ' <= c <= '~' and c != '|' else '?' for c in text)[:SUMMARY_LABEL_MAX]


def record_summary(label, waited, outcome, environ=None):
    """Append the gate's row to $GITHUB_STEP_SUMMARY (#9733). Unset: nothing. A failed write is noted."""
    path = (os.environ if environ is None else environ).get('GITHUB_STEP_SUMMARY', '')
    if not path:
        return
    try:
        with open(path, 'a', encoding='utf-8') as fh:
            fh.write('\n' + SUMMARY_HEADER + '| load gate | %s | %d | %s |\n' % (summary_cell(label), waited, outcome))
    except OSError as exc:
        wa.err(wa.log_line('%s note: job summary row not written (%s); proceeding' % (TAG, type(exc).__name__)),
               flush=True)


def should_wait(load, cores, ratio):
    """True when the host is busier than ``ratio x cores``. Unknown cores: never wait."""
    if not cores or cores <= 0:
        return False
    return load > ratio * cores


def format_notice(label, load, cores, ratio, waited):
    return wa.annotation("notice", "%s '%s': load=%.2f cores=%d ratio=%s waited=%ds" % (
        TAG, label, load, cores, ratio, waited))


def _plain(label, load, cores, ratio, waited):
    """Intermediate poll line: plain log text, not an annotation (GitHub caps annotations per step)."""
    return wa.log_line("%s '%s': waiting, load=%.2f cores=%d ratio=%s waited=%ds" % (
        TAG, label, load, cores, ratio, waited))


def run(label, max_ratio, max_wait_secs, poll_secs, cores, load_fn, sleep_fn,
        budget_secs=None, min_suite_secs=None, clock_fn=time.monotonic):
    """Bound waiting by real elapsed time; reserve test time before admission."""
    started = clock_fn()
    first = True
    outcome = OUTCOME_CONDITION
    while True:
        # Charge load sampling and scheduling delays as well as requested sleep.
        load_error = None
        try:
            load = load_fn()
        except (OSError, AttributeError) as exc:
            load_error = exc
        waited = max(0, clock_fn() - started)
        remaining = None if budget_secs is None else budget_secs - waited
        if remaining is not None and remaining < min_suite_secs:
            wa.out(wa.annotation(
                "error",
                "%s '%s': remaining budget %d s < configured suite reserve %d s; "
                "refusing admission (waited=%.0fs)"
                % (TAG, label, int(remaining // 1), min_suite_secs, waited)), flush=True)
            record_summary(label, int(waited), OUTCOME_BUDGET_REFUSED)
            return BUDGET_REFUSED
        if load_error is not None:
            wa.out(wa.annotation(
                "warning",
                "%s '%s': cannot read the load average (%s); proceeding without the gate"
                % (TAG, label, load_error)), flush=True)
            record_summary(label, int(waited), OUTCOME_UNREADABLE)
            return 0
        if first:
            wa.out(format_notice(label, load, cores, max_ratio, waited), flush=True)
            first = False
        if not should_wait(load, cores, max_ratio):
            break
        wait_left = max_wait_secs - waited
        if remaining is not None:
            wait_left = min(wait_left, remaining - min_suite_secs)
        if wait_left <= 0:
            wa.out(wa.annotation(
                "warning",
                "%s '%s': load=%.2f still above %s x %d cores after %.0fs; "
                "proceeding anyway (the gate never fails on load alone)"
                % (TAG, label, load, max_ratio, cores, waited)), flush=True)
            outcome = OUTCOME_TIMEOUT
            break
        if waited:
            wa.out(_plain(label, load, cores, max_ratio, waited), flush=True)
        sleep_fn(min(poll_secs, wait_left))
    wa.out(format_notice(label, load, cores, max_ratio, waited), flush=True)
    record_summary(label, int(waited), outcome)
    return 0


def _positive_float(text):
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError('must be finite and > 0')
    return value


def _positive_int(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError('must be > 0')
    return value


def _non_negative_int(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError('must be >= 0')
    return value


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('--max-ratio', type=_positive_float, default=1.5)
    p.add_argument('--max-wait-secs', type=_non_negative_int, default=1200)
    p.add_argument('--poll-secs', type=_positive_int, default=30)
    p.add_argument('--label', default='unlabelled')
    budgets = p.add_mutually_exclusive_group()
    budgets.add_argument('--budget-secs', type=int,
                         help='remaining usable seconds at entry, after teardown reserve')
    budgets.add_argument('--job-timeout-minutes', type=_positive_int,
                         help='job cap; subtract elapsed JOB_T0 and 300s teardown once')
    p.add_argument('--min-suite-secs', type=_non_negative_int,
                   help='evidence-backed admission reserve; zero for targeted subsets')
    args = p.parse_args(argv)  # argparse exits 2 on bad arguments
    has_budget = args.budget_secs is not None or args.job_timeout_minutes is not None
    if has_budget != (args.min_suite_secs is not None):
        p.error('a budget and --min-suite-secs must be supplied together')
    budget = args.budget_secs
    if args.job_timeout_minutes is not None:
        job_start = os.environ.get('JOB_T0', '')
        if (not job_start.isascii() or not job_start.isdecimal()
                or job_start.startswith('0')):
            p.error('JOB_T0 must be positive epoch seconds without a leading zero')
        elapsed = time.time() - int(job_start)
        if elapsed < 0:
            p.error('JOB_T0 cannot be in the future')
        budget = (args.job_timeout_minutes * SECONDS_PER_MINUTE
                  - elapsed - TEARDOWN_RESERVE_SECS)
    return run(args.label, args.max_ratio, args.max_wait_secs, args.poll_secs,
               os.cpu_count(), lambda: os.getloadavg()[0], time.sleep,
               budget_secs=budget, min_suite_secs=args.min_suite_secs)


if __name__ == '__main__':
    sys.exit(main())
