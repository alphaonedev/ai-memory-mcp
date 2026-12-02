#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Host-local build-phase concurrency lock for self-hosted CI legs (#9511).

Serializes the compile phase of heavy self-hosted CI legs outside the test-run
slot (so test slots are never held while rustc compiles or links). Takes one of
S numbered flock files under ``~/.cache/ai-memory-ci/semaphore/N/slot-<i>.lock``,
holds it for the life of COMMAND, and exits with COMMAND's exit code.

``--on-timeout proceed`` (#9511): when no build slot is free within the wait
budget, print one ``::warning::`` record and run COMMAND without a lock, with
``BUILD_LOCK_OVERFLOW=1`` in its environment. The default ``fail`` exits 3
without running COMMAND. Every acquire, overflow and refusal appends one row
(name, label, waited seconds, outcome) to ``$GITHUB_STEP_SUMMARY`` when set
(#9733); a failed summary write is noted on stderr and never changes the result.

Exit codes: the child's code; 2 bad arguments; 3 no slot free within the wait
budget and ``--on-timeout fail`` (COMMAND never ran); 4 workflow_annotation.py
next to this file cannot be loaded (COMMAND never ran, one ``::error`` line,
#9365); 128+signal when COMMAND died from a signal.
Python 3.12+, standard library only.
"""
import argparse
import fcntl
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path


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


EXIT_LOAD_REFUSED = 4  # the shared module cannot be loaded (2 = bad arguments, 3 = no slot, else the child's)

# The one shared-module load shape of scripts/ (#9365, ruling bcd0a15c; LoaderShape pins it).
WA_PROG = "build_lock"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "log_line")
WA_EXIT_LOAD_REFUSED = EXIT_LOAD_REFUSED  # the gate's own refusal code, unchanged
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=build_lock refused::build_lock: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

BUILD_SLOTS_DEFAULT = 1
BUILD_MAX_WAIT_SECS_DEFAULT = 600
BUILD_POLL_SECS_DEFAULT = 30
EXIT_NO_SLOT = 3
KILL_GRACE_SECS = 20
TAG = '[#9511 build lock]'
ON_TIMEOUT_FAIL = 'fail'
ON_TIMEOUT_PROCEED = 'proceed'
OVERFLOW_ENV = 'BUILD_LOCK_OVERFLOW'
SUMMARY_HEADER = '| semaphore | label | waited s | outcome |\n|---|---|---|---|\n'
SUMMARY_LABEL_MAX = 80
NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')


def default_root():
    return Path.home() / '.cache' / 'ai-memory-ci' / 'semaphore'


def load_and_cores():
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        load = -1.0
    return load, (os.cpu_count() or 0)


def try_acquire(slot_dir, slots):
    """Return (index, fd) of the first free slot, or None. The fd holds the flock."""
    for i in range(slots):
        fd = os.open(str(slot_dir / ('slot-%d.lock' % i)), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            continue
        return i, fd
    return None


def acquire(slot_dir, slots, label, max_wait, poll, sleep_fn=time.sleep):
    """Poll for a slot. Returns (index, fd, waited) or None after the wait budget."""
    waited = 0
    while True:
        got = try_acquire(slot_dir, slots)
        if got is not None:
            return got[0], got[1], waited
        if waited >= max_wait:
            return None
        step = min(poll, max_wait - waited)
        sleep_fn(step)
        waited += step
        print(wa.log_line('%s %r: waiting for a slot of %d, waited=%ds' % (TAG, label, slots, waited)), flush=True)


def _note(message):
    """Record a tolerated condition on stderr, never silently."""
    print(wa.log_line('%s note: %s' % (TAG, message)), file=sys.stderr, flush=True)


def summary_cell(text):
    """One table cell: printable ASCII only, no pipe, at most SUMMARY_LABEL_MAX chars."""
    return ''.join(c if ' ' <= c <= '~' and c != '|' else '?' for c in text)[:SUMMARY_LABEL_MAX]


def record_summary(name, label, waited, outcome, environ=None):
    """Append one row to $GITHUB_STEP_SUMMARY (#9733). Unset: nothing. A failed write is noted."""
    path = (os.environ if environ is None else environ).get('GITHUB_STEP_SUMMARY', '')
    if not path:
        return
    try:
        with open(path, 'a+', encoding='utf-8') as fh:
            fh.seek(0)
            has_header = SUMMARY_HEADER.splitlines()[0] in fh.read()
            fh.seek(0, os.SEEK_END)
            if not has_header:
                fh.write('\n' + SUMMARY_HEADER)
            fh.write('| %s | %s | %d | %s |\n' % (summary_cell(name), summary_cell(label), waited, outcome))
    except OSError as exc:
        _note('job summary row not written (%s); the result is unchanged' % type(exc).__name__)


def _signal_group(pgid, sig):
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        _note('process group %d already gone before signal %d (child exited); nothing to signal' % (pgid, sig))
    except PermissionError:
        _note('not permitted to signal process group %d with signal %d; leaving it to the kernel' % (pgid, sig))


def run_child(command, env=None):
    """Run COMMAND in its own process group; return its exit code."""
    proc = subprocess.Popen(command, start_new_session=True, env=env)
    got = []

    def forward(signum, _frame):
        got.append(signum)
        _signal_group(proc.pid, signal.SIGTERM)

    old = {s: signal.signal(s, forward) for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
    try:
        deadline = None
        while True:
            try:
                rc = proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                rc = None
            if rc is not None:
                break
            if got and deadline is None:
                deadline = time.time() + KILL_GRACE_SECS
            if deadline is not None and time.time() > deadline:
                _signal_group(proc.pid, signal.SIGKILL)
        if got:
            _signal_group(proc.pid, signal.SIGKILL)
    finally:
        for s, handler in old.items():
            signal.signal(s, handler)
    if rc < 0:
        return 128 + (-rc)
    return rc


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
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    p.add_argument('--name', required=True, help='lock name (one directory under lock root)')
    p.add_argument('--slots', type=_positive_int, default=BUILD_SLOTS_DEFAULT)
    p.add_argument('--max-wait-secs', type=_non_negative_int, default=BUILD_MAX_WAIT_SECS_DEFAULT)
    p.add_argument('--poll-secs', type=_positive_int, default=BUILD_POLL_SECS_DEFAULT)
    p.add_argument('--label', default='unlabelled')
    p.add_argument('--root', default=None, help='lock root (default ~/.cache/ai-memory-ci/semaphore)')
    p.add_argument('--on-timeout', choices=(ON_TIMEOUT_FAIL, ON_TIMEOUT_PROCEED), default=ON_TIMEOUT_FAIL,
                   help='at the wait bound: fail with exit 3 (default) or run COMMAND without a lock (#9511)')
    p.add_argument('command', nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        p.error('a command is required after --')
    if not NAME_RE.fullmatch(args.name):
        p.error('--name must match %s' % NAME_RE.pattern)
    root = Path(args.root) if args.root else default_root()
    slot_dir = root / args.name
    slot_dir.mkdir(parents=True, exist_ok=True)
    got = acquire(slot_dir, args.slots, args.label, args.max_wait_secs, args.poll_secs)
    if got is None and args.on_timeout == ON_TIMEOUT_PROCEED:
        print(wa.annotation("warning", "%s '%s': %s: no slot free after %ds (all %d slots busy); bound reached, "
                            "running without a slot (%s=1)"
                            % (TAG, args.label, args.name, args.max_wait_secs, args.slots, OVERFLOW_ENV)), flush=True)
        record_summary(args.name, args.label, args.max_wait_secs, 'bound reached, ran without a slot')
        return run_child(command, dict(os.environ, **{OVERFLOW_ENV: '1'}))
    if got is None:
        print(wa.annotation("error", "%s '%s': no slot free after %ds (all %d slots busy on this host)"
                            % (TAG, args.label, args.max_wait_secs, args.slots)), flush=True)
        record_summary(args.name, args.label, args.max_wait_secs, 'no slot, exit %d' % EXIT_NO_SLOT)
        return EXIT_NO_SLOT
    index, fd, waited = got
    try:
        load, cores = load_and_cores()
        print(wa.annotation("notice", "%s '%s': slot %d of %d acquired after %ds (load=%.2f cores=%d)"
                            % (TAG, args.label, index, args.slots, waited, load, cores)), flush=True)
        record_summary(args.name, args.label, waited, 'slot %d of %d' % (index, args.slots))
        return run_child(command)
    finally:
        os.close(fd)
        print(wa.log_line("%s '%s': slot %d of %d released" % (TAG, args.label, index, args.slots)), flush=True)


if __name__ == '__main__':
    sys.exit(main())
