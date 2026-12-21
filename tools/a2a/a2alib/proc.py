"""Subprocess runner shared by every A2A tool: argument lists only, an allow-listed environment, bounded output.

A child that writes more than MAX_OUTPUT_BYTES on either stream is killed as soon as it passes the bound, so a
misbehaving child never makes this process hold more than about twice that much output in memory.

Every child starts in a new session, so it leads its own process group. Whatever way the run ends (normal exit,
timeout, too much output, output left open after exit, or an exception in this process) the whole group is killed
with SIGKILL and every pipe this process holds is closed before run() returns: no grandchild outlives the run. The
group is killed while the child is still unreaped, so its id cannot have been reused. A descendant that starts its
own session (a daemon, or an ssh ControlPersist master) leaves the group and is not killed; set ControlPersist=no in
transport.ssh_options for tmux-ssh.
"""

import dataclasses
import os
import selectors
import signal
import subprocess
import time

MAX_OUTPUT_BYTES = 32 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
WRITE_CHUNK_BYTES = 64 * 1024
EXIT_GRACE_SECS = 2.0  # how long the output pipes may stay open after the child exits before the run fails
EXIT_POLL_SECS = 0.05  # how often a running child is checked for exit while its pipes are quiet
KILLED_WAIT_SECS = 5.0  # how long a child killed with SIGKILL gets to be reaped
ENV_PASSTHROUGH = ("PATH", "HOME", "LANG", "LC_ALL", "TZ")
NOT_ENCODABLE = "runner error: an argument cannot be encoded for the operating system"
HOLDS_NUL = "runner error: an argument holds a NUL character"


class RunnerError(Exception):
    """The child could not be run, timed out, wrote more than MAX_OUTPUT_BYTES or left its output open."""


@dataclasses.dataclass(frozen=True)
class RunResult:
    """What a finished child left behind."""

    returncode: int
    stdout: bytes
    stderr: bytes


def _check_encodable(values):
    """Refuse a value the operating system cannot take: a lone surrogate, or a NUL character."""
    for value in values:
        try:
            os.fsencode(value)
        except UnicodeEncodeError:
            raise RunnerError(NOT_ENCODABLE) from None
        if "\x00" in value:
            raise RunnerError(HOLDS_NUL)


def _exited(child):
    """True once the child has exited; it is left unreaped so its process group id stays reserved."""
    if not hasattr(os, "waitid"):
        return child.poll() is not None
    try:
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def _kill_group(pid):
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _close(stream):
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass


def _collect(child, name, input_bytes, timeout, limit):
    """Feed stdin and drain stdout and stderr in this thread until the child exits and both pipes reach EOF."""
    sinks = {child.stdout.fileno(): [], child.stderr.fileno(): []}
    totals = dict.fromkeys(sinks, 0)
    open_reads = set(sinks)
    pending = memoryview(input_bytes) if input_bytes is not None else None
    deadline = time.monotonic() + timeout
    grace_end = None
    with selectors.DefaultSelector() as selector:
        for fd in sinks:
            os.set_blocking(fd, False)
            selector.register(fd, selectors.EVENT_READ)
        if pending is not None and pending:
            os.set_blocking(child.stdin.fileno(), False)
            selector.register(child.stdin.fileno(), selectors.EVENT_WRITE)
        elif pending is not None:
            _close(child.stdin)
        while True:
            now = time.monotonic()
            if grace_end is None and _exited(child):
                grace_end = now + EXIT_GRACE_SECS
            if grace_end is not None:
                if not open_reads:
                    return b"".join(sinks[child.stdout.fileno()]), b"".join(sinks[child.stderr.fileno()])
                if now >= grace_end:
                    raise RunnerError("runner error: %s left its output open after exit" % name)
                wait = grace_end - now
            else:
                if now >= deadline:
                    raise RunnerError("runner error: %s timed out after %s s" % (name, timeout))
                wait = min(deadline - now, EXIT_POLL_SECS)
            for key, _mask in selector.select(wait):
                fd = key.fd
                if fd in sinks:
                    try:
                        chunk = os.read(fd, READ_CHUNK_BYTES)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(fd)
                        open_reads.discard(fd)
                        continue
                    totals[fd] += len(chunk)
                    if totals[fd] > limit:
                        raise RunnerError("runner error: %s wrote more than %d bytes" % (name, limit))
                    sinks[fd].append(chunk)
                    continue
                try:
                    pending = pending[os.write(fd, pending[:WRITE_CHUNK_BYTES]):]
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    pending = pending[:0]  # a child that stops reading is not an error here
                if not pending:
                    selector.unregister(fd)
                    _close(child.stdin)


def make_runner(env, limit=MAX_OUTPUT_BYTES):
    """A runner: run(argv, input_bytes=None, timeout=...) -> RunResult, never through a shell."""

    def run(argv, *, input_bytes=None, timeout):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise RunnerError("runner error: argv must be a non-empty list of strings")
        _check_encodable(argv)
        _check_encodable([part for item in (env or {}).items() for part in item])
        try:
            child = subprocess.Popen(argv, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                     start_new_session=True)
        except OSError as exc:
            raise RunnerError("runner error: cannot run %s: %s" % (argv[0], exc.strerror)) from None
        try:
            out, err = _collect(child, argv[0], input_bytes, timeout, limit)
        finally:
            _kill_group(child.pid)
            for stream in (child.stdin, child.stdout, child.stderr):
                _close(stream)
            try:
                child.wait(timeout=KILLED_WAIT_SECS)
            except subprocess.TimeoutExpired:
                pass
        return RunResult(child.returncode, out, err)

    return run
