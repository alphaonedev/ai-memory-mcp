"""Subprocess runner shared by every A2A tool: argument lists only, an allow-listed environment, bounded output.

A child that writes more than MAX_OUTPUT_BYTES on either stream is killed as soon as it passes the bound, so a
misbehaving child never makes this process hold more than about twice that much output in memory.
"""

import dataclasses
import subprocess
import threading

MAX_OUTPUT_BYTES = 32 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024
KILLED_JOIN_SECS = 1.0  # how long the pipe threads of a killed child get before the timeout error is raised
ENV_PASSTHROUGH = ("PATH", "HOME", "LANG", "LC_ALL", "TZ")


class RunnerError(Exception):
    """The child could not be run, timed out or wrote more than MAX_OUTPUT_BYTES."""


@dataclasses.dataclass(frozen=True)
class RunResult:
    """What a finished child left behind."""

    returncode: int
    stdout: bytes
    stderr: bytes


def _reader(stream, sink, limit, overflow, child):
    """Read `stream` into `sink` until EOF; past `limit` bytes, flag overflow and kill the child."""
    total = 0
    with stream:
        while chunk := stream.read(READ_CHUNK_BYTES):
            total += len(chunk)
            if total > limit:
                overflow.set()
                child.kill()
                return
            sink.append(chunk)


def _writer(stream, data):
    """Write `data` to the child's stdin and close it; a child that stops reading is not an error here."""
    try:
        with stream:
            stream.write(data)
    except (BrokenPipeError, ValueError):
        pass


def make_runner(env, limit=MAX_OUTPUT_BYTES):
    """A runner: run(argv, input_bytes=None, timeout=...) -> RunResult, never through a shell."""

    def run(argv, *, input_bytes=None, timeout):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise RunnerError("runner error: argv must be a non-empty list of strings")
        try:
            child = subprocess.Popen(argv, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        except OSError as exc:
            raise RunnerError("runner error: cannot run %s: %s" % (argv[0], exc.strerror)) from None
        out, err, overflow = [], [], threading.Event()
        threads = [threading.Thread(target=_reader, args=(child.stdout, out, limit, overflow, child), daemon=True),
                   threading.Thread(target=_reader, args=(child.stderr, err, limit, overflow, child), daemon=True)]
        if input_bytes is not None:
            threads.append(threading.Thread(target=_writer, args=(child.stdin, input_bytes), daemon=True))
        for thread in threads:
            thread.start()
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            for thread in threads:
                thread.join(KILLED_JOIN_SECS)
            raise RunnerError("runner error: %s timed out after %s s" % (argv[0], timeout)) from None
        for thread in threads:
            thread.join(timeout)  # a grandchild holding the pipes open must not hang the caller
            if thread.is_alive():
                raise RunnerError("runner error: %s left its output open after exit" % argv[0])
        if overflow.is_set():
            raise RunnerError("runner error: %s wrote more than %d bytes" % (argv[0], limit))
        return RunResult(child.returncode, b"".join(out), b"".join(err))

    return run
