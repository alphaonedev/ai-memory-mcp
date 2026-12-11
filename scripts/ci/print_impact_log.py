#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Print up to 200 lines of an impact-selector log safely (#9433).

Checks S_ISREG before open and again via fstat after non-blocking open so a FIFO
or directory can never hold the workflow step, and neutralises GitHub Actions
workflow-command markers (`##[` and `::`) in output bytes.
"""

from __future__ import annotations

import os
import stat
import sys

LOG_READ_FAIL_RC = 2
MAX_LINES = 200


def _read_failed(why: str) -> None:
    sys.stderr.write(f"[#9433] impact log not readable: {why}\n")
    sys.exit(LOG_READ_FAIL_RC)


def _open_regular(path: str, flags: int) -> int:
    fd = os.open(path, flags | os.O_NONBLOCK | os.O_NOCTTY)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        _read_failed("not a regular file when opened")
    os.set_blocking(fd, True)
    return fd


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        _read_failed("expected exactly one log path argument")
    log_path = args[0]
    out = sys.stdout.buffer
    last = b"\n"
    try:
        try:
            if not stat.S_ISREG(os.stat(log_path).st_mode):
                _read_failed("not a regular file")
            log = open(log_path, "rb", opener=_open_regular)
        except OSError as err:
            _read_failed(err.strerror or str(err))
        with log:
            for _ in range(MAX_LINES):
                try:
                    line = log.readline()
                except OSError as err:
                    _read_failed(err.strerror or str(err))
                if not line:
                    break
                line = line.replace(b"##[", b"# #[").replace(b"::", b": :")
                out.write(line)
                last = line[-1:]
    finally:
        if last != b"\n":
            out.write(b"\n")
        out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
