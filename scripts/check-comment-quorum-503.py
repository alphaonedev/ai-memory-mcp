#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Doc-drift gate (#7278): no comment in src/ may pair a quorum miss with 503.

A federation quorum miss answers `202 Accepted` with `quorum_met:false` via
`handlers::parity::under_replicated_response` (src/handlers/parity.rs); the
old 503 contract was removed. Comments in src/federation/mod.rs and
src/handlers/archive.rs kept describing the 503 contract after the code
changed (#7278). This gate scans every contiguous `//`, `///` and `//!`
comment block under src/ and fails when a block mentions both "quorum" and
the status code 503.

Usage:
    python3 scripts/check-comment-quorum-503.py [--root DIR]
    python3 scripts/check-comment-quorum-503.py --self-test

Exit codes: 0 clean, 1 drift found, 2 usage or self-test failure.
"""

import argparse
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

COMMENT = re.compile(r"^\s*//")
# A block that states the OLD behaviour as history or negates it is accurate,
# not drift: "pre-v0.8.1 ... 503", "NOT a 503", "never 5xx".
HISTORICAL = re.compile(
    r"pre-v0\.8\.1|not a `?503|not the pre|never 5xx|misreported", re.IGNORECASE
)
CODE_503 = re.compile(r"(?<![\w.])503(?![\w.])")


def comment_blocks(text):
    """Yield (first_line_number, block_text) for each contiguous comment block."""
    start = None
    buf = []
    for number, line in enumerate(text.splitlines(), start=1):
        if COMMENT.match(line):
            if start is None:
                start = number
            buf.append(line)
        elif start is not None:
            yield start, "\n".join(buf)
            start, buf = None, []
    if start is not None:
        yield start, "\n".join(buf)


ALLOWLIST = Path("scripts/qc-allowlists/comment-quorum-503-allow.txt")


def load_allowlist(root):
    """Pinned `path:line` entries whose stale comments wait on a cert-gated change."""
    path = Path(root) / ALLOWLIST
    if not path.is_file():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(line)
    return out


def _probe_dir(path):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError("cannot stat %s: %s" % (path, exc))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("symlink refused: %s" % path)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("%s is not a directory" % path)
    try:
        os.stat(os.path.join(str(path), "."))
        entries = sorted(os.listdir(path))
    except OSError as exc:
        raise ValueError("unreadable or non-searchable directory %s: %s" % (path, exc))
    return entries


def _walk_rs_tree(scan_dir):
    out = []
    stack = [Path(scan_dir)]
    while stack:
        cur = stack.pop()
        entries = _probe_dir(cur)
        sub_dirs = []
        for name in entries:
            full = cur / name
            try:
                st = os.lstat(full)
            except OSError as exc:
                raise ValueError("cannot stat %s: %s" % (full, exc))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("symlink refused: %s" % full)
            if stat.S_ISDIR(st.st_mode):
                sub_dirs.append(full)
            elif stat.S_ISREG(st.st_mode):
                try:
                    with open(full, "rb"):
                        pass
                except OSError as exc:
                    raise ValueError("unreadable file %s: %s" % (full, exc))
                if name.endswith(".rs"):
                    out.append(full)
            else:
                raise ValueError("non-regular entry refused: %s" % full)
        for sd in reversed(sub_dirs):
            stack.append(sd)
    return sorted(out)


def _collect_rs_files(root):
    root_path = Path(root)
    src = root_path / "src"
    files = list(_walk_rs_tree(src))
    crates = root_path / "crates"
    if os.path.lexists(crates):
        for member in _probe_dir(crates):
            member_path = crates / member
            _probe_dir(member_path)
            member_src = member_path / "src"
            if os.path.lexists(member_src):
                files.extend(_walk_rs_tree(member_src))
    return sorted(files)


def _fail_setup(msg):
    print("check-comment-quorum-503: %s" % msg, file=sys.stderr)
    raise SystemExit(2)


def scan(root):
    """Return a list of 'path:line: message' findings for `root/src` and `crates/*/src`.

    A finding pinned on the burn-down allowlist as `path:line` is exempt only
    while that exact line still carries the stale comment; once it is fixed
    (or the line moves) the entry is STALE and fails, and a NEW stale comment
    in the same file is not covered, so the list can only shrink.
    """
    findings = []
    allow = load_allowlist(root)
    seen_allowed = set()
    root_path = Path(root)
    try:
        files = _collect_rs_files(root_path)
    except (OSError, ValueError) as exc:
        _fail_setup(str(exc))
    if not files:
        _fail_setup("no .rs files under %s" % (root_path / "src"))
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for first, block in comment_blocks(text):
            if "quorum" not in block.lower() or not CODE_503.search(block):
                continue
            if HISTORICAL.search(block):
                continue
            rel = path.relative_to(root_path).as_posix()
            for offset, line in enumerate(block.splitlines()):
                if not CODE_503.search(line):
                    continue
                pin = "%s:%d" % (rel, first + offset)
                if pin in allow:
                    seen_allowed.add(pin)
                    continue
                findings.append(
                    "%s: comment pairs a quorum miss with 503 "
                    "(real contract: 202 Accepted + quorum_met:false via "
                    "under_replicated_response): %s" % (pin, line.strip())
                )
    for pin in sorted(allow - seen_allowed):
        findings.append(
            "%s: STALE allowlist entry (no quorum+503 comment on that line); remove it from %s"
            % (pin, ALLOWLIST)
        )
    return findings


def self_test():
    """Plant the #7278 stale text and near-miss controls in a scratch tree."""
    scratch_base = Path(__file__).resolve().parents[1] / ".local-runs"
    scratch_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(scratch_base)) as tmp:
        src = Path(tmp) / "src"
        src.mkdir()
        (src / "stale.rs").write_text(
            "// on a quorum miss we short-circuit with 503 so\n// operators can retry.\nfn a() {}\n",
            encoding="utf-8",
        )
        (src / "good.rs").write_text(
            "// quorum miss answers 202 Accepted + quorum_met:false\nfn b() {}\n"
            "// service unavailable: 503 when the store is down\nfn c() {}\n"
            "const PORT_5030: u16 = 5030;\n"
            "// quorum miss is NOT a 503 any more (pre-v0.8.1 it was)\nfn d() {}\n",
            encoding="utf-8",
        )
        found = scan(tmp)
        if len(found) != 1 or "stale.rs:1" not in found[0]:
            print("self-test FAILED: expected exactly stale.rs:1, got %r" % (found,))
            return 2
        (Path(tmp) / ALLOWLIST.parent).mkdir(parents=True)
        (Path(tmp) / ALLOWLIST).write_text("src/stale.rs:1\n", encoding="utf-8")
        if scan(tmp):
            print("self-test FAILED: an allowlisted stale.rs:1 must pass")
            return 2
        (src / "stale.rs").write_text(
            "// on a quorum miss we short-circuit with 503 so\n// operators can retry.\nfn a() {}\n"
            "// a NEW quorum miss answers 503 here.\nfn n() {}\n",
            encoding="utf-8",
        )
        found = scan(tmp)
        if len(found) != 1 or "stale.rs:4" not in found[0]:
            print("self-test FAILED: a new stale line next to a pinned one must fail, got %r" % (found,))
            return 2
        (src / "stale.rs").write_text("fn a() {}\n", encoding="utf-8")
        found = scan(tmp)
        if len(found) != 1 or "STALE allowlist" not in found[0]:
            print("self-test FAILED: a stale allowlist entry must fail, got %r" % (found,))
            return 2
        # Workspace crates/.hidden/src detection + fail-closed chmod 444 check
        (Path(tmp) / ALLOWLIST).unlink()
        hidden_src = Path(tmp) / "crates" / ".hidden" / "src"
        hidden_src.mkdir(parents=True)
        (hidden_src / "ws_stale.rs").write_text(
            "// quorum miss answers 503 here\nfn w() {}\n", encoding="utf-8"
        )
        ws_found = scan(tmp)
        ws_ok = len(ws_found) == 1 and "crates/.hidden/src/ws_stale.rs:1" in ws_found[0]
        locked = hidden_src / "locked"
        locked.mkdir()
        os.chmod(locked, 0o444)
        try:
            try:
                scan(tmp)
                ws_ok = False
            except SystemExit as exc:
                ws_ok = ws_ok and (exc.code == 2)
        finally:
            os.chmod(locked, 0o700)
        if not ws_ok:
            raise SystemExit(2)
    print("self-test OK: stale quorum+503 comment caught (root + crates/.hidden), allowlist both ways, near-misses pass, chmod 444 fails closed")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root (default: cwd)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    findings = scan(args.root)
    for finding in findings:
        print(finding)
    if findings:
        print("check-comment-quorum-503: FAIL (%d finding(s))" % len(findings))
        return 1
    print("check-comment-quorum-503: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
