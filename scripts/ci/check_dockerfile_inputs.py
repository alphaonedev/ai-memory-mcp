#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed path filter for the `Dockerfile build (no push)` CI job (#10845).

Determines whether any file in a pull request's diff can affect the shipped
root `Dockerfile` image (`cargo build --locked --release` of `ai-memory`).

Fail-closed contract:
  * Any non-`pull_request` event (`push`, `merge_group`, `workflow_dispatch`,
    `schedule`, etc.) ALWAYS emits `changed=true` (full Docker build).
  * Any PR targeting a `release/**` branch ALWAYS emits `changed=true`.
  * Missing/unresolvable base SHA, git diff error, or empty diff ALWAYS emits
    `changed=true`.
  * Any changed file matching the root `Dockerfile` build context (Dockerfile*,
    .dockerignore, Cargo.toml, Cargo.lock, .cargo/**, the root crate sources,
    crates/**, migrations/**, vendor/**, benches/**, tests/**, examples/**,
    scripts/assert-compiled-features.sh, scripts/release-features.sh) emits
    `changed=true`.
  * Only when the full PR diff is read cleanly, is non-empty, and touches
    exclusively non-image paths (e.g. `.github/**`, `scripts/**` other than the
    two build scripts, `docs/**`, `sdk/**`, `clients/**`, `docker/**`,
    `deploy/**`, `infra/**`, `packaging/**`, `coverage/**`, `changelog.d/**`)
    does it emit `changed=false`.

Python 3.12+ standard library only; zero `/tmp`; zero `shell=True`.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Optional, Sequence, Tuple


# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399


SIBLING_PROG = "check_dockerfile_inputs"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("annotation", "env_file_value", "out", "err")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


EXIT_OK = 0
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ZERO_SHA = "0" * 40
GIT_TIMEOUT_SECS = 60

# Exact files and directory prefixes copied into or governing root `Dockerfile`.
EXACT_INPUT_FILES = frozenset({
    "Dockerfile",
    ".dockerignore",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "rust-toolchain",
    "scripts/assert-compiled-features.sh",
    "scripts/release-features.sh",
})

ROOT_SRC_DIR = "src"

INPUT_DIR_PREFIXES = (
    ".cargo/",
    ROOT_SRC_DIR + "/",
    "crates/",
    "benches/",
    "tests/",
    "examples/",
    "migrations/",
    "vendor/",
)


def is_dockerfile_input(path: str) -> bool:
    """Return True if ``path`` can affect the root `Dockerfile` build."""
    norm = path.strip()
    if not norm:
        return True
    if norm in EXACT_INPUT_FILES:
        return True
    if norm.startswith(INPUT_DIR_PREFIXES):
        return True
    return False


def evaluate_paths(
    event_name: str,
    base_ref: str,
    paths: Optional[Iterable[str]],
) -> Tuple[bool, str]:
    """Return ``(changed, reason)`` fail-closed."""
    if event_name != "pull_request":
        return True, "non-pr-event-full-build"
    if base_ref.startswith("release/"):
        return True, "release-base-full-build"
    if paths is None:
        return True, "diff-unreadable-fail-closed"
    path_list = [p for p in paths if p]
    if not path_list:
        return True, "empty-diff-fail-closed"
    for p in path_list:
        if is_dockerfile_input(p):
            return True, "dockerfile-input-touched"
    return False, "dockerfile-inputs-untouched"


def _git_diff_paths(base_sha: str, repo_root: Path) -> Optional[Sequence[str]]:
    if not base_sha or base_sha == ZERO_SHA or not SHA_RE.match(base_sha):
        return None
    chk = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "-e", base_sha + "^{commit}"],
        capture_output=True,
        timeout=GIT_TIMEOUT_SECS,
        check=False,
    )
    if chk.returncode != 0:
        for depth in ("50", "200"):
            subprocess.run(
                ["git", "-C", str(repo_root), "fetch", "--depth=" + depth, "origin", base_sha],
                capture_output=True,
                timeout=GIT_TIMEOUT_SECS,
                check=False,
            )
            chk = subprocess.run(
                ["git", "-C", str(repo_root), "cat-file", "-e", base_sha + "^{commit}"],
                capture_output=True,
                timeout=GIT_TIMEOUT_SECS,
                check=False,
            )
            if chk.returncode == 0:
                break
    if chk.returncode != 0:
        return None
    diff = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--no-renames", "--name-only", "-z", base_sha, "HEAD"],
        capture_output=True,
        timeout=GIT_TIMEOUT_SECS,
        check=False,
    )
    if diff.returncode != 0:
        return None
    raw = diff.stdout.decode("utf-8", "surrogateescape")
    return [entry for entry in raw.split("\0") if entry]


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--event-name", default=os.environ.get("EVENT_NAME", ""))
    parser.add_argument("--base-ref", default=os.environ.get("BASE_REF", ""))
    parser.add_argument("--base-sha", default=os.environ.get("PR_BASE_SHA", ""))
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    paths: Optional[Sequence[str]] = None
    if args.event_name == "pull_request" and not args.base_ref.startswith("release/"):
        paths = _git_diff_paths(args.base_sha, Path(args.repo_root))
    changed, reason = evaluate_paths(args.event_name, args.base_ref, paths)
    val = "true" if changed else "false"
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as handle:
            handle.write("changed=%s\n" % wa.env_file_value(val))
            handle.write("reason=%s\n" % wa.env_file_value(reason))
    wa.out(
        wa.annotation(
            "notice",
            "dockerfile-validate inputs changed=%s (%s)" % (val, reason),
        ),
        flush=True,
    )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
