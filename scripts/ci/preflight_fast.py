#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""90-second local static/Python/workflow/census preflight runner (#10845 Win #4).

Executes every fast static, Python, doc-drift, cert-expiry, URL-sink,
MCP-isolation, CLAUDE.md, count-assertion, stale-contract, workflow-invariant,
and census gate in parallel against a disk-backed repo-local scratch directory
(ZERO `/tmp` or `tmpfs` writes, ZERO `cargo` compilation) and prints a crisp
PASS/FAIL/elapsed summary table.

Usage:
  bash scripts/preflight-fast.sh [--base origin/main] [--jobs 8] [--full]
  python3 -I scripts/ci/preflight_fast.py [--base origin/main] [--jobs 8] [--full]

Exit codes:
  0  100% of executed gates passed
  1  one or more gates failed
  2  usage / repository error
  3  shared workflow_annotation.py cannot be loaded
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Dict, List, Optional, Sequence, Tuple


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


SIBLING_PROG = "preflight_fast"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("out", "err")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
DEFAULT_BASE = "origin/main"
DEFAULT_JOBS = 8
GATE_TIMEOUT_SECS = 300


@dataclass(frozen=True)
class GateSpec:
    name: str
    argv: Tuple[str, ...]
    extra_env: Tuple[Tuple[str, str], ...] = ()
    requires_tool: Optional[str] = None


@dataclass(frozen=True)
class GateResult:
    name: str
    passed: bool
    skipped: bool
    returncode: int
    elapsed_s: float
    tail: str


def _resolve_base_sha(repo_root: Path, base_ref: str) -> Optional[str]:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "merge-base", base_ref, "HEAD"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if res.returncode == 0 and res.stdout.strip():
        return res.stdout.strip()
    res2 = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", base_ref],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if res2.returncode == 0 and res2.stdout.strip():
        return res2.stdout.strip()
    return None


def _resolve_head_sha(repo_root: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return res.stdout.strip() if res.returncode == 0 else "HEAD"


def build_gate_specs(py: str, base_sha: str, head_sha: str, include_full: bool) -> List[GateSpec]:
    commit_range = "%s..%s" % (base_sha, head_sha)
    cert_env = (
        ("CERT_EXPIRY_BASE", base_sha),
        ("CERT_EXPIRY_HEAD", head_sha),
    )
    # Ordered longest-first (LPT) so parallel wall-clock stays <90s on fast boxes.
    gates: List[GateSpec] = [
        GateSpec("test-env-mutation-lock", (py, "-I", "scripts/check-test-env-mutation.py")),
        GateSpec("test-env-home-lock", ("bash", "scripts/check-test-env-lock.sh")),
        GateSpec("census-rows-10286", (py, "-I", "scripts/ci/tests/test_census_rows_10286.py")),
        GateSpec("url-sink-redaction", ("bash", "scripts/check-url-sink-redaction.sh")),
        GateSpec("docs-vs-ssot-drift", ("bash", "scripts/check-docs-vs-ssot.sh")),
        GateSpec("c8-codegraph-precheck", (py, "-I", "scripts/qc-codegraph-precheck.py")),
        GateSpec("docs-vendor-neutral", (py, "-I", "scripts/ci/check_no_cn_ai_vendor.py")),
        GateSpec("sqlite-write-txn-immediate", (py, "-I", "scripts/check-sqlite-write-txn-immediate.py")),
        GateSpec("docs-private-paths", (py, "-I", "scripts/ci/check_docs_private_paths.py")),
        GateSpec("required-contexts-soundness", ("bash", "scripts/check-required-contexts.sh")),
        GateSpec("shared-test-db-refs", (py, "-I", "scripts/ci/check_shared_test_db_refs.py", "--root", ".")),
        GateSpec("layering-lint-dag", (py, "-I", "scripts/ci/layering_lint.py", "--check")),
        GateSpec("workflow-python-isolation", (py, "-I", "scripts/ci/check_workflow_python_isolation.py")),
        GateSpec("claude-md-size-headings", (py, "-I", "scripts/check-claude-md-size.py")),
        GateSpec("workflow-pr-triggers-5447", (py, "-I", "scripts/test/test_workflow_pr_triggers_5447.py")),
        GateSpec("named-ci-job-claims", ("bash", "scripts/check-ci-job-claims.sh")),
        GateSpec("test-keydir-mode", (py, "-I", "scripts/check-test-keydir-mode.py")),
        GateSpec("pg-isolate-invariants", (py, "-I", "scripts/ci/check_pg_isolate_invariants.py", "--root", ".")),
        GateSpec("migrated-doc-gates-8", (py, "-I", "scripts/ci/check_migrated_doc_gates.py")),
        GateSpec("mcp-transport-isolation", (py, "-I", "scripts/check-mcp-transport-isolation.py")),
        GateSpec("cert-expiry-gate", (py, "-I", "scripts/check_cert_expiry.py"), cert_env),
        GateSpec("stale-contract-assertions", ("bash", "scripts/check-stale-contract-assertions.sh", "--range", commit_range)),
        GateSpec("count-assertion-declared", ("bash", "scripts/check-count-assertion-declared.sh", "--range", commit_range)),
        GateSpec("actionlint", ("actionlint", "-no-color"), requires_tool="actionlint"),
    ]
    if include_full:
        gates.extend([
            GateSpec("docs-no-argv-secrets", (py, "-I", "scripts/check-docs-no-argv-secrets.py")),
            GateSpec("certified-data-tier-pins", (py, "-I", "scripts/ci/tests/test_certified_data_tier_pins.py")),
            GateSpec("ci-workflow-invariants-62", ("bash", "scripts/test/test-ci-workflow-invariants.sh")),
        ])
    return gates


def run_one_gate(spec: GateSpec, repo_root: Path, scratch_root: Path) -> GateResult:
    if spec.requires_tool and shutil.which(spec.requires_tool) is None:
        return GateResult(spec.name, True, True, 0, 0.0, "tool %s not installed" % spec.requires_tool)
    gate_tmp = scratch_root / spec.name
    gate_tmp.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["TMPDIR"] = str(gate_tmp)
    env["TMP"] = str(gate_tmp)
    env["TEMP"] = str(gate_tmp)
    for k, v in spec.extra_env:
        env[k] = v

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            list(spec.argv),
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=GATE_TIMEOUT_SECS,
            check=False,
        )
        elapsed = time.monotonic() - t0
        combined = (proc.stdout + "\n" + proc.stderr).strip()
        tail_lines = [ln for ln in combined.splitlines() if ln.strip()][-8:]
        return GateResult(
            name=spec.name,
            passed=(proc.returncode == 0),
            skipped=False,
            returncode=proc.returncode,
            elapsed_s=elapsed,
            tail="\n".join(tail_lines),
        )
    except subprocess.TimeoutExpired:
        elapsed = time.monotonic() - t0
        return GateResult(spec.name, False, False, 124, elapsed, "timed out after %ds" % GATE_TIMEOUT_SECS)
    except OSError as exc:
        elapsed = time.monotonic() - t0
        return GateResult(spec.name, False, False, 127, elapsed, "spawn error: %s" % exc)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=DEFAULT_BASE, help="Git base ref for range gates (default: origin/main)")
    parser.add_argument("--jobs", type=int, default=DEFAULT_JOBS, help="Max concurrent gates (default: 8)")
    parser.add_argument("--full", action="store_true", help="Also run full 62-check test-ci-workflow-invariants.sh")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.jobs < 1 or args.jobs > 32:
        wa.err("preflight-fast: --jobs must be between 1 and 32", flush=True)
        return EXIT_USAGE

    repo_root = Path(__file__).resolve().parents[2]
    base_sha = _resolve_base_sha(repo_root, args.base)
    if base_sha is None:
        wa.err("preflight-fast: cannot resolve git base ref %r" % args.base, flush=True)
        return EXIT_USAGE
    head_sha = _resolve_head_sha(repo_root)

    scratch_root = repo_root / ".local-runs" / ("preflight-fast-%d" % os.getpid())
    scratch_root.mkdir(parents=True, exist_ok=True)
    t_start = time.monotonic()
    try:
        gates = build_gate_specs(sys.executable, base_sha, head_sha, args.full)
        results_by_name: Dict[str, GateResult] = {}
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = {pool.submit(run_one_gate, spec, repo_root, scratch_root): spec.name for spec in gates}
            for fut in as_completed(futures):
                res = fut.result()
                results_by_name[res.name] = res

        ordered = [results_by_name[spec.name] for spec in gates]
        total_s = time.monotonic() - t_start
        failed = [r for r in ordered if not r.passed]
        skipped = [r for r in ordered if r.skipped]
        passed_cnt = len(ordered) - len(failed) - len(skipped)

        wa.out("", flush=True)
        wa.out("=== preflight-fast summary (base=%s, %.1fs wall, %d jobs) ==="
               % (base_sha[:10], total_s, args.jobs), flush=True)
        wa.out("%-32s  %-6s  %7s" % ("GATE", "STATUS", "TIME"), flush=True)
        wa.out("-" * 50, flush=True)
        for r in ordered:
            status = "SKIP" if r.skipped else ("PASS" if r.passed else "FAIL")
            wa.out("%-32s  %-6s  %6.1fs" % (r.name, status, r.elapsed_s), flush=True)
        wa.out("-" * 50, flush=True)
        wa.out("TOTAL: %d PASS, %d FAIL, %d SKIP (%.1fs wall)"
               % (passed_cnt, len(failed), len(skipped), total_s), flush=True)

        if failed:
            wa.out("", flush=True)
            wa.out("=== FAILURE DETAILS ===", flush=True)
            for r in failed:
                wa.out("--- %s (rc=%d, %.1fs) ---" % (r.name, r.returncode, r.elapsed_s), flush=True)
                if r.tail:
                    wa.out(r.tail, flush=True)
            return EXIT_FAIL
        return EXIT_OK
    finally:
        if scratch_root.exists():
            shutil.rmtree(scratch_root, ignore_errors=True)
        local_runs = repo_root / ".local-runs"
        if local_runs.is_dir() and not any(local_runs.iterdir()):
            local_runs.rmdir()


if __name__ == "__main__":
    sys.exit(main())
