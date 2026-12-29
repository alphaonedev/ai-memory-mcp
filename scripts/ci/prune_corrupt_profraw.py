#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Prune corrupt/truncated ``*.profraw`` files before ``llvm-profdata merge``.

Crash-recovery tests that terminate child processes with ``SIGKILL`` can leave
a handful of empty or truncated ``.profraw`` files whose invalid headers cause
``llvm-profdata merge`` (invoked by ``cargo llvm-cov --json``) to abort.

This helper runs a dry ``llvm-profdata merge -sparse`` over ``--dir`` (default
``target/llvm-cov-target``), identifies any exact corrupt ``.profraw`` files
reported by ``llvm-profdata`` (plus 0-byte files), enforces strict fail-closed
bounds (``<= 20`` corrupt files, strictly ``< 5%`` of all ``.profraw`` files,
and at least 1 valid file remaining), deletes only those exact files with a
GitHub ``::warning::`` annotation per file, and re-verifies that
``llvm-profdata merge`` succeeds with exit code 0.

Standard library only; uses ``workflow_annotation.py`` via the canonical
sibling loader (#9365 / #9399). Never touches ``/tmp``.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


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


SIBLING_PROG = "prune_corrupt_profraw"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("annotation", "err", "out")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


MAX_BAD_DEFAULT = 20
# Strict < 5%: len(bad) * 20 < len(all_profraw).
MAX_BAD_DENOMINATOR = 20

# Match llvm-profdata warnings/errors naming a corrupt .profraw file.
CORRUPT_LINE_RE = re.compile(
    r"^(?:warning|error):\s*(.+?\.profraw):\s*"
    r"(?:invalid instrumentation profile data|malformed instrumentation profile data|"
    r"truncated|empty|file header is corrupt|could not read)",
    re.IGNORECASE,
)


def find_llvm_profdata(override: str | None = None) -> str:
    """Locate llvm-profdata via override, rustc sysroot, or PATH."""
    if override:
        return override
    try:
        sysroot = subprocess.run(
            ["rustc", "--print", "sysroot"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        vv = subprocess.run(
            ["rustc", "-vV"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        host = ""
        for line in vv.splitlines():
            if line.startswith("host:"):
                host = line.split(":", 1)[1].strip()
                break
        if sysroot and host:
            cand = Path(sysroot) / "lib" / "rustlib" / host / "bin" / "llvm-profdata"
            if cand.is_file():
                return str(cand)
            cand_exe = cand.with_suffix(".exe")
            if cand_exe.is_file():
                return str(cand_exe)
    except (OSError, subprocess.SubprocessError) as exc:
        wa.err(f"prune_corrupt_profraw: rustc sysroot probe failed ({type(exc).__name__}); falling back to PATH")
    found = shutil.which("llvm-profdata")
    if found:
        return found
    raise FileNotFoundError("llvm-profdata not found in rustc sysroot or PATH")


def collect_profraw(profraw_dir: Path) -> list[Path]:
    """Return sorted regular *.profraw files directly inside profraw_dir."""
    if not profraw_dir.is_dir():
        return []
    files = [
        p for p in sorted(profraw_dir.iterdir())
        if p.name.endswith(".profraw") and not p.is_symlink() and p.is_file()
    ]
    return files


def resolve_scratch_dir(profraw_dir: Path, explicit: str | None) -> Path:
    """Choose a scratch directory outside /tmp (explicit -> RUNNER_TEMP -> under profraw_dir)."""
    if explicit:
        scratch = Path(explicit)
    else:
        runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
        if runner_temp and Path(runner_temp).is_dir():
            scratch = Path(runner_temp) / "prune-corrupt-profraw"
        else:
            scratch = profraw_dir / ".prune-corrupt-profraw-scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch


def run_merge(llvm_profdata: str, files: list[Path], scratch: Path, tag: str) -> tuple[int, str]:
    """Run ``llvm-profdata merge -sparse`` into scratch and return ``(rc, combined_output)``."""
    list_file = scratch / f"profraw-list-{os.getpid()}-{tag}.txt"
    out_file = scratch / f"merged-{os.getpid()}-{tag}.profdata"
    try:
        list_file.write_text("".join(f"{p}\n" for p in files), encoding="utf-8")
        proc = subprocess.run(
            [llvm_profdata, "merge", "-sparse", "-f", str(list_file), "-o", str(out_file)],
            capture_output=True,
            text=True,
            errors="replace",
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return proc.returncode, combined
    finally:
        for tmp in (list_file, out_file):
            try:
                tmp.unlink(missing_ok=True)
            except OSError as exc:
                wa.err(f"prune_corrupt_profraw: unable to unlink scratch {tmp.name} ({type(exc).__name__})")


def parse_corrupt_paths(output: str, allowed_by_real: dict[str, Path]) -> list[Path]:
    """Extract only paths inside profraw_dir named as corrupt by llvm-profdata."""
    bad: list[Path] = []
    seen: set[str] = set()
    for line in output.splitlines():
        m = CORRUPT_LINE_RE.match(line.strip())
        if not m:
            continue
        raw_path = m.group(1).strip()
        real = os.path.realpath(raw_path)
        target = allowed_by_real.get(real)
        if target is None:
            # Also allow basename match when a stub or relative path prints the filename.
            base = os.path.basename(raw_path)
            for k, cand in allowed_by_real.items():
                if cand.name == base:
                    target = cand
                    real = k
                    break
        if target is not None and real not in seen:
            seen.add(real)
            bad.append(target)
    return bad


def prune_corrupt(
    profraw_dir: Path,
    llvm_profdata: str,
    scratch_dir: Path,
    max_bad: int = MAX_BAD_DEFAULT,
) -> int:
    """Validate and fail-closed prune corrupt profraw files; returns exit code."""
    all_files = collect_profraw(profraw_dir)
    if not all_files:
        wa.err(wa.annotation("error", f"prune_corrupt_profraw: no *.profraw files found in {profraw_dir}"))
        return 1

    allowed_by_real = {os.path.realpath(str(p)): p for p in all_files}
    zero_byte = [p for p in all_files if p.stat().st_size == 0]

    rc, output = run_merge(llvm_profdata, all_files, scratch_dir, "dry")
    reported = parse_corrupt_paths(output, allowed_by_real)

    if rc == 0 and not reported and not zero_byte:
        wa.out(f"prune_corrupt_profraw: ok ({len(all_files)} profraw files valid, 0 pruned)")
        return 0

    bad_map: dict[str, Path] = {}
    for p in zero_byte + reported:
        bad_map[os.path.realpath(str(p))] = p
    bad = sorted(bad_map.values(), key=lambda p: p.name)

    if not bad:
        wa.err(wa.annotation(
            "error",
            f"prune_corrupt_profraw: llvm-profdata merge failed (rc={rc}) with no identifiable corrupt profraw files",
        ))
        return 1

    remaining = len(all_files) - len(bad)
    if remaining <= 0:
        wa.err(wa.annotation(
            "error",
            f"prune_corrupt_profraw: refusing to prune all {len(bad)}/{len(all_files)} profraw files (0 valid remain)",
        ))
        return 1
    if len(bad) > max_bad:
        wa.err(wa.annotation(
            "error",
            f"prune_corrupt_profraw: refusing to prune {len(bad)} corrupt profraw files (exceeds cap {max_bad})",
        ))
        return 1
    if len(bad) * MAX_BAD_DENOMINATOR >= len(all_files):
        wa.err(wa.annotation(
            "error",
            f"prune_corrupt_profraw: refusing to prune {len(bad)}/{len(all_files)} corrupt profraw files (>= 5 percent threshold)",
        ))
        return 1

    for p in bad:
        p.unlink()
        wa.out(wa.annotation("warning", f"prune_corrupt_profraw: removed corrupt profraw {p.name}"))

    good = [p for p in all_files if os.path.realpath(str(p)) not in bad_map]
    rc2, output2 = run_merge(llvm_profdata, good, scratch_dir, "verify")
    still_bad = parse_corrupt_paths(output2, {os.path.realpath(str(p)): p for p in good})
    if rc2 != 0 or still_bad:
        wa.err(wa.annotation(
            "error",
            f"prune_corrupt_profraw: re-merge still failed after pruning {len(bad)} file(s) (rc={rc2})",
        ))
        return 1

    wa.out(f"prune_corrupt_profraw: ok (pruned {len(bad)} corrupt profraw file(s); {len(good)} valid remain)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", default="target/llvm-cov-target", help="Directory containing *.profraw files")
    parser.add_argument("--llvm-profdata", default=None, help="Explicit path to llvm-profdata (for tests)")
    parser.add_argument("--scratch-dir", default=None, help="Scratch dir for temporary merge list/output")
    parser.add_argument("--max-bad", type=int, default=MAX_BAD_DEFAULT, help="Maximum corrupt files allowed to prune")
    args = parser.parse_args(argv)

    profraw_dir = Path(args.dir)
    try:
        llvm_profdata = find_llvm_profdata(args.llvm_profdata)
    except FileNotFoundError as exc:
        wa.err(wa.annotation("error", f"prune_corrupt_profraw: {exc}"))
        return 1
    scratch_dir = resolve_scratch_dir(profraw_dir, args.scratch_dir)
    return prune_corrupt(profraw_dir, llvm_profdata, scratch_dir, max_bad=args.max_bad)


if __name__ == "__main__":
    sys.exit(main())
