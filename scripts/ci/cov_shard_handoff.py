#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Compressed `.profraw` shard handoff and `llvm-profdata merge` helper (#10749 Phase 2.4).

Supports the 2-shard `Per-Module Coverage Thresholds` workflow:
  * `publish`: archives valid `*.profraw` files from a coverage shard into a
    compressed tarball (`.tar.gz` via stdlib `tarfile`, or `.tar.zst` when
    explicitly selected), writes the artifact file for `actions/upload-artifact`,
    and stages an atomic SHA-256-verified copy into the run-scoped self-hosted
    handoff directory (`<cache_root>/<run_id>_<attempt>/shard-<N>.tar.gz`).
  * `collect`: verifies all `1..=shards` archives exist and match their SHA-256
    digests (fail-closed on any missing shard, mismatch, symlink, path traversal,
    or non-`.profraw` member), extracts them into `--dest-dir`, and optionally
    validates mergeability with `llvm-profdata merge -sparse`.
  * `cleanup`: removes the run-scoped handoff directory (guarded strictly under
    `<cache_root>`) and prunes stale run directories older than `STALE_AGE_SECS`.

Security & hygiene invariants:
  * Python 3.12+ stdlib only (`tarfile`, `hashlib`, `pathlib`, `shutil`, `subprocess`).
  * Zero `/tmp` or `tmpfs` writes; zero `shell=True`.
  * Fail-closed on every degenerate, truncated, tampered, or missing shard.

Exit codes:
  0  success
  1  operational / verification failure
  2  usage / invalid argument
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import time
from typing import Sequence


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
    fds = []
    try:
        try:
            fds.append(os.open(here, dir_flags))
            opened = os.fstat(fds[0])
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                fds.append(os.open(part, dir_flags, dir_fd=fds[-1]))
            fds.append(os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=fds[-1]))
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(fds[-1]).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(fds[-1], "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        for fd in fds:
            os.close(fd)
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


SIBLING_PROG = "cov_shard_handoff"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("err", "out")  # each must be a callable of workflow_annotation.py (#9365)

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

DEFAULT_CACHE_REL = Path(".cache/ai-memory-ci/cov-shards")
STALE_AGE_SECS = 24 * 3600
MAX_SHARDS = 16
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB compressed archive cap
MAX_MEMBERS = 4096
MAX_MEMBER_BYTES = 512 * 1024 * 1024  # 512 MiB per profraw file
MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB total extracted per shard
STREAM_CHUNK_BYTES = 65536
PROFRAW_SUFFIX = ".profraw"
ARCHIVE_EXT = ".tar.gz"
SHA_EXT = ".sha256"

RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PROFRAW_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.profraw$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PROFDATA_TIMEOUT_SECS = 300


class HandoffError(Exception):
    """Fail-closed shard handoff error."""

    def __init__(self, message: str, exit_code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def validate_run_token(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or not RUN_ID_RE.match(cleaned):
        raise HandoffError(
            f"invalid {label} {value!r}: must match {RUN_ID_RE.pattern}",
            EXIT_USAGE,
        )
    return cleaned


def validate_shard_index(shard: int, total: int) -> tuple[int, int]:
    if total < 1 or total > MAX_SHARDS:
        raise HandoffError(f"total shards must be in 1..={MAX_SHARDS}, got {total}", EXIT_USAGE)
    if shard < 1 or shard > total:
        raise HandoffError(f"shard index {shard} out of range 1..={total}", EXIT_USAGE)
    return shard, total


def default_cache_root() -> Path:
    return Path.home() / DEFAULT_CACHE_REL


def _ensure_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise HandoffError(f"refusing symlink for {label}: {path}", EXIT_ERROR)


def _open_regular_nofollow(path: Path, label: str, *, max_bytes: int) -> tuple[int, int]:
    """Open `path` with O_NOFOLLOW, verify regular file + size cap, return `(fd, size)`."""
    _ensure_not_symlink(path, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError as exc:
        raise HandoffError(f"missing {label}: {path}", EXIT_ERROR) from exc
    except OSError as exc:
        raise HandoffError(f"cannot open {label} {path}: {type(exc).__name__}", EXIT_ERROR) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HandoffError(f"{label} is not a regular file: {path}", EXIT_ERROR)
        if st.st_size > max_bytes:
            raise HandoffError(
                f"{label} {path.name} exceeds size cap ({st.st_size} > {max_bytes})",
                EXIT_ERROR,
            )
        return fd, st.st_size
    except Exception:
        os.close(fd)
        raise


def _create_exclusive_temp(parent: Path, prefix: str) -> tuple[int, Path]:
    """Create a fresh O_EXCL | O_NOFOLLOW temporary file in `parent` (mode 0600)."""
    _ensure_not_symlink(parent, "parent directory")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(16):
        candidate = parent / f".{prefix}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(str(candidate), flags, 0o600)
            return fd, candidate
        except FileExistsError:
            continue
    raise HandoffError(f"failed to allocate unique temp file under {parent}", EXIT_ERROR)


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink(dest.parent, "destination directory")
    fd, tmp_path = _create_exclusive_temp(dest.parent, dest.name)
    try:
        with open(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _atomic_copy_regular_nofollow(src: Path, dest: Path, *, max_bytes: int) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink(dest.parent, "destination directory")
    src_fd, _ = _open_regular_nofollow(src, "source archive", max_bytes=max_bytes)
    dst_fd, tmp_path = _create_exclusive_temp(dest.parent, dest.name)
    try:
        written = 0
        with open(src_fd, "rb") as src_fh, open(dst_fd, "wb") as dst_fh:
            while True:
                chunk = src_fh.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise HandoffError(
                        f"copied archive exceeds cap ({written} > {max_bytes})",
                        EXIT_ERROR,
                    )
                dst_fh.write(chunk)
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def run_dir_for(cache_root: Path, run_id: str, attempt: str) -> Path:
    r = validate_run_token(run_id, "run_id")
    a = validate_run_token(attempt, "attempt")
    _ensure_not_symlink(cache_root, "cache_root")
    root = cache_root.resolve()
    raw_target = root / f"{r}_{a}"
    _ensure_not_symlink(raw_target, "run_dir")
    target = raw_target.resolve()
    if target.parent != root:
        raise HandoffError(f"refusing path outside cache root: {target}", EXIT_USAGE)
    return target


def sha256_file(path: Path, *, max_bytes: int = MAX_ARCHIVE_BYTES) -> str:
    fd, _ = _open_regular_nofollow(path, "archive", max_bytes=max_bytes)
    h = hashlib.sha256()
    seen = 0
    with open(fd, "rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            seen += len(chunk)
            if seen > max_bytes:
                raise HandoffError(
                    f"archive {path.name} exceeded cap while hashing ({seen} > {max_bytes})",
                    EXIT_ERROR,
                )
            h.update(chunk)
    return h.hexdigest()


def collect_profraw_files(profraw_dir: Path) -> list[Path]:
    _ensure_not_symlink(profraw_dir, "profraw_dir")
    if not profraw_dir.is_dir():
        raise HandoffError(f"profraw directory not found: {profraw_dir}", EXIT_ERROR)
    found: list[Path] = []
    for entry in sorted(profraw_dir.rglob(f"*{PROFRAW_SUFFIX}")):
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.stat().st_size == 0:
            continue
        found.append(entry)
    if not found:
        raise HandoffError(
            f"no non-empty {PROFRAW_SUFFIX} files found under {profraw_dir}",
            EXIT_ERROR,
        )
    if len(found) > MAX_MEMBERS:
        raise HandoffError(
            f"too many profraw files ({len(found)} > {MAX_MEMBERS})",
            EXIT_ERROR,
        )
    return found


def write_profraw_archive(profraw_files: Sequence[Path], archive_path: Path, shard: int) -> tuple[str, int, int]:
    """Pack `profraw_files` into a gzip-compressed tar archive with flat safe names."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink(archive_path.parent, "artifact parent directory")
    fd, tmp_path = _create_exclusive_temp(archive_path.parent, archive_path.name)
    total_raw_bytes = 0
    count = 0
    seen_names: set[str] = set()
    try:
        with open(fd, "wb") as raw_fh:
            with tarfile.open(fileobj=raw_fh, mode="w:gz", compresslevel=3) as tar:
                for src in profraw_files:
                    _ensure_not_symlink(src, "profraw source")
                    base = src.name
                    arcname = f"s{shard}_{base}" if not base.startswith(f"s{shard}_") else base
                    if arcname in seen_names:
                        arcname = f"s{shard}_{count}_{base}"
                    if not PROFRAW_NAME_RE.match(arcname):
                        raise HandoffError(
                            f"refusing unsafe profraw filename {src.name!r}",
                            EXIT_ERROR,
                        )
                    seen_names.add(arcname)
                    src_fd, size = _open_regular_nofollow(src, "profraw source", max_bytes=MAX_MEMBER_BYTES)
                    total_raw_bytes += size
                    if total_raw_bytes > MAX_TOTAL_BYTES:
                        os.close(src_fd)
                        raise HandoffError(
                            f"total profraw bytes exceed cap ({total_raw_bytes} > {MAX_TOTAL_BYTES})",
                            EXIT_ERROR,
                        )
                    info = tarfile.TarInfo(name=arcname)
                    info.size = size
                    info.mode = 0o644
                    with open(src_fd, "rb") as src_fh:
                        tar.addfile(info, src_fh)
                    count += 1
        os.replace(tmp_path, archive_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    digest = sha256_file(archive_path, max_bytes=MAX_ARCHIVE_BYTES)
    return digest, count, total_raw_bytes


def extract_profraw_archive(
    archive_path: Path,
    expected_sha: str,
    dest_dir: Path,
    *,
    max_archive_bytes: int = MAX_ARCHIVE_BYTES,
    max_members: int = MAX_MEMBERS,
    max_member_bytes: int = MAX_MEMBER_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> list[Path]:
    """Verify SHA-256 and safely extract ONLY flat regular `.profraw` members.

    Enforces no-symlink opens, strict 64-hex SHA-256 format, streaming member
    and total byte caps, member count caps, and O_EXCL|O_NOFOLLOW atomic writes.
    """
    want_sha = expected_sha.strip()
    if not SHA256_RE.match(want_sha):
        raise HandoffError(
            f"invalid sha256 digest format for {archive_path.name}: expected 64 lowercase hex chars",
            EXIT_ERROR,
        )
    actual_sha = sha256_file(archive_path, max_bytes=max_archive_bytes)
    if actual_sha != want_sha:
        raise HandoffError(
            f"sha256 mismatch for {archive_path.name}: expected {want_sha}, got {actual_sha}",
            EXIT_ERROR,
        )
    _ensure_not_symlink(dest_dir, "dest_dir")
    dest_dir.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink(dest_dir, "dest_dir")
    dest_resolved = dest_dir.resolve()
    extracted: list[Path] = []
    total_extracted = 0
    member_count = 0

    arc_fd, _ = _open_regular_nofollow(archive_path, "shard archive", max_bytes=max_archive_bytes)
    with open(arc_fd, "rb") as arc_fh, tarfile.open(fileobj=arc_fh, mode="r:gz") as tar:
        while True:
            member = tar.next()
            if member is None:
                break
            member_count += 1
            if member_count > max_members:
                raise HandoffError(
                    f"shard archive {archive_path.name} exceeds max member count ({max_members})",
                    EXIT_ERROR,
                )
            if not member.isfile() or member.issym() or member.islnk():
                raise HandoffError(
                    f"refusing non-regular archive member {member.name!r} in {archive_path.name}",
                    EXIT_ERROR,
                )
            if "/" in member.name or "\\" in member.name or ".." in member.name:
                raise HandoffError(
                    f"refusing path-traversal archive member {member.name!r}",
                    EXIT_ERROR,
                )
            if not PROFRAW_NAME_RE.match(member.name):
                raise HandoffError(
                    f"refusing non-profraw archive member {member.name!r}",
                    EXIT_ERROR,
                )
            if member.size <= 0 or member.size > max_member_bytes:
                raise HandoffError(
                    f"refusing archive member {member.name!r} with invalid size {member.size}",
                    EXIT_ERROR,
                )
            out_path = dest_resolved / member.name
            if out_path.parent != dest_resolved:
                raise HandoffError(
                    f"extracted path escaped dest_dir: {out_path}",
                    EXIT_ERROR,
                )
            src_fh = tar.extractfile(member)
            if src_fh is None:
                raise HandoffError(f"cannot read member {member.name!r}", EXIT_ERROR)
            dst_fd, tmp_path = _create_exclusive_temp(dest_resolved, member.name)
            member_written = 0
            try:
                with src_fh, open(dst_fd, "wb") as dst_fh:
                    while True:
                        chunk = src_fh.read(STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        member_written += len(chunk)
                        total_extracted += len(chunk)
                        if member_written > max_member_bytes:
                            raise HandoffError(
                                f"archive member {member.name!r} exceeded streaming cap ({max_member_bytes})",
                                EXIT_ERROR,
                            )
                        if total_extracted > max_total_bytes:
                            raise HandoffError(
                                f"shard archive {archive_path.name} exceeded total byte cap ({max_total_bytes})",
                                EXIT_ERROR,
                            )
                        dst_fh.write(chunk)
                if member_written <= 0:
                    raise HandoffError(
                        f"archive member {member.name!r} extracted 0 bytes",
                        EXIT_ERROR,
                    )
                os.replace(tmp_path, out_path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
            extracted.append(out_path)
    if not extracted:
        raise HandoffError(f"empty shard archive: {archive_path.name}", EXIT_ERROR)
    return extracted


def locate_llvm_profdata() -> Path:
    """Locate `llvm-profdata` from the active Rust toolchain's `llvm-tools-preview`."""
    on_path = shutil.which("llvm-profdata")
    if on_path:
        return Path(on_path)
    try:
        proc = subprocess.run(
            ["rustc", "--print", "sysroot"],
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise HandoffError(f"cannot locate rustc sysroot for llvm-profdata: {exc}", EXIT_ERROR) from exc
    sysroot = Path(proc.stdout.strip())
    matches = sorted((sysroot / "lib" / "rustlib").glob("*/bin/llvm-profdata"))
    if not matches:
        raise HandoffError(
            f"llvm-profdata not found under {sysroot / 'lib' / 'rustlib'} (install llvm-tools-preview)",
            EXIT_ERROR,
        )
    return matches[0]


def run_llvm_profdata_merge(profraw_files: Sequence[Path], out_profdata: Path) -> None:
    """Merge all extracted `.profraw` files with `llvm-profdata merge -sparse`."""
    if not profraw_files:
        raise HandoffError("no profraw files to merge", EXIT_ERROR)
    tool = locate_llvm_profdata()
    out_profdata.parent.mkdir(parents=True, exist_ok=True)
    cmd = [str(tool), "merge", "-sparse", "-o", str(out_profdata), *(str(p) for p in profraw_files)]
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=PROFDATA_TIMEOUT_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HandoffError(
            f"llvm-profdata merge timed out after {PROFDATA_TIMEOUT_SECS}s",
            EXIT_ERROR,
        ) from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-600:]
        raise HandoffError(f"llvm-profdata merge failed (exit {proc.returncode}): {detail}", EXIT_ERROR)


def cmd_publish(args: argparse.Namespace) -> int:
    shard, total = validate_shard_index(args.shard, args.shards)
    profraws = collect_profraw_files(Path(args.profraw_dir))
    artifact_out = Path(args.artifact_out)
    digest, count, raw_bytes = write_profraw_archive(profraws, artifact_out, shard)
    compressed_bytes = artifact_out.stat().st_size

    cache_root = Path(args.cache_root) if args.cache_root else default_cache_root()
    run_dir = run_dir_for(cache_root, args.run_id, args.attempt)
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, 0o700)

    staged = run_dir / f"shard-{shard}{ARCHIVE_EXT}"
    _atomic_copy_regular_nofollow(artifact_out, staged, max_bytes=MAX_ARCHIVE_BYTES)

    meta = {
        "run_id": args.run_id,
        "attempt": args.attempt,
        "shard": shard,
        "shards": total,
        "profraw_count": count,
        "raw_bytes": raw_bytes,
        "compressed_bytes": compressed_bytes,
        "sha256": digest,
    }
    sha_file = run_dir / f"shard-{shard}{SHA_EXT}"
    _atomic_write_bytes(sha_file, f"{digest}\n".encode("utf-8"))
    meta_file = run_dir / f"shard-{shard}.json"
    _atomic_write_bytes(meta_file, (json.dumps(meta, indent=2) + "\n").encode("utf-8"))

    wa.out(
        f"cov_shard_handoff publish ok: shard={shard}/{total} files={count} "
        f"raw_mb={raw_bytes / (1024 * 1024):.1f} gz_mb={compressed_bytes / (1024 * 1024):.1f} "
        f"sha256={digest[:16]}"
    )
    return EXIT_OK


def cmd_collect(args: argparse.Namespace) -> int:
    _, total = validate_shard_index(1, args.shards)
    cache_root = Path(args.cache_root) if args.cache_root else default_cache_root()
    run_dir = run_dir_for(cache_root, args.run_id, args.attempt)
    if not run_dir.is_dir():
        raise HandoffError(f"missing shard handoff directory: {run_dir}", EXIT_ERROR)

    dest_dir = Path(args.dest_dir)
    all_extracted: list[Path] = []
    for shard in range(1, total + 1):
        archive = run_dir / f"shard-{shard}{ARCHIVE_EXT}"
        sha_file = run_dir / f"shard-{shard}{SHA_EXT}"
        sha_fd, _ = _open_regular_nofollow(sha_file, f"checksum file for shard {shard}", max_bytes=256)
        with open(sha_fd, "rb") as fh:
            expected_sha = fh.read().decode("utf-8").strip()
        extracted = extract_profraw_archive(archive, expected_sha, dest_dir)
        all_extracted.extend(extracted)

    if args.merge_out:
        run_llvm_profdata_merge(all_extracted, Path(args.merge_out))

    wa.out(
        f"cov_shard_handoff collect ok: shards={total} extracted_profraw={len(all_extracted)} "
        f"dest={dest_dir}"
    )
    return EXIT_OK


def cmd_cleanup(args: argparse.Namespace) -> int:
    cache_root = Path(args.cache_root) if args.cache_root else default_cache_root()
    root_resolved = cache_root.resolve()
    removed = 0
    if args.run_id and args.attempt:
        run_dir = run_dir_for(cache_root, args.run_id, args.attempt)
        if run_dir.is_dir() and run_dir.parent == root_resolved:
            shutil.rmtree(run_dir)
            removed += 1
    if root_resolved.is_dir():
        now = time.time()
        for child in root_resolved.iterdir():
            if not child.is_dir() or child.is_symlink():
                continue
            try:
                age = now - child.stat().st_mtime
            except OSError:
                continue
            if age > STALE_AGE_SECS and child.resolve().parent == root_resolved:
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
    wa.out(f"cov_shard_handoff cleanup ok: removed={removed}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cov_shard_handoff.py",
        description="Publish, collect, verify, and merge sharded llvm-cov .profraw bundles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pub = sub.add_parser("publish", help="Archive shard profraw files and stage for merge.")
    p_pub.add_argument("--run-id", required=True)
    p_pub.add_argument("--attempt", required=True)
    p_pub.add_argument("--shard", type=int, required=True)
    p_pub.add_argument("--shards", type=int, default=2)
    p_pub.add_argument("--profraw-dir", required=True)
    p_pub.add_argument("--artifact-out", required=True)
    p_pub.add_argument("--cache-root", default="")
    p_pub.set_defaults(func=cmd_publish)

    p_col = sub.add_parser("collect", help="Verify and extract all shard profraw archives.")
    p_col.add_argument("--run-id", required=True)
    p_col.add_argument("--attempt", required=True)
    p_col.add_argument("--shards", type=int, default=2)
    p_col.add_argument("--dest-dir", required=True)
    p_col.add_argument("--merge-out", default="", help="Optional path for llvm-profdata merge verification.")
    p_col.add_argument("--cache-root", default="")
    p_col.set_defaults(func=cmd_collect)

    p_cln = sub.add_parser("cleanup", help="Remove run-scoped and stale shard handoff dirs.")
    p_cln.add_argument("--run-id", default="")
    p_cln.add_argument("--attempt", default="")
    p_cln.add_argument("--cache-root", default="")
    p_cln.set_defaults(func=cmd_cleanup)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except HandoffError as exc:
        wa.err(f"cov_shard_handoff: error: {exc}")
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
