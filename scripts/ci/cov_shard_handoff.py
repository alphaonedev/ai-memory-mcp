#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Compressed `.profraw` and `llvm-cov` JSON shard handoff helper (#10749 Phase 2.4).

Supports the sharded `Per-Module Coverage Thresholds` workflow:
  * `publish`: archives valid `*.profraw` files from a coverage shard into a
    compressed tarball (`.tar.gz` via stdlib `tarfile`), writes the artifact
    file for `actions/upload-artifact`, and stages an atomic SHA-256-verified
    copy + metadata JSON into the run-scoped self-hosted handoff directory
    (`<cache_root>/<run_id>_<attempt>/shard-<N>.tar.gz`).
  * `collect`: verifies all `1..=shards` `.profraw` archives exist and match
    their SHA-256 digests (fail-closed on any missing shard, mismatch, symlink,
    path traversal, or non-`.profraw` member), extracts them into `--dest-dir`,
    and optionally validates mergeability with `llvm-profdata merge -sparse`.
  * `publish-json`: validates one shard's `llvm.coverage.json.export` JSON,
    writes a deterministic gzip-compressed artifact (`.json.gz`), and stages
    an atomic SHA-256-verified copy + `.meta.json` under
    (`<cache_root>/<run_id>_<attempt>/shard-<N>.json.gz`).
  * `merge-json`: verifies all `1..=shards` `.json.gz` exports and merges them
    deterministically into one `llvm.coverage.json.export` JSON (`--out`).
    For `gh run rerun --failed` reruns (`GITHUB_RUN_ATTEMPT` `N -> N+1`),
    both `collect` and `merge-json` fall back ONLY for shards completely
    absent from the current attempt: they search `1..=attempt-1` (highest
    attempt first) for the exact same `run_id`, requiring non-symlink regular
    files, matching SHA-256, matching `.meta.json`/`.json` metadata
    (`run_id`, `attempt`, `shard`, `shards`, `sha256`, and `format`), and valid
    archive/JSON schema. The current attempt is strictly authoritative whenever
    either its shard file or checksum file exists (even if tampered or symlinked).
  * `cleanup`: removes the run-scoped handoff directory (guarded strictly under
    `<cache_root>`) and prunes stale run directories older than `STALE_AGE_SECS`.

Security & hygiene invariants:
  * Python 3.12+ stdlib only (`gzip`, `hashlib`, `json`, `pathlib`, `shutil`, `subprocess`, `tarfile`).
  * Zero `/tmp` or `tmpfs` writes; zero `shell=True`.
  * Fail-closed on every degenerate, truncated, tampered, symlinked, cross-run,
    or missing shard.

Exit codes:
  0  success
  1  operational / verification failure
  2  usage / invalid argument
"""

from __future__ import annotations

import argparse
import gzip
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
from typing import Any, Sequence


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
JSON_GZ_EXT = ".json.gz"
JSON_SHA_EXT = ".json.gz.sha256"
SHA_EXT = ".sha256"
MAX_JSON_GZ_BYTES = 256 * 1024 * 1024  # 256 MiB compressed shard coverage JSON cap
MAX_JSON_RAW_BYTES = 1024 * 1024 * 1024  # 1 GiB uncompressed shard coverage JSON cap
LLVM_EXPORT_TYPE = "llvm.coverage.json.export"
_RUST_V0_CRATE_HASH_RE = re.compile(r"C[s]?[0-9A-Za-z]{8,16}_")
_RUNNER_WORK_RE = re.compile(r"^.*?/_work/[^/]+/[^/]+/")

RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ASCII_INT_RE = re.compile(r"^[1-9][0-9]*$")
PROFRAW_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.profraw$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_META_BYTES = 16 * 1024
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


def _read_expected_sha(sha_file: Path, shard: int) -> str:
    sha_fd, _ = _open_regular_nofollow(sha_file, f"checksum file for shard {shard}", max_bytes=256)
    with open(sha_fd, "rb") as fh:
        raw = fh.read(257)
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise HandoffError(
            f"checksum file for shard {shard} is not valid UTF-8: {sha_file}",
            EXIT_ERROR,
        ) from exc


def _verify_shard_metadata(
    meta_path: Path,
    *,
    run_id: str,
    attempt: str,
    shard: int,
    shards: int,
    expected_sha: str,
    expected_format: str | None = None,
) -> None:
    """Fail-closed metadata check for prior-attempt fallback shards."""
    meta_fd, _ = _open_regular_nofollow(meta_path, f"metadata file for shard {shard}", max_bytes=MAX_META_BYTES)
    with open(meta_fd, "rb") as fh:
        raw = fh.read(MAX_META_BYTES + 1)
    if len(raw) > MAX_META_BYTES:
        raise HandoffError(f"metadata file for shard {shard} exceeds cap ({len(raw)} > {MAX_META_BYTES})", EXIT_ERROR)
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandoffError(f"malformed metadata JSON for shard {shard} ({meta_path}): {exc}", EXIT_ERROR) from exc
    if not isinstance(meta, dict):
        raise HandoffError(f"metadata for shard {shard} is not a JSON object: {meta_path}", EXIT_ERROR)
    if str(meta.get("run_id", "")) != run_id:
        raise HandoffError(
            f"fallback shard {shard} run_id mismatch in {meta_path}: expected {run_id!r}, got {meta.get('run_id')!r}",
            EXIT_ERROR,
        )
    if str(meta.get("attempt", "")) != attempt:
        raise HandoffError(
            f"fallback shard {shard} attempt mismatch in {meta_path}: expected {attempt!r}, got {meta.get('attempt')!r}",
            EXIT_ERROR,
        )
    if meta.get("shard") != shard or isinstance(meta.get("shard"), bool):
        raise HandoffError(
            f"fallback shard index mismatch in {meta_path}: expected {shard}, got {meta.get('shard')!r}",
            EXIT_ERROR,
        )
    if meta.get("shards") != shards or isinstance(meta.get("shards"), bool):
        raise HandoffError(
            f"fallback total shards mismatch in {meta_path}: expected {shards}, got {meta.get('shards')!r}",
            EXIT_ERROR,
        )
    if meta.get("sha256") != expected_sha:
        raise HandoffError(
            f"fallback shard {shard} sha256 mismatch between checksum and metadata in {meta_path}",
            EXIT_ERROR,
        )
    if expected_format is not None and meta.get("format") != expected_format:
        raise HandoffError(
            f"fallback shard {shard} format mismatch in {meta_path}: expected {expected_format!r}, got {meta.get('format')!r}",
            EXIT_ERROR,
        )


def _resolve_shard_files(
    cache_root: Path,
    run_id: str,
    attempt: str,
    shard: int,
    total: int,
    *,
    data_ext: str,
    sha_ext: str,
    meta_ext: str,
    expected_format: str | None = None,
) -> tuple[Path, Path, str, str]:
    """Resolve `(data_path, sha_path, expected_sha, source_attempt)` for one shard.

    The current attempt is strictly authoritative whenever either its shard
    payload or its checksum file exists (including dangling symlinks). Only
    when neither file exists in the current attempt do we search prior numeric
    attempts `attempt-1 ..= 1` for the exact same `run_id`, choosing the
    highest attempt that holds the shard and refusing any symlink, tampered
    checksum, or mismatched/missing metadata without falling through further.
    """
    r = validate_run_token(run_id, "run_id")
    a = validate_run_token(attempt, "attempt")
    current_dir = run_dir_for(cache_root, r, a)
    root = cache_root.resolve()

    if os.path.lexists(current_dir) and not current_dir.is_dir():
        raise HandoffError(f"shard handoff path is not a directory: {current_dir}", EXIT_ERROR)

    cur_data = current_dir / f"shard-{shard}{data_ext}"
    cur_sha = current_dir / f"shard-{shard}{sha_ext}"
    cur_meta = current_dir / f"shard-{shard}{meta_ext}"
    if os.path.lexists(cur_data) or os.path.lexists(cur_sha) or os.path.lexists(cur_meta):
        _ensure_not_symlink(cur_data, f"shard {shard} payload")
        _ensure_not_symlink(cur_meta, f"metadata file for shard {shard}")
        expected_sha = _read_expected_sha(cur_sha, shard)
        return cur_data, cur_sha, expected_sha, a

    if ASCII_INT_RE.fullmatch(a):
        cur_num = int(a)
        prior_nums: list[int] = []
        prefix = f"{r}_"
        if root.is_dir():
            with os.scandir(root) as it:
                for entry in it:
                    name = entry.name
                    if not name.startswith(prefix):
                        continue
                    suffix = name[len(prefix):]
                    if not ASCII_INT_RE.fullmatch(suffix):
                        continue
                    num = int(suffix)
                    if 1 <= num < cur_num:
                        prior_nums.append(num)
        for prev_num in sorted(prior_nums, reverse=True):
            prev_str = str(prev_num)
            cand_dir = run_dir_for(cache_root, r, prev_str)
            if not cand_dir.is_dir():
                raise HandoffError(f"prior-attempt handoff path is not a directory: {cand_dir}", EXIT_ERROR)
            cand_data = cand_dir / f"shard-{shard}{data_ext}"
            cand_sha = cand_dir / f"shard-{shard}{sha_ext}"
            cand_meta = cand_dir / f"shard-{shard}{meta_ext}"
            if (
                not os.path.lexists(cand_data)
                and not os.path.lexists(cand_sha)
                and not os.path.lexists(cand_meta)
            ):
                continue
            _ensure_not_symlink(cand_data, f"fallback shard {shard} payload")
            expected_sha = _read_expected_sha(cand_sha, shard)
            if not SHA256_RE.match(expected_sha):
                raise HandoffError(
                    f"invalid sha256 digest format for {cand_data.name}: expected 64 lowercase hex chars",
                    EXIT_ERROR,
                )
            _verify_shard_metadata(
                cand_meta,
                run_id=r,
                attempt=prev_str,
                shard=shard,
                shards=total,
                expected_sha=expected_sha,
                expected_format=expected_format,
            )
            return cand_data, cand_sha, expected_sha, prev_str

    if not current_dir.is_dir():
        raise HandoffError(f"missing shard handoff directory: {current_dir}", EXIT_ERROR)
    raise HandoffError(f"missing shard {shard} under {current_dir}", EXIT_ERROR)


def cmd_collect(args: argparse.Namespace) -> int:
    _, total = validate_shard_index(1, args.shards)
    cache_root = Path(args.cache_root) if args.cache_root else default_cache_root()
    cur_attempt = validate_run_token(args.attempt, "attempt")

    dest_dir = Path(args.dest_dir)
    all_extracted: list[Path] = []
    for shard in range(1, total + 1):
        archive, _sha_file, expected_sha, src_attempt = _resolve_shard_files(
            cache_root,
            args.run_id,
            cur_attempt,
            shard,
            total,
            data_ext=ARCHIVE_EXT,
            sha_ext=SHA_EXT,
            meta_ext=".json",
        )
        if src_attempt != cur_attempt:
            wa.out(
                f"cov_shard_handoff collect fallback: shard={shard}/{total} "
                f"run_id={args.run_id.strip()} source_attempt={src_attempt} current_attempt={cur_attempt}"
            )
        extracted = extract_profraw_archive(archive, expected_sha, dest_dir)
        all_extracted.extend(extracted)

    if args.merge_out:
        run_llvm_profdata_merge(all_extracted, Path(args.merge_out))

    wa.out(
        f"cov_shard_handoff collect ok: shards={total} extracted_profraw={len(all_extracted)} "
        f"dest={dest_dir}"
    )
    return EXIT_OK


def normalize_source_path(raw: str) -> str:
    """Normalize runner-specific absolute source paths into a canonical repo-relative path.

    Strips GitHub runner workspace prefixes (`/.../_work/<repo>/<repo>/`) so
    shards built on different runners (`actions-runner-2`, `actions-runner-3`,
    etc.) key identical files identically while preserving leading `/src/` or
    `/crates/<crate>/src/` segments expected by `coverage/check-thresholds.sh`.
    """
    cleaned = raw.replace("\\", "/")
    if "/crates/" in cleaned:
        return cleaned[cleaned.index("/crates/"):]
    if "/src/" in cleaned:
        return cleaned[cleaned.index("/src/"):]
    stripped = _RUNNER_WORK_RE.sub("/", cleaned)
    return stripped if stripped.startswith("/") else "/" + stripped


def _normalize_fn_name(name: str) -> str:
    """Strip unstable Rust v0 crate disambiguator hashes while keeping generic monomorphizations."""
    return _RUST_V0_CRATE_HASH_RE.sub("C_", name)


def _fn_line_counts_by_file(fn_entry: dict[str, Any]) -> dict[str, dict[int, int]]:
    """Compute per-file `{line: max_exec_count}` for one LLVM exported function.

    Mirrors LLVM `CoverageMapping::SegmentBuilder` + `LineCoverageIterator` over
    `CodeRegion` (0), `SkippedRegion` (2), and `GapRegion` (4).
    """
    raw_names = fn_entry.get("filenames")
    raw_regions = fn_entry.get("regions")
    if not isinstance(raw_names, list) or not isinstance(raw_regions, list) or not raw_names:
        return {}
    filenames = [normalize_source_path(str(p)) for p in raw_names]
    per_fid: dict[int, list[tuple[int, int, int, int, int, int]]] = {}
    for reg in raw_regions:
        if not isinstance(reg, list) or len(reg) < 8:
            continue
        l1, c1, l2, c2, cnt, fid, _efid, kind = (
            int(reg[0]), int(reg[1]), int(reg[2]), int(reg[3]),
            int(reg[4]), int(reg[5]), int(reg[6]), int(reg[7]),
        )
        if kind not in (0, 2, 4):
            continue
        if fid < 0 or fid >= len(filenames):
            continue
        per_fid.setdefault(fid, []).append((l1, c1, l2, c2, cnt, kind))

    out: dict[str, dict[int, int]] = {}
    for fid, regs in per_fid.items():
        regs.sort(key=lambda x: (x[0], x[1], -x[2], -x[3]))
        events: list[tuple[int, int, int, bool, bool, bool]] = []
        active: list[tuple[int, int, int, bool, bool]] = []

        def emit(line: int, col: int, count: int, has_count: bool, is_entry: bool, is_gap: bool) -> None:
            if events and events[-1][0] == line and events[-1][1] == col:
                prev = events[-1]
                if prev[4] and is_entry:
                    events[-1] = (
                        line,
                        col,
                        max(prev[2], count),
                        has_count or prev[3],
                        True,
                        is_gap and prev[5],
                    )
                else:
                    events[-1] = (line, col, count, has_count, is_entry, is_gap)
            else:
                events.append((line, col, count, has_count, is_entry, is_gap))

        def pop_ending_before(limit_l: int, limit_c: int) -> None:
            while active:
                top = active[-1]
                if (top[0], top[1]) > (limit_l, limit_c):
                    break
                end_l, end_c = top[0], top[1]
                while active and (active[-1][0], active[-1][1]) == (end_l, end_c):
                    active.pop()
                if active:
                    par = active[-1]
                    emit(end_l, end_c, par[2], par[3], False, par[4])
                else:
                    emit(end_l, end_c, 0, False, False, False)

        for l1, c1, l2, c2, cnt, kind in regs:
            pop_ending_before(l1, c1)
            has_count = kind != 2
            is_gap = kind == 4
            emit(l1, c1, cnt if has_count else 0, has_count, True, is_gap)
            active.append((l2, c2, cnt if has_count else 0, has_count, is_gap))
            active.sort(key=lambda x: (x[0], x[1]), reverse=True)
        pop_ending_before(10**9, 10**9)

        by_line: dict[int, list[tuple[int, int, bool, bool, bool]]] = {}
        for line, col, cnt, has_count, is_entry, is_gap in events:
            by_line.setdefault(line, []).append((col, cnt, has_count, is_entry, is_gap))
        lines = sorted(by_line)
        wrapped: tuple[int, int, bool, bool, bool] | None = None
        prev_line = 0
        lc: dict[int, int] = {}
        for line in lines:
            gap = line - prev_line - 1
            if gap > 0 and wrapped is not None and wrapped[2] and not wrapped[4]:
                for gl in range(prev_line + 1, line):
                    lc[gl] = max(lc.get(gl, 0), wrapped[1])
            segs = by_line[line]
            w_mapped = wrapped is not None and wrapped[2] and not wrapped[4]
            if w_mapped and segs and segs[0][0] == 1 and not segs[0][2]:
                w_mapped = False
            mapped = w_mapped
            ec = wrapped[1] if w_mapped else 0
            for _col, cnt, has_count, is_entry, is_gap in segs:
                if has_count and is_entry and not is_gap:
                    if not mapped or cnt > ec:
                        ec = cnt
                    mapped = True
            if mapped:
                lc[line] = max(lc.get(line, 0), ec)
            wrapped = segs[-1]
            prev_line = line
        if lc:
            nf = filenames[fid]
            prev_lc = out.setdefault(nf, {})
            for ln, c in lc.items():
                prev_lc[ln] = prev_lc.get(ln, 0) + c
    return out


def _segments_line_counts(segments: Sequence[Any]) -> dict[int, int]:
    """Fallback per-line execution counts directly from file-level `segments`."""
    by_line: dict[int, list[tuple[int, int, bool, bool, bool]]] = {}
    for seg in segments:
        if not isinstance(seg, list) or len(seg) < 6:
            continue
        by_line.setdefault(int(seg[0]), []).append(
            (int(seg[1]), int(seg[2]), bool(seg[3]), bool(seg[4]), bool(seg[5]))
        )
    lines = sorted(by_line)
    wrapped: tuple[int, int, bool, bool, bool] | None = None
    prev_line = 0
    lc: dict[int, int] = {}
    for line in lines:
        gap = line - prev_line - 1
        if gap > 0 and wrapped is not None and wrapped[2] and not wrapped[4]:
            for gl in range(prev_line + 1, line):
                lc[gl] = max(lc.get(gl, 0), wrapped[1])
        segs = by_line[line]
        w_mapped = wrapped is not None and wrapped[2] and not wrapped[4]
        if w_mapped and segs and segs[0][0] == 1 and not segs[0][2]:
            w_mapped = False
        mapped = w_mapped
        ec = wrapped[1] if w_mapped else 0
        for _col, cnt, has_count, is_entry, is_gap in segs:
            if has_count and is_entry and not is_gap:
                if not mapped or cnt > ec:
                    ec = cnt
                mapped = True
        if mapped:
            lc[line] = max(lc.get(line, 0), ec)
        wrapped = segs[-1]
        prev_line = line
    return lc


def validate_llvm_cov_export(doc: Any, label: str) -> dict[str, Any]:
    """Validate that `doc` is a non-empty `llvm.coverage.json.export` payload."""
    if not isinstance(doc, dict) or doc.get("type") != LLVM_EXPORT_TYPE:
        raise HandoffError(f"{label} is not a valid {LLVM_EXPORT_TYPE} JSON object", EXIT_ERROR)
    data = doc.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise HandoffError(f"{label} missing non-empty data[0] coverage object", EXIT_ERROR)
    files = data[0].get("files")
    if not isinstance(files, list) or not files:
        raise HandoffError(f"{label} contains zero coverage files", EXIT_ERROR)
    return doc


def _pct(covered: int, total: int) -> float:
    return (100.0 * covered / total) if total > 0 else 0.0


def merge_coverage_exports(exports: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Merge multiple per-shard `llvm.coverage.json.export` payloads into one exact export.

    When `data[0].functions` is present (standard `cargo llvm-cov report --json`),
    merges per-instantiation region execution counts across shards keyed by
    `(normalized_file, entry_span, normalized_fn_name)`, then aggregates each
    LLVM `InstantiationGroup` `(normalized_file, entry_span)` identically to
    `llvm-cov`'s `FileCoverageSummary` (matching `llvm-profdata merge` bit-for-bit
    even across different runner workspace paths!).
    Falls back to file-level `segments` merging when `functions` is absent.
    """
    if not exports:
        raise HandoffError("no coverage JSON exports to merge", EXIT_ERROR)
    version = str(exports[0].get("version", "3.1.0"))
    all_files: set[str] = set()
    has_functions = any(
        isinstance(exp["data"][0].get("functions"), list) and len(exp["data"][0]["functions"]) > 0
        for exp in exports
    )

    for exp in exports:
        for fentry in exp["data"][0].get("files", []):
            if isinstance(fentry, dict) and isinstance(fentry.get("filename"), str):
                all_files.add(normalize_source_path(fentry["filename"]))

    per_file_totals: dict[str, tuple[int, int]] = {}
    if has_functions:
        # Step 1: Merge identical instantiations across shards by summing per-line counts.
        # Key: (primary_file, entry_span, normalized_fn_name) -> {norm_file: {line: count}}
        instantiations: dict[
            tuple[str, tuple[int, int, int, int], str],
            dict[str, dict[int, int]],
        ] = {}
        for exp in exports:
            for fn_entry in exp["data"][0].get("functions", []):
                if not isinstance(fn_entry, dict):
                    continue
                fnames = fn_entry.get("filenames")
                regs = fn_entry.get("regions")
                if not isinstance(fnames, list) or not fnames or not isinstance(regs, list) or not regs:
                    continue
                primary = normalize_source_path(str(fnames[0]))
                entry: tuple[int, int, int, int] | None = None
                for reg in regs:
                    if isinstance(reg, list) and len(reg) >= 8 and int(reg[5]) == 0:
                        entry = (int(reg[0]), int(reg[1]), int(reg[2]), int(reg[3]))
                        break
                if entry is None:
                    continue
                fn_name = _normalize_fn_name(str(fn_entry.get("name", "")))
                inst_key = (primary, entry, fn_name)
                per_file = _fn_line_counts_by_file(fn_entry)
                target_inst = instantiations.setdefault(inst_key, {})
                for nf, lc in per_file.items():
                    target_lines = target_inst.setdefault(nf, {})
                    for ln, c in lc.items():
                        target_lines[ln] = target_lines.get(ln, 0) + c

        # Step 2: Group instantiations into LLVM InstantiationGroups `(primary, entry_span)`.
        # For each group + file, choose the instantiation with maximum covered lines
        # (matching LLVM CoverageSummaryInfo::get(CM, File, Group)).
        group_best: dict[tuple[str, tuple[int, int, int, int], str], tuple[int, int]] = {}
        for (primary, entry, _fn_name), per_file in instantiations.items():
            for nf, lc in per_file.items():
                tot = len(lc)
                cov = sum(1 for c in lc.values() if c > 0)
                gkey = (primary, entry, nf)
                prev = group_best.get(gkey)
                if prev is None or (cov, tot) > (prev[1], prev[0]):
                    group_best[gkey] = (tot, cov)

        for (_primary, _entry, nf), (tot, cov) in group_best.items():
            if nf not in all_files:
                continue
            pt, pc = per_file_totals.get(nf, (0, 0))
            per_file_totals[nf] = (pt + tot, pc + cov)
    else:
        # Fallback: merge file-level segments across shards.
        file_lines: dict[str, dict[int, int]] = {}
        for exp in exports:
            for fentry in exp["data"][0].get("files", []):
                if not isinstance(fentry, dict) or not isinstance(fentry.get("filename"), str):
                    continue
                nf = normalize_source_path(fentry["filename"])
                lc = _segments_line_counts(fentry.get("segments", []))
                target = file_lines.setdefault(nf, {})
                for ln, c in lc.items():
                    target[ln] = target.get(ln, 0) + c
        for nf, lc in file_lines.items():
            per_file_totals[nf] = (len(lc), sum(1 for c in lc.values() if c > 0))

    merged_files: list[dict[str, Any]] = []
    grand_total = 0
    grand_covered = 0
    for nf in sorted(all_files):
        tot, cov = per_file_totals.get(nf, (0, 0))
        grand_total += tot
        grand_covered += cov
        merged_files.append({
            "filename": nf,
            "summary": {
                "lines": {
                    "count": tot,
                    "covered": cov,
                    "percent": _pct(cov, tot),
                },
            },
        })

    return {
        "type": LLVM_EXPORT_TYPE,
        "version": version,
        "data": [{
            "files": merged_files,
            "totals": {
                "lines": {
                    "count": grand_total,
                    "covered": grand_covered,
                    "percent": _pct(grand_covered, grand_total),
                },
            },
        }],
    }


def write_coverage_json_gz(
    json_in: Path,
    artifact_out: Path,
    *,
    max_raw_bytes: int = MAX_JSON_RAW_BYTES,
    max_gz_bytes: int = MAX_JSON_GZ_BYTES,
) -> tuple[str, int, int]:
    """Validate an `llvm-cov` JSON export and write an atomic gzip-compressed artifact."""
    fd, raw_size = _open_regular_nofollow(json_in, "coverage JSON input", max_bytes=max_raw_bytes)
    if raw_size <= 0:
        os.close(fd)
        raise HandoffError(f"empty coverage JSON input: {json_in}", EXIT_ERROR)
    with open(fd, "rb") as fh:
        raw_bytes = fh.read(max_raw_bytes + 1)
    if len(raw_bytes) > max_raw_bytes:
        raise HandoffError(
            f"coverage JSON input exceeded cap ({len(raw_bytes)} > {max_raw_bytes})",
            EXIT_ERROR,
        )
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandoffError(f"malformed coverage JSON {json_in}: {exc}", EXIT_ERROR) from exc
    validate_llvm_cov_export(parsed, str(json_in))

    artifact_out.parent.mkdir(parents=True, exist_ok=True)
    _ensure_not_symlink(artifact_out.parent, "artifact parent directory")
    out_fd, tmp_path = _create_exclusive_temp(artifact_out.parent, artifact_out.name)
    try:
        with open(out_fd, "wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, compresslevel=3, mtime=0) as gz:
                gz.write(raw_bytes)
        os.replace(tmp_path, artifact_out)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    gz_size = artifact_out.stat().st_size
    if gz_size > max_gz_bytes:
        raise HandoffError(
            f"compressed coverage JSON exceeds cap ({gz_size} > {max_gz_bytes})",
            EXIT_ERROR,
        )
    digest = sha256_file(artifact_out, max_bytes=max_gz_bytes)
    return digest, len(raw_bytes), gz_size


def read_verified_coverage_json_gz(
    gz_path: Path,
    expected_sha: str,
    *,
    max_gz_bytes: int = MAX_JSON_GZ_BYTES,
    max_raw_bytes: int = MAX_JSON_RAW_BYTES,
) -> dict[str, Any]:
    """Verify SHA-256 and stream-decompress one shard `.json.gz` with bounded size caps."""
    want_sha = expected_sha.strip()
    if not SHA256_RE.match(want_sha):
        raise HandoffError(
            f"invalid sha256 digest format for {gz_path.name}: expected 64 lowercase hex chars",
            EXIT_ERROR,
        )
    actual_sha = sha256_file(gz_path, max_bytes=max_gz_bytes)
    if actual_sha != want_sha:
        raise HandoffError(
            f"sha256 mismatch for {gz_path.name}: expected {want_sha}, got {actual_sha}",
            EXIT_ERROR,
        )
    fd, _ = _open_regular_nofollow(gz_path, "shard coverage JSON archive", max_bytes=max_gz_bytes)
    chunks: list[bytes] = []
    seen = 0
    try:
        with open(fd, "rb") as raw_fh, gzip.GzipFile(fileobj=raw_fh, mode="rb") as gz:
            while True:
                chunk = gz.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                seen += len(chunk)
                if seen > max_raw_bytes:
                    raise HandoffError(
                        f"decompressed shard JSON {gz_path.name} exceeded cap ({seen} > {max_raw_bytes})",
                        EXIT_ERROR,
                    )
                chunks.append(chunk)
    except (OSError, EOFError) as exc:
        raise HandoffError(f"corrupt gzip shard JSON {gz_path.name}: {exc}", EXIT_ERROR) from exc
    try:
        doc = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HandoffError(f"malformed JSON in {gz_path.name}: {exc}", EXIT_ERROR) from exc
    return validate_llvm_cov_export(doc, gz_path.name)


def cmd_publish_json(args: argparse.Namespace) -> int:
    shard, total = validate_shard_index(args.shard, args.shards)
    json_in = Path(args.json_in)
    artifact_out = Path(args.artifact_out)
    digest, raw_bytes, gz_bytes = write_coverage_json_gz(json_in, artifact_out)

    cache_root = Path(args.cache_root) if args.cache_root else default_cache_root()
    run_dir = run_dir_for(cache_root, args.run_id, args.attempt)
    run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(run_dir, 0o700)

    staged = run_dir / f"shard-{shard}{JSON_GZ_EXT}"
    _atomic_copy_regular_nofollow(artifact_out, staged, max_bytes=MAX_JSON_GZ_BYTES)

    sha_file = run_dir / f"shard-{shard}{JSON_SHA_EXT}"
    _atomic_write_bytes(sha_file, f"{digest}\n".encode("utf-8"))
    meta = {
        "run_id": args.run_id,
        "attempt": args.attempt,
        "shard": shard,
        "shards": total,
        "format": LLVM_EXPORT_TYPE,
        "raw_bytes": raw_bytes,
        "compressed_bytes": gz_bytes,
        "sha256": digest,
    }
    meta_file = run_dir / f"shard-{shard}.meta.json"
    _atomic_write_bytes(meta_file, (json.dumps(meta, indent=2) + "\n").encode("utf-8"))

    wa.out(
        f"cov_shard_handoff publish-json ok: shard={shard}/{total} "
        f"raw_mb={raw_bytes / (1024 * 1024):.1f} gz_mb={gz_bytes / (1024 * 1024):.1f} "
        f"sha256={digest[:16]}"
    )
    return EXIT_OK


def cmd_merge_json(args: argparse.Namespace) -> int:
    _, total = validate_shard_index(1, args.shards)
    cache_root = Path(args.cache_root) if args.cache_root else default_cache_root()
    cur_attempt = validate_run_token(args.attempt, "attempt")

    exports: list[dict[str, Any]] = []
    for shard in range(1, total + 1):
        gz_path, _sha_file, expected_sha, src_attempt = _resolve_shard_files(
            cache_root,
            args.run_id,
            cur_attempt,
            shard,
            total,
            data_ext=JSON_GZ_EXT,
            sha_ext=JSON_SHA_EXT,
            meta_ext=".meta.json",
            expected_format=LLVM_EXPORT_TYPE,
        )
        if src_attempt != cur_attempt:
            wa.out(
                f"cov_shard_handoff merge-json fallback: shard={shard}/{total} "
                f"run_id={args.run_id.strip()} source_attempt={src_attempt} current_attempt={cur_attempt}"
            )
        exports.append(read_verified_coverage_json_gz(gz_path, expected_sha))

    merged = merge_coverage_exports(exports)
    out_path = Path(args.out)
    _atomic_write_bytes(out_path, (json.dumps(merged) + "\n").encode("utf-8"))

    totals = merged["data"][0]["totals"]["lines"]
    wa.out(
        f"cov_shard_handoff merge-json ok: shards={total} files={len(merged['data'][0]['files'])} "
        f"lines={totals['covered']}/{totals['count']} ({totals['percent']:.2f}%) out={out_path}"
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
        description="Publish, collect, verify, and merge sharded llvm-cov .profraw bundles and JSON exports.",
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

    p_pub_json = sub.add_parser("publish-json", help="Validate, compress, and stage shard llvm-cov JSON export.")
    p_pub_json.add_argument("--run-id", required=True)
    p_pub_json.add_argument("--attempt", required=True)
    p_pub_json.add_argument("--shard", type=int, required=True)
    p_pub_json.add_argument("--shards", type=int, default=2)
    p_pub_json.add_argument("--json-in", required=True)
    p_pub_json.add_argument("--artifact-out", required=True)
    p_pub_json.add_argument("--cache-root", default="")
    p_pub_json.set_defaults(func=cmd_publish_json)

    p_mrg_json = sub.add_parser("merge-json", help="Verify and merge per-shard llvm-cov JSON exports.")
    p_mrg_json.add_argument("--run-id", required=True)
    p_mrg_json.add_argument("--attempt", required=True)
    p_mrg_json.add_argument("--shards", type=int, default=2)
    p_mrg_json.add_argument("--out", required=True)
    p_mrg_json.add_argument("--cache-root", default="")
    p_mrg_json.set_defaults(func=cmd_merge_json)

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
