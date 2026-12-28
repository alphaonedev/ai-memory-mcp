#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Configure the mold linker on Linux CI legs (#10749 Phase 0.4).

On Linux self-hosted runners (`f2`), detects the pre-installed `mold` binary
on PATH without mutating the host. On GitHub-hosted Linux runners
(`ubuntu-latest`), installs pinned mold 2.4.1 from the first-party GitHub
release tarball into `$RUNNER_TEMP/mold-bin` (never `/tmp`, no external
Action) with a bounded `apt-get` fallback, and falls back safely to the system
linker with a warning if unavailable.

When mold is available and verified (`mold --version`), appends
`-C link-arg=-fuse-ld=mold` to existing `RUSTFLAGS` (preserving flags such as
`-C debuginfo=0`) and writes `RUSTFLAGS=...` to `$GITHUB_ENV` (and
`$RUNNER_TEMP/mold-bin` to `$GITHUB_PATH` when staged there). On non-Linux
runners (e.g. macOS fed nodes), exits 0 without changing `RUSTFLAGS`.

Exit codes: 0 ok (including safe fallback and non-Linux skip), 2 bad arguments,
5 sibling module load refused.
Python 3.12+, standard library only.
"""
import argparse
import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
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


SIBLING_PROG = "setup_mold"
SIBLING_EXIT_LOAD_REFUSED = 5

WA_REQUIRED = ("annotation", "env_file_value", "err", "log_line", "out")  # each must be a callable of workflow_annotation.py (#9365)

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


MOLD_VERSION = "2.4.1"
MOLD_URL_TEMPLATE = "https://github.com/rui314/mold/releases/download/v{version}/mold-{version}-{arch}-linux.tar.gz"
MOLD_TARBALL_SHA256 = {
    "x86_64": "9e9ee98bf3bedf42bc17488f32f73279af7d31a4636e0460ebb0e12ce354e9c7",
    "aarch64": "09cff2e6bc8ccb429b0ad512453225c8db43c8121a9a5e818efefc7ebab5301f",
}
MOLD_FLAG = "-C link-arg=-fuse-ld=mold"
MOLD_MARKER = "-fuse-ld=mold"
SUPPORTED_ARCHES = frozenset(MOLD_TARBALL_SHA256)
FETCH_ATTEMPTS = 2
FETCH_TIMEOUT_SECS = 90
FETCH_RETRY_SLEEP_SECS = 3
MAX_TARBALL_BYTES = 64 * 1024 * 1024
DOWNLOAD_CHUNK_BYTES = 65536
APT_ATTEMPTS = 2
APT_TIMEOUT_SECS = 180
APT_RETRY_SLEEP_SECS = 5
VERSION_TIMEOUT_SECS = 15
MOLD_BIN_DIR_NAME = "mold-bin"
MOLD_STAGE_DIR_NAME = "mold-stage"
EXIT_OK = 0


def merged_rustflags(existing: str) -> str:
    """Append the mold linker flag to existing RUSTFLAGS without duplicating it."""
    base = (existing or "").strip()
    if MOLD_MARKER in base:
        return base
    return f"{base} {MOLD_FLAG}".strip() if base else MOLD_FLAG


def verify_mold_binary(mold_path: str) -> str | None:
    """Return the `mold --version` first line if runnable, else None."""
    try:
        res = subprocess.run(
            [mold_path, "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_SECS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    first = next((ln.strip() for ln in res.stdout.splitlines() if ln.strip()), "")
    return first or "mold"


def ensure_ld_mold_on_path(mold_path: str, bin_dir: Path | None) -> Path | None:
    """Ensure `ld.mold` is discoverable; return extra PATH dir if created."""
    if shutil.which("ld.mold"):
        return None
    if bin_dir is None:
        return None
    bin_dir.mkdir(parents=True, exist_ok=True)
    link_path = bin_dir / "ld.mold"
    if link_path.exists() or link_path.is_symlink():
        link_path.unlink()
    link_path.symlink_to(mold_path)
    return bin_dir


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that downgrades from https:// to a non-HTTPS scheme."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.URLError("refused non-HTTPS redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download_https_bounded(url: str, dest: Path, max_bytes: int = MAX_TARBALL_BYTES) -> None:
    """Stream an HTTPS-only download to `dest`, failing closed if size exceeds `max_bytes`."""
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise urllib.error.URLError("refused non-HTTPS URL")
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "ai-memory-ci-setup-mold/1"})
    written = 0
    with opener.open(req, timeout=FETCH_TIMEOUT_SECS) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(DOWNLOAD_CHUNK_BYTES)
            if not chunk:
                break
            written += len(chunk)
            if written > max_bytes:
                raise ValueError("tarball exceeds size cap (%d bytes)" % max_bytes)
            out.write(chunk)


def _extract_mold_from_tarball(archive: Path, arch: str, bin_dir: Path) -> str | None:
    """Extract only the `bin/mold` member from the release tarball into `bin_dir` without following symlinks."""
    expected_member = f"mold-{MOLD_VERSION}-{arch}-linux/bin/mold"
    bin_dir.mkdir(parents=True, exist_ok=True)
    dest = bin_dir / "mold"
    tmp_dest = bin_dir / f".mold.tmp.{os.getpid()}"
    if tmp_dest.exists() or tmp_dest.is_symlink():
        tmp_dest.unlink()
    try:
        with tarfile.open(archive, "r:gz") as tf:
            target = None
            for member in tf.getmembers():
                normalized = member.name.lstrip("./")
                if normalized == expected_member and member.isfile():
                    target = member
                    break
            if target is None:
                return None
            src = tf.extractfile(target)
            if src is None:
                return None
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            mode = stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
            fd = os.open(tmp_dest, flags, mode)
            with src, os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out)
        os.chmod(tmp_dest, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        os.replace(tmp_dest, dest)
    except (OSError, tarfile.TarError):
        if tmp_dest.exists() or tmp_dest.is_symlink():
            tmp_dest.unlink()
        return None
    link_path = bin_dir / "ld.mold"
    if link_path.exists() or link_path.is_symlink():
        link_path.unlink()
    link_path.symlink_to(dest)
    return str(dest)


def verify_sha256(path: Path, expected_hex: str) -> bool:
    """Return True iff `path`'s SHA-256 digest matches `expected_hex`."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
    except OSError:
        return False
    return digest.hexdigest() == expected_hex.lower()


def install_mold_from_tarball(work_root: Path, arch: str) -> tuple[str | None, Path | None]:
    """Download pinned mold release tarball into `work_root`, verify SHA-256, and stage `mold` + `ld.mold`."""
    expected_sha = MOLD_TARBALL_SHA256.get(arch)
    if expected_sha is None:
        return None, None
    url = MOLD_URL_TEMPLATE.format(version=MOLD_VERSION, arch=arch)
    stage_dir = work_root / MOLD_STAGE_DIR_NAME
    bin_dir = work_root / MOLD_BIN_DIR_NAME
    stage_dir.mkdir(parents=True, exist_ok=True)
    archive = stage_dir / f"mold-{MOLD_VERSION}-{arch}-linux.tar.gz"
    downloaded = False
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            _download_https_bounded(url, archive)
            downloaded = True
            break
        except (OSError, urllib.error.URLError, ValueError) as err:
            if archive.exists() or archive.is_symlink():
                archive.unlink()
            wa.out(wa.log_line("setup_mold: tarball fetch attempt %d failed: %s" % (attempt, err)))
            if attempt < FETCH_ATTEMPTS:
                time.sleep(FETCH_RETRY_SLEEP_SECS)
    if not downloaded:
        return None, None
    if not verify_sha256(archive, expected_sha):
        wa.out(wa.annotation("warning", "mold tarball sha256 mismatch; refusing archive"))
        try:
            shutil.rmtree(stage_dir)
        except OSError as err:
            wa.out(wa.log_line("setup_mold: could not remove stage dir: %s" % err))
        return None, None
    mold_path = _extract_mold_from_tarball(archive, arch, bin_dir)
    try:
        shutil.rmtree(stage_dir)
    except OSError as err:
        wa.out(wa.log_line("setup_mold: could not remove stage dir: %s" % err))
    if mold_path is None:
        return None, None
    return mold_path, bin_dir


def install_mold_from_apt() -> str | None:
    """Bounded apt-get fallback on hosted Ubuntu runners."""
    for attempt in range(1, APT_ATTEMPTS + 1):
        try:
            upd = subprocess.run(
                ["sudo", "apt-get", "update"],
                capture_output=True,
                text=True,
                timeout=APT_TIMEOUT_SECS,
                check=False,
            )
            if upd.returncode == 0:
                inst = subprocess.run(
                    ["sudo", "apt-get", "install", "-y", "mold"],
                    capture_output=True,
                    text=True,
                    timeout=APT_TIMEOUT_SECS,
                    check=False,
                )
                if inst.returncode == 0:
                    return shutil.which("mold")
        except (OSError, subprocess.TimeoutExpired) as err:
            wa.out(wa.log_line("setup_mold: apt install attempt %d failed: %s" % (attempt, err)))
        if attempt < APT_ATTEMPTS:
            time.sleep(APT_RETRY_SLEEP_SECS)
    return None


def append_github_env(github_env: Path, key: str, value: str) -> None:
    with open(github_env, "a", encoding="utf-8") as handle:
        handle.write("%s=%s\n" % (key, wa.env_file_value(value)))


def append_github_path(github_path: Path, directory: Path) -> None:
    with open(github_path, "a", encoding="utf-8") as handle:
        handle.write("%s\n" % wa.env_file_value(str(directory)))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env-file", help="path to $GITHUB_ENV file")
    parser.add_argument("--path-file", help="path to $GITHUB_PATH file")
    parser.add_argument("--work-dir", help="disk-backed scratch dir (defaults to $RUNNER_TEMP)")
    args = parser.parse_args(argv)

    if sys.platform != "linux":
        wa.out(wa.log_line("setup_mold: non-Linux platform (%s); skipping mold setup" % sys.platform))
        return EXIT_OK

    work_dir_raw = args.work_dir or os.environ.get("RUNNER_TEMP", "")
    work_root = Path(work_dir_raw) if work_dir_raw else None
    extra_path_dir: Path | None = None

    mold_path = shutil.which("mold")
    if mold_path:
        extra_path_dir = ensure_ld_mold_on_path(
            mold_path, (work_root / MOLD_BIN_DIR_NAME) if work_root else None
        )
    elif os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted":
        arch = platform.machine()
        if work_root is not None:
            mold_path, extra_path_dir = install_mold_from_tarball(work_root, arch)
        if not mold_path:
            wa.out(wa.annotation("warning", "pinned mold tarball unavailable; trying apt fallback"))
            mold_path = install_mold_from_apt()
            if mold_path:
                extra_path_dir = ensure_ld_mold_on_path(
                    mold_path, (work_root / MOLD_BIN_DIR_NAME) if work_root else None
                )

    version = verify_mold_binary(mold_path) if mold_path else None
    if not version:
        wa.out(wa.annotation("warning", "mold linker unavailable; falling back to default system linker"))
        return EXIT_OK

    ld_mold_discoverable = bool(shutil.which("ld.mold")) or (
        extra_path_dir is not None and (extra_path_dir / "ld.mold").exists() and bool(args.path_file)
    )
    if not ld_mold_discoverable:
        wa.out(wa.annotation("warning", "mold present but ld.mold is not discoverable on PATH; falling back to default system linker"))
        return EXIT_OK

    if extra_path_dir is not None and args.path_file:
        append_github_path(Path(args.path_file), extra_path_dir)

    new_rustflags = merged_rustflags(os.environ.get("RUSTFLAGS", ""))
    if args.env_file:
        append_github_env(Path(args.env_file), "RUSTFLAGS", new_rustflags)

    wa.out(wa.log_line("setup_mold: enabled %s (RUSTFLAGS=%s)" % (version, new_rustflags)))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
