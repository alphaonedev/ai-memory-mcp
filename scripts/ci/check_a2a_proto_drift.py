#!/usr/bin/env python3
"""CI drift & supply-chain guard for crates/ai-memory-a2a-grpc (CV-A5 Option B).

Verifies:
  1. No symlinks under proto/ or the crate source directory.
  2. Exact 1:1 *.proto file-set equality between proto/ and a2a.proto.sha256.
  3. Vendored *.proto AND generated lf.a2a.v1.rs match a2a.proto.sha256.
  4. Zero build.rs (zero build-time protoc / protoc-bin-vendored).
  5. Zero banned deps in Cargo.toml AND Cargo.lock.
  6. Crate enforces #![forbid(unsafe_code)] and #![deny(clippy::disallowed_methods)].
  7. Checked-in generated bindings exist and cover every RPC in a2a.proto.
  8. If `--check-regen` is passed, verifies zero byte drift against fresh regen.
"""
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys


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


SIBLING_PROG = "check_a2a_proto_drift"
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


CRATE_REL = "crates/ai-memory-a2a-grpc"
GEN_PARTS = ("crates", "ai-memory-a2a-grpc", "src", "gen", "lf.a2a.v1.rs")
GEN_REL = "/".join(GEN_PARTS)
BANNED_CRATE_DEPS = (
    "protoc-bin-vendored",
    "tonic-build",
    "prost-build",
    "a2a-pb",
    "a2a-server-lf",
    "a2a-client-lf",
    "a2a-grpc",
    "native-tls",
    "openssl",
    "reqwest",
    "tls-native-roots",
)
BANNED_LOCK_CRATES = (
    "a2a-pb",
    "a2a-server-lf",
    "a2a-client-lf",
    "a2a-grpc",
    "protoc-bin-vendored",
)
MIN_RPC_COUNT = 8


def _fail(msg: str) -> None:
    wa.err(f"FAIL: check_a2a_proto_drift: {msg}")
    raise SystemExit(1)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_sha256_manifest(sha_file: Path) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw in sha_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            _fail(f"malformed sha256 line in {sha_file}: {line!r}")
        entries.append((parts[0], parts[1].lstrip("*")))
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-regen",
        action="store_true",
        help="Verify zero byte drift against regen_a2a_proto.py --check",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    crate_dir = repo_root / CRATE_REL
    proto_dir = crate_dir / "proto"
    src_dir = crate_dir / "src"
    sha_file = proto_dir / "a2a.proto.sha256"
    gen_file = repo_root / GEN_REL
    cargo_toml = crate_dir / "Cargo.toml"
    cargo_lock = repo_root / "Cargo.lock"
    lib_rs = src_dir / "lib.rs"

    for req_file, label in (
        (proto_dir / "a2a.proto", "a2a.proto"),
        (sha_file, "a2a.proto.sha256"),
        (gen_file, "checked-in bindings"),
        (cargo_lock, "Cargo.lock"),
    ):
        if not req_file.is_file():
            _fail(f"missing {label}: {req_file}")
    if (crate_dir / "build.rs").exists():
        _fail(f"build.rs forbidden in {CRATE_REL} (checked-in bindings only)")

    # 1. Refuse symlinks anywhere under the proto or crate source directories.
    for root in (proto_dir, src_dir):
        for p in sorted(root.rglob("*")):
            if p.is_symlink():
                _fail(f"symlink forbidden: {p}")

    # 2. Exact 1:1 *.proto file-set equality between proto/ and a2a.proto.sha256.
    entries = _parse_sha256_manifest(sha_file)
    disk_protos = sorted(
        p.relative_to(repo_root).as_posix() for p in proto_dir.rglob("*.proto") if p.is_file()
    )
    sha_protos = sorted(rel for _, rel in entries if rel.endswith(".proto"))
    if disk_protos != sha_protos:
        _fail(f"proto file-set mismatch between disk and {sha_file}")

    # 3. Verify SHA-256 of every pinned file including generated lf.a2a.v1.rs.
    if not any(rel == GEN_REL for _, rel in entries):
        _fail(f"missing SHA-256 pin for {GEN_REL} in {sha_file}")
    for expected, rel in entries:
        target = repo_root / rel
        if not target.is_file():
            _fail(f"pinned file missing: {rel}")
        actual = _sha256_file(target)
        if actual != expected:
            _fail(f"SHA-256 mismatch for {rel}: expected {expected}, got {actual}")

    # 4. Security attributes in lib.rs.
    lib_text = lib_rs.read_text(encoding="utf-8")
    if not re.search(r"^#!\[forbid\(unsafe_code\)\]", lib_text, re.MULTILINE):
        _fail(f"missing #![forbid(unsafe_code)] in {lib_rs}")
    if not re.search(r"^#!\[deny\(clippy::disallowed_methods\)\]", lib_text, re.MULTILINE):
        _fail(f"missing #![deny(clippy::disallowed_methods)] in {lib_rs}")

    # 5. Banned deps in crate Cargo.toml.
    toml_text = cargo_toml.read_text(encoding="utf-8")
    for banned in BANNED_CRATE_DEPS:
        if re.search(rf"^[ \t]*{re.escape(banned)}[ \t]*=", toml_text, re.MULTILINE) or f'"{banned}"' in toml_text:
            _fail(f"banned dependency or feature '{banned}' found in {cargo_toml}")

    # 6. Banned deps anywhere in workspace Cargo.lock.
    lock_text = cargo_lock.read_text(encoding="utf-8")
    for banned in BANNED_LOCK_CRATES:
        if re.search(rf'^name = "{re.escape(banned)}"$', lock_text, re.MULTILINE):
            _fail(f"banned crate '{banned}' found in {cargo_lock}")
    in_reqwest = False
    for line in lock_text.splitlines():
        if line == "[[package]]":
            in_reqwest = False
        elif line == 'name = "reqwest"':
            in_reqwest = True
        elif in_reqwest and line.startswith('version = "0.13.'):
            _fail(f"banned reqwest 0.13.x found in {cargo_lock}")

    # 7. Ensure every `rpc <Name>(` declared in a2a.proto appears in generated tonic bindings.
    proto_text = (proto_dir / "a2a.proto").read_text(encoding="utf-8")
    gen_text = gen_file.read_text(encoding="utf-8")
    rpcs = sorted(set(re.findall(r"^[ \t]*rpc[ \t]+([A-Za-z0-9_]+)[ \t]*\(", proto_text, re.MULTILINE)))
    for rpc in rpcs:
        if f"/lf.a2a.v1.A2AService/{rpc}" not in gen_text:
            _fail(f"RPC '{rpc}' from a2a.proto missing in {gen_file}")
    if len(rpcs) < MIN_RPC_COUNT:
        _fail(f"expected >= {MIN_RPC_COUNT} A2AService RPCs, found {len(rpcs)}")

    if args.check_regen:
        proc = subprocess.run(
            [sys.executable, "-I", str(repo_root / "scripts/ci/regen_a2a_proto.py"), "--check"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.stdout:
            wa.out(proc.stdout, end="")
        if proc.stderr:
            wa.err(proc.stderr, end="")
        if proc.returncode != 0:
            _fail("regen_a2a_proto.py --check failed")

    wa.out(
        f"check_a2a_proto_drift: PASS (0 symlinks, 1:1 proto set, sha256 verified incl. gen rs, "
        f"0 banned deps in Cargo.toml/Cargo.lock, 0 build.rs, {len(rpcs)} RPCs matched)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
