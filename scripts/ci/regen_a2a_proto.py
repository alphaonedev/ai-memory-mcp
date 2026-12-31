#!/usr/bin/env python3
"""Offline generator for checked-in prost/tonic bindings in crates/ai-memory-a2a-grpc (#10813).

Zero build.rs, zero protoc-bin-vendored: run this script explicitly when
updating the SHA-256-pinned a2a.proto and commit the regenerated .rs file.

Usage:
  python3 -I scripts/ci/regen_a2a_proto.py [--check]
"""
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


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


SIBLING_PROG = "regen_a2a_proto"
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


GEN_PARTS = ("crates", "ai-memory-a2a-grpc", "src", "gen", "lf.a2a.v1.rs")
GEN_REL = "/".join(GEN_PARTS)
HEADER = (
    "// Copyright 2026 AlphaOne LLC\n"
    "// SPDX-License-Identifier: Apache-2.0\n"
    "//\n"
    "// @generated by scripts/ci/regen_a2a_proto.py from SHA-256-pinned\n"
    "// crates/ai-memory-a2a-grpc/proto/a2a.proto (A2A v1.0.1).\n"
    "// Do NOT edit by hand; rerun `python3 -I scripts/ci/regen_a2a_proto.py`.\n\n"
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _verify_manifest(repo_root: Path, sha_file: Path) -> None:
    for raw in sha_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        expected, rel = line.split(None, 1)
        rel = rel.lstrip("*")
        actual = _sha256_file(repo_root / rel)
        if actual != expected:
            wa.err(f"ERROR: SHA-256 mismatch for {rel}: expected {expected}, got {actual}")
            raise SystemExit(1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify checked-in bindings match fresh regen")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    proto_dir = repo_root / "crates/ai-memory-a2a-grpc/proto"
    sha_file = proto_dir / "a2a.proto.sha256"
    gen_file = repo_root / GEN_REL

    if shutil.which("protoc") is None:
        wa.err("ERROR: protoc not found in PATH (install protobuf-compiler to regenerate)")
        return 1

    _verify_manifest(repo_root, sha_file)

    scratch_root = Path(os.environ.get("AI_MEMORY_SCRATCH_DIR") or str(repo_root / ".local-runs"))
    scratch_root.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="a2a-proto-regen.", dir=scratch_root) as work_str:
        work = Path(work_str)
        (work / "src").mkdir()
        (work / "out").mkdir()
        (work / "Cargo.toml").write_text(
            '[package]\nname = "a2a-proto-codegen-scratch"\nversion = "0.0.0"\n'
            'edition = "2024"\npublish = false\n\n[dependencies]\ntonic-prost-build = "=0.14.11"\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(
            'fn main() {\n'
            '    let out_dir = std::env::var("A2A_OUT_DIR").expect("A2A_OUT_DIR");\n'
            '    let proto_dir = std::env::var("A2A_PROTO_DIR").expect("A2A_PROTO_DIR");\n'
            '    let proto_file = format!("{proto_dir}/a2a.proto");\n'
            '    tonic_prost_build::configure()\n'
            '        .build_server(true)\n'
            '        .build_client(true)\n'
            '        .out_dir(out_dir)\n'
            '        .compile_protos(&[proto_file], &[proto_dir])\n'
            '        .expect("compile a2a.proto");\n'
            '}\n',
            encoding="utf-8",
        )
        env = {**os.environ, "A2A_OUT_DIR": str(work / "out"), "A2A_PROTO_DIR": str(proto_dir)}
        proc = subprocess.run(
            ["cargo", "run", "--quiet", "--manifest-path", str(work / "Cargo.toml")],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            if proc.stderr:
                wa.err(proc.stderr, end="")
            return proc.returncode

        raw = work / "out/lf.a2a.v1.rs"
        if not raw.is_file() or raw.stat().st_size == 0:
            wa.err(f"ERROR: expected generated file missing or empty: {raw}")
            return 1

        out_rs = work / "lf.a2a.v1.formatted.rs"
        out_rs.write_text(HEADER + raw.read_text(encoding="utf-8"), encoding="utf-8")
        fmt_proc = subprocess.run(
            ["rustfmt", "+1.100.1", "--edition", "2024", str(out_rs)],
            capture_output=True,
            text=True,
            check=False,
        )
        if fmt_proc.returncode != 0:
            if fmt_proc.stderr:
                wa.err(fmt_proc.stderr, end="")
            return fmt_proc.returncode

        formatted = out_rs.read_text(encoding="utf-8")
        if args.check:
            existing = gen_file.read_text(encoding="utf-8")
            if existing != formatted:
                diff = "".join(
                    difflib.unified_diff(
                        existing.splitlines(keepends=True),
                        formatted.splitlines(keepends=True),
                        fromfile=str(gen_file),
                        tofile=str(out_rs),
                    )
                )
                wa.err(diff, end="")
                wa.err(f"ERROR: checked-in {gen_file} drifted from a2a.proto; run scripts/ci/regen_a2a_proto.py")
                return 1
            wa.out("regen_a2a_proto --check: OK (zero drift)")
            return 0

        gen_file.parent.mkdir(parents=True, exist_ok=True)
        gen_file.write_text(formatted, encoding="utf-8")
        new_hash = _sha256_file(gen_file)
        kept = [
            ln for ln in sha_file.read_text(encoding="utf-8").splitlines() if GEN_REL not in ln
        ]
        kept.append(f"{new_hash}  {GEN_REL}")
        sha_file.write_text("\n".join(kept) + "\n", encoding="utf-8")
        wa.out(f"regen_a2a_proto: wrote {gen_file} and updated {sha_file}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
