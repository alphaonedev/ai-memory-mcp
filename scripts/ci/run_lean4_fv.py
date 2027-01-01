#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Install SHA-256 pinned Elan v4.5.0 / Lean 4.37.1 and verify all 65 Lean proofs,
compiled AxiomAudit, and 595 differential oracle rows (#10874 / #10882).

Stdlib only; never writes to /tmp (uses RUNNER_TEMP or worktree .local-runs/tmp).
"""

from __future__ import annotations

import difflib
import hashlib
import os
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ELAN_URL = (
    "https://github.com/leanprover/elan/releases/download/v4.5.0/"
    "elan-x86_64-unknown-linux-gnu.tar.gz"
)
ELAN_SHA256 = "797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4"


def run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        check=False,
        text=True,
        capture_output=True,
    )
    if res.stdout:
        sys.stdout.write(res.stdout)
    if res.stderr:
        sys.stderr.write(res.stderr)
    if res.returncode != 0:
        raise SystemExit(f"command failed ({res.returncode}): {' '.join(cmd)}")
    return res.stdout


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    scratch_root = Path(
        os.environ.get("RUNNER_TEMP") or str(repo_root / ".local-runs" / "tmp")
    )
    elan_home = scratch_root / "elan"
    elan_dl = scratch_root / "elan-dl"
    elan_home.mkdir(parents=True, exist_ok=True)
    elan_dl.mkdir(parents=True, exist_ok=True)

    tarball = elan_dl / "elan.tar.gz"
    print(f"Downloading pinned Elan v4.5.0 -> {tarball}")
    urllib.request.urlretrieve(ELAN_URL, tarball)

    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != ELAN_SHA256:
        raise SystemExit(f"Elan SHA-256 mismatch: got {digest}, expected {ELAN_SHA256}")
    print(f"elan.tar.gz: OK ({digest})")

    with tarfile.open(tarball, "r:gz") as tf:
        tf.extractall(elan_dl, filter="data")

    env = dict(os.environ)
    env["ELAN_HOME"] = str(elan_home)
    env["PATH"] = f"{elan_home / 'bin'}{os.pathsep}{env.get('PATH', '')}"

    run(
        [str(elan_dl / "elan-init"), "-y", "--no-modify-path", "--default-toolchain", "none"],
        env=env,
    )

    lean_dir = repo_root / "proofs" / "lean"
    run(["lake", "build"], cwd=lean_dir, env=env)
    run([str(lean_dir / ".lake" / "build" / "bin" / "axiom_audit")], cwd=lean_dir, env=env)

    for binary, csv_name in (
        ("diff_check", "diff_oracle.csv"),
        ("ecosystem_diff_check", "ecosystem_diff_oracle.csv"),
    ):
        proc = subprocess.run(
            [str(lean_dir / ".lake" / "build" / "bin" / binary)],
            cwd=str(lean_dir),
            env=env,
            check=True,
            text=True,
            capture_output=True,
        )
        expected = (lean_dir / csv_name).read_text(encoding="utf-8")
        if proc.stdout != expected:
            diff = "".join(
                difflib.unified_diff(
                    expected.splitlines(keepends=True),
                    proc.stdout.splitlines(keepends=True),
                    fromfile=csv_name,
                    tofile=f"{binary}:stdout",
                )
            )
            sys.stderr.write(diff)
            raise SystemExit(f"Differential oracle drift detected in {csv_name}")
        rows = len(proc.stdout.splitlines())
        print(f"Differential oracle {csv_name}: EXACT MATCH ({rows} rows)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
