#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Phase 3C PR-A7 (#10749): synthetic workspace dual-root + fail-closed tests for all 12 security/QC/ladder walkers.

Covers:
  1. scripts/check-l3-boundary.sh (rg + grep fallback)
  2. scripts/check-mutation-marker.sh
  3. scripts/check-cert-removal-proof.sh
  4. scripts/check-url-sink-redaction.sh
  5. scripts/check-vendor-literals.sh
  6. scripts/check-const-name-literals.sh
  7. scripts/check-comment-quorum-503.py
  8. scripts/check-sqlite-write-txn-immediate.py
  9. scripts/check-foreign-text-to-caller.py
 10. scripts/qc-codegraph-precheck.py
 11. scripts/check-migration-ladder.sh (RULE e)
 12. scripts/evidence/prep.py (fed_ids)

Run:
    /opt/homebrew/bin/python3.12 -I -m unittest -v scripts/ci/tests/test_p3c_a7_security_walkers_workspace.py
"""
import contextlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
SRC_NAME = "src"
CRATES_NAME = "crates"
BASH_32 = "/bin/bash"
BASH_MODERN = "/opt/homebrew/bin/bash" if Path("/opt/homebrew/bin/bash").is_file() else "/bin/bash"
MUTATION_MARKER = "CERT-REMOVAL-PROOF-MUTATION"
L3_BANNED = "epoch" + "_manifest"


def _chmod_best_effort(path: Path, mode: int) -> None:
    try:
        if not path.is_symlink():
            os.chmod(path, mode)
    except OSError:
        # Teardown permission restore ignores vanished or already-unlinked scratch entries.
        pass


def _restore_tree_perms(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(str(root), topdown=True, followlinks=False):
        p = Path(dirpath)
        _chmod_best_effort(p, 0o700)
        for name in dirnames:
            _chmod_best_effort(p / name, 0o700)
        for name in filenames:
            _chmod_best_effort(p / name, 0o600)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class _WorkspaceCase(unittest.TestCase):
    """Disk-backed scratch fixture under .local-runs (never /tmp)."""

    def setUp(self):
        base = REPO_ROOT / ".local-runs"
        base.mkdir(parents=True, exist_ok=True)
        self.scratch = base / f"p3c-a7-test-{os.getpid()}-{id(self)}"
        if self.scratch.exists():
            _restore_tree_perms(self.scratch)
            shutil.rmtree(self.scratch)
        self.scratch.mkdir(parents=True, exist_ok=True)
        self._tmpdir = self.scratch / "tmp"
        self._tmpdir.mkdir(parents=True, exist_ok=True)
        self._case_idx = 0

    def tearDown(self):
        _restore_tree_perms(self.scratch)
        shutil.rmtree(self.scratch, ignore_errors=True)

    def _env(self, extra=None):
        env = os.environ.copy()
        env["TMPDIR"] = str(self._tmpdir)
        if extra:
            env.update(extra)
        return env

    def new_tree(self, label: str = "case") -> Path:
        self._case_idx += 1
        d = self.scratch / f"{label}_{self._case_idx}"
        d.mkdir(parents=True, exist_ok=True)
        _write(d / SRC_NAME / "lib.rs", "pub fn ok_root() -> usize { 1 }\n")
        return d

    def _assert_all_fail_closed_shapes(self, runner, expected_rc=None):
        """Exercise every mandatory fail-closed filesystem shape on a walker runner(tree_path) -> CompletedProcess."""
        # 1. crates is a symlink to a valid dir
        t = self.new_tree("fc_crates_sym")
        ext = self.scratch / f"ext_{self._case_idx}"
        _write(ext / "alpha" / SRC_NAME / "lib.rs", "pub fn ok() {}\n")
        os.symlink(str(ext), str(t / CRATES_NAME))
        r = runner(t)
        self._check_fail(r, "crates symlink", expected_rc)

        # 2. crates is a broken symlink
        t = self.new_tree("fc_crates_broken_sym")
        os.symlink(str(t / "does_not_exist"), str(t / CRATES_NAME))
        r = runner(t)
        self._check_fail(r, "crates broken symlink", expected_rc)

        # 3. crates is a regular file (non-dir)
        t = self.new_tree("fc_crates_file")
        _write(t / CRATES_NAME, "not a directory\n")
        r = runner(t)
        self._check_fail(r, "crates regular file", expected_rc)

        # 4. crates/.sym is a symlink to a valid dir
        t = self.new_tree("fc_member_sym")
        (t / CRATES_NAME).mkdir(parents=True, exist_ok=True)
        os.symlink(str(ext / "alpha"), str(t / CRATES_NAME / ".sym"))
        r = runner(t)
        self._check_fail(r, "crates/.sym symlink", expected_rc)

        # 5. crates/.sym is a broken symlink
        t = self.new_tree("fc_member_broken_sym")
        (t / CRATES_NAME).mkdir(parents=True, exist_ok=True)
        os.symlink(str(t / "missing_target"), str(t / CRATES_NAME / ".sym"))
        r = runner(t)
        self._check_fail(r, "crates/.sym broken symlink", expected_rc)

        # 6. crates/alpha/src is a symlink
        t = self.new_tree("fc_crate_src_sym")
        (t / CRATES_NAME / "alpha").mkdir(parents=True, exist_ok=True)
        os.symlink(str(ext / "alpha" / SRC_NAME), str(t / CRATES_NAME / "alpha" / SRC_NAME))
        r = runner(t)
        self._check_fail(r, "crates/alpha/src symlink", expected_rc)

        # 7. crates/alpha/src is a regular file
        t = self.new_tree("fc_crate_src_file")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME, "not a dir\n")
        r = runner(t)
        self._check_fail(r, "crates/alpha/src regular file", expected_rc)

        # 8. chmod 000 directory inside crates/alpha/src
        t = self.new_tree("fc_chmod_000_dir")
        locked = t / CRATES_NAME / "alpha" / SRC_NAME / "locked_000"
        _write(locked / "a.rs", "pub fn x() {}\n")
        os.chmod(locked, 0o000)
        try:
            r = runner(t)
        finally:
            os.chmod(locked, 0o700)
        self._check_fail(r, "chmod 000 dir", expected_rc)

        # 9. chmod 000 file inside crates/alpha/src
        t = self.new_tree("fc_chmod_000_file")
        f000 = _write(t / CRATES_NAME / "alpha" / SRC_NAME / "unreadable.rs", "pub fn x() {}\n")
        os.chmod(f000, 0o000)
        try:
            r = runner(t)
        finally:
            os.chmod(f000, 0o600)
        self._check_fail(r, "chmod 000 file", expected_rc)

        # 10. chmod 444 EMPTY directory inside crates/alpha/src (readable, non-searchable)
        t = self.new_tree("fc_chmod_444_empty_dir")
        d444_empty = t / CRATES_NAME / "alpha" / SRC_NAME / "empty_444"
        d444_empty.mkdir(parents=True, exist_ok=True)
        os.chmod(d444_empty, 0o400)
        try:
            r = runner(t)
        finally:
            os.chmod(d444_empty, 0o700)
        self._check_fail(r, "chmod 444 empty dir", expected_rc)

        # 11. chmod 444 NON-EMPTY directory inside crates/alpha/src (readable, non-searchable)
        t = self.new_tree("fc_chmod_444_nonempty_dir")
        d444_full = t / CRATES_NAME / "alpha" / SRC_NAME / "full_444"
        _write(d444_full / "inside.rs", "pub fn x() {}\n")
        os.chmod(d444_full, 0o400)
        try:
            r = runner(t)
        finally:
            os.chmod(d444_full, 0o700)
        self._check_fail(r, "chmod 444 non-empty dir", expected_rc)

        # 12. Non-regular file (FIFO) inside crates/alpha/src must fail closed without hanging
        t = self.new_tree("fc_fifo")
        fifo_dir = t / CRATES_NAME / "alpha" / SRC_NAME
        fifo_dir.mkdir(parents=True, exist_ok=True)
        fifo_path = fifo_dir / "pipe.rs"
        os.mkfifo(str(fifo_path))
        r = runner(t)
        self._check_fail(r, "FIFO non-regular file", expected_rc)

    def _check_fail(self, proc: subprocess.CompletedProcess, label: str, expected_rc):
        diag = f"{label}: rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
        if expected_rc is not None:
            self.assertEqual(proc.returncode, expected_rc, diag)
        else:
            self.assertNotEqual(proc.returncode, 0, diag)


class Test01L3Boundary(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-l3-boundary.sh")

    def _run(self, tree: Path, no_rg: bool = False):
        extra = {"L3_BOUNDARY_NO_RG": "1"} if no_rg else None
        return subprocess.run(
            [BASH_32, self.SCRIPT, "--root", str(tree)],
            capture_output=True, text=True, env=self._env(extra), check=False,
        )

    def test_clean_and_positive_both_modes(self):
        for no_rg in (False, True):
            t = self.new_tree("l3_clean")
            _write(t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", "pub fn clean() {}\n")
            self.assertEqual(self._run(t, no_rg).returncode, 0)

            _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", f"// {L3_BANNED}\n")
            r = self._run(t, no_rg)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

            _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", f"// {L3_BANNED}\n")
            r = self._run(t, no_rg)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(lambda t: self._run(t, False), expected_rc=2)
        self._assert_all_fail_closed_shapes(lambda t: self._run(t, True), expected_rc=2)

    def test_strict_cli_args(self):
        for bad_args in (["--root"], ["--root", str(self.scratch / "missing_dir")], ["--bogus"]):
            r = subprocess.run(
                [BASH_32, self.SCRIPT, *bad_args],
                capture_output=True, text=True, env=self._env(), check=False,
            )
            self.assertEqual(r.returncode, 2, f"{bad_args}: {r.stdout + r.stderr}")


class Test02MutationMarker(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-mutation-marker.sh")

    def _run(self, tree: Path):
        return subprocess.run(
            [BASH_32, self.SCRIPT, "--root", str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("mut")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", "pub fn ok() {}\n")
        self.assertEqual(self._run(t).returncode, 0)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "m.rs", f"// {MUTATION_MARKER}\n")
        self.assertEqual(self._run(t).returncode, 1)
        (t / CRATES_NAME / "alpha" / SRC_NAME / "m.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "m.rs", f"// {MUTATION_MARKER}\n")
        self.assertEqual(self._run(t).returncode, 1)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)
        # Sec M2: empty chmod 444 dir and broken symlink in tests/ must fail closed (rc=2)
        t = self.new_tree("mut_tests_444")
        d444 = t / "tests" / "empty_444"
        d444.mkdir(parents=True, exist_ok=True)
        os.chmod(d444, 0o400)
        try:
            self.assertEqual(self._run(t).returncode, 2)
        finally:
            os.chmod(d444, 0o700)
        t2 = self.new_tree("mut_tests_sym")
        (t2 / "tests").mkdir(parents=True, exist_ok=True)
        os.symlink(str(t2 / "nope"), str(t2 / "tests" / "broken.rs"))
        self.assertEqual(self._run(t2).returncode, 2)
        for bad_args in (["--root"], ["--root", str(self.scratch / "missing_dir")], ["--bogus"]):
            r = subprocess.run(
                [BASH_32, self.SCRIPT, *bad_args],
                capture_output=True, text=True, env=self._env(), check=False,
            )
            self.assertEqual(r.returncode, 2, f"{bad_args}: {r.stdout + r.stderr}")


class Test03CertRemovalProof(_WorkspaceCase):
    def _init_repo(self, tree: Path) -> Path:
        dst = tree / "scripts" / "check-cert-removal-proof.sh"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SCRIPTS_DIR / "check-cert-removal-proof.sh", dst)
        env = self._env({
            "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "t@example.com",
        })
        subprocess.run(["git", "-C", str(tree), "init", "-q"], check=True, capture_output=True, env=env)
        subprocess.run(["git", "-C", str(tree), "add", SRC_NAME, "scripts"], check=True, capture_output=True, env=env)
        subprocess.run(["git", "-C", str(tree), "commit", "-qm", "init"], check=True, capture_output=True, env=env)
        return dst

    def _run_list(self, tree: Path):
        script = tree / "scripts" / "check-cert-removal-proof.sh"
        if not script.exists():
            self._init_repo(tree)
        return subprocess.run(
            [BASH_32, str(script), "--list"],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("cert_rm")
        self._init_repo(t)
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "x.rs", "pub fn ok() {}\n")
        r = self._run_list(t)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "x.rs", f"pub fn bad() {{ // {MUTATION_MARKER}\n}}\n")
        r = self._run_list(t)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/x.rs", r.stderr)

        (t / CRATES_NAME / "alpha" / SRC_NAME / "x.rs").unlink()
        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "x.rs", f"// {MUTATION_MARKER}\n")
        r = self._run_list(t)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("crates/.hidden/src/x.rs", r.stderr)
        (t / CRATES_NAME / ".hidden" / SRC_NAME / "x.rs").unlink()

        # Sec H2: root .gitignore and nested crate .gitignore must NOT hide planted mutation markers
        _write(t / ".gitignore", "credentials*\n")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "credentials_auth.rs", f"// {MUTATION_MARKER}\n")
        r = self._run_list(t)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/credentials_auth.rs", r.stderr)
        (t / CRATES_NAME / "alpha" / SRC_NAME / "credentials_auth.rs").unlink()
        (t / ".gitignore").unlink()

        _write(t / CRATES_NAME / "alpha" / ".gitignore", "*\n")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "evil.rs", f"// {MUTATION_MARKER}\n")
        r = self._run_list(t)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/evil.rs", r.stderr)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run_list, expected_rc=4)
        # Sec M2: empty chmod 444 dir and broken symlink in tests/ must fail closed (rc=4)
        t = self.new_tree("cert_tests_444")
        d444 = t / "tests" / "empty_444"
        d444.mkdir(parents=True, exist_ok=True)
        os.chmod(d444, 0o400)
        try:
            self.assertEqual(self._run_list(t).returncode, 4)
        finally:
            os.chmod(d444, 0o700)
        t2 = self.new_tree("cert_tests_sym")
        (t2 / "tests").mkdir(parents=True, exist_ok=True)
        os.symlink(str(t2 / "nope"), str(t2 / "tests" / "broken.rs"))
        self.assertEqual(self._run_list(t2).returncode, 4)


class Test04UrlSinkRedaction(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-url-sink-redaction.sh")

    def _run(self, tree: Path):
        allow = tree / "empty-allow.txt"
        if not allow.exists():
            allow.write_text("# empty\n", encoding="utf-8")
        return subprocess.run(
            [BASH_32, self.SCRIPT, "--root", str(tree), "--allowlist", str(allow)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("url_sink")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "ok.rs", "fn f() { tracing::info!(\"ok\"); }\n")
        self.assertEqual(self._run(t).returncode, 0)

        leak = 'fn cycle(peer_url: &str) {\n    tracing::warn!("peer {peer_url} failed");\n}\n'
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", leak)
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/bad.rs:2", r.stdout)
        (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", leak)
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/.hidden/src/bad.rs:2", r.stdout)
        (t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs").unlink()

        # A crate named `tests` must still have its src scanned.
        _write(t / CRATES_NAME / "tests" / SRC_NAME / "prod.rs", leak)
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/tests/src/prod.rs:2", r.stdout)
        (t / CRATES_NAME / "tests" / SRC_NAME / "prod.rs").unlink()

        # Sec M1: colon in crate path must not truncate or drop findings
        _write(t / CRATES_NAME / "a:b" / SRC_NAME / "prod.rs", leak)
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/a:b/src/prod.rs:2", r.stdout)

        # Sec M1: '#' in --root path must not break prefix stripping
        t_hash = self.new_tree("dir#hash")
        _write(t_hash / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", leak)
        r = self._run(t_hash)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/bad.rs:2", r.stdout)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)


class Test05VendorLiterals(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-vendor-literals.sh")

    def _run(self, tree: Path):
        return subprocess.run(
            [BASH_32, self.SCRIPT, "--root", str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("vendor")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "ok.rs", "pub const X: usize = 1;\n")
        self.assertEqual(self._run(t).returncode, 0)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", 'pub const V: &str = "anthropic";\n')
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/bad.rs", r.stderr)
        (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", "pub fn f() { let _ = Duration::from_secs(3600); }\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/.hidden/src/bad.rs", r.stderr)
        (t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs").unlink()

        # Sec H1: crates/tests/src/prod.rs MUST be scanned (not skipped by */tests/*.rs)
        _write(t / CRATES_NAME / "tests" / SRC_NAME / "prod.rs", 'pub const V: &str = "anthropic";\n')
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/tests/src/prod.rs", r.stderr)

        # Sec H1: --root path containing /tests/ MUST still scan root source file
        t_under_tests = self.scratch / "tests" / "repo"
        _write(t_under_tests / SRC_NAME / "lib.rs", 'pub const V: &str = "anthropic";\n')
        r = self._run(t_under_tests)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)
        for bad_args in (["--root"], ["--root", str(self.scratch / "missing_dir")], ["--bogus"]):
            r = subprocess.run(
                [BASH_32, self.SCRIPT, *bad_args],
                capture_output=True, text=True, env=self._env(), check=False,
            )
            self.assertEqual(r.returncode, 2, f"{bad_args}: {r.stdout + r.stderr}")


class Test06ConstNameLiterals(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-const-name-literals.sh")

    def _run(self, tree: Path):
        return subprocess.run(
            [BASH_32, self.SCRIPT, "--root", str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("const_name")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "ok.rs", "pub const DEFAULT_TIMEOUT_MS: u64 = 8_000;\n")
        self.assertEqual(self._run(t).returncode, 0)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", "pub const TIMEOUT_8000_MS: u64 = 8_000;\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", "pub const BATCH_64: usize = 64;\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        (t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / "alpha" / "tests" / "t.rs", "const CHUNK_500: usize = 500;\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)
        for bad_args in (["--root"], ["--root", str(self.scratch / "missing_dir")], ["--bogus"]):
            r = subprocess.run(
                [BASH_32, self.SCRIPT, *bad_args],
                capture_output=True, text=True, env=self._env(), check=False,
            )
            self.assertEqual(r.returncode, 2, f"{bad_args}: {r.stdout + r.stderr}")


class Test07CommentQuorum503(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-comment-quorum-503.py")

    def _run(self, tree: Path):
        return subprocess.run(
            [sys.executable, "-I", self.SCRIPT, "--root", str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("quorum503")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "ok.rs", "// quorum miss returns 202\nfn ok() {}\n")
        self.assertEqual(self._run(t).returncode, 0)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", "// quorum miss returns 503\nfn bad() {}\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/bad.rs:1", r.stdout)

        # Allowlist pin works for crates/*/src path
        _write(t / "scripts/qc-allowlists/comment-quorum-503-allow.txt", "crates/alpha/src/bad.rs:1\n")
        self.assertEqual(self._run(t).returncode, 0)
        (t / "scripts/qc-allowlists/comment-quorum-503-allow.txt").unlink()
        (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", "// quorum miss answers 503\nfn h() {}\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/.hidden/src/bad.rs:1", r.stdout)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)


class Test08SqliteWriteTxnImmediate(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-sqlite-write-txn-immediate.py")

    def _run(self, tree: Path):
        return subprocess.run(
            [sys.executable, "-I", self.SCRIPT, "--root", str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_load_tree_and_evaluate_workspace(self):
        mod = _load_module("sqlite_txn_gate_a7", SCRIPTS_DIR / "check-sqlite-write-txn-immediate.py")
        t = self.new_tree("sqlite_txn")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "ok.rs", "fn f(c: &Connection) { let _ = WriteTxn::begin(c); }\n")
        # External cfg(test) module under crates/alpha/src must be skipped cleanly
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "foo.rs", "#[cfg(test)]\nmod bar;\npub fn p() {}\n")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "foo" / "bar.rs", "fn t(c: &Connection) { c.unchecked_transaction(); }\n")
        bad, stale, _ = mod.evaluate(mod.load_tree(t), {})
        self.assertEqual(bad, [])
        self.assertEqual(stale, [])

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", "fn bad(c: &Connection) { let _ = c.unchecked_transaction(); }\n")
        bad, _, _ = mod.evaluate(mod.load_tree(t), {})
        self.assertEqual([h[0] for h in bad], ["crates/alpha/src/bad.rs"])
        (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", "fn bad(c: &Connection) { let _ = c.transaction(); }\n")
        bad, _, _ = mod.evaluate(mod.load_tree(t), {})
        self.assertEqual([h[0] for h in bad], ["crates/.hidden/src/bad.rs"])
        (t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs").unlink()

        # Sec M5: a crate whose name contains 'postgres' must still have R3/R6/R7 enforced
        _write(
            t / CRATES_NAME / "ai-memory-postgres-bridge" / SRC_NAME / "sqlite_cache.rs",
            'fn bad_sql(c: &Connection) {\n'
            '    c.execute_batch("BEGIN").unwrap();\n'
            '    c.execute_batch("SAVEPOINT sp").unwrap();\n'
            '    c.execute_batch("PRAGMA query_only = OFF").unwrap();\n'
            '}\n',
        )
        bad, _, _ = mod.evaluate(mod.load_tree(t), {})
        rules = {h[3] for h in bad if h[0] == "crates/ai-memory-postgres-bridge/src/sqlite_cache.rs"}
        self.assertEqual(rules, {"R3", "R6", "R7"}, bad)

    def test_fail_closed_cli_exit_2(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)


class Test09ForeignTextToCaller(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-foreign-text-to-caller.py")

    def _run(self, tree: Path):
        return subprocess.run(
            [sys.executable, "-I", self.SCRIPT, str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_workspace_classifiers_and_detection(self):
        t = self.new_tree("foreign_text")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", """
fn router() {
    Router::new().route("/x", post(handlers::coord::ws_send))
}
""")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "validate.rs", """
pub fn check_ns(ns: &str) -> Result<(), String> {
    Err(format!("bad namespace: {ns}"))
}
""")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "cli" / "report.rs", """
pub fn show(e: rusqlite::Error) {
    println!("{}", e.to_string());
}
""")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "handlers" / "coord.rs", """
pub async fn ws_send(conn: &rusqlite::Connection) -> Response {
    if let Err(v) = validate::check_ns("x") {
        return err_response(v);
    }
    match conn.execute("INSERT INTO t VALUES (1)", []) {
        Ok(_) => (StatusCode::OK, "ok").into_response(),
        Err(e) => err_response(e.to_string()),
    }
}
""")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/handlers/coord.rs:ws_send:http-body:db", r.stdout)
        self.assertNotIn("cli/report.rs", r.stdout)

        # Clean tree passes
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "handlers" / "coord.rs", """
pub async fn ws_send() -> Response {
    (StatusCode::OK, "ok").into_response()
}
""")
        r = self._run(t)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        # Dot-prefixed crate + crate named `tests` must both be scanned
        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "errors.rs", """
impl From<rusqlite::Error> for MemoryError {
    fn from(e: rusqlite::Error) -> Self {
        Self::DatabaseError(e.to_string())
    }
}
""")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/.hidden/src/errors.rs:from:memory-error:db", r.stdout)
        (t / CRATES_NAME / ".hidden" / SRC_NAME / "errors.rs").unlink()

        _write(t / CRATES_NAME / "tests" / SRC_NAME / "errors.rs", """
impl From<rusqlite::Error> for MemoryError {
    fn from(e: rusqlite::Error) -> Self {
        Self::DatabaseError(e.to_string())
    }
}
""")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/tests/src/errors.rs:from:memory-error:db", r.stdout)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)


class Test10QcCodegraphPrecheck(_WorkspaceCase):
    def _prepare_fixture(self, tree: Path) -> Path:
        dst_scripts = tree / "scripts"
        if not dst_scripts.exists():
            shutil.copytree(SCRIPTS_DIR, dst_scripts, ignore=shutil.ignore_patterns("__pycache__"))
            allow = dst_scripts / "qc-codegraph-allowlists"
            for name in ("caller-context-literals.txt", "for-admin-bypass.txt"):
                (allow / name).write_text("# empty\n", encoding="utf-8")
        return dst_scripts / "qc-codegraph-precheck.py"

    def _run(self, tree: Path):
        gate = self._prepare_fixture(tree)
        return subprocess.run(
            [sys.executable, "-I", str(gate)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_clean_and_positive(self):
        t = self.new_tree("c8_precheck")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "ok.rs", "pub fn ok() {}\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs", 'pub fn f() { let _ = CallerContext::for_agent("ws-probe"); }\n')
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/src/bad.rs:ws-probe", r.stderr)
        (t / CRATES_NAME / "alpha" / SRC_NAME / "bad.rs").unlink()

        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "bad.rs", "pub fn f() { let _ = CallerContext::for_admin_checked(c, true); }\n")
        r = self._run(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/.hidden/src/bad.rs", r.stderr)

    def test_fail_closed(self):
        self._assert_all_fail_closed_shapes(self._run, expected_rc=2)


class Test11MigrationLadder(_WorkspaceCase):
    SCRIPT = str(SCRIPTS_DIR / "check-migration-ladder.sh")

    def _all_sql_refs(self) -> str:
        pat = re.compile(r"migrations/(?:sqlite|postgres)/[0-9]{4}_[A-Za-z0-9_]+\.sql")
        refs = set()
        for root_dir in (REPO_ROOT / SRC_NAME, REPO_ROOT / CRATES_NAME):
            if root_dir.is_dir():
                for p in root_dir.rglob("*.rs"):
                    refs.update(pat.findall(p.read_text(encoding="utf-8", errors="replace")))
        return "\n".join(f"// {ref}" for ref in sorted(refs)) + "\n"

    def _run(self, tree: Path):
        return subprocess.run(
            [BASH_MODERN, self.SCRIPT],
            capture_output=True, text=True,
            env=self._env({
                "LADDER_SRC_DIR": str(tree / SRC_NAME),
                "LADDER_CRATES_DIR": str(tree / CRATES_NAME),
            }),
            check=False,
        )

    def test_refs_only_in_crate_src_satisfy_rule_e(self):
        all_refs = self._all_sql_refs()
        # Empty root src + refs ONLY in crates/ai-memory-storage/src/migrations.rs -> PASS!
        t = self.new_tree("ladder_ok")
        _write(t / CRATES_NAME / "ai-memory-storage" / SRC_NAME / "migrations.rs", all_refs)
        r = self._run(t)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        # Empty root src + refs ONLY in crates/.hidden/src/migrations.rs -> PASS!
        t2 = self.new_tree("ladder_hidden")
        _write(t2 / CRATES_NAME / ".hidden" / SRC_NAME / "migrations.rs", all_refs)
        r2 = self._run(t2)
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

        # Removing the crate reference causes RULE (e) ORPHAN failure!
        (t2 / CRATES_NAME / ".hidden" / SRC_NAME / "migrations.rs").write_text("pub fn empty() {}\n", encoding="utf-8")
        r3 = self._run(t2)
        self.assertNotEqual(r3.returncode, 0, r3.stdout + r3.stderr)
        self.assertIn("RULE (e) ORPHAN", r3.stderr)

    def test_fail_closed(self):
        all_refs = self._all_sql_refs()

        def run_with_refs(tree: Path):
            # Keep root src valid with all refs so only the fail-closed crates shape causes failure.
            _write(tree / SRC_NAME / "all_refs.rs", all_refs)
            return self._run(tree)

        self._assert_all_fail_closed_shapes(run_with_refs, expected_rc=None)

        # Sec M3: 256 violations under crates/ must NOT wrap modulo-256 to exit 0
        t256 = self.new_tree("ladder_256")
        _write(t256 / SRC_NAME / "all_refs.rs", all_refs)
        (t256 / CRATES_NAME).mkdir(parents=True, exist_ok=True)
        for idx in range(256):
            _write(t256 / CRATES_NAME / f"bad_{idx:03d}", "non-dir entry\n")
        r256 = self._run(t256)
        self.assertEqual(r256.returncode, 1, r256.stdout + r256.stderr)


class Test12EvidencePrep(_WorkspaceCase):
    def setUp(self):
        super().setUp()
        self.prep = _load_module("evidence_prep_a7", SCRIPTS_DIR / "evidence" / "prep.py")

    def _git_env(self):
        return self._env({
            "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "t@example.com",
        })

    def _make_git_repo(self, label: str, files: dict, symlinks=None) -> Path:
        repo = self.scratch / f"git_{label}_{self._case_idx}"
        self._case_idx += 1
        repo.mkdir(parents=True, exist_ok=True)
        env = self._git_env()
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, capture_output=True, env=env)
        for rel, content in files.items():
            _write(repo / rel, content)
        for link_rel, target in (symlinks or []):
            lp = repo / link_rel
            lp.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, str(lp))
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, env=env)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True, capture_output=True, env=env)
        return repo

    def test_discovers_fed_ids_in_crates_and_hidden_crates(self):
        # Single-crate repo without crates/ still works
        r1 = self._make_git_repo("root_only", {
            os.path.join(SRC_NAME, "lib.rs"): 'pub const A: &str = "AI_MEMORY_FED_ROOT";\n',
        })
        self.assertEqual(self.prep.fed_ids(r1, "HEAD"), {"AI_MEMORY_FED_ROOT"})

        # Dual-root repo with crates/ai-memory-fed/src and crates/.hidden/src (and excludes crates/*/tests)
        r2 = self._make_git_repo("dual_root", {
            os.path.join(SRC_NAME, "lib.rs"): 'pub const A: &str = "AI_MEMORY_FED_ROOT";\n',
            os.path.join(CRATES_NAME, "ai-memory-fed", SRC_NAME, "config.rs"): 'pub const B: &str = "AI_MEMORY_FED_CRATE";\n',
            os.path.join(CRATES_NAME, ".hidden", SRC_NAME, "lib.rs"): 'pub const C: &str = "AI_MEMORY_FED_HIDDEN";\n',
            os.path.join(CRATES_NAME, "ai-memory-fed", "tests", "t.rs"): 'pub const D: &str = "AI_MEMORY_FED_TEST_ONLY";\n',
        })
        self.assertEqual(
            self.prep.fed_ids(r2, "HEAD"),
            {"AI_MEMORY_FED_ROOT", "AI_MEMORY_FED_CRATE", "AI_MEMORY_FED_HIDDEN"},
        )

        # Workspace-only repo without root src
        r3 = self._make_git_repo("ws_only", {
            os.path.join(CRATES_NAME, "ai-memory-fed", SRC_NAME, "config.rs"): 'pub const B: &str = "AI_MEMORY_FED_ONLY_WS";\n',
        })
        self.assertEqual(self.prep.fed_ids(r3, "HEAD"), {"AI_MEMORY_FED_ONLY_WS"})

    def test_fail_closed_on_symlink_or_blob_crates_in_commit(self):
        cases = [
            ("crates_symlink", {os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n"}, [(CRATES_NAME, SRC_NAME)]),
            ("crates_blob", {os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n", CRATES_NAME: "file\n"}, []),
            ("member_symlink", {os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n"}, [(os.path.join(CRATES_NAME, ".sym"), "missing")]),
            ("crate_src_symlink", {os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n"}, [(os.path.join(CRATES_NAME, "alpha", SRC_NAME), "missing")]),
            ("crate_src_blob", {
                os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n",
                os.path.join(CRATES_NAME, "alpha", SRC_NAME): "not a dir\n",
            }, []),
            ("nested_symlink", {
                os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n",
                os.path.join(CRATES_NAME, "alpha", SRC_NAME, "lib.rs"): "fn a() {}\n",
            }, [(os.path.join(CRATES_NAME, "alpha", SRC_NAME, "link.rs"), "lib.rs")]),
            # Sec H3: committed symlink inside root source dir must also fail closed
            ("root_src_nested_symlink", {
                os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n",
            }, [(os.path.join(SRC_NAME, "link.rs"), "lib.rs")]),
        ]
        for label, files, symlinks in cases:
            repo = self._make_git_repo(label, files, symlinks=symlinks)
            with self.subTest(case=label):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                    self.prep.fed_ids(repo, "HEAD")
                self.assertEqual(cm.exception.code, 3)

        # Sec H3 / Code M1: committed 160000 gitlink submodule inside crates/alpha/src or root source dir must fail closed
        env = self._git_env()
        sub_repo = self._make_git_repo("sub_target", {"README.md": "sub\n"})
        sub_sha = subprocess.run(
            ["git", "-C", str(sub_repo), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True, env=env,
        ).stdout.strip()
        for label, gitlink_path in (
            ("gitlink_in_crate_src", os.path.join(CRATES_NAME, "alpha", SRC_NAME, "sub")),
            ("gitlink_in_root_src", os.path.join(SRC_NAME, "sub")),
        ):
            repo = self._make_git_repo(label, {os.path.join(SRC_NAME, "lib.rs"): "fn a() {}\n"})
            subprocess.run(
                ["git", "-C", str(repo), "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},{gitlink_path}"],
                check=True, capture_output=True, env=env,
            )
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "add gitlink"], check=True, capture_output=True, env=env)
            with self.subTest(case=label):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                    self.prep.fed_ids(repo, "HEAD")
                self.assertEqual(cm.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
