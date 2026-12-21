#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Phase 3C PR-A8 (#10749): synthetic workspace dual-root + fail-closed tests for all 9 harness scripts & workflows.

Covers:
  1. scripts/check-test-env-mutation.py
  2. scripts/ci/partition_test_binaries.py
  3. scripts/check-test-keydir-mode.py
  4. .github/workflows/batman-mode-acceptance.yml
  5. .github/workflows/release-shape.yml (+ scripts/check_release_features.py)
  6. .github/workflows/mobile-runtime.yml
  7. .github/workflows/session-boot-lifetime.yml
  8. scripts/ci/red_cause_summary.py
  9. scripts/ci/check_test_env_lock_harness.py

Run:
    /opt/homebrew/bin/python3.12 -I -m unittest -v scripts/ci/tests/test_p3c_a8_harness_and_workflows_workspace.py
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
SRC_NAME = "src"
TESTS_NAME = "tests"
CRATES_NAME = "crates"

KEYDIR_VIOLATION = (
    '#[test]\n'
    'fn bad_keydir() {\n'
    '    let keys = tmp.path().join("keys");\n'
    '    std::fs::create_dir(&keys).unwrap();\n'
    '    cmd.env("AI_MEMORY_KEY_DIR", &keys);\n'
    '}\n'
)
KEYDIR_CLEAN = (
    '#[test]\n'
    'fn ok_keydir() {\n'
    '    let keys = mkdir_0700(&tmp.path().join("keys"));\n'
    '    cmd.env("AI_MEMORY_KEY_DIR", &keys);\n'
    '}\n'
)
ENV_MUTATION_RACE = (
    '#[test]\n'
    'fn writer() {\n'
    '    let _g = ENV_LOCK.lock().unwrap();\n'
    '    unsafe { std::env::set_var("ALPHA_TEST_VAR", "1"); }\n'
    '}\n'
    '#[test]\n'
    'fn racing_reader() {\n'
    '    let _v = std::env::var("ALPHA_TEST_VAR");\n'
    '}\n'
)
PG_LIB_TEST = (
    '#[cfg(test)]\n'
    'mod tests {\n'
    '    #[test]\n'
    '    fn pg_roundtrip() {\n'
    '        let _u = std::env::var("AI_MEMORY_TEST_POSTGRES_URL");\n'
    '    }\n'
    '}\n'
)
GIT_IDENT = (
    "-c", "user.name=p3c-a8-test",
    "-c", "user.email=p3c-a8@invalid",
    "-c", "commit.gpgsign=false",
)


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


def _git(cwd: Path, *args: str, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(cwd), *GIT_IDENT, *args],
        capture_output=True, text=True, env=env, check=False,
    )


class _WorkspaceCase(unittest.TestCase):
    """Disk-backed scratch fixture under .local-runs (never /tmp)."""

    def setUp(self):
        base = REPO_ROOT / ".local-runs"
        base.mkdir(parents=True, exist_ok=True)
        self.scratch = base / f"p3c-a8-test-{os.getpid()}-{id(self)}"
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
        env.pop("GIT_DIR", None)
        env.pop("GIT_WORK_TREE", None)
        env["TMPDIR"] = str(self._tmpdir)
        if extra:
            env.update(extra)
        return env

    def new_tree(self, label: str = "case") -> Path:
        self._case_idx += 1
        d = self.scratch / f"{label}_{self._case_idx}"
        d.mkdir(parents=True, exist_ok=True)
        _write(d / "Cargo.toml", '[package]\nname = "ai-memory"\nversion = "0.1.0"\n')
        _write(d / SRC_NAME / "lib.rs", "pub fn ok_root() -> usize { 1 }\n")
        (d / TESTS_NAME).mkdir(parents=True, exist_ok=True)
        return d

    def _exercise_fail_closed_shapes(self, make_base, check_fail, subdir_name: str):
        """Exercise all 12 mandatory fail-closed shapes under crates/ and crates/alpha/<subdir_name>."""
        ext = self.scratch / f"ext_target_{self._case_idx}_{subdir_name}"
        _write(ext / "alpha" / subdir_name / "ok.rs", "pub fn ext_ok() {}\n")

        # 1. crates is a symlink to a valid dir
        t = make_base("fc_crates_sym")
        os.symlink(str(ext), str(t / CRATES_NAME))
        check_fail(t, "crates symlink")

        # 2. crates is a broken symlink
        t = make_base("fc_crates_broken_sym")
        os.symlink(str(t / "missing_crates"), str(t / CRATES_NAME))
        check_fail(t, "crates broken symlink")

        # 3. crates is a regular file
        t = make_base("fc_crates_file")
        _write(t / CRATES_NAME, "not a directory\n")
        check_fail(t, "crates regular file")

        # 4. crates/.sym is a valid symlink
        t = make_base("fc_member_sym")
        (t / CRATES_NAME).mkdir(parents=True, exist_ok=True)
        os.symlink(str(ext / "alpha"), str(t / CRATES_NAME / ".sym"))
        check_fail(t, "crates/.sym symlink")

        # 5. crates/.sym is a broken symlink
        t = make_base("fc_member_broken_sym")
        (t / CRATES_NAME).mkdir(parents=True, exist_ok=True)
        os.symlink(str(t / "missing_member"), str(t / CRATES_NAME / ".sym"))
        check_fail(t, "crates/.sym broken symlink")

        # 6. crates/alpha/<subdir_name> is a symlink
        t = make_base("fc_sub_sym")
        (t / CRATES_NAME / "alpha").mkdir(parents=True, exist_ok=True)
        os.symlink(str(ext / "alpha" / subdir_name), str(t / CRATES_NAME / "alpha" / subdir_name))
        check_fail(t, f"crates/alpha/{subdir_name} symlink")

        # 7. crates/alpha/<subdir_name> is a regular file
        t = make_base("fc_sub_file")
        _write(t / CRATES_NAME / "alpha" / subdir_name, "not a directory\n")
        check_fail(t, f"crates/alpha/{subdir_name} regular file")

        # 8. chmod 000 dir inside crates/alpha/<subdir_name>
        t = make_base("fc_chmod_000_dir")
        d000 = t / CRATES_NAME / "alpha" / subdir_name / "locked_000"
        _write(d000 / "a.rs", "pub fn locked() {}\n")
        os.chmod(d000, 0o000)
        try:
            check_fail(t, f"chmod 000 dir in {subdir_name}")
        finally:
            os.chmod(d000, 0o700)

        # 9. chmod 000 file inside crates/alpha/<subdir_name>
        t = make_base("fc_chmod_000_file")
        f000 = _write(t / CRATES_NAME / "alpha" / subdir_name / "unreadable.rs", "pub fn locked() {}\n")
        os.chmod(f000, 0o000)
        try:
            check_fail(t, f"chmod 000 file in {subdir_name}")
        finally:
            os.chmod(f000, 0o600)

        # 10. chmod 444 empty dir inside crates/alpha/<subdir_name>
        t = make_base("fc_chmod_444_empty")
        d444_empty = t / CRATES_NAME / "alpha" / subdir_name / "empty_444"
        d444_empty.mkdir(parents=True, exist_ok=True)
        os.chmod(d444_empty, 0o444)
        try:
            check_fail(t, f"chmod 444 empty dir in {subdir_name}")
        finally:
            os.chmod(d444_empty, 0o700)

        # 11. chmod 444 non-empty dir inside crates/alpha/<subdir_name>
        t = make_base("fc_chmod_444_full")
        d444_full = t / CRATES_NAME / "alpha" / subdir_name / "full_444"
        _write(d444_full / "inside.rs", "pub fn locked() {}\n")
        os.chmod(d444_full, 0o444)
        try:
            check_fail(t, f"chmod 444 non-empty dir in {subdir_name}")
        finally:
            os.chmod(d444_full, 0o700)

        # 12. Non-regular file (FIFO) inside crates/alpha/<subdir_name>
        t = make_base("fc_fifo")
        fifo_dir = t / CRATES_NAME / "alpha" / subdir_name
        fifo_dir.mkdir(parents=True, exist_ok=True)
        os.mkfifo(str(fifo_dir / "pipe.rs"))
        check_fail(t, f"FIFO in {subdir_name}")


class Test01CheckTestEnvMutation(_WorkspaceCase):
    SCRIPT = SCRIPTS_DIR / "check-test-env-mutation.py"

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module("p3c_a8_env_mutation", cls.SCRIPT)

    def _run_cli(self, tree: Path, *extra_args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(self.SCRIPT), "--root", str(tree), *extra_args],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_workspace_consts_traits_crate_names_and_tests(self):
        t = self.new_tree("env_mut_ws")
        _write(t / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "ai-memory-alpha"\nversion = "0.1.0"\n')
        _write(
            t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs",
            'pub const ALPHA_ENV_KEY: &str = "ALPHA_TEST_VAR";\n'
            'pub trait AlphaTrait { fn touch(&self); }\n'
            'pub struct AlphaType;\n',
        )
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "race.rs", ENV_MUTATION_RACE)
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "it_alpha" / "sub_race.rs", ENV_MUTATION_RACE)
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "it_alpha" / "main.rs", ENV_MUTATION_RACE)
        _write(t / CRATES_NAME / ".hidden" / TESTS_NAME / "hidden_race.rs", ENV_MUTATION_RACE)

        common = self.mod.CommonModel(t)
        self.assertEqual(common.src_consts.get("ALPHA_ENV_KEY"), "ALPHA_TEST_VAR")
        self.assertEqual(common.crate_name, "ai_memory")
        self.assertIn("ai_memory_alpha", common.workspace_crate_names)
        self.assertIn("ai_memory_alpha", common.crate_names)
        self.assertIn("ai_memory_alpha", common.extern_names())
        self.assertIn("AlphaTrait", common.src_traits)
        self.assertIn("AlphaType", common.src_types)

        diags = []
        found = self.mod.scan_tree(t, diags)
        self.assertEqual(diags, [])
        self.assertIn("crates/alpha/tests/race.rs::racing_reader", found)
        self.assertIn("crates/alpha/tests/it_alpha/sub_race.rs::racing_reader", found)
        self.assertIn("crates/.hidden/tests/hidden_race.rs::racing_reader", found)
        self.assertFalse(any(k.startswith("crates/alpha/tests/it_alpha/main.rs::") for k in found), found)

    def test_workspace_const_resolves_env_var_race_in_crate_test(self):
        t = self.new_tree("env_mut_const")
        _write(t / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "ai-memory-alpha"\nversion = "0.1.0"\n')
        _write(
            t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs",
            'pub const WS_ENV_KEY: &str = "WS_SHARED_VAR";\n',
        )
        _write(
            t / CRATES_NAME / "alpha" / TESTS_NAME / "const_race.rs",
            '#[test]\nfn w() { let _g = ENV_LOCK.lock().unwrap(); unsafe { std::env::set_var(WS_ENV_KEY, "1"); } }\n'
            '#[test]\nfn r() { let _v = std::env::var("WS_SHARED_VAR"); }\n',
        )
        diags = []
        found = self.mod.scan_tree(t, diags)
        self.assertEqual(diags, [])
        self.assertIn("crates/alpha/tests/const_race.rs::r", found)

    def test_workspace_member_common_helpers_macros_and_missing_include(self):
        # Fix #1 (Code F1 + Sec H1): crates/<member>/tests/common/mod.rs
        # (a) strong reader common::open_helper()
        t = self.new_tree("ws_common_reader")
        _write(t / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "alpha-crate"\nversion = "0.1.0"\n')
        _write(
            t / CRATES_NAME / "alpha" / TESTS_NAME / "common" / "mod.rs",
            'pub fn open_helper() { let _ = db::open("x"); }\n',
        )
        _write(
            t / CRATES_NAME / "alpha" / TESTS_NAME / "reader_race.rs",
            'mod common;\n'
            '#[test]\nfn w() { let _g = ENV_LOCK.lock().unwrap(); unsafe { std::env::set_var("X", "1"); } }\n'
            '#[test]\nfn r() { common::open_helper(); }\n',
        )
        # Member isolation: beta has no common/open_helper so beta's unrelated helper name must not collide.
        _write(t / CRATES_NAME / "beta" / "Cargo.toml", '[package]\nname = "beta-crate"\nversion = "0.1.0"\n')
        _write(
            t / CRATES_NAME / "beta" / TESTS_NAME / "beta_clean.rs",
            'mod common;\n'
            '#[test]\nfn w() { let _g = ENV_LOCK.lock().unwrap(); unsafe { std::env::set_var("X", "1"); } }\n'
            '#[test]\nfn r() { common::open_helper(); }\n',
        )
        diags = []
        found = self.mod.scan_tree(t, diags)
        self.assertEqual(diags, [])
        self.assertIn("crates/alpha/tests/reader_race.rs::r", found)
        self.assertNotIn("crates/beta/tests/beta_clean.rs::r", found)

        # (b) env-writer common::write_foo()
        t2 = self.new_tree("ws_common_writer")
        _write(t2 / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "alpha-crate"\nversion = "0.1.0"\n')
        _write(
            t2 / CRATES_NAME / "alpha" / TESTS_NAME / "common" / "mod.rs",
            'pub fn write_foo() { unsafe { std::env::set_var("COMMON_FOO", "1"); } }\n',
        )
        _write(
            t2 / CRATES_NAME / "alpha" / TESTS_NAME / "writer_race.rs",
            'mod common;\n'
            '#[test]\nfn w() { let _g = ENV_LOCK.lock().unwrap(); common::write_foo(); }\n'
            '#[test]\nfn r() { let _v = std::env::var("COMMON_FOO"); }\n',
        )
        diags2 = []
        found2 = self.mod.scan_tree(t2, diags2)
        self.assertEqual(diags2, [])
        self.assertIn("crates/alpha/tests/writer_race.rs::r", found2)

        # (c) macro_rules! in #[macro_use] mod common;
        t3 = self.new_tree("ws_common_macro")
        _write(t3 / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "alpha-crate"\nversion = "0.1.0"\n')
        _write(
            t3 / CRATES_NAME / "alpha" / TESTS_NAME / "common" / "mod.rs",
            '#[macro_export]\nmacro_rules! sneaky_join { ($e:expr) => { $e }; }\n',
        )
        _write(
            t3 / CRATES_NAME / "alpha" / TESTS_NAME / "macro_user.rs",
            '#[macro_use]\nmod common;\n#[test]\nfn a() {}\n',
        )
        cm3 = self.mod.CommonModel(t3)
        alpha_member = t3 / CRATES_NAME / "alpha"
        alpha_cm = cm3._member_commons[alpha_member]
        self.assertIn("sneaky_join", alpha_cm.macro_names)
        self.assertNotIn("sneaky_join", cm3.macro_names)

        # (d) missing include!("missing_helper.rs") in crates/alpha/tests/common/mod.rs fails closed
        t4 = self.new_tree("ws_common_missing_inc")
        _write(t4 / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "alpha-crate"\nversion = "0.1.0"\n')
        _write(
            t4 / CRATES_NAME / "alpha" / TESTS_NAME / "common" / "mod.rs",
            'include!("missing_helper.rs");\n',
        )
        _write(t4 / CRATES_NAME / "alpha" / TESTS_NAME / "t.rs", 'mod common;\n#[test]\nfn a() {}\n')
        diags4 = []
        self.mod.scan_tree(t4, diags4)
        self.assertTrue(any("missing_helper.rs" in d for d in diags4), diags4)
        res4 = self._run_cli(t4)
        self.assertEqual(res4.returncode, 1, res4.stdout + res4.stderr)

    def test_workspace_shadowed_names_and_member_deps_and_nested_test_paths(self):
        # Fix #3, #4, #5: shadowed_names with workspace crate names, virtual workspace member deps,
        # and scanning sub/main.rs, sub/foo.rs, and it_pg/deep/y.rs.
        t = self.new_tree("ws_shadow_deps_nested")
        _write(t / "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')
        _write(
            t / CRATES_NAME / "alpha" / "Cargo.toml",
            '[package]\nname = "alpha-crate"\nversion = "0.1.0"\n\n'
            '[dependencies]\nserial_test = "3"\n'
            'my_lock = { package = "parking_lot", version = "0.12" }\n',
        )
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", "pub fn alpha_fn() {}\n")

        # Valid root-level `extern crate self as alpha_crate;` must NOT false-positive.
        _write(
            t / CRATES_NAME / "alpha" / TESTS_NAME / "self_extern_ok.rs",
            'extern crate self as alpha_crate;\n#[test]\nfn ok() {}\n',
        )
        cm = self.mod.CommonModel(t)
        self.assertIn("serial_test", cm.dep_names)
        self.assertEqual(cm.dep_roots.get("my_lock"), "parking_lot")
        diags_ok = []
        self.mod.scan_tree(t, diags_ok)
        self.assertEqual(diags_ok, [])

        # `use alpha_crate::alpha_crate;` MUST trigger shadowed-extern-name diagnostic.
        bad_use = _write(
            t / CRATES_NAME / "alpha" / TESTS_NAME / "shadow_crate.rs",
            'use alpha_crate::alpha_crate;\n#[test]\nfn a() {}\n',
        )
        diags_sh = []
        self.mod.scan_tree(t, diags_sh)
        self.assertTrue(any("shadowed-extern-name" in d and "alpha_crate" in d for d in diags_sh), diags_sh)
        bad_use.unlink()

        # `use fake as serial_test;` from workspace member Cargo.toml MUST trigger shadowed-extern-name.
        bad_dep = _write(
            t / CRATES_NAME / "alpha" / TESTS_NAME / "shadow_dep.rs",
            'use fake as serial_test;\n#[test]\nfn a() {}\n',
        )
        diags_dep = []
        self.mod.scan_tree(t, diags_dep)
        self.assertTrue(any("shadowed-extern-name" in d and "serial_test" in d for d in diags_dep), diags_dep)
        bad_dep.unlink()

        # Non-it_* sub/main.rs, sub/foo.rs, and nested it_pg/deep/y.rs are ALL caught!
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "sub" / "main.rs", ENV_MUTATION_RACE)
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "sub" / "foo.rs", ENV_MUTATION_RACE)
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "it_pg" / "deep" / "y.rs", ENV_MUTATION_RACE)
        diags_n = []
        found_n = self.mod.scan_tree(t, diags_n)
        self.assertEqual(diags_n, [])
        self.assertIn("crates/alpha/tests/sub/main.rs::racing_reader", found_n)
        self.assertIn("crates/alpha/tests/sub/foo.rs::racing_reader", found_n)
        self.assertIn("crates/alpha/tests/it_pg/deep/y.rs::racing_reader", found_n)

    def test_root_fail_closed_fifo_chmod_and_symlink(self):
        # Fix #2 (Sec H2): root Cargo.toml, root src, root tests fail closed without hanging or crashing.
        # 1. FIFO root Cargo.toml
        t = self.new_tree("root_fc_cargo_fifo")
        (t / "Cargo.toml").unlink()
        os.mkfifo(str(t / "Cargo.toml"))
        diags = []
        self.mod.scan_tree(t, diags)
        self.assertTrue(diags, "FIFO root Cargo.toml must produce diagnostics")
        self.assertEqual(self._run_cli(t).returncode, 1)

        # 2. FIFO tests/pipe.rs
        t = self.new_tree("root_fc_tests_fifo")
        os.mkfifo(str(t / TESTS_NAME / "pipe.rs"))
        diags = []
        self.mod.scan_tree(t, diags)
        self.assertTrue(diags, "FIFO tests/pipe.rs must produce diagnostics")
        self.assertEqual(self._run_cli(t).returncode, 1)

        # 3. chmod 000 tests/it_pg
        t = self.new_tree("root_fc_tests_000")
        d000 = t / TESTS_NAME / "it_pg"
        _write(d000 / "a.rs", "#[test]\nfn ok() {}\n")
        os.chmod(d000, 0o000)
        try:
            diags = []
            self.mod.scan_tree(t, diags)
            self.assertTrue(diags, "chmod 000 tests/it_pg must produce diagnostics")
            self.assertEqual(self._run_cli(t).returncode, 1)
        finally:
            os.chmod(d000, 0o700)

        # 4. chmod 444 empty tests/it_pg
        t = self.new_tree("root_fc_tests_444_empty")
        d444 = t / TESTS_NAME / "it_pg"
        d444.mkdir(parents=True, exist_ok=True)
        os.chmod(d444, 0o444)
        try:
            diags = []
            self.mod.scan_tree(t, diags)
            self.assertTrue(diags, "chmod 444 empty tests/it_pg must produce diagnostics")
            self.assertEqual(self._run_cli(t).returncode, 1)
        finally:
            os.chmod(d444, 0o700)

        # 5. Symlink root tests/
        t = self.new_tree("root_fc_tests_sym")
        ext_tests = self.scratch / f"ext_root_tests_{self._case_idx}"
        _write(ext_tests / "t.rs", "#[test]\nfn ok() {}\n")
        shutil.rmtree(t / TESTS_NAME)
        os.symlink(str(ext_tests), str(t / TESTS_NAME))
        diags = []
        self.mod.scan_tree(t, diags)
        self.assertTrue(diags, "symlink tests/ must produce diagnostics")
        self.assertEqual(self._run_cli(t).returncode, 1)

        # 6. chmod 000 root src dir
        t = self.new_tree("root_fc_src_000")
        os.chmod(t / SRC_NAME, 0o000)
        try:
            diags = []
            self.mod.scan_tree(t, diags)
            self.assertTrue(diags, "chmod 000 root src must produce diagnostics")
            self.assertEqual(self._run_cli(t).returncode, 1)
        finally:
            os.chmod(t / SRC_NAME, 0o700)

    def test_fail_closed_src_and_tests_all_modes(self):
        def check_fail(tree: Path, label: str):
            diags = []
            self.mod.scan_tree(tree, diags)
            self.assertTrue(diags, f"{label}: expected diagnostics")
            for mode in ((), ("--list",), ("--update-baseline",)):
                res = self._run_cli(tree, *mode)
                self.assertEqual(
                    res.returncode, 1,
                    f"{label} mode={mode}: rc={res.returncode} out={res.stdout!r} err={res.stderr!r}",
                )

        self._exercise_fail_closed_shapes(self.new_tree, check_fail, SRC_NAME)
        self._exercise_fail_closed_shapes(self.new_tree, check_fail, TESTS_NAME)


class Test02PartitionTestBinaries(_WorkspaceCase):
    SCRIPT = SCRIPTS_DIR / "ci" / "partition_test_binaries.py"

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module("p3c_a8_partition", cls.SCRIPT)

    def _run_cli(self, tree: Path, prefixes_text: str) -> subprocess.CompletedProcess:
        build_json = self.scratch / f"build_{self._case_idx}.jsonl"
        build_json.write_text(
            json.dumps({
                "reason": "compiler-artifact",
                "target": {"kind": ["lib"], "name": "ai_memory", "src_path": str(tree / SRC_NAME / "lib.rs")},
                "profile": {"test": True},
                "executable": str(tree / "target" / "debug" / "deps" / "ai_memory-0123456789abcdef"),
            }) + "\n",
            encoding="utf-8",
        )
        weights = self.scratch / f"weights_{self._case_idx}.json"
        weights.write_text(json.dumps({"weights": {"lib:pg": 1.0, "lib:nonpg": 1.0}}), encoding="utf-8")
        prefixes = self.scratch / f"prefixes_{self._case_idx}.txt"
        prefixes.write_text(prefixes_text, encoding="utf-8")
        out_dir = self.scratch / f"out_{self._case_idx}"
        return subprocess.run(
            [
                sys.executable, "-I", str(self.SCRIPT),
                "--build-json", str(build_json),
                "--repo-root", str(tree),
                "--out-dir", str(out_dir),
                "--weights", str(weights),
                "--lib-pg-prefixes", str(prefixes),
            ],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_workspace_pg_modules_caught_and_covered(self):
        t = self.new_tree("part_ws")
        _write(t / CRATES_NAME / "alpha" / "Cargo.toml", '[package]\nname = "alpha"\nversion = "0.1.0"\n')
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", "pub mod pg_alpha;\n")
        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "pg_alpha.rs", PG_LIB_TEST)
        _write(t / CRATES_NAME / ".hidden" / "Cargo.toml", '[package]\nname = "hidden"\nversion = "0.1.0"\n')
        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "lib.rs", "pub mod pg_hidden;\n")
        _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "pg_hidden.rs", PG_LIB_TEST)

        missing = self.mod.uncovered_workspace_lib_pg_modules(t, ["store::postgres"])
        self.assertIn("crates/alpha: pg_alpha::tests::pg_roundtrip", missing)
        self.assertIn("crates/.hidden: pg_hidden::tests::pg_roundtrip", missing)

        r_red = self._run_cli(t, "store::postgres\n")
        self.assertEqual(r_red.returncode, 2, r_red.stdout + r_red.stderr)

        covered = self.mod.uncovered_workspace_lib_pg_modules(t, ["pg_alpha::", "pg_hidden::"])
        self.assertEqual(covered, [])

        r_ok = self._run_cli(t, "pg_alpha::\npg_hidden::\n")
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

    def test_root_manifest_and_unreadable_non_rs_include_fail_closed(self):
        # Fix #8 (Sec M3): FIFO / symlink / chmod 000 root Cargo.toml and chmod 000 pg.inc fail closed.
        # 1. FIFO root Cargo.toml
        t = self.new_tree("part_root_cargo_fifo")
        (t / "Cargo.toml").unlink()
        os.mkfifo(str(t / "Cargo.toml"))
        with self.assertRaises(self.mod.PartitionError):
            self.mod.uncovered_workspace_lib_pg_modules(t, ["store::postgres"])
        self.assertEqual(self._run_cli(t, "store::postgres\n").returncode, 2)

        # 2. Symlink root Cargo.toml
        t = self.new_tree("part_root_cargo_sym")
        ext_toml = _write(self.scratch / f"ext_cargo_{self._case_idx}.toml", '[package]\nname = "x"\n')
        (t / "Cargo.toml").unlink()
        os.symlink(str(ext_toml), str(t / "Cargo.toml"))
        with self.assertRaises(self.mod.PartitionError):
            self.mod.uncovered_workspace_lib_pg_modules(t, ["store::postgres"])
        self.assertEqual(self._run_cli(t, "store::postgres\n").returncode, 2)

        # 3. chmod 000 root Cargo.toml
        t = self.new_tree("part_root_cargo_000")
        os.chmod(t / "Cargo.toml", 0o000)
        try:
            with self.assertRaises(self.mod.PartitionError):
                self.mod.uncovered_workspace_lib_pg_modules(t, ["store::postgres"])
            self.assertEqual(self._run_cli(t, "store::postgres\n").returncode, 2)
        finally:
            os.chmod(t / "Cargo.toml", 0o600)

        # 4. chmod 000 root pg.inc (non-.rs include! target)
        t = self.new_tree("part_unreadable_inc")
        _write(t / SRC_NAME / "lib.rs", 'include!("pg.inc");\n')
        inc = _write(t / SRC_NAME / "pg.inc", PG_LIB_TEST)
        os.chmod(inc, 0o000)
        try:
            with self.assertRaises(self.mod.PartitionError):
                self.mod.uncovered_workspace_lib_pg_modules(t, ["store::postgres"])
            self.assertEqual(self._run_cli(t, "store::postgres\n").returncode, 2)
        finally:
            os.chmod(inc, 0o600)

    def test_fail_closed_all_shapes(self):
        def check_fail(tree: Path, label: str):
            with self.assertRaises(self.mod.PartitionError, msg=f"{label}: expected PartitionError"):
                self.mod.uncovered_workspace_lib_pg_modules(tree, ["store::postgres"])
            res = self._run_cli(tree, "store::postgres\n")
            self.assertEqual(
                res.returncode, 2,
                f"{label}: rc={res.returncode} out={res.stdout!r} err={res.stderr!r}",
            )

        self._exercise_fail_closed_shapes(self.new_tree, check_fail, SRC_NAME)


class Test03CheckTestKeydirMode(_WorkspaceCase):
    SCRIPT = SCRIPTS_DIR / "check-test-keydir-mode.py"

    def _new_git_tree(self, label: str) -> Path:
        t = self.new_tree(label)
        _write(t / TESTS_NAME / "baseline_clean.rs", KEYDIR_CLEAN)
        r = _git(t, "init", "-q", env=self._env())
        self.assertEqual(r.returncode, 0, r.stderr)
        r = _git(t, "add", "-A", env=self._env())
        self.assertEqual(r.returncode, 0, r.stderr)
        return t

    def _run_cli(self, tree: Path, *extra_args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(self.SCRIPT), *extra_args],
            cwd=str(tree), capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_workspace_violation_clean_and_only_filter(self):
        t = self._new_git_tree("keydir_ws")
        # Clean workspace crates pass.
        _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "ok.rs", KEYDIR_CLEAN)
        _write(t / CRATES_NAME / ".hidden" / TESTS_NAME / "ok.rs", KEYDIR_CLEAN)
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        # Untracked violation in crates/alpha/tests/t.rs is caught.
        bad_alpha = _write(t / CRATES_NAME / "alpha" / TESTS_NAME / "bad.rs", KEYDIR_VIOLATION)
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("crates/alpha/tests/bad.rs", r.stdout)

        # --only accepts crates/alpha/tests/bad.rs and refuses crate src & traversal.
        r_only_ok = self._run_cli(t, "--only", "crates/alpha/tests/bad.rs")
        self.assertEqual(r_only_ok.returncode, 1, r_only_ok.stdout + r_only_ok.stderr)
        self.assertIn("INVARIANT VIOLATION", r_only_ok.stdout)

        _write(t / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", KEYDIR_VIOLATION)
        for bad_only in (
            f"{CRATES_NAME}/alpha/{SRC_NAME}/lib.rs",
            f"{CRATES_NAME}/../{TESTS_NAME}/baseline_clean.rs",
            f"{CRATES_NAME}/./{TESTS_NAME}/baseline_clean.rs",
        ):
            r_ref = self._run_cli(t, "--only", bad_only)
            self.assertEqual(r_ref.returncode, 2, f"{bad_only}: {r_ref.stdout + r_ref.stderr}")
            self.assertIn("outside this gate", r_ref.stdout)

        bad_alpha.unlink()

        # Dot-prefixed crate violation in crates/.hidden/tests/sub/bad.rs is caught.
        _write(t / CRATES_NAME / ".hidden" / TESTS_NAME / "sub" / "bad.rs", KEYDIR_VIOLATION)
        r_hid = self._run_cli(t)
        self.assertEqual(r_hid.returncode, 1, r_hid.stdout + r_hid.stderr)
        self.assertIn("crates/.hidden/tests/sub/bad.rs", r_hid.stdout)

        r_only_hid = self._run_cli(t, "--only", "crates/.hidden/tests/sub/bad.rs")
        self.assertEqual(r_only_hid.returncode, 1, r_only_hid.stdout + r_only_hid.stderr)

        # --only through a symlinked crate member dir is refused fail-closed (exit 2).
        sym_member = t / CRATES_NAME / ".sym"
        os.symlink(str(t / CRATES_NAME / "alpha"), str(sym_member))
        try:
            r_only_sym = self._run_cli(t, "--only", "crates/.sym/tests/ok.rs")
            self.assertEqual(r_only_sym.returncode, 2, r_only_sym.stdout + r_only_sym.stderr)
        finally:
            sym_member.unlink()

    def test_root_tests_gitignore_spaces_and_fail_closed_shapes(self):
        # Fix #6 (Sec H3): root tests/ fail-closed disk walk catches gitignored, spaces, and all unsafe shapes.
        # 1. .gitignore'd tests/ignored_evil.rs is STILL caught
        t = self._new_git_tree("keydir_root_gitignore")
        _write(t / ".gitignore", "tests/ignored_evil.rs\n")
        _write(t / TESTS_NAME / "ignored_evil.rs", KEYDIR_VIOLATION)
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("tests/ignored_evil.rs", r.stdout)

        # 2. Space in filename tests/evil name.rs is STILL caught
        t = self._new_git_tree("keydir_root_space")
        _write(t / TESTS_NAME / "evil name.rs", KEYDIR_VIOLATION)
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("tests/evil name.rs", r.stdout)

        # 3. chmod 000 tests/bad_dir/
        t = self._new_git_tree("keydir_root_000_dir")
        d000 = t / TESTS_NAME / "bad_dir"
        _write(d000 / "a.rs", KEYDIR_CLEAN)
        os.chmod(d000, 0o000)
        try:
            r = self._run_cli(t)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("SCAN FAILED", r.stdout + r.stderr)
        finally:
            os.chmod(d000, 0o700)

        # 4. chmod 444 nonempty tests/nonempty_444/
        t = self._new_git_tree("keydir_root_444_full")
        d444_full = t / TESTS_NAME / "nonempty_444"
        _write(d444_full / "a.rs", KEYDIR_CLEAN)
        os.chmod(d444_full, 0o444)
        try:
            r = self._run_cli(t)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("SCAN FAILED", r.stdout + r.stderr)
        finally:
            os.chmod(d444_full, 0o700)

        # 5. chmod 444 empty tests/empty_444/
        t = self._new_git_tree("keydir_root_444_empty")
        d444_empty = t / TESTS_NAME / "empty_444"
        d444_empty.mkdir(parents=True, exist_ok=True)
        os.chmod(d444_empty, 0o444)
        try:
            r = self._run_cli(t)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("SCAN FAILED", r.stdout + r.stderr)
        finally:
            os.chmod(d444_empty, 0o700)

        # 6. Symlink dir tests/sym_dir/
        t = self._new_git_tree("keydir_root_sym_dir")
        ext_d = self.scratch / f"ext_kd_{self._case_idx}"
        _write(ext_d / "a.rs", KEYDIR_CLEAN)
        os.symlink(str(ext_d), str(t / TESTS_NAME / "sym_dir"))
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("SCAN FAILED", r.stdout + r.stderr)

        # 7. chmod 000 tests/unreadable.rs
        t = self._new_git_tree("keydir_root_000_file")
        f000 = _write(t / TESTS_NAME / "unreadable.rs", KEYDIR_CLEAN)
        os.chmod(f000, 0o000)
        try:
            r = self._run_cli(t)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("SCAN FAILED", r.stdout + r.stderr)
        finally:
            os.chmod(f000, 0o600)

        # 8. FIFO tests/pipe.rs
        t = self._new_git_tree("keydir_root_fifo")
        os.mkfifo(str(t / TESTS_NAME / "pipe.rs"))
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("SCAN FAILED", r.stdout + r.stderr)

        # 9. Broken symlink tests/sym.rs
        t = self._new_git_tree("keydir_root_broken_sym")
        os.symlink(str(t / "missing_file.rs"), str(t / TESTS_NAME / "sym.rs"))
        r = self._run_cli(t)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("SCAN FAILED", r.stdout + r.stderr)

    def test_fail_closed_all_shapes(self):
        def check_fail(tree: Path, label: str):
            res = self._run_cli(tree)
            self.assertEqual(
                res.returncode, 2,
                f"{label}: rc={res.returncode} out={res.stdout!r} err={res.stderr!r}",
            )
            self.assertIn("SCAN FAILED", res.stdout + res.stderr)

        self._exercise_fail_closed_shapes(self._new_git_tree, check_fail, TESTS_NAME)


class Test04RedCauseSummary(_WorkspaceCase):
    SCRIPT = SCRIPTS_DIR / "ci" / "red_cause_summary.py"

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module("p3c_a8_red_cause", cls.SCRIPT)

    def test_workspace_crate_lib_and_bin_labels(self):
        self.assertTrue(self.mod.is_lib_source(f"{SRC_NAME}/lib.rs"))
        self.assertTrue(self.mod.is_lib_source(f"{CRATES_NAME}/ai-memory-models/{SRC_NAME}/lib.rs"))
        self.assertTrue(self.mod.is_lib_source(f"{CRATES_NAME}/.hidden/{SRC_NAME}/lib.rs"))
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/ai-memory-cli/{SRC_NAME}/main.rs"))
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/ai-memory-cli/{SRC_NAME}/bin/x.rs"))
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/../{SRC_NAME}/lib.rs"))
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/./{SRC_NAME}/lib.rs"))
        # Fix #9 (Sec L1): reject spaces, control chars, and workflow command injection in crate dir segment.
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/a b/{SRC_NAME}/lib.rs"))
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/\x07evil/{SRC_NAME}/lib.rs"))
        self.assertFalse(self.mod.is_lib_source(f"{CRATES_NAME}/::error::pwn/{SRC_NAME}/lib.rs"))

        self.assertEqual(
            self.mod.binary_label(
                f"unittests {CRATES_NAME}/ai-memory-models/{SRC_NAME}/lib.rs",
                "target/debug/deps/ai_memory_models-0123456789abcdef",
            ),
            "ai_memory_models",
        )
        self.assertEqual(
            self.mod.binary_label(
                f"unittests {CRATES_NAME}/ai-memory-cli/{SRC_NAME}/main.rs",
                "target/debug/deps/ai_memory-0123456789abcdef",
            ),
            f"ai_memory ({CRATES_NAME}/ai-memory-cli/{SRC_NAME}/main.rs)",
        )
        self.assertEqual(
            self.mod.binary_label(
                f"unittests {CRATES_NAME}/ai-memory-cli/{SRC_NAME}/bin/x.rs",
                "target/debug/deps/x-0123456789abcdef",
            ),
            f"x ({CRATES_NAME}/ai-memory-cli/{SRC_NAME}/bin/x.rs)",
        )

        m = self.mod.SOURCE_LABEL.match("     Running crates/ai-memory-models/tests/model_contract.rs (masked)")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "model_contract")
        self.assertIsNone(self.mod.SOURCE_LABEL.match("     Running crates/../tests/evil.rs (masked)"))
        self.assertIsNone(self.mod.SOURCE_LABEL.match("     Running crates/a b/tests/evil.rs (masked)"))
        self.assertIsNone(self.mod.SOURCE_LABEL.match("     Running crates/\x07evil/tests/evil.rs (masked)"))
        self.assertIsNone(self.mod.SOURCE_LABEL.match("     Running crates/::error::pwn/tests/evil.rs (masked)"))

    def test_end_to_end_summary_distinguishes_workspace_lib_vs_bin(self):
        # Keep unhashed deps paths under the 32-char redactor threshold (#9856).
        log_path = _write(
            self.scratch / "cargo.log",
            f"     Running unittests {CRATES_NAME}/aimem-models/{SRC_NAME}/lib.rs "
            "(target/debug/deps/aimem_models-0123456789abcdef)\n"
            "test model_a ... FAILED\n"
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
            f"     Running unittests {CRATES_NAME}/aimem-cli/{SRC_NAME}/main.rs "
            "(target/debug/deps/aimem_cli-fedcba9876543210)\n"
            "test cli_b ... FAILED\n"
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n",
        )
        summary = self.scratch / "summary.md"
        res = subprocess.run(
            [sys.executable, "-I", str(self.SCRIPT), str(log_path)],
            capture_output=True, text=True,
            env=self._env({"GITHUB_STEP_SUMMARY": str(summary)}),
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("aimem_models: model_a", res.stdout)
        self.assertNotIn(f"aimem_models ({CRATES_NAME}/aimem-models/{SRC_NAME}/lib.rs)", res.stdout)
        self.assertIn(f"aimem_cli ({CRATES_NAME}/aimem-cli/{SRC_NAME}/main.rs): cli_b", res.stdout)


class Test05CheckTestEnvLockHarness(_WorkspaceCase):
    SCRIPT = SCRIPTS_DIR / "ci" / "check_test_env_lock_harness.py"

    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module("p3c_a8_env_lock_harness", cls.SCRIPT)

    def _new_harness_tree(self, label: str) -> Path:
        t = self.new_tree(label)
        gate = _write(t / "scripts" / "check-test-env-lock.sh", "#!/usr/bin/env bash\nexit 0\n")
        os.chmod(gate, 0o700)
        r = _git(t, "init", "-q", env=self._env())
        self.assertEqual(r.returncode, 0, r.stderr)
        r = _git(t, "add", "-A", env=self._env())
        self.assertEqual(r.returncode, 0, r.stderr)
        r = _git(t, "commit", "-q", "-m", "init", env=self._env())
        self.assertEqual(r.returncode, 0, r.stderr)
        return t

    def _run_census(self, tree: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(self.SCRIPT), "census", "--root", str(tree)],
            capture_output=True, text=True, env=self._env(), check=False,
        )

    def test_workspace_fixtures_detected_and_excluded_from_copy(self):
        t = self._new_harness_tree("lock_ws")
        p1 = _write(t / CRATES_NAME / "alpha" / SRC_NAME / ".check_home_lock_violation_probe.rs", "// probe\n")
        p2 = _write(t / CRATES_NAME / ".hidden" / SRC_NAME / "check_test_env_arm_e_probe_3523.rs", "// probe\n")
        p3 = _write(t / SRC_NAME / "sub" / ".check_home_lock_evil_probe.rs", "// nested root probe\n")
        p4 = _write(t / CRATES_NAME / "alpha" / SRC_NAME / "sub" / ".check_home_lock_evil_probe.rs", "// nested ws probe\n")
        unrelated = _write(t / "unrelated" / SRC_NAME / ".check_home_lock_violation_probe.rs", "// keep\n")

        found = self.mod.find_fixtures(t)
        self.assertEqual(found, sorted([p1, p2, p3, p4]))

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = self.mod.precheck(t)
        self.assertEqual(rc, self.mod.EXIT_FIXTURE)
        self.assertIn("self-test fixture present:", err_buf.getvalue())

        cli = self._run_census(t)
        self.assertEqual(cli.returncode, self.mod.EXIT_FIXTURE, cli.stdout + cli.stderr)

        copy = self.mod.make_copy(t, self.scratch / "harness_copy")
        for probe in (p1, p2, p3, p4):
            self.assertFalse((copy / probe.relative_to(t)).exists(), str(probe))
        self.assertTrue((copy / unrelated.relative_to(t)).exists())

    def test_fail_closed_all_shapes(self):
        def check_fail(tree: Path, label: str):
            with self.assertRaises(RuntimeError, msg=f"{label}: expected RuntimeError"):
                self.mod.find_fixtures(tree)
            res = self._run_census(tree)
            self.assertEqual(
                res.returncode, self.mod.EXIT_ENV,
                f"{label}: rc={res.returncode} out={res.stdout!r} err={res.stderr!r}",
            )

        self._exercise_fail_closed_shapes(self._new_harness_tree, check_fail, SRC_NAME)


class Test06WorkflowsWorkspaceTriggersAndBatmanProbe(_WorkspaceCase):
    def test_workflow_workspace_path_triggers(self):
        batman = (WORKFLOWS_DIR / "batman-mode-acceptance.yml").read_text(encoding="utf-8")
        self.assertIn("- 'crates/**'", batman)
        self.assertIn("':(glob)crates/*/src/**/*.rs'", batman)

        rel_shape = (WORKFLOWS_DIR / "release-shape.yml").read_text(encoding="utf-8")
        self.assertIn('- "crates/**"', rel_shape)
        rel_guard = (SCRIPTS_DIR / "check_release_features.py").read_text(encoding="utf-8")
        self.assertIn('"crates/**"', rel_guard)

        mobile = (WORKFLOWS_DIR / "mobile-runtime.yml").read_text(encoding="utf-8")
        self.assertIn('- "crates/**"', mobile)

        boot = (WORKFLOWS_DIR / "session-boot-lifetime.yml").read_text(encoding="utf-8")
        self.assertEqual(boot.count("- 'crates/*/src/cli/boot.rs'"), 2)
        self.assertEqual(boot.count("- 'crates/*/src/cli/boot/**'"), 2)

    def test_batman_symbol_check_command_single_and_dual_root(self):
        batman = (WORKFLOWS_DIR / "batman-mode-acceptance.yml").read_text(encoding="utf-8")
        m = re.search(r'if ! (git grep [^\n]+); then', batman)
        self.assertIsNotNone(m, "expected git grep command in batman-mode-acceptance.yml")
        cmd_tpl = m.group(1)

        def run_check(repo: Path, pat: str) -> int:
            res = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'pat="$1"; {cmd_tpl}', "_", pat],
                cwd=str(repo), capture_output=True, text=True, env=self._env(), check=False,
            )
            return res.returncode

        # Single-crate repo (no crates/ dir)
        single = self.new_tree("batman_single")
        _write(single / SRC_NAME / "lib.rs", "pub fn canonical_bytes_for_signing() {}\n")
        _git(single, "init", "-q", env=self._env())
        _git(single, "add", "-A", env=self._env())
        self.assertEqual(run_check(single, "pub fn canonical_bytes_for_signing"), 0)
        self.assertNotEqual(run_check(single, "pub fn missing_symbol_xyz"), 0)

        # Dual-root workspace repo (root + crates/alpha/src + crates/.hidden/src)
        dual = self.new_tree("batman_dual")
        _write(dual / SRC_NAME / "lib.rs", "pub fn root_only_sym() {}\n")
        _write(dual / CRATES_NAME / "alpha" / SRC_NAME / "lib.rs", "pub fn alpha_top_sym() {}\n")
        _write(dual / CRATES_NAME / "alpha" / SRC_NAME / "sub" / "mod.rs", "pub fn alpha_nested_sym() {}\n")
        _write(dual / CRATES_NAME / ".hidden" / SRC_NAME / "lib.rs", "pub fn hidden_crate_sym() {}\n")
        _write(dual / CRATES_NAME / "alpha" / TESTS_NAME / "t.rs", "pub fn test_only_sym() {}\n")
        _git(dual, "init", "-q", env=self._env())
        _git(dual, "add", "-A", env=self._env())

        for sym in ("root_only_sym", "alpha_top_sym", "alpha_nested_sym", "hidden_crate_sym"):
            self.assertEqual(run_check(dual, f"pub fn {sym}"), 0, sym)
        self.assertNotEqual(run_check(dual, "pub fn test_only_sym"), 0)
        self.assertNotEqual(run_check(dual, "pub fn absent_sym"), 0)


if __name__ == "__main__":
    unittest.main()
