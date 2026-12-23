# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Workspace-readiness tests for scripts/check_release_features.py.

Verifies:
  (a) [workspace.package] version extraction + tag-to-workspace-version parity
  (b) Stage A publish = false enforcement for internal crates & workspace-hack
  (c) Android 16 KB ELF page-size flag & readelf LOAD alignment validation
  (d) Dockerfile single-crate / hybrid / workspace COPY crates/ crates/ checks
  (e) live single-crate repo check passes cleanly

Run:
    python3 -B -I -m unittest scripts/ci/tests/test_check_release_features_workspace.py
"""

import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GUARD_PATH = REPO_ROOT / "scripts" / "check_release_features.py"
SRC = "src"


def _load_guard():
    spec = importlib.util.spec_from_file_location("check_release_features_ws_test", GUARD_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GUARD = _load_guard()


def _scratch_root():
    env_tmp = os.environ.get("TMPDIR")
    if env_tmp:
        root = Path(env_tmp)
        root.mkdir(parents=True, exist_ok=True)
        return str(root)
    fallback = REPO_ROOT / ".local-runs" / "tmp"
    fallback.mkdir(parents=True, exist_ok=True)
    return str(fallback)


class CheckReleaseFeaturesWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="relfeat-ws.", dir=_scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def _write(self, rel, text):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_single_crate_version_and_tag_parity(self):
        self._write(
            "Cargo.toml",
            '[package]\nname = "ai-memory"\nversion = "1.0.2"\nedition = "2024"\n',
        )
        self.assertEqual(GUARD.extract_workspace_version(self.tmp), "1.0.2")
        self.assertEqual(GUARD.check_tag_version_parity(self.tmp, "v1.0.2"), [])
        mismatch = GUARD.check_tag_version_parity(self.tmp, "v1.0.3")
        self.assertTrue(mismatch)
        self.assertIn("does not match", mismatch[0])
        self.assertTrue(GUARD.check_tag_version_parity(self.tmp, "1.0.2"))

    def test_workspace_package_version_inheritance_and_parity(self):
        self._write(
            "Cargo.toml",
            "[workspace]\n"
            'resolver = "3"\n'
            'members = ["crates/ai-memory-core", "."]\n'
            "\n"
            "[workspace.package]\n"
            'version = "1.0.5"\n'
            'edition = "2024"\n'
            "\n"
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
        )
        self._write(
            "crates/ai-memory-core/Cargo.toml",
            "[package]\n"
            'name = "ai-memory-core"\n'
            "version = { workspace = true }\n",
        )
        self.assertEqual(GUARD.extract_workspace_version(self.tmp), "1.0.5")
        self.assertEqual(
            GUARD.extract_workspace_version(self.tmp, "crates/ai-memory-core/Cargo.toml"),
            "1.0.5",
        )
        self.assertEqual(GUARD.check_tag_version_parity(self.tmp, "v1.0.5"), [])
        mismatch = GUARD.check_tag_version_parity(self.tmp, "v1.0.4")
        self.assertTrue(mismatch)
        self.assertIn("v1.0.5", mismatch[0])

    def test_invalid_workspace_version_fails_closed(self):
        self._write(
            "Cargo.toml",
            "[workspace]\n"
            'members = ["."]\n'
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
        )
        with self.assertRaises(GUARD.InputError):
            GUARD.extract_workspace_version(self.tmp)
        self.assertTrue(GUARD.check_tag_version_parity(self.tmp, "v1.0.2"))

        self._write(
            "Cargo.toml",
            "[workspace.package]\n"
            'version = "not-a-semver"\n'
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
        )
        with self.assertRaises(GUARD.InputError):
            GUARD.extract_workspace_version(self.tmp)

        for bad_ver in (
            "01.0.2",
            "1.02.0",
            "1.0.03",
            "01.0.2-..",
            "1.0.0-",
            "1.0.0-01",
            "1.0.0-alpha..1",
            "1.0.0-.alpha",
            "1.0.0-alpha.",
            "1.0.0+",
            "1.0.0+build.",
        ):
            with self.subTest(bad_ver=bad_ver):
                self._write(
                    "Cargo.toml",
                    f'[package]\nname = "ai-memory"\nversion = "{bad_ver}"\n',
                )
                with self.assertRaises(GUARD.InputError):
                    GUARD.extract_workspace_version(self.tmp)
                self.assertTrue(GUARD.check_tag_version_parity(self.tmp, f"v{bad_ver}"))

        for good_ver in (
            "0.0.0",
            "1.0.2",
            "1.0.0-alpha.1",
            "1.0.0-0",
            "1.0.0-01a",
            "1.0.0+build.001",
            "1.0.0-rc.1+sha.001",
        ):
            with self.subTest(good_ver=good_ver):
                self._write(
                    "Cargo.toml",
                    f'[package]\nname = "ai-memory"\nversion = "{good_ver}"\n',
                )
                self.assertEqual(GUARD.extract_workspace_version(self.tmp), good_ver)
                self.assertEqual(GUARD.check_tag_version_parity(self.tmp, f"v{good_ver}"), [])

    def test_publish_posture_stage_a_and_workspace_hack(self):
        self._write(
            "Cargo.toml",
            "[workspace]\n"
            'members = ["crates/ai-memory-core", "crates/ai-memory-workspace-hack", "."]\n'
            "[workspace.package]\n"
            'version = "1.0.2"\n'
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
        )
        self._write(
            "crates/ai-memory-core/Cargo.toml",
            '[package]\nname = "ai-memory-core"\nversion.workspace = true\npublish = false\n',
        )
        self._write(
            "crates/ai-memory-workspace-hack/Cargo.toml",
            '[package]\nname = "ai-memory-workspace-hack"\nversion.workspace = true\npublish = false\n',
        )
        self.assertEqual(GUARD.check_workspace_publish_posture(self.tmp, stage_a=True), [])

        # Stage A refuses omitted publish = false on an internal crate.
        self._write(
            "crates/ai-memory-core/Cargo.toml",
            '[package]\nname = "ai-memory-core"\nversion.workspace = true\n',
        )
        errs_a = GUARD.check_workspace_publish_posture(self.tmp, stage_a=True)
        self.assertTrue(any("ai-memory-core" in e and "Stage A" in e for e in errs_a), errs_a)
        # Stage B permits ai-memory-core to publish.
        self.assertEqual(GUARD.check_workspace_publish_posture(self.tmp, stage_a=False), [])

        # workspace-hack MUST remain publish = false in BOTH Stage A and Stage B.
        self._write(
            "crates/ai-memory-core/Cargo.toml",
            '[package]\nname = "ai-memory-core"\nversion.workspace = true\npublish = false\n',
        )
        self._write(
            "crates/ai-memory-workspace-hack/Cargo.toml",
            '[package]\nname = "ai-memory-workspace-hack"\nversion.workspace = true\npublish = true\n',
        )
        errs_b = GUARD.check_workspace_publish_posture(self.tmp, stage_a=False)
        self.assertTrue(any("ai-memory-workspace-hack" in e for e in errs_b), errs_b)

    def test_android_page_size_flags_and_elf_align(self):
        self.assertEqual(
            GUARD.check_android_page_size_flags("-C link-arg=-Wl,-z,max-page-size=16384"),
            [],
        )
        self.assertEqual(
            GUARD.check_android_page_size_flags("-C link-arg=-Wl,-z,max-page-size=0x10000"),
            [],
        )
        self.assertTrue(GUARD.check_android_page_size_flags("-C opt-level=3"))
        self.assertTrue(GUARD.check_android_page_size_flags("-Wl,-z,max-page-size=4096"))
        self.assertTrue(GUARD.check_android_page_size_flags("-Wl,-z,max-page-size=20000"))
        self.assertTrue(GUARD.check_android_page_size_flags("-Wl,-z,max-page-size=bogus"))
        # Commented-out flags must NOT satisfy the check.
        self.assertTrue(
            GUARD.check_android_page_size_flags(
                '# rustflags = ["-C", "link-arg=-Wl,-z,max-page-size=16384"]\n'
            )
        )
        self.assertTrue(
            GUARD.check_android_page_size_flags(
                'rustflags = ["-C", "link-arg=-Wl,-z,max-page-size=4096"] # max-page-size=16384\n'
            )
        )
        # Active flag with trailing comment still passes.
        self.assertEqual(
            GUARD.check_android_page_size_flags(
                'rustflags = ["-C", "link-arg=-Wl,-z,max-page-size=16384"] # 16 KB page\n'
            ),
            [],
        )
        # Non-linker Python integer literals and Unicode digits must be rejected.
        for bad_lit in (
            "16_384",
            "0x4_000",
            "0b100000000000000",
            "0o40000",
            "040000",
            "+16384",
            "-16384",
            "\u0661\u0666\u0663\u0668\u0664",
        ):
            with self.subTest(bad_lit=bad_lit):
                self.assertTrue(
                    GUARD.check_android_page_size_flags(f"-Wl,-z,max-page-size={bad_lit}")
                )

        good_readelf = (
            "Program Headers:\n"
            "  Type  Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align\n"
            "  LOAD  0x000000 0x00000000 0x00000000 0x01000 0x01000 R   0x4000\n"
            "  LOAD  0x004000 0x00004000 0x00004000 0x02000 0x02000 R E 0x10000\n"
        )
        self.assertEqual(GUARD.check_android_elf_load_align(good_readelf), [])

        bad_readelf = (
            "Program Headers:\n"
            "  LOAD  0x000000 0x00000000 0x00000000 0x01000 0x01000 R   0x4000\n"
            "  LOAD  0x001000 0x00001000 0x00001000 0x02000 0x02000 R E 0x1000\n"
        )
        errs = GUARD.check_android_elf_load_align(bad_readelf)
        self.assertEqual(len(errs), 1, errs)
        self.assertIn("0x1000", errs[0])

        # Wrapped 2-line 64-bit readelf -l (without -W): must stitch continuation
        # line and inspect Align (0x1000), NEVER PhysAddr (0x10000).
        wrapped_bad = (
            "Program Headers:\n"
            "  Type           Offset             VirtAddr           PhysAddr\n"
            "                 FileSiz            MemSiz              Flags  Align\n"
            "  LOAD           0x0000000000010000 0x0000000000010000 0x0000000000010000\n"
            "                 0x0000000000002000 0x0000000000002000  R E    0x1000\n"
        )
        errs_wbad = GUARD.check_android_elf_load_align(wrapped_bad)
        self.assertEqual(len(errs_wbad), 1, errs_wbad)
        self.assertIn("0x1000", errs_wbad[0])

        wrapped_good = (
            "Program Headers:\n"
            "  LOAD           0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
            "                 0x0000000000002000 0x0000000000002000  R E    0x4000\n"
        )
        self.assertEqual(GUARD.check_android_elf_load_align(wrapped_good), [])

        # Tab-delimited LOAD segment with bad alignment must NOT be skipped.
        tab_bad = (
            "  LOAD  0x000000 0x00000000 0x00000000 0x01000 0x01000 R   0x4000\n"
            "  LOAD\t0x001000\t0x00001000\t0x00001000\t0x02000\t0x02000\tR E\t0x1000\n"
        )
        errs_tab = GUARD.check_android_elf_load_align(tab_bad)
        self.assertEqual(len(errs_tab), 1, errs_tab)
        self.assertIn("0x1000", errs_tab[0])

        # Non-power-of-two alignments must be rejected.
        for non_pow2 in ("0x5000", "0x6000", "20000"):
            with self.subTest(non_pow2=non_pow2):
                line = f"  LOAD  0x000000 0x00000000 0x00000000 0x01000 0x01000 R   {non_pow2}\n"
                errs_np2 = GUARD.check_android_elf_load_align(line)
                self.assertEqual(len(errs_np2), 1, errs_np2)
                self.assertIn("power of two", errs_np2[0])

        # Underscore, signed, binary/octal, and Unicode alignments must be rejected.
        for bad_align in ("0x4_000", "16_384", "+0x4000", "0b100000000000000", "0o40000", "\u0661\u0666\u0663\u0668\u0664"):
            with self.subTest(bad_align=bad_align):
                line = f"  LOAD  0x000000 0x00000000 0x00000000 0x01000 0x01000 R   {bad_align}\n"
                errs_ba = GUARD.check_android_elf_load_align(line)
                self.assertEqual(len(errs_ba), 1, errs_ba)
                self.assertIn("unparseable", errs_ba[0])

        # Unparseable-line diagnostic must be preserved even when load_count == 0.
        trunc = "  LOAD  0x000000 0x00000000 0x00000000\n"
        errs_trunc = GUARD.check_android_elf_load_align(trunc)
        self.assertEqual(len(errs_trunc), 1, errs_trunc)
        self.assertIn("unparseable ELF LOAD segment line", errs_trunc[0])

        self.assertTrue(GUARD.check_android_elf_load_align("Program Headers:\n"))

    def test_dockerfile_accepts_single_crate_hybrid_and_workspace_copy(self):
        live_docker = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        copy_src_line = f"COPY {SRC}/ {SRC}/"
        self.assertIn(copy_src_line, live_docker)
        # Derive a single-crate Dockerfile fixture by stripping COPY crates/ crates/.
        base_docker = live_docker.replace("COPY crates/ crates/\n", "", 1)

        # Single-crate layout passes all pins.
        rep = GUARD.Report()
        GUARD.check_dockerfile(base_docker, rep)
        self.assertEqual(rep.errors, [])
        self.assertEqual(GUARD.check_dockerfile_workspace_copy(base_docker, has_workspace=False), [])
        self.assertTrue(GUARD.check_dockerfile_workspace_copy(base_docker, has_workspace=True))

        # Hybrid layout (keeps root source copy + adds COPY crates/ crates/) passes.
        hybrid = base_docker.replace(copy_src_line, copy_src_line + "\nCOPY crates/ crates/", 1)
        rep_h = GUARD.Report()
        GUARD.check_dockerfile(hybrid, rep_h)
        self.assertEqual(rep_h.errors, [])
        self.assertEqual(GUARD.check_dockerfile_workspace_copy(hybrid, has_workspace=True), [])

        # Pure workspace layout (COPY crates/ crates/ instead of root source copy) passes.
        ws_only = base_docker.replace(copy_src_line, "COPY crates/ crates/", 1)
        rep_w = GUARD.Report()
        GUARD.check_dockerfile(ws_only, rep_w)
        self.assertEqual(rep_w.errors, [])
        self.assertEqual(GUARD.check_dockerfile_workspace_copy(ws_only, has_workspace=True), [])

        # Security/shape pins remain strictly enforced with COPY crates/ crates/.
        no_lock = hybrid.replace("COPY Cargo.toml Cargo.lock ./\n", "", 1)
        rep_nl = GUARD.Report()
        GUARD.check_dockerfile(no_lock, rep_nl)
        self.assertTrue(rep_nl.errors)

        bad_env = hybrid.replace("COPY crates/ crates/\n", "COPY crates/ crates/\nENV BASH_ENV=/build/x\n", 1)
        rep_env = GUARD.Report()
        GUARD.check_dockerfile(bad_env, rep_env)
        self.assertTrue(rep_env.errors)

    def test_run_guard_workspace_dockerfile_copy_end_to_end(self):
        ws_root = self.tmp / "ws-guard-e2e"
        GUARD.mk_root(REPO_ROOT, ws_root)
        # Strip COPY crates/ crates/ from the copied live Dockerfile to simulate missing copy.
        docker_path = ws_root / "Dockerfile"
        copy_src_line = f"COPY {SRC}/ {SRC}/"
        single_crate_docker = docker_path.read_text(encoding="utf-8").replace(
            "COPY crates/ crates/\n", "", 1
        )
        docker_path.write_text(single_crate_docker, encoding="utf-8")

        (ws_root / "crates" / "ai-memory-core").mkdir(parents=True, exist_ok=True)
        member_toml = ws_root / "crates" / "ai-memory-core" / "Cargo.toml"
        member_toml.write_text(
            '[package]\nname = "ai-memory-core"\nversion = "1.0.2"\npublish = false\n',
            encoding="utf-8",
        )
        (ws_root / "Cargo.toml").write_text(
            "[workspace]\n"
            'resolver = "3"\n'
            'members = ["crates/ai-memory-core", "."]\n'
            "[workspace.package]\n"
            'version = "1.0.2"\n'
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
            encoding="utf-8",
        )
        errors_missing, _ = GUARD.run_guard(ws_root)
        self.assertTrue(
            any("COPY crates/ crates/" in e for e in errors_missing),
            errors_missing,
        )

        self.assertIn(copy_src_line, single_crate_docker)
        docker_path.write_text(
            single_crate_docker.replace(copy_src_line, copy_src_line + "\nCOPY crates/ crates/", 1),
            encoding="utf-8",
        )
        errors_ok, _ = GUARD.run_guard(ws_root)
        self.assertEqual(errors_ok, [])

        # Stage B permits internal crates/* members to omit `publish = false` (crates.io workspace publish),
        # while `ai-memory-workspace-hack` remains unconditionally forbidden from publishing.
        member_toml.write_text(
            '[package]\nname = "ai-memory-core"\nversion = "1.0.3"\n',
            encoding="utf-8",
        )
        errors_pub, _ = GUARD.run_guard(ws_root)
        self.assertEqual(errors_pub, [])

        hack_toml = ws_root / "crates" / "ai-memory-workspace-hack" / "Cargo.toml"
        hack_toml.parent.mkdir(parents=True, exist_ok=True)
        hack_toml.write_text(
            '[package]\nname = "ai-memory-workspace-hack"\nversion = "1.0.3"\n',
            encoding="utf-8",
        )
        (ws_root / "Cargo.toml").write_text(
            (ws_root / "Cargo.toml").read_text(encoding="utf-8").replace(
                'members = ["crates/ai-memory-core", "."]',
                'members = ["crates/ai-memory-core", "crates/ai-memory-workspace-hack", "."]',
            ),
            encoding="utf-8",
        )
        errors_hack, _ = GUARD.run_guard(ws_root)
        self.assertTrue(
            any("ai-memory-workspace-hack" in e and "publish = false" in e for e in errors_hack),
            errors_hack,
        )

    def test_run_guard_publish_posture_noop_without_cargo_or_single_crate(self):
        # Absent Cargo.toml (mk_root layout): run_guard() stays a clean no-op for publish posture.
        no_cargo = self.tmp / "guard-no-cargo"
        GUARD.mk_root(REPO_ROOT, no_cargo)
        self.assertFalse((no_cargo / "Cargo.toml").exists())
        errors_absent, _ = GUARD.run_guard(no_cargo)
        self.assertEqual(errors_absent, [])

        # Single-crate Cargo.toml (no [workspace] table): exact no-op.
        (no_cargo / "Cargo.toml").write_text(
            '[package]\nname = "ai-memory"\nversion = "1.0.2"\nedition = "2024"\n',
            encoding="utf-8",
        )
        errors_single, _ = GUARD.run_guard(no_cargo)
        self.assertEqual(errors_single, [])

    def test_run_guard_enforces_publish_posture_even_without_dockerfile(self):
        ws_root = self.tmp / "guard-no-docker"
        GUARD.mk_root(REPO_ROOT, ws_root)
        (ws_root / "Dockerfile").unlink()
        (ws_root / "Cargo.toml").write_text(
            "[workspace]\n"
            'resolver = "3"\n'
            'members = ["crates/ai-memory-core", "crates/ai-memory-workspace-hack", "."]\n'
            "[workspace.package]\n"
            'version = "1.0.2"\n'
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
            encoding="utf-8",
        )
        core_manifest = ws_root / "crates" / "ai-memory-core" / "Cargo.toml"
        core_manifest.parent.mkdir(parents=True, exist_ok=True)
        core_manifest.write_text(
            '[package]\nname = "ai-memory-core"\nversion.workspace = true\n',
            encoding="utf-8",
        )
        hack_manifest = ws_root / "crates" / "ai-memory-workspace-hack" / "Cargo.toml"
        hack_manifest.parent.mkdir(parents=True, exist_ok=True)
        hack_manifest.write_text(
            '[package]\nname = "ai-memory-workspace-hack"\nversion.workspace = true\n',
            encoding="utf-8",
        )
        errors, _ = GUARD.run_guard(ws_root)
        self.assertTrue(any("Dockerfile" in e for e in errors), errors)
        # Stage B allows publishable internal crates/* members, while workspace-hack stays forbidden.
        self.assertFalse(
            any("ai-memory-core" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("ai-memory-workspace-hack" in e and "publish = false" in e for e in errors),
            errors,
        )

    def test_run_guard_passes_when_workspace_members_set_publish_false(self):
        ws_root = self.tmp / "guard-publish-ok"
        GUARD.mk_root(REPO_ROOT, ws_root)
        docker_path = ws_root / "Dockerfile"
        copy_src_line = f"COPY {SRC}/ {SRC}/"
        docker_text = docker_path.read_text(encoding="utf-8")
        docker_path.write_text(
            docker_text.replace(copy_src_line, copy_src_line + "\nCOPY crates/ crates/", 1),
            encoding="utf-8",
        )
        (ws_root / "Cargo.toml").write_text(
            "[workspace]\n"
            'resolver = "3"\n'
            'members = ["crates/ai-memory-core", "crates/ai-memory-workspace-hack", "."]\n'
            "[workspace.package]\n"
            'version = "1.0.2"\n'
            "[package]\n"
            'name = "ai-memory"\n'
            "version.workspace = true\n",
            encoding="utf-8",
        )
        core_manifest = ws_root / "crates" / "ai-memory-core" / "Cargo.toml"
        core_manifest.parent.mkdir(parents=True, exist_ok=True)
        core_manifest.write_text(
            '[package]\nname = "ai-memory-core"\nversion.workspace = true\npublish = false\n',
            encoding="utf-8",
        )
        hack_manifest = ws_root / "crates" / "ai-memory-workspace-hack" / "Cargo.toml"
        hack_manifest.parent.mkdir(parents=True, exist_ok=True)
        hack_manifest.write_text(
            '[package]\nname = "ai-memory-workspace-hack"\nversion.workspace = true\npublish = false\n',
            encoding="utf-8",
        )
        errors, _ = GUARD.run_guard(ws_root)
        self.assertEqual(errors, [])

    def test_run_guard_fails_closed_on_malformed_broken_symlink_or_dir_cargo_toml(self):
        # Malformed Cargo.toml fails closed via InputError both with and without Dockerfile.
        bad_toml = self.tmp / "guard-bad-toml"
        GUARD.mk_root(REPO_ROOT, bad_toml)
        (bad_toml / "Cargo.toml").write_text("[workspace\nnot valid toml =\n", encoding="utf-8")
        with self.assertRaises(GUARD.InputError):
            GUARD.run_guard(bad_toml)
        (bad_toml / "Dockerfile").unlink()
        with self.assertRaises(GUARD.InputError):
            GUARD.run_guard(bad_toml)

        # Broken symlink at Cargo.toml must NOT be silently skipped as absent.
        broken_sym = self.tmp / "guard-broken-symlink"
        GUARD.mk_root(REPO_ROOT, broken_sym)
        (broken_sym / "Cargo.toml").symlink_to(broken_sym / "nonexistent_cargo.toml")
        with self.assertRaises(GUARD.InputError):
            GUARD.run_guard(broken_sym)

        # Directory at Cargo.toml must fail closed via InputError.
        dir_cargo = self.tmp / "guard-dir-cargo"
        GUARD.mk_root(REPO_ROOT, dir_cargo)
        (dir_cargo / "Cargo.toml").mkdir()
        with self.assertRaises(GUARD.InputError):
            GUARD.run_guard(dir_cargo)

    def test_live_repo_guard_and_publish_posture_pass(self):
        errors, declared = GUARD.run_guard(REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertIn("sal-postgres", declared.split(","))
        self.assertEqual(GUARD.check_workspace_publish_posture(REPO_ROOT, stage_a=False), [])

    def test_crate_local_migrations_match_repo_root_byte_for_byte(self):
        crates_dir = REPO_ROOT / "crates"
        checked = 0
        for sql in sorted(crates_dir.glob("*/migrations/*/*.sql")):
            rel = sql.relative_to(sql.parents[2])
            canonical = REPO_ROOT / rel
            self.assertTrue(canonical.is_file(), f"missing canonical migration {canonical}")
            self.assertEqual(
                sql.read_bytes(),
                canonical.read_bytes(),
                f"crate-local migration {sql} drifted from {canonical}",
            )
            checked += 1
        self.assertGreater(checked, 0, "expected crate-local embedded SQL migrations")


if __name__ == "__main__":
    unittest.main()
