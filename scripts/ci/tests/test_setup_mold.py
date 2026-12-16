#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/ci/setup_mold.py (#10749 Phase 0.4).

Run: python3 -I -m unittest discover -s scripts/ci/tests -p 'test_setup_mold.py'
Python 3.12+, standard library only.
"""
import hashlib
import importlib.util
import io
import os
import shutil
import stat
import tarfile
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SCRATCH_ROOT = REPO / ".local-runs"


def _load_setup_mold():
    path = REPO / "scripts" / "ci" / "setup_mold.py"
    spec = importlib.util.spec_from_file_location("setup_mold_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


setup_mold = _load_setup_mold()


class MergedRustflagsTests(unittest.TestCase):
    def test_empty_returns_mold_flag(self):
        self.assertEqual(setup_mold.merged_rustflags(""), "-C link-arg=-fuse-ld=mold")

    def test_preserves_existing_debuginfo_flag(self):
        self.assertEqual(
            setup_mold.merged_rustflags("-C debuginfo=0"),
            "-C debuginfo=0 -C link-arg=-fuse-ld=mold",
        )

    def test_idempotent_when_mold_already_present(self):
        existing = "-C debuginfo=0 -C link-arg=-fuse-ld=mold"
        self.assertEqual(setup_mold.merged_rustflags(existing), existing)


class TarballExtractionTests(unittest.TestCase):
    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="test-setup-mold-", dir=SCRATCH_ROOT))

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_extracts_only_mold_binary_and_creates_ld_mold_symlink(self):
        archive = self.work / "mold.tar.gz"
        arch = "x86_64"
        expected = f"mold-{setup_mold.MOLD_VERSION}-{arch}-linux/bin/mold"
        with tarfile.open(archive, "w:gz") as tf:
            # Path traversal entry must be ignored.
            bad = tarfile.TarInfo("../escape.txt")
            bad_bytes = b"evil"
            bad.size = len(bad_bytes)
            tf.addfile(bad, io.BytesIO(bad_bytes))

            good = tarfile.TarInfo(expected)
            payload = b"#!/bin/sh\necho mold 2.4.1\n"
            good.size = len(payload)
            tf.addfile(good, io.BytesIO(payload))

        bin_dir = self.work / "bin"
        extracted = setup_mold._extract_mold_from_tarball(archive, arch, bin_dir)
        self.assertEqual(extracted, str(bin_dir / "mold"))
        self.assertTrue((bin_dir / "mold").is_file())
        self.assertTrue((bin_dir / "ld.mold").is_symlink())
        self.assertFalse((self.work / "escape.txt").exists())
        mode = os.stat(bin_dir / "mold").st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR))

    def test_verify_sha256_rejects_mismatch(self):
        sample = self.work / "sample.bin"
        payload = b"hello mold"
        sample.write_bytes(payload)
        self.assertFalse(setup_mold.verify_sha256(sample, "0" * 64))
        self.assertTrue(setup_mold.verify_sha256(sample, hashlib.sha256(payload).hexdigest()))

    def test_extract_does_not_follow_preexisting_symlink_at_dest(self):
        archive = self.work / "mold.tar.gz"
        arch = "x86_64"
        expected = f"mold-{setup_mold.MOLD_VERSION}-{arch}-linux/bin/mold"
        with tarfile.open(archive, "w:gz") as tf:
            good = tarfile.TarInfo(expected)
            payload = b"#!/bin/sh\necho mold 2.4.1\n"
            good.size = len(payload)
            tf.addfile(good, io.BytesIO(payload))

        victim = self.work / "victim.txt"
        victim.write_bytes(b"original-untouched")
        bin_dir = self.work / "bin"
        bin_dir.mkdir()
        (bin_dir / "mold").symlink_to(victim)

        extracted = setup_mold._extract_mold_from_tarball(archive, arch, bin_dir)
        self.assertEqual(extracted, str(bin_dir / "mold"))
        self.assertEqual(victim.read_bytes(), b"original-untouched")
        self.assertFalse((bin_dir / "mold").is_symlink())

    def test_https_redirect_handler_rejects_http_downgrade(self):
        handler = setup_mold._HttpsOnlyRedirectHandler()
        req = urllib.request.Request("https://github.com/rui314/mold/releases/download/v2.4.1/mold.tar.gz")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://example.invalid/mold.tar.gz")

    def test_download_https_bounded_rejects_oversized_payload(self):
        class _FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                self.close()

        class _FakeOpener:
            def open(self, _req, timeout=None):
                return _FakeResp(b"x" * 2048)

        dest = self.work / "big.tar.gz"
        with mock.patch.object(setup_mold.urllib.request, "build_opener", return_value=_FakeOpener()):
            with self.assertRaises(ValueError):
                setup_mold._download_https_bounded("https://github.com/example.tar.gz", dest, max_bytes=1024)


class MainBehaviourTests(unittest.TestCase):
    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="test-setup-mold-main-", dir=SCRATCH_ROOT))
        self.github_env = self.work / "github_env"
        self.github_path = self.work / "github_path"
        self.github_env.write_text("", encoding="utf-8")
        self.github_path.write_text("", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.work, ignore_errors=True)

    def test_non_linux_skips_without_modifying_env(self):
        with mock.patch.object(setup_mold.sys, "platform", "darwin"):
            rc = setup_mold.main([
                "--github-env", str(self.github_env),
                "--github-path", str(self.github_path),
                "--work-dir", str(self.work),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(self.github_env.read_text(encoding="utf-8"), "")
        self.assertEqual(self.github_path.read_text(encoding="utf-8"), "")

    def test_preinstalled_mold_preserves_rustflags(self):
        with (
            mock.patch.object(setup_mold.sys, "platform", "linux"),
            mock.patch.object(setup_mold.shutil, "which", side_effect=lambda name: "/usr/bin/" + name),
            mock.patch.object(setup_mold, "verify_mold_binary", return_value="mold 2.30.0"),
            mock.patch.dict(os.environ, {"RUSTFLAGS": "-C debuginfo=0"}, clear=False),
        ):
            rc = setup_mold.main([
                "--github-env", str(self.github_env),
                "--github-path", str(self.github_path),
                "--work-dir", str(self.work),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(
            self.github_env.read_text(encoding="utf-8").strip(),
            "RUSTFLAGS=-C debuginfo=0 -C link-arg=-fuse-ld=mold",
        )

    def test_unavailable_mold_falls_back_safely_with_exit_zero(self):
        with (
            mock.patch.object(setup_mold.sys, "platform", "linux"),
            mock.patch.object(setup_mold.shutil, "which", return_value=None),
            mock.patch.dict(os.environ, {"RUNNER_ENVIRONMENT": "self-hosted", "RUSTFLAGS": ""}, clear=False),
        ):
            rc = setup_mold.main([
                "--github-env", str(self.github_env),
                "--github-path", str(self.github_path),
                "--work-dir", str(self.work),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(self.github_env.read_text(encoding="utf-8"), "")

    def test_mold_without_discoverable_ld_mold_falls_back_cleanly(self):
        with (
            mock.patch.object(setup_mold.sys, "platform", "linux"),
            mock.patch.object(
                setup_mold.shutil,
                "which",
                side_effect=lambda name: "/usr/bin/mold" if name == "mold" else None,
            ),
            mock.patch.object(setup_mold, "verify_mold_binary", return_value="mold 2.30.0"),
            mock.patch.dict(os.environ, {"RUSTFLAGS": "", "RUNNER_TEMP": ""}, clear=False),
        ):
            rc = setup_mold.main(["--github-env", str(self.github_env)])
        self.assertEqual(rc, 0)
        self.assertEqual(self.github_env.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
