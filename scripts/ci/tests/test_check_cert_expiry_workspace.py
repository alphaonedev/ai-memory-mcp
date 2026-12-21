# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Workspace-readiness tests for scripts/check_cert_expiry.py (cert section 7 / F7).

Verifies that moving federation-wire code or AI_MEMORY_FED_* identifiers from
the legacy single-crate layout into workspace crates under crates/*/src/ preserves
exact fail-closed watch coverage and multiset parity, while keeping the current
single-crate tree green.

Run:
    python3 -B -I -m unittest scripts/ci/tests/test_check_cert_expiry_workspace.py
"""

import datetime
import importlib.util
import os
import posixpath
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GATE_PATH = REPO_ROOT / "scripts" / "check_cert_expiry.py"
SRC = "src"


def _load_gate():
    spec = importlib.util.spec_from_file_location("check_cert_expiry_ws_test", GATE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GATE = _load_gate()


def _scratch_root():
    env_tmp = os.environ.get("TMPDIR")
    if env_tmp:
        root = Path(env_tmp)
        root.mkdir(parents=True, exist_ok=True)
        return str(root)
    fallback = REPO_ROOT / ".local-runs" / "tmp"
    fallback.mkdir(parents=True, exist_ok=True)
    return str(fallback)


class _ScratchRepo:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._git("init", "-b", "main")
        self._git("config", "user.name", "Test")
        self._git("config", "user.email", "selftest@localhost")
        self._git("config", "commit.gpgsign", "false")

    def _git(self, *args):
        proc = subprocess.run(
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"git {args} failed: {proc.stderr}")
        return proc.stdout.strip()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def remove(self, rel):
        (self.root / rel).unlink()

    def commit(self, msg):
        self._git("add", "-A")
        self._git("commit", "-m", msg)
        return self._git("rev-parse", "HEAD")


def _void_cert_doc(amendment_paths=()):
    body = (
        "# Enterprise Federation Certification\n"
        "\n"
        "> ## STATUS — **VOID as of 2026-11-13**\n"
        "\n"
        "Placeholder doc for workspace cert-expiry tests.\n"
        "\n"
        f"{GATE.LEDGER_MARKER}\n"
    )
    if amendment_paths:
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        body += f"\n### Amendment {today}\n\n"
        for p in sorted(amendment_paths):
            body += f"- path: {p}\n"
    return body


class CheckCertExpiryWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cert-exp-ws.", dir=_scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def test_is_watched_path_legacy_and_workspace(self):
        watched = (
            posixpath.join(SRC, "federation"),
            posixpath.join(SRC, "federation", "mod.rs"),
            posixpath.join(SRC, "handlers", "federation_receive.rs"),
            posixpath.join(SRC, "handlers", "federation_receive", "sub.rs"),
            posixpath.join(SRC, "handlers", "federation_signing_check.rs"),
            posixpath.join(SRC, "handlers", "federation_signing_check", "sub.rs"),
            posixpath.join("crates/ai-memory-federation", SRC),
            posixpath.join("crates/ai-memory-federation", SRC, "sync.rs"),
            posixpath.join("crates/ai-memory-federation", SRC, "nested", "wire.rs"),
            posixpath.join("crates/other-crate", SRC, "federation"),
            posixpath.join("crates/other-crate", SRC, "federation.rs"),
            posixpath.join("crates/other-crate", SRC, "federation", "wire.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "federation.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "handlers", "federation_receive.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "handlers", "federation_receive", "x.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "handlers", "federation_signing_check.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "federation_wiring.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "federation_routes", "mod.rs"),
            posixpath.join("crates/ai-memory-server", SRC, "handlers", "federation_receive.rs"),
            posixpath.join("crates/ai-memory-server", SRC, "handlers", "federation_receive", "ingest.rs"),
            posixpath.join("crates/ai-memory-server", SRC, "handlers", "federation_signing_check.rs"),
            posixpath.join("crates/ai-memory-gateway", SRC, "federation_signing_check", "verify.rs"),
            posixpath.join("crates/ai-memory-edge", SRC, "federation", "wire.rs"),
            posixpath.join("crates/enterprise-federation", SRC, "transport.rs"),
        )
        for path in watched:
            with self.subTest(watched=path):
                self.assertTrue(GATE.is_watched_path(path), path)

        unwatched = (
            posixpath.join(SRC, "config.rs"),
            posixpath.join(SRC, "federation_other.rs"),
            posixpath.join(SRC, "handlers", "federation_receive_other.rs"),
            posixpath.join("crates/ai-memory-core", SRC, "lib.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "handlers", "health.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "handlers", "federation_receive_extra.rs"),
            posixpath.join("crates/ai-memory-server", SRC, "handlers", "health.rs"),
            posixpath.join("crates/ai-memory-server", SRC, "handlers", "federation_receive_extra.rs"),
            posixpath.join("crates/ai-memory-store", SRC, "storage", "federation_merge.rs"),
            posixpath.join("crates/other-crate", SRC, "federation.rs", "extra.rs"),
            posixpath.join("crates/a/b", SRC, "federation", "wire.rs"),
            posixpath.join("crates/a/b", SRC, "federation.rs"),
            f"crates/..//{SRC}/federation.rs",
            f"crates/../{SRC}/federation.rs",
            f"crates/./{SRC}/federation.rs",
            "crates/ai-memory-federation/Cargo.toml",
            "docs/README.md",
        )
        for path in unwatched:
            with self.subTest(unwatched=path):
                self.assertFalse(GATE.is_watched_path(path), path)

    def test_touching_workspace_fed_paths_expires_cert_without_amendment(self):
        for rel in (
            posixpath.join("crates/ai-memory-federation", SRC, "sync.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "handlers", "federation_receive.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "federation_routes.rs"),
            posixpath.join("crates/ai-memory-http", SRC, "federation.rs"),
            posixpath.join("crates/ai-memory-custom", SRC, "federation.rs"),
            posixpath.join("crates/ai-memory-custom", SRC, "federation", "frame.rs"),
            posixpath.join("crates/ai-memory-server", SRC, "handlers", "federation_receive.rs"),
            posixpath.join("crates/ai-memory-gateway", SRC, "federation_signing_check", "verify.rs"),
            posixpath.join("crates/ai-memory-edge", SRC, "federation", "wire.rs"),
        ):
            with self.subTest(path=rel):
                sub = self.tmp / rel.replace("/", "_")
                fx = _ScratchRepo(sub)
                fx.write(GATE.CERT_DOC, _void_cert_doc())
                fx.write(rel, "pub fn wire() {}\n")
                base = fx.commit("base")

                fx.write(rel, "pub fn wire() { /* changed */ }\n")
                head = fx.commit("mutate wire")
                ok, text = GATE.check_change(fx.root, base, head)
                self.assertFalse(ok, text)
                self.assertIn(rel, text)
                self.assertIn("federation-wire surface changed", text)

                fx.write(GATE.CERT_DOC, _void_cert_doc(amendment_paths=[rel]))
                amended = fx.commit("amend cert")
                ok_amended, text_amended = GATE.check_change(fx.root, base, amended)
                self.assertTrue(ok_amended, text_amended)

    def test_fed_id_move_to_workspace_crate_preserves_multiset_parity(self):
        fx = _ScratchRepo(self.tmp / "fed-id-move")
        line = 'pub const FED_FLAG: &str = "AI_MEMORY_FED_WS_TEST";\n'
        old_path = posixpath.join(SRC, "cfg.rs")
        new_path = posixpath.join("crates/ai-memory-core", SRC, "cfg.rs")

        fx.write(GATE.CERT_DOC, _void_cert_doc())
        fx.write(old_path, line)
        base = fx.commit("base")

        # Move exact identifier-bearing line from root source tree into a workspace crate.
        fx.remove(old_path)
        fx.write(new_path, "    " + line)
        moved = fx.commit("move line to workspace crate")
        ok_move, text_move = GATE.check_change(fx.root, base, moved)
        self.assertTrue(ok_move, text_move)

        # Deleting the moved identifier inside crates/*/src/ must fail closed.
        fx.write(new_path, "// deleted\n")
        deleted = fx.commit("delete identifier in workspace crate")
        ok_del, text_del = GATE.check_change(fx.root, moved, deleted)
        self.assertFalse(ok_del, text_del)
        self.assertIn("AI_MEMORY_FED_WS_TEST", text_del)

    def test_workspace_only_tree_scans_fed_ids_without_root_src(self):
        fx = _ScratchRepo(self.tmp / "ws-only")
        cfg_rel = posixpath.join("crates/ai-memory-core", SRC, "sub", "env.rs")
        fx.write(GATE.CERT_DOC, _void_cert_doc())
        fx.write(cfg_rel, 'pub const A: &str = "AI_MEMORY_FED_ONE";\n')
        base = fx.commit("base")

        # Adding a new identifier under crates/*/src/** fails closed even with no root src dir.
        fx.write(cfg_rel, 'pub const A: &str = "AI_MEMORY_FED_ONE";\npub const B: &str = "AI_MEMORY_FED_TWO";\n')
        added = fx.commit("add fed id")
        ok_add, text_add = GATE.check_change(fx.root, base, added)
        self.assertFalse(ok_add, text_add)
        self.assertIn("AI_MEMORY_FED_TWO", text_add)

        # Check path-extraction returns exact counts.
        counts = GATE.extract_fed_id_counts(fx.root, added)
        self.assertEqual(counts[("AI_MEMORY_FED_ONE", 'pub const A: &str = "AI_MEMORY_FED_ONE";')], 1)
        self.assertEqual(counts[("AI_MEMORY_FED_TWO", 'pub const B: &str = "AI_MEMORY_FED_TWO";')], 1)

    def test_live_repo_passes_check_cert_expiry(self):
        rc, out, err = GATE.run_gate(REPO_ROOT, {})
        self.assertEqual(rc, 0, out + err)


if __name__ == "__main__":
    unittest.main()
