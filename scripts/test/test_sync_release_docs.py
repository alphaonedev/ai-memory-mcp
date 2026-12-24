"""Unit tests for scripts/release/sync_release_docs.py."""

from __future__ import annotations

import importlib.util
import pathlib
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "release" / "sync_release_docs.py"
SCRATCH_ROOT = REPO_ROOT / ".local-runs" / "sync-docs-unit-tests"


def _load_srd():
    spec = importlib.util.spec_from_file_location("sync_release_docs", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


srd = _load_srd()


class SyncReleaseDocsTests(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="sync_docs_test_", dir=str(SCRATCH_ROOT)))
        (self.tmp / "docs").mkdir()
        (self.tmp / "Cargo.toml").write_text('[package]\nname = "ai-memory"\nversion = "1.0.3"\n', encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detects_and_fixes_current_release_markers_while_preserving_history(self) -> None:
        (self.tmp / "docs" / "index.html").write_text(
            '<a class="pill-top" href="https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.2">'
            '<span class="d"></span> Open Source &middot; Apache License 2.0 &middot; v1.0.2 (Patch 2) RELEASED</a>\n'
            '<span class="rigor-note">Self-assessed &middot; Signed tag '
            '<a href="https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.2"><code>v1.0.2</code></a> '
            '(<code>384c42425</code> &middot; drop-in over <code>v1.0.1</code>)</span>\n'
            '<a class="btn primary" href="#install">Install v1.0.2</a>\n'
            '<div>v1.0.2 bare-metal: PG 19.0 4-hop CTE 1.74 ms</div>\n'
            '<li><b>v1.0.2 Patch 2 PUBLISHED (2026-12-18):</b> 92.72% global coverage</li>\n',
            encoding="utf-8",
        )
        (self.tmp / "docs" / "docker-deployment.html").write_text(
            '<a class="brand" href="./">ai-memory v1.0.2 (Patch 2)</a>\n'
            'docker pull ghcr.io/alphaonedev/ai-memory:1.0.2\n',
            encoding="utf-8",
        )
        (self.tmp / "docs" / "whats-new-v10.html").write_text(
            "<h1>What's New in v1.0.2</h1>\n",
            encoding="utf-8",
        )

        # Check fails before apply
        findings, _ = srd.run(self.tmp, "1.0.3", "Patch 3", "95d65e029", apply=False, docs_only=True)
        rules = {f.rule for f in findings}
        self.assertIn("hero-pill-released", rules)
        self.assertIn("install-cta", rules)
        self.assertIn("docker-ghcr-tag", rules)
        self.assertIn("whats-new-missing-release-section", rules)

        # Apply syncs markers cleanly
        _, changed = srd.run(self.tmp, "1.0.3", "Patch 3", "95d65e029", apply=True, docs_only=True)
        self.assertEqual(changed, 2)

        idx = (self.tmp / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn("v1.0.3 (Patch 3) RELEASED", idx)
        self.assertIn("Install v1.0.3", idx)
        # Historical lines preserved untouched!
        self.assertIn("v1.0.2 bare-metal: PG 19.0 4-hop CTE 1.74 ms", idx)
        self.assertIn("v1.0.2 Patch 2 PUBLISHED (2026-12-18)", idx)

        doc = (self.tmp / "docs" / "docker-deployment.html").read_text(encoding="utf-8")
        self.assertIn("ai-memory v1.0.3 (Patch 3)", doc)
        self.assertIn("ghcr.io/alphaonedev/ai-memory:1.0.3", doc)

        # Adding v1.0.3 to whats-new-v10.html makes check return 0 findings
        (self.tmp / "docs" / "whats-new-v10.html").write_text(
            "<h1>What's New in v1.0.3 &amp; v1.0.2</h1>\n",
            encoding="utf-8",
        )
        remaining, _ = srd.run(self.tmp, "1.0.3", "Patch 3", "95d65e029", apply=False, docs_only=True)
        self.assertEqual(remaining, [])

    def test_reads_cargo_version(self) -> None:
        self.assertEqual(srd.read_cargo_version(self.tmp), "1.0.3")
        self.assertEqual(srd.default_patch_label("1.0.3"), "Patch 3")
        self.assertEqual(srd.default_patch_label("1.1.0"), "GA")


if __name__ == "__main__":
    unittest.main()
