#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Issue #10799: unit tests (with red mutant) for check_docs_no_remote_origins.py."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
GATE_PATH = ROOT / 'scripts/ci/check_docs_no_remote_origins.py'


def _load_gate():
    spec = importlib.util.spec_from_file_location('check_docs_no_remote_origins', GATE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GATE = _load_gate()


class CheckDocsNoRemoteOrigins10799Tests(unittest.TestCase):
    def test_10799_repo_docs_have_zero_remote_origins(self):
        count, violations = GATE.scan_repo(ROOT)
        self.assertGreaterEqual(count, 90)
        self.assertEqual(violations, [], [v.format() for v in violations])

    def test_10799_refuses_remote_links_scripts_styles_and_css_imports(self):
        hostile_html = [
            ('<link rel="preconnect" href="https://fonts.googleapis.com">', 'fonts.googleapis.com'),
            ('<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>', 'fonts.gstatic.com'),
            ('<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Archivo">', 'fonts.googleapis.com'),
            ('<link rel="stylesheet" href="//cdn.example/app.css">', 'protocol-relative'),
            ('<link rel="preload" as="font" href="https://cdn.example/font.woff2">', 'cdn.example'),
            ('<link rel="dns-prefetch" href="https://fonts.gstatic.com">', 'fonts.gstatic.com'),
            ('<link rel="stylesheet" href="&#104;ttps://fonts.googleapis.com/css">', 'fonts.googleapis.com'),
            ('<link rel="stylesheet" href="data:text/css,body{}">', 'data'),
            ('<script src="https://cdn.example/app.js"></script>', 'cdn.example'),
            ('<script src="//cdn.example/app.js"></script>', 'protocol-relative'),
            ('<style>@import url("https://fonts.googleapis.com/css2?family=X");</style>', 'fonts.googleapis.com'),
            ('<style>@font-face { src: url(https://cdn.example/f.woff2); }</style>', 'cdn.example'),
            ('<div style="background: url(\'https://tracker.example/p.png\')"></div>', 'tracker.example'),
        ]
        for snippet, expected in hostile_html:
            with self.subTest(snippet=snippet):
                hits = GATE.scan_html(snippet, 'docs/hostile.html')
                self.assertGreaterEqual(len(hits), 1, f'expected violation for {snippet}')
                self.assertTrue(any(expected in h.reason for h in hits), [h.format() for h in hits])

        css_hits = GATE.scan_css(
            "@import url('https://fonts.googleapis.com/css2?family=Archivo');\n",
            'docs/assets/bad.css',
        )
        self.assertEqual(len(css_hits), 1)
        self.assertIn('fonts.googleapis.com', css_hits[0].reason)

    def test_10799_allows_local_assets_canonical_anchors_and_css_comments(self):
        safe_html = """<!doctype html>
<html><head>
<link rel="canonical" href="https://alphaonedev.github.io/ai-memory-mcp/">
<link rel="stylesheet" href="assets/site-theme.css">
<script src="app.js"></script>
<style>
/* @import url('https://fonts.googleapis.com/css2?family=Ignored'); */
body { font-family: system-ui, sans-serif; }
</style>
</head><body>
<a href="https://github.com/alphaonedev/ai-memory-mcp">GitHub</a>
</body></html>
"""
        self.assertEqual(GATE.scan_html(safe_html, 'docs/safe.html'), [])

    def test_10799_main_fails_closed_on_empty_dir_and_hits(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp) / 'docs'
            docs.mkdir()
            self.assertEqual(GATE.main(['--docs-dir', str(docs)]), 2)

            (docs / 'bad.html').write_text(
                '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Archivo">\n'
            )
            self.assertEqual(GATE.main(['--docs-dir', str(docs)]), 1)

    def test_10799_red_mutant_dropping_origin_check_misses_violation(self):
        hostile = '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Archivo">'
        self.assertEqual(len(GATE.scan_html(hostile, 'docs/mutant.html')), 1)
        with mock.patch.object(GATE, 'check_remote_origin', return_value=None):
            mutant_hits = GATE.scan_html(hostile, 'docs/mutant.html')
        self.assertEqual(mutant_hits, [], 'mutant must prove check_remote_origin is load-bearing')


if __name__ == '__main__':
    unittest.main()
