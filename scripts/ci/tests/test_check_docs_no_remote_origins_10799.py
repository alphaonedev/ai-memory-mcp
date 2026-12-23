#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Issue #10799: unit tests (with red mutant) for check_docs_no_remote_origins.py."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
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


def _init_git_repo(root: Path) -> None:
    subprocess.run(['git', 'init', '-q'], cwd=root, check=True, capture_output=True)
    subprocess.run(['git', 'config', 'user.email', 'test@example.invalid'], cwd=root, check=True, capture_output=True)
    subprocess.run(['git', 'config', 'user.name', 'Test'], cwd=root, check=True, capture_output=True)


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
            ('<link rel="prefetch" href="https://cdn.example/next.js">', 'cdn.example'),
            ('<link rel="prerender" href="https://cdn.example/next.html">', 'cdn.example'),
            ('<link rel="dns-prefetch" href="https://fonts.gstatic.com">', 'fonts.gstatic.com'),
            ('<link rel="stylesheet" href="&#104;ttps://fonts.googleapis.com/css">', 'fonts.googleapis.com'),
            ('<link rel="stylesheet" href="data:text/css,body{}">', 'data'),
            ('<script src="https://cdn.example/app.js"></script>', 'cdn.example'),
            ('<script src="//cdn.example/app.js"></script>', 'protocol-relative'),
            ('<iframe src="https://evil.example/frame.html"></iframe>', 'evil.example'),
            ('<iframe src="data:text/html,hi"></iframe>', 'data'),
            ('<embed src="https://evil.example/embed.bin">', 'evil.example'),
            ('<object data="https://evil.example/obj.pdf"></object>', 'evil.example'),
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

    def test_10799_f1_duplicate_attributes_check_every_value_and_rel_union(self):
        cases = [
            ('<link rel="stylesheet" href="https://evil.example/a.css" href="local.css">', 'evil.example'),
            ('<link rel="stylesheet" href="local.css" href="https://evil.example/b.css">', 'evil.example'),
            ('<link rel="stylesheet" rel="alternate" href="https://evil.example/c.css">', 'evil.example'),
            ('<link rel="alternate" rel="stylesheet" href="https://evil.example/d.css">', 'evil.example'),
            ('<script src="https://evil.example/a.js" src="local.js"></script>', 'evil.example'),
            ('<script src="local.js" src="https://evil.example/b.js"></script>', 'evil.example'),
            ('<iframe src="https://evil.example/f.html" src="local.html"></iframe>', 'evil.example'),
            ('<embed src="https://evil.example/e.bin" src="local.bin">', 'evil.example'),
            ('<object data="https://evil.example/o.pdf" data="local.pdf"></object>', 'evil.example'),
        ]
        for snippet, expected in cases:
            with self.subTest(snippet=snippet):
                hits = GATE.scan_html(snippet, 'docs/dup.html')
                self.assertGreaterEqual(len(hits), 1, f'expected violation for {snippet}')
                self.assertTrue(any(expected in h.reason for h in hits), [h.format() for h in hits])

        # Control: neither rel token is in CHECKED_LINK_RELS.
        safe_dup = '<link rel="alternate" rel="canonical" href="https://alphaonedev.github.io/ai-memory-mcp/">'
        self.assertEqual(GATE.scan_html(safe_dup, 'docs/dup-safe.html'), [])

    def test_10799_f3_css_comments_preserve_separation_and_import_no_ws(self):
        cases = [
            ('@import/*x*/"https://fonts.googleapis.com/css2?family=X";', 1, 'fonts.googleapis.com'),
            ('@import/*x*/url(https://cdn.example/a.css);', 1, 'cdn.example'),
            ('@import"https://cdn.example/b.css";', 1, 'cdn.example'),
            ("@import'https://cdn.example/c.css';", 1, 'cdn.example'),
            ('@importurl("https://cdn.example/d.css");', 1, 'cdn.example'),
            ('/* line1\nline2 */\n@import "https://cdn.example/e.css";', 3, 'cdn.example'),
            ('/* single */@import"https://cdn.example/f.css";', 1, 'cdn.example'),
        ]
        for css, expected_line, expected_host in cases:
            with self.subTest(css=css):
                hits = GATE.scan_css(css, 'docs/assets/trick.css')
                self.assertEqual(len(hits), 1, [h.format() for h in hits])
                self.assertEqual(hits[0].lineno, expected_line)
                self.assertIn(expected_host, hits[0].reason)

    def test_10799_f2_git_nul_listing_htm_symlinks_and_strict_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / 'repo'
            docs = repo / 'docs'
            docs.mkdir(parents=True)
            _init_git_repo(repo)

            # Non-ASCII filename (git quotes without -z) and uppercase .HTM suffix.
            unicode_page = docs / 'café.html'
            unicode_page.write_text('<link rel="stylesheet" href="local.css">\n', encoding='utf-8')
            htm_page = docs / 'legacy.HTM'
            htm_page.write_text('<script src="https://evil.example/x.js"></script>\n', encoding='utf-8')
            subprocess.run(['git', 'add', 'docs/café.html', 'docs/legacy.HTM'], cwd=repo, check=True, capture_output=True)

            count, violations = GATE.scan_repo(repo)
            self.assertEqual(count, 2)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].path, 'docs/legacy.HTM')
            self.assertIn('evil.example', violations[0].reason)

            # Symlink file tracked in git must fail closed with exit 2.
            outside = Path(tmp) / 'outside.html'
            outside.write_text('<html></html>\n', encoding='utf-8')
            link_file = docs / 'link.html'
            link_file.symlink_to(outside)
            subprocess.run(['git', 'add', 'docs/link.html'], cwd=repo, check=True, capture_output=True)
            self.assertEqual(GATE.main(['--repo-root', str(repo)]), 2)

            # Clean up symlink file, test invalid UTF-8 fails closed with exit 2.
            subprocess.run(['git', 'rm', '-f', '-q', 'docs/link.html'], cwd=repo, check=True, capture_output=True)
            htm_page.write_bytes(b'\xff\xfe<link rel="stylesheet" href="local.css">\n')
            self.assertEqual(GATE.main(['--repo-root', str(repo)]), 2)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            docs = base / 'docs'
            docs.mkdir()
            outside_dir = base / 'outside_dir'
            outside_dir.mkdir()
            (outside_dir / 'page.html').write_text('<html></html>\n', encoding='utf-8')
            (docs / 'good.html').write_text('<html></html>\n', encoding='utf-8')

            # Symlink ancestor dir inside docs_dir must fail closed (exit 2).
            (docs / 'escape_dir').symlink_to(outside_dir)
            self.assertEqual(GATE.main(['--docs-dir', str(docs)]), 2)
            (docs / 'escape_dir').unlink()

            # Symlink docs_dir itself must fail closed (exit 2).
            docs_link = base / 'docs_link'
            docs_link.symlink_to(docs)
            self.assertEqual(GATE.main(['--docs-dir', str(docs_link)]), 2)

            # Realpath confinement check directly rejects resolved target outside docs/.
            with self.assertRaises(RuntimeError):
                GATE._validate_safe_docs_path(outside_dir / 'page.html', docs, docs.resolve(strict=True))

            # Clean docs_dir with .htm file succeeds.
            (docs / 'ok.htm').write_text('<iframe src="local.html"></iframe>\n', encoding='utf-8')
            self.assertEqual(GATE.main(['--docs-dir', str(docs)]), 0)

    def test_10799_allows_local_assets_canonical_anchors_and_css_comments(self):
        safe_html = """<!doctype html>
<html><head>
<link rel="canonical" href="https://alphaonedev.github.io/ai-memory-mcp/">
<link rel="stylesheet" href="assets/site-theme.css">
<script src="app.js"></script>
<iframe src="embed.html"></iframe>
<embed src="diagram.svg">
<object data="figure.svg"></object>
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
