#!/usr/bin/env python3
"""Issue #10798: unit tests for render-a2a-integration.py HTML/URL hygiene."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / 'scripts/render-a2a-integration.py'


def load_renderer():
    spec = importlib.util.spec_from_file_location('render_a2a_integration', SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD = load_renderer()


class RenderA2aIntegration10798Tests(unittest.TestCase):
    def test_10798_accepts_existing_rendered_guide_main(self):
        page = (ROOT / 'docs/a2a-integration.html').read_text()
        start = page.index('<main>') + len('<main>')
        end = page.index('</main>')
        fragment = page[start:end]
        MOD.validate_rendered_html(fragment, source='docs/a2a-integration.html')

    def test_10798_accepts_safe_urls_and_relative_links(self):
        for url in [
            'https://example.com/path?a=1#frag',
            'http://example.com/docs',
            'API_REFERENCE.html',
            './wake-hub.html',
            '../sdk/python/README.md',
            '#section-1',
            '',
        ]:
            self.assertTrue(MOD.is_safe_url(url), f'expected safe: {url!r}')

    def test_10798_rejects_unsafe_url_schemes_and_obfuscations(self):
        for url in [
            'javascript:alert(1)',
            'JaVaScRiPt:alert(1)',
            'java\tscript:alert(1)',
            'java&#x09;script:alert(1)',
            'javascript&colon;alert(1)',
            '&#38;#106;avascript:alert(1)',
            'data:text/html,<script>alert(1)</script>',
            'vbscript:msgbox(1)',
            'file:///etc/passwd',
            'ftp://example.com/file',
            'mailto:user@example.com',
            '//evil.example/payload.js',
            '\\evil.example/payload.js',
            'j\\avascript:alert(1)',
        ]:
            self.assertFalse(MOD.is_safe_url(url), f'expected refused: {url!r}')

    def test_10798_refuses_hostile_html_inputs_with_source_and_line(self):
        cases = [
            ('<script>alert(1)</script>', '<script>'),
            ('<p>ok</p>\n<iframe src="https://evil.example"></iframe>', '<iframe>'),
            ('<table><tr><td onclick="alert(1)">x</td></tr></table>', 'onclick'),
            ('<p><a href="javascript:alert(1)">click</a></p>', 'URL scheme'),
            ('<p><img src="data:image/svg+xml,<svg></svg>"></p>', 'URL scheme'),
            ('<h1 onmouseover="evil()">Title</h1>', 'onmouseover'),
            ('<svg onload="alert(1)"></svg>', '<svg>'),
            ('<a href="https://example.com" style="color:red">x</a>', 'style'),
            ('<p><!-- hidden comment --></p>', 'comment'),
            ('<?xml version="1.0"?>', 'processing instruction'),
            ('<!DOCTYPE html>', 'declaration'),
        ]
        for html_input, expected in cases:
            with self.subTest(html_input=html_input):
                with self.assertRaises(MOD.UnsafeHtmlError) as ctx:
                    MOD.validate_rendered_html(html_input, source='fixture.md')
                self.assertEqual(ctx.exception.source, 'fixture.md')
                self.assertGreaterEqual(ctx.exception.lineno, 1)
                self.assertIn(expected, str(ctx.exception))

    def test_10798_entity_escaped_code_block_is_allowed(self):
        fragment = '<pre><code class="language-html">&lt;script&gt;alert(1)&lt;/script&gt;</code></pre>'
        MOD.validate_rendered_html(fragment, source='code.md')

    def test_10798_sanitize_html_strips_active_content_and_unsafe_links(self):
        raw = (
            '<p onclick="evil()">hello '
            '<a href="javascript:alert(1)" title="ok">bad</a> '
            '<a href="https://example.com">good</a></p>'
            '<script>alert(1)</script>'
            '<iframe src="https://evil.example">fallback</iframe>'
            '<!-- secret -->'
            '<div class="note">wrap</div>'
        )
        cleaned = MOD.sanitize_html(raw)
        self.assertNotIn('<script', cleaned)
        self.assertNotIn('alert(1)', cleaned)
        self.assertNotIn('<iframe', cleaned)
        self.assertNotIn('fallback', cleaned)
        self.assertNotIn('onclick', cleaned)
        self.assertNotIn('javascript:', cleaned)
        self.assertNotIn('<!--', cleaned)
        self.assertIn('<p>hello <a title="ok">bad</a> <a href="https://example.com">good</a></p>', cleaned)
        self.assertIn('<div>wrap</div>', cleaned)
        # Sanitized output must pass the strict validator cleanly.
        MOD.validate_rendered_html(cleaned, source='sanitized.html')

    def test_10798_render_markdown_body_rewrites_sdk_links_and_refuses_script(self):
        fake_md = types.SimpleNamespace(
            markdown=lambda text, extensions=None: text
        )
        with mock.patch.dict(sys.modules, {'markdown': fake_md}):
            ok = MOD.render_markdown_body(
                '<p><a href="../sdk/python/README.md">py</a></p>',
                source='docs/a2a-integration.md',
            )
            self.assertIn(
                'href="https://github.com/alphaonedev/ai-memory-mcp/blob/main/sdk/python/README.md"',
                ok,
            )
            with self.assertRaises(MOD.UnsafeHtmlError):
                MOD.render_markdown_body(
                    '<h1>Title</h1>\n<script>evil()</script>',
                    source='docs/a2a-integration.md',
                )

    def test_10798_main_exits_2_on_unsafe_html(self):
        with mock.patch.object(
            MOD,
            'render_markdown_body',
            side_effect=MOD.UnsafeHtmlError('docs/a2a-integration.md', 42, 'disallowed HTML element <script>'),
        ):
            with mock.patch('sys.stderr') as fake_stderr:
                rc = MOD.main()
            self.assertEqual(rc, 2)
            self.assertTrue(fake_stderr.write.called)


if __name__ == '__main__':
    unittest.main()
