#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed gate refusing remote stylesheet/font/script origins in docs (#10799).

Scans all tracked ``docs/**/*.html`` and ``docs/**/*.css`` files and exits:
  - 0: clean (no remote stylesheet, font, preconnect, or script origins)
  - 1: one or more violations found (printed as ``path:line: reason``)
  - 2: scanner error or zero files scanned (fail-closed)
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import html
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

ALLOWED_ORIGINS: frozenset[str] = frozenset()

CHECKED_LINK_RELS = frozenset({
    'apple-touch-icon',
    'dns-prefetch',
    'font',
    'icon',
    'manifest',
    'modulepreload',
    'preconnect',
    'preload',
    'stylesheet',
})

_STRIP_CTRL_WS = re.compile(r'[\x00-\x20\x7f]+')
_CSS_COMMENT_RE = re.compile(r'/\*.*?\*/', re.S)
_CSS_IMPORT_RE = re.compile(
    r'@import\s+(?:url\(\s*)?(?:"([^"]+)"|\'([^\']+)\'|([^\s);]+))',
    re.I,
)
_CSS_URL_RE = re.compile(
    r'url\(\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s)]+))\s*\)',
    re.I,
)


@dataclass(frozen=True)
class Violation:
    path: str
    lineno: int
    reason: str

    def format(self) -> str:
        return f'{self.path}:{self.lineno}: {self.reason}'


def _normalize_url(raw: str) -> str:
    value = raw
    for _ in range(4):
        decoded = html.unescape(value)
        if decoded == value:
            break
        value = decoded
    return _STRIP_CTRL_WS.sub('', value)


def check_remote_origin(
    raw_url: str,
    allowed_origins: frozenset[str] = ALLOWED_ORIGINS,
) -> str | None:
    """Return a violation reason if ``raw_url`` targets a disallowed remote origin."""
    norm = _normalize_url(raw_url)
    if not norm or norm.startswith('#'):
        return None
    if norm.startswith(('//', '\\')):
        return f'protocol-relative or backslash-prefixed remote URL {raw_url!r}'
    first_delim = len(norm)
    for ch in ('/', '?', '#'):
        idx = norm.find(ch)
        if idx != -1 and idx < first_delim:
            first_delim = idx
    prefix = norm[:first_delim]
    if ':' not in prefix:
        return None
    parsed = urlsplit(norm)
    scheme = parsed.scheme.lower()
    if scheme == 'data':
        return None
    if scheme in ('http', 'https'):
        origin = f'{scheme}://{parsed.netloc.lower()}'
        if origin in allowed_origins:
            return None
        return f'disallowed remote origin {origin}'
    return f'disallowed URL scheme {scheme!r}'


def _strip_css_comments_preserving_lines(css: str) -> str:
    return _CSS_COMMENT_RE.sub(lambda m: '\n' * m.group(0).count('\n'), css)


def scan_css(
    css: str,
    rel_path: str,
    *,
    base_line: int = 1,
    allowed_origins: frozenset[str] = ALLOWED_ORIGINS,
    allow_data_uri: bool = True,
) -> list[Violation]:
    """Scan CSS text for remote ``@import`` or ``url(...)`` references."""
    violations: list[Violation] = []
    stripped = _strip_css_comments_preserving_lines(css)
    seen: set[tuple[int, str]] = set()
    for pattern, kind in ((_CSS_IMPORT_RE, '@import'), (_CSS_URL_RE, 'url()')):
        for match in pattern.finditer(stripped):
            raw_url = next((g for g in match.groups() if g is not None), '')
            norm = _normalize_url(raw_url)
            if not allow_data_uri and norm.lower().startswith('data:'):
                reason: str | None = "disallowed URL scheme 'data'"
            else:
                reason = check_remote_origin(raw_url, allowed_origins)
            if reason is not None:
                lineno = base_line + stripped.count('\n', 0, match.start())
                key = (lineno, reason)
                if key not in seen:
                    seen.add(key)
                    violations.append(Violation(rel_path, lineno, f'CSS {kind}: {reason}'))
    return violations


class _HtmlOriginScanner(HTMLParser):
    def __init__(self, rel_path: str, allowed_origins: frozenset[str]) -> None:
        super().__init__(convert_charrefs=False)
        self.rel_path = rel_path
        self.allowed_origins = allowed_origins
        self.violations: list[Violation] = []
        self._in_style = False
        self._style_chunks: list[str] = []
        self._style_start_line = 1

    def _check_attr_url(self, tag: str, attr: str, raw: str, lineno: int) -> None:
        norm = _normalize_url(raw)
        if norm.lower().startswith('data:'):
            self.violations.append(
                Violation(self.rel_path, lineno, f'<{tag} {attr}>: disallowed URL scheme \'data\'')
            )
            return
        reason = check_remote_origin(raw, self.allowed_origins)
        if reason is not None:
            self.violations.append(Violation(self.rel_path, lineno, f'<{tag} {attr}>: {reason}'))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = tag.lower()
        lineno, _ = self.getpos()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            attr_map[kl] = v or ''
            if kl == 'style' and v:
                self.violations.extend(
                    scan_css(
                        v,
                        self.rel_path,
                        base_line=lineno,
                        allowed_origins=self.allowed_origins,
                    )
                )
        if name == 'style':
            self._in_style = True
            self._style_chunks = []
            self._style_start_line = lineno
        elif name == 'link':
            rels = set(attr_map.get('rel', '').lower().split())
            if rels & CHECKED_LINK_RELS and 'href' in attr_map:
                self._check_attr_url('link', 'href', attr_map['href'], lineno)
        elif name == 'script' and 'src' in attr_map:
            self._check_attr_url('script', 'src', attr_map['src'], lineno)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() == 'style':
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self._style_chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._in_style:
            self._style_chunks.append(f'&{name};')

    def handle_charref(self, name: str) -> None:
        if self._in_style:
            self._style_chunks.append(f'&#{name};')

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == 'style' and self._in_style:
            self._in_style = False
            css = ''.join(self._style_chunks)
            self._style_chunks = []
            self.violations.extend(
                scan_css(
                    css,
                    self.rel_path,
                    base_line=self._style_start_line,
                    allowed_origins=self.allowed_origins,
                )
            )


def scan_html(
    content: str,
    rel_path: str,
    *,
    allowed_origins: frozenset[str] = ALLOWED_ORIGINS,
) -> list[Violation]:
    """Scan HTML content for remote stylesheet, font, preconnect, or script origins."""
    scanner = _HtmlOriginScanner(rel_path, allowed_origins)
    scanner.feed(content)
    scanner.close()
    if scanner._in_style and scanner._style_chunks:
        scanner.violations.extend(
            scan_css(
                ''.join(scanner._style_chunks),
                rel_path,
                base_line=scanner._style_start_line,
                allowed_origins=allowed_origins,
            )
        )
    return scanner.violations


def _list_tracked_docs_assets(repo_root: Path) -> list[Path]:
    out = subprocess.check_output(
        ['git', 'ls-files', '--', 'docs'],
        cwd=repo_root,
        text=True,
    )
    paths = [
        repo_root / line
        for line in out.splitlines()
        if line.endswith(('.html', '.css'))
    ]
    return sorted(paths)


def scan_repo(
    repo_root: Path,
    *,
    docs_dir: Path | None = None,
    allowed_origins: frozenset[str] = ALLOWED_ORIGINS,
) -> tuple[int, list[Violation]]:
    """Scan tracked docs HTML/CSS (or ``docs_dir`` when given for unit tests)."""
    if docs_dir is not None:
        paths = sorted(
            p for p in docs_dir.rglob('*')
            if p.is_file() and p.suffix.lower() in ('.html', '.css')
        )
        base = docs_dir.parent
    else:
        paths = _list_tracked_docs_assets(repo_root)
        base = repo_root
    if not paths:
        raise RuntimeError('scanned 0 docs HTML/CSS files; refusing to pass')
    violations: list[Violation] = []
    for path in paths:
        rel = path.relative_to(base).as_posix()
        text = path.read_text(encoding='utf-8', errors='replace')
        if path.suffix.lower() == '.html':
            violations.extend(scan_html(text, rel, allowed_origins=allowed_origins))
        else:
            violations.extend(scan_css(text, rel, allowed_origins=allowed_origins))
    return len(paths), violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--repo-root',
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help='Repository root to scan via git ls-files docs.',
    )
    parser.add_argument(
        '--docs-dir',
        type=Path,
        default=None,
        help='Explicit directory to scan recursively (bypasses git ls-files).',
    )
    parser.add_argument(
        '--allow-origin',
        action='append',
        default=[],
        help='Origin allowed explicitly (e.g. https://assets.example.com).',
    )
    args = parser.parse_args(argv)
    allowed = ALLOWED_ORIGINS | frozenset(o.rstrip('/').lower() for o in args.allow_origin)
    try:
        count, violations = scan_repo(
            args.repo_root,
            docs_dir=args.docs_dir,
            allowed_origins=allowed,
        )
    except Exception as exc:
        print(f'FAIL: check_docs_no_remote_origins: scanner fault: {exc}', file=sys.stderr)
        return 2
    if violations:
        for v in violations:
            print(f'FAIL: {v.format()}', file=sys.stderr)
        print(
            f'FAIL: check_docs_no_remote_origins: {len(violations)} remote origin hit(s) across {count} file(s)',
            file=sys.stderr,
        )
        return 1
    print(f'PASS: check_docs_no_remote_origins: {count} docs HTML/CSS files scanned, 0 remote origins')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
