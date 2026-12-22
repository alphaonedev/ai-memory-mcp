#!/usr/bin/env python3
"""Render #3636's guide using the messaging atlas's existing site chrome.

Requires Python-Markdown to render. Run from any directory after editing the
Markdown. Raw HTML outside the allowlist, inline event handlers, comments,
declarations, processing instructions, and non-http(s)/relative URLs are
refused fail-closed with exit status 2 before writing the HTML page (#10798).
"""
from __future__ import annotations

import html
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

ALLOWED_TAGS = frozenset({
    'a', 'abbr', 'blockquote', 'br', 'code', 'dd', 'del', 'div', 'dl', 'dt',
    'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'hr', 'img', 'li', 'ol', 'p',
    'pre', 's', 'strong', 'sub', 'sup', 'table', 'tbody', 'td', 'th', 'thead',
    'tr', 'ul',
})

DROP_CONTENT_TAGS = frozenset({
    'iframe', 'math', 'noscript', 'object', 'script', 'style', 'svg', 'textarea',
})

VOID_TAGS = frozenset({'br', 'hr', 'img'})

ALLOWED_ATTRS: dict[str, frozenset[str]] = {
    'a': frozenset({'href', 'title'}),
    'code': frozenset({'class'}),
    'h1': frozenset({'id'}),
    'h2': frozenset({'id'}),
    'h3': frozenset({'id'}),
    'h4': frozenset({'id'}),
    'h5': frozenset({'id'}),
    'h6': frozenset({'id'}),
    'img': frozenset({'src', 'alt', 'title'}),
    'ol': frozenset({'start'}),
    'pre': frozenset({'class'}),
    'td': frozenset({'align', 'colspan', 'rowspan'}),
    'th': frozenset({'align', 'colspan', 'rowspan'}),
}

ALLOWED_SCHEMES = frozenset({'http', 'https'})
URL_ATTRS = frozenset({'href', 'src'})

_STRIP_CTRL_WS = re.compile(r'[\x00-\x20\x7f]+')
_SAFE_CLASS_TOKEN = re.compile(r'^[A-Za-z0-9_-]+$')
_SAFE_ID_TOKEN = re.compile(r'^[A-Za-z0-9_.:-]+$')
_SDK_HREF = re.compile(r'(href=")\.\./sdk/')
_HERO_RE = re.compile(r'<h1[^>]*>(.*?)</h1>', re.S)


class UnsafeHtmlError(ValueError):
    """Raised when rendered markdown carries disallowed HTML or URLs (#10798)."""

    def __init__(self, source: str, lineno: int, reason: str) -> None:
        self.source = source
        self.lineno = lineno
        self.reason = reason
        super().__init__(f'{source}:{lineno}: {reason}')


def _normalize_url(raw: str) -> str:
    value = raw
    for _ in range(4):
        decoded = html.unescape(value)
        if decoded == value:
            break
        value = decoded
    return _STRIP_CTRL_WS.sub('', value)


def is_safe_url(raw: str) -> bool:
    """Allow only http/https URLs and safe relative paths (#10798)."""
    normalized = _normalize_url(raw)
    if not normalized:
        return True
    if normalized.startswith(('//', '\\')):
        return False
    first_delim = len(normalized)
    for ch in ('/', '?', '#'):
        idx = normalized.find(ch)
        if idx != -1 and idx < first_delim:
            first_delim = idx
    prefix = normalized[:first_delim]
    if '\\' in prefix:
        return False
    if ':' in prefix:
        parsed = urlsplit(normalized)
        return parsed.scheme.lower() in ALLOWED_SCHEMES and bool(parsed.netloc)
    return True


def _check_attr(tag: str, name: str, value: str | None) -> str | None:
    attr = name.lower()
    if attr.startswith('on'):
        return f'disallowed event-handler attribute {attr!r} on <{tag}>'
    allowed = ALLOWED_ATTRS.get(tag, frozenset())
    if attr not in allowed:
        return f'disallowed attribute {attr!r} on <{tag}>'
    if attr in URL_ATTRS:
        if value is None or not is_safe_url(value):
            return f'disallowed URL scheme or target in {attr!r} on <{tag}>'
    elif attr == 'class' and value is not None:
        if not all(_SAFE_CLASS_TOKEN.match(tok) for tok in value.split()):
            return f'disallowed class token on <{tag}>'
    elif attr == 'id' and value is not None:
        if not _SAFE_ID_TOKEN.match(value):
            return f'disallowed id token on <{tag}>'
    return None


class _StrictHtmlValidator(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=False)
        self.source = source

    def _fail(self, reason: str) -> None:
        lineno, _ = self.getpos()
        raise UnsafeHtmlError(self.source, lineno, reason)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = tag.lower()
        if name not in ALLOWED_TAGS:
            self._fail(f'disallowed HTML element <{name}>')
        for attr_name, attr_val in attrs:
            problem = _check_attr(name, attr_name, attr_val)
            if problem is not None:
                self._fail(problem)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        name = tag.lower()
        if name not in ALLOWED_TAGS:
            self._fail(f'disallowed closing HTML element </{name}>')

    def handle_comment(self, data: str) -> None:
        self._fail('disallowed HTML comment')

    def handle_decl(self, decl: str) -> None:
        self._fail('disallowed HTML declaration')

    def handle_pi(self, data: str) -> None:
        self._fail('disallowed HTML processing instruction')

    def unknown_decl(self, data: str) -> None:
        self._fail('disallowed HTML unknown declaration')


def validate_rendered_html(fragment: str, source: str = '<input>') -> None:
    """Fail closed if `fragment` contains disallowed HTML or URLs (#10798)."""
    validator = _StrictHtmlValidator(source)
    validator.feed(fragment)
    validator.close()


class _HtmlSanitizer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._out: list[str] = []
        self._drop_stack: list[str] = []

    def _emit_start(self, tag: str, attrs: list[tuple[str, str | None]], self_close: bool) -> None:
        name = tag.lower()
        if self._drop_stack:
            if name in DROP_CONTENT_TAGS:
                self._drop_stack.append(name)
            return
        if name in DROP_CONTENT_TAGS:
            if not self_close:
                self._drop_stack.append(name)
            return
        if name not in ALLOWED_TAGS:
            return
        safe_attrs: list[str] = []
        for attr_name, attr_val in attrs:
            if _check_attr(name, attr_name, attr_val) is not None:
                continue
            attr = attr_name.lower()
            if attr_val is None:
                safe_attrs.append(attr)
            else:
                safe_attrs.append(f'{attr}="{html.escape(attr_val, quote=True)}"')
        attr_text = (' ' + ' '.join(safe_attrs)) if safe_attrs else ''
        suffix = ' /' if self_close else ''
        self._out.append(f'<{name}{attr_text}{suffix}>')

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._emit_start(tag, attrs, self_close=False)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._emit_start(tag, attrs, self_close=True)

    def handle_endtag(self, tag: str) -> None:
        name = tag.lower()
        if self._drop_stack:
            if self._drop_stack[-1] == name:
                self._drop_stack.pop()
            return
        if name in ALLOWED_TAGS and name not in VOID_TAGS:
            self._out.append(f'</{name}>')

    def handle_data(self, data: str) -> None:
        if not self._drop_stack:
            self._out.append(html.escape(data, quote=False))

    def handle_entityref(self, name: str) -> None:
        if not self._drop_stack:
            self._out.append(f'&{name};')

    def handle_charref(self, name: str) -> None:
        if not self._drop_stack:
            self._out.append(f'&#{name};')

    def get_html(self) -> str:
        return ''.join(self._out)


def sanitize_html(fragment: str) -> str:
    """Strip disallowed tags/content, event handlers, comments, and unsafe URLs (#10798)."""
    sanitizer = _HtmlSanitizer()
    sanitizer.feed(fragment)
    sanitizer.close()
    return sanitizer.get_html()


def render_markdown_body(guide_md: str, source: str = 'docs/a2a-integration.md') -> str:
    """Render Markdown, rewrite SDK links, and reject unsafe HTML/URLs (#10798)."""
    import markdown  # Lazy import so stdlib sanitizer tests run without extras.

    body = markdown.markdown(guide_md, extensions=['fenced_code', 'tables', 'toc'])
    # Repository-relative SDK links must work from Pages too.
    body = _SDK_HREF.sub(r'\1https://github.com/alphaonedev/ai-memory-mcp/blob/main/sdk/', body)
    validate_rendered_html(body, source=source)
    return body


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    atlas = (root / 'docs/a2a-messaging.html').read_text()
    head = atlas[:atlas.index('</nav>') + len('</nav>')]
    # Never emit third-party Google Fonts requests (#10799).
    head = re.sub(
        r'^[ \t]*<link\b[^>]*(?:fonts\.googleapis\.com|fonts\.gstatic\.com)[^>]*>[ \t]*\r?\n?',
        '',
        head,
        flags=re.M | re.I,
    )
    head = head.replace('A2A Messaging', 'A2A Integration').replace('a2a-messaging.html', 'a2a-integration.html', 1)
    head = re.sub(
        r'<meta name="description"[^>]*>',
        '<meta name="description" content="Integrate any AI agent with the shipped ai-memory v1.0.0 wake plane: enrolment, receiving, sending, shell loops, SDKs and troubleshooting.">',
        head,
    )
    head = head.replace('class="current" href="a2a-messaging.html"', 'href="a2a-messaging.html"')
    head = head.replace('<a href="a2a-integration.html">Integrate an Agent', '<a class="current" href="a2a-integration.html">Integrate an Agent')
    # Reuse atlas variables, spacing, snippet and table conventions.
    layout = (root / 'docs/_layouts/doc.html').read_text()
    main_styles = layout[layout.index('main{'):layout.index('/* rouge')]
    head = head.replace('</style>', main_styles + '</style>')
    guide_path = root / 'docs/a2a-integration.md'
    guide = guide_path.read_text()
    try:
        body = render_markdown_body(guide, source='docs/a2a-integration.md')
    except UnsafeHtmlError as exc:
        print(f'ERROR: render-a2a-integration refused unsafe markup: {exc}', file=sys.stderr)
        return 2
    hero = _HERO_RE.search(body)
    if hero is None:
        raise ValueError('Integration guide must have a title')
    body = body[:hero.start()] + body[hero.end():]
    header = '<header class="hero"><h1>' + hero[1] + '</h1></header>'
    footer = atlas[atlas.index('<footer>'):]
    (root / 'docs/a2a-integration.html').write_text(head + '\n' + header + '\n<main>\n' + body + '\n</main>\n' + footer)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
