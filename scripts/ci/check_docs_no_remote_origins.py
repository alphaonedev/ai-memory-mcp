#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed gate refusing remote stylesheet/font/script origins in docs (#10799).

Scans all tracked ``docs/**/*.html``, ``docs/**/*.htm``, and ``docs/**/*.css`` files
and exits:
  - 0: clean (no remote stylesheet, font, preconnect, prefetch, prerender, script, or embed origins)
  - 1: one or more violations found (printed as ``path:line: reason``)
  - 2: scanner error, symlink/path-escape under docs/, invalid UTF-8, or zero files scanned (fail-closed)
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


# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399


SIBLING_PROG = "check_docs_no_remote_origins"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("err", "out")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

ALLOWED_ORIGINS: frozenset[str] = frozenset()

_HTML_SUFFIXES = ('.html', '.htm')
_SCANNED_SUFFIXES = ('.html', '.htm', '.css')

CHECKED_LINK_RELS = frozenset({
    'apple-touch-icon',
    'dns-prefetch',
    'font',
    'icon',
    'manifest',
    'modulepreload',
    'preconnect',
    'prefetch',
    'preload',
    'prerender',
    'stylesheet',
})

_STRIP_CTRL_WS = re.compile(r'[\x00-\x20\x7f]+')
_CSS_COMMENT_RE = re.compile(r'/\*.*?\*/', re.S)
_CSS_IMPORT_RE = re.compile(
    r'@import\s*(?:url\(\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s);]+))|(?:"([^"]+)"|\'([^\']+)\'))',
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
    return _CSS_COMMENT_RE.sub(
        lambda m: '\n' * m.group(0).count('\n') if '\n' in m.group(0) else ' ',
        css,
    )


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
        attr_map: dict[str, list[str]] = {}
        for k, v in attrs:
            kl = k.lower()
            attr_map.setdefault(kl, []).append(v or '')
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
            rels: set[str] = set()
            for rel_val in attr_map.get('rel', []):
                rels.update(rel_val.lower().split())
            if rels & CHECKED_LINK_RELS:
                for href_val in attr_map.get('href', []):
                    self._check_attr_url('link', 'href', href_val, lineno)
        elif name in ('script', 'iframe', 'embed'):
            for src_val in attr_map.get('src', []):
                self._check_attr_url(name, 'src', src_val, lineno)
        elif name == 'object':
            for data_val in attr_map.get('data', []):
                self._check_attr_url('object', 'data', data_val, lineno)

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
    raw = subprocess.check_output(
        ['git', 'ls-files', '-z', '--', 'docs'],
        cwd=repo_root,
    )
    entries = [entry.decode('utf-8', errors='strict') for entry in raw.split(b'\0') if entry]
    paths = [
        repo_root / entry
        for entry in entries
        if Path(entry).suffix.lower() in _SCANNED_SUFFIXES
    ]
    return sorted(paths)


def _validate_safe_docs_path(path: Path, docs_root: Path, docs_real: Path) -> None:
    try:
        rel_under_docs = path.relative_to(docs_root)
    except ValueError as exc:
        raise RuntimeError(f'docs asset is outside docs/: {path}') from exc
    cur = docs_root
    for part in rel_under_docs.parts:
        cur = cur / part
        if cur.is_symlink():
            raise RuntimeError(f'refusing symlink path under docs/: {cur}')
    if not path.is_file():
        raise RuntimeError(f'docs asset is not a regular file: {path}')
    resolved = path.resolve(strict=True)
    try:
        resolved.relative_to(docs_real)
    except ValueError as exc:
        raise RuntimeError(f'docs asset resolves outside docs/: {path} -> {resolved}') from exc


def scan_repo(
    repo_root: Path,
    *,
    docs_dir: Path | None = None,
    allowed_origins: frozenset[str] = ALLOWED_ORIGINS,
) -> tuple[int, list[Violation]]:
    """Scan tracked docs HTML/HTM/CSS (or ``docs_dir`` when given for unit tests)."""
    if docs_dir is not None:
        docs_root = docs_dir
        if docs_root.is_symlink():
            raise RuntimeError(f'refusing symlink docs root: {docs_root}')
        docs_real = docs_root.resolve(strict=True)
        paths: list[Path] = []
        for entry in docs_root.rglob('*'):
            if entry.is_symlink():
                raise RuntimeError(f'refusing symlink path under docs/: {entry}')
            if entry.is_file() and entry.suffix.lower() in _SCANNED_SUFFIXES:
                paths.append(entry)
        paths.sort()
        base = docs_root.parent
    else:
        docs_root = repo_root / 'docs'
        if docs_root.is_symlink():
            raise RuntimeError(f'refusing symlink docs root: {docs_root}')
        docs_real = docs_root.resolve(strict=True)
        paths = _list_tracked_docs_assets(repo_root)
        base = repo_root
    if not paths:
        raise RuntimeError('scanned 0 docs HTML/CSS files; refusing to pass')
    violations: list[Violation] = []
    for path in paths:
        _validate_safe_docs_path(path, docs_root, docs_real)
        rel = path.relative_to(base).as_posix()
        text = path.read_text(encoding='utf-8', errors='strict')
        if path.suffix.lower() in _HTML_SUFFIXES:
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
        wa.err(f'FAIL: check_docs_no_remote_origins: scanner fault: {exc}')
        return 2
    if violations:
        for v in violations:
            wa.err(f'FAIL: {v.format()}')
        wa.err(
            f'FAIL: check_docs_no_remote_origins: {len(violations)} remote origin hit(s) across {count} file(s)',
        )
        return 1
    wa.out(f'PASS: check_docs_no_remote_origins: {count} docs HTML/CSS files scanned, 0 remote origins')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
