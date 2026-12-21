#!/usr/bin/env python3
"""Render docs/a2a/*.md to the committed docs/a2a/*.html pages (issue #10784).

Standard library only. The renderer understands the Markdown subset the A2A
pages use: YAML front matter (dropped), ATX headings, paragraphs, fenced code
blocks, pipe tables, flat bullet and numbered lists, block quotes, and inline
code, bold and links. A ``<!-- src: file:line -->`` line is dropped; any other
HTML comment is refused.

decision: escape all raw HTML and allow only a closed list of link schemes (http, https, mailto, relative, fragment)
over stripping known-bad tags, because escaping is complete by construction and a strip list never is. The page
shell is one fixed template with the system font stack: no script, nothing loaded from another origin, no event
attribute. Every value placed in it is escaped first and placed with str.partition, so no re replacement template
is ever built from page text.

decision: stdlib renderer over Python-Markdown because the CI image has no markdown package, new dependencies are
forbidden, and a renderer that emits only what it constructs cannot pass raw HTML through.

A link to ``X.md`` becomes ``X.html`` when X is a page of this directory or
``X.html`` is committed; a link to a repository Markdown file with no committed
HTML becomes its source URL on the release branch; any other missing target is
refused. Every scan is one pass over its input.

Usage: ``render-a2a-docs.py`` writes the pages; ``--check`` exits 1 when a
committed page differs byte for byte from a fresh render or a source has no
page. Both modes exit 1 on a page (``.html`` or ``.htm``, any case, any
depth) under docs/a2a that no markdown source renders to; it is named,
never deleted. Exit codes: 0 ok, 1 stale, 2 refused input.
"""

import argparse
import html
import re
import sys
from pathlib import Path


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


WA_PROG = "render-a2a-docs"
WA_RELATIVE_PATH = "ci/workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 2
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=render-a2a-docs refused::render-a2a-docs: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)


PREFIX = "render-a2a-docs"
EXIT_OK = 0
EXIT_STALE = 1
EXIT_REFUSED = 2
DOCS_REL = Path("docs") / "a2a"
# Suffixes (case folded) GitHub Pages serves as HTML; every such file under DOCS_REL needs a source.
PAGE_SUFFIXES = frozenset((".html", ".htm"))
REPO_BLOB_URL = "https://github.com/alphaonedev/ai-memory-mcp/blob/release/v1.0.0/"
DESCRIPTION = ("ai-memory agent-to-agent documentation: every MCP tool, HTTP route, CLI verb and setting of the "
               "A2A surface, with security notes and vendor-neutral wiring guides.")
ALLOWED_SCHEMES = frozenset(("http", "https", "mailto"))
SCHEME_MESSAGE = "is not allowed (http, https, mailto, relative, fragment)"

# The page shell. Each placeholder is replaced once with an already escaped value.
TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>@@TITLE@@ | ai-memory</title>
<meta name="description" content="@@DESCRIPTION@@">
<style>
:root{color-scheme:light dark;--fg:#1d1f23;--bg:#ffffff;--muted:#5b6270;--line:#d9dde3;--code:#f3f5f8;--link:#0a58ca}
@media (prefers-color-scheme:dark){:root{--fg:#e6e8eb;--bg:#14161a;--muted:#a3aab5;--line:#30343b;--code:#1f2228;--link:#7fb0ff}}
*{box-sizing:border-box}
body{margin:0;color:var(--fg);background:var(--bg);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
a{color:var(--link)}
nav{border-bottom:1px solid var(--line);padding:.6rem 1.25rem;display:flex;flex-wrap:wrap;gap:.4rem 1.1rem;font-size:.92rem}
nav a{text-decoration:none}
nav a[aria-current]{font-weight:700;color:var(--fg)}
header.hero{padding:2rem 1.25rem 1rem;max-width:72rem;margin:0 auto}
header.hero h1{margin:0;font-size:2rem;line-height:1.25}
main{display:block;max-width:72rem;margin:0 auto;padding:0 1.25rem 3rem}
h2{margin-top:2.4rem;border-bottom:1px solid var(--line);padding-bottom:.3rem}
h3{margin-top:2rem}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:.9em}
code{background:var(--code);padding:.1em .3em;border-radius:4px}
pre{background:var(--code);padding:.9rem 1rem;border-radius:6px;overflow-x:auto;line-height:1.45}
pre code{background:none;padding:0}
table{border-collapse:collapse;display:block;overflow-x:auto;margin:1rem 0}
th,td{border:1px solid var(--line);padding:.35rem .6rem;text-align:left;vertical-align:top}
th{background:var(--code)}
blockquote{margin:1rem 0;padding:.2rem 1rem;border-left:4px solid var(--line);color:var(--muted)}
footer{border-top:1px solid var(--line);padding:1rem 1.25rem;color:var(--muted);font-size:.85rem;text-align:center}
</style>
</head>
<body>
<nav aria-label="A2A documentation">
<a href="../index.html">ai-memory</a>
<a href="../a2a-messaging.html">A2A messaging</a>
@@NAV@@
</nav>
<header class="hero"><h1>@@HERO@@</h1></header>
<main>
@@BODY@@
</main>
<footer>Generated from <code>docs/a2a/@@SOURCE@@</code> by <code>scripts/render-a2a-docs.py</code>; edit the Markdown, not this page.</footer>
</body>
</html>
"""
PLACEHOLDERS = ("@@TITLE@@", "@@DESCRIPTION@@", "@@NAV@@", "@@HERO@@", "@@BODY@@", "@@SOURCE@@")  # template order

HEADING_RE = re.compile(r"(#{1,6}) (.*)")
FENCE_RE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
FENCE_INFO_RE = re.compile(r"[A-Za-z0-9_+-]*")
SRC_COMMENT_RE = re.compile(r"<!-- src: (\S+):(\d+) -->")
TABLE_DELIMITER_RE = re.compile(r"\|?[ :-]*-[ :-]*(?:\|[ :-]*-[ :-]*)*\|?")
BULLET_RE = re.compile(r"[-*+] (.*)")
ORDERED_RE = re.compile(r"\d{1,9}\. (.*)")
QUOTE_RE = re.compile(r"> ?(.*)")
BACKTICK_RUN_RE = re.compile(r"`+")
# Applied to text whose code spans are masked; each class stops at the delimiter it waits for, so no backtracking.
# A link target may hold one level of balanced parentheses; the two alternatives start with different characters.
INLINE_RE = re.compile(r"\[([^\[\]\n]*)\]\(((?:[^()\s]|\([^()\s]*\))*)\)|\*\*([^*\n]+)\*\*")
SLUG_DROP_RE = re.compile(r"[^a-z0-9_]+")
URL_SAFE_RE = re.compile(r"[!-~]*")
URL_HEAD_END_RE = re.compile(r"[/?#]")
MASK = "\x00"


class RenderError(Exception):
    """Refused input; the message names the page and line."""


def slug(text: str) -> str:
    """Anchor id of a heading; scripts/check_a2a_docs_coverage.py computes the same id."""
    return SLUG_DROP_RE.sub("-", text.lower()).strip("-")


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def fill(template: str, values: dict[str, str]) -> str:
    """Replace each placeholder once, left to right, with an already escaped value; never an re template."""
    out = []
    rest = template
    for placeholder in PLACEHOLDERS:
        head, found, rest = rest.partition(placeholder)
        if not found:
            raise RenderError(f"template lacks {placeholder}")
        out.append(head)
        out.append(values[placeholder])
    out.append(rest)
    return "".join(out)


def code_spans(text: str) -> list[tuple[int, int, int]]:
    """(start, end, run length) of every code span in one pass: an opening backtick run pairs with the next run of
    the same length; a run with no partner stays literal text."""
    runs = [(found.start(), found.end()) for found in BACKTICK_RUN_RE.finditer(text)]
    by_length: dict[int, list[int]] = {}
    for index, (start, end) in enumerate(runs):
        by_length.setdefault(end - start, []).append(index)
    cursor = dict.fromkeys(by_length, 0)
    spans = []
    covered_to = 0
    for index, (start, end) in enumerate(runs):
        if start < covered_to:
            continue
        length = end - start
        same = by_length[length]
        while cursor[length] < len(same) and same[cursor[length]] <= index:
            cursor[length] += 1
        if cursor[length] == len(same):
            continue
        closing = runs[same[cursor[length]]]
        spans.append((start, closing[1], length))
        covered_to = closing[1]
    return spans


def render_code(inner: str) -> str:
    if len(inner) >= 2 and inner[0] == " " and inner[-1] == " " and inner.strip():
        inner = inner[1:-1]
    return "<code>" + esc(inner) + "</code>"


class Page:
    """One Markdown page rendered against the repository at ``root``."""

    def __init__(self, root: Path, path: Path, pages: frozenset[str]):
        self.root = root.resolve()
        self.path = path
        self.directory = path.parent.resolve()
        self.pages = pages
        self.number = 0
        self.anchors: set[str] = set()

    def fail(self, message: str) -> RenderError:
        return RenderError(f"{self.path.name}:{self.number}: {message}")

    def link_target(self, target: str) -> str:
        if not URL_SAFE_RE.fullmatch(target):
            raise self.fail("link target holds a space, a control or a non-ASCII character")
        if target.startswith("//"):
            raise self.fail(f"link target {target} is protocol-relative")
        head = URL_HEAD_END_RE.split(target, maxsplit=1)[0]
        if ":" in head:
            scheme = head.split(":", 1)[0].lower()
            if scheme not in ALLOWED_SCHEMES:
                raise self.fail(f"link scheme {scheme}: {SCHEME_MESSAGE}")
            return target
        path_part, hash_mark, fragment = target.partition("#")
        path_part = path_part.split("?", 1)[0]
        if not path_part:
            return target
        destination = (self.directory / path_part).resolve()
        if destination != self.root and self.root not in destination.parents:
            raise self.fail(f"link target {target} leaves the repository")
        if destination.suffix == ".md":
            html_name = path_part[: -len(".md")] + ".html" + hash_mark + fragment
            if destination.parent == self.directory and destination.name in self.pages:
                return html_name
            if destination.with_suffix(".html").is_file():
                return html_name
            if destination.is_file():
                return REPO_BLOB_URL + destination.relative_to(self.root).as_posix() + hash_mark + fragment
        if not destination.exists():
            raise self.fail(f"link target {path_part} does not exist")
        return target

    def inline(self, text: str, links: bool = True) -> str:
        spans = code_spans(text)
        span_at = {start: (end, run) for start, end, run in spans}
        masked = []
        position = 0
        for start, end, _ in spans:
            masked.append(text[position:start])
            masked.append(MASK * (end - start))
            position = end
        masked.append(text[position:])
        masked_text = "".join(masked)
        out: list[str] = []
        position = 0

        def plain(upto: int) -> None:
            nonlocal position
            while position < upto:
                if position in span_at:
                    end, run = span_at[position]
                    out.append(render_code(text[position + run: end - run]))
                    position = end
                    continue
                following = masked_text.find(MASK, position, upto)
                stop = upto if following < 0 else following
                out.append(esc(text[position:stop]))
                position = stop

        for found in INLINE_RE.finditer(masked_text):
            if found.group(1) is not None and not links:
                continue
            plain(found.start())
            if found.group(1) is not None:
                href = self.link_target(found.group(2))
                label = self.inline(text[found.start(1): found.end(1)], links=False)
                out.append('<a href="' + esc(href) + '">' + label + "</a>")
            else:
                out.append("<strong>" + self.inline(text[found.start(3): found.end(3)], links=links) + "</strong>")
            position = found.end()
        plain(len(text))
        return "".join(out)

    def cells(self, row: str) -> list[str]:
        row = row.strip()
        if row.startswith("|"):
            row = row[1:]
        if row.endswith("|") and not row.endswith("\\|"):
            row = row[:-1]
        inside = bytearray(len(row))
        for start, end, _ in code_spans(row):
            inside[start:end] = b"\x01" * (end - start)
        cells = []
        start = 0
        for index, char in enumerate(row):
            if char == "|" and not inside[index] and (index == 0 or row[index - 1] != "\\"):
                cells.append(row[start:index])
                start = index + 1
        cells.append(row[start:])
        return [cell.strip().replace("\\|", "|") for cell in cells]

    def render(self, text: str) -> tuple[str, str]:
        """(title, body HTML) of the page."""
        lines = text.splitlines()
        index = 0
        if lines and lines[0].strip() == "---":
            for closing in range(1, len(lines)):
                if lines[closing].strip() == "---":
                    index = closing + 1
                    break
            else:
                self.number = 1
                raise self.fail("front matter is not closed")
        out: list[str] = []
        title = None
        paragraph: list[str] = []

        def flush() -> None:
            if paragraph:
                out.append("<p>" + self.inline(" ".join(part.strip() for part in paragraph)) + "</p>")
                paragraph.clear()

        while index < len(lines):
            raw = lines[index]
            self.number = index + 1
            stripped = raw.strip()
            fence = FENCE_RE.fullmatch(raw)
            if fence:
                flush()
                marker, info = fence.group(1), fence.group(2).strip()
                if not FENCE_INFO_RE.fullmatch(info):
                    raise self.fail("fence info must be one language word")
                body: list[str] = []
                opened = self.number
                index += 1
                while True:
                    if index >= len(lines):
                        self.number = opened
                        raise self.fail("code fence is not closed")
                    closing = FENCE_RE.fullmatch(lines[index])
                    if (closing and closing.group(1)[0] == marker[0] and len(closing.group(1)) >= len(marker)
                            and not closing.group(2).strip()):
                        break
                    body.append(lines[index])
                    index += 1
                language = f' class="language-{info}"' if info else ""
                content = "".join(line + "\n" for line in body)
                out.append(f"<pre><code{language}>" + esc(content) + "</code></pre>")
                index += 1
                continue
            if SRC_COMMENT_RE.fullmatch(stripped):
                flush()
                index += 1
                continue
            if "<!--" in raw:
                raise self.fail("an HTML comment other than one <!-- src: file:line --> line is refused")
            if not stripped:
                flush()
                index += 1
                continue
            heading = HEADING_RE.fullmatch(raw)
            if heading:
                flush()
                level = len(heading.group(1))
                content = heading.group(2).strip()
                index += 1
                if level == 1 and title is None:
                    title = content
                    continue
                anchor = slug(content)
                if not anchor:
                    raise self.fail("heading has no anchor text")
                if anchor in self.anchors:
                    raise self.fail(f"duplicate heading anchor #{anchor}")
                self.anchors.add(anchor)
                out.append(f'<h{level} id="{esc(anchor)}">' + self.inline(content) + f"</h{level}>")
                continue
            if (raw.startswith("|") and index + 1 < len(lines)
                    and TABLE_DELIMITER_RE.fullmatch(lines[index + 1].strip())):
                flush()
                header = self.cells(raw)
                parts = ["<table>", "<thead><tr>" + "".join("<th>" + self.inline(cell) + "</th>" for cell in header)
                         + "</tr></thead>", "<tbody>"]
                index += 2
                while index < len(lines) and lines[index].startswith("|"):
                    self.number = index + 1
                    row = self.cells(lines[index])
                    row += [""] * (len(header) - len(row))
                    parts.append("<tr>" + "".join("<td>" + self.inline(cell) + "</td>" for cell in row) + "</tr>")
                    index += 1
                parts.append("</tbody></table>")
                out.append("\n".join(parts))
                continue
            item_re = BULLET_RE if BULLET_RE.fullmatch(raw) else ORDERED_RE if ORDERED_RE.fullmatch(raw) else None
            if item_re is not None:
                flush()
                tag = "ul" if item_re is BULLET_RE else "ol"
                items: list[list[str]] = []
                while index < len(lines):
                    line = lines[index]
                    started = item_re.fullmatch(line)
                    if started:
                        items.append([started.group(1)])
                    elif line.startswith(" ") and line.strip() and not FENCE_RE.fullmatch(line):
                        items[-1].append(line.strip())
                    else:
                        break
                    if "<!--" in line:
                        self.number = index + 1
                        raise self.fail("an HTML comment other than one <!-- src: file:line --> line is refused")
                    index += 1
                rendered_items = []
                for entry in items:
                    rendered_items.append("<li>" + self.inline(" ".join(entry)) + "</li>")
                out.append(f"<{tag}>" + "".join(rendered_items) + f"</{tag}>")
                continue
            if QUOTE_RE.fullmatch(raw) and raw.startswith(">"):
                flush()
                quoted = []
                while index < len(lines) and lines[index].startswith(">"):
                    if "<!--" in lines[index]:
                        self.number = index + 1
                        raise self.fail("an HTML comment other than one <!-- src: file:line --> line is refused")
                    quoted.append(QUOTE_RE.fullmatch(lines[index]).group(1).strip())
                    index += 1
                out.append("<blockquote><p>" + self.inline(" ".join(quoted)) + "</p></blockquote>")
                continue
            paragraph.append(raw)
            index += 1
        flush()
        if title is None:
            self.number = 1
            raise self.fail("page must have a level-1 title")
        return title, "\n".join(out)


def page_title(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        heading = HEADING_RE.fullmatch(line)
        if heading and len(heading.group(1)) == 1:
            return heading.group(2).strip().replace("`", "")
    return path.stem


def render_pages(root: Path) -> dict[Path, str]:
    """HTML of every docs/a2a page, keyed by its output path."""
    docs = root / DOCS_REL
    sources = sorted(docs.glob("*.md"))
    names = frozenset(path.name for path in sources)
    titles = {path: page_title(path) for path in sources}
    nav_order = sorted(sources, key=lambda path: (path.stem != "index", path.stem))
    rendered = {}
    for path in sources:
        page = Page(root, path, names)
        title, body = page.render(path.read_text(encoding="utf-8"))
        nav = "\n".join(f'<a href="{esc(other.stem)}.html"' + (' aria-current="page"' if other == path else "")
                        + ">" + esc(titles[other]) + "</a>" for other in nav_order)
        values = {
            "@@TITLE@@": esc(title.replace("`", "")),
            "@@DESCRIPTION@@": esc(DESCRIPTION),
            "@@NAV@@": nav,
            "@@HERO@@": page.inline(title, links=False),
            "@@SOURCE@@": esc(path.name),
            "@@BODY@@": body,
        }
        rendered[path.with_suffix(".html")] = fill(TEMPLATE, values)
    return rendered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render docs/a2a/*.md to docs/a2a/*.html (standard library only).")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="repository root (default: the checkout holding this script)")
    parser.add_argument("--check", action="store_true",
                        help="write nothing; exit 1 when a committed page differs from a fresh render")
    args = parser.parse_args(argv)
    try:
        rendered = render_pages(args.root)
    except (RenderError, OSError, UnicodeDecodeError) as exc:
        wa.err(f"{PREFIX}: refused: {exc}")
        return EXIT_REFUSED
    try:
        orphans = orphan_pages(args.root, rendered)
    except OSError as exc:
        wa.err(f"{PREFIX}: refused: {exc}")
        return EXIT_REFUSED
    stale = []
    missing = []
    for out_path, document in rendered.items():
        relative = out_path.relative_to(args.root).as_posix()
        encoded = document.encode("utf-8")
        if args.check:
            if not out_path.is_file():
                source = out_path.with_suffix(".md").relative_to(args.root).as_posix()
                missing.append(f"{PREFIX}: missing page for {source}: {relative}")
            elif out_path.read_bytes() != encoded:
                stale.append(relative)
        elif not out_path.is_file() or out_path.read_bytes() != encoded:
            out_path.write_bytes(encoded)
            wa.out(f"{PREFIX}: wrote {relative}")
    # An orphan is never deleted here: removing a published page is the author's act.
    for orphan in orphans:
        wa.out(f"{PREFIX}: orphan page with no markdown source: {orphan}")
    for line in missing:
        wa.out(line)
    if stale:
        wa.out(f"{PREFIX}: stale: {', '.join(stale)} (run python3 scripts/render-a2a-docs.py)")
    if orphans or missing or stale:
        return EXIT_STALE
    if args.check:
        wa.out(f"{PREFIX}: ok: {len(rendered)} pages match a fresh render")
    return EXIT_OK


def orphan_pages(root: Path, rendered: dict[Path, str]) -> list[str]:
    """Every page under docs/a2a, at any depth, that no markdown source renders to."""
    docs = root / DOCS_REL
    expected = set(rendered)
    found = []
    for path in sorted(docs.rglob("*")):
        if path.suffix.casefold() in PAGE_SUFFIXES and path not in expected and not path.is_dir():
            found.append(path.relative_to(root).as_posix())
    return found


if __name__ == "__main__":
    sys.exit(main())
