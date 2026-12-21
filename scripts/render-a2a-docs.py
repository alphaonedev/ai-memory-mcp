#!/usr/bin/env python3
"""Render docs/a2a/*.md to HTML pages using the A2A messaging atlas chrome.

Requires Python-Markdown. Each docs/a2a/<name>.md becomes docs/a2a/<name>.html.
Run from any directory after editing the Markdown; `--check` verifies the
committed HTML is current without writing.
"""
import argparse
import re
import sys
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "docs" / "a2a"
ATLAS = ROOT / "docs" / "a2a-messaging.html"
LAYOUT = ROOT / "docs" / "_layouts" / "doc.html"
EXTENSIONS = ["fenced_code", "tables", "toc"]
DESCRIPTION = "ai-memory agent-to-agent documentation: every MCP tool, HTTP route and CLI verb, with security notes and vendor-neutral wiring guides."
MD_LINK = re.compile(r'href="([^"#]+)\.md(#[^"]*)?"')
TITLE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.S)


CHROME_LINK = re.compile(r'(href|src)="(?!(?:[a-z][a-z0-9+.-]*:|/|#|\.\./))([^"]*)"')


def up_one(chrome: str) -> str:
    """Re-root the atlas chrome's relative links for a page one directory deeper."""
    return CHROME_LINK.sub(lambda m: m.group(1) + '="../' + m.group(2).removeprefix("./") + '"', chrome)


def build_head(atlas: str, layout: str, title: str) -> str:
    head = atlas[: atlas.index("</nav>") + len("</nav>")]
    head = re.sub(r"<title>.*?</title>", "<title>" + title + " | ai-memory</title>", head, count=1, flags=re.S)
    head = re.sub(r'<meta name="description"[^>]*>', '<meta name="description" content="' + DESCRIPTION + '">', head)
    head = head.replace('class="current" href="a2a-messaging.html"', 'href="a2a-messaging.html"')
    main_styles = layout[layout.index("main{"): layout.index("/* rouge")]
    return up_one(head.replace("</style>", main_styles + "</style>"))


def render(md_path: Path, atlas: str, layout: str) -> str:
    body = markdown.markdown(md_path.read_text(encoding="utf-8"), extensions=EXTENSIONS)
    body = MD_LINK.sub(lambda m: 'href="' + m.group(1) + ".html" + (m.group(2) or "") + '"', body)
    hero = TITLE.search(body)
    if hero is None:
        raise ValueError(md_path.name + ": page must start with a level-1 title")
    body = body[: hero.start()] + body[hero.end():]
    head = build_head(atlas, layout, re.sub(r"<[^>]+>", "", hero[1]))
    footer = up_one(atlas[atlas.index("<footer>"):])
    return head + '\n<header class="hero"><h1>' + hero[1] + "</h1></header>\n<main>\n" + body + "\n</main>\n" + footer


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if committed HTML is stale")
    args = parser.parse_args(argv)
    atlas = ATLAS.read_text(encoding="utf-8")
    layout = LAYOUT.read_text(encoding="utf-8")
    stale = []
    for md_path in sorted(SRC_DIR.glob("*.md")):
        html = render(md_path, atlas, layout)
        out = md_path.with_suffix(".html")
        if args.check:
            if not out.exists() or out.read_text(encoding="utf-8") != html:
                stale.append(out.name)
        else:
            out.write_text(html, encoding="utf-8")
            print("wrote", out.relative_to(ROOT))
    if stale:
        print("stale: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
