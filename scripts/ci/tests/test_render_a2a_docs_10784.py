"""Red tests for scripts/render-a2a-docs.py (issue #10784, PR #10794 round-1 class D).

Invariants under test, for every input:
- the page holds no executable or remote-loading construct beyond the fixed template: raw HTML in the Markdown is
  escaped, a link scheme outside http, https, mailto, relative and fragment is refused, a protocol-relative link is
  refused, an HTML comment other than one ``<!-- src: file:line -->`` line is refused;
- page text never reaches an ``re`` replacement template (a backslash in a title is literal);
- the renderer is standard library only and runs in linear time (100K lines, 40K headings under a ceiling);
- ``--check`` is byte-for-byte: the committed pages match a fresh render, and one changed byte is stale.

The expected outputs below are written by hand, never computed by the renderer.
"""

import ast
import os
import subprocess
import sys
import tempfile
import time
import unittest
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
RENDERER = REPO / "scripts" / "render-a2a-docs.py"
SCRATCH = REPO / ".local-runs"
SUBPROCESS_TIMEOUT_SECS = 120
LARGE_DOC_LINES = 100_000
LARGE_DOC_HEADINGS = 40_000
LARGE_DOC_CEILING_SECS = 20.0
EXIT_OK = 0
EXIT_STALE = 1
EXIT_REFUSED = 2
DECISION_LINE = ("decision: escape all raw HTML and allow only a closed list of link schemes "
                 "(http, https, mailto, relative, fragment) over stripping known-bad tags")
PAGE_HEAD = "# Probe page\n\n"  # the probe body starts on line 3
BODY_LINE = 3

# (name, markdown body, exact HTML inside <main>)
RENDER_PROBES = (
    ("script tag", "<script>alert(1)</script>", "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>"),
    ("img onerror", "<img src=x onerror=alert(1)>", "<p>&lt;img src=x onerror=alert(1)&gt;</p>"),
    ("iframe", '<iframe src="https://evil.example/"></iframe>',
     "<p>&lt;iframe src=&quot;https://evil.example/&quot;&gt;&lt;/iframe&gt;</p>"),
    ("style tag", "<style>body{display:none}</style>", "<p>&lt;style&gt;body{display:none}&lt;/style&gt;</p>"),
    ("svg onload", "<svg onload=alert(1)>", "<p>&lt;svg onload=alert(1)&gt;</p>"),
    ("entity-encoded scheme", "&#106;avascript:alert(1)", "<p>&amp;#106;avascript:alert(1)</p>"),
    ("quote in href", '[x](https://a.example/"onmouseover=alert(1))',
     '<p><a href="https://a.example/&quot;onmouseover=alert(1)">x</a></p>'),
    ("https link", "[site](https://example.org/a?b=1&c=2)",
     '<p><a href="https://example.org/a?b=1&amp;c=2">site</a></p>'),
    ("mailto link", "[mail](mailto:team@example.org)", '<p><a href="mailto:team@example.org">mail</a></p>'),
    ("fragment link", "[top](#probe)", '<p><a href="#probe">top</a></p>'),
    ("html in link label", "[<b>x</b>](#probe)", '<p><a href="#probe">&lt;b&gt;x&lt;/b&gt;</a></p>'),
    ("code span", "`<b>` and **bold**", "<p><code>&lt;b&gt;</code> and <strong>bold</strong></p>"),
    ("double backtick span", "a ``x ` y`` b", "<p>a <code>x ` y</code> b</p>"),
    ("unmatched backtick", "a ` b", "<p>a ` b</p>"),
    ("link syntax inside code", "`[x](javascript:alert(1))`", "<p><code>[x](javascript:alert(1))</code></p>"),
    ("backslash text", r"a \1 \g<0> b", r"<p>a \1 \g&lt;0&gt; b</p>"),
    ("liquid braces", "use {{param}} here", "<p>use {{param}} here</p>"),
    ("heading anchor", "## `memory_notify`", '<h2 id="memory_notify"><code>memory_notify</code></h2>'),
    ("heading with html", "### <img src=x>", '<h3 id="img-src-x">&lt;img src=x&gt;</h3>'),
    ("fence", '```json\n{"a": "<b>"}\n```',
     '<pre><code class="language-json">{&quot;a&quot;: &quot;&lt;b&gt;&quot;}\n</code></pre>'),
    ("fence hides comment", "```\n<!-- hidden -->\n```", "<pre><code>&lt;!-- hidden --&gt;\n</code></pre>"),
    ("src comment dropped", "<!-- src: scripts/render-a2a-docs.py:1 -->\ntext", "<p>text</p>"),
    ("table", "| a | b |\n|---|---|\n| `x\\|y` | <i> |",
     "<table>\n<thead><tr><th>a</th><th>b</th></tr></thead>\n<tbody>\n"
     "<tr><td><code>x|y</code></td><td>&lt;i&gt;</td></tr>\n</tbody></table>"),
    ("bullet list", "- one\n- two\n  more", "<ul><li>one</li><li>two more</li></ul>"),
    ("ordered list", "1. one\n2. two", "<ol><li>one</li><li>two</li></ol>"),
    ("blockquote", "> <b>quoted</b>", "<blockquote><p>&lt;b&gt;quoted&lt;/b&gt;</p></blockquote>"),
)

# (name, markdown body, exact message after "<page>:<line>: ")
REFUSED_PROBES = (
    ("javascript scheme", "[x](javascript:alert(1))",
     "link scheme javascript: is not allowed (http, https, mailto, relative, fragment)"),
    ("mixed-case scheme", "[x](JaVaScRiPt:alert(1))",
     "link scheme javascript: is not allowed (http, https, mailto, relative, fragment)"),
    ("data scheme", "[x](data:text/html,hi)",
     "link scheme data: is not allowed (http, https, mailto, relative, fragment)"),
    ("vbscript scheme", "[x](vbscript:msgbox)",
     "link scheme vbscript: is not allowed (http, https, mailto, relative, fragment)"),
    ("protocol-relative", "[x](//evil.example/a)", "link target //evil.example/a is protocol-relative"),
    ("non-ascii target", "[x](https://ex\u00e4mple.org/)",
     "link target holds a space, a control or a non-ASCII character"),
    ("comment", "<!-- hidden -->", "an HTML comment other than one <!-- src: file:line --> line is refused"),
    ("inline comment", "text <!-- hidden --> text",
     "an HTML comment other than one <!-- src: file:line --> line is refused"),
    ("missing target", "[x](missing.md)", "link target missing.md does not exist"),
    ("escaping target", "[x](../../../../outside.txt)", "link target ../../../../outside.txt leaves the repository"),
    ("unclosed fence", "```\nopen", "code fence is not closed"),
    ("fence info injection", '```json" onclick="x\n```', "fence info must be one language word"),
    ("duplicate anchor", "## Same\n\n## Same", "duplicate heading anchor #same"),
)
DUPLICATE_ANCHOR_LINE = BODY_LINE + 2


ALLOWED_TAGS = frozenset(("html", "head", "meta", "title", "style", "body", "nav", "a", "header", "h1", "h2", "h3",
                          "h4", "h5", "h6", "main", "footer", "p", "code", "pre", "strong", "table", "thead", "tbody",
                          "tr", "th", "td", "ul", "ol", "li", "blockquote"))
ALLOWED_ATTRIBUTES = frozenset(("lang", "charset", "name", "content", "aria-label", "aria-current", "href", "id",
                                "class"))


class TagCollector(HTMLParser):
    """Every element and attribute name the browser would see, and every href value."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: set[str] = set()
        self.tag_counts: Counter = Counter()
        self.attributes: set[str] = set()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.tag_counts[tag] += 1
        for name, value in attrs:
            self.attributes.add(name)
            if name == "href":
                self.hrefs.append((value or "").strip().lower())

    def handle_comment(self, data):
        self.tags.add("<!--comment-->")


def run_renderer(root: Path, *extra: str) -> subprocess.CompletedProcess:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
           "TMPDIR": str(root)}
    return subprocess.run([sys.executable, "-I", str(RENDERER), "--root", str(root), *extra], capture_output=True,
                          text=True, env=env, timeout=SUBPROCESS_TIMEOUT_SECS, check=False)


def main_html(page: str) -> str:
    start = page.index("<main>\n") + len("<main>\n")
    return page[start: page.index("\n</main>", start)]


class RendererFixture(unittest.TestCase):
    def setUp(self):
        SCRATCH.mkdir(exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.root = Path(self._tmp.name)
        self.docs = self.root / "docs" / "a2a"
        self.docs.mkdir(parents=True)
        (self.root / "scripts").mkdir()
        (self.root / "scripts" / "render-a2a-docs.py").write_text("# fixture target of a src comment\n")

    def tearDown(self):
        self._tmp.cleanup()

    def render(self, body: str, name: str = "index.md", head: str = PAGE_HEAD):
        (self.docs / name).write_text(head + body + "\n", encoding="utf-8")
        html_path = self.docs / Path(name).with_suffix(".html")
        html_path.unlink(missing_ok=True)
        proc = run_renderer(self.root)
        page = html_path.read_text(encoding="utf-8") if proc.returncode == EXIT_OK else None
        return proc, page


class ProbeTable(RendererFixture):
    def test_every_probe_renders_exactly(self):
        for name, body, expected in RENDER_PROBES:
            with self.subTest(probe=name):
                proc, page = self.render(body)
                self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
                self.assertEqual(main_html(page), expected)

    def test_every_refused_probe_names_page_line_and_reason(self):
        for name, body, message in REFUSED_PROBES:
            with self.subTest(probe=name):
                proc, _ = self.render(body)
                self.assertEqual(proc.returncode, EXIT_REFUSED, proc.stdout + proc.stderr)
                line = DUPLICATE_ANCHOR_LINE if name == "duplicate anchor" else BODY_LINE
                self.assertIn(f"index.md:{line}: {message}", proc.stdout + proc.stderr)
                self.assertFalse((self.docs / "index.html").exists())

    def test_no_executable_or_remote_construct_outside_the_template(self):
        bodies = "\n\n".join(body for _, body, _ in RENDER_PROBES)
        proc, page = self.render(bodies.replace("## Same", "## Other"))
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        collector = TagCollector()
        collector.feed(page)
        collector.close()
        self.assertEqual(sorted(collector.tags - ALLOWED_TAGS), [])
        self.assertEqual(sorted(collector.attributes - ALLOWED_ATTRIBUTES), [])
        self.assertEqual(collector.tag_counts["style"], 1)
        for href in collector.hrefs:
            with self.subTest(href=href):
                self.assertFalse(href.startswith("//"))
                head = href.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
                if ":" in head:
                    self.assertIn(head.split(":", 1)[0], ("http", "https", "mailto"))
        style = page[page.index("<style>"): page.index("</style>")]
        for remote in ("@import", "url(", "http"):
            self.assertNotIn(remote, style)

    def test_backslash_title_is_literal(self):
        proc, page = self.render("text", head="# A \\1 \\g<0> title\n\n")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        self.assertIn("<title>A \\1 \\g&lt;0&gt; title | ai-memory</title>", page)
        self.assertIn('<header class="hero"><h1>A \\1 \\g&lt;0&gt; title</h1></header>', page)

    def test_front_matter_is_dropped_and_unterminated_is_refused(self):
        proc, page = self.render("text", head="---\npublished: false\n---\n# Probe page\n\n")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        self.assertNotIn("published", page)
        proc, _ = self.render("text", head="---\npublished: false\n# Probe page\n\n")
        self.assertEqual(proc.returncode, EXIT_REFUSED)
        self.assertIn("index.md:1: front matter is not closed", proc.stdout + proc.stderr)

    def test_md_links_resolve_to_pages_or_the_source_url(self):
        (self.docs / "other.md").write_text("# Other\n\ntext\n", encoding="utf-8")
        (self.root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
        (self.root / "docs" / "atlas.md").write_text("# Atlas\n", encoding="utf-8")
        (self.root / "docs" / "atlas.html").write_text("<!DOCTYPE html>\n", encoding="utf-8")
        proc, page = self.render("[o](other.md#other) [g](../guide.md) [a](../atlas.md)")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        self.assertEqual(main_html(page), '<p><a href="other.html#other">o</a> '
                         '<a href="https://github.com/alphaonedev/ai-memory-mcp/blob/release/v1.0.0/docs/guide.md">'
                         'g</a> <a href="../atlas.html">a</a></p>')

    def test_page_shell_loads_nothing_remote(self):
        proc, page = self.render("text")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        self.assertNotIn("<script", page.lower())
        self.assertNotIn("https://fonts", page)
        self.assertIn("font:16px/1.6 system-ui", page)


class Bounds(RendererFixture):
    def test_100k_line_document_renders_under_the_ceiling(self):
        unit = ("paragraph with `code` and **bold** and [link](#probe) text",
                "| `a` | b |", "- item `x`", "x ``` ` `` ``` ` `` ``` ` ``",
                "[" * 40 + "](" * 40 + "**" * 40, "")
        body = "\n".join(unit[index % len(unit)] if index % len(unit) != 1 else "plain row | text"
                         for index in range(LARGE_DOC_LINES))
        started = time.monotonic()
        proc, _ = self.render(body)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, EXIT_OK, (proc.stdout + proc.stderr)[-2000:])
        self.assertLess(elapsed, LARGE_DOC_CEILING_SECS)

    def test_one_100k_char_line_of_backticks_and_brackets_is_linear(self):
        body = "".join("`" * (1 + index % 7) + " " + "[a](" for index in range(LARGE_DOC_LINES // 10))
        started = time.monotonic()
        proc, _ = self.render(body)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, EXIT_OK, (proc.stdout + proc.stderr)[-2000:])
        self.assertLess(elapsed, LARGE_DOC_CEILING_SECS)

    def test_40k_headings_render_under_the_ceiling(self):
        body = "\n\n".join(f"## heading {index}" for index in range(LARGE_DOC_HEADINGS))
        started = time.monotonic()
        proc, page = self.render(body)
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, EXIT_OK, (proc.stdout + proc.stderr)[-2000:])
        self.assertLess(elapsed, LARGE_DOC_CEILING_SECS)
        self.assertEqual(page.count("<h2 id="), LARGE_DOC_HEADINGS)


class Regeneration(RendererFixture):
    def test_check_is_byte_for_byte(self):
        proc, _ = self.render("text")
        self.assertEqual(proc.returncode, EXIT_OK)
        proc = run_renderer(self.root, "--check")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        page = self.docs / "index.html"
        page.write_bytes(page.read_bytes().replace(b"text", b"texT", 1))
        proc = run_renderer(self.root, "--check")
        self.assertEqual(proc.returncode, EXIT_STALE)
        self.assertIn("stale: docs/a2a/index.html", proc.stdout)

    def test_committed_pages_match_a_fresh_render(self):
        proc = run_renderer(REPO, "--check")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)


# N4: every page in docs/a2a has a markdown source and every source has its page.
# Expected lines written out by hand.
ORPHAN_PAGES = {
    "old.html": "render-a2a-docs: orphan page with no markdown source: docs/a2a/old.html",
    "Index.HTML": "render-a2a-docs: orphan page with no markdown source: docs/a2a/Index.HTML",
    "legacy.htm": "render-a2a-docs: orphan page with no markdown source: docs/a2a/legacy.htm",
    "sub/nested.html": "render-a2a-docs: orphan page with no markdown source: docs/a2a/sub/nested.html",
}
MISSING_PAGE = "render-a2a-docs: missing page for docs/a2a/index.md: docs/a2a/index.html"


class PageSetN4(RendererFixture):
    def test_check_refuses_a_page_with_no_markdown_source(self):
        for name, expected in ORPHAN_PAGES.items():
            with self.subTest(page=name):
                proc, _ = self.render("text")
                self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
                orphan = self.docs / name
                orphan.parent.mkdir(parents=True, exist_ok=True)
                orphan.write_text("<p>left behind</p>\n", encoding="utf-8")
                proc = run_renderer(self.root, "--check")
                self.assertEqual(proc.returncode, EXIT_STALE, proc.stdout + proc.stderr)
                self.assertEqual(proc.stdout.splitlines(), [expected])
                orphan.unlink()

    def test_write_mode_names_an_orphan_and_keeps_it(self):
        proc, _ = self.render("text")
        orphan = self.docs / "old.html"
        orphan.write_text("<p>left behind</p>\n", encoding="utf-8")
        proc = run_renderer(self.root)
        self.assertEqual(proc.returncode, EXIT_STALE, proc.stdout + proc.stderr)
        self.assertIn(ORPHAN_PAGES["old.html"], proc.stdout.splitlines())
        self.assertTrue(orphan.is_file())

    def test_check_refuses_a_markdown_source_with_no_page(self):
        proc, _ = self.render("text")
        self.assertEqual(proc.returncode, EXIT_OK, proc.stdout + proc.stderr)
        (self.docs / "index.html").unlink()
        proc = run_renderer(self.root, "--check")
        self.assertEqual(proc.returncode, EXIT_STALE, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [MISSING_PAGE])


class SourceShape(unittest.TestCase):
    def test_standard_library_only(self):
        tree = ast.parse(RENDERER.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names)), [])

    def test_no_replacement_template_and_the_decision_is_recorded(self):
        source = RENDERER.read_text(encoding="utf-8")
        tree = ast.parse(source)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr in ("sub", "subn")]
        for call in calls:
            replacement = call.args[0] if call.args else None
            with self.subTest(line=call.lineno):
                self.assertIsInstance(replacement, ast.Constant, "an re replacement must be a literal")
        docstring = " ".join((ast.get_docstring(tree) or "").split())
        self.assertIn(DECISION_LINE, docstring)


if __name__ == "__main__":
    unittest.main()
