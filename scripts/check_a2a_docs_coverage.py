#!/usr/bin/env python3
"""A2A documentation coverage gate (issue #10784).

Every item of the A2A-facing surface is derived from the Rust source, and
every derived item must be classified: listed in ``docs/a2a/MANIFEST.txt``
(documented) or in ``docs/a2a/EXCLUSIONS.txt`` (with a reason). There is
no name pattern: a source item in neither file fails the gate, and a
registration form the parser cannot classify is a usage error (exit 2),
never a silent skip.

Source items (comments and ``#[cfg(test)]`` code are not source):

* ``mcp_tool``    every ``pub const`` in ``pub mod tool_names`` of
                  ``src/mcp/registry.rs`` and the ``fn name()`` of every
                  ``impl McpTool for X`` under ``src/``.
* ``http_route``  every ``.route(PATH, METHODS)`` call under ``src/``;
                  ``PATH`` is a string literal or a path constant.
* ``cli_verb``    every variant of ``pub enum Command`` in
                  ``src/daemon_runtime.rs`` and, recursively, of every
                  subcommand enum below it (space-joined path).
* ``helper_tool`` ``tools/a2a/*.py`` when that directory exists.
* ``env_var``     every ``AI_MEMORY_*`` name inside a string literal, the
                  literal argument of ``env::var``/``env::var_os`` and the
                  ``env = "..."`` of a clap argument.
* ``env_prefix``  an ``AI_MEMORY_*`` name in a literal that ends in ``_``.
* ``config_key``  every leaf key of ``AppConfig`` (``src/config.rs``),
                  walked through nested structs with serde renames.

File forms (``#`` starts a comment line)::

    MANIFEST.txt     <kind> <name>
    EXCLUSIONS.txt   <kind> <name> -- <class>: <text>

``<class>`` is one of ``REASON_CLASSES`` and ``<text>`` is prose: at least
``MIN_REASON_CHARS`` characters and ``MIN_REASON_WORDS`` distinct words, with
no run of single-character words or one character repeated. An exclusion or manifest line for an item
that is no longer in source fails the gate.

A manifest item is documented when ``docs/a2a/*.md`` holds a rendered
heading (outside fences and HTML comments) whose whole text is one code
span equal to the item key, whose body has every required label with
text, at least one ``<!-- src: file:line -->`` naming an existing file
and a line inside it, and whose page ``<stem>.html`` carries the heading
anchor. Relative links in the markdown and the HTML must resolve. For an
MCP tool the **Parameters** table must list exactly the request struct
fields, with the required column matching the schema.

decision: classify-every-source-item (manifest or reasoned exclusion) over a
name pattern (``memory_signal_*`` and friends) because the pattern silently
dropped 226 items and let a new tool pass.

Every scan is linear in its input. Exit codes: 0 pass, 1 coverage
failure, 2 usage error or unclassifiable source. Python 3.12+, standard
library only.
"""

from __future__ import annotations

import argparse
import html
import itertools
import re
import string
import sys
from dataclasses import dataclass, field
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


WA_PROG = "check_a2a_docs_coverage"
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
    print("::error title=check_a2a_docs_coverage refused::check_a2a_docs_coverage: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)


EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

PREFIX = "a2a-docs-coverage"
DOCS_REL = Path("docs/a2a")
MANIFEST_REL = DOCS_REL / "MANIFEST.txt"
EXCLUSIONS_REL = DOCS_REL / "EXCLUSIONS.txt"
SRC_REL = Path("src")
REGISTRY_REL = Path("src/mcp/registry.rs")
ROUTES_REL = Path("src/handlers/routes.rs")
COMMAND_REL = Path("src/daemon_runtime.rs")
COMMAND_ENUM = "Command"
CONFIG_REL = Path("src/config.rs")
CONFIG_ROOT = "AppConfig"
HELPER_DIR_REL = Path("tools/a2a")
CLI_PROGRAM = "ai-memory"

KINDS = ("mcp_tool", "http_route", "cli_verb", "helper_tool", "env_var", "env_prefix", "config_key")
OPERATION_KINDS = frozenset({"mcp_tool", "http_route", "cli_verb", "helper_tool"})
OPERATION_LABELS = ("Purpose", "Parameters", "Request", "Response", "Errors", "Auth")
SETTING_LABELS = ("Purpose", "Values", "Default", "Security")
REASON_CLASSES = ("not-a2a", "internal", "test-harness", "deprecated")
MIN_REASON_CHARS = 24
# A reason is prose: this many distinct words (case folded, edge punctuation
# dropped), no word of one character repeated, no run of single-character words.
MIN_REASON_WORDS = 4
MAX_SINGLE_CHAR_RUN = 2
MIN_REPEATED_CHAR_TOKEN = 4
MAX_ECHO_CHARS = 160
MAX_TYPE_DEPTH = 12
ENV_NAME_PREFIX = "AI_MEMORY_"
HTTP_METHODS = ("get", "post", "put", "delete", "patch")
UNCLASSIFIABLE_METHODS = frozenset(
    {"any", "on", "head", "options", "trace", "connect", "get_service", "post_service", "any_service", "on_service"}
)
UNCLASSIFIABLE_ROUTER_CALLS = ("nest", "nest_service", "route_service")
REQUIRED_CELLS = ("yes", "no", "yes (handler)", "conditional")
HANDLER_REQUIRED_CELL = "yes (handler)"

# --- lexing ---------------------------------------------------------------

TOKEN_RE = re.compile(r"//|/\*|\b(?:br|r)(#*)\"|\bb\"|\"|'")
STRING_BODY_RE = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
CHAR_RE = re.compile(r"'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.))'")
CFG_ATTR_RE = re.compile(r"#\s*\[\s*cfg\s*\(")
# One cfg token: an identifier, a plain string literal, or punctuation. Any
# other text (a path, a number, a raw string, a macro variable) is unreadable.
CFG_TOKEN_RE = re.compile(r"\s*(?:([A-Za-z_][A-Za-z0-9_]*)|\"((?:[^\"\\]|\\.)*)\"|([(),=]))")
CFG_TEST = "test"
CFG_COMBINATORS = frozenset({"all", "any", "not"})
CFG_LITERALS = {"true": True, "false": False}
MAX_CFG_TOKENS = 512
MAX_CFG_DEPTH = 32
MAX_CFG_ATOMS = 8  # free predicates besides `test`; 2**8 assignments at most
PATH_ATTR_RE = re.compile(r'#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]')
BODY_START_RE = re.compile(r"[{;(]")
ITEM_TOKEN_RE = re.compile(r"[()\[\]{};]")
CRATE_ALIAS_RE = re.compile(r"\bpub\s+use\s+([A-Za-z_]\w*)\s+as\s+([A-Za-z_]\w*)\s*;")
MOD_DECL_RE = re.compile(r"\bmod\s+([A-Za-z_]\w*)\s*;")

# --- source patterns --------------------------------------------------------

TOOL_NAMES_MOD_RE = re.compile(r"\bmod\s+tool_names\s*\{")
CONST_STR_RE = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*&\s*(?:'static\s+)?str\s*=\s*\"([^\"\\]*)\"\s*;")
CONST_LIST_RE = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*&\s*(?:'static\s+)?\[\s*&\s*(?:'static\s+)?str\s*\]\s*=\s*&\s*\[")
CONST_DECL_RE = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:")
IMPL_TOOL_RE = re.compile(r"\bimpl\s+(?:[\w:]+::)?McpTool\s+for\s+([A-Za-z_]\w*)")
FN_NAME_RE = re.compile(r"\bfn\s+name\s*\(\s*\)")
SCHEMA_FOR_RE = re.compile(r"input_schema_for\s*::\s*<\s*([\w:]+)\s*>")
TOOL_CONST_EXPR_RE = re.compile(r"(?:[\w:]*::)?tool_names::([A-Z][A-Z0-9_]*)")
STRING_LITERAL_RE = re.compile(r'"([^"\\]*)"')
ROUTE_CALL_RE = re.compile(r"\.\s*route\s*\(")
ROUTER_FORM_RE = re.compile(r"\.\s*(" + "|".join(UNCLASSIFIABLE_ROUTER_CALLS) + r")\s*\(")
PATH_CONST_EXPR_RE = re.compile(r"(?:([\w:]*)::)?([A-Z][A-Z0-9_]*)")
IDENT_CALL_RE = re.compile(r"\b([a-z_][a-z0-9_]*)\s*(?:::\s*<[^<>]*>\s*)?\(")
ENV_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])AI_MEMORY_([A-Z0-9_]*)")
ENV_CALL_RE = re.compile(r"\benv\s*::\s*(?:var|var_os)\s*\(\s*\"([^\"\\]*)\"")
CLAP_ATTR_RE = re.compile(r"#\s*!?\s*\[\s*(?:arg|clap|command)\s*\(")
CLAP_ENV_ARG_RE = re.compile(r"env\b\s*(=(?!=))?\s*")
CONCAT_MACRO_RE = re.compile(r"\b(concat|concatcp|formatcp)\s*!\s*([(\[{])")
LITERAL_ARG_SKEL_RE = re.compile(r"(?:r#*)?\"\s*\"#*")
SCALAR_ARG_RE = re.compile(r"-?[0-9][0-9_]*|true|false")
ENV_NAME_MARK = "AI_MEMORY"
SERDE_PAREN_RE = re.compile(r"\b(rename_all|rename|alias)\s*\(")
ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")
TYPE_DEF_RE = re.compile(r"\b(struct|enum)\s+([A-Za-z_]\w*)")
MANUAL_DESERIALIZE_RE = re.compile(r"\bimpl\s*<[^>]*>\s*(?:[\w:]*::)?Deserialize\s*<[^>]*>\s*for\s+([A-Za-z_]\w*)")
USE_STMT_RE = re.compile(r"\buse\s+([^;]*);")
WRAPPER_TYPE_RE = re.compile(r"(?:[\w:]*::)?(?:Option|Box|Arc|Rc)\s*<(.*)>", re.S)
LIST_TYPE_RE = re.compile(r"(?:[\w:]*::)?(?:Vec|VecDeque|BTreeSet|HashSet)\s*<(.*)>", re.S)
MAP_TYPE_RE = re.compile(r"(?:[\w:]*::)?(?:HashMap|BTreeMap|IndexMap)\s*<(.*)>", re.S)
BASE_TYPE_RE = re.compile(r"(?:([\w:]*)::)?([A-Za-z_]\w*)\s*(?:<.*>)?", re.S)
FIELD_RE = re.compile(r"(?:pub\s*(?:\([^)]*\))?\s+)?(?:r#)?([A-Za-z_]\w*)\s*:\s*(.+)", re.S)
VARIANT_RE = re.compile(r"([A-Za-z_]\w*)\s*(.*)", re.S)
ATTR_KV_RE = re.compile(r"\b(\w+)\s*=\s*\"([^\"\\]*)\"")
ATTR_WORD_RE = re.compile(r"\b(default|flatten|skip|skip_deserializing|transparent|subcommand|from|try_from)\b")
SERDE_GROUP_RE = re.compile(r"\bserde\s*\(")
SCHEMARS_GROUP_RE = re.compile(r"\bschemars\s*\(")
CLAP_GROUP_RE = re.compile(r"\b(?:command|clap)\s*\(")
DERIVE_RE = re.compile(r"#\s*\[\s*derive\s*\(([^)]*)\)")

# --- markdown patterns ------------------------------------------------------

HEADING_RE = re.compile(r"(#{1,6}) (.*)")
FENCE_RE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
KEY_HEADING_RE = re.compile(r"`([^`]+)`")
SRC_COMMENT_RE = re.compile(r"<!-- src: (\S+):(\d+) -->")
LABEL_RE = re.compile(r"\*\*([A-Za-z]+)\*\*(.*)")
# Same link shape as scripts/render-a2a-docs.py: one level of balanced parentheses in the target.
LINK_RE = re.compile(r"\[[^\[\]\n]*\]\(((?:[^()\s]|\([^()\s]*\))+)\)")
SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
SLUG_DROP_RE = re.compile(r"[^a-z0-9_]+")
HTML_ID_RE = re.compile(r"\sid=\"([^\"]*)\"")
HTML_LINK_RE = re.compile(r"\s(?:href|src)=\"([^\"]*)\"")
TABLE_SEPARATOR_RE = re.compile(r"\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?")
CODE_SPAN_RE = re.compile(r"`([^`]+)`")


class GateError(Exception):
    """Unreadable input or a source form the gate cannot classify (exit 2)."""


@dataclass(frozen=True, order=True)
class Item:
    kind: str
    name: str

    def key(self) -> str:
        if self.kind == "cli_verb":
            return f"{CLI_PROGRAM} {self.name}"
        return self.name

    def label(self) -> str:
        return f"{self.kind} {self.name}"


def slug(text: str) -> str:
    """Anchor id of a heading: lower case, runs outside [a-z0-9_] become one hyphen."""
    return SLUG_DROP_RE.sub("-", text.lower()).strip("-")


def echo(text: str) -> str:
    text = text.strip()
    if len(text) > MAX_ECHO_CHARS:
        return text[:MAX_ECHO_CHARS] + "..."
    return text


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GateError(f"cannot read {path}: {exc}") from exc


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def blank(text: str) -> str:
    """Every character except a newline becomes a space (offsets and lines kept)."""
    if "\n" not in text:
        return " " * len(text)
    return "\n".join(" " * len(part) for part in text.split("\n"))


# --- Rust lexer ---------------------------------------------------------------


@dataclass
class RustFile:
    rel: str
    text: str
    code: str  # comments blanked, strings kept
    skel: str  # comments and string/char contents blanked
    literals: list[tuple[int, str]]  # (position, content) of every string literal

    def line(self, pos: int) -> int:
        return line_of(self.text, pos)


def lex_rust(text: str) -> tuple[str, str, list[tuple[int, str]]]:
    """Blank comments (both outputs) and literal contents (skeleton only).

    Positions and newlines are preserved, so offsets agree across the three
    strings. Linear: every character is consumed once by a regex step.
    """
    code: list[str] = []
    skel: list[str] = []
    literals: list[tuple[int, str]] = []
    pos = 0
    size = len(text)
    while pos < size:
        match = TOKEN_RE.search(text, pos)
        if match is None:
            code.append(text[pos:])
            skel.append(text[pos:])
            break
        start = match.start()
        code.append(text[pos:start])
        skel.append(text[pos:start])
        token = match.group(0)
        if token == "//":
            end = text.find("\n", start)
            end = size if end < 0 else end
            code.append(blank(text[start:end]))
            skel.append(blank(text[start:end]))
            pos = end
        elif token == "/*":
            depth = 1
            cursor = start + 2
            while depth and cursor < size:
                opening = text.find("/*", cursor)
                closing = text.find("*/", cursor)
                if closing < 0:
                    cursor = size
                    break
                if 0 <= opening < closing:
                    depth += 1
                    cursor = opening + 2
                else:
                    depth -= 1
                    cursor = closing + 2
            code.append(blank(text[start:cursor]))
            skel.append(blank(text[start:cursor]))
            pos = cursor
        elif token == "'":
            char = CHAR_RE.match(text, start)
            if char is None:  # lifetime or label
                code.append("'")
                skel.append("'")
                pos = start + 1
            else:
                code.append(char.group(0))
                skel.append("'" + blank(char.group(0)[1:-1]) + "'")
                pos = char.end()
        elif match.group(1) is not None:  # raw string r#"..."#
            hashes = match.group(1)
            body_start = match.end()
            terminator = '"' + hashes
            end = text.find(terminator, body_start)
            body_end = size if end < 0 else end
            stop = size if end < 0 else end + len(terminator)
            literals.append((start, text[body_start:body_end]))
            code.append(text[start:stop])
            skel.append(text[start:body_start] + blank(text[body_start:body_end]) + text[body_end:stop])
            pos = stop
        else:  # "..." or b"..."
            body_start = match.end()
            body = STRING_BODY_RE.match(text, body_start)
            if body is None:
                body_end, stop = size, size
            else:
                body_end, stop = body.end() - 1, body.end()
            literals.append((start, text[body_start:body_end]))
            code.append(text[start:stop])
            skel.append(text[start:body_start] + blank(text[body_start:body_end]) + text[body_end:stop])
            pos = stop
    return "".join(code), "".join(skel), literals


def match_close(skel: str, open_pos: int) -> int:
    """Index of the bracket closing the one at ``open_pos`` (skeleton text)."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    opener = skel[open_pos]
    closer = pairs[opener]
    depth = 0
    pattern = re.compile(re.escape(opener) + "|" + re.escape(closer))
    for found in pattern.finditer(skel, open_pos):
        depth += 1 if found.group(0) == opener else -1
        if depth == 0:
            return found.start()
    return len(skel) - 1


def item_end(skel: str, start: int) -> int:
    """End offset of the item starting at ``start``: its ``;`` or its closing brace."""
    depth = 0
    for found in ITEM_TOKEN_RE.finditer(skel, start):
        char = found.group(0)
        pos = found.start()
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(0, depth - 1)
        elif char == ";" and depth == 0:
            return pos + 1
        elif char == "{" and depth == 0:
            return match_close(skel, pos) + 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
    return len(skel)


def skip_attributes(skel: str, pos: int) -> int:
    size = len(skel)
    while True:
        while pos < size and skel[pos].isspace():
            pos += 1
        if pos < size and skel[pos] == "#":
            bracket = skel.find("[", pos)
            if bracket < 0:
                return pos
            pos = match_close(skel, bracket) + 1
            continue
        return pos


class CfgUnreadable(Exception):
    """A cfg condition the evaluator cannot read fully; the item counts as production."""


# A parsed cfg condition: ("atom", key) | ("const", bool) | ("all" | "any", [nodes]) | ("not", [node]).
CfgNode = tuple[str, object]


def cfg_tokens(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    size = len(text)
    while pos < size:
        found = CFG_TOKEN_RE.match(text, pos)
        if found is None:
            if text[pos:].strip():
                raise CfgUnreadable("unreadable text")
            break
        if found.group(1) is not None:
            tokens.append(("ident", found.group(1)))
        elif found.group(2) is not None:
            tokens.append(("str", found.group(2)))
        else:
            tokens.append(("punct", found.group(3)))
        if len(tokens) > MAX_CFG_TOKENS:
            raise CfgUnreadable("too many tokens")
        pos = found.end()
    return tokens


def cfg_parse(tokens: list[tuple[str, str]]) -> CfgNode:
    cursor = 0

    def peek() -> tuple[str, str] | None:
        return tokens[cursor] if cursor < len(tokens) else None

    def take() -> tuple[str, str]:
        nonlocal cursor
        token = peek()
        if token is None:
            raise CfgUnreadable("unexpected end")
        cursor += 1
        return token

    def predicate(depth: int) -> CfgNode:
        if depth > MAX_CFG_DEPTH:
            raise CfgUnreadable("nesting too deep")
        kind, value = take()
        if kind != "ident":
            raise CfgUnreadable("predicate is not a name")
        following = peek()
        if following == ("punct", "="):
            take()
            kind_value, text = take()
            if kind_value != "str":
                raise CfgUnreadable("key value is not a string")
            return ("atom", f'{value}="{text}"')
        if following == ("punct", "("):
            if value not in CFG_COMBINATORS:
                raise CfgUnreadable("unknown predicate function")
            take()
            children: list[CfgNode] = []
            while peek() != ("punct", ")"):
                children.append(predicate(depth + 1))
                if peek() == ("punct", ","):
                    take()
                elif peek() != ("punct", ")"):
                    raise CfgUnreadable("list item not followed by `,` or `)`")
            take()
            if value == "not" and len(children) != 1:
                raise CfgUnreadable("not() takes one predicate")
            return (value, children)
        if value in CFG_COMBINATORS:
            raise CfgUnreadable("combinator without a list")
        if value in CFG_LITERALS:
            return ("const", CFG_LITERALS[value])
        return ("atom", value)

    node = predicate(0)
    if cursor != len(tokens):
        raise CfgUnreadable("text after the predicate")
    return node


def cfg_atoms(node: CfgNode, into: set[str]) -> None:
    kind, value = node
    if kind == "atom":
        into.add(str(value))
    elif kind in CFG_COMBINATORS:
        for child in value:  # type: ignore[union-attr]
            cfg_atoms(child, into)


def cfg_eval(node: CfgNode, truth: dict[str, bool]) -> bool:
    kind, value = node
    if kind == "atom":
        return truth[str(value)]
    if kind == "const":
        return bool(value)
    children: list[CfgNode] = value  # type: ignore[assignment]
    if kind == "all":
        return all(cfg_eval(child, truth) for child in children)
    if kind == "any":
        return any(cfg_eval(child, truth) for child in children)
    return not cfg_eval(children[0], truth)


def cfg_is_test_only(condition: str) -> bool:
    """True only when ``condition`` holds for some values with ``test`` true and never with it false.

    decision: evaluate the cfg expression tree with unknown-means-production over
    pattern-matching `not(...)`, because the pattern mis-read 22 production
    attributes and hid a shipped env var. Every other predicate is treated as a
    free boolean (a superset of what the compiler can set), so a condition the
    real targets could reach without `test` is never read as test-only.
    """
    try:
        node = cfg_parse(cfg_tokens(condition))
    except CfgUnreadable:
        return False
    atoms: set[str] = set()
    cfg_atoms(node, atoms)
    if CFG_TEST not in atoms:
        return False
    others = sorted(atoms - {CFG_TEST})
    if len(others) > MAX_CFG_ATOMS:
        return False
    reachable_with_test = False
    for values in itertools.product((False, True), repeat=len(others)):
        truth = dict(zip(others, values))
        truth[CFG_TEST] = False
        if cfg_eval(node, truth):
            return False
        truth[CFG_TEST] = True
        reachable_with_test = reachable_with_test or cfg_eval(node, truth)
    return reachable_with_test


def strip_test_regions(rust: RustFile) -> list[str]:
    """Blank every test-only ``#[cfg(...)]`` item; return names of test-only ``mod x;`` declarations."""
    ranges: list[tuple[int, int]] = []
    declared: list[str] = []
    for attr in CFG_ATTR_RE.finditer(rust.skel):
        open_paren = attr.end() - 1
        close_paren = match_close(rust.skel, open_paren)
        bracket_close = rust.skel.find("]", close_paren)
        if bracket_close < 0 or rust.skel[close_paren + 1 : bracket_close].strip():
            continue
        # Read the condition from the code text: literal contents (feature names) matter.
        if not cfg_is_test_only(rust.code[open_paren + 1 : close_paren]):
            continue
        body_start = skip_attributes(rust.skel, bracket_close + 1)
        end = item_end(rust.skel, body_start)
        head = rust.code[attr.start() : end]
        decl = MOD_DECL_RE.search(rust.skel[body_start:end])
        if decl is not None and rust.skel[body_start:end].rstrip().endswith(";"):
            path_attr = PATH_ATTR_RE.search(head)
            declared.append(path_attr.group(1) if path_attr else decl.group(1))
        ranges.append((attr.start(), end))
    if ranges:
        code_parts: list[str] = []
        skel_parts: list[str] = []
        cursor = 0
        for start, end in sorted(ranges):
            if start < cursor:
                start = cursor
            if end <= cursor:
                continue
            code_parts += [rust.code[cursor:start], blank(rust.code[start:end])]
            skel_parts += [rust.skel[cursor:start], blank(rust.skel[start:end])]
            cursor = end
        code_parts.append(rust.code[cursor:])
        skel_parts.append(rust.skel[cursor:])
        rust.code = "".join(code_parts)
        rust.skel = "".join(skel_parts)
        rust.literals = [
            (pos, body) for pos, body in rust.literals if not any(start <= pos < end for start, end in ranges)
        ]
    return declared


def is_test_path(rel: Path) -> bool:
    name = rel.name
    return (
        "tests" in rel.parts[:-1]
        or name == "tests.rs"
        or name.endswith("_tests.rs")
        or name.startswith("test_")
    )


def module_dir(rel: Path) -> Path:
    if rel.name in ("mod.rs", "lib.rs", "main.rs"):
        return rel.parent
    return rel.parent / rel.stem


def load_sources(root: Path) -> dict[str, RustFile]:
    src = root / SRC_REL
    if not src.is_dir():
        raise GateError(f"source directory {SRC_REL} is missing under {root}")
    files: dict[str, RustFile] = {}
    test_files: set[str] = set()
    for path in sorted(src.rglob("*.rs")):
        rel = path.relative_to(root)
        if is_test_path(rel):
            continue
        text = read_text(path)
        code, skel, literals = lex_rust(text)
        rust = RustFile(rel.as_posix(), text, code, skel, literals)
        for name in strip_test_regions(rust):
            base = module_dir(rel)
            if name.endswith(".rs"):
                test_files.add((rel.parent / name).as_posix())
            else:
                test_files.add((base / f"{name}.rs").as_posix())
                test_files.add((base / name / "mod.rs").as_posix())
        files[rust.rel] = rust
    for rel in test_files:
        files.pop(rel, None)
    return files


# --- type index ---------------------------------------------------------------


@dataclass
class TypeDef:
    kind: str  # struct | enum
    name: str
    rust: RustFile
    start: int
    attrs: str
    body: tuple[int, int] | None  # inside braces, or None for tuple/unit structs


@dataclass
class SourceModel:
    files: dict[str, RustFile]
    types: dict[str, list[TypeDef]] = field(default_factory=dict)
    manual_deserialize: set[str] = field(default_factory=set)
    items: set[Item] = field(default_factory=set)
    tool_schema: dict[str, tuple[str, RustFile]] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)  # crate-root `pub use a as b;`


def preceding_attrs(rust: RustFile, start: int) -> str:
    cut = max(rust.skel.rfind(";", 0, start), rust.skel.rfind("}", 0, start), rust.skel.rfind("{", 0, start))
    return rust.code[cut + 1 : start]


def index_types(model: SourceModel) -> None:
    crate_root = model.files.get("src/lib.rs")
    if crate_root is not None:
        for found in CRATE_ALIAS_RE.finditer(crate_root.code):
            model.aliases[found.group(2)] = found.group(1)
    for rust in model.files.values():
        for found in TYPE_DEF_RE.finditer(rust.skel):
            kind, name = found.group(1), found.group(2)
            cursor = found.end()
            brace = None
            tail = BODY_START_RE.search(rust.skel, cursor)
            if tail is not None and tail.group(0) == "{":
                brace = tail.start()
            body = None
            if brace is not None:
                body = (brace + 1, match_close(rust.skel, brace))
            model.types.setdefault(name, []).append(
                TypeDef(kind, name, rust, found.start(), preceding_attrs(rust, found.start()), body)
            )
        for found in MANUAL_DESERIALIZE_RE.finditer(rust.code):
            model.manual_deserialize.add(found.group(1))


def module_files(module: str, aliases: dict[str, str]) -> set[str]:
    parts = [part for part in module.split("::") if part and part not in ("crate", "self", "super")]
    if not parts:
        return set()
    parts[0] = aliases.get(parts[0], parts[0])
    joined = "/".join(parts)
    return {f"src/{joined}.rs", f"src/{joined}/mod.rs"}


def lookup_type(model: SourceModel, name: str, qualifier: str, origin: RustFile, wanted: str | None = None) -> TypeDef | None:
    candidates = [d for d in model.types.get(name, []) if wanted is None or d.kind == wanted]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    same = [d for d in candidates if d.rust is origin]
    if len(same) == 1:
        return same[0]
    hints: set[str] = set()
    if qualifier:
        hints |= module_files(qualifier, model.aliases)
        last = model.aliases.get(qualifier.split("::")[-1], qualifier.split("::")[-1])
        hinted = [d for d in candidates if Path(d.rust.rel).stem == last or Path(d.rust.rel).parent.name == last]
        if len(hinted) == 1:
            return hinted[0]
    word = re.compile(r"\b" + re.escape(name) + r"\b")
    for use in USE_STMT_RE.finditer(origin.code):
        statement = use.group(1)
        if not word.search(statement):
            continue
        head = statement.split("{", 1)[0].rstrip(":")
        if "{" not in statement:
            head = statement.rsplit("::", 1)[0]
        hints |= module_files(head, model.aliases)
    hinted = [d for d in candidates if d.rust.rel in hints]
    if len(hinted) == 1:
        return hinted[0]
    where = ", ".join(sorted(f"{d.rust.rel}:{d.rust.line(d.start)}" for d in candidates))
    raise GateError(f"{origin.rel}: type {name} is ambiguous ({where})")


def split_top(rust: RustFile, start: int, end: int) -> list[tuple[int, int]]:
    """Comma-separated chunks of ``[start, end)`` at bracket depth zero."""
    chunks: list[tuple[int, int]] = []
    depth = 0
    angle = 0
    chunk_start = start
    skel = rust.skel
    for found in re.finditer(r"[()\[\]{}<>,]", skel[start:end]):
        char = found.group(0)
        pos = start + found.start()
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "<" and depth == 0:
            angle += 1
        elif char == ">" and depth == 0 and pos > 0 and skel[pos - 1] not in "-=":
            angle = max(0, angle - 1)
        elif char == "," and depth == 0 and angle == 0:
            chunks.append((chunk_start, pos))
            chunk_start = pos + 1
    if rust.skel[chunk_start:end].strip():
        chunks.append((chunk_start, end))
    return chunks


def split_attrs(rust: RustFile, start: int, end: int) -> tuple[list[str], int]:
    attrs: list[str] = []
    pos = start
    while True:
        while pos < end and rust.skel[pos].isspace():
            pos += 1
        if pos < end and rust.skel[pos] == "#":
            bracket = rust.skel.find("[", pos, end)
            if bracket < 0:
                break
            close = match_close(rust.skel, bracket)
            attrs.append(rust.code[pos : close + 1])
            pos = close + 1
            continue
        return attrs, pos
    return attrs, pos


def attr_group(attrs: list[str], group_re: re.Pattern[str], where: str = "") -> tuple[dict[str, str], set[str]]:
    values, words, _ = attr_group_all(attrs, group_re, where)
    return values, words


def attr_group_all(
    attrs: list[str], group_re: re.Pattern[str], where: str = ""
) -> tuple[dict[str, str], set[str], list[tuple[str, str]]]:
    """First value per key, bare words, and every (key, value) pair in order.

    A serde group that spells `rename(...)`, `rename_all(...)` or `alias(...)`
    is refused: the key-value reader would read its inner pairs as other keys.
    """
    values: dict[str, str] = {}
    words: set[str] = set()
    pairs: list[tuple[str, str]] = []
    for attr in attrs:
        for group in group_re.finditer(attr):
            inner = attr[group.end() : attr.rfind(")")]
            if group_re is SERDE_GROUP_RE:
                paren = SERDE_PAREN_RE.search(STRING_LITERAL_RE.sub('""', inner))
                if paren is not None:
                    raise GateError(f"{where}: serde `{paren.group(1)}(...)` form is not classifiable")
            for key_value in ATTR_KV_RE.finditer(inner):
                values.setdefault(key_value.group(1), key_value.group(2))
                pairs.append((key_value.group(1), key_value.group(2)))
            stripped = ATTR_KV_RE.sub(" ", inner)
            words |= set(ATTR_WORD_RE.findall(stripped))
    return values, words, pairs


@dataclass
class TypeShape:
    base: str
    qualifier: str
    suffix: str  # "", "[]" or ".*"


def type_shape(type_text: str) -> TypeShape:
    text = " ".join(type_text.split())
    suffix = ""
    for _ in range(MAX_TYPE_DEPTH):
        wrapper = WRAPPER_TYPE_RE.fullmatch(text)
        if wrapper:
            text = wrapper.group(1).strip()
            continue
        listed = LIST_TYPE_RE.fullmatch(text)
        if listed and not suffix:
            text = listed.group(1).strip()
            suffix = "[]"
            continue
        mapped = MAP_TYPE_RE.fullmatch(text)
        if mapped and not suffix:
            parts = split_type_args(mapped.group(1))
            text = parts[-1].strip() if parts else ""
            suffix = ".*"
            continue
        break
    base = BASE_TYPE_RE.fullmatch(text)
    if base is None:
        return TypeShape("", "", suffix)
    return TypeShape(base.group(2), base.group(1) or "", suffix)


def split_type_args(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    current = 0
    for index, char in enumerate(text):
        if char in "<([":
            depth += 1
        elif char in ">)]":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[current:index])
            current = index + 1
    parts.append(text[current:])
    return [part for part in parts if part.strip()]


@dataclass
class Field:
    name: str
    type_text: str
    attrs: list[str]


def struct_fields(definition: TypeDef) -> list[Field]:
    if definition.body is None:
        return []
    rust = definition.rust
    fields: list[Field] = []
    for start, end in split_top(rust, *definition.body):
        attrs, rest = split_attrs(rust, start, end)
        text = rust.code[rest:end].strip()
        if not text:
            continue
        found = FIELD_RE.fullmatch(text)
        if found is None:
            raise GateError(f"{rust.rel}:{rust.line(rest)}: cannot classify the struct field `{echo(text)}`")
        fields.append(Field(found.group(1), found.group(2).strip(), attrs))
    return fields


# --- MCP tools ------------------------------------------------------------------


def derive_tools(model: SourceModel) -> None:
    registry = model.files.get(REGISTRY_REL.as_posix())
    if registry is None:
        raise GateError(f"tool registry {REGISTRY_REL} is missing")
    block = TOOL_NAMES_MOD_RE.search(registry.skel)
    if block is None:
        raise GateError(f"{REGISTRY_REL}: `mod tool_names` not found")
    start, end = block.end(), match_close(registry.skel, block.end() - 1)
    consts: dict[str, str] = {}
    declared = CONST_DECL_RE.findall(registry.code[start:end])
    for found in CONST_STR_RE.finditer(registry.code[start:end]):
        consts[found.group(1)] = found.group(2)
    lists: set[str] = set()
    for found in CONST_LIST_RE.finditer(registry.code, start, end):
        lists.add(found.group(1))
        bracket = found.end() - 1
        close = match_close(registry.skel, bracket)
        for element in registry.code[bracket + 1 : close].split(","):
            element = element.strip()
            literal = STRING_LITERAL_RE.fullmatch(element)
            if not element:
                continue
            if literal is not None:
                consts.setdefault(f"literal:{literal.group(1)}", literal.group(1))
            elif element not in consts:
                raise GateError(f"{REGISTRY_REL}: tool name list {found.group(1)} names `{echo(element)}`, which is not a tool name constant")
    unparsed = sorted(set(declared) - set(consts) - lists)
    if unparsed:
        raise GateError(f"{REGISTRY_REL}: cannot classify the tool_names constants {', '.join(unparsed)}")
    for value in consts.values():
        model.items.add(Item("mcp_tool", value))
    for rust in model.files.values():
        for impl in IMPL_TOOL_RE.finditer(rust.skel):
            brace = rust.skel.find("{", impl.end())
            if brace < 0:
                raise GateError(f"{rust.rel}:{rust.line(impl.start())}: impl McpTool has no body")
            body_end = match_close(rust.skel, brace)
            body = rust.skel[brace:body_end]
            fn_name = FN_NAME_RE.search(body)
            if fn_name is None:
                raise GateError(f"{rust.rel}:{rust.line(impl.start())}: impl McpTool for {impl.group(1)} has no fn name()")
            fn_brace = rust.skel.find("{", brace + fn_name.end())
            fn_close = match_close(rust.skel, fn_brace)
            expr = " ".join(rust.code[fn_brace + 1 : fn_close].split())
            constant = TOOL_CONST_EXPR_RE.fullmatch(expr)
            literal = STRING_LITERAL_RE.fullmatch(expr)
            if constant is not None:
                if constant.group(1) not in consts:
                    raise GateError(f"{rust.rel}:{rust.line(fn_brace)}: tool name constant {constant.group(1)} is not defined")
                name = consts[constant.group(1)]
            elif literal is not None:
                name = literal.group(1)
            else:
                raise GateError(f"{rust.rel}:{rust.line(fn_brace)}: cannot classify the tool name expression `{echo(expr)}`")
            model.items.add(Item("mcp_tool", name))
            schema = SCHEMA_FOR_RE.search(rust.code[brace:body_end])
            if schema is not None:
                model.tool_schema[name] = (schema.group(1), rust)


# --- HTTP routes ------------------------------------------------------------------


def file_consts(rust: RustFile) -> dict[str, str]:
    return {found.group(1): found.group(2) for found in CONST_STR_RE.finditer(rust.code)}


def derive_routes(model: SourceModel) -> None:
    routes_file = model.files.get(ROUTES_REL.as_posix())
    route_consts = file_consts(routes_file) if routes_file else {}
    for rust in model.files.values():
        form = ROUTER_FORM_RE.search(rust.skel)
        if form is not None:
            raise GateError(
                f"{rust.rel}:{rust.line(form.start())}: router registration form `.{form.group(1)}(` is not classifiable"
            )
        local = None
        for call in ROUTE_CALL_RE.finditer(rust.skel):
            if local is None:
                local = file_consts(rust)
            open_paren = call.end() - 1
            close = match_close(rust.skel, open_paren)
            where = f"{rust.rel}:{rust.line(call.start())}"
            args = split_top(rust, open_paren + 1, close)
            if len(args) != 2:
                raise GateError(f"{where}: route call form is not classifiable")
            path_text = " ".join(rust.code[args[0][0] : args[0][1]].split())
            path = route_path(path_text, local, route_consts, where)
            methods = route_methods(rust, args[1], where)
            for method in methods:
                model.items.add(Item("http_route", f"{method.upper()} {path}"))


def route_path(text: str, local: dict[str, str], route_consts: dict[str, str], where: str) -> str:
    literal = STRING_LITERAL_RE.fullmatch(text)
    if literal is not None:
        return literal.group(1)
    constant = PATH_CONST_EXPR_RE.fullmatch(text)
    if constant is None:
        raise GateError(f"{where}: route path form is not classifiable: `{echo(text)}`")
    qualifier, name = constant.group(1) or "", constant.group(2)
    if qualifier.endswith("routes") or not qualifier:
        if not qualifier and name in local:
            return local[name]
        if name in route_consts:
            return route_consts[name]
    raise GateError(f"{where}: route path constant {name} is not defined")


def route_methods(rust: RustFile, span: tuple[int, int], where: str) -> list[str]:
    start, end = span
    methods: list[str] = []
    depth = 0
    cursor = start
    skel = rust.skel
    for found in IDENT_CALL_RE.finditer(skel, start, end):
        # depth of the identifier relative to the argument
        for char in skel[cursor : found.start()]:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
        cursor = found.start()
        if depth != 0:
            continue
        name = found.group(1)
        if name in UNCLASSIFIABLE_METHODS:
            raise GateError(f"{where}: route method form is not classifiable: `{name}(`")
        if name in HTTP_METHODS:
            methods.append(name)
    if not methods:
        raise GateError(f"{where}: route method form is not classifiable")
    return methods


# --- CLI verbs ------------------------------------------------------------------


def kebab(name: str) -> str:
    """clap's default rename (heck kebab-case)."""
    words: list[str] = []
    current = ""
    mode = "boundary"
    chars = list(name)
    for index, char in enumerate(chars):
        if char == "_":
            if current:
                words.append(current)
            current = ""
            mode = "boundary"
            continue
        current += char
        next_char = chars[index + 1] if index + 1 < len(chars) else ""
        if char.islower():
            next_mode = "lower"
        elif char.isupper():
            next_mode = "upper"
        else:
            next_mode = mode
        if next_char:
            if next_mode == "lower" and next_char.isupper():
                words.append(current)
                current = ""
            elif mode == "upper" and char.isupper() and next_char.islower() and len(current) > 1:
                words.append(current[:-1])
                current = char
        mode = next_mode
    if current:
        words.append(current)
    return "-".join(word.lower() for word in words if word)


def derive_cli(model: SourceModel) -> None:
    command_file = model.files.get(COMMAND_REL.as_posix())
    if command_file is None:
        raise GateError(f"command file {COMMAND_REL} is missing")
    command = lookup_type(model, COMMAND_ENUM, "", command_file, "enum")
    if command is None or command.rust is not command_file:
        raise GateError(f"{COMMAND_REL}: enum {COMMAND_ENUM} not found")
    walk_enum(model, command, [], set())


def walk_enum(model: SourceModel, enum: TypeDef, path: list[str], seen: set[str]) -> None:
    if enum.body is None:
        raise GateError(f"{enum.rust.rel}: enum {enum.name} has no body")
    if len(path) > MAX_TYPE_DEPTH:
        raise GateError(f"{enum.rust.rel}: subcommand nesting deeper than {MAX_TYPE_DEPTH} at {' '.join(path)}")
    rust = enum.rust
    enum_values, _ = attr_group([enum.attrs], CLAP_GROUP_RE)
    if "rename_all" in enum_values:
        raise GateError(f"{rust.rel}: enum {enum.name} uses rename_all, which the gate does not classify")
    for start, end in split_top(rust, *enum.body):
        attrs, rest = split_attrs(rust, start, end)
        text = rust.code[rest:end].strip()
        if not text:
            continue
        found = VARIANT_RE.fullmatch(text)
        if found is None:
            raise GateError(f"{rust.rel}:{rust.line(rest)}: cannot classify the variant `{echo(text)}`")
        ident, tail = found.group(1), found.group(2).strip()
        values, words = attr_group(attrs, CLAP_GROUP_RE)
        if "flatten" in words:
            target = tuple_type(model, rust, tail, rest)
            if target is None or target.kind != "enum":
                raise GateError(f"{rust.rel}:{rust.line(rest)}: flattened variant {ident} is not a subcommand enum")
            walk_enum(model, target, path, seen)
            continue
        name = values.get("name") or kebab(ident)
        verb = path + [name]
        model.items.add(Item("cli_verb", " ".join(verb)))
        if tail.startswith("("):
            target = tuple_type(model, rust, tail, rest)
            if target is None:
                continue
            if target.kind == "enum":
                walk_enum(model, target, verb, seen)
            else:
                walk_args(model, target, verb, seen)
        elif tail.startswith("{"):
            brace = rust.skel.find("{", rest)
            inline = TypeDef("struct", ident, rust, rest, "", (brace + 1, match_close(rust.skel, brace)))
            walk_args(model, inline, verb, seen)


def tuple_type(model: SourceModel, rust: RustFile, tail: str, pos: int) -> TypeDef | None:
    inner = tail[1 : tail.rfind(")")].strip().removesuffix(",").strip()
    if len(split_type_args(inner)) != 1:
        raise GateError(f"{rust.rel}:{rust.line(pos)}: cannot classify the multi-field variant type `{echo(inner)}`")
    shape = type_shape(inner)
    if not shape.base:
        raise GateError(f"{rust.rel}:{rust.line(pos)}: cannot classify the variant type `{echo(inner)}`")
    return lookup_type(model, shape.base, shape.qualifier, rust)


def walk_args(model: SourceModel, struct: TypeDef, path: list[str], seen: set[str]) -> None:
    marker = f"{struct.rust.rel}:{struct.start}:{' '.join(path)}"
    if marker in seen:
        return
    seen.add(marker)
    for item in struct_fields(struct):
        _, words = attr_group(item.attrs, CLAP_GROUP_RE)
        if "subcommand" not in words and "flatten" not in words:
            continue
        shape = type_shape(item.type_text)
        target = lookup_type(model, shape.base, shape.qualifier, struct.rust)
        if target is None:
            raise GateError(f"{struct.rust.rel}: cannot resolve the subcommand type {shape.base}")
        if "subcommand" in words:
            if target.kind != "enum":
                raise GateError(f"{struct.rust.rel}: subcommand field {item.name} is not an enum")
            walk_enum(model, target, path, seen)
        else:
            walk_args(model, target, path, seen)


# --- environment variables ---------------------------------------------------------


def env_literal_items(model: SourceModel, rust: RustFile, pos: int, body: str) -> None:
    for found in ENV_TOKEN_RE.finditer(body):
        tail = found.group(1)
        after = body[found.end() : found.end() + 1]
        if after == "{" or (after.isalnum() and not after.isupper()):
            raise GateError(f"{rust.rel}:{rust.line(pos)}: environment name literal `{echo(body)}` is not classifiable")
        name = ENV_NAME_PREFIX + tail
        kind = "env_prefix" if not tail or tail.endswith("_") else "env_var"
        model.items.add(Item(kind, name))


def add_env_name(model: SourceModel, rust: RustFile, pos: int, name: str) -> None:
    if not ENV_NAME_RE.fullmatch(name):
        raise GateError(f"{rust.rel}:{rust.line(pos)}: environment name `{echo(name)}` is not classifiable")
    model.items.add(Item("env_prefix" if name.endswith("_") else "env_var", name))


def top_level_args(skel: str, start: int, end: int) -> list[tuple[int, int]]:
    """Trimmed (start, end) spans of the comma-separated arguments in skel[start:end]; linear."""
    spans: list[tuple[int, int]] = []
    depth = 0
    piece = start
    for pos in range(start, end + 1):
        char = skel[pos] if pos < end else ","
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            left, right = piece, pos
            while left < right and skel[left].isspace():
                left += 1
            while right > left and skel[right - 1].isspace():
                right -= 1
            if left < right:
                spans.append((left, right))
            piece = pos + 1
    return spans


def literal_arg(rust: RustFile, literal_at: dict[int, str], span: tuple[int, int]) -> str | None:
    """The text a concat-style macro takes from one argument, or None when it is not a literal."""
    start, end = span
    if start in literal_at and LITERAL_ARG_SKEL_RE.fullmatch(rust.skel[start:end]):
        return literal_at[start]
    if SCALAR_ARG_RE.fullmatch(rust.code[start:end]):
        return rust.code[start:end]
    return None


def concat_env_names(model: SourceModel, rust: RustFile, literal_at: dict[int, str]) -> set[int]:
    """Derive names built by concat!/concatcp!/formatcp! whole; return the literal positions consumed.

    A macro with a non-literal argument whose literal text names `AI_MEMORY`
    is refused: the name it builds cannot be read. A macro that starts inside
    an earlier one is part of that one's argument and is not read again, which
    keeps the scan linear even with unclosed brackets.
    """
    consumed: set[int] = set()
    covered = -1
    for found in CONCAT_MACRO_RE.finditer(rust.skel):
        if found.start() <= covered:
            continue
        open_pos = found.start(2)
        close = match_close(rust.skel, open_pos)
        covered = close
        texts: list[str] = []
        literal_only = True
        for span in top_level_args(rust.skel, open_pos + 1, close):
            text = literal_arg(rust, literal_at, span)
            if text is None:
                literal_only = False
            else:
                texts.append(text)
                consumed.add(span[0])
        joined = "".join(texts)
        if not literal_only:
            if ENV_NAME_MARK in joined or any(ENV_NAME_MARK in text for text in texts):
                raise GateError(
                    f"{rust.rel}:{rust.line(found.start())}: `{found.group(1)}!` builds an environment name"
                    " from a non-literal argument"
                )
            continue
        env_literal_items(model, rust, found.start(), joined)
    return consumed


def clap_env_names(model: SourceModel, rust: RustFile, literal_at: dict[int, str]) -> None:
    """Read `env = "NAME"` from clap attributes; a bare or non-literal `env` is refused."""
    covered = -1
    for found in CLAP_ATTR_RE.finditer(rust.skel):
        if found.start() <= covered:
            continue
        open_pos = found.end() - 1
        close = match_close(rust.skel, open_pos)
        covered = close
        for start, end in top_level_args(rust.skel, open_pos + 1, close):
            arg = CLAP_ENV_ARG_RE.match(rust.skel, start, end)
            if arg is None or (arg.group(1) is None and arg.end() != end):
                continue
            value = (arg.end(), end)
            if arg.group(1) is None or literal_arg(rust, literal_at, value) is None or value[0] not in literal_at:
                raise GateError(f"{rust.rel}:{rust.line(start)}: clap `env` without a literal name is not classifiable")
            add_env_name(model, rust, start, literal_at[value[0]])


def derive_env(model: SourceModel) -> None:
    for rust in model.files.values():
        literal_at = dict(rust.literals)
        consumed = concat_env_names(model, rust, literal_at)
        for pos, body in rust.literals:
            if pos not in consumed:
                env_literal_items(model, rust, pos, body)
        clap_env_names(model, rust, literal_at)
        # Match on the skeleton (literal contents blanked) so a call spelled
        # inside a string is not a call; read the name from the code text.
        for found in ENV_CALL_RE.finditer(rust.skel):
            add_env_name(model, rust, found.start(), rust.code[found.start(1) : found.end(1)])


# --- configuration keys --------------------------------------------------------------


def rename_field(name: str, rule: str | None) -> str:
    parts = [part for part in name.split("_") if part]
    match rule:
        case None | "snake_case" | "lowercase":
            return name
        case "kebab-case":
            return "-".join(parts)
        case "camelCase":
            return parts[0] + "".join(part.capitalize() for part in parts[1:]) if parts else name
        case "PascalCase":
            return "".join(part.capitalize() for part in parts)
        case "UPPERCASE" | "SCREAMING_SNAKE_CASE":
            return name.upper()
        case "SCREAMING-KEBAB-CASE":
            return "-".join(parts).upper()
    raise GateError(f"serde rename_all rule `{rule}` is not classified")


def deserializable_struct(model: SourceModel, definition: TypeDef) -> bool:
    if definition.kind != "struct" or definition.body is None:
        return False
    if definition.name in model.manual_deserialize:
        return False
    derives = " ".join(DERIVE_RE.findall(definition.attrs))
    if "Deserialize" not in derives:
        return False
    _, words = attr_group([definition.attrs], SERDE_GROUP_RE, definition.rust.rel)
    return not (words & {"from", "try_from", "transparent"})


@dataclass
class WireField:
    name: str
    required: bool


def wire_fields(model: SourceModel, definition: TypeDef, depth: int = 0) -> list[WireField]:
    """Deserialized top-level fields of a struct (flatten expanded)."""
    if depth > MAX_TYPE_DEPTH:
        raise GateError(f"{definition.rust.rel}: struct nesting deeper than {MAX_TYPE_DEPTH} at {definition.name}")
    struct_values, struct_words = attr_group([definition.attrs], SERDE_GROUP_RE, definition.rust.rel)
    rule = struct_values.get("rename_all")
    struct_default = "default" in struct_words
    result: list[WireField] = []
    for item in struct_fields(definition):
        values, words = attr_group(item.attrs, SERDE_GROUP_RE, definition.rust.rel)
        _, schema_words = attr_group(item.attrs, SCHEMARS_GROUP_RE)
        if words & {"skip", "skip_deserializing"} or "skip" in schema_words:
            continue
        if "flatten" in words:
            shape = type_shape(item.type_text)
            target = lookup_type(model, shape.base, shape.qualifier, definition.rust, "struct")
            if target is None:
                raise GateError(f"{definition.rust.rel}: cannot resolve the flattened type {shape.base}")
            result += wire_fields(model, target, depth + 1)
            continue
        optional = struct_default or "default" in words or "default" in values or item.type_text.startswith("Option")
        result.append(WireField(values.get("rename") or rename_field(item.name, rule), not optional))
    return result


def walk_config(model: SourceModel, definition: TypeDef, prefix: str, depth: int, trail: tuple[str, ...]) -> None:
    if depth > MAX_TYPE_DEPTH or definition.name in trail:
        raise GateError(f"{definition.rust.rel}: configuration struct cycle or depth at {prefix or definition.name}")
    struct_values, _ = attr_group([definition.attrs], SERDE_GROUP_RE, definition.rust.rel)
    rule = struct_values.get("rename_all")
    for item in struct_fields(definition):
        values, words, pairs = attr_group_all(item.attrs, SERDE_GROUP_RE, definition.rust.rel)
        if words & {"skip", "skip_deserializing"}:
            continue
        shape = type_shape(item.type_text)
        target = None
        if shape.base:
            found = model.types.get(shape.base)
            if found:
                target = lookup_type(model, shape.base, shape.qualifier, definition.rust)
        if "flatten" in words:
            if target is None or not deserializable_struct(model, target):
                raise GateError(f"{definition.rust.rel}: cannot resolve the flattened type {shape.base}")
            walk_config(model, target, prefix, depth + 1, trail + (definition.name,))
            continue
        # The key a field is written under, then every serde alias it is also read under.
        keys = [values.get("rename") or rename_field(item.name, rule)]
        keys += [value for name, value in pairs if name == "alias"]
        for key in keys:
            full = f"{prefix}.{key}" if prefix else key
            if target is not None and deserializable_struct(model, target):
                walk_config(model, target, full + shape.suffix, depth + 1, trail + (definition.name,))
            else:
                model.items.add(Item("config_key", full))


def derive_config(model: SourceModel) -> None:
    config_file = model.files.get(CONFIG_REL.as_posix())
    if config_file is None:
        raise GateError(f"configuration file {CONFIG_REL} is missing")
    root = lookup_type(model, CONFIG_ROOT, "", config_file, "struct")
    if root is None:
        raise GateError(f"{CONFIG_REL}: struct {CONFIG_ROOT} not found")
    walk_config(model, root, "", 0, ())


def derive_helpers(root: Path, model: SourceModel) -> None:
    helper_dir = root / HELPER_DIR_REL
    if not helper_dir.is_dir():
        return
    for path in sorted(helper_dir.glob("*.py")):
        if not path.name.startswith("_"):
            model.items.add(Item("helper_tool", path.stem))


def build_model(root: Path) -> SourceModel:
    model = SourceModel(load_sources(root))
    index_types(model)
    derive_tools(model)
    derive_routes(model)
    derive_cli(model)
    derive_env(model)
    derive_config(model)
    derive_helpers(root, model)
    return model


def derive_source(root: Path) -> list[Item]:
    return sorted(build_model(root).items)


# --- manifest and exclusions ------------------------------------------------------------


def data_lines(path: Path) -> list[tuple[int, str]]:
    if not path.is_file():
        raise GateError(f"{path} is missing")
    rows = []
    for number, raw in enumerate(read_text(path).splitlines(), start=1):
        line = raw.strip()
        if line and not line.startswith("#"):
            rows.append((number, line))
    return rows


def parse_item(text: str, source: str, failures: list[str]) -> Item | None:
    parts = text.split(None, 1)
    if len(parts) != 2:
        failures.append(f"{source} line has no name: {echo(text)}")
        return None
    kind, name = parts[0], " ".join(parts[1].split())
    if kind not in KINDS:
        failures.append(f"{source} line has unknown kind `{kind}`: {echo(text)}")
        return None
    return Item(kind, name)


def parse_manifest(path: Path, failures: list[str] | None = None) -> list[Item]:
    sink: list[str] = [] if failures is None else failures
    items: list[Item] = []
    seen: set[Item] = set()
    for _, line in data_lines(path):
        item = parse_item(line, "manifest", sink)
        if item is None:
            continue
        if item in seen:
            sink.append(f"duplicate manifest line: {item.label()}")
            continue
        seen.add(item)
        items.append(item)
    return items


def reason_text_problem(text: str) -> str | None:
    """Why an exclusion reason text is padding rather than prose, or None; linear in its length."""
    if len(text) < MIN_REASON_CHARS:
        return f"reason text under {MIN_REASON_CHARS} characters"
    words: set[str] = set()
    run = 0
    for token in text.split():
        if len(token) >= MIN_REPEATED_CHAR_TOKEN and len(set(token)) == 1:
            return "reason text has a run of single characters"
        word = token.strip(string.punctuation).casefold()
        if not word:
            continue
        run = run + 1 if len(word) == 1 else 0
        if run > MAX_SINGLE_CHAR_RUN:
            return "reason text has a run of single characters"
        words.add(word)
    if len(words) < MIN_REASON_WORDS:
        return f"reason text has under {MIN_REASON_WORDS} distinct words"
    return None


def parse_exclusions(path: Path, failures: list[str]) -> dict[Item, str]:
    result: dict[Item, str] = {}
    for _, line in data_lines(path):
        head, sep, reason = line.partition(" -- ")
        if not sep:
            failures.append(f"exclusion line lacks ` -- <class>: <text>`: {echo(line)}")
            continue
        item = parse_item(head, "exclusion", failures)
        if item is None:
            continue
        reason_class, colon, text = reason.partition(":")
        reason_class = reason_class.strip()
        if not colon or not reason_class:
            failures.append(f"exclusion for {item.label()}: reason must be `<class>: <text>`")
        elif reason_class not in REASON_CLASSES:
            failures.append(f"exclusion for {item.label()}: unknown reason class `{echo(reason_class)}`")
        elif (problem := reason_text_problem(text.strip())) is not None:
            failures.append(f"exclusion for {item.label()}: {problem}")
        elif item in result:
            failures.append(f"duplicate exclusion line: {item.label()}")
        else:
            result[item] = f"{reason_class}: {text.strip()}"
    return result


# --- documentation scan -------------------------------------------------------------------


@dataclass
class Section:
    page: str
    line: int
    lines: list[tuple[int, str, str]] = field(default_factory=list)  # (number, kind, text)
    srcs: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class DocScan:
    sections: dict[str, list[Section]] = field(default_factory=dict)
    slugs: dict[str, set[str]] = field(default_factory=dict)  # page name -> heading slugs
    links: list[tuple[str, int, str]] = field(default_factory=list)  # (page, line, target)


def strip_comments(line: str, in_comment: bool) -> tuple[str, bool]:
    """Remove HTML comment text from one markdown line; linear in the line."""
    kept: list[str] = []
    pos = 0
    while pos <= len(line):
        if in_comment:
            close = line.find("-->", pos)
            if close < 0:
                return "".join(kept), True
            pos = close + 3
            in_comment = False
        else:
            opening = line.find("<!--", pos)
            if opening < 0:
                kept.append(line[pos:])
                return "".join(kept), False
            kept.append(line[pos:opening])
            pos = opening + 4
            in_comment = True
    return "".join(kept), in_comment


def scan_page(path: Path, scan: DocScan) -> None:
    page = path.name
    lines = read_text(path).splitlines()
    first = 0
    if lines and lines[0].strip() == "---":
        for number in range(1, len(lines)):
            if lines[number].strip() == "---":
                first = number + 1
                break
    slugs = scan.slugs.setdefault(page, set())
    stack: list[tuple[int, Section | None]] = []
    fence: tuple[str, int] | None = None
    in_comment = False
    for index in range(first, len(lines)):
        number = index + 1
        raw = lines[index]
        if fence is not None:
            found = FENCE_RE.fullmatch(raw)
            if found and found.group(1)[0] == fence[0] and len(found.group(1)) >= fence[1] and not found.group(2).strip():
                fence = None
                attribute(stack, number, "fence", raw)
            else:
                attribute(stack, number, "text", raw)
            continue
        src = SRC_COMMENT_RE.fullmatch(raw.strip()) if not in_comment else None
        if src is not None:
            for _, section in stack:
                if section is not None:
                    section.srcs.append((src.group(1), int(src.group(2))))
            attribute(stack, number, "src", raw)
            continue
        visible, in_comment_after = strip_comments(raw, in_comment)
        was_in_comment = in_comment
        in_comment = in_comment_after
        if was_in_comment and not visible.strip():
            continue
        found = FENCE_RE.fullmatch(visible)
        if found:
            fence = (found.group(1)[0], len(found.group(1)))
            attribute(stack, number, "fence", visible)
            continue
        heading = HEADING_RE.fullmatch(visible)
        if heading and not was_in_comment:
            level = len(heading.group(1))
            text = heading.group(2).strip()
            slugs.add(slug(text))
            while stack and stack[-1][0] >= level:
                stack.pop()
            key = KEY_HEADING_RE.fullmatch(text)
            section = None
            if key is not None:
                section = Section(page, number)
                scan.sections.setdefault(key.group(1), []).append(section)
            stack.append((level, section))
            continue
        for link in LINK_RE.finditer(visible):
            scan.links.append((page, number, link.group(1)))
        attribute(stack, number, "text", visible)


def attribute(stack: list[tuple[int, Section | None]], number: int, kind: str, text: str) -> None:
    for _, section in stack:
        if section is not None:
            section.lines.append((number, kind, text))


def scan_docs(root: Path) -> DocScan:
    docs = root / DOCS_REL
    if not docs.is_dir():
        raise GateError(f"{DOCS_REL} is missing under {root}")
    scan = DocScan()
    for path in sorted(docs.glob("*.md")):
        scan_page(path, scan)
    return scan


def label_texts(section: Section, labels: tuple[str, ...]) -> dict[str, str]:
    found: dict[str, list[str]] = {}
    current: str | None = None
    for _, kind, text in section.lines:
        if kind == "src":
            continue
        label = LABEL_RE.match(text) if kind == "text" else None
        if label is not None and label.group(1) in labels:
            current = label.group(1)
            if current in found:
                current = None
                continue
            found[current] = [label.group(2).lstrip(":").strip()]
            continue
        if current is not None and kind == "text":
            found[current].append(text.strip())
    return {label: " ".join(part for part in parts if part) for label, parts in found.items()}


class LineCounter:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.cache: dict[Path, int] = {}

    def resolve(self, rel: str) -> Path | None:
        candidate = (self.root / rel).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            return None
        return candidate

    def count(self, path: Path) -> int:
        if path not in self.cache:
            with path.open("rb") as handle:
                data = handle.read()
            self.cache[path] = data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1)
        return self.cache[path]


def html_ids(path: Path, cache: dict[Path, set[str]]) -> set[str] | None:
    if path not in cache:
        if not path.is_file():
            return None
        cache[path] = {html.unescape(found) for found in HTML_ID_RE.findall(read_text(path))}
    return cache[path]


def section_problems(
    item: Item, sections: list[Section], root: Path, counter: LineCounter, id_cache: dict[Path, set[str]]
) -> list[str]:
    label = item.label()
    if not sections:
        return [f"{label}: no rendered section"]
    if len(sections) > 1:
        where = " and ".join(f"{s.page}:{s.line}" for s in sections)
        return [f"{label}: documented twice ({where})"]
    section = sections[0]
    problems: list[str] = []
    required = OPERATION_LABELS if item.kind in OPERATION_KINDS else SETTING_LABELS
    texts = label_texts(section, required)
    for name in required:
        if name not in texts:
            problems.append(f"{label}: section lacks label {name}")
        elif not texts[name]:
            problems.append(f"{label}: label {name} has no text")
    if not section.srcs:
        problems.append(f"{label}: section lacks a <!-- src: file:line --> reference")
    for rel, number in section.srcs:
        target = counter.resolve(rel)
        if target is None:
            problems.append(f"{label}: src reference {rel}:{number} leaves the repository")
        elif not target.is_file():
            problems.append(f"{label}: src reference {rel}:{number} names a missing file")
        else:
            total = counter.count(target)
            if not 1 <= number <= total:
                problems.append(f"{label}: src reference {rel}:{number} is outside the file ({total} lines)")
    page = root / DOCS_REL / Path(section.page).with_suffix(".html").name
    ids = html_ids(page, id_cache)
    anchor = slug(f"`{item.key()}`")
    if ids is not None and anchor not in ids:
        problems.append(f'{label}: {page.name} has no anchor id="{anchor}"')
    return problems


def link_problems(root: Path, scan: DocScan, id_cache: dict[Path, set[str]]) -> list[str]:
    problems: list[str] = []
    docs = root / DOCS_REL
    resolved_root = root.resolve()
    for page, _, target in scan.links:
        problem = check_target(docs, resolved_root, page, target, scan, id_cache, markdown=True)
        if problem:
            problems.append(problem)
    for path in sorted(docs.glob("*.html")):
        for href in HTML_LINK_RE.findall(read_text(path)):
            problem = check_target(docs, resolved_root, path.name, html.unescape(href), scan, id_cache, markdown=False)
            if problem:
                problems.append(problem)
    return problems


def check_target(
    docs: Path,
    root: Path,
    page: str,
    target: str,
    scan: DocScan,
    id_cache: dict[Path, set[str]],
    *,
    markdown: bool,
) -> str | None:
    if SCHEME_RE.match(target) or target.startswith("//"):
        return None
    path_part, _, fragment = target.partition("#")
    destination = (docs / path_part).resolve() if path_part else (docs / page).resolve()
    if destination != root and root not in destination.parents:
        return f"{page}: link target {target} leaves the repository"
    if not destination.exists():
        return f"{page}: link target {path_part} does not exist"
    if not fragment or destination.is_dir():
        return None
    if destination.suffix == ".md" and destination.parent == docs.resolve():
        if fragment not in scan.slugs.get(destination.name, set()):
            return f"{page}: link {target} names no heading in {destination.name}"
        return None
    if destination.suffix == ".html":
        ids = html_ids(destination, id_cache) or set()
        if fragment not in ids:
            return f"{page}: link {target} names no id in {destination.name}"
    return None


# --- MCP parameter tables ---------------------------------------------------------------------


def parameter_rows(section: Section) -> list[tuple[str, str]] | None:
    rows: list[tuple[str, str]] = []
    in_parameters = False
    header: list[str] | None = None
    for _, kind, text in section.lines:
        if kind != "text":
            if header is not None and rows:
                break
            continue
        label = LABEL_RE.match(text)
        if label is not None and label.group(1) in OPERATION_LABELS:
            if in_parameters and header is not None:
                break
            in_parameters = label.group(1) == "Parameters"
            continue
        if not in_parameters:
            continue
        stripped = text.strip()
        if not stripped.startswith("|"):
            if header is not None and stripped:
                break
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if header is None:
            header = [cell.lower() for cell in cells]
            continue
        if TABLE_SEPARATOR_RE.fullmatch(stripped):
            continue
        if "name" not in header or "required" not in header:
            return None
        name_cell = cells[header.index("name")] if len(cells) > header.index("name") else ""
        required_cell = cells[header.index("required")] if len(cells) > header.index("required") else ""
        code = CODE_SPAN_RE.search(name_cell)
        rows.append(((code.group(1) if code else name_cell).strip(), required_cell.strip().lower()))
    if header is None:
        return None
    return rows


FN_DEF_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*[<(]")
CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def handler_scope(rust: RustFile, tool: str) -> str:
    """Source text of the tool's own handler plus the same-file functions it calls.

    decision: scope the required check to `handle_<tool>` (and its `_with_*`
    variants) plus one level of same-file callees over the whole file because a
    check in a sibling tool's handler was charged to the wrong tool. A file with
    no `handle_<tool>` function falls back to the whole file, so a `no` cell is
    still refused wherever the file holds a check.
    """
    suffix = re.escape(tool.removeprefix("memory_"))
    handler_re = re.compile(r"\bfn\s+handle_" + suffix + r"(?:_with_\w+)?\s*[<(]")
    starts = [found.start() for found in handler_re.finditer(rust.skel)]
    if not starts:
        return rust.code
    defs: dict[str, int] = {}
    for found in FN_DEF_RE.finditer(rust.skel):
        defs.setdefault(found.group(1), found.start())
    spans = [(start, item_end(rust.skel, start)) for start in starts]
    seen = {start for start in starts}
    for start, end in list(spans):
        for call in CALL_RE.finditer(rust.skel, start, end):
            callee = defs.get(call.group(1))
            if callee is not None and callee not in seen:
                seen.add(callee)
                spans.append((callee, item_end(rust.skel, callee)))
    return "\n".join(rust.code[start:end] for start, end in spans)


def handler_requires(scope: str, name: str) -> bool:
    upper = re.escape(name.upper())
    pattern = re.compile(
        r"require_\w*\s*\(\s*[\w.&]+\s*,\s*(?:[\w:]*::)?param_names::" + upper + r"\b"
        r'|"' + re.escape(name) + r' is required'
        r"|`" + re.escape(name) + r"` is required"
    )
    return pattern.search(scope) is not None


def parameter_problems(model: SourceModel, item: Item, section: Section) -> list[str]:
    label = item.label()
    schema = model.tool_schema.get(item.name)
    if schema is None:
        return [f"{label}: no input_schema_for::<Request>() found for the tool"]
    type_path, rust = schema
    shape = type_shape(type_path)
    definition = lookup_type(model, shape.base, shape.qualifier, rust, "struct")
    if definition is None:
        return [f"{label}: request struct {shape.base} not found"]
    fields = {wire.name: wire.required for wire in wire_fields(model, definition)}
    rows = parameter_rows(section)
    if rows is None:
        if fields:
            return [f"{label}: section has no parameter table (| Name | Type | Required | Description |)"]
        return []
    documented: dict[str, str] = {}
    for name, cell in rows:
        documented.setdefault(name, cell)
    problems: list[str] = []
    scope = handler_scope(rust, item.name)
    missing = sorted(set(fields) - set(documented))
    extra = sorted(set(documented) - set(fields))
    if missing:
        problems.append(f"{label}: parameter table lacks source fields {', '.join(missing)}")
    if extra:
        problems.append(f"{label}: parameter table names fields not in source: {', '.join(extra)}")
    for name in sorted(set(fields) & set(documented)):
        cell = documented[name]
        where = f"{label}.{name}"
        if not (cell in REQUIRED_CELLS or cell.startswith("conditional")):
            problems.append(f"{where}: required cell `{cell}` is not one of {', '.join(REQUIRED_CELLS)}")
            continue
        if fields[name]:
            if cell != "yes":
                problems.append(f"{where}: the schema requires it but the table says `{cell}`")
            continue
        if cell == "yes":
            problems.append(f"{where}: the schema makes it optional but the table says `yes`")
        elif cell == HANDLER_REQUIRED_CELL and not handler_requires(scope, name):
            problems.append(f"{where}: the table says `yes (handler)` but the tool source has no required check for it")
        elif cell == "no" and handler_requires(scope, name):
            problems.append(f"{where}: the handler refuses a missing value but the table says `no`")
    return problems


# --- gate ---------------------------------------------------------------------------------------


def run(root: Path) -> tuple[int, list[str], str]:
    failures: list[str] = []
    model = build_model(root)
    source = model.items
    manifest = set(parse_manifest(root / MANIFEST_REL, failures))
    exclusions = set(parse_exclusions(root / EXCLUSIONS_REL, failures))
    for item in sorted(manifest & exclusions):
        failures.append(f"item both in manifest and exclusions: {item.label()}")
    unclassified = sorted(source - manifest - exclusions)
    for item in unclassified:
        failures.append(f"source item not in manifest or exclusions: {item.label()}")
    for item in sorted(manifest - source):
        failures.append(f"manifest item not in source: {item.label()}")
    for item in sorted(exclusions - source):
        failures.append(f"exclusion names an item not in source: {item.label()}")
    scan = scan_docs(root)
    counter = LineCounter(root)
    id_cache: dict[Path, set[str]] = {}
    for md in sorted((root / DOCS_REL).glob("*.md")):
        if not md.with_suffix(".html").is_file():
            failures.append(f"{md.name}: rendered page {md.with_suffix('.html').name} is missing")
    documented = 0
    for item in sorted(manifest):
        sections = scan.sections.get(item.key(), [])
        problems = section_problems(item, sections, root, counter, id_cache)
        if not problems:
            documented += 1
        failures += problems
        if item.kind == "mcp_tool" and len(sections) == 1 and item in source:
            failures += parameter_problems(model, item, sections[0])
    failures += link_problems(root, scan, id_cache)
    summary = (
        f"{PREFIX}: source_items={len(source)} manifest={len(manifest)} documented={documented} "
        f"excluded={len(exclusions)} unclassified={len(unclassified)}"
    )
    return (EXIT_FAIL if failures else EXIT_OK), failures, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="repository root")
    parser.add_argument("--list-source", action="store_true", help="print every derived source item and exit")
    args = parser.parse_args(argv)
    try:
        if args.list_source:
            for item in derive_source(args.root):
                wa.out(item.label())
            return EXIT_OK
        code, failures, summary = run(args.root)
    except GateError as exc:
        wa.err(f"{PREFIX}: ERROR {exc}")
        return EXIT_USAGE
    for failure in failures:
        wa.out(f"{PREFIX}: FAIL {failure}")
    wa.out(summary)
    return code


if __name__ == "__main__":
    sys.exit(main())
