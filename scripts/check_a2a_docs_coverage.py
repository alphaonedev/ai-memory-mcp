#!/usr/bin/env python3
"""A2A documentation coverage gate (issue #10784).

The A2A surface is derived from source text, never from a hand list:

* MCP tools:   ``pub const MEMORY_*: &str = "memory_*";`` in
               ``src/mcp/registry.rs`` (``pub mod tool_names``).
* HTTP routes: path constants in ``src/handlers/routes.rs`` joined to the
               ``.route(routes::NAME, method(...))`` registrations in
               ``src/lib.rs``.
* CLI verbs:   the variants of ``pub enum Command`` in
               ``src/daemon_runtime.rs`` (kebab-cased, or a
               ``#[command(name = "...")]`` override).
* Helper tools: ``tools/a2a/*.py`` (public scripts) when that directory
               exists; absent directory is not an error.

Membership of the A2A surface is the written-out manifest
``docs/a2a/MANIFEST.txt``. A source item that matches an A2A family
pattern and is in neither the manifest nor an ``exclude`` line (with a
reason) fails the gate. A manifest item with no documented section in
``docs/a2a/*.md`` fails the gate, as does a manifest item that is no
longer in the source.

Manifest line forms (``#`` starts a comment)::

    mcp_tool memory_notify
    http_route POST /api/v1/notify
    cli_verb notify
    helper_tool a2a_send
    exclude cli_verb watch -- reason text

A documented section is a markdown heading in ``docs/a2a/*.md`` whose
text contains the item key in backticks, for example
``### `memory_notify` ``, ``### `POST /api/v1/notify` `` or
``### `ai-memory notify` ``, and whose body carries every required bold
label (see ``REQUIRED_LABELS``) and a ``<!-- src: file:line -->`` comment.

Exit codes: 0 pass, 1 coverage failure, 2 usage or unreadable source.
Python 3.12+, standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

KIND_TOOL = "mcp_tool"
KIND_ROUTE = "http_route"
KIND_CLI = "cli_verb"
KIND_HELPER = "helper_tool"
KINDS = (KIND_TOOL, KIND_ROUTE, KIND_CLI, KIND_HELPER)

REGISTRY_REL = "src/mcp/registry.rs"
ROUTES_REL = "src/handlers/routes.rs"
ROUTER_REL = "src/lib.rs"
COMMAND_REL = "src/daemon_runtime.rs"
HELPER_DIR_REL = "tools/a2a"
DOCS_DIR_REL = "docs/a2a"
MANIFEST_REL = "docs/a2a/MANIFEST.txt"

REQUIRED_LABELS = ("Purpose", "Parameters", "Request", "Response", "Errors", "Auth")
SRC_COMMENT_RE = re.compile(r"<!--\s*src:\s*\S+:\d+")

# A2A family patterns. A source item matching one of these must be in the
# manifest or in the exclusions list.
TOOL_FAMILY_RE = re.compile(
    r"^memory_(notify|inbox|agent_|subscribe|unsubscribe|list_subscriptions"
    r"|subscription_|signal_|share|quota_|lease_|action_|checkpoint_|routine_"
    r"|check_agent_action|pending_|capture_turn|swarm_rewind|a2a)"
)
ROUTE_FAMILY_RE = re.compile(
    r"(/notify|/inbox|/a2a|agent-card|/agents|/signals|/actions|/checkpoints"
    r"|/subscriptions|/share|/quota|/pending|/approvals|/sync/|/capture_turn"
    r"|/leases|/routines|memory_swarm_rewind|memory_subscription"
    r"|memory_check_agent_action)"
)
CLI_FAMILY_RE = re.compile(
    r"^(notify|inbox|agents?|watch|wake-.*|sync|sync-.*|identity|keys|pending"
    r"|share|subscribe|unsubscribe|list-subscriptions|subscription-.*"
    r"|capture-turn|swarm-rewind|quota-status|a2a.*)$"
)
FAMILY_BY_KIND = {
    KIND_TOOL: TOOL_FAMILY_RE,
    KIND_ROUTE: ROUTE_FAMILY_RE,
    KIND_CLI: CLI_FAMILY_RE,
    KIND_HELPER: re.compile(r".*"),
}

HTTP_METHODS = ("get", "post", "put", "delete", "patch")
TOOL_CONST_RE = re.compile(
    r'pub const MEMORY_[A-Z0-9_]+\s*:\s*&(?:\'static\s+)?str\s*=\s*"(memory_[a-z0-9_]+)"\s*;'
)
ROUTE_CONST_RE = re.compile(r'pub const ([A-Z0-9_]+)\s*:\s*&(?:\'static\s+)?str\s*=\s*"([^"]+)"\s*;')
ROUTE_CALL_RE = re.compile(r"\.route\(")
ROUTE_NAME_RE = re.compile(r"\s*(?:[a-z_]+::)*routes::([A-Z0-9_]+)\s*,")
METHOD_RE = re.compile(r"\b(" + "|".join(HTTP_METHODS) + r")\s*\(")
VARIANT_RE = re.compile(r"^([A-Z][A-Za-z0-9]*)\b")
COMMAND_NAME_RE = re.compile(r'#\[command\([^\]]*\bname\s*=\s*"([^"]+)"')
LINE_COMMENT_RE = re.compile(r"//.*$")
STRING_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
BOLD_LABEL_RE = re.compile(r"\*\*([A-Za-z ]+?)\*\*")
EXCLUDE_RE = re.compile(r"^exclude\s+(\S+)\s+(.+?)\s+--\s+(\S.*)$")


class GateError(Exception):
    """Source or manifest could not be read or parsed (exit 2)."""


@dataclass(frozen=True)
class Item:
    """One A2A surface item: a kind and its documentation key."""

    kind: str
    name: str

    def key(self) -> str:
        """The backticked heading text that documents this item."""
        if self.kind == KIND_CLI:
            return f"ai-memory {self.name}"
        return self.name

    def label(self) -> str:
        return f"{self.kind} {self.name}"


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read {path}: {exc}") from exc


def derive_tools(root: Path) -> set[Item]:
    text = read_text(root / REGISTRY_REL)
    names = TOOL_CONST_RE.findall(text)
    if not names:
        raise GateError(f"{REGISTRY_REL}: no tool_names constants found")
    return {Item(KIND_TOOL, n) for n in names}


def balanced_call(text: str, open_idx: int) -> str:
    """Return the text between the paren at ``open_idx`` and its match."""
    depth = 0
    for i in range(open_idx, len(text)):
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
    raise GateError("unbalanced .route( call in router source")


def derive_routes(root: Path) -> set[Item]:
    consts = dict(ROUTE_CONST_RE.findall(read_text(root / ROUTES_REL)))
    router = "\n".join(
        LINE_COMMENT_RE.sub("", STRING_RE.sub('""', ln))
        for ln in read_text(root / ROUTER_REL).splitlines()
    )
    items: set[Item] = set()
    for m in ROUTE_CALL_RE.finditer(router):
        body = balanced_call(router, m.end() - 1)
        name_m = ROUTE_NAME_RE.match(body)
        if not name_m:
            continue
        const = name_m.group(1)
        path = consts.get(const)
        if path is None:
            raise GateError(f"{ROUTER_REL}: route constant {const} not in {ROUTES_REL}")
        methods = METHOD_RE.findall(body[name_m.end() :])
        if not methods:
            raise GateError(f"{ROUTER_REL}: route {const} has no HTTP method")
        for method in methods:
            items.add(Item(KIND_ROUTE, f"{method.upper()} {path}"))
    if not items:
        raise GateError(f"{ROUTER_REL}: no .route() registrations found")
    return items


def kebab(variant: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", variant).lower()


def derive_cli(root: Path) -> set[Item]:
    lines = read_text(root / COMMAND_REL).splitlines()
    start = next(
        (i for i, ln in enumerate(lines) if re.match(r"^pub enum Command\b", ln)), None
    )
    if start is None:
        raise GateError(f"{COMMAND_REL}: pub enum Command not found")
    verbs: set[str] = set()
    depth = 0
    pending_name: str | None = None
    for raw in lines[start:]:
        override = COMMAND_NAME_RE.search(raw)
        code = STRING_RE.sub('""', LINE_COMMENT_RE.sub("", raw)).strip()
        if override and depth == 1:
            pending_name = override.group(1)
        if depth == 1 and code and not code.startswith("#["):
            vm = VARIANT_RE.match(code)
            if vm:
                verbs.add(pending_name or kebab(vm.group(1)))
                pending_name = None
        depth += sum(code.count(c) for c in "{([") - sum(code.count(c) for c in "})]")
        if depth <= 0 and raw is not lines[start]:
            break
    if not verbs:
        raise GateError(f"{COMMAND_REL}: no Command variants parsed")
    return {Item(KIND_CLI, v) for v in verbs}


def derive_helpers(root: Path) -> set[Item]:
    helper_dir = root / HELPER_DIR_REL
    if not helper_dir.is_dir():
        return set()
    return {
        Item(KIND_HELPER, p.stem)
        for p in helper_dir.glob("*.py")
        if not p.name.startswith(("_", "test_"))
    }


def derive_source(root: Path) -> set[Item]:
    return (
        derive_tools(root) | derive_routes(root) | derive_cli(root) | derive_helpers(root)
    )


def family_items(items: set[Item]) -> set[Item]:
    return {i for i in items if FAMILY_BY_KIND[i.kind].search(i.name)}


def parse_manifest(path: Path) -> tuple[set[Item], dict[Item, str]]:
    manifest: set[Item] = set()
    excluded: dict[Item, str] = {}
    for num, raw in enumerate(read_text(path).splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        ex = EXCLUDE_RE.match(line)
        if ex:
            kind, name, reason = ex.groups()
            if kind not in KINDS:
                raise GateError(f"{path}:{num}: unknown kind {kind!r}")
            excluded[Item(kind, name)] = reason
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or parts[0] not in KINDS:
            raise GateError(f"{path}:{num}: bad manifest line {line!r}")
        item = Item(parts[0], " ".join(parts[1].split()))
        if item in manifest:
            raise GateError(f"{path}:{num}: duplicate entry {item.label()}")
        manifest.add(item)
    return manifest, excluded


def sections(doc_dir: Path) -> dict[str, str]:
    """Map every backticked heading key to its section body text."""
    found: dict[str, str] = {}
    if not doc_dir.is_dir():
        return found
    for md in sorted(doc_dir.glob("*.md")):
        lines = read_text(md).splitlines()
        in_fence = False
        heads: list[tuple[int, int, str]] = []
        for idx, ln in enumerate(lines):
            if ln.lstrip().startswith("```"):
                in_fence = not in_fence
            if in_fence:
                continue
            hm = HEADING_RE.match(ln)
            if hm:
                heads.append((idx, len(hm.group(1)), hm.group(2)))
        for pos, (idx, level, title) in enumerate(heads):
            end = len(lines)
            for nidx, nlevel, _ in heads[pos + 1 :]:
                if nlevel <= level:
                    end = nidx
                    break
            body = "\n".join(lines[idx + 1 : end])
            for key in re.findall(r"`([^`]+)`", title):
                found[" ".join(key.split())] = body
    return found


def section_problems(item: Item, body: str | None) -> list[str]:
    if body is None:
        return [f"no documented section for {item.label()} (heading with `{item.key()}`)"]
    problems = []
    labels = {m.strip() for m in BOLD_LABEL_RE.findall(body)}
    missing = [lab for lab in REQUIRED_LABELS if lab not in labels]
    if missing:
        problems.append(f"{item.label()}: section lacks labels {', '.join(missing)}")
    if not SRC_COMMENT_RE.search(body):
        problems.append(f"{item.label()}: section lacks a <!-- src: file:line --> comment")
    return problems


def run(root: Path) -> tuple[int, list[str], str]:
    source = derive_source(root)
    manifest, excluded = parse_manifest(root / MANIFEST_REL)
    failures: list[str] = []

    for item in sorted(family_items(source) - manifest - set(excluded), key=Item.label):
        failures.append(f"source item not in manifest or exclusions: {item.label()}")
    for item in sorted(manifest - source, key=Item.label):
        if item.kind == KIND_HELPER and not (root / HELPER_DIR_REL).is_dir():
            continue
        failures.append(f"manifest item not in source: {item.label()}")
    for item in sorted(set(excluded) & manifest, key=Item.label):
        failures.append(f"item both in manifest and exclusions: {item.label()}")

    docs = sections(root / DOCS_DIR_REL)
    documented = 0
    for item in sorted(manifest, key=Item.label):
        problems = section_problems(item, docs.get(item.key()))
        if problems:
            failures.extend(problems)
        else:
            documented += 1
    summary = (
        f"a2a-docs-coverage: manifest={len(manifest)} documented={documented} "
        f"excluded={len(excluded)} source_items={len(source)}"
    )
    return (EXIT_FAIL if failures else EXIT_OK), failures, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="repository root (default: the checkout holding this script)",
    )
    args = parser.parse_args(argv)
    try:
        code, failures, summary = run(args.root)
    except GateError as exc:
        print(f"a2a-docs-coverage: ERROR {exc}", file=sys.stderr)
        return EXIT_USAGE
    for failure in failures:
        print(f"a2a-docs-coverage: FAIL {failure}")
    print(summary)
    return code


if __name__ == "__main__":
    sys.exit(main())
