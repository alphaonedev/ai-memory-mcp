# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Import-graph acyclicity regression guard for ``ai_memory`` (#10749, PR 3A.2).

CodeGraph Cycle Group #25 flagged a 7-file circular import inside
``sdk/python/ai_memory/`` involving ``__init__.py``, ``_common.py``,
``_ownedfile.py``, ``_tls.py``, ``async_client.py``, ``attestation.py``, and
``client.py`` caused by submodules importing ``from ai_memory import _acl``
(which routes back through the package facade ``__init__.py``).

This test parses every ``.py`` file under ``sdk/python/ai_memory/`` with
:mod:`ast`, resolves every intra-package import edge (top-level, function-local,
and ``TYPE_CHECKING``), computes Tarjan strongly connected components, and
fails if ANY cycle or submodule -> ``__init__.py`` back-edge exists.
"""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

import ai_memory
from ai_memory._version import __version__ as VERSION_LITERAL

PACKAGE_NAME = "ai_memory"
PACKAGE_ROOT = Path(__file__).resolve().parents[1] / PACKAGE_NAME

EXPECTED_PUBLIC_ALL: tuple[str, ...] = (
    "AgentRegistration",
    "AiMemoryClient",
    "AiMemoryError",
    "ApproverType",
    "AsyncAiMemoryClient",
    "AuthError",
    "BulkCreateResponse",
    "ConflictError",
    "CreateMemory",
    "ForbiddenError",
    "GovernanceLevel",
    "GovernancePolicy",
    "InboxMessage",
    "Memory",
    "MemoryWriteReceipt",
    "WriteReceipt",
    "MemoryLink",
    "NotFoundError",
    "NotifyRequest",
    "PendingAction",
    "ProfileNotLoaded",
    "RateLimitError",
    "RecallRequest",
    "RecallResponse",
    "ServerError",
    "Stats",
    "Subscription",
    "SubscriptionRequest",
    "Tier",
    "TransportError",
    "UpdateMemory",
    "ValidationError",
    "__version__",
    "require_profile",
    "require_profile_async",
    "resolve_required_families",
    "sign_webhook_body",
    "verify_webhook_signature",
)


def _discover_modules(pkg_root: Path, pkg_name: str = PACKAGE_NAME) -> dict[str, str]:
    """Map dotted module name -> relative POSIX path (e.g. ``ai_memory/_tls.py``).

    Package directories (``__init__.py``) are keyed by their package dotted name
    (e.g. ``ai_memory`` -> ``ai_memory/__init__.py``).
    """
    modules: dict[str, str] = {}
    for py_file in sorted(pkg_root.rglob("*.py")):
        rel = py_file.relative_to(pkg_root)
        rel_posix = f"{pkg_name}/{rel.as_posix()}"
        parts = rel.with_suffix("").parts
        if parts[-1] == "__init__":
            dotted = ".".join((pkg_name, *parts[:-1]))
        else:
            dotted = ".".join((pkg_name, *parts))
        modules[dotted] = rel_posix
    return modules


def _package_parts_for_file(rel_to_pkg: Path, pkg_name: str = PACKAGE_NAME) -> tuple[str, ...]:
    """Return the enclosing package parts for relative import resolution."""
    parent_parts = rel_to_pkg.parent.parts
    return (pkg_name, *parent_parts)


def _resolve_relative_base(
    pkg_parts: tuple[str, ...],
    level: int,
    module: str | None,
) -> str | None:
    """Resolve a relative ``from ...`` base to a dotted module path, or ``None`` if outside."""
    if level < 1 or level > len(pkg_parts):
        return None
    anchor = pkg_parts[: len(pkg_parts) - (level - 1)]
    if module:
        return ".".join((*anchor, *module.split(".")))
    return ".".join(anchor)


def _resolve_target(dotted: str, known_modules: dict[str, str]) -> str | None:
    """Resolve a dotted import path to the most-specific known module file."""
    if dotted in known_modules:
        return known_modules[dotted]
    return None


def build_import_graph(
    pkg_root: Path = PACKAGE_ROOT,
    pkg_name: str = PACKAGE_NAME,
) -> dict[str, set[str]]:
    """Parse every ``.py`` file under ``pkg_root`` and return ``{src_file: {dst_files}}``.

    Includes top-level imports, function/class-local imports, and
    ``TYPE_CHECKING`` imports so the full static dependency graph is checked.
    """
    known_modules = _discover_modules(pkg_root, pkg_name)
    graph: dict[str, set[str]] = {rel: set() for rel in known_modules.values()}

    for py_file in sorted(pkg_root.rglob("*.py")):
        rel_to_pkg = py_file.relative_to(pkg_root)
        src_rel = f"{pkg_name}/{rel_to_pkg.as_posix()}"
        pkg_parts = _package_parts_for_file(rel_to_pkg, pkg_name)
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    if name == pkg_name or name.startswith(f"{pkg_name}."):
                        target = _resolve_target(name, known_modules)
                        if target is not None:
                            graph[src_rel].add(target)

            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    base = _resolve_relative_base(pkg_parts, node.level, node.module)
                    if base is None:
                        continue
                else:
                    base = node.module or ""

                if base != pkg_name and not base.startswith(f"{pkg_name}."):
                    continue

                base_target = _resolve_target(base, known_modules)
                has_non_submodule_alias = False
                for alias in node.names:
                    if alias.name == "*":
                        has_non_submodule_alias = True
                        continue
                    sub_dotted = f"{base}.{alias.name}"
                    sub_target = _resolve_target(sub_dotted, known_modules)
                    if sub_target is not None:
                        graph[src_rel].add(sub_target)
                    else:
                        has_non_submodule_alias = True

                if base_target is not None and (
                    base_target != src_rel or has_non_submodule_alias
                ):
                    graph[src_rel].add(base_target)

    return graph


def find_cycles_tarjan(graph: dict[str, set[str]]) -> list[list[str]]:
    """Return every strongly connected component that forms a cycle.

    Includes both multi-node SCCs (``len(scc) > 1``) and self-loops
    (``node in graph[node]``). Results are sorted deterministically.
    """
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        lowlink[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)

        for neighbor in sorted(graph.get(node, ())):
            if neighbor not in indices:
                strongconnect(neighbor)
                lowlink[node] = min(lowlink[node], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[node] = min(lowlink[node], indices[neighbor])

        if lowlink[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            component.sort()
            if len(component) > 1 or node in graph.get(node, ()):
                sccs.append(component)

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)

    sccs.sort()
    return sccs


def test_ai_memory_import_graph_has_zero_cycles_10749() -> None:
    """``sdk/python/ai_memory/`` must be a strict DAG (zero SCC cycles)."""
    graph = build_import_graph(PACKAGE_ROOT, PACKAGE_NAME)
    assert len(graph) >= 10, f"expected >=10 modules in {PACKAGE_ROOT}, got {sorted(graph)}"
    cycles = find_cycles_tarjan(graph)
    if cycles:
        edge_lines: list[str] = []
        for cycle in cycles:
            cycle_set = set(cycle)
            for src in cycle:
                targets = sorted(dst for dst in graph[src] if dst in cycle_set)
                for dst in targets:
                    edge_lines.append(f"  {src} -> {dst}")
        detail = "\n".join(edge_lines)
        raise AssertionError(
            f"Circular import cycle(s) detected in {PACKAGE_NAME}/: {cycles}\n"
            f"Cycle edges:\n{detail}"
        )


def test_no_submodule_imports_package_init_10749() -> None:
    """No submodule inside ``ai_memory/`` may import ``ai_memory/__init__.py``."""
    graph = build_import_graph(PACKAGE_ROOT, PACKAGE_NAME)
    init_rel = f"{PACKAGE_NAME}/__init__.py"
    offenders = sorted(
        src for src, targets in graph.items() if src != init_rel and init_rel in targets
    )
    assert offenders == [], (
        f"Submodule(s) import {init_rel} (breaks package facade DAG): {offenders}. "
        f"Use explicit submodule imports such as 'import ai_memory._acl as _acl' instead."
    )


def test_tarjan_detector_catches_synthetic_cycles_10749() -> None:
    """Self-test: Tarjan SCC detector reports multi-node cycles and self-loops."""
    cyclic: dict[str, set[str]] = defaultdict(set)
    cyclic["a.py"].add("b.py")
    cyclic["b.py"].add("c.py")
    cyclic["c.py"].add("a.py")
    cyclic["d.py"].add("d.py")
    cyclic["leaf.py"] = set()
    assert find_cycles_tarjan(dict(cyclic)) == [["a.py", "b.py", "c.py"], ["d.py"]]


def test_init_relative_submodule_reexport_no_spurious_self_loop_10749(
    tmp_path: Path,
) -> None:
    """``from . import submod`` in ``__init__.py`` must not report a self-loop."""
    pkg = tmp_path / "mypkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("from . import leaf\n", encoding="utf-8")
    (pkg / "leaf.py").write_text("VALUE = 1\n", encoding="utf-8")
    graph = build_import_graph(pkg, "mypkg")
    assert graph["mypkg/__init__.py"] == {"mypkg/leaf.py"}
    assert find_cycles_tarjan(graph) == []


def test_public_all_preserved_and_importable_10749() -> None:
    """Every public symbol in ``ai_memory.__all__`` remains identical and importable."""
    assert tuple(ai_memory.__all__) == EXPECTED_PUBLIC_ALL
    assert len(ai_memory.__all__) == len(set(ai_memory.__all__))
    for symbol in EXPECTED_PUBLIC_ALL:
        assert hasattr(ai_memory, symbol), f"missing public symbol ai_memory.{symbol}"
        value = getattr(ai_memory, symbol)
        assert value is not None, f"ai_memory.{symbol} resolved to None"
    assert ai_memory.__version__ == VERSION_LITERAL
