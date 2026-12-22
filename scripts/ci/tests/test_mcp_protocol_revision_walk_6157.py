#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Python mirror of tests/mcp_protocol_revision_ssot_6157.rs over `docs/`.

Ensures docs-only PRs (which skip cargo via `cargo_skip`) still enforce the
#6157 SSOT invariant: every `protocolVersion` / `Protocol version` / `speaks MCP`
date token (`20xx-xx-xx`) in `docs/` must belong to
`ai_memory::mcp::jsonrpc::SUPPORTED_PROTOCOL_REVISIONS`.

Registered in `scripts/ci/impact/rules.json` under `cargo_skip.walk_guards`.
Stdlib only, Python 3.9+, zero `/tmp` usage.
"""
from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
JSONRPC_RS = REPO / "crates" / "ai-memory-mcp" / "src" / "jsonrpc.rs"
DOCS_ROOT = REPO / "docs"
SCRATCH_ROOT = REPO / ".local-runs"

MARKERS = ("protocolVersion", "Protocol version", "speaks MCP")
EXTENSIONS = frozenset({
    "rs", "md", "html", "sh", "py", "json", "ts", "tsx", "mjs", "cjs", "js", "toml", "yml", "yaml",
})
DATE_RE = re.compile(r"(?<![0-9-])20\d{2}-\d{2}-\d{2}(?![0-9-])")
NEWEST_RE = re.compile(r'pub\s+const\s+NEWEST_PROTOCOL_REVISION\s*:\s*&str\s*=\s*"(20\d{2}-\d{2}-\d{2})"\s*;')
SUPPORTED_RE = re.compile(
    r"pub\s+const\s+SUPPORTED_PROTOCOL_REVISIONS\s*:\s*&\[&str\]\s*=\s*&\[([^\]]+)\]\s*;",
    re.S,
)


def supported_revisions(jsonrpc_text: str) -> frozenset[str]:
    """Read SUPPORTED_PROTOCOL_REVISIONS from crates/ai-memory-mcp/src/jsonrpc.rs (fail closed)."""
    newest_m = NEWEST_RE.search(jsonrpc_text)
    if not newest_m:
        raise AssertionError("NEWEST_PROTOCOL_REVISION not found in crates/ai-memory-mcp/src/jsonrpc.rs")
    newest = newest_m.group(1)
    sup_m = SUPPORTED_RE.search(jsonrpc_text)
    if not sup_m:
        raise AssertionError("SUPPORTED_PROTOCOL_REVISIONS not found in crates/ai-memory-mcp/src/jsonrpc.rs")
    revs: set[str] = set()
    for raw in sup_m.group(1).split(","):
        tok = raw.strip()
        if not tok:
            continue
        if tok == "NEWEST_PROTOCOL_REVISION":
            revs.add(newest)
        elif len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
            revs.add(tok[1:-1])
        else:
            raise AssertionError(f"unsupported token in SUPPORTED_PROTOCOL_REVISIONS: {tok!r}")
    if not revs:
        raise AssertionError("SUPPORTED_PROTOCOL_REVISIONS resolved to empty set")
    return frozenset(revs)


def scan_docs_tree(root: Path, allowed: frozenset[str]) -> tuple[int, list[str]]:
    """Walk `root` without following symlinks and report any unsupported protocolVersion dates."""
    if not root.is_dir():
        raise AssertionError(f"docs root missing: {root}")
    scanned = 0
    violations: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in list(dirnames):
            if (base / name).is_symlink():
                dirnames.remove(name)
        for name in filenames:
            path = base / name
            if path.is_symlink():
                continue
            ext = path.suffix.lstrip(".").lower()
            if ext not in EXTENSIONS:
                continue
            scanned += 1
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                violations.append(f"{path}: unreadable or non-UTF-8 ({exc})")
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if not any(m in line for m in MARKERS):
                    continue
                for match in DATE_RE.finditer(line):
                    date_tok = match.group(0)
                    if date_tok not in allowed:
                        rel = path.relative_to(root)
                        violations.append(
                            f"{rel}:{lineno}: unsupported MCP protocolVersion {date_tok!r} "
                            f"(allowed: {sorted(allowed)})"
                        )
    return scanned, violations


class McpProtocolRevisionDocsWalk6157(unittest.TestCase):
    def test_docs_tree_uses_only_supported_protocol_revisions_6157(self) -> None:
        allowed = supported_revisions(JSONRPC_RS.read_text(encoding="utf-8"))
        scanned, violations = scan_docs_tree(DOCS_ROOT, allowed)
        self.assertGreaterEqual(scanned, 100, "docs/ walk unexpectedly scanned too few files")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_mutant_stale_protocol_version_in_docs_is_rejected_6157(self) -> None:
        allowed = supported_revisions(JSONRPC_RS.read_text(encoding="utf-8"))
        SCRATCH_ROOT.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=str(SCRATCH_ROOT), prefix="t6157-") as tmp:
            doc = Path(tmp) / "stale.md"
            stale_rev = "2025-" + "03-26"
            doc.write_text('{"protocolVersion": "' + stale_rev + '"}\n', encoding="utf-8")
            scanned, violations = scan_docs_tree(Path(tmp), allowed)
            self.assertEqual(scanned, 1)
            self.assertEqual(len(violations), 1)
            self.assertIn(stale_rev, violations[0])


if __name__ == "__main__":
    unittest.main()
