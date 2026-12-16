#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""6-layer module DAG layering lint gate (Issue #7263 / Epic #10749).

Enforces the canonical `L0 -> L5` acyclic module layering declared in
`scripts/ci/layering.toml` against a ratcheting baseline in
`scripts/ci/layering-baseline.json` whose target is `target_upward_edges = 0`.

Properties:
- Python 3.12+ standard library only (`tomllib`, `json`, `argparse`, `pathlib`).
- Single-pass linear-time (`O(n)`) Rust lexer/stripper with zero backtracking
  regexes (only fixed-length literal matchers): handles `//` comments, nested
  `/* ... */` block comments, normal / byte / C strings with escapes, raw
  strings `r#"..."#` / `br#"..."#` / `cr#"..."#` with exact `#`-count matching,
  char literals vs lifetimes, and sound `#[cfg(...)]` test-only item and
  external submodule exclusion.
- Fail-closed on unmapped top-level `src/` modules, unproven `test_only`
  entries, symlink escapes outside the repository root, empty `src/` trees,
  malformed config or baseline files, or non-zero `target_upward_edges`.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_ERROR = 2

CONFIG_VERSION = 1
BASELINE_VERSION = 1
REQUIRED_TARGET_UPWARD_EDGES = 0

DEFAULT_CONFIG_REL = Path("scripts/ci/layering.toml")
DEFAULT_BASELINE_REL = Path("scripts/ci/layering-baseline.json")
SRC_DIR_NAME = "src"

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
IDENT_PREFIX_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)")
EXT_MOD_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$"
)
PATH_ATTR_RE = re.compile(r'path\s*=\s*"([^"\n]+)"')

# Fixed-length literal scanners only (zero `*`/`+` quantifiers -> zero backtracking).
LEX_STOP_RE = re.compile(
    r'/[/*]|#!?\[|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])'
)
BLOCK_COMMENT_TOKEN_RE = re.compile(r"/\*|\*/")
STRING_ESCAPE_OR_END_RE = re.compile(r'[\\"]')
ATTR_BRACKET_STOP_RE = re.compile(r'/[/*]|"|\[|\]')
ITEM_SKIP_STOP_RE = re.compile(
    r'/[/*]|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])|[{}\(\)\[\];]'
)

TEST_ONLY_FEATURES = frozenset({"test-support", "test-with-models"})
SEMICOLON_ITEM_KEYWORDS = frozenset({"use", "type", "static", "let", "extern"})
MAX_CHAR_ESCAPE_LEN = 16


class LayeringConfigError(Exception):
    """Raised on fail-closed configuration, baseline, or filesystem errors."""


@dataclass(frozen=True)
class LayeringConfig:
    """Validated representation of `scripts/ci/layering.toml`."""

    version: int
    target_upward_edges: int
    layer_names: dict[int, str]
    layer_crate_groups: dict[int, str]
    module_to_layer: dict[str, int]
    aliases: dict[str, str]
    path_owners: dict[str, str]
    test_only_modules: frozenset[str]


@dataclass(frozen=True)
class BaselineData:
    """Validated representation of `scripts/ci/layering-baseline.json`."""

    version: int
    target_upward_edges: int
    total_upward_refs: int
    upward_edges: dict[str, int]


@dataclass(frozen=True)
class ScanResult:
    """Measured production cross-module edge metrics for a repository."""

    scanned_files: int
    excluded_test_files: int
    mapped_module_count: int
    total_cross_module_refs: int
    downward_refs: int
    same_layer_refs: int
    upward_refs: int
    upward_edges: dict[str, int]
    upward_samples: dict[str, list[str]]
    unmapped_top_level: list[str]
    unproven_test_only: list[str]


def _is_exact_int(value: Any) -> bool:
    """Return True iff `value` is an `int` and not a `bool`."""
    return type(value) is int


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def load_config(config_path: Path) -> LayeringConfig:
    """Parse and strictly validate `layering.toml` (fail-closed)."""
    if not config_path.is_file():
        raise LayeringConfigError(f"config file not found: {config_path}")
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise LayeringConfigError(f"failed to parse config {config_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise LayeringConfigError("config root must be a TOML table")

    version = raw.get("version")
    if not _is_exact_int(version) or version != CONFIG_VERSION:
        raise LayeringConfigError(
            f"config version must be integer {CONFIG_VERSION}, got {version!r}"
        )

    target_upward = raw.get("target_upward_edges")
    if not _is_exact_int(target_upward) or target_upward != REQUIRED_TARGET_UPWARD_EDGES:
        raise LayeringConfigError(
            f"config target_upward_edges must be {REQUIRED_TARGET_UPWARD_EDGES}, "
            f"got {target_upward!r}"
        )

    layers_raw = raw.get("layers")
    if not isinstance(layers_raw, list) or not layers_raw:
        raise LayeringConfigError("config [[layers]] must be a non-empty array of tables")

    layer_names: dict[int, str] = {}
    layer_crate_groups: dict[int, str] = {}
    module_to_layer: dict[str, int] = {}

    for idx, entry in enumerate(layers_raw):
        if not isinstance(entry, dict):
            raise LayeringConfigError(f"layers[{idx}] must be a table")
        rank = entry.get("rank")
        name = entry.get("name")
        crate_group = entry.get("crate_group", "")
        modules = entry.get("modules")

        if not _is_exact_int(rank) or rank < 0:
            raise LayeringConfigError(f"layers[{idx}].rank must be a non-negative int")
        if rank in layer_names:
            raise LayeringConfigError(f"duplicate layer rank {rank}")
        if not isinstance(name, str) or not name.strip():
            raise LayeringConfigError(f"layers[{idx}].name must be a non-empty string")
        if not isinstance(crate_group, str):
            raise LayeringConfigError(f"layers[{idx}].crate_group must be a string")
        if not isinstance(modules, list) or not modules:
            raise LayeringConfigError(
                f"layers[{idx}].modules ({name}) must be a non-empty list"
            )

        layer_names[rank] = name
        layer_crate_groups[rank] = crate_group
        for mod_name in modules:
            if not isinstance(mod_name, str) or not IDENT_RE.match(mod_name):
                raise LayeringConfigError(
                    f"invalid module identifier {mod_name!r} in layer {name}"
                )
            if mod_name in module_to_layer:
                prev = layer_names[module_to_layer[mod_name]]
                raise LayeringConfigError(
                    f"duplicate module {mod_name!r} in layers {prev} and {name}"
                )
            module_to_layer[mod_name] = rank

    expected_ranks = list(range(len(layer_names)))
    if sorted(layer_names.keys()) != expected_ranks:
        raise LayeringConfigError(
            f"layer ranks must be contiguous 0..{len(layer_names) - 1}, "
            f"got {sorted(layer_names.keys())}"
        )

    aliases_raw = raw.get("aliases", {})
    if not isinstance(aliases_raw, dict):
        raise LayeringConfigError("[aliases] must be a table")
    aliases: dict[str, str] = {}
    for alias, target in aliases_raw.items():
        if not isinstance(alias, str) or not IDENT_RE.match(alias):
            raise LayeringConfigError(f"invalid alias name {alias!r}")
        if not isinstance(target, str) or target not in module_to_layer:
            raise LayeringConfigError(
                f"alias {alias!r} targets unknown module {target!r}"
            )
        if alias in module_to_layer:
            raise LayeringConfigError(
                f"alias {alias!r} collides with mapped module of the same name"
            )
        aliases[alias] = target

    path_owners_raw = raw.get("path_owners", {})
    if not isinstance(path_owners_raw, dict):
        raise LayeringConfigError("[path_owners] must be a table")
    path_owners: dict[str, str] = {}
    for stem, owner in path_owners_raw.items():
        if not isinstance(stem, str) or not IDENT_RE.match(stem):
            raise LayeringConfigError(f"invalid path_owners stem {stem!r}")
        if not isinstance(owner, str) or owner not in module_to_layer:
            raise LayeringConfigError(
                f"path_owners[{stem!r}] targets unknown module {owner!r}"
            )
        if stem in module_to_layer:
            raise LayeringConfigError(
                f"path_owners stem {stem!r} collides with mapped module"
            )
        path_owners[stem] = owner

    test_only_table = raw.get("test_only", {})
    if not isinstance(test_only_table, dict):
        raise LayeringConfigError("[test_only] must be a table")
    test_only_list = test_only_table.get("modules", [])
    if not isinstance(test_only_list, list):
        raise LayeringConfigError("[test_only].modules must be a list")
    test_only_set: set[str] = set()
    for mod_name in test_only_list:
        if not isinstance(mod_name, str) or not IDENT_RE.match(mod_name):
            raise LayeringConfigError(f"invalid test_only module {mod_name!r}")
        if mod_name in module_to_layer or mod_name in path_owners:
            raise LayeringConfigError(
                f"module {mod_name!r} cannot be both mapped and in [test_only]"
            )
        test_only_set.add(mod_name)

    return LayeringConfig(
        version=version,
        target_upward_edges=target_upward,
        layer_names=layer_names,
        layer_crate_groups=layer_crate_groups,
        module_to_layer=module_to_layer,
        aliases=aliases,
        path_owners=path_owners,
        test_only_modules=frozenset(test_only_set),
    )


def load_baseline(baseline_path: Path) -> BaselineData:
    """Parse and strictly validate `layering-baseline.json` (fail-closed)."""
    if not baseline_path.is_file():
        raise LayeringConfigError(f"baseline file not found: {baseline_path}")
    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LayeringConfigError(
            f"failed to parse baseline {baseline_path}: {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise LayeringConfigError("baseline JSON root must be an object")

    version = raw.get("version")
    if not _is_exact_int(version) or version != BASELINE_VERSION:
        raise LayeringConfigError(
            f"baseline version must be integer {BASELINE_VERSION}, got {version!r}"
        )

    target_upward = raw.get("target_upward_edges")
    if not _is_exact_int(target_upward) or target_upward != REQUIRED_TARGET_UPWARD_EDGES:
        raise LayeringConfigError(
            f"baseline target_upward_edges must be {REQUIRED_TARGET_UPWARD_EDGES}, "
            f"got {target_upward!r}"
        )

    total_upward = raw.get("total_upward_refs")
    if not _is_exact_int(total_upward) or total_upward < 0:
        raise LayeringConfigError(
            f"baseline total_upward_refs must be a non-negative int, got {total_upward!r}"
        )

    edges_raw = raw.get("upward_edges")
    if not isinstance(edges_raw, dict):
        raise LayeringConfigError("baseline upward_edges must be an object")

    upward_edges: dict[str, int] = {}
    for pair_key, count in edges_raw.items():
        if not isinstance(pair_key, str) or "->" not in pair_key:
            raise LayeringConfigError(
                f"invalid baseline edge key {pair_key!r} (expected 'from->to')"
            )
        parts = pair_key.split("->")
        if len(parts) != 2 or not IDENT_RE.match(parts[0]) or not IDENT_RE.match(parts[1]):
            raise LayeringConfigError(
                f"invalid baseline edge key {pair_key!r} (expected valid Rust identifiers)"
            )
        if not _is_exact_int(count) or count <= 0:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} must have positive integer count, got {count!r}"
            )
        upward_edges[pair_key] = count

    computed_total = sum(upward_edges.values())
    if computed_total != total_upward:
        raise LayeringConfigError(
            f"baseline total_upward_refs ({total_upward}) does not match "
            f"sum(upward_edges) ({computed_total})"
        )

    return BaselineData(
        version=version,
        target_upward_edges=target_upward,
        total_upward_refs=total_upward,
        upward_edges=upward_edges,
    )


def _skip_line_comment(text: str, pos: int) -> int:
    """Given `text[pos:pos+2] == '//'`, return index of `\n` or `len(text)`."""
    nl = text.find("\n", pos + 2)
    return len(text) if nl == -1 else nl


def _skip_block_comment(text: str, pos: int) -> int:
    """Given `text[pos:pos+2] == '/*'`, return index right after matching `*/`."""
    depth = 1
    k = pos + 2
    n = len(text)
    while depth > 0:
        m = BLOCK_COMMENT_TOKEN_RE.search(text, k)
        if m is None:
            return n
        if m.group(0) == "/*":
            depth += 1
        else:
            depth -= 1
        k = m.end()
    return k


def _skip_quoted_string(text: str, quote_pos: int) -> int:
    """Given `text[quote_pos] == '"'`, return index right after closing `"`."""
    k = quote_pos + 1
    n = len(text)
    while k < n:
        m = STRING_ESCAPE_OR_END_RE.search(text, k)
        if m is None:
            return n
        if m.group(0) == "\\":
            k = m.end() + 1
        else:
            return m.end()
    return n


def _skip_raw_string(text: str, start: int) -> int | None:
    """If a raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) starts at `start`,
    return the index immediately after its closing delimiter; otherwise None.
    """
    n = len(text)
    j = start
    if j < n and text[j] in ("b", "c"):
        j += 1
    if j >= n or text[j] != "r":
        return None
    k = j + 1
    hashes = 0
    while k < n and text[k] == "#":
        hashes += 1
        k += 1
    if k >= n or text[k] != '"':
        return None
    closer = '"' + ("#" * hashes)
    end_idx = text.find(closer, k + 1)
    if end_idx == -1:
        return n
    return end_idx + len(closer)


def _match_char_literal(text: str, start: int) -> int | None:
    """If `text[start]` starts a Rust char literal, return its end index, else None."""
    n = len(text)
    if start + 2 >= n or text[start] != "'":
        return None
    nxt = text[start + 1]
    if nxt == "\\" and start + 3 < n:
        k = start + 2
        limit = min(n, start + MAX_CHAR_ESCAPE_LEN)
        while k < limit:
            if text[k] == "\n":
                return None
            if text[k] == "'" and k > start + 2:
                return k + 1
            k += 1
        return None
    if nxt not in ("'", "\n", "\r") and text[start + 2] == "'":
        return start + 3
    return None


def _skip_ws_and_comments(text: str, pos: int) -> int:
    """Advance `pos` past whitespace, `//` line comments, and nested `/* */` comments."""
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch.isspace():
            pos += 1
        elif ch == "/" and pos + 1 < n and text[pos + 1] == "/":
            pos = _skip_line_comment(text, pos)
        elif ch == "/" and pos + 1 < n and text[pos + 1] == "*":
            pos = _skip_block_comment(text, pos)
        else:
            break
    return pos


def _read_attr_bracket(text: str, lbracket_pos: int) -> tuple[str, int]:
    """Read balanced `[...]` attribute content (stripping inner comments) and return `(body, end_pos)`."""
    n = len(text)
    depth = 1
    k = lbracket_pos + 1
    parts: list[str] = []
    while k < n and depth > 0:
        m = ATTR_BRACKET_STOP_RE.search(text, k)
        if m is None:
            parts.append(text[k:n])
            return "".join(parts), n
        parts.append(text[k : m.start()])
        tok = m.group(0)
        if tok == "//":
            k = _skip_line_comment(text, m.start())
            parts.append(" ")
        elif tok == "/*":
            k = _skip_block_comment(text, m.start())
            parts.append(" ")
        elif tok == '"':
            end_s = _skip_quoted_string(text, m.start())
            parts.append(text[m.start() : end_s])
            k = end_s
        elif tok == "[":
            depth += 1
            parts.append("[")
            k = m.end()
        else:  # "]"
            depth -= 1
            if depth > 0:
                parts.append("]")
            k = m.end()
    return "".join(parts), k


def _tokenize_cfg(expr: str) -> list[str]:
    """Tokenize a `cfg(...)` inner expression in O(n) time."""
    tokens: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in ("(", ")", ",", "="):
            tokens.append(ch)
            i += 1
            continue
        if ch == '"':
            end_s = _skip_quoted_string(expr, i)
            tokens.append(expr[i:end_s])
            i = end_s
            continue
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_char(expr[j]):
                j += 1
            tokens.append(expr[i:j])
            i = j
            continue
        tokens.append(ch)
        i += 1
    return tokens


def is_cfg_test_only_attr(attr_body: str) -> bool:
    """Return True iff `attr_body` is a `cfg(...)` that can NEVER be true in prod.

    Sound, fail-closed boolean evaluation:
    - `test`, `feature = "test-support"`, `feature = "test-with-models"` evaluate
      to False (disabled in production builds).
    - Every other predicate atom (e.g. `unix`, `feature = "sal"`) evaluates to
      True (may be enabled in production builds).
    - `all(...)` is False if any argument is False (`cfg(all(test, unix))` -> test-only).
    - `any(...)` is False ONLY if ALL arguments are False (`cfg(any(test, unix))` -> prod;
      `cfg(any(test, feature = "test-support"))` -> test-only).
    - `not(...)` is conservatively True (fail-closed: never strips prod code).
    - Any malformed expression returns False (fail-closed: kept as prod).
    """
    stripped = attr_body.strip()
    if not stripped.startswith("cfg"):
        return False
    rest = stripped[3:].lstrip()
    if not (rest.startswith("(") and rest.endswith(")")):
        return False
    tokens = _tokenize_cfg(rest[1:-1])
    if not tokens:
        return False

    pos = 0

    def parse_expr() -> bool | None:
        nonlocal pos
        if pos >= len(tokens):
            return None
        tok = tokens[pos]
        if tok in ("all", "any", "not") and pos + 1 < len(tokens) and tokens[pos + 1] == "(":
            pos += 2
            args: list[bool] = []
            while pos < len(tokens) and tokens[pos] != ")":
                val = parse_expr()
                if val is None:
                    return None
                args.append(val)
                if pos < len(tokens) and tokens[pos] == ",":
                    pos += 1
            if pos >= len(tokens) or tokens[pos] != ")":
                return None
            pos += 1
            if not args:
                return True
            if tok == "not":
                if len(args) != 1:
                    return None
                return True
            if tok == "all":
                return all(args)
            return any(args)

        if not IDENT_RE.match(tok):
            return None
        pos += 1
        if pos < len(tokens) and tokens[pos] == "=":
            pos += 1
            if pos >= len(tokens) or not tokens[pos].startswith('"'):
                return None
            val_str = tokens[pos][1:-1]
            pos += 1
            if tok == "feature" and val_str in TEST_ONLY_FEATURES:
                return False
            return True
        if tok == "test":
            return False
        return True

    can_be_prod = parse_expr()
    if can_be_prod is None or pos != len(tokens):
        return False
    return not can_be_prod


def _peek_item_terminates_only_at_semicolon(text: str, start: int) -> bool:
    """Return True if the Rust item starting at `start` ends only at `;` (not `}`)."""
    n = len(text)
    k = start
    words: list[str] = []
    while k < n and len(words) < 4:
        k = _skip_ws_and_comments(text, k)
        if k >= n:
            break
        if text[k] == "(":
            depth = 1
            k += 1
            while k < n and depth > 0:
                if text[k] == "(":
                    depth += 1
                elif text[k] == ")":
                    depth -= 1
                k += 1
            continue
        if _is_ident_start(text[k]):
            j = k + 1
            while j < n and _is_ident_char(text[j]):
                j += 1
            word = text[k:j]
            words.append(word)
            k = j
            if word in SEMICOLON_ITEM_KEYWORDS:
                return True
            if word in ("fn", "mod", "struct", "enum", "union", "trait", "impl", "macro_rules"):
                return False
            if word in ("pub", "async", "unsafe", "default", "const"):
                continue
            if "const" in words:
                return True
            return False
        break
    return "const" in words


def _skip_rust_item(text: str, item_start: int) -> tuple[str, int]:
    """Skip one Rust item starting at `item_start` in O(n) time.

    Returns `(comment_stripped_item_prefix, end_pos)` so external `mod foo;`
    declarations can be recognized cleanly.
    """
    n = len(text)
    semi_only = _peek_item_terminates_only_at_semicolon(text, item_start)
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    seen_brace = False
    k = item_start
    header_parts: list[str] = []
    header_len = 0

    def append_header(chunk: str) -> None:
        nonlocal header_len
        if not seen_brace and header_len < 256:
            header_parts.append(chunk)
            header_len += len(chunk)

    while k < n:
        m = ITEM_SKIP_STOP_RE.search(text, k)
        if m is None:
            append_header(text[k:n])
            return "".join(header_parts), n
        append_header(text[k : m.start()])
        tok = m.group(0)
        ms = m.start()

        if tok == "//":
            k = _skip_line_comment(text, ms)
            append_header(" ")
            continue
        if tok == "/*":
            k = _skip_block_comment(text, ms)
            append_header(" ")
            continue
        if tok == '"':
            k = _skip_quoted_string(text, ms)
            continue
        if tok == "'":
            end_c = _match_char_literal(text, ms)
            k = end_c if end_c is not None else m.end()
            continue
        if len(tok) >= 2 and tok[-1] in ('"', "'", "#"):
            if tok[-1] == "'":
                end_c = _match_char_literal(text, ms + 1)
                k = end_c if end_c is not None else m.end()
                continue
            if tok[0] in ("b", "c") and tok[1] == '"':
                k = _skip_quoted_string(text, ms + 1)
                continue
            raw_end = _skip_raw_string(text, ms)
            if raw_end is not None:
                k = raw_end
                continue
            # e.g. `r#ident` raw identifier
            append_header(tok)
            k = m.end()
            continue

        # Delimiters: { } ( ) [ ] ;
        if tok == "{":
            brace_depth += 1
            seen_brace = True
            k = m.end()
        elif tok == "}":
            if brace_depth > 0:
                brace_depth -= 1
                k = m.end()
                if (
                    not semi_only
                    and seen_brace
                    and brace_depth == 0
                    and paren_depth == 0
                    and bracket_depth == 0
                ):
                    return "".join(header_parts), k
            else:
                return "".join(header_parts), ms
        elif tok == "(":
            paren_depth += 1
            append_header("(")
            k = m.end()
        elif tok == ")":
            if paren_depth > 0:
                paren_depth -= 1
            append_header(")")
            k = m.end()
        elif tok == "[":
            bracket_depth += 1
            k = m.end()
        elif tok == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
            k = m.end()
        elif tok == ";":
            if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                append_header(";")
                return "".join(header_parts), m.end()
            k = m.end()
        else:
            k = m.end()

    return "".join(header_parts), n


def _resolve_external_mod_candidates(
    file_path: Path,
    mod_name: str,
    explicit_path: str | None,
) -> list[Path]:
    """Return candidate file paths for an external `mod <mod_name>;` declaration."""
    parent_dir = file_path.parent
    if explicit_path is not None:
        return [parent_dir / explicit_path]
    if file_path.name in ("mod.rs", "lib.rs", "main.rs"):
        base = parent_dir
    else:
        base = parent_dir / file_path.stem
    return [base / f"{mod_name}.rs", base / mod_name / "mod.rs"]


def strip_cfg_test_prod_code(
    raw_text: str,
    file_path: Path,
) -> tuple[str, bool, list[Path]]:
    """Single-pass O(n) Rust lexer + `#[cfg(<test-only>)]` stripper.

    Returns `(prod_code_only, whole_file_is_test_only, test_only_external_submod_paths)`.
    Line numbers in `prod_code_only` match `raw_text` 1-to-1.
    """
    out: list[str] = []
    test_submods: list[Path] = []
    n = len(raw_text)
    i = 0
    non_test_attr_guard = 0

    while i < n:
        m = LEX_STOP_RE.search(raw_text, i)
        if m is None:
            out.append(raw_text[i:n])
            break
        ms = m.start()
        if ms > i:
            out.append(raw_text[i:ms])
        tok = m.group(0)

        if tok == "//":
            end_c = _skip_line_comment(raw_text, ms)
            out.append(" ")
            i = end_c
            continue

        if tok == "/*":
            end_c = _skip_block_comment(raw_text, ms)
            nl_count = raw_text.count("\n", ms, end_c)
            out.append("\n" * nl_count if nl_count else " ")
            i = end_c
            continue

        if tok == '"':
            end_s = _skip_quoted_string(raw_text, ms)
            nl_count = raw_text.count("\n", ms, end_s)
            out.append("\n" * nl_count if nl_count else " ")
            i = end_s
            continue

        if tok == "'":
            end_ch = _match_char_literal(raw_text, ms)
            if end_ch is not None:
                out.append(" ")
                i = end_ch
            else:
                out.append("'")
                i = m.end()
            continue

        if tok == "#![":
            body, end_b = _read_attr_bracket(raw_text, ms + 2)
            if is_cfg_test_only_attr(body):
                return "\n" * raw_text.count("\n"), True, []
            # Keep scanning inside non-test inner attribute normally
            out.append("#![")
            i = m.end()
            continue

        if tok == "#[":
            if ms < non_test_attr_guard:
                out.append("#[")
                i = m.end()
                continue
            # Peek contiguous stack of outer attributes `#[...]` for this item
            attrs: list[str] = []
            k = ms
            while k < n:
                k_next = _skip_ws_and_comments(raw_text, k)
                if k_next + 1 < n and raw_text[k_next] == "#" and raw_text[k_next + 1] == "[":
                    body, end_b = _read_attr_bracket(raw_text, k_next + 1)
                    attrs.append(body)
                    k = end_b
                    continue
                k = k_next
                break

            if any(is_cfg_test_only_attr(a) for a in attrs):
                item_header, item_end = _skip_rust_item(raw_text, k)
                m_mod = EXT_MOD_RE.match(item_header.strip())
                if m_mod:
                    mod_name = m_mod.group(1)
                    explicit_path: str | None = None
                    for a in attrs:
                        pm = PATH_ATTR_RE.search(a)
                        if pm:
                            explicit_path = pm.group(1)
                            break
                    test_submods.extend(
                        _resolve_external_mod_candidates(file_path, mod_name, explicit_path)
                    )
                nl_count = raw_text.count("\n", ms, item_end)
                out.append("\n" * nl_count if nl_count else " ")
                i = item_end
                continue

            # Not a test-only stack: guard so stacked sibling attrs are not re-peeked
            non_test_attr_guard = k
            out.append("#[")
            i = m.end()
            continue

        # Prefixed literal candidate: b"...", c"...", b'...', r"...", r#"...", br#"...", cr#"..."
        if tok[-1] == "'":
            end_ch = _match_char_literal(raw_text, ms + 1)
            if end_ch is not None:
                out.append(" ")
                i = end_ch
            else:
                out.append(tok)
                i = m.end()
            continue

        if tok[0] in ("b", "c") and tok[1] == '"':
            end_s = _skip_quoted_string(raw_text, ms + 1)
            nl_count = raw_text.count("\n", ms, end_s)
            out.append("\n" * nl_count if nl_count else " ")
            i = end_s
            continue

        raw_end = _skip_raw_string(raw_text, ms)
        if raw_end is not None:
            nl_count = raw_text.count("\n", ms, raw_end)
            out.append("\n" * nl_count if nl_count else " ")
            i = raw_end
            continue

        # Raw identifier like `r#type`
        out.append(tok)
        i = m.end()

    return "".join(out), False, test_submods


def extract_crate_refs(
    prod_code: str,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
) -> list[tuple[str, int]]:
    """Extract all production `(target_module, 1_based_line)` references via `crate::`.

    Single-pass O(n) scan using C-speed `str.find("crate", ...)` supporting:
    - `use crate::foo::bar;` / `pub(crate) use crate::foo as bar;`
    - inline `crate::foo::bar()`
    - whitespace/multiline `crate :: \n foo::bar`
    - nested brace groups `use crate::{a::X, b::{Y, c::Z}, db::open};`
    """
    results: list[tuple[str, int]] = []
    n = len(prod_code)
    i = 0
    line = 1
    last_line_pos = 0

    def advance_line(target_pos: int) -> int:
        nonlocal line, last_line_pos
        if target_pos > last_line_pos:
            line += prod_code.count("\n", last_line_pos, target_pos)
            last_line_pos = target_pos
        return line

    while i < n:
        idx = prod_code.find("crate", i)
        if idx == -1:
            break
        if idx > 0 and (_is_ident_char(prod_code[idx - 1]) or prod_code[idx - 1] in ("#", ":")):
            i = idx + 5
            continue
        j = idx + 5
        if j < n and _is_ident_char(prod_code[j]):
            i = j
            continue

        kw_line = advance_line(idx)
        while j < n and prod_code[j].isspace():
            j += 1
        if j + 1 >= n or prod_code[j] != ":" or prod_code[j + 1] != ":":
            i = j
            continue
        j += 2
        while j < n and prod_code[j].isspace():
            j += 1

        if j < n and prod_code[j] == "{":
            j += 1
            depth = 1
            seg_chars: list[str] = []
            seg_line = advance_line(j)
            while j < n and depth > 0:
                c = prod_code[j]
                if c == "{":
                    if depth == 1:
                        _flush_group_segment(
                            seg_chars, seg_line, known_modules, aliases, results
                        )
                        seg_chars.clear()
                    depth += 1
                elif c == "}":
                    if depth == 1:
                        _flush_group_segment(
                            seg_chars, seg_line, known_modules, aliases, results
                        )
                        seg_chars.clear()
                    depth -= 1
                elif c == "," and depth == 1:
                    _flush_group_segment(
                        seg_chars, seg_line, known_modules, aliases, results
                    )
                    seg_chars.clear()
                    seg_line = advance_line(j)
                elif depth == 1:
                    if not seg_chars and not c.isspace():
                        seg_line = advance_line(j)
                    seg_chars.append(c)
                j += 1
            i = j
            continue

        if j < n and _is_ident_start(prod_code[j]):
            ident_start = j
            j += 1
            while j < n and _is_ident_char(prod_code[j]):
                j += 1
            ident = prod_code[ident_start:j]
            resolved = aliases.get(ident, ident)
            if resolved in known_modules:
                results.append((resolved, kw_line))
            i = j
            continue

        i = j

    return results


def _flush_group_segment(
    seg_chars: list[str],
    seg_line: int,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    results: list[tuple[str, int]],
) -> None:
    seg = "".join(seg_chars).strip()
    if not seg:
        return
    m = IDENT_PREFIX_RE.match(seg)
    if not m:
        return
    ident = m.group(1)
    resolved = aliases.get(ident, ident)
    if resolved in known_modules:
        results.append((resolved, seg_line))


def _ensure_within_repo(path: Path, repo_root: Path) -> Path:
    """Resolve `path` and fail closed if it escapes `repo_root` or is a broken symlink."""
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise LayeringConfigError(f"unresolvable or broken path under src/: {path}: {exc}") from exc
    if not resolved.is_relative_to(repo_root):
        raise LayeringConfigError(
            f"symlink escape detected: {path} resolves outside repo root {repo_root} -> {resolved}"
        )
    return resolved


def _walk_src_rs_files(src_dir: Path, repo_root: Path) -> tuple[list[Path], list[str]]:
    """Collect all `.rs` files under `src/` and all top-level module stems safely."""
    _ensure_within_repo(src_dir, repo_root)
    if not src_dir.is_dir():
        raise LayeringConfigError(f"src directory not found: {src_dir}")

    top_stems: set[str] = set()
    for entry in sorted(src_dir.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        _ensure_within_repo(entry, repo_root)
        if entry.is_dir():
            top_stems.add(entry.name)
        elif entry.suffix == ".rs":
            top_stems.add(entry.stem)

    rs_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(src_dir, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames.sort()
        filenames.sort()
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname.startswith("."):
                continue
            dpath = cur_dir / dname
            if dpath.is_symlink():
                _ensure_within_repo(dpath, repo_root)
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            if not fname.endswith(".rs"):
                continue
            fpath = cur_dir / fname
            _ensure_within_repo(fpath, repo_root)
            rs_files.append(fpath)

    if not rs_files:
        raise LayeringConfigError(f"no Rust source files found under {src_dir}")

    return rs_files, sorted(top_stems)


def scan_repository(repo_root: Path, config: LayeringConfig) -> ScanResult:
    """Scan `repo_root/src` and compute production cross-module edges."""
    resolved_root = repo_root.resolve(strict=True)
    src_dir = resolved_root / SRC_DIR_NAME
    rs_files, top_stems = _walk_src_rs_files(src_dir, resolved_root)

    prod_code_by_file: dict[Path, str] = {}
    whole_file_test: set[Path] = set()
    declared_test_submods: set[Path] = set()

    for fpath in rs_files:
        resolved_f = fpath.resolve(strict=True)
        try:
            raw_text = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise LayeringConfigError(f"failed to read {fpath}: {exc}") from exc
        prod_code, is_whole_test, submod_cands = strip_cfg_test_prod_code(raw_text, fpath)
        prod_code_by_file[resolved_f] = prod_code
        if is_whole_test:
            whole_file_test.add(resolved_f)
        for cand in submod_cands:
            if cand.exists():
                rc = _ensure_within_repo(cand, resolved_root)
                declared_test_submods.add(rc)

    test_dirs: set[Path] = {
        p.parent for p in declared_test_submods if p.name == "mod.rs"
    }
    excluded_files: set[Path] = set(whole_file_test) | set(declared_test_submods)
    for fpath in rs_files:
        rf = fpath.resolve(strict=True)
        if any(td in rf.parents for td in test_dirs):
            excluded_files.add(rf)

    mapped_top_stems = (
        set(config.module_to_layer.keys())
        | set(config.path_owners.keys())
        | set(config.test_only_modules)
    )
    unmapped_top_level = sorted(s for s in top_stems if s not in mapped_top_stems)

    unproven_test_only: list[str] = []
    for mod_name in sorted(config.test_only_modules):
        file_cand = src_dir / f"{mod_name}.rs"
        dir_cand = src_dir / mod_name / "mod.rs"
        existing: list[Path] = []
        if file_cand.is_file():
            existing.append(file_cand.resolve(strict=True))
        if dir_cand.is_file():
            existing.append(dir_cand.resolve(strict=True))
        if not existing:
            continue
        if not all(p in excluded_files for p in existing):
            unproven_test_only.append(mod_name)

    known_modules = frozenset(config.module_to_layer.keys())
    downward = 0
    same_layer = 0
    upward = 0
    upward_counts: Counter[str] = Counter()
    upward_samples: dict[str, list[str]] = {}
    scanned_prod_files = 0

    for fpath in rs_files:
        rf = fpath.resolve(strict=True)
        if rf in excluded_files:
            continue
        rel = fpath.relative_to(src_dir)
        top_stem = fpath.stem if len(rel.parts) == 1 else rel.parts[0]
        from_mod = config.path_owners.get(top_stem, top_stem)
        if from_mod not in config.module_to_layer:
            continue

        scanned_prod_files += 1
        from_rank = config.module_to_layer[from_mod]
        rel_repo = fpath.relative_to(resolved_root).as_posix()
        for to_mod, lineno in extract_crate_refs(
            prod_code_by_file[rf], known_modules, config.aliases
        ):
            if to_mod == from_mod:
                continue
            to_rank = config.module_to_layer[to_mod]
            if to_rank < from_rank:
                downward += 1
            elif to_rank == from_rank:
                same_layer += 1
            else:
                upward += 1
                key = f"{from_mod}->{to_mod}"
                upward_counts[key] += 1
                samples = upward_samples.setdefault(key, [])
                if len(samples) < 3:
                    samples.append(f"{rel_repo}:{lineno}")

    return ScanResult(
        scanned_files=scanned_prod_files,
        excluded_test_files=len(excluded_files),
        mapped_module_count=len(config.module_to_layer),
        total_cross_module_refs=downward + same_layer + upward,
        downward_refs=downward,
        same_layer_refs=same_layer,
        upward_refs=upward,
        upward_edges=dict(sorted(upward_counts.items())),
        upward_samples=upward_samples,
        unmapped_top_level=unmapped_top_level,
        unproven_test_only=unproven_test_only,
    )


def evaluate_ratchet(
    scan: ScanResult,
    baseline: BaselineData,
    config: LayeringConfig,
) -> list[dict[str, Any]]:
    """Compare measured upward edges against baseline and return violation records."""
    violations: list[dict[str, Any]] = []

    for mod_name in scan.unmapped_top_level:
        violations.append(
            {
                "kind": "unmapped_module",
                "module": mod_name,
                "message": (
                    f"top-level src/ module '{mod_name}' is not mapped in layering.toml "
                    "(every top-level module must be assigned to L0..L5)"
                ),
            }
        )

    for mod_name in scan.unproven_test_only:
        violations.append(
            {
                "kind": "unproven_test_only",
                "module": mod_name,
                "message": (
                    f"[test_only] module '{mod_name}' is not proven #[cfg(test)]-gated "
                    "by any parent module in src/"
                ),
            }
        )

    for pair_key, current_count in sorted(scan.upward_edges.items()):
        from_mod, to_mod = pair_key.split("->")
        from_layer = config.layer_names[config.module_to_layer[from_mod]]
        to_layer = config.layer_names[config.module_to_layer[to_mod]]
        base_count = baseline.upward_edges.get(pair_key, 0)
        if base_count == 0:
            violations.append(
                {
                    "kind": "new_upward_edge",
                    "pair": pair_key,
                    "from_layer": from_layer,
                    "to_layer": to_layer,
                    "baseline": 0,
                    "current": current_count,
                    "samples": scan.upward_samples.get(pair_key, []),
                    "message": (
                        f"NEW upward edge {from_layer} {from_mod} -> {to_layer} {to_mod}: "
                        f"{current_count} ref(s) (baseline: 0)"
                    ),
                }
            )
        elif current_count > base_count:
            violations.append(
                {
                    "kind": "increased_upward_edge",
                    "pair": pair_key,
                    "from_layer": from_layer,
                    "to_layer": to_layer,
                    "baseline": base_count,
                    "current": current_count,
                    "samples": scan.upward_samples.get(pair_key, []),
                    "message": (
                        f"INCREASED upward edge {from_layer} {from_mod} -> {to_layer} {to_mod}: "
                        f"{current_count} > baseline {base_count} (+{current_count - base_count})"
                    ),
                }
            )

    if scan.upward_refs > baseline.total_upward_refs:
        violations.append(
            {
                "kind": "total_upward_increased",
                "baseline": baseline.total_upward_refs,
                "current": scan.upward_refs,
                "message": (
                    f"total upward refs increased: {scan.upward_refs} > "
                    f"baseline {baseline.total_upward_refs}"
                ),
            }
        )

    return violations


def write_baseline(baseline_path: Path, scan: ScanResult, config: LayeringConfig) -> None:
    """Write deterministic sorted `layering-baseline.json`."""
    payload = {
        "version": BASELINE_VERSION,
        "target_upward_edges": config.target_upward_edges,
        "mapped_modules": scan.mapped_module_count,
        "total_cross_module_refs": scan.total_cross_module_refs,
        "downward_refs": scan.downward_refs,
        "same_layer_refs": scan.same_layer_refs,
        "total_upward_refs": scan.upward_refs,
        "upward_pair_count": len(scan.upward_edges),
        "upward_edges": dict(sorted(scan.upward_edges.items())),
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Enforce the canonical 6-layer (L0..L5) module DAG against a "
            "ratcheting upward-edge baseline (Issue #7263 / Epic #10749)."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        default=True,
        help="Check current src/ against baseline (default mode).",
    )
    mode.add_argument(
        "--update-baseline",
        action="store_true",
        help="Write/ratchet scripts/ci/layering-baseline.json from current src/.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root containing src/ (defaults to repo containing this script).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to layering.toml (default: <repo-root>/scripts/ci/layering.toml).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Path to layering-baseline.json (default: <repo-root>/scripts/ci/layering-baseline.json).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = args.repo_root
    config_path = args.config if args.config is not None else repo_root / DEFAULT_CONFIG_REL
    baseline_path = (
        args.baseline if args.baseline is not None else repo_root / DEFAULT_BASELINE_REL
    )

    try:
        config = load_config(config_path)
        scan = scan_repository(repo_root, config)
    except LayeringConfigError as exc:
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"layering-lint: ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.update_baseline:
        if scan.unmapped_top_level or scan.unproven_test_only:
            msgs = [f"unmapped module: {m}" for m in scan.unmapped_top_level] + [
                f"unproven test_only module: {m}" for m in scan.unproven_test_only
            ]
            if args.json:
                print(
                    json.dumps(
                        {"status": "violation", "errors": msgs},
                        indent=2,
                    )
                )
            else:
                print(
                    "layering-lint: FAIL: cannot update baseline with unmapped/unproven modules:",
                    file=sys.stderr,
                )
                for msg in msgs:
                    print(f"  - {msg}", file=sys.stderr)
            return EXIT_VIOLATION

        write_baseline(baseline_path, scan, config)
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "updated",
                        "baseline_path": str(baseline_path),
                        "total_upward_refs": scan.upward_refs,
                        "upward_pair_count": len(scan.upward_edges),
                        "target_upward_edges": config.target_upward_edges,
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"layering-lint: UPDATED {baseline_path} "
                f"(current_total={scan.upward_refs}, upward_pairs={len(scan.upward_edges)}, "
                f"target_upward_edges={config.target_upward_edges})"
            )
        return EXIT_OK

    try:
        baseline = load_baseline(baseline_path)
    except LayeringConfigError as exc:
        if args.json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"layering-lint: ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR

    violations = evaluate_ratchet(scan, baseline, config)
    shrunk_refs = max(0, baseline.total_upward_refs - scan.upward_refs)
    shrunk_pairs = sum(
        1
        for k, b_cnt in baseline.upward_edges.items()
        if scan.upward_edges.get(k, 0) < b_cnt
    )
    removed_pairs = sum(
        1 for k in baseline.upward_edges if k not in scan.upward_edges
    )

    if args.json:
        report = {
            "status": "pass" if not violations else "fail",
            "mapped_modules": scan.mapped_module_count,
            "scanned_files": scan.scanned_files,
            "excluded_test_files": scan.excluded_test_files,
            "total_cross_module_refs": scan.total_cross_module_refs,
            "downward_refs": scan.downward_refs,
            "same_layer_refs": scan.same_layer_refs,
            "baseline_total": baseline.total_upward_refs,
            "current_total": scan.upward_refs,
            "upward_pairs": len(scan.upward_edges),
            "baseline_pairs": len(baseline.upward_edges),
            "target_upward_edges": baseline.target_upward_edges,
            "shrunk_refs": shrunk_refs,
            "shrunk_pairs": shrunk_pairs,
            "removed_pairs": removed_pairs,
            "violations": violations,
        }
        print(json.dumps(report, indent=2))
    else:
        status_word = "OK" if not violations else "FAIL"
        print(
            f"layering-lint: {status_word} "
            f"(baseline_total={baseline.total_upward_refs}, "
            f"current_total={scan.upward_refs}, "
            f"upward_pairs={len(scan.upward_edges)}, "
            f"mapped_modules={scan.mapped_module_count}, "
            f"target_upward_edges={baseline.target_upward_edges})"
        )
        if not violations and shrunk_refs > 0:
            print(
                f"layering-lint: ratchet progress: -{shrunk_refs} upward ref(s) "
                f"({shrunk_pairs} shrunk pair(s), {removed_pairs} eliminated pair(s)); "
                "run --update-baseline to lock in the lower ceiling."
            )
        for v in violations:
            print(f"  VIOLATION: {v['message']}", file=sys.stderr)
            for sample in v.get("samples", []):
                print(f"    at {sample}", file=sys.stderr)

    return EXIT_OK if not violations else EXIT_VIOLATION


if __name__ == "__main__":
    raise SystemExit(main())
