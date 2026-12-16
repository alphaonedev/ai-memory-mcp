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
  char literals vs lifetimes, delimiter-aware `#[cfg(...)]` test-only stripping
  (items, fn params, struct fields, enum variants, match arms, array/call
  elements), header-scoped `#![cfg(test)]`, `crate::` (including `:crate::`,
  `r#ident`, nested `{{...}}`) and depth-aware `super::` resolution.
- Fail-closed on unmapped top-level `src/` modules, dot-prefixed `.rs` files,
  unproven or stale `[test_only]` entries, any symlink under `src/`, symlink
  targets on `--update-baseline`, empty `src/` trees, malformed/duplicate-key/
  non-upward baseline JSON, or non-zero `target_upward_edges`.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tomllib
from typing import Any

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_ERROR = 2

CONFIG_VERSION = 1
BASELINE_VERSION = 1
REQUIRED_TARGET_UPWARD_EDGES = 0
MAX_CFG_NESTING_DEPTH = 64
MAX_ITEM_PREFIX_TOKENS = 16
MAX_CHAR_ESCAPE_LEN = 16

DEFAULT_CONFIG_REL = Path("scripts/ci/layering.toml")
DEFAULT_BASELINE_REL = Path("scripts/ci/layering-baseline.json")
SRC_DIR_NAME = "src"

ALLOWED_BASELINE_KEYS = frozenset(
    {
        "version",
        "target_upward_edges",
        "mapped_modules",
        "total_cross_module_refs",
        "downward_refs",
        "same_layer_refs",
        "total_upward_refs",
        "upward_pair_count",
        "upward_edges",
    }
)
OPTIONAL_BASELINE_INT_KEYS = frozenset(
    {
        "mapped_modules",
        "total_cross_module_refs",
        "downward_refs",
        "same_layer_refs",
    }
)

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
EXT_MOD_RE = re.compile(
    r"^(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$"
)
PATH_ATTR_RE = re.compile(r'^\s*path\s*=\s*"([^"\n]+)"\s*$')

# Fixed-length literal scanners only (zero `*`/`+` quantifiers -> zero backtracking).
LEX_STOP_RE = re.compile(
    r'/[/*]|#!?\[|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])'
)
DELIM_ONLY_RE = re.compile(r"[{}\(\)\[\]]")
BLOCK_COMMENT_TOKEN_RE = re.compile(r"/\*|\*/")
STRING_ESCAPE_OR_END_RE = re.compile(r'[\\"]')
ATTR_BRACKET_STOP_RE = re.compile(
    r'/[/*]|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])|\[|\]'
)
ITEM_SKIP_STOP_RE = re.compile(
    r'/[/*]|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])|=>|[{}\(\)\[\];,]'
)
PROD_EXT_MOD_RE = re.compile(r"\bmod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;")
REF_SCAN_STOP_RE = re.compile(r"\bcrate\b|\bsuper\b|\bmod\b|[{}]")
REF_SCAN_CRATE_SUPER_RE = re.compile(r"\bcrate\b|\bsuper\b")

TEST_ONLY_FEATURES = frozenset({"test-support", "test-with-models"})
SEMICOLON_ITEM_KEYWORDS = frozenset({"use", "type", "static", "let"})
BLOCK_ITEM_KEYWORDS = frozenset(
    {
        "fn",
        "mod",
        "struct",
        "enum",
        "union",
        "trait",
        "impl",
        "macro_rules",
        "if",
        "while",
        "for",
        "loop",
        "match",
    }
)
MATCHING_OPEN_DELIM = {"}": "{", ")": "(", "]": "["}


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


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise LayeringConfigError(f"duplicate JSON key {key!r} in baseline")
        obj[key] = val
    return obj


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


def load_baseline(baseline_path: Path, config: LayeringConfig) -> BaselineData:
    """Parse and strictly validate `layering-baseline.json` (fail-closed)."""
    if not baseline_path.is_file():
        raise LayeringConfigError(f"baseline file not found: {baseline_path}")
    try:
        raw = json.loads(
            baseline_path.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except LayeringConfigError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LayeringConfigError(
            f"failed to parse baseline {baseline_path}: {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise LayeringConfigError("baseline JSON root must be an object")

    unknown_keys = sorted(set(raw.keys()) - ALLOWED_BASELINE_KEYS)
    if unknown_keys:
        raise LayeringConfigError(
            f"baseline contains unknown top-level key(s): {unknown_keys}"
        )

    for opt_key in OPTIONAL_BASELINE_INT_KEYS:
        if opt_key in raw:
            val = raw[opt_key]
            if not _is_exact_int(val) or val < 0:
                raise LayeringConfigError(
                    f"baseline {opt_key} must be a non-negative int, got {val!r}"
                )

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
        from_mod, to_mod = parts
        if from_mod not in config.module_to_layer:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} references unknown source module {from_mod!r}"
            )
        if to_mod not in config.module_to_layer:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} references unknown target module {to_mod!r}"
            )
        if config.module_to_layer[to_mod] <= config.module_to_layer[from_mod]:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} is not strictly upward "
                f"(L{config.module_to_layer[from_mod]} -> L{config.module_to_layer[to_mod]})"
            )
        if not _is_exact_int(count) or count <= 0:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} must have positive integer count, got {count!r}"
            )
        upward_edges[pair_key] = count

    if "upward_pair_count" in raw:
        pair_count = raw["upward_pair_count"]
        if not _is_exact_int(pair_count) or pair_count != len(upward_edges):
            raise LayeringConfigError(
                f"baseline upward_pair_count ({pair_count!r}) does not match "
                f"len(upward_edges) ({len(upward_edges)})"
            )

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
    """Read balanced `[...]` attribute content (Rust-aware strings/raw strings/chars/comments).

    Returns `(body_without_outer_brackets, end_pos_after_closing_bracket)`.
    """
    n = len(text)
    depth = 1
    k = lbracket_pos + 1
    parts: list[str] = []
    while k < n and depth > 0:
        m = ATTR_BRACKET_STOP_RE.search(text, k)
        if m is None:
            parts.append(text[k:n])
            return "".join(parts), n
        ms = m.start()
        if ms > k:
            parts.append(text[k:ms])
        tok = m.group(0)

        if tok == "//":
            k = _skip_line_comment(text, ms)
            parts.append(" ")
            continue
        if tok == "/*":
            k = _skip_block_comment(text, ms)
            parts.append(" ")
            continue
        if tok == '"':
            end_s = _skip_quoted_string(text, ms)
            parts.append(text[ms:end_s])
            k = end_s
            continue
        if tok == "'":
            end_c = _match_char_literal(text, ms)
            if end_c is not None:
                parts.append(text[ms:end_c])
                k = end_c
            else:
                parts.append("'")
                k = m.end()
            continue
        if len(tok) >= 2 and tok[-1] in ('"', "'", "#"):
            if tok[-1] == "'":
                end_c = _match_char_literal(text, ms + 1)
                if end_c is not None:
                    parts.append(text[ms:end_c])
                    k = end_c
                else:
                    parts.append(tok)
                    k = m.end()
                continue
            if tok[0] in ("b", "c") and tok[1] == '"':
                end_s = _skip_quoted_string(text, ms + 1)
                parts.append(text[ms:end_s])
                k = end_s
                continue
            raw_end = _skip_raw_string(text, ms)
            if raw_end is not None:
                parts.append(text[ms:raw_end])
                k = raw_end
                continue
            parts.append(tok)
            k = m.end()
            continue
        if tok == "[":
            depth += 1
            parts.append("[")
            k = m.end()
            continue
        # tok == "]"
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

    Iterative (zero recursion, bounded by `MAX_CFG_NESTING_DEPTH`) sound boolean
    evaluation:
    - `test`, `feature = "test-support"`, `feature = "test-with-models"` evaluate
      to False (disabled in production builds).
    - Every other predicate atom (e.g. `unix`, `feature = "sal"`) evaluates to
      True (may be enabled in production builds).
    - `all(...)` is False if any argument is False (`cfg(all(test, unix))` -> test-only).
    - `any(...)` is False ONLY if ALL arguments are False (`cfg(any(test, unix))` -> prod;
      `cfg(any(test, feature = "test-support"))` -> test-only).
    - `not(...)` is conservatively True (fail-closed: never strips prod code).
    - Any malformed expression or nesting > `MAX_CFG_NESTING_DEPTH` returns False
      (fail-closed: kept as production code).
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

    # Iterative stack frames: (op_name, collected_bool_args)
    stack: list[tuple[str, list[bool]]] = []
    pos = 0
    n_tok = len(tokens)
    expect_expr = True
    root_result: bool | None = None

    while True:
        if expect_expr:
            if pos >= n_tok:
                return False
            tok = tokens[pos]
            if tok == ")":
                # Empty arg list e.g. `all()` or trailing comma `all(test,)`
                if not stack:
                    return False
                op, args = stack.pop()
                pos += 1
                val = _eval_cfg_combinator(op, args)
                if val is None:
                    return False
                if stack:
                    stack[-1][1].append(val)
                    expect_expr = False
                    continue
                root_result = val
                break

            if tok in ("all", "any", "not") and pos + 1 < n_tok and tokens[pos + 1] == "(":
                if len(stack) >= MAX_CFG_NESTING_DEPTH:
                    return False
                stack.append((tok, []))
                pos += 2
                expect_expr = True
                continue

            if not IDENT_RE.match(tok):
                return False
            pos += 1
            if pos < n_tok and tokens[pos] == "=":
                pos += 1
                if pos >= n_tok or not tokens[pos].startswith('"'):
                    return False
                val_str = tokens[pos][1:-1]
                pos += 1
                atom_can_be_prod = not (tok == "feature" and val_str in TEST_ONLY_FEATURES)
            else:
                atom_can_be_prod = tok != "test"

            if stack:
                stack[-1][1].append(atom_can_be_prod)
                expect_expr = False
                continue
            root_result = atom_can_be_prod
            break

        # After finishing an argument inside a combinator
        if pos >= n_tok:
            return False
        tok = tokens[pos]
        if tok == ",":
            pos += 1
            expect_expr = True
            continue
        if tok == ")":
            if not stack:
                return False
            op, args = stack.pop()
            pos += 1
            val = _eval_cfg_combinator(op, args)
            if val is None:
                return False
            if stack:
                stack[-1][1].append(val)
                expect_expr = False
                continue
            root_result = val
            break
        return False

    if root_result is None or pos != n_tok or stack:
        return False
    return not root_result


def _eval_cfg_combinator(op: str, args: list[bool]) -> bool | None:
    if op == "not":
        if len(args) != 1:
            return None
        return True
    if not args:
        return True
    if op == "all":
        return all(args)
    if op == "any":
        return any(args)
    return None


def _peek_item_kind(text: str, start: int, enclosing_delim: str | None) -> str:
    """Classify the Rust construct starting at `start` as `'semicolon'`, `'block'`, `'comma_list'`, or `'comma_or_expr'`."""
    if enclosing_delim in ("(", "["):
        return "comma_list"

    n = len(text)
    k = start
    words: list[str] = []
    saw_const = False
    saw_extern = False

    for _ in range(MAX_ITEM_PREFIX_TOKENS):
        k = _skip_ws_and_comments(text, k)
        if k >= n:
            break
        ch = text[k]
        if ch == "{":
            return "block"
        if ch == "(":
            # Visibility modifier like `pub(crate)` or `pub(in super::foo)`
            if words and words[-1] == "pub":
                depth = 1
                k += 1
                while k < n and depth > 0:
                    if text[k] == "(":
                        depth += 1
                    elif text[k] == ")":
                        depth -= 1
                    k += 1
                continue
            return "block" if enclosing_delim is None else "comma_or_expr"
        if ch == '"' and saw_extern:
            # ABI string literal after `extern`, e.g. `extern "C" fn` / `extern "C" {`
            k = _skip_quoted_string(text, k)
            continue
        if _is_ident_start(ch):
            j = k + 1
            while j < n and _is_ident_char(text[j]):
                j += 1
            word = text[k:j]
            words.append(word)
            k = j

            if saw_extern and word == "crate":
                return "semicolon"
            if word in SEMICOLON_ITEM_KEYWORDS:
                return "semicolon"
            if word in BLOCK_ITEM_KEYWORDS:
                return "block"
            if word == "const":
                saw_const = True
                continue
            if word == "extern":
                saw_extern = True
                continue
            if word in ("pub", "async", "unsafe", "default"):
                continue

            if saw_const:
                return "semicolon"
            # Check for brace-delimited macro invocation `<path>! { ... }`
            m_pos = _skip_ws_and_comments(text, k)
            while m_pos + 1 < n and text[m_pos : m_pos + 2] == "::":
                m_pos = _skip_ws_and_comments(text, m_pos + 2)
                if m_pos < n and _is_ident_start(text[m_pos]):
                    m_pos += 1
                    while m_pos < n and _is_ident_char(text[m_pos]):
                        m_pos += 1
                    m_pos = _skip_ws_and_comments(text, m_pos)
                else:
                    break
            if m_pos < n and text[m_pos] == "!":
                after_bang = _skip_ws_and_comments(text, m_pos + 1)
                if after_bang < n and text[after_bang] == "{":
                    return "block"
            return "block" if enclosing_delim is None else "comma_or_expr"
        break

    if saw_const:
        return "semicolon"
    return "block" if enclosing_delim is None else "comma_or_expr"


def _skip_rust_item(
    text: str,
    item_start: int,
    enclosing_delim: str | None,
) -> tuple[str, int]:
    """Skip one Rust item/field/variant/param/arm starting at `item_start` in O(n) time.

    Returns `(comment_stripped_item_prefix, end_pos)`.
    """
    n = len(text)
    item_kind = _peek_item_kind(text, item_start, enclosing_delim)

    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    seen_brace = False
    seen_fat_arrow = False
    seen_brace_after_arrow = False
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
        ms = m.start()
        if ms > k:
            append_header(text[k:ms])
        tok = m.group(0)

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
            append_header(tok)
            k = m.end()
            continue

        at_zero = brace_depth == 0 and paren_depth == 0 and bracket_depth == 0

        if tok == "=>":
            if at_zero:
                seen_fat_arrow = True
            k = m.end()
            continue

        if tok == "{":
            if at_zero and seen_fat_arrow:
                seen_brace_after_arrow = True
            brace_depth += 1
            seen_brace = True
            k = m.end()
            continue

        if tok == "}":
            if brace_depth > 0:
                brace_depth -= 1
                k = m.end()
                if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                    if item_kind == "block" and seen_brace:
                        return "".join(header_parts), k
                    if item_kind == "comma_or_expr" and seen_brace_after_arrow:
                        # Match arm with block body (optionally followed by `,`)
                        k_after = _skip_ws_and_comments(text, k)
                        if k_after < n and text[k_after] == ",":
                            return "".join(header_parts), k_after + 1
                        return "".join(header_parts), k
            else:
                # Unmatched closing `}` belongs to enclosing scope — do NOT consume it
                return "".join(header_parts), ms
            continue

        if tok == "(":
            paren_depth += 1
            append_header("(")
            k = m.end()
            continue

        if tok == ")":
            if paren_depth > 0:
                paren_depth -= 1
                append_header(")")
                k = m.end()
            else:
                # Unmatched closing `)` belongs to enclosing param/call/tuple list
                return "".join(header_parts), ms
            continue

        if tok == "[":
            bracket_depth += 1
            k = m.end()
            continue

        if tok == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                k = m.end()
            else:
                # Unmatched closing `]` belongs to enclosing array/slice
                return "".join(header_parts), ms
            continue

        if tok == ",":
            if at_zero and item_kind in ("comma_list", "comma_or_expr"):
                return "".join(header_parts), m.end()
            k = m.end()
            continue

        if tok == ";":
            if at_zero:
                append_header(";")
                return "".join(header_parts), m.end()
            k = m.end()
            continue

        k = m.end()

    return "".join(header_parts), n


def _skip_remainder_of_brace_block(text: str, pos: int) -> int:
    """Skip from `pos` (inside an open `{`) to right BEFORE its matching closing `}`."""
    depth = 1
    k = pos
    n = len(text)
    while k < n and depth > 0:
        m = ITEM_SKIP_STOP_RE.search(text, k)
        if m is None:
            return n
        ms = m.start()
        tok = m.group(0)
        if tok == "//":
            k = _skip_line_comment(text, ms)
        elif tok == "/*":
            k = _skip_block_comment(text, ms)
        elif tok == '"':
            k = _skip_quoted_string(text, ms)
        elif tok == "'":
            end_c = _match_char_literal(text, ms)
            k = end_c if end_c is not None else m.end()
        elif len(tok) >= 2 and tok[-1] in ('"', "'", "#"):
            if tok[-1] == "'":
                end_c = _match_char_literal(text, ms + 1)
                k = end_c if end_c is not None else m.end()
            elif tok[0] in ("b", "c") and tok[1] == '"':
                k = _skip_quoted_string(text, ms + 1)
            else:
                raw_end = _skip_raw_string(text, ms)
                k = raw_end if raw_end is not None else m.end()
        elif tok == "{":
            depth += 1
            k = m.end()
        elif tok == "}":
            depth -= 1
            if depth == 0:
                return ms
            k = m.end()
        else:
            k = m.end()
    return n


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
) -> tuple[str, bool, list[Path], list[Path]]:
    """Single-pass O(n) Rust lexer + delimiter-aware `#[cfg(<test-only>)]` stripper.

    Returns `(prod_code_only, whole_file_is_test_only, test_only_submods, prod_explicit_path_submods)`.
    Line numbers in `prod_code_only` match `raw_text` 1-to-1.
    """
    out: list[str] = []
    test_submods: list[Path] = []
    prod_path_submods: list[Path] = []
    n = len(raw_text)
    i = 0
    non_test_attr_guard = 0
    inner_attr_guard = 0
    in_inner_attr_until = 0
    delim_stack: list[str] = []
    out_delim_synced_idx = 0
    seen_non_header_token = False

    def sync_delim_stack() -> None:
        nonlocal out_delim_synced_idx
        while out_delim_synced_idx < len(out):
            chunk = out[out_delim_synced_idx]
            out_delim_synced_idx += 1
            for d in DELIM_ONLY_RE.findall(chunk):
                if d in ("{", "(", "["):
                    delim_stack.append(d)
                elif delim_stack and delim_stack[-1] == MATCHING_OPEN_DELIM[d]:
                    delim_stack.pop()

    while i < n:
        m = LEX_STOP_RE.search(raw_text, i)
        if m is None:
            tail = raw_text[i:n]
            if tail.strip() and i >= in_inner_attr_until:
                seen_non_header_token = True
            out.append(tail)
            break
        ms = m.start()
        if ms > i:
            chunk = raw_text[i:ms]
            if ms > in_inner_attr_until and raw_text[max(i, in_inner_attr_until) : ms].strip():
                seen_non_header_token = True
            out.append(chunk)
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
            if ms >= in_inner_attr_until:
                seen_non_header_token = True
            end_s = _skip_quoted_string(raw_text, ms)
            nl_count = raw_text.count("\n", ms, end_s)
            out.append("\n" * nl_count if nl_count else " ")
            i = end_s
            continue

        if tok == "'":
            if ms >= in_inner_attr_until:
                seen_non_header_token = True
            end_ch = _match_char_literal(raw_text, ms)
            if end_ch is not None:
                out.append(" ")
                i = end_ch
            else:
                out.append("'")
                i = m.end()
            continue

        if tok == "#![":
            if ms < inner_attr_guard:
                out.append("#![")
                i = m.end()
                continue
            body, end_b = _read_attr_bracket(raw_text, ms + 2)
            inner_attr_guard = max(inner_attr_guard, end_b)
            if is_cfg_test_only_attr(body):
                sync_delim_stack()
                if not delim_stack and not seen_non_header_token:
                    return "\n" * raw_text.count("\n"), True, [], []
                if delim_stack and delim_stack[-1] == "{":
                    # Inner #![cfg(test)] inside nested `mod { ... }` or block:
                    # skip ONLY the remainder of that enclosing `{ ... }`!
                    block_close = _skip_remainder_of_brace_block(raw_text, end_b)
                    nl_count = raw_text.count("\n", ms, block_close)
                    out.append("\n" * nl_count if nl_count else " ")
                    i = block_close
                    continue
                # Defensive fail-closed: inner #![cfg(test)] outside header/brace
                out.append("#![")
                i = m.end()
                continue
            # Non-test inner attribute at file header does not end the header region
            sync_delim_stack()
            if not delim_stack and not seen_non_header_token:
                in_inner_attr_until = max(in_inner_attr_until, end_b)
            out.append("#![")
            i = m.end()
            continue

        if tok == "#[":
            seen_non_header_token = True
            if ms < non_test_attr_guard:
                out.append("#[")
                i = m.end()
                continue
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
                sync_delim_stack()
                enclosing = delim_stack[-1] if delim_stack else None
                item_header, item_end = _skip_rust_item(raw_text, k, enclosing)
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

            # Non-test attribute stack: record any explicit `#[path = "..."] mod ...;`
            for a in attrs:
                pm = PATH_ATTR_RE.search(a)
                if pm:
                    prod_path_submods.append(file_path.parent / pm.group(1))
                    break

            non_test_attr_guard = k
            out.append("#[")
            i = m.end()
            continue

        if ms >= in_inner_attr_until:
            seen_non_header_token = True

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

        # Raw identifier like `r#type` or `r#mcp`
        out.append(tok)
        i = m.end()

    return "".join(out), False, test_submods, prod_path_submods


def _read_rust_ident(text: str, pos: int) -> tuple[str | None, int]:
    """Read an identifier or raw identifier (`r#<ident>`) at `pos`.

    Returns `(unwrapped_ident, end_pos)` or `(None, pos)`.
    """
    n = len(text)
    if pos + 2 < n and text[pos] == "r" and text[pos + 1] == "#" and _is_ident_start(text[pos + 2]):
        j = pos + 3
        while j < n and _is_ident_char(text[j]):
            j += 1
        return text[pos + 2 : j], j
    if pos < n and _is_ident_start(text[pos]):
        j = pos + 1
        while j < n and _is_ident_char(text[j]):
            j += 1
        return text[pos:j], j
    return None, pos


def _preceded_by_path_sep_or_raw_prefix(text: str, idx: int) -> bool:
    """Return True if `text[idx]` is immediately preceded by `#` or `::` (but NOT single `:`)."""
    if idx == 0:
        return False
    if text[idx - 1] == "#":
        return True
    if idx >= 2 and text[idx - 2 : idx] == "::":
        return True
    return False


def _consume_crate_root_target(
    prod_code: str,
    j: int,
    kw_line: int,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    results: list[tuple[str, int]],
    advance_line: Any,
) -> int:
    """Parse the target after `crate::` or crate-reaching `super::...::` starting at `j`."""
    n = len(prod_code)
    while j < n and prod_code[j].isspace():
        j += 1

    if j < n and prod_code[j] == "{":
        j += 1
        # Track for each nested `{` whether its segments are still at crate-root scope.
        scope_is_root: list[bool] = [True]
        seg_chars: list[str] = []
        seg_line = advance_line(j)
        while j < n and scope_is_root:
            c = prod_code[j]
            if c == "{":
                if scope_is_root[-1]:
                    seg = "".join(seg_chars).strip()
                    if seg:
                        _flush_group_segment(seg, seg_line, known_modules, aliases, results)
                        scope_is_root.append(False)
                    else:
                        # Empty-prefix nested brace group: e.g. `use crate::{{mcp::Tool}};`
                        scope_is_root.append(True)
                    seg_chars.clear()
                else:
                    scope_is_root.append(False)
            elif c == "}":
                if scope_is_root[-1]:
                    seg = "".join(seg_chars).strip()
                    if seg:
                        _flush_group_segment(seg, seg_line, known_modules, aliases, results)
                    seg_chars.clear()
                scope_is_root.pop()
            elif c == "," and scope_is_root[-1]:
                seg = "".join(seg_chars).strip()
                if seg:
                    _flush_group_segment(seg, seg_line, known_modules, aliases, results)
                seg_chars.clear()
                seg_line = advance_line(j)
            elif scope_is_root[-1]:
                if not seg_chars and not c.isspace():
                    seg_line = advance_line(j)
                seg_chars.append(c)
            j += 1
        return j

    ident, next_j = _read_rust_ident(prod_code, j)
    if ident is not None:
        resolved = aliases.get(ident, ident)
        if resolved in known_modules:
            results.append((resolved, kw_line))
        return next_j
    return j


def extract_crate_refs(
    prod_code: str,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    file_mod_depth: int = 1,
) -> list[tuple[str, int]]:
    """Extract all production `(target_module, 1_based_line)` references via `crate::` or `super::`.

    Single-pass O(n) scan supporting:
    - `use crate::foo::bar;` / `pub(crate) use crate::foo as bar;`
    - inline `crate::foo::bar()`, `x:crate::foo::T`, `where T:crate::foo::Trait`
    - raw identifiers `crate::r#mcp::Tool` and `use crate::{r#mcp::Tool};`
    - whitespace/multiline `crate :: \n foo::bar`
    - nested brace groups including empty-prefix `use crate::{{mcp::Tool, db::open}};`
    - `super::` chains reaching crate root based on `file_mod_depth` + inline `mod` nesting
    """
    results: list[tuple[str, int]] = []
    n = len(prod_code)
    i = 0
    line = 1
    last_line_pos = 0
    brace_depth = 0
    mod_brace_stack: list[int] = []

    def advance_line(target_pos: int) -> int:
        nonlocal line, last_line_pos
        if target_pos > last_line_pos:
            line += prod_code.count("\n", last_line_pos, target_pos)
            last_line_pos = target_pos
        return line

    has_super = "super" in prod_code and file_mod_depth >= 1
    if not has_super:
        # Fast C-speed path when `super` is absent (no brace/mod tracking needed)
        while i < n:
            idx = prod_code.find("crate", i)
            if idx == -1:
                break
            if idx > 0 and _is_ident_char(prod_code[idx - 1]):
                i = idx + 5
                continue
            if _preceded_by_path_sep_or_raw_prefix(prod_code, idx):
                i = idx + 5
                continue
            j = idx + 5
            if j < n and _is_ident_char(prod_code[j]):
                i = j
                continue
            kw_line = advance_line(idx)
            while j < n and prod_code[j].isspace():
                j += 1
            if j + 1 < n and prod_code[j] == ":" and prod_code[j + 1] == ":":
                i = _consume_crate_root_target(
                    prod_code,
                    j + 2,
                    kw_line,
                    known_modules,
                    aliases,
                    results,
                    advance_line,
                )
                continue
            i = j
        return results

    scan_re = REF_SCAN_STOP_RE if "mod" in prod_code else REF_SCAN_CRATE_SUPER_RE
    while i < n:
        m = scan_re.search(prod_code, i)
        if m is None:
            break
        ms = m.start()
        tok = m.group(0)

        if tok == "{":
            brace_depth += 1
            i = m.end()
            continue

        if tok == "}":
            if brace_depth > 0:
                brace_depth -= 1
            while mod_brace_stack and brace_depth < mod_brace_stack[-1]:
                mod_brace_stack.pop()
            i = m.end()
            continue

        if tok == "mod":
            # Detect inline `mod <ident> {` to track inline module nesting depth
            if _preceded_by_path_sep_or_raw_prefix(prod_code, ms):
                i = m.end()
                continue
            j = m.end()
            while j < n and prod_code[j].isspace():
                j += 1
            ident, after_ident = _read_rust_ident(prod_code, j)
            if ident is not None:
                k = after_ident
                while k < n and prod_code[k].isspace():
                    k += 1
                if k < n and prod_code[k] == "{":
                    brace_depth += 1
                    mod_brace_stack.append(brace_depth)
                    i = k + 1
                    continue
            i = m.end()
            continue

        if tok == "crate":
            if _preceded_by_path_sep_or_raw_prefix(prod_code, ms):
                i = m.end()
                continue
            kw_line = advance_line(ms)
            j = m.end()
            while j < n and prod_code[j].isspace():
                j += 1
            if j + 1 < n and prod_code[j] == ":" and prod_code[j + 1] == ":":
                i = _consume_crate_root_target(
                    prod_code,
                    j + 2,
                    kw_line,
                    known_modules,
                    aliases,
                    results,
                    advance_line,
                )
                continue
            i = j
            continue

        # tok == "super"
        if _preceded_by_path_sep_or_raw_prefix(prod_code, ms):
            i = m.end()
            continue
        eff_depth = file_mod_depth + len(mod_brace_stack)
        if eff_depth <= 0:
            i = m.end()
            continue
        kw_line = advance_line(ms)
        j = m.end()
        hops = 0
        while True:
            while j < n and prod_code[j].isspace():
                j += 1
            if j + 1 < n and prod_code[j] == ":" and prod_code[j + 1] == ":":
                hops += 1
                j += 2
                while j < n and prod_code[j].isspace():
                    j += 1
                # Check if followed by another `super` hop
                if (
                    prod_code.startswith("super", j)
                    and (j + 5 >= n or not _is_ident_char(prod_code[j + 5]))
                ):
                    j += 5
                    continue
                break
            break

        if hops == eff_depth:
            i = _consume_crate_root_target(
                prod_code,
                j,
                kw_line,
                known_modules,
                aliases,
                results,
                advance_line,
            )
            continue
        i = j

    return results


def _flush_group_segment(
    seg: str,
    seg_line: int,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    results: list[tuple[str, int]],
) -> None:
    ident, _ = _read_rust_ident(seg, 0)
    if ident is None:
        return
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


def _reject_symlink(path: Path) -> None:
    """Fail closed if `path` is a symlink (regardless of target)."""
    if path.is_symlink():
        raise LayeringConfigError(f"symlink under src/ is forbidden: {path}")


def _walk_src_rs_files(src_dir: Path, repo_root: Path) -> tuple[list[Path], list[str]]:
    """Collect all `.rs` files under `src/` and all top-level module stems safely.

    Fail-closed on:
    - Any symlink (file or directory) anywhere under `src/` (in-repo or escaping).
    - Any dot-prefixed `.rs` file or directory containing `.rs` files.
    - Empty `src/` tree.
    """
    _reject_symlink(src_dir)
    _ensure_within_repo(src_dir, repo_root)
    if not src_dir.is_dir():
        raise LayeringConfigError(f"src directory not found: {src_dir}")

    rs_files: list[Path] = []
    top_stems: set[str] = set()

    for entry in sorted(src_dir.iterdir(), key=lambda p: p.name):
        _reject_symlink(entry)
        _ensure_within_repo(entry, repo_root)
        if entry.is_dir():
            if not entry.name.startswith("."):
                top_stems.add(entry.name)
        elif entry.suffix == ".rs":
            top_stems.add(entry.stem)

    for dirpath, dirnames, filenames in os.walk(src_dir, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames.sort()
        filenames.sort()

        for dname in dirnames:
            dpath = cur_dir / dname
            _reject_symlink(dpath)
            _ensure_within_repo(dpath, repo_root)

        for fname in filenames:
            fpath = cur_dir / fname
            if fpath.is_symlink():
                _reject_symlink(fpath)
            if not fname.endswith(".rs"):
                continue
            _ensure_within_repo(fpath, repo_root)
            rs_files.append(fpath)
            rel = fpath.relative_to(src_dir)
            top_stems.add(fpath.stem if len(rel.parts) == 1 else rel.parts[0])

    if not rs_files:
        raise LayeringConfigError(f"no Rust source files found under {src_dir}")

    return rs_files, sorted(top_stems)


def _compute_file_mod_depth(rel: Path, config: LayeringConfig) -> int:
    """Compute Rust module nesting depth of `rel` (relative to `src/`) relative to crate root."""
    if len(rel.parts) == 1:
        stem = rel.stem
        if stem in ("lib", "main"):
            return 0
        if stem in config.path_owners:
            return 2
        return 1
    if rel.name == "mod.rs":
        return len(rel.parts) - 1
    return len(rel.parts)


def scan_repository(repo_root: Path, config: LayeringConfig) -> ScanResult:
    """Scan `repo_root/src` and compute production cross-module edges."""
    resolved_root = repo_root.resolve(strict=True)
    src_dir = resolved_root / SRC_DIR_NAME
    rs_files, top_stems = _walk_src_rs_files(src_dir, resolved_root)
    resolved_src_dir = src_dir.resolve(strict=True)

    prod_code_by_file: dict[Path, str] = {}
    whole_file_test: set[Path] = set()
    declared_test_submods: set[Path] = set()
    prod_mod_edges: dict[Path, list[Path]] = {}
    prod_path_cands_by_file: dict[Path, list[Path]] = {}

    # Every mapped production module's root file/dir is permanently protected from test exclusion
    prod_roots: set[Path] = set()
    protected_prod_dirs: set[Path] = {resolved_src_dir}
    for mod_name in config.module_to_layer:
        f_root = resolved_src_dir / f"{mod_name}.rs"
        d_root = resolved_src_dir / mod_name
        if f_root.is_file():
            prod_roots.add(f_root.resolve(strict=True))
        if d_root.is_dir():
            protected_prod_dirs.add(d_root.resolve(strict=True))
            m_root = d_root / "mod.rs"
            if m_root.is_file():
                prod_roots.add(m_root.resolve(strict=True))
    for stem in config.path_owners:
        f_owner = resolved_src_dir / f"{stem}.rs"
        if f_owner.is_file():
            prod_roots.add(f_owner.resolve(strict=True))

    for fpath in rs_files:
        resolved_f = fpath.resolve(strict=True)
        try:
            raw_text = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise LayeringConfigError(f"failed to read {fpath}: {exc}") from exc

        prod_code, is_whole_test, test_cands, prod_path_cands = strip_cfg_test_prod_code(
            raw_text, fpath
        )
        prod_code_by_file[resolved_f] = prod_code
        prod_path_cands_by_file[resolved_f] = prod_path_cands
        if is_whole_test:
            whole_file_test.add(resolved_f)

        edges: list[Path] = []
        for pcand in prod_path_cands:
            if pcand.is_symlink():
                _reject_symlink(pcand)
            if pcand.exists():
                rc = _ensure_within_repo(pcand, resolved_root)
                if rc.is_relative_to(resolved_src_dir):
                    edges.append(rc)

        if "mod" in prod_code:
            for m in PROD_EXT_MOD_RE.finditer(prod_code):
                for cand in _resolve_external_mod_candidates(fpath, m.group(1), None):
                    if cand.exists():
                        rc = _ensure_within_repo(cand, resolved_root)
                        edges.append(rc)
        prod_mod_edges[resolved_f] = edges

        for cand in test_cands:
            if cand.exists():
                rc = _ensure_within_repo(cand, resolved_root)
                declared_test_submods.add(rc)

    # BFS from mapped production roots along non-test `mod` / `#[path]` edges:
    # files reachable from prod roots are NEVER excluded as test-only; files ONLY
    # reachable inside a #[cfg(test)] tree (e.g. failure_hook_tests/scenarios.rs)
    # are NOT treated as prod-mounted.
    prod_mounted_files: set[Path] = set()
    bfs_queue: list[Path] = [p for p in prod_roots if p not in whole_file_test]
    while bfs_queue:
        cur = bfs_queue.pop()
        if cur in prod_mounted_files:
            continue
        prod_mounted_files.add(cur)
        for nxt in prod_mod_edges.get(cur, ()):
            if nxt not in prod_mounted_files and nxt not in whole_file_test:
                bfs_queue.append(nxt)
    # Keep root files of mapped production modules protected even if whole_file_test=False
    prod_mounted_files |= prod_roots - whole_file_test

    # Never exclude any file that is also mounted in production (fail-closed)
    effective_test_submods = declared_test_submods - prod_mounted_files

    test_dirs: set[Path] = set()
    for p in effective_test_submods:
        if p.name == "mod.rs":
            if p.parent not in protected_prod_dirs:
                test_dirs.add(p.parent)
        else:
            # Rust 2018+ sibling submodule directory for `foo.rs` -> `foo/`
            sib_dir = p.parent / p.stem
            if sib_dir.is_dir():
                rsib = sib_dir.resolve(strict=True)
                if rsib not in protected_prod_dirs:
                    test_dirs.add(rsib)

    excluded_files: set[Path] = set(whole_file_test) | set(effective_test_submods)
    for fpath in rs_files:
        rf = fpath.resolve(strict=True)
        if rf in prod_mounted_files:
            continue
        if any(td in rf.parents for td in test_dirs):
            excluded_files.add(rf)

    # Fail closed if any non-excluded production file mounts #[path = "..."] outside src/
    for fpath in rs_files:
        rf = fpath.resolve(strict=True)
        if rf in excluded_files:
            continue
        for pcand in prod_path_cands_by_file.get(rf, []):
            if pcand.is_symlink():
                _reject_symlink(pcand)
            if pcand.exists():
                rc = _ensure_within_repo(pcand, resolved_root)
                if not rc.is_relative_to(resolved_src_dir):
                    raise LayeringConfigError(
                        f"production #[path] in {fpath} points outside src/: {pcand} -> {rc}"
                    )

    # Validate top-level mapping coverage (fail-closed)
    mapped_top_stems = (
        set(config.module_to_layer.keys())
        | set(config.path_owners.keys())
        | set(config.test_only_modules)
    )
    unmapped_top_level = sorted(s for s in top_stems if s not in mapped_top_stems)

    # Validate EVERY [test_only].modules entry: must have >=1 matching .rs file under src/
    # AND EVERY matching .rs file under src/<mod>.rs or src/<mod>/**/*.rs must be excluded!
    files_by_top_stem: dict[str, list[Path]] = {}
    for fpath in rs_files:
        rel = fpath.relative_to(src_dir)
        top_stem = fpath.stem if len(rel.parts) == 1 else rel.parts[0]
        files_by_top_stem.setdefault(top_stem, []).append(fpath.resolve(strict=True))

    unproven_test_only: list[str] = []
    for mod_name in sorted(config.test_only_modules):
        matching_files = files_by_top_stem.get(mod_name, [])
        if not matching_files:
            unproven_test_only.append(mod_name)
            continue
        if not all(rf in excluded_files for rf in matching_files):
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
            # Already recorded in unmapped_top_level or unproven_test_only
            continue

        scanned_prod_files += 1
        from_rank = config.module_to_layer[from_mod]
        file_depth = _compute_file_mod_depth(rel, config)
        rel_repo = fpath.relative_to(resolved_root).as_posix()
        for to_mod, lineno in extract_crate_refs(
            prod_code_by_file[rf],
            known_modules,
            config.aliases,
            file_mod_depth=file_depth,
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
                    f"[test_only] module '{mod_name}' is stale or not proven "
                    "#[cfg(test)]-gated across all its .rs files in src/"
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
    """Atomically write deterministic sorted `layering-baseline.json`, refusing symlinks."""
    if baseline_path.is_symlink():
        raise LayeringConfigError(
            f"refusing to write baseline through symlink: {baseline_path}"
        )
    parent = baseline_path.parent
    if parent.is_symlink():
        raise LayeringConfigError(
            f"refusing to write baseline inside symlink directory: {parent}"
        )
    parent.mkdir(parents=True, exist_ok=True)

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
    encoded = (json.dumps(payload, indent=2, sort_keys=False) + "\n").encode("utf-8")

    tmp_name = f".{baseline_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path = parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd: int | None = None
    try:
        fd = os.open(tmp_path, flags, 0o644)
        view = memoryview(encoded)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        if baseline_path.is_symlink():
            raise LayeringConfigError(
                f"refusing to replace symlink baseline: {baseline_path}"
            )
        os.replace(tmp_path, baseline_path)
    except OSError as exc:
        raise LayeringConfigError(
            f"failed to atomically write baseline {baseline_path}: {exc}"
        ) from exc
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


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

        try:
            write_baseline(baseline_path, scan, config)
        except LayeringConfigError as exc:
            if args.json:
                print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
            else:
                print(f"layering-lint: ERROR: {exc}", file=sys.stderr)
            return EXIT_ERROR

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
        baseline = load_baseline(baseline_path, config)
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
