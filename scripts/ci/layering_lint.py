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
  regexes (only fixed-length literal matchers):
  - Strips `//` comments, nested `/* ... */` comments, normal/byte/C strings,
    raw strings `r#"..."#` / `br#"..."#` / `cr#"..."#`, and char literals while
    preserving lifetimes.
  - Lexer-based `#[path = ...]` and `#[cfg_attr(..., path = ...)]` parsing
    supporting both quoted and raw strings (`r"..."`, `r#"..."#`).
  - Local-lookahead `#[cfg(<test-only>)]` target classification with a fail-closed
    `comma_or_expr` default plus backward-memoized O(n) generic-parameter list
    detection (covering items, macros, labeled blocks, contextual keywords,
    HRTBs, generic params, fields, variants, params, match arms, array elements).
  - Header-scoped `#![cfg(test)]` with monotonic O(n) guard.
  - Prefix-carrying iterative `use`-tree walker for `crate::` and `super::`
    (including `:crate::`, `r#ident`, nested `{{...}}`, `use super::{super::...}`).
  - Inline-`mod` directory-stack walk for production reachability BFS plus a
    hard same-top-level-module boundary on `#[cfg(test)]` exclusions.
- Fail-closed on unmapped top-level source modules, dot-prefixed `.rs` files,
  unproven/stale `[test_only]` entries, any symlink under the source tree, ancestor or
  target symlinks on `--update-baseline`, empty source trees, duplicate-key /
  unknown-key / non-upward baseline JSON, or non-zero `target_upward_edges`.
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


SIBLING_PROG = "layering_lint"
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

CONFIG_VERSION = 1
BASELINE_VERSION = 1
REQUIRED_TARGET_UPWARD_EDGES = 0
MAX_CFG_NESTING_DEPTH = 64
MAX_USE_TREE_DEPTH = 64
MAX_ITEM_PREFIX_TOKENS = 64
MAX_CHAR_ESCAPE_LEN = 16

DEFAULT_CONFIG_REL = Path("scripts/ci/layering.toml")
DEFAULT_BASELINE_REL = Path("scripts/ci/layering-baseline.json")
SRC_DIR_NAME = "src"
CRATES_DIR_NAME = "crates"
EXT_CRATE_PREFIX = "ai_memory_"
WORKSPACE_HACK_CRATE = "ai-memory-workspace-hack"
WORKSPACE_HACK_IDENT = "ai_memory_workspace_hack"
MAX_LEADING_SCAN = 4096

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

# Fixed-length literal scanners only (zero `*`/`+` quantifiers -> zero backtracking).
LEX_STOP_RE = re.compile(
    r'/[/*]|#!?\[|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])'
)
MOD_SYNC_RE = re.compile(r"\b(?:r#)?mod\b|[{}]")
BLOCK_COMMENT_TOKEN_RE = re.compile(r"/\*|\*/")
STRING_ESCAPE_OR_END_RE = re.compile(r'[\\"]')
ATTR_BRACKET_STOP_RE = re.compile(
    r'/[/*]|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])|\[|\]'
)
ITEM_SKIP_STOP_RE = re.compile(
    r'/[/*]|"|\'|(?:\b(?:br|cr|r)[#"])|(?:\b[bc]["\'])|=>|->|[{}\(\)\[\];,<>]'
)
REF_SCAN_STOP_RE = re.compile(r"\bcrate\b|\bsuper\b|\bmod\b|[{}]")
REF_SCAN_CRATE_SUPER_RE = re.compile(r"\bcrate\b|\bsuper\b")
REF_SCAN_STOP_WITH_EXT_RE = re.compile(
    r"\bcrate\b|\bsuper\b|\bmod\b|\bai_memory_[A-Za-z][A-Za-z0-9_]*\b|[{}]"
)
REF_SCAN_CRATE_SUPER_EXT_RE = re.compile(
    r"\bcrate\b|\bsuper\b|\bai_memory_[A-Za-z][A-Za-z0-9_]*\b"
)
REF_SCAN_CRATE_EXT_RE = re.compile(
    r"\bcrate\b|\bai_memory_[A-Za-z][A-Za-z0-9_]*\b"
)
WORKSPACE_HACK_FORBIDDEN_REF_RE = re.compile(
    r"\bcrate\s*::|\bsuper\s*::|\bai_memory_[A-Za-z][A-Za-z0-9_]*\b"
)
LEADING_COLON_KEYWORDS = frozenset(
    {
        "as",
        "async",
        "box",
        "break",
        "const",
        "dyn",
        "else",
        "for",
        "gen",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "match",
        "move",
        "mut",
        "pub",
        "ref",
        "return",
        "unsafe",
        "use",
        "where",
        "while",
        "yield",
    }
)

TEST_ONLY_FEATURES = frozenset({"test-support", "test-with-models"})
COMMA_OR_EXPR_FOLLOWERS = frozenset({",", ":", "=>", "|", "}", ")", "]"})
GENERIC_OWNER_KEYWORDS = frozenset({"struct", "enum", "union", "trait", "type", "fn"})
MATCHING_CLOSE_DELIM = {"(": ")", "[": "]", "{": "}"}
ITEM_DISALLOWED_TYPE_NAMES = frozenset(
    {
        "as",
        "async",
        "await",
        "break",
        "const",
        "continue",
        "crate",
        "else",
        "enum",
        "extern",
        "false",
        "fn",
        "for",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "match",
        "mod",
        "move",
        "mut",
        "pub",
        "ref",
        "return",
        "self",
        "Self",
        "static",
        "struct",
        "super",
        "trait",
        "true",
        "type",
        "unsafe",
        "use",
        "where",
        "while",
    }
)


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
    crate_to_layer: dict[str, int]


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

    crate_to_layer: dict[str, int] = {}
    name_to_rank: dict[str, int] = {lname: lrank for lrank, lname in layer_names.items()}
    for rank, crate_group in layer_crate_groups.items():
        cg = crate_group.strip()
        if not cg:
            continue
        crate_ident = cg.replace("-", "_")
        if IDENT_RE.match(crate_ident):
            crate_to_layer[crate_ident] = rank

    crates_raw = raw.get("crates", {})
    if not isinstance(crates_raw, dict):
        raise LayeringConfigError("[crates] must be a table")
    for crate_name, layer_label in crates_raw.items():
        if not isinstance(crate_name, str):
            raise LayeringConfigError(f"invalid [crates] key {crate_name!r}")
        crate_ident = crate_name.strip().replace("-", "_")
        if not IDENT_RE.match(crate_ident):
            raise LayeringConfigError(f"invalid [crates] crate identifier {crate_name!r}")
        if not isinstance(layer_label, str) or layer_label not in name_to_rank:
            raise LayeringConfigError(
                f"[crates][{crate_name!r}] targets unknown layer {layer_label!r}"
            )
        target_rank = name_to_rank[layer_label]
        existing_rank = crate_to_layer.get(crate_ident)
        if existing_rank is not None and existing_rank != target_rank:
            raise LayeringConfigError(
                f"[crates][{crate_name!r}] conflicts with layer_group rank "
                f"({layer_names[existing_rank]} vs {layer_label})"
            )
        crate_to_layer[crate_ident] = target_rank

    return LayeringConfig(
        version=version,
        target_upward_edges=target_upward,
        layer_names=layer_names,
        layer_crate_groups=layer_crate_groups,
        module_to_layer=module_to_layer,
        aliases=aliases,
        path_owners=path_owners,
        test_only_modules=frozenset(test_only_set),
        crate_to_layer=crate_to_layer,
    )


def _resolve_node_layer(node: str, config: LayeringConfig) -> int | None:
    """Resolve a module identifier or `ai_memory_<crate>` identifier to its layer rank."""
    if node in config.module_to_layer:
        return config.module_to_layer[node]
    if node in config.crate_to_layer:
        return config.crate_to_layer[node]
    if node.startswith(EXT_CRATE_PREFIX):
        suffix = node[len(EXT_CRATE_PREFIX) :]
        resolved = config.aliases.get(suffix, suffix)
        if resolved in config.module_to_layer and resolved not in ("lib", "main"):
            return config.module_to_layer[resolved]
    return None


def _resolve_crate_layer(crate_dir: str, config: LayeringConfig) -> tuple[str, int] | None:
    """Map a workspace crate directory name under `crates/<crate_dir>` to `(crate_ident, rank)`."""
    crate_ident = crate_dir.replace("-", "_")
    if not IDENT_RE.match(crate_ident):
        return None
    if crate_ident in config.crate_to_layer:
        return crate_ident, config.crate_to_layer[crate_ident]
    if crate_ident.startswith(EXT_CRATE_PREFIX):
        suffix = crate_ident[len(EXT_CRATE_PREFIX) :]
        resolved = config.aliases.get(suffix, suffix)
        if resolved in config.module_to_layer and resolved not in ("lib", "main"):
            return crate_ident, config.module_to_layer[resolved]
    return None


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
        from_rank = _resolve_node_layer(from_mod, config)
        if from_rank is None:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} references unknown source module {from_mod!r}"
            )
        to_rank = _resolve_node_layer(to_mod, config)
        if to_rank is None:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} references unknown target module {to_mod!r}"
            )
        if to_rank <= from_rank:
            raise LayeringConfigError(
                f"baseline edge {pair_key!r} is not strictly upward "
                f"(L{from_rank} -> L{to_rank})"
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


def _parse_rust_string_literal(text: str, pos: int) -> tuple[str | None, int]:
    """Parse a Rust normal (`"..."`) or raw (`r"..."`, `r#"..."#`) string literal at `pos`.

    Returns `(decoded_string, end_pos)` or `(None, pos)` if not a valid string literal.
    """
    n = len(text)
    if pos >= n:
        return None, pos

    # Raw string: r"...", r#"..."#
    if text[pos] == "r":
        k = pos + 1
        hashes = 0
        while k < n and text[k] == "#":
            hashes += 1
            k += 1
        if k < n and text[k] == '"':
            closer = '"' + ("#" * hashes)
            end_idx = text.find(closer, k + 1)
            if end_idx == -1:
                return None, pos
            return text[k + 1 : end_idx], end_idx + len(closer)
        return None, pos

    # Standard quoted string: "..."
    if text[pos] == '"':
        chars: list[str] = []
        k = pos + 1
        while k < n:
            ch = text[k]
            if ch == '"':
                return "".join(chars), k + 1
            if ch == "\\":
                if k + 1 >= n:
                    return None, pos
                esc = text[k + 1]
                if esc == "n":
                    chars.append("\n")
                    k += 2
                elif esc == "r":
                    chars.append("\r")
                    k += 2
                elif esc == "t":
                    chars.append("\t")
                    k += 2
                elif esc == "0":
                    chars.append("\0")
                    k += 2
                elif esc in ('"', "'", "\\"):
                    chars.append(esc)
                    k += 2
                elif esc == "\n":
                    k += 2
                    while k < n and text[k] in (" ", "\t", "\r", "\n"):
                        k += 1
                elif esc == "x" and k + 3 < n:
                    try:
                        chars.append(chr(int(text[k + 2 : k + 4], 16)))
                    except ValueError:
                        return None, pos
                    k += 4
                elif esc == "u" and k + 2 < n and text[k + 2] == "{":
                    close_b = text.find("}", k + 3)
                    if close_b == -1 or close_b - (k + 3) > 6:
                        return None, pos
                    try:
                        chars.append(chr(int(text[k + 3 : close_b], 16)))
                    except ValueError:
                        return None, pos
                    k = close_b + 1
                else:
                    return None, pos
                continue
            chars.append(ch)
            k += 1
        return None, pos

    return None, pos


def _split_top_level_comma_args(inner: str) -> list[str]:
    """Split comma-separated arguments inside `(...)` respecting Rust literals & nesting."""
    args: list[str] = []
    n = len(inner)
    i = 0
    start = 0
    paren_d = 0
    bracket_d = 0
    brace_d = 0

    while i < n:
        ch = inner[i]
        if ch == "/" and i + 1 < n and inner[i + 1] == "/":
            i = _skip_line_comment(inner, i)
            continue
        if ch == "/" and i + 1 < n and inner[i + 1] == "*":
            i = _skip_block_comment(inner, i)
            continue
        if ch == '"':
            i = _skip_quoted_string(inner, i)
            continue
        if ch == "'":
            end_c = _match_char_literal(inner, i)
            i = end_c if end_c is not None else i + 1
            continue
        if ch in ("r", "b", "c") and (i == 0 or not _is_ident_char(inner[i - 1])):
            if ch in ("b", "c") and i + 1 < n and inner[i + 1] == '"':
                i = _skip_quoted_string(inner, i + 1)
                continue
            if ch == "b" and i + 1 < n and inner[i + 1] == "'":
                end_c = _match_char_literal(inner, i + 1)
                i = end_c if end_c is not None else i + 1
                continue
            raw_e = _skip_raw_string(inner, i)
            if raw_e is not None:
                i = raw_e
                continue

        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "{":
            brace_d += 1
        elif ch == "}":
            brace_d = max(0, brace_d - 1)
        elif ch == "," and paren_d == 0 and bracket_d == 0 and brace_d == 0:
            args.append(inner[start:i].strip())
            start = i + 1
        i += 1

    tail = inner[start:n].strip()
    if tail:
        args.append(tail)
    return args


def _parse_direct_path_attr(attr_body: str) -> tuple[bool, str | None]:
    """If `attr_body` is `path = <expr>`, return `(True, decoded_str_or_None)`.

    Returns `(False, None)` if `attr_body` is not a `path = ...` attribute.
    Returns `(True, None)` if `attr_body` is `path = <unparseable>` (caller fails closed).
    """
    n = len(attr_body)
    k = _skip_ws_and_comments(attr_body, 0)
    ident, after_ident = _read_rust_ident(attr_body, k)
    if ident != "path":
        return False, None
    k = _skip_ws_and_comments(attr_body, after_ident)
    if k >= n or attr_body[k] != "=":
        return False, None
    k = _skip_ws_and_comments(attr_body, k + 1)
    val, end_s = _parse_rust_string_literal(attr_body, k)
    if val is None:
        return True, None
    k = _skip_ws_and_comments(attr_body, end_s)
    if k != n:
        return True, None
    return True, val


def _extract_path_directives(
    attr_body: str,
    stack_is_test_only: bool,
) -> tuple[list[str], list[str], bool]:
    """Extract `(prod_paths, test_paths, has_unparseable_path)` from an attribute body.

    Handles both direct `#[path = ...]` (quoted or raw strings) and arbitrarily
    nested `#[cfg_attr(<cond>, ..., path = ...)]` (bounded by `MAX_CFG_NESTING_DEPTH`).
    """
    prod_paths: list[str] = []
    test_paths: list[str] = []
    unparseable = False

    # Iterative worklist: (attr_text, is_test_only_context, depth)
    work: list[tuple[str, bool, int]] = [(attr_body, stack_is_test_only, 0)]
    while work:
        cur, is_test_ctx, depth = work.pop()
        is_path, val = _parse_direct_path_attr(cur)
        if is_path:
            if val is None:
                unparseable = True
            elif is_test_ctx:
                test_paths.append(val)
            else:
                prod_paths.append(val)
            continue

        # Check for `cfg_attr(<cond>, <attr1>, ...)`
        stripped = cur.strip()
        if not stripped.startswith("cfg_attr"):
            continue
        rest = stripped[len("cfg_attr") :].lstrip()
        if not (rest.startswith("(") and rest.endswith(")")):
            continue
        if depth >= MAX_CFG_NESTING_DEPTH:
            unparseable = True
            continue
        args = _split_top_level_comma_args(rest[1:-1])
        if len(args) < 2:
            continue
        cond_expr = args[0]
        cond_test_only = is_cfg_test_only_attr(f"cfg({cond_expr})")
        nested_test_ctx = is_test_ctx or cond_test_only
        for inner_attr in args[1:]:
            work.append((inner_attr, nested_test_ctx, depth + 1))

    return prod_paths, test_paths, unparseable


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


def _skip_balanced_delim(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    """Skip from `open_pos` (at `open_ch`) to right after its matching `close_ch` in O(n) time."""
    n = len(text)
    if open_pos >= n or text[open_pos] != open_ch:
        return open_pos
    depth = 1
    k = open_pos + 1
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
        elif tok == open_ch:
            depth += 1
            k = m.end()
        elif tok == close_ch:
            depth -= 1
            k = m.end()
        else:
            k = m.end()
    return k


def _next_rust_tok(text: str, pos: int) -> tuple[str, str, bool, int, int]:
    """Read the next Rust token after skipping whitespace and comments.

    Returns `(kind, val, is_raw, tok_start, tok_end)` where `kind` is one of:
    `'eof'`, `'ident'`, `'lifetime'`, `'str'`, `'char'`, `'punct'`.
    For `'ident'`, `val` has any leading `r#` stripped and `is_raw` is True iff `r#` was present.
    """
    n = len(text)
    k = _skip_ws_and_comments(text, pos)
    if k >= n:
        return "eof", "", False, n, n

    ch = text[k]
    if k + 1 < n and text[k : k + 2] in ("::", "=>"):
        return "punct", text[k : k + 2], False, k, k + 2

    if ch == '"':
        end_s = _skip_quoted_string(text, k)
        return "str", text[k:end_s], False, k, end_s
    if ch in ("b", "c") and k + 1 < n and text[k + 1] == '"':
        end_s = _skip_quoted_string(text, k + 1)
        return "str", text[k:end_s], False, k, end_s
    if ch in ("r", "b", "c"):
        raw_end = _skip_raw_string(text, k)
        if raw_end is not None:
            return "str", text[k:raw_end], False, k, raw_end

    if ch == "b" and k + 1 < n and text[k + 1] == "'":
        end_c = _match_char_literal(text, k + 1)
        if end_c is not None:
            return "char", text[k:end_c], False, k, end_c
    if ch == "'":
        end_c = _match_char_literal(text, k)
        if end_c is not None:
            return "char", text[k:end_c], False, k, end_c
        lt_ident, after_lt = _read_rust_ident(text, k + 1)
        if lt_ident is not None:
            return "lifetime", lt_ident, False, k, after_lt
        return "punct", "'", False, k, k + 1

    ident, after_ident = _read_rust_ident(text, k)
    if ident is not None:
        return "ident", ident, text.startswith("r#", k), k, after_ident

    return "punct", ch, False, k, k + 1


def _path_leads_to_macro_bang(text: str, pos: int) -> bool:
    """Return True if `pos` (just after `::`) continues `ident(::ident)*!`."""
    cur = pos
    for _ in range(MAX_ITEM_PREFIX_TOKENS):
        k, _, _, _, e = _next_rust_tok(text, cur)
        if k != "ident":
            return False
        nk, nv, _, _, ne = _next_rust_tok(text, e)
        if nk == "punct" and nv == "!":
            return True
        if nk == "punct" and nv == "::":
            cur = ne
            continue
        return False
    return False


def _macro_delim_info(text: str, start: int) -> tuple[str | None, int]:
    """Return `(open_delim, delim_pos)` for a macro invocation starting at `start`."""
    first_k, first_v, first_raw, _, cur = _next_rust_tok(text, start)
    is_macro_rules = first_k == "ident" and not first_raw and first_v == "macro_rules"
    saw_bang = False
    for _ in range(MAX_ITEM_PREFIX_TOKENS):
        k, v, _, _, e = _next_rust_tok(text, cur)
        if k == "punct" and v == "!":
            cur = e
            saw_bang = True
            break
        if k == "eof":
            break
        cur = e
    if not saw_bang:
        return None, start
    if is_macro_rules:
        mk, _, _, _, me = _next_rust_tok(text, cur)
        if mk == "ident":
            cur = me
    dk, dv, _, ds, _ = _next_rust_tok(text, cur)
    if dk == "punct" and dv in ("{", "(", "["):
        return dv, ds
    return None, start


def _skip_outer_attrs(text: str, pos: int) -> int:
    """Skip whitespace, comments, and stacked outer `#[...]` attributes starting at `pos`."""
    n = len(text)
    k = pos
    while k < n:
        k = _skip_ws_and_comments(text, k)
        if k + 1 < n and text[k] == "#" and text[k + 1] == "[":
            _, k = _read_attr_bracket(text, k + 1)
            continue
        break
    return k


def _classify_cfg_target(text: str, start: int) -> str:
    """Classify a `#[cfg(<test-only>)]` target purely by local lookahead at `start`.

    Zero enclosing-container classification (`scope_stack`/`angle_d`) is used.
    Returns one of: `'semicolon'`, `'block'`, `'if_stmt'`, `'macro'`, or `'comma_or_expr'`.
    Default is fail-closed `'comma_or_expr'` (stops at depth-0 `,`, `;`, or enclosing `)`/`]`/`}`).
    """
    k1, v1, raw1, s1, e1 = _next_rust_tok(text, start)
    if k1 == "punct" and v1 == "{":
        return "block"
    if k1 == "lifetime":
        k2, v2, _, _, e2 = _next_rust_tok(text, e1)
        if k2 == "punct" and v2 == ":":
            k3, v3, raw3, _, _ = _next_rust_tok(text, e2)
            if (k3 == "punct" and v3 == "{") or (
                k3 == "ident" and not raw3 and v3 in ("loop", "while", "for")
            ):
                return "block"
        return "comma_or_expr"
    if k1 == "punct" and v1 == "::":
        return "macro" if _path_leads_to_macro_bang(text, e1) else "comma_or_expr"
    if k1 != "ident":
        return "comma_or_expr"

    # Rule A (before any visibility/keyword dispatch):
    # `<ident>` followed by `,`, single `:`, `=>`, `|`, `}`, `)`, `]` is never an item head.
    k2, v2, _, _, e2 = _next_rust_tok(text, e1)
    if k2 == "punct" and v2 in COMMA_OR_EXPR_FOLLOWERS:
        return "comma_or_expr"
    if k2 == "punct" and v2 == "!":
        return "macro"
    if k2 == "punct" and v2 == "::":
        return "macro" if _path_leads_to_macro_bang(text, e2) else "comma_or_expr"
    if raw1:
        return "comma_or_expr"

    # Rule B: explicit unambiguous Rust item / statement heads only.
    has_pub = False
    cur_k, cur_v, cur_raw, cur_s, cur_e = k1, v1, raw1, s1, e1
    if cur_v == "pub":
        has_pub = True
        nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
        if nk == "punct" and nv == "(":
            after_parens = _skip_balanced_delim(text, ns, "(", ")")
            nk, nv, nraw, ns, ne = _next_rust_tok(text, after_parens)
        if nk != "ident":
            return "comma_or_expr"
        pk, pv, _, _, _ = _next_rust_tok(text, ne)
        if pk == "punct" and pv in COMMA_OR_EXPR_FOLLOWERS:
            return "comma_or_expr"
        if nraw:
            return "comma_or_expr"
        cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne

    has_item_mod = has_pub
    saw_default = False
    saw_const = False
    saw_async = False
    saw_gen = False
    saw_unsafe = False
    saw_extern = False

    for _ in range(MAX_ITEM_PREFIX_TOKENS):
        if cur_k != "ident" or cur_raw:
            return "comma_or_expr"
        if (
            cur_v == "default"
            and not saw_default
            and not saw_const
            and not saw_async
            and not saw_gen
            and not saw_unsafe
            and not saw_extern
        ):
            nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
            if nk == "ident" and not nraw and nv in (
                "fn",
                "const",
                "type",
                "unsafe",
                "async",
                "gen",
                "extern",
                "impl",
            ):
                saw_default = True
                has_item_mod = True
                cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne
                continue
            return "comma_or_expr"
        if (
            cur_v == "const"
            and not saw_const
            and not saw_async
            and not saw_gen
            and not saw_unsafe
            and not saw_extern
        ):
            nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
            if nk == "punct" and nv == "{" and not has_item_mod:
                return "block"
            if nk == "ident" and not nraw and nv in ("fn", "unsafe", "extern", "async"):
                saw_const = True
                has_item_mod = True
                cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne
                continue
            if nk == "ident":
                return "semicolon"
            return "comma_or_expr"
        if (
            cur_v == "async"
            and not saw_async
            and not saw_gen
            and not saw_extern
        ):
            nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
            if not has_item_mod:
                if nk == "punct" and nv == "{":
                    return "block"
                if nk == "ident" and not nraw and nv == "move":
                    mk, mv, _, _, _ = _next_rust_tok(text, ne)
                    if mk == "punct" and mv == "{":
                        return "block"
            if nk == "ident" and not nraw and nv in ("fn", "gen", "unsafe", "extern"):
                saw_async = True
                has_item_mod = True
                cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne
                continue
            return "comma_or_expr"
        if cur_v == "gen" and not saw_gen and not saw_extern:
            nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
            if not has_pub and not saw_default and not saw_const and not saw_unsafe:
                if nk == "punct" and nv == "{":
                    return "block"
                if nk == "ident" and not nraw and nv == "move":
                    mk, mv, _, _, _ = _next_rust_tok(text, ne)
                    if mk == "punct" and mv == "{":
                        return "block"
            if nk == "ident" and not nraw and nv in ("fn", "unsafe", "extern"):
                saw_gen = True
                has_item_mod = True
                cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne
                continue
            return "comma_or_expr"
        if cur_v == "unsafe" and not saw_unsafe and not saw_extern:
            nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
            if nk == "punct" and nv == "{" and not has_item_mod:
                return "block"
            if nk == "ident" and not nraw and nv in ("fn", "trait", "impl", "extern", "async", "gen"):
                saw_unsafe = True
                has_item_mod = True
                cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne
                continue
            return "comma_or_expr"
        if cur_v == "extern" and not saw_extern:
            nk, nv, nraw, ns, ne = _next_rust_tok(text, cur_e)
            if (
                nk == "ident"
                and not nraw
                and nv == "crate"
                and not saw_default
                and not saw_const
                and not saw_async
                and not saw_gen
                and not saw_unsafe
            ):
                return "semicolon"
            if nk == "str":
                nk, nv, nraw, ns, ne = _next_rust_tok(text, ne)
            if (
                nk == "punct"
                and nv == "{"
                and not saw_default
                and not saw_const
                and not saw_async
                and not saw_gen
            ):
                return "block"
            if nk == "ident" and not nraw and nv == "fn":
                saw_extern = True
                has_item_mod = True
                cur_k, cur_v, cur_raw, cur_s, cur_e = nk, nv, nraw, ns, ne
                continue
            return "comma_or_expr"
        break

    if cur_k != "ident" or cur_raw:
        return "comma_or_expr"

    if cur_v == "fn":
        nk, _, _, _, _ = _next_rust_tok(text, cur_e)
        return "block" if nk == "ident" else "comma_or_expr"
    if cur_v in ("trait", "impl", "mod"):
        return "block"
    if cur_v in ("use", "type", "static"):
        return "semicolon"
    if cur_v == "let" and not has_item_mod:
        return "semicolon"
    if (
        cur_v in ("struct", "enum", "union")
        and not saw_default
        and not saw_const
        and not saw_async
        and not saw_gen
        and not saw_unsafe
        and not saw_extern
    ):
        nk, nv, nraw, _, ne = _next_rust_tok(text, cur_e)
        if nk == "ident" and (nraw or nv not in ITEM_DISALLOWED_TYPE_NAMES):
            fk, fv, fraw, _, _ = _next_rust_tok(text, ne)
            if (fk == "punct" and fv in ("{", "<", "(", ";")) or (
                fk == "ident" and not fraw and fv == "where"
            ):
                return "block"
        return "comma_or_expr"
    if not has_item_mod:
        if cur_v == "if":
            return "if_stmt"
        if cur_v == "try":
            nk, nv, _, _, _ = _next_rust_tok(text, cur_e)
            if nk == "punct" and nv == "{":
                return "block"
        if cur_v == "for":
            nk, nv, _, ns, ne = _next_rust_tok(text, cur_e)
            if nk == "punct" and nv == "<":
                mk, mv, _, _, _ = _next_rust_tok(text, ne)
                if mk == "lifetime" or (mk == "punct" and mv in (">", "#")):
                    return "comma_or_expr"
                after_angle = _skip_balanced_delim(text, ns, "<", ">")
                ak, av, _, _, _ = _next_rust_tok(text, after_angle)
                return "block" if (ak == "punct" and av == "::") else "comma_or_expr"
            return "block"
        if cur_v in ("loop", "while", "match"):
            return "block"

    # Rule C: fail-closed default for everything else (fields, variants, bindings, arms, elements).
    return "comma_or_expr"


def _in_generic_param_list(
    out: list[str],
    memo: dict[int, bool],
    delim_jumps: dict[tuple[int, int], tuple[Any, ...] | str] | None = None,
    angle_jumps: dict[tuple[int, int], tuple[int, int] | None] | None = None,
    last_nonws_char: str | None = None,
) -> bool:
    """Detect whether the current position at the end of `out` is inside a Rust generic
    parameter list (`< ... >`) in O(n)-amortized total time across the file.

    Combines an O(1) trailing non-whitespace pre-check (`last_nonws_char`), exact
    boundary-keyed `memo` (zero-depth chunk boundaries), and lazy delta-carrying
    delimiter/angle jump caches (`delim_jumps` storing 5-tuple matched jumps
    `(open_ci, open_pos, dp, db, dc)`, 6-tuple unmatched-opener jumps
    `(fail_ch, open_ci, open_pos, dp, db, dc)`, or `""` for BOF-dead closers; and
    `angle_jumps` storing `(open_ci, open_pos)` or `None` for dead `>`). Because `out` is
    append-only, every chunk, matched/imbalanced delimiter pair, and dead closer is
    traversed at most once across the file while remaining mathematically identical to an
    unmemoized backward scan.
    """
    end_idx = len(out)
    if delim_jumps is None:
        delim_jumps = {}
    if angle_jumps is None:
        angle_jumps = {}

    def step_left(ci: int, pos: int) -> tuple[int, int]:
        pos -= 1
        while ci >= 0 and pos < 0:
            ci -= 1
            if ci >= 0:
                pos = len(out[ci]) - 1
        return ci, pos

    def peek_left_char(ci: int, pos: int) -> str:
        nci, npos = step_left(ci, pos)
        if nci < 0:
            return ""
        return out[nci][npos]

    def read_word_left(ci: int, pos: int) -> tuple[str | None, bool, int, int]:
        while ci >= 0 and out[ci][pos].isspace():
            ci, pos = step_left(ci, pos)
        if ci < 0 or not _is_ident_char(out[ci][pos]):
            return None, False, ci, pos
        chars: list[str] = []
        while ci >= 0 and _is_ident_char(out[ci][pos]) and len(chars) < 256:
            chars.append(out[ci][pos])
            ci, pos = step_left(ci, pos)
        word = "".join(reversed(chars))
        is_raw = False
        if ci >= 0 and out[ci][pos] == "#":
            r_ci, r_pos = step_left(ci, pos)
            if r_ci >= 0 and out[r_ci][r_pos] == "r":
                before_r = peek_left_char(r_ci, r_pos)
                if not before_r or not _is_ident_char(before_r):
                    is_raw = True
                    ci, pos = step_left(r_ci, r_pos)
        return word, is_raw, ci, pos

    # True O(1) trailing non-whitespace pre-check (fallback scan only for direct callers).
    if last_nonws_char is not None:
        if last_nonws_char not in ("<", ","):
            return False
    else:
        chk_ci, chk_pos = step_left(end_idx, 0)
        while chk_ci >= 0 and out[chk_ci][chk_pos].isspace():
            chk_ci, chk_pos = step_left(chk_ci, chk_pos)
        if chk_ci < 0 or out[chk_ci][chk_pos] not in ("<", ","):
            return False

    if end_idx in memo:
        return memo[end_idx]

    visited_boundaries: list[int] = [end_idx]
    paren_d = 0
    bracket_d = 0
    brace_d = 0
    angle_d = 0
    delim_stack: list[tuple[str, tuple[int, int], tuple[int, int, int]]] = []
    angle_stack: list[tuple[tuple[int, int], int]] = []

    def finish(
        result: bool,
        dead_info: tuple[str, int, int] | None = None,
    ) -> bool:
        for b in visited_boundaries:
            memo[b] = result
        if not result:
            for angle_loc, _ in angle_stack:
                angle_jumps[angle_loc] = None
            if dead_info is not None:
                dead_ch, dead_ci, dead_pos = dead_info
                for _, d_loc, (p0, b0, c0) in delim_stack:
                    if dead_ch == "":
                        delim_jumps[d_loc] = ""
                    elif (
                        (dead_ch == "(" and p0 == 0)
                        or (dead_ch == "[" and b0 == 0)
                        or (dead_ch == "{" and c0 == 0)
                    ):
                        delim_jumps[d_loc] = (
                            dead_ch,
                            dead_ci,
                            dead_pos,
                            paren_d - p0,
                            bracket_d - b0,
                            brace_d - c0,
                        )
        return result

    def consume_open_delim(open_ch: str, open_ci: int, open_pos: int) -> bool:
        """Consume `open_ch` at `(open_ci, open_pos)`; return False iff it underflows depth 0."""
        nonlocal paren_d, bracket_d, brace_d
        if open_ch == "(":
            if paren_d > 0:
                paren_d -= 1
            else:
                return False
        elif open_ch == "[":
            if bracket_d > 0:
                bracket_d -= 1
            else:
                return False
        else:
            if brace_d > 0:
                brace_d -= 1
            else:
                return False
        expected_close = MATCHING_CLOSE_DELIM[open_ch]
        while delim_stack and (
            delim_stack[-1][2][0] > paren_d
            or delim_stack[-1][2][1] > bracket_d
            or delim_stack[-1][2][2] > brace_d
        ):
            delim_stack.pop()
        if delim_stack and delim_stack[-1][0] == expected_close:
            _, close_loc, (p0, b0, c0) = delim_stack.pop()
            delim_jumps[close_loc] = (
                open_ci,
                open_pos,
                paren_d - p0,
                bracket_d - b0,
                brace_d - c0,
            )
        return True

    ci, pos = step_left(end_idx, 0)
    while ci >= 0:
        ch = out[ci][pos]
        old_ci = ci
        if ch in (")", "]", "}"):
            loc = (ci, pos)
            jump = delim_jumps.get(loc)
            if jump == "":
                return finish(False, dead_info=("", -1, -1))
            if isinstance(jump, tuple):
                if len(jump) == 5:
                    tci, tpos, dp, db, dc = jump
                    ci, pos = tci, tpos
                    old_ci = ci
                    paren_d += dp
                    bracket_d += db
                    brace_d += dc
                else:
                    fail_ch, tci, tpos, dp, db, dc = jump
                    paren_d += dp
                    bracket_d += db
                    brace_d += dc
                    if (
                        (fail_ch == "(" and paren_d == 0)
                        or (fail_ch == "[" and bracket_d == 0)
                        or (fail_ch == "{" and brace_d == 0)
                    ):
                        return finish(False, dead_info=(fail_ch, tci, tpos))
                    ci, pos = tci, tpos
                    old_ci = ci
                    consume_open_delim(fail_ch, tci, tpos)
            else:
                delim_stack.append((ch, loc, (paren_d, bracket_d, brace_d)))
                if ch == ")":
                    paren_d += 1
                elif ch == "]":
                    bracket_d += 1
                else:
                    brace_d += 1
        elif ch in ("(", "[", "{"):
            if not consume_open_delim(ch, ci, pos):
                return finish(False, dead_info=(ch, ci, pos))
        elif paren_d == 0 and bracket_d == 0 and brace_d == 0:
            if ch == ";":
                return finish(False)
            if ch == ">":
                left = peek_left_char(ci, pos)
                if left == "-":
                    # `->` return arrow, not closing angle bracket
                    ci, pos = step_left(ci, pos)
                elif left == "=":
                    if angle_d == 0:
                        return finish(False)
                    ci, pos = step_left(ci, pos)
                else:
                    loc = (ci, pos)
                    if loc in angle_jumps:
                        jump = angle_jumps[loc]
                        if jump is None:
                            return finish(False)
                        ci, pos = jump
                        old_ci = ci
                    else:
                        angle_stack.append((loc, angle_d))
                        angle_d += 1
            elif ch == "<":
                if angle_d > 0:
                    angle_d -= 1
                    if angle_stack and angle_stack[-1][1] == angle_d:
                        close_loc, _ = angle_stack.pop()
                        angle_jumps[close_loc] = (ci, pos)
                    else:
                        angle_stack.clear()
                else:
                    nci, npos = step_left(ci, pos)
                    w1, raw1, nci, npos = read_word_left(nci, npos)
                    if w1 is None:
                        return finish(False)
                    if not raw1 and w1 in ("impl", "for"):
                        return finish(True)
                    w2, raw2, _, _ = read_word_left(nci, npos)
                    if w2 is not None and not raw2 and w2 in GENERIC_OWNER_KEYWORDS:
                        return finish(True)
                    return finish(False)
            elif ch == "=" and peek_left_char(ci, pos) == "<":
                # `<=` comparison operator inside expression, not opening angle bracket
                ci, pos = step_left(ci, pos)

        ci, pos = step_left(ci, pos)
        if ci < old_ci and paren_d == 0 and bracket_d == 0 and brace_d == 0 and angle_d == 0:
            for boundary in range(old_ci, max(ci, 0), -1):
                if boundary in memo:
                    return finish(memo[boundary])
                visited_boundaries.append(boundary)

    return finish(False, dead_info=("", -1, -1))


def _skip_rust_item(
    text: str,
    item_start: int,
    forced_kind: str | None = None,
) -> tuple[str, int]:
    """Skip one Rust item/field/variant/param/arm/generic-param starting at `item_start` in O(n) time.

    Returns `(comment_stripped_item_prefix, end_pos)`.
    """
    n = len(text)
    item_kind = forced_kind if forced_kind is not None else _classify_cfg_target(text, item_start)

    if item_kind == "macro":
        delim, delim_pos = _macro_delim_info(text, item_start)
        if delim is not None:
            close_ch = {"{": "}", "(": ")", "[": "]"}[delim]
            end_pos = _skip_balanced_delim(text, delim_pos, delim, close_ch)
            pk, pv, praw, _, pe = _next_rust_tok(text, end_pos)
            if forced_kind is None and (
                (pk == "punct" and pv in ("=>", "|"))
                or (pk == "ident" and not praw and pv == "if")
            ):
                item_kind = "comma_or_expr"
            else:
                if delim in ("(", "[") and pk == "punct" and pv in (";", ","):
                    return "", pe
                return "", end_pos
        else:
            item_kind = "comma_or_expr"

    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    angle_depth = 0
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

        if tok == "->":
            k = m.end()
            continue

        if tok == "<":
            if at_zero and item_kind == "generic_param":
                angle_depth += 1
            k = m.end()
            continue

        if tok == ">":
            if at_zero and item_kind == "generic_param":
                if angle_depth > 0:
                    angle_depth -= 1
                else:
                    return "".join(header_parts), ms
            k = m.end()
            continue

        if tok == "=>":
            if at_zero and item_kind == "comma_or_expr":
                rhs_start = _skip_outer_attrs(text, m.end())
                rhs_kind = _classify_cfg_target(text, rhs_start)
                if rhs_kind in ("if_stmt", "block"):
                    _, rhs_end = _skip_rust_item(text, rhs_start, forced_kind=rhs_kind)
                    k_after = _skip_ws_and_comments(text, rhs_end)
                    if k_after < n and text[k_after] == ",":
                        return "".join(header_parts), k_after + 1
                    return "".join(header_parts), rhs_end
                if rhs_kind == "macro":
                    m_delim, _ = _macro_delim_info(text, rhs_start)
                    if m_delim == "{":
                        _, rhs_end = _skip_rust_item(text, rhs_start, forced_kind="macro")
                        k_after = _skip_ws_and_comments(text, rhs_end)
                        if k_after < n and text[k_after] == ",":
                            return "".join(header_parts), k_after + 1
                        return "".join(header_parts), rhs_end
            k = m.end()
            continue

        if tok == "{":
            brace_depth += 1
            seen_brace = True
            k = m.end()
            continue

        if tok == "}":
            if brace_depth > 0:
                brace_depth -= 1
                k = m.end()
                if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                    if item_kind == "if_stmt" and seen_brace:
                        k_after = _skip_ws_and_comments(text, k)
                        if (
                            text.startswith("else", k_after)
                            and (k_after + 4 >= n or not _is_ident_char(text[k_after + 4]))
                        ):
                            k = k_after + 4
                            seen_brace = False
                            continue
                        return "".join(header_parts), k
                    if item_kind == "block" and seen_brace:
                        return "".join(header_parts), k
            else:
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
                return "".join(header_parts), ms
            continue

        if tok == ",":
            if at_zero and (
                item_kind == "comma_or_expr"
                or (item_kind == "generic_param" and angle_depth == 0)
            ):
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


def _peek_attached_mod_kind(text: str, pos: int) -> tuple[str | None, str | None]:
    """Peek after an attribute stack at `pos` to see if it attaches to `mod <ident> {` or `mod <ident>;`.

    Returns `('inline' | 'external' | None, ident_or_None)`.
    """
    n = len(text)
    k = _skip_ws_and_comments(text, pos)
    ident, after_ident = _read_rust_ident(text, k)
    if ident == "pub" and not text.startswith("r#", k):
        k = _skip_ws_and_comments(text, after_ident)
        if k < n and text[k] == "(":
            k = _skip_ws_and_comments(text, _skip_balanced_delim(text, k, "(", ")"))
        ident, after_ident = _read_rust_ident(text, k)
    if ident != "mod" or text.startswith("r#", k):
        return None, None
    k = _skip_ws_and_comments(text, after_ident)
    mod_name, after_name = _read_rust_ident(text, k)
    if mod_name is None:
        return None, None
    k = _skip_ws_and_comments(text, after_name)
    if k < n and text[k] == "{":
        return "inline", mod_name
    if k < n and text[k] == ";":
        return "external", mod_name
    return None, None


def strip_cfg_test_prod_code(
    raw_text: str,
    file_path: Path,
) -> tuple[str, bool, list[Path], list[Path], list[Path]]:
    """Single-pass O(n) Rust lexer + local-lookahead `#[cfg(<test-only>)]` stripper.

    Returns:
      `(prod_code_only, whole_file_is_test_only, test_only_submods, prod_explicit_path_submods, prod_external_mod_cands)`.
    Line numbers in `prod_code_only` match `raw_text` 1-to-1.
    """
    out: list[str] = []
    test_submods: list[Path] = []
    prod_path_submods: list[Path] = []
    prod_external_mod_cands: list[Path] = []
    n = len(raw_text)
    i = 0
    non_test_attr_guard = 0
    inner_attr_guard = 0
    in_inner_attr_until = 0

    file_base_dir = (
        file_path.parent
        if file_path.name in ("mod.rs", "lib.rs", "main.rs")
        else file_path.parent / file_path.stem
    )
    # Minimal brace depth + inline-mod directory stack (no container/angle classification).
    brace_depth = 0
    inline_mod_dirs: list[tuple[int, list[Path]]] = []
    pending_inline_mod_paths: tuple[str, list[str]] | None = None
    out_synced_idx = 0
    mod_state = 0
    pending_mod_name = ""
    seen_non_header_token = False
    last_nonws_char = ""
    generic_param_memo: dict[int, bool] = {}
    generic_delim_jumps: dict[tuple[int, int], tuple[Any, ...] | str] = {}
    generic_angle_jumps: dict[tuple[int, int], tuple[int, int] | None] = {}

    def emit(chunk: str) -> None:
        nonlocal last_nonws_char
        out.append(chunk)
        stripped = chunk.rstrip()
        if stripped:
            last_nonws_char = stripped[-1]

    def sync_mod_and_depth() -> None:
        nonlocal out_synced_idx, brace_depth, pending_inline_mod_paths
        nonlocal mod_state, pending_mod_name
        while out_synced_idx < len(out):
            chunk = out[out_synced_idx]
            out_synced_idx += 1
            cn = len(chunk)
            pos = 0
            while pos < cn:
                if mod_state == 1:
                    while pos < cn and chunk[pos].isspace():
                        pos += 1
                    if pos >= cn:
                        break
                    ident, after_ident = _read_rust_ident(chunk, pos)
                    if ident is not None:
                        pending_mod_name = ident
                        mod_state = 2
                        pos = after_ident
                        continue
                    mod_state = 0
                if mod_state == 2:
                    while pos < cn and chunk[pos].isspace():
                        pos += 1
                    if pos >= cn:
                        break
                    ch = chunk[pos]
                    if ch == "{":
                        brace_depth += 1
                        if (
                            pending_inline_mod_paths is not None
                            and pending_inline_mod_paths[0] == pending_mod_name
                        ):
                            base_dirs = (
                                inline_mod_dirs[-1][1]
                                if inline_mod_dirs
                                else [file_path.parent]
                            )
                            next_dirs = [
                                b / ep
                                for b in base_dirs
                                for ep in pending_inline_mod_paths[1]
                            ]
                            prod_path_submods.extend(next_dirs)
                            inline_mod_dirs.append((brace_depth, next_dirs))
                            pending_inline_mod_paths = None
                        else:
                            base_dirs = (
                                inline_mod_dirs[-1][1]
                                if inline_mod_dirs
                                else [file_base_dir]
                            )
                            inline_mod_dirs.append(
                                (brace_depth, [b / pending_mod_name for b in base_dirs])
                            )
                        mod_state = 0
                        pos += 1
                        continue
                    if ch == ";":
                        base_dirs = (
                            inline_mod_dirs[-1][1]
                            if inline_mod_dirs
                            else [file_base_dir]
                        )
                        for b in base_dirs:
                            prod_external_mod_cands.append(b / f"{pending_mod_name}.rs")
                            prod_external_mod_cands.append(
                                b / pending_mod_name / "mod.rs"
                            )
                        mod_state = 0
                        pos += 1
                        continue
                    mod_state = 0

                mm = MOD_SYNC_RE.search(chunk, pos)
                if mm is None:
                    break
                tok_m = mm.group(0)
                ms_m = mm.start()
                pos = mm.end()
                if tok_m == "{":
                    brace_depth += 1
                elif tok_m == "}":
                    if inline_mod_dirs and inline_mod_dirs[-1][0] == brace_depth:
                        inline_mod_dirs.pop()
                    if brace_depth > 0:
                        brace_depth -= 1
                elif tok_m == "mod" and (ms_m == 0 or chunk[ms_m - 1] != "#"):
                    mod_state = 1

    while i < n:
        m = LEX_STOP_RE.search(raw_text, i)
        if m is None:
            tail = raw_text[i:n]
            if tail.strip() and i >= in_inner_attr_until:
                seen_non_header_token = True
            emit(tail)
            break
        ms = m.start()
        if ms > i:
            chunk = raw_text[i:ms]
            if ms > in_inner_attr_until and raw_text[max(i, in_inner_attr_until) : ms].strip():
                seen_non_header_token = True
            emit(chunk)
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
                emit("'")
                i = m.end()
            continue

        if tok == "#![":
            if ms < inner_attr_guard:
                emit("#![")
                i = m.end()
                continue
            body, end_b = _read_attr_bracket(raw_text, ms + 2)
            inner_attr_guard = max(inner_attr_guard, end_b)
            if is_cfg_test_only_attr(body):
                sync_mod_and_depth()
                if brace_depth == 0 and not seen_non_header_token:
                    return "\n" * raw_text.count("\n"), True, [], [], []
                if brace_depth > 0:
                    block_close = _skip_remainder_of_brace_block(raw_text, end_b)
                    nl_count = raw_text.count("\n", ms, block_close)
                    out.append("\n" * nl_count if nl_count else " ")
                    i = block_close
                    continue
                emit("#![")
                i = m.end()
                continue
            sync_mod_and_depth()
            if brace_depth == 0 and not seen_non_header_token:
                in_inner_attr_until = max(in_inner_attr_until, end_b)
            emit("#![")
            i = m.end()
            continue

        if tok == "#[":
            seen_non_header_token = True
            if ms < non_test_attr_guard:
                emit("#[")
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

            stack_is_test = any(is_cfg_test_only_attr(a) for a in attrs)
            extracted_prod_paths: list[str] = []
            extracted_test_paths: list[str] = []
            for a in attrs:
                p_paths, t_paths, unparseable = _extract_path_directives(a, stack_is_test)
                if unparseable and not stack_is_test:
                    raise LayeringConfigError(
                        f"unparseable #[path] or #[cfg_attr(..., path = ...)] in {file_path}: {a!r}"
                    )
                extracted_prod_paths.extend(p_paths)
                extracted_test_paths.extend(t_paths)

            if stack_is_test:
                in_generic = _in_generic_param_list(
                    out,
                    generic_param_memo,
                    generic_delim_jumps,
                    generic_angle_jumps,
                    last_nonws_char=last_nonws_char,
                )
                item_header, item_end = _skip_rust_item(
                    raw_text,
                    k,
                    forced_kind="generic_param" if in_generic else None,
                )
                m_mod = EXT_MOD_RE.match(item_header.strip())
                if m_mod:
                    sync_mod_and_depth()
                    mod_name = m_mod.group(1)
                    if extracted_test_paths:
                        base_dirs = (
                            inline_mod_dirs[-1][1]
                            if inline_mod_dirs
                            else [file_path.parent]
                        )
                        for b in base_dirs:
                            for ep in extracted_test_paths:
                                test_submods.append(b / ep)
                    else:
                        base_dirs = (
                            inline_mod_dirs[-1][1]
                            if inline_mod_dirs
                            else [file_base_dir]
                        )
                        for b in base_dirs:
                            test_submods.append(b / f"{mod_name}.rs")
                            test_submods.append(b / mod_name / "mod.rs")
                nl_count = raw_text.count("\n", ms, item_end)
                out.append("\n" * nl_count if nl_count else " ")
                i = item_end
                continue

            if extracted_prod_paths or extracted_test_paths:
                sync_mod_and_depth()
                attached_kind, attached_mod_name = _peek_attached_mod_kind(raw_text, k)
                if (
                    attached_kind == "inline"
                    and attached_mod_name is not None
                    and extracted_prod_paths
                ):
                    pending_inline_mod_paths = (attached_mod_name, extracted_prod_paths)
                else:
                    base_dirs = (
                        inline_mod_dirs[-1][1]
                        if inline_mod_dirs
                        else [file_path.parent]
                    )
                    for b in base_dirs:
                        for ep in extracted_prod_paths:
                            prod_path_submods.append(b / ep)
                        for ep in extracted_test_paths:
                            test_submods.append(b / ep)

            non_test_attr_guard = k
            emit("#[")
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
                emit(tok)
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

        # Emit raw identifiers (`r#<ident>`) atomically so `r#match`/`r#mod`/`r#type`
        # are never split across chunks into `"r#"` + `"<ident>"`.
        if tok == "r#":
            _, ident_end = _read_rust_ident(raw_text, ms)
            if ident_end > m.end():
                emit(raw_text[ms:ident_end])
                i = ident_end
                continue

        emit(tok)
        i = m.end()

    if "mod" in raw_text:
        sync_mod_and_depth()

    return "".join(out), False, test_submods, prod_path_submods, prod_external_mod_cands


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


def _read_prev_word(text: str, end_pos: int) -> tuple[str | None, int]:
    """Read identifier ending at `end_pos` (inclusive), returning `(word, start_pos)`."""
    if end_pos < 0 or not _is_ident_char(text[end_pos]):
        return None, end_pos
    start = end_pos
    while start > 0 and _is_ident_char(text[start - 1]):
        start -= 1
    if start >= 2 and text[start - 2 : start] == "r#":
        return None, start - 2
    return text[start : end_pos + 1], start


def _scan_back_matching_delim(
    text: str,
    close_pos: int,
    open_ch: str,
    close_ch: str,
    stop_chars: frozenset[str] = frozenset(),
) -> int | None:
    """Scan backward from `text[close_pos] == close_ch` to its matching `open_ch` (bounded)."""
    depth = 1
    paren_depth = 0
    pos = close_pos - 1
    floor = max(0, close_pos - MAX_LEADING_SCAN)
    track_parens = open_ch == "<" and close_ch == ">"
    while pos >= floor:
        ch = text[pos]
        if ch in stop_chars and paren_depth == 0:
            return None
        if track_parens:
            if ch == ")":
                paren_depth += 1
                pos -= 1
                continue
            if ch == "(":
                if paren_depth == 0:
                    return None
                paren_depth -= 1
                pos -= 1
                continue
            if paren_depth > 0:
                pos -= 1
                continue
        if ch == close_ch:
            depth += 1
        elif ch == open_ch:
            depth -= 1
            if depth == 0:
                return pos
        pos -= 1
    return None


def _ext_crate_token_start(text: str, idx: int) -> int | None:
    """Return the token start (including optional `r#` raw-ident prefix) or None if invalid."""
    if idx >= 2 and text[idx - 2 : idx] == "r#":
        if idx > 2 and _is_ident_char(text[idx - 3]):
            return None
        return idx - 2
    if idx > 0 and (_is_ident_char(text[idx - 1]) or text[idx - 1] == "#"):
        return None
    return idx


def _is_valid_ext_crate_pos(text: str, idx: int) -> bool:
    """Return True if `text[idx:]` is at a valid root external-crate path/import position.

    Accepts bare `ai_memory_<crate>`, raw-identifier `r#ai_memory_<crate>`, and
    absolute leading `::[r#]ai_memory_<crate>` (after `use`, `let`, `pub`, `pub(...)`,
    `#[attr]`, lifetimes `'a`/`'static`, `for<'a>`/`impl<T>`, comparison/shift `>`/`>>`,
    range `..`, `->`, `=>`, or expression/type punctuation), while rejecting suffixed
    identifiers (`my_ai_memory_...`), field accesses (`x.ai_memory_...`), and non-leading
    path continuations (`foo::ai_memory_...`, `crate::ai_memory_...`, `Foo<T>::ai_memory_...`,
    `Vec<Option<T>>::ai_memory_...`, `foo()::ai_memory_...`).
    """
    start = _ext_crate_token_start(text, idx)
    if start is None:
        return False
    p = start - 1
    while p >= 0 and text[p].isspace():
        p -= 1
    if p < 0:
        return True
    if text[p] == ".":
        # Allow range operator `..ai_memory_...`; reject single-dot field access `x.ai_memory_...`.
        return p > 0 and text[p - 1] == "."
    if p >= 1 and text[p - 1 : p + 1] == "::":
        q = p - 2
        while q >= 0 and text[q].isspace():
            q -= 1
        if q < 0:
            return True
        ch = text[q]
        if ch == ">":
            if q >= 1 and text[q - 1] in ("-", "="):
                return True
            open_angle = _scan_back_matching_delim(
                text, q, "<", ">", stop_chars=frozenset({";", "{", "}"})
            )
            if open_angle is None:
                # Unmatched `>` / `>>` is a comparison or right-shift operator before leading `::`.
                return True
            k = open_angle - 1
            while k >= 0 and text[k].isspace():
                k -= 1
            word, _ = _read_prev_word(text, k)
            return word in ("for", "impl")
        if ch == ")":
            open_paren = _scan_back_matching_delim(text, q, "(", ")")
            if open_paren is None:
                return False
            k = open_paren - 1
            while k >= 0 and text[k].isspace():
                k -= 1
            word, _ = _read_prev_word(text, k)
            return word == "pub"
        if ch == ".":
            # Allow range operator `..::ai_memory_...`; reject single-dot `.::ai_memory_...`.
            return q > 0 and text[q - 1] == "."
        if _is_ident_char(ch):
            w_start = q
            while w_start > 0 and _is_ident_char(text[w_start - 1]):
                w_start -= 1
            if w_start > 0 and text[w_start - 1] == "'":
                return True
            if w_start >= 2 and text[w_start - 2 : w_start] == "r#":
                return False
            return text[w_start : q + 1] in LEADING_COLON_KEYWORDS
        return True
    return True


def _is_bare_ext_crate_import(text: str, idx: int, end_pos: int) -> bool:
    """Return True if `[r#]ai_memory_<crate>` at `idx..end_pos` (not followed by `::`)
    is a bare or aliased crate import (`use`/`pub use`/`use {...}`/`extern crate`)."""
    n = len(text)
    j = end_pos
    while j < n and text[j].isspace():
        j += 1
    if j >= n:
        return False
    ch_after = text[j]
    if ch_after in (";", ",", "}"):
        pass
    elif text.startswith("as", j) and (j + 2 >= n or not _is_ident_char(text[j + 2])):
        pass
    else:
        return False

    start = _ext_crate_token_start(text, idx)
    if start is None:
        return False
    p = start - 1
    while p >= 0 and text[p].isspace():
        p -= 1
    if p >= 1 and text[p - 1 : p + 1] == "::":
        p -= 2
        while p >= 0 and text[p].isspace():
            p -= 1
    if p < 0:
        return False

    word, w_start = _read_prev_word(text, p)
    if word == "use":
        return True
    if word == "crate":
        k = w_start - 1
        while k >= 0 and text[k].isspace():
            k -= 1
        prev_word, _ = _read_prev_word(text, k)
        return prev_word == "extern"

    if text[p] in ("{", ","):
        # Walk backward out of enclosing `use [::] { ... }` tree(s) without crossing `;`.
        depth = 0
        pos = p
        floor = max(0, p - MAX_LEADING_SCAN)
        while pos >= floor:
            c = text[pos]
            if c == ";":
                return False
            if c == "}":
                depth += 1
                pos -= 1
                continue
            if c == "{":
                if depth > 0:
                    depth -= 1
                    pos -= 1
                    continue
                k = pos - 1
                while k >= 0 and text[k].isspace():
                    k -= 1
                if k >= 1 and text[k - 1 : k + 1] == "::":
                    k -= 2
                    while k >= 0 and text[k].isspace():
                        k -= 1
                enc_word, _ = _read_prev_word(text, k)
                if enc_word == "use":
                    return True
                if k >= 0 and text[k] in ("{", ","):
                    pos = k
                    continue
                return False
            pos -= 1
    return False


def _resolve_ext_crate_fallback(
    crate_ident: str,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    known_crates: set[str] | frozenset[str] | None,
) -> str | None:
    """Resolve a crate-root fallback target for `ai_memory_<crate>`."""
    if known_crates is not None and crate_ident in known_crates:
        return crate_ident
    if crate_ident.startswith(EXT_CRATE_PREFIX):
        suffix = crate_ident[len(EXT_CRATE_PREFIX) :]
        resolved = aliases.get(suffix, suffix)
        if resolved in known_modules and resolved not in ("lib", "main"):
            return resolved
    return None


def _try_resolve_full_path(
    full_path: tuple[str, ...],
    lineno: int,
    eff_depth: int,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    results: list[tuple[str, int]],
    known_crates: set[str] | frozenset[str] | None = None,
    is_leaf: bool = True,
    node_layers: dict[str, int] | None = None,
) -> bool:
    """Evaluate a complete or prefix path tuple from `crate::`, `super::`, or `ai_memory_<crate>::`.

    Returns True if the path has already reached/resolved a module level (or
    permanently diverged away from crate root so child leaves inside `{...}`
    should not be re-counted); returns False if more path segments can still
    reach a module (`("crate",)`, `("super",)`, `("ai_memory_core",)`, etc.).
    """
    if not full_path:
        return False

    head = full_path[0]
    if head == "crate":
        if len(full_path) < 2:
            return False
        target = full_path[1]
        if target in ("self", "super", "crate"):
            return True
        resolved = aliases.get(target, target)
        if resolved in known_modules:
            results.append((resolved, lineno))
        return True

    if head == "super":
        hops = 0
        while hops < len(full_path) and full_path[hops] == "super":
            hops += 1
        if hops == len(full_path):
            # Still pure `super::...` chain; wait for next segment if hops <= eff_depth
            return hops > eff_depth
        # A non-`super` segment appeared after `hops` super hops
        if hops == eff_depth:
            target = full_path[hops]
            if target not in ("self", "super", "crate"):
                resolved = aliases.get(target, target)
                if resolved in known_modules:
                    results.append((resolved, lineno))
        return True

    if head.startswith(EXT_CRATE_PREFIX):
        fb = _resolve_ext_crate_fallback(head, known_modules, aliases, known_crates)
        if len(full_path) < 2:
            if is_leaf:
                if fb is not None:
                    results.append((fb, lineno))
                return True
            return False
        target = full_path[1]
        if target == "self":
            if fb is not None:
                results.append((fb, lineno))
            return True
        if target in ("super", "crate"):
            return True
        resolved = aliases.get(target, target)
        if resolved in known_modules and resolved not in ("lib", "main"):
            if fb is not None and node_layers is not None:
                fb_rank = node_layers.get(fb)
                res_rank = node_layers.get(resolved)
                if fb_rank is not None and res_rank is not None and res_rank < fb_rank:
                    results.append((fb, lineno))
                    return True
            results.append((resolved, lineno))
            return True
        if fb is not None:
            results.append((fb, lineno))
        return True

    return True


def _parse_path_or_use_tree(
    prod_code: str,
    j: int,
    initial_prefix: tuple[str, ...],
    kw_line: int,
    eff_depth: int,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    results: list[tuple[str, int]],
    advance_line: Any,
    known_crates: set[str] | frozenset[str] | None = None,
    node_layers: dict[str, int] | None = None,
) -> int:
    """Prefix-carrying iterative O(n) walker for `crate::`, `super::`, and `ai_memory_<crate>::` paths and `{ ... }` use-trees.

    Handles arbitrary nesting (bounded by `MAX_USE_TREE_DEPTH`):
    - `crate::r#mcp::Tool`, `crate::{{mcp::Tool, db::open}}`, `crate::{self as root, {mcp::Tool}}`
    - `super::mcp::Tool` (depth 1), `super::{super::mcp::Tool}` (depth 2),
      `super::super::{super::mcp::Tool}` (depth 3), `super::{local::X, super::mcp::Tool}`
    - `ai_memory_core::models::Memory`, `ai_memory_http::{handlers, mcp}`, `::ai_memory_store::*`
    """
    n = len(prod_code)

    def read_path_chain(pos: int) -> tuple[list[str], int, bool]:
        """Read `seg1 :: seg2 :: ...`, returning `(segments, next_pos, ended_with_colons)`."""
        segs: list[str] = []
        ended_colons = False
        cur = pos
        while cur < n:
            while cur < n and prod_code[cur].isspace():
                cur += 1
            ident, after_ident = _read_rust_ident(prod_code, cur)
            if ident is None:
                break
            segs.append(ident)
            cur = after_ident
            ended_colons = False
            while cur < n and prod_code[cur].isspace():
                cur += 1
            if cur + 1 < n and prod_code[cur] == ":" and prod_code[cur + 1] == ":":
                cur += 2
                ended_colons = True
                continue
            break
        return segs, cur, ended_colons

    # Read linear segments immediately after initial `crate::` / `super::` / `ai_memory_<crate>::`
    first_segs, j, ended_colons = read_path_chain(j)
    root_prefix = initial_prefix + tuple(first_segs)
    while j < n and prod_code[j].isspace():
        j += 1

    # Only enter `{ ... }` as a `use`-tree when preceded by `::` (i.e. `crate::{...}` or
    # `crate::foo::{...}`). A `{` directly after an identifier (`crate::foo::Bar { x: ... }`)
    # is a struct literal whose fields must be scanned normally!
    if j >= n or prod_code[j] != "{" or (first_segs and not ended_colons):
        if not first_segs and j < n and prod_code[j] == "*":
            _try_resolve_full_path(
                root_prefix,
                kw_line,
                eff_depth,
                known_modules,
                aliases,
                results,
                known_crates=known_crates,
                is_leaf=True,
                node_layers=node_layers,
            )
            return j + 1
        _try_resolve_full_path(
            root_prefix,
            kw_line,
            eff_depth,
            known_modules,
            aliases,
            results,
            known_crates=known_crates,
            is_leaf=bool(first_segs),
            node_layers=node_layers,
        )
        return j

    # Enter `{ ... }` use-tree with prefix stack (`None` sentinel = already resolved above)
    root_done = _try_resolve_full_path(
        root_prefix,
        kw_line,
        eff_depth,
        known_modules,
        aliases,
        results,
        known_crates=known_crates,
        is_leaf=False,
        node_layers=node_layers,
    )
    frame_stack: list[tuple[str, ...] | None] = [None if root_done else root_prefix]
    j += 1

    while j < n and frame_stack:
        while j < n and prod_code[j].isspace():
            j += 1
        if j >= n:
            break
        ch = prod_code[j]
        if ch == "}":
            frame_stack.pop()
            j += 1
            continue
        if ch == ",":
            j += 1
            continue

        active_prefix = frame_stack[-1]
        if ch == "{":
            # Fail-closed on excessive use-tree nesting (never silently drop refs)
            if len(frame_stack) >= MAX_USE_TREE_DEPTH:
                raise LayeringConfigError(
                    f"use-tree nesting depth exceeded maximum ({MAX_USE_TREE_DEPTH})"
                )
            frame_stack.append(active_prefix)
            j += 1
            continue

        if active_prefix is None:
            # Already resolved/diverged in an enclosing prefix — skip tokens until `,`/`}`/`{`
            if ch == "{":
                frame_stack.append(None)
                j += 1
            else:
                j += 1
            continue

        seg_line = advance_line(j)
        if ch == "*":
            if active_prefix and active_prefix[0].startswith(EXT_CRATE_PREFIX):
                _try_resolve_full_path(
                    active_prefix,
                    seg_line,
                    eff_depth,
                    known_modules,
                    aliases,
                    results,
                    known_crates=known_crates,
                    is_leaf=True,
                    node_layers=node_layers,
                )
            j += 1
            continue

        segs, j, ended_colons = read_path_chain(j)
        # Consume trailing `::*` glob attached to `segs` (e.g. `use ai_memory_store::{storage::*, self as st};`)
        # so `*` is not re-processed against `active_prefix` on the next loop iteration.
        if segs and ended_colons and j < n and prod_code[j] == "*":
            j += 1
        # Skip optional `as <alias>` suffix on a use leaf
        while j < n and prod_code[j].isspace():
            j += 1
        if (
            prod_code.startswith("as", j)
            and (j + 2 >= n or not _is_ident_char(prod_code[j + 2]))
        ):
            j += 2
            while j < n and prod_code[j].isspace():
                j += 1
            _, j = _read_rust_ident(prod_code, j)
            while j < n and prod_code[j].isspace():
                j += 1

        # Normalize trailing `self` (e.g. `use crate::mcp::self;` or `use crate::{self, ...};`)
        had_self = bool(segs and segs[-1] == "self")
        if had_self:
            segs = segs[:-1]

        combined = active_prefix + tuple(segs)
        if j < n and prod_code[j] == "{":
            if len(frame_stack) >= MAX_USE_TREE_DEPTH:
                raise LayeringConfigError(
                    f"use-tree nesting depth exceeded maximum ({MAX_USE_TREE_DEPTH})"
                )
            done = _try_resolve_full_path(
                combined,
                seg_line,
                eff_depth,
                known_modules,
                aliases,
                results,
                known_crates=known_crates,
                is_leaf=False,
                node_layers=node_layers,
            )
            frame_stack.append(None if done else combined)
            j += 1
            continue

        if segs or had_self:
            _try_resolve_full_path(
                combined,
                seg_line,
                eff_depth,
                known_modules,
                aliases,
                results,
                known_crates=known_crates,
                is_leaf=True,
                node_layers=node_layers,
            )
        elif j < n and prod_code[j] not in (",", "}"):
            # Defensive progress on unexpected punctuation inside `{ ... }`
            j += 1

    return j


def extract_crate_refs(
    prod_code: str,
    known_modules: set[str] | frozenset[str],
    aliases: dict[str, str],
    file_mod_depth: int = 1,
    known_crates: set[str] | frozenset[str] | None = None,
    node_layers: dict[str, int] | None = None,
) -> list[tuple[str, int]]:
    """Extract all production `(target_module, 1_based_line)` references via `crate::`, `super::`, or `ai_memory_<crate>::`."""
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
    has_ext_crate = EXT_CRATE_PREFIX in prod_code
    if not has_super and not has_ext_crate:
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
                i = _parse_path_or_use_tree(
                    prod_code,
                    j + 2,
                    ("crate",),
                    kw_line,
                    file_mod_depth,
                    known_modules,
                    aliases,
                    results,
                    advance_line,
                    known_crates=known_crates,
                )
                continue
            i = j
        return results

    if has_super:
        if "mod" in prod_code:
            scan_re = REF_SCAN_STOP_WITH_EXT_RE if has_ext_crate else REF_SCAN_STOP_RE
        else:
            scan_re = REF_SCAN_CRATE_SUPER_EXT_RE if has_ext_crate else REF_SCAN_CRATE_SUPER_RE
    else:
        scan_re = REF_SCAN_CRATE_EXT_RE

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

        if tok in ("crate", "super"):
            if _preceded_by_path_sep_or_raw_prefix(prod_code, ms):
                i = m.end()
                continue
            eff_depth = file_mod_depth + len(mod_brace_stack)
            if tok == "super" and eff_depth <= 0:
                i = m.end()
                continue
            kw_line = advance_line(ms)
            j = m.end()
            while j < n and prod_code[j].isspace():
                j += 1
            if j + 1 < n and prod_code[j] == ":" and prod_code[j + 1] == ":":
                i = _parse_path_or_use_tree(
                    prod_code,
                    j + 2,
                    (tok,),
                    kw_line,
                    eff_depth,
                    known_modules,
                    aliases,
                    results,
                    advance_line,
                    known_crates=known_crates,
                )
                continue
            i = j
            continue

        if tok.startswith(EXT_CRATE_PREFIX):
            if not _is_valid_ext_crate_pos(prod_code, ms):
                i = m.end()
                continue
            eff_depth = file_mod_depth + len(mod_brace_stack)
            kw_line = advance_line(ms)
            j = m.end()
            while j < n and prod_code[j].isspace():
                j += 1
            if j + 1 < n and prod_code[j] == ":" and prod_code[j + 1] == ":":
                i = _parse_path_or_use_tree(
                    prod_code,
                    j + 2,
                    (tok,),
                    kw_line,
                    eff_depth,
                    known_modules,
                    aliases,
                    results,
                    advance_line,
                    known_crates=known_crates,
                    node_layers=node_layers,
                )
                continue
            if _is_bare_ext_crate_import(prod_code, ms, m.end()):
                fb = _resolve_ext_crate_fallback(tok, known_modules, aliases, known_crates)
                if fb is not None:
                    results.append((fb, kw_line))
            i = j
            continue

        i = m.end()

    return results


def _ensure_within_repo(path: Path, repo_root: Path) -> Path:
    """Resolve `path` and fail closed if it escapes `repo_root` or is a broken symlink."""
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise LayeringConfigError(f"unresolvable or broken path under {SRC_DIR_NAME}: {path}: {exc}") from exc
    if not resolved.is_relative_to(repo_root):
        raise LayeringConfigError(
            f"symlink escape detected: {path} resolves outside repo root {repo_root} -> {resolved}"
        )
    return resolved


def _reject_symlink(path: Path) -> None:
    """Fail closed if `path` is a symlink (regardless of target)."""
    if path.is_symlink():
        raise LayeringConfigError(f"symlink under {SRC_DIR_NAME} is forbidden: {path}")


def _discover_source_roots(resolved_root: Path) -> list[tuple[str | None, Path]]:
    """Discover the root source tree and any workspace `crates/<crate>` source trees safely (fail-closed)."""
    roots: list[tuple[str | None, Path]] = []
    src_dir = resolved_root / SRC_DIR_NAME
    _reject_symlink(src_dir)
    if src_dir.exists():
        _ensure_within_repo(src_dir, resolved_root)
        if not src_dir.is_dir():
            raise LayeringConfigError(f"src directory not found: {src_dir}")
        roots.append((None, src_dir))

    crates_dir = resolved_root / CRATES_DIR_NAME
    _reject_symlink(crates_dir)
    if crates_dir.exists():
        _ensure_within_repo(crates_dir, resolved_root)
        if crates_dir.is_dir():
            for entry in sorted(crates_dir.iterdir(), key=lambda p: p.name):
                _reject_symlink(entry)
                _ensure_within_repo(entry, resolved_root)
                if not entry.is_dir():
                    continue
                crate_src = entry / SRC_DIR_NAME
                _reject_symlink(crate_src)
                if crate_src.exists():
                    _ensure_within_repo(crate_src, resolved_root)
                    if crate_src.is_dir():
                        roots.append((entry.name, crate_src))

    if not roots:
        raise LayeringConfigError(f"src directory not found: {src_dir}")

    return roots


def _walk_src_rs_files(src_dir: Path, repo_root: Path) -> tuple[list[Path], list[str]]:
    """Collect all `.rs` files under the source tree and all top-level module stems safely.

    Fail-closed on:
    - Any symlink (file or directory) anywhere under the source tree (in-repo or escaping).
    - Any dot-prefixed `.rs` file or directory containing `.rs` files.
    - Empty source tree.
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
    """Compute Rust module nesting depth of `rel` (relative to source root) relative to crate root."""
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


def _top_stem_of_src_path(resolved_path: Path, resolved_src_dir: Path) -> str | None:
    if not resolved_path.is_relative_to(resolved_src_dir):
        return None
    rel = resolved_path.relative_to(resolved_src_dir)
    if not rel.parts:
        return None
    return resolved_path.stem if len(rel.parts) == 1 else rel.parts[0]


def scan_repository(repo_root: Path, config: LayeringConfig) -> ScanResult:
    """Scan `repo_root/src` and any `repo_root/crates/<crate>/src` trees and compute production cross-module edges."""
    resolved_root = repo_root.resolve(strict=True)
    source_roots = _discover_source_roots(resolved_root)
    resolved_source_roots = [src_path.resolve(strict=True) for _, src_path in source_roots]

    known_modules = frozenset(config.module_to_layer.keys())
    known_crates = frozenset(config.crate_to_layer.keys())
    node_layers = {**config.module_to_layer, **config.crate_to_layer}
    mapped_top_stems = (
        set(config.module_to_layer.keys())
        | set(config.path_owners.keys())
        | set(config.test_only_modules)
    )

    downward = 0
    same_layer = 0
    upward = 0
    upward_counts: Counter[str] = Counter()
    upward_samples: dict[str, list[str]] = {}
    scanned_prod_files = 0
    excluded_total = 0
    unmapped_top_level_set: set[str] = set()
    files_by_top_stem: dict[str, list[Path]] = {}
    all_excluded_files: set[Path] = set()

    for crate_dir, cur_src_dir in source_roots:
        rs_files, top_stems = _walk_src_rs_files(cur_src_dir, resolved_root)
        resolved_src_dir = cur_src_dir.resolve(strict=True)

        is_workspace_hack = crate_dir == WORKSPACE_HACK_CRATE
        crate_info: tuple[str, int] | None = None
        if crate_dir is not None and not is_workspace_hack:
            crate_info = _resolve_crate_layer(crate_dir, config)
            if crate_info is None:
                unmapped_top_level_set.add(f"{CRATES_DIR_NAME}/{crate_dir}")

        prod_code_by_file: dict[Path, str] = {}
        whole_file_test: set[Path] = set()
        declared_test_submods: set[Path] = set()
        prod_mod_edges: dict[Path, list[Path]] = {}
        prod_path_cands_by_file: dict[Path, list[Path]] = {}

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
        if crate_dir is not None:
            for entry_name in ("lib.rs", "main.rs"):
                entry_path = resolved_src_dir / entry_name
                if entry_path.is_file():
                    prod_roots.add(entry_path.resolve(strict=True))
            bin_dir = resolved_src_dir / "bin"
            if bin_dir.is_dir():
                protected_prod_dirs.add(bin_dir.resolve(strict=True))
                for bin_entry in sorted(bin_dir.iterdir(), key=lambda p: p.name):
                    if bin_entry.is_file() and bin_entry.suffix == ".rs":
                        prod_roots.add(bin_entry.resolve(strict=True))
                    elif bin_entry.is_dir():
                        bin_main = bin_entry / "main.rs"
                        if bin_main.is_file():
                            protected_prod_dirs.add(bin_entry.resolve(strict=True))
                            prod_roots.add(bin_main.resolve(strict=True))

        for fpath in rs_files:
            resolved_f = fpath.resolve(strict=True)
            try:
                raw_text = fpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise LayeringConfigError(f"failed to read {fpath}: {exc}") from exc

            (
                prod_code,
                is_whole_test,
                test_cands,
                prod_path_cands,
                prod_ext_cands,
            ) = strip_cfg_test_prod_code(raw_text, fpath)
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

            for cand in prod_ext_cands:
                if cand.exists():
                    rc = _ensure_within_repo(cand, resolved_root)
                    edges.append(rc)
            prod_mod_edges[resolved_f] = edges

            # Hard structural same-top-level-module boundary for #[cfg(test)] exclusions:
            # even crate root lib.rs / main.rs may NEVER exclude a file inside another
            # mapped production module (only outside-src paths, same top-level module,
            # or explicitly declared [test_only] modules).
            decl_stem = _top_stem_of_src_path(resolved_f, resolved_src_dir)
            for cand in test_cands:
                if cand.exists():
                    rc = _ensure_within_repo(cand, resolved_root)
                    if not rc.is_relative_to(resolved_src_dir) and any(
                        rc.is_relative_to(other_root)
                        for other_root in resolved_source_roots
                        if other_root != resolved_src_dir
                    ):
                        continue
                    target_stem = _top_stem_of_src_path(rc, resolved_src_dir)
                    if (
                        target_stem is None
                        or target_stem == decl_stem
                        or target_stem in config.test_only_modules
                    ):
                        declared_test_submods.add(rc)

        # BFS from mapped production roots along non-test `mod` (including inline `mod ns { mod leaf; }`)
        # and non-test `#[path]` / `#[cfg_attr(..., path = ...)]` edges.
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
        prod_mounted_files |= prod_roots - whole_file_test

        effective_test_submods = declared_test_submods - prod_mounted_files

        test_dirs: set[Path] = set()
        for p in effective_test_submods:
            if p.name == "mod.rs":
                if p.parent not in protected_prod_dirs:
                    test_dirs.add(p.parent)
            else:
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

        # Fail closed if any non-excluded production file mounts #[path] or #[cfg_attr(..., path)]
        # targeting outside the source root.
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
                            f"production #[path] in {fpath} points outside {SRC_DIR_NAME}: {pcand} -> {rc}"
                        )

        excluded_total += len(excluded_files)
        all_excluded_files |= {rf for rf in excluded_files if rf.is_relative_to(resolved_src_dir)}

        if crate_dir is None:
            for s in top_stems:
                if s not in mapped_top_stems:
                    unmapped_top_level_set.add(s)
        else:
            for s in top_stems:
                if s.startswith(".") or not IDENT_RE.match(s):
                    unmapped_top_level_set.add(f"{CRATES_DIR_NAME}/{crate_dir}/{s}")

        for fpath in rs_files:
            rel = fpath.relative_to(cur_src_dir)
            top_stem = fpath.stem if len(rel.parts) == 1 else rel.parts[0]
            files_by_top_stem.setdefault(top_stem, []).append(fpath.resolve(strict=True))

        for fpath in rs_files:
            rf = fpath.resolve(strict=True)
            if rf in excluded_files:
                continue
            rel = fpath.relative_to(cur_src_dir)
            top_stem = fpath.stem if len(rel.parts) == 1 else rel.parts[0]

            if crate_dir is None:
                from_mod = config.path_owners.get(top_stem, top_stem)
                if from_mod not in config.module_to_layer:
                    continue
                from_rank = config.module_to_layer[from_mod]
            elif is_workspace_hack:
                from_mod = WORKSPACE_HACK_IDENT
                from_rank = -1
            else:
                if crate_info is None:
                    continue
                crate_ident, crate_rank = crate_info
                if len(rel.parts) == 1 and rel.stem in ("lib", "main"):
                    # Never treat workspace `crates/<crate>/src/lib.rs` (or `main.rs`) as L5 `"lib"`.
                    from_mod = crate_ident
                    from_rank = crate_rank
                else:
                    candidate = config.path_owners.get(top_stem, top_stem)
                    if (
                        candidate in config.module_to_layer
                        and candidate not in ("lib", "main")
                        and config.module_to_layer[candidate] == crate_rank
                    ):
                        from_mod = candidate
                        from_rank = crate_rank
                    else:
                        from_mod = crate_ident
                        from_rank = crate_rank

            scanned_prod_files += 1
            file_depth = _compute_file_mod_depth(rel, config)
            rel_repo = fpath.relative_to(resolved_root).as_posix()
            extracted_refs = extract_crate_refs(
                prod_code_by_file[rf],
                known_modules,
                config.aliases,
                file_mod_depth=file_depth,
                known_crates=known_crates,
                node_layers=node_layers,
            )
            if (
                is_workspace_hack
                and not extracted_refs
                and WORKSPACE_HACK_FORBIDDEN_REF_RE.search(prod_code_by_file[rf]) is not None
            ):
                raise LayeringConfigError(
                    f"workspace-hack crate {rel_repo} must not contain production "
                    "crate/super/ai_memory_* references"
                )
            for to_mod, lineno in extracted_refs:
                if to_mod == from_mod:
                    continue
                to_rank = _resolve_node_layer(to_mod, config)
                if to_rank is None:
                    continue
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

    unproven_test_only: list[str] = []
    for mod_name in sorted(config.test_only_modules):
        matching_files = files_by_top_stem.get(mod_name, [])
        if not matching_files:
            unproven_test_only.append(mod_name)
            continue
        if not all(rf in all_excluded_files for rf in matching_files):
            unproven_test_only.append(mod_name)

    return ScanResult(
        scanned_files=scanned_prod_files,
        excluded_test_files=excluded_total,
        mapped_module_count=len(config.module_to_layer),
        total_cross_module_refs=downward + same_layer + upward,
        downward_refs=downward,
        same_layer_refs=same_layer,
        upward_refs=upward,
        upward_edges=dict(sorted(upward_counts.items())),
        upward_samples=upward_samples,
        unmapped_top_level=sorted(unmapped_top_level_set),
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
                    f"top-level {SRC_DIR_NAME} module '{mod_name}' is not mapped in layering.toml "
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
                    f"#[cfg(test)]-gated across all its .rs files in {SRC_DIR_NAME}"
                ),
            }
        )

    for pair_key, current_count in sorted(scan.upward_edges.items()):
        from_mod, to_mod = pair_key.split("->")
        if from_mod == WORKSPACE_HACK_IDENT:
            from_layer = "workspace-hack"
        else:
            from_rank = _resolve_node_layer(from_mod, config)
            from_layer = config.layer_names[from_rank] if from_rank is not None else "unknown"
        to_rank = _resolve_node_layer(to_mod, config)
        to_layer = config.layer_names[to_rank] if to_rank is not None else "unknown"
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


def _verify_no_symlink_ancestors(baseline_path: Path, repo_root: Path | None) -> None:
    """Refuse writing if `baseline_path` contains `..` or traverses any symlink component."""
    if ".." in baseline_path.parts:
        raise LayeringConfigError(
            f"refusing baseline path containing '..' traversal: {baseline_path}"
        )

    raw_abs = baseline_path if baseline_path.is_absolute() else (Path.cwd() / baseline_path)
    if raw_abs.is_symlink():
        raise LayeringConfigError(
            f"refusing to write baseline through symlink: {baseline_path}"
        )

    if repo_root is not None:
        resolved_root = repo_root.resolve(strict=True)
        raw_root = repo_root if repo_root.is_absolute() else (Path.cwd() / repo_root)
        # Walk every raw component from repo_root down to baseline_path BEFORE any normalization
        for root_anchor in (resolved_root, raw_root):
            try:
                rel = raw_abs.relative_to(root_anchor)
            except ValueError:
                continue
            cur = root_anchor
            for part in rel.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise LayeringConfigError(
                        f"refusing to write baseline through symlinked path component: {cur}"
                    )
            resolved_parent = baseline_path.parent.resolve(strict=False)
            if not resolved_parent.is_relative_to(resolved_root):
                raise LayeringConfigError(
                    f"baseline parent {baseline_path.parent} resolves outside repo root "
                    f"{resolved_root} -> {resolved_parent}"
                )
            return

    # Explicit out-of-repo baseline path: reject direct or parent symlinks
    if raw_abs.parent.is_symlink():
        raise LayeringConfigError(
            f"refusing to write baseline inside symlink directory: {raw_abs.parent}"
        )


def write_baseline(
    baseline_path: Path,
    scan: ScanResult,
    config: LayeringConfig,
    repo_root: Path | None = None,
) -> None:
    """Atomically write deterministic sorted `layering-baseline.json`, refusing any symlink."""
    _verify_no_symlink_ancestors(baseline_path, repo_root)
    parent = baseline_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    _verify_no_symlink_ancestors(baseline_path, repo_root)
    verified_parent = parent.resolve(strict=True)
    verified_target = verified_parent / baseline_path.name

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
    tmp_path = verified_parent / tmp_name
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
        _verify_no_symlink_ancestors(baseline_path, repo_root)
        os.replace(tmp_path, verified_target)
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
                pass  # best-effort cleanup of temp baseline file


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
        help="Check current source tree against baseline (default mode).",
    )
    mode.add_argument(
        "--update-baseline",
        action="store_true",
        help="Write/ratchet scripts/ci/layering-baseline.json from current source tree.",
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
        help="Repository root containing crate source (defaults to repo containing this script).",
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
            wa.out(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            wa.err(f"layering-lint: ERROR: {exc}")
        return EXIT_ERROR

    if args.update_baseline:
        if scan.unmapped_top_level or scan.unproven_test_only:
            msgs = [f"unmapped module: {m}" for m in scan.unmapped_top_level] + [
                f"unproven test_only module: {m}" for m in scan.unproven_test_only
            ]
            if args.json:
                wa.out(
                    json.dumps(
                        {"status": "violation", "errors": msgs},
                        indent=2,
                    )
                )
            else:
                wa.err(
                    "layering-lint: FAIL: cannot update baseline with unmapped/unproven modules:"
                )
                for msg in msgs:
                    wa.err(f"  - {msg}")
            return EXIT_VIOLATION

        try:
            write_baseline(baseline_path, scan, config, repo_root=repo_root)
        except LayeringConfigError as exc:
            if args.json:
                wa.out(json.dumps({"status": "error", "error": str(exc)}, indent=2))
            else:
                wa.err(f"layering-lint: ERROR: {exc}")
            return EXIT_ERROR

        if args.json:
            wa.out(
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
            wa.out(
                f"layering-lint: UPDATED {baseline_path} "
                f"(current_total={scan.upward_refs}, upward_pairs={len(scan.upward_edges)}, "
                f"target_upward_edges={config.target_upward_edges})"
            )
        return EXIT_OK

    try:
        baseline = load_baseline(baseline_path, config)
    except LayeringConfigError as exc:
        if args.json:
            wa.out(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            wa.err(f"layering-lint: ERROR: {exc}")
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
        wa.out(json.dumps(report, indent=2))
    else:
        status_word = "OK" if not violations else "FAIL"
        wa.out(
            f"layering-lint: {status_word} "
            f"(baseline_total={baseline.total_upward_refs}, "
            f"current_total={scan.upward_refs}, "
            f"upward_pairs={len(scan.upward_edges)}, "
            f"mapped_modules={scan.mapped_module_count}, "
            f"target_upward_edges={baseline.target_upward_edges})"
        )
        if not violations and shrunk_refs > 0:
            wa.out(
                f"layering-lint: ratchet progress: -{shrunk_refs} upward ref(s) "
                f"({shrunk_pairs} shrunk pair(s), {removed_pairs} eliminated pair(s)); "
                "run --update-baseline to lock in the lower ceiling."
            )
        for v in violations:
            wa.err(f"  VIOLATION: {v['message']}")
            for sample in v.get("samples", []):
                wa.err(f"    at {sample}")

    return EXIT_OK if not violations else EXIT_VIOLATION


if __name__ == "__main__":
    raise SystemExit(main())
