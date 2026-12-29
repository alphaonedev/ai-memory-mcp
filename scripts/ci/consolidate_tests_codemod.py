#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Deterministic, idempotent AST/lexer codemod for #10749 Phase 2.2.

Consolidates top-level ``tests/*.rs`` integration test binaries into ~19
execution-class-first, domain-second binaries under ``tests/it_*/main.rs``
(keeping ``tests/issue_800_batman_mode.rs`` standalone and leaving
``tests/acceptance/acceptance_nhi_sqlite.rs`` untouched).

Execution classes (strictly separated — zero cross-class contamination):
  1. ``standalone``:       ``issue_800_batman_mode`` (required by batman-mode-acceptance.yml)
  2. ``timing_exclusive``: ``it_timing_exclusive`` (wall-clock ``threads-required = 'num-cpus'``
                           + sole non-PG serial-tagged binary so ``it_sqlite_*`` stays 100% pure)
  3. ``pg_residual``:      ``it_pg_residual`` (all 63 binaries from ``pg_isolate_serial_residual.txt``
                           — superset of all ``pg_isolate_cluster_audit.py`` hits)
  4. ``pg_pool``:          ``it_pg_pool_*`` (6 balanced poolable Postgres binaries)
  5. ``sqlite_parallel``:  ``it_sqlite_*`` (10 balanced pure-parallel SQLite/unit-integration binaries:
                           ZERO PG, ZERO ``#[serial]``, ZERO cluster-global, ZERO timing-exclusive)

Handles all 7 red-team traps from ``arch-challenger.md`` Mandate 2:
  - Trap 1: Promotes depth-0 ``#![cfg(...)]`` and ``#![allow(...)]`` inner attributes to
    outer attributes on ``mod <file>;`` in ``tests/<bin>/main.rs`` while preserving exact
    line numbers via comment placeholders; hoists single shared ``mod common;`` and leaf
    ``common/*.rs`` / shared helper dirs into ``main.rs`` (zero ``clippy::duplicate_mod``);
    rewrites all relative ``#[path = "..."]`` and ``include*!("...")`` paths accurately.
  - Trap 4: Emits ``scripts/ci/tests_consolidation_map.json`` (``old_bin -> {new_bin, mod_prefix, ...}``),
    remaps ``tests/<moved>.rs`` string literals inside moved tests and QC allowlists, and
    updates ``.config/nextest.toml``, ``coverage/nextest-cov.toml``,
    ``scripts/ci/pg_isolate_serial_residual.txt``, and ``Cargo.toml`` in lockstep.

Python 3.12+, standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any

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

SIBLING_PROG = "consolidate_tests_codemod"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("err", "out")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

try:
    _ptb = _load_sibling("partition_test_binaries.py", "partition_test_binaries")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "partition_test_binaries.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

try:
    _pica = _load_sibling("pg_isolate_cluster_audit.py", "pg_isolate_cluster_audit")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "pg_isolate_cluster_audit.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

# ---------------------------------------------------------------------------
# Module-level constants (UPPER_SNAKE per engineering-standards)
# ---------------------------------------------------------------------------
EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

SCHEMA_VERSION = 1

TESTS_DIR_REL = Path("tests")
MAP_FILE_REL = Path("scripts/ci/tests_consolidation_map.json")
RESIDUAL_FILE_REL = Path("scripts/ci/pg_isolate_serial_residual.txt")
NEXTEST_TOML_REL = Path(".config/nextest.toml")
NEXTEST_COV_TOML_REL = Path("coverage/nextest-cov.toml")
CARGO_TOML_REL = Path("Cargo.toml")

QC_ALLOWLIST_PATH_FILES: tuple[Path, ...] = (
    Path("scripts/qc-allowlists/src-path-literals-baseline.txt"),
    Path("scripts/qc-allowlists/test-env-mutation-unlocked-baseline.txt"),
    Path("scripts/qc-allowlists/shared-test-db-allow.txt"),
    Path("scripts/qc-allowlists/exec-secret-argv-allow.txt"),
    Path("tests/store_url_env_guard_8168_statics.tsv"),
)

# Rust static path-allowlist tables remapped and sorted in lockstep (#10749).
# Entries may name a file path or a root directory (e.g. Path("src")) scanned
# by symbol name so the codemod never embeds fragile hard-coded source-tree literals (#7260).
RUST_PATH_TABLE_SPECS: tuple[tuple[Path, str], ...] = (
    (Path("src"), "VERIFY_COLLECT_SITES_10116"),
    (Path("tests/common/census_macros_10287.rs"), "MACRO_ROWS"),
)


def _iter_rust_table_files(repo_root: Path, rel_target: Path, const_name: str) -> list[Path]:
    """Return every `.rs` file at or under ``repo_root / rel_target`` defining ``const <const_name>``."""
    target = repo_root / rel_target
    needle = f"const {const_name}"
    if target.is_file():
        return [target] if needle in target.read_text(encoding="utf-8") else []
    if target.is_dir():
        hits: list[Path] = []
        for rs_file in sorted(target.rglob("*.rs")):
            if rs_file.is_symlink() or not rs_file.is_file():
                continue
            if needle in rs_file.read_text(encoding="utf-8", errors="ignore"):
                hits.append(rs_file)
        return hits
    return []

# Standalone binaries kept at top-level tests/*.rs:
# - issue_800_batman_mode: pinned by batman-mode-acceptance.yml & GA cert refs
# - form_7_agent_external_wiring: pinned by batman-mode-acceptance.yml & check-test-env-lock.sh ($HOME isolation)
# - hf_cache_staged_3788: pinned by check-test-env-lock.sh ($HOME isolation)
# - mobile_runtime: cross-compiled standalone for iOS Simulator & Android emulator in mobile-runtime.yml
STANDALONE_BINARIES: frozenset[str] = frozenset({
    "issue_800_batman_mode",
    "form_7_agent_external_wiring",
    "hf_cache_staged_3788",
    "mobile_runtime",
})
TIMING_EXCLUSIVE_BINARIES: frozenset[str] = frozenset({
    "handlers_concurrent_http_no_block",
    "g_issue_238_sender_attestation",
})

# Binaries whose Cargo.toml [[test]] entry carried required-features instead of #![cfg(...)].
SYNTHETIC_FILE_CFGS: dict[str, tuple[str, ...]] = {
    "embed_skip_undecryptable_3344": ('feature = "sal"',),
}

# Submodules already exposed as `pub mod <name>;` by tests/common/mod.rs.
COMMON_UNCONDITIONAL_SUBMODS: frozenset[str] = frozenset({
    "child_stdin_report",
    "lane_db",
    "tls",
    "tls_receiver",
    "tls_serve",
    "tmp_retain",
})
COMMON_PG_SUBMODS: frozenset[str] = frozenset({
    "postgres_env",
    "pg_isolate",
    "pg_barrier",
    "pg_test_pool",
})
COMMON_ALL_SUBMODS: frozenset[str] = COMMON_UNCONDITIONAL_SUBMODS | COMMON_PG_SUBMODS

# Leaf helpers under tests/common/ that depend on `super::` items defined in their single
# owning test file and therefore must remain local to that test module rather than hoisted.
LOCAL_ONLY_COMMON_PREFIXES: tuple[str, ...] = (
    "common/census_",
)

# Submodules inside a single-owner test module that its sibling local helpers reference via `crate::<mod>`.
LOCAL_MOD_CRATE_REEXPORTS: dict[str, tuple[str, ...]] = {
    "process_start_census_10176": ("census_consts", "census_macros", "census_pins"),
}

# Cross-binary shared module directories that stay at tests/<dir>/ and are hoisted in main.rs.
SHARED_MOD_DIRS: frozenset[str] = frozenset({
    "a2a_standard_8444_common",
    "wake_hub_harness",
    "export_privacy_fixture",
})

# Cross-binary shared #[path = "..."] files outside tests/common/ that stay in place & hoist.
SHARED_EXTERNAL_PATHS: frozenset[str] = frozenset({
    "enforce_funnel_9341_common/route_table.rs",
    "support/wake_source_3578.rs",
})

# Single-owner subdir whose name does NOT match its owner's file stem.
EXTRA_OWNER_SUBDIRS: dict[str, str] = {
    "skill_promote_test": "skill_promote_visibility_3551",
}

# Subdirs that stay in tests/ even though a single test references them (non-Rust docs/etc).
KEEP_IN_PLACE_SUBDIRS: frozenset[str] = frozenset({
    "mobile",
    "unit",
    "acceptance",
    "common",
    "fixtures",
    "golden",
    "snapshots",
    "a2a_standard_8444_common",
    "wake_hub_harness",
    "export_privacy_fixture",
    "enforce_funnel_9341_common",
    "support",
})

# Ordered domain routing tables (checked top-to-bottom on lowercase file stem).
PG_POOL_DOMAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "it_pg_pool_federation",
        (
            "federation", "fed_", "boid", "swarm", "crdt", "sync_seq",
            "merge_", "peer", "push_", "pull_", "dlq", "catchup", "erasure",
            "nonce", "rewind", "cursor", "outbound", "fanout", "signal",
            "quarantine", "dequarantine", "tombstone", "apply_remote",
        ),
    ),
    (
        "it_pg_pool_kg_engine",
        (
            "age_", "kg_", "link", "entity", "curator", "reflect",
            "consolidate", "atom", "skill", "recursive", "lineage",
            "provenance", "claim", "confidence", "decorrelation",
            "soft_loser", "promote", "title_slot", "pillar4", "g2_", "g3_",
            "g4_", "g5_", "acyclicity", "bitemporal", "deep_recall",
            "auto_tag", "frontier", "load_family",
        ),
    ),
    (
        "it_pg_pool_governance",
        (
            "governance", "approval", "audit", "witness", "policy",
            "record_stop", "authz", "identity", "agent_", "key_", "keys_",
            "attest", "sign", "cert", "crypto", "encrypt", "transit",
            "escrow", "secret", "owner", "role", "scope", "visibility",
            "containment", "rollback", "undo", "reanchor", "posture",
            "deploy", "caller", "principal", "capability", "refusal",
            "corrupt", "bind_chain", "ns_standard", "namespace",
            "contaminated", "pending_", "reject_", "reowned", "unstamped",
            "covenant", "hidden_occupant", "recipient_gate", "append_only",
            "cid_", "forensic", "clientcert", "admin_", "anonymous_",
            "g10_", "g6_", "r40_", "b17_", "cross_tenant",
        ),
    ),
    (
        "it_pg_pool_protocol",
        (
            "http_", "serve_", "mcp_", "cli_", "doctor_", "a2a_", "wake_",
            "notify_", "inbox_", "subscribe", "subscription", "webhook",
            "lease_", "checkpoint", "routine_", "action", "monitoring",
            "wire_shape", "l07_", "k10_", "s79_", "fold_a2a", "session_",
            "write_receipt", "hook_", "cost_", "spawn_audit", "failure_injection",
            "get_memory", "g1_",
        ),
    ),
    (
        "it_pg_pool_parity",
        (
            "parity", "cov_", "cov3_", "sal_", "qual_", "unit_escape",
            "issue_", "pg_fix", "pg_parity", "store_parity", "recall_",
        ),
    ),
    # Catch-all core PG bucket
    ("it_pg_pool_core", ()),
)

SQLITE_DOMAINS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "it_sqlite_federation",
        (
            "federation", "fed_", "crdt", "sync_", "merge_", "peer",
            "push_", "pull_", "dlq", "catchup", "erasure", "outbound",
            "fanout", "lan_", "remote_", "replication", "egress", "proxy",
            "g_issue_", "relay", "inbox_pull", "quorum",
        ),
    ),
    (
        "it_sqlite_a2a_coord",
        (
            "a2a", "wake_", "signal", "action", "lease", "checkpoint",
            "routine", "notify", "inbox", "subscribe", "subscription",
            "webhook", "coordination", "coord_", "session", "hook",
            "trigger", "event", "dispatch",
        ),
    ),
    (
        "it_sqlite_mcp",
        (
            "mcp_", "capabilities", "capability_tool", "tool_", "tools_",
            "toon_", "stdio", "jsonrpc", "schema_drift", "registry",
            "bootstrap_tool",
        ),
    ),
    (
        "it_sqlite_kg_engine",
        (
            "kg_", "kg", "graph", "link", "entity", "atomis", "atom_",
            "curator", "reflect", "consolidate", "skill", "persona",
            "offload", "transcript", "lineage", "provenance", "claim",
            "confidence", "promote", "recipe", "recursive", "longmemeval",
            "ship_gate", "form_", "grand_slam", "bitemporal", "auto_tag",
            "title_slot", "decorrelation", "soft_loser", "boid", "swarm",
            "rewind", "quarantine", "containment",
        ),
    ),
    (
        "it_sqlite_auth_identity",
        (
            "identity", "agent_", "key_", "keys_", "attest", "sign",
            "cert", "crypto", "encrypt", "tls", "mtls", "authz", "owner",
            "role", "scope", "visibility", "principal", "caller",
            "capability", "secret", "refusal", "nonce", "escrow", "spoof",
            "trust", "admin_", "header", "bind_", "pubkey", "cid_",
            "equivocation", "subkey", "re_anchor", "reanchor", "hmac",
            "macaroon", "cross_tenant", "anonymous", "bearer", "token_auth",
            "authn", "keyless", "passphrase", "sqlcipher", "seal",
        ),
    ),
    (
        "it_sqlite_governance",
        (
            "governance", "rule", "approval", "audit", "witness", "policy",
            "record_stop", "batman", "posture", "deploy", "rollback",
            "undo", "forensic", "covenant", "failure_", "corrupt",
            "ns_standard", "namespace", "pending_", "reject_", "append_only",
            "contamination", "contaminated", "p1_8_", "proptest", "budget",
        ),
    ),
    (
        "it_sqlite_http_cli",
        (
            "http_", "handler", "serve", "cli", "doctor", "boot", "wrap",
            "export", "import", "migrate", "share_", "init_", "config",
            "env_", "log_", "operator_log", "health", "metric", "monitor",
            "daemon", "graceful", "shutdown", "pid", "port", "listener",
            "mobile", "backup", "restore", "archive", "recover", "watch",
            "install", "upgrade", "downgrade", "preflight", "exit_code",
            "stdin", "stdout", "stderr", "child_", "spawn", "process_",
            "screen", "fs_notify", "tmp_", "scratch",
        ),
    ),
    (
        "it_sqlite_ratchets",
        (
            "qual_", "ratchet", "guard", "census", "structural", "allowlist",
            "invariant", "contract", "drift", "check_", "feature_flag",
            "module_size", "source_", "pathpin", "doc_", "docs_", "spec_",
            "readme", "claude_md", "ga_", "release_", "bench", "conformance",
            "golden", "snapshot", "pin", "wiring", "surface", "api_ref",
            "ceiling", "funnel", "seam", "boundary", "no_insecure",
            "production_sources", "store_url", "embedding_dim_order",
            "repair_text",
        ),
    ),
    # Catch-all pure-parallel SQLite core bucket (keeps total binaries at 22: 9 it_sqlite_* + 6 it_pg_pool_* + 1 residual + 1 timing + 4 standalone + 1 acceptance)
    ("it_sqlite_core", ()),
)

IDENT_CH_RE = re.compile(r"[A-Za-z0-9_]")
MOD_DECL_RE = re.compile(
    r"(?P<vis>(?:pub(?:\([^)]*\))?\s+)?)mod\s+(?P<raw>r#)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*;"
)
PATH_ATTR_RE = re.compile(r'#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]')
INCLUDE_MACRO_RE = re.compile(r'\b(include(?:_str|_bytes)?!)\s*\(\s*"([^"]+)"\s*\)')
INNER_ATTR_START_RE = re.compile(r"#!\s*\[")
RUST_TEST_PATH_LIT_RE = re.compile(r'"(tests/[A-Za-z0-9_./-]+\.rs)"')
PROMOTED_COMMENT = "// consolidated: promoted inner attribute to parent module"


# ---------------------------------------------------------------------------
# Rust lexical masking (comments + string/char literals)
# ---------------------------------------------------------------------------
def mask_rust(src: str) -> tuple[str, str]:
    """Return ``(code, shape)`` views of ``src`` with identical length and newlines.

    ``code`` blanks comments and preserves string literals; ``shape`` also blanks
    string/char literal interiors so braces, attributes, and keywords inside
    literals are never treated as Rust syntax.
    """
    n = len(src)
    code, shape = list(src), list(src)

    def blank(view: list[str], a: int, b: int) -> None:
        for k in range(a, b):
            if view[k] != "\n":
                view[k] = " "

    i = 0
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(code, i, j)
            blank(shape, i, j)
            i = j
            continue
        if c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(code, i, j)
            blank(shape, i, j)
            i = j
            continue
        prev_ident = i > 0 and IDENT_CH_RE.match(src[i - 1]) is not None
        if c in "rbc" and not prev_ident:
            # Handle r#"..."#, br#"..."#, cr#"..."#
            if c == "r":
                j = i + 1
            elif nxt == "r":
                j = i + 2
            else:
                j = -1
            if j > 0:
                k = j
                while k < n and src[k] == "#":
                    k += 1
                if k < n and src[k] == '"':
                    close = '"' + "#" * (k - j)
                    end = src.find(close, k + 1)
                    end = n if end < 0 else end + len(close)
                    blank(shape, k + 1, max(k + 1, end - len(close)))
                    i = end
                    continue
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(shape, i + 1, min(j, n))
            i = j + 1
            continue
        if c == "'":
            if nxt == "\\":
                j = src.find("'", i + 2)
                j = n if j < 0 else j
                if src[i + 2 : i + 3] == "'":
                    j = src.find("'", i + 3)
                    j = n if j < 0 else j
                blank(shape, i + 1, j)
                i = j + 1
                continue
            if i + 2 < n and src[i + 2] == "'":
                blank(shape, i + 1, i + 2)
                i += 3
                continue
        i += 1
    return "".join(code), "".join(shape)


def brace_depths(shape: str) -> list[tuple[int, int]]:
    """Return sorted ``(pos, depth_after)`` for every ``{`` and ``}`` in ``shape``."""
    out: list[tuple[int, int]] = []
    depth = 0
    for idx, ch in enumerate(shape):
        if ch == "{":
            depth += 1
            out.append((idx, depth))
        elif ch == "}":
            depth = max(0, depth - 1)
            out.append((idx, depth))
    return out


def depth_at(braces: list[tuple[int, int]], pos: int) -> int:
    """Return enclosing brace depth immediately before ``pos``."""
    lo, hi = 0, len(braces)
    while lo < hi:
        mid = (lo + hi) // 2
        if braces[mid][0] < pos:
            lo = mid + 1
        else:
            hi = mid
    return braces[lo - 1][1] if lo > 0 else 0


def find_matching_bracket(shape: str, open_pos: int) -> int:
    """Find matching ``]`` for ``shape[open_pos] == '['``."""
    depth = 0
    for idx in range(open_pos, len(shape)):
        ch = shape[idx]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return idx
    raise ValueError(f"Unclosed bracket starting at offset {open_pos}")


def _comment_preserving_lines(text: str, marker: str = PROMOTED_COMMENT) -> str:
    """Replace ``text`` with single-line comments having the exact same newline count."""
    line_count = text.count("\n") + 1
    if line_count == 1:
        return marker
    return "\n".join([marker] + ["//"] * (line_count - 1))


# ---------------------------------------------------------------------------
# Classification: execution class FIRST, domain SECOND
# ---------------------------------------------------------------------------
def load_residual_set(repo_root: Path) -> set[str]:
    residual_path = repo_root / RESIDUAL_FILE_REL
    if not residual_path.is_file():
        return set()
    return {
        ln.split()[-1]
        for ln in residual_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }


def load_cov_pg_serial_set(repo_root: Path) -> set[str]:
    cov_path = repo_root / NEXTEST_COV_TOML_REL
    if not cov_path.is_file():
        return set()
    text = cov_path.read_text(encoding="utf-8")
    # Collect binary(...) filters belonging specifically to pg-serial blocks
    pg_bins: set[str] = set()
    for block in re.split(r"\[\[profile\.default\.overrides\]\]", text):
        if "test-group = 'pg-serial'" in block or 'test-group = "pg-serial"' in block:
            pg_bins.update(re.findall(r"binary\(([A-Za-z0-9_]+)\)", block))
    return pg_bins


def pick_domain_bin(stem: str, table: tuple[tuple[str, tuple[str, ...]], ...]) -> str:
    low = stem.lower()
    for bin_name, keywords in table:
        if not keywords:
            return bin_name
        for kw in keywords:
            if kw in low:
                return bin_name
    return table[-1][0]


def classify_all_tests(repo_root: Path) -> dict[str, dict[str, str]]:
    """Classify every top-level ``tests/*.rs`` strictly by execution class FIRST, domain SECOND.

    Returns ``{stem: {new_bin, mod_prefix, old_path, new_path, execution_class}}``.
    """
    tests_dir = repo_root / TESTS_DIR_REL
    top_rs = sorted(p for p in tests_dir.iterdir() if p.is_file() and p.suffix == ".rs")
    ptb = _ptb
    pica = _pica

    residual_set = load_residual_set(repo_root)
    cov_pg_serial = load_cov_pg_serial_set(repo_root)
    audit_bins = set(pica.audit_repo(repo_root).keys())

    exes = [ptb.Exe("test", p.stem, str(p), f"/virtual/{p.stem}") for p in top_rs]
    idx = ptb.SourceIndex(exes)
    exe_info: dict[str, tuple[str, list[str]]] = {}
    for exe in exes:
        ptb.classify(exe, idx)
        exe_info[exe.name] = (exe.cls, list(exe.reasons))

    result: dict[str, dict[str, str]] = {}
    for p in top_rs:
        stem = p.stem
        cls, reasons = exe_info[stem]
        has_pg = any(r.startswith("pg") for r in reasons)
        if stem in STANDALONE_BINARIES:
            exec_class = "standalone"
            new_bin = stem
            new_path = f"tests/{stem}.rs"
            mod_prefix = ""
        elif stem in TIMING_EXCLUSIVE_BINARIES:
            exec_class = "timing_exclusive"
            new_bin = "it_timing_exclusive"
            new_path = f"tests/{new_bin}/{stem}.rs"
            mod_prefix = stem
        elif stem in residual_set or stem in audit_bins:
            exec_class = "pg_residual"
            new_bin = "it_pg_residual"
            new_path = f"tests/{new_bin}/{stem}.rs"
            mod_prefix = stem
        elif has_pg or stem in cov_pg_serial or cls == "a":
            exec_class = "pg_pool"
            new_bin = pick_domain_bin(stem, PG_POOL_DOMAINS)
            new_path = f"tests/{new_bin}/{stem}.rs"
            mod_prefix = stem
        else:
            exec_class = "sqlite_parallel"
            new_bin = pick_domain_bin(stem, SQLITE_DOMAINS)
            new_path = f"tests/{new_bin}/{stem}.rs"
            mod_prefix = stem

        result[stem] = {
            "new_bin": new_bin,
            "mod_prefix": mod_prefix,
            "old_path": f"tests/{stem}.rs",
            "new_path": new_path,
            "execution_class": exec_class,
        }
    return result


# ---------------------------------------------------------------------------
# AST / lexer-level transformation of a single test file
# ---------------------------------------------------------------------------
def _simplify_cfg_union(cfg_sets: list[tuple[str, ...]]) -> str | None:
    """Compute a single outer ``#[cfg(...)]`` covering all user cfg tuples, or None if unconditional."""
    if not cfg_sets or any(len(c) == 0 for c in cfg_sets):
        return None
    normalized: list[str] = []
    for tup in cfg_sets:
        if len(tup) == 1:
            expr = tup[0]
        else:
            expr = f"all({', '.join(tup)})"
        if expr not in normalized:
            normalized.append(expr)
    if len(normalized) == 1:
        return normalized[0]
    return f"any({', '.join(normalized)})"


def _extract_cfg_inner(attr_text: str) -> str | None:
    """Given ``#![cfg(...)]`` return the inner predicate string, else None."""
    m = re.match(r"^#!\s*\[\s*cfg\s*\((.*)\)\s*\]$", attr_text.strip(), re.S)
    if not m:
        return None
    return re.sub(r"\s+", " ", m.group(1).strip())


def _is_allow_inner(attr_text: str) -> bool:
    return re.match(r"^#!\s*\[\s*allow\s*\(", attr_text.strip(), re.S) is not None


def _inner_to_outer(attr_text: str) -> str:
    """Convert ``#![foo(...)]`` -> ``#[foo(...)]`` preserving body."""
    return re.sub(r"^#!\s*\[", "#[", attr_text.strip(), count=1)


def transform_test_source(
    stem: str,
    src: str,
    target_bin: str,
    file_map: dict[str, dict[str, str]],
    moved_subdirs: dict[str, str],
    own_moved_subdirs: set[str],
    bin_uses_common: bool,
) -> tuple[str, dict[str, Any]]:
    """Transform a single top-level ``tests/<stem>.rs`` for inclusion in ``tests/<target_bin>/<stem>.rs``.

    Returns ``(new_src, metadata)`` where ``metadata`` records:
      - ``outer_attrs``: list of outer attributes (``#[cfg(...)]``, ``#[allow(...)]``) to place on ``mod <stem>;``
      - ``cfg_preds``: tuple of cfg predicate strings for this module (used for hoisted helper cfg unions)
      - ``uses_common``: bool
      - ``common_submods``: set of ``tests/common/mod.rs`` pub submod names used via ``#[path = "common/<h>.rs"]``
      - ``hoisted_helpers``: dict ``rel_from_tests -> set[alias]`` for hoisted leaf helpers & shared dirs
    """
    code, shape = mask_rust(src)
    braces = brace_depths(shape)

    replacements: list[tuple[int, int, str]] = []
    outer_attrs: list[str] = []
    cfg_preds: list[str] = list(SYNTHETIC_FILE_CFGS.get(stem, ()))
    for syn_cfg in SYNTHETIC_FILE_CFGS.get(stem, ()):
        outer_attrs.append(f"#[cfg({syn_cfg})]")

    uses_common = False
    common_submods: set[str] = set()
    hoisted_helpers: dict[str, set[str]] = {}

    # 1. Promote depth-0 `#![cfg(...)]` and `#![allow(...)]` inner attributes.
    for m in INNER_ATTR_START_RE.finditer(shape):
        if depth_at(braces, m.start()) != 0:
            continue
        open_bracket = shape.find("[", m.start())
        close_bracket = find_matching_bracket(shape, open_bracket)
        raw_attr = src[m.start() : close_bracket + 1]
        cfg_inner = _extract_cfg_inner(raw_attr)
        if cfg_inner is not None:
            if cfg_inner not in cfg_preds:
                cfg_preds.append(cfg_inner)
            promoted = _inner_to_outer(raw_attr)
            if promoted not in outer_attrs:
                outer_attrs.append(promoted)
            replacements.append((m.start(), close_bracket + 1, _comment_preserving_lines(raw_attr)))
        elif _is_allow_inner(raw_attr):
            promoted = _inner_to_outer(raw_attr)
            if promoted not in outer_attrs:
                outer_attrs.append(promoted)
            replacements.append((m.start(), close_bracket + 1, _comment_preserving_lines(raw_attr)))

    # 2. Rewrite depth-0 `mod <name>;` (with or without preceding `#[path = "..."]`).
    for m in MOD_DECL_RE.finditer(shape):
        if depth_at(braces, m.start()) != 0:
            continue
        mod_name = m.group("name")
        vis = m.group("vis") or ""

        # Look backwards from m.start() to the previous `;`, `{`, `}` (item boundary) for #[path = "..."]
        item_boundary = max(shape.rfind(ch, 0, m.start()) for ch in ";{}") + 1
        lead_code = code[item_boundary : m.start()]
        path_matches = list(PATH_ATTR_RE.finditer(lead_code))
        path_match = path_matches[-1] if path_matches else None

        if path_match is not None:
            raw_path = path_match.group(1)
            attr_abs_start = item_boundary + path_match.start()
            attr_abs_end = item_boundary + path_match.end()
            # Normalize leading ./
            norm_path = raw_path[2:] if raw_path.startswith("./") else raw_path

            # Case 2a: #[path = "common/mod.rs"] mod common;
            if norm_path == "common/mod.rs" and mod_name == "common":
                uses_common = True
                span_text = src[attr_abs_start : m.end()]
                between = src[attr_abs_end : m.start()]
                # Preserve any other attributes between #[path] and mod (e.g. #[allow(dead_code)])
                use_stmt = f"#[allow(unused_imports)]\n{vis}use crate::common;"
                new_text = _replace_preserving_lines(span_text, between, use_stmt)
                replacements.append((attr_abs_start, m.end(), new_text))
                continue

            # Case 2b: #[path = "common/<h>.rs"] mod <alias>;
            is_local_only_common = any(norm_path.startswith(pfx) for pfx in LOCAL_ONLY_COMMON_PREFIXES)
            if norm_path.startswith("common/") and norm_path.endswith(".rs") and not is_local_only_common:
                helper_stem = Path(norm_path).stem
                if helper_stem in COMMON_ALL_SUBMODS and bin_uses_common:
                    common_submods.add(helper_stem)
                    # PG common submods (`postgres_env`, `pg_barrier`, `pg_isolate`) are gated behind
                    # `#[cfg(feature = "sal-postgres")]` in `common/mod.rs`, so main.rs exposes them
                    # at crate root under both feature sets; import via `crate::<helper_stem>`.
                    root_prefix = "crate" if helper_stem in COMMON_PG_SUBMODS else "crate::common"
                    target_use = (
                        f"{root_prefix}::{helper_stem}"
                        if mod_name == helper_stem
                        else f"{root_prefix}::{helper_stem} as {mod_name}"
                    )
                else:
                    hoisted_helpers.setdefault(norm_path, set()).add(mod_name)
                    target_use = (
                        f"crate::{helper_stem}"
                        if mod_name == helper_stem
                        else f"crate::{helper_stem} as {mod_name}"
                    )
                span_text = src[attr_abs_start : m.end()]
                between = src[attr_abs_end : m.start()]
                use_stmt = f"#[allow(unused_imports)]\n{vis}use {target_use};"
                new_text = _replace_preserving_lines(span_text, between, use_stmt)
                replacements.append((attr_abs_start, m.end(), new_text))
                continue

            # Case 2c: Shared external #[path = "enforce_funnel_9341_common/route_table.rs"] etc.
            if norm_path in SHARED_EXTERNAL_PATHS:
                helper_stem = Path(norm_path).stem
                hoisted_helpers.setdefault(norm_path, set()).add(mod_name)
                target_use = (
                    f"crate::{helper_stem}"
                    if mod_name == helper_stem
                    else f"crate::{helper_stem} as {mod_name}"
                )
                span_text = src[attr_abs_start : m.end()]
                between = src[attr_abs_end : m.start()]
                use_stmt = f"#[allow(unused_imports)]\n{vis}use {target_use};"
                new_text = _replace_preserving_lines(span_text, between, use_stmt)
                replacements.append((attr_abs_start, m.end(), new_text))
                continue

            # Case 2d: Own moved subdir (e.g. `agent_id_refusal_9616/ratchet.rs` or `skill_promote_visibility_3551/mod.rs`)
            first_part = norm_path.split("/", 1)[0]
            if first_part in own_moved_subdirs:
                # Subdir moved alongside this file into tests/<target_bin>/<first_part>/ -> path unchanged!
                continue

            # Case 2e: Remaining local #[path = "..."] (e.g. mobile/*, ../benchmarks/*, ../src/*, common/census_*.rs)
            rewritten = f"../{norm_path}"
            lit_start = attr_abs_start + path_match.start(1) - path_match.start()
            lit_end = attr_abs_start + path_match.end(1) - path_match.start()
            replacements.append((lit_start, lit_end, rewritten))
            # If sibling local helpers reference this local mod via `crate::<mod_name>`, make it `pub(crate) mod`
            if mod_name in LOCAL_MOD_CRATE_REEXPORTS.get(stem, ()) and not vis.strip():
                replacements.append((m.start(), m.start() + 3, "pub(crate) mod"))
            continue

        # No #[path] attribute on this `mod <name>;`:
        if mod_name == "common":
            uses_common = True
            replacements.append((m.start(), m.end(), f"#[allow(unused_imports)]\n{vis}use crate::common;"))
            continue
        if mod_name in SHARED_MOD_DIRS:
            hoisted_helpers.setdefault(f"{mod_name}/mod.rs", set()).add(mod_name)
            replacements.append((m.start(), m.end(), f"#[allow(unused_imports)]\n{vis}use crate::{mod_name};"))
            continue

    # 3. Rewrite `include!`, `include_str!`, `include_bytes!` relative paths (at any brace depth, outside comments/strings).
    for m in INCLUDE_MACRO_RE.finditer(code):
        # Verify the macro call itself is in code (not inside another string literal — check shape has macro name!)
        if not shape[m.start() : m.start() + len(m.group(1))].strip():
            continue
        raw_inc = m.group(2)
        norm_inc = raw_inc[2:] if raw_inc.startswith("./") else raw_inc
        # Resolve relative to tests/
        resolved_from_tests = Path(os.path.normpath(f"tests/{norm_inc}")).as_posix()
        # Check if this targets a moved top-level test file!
        target_stem = None
        if "/" not in norm_inc and norm_inc.endswith(".rs"):
            cand = norm_inc[:-3]
            if cand in file_map and file_map[cand]["execution_class"] != "standalone":
                target_stem = cand
        if target_stem is not None:
            dest_bin = file_map[target_stem]["new_bin"]
            if dest_bin == target_bin:
                rewritten = f"{target_stem}.rs"
            else:
                rewritten = f"../{dest_bin}/{target_stem}.rs"
        elif resolved_from_tests in moved_subdirs:
            dest_rel = moved_subdirs[resolved_from_tests]
            rewritten = os.path.relpath(dest_rel, f"tests/{target_bin}").replace("\\", "/")
        else:
            # Target stayed at its original location relative to tests/ -> one level deeper!
            rewritten = f"../{norm_inc}"
        if rewritten != raw_inc:
            replacements.append((m.start(2), m.end(2), rewritten))

    # 4. Remap exact `"tests/<moved>.rs"` string literals in code (Trap 4: ratchets / allowlists / self-path checks).
    old_to_new_rel: dict[str, str] = {
        info["old_path"]: info["new_path"]
        for info in file_map.values()
        if info["old_path"] != info["new_path"]
    }
    old_to_new_rel.update(moved_subdirs)

    # Track spans already replaced so we never double-replace (e.g. inside #[path] or include!)
    occupied = sorted((a, b) for a, b, _ in replacements)

    def overlaps_occupied(a: int, b: int) -> bool:
        for oa, ob in occupied:
            if a < ob and b > oa:
                return True
        return False

    for m in RUST_TEST_PATH_LIT_RE.finditer(code):
        lit = m.group(1)
        new_lit = old_to_new_rel.get(lit)
        if new_lit is not None and not overlaps_occupied(m.start(1), m.end(1)):
            replacements.append((m.start(1), m.end(1), new_lit))

    # 5. Silence unused-import warning when a file wrote `use common::<submod>;` solely so
    # `crate::<submod>` resolved at old crate root (now re-exported at main.rs).
    if bin_uses_common:
        for m in re.finditer(
            r"(?m)^(?P<indent>[ \t]*)use\s+common::(?:tmp_retain|child_stdin_report|pg_barrier)\s*;",
            code,
        ):
            if depth_at(braces, m.start()) == 0 and not overlaps_occupied(m.start(), m.end()):
                replacements.append((m.start(), m.start(), f"{m.group('indent')}#[allow(unused_imports)]\n"))

    # 6. Disambiguate empty-array `Vec<usize>` PartialEq against `serde_json::Value`
    # when a pure-std test shares a crate with `serde_json`-importing siblings.
    if stem == "serve_spawn_boot_wait_4166":
        for m in re.finditer(
            r"assert_eq!\(\s*(?:spawns_without_knob|common_spawners_without_knob|waits_without_exit_check)\([^)]*\),\s*(\[\])\s*\);",
            code,
        ):
            if not overlaps_occupied(m.start(1), m.end(1)):
                replacements.append((m.start(1), m.end(1), "[0usize; 0]"))

    # Apply all non-overlapping replacements from back to front.
    replacements.sort(key=lambda r: (r[0], r[1]))
    # Validate strictly non-overlapping
    for idx in range(1, len(replacements)):
        if replacements[idx][0] < replacements[idx - 1][1]:
            raise RuntimeError(
                f"Overlapping codemod edits in {stem}.rs: {replacements[idx - 1]} vs {replacements[idx]}"
            )

    out = src
    for start, end, repl in reversed(replacements):
        out = out[:start] + repl + out[end:]

    meta = {
        "outer_attrs": outer_attrs,
        "cfg_preds": tuple(cfg_preds),
        "uses_common": uses_common,
        "common_submods": common_submods,
        "hoisted_helpers": hoisted_helpers,
    }
    return out, meta


def _replace_preserving_lines(span_text: str, between: str, replacement_stmt: str) -> str:
    """Replace a ``#[path = "..."] <between> mod <x>;`` span with ``replacement_stmt``
    while keeping any non-whitespace attributes in ``between`` and preserving exact line count."""
    target_newlines = span_text.count("\n")
    # Preserve any outer attributes (like #[allow(dead_code)] or #[cfg(...)]) that sat between #[path] and `mod`
    extra_lines = [ln for ln in between.splitlines() if ln.strip() and not ln.lstrip().startswith("//")]
    pieces = extra_lines + [replacement_stmt]
    out = "\n".join(pieces)
    cur_newlines = out.count("\n")
    if cur_newlines < target_newlines:
        out = "\n".join(["//"] * (target_newlines - cur_newlines)) + "\n" + out
    return out


def transform_moved_subdir_rs(
    src: str,
    file_map: dict[str, dict[str, str]],
    moved_subdirs: dict[str, str],
) -> str:
    """Update relative ``#[path = "../..."]``, ``include*!("../...")``, and moved path literals
    inside a ``.rs`` file that moved 1 directory deeper with its owning subdir."""
    code, shape = mask_rust(src)
    replacements: list[tuple[int, int, str]] = []

    for m in PATH_ATTR_RE.finditer(code):
        raw_path = m.group(1)
        if raw_path.startswith("../"):
            replacements.append((m.start(1), m.end(1), f"../{raw_path}"))

    for m in INCLUDE_MACRO_RE.finditer(code):
        if not shape[m.start() : m.start() + len(m.group(1))].strip():
            continue
        raw_inc = m.group(2)
        if raw_inc.startswith("../"):
            replacements.append((m.start(2), m.end(2), f"../{raw_inc}"))

    old_to_new_rel: dict[str, str] = {
        info["old_path"]: info["new_path"]
        for info in file_map.values()
        if info["old_path"] != info["new_path"]
    }
    old_to_new_rel.update(moved_subdirs)
    occupied = [(a, b) for a, b, _ in replacements]
    for m in RUST_TEST_PATH_LIT_RE.finditer(code):
        lit = m.group(1)
        new_lit = old_to_new_rel.get(lit)
        if new_lit is not None and not any(m.start(1) < ob and m.end(1) > oa for oa, ob in occupied):
            replacements.append((m.start(1), m.end(1), new_lit))

    replacements.sort(key=lambda r: (r[0], r[1]))
    out = src
    for start, end, repl in reversed(replacements):
        out = out[:start] + repl + out[end:]
    return out


# ---------------------------------------------------------------------------
# Generating `tests/<bin>/main.rs`
# ---------------------------------------------------------------------------
INNER_ALLOW_DEAD_CODE_RE = re.compile(r"#!\s*\[\s*allow\s*\([^)]*\bdead_code\b")


def _helper_allow_attr(tests_dir: Path | None, h_path: str) -> str:
    """Avoid clippy::duplicated_attributes when a hoisted helper already declares `#![allow(dead_code)]`."""
    if tests_dir is not None:
        target = tests_dir / h_path
        if target.is_file() and INNER_ALLOW_DEAD_CODE_RE.search(target.read_text(encoding="utf-8", errors="ignore")):
            return "#[allow(unused_imports)]"
    return "#[allow(dead_code, unused_imports)]"


def render_binary_main_rs(
    bin_name: str,
    exec_class: str,
    members: list[tuple[str, dict[str, Any]]],
    bin_uses_common: bool,
    tests_dir: Path | None = None,
) -> str:
    """Render deterministic ``tests/<bin_name>/main.rs``."""
    lines: list[str] = [
        "// Copyright 2026 AlphaOne LLC",
        "// SPDX-License-Identifier: Apache-2.0",
        "//",
        f"// Auto-generated by scripts/ci/consolidate_tests_codemod.py (#10749 Phase 2.2).",
        f"// Execution class: {exec_class} ({len(members)} consolidated test modules).",
        "",
    ]

    # Collect common submods and hoisted helpers across all members of this binary.
    used_common_submods: set[str] = set()
    # helper_rel_path -> (set of aliases, list of user cfg_preds tuples)
    hoisted_info: dict[str, tuple[set[str], list[tuple[str, ...]]]] = {}

    for _stem, meta in members:
        used_common_submods.update(meta["common_submods"])
        for h_path, aliases in meta["hoisted_helpers"].items():
            entry = hoisted_info.setdefault(h_path, (set(), []))
            entry[0].update(aliases)
            entry[1].append(meta["cfg_preds"])

    # If skill_promote_test is in this binary, its subdir `skill_promote_visibility_3551/http.rs`
    # references `crate::postgres_env`.
    member_stems = {stem for stem, _ in members}
    if "skill_promote_test" in member_stems and bin_uses_common:
        used_common_submods.add("postgres_env")

    if bin_uses_common:
        lines.extend([
            '#[path = "../common/mod.rs"]',
            _helper_allow_attr(tests_dir, "common/mod.rs"),
            "mod common;",
        ])
        for sub in sorted(used_common_submods):
            if sub == "postgres_env":
                lines.append('#[cfg(feature = "sal-postgres")]')
                lines.append("#[allow(unused_imports)]")
                lines.append(f"pub(crate) use common::{sub};")
                lines.append('#[cfg(not(feature = "sal-postgres"))]')
                lines.append(f'#[path = "../common/{sub}.rs"]')
                lines.append(_helper_allow_attr(tests_dir, f"common/{sub}.rs"))
                lines.append(f"mod {sub};")
            elif sub in COMMON_PG_SUBMODS:
                lines.append('#[cfg(feature = "sal-postgres")]')
                lines.append("#[allow(unused_imports)]")
                lines.append(f"pub(crate) use common::{sub};")
            else:
                lines.append("#[allow(unused_imports)]")
                lines.append(f"pub(crate) use common::{sub};")
        lines.append("")

    # Emit hoisted leaf helpers & shared directories (deterministic order)
    for h_path in sorted(hoisted_info):
        aliases, cfg_lists = hoisted_info[h_path]
        if h_path.endswith("/mod.rs"):
            canon_name = Path(h_path).parent.name
        else:
            canon_name = Path(h_path).stem
        cfg_expr = _simplify_cfg_union(cfg_lists)
        if cfg_expr is not None:
            lines.append(f"#[cfg({cfg_expr})]")
        lines.append(_helper_allow_attr(tests_dir, h_path))
        lines.append(f'#[path = "../{h_path}"]')
        lines.append(f"mod {canon_name};")
        for alias in sorted(aliases):
            if alias != canon_name:
                if cfg_expr is not None:
                    lines.append(f"#[cfg({cfg_expr})]")
                lines.append("#[allow(unused_imports)]")
                lines.append(f"pub(crate) use {canon_name} as {alias};")
        lines.append("")

    # Re-export any single-owner local submodules referenced via `crate::<mod>` by their sibling helpers.
    for owner_stem, reexports in sorted(LOCAL_MOD_CRATE_REEXPORTS.items()):
        if owner_stem in member_stems:
            joined = ", ".join(reexports)
            lines.append("#[allow(unused_imports)]")
            lines.append(f"pub(crate) use {owner_stem}::{{{joined}}};")
            lines.append("")

    # Emit each consolidated test module with its promoted outer attributes.
    for stem, meta in sorted(members, key=lambda x: x[0]):
        for attr in meta["outer_attrs"]:
            lines.append(attr)
        lines.append(f"mod {stem};")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Lockstep updates for nextest, coverage, residual, Cargo.toml, and QC allowlists
# ---------------------------------------------------------------------------
def render_nextest_toml(old_text: str) -> str:
    return old_text.replace(
        "filter = 'binary(handlers_concurrent_http_no_block)'",
        "filter = 'binary(it_timing_exclusive)'",
    )


def render_nextest_cov_toml(
    pg_pool_bins: list[str],
    file_map: dict[str, dict[str, str]],
) -> str:
    """Render consolidated ``coverage/nextest-cov.toml`` with PgTestPool + execution-class filters (#10749)."""
    integ_bin = file_map["integration"]["new_bin"]
    row_att_bin = file_map["row_attestations_10040"]["new_bin"]
    mig_bin = file_map.get("migrate_archive_9946", {}).get("new_bin", "it_pg_pool_core")
    pool_filter = " | ".join(f"binary({b})" for b in sorted(pg_pool_bins))
    lib_pg_filter = (
        "kind(lib) & (test(~store::postgres) | test(~store::update_atomicity_3152_tests) | "
        "test(~background::auto_tag_worker) | test(~cli::schema_init) | "
        "test(~curator::bench_6043_tests::bench_6043_postgres_default_threshold_shrinks_and_rolls_back) | "
        "test(~curator::compaction) | "
        "test(~daemon_runtime::cov_boot_degrade_arms_3521::curator_store_handle_connects_postgres_without_an_embedder) | "
        "test(~failure_hook_tests) | "
        "test(~mcp::store::transport::forward_key_daemon_9367_tests::postgres_daemon_keyed_forward_9367) | "
        "test(~test_support))"
    )
    return (
        "# Nextest configuration for self-hosted `coverage.yml` 2-shard sweeps (#10749 Phase 2.2/2.3/2.4).\n"
        "# Leaves `.config/nextest.toml` untouched (#7259 / #8346).\n"
        "#\n"
        "# Runs poolable Postgres-touching lib and consolidated `it_pg_pool_*` binaries across 6 parallel\n"
        "# pre-migrated PgTestPool slot databases (`pg-pool = { max-threads = 6 }` +\n"
        "# `pg-pool-slot` wrapper) while keeping cluster-global / DDL-mutating `it_pg_residual`\n"
        "# strictly serialized (`pg-serial = { max-threads = 1 }`).\n"
        "# When `AI_MEMORY_PG_POOL_PREFIX` is unset, `pg-pool-slot` is an instant pass-through.\n"
        "\n"
        'experimental = ["wrapper-scripts"]\n'
        "\n"
        "[profile.default]\n"
        "retries = 1\n"
        "fail-fast = false\n"
        'slow-timeout = { period = "120s", terminate-after = 4 }\n'
        'status-level = "fail"\n'
        'final-status-level = "flaky"\n'
        "test-threads = 10\n"
        "\n"
        "[test-groups]\n"
        "pg-pool = { max-threads = 6 }\n"
        "pg-serial = { max-threads = 1 }\n"
        "\n"
        "[scripts.wrapper.pg-pool-slot]\n"
        'command = { command-line = ["scripts/ci/pg_pool_slot_exec.py", "--reset"], relative-to = "workspace-root" }\n'
        "\n"
        "[scripts.wrapper.pg-serial-base]\n"
        'command = { command-line = ["scripts/ci/pg_pool_slot_exec.py", "--serial-base"], relative-to = "workspace-root" }\n'
        "\n"
        "[[profile.default.overrides]]\n"
        f"filter = '{lib_pg_filter}'\n"
        "test-group = 'pg-pool'\n"
        "\n"
        "[[profile.default.scripts]]\n"
        f"filter = '{lib_pg_filter}'\n"
        "run-wrapper = 'pg-pool-slot'\n"
        "\n"
        "[[profile.default.overrides]]\n"
        f"filter = 'binary(it_timing_exclusive) | "
        "(kind(lib) & test(=logging::url_run_tests::whitespace_free_url_runs_are_linear_8674)) | "
        f"(binary({integ_bin}) & test(=integration::http_list_memories_cap_raised_to_max_bulk_size)) | "
        f"(binary({row_att_bin}) & test(=row_attestations_10040::operational_tables_supersede_and_stay_in_budget_10040)) | "
        f"(binary({mig_bin}) & test(=migrate_archive_9946::migrate_copies_100k_archived_memories_within_bound_9946))'\n"
        "threads-required = 'num-cpus'\n"
        "\n"
        "# 100k-row PG nonce-claim bound test needs extra headroom under llvm-cov instrumentation.\n"
        "[[profile.default.overrides]]\n"
        "filter = 'binary(it_pg_residual) & test(=federation_nonce_claims_9192::store_cells::pg::hundred_thousand_claims_stay_bounded_pg_9192)'\n"
        'slow-timeout = { period = "300s", terminate-after = 4 }\n'
        "\n"
        "# Residual / DDL-mutating PG binary stays serialized on the shard base DB (never slot 0).\n"
        "[[profile.default.overrides]]\n"
        "filter = 'binary(it_pg_residual)'\n"
        "test-group = 'pg-serial'\n"
        "\n"
        "[[profile.default.scripts]]\n"
        "filter = 'binary(it_pg_residual)'\n"
        "run-wrapper = 'pg-serial-base'\n"
        "\n"
        "# Poolable PG binaries execute concurrently across 6 PgTestPool slots per shard.\n"
        "[[profile.default.overrides]]\n"
        f"filter = '{pool_filter}'\n"
        "test-group = 'pg-pool'\n"
        "\n"
        "[[profile.default.scripts]]\n"
        f"filter = '{pool_filter}'\n"
        "run-wrapper = 'pg-pool-slot'\n"
    )


def render_residual_file(residual_members: list[str]) -> str:
    """Render consolidated ``scripts/ci/pg_isolate_serial_residual.txt``."""
    lines = [
        "# Test binaries that stay serial on the shared database even with",
        "# AI_MEMORY_TEST_PG_ISOLATE=1 (#6383 / #6386 / #10749 Phase 2.2).",
        "# One binary name per line.",
        "# Cross-process state a per-binary database cannot isolate belongs here.",
        "# Ceilings only fall: remove a name when its binary no longer needs it.",
        "#",
        "# #9592 B(ii): tests/it_pg_residual/pg_record_stop_write_gate_ttl_3276.rs needs",
        "# the first write inside the 1000 ms re-check window, which PostgresStore::connect",
        "# seeds before the migration ladder; on a fresh clone the ladder uses it up.",
        "#",
        f"# Consolidated residual binary ({len(residual_members)} modules, including a2a_campaign_round1,",
        "# pg_record_stop_write_gate_ttl_3276, and every pg_isolate_cluster_audit.py hit):",
        "it_pg_residual",
        "",
    ]
    return "\n".join(lines)


def update_cargo_toml(cargo_text: str) -> str:
    """Remove the standalone ``[[test]]`` stanza for ``embed_skip_undecryptable_3344``
    (now consolidated with ``#[cfg(feature = "sal")] mod embed_skip_undecryptable_3344;``)."""
    pattern = re.compile(
        r"\n# #3344 — durable embed-skip DENIED/ALLOWED coverage\.[^\n]*\n"
        r"(?:#[^\n]*\n)*"
        r'\[\[test\]\]\nname = "embed_skip_undecryptable_3344"\n'
        r'required-features = \["sal"\]\n',
        re.M,
    )
    updated, count = pattern.subn("\n", cargo_text, count=1)
    if count == 0:
        # Already removed (idempotent) or alternate formatting
        fallback = re.compile(
            r'\n\[\[test\]\]\nname = "embed_skip_undecryptable_3344"\nrequired-features = \["sal"\]\n',
            re.M,
        )
        updated = fallback.sub("\n", cargo_text, count=1)
    return updated


def remap_allowlist_text(text: str, old_to_new: dict[str, str], sort_non_comment: bool = False) -> str:
    """Remap ``tests/<old>.rs`` path prefixes in a QC allowlist file."""
    if not old_to_new:
        return text
    # Build single-pass regex matching longest old paths first, bounded by whitespace, |, :, or EOL
    ordered = sorted(old_to_new, key=len, reverse=True)
    pat = re.compile(r"(?<![A-Za-z0-9_./-])(" + "|".join(re.escape(k) for k in ordered) + r")(?=$|[\s:|,])")

    out_lines: list[str] = []
    header_lines: list[str] = []
    body_lines: list[str] = []
    in_header = True
    for raw in text.splitlines():
        if raw.lstrip().startswith("#") or not raw.strip():
            if in_header and sort_non_comment:
                header_lines.append(raw)
            else:
                out_lines.append(raw)
            continue
        in_header = False
        replaced = pat.sub(lambda m: old_to_new[m.group(1)], raw)
        if sort_non_comment:
            body_lines.append(replaced)
        else:
            out_lines.append(replaced)

    if sort_non_comment:
        out_lines = header_lines + sorted(body_lines)
    return "\n".join(out_lines) + ("\n" if text.endswith("\n") else "")


def _find_const_slice_span(text: str, const_name: str) -> tuple[int, int] | None:
    """Return ``(body_start, body_end)`` indices inside ``const <const_name>: &[...] = &[ ... ];``."""
    m = re.search(rf"\bconst\s+{re.escape(const_name)}\b.*?=\s*&\[", text, re.S)
    if not m:
        return None
    body_start = m.end()
    _code, shape = mask_rust(text)
    depth = 1
    i = body_start
    n = len(shape)
    while i < n:
        ch = shape[i]
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return body_start, i
        i += 1
    return None


def remap_rust_const_table_paths(text: str, const_name: str, old_to_new: dict[str, str]) -> str:
    """Remap moved ``tests/*.rs`` string literals inside ``const <const_name> = &[...];`` and keep ``tests/`` rows sorted."""
    if not old_to_new:
        return text
    span = _find_const_slice_span(text, const_name)
    if span is None:
        return text
    body_start, body_end = span
    body = text[body_start:body_end]
    _bcode, bshape = mask_rust(body)

    # Parse body into chunks: each chunk is (leading_trivia_and_comments, tuple_text_with_trailing_comma, first_path_or_None).
    entries: list[tuple[str, str, str | None]] = []
    pos = 0
    n = len(body)
    path_lit_re = re.compile(r'"(tests/[^"]+)"')
    while pos < n:
        open_idx = bshape.find("(", pos)
        if open_idx == -1:
            break
        lead = body[pos:open_idx]
        depth = 0
        j = open_idx
        while j < n:
            ch = bshape[j]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        # Consume optional comma right after ')'
        if j < n and bshape[j] == ",":
            j += 1
        raw_tuple = body[open_idx:j]
        pm = path_lit_re.search(raw_tuple)
        first_path: str | None = None
        if pm:
            old_p = pm.group(1)
            new_p = old_to_new.get(old_p, old_p)
            if new_p != old_p:
                raw_tuple = raw_tuple[: pm.start(1)] + new_p + raw_tuple[pm.end(1) :]
            first_path = new_p
        entries.append((lead, raw_tuple, first_path))
        pos = j
    tail = body[pos:]

    # Re-sort contiguous runs of `tests/` entries lexicographically by (path, tuple_text) while preserving non-tests entries.
    rebuilt_parts: list[str] = []
    idx = 0
    while idx < len(entries):
        if entries[idx][2] is None:
            rebuilt_parts.append(entries[idx][0] + entries[idx][1])
            idx += 1
            continue
        run_start = idx
        while idx < len(entries) and entries[idx][2] is not None:
            idx += 1
        run = entries[run_start:idx]
        # Preserve each slot's leading whitespace/newline when sorting pure rows without interleaved comments.
        if all("//" not in e[0] and "/*" not in e[0] for e in run):
            leads = [e[0] for e in run]
            sorted_tuples = sorted(run, key=lambda e: (e[2] or "", e[1]))
            for lead, (_old_lead, tup, _p) in zip(leads, sorted_tuples):
                rebuilt_parts.append(lead + tup)
        else:
            for lead, tup, _p in sorted(run, key=lambda e: (e[2] or "", e[1])):
                rebuilt_parts.append(lead + tup)
    rebuilt_parts.append(tail)
    return text[:body_start] + "".join(rebuilt_parts) + text[body_end:]


# ---------------------------------------------------------------------------
# Idempotent plan / apply / check orchestration
# ---------------------------------------------------------------------------
def build_consolidation_plan(repo_root: Path) -> dict[str, Any]:
    """Compute the complete consolidation plan (idempotent on already-consolidated repos)."""
    tests_dir = repo_root / TESTS_DIR_REL
    map_path = repo_root / MAP_FILE_REL

    top_rs = sorted(p for p in tests_dir.iterdir() if p.is_file() and p.suffix == ".rs")
    unconsolidated = [p for p in top_rs if p.stem not in STANDALONE_BINARIES]

    if not unconsolidated and map_path.is_file():
        existing_map = json.loads(map_path.read_text(encoding="utf-8"))
        return {
            "already_consolidated": True,
            "map": existing_map,
        }

    file_map = classify_all_tests(repo_root)

    # Identify single-owner subdirs that move alongside their owning test file.
    # Rule: tests/<d>/ moves into tests/<bin>/<d>/ if <d> is not in KEEP_IN_PLACE_SUBDIRS
    # and either <d> is a top-level test stem OR <d> is mapped in EXTRA_OWNER_SUBDIRS.
    owner_to_subdirs: dict[str, set[str]] = {}
    moved_subdirs: dict[str, str] = {}
    for entry in sorted(tests_dir.iterdir()):
        if not entry.is_dir() or entry.name in KEEP_IN_PLACE_SUBDIRS or entry.name.startswith("it_"):
            continue
        owner_stem: str | None = None
        if entry.name in file_map and file_map[entry.name]["execution_class"] != "standalone":
            owner_stem = entry.name
        else:
            for k_stem, v_dir in EXTRA_OWNER_SUBDIRS.items():
                if v_dir == entry.name and k_stem in file_map:
                    owner_stem = k_stem
                    break
        if owner_stem is None:
            continue
        dest_bin = file_map[owner_stem]["new_bin"]
        owner_to_subdirs.setdefault(owner_stem, set()).add(entry.name)
        for sub_file in sorted(entry.rglob("*.rs")):
            old_rel = sub_file.relative_to(repo_root).as_posix()
            sub_inside = sub_file.relative_to(entry).as_posix()
            new_rel = f"tests/{dest_bin}/{entry.name}/{sub_inside}"
            moved_subdirs[old_rel] = new_rel

    # Group non-standalone files by target binary
    bins_to_stems: dict[str, list[str]] = {}
    bin_classes: dict[str, str] = {}
    for stem, info in sorted(file_map.items()):
        if info["execution_class"] == "standalone":
            continue
        b = info["new_bin"]
        bins_to_stems.setdefault(b, []).append(stem)
        bin_classes[b] = info["execution_class"]

    # First pass per binary: detect whether ANY file in the binary uses `mod common;`
    bin_uses_common: dict[str, bool] = {}
    for b, stems in bins_to_stems.items():
        uses = False
        for stem in stems:
            src = (tests_dir / f"{stem}.rs").read_text(encoding="utf-8")
            code, shape = mask_rust(src)
            braces = brace_depths(shape)
            for m in MOD_DECL_RE.finditer(shape):
                if depth_at(braces, m.start()) == 0 and m.group("name") == "common":
                    uses = True
                    break
            if uses:
                break
        bin_uses_common[b] = uses

    # Second pass: transform each file & synthesize main.rs
    transformed_files: dict[str, str] = {}
    generated_mains: dict[str, str] = {}
    for b, stems in sorted(bins_to_stems.items()):
        members: list[tuple[str, dict[str, Any]]] = []
        for stem in sorted(stems):
            src = (tests_dir / f"{stem}.rs").read_text(encoding="utf-8")
            new_src, meta = transform_test_source(
                stem=stem,
                src=src,
                target_bin=b,
                file_map=file_map,
                moved_subdirs=moved_subdirs,
                own_moved_subdirs=owner_to_subdirs.get(stem, set()),
                bin_uses_common=bin_uses_common[b],
            )
            transformed_files[f"tests/{b}/{stem}.rs"] = new_src
            members.append((stem, meta))
        generated_mains[f"tests/{b}/main.rs"] = render_binary_main_rs(
            bin_name=b,
            exec_class=bin_classes[b],
            members=members,
            bin_uses_common=bin_uses_common[b],
            tests_dir=tests_dir,
        )

    # Transform moved subdir .rs files
    transformed_subdir_files: dict[str, str] = {}
    for old_rel, new_rel in sorted(moved_subdirs.items()):
        src = (repo_root / old_rel).read_text(encoding="utf-8")
        transformed_subdir_files[new_rel] = transform_moved_subdir_rs(src, file_map, moved_subdirs)

    # Build map artifact
    binaries_meta: dict[str, dict[str, Any]] = {}
    for b in sorted(bins_to_stems):
        binaries_meta[b] = {
            "execution_class": bin_classes[b],
            "file_count": len(bins_to_stems[b]),
            "files": sorted(bins_to_stems[b]),
        }

    consolidation_map = {
        "schema_version": SCHEMA_VERSION,
        "standalone": sorted(STANDALONE_BINARIES),
        "binary_count": len(bins_to_stems) + len(STANDALONE_BINARIES),
        "binaries": binaries_meta,
        "files": {k: file_map[k] for k in sorted(file_map)},
        "moved_subdirs": {k: moved_subdirs[k] for k in sorted(moved_subdirs)},
    }

    return {
        "already_consolidated": False,
        "map": consolidation_map,
        "file_map": file_map,
        "owner_to_subdirs": owner_to_subdirs,
        "moved_subdirs": moved_subdirs,
        "bins_to_stems": bins_to_stems,
        "bin_classes": bin_classes,
        "transformed_files": transformed_files,
        "generated_mains": generated_mains,
        "transformed_subdir_files": transformed_subdir_files,
    }


def _assert_under_tests(repo_root: Path, rel_path: str | Path) -> Path:
    """Resolve ``rel_path`` under ``repo_root / tests``; refuse absolute paths, ``..`` traversal, and symlinks."""
    tests_root = (repo_root / TESTS_DIR_REL).resolve()
    raw = str(rel_path).replace("\\", "/")
    if raw.startswith("/") or ".." in Path(raw).parts:
        raise ValueError(f"Refusing non-relative or traversing path under tests/: {raw!r}")
    candidate = repo_root / raw
    # Walk every component from repo_root/tests down to candidate and refuse any symlink.
    rel_from_root = Path(raw)
    if not rel_from_root.parts or rel_from_root.parts[0] != str(TESTS_DIR_REL):
        raise ValueError(f"Refusing path outside tests/: {raw!r}")
    cur = repo_root
    for part in rel_from_root.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink component under tests/: {cur}")
    resolved = candidate.resolve()
    if os.path.commonpath([str(tests_root), str(resolved)]) != str(tests_root) or resolved == tests_root:
        raise ValueError(f"Refusing path escaping tests/ root: {raw!r} -> {resolved}")
    return candidate


def apply_plan(repo_root: Path, plan: dict[str, Any]) -> None:
    """Apply consolidation plan atomically to ``repo_root`` (idempotent)."""
    if plan["already_consolidated"]:
        return

    tests_dir = repo_root / TESTS_DIR_REL
    if tests_dir.is_symlink():
        raise RuntimeError(f"Refusing symlinked tests/ directory: {tests_dir}")
    file_map = plan["file_map"]
    moved_subdirs = plan["moved_subdirs"]

    # 1. Write new consolidated test directories and main.rs files
    for rel_path, content in sorted(plan["transformed_files"].items()):
        dest = _assert_under_tests(repo_root, rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.parent.is_symlink() or dest.is_symlink():
            raise RuntimeError(f"Refusing symlink write target: {dest}")
        dest.write_text(content, encoding="utf-8")

    for rel_path, content in sorted(plan["generated_mains"].items()):
        dest = _assert_under_tests(repo_root, rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.parent.is_symlink() or dest.is_symlink():
            raise RuntimeError(f"Refusing symlink write target: {dest}")
        dest.write_text(content, encoding="utf-8")

    # 2. Write moved subdir .rs files (and copy any non-rs files in those subdirs, then remove old dirs)
    moved_dir_roots: list[tuple[Path, Path]] = []
    for owner_stem, subdirs in sorted(plan["owner_to_subdirs"].items()):
        dest_bin = file_map[owner_stem]["new_bin"]
        for d_name in sorted(subdirs):
            src_dir = _assert_under_tests(repo_root, f"tests/{d_name}")
            dst_dir = _assert_under_tests(repo_root, f"tests/{dest_bin}/{d_name}")
            moved_dir_roots.append((src_dir, dst_dir))
            for item in sorted(src_dir.rglob("*")):
                if item.is_symlink():
                    raise RuntimeError(f"Refusing symlink inside moved test subdir: {item}")
                if item.is_file() and item.suffix != ".rs":
                    rel_dest = f"tests/{dest_bin}/{d_name}/{item.relative_to(src_dir).as_posix()}"
                    target_non_rs = _assert_under_tests(repo_root, rel_dest)
                    target_non_rs.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(item, target_non_rs)

    for rel_path, content in sorted(plan["transformed_subdir_files"].items()):
        dest = _assert_under_tests(repo_root, rel_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    # 3. Remove old top-level tests/*.rs files and old single-owner subdirs
    for stem, info in sorted(file_map.items()):
        if info["execution_class"] == "standalone":
            continue
        old_file = _assert_under_tests(repo_root, info["old_path"])
        if old_file.is_file():
            old_file.unlink()

    for src_dir, _dst_dir in moved_dir_roots:
        if src_dir.is_symlink():
            raise RuntimeError(f"Refusing to remove symlinked directory: {src_dir}")
        if src_dir.is_dir():
            # Guard: only remove directories strictly inside repo_root/tests/
            resolved_src = src_dir.resolve()
            resolved_tests = tests_dir.resolve()
            if not str(resolved_src).startswith(str(resolved_tests) + os.sep):
                raise RuntimeError(f"Refusing to remove directory outside tests/: {resolved_src}")
            shutil.rmtree(resolved_src)

    # 4. Write scripts/ci/tests_consolidation_map.json
    map_path = repo_root / MAP_FILE_REL
    map_path.write_text(json.dumps(plan["map"], indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # 5. Update lockstep config files
    nextest_path = repo_root / NEXTEST_TOML_REL
    if nextest_path.is_file():
        nextest_path.write_text(render_nextest_toml(nextest_path.read_text(encoding="utf-8")), encoding="utf-8")

    pg_pool_bins = [b for b, cls in plan["bin_classes"].items() if cls == "pg_pool"]
    nextest_cov_path = repo_root / NEXTEST_COV_TOML_REL
    if nextest_cov_path.is_file():
        nextest_cov_path.write_text(render_nextest_cov_toml(pg_pool_bins, file_map), encoding="utf-8")

    residual_members = sorted(plan["bins_to_stems"].get("it_pg_residual", []))
    residual_path = repo_root / RESIDUAL_FILE_REL
    if residual_path.is_file():
        residual_path.write_text(render_residual_file(residual_members), encoding="utf-8")

    cargo_path = repo_root / CARGO_TOML_REL
    if cargo_path.is_file():
        cargo_path.write_text(update_cargo_toml(cargo_path.read_text(encoding="utf-8")), encoding="utf-8")

    # 6. Remap moved paths in QC allowlists
    old_to_new_rel: dict[str, str] = {
        info["old_path"]: info["new_path"]
        for info in file_map.values()
        if info["old_path"] != info["new_path"]
    }
    old_to_new_rel.update(moved_subdirs)
    for rel_allow in QC_ALLOWLIST_PATH_FILES:
        allow_path = repo_root / rel_allow
        if allow_path.is_file():
            should_sort = rel_allow.name == "test-env-mutation-unlocked-baseline.txt"
            updated = remap_allowlist_text(
                allow_path.read_text(encoding="utf-8"),
                old_to_new_rel,
                sort_non_comment=should_sort,
            )
            allow_path.write_text(updated, encoding="utf-8")

    # 6b. Remap moved paths in lockstep Rust static allowlist tables
    for rel_target, const_name in RUST_PATH_TABLE_SPECS:
        for rs_path in _iter_rust_table_files(repo_root, rel_target, const_name):
            updated_rs = remap_rust_const_table_paths(
                rs_path.read_text(encoding="utf-8"),
                const_name,
                old_to_new_rel,
            )
            rs_path.write_text(updated_rs, encoding="utf-8")


def check_consolidated_state(repo_root: Path) -> list[str]:
    """Verify an already-consolidated tree matches its map and invariants. Returns list of errors."""
    errors: list[str] = []
    tests_dir = repo_root / TESTS_DIR_REL
    map_path = repo_root / MAP_FILE_REL

    if tests_dir.is_symlink():
        return [f"Refusing symlinked tests/ directory: {tests_dir}"]
    if not map_path.is_file() or map_path.is_symlink():
        return [f"Missing or symlinked consolidation map: {MAP_FILE_REL}"]

    data = json.loads(map_path.read_text(encoding="utf-8"))
    top_rs = sorted(p.stem for p in tests_dir.iterdir() if p.is_file() and p.suffix == ".rs")
    extra_top = [s for s in top_rs if s not in STANDALONE_BINARIES]
    if extra_top:
        errors.append(f"Unconsolidated top-level tests/*.rs files remain: {extra_top[:10]} (total {len(extra_top)})")

    mapped_bins = data.get("binaries", {})
    for bin_name, binfo in sorted(mapped_bins.items()):
        try:
            main_rs = _assert_under_tests(repo_root, f"tests/{bin_name}/main.rs")
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not main_rs.is_file():
            errors.append(f"Missing binary root: tests/{bin_name}/main.rs")
            continue

        # Verify main.rs declares `mod <stem>;` for every mapped stem.
        _main_code, main_shape = mask_rust(main_rs.read_text(encoding="utf-8"))
        declared_mods = {m.group("name") for m in MOD_DECL_RE.finditer(main_shape)}
        expected_stems = set(binfo.get("files", []))
        for stem in sorted(expected_stems):
            try:
                mod_file = _assert_under_tests(repo_root, f"tests/{bin_name}/{stem}.rs")
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if not mod_file.is_file():
                errors.append(f"Missing consolidated test module: tests/{bin_name}/{stem}.rs")
            if stem not in declared_mods:
                errors.append(f"tests/{bin_name}/main.rs does not declare `mod {stem};`")

        # Verify zero unmapped top-level `.rs` files exist inside tests/<bin_name>/ (other than main.rs).
        bin_dir = main_rs.parent
        actual_stems = {
            p.stem for p in bin_dir.iterdir() if p.is_file() and p.suffix == ".rs" and p.name != "main.rs"
        }
        unmapped_rs = sorted(actual_stems - expected_stems)
        if unmapped_rs:
            errors.append(
                f"Unmapped .rs files in tests/{bin_name}/: {unmapped_rs[:10]} (total {len(unmapped_rs)})"
            )

    for stem, finfo in sorted(data.get("files", {}).items()):
        raw_new = finfo.get("new_path", "")
        try:
            new_p = _assert_under_tests(repo_root, raw_new)
        except ValueError as exc:
            errors.append(f"Map entry {stem} invalid new_path: {exc}")
            continue
        if not new_p.is_file():
            errors.append(f"Map entry {stem} missing file: {raw_new}")
    moved_old_paths = {
        finfo["old_path"]
        for finfo in data.get("files", {}).values()
        if isinstance(finfo, dict) and finfo.get("old_path") and finfo.get("old_path") != finfo.get("new_path")
    }
    for rel_target, const_name in RUST_PATH_TABLE_SPECS:
        for rs_path in _iter_rust_table_files(repo_root, rel_target, const_name):
            rs_text = rs_path.read_text(encoding="utf-8")
            span = _find_const_slice_span(rs_text, const_name)
            if span is None:
                continue
            table_body = rs_text[span[0] : span[1]]
            rel_display = rs_path.relative_to(repo_root).as_posix()
            for m in re.finditer(r'"(tests/[^"]+)"', table_body):
                ref_path = m.group(1)
                if ref_path in moved_old_paths:
                    errors.append(f"Stale moved test path in {rel_display}::{const_name}: {ref_path}")

    return errors


def print_summary(plan: dict[str, Any]) -> None:
    data = plan["map"]
    wa.out(f"Consolidation map: schema_version={data['schema_version']}, total_binaries={data['binary_count']}")
    wa.out(f"  standalone: {data['standalone']}")
    total_files = len(data["files"])
    by_class: dict[str, int] = {}
    for b, binfo in sorted(data["binaries"].items()):
        cls = binfo["execution_class"]
        cnt = binfo["file_count"]
        by_class[cls] = by_class.get(cls, 0) + cnt
        wa.out(f"  {b:28s} [{cls:16s}]  {cnt:4d} files")
    wa.out(f"Total classified test files: {total_files} (by class: {by_class})")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default=".", help="Repository root directory")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Compute classification & print binary map without writing")
    mode.add_argument("--apply", action="store_true", help="Execute codemod & update lockstep configs (idempotent)")
    mode.add_argument("--check", action="store_true", help="Verify consolidated state & invariants (exit 0 if clean)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo_root = Path(args.root).resolve()
    if not (repo_root / TESTS_DIR_REL).is_dir():
        wa.err(f"error: tests/ directory not found under {repo_root}")
        return EXIT_ERROR

    if args.check:
        errors = check_consolidated_state(repo_root)
        if errors:
            for e in errors:
                wa.err(f"FAIL: {e}")
            return EXIT_DRIFT
        data = json.loads((repo_root / MAP_FILE_REL).read_text(encoding="utf-8"))
        wa.out(
            f"consolidate_tests_codemod check ok: {data['binary_count']} binaries, "
            f"{len(data['files'])} files mapped"
        )
        return EXIT_OK

    plan = build_consolidation_plan(repo_root)
    print_summary(plan)
    if args.apply:
        apply_plan(repo_root, plan)
        if plan["already_consolidated"]:
            wa.out("Already consolidated (idempotent no-op).")
        else:
            wa.out("Applied consolidation cleanly.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
