"""Shared constants and helpers for the impact-selection scripts (#8240)."""
import functools
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Dict, List, Optional, Pattern

IMPACT_DIR = Path(__file__).resolve().parent
RULES_PATH = IMPACT_DIR / "rules.json"
SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = (1, 2)
DEP_KIND_NORMAL = "normal"
DEP_KIND_BUILD = "build"
DEP_KIND_DEV = "dev"
DEP_KINDS = (DEP_KIND_NORMAL, DEP_KIND_BUILD, DEP_KIND_DEV)
PROD_DEP_KINDS = (DEP_KIND_NORMAL, DEP_KIND_BUILD)
WORKSPACE_HACK_CRATE = "ai-memory-workspace-hack"
IGNORED_CLOSURE_CRATES = frozenset({WORKSPACE_HACK_CRATE})
CRATE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
LINE_BREAK_CHARS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
ALL_KEY = "ALL"
EVENT_PULL_REQUEST = "pull_request"
EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
RUST_KEY = "rust"
CELLS_KEY = "cells"
FAIL_CLOSED_INDEX = "index-unavailable"
FAIL_CLOSED_DIFF = "diff-unavailable"
FAIL_CLOSED_EMPTY = "empty-diff-fail-closed"
REASON_UNCLASSIFIED = "unclassified"
REASON_KEY = "*"
TARGET_KINDS = ("test", "bench", "bin", "lib")
LIB_KINDS = ("lib", "rlib", "cdylib", "dylib", "staticlib", "proc-macro")
SETTING_KEYS = ("known_jobs", "always_on", "force_all_base_prefixes",
                "force_all_base_names", "cell_crates", "cell_globs")
# Written by build_index from a scan of the tree, not read from rules.json.
INCLUDE_FILES_KEY = "include_files"
INCLUDE_OWNERS_KEY = "include_owners"
INCLUDE_UNRESOLVED_KEY = "include_unresolved"
REASON_INCLUDE = "include_str!"
REASON_INCLUDE_UNRESOLVED = "include-unresolved"
ENFORCE_VALUE = "true"
DOCS_KEY = "docs"
NUL = "\0"

SCHEMA_SQL = """
create table if not exists schema_version (version integer not null);
create table if not exists settings (key text primary key, value text not null);
create table if not exists crates (
    name text primary key, manifest_path text not null, src_root text not null);
create table if not exists crate_deps (
    crate text not null, dep text not null,
    kind text not null default 'normal',
    primary key (crate, dep, kind));
create table if not exists test_targets (
    name text not null, kind text not null, crate text not null,
    path text not null, primary key (name, kind, crate));
create table if not exists path_rules (
    priority integer not null, glob text not null, job_key text not null);
create table if not exists history (
    target text primary key, duration_s real, last_result text,
    flaky_count integer not null default 0, updated_at integer not null);
create table if not exists file_symbols (
    file_path text not null, symbol_id text not null, name text, kind text);
create table if not exists symbol_edges (
    src_file text not null, dst_file text not null, kind text);
"""


GLOB_CACHE_SIZE = 4096


def log(message: str) -> None:
    """Write one diagnostic line to stderr (never to a GitHub output file)."""
    print(message, file=sys.stderr)


@functools.lru_cache(maxsize=GLOB_CACHE_SIZE)
def glob_to_regex(glob: str) -> Pattern:
    """Translate a path glob to a full-match regex (compiled once per glob).

    `**/` matches zero or more directories, `**` matches anything, `*`
    matches within one path segment and `?` matches one non-slash character.
    Cached (#9683): the globs come from rules.json, so the set is small, and a
    100K-path diff otherwise re-translates every glob for every path.
    """
    out: List[str] = []
    i = 0
    while i < len(glob):
        ch = glob[i]
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def match_glob(glob: str, path: str) -> bool:
    """Return True when `path` matches `glob`."""
    return glob_to_regex(glob).match(path) is not None


def validate_crate_name(name: object, label: str = "crate name") -> str:
    """Return `name` when it matches Cargo's crate-name grammar, else raise ValueError."""
    if not isinstance(name, str) or not CRATE_NAME_RE.fullmatch(name):
        raise ValueError("invalid %s: %r" % (label, name))
    return name


def load_rules(path: Optional[Path] = None) -> dict:
    """Load and sanity-check rules.json."""
    rules = json.loads(Path(path or RULES_PATH).read_text())
    known = set(rules["known_jobs"])
    priorities = [r["priority"] for r in rules["rules"]]
    if len(priorities) != len(set(priorities)):
        raise ValueError("duplicate rule priority in rules.json")
    for rule in rules["rules"]:
        bad = set(rule["jobs"]) - known - {ALL_KEY}
        if bad:
            raise ValueError("rule %s names unknown job keys %s"
                             % (rule["glob"], sorted(bad)))
    return rules


def has_dep_kind_column(con: sqlite3.Connection) -> bool:
    """Return True when `crate_deps` carries the v2 `kind` column."""
    cols = {row[1] for row in con.execute("pragma table_info(crate_deps)")}
    return "kind" in cols


def ensure_crate_deps_v2(con: sqlite3.Connection) -> None:
    """Upgrade a cached v1 `crate_deps` table in place before refresh."""
    if has_dep_kind_column(con):
        return
    con.execute("drop table crate_deps")
    con.execute(
        "create table crate_deps ("
        "crate text not null, dep text not null, "
        "kind text not null default 'normal', "
        "primary key (crate, dep, kind))")


def open_db(path: Path) -> sqlite3.Connection:
    """Open (creating when absent) the impact db in WAL mode with the schema."""
    con = sqlite3.connect(str(path))
    con.execute("pragma journal_mode=wal")
    con.executescript(SCHEMA_SQL)
    ensure_crate_deps_v2(con)
    return con


def open_existing_db(path: Path) -> sqlite3.Connection:
    """Open an existing impact db; raise FileNotFoundError when it is absent."""
    if not Path(path).is_file():
        raise FileNotFoundError("impact db not found: %s" % path)
    con = sqlite3.connect(str(path))
    version = con.execute("select version from schema_version").fetchone()
    if not version or version[0] not in SUPPORTED_SCHEMA_VERSIONS:
        con.close()
        raise ValueError("impact db schema version mismatch")
    return con


def load_settings(con: sqlite3.Connection) -> Dict[str, object]:
    """Return the settings table decoded from JSON."""
    return {k: json.loads(v) for k, v in con.execute("select key, value from settings")}


def single_line(value) -> str:
    """A ``KEY=value`` output-file value on one line (#9365).

    The selector is materialised from the base commit as a closed set of files, so it cannot import
    ``scripts/ci/workflow_annotation.py`` from the PR tree; this mirrors that module's ``env_file_value``
    (a parity cell in the #9365 annotation-escape test module pins the two together; the module is named
    here without its file name so the impact read-set scanner never takes this text for a read of it).
    """
    return "".join(" " if char in LINE_BREAK_CHARS
                   else "\\u%04x" % ord(char) if 0xD800 <= ord(char) <= 0xDFFF else char
                   for char in str(value))


def safe_text(text) -> str:
    """A value that cannot start or end a workflow command inside a notice or annotation (#9683, #9365).

    The docs-only gate runs from the base commit as a closed set of files, so it cannot import the shared
    annotation module from the PR tree; this mirrors that module's ``safe_text`` character for character
    (a parity cell in the #9683 test module compares the two over every code point). A ``:`` followed by
    ``:`` becomes ``\\x3a``; a ``#`` before ``#`` or ``[`` becomes ``\\x23`` and a ``[`` after ``#``
    becomes ``\\x5b``; ``\\`` is doubled; ``%`` becomes ``\\x25``; a C0 or C1 control becomes ``\\xNN``;
    a surrogate, U+2028 or U+2029 becomes ``\\uNNNN``.
    """
    text = str(text)
    last = len(text) - 1
    pieces = []
    for index, char in enumerate(text):
        code = ord(char)
        if char == ":" and index < last and text[index + 1] == ":":
            pieces.append("\\x3a")
        elif char == "#" and index < last and text[index + 1] in "#[":
            pieces.append("\\x23")
        elif char == "[" and index > 0 and text[index - 1] == "#":
            pieces.append("\\x5b")
        elif char == "\\":
            pieces.append("\\\\")
        elif char == "%":
            pieces.append("\\x25")
        elif code < 0x20 or 0x7F <= code <= 0x9F:
            pieces.append("\\x%02x" % code)
        elif 0xD800 <= code <= 0xDFFF or code in (0x2028, 0x2029):
            pieces.append("\\u%04x" % code)
        else:
            pieces.append(char)
    return "".join(pieces)
