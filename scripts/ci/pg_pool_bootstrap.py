#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Bootstrap and teardown for the native Rust PgTestPool (#10749 Phase 2.3).

Creates one pre-migrated PostgreSQL template database (`ai_memory_tpl_<run_id>`)
containing:
  * `age` and `vector` extensions,
  * the `memory_graph` Apache AGE graph, and
  * the full schema `v109` (tables, indexes, functions, triggers, and seed rows),

then locks the template (`IS_TEMPLATE = true`, `ALLOW_CONNECTIONS = false`) and
clones `N` pre-migrated slot databases (`<prefix>_slot_0 .. <prefix>_slot_{N-1}`)
so `cargo nextest` test processes can execute concurrently across `N` slots via
`NEXTEST_TEST_GLOBAL_SLOT % N` with fast `TRUNCATE + AGE` resets (~8-15 ms)
instead of paying per-binary `CREATE DATABASE` + full migration replay.

Security & hygiene invariants:
  * Credentials NEVER appear on argv, in stdout, in stderr, or in `$GITHUB_ENV`
    exports emitted by this script. Connection details reach `psql` strictly
    via libpq environment variables (`PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`,
    `PGDATABASE`, `PGSSLMODE`, `PGSSLROOTCERT`, ...).
  * Every database identifier is strictly validated (`^[a-z][a-z0-9_]{0,62}$`,
    <= 63 UTF-8 bytes, prefixed `ai_memory_`, never `ai_memory` and never
    the legacy shared live test store on `:5445`).
  * Zero `/tmp` or `tmpfs` writes; subprocesses use argument lists (`shell=False`).

Exit codes:
  0  success
  1  runtime / database error (fails closed)
  2  usage or validation error (fails closed)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Mapping, Sequence
from urllib.parse import parse_qsl, unquote, urlsplit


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


SIBLING_PROG = "pg_pool_bootstrap"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("err", "out")  # each must be a callable of workflow_annotation.py (#9365)

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

IDENT_MAX_BYTES = 63
TEMPLATE_PREFIX = "ai_memory_tpl_"
CACHED_TEMPLATE_PREFIX = "ai_memory_tpl_m_"
BUILD_TEMPLATE_PREFIX = "ai_memory_tpl_build_"
DEFAULT_PREFIX_BASE = "ai_memory_p_"
SLOT_SEGMENT = "_slot_"
DDL_SEGMENT = "_ddl_"
LANE_DB_PREFIX = "ai_memory_"
OPERATOR_DB = "ai_memory"
SHARED_LIVE_STORE_DB = "ai_memory_" + "test"
SHARED_LIVE_STORE_PORT = 5445
PROTECTED_DBS = frozenset({
    OPERATOR_DB,
    "aimemory",
    SHARED_LIVE_STORE_DB,
    "postgres",
    "template0",
    "template1",
})

DEFAULT_SLOTS = 10
MIN_SLOTS = 1
MAX_SLOTS = 64
DEFAULT_EMBEDDING_DIM = 384
CURRENT_SCHEMA_VERSION = 109
MIGRATIONS_PG_REL = Path("migrations") / "postgres"
DEFAULT_GC_OLDER_THAN_HOURS = 24.0
CACHED_TEMPLATE_PRUNE_MIN_AGE_HOURS = 6.0

ENV_POSTGRES_URL = "AI_MEMORY_TEST_POSTGRES_URL"
ENV_POOL_PREFIX = "AI_MEMORY_PG_POOL_PREFIX"
ENV_POOL_SLOTS = "AI_MEMORY_PG_POOL_SLOTS"
ENV_POOL_TEMPLATE = "AI_MEMORY_PG_POOL_TEMPLATE"
ENV_POOL_RUN_ID = "AI_MEMORY_PG_POOL_RUN_ID"
ENV_GITHUB_ENV = "GITHUB_ENV"

FORBIDDEN_MODE_BITS = 0o077
PSQL_TIMEOUT_SECS = 120
INIT_BIN_TIMEOUT_SECS = 120
CLONE_RETRY_ATTEMPTS = 4
CLONE_RETRY_BACKOFF_SECS = 0.5
DROP_RETRY_ATTEMPTS = 5
DROP_RETRY_BACKOFF_SECS = 0.4
RESERVED_SERVER_CONNS = 10

URL_SCHEMES = ("postgres", "postgresql")
IDENT_RE = re.compile(r"\A[a-z][a-z0-9_]{0,62}\Z")
RUN_ID_RE = re.compile(r"\A[a-z0-9_]{1,24}\Z")
PREFIX_RE = re.compile(r"\Aai_memory(?:_[a-z0-9_]+)?\Z")
TEMPLATE_DB_RE = re.compile(r"\Aai_memory_tpl_[a-z0-9_]{1,49}\Z")
CACHED_TEMPLATE_RE = re.compile(r"\Aai_memory_tpl_m_[0-9a-f]{12}\Z")
BUILD_TEMPLATE_RE = re.compile(r"\Aai_memory_tpl_build_[a-z0-9_]{1,24}\Z")
SLOT_DB_RE = re.compile(r"\Aai_memory(?:_[a-z0-9_]+)?_slot_([0-9]{1,2})\Z")
DDL_DB_RE = re.compile(r"\Aai_memory(?:_[a-z0-9_]+)?_ddl_[0-9]{10}_[0-9a-f]{8}\Z")
DDL_SUFFIX_RE = re.compile(r"\A[0-9]{10}_[0-9a-f]{8}\Z")
EPHEMERAL_CI_DB_RE = re.compile(r"\Aai_memory_test_ci_[0-9]{1,20}_[0-9]{1,5}_[a-z0-9_]{1,36}\Z")
EPHEMERAL_CI_TPL_RE = re.compile(r"\Aai_memory_test_ci_[0-9]{1,20}_[0-9]{1,5}_[a-z0-9_]{1,36}_tpl\Z")
EPHEMERAL_ISO_DB_RE = re.compile(
    r"\Aai_memory_(?:iso_[a-z0-9_]{1,48}|t_[a-z0-9]{1,20}_[0-9]{10}_[0-9a-f]{8})\Z"
)
POOL_PREFIX_DB_RE = re.compile(r"\Aai_memory_p_[a-z0-9_]{1,50}\Z")
SHA_HEX_RE = re.compile(r"\A[0-9a-f]{12,64}\Z")
CRED_REDACT_RE = re.compile(r"://[^/@\s]*@")
QUERY_PASS_REDACT_RE = re.compile(r"([?&](?:password|passwd|pass|pwd)=)([^&#\s]+)", re.IGNORECASE)

QUERY_TO_LIBPQ: Mapping[str, str] = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
}

LIBPQ_STRIP_VARS: tuple[str, ...] = (
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGCONNECT_TIMEOUT",
    "PGAPPNAME",
    "PGOPTIONS",
    "PGREALM",
    "PGREQUIREPEER",
    "PGKRBSRVNAME",
    "PGGSSLIB",
)

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[2]


class BootstrapError(Exception):
    """Fail-closed operational or validation error."""

    def __init__(self, message: str, exit_code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.exit_code = exit_code


@dataclass(frozen=True)
class PgConnParams:
    """Parsed PostgreSQL connection parameters (never logged with credentials)."""

    host: str
    port: int
    user: str
    password: str
    database: str
    query: tuple[tuple[str, str], ...]
    raw_url: str


def redact_text(text: str) -> str:
    """Redact authority and query-string credentials in any URL-like substring."""
    cleaned = CRED_REDACT_RE.sub("://<redacted>@", text)
    return QUERY_PASS_REDACT_RE.sub(r"\1<redacted>", cleaned)


def quote_ident(name: str) -> str:
    """Quote a validated PostgreSQL identifier."""
    return '"' + name.replace('"', '""') + '"'


def sanitize_run_id(raw: str) -> str:
    """Sanitize and validate a run identifier for template/slot naming."""
    cleaned = re.sub(r"[^a-z0-9_]+", "_", raw.strip().lower()).strip("_")
    cleaned = cleaned[:24]
    if not cleaned or not RUN_ID_RE.match(cleaned):
        raise BootstrapError(
            f"invalid run_id {raw!r}: must yield 1..24 lowercase [a-z0-9_] characters",
            EXIT_USAGE,
        )
    return cleaned


def validate_slots(slots: int) -> int:
    """Validate slot pool cardinality."""
    if not isinstance(slots, int) or isinstance(slots, bool):
        raise BootstrapError("slots must be an integer", EXIT_USAGE)
    if slots < MIN_SLOTS or slots > MAX_SLOTS:
        raise BootstrapError(
            f"slots must be in {MIN_SLOTS}..={MAX_SLOTS}, got {slots}",
            EXIT_USAGE,
        )
    return slots


def validate_prefix(prefix: str) -> str:
    """Validate pool prefix (`ai_memory` or `ai_memory_<tag>`)."""
    if not PREFIX_RE.match(prefix):
        raise BootstrapError(
            f"invalid pool prefix {prefix!r}: must match ^ai_memory(?:_[a-z0-9_]+)?$",
            EXIT_USAGE,
        )
    # Must leave room for `_slot_<max>` (8 bytes) and `_ddl_<ts10>_<hex8>` (24 bytes)
    max_prefix_len = IDENT_MAX_BYTES - len(f"{SLOT_SEGMENT}{MAX_SLOTS}")
    if len(prefix.encode("utf-8")) > max_prefix_len:
        raise BootstrapError(
            f"pool prefix {prefix!r} exceeds {max_prefix_len} bytes",
            EXIT_USAGE,
        )
    return prefix


def validate_ident(name: str, label: str = "database") -> str:
    """Validate a PostgreSQL identifier against `^[a-z][a-z0-9_]{0,62}$` (<= 63 UTF-8 bytes)."""
    if not isinstance(name, str) or not name:
        raise BootstrapError(f"invalid {label} database name {name!r}: must be a non-empty string", EXIT_USAGE)
    raw_bytes = name.encode("utf-8")
    if len(raw_bytes) > IDENT_MAX_BYTES or not IDENT_RE.match(name):
        raise BootstrapError(
            f"invalid {label} database name {name!r}: must be <= {IDENT_MAX_BYTES} bytes matching {IDENT_RE.pattern}",
            EXIT_USAGE,
        )
    return name


def _is_valid_slot_db(name: str) -> bool:
    match = SLOT_DB_RE.match(name)
    if not match:
        return False
    return 0 <= int(match.group(1)) < MAX_SLOTS


def validate_managed_db_name(
    name: str,
    label: str,
    port: int | None = None,
    *,
    kind: str | None = None,
) -> str:
    """Refuse any database name that does not match an exact managed pool DB shape.

    Only the 3 exact PgTestPool shapes are ever permitted (all <= 63 bytes):
      * template: `^ai_memory_tpl_[a-z0-9_]{1,49}$`
      * slot:     `^ai_memory(?:_[a-z0-9_]+)?_slot_[0-9]{1,2}$` (slot < MAX_SLOTS)
      * ddl:      `^ai_memory(?:_[a-z0-9_]+)?_ddl_[0-9]{10}_[0-9a-f]{8}$`

    Operator, legacy shared live store, dogfood, prod, and arbitrary `ai_memory_*`
    names are refused unconditionally on every port (#3883 F1).
    """
    _ = port
    validate_ident(name, label)
    if name in PROTECTED_DBS:
        raise BootstrapError(
            f"refusing {label} database {name!r}: protected database",
            EXIT_USAGE,
        )
    is_tpl = bool(TEMPLATE_DB_RE.match(name))
    is_slot = _is_valid_slot_db(name)
    is_ddl = bool(DDL_DB_RE.match(name))
    if kind == "template":
        if not is_tpl:
            raise BootstrapError(
                f"refusing {label} database {name!r}: must match template shape {TEMPLATE_DB_RE.pattern}",
                EXIT_USAGE,
            )
    elif kind == "slot":
        if not is_slot:
            raise BootstrapError(
                f"refusing {label} database {name!r}: must match slot shape {SLOT_DB_RE.pattern}",
                EXIT_USAGE,
            )
    elif kind == "ddl":
        if not is_ddl:
            raise BootstrapError(
                f"refusing {label} database {name!r}: must match ddl clone shape {DDL_DB_RE.pattern}",
                EXIT_USAGE,
            )
    elif not (is_tpl or is_slot or is_ddl):
        raise BootstrapError(
            f"refusing {label} database {name!r}: not a managed PgTestPool template/slot/ddl database",
            EXIT_USAGE,
        )
    return name


def validate_ephemeral_db_name(
    name: str,
    label: str = "ephemeral database",
    port: int | None = None,
) -> str:
    """Validate that `name` is strictly an ephemeral CI test DB (never a protected/live DB)."""
    _ = port
    validate_ident(name, label)
    if name in PROTECTED_DBS:
        raise BootstrapError(
            f"refusing {label} {name!r}: protected database",
            EXIT_USAGE,
        )
    allowed = (
        bool(TEMPLATE_DB_RE.match(name))
        or _is_valid_slot_db(name)
        or bool(DDL_DB_RE.match(name))
        or (bool(EPHEMERAL_CI_DB_RE.match(name)) and not name.endswith("_tpl"))
        or bool(EPHEMERAL_ISO_DB_RE.match(name))
    )
    if not allowed:
        raise BootstrapError(
            f"refusing {label} {name!r}: not an allowed ephemeral CI test database",
            EXIT_USAGE,
        )
    return name


def is_gc_eligible_db_name(name: str) -> bool:
    """True iff `name` is an ephemeral CI test DB eligible for leak garbage collection."""
    if not isinstance(name, str) or not name or len(name.encode("utf-8")) > IDENT_MAX_BYTES:
        return False
    if not IDENT_RE.match(name) or name in PROTECTED_DBS:
        return False
    return bool(
        POOL_PREFIX_DB_RE.match(name)
        or EPHEMERAL_CI_DB_RE.match(name)
        or EPHEMERAL_CI_TPL_RE.match(name)
        or EPHEMERAL_ISO_DB_RE.match(name)
        or TEMPLATE_DB_RE.match(name)
    )


def validate_gc_target_db_name(name: str, port: int | None = None) -> str:
    """Fail-closed validation before GC drops a leaked ephemeral CI database."""
    _ = port
    validate_ident(name, "gc target")
    if name in PROTECTED_DBS:
        raise BootstrapError(f"refusing gc target {name!r}: protected database", EXIT_USAGE)
    if not is_gc_eligible_db_name(name):
        raise BootstrapError(
            f"refusing gc target {name!r}: does not match an allowed ephemeral test DB prefix",
            EXIT_USAGE,
        )
    return name


def is_cached_template_db(name: str) -> bool:
    """True iff `name` is a migration-hash cached template DB (`ai_memory_tpl_m_<sha12>`)."""
    return bool(CACHED_TEMPLATE_RE.match(name))


def compute_migration_digest(
    repo_root: Path,
    *,
    schema_version: int = CURRENT_SCHEMA_VERSION,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
    migrated: bool = False,
) -> str:
    """Compute a deterministic SHA-256 hex digest over `migrations/postgres/*.sql` + schema params."""
    mig_parent = repo_root / MIGRATIONS_PG_REL.parent
    mig_dir = repo_root / MIGRATIONS_PG_REL
    if mig_parent.is_symlink() or mig_dir.is_symlink():
        raise BootstrapError(
            f"refusing symlinked postgres migrations directory: {mig_dir}",
            EXIT_USAGE,
        )
    if not mig_dir.is_dir():
        raise BootstrapError(
            f"postgres migrations directory not found: {mig_dir}",
            EXIT_USAGE,
        )
    try:
        sql_files = sorted(p for p in mig_dir.iterdir() if p.name.endswith(".sql"))
    except OSError as exc:
        raise BootstrapError(
            f"cannot list postgres migrations directory {mig_dir}: {type(exc).__name__}",
            EXIT_ERROR,
        ) from exc
    if not sql_files:
        raise BootstrapError(
            f"no .sql migration files found in {mig_dir}",
            EXIT_USAGE,
        )
    hasher = hashlib.sha256()
    hasher.update(
        f"schema_version={schema_version}\nembedding_dim={embedding_dim}\nmigrated={int(migrated)}\n".encode("utf-8")
    )
    for path in sql_files:
        if path.is_symlink() or not path.is_file():
            raise BootstrapError(
                f"refusing non-regular migration file: {path}",
                EXIT_USAGE,
            )
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise BootstrapError(
                f"cannot read migration file {path}: {type(exc).__name__}",
                EXIT_ERROR,
            ) from exc
        hasher.update(path.name.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(payload)
        hasher.update(b"\x00")
    return hasher.hexdigest()


def cached_template_db_name(digest_hex: str) -> str:
    """Build the cached template DB name `ai_memory_tpl_m_<sha12>` from a hex digest."""
    if not isinstance(digest_hex, str) or not SHA_HEX_RE.match(digest_hex):
        raise BootstrapError(f"invalid migration digest {digest_hex!r}", EXIT_USAGE)
    name = f"{CACHED_TEMPLATE_PREFIX}{digest_hex[:12]}"
    return validate_managed_db_name(name, "cached template", kind="template")


def build_template_db_name(run_id: str) -> str:
    """Build the temporary template build DB name `ai_memory_tpl_build_<run_id>`."""
    clean = sanitize_run_id(run_id)
    name = f"{BUILD_TEMPLATE_PREFIX}{clean}"
    return validate_managed_db_name(name, "build template", kind="template")


def template_db_name(run_id: str) -> str:
    """Compute the template database name for `run_id`."""
    clean = sanitize_run_id(run_id)
    name = f"{TEMPLATE_PREFIX}{clean}"
    return validate_managed_db_name(name, "template", kind="template")


def default_pool_prefix(run_id: str) -> str:
    """Compute a per-run unique pool prefix that fits PostgreSQL's 63-byte cap."""
    clean = sanitize_run_id(run_id)
    prefix = f"{DEFAULT_PREFIX_BASE}{clean}"
    return validate_prefix(prefix)


def slot_db_name(prefix: str, slot: int, port: int | None = None) -> str:
    """Compute the database name for slot index `slot`."""
    validate_prefix(prefix)
    if slot < 0 or slot >= MAX_SLOTS:
        raise BootstrapError(f"slot index {slot} out of range 0..{MAX_SLOTS}", EXIT_USAGE)
    name = f"{prefix}{SLOT_SEGMENT}{slot}"
    return validate_managed_db_name(name, f"slot[{slot}]", port=port, kind="slot")


def is_ddl_clone_for_prefix(prefix: str, db_name: str) -> bool:
    """True iff `db_name` matches exact `<prefix>_ddl_<10-digit-ts>_<8-hex>`."""
    expected_head = f"{prefix}{DDL_SEGMENT}"
    if not db_name.startswith(expected_head):
        return False
    tail = db_name[len(expected_head):]
    return bool(DDL_SUFFIX_RE.match(tail))


def with_database(raw_url: str, database: str) -> str:
    """Replace only the database path segment in a postgres URL, keeping query params."""
    base, sep, query = raw_url.partition("?")
    trimmed = base.rstrip("/")
    cut = trimmed.rfind("/")
    if cut < 0 or "://" not in trimmed[:cut]:
        raise BootstrapError("postgres URL lacks a database path segment", EXIT_USAGE)
    rebuilt = f"{trimmed[:cut]}/{database}"
    if sep:
        rebuilt = f"{rebuilt}?{query}"
    return rebuilt


def parse_pg_url(raw_url: str) -> PgConnParams:
    """Parse a postgres:// URL without ever echoing credentials in errors."""
    if "\n" in raw_url or "\r" in raw_url or "\x00" in raw_url:
        raise BootstrapError("PostgreSQL URL contains control characters", EXIT_USAGE)
    text = raw_url.strip()
    if not text:
        raise BootstrapError("empty PostgreSQL URL", EXIT_USAGE)
    parsed = urlsplit(text)
    if parsed.scheme not in URL_SCHEMES:
        raise BootstrapError(
            f"unsupported URL scheme {parsed.scheme!r}; expected postgres or postgresql",
            EXIT_USAGE,
        )
    if not parsed.hostname:
        raise BootstrapError("PostgreSQL URL is missing a host", EXIT_USAGE)
    if not parsed.username:
        raise BootstrapError("PostgreSQL URL is missing a user", EXIT_USAGE)
    port = parsed.port if parsed.port is not None else 5432
    database = parsed.path.lstrip("/")
    if not database:
        raise BootstrapError("PostgreSQL URL is missing a database name", EXIT_USAGE)
    query_pairs = tuple(parse_qsl(parsed.query, keep_blank_values=True))
    return PgConnParams(
        host=parsed.hostname,
        port=port,
        user=unquote(parsed.username),
        password=unquote(parsed.password or ""),
        database=database,
        query=query_pairs,
        raw_url=text,
    )


def load_url(
    url_file: Path | None,
    env: Mapping[str, str] | None = None,
) -> PgConnParams:
    """Load and parse the PostgreSQL URL from `--url-file` or `AI_MEMORY_TEST_POSTGRES_URL`."""
    src_env = os.environ if env is None else env
    if url_file is not None:
        # Open once with O_NOFOLLOW and fstat the descriptor (zero TOCTOU, #3883 F4).
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(url_file), open_flags)
        except OSError as exc:
            raise BootstrapError(
                f"cannot open url-file {url_file}: {type(exc).__name__}",
                EXIT_USAGE,
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BootstrapError(
                    f"url-file {url_file} is not a regular file",
                    EXIT_USAGE,
                )
            if st.st_mode & FORBIDDEN_MODE_BITS:
                raise BootstrapError(
                    f"url-file {url_file} has insecure mode {stat.S_IMODE(st.st_mode):04o} (must be 0600 or stricter)",
                    EXIT_USAGE,
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                total += len(chunk)
                if total > 16384:
                    raise BootstrapError(f"url-file {url_file} exceeds 16 KiB limit", EXIT_USAGE)
                chunks.append(chunk)
        except OSError as exc:
            raise BootstrapError(
                f"cannot read url-file {url_file}: {type(exc).__name__}",
                EXIT_ERROR,
            ) from exc
        finally:
            os.close(fd)
        raw = b"".join(chunks).decode("utf-8").strip()
        return parse_pg_url(raw)

    raw_env = src_env.get(ENV_POSTGRES_URL, "").strip()
    if not raw_env:
        raise BootstrapError(
            f"neither --url-file nor {ENV_POSTGRES_URL} is set",
            EXIT_USAGE,
        )
    return parse_pg_url(raw_env)


def build_libpq_env(
    params: PgConnParams,
    database: str,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a subprocess environment passing connection details via libpq vars only."""
    env = dict(os.environ if base_env is None else base_env)
    for var in LIBPQ_STRIP_VARS:
        env.pop(var, None)
    env["PGHOST"] = params.host
    env["PGPORT"] = str(params.port)
    env["PGUSER"] = params.user
    if params.password:
        env["PGPASSWORD"] = params.password
    env["PGDATABASE"] = database
    for key, val in params.query:
        mapped = QUERY_TO_LIBPQ.get(key)
        if mapped is not None and val:
            env[mapped] = val
    return env


def run_psql(
    params: PgConnParams,
    database: str,
    sql: str,
    *,
    tuples_only: bool = False,
    timeout: int = PSQL_TIMEOUT_SECS,
) -> subprocess.CompletedProcess[str]:
    """Execute SQL via `psql` over stdin using libpq env vars (zero secrets on argv)."""
    cmd = ["psql", "-X", "-v", "ON_ERROR_STOP=1"]
    if tuples_only:
        cmd.extend(["-q", "-t", "-A"])
    env = build_libpq_env(params, database)
    try:
        return subprocess.run(
            cmd,
            input=sql,
            text=True,
            capture_output=True,
            env=env,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BootstrapError("psql executable not found on PATH", EXIT_ERROR) from exc
    except subprocess.TimeoutExpired as exc:
        raise BootstrapError(
            f"psql timed out after {timeout}s on database {database}",
            EXIT_ERROR,
        ) from exc


def run_psql_checked(
    params: PgConnParams,
    database: str,
    sql: str,
    context: str,
    *,
    tuples_only: bool = False,
    timeout: int = PSQL_TIMEOUT_SECS,
) -> str:
    """Run `psql` and fail closed with redacted stderr on non-zero exit."""
    proc = run_psql(params, database, sql, tuples_only=tuples_only, timeout=timeout)
    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout or "").strip())
        if len(detail) > 600:
            detail = detail[-600:]
        raise BootstrapError(
            f"{context} failed on {database} (exit {proc.returncode}): {detail}",
            EXIT_ERROR,
        )
    return proc.stdout


def ensure_age_graph(params: PgConnParams, template_db: str) -> None:
    """Provision `age` and `vector` extensions and the `memory_graph` AGE graph."""
    run_psql_checked(
        params,
        template_db,
        "CREATE EXTENSION IF NOT EXISTS age;\nCREATE EXTENSION IF NOT EXISTS vector;\n",
        "create extensions age/vector",
    )
    age_sql = (
        "LOAD 'age';\n"
        "SET search_path = ag_catalog, \"$user\", public;\n"
        "DO $$\n"
        "BEGIN\n"
        "  IF NOT EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = 'memory_graph') THEN\n"
        "    PERFORM ag_catalog.create_graph('memory_graph');\n"
        "  END IF;\n"
        "END $$;\n"
    )
    run_psql_checked(params, template_db, age_sql, "create AGE memory_graph")


def apply_schema_via_init_bin(
    params: PgConnParams,
    template_db: str,
    init_bin: Path,
    embedding_dim: int,
) -> None:
    """Run `ai-memory schema-init` against the template DB via `AI_MEMORY_STORE_URL` env."""
    if not init_bin.is_file():
        raise BootstrapError(f"init binary not found: {init_bin}", EXIT_USAGE)
    tpl_url = with_database(params.raw_url, template_db)
    env = dict(os.environ)
    env["AI_MEMORY_STORE_URL"] = tpl_url
    env["AI_MEMORY_NO_CONFIG"] = "1"
    cmd = [
        str(init_bin),
        "schema-init",
        "--embedding-dim",
        str(embedding_dim),
        "--json",
    ]
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            env=env,
            timeout=INIT_BIN_TIMEOUT_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BootstrapError(
            f"schema-init timed out after {INIT_BIN_TIMEOUT_SECS}s",
            EXIT_ERROR,
        ) from exc
    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout or "").strip())
        raise BootstrapError(
            f"schema-init failed (exit {proc.returncode}): {detail[-600:]}",
            EXIT_ERROR,
        )


def verify_template_schema(
    params: PgConnParams,
    template_db: str,
    *,
    require_migrated: bool = True,
) -> int:
    """Verify the template DB has age+vector+memory_graph (and v109 schema when migrated)."""
    if require_migrated:
        sql = (
            "SELECT COALESCE(MAX(version), 0) FROM public.schema_version;\n"
            "SELECT count(*) FROM pg_extension WHERE extname IN ('age', 'vector');\n"
            "SELECT count(*) FROM ag_catalog.ag_graph WHERE name = 'memory_graph';\n"
            "SELECT count(*) FROM public.sync_seq_counter WHERE id = 1;\n"
        )
    else:
        sql = (
            "SELECT 0;\n"
            "SELECT count(*) FROM pg_extension WHERE extname IN ('age', 'vector');\n"
            "SELECT count(*) FROM ag_catalog.ag_graph WHERE name = 'memory_graph';\n"
            "SELECT 0;\n"
        )
    out = run_psql_checked(
        params, template_db, sql, "verify template schema", tuples_only=True
    )
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if len(lines) != 4:
        raise BootstrapError(
            f"unexpected verification output from {template_db}: {lines!r}",
            EXIT_ERROR,
        )
    version, ext_cnt, graph_cnt, counter_cnt = (int(v) for v in lines)
    if ext_cnt != 2:
        raise BootstrapError(
            f"template {template_db} missing age/vector extension (found {ext_cnt}/2)",
            EXIT_ERROR,
        )
    if graph_cnt != 1:
        raise BootstrapError(
            f"template {template_db} missing AGE memory_graph",
            EXIT_ERROR,
        )
    if require_migrated:
        if version < CURRENT_SCHEMA_VERSION:
            raise BootstrapError(
                f"template {template_db} schema_version={version}, expected >= {CURRENT_SCHEMA_VERSION}",
                EXIT_ERROR,
            )
        if counter_cnt != 1:
            raise BootstrapError(
                f"template {template_db} missing sync_seq_counter row 1",
                EXIT_ERROR,
            )
    return version


def check_connection_budget(params: PgConnParams, maint_db: str, slots: int) -> tuple[int, int]:
    """Read `(active_conns, max_conns)` from PostgreSQL; warn if headroom is tight."""
    out = run_psql_checked(
        params,
        maint_db,
        "SELECT (SELECT count(*) FROM pg_stat_activity), current_setting('max_connections')::int;",
        "check connection budget",
        tuples_only=True,
    )
    parts = out.strip().split("|")
    if len(parts) != 2:
        raise BootstrapError(f"unexpected connection budget response: {out!r}", EXIT_ERROR)
    active, max_conns = int(parts[0]), int(parts[1])
    if max_conns - active < RESERVED_SERVER_CONNS:
        raise BootstrapError(
            f"insufficient PostgreSQL connection headroom: active={active}, max_connections={max_conns} "
            f"(need at least {RESERVED_SERVER_CONNS} free before bootstrapping {slots} slots)",
            EXIT_ERROR,
        )
    return active, max_conns


def create_database_from_template(
    params: PgConnParams,
    maint_db: str,
    target_db: str,
    template_db: str,
    connection_limit: int | None = None,
) -> None:
    """Create `target_db` from `template_db` with bounded retries on transient `55006`."""
    limit_clause = ""
    if connection_limit is not None:
        if connection_limit < 1 or connection_limit > 256:
            raise BootstrapError(
                f"invalid connection_limit {connection_limit}", EXIT_USAGE
            )
        limit_clause = f" CONNECTION LIMIT {connection_limit}"
    sql = (
        f"CREATE DATABASE {quote_ident(target_db)} "
        f"TEMPLATE {quote_ident(template_db)}{limit_clause};"
    )
    last_err = ""
    for attempt in range(1, CLONE_RETRY_ATTEMPTS + 1):
        proc = run_psql(params, maint_db, sql)
        if proc.returncode == 0:
            return
        last_err = redact_text((proc.stderr or proc.stdout or "").strip())
        if "is being accessed by other users" in last_err and attempt < CLONE_RETRY_ATTEMPTS:
            time.sleep(CLONE_RETRY_BACKOFF_SECS * attempt)
            continue
        break
    raise BootstrapError(
        f"CREATE DATABASE {target_db} TEMPLATE {template_db} failed: {last_err[-400:]}",
        EXIT_ERROR,
    )


def _db_age_sql_expr() -> str:
    """SQL expression estimating a database's age in seconds (`-1` when unknown)."""
    return (
        "COALESCE("
        "  CASE WHEN current_setting('is_superuser') = 'on' "
        "       THEN EXTRACT(EPOCH FROM (now() - (pg_stat_file('base/' || d.oid || '/PG_VERSION', true)).modification)) "
        "  END, "
        "  EXTRACT(EPOCH FROM (now() - s.stats_reset)), "
        "  -1"
        ")::bigint"
    )


def _drop_validated_database(
    params: PgConnParams,
    maint_db: str,
    db_name: str,
    *,
    force: bool = False,
) -> None:
    """Drop an already-validated database; restores template lock flags if DROP fails."""
    probe_sql = (
        "SELECT datistemplate::text || '|' || datallowconn::text "
        f"FROM pg_database WHERE datname = '{db_name}';"
    )
    probe = run_psql(params, maint_db, probe_sql, tuples_only=True)
    probe_state = probe.stdout.strip() if probe.returncode == 0 else ""
    was_locked_template = probe_state == "true|false"
    was_template = probe_state in ("true|false", "true|true")

    if was_template:
        run_psql(
            params,
            maint_db,
            f"ALTER DATABASE {quote_ident(db_name)} WITH IS_TEMPLATE = false;",
        )
    elif probe.returncode != 0:
        # Fallback if the state probe failed: unlock only when marked datistemplate.
        unlock_sql = (
            "DO $$\n"
            "BEGIN\n"
            f"  IF EXISTS (SELECT 1 FROM pg_database WHERE datname = '{db_name}' AND datistemplate) THEN\n"
            f"    EXECUTE 'ALTER DATABASE {quote_ident(db_name)} WITH IS_TEMPLATE = false';\n"
            "  END IF;\n"
            "END $$;\n"
        )
        run_psql(params, maint_db, unlock_sql)

    drop_sql = (
        f"DROP DATABASE IF EXISTS {quote_ident(db_name)} WITH (FORCE);"
        if force
        else f"DROP DATABASE IF EXISTS {quote_ident(db_name)};"
    )
    last_err = ""
    for attempt in range(1, DROP_RETRY_ATTEMPTS + 1):
        proc = run_psql(params, maint_db, drop_sql)
        if proc.returncode == 0:
            return
        last_err = redact_text((proc.stderr or proc.stdout or "").strip())
        if not force and "is being accessed by other users" in last_err and attempt < DROP_RETRY_ATTEMPTS:
            time.sleep(DROP_RETRY_BACKOFF_SECS * attempt)
            continue
        break

    # Restore template lock flags before failing so a busy/failed DROP never
    # leaves a cached or active template poisoned (datistemplate=false).
    if was_locked_template or (not force and is_cached_template_db(db_name)):
        run_psql(
            params,
            maint_db,
            f"ALTER DATABASE {quote_ident(db_name)} WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;",
        )
    elif was_template:
        run_psql(
            params,
            maint_db,
            f"ALTER DATABASE {quote_ident(db_name)} WITH IS_TEMPLATE = true;",
        )

    raise BootstrapError(
        f"DROP DATABASE {db_name} failed: {last_err[-400:]}",
        EXIT_ERROR,
    )


def drop_database(
    params: PgConnParams,
    maint_db: str,
    db_name: str,
    *,
    force: bool = False,
) -> None:
    """Drop a managed database; unlocks template flag if needed and restores on failure."""
    validate_managed_db_name(db_name, "drop target", port=params.port)
    _drop_validated_database(params, maint_db, db_name, force=force)


def set_synchronous_commit_off(
    params: PgConnParams,
    maint_db: str,
    db_name: str,
) -> None:
    """Disable synchronous WAL flush on ONE validated ephemeral CI test database only.

    PostgreSQL `CREATE DATABASE ... TEMPLATE` does not copy `pg_db_role_setting`
    database-level GUCs, so this must be applied to every newly cloned slot DB
    as well as freshly created template/CI databases. Protected live databases
    (`PROTECTED_DBS`: operator live DB, shared live store, `postgres`,
    `template0`, `template1`) are refused unconditionally before any SQL is
    emitted.
    """
    validate_ephemeral_db_name(db_name, "synchronous_commit=off target", port=params.port)
    run_psql_checked(
        params,
        maint_db,
        f"ALTER DATABASE {quote_ident(db_name)} SET synchronous_commit = off;",
        f"set synchronous_commit=off on {db_name}",
    )


def template_is_locked(
    params: PgConnParams,
    maint_db: str,
    template_db: str,
) -> bool:
    """True iff `template_db` exists with `datistemplate = true` and `datallowconn = false`."""
    validate_managed_db_name(template_db, "template", port=params.port, kind="template")
    sql = (
        "SELECT datistemplate::text || '|' || datallowconn::text "
        f"FROM pg_database WHERE datname = '{template_db}';"
    )
    out = run_psql_checked(
        params,
        maint_db,
        sql,
        f"inspect template {template_db}",
        tuples_only=True,
    ).strip()
    return out == "true|false"


def list_cached_templates_with_age(
    params: PgConnParams,
    maint_db: str,
) -> list[tuple[str, int]]:
    """List migration-hash cached templates with estimated age in seconds (`-1` if unknown)."""
    sql = (
        f"SELECT d.datname, {_db_age_sql_expr()} AS age_secs "
        "FROM pg_database d "
        "LEFT JOIN pg_stat_database s ON s.datid = d.oid "
        f"WHERE starts_with(d.datname, '{CACHED_TEMPLATE_PREFIX}') "
        "ORDER BY d.datname;"
    )
    out = run_psql_checked(params, maint_db, sql, "list cached templates", tuples_only=True)
    result: list[tuple[str, int]] = []
    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("|")
        if len(parts) != 2:
            continue
        db_name = parts[0].strip()
        if not CACHED_TEMPLATE_RE.match(db_name):
            continue
        try:
            age_secs = int(parts[1].strip())
        except ValueError:
            age_secs = -1
        result.append((db_name, age_secs))
    return result


def list_cached_templates(
    params: PgConnParams,
    maint_db: str,
) -> list[str]:
    """List existing migration-hash cached template databases (`ai_memory_tpl_m_<sha12>`)."""
    return [db for db, _age in list_cached_templates_with_age(params, maint_db)]


def prune_stale_cached_templates(
    params: PgConnParams,
    maint_db: str,
    keep_template: str,
    *,
    min_age_hours: float = CACHED_TEMPLATE_PRUNE_MIN_AGE_HOURS,
) -> tuple[list[str], list[str], list[str]]:
    """Drop stale older `ai_memory_tpl_m_*` templates (never `keep_template`, never FORCE).

    Because locked templates have `ALLOW_CONNECTIONS = false`, a concurrent CI job
    on an older commit has 0 open connections to its template between slot cloning
    and `acquire_ddl_isolated()`. Therefore any template younger than `min_age_hours`
    (default 6h, well above max CI job duration) or with unknown age (`< 0`) is
    skipped fail-safe. Busy templates (`is being accessed by other users`) are also
    skipped cleanly and restored to locked template state by `drop_database`.
    """
    validate_managed_db_name(keep_template, "keep template", port=params.port, kind="template")
    if (
        isinstance(min_age_hours, bool)
        or not isinstance(min_age_hours, (int, float))
        or not math.isfinite(min_age_hours)
        or min_age_hours <= 0
    ):
        raise BootstrapError(
            f"invalid min_age_hours {min_age_hours!r}: must be a finite positive number",
            EXIT_USAGE,
        )
    cutoff_secs = int(min_age_hours * 3600)
    dropped: list[str] = []
    skipped_busy: list[str] = []
    skipped_young: list[str] = []
    for db, age_secs in list_cached_templates_with_age(params, maint_db):
        if db == keep_template:
            continue
        if age_secs < 0 or age_secs < cutoff_secs:
            skipped_young.append(db)
            continue
        try:
            drop_database(params, maint_db, db, force=False)
            dropped.append(db)
        except BootstrapError as exc:
            if "is being accessed by other users" in str(exc):
                skipped_busy.append(db)
            else:
                raise
    return dropped, skipped_busy, skipped_young


def drop_ephemeral_database(
    params: PgConnParams,
    maint_db: str,
    db_name: str,
    *,
    force: bool = False,
) -> None:
    """Drop a validated leaked ephemeral CI database (GC path); restores template lock on failure."""
    validate_gc_target_db_name(db_name, port=params.port)
    _drop_validated_database(params, maint_db, db_name, force=force)


def list_matching_dbs(
    params: PgConnParams,
    maint_db: str,
    prefix: str,
) -> list[str]:
    """List databases whose name starts with `prefix`."""
    validate_prefix(prefix)
    # `prefix` is strictly [a-z0-9_]+ so SQL literal interpolation is safe.
    sql = (
        "SELECT datname FROM pg_database "
        f"WHERE starts_with(datname, '{prefix}_') ORDER BY datname;"
    )
    out = run_psql_checked(params, maint_db, sql, "list matching databases", tuples_only=True)
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def format_env_exports(
    prefix: str,
    slots: int,
    template_db: str,
    run_id: str,
) -> list[tuple[str, str]]:
    """Return non-secret pool environment pairs to export."""
    return [
        (ENV_POOL_PREFIX, prefix),
        (ENV_POOL_SLOTS, str(slots)),
        (ENV_POOL_TEMPLATE, template_db),
        (ENV_POOL_RUN_ID, run_id),
    ]


def _build_and_lock_template(
    params: PgConnParams,
    maint_db: str,
    target_db: str,
    *,
    init_bin: str,
    embedding_dim: int,
) -> int:
    """Create, tune, provision, verify, and lock one template DB."""
    validate_managed_db_name(target_db, "template", port=params.port, kind="template")
    run_psql_checked(
        params,
        maint_db,
        f"CREATE DATABASE {quote_ident(target_db)};",
        f"create template {target_db}",
    )
    set_synchronous_commit_off(params, maint_db, target_db)
    ensure_age_graph(params, target_db)
    if init_bin:
        apply_schema_via_init_bin(
            params, target_db, Path(init_bin), embedding_dim
        )
    schema_ver = verify_template_schema(
        params, target_db, require_migrated=bool(init_bin)
    )
    run_psql_checked(
        params,
        maint_db,
        f"ALTER DATABASE {quote_ident(target_db)} WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;",
        f"lock template {target_db}",
    )
    return schema_ver


def _ensure_cached_template(
    params: PgConnParams,
    maint_db: str,
    cached_db: str,
    run_id: str,
    *,
    init_bin: str,
    embedding_dim: int,
    force_recreate: bool,
) -> tuple[int, bool]:
    """Reuse or atomically build+promote `cached_db`; returns `(schema_ver, cache_hit)`."""
    validate_managed_db_name(cached_db, "cached template", port=params.port, kind="template")
    if not force_recreate and template_is_locked(params, maint_db, cached_db):
        return (CURRENT_SCHEMA_VERSION if init_bin else 0), True

    if force_recreate:
        drop_database(params, maint_db, cached_db, force=True)

    build_db = build_template_db_name(run_id)
    drop_database(params, maint_db, build_db, force=force_recreate)
    try:
        schema_ver = _build_and_lock_template(
            params,
            maint_db,
            build_db,
            init_bin=init_bin,
            embedding_dim=embedding_dim,
        )
        rename_sql = f"ALTER DATABASE {quote_ident(build_db)} RENAME TO {quote_ident(cached_db)};"
        proc = run_psql(params, maint_db, rename_sql)
        if proc.returncode == 0:
            return schema_ver, False
        detail = redact_text((proc.stderr or proc.stdout or "").strip())
        detail_lower = detail.lower()
        winner_locked = False
        if "already exists" in detail_lower or "pg_database_datname_index" in detail_lower:
            winner_locked = template_is_locked(params, maint_db, cached_db)
            if not winner_locked:
                raise BootstrapError(
                    f"concurrent cached template {cached_db} exists but is not locked",
                    EXIT_ERROR,
                )
        else:
            try:
                winner_locked = template_is_locked(params, maint_db, cached_db)
            except BootstrapError:
                winner_locked = False
        if winner_locked:
            # Concurrent runner promoted the identical migration-hash template first
            # (SQLSTATE 42P04 "already exists" or 23505 "pg_database_datname_index").
            drop_database(params, maint_db, build_db, force=True)
            return schema_ver, True
        raise BootstrapError(
            f"promote cached template {build_db} -> {cached_db} failed (exit {proc.returncode}): {detail[-400:]}",
            EXIT_ERROR,
        )
    except BootstrapError:
        try:
            drop_database(params, maint_db, build_db, force=True)
        except BootstrapError as cleanup_exc:
            wa.err(
                f"pg_pool_bootstrap: cleanup of {build_db} failed: "
                f"{redact_text(str(cleanup_exc))}"
            )
        raise


def cmd_setup(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    params = load_url(Path(args.url_file) if args.url_file else None)
    run_id = sanitize_run_id(args.run_id)
    slots = validate_slots(args.slots)
    prefix = validate_prefix(args.prefix) if args.prefix else default_pool_prefix(run_id)
    slot_dbs = [slot_db_name(prefix, i, port=params.port) for i in range(slots)]
    extra_sync_off_dbs = [
        validate_ephemeral_db_name(extra_db, "synchronous_commit=off target", port=params.port)
        for extra_db in (getattr(args, "sync_off_db", None) or [])
    ]
    maint_db = "postgres"

    active_conns, max_conns = check_connection_budget(params, maint_db, slots)

    # Clean any stale same-run slots before creating fresh ones.
    for db in slot_dbs:
        drop_database(params, maint_db, db, force=args.force_recreate)

    t_tpl = time.monotonic()
    cache_hit = False
    if args.cache_template:
        digest = compute_migration_digest(
            Path(args.repo_root),
            schema_version=CURRENT_SCHEMA_VERSION,
            embedding_dim=args.embedding_dim,
            migrated=bool(args.init_bin),
        )
        template_db = cached_template_db_name(digest)
        schema_ver, cache_hit = _ensure_cached_template(
            params,
            maint_db,
            template_db,
            run_id,
            init_bin=args.init_bin,
            embedding_dim=args.embedding_dim,
            force_recreate=args.force_recreate,
        )
    else:
        template_db = template_db_name(run_id)
        drop_database(params, maint_db, template_db, force=args.force_recreate)
        schema_ver = _build_and_lock_template(
            params,
            maint_db,
            template_db,
            init_bin=args.init_bin,
            embedding_dim=args.embedding_dim,
        )
    tpl_elapsed = time.monotonic() - t_tpl

    # 4. Clone N pre-migrated slot DBs and set synchronous_commit = off on each
    # (PostgreSQL CREATE DATABASE ... TEMPLATE does not copy pg_db_role_setting).
    t_clone = time.monotonic()
    for db in slot_dbs:
        create_database_from_template(
            params,
            maint_db,
            db,
            template_db,
            connection_limit=args.connection_limit,
        )
        set_synchronous_commit_off(params, maint_db, db)
    for extra_db in extra_sync_off_dbs:
        set_synchronous_commit_off(params, maint_db, extra_db)
    clone_elapsed = time.monotonic() - t_clone
    total_elapsed = time.monotonic() - t0

    exports = format_env_exports(prefix, slots, template_db, run_id)
    if args.env_file:
        env_path = Path(args.env_file)
        if env_path.is_symlink():
            raise BootstrapError(f"refusing symlink for --env-file: {env_path}", EXIT_USAGE)
        with env_path.open("a", encoding="utf-8") as fh:
            for key, val in exports:
                fh.write(f"{key}={val}\n")

    if args.emit_env:
        for key, val in exports:
            wa.out(f"{key}={val}")
    else:
        wa.out(
            f"pg_pool_bootstrap setup ok: run_id={run_id} template={template_db} "
            f"cache_hit={int(cache_hit)} prefix={prefix} slots={slots} schema_v={schema_ver} "
            f"conns={active_conns}/{max_conns} "
            f"template_s={tpl_elapsed:.2f} clone_s={clone_elapsed:.2f} total_s={total_elapsed:.2f}"
        )
    return EXIT_OK


def cmd_teardown(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    params = load_url(Path(args.url_file) if args.url_file else None)
    raw_run_id = args.run_id or os.environ.get(ENV_POOL_RUN_ID, "")
    if not raw_run_id:
        raise BootstrapError(
            f"teardown requires --run-id or {ENV_POOL_RUN_ID}", EXIT_USAGE
        )
    run_id = sanitize_run_id(raw_run_id)
    raw_prefix = args.prefix or os.environ.get(ENV_POOL_PREFIX, "") or default_pool_prefix(run_id)
    prefix = validate_prefix(raw_prefix)
    if args.slots is not None:
        raw_slots = args.slots
    else:
        env_slots = os.environ.get(ENV_POOL_SLOTS, str(DEFAULT_SLOTS)).strip()
        try:
            raw_slots = int(env_slots)
        except ValueError as exc:
            raise BootstrapError(
                f"invalid {ENV_POOL_SLOTS}={env_slots!r}: must be an integer",
                EXIT_USAGE,
            ) from exc
    slots = validate_slots(raw_slots)
    template_db = args.template or os.environ.get(ENV_POOL_TEMPLATE, "") or template_db_name(run_id)
    validate_managed_db_name(template_db, "template", port=params.port, kind="template")
    maint_db = "postgres"

    dropped: list[str] = []
    errors: list[str] = []

    # 1. Drop all configured slot DBs.
    for i in range(slots):
        db = slot_db_name(prefix, i, port=params.port)
        try:
            drop_database(params, maint_db, db, force=args.force)
            dropped.append(db)
        except BootstrapError as exc:
            errors.append(str(exc))

    # 2. Drop any on-demand DDL-isolated clones for this prefix.
    try:
        candidates = list_matching_dbs(params, maint_db, prefix)
    except BootstrapError as exc:
        candidates = []
        errors.append(str(exc))
    for db in candidates:
        if is_ddl_clone_for_prefix(prefix, db):
            try:
                drop_database(params, maint_db, db, force=args.force)
                dropped.append(db)
            except BootstrapError as exc:
                errors.append(str(exc))

    # 3. Cached migration-hash templates are kept across runs while stale older
    # cached templates are pruned; uncached per-run templates are dropped.
    pruned_stale: list[str] = []
    skipped_busy: list[str] = []
    skipped_young: list[str] = []
    template_kept = False
    if is_cached_template_db(template_db) and not getattr(args, "drop_cached_template", False):
        template_kept = True
        try:
            pruned_stale, skipped_busy, skipped_young = prune_stale_cached_templates(
                params, maint_db, keep_template=template_db
            )
            dropped.extend(pruned_stale)
        except BootstrapError as exc:
            errors.append(str(exc))
    else:
        try:
            drop_database(params, maint_db, template_db, force=args.force)
            dropped.append(template_db)
        except BootstrapError as exc:
            errors.append(str(exc))

    elapsed = time.monotonic() - t0
    if errors:
        for err in errors:
            wa.err(f"pg_pool_bootstrap teardown error: {err}")
        return EXIT_ERROR
    wa.out(
        f"pg_pool_bootstrap teardown ok: run_id={run_id} dropped={len(dropped)} "
        f"template={template_db} template_kept={int(template_kept)} "
        f"pruned_stale={len(pruned_stale)} skipped_busy={len(skipped_busy)} "
        f"skipped_young={len(skipped_young)} total_s={elapsed:.2f}"
    )
    return EXIT_OK


def cmd_gc(args: argparse.Namespace) -> int:
    """OPS-HYG-5: safely drop idle leaked ephemeral CI test databases older than N hours."""
    t0 = time.monotonic()
    older_than_hours = args.older_than_hours
    if (
        isinstance(older_than_hours, bool)
        or not isinstance(older_than_hours, (int, float))
        or not math.isfinite(older_than_hours)
        or older_than_hours <= 0
    ):
        raise BootstrapError(
            f"--older-than-hours must be a finite positive number, got {older_than_hours!r}",
            EXIT_USAGE,
        )
    cutoff_secs = int(older_than_hours * 3600)
    keep_template = (args.keep_template or "").strip()
    if keep_template:
        validate_managed_db_name(keep_template, "keep-template", kind="template")

    params = load_url(Path(args.url_file) if args.url_file else None)
    maint_db = "postgres"
    protected_sql = ", ".join(f"'{db}'" for db in sorted(PROTECTED_DBS))
    sql = (
        f"SELECT d.datname, {_db_age_sql_expr()} AS age_secs, "
        "(SELECT count(*) FROM pg_stat_activity a WHERE a.datname = d.datname) AS active_conns "
        "FROM pg_database d "
        "LEFT JOIN pg_stat_database s ON s.datid = d.oid "
        f"WHERE d.datname NOT IN ({protected_sql}) "
        "ORDER BY d.datname;"
    )
    out = run_psql_checked(params, maint_db, sql, "gc list databases", tuples_only=True)

    dropped: list[str] = []
    skipped_active: list[str] = []
    skipped_young: list[str] = []
    skipped_protected: list[str] = []
    errors: list[str] = []

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("|")
        if len(parts) != 3:
            continue
        db_name = parts[0].strip()
        try:
            age_secs = int(parts[1].strip())
            active_conns = int(parts[2].strip())
        except ValueError:
            continue
        if not is_gc_eligible_db_name(db_name):
            skipped_protected.append(db_name)
            continue
        if keep_template and db_name == keep_template:
            skipped_young.append(db_name)
            continue
        if active_conns > 0:
            skipped_active.append(db_name)
            continue
        if age_secs < 0 or age_secs < cutoff_secs:
            skipped_young.append(db_name)
            continue
        if args.dry_run:
            dropped.append(db_name)
            wa.out(f"pg_pool_bootstrap gc dry-run: would drop {db_name} (age_s={age_secs})")
            continue
        try:
            drop_ephemeral_database(params, maint_db, db_name, force=False)
            dropped.append(db_name)
        except BootstrapError as exc:
            if "is being accessed by other users" in str(exc):
                skipped_active.append(db_name)
            else:
                errors.append(str(exc))

    elapsed = time.monotonic() - t0
    if errors:
        for err in errors:
            wa.err(f"pg_pool_bootstrap gc error: {err}")
        return EXIT_ERROR
    wa.out(
        f"pg_pool_bootstrap gc ok: dry_run={int(args.dry_run)} older_than_h={older_than_hours:g} "
        f"dropped={len(dropped)} skipped_active={len(skipped_active)} "
        f"skipped_young={len(skipped_young)} skipped_other={len(skipped_protected)} "
        f"total_s={elapsed:.2f}"
    )
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    params = load_url(Path(args.url_file) if args.url_file else None)
    raw_run_id = args.run_id or os.environ.get(ENV_POOL_RUN_ID, "")
    raw_prefix = args.prefix or os.environ.get(ENV_POOL_PREFIX, "")
    if not raw_prefix:
        if not raw_run_id:
            raise BootstrapError("status requires --prefix or --run-id", EXIT_USAGE)
        raw_prefix = default_pool_prefix(raw_run_id)
    prefix = validate_prefix(raw_prefix)
    maint_db = "postgres"
    dbs = list_matching_dbs(params, maint_db, prefix)
    active, max_conns = check_connection_budget(params, maint_db, 1)
    wa.out(f"prefix={prefix} databases={len(dbs)} conns={active}/{max_conns}")
    for db in dbs:
        wa.out(f"  {db}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pg_pool_bootstrap.py",
        description="Bootstrap and teardown pre-migrated PgTestPool template + slot databases.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="Create pre-migrated template DB and N slot clones.")
    p_setup.add_argument("--run-id", required=True, help="Unique run identifier (<= 24 chars [a-z0-9_]).")
    p_setup.add_argument("--slots", type=int, default=DEFAULT_SLOTS, help=f"Number of slot DBs (default {DEFAULT_SLOTS}).")
    p_setup.add_argument("--prefix", default="", help="Slot DB prefix (default ai_memory_p_<run_id>; e.g. ai_memory).")
    p_setup.add_argument("--url-file", default="", help="Path to 0600 file holding base postgres URL.")
    p_setup.add_argument("--repo-root", default=str(REPO_ROOT_DEFAULT), help="Repository root containing schema/migrations.")
    p_setup.add_argument("--init-bin", default="", help="Optional path to compiled ai-memory binary for schema-init.")
    p_setup.add_argument("--embedding-dim", type=int, default=DEFAULT_EMBEDDING_DIM, help="Embedding column dimension.")
    p_setup.add_argument("--connection-limit", type=int, default=None, help="Optional per-slot CONNECTION LIMIT.")
    p_setup.add_argument("--cache-template", action="store_true", help="Reuse or atomically build migration-hash cached template ai_memory_tpl_m_<sha12>.")
    p_setup.add_argument("--sync-off-db", action="append", default=[], help="Additional validated ephemeral CI database (e.g. $CI_FED_DB) to set synchronous_commit = off.")
    p_setup.add_argument("--emit-env", action="store_true", help="Print KEY=VAL exports to stdout (no credentials).")
    p_setup.add_argument("--env-file", default="", help="Append KEY=VAL exports to this env file path (no credentials).")
    p_setup.add_argument("--force-recreate", action="store_true", help="Force-drop pre-existing same-run DBs before setup.")
    p_setup.set_defaults(func=cmd_setup)

    p_td = sub.add_parser("teardown", help="Drop slot DBs, DDL clones, and template DB for a run.")
    p_td.add_argument("--run-id", default="", help="Run identifier (defaults to AI_MEMORY_PG_POOL_RUN_ID).")
    p_td.add_argument("--prefix", default="", help="Slot prefix (defaults to AI_MEMORY_PG_POOL_PREFIX).")
    p_td.add_argument("--slots", type=int, default=None, help="Slot count (defaults to AI_MEMORY_PG_POOL_SLOTS).")
    p_td.add_argument("--template", default="", help="Template DB name (defaults to AI_MEMORY_PG_POOL_TEMPLATE).")
    p_td.add_argument("--url-file", default="", help="Path to 0600 file holding base postgres URL.")
    p_td.add_argument("--force", action="store_true", help="Use DROP DATABASE ... WITH (FORCE) on teardown.")
    p_td.add_argument("--drop-cached-template", action="store_true", help="Also drop a migration-hash cached template instead of preserving it.")
    p_td.set_defaults(func=cmd_teardown)

    p_gc = sub.add_parser("gc", help="Safely drop idle leaked ephemeral CI test databases older than N hours.")
    p_gc.add_argument("--older-than-hours", type=float, default=DEFAULT_GC_OLDER_THAN_HOURS, help=f"Minimum database age in hours before dropping (default {DEFAULT_GC_OLDER_THAN_HOURS:g}).")
    p_gc.add_argument("--keep-template", default="", help="Optional cached template DB name to always preserve.")
    p_gc.add_argument("--url-file", default="", help="Path to 0600 file holding base postgres URL.")
    p_gc.add_argument("--dry-run", action="store_true", help="List eligible leaked databases without dropping them.")
    p_gc.set_defaults(func=cmd_gc)

    p_st = sub.add_parser("status", help="Show active slot databases and server connection headroom.")
    p_st.add_argument("--run-id", default="", help="Run identifier.")
    p_st.add_argument("--prefix", default="", help="Slot prefix.")
    p_st.add_argument("--url-file", default="", help="Path to 0600 file holding base postgres URL.")
    p_st.set_defaults(func=cmd_status)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except BootstrapError as exc:
        wa.err(f"pg_pool_bootstrap: error: {redact_text(str(exc))}")
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
