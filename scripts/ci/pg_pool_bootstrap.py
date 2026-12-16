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
    fds = []
    try:
        try:
            fds.append(os.open(here, dir_flags))
            opened = os.fstat(fds[0])
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                fds.append(os.open(part, dir_flags, dir_fd=fds[-1]))
            fds.append(os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=fds[-1]))
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(fds[-1]).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(fds[-1], "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        for fd in fds:
            os.close(fd)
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
DEFAULT_PREFIX_BASE = "ai_memory_p_"
SLOT_SEGMENT = "_slot_"
DDL_SEGMENT = "_ddl_"
LANE_DB_PREFIX = "ai_memory_"
OPERATOR_DB = "ai_memory"
SHARED_LIVE_STORE_DB = "ai_memory_" + "test"
SHARED_LIVE_STORE_PORT = 5445

DEFAULT_SLOTS = 10
MIN_SLOTS = 1
MAX_SLOTS = 64
DEFAULT_EMBEDDING_DIM = 384
CURRENT_SCHEMA_VERSION = 109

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
IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
RUN_ID_RE = re.compile(r"^[a-z0-9_]{1,32}$")
PREFIX_RE = re.compile(r"^ai_memory(?:_[a-z0-9_]+)?$")
DDL_SUFFIX_RE = re.compile(r"^[0-9]{10}_[0-9a-f]{8}$")
CRED_REDACT_RE = re.compile(r"://[^/@\s]*@")
CONCURRENTLY_RE = re.compile(
    r"\bCREATE(\s+UNIQUE)?\s+INDEX\s+CONCURRENTLY\b", re.IGNORECASE
)

QUERY_TO_LIBPQ: Mapping[str, str] = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
}

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[2]
SCHEMA_SQL_REL = Path("src/store/postgres_schema.sql")
MIGRATIONS_DIR_REL = Path("migrations/postgres")
EMBEDDING_DIM_PLACEHOLDER = "{EMBEDDING_DIM}"
# Migrations whose sole DDL is an inline CHECK constraint already present in
# `postgres_schema.sql`; `PostgresStore::migrate_v30` and `migrate_v92` probe
# `pg_constraint` before adding them. We mirror that exact catalog guard.
INLINE_CONSTRAINT_MIGRATIONS: Mapping[str, str] = {
    "0012_v0700_metadata_object_check.sql": "memories_metadata_is_object",
    "0049_v92_schema_version_bound.sql": "schema_version_bounded",
}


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
    """Redact credentials in any URL-like substring."""
    return CRED_REDACT_RE.sub("://<redacted>@", text)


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


def validate_managed_db_name(name: str, label: str, port: int | None = None) -> str:
    """Refuse any database name that is not a safe managed test database."""
    raw_bytes = name.encode("utf-8")
    if len(raw_bytes) > IDENT_MAX_BYTES or not IDENT_RE.match(name):
        raise BootstrapError(
            f"invalid {label} database name {name!r}: must be <= {IDENT_MAX_BYTES} bytes matching {IDENT_RE.pattern}",
            EXIT_USAGE,
        )
    if name == OPERATOR_DB:
        raise BootstrapError(
            f"refusing {label} database {name!r}: operator live database",
            EXIT_USAGE,
        )
    if name == SHARED_LIVE_STORE_DB and (port is None or port == SHARED_LIVE_STORE_PORT):
        raise BootstrapError(
            f"refusing {label} database {name!r}: shared live store",
            EXIT_USAGE,
        )
    if not name.startswith(LANE_DB_PREFIX):
        raise BootstrapError(
            f"refusing {label} database {name!r}: must start with {LANE_DB_PREFIX!r}",
            EXIT_USAGE,
        )
    return name


def template_db_name(run_id: str) -> str:
    """Compute the pre-migrated template database name for `run_id`."""
    clean = sanitize_run_id(run_id)
    name = f"{TEMPLATE_PREFIX}{clean}"
    return validate_managed_db_name(name, "template")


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
    return validate_managed_db_name(name, f"slot[{slot}]", port=port)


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
        try:
            st = url_file.lstat()
        except OSError as exc:
            raise BootstrapError(
                f"cannot stat url-file {url_file}: {type(exc).__name__}",
                EXIT_USAGE,
            ) from exc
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
        try:
            raw = url_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise BootstrapError(
                f"cannot read url-file {url_file}: {type(exc).__name__}",
                EXIT_ERROR,
            ) from exc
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
    for var in (
        "PGHOST",
        "PGPORT",
        "PGUSER",
        "PGPASSWORD",
        "PGDATABASE",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGCONNECT_TIMEOUT",
        "PGOPTIONS",
    ):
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


def normalize_migration_sql(sql: str) -> str:
    """Normalize `CREATE [UNIQUE] INDEX CONCURRENTLY` for single-session template bootstrap."""
    return CONCURRENTLY_RE.sub(
        lambda m: f"CREATE{m.group(1) or ''} INDEX",
        sql,
    )


def load_schema_sql_steps(
    repo_root: Path,
    embedding_dim: int = DEFAULT_EMBEDDING_DIM,
) -> list[tuple[str, str]]:
    """Load bundled `postgres_schema.sql` plus sorted `migrations/postgres/*.sql`."""
    schema_path = repo_root / SCHEMA_SQL_REL
    migrations_dir = repo_root / MIGRATIONS_DIR_REL
    if not schema_path.is_file():
        raise BootstrapError(f"missing schema file: {schema_path}", EXIT_USAGE)
    if not migrations_dir.is_dir():
        raise BootstrapError(f"missing migrations directory: {migrations_dir}", EXIT_USAGE)

    steps: list[tuple[str, str]] = []
    schema_sql = schema_path.read_text(encoding="utf-8").replace(
        EMBEDDING_DIM_PLACEHOLDER, str(embedding_dim)
    )
    steps.append((SCHEMA_SQL_REL.as_posix(), schema_sql))

    for mig_path in sorted(migrations_dir.glob("*.sql")):
        mig_sql = normalize_migration_sql(mig_path.read_text(encoding="utf-8"))
        steps.append((mig_path.relative_to(repo_root).as_posix(), mig_sql))
    return steps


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


def apply_schema_via_sql(
    params: PgConnParams,
    template_db: str,
    repo_root: Path,
    embedding_dim: int,
) -> None:
    """Apply `postgres_schema.sql` and all `migrations/postgres/*.sql` into `template_db`."""
    steps = load_schema_sql_steps(repo_root, embedding_dim=embedding_dim)
    base_label, base_sql = steps[0]
    run_psql_checked(params, template_db, base_sql, f"apply {base_label}")

    # Probe inline constraints already materialized by `postgres_schema.sql`
    # (mirrors `PostgresStore::migrate_v30` / `migrate_v92`).
    existing_constraints: set[str] = set()
    if INLINE_CONSTRAINT_MIGRATIONS:
        names_sql = ", ".join(
            f"'{conname}'" for conname in sorted(INLINE_CONSTRAINT_MIGRATIONS.values())
        )
        out = run_psql_checked(
            params,
            template_db,
            f"SELECT conname FROM pg_constraint WHERE conname IN ({names_sql});",
            "probe inline schema constraints",
            tuples_only=True,
        )
        existing_constraints = {ln.strip() for ln in out.splitlines() if ln.strip()}

    # Stream all remaining migrations in one TLS connection, each inside its own
    # transaction block (required by `0054_v97_agent_pubkey_history.sql`'s
    # `LOCK TABLE`, and safe for all normalized index statements on an empty DB).
    script_parts: list[str] = []
    for label, mig_sql in steps[1:]:
        filename = Path(label).name
        inline_constraint = INLINE_CONSTRAINT_MIGRATIONS.get(filename)
        if inline_constraint is not None and inline_constraint in existing_constraints:
            continue
        script_parts.append(f"-- {label}\nBEGIN;\n{mig_sql}\nCOMMIT;\n")

    # Stamp schema_version up to CURRENT_SCHEMA_VERSION and ensure sync_seq_counter row 1.
    script_parts.append(
        "BEGIN;\n"
        f"INSERT INTO public.schema_version (version) VALUES ({CURRENT_SCHEMA_VERSION}) "
        "ON CONFLICT (version) DO NOTHING;\n"
        "INSERT INTO public.sync_seq_counter (id, head, epoch) "
        "VALUES (1, 0, replace(gen_random_uuid()::text, '-', '')) "
        "ON CONFLICT (id) DO UPDATE SET head = 0, node_identity = NULL;\n"
        "COMMIT;\n"
    )
    run_psql_checked(
        params,
        template_db,
        "\n".join(script_parts),
        "apply postgres migration ladder",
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


def drop_database(
    params: PgConnParams,
    maint_db: str,
    db_name: str,
    *,
    force: bool = False,
) -> None:
    """Drop a managed database; unlocks template flag if needed."""
    validate_managed_db_name(db_name, "drop target", port=params.port)
    # Unlock in case it is a template DB (no-op if not exists or not template).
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
    raise BootstrapError(
        f"DROP DATABASE {db_name} failed: {last_err[-400:]}",
        EXIT_ERROR,
    )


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


def cmd_setup(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    params = load_url(Path(args.url_file) if args.url_file else None)
    run_id = sanitize_run_id(args.run_id)
    slots = validate_slots(args.slots)
    prefix = validate_prefix(args.prefix) if args.prefix else default_pool_prefix(run_id)
    template_db = template_db_name(run_id)
    slot_dbs = [slot_db_name(prefix, i, port=params.port) for i in range(slots)]
    maint_db = "postgres"

    active_conns, max_conns = check_connection_budget(params, maint_db, slots)

    # Clean any stale same-run template/slots before creating fresh ones.
    for db in slot_dbs:
        drop_database(params, maint_db, db, force=args.force_recreate)
    drop_database(params, maint_db, template_db, force=args.force_recreate)

    # 1. Create template DB + extensions + AGE graph.
    t_tpl = time.monotonic()
    run_psql_checked(
        params,
        maint_db,
        f"CREATE DATABASE {quote_ident(template_db)};",
        f"create template {template_db}",
    )
    ensure_age_graph(params, template_db)

    # 2. When `--init-bin` is supplied, pre-migrate template DB via the canonical
    # Rust `ai-memory schema-init` binary (100% single source of truth, including
    # all Rust-inline migrations). Otherwise leave the template with extensions +
    # AGE `memory_graph` so each slot's first `PostgresStore::connect()` applies
    # the canonical Rust migration ladder once and every subsequent test reuses
    # that migrated slot via fast TRUNCATE+AGE reset (~8-15 ms).
    if args.init_bin:
        apply_schema_via_init_bin(
            params, template_db, Path(args.init_bin), args.embedding_dim
        )

    schema_ver = verify_template_schema(
        params, template_db, require_migrated=bool(args.init_bin)
    )

    # 3. Lock template so no stray connection can block `CREATE DATABASE ... TEMPLATE`.
    run_psql_checked(
        params,
        maint_db,
        f"ALTER DATABASE {quote_ident(template_db)} WITH IS_TEMPLATE = true ALLOW_CONNECTIONS = false;",
        f"lock template {template_db}",
    )
    tpl_elapsed = time.monotonic() - t_tpl

    # 4. Clone N pre-migrated slot DBs.
    t_clone = time.monotonic()
    for db in slot_dbs:
        create_database_from_template(
            params,
            maint_db,
            db,
            template_db,
            connection_limit=args.connection_limit,
        )
    clone_elapsed = time.monotonic() - t_clone
    total_elapsed = time.monotonic() - t0

    exports = format_env_exports(prefix, slots, template_db, run_id)
    if args.github_env:
        gh_env_path = os.environ.get(ENV_GITHUB_ENV, "").strip()
        if not gh_env_path:
            raise BootstrapError(f"--github-env requested but {ENV_GITHUB_ENV} is unset", EXIT_USAGE)
        with Path(gh_env_path).open("a", encoding="utf-8") as fh:
            for key, val in exports:
                fh.write(f"{key}={val}\n")

    if args.emit_env:
        for key, val in exports:
            wa.out(f"{key}={val}")
    else:
        wa.out(
            f"pg_pool_bootstrap setup ok: run_id={run_id} template={template_db} "
            f"prefix={prefix} slots={slots} schema_v={schema_ver} "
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
    raw_slots = args.slots if args.slots is not None else int(os.environ.get(ENV_POOL_SLOTS, str(DEFAULT_SLOTS)))
    slots = validate_slots(raw_slots)
    template_db = args.template or os.environ.get(ENV_POOL_TEMPLATE, "") or template_db_name(run_id)
    validate_managed_db_name(template_db, "template", port=params.port)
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

    # 3. Unlock and drop the template DB.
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
        f"template={template_db} total_s={elapsed:.2f}"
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
    p_setup.add_argument("--emit-env", action="store_true", help="Print KEY=VAL exports to stdout (no credentials).")
    p_setup.add_argument("--github-env", action="store_true", help="Append KEY=VAL exports to $GITHUB_ENV (no credentials).")
    p_setup.add_argument("--force-recreate", action="store_true", help="Force-drop pre-existing same-run DBs before setup.")
    p_setup.set_defaults(func=cmd_setup)

    p_td = sub.add_parser("teardown", help="Drop slot DBs, DDL clones, and template DB for a run.")
    p_td.add_argument("--run-id", default="", help="Run identifier (defaults to AI_MEMORY_PG_POOL_RUN_ID).")
    p_td.add_argument("--prefix", default="", help="Slot prefix (defaults to AI_MEMORY_PG_POOL_PREFIX).")
    p_td.add_argument("--slots", type=int, default=None, help="Slot count (defaults to AI_MEMORY_PG_POOL_SLOTS).")
    p_td.add_argument("--template", default="", help="Template DB name (defaults to AI_MEMORY_PG_POOL_TEMPLATE).")
    p_td.add_argument("--url-file", default="", help="Path to 0600 file holding base postgres URL.")
    p_td.add_argument("--force", action="store_true", help="Use DROP DATABASE ... WITH (FORCE) on teardown.")
    p_td.set_defaults(func=cmd_teardown)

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
