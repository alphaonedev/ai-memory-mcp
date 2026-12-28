#!/usr/bin/env -S python3 -I
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Nextest slot-routing helper for PgTestPool (#10749 Phase 2.3).

When `AI_MEMORY_PG_POOL_PREFIX`, `AI_MEMORY_TEST_POSTGRES_URL`, and a nextest
slot variable (`NEXTEST_TEST_GROUP_SLOT` preferred, else `NEXTEST_TEST_GLOBAL_SLOT`)
are present:
  1. Maps `slot = raw_slot % N` (`AI_MEMORY_PG_POOL_SLOTS`, default 10) to
     `<prefix>_slot_<slot>`.
  2. Rewrites `AI_MEMORY_TEST_POSTGRES_URL` (and `AI_MEMORY_TEST_AGE_URL` if set)
     in the child process environment so BOTH native `live_pg()` tests AND legacy
     tests reading raw `std::env::var("AI_MEMORY_TEST_POSTGRES_URL")` target the
     exclusive slot database.
  3. With `--reset`, runs the fast single-transaction `TRUNCATE + AGE` reset on
     the slot DB before invoking the test binary and sets
     `AI_MEMORY_PG_POOL_PRE_RESET=1` so in-process `common::postgres_url()`
     avoids a second reset.

When `AI_MEMORY_PG_POOL_PREFIX` is unset (normal local single-DB runs), runs the
target command directly with ZERO database calls.

Zero `/tmp` writes, zero secrets on argv, stdlib only.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from typing import MutableMapping, Sequence
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit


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


SIBLING_PROG = "pg_pool_slot_exec"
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

EXIT_ERROR = 1
EXIT_USAGE = 2

IDENT_MAX_BYTES = 63
DEFAULT_SLOTS = 10
MIN_SLOTS = 1
MAX_SLOTS = 64
# Raised from 60s to 180s after contention-stall flakes on #10768 cov shard 1/2.
PSQL_TIMEOUT_SECS = 180

ENV_POSTGRES_URL = "AI_MEMORY_TEST_POSTGRES_URL"
ENV_AGE_URL = "AI_MEMORY_TEST_AGE_URL"
ENV_POOL_PREFIX = "AI_MEMORY_PG_POOL_PREFIX"
ENV_POOL_SLOTS = "AI_MEMORY_PG_POOL_SLOTS"
ENV_POOL_TEMPLATE = "AI_MEMORY_PG_POOL_TEMPLATE"
ENV_POOL_RUN_ID = "AI_MEMORY_PG_POOL_RUN_ID"
ENV_NEXTEST_GROUP_SLOT = "NEXTEST_TEST_GROUP_SLOT"
ENV_NEXTEST_GLOBAL_SLOT = "NEXTEST_TEST_GLOBAL_SLOT"
ENV_PRE_RESET = "AI_MEMORY_PG_POOL_PRE_RESET"
_POOL_DISABLE_VARS = (
    ENV_POOL_PREFIX,
    ENV_POOL_SLOTS,
    ENV_POOL_TEMPLATE,
    ENV_POOL_RUN_ID,
    ENV_PRE_RESET,
)

OPERATOR_DB = "ai_memory"
SHARED_LIVE_STORE_DB = "ai_memory_" + "test"
SHARED_LIVE_STORE_PORT = 5445
LANE_DB_PREFIX = "ai_memory_"
SLOT_SEGMENT = "_slot_"

_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_SLOT_DB_RE = re.compile(r"^ai_memory(?:_[a-z0-9_]+)?_slot_([0-9]{1,2})$")
_CRED_RE = re.compile(r"://[^/@\s]*@")
_QUERY_PASS_RE = re.compile(r"([?&](?:password|passwd|pass|pwd)=)([^&#\s]+)", re.IGNORECASE)
_LIBPQ_STRIP_VARS = (
    "PGHOST", "PGHOSTADDR", "PGPORT", "PGUSER", "PGPASSWORD", "PGPASSFILE",
    "PGSERVICE", "PGSERVICEFILE", "PGDATABASE", "PGSSLMODE", "PGSSLROOTCERT",
    "PGSSLCERT", "PGSSLKEY", "PGCONNECT_TIMEOUT", "PGAPPNAME", "PGOPTIONS",
    "PGREALM", "PGREQUIREPEER", "PGKRBSRVNAME", "PGGSSLIB",
)
_QUERY_TO_LIBPQ = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "application_name": "PGAPPNAME",
    "options": "PGOPTIONS",
}

FAST_SLOT_RESET_SQL = """
DO $$
DECLARE
    tbl_list TEXT;
    sch TEXT;
BEGIN
    SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
      INTO tbl_list
      FROM pg_tables
     WHERE (schemaname = 'public' AND tablename NOT IN ('schema_version', 'sync_seq_counter'))
        OR schemaname = 'memory_graph';
    IF tbl_list IS NOT NULL THEN
        EXECUTE 'TRUNCATE TABLE ' || tbl_list || ' RESTART IDENTITY CASCADE';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute a
         WHERE a.attrelid = to_regclass('public.memories')
           AND a.attname = 'embedding'
           AND NOT a.attisdropped
           AND a.atttypmod <> 384
    ) THEN
        EXECUTE 'DROP TRIGGER IF EXISTS memories_embed_skip_clear ON public.memories';
        EXECUTE 'DROP INDEX IF EXISTS public.memories_embedding_hnsw';
        EXECUTE 'ALTER TABLE public.memories ALTER COLUMN embedding TYPE vector(384) USING NULL';
        IF to_regprocedure('public.trg_embed_skip_clear()') IS NOT NULL THEN
            EXECUTE 'CREATE TRIGGER memories_embed_skip_clear AFTER UPDATE OF content, encrypted_envelope, embedding ON public.memories FOR EACH ROW EXECUTE FUNCTION public.trg_embed_skip_clear()';
        END IF;
        EXECUTE 'CREATE INDEX IF NOT EXISTS memories_embedding_hnsw ON public.memories USING hnsw (embedding vector_cosine_ops)';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_attribute a
         WHERE a.attrelid = to_regclass('public.archived_memories')
           AND a.attname = 'embedding'
           AND NOT a.attisdropped
           AND a.atttypmod <> 384
    ) THEN
        EXECUTE 'ALTER TABLE public.archived_memories ALTER COLUMN embedding TYPE vector(384) USING NULL';
    END IF;
    IF to_regclass('public.sync_seq_counter') IS NOT NULL THEN
        INSERT INTO public.sync_seq_counter (id, head, epoch, node_identity)
        VALUES (1, 0, replace(gen_random_uuid()::text, '-', ''), NULL)
        ON CONFLICT (id) DO UPDATE
            SET head = 0,
                epoch = EXCLUDED.epoch,
                node_identity = NULL;
    END IF;
    IF to_regclass('public.memories_sync_seq_pending') IS NOT NULL THEN
        PERFORM setval('public.memories_sync_seq_pending', 1, false);
    END IF;
    FOR sch IN
        SELECT nspname FROM pg_namespace WHERE nspname LIKE 'test\\_%' ESCAPE '\\'
    LOOP
        EXECUTE format('DROP SCHEMA IF EXISTS %I CASCADE', sch);
    END LOOP;
END $$;
"""


class SlotExecError(RuntimeError):
    """Fail-closed slot-routing error with explicit exit code."""

    def __init__(self, message: str, exit_code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def redact_text(text: str) -> str:
    """Scrub authority and query-string PostgreSQL credentials before any diagnostic output."""
    cleaned = _CRED_RE.sub("://<redacted>@", text)
    return _QUERY_PASS_RE.sub(r"\1<redacted>", cleaned)


def _validate_slot_db(prefix: str, slot_idx: int, port: int) -> str:
    _ = port
    if prefix != OPERATOR_DB and not prefix.startswith(LANE_DB_PREFIX):
        raise SlotExecError(f"pool prefix {prefix!r} must be '{OPERATOR_DB}' or start with '{LANE_DB_PREFIX}'", EXIT_USAGE)
    if not _IDENT_RE.match(prefix):
        raise SlotExecError(f"invalid pool prefix {prefix!r}", EXIT_USAGE)
    name = f"{prefix}{SLOT_SEGMENT}{slot_idx}"
    match = _SLOT_DB_RE.match(name)
    if len(name.encode("utf-8")) > IDENT_MAX_BYTES or not match or int(match.group(1)) >= MAX_SLOTS:
        raise SlotExecError(f"invalid slot database name {name!r}", EXIT_USAGE)
    if name == OPERATOR_DB or name == SHARED_LIVE_STORE_DB:
        raise SlotExecError(f"refusing protected database name {name!r}", EXIT_USAGE)
    return name


def _with_database(raw_url: str, db_name: str) -> str:
    parsed = urlsplit(raw_url)
    return urlunsplit((parsed.scheme, parsed.netloc, f"/{db_name}", parsed.query, parsed.fragment))


def _libpq_env(raw_url: str, db_name: str) -> dict[str, str]:
    if any(c in raw_url for c in ("\n", "\r", "\x00")):
        raise SlotExecError("postgres URL contains control characters", EXIT_USAGE)
    parsed = urlsplit(raw_url.strip())
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SlotExecError("invalid postgres URL", EXIT_USAGE)
    env = dict(os.environ)
    for k in _LIBPQ_STRIP_VARS:
        env.pop(k, None)
    env["PGHOST"] = parsed.hostname
    env["PGPORT"] = str(parsed.port or 5432)
    env["PGDATABASE"] = db_name
    if parsed.username is not None:
        env["PGUSER"] = unquote(parsed.username)
    if parsed.password is not None:
        env["PGPASSWORD"] = unquote(parsed.password)
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        mapped = _QUERY_TO_LIBPQ.get(key)
        if mapped is not None and value:
            env[mapped] = value
    return env


def _run_reset(slot_url: str, slot_db: str) -> None:
    env = _libpq_env(slot_url, slot_db)
    try:
        proc = subprocess.run(
            ["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1"],
            input=FAST_SLOT_RESET_SQL,
            text=True,
            capture_output=True,
            env=env,
            timeout=PSQL_TIMEOUT_SECS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise SlotExecError("psql binary not found on PATH", EXIT_ERROR) from exc
    except subprocess.TimeoutExpired as exc:
        raise SlotExecError(f"fast slot reset timed out after {PSQL_TIMEOUT_SECS}s", EXIT_ERROR) from exc
    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout or "").strip())
        raise SlotExecError(f"fast slot reset failed (exit {proc.returncode}): {detail[-400:]}", EXIT_ERROR)


def resolve_slot_env(env: MutableMapping[str, str]) -> tuple[str, str] | None:
    """Resolve `(slot_db, rewritten_url)` and update `env` in-place, or `None` for pass-through."""
    prefix = env.get(ENV_POOL_PREFIX, "").strip()
    base_url = env.get(ENV_POSTGRES_URL, "").strip()
    if not prefix or not base_url:
        return None
    slot_raw = (
        env.get(ENV_NEXTEST_GROUP_SLOT, "").strip()
        or env.get(ENV_NEXTEST_GLOBAL_SLOT, "").strip()
    )
    if not slot_raw:
        return None
    slots_raw = env.get(ENV_POOL_SLOTS, "").strip()
    if slots_raw:
        try:
            slots = int(slots_raw)
        except ValueError as exc:
            raise SlotExecError(f"invalid {ENV_POOL_SLOTS}={slots_raw!r}", EXIT_USAGE) from exc
    else:
        slots = DEFAULT_SLOTS
    if slots < MIN_SLOTS or slots > MAX_SLOTS:
        raise SlotExecError(f"slots must be in {MIN_SLOTS}..={MAX_SLOTS}, got {slots}", EXIT_USAGE)
    try:
        raw_slot = int(slot_raw)
    except ValueError as exc:
        raise SlotExecError(f"invalid nextest slot {slot_raw!r}", EXIT_USAGE) from exc
    if raw_slot < 0:
        raise SlotExecError(f"negative nextest slot {raw_slot}", EXIT_USAGE)

    parsed = urlsplit(base_url)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        raise SlotExecError("invalid postgres URL", EXIT_USAGE)
    port = parsed.port or 5432
    slot_idx = raw_slot % slots
    slot_db = _validate_slot_db(prefix, slot_idx, port)
    slot_url = _with_database(base_url, slot_db)
    env[ENV_POSTGRES_URL] = slot_url
    if env.get(ENV_AGE_URL, "").strip():
        env[ENV_AGE_URL] = _with_database(env[ENV_AGE_URL].strip(), slot_db)
    return slot_db, slot_url


def strip_pool_env(env: MutableMapping[str, str]) -> None:
    """Disable PgTestPool slot routing in `env` so serial-residual binaries stay on the base DB."""
    for key in _POOL_DISABLE_VARS:
        env.pop(key, None)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    do_reset = False
    serial_base = False
    while args and args[0].startswith("-"):
        flag = args.pop(0)
        if flag in ("-h", "--help"):
            wa.out("usage: pg_pool_slot_exec.py [--reset | --serial-base] -- <cmd> [args...]")
            return 0
        if flag == "--reset":
            do_reset = True
        elif flag == "--serial-base":
            serial_base = True
        elif flag == "--":
            break
        else:
            wa.err(f"pg_pool_slot_exec: unknown option {flag}")
            return EXIT_USAGE
    if do_reset and serial_base:
        wa.err("pg_pool_slot_exec: --reset and --serial-base are mutually exclusive")
        return EXIT_USAGE
    if not args:
        wa.err("pg_pool_slot_exec: usage: pg_pool_slot_exec.py [--reset | --serial-base] -- <cmd> [args...]")
        return EXIT_USAGE

    child_env = dict(os.environ)
    if serial_base:
        strip_pool_env(child_env)
    else:
        try:
            resolved = resolve_slot_env(child_env)
            if resolved is not None and do_reset:
                slot_db, slot_url = resolved
                _run_reset(slot_url, slot_db)
                child_env[ENV_PRE_RESET] = "1"
        except SlotExecError as exc:
            wa.err(f"pg_pool_slot_exec: error: {redact_text(str(exc))}")
            return exc.exit_code

    # Hand off execution directly without buffering or re-encoding test stdio so
    # nextest preserves raw bytes, live output, and direct SIGTERM/SIGINT (#3887 F3).
    os.execvpe(args[0], args, child_env)
    return 127


if __name__ == "__main__":
    sys.exit(main())
