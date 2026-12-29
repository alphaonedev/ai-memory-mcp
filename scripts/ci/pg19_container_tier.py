#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Ephemeral TLS PostgreSQL 19 + Apache AGE 1.7 + pgvector 1.0 container driver (#10833).

Starts, verifies, and tears down a per-job digest-pinned GHCR PostgreSQL 19.0 +
Apache AGE 1.7.0 + pgvector 1.0.0 container (`ghcr.io/<owner>/pg19-age17-pgvec10@sha256:...`)
for CI `enterprise-fed` legs, removing `:5445` native-tier contention on `f2`
and enabling parallel hosted `ubuntu-latest` shards.

Security & hygiene invariants:
  * Fail-closed image reference validation: requires an exact GHCR repository
    and 64-hex `@sha256:` immutable digest (refuses floating tags, other
    registries, whitespace, or shell metacharacters).
  * Ephemeral TLS (`sslmode=verify-full`): mints a fresh ECDSA P-256 CA and
    localhost/127.0.0.1 server certificate under a caller-supplied workspace
    directory (NEVER `/tmp` or any `tmpfs`).
  * Certified triple verification: asserts exact `PostgreSQL 19.0`,
    `Apache AGE 1.7.0`, and `pgvector 1.0.0` extensions before exporting URLs.
  * Zero credentials on argv or stdout/stderr: passwords pass to `psql` strictly
    via `PGPASSWORD` in the child environment, and connection URLs are written
    only to the caller-supplied `$GITHUB_ENV` file (never printed).
  * Python 3.12+ standard library only; `shell=False` everywhere.

Exit codes:
  0  success
  1  operational / verification failure (fail-closed)
  2  usage or invalid argument (fail-closed)
  3  shared workflow_annotation.py cannot be loaded
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence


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


SIBLING_PROG = "pg19_container_tier"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("annotation", "env_file_value", "out", "err")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2

IMAGE_REF_RE = re.compile(
    r"^ghcr\.io/[a-z0-9][a-z0-9._-]{0,62}/pg19-age17-pgvec10@sha256:[0-9a-f]{64}$"
)
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
SHARD_RE = re.compile(r"^[A-Za-z0-9_-]{1,24}$")
CONTAINER_NAME_RE = re.compile(r"^pg19-ci-[a-z0-9][a-z0-9_.-]{1,80}$")
PG_IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,58}$")

EXPECTED_PG_VERSION = "19.0"
EXPECTED_AGE_VERSION = "1.7.0"
EXPECTED_PGVECTOR_VERSION = "1.0.0"

PG_USER = "ai_memory"
PORT_BASE = 16432
PORT_SPAN = 4000
READY_ATTEMPTS = 60
READY_SLEEP_SECS = 2.0
TLS_ATTEMPTS = 5
TLS_SLEEP_SECS = 2.0
SUBPROCESS_TIMEOUT_SECS = 120
FORBIDDEN_TMP_PREFIXES = ("/tmp", "/var/tmp", "/private/tmp", "/dev/shm", "/run")


def validate_image_ref(image_ref: str) -> Optional[str]:
    """Return None when ``image_ref`` is a valid digest-pinned GHCR PG19 ref, else an error reason."""
    if not image_ref or not image_ref.strip():
        return "CI_PG19_IMAGE_REF is empty (must be ghcr.io/<owner>/pg19-age17-pgvec10@sha256:<64-hex>)"
    if image_ref != image_ref.strip():
        return "CI_PG19_IMAGE_REF carries leading or trailing whitespace"
    if not IMAGE_REF_RE.match(image_ref):
        return (
            "CI_PG19_IMAGE_REF must match "
            "ghcr.io/<owner>/pg19-age17-pgvec10@sha256:<64-lowercase-hex> (floating tags refused)"
        )
    return None


def validate_tls_dir(tls_dir: Path) -> Optional[str]:
    """Refuse tmpfs / system temp locations for TLS material."""
    resolved = str(tls_dir.resolve())
    for prefix in FORBIDDEN_TMP_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return "tls-dir must not live under %s (zero /tmp / tmpfs rule)" % prefix
    return None


def derive_identifiers(run_id: str, shard: str) -> Dict[str, str]:
    """Derive deterministic, sanitized container name, database name, and loopback port."""
    clean_run = re.sub(r"[^a-z0-9_]+", "_", run_id.lower()).strip("_") or "run"
    clean_shard = re.sub(r"[^a-z0-9_]+", "_", shard.lower()).strip("_") or "0"
    db_name = ("ai_memory_test_ci_%s_s%s" % (clean_run, clean_shard))[:59].rstrip("_")
    if not PG_IDENT_RE.match(db_name):
        raise ValueError("derived database name %r failed PG identifier check" % db_name)
    container_name = ("pg19-ci-%s-s%s" % (clean_run.replace("_", "-"), clean_shard.replace("_", "-")))[:64].rstrip("-")
    if not CONTAINER_NAME_RE.match(container_name):
        raise ValueError("derived container name %r failed container name check" % container_name)
    port_seed = sum((idx + 1) * ord(ch) for idx, ch in enumerate("%s:%s" % (clean_run, clean_shard)))
    port = PORT_BASE + (port_seed % PORT_SPAN)
    return {
        "container": container_name,
        "db_name": db_name,
        "port": str(port),
    }


def _run(cmd: Sequence[str], *, env: Optional[Dict[str, str]] = None, timeout: int = SUBPROCESS_TIMEOUT_SECS) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(cmd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def mint_ephemeral_tls(tls_dir: Path) -> Dict[str, Path]:
    """Generate throwaway ECDSA P-256 CA + localhost/127.0.0.1 server cert under ``tls_dir``."""
    tls_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tls_dir, 0o700)
    ca_key = tls_dir / "ca.key"
    ca_crt = tls_dir / "ca.crt"
    srv_key = tls_dir / "server.key"
    srv_csr = tls_dir / "server.csr"
    srv_ext = tls_dir / "server.ext"
    srv_crt = tls_dir / "server.crt"
    tls_conf = tls_dir / "pg_tls.conf"

    srv_ext.write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\n"
        "basicConstraints=CA:FALSE\n",
        encoding="utf-8",
    )
    tls_conf.write_text(
        "ssl = on\n"
        "ssl_cert_file = '/certs/server.crt'\n"
        "ssl_key_file = '/certs/server.key'\n",
        encoding="utf-8",
    )
    steps: List[List[str]] = [
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)],
        ["openssl", "req", "-x509", "-new", "-key", str(ca_key), "-days", "1",
         "-subj", "/CN=ai-memory ci pg19 throwaway CA (#10833)", "-out", str(ca_crt)],
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)],
        ["openssl", "req", "-new", "-key", str(srv_key), "-subj", "/CN=localhost", "-out", str(srv_csr)],
        ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-days", "1", "-extfile", str(srv_ext), "-out", str(srv_crt)],
    ]
    for cmd in steps:
        res = _run(cmd, timeout=30)
        if res.returncode != 0:
            raise RuntimeError("openssl TLS mint failed (%s): %s" % (cmd[1], res.stderr.strip()[:200]))
    for path in (ca_crt, srv_crt, srv_key, ca_key, tls_conf):
        os.chmod(path, 0o600)
    return {"ca_crt": ca_crt, "srv_crt": srv_crt, "srv_key": srv_key, "tls_conf": tls_conf}


def _psql_env(password: str, port: str, db_name: str, ca_crt: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env.update({
        "PGHOST": "localhost",
        "PGPORT": port,
        "PGUSER": PG_USER,
        "PGPASSWORD": password,
        "PGDATABASE": db_name,
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": str(ca_crt),
    })
    return env


def _psql_scalar(env: Dict[str, str], sql: str) -> str:
    res = _run(["psql", "-v", "ON_ERROR_STOP=1", "-tAX", "-c", sql], env=env, timeout=30)
    if res.returncode != 0:
        raise RuntimeError("psql query failed: %s" % res.stderr.strip()[:200])
    return res.stdout.strip()


def cmd_validate_ref(args: argparse.Namespace) -> int:
    err_msg = validate_image_ref(args.image_ref)
    if err_msg is not None:
        wa.out(wa.annotation("error", err_msg), flush=True)
        return EXIT_USAGE
    wa.out(wa.annotation("notice", "GHCR PG19 image reference digest-pin valid: %s" % args.image_ref), flush=True)
    return EXIT_OK


def cmd_start(args: argparse.Namespace) -> int:
    err_msg = validate_image_ref(args.image_ref)
    if err_msg is not None:
        wa.out(wa.annotation("error", err_msg), flush=True)
        return EXIT_USAGE
    if not RUN_ID_RE.match(args.run_id):
        wa.out(wa.annotation("error", "invalid --run-id format"), flush=True)
        return EXIT_USAGE
    if not SHARD_RE.match(args.shard):
        wa.out(wa.annotation("error", "invalid --shard format"), flush=True)
        return EXIT_USAGE

    if args.pool_slots < 0 or args.pool_slots > 64:
        wa.out(wa.annotation("error", "--pool-slots must be between 0 and 64"), flush=True)
        return EXIT_USAGE
    if args.pool_slots > 0 and not args.env_file:
        wa.out(wa.annotation("error", "--pool-slots requires --env-file so PgTestPool vars reach later steps"), flush=True)
        return EXIT_USAGE

    tls_dir = Path(args.tls_dir)
    tls_err = validate_tls_dir(tls_dir)
    if tls_err is not None:
        wa.out(wa.annotation("error", tls_err), flush=True)
        return EXIT_USAGE

    ids = derive_identifiers(args.run_id, args.shard)
    container = ids["container"]
    db_name = ids["db_name"]
    port = ids["port"]

    try:
        certs = mint_ephemeral_tls(tls_dir)
    except Exception as exc:
        wa.out(wa.annotation("error", "TLS mint failed: %s" % exc), flush=True)
        return EXIT_FAIL

    password = secrets.token_hex(24)
    _run(["docker", "rm", "-f", container], timeout=30)

    docker_env = dict(os.environ)
    docker_env["POSTGRES_PASSWORD"] = password
    entry_cmd = (
        "mkdir -p /certs && cp /certs-src/server.crt /certs-src/server.key /certs-src/pg_tls.conf /certs "
        "&& chown postgres:postgres /certs/* && chmod 600 /certs/* "
        "&& printf '#!/bin/sh\\ncat /certs/pg_tls.conf >> \"$PGDATA/postgresql.conf\"\\n' "
        "> /docker-entrypoint-initdb.d/02-enable-tls.sh "
        "&& chmod 755 /docker-entrypoint-initdb.d/02-enable-tls.sh "
        "&& exec docker-entrypoint.sh postgres "
        "-c listen_addresses=127.0.0.1 "
        "-c port=%s "
        "-c shared_preload_libraries=age "
        "-c max_connections=300 "
        "-c shared_buffers=512MB "
        "-c work_mem=16MB "
        "-c checkpoint_timeout=30min "
        "-c max_wal_size=2GB "
        "-c synchronous_commit=off "
        "-c fsync=off "
        "-c full_page_writes=off" % port
    )
    run_res = _run(
        [
            "docker", "run", "-d",
            "--name", container,
            "--network", "host",
            "-e", "POSTGRES_USER=%s" % PG_USER,
            "-e", "POSTGRES_PASSWORD",
            "-e", "POSTGRES_DB=postgres",
            "-v", "%s:/certs-src:ro" % str(tls_dir.resolve()),
            args.image_ref,
            "bash", "-c", entry_cmd,
        ],
        env=docker_env,
        timeout=180,
    )
    if run_res.returncode != 0:
        wa.out(wa.annotation("error", "docker run failed for %s: %s" % (container, run_res.stderr.strip()[:240])), flush=True)
        return EXIT_FAIL

    ready = False
    for _ in range(READY_ATTEMPTS):
        chk = _run(
            ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1", "-p", port, "-U", PG_USER, "-d", "postgres"],
            timeout=15,
        )
        if chk.returncode == 0:
            ready = True
            break
        time.sleep(READY_SLEEP_SECS)
    if not ready:
        _run(["docker", "rm", "-f", container], timeout=30)
        wa.out(wa.annotation("error", "GHCR PG19 container %s did not become ready" % container), flush=True)
        return EXIT_FAIL

    base_env = _psql_env(password, port, "postgres", certs["ca_crt"])
    tls_ok = False
    for _ in range(TLS_ATTEMPTS):
        try:
            if _psql_scalar(base_env, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();") == "t":
                tls_ok = True
                break
        except RuntimeError:
            # Retry while PostgreSQL completes initial TLS listener startup.
            pass
        time.sleep(TLS_SLEEP_SECS)
    if not tls_ok:
        _run(["docker", "rm", "-f", container], timeout=30)
        wa.out(wa.annotation("error", "verify-full TLS probe failed on %s" % container), flush=True)
        return EXIT_FAIL

    try:
        _psql_scalar(base_env, 'CREATE DATABASE "%s";' % db_name)
        db_env = _psql_env(password, port, db_name, certs["ca_crt"])
        _psql_scalar(db_env, "CREATE EXTENSION IF NOT EXISTS age; CREATE EXTENSION IF NOT EXISTS vector;")
        _psql_scalar(
            db_env,
            "LOAD 'age'; SET search_path = ag_catalog, \"$user\", public; "
            "SELECT ag_catalog.create_graph('memory_graph');",
        )
        pg_ver = _psql_scalar(db_env, "SELECT split_part(current_setting('server_version'), ' ', 1);")
        age_ver = _psql_scalar(db_env, "SELECT extversion FROM pg_extension WHERE extname='age';")
        vec_ver = _psql_scalar(db_env, "SELECT extversion FROM pg_extension WHERE extname='vector';")
    except RuntimeError as exc:
        _run(["docker", "rm", "-f", container], timeout=30)
        wa.out(wa.annotation("error", "GHCR PG19 provisioning failed: %s" % exc), flush=True)
        return EXIT_FAIL

    if (pg_ver, age_ver, vec_ver) != (EXPECTED_PG_VERSION, EXPECTED_AGE_VERSION, EXPECTED_PGVECTOR_VERSION):
        _run(["docker", "rm", "-f", container], timeout=30)
        wa.out(
            wa.annotation(
                "error",
                "GHCR PG19 certified triple mismatch: got pg=%s age=%s vector=%s, expected %s/%s/%s"
                % (pg_ver, age_ver, vec_ver, EXPECTED_PG_VERSION, EXPECTED_AGE_VERSION, EXPECTED_PGVECTOR_VERSION),
            ),
            flush=True,
        )
        return EXIT_FAIL

    dsn = "postgres://%s:%s@localhost:%s/%s?sslmode=verify-full&sslrootcert=%s" % (
        PG_USER,
        password,
        port,
        db_name,
        certs["ca_crt"].resolve(),
    )
    if args.env_file:
        lines = [
            "CI_PG19_CONTAINER=%s" % wa.env_file_value(container),
            "CI_PG19_PORT=%s" % wa.env_file_value(port),
            "CI_FED_DB=%s" % wa.env_file_value(db_name),
            "PGSSLMODE=verify-full",
            "PGSSLROOTCERT=%s" % wa.env_file_value(str(certs["ca_crt"].resolve())),
            "AI_MEMORY_TEST_POSTGRES_URL=%s" % wa.env_file_value(dsn),
            "AI_MEMORY_TEST_AGE_URL=%s" % wa.env_file_value(dsn),
        ]
        with open(args.env_file, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    if args.pool_slots > 0:
        bootstrap_script = Path(os.path.realpath(__file__)).parent / "pg_pool_bootstrap.py"
        if not bootstrap_script.is_file():
            _run(["docker", "rm", "-f", container], timeout=30)
            wa.out(wa.annotation("error", "pg_pool_bootstrap.py missing next to pg19_container_tier.py"), flush=True)
            return EXIT_FAIL
        pool_run_id = re.sub(
            r"[^a-z0-9_]+", "_", ("%s_%s" % (args.run_id, args.shard)).lower()
        ).strip("_")[:24] or "pg19"
        boot_cmd: List[str] = [
            sys.executable, "-I", str(bootstrap_script),
            "setup",
            "--cache-template",
            "--sync-off-db", db_name,
            "--run-id", pool_run_id,
            "--slots", str(args.pool_slots),
            "--env-file", args.env_file,
        ]
        if args.pool_prefix:
            boot_cmd.extend(["--prefix", args.pool_prefix])
        boot_env = dict(os.environ)
        boot_env["AI_MEMORY_TEST_POSTGRES_URL"] = dsn
        boot_env["AI_MEMORY_TEST_AGE_URL"] = dsn
        boot_res = _run(boot_cmd, env=boot_env, timeout=300)
        if boot_res.returncode != 0:
            _run(["docker", "rm", "-f", container], timeout=30)
            err_detail = (boot_res.stderr or boot_res.stdout or "").replace(password, "<redacted>").strip()[:240]
            wa.out(
                wa.annotation("error", "PgTestPool bootstrap inside GHCR PG19 container failed (exit %d): %s" % (boot_res.returncode, err_detail)),
                flush=True,
            )
            return EXIT_FAIL
        for line in (boot_res.stdout or "").splitlines():
            if line.strip():
                wa.out(line.replace(password, "<redacted>"), flush=True)

    wa.out(
        wa.annotation(
            "notice",
            "GHCR PG19 container %s ready on localhost:%s (pg=%s age=%s vector=%s db=%s)"
            % (container, port, pg_ver, age_ver, vec_ver, db_name),
        ),
        flush=True,
    )
    return EXIT_OK


def cmd_stop(args: argparse.Namespace) -> int:
    container = args.container.strip()
    if not container:
        return EXIT_OK
    if not CONTAINER_NAME_RE.match(container):
        wa.out(wa.annotation("error", "refusing to stop container with unexpected name: %s" % container), flush=True)
        return EXIT_USAGE
    _run(["docker", "rm", "-f", container], timeout=30)
    if args.tls_dir:
        tls_path = Path(args.tls_dir)
        if validate_tls_dir(tls_path) is None and tls_path.exists():
            shutil.rmtree(tls_path, ignore_errors=True)
    wa.out(wa.annotation("notice", "stopped GHCR PG19 container %s" % container), flush=True)
    return EXIT_OK


def cmd_verify_image(args: argparse.Namespace) -> int:
    """Verify a locally loaded PG19 image matches the certified SSOT triple before GHCR push."""
    image = args.image.strip()
    if not image or any(ch.isspace() for ch in image):
        wa.out(wa.annotation("error", "invalid --image for verify-image"), flush=True)
        return EXIT_USAGE

    container = "ci-pg19-verify"
    verify_db = "ci_verify"
    password = secrets.token_hex(24)
    _run(["docker", "rm", "-f", container], timeout=30)

    docker_env = dict(os.environ)
    docker_env["POSTGRES_PASSWORD"] = password
    try:
        run_res = _run(
            [
                "docker", "run", "-d",
                "--name", container,
                "-e", "POSTGRES_USER=%s" % PG_USER,
                "-e", "POSTGRES_PASSWORD",
                "-e", "POSTGRES_DB=%s" % verify_db,
                image,
            ],
            env=docker_env,
            timeout=120,
        )
        if run_res.returncode != 0:
            wa.out(wa.annotation("error", "docker run failed during image verify: %s" % run_res.stderr.strip()[:240]), flush=True)
            return EXIT_FAIL

        ready = False
        for idx in range(1, READY_ATTEMPTS + 1):
            chk = _run(
                ["docker", "exec", container, "pg_isready", "-U", PG_USER, "-d", verify_db],
                timeout=15,
            )
            if chk.returncode == 0:
                wa.out(wa.annotation("notice", "postgres up after %ds" % (idx * int(READY_SLEEP_SECS))), flush=True)
                ready = True
                break
            time.sleep(READY_SLEEP_SECS)
        if not ready:
            wa.out(wa.annotation("error", "postgres did not become ready during image verify"), flush=True)
            return EXIT_FAIL

        exec_env = dict(os.environ)
        exec_env["PGPASSWORD"] = password

        def _exec_psql(sql: str) -> str:
            res = _run(
                [
                    "docker", "exec",
                    "-e", "PGPASSWORD",
                    container,
                    "psql", "-U", PG_USER, "-d", verify_db, "-v", "ON_ERROR_STOP=1", "-tAX", "-c", sql,
                ],
                env=exec_env,
                timeout=30,
            )
            if res.returncode != 0:
                raise RuntimeError("docker exec psql failed: %s" % res.stderr.strip()[:200])
            return res.stdout.strip()

        try:
            _exec_psql("CREATE EXTENSION IF NOT EXISTS vector;")
            _exec_psql("CREATE EXTENSION IF NOT EXISTS age;")
            pg_ver = _exec_psql("SELECT split_part(current_setting('server_version'), ' ', 1);")
            age_ver = _exec_psql("SELECT extversion FROM pg_extension WHERE extname='age';")
            vec_ver = _exec_psql("SELECT extversion FROM pg_extension WHERE extname='vector';")
        except RuntimeError as exc:
            wa.out(wa.annotation("error", "image verification query failed: %s" % exc), flush=True)
            return EXIT_FAIL

        wa.out(
            wa.annotation(
                "notice",
                "built pg19-age17-pgvec10 — PostgreSQL=%s Apache AGE=%s pgvector=%s" % (pg_ver, age_ver, vec_ver),
            ),
            flush=True,
        )
        checks = [
            ("PostgreSQL", pg_ver, args.expected_pg),
            ("Apache AGE", age_ver, args.expected_age),
            ("pgvector", vec_ver, args.expected_pgvector),
        ]
        for label, got, want in checks:
            if got != want:
                wa.out(
                    wa.annotation("error", "%s %s != certified %s (SSOT) — refusing to publish" % (label, got, want)),
                    flush=True,
                )
                return EXIT_FAIL

        insp = _run(
            [
                "docker", "inspect", "--type=image",
                "--format", '{{ index .Config.Labels "org.opencontainers.image.revision.age" }}',
                image,
            ],
            timeout=30,
        )
        age_rev = insp.stdout.strip() if insp.returncode == 0 else ""
        if age_rev != args.expected_age_commit:
            wa.out(
                wa.annotation(
                    "error",
                    "Apache AGE source commit %s != certified %s (SSOT) — refusing to publish"
                    % (age_rev, args.expected_age_commit),
                ),
                flush=True,
            )
            return EXIT_FAIL

        wa.out("certified triple asserted — safe to push", flush=True)
        return EXIT_OK
    finally:
        _run(["docker", "rm", "-f", container], timeout=30)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-ref", help="Validate digest-pinned GHCR PG19 image reference")
    p_val.add_argument("--image-ref", required=True)

    p_start = sub.add_parser("start", help="Start ephemeral TLS GHCR PG19 container and export env")
    p_start.add_argument("--image-ref", required=True)
    p_start.add_argument("--run-id", required=True)
    p_start.add_argument("--shard", default="0")
    p_start.add_argument("--tls-dir", required=True)
    p_start.add_argument("--env-file", default=None)
    p_start.add_argument("--pool-slots", type=int, default=0, help="Bootstrap N PgTestPool slots inside container (0 = disabled)")
    p_start.add_argument("--pool-prefix", default="", help="Optional PgTestPool database prefix")

    p_stop = sub.add_parser("stop", help="Stop and remove ephemeral GHCR PG19 container")
    p_stop.add_argument("--container", required=True)
    p_stop.add_argument("--tls-dir", default=None)

    p_ver = sub.add_parser("verify-image", help="Assert certified triple on a locally loaded PG19 image")
    p_ver.add_argument("--image", required=True)
    p_ver.add_argument("--expected-pg", required=True)
    p_ver.add_argument("--expected-age", required=True)
    p_ver.add_argument("--expected-pgvector", required=True)
    p_ver.add_argument("--expected-age-commit", required=True)

    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.command == "validate-ref":
        return cmd_validate_ref(args)
    if args.command == "start":
        return cmd_start(args)
    if args.command == "stop":
        return cmd_stop(args)
    if args.command == "verify-image":
        return cmd_verify_image(args)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
