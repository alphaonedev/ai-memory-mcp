#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Self-heal the Apache AGE extension on the macos-fed runner (#6161).

AGE on the macos-fed node is a hand-built install whose files live inside the
PostgreSQL share/lib trees of the tier the CI leg connects to.  A rebuild or
relink of that tree drops the AGE files, so ``CREATE EXTENSION age`` fails.  A
tree-independent copy lives in a node-local directory with ``share/`` and
``lib/`` (default ``~/pg-age-stack/age-<EXPECTED_AGE_VERSION>-<first 8 hex of
AGE_SOURCE_COMMIT>``).

The helper names no PostgreSQL major and no AGE version of its own (#9927).
``--pg-config`` (or a non-empty ``AI_MEMORY_CI_PG_CONFIG``, which the CI step
exports) is required: it is the ``pg_config`` of the tier the leg
connects to, and its ``--version`` must be the certified
``EXPECTED_PG_VERSION``.  ``psql`` defaults to ``pg_config --bindir``.  The
certified values are read from the SSOT ``deploy/docker-1461/provision/lib.sh``
(the defaults, never a ``DOCKER_1461_*`` override).  A restore refuses (exit 2,
no write) when ``MANIFEST_SOURCE_COMMIT`` is not the SSOT ``AGE_SOURCE_COMMIT``.

The files installed are fixed by ``MANIFEST``: exactly five names, each pinned
to a sha256.  Nothing else in the source directory is ever read or copied.
While ``MANIFEST`` pins a build of another AGE commit than the SSOT, the helper
never writes: healthy is then the probe alone (the tier advertises the certified
AGE version) plus an installed, non-writable library that is not a refused build;
anything else is exit 2.

Behaviour:
  1. Healthy = ``pg_available_extensions`` lists ``age`` with ``default_version``
     the SSOT ``EXPECTED_AGE_VERSION`` (that view reflects the ``.control`` file
     only) AND every manifest file exists at its destination
     as a regular file with the pinned sha256.  Healthy -> exit 0, no writes.
  2. Otherwise validate the source: the age, share and lib dirs and every
     manifest file must be real (no symlinks), owned by the running uid and not
     group/world-writable; each file is read through an ``O_NOFOLLOW`` fd and
     its bytes must match the pinned sha256.  Any failure -> exit 2, no writes.
  3. Install the validated bytes, lib before share, each through a per-process
     ``mkstemp`` temp file + fsync + ``os.replace`` (safe under concurrent
     runners).  On a write error remove the temp file and exit 1 unless another
     runner has meanwhile made the tier healthy.  Files already written stay:
     each carries its pinned bytes, so removing one could only undo a restore
     another runner has verified.
  4. Re-check health; exit 0 when healthy, else one stderr line and non-zero.

The tier URL is read from a file.  It must carry exactly one ``sslmode=verify-full`` and exactly one non-empty
``sslrootcert`` (#7982): any other TLS shape is refused with exit 2 before any restore or psql call.  Its password is passed to psql through the
``PGPASSWORD`` environment variable and removed from the URL psql receives, so
the password never appears on a process argv.  ONLY the password is moved off
argv: path- and name-valued keys that are allowed (``sslrootcert``, ``sslcert``,
``sslkey``, ``sslcrl``, ``sslcrldir``, ``passfile``, ``krbsrvname``,
``requirepeer``) stay in the URL on psql's argv, as do host, user and database.

Because urllib and libpq split a URL differently, the URL is refused (exit 2,
one stderr line, no value printed) when any of these hold: it does not start
with the exact lowercase ``postgres://`` or ``postgresql://``; it holds a
TAB, CR, LF or NUL (VT, FF, DEL and NBSP pass, as in libpq), a raw space, a ``#`` (libpq has no
fragment), or a ``%`` not followed by two hex digits; it holds ``%00`` anywhere;
the host part has more than one ``@`` or an ``@`` after it, or is empty
(``postgres:///db``); the query has an empty segment (``a=1&&b=2``; a single
trailing ``&`` is accepted), a segment without exactly one ``=``, or a key not
on ``ALLOWED_QUERY_KEYS``.  These are the checks libpq itself makes
(``conninfo_uri_decode``, ``conninfo_uri_parse_params``) plus fail-closed
refusals where libpq would accept something urlsplit reads differently.  The
helper is stricter than libpq in those cases only; a URL the helper accepts is
read the same way by libpq (``LibpqOracleTests`` in
``scripts/test/test_ensure_age_extension_6161.py`` checks this against the real libpq and skips when none is installed).

Decoding is percent-decoding only: ``%XX`` becomes one raw byte (``%FF``
reaches PGPASSWORD as byte 0xFF, not U+FFFD) and ``+`` stays a literal plus, as
in libpq.  A socket directory given as ``?host=%2F...`` or as a percent-encoded
host works, including with a userinfo password and an empty host
(``postgres://:pw@/db?host=%2Fdir``).  The rewritten URL psql receives drops
the password and keeps every other segment as written.

``ALLOWED_QUERY_KEYS`` is a case-sensitive allowlist that is a SUBSET of libpq's
non-secret parameters.  The remaining keys are refused by name when they are
known libpq keywords: secrets (``sslpassword``, ``oauth_client_secret``,
``scram_client_key``, ``scram_server_key``, which libpq cannot take from the
environment) and keys that change the authentication mechanism or session mode
(``gsslib``, ``gssdelegation``, ``replication``, ``oauth_issuer``,
``oauth_client_id``, ``oauth_scope``, ``oauth_ca_file``).  ``service`` is refused too (#6345): libpq reads a
``pg_service.conf`` entry BEFORE ``PGPASSWORD``, so a service-file password would beat the
password the helper moved off argv, while in the original URL the URL password wins.  For the
same reason psql runs without ``PGSERVICE`` and ``PGSERVICEFILE`` in its environment.  ``ssl=true`` (a JDBC alias libpq maps
to ``sslmode=require``) is refused so that the TLS mode is always spelled ``sslmode``.  ``sslkeylogfile`` (it writes
TLS session secrets to a file) and ``require_auth`` (it changes the accepted authentication methods) are refused too.  A refusal names a key only when it is a known libpq
keyword (an unlisted key can be the tail of a password that held a raw ``&``),
never a value, and neither form of the URL is printed.

The database name is not left on psql's argv: ``split_database`` moves it to ``PGDATABASE`` (#6181).  A URL
that names no database is refused with exit 2 before any restore or psql call (#6676): libpq would fall back to
the user name or to a caller's ``PGDATABASE``.  The database is read the way libpq reads it (#6871): the LAST
``dbname`` query value wins and beats the path, so no path, an empty path, or an empty last ``dbname`` (also
``/db?dbname=`` and ``?dbname=x&dbname=``) names no database.

psql's environment is an allowlist (#6676, 3-agent vote 6def5ab6): ``PSQL_ENV_KEEP`` (``PATH``, ``HOME``,
``TMPDIR``, ``LANG``, ``TZ``) and every ``LC_*`` variable are copied from the caller, then the helper sets
``PGPASSWORD``, ``PGDATABASE`` and ``PGCONNECT_TIMEOUT``.  Every other variable is dropped, so no caller ``PG*``
variable reaches the process that holds the password.  The libpq variables this closes are: redirect
(``PGHOST``, ``PGHOSTADDR``, ``PGPORT``, ``PGLOADBALANCEHOSTS``: libpq connects to ``PGHOSTADDR`` instead of the
URL host and sends the URL password there), transport (``PGSSLMODE``, ``PGREQUIRESSL``, ``PGGSSENCMODE``,
``PGCHANNELBINDING``, ``PGSSLROOTCERT``, ``PGSSLCRL``, ``PGSSLNEGOTIATION``, ``PGREQUIREAUTH``,
``PGMINPROTOCOLVERSION``, ``PGMAXPROTOCOLVERSION``: they weaken the TLS and authentication the password is sent
under), credentials (``PGUSER``, ``PGPASSWORD``, ``PGPASSFILE``, ``PGSSLCERT``, ``PGSSLKEY``) and target
(``PGDATABASE``, ``PGOPTIONS``, ``PGTARGETSESSIONATTRS``), plus ``PGSERVICE``/``PGSERVICEFILE`` (#6345).

psql runs with ``PGCONNECT_TIMEOUT=15`` and a 60 second overall limit.  A
``connect_timeout`` in the URL overrides the default but must be an integer in
1..60 (#6338).  That timeout bounds only the connect phase of ONE host, and psql
catches SIGALRM, so it cannot bound a psql that stalls after authentication or one that
tries several hosts.  The bound that holds is a supervisor (#6517, #6505): psql runs as
the child of a small stdlib process (this file in ``--supervise`` mode, own session) that
holds the read end of a pipe whose only write end the helper holds.  When the helper dies
for ANY reason, SIGKILL included, the pipe reaches EOF and the supervisor kills psql
within 0.2 s, whatever the host count.  The supervisor also kills psql at its own
deadline (the 60 s limit plus 5 s), which covers a helper that is SIGSTOPped (SIGSTOP
cannot be caught) and keeps the pipe open.  If only the supervisor is killed the helper
kills its process group.  Only the loss of the helper AND the supervisor together leaves
psql unbounded after authentication: the connect timeout ends only the connect phase,
and nothing ends an authenticated psql until the server closes the connection (#6673;
macOS has no parent-death signal and psql catches SIGALRM).

Every signal that is valid on the platform and can be caught ends the probe like SIGINT
(#6504), except the default-ignored, job-control and synchronous-fault signals in
``NOT_INTERRUPT_SIGNALS``: the probe stops psql, prints ``ensure-age-extension:
interrupted`` and exits 1.  While the child is being spawned or awaited the handler only
records the signal and the probe polls that flag every 0.2 s (#6337); raising from the
handler instead could land between the fork and the guard around ``communicate`` and
orphan psql with PGPASSWORD.

Only a ``0`` or ``1`` answer from the probe counts: a psql that exits non-zero or prints anything else fails the run
with no restore (#6677).  A supervisor killed by a signal is reported as ``the psql supervisor was killed by signal N``
(#6728); a psql killed by signal N is reported as ``psql exited`` 128+N (#6643).

Exit codes: 0 healthy, 1 still unhealthy / probe or install failed,
2 bad input (URL file, pg_config, source validation).
"""

import argparse
import contextlib
import errno
import hashlib
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote, urlsplit


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


# The one shared-module load shape of scripts/ (#9365, ruling bcd0a15c; LoaderShape pins it).
WA_PROG = "ensure-age-extension"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 3  # a failed shared-module load; no other meaning in this script
WA_ERROR_TO_STDERR = False


class SharedModuleNotLoadedError(RuntimeError):
    """A function that needs workflow_annotation.py ran before require_workflow_annotation() loaded it."""


class _NotLoaded:
    """The state of ``wa`` until the load ran: one explicit member per name this script uses from the shared module
    (a test pins the set against the ast), each a named error, never a half-working helper. No __getattr__, so
    hasattr and getattr with a default cannot turn a forgotten load into a silent fallback."""

    _WANTED = ("workflow_annotation.py is not loaded; call require_workflow_annotation() "
              "first (wanted %s)")

    def err(self, *args, **kwargs):
        raise SharedModuleNotLoadedError(self._WANTED % "err")

    def out(self, *args, **kwargs):
        raise SharedModuleNotLoadedError(self._WANTED % "out")


wa = _NotLoaded()


def require_workflow_annotation():
    """Load the shared module into ``wa`` or refuse: main calls it before any work, so importing prints nothing."""
    global wa
    try:
        wa = _load_workflow_annotation()
    except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
        wa_cause = type(exc).__name__
        print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
              % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
        print("::error title=ensure-age-extension refused::ensure-age-extension: refused: shared module workflow_annotation.py"
              " next to the script cannot be loaded",
              file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
        sys.exit(WA_EXIT_LOAD_REFUSED)


EXIT_OK = 0
EXIT_UNAVAILABLE = 1
EXIT_BAD_INPUT = 2

DEFAULT_URL_FILE = Path.home() / ".ai-memory-ci-fed-url"
# The CI step exports the pg_config of the PostgreSQL tree it found here, so the helper call line that #6339
# pins byte-for-byte stays unchanged (#9927).
PG_CONFIG_ENV = "AI_MEMORY_CI_PG_CONFIG"
AGE_DIR_PARENT = "pg-age-stack"  # the default --age-dir is ~/pg-age-stack/age-<version>-<commit[:8]>
AGE_DIR_COMMIT_CHARS = 8
# #9927: the certified pins come from the SSOT, never from this file.  Each key must be assigned exactly once
# as KEY="${DOCKER_1461_KEY:-<value>}" with a value of the given shape.
SSOT_FILE = Path(__file__).resolve().parents[2] / "deploy" / "docker-1461" / "provision" / "lib.sh"
SSOT_SHAPES = {
    "EXPECTED_PG_VERSION": r"[0-9]+\.[0-9]+",
    "EXPECTED_AGE_VERSION": r"[0-9]+\.[0-9]+\.[0-9]+",
    "AGE_SOURCE_COMMIT": r"[0-9a-f]{40}",
}
PROBE_TIMEOUT_SECONDS = 60
PROBE_POLL_SECONDS = 0.2  # how often the probe looks at the interrupt flag (#6337)
MAX_CONNECT_TIMEOUT_SECONDS = PROBE_TIMEOUT_SECONDS  # URL connect_timeout range 1..60 (#6338)
SUPERVISE_FLAG = "--supervise"  # internal: `python3 -I <this file> --supervise <fd> <seconds> -- psql ...`
SUPERVISOR_GRACE_SECONDS = 5  # the supervisor's own deadline is PROBE_TIMEOUT_SECONDS + this (a SIGSTOPped helper)
# Signals that are NOT turned into an interrupt: default-ignored ones (a handler would fire on every child exit or
# resize), terminal job control, SIGPIPE (Python ignores it), the synchronous faults (a handler returns into the
# fault), and the two nothing can catch.  Every other signal valid on the platform ends the probe cleanly (#6504).
NOT_INTERRUPT_SIGNALS = (
    "SIGKILL", "SIGSTOP", "SIGCHLD", "SIGCLD", "SIGURG", "SIGWINCH", "SIGINFO", "SIGCONT", "SIGTSTP", "SIGTTIN",
    "SIGTTOU", "SIGPIPE", "SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE",
)
CONNECT_TIMEOUT_SECONDS = "15"  # PGCONNECT_TIMEOUT for psql; a connect_timeout in the URL overrides it
# #9927: the version is the SSOT EXPECTED_AGE_VERSION (shape-checked digits and dots, so it is safe in a literal).
PROBE_SQL_TEMPLATE = "SELECT count(*) FROM pg_available_extensions WHERE name = 'age' AND default_version = '{}'"
URL_SCHEMES = ("postgres", "postgresql")
# Non-secret libpq connection parameters accepted as tier URL query keys,
# compared exactly as libpq does (case-sensitive).  Source: the libpq docs,
# "Connection Strings" > "Parameter Key Words" (LIBPQ-PARAMKEYWORDS); the
# installed libpq's PQconndefaults is checked against it by LibpqOracleTests.
# ``password`` is handled separately (moved to PGPASSWORD); every other key,
# including the secrets libpq cannot take from the environment, is refused.
ALLOWED_QUERY_KEYS = frozenset((
    "host", "hostaddr", "port", "dbname", "user", "application_name", "connect_timeout",
    "sslmode", "sslrootcert", "sslcert", "sslkey", "sslcrl", "sslsni", "options",
    "target_session_attrs", "client_encoding", "keepalives", "keepalives_idle",
    "keepalives_interval", "keepalives_count", "tcp_user_timeout", "channel_binding",
    "gssencmode", "krbsrvname", "passfile", "requirepeer", "load_balance_hosts",
    "fallback_application_name", "sslnegotiation", "sslcompression", "sslcertmode", "sslcrldir",
    "min_protocol_version", "max_protocol_version", "ssl_min_protocol_version", "ssl_max_protocol_version",
))
# Keywords that are refused but safe to name in a message: known libpq keys (and the
# ``ssl`` JDBC alias) that are secret or change the authentication mechanism or the
# session mode.  Every libpq 18 keyword is in this set or on ALLOWED_QUERY_KEYS;
# any other refused key stays unnamed.
REFUSED_KNOWN_KEYS = frozenset((
    "password", "sslpassword", "oauth_client_secret", "scram_client_key", "scram_server_key",
    "service", "sslkeylogfile", "require_auth", "gsslib", "gssdelegation", "replication", "oauth_issuer",
    "oauth_client_id", "oauth_scope", "oauth_ca_file", "ssl",
))
KNOWN_KEY_NAMES = ALLOWED_QUERY_KEYS | REFUSED_KNOWN_KEYS
# #6676: the only caller variables copied into psql's environment (plus every LC_* variable).  Everything else,
# every PG* variable included (PGSERVICE/PGSERVICEFILE, #6345), is dropped; the helper then sets PGPASSWORD,
# PGDATABASE and PGCONNECT_TIMEOUT itself.
TLS_MODE_KEY = "sslmode"
TLS_REQUIRED_MODE = "verify-full"  # the tier is documented verify-full (#7982)
TLS_ROOT_KEY = "sslrootcert"
PSQL_ENV_KEEP = ("PATH", "HOME", "TMPDIR", "LANG", "TZ")
TEMP_SUFFIX = ".age-restore"

# The upstream apache/age commit the MANIFEST bytes were built from.  A restore runs only when it equals the
# SSOT AGE_SOURCE_COMMIT (#9927); the node rebuild and this re-pin are #9929.
MANIFEST_SOURCE_COMMIT = "06ce678d74210539705c77e2dc7c9fa861e2a331"

# (source subdir, file name, sha256) for the node's AGE build at MANIFEST_SOURCE_COMMIT.
# "lib" entries go to `pg_config --pkglibdir`, "share" entries to
# `pg_config --sharedir`/extension.  lib is listed (and installed) first so the
# control file never appears ahead of its module.
#
# The pins below are the node's earlier build at MANIFEST_SOURCE_COMMIT (apache/age#2580 /
# #2581: no catalog read in is_age_extension_exists() outside a live transaction).  Stock 1.8.0
# leaks fast-path locks on the ROLLBACK of a failed transaction and every
# later backend on that PGPROC fails to connect with "failed to re-find shared
# lock object" (#7162, #8282).  A pin on the stock bytes makes this helper
# REINSTALL the defect over the patched library (that is how #8282 happened),
# so the pins and MANIFEST_SOURCE_COMMIT change together with every AGE rebuild and the
# superseded dylib digest joins REFUSED_SHAS; the recipe is in
# docs/DEVELOPER_SETUP_NOTES.md ("macos-fed AGE build").
MANIFEST = (
    ("lib", "age.dylib", "b6b5c442331cc45596e9be2e24172a51329ff69e7d08bbeb66ec970bacd08adf"),
    ("share", "age--1.6.0--1.7.0.sql", "3f63301c461e2ad3e952f1ead68d380ddadfe004b147ca81606ad63301e0514f"),
    ("share", "age--1.7.0--1.8.0.sql", "9b04323cc00cd57a9d28adc43c01f5de43d236c26d3e1a17682bc3ce039e35af"),
    ("share", "age--1.8.0.sql", "f6c2d353997a4479d1be63d0e0afc4a58fb2e0826d46f9d6d5a0e46d69441d4d"),
    ("share", "age.control", "432d43d2c9e27534c95a8061c968a3334216c6b44de111ed4466693a7fc15f09"),
)

# Digests this helper refuses whatever MANIFEST pins (#8282): a source file with one
# of them is rejected by name and exits 2 without a write, and an installed file
# with one of them never counts as healthy.  An older head whose MANIFEST still
# pins such a build therefore fails closed instead of reinstalling the defect.
REFUSED_SHAS = frozenset({
    "8ecfc082a55b667ed2773d622d726bbc4ca299c0b44248a8ec7d27b1460ed927",  # stock age.dylib 1.8.0, apache/age#2580
})
REFUSED_REASON = "refused: stock apache/age 1.8.0 carries issue 2580 (issue 8282)"


class HelperError(Exception):
    """A failure carrying the exit code and the single stderr message."""

    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


def running_uid():
    """The uid every source dir and file must belong to."""
    return os.geteuid()


def valid_connect_timeout(value):
    """True for 1..MAX_CONNECT_TIMEOUT_SECONDS written as one or two ASCII digits."""
    return re.fullmatch(r"[0-9]{1,2}", value) is not None and 1 <= int(value) <= MAX_CONNECT_TIMEOUT_SECONDS


def psql_target(url):
    """Split the tier URL into (password-free URL for argv, password or None).

    Fails closed on anything that is not a postgres:// URL, because a keyword
    DSN would carry its password on argv; on any URL urllib and libpq could
    split differently (TAB/CR/LF/NUL, a ``#``, several ``@`` in the host part,
    an ``@`` past it, a query segment without exactly one ``=``); and on any
    query key that is not ``password`` or on ``ALLOWED_QUERY_KEYS``, because it
    would stay on argv.  Messages name a key only, never a value.
    """
    if any(ch in url for ch in "\t\r\n\x00"):
        # urlsplit silently drops TAB/CR/LF (joining lines); subprocess refuses NUL.
        raise HelperError("tier URL file holds a TAB, line break or NUL; the URL must be one line", EXIT_BAD_INPUT)
    if "#" in url:
        raise HelperError("tier URL file holds a '#'; libpq reads past it, so it is refused", EXIT_BAD_INPUT)
    if not url.startswith(tuple(f"{scheme}://" for scheme in URL_SCHEMES)):
        # libpq matches the scheme case-sensitively; urlsplit would lower-case it.
        raise HelperError("tier URL file does not hold a postgres:// URL", EXIT_BAD_INPUT)
    if " " in url:
        raise HelperError("tier URL file holds a space; libpq refuses it, use %20", EXIT_BAD_INPUT)
    if re.search(r"%(?![0-9A-Fa-f]{2})", url):
        raise HelperError("tier URL file holds an invalid percent-encoded token; libpq refuses it", EXIT_BAD_INPUT)
    if "%00" in url:
        raise HelperError("tier URL file holds a %00; libpq refuses a percent-encoded NUL", EXIT_BAD_INPUT)
    try:
        parts = urlsplit(url)
    except ValueError:
        raise HelperError("tier URL file does not hold a valid postgres:// URL", EXIT_BAD_INPUT)
    if parts.scheme not in URL_SCHEMES:
        raise HelperError("tier URL file does not hold a postgres:// URL", EXIT_BAD_INPUT)
    if not parts.netloc:
        raise HelperError("tier URL file has an empty host part (postgres:///db...); it is refused",
                          EXIT_BAD_INPUT)
    if "@" in parts.path or "@" in parts.query:
        # libpq ends the userinfo at the first '@' before '/', urllib at '/', '?' or '#'.
        raise HelperError("tier URL file has an '@' after the host part; percent-encode it", EXIT_BAD_INPUT)
    if parts.netloc.count("@") > 1:
        # urllib splits the userinfo at the last '@', libpq at the first.
        raise HelperError("tier URL file has more than one '@' in the host part; percent-encode '@' as %40",
                          EXIT_BAD_INPUT)
    password = None
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, raw_password = userinfo.split(":", 1)
            password = unquote(raw_password, errors="surrogateescape")
            userinfo = user
        netloc = f"{userinfo}@{hostport}" if userinfo else hostport
    # libpq accepts one trailing '&' and refuses every other empty segment.
    body = parts.query[:-1] if parts.query.endswith("&") else parts.query
    segments = body.split("&") if parts.query else []
    if any(not seg for seg in segments):
        raise HelperError("tier URL file has an empty query segment; libpq refuses it", EXIT_BAD_INPUT)
    if any("=" not in seg for seg in segments):
        # A bare segment is a value, not a key, so it is refused without being named.
        raise HelperError("tier URL file has a query parameter without '='", EXIT_BAD_INPUT)
    if any(seg.count("=") > 1 for seg in segments):
        # A second '=' makes the remainder (';password=...') part of one value; libpq refuses it.
        raise HelperError("tier URL file has a query parameter with more than one '='", EXIT_BAD_INPUT)
    kept = []
    removed = False
    for seg in segments:
        # libpq percent-decodes only: '+' is a plus, not a space (#6221), and %XX is one raw byte.
        raw_key, raw_value = seg.split("=", 1)
        key = unquote(raw_key, errors="surrogateescape")
        if key.lower() == "sslpassword":
            raise HelperError("tier URL file carries sslpassword; use a key without a passphrase", EXIT_BAD_INPUT)
        if key == "password":
            password = unquote(raw_value, errors="surrogateescape")
            removed = True
        elif key in ALLOWED_QUERY_KEYS:
            if key == "connect_timeout" and not valid_connect_timeout(unquote(raw_value, errors="surrogateescape")):
                # libpq reads 0 as "wait forever": an orphaned psql would then never exit (#6338).
                raise HelperError(f"tier URL file has a connect_timeout outside 1..{MAX_CONNECT_TIMEOUT_SECONDS} "
                                  "seconds; libpq reads 0 as no limit", EXIT_BAD_INPUT)
            kept.append(seg)
        else:
            # An unlisted key can be the tail of a password that held a raw '&': name known keywords only.
            lowered = key.lower()
            name = lowered if lowered in KNOWN_KEY_NAMES else None
            what = "an unlisted query key"
            if name:
                what = f"query key {name}" if key == name else f"query key {name} (keys are case-sensitive)"
            raise HelperError(f"tier URL file carries {what}, which is not on the allowlist of "
                              "non-secret libpq parameters", EXIT_BAD_INPUT)
    if password is not None and "\x00" in password:
        raise HelperError("tier URL file password decodes to a NUL; it cannot be passed to psql", EXIT_BAD_INPUT)
    if password is None:
        return url, None  # nothing moved to the environment: psql gets the URL as written
    query = "&".join(kept) if removed else parts.query
    # Concatenate: urlunsplit drops '//' when the netloc is empty (':pw@' with a host in the query).
    return f"{parts.scheme}://{netloc}{parts.path}" + (f"?{query}" if query else ""), password


def split_database(target):
    """Return (target without its database path segment, decoded database name or None) (#6181).

    The name travels in ``PGDATABASE`` so that psql's argv carries no path component: a database name that
    equals a secret would otherwise show on every psql command line.  ``target`` is a URL that
    ``psql_target`` already validated; everything else is kept as written.
    """
    scheme_end = target.index("://") + 3
    cut = min((i for i in (target.find("/", scheme_end), target.find("?", scheme_end)) if i != -1),
              default=len(target))
    if cut == len(target) or target[cut] == "?":
        return target, None
    query_at = target.find("?", cut)
    path_end = len(target) if query_at == -1 else query_at
    database = unquote(target[cut + 1:path_end], errors="surrogateescape")
    if "\x00" in database:
        raise HelperError("tier URL file database name decodes to a NUL; it cannot be passed to psql", EXIT_BAD_INPUT)
    return target[:cut] + target[path_end:], (database or None)


def probe_target(url):
    """Return (psql target, password or None, database) for ``url``; refuse a URL that names no database (#6676).

    The database is the one libpq uses (#6871): the LAST ``dbname`` query value when the query has a ``dbname``
    key (it beats the URL path), else the URL path (moved to ``PGDATABASE`` by ``split_database``).  When that is
    empty libpq falls back to the user name or a caller's ``PGDATABASE``, so the URL is refused.
    """
    target, password = psql_target(url)
    target, database = split_database(target)
    query = target.split("?", 1)[1] if "?" in target else ""
    dbnames = [value for key, _, value in (seg.partition("=") for seg in query.split("&") if seg)
               if unquote(key, errors="surrogateescape") == "dbname"]
    named = bool(dbnames) and bool(dbnames[-1])
    if dbnames and not named:
        database = None  # #6871: an empty last dbname beats the path, so libpq's effective database is empty
    if database is None and not named:
        raise HelperError("tier URL file names no database; add /<dbname> to the URL", EXIT_BAD_INPUT)
    return target, password, database


def psql_env(password, database):
    """psql's environment: PSQL_ENV_KEEP and LC_* from the caller, then the helper's own PG* values (#6676)."""
    env = {key: value for key, value in os.environ.items() if key in PSQL_ENV_KEEP or key.startswith("LC_")}
    if password is not None:
        env["PGPASSWORD"] = password
    if database is not None:
        env["PGDATABASE"] = database  # #6181: the name is not on argv
    env["PGCONNECT_TIMEOUT"] = CONNECT_TIMEOUT_SECONDS  # a connect_timeout in the URL overrides it
    return env


_interrupt = {"defer": False, "pending": False}


def interrupt_signals():
    """Every signal valid on this platform except NOT_INTERRUPT_SIGNALS."""
    skip = {getattr(signal, name) for name in NOT_INTERRUPT_SIGNALS if hasattr(signal, name)}
    return sorted((s for s in signal.valid_signals() if s not in skip), key=int)


def install_interrupt_handlers(handler=None):
    """Route every interrupt signal to ``handler`` (default ``note_interrupt``); no-op off the main thread."""
    if threading.current_thread() is not threading.main_thread():
        return
    for signum in interrupt_signals():
        try:
            signal.signal(signum, handler or note_interrupt)
        except (OSError, RuntimeError, ValueError):
            continue  # a signal this runtime refuses to handle keeps its action; the supervisor still covers it


def note_interrupt(signum, frame):
    """Signal handler: raise, except while a psql child is live, then only record it (#6337).

    Raising between the fork and the guard around ``communicate`` would escape the guard and
    leave psql running with PGPASSWORD; the probe polls ``pending`` and stops the child itself.
    """
    if _interrupt["defer"]:
        _interrupt["pending"] = True
        return
    raise KeyboardInterrupt


@contextlib.contextmanager
def deferred_interrupts():
    """Hold signals as a flag while the psql child is spawned and awaited; re-raise on exit."""
    _interrupt["pending"] = False
    _interrupt["defer"] = True
    try:
        yield
    finally:
        _interrupt["defer"] = False
        if _interrupt["pending"]:
            _interrupt["pending"] = False
            raise KeyboardInterrupt


def wait_for_probe(proc, timeout_seconds=None):
    """communicate() in short slices so a recorded signal is noticed within PROBE_POLL_SECONDS.

    Returns ``(stdout, stderr)``.  ``timeout_seconds`` defaults to PROBE_TIMEOUT_SECONDS (read at call time).
    """
    limit = PROBE_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    deadline = time.monotonic() + limit
    while True:
        if _interrupt["pending"]:
            raise KeyboardInterrupt
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(proc.args, limit)
        try:
            return proc.communicate(timeout=min(PROBE_POLL_SECONDS, remaining))
        except subprocess.TimeoutExpired:
            if proc.poll() is not None:
                # the supervisor died before psql (e.g. SIGKILL) and psql still holds the output pipes open
                kill_group(proc)
            continue


def kill_group(proc):
    """SIGKILL the supervisor's session and process group: the supervisor and psql, which holds PGPASSWORD."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass  # already gone


def stop_child(proc):
    """Kill the supervisor and psql and reap the supervisor."""
    kill_group(proc)
    try:
        proc.communicate()
    except OSError:
        pass  # already gone


def supervise(fd, deadline_seconds, argv):
    """Run psql and kill it when the helper dies, a signal arrives or the deadline passes (#6517, #6505).

    ``fd`` is the read end of a pipe whose only write end the helper holds: it reaches EOF when the helper
    exits for ANY reason, SIGKILL included, which no handler can observe.  This process is the only thing
    that outlives the helper, so it is small, ignores nothing and polls every PROBE_POLL_SECONDS.
    """
    stopped = []
    install_interrupt_handlers(lambda signum, frame: stopped.append(signum))
    if stopped:
        return EXIT_UNAVAILABLE
    deadline = time.monotonic() + deadline_seconds
    try:
        proc = subprocess.Popen(argv)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 127
    while True:
        returned = proc.poll()
        if returned is not None:
            return returned if returned >= 0 else 128 - returned
        if stopped or time.monotonic() >= deadline:
            break
        try:
            if select.select([fd], [], [], PROBE_POLL_SECONDS)[0] and os.read(fd, 1) == b"":
                break  # the helper is gone
        except (OSError, ValueError):
            break
    proc.kill()
    proc.wait()
    return EXIT_UNAVAILABLE


def supervise_main(argv):
    """Entry for ``--supervise <fd> <seconds> -- psql ...``."""
    try:
        sep = argv.index("--")
        fd, seconds = int(argv[0]), float(argv[1])
    except (ValueError, IndexError):
        return EXIT_BAD_INPUT
    return supervise(fd, seconds, argv[sep + 1:])


def run_supervised(psql_argv, env, timeout_seconds=None, what="age probe"):
    """Run psql under the supervisor (#6517, #6505, #6337); return ``(returncode, stdout, stderr)``.

    The one spawn-and-wait path for every probe of the tier: psql is the supervisor's child in its own session,
    a recorded signal or an error stops the whole group before the exception propagates (never a psql left
    holding PGPASSWORD), and a supervisor death kills the group.  ``returncode`` is the supervisor's: psql's own
    exit code, ``128+N`` for a psql killed by signal N (#6643), a negative value when the supervisor itself was
    killed.  Raises ``subprocess.TimeoutExpired`` (psql already stopped), ``KeyboardInterrupt`` (a recorded
    signal, psql already stopped) or HelperError (``what`` names the caller in the message).
    """
    limit = PROBE_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    with deferred_interrupts():
        # The supervisor holds the read end; the helper keeps the write end until psql is reaped.  The helper
        # dying for ANY reason closes it, and the supervisor then kills psql (#6517).
        read_fd, write_fd = os.pipe()
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.abspath(__file__), SUPERVISE_FLAG, str(read_fd),
                 str(limit + SUPERVISOR_GRACE_SECONDS), "--"] + psql_argv,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=env,
                pass_fds=(read_fd,), start_new_session=True,
            )
        except ValueError as exc:
            os.close(write_fd)
            # subprocess refuses a NUL in argv or env before spawning anything.
            raise HelperError(f"{what} refused its psql arguments ({type(exc).__name__})", EXIT_BAD_INPUT)
        except (OSError, subprocess.SubprocessError) as exc:
            os.close(write_fd)
            raise HelperError(f"{what} could not run psql ({type(exc).__name__})", EXIT_UNAVAILABLE)
        finally:
            os.close(read_fd)
        try:
            try:
                stdout, stderr = wait_for_probe(proc, limit)
            except subprocess.TimeoutExpired:
                stop_child(proc)
                raise
            except BaseException:
                stop_child(proc)  # a recorded signal or error: never leave psql (and its PGPASSWORD) behind
                raise
            if proc.returncode < 0:
                kill_group(proc)  # the supervisor itself was killed: psql may still be in its group
        finally:
            os.close(write_fd)
    return proc.returncode, stdout, stderr


def probe_sql(pins=None):
    """The probe's only SQL: does the tier offer age at the SSOT EXPECTED_AGE_VERSION (#6896, #9927)."""
    return PROBE_SQL_TEMPLATE.format((pins or certified_pins())["EXPECTED_AGE_VERSION"])


def probe_lists_age(psql, url):
    """Return True when the tier lists ``age`` at the certified version in pg_available_extensions."""
    target, password, database = probe_target(url)  # #6676: refuses a URL that names no database
    env = psql_env(password, database)  # #6676: an allowlist; no caller PG* variable reaches psql
    psql_argv = [psql, target, "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", probe_sql()]
    try:
        returncode, stdout, _stderr = run_supervised(psql_argv, env)
    except subprocess.TimeoutExpired:
        raise HelperError("age probe could not run psql (TimeoutExpired)", EXIT_UNAVAILABLE)
    if returncode < 0:
        # #6728: psql's own signals arrive as 128+N (#6643); a negative code is the supervisor's death.
        raise HelperError(f"age probe failed: the psql supervisor was killed by signal {-returncode}",
                          EXIT_UNAVAILABLE)
    if returncode != 0:
        # psql stderr is deliberately not echoed (it can carry connection detail).
        raise HelperError(f"age probe failed: psql exited {returncode}", EXIT_UNAVAILABLE)
    answer = stdout.strip()
    if answer not in ("0", "1"):
        # #6677: only a count is an answer; anything else must not read as "age missing" and trigger a restore
        raise HelperError("age probe failed: psql printed no 0/1 answer", EXIT_UNAVAILABLE)
    return answer == "1"


def pg_config_value(pg_config, flag):
    try:
        proc = subprocess.run(
            [pg_config, flag], capture_output=True, text=True, errors="replace", check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise HelperError(f"pg_config {flag} could not run ({type(exc).__name__})", EXIT_BAD_INPUT)
    value = proc.stdout.strip()
    if proc.returncode != 0 or not value:
        raise HelperError(f"pg_config {flag} failed (exit {proc.returncode})", EXIT_BAD_INPUT)
    return Path(value)


def dest_dirs(pg_config):
    return {
        "lib": pg_config_value(pg_config, "--pkglibdir"),
        "share": pg_config_value(pg_config, "--sharedir") / "extension",
    }


def sha256_of_regular_file(path, refuse_writable=False):
    """sha256 of path when it is a regular file (not a symlink), else None.

    With refuse_writable, a group- or world-writable file also gives None (#7016).
    """
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode) or (refuse_writable and mode & (stat.S_IWGRP | stat.S_IWOTH)):
            return None
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


def installed_ok(dests):
    """True when every manifest file is at its destination with the pinned hash and not group- or world-writable.

    #7016: right bytes are not enough; a writable age.dylib in pkglibdir lets any local user replace code the
    postgres backend loads, so it counts as not installed and the restore rewrites it with the source's mode.
    """
    for sub, name, pin in MANIFEST:
        digest = sha256_of_regular_file(dests[sub] / name, refuse_writable=True)
        if digest is None or digest in REFUSED_SHAS or digest != pin:  # #8282: a refused build is never healthy
            return False
    return True


def manifest_is_certified(pins=None):
    """True when MANIFEST pins a build of the SSOT AGE_SOURCE_COMMIT (#9927)."""
    return MANIFEST_SOURCE_COMMIT == (pins or certified_pins())["AGE_SOURCE_COMMIT"]


def installed_lib_safe(dests):
    """True when every MANIFEST lib file is installed, regular, not group/world-writable and not refused.

    The check that still holds while MANIFEST pins another build (#9927): no digest pin, but #7016 and #8282.
    """
    for sub, name, _pin in MANIFEST:
        if sub != "lib":
            continue
        digest = sha256_of_regular_file(dests[sub] / name, refuse_writable=True)
        if digest is None or digest in REFUSED_SHAS:
            return False
    return True


def healthy(args, dests, url):
    if not manifest_is_certified():
        return installed_lib_safe(dests) and probe_lists_age(args.psql, url)
    return installed_ok(dests) and probe_lists_age(args.psql, url)


def check_trusted(st, what):
    if st.st_uid != running_uid():
        raise HelperError(f"age source rejected: {what} is not owned by the running user", EXIT_BAD_INPUT)
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise HelperError(f"age source rejected: {what} is group- or world-writable", EXIT_BAD_INPUT)


def check_dir(path):
    try:
        st = os.lstat(str(path))
    except OSError:
        raise HelperError(f"age source incomplete: {path} is missing", EXIT_BAD_INPUT)
    if stat.S_ISLNK(st.st_mode):
        raise HelperError(f"age source rejected: {path} is a symlink", EXIT_BAD_INPUT)
    if not stat.S_ISDIR(st.st_mode):
        raise HelperError(f"age source rejected: {path} is not a directory", EXIT_BAD_INPUT)
    check_trusted(st, str(path))


def read_source(path, pin):
    """Return (bytes, mode) of a validated manifest file; the hashed bytes are the copied bytes."""
    try:
        if stat.S_ISLNK(os.lstat(str(path)).st_mode):
            raise HelperError(f"age source rejected: {path} is a symlink", EXIT_BAD_INPUT)
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except HelperError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise HelperError(f"age source rejected: {path} is a symlink", EXIT_BAD_INPUT)
        raise HelperError(f"age source incomplete: {path} is missing", EXIT_BAD_INPUT)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise HelperError(f"age source rejected: {path} is not a regular file", EXIT_BAD_INPUT)
        check_trusted(st, str(path))
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read()
    except OSError as exc:
        raise HelperError(f"age source unreadable: {path} ({exc.strerror})", EXIT_BAD_INPUT)
    finally:
        os.close(fd)
    digest = hashlib.sha256(data).hexdigest()
    if digest in REFUSED_SHAS:  # #8282: refused even when MANIFEST pins it
        raise HelperError(f"age source rejected: {path} {REFUSED_REASON}", EXIT_BAD_INPUT)
    if digest != pin:
        raise HelperError(f"age source rejected: {path} does not match its pinned sha256", EXIT_BAD_INPUT)
    return data, stat.S_IMODE(st.st_mode)


def load_sources(age_dir, pins=None):
    """Validate the source tree and return [(sub, name, bytes, mode)] in MANIFEST order.

    #9927: refuses before reading any source byte when MANIFEST pins a build of another AGE commit than the SSOT.
    """
    check_dir(age_dir)
    certified = (pins or certified_pins())["AGE_SOURCE_COMMIT"]
    if MANIFEST_SOURCE_COMMIT != certified:
        raise HelperError(f"age source refused: MANIFEST pins a build of apache/age "
                          f"{MANIFEST_SOURCE_COMMIT[:AGE_DIR_COMMIT_CHARS]}, the certified AGE_SOURCE_COMMIT is "
                          f"{certified[:AGE_DIR_COMMIT_CHARS]}; re-pin MANIFEST to the node build (issue 9929)",
                          EXIT_BAD_INPUT)
    for sub in sorted({sub for sub, _, _ in MANIFEST}):
        check_dir(age_dir / sub)
    return [(sub, name) + read_source(age_dir / sub / name, pin) for sub, name, pin in MANIFEST]


def write_atomic(data, mode, dest):
    """Write data to dest via a per-process temp file + fsync + rename."""
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix=f".{dest.name}.", suffix=TEMP_SUFFIX)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            os.fsync(fh.fileno())
        os.replace(tmp, str(dest))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass  # temp already removed; the original error is re-raised below
        raise


def install(sources, dests):
    """Install every source in MANIFEST order (lib before share); raises OSError on a write error.

    A file written before a later failure is left in place: it carries the pinned
    bytes any runner would write, so it is always safe, and removing it could undo
    a restore that a concurrent runner has already verified (#6161 R2-F1).
    """
    for sub, name, data, mode in sources:
        dests[sub].mkdir(parents=True, exist_ok=True)
        write_atomic(data, mode, dests[sub] / name)


def parse_args(argv):
    p = argparse.ArgumentParser(description="Restore the AGE extension files when a PostgreSQL tree rebuild dropped them (#6161).")
    p.add_argument("--url-file", type=Path, default=DEFAULT_URL_FILE, help="file holding the tier URL")
    p.add_argument("--age-dir", type=Path, default=None,
                   help="node-local AGE dir with share/ and lib/ (tests only; CI uses the SSOT-derived default)")
    p.add_argument("--pg-config", default=None,
                   help="pg_config of the tier the CI leg connects to (its --version must be the certified one); "
                        f"default ${PG_CONFIG_ENV}, which the CI step exports so the pinned call line (#6339) is unchanged")
    p.add_argument("--psql", default=None, help="path to psql (default: pg_config --bindir)/psql")
    args = p.parse_args(argv)
    if not args.pg_config:
        args.pg_config = os.environ.get(PG_CONFIG_ENV) or None
    if not args.pg_config:
        p.error(f"the following arguments are required: --pg-config (or a non-empty ${PG_CONFIG_ENV})")
    return args


def certified_pins(path=None):
    """Read the certified pins from the SSOT (#9927); any missing, repeated or malformed key is exit 2."""
    path = SSOT_FILE if path is None else path
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise HelperError(f"certified pin file {path} is unreadable", EXIT_BAD_INPUT)
    pins = {}
    for key, shape in SSOT_SHAPES.items():
        found = re.findall(rf'^{key}="\$\{{DOCKER_1461_{key}:-([^}}"]*)\}}"', text, re.MULTILINE)
        if len(found) != 1 or re.fullmatch(shape, found[0]) is None:
            raise HelperError(f"certified pin {key} is not set exactly once in {path}", EXIT_BAD_INPUT)
        pins[key] = found[0]
    return pins


# A control character (a newline above all) in the path would split the refusal line and the log (#9967).
PG_CONFIG_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def require_pg_config_path(pg_config):
    """Refuse a pg_config that is not an absolute path to an existing executable regular file (#9967).

    A relative path or a bare name would be resolved against the working directory or PATH, so the heal
    could run another tree's pg_config. A symlink is accepted when it resolves to an executable regular
    file (Homebrew's opt/ prefix is a symlink tree); the checks follow it, and the --version check that
    follows runs the same path. Every refusal is exit 2 (EXIT_BAD_INPUT) with its own message.
    """
    if PG_CONFIG_CONTROL_CHARS.search(pg_config):
        raise HelperError("pg_config path holds a control character", EXIT_BAD_INPUT)
    if not os.path.isabs(pg_config):
        raise HelperError(f"pg_config {pg_config} is not an absolute path", EXIT_BAD_INPUT)
    try:
        st = os.stat(pg_config)
    except FileNotFoundError:
        raise HelperError(f"pg_config {pg_config} does not exist", EXIT_BAD_INPUT)
    except OSError as exc:
        raise HelperError(f"pg_config {pg_config} cannot be examined ({type(exc).__name__})", EXIT_BAD_INPUT)
    if not stat.S_ISREG(st.st_mode):
        raise HelperError(f"pg_config {pg_config} is not a regular file", EXIT_BAD_INPUT)
    if not os.access(pg_config, os.X_OK):
        raise HelperError(f"pg_config {pg_config} is not executable", EXIT_BAD_INPUT)


def require_certified_pg(pg_config, pins):
    """Refuse a pg_config that is not the certified PostgreSQL (#9927): a heal never writes into another tree."""
    try:
        proc = subprocess.run([pg_config, "--version"], capture_output=True, text=True, errors="replace",
                              check=False, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HelperError(f"pg_config --version could not run ({type(exc).__name__})", EXIT_BAD_INPUT)
    reported = proc.stdout.strip()
    want = pins["EXPECTED_PG_VERSION"]
    if proc.returncode != 0 or re.fullmatch(rf"PostgreSQL {re.escape(want)}(?: .*)?", reported) is None:
        shown = reported[:40] if re.fullmatch(r"[ -~]*", reported[:40]) else "an unprintable answer"
        raise HelperError(f"pg_config {pg_config} reports {shown or 'nothing'!s} (exit {proc.returncode}); "
                          f"the certified tier is PostgreSQL {want}", EXIT_BAD_INPUT)


def resolve_args(args, pins):
    """Fill the SSOT- and tier-derived defaults after the pg_config checks (#9927, #9967)."""
    require_pg_config_path(args.pg_config)
    require_certified_pg(args.pg_config, pins)
    if args.psql is None:
        args.psql = str(pg_config_value(args.pg_config, "--bindir") / "psql")
    if args.age_dir is None:
        commit = pins["AGE_SOURCE_COMMIT"][:AGE_DIR_COMMIT_CHARS]
        args.age_dir = Path.home() / AGE_DIR_PARENT / f"age-{pins['EXPECTED_AGE_VERSION']}-{commit}"
    return args


def require_verified_tls(target):
    """Refuse a tier URL that does not pin TLS ``verify-full`` with a root certificate (#7982).

    The enterprise-fed tier is TLS ``verify-full``; a URL with no ``sslmode``, a repeated one or any other value
    (``prefer`` is libpq's default) would send the tier password without certificate and hostname verification, and
    ``verify-full`` without an ``sslrootcert`` leaves the trust anchor to a caller-controlled default.  Messages name
    keys only, never a value and never the URL.
    """
    query = target.split("?", 1)[1] if "?" in target else ""
    pairs = [(unquote(key, errors="surrogateescape"), unquote(value, errors="surrogateescape"))
             for key, _, value in (seg.partition("=") for seg in query.split("&") if seg)]
    modes = [value for key, value in pairs if key == TLS_MODE_KEY]
    if modes != [TLS_REQUIRED_MODE]:
        raise HelperError(f"tier URL file must set exactly one {TLS_MODE_KEY}={TLS_REQUIRED_MODE}", EXIT_BAD_INPUT)
    roots = [value for key, value in pairs if key == TLS_ROOT_KEY]
    if len(roots) != 1 or not roots[0]:
        # libpq reads the LAST value, so a repeated key could end empty (#8018, #8022)
        raise HelperError(f"tier URL file must set exactly one non-empty {TLS_ROOT_KEY} with "
                          f"{TLS_MODE_KEY}={TLS_REQUIRED_MODE}", EXIT_BAD_INPUT)


def read_url(url_file):
    try:
        url = url_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        raise HelperError(f"tier URL file {url_file} is unreadable", EXIT_BAD_INPUT)
    if not url:
        raise HelperError(f"tier URL file {url_file} is empty", EXIT_BAD_INPUT)
    # validate the shape, and that it names a database, before any restore or psql call
    target, _, _ = probe_target(url)
    require_verified_tls(target)  # #7982: never send the tier password without verify-full
    return url


def run(args):
    url = read_url(args.url_file)
    dests = dest_dirs(args.pg_config)
    if healthy(args, dests, url):
        wa.out("age extension available (no restore needed)")
        return
    sources = load_sources(args.age_dir)
    try:
        install(sources, dests)
    except OSError as exc:
        # Another runner may have completed the same restore concurrently.
        if healthy(args, dests, url):
            wa.out("age extension available (restored concurrently by another run)")
            return
        raise HelperError(f"age restore failed: {exc.strerror or exc}", EXIT_UNAVAILABLE)
    if not healthy(args, dests, url):
        raise HelperError("age extension still unavailable after restore from " + str(args.age_dir), EXIT_UNAVAILABLE)
    wa.out(f"age extension restored from {args.age_dir} and available")


def main(argv=None):
    require_workflow_annotation()
    install_interrupt_handlers()  # every catchable signal ends like SIGINT; the probe stops psql first
    try:
        pins = certified_pins()
        run(resolve_args(parse_args(argv), pins))
    except HelperError as exc:
        wa.err(f"ensure-age-extension: {exc}")
        return exc.code
    except KeyboardInterrupt:
        wa.err("ensure-age-extension: interrupted")
        return EXIT_UNAVAILABLE
    return EXIT_OK


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == SUPERVISE_FLAG:
        sys.exit(supervise_main(sys.argv[2:]))
    sys.exit(main())
