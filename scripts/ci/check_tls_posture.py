#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""TLS 1.3 and post-quantum key-exchange posture probe (#10521).

Stdlib-only Python 3.12+. Verifies live TLS endpoints or structured handshake
posture descriptors against ai-memory v1.1.0 cryptographic profiles:

- ``cnsa2``: requires TLSv1.3, AEAD ``TLS_AES_256_GCM_SHA384``, and (when
  ``--require-pq-group`` is set) pure CNSA 2.0 KEM ``MLKEM1024``.
- ``interop``: requires TLSv1.3, approved TLS 1.3 AEAD ciphers
  (``TLS_AES_256_GCM_SHA384`` or ``TLS_CHACHA20_POLY1305_SHA256``), and (when
  ``--require-pq-group`` is set) ``MLKEM1024`` or hybrid ``X25519MLKEM768``.
- ``strict-tls13``: requires TLSv1.3 and refuses any downgraded protocol
  (TLS 1.2 / 1.1 / 1.0 / SSLv3) or weak cipher suite (CBC, RC4, 3DES, NULL,
  EXPORT, MD5, SHA1, anonymous KEX).

Fail-closed: exits non-zero (1) on any protocol downgrade, weak cipher, missing
PQ group (when required), handshake error, or forbidden ``/tmp``/``tmpfs``
output path.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import socket
import ssl
import subprocess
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


SIBLING_PROG = "check_tls_posture"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("out", "err")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


APPROVED_TLS_VERSIONS: frozenset[str] = frozenset({"TLSv1.3"})

CNSA2_CIPHERS: frozenset[str] = frozenset({"TLS_AES_256_GCM_SHA384"})
INTEROP_CIPHERS: frozenset[str] = frozenset(
    {
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    }
)
STRICT_TLS13_CIPHERS: frozenset[str] = frozenset(
    {
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_GCM_SHA256",
    }
)

WEAK_CIPHER_TOKENS: tuple[str, ...] = (
    "NULL",
    "EXPORT",
    "RC4",
    "3DES",
    "DES",
    "CBC",
    "MD5",
    "SHA1",
    "ADH",
    "AECDH",
    "ANON",
    "TLS_RSA_WITH_",
)

CNSA2_PQ_GROUPS: frozenset[str] = frozenset(
    {
        "MLKEM1024",
        "ML-KEM-1024",
        "SECP384R1MLKEM1024",
    }
)
INTEROP_PQ_GROUPS: frozenset[str] = CNSA2_PQ_GROUPS | frozenset(
    {
        "X25519MLKEM768",
        "X25519-ML-KEM-768",
        "SECP256R1MLKEM768",
        "MLKEM768",
        "ML-KEM-768",
    }
)

FORBIDDEN_TMP_PREFIXES: tuple[str, ...] = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/run",
)

_OPENSSL_PROTO_RE = re.compile(r"Protocol\s*:\s*(\S+)")
_OPENSSL_CIPHER_RE = re.compile(r"Cipher\s*:\s*(\S+)")
_OPENSSL_GROUP_RE = re.compile(
    r"(?:Server Temp Key|Negotiated TLS1\.3 group|Peer Temp Key)\s*:\s*([^\n]+)"
)


def _reject_tmp_path(path: pathlib.Path) -> str | None:
    """Return an error string if path is under /tmp or tmpfs, else None."""
    raw = str(path)
    resolved = str(path.resolve(strict=False))
    for candidate in (raw, resolved):
        for prefix in FORBIDDEN_TMP_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return f"refused: path under forbidden tmpfs/tmp root ({prefix}): {path}"
    return None


def _normalize_group(group: str | None) -> str:
    if not group:
        return ""
    cleaned = group.strip().upper().replace("_", "").replace(" ", "")
    return cleaned


def _allowed_ciphers_for_profile(profile: str) -> frozenset[str]:
    if profile == "cnsa2":
        return CNSA2_CIPHERS
    if profile == "interop":
        return INTEROP_CIPHERS
    if profile == "strict-tls13":
        return STRICT_TLS13_CIPHERS
    raise ValueError(f"unknown TLS posture profile: {profile}")


def _allowed_pq_groups_for_profile(profile: str) -> frozenset[str]:
    if profile == "cnsa2":
        return CNSA2_PQ_GROUPS
    return INTEROP_PQ_GROUPS


def evaluate_posture(
    *,
    tls_version: str | None,
    cipher: str | None,
    group: str | None = None,
    profile: str = "cnsa2",
    require_pq_group: bool = False,
    peer_downgrade_accepted: bool = False,
) -> dict[str, Any]:
    """Evaluate a negotiated TLS handshake posture against policy (fail-closed)."""
    violations: list[str] = []

    if peer_downgrade_accepted:
        violations.append(
            "downgrade_accepted: peer accepted a TLS <= 1.2 handshake (must refuse downgrade)"
        )

    if not tls_version or tls_version not in APPROVED_TLS_VERSIONS:
        violations.append(
            f"protocol_downgrade: negotiated {tls_version!r}, required TLSv1.3"
        )

    cipher_upper = (cipher or "").strip().upper()
    if not cipher_upper:
        violations.append("missing_cipher: no negotiated cipher reported")
    else:
        for weak in WEAK_CIPHER_TOKENS:
            if weak in cipher_upper:
                violations.append(
                    f"weak_cipher: negotiated {cipher!r} matches forbidden token {weak!r}"
                )
                break
        allowed_ciphers = _allowed_ciphers_for_profile(profile)
        if cipher_upper not in allowed_ciphers:
            violations.append(
                f"cipher_not_allowed_for_profile: negotiated {cipher!r} not in "
                f"{sorted(allowed_ciphers)} for profile {profile!r}"
            )

    norm_group = _normalize_group(group)
    if require_pq_group:
        allowed_groups = {_normalize_group(g) for g in _allowed_pq_groups_for_profile(profile)}
        if not norm_group:
            violations.append(
                f"missing_pq_group: no negotiated key-exchange group observed "
                f"(profile {profile!r} requires one of {sorted(_allowed_pq_groups_for_profile(profile))})"
            )
        elif not any(g in norm_group for g in allowed_groups):
            violations.append(
                f"non_pq_group: negotiated group {group!r} is not an approved PQ group "
                f"for profile {profile!r} (expected one of {sorted(_allowed_pq_groups_for_profile(profile))})"
            )

    return {
        "status": "PASS" if not violations else "FAIL",
        "profile": profile,
        "require_pq_group": require_pq_group,
        "observed": {
            "tls_version": tls_version,
            "cipher": cipher,
            "group": group,
            "peer_downgrade_accepted": peer_downgrade_accepted,
        },
        "violations": violations,
    }


def _probe_group_via_openssl(
    host: str,
    port: int,
    server_name: str,
    openssl_bin: str,
    timeout: float,
) -> tuple[str | None, str | None, str | None]:
    """Optional argv-only openssl s_client probe to inspect negotiated PQ group."""
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        server_name,
        "-tls1_3",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, None, None

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    proto_m = _OPENSSL_PROTO_RE.search(combined)
    cipher_m = _OPENSSL_CIPHER_RE.search(combined)
    group_m = _OPENSSL_GROUP_RE.search(combined)
    return (
        proto_m.group(1).strip() if proto_m else None,
        cipher_m.group(1).strip() if cipher_m else None,
        group_m.group(1).strip() if group_m else None,
    )


def _probe_downgrade_rejection(
    host: str,
    port: int,
    server_name: str,
    cafile: pathlib.Path | None,
    allow_self_signed: bool,
    timeout: float,
) -> bool:
    """Attempt a TLS 1.2 max-version handshake; return True ONLY if peer dangerously accepts it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if allow_self_signed:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif cafile is not None:
        ctx.load_verify_locations(cafile=str(cafile))
    else:
        ctx.load_default_certs()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name) as tls_sock:
                negotiated = tls_sock.version()
                return negotiated is not None and negotiated != "TLSv1.3"
    except (ssl.SSLError, OSError):
        return False


def probe_live_endpoint(
    *,
    host: str,
    port: int,
    server_name: str | None = None,
    profile: str = "cnsa2",
    require_pq_group: bool = False,
    check_downgrade_rejection: bool = True,
    cafile: pathlib.Path | None = None,
    allow_self_signed: bool = False,
    openssl_bin: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Perform a live TLS probe against host:port and evaluate posture fail-closed."""
    sni = server_name or host
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if allow_self_signed:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif cafile is not None:
        ctx.load_verify_locations(cafile=str(cafile))
    else:
        ctx.load_default_certs()
    # Allow negotiating down to TLS 1.2 on the observation probe so we can
    # explicitly detect a weak peer instead of only seeing an opaque alert.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    tls_version: str | None = None
    cipher_name: str | None = None
    group_name: str | None = None

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls_sock:
                tls_version = tls_sock.version()
                cipher_tuple = tls_sock.cipher()
                cipher_name = cipher_tuple[0] if cipher_tuple else None
                group_fn = getattr(tls_sock, "group", None)
                if callable(group_fn):
                    group_name = group_fn()
    except (ssl.SSLError, OSError) as exc:
        return {
            "status": "FAIL",
            "profile": profile,
            "require_pq_group": require_pq_group,
            "target": f"{host}:{port}",
            "observed": {"tls_version": None, "cipher": None, "group": None},
            "violations": [f"handshake_failed: {type(exc).__name__}: {exc}"],
        }

    if group_name is None and openssl_bin:
        _o_proto, _o_cipher, o_group = _probe_group_via_openssl(
            host, port, sni, openssl_bin, timeout
        )
        if o_group:
            group_name = o_group

    downgrade_accepted = False
    if check_downgrade_rejection:
        downgrade_accepted = _probe_downgrade_rejection(
            host, port, sni, cafile, allow_self_signed, timeout
        )

    result = evaluate_posture(
        tls_version=tls_version,
        cipher=cipher_name,
        group=group_name,
        profile=profile,
        require_pq_group=require_pq_group,
        peer_downgrade_accepted=downgrade_accepted,
    )
    result["target"] = f"{host}:{port}"
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify TLS 1.3 and post-quantum key-exchange posture (#10521)."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--host",
        type=str,
        default=None,
        help="Target TLS host to probe live.",
    )
    mode.add_argument(
        "--evaluate-json",
        type=pathlib.Path,
        default=None,
        help="Evaluate an offline JSON handshake posture descriptor file.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="Target TLS port for --host mode (default: 443).",
    )
    parser.add_argument(
        "--server-name",
        type=str,
        default=None,
        help="Override TLS SNI server name (default: --host).",
    )
    parser.add_argument(
        "--profile",
        choices=("cnsa2", "interop", "strict-tls13"),
        default="cnsa2",
        help="TLS posture profile to enforce (default: cnsa2).",
    )
    parser.add_argument(
        "--require-pq-group",
        action="store_true",
        help="Require an approved post-quantum / hybrid KEM group for the selected profile.",
    )
    parser.add_argument(
        "--skip-downgrade-check",
        action="store_true",
        help="Skip active TLS 1.2 downgrade-rejection probe in --host mode.",
    )
    parser.add_argument(
        "--cafile",
        type=pathlib.Path,
        default=None,
        help="Optional CA bundle path for --host mode.",
    )
    parser.add_argument(
        "--allow-self-signed",
        action="store_true",
        help="Disable certificate verification (hermetic loopback test harnesses only).",
    )
    parser.add_argument(
        "--openssl-bin",
        type=str,
        default=None,
        help="Optional openssl binary path to query negotiated TLS 1.3 PQ group.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Socket timeout in seconds (default: 10.0).",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Optional JSON report output path (never under /tmp or tmpfs).",
    )
    args = parser.parse_args(argv)

    if args.output is not None:
        tmp_err = _reject_tmp_path(args.output)
        if tmp_err is not None:
            wa.err(f"check_tls_posture: {tmp_err}")
            return 1

    if args.evaluate_json is not None:
        try:
            raw = json.loads(args.evaluate_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            wa.err(f"check_tls_posture: failed to read {args.evaluate_json}: {exc}")
            return 1
        if not isinstance(raw, dict):
            wa.err("check_tls_posture: posture descriptor JSON must be an object")
            return 1
        report = evaluate_posture(
            tls_version=raw.get("tls_version"),
            cipher=raw.get("cipher"),
            group=raw.get("group"),
            profile=args.profile,
            require_pq_group=args.require_pq_group,
            peer_downgrade_accepted=bool(raw.get("peer_downgrade_accepted", False)),
        )
    else:
        report = probe_live_endpoint(
            host=args.host,
            port=args.port,
            server_name=args.server_name,
            profile=args.profile,
            require_pq_group=args.require_pq_group,
            check_downgrade_rejection=not args.skip_downgrade_check,
            cafile=args.cafile,
            allow_self_signed=args.allow_self_signed,
            openssl_bin=args.openssl_bin,
            timeout=args.timeout,
        )

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        wa.out(rendered, end="")

    if report["status"] != "PASS":
        for v in report.get("violations", []):
            wa.err(f"check_tls_posture FAIL: {v}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
