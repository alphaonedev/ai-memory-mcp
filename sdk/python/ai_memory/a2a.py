# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Google/LF A2A v1.0.1 client, JCS/JWS Agent Card verifier, and SSE push subscriber.

Matches the daemon's live wire contract (``#10813``, CV-A4 & CV-A3 Option B):

* ``GET /.well-known/agent-card.json`` — leak-free public Agent Card signed
  with RFC 8785 JCS + detached JWS pinned to ``alg = "EdDSA"`` and an enrolled
  ``kid`` with strict Ed25519 verification matching
  ``ed25519_dalek::VerifyingKey::verify_strict``.
* ``POST /api/v1/a2a`` — JSON-RPC 2.0 endpoint with ``A2A-Version: 1.0``
  supporting ``SendMessage``, ``GetTask``, ``ListTasks``, ``CancelTask``,
  ``SubscribeToTask``, and ``GetExtendedAgentCard``.
* ``GET /api/v1/a2a/stream`` — authenticated SSE push plane with
  ``Last-Event-ID`` monotonic cursor recovery, ``lagged`` watermark handling
  (``min_retained_seq``), strict monotonic ``seq`` enforcement, and keepalive
  comment isolation.

TLS verification is delegated exclusively to :func:`ai_memory._tls.build_owned_context`
so unverified contexts, hostname disabling, and TLS < 1.2 are always refused.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import http.client
import ipaddress
import json
import re
import ssl
import threading
import time
from typing import Any, Callable, Iterator
import urllib.parse
import uuid

import ai_memory._tls as _tls  # noqa: PLR0402 - keep submodule DAG acyclic (#10749)
from .errors import AiMemoryError

A2A_RPC_PATH = "/api/v1/a2a"
A2A_STREAM_PATH = "/api/v1/a2a/stream"
AGENT_CARD_PATH = "/.well-known/agent-card.json"
A2A_VERSION_HEADER = "A2A-Version"
A2A_VERSION = "1.0"
LAST_EVENT_ID_HEADER = "Last-Event-ID"
MIME_JSON = "application/json"
MIME_SSE = "text/event-stream"

JWS_ALG_EDDSA = "EdDSA"
MAX_JWS_KID_LEN = 128
MAX_AGENT_CARD_SIGNATURES = 16
MAX_JCS_DEPTH = 64
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_SSE_FRAME_BYTES = 1024 * 1024
DEFAULT_TIMEOUT_SECS = 30.0

_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
# Exact canonical compressed encodings of all 8 Ed25519 small-order torsion points.
_ED25519_SMALL_ORDER_POINTS = frozenset(
    bytes.fromhex(h)
    for h in (
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    )
)

_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_RFC9110_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_FORBIDDEN_EXTRA_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "x-api-key",
        "authorization",
        "a2a-version",
        "last-event-id",
        "content-type",
        "accept",
    }
)

PUBLIC_CARD_ALLOWLIST = frozenset(
    {
        "name",
        "description",
        "version",
        "supportedInterfaces",
        "capabilities",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
        "securitySchemes",
        "securityRequirements",
    }
)
PUBLIC_INTERFACE_ALLOWLIST = frozenset({"url", "protocolBinding", "protocolVersion"})
PUBLIC_CAPABILITIES_ALLOWLIST = frozenset(
    {"streaming", "pushNotifications", "extensions", "extendedAgentCard"}
)
PUBLIC_SKILL_ALLOWLIST = frozenset({"id", "name", "description", "tags"})
JWS_PROTECTED_ALLOWLIST = frozenset({"alg", "kid"})
JWS_SIGNATURE_ENTRY_ALLOWLIST = frozenset({"protected", "signature"})

__all__ = [
    "A2A_RPC_PATH",
    "A2A_STREAM_PATH",
    "A2A_VERSION",
    "A2A_VERSION_HEADER",
    "AGENT_CARD_PATH",
    "A2aClient",
    "A2aDeliveryEvent",
    "A2aLaggedEvent",
    "A2aRpcError",
    "A2aSseSubscriber",
    "A2aStreamError",
    "A2aVerificationError",
    "JWS_ALG_EDDSA",
    "LAST_EVENT_ID_HEADER",
    "MAX_AGENT_CARD_SIGNATURES",
    "MAX_JCS_DEPTH",
    "MAX_JWS_KID_LEN",
    "PUBLIC_CARD_ALLOWLIST",
    "canonical_jcs_bytes",
    "decode_b64url_strict",
    "parse_json_no_duplicates",
    "public_agent_card_jcs",
    "sign_agent_card",
    "verify_agent_card_signature",
    "verify_raw_agent_card_jws",
]


class A2aVerificationError(AiMemoryError):
    """Raised when an Agent Card or detached JWS fails fail-closed verification."""


class A2aRpcError(AiMemoryError):
    """Raised when an A2A JSON-RPC 2.0 call returns an error envelope."""

    def __init__(
        self,
        message: str,
        *,
        code: int,
        data: Any = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, payload=data)
        self.code = code
        self.data = data


class A2aStreamError(AiMemoryError):
    """Raised when the A2A SSE push stream fails or exhausts reconnects."""


@dataclass(frozen=True)
class A2aDeliveryEvent:
    """Content-free A2A delivery notification received over ``/api/v1/a2a/stream``."""

    seq: int
    event_kind: str
    task_id: str | None
    recipient_agent_id: str | None
    namespace: str | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class A2aLaggedEvent:
    """Synthetic ``event: lagged`` marker carrying the daemon's retention floor."""

    min_retained_seq: int


def _require_cryptography() -> tuple[Any, Any]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ImportError(
            "A2A Ed25519 verification requires 'cryptography'. "
            'Install with: pip install "ai-memory-mcp[attestation]"'
        ) from exc
    return Ed25519PublicKey, InvalidSignature


def _check_ed25519_point_strict(point_bytes: bytes, label: str) -> None:
    """Reject non-canonical encodings and all 8 small-order Ed25519 torsion points."""
    if len(point_bytes) != 32:
        raise A2aVerificationError(f"invalid Ed25519 {label} length")
    y = int.from_bytes(point_bytes, "little") & ((1 << 255) - 1)
    sign = (point_bytes[31] >> 7) & 1
    if y >= _ED25519_P:
        raise A2aVerificationError(f"non-canonical Ed25519 {label} (y >= p)")
    # For x == 0 (y == 1 or y == p - 1), sign bit 1 is non-canonical per RFC 8032.
    if sign == 1 and y in (1, _ED25519_P - 1):
        raise A2aVerificationError(f"non-canonical Ed25519 {label} sign bit")
    if point_bytes in _ED25519_SMALL_ORDER_POINTS:
        raise A2aVerificationError(f"small-order Ed25519 torsion {label} rejected")


def _check_ed25519_sig_strict(sig_bytes: bytes) -> None:
    """Enforce ed25519_dalek::verify_strict parity on (R, S) before verify()."""
    if len(sig_bytes) != 64:
        raise A2aVerificationError("Ed25519 JWS signature must be 64 bytes")
    _check_ed25519_point_strict(sig_bytes[:32], "signature R")
    s_val = int.from_bytes(sig_bytes[32:], "little")
    if s_val == 0 or s_val >= _ED25519_L:
        raise A2aVerificationError("non-canonical or zero Ed25519 signature scalar S")


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    lower = host.lower().strip("[]")
    if lower == "localhost":
        return True
    try:
        return ipaddress.ip_address(lower).is_loopback
    except ValueError:
        return False


def _validate_base_url(base_url: str) -> urllib.parse.SplitResult:
    u = urllib.parse.urlsplit(base_url.strip())
    if u.username is not None or u.password is not None:
        raise ValueError("embedded credentials in base_url are forbidden")
    if u.query or u.fragment:
        raise ValueError("base_url must not include query or fragment components")
    if u.scheme == "https" and u.hostname:
        return u
    if u.scheme == "http" and _is_loopback_host(u.hostname):
        return u
    raise ValueError(
        f"insecure or unsupported base_url {base_url!r}: use https:// "
        "(plaintext http:// is allowed on loopback hosts only)"
    )


def _valid_public_origin(origin: str) -> bool:
    if origin.count("://") != 1:
        return False
    u = urllib.parse.urlsplit(origin)
    if u.scheme not in ("http", "https"):
        return False
    if not u.hostname or u.username is not None or u.password is not None:
        return False
    if "//" in (u.path or ""):
        return False
    if u.path not in ("", "/") or u.query or u.fragment:
        return False
    return True


def _reject_float(raw: str) -> Any:
    raise A2aVerificationError(f"floating-point number forbidden in A2A JCS payload: {raw}")


def _reject_constant(raw: str) -> Any:
    raise A2aVerificationError(f"non-finite JSON constant forbidden: {raw}")


def _check_depth_iterative(root: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise A2aVerificationError(f"JSON nesting depth exceeds maximum {max_depth}")
        if isinstance(node, dict):
            for v in node.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _object_pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise A2aVerificationError(f"duplicate JSON key in agent card: {k}")
        out[k] = v
    return out


def parse_json_no_duplicates(raw: bytes | str, max_depth: int = MAX_JCS_DEPTH) -> Any:
    """Parse UTF-8 JSON rejecting duplicate keys, floats, NaN/Inf, and deep nesting."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise A2aVerificationError(f"invalid UTF-8 JSON: {exc}") from exc
    else:
        text = raw
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_pairs_no_duplicates,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except A2aVerificationError:
        raise
    except RecursionError as exc:
        raise A2aVerificationError(f"JSON nesting depth exceeds maximum {max_depth}") from exc
    except ValueError as exc:
        raise A2aVerificationError(f"invalid JSON: {exc}") from exc
    _check_depth_iterative(value, max_depth)
    return value


def _utf16_sort_key(key: str) -> bytes:
    """RFC 8785 §3.2.3 UTF-16 code-unit lexicographic sort key."""
    return key.encode("utf-16-be")


def _encode_jcs_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _write_jcs_value(value: Any, out: list[str], depth: int) -> None:
    if depth > MAX_JCS_DEPTH:
        raise A2aVerificationError(f"JCS nesting depth exceeds maximum {MAX_JCS_DEPTH}")
    if value is None:
        out.append("null")
    elif isinstance(value, bool):
        out.append("true" if value else "false")
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, float):
        raise A2aVerificationError("floating-point values are forbidden in A2A JCS")
    elif isinstance(value, str):
        out.append(_encode_jcs_string(value))
    elif isinstance(value, list):
        out.append("[")
        for idx, item in enumerate(value):
            if idx:
                out.append(",")
            _write_jcs_value(item, out, depth + 1)
        out.append("]")
    elif isinstance(value, dict):
        out.append("{")
        keys = sorted(value.keys(), key=_utf16_sort_key)
        for idx, k in enumerate(keys):
            if not isinstance(k, str):
                raise A2aVerificationError("JCS object keys must be strings")
            if idx:
                out.append(",")
            out.append(_encode_jcs_string(k))
            out.append(":")
            _write_jcs_value(value[k], out, depth + 1)
        out.append("}")
    else:
        raise A2aVerificationError(f"unsupported JCS value type: {type(value).__name__}")


def canonical_jcs_bytes(value: Any) -> bytes:
    """Serialize ``value`` as deterministic RFC 8785 JCS UTF-8 bytes (no floats)."""
    out: list[str] = []
    _write_jcs_value(value, out, 0)
    return "".join(out).encode("utf-8")


def decode_b64url_strict(raw: str, field: str) -> bytes:
    """Decode canonical unpadded base64url, rejecting padding or non-zero trailing bits."""
    if not isinstance(raw, str) or not raw:
        raise A2aVerificationError(f"invalid canonical base64url in {field}")
    if "=" in raw or any(ch.isspace() for ch in raw):
        raise A2aVerificationError(f"invalid canonical base64url in {field}")
    pad = "=" * ((4 - (len(raw) % 4)) % 4)
    try:
        decoded = base64.urlsafe_b64decode((raw + pad).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise A2aVerificationError(f"invalid canonical base64url in {field}") from exc
    canonical = base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii")
    if canonical != raw:
        raise A2aVerificationError(f"non-canonical base64url in {field}")
    return decoded


def _encode_b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _validate_kid(kid: Any) -> str:
    if not isinstance(kid, str) or not kid:
        raise A2aVerificationError("invalid JWS kid")
    if len(kid.encode("utf-8")) > MAX_JWS_KID_LEN:
        raise A2aVerificationError("invalid JWS kid")
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in kid):
        raise A2aVerificationError("invalid JWS kid")
    return kid


def _check_allowed_keys(obj: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    for key in obj:
        if key not in allowed:
            raise A2aVerificationError(f"public agent card allowlist: disallowed field {ctx}.{key}")


def _reject_null_fields(obj: dict[str, Any], ctx: str) -> None:
    for key, val in obj.items():
        if val is None:
            raise A2aVerificationError(f"public agent card allowlist: null value in {ctx}.{key}")


def public_agent_card_jcs(card: dict[str, Any]) -> bytes:
    """Validate ``card`` against the strict public allowlist and return JCS bytes."""
    if not isinstance(card, dict):
        raise A2aVerificationError("public agent card must be a JSON object")
    stripped = {k: v for k, v in card.items() if k != "signatures"}
    _check_allowed_keys(stripped, PUBLIC_CARD_ALLOWLIST, "card")
    _reject_null_fields(stripped, "card")

    if "supportedInterfaces" in stripped:
        ifaces = stripped["supportedInterfaces"]
        if not isinstance(ifaces, list):
            raise A2aVerificationError("supportedInterfaces must be a list")
        for iface in ifaces:
            if not isinstance(iface, dict):
                raise A2aVerificationError("supportedInterfaces[] entry must be an object")
            _check_allowed_keys(iface, PUBLIC_INTERFACE_ALLOWLIST, "supportedInterfaces[]")
            _reject_null_fields(iface, "supportedInterfaces[]")
            url = iface.get("url")
            if not isinstance(url, str) or not url.endswith(A2A_RPC_PATH):
                raise A2aVerificationError("invalid public agent card interface URL")
            origin = url[: -len(A2A_RPC_PATH)]
            if not _valid_public_origin(origin):
                raise A2aVerificationError("invalid public agent card origin URL")

    if "capabilities" in stripped:
        caps = stripped["capabilities"]
        if not isinstance(caps, dict):
            raise A2aVerificationError("capabilities must be an object")
        _check_allowed_keys(caps, PUBLIC_CAPABILITIES_ALLOWLIST, "capabilities")
        _reject_null_fields(caps, "capabilities")

    if "skills" in stripped:
        skills = stripped["skills"]
        if not isinstance(skills, list):
            raise A2aVerificationError("skills must be a list")
        for skill in skills:
            if not isinstance(skill, dict):
                raise A2aVerificationError("skills[] entry must be an object")
            _check_allowed_keys(skill, PUBLIC_SKILL_ALLOWLIST, "skills[]")
            _reject_null_fields(skill, "skills[]")

    return canonical_jcs_bytes(stripped)


def _signing_input(protected_b64: str, payload_jcs: bytes) -> bytes:
    payload_b64 = _encode_b64url_nopad(payload_jcs)
    return f"{protected_b64}.{payload_b64}".encode("ascii")


def _coerce_verify_key(key: Any) -> tuple[Any, bytes]:
    ed25519_pub_cls, _ = _require_cryptography()
    if isinstance(key, ed25519_pub_cls):
        return key, key.public_bytes_raw()
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        raw = bytes(key)
        _check_ed25519_point_strict(raw, "public key")
        return ed25519_pub_cls.from_public_bytes(raw), raw
    raise A2aVerificationError("resolved key must be an Ed25519PublicKey or 32-byte raw key")


def sign_agent_card(card: dict[str, Any], kid: str, signing_key: Any) -> dict[str, str]:
    """Produce a detached EdDSA JWS signature matching the daemon's format."""
    valid_kid = _validate_kid(kid)
    payload_jcs = public_agent_card_jcs(card)
    protected_jcs = canonical_jcs_bytes({"alg": JWS_ALG_EDDSA, "kid": valid_kid})
    protected_b64 = _encode_b64url_nopad(protected_jcs)
    raw_input = _signing_input(protected_b64, payload_jcs)
    if hasattr(signing_key, "sign"):
        sig_bytes = signing_key.sign(raw_input)
    else:
        raise TypeError("signing_key must provide a .sign(bytes) -> bytes method")
    return {
        "protected": protected_b64,
        "signature": _encode_b64url_nopad(sig_bytes),
    }


def verify_agent_card_signature(
    card: dict[str, Any],
    sig: dict[str, Any],
    resolve_key: Callable[[str], Any | None],
) -> str:
    """Verify one detached JWS entry over ``card``'s strict public JCS bytes."""
    if not isinstance(sig, dict):
        raise A2aVerificationError("signature entry must be an object")
    for key in sig:
        if key not in JWS_SIGNATURE_ENTRY_ALLOWLIST:
            if key == "header" and isinstance(sig["header"], dict) and sig["header"]:
                bad_key = next(iter(sig["header"].keys()))
                raise A2aVerificationError(f"forbidden JWS header parameter: {bad_key}")
            raise A2aVerificationError(f"forbidden JWS header parameter: {key}")

    protected_b64 = sig.get("protected")
    if not isinstance(protected_b64, str):
        raise A2aVerificationError("missing protected JWS header")
    protected_bytes = decode_b64url_strict(protected_b64, "protected")
    protected_val = parse_json_no_duplicates(protected_bytes)
    if not isinstance(protected_val, dict):
        raise A2aVerificationError("protected header must be a JSON object")
    for key in protected_val:
        if key not in JWS_PROTECTED_ALLOWLIST:
            raise A2aVerificationError(f"forbidden JWS header parameter: {key}")
    if canonical_jcs_bytes(protected_val) != protected_bytes:
        raise A2aVerificationError("protected header must be RFC 8785 JCS canonical")

    alg = protected_val.get("alg")
    if alg != JWS_ALG_EDDSA:
        raise A2aVerificationError(f"unsupported JWS alg {alg!r}; only EdDSA is allowed")
    kid = _validate_kid(protected_val.get("kid"))

    resolved = resolve_key(kid)
    if resolved is None:
        raise A2aVerificationError(f"unknown enrolled JWS kid: {kid}")
    pub_key, pub_raw = _coerce_verify_key(resolved)
    _check_ed25519_point_strict(pub_raw, "public key")

    sig_b64 = sig.get("signature")
    if not isinstance(sig_b64, str):
        raise A2aVerificationError("missing JWS signature")
    sig_bytes = decode_b64url_strict(sig_b64, "signature")
    _check_ed25519_sig_strict(sig_bytes)

    payload_jcs = public_agent_card_jcs(card)
    raw_input = _signing_input(protected_b64, payload_jcs)
    _, invalid_sig_exc = _require_cryptography()
    try:
        pub_key.verify(sig_bytes, raw_input)
    except invalid_sig_exc as exc:
        raise A2aVerificationError("Ed25519 JWS signature verification failed") from exc
    return kid


def verify_raw_agent_card_jws(
    raw: bytes | str,
    resolve_key: Callable[[str], Any | None],
) -> tuple[dict[str, Any], list[str]]:
    """Parse raw JSON bytes strictly and verify every detached EdDSA signature."""
    card = parse_json_no_duplicates(raw)
    if not isinstance(card, dict):
        raise A2aVerificationError("agent card must be a JSON object")
    sigs = card.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise A2aVerificationError("signed agent card has no signatures")
    if len(sigs) > MAX_AGENT_CARD_SIGNATURES:
        raise A2aVerificationError(
            f"signed agent card has {len(sigs)} signatures (max {MAX_AGENT_CARD_SIGNATURES})"
        )
    seen_kids: set[str] = set()
    verified_kids: list[str] = []
    for entry in sigs:
        kid = verify_agent_card_signature(card, entry, resolve_key)
        if kid in seen_kids:
            raise A2aVerificationError(f"duplicate JWS kid on agent card: {kid}")
        seen_kids.add(kid)
        verified_kids.append(kid)
    return card, verified_kids


def _validate_header_name(name: str) -> str:
    if not isinstance(name, str) or not _RFC9110_TOKEN_RE.match(name):
        raise ValueError(f"invalid HTTP header name {name!r}")
    if name.lower() in _FORBIDDEN_EXTRA_HEADERS:
        raise ValueError(f"extra_headers must not override reserved header {name!r}")
    return name


def _validate_header_value(name: str, value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"header {name!r} value must be a string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"header {name!r} must not contain control characters or NUL")
    return value


def _build_owned_ssl_context(
    ca_cert: str | None,
    ssl_context: ssl.SSLContext | None,
) -> ssl.SSLContext:
    if ssl_context is not None and ca_cert is not None:
        raise ValueError("pass either ca_cert or ssl_context, not both")
    verify_arg: object = ssl_context if ssl_context is not None else (ca_cert if ca_cert is not None else True)
    return _tls.build_owned_context(verify_arg)


def _read_bounded(resp: http.client.HTTPResponse, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(65536, limit - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise AiMemoryError(f"response body exceeded {limit} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _open_conn(
    parsed: urllib.parse.SplitResult,
    timeout: float | None,
    ssl_ctx: ssl.SSLContext | None,
) -> http.client.HTTPConnection:
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        assert ssl_ctx is not None
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _parse_sse_frame(lines: list[str]) -> tuple[str | None, str, str] | None:
    """Parse one blank-line-terminated SSE block; returns (id, event, data) or None."""
    event_id: str | None = None
    event_name = "message"
    data_lines: list[str] = []
    for raw in lines:
        if not raw or raw.startswith(":"):
            continue
        if ":" in raw:
            field, value = raw.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field, value = raw, ""
        if field == "id":
            event_id = value
        elif field == "event":
            event_name = value
        elif field == "data":
            data_lines.append(value)
    if not data_lines and event_name == "message" and event_id is None:
        return None
    return event_id, event_name, "\n".join(data_lines)


def _decode_sse_event(
    event_id: str | None,
    event_name: str,
    data: str,
    last_seq: int,
) -> tuple[A2aDeliveryEvent | A2aLaggedEvent | None, int]:
    if event_name == "lagged":
        try:
            payload = json.loads(data) if data else {}
        except ValueError as exc:
            raise A2aStreamError(f"invalid lagged SSE JSON payload: {exc}") from exc
        if not isinstance(payload, dict):
            raise A2aStreamError("lagged SSE payload must be a JSON object")
        min_seq = payload.get("min_retained_seq", 0)
        if not isinstance(min_seq, int) or isinstance(min_seq, bool) or min_seq < 0:
            raise A2aStreamError("lagged SSE min_retained_seq must be a non-negative integer")
        next_cursor = max(last_seq, max(0, min_seq - 1))
        return A2aLaggedEvent(min_retained_seq=min_seq), next_cursor

    if event_id is None:
        raise A2aStreamError("delivery SSE event is missing monotonic id")
    id_text = event_id.strip()
    if not _ASCII_DIGITS_RE.match(id_text):
        raise A2aStreamError(f"delivery SSE id must be ASCII digits: {event_id!r}")
    seq = int(id_text)
    if seq < last_seq:
        raise A2aStreamError(f"non-monotonic SSE seq rollback: {seq} < {last_seq}")
    if seq == last_seq:
        return None, last_seq
    try:
        raw = json.loads(data) if data else {}
    except ValueError as exc:
        raise A2aStreamError(f"invalid delivery SSE JSON payload: {exc}") from exc
    if not isinstance(raw, dict):
        raise A2aStreamError("delivery SSE payload must be a JSON object")
    evt = A2aDeliveryEvent(
        seq=seq,
        event_kind=event_name,
        task_id=raw.get("task_id") if isinstance(raw.get("task_id"), str) else None,
        recipient_agent_id=(
            raw.get("recipient_agent_id")
            if isinstance(raw.get("recipient_agent_id"), str)
            else None
        ),
        namespace=raw.get("namespace") if isinstance(raw.get("namespace"), str) else None,
        raw=raw,
    )
    return evt, seq


class A2aSseSubscriber:
    """Resumable SSE subscriber for ``GET /api/v1/a2a/stream`` (CV-A3 Option B)."""

    def __init__(
        self,
        parsed_url: urllib.parse.SplitResult,
        *,
        headers: dict[str, str],
        ssl_ctx: ssl.SSLContext | None,
        since_seq: int = 0,
        namespace: str | None = None,
        max_reconnects: int = 5,
        reconnect_delay_secs: float = 0.05,
        timeout_secs: float | None = None,
    ) -> None:
        if since_seq < 0:
            raise ValueError("since_seq must be >= 0")
        if max_reconnects < 0:
            raise ValueError("max_reconnects must be >= 0")
        self._parsed = parsed_url
        self._base_prefix = parsed_url.path.rstrip("/")
        self._headers = dict(headers)
        self._ssl_ctx = ssl_ctx
        self.last_seq = since_seq
        self._namespace = namespace.strip() if namespace and namespace.strip() else None
        self._max_reconnects = max_reconnects
        self._reconnect_delay_secs = reconnect_delay_secs
        self._timeout_secs = timeout_secs

    def _stream_path(self) -> str:
        params: list[tuple[str, str]] = [("since_seq", str(self.last_seq))]
        if self._namespace:
            params.append(("namespace", self._namespace))
        return f"{self._base_prefix}{A2A_STREAM_PATH}?{urllib.parse.urlencode(params)}"

    def iter_events(
        self,
        *,
        stop_event: threading.Event | None = None,
        max_events: int | None = None,
    ) -> Iterator[A2aDeliveryEvent | A2aLaggedEvent]:
        """Yield delivery & lagged events, resuming with ``Last-Event-ID`` on disconnect."""
        emitted = 0
        reconnects_used = 0
        while stop_event is None or not stop_event.is_set():
            conn = _open_conn(self._parsed, self._timeout_secs, self._ssl_ctx)
            req_headers = {
                **self._headers,
                "Accept": MIME_SSE,
                A2A_VERSION_HEADER: A2A_VERSION,
                LAST_EVENT_ID_HEADER: str(self.last_seq),
            }
            try:
                conn.request("GET", self._stream_path(), headers=req_headers)
                resp = conn.getresponse()
                if 300 <= resp.status < 400:
                    raise A2aStreamError(f"refusing redirect (HTTP {resp.status}) on A2A stream")
                if resp.status != 200:
                    body = _read_bounded(resp, 4096).decode("utf-8", errors="replace")
                    raise A2aStreamError(
                        f"A2A stream returned HTTP {resp.status}: {body}",
                        status_code=resp.status,
                    )
                frame_lines: list[str] = []
                frame_bytes = 0
                in_comment_overflow = False
                while stop_event is None or not stop_event.is_set():
                    raw_line = resp.readline(MAX_SSE_FRAME_BYTES + 1)
                    if not raw_line:
                        break
                    if in_comment_overflow:
                        if raw_line.endswith(b"\n"):
                            in_comment_overflow = False
                        continue
                    if len(raw_line) > MAX_SSE_FRAME_BYTES and raw_line.startswith(b":"):
                        if not raw_line.endswith(b"\n"):
                            in_comment_overflow = True
                        continue
                    if len(raw_line) > MAX_SSE_FRAME_BYTES:
                        raise A2aStreamError("SSE line exceeded maximum allowed size")
                    try:
                        line = raw_line.decode("utf-8", errors="strict").rstrip("\r\n")
                    except UnicodeDecodeError as exc:
                        raise A2aStreamError(f"invalid UTF-8 in SSE stream: {exc}") from exc
                    if line == "":
                        parsed_frame = _parse_sse_frame(frame_lines)
                        frame_lines = []
                        frame_bytes = 0
                        if parsed_frame is None:
                            continue
                        evt, new_seq = _decode_sse_event(*parsed_frame, self.last_seq)
                        if evt is None:
                            continue
                        self.last_seq = new_seq
                        if isinstance(evt, A2aDeliveryEvent):
                            reconnects_used = 0
                        emitted += 1
                        yield evt
                        if max_events is not None and emitted >= max_events:
                            return
                        continue
                    # Ignore keepalive comments so idle heartbeats never bloat frame_bytes.
                    if line.startswith(":"):
                        continue
                    frame_bytes += len(raw_line)
                    if frame_bytes > MAX_SSE_FRAME_BYTES:
                        raise A2aStreamError("SSE frame exceeded maximum allowed size")
                    frame_lines.append(line)
            except (A2aStreamError, ValueError):
                raise
            except (http.client.HTTPException, OSError) as exc:
                reconnects_used += 1
                if reconnects_used > self._max_reconnects:
                    raise A2aStreamError(
                        f"A2A stream exhausted {self._max_reconnects} reconnects: {exc}"
                    ) from exc
                if stop_event is not None:
                    stop_event.wait(self._reconnect_delay_secs)
                elif self._reconnect_delay_secs > 0:
                    time.sleep(self._reconnect_delay_secs)
                continue
            finally:
                conn.close()

            reconnects_used += 1
            if reconnects_used > self._max_reconnects:
                return
            if stop_event is not None:
                stop_event.wait(self._reconnect_delay_secs)
            elif self._reconnect_delay_secs > 0:
                time.sleep(self._reconnect_delay_secs)


class A2aClient:
    """First-party Python client for the Google/LF A2A v1.0.1 push plane."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        agent_id: str | None = None,
        ca_cert: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        timeout_secs: float = DEFAULT_TIMEOUT_SECS,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._parsed = _validate_base_url(base_url)
        self._base_prefix = self._parsed.path.rstrip("/")
        self._timeout_secs = timeout_secs
        self._ssl_ctx: ssl.SSLContext | None = None
        if self._parsed.scheme == "https" or ca_cert is not None or ssl_context is not None:
            self._ssl_ctx = _build_owned_ssl_context(ca_cert, ssl_context)

        if api_key and bearer_token:
            raise ValueError("pass either api_key or bearer_token, not both")
        headers: dict[str, str] = {}
        if api_key:
            headers["X-API-Key"] = _validate_header_value("X-API-Key", api_key)
        if bearer_token:
            headers["Authorization"] = _validate_header_value(
                "Authorization", f"Bearer {bearer_token}"
            )
        if agent_id:
            headers["X-Agent-Id"] = _validate_header_value("X-Agent-Id", agent_id)
        if extra_headers:
            for k, v in extra_headers.items():
                headers[_validate_header_name(k)] = _validate_header_value(k, v)
        self._headers = headers

    def _join_path(self, route: str) -> str:
        if not route.startswith("/") or route.startswith("//"):
            raise ValueError(f"route must be a single-slash path: {route!r}")
        joined = f"{self._base_prefix}{route}"
        if self._base_prefix and not joined.startswith(self._base_prefix + "/"):
            raise ValueError("joined path escaped base_url prefix")
        return joined

    def fetch_agent_card(
        self,
        *,
        resolve_key: Callable[[str], Any | None] | None = None,
        require_signature: bool = True,
    ) -> tuple[dict[str, Any], list[str]]:
        """Fetch ``GET /.well-known/agent-card.json`` and verify its detached EdDSA JWS."""
        if require_signature and resolve_key is None:
            raise ValueError("resolve_key is required when require_signature=True")
        conn = _open_conn(self._parsed, self._timeout_secs, self._ssl_ctx)
        try:
            conn.request(
                "GET",
                self._join_path(AGENT_CARD_PATH),
                headers={"Accept": MIME_JSON, A2A_VERSION_HEADER: A2A_VERSION},
            )
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                raise AiMemoryError(
                    f"refusing redirect (HTTP {resp.status}) fetching agent card",
                    status_code=resp.status,
                )
            raw = _read_bounded(resp)
            if resp.status != 200:
                raise AiMemoryError(
                    f"agent card fetch failed with HTTP {resp.status}",
                    status_code=resp.status,
                    payload=raw.decode("utf-8", errors="replace"),
                )
        finally:
            conn.close()

        if require_signature:
            assert resolve_key is not None
            return verify_raw_agent_card_jws(raw, resolve_key)
        parsed = parse_json_no_duplicates(raw)
        if not isinstance(parsed, dict):
            raise A2aVerificationError("agent card must be a JSON object")
        return parsed, []

    def rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        request_id: str | None = None,
    ) -> Any:
        """Send one JSON-RPC 2.0 request to ``POST /api/v1/a2a``."""
        req_id = request_id if request_id is not None else uuid.uuid4().hex
        envelope: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
        }
        if params is not None:
            envelope["params"] = params
        body = json.dumps(envelope).encode("utf-8")
        headers = {
            **self._headers,
            "Accept": MIME_JSON,
            "Content-Type": MIME_JSON,
            A2A_VERSION_HEADER: A2A_VERSION,
        }
        conn = _open_conn(self._parsed, self._timeout_secs, self._ssl_ctx)
        try:
            conn.request("POST", self._join_path(A2A_RPC_PATH), body=body, headers=headers)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                raise AiMemoryError(
                    f"refusing redirect (HTTP {resp.status}) on A2A RPC",
                    status_code=resp.status,
                )
            raw = _read_bounded(resp)
        finally:
            conn.close()

        try:
            decoded = json.loads(raw.decode("utf-8", errors="strict"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise AiMemoryError(
                f"A2A RPC returned invalid JSON (HTTP {resp.status}): {exc}",
                status_code=resp.status,
            ) from exc
        if not isinstance(decoded, dict):
            raise AiMemoryError("A2A RPC response must be a JSON object", status_code=resp.status)
        if decoded.get("jsonrpc") != "2.0":
            raise AiMemoryError(
                f"A2A RPC response missing jsonrpc='2.0' (got {decoded.get('jsonrpc')!r})",
                status_code=resp.status,
            )
        if "error" in decoded and decoded["error"] is not None:
            err = decoded["error"]
            if isinstance(err, dict):
                raw_code = err.get("code")
                code = (
                    raw_code
                    if isinstance(raw_code, int) and not isinstance(raw_code, bool)
                    else -32000
                )
                raise A2aRpcError(
                    str(err.get("message", "A2A RPC error")),
                    code=code,
                    data=err.get("data"),
                    status_code=resp.status,
                )
            raise A2aRpcError(str(err), code=-32000, status_code=resp.status)
        if resp.status >= 400:
            raise AiMemoryError(f"A2A RPC failed with HTTP {resp.status}", status_code=resp.status)
        if decoded.get("id") != req_id:
            raise AiMemoryError(
                f"A2A RPC response id mismatch: expected {req_id!r}, got {decoded.get('id')!r}",
                status_code=resp.status,
            )
        if "result" not in decoded:
            raise AiMemoryError(
                "A2A RPC response missing required 'result' member",
                status_code=resp.status,
            )
        return decoded["result"]

    def send_message(
        self,
        message: dict[str, Any],
        *,
        metadata: dict[str, Any] | None = None,
        configuration: dict[str, Any] | None = None,
        request_id: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {"message": message}
        if metadata is not None:
            params["metadata"] = metadata
        if configuration is not None:
            params["configuration"] = configuration
        return self.rpc("SendMessage", params, request_id=request_id)

    def get_task(
        self,
        task_id: str,
        *,
        history_length: int | None = None,
        request_id: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {"id": task_id}
        if history_length is not None:
            params["historyLength"] = history_length
        return self.rpc("GetTask", params, request_id=request_id)

    def list_tasks(
        self,
        *,
        page_size: int | None = None,
        page_token: str | None = None,
        context_id: str | None = None,
        status: str | None = None,
        request_id: str | None = None,
    ) -> Any:
        params: dict[str, Any] = {}
        if page_size is not None:
            params["pageSize"] = page_size
        if page_token is not None:
            params["pageToken"] = page_token
        if context_id is not None:
            params["contextId"] = context_id
        if status is not None:
            params["status"] = status
        return self.rpc("ListTasks", params, request_id=request_id)

    def cancel_task(self, task_id: str, *, request_id: str | None = None) -> Any:
        return self.rpc("CancelTask", {"id": task_id}, request_id=request_id)

    def subscribe_to_task(self, task_id: str, *, request_id: str | None = None) -> Any:
        return self.rpc("SubscribeToTask", {"id": task_id}, request_id=request_id)

    def get_extended_agent_card(self, *, request_id: str | None = None) -> Any:
        return self.rpc("GetExtendedAgentCard", {}, request_id=request_id)

    def stream_events(
        self,
        *,
        since_seq: int = 0,
        namespace: str | None = None,
        max_reconnects: int = 5,
        reconnect_delay_secs: float = 0.05,
        timeout_secs: float | None = None,
    ) -> A2aSseSubscriber:
        """Create a resumable SSE subscriber bound to ``GET /api/v1/a2a/stream``."""
        return A2aSseSubscriber(
            self._parsed,
            headers=self._headers,
            ssl_ctx=self._ssl_ctx,
            since_seq=since_seq,
            namespace=namespace,
            max_reconnects=max_reconnects,
            reconnect_delay_secs=reconnect_delay_secs,
            timeout_secs=timeout_secs,
        )
