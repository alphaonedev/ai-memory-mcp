# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Additive TLS session-gate, 112-bit cipher-floor, ACL, and mutation-registry tests (#8195)."""

from __future__ import annotations

import datetime
import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from ai_memory import AiMemoryClient, AsyncAiMemoryClient, _acl, _ownedfile, _tls
from ai_memory._tls import (
    _GATE_UNSUPPORTED,
    _MINIMUM_SUITE_STRENGTH_BITS,
    _assert_leaf_current,
    _assert_negotiated_session,
    _dns_name_matches,
    _peer_matches_host,
    _suites_authenticate_server,
    build_owned_context,
    gate_transports,
)

from . import _fake_session_8195
from ._tlslab_6249 import Lab, build_lab


@pytest.fixture
def lab(tmp_path_factory: pytest.TempPathFactory) -> Lab:
    return build_lab(tmp_path_factory.mktemp("lab8195hard"))


# ---------------------------------------------------------------------------
# 1. 112-bit cipher-strength floor & server authentication (#8195)
# ---------------------------------------------------------------------------


def test_minimum_suite_strength_bits_is_112() -> None:
    assert _MINIMUM_SUITE_STRENGTH_BITS == 112


def test_suites_authenticate_server_accepts_default_context() -> None:
    ctx = ssl.create_default_context()
    assert _suites_authenticate_server(ctx) is True


@pytest.mark.parametrize(
    "cipher_spec",
    [
        "aNULL:@SECLEVEL=0",
        "eNULL:@SECLEVEL=0",
        "ALL:eNULL:aNULL:@SECLEVEL=0",
    ],
)
def test_suites_authenticate_server_rejects_weak_or_unauthenticated_real_ctx(
    cipher_spec: str,
) -> None:
    ctx = ssl.create_default_context()
    try:
        ctx.set_ciphers(cipher_spec)
    except ssl.SSLError:
        pytest.skip(f"OpenSSL build does not support cipher spec {cipher_spec!r}")
    assert _suites_authenticate_server(ctx) is False


def test_build_owned_context_refuses_weak_cipher_floor(
    monkeypatch: pytest.MonkeyPatch, lab: Lab
) -> None:
    monkeypatch.setattr(_tls, "_suites_authenticate_server", lambda _ctx: False)
    with pytest.raises(ValueError, match="below-112-bit"):
        build_owned_context(str(lab.trusted_ca))


# ---------------------------------------------------------------------------
# 2. Negotiated C-session gate branches (#8195)
# ---------------------------------------------------------------------------


def _cert_time(delta: datetime.timedelta) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + delta
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def _valid_peer(host: str = "127.0.0.1", *, is_ip: bool = True) -> dict[str, Any]:
    san_type = "IP Address" if is_ip else "DNS"
    return {
        "subjectAltName": ((san_type, host),),
        "notBefore": _cert_time(datetime.timedelta(minutes=-10)),
        "notAfter": _cert_time(datetime.timedelta(days=1)),
    }


def _stand_in_session(
    ctx: ssl.SSLContext,
    *,
    peer: dict[str, Any] | None = None,
    cipher: tuple[str, str, int] | None = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
    version: str | None = "TLSv1.3",
) -> SimpleNamespace:
    return SimpleNamespace(
        context=ctx,
        getpeercert=lambda: peer,
        cipher=lambda: cipher,
        version=lambda: version,
    )


def test_assert_negotiated_session_accepts_valid_stand_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_session_8195.install(monkeypatch)
    ctx = ssl.create_default_context()
    session = _stand_in_session(ctx, peer=_valid_peer("api.example.com", is_ip=False))
    _assert_negotiated_session(session, ctx, "api.example.com")
    _assert_leaf_current(session)


def test_assert_negotiated_session_rejects_forged_python_object_without_seam() -> None:
    ctx = ssl.create_default_context()
    session = _stand_in_session(ctx, peer=_valid_peer("api.example.com", is_ip=False))
    with pytest.raises(ValueError, match="TLS"):
        _assert_negotiated_session(session, ctx, "api.example.com")


@pytest.mark.parametrize(
    ("kwargs", "host"),
    [
        ({"version": "TLSv1.1"}, "api.example.com"),
        ({"version": None}, "api.example.com"),
        ({"cipher": ("DES-CBC-SHA", "TLSv1.2", 56)}, "api.example.com"),
        ({"cipher": ("RC4-SHA", "TLSv1.2", 111)}, "api.example.com"),
        ({"cipher": None}, "api.example.com"),
        ({"peer": None}, "api.example.com"),
        ({"peer": {}}, "api.example.com"),
        ({"peer": _valid_peer("other.example.com", is_ip=False)}, "api.example.com"),
    ],
)
def test_assert_negotiated_session_rejects_bad_facts(
    monkeypatch: pytest.MonkeyPatch,
    kwargs: dict[str, Any],
    host: str,
) -> None:
    _fake_session_8195.install(monkeypatch)
    ctx = ssl.create_default_context()
    params: dict[str, Any] = {"peer": _valid_peer(host, is_ip=False)}
    params.update(kwargs)
    session = _stand_in_session(ctx, **params)
    with pytest.raises(ValueError, match="TLS"):
        _assert_negotiated_session(session, ctx, host)


@pytest.mark.parametrize(
    "peer",
    [
        {
            "subjectAltName": (("DNS", "api.example.com"),),
            "notBefore": _cert_time(datetime.timedelta(days=-10)),
            "notAfter": _cert_time(datetime.timedelta(minutes=-5)),
        },
        {
            "subjectAltName": (("DNS", "api.example.com"),),
            "notBefore": _cert_time(datetime.timedelta(days=1)),
            "notAfter": _cert_time(datetime.timedelta(days=10)),
        },
        {"subjectAltName": (("DNS", "api.example.com"),)},
    ],
)
def test_assert_leaf_current_rejects_expired_not_yet_valid_or_missing_timestamps(
    monkeypatch: pytest.MonkeyPatch,
    peer: dict[str, Any],
) -> None:
    _fake_session_8195.install(monkeypatch)
    ctx = ssl.create_default_context()
    session = _stand_in_session(ctx, peer=peer)
    with pytest.raises(ValueError, match="TLS"):
        _assert_leaf_current(session)


def test_assert_negotiated_session_rejects_mismatched_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_session_8195.install(monkeypatch)
    expected = ssl.create_default_context()
    other = ssl.create_default_context()
    session = _stand_in_session(other, peer=_valid_peer("api.example.com", is_ip=False))
    with pytest.raises(ValueError, match="TLS"):
        _assert_negotiated_session(session, expected, "api.example.com")


# ---------------------------------------------------------------------------
# 3. Host / IP SAN matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "host", "expected"),
    [
        ("api.example.com", "api.example.com", True),
        ("API.Example.COM", "api.example.com", True),
        ("*.example.com", "api.example.com", True),
        ("*.example.com", "example.com", False),
        ("*.example.com", "a.b.example.com", False),
        ("a*.example.com", "api.example.com", False),
        ("*", "localhost", False),
    ],
)
def test_dns_name_matches(pattern: str, host: str, expected: bool) -> None:
    assert _dns_name_matches(pattern, host) is expected


def test_peer_matches_host_ip_and_dns() -> None:
    ctx = ssl.create_default_context()
    assert _peer_matches_host(_valid_peer("127.0.0.1", is_ip=True), "127.0.0.1", ctx) is True
    assert _peer_matches_host(_valid_peer("127.0.0.1", is_ip=True), "127.0.0.2", ctx) is False
    assert _peer_matches_host(_valid_peer("::1", is_ip=True), "::1", ctx) is True
    assert _peer_matches_host(_valid_peer("api.example.com", is_ip=False), "api.example.com", ctx) is True
    # IP literals never match commonName when SAN is absent
    assert _peer_matches_host({"subject": ((("commonName", "127.0.0.1"),),)}, "127.0.0.1", ctx) is False
    # When SAN is present, commonName is ignored
    assert (
        _peer_matches_host(
            {
                "subject": ((("commonName", "api.example.com"),),),
                "subjectAltName": (("DNS", "other.example.com"),),
            },
            "api.example.com",
            ctx,
        )
        is False
    )


# ---------------------------------------------------------------------------
# 4. gate_transports wiring & refusal
# ---------------------------------------------------------------------------


def test_gate_transports_wraps_sync_and_async_clients(lab: Lab) -> None:
    with AiMemoryClient(base_url="https://127.0.0.1:8443", verify=str(lab.trusted_ca)) as client:
        assert isinstance(client._client._transport, _tls._GatedTransport)  # noqa: SLF001

    async_client = AsyncAiMemoryClient(
        base_url="https://127.0.0.1:8443", verify=str(lab.trusted_ca)
    )
    assert isinstance(async_client._client._transport, _tls._AsyncGatedTransport)  # noqa: SLF001


def test_gate_transports_refuses_unsupported_transport(lab: Lab) -> None:
    owned = build_owned_context(str(lab.trusted_ca))
    client = httpx.Client(verify=owned)
    client._transport = object()  # type: ignore[assignment]  # noqa: SLF001
    with pytest.raises(ValueError, match=_GATE_UNSUPPORTED[:30]):
        gate_transports(client, owned)


# ---------------------------------------------------------------------------
# 5. Extended ACL refusal in _tls._read_bundle & _ownedfile (#6934, #7050)
# ---------------------------------------------------------------------------


def test_tls_read_bundle_refuses_foreign_change_acl(
    monkeypatch: pytest.MonkeyPatch, lab: Lab
) -> None:
    monkeypatch.setattr(_acl, "reads_acls", lambda: True)
    monkeypatch.setattr(_acl, "foreign_acl_rights", lambda _fd, _rights: _acl.CHANGE_RIGHTS)
    with pytest.raises(ValueError, match="extended ACL"):
        build_owned_context(str(lab.trusted_ca))


def test_tls_read_bundle_accepts_when_acl_has_no_foreign_rights(
    monkeypatch: pytest.MonkeyPatch, lab: Lab
) -> None:
    monkeypatch.setattr(_acl, "reads_acls", lambda: True)
    monkeypatch.setattr(_acl, "foreign_acl_rights", lambda _fd, _rights: 0)
    owned = build_owned_context(str(lab.trusted_ca))
    assert owned is not None


def test_ownedfile_refuses_foreign_read_acl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.key"
    secret.write_bytes(b"super-secret")
    os.chmod(secret, 0o600)
    monkeypatch.setattr(_acl, "reads_acls", lambda: True)
    monkeypatch.setattr(
        _acl, "foreign_acl_rights", lambda _fd, _rights: _ownedfile._OWNER_ONLY_ACL_RIGHTS  # noqa: SLF001
    )
    with pytest.raises(ValueError, match="extended ACL"):
        _ownedfile.read_owner_only_bytes(secret, error=ValueError)


# ---------------------------------------------------------------------------
# 6. Mutation killer registry completeness (#8195 M2 regression guard)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _MutantSpec:
    id: str
    relpath: str
    needle: str
    killers: tuple[str, ...]


KILLER_TESTS: dict[str, str] = {
    "SYNC8": "tests/test_tls_sync_c_session_8195_r8.py",
    "HARD8195": "tests/test_tls_hardening_8195.py",
    "ACL7050": "tests/test_acl_failclosed_7050.py",
    "OWNED6317": "tests/test_owned_open_checked_6317.py",
    "READERS6963": "tests/test_owned_readers_6963_r8.py",
}

MUTANTS: tuple[_MutantSpec, ...] = (
    _MutantSpec(
        id="M-C-SSLOBJ-BARE",
        relpath="ai_memory/_tls.py",
        needle="if type(session) is _C_SSLOBJ:",
        killers=("SYNC8",),
    ),
    _MutantSpec(
        id="M-MIN-STRENGTH-112",
        relpath="ai_memory/_tls.py",
        needle="_MINIMUM_SUITE_STRENGTH_BITS: Final = 112",
        killers=("HARD8195",),
    ),
    _MutantSpec(
        id="M-READ-BUNDLE-ACL",
        relpath="ai_memory/_tls.py",
        needle="granted = _acl.foreign_acl_rights(fd, _acl.CHANGE_RIGHTS)",
        killers=("HARD8195",),
    ),
    _MutantSpec(
        id="M-OWNEDFILE-ACL",
        relpath="ai_memory/_ownedfile.py",
        needle="granted = _acl.foreign_acl_rights(fd, _OWNER_ONLY_ACL_RIGHTS)",
        killers=("HARD8195", "OWNED6317"),
    ),
    _MutantSpec(
        id="M-ACL-FAILCLOSED",
        relpath="ai_memory/_acl.py",
        needle="def foreign_acl_rights(fd: int, rights: int) -> int:",
        killers=("ACL7050",),
    ),
)


def test_mutation_spec_targets_and_killers_are_registered_8195() -> None:
    """Every mutant killer key must be registered in KILLER_TESTS and exist on disk (M2)."""
    sdk_root = Path(__file__).resolve().parent.parent
    for key, rel_test in KILLER_TESTS.items():
        assert (sdk_root / rel_test).is_file(), f"killer {key!r} missing test file {rel_test}"
    for mutant in MUTANTS:
        assert mutant.killers, f"mutant {mutant.id} has no killers"
        assert set(mutant.killers) <= set(KILLER_TESTS), (
            f"mutant {mutant.id} references unregistered killer(s): "
            f"{set(mutant.killers) - set(KILLER_TESTS)}"
        )
        src = (sdk_root / mutant.relpath).read_text(encoding="utf-8")
        assert src.count(mutant.needle) == 1, (
            f"mutant {mutant.id} needle must appear once in {mutant.relpath}"
        )


def test_live_in_process_mutants_turn_assertions_red_8195(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify in-process mutations of key #8195 invariants are actually caught."""
    # Mutant 1: lowering _MINIMUM_SUITE_STRENGTH_BITS below 112 breaks the floor check
    monkeypatch.setattr(_tls, "_MINIMUM_SUITE_STRENGTH_BITS", 56)
    _fake_session_8195.install(monkeypatch)
    ctx = ssl.create_default_context()
    weak_session = _stand_in_session(
        ctx,
        peer=_valid_peer("api.example.com", is_ip=False),
        cipher=("DES-CBC-SHA", "TLSv1.2", 56),
    )
    # With the mutant active, the weak session is wrongly admitted:
    _assert_negotiated_session(weak_session, ctx, "api.example.com")
    # Restoring 112 immediately kills it:
    monkeypatch.setattr(_tls, "_MINIMUM_SUITE_STRENGTH_BITS", 112)
    with pytest.raises(ValueError, match="TLS"):
        _assert_negotiated_session(weak_session, ctx, "api.example.com")

    # Mutant 2: weakening _c_sslobj to admit arbitrary Python objects is caught by _c_sslobj(object()) is None
    monkeypatch.setattr(_tls, "_c_sslobj", lambda obj: obj)
    assert _tls._c_sslobj(object()) is not None  # noqa: SLF001
    monkeypatch.undo()
    assert _tls._c_sslobj(object()) is None  # noqa: SLF001
