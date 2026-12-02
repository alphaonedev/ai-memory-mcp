"""Round 8, code r7 F-A: the sync client admits the bare C ``_ssl._SSLSocket`` httpcore hands over (#8195).

httpcore's sync stream returns ``self._sock._sslobj`` as ``ssl_object``: the C object itself, which has no
``_sslobj`` attribute. The gate must read its facts from that object. These rows use no test seam: the
session is a real handshake on a loopback origin, for TLS 1.2 and TLS 1.3, on both clients.
"""
from __future__ import annotations

import asyncio
import ssl
from pathlib import Path

import pytest

from ai_memory import AiMemoryClient, AsyncAiMemoryClient, _tls

from ._tlslab_6249 import Lab, LabServer, build_lab

_VERSIONS = [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]


@pytest.fixture
def lab(tmp_path_factory: pytest.TempPathFactory) -> Lab:
    return build_lab(tmp_path_factory.mktemp("lab8195r8"))


def _origin(lab: Lab, version: ssl.TLSVersion) -> LabServer:
    server = LabServer(lab.good)
    server._server._ssl_context.minimum_version = version  # noqa: SLF001
    server._server._ssl_context.maximum_version = version  # noqa: SLF001
    return server


@pytest.mark.parametrize("version", _VERSIONS, ids=lambda v: v.name)
def test_sync_client_completes_over_a_verified_session_8195(
    lab: Lab, version: ssl.TLSVersion
) -> None:
    with _origin(lab, version) as origin:
        with AiMemoryClient(base_url=origin.url, verify=str(lab.trusted_ca), timeout=5) as client:
            response = client._client.get("/api/v1/health")  # noqa: SLF001
        assert response.status_code == 200
        assert origin.handshakes >= 1


@pytest.mark.parametrize("version", _VERSIONS, ids=lambda v: v.name)
def test_async_client_completes_over_a_verified_session_8195(
    lab: Lab, version: ssl.TLSVersion
) -> None:
    async def go(url: str, ca: Path) -> int:
        async with AsyncAiMemoryClient(
            base_url=url, verify=str(ca), timeout=5
        ) as client:
            return (await client._client.get("/api/v1/health")).status_code  # noqa: SLF001

    with _origin(lab, version) as origin:
        assert asyncio.run(go(origin.url, lab.trusted_ca)) == 200
        assert origin.handshakes >= 1


def test_c_session_object_is_its_own_c_object_8195() -> None:
    raw = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO())._sslobj  # noqa: SLF001
    assert type(raw) is _tls._C_SSLOBJ  # noqa: SLF001
    assert _tls._c_sslobj(raw) is raw  # noqa: SLF001
    assert _tls._c_sslobj(object()) is None  # noqa: SLF001


def test_stand_in_seam_never_reads_the_real_c_session_8195(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Code r7 F-B: the test seam must defer to the production reader for a real C session."""
    from . import _fake_session_8195

    _fake_session_8195.install(monkeypatch)
    raw = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO())._sslobj  # noqa: SLF001
    assert not isinstance(_tls._session_facts(raw), _fake_session_8195._Facts)  # noqa: SLF001
