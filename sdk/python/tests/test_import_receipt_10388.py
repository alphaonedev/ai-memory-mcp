# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""#10388 / #10393 (3-agent vote (71472661) T-8): the SDK accepts the link keys.

``POST /api/v1/import`` now reports seven link keys on both backends
(#10414 adds ``links_attest_relabeled`` and ``links_conflict_kept``). Both SDK
clients hand the receipt back as a plain mapping, so every key reaches the
caller unchanged and no key is refused. The Rust test
``import_receipt_consumers_accept_the_link_keys_10388`` pins that this file
names every key ``LINK_RECEIPT_KEYS`` emits.
"""

from __future__ import annotations

import httpx
import pytest

from ai_memory import AiMemoryClient, AsyncAiMemoryClient

BASE_URL = "https://localhost:9077"

RECEIPT = {
    "imported": 2,
    "errors": [],
    "pending": [],
    "storage_backend": "postgres",
    "links_applied": 1,
    "links_attest_lowered": 1,
    "links_attest_forged_skipped": 1,
    "links_refused": 1,
    "links_attest_relabeled": 1,
    "links_conflict_kept": 1,
    "link_warnings": ["link a -> b (related_to) not restored: invalid link"],
}


def _handler(request: httpx.Request) -> httpx.Response:
    assert request.method == "POST"
    assert request.url.path == "/api/v1/import"
    return httpx.Response(200, json=RECEIPT)


def test_sync_client_returns_every_link_key() -> None:
    client = AiMemoryClient(base_url=BASE_URL)
    client._client = httpx.Client(base_url=BASE_URL, transport=httpx.MockTransport(_handler))
    assert client.import_({"memories": [], "links": []}) == RECEIPT


@pytest.mark.asyncio
async def test_async_client_returns_every_link_key() -> None:
    client = AsyncAiMemoryClient(base_url=BASE_URL)
    client._client = httpx.AsyncClient(base_url=BASE_URL, transport=httpx.MockTransport(_handler))
    assert await client.import_({"memories": [], "links": []}) == RECEIPT
    await client.aclose()
