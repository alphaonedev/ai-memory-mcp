# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Shared leaf types and protocol constants for the ``ai_memory`` SDK (#10749).

This module sits at the bottom of the intra-package dependency graph (above only
:mod:`ai_memory._version`). Keeping shared type aliases and wire constants here
lets ``__init__``, ``_common``, ``client``, and ``async_client`` depend on them
without introducing circular imports or pulling in ``httpx``, ``pydantic``, TLS,
or attestation helpers.
"""

from __future__ import annotations

import os
import ssl
from typing import Final

from ai_memory._version import __version__ as _SDK_VERSION

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_EXPORT_PAGE_ROWS",
    "DEFAULT_MEMORY_KIND",
    "DEFAULT_TIMEOUT",
    "EXPORT_LIMIT_OUT_OF_RANGE",
    "SDK_VERSION",
    "VerifyArg",
]

#: Every ``verify=`` form the clients accept (#6249 #6267 #6306).
VerifyArg = bool | str | os.PathLike[str] | ssl.SSLContext | None

# v1.0.0 #3782 — ``https`` even on loopback. Since #3705/#3709 every daemon
# listener serves TLS and ``tls_bind_guard`` refuses to bind a plaintext one,
# so an ``http://`` default could never reach a daemon. A zero-config daemon
# serves a certificate from the local CA it writes to
# ``<key_dir>/tls/local-ca.pem`` on first boot; pass that path as ``verify=``.
DEFAULT_BASE_URL: Final[str] = "https://localhost:9077"
DEFAULT_TIMEOUT: Final[float] = 30.0

# v1.0.0 #3288 — rows per export page when the caller names no limit; the
# daemon's default page ceiling (``AI_MEMORY_MAX_PAGE_SIZE``).
DEFAULT_EXPORT_PAGE_ROWS: Final[int] = 1000

# The daemon's typed refusal of an export ``limit`` above its page ceiling.
EXPORT_LIMIT_OUT_OF_RANGE: Final[str] = "EXPORT_LIMIT_OUT_OF_RANGE"

#: The daemon's own default ``memory_kind`` when the field is absent. Kept here
#: because a SIGNED write must sign the kind the server will actually store —
#: leaving ``kind`` unset while signing a different value silently 403s.
DEFAULT_MEMORY_KIND: Final[str] = "observation"

#: SDK version. Re-exported from :mod:`ai_memory._version`, the ONE literal
#: that ``pyproject.toml``, ``__init__.__version__``, the User-Agent header, and
#: the README all derive from (#2455).
SDK_VERSION: Final[str] = _SDK_VERSION
