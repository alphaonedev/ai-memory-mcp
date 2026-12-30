#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Generate a deterministic CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)
for ai-memory (#10521 Phase 4).

Stdlib-only Python 3.12+. Reads `Cargo.lock` and `Cargo.toml` to bind exact
resolved crate versions alongside the verified inventory of cryptographic
primitives actually compiled and active in `ai-memory`:

- TLS key exchange & cipher suites (`aws-lc-rs` / `rustls` / `ring`)
- At-rest encryption envelopes (Envelope v2, Envelope v3 ML-KEM-1024 + AES-256-GCM, SQLCipher)
- Digital signatures (Ed25519, FIPS 204 ML-DSA-87, Hybrid Ed25519 + ML-DSA-87)
- Cryptographic hashes & MACs/KDFs (SHA-256, SHA-384, SHA-512, BLAKE3, HMAC, HKDF)

Zero `/tmp` or `tmpfs` writes; supports stdout or `--output <path>`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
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


SIBLING_PROG = "generate_cbom"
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

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
DEFAULT_CARGO_LOCK = REPO_ROOT / "Cargo.lock"
DEFAULT_CARGO_TOML = REPO_ROOT / "Cargo.toml"

CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CYCLONEDX_SPEC_VERSION = "1.6"
PRODUCT_NAME = "ai-memory"
PRODUCT_VENDOR = "AlphaOne LLC"

# Known primary crypto-bearing crates tracked as CycloneDX library components from Cargo.lock.
TRACKED_CRYPTO_CRATES: tuple[str, ...] = (
    "aws-lc-rs",
    "aws-lc-sys",
    "blake3",
    "chacha20poly1305",
    "ed25519-dalek",
    "hkdf",
    "hmac",
    "rand_core",
    "ring",
    "rustls",
    "sha2",
    "subtle",
    "x25519-dalek",
    "zeroize",
)

# Audited transitive / supporting crypto crates currently resolved in Cargo.lock.
# Adding ANY new crypto-bearing crate to Cargo.lock without registering it here
# (or in TRACKED_CRYPTO_CRATES) trips the fail-closed CBOM gate (#10521).
AUDITED_SUPPORTING_CRYPTO_CRATES: tuple[str, ...] = (
    "aead",
    "chacha20",
    "cipher",
    "crypto-common",
    "curve25519-dalek",
    "curve25519-dalek-derive",
    "digest",
    "ed25519",
    "fiat-crypto",
    "hyper-rustls",
    "md-5",
    "openssl-src",
    "openssl-sys",
    "pkcs1",
    "pkcs8",
    "poly1305",
    "rand_chacha",
    "rsa",
    "rustls-pki-types",
    "rustls-webpki",
    "sha1",
    "signature",
    "spki",
    "tokio-rustls",
    "universal-hash",
    "webpki-roots",
    "x509-parser",
    "zeroize_derive",
)

KNOWN_CRYPTO_CRATES: frozenset[str] = frozenset(TRACKED_CRYPTO_CRATES) | frozenset(
    AUDITED_SUPPORTING_CRYPTO_CRATES
)

# Fail-closed pattern matching cryptographic crate families in Cargo.lock (#10521).
CRYPTO_CRATE_RE = re.compile(
    r"(?:^|[-_])(aead|aes|argon2|aws-lc|bcrypt|blake2|blake3|blowfish|boring|botan|bssl|"
    r"camellia|cbc|chacha|cipher|crypto|cryptoki|curve25519|des|digest|dilithium|dsa|ecdh|"
    r"ecdsa|ed25519|elliptic|falcon|gcm|gnutls|hkdf|hmac|hpke|k256|keccak|kem|kyber|"
    r"libsodium|libssl|mbedtls|md-?5|ml-?dsa|ml-?kem|nacl|native-tls|openssl|orion|p256|"
    r"p384|p521|pbkdf2|pkcs|poly1305|pqcrypto|rand_chacha|rand_core|rc4|ring|ripemd|rsa|"
    r"rustcrypto|rustls|salsa20|schnorr|scrypt|secp256|sha[0-9]|signature|slh-?dsa|sodium|"
    r"sodiumoxide|sphincs|spki|subtle|tls|twofish|universal-hash|webpki|wolfssl|x25519|"
    r"x509|zeroize)(?:$|[-_0-9])",
    re.IGNORECASE,
)

FORBIDDEN_TMP_PREFIXES: tuple[str, ...] = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
    "/run",
)

# Verified cryptographic asset catalog mapped to actual compiled primitives.
CRYPTO_ASSETS: tuple[dict[str, Any], ...] = (
    {
        "bom-ref": "crypto:kem:ml-kem-1024",
        "name": "ML-KEM-1024",
        "crate": "aws-lc-rs",
        "description": (
            "FIPS 203 ML-KEM-1024 post-quantum key encapsulation (CNSA 2.0) "
            "used by TLS 1.3 cnsa2 profile and Envelope v3 at-rest key wrapping."
        ),
        "usage": ["tls-cnsa2-kex", "envelope-v3-at-rest"],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "kem",
                "parameterSetIdentifier": "1024",
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "x86_64",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["encapsulate", "decapsulate", "keygen"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "oid": "2.16.840.1.101.3.4.4.3",
        },
    },
    {
        "bom-ref": "crypto:kem:x25519mlkem768",
        "name": "X25519MLKEM768",
        "crate": "rustls",
        "description": (
            "Hybrid X25519 + ML-KEM-768 TLS 1.3 key exchange (interop HNDL "
            "mitigation; not CNSA 2.0 conformant per NSA hybrid guidance)."
        ),
        "usage": ["tls-interop-kex"],
        "cnsa2_status": "interim-interop-only",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "kem",
                "parameterSetIdentifier": "768",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["encapsulate", "decapsulate", "keyderive"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 3,
            },
        },
    },
    {
        "bom-ref": "crypto:kex:x25519",
        "name": "X25519",
        "crate": "x25519-dalek",
        "description": (
            "Classical Curve25519 Diffie-Hellman used by legacy Envelope v2 "
            "at-rest decryption and classical TLS fallback."
        ),
        "usage": ["envelope-v2-at-rest", "tls-classical-kex"],
        "cnsa2_status": "legacy-non-cnsa",
        "quantum_vulnerable": True,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "key-agree",
                "curve": "Curve25519",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["keyderive", "keygen"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 0,
            },
            "oid": "1.3.101.110",
        },
    },
    {
        "bom-ref": "crypto:sig:ml-dsa-87",
        "name": "ML-DSA-87",
        "crate": "aws-lc-rs",
        "description": (
            "FIPS 204 ML-DSA-87 post-quantum digital signature algorithm "
            "(CNSA 2.0) wired into SuiteId::MlDsa87, SQLite & PostgreSQL "
            "re-anchor ceremonies, multi-value X-Memory-Sig federation headers, "
            "and v2 suite-tagged federation credentials / parallel-PKI trust bundles."
        ),
        "usage": [
            "suite-registry",
            "re-anchor-ceremony-sqlite",
            "re-anchor-ceremony-postgres",
            "federation-x-memory-sig",
            "federation-credentials-v2",
        ],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "signature",
                "parameterSetIdentifier": "87",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["keygen", "sign", "verify"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 5,
            },
            "oid": "2.16.840.1.101.3.4.3.19",
        },
    },
    {
        "bom-ref": "crypto:sig:ed25519",
        "name": "Ed25519",
        "crate": "ed25519-dalek",
        "description": (
            "Classical Edwards-curve digital signature algorithm used for "
            "legacy/default per-agent identity, audit row signatures, v1 "
            "credentials, and hybrid dual-signing alongside ML-DSA-87."
        ),
        "usage": [
            "agent-identity",
            "signed-events-audit",
            "federation-x-memory-sig",
            "federation-credentials-v1",
            "hybrid-ed25519-mldsa87",
        ],
        "cnsa2_status": "legacy-non-cnsa",
        "quantum_vulnerable": True,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "signature",
                "curve": "Ed25519",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["keygen", "sign", "verify"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 0,
            },
            "oid": "1.3.101.112",
        },
    },
    {
        "bom-ref": "crypto:aead:aes-256-gcm",
        "name": "AES-256-GCM",
        "crate": "aws-lc-rs",
        "description": (
            "FIPS 197 AES-256 in GCM authenticated encryption mode (CNSA 2.0) "
            "used for TLS 1.3 TLS_AES_256_GCM_SHA384 and Envelope v3 at-rest content sealing."
        ),
        "usage": ["tls-1.3-cnsa2", "envelope-v3-at-rest"],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "ae",
                "parameterSetIdentifier": "256",
                "mode": "gcm",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["encrypt", "decrypt", "tag"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 1,
            },
            "oid": "2.16.840.1.101.3.4.1.46",
        },
    },
    {
        "bom-ref": "crypto:aead:chacha20-poly1305",
        "name": "ChaCha20-Poly1305",
        "crate": "chacha20poly1305",
        "description": (
            "RFC 8439 AEAD used for Envelope v2 at-rest encryption and "
            "non-CNSA TLS 1.3 interop cipher negotiation."
        ),
        "usage": ["envelope-v2-at-rest", "tls-1.3-interop"],
        "cnsa2_status": "legacy-non-cnsa",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "ae",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["encrypt", "decrypt", "tag"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 1,
            },
        },
    },
    {
        "bom-ref": "crypto:cipher:sqlcipher-aes-256-cbc",
        "name": "SQLCipher-AES-256-CBC-HMAC-SHA512",
        "crate": "rusqlite",
        "description": (
            "Optional whole-database SQLite encryption (Cargo feature `sqlcipher`, "
            "off by default): AES-256-CBC with HMAC-SHA512 and PBKDF2-HMAC-SHA512."
        ),
        "usage": ["sqlite-whole-db-optional-feature"],
        "cnsa2_status": "symmetric-optional-unvalidated-module",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "block-cipher",
                "parameterSetIdentifier": "256",
                "mode": "cbc",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["encrypt", "decrypt"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 1,
            },
            "oid": "2.16.840.1.101.3.4.1.42",
        },
    },
    {
        "bom-ref": "crypto:hash:sha-384",
        "name": "SHA-384",
        "crate": "sha2",
        "description": (
            "FIPS 180-4 SHA-384 (CNSA 2.0 approved) used for algorithm-tagged "
            "audit chain links (`sha384:`), webhook HMAC-SHA384, capability "
            "MACs, TLS 1.3 SHA-384 pins, and Envelope v3 HKDF-SHA-384."
        ),
        "usage": [
            "audit-chain-tagged",
            "webhook-hmac",
            "capability-mac",
            "tls-pins-sha384",
            "envelope-v3-hkdf",
        ],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "384",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["digest"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 1,
            },
            "oid": "2.16.840.1.101.3.4.2.2",
        },
    },
    {
        "bom-ref": "crypto:hash:sha-512",
        "name": "SHA-512",
        "crate": "sha2",
        "description": (
            "FIPS 180-4 SHA-512 (CNSA 2.0 approved) supported for "
            "algorithm-tagged audit chain links (`sha512:`), webhook "
            "HMAC-SHA512, and capability MACs."
        ),
        "usage": ["audit-chain-tagged", "webhook-hmac", "capability-mac"],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "512",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["digest"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 2,
            },
            "oid": "2.16.840.1.101.3.4.2.3",
        },
    },
    {
        "bom-ref": "crypto:hash:sha-256",
        "name": "SHA-256",
        "crate": "sha2",
        "description": (
            "FIPS 180-4 SHA-256 retained for legacy/default audit chains, "
            "untagged webhook HMACs, capability v1 MACs, and TLS SHA-256 pins."
        ),
        "usage": [
            "audit-chain-legacy",
            "webhook-hmac-default",
            "capability-mac-default",
            "tls-pins-sha256",
            "envelope-v2-hkdf",
        ],
        "cnsa2_status": "legacy-non-cnsa",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["digest"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 1,
            },
            "oid": "2.16.840.1.101.3.4.2.1",
        },
    },
    {
        "bom-ref": "crypto:hash:blake3",
        "name": "BLAKE3",
        "crate": "blake3",
        "description": (
            "Content-addressed identifier (CID) outer hash for memories. "
            "Non-security-boundary identifier only; not in CNSA 2.0."
        ),
        "usage": ["memory-content-id"],
        "cnsa2_status": "non-security-identifier",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "hash",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["digest"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 1,
            },
        },
    },
    {
        "bom-ref": "crypto:mac:hmac-sha384",
        "name": "HMAC-SHA384",
        "crate": "hmac",
        "description": (
            "RFC 2104 keyed-hash MAC over SHA-384 (CNSA 2.0) for webhook "
            "signatures (`sha384=<hex>`) and capability token caveat chains."
        ),
        "usage": ["webhook-hmac", "capability-mac"],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "mac",
                "parameterSetIdentifier": "384",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["tag", "verify"],
                "classicalSecurityLevel": 192,
                "nistQuantumSecurityLevel": 1,
            },
            "oid": "1.2.840.113549.2.10",
        },
    },
    {
        "bom-ref": "crypto:mac:hmac-sha512",
        "name": "HMAC-SHA512",
        "crate": "hmac",
        "description": (
            "RFC 2104 keyed-hash MAC over SHA-512 (CNSA 2.0) for webhook "
            "signatures (`sha512=<hex>`) and capability token caveat chains."
        ),
        "usage": ["webhook-hmac", "capability-mac"],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "mac",
                "parameterSetIdentifier": "512",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["tag", "verify"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 2,
            },
            "oid": "1.2.840.113549.2.11",
        },
    },
    {
        "bom-ref": "crypto:mac:hmac-sha256",
        "name": "HMAC-SHA256",
        "crate": "hmac",
        "description": (
            "RFC 2104 keyed-hash MAC over SHA-256 for legacy/default webhook "
            "signatures (`sha256=<hex>`) and capability v1 tokens."
        ),
        "usage": ["webhook-hmac-default", "capability-mac-default"],
        "cnsa2_status": "legacy-non-cnsa",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "mac",
                "parameterSetIdentifier": "256",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["tag", "verify"],
                "classicalSecurityLevel": 128,
                "nistQuantumSecurityLevel": 1,
            },
            "oid": "1.2.840.113549.2.9",
        },
    },
    {
        "bom-ref": "crypto:kdf:hkdf-sha384",
        "name": "HKDF-SHA384",
        "crate": "hkdf",
        "description": (
            "RFC 5869 key derivation over SHA-384 (CNSA 2.0) used in Envelope v3 "
            "to derive AES-256-GCM data keys from ML-KEM-1024 shared secrets."
        ),
        "usage": ["envelope-v3-at-rest"],
        "cnsa2_status": "approved",
        "quantum_vulnerable": False,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "kdf",
                "parameterSetIdentifier": "384",
                "executionEnvironment": "software-plain-ram",
                "certificationLevel": ["none"],
                "cryptoFunctions": ["keyderive"],
                "classicalSecurityLevel": 256,
                "nistQuantumSecurityLevel": 1,
            },
        },
    },
)

_LOCK_PKG_RE = re.compile(
    r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"',
    re.MULTILINE,
)
_CARGO_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"', re.MULTILINE)


def parse_cargo_lock_versions(lock_path: pathlib.Path) -> dict[str, list[str]]:
    """Extract sorted resolved versions per crate name from Cargo.lock."""
    text = lock_path.read_text(encoding="utf-8")
    versions: dict[str, list[str]] = {}
    for match in _LOCK_PKG_RE.finditer(text):
        name, version = match.group(1), match.group(2)
        versions.setdefault(name, []).append(version)
    for name in versions:
        versions[name] = sorted(set(versions[name]))
    return versions


def find_untracked_crypto_crates(resolved: dict[str, list[str]]) -> list[str]:
    """Return sorted crypto-bearing crate names in Cargo.lock absent from the audited CBOM catalog."""
    untracked: list[str] = []
    for crate_name in sorted(resolved):
        if crate_name in KNOWN_CRYPTO_CRATES:
            continue
        if CRYPTO_CRATE_RE.search(crate_name):
            untracked.append(crate_name)
    return untracked


def _reject_tmp_output(path: pathlib.Path) -> str | None:
    """Return an error reason if output path targets /tmp or tmpfs, else None."""
    raw = str(path)
    resolved = str(path.resolve(strict=False))
    for candidate in (raw, resolved):
        for prefix in FORBIDDEN_TMP_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return f"refused: output path under forbidden tmpfs/tmp root ({prefix}): {path}"
    return None


def parse_product_version(cargo_toml_path: pathlib.Path) -> str:
    """Extract workspace/root package version from Cargo.toml."""
    text = cargo_toml_path.read_text(encoding="utf-8")
    match = _CARGO_VERSION_RE.search(text)
    if not match:
        raise ValueError(f"could not locate package version in {cargo_toml_path}")
    return match.group(1)


def deterministic_serial_number(lock_bytes: bytes, product_version: str) -> str:
    """Derive a deterministic RFC 4122-shaped URN UUID from Cargo.lock + version."""
    digest = hashlib.sha256(lock_bytes + product_version.encode("utf-8")).hexdigest()
    return (
        f"urn:uuid:{digest[0:8]}-{digest[8:12]}-5{digest[13:16]}-"
        f"8{digest[17:20]}-{digest[20:32]}"
    )


def build_cbom(
    lock_path: pathlib.Path = DEFAULT_CARGO_LOCK,
    cargo_toml_path: pathlib.Path = DEFAULT_CARGO_TOML,
) -> dict[str, Any]:
    """Build the CycloneDX 1.6 CBOM dictionary deterministically."""
    lock_bytes = lock_path.read_bytes()
    resolved = parse_cargo_lock_versions(lock_path)
    product_version = parse_product_version(cargo_toml_path)

    components: list[dict[str, Any]] = []

    # 1. Cryptographic-asset components (sorted by bom-ref for determinism).
    for asset in sorted(CRYPTO_ASSETS, key=lambda a: a["bom-ref"]):
        crate_name = asset["crate"]
        crate_versions = resolved.get(crate_name, ["optional-or-unpinned"])
        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": asset["bom-ref"],
            "name": asset["name"],
            "version": ",".join(crate_versions),
            "description": asset["description"],
            "cryptoProperties": asset["cryptoProperties"],
            "properties": [
                {"name": "ai-memory:backing-crate", "value": crate_name},
                {"name": "ai-memory:cnsa2-status", "value": asset["cnsa2_status"]},
                {
                    "name": "ai-memory:quantum-vulnerable",
                    "value": "true" if asset["quantum_vulnerable"] else "false",
                },
                {"name": "ai-memory:usage", "value": ",".join(asset["usage"])},
            ],
        }
        components.append(component)

    # 2. Backing crypto library components pinned from Cargo.lock.
    for crate_name in sorted(TRACKED_CRYPTO_CRATES):
        for ver in resolved.get(crate_name, []):
            components.append(
                {
                    "type": "library",
                    "bom-ref": f"pkg:cargo/{crate_name}@{ver}",
                    "name": crate_name,
                    "version": ver,
                    "purl": f"pkg:cargo/{crate_name}@{ver}",
                }
            )

    return {
        "$schema": CYCLONEDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": deterministic_serial_number(lock_bytes, product_version),
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"pkg:cargo/{PRODUCT_NAME}@{product_version}",
                "name": PRODUCT_NAME,
                "version": product_version,
                "supplier": {"name": PRODUCT_VENDOR},
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "ai-memory-generate-cbom",
                        "version": product_version,
                    }
                ]
            },
            "properties": [
                {
                    "name": "ai-memory:cbom-policy",
                    "value": (
                        "Honest inventory of compiled primitives; no NIAP/FIPS 140-3 "
                        "validated module claim; X.509 ML-DSA certs pending rustls upstream."
                    ),
                },
                {
                    "name": "ai-memory:lockfile-sha256",
                    "value": hashlib.sha256(lock_bytes).hexdigest(),
                },
            ],
        },
        "components": components,
    }


def render_cbom_json(cbom: dict[str, Any]) -> str:
    """Serialize CBOM to deterministic pretty JSON with trailing newline."""
    return json.dumps(cbom, indent=2, sort_keys=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) for ai-memory."
    )
    parser.add_argument(
        "--cargo-lock",
        type=pathlib.Path,
        default=DEFAULT_CARGO_LOCK,
        help="Path to Cargo.lock (default: repo root Cargo.lock).",
    )
    parser.add_argument(
        "--cargo-toml",
        type=pathlib.Path,
        default=DEFAULT_CARGO_TOML,
        help="Path to Cargo.toml (default: repo root Cargo.toml).",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Write CBOM JSON to this file path (default: stdout).",
    )
    parser.add_argument(
        "--verify-required",
        action="store_true",
        help="Verify all required CNSA 2.0 & legacy primitives are present and resolved.",
    )
    args = parser.parse_args(argv)

    if args.output is not None:
        tmp_err = _reject_tmp_output(args.output)
        if tmp_err is not None:
            wa.err(f"CBOM generation FAILED: {tmp_err}")
            return 1

    resolved = parse_cargo_lock_versions(args.cargo_lock)
    untracked = find_untracked_crypto_crates(resolved)
    if untracked:
        wa.err(
            "CBOM fail-closed gate FAILED (#10521): untracked crypto crate(s) in "
            f"{args.cargo_lock}: {', '.join(untracked)}"
        )
        return 1

    cbom = build_cbom(lock_path=args.cargo_lock, cargo_toml_path=args.cargo_toml)
    if args.verify_required:
        refs = {c["bom-ref"] for c in cbom["components"]}
        required = {
            "crypto:kem:ml-kem-1024",
            "crypto:sig:ml-dsa-87",
            "crypto:sig:ed25519",
            "crypto:aead:aes-256-gcm",
            "crypto:aead:chacha20-poly1305",
            "crypto:hash:sha-384",
            "crypto:hash:sha-512",
            "crypto:hash:sha-256",
            "crypto:hash:blake3",
            "crypto:cipher:sqlcipher-aes-256-cbc",
        }
        missing = sorted(required - refs)
        if missing:
            wa.err(f"CBOM verification FAILED: missing refs {missing}")
            return 1
        aws_lc_libs = [
            c for c in cbom["components"] if c["type"] == "library" and c["name"] == "aws-lc-rs"
        ]
        if not aws_lc_libs:
            wa.err("CBOM verification FAILED: aws-lc-rs missing from Cargo.lock")
            return 1

    rendered = render_cbom_json(cbom)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        wa.out(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
