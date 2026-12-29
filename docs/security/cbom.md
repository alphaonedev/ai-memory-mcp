# Cryptographic Bill of Materials (CBOM) — `ai-memory`

`ai-memory` ships a deterministic, stdlib-only Python generator ([`scripts/ci/generate_cbom.py`](../../scripts/ci/generate_cbom.py)) that produces a **CycloneDX 1.6** Cryptographic Bill of Materials (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) with `cryptographic-asset` components and `cryptoProperties` metadata.

## Generating the CBOM

```bash
python3 -I scripts/ci/generate_cbom.py --verify-required --output .local-runs/ai-memory.cbom.json
```

To stream to stdout for pipeline ingestion or procurement checks:

```bash
python3 -I scripts/ci/generate_cbom.py --verify-required
```

## What Is Inventoried

Every entry in the CBOM is anchored to the exact crate versions resolved in `Cargo.lock`:

| Category | Primitives Inventoried | Backing Crate(s) | CNSA 2.0 Status |
|---|---|---|---|
| **TLS Key Exchange** | `ML-KEM-1024` (`cnsa2`), `X25519MLKEM768` (`interop`), `X25519` | `aws-lc-rs`, `rustls`, `x25519-dalek` | `ML-KEM-1024` approved; `X25519MLKEM768` interim interop only |
| **TLS & At-Rest AEAD** | `AES-256-GCM` (TLS 1.3 + Envelope v3), `ChaCha20-Poly1305` (Envelope v2 + TLS interop), `SQLCipher-AES-256-CBC-HMAC-SHA512` (`sqlcipher` feature) | `aws-lc-rs`, `chacha20poly1305`, `rusqlite` | `AES-256-GCM` approved |
| **Digital Signatures** | `ML-DSA-87` (FIPS 204, NIST Level 5), `Ed25519` (classical / hybrid companion) | `aws-lc-rs`, `ed25519-dalek` | `ML-DSA-87` approved |
| **Hashes, MACs & KDFs** | `SHA-384`, `SHA-512`, `SHA-256`, `BLAKE3` (content-ID only), `HMAC-SHA384`, `HMAC-SHA512`, `HMAC-SHA256`, `HKDF-SHA384` | `sha2`, `blake3`, `hmac`, `hkdf` | `SHA-384` / `SHA-512` / `HMAC-SHA384` / `HMAC-SHA512` / `HKDF-SHA384` approved |

## Determinism & Honesty Scope

- **Deterministic output**: `serialNumber` is derived deterministically from `Cargo.lock` and the `Cargo.toml` package version; components are sorted by `bom-ref`, so repeated runs against the same commit produce byte-identical JSON.
- **Zero module-validation overclaim**: Every algorithm component explicitly records `certificationLevel: ["none"]` because `ai-memory` does not claim NIAP or FIPS 140-3 validated module certification out of the box.
- **Verification**: Run the unit test suite via `python3 -I -m unittest scripts/ci/tests/test_generate_cbom.py`.
