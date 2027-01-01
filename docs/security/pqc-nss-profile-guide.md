# Post-Quantum Cryptography & NSA CNSA 2.0 / NSS Profile Configuration Guide

This guide maps `ai-memory`'s implemented post-quantum and cryptographic-agility controls to the **NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** timeline (CNSSP 15 / CNSA 2.0 FAQ Ver. 2.2), documents the SQLite and PostgreSQL 19 re-anchor ceremony and parallel-PKI migration path, reports real measured FIPS 204 ML-DSA-87 performance overhead, and states remaining gaps honestly.

> **Claims discipline:** Do not describe `ai-memory` as "quantum-ready" or FIPS 140-3 / NIAP-validated. Every capability below is scoped to its verified, compiled, and tested behavior.

---

## 1. CNSA 2.0 Timeline Mapping

| CNSA 2.0 Milestone (CNSSP 15) | Target Date | `ai-memory` Implemented Controls | Honest Residual Gaps |
|---|---|---|---|
| **New NSS acquisitions** require CNSA 2.0 algorithm support | 2027-01-01 | `SuiteId::MlDsa87` (FIPS 204 via `aws-lc-rs`), `SuiteId::HybridEd25519MlDsa87`, SQLite + PostgreSQL 19 `re-anchor/v1` ceremony (`#2004`, `#2217`), multi-value `X-Memory-Sig` (`ed25519=..., mldsa87=...`), v2 suite-tagged federation credentials & parallel-PKI `TrustBundle`, algorithm-tagged `SHA-384` / `SHA-512` chain links, webhook HMACs & capability MACs, deterministic CycloneDX 1.6 CBOM (`scripts/ci/generate_cbom.py`). | X.509 ML-DSA TLS certificate verification awaits upstream `rustls` support; `aws-lc-rs` is not shipped as a NIAP/FIPS 140-3 validated module build in OSS defaults. |
| **Phase-out** of non-CNSA-2.0 NSS equipment/services; encryption quantum-resistant by default | 2030-12-31 | TLS 1.3 `cnsa2` profile (`ML-KEM-1024` + `TLS_AES_256_GCM_SHA384`), Envelope v3 (`ML-KEM-1024` + `HKDF-SHA-384` + `AES-256-GCM`), monotonic anti-downgrade on suite re-anchors and peer enrollment. | Per-record at-rest encryption covers `content` only (`title`, `tags`, `metadata`, `embeddings` remain plaintext for search/recall); volume/disk AES-256 encryption remains an operator infrastructure control. |
| **CNSA 2.0 algorithms mandated** across NSS | 2031-12-31 | Pure `MlDsa87` mode (no classical downgrade), `SHA-384`/`SHA-512` minimum floors for HMAC/MAC verification, parallel-PKI issuer separation. | LMS/XMSS firmware/release-artifact signing and external HSM/KMS key custody remain outside OSS file-keystore scope. |

---

## 2. NSS Profile Configuration

### Environment Variables & Posture Knobs

| Variable | Values | Default | NSS / CNSA 2.0 Recommended Value |
|---|---|---|---|
| `AI_MEMORY_SIGNATURE_SUITE` | `ed25519`, `mldsa87`, `hybrid-ed25519-mldsa87` | `ed25519` | `mldsa87` (or `hybrid-ed25519-mldsa87` during rolling transition) |
| `AI_MEMORY_HASH_ALGORITHM` | `sha256`, `sha384`, `sha512` | `sha256` | `sha384` or `sha512` |
| `AI_MEMORY_WITNESS_KEY_DIR` | Directory path (`0o700`) | platform config dir | Dedicated off-daemon custody dir holding `audit-witness.{pub,priv}` + `audit-witness.mldsa87.{pub,priv}` |
| `AI_MEMORY_WITNESS_PUBKEY` | Base64url Ed25519 pubkey | unset | Out-of-band K1 pin for checkpoint envelope verification |
| `AI_MEMORY_WITNESS_MLDSA87_PUBKEY` | Base64 ML-DSA-87 pubkey (2,592 B) | unset | Out-of-band K1 pin for ML-DSA-87 re-anchor read-back verification |
| `AI_MEMORY_FED_TRUST_BUNDLE_DIR` | Directory path | unset | Parallel-PKI dir holding `<issuer>.pub` and/or `<issuer>.mldsa87.pub` |

Inspect live posture via:
- `ai-memory doctor` (section `Key posture (#3717)` reports `crypto_signature_suites` and `crypto_hash_algorithm`)
- MCP `memory_capabilities` / HTTP `/capabilities` (`crypto_posture` object in both v2 and v3 schemas)
- CBOM release artifact: `python3 -I scripts/ci/generate_cbom.py --verify-required`

---

## 3. Zero-Rewrite Suite Migration: Re-Anchor Ceremony (SQLite & PostgreSQL 19)

Per spec §2.4 and §5.3, post-quantum signatures bind at **checkpoint granularity** via the frozen `re-anchor/v1` ceremony so existing records are never rewritten and every pre-transition row remains verifiable.

### SQLite Re-Anchor

```bash
AI_MEMORY_WITNESS_KEY_DIR=/etc/ai-memory/witness-keys \
  ai-memory audit re-anchor --suite mldsa87 --json
```

### PostgreSQL 19 Re-Anchor (`#2217`)

```bash
AI_MEMORY_WITNESS_KEY_DIR=/etc/ai-memory/witness-keys \
  AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/pg-url \
  ai-memory audit re-anchor --suite mldsa87 --json
```

Or pass `AI_MEMORY_STORE_URL_FILE` explicitly (refuses ambiguous `--db` conflicts fail-closed; never pass credentials on argv):

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/pg-url \
  ai-memory audit re-anchor --suite mldsa87 --json
```

### Anti-Downgrade & Fail-Closed Guarantees

1. **Verify-before-countersign**: Both SQLite and PostgreSQL ceremonies execute full `verify_audit_trail` BEFORE signing. A tampered chain returns `RefusedChainDirty` (`chain_verification_failed`, exit 1) and persists zero rows.
2. **Monotonic suite rank**: `Ed25519Sha256 (0) < HybridEd25519MlDsa87 (1) < MlDsa87 (2)`. Once a chain has been anchored at `MlDsa87`, any subsequent attempt to re-anchor at `Ed25519Sha256` or `HybridEd25519MlDsa87` fails closed with `RefusedSuiteDowngrade` (`suite_downgrade_refused`, exit 1).
3. **Zero silent fallback**: Requesting `--suite mldsa87` without `audit-witness.mldsa87.{pub,priv}` fails closed (`witness_key_unloadable`, exit 1) — it never silently substitutes Ed25519.
4. **Persisted read-back verification**: Both SQLite (`checkpoints::get`) and PostgreSQL (`pg_get_checkpoint_by_id`) reload the persisted row from storage and verify K1 Ed25519 + ML-DSA-87 pins before reporting `"verified": true`.

---

## 4. Federation Parallel-PKI & Multi-Value `X-Memory-Sig` Transition

Following NSA CNSA 2.0 FAQ guidance, `ai-memory` uses **parallel PKI** (separate classical and PQ keys, never composite certificates):

1. **Rolling dual-signing**: Upgraded senders emit `X-Memory-Sig: ed25519=<b64>, mldsa87=<b64>`. Legacy Ed25519-enrolled receivers parse the structured header and verify `ed25519=`, enabling zero-downtime fleet rollout.
2. **Enrolled-suite authority**: Once a receiver enrolls a peer with `PeerVerifyingKey::MlDsa87` or `PeerVerifyingKey::Hybrid`, the enrolled suite is the sole authority. Stripping `mldsa87=` from the header fails closed with `x_memory_sig_suite_downgrade`.
3. **Suite-tagged v2 credentials (`v2=<base64>`)**: `SuiteTaggedCredential` commits both `subject_suite` and `issuer_suite` inside the signed canonical CBOR claims. Unknown suite tags fail closed (`credential_unknown_suite`). `TrustBundle::from_dir_strict` loads `<issuer_id>.mldsa87.pub` (exact 2,592 bytes) alongside `<issuer_id>.pub`.

---

## 5. Algorithm-Tagged Hash Versioning (`SHA-384` / `SHA-512`)

- **Audit chain links**: `chain_hash_tagged_with_alg` emits `sha384:<96-hex>` or `sha512:<128-hex>`; `parse_chain_hash_tagged` retains backward compatibility with legacy untagged 64-hex SHA-256 digests while rejecting unknown algorithms (`md5:`, `sha1:`) and truncated digests.
- **Webhook HMACs**: `format_webhook_signature` emits `sha384=<hex>` or `sha512=<hex>` in `X-Ai-Memory-Signature`; `verify_webhook_signature` enforces constant-time verification plus a caller-specified minimum algorithm floor (`min_alg = HashAlgorithm::Sha384` refuses `sha256=` downgrades).
- **Capability token MACs**: `mint_with_secret_and_alg(..., HashAlgorithm::Sha384)` commits `mac_alg` inside the signed `RootBlock` canonical CBOR and folds attenuation caveats with `HMAC-SHA384`/`HMAC-SHA512`. `verify_with_min_mac_alg` refuses legacy SHA-256 tokens when a CNSA 2.0 floor is active, and stripping `mac_alg` invalidates `root_sig`.

---

## 6. Measured ML-DSA-87 CPU Latency & Wire Overhead

Measured directly on this build host (`Intel(R) Core(TM) Ultra 5 225H`, Linux x86_64, `rustc 1.100.1`, `aws-lc-rs 1.18.1` / `aws-lc-sys 0.45.0` C/ASM backend, 50 iterations over a 128-byte canonical checkpoint payload via `cargo test -p ai-memory-security --lib identity::mldsa87::tests::measure_mldsa87_vs_ed25519_latency_and_overhead -- --nocapture`):

| Metric | Ed25519 (`ed25519-dalek 2.2.0`) | ML-DSA-87 (`aws-lc-rs 1.18.1`, FIPS 204) | Overhead Ratio |
|---|---|---|---|
| Public key size (raw) | 32 bytes (43 b64url chars) | 2,592 bytes (3,456 b64url chars) | **81.0×** |
| Signature size (raw) | 64 bytes (88 b64 chars) | 4,627 bytes (6,172 b64 chars) | **72.3×** |
| Dual `X-Memory-Sig` header (`ed25519=..., mldsa87=...`) | 96 bytes (`ed25519=` only) | ~6,278 bytes (dual header) | **65.4×** |
| ML-DSA-87 keygen latency (measured) | — | **426 µs** (0.43 ms) | — |
| ML-DSA-87 sign latency (measured avg, 50 iters) | — | **686 µs** (0.69 ms) | — |
| ML-DSA-87 verify latency (measured avg, 50 iters) | — | **252 µs** (0.25 ms) | — |

*(Note: `aws-lc-sys` compiles its C/assembly ML-DSA-87 implementation with optimizations even under `cargo test` dev builds, whereas pure-Rust `ed25519-dalek` runs unoptimized at `opt-level=0` in `cargo test` (~8.98 ms/iter unoptimized); release-profile Ed25519 is ~50–100 µs, making ML-DSA-87 CPU cost well under 1 ms per sign/verify — negligible at checkpoint and federation-batch granularity while confirming why per-record PQ signatures remain barred on byte-overhead grounds.)*

---

## 7. Honest Remaining Gaps

1. **TLS X.509 ML-DSA certificate authentication**: `rustls 0.23.46` supports ML-KEM-1024 key exchange (`aws-lc-rs`), but does not yet implement ML-DSA X.509 certificate verification. TLS peer authentication therefore remains classical (e.g. ECDSA P-384 / SHA-384 pins) while application-layer federation signatures, credentials, and audit re-anchors carry ML-DSA-87 authentication.
2. **Cryptographic module validation**: OSS builds use unvalidated `aws-lc-rs` / `sha2` / `ed25519-dalek` crates (`certificationLevel: ["none"]` in the CBOM). Regulated NSS deployments requiring FIPS 140-3 / NIAP-validated modules must build against an approved FIPS cryptographic boundary.
3. **Hardware key custody & firmware/release signing**: OSS persists ML-DSA-87 private keys as `0o600` files with `O_NOFOLLOW` + `fstat` guards. HSM/KMS/TPM2 custody and LMS/XMSS release-artifact signing are not yet implemented in OSS.
4. **Content-only at-rest envelope scope**: Application-level encryption seals `content` only; `title`, `tags`, `metadata`, and `embeddings` remain plaintext for index/recall operations and rely on disk/volume encryption at rest.

---

## 8. Day-1 CNSA 2.0 / FIPS 203+204 Hardening Guide (Zero-Ed25519 / Zero-P-256 Posture)

Following the **December 30, 2026 U.S. interagency post-quantum cryptography follow-up statement** (**ODNI, ONCD, NSA, CISA, and NIST**) emphasizing accelerated migration off classical `Ed25519` and `P-256` toward NIST **FIPS 203 (`ML-KEM`)**, **FIPS 204 (`ML-DSA`)**, **FIPS 205 (`SLH-DSA`)**, and **CBOM** inventories, operators can lock a `v1.1.0` deployment into a Day-1 CNSA 2.0 / FIPS 203+204 posture with four copy-pasteable steps.

> **No government endorsement or certification:** Citations to the December 30, 2026 interagency statement, NIST FIPS 203/204/205, or NSA CNSA 2.0 describe technical design alignment only — never government endorsement, certification, accreditation, or FIPS 140-3 / NIAP module validation.

### 1. Transport (`[tls] profile = "cnsa2"`)

```toml
# config.toml
[tls]
profile = "cnsa2"
```

```bash
export AI_MEMORY_TLS_PROFILE=cnsa2
```

Enforces **TLS 1.3 ONLY**, **`ML-KEM-1024` ONLY**, **`TLS_AES_256_GCM_SHA384` ONLY**, and mandatory **`sha384:<96-hex>`** pins in `--mtls-allowlist` and `AI_MEMORY_FED_PEER_FINGERPRINTS` (SHA-256-only pins fail closed).

### 2. At-Rest Envelope v3 (`0x06`) & `re-seal` Migration

Enable at-rest encryption and Envelope v3 (`0x06`):

```bash
export AI_MEMORY_ENCRYPT_AT_REST=1
export AI_MEMORY_ENVELOPE_VERSION=v3
```

Dry-run inventory of legacy `0x02`/`0x03` rows, then atomic in-place upgrade to `0x06` (`ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM`):

```bash
ai-memory re-seal --target-version v3 --dry-run --json
ai-memory re-seal --target-version v3 --json
```

*(For PostgreSQL 19 builds compiled with `--features sal-postgres`, pass `--store-url` using `.pgpass` or mTLS auth so no credential ever appears on argv; pass `--key-dir <DIR>` when overriding the default key directory.)*

### 3. Pure `ML-DSA-87` Signatures, `SHA-384` Floors & Audit Re-Anchor

Set pure `ML-DSA-87` signing and `SHA-384` floors:

```bash
export AI_MEMORY_SIGNATURE_SUITE=mldsa87
export AI_MEMORY_HASH_ALGORITHM=sha384
export AI_MEMORY_FED_TRUST_BUNDLE_DIR=/etc/ai-memory/trust-bundle
```

Countersign the audit chain at `ML-DSA-87` (monotonic H-6 anti-downgrade; zero row rewrites):

```bash
AI_MEMORY_WITNESS_KEY_DIR=/etc/ai-memory/witness-keys \
  ai-memory audit re-anchor --suite mldsa87 --json
```

For PostgreSQL 19, add `AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/pg-url` (see Section 3 above). Under `AI_MEMORY_SIGNATURE_SUITE=mldsa87` (or `hybrid-ed25519-mldsa87`), missing or public-only PQ keys fail closed — senders never silently fall back to Ed25519.

### 4. CBOM Inventory & Posture Verification

Generate a deterministic CycloneDX 1.6 CBOM anchored to `Cargo.lock` (`v1.1.0` generator script; no standalone `ai-memory cbom` subcommand):

```bash
python3 -I scripts/ci/generate_cbom.py --verify-required \
  --output .local-runs/ai-memory.cbom.json
```

Verify live doctor posture (`tls_profile`, `crypto_signature_suites`, `crypto_hash_algorithm`):

```bash
ai-memory doctor --json
```

Inspect `tls_profile` and `crypto_posture` via MCP `memory_capabilities` or HTTP `GET /capabilities`, and run `python3 -I scripts/ci/check_tls_posture.py --profile cnsa2 --require-pq-group --host 127.0.0.1 --port 9077` against live HTTPS listeners.

### Remaining Classical Touchpoints & `v1.2.0` PQC-Mandatory Roadmap

1. **TLS X.509 certificate auth (`rustls`)**: Remains classical (`P-384` + `sha384:` pins recommended) until upstream `rustls` ships ML-DSA X.509 certificate verification.
2. **A2A AgentCard JWS (`#10813`) & `row_attestations`**: Currently `Ed25519`; targeted for `ML-DSA-87` upgrade in `v1.2.0`.
3. **`v1.2.0` PQC-Mandatory defaults**: Flip `v1.2.0` defaults from opt-in to PQC-Mandatory while preserving bounded read/migration compatibility for existing `v1.0.x`/`v1.1.0` stores.
4. **NIST FIPS 205 (`SLH-DSA`) evaluation**: Under evaluation for long-lived release artifacts, signed archives, and cold-storage audit checkpoints.

See [`docs/security/post-quantum-cryptography.md`](post-quantum-cryptography.md) and [`docs/security/cbom.md`](cbom.md) for wire layouts and full per-leg transit tables.
