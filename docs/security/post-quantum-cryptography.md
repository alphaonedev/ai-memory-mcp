<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->

# Post-Quantum Cryptography (PQC) & CNSA 2.0 Architecture (`#10521`)

> **Claims discipline (rule C45 — read first):** `ai-memory` does **not** claim
> to be "quantum-ready" or full CNSA 2.0 conformant yet. This document records
> what is shipped and test-verified in **Phases 1 & 2** (`#10521`), and states
> honestly what remains for **Phases 3 & 4** (ML-DSA-87 application signatures,
> re-anchor ceremony runtime, hash-tagged audit chains, and CBOM automation) as
> well as upstream library limits (`rustls` X.509 ML-DSA certificate
> verification). Ed25519 remains the present operational signature suite.

---

## 1. Phase 1 — Post-Quantum In-Transit Protection (TLS 1.3 + `aws-lc-rs`)

### 1.1 Single Authoritative `CryptoProvider` Factory

All production rustls server and client paths route through one provider factory
in `crates/ai-memory-security/src/tls/profile.rs`:

- `tls_crypto_provider_for_profile(profile: TlsProfile)`
- `tls_crypto_provider()`
- `install_default_tls_crypto_provider()`

The factory selects **`aws-lc-rs`** (already locked in `Cargo.lock`, zero new
C dependencies) and replaces scattered `ring::default_provider()` installs
across the daemon, CLI sync, syslog, and test harnesses.

### 1.2 Named TLS Security Profiles (Fail-Closed, Zero Silent Downgrade)

Configure via `config.toml` (`[tls] profile = "..."`) or environment variable
`AI_MEMORY_TLS_PROFILE` (env overrides config; unrecognized or empty values fail
closed at boot and on listener/client construction):

| Profile | Protocol versions | Key exchange groups | Cipher suites | Certificate pins | CNSA 2.0 status |
|---|---|---|---|---|---|
| **`interop`** *(default)* | TLS 1.3 preferred, TLS 1.2 floor | `X25519MLKEM768` offered FIRST, then `X25519`, `secp256r1`, `secp384r1` | `aws-lc-rs` default TLS 1.3 + TLS 1.2 AEAD suites | `sha256:<64-hex>` and `sha384:<96-hex>` | **Not CNSA 2.0 conformant** per NSA hybrid guidance; defeats harvest-now-decrypt-later (HNDL) today |
| **`cnsa2`** *(opt-in)* | **TLS 1.3 ONLY** | **`MLKEM1024` ONLY** | **`TLS_AES_256_GCM_SHA384` ONLY** | **`sha384:<96-hex>` REQUIRED** (SHA-256-only pins fail closed) | Transport KEX + AEAD conform to NSA CNSA 2.0 TLS 1.3 profile; X.509 cert authentication stays classical until upstream `rustls` adds ML-DSA cert verification |
| **`classical`** *(opt-in)* | TLS 1.3 preferred, TLS 1.2 floor | `X25519`, `secp256r1`, `secp384r1` | `aws-lc-rs` default TLS 1.3 + TLS 1.2 AEAD suites | `sha256:<64-hex>` and `sha384:<96-hex>` | Classical compatibility only (for legacy middleboxes that drop PQ `ClientHello` key shares) |

Both server (`load_rustls_config_with_profile`, `load_mtls_rustls_config_with_profile`)
and client (`build_rustls_pinning_client_config_with_profile`,
`build_rustls_ca_client_config_with_profile`) enforce the active profile fail-closed:
a `cnsa2` server rejects any classical-only or `interop`-only client, and a
`cnsa2` client rejects any classical-only server.

### 1.3 SHA-384 Certificate Pins (`#1678` Extension)

Both inbound mTLS allowlists (`--mtls-allowlist`) and outbound peer server-cert
pin files (`AI_MEMORY_FED_PEER_FINGERPRINTS`) accept:

- `sha384:<96-hex>` (case-insensitive, optional `:` separators) — required under `cnsa2`
- `sha256:<64-hex>` or bare `<64-hex>` — accepted under `interop` and `classical`, **refused fail-closed under `cnsa2`**

All pin comparisons run in constant time (`subtle::ConstantTimeEq`) across the
pin set and verify X.509 `notBefore`/`notAfter` validity plus full TLS
handshake signature ownership.

### 1.4 Honest Per-Leg Transit Audit

| Transport leg | Library / Builder | Negotiates PQ KEX today? | Notes / Upstream dependency |
|---|---|---|---|
| **HTTP / HTTPS daemon listener (`ai-memory serve`)** | `axum-server` + `rustls` via `load_rustls_config*` | **Yes** (`X25519MLKEM768` under `interop`; pure `MLKEM1024` under `cnsa2`) | Enforced fail-closed by `tls_crypto_provider_for_profile`. |
| **Inbound mTLS (`--mtls-allowlist`)** | `rustls` + `CertPinAllowlistVerifier` | **Yes** (`X25519MLKEM768` / `MLKEM1024`) | Enforces `sha384:` pins under `cnsa2`. X.509 cert signature verification remains classical (`P-384` recommended) pending upstream `rustls` ML-DSA X.509 support. |
| **Outbound federation (`peer.rs`, `cli/sync.rs`)** | `reqwest` with `use_preconfigured_tls` (`build_rustls_pinning_client_config_with_profile` / `build_rustls_ca_client_config_with_profile`) | **Yes** (`X25519MLKEM768` / `MLKEM1024`) | Both pinned and CA-validated federation legs enforce `TlsProfile` fail-closed. |
| **Remote syslog sink (`--features syslog`, RFC 5425)** | `rustls` via `logging/syslog.rs::build_tls_client_config` | **Yes** (`X25519MLKEM768` / `MLKEM1024`) | Explicitly builds `ClientConfig` with `tls_crypto_provider_for_profile` and `profile.protocol_versions()`. |
| **PostgreSQL / PgBouncer (`sqlx`, `--features sal-postgres`)** | `sqlx 0.8` (`runtime-tokio-rustls`) using process-default `CryptoProvider` | **Partial (`interop` only when server supports PQ)** | `sqlx` inherits the installed process-default `aws-lc-rs` provider (`X25519MLKEM768` offered when the PostgreSQL/PgBouncer TLS terminator supports OpenSSL 3.5+ ML-KEM). `sqlx` does not currently expose per-connection `cnsa2` group narrowing; verify negotiated group on the PgBouncer/PostgreSQL TLS terminator. |
| **Outbound HTTP (LLM providers, webhooks, `reqwest`)** | `reqwest 0.12` (`rustls-tls`) using process-default `CryptoProvider` | **Yes (`interop`)** | Inherits the installed process-default `aws-lc-rs` provider (`X25519MLKEM768` offered to supporting endpoints, e.g. Cloudflare/modern TLS 1.3 servers). |
| **Model-weight downloads (`hf-hub` / `ureq`)** | `hf-hub` -> `ureq 3` (`rustls`) | **Process-default dependent (unverified upstream)** | Public weight downloads carry no user secrets; `ureq` constructs its own rustls config from the process default when enabled. Treated as non-confidential public artifact retrieval, not a regulated user-data channel. |
| **Network overlays (Tailscale / WireGuard)** | External to `ai-memory` | **Outside `ai-memory`** | Application-layer TLS (`https://`, mTLS, `sslmode=verify-full`) stays mandatory inside overlays (`#3705`). |

Active TLS profile telemetry is surfaced in:
- `memory_capabilities` / `/capabilities` (`tls_profile`: `{profile, provider, pq_kx_enabled, preferred_kx_group, cnsa2_transport_only}`)
- `ai-memory doctor` (`Transit encryption (#3705)` -> `tls_profile` fact)

---

## 2. Phase 2 — Post-Quantum At-Rest Protection (Envelope v3 / Wire `0x06`)

### 2.1 Envelope v3 Wire Format (`0x06`: ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM)

Implemented in `crates/ai-memory-security/src/encryption/envelope_v3.rs` using
`aws-lc-rs` (`ML_KEM_1024`, `AES_256_GCM`) + `hkdf` (`Sha384`):

- **Wire version byte:** `0x06` (`ENVELOPE_V3_VERSION`, distinct from legacy
  `0x02`, classical per-record `0x03`, erased `0x04`, classical scope `0x05`,
  and still-reserved `0x07`).
- **Suite ID:** `0x01` (`SUITE_MLKEM1024_HKDF_SHA384_AES256GCM`).
- **Per-record DEK (crypto-erase preserved):** Each record generates a fresh
  random 32-byte DEK. The DEK is wrapped with `AES-256-GCM` under a KEK derived
  from `ML-KEM-1024` shared secret via `HKDF-SHA-384(salt = kem_ciphertext, info = domain)`.
  Rewriting `encrypted_envelope` to `[0x04]` destroys the wrapped DEK so the
  record is cryptographically erased (`CRYPTO_ERASABLE_ENVELOPE_VERSIONS` =
  `[0x03, 0x05, 0x06]`).
- **Canonical AAD binding:** Both DEK wrap (`role=0x01`) and content seal
  (`role=0x02`) bind length-prefixed `(logical_version=3, wire_version=0x06, suite_id, agent_id, memory_id, role)`.
  Any version swap, suite swap, cross-agent or cross-record transplant, or
  ciphertext bit flip fails closed (`EnvelopeV3Error::AuthenticationFailed`).
- **Backward compatibility:** Existing `0x02`, `0x03`, and `0x05` envelopes
  continue to decrypt transparently. `0x07` stays reserved and fails closed with
  `ReservedEnvelopeVersionError`.

### 2.2 Per-Agent ML-KEM-1024 Keys & `KemKeyStore` Boundary

- Keys live alongside X25519 keys in `AI_MEMORY_KEY_DIR`:
  - `<agent_id>.mlkem1024.priv` — mode `0600` (3,168 raw bytes), written first
  - `<agent_id>.mlkem1024.pub` — mode `0644` (1,568 raw bytes)
- Single-handle `open_regular_file_nonblock` + `fstat` mode `0o077 == 0` guard
  and directory-chain posture check (`enforce_key_path_chain_secure`), with
  read-never-mints semantics (`load_mlkem_keypair`).
- **KMS / HSM Trait Boundary:** `crates/ai-memory-security/src/encryption/keystore.rs`
  exposes `pub trait KemKeyStore: Send + Sync` (`load_keypair`,
  `get_or_create_keypair`, `public_key`) with `FileKemKeyStore` as the OSS
  file-backed implementation. External KMS/HSM/PKCS#11 adapters plug in behind
  `KemKeyStore` without altering envelope serialization or verification.

### 2.3 Re-Seal / Upgrade Path (`0x02` / `0x03` -> `0x06`)

`reseal_v2_to_v3` and `reseal_agent_envelope_to_v3_in` decrypt classical `0x02`
or `0x03` envelopes with the agent's X25519 secret key, re-seal the plaintext
into Envelope v3 (`0x06`) bound to `(agent_id, memory_id)` under the agent's
ML-KEM-1024 public key, zeroize intermediate plaintext, and fail closed on
crypto-erased (`0x04`), tampered, or unsupported envelopes.

### 2.4 Backup Manifest SHA-384 Digest Tagging

`ai-memory backup` computes and writes **both** `sha256` (64 hex, backward
compatibility) and `sha384` (96 hex, CNSA 2.0 digest) into `BackupManifest` and
into the operator-signed `SignedPayload`. `ai-memory restore` verifies `sha256`
and — whenever `sha384` is present — verifies `sha384` fail-closed while keeping
legacy SHA-256-only manifests restorable.

### 2.5 SQLite (SQLCipher) & PostgreSQL 19 At-Rest Guidance

- **SQLite whole-database encryption (`--features sqlcipher`):**
  SQLCipher is symmetric (AES-256-CBC + HMAC-SHA512 + PBKDF2-HMAC-SHA512 in
  SQLCipher 4 defaults; not Shor-breakable). For regulated deployments:
  - Supply a high-entropy random 256-bit key file (`chmod 0400`) via
    `--db-passphrase-file` rather than a human passphrase.
  - Pin SQLCipher 4 cipher settings explicitly when provisioning new databases
    (`PRAGMA cipher_page_size = 4096; PRAGMA kdf_iter = 256000; PRAGMA cipher_hmac_algorithm = HMAC_SHA512; PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;`).
  - Note: stock `sqlite-bundled` binaries do **not** include SQLCipher; whole-DB
    encryption requires compiling with `--no-default-features --features sqlcipher`.
- **PostgreSQL 19 at-rest protection:**
  - Combine application-layer Envelope v3 (`0x06`) for `memories.content`
    (keeping the database server blind to memory content) with OS/volume
    encryption (**LUKS2 `aes-xts-plain64` 512-bit key / 256-bit AES** on Linux
    block volumes, or validated distribution TDE where available) to protect
    metadata, titles, tags, embeddings, WAL segments, and `pg_basebackup`
    archives.
  - `pgcrypto` is **not** recommended as the primary control because the
    database server would observe plaintext and key material, defeating the
    per-agent envelope trust boundary.
