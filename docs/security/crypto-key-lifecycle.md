---
layout: doc
---
<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->

# Zero-Touch Cryptographic Key Lifecycle Management (v1.0.0)

> **Open Source · Apache License 2.0 · v1.0.0 GA (schema `v109`, Rust `1.100.1` toolchain, MSRV `1.98`, PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `1.0.0`)**
> Licensed under the [Apache License, Version 2.0](https://github.com/alphaonedev/ai-memory-mcp/blob/main/LICENSE) ([`NOTICE`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/NOTICE)). Provided **"AS IS"** without warranty (Apache-2.0 §§7–8). Security and cryptographic controls operate only when properly deployed, configured, provisioned, monitored, and maintained by the operator; posture checks and benchmarks are self-assessed engineering measurements, not third-party accreditation or legal advice.

This guide is the operator reference for **data-at-rest** and **data-in-transit** cryptography in `ai-memory` v1.0.0 (schema `v109`). It covers initial zero-touch provisioning, key custody, recovery escrow, fail-closed refusal semantics, sealed-row backup/restore, the 3-leg TLS mandate, certificate pinning, federation signing keys, `TrustAnchor`, and zero-downtime long-term rotation.

> **Scope & Honesty Boundary (OSS vs Commercial):**
> `ai-memory` OSS stops at file-based Unix `0600`/`0700` key custody (`src/identity/keypair.rs`). Hardware-backed key storage (TPM 2.0, PKCS#11 HSM, Apple Secure Enclave, AWS/GCP/Azure KMS) is intentionally out of OSS scope and belongs to the commercial AgenticMem layer. Every command, file layout, env knob, and refusal described below is verified directly against `src/` at v1.0.0.

---

## Executive Overview: The Six Key Roles & Five Deployment Shapes

`ai-memory` derives its cryptographic floor from one primary setting in `config.toml` (`[deployment] shape = "<shape>"`, `src/config/shape.rs`). Absence of `[deployment]` defaults to `singleton`; an upgrade never silently promotes a node to a stricter shape.

| Deployment Shape | Security Posture | Listener & Peer TLS | At-Rest Policy | Typical Topology |
|---|---|---|---|---|
| `singleton` (default) | `standard` (default) | **FLOOR: required** (zero-config local CA allowed) | `off` (default; opt-in) | Single operator, local MCP stdio / loopback daemon, SQLite |
| `team` | `standard` (default) | **FLOOR: required** (enterprise PKI required) | `off` (default; opt-in) | Multi-agent host or LAN behind HTTP daemon, SQLite or PostgreSQL |
| `production` | **FLOOR: `asi-hard`** (32 pinned knobs) | **FLOOR: required** (enterprise PKI required) | **FLOOR: required** (pending escrow `#3717`) | Single-tenant hardened node, PostgreSQL 19.0 + AGE 1.7.0 + pgvector 0.8.7 |
| `federated` | **FLOOR: `asi-hard`** (32 pinned knobs) | **FLOOR: required** (enterprise PKI + mTLS) | **FLOOR: required** (pending escrow `#3717`) | Multi-node peer mesh, PostgreSQL 19.0 + AGE 1.7.0 + pgvector 0.8.7 |
| `hive` | **FLOOR: `asi-hard`** (32 pinned knobs) | **FLOOR: required** (enterprise PKI + mTLS) | **FLOOR: required** (pending escrow `#3717`) | Multi-node provisioned fleet (derives identical requirements to `federated` in v1.0.0) |

Every node's key directory holds up to **six typed key roles** observed and managed in deterministic plan order by `ai-memory keys status` and `ai-memory keys init` (`src/keys/roles.rs`):

| Plan Order | Role Label | Files Under `<key_dir>` | Custody & Mode | Purpose |
|---|---|---|---|---|
| 1 | `recovery-anchor` | `recovery.x25519.pub` | Public (`0644`) | Deployment recovery public key that wraps every per-agent at-rest key escrow (private half kept **off-node**, `0600`) |
| 2 | `identity` | `<agent_id>.priv`, `<agent_id>.pub` | Private (`0600`) / Public (`0644`) | Per-agent raw 32-byte Ed25519 signing keypair |
| 3 | `daemon-signer` | `daemon.priv`, `daemon.pub` | Private (`0600`) / Public (`0644`) | Daemon-wide Ed25519 signing key for outbound links, audit events, and federation envelopes |
| 4 | `at-rest-wrap` | `<agent_id>.x25519.priv`, `<agent_id>.x25519.escrow`, `<agent_id>.x25519.pub` | Private (`0600`) / Escrow (`0600`) / Public (`0644`) | Per-agent X25519 KEK for at-rest envelope encryption and its recovery escrow |
| 5 | `tls` | `tls/local-ca.{key,pem}`, `tls/server.{key,pem}`, optional `tls/operator-ca.pem` | Private (`0600`) / Public (`0644`) inside `tls/` (`0700`) | Daemon HTTPS listener certificate and CA bundle |
| 6 | `capability-owner` | `owner.priv`, `owner.caproot`, `owner.pub` | Private (`0600`) / Public (`0644`) | Root authority for signed capability tokens (`[capabilities].enabled`) |

> **Governance Operator Key (Separate Custody):** The Form-7 governance signing key (`operator.key` `0600` / `operator.key.pub` `0644`) is minted separately by `ai-memory rules keygen` into the parent config directory (`<config-dir>/ai-memory/operator.key`) and is deliberately separated from per-agent and daemon keys. See [Batman Mode Security & Operations](./batman-mode.md).

---

# Part A — Data-at-Rest Crypto & Long-Term Key Management

## A.1 Two Distinct At-Rest Encryption Layers

`ai-memory` separates **application-level envelope encryption** (default build) from **whole-database SQLCipher encryption** (opt-in compile feature). Understand which layer protects what before choosing your operational posture:

| Property | Application Envelope Encryption (Default Build) | Whole-Database SQLCipher (`--features sqlcipher`) |
|---|---|---|
| Activation | `[encryption].at_rest = true` in `config.toml` or `AI_MEMORY_ENCRYPT_AT_REST=1` | Binary built with `--features sqlcipher` **and** passphrase via `--db-passphrase-file <path>` (`0400` recommended; read once into process-private memory and never exported to `/proc/<pid>/environ`) or `AI_MEMORY_DB_PASSPHRASE` |
| Protected surface | `memories.content` (stored in `memories.encrypted_envelope`; `content` column cleared) | Entire SQLite database file (tables, metadata, indexes, FTS, embeddings) |
| Cryptographic primitive | Per-agent X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305 AEAD (`src/encryption/mod.rs`) | SQLCipher AES-256-CBC + HMAC-SHA512 page encryption |
| Per-record crypto-erase | **Yes** for `0x03`, `0x05`, and `0x06` envelopes (destroys wrapped DEK -> `0x04` marker) | No per-record key destruction (whole-DB key only) |
| PostgreSQL support | Yes (envelope BLOB stored in `encrypted_envelope` column) | **Not applicable** (SQLite-only; PG uses TLS `verify-full` + operator-vouched host volume encryption via `AI_MEMORY_PG_AT_REST_ATTESTED=1`) |
| In-product rekey | Not automatic for `0x02`/`0x03`; `0x05` supports epoch rotation | **None** (`PRAGMA rekey` is not wired in `src/`; requires offline `sqlcipher` CLI) |
| Fail-closed mismatch guard | Missing key returns typed `KeyAbsent` (`#3718`) | Passing a passphrase to a non-SQLCipher binary **refuses open** (`refuse_at_rest_requested_without_sqlcipher`) so plaintext is never written silently |

### Envelope Wire Versions & Crypto-Erasure Guarantees

Every encrypted row stores a self-describing versioned BLOB in `encrypted_envelope` (`src/encryption/mod.rs` and `src/encryption/scope.rs`). Unknown versions and truncated buffers fail closed.

| Leading Byte | Constant | Scheme | Crypto-Erasable? | Honest Semantics |
|---|---|---|---|---|
| `0x01` | *(historical MVP)* | Pre-H3 raw X25519 shared secret with empty AAD | **No** | Retired legacy format; `Envelope::from_bytes` refuses `0x01` fail-closed in v1.0.0. |
| `0x02` | `ENVELOPE_VERSION` | Legacy per-agent X25519 ECDH -> HKDF-SHA256 -> ChaCha20-Poly1305 (AAD = `0x02 \|\| ephemeral_pub`) | **No** | Seals content directly to the shared per-agent X25519 key; no per-record DEK to destroy. Delete falls back to row-delete + tombstone. |
| `0x03` | `RECORD_ENVELOPE_VERSION` | Per-record random 32-byte DEK wrapped via `0x02` under per-agent X25519 KEK; inner content sealed under DEK (`RECORD_INNER_AAD = [0x03]`) | **Yes** | Default for new per-node encrypted writes. Destroying the wrapped DEK (overwriting with `0x04`) renders ciphertext unrecoverable even to the KEK holder. |
| `0x04` | `ERASED_ENVELOPE_VERSION` | Single-byte `[0x04]` tombstone marker | *(Already erased)* | Written when a `0x03` or `0x05` row is crypto-erased. Subsequent reads fail closed with an explicit "crypto-erased" error (distinct from `NULL` plaintext). |
| `0x05` | `SCOPE_ENVELOPE_VERSION` | End-to-end namespace scope envelope (`#8278`): 128-bit random `ScopeKeyId`, 1-based `u32` `epoch`, per-record 16-byte `wrap_salt`, HKDF-SHA256 DEK-wrap key, ChaCha20-Poly1305 with row identity AAD (`memory_id`, `namespace`) | **Yes** | Shared across a namespace's reader nodes so ciphertext travels end-to-end without peer plaintext exposure. Moving a row to another namespace or memory ID fails AEAD authentication. |
| `0x06` | `ENVELOPE_V3_VERSION` | Post-quantum Envelope v3 (`#10521` Phase 2): per-record AES-256-GCM DEK wrapped under per-agent ML-KEM-1024 + HKDF-SHA-384 with `(version=3, suite_id, agent_id, memory_id)` AAD binding | **Yes** | Post-quantum at-rest envelope; destroying the wrapped DEK (overwriting with `0x04`) renders ciphertext unrecoverable even to the ML-KEM-1024 key holder. |

The authoritative erasable set in code is `CRYPTO_ERASABLE_ENVELOPE_VERSIONS = [0x03, 0x05, 0x06]` (checked by `envelope_is_crypto_erasable`). Every crypto-erase emits a content-free `substrate.crypto_erase` event on the append-only `signed_events` chain. See [Crypto-erase, mandatory tombstones, and erasure attestation](./crypto-erase.md) for the complete `ATTESTABLE` vs `ESTIMABLE` boundary.

> **Per-Node vs End-to-End Across Federation:** `0x02` and `0x03` are **per-node** at-rest schemes — federation catch-up decrypts `content` over mTLS and the receiving peer re-seals under its own local key. Only the `0x05` scope envelope provides end-to-end confidentiality across federated peers.

---

## A.2 Key Directory Custody (`0700` Off-`$HOME`) & On-Disk Hygiene

By default, `ai-memory` resolves the key directory to:
- **Linux:** `~/.config/ai-memory/keys/`
- **macOS:** `~/Library/Application Support/ai-memory/keys/`

For production hosts, **relocate the key directory off `$HOME`** to a dedicated service-owned directory (for example, `/var/lib/ai-memory/keys`) with mode `0700`. Pass `--key-dir /var/lib/ai-memory/keys` on CLI subcommands (`keys`, `tls`, `rules`, `identity`) or configure the process-level key-directory environment override documented in [`docs/CLI_REFERENCE.md`](../CLI_REFERENCE.md) inside the systemd/launchd service unit.

```bash
# Provision an off-$HOME service-owned key directory (Linux example)
sudo install -d -m 0700 -o ai-memory -g ai-memory /var/lib/ai-memory/keys
```

### Mandatory Filesystem Guards Enforced at Load & Save Time

1. **Whole-chain directory posture & ownership (`enforce_key_dir_secure` / `enforce_key_path_chain_secure`, `#3198`):** Both directory resolution and every key read/write check that the key directory and every intermediate directory up to a nested key path are **not** group- or world-writable (`mode & 0o022 == 0`) **and** are owned by the process effective UID or `root` (`uid == euid || uid == 0`). A default `umask 0002` creating `0775` causes an immediate fail-closed refusal at boot.
2. **File mode enforcement:**
   - Private keys (`.priv`, `.x25519.priv`, `operator.key`, `local-ca.key`, `server.key`) and escrows (`.x25519.escrow`) MUST have `mode & 0o077 == 0` (`0600`). Any group/other permission bit refuses load.
   - Public keys (`.pub`, `.x25519.pub`, `recovery.x25519.pub`) must not be group/world-writable (`mode & 0o022 == 0`, standard `0644`).
3. **TOCTOU single-open discipline (`#1790`):** Private keys and recovery keys are opened once, `fstat`-checked on the open file descriptor, and read from that exact handle.
4. **Private-first atomic write order (`#3146`):** Every keypair persists **private -> escrow -> public** via temp-file stage -> `fsync` -> atomic `rename` -> directory `fsync` (`NotDurableReport`, `#10214`). Because the public half is derivable from the private half, any mid-write crash leaves a recoverable state that `ai-memory keys init` repairs cleanly without ever minting a conflicting key.
5. **Derived public key verification:** On load, the X25519 public key is re-derived directly from the 32-byte secret so a stale or tampered `.x25519.pub` can never desynchronize the pair.

---

## A.3 Zero-Touch Provisioning, Recovery Escrow & Recovery (`#3717`)

Never mint keys manually one file at a time. Use `ai-memory keys init` — the single idempotent ceremony that inspects the declared `[deployment] shape`, verifies directory permissions, mints every required missing role, wraps the at-rest key into an escrow, and prints explicit `BACK UP` and `DISTRIBUTE` file lists.

### Step 1 — Inspect Current Posture (Read-Only)

```bash
ai-memory keys --key-dir /var/lib/ai-memory/keys status
```

`keys status` never reads private key bytes and never writes to disk. It prints each role's typed state (`absent`, `complete`, `partial:recoverable`, `partial:lost-private`, `partial:unreadable`, or `operator-supplied`) and the exact action `keys init` would take.

### Step 2 — Dry-Run & Provision with Off-Node Recovery Key

Preview the plan first (writes nothing):

```bash
ai-memory keys --key-dir /var/lib/ai-memory/keys init \
  --recovery-key-out /mnt/offline-vault/ai-memory-recovery.x25519.key \
  --dry-run
```

Then execute the ceremony:

```bash
ai-memory keys --key-dir /var/lib/ai-memory/keys init \
  --recovery-key-out /mnt/offline-vault/ai-memory-recovery.x25519.key
```

What `keys init` enforces automatically:
- Creates `/mnt/offline-vault/ai-memory-recovery.x25519.key` with **exclusive creation** (`O_CREAT | O_EXCL`, mode `0600`) and `fsync`s it **before** enrolling `<key_dir>/recovery.x25519.pub` (`0644`). It refuses if a recovery key is already enrolled or the output file already exists.
- The recovery **private** key is **never** written inside `<key_dir>`. Move that file off-node (encrypted hardware vault, offline backup, or secrets manager).
- Every per-agent at-rest key minted under this key directory is atomically wrapped into `<agent_id>.x25519.escrow` (`0600`) — a `0x02` AEAD envelope over `<agent_id> || 0x00 || <32-byte-secret>` encrypted to `recovery.x25519.pub`. Binding `agent_id` inside the AEAD plaintext prevents an escrow file from being replayed under another agent's name.
- If a private half survives but its `.pub` or `.escrow` is missing (`partial:recoverable`), `keys init` repairs the missing derivable files in place without rotating the key.
- If a private half is **missing** while public/escrow material exists (`partial:lost-private`), `keys init` **refuses before writing a single byte** so it can never overwrite or fork an existing identity.

### Step 3 — Enable At-Rest Encryption in `config.toml`

```toml
[encryption]
at_rest = true
```

*(Or export `AI_MEMORY_ENCRYPT_AT_REST=1` in the service environment. Under `production`, `federated`, or `hive` shapes, setting `[encryption].at_rest = false` refuses boot.)*

### Step 4 — Recover a Lost At-Rest Key from Escrow

If `<agent_id>.x25519.priv` is lost or accidentally deleted, **do not** delete the surviving `.x25519.pub` or `.x25519.escrow` and do not attempt to mint a new key. Mount or stage the off-node recovery key (`0600` file — never passed on argv) and run:

```bash
ai-memory keys --key-dir /var/lib/ai-memory/keys recover \
  --recovery-key /mnt/offline-vault/ai-memory-recovery.x25519.key \
  --agent <agent_id>
```

What `keys recover` guarantees (`src/encryption/escrow.rs::recover_private_from_escrow`):
1. Refuses if a live `<agent_id>.x25519.priv` already exists.
2. Unwraps `<agent_id>.x25519.escrow` using the `0600` recovery private file (single-open `fstat`).
3. Verifies the decrypted `agent_id` prefix matches `--agent`.
4. If `<agent_id>.x25519.pub` is still on disk, verifies it matches the unwrapped secret — refusing if the escrow belongs to a different key generation.
5. Writes `<agent_id>.x25519.priv` (`0600`) first, re-derives `<agent_id>.x25519.pub` (`0644`) if absent, and evicts the in-memory cache. All sealed rows in the database remain untouched and decrypt immediately.
6. Unmount and remove the recovery private file from the host immediately after recovery completes.

### Step 5 — Routine Orphan Hygiene

Always preview first (never deletes without `--yes`):

```bash
ai-memory keys --key-dir /var/lib/ai-memory/keys prune --dry-run
```

Then delete only confirmed orphan regular files (symlinks are skipped; `recovery`, `daemon`, `owner`, witness, and registered agent keys are protected):

```bash
ai-memory keys --key-dir /var/lib/ai-memory/keys prune --yes
```

---

## A.4 Fail-Closed Absent-Key & Anti-Forking Behavior (`#3718`)

Prior to `#3718`, an absent key on read could silently mint a fresh key, masking key loss as a decrypt failure and forking the corpus across two generations. In v1.0.0, read and seal paths are strictly split and fail closed:

| Event | Trigger | Typed Error & Class | Caller vs Operator Output | Required Action |
|---|---|---|---|---|
| **Read with missing key** | `open_content` -> `load_keypair` finds no `.x25519.priv` | `KeyAbsent` (`key_absent`) | Caller sees class + `agent_id` only (no host paths). Operator log (`security.encryption.keys`) prints exact expected `.x25519.priv` path. **Nothing is minted.** | Restore `.x25519.priv` from backup or run `ai-memory keys recover`. |
| **Seal over archived generation** | `get_or_create_keypair` finds no live `.x25519.priv`, but finds `<agent>.x25519.{priv,pub}.<suffix>` | `KeyGenerationGap` (`key_generation_gap`) | Refuses to mint generation N+1; operator log lists all archived files. | Restore the live key from backup or escrow before writing. |
| **Seal when sealed rows already exist** | `seal_would_mint` detects `encrypted_envelope IS NOT NULL` rows for `agent_id` with no live key | `SealRefusedSealedRowsExist` (`seal_refused_sealed_rows_exist`) | Caller sees sealed row count; operator log names expected `.x25519.priv` path. | Restore the live key from backup or escrow; minting would strand existing rows. |
| **SQLCipher passphrase on non-SQLCipher binary** | `--db-passphrase-file` or `AI_MEMORY_DB_PASSPHRASE` set without `--features sqlcipher` | `refuse_at_rest_requested_without_sqlcipher` | Refuses DB open immediately. | Deploy a `--features sqlcipher` binary or unset the SQLCipher passphrase if using envelope encryption instead. |

---

## A.5 Sealed-Row Backup, Export & Restore Semantics

### Export Refuses Sealed Rows (`SEALED_EXPORT_REFUSED`, `#10028` / `#10032` / `#10033`)

Neither the convenience export format nor Portability v2 `ExportEnvelope` carries `encrypted_envelope` bytes. To guarantee that **no sealed row is ever silently decrypted into a plaintext export artifact**, every export surface (`ai-memory export` and `GET /api/v1/export`) inspects `encrypted_envelope IS NOT NULL` **before** decrypting any row in `memories` or `archived_memories` (`src/export_sealed.rs`).

- If even a single sealed row is present in scope, the export **fails closed** with `SEALED_EXPORT_REFUSED` (HTTP `409 Conflict` on the admin API), writes zero bytes (or aborts the walk), and names only the table, sealed row count, and first row ID — never content.
- **There is no override flag.** Move or archive encrypted stores with **backup and restore**, never plaintext export.
- **Read-path independence & import re-sealing:** On reads, `open_content` / `open_content_bound` triggers on `encrypted_envelope IS NOT NULL` (not on whether encryption is currently turned ON), so rows sealed earlier remain readable if `[encryption].at_rest` is later toggled off. Conversely, when importing an unsealed Portability-v2 archive onto a node with at-rest encryption enabled, `ai-memory import` re-seals live and archived rows via `seal_content_guarded` (`src/portability/import.rs`); passing `--quarantine-unverified` (or HTTP `quarantine_unverified: true`) holds any imported row lacking verified `agent_attested` provenance in `LifecycleState::Quarantined` (preserving `Tombstoned`). Crypto-erased `[0x04]` tombstones remain erased and unrecoverable.
- **Portability v1 fidelity boundary (`src/portability/`):** Even at fidelity level **L3** (which adds `governance_rules` and operator/witness/recorder/judge/stopper **public** trust anchors), **private keys are never exported**.

### Signed Backup & Verified Restore (SQLite)

`ai-memory backup` captures a hot, consistent, defragmented snapshot via SQLite `VACUUM INTO` (`src/cli/backup.rs`) without decrypting sealed envelopes, writes a `manifest_version = 2` JSON manifest containing the SHA-256 hash, byte size, backend, `schema_version`, and an **Ed25519 operator signature**, and rotates `--keep` backups **only after** `fsync` confirms durability (`#3605`) and **only across manifests whose signatures verify** (`#3604`).

Create a hot SQLite backup with a signed v2 manifest (default `--keep 48`):

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db backup \
  --to /var/backups/ai-memory \
  --keep 48
```

Restore the newest operator-signed verified backup:

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db restore \
  --from /var/backups/ai-memory \
  --latest --yes
```

Or restore a specific snapshot by plain filename (never a path traversal):

```bash
ai-memory --db /var/lib/ai-memory/ai-memory.db restore \
  --from /var/backups/ai-memory \
  --snapshot ai-memory-2026-12-01T00-00-00Z.db --yes
```

> **Hardened Restore Rules (`asi-hard`):** `--skip-verify` and `--allow-unsigned-manifest` are **refused** under `AI_MEMORY_SECURITY_PROFILE=asi-hard` (`#3199`). A manifest carrying a present-but-invalid signature is always refused on every posture.

### Backup & Restore on PostgreSQL (`--features sal-postgres`)

Pass the store URL via the `0600` file channel `AI_MEMORY_STORE_URL_FILE` (never `--store-url` with credentials on argv):

```bash
export AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store-url
ai-memory backup --to /var/backups/ai-memory-pg --keep 48
```

`ai-memory backup` refuses to snapshot an unrelated local SQLite file when a PostgreSQL store URL is configured (`#2444`), and `ai-memory restore` refuses cross-backend or newer-`schema_version` restores.

### Co-Backup Rule for Key Material

A database backup containing `0x02`/`0x03`/`0x05` sealed rows is **cryptographically useless** without its matching key material. Run `ai-memory keys --key-dir <dir> status --json` and back up every path in the `back_up` array into an **encrypted, access-controlled backup store separate from the DB snapshot**:
- `<agent_id>.x25519.priv` and `<agent_id>.x25519.escrow`
- `<agent_id>.priv`, `daemon.priv`, `owner.priv`
- `<config-dir>/ai-memory/operator.key`
- Keep the off-node `recovery.x25519.key` in an independent offline vault (separate failure domain from both the host and the key-dir backup).

---

## A.6 At-Rest Rotation & Retirement

| Key Material | Rotation Mechanism | Honest Operational Notes |
|---|---|---|
| **Per-agent X25519 KEK** (`0x02`/`0x03`) | Keep old `.x25519.priv` backed up until all rows sealed under it are re-sealed or retired. | `ai-memory` does not ship an automatic online KEK re-wrap daemon for `0x02`/`0x03` rows. Never delete or overwrite a live `.x25519.priv` while sealed rows exist (`#3718` will refuse minting a replacement). |
| **Namespace Scope Key** (`0x05`) | Increment `epoch` (1-based `u32`) with a new `ScopeKeyRef { key_id, epoch }`. | Historical rows remain readable while prior epoch keys are retained in the scope key store; new writes seal under the latest epoch. |
| **SQLCipher Passphrase** | Offline `sqlcipher` CLI rekey (`PRAGMA rekey`) or `sqlcipher_export` into a freshly keyed file. | Stop the daemon, take a verified backup first, rekey offline via the `sqlcipher` binary, update the `0600` `--db-passphrase-file`, and restart. |
| **Deployment Recovery Key** (`recovery.x25519.pub`) | Explicit operator rotation ceremony. | `enroll_recovery_pubkey` refuses overwriting an existing different `recovery.x25519.pub` because existing `.x25519.escrow` files were wrapped under it. After rotating, re-run `keys init` (with live `.x25519.priv` present) to re-wrap escrows under the new recovery key. |
| **Record / Tenant Retirement** | `forget` / hard-delete `gc` / `size_gc` on `0x03` and `0x05` rows. | Overwrites `encrypted_envelope` with `[0x04]`, writes mandatory tombstone, and appends signed `substrate.crypto_erase` event. Shred retired key backups only after regulatory retention windows close. |

---

# Part B — Data-in-Transit Crypto & Long-Term Key Management

## B.1 The 3-Leg Transit Encryption Floor (`#3705`)

In `ai-memory` v1.0.0, **"only encrypted data in transit"** is a **hard floor, not a configuration knob** (`src/transit_encryption.rs`). There is **no loopback exemption**: `127.0.0.1`, `::1`, and `localhost` are shared by every local process on a multi-agent host and carry TLS identically to remote interfaces across all **three transit legs**:

- **Leg 1 — Inbound Daemon Listener TLS / mTLS:** `ai-memory serve` (API, MCP-over-HTTP, `/metrics`) via `rustls` (TLS 1.3 preferred, TLS 1.2 floor).
- **Leg 2 — Outbound Federation, Webhook & MCP Forwarder TLS:** `https://` only across quorum peers, sync-daemon, webhooks, and `mcp_federation_forward_url`.
- **Leg 3 — PostgreSQL Store DSN TLS:** TCP + `sslmode=verify-full` + `sslrootcert` + ECDSA P-256 `SCRAM-SHA-256-PLUS` channel binding.

| Transit Surface | Enforcement Gate | Minimum Floor |
|---|---|---|
| Daemon HTTP listener (API, MCP-over-HTTP, `/metrics`) | `daemon_runtime` `tls_bind_guard` | HTTPS only; TLS 1.3 preferred, TLS 1.2 floor (`SUPPORTED_PROTOCOL_VERSIONS`). TLS 1.0/1.1 disabled. |
| Outbound federation peers (quorum, sync-daemon) | `tls::validate_peer_url_scheme` | `https://` only (`http://`, `ws://`, schemeless URLs refused at boot). |
| Webhook targets | `subscriptions::validate_url` | `https://` only (loopback included). |
| PostgreSQL store DSN | `store::postgres::dsn::floor_verdict` | TCP + `sslmode=verify-full` (verified after driver option parsing, `#4434`). |
| MCP -> daemon forward URL (`mcp_federation_forward_url`) | `transit_encryption::enforce_config_urls` | `https://` only (WHATWG URL parsed, `#3863`). |

### Removed Downgrade Paths (Refuse Boot if Armed)

Setting any legacy plaintext bypass causes an immediate fail-closed boot refusal:
- `AI_MEMORY_REQUIRE_TLS` set to any falsy token (`0`, `false`, `no`, `off`) or unrecognized token -> **refuses boot**.
- `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` set truthy -> **refuses boot**.
- `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` set truthy -> **refuses boot**.

Check every transit surface before upgrading or rolling out with `ai-memory doctor` (section `Transit encryption (#3705)`).

---

## B.2 Daemon HTTPS/TLS: Zero-Touch Singleton vs Enterprise PKI (`#3709`)

The `ai-memory tls` verb family (`init`, `import`, `status` in `src/cli/tls.rs`) operates on `<key_dir>/tls/` (`0700`) using the exact same `tls_bootstrap::listener_verdict` predicate that `ai-memory serve` executes at boot.

### Singleton Shape (`[deployment] shape = "singleton"`) — Zero-Config Local CA

On first boot (or via `ai-memory tls init`), a `singleton` node automatically mints an **ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`)** local CA and leaf certificate under `<key_dir>/tls/`:

| File | Mode | Lifetime | Notes |
|---|---|---|---|
| `tls/local-ca.key` / `tls/local-ca.pem` | `0600` / `0644` | `3650` days (`CA_LIFETIME_DAYS`) | Local CA (`CN=ai-memory local CA`). Trusted automatically by local `doctor --remote` and MCP forwarder; **never** trusted for remote federation peers. |
| `tls/server.key` / `tls/server.pem` | `0600` / `0644` | `90` days (`LEAF_LIFETIME_DAYS`) | Server leaf covering `localhost`, `127.0.0.1`, `::1`, machine hostname, and `--host` bind address. |

- **Automatic Zero-Touch Renewal:** Whenever boot or the daemon's 24-hour background tick (`RENEWAL_CHECK_INTERVAL_SECS = 86400`) observes `days_remaining <= 30` (`RENEWAL_WINDOW_DAYS = 30`) or missing SAN coverage for the bind host, the daemon re-issues `server.pem` from `local-ca` and **hot-reloads the live rustls listener** with zero downtime. Expiry is always parsed directly from the X.509 certificate, never a sidecar file.

Optional explicit bootstrap on a singleton node (idempotent):

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys init --host 127.0.0.1
```

Inspect certificate expiry, SANs, issuer, and next-boot verdict:

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys status
```

### Fleet Shapes (`team`, `production`, `federated`, `hive`) — Enterprise PKI Required

On any non-`singleton` shape, `ai-memory tls init` and boot-time local CA generation are **refused** so the product never mints an unmanaged CA into an enterprise estate. Install your PKI-issued certificate once with `ai-memory tls import`:

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys import \
  --cert /etc/pki/ai-memory/fullchain.pem \
  --key /etc/pki/ai-memory/server.key \
  --ca /etc/pki/ai-memory/enterprise-ca.pem \
  --host node-a.example.internal
```

Verify the next-boot verdict (must report `boot_would_refuse: false`):

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys status --json
```

`ai-memory tls import` verifies PEM parsing, leaf-to-key match, expiry, SAN match against `--host`, and CA issuer signature **before writing any file**. Passing `--ca` installs `<key_dir>/tls/operator-ca.pem` (`0644`) so bundled clients (`doctor --remote`, MCP forwarder) trust your enterprise issuer.

Alternatively, pass `--tls-cert <fullchain.pem> --tls-key <key.pem>` directly to `ai-memory serve`.

> **Imported Certificate Renewal Scope (v1.0.0):** `tls acme` and `tls renew` are not shipped in v1.0.0. Renew enterprise certificates through your external PKI/ACME agent (certbot, step-ca, Vault PKI), run `ai-memory tls import`, and perform a rolling daemon restart. (Note: `SIGHUP` on the HTTP daemon hot-reloads `[llm]` configuration `#2166`, not imported TLS files.)

---

## B.3 mTLS Client/Server Certificates, Allowlists & Identity Binding

For peer-to-peer federation and hardened HTTP API access, `ai-memory` supports mutual TLS with **SHA-256 certificate fingerprint pinning** on both directions (`src/tls.rs`) plus **cryptographic cert-to-identity binding** (`src/mtls_agent_binding.rs`, `#2045`, `#8357`).

### Inbound mTLS Client Allowlist (`mtls-allow.txt`)

Enable mTLS on the daemon with `--mtls-allowlist /etc/ai-memory/mtls-allow.txt`. Any client certificate whose SHA-256 DER fingerprint is not in the file — even if signed by a public or internal CA — is rejected during the TLS handshake. An empty allowlist refuses boot fail-closed.

Compute a certificate's SHA-256 fingerprint:

```bash
openssl x509 -in /etc/pki/ai-memory/client-peer-b.pem -noout -fingerprint -sha256
```

`mtls-allow.txt` grammar (tolerates blank lines, `#` full-line and inline comments, optional `sha256:` prefix, optional `:` separators; rejects embedded whitespace):

```text
# Inbound mTLS client certificate SHA-256 allowlist
sha256:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99  # peer-b current (expires 2027-06-01)
```

### Outbound Peer Server-Cert Pinning (`peer-pins.txt`)

Pin every remote federation peer's **server** certificate by SNI host via `AI_MEMORY_FED_PEER_FINGERPRINTS=/etc/ai-memory/peer-pins.txt` (file size capped fail-closed at `64 KiB`, `#9954`):

```text
# Outbound peer server-certificate pins: <sni-host> <sha256-hex>
peer-b.example.internal sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff
```

- When `AI_MEMORY_FED_PEER_FINGERPRINTS` is set, **unpinned hosts fail closed**. Multiple lines for the same `<host>` are accepted, enabling zero-downtime dual-pin rotation.
- When unset, outbound federation defaults to CA validation (`SyncTlsMode::CaValidated`, `#1794`; supply custom CA via `--quorum-ca-cert`).
- `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY` defaults **ON** (`1`, `#2448`) and is pinned ON under `asi-hard`, so `--insecure-skip-server-verify` is refused.

### Binding mTLS Certificates to Peer & Agent Identities

Allowlisting alone proves only that a caller holds *some* authorized certificate. To prevent one authorized peer or client from impersonating another via `X-Peer-Id` or `X-Agent-Id`, bind each certificate's SHA-256 fingerprint to exactly one identity (`<sha256-hex> <id>`):

1. **Peer binding (`#2045`, `#3201`):**
   - `AI_MEMORY_FED_CERT_PEER_BINDING_MAP=/etc/ai-memory/cert-peer-map.txt`
   - `AI_MEMORY_FED_CERT_PEER_BINDING=enforce` (pinned `enforce` under `asi-hard`; cross-checks presented mTLS cert against `X-Peer-Id`).
2. **Agent binding (`#8357`):**
   - `AI_MEMORY_MTLS_AGENT_BINDING_MAP=/etc/ai-memory/cert-agent-map.txt`
   - `AI_MEMORY_MTLS_AGENT_BINDING=enforce` (defaults to `enforce` whenever a map is configured; refuses a mismatched `X-Agent-Id` or mismatched per-agent API key with HTTP `403 agent_id_certificate_mismatch` and writes a `mtls_agent_binding` forensic audit row; validate offline before restart with `ai-memory serve --check`).
   - Certificate Subject/SAN fields are never trusted as identity anchors; only the SHA-256 certificate fingerprint is authoritative.

---

## B.4 PostgreSQL TLS (`verify-full`), CA Pinning & SCRAM-SHA-256-PLUS P-256

For PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7 deployments (`--features sal-postgres`), the transit floor enforces strict TLS verification at connect time (`src/transit_encryption.rs`, `src/store/postgres/dsn.rs`, `src/enterprise_federation_posture/pg_data_tier.rs`):

1. **TCP + `sslmode=verify-full` mandatory:** The store DSN must use TCP (`host` in authority or query, never a Unix-domain socket `#3866`) and the driver-resolved `sslmode` must equal `verify-full` (verified after sqlx parses all query keys, aliases, case, and `PGSSLMODE`, `#4434`).
2. **Explicit CA pinning (`sslrootcert`):** Include `sslrootcert=/etc/ai-memory/pg-ca.crt` in the DSN so `ai-memory doctor --posture enterprise-federation` confirms CA pinning rather than system-CA fallback.
3. **File-channel DSN custody (`#1927`):** NEVER pass a PostgreSQL DSN containing credentials on `--store-url` argv (world-readable via `/proc/<pid>/cmdline`). Store the DSN in an owner-only file (`0400` or `0600`, no group/other bits) and point `AI_MEMORY_STORE_URL_FILE` at it (`AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS` is refused under `asi-hard`, `#3813`):

```bash
sudo install -m 0400 -o ai-memory -g ai-memory /dev/null /etc/ai-memory/store-url
```

Write the DSN into `/etc/ai-memory/store-url` as a single line without echoing credentials to shell history:
`postgres://ai_memory:<url-encoded-password>@db.example.internal:5432/ai_memory?sslmode=verify-full&sslrootcert=/etc/ai-memory/pg-ca.crt`

4. **ECDSA P-256 (`prime256v1`) Server Certificates for SCRAM-SHA-256-PLUS Channel Binding:**
   PostgreSQL `scram-sha-256` with TLS channel binding (`SCRAM-SHA-256-PLUS` / `tls-server-end-point`, RFC 5929) derives the channel-binding hash from the server certificate's signature hash algorithm. Provision your PostgreSQL CA and server leaf certificates with **ECDSA P-256 (`prime256v1`) + SHA-256** (matching `deploy/docker-1461/provision/40_tls.sh` and `deploy/hive-1461/provision/20_pg_age.sh`), **not** Ed25519:

```bash
# Generate ECDSA P-256 CA and PostgreSQL server keypair (example for internal PKI)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out pg-ca.key
chmod 0600 pg-ca.key
openssl req -x509 -new -key pg-ca.key -sha256 -days 3650 \
  -subj "/CN=ai-memory-pg-ca" -out pg-ca.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out pg-server.key
chmod 0600 pg-server.key
openssl req -new -key pg-server.key -subj "/CN=db.example.internal" -out pg-server.csr
# Sign with SAN = DNS:db.example.internal (required by sslmode=verify-full)
```

---

## B.5 Federation Ed25519 Identity Keys, Subkey Certs & Trust Bundles

Independent of TLS transport, `ai-memory` signs federation requests, memories, links, coordination transitions, checkpoints, and audit rows with **raw 32-byte Ed25519 keys** (`src/identity/keypair.rs`, `src/federation/signing.rs`, `src/federation/identity/`).

### Key Management CLI Surface

Generate a per-agent Ed25519 signing keypair (refuses overwrite without `--force`):

```bash
ai-memory identity --key-dir /var/lib/ai-memory/keys generate --agent-id node-a
```

Export URL-safe base64 public key for peer enrollment:

```bash
ai-memory identity --key-dir /var/lib/ai-memory/keys export-pub --agent-id node-a
```

Enroll a peer's public-only verifying key (raw 32-byte file):

```bash
ai-memory identity --key-dir /var/lib/ai-memory/keys import \
  --agent-id node-b --pub /path/to/node-b.pub
```

Rotate an Ed25519 identity with cryptographic lineage succession (`K_old` signs `K_new`):

```bash
ai-memory identity --key-dir /var/lib/ai-memory/keys succeed --agent-id node-a
```

### O(1) Trust Bundles & Short-Lived Subkey Credentials (`src/federation/identity/`)

Instead of O(N²) per-peer `.pub` distribution across large meshes, configure a **Trust Bundle** so receivers enroll only root/issuer Ed25519 public keys and verify short-lived CBOR-signed peer credentials automatically:

| Environment Variable | Role |
|---|---|
| `AI_MEMORY_FED_TRUST_BUNDLE_DIR` | Directory of trusted issuer `<issuer_id>.pub` files (raw 32-byte Ed25519). When unset, receivers fall back to per-peer `.pub` enrollment. |
| `AI_MEMORY_FED_TRUST_DOMAIN` | Enforces single-fleet isolation; credentials carrying another `trust_domain` are refused (`WrongTrustDomain`). |
| `AI_MEMORY_FED_CRED_PATH` | Path to this node's signed short-lived `FederationCredential` file presented on outbound requests in `X-Memory-Cred: v1=<base64>` (8 KiB pre-auth cap). |

- **Hierarchical Chains (`src/federation/identity/chain.rs`):** Intermediate CA credentials travel inline in `X-Memory-Cred-Chain` (default max depth `2`: root -> intermediate -> leaf). `CertChain::verify` enforces signature validity, validity windows, strict name binding (`issuer_id == parent.subject_agent_id`), and `trust_domain` consistency at every hop.
- **Instance Subkey Certificates (`src/identity/subkey_cert.rs`, `#1942`):** Short-lived per-instance Ed25519 subkeys are bound to an enrolled principal root via a domain-tagged 6-element CBOR array (`"ai-memory/subkey-cert/v1"`: `[domain, principal, instance_key_id (32B raw Ed25519 pubkey), model_version_ref, not_before, not_after]`). `verify_write_under_certified_subkey` enforces strict two-link verification (`verify_strict`): (1) verify `SubkeyCert` under the enrolled `principal_root` key first and check `[not_before, not_after]` via `check_validity`, (2) confirm `write_instance_key_id == cert.instance_key_id`, and (3) verify the write signature under the certified subkey. Uncertified self-declared subkeys fail closed (`CertInvalid`).
- **Zero-Restart Credential Renewal (`src/federation/identity/renewal.rs`):** A central issuer (never the node itself) writes fresh short-lived credentials atomically to `AI_MEMORY_FED_CRED_PATH`. The daemon's renewal worker polls every `60s` (`DEFAULT_RENEWAL_INTERVAL_SECS`), atomically hot-swaps updated credentials into `OutboundCredentialHolder`, keeps the currently valid credential if a transient read/parse error occurs, and logs an alert within `15m` (`DEFAULT_RENEWAL_LEAD_SECS = 900`) of expiry.

### Mandatory Federation Signing Gates (`asi-hard` Pinned ON)

Under `AI_MEMORY_SECURITY_PROFILE=asi-hard` (derived automatically by `production`, `federated`, and `hive` shapes), all eight federation signing and scope gates are pinned ON (`src/security_profile.rs`):
- **Outer transport gates:** `AI_MEMORY_FED_REQUIRE_SIG=1`, `AI_MEMORY_FED_REQUIRE_NONCE=1`, `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT=1`, `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=1` (with `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` pinned unset).
- **Inner object gates:** `AI_MEMORY_FED_REQUIRE_WRITE_SIG=1`, `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG=1`, `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG=1`, `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG=1`.
- **Custody, TrustAnchor & Three-Key Role Separation (`asi-hard`):**
  - **Three-key role separation (`AI_MEMORY_REQUIRE_ROLE_SEPARATION=1`, `src/governance/audit.rs`):** Separates signing authority across distinct Ed25519 keys: `governance-recorder` (audit `signed_events` chain + link attestations), `governance-judge` (checkpoint/governance resolution + `pending_actions` decision signatures, schema `v109` / `#8542`), and `governance-stopper` (signed `ai-memory stop` record-stop freeze actuator, `crates/ai-memory-sal/src/record_stop.rs`).
  - **Signed cross-node containment & operator decontamination (`src/federation/rewind_intent.rs`, `src/storage/decontaminate.rs`, `src/store/postgres/swarm_rewind.rs`):** Cross-node cascade-rewind directives (`SignedRewindIntent`) and fleet-wide record-stop / read-freeze directives (`SignedFleetRecordStop`, via `ai-memory stop --freeze-reads --fleet` and `POST /api/v1/admin/record-stop`) are Ed25519-signed over canonical bytes, verified against enrolled trusted peer/operator keys, and deduplicated idempotently by UUID v4 intent/stop ID. Atomic subtree decontamination (`ai-memory quarantine release <id> --subtree --operator-key <path>` / `POST /api/v1/admin/quarantine/{id}/release-subtree`) supports explicit `OperatorDecontaminateKey` signing, and quarantine release binds row content via constant-time hash comparison (`subtle::ConstantTimeEq`) so tampered payloads cannot slip past an operator release.
  - **Audit-head witness:** `AI_MEMORY_WITNESS_KEY_DIR`/`audit-witness` + `AI_MEMORY_WITNESS_PUBKEY` + `AI_MEMORY_REQUIRE_WITNESS=1` (`WATERMARK_INTERVAL = 64`).
  - **Out-of-DB `TrustAnchor` (`src/storage/row_attest/anchor.rs`, `#10111`):** Verifies per-row write seals (`row_attestations`, schema `v104` / `#10040`), accepting retired keys within their signed `created_at <= valid_to` bounds and reporting missing keys as typed `StoredSealCheck::Unanchored` rather than `Tampered`.
  - **M-of-N guardian recovery (`ai-memory identity recover`, `#10112`):** Requires the replacement key `K_new.priv` to sign the recovery arm and atomically archives the retired `K_old` public key as `<agent>.pub.<unix_secs>`.

### Ed25519 Identity Rotation & Audit-Chain Impact (`#1679`)

When rotating an Ed25519 key via `ai-memory identity succeed --agent-id <id>` (preferred, commits signed lineage in DB) or `ai-memory identity generate --agent-id <id> --force`:
1. The prior public key is archived to `<id>.pub.<unix_secs>` (`0644`) so historical signatures remain verifiable out-of-band.
2. The old private key is **destroyed** by the overwrite (forward security — retired signing keys never sign again).
3. **Audit-chain impact:** The `signed_events` cross-row SHA-256 hash chain is key-independent and remains intact across rotation. Per-row Ed25519 signatures made under the prior key verify against the archived `<id>.pub.<unix_secs>` anchor.

---

## B.6 Zero-Downtime Dual-Allowlist Certificate Rotation Runbook

Use this six-step procedure to rotate any federation peer's server and/or mTLS client certificate **with zero dropped requests and zero mesh partition**.

### Phase 1 — Mint & Fingerprint the New Certificate Pair (No Service Impact)

Issue a new ECDSA P-256 certificate/key pair (`new-server.pem` + `new-server.key`, and `new-client.pem` + `new-client.key` if distinct) covering the exact SANs (`--host`). Compute SHA-256 fingerprints:

```bash
NEW_SERVER_FP=$(openssl x509 -in /etc/pki/ai-memory/new-server.pem -noout -fingerprint -sha256 | cut -d= -f2)
NEW_CLIENT_FP=$(openssl x509 -in /etc/pki/ai-memory/new-client.pem -noout -fingerprint -sha256 | cut -d= -f2)
echo "new server: sha256:$NEW_SERVER_FP"
echo "new client: sha256:$NEW_CLIENT_FP"
```

### Phase 2 — Dual-Allowlist Stage Across All Peers

Add the **NEW** fingerprints **alongside** the **OLD** fingerprints on every peer that talks to the rotating node:
1. Append `sha256:<NEW_CLIENT_FP>` to `/etc/ai-memory/mtls-allow.txt` (keep the old fingerprint line intact).
2. Append `<NEW_CLIENT_FP> <peer_id>` to `AI_MEMORY_FED_CERT_PEER_BINDING_MAP` and `<NEW_CLIENT_FP> <agent_id>` to `AI_MEMORY_MTLS_AGENT_BINDING_MAP` (if enabled).
3. For outbound server-cert pinning, add the new host pin to `AI_MEMORY_FED_PEER_FINGERPRINTS` (`peer-pins.txt`) during the cutover window (or cut over peer-by-peer while both server certs share the same trusted CA when using `SyncTlsMode::CaValidated`).
4. Perform a rolling restart of peers one at a time so every peer loads the dual-allowlist before the target node cuts over.

### Phase 3 — Cut Over the Target Node

Install the new server pair atomically and verify before restarting:

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys import \
  --cert /etc/pki/ai-memory/new-server.pem \
  --key /etc/pki/ai-memory/new-server.key \
  --ca /etc/pki/ai-memory/enterprise-ca.pem \
  --host node-a.example.internal
```

Confirm valid chain, SAN coverage, and `boot_would_refuse: false`:

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys status
```

Update `--client-cert` / `--client-key` in the target node's service unit if it presents a separate client certificate, then gracefully restart the target node (`systemctl restart ai-memory`).

### Phase 4 — Verify Full Mesh Health

Confirm 25/25 enterprise-federation posture checks pass:

```bash
ai-memory doctor --posture enterprise-federation
```

Confirm TLS listener state and audit trail integrity:

```bash
ai-memory tls --key-dir /var/lib/ai-memory/keys status
ai-memory verify-audit-trail
```

Confirm live federation push/pull succeeds in both directions with zero TLS handshake or `403` binding errors.

### Phase 5 — Retire Old Fingerprints & Shred Retired Keys

1. Remove the **OLD** fingerprint entries from `mtls-allow.txt`, `peer-pins.txt`, `cert-peer-map.txt`, and `cert-agent-map.txt` on every peer.
2. Rolling-restart peers so the retired certificate is no longer accepted anywhere in the mesh.
3. Securely delete the retired `old-server.key` / `old-client.key` from the rotated node (keep only public audit records if required by compliance).

---

## Long-Term Operational Cadence

| Cadence | Check / Action | Command / Mechanism |
|---|---|---|
| **Every 60 seconds** (automated) | Outbound federation short-lived credential refresh | Built-in `renewal.rs` worker watching `AI_MEMORY_FED_CRED_PATH` (alerts at `<15m` remaining) |
| **Every 24 hours** (automated) | Singleton local TLS leaf renewal check (`<=30d` window) + live rustls hot-reload | Built-in `tls_bootstrap::renewal_tick` |
| **Daily** (cron/timer) | Signed backup + audit trail verification + cert expiry check | `ai-memory backup --to <dir> --keep 48`, `ai-memory verify-audit-trail`, `ai-memory tls status --json` |
| **Weekly** | Full posture & key hygiene check | `ai-memory keys status --json`, `ai-memory doctor --posture enterprise-federation` |
| **30 days before expiry** | Rotate enterprise PKI / mTLS / PostgreSQL P-256 certs | Dual-allowlist zero-downtime runbook (Section B.6) |
| **Quarterly / on personnel change** | Rotate Ed25519 identities (`identity succeed`) & test escrow recovery on a staging restore | `ai-memory identity succeed`, staging `ai-memory keys recover` drill |

---

## Related Documentation

- [What's New in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html)
- [Complete v1.0.0 GA Surface Reference](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/REFERENCE-V1.0.0-SURFACE.md)
- [Crypto-erase, mandatory tombstones, and erasure attestation](./crypto-erase.md)
- [Batman Mode Security Architecture & Operations](./batman-mode.md)
- [Enterprise Audit Trail](./audit-trail.md) and [Audit Schema v1](./audit-schema.md)
- [Security Overview](../SECURITY.md)
- [CLI Reference](../CLI_REFERENCE.md)
- [Enterprise Deployment Guide](../enterprise-deployment.md)

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
