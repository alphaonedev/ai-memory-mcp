<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# Enterprise Federation Full-Security Deployment Guide (PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0)

> **Open Source · Apache License 2.0 · v1.0.2 (Patch 2)** — Licensed under [Apache-2.0](../../LICENSE) ([NOTICE](../../NOTICE) · [SECURITY.md](../../SECURITY.md)). Security controls and posture assessments are self-assessed engineering baselines that operate only when properly provisioned, monitored, and maintained by the operator. See [What's New in v1.0.2 (Patch 2) & v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html).

This is the complete, source-verified operator runbook for standing up a certified **Enterprise Federation** `ai-memory` **v1.0.2 (Patch 2)** deployment (zero-migration drop-in over `v1.0.0` GA, schema `v109`, `51` PostgreSQL tables + Apache AGE `1.7.0` + pgvector `1.0.0`, **`106` full-profile MCP tools**, **`84` of `97` unique HTTP paths / `97` of `111` route registrations PG-supported**, including `POST /api/v1/memories/detect-contradiction`, `POST /api/v1/memories/{id}/corroborate`, `GET /api/v1/cost`, `GET`/`POST /api/v1/admin/record-stop`, and `POST /api/v1/admin/quarantine/{id}/release-subtree` with canonical sanitized `503 RECORD_STOPPED` PG quarantine parity per `#10675`) and achieving **25/25 `PASS`** on `ai-memory doctor --posture enterprise-federation`.

> **§7 Enterprise-Federation Live Re-Certification (`#10698`):** **`STATUS=LIVE as of 2026-12-08`**, bound to post-Boid commit `246fec10efa98ecbf7564f24898e310aedb015bc` ([`docs/compliance/evidence/cert-246fec10e/`](../compliance/evidence/cert-246fec10e/), `MANIFEST.sha256` `12/12` verified): `25/25` posture `PASS` (4 release-build legs exiting `2/2/1/0`), `196/196` acceptance battery + `65/65` `sal-postgres` coverage `PASS`, `15/15` removal proofs `PROVEN`, and live PostgreSQL `19.0` bootstrap gate `PASS`.

- Need every `config.toml` key, type, default, and env override? See the [Complete `config.toml` Reference](../CONFIGURATION.md).
- Need the complete per-route PostgreSQL parity matrix (all `84` PG-supported paths and `13` fail-closed HTTP `501` paths)? See the [Complete v1.0.0 GA Surface Reference](../REFERENCE-V1.0.0-SURFACE.md).
- Setting up a single-workstation SQLite MCP deployment instead? See the [Singleton MCP SQLite Guide](singleton-mcp-sqlite.md).
- For the formal certification specification and turnkey local reproducer kit, see [Enterprise Federation Certification](../compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md) and [`deploy/enterprise-federation-repro/README.md`](../../deploy/enterprise-federation-repro/README.md).

---

## Table of Contents

1. [Certified Stack & Architecture Overview](#1-certified-stack--architecture-overview)
2. [Building the Binary](#2-building-the-binary)
3. [PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 Setup](#3-postgresql-190--apache-age-170--pgvector-100-setup)
4. [TLS PKI, P-256 SCRAM-SHA-256-PLUS Channel Binding, and mTLS Pinning](#4-tls-pki-p-256-scram-sha-256-plus-channel-binding-and-mtls-pinning)
5. [Ed25519 Custody Keys, Role Separation, and Zero-Touch Peer Enrollment](#5-ed25519-custody-keys-role-separation-and-zero-touch-peer-enrollment)
6. [Inbound & Outbound Namespace Scope Confinement](#6-inbound--outbound-namespace-scope-confinement)
7. [Hardened `config.toml` and `EnvironmentFile`](#7-hardened-configtoml-and-environmentfile)
8. [Running `ai-memory serve` (Quorum) and `ai-memory sync-daemon`](#8-running-ai-memory-serve-quorum-and-ai-memory-sync-daemon)
9. [Achieving 25/25 `ai-memory doctor --posture enterprise-federation` PASS](#9-achieving-2525-ai-memory-doctor---posture-enterprise-federation-pass)
10. [Reference: All 32 `asi-hard` Pinned Knobs](#10-reference-all-32-asi-hard-pinned-knobs)
11. [Fleet Anti-Poisoning, Cross-Node Incident Containment & Cost Telemetry](#11-fleet-anti-poisoning-cross-node-incident-containment--cost-telemetry)

---

## 1. Certified Stack & Architecture Overview

An Enterprise Federation node enforces defense-in-depth across every hop and trust boundary:

| Layer | Certified v1.0.0 GA Component / Control |
|---|---|
| **Data tier** | **PostgreSQL 19.0** (`51` tables) + **Apache AGE 1.7.0** (built from upstream PG19 branch commit `c6b043d` + fix `06ce678d`, `apache/age#2581`) + **pgvector 1.0.0** |
| **HTTP API parity** | **`84` of `97` unique paths (`97` of `111` route registrations) PG-supported via SAL**; exact `13` un-migrated paths (`14` method handlers: `POST /api/v1/share`, `memory_check_agent_action`, `memory_rule_list`, `memory_subscription_dlq_list`, `memory_subscription_replay`, and all `8` `/api/v1/skill/*` paths) fail closed with HTTP `501` |
| **Store transport** | TLS 1.3 `hostssl`-only, `sslmode=verify-full` + `sslrootcert`, **ECDSA P-256** (or RSA-SHA256) certs for `SCRAM-SHA-256-PLUS` `tls-server-end-point` channel binding, plus client-cert mTLS |
| **Store at-rest** | Encrypted PostgreSQL storage volume/tablespace (LUKS/dm-crypt, cloud KMS volume encryption, or TDE) attested via `AI_MEMORY_PG_AT_REST_ATTESTED=1` (compensating control #15), plus optional app-level ChaCha20-Poly1305 `[encryption].at_rest = true` |
| **Daemon HTTP / Federation transport** | rustls HTTPS (`--tls-cert`/`--tls-key`; plaintext HTTP refused), client mTLS fingerprint allowlist (`--mtls-allowlist`), `AI_MEMORY_FED_CERT_PEER_BINDING=enforce`, outbound peer server-cert SHA-256 pinning (`AI_MEMORY_FED_PEER_FINGERPRINTS`) |
| **Federation application auth** | Zero-touch CA-signed Ed25519 peer credentials scoped to `AI_MEMORY_FED_TRUST_DOMAIN`, per-message Ed25519 signatures, anti-replay nonces, per-object write/signal/transition/checkpoint signatures, policy freshness |
| **Namespace confinement** | Closed inbound `AI_MEMORY_FED_PEER_ATTESTATION` map + closed outbound `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` map (bare `"**"` forbidden on both) |
| **Governance & audit** | `AI_MEMORY_SECURITY_PROFILE=asi-hard` (32 pinned knobs), `[permissions].mode = "enforce"`, append-only signed audit spine, separate witness & three-key role separation, boot-refusal gate (`AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1`) |
| **Swarm defense & telemetry** | `[swarm_guard]` 4 LLM-free circuit-breaker sensors, signed `SignedRewindIntent` / `SignedFleetRecordStop` (`--freeze-reads --fleet`), `[corroboration]` multi-writer distinct-model gate, `[decision]` + PG `conserve_contradiction_pg`, pull-sync quarantine + inbound ancestor taint guard + peer-reputation quarantine, per-DISTINCT-reader trust weighting, `256`-hop lineage + atomic subtree decontamination, live cost API/CLI + `8` Prometheus gauges |

---

## 2. Building the Binary

Build `ai-memory` (Rust `1.100.1` toolchain, `MSRV 1.98`) with the Storage Abstraction Layer and PostgreSQL backend enabled (note: the Cargo feature is `sal-postgres`; there is no `--features postgres` or `--features federation` flag):

```bash
cargo build --release --locked --features sal,sal-postgres
install -m 0755 target/release/ai-memory /usr/local/bin/ai-memory
```

If this host also builds or migrates SQLCipher-encrypted SQLite seed/staging files (matching `deploy/enterprise-federation-repro/README.md`), include `sqlcipher`:

```bash
cargo build --release --locked --features sal,sal-postgres,sqlcipher
install -m 0755 target/release/ai-memory /usr/local/bin/ai-memory
```

Confirm compiled features and CLI subcommand surface (`105` CLI subcommands under `--features sal`, adding `migrate` and `schema-init` over the `103` default subcommands):

```bash
ai-memory --version
ai-memory features
ai-memory schema-init --help
```

---

## 3. PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 Setup

### 3.1 Extensions and Database Initialization

Use the canonical image definition at `deploy/docker-1461/Dockerfile.pg-age-vector` (or build PG 19.0 + Apache AGE 1.7.0 from PG19 commit `c6b043d` + `06ce678d` + pgvector 1.0.0 on your target OS).

In `postgresql.conf`, enforce TLS 1.3, `SCRAM-SHA-256` password encryption, durable commits, and Apache AGE shared preload:

```ini
ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_ca_file = '/etc/postgresql/tls/pg-ca.crt'
ssl_cert_file = '/etc/postgresql/tls/pg-server.crt'
ssl_key_file = '/etc/postgresql/tls/pg-server.key'
password_encryption = 'scram-sha-256'
synchronous_commit = 'on'
shared_preload_libraries = 'age'
```

In `pg_hba.conf`, refuse all cleartext TCP connections (`hostssl` only) and require client certificates plus SCRAM-SHA-256:

```text
hostssl ai_memory_fed ai_memory_app 198.51.100.0/24 scram-sha-256 clientcert=verify-full
hostssl ai_memory_fed ai_memory_app 127.0.0.1/32  scram-sha-256 clientcert=verify-full
hostnossl all         all           0.0.0.0/0     reject
hostnossl all         all           ::/0          reject
```

Enable the `vector` and `age` extensions and verify `public` precedes `ag_catalog` on `search_path` (preventing unqualified DDL from landing in `ag_catalog`):

```sql
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS age;
ALTER DATABASE ai_memory_fed SET search_path = public, ag_catalog, "$user";
GRANT USAGE ON SCHEMA ag_catalog TO ai_memory_app;
```

### 3.2 Store URL via Mode-`0400` File (Never on CLI argv)

Store the PostgreSQL DSN in a root/service-owned `0400` file referenced by `AI_MEMORY_STORE_URL_FILE`. Never put database passwords on `--store-url` CLI arguments or `systemd` `Environment=` lines (visible via `ps` and `systemctl show`).

When using client-cert mTLS with `PGPASSFILE` (or a `0400` `AI_MEMORY_STORE_URL_FILE`), `/etc/ai-memory/store.url` looks like:

```text
postgresql://pg-node-a.example:5432/ai_memory_fed?user=ai_memory_app&sslmode=verify-full&sslrootcert=/etc/ai-memory/tls/pg-ca.crt&sslcert=/etc/ai-memory/tls/pg-client.crt&sslkey=/etc/ai-memory/tls/pg-client.key&channel_binding=require
```

Lock permissions strictly (`asi-hard` refuses `AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS`):

```bash
chmod 0400 /etc/ai-memory/store.url
```

Initialize schema `v109` and verify both extensions and role privileges via JSON output:

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory schema-init --json
```

Confirm `"pgvector_installed": true`, `"age_catalog_usage": true`, and schema version `109`.

---

## 4. TLS PKI, P-256 SCRAM-SHA-256-PLUS Channel Binding, and mTLS Pinning

### 4.1 Critical Algorithm Requirement: Use ECDSA P-256 (Never Ed25519 for PostgreSQL TLS)

> **CRITICAL (`#2658` / `#3770`):** Mint your PostgreSQL CA and PostgreSQL server/client TLS certificates using **ECDSA P-256 (`prime256v1`)** or **RSA-SHA256** — **never Ed25519**.
>
> `libpq` implements `SCRAM-SHA-256-PLUS` using RFC 5929 `tls-server-end-point` channel binding, which derives its digest from the server certificate's signature hash algorithm. Ed25519 certificates carry no standalone hash algorithm identifier and fail `SCRAM-SHA-256-PLUS` channel binding handshakes.

Mint a P-256 campaign CA, PostgreSQL server/client certs (client `CN` matching the PostgreSQL role `ai_memory_app`), and daemon server/client certs (adapted from `deploy/enterprise-federation-repro/gen-certs.sh`):

```bash
umask 077
mkdir -p /etc/ai-memory/tls
chmod 0700 /etc/ai-memory/tls
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out /etc/ai-memory/tls/pg-ca.key
openssl req -x509 -new -key /etc/ai-memory/tls/pg-ca.key -out /etc/ai-memory/tls/pg-ca.crt -days 365 -subj "/CN=ai-memory-pg-ca" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
chmod 0600 /etc/ai-memory/tls/pg-ca.key
chmod 0644 /etc/ai-memory/tls/pg-ca.crt
```

Issue leaf server and client keys with `ec_paramgen_curve:prime256v1` and include every reachable DNS name and IP in `subjectAltName` so `sslmode=verify-full` and rustls server-name verification succeed.

### 4.2 Inbound mTLS Fingerprint Allowlist (`mtls-allow.txt`) & Cert-to-Peer Binding

Compute the lowercase hex SHA-256 fingerprint of each trusted peer/client certificate's DER bytes:

```bash
openssl x509 -in /etc/ai-memory/tls/peer-b-client.crt -outform DER | sha256sum | awk '{print $1}'
```

Place one SHA-256 hex digest per line in `/etc/ai-memory/tls/mtls-allow.txt` (passed to `ai-memory serve --mtls-allowlist /etc/ai-memory/tls/mtls-allow.txt`). Unauthorized clients are rejected during the TLS handshake before reaching HTTP routing.

Bind each allowed client certificate fingerprint to its expected `X-Peer-Id` header so a compromised peer certificate cannot impersonate another peer:

- `AI_MEMORY_FED_CERT_PEER_BINDING=enforce` (pinned by `asi-hard`)
- `AI_MEMORY_FED_CERT_PEER_BINDING_MAP=/etc/ai-memory/tls/cert-peer-bindings.json`

Optional: bind mTLS client certificates to API agent identities via `AI_MEMORY_MTLS_AGENT_BINDING` and `AI_MEMORY_MTLS_AGENT_BINDING_MAP`, then validate the map offline before restarting:

```bash
ai-memory serve --mtls-allowlist /etc/ai-memory/tls/mtls-allow.txt --check
```

### 4.3 Outbound Peer Server-Cert Pinning (`peer-pins.txt`)

Every configured federation peer host in `AI_MEMORY_FED_QUORUM_PEERS` **must** have at least one SHA-256 server-cert pin in the file named by `AI_MEMORY_FED_PEER_FINGERPRINTS` (required by posture check #10).

Format (`/etc/ai-memory/tls/peer-pins.txt`, `<host> <sha256-hex>`, comments allowed):

```text
# Outbound server certificate SHA-256 pins (include two lines per host during zero-downtime rotation)
node-b.fed.example 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
node-c.fed.example fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
```

Compute each peer's server cert fingerprint from its `daemon-server.crt`:

```bash
openssl x509 -in /etc/ai-memory/tls/node-b-server.crt -outform DER | sha256sum | awk '{print $1}'
```

---

## 5. Ed25519 Custody Keys, Role Separation, and Zero-Touch Peer Enrollment

### 5.1 Dedicated `0700` Off-`$HOME` Key Directories

Store Ed25519 custody keys in an owner-only (`0700`) directory outside `$HOME` (for example, `/etc/ai-memory-keys`, configured via the key-directory environment variable documented in [CLI Reference](../CLI_REFERENCE.md) and [Admin Guide](../ADMIN_GUIDE.md)), and store the witness key in a **separate** `0700` directory (`AI_MEMORY_WITNESS_KEY_DIR=/etc/ai-memory-witness`):

```bash
mkdir -p /etc/ai-memory-keys /etc/ai-memory-witness
chmod 0700 /etc/ai-memory-keys /etc/ai-memory-witness
```

Provision the distinct Ed25519 keypairs required by `asi-hard` and checks #19, #20, #22, and #24:

1. **Daemon & agent signing keypair** (`<agent-id>.priv` / `<agent-id>.pub`): signs append-only audit spine rows (check #19) and anchors row-attestation verification (check #24 — at least one valid agent `.pub` key must load from the key directory).
2. **Operator keypair** (`operator.key` / `operator.key.pub`, exported via `AI_MEMORY_OPERATOR_PUBKEY` or read from the key directory): satisfies `[governance].require_operator_pubkey = true`, R40 signed-approval escalation (check #20, optionally supplemented with `AI_MEMORY_APPROVER_PUBKEYS`), and signed backup manifest verification (check #22).
3. **Audit-head witness keypair** (`audit-witness.priv` / `audit-witness.pub` in `AI_MEMORY_WITNESS_KEY_DIR`, public key in `AI_MEMORY_WITNESS_PUBKEY`): enforces `AI_MEMORY_REQUIRE_WITNESS=1`.
4. **Three-key governance role separation** (`governance-recorder`, `governance-judge`, `governance-stopper`): satisfies `AI_MEMORY_REQUIRE_ROLE_SEPARATION=1`.

Generate agent and operator keys using the built-in CLI verbs:

```bash
ai-memory identity generate --agent-id "ai:node-a-daemon"
ai-memory identity generate --agent-id "governance-recorder"
ai-memory identity generate --agent-id "governance-judge"
ai-memory identity generate --agent-id "governance-stopper"
ai-memory rules keygen
```

### 5.2 Zero-Touch Peer Enrollment (`fed_issue`)

Zero-touch federation uses a fleet CA (scoped to `AI_MEMORY_FED_TRUST_DOMAIN`) so receivers trust the CA public key rather than maintaining an $O(N^2)$ mesh of individual peer public keys. See [Zero-Touch Quickstart](../zero-touch-quickstart.md) and [Federation Identity](../federation-identity.md) for the complete `examples/fed_issue.rs` ceremony (`init-ca`, `init-node`, `issue-cred`, `verify-cred`).

Always leave all outer federation signature and replay defenses enabled (default-on and pinned by `asi-hard`):

- `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT=1` (and `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` **unset**)
- `AI_MEMORY_FED_REQUIRE_SIG=1` (per-message Ed25519 signatures)
- `AI_MEMORY_FED_REQUIRE_NONCE=1` (per-message anti-replay nonce freshness)
- `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=1` (refuses stale inbound `policy_version`)
- `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=1` (inbound namespace confinement)
- `AI_MEMORY_FED_SYNC_TRUST_PEER` and `AI_MEMORY_FED_TRUST_BODY_AGENT_ID` **unset** (checks #13 and #14)

---

## 6. Inbound & Outbound Namespace Scope Confinement

Enterprise Federation enforces **both** inbound and outbound namespace allowlists, and forbids bare `"**"` allow-all globs on both directions.

### 6.1 Inbound Scope (`AI_MEMORY_FED_PEER_ATTESTATION` — Checks #11 & #12)

Maps each enrolled peer ID to its permitted `allowed_sender_agent_ids` and `allowed_namespaces` (prefix-confined patterns such as `"org/team-a/**"` are valid; a bare `"**"` fails check #12):

```json
{
  "peer-b": {
    "allowed_sender_agent_ids": ["ai:node-b-daemon", "ai:worker@node-b"],
    "allowed_namespaces": ["org/shared", "org/team-b/*"]
  },
  "peer-c": {
    "allowed_sender_agent_ids": ["ai:node-c-daemon"],
    "allowed_namespaces": ["org/shared", "org/team-c/*"]
  }
}
```

### 6.2 Outbound Scope (`AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` — Check #23)

Maps **every** peer URL listed in `AI_MEMORY_FED_QUORUM_PEERS` to a narrowed `allowed_namespaces` list. No peer may be unscoped, no peer may carry `"**"`, and no orphan keys are permitted:

```json
{
  "https://node-b.fed.example:9077": {
    "allowed_namespaces": ["org/shared", "org/team-a/*"]
  },
  "https://node-c.fed.example:9077": {
    "allowed_namespaces": ["org/shared", "org/team-a/*"]
  }
}
```

Both `serve` and `ai-memory doctor --posture enterprise-federation` print the shared boot-configuration digest for the peer list and outbound scope; edits take effect only after a daemon restart.

---

## 7. Hardened `config.toml` and `EnvironmentFile`

### 7.1 `/etc/ai-memory/config.toml` (`chmod 0600`)

```toml
schema_version = 2

tier = "autonomous"
postgres_statement_timeout_secs = 30
postgres_pool_max_connections   = 32
postgres_pool_min_connections   = 4
postgres_acquire_timeout_secs   = 30
request_timeout_secs            = 60
llm_call_timeout_secs           = 30

[deployment]
shape = "federated"

[encryption]
at_rest = true

[storage]
default_namespace             = "org/shared"
archive_on_gc                 = true
age_projection_mode           = "sync"
append_only                   = true
lineage_dag                   = true
consolidate_tombstone_sources = true

[security]
secret_screen_mode = "refuse"

[governance]
require_operator_pubkey = true

[permissions]
mode = "enforce"

[capabilities]
enabled = true

[verify]
require_nonce = true

[subscriptions]
allow_loopback_webhooks = false

[logging]
enabled    = true
sink       = "stdout"
structured = true
level      = "info"

[audit]
enabled                     = true
path                        = "/var/lib/ai-memory/audit/"
schema_version              = 1
redact_content              = true
hash_chain                  = true
append_only                 = true
retention_days              = 730
attestation_cadence_minutes = 0

[swarm_guard]
enabled                       = true
window_secs                   = 60
max_writes_per_window         = 500
max_recalls_per_memory_window = 200
max_distinct_readers_burst    = 100
max_contradictions_per_window = 20
max_tokens_per_window         = 500000
cooldown_secs                 = 300
auto_record_stop              = false

[corroboration]
require_corroboration       = 2
cap_non_operator_writes     = true
same_model_family_discount  = 0.5
non_operator_max_confidence = 0.75
non_operator_max_priority   = 7

[decision]
provider          = "heuristic"
abstain_threshold = 0.65
timeout_ms        = 5000
```

Validate before starting:

```bash
ai-memory config check --file /etc/ai-memory/config.toml
ai-memory config show --file /etc/ai-memory/config.toml
```

### 7.2 Shared systemd `EnvironmentFile` (`/etc/ai-memory/enterprise-fed.env`, `chmod 0400`)

Both `ai-memory serve` and `ai-memory doctor --posture enterprise-federation` must run with this **exact** environment (plus the key-directory environment variable pointing to `/etc/ai-memory-keys`):

```ini
AI_MEMORY_SECURITY_PROFILE=asi-hard
AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url
AI_MEMORY_PG_AT_REST_ATTESTED=1
AI_MEMORY_APPEND_ONLY=1
AI_MEMORY_DB_SYNCHRONOUS=FULL
AI_MEMORY_PERMISSIONS_MODE=enforce
AI_MEMORY_AGENT_ID=ai:node-a-daemon
AI_MEMORY_FED_IDENTITY=peer-a
AI_MEMORY_FED_TRUST_DOMAIN=fleet.prod.example
AI_MEMORY_FED_QUORUM_PEERS=https://node-b.fed.example:9077,https://node-c.fed.example:9077
AI_MEMORY_FED_PEER_FINGERPRINTS=/etc/ai-memory/tls/peer-pins.txt
AI_MEMORY_FED_CERT_PEER_BINDING=enforce
AI_MEMORY_FED_CERT_PEER_BINDING_MAP=/etc/ai-memory/tls/cert-peer-bindings.json
AI_MEMORY_FED_PEER_ATTESTATION={"peer-b":{"allowed_sender_agent_ids":["ai:node-b-daemon"],"allowed_namespaces":["org/shared","org/team-b/*"]},"peer-c":{"allowed_sender_agent_ids":["ai:node-c-daemon"],"allowed_namespaces":["org/shared","org/team-c/*"]}}
AI_MEMORY_FED_PEER_OUTBOUND_SCOPE={"https://node-b.fed.example:9077":{"allowed_namespaces":["org/shared","org/team-a/*"]},"https://node-c.fed.example:9077":{"allowed_namespaces":["org/shared","org/team-a/*"]}}
AI_MEMORY_WITNESS_KEY_DIR=/etc/ai-memory-witness
AI_MEMORY_WITNESS_PUBKEY=<base64url-no-pad-32-byte-witness-pubkey>
AI_MEMORY_REQUIRE_WITNESS=1
AI_MEMORY_OPERATOR_PUBKEY=<hex-or-base64-operator-ed25519-pubkey>
```

---

## 8. Running `ai-memory serve` (Quorum) and `ai-memory sync-daemon`

### 8.1 Start the Certified HTTP / Federation Daemon (`serve`)

Load `/etc/ai-memory/enterprise-fed.env` via `systemd` `EnvironmentFile=` (mode `0400`) and launch `serve` with mTLS, quorum writes, and outbound peer client certificates (`--quorum-peers` must match `AI_MEMORY_FED_QUORUM_PEERS`; `--quorum-timeout-ms 5000` is recommended over WAN — on timeout, writes return `202 Accepted` with `"quorum_met": false`):

```bash
ai-memory serve \
  --host 0.0.0.0 \
  --port 9077 \
  --tls-cert /etc/ai-memory/tls/daemon-server.crt \
  --tls-key /etc/ai-memory/tls/daemon-server.key \
  --mtls-allowlist /etc/ai-memory/tls/mtls-allow.txt \
  --federation-identity peer-a \
  --quorum-writes 2 \
  --quorum-peers "https://node-b.fed.example:9077,https://node-c.fed.example:9077" \
  --quorum-timeout-ms 5000 \
  --quorum-client-cert /etc/ai-memory/tls/node-a-client.crt \
  --quorum-client-key /etc/ai-memory/tls/node-a-client.key \
  --quorum-ca-cert /etc/ai-memory/tls/fed-ca.crt \
  --catchup-interval-secs 30
```

Because `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` is armed, `serve` evaluates all 25 posture checks pre-runtime and **refuses to boot** if any control drifts.

### 8.2 Run Continuous Catch-Up Replication (`sync-daemon`)

Run `ai-memory sync-daemon` alongside `serve` (using the same `EnvironmentFile`) to pull and reconcile peer updates continuously (`--interval` defaults to `2` seconds, minimum `1` second):

```bash
ai-memory sync-daemon \
  --peers "https://node-b.fed.example:9077,https://node-c.fed.example:9077" \
  --interval 2 \
  --client-cert /etc/ai-memory/tls/node-a-client.crt \
  --client-key /etc/ai-memory/tls/node-a-client.key \
  --ca-cert /etc/ai-memory/tls/fed-ca.crt
```

---

## 9. Achieving 25/25 `ai-memory doctor --posture enterprise-federation` PASS

> **Important:** `ai-memory doctor --posture enterprise-federation` evaluates the **resolved environment and config of its own process** plus a live read-only 5-second PostgreSQL data-tier probe (`SHOW server_version`, `SHOW synchronous_commit`, `SELECT extname, extversion FROM pg_extension WHERE extname IN ('vector', 'age')`). Always invoke it with the **identical `EnvironmentFile`** that `ai-memory serve` runs under. It returns **0 iff all 25 checks pass, else 2**.

Run the posture verification command:

```bash
set -a
. /etc/ai-memory/enterprise-fed.env
set +a
ai-memory doctor --posture enterprise-federation
```

Run machine-readable JSON output for CI/compliance evidence capture, plus audit-chain verification:

```bash
ai-memory doctor --posture enterprise-federation --json
ai-memory verify-audit-trail
```

### 9.1 Complete 25-Check Matrix (`src/enterprise_federation_posture.rs`)

| # | Control Label | Exact Pass Condition | Remediation if FAIL |
|---:|---|---|---|
| 1 | `AI_MEMORY_SECURITY_PROFILE` | Resolves to `asi-hard`. | Set `AI_MEMORY_SECURITY_PROFILE=asi-hard`. |
| 2 | `asi-hard pinned knobs` | `asi-hard` engaged **AND** all **32** knobs in `security_profile::KNOBS` meet or exceed their hard floor (fails non-vacuously under `standard`). | Remove any below-floor override (see Section 10). |
| 3 | `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` | `require_peer_enrollment_enabled() && !allow_unenrolled_peers_enabled()`. | Unset or set `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT=1` **and** unset `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS`. |
| 4 | `AI_MEMORY_FED_REQUIRE_SIG` | Per-message Ed25519 signature gate active (default-on). | Unset or set `AI_MEMORY_FED_REQUIRE_SIG=1`. |
| 5 | `AI_MEMORY_FED_REQUIRE_NONCE` | Per-message anti-replay nonce gate active (default-on). | Unset or set `AI_MEMORY_FED_REQUIRE_NONCE=1`. |
| 6 | `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` | Inbound `/sync/push` namespace confinement active (default-on). | Unset or set `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=1`. |
| 7 | `AI_MEMORY_PERMISSIONS_MODE (ruling: AI_MEMORY_FED_PERMISSIONS_MODE)` | `app_config.effective_permissions_mode() == Enforce`. | Set `AI_MEMORY_PERMISSIONS_MODE=enforce` or `[permissions].mode = "enforce"`. |
| 8 | `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` | Fail-closed on governance rule-consultation errors (`0` / unset). | Unset or set `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=0`. |
| 9 | `AI_MEMORY_FED_TRUST_DOMAIN` | Non-empty trimmed fleet identifier. | Set `AI_MEMORY_FED_TRUST_DOMAIN=<fleet-id>`. |
| 10 | `AI_MEMORY_FED_PEER_FINGERPRINTS` | File parses as non-empty `<host> <sha256-hex>` pin map **AND** `AI_MEMORY_FED_QUORUM_PEERS` has `>= 1` peer **AND** every configured peer host is pinned. | Point `AI_MEMORY_FED_PEER_FINGERPRINTS` at a pin file covering every peer in `AI_MEMORY_FED_QUORUM_PEERS`. |
| 11 | `AI_MEMORY_FED_PEER_ATTESTATION` | Non-empty valid JSON map `HashMap<String, PeerScope>`. | Set `AI_MEMORY_FED_PEER_ATTESTATION` to valid JSON. |
| 12 | `AI_MEMORY_FED_PEER_ATTESTATION (no `**` allow-all glob)` | Check #11 valid **AND** no peer's `allowed_namespaces` contains literal `"**"`. | Replace bare `"**"` with explicit per-namespace allowlists. |
| 13 | `AI_MEMORY_FED_SYNC_TRUST_PEER` | Not equal to literal `"1"`. | Unset `AI_MEMORY_FED_SYNC_TRUST_PEER`. |
| 14 | `AI_MEMORY_FED_TRUST_BODY_AGENT_ID` | Not equal to literal `"1"`. | Unset `AI_MEMORY_FED_TRUST_BODY_AGENT_ID`. |
| 15 | `AI_MEMORY_PG_AT_REST_ATTESTED (postgres at-rest, COMPENSATING control)` | **Postgres:** DSN pins `sslmode=verify-full` (machine-checked) **AND** `AI_MEMORY_PG_AT_REST_ATTESTED` is truthy (operator-vouched encrypted storage volume/tablespace — not machine-proven). *(SQLite branch requires `--features sqlcipher` + `AI_MEMORY_ENCRYPT_AT_REST=1`.)* | Pin `?sslmode=verify-full` in `AI_MEMORY_STORE_URL_FILE` and set `AI_MEMORY_PG_AT_REST_ATTESTED=1` after confirming disk/tablespace encryption. |
| 16 | `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS (https-only peers)` | Plaintext peer bypass not truthy. | Unset `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS`. |
| 17 | `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` | Exact truthy token (`1`/`true`/`yes`/`on`); arms boot-refusal gate. | Set `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1`. |
| 18 | `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT` | Stale inbound `policy_version` refusal active (default-on). | Unset or set `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=1`. |
| 19 | `append-only audit spine` | Resolved `append_only == true` **AND** daemon audit signing key is armed (installed or loadable). | Set `AI_MEMORY_APPEND_ONLY=1` (or `[storage].append_only = true`) and provision daemon Ed25519 key. |
| 20 | `R40 escalate producer` | `>= 1` approver key enrolled (`AI_MEMORY_OPERATOR_PUBKEY` / `operator.key.pub` / `AI_MEMORY_APPROVER_PUBKEYS`). | Enroll at least one operator/approver Ed25519 public key. |
| 21 | `PRAGMA synchronous (AI_MEMORY_DB_SYNCHRONOUS)` | Resolved level is `FULL` or `EXTRA` (and agrees with live SQLite observation when observed). | Set `AI_MEMORY_DB_SYNCHRONOUS=FULL` (pinned by `asi-hard`). |
| 22 | `backup manifest signing` | Operator public key resolves **AND** any local `operator.key` matches it (checked on SQLite and `sal-postgres` builds). | Provision `operator.key.pub` (and matching `operator.key` if signing locally). |
| 23 | `federation outbound scope` | Posture gate armed, `AI_MEMORY_FED_QUORUM_PEERS` non-empty, `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` narrows every peer (no unscoped peers, no `"**"`, no orphan keys). | Configure `AI_MEMORY_FED_QUORUM_PEERS` + narrowed `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`; restart daemon after edits. |
| 24 | `row attestation trust anchor` | `TrustAnchor::from_key_dir()` loads anchored (`>= 1` valid agent `.pub` key in the key directory). | Provision agent `.pub` keys in the key directory. |
| 25 | `data tier` | **Postgres:** DSN pins `sslmode=verify-full` (reporting `sslrootcert` explicit-or-unix vs `system-ca`) **AND** live 5s probe confirms both `vector` and `age` extensions are installed. | Pin `sslmode=verify-full&sslrootcert=<ca.crt>` against PostgreSQL 19.0 with `vector` (1.0.0) and `age` (1.7.0) installed. |

---

## 10. Reference: All 32 `asi-hard` Pinned Knobs

Setting `AI_MEMORY_SECURITY_PROFILE=asi-hard` automatically pins all **32** knobs below (`src/security_profile.rs`) at pre-runtime boot and **refuses to start** if any environment variable tries to weaken a knob below its hard floor. It also forces `[governance].require_operator_pubkey = true` and requires valid `AI_MEMORY_FED_PEER_ATTESTATION` whenever outbound peers or inbound bindings are configured.

| # | Environment Variable | Hard Floor |
|---:|---|---|
| 1 | `AI_MEMORY_SECRET_SCREEN_MODE` | `refuse` |
| 2 | `AI_MEMORY_ALLOW_SCHEMA_AHEAD` | *(unset / empty)* |
| 3 | `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` | `1` |
| 4 | `AI_MEMORY_FED_REQUIRE_WRITE_SIG` | `1` |
| 5 | `AI_MEMORY_FED_REQUIRE_SIGNAL_SIG` | `1` |
| 6 | `AI_MEMORY_FED_REQUIRE_TRANSITION_SIG` | `1` |
| 7 | `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` | `1` |
| 8 | `AI_MEMORY_FED_REQUIRE_SIG` | `1` |
| 9 | `AI_MEMORY_FED_REQUIRE_NONCE` | `1` |
| 10 | `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT` | `1` |
| 11 | `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE` | `1` |
| 12 | `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` | `1` |
| 13 | `AI_MEMORY_CID_ENFORCE` | `1` |
| 14 | `AI_MEMORY_REQUIRE_ROLLBACK_CHECK` | `1` |
| 15 | `AI_MEMORY_REQUIRE_WITNESS` | `1` |
| 16 | `AI_MEMORY_REQUIRE_CAUSE_BINDING` | `1` |
| 17 | `AI_MEMORY_REQUIRE_ROLE_SEPARATION` | `1` |
| 18 | `AI_MEMORY_REQUIRE_IDENTITY_LINEAGE` | `1` |
| 19 | `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY` | `1` |
| 20 | `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` | *(unset / non-truthy)* |
| 21 | `AI_MEMORY_DB_SYNCHRONOUS` | `FULL` (or `EXTRA`) |
| 22 | `AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES` | `1` |
| 23 | `AI_MEMORY_PERMISSIONS_MODE` | `enforce` |
| 24 | `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` | *(unset / falsy)* |
| 25 | `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT` | `1` |
| 26 | `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` | *(unset / falsy)* |
| 27 | `AI_MEMORY_FED_CERT_PEER_BINDING` | `enforce` |
| 28 | `AI_MEMORY_UNSTAMPED_MUTATION` | `refuse` |
| 29 | `AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS` | *(unset / non-truthy)* |
| 30 | `AI_MEMORY_AGENT_API_KEY_FILE_ALLOW_LAX_PERMS` | *(unset / non-truthy)* |
| 31 | `AI_MEMORY_REQUIRE_FORENSIC_SINK` | `1` |
| 32 | `AI_MEMORY_MTLS_AGENT_BINDING` | `enforce` |

---

## 11. Fleet Anti-Poisoning, Cross-Node Incident Containment & Cost Telemetry

Enterprise Federation nodes ship full PostgreSQL `19.0` parity for every swarm anti-poisoning, incident-containment, and cost-observability control (measured across 500–1,000 synthetic agents on live TLS PG `19.0` + AGE `1.7.0` + pgvector `0.8.7` in [swarm-bench-500-v1.0.0.md](../bench/swarm-bench-500-v1.0.0.md)):

### 11.1 Automated Circuit Breakers (`[swarm_guard]`) & Federation Taint Hardening

- **Four LLM-free sliding-window sensors (`[swarm_guard]`):** Enabled by default under `enterprise_defaults()`. Trips fail write ingress closed with HTTP `429 SWARM_GUARD_TRIPPED`, emit signed `swarm.circuit_breaker.tripped` events, optionally engage local `record-stop` (`auto_record_stop = true`), and export Prometheus metrics `ai_memory_swarm_guard_trips_total` and `ai_memory_swarm_guard_state`.
- **Pull-sync quarantine & inbound ancestor taint parity:** Inbound catch-up pulls (`/api/v1/sync/since`) enforce the exact same unattributed quarantine gate as `/api/v1/sync/push`. Pre-apply ancestor checks and post-link propagation (`src/federation/inbound_taint.rs`) prevent re-infection across either arrival order without overwriting local `Quarantined`/`Tombstoned` state.
- **Peer-reputation quarantine & WP-FED hardening:** Peers exceeding `AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD` (default `10`) violations within `AI_MEMORY_FED_PEER_REPUTATION_WINDOW_SECS` (default `3600`) have subsequent inbound rows quarantined (`metadata.quarantine_reason = "peer_reputation_degraded"`). Optional hardening toggles `AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE=1` and `AI_MEMORY_FED_SKIP_PRIVATE_PUSH=1` further lock down de-quarantine and private-row egress; `/sync/push` refuses non-object `pending_actions` payloads, validates lifecycle transitions (`can_federation_transition_to`), and binds quarantine release with constant-time content-hash verification.
- **Corroboration, honest confidence & PG contradiction conservation:** `POST /api/v1/memories/{id}/corroborate` advances `Asserted -> Corroborated -> Established` (`>= 2` distinct model families or operator endorsement); `cap_non_operator_writes` clamps non-operator writes (`confidence <= 0.75`, `priority <= 7`, `long -> mid`); `fold_recall_accesses` applies per-DISTINCT-reader trust weighting and single-agent TTL floor caps; and `POST /api/v1/memories/detect-contradiction` (`conserve: true`) persists `contradicts` links and soft-loser metadata via `conserve_contradiction_pg` so PG `recall_hybrid` immediately applies its `0.5x` soft-loser penalty.

### 11.2 Fleet Record-Stop, PG Cascade Rewind & Signed Subtree Decontamination

Engage a fleet-wide Ed25519-signed `SignedFleetRecordStop` with optional caller read-freeze (HTTP `503 RECORD_STOPPED` on caller reads while `GET`/`POST /api/v1/admin/record-stop` and decontamination admin routes stay accessible):

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory stop \
  --freeze-reads \
  --fleet \
  --reason "incident-containment"
```

Run an atomic PostgreSQL cascade rewind (up to `256` hops / `10,000` nodes with explicit `truncated` reporting and automatic discovery of affected routines), inspect live lineage cost, and atomically decontaminate verified subtrees with an explicit operator signing key (`OperatorDecontaminateKey`) via CLI or `POST /api/v1/admin/quarantine/{id}/release-subtree`:

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory swarm-rewind <root-memory-id> \
  --auto-freeze-routines \
  --reason "poisoned-lineage"
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory quarantine release <root-memory-id> \
  --subtree \
  --operator-key /etc/ai-memory-keys/operator.key \
  --reason "verified-clean"
```

### 11.3 Live Cost Observability & Prometheus Metrics

Query live PostgreSQL token and advisory/attributed micro-USD cost via CLI or `GET /api/v1/cost` (override advisory rate with `AI_MEMORY_COST_MICRO_USD_PER_1K_TOKENS`, default `10000` = `$0.01/1K`):

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory cost --all-namespaces --json
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory cost --lineage <root-memory-id> --max-depth 5 --json
```

Scrape `/metrics` or `/api/v1/metrics` for all six cost gauges (`ai_memory_cost_tokens_total`, `ai_memory_cost_rows_total`, `ai_memory_cost_namespaces_total`, `ai_memory_cost_advisory_micro_usd_total`, `ai_memory_cost_estimated_usd_micros_total`, `ai_memory_cost_refreshed_at_seconds`) alongside the two `[swarm_guard]` metrics (`ai_memory_swarm_guard_trips_total`, `ai_memory_swarm_guard_state`).

---

## 12. Production PostgreSQL 19.0 Performance Tuning

Live `EXPLAIN (ANALYZE, BUFFERS)` profiling on 10,000-row PostgreSQL 19.0 corpora (`#10728`) confirmed that stock `gin_pending_list_limit = 4MB` can accumulate hundreds of unflushed pending pages inside `memories_tsv_gin`, inflating FTS recall latency by 3–5× even at 100% RAM cache hit. Pair `v1.0.1`'s materialized CTE + `ctid` late materialization + Stage-2 `ts_rank` ranking with these production settings:

- Set `gin_pending_list_limit = 256kB`, `shared_buffers = 25% RAM` (`>= 1GB`), `work_mem = 32MB`, `random_page_cost = 1.1` (NVMe), `jit = off`, and `autovacuum_analyze_scale_factor = 0.02`.
- After bulk imports (`> 1,000` rows), run `SELECT gin_clean_pending_list('memories_tsv_gin');` followed by `VACUUM ANALYZE memories;` (verified cutting Linux 10K HTTP `/api/v1/recall` P95 from `102.62 ms` → **`17.27 ms` P95 / `11.67 ms` P50** with `R@5 = 50/50 = 100.0%`).
- Use the compiled native Rust `attest_sign` binary for `asi-hard` signed writes (`+0.48 ms` Ed25519 sign mean, `+8.404 ms` store P95, `25.6×` faster than Python subprocess signing).

See the complete [Performance Tuning Guide](performance-tuning.md) and [Reproducible Benchmark Suite](../benchmarks/v1.0.0-ga-benchmark-suite.md) for exact `postgresql.conf` templates and peer-review replay commands.

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
