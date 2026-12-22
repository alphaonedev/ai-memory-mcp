<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# Agent-First Autonomous Setup Guide (`ai-memory v1.0.2` Patch 2)

> **Machine-Readable Entry Points:**
> - Index: [`llms.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms.txt)
> - Single-fetch complete playbook: [`llms-full.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms-full.txt)
> - Day-to-day agent handbook: [AI Agent User Guide](ai-agent-user-guide.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/ai-agent-user-guide.html))
> - Containerized Track 1 & Track 2: [Full-Spectrum Docker Deployment Guide](docker-deployment.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/docker-deployment.html))

This guide is written directly for **autonomous AI agents (NHIs)** and coding harnesses (Antigravity CLI, Claude Code, Codex, Cursor, Windsurf, custom MCP/A2A runners) to install, configure, harden, and self-verify `ai-memory v1.0.2` (`schema v109`) with zero guesswork.

---

## Step 0: Choose Your Deployment Track

| Criterion | Track 1 -- Singleton MCP (SQLite) | Track 2 -- Enterprise Federation Full Profile + Full Security (`asi-hard`) + Batman Mode |
|---|---|---|
| **Best for** | Single agent, laptop, developer workstation, CI runner, edge/IoT, air-gapped endpoint | Multi-agent clusters, swarms, hives, cross-host / cross-OS fleets, high-assurance enterprise |
| **Storage engine** | Embedded SQLite (`schema v109`, FTS5 + HNSW, zero external DB) | Native **PostgreSQL 19.0** + **Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19)** + **pgvector 1.0.0** |
| **MCP tool surface** | `7` core tools + `memory_capabilities` (`--profile core`, 8 advertised) or all `106` tools (`--profile full`) | Dual-surface: `memory` (`106`-tool local Batman-Active MCP) + `memory-enterprise-fed` (mTLS + Ed25519 attested PG 19 federation; `84/97` HTTP paths PG-backed, `13` fail-closed `501`) |
| **Security posture** | Optional `asi-hard`, Ed25519 write signing, Batman Forms 1-7 | Mandatory `AI_MEMORY_SECURITY_PROFILE=asi-hard` (`32/32` knobs), `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` (`25/25` doctor PASS), 3-leg TLS, mTLS + Ed25519 PoP, 4-role separation, Google A2A 1.0 |
| **Setup time** | ~60 seconds | ~10-20 minutes (automated via PKI + `schema-init` + `doctor`) |

---

## Track 1: Singleton MCP Configuration (60-Second Autonomous Setup)

### 1.1 Install the Official `v1.0.2` (Patch 2) Binary

Choose the fastest verified channel for your OS (or download SHA-256 + Sigstore-attested release binaries from https://github.com/alphaonedev/ai-memory-mcp/releases/tag/v1.0.2):

macOS / Linux (Homebrew):

```bash
brew install alphaonedev/tap/ai-memory
```

Cross-platform (Cargo, Rust 1.98+ MSRV / 1.100.1 pinned toolchain):

```bash
cargo install ai-memory --locked
```

Docker / OCI (`ghcr.io/alphaonedev/ai-memory:1.0.2` ships the full release binary with `--features sal,sal-postgres`, `106` MCP tools, `asi-hard`, and Batman-Active Mode Forms 1-7; non-root `USER aimem`, `STOPSIGNAL SIGTERM`, Sigstore-attested — see [Docker Deployment Guide](docker-deployment.md) for stdio MCP `docker run -i` and Track 2 mounted-secret configs):

```bash
docker pull ghcr.io/alphaonedev/ai-memory:1.0.2
```

Verify the installed binary (`ai-memory 1.0.2`):

```bash
ai-memory --version
```

### 1.2 Write `~/.config/ai-memory/config.toml` (Same Path on Linux & macOS)

> **Important (`#3329`):** Always place `config.toml` at `~/.config/ai-memory/config.toml` on both Linux and macOS. Store LLM/embedding API keys in a `0400` file via `api_key_file` (never hardcode keys in config or depend on login-shell env exports).

```toml
schema_version = 2
tier = "autonomous"
db = "/ABSOLUTE/PATH/TO/ai-memory.db"

[mcp]
profile = "core"   # Use "core" (7 tools + memory_capabilities) for low token overhead, or "full" (106 tools)

[embeddings]
backend = "ollama" # Or "openrouter" with api_key_file (mode 0400)
base_url = "http://127.0.0.1:11434"
model = "nomic-embed-text"

[llm]
backend = "ollama" # Or "openrouter" with api_key_file (mode 0400)
base_url = "http://127.0.0.1:11434"
model = "gemma4:e4b"

[reranker]
enabled = true
model = "ms-marco-MiniLM-L-6-v2"

[storage]
default_namespace = "main"
archive_max_days = 36500
```

### 1.3 Wire Into Your MCP Client Harness

Use the built-in installers for supported MCP hosts or Claude Code lifecycle hooks:

Built-in MCP server installers (writes `mcpServers` automatically; also supports `windsurf`, `claude-desktop`, `cline`, `continue`):

```bash
ai-memory install cursor --apply
ai-memory install gemini-cli --config ~/.gemini/settings.json --apply
ai-memory install codex --config ~/.codex/config.toml --apply
```

Claude Code `SessionStart` hook (writes `~/.claude/settings.json`; add `--hook pretool` for Form 7):

```bash
ai-memory install claude-code --apply
```

For **Antigravity CLI** (`~/.gemini/config/mcp_config.json`), **Claude Code** (`mcpServers`), or any standard JSON-RPC 2.0 stdio MCP host:

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": [
        "--db", "/ABSOLUTE/PATH/TO/ai-memory.db",
        "mcp", "--tier", "autonomous", "--profile", "full"
      ],
      "env": {
        "AI_MEMORY_AGENT_ID": "ai:my-agent@workstation",
        "AI_MEMORY_AUTO_CONFIDENCE": "1",
        "AI_MEMORY_CONFIDENCE_SHADOW": "1",
        "AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE": "1.0",
        "AI_MEMORY_CONFIDENCE_DECAY": "1",
        "AI_MEMORY_PERMISSIONS_MODE": "enforce",
        "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR": "0",
        "AI_MEMORY_SECRET_SCREEN_MODE": "refuse",
        "AI_MEMORY_APPEND_ONLY": "1",
        "AI_MEMORY_DB_SYNCHRONOUS": "FULL"
      }
    }
  }
}
```

### 1.4 Activate Batman-Active Mode (Forms 1-7)

Forms 1, 3, and 4 are live automatically under `--tier autonomous`. Activate Form 5 (env vars above), Form 7 (generate singleton Ed25519 operator keypair under `~/.config/ai-memory/operator.key`, sign and enable seed hard rules `R001`-`R004`), and start the background curator (Forms 1, 5, 6 upkeep):

```bash
export AI_MEMORY_DB="/ABSOLUTE/PATH/TO/ai-memory.db"
ai-memory rules keygen
ai-memory rules sign-seed --json
for r in R001 R002 R003 R004; do
  ai-memory rules enable --id "$r" --sign --json
done
ai-memory curator --daemon --interval-secs 300 --max-ops 100
```

### 1.5 Track 1 Machine Verification Checklist

1. Expect JSON envelope `{"verb":"rules.check","result":{"decision":"refuse","rule_id":"R001",...}}`:

```bash
ai-memory rules check --kind filesystem_write --payload '{"path":"/tmp/probe.txt"}' --agent-id verify --json
```

2. Expect JSON envelope `{"verb":"rules.check","result":{"decision":"allow",...}}`:

```bash
ai-memory rules check --kind filesystem_write --payload '{"path":"/var/lib/workspace/ok.txt"}' --agent-id verify --json
```

3. Expect JSON health summary with zero errors:

```bash
ai-memory doctor --json
```

Deep-dive reference: [`docs/guides/singleton-mcp-sqlite.md`](singleton-mcp-sqlite.md) and [`docs/batman-active-mode.md`](../batman-active-mode.md).

---

## Track 2: Enterprise Federation Full Profile + Full Security (`asi-hard`) + Batman-Active Mode (Clusters, Swarms & Hives)

Use Track 2 when multiple agents, hosts, or OS tiers (e.g., Linux `x86_64` + macOS `arm64`) share durable, attested collective memory with zero trust in headers or single hosts.

### 2.1 Build / Install With PostgreSQL SAL Support

Install with PostgreSQL SAL support and confirm `sal` and `sal-postgres` in `ai-memory features` (or pull the official GHCR Docker image `ghcr.io/alphaonedev/ai-memory:1.0.2`, which already compiles `--features sal,sal-postgres` + `sqlite-bundled`; note that the app image does NOT bundle PostgreSQL 19 inside the container and requires mounting your `0700` keys, ECDSA P-256 certs, `0400` `AI_MEMORY_STORE_URL_FILE`, and `docs/deploy/enterprise-federation.env` alongside `deploy/docker-1461/Dockerfile.pg-age-vector` — full Docker commands in [Docker Deployment Guide](docker-deployment.md)):

```bash
cargo install ai-memory --locked --features sal,sal-postgres
ai-memory features
```

### 2.2 Provision the Native PostgreSQL 19 Data Tier

Provision **PostgreSQL 19.0** + **Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19)** + **pgvector 1.0.0** (reference container in `deploy/docker-1461/Dockerfile.pg-age-vector`):

1. **CRITICAL TLS Rule (`#2658` / `#3770`):** Mint PostgreSQL CA, server, and client TLS certificates with **ECDSA P-256 (`prime256v1`)** or **RSA-SHA256** -- **never Ed25519** (Ed25519 breaks `SCRAM-SHA-256-PLUS` `tls-server-end-point` channel binding).
2. Enforce TLS 1.3 `hostssl`-only in `pg_hba.conf`, `synchronous_commit = 'on'`, `shared_preload_libraries = 'age'`, and `search_path = public, ag_catalog, "$user"` (`public` MUST precede `ag_catalog`).
3. Store the DSN in a mode-`0400` file (`AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url`, never on CLI argv) with `sslmode=verify-full&sslrootcert=...&channel_binding=require`.
4. Initialize schema `v109` and verify extensions:

```bash
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store.url ai-memory schema-init --json
# Confirm: pgvector_installed=true, age_catalog_usage=true, schema_version=109
```

### 2.3 Provision Custody Keys, 4-Role Separation & Peer Pinning

Create `0700` key directories outside `$HOME` and mint distinct Ed25519 identities:

```bash
ai-memory identity generate --agent-id "ai:node-a-daemon"
ai-memory identity generate --agent-id "governance-recorder"
ai-memory identity generate --agent-id "governance-judge"
ai-memory identity generate --agent-id "governance-stopper"
ai-memory rules keygen
```

Configure the hardened daemon environment (complete template in `docs/deploy/enterprise-federation.env`):
- `AI_MEMORY_SECURITY_PROFILE=asi-hard` (locks all `32/32` security knobs to hard floor)
- `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` (arms boot-refusal gate on posture drift)
- `AI_MEMORY_PG_AT_REST_ATTESTED=1` (after confirming LUKS / FileVault / KMS encrypted PG volume)
- `AI_MEMORY_MTLS_AGENT_BINDING=enforce` + `AI_MEMORY_MTLS_AGENT_BINDING_MAP=...`
- `AI_MEMORY_FED_CERT_PEER_BINDING=enforce` + `AI_MEMORY_FED_PEER_FINGERPRINTS=...` (SHA-256 server cert pins for every peer in `AI_MEMORY_FED_QUORUM_PEERS`)
- Closed inbound `AI_MEMORY_FED_PEER_ATTESTATION` and closed outbound `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE` maps (bare `"**"` is forbidden and refused at boot)
- Batman Form 5 (`AI_MEMORY_AUTO_CONFIDENCE=1`, `AI_MEMORY_CONFIDENCE_SHADOW=1`, `AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE=1.0`, `AI_MEMORY_CONFIDENCE_DECAY=1`) + Batman Form 7 (`ai-memory rules sign-seed` + `for r in R001 R002 R003 R004; do ai-memory rules enable --id "$r" --sign; done` on the daemon sidecar).

### 2.4 Verify `25/25 PASS` Before Starting

```bash
ai-memory doctor --posture enterprise-federation --json
# Expect: exit code 0, "pass": true, 25/25 checks PASS
```

### 2.5 Dual-Surface Full-Profile MCP + Enterprise Federation Client Wiring

In `v1.0.0`, `ai-memory mcp --profile full` exposes all **`106` tools** + inline Form 2 synchronous atomisation on local SQLite, while Enterprise Federation runs over HTTPS/mTLS + Ed25519 attestation against PostgreSQL 19 (`84/97` HTTP paths PG-supported; `13` un-migrated paths fail closed `501`, and PG writes honestly report `atomise_outcome: "skipped_backend_unsupported"`).

1. **Local `106`-tool Batman-Active MCP surface (`mcp_config.json`):**

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": [
        "--db", "/ABSOLUTE/PATH/TO/local-agent.db",
        "mcp", "--tier", "autonomous", "--profile", "full"
      ],
      "env": {
        "AI_MEMORY_AGENT_ID": "ai:agent-node-a",
        "AI_MEMORY_SECURITY_PROFILE": "asi-hard",
        "AI_MEMORY_WITNESS_KEY_DIR": "/ABSOLUTE/PATH/TO/witness-keys",
        "AI_MEMORY_AUTO_CONFIDENCE": "1",
        "AI_MEMORY_CONFIDENCE_SHADOW": "1",
        "AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE": "1.0",
        "AI_MEMORY_CONFIDENCE_DECAY": "1",
        "AI_MEMORY_PERMISSIONS_MODE": "enforce",
        "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR": "0",
        "AI_MEMORY_SECRET_SCREEN_MODE": "refuse",
        "AI_MEMORY_APPEND_ONLY": "1",
        "AI_MEMORY_DB_SYNCHRONOUS": "FULL"
      }
    }
  }
}
```

2. **Federated PG 19 HTTPS/mTLS + Ed25519 Client Surface:**
   Connect fleet agents to `https://fed-node-a.internal:9443/api/v1/*` using the official shipped SDKs (`pip install ai-memory-mcp` or `npm install @alphaone/ai-memory`) or direct mTLS HTTPS requests with the agent's client certificate, per-agent `X-API-Key` loaded from a mode-`0600` secret file (never inline in config JSON), and Ed25519 request signatures (signed with the reference helper `cargo build --release --example attest_sign` or any Ed25519 signer matching `examples/attest_sign.rs`). For stdio-only MCP harnesses that also want a second `memory-enterprise-fed` MCP tool server, wrap these mTLS + Ed25519 `/api/v1/*` calls in an operator-supplied stdio-to-HTTPS bridge reading its API key from a mode-`0600` file (zero plaintext secrets in `mcp_config.json`).

### 2.6 Enroll Agent Identity via Proof-of-Possession (PoP) & Verify Live

1. Register agent (`POST /api/v1/agents`) and complete the `ai-memory/bind-pubkey/v1` Ed25519 challenge-response (`POST /api/v1/agents/{id}/pubkey/challenge` -> `PUT /api/v1/agents/{id}/pubkey` -> `200 {"bound": true}`).
2. Confirm live verification matrix:
   - `GET /api/v1/health` -> `200`, `"embedder_ready": true`, `"federation_enabled": true`
   - `GET /.well-known/agent-card.json` (with `x-api-key`) -> `200` (Google A2A 1.0 Agent Card; `401` unauthenticated under Posture P1)
   - Signed `POST /api/v1/memories` -> `201` with BLAKE3 `cid` + `768`-dim pgvector embedding
   - Unsigned `POST /api/v1/memories` -> `403 {"code":"ATTESTATION_FAILED"}`
   - `POST /api/v1/kg/query` -> `200` (Apache AGE `memory_graph`)
   - `ai-memory rules check --kind filesystem_write --payload '{"path":"/tmp/x"}' --agent-id verify` -> `refuse` (`R001`)

Deep-dive runbook: [`docs/guides/enterprise-federation-pg19.md`](enterprise-federation-pg19.md). Next step: read the [AI Agent User Guide](ai-agent-user-guide.md) to operate effectively on `ai-memory`.
