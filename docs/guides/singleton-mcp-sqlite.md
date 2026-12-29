<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# Singleton MCP SQLite Deployment Guide (v1.0.2 Patch 2 / v1.0.0 GA)

> **Open Source · Apache License 2.0 · v1.0.2 (Patch 2)** — Licensed under [Apache-2.0](../../LICENSE) ([NOTICE](../../NOTICE) · [SECURITY.md](../../SECURITY.md)). Security controls operate only when properly provisioned and operated; see [What's New in v1.0.2 (Patch 2) & v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html).

This guide takes you from zero to a hardened, production-ready **Singleton MCP SQLite** deployment of `ai-memory` at **v1.0.2 (Patch 2)** (zero-migration drop-in over **v1.0.0 GA**, schema `v109`, `56` SQLite tables): one operator, one host, local SQLite storage, MCP stdio client integration, at-rest encryption, signed writes with audit-head witnessing, automated `VACUUM INTO` backups with crash-safe verified restore, and `ai-memory doctor` diagnostics.

- Need every `config.toml` key, type, default, and env override across all 31 sections (194 accepted leaf keys)? See the [Complete `config.toml` Reference](../CONFIGURATION.md).
- Need the complete catalog of all 106 MCP tools, 111 HTTP routes, and 99/101 CLI subcommands? See the [Complete v1.0.0 GA Surface Reference](../REFERENCE-V1.0.0-SURFACE.md).
- Scaling to a multi-node fleet with PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 and mTLS federation? See the [Enterprise Federation Deployment Guide](enterprise-federation-pg19.md).

---

## Table of Contents

1. [Architecture & When to Choose Singleton SQLite](#1-architecture--when-to-choose-singleton-sqlite)
2. [Installation & Feature Flags](#2-installation--feature-flags)
3. [Production `config.toml` Setup](#3-production-configtoml-setup)
4. [MCP Client Wiring (`ai-memory install`)](#4-mcp-client-wiring-ai-memory-install)
5. [Choosing `--profile core` vs `--profile full`](#5-choosing---profile-core-vs---profile-full)
6. [At-Rest Encryption: SQLCipher vs App-Level Envelope Encryption](#6-at-rest-encryption-sqlcipher-vs-app-level-envelope-encryption)
7. [Signed Writes & Audit-Head Witnessing](#7-signed-writes--audit-head-witnessing)
8. [Automated `VACUUM INTO` Backup & Verified Restore](#8-automated-vacuum-into-backup--verified-restore)
9. [Anti-Poisoning, Cost Telemetry & Incident Recovery](#9-anti-poisoning-cost-telemetry--incident-recovery)
10. [Diagnostics with `ai-memory doctor`](#10-diagnostics-with-ai-memory-doctor)
11. [Production Go-Live Checklist](#11-production-go-live-checklist)

---

## 1. Architecture & When to Choose Singleton SQLite

In the **`singleton`** deployment shape (`[deployment] shape = "singleton"`), `ai-memory` runs locally over **MCP stdio** (`ai-memory mcp`, which is structurally SQLite-only per `#1675`) backed by a single embedded SQLite database file (schema `v109`, `56` tables including `memories_fts` FTS5, WAL mode, 256 MiB default `PRAGMA mmap_size`). Across all `106` MCP tools (`54` read-only / `52` mutating), `ai-memory stop` can freeze all `52` mutating tools (including `memory_skill_export`) while keeping all `54` read-only tools live.

Choose Singleton SQLite when:

- One operator or workstation runs one or more local AI coding agents (Claude Code, Claude Desktop, Codex CLI, Cursor, Cline, Continue, Windsurf, OpenClaw, Grok CLI, Gemini CLI).
- You want zero external database services, single-file durability, and millisecond local recall.
- You do not need cross-host replication, mTLS peer meshes, or multi-tenant PostgreSQL/Apache AGE graph storage.

Under `singleton`, you can still opt into full workstation hardening: at-rest encryption, Ed25519 agent attestation, audit-head witnessing, `PRAGMA synchronous = FULL`, and operator-signed `VACUUM INTO` backups.

---

## 2. Installation & Feature Flags

### 2.1 Build from Source (Rust `1.100.1` Toolchain / `MSRV 1.98`)

Standard SQLite build (`default` enables `sqlite-bundled`; local embeddings, HNSW, TLS, federation, and MCP are compiled in unconditionally — there is no `--features embed-*` or `--features federation` flag):

```bash
cargo build --release --locked
install -m 0755 target/release/ai-memory "$HOME/.local/bin/ai-memory"
```

Whole-database SQLCipher build (adds `--features sqlcipher` for full SQLite file encryption via `--db-passphrase-file`):

```bash
cargo build --release --locked --features sqlcipher
install -m 0755 target/release/ai-memory "$HOME/.local/bin/ai-memory"
```

Verify the installed binary, compiled Cargo feature flags, and schema/deployment posture:

```bash
ai-memory --version
ai-memory features
ai-memory config show
```

### 2.2 Prepare Dedicated Directories

Store the database, logs, audit trail, backups, and secrets under explicit directories with restrictive permissions (`0700`):

```bash
mkdir -p "$HOME/.config/ai-memory"
mkdir -p "$HOME/.local/share/ai-memory"
mkdir -p "$HOME/.local/state/ai-memory/logs"
mkdir -p "$HOME/.local/state/ai-memory/audit"
mkdir -p "$HOME/.local/share/ai-memory/backups"
chmod 0700 "$HOME/.config/ai-memory" "$HOME/.local/share/ai-memory" "$HOME/.local/share/ai-memory/backups"
```

---

## 3. Production `config.toml` Setup

Create `~/.config/ai-memory/config.toml` using the canonical `schema_version = 2` sectioned layout.

- If you have local Ollama running (`http://localhost:11434`), use `tier = "semantic"` with `nomic-embed-text-v1.5` (no GPU required for keyword or API-backed embeddings).
- If you have no local model server, either switch `tier = "keyword"` (pure FTS5, zero external calls) or point `[embeddings]` at an HTTPS OpenAI-compatible API endpoint with `api_key_env` or `api_key_file` (mode `0400`).

```toml
schema_version = 2

tier = "semantic"
db   = "~/.local/share/ai-memory/ai-memory.db"

[deployment]
shape = "singleton"

[mcp]
profile                 = "core"
profile_hint_in_errors  = false
single_tenant_trust_all = false

[embeddings]
backend          = "ollama"
base_url         = "http://localhost:11434"
model            = "nomic-embed-text-v1.5"
backfill_batch   = 100
backfill_on_boot = "background"

[storage]
default_namespace             = "global"
archive_on_gc                 = true
db_mmap_size_bytes            = 268435456
append_only                   = false
lineage_dag                   = true
consolidate_tombstone_sources = true

[security]
secret_screen_mode = "refuse"

[permissions]
mode = "enforce"

[capabilities]
enabled = true

[boot]
enabled       = true
redact_titles = false

[logging]
enabled         = true
path            = "~/.local/state/ai-memory/logs/"
level           = "info"
rotation        = "daily"
max_files       = 14
retention_days  = 90
structured      = false
filename_prefix = "ai-memory.log"

[audit]
enabled                     = true
path                        = "~/.local/state/ai-memory/audit/"
schema_version              = 1
redact_content              = true
hash_chain                  = true
append_only                 = true
retention_days              = 90
attestation_cadence_minutes = 0
```

Lock down permissions and validate the file through the exact fail-closed loader used at boot:

```bash
chmod 0600 "$HOME/.config/ai-memory/config.toml"
ai-memory config check
ai-memory config show --effective --provenance
```

Expected result: `ai-memory config check` exits `0` with zero unknown keys and zero deprecation warnings.

---

## 4. MCP Client Wiring (`ai-memory install`)

`ai-memory install <target>` wires MCP stdio clients cleanly. **Dry-run is the default**; pass `--apply` to write changes, `--uninstall --apply` to revert, `--config <PATH>` to override the client config path, and `--binary <PATH>` to pin an explicit binary path.

### 4.1 Supported Targets (`src/cli/install.rs`)

| Target | Default Client Config Path | Notes |
|---|---|---|
| `claude-code` | `~/.claude/settings.json` | Supports `--hook pretool` (`PreToolUse` policy gate), `--hook capture` (`Stop` turn-capture hook), and `--force`. |
| `claude-desktop` | macOS/Windows default (`--config` on Linux) | Writes `--profile core`. |
| `codex` | `--config <PATH>` (required) | Writes `--profile core`. |
| `cursor` | `~/.cursor/mcp.json` | Standard MCP JSON entry. |
| `cline` | Client default (`--config` to override) | Standard MCP JSON entry. |
| `continue` | `~/.continue/config.json` | Writes under `experimental.modelContextProtocolServers`. |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | Standard MCP JSON entry. |
| `openclaw` | Client default (`--config` to override) | Standard MCP JSON entry. |
| `grok-cli` | `--config <PATH>` (required) | Writes `--profile core`. |
| `gemini-cli` | `--config <PATH>` (required) | Writes `--profile core`. |

Preview and apply for Claude Code (including optional `PreToolUse` and `Stop` hooks):

```bash
ai-memory install claude-code --binary "$HOME/.local/bin/ai-memory"
ai-memory install claude-code --binary "$HOME/.local/bin/ai-memory" --apply
ai-memory install claude-code --hook pretool --apply
ai-memory install claude-code --hook capture --apply
```

Preview and apply for Cursor or Codex CLI:

```bash
ai-memory install cursor --binary "$HOME/.local/bin/ai-memory" --apply
ai-memory install codex --config "$HOME/.codex/config.toml" --binary "$HOME/.local/bin/ai-memory" --apply
```

### 4.2 Manual MCP Client Configuration

For any MCP stdio client, wire `ai-memory mcp` explicitly with a stable `AI_MEMORY_AGENT_ID` (avoiding ambiguous anonymous callers):

```json
{
  "mcpServers": {
    "ai-memory": {
      "command": "/usr/local/bin/ai-memory",
      "args": ["mcp", "--profile", "core"],
      "env": {
        "AI_MEMORY_AGENT_ID": "ai:claude@workstation"
      }
    }
  }
}
```

> **Handshake safety:** `[embeddings].backfill_on_boot` defaults to `"background"`, so `ai-memory mcp` completes the MCP `initialize` handshake immediately even if there is an embedding backlog. Do not switch to `"blocking"` if your MCP client enforces a tight startup timeout.

---

## 5. Choosing `--profile core` vs `--profile full`

Resolution precedence for the MCP tool surface:

```text
CLI --profile  >  AI_MEMORY_PROFILE env  >  [mcp].profile in config.toml  >  "core" (default)
```

### 5.1 Exact v1.0.0 Tool Surface (`src/profile.rs`)

| Profile | Advertised Entries | Included Families | Best For |
|---|---:|---|---|
| **`core`** *(default)* | **7** family tools + **1** `memory_capabilities` bootstrap | `core` (`memory_store`, `memory_recall`, `memory_list`, `memory_get`, `memory_search`, `memory_load_family`, `memory_smart_load`) + `memory_capabilities` | Everyday interactive coding sessions where minimizing system-prompt token overhead matters. Agents can expand additional families on demand via `memory_capabilities --include-schema family=<name>`. |
| **`graph`** | **19** tools + `memory_capabilities` | `core` (7) + `graph` (12) | Knowledge-graph linking, traversal, and temporal queries. |
| **`admin`** | **21** tools + `memory_capabilities` | `core` (7) + `lifecycle` (6) + `governance` (8) | Operator maintenance, TTL/promotion lifecycle, and governance inspections. |
| **`power`** | **59** tools + `memory_capabilities` | `core` (7) + `power` (52) | Autonomous consolidation, reflection, corroboration (`memory_corroborate`), live cost queries (`memory_cost`), contradictions, and deep synthesis. |
| **`full`** | **106** advertised entries (**105** callable tools + **1** `memory_capabilities`) | All 8 families: `core` (7), `lifecycle` (6), `graph` (12), `governance` (8), `power` (52), `meta` (6, includes `memory_capabilities`), `archive` (4), `other` (11) | Power users, automation agents, or workflows that need every tool immediately visible without dynamic expansion. |
| **Custom** | Variable (`core` always included) | Comma-separated lowercase family names, e.g. `--profile core,graph,archive` | Tailored workflows (case-sensitive lowercase; unknown names fail closed). |

### 5.2 Measuring Exact Token Cost

Measure the real `cl100k_base` schema token cost of each profile before committing to `--profile full`:

```bash
ai-memory doctor --tokens --profile core
ai-memory doctor --tokens --profile full
ai-memory doctor --tokens --profile full --raw-table
```

To restrict which agents may dynamically expand families under `--profile core`, configure `[mcp.allowlist]` in `config.toml`:

```toml
[mcp]
profile = "core"
profile_hint_in_errors = false

[mcp.allowlist]
"ai:claude@workstation" = ["core", "graph", "archive"]
"*"                     = ["core"]
```

---

## 6. At-Rest Encryption: SQLCipher vs App-Level Envelope Encryption

`ai-memory` provides two distinct at-rest encryption controls. Understand both before choosing one (or combining them):

| Control | Scope | Activation | Key Management & Operational Trade-Off |
|---|---|---|---|
| **Whole-Database SQLCipher** | Entire SQLite file (pages, metadata, indexes, FTS, WAL) | Build with `--features sqlcipher` **and** pass `--db-passphrase-file <PATH>` (mode `0400`) or `AI_MEMORY_DB_PASSPHRASE` | Protects metadata and FTS indexes on disk. **Honest v1.0.0 limitation (`src/config/shape.rs`):** SQLCipher has **no** in-product `PRAGMA rekey` rotation path; rotating a SQLCipher passphrase requires exporting/migrating to a freshly encrypted database. |
| **App-Level Envelope Encryption** | Per-row `memory.content` sealed with ChaCha20-Poly1305 (`0x02` per-agent HKDF+AAD, `0x03` per-record DEK crypto-erasable, `0x04` erased tombstone, `0x05` E2E scope envelope crypto-erasable) or post-quantum Envelope v3 ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM (`0x06` per-record DEK crypto-erasable); `0x03`, `0x05`, and `0x06` support crypto-erase | `[encryption] at_rest = true` in `config.toml` **or** `AI_MEMORY_ENCRYPT_AT_REST=1` | Works on standard SQLite and PostgreSQL builds without SQLCipher. Requires safeguarding your X25519 / ML-KEM-1024 key material in the key directory — a lost key makes sealed `content` unrecoverable. |

### 6.1 Enabling Whole-DB SQLCipher Safely

Generate a strong passphrase into a `0400` file stored **outside** the database backup directory (never pass secrets on command-line arguments):

```bash
umask 077
mkdir -p "$HOME/.config/ai-memory-secrets"
chmod 0700 "$HOME/.config/ai-memory-secrets"
openssl rand -base64 32 > "$HOME/.config/ai-memory-secrets/db.passphrase"
chmod 0400 "$HOME/.config/ai-memory-secrets/db.passphrase"
```

Pass `--db-passphrase-file` to `ai-memory mcp` and CLI commands (`--db-passphrase-file` reads the passphrase once into process-private memory and never exports it to `/proc/<pid>/environ`):

```json
{
  "mcpServers": {
    "ai-memory": {
      "command": "/usr/local/bin/ai-memory",
      "args": [
        "--db-passphrase-file",
        "/path/to/db.passphrase",
        "mcp",
        "--profile",
        "core"
      ],
      "env": {
        "AI_MEMORY_AGENT_ID": "ai:claude@workstation"
      }
    }
  }
}
```

### 6.2 Enabling App-Level Content Encryption

Add the `[encryption]` block to `~/.config/ai-memory/config.toml` (or export `AI_MEMORY_ENCRYPT_AT_REST=1`):

```toml
[encryption]
at_rest = true
```

Back up your key directory securely in an offline escrow before sealing production data.

---

## 7. Signed Writes & Audit-Head Witnessing

Even on a single workstation, cryptographic write attribution and audit-head witnessing prove that memories were written by your enrolled agent key and that the audit chain has not been silently truncated or rewritten.

### 7.1 Generate an Agent Ed25519 Keypair & Enforce Signed Writes

By default, keys live in `<config-dir>/ai-memory/keys` (mode `0700`); for production key separation off `$HOME`, configure the dedicated key-directory environment variable documented in [CLI Reference](../CLI_REFERENCE.md) and [Admin Guide](../ADMIN_GUIDE.md).

Generate an Ed25519 keypair for your workstation agent:

```bash
ai-memory identity generate "ai:claude@workstation"
```

To refuse unsigned direct writes on every surface (MCP, CLI, HTTP), set:

```bash
export AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1
```

For power-loss durability on every SQLite commit (per-commit `fsync`), also set:

```bash
export AI_MEMORY_DB_SYNCHRONOUS=FULL
```

### 7.2 Provision an Audit-Head Witness

An audit-head witness co-signs the audit chain head with a separate Ed25519 key (`audit-witness.priv` / `audit-witness.pub`) stored in its own `0700` directory (`AI_MEMORY_WITNESS_KEY_DIR`) so tampering with the database alone cannot forge a consistent audit head.

Provision the witness directory, enroll the witness key, and export the public key (`AI_MEMORY_WITNESS_PUBKEY`, base64url-no-pad 32-byte key) with fail-closed enforcement (`AI_MEMORY_REQUIRE_WITNESS=1`):

```bash
mkdir -p "$HOME/.local/share/ai-memory-witness"
chmod 0700 "$HOME/.local/share/ai-memory-witness"
```

Once `audit-witness.priv` and `audit-witness.pub` are provisioned in `AI_MEMORY_WITNESS_KEY_DIR` (see [Audit Trail Security Architecture](../security/audit-trail.md) for witness key generation and verification workflows), enable fail-closed witness verification:

```bash
export AI_MEMORY_WITNESS_KEY_DIR="$HOME/.local/share/ai-memory-witness"
export AI_MEMORY_WITNESS_PUBKEY="<base64url-no-pad-32-byte-pubkey>"
export AI_MEMORY_REQUIRE_WITNESS=1
```

Verify the full hash chain and witness signatures at any time:

```bash
ai-memory verify-audit-trail
```

---

## 8. Automated `VACUUM INTO` Backup & Verified Restore

> **Do not confuse `ai-memory export` with `ai-memory backup`.** `ai-memory export` produces a portable JSON view (even `--full` omits offloaded blobs and key history). Always use `ai-memory backup` for disaster recovery.

### 8.1 How `ai-memory backup` Works (`src/cli/backup.rs`)

- Runs SQLite `VACUUM INTO` into a private staged file (`NoFollowStage`) without blocking readers, then atomically publishes `ai-memory-<YYYY-MM-DDTHHMMSSZ>.db`.
- Writes a sidecar `<stem>.manifest.json` containing the SHA-256 digest, byte size, `source_db`, version, `created_at`, `backend` (`"sqlite"`), and an Ed25519 operator signature whenever `operator.key` is provisioned.
- Retention (`--keep N`, default `48`; `0` disables rotation) counts **only** operator-signed verified manifests ordered by signed `created_at` — unverified or foreign files in the backup directory are never deleted.

Run an immediate manual backup:

```bash
ai-memory backup --to "$HOME/.local/share/ai-memory/backups" --keep 48
```

If using SQLCipher, pass `--db-passphrase-file`:

```bash
ai-memory --db-passphrase-file "$HOME/.config/ai-memory-secrets/db.passphrase" backup --to "$HOME/.local/share/ai-memory/backups" --keep 48
```

### 8.2 Automate Hourly Backups with a systemd User Timer

Create `~/.config/systemd/user/ai-memory-backup.service`:

```ini
[Unit]
Description=ai-memory SQLite VACUUM INTO backup

[Service]
Type=oneshot
ExecStart=%h/.local/bin/ai-memory backup --to %h/.local/share/ai-memory/backups --keep 48
```

Create `~/.config/systemd/user/ai-memory-backup.timer`:

```ini
[Unit]
Description=Hourly ai-memory SQLite backup

[Timer]
OnCalendar=hourly
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and test the timer:

```bash
systemctl --user daemon-reload
systemctl --user enable --now ai-memory-backup.timer
systemctl --user start ai-memory-backup.service
systemctl --user status ai-memory-backup.timer
```

### 8.3 Crash-Safe Verified Restore (`ai-memory restore`)

`ai-memory restore` verifies:

1. Manifest Ed25519 signature (tampered signatures are rejected unconditionally; `--allow-unsigned-manifest` and `--skip-verify` are refused under `asi-hard`).
2. SHA-256 digest of the snapshot file against the manifest.
3. Backend match (`sqlite`), schema version compatibility, and SQLite `integrity_check`.

It then executes the crash-safe publish sequence (`src/cli/backup.rs`): stages and fsyncs the verified replacement -> acquires an exclusive lock on the live DB -> checkpoints WAL -> copies the old DB aside as a rollback copy -> **removes live `-wal`, `-shm`, and `-journal` sidecars BEFORE publishing** (refusing to publish if any sidecar cannot be unlinked, preventing stale WAL replay) -> fsyncs the directory -> atomically publishes the replacement -> fsyncs the directory again.

Always stop active MCP clients or daemons holding the database before restoring, then run:

```bash
ai-memory restore --from "$HOME/.local/share/ai-memory/backups" --latest
```

For non-interactive scripts or `--json` output, pass `--yes` (required when stdin is not a TTY):

```bash
ai-memory restore --from "$HOME/.local/share/ai-memory/backups" --latest --yes --json
```

To restore a specific snapshot by filename stem:

```bash
ai-memory restore --from "$HOME/.local/share/ai-memory/backups" --snapshot ai-memory-2026-12-06T100000Z
```

Test a non-destructive restore drill into a separate path to verify your backup pipeline end-to-end without touching production:

```bash
ai-memory --db "$HOME/.local/share/ai-memory/restore-drill.db" restore --from "$HOME/.local/share/ai-memory/backups" --latest --yes
ai-memory --db "$HOME/.local/share/ai-memory/restore-drill.db" doctor
rm -f "$HOME/.local/share/ai-memory/restore-drill.db"
```

---

## 9. Anti-Poisoning, Cost Telemetry & Incident Recovery

Even on a single workstation running multiple local coding agents against one SQLite store, v1.0.0 GA includes deterministic anti-poisoning, cost visibility, and incident-containment controls:

- **Offline contradiction detection (`[decision]`):** Defaults to `provider = "heuristic"` (`abstain_threshold = 0.65`, `timeout_ms = 5000`) — no external LLM required — with opt-in `conserve: true` on `memory_detect_contradiction` / HTTP `POST /api/v1/memories/detect-contradiction` to persist `contradicts` links and soft-loser penalties.
- **Swarm circuit breakers (`[swarm_guard]`) & multi-writer corroboration (`[corroboration]`):** Opt-in on `singleton` (enabled by default on enterprise shapes). Enable `[swarm_guard]` to cap runaway write velocity, token burn, recall fanout, and contradiction storms (`429 SWARM_GUARD_TRIPPED` / optional `auto_record_stop`); enable `[corroboration]` (`cap_non_operator_writes = true`, `require_corroboration = 2`) to clamp non-operator writes and require independent corroboration (`memory_corroborate`).
- **Per-DISTINCT-reader recall weighting & honest confidence:** Default-source rows and uncorroborated bare `Claim` rows cap effective recall weight at neutral `0.5` (never `Confirmed`), and `fold_recall_accesses` counts only new distinct attributed readers (1 agent recalling a row 50x adds at most `+1`; anonymous reads add `0`).
- **Safe imports, cascade invalidation, rewind & decontamination:** Quarantine unverified imported rows (`ai-memory import --quarantine-unverified`), cascade KG invalidation (`ai-memory kg-invalidate --cascade`, plus `AI_MEMORY_AUTO_CONTAMINATE_LINKS`), unwind cascades up to `256` hops (`ai-memory swarm-rewind --auto-freeze-routines`), atomically decontaminate verified subtrees with an operator signing key (`ai-memory quarantine release <id> --subtree --operator-key <path>`), and engage emergency write-or-read freezes (`ai-memory stop` / `ai-memory stop --freeze-reads` / HTTP `POST /api/v1/admin/record-stop`, returning canonical sanitized `503 RECORD_STOPPED` when stopped).

Query live token and advisory/attributed micro-USD cost by namespace or lineage (rate tunable via `AI_MEMORY_COST_MICRO_USD_PER_1K_TOKENS`, default `10000` = `$0.01` per 1,000 tokens; MCP `memory_cost` remains live under record-stop):

```bash
ai-memory cost --all-namespaces --json
ai-memory cost --namespace global
ai-memory import --quarantine-unverified < export.json
```

---

## 10. Diagnostics with `ai-memory doctor`

`ai-memory doctor` inspects configuration resolution, SQLite integrity and schema version (`v109`), embedding/LLM reachability, permissions posture, hooks, and token budgets.

Run a full local diagnostic report (human-readable or JSON):

```bash
ai-memory doctor
ai-memory doctor --json
```

Audit MCP schema token cost or hook backpressure configuration:

```bash
ai-memory doctor --tokens --profile core
ai-memory doctor --hooks
```

If an older binary or external tool ever stamped a fabricated future schema version on a SQLite file, `ai-memory doctor --repair-schema-version <N>` takes a `VACUUM INTO` snapshot first and restamps the version safely (SQLite only; refused on PostgreSQL).

---

## 11. Production Go-Live Checklist

Before relying on your Singleton MCP SQLite deployment for daily work, confirm every item passes:

1. `ai-memory config check` exits `0` (valid `schema_version = 2`, zero unknown keys).
2. `ai-memory config show --effective --provenance` matches your intended `db`, `[mcp].profile`, `[embeddings]`, `[security].secret_screen_mode = "refuse"`, and `[permissions].mode = "enforce"`.
3. `ai-memory doctor` reports clean database health at schema `v109`, reachable embedder (or intentional `keyword` tier), and expected MCP token cost.
4. At-rest encryption choice is active and keys/passphrase files (`0400`) are backed up offline separately from database backups.
5. Agent Ed25519 identity is generated (`ai-memory identity generate`) and `ai-memory verify-audit-trail` passes.
6. Automated `ai-memory backup` timer is enabled and a full restore drill into a separate file succeeded with `ai-memory doctor`.

### Performance Tuning Reference (`#10728`)

On quiet bare metal (`v1.0.1`), Singleton SQLite delivers `5.46 ms` / `19.89 ms` 1K/10K recall P95 on Linux (`2.56 ms` / `9.83 ms` on Apple Silicon) with `88.98 MiB` / `246.04 MiB` daemon RSS (`34.3K tokens/sec` BEAM ingest). For long multi-year conversation threads, size `budget_tokens` (`8,000–12,000`), keep local offline embeddings pointed at `HF_HOME` + `HF_HUB_OFFLINE=1` (`~32.5 ms/store`, `~36.3 ms/recall`, `$0` API cost), and use `force: true` for dated preference updates under `semantic` mode. See [Performance Tuning Guide](performance-tuning.md) and [Reproducible Benchmark Suite](../benchmarks/v1.0.0-ga-benchmark-suite.md).

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
