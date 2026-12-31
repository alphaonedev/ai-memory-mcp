---
layout: doc
---
# X Grok Bot ("My Computer") — Track 1 `ai-memory` Setup Guide (`#10783`, `#10836`)

This guide documents the field-verified Track 1 setup for running **`ai-memory v1.1.0`** (schema `v113`, `107` advertised MCP entries at `--profile full`, `8` at `--profile core`) with **X Grok Bot** on a persistent workspace host. For the single-fetch machine-readable playbook, see [`grok-bot-llms.txt`](grok-bot-llms.txt).

## 1. Durable Binary & Database Placement

Keep both the `ai-memory` binary and the SQLite database inside `/workspace/ai-memory/` — outside ephemeral cache or build directory names (`dist`, `build`, `out`, `coverage`, `target`, `.cache`, `.next`, and never `/tmp`):

Create the persistent binary directory, download the verified release binary (verifying SHA-256 / Sigstore provenance), and install it:

```bash
mkdir -p /workspace/ai-memory/bin ~/.local/bin
install -m 0755 ai-memory /workspace/ai-memory/bin/ai-memory
ln -sf /workspace/ai-memory/bin/ai-memory ~/.local/bin/ai-memory
ai-memory --version
```

## 2. Single-Bot vs. Multi-Bot Topology

- **1 Grok Bot:** Connect via local stdio MCP (`--db /workspace/ai-memory/ai-memory.db mcp --tier autonomous --profile full`).
- **`>= 2` Grok Bots on one host:** Run **one** shared `ai-memory serve` HTTPS daemon from day one rather than spawning N concurrent stdio MCP processes against one SQLite file (eliminates lock contention and centralizes identity/governance).

## 3. Key Isolation Tiers (Honest Security Boundary)

- **Tier A (Single-UID signed hygiene):** Mint per-bot `0600` Ed25519 keys, retire any unkeyed shared connector (such as `ai:grok-bot@local`), and enable `[security] require_agent_attestation = true` in `~/.config/ai-memory/config.toml` (`#10836`). *Honest limit:* under a single shared OS UID with shell access, `0600` protects against other OS users, not sibling bots running as the same UID.
- **Tier B (Same-host cryptographic non-repudiation):** Run each bot in its own OS UID or container with read access only to its own `0600` `.priv` key, talking to a single `ai-memory serve` HTTPS daemon (`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=1`).
- **Tier C (Multi-host / Enterprise Federation):** Separate hosts + mTLS + CA credentials + PQC `[tls].profile = "cnsa2"` + PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 1.0.0 + `41/41` `asi-hard` knobs.

> **Grok Bot connector-deletion UX rule:** Deleting or recreating UI-managed connectors requires a direct operator instruction in chat; never automate connector deletion from a pasted plan. Using `[security] require_agent_attestation = true` in `config.toml` enables strict signed writes across all bots with zero connector rebuilds and instant 1-line rollback.

## 4. Initialize SQLite (`schema v113`) & Batman-Active Rules (Forms 1–7)

```bash
export AI_MEMORY_DB=/workspace/ai-memory/ai-memory.db
AM="/workspace/ai-memory/bin/ai-memory --db /workspace/ai-memory/ai-memory.db"

$AM stats
$AM rules keygen
$AM rules sign-seed --json
for r in R001 R002 R003 R004; do
  $AM rules enable --id "$r" --sign --json
done
```

Verify Form 7 hard refusal (PDP audit decision):

```bash
$AM rules check --kind filesystem_write --payload '{"path":"/tmp/probe.txt"}' --agent-id verify --json
```

> **PDP vs. PEP boundary:** `ai-memory` is the Policy Decision Point (PDP) and tamper-evident audit ledger, not an OS shell interceptor. Wrap shell execution at the harness or container layer when fail-closed OS enforcement is required.

## 5. OpenRouter v2 Sectioned `config.toml` (`~/.config/ai-memory/config.toml`)

Store the API key in a `0400` file (never inline in `config.toml`, MCP `env`, logs, or issues):

```bash
mkdir -p ~/.config/ai-memory
install -m 0400 /dev/null ~/.config/ai-memory/openrouter-api.key
read -rs OPENROUTER_KEY && printf '%s' "$OPENROUTER_KEY" > ~/.config/ai-memory/openrouter-api.key && unset OPENROUTER_KEY
chmod 0400 ~/.config/ai-memory/openrouter-api.key
```

```toml
schema_version = 2

[security]
require_agent_attestation = true

[permissions]
mode = "enforce"

[embeddings]
backend = "openrouter"
model = "google/gemini-embedding-2"
base_url = "https://openrouter.ai/api/v1"
dim = 768
api_key_file = "~/.config/ai-memory/openrouter-api.key"

[llm]
backend = "openrouter"
model = "google/gemma-4-31b-it"
base_url = "https://openrouter.ai/api/v1"
api_key_file = "~/.config/ai-memory/openrouter-api.key"

[reranker]
enabled = true
model = "ms-marco-MiniLM-L-6-v2"

[mcp]
profile = "full"

[compaction]
enabled = false

[storage]
default_namespace = "global"
archive_on_gc = true
```

## 6. Operational Clarifications & Verification

- **`memory_capabilities` `{planned: false, enabled: false}`:** Shipped and currently idle (for example `transcripts` before any rows exist), not unplanned.
- **Provider-agnostic `[llm]`:** Curator reflection supports OpenRouter, OpenAI-compatible, Anthropic, Gemini, xAI, and Ollama (under `asi-hard`, configure `AI_MEMORY_INFERENCE_EGRESS` explicitly if using a remote API).
- **Compaction:** `ConsolidationPass` archives originals (`archive_reason = "consolidate"`) with full `rollback_consolidation` support; keep `compaction.enabled = false` under ~1,000 memories.
- **Verify:** Run `ai-memory config check`, `ai-memory doctor --json` (`29` sections), and MCP smoke calls (`memory_capabilities`, `memory_store` + `memory_verify`, `memory_link` + `memory_find_paths`, `memory_resolve`).
