---
layout: doc
---
# Admin Guide

> **Upgrading to v1.0.1 (Patch 1) / v1.0.0 GA?** Read [`v1.0.0/release-notes.md`](v1.0.0/release-notes.html) and [What's New in v1.0.1 (Patch 1) & v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html) **before** upgrading (`v1.0.1` is a zero-migration schema `v109` drop-in over `v1.0.0`; run `ai-memory config check` first — v1.0.x refuses unknown `config.toml` keys and serves HTTPS/TLS only). Upgrading from v0.6.x? Also read [`MIGRATION_v0.7.md`](MIGRATION_v0.7.html) (covers the G1 namespace-inheritance fix, [`attested-cortex` RFC](v0.7/rfc-attested-cortex.html), [v0.7 compatibility matrix](v0.7/compatibility-matrix.html), and [canonical phrasings](v0.7/canonical-phrasings.html)).

`ai-memory` is an open-source (Apache License 2.0), AI-agnostic memory management substrate. It works with **any MCP-compatible AI client** -- including Claude AI, OpenAI ChatGPT, xAI Grok, Gemini, Meta Llama, and others. The HTTP API and CLI are completely platform-independent.

**Key features for admins (v1.1.0 / schema v113):** no memory content in context until recall (replaces built-in auto-memory; the MCP tool schemas still cost a fixed per-request budget), TOON compact default response format (pipe-delimited output; mechanically held `< 65%` of JSON bytes on the pinned 5-memory fixture in `crates/ai-memory-core/src/toon/tests.rs`), MCP prompts for proactive AI behavior (`recall-first`, `memory-workflow`), 4 feature tiers (keyword → autonomous, with provider-agnostic `[llm]` backends — OpenRouter, OpenAI-compatible, Anthropic, Gemini, xAI, Ollama, subject to `AI_MEMORY_INFERENCE_EGRESS`), PQC Phases 1–4 (`aws-lc-rs`, `[tls].profile = "cnsa2"`, Envelope v3 `ML-KEM-1024 + AES-256-GCM`, `ML-DSA-87`, CBOM), Ed25519 write & link attestation (`[security].require_agent_attestation = true`), Native A2A 1.0 SSE push & JCS+JWS AgentCard (`#10813`), M-13 anti-echo/Sybil quorum (`#10765`/`#10806`), Continuity Core (`#10835`–`#10843`, `#10816`, `#10817`), a **22-event hook pipeline** (10 wired in production; 12 post/notify variants unwired — see [`hook-pipeline.md`](hook-pipeline.html)), sidechain transcripts, certified **PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0** backend, capabilities v3 (`planned: false` indicates an already-shipped feature, idle when `enabled: false`), enforcing permissions, **41 pinned `asi-hard` knobs**, **29 `ai-memory doctor` sections**, and **25 `ai-memory doctor --posture enterprise-federation` checks**. Note on compaction: `ConsolidationPass` archives originals (`archive_reason = "consolidate"`) with full `rollback_consolidation` support rather than erasing audit history (recommended: keep `compaction.enabled = false` under ~1,000 memories). Global line coverage is held above the **≥90.0% project floor** (`coverage/thresholds.toml`); historical baselines live on the [evidence page](https://alphaonedev.github.io/ai-memory-mcp/evidence.html) and in `CHANGELOG.md`.

> **Maturity framing (v1.0.1 Patch 1 / v1.0.0 GA).** **Singleton local-first MCP SQLite** (T1/T2 in the [architectures matrix](https://alphaonedev.github.io/ai-memory-mcp/architectures.html)) and **Enterprise Federation on PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0** are **GA (`v1.0.1` Patch 1)** (certified in-PR via `cert-postgres-age.yml` and 25 machine-verified posture checks; 84 of 97 HTTP paths PG-supported and 13 fail-closed `501`, while `ai-memory mcp` stdio remains SQLite-only). Secure defaults are ON since v1.0.0 GA: daemon listeners serve HTTPS/TLS only (zero-plaintext), `permissions.mode` defaults to `enforce`, HTTP direct-write agent attestation defaults ON, and federation envelope/write/signal signatures, nonces, and peer enrollment default ON. See [What's New in v1.0.1 (Patch 1) & v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html) and the [evidence page](https://alphaonedev.github.io/ai-memory-mcp/evidence.html) for exact scope boundaries.

## Deployment Options

### MCP Server (Recommended)

The simplest deployment is as an MCP tool server. No daemon process to manage -- your AI client spawns the process on demand. MCP (Model Context Protocol) is an open standard supported by multiple AI platforms.

Below is an example for **Claude Code** (user scope: merge `mcpServers` into `~/.claude.json`; or project scope: `.mcp.json` in project root). Other MCP-compatible clients have their own configuration locations — consult your platform's documentation.

```json
{
  "mcpServers": {
    "memory": {
      "command": "ai-memory",
      "args": ["--db", "~/.claude/ai-memory.db", "mcp", "--tier", "semantic"]
    }
  }
}
```

> **Claude Code note:** MCP server configuration does **not** go in `settings.json` or `settings.local.json` -- those files do not support `mcpServers`.

The MCP server:
- Starts when your AI client opens a session
- Communicates over stdio (JSON-RPC) -- the standard MCP transport
- Stops when the session ends
- Uses the same SQLite database as the CLI and HTTP daemon
- Correctly skips all JSON-RPC notifications (no response sent)
- Works with any MCP-compatible client, not just Claude Code

### Standalone (Development)

Run the HTTP daemon directly in the foreground:

```bash
ai-memory --db /path/to/ai-memory.db serve
```

The daemon listens on `127.0.0.1:9077` by default and exposes 111 HTTP route registrations (97 unique URL paths) (canonical count on the [evidence page](https://alphaonedev.github.io/ai-memory-mcp/evidence.html)).

### Systemd (Production HTTP Daemon)

```bash
sudo tee /etc/systemd/system/ai-memory.service > /dev/null << 'EOF'
[Unit]
Description=AI Memory Daemon
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ai-memory --db /var/lib/ai-memory/ai-memory.db serve
Restart=on-failure
RestartPreventExitStatus=75
RestartSec=5
Environment=RUST_LOG=info,tower_http=info

# Graceful shutdown: checkpoints WAL before exit
KillSignal=SIGINT
TimeoutStopSec=90

[Install]
WantedBy=multi-user.target
EOF

sudo mkdir -p /var/lib/ai-memory
sudo systemctl daemon-reload
sudo systemctl enable --now ai-memory
```

**Production Hardening:** Add security directives to the `[Service]` section to restrict the daemon's privileges:

```ini
[Service]
User=ai-memory
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
ReadWritePaths=/var/lib/ai-memory
```

Check status:

```bash
sudo systemctl status ai-memory
sudo journalctl -u ai-memory -f
```

### Docker

Example Dockerfile:

```dockerfile
FROM rust:1.75-slim AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=builder /src/target/release/ai-memory /usr/local/bin/
VOLUME /data
EXPOSE 9077
CMD ["ai-memory", "--db", "/data/ai-memory.db", "serve"]
```

Build and run:

```bash
docker build -t ai-memory .
docker run -d -p 127.0.0.1:9077:9077 -v ai-memory-data:/data ai-memory
```

## Configuration

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--db <path>` | `ai-memory.db` | Path to SQLite database |
| `--host <addr>` | `127.0.0.1` | Bind address (serve only) |
| `--port <port>` | `9077` | Bind port (serve only) |
| `--json` | `false` | JSON output for CLI commands |
| `--tier <tier>` | `semantic` | Feature tier: `keyword`, `semantic`, `smart`, `autonomous` (`mcp` only — `serve` has no `--tier` flag, see issue #703 below) |

### Feature Tiers

The `--tier` flag controls which features are enabled. Each tier builds on the previous one:

| Tier | Tools | Embedding Model | LLM Required | Approx. Memory |
|------|-------|----------------|--------------|----------------|
| `keyword` | keyword subset | No | No | Minimal |
| `semantic` (default) | semantic subset | Yes (HuggingFace) | No | ~256 MB |
| `smart` | smart subset (LLM tools enabled) | Yes | Yes — any provider (#1067): Ollama, xAI, OpenAI, Anthropic, Gemini, Mistral, Groq, Together, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp | ~1 GB (local Ollama) / ~256 MB (remote endpoint) |
| `autonomous` | full 106-entry surface (v1.0.0; 105 callable memory tools + the always-on `memory_capabilities` bootstrap) | Yes | Yes — same as smart (#1067) | ~4 GB (local Ollama) / ~3 GB (remote LLM, local cross-encoder) |

Set the tier when starting the MCP server or running per-invocation
subcommands (`mcp`, `store`, `recall`, etc.):

```bash
ai-memory mcp --tier semantic        # default
ai-memory mcp --tier smart           # enables LLM-powered tools
ai-memory mcp --tier autonomous      # full feature set
```

The HTTP daemon (`ai-memory serve`) does **not** accept a `--tier`
flag — see issue #703. The daemon's effective tier is resolved from
the `tier = "<keyword|semantic|smart|autonomous>"` field at the top
level of `config.toml`, falling back to the compiled-in default
(`semantic`) when the field is absent.

Rationale: a long-running daemon owns embedder / reranker / LLM
resources that are expensive to swap mid-run, so tier is fixed at
startup via configuration rather than per-invocation flag.

```bash
# Run the daemon in autonomous mode by setting the tier in
# config.toml, then starting the daemon:
echo 'tier = "autonomous"' >> ~/.config/ai-memory/config.toml
ai-memory serve --host 127.0.0.1 --port 9077
```

### LLM Backend Setup (Smart & Autonomous Tiers)

The `smart` and `autonomous` tiers require an LLM backend. **Post-[#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067) + [#1146](https://github.com/alphaonedev/ai-memory-mcp/issues/1146) (v0.7.0)** the backend is provider-agnostic — pick from local Ollama OR any OpenAI-compatible vendor (xAI Grok, OpenAI, Anthropic via OpenAI shim, Google Gemini, Mistral, Groq, Together AI, Cerebras, OpenRouter, Fireworks, LMStudio, vLLM, llama.cpp server).

> **Retired provider aliases.** A selector outside the accepted list is refused fail closed on every backend surface; see the [upgrade note](MIGRATION_QUICKSTART.html#upgrade-note--retired-provider-aliases) for the list and the `openai-compatible` remedy.

#### Recommended path — `[llm]` section in `config.toml` (#1146)

`~/.config/ai-memory/config.toml` is the **single source of truth**. Every surface (MCP stdio, HTTP daemon, `ai-memory atomise`, `ai-memory curator`, the boot banner, the `ai-memory doctor` reachability probe) consumes the same `AppConfig::resolve_llm` resolver output, so the boot banner and the live MCP server are guaranteed to agree on the backend.

```toml
# ~/.config/ai-memory/config.toml
schema_version = 2

tier = "autonomous"
db   = "/Users/<you>/.claude/ai-memory.db"

[llm]
backend     = "xai"                    # ollama | openai | xai | anthropic | gemini |
                                       # mistral | groq |
                                       # together | cerebras | openrouter |
                                       # fireworks | lmstudio | vllm | openai-compatible
model       = "grok-4.3"               # vendor-specific identifier
base_url    = "https://api.x.ai/v1"   # optional; vendor-default if unset
api_key_env = "XAI_API_KEY"            # process-env-var name (NOT the literal key)
# api_key_file = "/etc/ai-memory/keys/xai.key"   # mode 0400 enforced; alt to api_key_env

[llm.auto_tag]                         # fast structured-output sibling
# v1.0.0: ONLY `model` is consumed. `backend` / `base_url` /
# `api_key_env` / `api_key_file` are parsed but IGNORED (the model
# string runs on the PRIMARY [llm] client) and WARN at boot (#3808).
model   = "gemma3:4b"

[embeddings]
backend = "ollama"                     # #1598: also any #1067 alias (openrouter,
                                       # openai, gemini, ...) or "openai-compatible"
                                       # (self-hosted TEI / vLLM / llama.cpp server)
url     = "http://localhost:11434"     # synonym of base_url; base_url wins
model   = "nomic-embed-text-v1.5"      # e.g. "google/gemini-embedding-001" on
                                       # openrouter (native 3072d; honours dim=768)
# api_key_env  = "OPENROUTER_API_KEY"  # API backends; XOR api_key_file (0400)
dim     = 768                          # SUPPORTED_EMBEDDING_DIMS = [384, 768].
                                       # The dim = 768 FLEET PIN (#2626) is the
                                       # recommended default on any pgvector-backed
                                       # fleet (pgvector ANN caps at 2000 dims; the
                                       # fleet schemas template vector(768), so every
                                       # node MUST agree on 768). Not just for models
                                       # outside KNOWN_EMBEDDING_DIMS: for OpenAI-
                                       # compatible backends it is sent as the wire
                                       # `dimensions` param, so a Matryoshka model
                                       # (google/gemini-embedding-001, text-embedding-3-*)
                                       # truncates server-side to 768.
# backfill_on_boot = "background"      # #3329: WHEN the boot embedding backfill runs
                                       # vs the MCP `initialize` handshake — background
                                       # (default) | blocking | off. Env override:
                                       # AI_MEMORY_EMBED_BACKFILL_ON_BOOT. See
                                       # "Autonomous tier boots non-blocking" below.

[reranker]
enabled = true
model   = "ms-marco-MiniLM-L-6-v2"
max_seq_tokens = 256                   # rerank input-sequence cap (#1604);
                                       # 1..=512, env: AI_MEMORY_RERANK_MAX_SEQ
```

**API-key resolution chain.** For non-Ollama backends, the resolver consults (in order):

1. `AI_MEMORY_LLM_API_KEY` (process env) — universal escape hatch.
2. Per-vendor process env-var fallback: `OPENAI_API_KEY`, `XAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` (or `GOOGLE_API_KEY`), `MISTRAL_API_KEY`, `GROQ_API_KEY`, `TOGETHER_API_KEY`, `CEREBRAS_API_KEY`, `OPENROUTER_API_KEY`, `FIREWORKS_API_KEY`.
3. `[llm].api_key_env = "<NAME>"` — config-pointed env var.
4. `[llm].api_key_file = "/path/to/key"` — file (mode 0400 enforced via `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1` escape hatch per [#1055](https://github.com/alphaonedev/ai-memory-mcp/issues/1055)).

If all four return empty, the resolver returns `KeySource::None` (correct for `backend = "ollama"`; a misconfiguration for any OpenAI-compatible backend — `ai-memory doctor` surfaces this).

**Secret-handling discipline.** `[llm].api_key = "<literal>"` is **rejected at parse time** with a clear stderr error — `config.toml` is typically world-readable, so literal keys would be a credential leak. `api_key_env` and `api_key_file` are mutually exclusive.

**Precedence ladder (uniform across all four resolvers — LLM / embeddings / reranker / storage; the embeddings env layer is `AI_MEMORY_EMBED_*` per #1598):**

```
CLI flag  >  AI_MEMORY_LLM_* env  >  [llm] section  >  legacy flat fields  >  compiled default
```

**Migration tool — `ai-memory config migrate`.** Rewrites a legacy v0.6.x flat-field `config.toml` in place (with a timestamped `.bak`) to the v2 sectioned shape. Idempotent. `--dry-run` prints the diff; `--also-clean-claude-json` additionally strips redundant `mcpServers.<*>.env` blocks whose `command` resolves to `ai-memory` from `~/.claude.json`.

**Reachability probe — `ai-memory doctor`.** A `LLM Reachability (#1146)` section resolves the canonical config and probes the endpoint with the resolved Bearer key (`/api/tags` for Ollama, `/models` for OpenAI-compatible). Reports PASS / WARN (401/403/429/5xx) / CRIT (4xx other, network, DNS, TLS) plus the resolved provenance facts (`backend`, `model`, `base_url`, `config_source`, `key_source`). #1598 added the sibling `Embeddings Reachability (#1598)` section: same severity mapping against the resolved *embeddings* endpoint (ollama `GET /api/tags`; API backends `POST /embeddings` with a 1-char input + resolved Bearer key), plus an operator GPU-policy WARN when `backend = ollama` resolves on a host with no detectable NVIDIA GPU (policy: local Ollama embeddings only on GPU-equipped nodes — see the [enterprise reference architectures](reference-architecture/enterprise-cpu-memory.html)).

Canonical schema reference: [`CONFIG_SCHEMA.md`](CONFIG_SCHEMA.html).

#### Override path — `AI_MEMORY_LLM_*` env vars

Env vars take precedence over `[llm]` in `config.toml`. Useful for CI / per-session tweaks and the only path that doesn't require editing a file.

> **MCP clients do NOT inherit your interactive shell** ([#1144](https://github.com/alphaonedev/ai-memory-mcp/issues/1144)). The shell-level `export AI_MEMORY_LLM_BACKEND=…` setup documented below is sufficient for:
>
> - the standalone `ai-memory` CLI (`ai-memory store / recall / search / list / …`)
> - the standalone HTTP daemon (`ai-memory serve …`)
> - any process you launch yourself from an interactive shell that inherits the exports
>
> It is **NOT sufficient** for MCP usage — Claude Code, Claude Desktop, Cursor, Codex CLI, Cline, Continue, Zed, Windsurf, Goose, Roo Code, etc. spawn the MCP server as a **fresh subprocess** with only the `env:` keys explicitly declared in the MCP server config. Shell exports from `.zshrc` / `.bashrc` / `.profile` are invisible to that subprocess. The recommended path above (a `[llm]` section in `config.toml` with `api_key_env`) avoids this paper-cut by letting every surface read the same file. Background: [#1144](https://github.com/alphaonedev/ai-memory-mcp/issues/1144) → [#1146](https://github.com/alphaonedev/ai-memory-mcp/issues/1146).
>
> If you DO use the env-block override, the same `AI_MEMORY_LLM_BACKEND` / `AI_MEMORY_LLM_API_KEY` / `AI_MEMORY_LLM_MODEL` variables must live inside the MCP server config's `env:` block. Copy-pasteable per-backend recipes: [`integrations/llm-backends.md`](integrations/llm-backends.html).

**Selection by env var.** Set `AI_MEMORY_LLM_BACKEND` to one of: `ollama` (default), `openai-compatible` (generic; requires `AI_MEMORY_LLM_BASE_URL`), or a pre-filled vendor alias (`openai`, `xai`, `anthropic`, `gemini`, `mistral`, `groq`, `together`, `cerebras`, `openrouter`, `fireworks`, `lmstudio`, `vllm`).

```bash
# Example 1: xAI Grok 4.3 (remote, no GPU required) — v0.7.0 compiled default for xai backend
export AI_MEMORY_LLM_BACKEND=xai
export AI_MEMORY_LLM_MODEL=grok-4.3
export XAI_API_KEY=xai-…

# Example 2: OpenAI gpt-5
export AI_MEMORY_LLM_BACKEND=openai
export AI_MEMORY_LLM_MODEL=gpt-5
export OPENAI_API_KEY=sk-…

# Example 3: Anthropic Claude (via OpenAI shim)
export AI_MEMORY_LLM_BACKEND=anthropic
export AI_MEMORY_LLM_MODEL=claude-opus-4.7
export ANTHROPIC_API_KEY=sk-ant-…

# Example 4: Generic OpenAI-compatible (vLLM, llama.cpp server, LMStudio at custom port)
export AI_MEMORY_LLM_BACKEND=openai-compatible
export AI_MEMORY_LLM_BASE_URL=http://your-host:8000/v1   # REQUIRED
export AI_MEMORY_LLM_MODEL=your-model
export AI_MEMORY_LLM_API_KEY=…
```

**Per-vendor fallback API-key env vars** are honoured (so the operator doesn't need to set `AI_MEMORY_LLM_API_KEY` separately if they're already using the vendor's canonical env var): `OPENAI_API_KEY`, `XAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` (or `GOOGLE_API_KEY`), `MISTRAL_API_KEY`, `GROQ_API_KEY`, `TOGETHER_API_KEY`, `CEREBRAS_API_KEY`, `OPENROUTER_API_KEY`, `FIREWORKS_API_KEY`.

### Ollama Setup (local LLM, v0.6.4 default — still supported)

If you want a fully local LLM, install [Ollama](https://ollama.com) and pull a model.

#### macOS
```bash
brew install ollama
# Or download from https://ollama.com/download/mac
ollama serve &
ollama pull gemma3:4b     # v0.7.0 compiled default for Ollama backend (~3 GB) — smart + autonomous LLM
ollama pull nomic-embed-text:v1.5  # Default embedder for semantic + autonomous tiers (~280 MB)
```

#### Linux
```bash
curl -fsSL https://ollama.com/install.sh | sh
sudo systemctl enable ollama
sudo systemctl start ollama
ollama pull gemma3:4b     # v0.7.0 compiled default for Ollama backend (~3 GB) — smart + autonomous LLM
ollama pull nomic-embed-text:v1.5  # Default embedder for semantic + autonomous tiers (~280 MB)
```

#### Verify
```bash
curl http://localhost:11434/api/tags
ollama run gemma3:4b "Hello, world"
```

ai-memory connects to Ollama at `http://localhost:11434` by default when `AI_MEMORY_LLM_BACKEND` is unset or `ollama`. Set `OLLAMA_BASE_URL` (legacy) or `AI_MEMORY_LLM_BASE_URL` (post-#1067) to override. If the LLM endpoint is unreachable, ai-memory gracefully falls back to the semantic tier and the circuit breaker pins fast-fail behaviour after 3 consecutive failures within a 30s window.

### Embedding Model (semantic tier and above)

At the `semantic` tier and above, ai-memory downloads a sentence-transformer model from HuggingFace on first startup. The model is cached in the HuggingFace cache directory (`~/.cache/huggingface/` by default).

- **First startup** may take 30-60 seconds while the model downloads (~100 MB)
- **Subsequent startups** load from cache (2-5 seconds)
- Set `HF_HOME` to override the cache directory
- No HuggingFace account or API key is required

### Memory Budget Guidance

| Tier | RAM Requirement | Notes |
|------|----------------|-------|
| `keyword` | Minimal (~10 MB) | SQLite + FTS5 only |
| `semantic` | ~256 MB | Embedding model loaded in memory |
| `smart` | ~1 GB (local Ollama) / ~256 MB (remote LLM endpoint) | Embedding model + LLM client |
| `autonomous` | ~4 GB (local Ollama + cross-encoder) / ~3 GB (remote LLM + local cross-encoder) | Embedding model + LLM client + cross-encoder |

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `AI_MEMORY_DB` | `ai-memory.db` | Database path (overridden by `--db`) |
| `AI_MEMORY_AGENT_ID` | (auto) | Default `agent_id` stamped on memories this process writes. Used when no `--agent-id` flag is passed. See §Agent Identity below. |
| `AI_MEMORY_LLM_BACKEND` | `ollama` (legacy default) | **[#1067, v0.7.0]** LLM backend selector. Accepts `ollama`, `openai-compatible`, or a pre-filled vendor alias (`openai`, `xai`, `anthropic`, `gemini`, `mistral`, `groq`, `together`, `cerebras`, `openrouter`, `fireworks`, `lmstudio`, `vllm`). When set, the LLM client is tier-independent. |
| `AI_MEMORY_LLM_BASE_URL` | per-alias default; `http://localhost:11434` for `ollama` | **[#1067, v0.7.0]** Overrides default per-backend URL. REQUIRED with `AI_MEMORY_LLM_BACKEND=openai-compatible`. Legacy `OLLAMA_BASE_URL` still honoured when `BACKEND=ollama`. |
| `AI_MEMORY_LLM_API_KEY` | unset | **[#1067, v0.7.0, secret]** Bearer secret for OpenAI-compatible backends. Per-vendor fallback env vars honoured (`OPENAI_API_KEY`, `XAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY`, `MISTRAL_API_KEY`, `GROQ_API_KEY`, `TOGETHER_API_KEY`, `CEREBRAS_API_KEY`, `OPENROUTER_API_KEY`, `FIREWORKS_API_KEY`). Never echoed in capabilities / banners / audit. |
| `AI_MEMORY_LLM_MODEL` | tier-/vendor-specific | **[#1067, v0.7.0]** Model identifier (e.g. `grok-4.3` for xAI, `gpt-5` for OpenAI, `gemma3:4b` for Ollama). |
| `OLLAMA_BASE_URL` | unset | Legacy escape hatch honoured ONLY when `AI_MEMORY_LLM_BACKEND` is unset or `ollama`. Pre-#1067 callers using the old env var keep working. |
| `AI_MEMORY_MAX_MEMORIES_PER_DAY` | `1000` | **[#1156 follow-up, v0.7.x]** Per-**(agent, namespace)** daily memory-write quota seeded into fresh `agent_quotas` rows **(SQLite; the pg DDL divergence is [#3209](https://github.com/alphaonedev/ai-memory-mcp/issues/3209))**. (#1156 / schema v50 extended the `agent_quotas` PRIMARY KEY from `(agent_id)` to `(agent_id, namespace)`; pre-v50 rows backfill to the `_global` sentinel, and a caller that supplies no namespace still lands on `_global`.) Precedence: env > `[limits].max_memories_per_day` > compiled default. Non-positive / unparseable falls through. |
| `AI_MEMORY_MAX_STORAGE_BYTES` | `104857600` (100 MiB) | **[#1156 follow-up, v0.7.x]** Per-**(agent, namespace)** storage-byte quota seeded into fresh `agent_quotas` rows **(SQLite; the pg DDL divergence is #3209)**. Same ladder as above (`[limits].max_storage_bytes`). |
| `AI_MEMORY_MAX_LINKS_PER_DAY` | `5000` | **[#1156 follow-up, v0.7.x]** Per-**(agent, namespace)** daily link-write quota seeded into fresh `agent_quotas` rows **(SQLite; the pg DDL divergence is #3209)**. Same ladder as above (`[limits].max_links_per_day`). |
| `AI_MEMORY_MAX_PAGE_SIZE` | `1000` | **[#1156 follow-up, v0.7.x]** Cap on list / bulk-write / federation-sync page size — bounds per-request in-memory materialization (OOM guard). Precedence: env > `[limits].max_page_size` > compiled `MAX_BULK_SIZE`. Non-positive / unparseable falls through. |
| `AI_MEMORY_MAX_INFLIGHT_REQUESTS` | unset ⇒ CPU-scaled | **[#1733 Pillar-4 4.A; TRI-STATE since #2032 M3]** Global HTTP admission-control concurrency cap. `0` **disables** it (the layer is not composed at all). When UNSET the daemon computes a CPU-scaled default — `cores × 64`, clamped to a floor of **256** and a ceiling of **4096** ([`resolve_default_max_inflight_requests`](../crates/ai-memory-security/src/config/resolved_storage_limits.rs); constants [`MAX_INFLIGHT_PER_CORE`](../crates/ai-memory-security/src/config/env_consts.rs) / [`MAX_INFLIGHT_FLOOR`](../crates/ai-memory-security/src/config/env_consts.rs) / [`MAX_INFLIGHT_CEILING`](../crates/ai-memory-security/src/config/env_consts.rs)) — it is NOT "unset = disabled". Precedence: env > `[limits].max_inflight_requests` > CPU-scaled default ([`ENV_MAX_INFLIGHT_REQUESTS`](../crates/ai-memory-security/src/config/env_consts.rs) names the env var; the ladder is resolved in [`resolve_limits`](../crates/ai-memory-security/src/config/app_config_resolvers.rs)). |
| `RUST_LOG` | (none) | Logging filter (e.g., `ai_memory=info,tower_http=debug`) |
| `AI_MEMORY_NO_CONFIG` | (none) | Set to a truthy value (`1`/`true`/`yes`/`on`, trimmed, case-insensitive) to skip config file loading (useful for testing). **[#3167]** Any other value — including an empty `AI_MEMORY_NO_CONFIG=` and `=0` — means "do NOT skip": the config file IS loaded and a one-shot WARN is printed to stderr. Before #3167 mere PRESENCE of the variable disabled the whole config file. **[#3603]** With a truthy value the config-path WARNs (legacy `~/.config` root, shadowed or Library-only macOS config) are not printed either, since no config is read. |

### Configuration File (config.toml)

`ai-memory` supports an optional configuration file at `~/.config/ai-memory/config.toml`. This file is read once at process startup and supports the following keys:

> **Config path (Linux/Windows, #3002):** the file resolves under the platform config dir — `$XDG_CONFIG_HOME/ai-memory/config.toml` when `XDG_CONFIG_HOME` is set, else `~/.config/ai-memory/config.toml` — the SAME root the identity keys (`<config-dir>/ai-memory/keys`) and hooks (`<config-dir>/ai-memory/hooks.toml`) already use, so a certified daemon can no longer load its config from one root and look for its signing keys in another. **Upgrade note:** if `XDG_CONFIG_HOME` is set but carries no `ai-memory/config.toml` while the legacy `~/.config/ai-memory/config.toml` does, the legacy file is still honoured and a one-shot stderr WARN asks you to move it — the move cannot silently drop a config you already have.
>
> **Config path (macOS, #3329):** the config file resolves at the DOCUMENTED `~/.config/ai-memory/config.toml`, NOT under `~/Library/Application Support` (where the identity keys and hooks live on macOS — the keys-in-Library / config-in-`~/.config` split). If a `~/.config` config exists it WINS; a `~/Library/Application Support/ai-memory/config.toml` that also exists is shadowed with a loud WARN. If ONLY the Library file exists it is still honoured (a config is never silently dropped) with a move-me WARN. Before #3329 the Library path won unconditionally, so a macOS operator who followed the docs had their `~/.config` config silently ignored and the daemon reverted to compiled defaults (MiniLM-384, no LLM). The boot banner `ai-memory: loaded config from <path>` always prints the resolved path. See [`CONFIG_SCHEMA.md` §Where config.toml is looked for](CONFIG_SCHEMA.html).

> **Note:** Configuration is loaded once at process startup. Changes to `config.toml` require restarting the ai-memory process (MCP server, HTTP daemon, or CLI) to take effect.

> **Boot contract (#3166):** a config file that exists but cannot be honoured — a TOML syntax error, a secret-handling rejection, or an unreadable file (`EACCES`/`EIO`) — **REFUSES the boot** with the error on stderr and exit `78` (`EX_CONFIG`). Nothing is started and no database is opened. Before this fix the daemon fell back to compiled defaults, which repointed `db` at the relative `ai-memory.db` in the working directory (corpus split-brain) and reverted `[storage].append_only`, `[governance].require_operator_pubkey` and `[[permissions.rules]]`. An ABSENT config file is still the documented "compiled defaults" case. `ai-memory doctor` (which reports the fault in its `Configuration` section), `ai-memory config`, `completions` and `man` still run; `--version` / `--help` are unaffected. See [`CONFIG_SCHEMA.md` §Boot contract](CONFIG_SCHEMA.html).

| Key | Type | Default | Valid Values | Description |
|-----|------|---------|--------------|-------------|
| `tier` | String | `"semantic"` | `"keyword"`, `"semantic"`, `"smart"`, `"autonomous"` | Feature tier controlling which AI capabilities are active |
| `db` | String | `"ai-memory.db"` | Any valid file path | Path to the SQLite database file |

> **Note (#1146, v0.7.x):** The fields below — `ollama_url`, `embed_url`, `embedding_model`, `llm_model`, `cross_encoder`, `default_namespace`, `max_memory_mb`, `archive_on_gc` — are the **legacy v0.6.x flat-field shape**. They continue to parse and emit a `Once`-gated deprecation WARN. The canonical v0.7.x shape is the sectioned `[llm]` / `[llm.auto_tag]` / `[embeddings]` / `[reranker]` / `[storage]` form documented in [`CONFIG_SCHEMA.md`](CONFIG_SCHEMA.html). Run `ai-memory config migrate` to rewrite a legacy config in the v2 shape (with a `.bak` backup). Removal of the legacy fields is **not scheduled** (#3715): the lifecycle table in `src/config/deprecated_keys.rs` names each key's replacement and removal release, `ai-memory config show --effective --provenance` prints it per key, and the loader refuses a key only once its removal release ships.

| `ollama_url` | String | `"http://localhost:11434"` | Any URL | **[LEGACY]** Ollama base URL for LLM generation. Canonical v2: `[llm].base_url`. |
| `embed_url` | String | Value of `ollama_url` | Any URL | **[LEGACY]** Separate embedder URL. Canonical v2: `[embeddings].url`. |
| `embedding_model` | String | `"nomic-embed-text-v1.5"` | `"mini_lm_l6_v2"` (384-dim, ~90 MB), `"nomic-embed-text-v1.5"` (768-dim, ~280 MB) | **[LEGACY]** Sentence-transformer / Ollama embedder model. Canonical v2: `[embeddings].model`. |
| `llm_model` | String | Backend-dependent | `"gemma3:4b"` (Ollama default), `"grok-4.3"` (xai), `"gpt-5"` (openai), `"claude-opus-4.7"` (anthropic), `"x"`, … | **[LEGACY]** LLM model tag. Canonical v2: `[llm].model`. Default resolution lives in `src/config/backend_models.rs::backend_default_model`. |
| `cross_encoder` | **Bool** | `false` (`true` for autonomous tier) | `true`, `false` | **[LEGACY]** Enable neural cross-encoder reranking. Canonical v2: `[reranker].enabled`. |
| `default_namespace` | String | `"global"` | Any valid namespace (max 512 chars; `/` hierarchy delimiter allowed; no spaces/nulls) | **[LEGACY]** Default namespace applied to new memories. Canonical v2: `[storage].default_namespace`. |
| `max_memory_mb` | Integer | Tier-dependent | Any positive integer | **[LEGACY — PARSED BUT NOT ENFORCED (FBL-13)]** It has **no runtime consumer**: it does not cap memory or storage and is NOT an auto-tier-selection input on any live path. [`resolve_storage`](../crates/ai-memory-security/src/config/app_config_resolvers.rs) emits a one-shot WARN when it is set ([`warn_max_memory_mb_inert_once`](../crates/ai-memory-security/src/config/legacy_warnings.rs)). For an actual storage ceiling use `[limits].max_storage_bytes` / `AI_MEMORY_MAX_STORAGE_BYTES` ([`ENV_MAX_STORAGE_BYTES`](../crates/ai-memory-security/src/config/env_consts.rs)). |
| `archive_on_gc` | Bool | `true` | `true`, `false` | **[LEGACY]** Archive expired memories on GC. Canonical v2: `[storage].archive_on_gc`. |
| `[ttl]` | Section | -- | -- | Per-tier TTL overrides (all sub-fields are integers in seconds) |
| `ttl.short_ttl_secs` | Integer | `21600` (6 hours) | `0` = never expires, or positive integer | TTL for short-tier memories in seconds |
| `ttl.mid_ttl_secs` | Integer | `604800` (7 days) | `0` = never expires, or positive integer | TTL for mid-tier memories in seconds |
| `ttl.long_ttl_secs` | Integer | `0` (never expires) | `0` = never expires, or positive integer | TTL for long-tier memories in seconds |
| `ttl.short_extend_secs` | Integer | `3600` (1 hour) | Non-negative integer | Per-access TTL window for short-tier memories. **Extension-FLOOR semantic ([#1596](https://github.com/alphaonedev/ai-memory-mcp/issues/1596))**: on every access, `expires_at = MAX(current expires_at, now + short_extend_secs)` — an access can extend a memory's life but can never move its expiry EARLIER. The create-time `short_ttl_secs` (6h default) is preserved when it is later than the per-access window. |
| `ttl.mid_extend_secs` | Integer | `86400` (1 day) | Non-negative integer | Per-access TTL window for mid-tier memories. **Extension-FLOOR semantic ([#1596](https://github.com/alphaonedev/ai-memory-mcp/issues/1596))**: on every access, `expires_at = MAX(current expires_at, now + mid_extend_secs)`. The create-time `mid_ttl_secs` (7d default) is preserved when it is later than the per-access window. |
| `[limits]` | Section | -- | -- | **[#1156 follow-up, v0.7.x]** Operator-tunable resource caps. Per-field precedence: `AI_MEMORY_MAX_* env > [limits] > compiled default`; non-positive / unparseable values fall through. See [`CONFIG_SCHEMA.md`](CONFIG_SCHEMA.html). |
| `limits.max_memories_per_day` | Integer (>0) | `1000` | Any positive integer | Per-agent daily memory-write quota seeded into fresh `agent_quotas` rows. Env override: `AI_MEMORY_MAX_MEMORIES_PER_DAY`. |
| `limits.max_storage_bytes` | Integer (>0) | `104857600` (100 MiB) | Any positive integer | Per-agent storage-byte quota seeded into fresh `agent_quotas` rows. Env override: `AI_MEMORY_MAX_STORAGE_BYTES`. |
| `limits.max_links_per_day` | Integer (>0) | `5000` | Any positive integer | Per-agent daily link-write quota seeded into fresh `agent_quotas` rows. Env override: `AI_MEMORY_MAX_LINKS_PER_DAY`. |
| `limits.max_page_size` | Integer (>0) | `1000` | Any positive integer | Cap on list / bulk-write / federation-sync page size (OOM guard). Lands on `AppState.max_page_size`. Env override: `AI_MEMORY_MAX_PAGE_SIZE`. |

> **Note:** Set any TTL to `0` to disable expiry for that tier. Values are clamped to a 10-year maximum (315,360,000 seconds). Negative extension values are clamped to 0.

> **Extension FLOOR, not replacement ([#1596](https://github.com/alphaonedev/ai-memory-mcp/issues/1596), supersedes the [#830](https://github.com/alphaonedev/ai-memory-mcp/issues/830) replacement contract):** the touch path takes `MAX(current expires_at, now + per-tier-extend_secs)` (`src/storage/crud_read.rs::touch`). An access can only extend a memory's life, never shorten it — the pre-#1596 behavior, where recalling a mid-tier row with a week of remaining life REPLACED its expiry with `now + 1 day`, was a lived dogfood defect (a recall moved an expiry from 06-18 to 06-12). A short memory accessed every 30 minutes still never expires (each access keeps pushing the floor forward); what changed is that an access can no longer move an expiry EARLIER than it already was.

> **Note:** Archive-restored memories re-apply the archived row's `original_tier` / `original_expires_at` where present; legacy archive rows (pre-v49) restore as `long` with no expiry.

#### Complete Annotated config.toml

Below is a complete example showing every supported field with explanatory comments. Copy this to `~/.config/ai-memory/config.toml` and uncomment the lines you want to customize.

```toml
# =============================================================================
# ai-memory configuration
# Location: ~/.config/ai-memory/config.toml
# Docs: https://github.com/alphaonedev/ai-memory-mcp
#
# All fields are optional. CLI flags and MCP args override these values.
# Changes require restarting the ai-memory process to take effect.
# =============================================================================

# ---------------------------------------------------------------------------
# Feature tier (controls which AI capabilities are active)
# ---------------------------------------------------------------------------
# Valid values: "keyword", "semantic", "smart", "autonomous"
#   keyword    — FTS5 keyword search only, no models, minimal RAM
#   semantic   — adds embedding-based hybrid recall (~256 MB)
#   smart      — adds query expansion, auto-tagging, contradiction detection (~1 GB local Ollama; or ~256 MB with a remote LLM backend per #1067)
#   autonomous — full feature set with cross-encoder reranking (~4 GB local Ollama + cross-encoder; or ~3 GB with remote LLM + local cross-encoder per #1067)
# Default: "semantic"
# tier = "semantic"

# ---------------------------------------------------------------------------
# Database path
# ---------------------------------------------------------------------------
# Path to the SQLite database file.
# Default: "ai-memory.db" (relative to working directory)
# db = "~/.claude/ai-memory.db"

# ---------------------------------------------------------------------------
# v0.7.x (#1146) — schema_version + sectioned config (CANONICAL)
# ---------------------------------------------------------------------------
# As of v0.7.x, config.toml uses the sectioned schema-v2 shape below.
# See docs/CONFIG_SCHEMA.md for the full reference. Upgrading from
# v0.6.x flat fields? Run `ai-memory config migrate --dry-run` to
# preview, then `ai-memory config migrate --also-clean-claude-json` to
# rewrite in place with a timestamped .bak. The legacy flat-field
# shape (shown LOWER in this file as commented-out defaults) continues
# to work in v0.7.x with a one-line deprecation WARN at load time and
# will be removed in v0.8.0.
#
#   schema_version = 2
#
#   [llm]
#   backend     = "xai"          # ollama | openai | xai | anthropic | gemini | …
#   model       = "grok-4.3"
#   base_url    = "https://api.x.ai/v1"      # optional; vendor-default if unset
#   api_key_env = "XAI_API_KEY"              # mutually exclusive with api_key_file
#   # api_key_file = "/etc/ai-memory/keys/xai.key"   # mode 0400 enforced
#
#   [llm.auto_tag]                            # fast structured-output sibling
#   backend = "ollama"
#   model   = "gemma3:4b"
#
#   [embeddings]
#   backend        = "ollama"     # #1598: or any #1067 alias (openrouter,
#                                 # openai, gemini, ...) or
#                                 # "openai-compatible" (self-hosted
#                                 # TEI / vLLM / llama.cpp server)
#   url            = "http://localhost:11434"  # synonym of base_url;
#                                 # base_url wins when both are set
#   model          = "nomic-embed-text-v1.5"
#   # api_key_env  = "OPENROUTER_API_KEY"   # API backends; XOR
#   # api_key_file = "/etc/ai-memory/keys/embed.key"  # mode 0400 enforced
#   # dim          = 3072         # override for models outside
#                                 # KNOWN_EMBEDDING_DIMS
#   backfill_batch = 100
#
#   [reranker]
#   enabled = true
#   model   = "ms-marco-MiniLM-L-6-v2"
#   max_seq_tokens = 256        # rerank input-sequence cap (#1604);
#                               # 1..=512 (model ceiling), default 256.
#                               # Env override: AI_MEMORY_RERANK_MAX_SEQ.
#
#   [storage]
#   default_namespace = "global"
#   archive_on_gc     = true
#   archive_max_days  = 90
#   max_memory_mb     = 4096
#   db_mmap_size_bytes = 268435456  # sqlite PRAGMA mmap_size (#1579 B7);
#                                   # 256 MiB default, 0 disables mmap.
#                                   # Env override: AI_MEMORY_DB_MMAP_SIZE.
#
# Inline `[llm].api_key = "<literal>"` is REJECTED at parse time — use
# api_key_env (process env var reference) or api_key_file (mode 0400
# enforced) instead — the same rule applies to [embeddings].api_key
# (#1598). Verify wiring with `ai-memory doctor` (the
# "LLM Reachability (#1146)" and "Embeddings Reachability (#1598)"
# sections probe the resolved endpoints).
#
# ---------------------------------------------------------------------------
# LEGACY v0.6.x flat fields (deprecated, removed in v0.8.0)
# ---------------------------------------------------------------------------
# The fields below are honored at v0.7.x but emit a single-line
# deprecation WARN on config load. Run `ai-memory config migrate` to
# upgrade in place. Each field's v2 sectioned equivalent is noted.
# ---------------------------------------------------------------------------

# LEGACY → v2: [llm].base_url (when backend = "ollama")
# Honored only when AI_MEMORY_LLM_BACKEND is unset or set to "ollama".
# Default: "http://localhost:11434"
# ollama_url = "http://localhost:11434"

# LEGACY → v2: [embeddings].url / [embeddings].base_url
# Falls back to ollama_url if unset. Post-#1598 the embedder is
# provider-agnostic: [embeddings].backend accepts any #1067 vendor
# alias or "openai-compatible" (self-hosted TEI / vLLM / llama.cpp
# server) in addition to the default "ollama"; env overrides are
# AI_MEMORY_EMBED_BACKEND / _BASE_URL / _MODEL / _API_KEY.
# Default: same as ollama_url
# embed_url = "http://localhost:11434"

# Provider-agnostic LLM (post-#1067, v0.7.0) — preferred over ollama_url.
# These settings are typically supplied via env vars at process start,
# not via config.toml. See the §"LLM Backend Setup" section above for
# the full env-var matrix.
#
#   AI_MEMORY_LLM_BACKEND   — selector: ollama | openai-compatible |
#                             openai | xai | anthropic | gemini |
#                             mistral | groq | together |
#                             cerebras | openrouter | fireworks | lmstudio |
#                             vllm
#   AI_MEMORY_LLM_BASE_URL  — override per-alias default URL
#   AI_MEMORY_LLM_API_KEY   — Bearer secret (or per-vendor fallback env var)
#   AI_MEMORY_LLM_MODEL     — vendor-specific model identifier

# ---------------------------------------------------------------------------
# LEGACY → v2 mapping (model selection)
# ---------------------------------------------------------------------------
# LEGACY → v2: [embeddings].model (legacy aliases auto-canonicalised:
#   "nomic_embed_v15" → "nomic-embed-text-v1.5",
#   "mini_lm_l6_v2" → "sentence-transformers/all-MiniLM-L6-v2").
# Default: tier-dependent (mini_lm_l6_v2 for semantic, nomic_embed_v15 for smart/autonomous)
# embedding_model = "mini_lm_l6_v2"

# LEGACY → v2: [llm].model
# LLM model identifier (smart and autonomous tiers).
# v0.7.0 compiled defaults per backend (resolved by src/config/backend_models.rs::backend_default_model):
#   "gemma3:4b"         — Ollama (default fallback when backend is unset or "ollama")
#   "grok-4.3"          — xAI
#   "gpt-5"             — OpenAI
#   "claude-opus-4.7"   — Anthropic (via OpenAI shim)
#   "gemini-2.0-flash"  — Google Gemini
#   "mistral-large-latest" — Mistral
#   "llama-3.3-70b-versatile" — Groq
#   "meta-llama/Llama-3.3-70B-Instruct-Turbo" — Together AI
#   "llama-3.3-70b"     — Cerebras
#   "openai/gpt-5"      — OpenRouter
#   "accounts/fireworks/models/llama-v3p3-70b-instruct" — Fireworks
#   "local-model"       — LMStudio
# Prefer AI_MEMORY_LLM_MODEL env var over this config field at v0.7.0.
# llm_model = "gemma3:4b"

# ---------------------------------------------------------------------------
# LEGACY → v2: [reranker].enabled
# ---------------------------------------------------------------------------
# Enable neural cross-encoder reranking for improved recall precision.
# Default: false (true for autonomous tier)
# cross_encoder = true

# ---------------------------------------------------------------------------
# LEGACY → v2: [storage].default_namespace + [storage].max_memory_mb
# ---------------------------------------------------------------------------
# Default namespace applied to new memories when none is specified.
# Default: "global"
# default_namespace = "global"

# Maximum memory budget in MB for the automatic tier selector.
# Default: tier-dependent (0/256/1024/4096 for keyword/semantic/smart/autonomous)
# max_memory_mb = 4096

# ---------------------------------------------------------------------------
# LEGACY → v2: [storage].archive_on_gc
# ---------------------------------------------------------------------------
# Archive expired memories before GC permanently deletes them.
# Default: true
# archive_on_gc = true

# ---------------------------------------------------------------------------
# Per-tier TTL overrides
# ---------------------------------------------------------------------------
# Customize time-to-live and access-extension durations per memory tier.
# Set any TTL to 0 to disable expiry for that tier.
# Values are clamped to a 10-year maximum (315,360,000 seconds).
# Negative extension values are clamped to 0.
# [ttl]
# short_ttl_secs = 21600        # 6 hours (default)
# mid_ttl_secs = 604800         # 7 days (default)
# long_ttl_secs = 0             # 0 = never expires (default)
# short_extend_secs = 3600      # +1 hour on access (default)
# mid_extend_secs = 86400       # +1 day on access (default)

# ---------------------------------------------------------------------------
# [limits] — operator-tunable resource caps (#1156 follow-up, v0.7.x)
# ---------------------------------------------------------------------------
# All four fall back to the compiled default when absent, non-positive, or
# unparseable. Per-field precedence: AI_MEMORY_MAX_* env > [limits] > default.
# The three quota fields seed fresh agent_quotas rows (existing rows are not
# rewritten); max_page_size bounds list/bulk/sync page size as an OOM guard.
# The quota dimension is (agent_id, namespace) since #1156 / schema v50.
# [limits]
# max_memories_per_day = 1000        # per-(agent, namespace) daily memory-write quota
# max_storage_bytes    = 104857600   # per-(agent, namespace) storage cap (bytes; 100 MiB)
# max_links_per_day    = 5000        # per-(agent, namespace) daily link-write quota
# max_page_size        = 1000        # list/bulk/sync page-size cap (OOM guard)
# max_inflight_requests = 1024       # explicit HTTP admission-control cap. OMIT for the
#                                    # CPU-scaled default (cores x 64, clamped 256..4096).
#                                    # Setting it to 0 DISABLES admission control entirely.
```

**Precedence:** For per-invocation subcommands (`mcp`, `store`, `recall`, etc.), CLI flags and MCP args take precedence over `config.toml` values. When the MCP server is launched by an AI client, the `--tier` flag in the MCP args is used, not the `config.toml` `tier` setting. The `serve` daemon is a special case: it has no `--tier` flag, so tier is resolved from `config.toml` (`tier = "..."`) with the compiled-in default (`semantic`) as the only fallback. See issue #703.

### Compile-Time Constants

These are set in the source code and require recompilation to change:

| Constant | Value | Location |
|----------|-------|----------|
| `DEFAULT_PORT` | 9077 | [`DEFAULT_PORT`](../src/daemon_runtime.rs) |
| `GC_INTERVAL_SECS` | 1800 (30 min) | [`GC_INTERVAL_SECS`](../src/daemon_runtime.rs) |
| `MAX_CONTENT_SIZE` | 65536 (64 KB) | `models.rs` |
| `PROMOTION_THRESHOLD` | 5 (historical; no production reader since v1.0.0 Boids item 1 — access never promotes, only `memory_promote` raises a tier; kept for a regression test) | `models.rs` |
| `SHORT_TTL_EXTEND_SECS` | 3600 (1 hour) | `models.rs` |
| `MID_TTL_EXTEND_SECS` | 86400 (1 day) | `models.rs` |
| `DEFAULT_MAX_MEMORIES_PER_DAY` | 1000 | `quotas.rs` (compiled fallback for `[limits].max_memories_per_day` / `AI_MEMORY_MAX_MEMORIES_PER_DAY`) |
| `DEFAULT_MAX_STORAGE_BYTES` | 104857600 (100 MiB) | `quotas.rs` (compiled fallback for `[limits].max_storage_bytes` / `AI_MEMORY_MAX_STORAGE_BYTES`) |
| `DEFAULT_MAX_LINKS_PER_DAY` | 5000 | `quotas.rs` (compiled fallback for `[limits].max_links_per_day` / `AI_MEMORY_MAX_LINKS_PER_DAY`) |
| `MAX_BULK_SIZE` | 1000 | `handlers/transport.rs` (compiled fallback for `[limits].max_page_size` / `AI_MEMORY_MAX_PAGE_SIZE`) |

## Profiles (v0.6.4+)

The MCP server's tool surface is selected by `--profile`. The named
profiles — `core`, `graph`, `admin`, `power`, `full` (or a
comma-separated custom family list) — compose tool **families** (the
eight-variant `Family` enum in `src/profile.rs`: Core, Lifecycle,
Graph, Governance, Power, Meta, Archive, Other), and the always-on
bootstrap (`memory_capabilities`) is unioned in regardless of which
profile is active.

| Profile | Advertised tools | Use when |
|---|---|---|
| `core` (default) | **7 + bootstrap at v0.8.0** (the original 5 + `memory_load_family` + `memory_smart_load`) | Eager-loading harnesses where every kilobyte of `tools/list` schema costs input tokens (Claude Desktop / Codex CLI / Grok CLI / Gemini CLI). |
| `graph` | core + Graph family | Agents that walk `memory_link` / `memory_get_links` / `memory_kg_query` / `memory_find_paths` / `memory_verify` / `memory_replay` / the entity + taxonomy tools. |
| `admin` | core + Lifecycle + Governance families | Operator sessions doing `memory_pending_*`, `memory_check_agent_action`, `memory_rule_list`, agent registration, lifecycle ops. |
| `power` | core + Power family | Smart/autonomous tier deployments that want `memory_consolidate`, `memory_expand_query`, `memory_auto_tag`, `memory_detect_contradiction`, `memory_check_duplicate`, `memory_inbox`, the subscription-reliability tools, etc. always available. |
| `full` | every family — **106 advertised entries** (105 callable memory tools + the always-on `memory_capabilities` bootstrap; both numbers are intentional, see issue [#862](https://github.com/alphaonedev/ai-memory-mcp/issues/862)) | Pre-v0.6.4 behavior 1:1, plus v0.7/v0.8/v0.9/v1.0 additions. Canonical count asserted by `Profile::full().expected_tool_count()` in `src/profile.rs`. |

**v0.7 core additions:** `memory_load_family(family)` and `memory_smart_load(intent)` live in the Core family, so every named profile (all of which include core) advertises them. **They load MEMORIES tagged with a family — they do NOT register tools.** `memory_load_family` returns the top-k recent + high-priority memories whose `metadata.family` matches, and `memory_smart_load` picks the best-matching family from a free-text intent and forwards to it; neither mutates the tool registry or the resolved `Profile`, so neither makes an unloaded tool callable ([#2781](https://github.com/alphaonedev/ai-memory-mcp/issues/2781); the pre-#2781 sentence here claimed they "register additional families at runtime"). Restarting under a wider `--profile` is the only way to widen the callable tool surface. The pinned phrasings the agent sees live in [`v0.7/canonical-phrasings.md`](v0.7/canonical-phrasings.html).

```bash
ai-memory mcp                       # --profile core (default)
ai-memory mcp --profile graph       # core + KG family
ai-memory mcp --profile full        # every tool advertised eagerly
```

The `--profile` flag **must** be passed in the MCP args — `config.toml` has no equivalent key by design (the profile is a per-launch ergonomic choice, not durable configuration).

## Hooks (v0.7+)

The hook pipeline (Track G of `attested-cortex`) adds **22 lifecycle events** at every memory operation point, turning the substrate into a programmable extension surface. 15 baseline events (PreStore/PostStore/PostRecall/PostSearch/PreDelete/PostDelete/PrePromote/PostPromote/PreLink/PostLink/PreConsolidate/PostConsolidate/PreGovernanceDecision/PostGovernanceDecision/OnIndexEviction) plus 5 v0.7.0 additions (PreRecallExpand, PreReflect, PostReflect, PreCompaction, OnCompactionRollback) plus 2 v0.8.0 Pillar-1 #1709 additions (PreSignalSend, PostSignalAck) — 15+5+2=22. Authoritative enum: `src/models/config_section_types.rs::HookEvent` (re-exported at `src/hooks/events.rs`). (v1.0.0 #2637 removed the never-fired `PreArchive` gate, 27 → 26; v1.0.0 #2758 removed the never-fired `PreRecall`/`PreSearch` read gates and the whole `PreTranscriptStore`/`PostTranscriptStore` family, 26 → 22.) Hooks are **default off** — a v0.7 install with no `~/.config/ai-memory/hooks.toml` behaves identically to v0.6.4.

```toml
# ~/.config/ai-memory/hooks.toml
[[hook]]
event = "post_store"
command = "/usr/local/bin/auto-link-detector"
priority = 100
timeout_ms = 5000
mode = "daemon"
enabled = true
namespace = "team/*"
```

**Event matrix:** `pre_store`, `post_store`, `post_recall`, `post_search`, `pre_delete`, `post_delete`, `pre_promote`, `post_promote`, `pre_link`, `post_link`, `pre_consolidate`, `post_consolidate`, `pre_governance_decision`, `post_governance_decision`, `on_index_eviction` (#2758 removed the never-fired `pre_recall` / `pre_search` + the whole transcript hook family `pre_transcript_store` / `post_transcript_store`). Hooks return `Allow`, `Modify(delta)` (pre- events only), `Deny{reason, code}`, or `AskUser{prompt, options, default}`. Chain order is priority-desc; the first `Deny` short-circuits the chain.

**Firing status at v1.0.0 — configure `post_*` hooks with this in mind.** Every decision-class `pre_*` event in the matrix is wired to a production fire site, so hook-based *enforcement* works as documented. **Eleven advertised events do NOT fire in production**: `post_store`, `post_recall`, `post_search`, `post_delete`, `post_promote`, `post_link`, `post_consolidate`, `post_governance_decision`, `post_reflect`, `on_index_eviction`, `on_compaction_rollback`. Such a hook parses from `hooks.toml`, passes validation, and shows up in `ai-memory doctor --hooks` — but never executes. `post_signal_ack` is the one notify event that does fire (its bridge is installed when you configure a hook for it). Do not route audit or SIEM pipelines through an unwired event; see [`hook-pipeline.md`](hook-pipeline.html) for the per-event table.

**Performance contract:** `post_recall` and `post_search` default to `mode = "daemon"` (long-running IPC client) so they do not blow the v0.6.3 50ms recall p95 budget. `mode = "exec"` (subprocess-per-call) is permitted but requires explicit override and budget recalibration. Audit every hook for time and resource cost before promoting it past staging. (This contract is currently *latent*: because `post_recall` / `post_search` never fire at v1.0.0, neither mode costs anything on the live recall path today — it becomes load-bearing the moment those events are wired.)

For the full schema (`hooks.toml` keys, decision shape, IPC framing) and for the pre-shipped sample hooks, see the relevant [V0.7-EPIC tracks G1–G11](v0.7/V0.7-EPIC.html) and the per-task documentation under `docs/hooks/` once those tracks merge.

## Identity & Attestation (v0.7+)

Per-agent Ed25519 keypairs sign every outbound `memory_links` write. Inbound writes are verified against the cached public key for the claimed `observed_by` agent. The previously-reserved `memory_links.signature` column is now actually populated; the append-only `signed_events` audit table (schema v21) records every signed write with no UPDATE / DELETE through the application layer.

```bash
ai-memory identity generate --agent-id "ai:claude-code@host:pid-12345"
ai-memory identity list
ai-memory identity export-pub --agent-id "ai:claude-code@host:pid-12345"
ai-memory identity import --agent-id peer-1 --pub ./peer-1.pub   # enrol a peer's public key
```

Keys live at `~/.config/ai-memory/keys/<agent_id>.{pub,priv}` with mode `0644` / `0600`. The private key never leaves the host; only the `.pub` is exchanged with peers (via `identity export-pub`, by hand or out-of-band).

**`attest_level` enum** (five variants at v0.7.0 — `src/models/link.rs::AttestLevel`):
- `unsigned` — no keypair present for the writer; preserves v0.6.4 backward compat
- `self_signed` — active agent has a keypair; outbound writes are signed
- `peer_attested` — federated link verified against the peer's pinned public key (H3 inbound)
- `signed_by_peer` — L4 `memory_capture_turn` host-signed memory, verified against `AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST` (#1389/RFC-0001)
- `daemon_signed` — the substrate's own signature on its governance-audit emissions

The `memory_verify` MCP tool (and `POST /api/v1/links/verify` /
`POST /api/v1/memory_verify`) returns
`{verified, attest_level, signature_present, observed_by, source_id, target_id, relation, findings}`
for any link on demand. Use it as a verification gate in any decision
path that previously trusted `metadata.agent_id` alone.

**Hardware-backed key storage** (TPM / HSM / Secure Enclave) is **out of OSS scope** per ROADMAP — available only in the AgenticMem commercial layer. Software-only Ed25519 with file-mode 0600 is the OSS contract. See [MIGRATION § Ed25519 attestation](MIGRATION_v0.7.html#ed25519-attestation-opt-in) and the [`attested-cortex` RFC § Decision 1](v0.7/rfc-attested-cortex.html#decision-1--why-ed25519-over-x25519--chacha20) for the threat model and the X25519 / ChaCha20 deferral rationale.

## Transcripts & Replay (v0.7+)

The transcript sidechain (Track I) stores raw conversation/reasoning trails in zstd-3-compressed BLOBs, linked to derived memories via `memory_transcript_links`. This is the substrate for R5 auto-extraction (post-v0.7 roadmap) — and the operator-facing payoff today is faithful **replay** of how a memory was learned.

Transcripts are **default off**. Opt in per namespace in `config.toml`:

```toml
[transcripts.namespaces."team/*"]
default_ttl_secs = 2592000     # 30 days
archive_grace_secs = 604800    # 7 days
auto_extract = false
```

Schema migration v21 → v22 adds `memory_transcripts` and `memory_transcript_links`. A background sweeper archives transcripts whose linked memories are all expired, then prunes after `archive_grace_secs` — keep `archive_grace_secs` ≤ `default_ttl_secs` or you'll grow the BLOB store unboundedly.

The `memory_replay(memory_id)` tool walks `memory_transcript_links` and returns the decompressed text plus per-span metadata. Useful when you need to audit how an agent arrived at a stored claim, or when a contradiction surfaces and you want to inspect the originating turn. See [MIGRATION § Sidechain transcripts](MIGRATION_v0.7.html#sidechain-transcripts-opt-in-per-namespace).

## Postgres + AGE (v0.7+)

The Postgres backend (`sal-postgres` Cargo feature) reaches **GA in v0.7**. With **Apache AGE** also installed in the same Postgres instance, KG operations (`memory_kg_query`, `memory_kg_timeline`, `memory_find_paths`) route through Cypher; without it, the recursive-CTE path used since v0.6.x stays in place.

```sql
-- Confirm the AGE extension is available in your Postgres
SELECT * FROM pg_extension WHERE extname = 'age';
CREATE EXTENSION IF NOT EXISTS age;
```

```bash
# schema-init enumerates the target store's catalog, including
# installed extensions — AGE present ⇒ Cypher path; absent ⇒ the
# recursive-CTE fallback stays in place (see docs/kg-backend-fallback.md).
# (#3705) the DSN must pin sslmode=verify-full&sslrootcert=<ca> or it is refused at connect
ai-memory schema-init --store-url 'postgres://…?sslmode=verify-full&sslrootcert=/etc/ai-memory/pg-ca.crt'
```

### Embedding dimension as a corpus property (#8259)

On PostgreSQL, the `vector(N)` width of `memories.embedding` (and `archived_memories.embedding`) is a **fail-closed corpus property**. If an existing database already contains stored embeddings (`N`, e.g. `vector(768)`) and a daemon starts with an embedder configured for a different dimension (`M != N`, e.g. `vector(384)`), startup **refuses fail-closed** with a typed `StoreError::InvalidInput` naming both dimensions, the count of stored embeddings at risk, and the explicit opt-in — leaving 100% of live and archived vectors intact rather than silently re-typing the column and NULLing stored embeddings.

- **Inspect before starting:** `ai-memory doctor` reports `embedding_dimension_stored`, `embedding_dimension_configured`, `embeddings_at_risk`, and `embedding_dimension_mismatch` under `Postgres embedding dimension (#8259)`.
- **Keep existing vectors:** configure an embedder whose dimension matches the stored `vector(N)` column (e.g. `AI_MEMORY_EMBED_DIM=N` or `[embeddings].dim = N`).
- **Explicit operator opt-in to re-type and re-embed:** authorize destructive conversion explicitly with both `--embedding-dim` and `--force-reembed` on the `schema-init` command, then re-embed the corpus:

```bash
ai-memory schema-init --embedding-dim 384 --force-reembed
ai-memory reembed
```

**Acceptance gate:** AGE p95 must beat CTE p95 by ≥30% at depth=5 to ship in a given build — the bench gate (`feat/v0.7-j-8-age-bench-gate`) enforces it. If AGE isn't faster on your Postgres + hardware combination, stay on the CTE path; the substrate is happy with either. See [MIGRATION § Apache AGE acceleration](MIGRATION_v0.7.html#apache-age-acceleration-opt-in) and the [`attested-cortex` RFC § Decision 3](v0.7/rfc-attested-cortex.html#decision-3--why-age-behind-a-feature-flag-vs-hard-dependency) for why AGE ships behind a feature flag instead of as a hard dependency.

### No skills plane on Postgres (#3183)

The Agent Skills surface is **SQLite-only in v1.0**. Postgres ships no `skills` table (the `migrate_v82` step is a version stamp with no DDL), and the skills substrate is typed on a SQLite connection. On a postgres-backed daemon, therefore:

- all 8 `/api/v1/skill/*` paths return **`501 NOT IMPLEMENTED`** with the standard postgres envelope (`error` / `endpoint` / `storage_backend` / `remediation`) — a hard refusal, not a degraded mode;
- the `memory_skill_*` MCP tools are unavailable for the same reason;
- `GET /api/v1/capabilities` reports `skills.implemented: false` together with `skills.unsupported_on_postgres: true` and a human-readable `skills.unsupported_reason`.

This is deliberate fail-closed behaviour. The refusal fires both at the route gate and inside each handler, so a skill registered against a postgres deployment can never be silently written to the node-local scratch SQLite file the daemon opens against `--db` — that file is empty, invisible to every peer, and discarded when the container restarts, which would have been an unannounced data-loss path. If you need skills, run a sqlite-backed daemon; postgres skills storage is tracked by [#2804](https://github.com/alphaonedev/ai-memory-mcp/issues/2804). The full postgres 501 inventory lives in [`postgres-age-guide.md` § What still returns 501 on postgres](postgres-age-guide.html).

## Permissions & Approvals (A2A) (v0.7+)

The v0.6.x `governance` subsystem is refactored into three composable inputs that resolve to a single `Decision`:

- **Rules** — declarative policies (the existing governance shape, with `inherit: bool` defaulting to `true` for honest namespace inheritance)
- **Modes** — `enforce` / `advisory` / `off`
- **Hooks** — programmable from Track G; see [Hooks (v0.7+)](#hooks-v07) above

Decisions are **deny-first**; ambiguous cases go to `AskUser` rather than silently approving.

### Declarative `[[permissions.rules]]` (K9)

The unified evaluator (`Permissions::evaluate`) consults declarative rules from `config.toml` before the K3 mode fall-through and the hook chain. Each rule is a `(namespace_pattern, op, agent_pattern, decision)` tuple. The five gated ops are `memory_store`, `memory_link`, `memory_delete`, `memory_archive`, `memory_consolidate`.

```toml
[permissions]
mode = "enforce"

# Block AI agents from writing to any `secrets/*` namespace.
[[permissions.rules]]
namespace_pattern = "secrets/*"
op               = "memory_store"
agent_pattern    = "ai:*"
decision         = "deny"
reason           = "ai agents may not write to secrets"

# Require approval before consolidating sensitive memories.
[[permissions.rules]]
namespace_pattern = "sensitive/**"
op               = "memory_consolidate"
agent_pattern    = "*"
decision         = "ask"
reason           = "consolidating sensitive memories needs human review"

# Allow a specific tool's writes everywhere (namespace tie-breaker:
# longest literal-prefix wins on equal-decision matches).
[[permissions.rules]]
namespace_pattern = "**"
op               = "memory_link"
agent_pattern    = "ai:link-curator"
decision         = "allow"
```

**Pattern syntax:** in `namespace_pattern`, `*` matches one `/`-delimited segment and `**` matches across `/`. An exact string is a literal match. `agent_pattern` defaults to `"*"` if omitted.

**Agent patterns (#8760):** an agent id is not `/`-segmented, so in `agent_pattern` every `*` matches any run of characters, `/` included: `"*"` and `"ai:*"` cover `ai:team/a` and SPIFFE ids as well as `ai:plain`, and an Allow `"ai:team/*"` also covers `ai:team/a/b`. Deny and Ask rules compare letters case-insensitively (a Deny on `ai:plain` also refuses `AI:PLAIN`); Allow rules compare exactly. Fail closed: a pattern that is empty, longer than 1024 bytes, or contains a character outside the agent-id alphabet (`A-Z a-z 0-9 _ - : @ . /`) plus `*`, applies to every caller as a Deny or Ask rule and to no caller as an Allow rule, and the daemon logs a warning when the rule set loads. A caller id that fails the agent-id shape check gets the same treatment.

**Combination rule (deny-first):**

1. First `Deny` across rules + hooks wins — the deny reason surfaces verbatim.
2. Otherwise, if any hook returned `Modify`, the composed delta wins.
3. Otherwise, an explicit `Allow` from any source short-circuits the fall-through.
4. Otherwise, an `Ask` falls through to the active mode default — `enforce` promotes Ask to Deny; `advisory` and `off` surface the prompt to the K10 approval pipeline.

**Migration tool** (idempotent, dry-run by default):

```bash
ai-memory governance migrate-to-permissions               # dry-run — prints proposed permissions rows
ai-memory governance migrate-to-permissions --apply       # commit
```

Re-running is safe — already-migrated rows are skipped. The dry-run output is the authoritative diff to review before `--apply`.

**A2A approval API** (Track K10) — three surfaces; the HTTP decide
path is HMAC-gated (`X-AI-Memory-Signature: sha256=<hex>` over the
body):

| Surface | Endpoint / tool |
|---|---|
| HTTP | `GET /api/v1/pending` (list), `POST /api/v1/approvals/{pending_id}` (decide — body `{"decision":"approve\|deny","remember":"once\|session"}`; `remember='forever'` is refused), plus the per-id `POST /api/v1/pending/{id}/approve` / `…/reject` pair |
| SSE | `GET /api/v1/approvals/stream` (live `approval_requested` / `approval_decided` events for human-in-the-loop UIs) |
| MCP | `memory_pending_list`, `memory_pending_approve(id)`, `memory_pending_reject(id)` (the v0.7-alpha draft names `memory_approval_pending` / `memory_approval_decide` did not ship) |

Set `remember: "session"` on a decide call to remember the decision **for this process** (a synthetic rule in memory, lost on restart). `remember: "forever"` is refused: it cannot be honoured durably on the GA line (durable store is #3580).

**G1 inheritance fix (behavior change for pre-v0.6.3.1 v0.6.x users):** `resolve_governance_policy(namespace)` now walks the full namespace chain and honors the first non-null policy encountered, instead of stopping at the leaf. A parent `Approve` policy now blocks child writes that previously slipped through. To preserve pre-v0.6.3.1 behavior on a specific child, set `inherit = false` on its policy. See [MIGRATION § G1 inheritance fix](MIGRATION_v0.7.html#g1-inheritance-fix-behavior-change) for the worked example.

## Subscriptions & Webhooks

The HTTP daemon exposes **HMAC-signed webhook subscriptions** that turn the memory store into a message bus. Subscribers register a URL + filter (namespace, agent_id, event type), the daemon POSTs JSON payloads on matching events, and every payload carries an `X-AI-Memory-Signature: sha256=<hex>` header (HMAC-SHA256 over the body using the shared secret). The URL must be `https://` — a plaintext target is refused at create and at dispatch, loopback included (#3705); a receiver behind a private PKI is trusted by naming its certificate or CA in `config.toml` as `[subscriptions] ca_cert = "<PEM>"` (added to the public roots at boot; an unreadable or unparseable file refuses boot).

```bash
# Register a subscription (`events` is a comma-separated string;
# default "*" = every event type)
curl -X POST https://127.0.0.1:9077/api/v1/subscriptions \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://my-app.local/webhook",
    "secret": "shared-hmac-secret",
    "events": "memory_store,approval_requested",
    "namespace_filter": "team/project-x"
  }'
```

**SSRF hardening:** the subscription dispatcher refuses URLs resolving to private/loopback ranges (RFC1918, link-local, loopback) unless explicitly allowlisted at daemon startup. Webhook URLs that fail the resolution check at registration time are rejected with `400 Bad Request`.

**Canonical event types** (`WEBHOOK_EVENT_TYPES` in
`src/subscriptions.rs`): `memory_store`, `memory_promote`,
`memory_delete`, `memory_link_created`, `memory_link_invalidated`,
`memory_consolidated`, the v0.7 addition `approval_requested`
(subscribe to it to feed a human-in-the-loop UI; the paired
`approval_decided` event rides the K10 SSE stream), and the v1.0.0
addition `agent_notified` (one per committed `memory_notify`; its
details block carries the recipient, a correlation id and a `sha256:`
digest of the body, never the body itself). `agent_notified` also fires
on a separate in-process wake bus that backs
`GET /api/v1/inbox/stream` — an agent that wants a low-latency push
should hold that SSE stream rather than subscribe a webhook, which is
operator egress and rides the shared dispatch semaphore.

For the full event catalog, payload shapes, and the retry / backoff contract, see [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.html) and the relevant [V0.7-EPIC](v0.7/V0.7-EPIC.html) tracks once they merge.

## Backup + Restore

See [Database Management → Backup](#backup) and [Database Management → Restore](#restore) below for the canonical procedures (live `sqlite3 .backup`, JSON export, file copy with WAL checkpoint). v0.7-specific notes:

- The `signed_events` table (schema v21) is **append-only through the application layer** but is a regular SQLite table at the storage layer — `.backup` and `VACUUM` work normally. Do not `DELETE` from it manually unless you're rebuilding the audit chain from a known-good source.
- The `memory_transcripts` and `memory_transcript_links` tables (schema v22) carry the zstd-3 BLOBs. They can be large — size the backup destination accordingly. `ai-memory export` covers memories + links only; transcripts ride along in file-level backups (`sqlite3 .backup` / `VACUUM INTO`).
- Ed25519 private keys at `~/.config/ai-memory/keys/*.priv` are **NOT** part of the database backup. Back them up separately, with the same care you'd give an SSH private key — losing them means losing the ability to sign as that agent. Public keys (`.pub`) are recoverable from peers via `identity export-pub`.

## Graceful Shutdown

The HTTP daemon handles SIGINT (Ctrl+C) and SIGTERM gracefully, through the
same path (#8193):

1. Stops accepting new connections
2. Waits for in-flight requests to complete
3. Checkpoints the WAL (`PRAGMA wal_checkpoint(TRUNCATE)`)
4. Exits cleanly

SIGTERM is the default signal of `systemctl stop` and `docker stop`; the
Dockerfile sets `STOPSIGNAL SIGTERM`. The in-flight request grace is
`--shutdown-grace-secs`. A failed signal registration is logged at `error`
level and is never read as a stop; but that signal then has no handler, so it
terminates the daemon at once, without a graceful drain. Stop the daemon with
the other signal, or fix the host. For systemd, `KillSignal=SIGINT` (or the
default SIGTERM) and `TimeoutStopSec=90` both work.

The stop budget is one number, 90 seconds, for every supervisor:
`TimeoutStopSec=90` (systemd), `docker stop -t 90` and `stop_grace_period: 90s`
(compose). It covers the default 30-second HTTP request grace period plus the
bounded background-writer, webhook-delivery, deferred-audit drain, and final
witness/checkpoint phases, leaving time for the visible exit-75 failure path.
The Docker default of 10 seconds is shorter and sends SIGKILL mid-drain, so set
it. Raise all of them together if you raise `--shutdown-grace-secs`.

If the webhook-delivery drain misses its 30-second budget, webhook
deliveries that had not started yet are recorded to the subscription DLQ
(`last_error = "shutdown_unstarted"`, listed by
`memory_subscription_dlq_list`) rather than dropped. The shutdown log line
counts the started, DLQ-recorded and unrecordable deliveries (#3979). A
crash or `SIGKILL` skips this step: webhook deliveries that had not started
are lost, and neither replay nor the DLQ shows them. Use the graceful stop
path above.

> **Note:** SIGINT and SIGTERM both drain and checkpoint the WAL before exit 0. `wake-hub`, `wake-listen`, `watch`, `curator` and `sync-daemon` use the same shared stop primitive.

The daemon exits with status **75 (`EX_TEMPFAIL`)** when it cannot certify a
safe shutdown or safely drop its Tokio runtime. Before final certification,
this means a background writer or deferred-audit drain missed its deadline;
the daemon deliberately skips the final witness/WAL checkpoint rather than
certify a racing writer. After final certification begins, the same status
means witness custody could not sign, the durable off-table anchor could not
be persisted, the WAL checkpoint failed, or the certification deadline
expired. In that case certification may be partially committed and is not a
clean-shutdown claim. During boot or serving, status 75 can also follow a
configuration, key/TLS, federation, database/storage initialization, listener,
or server transport error after lifecycle resources may have been created.
Always use the preceding `fatal daemon bootstrap/shutdown` diagnostic to
distinguish the cause; do not blindly restart-loop a configuration error.

For any shutdown certification failure, preserve the database, witness custody
directory, off-table head-anchor log, and adjacent
`.deferred-audit.journal.spool`, inspect disk/lock health, and restart only
after the stall is cleared. The occurrence spool is fsynced before queue
admission and replayed idempotently on the next boot. For a bootstrap failure,
correct the named configuration/credential/storage error before restarting.
The shipped systemd unit uses `RestartPreventExitStatus=75` so these failures
remain stopped for operator triage instead of entering an automatic loop.

The MCP server exits cleanly when stdin closes (AI client session ends).

## Database Management

### SQLite Settings

The database uses these pragmas (set automatically on open):

- **WAL mode** -- write-ahead logging for concurrent reads
- **busy_timeout = 5000** -- 5 second wait on lock contention
- **synchronous = NORMAL** -- balanced durability/performance
- **foreign_keys = ON** -- enforced referential integrity (links cascade on delete)

### Backup

**Live backup (while daemon is running):**

```bash
sqlite3 /path/to/ai-memory.db ".backup /path/to/backup.db"
```

**JSON export (includes links):**

```bash
ai-memory --db /path/to/ai-memory.db export > backup.json
```

**File copy (daemon must be stopped or use WAL checkpoint first):**

```bash
systemctl stop ai-memory
cp /path/to/ai-memory.db /path/to/backup.db
cp /path/to/ai-memory.db-wal /path/to/backup.db-wal 2>/dev/null
systemctl start ai-memory
```

### Restore

**From JSON (preserves links):**

```bash
ai-memory --db /path/to/new.db import < backup.json
```

**From SQLite backup:**

```bash
systemctl stop ai-memory
cp /path/to/backup.db /var/lib/ai-memory/ai-memory.db
systemctl start ai-memory
```

### Migration

The schema is auto-migrated on startup. The `schema_version` table tracks the current version; the canonical tip is the `CURRENT_SCHEMA_VERSION` constant in `src/storage/migrations.rs`, whose doc-comments carry the full per-version ladder. Migrations are forward-only and non-destructive.

Migration error handling: only expected errors (e.g., "duplicate column" when re-running a migration) are silently ignored. Real failures are propagated and will prevent startup, ensuring data integrity.

#### Rollback — snapshot-restore ([#1576](https://github.com/alphaonedev/ai-memory-mcp/issues/1576))

There is **no migration downgrade path — forward-only is by design**; the supported rollback is restoring the automatic pre-migration snapshot.

Before any schema-mutating upgrade runs, the binary snapshots the live SQLite file as a **sibling of the database** (never a temp dir), named:

```
<db-file>.pre-migration-v<FROM>-to-v<TO>-<token>.bak
# e.g. ai-memory.db.pre-migration-v54-to-v55-1765300000000000000.bak
```

(`snapshot_before_migration` / `PRE_MIGRATION_BACKUP_INFIX` in `src/storage/migrations.rs`; `<token>` is a monotonic nanosecond timestamp so repeated upgrades never collide.) The snapshot is produced with `VACUUM INTO`, so it is a transactionally-consistent, openable database — pending WAL frames are folded in and the source connection's SQLCipher keying is inherited. The migration **refuses to mutate the schema if the snapshot fails**.

Supported rollback procedure:

1. Stop the daemon: `sudo systemctl stop ai-memory`
2. Reinstall the previous binary (package downgrade, or restore the saved binary)
3. Restore the snapshot over the live file: `cp /var/lib/ai-memory/ai-memory.db.pre-migration-v<FROM>-to-v<TO>-<token>.bak /var/lib/ai-memory/ai-memory.db`
4. Remove stale WAL siblings: `rm -f /var/lib/ai-memory/ai-memory.db-wal /var/lib/ai-memory/ai-memory.db-shm`
5. Start the daemon: `sudo systemctl start ai-memory`

A missed step fails loudly rather than corrupting data: the substrate refuses to start a binary against a database newer than the schema it expects. Writes that landed between the migration and the rollback are lost with the snapshot restore — that is the rollback contract; drain traffic first if those writes matter. Postgres deployments roll back with their standard `pg_dump`/`pg_restore` discipline (see [`production-deployment.md` §4](production-deployment.html)).

### Upgrade Procedure

1. Stop the service: `sudo systemctl stop ai-memory`
2. Backup the database: `sqlite3 /var/lib/ai-memory/ai-memory.db ".backup /var/lib/ai-memory/ai-memory-backup.db"`
3. Install the new binary (e.g., `cargo install ai-memory` or replace the binary at `/usr/local/bin/ai-memory`)
4. Start the service: `sudo systemctl start ai-memory`

Schema migrations run automatically on startup. No manual migration steps are required.

**Before upgrading to v1.0.0: check your deployment shape (#3700).** From
v1.0.0 the security posture floor comes from the DECLARED `[deployment]
shape` (#3714): `production`, `federated` and `hive` pin `asi-hard` and
every anti-cascade protection, and such a declared shape with a protection
knob set below its floor REFUSES to boot. A node whose configuration looks
like a fleet (peers, a peer allowlist, inbound certificate bindings,
`mcp_federation_forward_url`, `[wake_hub]`, or two or more registered
agents) but still declares `singleton` is NOT re-postured: the boot warns
once, records it, and names the line to declare. Run the detector first,
with the new binary against the existing database and environment:

```bash
ai-memory doctor            # "Deployment shape detector (#3700)"
ai-memory doctor --json | jq '.sections[] | select(.name | startswith("Deployment shape"))'
ai-memory config show       # the declared shape's derivation table (#3714)
```

It reports the declared shape, the observed floor and its signals, the
exact `[deployment] shape = "…"` line to declare, the posture and its
origin, the protections that are off, and the boot verdict the next boot
will reach, without refusing anything. Then declare the shape the node
is — promotion is an operator act. See
[`SECURITY.md`](SECURITY.html) "The deployment-shape detector (#3700)".

**Before upgrading to v1.0.0: transit encryption becomes a floor (#3705).**
From v1.0.0 the daemon serves TLS only, on every host, loopback included.
A SINGLETON with no `--tls-cert`/`--tls-key` generates and renews an
installation-local certificate under `<key_dir>/tls/` (#3709 item 1;
clients trust `<key_dir>/tls/local-ca.pem`); a deployment whose DECLARED shape
is not `singleton` (`[deployment] shape` = team / production / federated /
hive, #3714) must bring enterprise PKI —
`--tls-cert <fullchain.pem> --tls-key <key.pem>` — and is refused without
it (3x7 audit ruling: an unmanaged CA in an enterprise estate is an audit
finding); a plaintext listener is refused everywhere; every `http://`
federation peer and
webhook target is refused (loopback included); a PostgreSQL DSN must pin
`sslmode=verify-full`; an `http://` `mcp_federation_forward_url` refuses
boot; and the former `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` /
`AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS` acknowledgements refuse boot when set.
`AI_MEMORY_REQUIRE_TLS` accepts `1`/`true`/`yes`/`on` (or unset); a falsy or
unrecognised token refuses. Run the detector first:

```bash
ai-memory doctor            # third section: "Transit encryption (#3705)"
ai-memory doctor --json | jq '.sections[2]'
```

It lists the selector token, armed downgrade paths, the forward-URL scheme,
the store DSN `sslmode`, the plaintext webhook targets already stored, and
the boot verdict, without refusing anything. Prepare the listener's
material by shape — a singleton needs nothing (first boot generates the
local certificate); a fleet brings its PKI via `--tls-cert`/`--tls-key`
(see [`SECURITY.md`](SECURITY.html) "Bring your own certificate") — moving
peers and webhooks to `https://`, and appending
`?sslmode=verify-full&sslrootcert=<ca.crt>` to the DSN. All `curl` examples
in this guide assume the daemon's certificate is trusted
(`--cacert <key_dir>/tls/local-ca.pem` for the zero-config certificate).

### Database Maintenance

Manually trigger garbage collection:

```bash
# Via CLI
ai-memory gc

# Via API
curl -X POST https://127.0.0.1:9077/api/v1/gc
```

By default, GC archives expired memories before deleting them. To disable archiving and permanently delete instead, set `archive_on_gc = false` in `config.toml`. Archived memories are moved to a separate archive table and can be listed, restored, or purged:

```bash
# List archived memories
curl https://127.0.0.1:9077/api/v1/archive

# Restore an archived memory
curl -X POST https://127.0.0.1:9077/api/v1/archive/<id>/restore

# Purge all archived memories permanently (optional: ?older_than_days=N)
curl -X DELETE https://127.0.0.1:9077/api/v1/archive

# View archive statistics
curl https://127.0.0.1:9077/api/v1/archive/stats
```

**Disk space guidance:** Approximate database growth: ~2KB per memory (keyword tier), ~3.5KB per memory (semantic tier, 384-dim embeddings), ~5KB per memory (768-dim embeddings). WAL file may grow up to ~50MB during heavy write bursts; checkpoint occurs on graceful shutdown. Archive table grows unboundedly -- use `ai-memory archive purge` periodically.

Compact the database (reduces file size after many deletions):

```bash
sqlite3 /path/to/ai-memory.db "VACUUM"
```

Rebuild the FTS index (if it becomes corrupt):

```bash
sqlite3 /path/to/ai-memory.db "INSERT INTO memories_fts(memories_fts) VALUES('rebuild')"
```

## Agent Identity (NHI)

Introduced in v0.6.0 via Task 1.2. Every memory carries `metadata.agent_id`, a
best-effort Non-Human Identity marker for the agent that stored it. Design
context and the threat model are tracked on issue [#148](https://github.com/alphaonedev/ai-memory-mcp/issues/148).

### Trust model

**`metadata.agent_id` is a *self-asserted* identity string — treat it as a claim,
not proof, even on an *attested* write.** Any caller able to invoke the CLI / MCP /
HTTP API can set any well-formed `agent_id`; what a signature attests is the
`attest_level`, not that the id itself is trustworthy for authorization. Use such
an id for provenance, audit, and filter scoping — **never as an authorization gate
on its own.** (Whether an *unsigned* write is accepted at all is governed by the
store-path attestation gate below — **required by default on the HTTP direct-write surface only** since v1.0.0 (#1985, correcting #1751); MCP/CLI stay permissive.)

**Store-path attestation (#626 Layer-3, v0.7.0).** A caller holding the agent's
keypair can upgrade a write from claimed to attested by presenting a detached
Ed25519 `signature` over the canonical `SignableWrite` envelope (`agent_id` +
`namespace` + `title` + `kind` + `created_at` + `sha256(content)`) on any store
surface — CLI (`ai-memory store --sign`), MCP (`memory_store`), or HTTP
(`POST /api/v1/memories`). The daemon verifies it against the agent's bound
public key (registered via `memory_agent_register` + bind-key) and stamps
`metadata.attest_level = "agent_attested"`; a forged signature is rejected with
`403 ATTESTATION_FAILED`. As of v0.9.0 ([#1751](https://github.com/alphaonedev/ai-memory-mcp/issues/1751)), agent attestation is
**REQUIRED by default** on writes — an unsigned write is now rejected
(`403 ATTESTATION_FAILED`) rather than landing `claimed`. Set the explicit
opt-out `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` (or `=false`) to restore the
pre-v0.9 permissive posture (unsigned → `claimed`); any other value falls
through to the required default, so a typo fails closed. Agent registration
itself landed earlier as Task 1.3.

- **Signed writes and `on_conflict=version` (#9554):** `title` is part of the
  signed `SignableWrite` envelope. When a signed store specifies
  `on_conflict=version` and the title already exists (requiring a server-side
  rename), the server refuses with `409 SIGNED_CONFLICT_RENAME_REFUSED` naming
  `on_conflict=version` rather than verifying over a renamed title or
  persisting an invalid `metadata.write_signature`. Retry with a unique title
  or `on_conflict=merge`.
- **Signed writes across mismatched secret-screen modes (#9555):** Forwarded
  stores carry the signer's active `AI_MEMORY_SECRET_SCREEN_MODE` via the
  `X-AI-Memory-Secret-Screen-Mode` header. When the signer's screening is at
  least as strict as the daemon's (e.g., signer `redact`, daemon `off`), the
  daemon accepts and stores the verified redacted copy as `agent_attested`.
  When the signer is less strict than the daemon (e.g., signer `off`, daemon
  `redact` or `refuse`) and secret screening alters or rejects the payload, the
  daemon fails closed with `403 SECRET_SCREEN_MODE_MISMATCH` naming both modes
  without echoing any secret text.

### Resolution precedence

**CLI and MCP (process-scoped):**

1. Explicit caller value (`--agent-id`, MCP `agent_id` tool param, or
   `metadata.agent_id` embedded in an MCP store request)
2. `AI_MEMORY_AGENT_ID` environment variable
3. (MCP only) `initialize.clientInfo.name` → `ai:<client>@<hostname>` (durable, pid-free since #1720)
4. `host:<hostname>` (durable host-scoped default, pid-free since #1720)
5. `anonymous:pid-<pid>-<uuid8>` (only when hostname is unavailable)

**HTTP daemon (request-scoped, no process-level default):**

1. `agent_id` field in `POST /api/v1/memories` body
2. `X-Agent-Id` request header
3. `anonymous:req-<uuid8>` (synthesized per-request, logged at WARN)

### Read-path visibility caller (v0.7.0 #1468 / #1469)

The precedence ladders above resolve the **write-path** identity that gets
stamped into `metadata.agent_id`. The MCP **read** tools that enforce
per-row `scope=private` ownership — `memory_session_start`, `memory_list`,
`memory_search`, `memory_recall` — resolve their *visibility caller*
through a **separate, narrower** ladder:

1. `AI_MEMORY_AGENT_ID` environment variable (when set + shape-valid)
2. `None` — trust-all, single-tenant read posture

The synthesized `ai:<client>@<hostname>` / `host:<hostname>` clientInfo /
host identities are **deliberately NOT** used for the read-path visibility
caller: historically (pre-#1720 B1) they embedded the live PID, so they
could never equal the `metadata.agent_id` an *earlier* process wrote, which
would make every prior-session private row invisible to its own owner.
#1720 B1 makes those *write*-side stamps durable + pid-free, but this read
ladder still resolves the caller from `AI_MEMORY_AGENT_ID` only — durable
stamps make a future enforced-read opt-in safe, they do not flip filtering on. When `AI_MEMORY_AGENT_ID` is set, the read tools drop
cross-agent `scope=private` rows (rows owned by a different agent and not
shared/targeted at the caller) before they reach the wire; collective and
caller-owned rows always pass. When it is unset, the read path keeps the
v0.6.x trust-all behavior and returns every matching row.

Operators running a multi-tenant MCP host therefore MUST set
`AI_MEMORY_AGENT_ID` per tenant to get private-row isolation on reads;
leaving it unset is a single-tenant deployment choice, not a leak.

### Validation

Server-side validator:
`^[A-Za-z0-9_\-:@./]{1,128}$`

This admits prefixed forms (`ai:`, `host:`, `anonymous:`, `human:`, `system:`),
the `@` scope separator, `/` for future SPIFFE ids, and dots. Rejects whitespace,
null bytes, ASCII control chars, and shell metacharacters. Payloads attempting
SQL injection, JSON-path break-outs, or path traversal are all either validator-
rejected or neutralized by the sanitizer (Unicode homoglyphs rejected outright).

### Immutability guarantees

Once a memory is stored, `metadata.agent_id` is preserved across every mutation:

| Path | Preservation mechanism |
|---|---|
| `db::insert` UPSERT (dedup) | SQL `CASE WHEN json_extract(...) IS NOT NULL THEN json_set(...) ELSE excluded.metadata END` |
| `db::insert_if_newer` (sync merge) | Same SQL CASE WHEN clause |
| `db::update` with caller-supplied metadata | Caller preserves via `identity::preserve_agent_id` (every caller does — MCP `handle_store` dedup, MCP `handle_update`, HTTP `update_memory`) |
| `db::consolidate` | Takes `consolidator_agent_id` parameter; original authors preserved in `metadata.consolidated_from_agents` |

Admins running audit queries can rely on `metadata.agent_id` never changing
post-write unless the memory is deleted and recreated.

### Special metadata keys produced by the system

These are written by the server; treat as read-only in queries:

| Key | Written when | Shape |
|---|---|---|
| `agent_id` | Every write | String matching validator regex |
| `imported_from_agent_id` | `ai-memory import` without `--trust-source`, when the incoming JSON's `agent_id` differed from the caller's | String |
| `consolidated_from_agents` | `memory_consolidate` / `auto-consolidate` merges N sources | Array of deduplicated strings |
| `mined_from` | `ai-memory mine` (Claude / ChatGPT / Slack export import) | String: `"claude"`, `"chatgpt"`, `"slack"` |
| `derived_from` | `memory_consolidate` — array of source memory ids | Array of UUID strings |

### Filtering by `agent_id`

`list` and `search` accept an `agent_id` filter (exact match via SQLite
`json_extract`):

- CLI: `ai-memory list --agent-id alice`, `ai-memory search "x" --agent-id alice`
- MCP: `agent_id` property on the `memory_list` / `memory_search` tool inputs
- HTTP: `GET /api/v1/memories?agent_id=alice`, `GET /api/v1/search?q=x&agent_id=alice`

`recall` does **not** accept the filter (by spec).

### Operational warnings

- **Default identities expose the hostname.** When no explicit `agent_id` is
  set, memories are stamped `host:<hostname>` (durable, pid-free since #1720),
  exposing the host's name. For multi-tenant databases or any scenario
  where the DB is shared outside its origin host, require callers to set
  `AI_MEMORY_AGENT_ID` or `--agent-id` explicitly. See [#198] for tracked work
  on a config-level opt-out.
- **HTTP per-request anonymous fallback** emits a WARN log line
  (`HTTP memory write without agent_id body field or X-Agent-Id header;
  assigned anonymous:req-<uuid8>`). Grep for this in production logs to spot
  unauthenticated writes.
- **Import provenance** is restamped to the current caller by default. If you
  need to restore legacy `agent_id` values verbatim (e.g., migrating a backup),
  pass `--trust-source` explicitly.

### Related tracked issues

- [#148](https://github.com/alphaonedev/ai-memory-mcp/issues/148) — Task 1.2 design & NHI assessment
- [#196](https://github.com/alphaonedev/ai-memory-mcp/issues/196) — Store responses don't echo resolved agent_id
- [#197](https://github.com/alphaonedev/ai-memory-mcp/issues/197) — Filter values should run through validator
- [#198](https://github.com/alphaonedev/ai-memory-mcp/issues/198) — Config-level opt-out for hostname/PID leak

## Security Hardening

### Transaction Safety

Critical operations use `BEGIN IMMEDIATE` / `COMMIT` transactions to prevent data corruption under concurrent access:
- **`touch()`** -- the read-modify-write cycle for access count, `last_accessed_at` and the TTL floor extension is fully atomic (since v1.0.0 Boids item 1 it never changes tier or priority)
- **`consolidate()`** -- the multi-step merge (create new memory, delete originals, aggregate tags) is fully atomic

This prevents race conditions where two concurrent recalls could cause incorrect access counts or a lost TTL extension.

### FTS Query Injection Protection

All full-text search queries are sanitized before being passed to SQLite FTS5:
- Special characters (`*`, `"`, `(`, `)`, `:`, `+`, `-`, `^`, etc.) are stripped
- Remaining tokens are individually double-quoted (e.g., `auth flow` becomes `"auth" "flow"`)
- This prevents FTS query syntax injection that could cause errors or unexpected results

The sanitization is applied in `recall()`, `search()`, and `forget()` operations.

### Error Sanitization

The HTTP API never leaks internal database error details to clients. All `rusqlite::Error` and `anyhow::Error` responses are replaced with a generic `"Internal server error"` message. Detailed errors are logged server-side for debugging.

### Bulk Input Limits

To prevent memory exhaustion and abuse:
- **Bulk create** (`POST /memories/bulk`): Limited to 1,000 items per request
- **Import** (`POST /import`): Limited to 1,000 memories per request

Requests exceeding these limits receive a `400 Bad Request` response.

### Path Parameter Validation

All ID path parameters (e.g., `/memories/{id}`, `/links/{id}`) are validated before database queries are executed. Invalid IDs (empty, too long, containing null bytes) are rejected with a `400 Bad Request` response before any database access occurs.

### Input Validation

All write paths go through the validation layer (`validate.rs`):
- Title: max 512 chars, no control chars
- Content: max 64KB, no null bytes
- Namespace: max 512 chars; `/` allowed as hierarchy delimiter (no leading/trailing/empty segments); no backslashes/spaces/nulls
- Source: whitelist (user, nhi, claude [deprecated], hook, api, cli, import, consolidation, system, chaos, notify)
- Tags: max 50 tags, each max 128 bytes
- Priority: 1-10
- Confidence: 0.0-1.0, finite
- Relations: whitelist — nine at v0.8.0 (related_to, supersedes, contradicts, derived_from, reflects_on, derives_from, decomposes_into, depends_on, advances)
- IDs: max 128 bytes, no null bytes
- Timestamps: valid RFC3339
- TTL: positive, max 1 year

### Localhost Binding

By default, the HTTP daemon binds to `127.0.0.1` only. It is **not accessible from the network**. This is intentional -- `ai-memory` is a local-machine tool.

The MCP server communicates over stdio only -- no network exposure.

### CORS

The HTTP server uses `CorsLayer::new()` (deny-by-default) since v0.5.4-patch.6. Cross-origin requests are rejected unless explicitly configured. For production, use a reverse proxy with restrictive CORS headers if you need to allow specific origins.

### Authentication

The HTTP daemon takes an optional shared API key — the top-level `api_key = "…"` field in `config.toml` (there is no `--api-key` serve flag, and **`AI_MEMORY_API_KEY` is not read by `src/`**). Container deployments inject it via `AI_MEMORY_API_KEY`, consumed by `entrypoint.plan-c.sh` which renders `api_key = "${AI_MEMORY_API_KEY}"` into the generated `config.toml` (that **is** the HTTP shared key; see also [#3197](https://github.com/alphaonedev/ai-memory-mcp/issues/3197) — the Plan-C entrypoint interpolates the same variable unescaped). The `${AI_MEMORY_API_KEY:-${OPENROUTER_API_KEY}}` fallback reuses one secret for two roles; it does not make the variable "the LLM-vendor key". When configured, every endpoint except `/api/v1/health` requires it. **The supported credential channel is the `x-api-key` request header**; the `?api_key=` query-parameter form is **deprecated** ([#1574](https://github.com/alphaonedev/ai-memory-mcp/issues/1574)) — URL-embedded credentials leak into access logs, `Referer` headers, and proxy logs (rejected by default unless explicitly opted in for legacy back-compat). `AI_MEMORY_REQUIRE_API_KEY=1` hard-refuses keyless daemon start on any bind host ([#1458](https://github.com/alphaonedev/ai-memory-mcp/issues/1458)).

With no `api_key` configured the standard HTTP surface is unauthenticated — acceptable only for the default localhost-bound, single-user posture. The MCP (stdio) and CLI surfaces have no key mechanism by design; they are local-process interfaces.

**Admin-role gate (v0.7.0 #943/#945/#946 cluster + #1570).**
Corpus-scale endpoints (`/stats`, `/gc`, `/export`, `/import`,
`/agents` list, `/forget`, `/namespaces` list, `/taxonomy`,
`/archive` list + stats, `/skill/*`) additionally require an **admin**
caller. The allowlist is `[admin] agent_ids = [...]` in `config.toml`
plus the `AI_MEMORY_ADMIN_AGENT_IDS` env var; when empty (the default)
these endpoints return 403 to every caller. Per
[#1570](https://github.com/alphaonedev/ai-memory-mcp/issues/1570), the
secure default is `AI_MEMORY_ADMIN_HEADER_TRUST` **OFF**: on a
deployment with admin ids configured but NO `api_key`, a bare
self-asserted `X-Agent-Id` naming an admin id is REFUSED admin-role
resolution, and the daemon emits a boot WARN naming the flag. Set `AI_MEMORY_ADMIN_HEADER_TRUST=1` only on isolated / mTLS-fronted
deployments that need the legacy trust-the-header posture. Under an engaged
`asi-hard` or `enterprise-federation` posture (`#3065`, `#9947`), the daemon
refuses to boot with `AI_MEMORY_ADMIN_HEADER_TRUST=1` unless **one** of the
two permitted topologies holds: `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce`
**or** `--mtls-allowlist` admits **exactly one** client-cert fingerprint
(single-fingerprint mTLS proxy). Enrolling `agent_api_keys` under `advisory`
or `off` mode does **not** backstop header-asserted identity because unkeyed
`X-Agent-Id` principals remain `Binding::Claimed`; `ai-memory doctor` evaluates
the exact same predicate (`admin_header_trust_boot_refusal`). Every
admin-role decision (allow or deny) lands in the forensic audit chain.

**Key bootstrap needs a verified admin (#8494).** Binding an attestation
public key is the root of every later signature check, so
`POST /api/v1/agents/{id}/pubkey/challenge` and
`PUT /api/v1/agents/{id}/pubkey` do not accept a CLAIMED admin header
(the shared `api_key` plus `X-Agent-Id: <admin>`), in any
`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY` posture. They require either an
admin that presents its own enrolled per-agent key (`X-API-Key` bound to that
admin id; enrol it with `agents bind-api-key`), or the explicit operator
opt-in `AI_MEMORY_ADMIN_HEADER_TRUST=1` while the enrolled registry is empty
(#8574; an authoritative store read confirms emptiness, and a read error refuses).
Once any per-agent key is enrolled, that opt-in cannot authorize a header claim
to bind keys. A refusal returns 403, binds nothing, and records `bind_agent_pubkey`
with the applicable principal/registry refusal reason in the forensic audit chain.

#### SQLite and Postgres bootstrap (#8537)

`ai-memory agents bind-key` is a
local SQLite command; it does not bind a key in a Postgres-backed daemon.
For Postgres, use a build with `sal,sal-postgres` and enrol an
allowlisted admin's per-agent key in the daemon's own store:
`ai-memory agents bind-api-key --agent-id <admin-id> --token-file <0600-token-file>`.
Select that Postgres store with `AI_MEMORY_STORE_URL_FILE` pointing to a protected
URL file; the verb also accepts `--store-url <postgres-url>`, but the file channel
keeps credentials off argv. Wait for a successful daemon key-registry refresh
(or restart if refresh is disabled), then authenticate as that admin with its
enrolled `X-API-Key` for the HTTP challenge and proof-of-possession bind above.
The MCP stdio local-operator path is unchanged.

**Minting and revoking an api-key needs a verified admin (#8535, #7707).**
`POST /api/v1/agents/{id}/api-key` and `POST /api/v1/agents/{id}/api-key/revoke`
use two defense-in-depth layers: once per-agent keys are enrolled in the live
registry, `require_admin` (#7707) refuses a CLAIMED admin header (the shared
`api_key` plus `X-Agent-Id: <admin>`) across all identity modes with the generic
`403 {"error":"admin role required"}` and an `admin_role` forensic row carrying
outcome `rejected_unattested_admin_identity` (no admin-allowlist enumeration
oracle). When the in-memory registry snapshot is empty (bootstrap or stale
cache), the route's principal gate (`require_key_bound_admin`, #8535/#8574)
still refuses a claimed admin with `403`, recording an `agent_api_key_mint` /
`agent_api_key_revoke` row with reason `claimed_admin_not_key_authenticated`
(or `header_trust_refused_registry_enrolled` /
`header_trust_refused_registry_unreadable` when `AI_MEMORY_ADMIN_HEADER_TRUST=1`
sees a non-empty or unreadable authoritative store), and no key is stored or
removed. Without this a header claim could mint an admin's own per-agent key and
so satisfy the bind gate. The route requires either an admin presenting its own
enrolled per-agent key, or the explicit operator opt-in
`AI_MEMORY_ADMIN_HEADER_TRUST=1` while the authoritative registry is empty. **Bootstrapping the first admin key** (the
supported path is the local-operator CLI on the data-tier host, which is
ungated): write the token (at least 32 bytes) to an owner-only file and enrol it from that file.
The CLI refuses a token on argv (`--token`, #3781) because argv is
world-readable via `/proc/<pid>/cmdline`:

```bash
( umask 077; openssl rand -hex 32 > /etc/ai-memory/admin-key.token )
ai-memory agents bind-api-key --agent-id <admin> \
  --token-file /etc/ai-memory/admin-key.token
```

`AI_MEMORY_AGENT_API_KEY_FILE=/etc/ai-memory/admin-key.token` is the equivalent
environment channel. The admin then presents the file's contents as `X-API-Key`.
An `ai-memory mcp` process also reads this variable (#9367): with
`mcp_federation_forward_url` configured it sends the file's key as `X-API-Key` on
every forwarded write. **Warning:** do not leave an enrolment or admin token
exported in `AI_MEMORY_AGENT_API_KEY_FILE` in a shell or unit where an MCP process
starts; point it only at that agent's own per-agent key file.
Both readers of this file (`bind-api-key` and the MCP forwarder) refuse a file
that is not a regular file, larger than 4096 bytes, not owned by the current
user or root, or readable by group or others. A symlink is followed on purpose:
mounted secrets (a Kubernetes secret volume, for example) are symlinks, so the
checks apply to the file the link reaches. Keep the key file and every
directory on its path writable only by its owner, so no other user can swap the
link target.
The alternative, **WARN-flagged and weaker**: start the daemon once with
`AI_MEMORY_ADMIN_HEADER_TRUST=1` (the boot WARN names it), mint the key over
HTTP, then unset the variable. The opt-in works only while this daemon's enrolled registry is empty (bootstrap, or after every key is revoked; emptiness is confirmed by an authoritative store read, and a store error refuses, recorded with reason `header_trust_refused_registry_unreadable`) (#8574): once ANY
per-agent api key is enrolled, in every identity mode, the daemon refuses claimed admins on
every admin route (`403` generic refusal + `rejected_unattested_admin_identity` when in the live snapshot per #7707, and `header_trust_refused_registry_enrolled` when caught by the authoritative store read on an empty snapshot per #8574), so a header claim can never extend
the registry that backstops it; a lost admin key is re-enrolled with the CLI on
the data-tier host. On any request admitted past `require_admin`, a malformed `{id}` is a `400` before any audit row is written (#8536),
on these routes and on the pubkey bind routes.

For the **peer-to-peer sync mesh** (v0.6.0+), authentication is provided by mTLS fingerprint pinning — see "Peer-mesh security" above. Sync endpoints WITHOUT mTLS are unauthenticated and MUST NOT be exposed to untrusted networks.

### Multi-User Warning

ai-memory is a single-user tool. Namespaces do not provide access control. If multiple users share a database, any user can read/write any namespace.

### TLS / HTTPS (v0.6.0+)

**ai-memory now supports native TLS** via `--tls-cert <pem>` + `--tls-key <pem>` on `serve`. rustls under the hood — no OpenSSL dep, no reverse proxy required:

```bash
ai-memory serve --tls-cert server.pem --tls-key server.key
```

Reverse proxy termination still works if you prefer it (nginx / Caddy / Traefik). For most deployments, the native TLS path removes a moving part.

### Minting an api-key behind a TLS-terminating reverse proxy ([#3474](https://github.com/alphaonedev/ai-memory-mcp/issues/3474) / [#3531](https://github.com/alphaonedev/ai-memory-mcp/issues/3531))

`POST /api/v1/agents/{id}/api-key` hands a **bearer secret to the wire**, so it
is refused unless the daemon's OWN listener is confidential. The daemon records
that posture once at boot, from exactly two facts it can verify about itself:

```
confidential = (--tls-cert AND --tls-key are both set)  OR  (the bind host is loopback)
```

The default is `false` — refuse. Nothing else feeds it.

**A same-host proxy already works, and needs no configuration.** The usual
nginx / Caddy / Traefik deployment terminates TLS and proxies to the daemon on
`127.0.0.1`. That daemon's bind host IS loopback, so the marker is confidential
and the mint route is available: the network hop is the proxy's TLS and the
plaintext hop is a loopback socket on one host.

**A daemon bound to a NON-loopback address without in-process TLS is refused.**
That is the proxy-on-another-host topology (and any `--host 0.0.0.0` bind
without `--tls-cert`/`--tls-key`). The mint route answers `403`:

```json
{
  "error": "credential_transport_not_confidential",
  "message": "this daemon's listener is neither loopback nor TLS-terminated in-process, so a minted bearer token would cross the wire in cleartext. Bind to loopback, configure --tls-cert/--tls-key, or enrol from the CLI on the data tier."
}
```

**This is the intended posture, not a gap.** The daemon cannot verify a claim
about a hop it did not terminate; the only evidence available to it would be a
request header, and a header is exactly what an attacker who can reach the
plaintext port also controls. There is deliberately **no trust-the-proxy
header, env var or config key** — adding one would turn the control into a
self-assertion, and what is being handed over is a live credential.
(`AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` acknowledges cleartext off-host
serving for CONTENT; it does not, and will not, unlock minting.)

Three supported ways to enrol in that topology:

**1. Enrol from the CLI on the host that owns the data tier.** The pre-#3474
path, unchanged, and the one to reach for when the daemon is not going to be
reconfigured:

```bash
# sqlite data tier (run on the host holding the database file). The token is
# read from an owner-only (0600) file: a token on argv is refused (#3781).
ai-memory agents bind-api-key --agent-id svc-indexer \
  --token-file /etc/ai-memory/svc-indexer.token
ai-memory agents revoke-api-key --agent-id svc-indexer

# postgres data tier — prefer the AI_MEMORY_STORE_URL / AI_MEMORY_STORE_URL_FILE
# channel over --store-url: a URL on argv is world-readable via /proc/<pid>/cmdline
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store-url ai-memory agents bind-api-key \
  --agent-id svc-indexer --token-file /etc/ai-memory/svc-indexer.token
```

You generate the token into that file; the CLI stores only its SHA-256 digest and never the
token. Make it at least 32 bytes — the HTTP route refuses anything shorter, and
a weaker secret is no better for being typed on a shell. Enrolment and
revocation reach a RUNNING daemon within `AI_MEMORY_AGENT_KEY_REFRESH_SECS`
(default 15 s) with no restart, so this is not a "restart to pick it up" path.

**2. Bind the daemon to loopback and put the proxy in front of it on the same
host.** This is the smallest change and it makes the marker confidential for
the reason above. An admin who is not on that host reaches the loopback
listener through a tunnel that terminates on it:

```bash
ssh -L 9077:127.0.0.1:9077 daemon-host
```

then POST `/api/v1/agents/{id}/api-key` at `127.0.0.1:9077` with the
`x-api-key` and `X-Agent-Id` headers from any admin client.

**3. Give the daemon its own TLS listener.** `serve --tls-cert … --tls-key …`
makes the listener confidential in-process, wherever it binds, so the mint
route is available even off-host. The proxy may still front it (TLS-to-TLS):

```bash
ai-memory serve --tls-cert server.pem --tls-key server.key
```

Revocation is deliberately **not** transport-gated: refusing a revocation is
strictly worse than performing one over a channel the operator already
accepted, and a revoke returns no secret.
`POST /api/v1/agents/{id}/api-key/revoke` therefore works in every topology.

### Enrolling a per-agent api-key: dispositions that will surprise you ([#3535](https://github.com/alphaonedev/ai-memory-mcp/issues/3535))

These properties of `POST /api/v1/agents/{id}/api-key` are deliberate, are easy
to hit on a first enrolment, and each answers with a distinct status.

**The target must already be a registered agent.** An id the `_agents`
roster does not know is refused:

```json
{ "error": "agent_not_registered", "agent_id": "svc-indexr" }
```

with `404`, and nothing is bound. A key bound to an id nothing registered is a
credential for a principal that does not exist: under the `enforce` identity
posture the presented key would bind an `X-Agent-Id` to that id, while the
governance `registered` level, the pending-action approver gate and
`agents bind-key` all consult the roster and see no such agent. A typo'd id
would otherwise mint a live bearer secret none of those controls can see. The
fix is one extra call by the same admin:

```bash
# The key is piped to curl as a config line (printf is a shell builtin), never an argument.
printf 'header = "x-api-key: %s"\n' "$KEY" |
  curl -sS -X POST https://daemon/api/v1/agents --config - \
  -H "X-Agent-Id: $ADMIN" \
  -H 'content-type: application/json' \
  -d '{"agent_id":"svc-indexer","agent_type":"service"}'
# then enrol its key
printf 'header = "x-api-key: %s"\n' "$KEY" |
  curl -sS -X POST https://daemon/api/v1/agents/svc-indexer/api-key --config - \
  -H "X-Agent-Id: $ADMIN" -d '{}'
```

This includes minting a key for **yourself**: the rule is about the target, not
the caller, so register the admin principal too. A deployment that uses the
approval gate has to anyway — approving a parked revoke requires a *registered*
approver — and `POST /api/v1/agents` with your own `agent_id` is a
self-registration that needs no admin role.

Two deliberate asymmetries. **`ai-memory agents bind-api-key` is NOT gated
this way** — it is a shell on the host that owns the data tier, where the
operator can already write the table directly, and it stays the bootstrap and
recovery path. **Revoke is not gated this way either**: refusing a revocation
is strictly worse than performing one, and revoking a key bound to an
unregistered id is exactly the cleanup needed for a binding that predates this
rule.

**One digest, one agent.** Binding a token whose `sha256` is already
enrolled to a *different* agent is refused with `409`:

```json
{ "error": "api_key_already_bound", "key_fingerprint": "9f2c4a1b7e05" }
```

and nothing changes. `agent_api_keys` is keyed by the token digest, so the
previous behaviour was to overwrite the row's agent: one live bearer
credential silently stopped authenticating as A and started authenticating as
B, with no signal to either and nothing on the audit chain saying a binding
had moved — and the enrolment it replaced was silently deleted. The refusal
deliberately does **not** name the incumbent (you supplied the token; a
refusal must not tell you whose credential it is). Re-binding the **same**
`(agent, token)` pair is still an idempotent success, and is a true no-op — the
recorded `bound_at` does not move, so a retried enrolment cannot rewrite when
the key was enrolled. The same rules apply to `ai-memory agents bind-api-key`,
which exits non-zero with the same disposition. To move a token deliberately:
revoke the incumbent binding first, or (better) mint a fresh token for the new
agent.

**When a queued MINT is approved, the token goes to the APPROVER.** If the
identity namespace (`_agents`) carries a governance policy whose `write` level
is `approve`, a mint is parked and the requester receives a `202` with a
`pending_id` and **no token** — none has been minted yet. A token cannot be
produced at queue time and delivered later without persisting it in raw form,
which this surface never does, so the mint happens at APPLY time: the approving
principal's `{"approve_pending_id": "<id>"}` request is what mints, and the
`200` it receives is the only place that token ever appears. Plan for the
approver to hand the token to the agent, or to the requester out of band; do
not go looking for it in the `202`. (A queued BIND has no such wrinkle — its
payload already carries the digest of a token you hold.)

**The mint rate limit is a FIXED window, so the real bound is 2N at a
boundary.** Ten mints per sixty seconds per admitted caller means a caller
straddling a window edge can issue up to **twenty** across two adjacent
seconds. That is burst shaping, not a bypass of the cap: the fixed window is
what keeps the limiter's table bounded and each decision auditable from one
`(window_start, count)` pair, and a sliding window is deliberately not used.
Size any alerting on mints-per-minute accordingly.

### Peer-mesh security (v0.6.0+) — MUST READ before deploying sync

The peer-to-peer sync mesh introduces new trust assumptions. Disclosed gaps and required mitigations:

#### Sync endpoints are unauthenticated without TLS (issue #231)

`POST /api/v1/sync/push` and `GET /api/v1/sync/since` accept connections from any caller when `serve` runs without `--tls-cert + --tls-key`. The handler accepts `sender_agent_id` from the request body without cryptographic proof.

**Production deployments MUST set `--tls-cert + --tls-key + --mtls-allowlist`** for the peer mesh. Without all three, any network-positioned attacker can push spoofed memories or pull the entire database.

#### sync-daemon server-cert verification (issue #232 — CLOSED by #1794 + #2448)

> **This section previously stated that `sync-daemon` accepts ANY server cert when invoked without `--client-cert`. That is no longer true, and the correction is load-bearing — do not re-introduce the old claim.**

`sync-daemon` **CA-validates** the peer's server certificate by default (#1794): reqwest's bundled webpki roots, plus any root you add with `--ca-cert <pem>` for a self-signed / private-CA peer. Precedence is **pinning > accept-any > CA-validate**:

| Posture | How to select it | Verification |
|---|---|---|
| **Pinning (strongest)** | `AI_MEMORY_FED_PEER_FINGERPRINTS=<pin-file>` | peer server cert pinned by SHA-256(DER) per SNI host, fail-closed for unpinned hosts (#1678) |
| **CA-validated (default)** | nothing to set; add `--ca-cert` for a private CA | full chain + hostname validation |
| **Accept-any (discouraged)** | requires ALL of `--insecure-skip-server-verify` + `--client-cert` + `--client-key` + `AI_MEMORY_FED_REQUIRE_SERVER_VERIFY=0` | **none** — any certificate is accepted |

Since #2448 the accept-any posture is **refused by default**: the flag alone no longer disables verification, and under `AI_MEMORY_SECURITY_PROFILE=asi-hard` the escape hatch is pinned shut (a falsy override refuses boot). Federation replicates plaintext memory content, so an unverified peer server is a direct disclosure surface.

**For untrusted networks, ALWAYS use mTLS in both directions AND pin peer server certs.** Set `--client-cert` + `--client-key` on the daemon, `--mtls-allowlist` on the peer's `serve`, and `AI_MEMORY_FED_PEER_FINGERPRINTS` on both.

#### Peer namespace scope and private-row visibility on `/sync/since` (issues #239, #948, #8261)

> **This section previously stated that any valid mTLS peer can paginate the entire database including other agents' `scope: private` memories. That is no longer true — do not re-introduce the old claim.**

`GET /api/v1/sync/since` is **default-deny by namespace and non-bypassable on private-row visibility**:

1. **Per-peer namespace allowlist (`AI_MEMORY_FED_PEER_ATTESTATION`).** Each enrolled peer is mapped to `allowed_namespaces` (for `/sync/since`) and `allowed_sender_agent_ids` (for `/sync/push`). A peer with no scope row receives an empty page (`scope_status: "no_allowlist_default_deny"`) unless the node has **no** configured allowlist and the operator sets the legacy migration knob `AI_MEMORY_FED_SYNC_TRUST_PEER=1` (which the enterprise posture check flags as a weakening and `AI_MEMORY_FED_PEER_ATTESTATION` overrides once configured).
2. **Outbound peer scope (`AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`).** The serving node additionally enforces the authenticated peer's outbound namespace scope before reading the store.
3. **Non-bypassable private-row visibility (`is_readable_on_query`, #8261).** Every candidate memory projected by `/sync/since` (on both the `since` and `after_seq` paths, and on both SQLite and PostgreSQL) is filtered through `is_readable_on_query` against the resolved federation caller. A `scope: private` memory (or an absent-scope private-by-default memory) owned by another agent is **never** projected to a non-owner / non-inbox-target peer — neither `metadata.federation_share = true` nor `AI_MEMORY_FED_SYNC_TRUST_PEER=1` bypasses private visibility. Legitimate `scope: shared` and `scope: collective` rows, rows owned by the pulling peer, and inbox rows addressed via `target_agent_id` project cleanly within the peer's allowed namespaces.

**Required operator discipline:**

1. **Enroll explicit per-peer namespace allowlists** in `AI_MEMORY_FED_PEER_ATTESTATION` and `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE`; leave `AI_MEMORY_FED_SYNC_TRUST_PEER` unset in production.
2. **Per-host cert separation and rotation.** Issue a distinct client cert per peer host and bind fingerprints to peer ids via `AI_MEMORY_FED_CERT_PEER_BINDING_MAP` (`enforce` mode).
3. **Cross-tenant separation.** For strict tenant isolation across shared/collective rows, run separate `ai-memory serve` instances with non-overlapping `--mtls-allowlist` and `AI_MEMORY_FED_PEER_ATTESTATION` configurations.

Issues [#238](https://github.com/alphaonedev/ai-memory-mcp/issues/238) and
[#717](https://github.com/alphaonedev/ai-memory-mcp/issues/717) are closed;
their v0.7 substrate disposition cites [PR #716](https://github.com/alphaonedev/ai-memory-mcp/pull/716).
That closure does not mean certificate SAN extraction shipped.

#### Sender identity checks and certificate binding

The receiver checks body `sender_agent_id` against `x-peer-id`: a different
sender requires an exact `allowed_sender_agent_ids` entry for that peer.
Missing headers and unauthorized mismatches return 403 unless the operator
sets the explicit bypass `AI_MEMORY_FED_TRUST_BODY_AGENT_ID=1`.
To bind the header to the presented certificate, configure
`AI_MEMORY_FED_CERT_PEER_BINDING_MAP` with certificate fingerprints and peer ids.
`AI_MEMORY_FED_CERT_PEER_BINDING=off|warn|enforce` controls this separate check:
`warn` is the Standard default and logs mismatches; `enforce` returns 401 for
a mismatch, an unmapped certificate, or a missing header on the binding acceptor.
Without that map/acceptor the certificate check is inert even in `enforce`.
The binding uses the operator's fingerprint map, not the certificate CN or SAN.

### mTLS setup recipe

1. Generate cert pairs (or reuse existing X.509 keypairs):

```bash
openssl req -x509 -newkey rsa:2048 -keyout server.key -out server.pem \
  -days 365 -nodes -subj "/CN=peer-a.local"
openssl req -x509 -newkey rsa:2048 -keyout client.key -out client.pem \
  -days 365 -nodes -subj "/CN=peer-a.client"
```

2. Compute and exchange SHA-256 fingerprints:

```bash
openssl x509 -in client.pem -outform DER | sha256sum
```

3. Build the allowlist file (one fingerprint per line; `sha256:` prefix and `:` separators are optional). Full-line `#` comments and inline trailing `# label` annotations after a fingerprint are both tolerated:

```
# peer A's client cert
sha256:25ab790783dbe969f994063db0412f1930e187e5e1e6c7d79bb76224a76b7bb7  # node-1
```

4. Run with all three flags:

```bash
ai-memory serve --tls-cert server.pem --tls-key server.key \
  --mtls-allowlist ./peers.allow

ai-memory sync-daemon --peers https://peer-b:9077 \
  --client-cert client.pem --client-key client.key
```

A peer without an allowlisted cert is rejected at the **TLS handshake** — well before any HTTP request reaches the application.

### mTLS client certificate to agent identity binding (v1.0.0, #8357)

An allowlisted certificate on its own proves network access, not WHICH agent is calling: without a binding, a request can assert any `X-Agent-Id`. Bind each certificate to one agent id with a map file in the same format as `AI_MEMORY_FED_CERT_PEER_BINDING_MAP` (one `<sha256-hex> <agent-id>` per line, optional `sha256:` marker and `:` separators, `#` comments):

```
# client cert of the ingest agent
sha256:25ab790783dbe969f994063db0412f1930e187e5e1e6c7d79bb76224a76b7bb7  ai:ingest@node-1
```

With `--check`, `serve` prints the parsed map as JSON and exits without starting:

```bash
export AI_MEMORY_MTLS_AGENT_BINDING_MAP=./agents.map
ai-memory serve --tls-cert server.pem --tls-key server.key \
  --mtls-allowlist ./peers.allow --check
```

- `AI_MEMORY_MTLS_AGENT_BINDING=off|warn|enforce` sets the posture. The default is `enforce` when the map is set and `off` when it is not, so an existing deployment with no map boots unchanged. Under `AI_MEMORY_SECURITY_PROFILE=asi-hard`, `AI_MEMORY_MTLS_AGENT_BINDING` is pinned to `enforce` (`off`/`warn` refuse boot). An empty or unknown value refuses boot. On an mTLS listener (`--mtls-allowlist` configured), `warn` or `enforce` with no map refuses boot (fail closed); on a non-mTLS listener (no `--mtls-allowlist`), `warn` or `enforce` with no map is INERT (logs a warning rather than bricking standalone `asi-hard` daemons).
- `enforce`: a request whose `X-Agent-Id` differs from the certificate's agent is refused `403 agent_id_certificate_mismatch`. A request with no `X-Agent-Id` acts as the certificate's agent. An enrolled per-agent api key (#2044) for a different agent is refused the same way, with or without `X-Agent-Id`, whatever `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY` says.
- A certificate on `--mtls-allowlist` that is not in the map cannot claim an agent id the map binds to another certificate: under `enforce` that request is refused `403 agent_id_certificate_mismatch` on every route (audit actor `anonymous:cert-unmapped`). An unmapped certificate claiming an id the map does not bind keeps the claimed id (binding `claimed`), as before #8357.
- `warn`: the request is served as the certificate's agent (the header is rewritten; a differing per-agent key does not win) and a warning is logged. An unmapped certificate claiming a bound id is served as claimed, with a `warn` audit row.
- Every mismatch, in `enforce` and in `warn`, writes a forensic audit row (kind `mtls_agent_binding`, actor = the certificate's agent).
- A matching request resolves with the authority binding `client_cert`, which counts as key-bound for the #2044 authority binding. Note that once per-agent API keys are enrolled, HTTP admin elevation (`require_admin` / `is_admin_caller_trusted`, #7707) requires the admin's own enrolled per-agent `X-API-Key` even when `AI_MEMORY_MTLS_AGENT_BINDING` is enabled.
- `/api/v1/sync/*`: the mTLS api-key bypass stays, but with a map the peer certificate must map to an agent (`403 agent_id_certificate_unmapped` under `enforce`), and that agent is the sync caller id. `X-Peer-Id` stays governed by `AI_MEMORY_FED_CERT_PEER_BINDING`.
- Boot is refused for an empty map, a malformed line, a duplicate fingerprint, an invalid or reserved agent id (for example `daemon`), a mapped fingerprint that is not on `--mtls-allowlist`, and a map without `--mtls-allowlist` (plain TLS cannot present a client certificate).
- mTLS with no map logs the boot warning "mTLS on, no agent binding map" and writes an audit row, so the unbound posture is visible.

### Data at Rest

The SQLite database is stored as a regular file. It is not encrypted. If you need encryption at rest, use filesystem-level encryption (LUKS, FileVault, BitLocker).

### MCP Notification Handling

The MCP server correctly handles all JSON-RPC notifications (requests without an `id` field). Notifications are processed but no response is sent, per the JSON-RPC 2.0 specification. This prevents protocol errors when any MCP client sends `notifications/initialized` or other notification messages.

### WAL Files

SQLite WAL mode creates two additional files alongside the database:
- `ai-memory.db-wal` -- write-ahead log
- `ai-memory.db-shm` -- shared memory file

Both are cleaned up on graceful shutdown (the daemon runs `PRAGMA wal_checkpoint(TRUNCATE)` on SIGINT). If the daemon crashes, these files persist but are automatically recovered on next open.

## HTTP API Endpoints

Maximum request body size: **2 MiB** (`HTTP_BODY_LIMIT_BYTES` in `src/lib.rs`).

The HTTP daemon exposes **111 production `.route(...)` registrations / 97 unique URL paths** (84 of 97 paths / 97 of 111 registrations PG-supported; canonical count via codegraph `codegraph_search kind=route limit=111` filtered to `src/lib.rs` excluding the `#[cfg(test)]`-gated test-only routes; multi-line-aware path extraction via `awk '/\.route\(/{in=1}in&&/"\/[^"]*"/{match($0,/"\/[^"]*"/);print substr($0,RSTART,RLENGTH);in=0}' src/lib.rs | sort -u`. Includes all 5 `#10646` Boid Poisoning PG-supported routes: `GET /api/v1/cost`, `POST /api/v1/memories/detect-contradiction`, `POST /api/v1/memories/{id}/corroborate`, `POST /api/v1/admin/quarantine/{id}/release-subtree`, and `GET`/`POST /api/v1/admin/record-stop`, plus 8 Prometheus gauges `ai_memory_swarm_guard_{trips_total,state}` and `ai_memory_cost_{tokens_total,rows_total,namespaces_total,advisory_micro_usd_total,estimated_usd_micros_total,refreshed_at_seconds}`. The table below lists the high-traffic surfaces — see [`docs/API_REFERENCE.md`](API_REFERENCE.html) for the complete enumeration):

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Deep health check (DB + FTS integrity) |
| `POST` | `/memories` | Create a memory |
| `POST` | `/memories/bulk` | Bulk create (max 1,000) |
| `GET` | `/memories/{id}` | Get a memory by ID (includes links) |
| `PUT` | `/memories/{id}` | Update a memory |
| `DELETE` | `/memories/{id}` | Delete a memory |
| `POST` | `/memories/{id}/promote` | Promote a memory to long-term |
| `GET` | `/memories` | List memories with filters |
| `GET` | `/search` | AND search with 6-factor scoring |
| `GET` | `/recall` | OR recall — pure read (access ladders folded from the ledger out of band) |
| `POST` | `/recall` | OR recall (POST body) |
| `POST` | `/forget` | Bulk delete by pattern/namespace/tier |
| `POST` | `/consolidate` | Consolidate 2-100 memories |
| `POST` | `/links` | Create a link between memories |
| `GET` | `/links/{id}` | Get links for a memory |
| `GET` | `/namespaces` | List namespaces with counts |
| `GET` | `/stats` | Aggregate statistics |
| `POST` | `/gc` | Trigger garbage collection |
| `GET` | `/export` | Export all memories and links |
| `POST` | `/import` | Import memories and links (max 1,000) |
| `GET` | `/archive` | List archived memories |
| `POST` | `/archive/{id}/restore` | Restore an archived memory |
| `DELETE` | `/archive` | Permanently delete archived memories (optional `?older_than_days=N`) |
| `GET` | `/archive/stats` | Archive statistics |

### HTTP API Request/Response Examples

Below are curl examples showing the exact JSON request bodies and response formats for the most important endpoints. The base URL is `https://127.0.0.1:9077/api/v1` — the daemon serves TLS only (#3705), so pass `--cacert <key_dir>/tls/local-ca.pem` (the zero-config local CA, #3709) or trust the CA that issued the daemon's `--tls-cert`.

#### POST /memories (Store)

Create a new memory. Only `title` and `content` are required; all other fields have defaults.

```bash
curl -X POST https://127.0.0.1:9077/api/v1/memories \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Project uses PostgreSQL 16",
    "content": "The production database runs PostgreSQL 16 with pgvector for embeddings.",
    "tier": "long",
    "namespace": "infra",
    "tags": ["postgres", "database"],
    "priority": 9,
    "confidence": 1.0,
    "source": "user",
    "ttl_secs": 604800
  }'
```

**Required fields:**
| Field | Type | Description |
|-------|------|-------------|
| `title` | string | Memory title (max 512 chars) |
| `content` | string | Memory content (max 64 KB) |

**Optional fields:**
| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `tier` | string | `"mid"` | `"short"`, `"mid"`, or `"long"` |
| `namespace` | string | `"global"` | Namespace for grouping (max 512 chars; `/` hierarchy delimiter allowed; no spaces) |
| `tags` | array | `[]` | String tags (max 50 tags, each max 128 bytes) |
| `priority` | integer | `5` | 1-10 (clamped) |
| `confidence` | float | `1.0` | 0.0-1.0 (clamped) |
| `source` | string | `"api"` | One of `VALID_SOURCES`: `user`, `nhi`, `claude` (deprecated), `hook`, `api`, `cli`, `import`, `consolidation`, `system`, `chaos`, `notify` |
| `expires_at` | string | (none) | Explicit expiry timestamp (RFC3339) |
| `ttl_secs` | integer | (none) | TTL in seconds (overrides tier default) |

**Response (201 Created):**

```json
{
  "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "tier": "long",
  "namespace": "infra",
  "title": "Project uses PostgreSQL 16",
  "agent_id": "alice"
}
```

(`agent_id` echoes the resolved caller identity per #196; `null` when
the write landed anonymously.)

If potential contradictions are found (memories with similar titles in the same namespace), the response includes:

```json
{
  "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "tier": "long",
  "namespace": "infra",
  "title": "Project uses PostgreSQL 16",
  "potential_contradictions": ["existing-id-1", "existing-id-2"]
}
```

Deduplication: if a memory with the same title+namespace already exists, it is upserted (tier never downgrades, priority keeps the maximum).

**Minimal example (defaults applied):**

```bash
curl -X POST https://127.0.0.1:9077/api/v1/memories \
  -H "Content-Type: application/json" \
  -d '{"title": "Quick note", "content": "Something to remember."}'
```

Response: `{"id": "...", "tier": "mid", "namespace": "global", "title": "Quick note", "agent_id": null}`

#### GET /memories/{id} (Get)

Retrieve a single memory by ID, including its links to other memories.

```bash
curl https://127.0.0.1:9077/api/v1/memories/a1b2c3d4-e5f6-7890-abcd-ef1234567890
```

**Response (200 OK):**

```json
{
  "memory": {
    "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "tier": "long",
    "namespace": "infra",
    "title": "Project uses PostgreSQL 16",
    "content": "The production database runs PostgreSQL 16 with pgvector for embeddings.",
    "tags": ["postgres", "database"],
    "priority": 9,
    "confidence": 1.0,
    "source": "user",
    "access_count": 3,
    "created_at": "2026-04-03T15:00:00+00:00",
    "updated_at": "2026-04-03T15:00:00+00:00",
    "last_accessed_at": "2026-04-10T09:30:00+00:00",
    "expires_at": null
  },
  "links": [
    {
      "source_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "target_id": "f7e8d9c0-b1a2-3456-7890-abcdef123456",
      "relation": "related_to",
      "created_at": "2026-04-05T12:00:00+00:00"
    }
  ]
}
```

**Response (404 Not Found):** `{"error": "not found"}`

Note: `last_accessed_at` and `expires_at` are omitted from the JSON when null.

#### GET /recall?context=... (Recall)

Fuzzy OR search with ranked results. A pure read (#1953): it writes nothing to `memories` and appends one `recall_observations` ledger row; the periodic fold job later bumps the access count and extends the TTL floor. Recall never promotes a memory — `memory_promote` is the only verb that raises a tier.

```bash
curl "https://127.0.0.1:9077/api/v1/recall?context=database+migration+postgres&namespace=infra&limit=5"
```

**Query parameters:**
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `context` | string | (required) | Search context / query text |
| `namespace` | string | (none) | Filter by namespace |
| `limit` | integer | `10` | Max results (capped at 50) |
| `tags` | string | (none) | Comma-separated tag filter |
| `since` | string | (none) | Only memories created after this RFC3339 timestamp |
| `until` | string | (none) | Only memories created before this RFC3339 timestamp |

**Response (200 OK):**

```json
{
  "memories": [
    {
      "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "tier": "long",
      "namespace": "infra",
      "title": "Project uses PostgreSQL 16",
      "content": "The production database runs PostgreSQL 16 with pgvector for embeddings.",
      "tags": ["postgres", "database"],
      "priority": 9,
      "confidence": 1.0,
      "source": "user",
      "access_count": 4,
      "created_at": "2026-04-03T15:00:00+00:00",
      "updated_at": "2026-04-03T15:00:00+00:00",
      "last_accessed_at": "2026-04-12T10:00:00+00:00",
      "score": 0.763
    }
  ],
  "count": 1
}
```

Each memory in the response includes a `score` field (float, rounded to 3 decimal places) representing the composite relevance score. Memories are returned sorted by score descending.

Recall is also available via POST for larger query bodies:

```bash
curl -X POST https://127.0.0.1:9077/api/v1/recall \
  -H "Content-Type: application/json" \
  -d '{
    "context": "database migration postgres",
    "namespace": "infra",
    "limit": 5,
    "tags": "postgres",
    "since": "2026-01-01T00:00:00Z"
  }'
```

#### PUT /memories/{id} (Update)

Partial update -- only provided fields are modified. All fields are optional.

```bash
curl -X PUT https://127.0.0.1:9077/api/v1/memories/a1b2c3d4-e5f6-7890-abcd-ef1234567890 \
  -H "Content-Type: application/json" \
  -d '{
    "content": "PostgreSQL 16.2 with pgvector 0.7 for embeddings. Upgraded 2026-04-10.",
    "priority": 10,
    "tags": ["postgres", "database", "pgvector"]
  }'
```

**Updatable fields:**
| Field | Type | Description |
|-------|------|-------------|
| `title` | string | New title |
| `content` | string | New content |
| `tier` | string | New tier (`"short"`, `"mid"`, `"long"`) |
| `namespace` | string | New namespace |
| `tags` | array | Replace tags entirely |
| `priority` | integer | New priority (1-10) |
| `confidence` | float | New confidence (0.0-1.0) |
| `expires_at` | string | New expiry (RFC3339) |

**Response (200 OK):** Returns the full updated memory object:

```json
{
  "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "tier": "long",
  "namespace": "infra",
  "title": "Project uses PostgreSQL 16",
  "content": "PostgreSQL 16.2 with pgvector 0.7 for embeddings. Upgraded 2026-04-10.",
  "tags": ["postgres", "database", "pgvector"],
  "priority": 10,
  "confidence": 1.0,
  "source": "user",
  "access_count": 4,
  "created_at": "2026-04-03T15:00:00+00:00",
  "updated_at": "2026-04-12T10:05:00+00:00"
}
```

**Response (404 Not Found):** `{"error": "not found"}`

**Response (409 Conflict):** `{"error": "title already exists in namespace ..."}` (if updating the title to one that already exists in the same namespace)

#### GET /archive (List Archived)

List memories that were archived by garbage collection.

```bash
curl "https://127.0.0.1:9077/api/v1/archive?namespace=infra&limit=20&offset=0"
```

**Query parameters:**
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `namespace` | string | (none) | Filter by namespace |
| `limit` | integer | `50` | Max results (capped at 1000) |
| `offset` | integer | `0` | Pagination offset |

**Response (200 OK):**

```json
{
  "archived": [
    {
      "id": "expired-memory-id",
      "tier": "short",
      "namespace": "infra",
      "title": "Temp debug session",
      "content": "Debugging connection pooling issue...",
      "tags": ["debug"],
      "priority": 3,
      "confidence": 1.0,
      "source": "claude",
      "access_count": 1,
      "created_at": "2026-04-01T10:00:00+00:00",
      "updated_at": "2026-04-01T10:00:00+00:00",
      "expires_at": "2026-04-01T16:00:00+00:00",
      "archived_at": "2026-04-02T00:30:00+00:00",
      "archive_reason": "gc"
    }
  ],
  "count": 1
}
```

#### POST /archive/{id}/restore (Restore)

Restore an archived memory back to the active memories table. The archived row's `original_tier` and `original_expires_at` are re-applied where present (legacy archive rows restore as `long` with no expiry).

```bash
curl -X POST https://127.0.0.1:9077/api/v1/archive/expired-memory-id/restore
```

**Response (200 OK):**

```json
{
  "restored": true,
  "id": "expired-memory-id"
}
```

**Response (404 Not Found):** `{"error": "not found in archive"}`

## Monitoring

### Health Endpoint (Deep Check)

```bash
curl https://127.0.0.1:9077/api/v1/health
```

The health check performs a **deep verification**:
1. Database is readable (runs `SELECT COUNT(*) FROM memories`)
2. FTS5 index integrity check (`INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')`)

Returns `200 OK` with `{"status": "ok", "service": "ai-memory"}` if healthy.
Returns `503 Service Unavailable` with `{"status": "error", "service": "ai-memory"}` if the database or FTS index is unhealthy.

### Stats Endpoint

```bash
curl https://127.0.0.1:9077/api/v1/stats
```

Returns:
- Total memory count
- Breakdown by tier
- Breakdown by namespace
- Memories expiring within 1 hour
- Total link count
- Database file size in bytes

### MCP Server Monitoring

The MCP server logs to stderr. Monitor via:

```bash
# If running via an AI client, check your client's MCP logs
# If running manually:
ai-memory mcp 2>mcp-server.log
```

Key log messages:
- `ai-memory MCP server started (stdio)` -- server is ready
- `ai-memory MCP server stopped` -- stdin closed (AI client session ended), server exiting

### Logs

The HTTP daemon logs via `tracing` with configurable levels:

```bash
# Info level (default recommended)
RUST_LOG=ai_memory=info,tower_http=info ai-memory serve

# Debug level (verbose, includes all HTTP requests)
RUST_LOG=ai_memory=debug,tower_http=debug ai-memory serve

# Trace level (extremely verbose)
RUST_LOG=ai_memory=trace ai-memory serve
```

With systemd, logs go to the journal:

```bash
sudo journalctl -u ai-memory -f
sudo journalctl -u ai-memory --since "1 hour ago"
```

### Monitoring Script Example

```bash
#!/bin/bash
HEALTH=$(curl -sf https://127.0.0.1:9077/api/v1/health | jq -r '.status')
if [ "$HEALTH" != "ok" ]; then
    echo "ai-memory health check failed"
    systemctl restart ai-memory
fi
```

## CI/CD Pipeline

The project uses GitHub Actions for continuous integration and release automation.

### CI (Every Push and PR)

Runs on `ubuntu-latest` and `macos-latest`:

1. **Formatting** -- `cargo fmt --check`
2. **Linting** -- `cargo clippy -- -D warnings -D clippy::all -D clippy::pedantic`
3. **Tests** -- `AI_MEMORY_NO_CONFIG=1 cargo test` (canonical counts on the [evidence page](https://alphaonedev.github.io/ai-memory-mcp/evidence.html))
4. **Dependency audit** -- `cargo audit`

Plus the script-based gates in `c8-precheck.yml` (caller-context
allowlist, vendor-literal lint, hardcoded-literal ratchet,
docs-vs-SSOT drift) and per-module coverage floors from
`coverage/thresholds.toml`. Uses `Swatinem/rust-cache@v2` for build
caching.

### Release (On Tag Push)

Triggered by tags matching `v*` (e.g., `v0.1.0`):

1. Builds release binaries for:
   - `x86_64-unknown-linux-gnu` (Ubuntu)
   - `aarch64-apple-darwin` (macOS ARM)
2. Packages each as `ai-memory-<target>.tar.gz`
3. Creates a GitHub Release with the artifacts

### Running CI Locally

```bash
# Replicate the CI checks
cargo fmt --check
cargo clippy -- -D warnings
cargo test
cargo build --release
```

## Multi-Node Sync

For multi-machine deployments (e.g., laptop + server, or multiple workstations), use the `sync` command to keep databases in sync.

### Manual Sync

```bash
# Pull remote changes to local
ai-memory sync /mnt/shared/ai-memory.db --direction pull

# Push local changes to remote
ai-memory sync /mnt/shared/ai-memory.db --direction push

# Bidirectional merge (recommended)
ai-memory sync /mnt/shared/ai-memory.db --direction merge
```

### Automated Sync via Cron

```bash
# Sync every 15 minutes (bidirectional merge)
*/15 * * * * /usr/local/bin/ai-memory --db /var/lib/ai-memory/ai-memory.db sync /mnt/shared/remote-memory.db --direction merge --json >> /var/log/ai-memory-sync.log 2>&1
```

Sync uses the same dedup-safe upsert as regular stores:
- Title+namespace conflicts are resolved by keeping the higher priority
- Tier never downgrades
- Links are synced alongside memories
- Safe to run concurrently from multiple machines (SQLite WAL mode handles locking)

### Sync via sshfs or rsync

If the remote database is on another machine, mount it or copy it first:

```bash
# Option 1: sshfs mount
mkdir -p /mnt/remote-memory
sshfs user@server:/var/lib/ai-memory /mnt/remote-memory
ai-memory sync /mnt/remote-memory/ai-memory.db --direction merge

# Option 2: rsync + sync + rsync
rsync -a server:/var/lib/ai-memory/ai-memory.db /tmp/remote.db
ai-memory sync /tmp/remote.db --direction merge
rsync -a /tmp/remote.db server:/var/lib/ai-memory/ai-memory.db
```

## Auto-Consolidation (Maintenance)

Auto-consolidation groups memories by namespace and primary tag, then merges groups with enough members into a single long-term summary. This reduces memory count and improves recall relevance.

### Manual Run

```bash
# Preview what would be consolidated
ai-memory auto-consolidate --dry-run

# Consolidate all namespaces (groups of 3+)
ai-memory auto-consolidate

# Only short-term memories, minimum 5 per group
ai-memory auto-consolidate --short-only --min-count 5
```

### Cron Schedule

```bash
# Run auto-consolidation daily at 3am, short-term memories only
0 3 * * * /usr/local/bin/ai-memory --db /var/lib/ai-memory/ai-memory.db auto-consolidate --short-only --json >> /var/log/ai-memory-consolidate.log 2>&1
```

## Man Page

Install the man page for system-wide documentation:

```bash
ai-memory man | sudo tee /usr/local/share/man/man1/ai-memory.1 > /dev/null
sudo mandb
man ai-memory
```

## Scaling Considerations

`ai-memory` is designed for single-machine use. It is not a distributed system.

- **Concurrency**: The daemon uses `Arc<Mutex<Connection>>` -- one write at a time, but this is fine for a single-user tool. SQLite WAL mode allows concurrent reads.
- **MCP concurrency**: The MCP server is single-threaded (synchronous stdio loop), one request at a time. This is by design -- MCP clients typically send one request at a time.
- **Database size**: SQLite handles databases up to 281 TB. Practically, performance stays excellent up to millions of rows.
- **Memory usage**: Minimal. The daemon holds only the connection and a path in memory. All data is on disk.
- **Multiple instances**: You can run multiple daemons on different ports with different databases. Do not point two daemons at the same database file. The MCP server and CLI can share a database (both use WAL mode).

## Troubleshooting

### Daemon won't start

**Port already in use:**
```bash
ss -tlnp | grep 9077
# Kill the existing process or use a different port
ai-memory serve --port 9078
```

**Database locked:**
```bash
# Remove stale WAL files (only if daemon is not running)
rm -f ai-memory.db-wal ai-memory.db-shm
```

**Permission denied:**
```bash
# Check file permissions
ls -la /path/to/ai-memory.db
# Ensure the user running the daemon has read/write access
```

### MCP server not connecting

**Binary not found:**
Check that the path in your MCP configuration (e.g., `~/.claude.json` for Claude Code user scope, or `.mcp.json` for project scope) is correct and the binary is executable.

**Database path issues:**
The MCP server opens the database at the path specified by `--db`. Ensure the directory exists and is writable.

**Protocol errors:**
Check stderr output. The MCP server logs parse errors and protocol issues to stderr.

### Slow queries

If recall or search is slow:

```bash
# Rebuild the FTS index
sqlite3 /path/to/ai-memory.db "INSERT INTO memories_fts(memories_fts) VALUES('rebuild')"

# Compact the database
sqlite3 /path/to/ai-memory.db "VACUUM"
```

### FTS index corruption

Symptoms: search returns no results or errors.

```bash
# Check integrity
sqlite3 /path/to/ai-memory.db "INSERT INTO memories_fts(memories_fts) VALUES('integrity-check')"

# Rebuild if corrupt
sqlite3 /path/to/ai-memory.db "INSERT INTO memories_fts(memories_fts) VALUES('rebuild')"
```

### Database is growing too large

```bash
# Check what's taking space
ai-memory stats

# Delete expired memories
ai-memory gc

# Delete all short-term memories in a namespace
ai-memory forget --tier short --namespace my-app

# Compact after deletion
sqlite3 /path/to/ai-memory.db "VACUUM"
```

### Key roles, the recovery escrow and `keys init` / `status` / `recover` (#3717)

Every deployment needs a fixed set of key ROLES under the key directory
(`AI_MEMORY_KEY_DIR`): the recovery anchor (`recovery.x25519.pub`), the
identity key (`<agent>.priv/.pub`), the daemon signer (`daemon.priv/.pub`),
the at-rest wrap key (`<agent>.x25519.priv/.escrow/.pub`) when at-rest
encryption is required or enabled, the local TLS material (`tls/`) on the
singleton shape, and the capability owner (`owner.priv/.caproot/.pub`) when
capability tokens are enabled. `ai-memory keys status` reports every role's
typed state — `present`, `MISSING`, `PARTIAL (recoverable)`, `PARTIAL
(private half LOST)`, `PARTIAL (unreadable)` or `operator-supplied` — and
the command that fixes it; `ai-memory doctor` renders the same table under
"Key posture (#3717)".

```bash
# First provisioning: mint the deployment RECOVERY keypair (its private
# half lands in the named file, created 0600 — move it OFF-NODE), enroll
# its public half, then mint every absent role. The at-rest key is minted
# ONLY together with its escrow (`<agent>.x25519.escrow`, the private half
# wrapped under the recovery key); without a recovery key `keys init`
# reports the at-rest role as CANNOT MINT HERE instead of minting it bare.
ai-memory keys init --recovery-key-out /media/operator-usb/ai-memory-recovery.key --host 10.1.2.3

# Preview only (writes nothing):
ai-memory keys init --dry-run

# A lost at-rest key: restore it from the escrow with the off-node file.
# The sealed rows are untouched throughout; they open again once the key
# is back. The public half is checked against the unwrapped secret, so an
# escrow of another key generation can never overwrite a live key.
ai-memory keys recover --recovery-key /media/operator-usb/ai-memory-recovery.key [--agent <id>]
```

`keys init` never mints over what exists: a role whose private half
survives is REPAIRED from it (a re-derived public half, a re-issued TLS
leaf under the existing CA, a backfilled escrow); a role whose private
half is LOST — `owner.pub` without `owner.priv`, `<agent>.x25519.pub`
without its `.priv`, `tls/local-ca.pem` without `local-ca.key` — REFUSES
the whole run before any write and names the remedy (restore from backup,
`keys recover` for an escrowed at-rest key, or remove the surviving files
to accept a fresh key). A group- or world-readable private file, or a
key directory that admits group/others, refuses the same way with the
`chmod` line. The BACK UP list `keys init` prints holds every private
file AND every escrow; the DISTRIBUTE list holds the public halves.

A key minted on the seal path before any recovery key was enrolled (an
`[encryption].at_rest = true` deployment that pre-dates #3717) has no
escrow: the operator log says so at mint, `keys status` reports the role
as `PARTIAL (recoverable)` with the enrolment remedy, and `keys init
--recovery-key-out <file>` enrolls the recovery key and backfills the
escrow from the live private half. The recovery-key holder can decrypt
every agent's at-rest content on the node — recoverability over
confidentiality, declared (#3557), never silent.

### Orphan key files

`ai-memory doctor --json` reports `orphan_key_files` in its Identity section.
The inventory reads the configured SQLite or PostgreSQL `_agents` registry,
including expired registrations, and reports an unknown count if that registry
cannot be read. It never treats an unavailable registry as empty.

Public-only `.pub` / `.x25519.pub` files without a sibling private key are reported separately as `enrolled_public_keys` (peer/guardian verification material) and retained unless both `--include-public-only` and `--yes` are supplied.

Preview using the same database and key directory as your deployment:

```bash
ai-memory --db /path/to/memory.db keys --key-dir /path/to/keys prune --dry-run
# store URL from AI_MEMORY_STORE_URL_FILE / AI_MEMORY_STORE_URL (src/cli/keys.rs:490); do not
# copy it onto the command line, where its password is visible in ps (#4577)
ai-memory keys --key-dir /path/to/keys prune --dry-run
```

Omitting both flags also performs a dry run. After reviewing the candidate names,
repeat with `--yes` instead of `--dry-run` to remove them. Registered agent keys
(including nested agent IDs and X25519 keys), daemon, operator, audit-witness, default capability-owner and recovery-anchor keys, hidden archive
directories and unrelated files remain protected. Symlink entries are skipped;
a symlink in the key directory's path is refused. Use the physical directory
path when the operating system exposes it through an alias. Key bytes are never
read or printed. Deletion holds a registry lock so a concurrent registration
cannot become a pruning candidate. PostgreSQL requires a `sal-postgres` build
and permission to read the registry; deletion also needs the table-lock privilege.

Tests use `ai_memory::identity::test_key_dir::install()` for in-process keys and
pass its returned path through `Command::env("AI_MEMORY_KEY_DIR", path)` for
child commands. Cargo's self dev-dependency enables the `test-support` feature
across the integration-test library boundary, including CLI children. Test builds
use this shared temporary fallback even when a child clears its environment;
ordinary production builds do not enable it. The test resolver panics on a key path under HOME, including aliases.

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
