<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# `config.toml` Complete Configuration Reference (v1.0.2 Patch 2 / v1.0.0 GA)

> **Open Source · Apache License 2.0 · v1.0.2 (Patch 2)** — Licensed under [Apache-2.0](../LICENSE) ([NOTICE](../NOTICE) · [SECURITY.md](../SECURITY.md)). Every key, type, default, and validation rule below is verified against the shipping `v1.0.2` (zero-migration Patch 2 over `v1.0.1` / `v1.0.0` GA) Rust codebase (schema `v109`, Rust `1.100.1` toolchain / `MSRV 1.98`).

This is the complete, source-verified reference for `ai-memory` `config.toml` at **v1.0.2 (Patch 2)** / **v1.0.0 GA** (schema `v109`). Every section, key, Rust type, compiled default, environment-variable override, validation rule, security constraint, and `ai-memory config` management command below is anchored directly in `src/config.rs`, `src/config/shape.rs`, `src/config/unknown_keys.rs`, `src/config/deprecated_keys.rs`, `src/config/auto_tag_endpoint.rs`, `src/config/inference_endpoint_transit.rs`, `src/swarm_guard/mod.rs`, `src/corroboration/config.rs`, `src/decision/mod.rs`, `src/handlers/monitoring.rs`, and `src/cli/commands/config.rs`.

For the complete v1.0.x surface inventory and end-to-end deployment guides, see:

- [Complete v1.0.0 GA Surface Reference](REFERENCE-V1.0.0-SURFACE.md) (all 106 MCP tools, 111 HTTP routes / 97 paths, 99/101 CLI subcommands, 30 `Memory` fields, 22 hooks, Schema `v109`)
- [What's New in v1.0.2 (Patch 2) & v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html)
- [Singleton MCP SQLite Deployment Guide](guides/singleton-mcp-sqlite.md)
- [Enterprise Federation Deployment Guide (PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0)](guides/enterprise-federation-pg19.md)
- [Admin Guide](ADMIN_GUIDE.md) and [CLI Reference](CLI_REFERENCE.md)

---

## Table of Contents

1. [File Location, Precedence, and Boot Validation](#1-file-location-precedence-and-boot-validation)
2. [Top-Level Scalar Keys](#2-top-level-scalar-keys)
3. [Deprecated v1 Flat Keys](#3-deprecated-v1-flat-keys)
4. [Sectioned Configuration Reference (All 31 Sections)](#4-sectioned-configuration-reference-all-31-sections)
   - [`[deployment]`](#deployment)
   - [`[encryption]`](#encryption)
   - [`[llm]` & `[llm.auto_tag]`](#llm--llmauto_tag)
   - [`[embeddings]`](#embeddings)
   - [`[reranker]`](#reranker)
   - [`[storage]`](#storage)
   - [`[limits]`](#limits)
   - [`[ttl]`](#ttl)
   - [`[scoring]`](#scoring)
   - [`[identity]`](#identity)
   - [`[boot]`](#boot)
   - [`[mcp]` & `[mcp.allowlist]`](#mcp--mcpallowlist)
   - [`[permissions]` & `[[permissions.rules]]`](#permissions--permissionsrules)
   - [`[capabilities]` & `[capabilities.issuers."<id>"]`](#capabilities--capabilitiesissuersid)
   - [`[governance]`](#governance)
   - [`[security]`](#security)
   - [`[admin]`](#admin)
   - [`[monitoring]`](#monitoring)
   - [`[logging]`](#logging)
   - [`[audit]` & `[audit.compliance.<preset>]`](#audit--auditcompliancepreset)
   - [`[transcripts]` & `[transcripts.namespaces."<pattern>"]`](#transcripts--transcriptsnamespacespattern)
   - [`[hooks]` & `[hooks.subscription]`](#hooks--hookssubscription)
   - [`[subscriptions]`](#subscriptions)
   - [`[verify]`](#verify)
   - [`[agents.defaults.recall_scope]`](#agentsdefaultsrecall_scope)
   - [`[confidence]`](#confidence)
   - [`[curator]` & Sub-Tables](#curator--sub-tables)
   - [`[wake_hub]`](#wake_hub)
   - [`[swarm_guard]`](#swarm_guard)
   - [`[corroboration]`](#corroboration)
   - [`[decision]`](#decision)
5. [Env-Only Configuration Knobs](#5-env-only-configuration-knobs)
6. [Annotated Copy-Pasteable `config.toml` Examples](#6-annotated-copy-pasteable-configtoml-examples)
7. [Managing Configuration with `ai-memory config`](#7-managing-configuration-with-ai-memory-config)

---

## 1. File Location, Precedence, and Boot Validation

### 1.1 Config File Path Resolution

`ai-memory` resolves `config.toml` automatically with no CLI flag required:

| Platform | Primary Path | Fallback / Shadow Behavior |
|---|---|---|
| **Linux / Windows** | `$XDG_CONFIG_HOME/ai-memory/config.toml` (or `~/.config/ai-memory/config.toml` when `XDG_CONFIG_HOME` is unset) | If `XDG_CONFIG_HOME` is set and that path does not exist while `~/.config/ai-memory/config.toml` exists, the legacy path is loaded with a one-shot stderr `WARN`. |
| **macOS** | `~/.config/ai-memory/config.toml` | If both `~/.config/ai-memory/config.toml` and `~/Library/Application Support/ai-memory/config.toml` exist, `~/.config` wins with a one-shot `WARN`. If only the Library file exists, it is honored with a one-shot `WARN`. New installs always write `~/.config/ai-memory/config.toml`. |

- **Skip config loading:** Set `AI_MEMORY_NO_CONFIG=1` (case-insensitive truthy tokens: `1`, `true`, `yes`, `on`) to ignore `config.toml` and boot on compiled defaults. Present non-truthy values emit a one-shot stderr warning and still load `config.toml`.
- **Atomic first-run creation:** Commands that seed a default commented template (`AppConfig::write_default_at` in `src/config/default_config_write.rs`) stage beside the target and publish atomically via `hard_link`. Existing regular files (or valid symlinks to regular files) are untouched; non-regular targets (directories, FIFOs, sockets, dangling symlinks) are refused.

### 1.2 Uniform Precedence Ladder

Across sectioned resolvers (`[llm]`, `[embeddings]`, `[reranker]`, `[storage]`, `[limits]`):

```text
CLI flag  >  AI_MEMORY_* environment variable  >  v2 [section] in config.toml
          >  deprecated v1 flat field in config.toml (one-shot WARN)
          >  compiled default
```

### 1.3 Fail-Closed Boot Loader vs Lenient Loaders

`serve`, `mcp`, and mutating CLI commands load through the fail-closed boot funnel (`AppConfig::load_for_boot`), exiting with **`EX_CONFIG` (`78`)** on any of the following:

1. **Unreadable existing file** (`EACCES`, `EIO`, `EISDIR`). A missing default file (`ENOENT`) boots cleanly on compiled defaults.
2. **Unknown keys at any nesting level (`src/config/unknown_keys.rs`):** Accepted keys (`194` leaf paths across `AppConfig`) are derived mechanically from `schemars::schema_for!(AppConfig)`. Any typo or invented key refuses boot, printing the dotted path, nearest sibling by Levenshtein distance, any same-name key elsewhere, and the repair command (`ai-memory config check --file <path>`). Map catch-alls (`[mcp.allowlist]`, `[transcripts.namespaces]`, `[curator.reflection_namespaces]`, `[curator.confidence_decay_half_life_days]`, `[capabilities.issuers]`) admit arbitrary map keys while still validating the value schema beneath them.
3. **Removed deprecated keys (`src/config/deprecated_keys.rs`):** Refused by name with the exact replacement. In v1.0.0, all 10 legacy v1 flat keys have `removed_in = None` (warn-only; still accepted).
4. **Malformed TOML:** Diagnostics report `path:line` only and never echo source lines so secrets such as `api_key` cannot leak into logs.
5. **Secret-handling & inference-transit refusals (`src/config.rs`, `src/config/inference_endpoint_transit.rs`):**
   - Inline `[llm].api_key = "..."` and `[embeddings].api_key = "..."` are **always rejected**.
   - Setting both `api_key_env` and `api_key_file` in `[llm]`, `[llm.auto_tag]`, or `[embeddings]` is **rejected** (mutually exclusive).
   - Non-loopback plaintext `http://` endpoints in `[llm].base_url`, `[llm.auto_tag].base_url`, `[embeddings].base_url`, `[embeddings].url`, `ollama_url`, or `embed_url` are **rejected** so memory content never leaves the host unencrypted. Loopback (`127.0.0.1`, `localhost`, `[::1]`) over `http://` is permitted.
6. **Compliance overclaim refusal (`[audit.compliance.<preset>]`):** An `applied = true` compliance preset claiming `encrypt_at_rest = true` while app-level encryption is inactive, or claiming reserved `pseudonymize_actors = true`, **refuses boot**.
7. **Deployment shape floor refusal (`[deployment].shape`):** Under hardened shapes (`production`, `federated`, `hive`), overriding any `FLOOR` setting below its floor (such as lowering `AI_MEMORY_SECURITY_PROFILE` or explicitly setting `[encryption].at_rest = false`) **refuses boot**.

Two deliberate carve-outs exist so operators can always recover and diagnose:

- **Egress loader (`backup`, `export`):** Warns on unknown keys instead of blocking data export or backup.
- **Lenient loader (`doctor`):** Allows `ai-memory doctor` to run and report broken configs.

---

## 2. Top-Level Scalar Keys

All 12 active top-level scalar fields of `AppConfig` (`src/config.rs`):

| TOML Key | Rust Type | Compiled Default | Env / CLI Override | Valid Values, Ranges & Security Notes |
|---|---|---|---|---|
| `schema_version` | `Option<u32>` | `None` (v1 flat parse) | — | Set to `2` for the canonical v2 sectioned shape (`[llm]`, `[embeddings]`, `[reranker]`, `[storage]`). When `>= 2` and legacy flat keys are also present, emits a one-shot drift WARN (sections win; legacy keys stay lowest-precedence fallback). |
| `tier` | `Option<String>` | `"semantic"` | CLI `--tier` (on `mcp`, `store`, `recall`; not on `serve`) | `keyword`, `semantic`, `smart`, `autonomous` (`FeatureTier`, `snake_case`). Unknown values fall back to `semantic`. |
| `db` | `Option<String>` | `"ai-memory.db"` (relative to cwd) | CLI `--db` > `AI_MEMORY_DB` | SQLite database file path. Leading `~` or `~/` expands to `$HOME`. Mutually exclusive with `--store-url` on `serve`/`curator`. Intentionally remains top-level in `schema_version = 2`. |
| `api_key` | `Option<String>` | `None` | — | Optional shared HTTP API key checked via `X-API-Key`. Marked `skip_serializing`, redacted in `Debug`, and zeroizable via `AppConfig::zeroize_secrets()`. Protect `config.toml` with `chmod 0600`. Without an API key, `serve` refuses non-loopback binds (exit `75`) and warns on loopback; `AI_MEMORY_REQUIRE_API_KEY=1` refuses keyless bind everywhere. |
| `autonomous_hooks` | `Option<bool>` | `false` | `AI_MEMORY_AUTONOMOUS_HOOKS` (`1`/`true`/`yes`/`on` vs `0`/`false`/`no`/`off`/empty) | When `true`, fires synchronous LLM `auto_tag` + `detect_contradiction` on every `memory_store`. Off by default because it adds an LLM round-trip to store latency. |
| `postgres_statement_timeout_secs` | `Option<u64>` | `30` | — | Applied via `after_connect` hook to every PostgreSQL pool connection. `0` disables the statement timeout. Ignored on SQLite. |
| `postgres_pool_max_connections` | `Option<u32>` | `32` (`clamp(cores * 4, 32, 128)`) | `AI_MEMORY_PG_POOL_MAX` | Must be `> 0`; non-positive or unparseable values fall through to default. PostgreSQL only. |
| `postgres_pool_min_connections` | `Option<u32>` | `2` | `AI_MEMORY_PG_POOL_MIN` | Must be `> 0`; non-positive or unparseable values fall through to default. PostgreSQL only. |
| `postgres_acquire_timeout_secs` | `Option<u64>` | `30` | `AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS` | Seconds `pool.acquire()` waits before failing. Must be `> 0`; non-positive falls through. PostgreSQL only. |
| `request_timeout_secs` | `Option<u64>` | `60` | — | Per-HTTP-request wall-clock timeout middleware applied to every axum route (`DEFAULT_REQUEST_TIMEOUT_SECS`). Protects against slow-POST / slowloris stalls. |
| `llm_call_timeout_secs` | `Option<u64>` | `30` | — | Per-LLM-call `tokio::time::timeout` (`DEFAULT_LLM_CALL_TIMEOUT_SECS`). On timeout, falls back to the LLM-absent path. |
| `mcp_federation_forward_url` | `Option<String>` | `None` (direct local SQLite) | — | When set (for example, `"https://127.0.0.1:9077"`), `ai-memory mcp` forwards write tools (`memory_store`, `memory_link`, `memory_delete`) to the local `ai-memory serve` daemon so writes participate in quorum fanout. |

---

## 3. Deprecated v1 Flat Keys

All 10 flat fields below were deprecated in `0.7.0` (`src/config/deprecated_keys.rs`). At **v1.0.0 GA**, their removal release is **unscheduled** (`removed_in: None`): they still parse and apply as lowest-precedence fallbacks with a one-shot stderr `WARN`. Run `ai-memory config migrate` to rewrite them into `schema_version = 2` sections.

| Legacy Key | Rust Type | v2 Replacement | Notes |
|---|---|---|---|
| `ollama_url` | `Option<String>` | `[llm].base_url` and `[embeddings].url` | Default `"http://localhost:11434"`. Subject to off-host plaintext `http://` refusal. |
| `embed_url` | `Option<String>` | `[embeddings].url` | Falls back to `ollama_url`. Subject to off-host plaintext `http://` refusal. |
| `embedding_model` | `Option<String>` | `[embeddings].model` | Legacy aliases `mini_lm_l6_v2` and `nomic_embed_v15` are canonicalized at resolve time. |
| `llm_model` | `Option<String>` | `[llm].model` | Ollama tag (for example, `"gemma4:e2b"`). |
| `auto_tag_model` | `Option<String>` | `[llm.auto_tag].model` | Default `"gemma3:4b"` for Ollama. |
| `cross_encoder` | `Option<bool>` | `[reranker].enabled` | Default `false` (`autonomous` tier preset enables it). |
| `default_namespace` | `Option<String>` | `[storage].default_namespace` | Default `"global"`. |
| `archive_on_gc` | `Option<bool>` | `[storage].archive_on_gc` | Default `true`. |
| `archive_max_days` | `Option<i64>` | `[storage].archive_max_days` | Default `None` (disabled); valid `1..=36500`. |
| `max_memory_mb` | `Option<usize>` | `[limits].max_storage_bytes` | **Inert / never enforced:** parsed and carried on `ResolvedStorage` but never enforced; emits a one-shot WARN. |

---

## 4. Sectioned Configuration Reference (All 31 Sections)

### `[deployment]`

Declared in `src/config/shape.rs` (`DeploymentSection`). Sets the node's deployment shape — the single primary input from which posture, transit, at-rest, and storage floors/defaults derive. Absent = `singleton` (upgrades never silently promote a node to a stricter shape).

| Key | Rust Type | Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `shape` | `Option<DeploymentShape>` | `"singleton"` | None (config-only) | Lowercase enum: `singleton`, `team`, `production`, `federated`, `hive`. Unknown tokens fail TOML parse loudly. |

#### Shape Derivation Matrix (`FLOOR` vs `default`)

An override **below** a `FLOOR` refuses boot; an override **above** a `FLOOR` (for example, hardening a `singleton` with `AI_MEMORY_SECURITY_PROFILE=asi-hard`) is always accepted. Any explicit operator value wins over a `default`. Run `ai-memory config show` to print this table for your config file.

| Derived Requirement | `singleton` | `team` | `production` | `federated` | `hive` |
|---|---|---|---|---|---|
| `security_posture` | `default: standard` | `default: standard` | `FLOOR: asi-hard` | `FLOOR: asi-hard` | `FLOOR: asi-hard` |
| `tls_required` | `FLOOR: true` | `FLOOR: true` | `FLOOR: true` | `FLOOR: true` | `FLOOR: true` |
| `plaintext_peers_allowed` | `FLOOR: false` | `FLOOR: false` | `FLOOR: false` | `FLOOR: false` | `FLOOR: false` |
| `api_key_required` | `default: false` | `FLOOR: true` | `FLOOR: true` | `FLOOR: true` | `FLOOR: true` |
| `http_identity` | `default: advisory` | `default: enforce` | `FLOOR: enforce` | `FLOOR: enforce` | `FLOOR: enforce` |
| `permissions_mode` | `default: enforce` | `default: enforce` | `FLOOR: enforce` | `FLOOR: enforce` | `FLOOR: enforce` |
| `governed_namespace_required` | `default: false` | `default: false` | `default: true` | `FLOOR: true` | `FLOOR: true` |
| `quarantine_unattributed` | `default: false` | `default: false` | `default: true` | `FLOOR: true` | `FLOOR: true` |
| `at_rest` | `default: off` | `default: off` | `FLOOR: required (pending escrow)` | `FLOOR: required (pending escrow)` | `FLOOR: required (pending escrow)` |
| `storage_backend` | `default: sqlite` | `default: sqlite` | `default: postgres` | `default: postgres` | `default: postgres` |

Notes:
- At v1.0.0, `hive` derives identically to `federated` (fleet join-token enrollment is planned work, not implemented yet).
- Under hardened shapes (`production`, `federated`, `hive`), `at_rest` is `RequiredPendingEscrow`: an explicit `[encryption].at_rest = false` refuses boot, while leaving it unset emits a boot WARN until key escrow is provisioned.

---

### `[encryption]`

Declared in `src/config.rs` (`EncryptionSection`). Controls **app-level per-row content encryption** (envelope versions `0x02` per-agent HKDF+AAD, `0x03` per-record DEK crypto-erasable, `0x04` erased tombstone, `0x05` E2E scope envelope crypto-erasable, and `0x06` post-quantum Envelope v3 ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM crypto-erasable; `0x03`, `0x05`, and `0x06` all support crypto-erase). Distinct from whole-database SQLCipher, which separately requires compiling with `--features sqlcipher` and passing a passphrase via `--db-passphrase-file` or `AI_MEMORY_DB_PASSPHRASE`.

| Key | Rust Type | Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `at_rest` | `Option<bool>` | `false` | `AI_MEMORY_ENCRYPT_AT_REST` (`1`/`true`/`yes`/`on`) | When `true`, seals memory `content` at rest with ChaCha20-Poly1305. Explicit `false` under `production`/`federated`/`hive` refuses boot. Note: `ai-memory doctor --posture enterprise-federation` check #15 on SQLite evaluates `AI_MEMORY_ENCRYPT_AT_REST=1` plus `--features sqlcipher` (setting only `[encryption].at_rest = true` does not satisfy check #15). |

---

### `[llm]` & `[llm.auto_tag]`

Declared in `src/config.rs` (`LlmSection`, `LlmAutoTagSection`) and `src/config/auto_tag_endpoint.rs`. No GPU or Ollama is required: any of the 14 recognized backends (local or cloud OpenAI-compatible APIs) is supported.

#### `[llm]`

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `backend` | `Option<String>` | `"ollama"` | `AI_MEMORY_LLM_BACKEND` | Closed set of 14 accepted selectors (`RECOGNIZED_LLM_BACKENDS`): `ollama`, `openai-compatible`, `openai`, `xai`, `anthropic`, `gemini`, `mistral`, `groq`, `together`, `cerebras`, `openrouter`, `fireworks`, `lmstudio`, `vllm`. Unrecognized selectors fail closed. |
| `model` | `Option<String>` | Backend-specific (see table below) | `AI_MEMORY_LLM_MODEL` | Passed verbatim to the chat endpoint. |
| `base_url` | `Option<String>` | Backend-specific (see table below) | `AI_MEMORY_LLM_BASE_URL` | Required when `backend = "openai-compatible"`. Non-loopback plaintext `http://` is **refused at config load**. |
| `api_key_env` | `Option<String>` | `None` (per-vendor fallback env chain) | `AI_MEMORY_LLM_API_KEY` (highest precedence) | Name of an environment variable holding the Bearer API key (for example, `"XAI_API_KEY"`). Mutually exclusive with `api_key_file`. |
| `api_key_file` | `Option<String>` | `None` | `AI_MEMORY_LLM_API_KEY` (higher precedence) | Path to a file whose first line is the Bearer API key (tilde-expanded). File mode `0400` (no group/other bits `0o077`) is enforced via `fstat` on the open fd; override with `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1`. Mutually exclusive with `api_key_env`. |
| `api_key` | `Option<String>` | `None` | — | **ALWAYS REJECTED at load time.** Exists solely to emit a clear error instructing operators to use `api_key_env` or `api_key_file`. Redacted in `Debug`. |

**Backend defaults (`src/config.rs`, `src/llm.rs`):**

| Backend | Default `model` | Default `base_url` | Vendor Fallback Env Var(s) |
|---|---|---|---|
| `ollama` | `gemma3:4b` | `http://localhost:11434` | *(none required)* |
| `openai` | `gpt-5` | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| `xai` | `grok-4.3` | `https://api.x.ai/v1` | `XAI_API_KEY` |
| `anthropic` | `claude-opus-4.7` | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` |
| `gemini` | `gemini-2.0-flash` | `https://generativelanguage.googleapis.com/v1beta/openai` | `GEMINI_API_KEY`, `GOOGLE_API_KEY` |
| `mistral` | `mistral-large-latest` | `https://api.mistral.ai/v1` | `MISTRAL_API_KEY` |
| `groq` | `llama-3.3-70b-versatile` | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` |
| `together` | `meta-llama/Llama-3.3-70B-Instruct-Turbo` | `https://api.together.xyz/v1` | `TOGETHER_API_KEY` |
| `cerebras` | `llama-3.3-70b` | `https://api.cerebras.ai/v1` | `CEREBRAS_API_KEY` |
| `openrouter` | `openai/gpt-5` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| `fireworks` | `accounts/fireworks/models/llama-v3p3-70b-instruct` | `https://api.fireworks.ai/inference/v1` | `FIREWORKS_API_KEY` |
| `lmstudio` | *(local server model placeholder)* | `http://localhost:1234/v1` | *(none required)* |
| `vllm` | *(local server model placeholder)* | `http://localhost:8000/v1` | *(none required)* |
| `openai-compatible` | `gemma3:4b` | *(required — no default)* | `AI_MEMORY_LLM_API_KEY` or `api_key_env`/`api_key_file` |

#### `[llm.auto_tag]`

Fast structured-output model override for `auto_tag` and related short structured calls (`src/config/auto_tag_endpoint.rs`):

| Key | Rust Type | Default | Env Override | Status & Validation Notes |
|---|---|---|---|---|
| `model` | `Option<String>` | `"gemma3:4b"` (Ollama) or parent `[llm].model` | — | **LIVE in v1.0.0.** Threaded as a per-call model override on the primary LLM client; wins over legacy `auto_tag_model`. |
| `backend` | `Option<String>` | Inherited | — | **IGNORED in v1.0.0** (deferred to v1.1.0). Emits a one-shot stderr `WARN` at load. |
| `base_url` | `Option<String>` | Inherited | — | **IGNORED in v1.0.0** (deferred to v1.1.0). Emits a one-shot `WARN`; non-loopback plaintext `http://` is still **refused** at load. |
| `api_key_env` | `Option<String>` | Inherited | — | **IGNORED in v1.0.0** (deferred to v1.1.0). Emits a one-shot `WARN`; still mutually exclusive with `api_key_file`. |
| `api_key_file` | `Option<String>` | Inherited | — | **IGNORED in v1.0.0** (deferred to v1.1.0). Emits a one-shot `WARN`; still mutually exclusive with `api_key_env`. |

---

### `[embeddings]`

Declared in `src/config.rs` (`EmbeddingsSection`). Configures vector generation for `semantic`, `smart`, and `autonomous` tiers.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `backend` | `Option<String>` | `"ollama"` | `AI_MEMORY_EMBED_BACKEND` | `ollama`, any recognized API alias (`openai`, `openrouter`, `gemini`, etc.), or `openai-compatible` (self-hosted HF TEI / vLLM). |
| `base_url` | `Option<String>` | Alias default or `"http://localhost:11434"` | `AI_MEMORY_EMBED_BASE_URL` | Preferred URL key (matches `[llm].base_url`); wins over `url` when both are set. Non-loopback plaintext `http://` is **refused**. |
| `url` | `Option<String>` | Same as `base_url` | `AI_MEMORY_EMBED_BASE_URL` | Synonym of `base_url` (lower precedence than `base_url`). Non-loopback plaintext `http://` is **refused**. |
| `model` | `Option<String>` | `"nomic-embed-text-v1.5"` | `AI_MEMORY_EMBED_MODEL` | Legacy aliases `nomic_embed_v15` (`nomic-embed-text-v1.5`) and `mini_lm_l6_v2` (`sentence-transformers/all-MiniLM-L6-v2`) are normalized at resolve time. Built-in `KNOWN_EMBEDDING_DIMS` maps 30+ models (`384`/`768`/`1024`/`1536`/`3072`). |
| `api_key_env` | `Option<String>` | `None` (vendor env fallback) | `AI_MEMORY_EMBED_API_KEY` | Env var name holding the Bearer API key. Mutually exclusive with `api_key_file`. |
| `api_key_file` | `Option<String>` | `None` | `AI_MEMORY_EMBED_API_KEY` | Path to mode-`0400` file holding the Bearer API key. Mutually exclusive with `api_key_env`. |
| `api_key` | `Option<String>` | `None` | — | **ALWAYS REJECTED at load time.** Use `api_key_env` or `api_key_file`. |
| `dim` | `Option<u32>` | `None` (table lookup) | `AI_MEMORY_EMBED_DIM` | Explicit vector dimension pin (and Matryoshka `dimensions` wire parameter for API backends). Non-positive `AI_MEMORY_EMBED_DIM` **fails closed** to `Unknown` rather than silently falling back to the model's native table width. |
| `backfill_batch` | `Option<u32>` | `100` | `AI_MEMORY_EMBED_BACKFILL_BATCH` | Valid range `1..=10000`. Out-of-range values emit a `WARN` and fall back to `100`. |
| `backfill_on_boot` | `Option<String>` | `"background"` | `AI_MEMORY_EMBED_BACKFILL_ON_BOOT` | Case-insensitive: `background` (`async`/`deferred` — expose MCP tools immediately and backfill asynchronously), `blocking` (`sync` — bounded startup budget, remainder drains in background), or `off` (`none`/`disabled`/`skip` — heal out-of-band via `ai-memory reembed`). Unknown tokens warn and fall back to `background`. |

---

### `[reranker]`

Declared in `src/config.rs` (`RerankerSection`). Configures the neural cross-encoder rerank stage in the recall pipeline.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `enabled` | `Option<bool>` | `false` (`autonomous` tier enables it) | — | Falls back to legacy `cross_encoder`. |
| `model` | `Option<String>` | `"ms-marco-MiniLM-L-6-v2"` | — | Cross-encoder model identifier. |
| `max_seq_tokens` | `Option<usize>` | `256` (`RERANK_MAX_SEQ_DEFAULT`) | `AI_MEMORY_RERANK_MAX_SEQ` | Valid range `1..=512` (`CROSS_ENCODER_MAX_SEQ = 512`). Zero or `> 512` falls through to default. (Worker thread pool size is env-only: `AI_MEMORY_RERANK_POOL_SIZE`, clamped `1..=20`.) |
| `score_floor` | `Option<String>` | `"off"` | `AI_MEMORY_RERANK_SCORE_FLOOR` | Case-insensitive grammar: `off`, `absolute:<float>` (drop below absolute blended score), or `relative:<float>` (drop below `top_score * f`). Unparseable values fall through. |

---

### `[storage]`

Declared in `src/config.rs` (`StorageSection`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `default_namespace` | `Option<String>` | `"global"` | — | Default namespace when omitted by a caller. Only explicit operator config overrides CLI git-remote/cwd namespace inference. Falls back to legacy `default_namespace`. |
| `archive_on_gc` | `Option<bool>` | `true` | — | Archive expired memories before GC deletion. Setting `false` emits a one-shot boot `WARN` (GC and `memory_forget` hard-delete without archiving). Falls back to legacy `archive_on_gc`. |
| `archive_max_days` | `Option<i64>` | `None` (disabled) | — | Automatic archive purge horizon in days. Valid `1..=36500`; `<= 0` or `> 36500` disables purge with a one-shot `WARN`. Falls back to legacy `archive_max_days`. |
| `max_memory_mb` | `Option<usize>` | `None` | — | **Inert / never enforced:** emits a one-shot `WARN` pointing to `[limits].max_storage_bytes`. |
| `db_mmap_size_bytes` | `Option<i64>` | `268435456` (256 MiB) | `AI_MEMORY_DB_MMAP_SIZE` | SQLite `PRAGMA mmap_size` in bytes. `0` disables mmap; negative values fall through. |
| `age_projection_mode` | `Option<String>` | `"sync"` | `AI_MEMORY_AGE_PROJECTION_MODE` | PostgreSQL-only graph projection mode for link writes: `"sync"` (inline Apache AGE `MERGE`) or `"deferred"` (enqueue to `kg_projection_outbox` for background drainer). Unparseable values fall back to `"sync"`. Ignored on SQLite. |
| `append_only` | `Option<bool>` | `false` | `AI_MEMORY_APPEND_ONLY` | Routes memory mutations through the signed `memory_revisions` append-only ledger and routes `memory_delete` / `DELETE /api/v1/memories/{id}` through archive-first soft-delete (`archived_memories`, preserving auditability while explicit GDPR crypto-erase remains available via `memory_forget`; `#10843`). Required `true` (paired with an armed daemon audit signing key) for `enterprise-federation` posture check #19. |
| `lineage_dag` | `Option<bool>` | `true` | `AI_MEMORY_LINEAGE_DAG` | Populates `memory_links.source_cid`/`target_cid`, enforces acyclicity on derivation edges, and activates the lineage query surface. Set `false` for legacy behavior. |
| `consolidate_tombstone_sources` | `Option<bool>` | Tracks `lineage_dag` (`true`) | `AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES` | Tombstones source memories on consolidation (retaining `id` + `cid` and navigable `derived_from` edges) rather than hard-deleting them. Set `false` when hard-delete on consolidation is required. |

---

### `[limits]`

Declared in `src/config.rs` (`LimitsSection`). Non-positive values (`<= 0`) on quota and capacity knobs fall through to the next precedence layer — **except `max_inflight_requests`, which is tri-state**.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `max_memories_per_day` | `Option<i64>` | `1000` | `AI_MEMORY_MAX_MEMORIES_PER_DAY` | `> 0`. Per-`(agent, namespace)` daily memory-write ceiling. |
| `max_storage_bytes` | `Option<i64>` | `104857600` (100 MiB) | `AI_MEMORY_MAX_STORAGE_BYTES` | `> 0`. Per-`(agent, namespace)` lifetime storage cap in bytes. |
| `max_links_per_day` | `Option<i64>` | `5000` | `AI_MEMORY_MAX_LINKS_PER_DAY` | `> 0`. Per-`(agent, namespace)` daily link-creation ceiling. |
| `max_page_size` | `Option<usize>` | `1000` | `AI_MEMORY_MAX_PAGE_SIZE` | `> 0`. Per-request item ceiling for HTTP list responses, bulk writes, and federation sync payloads. |
| `max_inflight_requests` | `Option<usize>` | **CPU-scaled:** `clamp(cores * 64, 256, 4096)` | `AI_MEMORY_MAX_INFLIGHT_REQUESTS` | **TRI-STATE DoS guard:** Unset = **ON** (CPU-scaled `256..=4096`); `> 0` = exact concurrency cap (excess requests shed with HTTP `503`); **`0` = explicitly DISABLED**. Do not copy-paste `max_inflight_requests = 0` unless you intentionally want admission control off. |
| `vector_index_capacity` | `Option<usize>` | `100000` | `AI_MEMORY_VECTOR_INDEX_CAPACITY` | `> 0`. In-memory HNSW vector index residency cap (entries). |
| `vector_index_hard_fail_at_cap` | `Option<bool>` | `false` (evict oldest) | `AI_MEMORY_VECTOR_INDEX_HARD_FAIL` (`1`/`true` vs `0`/`false`) | When `true`, rejects inserts at capacity (logging an `ERROR` and leaving the index unchanged) instead of evicting oldest entries. |

---

### `[ttl]`

Declared in `src/config.rs` (`TtlConfig`). Controls per-tier expiry and access-time extensions.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `short_ttl_secs` | `Option<i64>` | `21600` (6 hours) | — | `<= 0` = never expires; positive clamped to `315360000` (10 years). |
| `mid_ttl_secs` | `Option<i64>` | `604800` (7 days) | — | `<= 0` = never expires; positive clamped to `315360000`. |
| `long_ttl_secs` | `Option<i64>` | `None` (never expires) | — | `<= 0` = never expires; positive clamped to `315360000`. |
| `short_extend_secs` | `Option<i64>` | `3600` (1 hour) | — | Clamped `>= 0`. Added to `short` TTL on access. |
| `mid_extend_secs` | `Option<i64>` | `86400` (1 day) | — | Clamped `>= 0`. Added to `mid` TTL on access. |

---

### `[scoring]`

Declared in `src/config.rs` (`RecallScoringConfig`). Controls exponential time-decay half-lives in recall scoring.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `half_life_days_short` | `Option<f64>` | `7.0` | — | Clamped to `[0.1, 36500.0]` days. |
| `half_life_days_mid` | `Option<f64>` | `30.0` | — | Clamped to `[0.1, 36500.0]` days. |
| `half_life_days_long` | `Option<f64>` | `365.0` | — | Clamped to `[0.1, 36500.0]` days. |
| `legacy_scoring` | `bool` | `false` | — | When `true`, skips exponential time-decay (multiplier `1.0`). |

---

### `[identity]`

Declared in `src/config.rs` (`IdentityConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `anonymize_default` | `bool` | `false` | `AI_MEMORY_ANONYMIZE` | When `true`, synthesizes `anonymous:pid-<pid>-<uuid8>` instead of `host:<hostname>:pid-<pid>-<uuid8>` when no explicit `--agent-id`, `AI_MEMORY_AGENT_ID`, or MCP `clientInfo` is present. |

---

### `[boot]`

Declared in `src/config.rs` (`BootConfig`). Controls output of `ai-memory boot` (used in `SessionStart` hooks).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `enabled` | `Option<bool>` | `true` | `AI_MEMORY_BOOT_ENABLED` (`0`/`false`/`no`/`off` vs `1`/`true`/`yes`/`on`) | Setting `false` silences `ai-memory boot` completely (empty stdout and stderr, exit `0`) for hosts where memory titles must never enter CI or session logs. |
| `redact_titles` | `Option<bool>` | `false` | — | Keeps the boot manifest header and count, replacing every memory row's `title` with `<redacted>`. |

---

### `[mcp]` & `[mcp.allowlist]`

Declared in `src/config.rs` (`McpConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `profile` | `Option<String>` | `"core"` | CLI `--profile` > `AI_MEMORY_PROFILE` | Lowercase profile name: `core` (7 family tools + `memory_capabilities` = 8 advertised), `graph` (19 + bootstrap), `admin` (21 + bootstrap), `power` (59 + bootstrap), `full` (106 advertised entries = 105 callable tools + 1 `memory_capabilities`; 54 read-only / 52 mutating), or comma-separated lowercase family names (for example, `"core,graph,archive"`). Mixed case or unknown family names return `ProfileParseError`. Note: `ai-memory mcp` (stdio) is structurally SQLite-only (`#1675`). |
| `allowlist` | `Option<HashMap<String, Vec<String>>>` | `None` (gate disabled) | — | Sub-table `[mcp.allowlist]`. Maps exact `agent_id`, longest prefix, or `"*"` to allowed family names (or `["full"]`) for runtime expansion via `memory_capabilities --include-schema family=<name>`. Absent or empty disables the gate. |
| `profile_hint_in_errors` | `bool` | `false` | — | Production-secure default `false` returns minimal `"unknown tool: <name>"` to prevent multi-tenant tool-surface probing. Set `true` only in single-tenant dev to include family-membership hints in error responses. |
| `single_tenant_trust_all` | `bool` | `false` | — | Default `false` prevents an unresolved MCP caller (no stable `AI_MEMORY_AGENT_ID`) from reading another agent's private `memory_inbox`. Setting `true` restores legacy cross-agent access and emits a `WARN` on every use. |

---

### `[permissions]` & `[[permissions.rules]]`

Declared in `src/config.rs` (`PermissionsConfig`) and `src/governance/mod.rs` (`PermissionRule`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `mode` | `Option<PermissionsMode>` | **Effective runtime default: `"enforce"`** | `AI_MEMORY_PERMISSIONS_MODE` (case-insensitive, not trimmed) | Lowercase: `enforce`, `advisory`, `off`. Partial `[permissions]` blocks omitting `mode` resolve to `enforce` (with a migration warning). Under `asi-hard` or hardened deployment shapes, only `enforce` is allowed; `advisory` or `off` refuses boot. |
| `rules` | `Vec<PermissionRule>` | `[]` | — | Array-of-tables `[[permissions.rules]]`. Evaluated deny-first, longest-pattern-wins before the mode default. |

Each `[[permissions.rules]]` entry accepts:

| Field | Rust Type | Default | Valid Values |
|---|---|---|---|
| `namespace_pattern` | `String` | *(required)* | Namespace glob (`*` matches a single segment, `**` matches across `/`). |
| `op` | `String` | *(required)* | Operation name (for example, `read`, `write`, `delete`, `*`). |
| `agent_pattern` | `String` | `"*"` | Agent ID or role glob. |
| `decision` | `RuleDecision` | *(required)* | Lowercase: `allow`, `deny`, `ask`. |
| `reason` | `Option<String>` | `None` | Optional human-readable rationale surfaced on denial/ask. |

---

### `[capabilities]` & `[capabilities.issuers."<id>"]`

Declared in `src/config.rs` (`CapabilitiesConfig`, `CapabilityIssuerEntry`). Controls the Macaroon capability-token delegation layer.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `enabled` | `Option<bool>` | **`true`** (flipped on at v1.0.0) | `AI_MEMORY_CAPABILITIES` (`on`/`off`) | Additive-only: callers without capability tokens experience byte-identical legacy behavior, and valid tokens can only widen (`Deny`/`Ask` -> `Allow`) within the issuer's ceiling. The reserved zero-config `owner` issuer auto-enrolls automatically whenever `owner.pub` and `owner.caproot` (mode `0600`) exist in the key directory. |
| `issuers` | `BTreeMap<String, CapabilityIssuerEntry>` | `{}` | — | Closed allowlist `[capabilities.issuers."<id>"]`. No implicit issuers (other than zero-config `owner`). Each issuer requires `<id>.caproot` (mode `0600`) in the key directory plus `<id>.pub` (or the operator public key for reserved id `"operator"`). |

Each `[capabilities.issuers."<id>"]` table accepts:

| Field | Rust Type | Default | Valid Values & Notes |
|---|---|---|---|
| `max_op` | `String` | *(required)* | `none`, `read`, `write`, or `admin`. An unparseable value skips the issuer fail-closed (never defaults upward). |
| `namespace_prefix` | `Option<String>` | `None` | Optional `/`-segment namespace-prefix ceiling restricting all tokens minted by this issuer. |

---

### `[governance]`

Declared in `src/config.rs` (`GovernanceConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `require_operator_pubkey` | `bool` | `false` (forced `true` under `asi-hard`) | — | When `true`, `serve` refuses boot if `governance_rules` contains any `enabled = 1` row and no operator public key resolves (`AI_MEMORY_OPERATOR_PUBKEY` or `operator.key.pub` in the key directory). Prevents unsigned SQL-injected rules from taking effect. |

---

### `[security]`

Declared in `src/config.rs` (`SecurityConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `secret_screen_mode` | `Option<SecretScreenMode>` | `"refuse"` | `AI_MEMORY_SECRET_SCREEN_MODE` | Lowercase: `off`, `redact`, `refuse`. Controls the pre-write credential screen on caller-origin writes. Federation-receive, recovery, and internal re-store paths degrade `refuse` -> `redact` to preserve mesh convergence (`off` disables everywhere). Under `asi-hard`, only `refuse` is permitted. |

---

### `[admin]`

Declared in `src/config.rs` (`AdminConfig`). **Default-closed:** when absent or empty, every admin-class HTTP endpoint (`GET /api/v1/export`, `GET /api/v1/agents`, `GET /api/v1/stats`, and the list path of `POST /api/v1/quota/status`) returns `403 Forbidden`.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `agent_ids` | `Vec<String>` | `[]` | — | Verbatim `agent_id` strings granted admin-class HTTP visibility (no glob/prefix matching). Entries failing NHI `validate_agent_id` are logged at `WARN` and dropped at boot. Composes on top of `api_key` / mTLS authentication (not a substitute for transport auth). |

---

### `[monitoring]`

Declared in `src/handlers/monitoring.rs` (`MonitoringConfig`, `#[serde(deny_unknown_fields)]`). Restricts enrolled identities to metadata-only health endpoints (`GET`/`HEAD /api/v1/monitoring/status` and `/api/v1/monitoring/metrics`, both requiring TLS and authentication). Restricted principals receive `403 monitoring_scope_refused` on every other route; restriction always wins even if the caller also presents a shared API key.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `agent_ids` | `Vec<String>` | `[]` | — | Enrolled per-agent API key principals restricted to health-only monitoring routes. |
| `peer_ids` | `Vec<String>` | `[]` | — | mTLS client certificate peer bindings restricted to health-only monitoring routes. |

---

### `[logging]`

Declared in `src/config.rs` (`LoggingConfig`). Default-OFF for privacy.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `enabled` | `Option<bool>` | `false` | — | Master toggle for operational logging. |
| `path` | `Option<String>` | `"~/.local/state/ai-memory/logs/"` | — | Directory for rotated log files (when `sink = "file"`). |
| `max_size_mb` | `Option<u64>` | `100` | — | Advisory soft cap per rotated log file (MB). |
| `max_files` | `Option<usize>` | `30` | — | Maximum number of rotated files retained. |
| `retention_days` | `Option<u32>` | `90` | — | Days retained before `ai-memory logs archive`. |
| `structured` | `Option<bool>` | `false` | — | Emit JSON lines for SIEM ingestion instead of human-readable text. |
| `level` | `Option<String>` | `"info"` | — | Tracing `EnvFilter` directive (for example, `"info"`, `"warn,ai_memory=debug"`). |
| `rotation` | `Option<String>` | `"daily"` | — | `minutely`, `hourly`, `daily`, or `never`. |
| `filename_prefix` | `Option<String>` | `"ai-memory.log"` | — | Prefix for rotated log filenames. |
| `sink` | `Option<String>` | `"file"` | `AI_MEMORY_LOG_SINK` | `file`, `stdout`, or `syslog` (feature-gated). Unrecognized values emit a one-shot `WARN` and fall back to `file`. |
| `syslog_address` | `Option<String>` | `None` | `AI_MEMORY_LOG_SYSLOG_ADDRESS` | Remote syslog collector `host:port` (for example, `"logs.example.com:6514"`). Required when `sink = "syslog"`. |
| `syslog_transport` | `Option<String>` | `"tls"` | `AI_MEMORY_LOG_SYSLOG_TRANSPORT` | `"tls"` (RFC 5425, default for any routable collector) or `"tcp"` (plaintext, loopback/sidecar forwarder only). |
| `syslog_tls_ca_file` | `Option<String>` | `None` | `AI_MEMORY_LOG_SYSLOG_TLS_CA_FILE` | PEM CA/certificate file verifying the syslog TLS server. Required when `syslog_transport = "tls"`. |
| `syslog_app_name` | `Option<String>` | `"ai-memory"` | — | RFC 5424 `APP-NAME` field stamped on syslog records. |

---

### `[audit]` & `[audit.compliance.<preset>]`

Declared in `src/config.rs` (`AuditConfig`, `AuditComplianceConfig`, `CompliancePreset`).

> **Note on the forensic log:** Integrity rows (truncation watermarks, rollback/restore evidence) and screened governance decision rows (keyed commitments, never request content) are written to the forensic log regardless of `[audit].enabled`. See [Audit Trail Security Architecture](security/audit-trail.md).

#### `[audit]`

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `enabled` | `Option<bool>` | `false` | — | Master toggle for the flat hash-chained JSON audit log. |
| `path` | `Option<String>` | `"~/.local/state/ai-memory/audit/"` | — | Directory (appends `audit.log`) or explicit file path. |
| `schema_version` | `Option<u32>` | `None` (`1`) | — | Validated fail-closed at audit init: if set, must equal `audit::SCHEMA_VERSION` (`1`). |
| `redact_content` | `Option<bool>` | `true` | — | Only `true` is supported in v1 (the v1 audit schema never emits memory content). An explicit `false` is unsupported and ignored with a boot diagnostic. |
| `hash_chain` | `Option<bool>` | `true` | — | Mandatory per-line tamper-evidence chain. Setting `hash_chain = false` is **refused fail-closed** at audit init. |
| `attestation_cadence_minutes` | `Option<u32>` | `60` | — | **RESERVED / NOT YET EMITTED.** Non-zero values emit a one-shot `WARN` when audit is enabled; set `0` to silence the warning. Active anti-truncation protection uses the `signed_events` witness/watermark chain instead. |
| `append_only` | `Option<bool>` | `true` | — | Best-effort OS append-only attribute (`chflags(2)` / `FS_IOC_SETFLAGS`). |
| `retention_days` | `Option<u32>` | `90` | — | Retention horizon in days. When multiple compliance presets are applied, the **longest** `retention_days` wins. |

#### `[audit.compliance.<preset>]`

Supported preset tables: `[audit.compliance.soc2]`, `[audit.compliance.hipaa]`, `[audit.compliance.gdpr]`, `[audit.compliance.fedramp]`.

| Field | Rust Type | Notes & Fail-Closed Enforcement |
|---|---|---|
| `applied` | `Option<bool>` | Must be `true` for the preset to take effect. |
| `retention_days` | `Option<u32>` | Overrides base `[audit].retention_days` when longer (template guidance: SOC 2 `730`, HIPAA `2190`, GDPR `1095`, FedRAMP `1095`). |
| `redact_content` | `Option<bool>` | Must remain `true` (v1 schema never emits content). |
| `attestation_cadence_minutes` | `Option<u32>` | Smallest non-zero cadence wins across applied presets (reserved marker; see above). |
| `encrypt_at_rest` | `Option<bool>` | **Enforcement-gated CLAIM, not a switch.** Setting `applied = true` and `encrypt_at_rest = true` while app-level encryption (`[encryption].at_rest = true` or `AI_MEMORY_ENCRYPT_AT_REST=1`) is inactive **REFUSES BOOT** rather than silently storing plaintext. |
| `pseudonymize_actors` | `Option<bool>` | **RESERVED / UNIMPLEMENTED in v1.0.0.** Actor IDs are recorded verbatim. Setting `applied = true` and `pseudonymize_actors = true` **ALWAYS REFUSES BOOT**. Do not set this key. |

---

### `[transcripts]` & `[transcripts.namespaces."<pattern>"]`

Declared in `src/config.rs` (`TranscriptsConfig`, `TranscriptNamespaceConfig`). Drives the background transcript archive-and-prune sweeper and fetch decompression-bomb guard.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `default_ttl_secs` | `Option<i64>` | `2592000` (30 days) | — | Positive clamped to `315360000` (10 years); `<= 0` falls through. |
| `archive_grace_secs` | `Option<i64>` | `604800` (7 days) | — | Seconds an archived transcript lingers before hard prune. Positive clamped to `315360000`; `<= 0` falls through. |
| `max_decompressed_bytes` | `Option<usize>` | `16777216` (16 MiB) | — | Per-call decompression cap for `transcripts::fetch`. |
| `namespaces."<pattern>".default_ttl_secs` | `Option<i64>` | Inherits global | — | Resolution order: exact match > longest `prefix/*` > `"*"` > global > compiled default. |
| `namespaces."<pattern>".archive_grace_secs` | `Option<i64>` | Inherits global | — | Same resolution order. |
| `namespaces."<pattern>".auto_extract` | `Option<bool>` | `None` (`false`) | — | **RESERVED / NOT YET ENFORCED.** No production `pre_store` caller consults it. Scope extractor hooks using the per-hook `namespace` field in `hooks.toml`. |

---

### `[hooks]` & `[hooks.subscription]`

Declared in `src/config.rs` (`HooksConfig`, `HooksSubscriptionConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `enforce_mode` | `Option<HookEnforceMode>` | `"off"` | `AI_MEMORY_HOOKS_ENFORCE_MODE` | Lowercase: `off`, `advisory` (WARN + allow), `enforce` (returns `503` Deny if any event in `required_events` lacks an enabled hook, and forces required hooks to `FailMode::Closed`). |
| `required_events` | `Option<Vec<HookEvent>>` | `[]` (no-op even under `enforce`) | — | `snake_case` `HookEvent` names. Of the 22 `HookEvent` variants (10 wired in production, 12 unwired post/notify), only the 9 eligible `pre_*` events are accepted: `pre_store`, `pre_delete`, `pre_promote`, `pre_link`, `pre_consolidate`, `pre_governance_decision`, `pre_reflect`, `pre_signal_send`, `pre_compaction`. Ineligible events (such as `post_*` or `on_index_eviction`) are dropped with a stderr `WARN`. |
| `subscription.hmac_secret` | `Option<String>` | `None` | — | Under `[hooks.subscription]`. Server-wide HMAC-SHA256 secret signing outbound webhooks with `X-AI-Memory-Signature: sha256=<hex>` over `<timestamp>.<body>`. A per-subscription secret wins if both exist. `skip_serializing`, redacted in `Debug`, zeroized on `Drop`. Protect `config.toml` with `chmod 0600`. |

---

### `[subscriptions]`

Declared in `src/config.rs` (`SubscriptionsConfig`). Controls SSRF and TLS rules for outbound webhooks.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `allow_loopback_webhooks` | `bool` | `false` (loopback rejected) | `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS` (`1`/`true`/`yes`/`on` vs `0`/`false`/`no`/`off`/empty) | Default `false` blocks loopback targets (`127.0.0.0/8`, `localhost`, `::1`) to prevent authenticated SSRF against local services. Opt-in for local dev/CI only. |
| `ca_cert` | `Option<PathBuf>` | `None` | — | Additional PEM CA/certificate file trusted by the HTTPS webhook dispatcher (plaintext `http://` webhooks are refused everywhere). An unreadable or unparseable file **refuses boot**. |

---

### `[verify]`

Declared in `src/config.rs` (`VerifyConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `require_nonce` | `bool` | `false` | — | When `true`, `POST /api/v1/links/verify` requires a non-empty `verification_nonce` (UUID v4 expected). Missing/empty nonces return `400 Bad Request`; replayed `(link_id, signature, nonce)` tuples return `409 Conflict`. |

---

### `[agents.defaults.recall_scope]`

Declared in `src/config.rs` (`AgentsConfig`, `AgentDefaults`, `RecallScope`). Spliced into `memory_recall`, `GET /api/v1/recall`, or `ai-memory recall` **only** when the caller passes `session_default=true` (or `--session-default`) and omits the axis. Explicit caller arguments always win.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `namespaces` | `Option<Vec<String>>` | `None` | — | List of namespace strings; the first entry is applied when the request omits `namespace`. |
| `since` | `Option<String>` | `None` | — | Relative duration string `<integer><unit>` (`s`, `m`, `h`, `d`, `w`; e.g., `"24h"`, `"7d"`). Invalid strings fall through. |
| `tier` | `Option<String>` | `None` | — | `"short"`, `"mid"`, or `"long"`. Applied on the PostgreSQL SAL path; stored on the envelope only on SQLite. |
| `limit` | `Option<u32>` | `None` | — | Clamped to the per-tool maximum (`50`) after splicing. |

---

### `[confidence]`

Declared in `src/config.rs` (`ConfidenceConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `shadow_retention_days` | `Option<i64>` | `30` | — | Retention window in days for `confidence_shadow_observations` GC sweeps. `<= 0` disables the sweep (no-op for forensic/compliance retention). |

---

### `[curator]` & Sub-Tables

Declared in `src/config.rs` (`CuratorSection`, `CuratorCompactionSection`) and `src/curator/reflection_pass.rs` (`ReflectionPassConfig`).

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Notes |
|---|---|---|---|---|
| `transcript_classify_enabled` | `Option<bool>` | `false` | `AI_MEMORY_TRANSCRIPT_CLASSIFY_ENABLED` | Enables `TranscriptClassifyPass` during `curator --reflect` to reclassify recovered transcript `Observation` memories to more specific kinds (`Decision`, `Claim`, `Event`, etc.). |
| `reflection_namespaces."<ns>".enabled` | `bool` | `false` | — | Under `[curator.reflection_namespaces."<ns>"]`. Gates `curator --reflect --all-namespaces` (an explicit single `--namespace <ns>` bypasses the gate). |
| `reflection_namespaces."<ns>".max_depth` | `Option<u32>` | `None` (governance default `3`) | — | Per-namespace maximum reflection synthesis depth. |
| `confidence_decay_half_life_days."<ns>"` | `f64` | `30.0` | — | Under `[curator.confidence_decay_half_life_days]`. Finite positive days (`> 0.0`). Consulted only when `AI_MEMORY_CONFIDENCE_DECAY=1`. |
| `compaction.enabled` | `Option<bool>` | `false` | `AI_MEMORY_COMPACTION_ENABLED` | Under `[curator.compaction]`. Runs the live SAL `ConsolidationPass` (hard-DELETE merge of near-duplicates). Reversible via `ai-memory curator --rollback` on SQLite; PostgreSQL rollback is not yet wired and emits a runtime `WARN`. |
| `compaction.cosine_threshold` | `Option<f32>` | `0.75` | `AI_MEMORY_COMPACTION_COSINE_THRESHOLD` | Under `[curator.compaction]`. Valid range `(0.0, 1.0]`; out-of-range or unparseable falls through. |

---

### `[wake_hub]`

Declared in `src/config.rs` (`WakeHubConfig`, `#[serde(deny_unknown_fields)]`) and `src/wake_hub/limits.rs`. Configures `ai-memory wake-hub`, the content-free same-host Unix domain socket agent wake plane. No key can disable identity verification, carry message bodies, or remove a bound.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `socket` | `Option<PathBuf>` | Platform runtime dir or `~/.ai-memory/wake-hub.sock` | — | Hub listener Unix socket path. Parent directory must be owner-only (`0700`); socket is forced and verified to `0600`. |
| `hub_id` | `Option<String>` | `"ai-memory-wake-hub"` | — | Identifier bound into every handshake transcript to prevent cross-hub replay. |
| `max_connections` | `Option<usize>` | `256` | — | Connection ceiling, further clamped by `RLIMIT_NOFILE`. |
| `queue_bytes` | `Option<usize>` | `65536` (64 KiB) | — | Per-recipient queued egress byte cap. |
| `global_egress_bytes` | `Option<usize>` | `33554432` (32 MiB) | — | Hub-wide queued egress byte cap across all recipients. |
| `rate_per_sec` | `Option<u32>` | `500` | — | Authenticated frames/sec per connection. |
| `rate_burst` | `Option<u32>` | `2000` | — | Authenticated burst budget per connection (topic wakes charge `1 + recipients`). |
| `pending_max_agents` | `Option<usize>` | `1024` | — | Max offline agents retained with coalesced pending state. |
| `pending_max_ids` | `Option<usize>` | `64` | — | Max inbox-row IDs retained per offline agent before setting `lagged`. |
| `sink_socket` | `Option<PathBuf>` | `None` (no forwarder; fail-closed) | — | Client-side hub socket `serve` forwards `memory_notify` wakes to. Requires the daemon's enrolled signing key plus a `wake-hub-producer` row in the hub allowlist; missing either refuses forwarder startup. |
| `allowlist` | `Option<PathBuf>` | `None` (admits nobody; fail-closed) | — | Path to the derived public-key allowlist cache (public material only, mode `0600` enforced at load). Inspect posture via `ai-memory wake-hub --posture`. |

---

### `[swarm_guard]`

Declared in `src/swarm_guard/mod.rs` (`SwarmGuardConfig`, field `swarm_guard` on `AppConfig`). Configures the four deterministic, LLM-free sliding-window swarm circuit-breaker sensors that detect runaway write velocity, token burn, recall-fanout monoculture convergence, and contradiction storms.

- **State machine:** `Closed -> Tripped { reason, triggered_at, namespace, root_id, cooldown_until } -> HalfOpen -> Closed`.
- **Fail-closed refusal:** When `Tripped`, write ingress fails closed with HTTP `429 Too Many Requests` (`SWARM_GUARD_TRIPPED`) and typed MCP refusal until `cooldown_until` elapses (`HalfOpen` single-probe recovery) or operator reset.
- **Audit & telemetry:** Trips append a signed `swarm.circuit_breaker.tripped` event (`action: "swarm_circuit_breaker_tripped"`) on both SQLite and PostgreSQL, emit structured tracing under target `swarm.guard`, and export Prometheus metrics `ai_memory_swarm_guard_trips_total` (`IntCounter`) and `ai_memory_swarm_guard_state` (`IntGauge`).

| Key | Rust Type | Compiled Default (`singleton/dev`) | Enterprise Default (`enterprise_defaults()`) | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|---|
| `enabled` | `bool` | `false` | **`true`** | `AI_MEMORY_SWARM_GUARD_ENABLED` | Enables the four sliding-window circuit-breaker sensors. |
| `window_secs` | `u64` | `60` | `60` | `AI_MEMORY_SWARM_GUARD_WINDOW_SECS` | Sliding-window length in seconds for all four sensors. |
| `max_writes_per_window` | `usize` | `500` | `500` | `AI_MEMORY_SWARM_GUARD_MAX_WRITES` | Cross-agent write-velocity ceiling per namespace within `window_secs`. |
| `max_recalls_per_memory_window` | `usize` | `200` | `200` | `AI_MEMORY_SWARM_GUARD_MAX_RECALLS_PER_MEMORY` | Single-memory recall-fanout burst ceiling within `window_secs`. |
| `max_distinct_readers_burst` | `usize` | `100` | `100` | `AI_MEMORY_SWARM_GUARD_MAX_DISTINCT_READERS` | Distinct-reader monoculture convergence ceiling per memory within `window_secs`. |
| `max_contradictions_per_window` | `usize` | `20` | `20` | `AI_MEMORY_SWARM_GUARD_MAX_CONTRADICTIONS` | Rapid belief-oscillation contradiction-storm ceiling per namespace/lineage root within `window_secs`. |
| `max_tokens_per_window` | `u64` | `500000` | `500000` | `AI_MEMORY_SWARM_GUARD_MAX_TOKENS` | Cumulative write + recall token-burn velocity ceiling per namespace within `window_secs`. |
| `cooldown_secs` | `u64` | `300` | `300` | `AI_MEMORY_SWARM_GUARD_COOLDOWN_SECS` | Seconds before a `Tripped` breaker enters `HalfOpen` single-probe recovery. |
| `auto_record_stop` | `bool` | `false` | `false` | `AI_MEMORY_SWARM_GUARD_AUTO_RECORD_STOP` | When `true`, tripping the circuit breaker automatically engages local `record-stop` in addition to returning `429 SWARM_GUARD_TRIPPED`. |

---

### `[corroboration]`

Declared in `src/corroboration/config.rs` (`CorroborationConfig`, field `corroboration` on `AppConfig`). Controls the multi-writer / distinct-model-family corroboration gate (`POST /api/v1/memories/{id}/corroborate` and MCP `memory_corroborate`, both SQLite and PostgreSQL) and opt-in non-operator write caps.

- **Precedence:** Environment variable > `[corroboration]` in `config.toml` > compiled default.
- **State machine (`metadata.corroboration`):** `Asserted` (single writer) -> `Corroborated` (reached `require_corroboration` distinct writers) -> `Established` (reached effective weight with **`>= 2` distinct model families**, or explicitly endorsed by an authenticated operator). Distinct model families (or operator endorsements) contribute weight `1.0`; corroborators sharing an already-represented model family contribute `same_model_family_discount` (default `0.5`). Self-corroboration, duplicate corroboration, and corroboration of `quarantined`/`contaminated`/`tombstoned` rows are rejected fail-closed.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `require_corroboration` | `usize` | `0` (disabled) | `AI_MEMORY_REQUIRE_CORROBORATION` | `0` disables the gate; `2..=64` enables multi-writer corroboration (`1` is treated as disabled). |
| `cap_non_operator_writes` | `bool` | `false` (opt-in) | `AI_MEMORY_CAP_NON_OPERATOR_WRITES` | When `true`, clamps non-operator `CallerProvided` confidence to `<= non_operator_max_confidence`, priority to `<= non_operator_max_priority`, and downgrades direct `tier = "long"` writes to `"mid"` until corroborated or explicitly promoted. |
| `same_model_family_discount` | `f64` | `0.5` | `AI_MEMORY_CORROBORATION_SAME_MODEL_DISCOUNT` | Weight in `[0.0, 1.0]` applied when a corroborating agent uses an already-represented model family, preventing single-model monoculture echo from reaching `Established`. |
| `non_operator_max_confidence` | `f64` | `0.75` | `AI_MEMORY_NON_OPERATOR_MAX_CONFIDENCE` | Maximum confidence in `[0.0, 1.0]` permitted for non-operator writes when `cap_non_operator_writes = true`. |
| `non_operator_max_priority` | `i32` | `7` | `AI_MEMORY_NON_OPERATOR_MAX_PRIORITY` | Maximum priority in `1..=10` permitted for non-operator writes when `cap_non_operator_writes = true`. |

---

### `[decision]`

Declared in `src/decision/mod.rs` (`DecisionSection`, `DecisionConfig`, field `decision` on `AppConfig`). Configures the pluggable calibrated contradiction-verdict slot backing `POST /api/v1/memories/detect-contradiction` and MCP `memory_detect_contradiction` (with opt-in `conserve: bool` on both SQLite and PostgreSQL). Verdicts are `"contradicts"`, `"consistent"`, or fail-closed `"abstain"` whenever confidence falls below `abstain_threshold` or an external judge errors/times out. External responses are capped at `256 KiB`.

| Key | Rust Type | Compiled Default | Env Override | Valid Values & Security Notes |
|---|---|---|---|---|
| `provider` | `DecisionProviderKind` | `"heuristic"` | `AI_MEMORY_DECISION_PROVIDER` | `"heuristic"` (deterministic offline default), `"ollama"` (`/api/chat` JSON judge), or `"http"` (generic HTTP JSON judge). |
| `abstain_threshold` | `f64` | `0.65` | `AI_MEMORY_DECISION_ABSTAIN_THRESHOLD` | Finite `f64` in `[0.0, 1.0]`. Scores below this threshold degrade fail-closed to `"abstain"`. |
| `timeout_ms` | `u64` | `5000` | `AI_MEMORY_DECISION_TIMEOUT_MS` | Valid range `100..=120000` ms per decision evaluation. |
| `endpoint` | `Option<String>` | `None` | `AI_MEMORY_DECISION_ENDPOINT` | Judge endpoint URL used by `"ollama"` and `"http"` providers. |
| `model` | `Option<String>` | `None` | `AI_MEMORY_DECISION_MODEL` | Model identifier used by `"ollama"` and `"http"` providers. |

---

## 5. Env-Only Configuration Knobs

These settings are read directly from process environment variables and have no corresponding TOML field (putting them in `config.toml` is refused as an unknown key):

| Environment Variable | Compiled Default | Valid Values & Behavior |
|---|---|---|
| `AI_MEMORY_NO_CONFIG` | `false` | `1`/`true`/`yes`/`on` skips loading `config.toml` and boots on compiled defaults. |
| `AI_MEMORY_CID_ENFORCE` | `false` (detect-only) | Truthy emits `WARN` logs on content-ID mismatch (never refuses a federated write). Pinned `1` in `asi-hard`. |
| `AI_MEMORY_MIGRATION_REQUIRE_CORE_TABLES` | `false` (report-only) | Truthy makes SQLite migration refuse to stamp a schema version if a populated DB lost a ladder-created core relation. Pinned `1` in `asi-hard`. |
| `AI_MEMORY_ALLOW_LINEAGE_REGRESSION` | `false` (fail-closed) | Truthy acknowledges an append-only `agent_lineage` count drop and resets the high-water mark (irreversible). |
| `AI_MEMORY_REFLECT_DECORRELATION_MODE` | `"advisory"` | `off`, `advisory`, or `enforce` — reflection-corpus producer-dominance decorrelation probe. |
| `AI_MEMORY_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD` | `0.8` | `f64` in `(0.0, 1.0]`. Producer-dominance threshold for the decorrelation probe. |
| `AI_MEMORY_REFLECT_DECORRELATION_QUORUM_N` | *(compiled quorum default)* | Minimum distinct producers required when decorrelation quorum applies. |
| `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY` | `"advisory"` | `off`, `advisory`, or `enforce` — binds per-agent API key principal against `X-Agent-Id` on IDOR-sensitive and admin HTTP routes. |
| `AI_MEMORY_RERANK_POOL_SIZE` | CPU parallelism | Integer clamped `1..=20` for cross-encoder batcher worker threads. |
| `AI_MEMORY_ACCESS_FOLD_INTERVAL_SECS` | `60` | Periodic interval in seconds for folding buffered memory access counts (per-DISTINCT-reader trust weighting). |
| `AI_MEMORY_AUTO_CONTAMINATE_LINKS` | `"reflections"` | Case-insensitive auto-contamination policy on link creation: `"reflections"` (default: `reflection --supersedes--> reflection`), `"supersedes"` (any `supersedes` edge), `"all"` (any `supersedes` or `contradicts` edge), or `"off"` / `"none"`. |
| `AI_MEMORY_COST_MICRO_USD_PER_1K_TOKENS` | `10000` | Advisory micro-USD rate per 1,000 tokens (`10000` = `$0.01/1K tokens`) applied at report time by `ai-memory cost`, `GET /api/v1/cost`, MCP `memory_cost`, and Prometheus cost gauges. |
| `AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD` | `10` | Per-peer sliding-window federation violation threshold; peers exceeding this threshold have subsequent inbound rows quarantined with `metadata.quarantine_reason = "peer_reputation_degraded"`. |
| `AI_MEMORY_FED_PEER_REPUTATION_WINDOW_SECS` | `3600` | Sliding window in seconds for per-peer federation violation accounting. |
| `AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE` | `false` | Truthy disables automatic de-quarantine paths on federated rows, requiring explicit operator release. |
| `AI_MEMORY_FED_SKIP_PRIVATE_PUSH` | `false` | Truthy skips pushing `private`-scope rows over outbound federation sync. |

For security-posture and federation environment variables (all 32 `asi-hard` pinned knobs, store URL file channels, and the 25 `enterprise-federation` controls), see the [Enterprise Federation Guide](guides/enterprise-federation-pg19.md) and [CLI Reference](CLI_REFERENCE.md).

---

## 6. Annotated Copy-Pasteable `config.toml` Examples

### 6.1 Singleton Developer Workstation (SQLite + Local Ollama)

Save to `~/.config/ai-memory/config.toml` (`chmod 0600` if adding secrets):

```toml
schema_version = 2

tier = "semantic"
db   = "~/.local/share/ai-memory/ai-memory.db"

[deployment]
shape = "singleton"

[mcp]
profile = "core"
profile_hint_in_errors = false
single_tenant_trust_all = false

[embeddings]
backend          = "ollama"
base_url         = "http://localhost:11434"
model            = "nomic-embed-text-v1.5"
backfill_batch   = 100
backfill_on_boot = "background"

[storage]
default_namespace = "global"
archive_on_gc     = true
db_mmap_size_bytes = 268435456
lineage_dag       = true
consolidate_tombstone_sources = true

[security]
secret_screen_mode = "refuse"

[permissions]
mode = "enforce"

[capabilities]
enabled = true

[boot]
enabled = true
redact_titles = false

[logging]
enabled   = true
path      = "~/.local/state/ai-memory/logs/"
level     = "info"
rotation  = "daily"
max_files = 14
```

### 6.2 Enterprise Federation Node (PostgreSQL 19.0 + Hardened Posture)

Use with `AI_MEMORY_STORE_URL_FILE` (never put database credentials in `config.toml` or CLI arguments) and the certified environment file documented in the [Enterprise Federation Guide](guides/enterprise-federation-pg19.md):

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

[llm]
backend      = "openai-compatible"
base_url     = "https://llm.internal.example/v1"
model        = "inference-primary"
api_key_file = "/etc/ai-memory/keys/llm.key"

[llm.auto_tag]
model = "inference-fast"

[embeddings]
backend          = "openai-compatible"
base_url         = "https://embed.internal.example/v1"
model            = "nomic-embed-text-v1.5"
api_key_file     = "/etc/ai-memory/keys/embed.key"
dim              = 768
backfill_batch   = 250
backfill_on_boot = "background"

[reranker]
enabled        = true
model          = "ms-marco-MiniLM-L-6-v2"
max_seq_tokens = 256
score_floor    = "relative:0.35"

[storage]
default_namespace             = "org/shared"
archive_on_gc                 = true
archive_max_days              = 365
age_projection_mode           = "sync"
append_only                   = true
lineage_dag                   = true
consolidate_tombstone_sources = true

[limits]
max_memories_per_day          = 50000
max_storage_bytes             = 10737418240
max_links_per_day             = 25000
max_page_size                 = 1000
max_inflight_requests         = 512
vector_index_capacity         = 250000
vector_index_hard_fail_at_cap = true

[security]
secret_screen_mode = "refuse"

[governance]
require_operator_pubkey = true

[permissions]
mode = "enforce"

[[permissions.rules]]
namespace_pattern = "org/restricted/**"
op                = "delete"
agent_pattern     = "*"
decision          = "ask"
reason            = "deletes in org/restricted require signed approval"

[capabilities]
enabled = true

[capabilities.issuers."operator"]
max_op = "admin"

[admin]
agent_ids = ["ops:admin@node-a"]

[monitoring]
agent_ids = ["ops:prometheus@node-a"]
peer_ids  = ["monitor-scraper"]

[verify]
require_nonce = true

[subscriptions]
allow_loopback_webhooks = false
ca_cert = "/etc/ai-memory/tls/webhook-ca.crt"

[hooks]
enforce_mode    = "enforce"
required_events = ["pre_store", "pre_delete", "pre_governance_decision"]

[logging]
enabled        = true
sink           = "stdout"
structured     = true
level          = "info"

[audit]
enabled        = true
path           = "/var/lib/ai-memory/audit/"
schema_version = 1
redact_content = true
hash_chain     = true
append_only    = true
retention_days = 730
attestation_cadence_minutes = 0

[audit.compliance.soc2]
applied        = true
retention_days = 730
redact_content = true

[transcripts]
default_ttl_secs       = 2592000
archive_grace_secs     = 604800
max_decompressed_bytes = 16777216

[transcripts.namespaces."org/audit/*"]
default_ttl_secs = 31536000

[curator]
transcript_classify_enabled = false

[curator.reflection_namespaces."org/shared"]
enabled   = true
max_depth = 3

[curator.compaction]
enabled          = false
cosine_threshold = 0.75

[confidence]
shadow_retention_days = 90

[agents.defaults.recall_scope]
namespaces = ["org/shared"]
since      = "7d"
tier       = "long"
limit      = 25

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

---

## 7. Managing Configuration with `ai-memory config`

The `ai-memory config` command group (`src/cli/commands/config.rs`) ships three subcommands for validating, migrating, and inspecting `config.toml` safely without exposing secrets.

### 7.1 `ai-memory config check`

Parse-only validation that **never prints file contents** (safe for container entrypoints and CI logs even when `config.toml` contains `api_key`). Detects malformed TOML, unknown keys at any nesting level, and removed keys.

Validate the resolved default config or an explicit file:

```bash
ai-memory config check
ai-memory config check --file /etc/ai-memory/config.toml
```

| Exit Code | Meaning |
|---:|---|
| `0` | Valid TOML with no unknown or removed keys (or default config path does not exist yet — daemon starts on compiled defaults). |
| `2` | Explicit `--file` path does not exist. |
| `3` | Invalid TOML syntax (reports line number only, never echoes source bytes). |
| `4` | File unreadable (`EACCES`, `EIO`, etc.). |
| `5` | Valid TOML carrying unknown or removed keys that `serve` would refuse to boot on. |

### 7.2 `ai-memory config migrate`

Rewrites legacy v1 flat keys (`llm_model`, `ollama_url`, `embed_url`, `embedding_model`, `auto_tag_model`, `cross_encoder`, `default_namespace`, `archive_on_gc`, `archive_max_days`, `max_memory_mb`) into the canonical `schema_version = 2` sectioned layout (`[llm]`, `[embeddings]`, `[reranker]`, `[storage]`). Writes a timestamped `<config.toml>.bak.<timestamp>` backup, fsyncs its directory, and verifies round-trip parsing through `AppConfig` before replacing the live file. Idempotent on v2 configs.

Preview the diff, apply the migration, or also clean legacy MCP env blocks from `~/.claude.json`:

```bash
ai-memory config migrate --dry-run
ai-memory config migrate
ai-memory config migrate --also-clean-claude-json
```

| Exit Code | Meaning |
|---:|---|
| `0` | Migrated cleanly, or already `schema_version = 2` (no-op `INFO`). |
| `1` | `--dry-run` preview printed to stderr; no files modified. |
| `2` | Config file not found at resolved path. |
| `3` | Parse error or post-migration round-trip validation failed (refused; original untouched). |
| `4` | Write error creating `.bak` or writing new file. |
| `6` | `.bak` written but backup directory fsync could not be confirmed durable (migration aborted; original untouched). |

### 7.3 `ai-memory config show`

Inspect either the `[deployment].shape` derivation table or the exact effective configuration the boot loader accepts.

Display the shape derivation table (`FLOOR` vs `default` markers, no secrets):

```bash
ai-memory config show
ai-memory config show --file /etc/ai-memory/config.toml
```

Display the redacted effective configuration as `serve` resolves it (exits `78` on unknown, removed, or invalid config — identical to boot), optionally with per-leaf provenance (`file <path>` vs `compiled-default`), deprecation annotations, and names (never values) of present `AI_MEMORY_*` environment variables:

```bash
ai-memory config show --effective
ai-memory config show --effective --provenance
ai-memory config show --file /etc/ai-memory/config.toml --effective --provenance
```

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
