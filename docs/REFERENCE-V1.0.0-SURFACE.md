<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# `ai-memory` v1.0.0 GA — Complete Surface Reference

> **Open Source · Apache License 2.0 · v1.0.0 GA** — Licensed under [Apache-2.0](../LICENSE) ([NOTICE](../NOTICE) · [SECURITY.md](../SECURITY.md)). Every tool, route, CLI subcommand, struct field, enum variant, hook event, Cargo feature, and schema table below is verified directly against the v1.0.0 GA Rust source tree (schema `v109`, Rust `1.99.1` toolchain / `MSRV 1.98`).

Companion v1.0.0 GA documentation:

- [What's New in v1.0.0 GA](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html)
- [Complete `config.toml` Reference](CONFIGURATION.md)
- [Singleton MCP SQLite Deployment Guide](guides/singleton-mcp-sqlite.md)
- [Enterprise Federation Deployment Guide (PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0)](guides/enterprise-federation-pg19.md)

---

## Table of Contents

1. [Canonical v1.0.0 GA SSOT Summary & Honest Scope Boundaries](#1-canonical-v100-ga-ssot-summary--honest-scope-boundaries)
2. [Cargo Features, Build Profiles, Mobile C-ABI & SDKs](#2-cargo-features-build-profiles-mobile-c-abi--sdks)
3. [All 106 MCP Tools](#3-all-106-mcp-tools)
4. [All 111 HTTP Route Registrations / 97 Unique Paths (SQLite & PostgreSQL Parity)](#4-all-111-http-route-registrations--97-unique-paths-sqlite--postgresql-parity)
5. [All 99 Default / 101 `sal` CLI Subcommands](#5-all-99-default--101-sal-cli-subcommands)
6. [Schema `v109` Complete Table Inventory & `v74 -> v109` Migration Ladder](#6-schema-v109-complete-table-inventory--v74---v109-migration-ladder)
7. [Core Data Models: `Memory` (30 Fields), Enums, `WriteClock` & At-Rest Envelopes](#7-core-data-models-memory-30-fields-enums-writeclock--at-rest-envelopes)
8. [All 22 `HookEvent` Variants (Wiring & Enforcement Status)](#8-all-22-hookevent-variants-wiring--enforcement-status)
9. [Security, Governance, A2A, Wake Plane & Portability Primitives](#9-security-governance-a2a-wake-plane--portability-primitives)
10. [Swarm Defense & Anti-Poisoning Surface](#10-swarm-defense--anti-poisoning-surface)

---

## 1. Canonical v1.0.0 GA SSOT Summary & Honest Scope Boundaries

| Dimension | Canonical v1.0.0 GA Value | Rust / Repo Source Anchor |
|---|---|---|
| Release Version | **`1.0.0`** (`ai-memory`, Rust edition `2024`) | `Cargo.toml` |
| Rust Toolchain / MSRV | **`1.99.1`** toolchain (`profile = "minimal"`) / **`1.98`** published crate MSRV | `rust-toolchain.toml`, `Cargo.toml` |
| Certified PostgreSQL Stack | **PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `1.0.0`** | `deploy/docker-1461/provision/lib.sh` |
| Schema Version | **`v109`** (`CURRENT_SCHEMA_VERSION = 109`; `56` SQLite tables / `51` PostgreSQL tables + AGE graph) | `src/storage/migrations.rs` |
| MCP Tools (`--profile full`) | **`106`** advertised entries (`105` callable domain tools + `1` always-on `memory_capabilities`; `54` read-only / `52` mutating; `FULL_PROFILE_TOKEN_CEILING = 8_310`) | `src/mcp/registry.rs`, `src/profile.rs`, `src/mcp/read_only_tools.rs`, `tests/budget_tokens.rs` |
| MCP Tools (`--profile core`) | **`7`** Core family tools + `1` always-on `memory_capabilities` (`8` advertised) | `src/profile.rs` |
| HTTP Production Routes | **`111`** `.route()` registrations / **`97`** unique URL paths | `src/lib.rs`, `src/handlers/routes.rs` |
| HTTP PostgreSQL Parity | **`84` of `97` unique paths (`97` of `111` `.route()` registrations) PG-supported**; **`13` paths (`14` method handlers) fail-closed HTTP `501`** | `src/handlers/postgres_gate/route_allowlist.rs`, `tests/pg_supported_route_inventory_gate_2799.rs` |
| CLI Subcommands | **`99`** in default build / **`101`** under `--features sal` (`+2`: `migrate`, `schema-init`) | `src/lib.rs`, `src/daemon_runtime.rs` |
| Accepted `config.toml` Leaf Keys | **`194`** accepted leaf paths across `31` sections (`unknown_keys::accepted_leaf_count()`) | `src/config/unknown_keys.rs` |
| `Memory` Struct Fields | **`30`** fields (`Memory::FIELD_COUNT = 30`) | `src/models/memory.rs` |
| `MemoryLinkRelation` Variants | **`9`** typed link relations (`3` in `LINEAGE` provenance subset) | `src/models/link.rs` |
| `MemoryScope` Visibility Scopes | **`5`** scopes (`Private`, `Team`, `Unit`, `Org`, `Collective`) | `src/models/namespace.rs` |
| `LifecycleState` Variants | **`8`** states (`Open`, `Active`, `Blocked`, `Done`, `Abandoned`, `Tombstoned`, `Quarantined`, `Contaminated`) | `src/models/memory.rs` |
| `HookEvent` Variants | **`22`** hook lifecycle events (`10` wired in production / `12` unwired notify/post; `9` eligible required pre-hooks) | `src/hooks/events.rs`, `src/hooks/enforce.rs` |
| At-Rest Envelope Versions | `0x01` (legacy), `0x02` (per-agent HKDF+AAD), `0x03` (per-record DEK, crypto-erasable), `0x04` (erased tombstone), `0x05` (E2E scope envelope, crypto-erasable), `0x06` (post-quantum Envelope v3 ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM, crypto-erasable) | `src/encryption/mod.rs`, `src/encryption/scope.rs`, `crates/ai-memory-security/src/encryption/envelope_v3.rs` |
| `asi-hard` Pinned Security Knobs | **`32`** knobs (`KNOBS` array) | `src/security_profile.rs` |
| `doctor --posture enterprise-federation` | **`25`** checks (`ENTERPRISE_FEDERATION_CHECK_COUNT = 25`; returns `0` iff all `25` pass, else `2`) | `src/enterprise_federation_posture.rs` |
| §7 Enterprise-Federation Live Re-Certification (`#10698`) | **`STATUS=LIVE as of 2026-12-08`**, bound to `246fec10efa98ecbf7564f24898e310aedb015bc` (`25/25` posture `2/2/1/0`, `196/196` + `65/65` PG `PASS`, `15/15` removal `PROVEN`, live PG `19.0` bootstrap `PASS`, `MANIFEST.sha256` `12/12`) | `docs/compliance/evidence/cert-246fec10e/` |
| Record-Stop Quarantine Parity (`#10675`) | Canonical sanitized **`503 RECORD_STOPPED`** envelope on both SQLite and PostgreSQL quarantine handlers | `src/handlers/quarantine.rs` |
| Language SDKs | Python `ai-memory-mcp` **`1.0.0`** / TypeScript `@alphaone/ai-memory` **`1.0.0`** | `sdk/python/ai_memory/_version.py`, `sdk/typescript/package.json` |

### Honest v1.0.0 GA Scope Boundaries

- **`ai-memory mcp` (stdio) is structurally SQLite-only** (`#1675`). PostgreSQL deployments serve agents over the HTTPS daemon (`/api/v1/*`) and optional MCP HTTP write forwarding (`mcp_federation_forward_url`).
- **Mobile C-ABI (`cbindgen.toml`) ships `ai_memory_version()` only in v1.0.0** (`tests/ffi_version_arch_10.rs`). Full C-callable CRUD bindings are deferred to v1.x.
- **Agent Skills (`/api/v1/skill/*`) and 4 legacy SQLite-backed HTTP routes** (`POST /api/v1/share`, `POST /api/v1/memory_check_agent_action`, `POST /api/v1/memory_rule_list`, `POST /api/v1/memory_subscription_dlq_list`, `POST /api/v1/memory_subscription_replay` — `13` unique paths total) fail closed with HTTP `501 Not Implemented` on PostgreSQL.
- **12 post/notify `HookEvent` variants** parse and display in `ai-memory doctor --hooks` but have zero production fire sites in v1.0.0 (all `9` eligible `pre_*` mutation/governance gates and `PreRecallExpand` are wired).
- **Crypto-erasure cold tier is single-node**, local taint/quarantine overlays are strictly **node-local** (`NODE_LOCAL_LIFECYCLE_STATES` — peers can receive Ed25519-signed `SignedRewindIntent` and `SignedFleetRecordStop` directives and apply them locally, while replication can never clear local taint), and rollback evidence is **estimable** (not whole-host TPM proof).

---

## 2. Cargo Features, Build Profiles, Mobile C-ABI & SDKs

### 2.1 All 10 Cargo Features (`Cargo.toml`, `src/build_features.rs`)

There is **no** `--features federation`, **no** `--features embed-*`, **no** `--features postgres` (use `sal-postgres`), and **no** `--features full`. Federation, local Candle MiniLM-L6-v2 embeddings, Ollama/API embeddings, pure-Rust HNSW, rustls TLS, and MCP are compiled in unconditionally. Inspect compiled features on any binary via `ai-memory features`.

| Feature Flag | Cargo Definition | Default? | Reported by `ai-memory features`? | Purpose |
|---|---|---|---|---|
| `default` | `["sqlite-bundled"]` | Yes | Meta | Default build enables bundled SQLite. |
| `sqlite-bundled` | `["rusqlite/bundled"]` | Yes (via `default`) | Yes | Compiles bundled SQLite into `ai-memory`. |
| `sqlcipher` | `["rusqlite/bundled-sqlcipher-vendored-openssl"]` | No | Yes | Whole-DB SQLCipher encryption via vendored OpenSSL (`--db-passphrase-file`). |
| `sal` | `["dep:bitflags", "dep:thiserror"]` | No | Yes | Storage Abstraction Layer (`SqliteStore` adapter + `migrate` and `schema-init` CLI subcommands). |
| `sal-postgres` | `["sal", "dep:sqlx", "dep:pgvector"]` | No | Yes | PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 backend (implies `sal`). |
| `syslog` | `[]` | No | Yes | Remote syslog sink (RFC 5424 TCP / RFC 5425 rustls TLS) in `src/logging.rs`. |
| `fs-notify` | `["dep:notify"]` | No | Yes | Opt-in OS filesystem watcher (`inotify`/`FSEvents`/`ReadDirectoryChangesW`) for `ai-memory watch` (falls back to std poll loop on init failure). |
| `vectorlite` | `["rusqlite/load_extension"]` | No | Yes | Opt-in SQLite loadable extension scaffolding (`AI_MEMORY_VECTORLITE_EXTENSION`; fails closed to pure-Rust HNSW; not in default release builds). |
| `test-support` | `[]` | No | No (test-only) | Exposes internal test seams. |
| `test-with-models` | `[]` | No | Yes | Opt-in tests downloading neural model weights at runtime. |
| `e2e` | `[]` | No | Yes | Opt-in live-agent E2E smoke tests. |

### 2.2 Crate Targets, Build Profiles & SDKs

- **Binary & Library:** Single binary `ai-memory` (`src/main.rs`); library `ai_memory` (`crate-type = ["rlib", "staticlib", "cdylib"]`).
- **Release Profile (`Cargo.toml`):** `opt-level = 3`, `strip = true`, `lto = "fat"`, `codegen-units = 1`.
- **SDKs:** Python `ai-memory-mcp` **`1.0.0`** (sync/async `/api/v1/` clients, Pydantic v2 models, Ed25519 write attestation, HMAC-SHA256 webhook verification) and TypeScript `@alphaone/ai-memory` **`1.0.0`** (typed `/api/v1/` client, Ed25519 attestation, wake client, webhook verification).

---

## 3. All 106 MCP Tools

Source: `src/mcp/registry.rs`, `src/profile.rs`, `src/mcp/read_only_tools.rs`.

- **`--profile core` (default):** `7` Core tools + `1` always-on `memory_capabilities` (`Meta`) = `8` advertised entries.
- **`--profile full`:** All **`106`** tools across `8` families: **Core (7)**, **Lifecycle (6)**, **Graph (12)**, **Governance (8)**, **Power (52)**, **Meta (6)**, **Archive (4)**, **Other (11)**.
- **Record-Stop Fence (`ai-memory stop`):** **`54`** read-only tools remain live (unless `--freeze-reads` is active on HTTP); **`52`** mutating tools (including `memory_skill_export`, which writes files to disk) are fenced closed.

| # | Tool Name | Family | Profile | Access | Verified Behavior |
|---:|---|---|---|---|---|
| 1 | `memory_get` | Core | `core` + `full` | Read-only | Get a specific memory by ID, including its links. |
| 2 | `memory_list` | Core | `core` + `full` | Read-only | List memories, optionally filtered by namespace or tier. |
| 3 | `memory_load_family` | Core | `core` + `full` | Read-only | Load top-k recent and high-priority memories from a family. |
| 4 | `memory_recall` | Core | `core` + `full` | Read-only | Recall memories relevant to a context (ranked hybrid retrieval). |
| 5 | `memory_search` | Core | `core` + `full` | Read-only | Search memories by exact keyword match (AND semantics). |
| 6 | `memory_smart_load` | Core | `core` + `full` | Read-only | Intent-routed loader selecting the best family from free-text intent. |
| 7 | `memory_store` | Core | `core` + `full` | Mutating | Store a memory; deduplicates live rows by `(title, namespace)`. |
| 8 | `memory_capture_turn` | Lifecycle | `full` / `lifecycle` | Mutating | Host-volunteered turn capture (RFC-0001), idempotent by `(host_session_id, host_turn_index)`. |
| 9 | `memory_delete` | Lifecycle | `full` / `lifecycle` | Mutating | Delete a memory by ID. |
| 10 | `memory_forget` | Lifecycle | `full` / `lifecycle` | Mutating | Bulk delete memories matching a pattern, namespace, or tier (archives first when enabled). |
| 11 | `memory_gc` | Lifecycle | `full` / `lifecycle` | Mutating | Trigger garbage collection on expired memories (archives first when enabled). |
| 12 | `memory_promote` | Lifecycle | `full` / `lifecycle` | Mutating | Promote a memory to long (or chosen) tier and/or ancestor namespace. |
| 13 | `memory_update` | Lifecycle | `full` / `lifecycle` | Mutating | Update an existing memory by ID (only supplied fields change). |
| 14 | `memory_entity_get_by_alias` | Graph | `full` / `graph` | Read-only | Resolve an alias to its registered entity. |
| 15 | `memory_entity_register` | Graph | `full` / `graph` | Mutating | Register an entity (canonical name and aliases) under a namespace. |
| 16 | `memory_find_paths` | Graph | `full` / `graph` | Read-only | Enumerate up to N paths through the KG between two memories (BFS, `max_depth <= 7`). |
| 17 | `memory_get_links` | Graph | `full` / `graph` | Read-only | Get all links for a memory in both directions. |
| 18 | `memory_get_taxonomy` | Graph | `full` / `graph` | Read-only | Return a hierarchical tree of namespaces with memory counts. |
| 19 | `memory_kg_invalidate` | Graph | `full` / `graph` | Mutating | Mark a KG link as superseded by setting `valid_until`, with optional `cascade: bool` descendant contamination. |
| 20 | `memory_kg_query` | Graph | `full` / `graph` | Read-only | Outbound KG traversal from a source memory (`<= 5` hops). |
| 21 | `memory_kg_timeline` | Graph | `full` / `graph` | Read-only | Ordered fact timeline for an entity (outbound KG links ordered by `valid_from`). |
| 22 | `memory_lineage` | Graph | `full` / `graph` | Read-only | Walk a memory's derivation lineage up to `256` hops (`10,000`-node ceiling, `truncated` flag, opt-in `include_recall_consumers`). |
| 23 | `memory_link` | Graph | `full` / `graph` | Mutating | Create a typed link between two memories. |
| 24 | `memory_replay` | Graph | `full` / `graph` | Read-only | Reconstruct the conversation transcript chain that produced a memory. |
| 25 | `memory_verify` | Graph | `full` / `graph` | Read-only | Re-verify a stored `memory_links` row's Ed25519 signature on demand. |
| 26 | `memory_namespace_clear_standard` | Governance | `full` / `governance` | Mutating | Clear the standard/policy pointer for a namespace. |
| 27 | `memory_namespace_get_standard` | Governance | `full` / `governance` | Read-only | Get the standard/policy memory for a namespace. |
| 28 | `memory_namespace_set_standard` | Governance | `full` / `governance` | Mutating | Set a memory as the standard/policy pointer for a namespace. |
| 29 | `memory_pending_approve` | Governance | `full` / `governance` | Mutating | Approve a pending governance-queued action. |
| 30 | `memory_pending_list` | Governance | `full` / `governance` | Read-only | List pending governance-queued actions. |
| 31 | `memory_pending_reject` | Governance | `full` / `governance` | Mutating | Reject a pending governance-queued action. |
| 32 | `memory_subscribe` | Governance | `full` / `governance` | Mutating | Register a webhook subscription for memory events. |
| 33 | `memory_unsubscribe` | Governance | `full` / `governance` | Mutating | Delete a webhook subscription by ID. |
| 34 | `memory_action_add_edge` | Power | `full` / `power` | Mutating | Add a typed DAG edge between two coordination actions. |
| 35 | `memory_action_create` | Power | `full` / `power` | Mutating | Create a coordination action. |
| 36 | `memory_action_edges` | Power | `full` / `power` | Read-only | List DAG edges for a coordination action. |
| 37 | `memory_action_frontier` | Power | `full` / `power` | Read-only | Rank the unblocked coordination-action frontier. |
| 38 | `memory_action_get` | Power | `full` / `power` | Read-only | Fetch a coordination action by ID. |
| 39 | `memory_action_list` | Power | `full` / `power` | Read-only | List coordination actions by namespace and state. |
| 40 | `memory_action_next` | Power | `full` / `power` | Read-only | Return the top unblocked coordination action to execute next. |
| 41 | `memory_action_transition` | Power | `full` / `power` | Mutating | State-guarded transition of a coordination action. |
| 42 | `memory_atomise` | Power | `full` / `power` | Mutating | Decompose a memory into 2–10 atomic propositions and archive the source (smart+ tier). |
| 43 | `memory_auto_tag` | Power | `full` / `power` | Mutating | LLM-generate tags for a memory (smart/autonomous tier). |
| 44 | `memory_calibrate_confidence` | Power | `full` / `power` | Mutating | Scan `confidence_shadow_observations` and emit per-source confidence baselines. |
| 45 | `memory_check_agent_action` | Power | `full` / `power` | Read-only | Evaluate an agent action against `governance_rules` (`Allow` / `Refuse` / `Warn`). |
| 46 | `memory_check_duplicate` | Power | `full` / `power` | Read-only | Pre-write near-duplicate check via cosine similarity over stored embeddings. |
| 47 | `memory_checkpoint_create` | Power | `full` / `power` | Mutating | Create a pending attested-checkpoint coordination gate. |
| 48 | `memory_checkpoint_query` | Power | `full` / `power` | Read-only | Query checkpoints by namespace, condition type, and state (newest-first). |
| 49 | `memory_checkpoint_resolve` | Power | `full` / `power` | Mutating | Resolve a checkpoint (`resolved`/`rejected`), Ed25519-attested when signing is armed. |
| 50 | `memory_checkpoint_verify` | Power | `full` / `power` | Read-only | Fetch a checkpoint by ID and verify its attested resolution. |
| 51 | `memory_consolidate` | Power | `full` / `power` | Mutating | Consolidate multiple memories into one long-term summary. |
| 52 | `memory_corroborate` | Power | `full` / `power` | Mutating | Record an independent agent corroboration or operator endorsement (`Asserted -> Corroborated -> Established`). |
| 53 | `memory_cost` | Power | `full` / `power` | Read-only | Query live token and advisory/attributed micro-USD cost by namespace or lineage (remains live under record-stop). |
| 54 | `memory_dependents_of_invalidated` | Power | `full` / `power` | Read-only | List dependents flagged by the invalidation walker. |
| 55 | `memory_deref` | Power | `full` / `power` | Read-only | Dereference a `memory_offload` `ref_id` with SHA-256 verification. |
| 56 | `memory_detect_contradiction` | Power | `full` / `power` | Mutating | Evaluate contradiction via `[decision]` (`heuristic`/`ollama`/`http`) with fail-closed `abstain` and opt-in `conserve: bool`. |
| 57 | `memory_expand_query` | Power | `full` / `power` | Read-only | LLM-expand a search query into related terms (smart/autonomous tier). |
| 58 | `memory_export_reflection` | Power | `full` / `power` | Read-only | Render a single reflection memory as Markdown or JSON (no filesystem write). |
| 59 | `memory_inbox` | Power | `full` / `power` | Read-only | List messages sent to an agent via `memory_notify`. |
| 60 | `memory_ingest_multistep` | Power | `full` / `power` | Mutating | Multi-step ingest combining deterministic helpers and LLM extraction stages. |
| 61 | `memory_lease_acquire` | Power | `full` / `power` | Mutating | Acquire a single-holder lease on a coordination action. |
| 62 | `memory_lease_get` | Power | `full` / `power` | Read-only | Read the active lease on a coordination action. |
| 63 | `memory_lease_release` | Power | `full` / `power` | Mutating | Release an owned lease on a coordination action. |
| 64 | `memory_lease_renew` | Power | `full` / `power` | Mutating | Heartbeat-renew an owned lease on a coordination action. |
| 65 | `memory_offload` | Power | `full` / `power` | Mutating | Offload verbatim content into `offloaded_blobs`; returns `ref_id`. |
| 66 | `memory_persona` | Power | `full` / `power` | Read-only | Fetch the latest Persona artifact for an entity. |
| 67 | `memory_persona_generate` | Power | `full` / `power` | Mutating | Generate or regenerate a Persona artifact for an entity. |
| 68 | `memory_quota_status` | Power | `full` / `power` | Read-only | Report per-agent and per-namespace quota usage. |
| 69 | `memory_reflect` | Power | `full` / `power` | Mutating | Persist a reflection memory plus `reflects_on` provenance links to each source. |
| 70 | `memory_reflection_origin` | Power | `full` / `power` | Read-only | Inspect cross-peer provenance of a reflection memory. |
| 71 | `memory_routine_create` | Power | `full` / `power` | Mutating | Create a draft routine (parameterized action + edge template). |
| 72 | `memory_routine_freeze` | Power | `full` / `power` | Mutating | Freeze a routine (`draft -> frozen`), Ed25519-attested when signing is armed. |
| 73 | `memory_routine_list` | Power | `full` / `power` | Read-only | List a namespace's routines by state (newest-first). |
| 74 | `memory_routine_run` | Power | `full` / `power` | Mutating | Materialize a frozen routine template into live coordination action rows. |
| 75 | `memory_routine_status` | Power | `full` / `power` | Read-only | Fetch a routine run by ID with state and created action IDs. |
| 76 | `memory_rule_list` | Power | `full` / `power` | Read-only | List substrate-level agent-action governance rules. |
| 77 | `memory_share` | Power | `full` / `power` | Mutating | Share a memory with another agent (copy into `_shared/<from>→<to>/`). |
| 78 | `memory_signal_ack` | Power | `full` / `power` | Mutating | Acknowledge an inter-agent signal by ID. |
| 79 | `memory_signal_inbox` | Power | `full` / `power` | Read-only | List unacknowledged signals for a namespace/recipient (direct and broadcast). |
| 80 | `memory_signal_read` | Power | `full` / `power` | Read-only | Read one signal by ID, mark it read, and report signature verification status. |
| 81 | `memory_signal_send` | Power | `full` / `power` | Mutating | Send a typed, optionally Ed25519-signed inter-agent signal. |
| 82 | `memory_signal_thread` | Power | `full` / `power` | Read-only | List a signal correlation thread (oldest-first). |
| 83 | `memory_subscription_dlq_list` | Power | `full` / `power` | Read-only | List `subscription_dlq` rows whose retry ladder exhausted. |
| 84 | `memory_subscription_replay` | Power | `full` / `power` | Mutating | Replay `subscription_events` since an RFC3339 timestamp. |
| 85 | `memory_swarm_rewind` | Power | `full` / `power` | Mutating | Atomically unwind a memory cascade up to `256` hops (`truncated` reporting, `auto_freeze: bool`, opt-in `include_recall_consumers`). |
| 86 | `memory_agent_list` | Meta | `full` / `meta` | Read-only | List every registered agent. |
| 87 | `memory_agent_register` | Meta | `full` / `meta` | Mutating | Register an agent in the reserved `_agents` namespace. |
| 88 | `memory_capabilities` | Meta | Always-on (`core` + `full`) | Read-only | Discover runtime capabilities and expand family schemas (`family=<name>`). |
| 89 | `memory_recall_observations` | Meta | `full` / `meta` | Read-only | List rows from the `recall_observations` consumption ledger. |
| 90 | `memory_session_start` | Meta | `full` / `meta` | Mutating | Auto-recall recent memories on session start. |
| 91 | `memory_stats` | Meta | `full` / `meta` | Read-only | Get memory store statistics (counts, tier breakdown, sizes). |
| 92 | `memory_archive_list` | Archive | `full` / `archive` | Read-only | List archived (expired) memories. |
| 93 | `memory_archive_purge` | Archive | `full` / `archive` | Mutating | Permanently delete archived memories. |
| 94 | `memory_archive_restore` | Archive | `full` / `archive` | Mutating | Restore an archived memory back to the active store. |
| 95 | `memory_archive_stats` | Archive | `full` / `archive` | Read-only | Show archive statistics (total count and per-namespace breakdown). |
| 96 | `memory_list_subscriptions` | Other | `full` / `other` | Read-only | List active webhook subscriptions. |
| 97 | `memory_notify` | Other | `full` / `other` | Mutating | Send a message from the caller to another agent's inbox. |
| 98 | `memory_skill_compositional_context` | Other | `full` / `other` | Read-only | Return skill body plus `composes_with_reflections` bounded by `max_reflection_depth`. |
| 99 | `memory_skill_delete` | Other | `full` / `other` | Mutating | Hard-purge an entire skill lineage (irreversible; retire-first gated). |
| 100 | `memory_skill_export` | Other | `full` / `other` | Mutating | Export a skill to a folder (fenced under record-stop because it writes to disk). |
| 101 | `memory_skill_get` | Other | `full` / `other` | Read-only | Get full skill activation payload (metadata and body). |
| 102 | `memory_skill_list` | Other | `full` / `other` | Read-only | List current (non-superseded) skills without body text. |
| 103 | `memory_skill_promote_from_reflection` | Other | `full` / `other` | Mutating | Promote a Reflection memory into a reusable Agent Skill. |
| 104 | `memory_skill_register` | Other | `full` / `other` | Mutating | Register an `agentskills.io` `SKILL.md` from a folder or inline text. |
| 105 | `memory_skill_resource` | Other | `full` / `other` | Read-only | Fetch and SHA-256 digest-verify a skill resource. |
| 106 | `memory_skill_retire` | Other | `full` / `other` | Mutating | Retire (hide and block re-register) or unretire a skill lineage. |

---

## 4. All 111 HTTP Route Registrations / 97 Unique Paths (SQLite & PostgreSQL Parity)

Source: `src/lib.rs` (`EXPECTED_PRODUCTION_ROUTES_COUNT = 111`, `EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT = 97`), `src/handlers/routes.rs`, `src/handlers/postgres_gate/route_allowlist.rs`, `tests/pg_supported_route_inventory_gate_2799.rs`.

### 4.1 Middleware Stack (Outermost -> Innermost)

1. **Admission Control:** In-flight semaphore cap (`[limits].max_inflight_requests`; sheds overload with HTTP `503 OVERLOADED` + `Retry-After: 1`; health/metrics bypass).
2. **Per-Request Timeout:** Default `60s` (`request_timeout_secs`).
3. **Audit Ack Barrier:** Mutating HTTP responses wait for forensic audit rows to flush durably.
4. **CORS + Gzip Compression:** Honors `Accept-Encoding`; exempts `text/event-stream` SSE endpoints.
5. **Body Limit & Redacted Diagnostic Span:** Excludes query strings from DEBUG tracing spans.
6. **PostgreSQL Route Gate (`src/handlers/postgres_gate/route_allowlist.rs`):** Pass-through on SQLite; returns structured fail-closed HTTP `501 Not Implemented` on PostgreSQL for the exact `13` un-migrated paths (`14` method handlers, since `/api/v1/skill/{id}` registers `GET` and `DELETE` on one `.route()` call).
7. **API Key Auth + mTLS Agent Binding:** Binds verified mTLS client cert to mapped agent first; exempts `/api/v1/health`, `/api/v1/monitoring/*`, and mTLS `/api/v1/sync/*` (signature-gated via `X-Memory-Sig`).
8. **Caller-Authority Chokepoint & Swarm/Record-Stop Gates:** Resolves `Authority` once per request. Exempt: `HEALTH`, `MONITORING_STATUS`, `MONITORING_METRICS`, `METRICS_BARE`, `METRICS`, and prefix `/api/v1/sync/`. Under `HttpIdentityMode::Enforce`, any named `X-Agent-Id` without cryptographic proof (enrolled per-agent API key or mapped mTLS cert) receives `403 attested_identity_required`. Tripped `[swarm_guard]` breakers fail write ingress closed with HTTP `429 SWARM_GUARD_TRIPPED`; active `record-stop` with `freeze_reads = true` fails caller read handlers closed with HTTP `503 RECORD_STOPPED` while keeping admin inspection/lift routes live.

### 4.2 Exact PostgreSQL Parity Breakdown

- **PG-Supported via SAL:** **`84` of `97` unique URL paths (`97` of `111` `.route()` registrations)** — zero partial-method splits.
- **Fail-Closed HTTP `501` on PostgreSQL (`13` unique paths / `13` `.route()` registrations / `14` HTTP method handlers):**
  1. `POST /api/v1/share` (`SHARE`)
  2. `POST /api/v1/memory_check_agent_action` (`MEMORY_CHECK_AGENT_ACTION`)
  3. `POST /api/v1/memory_rule_list` (`MEMORY_RULE_LIST`)
  4. `POST /api/v1/memory_subscription_dlq_list` (`MEMORY_SUBSCRIPTION_DLQ_LIST`)
  5. `POST /api/v1/memory_subscription_replay` (`MEMORY_SUBSCRIPTION_REPLAY`)
  6–13. All `8` Agent Skills paths (`9` method handlers): `POST /api/v1/skill/register`, `GET /api/v1/skill/list`, `GET`+`DELETE /api/v1/skill/{id}`, `GET /api/v1/skill/{id}/resource`, `POST /api/v1/skill/{id}/export`, `POST /api/v1/skill/{id}/promote`, `POST /api/v1/skill/{id}/compose`, `POST /api/v1/skill/{id}/retire`.

### 4.3 Complete 111-Registration Route Table

| # | Method | URL Path | Route Const | Handler | Auth / Authority Layer | SQLite | PostgreSQL |
|---:|---|---|---|---|---|---|---|
| 1 | `GET` | `/api/v1/health` | `HEALTH` | `handlers::health` | Exempt (health/metrics) | Supported | Supported (SAL) |
| 2 | `GET` | `/api/v1/monitoring/status` | `MONITORING_STATUS` | `handlers::monitoring::status` | TLS + auth (health-only scope) | Supported | Supported (SAL) |
| 3 | `GET` | `/api/v1/monitoring/metrics` | `MONITORING_METRICS` | `handlers::monitoring::metrics` | TLS + auth (health-only scope) | Supported | Supported (SAL) |
| 4 | `GET` | `/metrics` | `METRICS_BARE` | `handlers::prometheus_metrics` | Exempt (health/metrics) | Supported | Supported (SAL) |
| 5 | `GET` | `/api/v1/metrics` | `METRICS` | `handlers::prometheus_metrics` | Exempt (health/metrics) | Supported | Supported (SAL) |
| 6 | `GET` | `/api/v1/memories` | `MEMORIES` | `handlers::list_memories` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 7 | `POST` | `/api/v1/memories` | `MEMORIES` | `handlers::create_memory` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 8 | `POST` | `/api/v1/actions/{id}/transition` | `ACTIONS_ID_TRANSITION` | `handlers::transition_action` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 9 | `POST` | `/api/v1/signals` | `SIGNALS` | `handlers::send_signal` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 10 | `POST` | `/api/v1/checkpoints/{id}/resolve` | `CHECKPOINTS_ID_RESOLVE` | `handlers::resolve_checkpoint` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 11 | `POST` | `/api/v1/memories/bulk` | `MEMORIES_BULK` | `handlers::bulk_create` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 12 | `GET` | `/api/v1/memories/{id}` | `MEMORIES_ID` | `handlers::get_memory` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 13 | `PUT` | `/api/v1/memories/{id}` | `MEMORIES_ID` | `handlers::update_memory` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 14 | `DELETE` | `/api/v1/memories/{id}` | `MEMORIES_ID` | `handlers::delete_memory` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 15 | `POST` | `/api/v1/memories/{id}/promote` | `MEMORIES_ID_PROMOTE` | `handlers::promote_memory` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 16 | `POST` | `/api/v1/capture_turn` | `CAPTURE_TURN` | `handlers::capture_turn` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 17 | `GET` | `/api/v1/search` | `SEARCH` | `handlers::search_memories` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 18 | `GET` | `/api/v1/recall` | `RECALL` | `handlers::recall_memories_get` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 19 | `POST` | `/api/v1/recall` | `RECALL` | `handlers::recall_memories_post` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 20 | `POST` | `/api/v1/forget` | `FORGET` | `handlers::forget_memories` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 21 | `POST` | `/api/v1/consolidate` | `CONSOLIDATE` | `handlers::consolidate_memories` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 22 | `GET` | `/api/v1/contradictions` | `CONTRADICTIONS` | `handlers::detect_contradictions` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 23 | `POST` | `/api/v1/auto_tag` | `AUTO_TAG` | `handlers::auto_tag_handler` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 24 | `POST` | `/api/v1/expand_query` | `EXPAND_QUERY` | `handlers::expand_query_handler` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 25 | `GET` | `/api/v1/tools/list` | `TOOLS_LIST` | `handlers::tools_list` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 26 | `POST` | `/api/v1/memory_load_family` | `MEMORY_LOAD_FAMILY` | `handlers::load_family_handler` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 27 | `POST` | `/api/v1/links` | `LINKS` | `handlers::create_link` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 28 | `DELETE` | `/api/v1/links` | `LINKS` | `handlers::delete_link` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 29 | `GET` | `/api/v1/links/{id}` | `LINKS_ID` | `handlers::get_links` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 30 | `GET` | `/api/v1/memories/{id}/lineage` | `MEMORIES_ID_LINEAGE` | `handlers::get_lineage` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 31 | `GET` | `/api/v1/namespaces` | `NAMESPACES` | `handlers::get_namespace_standard_qs` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 32 | `POST` | `/api/v1/namespaces` | `NAMESPACES` | `handlers::set_namespace_standard_qs` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 33 | `DELETE` | `/api/v1/namespaces` | `NAMESPACES` | `handlers::clear_namespace_standard_qs` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 34 | `POST` | `/api/v1/namespaces/{ns}/standard` | `NAMESPACES_NS_STANDARD` | `handlers::set_namespace_standard` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 35 | `GET` | `/api/v1/namespaces/{ns}/standard` | `NAMESPACES_NS_STANDARD` | `handlers::get_namespace_standard` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 36 | `DELETE` | `/api/v1/namespaces/{ns}/standard` | `NAMESPACES_NS_STANDARD` | `handlers::clear_namespace_standard` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 37 | `GET` | `/api/v1/taxonomy` | `TAXONOMY` | `handlers::get_taxonomy` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 38 | `POST` | `/api/v1/check_duplicate` | `CHECK_DUPLICATE` | `handlers::check_duplicate` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 39 | `POST` | `/api/v1/entities` | `ENTITIES` | `handlers::entity_register` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 40 | `GET` | `/api/v1/entities/by_alias` | `ENTITIES_BY_ALIAS` | `handlers::entity_get_by_alias` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 41 | `GET` | `/api/v1/kg/timeline` | `KG_TIMELINE` | `handlers::kg_timeline` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 42 | `POST` | `/api/v1/kg/invalidate` | `KG_INVALIDATE` | `handlers::kg_invalidate` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 43 | `POST` | `/api/v1/kg/query` | `KG_QUERY` | `handlers::kg_query` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 44 | `POST` | `/api/v1/kg/find_paths` | `KG_FIND_PATHS` | `handlers::kg_find_paths` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 45 | `POST` | `/api/v1/find_paths` | `FIND_PATHS` | `handlers::kg_find_paths` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 46 | `POST` | `/api/v1/links/verify` | `LINKS_VERIFY` | `handlers::verify_link_handler` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 47 | `POST` | `/api/v1/links/raise-attest` | `LINKS_RAISE_ATTEST` | `handlers::raise_link_attest_handler` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 48 | `POST` | `/api/v1/quota/status` | `QUOTA_STATUS` | `handlers::quota_status_handler` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 49 | `GET` | `/api/v1/admin/quarantine` | `ADMIN_QUARANTINE` | `handlers::list_quarantined` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 50 | `POST` | `/api/v1/admin/quarantine/{id}/release` | `ADMIN_QUARANTINE_ID_RELEASE` | `handlers::release_quarantined` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 51 | `GET` | `/api/v1/stats` | `STATS` | `handlers::get_stats` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 52 | `POST` | `/api/v1/gc` | `GC` | `handlers::run_gc` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 53 | `GET` | `/api/v1/export` | `EXPORT` | `handlers::export_memories` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 54 | `POST` | `/api/v1/import` | `IMPORT` | `handlers::import_memories` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 55 | `GET` | `/api/v1/archive` | `ARCHIVE` | `handlers::list_archive` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 56 | `POST` | `/api/v1/archive` | `ARCHIVE` | `handlers::archive_by_ids` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 57 | `DELETE` | `/api/v1/archive` | `ARCHIVE` | `handlers::purge_archive` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 58 | `POST` | `/api/v1/archive/{id}/restore` | `ARCHIVE_ID_RESTORE` | `handlers::restore_archive` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 59 | `GET` | `/api/v1/archive/stats` | `ARCHIVE_STATS` | `handlers::archive_stats` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 60 | `GET` | `/api/v1/agents` | `AGENTS` | `handlers::list_agents` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 61 | `POST` | `/api/v1/agents` | `AGENTS` | `handlers::register_agent` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 62 | `PUT` | `/api/v1/agents/{id}/pubkey` | `AGENTS_ID_PUBKEY` | `handlers::bind_agent_pubkey` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 63 | `POST` | `/api/v1/agents/{id}/pubkey/challenge` | `AGENTS_ID_PUBKEY_CHALLENGE` | `handlers::bind_agent_pubkey_challenge` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 64 | `POST` | `/api/v1/agents/{id}/api-key` | `AGENTS_ID_API_KEY` | `handlers::agent_api_key::mint_agent_api_key` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 65 | `POST` | `/api/v1/agents/{id}/api-key/revoke` | `AGENTS_ID_API_KEY_REVOKE` | `handlers::agent_api_key::revoke_agent_api_key` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 66 | `GET` | `/api/v1/pending` | `PENDING` | `handlers::list_pending` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 67 | `POST` | `/api/v1/pending/{id}/approve` | `PENDING_ID_APPROVE` | `handlers::approve_pending` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 68 | `POST` | `/api/v1/pending/{id}/reject` | `PENDING_ID_REJECT` | `handlers::reject_pending` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 69 | `POST` | `/api/v1/approvals/{pending_id}` | `APPROVALS_PENDING_ID` | `handlers::approval_decide` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 70 | `GET` | `/api/v1/approvals/stream` | `APPROVALS_STREAM` | `handlers::approvals_sse` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 71 | `POST` | `/api/v1/sync/push` | `SYNC_PUSH` | `handlers::sync_push` | Peer mTLS + Ed25519 `X-Memory-Sig` + nonce | Supported | Supported (SAL) |
| 72 | `GET` | `/api/v1/sync/since` | `SYNC_SINCE` | `handlers::sync_since` | Peer mTLS + Ed25519 `X-Memory-Sig` + nonce | Supported | Supported (SAL) |
| 73 | `GET` | `/api/v1/capabilities` | `CAPABILITIES` | `handlers::get_capabilities` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 74 | `POST` | `/api/v1/notify` | `NOTIFY` | `handlers::notify` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 75 | `POST` | `/api/v1/a2a` | `A2A` | `handlers::a2a_rpc` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 76 | `GET` | `/.well-known/agent-card.json` | `AGENT_CARD` | `handlers::agent_card` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 77 | `GET` | `/api/v1/inbox` | `INBOX` | `handlers::get_inbox` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 78 | `GET` | `/api/v1/inbox/stream` | `INBOX_STREAM` | `handlers::inbox_sse` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 79 | `POST` | `/api/v1/subscriptions` | `SUBSCRIPTIONS` | `handlers::subscribe` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 80 | `DELETE` | `/api/v1/subscriptions` | `SUBSCRIPTIONS` | `handlers::unsubscribe` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 81 | `GET` | `/api/v1/subscriptions` | `SUBSCRIPTIONS` | `handlers::list_subscriptions` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 82 | `POST` | `/api/v1/session/start` | `SESSION_START` | `handlers::session_start` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 83 | `POST` | `/api/v1/skill/register` | `SKILL_REGISTER` | `handlers::skill_register_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 84 | `GET` | `/api/v1/skill/list` | `SKILL_LIST` | `handlers::skill_list_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 85 | `GET`, `DELETE` | `/api/v1/skill/{id}` | `SKILL_ID` | `handlers::skill_get_route`, `handlers::skill_delete_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 86 | `GET` | `/api/v1/skill/{id}/resource` | `SKILL_ID_RESOURCE` | `handlers::skill_resource_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 87 | `POST` | `/api/v1/skill/{id}/export` | `SKILL_ID_EXPORT` | `handlers::skill_export_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 88 | `POST` | `/api/v1/skill/{id}/promote` | `SKILL_ID_PROMOTE` | `handlers::skill_promote_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 89 | `POST` | `/api/v1/skill/{id}/compose` | `SKILL_ID_COMPOSE` | `handlers::skill_compose_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 90 | `POST` | `/api/v1/skill/{id}/retire` | `SKILL_ID_RETIRE` | `handlers::skill_retire_route` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 91 | `POST` | `/api/v1/share` | `SHARE` | `handlers::share_memory` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 92 | `POST` | `/api/v1/memory_smart_load` | `MEMORY_SMART_LOAD` | `handlers::route_1111::handle_smart_load_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 93 | `POST` | `/api/v1/memory_reflect` | `MEMORY_REFLECT` | `handlers::route_1111::handle_reflect_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 94 | `POST` | `/api/v1/memory_recall_observations` | `MEMORY_RECALL_OBSERVATIONS` | `handlers::route_1111::handle_recall_observations_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 95 | `POST` | `/api/v1/memory_reflection_origin` | `MEMORY_REFLECTION_ORIGIN` | `handlers::route_1111::handle_reflection_origin_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 96 | `POST` | `/api/v1/memory_dependents_of_invalidated` | `MEMORY_DEPENDENTS_OF_INVALIDATED` | `handlers::route_1111::handle_dependents_of_invalidated_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 97 | `POST` | `/api/v1/memory_export_reflection` | `MEMORY_EXPORT_REFLECTION` | `handlers::route_1111::handle_export_reflection_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 98 | `POST` | `/api/v1/memory_atomise` | `MEMORY_ATOMISE` | `handlers::route_1111::handle_atomise_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 99 | `POST` | `/api/v1/memory_calibrate_confidence` | `MEMORY_CALIBRATE_CONFIDENCE` | `handlers::route_1111::handle_calibrate_confidence_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 100 | `POST` | `/api/v1/memory_swarm_rewind` | `MEMORY_SWARM_REWIND` | `handlers::swarm_rewind_http::handle_swarm_rewind_http` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 101 | `POST` | `/api/v1/memory_verify` | `MEMORY_VERIFY` | `handlers::route_1111::handle_verify_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 102 | `POST` | `/api/v1/memory_replay` | `MEMORY_REPLAY` | `handlers::route_1111::handle_replay_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 103 | `POST` | `/api/v1/memory_subscription_replay` | `MEMORY_SUBSCRIPTION_REPLAY` | `handlers::route_1111::handle_subscription_replay_http` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 104 | `POST` | `/api/v1/memory_subscription_dlq_list` | `MEMORY_SUBSCRIPTION_DLQ_LIST` | `handlers::route_1111::handle_subscription_dlq_list_http` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 105 | `POST` | `/api/v1/memory_rule_list` | `MEMORY_RULE_LIST` | `handlers::route_1111::handle_rule_list_http` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 106 | `POST` | `/api/v1/memory_check_agent_action` | `MEMORY_CHECK_AGENT_ACTION` | `handlers::route_1111::handle_check_agent_action_http` | API key / mTLS + Authority | Supported | **501 Not Implemented** |
| 107 | `GET` | `/api/v1/cost` | `COST` | `handlers::get_cost` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 108 | `POST` | `/api/v1/memories/detect-contradiction` | `DETECT_CONTRADICTION` | `handlers::detect_contradiction_http::detect_contradiction_http` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 109 | `POST` | `/api/v1/memories/{id}/corroborate` | `MEMORIES_ID_CORROBORATE` | `handlers::corroborate_memory` | API key / mTLS + Authority | Supported | Supported (SAL) |
| 110 | `POST` | `/api/v1/admin/quarantine/{id}/release-subtree` | `ADMIN_QUARANTINE_SUBTREE` | `handlers::release_quarantined_subtree` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |
| 111 | `POST`, `GET` | `/api/v1/admin/record-stop` | `ADMIN_RECORD_STOP` | `handlers::record_stop_http::{handle_record_stop_http, handle_record_stop_status_http}` | API key / mTLS + Admin + Authority | Supported | Supported (SAL) |

---

## 5. All 99 Default / 101 `sal` CLI Subcommands

Source: `src/daemon_runtime.rs`, `src/lib.rs` (`EXPECTED_CLI_SUBCOMMANDS_DEFAULT = 99`, `EXPECTED_CLI_SUBCOMMANDS_SAL = 101`). The `2` `--features sal` additions are `#47 migrate` and `#48 schema-init`.

| # | CLI Subcommand | Rust Variant | Feature Gate | Role |
|---:|---|---|---|---|
| 1 | `ai-memory serve` | `Serve` | Default | Start the HTTPS/mTLS memory & federation daemon. |
| 2 | `ai-memory mcp` | `Mcp` | Default | Run as an MCP tool server over stdio (SQLite-only). |
| 3 | `ai-memory store` | `Store` | Default | Store a new memory. |
| 4 | `ai-memory update` | `Update` | Default | Update an existing memory by ID. |
| 5 | `ai-memory recall` | `Recall` | Default | Recall memories relevant to a context. |
| 6 | `ai-memory search` | `Search` | Default | Search memories by text. |
| 7 | `ai-memory get` | `Get` | Default | Retrieve a memory by ID. |
| 8 | `ai-memory list` | `List` | Default | List memories with optional filters. |
| 9 | `ai-memory delete` | `Delete` | Default | Delete a memory by ID. |
| 10 | `ai-memory promote` | `Promote` | Default | Promote a memory to long-term tier or ancestor namespace. |
| 11 | `ai-memory forget` | `Forget` | Default | Delete memories matching a pattern, namespace, or tier. |
| 12 | `ai-memory link` | `Link` | Default | Link two memories with a typed relation. |
| 13 | `ai-memory consolidate` | `Consolidate` | Default | Consolidate multiple memories into one summary. |
| 14 | `ai-memory gc` | `Gc` | Default | Run garbage collection on expired memories. |
| 15 | `ai-memory stats` | `Stats` | Default | Show memory store statistics. |
| 16 | `ai-memory namespaces` | `Namespaces` | Default | List all namespaces. |
| 17 | `ai-memory namespace` | `Namespace` | Default | Manage per-namespace standard/policy memory pointers. |
| 18 | `ai-memory config` | `Config` | Default | Validate (`check`), migrate (`migrate`), or inspect (`show`) `config.toml`. |
| 19 | `ai-memory export` | `Export` | Default | Export memories and links as JSON (convenience view; use `backup` for DR). |
| 20 | `ai-memory import` | `Import` | Default | Import memories from JSON stdin (`--quarantine-unverified` holds unattested rows in `Quarantined`). |
| 21 | `ai-memory resolve` | `Resolve` | Default | Resolve a contradiction by marking one memory as superseding another. |
| 22 | `ai-memory shell` | `Shell` | Default | Launch interactive memory REPL shell. |
| 23 | `ai-memory sync` | `Sync` | Default | Sync memories between two local database files. |
| 24 | `ai-memory sync-daemon` | `SyncDaemon` | Default | Run continuous peer-to-peer federation catch-up sync daemon. |
| 25 | `ai-memory auto-consolidate` | `AutoConsolidate` | Default | Auto-consolidate short-term memories by namespace. |
| 26 | `ai-memory completions` | `Completions` | Default | Generate shell completion scripts. |
| 27 | `ai-memory man` | `Man` | Default | Generate Unix man page. |
| 28 | `ai-memory mine` | `Mine` | Default | Import memories from historical conversation exports (Claude, ChatGPT, Slack). |
| 29 | `ai-memory archive` | `Archive` | Default | Manage archived memories (`list`, `restore`, `purge`, `stats`). |
| 30 | `ai-memory links` | `Links` | Default | Manage memory links including explicit attestation raise. |
| 31 | `ai-memory agents` | `Agents` | Default | Register or list enrolled agents. |
| 32 | `ai-memory identity` | `Identity` | Default | Manage per-agent Ed25519 keypairs (`generate`, `import`, `list`, `export-pub`, `recover`). |
| 33 | `ai-memory keys` | `Keys` | Default | Manage at-rest escrow and unregistered key files (`init`, `status`, `recover`, `prune`). |
| 34 | `ai-memory tls` | `Tls` | Default | Manage daemon listener TLS certificates (`init`, `import`, `status`). |
| 35 | `ai-memory capability` | `Capability` | Default | Manage Macaroon capability tokens (`keygen`, mint, attenuate, inspect, verify). |
| 36 | `ai-memory offload` | `Offload` | Default | Persist a file or stdin into `offloaded_blobs`, returning a `ref_id`. |
| 37 | `ai-memory deref` | `Deref` | Default | Dereference an offloaded `ref_id` with SHA-256 tamper verification. |
| 38 | `ai-memory rules` | `Rules` | Default | Manage operator-signed `governance_rules` (`keygen`, `sign-seed`, `enable --sign`, CRUD). |
| 39 | `ai-memory model-attest` | `ModelAttest` | Default | Enroll and inspect model-family attestations (`model_attestations`). |
| 40 | `ai-memory quarantine` | `Quarantine` | Default | Inspect and release `Quarantined`/`Contaminated` memories (`release --subtree`, `--operator-key`, `--store-url`). |
| 41 | `ai-memory epoch-apply` | `EpochApply` | Default | Verify and apply signed epoch-freeze manifests. |
| 42 | `ai-memory pending` | `Pending` | Default | List, approve, or reject governance-pending actions. |
| 43 | `ai-memory backup` | `Backup` | Default | Snapshot SQLite via `VACUUM INTO` (or native PostgreSQL under `sal-postgres`) with signed manifest. |
| 44 | `ai-memory restore` | `Restore` | Default | Verify manifest digest/signature and perform crash-safe database restore. |
| 45 | `ai-memory curator` | `Curator` | Default | Run autonomous curator (`--once`, `--daemon`, `--reflect`, `--rollback`). |
| 46 | `ai-memory bench` | `Bench` | Default | Run canonical workload benchmark reporting p50/p95/p99 latencies. |
| 47 | `ai-memory migrate` | `Migrate` | `--features sal` | Stream-migrate memories across SAL backends (SQLite <-> PostgreSQL). |
| 48 | `ai-memory schema-init` | `SchemaInit` | `--features sal` | Bootstrap SAL backend schema (`v109`) and verify extensions by store URL. |
| 49 | `ai-memory doctor` | `Doctor` | Default | Health, token-cost (`--tokens`), hooks (`--hooks`), and `enterprise-federation` posture (`--posture`) diagnostics. |
| 50 | `ai-memory boot` | `Boot` | Default | Emit session-boot context manifest for `SessionStart` hooks. |
| 51 | `ai-memory install` | `Install` | Default | Wire `ai-memory` MCP and hooks into 10 AI agent clients (dry-run by default). |
| 52 | `ai-memory wrap` | `Wrap` | Default | Cross-platform Rust wrapper for agent session boot and capture integration. |
| 53 | `ai-memory logs` | `Logs` | Default | Inspect and manage operational logs (`tail`, `cat`, `archive`, `purge`). |
| 54 | `ai-memory audit` | `Audit` | Default | Inspect and verify flat hash-chained audit trail (`verify`, `tail`, `path`). |
| 55 | `ai-memory governance` | `Governance` | Default | Governance tooling (`migrate-to-permissions`, `install-defaults`). |
| 56 | `ai-memory verify-reflection-chain` | `VerifyReflectionChain` | Default | Externally verify `reflects_on` reflection provenance chains. |
| 57 | `ai-memory verify-signed-events-chain` | `VerifySignedEventsChain` | Default | Verify the SQL `signed_events` cross-row SHA-256 hash chain. |
| 58 | `ai-memory verify-audit-trail` | `VerifyAuditTrail` | Default | End-to-end verification of `signed_events` chain, witnesses, and role separation. |
| 59 | `ai-memory export-forensic-bundle` | `ExportForensicBundle` | Default | Export signed procurement-grade forensic evidence bundle tarball. |
| 60 | `ai-memory verify-forensic-bundle` | `VerifyForensicBundle` | Default | Re-hash and verify manifest signature of a forensic evidence bundle. |
| 61 | `ai-memory export-reflections` | `ExportReflections` | Default | Export reflection memories to Markdown or JSON files. |
| 62 | `ai-memory recover-previous-session` | `RecoverPreviousSession` | Default | Recover agent context from host per-turn transcript files. |
| 63 | `ai-memory watch` | `Watch` | Default | Run L3 substrate filesystem-watcher capture daemon. |
| 64 | `ai-memory wake-hub` | `WakeHub` | Default | Run content-free same-host Unix domain socket agent wake plane. |
| 65 | `ai-memory wake-listen` | `WakeListen` | Default | Long-lived wake-hub client for real-time agent wake notifications. |
| 66 | `ai-memory atomise` | `Atomise` | Default | Decompose a memory into atomic propositions via the Atomiser. |
| 67 | `ai-memory persona` | `Persona` | Default | Fetch or regenerate (`--regenerate`) an entity Persona artifact. |
| 68 | `ai-memory calibrate` | `Calibrate` | Default | Run confidence calibration (`calibrate confidence --from-shadow`). |
| 69 | `ai-memory skill` | `Skill` | Default | Manage Agent Skills (`register`, `list`, `get`, `resource`, `export`, `promote`, `compose`, `retire`). |
| 70 | `ai-memory share` | `Share` | Default | Share a memory into another agent's `_shared/` namespace. |
| 71 | `ai-memory kg-query` | `KgQuery` | Default | Outbound KG traversal from a source memory (`<= 5` hops). |
| 72 | `ai-memory find-paths` | `FindPaths` | Default | Enumerate KG paths between two memories. |
| 73 | `ai-memory lineage` | `Lineage` | Default | Walk a memory's derivation lineage DAG (ancestors/descendants). |
| 74 | `ai-memory recall-observations` | `RecallObservations` | Default | List rows from the recall-consumption ledger. |
| 75 | `ai-memory expand` | `Expand` | Default | LLM query expansion over a free-text query. |
| 76 | `ai-memory check-duplicate` | `CheckDuplicate` | Default | Pre-write cosine near-duplicate check against stored embeddings. |
| 77 | `ai-memory reembed` | `Reembed` | Default | Full-corpus vector-space migration re-embedding live memories. |
| 78 | `ai-memory undo-edit` | `UndoEdit` | Default | Non-destructively undo the immediately prior in-place memory edit. |
| 79 | `ai-memory reown` | `Reown` | Default | Rewrite `metadata.agent_id` ownership stamp on memories. |
| 80 | `ai-memory stop` | `Stop` | Default | Signed substrate record-stop actuator (`--freeze-reads`, `--fleet`, `--fleet-peers`, `--store-url`, `--resume`, `--status`). |
| 81 | `ai-memory replay` | `Replay` | Default | Reconstruct the conversation transcript chain that produced a memory. |
| 82 | `ai-memory reflect` | `Reflect` | Default | CLI parity for `memory_reflect`. |
| 83 | `ai-memory subscribe` | `Subscribe` | Default | CLI parity for `memory_subscribe`. |
| 84 | `ai-memory unsubscribe` | `Unsubscribe` | Default | CLI parity for `memory_unsubscribe`. |
| 85 | `ai-memory list-subscriptions` | `ListSubscriptions` | Default | CLI parity for `memory_list_subscriptions`. |
| 86 | `ai-memory subscription-replay` | `SubscriptionReplay` | Default | CLI parity for `memory_subscription_replay`. |
| 87 | `ai-memory subscription-dlq-list` | `SubscriptionDlqList` | Default | CLI parity for `memory_subscription_dlq_list`. |
| 88 | `ai-memory notify` | `Notify` | Default | CLI parity for `memory_notify`. |
| 89 | `ai-memory capture-turn` | `CaptureTurn` | Default | CLI twin of `memory_capture_turn` and sink for host capture hooks. |
| 90 | `ai-memory inbox` | `Inbox` | Default | CLI parity for `memory_inbox`. |
| 91 | `ai-memory ingest-multistep` | `IngestMultistep` | Default | CLI parity for `memory_ingest_multistep`. |
| 92 | `ai-memory kg-invalidate` | `KgInvalidate` | Default | CLI parity for `memory_kg_invalidate` (supports `--cascade` descendant contamination). |
| 93 | `ai-memory kg-timeline` | `KgTimeline` | Default | CLI parity for `memory_kg_timeline`. |
| 94 | `ai-memory entity-register` | `EntityRegister` | Default | CLI parity for `memory_entity_register`. |
| 95 | `ai-memory entity-get-by-alias` | `EntityGetByAlias` | Default | CLI parity for `memory_entity_get_by_alias`. |
| 96 | `ai-memory dependents-of-invalidated` | `DependentsOfInvalidated` | Default | CLI parity for `memory_dependents_of_invalidated`. |
| 97 | `ai-memory swarm-rewind` | `SwarmRewind` | Default | Atomic, resumable cascade rewind (`--store-url` PG parity, `--auto-freeze-routines`, 256-hop ceiling). |
| 98 | `ai-memory reflection-origin` | `ReflectionOrigin` | Default | CLI parity for `memory_reflection_origin`. |
| 99 | `ai-memory quota-status` | `QuotaStatus` | Default | CLI parity for `memory_quota_status`. |
| 100 | `ai-memory features` | `Features` | Default | Report Cargo feature flags compiled into this binary. |
| 101 | `ai-memory cost` | `Cost` | Default | Query live per-namespace or per-lineage token and advisory/attributed micro-USD cost (`--store-url` PG parity). |

---

## 6. Schema `v109` Complete Table Inventory & `v74 -> v109` Migration Ladder

Source: `src/storage/migrations.rs`, `migrations/`, `src/store/postgres/`.

### 6.1 Table Parity: SQLite (`56` Tables) vs PostgreSQL `19.0` (`51` Tables + AGE `1.7.0` + pgvector `1.0.0`)

- **Shared Tables on BOTH SQLite and PostgreSQL (`50`):**
  `a2a_task_memories`, `a2a_tasks`, `action_edges`, `action_transition_nonces`, `actions`, `agent_api_keys`, `agent_lineage`, `agent_pubkey_challenges`, `agent_pubkey_history`, `agent_quotas`, `agent_subkey_certs`, `archived_memories`, `archived_memory_links`, `attested_write_ledger`, `audit_log`, `checkpoints`, `confidence_shadow_observations`, `embed_skip`, `entity_aliases`, `federation_nonce_claims`, `federation_push_dlq`, `forget_tombstones`, `leases`, `lineage_integrity_watermark`, `memories`, `memory_links`, `memory_revisions`, `memory_transcript_links`, `memory_transcripts`, `model_attestations`, `namespace_meta`, `notify_dedup`, `offloaded_blobs`, `pending_actions`, `recall_observations`, `routine_runs`, `routines`, `row_attestations`, `schema_version`, `signals`, `signed_events`, `signed_events_dlq`, `subscription_dlq`, `subscription_events`, `subscriptions`, `sync_peer_contact`, `sync_pull_seq`, `sync_seq_counter`, `sync_state`, `token_cost_counters`.
- **SQLite-Only Tables (`6`):**
  `federation_nonce_cache`, `governance_rules`, `memories_fts`, `skill_resources`, `skills`, `transcript_line_dedup`. *(PostgreSQL replaces `memories_fts` with a native `tsv tsvector` column + GIN index on `memories` and uses `federation_nonce_claims` from `v108`.)*
- **PostgreSQL-Only Table & Certified Extensions (`1` table + `2` extensions):**
  `kg_projection_outbox` (projects link updates into Apache AGE) + **Apache AGE `1.7.0`** (Cypher property graph) + **pgvector `1.0.0`** (vector column & ANN search on `memories`).

### 6.2 `v74 -> v109` Migration Ladder (`v79 -> v109` v1.0.0 GA Delta)

> **Upgrade Note:** Take a verified `ai-memory backup` before upgrading across `v86` (one-time valid-time timestamp canonicalization) and `v97` (backfills `agent_pubkey_history` from existing agent registrations).

| Schema | Key Change |
|---|---|
| `v74` | Content-addressed BLAKE3 genesis `cid` column on `memories`. |
| `v75` | Memory-derivation lineage DAG columns (`source_cid`, `target_cid`) on `memory_links`. |
| `v76` | `agent_lineage` identity-lineage succession chain. |
| `v77` | `recall_observations.folded` flag for recall purity and deferred access folding. |
| `v78` | `model_attestations` table for model-family provenance. |
| `v79` | v1.0.0 crypto-core stage 2 (claim-bitemporal `valid_from`/`valid_until`, epistemic kind, crypto primitives). |
| `v80` | `agent_lineage` custody revocation support. |
| `v81` | M-of-N threshold guardian key recovery quorum schema. |
| `v82` | Operator-authorized skill `retire`/`unretire` lifecycle (SQLite). |
| `v83` | `agent_api_keys` per-agent API-key principal binding. |
| `v84` | Embedding vector-space provenance tracking per row. |
| `v85` | Lossless `valid_from`/`valid_until` archive-restore round-trip on `archived_memories`. |
| `v86` | One-time canonicalization of stored valid-time timestamps. |
| `v87` | Preserves `memory_kind` and provenance metadata across archive-restore. |
| `v88` | PostgreSQL composite list indexes (SQLite no-op). |
| `v89` | PostgreSQL `tsv` full-text index includes `tags` (SQLite no-op). |
| `v90` | `archived_memories.cid` archive CID parity. |
| `v91` | `archived_memory_links` source/target CID parity. |
| `v92` | Upper CHECK ceiling bound on `schema_version`. |
| `v93` | `token_cost_counters` per-lineage and per-namespace token/cost tracking. |
| `v94` | `lifecycle_state` index for cascade/quarantine queries. |
| `v95` | `attested_write_ledger` replay-protection ledger. |
| `v96` | `embed_skip` durable embedding skip list. |
| `v97` | `agent_pubkey_history` append-only agent public-key history. |
| `v98` | Lossless canonical inbox namespace aliases (never rewrites signed rows). |
| `v99` | `sync_peer_contact` durable per-peer contact freshness. |
| `v100` | `(title, namespace)` uniqueness scoped to LIVE rows only. |
| `v101` | `a2a_tasks` and `a2a_task_memories` for Google A2A 1.0 JSON-RPC binding. |
| `v102` | SQLite FTS projection guard for `agent_pubkey_history` (PostgreSQL no-op). |
| `v103` | Clamps replicated row `version` counters pinned above ceiling (both backends). |
| `v104` | `row_attestations` signed per-row attestation side table. |
| `v105` | `action_transition_nonces` durable operation identity for transitions. |
| `v106` | `notify_dedup` sender idempotency key table for `memory_notify`. |
| `v107` | `sync_seq_counter` / `sync_pull_seq` serving-assigned change sequences. |
| `v108` | `federation_nonce_claims` durable `(signing_key_fp, nonce)` claim table. |
| `v109` | At-rest daemon signature columns on `pending_actions` (`decided_by`, `decided_at`, `status`, approval metadata). |

---

## 7. Core Data Models: `Memory` (30 Fields), Enums, `WriteClock` & At-Rest Envelopes

### 7.1 `Memory` Struct — All 30 Fields (`src/models/memory.rs`, `Memory::FIELD_COUNT = 30`)

| # | Field Name | Rust Type | Notes |
|---:|---|---|---|
| 1 | `id` | `String` | Unique memory UUID. |
| 2 | `tier` | `Tier` | `Short` (`"short"`), `Mid` (`"mid"`), or `Long` (`"long"`). |
| 3 | `namespace` | `String` | Hierarchical namespace (validated, no `..`). |
| 4 | `title` | `String` | Short title (`(title, namespace)` unique slot applies to live rows only since `v100`). |
| 5 | `content` | `String` | Body text, or sealed ciphertext envelope when at-rest encryption is active. |
| 6 | `tags` | `Vec<String>` | Indexed tags (included in PostgreSQL `tsv` since `v89`). |
| 7 | `priority` | `i32` | Ranking and retention priority. |
| 8 | `confidence` | `f64` | Epistemic confidence score in `[0.0, 1.0]`. `ConfidenceTier`: `Confirmed` (`>= 0.95`), `Likely` (`>= 0.70`), `Ambiguous` (`< 0.70`); `'default'` and uncorroborated bare `Claim` rows cap effective recall weight at neutral `0.5` (never `Confirmed`). |
| 9 | `source` | `String` | Origin identifier. |
| 10 | `access_count` | `i64` | Asynchronously folded distinct-reader recall access count (`fold_recall_accesses`: 1 agent recalling N times contributes at most `+1`; anonymous reads contribute `0`). |
| 11 | `created_at` | `String` | Canonical UTC RFC3339 timestamp (`WriteClock`). |
| 12 | `updated_at` | `String` | Canonical UTC RFC3339 timestamp (`WriteClock`). |
| 13 | `last_accessed_at` | `Option<String>` | Last folded recall access timestamp. |
| 14 | `expires_at` | `Option<String>` | Optional TTL expiry timestamp. |
| 15 | `metadata` | `serde_json::Value` | JSON object (`attest_level`, `propagated_trust`, `agent_id`, etc.). |
| 16 | `reflection_depth` | `i32` | Recursion depth for reflections (`0` for base memories). |
| 17 | `memory_kind` | `MemoryKind` | 16 epistemic kinds: `Observation`, `Reflection`, `Persona`, `Concept`, `Entity`, `Claim`, `Relation`, `Event`, `Conversation`, `Decision`, `Goal`, `Plan`, `Step`, `Told`, `Instruction`, `Intervention`. |
| 18 | `entity_id` | `Option<String>` | Bound KG/Persona entity identifier. |
| 19 | `persona_version` | `Option<i32>` | Persona artifact revision number. |
| 20 | `citations` | `Vec<Citation>` | Structured provenance citations. |
| 21 | `source_uri` | `Option<String>` | Canonical provenance URI. |
| 22 | `source_span` | `Option<SourceSpan>` | Byte/line span within `source_uri`. |
| 23 | `confidence_source` | `ConfidenceSource` | `CallerProvided`, `AutoDerived`, or `Calibrated`. |
| 24 | `confidence_signals` | `Option<ConfidenceSignals>` | Calibration signal vector. |
| 25 | `confidence_decayed_at` | `Option<String>` | Timestamp of last confidence-decay sweep. |
| 26 | `version` | `i64` | Optimistic-concurrency and replication version counter (clamped in `v103`). |
| 27 | `lifecycle_state` | `LifecycleState` | 8-state lifecycle machine (indexed since `v94`). |
| 28 | `cid` | `Option<String>` | Content-addressed BLAKE3 genesis CID (`v74`; archive parity `v90`). |
| 29 | `valid_from` | `Option<String>` | Claim-bitemporal validity start (`v79`; archive parity `v85`; canonicalized `v86`). |
| 30 | `valid_until` | `Option<String>` | Claim-bitemporal validity end (`v79`; archive parity `v85`; canonicalized `v86`). |

### 7.2 Core Enums, `WriteClock` & At-Rest Envelope Versions

- **`MemoryLinkRelation` (`9` variants, `src/models/link.rs`):**
  `RelatedTo` (`related_to`), `Supersedes` (`supersedes`, triggers `Contaminated` auto-stamp per `AI_MEMORY_AUTO_CONTAMINATE_LINKS` — default `reflections`, or `supersedes`/`all`/`off`), `Contradicts` (`contradicts`), `DerivedFrom` (`derived_from`, **LINEAGE**), `ReflectsOn` (`reflects_on`, **LINEAGE**), `DerivesFrom` (`derives_from`, **LINEAGE**), `DecomposesInto` (`decomposes_into`), `DependsOn` (`depends_on`), `Advances` (`advances`).
- **`MemoryScope` (`5` visibility scopes, `src/models/namespace.rs`):**
  `Private`, `Team`, `Unit`, `Org`, `Collective`.
- **`LifecycleState` (`8` states, `src/models/memory.rs`):**
  `Open`, `Active`, `Blocked`, `Done`, `Abandoned`, `Tombstoned`, `Quarantined`, `Contaminated`.
- **`WriteClock` (`src/models/write_clock.rs`):**
  Enforces strict UTC RFC3339 parsing, leap-second folding (`nanos >= 1e9`), microsecond truncation, and year range `0001..=9999` so SQLite and PostgreSQL timestamps serialize identically.
- **At-Rest Envelope Versions (`src/encryption/mod.rs`, `src/encryption/scope.rs`):**
  - `0x01`: Legacy MVP raw X25519 (historical read compatibility)
  - `0x02`: Per-agent HKDF-SHA256 + XChaCha20-Poly1305 with AAD
  - `0x03`: Per-record DEK envelope — **crypto-erasable**
  - `0x04`: Erased tombstone marker (DEK destroyed)
  - `0x05`: E2E scope-shared envelope — **crypto-erasable**
  - `0x06`: Post-quantum Envelope v3 (`ML-KEM-1024 -> HKDF-SHA-384 -> AES-256-GCM`, `#10521` Phase 2) — **crypto-erasable**
  - `0x03`, `0x05`, and `0x06` are the crypto-erasable envelope versions (`CRYPTO_ERASABLE_ENVELOPE_VERSIONS = [0x03, 0x05, 0x06]`).

---

## 8. All 22 `HookEvent` Variants (Wiring & Enforcement Status)

Source: `src/hooks/events.rs`, `src/hooks/enforce.rs`. `PreRecall`, `PreSearch`, and `PreArchive` were removed in v1.0.0 so no inert pre-read hook can imply false security.

| # | Rust Variant | Wire Name | Production Wiring Status | Eligible Required (`[hooks].required_events`)? |
|---:|---|---|---|---|
| 1 | `PreStore` | `pre_store` | **Wired** (MCP store + HTTP create/bulk) | **Yes** (1/9) |
| 2 | `PostStore` | `post_store` | Unwired (0 fire sites) | No |
| 3 | `PostRecall` | `post_recall` | Unwired (0 fire sites) | No |
| 4 | `PostSearch` | `post_search` | Unwired (0 fire sites) | No |
| 5 | `PreDelete` | `pre_delete` | **Wired** (MCP/HTTP delete) | **Yes** (2/9) |
| 6 | `PostDelete` | `post_delete` | Unwired (0 fire sites) | No |
| 7 | `PrePromote` | `pre_promote` | **Wired** (MCP/HTTP promote) | **Yes** (3/9) |
| 8 | `PostPromote` | `post_promote` | Unwired (0 fire sites) | No |
| 9 | `PreLink` | `pre_link` | **Wired** (MCP/HTTP link) | **Yes** (4/9) |
| 10 | `PostLink` | `post_link` | Unwired (0 fire sites) | No |
| 11 | `PreConsolidate` | `pre_consolidate` | **Wired** (MCP/HTTP consolidate) | **Yes** (5/9) |
| 12 | `PostConsolidate` | `post_consolidate` | Unwired (0 fire sites) | No |
| 13 | `PreGovernanceDecision` | `pre_governance_decision` | **Wired** (governance action / rule check) | **Yes** (6/9) |
| 14 | `PostGovernanceDecision` | `post_governance_decision` | Unwired (0 fire sites) | No |
| 15 | `OnIndexEviction` | `on_index_eviction` | Unwired (0 fire sites) | No |
| 16 | `PreRecallExpand` | `pre_recall_expand` | **Wired** (`mcp::handle_recall`, 50 ms budget) | No |
| 17 | `PreReflect` | `pre_reflect` | **Wired** (`storage::reflect`) | **Yes** (7/9) |
| 18 | `PostReflect` | `post_reflect` | Unwired (0 fire sites) | No |
| 19 | `PreCompaction` | `pre_compaction` | **Wired** (`curator/compaction`) | **Yes** (8/9) |
| 20 | `OnCompactionRollback` | `on_compaction_rollback` | Unwired (0 fire sites) | No |
| 21 | `PreSignalSend` | `pre_signal_send` | **Wired** (`memory_signal_send`) | **Yes** (9/9) |
| 22 | `PostSignalAck` | `post_signal_ack` | Unwired (notify-class) | No |

---

## 9. Security, Governance, A2A, Wake Plane & Portability Primitives

- **Three-Key Governance (`Recorder`, `Judge`, `Stopper`) & Out-of-DB `TrustAnchor`:** Separates signing authority across distinct Ed25519 custody keys (`governance-recorder`, `governance-judge`, `governance-stopper`), verifies in-row seals against out-of-DB public keys (including retired keys within signed validity bounds), and protects `signed_events` with a cross-row SHA-256 chain + witness watermark (`WATERMARK_INTERVAL = 64`), `row_attestations` (`v104`), and signed `pending_actions` decisions (`v109`).
- **Macaroon Capability Tokens (`[capabilities]`):** Stateless HMAC-SHA256 first-party-caveat delegation tokens (`ai-memory capability`) operating strictly as an additive grant layer inside closed issuer ceilings.
- **Lineage DAG & `TrustTier` Min-Propagation:** Walks `derived_from`, `reflects_on`, and `derives_from` edges while enforcing the `Unattested < Claimed < Attested` min-propagation lattice so derived memories never exceed the minimum trust tier of their sources.
- **Recall Purity & Search Stack:** Recall never writes synchronously to `memories`; observations append to `recall_observations` and fold asynchronously via `access_fold`. Search pairs FTS5 (SQLite) / `tsv` GIN (PostgreSQL) with local Candle MiniLM-L6-v2 (`384`-dim) or Ollama/API embeddings, pure-Rust HNSW on SQLite, and **pgvector `1.0.0`** on PostgreSQL.
- **Google A2A 1.0 & Content-Free Wake Plane:** `POST /api/v1/a2a` + `GET /.well-known/agent-card.json` backed by durable `a2a_tasks` on both SQLite and PostgreSQL; same-host content-free UDS wake plane (`ai-memory wake-hub` + `ai-memory wake-listen`, max 256-byte `WakeMeta` hint, zero message bodies) plus SSE `GET /api/v1/inbox/stream`.
- **Portability v1 (L1 / L2 / L3):** Export fidelity is computed via in-export re-verification (never hardcoded): **L1** data round-trip, **L2** byte-preserved signature verification without re-signing, and **L3** adding `governance_rules` + public trust anchors (private keys are never exported).
- **Hardened Posture & Enterprise Federation Controls:** For all **32** `asi-hard` pinned knobs and all **25** `ai-memory doctor --posture enterprise-federation` checks, see the [Enterprise Federation Deployment Guide](guides/enterprise-federation-pg19.md).

---

## 10. Swarm Defense & Anti-Poisoning Surface

All multi-agent anti-poisoning defenses ship on **both SQLite and PostgreSQL 19.0** in v1.0.0 GA (measured at 500–1,000 synthetic agents in [swarm-bench-500-v1.0.0.md](bench/swarm-bench-500-v1.0.0.md)):

- **Automated Circuit Breakers (`[swarm_guard]`, `src/swarm_guard/mod.rs`):** Four deterministic, LLM-free sliding-window sensors (write velocity, token burn, recall-fanout/distinct-reader monoculture convergence, and contradiction storms) transition `Closed -> Tripped (HTTP 429 SWARM_GUARD_TRIPPED) -> HalfOpen -> Closed`, emit signed `swarm.circuit_breaker.tripped` events, optionally engage local `record-stop` (`auto_record_stop`), and export Prometheus metrics `ai_memory_swarm_guard_trips_total` and `ai_memory_swarm_guard_state`.
- **Signed Cross-Node Rewind & Fleet Record-Stop (`src/federation/rewind_intent.rs`, `src/handlers/record_stop_http.rs`, `src/cli/stop.rs`):** Ed25519-signed `SignedRewindIntent` and `SignedFleetRecordStop` envelopes verified against enrolled trusted peer/operator keys; `GET`/`POST /api/v1/admin/record-stop` and `ai-memory stop --freeze-reads --fleet --store-url` optionally fail closed caller reads (`HTTP 503 RECORD_STOPPED`) while admin inspection and lift routes stay accessible.
- **Honest Confidence, Corroboration Gate & Write Caps (`[corroboration]`, `src/corroboration/`, `src/models/memory.rs`):** Default-source rows and uncorroborated bare `Claim` rows cap at neutral `0.5` (never `Confirmed`); autonomous curator priority up-arming is removed; `POST /api/v1/memories/{id}/corroborate` and `memory_corroborate` advance `Asserted -> Corroborated -> Established` (`>= 2` distinct model families or operator endorsement, discounting same-model echoes by `same_model_family_discount = 0.5`); opt-in `cap_non_operator_writes` clamps non-operator confidence (`<= 0.75`), priority (`<= 7`), and downgrades direct `long` writes to `mid`.
- **Federation & Import Quarantine Hardening (`src/federation/inbound_taint.rs`, `src/federation/peer_reputation.rs`, `src/portability/import.rs`):** Full quarantine parity across `/sync/push` and pull catch-up (`/sync/since`); pre-apply ancestor taint check + post-link taint propagation across both arrival orders; per-peer sliding-window reputation quarantine (`AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD = 10`, window `3600s` -> `peer_reputation_degraded`); `#4445` non-object pending guard; `AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE`, `AI_MEMORY_FED_SKIP_PRIVATE_PUSH`, constant-time content-hash binding on quarantine release; `ai-memory import --quarantine-unverified` (and HTTP `quarantine_unverified: true`); and `LifecycleState::can_federation_transition_to` validation.
- **Per-DISTINCT-Reader Recall Weighting & TTL Caps (`src/storage/fold_accesses.rs`, `src/store/postgres/fold_accesses.rs`):** `fold_recall_accesses` counts only new distinct attributed readers (`1` agent recalling `50x` adds at most `+1`; anonymous reads add `0`), enforces single-agent TTL floor caps, and respects active `record-stop`.
- **Calibrated `[decision]` Slot & PG Contradiction Conservation (`src/decision/mod.rs`, `src/store/postgres/contradiction_10646.rs`):** Offline `"heuristic"` default plus `"ollama"` / `"http"` judges with fail-closed `"abstain"` below `abstain_threshold = 0.65`, atomic PG `conserve_contradiction_pg` activating `0.5x` soft-loser down-weighting in `recall_hybrid`, and opt-in `conserve: bool` on `POST /api/v1/memories/detect-contradiction` and `memory_detect_contradiction`.
- **256-Hop Deep Lineage, `kg_invalidate --cascade`, Subtree Decontamination & Cost Telemetry:** Lineage and rewind traverse up to `256` hops (`10,000`-node cap) with explicit `truncated` / `max_depth_reached` reporting and opt-in `include_recall_consumers: bool` (`3600s` window); `kg_invalidate --cascade` and `AI_MEMORY_AUTO_CONTAMINATE_LINKS` govern contamination stamping; `ai-memory swarm-rewind --store-url` brings PG CLI parity + `--auto-freeze-routines`; `ai-memory quarantine release <id> --subtree --operator-key <path>` / `POST /api/v1/admin/quarantine/{id}/release-subtree` atomically decontaminates subtrees with `OperatorDecontaminateKey`; and `ai-memory cost` / `GET /api/v1/cost` / `memory_cost` / `metadata.cost_attribution` + 6 Prometheus gauges (`ai_memory_cost_tokens_total`, `ai_memory_cost_rows_total`, `ai_memory_cost_namespaces_total`, `ai_memory_cost_advisory_micro_usd_total`, `ai_memory_cost_estimated_usd_micros_total`, `ai_memory_cost_refreshed_at_seconds`) expose live spend telemetry.

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).
