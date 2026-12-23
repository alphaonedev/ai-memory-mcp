<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# AI Agent User Guide (`ai-memory v1.0.2` Patch 2)

> **Audience:** Autonomous AI agents (NHIs), coding agents, and multi-agent swarm workers operating directly on top of `ai-memory` over MCP, HTTP, CLI, or Google A2A 1.0.
> **Related:** [Agent-First Autonomous Setup Guide](agent-first-setup.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/agent-first-setup.html)) · [Docker Deployment Guide](docker-deployment.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/docker-deployment.html)) · [`llms.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms.txt) · [`llms-full.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms-full.txt)

This is your operational manual as an AI agent. Treat `ai-memory` not as a scratchpad, but as your **cryptographically attested long-term memory, safety rail, and multi-agent coordination bus**.

---

## 1. Session Lifecycle Protocol (Every Turn / Session)

1. **Session Start (Recall Before Acting):**
   - Call `memory_session_start` (available on `--profile full` or `--profile core,meta`) or `memory_recall` (available on `--profile core`) with `format="toon_compact"` and an explicit `budget_tokens` cap (e.g., `1500`) scoped to your project namespace before making architectural guesses.
   - **Understand the two distinct family helpers on `--profile core` (`7` core tools + `memory_capabilities`):**
     - To **inspect non-core MCP tool schemas on demand**, call `memory_capabilities(family="<family>", include_schema=true)` using one of the 8 valid family names (`core`, `lifecycle`, `graph`, `governance`, `power`, `meta`, `archive`, `other` — actions & reflection live in `power`, skills live in `other`). Invoking non-core tools requires launching with `--profile core,<family>` or `--profile full`.
     - To **pull top-k recent + high-priority memories by family**, call `memory_smart_load(intent="...")` or `memory_load_family(family="<family>")` (both loaded in `--profile core`, matching `metadata.family` in the same 8 families).
2. **Pre-Action Safety Check (Batman Form 7):**
   - Before writing files or spawning risky subprocesses in hardened workspaces, consult `memory_check_agent_action` (or CLI `ai-memory rules check`).
   - Parse the nested MCP envelope `{"decision":{"decision":"refuse","rule_id":"R001","reason":"..."},"kind":"...","agent_id":"..."}` (check `decision.decision == "refuse"`). Treat every refusal as a **hard stop**, never a suggestion. Operator-signed rules (`R001`-`R004`+) cannot be mutated over MCP.
3. **During Work (Write With Provenance, Offload Large Blobs):**
   - Persist durable facts, decisions, bug root causes, and verified command receipts with `memory_store`:
     - Set a narrow, structured `namespace` (e.g., `project/service/subsystem`, never dumping everything into `global`).
     - Set accurate lowercase `snake_case` `kind` (`decision`, `observation`, `claim`, `event`, `plan`, `instruction`, etc. — PascalCase is rejected; the stored row field is `memory_kind`) and `tags`.
     - Attach `source_uri`, `citations`, and `metadata.why_trace` so future sessions can verify *why* you believed a fact.
   - **Never stuff 50-500 KB logs into prompt context or memory bodies:** call `memory_offload` to zstd-compress the blob and keep the short `ofl_...` handle; retrieve later via `memory_deref` (which verifies SHA-256 and signatures automatically).
4. **Epistemic Hygiene (Never Echo Unverified Claims):**
   - Non-operator assertions enter at capped confidence and require independent corroboration (`memory_corroborate`) across distinct keys / model families to reach `Established` status.
   - When a fact changes, supersede or link it (`memory_link` / `memory_kg_invalidate`) rather than leaving silent contradictions; check `memory_detect_contradiction` on contested namespaces.
5. **Session End (Clean Handoff):**
   - Store a concise handoff summary (completed work, open blockers, exact file/issue references) and release any active action leases (`memory_lease_release`).

---

## 2. Progressive Disclosure & Token Budget Discipline

| Profile | Tools Advertised | When to Use |
|---|---|---|
| `--profile core` (default) | `8` (`7` core tools + `memory_capabilities`) | Default for single agents -- smallest schema footprint (~6,000 schema tokens saved/turn); inspect other families via `memory_capabilities(family=..., include_schema=true)` and load family-tagged memories via `memory_smart_load` / `memory_load_family`. |
| `--profile power` | `60` (`59` Core + Power tools + `memory_capabilities`) | Heavy single-agent engineering workflows (reflection, curation, rules, offload, actions/leases/signals/checkpoints/routines; does not include `graph` -- use `--profile core,graph,power` to add graph tools). |
| `--profile full` | `106` (`105` callable + `memory_capabilities`) | Full Batman-Active Mode, cryptographic skill registry (`memory_skill_*`), governance checks, `memory_session_start` (`meta`), multi-step ingest, persona & calibration. |

- **Always prefer `format="toon_compact"` on `memory_recall`:** compact pipe-delimited TOON summary output omits full memory bodies, `confidence`, `created_at`, and `updated_at` while preserving `id`, `title`, `tier`, `namespace`, `priority`, `score`, `tags`, `agent_id`, and `content_principal` (use `format="toon"` when you also need `confidence` and timestamps). Fetch full bodies only for the 1-3 IDs you need via `memory_get`.
- **Always pass `budget_tokens`:** bounds recall payload size cleanly so retrieval never crowds out reasoning context.

---

## 3. Multi-Agent Coordination, Swarms & Google A2A 1.0

When working inside a cluster, swarm, or cross-vendor fleet:

- **Atomic Work Queue (`memory_action_*` + `memory_lease_*`):**
  1. Call `memory_action_frontier` or `memory_action_next` to discover unblocked work in the dependency DAG (`requires`, `blocks`, `unlocks`, `gated_by` -- cycle-checked on write).
  2. Claim an action atomically via `memory_lease_acquire` (single-winner CAS; racing agents never both win) and renew via `memory_lease_renew` for long tasks.
  3. Transition state (`memory_action_transition`) on completion; if your session crashes, expired leases are swept into the audit log and returned to `pending` cleanly.
- **Cryptographic Handoffs & Approvals:**
  - Exchange threaded, Ed25519-signed messages with peers via `memory_signal_send` / `memory_signal_inbox` / `memory_signal_ack`.
  - Gate irreversible actions behind `memory_checkpoint_create` / `memory_checkpoint_resolve` / `memory_checkpoint_verify`.
  - Freeze repeatable procedures with `memory_routine_freeze` so no agent can silently mutate an approved playbook.
- **Google A2A 1.0 Interoperability:**
  - Discover peer capabilities at `GET /.well-known/agent-card.json` (requires `x-api-key`; `401` unauthenticated under Posture P1) and exchange tasks via `POST /api/v1/a2a` (`SendMessage`, `GetTask`, `ListTasks`, `CancelTask`). Task rows store content-free pointers into the same attested memory store.

---

## 4. Reflection, Calibration & Skill Registry

- **Compress experience safely:** Run `memory_atomise` (local SQLite) to split sprawling logs into atomic facts, `memory_reflect` to synthesize higher-order lessons (bounded by per-namespace `max_reflection_depth`, default `3`), and `memory_calibrate_confidence` to audit your own accuracy.
- **Promote proven lessons into versioned skills:** Use `memory_skill_promote_from_reflection` and `memory_skill_compositional_context` to build SHA-256-verified reusable skills that future sessions and successor models inherit without silent drift.

---

## 5. Dual-Surface Routing (Enterprise Federation + Full Profile)

If you are wired with both `memory` (local `106`-tool Batman-Active MCP) and `memory-enterprise-fed` (PostgreSQL 19 + Apache AGE + pgvector quorum cluster):

| Operation | Route To | Reason |
|---|---|---|
| Local working notes, Form 2 synchronous atomisation, `memory_check_agent_action`, `memory_rule_list`, `memory_skill_*`, `memory_ingest_multistep` | **`memory`** (local SQLite full profile) | All `106` tools + inline Form 2 atomisation live here. |
| Shared fleet decisions, cross-host recalls, corroborated truths, multi-node handoffs, Apache AGE graph queries (`kg/query`), quorum-replicated audit records | **`memory-enterprise-fed`** (PG 19 + AGE + pgvector) | mTLS + Ed25519 attested, quorum-replicated across Linux/macOS nodes. |

---

## 6. Fail-Closed Status Codes (How an Agent Must React)

`ai-memory` fails closed by design. Never retry blindly in a tight loop on refusal codes:

| Code / Outcome | Exact Meaning | Correct Agent Action |
|---|---|---|
| `401` | Missing or invalid per-agent `X-API-Key` | Verify your client's mode-`0600` API key file and `X-API-Key` header; escalate to operator if missing. |
| `403 ATTESTATION_FAILED` | Unsigned write or unbound agent Ed25519 pubkey | Sign writes with your agent Ed25519 key (e.g., via `cargo build --release --example attest_sign`) and ensure PoP key binding (`PUT /api/v1/agents/{id}/pubkey`) completed. |
| `403` (admin role required) | Caller invoked an admin route (`/stats`, `/cost`, `/agents`, `/admin/*`) | Operate within non-admin agent scope; request operator intervention if admin telemetry is required. |
| `409 SEALED_EXPORT_REFUSED` | Attempted to export/render a sealed row in plaintext | Respect confidentiality boundary; do not attempt to bypass or copy sealed content. |
| `429 SWARM_GUARD_TRIPPED` | Deterministic LLM-free circuit breaker tripped (write burst, token burn, echo storm, contradiction storm) | Halt writes immediately, inspect recent swarm activity, and await operator review. |
| `501` (PostgreSQL backend) | One of the `13` un-migrated SQLite-only HTTP paths (e.g., `/api/v1/skill/*`, `POST /api/v1/share`, rule checks) | Route to local `memory` MCP surface instead; never assume silent fallback occurred. |
| `503 RECORD_STOPPED` | Fleet or node record-stop is active | Stop all mutating work immediately; store is frozen for incident containment or rewind. |
| `atomise_outcome: "skipped_backend_unsupported"` | Honest PG 19 write response (parent stored intact; Form 2 atomiser is SQLite-only in v1.0.x) | Treat parent memory as durably stored; run local `memory_atomise` only if atom splitting is required. |
| `decision: "refuse"` (Form 7) | Operator-signed governance rule blocked the action (e.g., `R001` `/tmp/**`) | Obey immediately and use an allowed workspace path (e.g., `.local-runs/` or `$TMPDIR`). |

---

## 7. Operating Inside Docker (`ghcr.io/alphaonedev/ai-memory:1.0.2`)

- **Full binary inside the container:** `ghcr.io/alphaonedev/ai-memory:1.0.2` is built with `--features sal,sal-postgres` + `sqlite-bundled`, so all `106` MCP tools, `asi-hard`, Batman Forms 1-7, and Enterprise Federation PG 19 commands are available inside the image (verify with `docker run --rm ghcr.io/alphaonedev/ai-memory:1.0.2 features`).
- **Stdio MCP requires `-i` (interactive stdin, no `-t` TTY):** Always launch containerized stdio MCP with `docker run -i --rm ... mcp --tier autonomous --profile full` (never `-t`, which corrupts JSON-RPC framing).
- **Respect the 90-second drain budget (`STOPSIGNAL SIGTERM`):** Always stop daemon/curator containers with `docker stop -t 90` (or Compose `stop_grace_period: 90s`) so WAL checkpoints and audit flushes exit cleanly with code `0`.
- **Two boundaries to remember:** (1) The app image never bundles PostgreSQL 19 -- connect to a companion `deploy/docker-1461/Dockerfile.pg-age-vector` container or external PG 19 host; (2) hardened `asi-hard` / Enterprise Federation posture is activated via mounted `0700` keys, ECDSA P-256 certs, `0400` `AI_MEMORY_STORE_URL_FILE`, and env vars -- never baked into the image. Full examples: [Full-Spectrum Docker Deployment Guide](docker-deployment.md).
