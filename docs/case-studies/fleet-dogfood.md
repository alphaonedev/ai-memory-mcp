---
layout: doc
---
# Multi-Agent Production Case Study: Fleet Dogfood & 3-Continent Cloud Verification (`#7253`)

> **Claims discipline:** Every metric below is sourced strictly from verified public repository evidence, benchmark archives, and closed certification campaigns (`#10681`, `#10684`, `#10687`, `#10698`, `#10819`, `#10830`, `#10836`). Operational dogfood telemetry is explicitly separated from controlled benchmark runs. No credentials, private hostnames, or non-public filesystem paths appear in this document.

---

## 1. Deployment Topology & Agent Roster

`ai-memory` is operated continuously as the shared persistent memory and coordination substrate for AlphaOne's own multi-agent engineering fleet and multi-bot dogfood environments across two verified topologies:

1. **Heterogeneous Multi-Node Engineering Fleet (`Track 2` Enterprise Federation):**
   - **Data tier:** PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 1.0.0 (`sslmode=verify-full`, ECDSA P-256 `SCRAM-SHA-256-PLUS`), paired with local singleton SQLite MCP stores for low-latency developer workstations.
   - **Hardware diversity:** Cross-OS heterogeneous nodes running Linux `x86_64` and macOS `arm64`, executing conductor, coder, adversarial code-reviewer, adversarial security-reviewer, and deputy lanes in parallel.
   - **Protocol surfaces:** Local stdio MCP (`107` advertised entries at `--profile full`, `8` at `--profile core`), HTTPS/mTLS REST (`124` routes / `109` unique paths), CLI (`105` `sal` / `103` default subcommands), and `v1.1.0` Native A2A 1.0 SSE push (`GET /api/v1/a2a/stream`) with detached JCS+JWS signed AgentCards (`GET /.well-known/agent-card.json`).

2. **Multi-Bot Shared-Host Dogfood Cluster (`7`-Bot X Grok Bot Deployment, `#10836`):**
   - Seven specialized autonomous bots operating against a shared `ai-memory` substrate with OpenRouter `[llm]` + `[embeddings]` (`0400` `api_key_file`), Batman-Active Forms 1–7 operator-signed rules (`R001`–`R004`), and per-bot Ed25519 signing keys.

3. **3-Continent DigitalOcean Cloud V&V Mesh (`#10687`, `deploy/do-v100/`):**
   - **15 cloud droplets** across **3 continents** (`9` active federation peers spanning North America, Europe, and Asia-Pacific) simulating a **1,000-NHI** federated hive under sustained load and live zero-touch CA rotation.

---

## 2. Measured Operational & Verification Numbers

### 2.1 Continuous Multi-Epoch Dogfood Telemetry (Operational Evidence — Not a Controlled Benchmark)
- **Long-running session continuity (`#10819`, `2026-11-26` to `2026-12-22`):** Verified **31 autonomous agent sessions lasting `>= 24 hours`** backed by durable external `ai-memory` state and clean context-epoch resets rather than unbounded single-transcript compaction.
- **Persistent knowledge substrate:** Thousands of attested long-term decisions, architectural constraints, incident root causes, and causal `memory_links` (`9` typed `MemoryLinkRelation` variants) queried across agent handoffs using default `toon_compact` responses (mechanically held `< 65%` of JSON bytes on the pinned 5-memory fixture in `crates/ai-memory-core/src/toon/tests.rs`).

### 2.2 Phase 1, Phase 2 & Phase 3 Verification Campaigns (Controlled Reproducible Runs)
| Campaign / Suite | Scope & Configuration | Measured Result | Public Provenance |
|---|---|---|---|
| **Phase 1 Stage 1 (`#10681`)** | Singleton SQLite MCP (`x86_64` + `arm64`) | `106/106` v1.0.0 MCP tools + `18/18` SQLite features **PASS** | `docs/testing/index.html` |
| **Phase 1 Stages 2–3 (`#10684`)** | Heterogeneous Linux `x86_64` &harr; macOS `arm64` PG 19.0 Federation | `25/25` `doctor --posture enterprise-federation` **PASS**; `69/69` PG cluster/security/DR + `12/12` Batman Forms 1–7 **PASS**; `5/5` GA Trust Standards **PASS** | `docs/evidence.html`, `docs/testing/index.html` |
| **Phase 2 & 3 Cloud V&V (`#10687`)** | 15 droplets / 9 peers across 3 continents, 1,000 NHIs, 7,855 Atlas corpus | `68/68` checks **PASS**; `13,377 / 13,377` ops (`0.00%` error rate) during soak; `9/9` zero-touch CA rotation **PASS** | `deploy/do-v100/`, `docs/testing/index.html` |
| **§7 Enterprise Federation Cert (`#10698`)** | Post-Boid live PG 19.0 + AGE 1.7.0 + pgvector 1.0.0 (`cert-246fec10e`) | `196/196` acceptance + `65/65` `sal-postgres` + `15/15` removal proofs **PROVEN**; `MANIFEST.sha256` `12/12` verified | `docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md` |
| **Bare-Metal Latency (`v1.0.1` / `v1.0.2`)** | 44 quiet-metal Linux `x86_64` & macOS `arm64` legs | SQLite 1K/10K recall P95 **`5.46 ms` / `19.89 ms`** Linux (`2.56 ms` / `9.83 ms` macOS); PG 19.0 10K recall P95 **`17.27 ms`** Linux / **`3.84 ms`** macOS at `100% R@5`; PG 19.0 1K/10K store P95 **`7.06 ms` / `10.34 ms`** Linux | `docs/benchmarks/v1.0.0-ga-benchmark-suite.md` |
| **Retrieval Quality Benchmarks** | Binary-faithful shipped `ai-memory` binary | **LongMemEval-S:** **`96.4%` R@5 (`482/500`)** keyword tier (`$0` LLM); **DolphinBench:** **`77.33%` (`464/600`)** validated (`78.00%` raw, `$0` memory-layer spend) | `benchmarks/longmemeval/results.md`, `docs/benchmarks.html` |

---

## 3. Federation Quorum & Security Posture Settings

Production multi-agent deployments enforce fail-closed controls via `AI_MEMORY_SECURITY_PROFILE=asi-hard` (**41 pinned `KnobSpec` entries** in `v1.1.0`) and `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1`:

- **Quorum replication (`ADR-0001`):** Majority write quorum `W = floor(N/2) + 1` (guarantees `2W > N` for both even and odd peer counts) with Ed25519 + `v1.1.0` `ML-DSA-87` federation signatures, persistent `federation_nonce_claims` replay defense, and mTLS peer allowlists.
- **Anti-echo / Sybil quorum (`M-13`, `#10765`/`#10806`):** Hard-enforced under `asi-hard` and multi-node federation — closed `VerifierKind` (`0x01..=0x04`), unconditional global `verifier_pubkey` deduplication across verifier kinds, unconditional same-`canonical_model_family` collapse to `1`, zero weight for blank families, and rejection of unattested `DistinctModelFamily` claims.
- **Post-quantum transport & sealing (`#10521` Phases 1–4):** `aws-lc-rs` with `[tls].profile = "cnsa2"`, SHA-384 pin discipline, Envelope v3 (`ML-KEM-1024 + AES-256-GCM`), `ML-DSA-87`, and CBOM posture reporting.
- **Diagnostics:** `ai-memory doctor --json` evaluates **29 diagnostic sections** (`25/25` Enterprise Federation posture checks).

---

## 4. Real Production Incidents Caught by Dogfooding & Root-Cause Fixes

Operating `ai-memory` daily on our own fleet surfaced concrete engineering and UX issues that became permanent product fixes and regression ratchets:

| Incident Observed in Live Dogfooding | Root Cause | Permanent Fix Shipped |
|---|---|---|
| **7-bot rollout forced connector rebuilds (`#10836`)** | `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` was env-var-only with no `config.toml` fallback, forcing delete-and-recreate on UI-managed MCP connectors. | Added `[security].require_agent_attestation = true` (`199` accepted config leaves) with env > `config.toml` > compiled default precedence and `asi-hard` pin preservation. |
| **Multi-bot SQLite contention & unkeyed fallback (`#10836`)** | 8 concurrent stdio MCP connectors sharing one SQLite file created lock contention, and a legacy unkeyed connector silently wrote unsigned rows. | Standardized `>= 2` co-located bots on a single `ai-memory serve` HTTPS daemon + 4-tier key-isolation matrix (Tier A single-UID hygiene vs. Tier B per-UID/container non-repudiation vs. Tier C Enterprise Federation). |
| **O(L²) tokenizer CPU spike on large inputs (`v1.0.2`)** | Quadratic BPE token-counting behavior under adversarial input lengths. | Replaced with linear `count_tokens_cl100k_linear` (`190.9x` measured speedup in `docs/benchmarks.html`). |
| **Enterprise-Federation PG CI wall-time contention (`#10833`)** | Serial full-matrix PG integration runs took `122m+` and contended on shared DB instances. | Shipped pre-baked GHCR PG 19 + AGE + pgvector image with `PgTestPool(N=10)` per-binary isolation and Standing Rule 3 solo consolidated wave CI. |
| **Agent misreadings of `memory_capabilities` & `[llm]` (`#10836`)** | Bots read `{planned: false, enabled: false}` as "unbuilt" and legacy `OllamaClient` comments as "Ollama-only". | Clarified shipped-but-idle capability semantics and provider-agnostic `[llm]` + `AI_MEMORY_INFERENCE_EGRESS` wording across `llms.txt`, `grok-bot-llms.txt`, and API/developer docs. |
| **Stale decisions surviving across multi-day epochs (`#10816`, `#10817`, `#10835`)** | Bare `supersedes` links left stale rows competing in recall, and parked tasks vanished across context resets. | Added atomic `memory_resolve` (`#10816`), proactive `review_due_at` / `parked_review` (`#10817`), first-class `falsifiers` (`#10835`), `authority_origin` (`#10838`), and lossless chat-compaction anchors (`#10842`). |

---

## 5. Reproducing These Controls

- **Single-node quickstart:** [`docs/guides/singleton-mcp-sqlite.md`](../guides/singleton-mcp-sqlite.md)
- **Enterprise Federation PG 19 runbook:** [`docs/guides/enterprise-federation-pg19.md`](../guides/enterprise-federation-pg19.md)
- **Epoch continuity architecture:** [`docs/guides/unbounded-continuity.md`](../guides/unbounded-continuity.md)
- **Grok Bot Track 1 guide:** [`docs/integrations/grok-bot.md`](../integrations/grok-bot.md)
- **Reproducible MemTrapBench guards (`#3570`):** [`benchmarks/memtrapbench/README.md`](../../benchmarks/memtrapbench/README.md)
